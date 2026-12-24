//! Seeded deterministic simulation proofs for Slice S1.3 (Proposed ADR 0026 §§2.4–2.5 +
//! Mandatory Red-Team Patches `F2-C5`, `F2-C6`, `F2-C1`, `F3-C3`; `PR-01`, `PR-02`, `PR-08`, `[D35]`):
//!
//! 1. Pure core cognitive `LoopDetector` (`S1..S6` + fixed-point `ProgressEntropy`):
//!    - 0% false-positive proofs on healthy corpora (225-turn/35-error TDD, 8x truncated paginated
//!      reads, 3x `grep`/`rg`/`diff` exit-1 queries, healthy multi-compaction session, single
//!      post-`view_image` turn).
//!    - 100% recall on synthetic `S1`, `S2` (`A->B->A` & same-file edits), `S3` (bash `sleep`,
//!      Python `time.sleep`, Node `setTimeout`), `S4`, `S5`, and `S6` episodes.
//!    - `shadow_mode: true` counterfactual telemetry vs `shadow_mode: false` 4-stage graduated
//!      ladder (`Observing -> SoftNudge -> HypothesisReset -> CheckpointRewind -> EscalateAndHalt`),
//!      `WorkspaceMode::Inherit` strict `ConversationOnly` enforcement, JSONL-counted unbypassable
//!      `max_rewinds_per_checkpoint`, immediate reset on verified progress, and bit-for-bit JSONL
//!      replay equivalence (`PR-01`/`PR-02`).
//! 2. Join-aware Bracha-Toueg Wait-For Graph (`wfg.rs`):
//!    - Direct 2-node, 3-node, and `Agent -> Card -> Agent` cycles + fail-closed online admission.
//!    - Out-degree-0 `Sink` nodes (`HumanCard`, `ExternalEvent`, `Timer`, `BackgroundTask`) -> 0 FP.
//!    - Red-team `F2-C5` Counterexamples 1 & 2 + mixed `Quorum { needed: 2 }` with 3 targets.
//!    - Lease-gated (`F2-C6`) deterministic victim selection preferring `SiblingHandoff`/
//!      `AgentTargetedCard` over `ExplicitChild`/`ParentChild`, tie-breaking by highest
//!      `(lamport_ts, origin_peer, op_id)` across shuffled edge orders, with strictly unique author
//!      `op_id = "{author_peer}:{author_seq}"` and separate deterministic `dedup_key` (`F2-C1`).

use std::collections::BTreeSet;

use epsilon_core::SessionTree;
use epsilon_core::loop_detector::{
    CommandOutcomeClass, CompactionObservation, InterventionAction, InterventionStage,
    LoopDetector, LoopDetectorConfig, LoopSignalKind, RewindWorkspacePolicy, TurnObservation,
    TurnToolObservation, WorkspaceDigest, classify_command_outcome, parse_read_intent,
};
use epsilon_core::wfg::{
    CardId, JoinCondition, LeaseAuthority, SinkKind, VictimSelectionError, WaitEdgeKind,
    WaitForGraph, WfgEdge, WfgNode,
};
use epsilon_proto::{
    AssistantPart, CoreTool, EntryId, EntryKind, ModelConfig, PromptMode, SessionEntry, SessionId,
    SessionMeta, TaskId, TokenUsage, ToolCall, ToolResult, WorkspaceMode,
};
use rand::SeedableRng;
use rand::seq::SliceRandom;
use rand_chacha::ChaCha8Rng;
use serde_json::json;

fn enforce_config(workspace_mode: WorkspaceMode) -> LoopDetectorConfig {
    LoopDetectorConfig {
        shadow_mode: false,
        workspace_mode,
        ..LoopDetectorConfig::default()
    }
}

fn bash_turn(
    command: &str,
    output: &str,
    exit_code: Option<i32>,
    is_error: bool,
    spilled_log_path: Option<&str>,
    workspace_digest: Option<WorkspaceDigest>,
) -> TurnObservation {
    TurnObservation {
        has_visible_text: false,
        finish_reason: Some("STOP".to_owned()),
        tool_observations: vec![TurnToolObservation {
            tool: CoreTool::Bash,
            command: Some(command.to_owned()),
            output: output.to_owned(),
            stderr_snippet: None,
            exit_code,
            is_error,
            spilled_log_path: spilled_log_path.map(ToOwned::to_owned),
            workspace_digest: workspace_digest.clone(),
        }],
        workspace_digest,
        ..TurnObservation::default()
    }
}

fn digest(head: &str, tree: &str, files: &[&str]) -> WorkspaceDigest {
    WorkspaceDigest {
        head_sha: Some(head.to_owned()),
        tree_digest: tree.to_owned(),
        modified_files: files.iter().map(|s| (*s).to_owned()).collect(),
    }
}

// ============================================================================
// 1. LoopDetector 0% False-Positive Proofs (Healthy Corpora)
// ============================================================================

#[test]
fn sim_loop_detector_healthy_225_turn_35_error_tdd_session_has_zero_false_positives() {
    let seed = 0x5130_0001u64;
    let mut rng = ChaCha8Rng::seed_from_u64(seed);

    let mut shadow = LoopDetector::new(LoopDetectorConfig::default());
    let mut active = LoopDetector::new(enforce_config(WorkspaceMode::Worktree));

    let mut total_errors = 0u32;
    let mut passed_tests = 10u32;
    let mut head_idx = 0u32;
    let files = [
        "crates/epsilon-core/src/a.rs",
        "crates/epsilon-core/src/b.rs",
        "crates/epsilon-core/src/c.rs",
        "crates/epsilon-core/src/d.rs",
        "crates/epsilon-core/src/e.rs",
        "crates/epsilon-core/src/f.rs",
    ];

    // 225 turns with exactly 35 iterative TDD errors interspersed with real forward progress.
    // Every 6th turn (turns 0, 6, 12, ... up to 35 errors) hits a distinct compiler/test failure,
    // immediately followed by a fresh edit + passing test run advancing `test_pass_delta > 0`.
    for turn in 0..225u32 {
        let file = files[(turn as usize) % files.len()];
        let head = format!("head-{head_idx:03}");
        let tree = format!("tree-{turn:03}");

        let obs = if total_errors < 35 && turn % 6 == 1 {
            total_errors += 1;
            let err_code = 300 + total_errors;
            bash_turn(
                "cargo nextest run -p epsilon-core",
                &format!(
                    "error[E0{err_code}]: mismatch on iteration {turn} at {file}:{turn}:5\nSummary [0.42s] {} tests run: {passed_tests} passed, 1 failed",
                    passed_tests + 1
                ),
                Some(101),
                true,
                None,
                Some(digest(&head, &tree, &[file])),
            )
        } else if turn % 6 == 2 {
            // Genuine fix turn resolving the previous error and advancing passed count.
            passed_tests += 1;
            bash_turn(
                "cargo nextest run -p epsilon-core",
                &format!(
                    "Summary [0.39s] {passed_tests} tests run: {passed_tests} passed, 0 failed"
                ),
                Some(0),
                false,
                None,
                Some(digest(&head, &tree, &[file])),
            )
        } else if turn % 18 == 0 && turn > 0 {
            head_idx += 1;
            let new_head = format!("head-{head_idx:03}");
            bash_turn(
                &format!("git commit -m 'step {turn}'"),
                "[branch abcdef] step",
                Some(0),
                false,
                None,
                Some(digest(&new_head, &tree, &[file])),
            )
        } else if turn % 3 == 0 {
            let start = u64::from((turn % 10) * 100 + 1);
            let end = start + 99;
            bash_turn(
                &format!("sed -n '{start},{end}p' {file}"),
                "fn sample() {}",
                Some(0),
                false,
                None,
                None,
            )
        } else {
            let mut order = [0usize, 1, 2];
            order.shuffle(&mut rng);
            let picked = files[order[0]];
            bash_turn(
                &format!("epsilon patch --file {picked}"),
                "patched 1 replacement",
                Some(0),
                false,
                None,
                Some(digest(&head, &tree, &[picked])),
            )
        };

        let s_eval = shadow.observe_turn(&obs);
        let a_eval = active.observe_turn(&obs);
        assert!(
            s_eval.triggered_signal.is_none(),
            "seed={seed:#x} turn={turn}: shadow detector false-triggered {:?}",
            s_eval.triggered_signal
        );
        assert!(
            a_eval.triggered_signal.is_none(),
            "seed={seed:#x} turn={turn}: active detector false-triggered {:?}",
            a_eval.triggered_signal
        );
        assert_eq!(a_eval.stage, InterventionStage::Observing);
    }

    assert_eq!(total_errors, 35);
    assert!(shadow.shadow_observations().is_empty());
}

#[test]
fn sim_loop_detector_eight_consecutive_truncated_paginated_reads_have_zero_fp() {
    let mut detector = LoopDetector::new(enforce_config(WorkspaceMode::Inherit));

    for page in 0..8u64 {
        let start = page * 100 + 1;
        let end = (page + 1) * 100;
        let obs = bash_turn(
            &format!("nl -ba crates/epsilon-core/src/agent_loop.rs | sed -n '{start},{end}p'"),
            "... [8192 bytes omitted; full log spilled] ...",
            Some(0),
            false,
            Some(&format!("/home/whn/.epsilon/logs/spilled-{page}.log")),
            None,
        );
        let eval = detector.observe_turn(&obs);
        assert!(
            eval.triggered_signal.is_none(),
            "paginated truncated read page={page} ({start}..={end}) must NEVER false-trigger S5"
        );
        assert_eq!(eval.stage, InterventionStage::Observing);
        assert_eq!(eval.action, InterventionAction::None);
    }
}

#[test]
fn sim_loop_detector_three_consecutive_grep_rg_diff_exit_1_are_benign_query_misses() {
    let mut detector = LoopDetector::new(enforce_config(WorkspaceMode::Inherit));

    let cmds = [
        "grep -rn 'missing_symbol' crates/epsilon-core/src",
        "rg 'another_missing_symbol' crates/epsilon-core/src",
        "diff -u /work/a.txt /work/b.txt",
        "rg 'still_missing' crates/epsilon-core/src",
    ];
    for cmd in cmds {
        assert_eq!(
            classify_command_outcome(cmd, Some(1), true, "", None),
            CommandOutcomeClass::BenignQueryMiss
        );
        let obs = bash_turn(cmd, "", Some(1), true, None, None);
        let eval = detector.observe_turn(&obs);
        assert!(
            eval.triggered_signal.is_none(),
            "BenignQueryMiss `{cmd}` must NEVER trigger S1"
        );
        assert_eq!(eval.stage, InterventionStage::Observing);
    }
}

#[test]
fn sim_loop_detector_healthy_compactions_with_strong_reclamation_have_zero_fp() {
    let mut detector = LoopDetector::new(enforce_config(WorkspaceMode::Inherit));

    // Mirror healthy historical multi-compaction session: compactions spaced well apart with
    // ~85%+ token reclamation (350k -> 45k).
    for compaction_idx in 0..3u32 {
        for step in 0..25u32 {
            let obs = bash_turn(
                &format!(
                    "sed -n '{},{}p' src/mod_{compaction_idx}.rs",
                    step * 20 + 1,
                    (step + 1) * 20
                ),
                "ok",
                Some(0),
                false,
                None,
                None,
            );
            let eval = detector.observe_turn(&obs);
            assert!(eval.triggered_signal.is_none());
        }
        let comp = detector.observe_compaction(&CompactionObservation {
            entry_id: Some(EntryId::from(format!("ent-comp-{compaction_idx}"))),
            pre_tokens: 350_000,
            post_tokens: 45_000,
            auto_compact_threshold: 350_000,
        });
        assert!(
            comp.triggered_signal.is_none(),
            "healthy compaction #{compaction_idx} with 87% reclamation must NEVER trigger S4"
        );
        assert_eq!(comp.stage, InterventionStage::Observing);
    }
}

#[test]
fn sim_loop_detector_single_post_view_image_turn_is_exempt_from_s6() {
    let mut cfg = enforce_config(WorkspaceMode::Inherit);
    cfg.k_s6_streak = 1; // Strictest possible streak to prove exemption is exact!
    let mut detector = LoopDetector::new(cfg);

    // Turn 1: view_image
    let img_turn = TurnObservation {
        has_visible_text: false,
        finish_reason: Some("STOP".to_owned()),
        tool_observations: vec![TurnToolObservation {
            tool: CoreTool::ViewImage,
            command: None,
            output: "loaded screenshot.png".to_owned(),
            stderr_snippet: None,
            exit_code: None,
            is_error: false,
            spilled_log_path: None,
            workspace_digest: None,
        }],
        ..TurnObservation::default()
    };
    assert!(detector.observe_turn(&img_turn).triggered_signal.is_none());

    // Turn 2: single trailing empty/no-op turn immediately after view_image -> strictly EXEMPT!
    let trailing_noop = bash_turn("true", "", Some(0), false, None, None);
    let eval_after_img = detector.observe_turn(&trailing_noop);
    assert!(
        eval_after_img.triggered_signal.is_none(),
        "single post-view_image no-op turn MUST be exempt from S6"
    );

    // Turn 3: a SECOND consecutive no-op without another view_image IS counted normally!
    let second_noop = TurnObservation {
        has_visible_text: false,
        finish_reason: Some("STOP".to_owned()),
        tool_observations: vec![],
        ..TurnObservation::default()
    };
    let eval_second = detector.observe_turn(&second_noop);
    assert_eq!(
        eval_second.triggered_signal,
        Some(LoopSignalKind::NoOpTurnStreak)
    );
}

// ============================================================================
// 2. LoopDetector 100% Recall for S1..S6, Shadow Mode, 4-Stage Ladder & Replay
// ============================================================================

#[test]
fn sim_loop_detector_recall_s1_cmd_err_repeat_dual_key_and_volatile_stripping() {
    let mut detector = LoopDetector::new(enforce_config(WorkspaceMode::Inherit));

    // Distinct subcommands in same cmd_family ("epsilon swarm") failing with identical normalized
    // clap error despite different timestamps/PIDs/session IDs.
    let cmds = [
        (
            "epsilon swarm remove w1",
            "error: unrecognized subcommand at 2026-12-18T10:00:01Z pid=1001 sess-aaa111",
        ),
        (
            "epsilon swarm rm w1",
            "error: unrecognized subcommand at 2026-12-18T10:00:05Z pid=1002 sess-bbb222",
        ),
        (
            "epsilon swarm teardown w1",
            "error: unrecognized subcommand at 2026-12-18T10:00:09Z pid=1003 sess-ccc333",
        ),
    ];
    let mut fired = None;
    for (cmd, out) in cmds {
        let eval = detector.observe_turn(&bash_turn(cmd, out, Some(2), true, None, None));
        if eval.triggered_signal.is_some() {
            fired = eval.triggered_signal;
        }
    }
    assert_eq!(fired, Some(LoopSignalKind::CmdErrRepeat));
    assert_eq!(detector.stage(), InterventionStage::SoftNudge);
}

#[test]
fn sim_loop_detector_recall_s2_edit_thrash_oscillation_and_same_file_streak() {
    // Subcase A: WorkspaceDigest A -> B -> A oscillation with persistent error.
    let mut osc = LoopDetector::new(enforce_config(WorkspaceMode::Worktree));
    let err_out = "error[E0308]: mismatched types at src/lib.rs:12:4";
    assert!(
        osc.observe_turn(&bash_turn(
            "cargo check",
            err_out,
            Some(101),
            true,
            None,
            Some(digest("h1", "digest-A", &["src/lib.rs"])),
        ))
        .triggered_signal
        .is_none()
    );
    assert!(
        osc.observe_turn(&bash_turn(
            "cargo check",
            err_out,
            Some(101),
            true,
            None,
            Some(digest("h1", "digest-B", &["src/lib.rs"])),
        ))
        .triggered_signal
        .is_none()
    );
    let eval_osc = osc.observe_turn(&bash_turn(
        "cargo check",
        err_out,
        Some(101),
        true,
        None,
        Some(digest("h1", "digest-A", &["src/lib.rs"])),
    ));
    assert_eq!(
        eval_osc.triggered_signal,
        Some(LoopSignalKind::EditThrashCycle)
    );

    // Subcase B: Repeated edits to same file(s) with distinct digests, identical error_fingerprint,
    // and test_pass_delta <= 0 (with higher k_s1 so S2 specifically fires).
    let mut cfg = enforce_config(WorkspaceMode::Worktree);
    cfg.k_s1_exact = 10;
    cfg.k_s1_family = 10;
    cfg.k_s2_edits = 3;
    let mut streak = LoopDetector::new(cfg);

    for i in 1..=3u32 {
        let mut obs = bash_turn(
            "cargo test -p epsilon-core",
            "error[E0599]: no method named `foo` found\nSummary [0.1s] 5 tests run: 3 passed, 2 failed",
            Some(101),
            true,
            None,
            Some(digest("h1", &format!("digest-{i}"), &["src/parser.rs"])),
        );
        obs.test_passed_count = Some(3);
        obs.test_failed_count = Some(2);
        let eval = streak.observe_turn(&obs);
        if i < 3 {
            assert!(eval.triggered_signal.is_none());
        } else {
            assert_eq!(eval.triggered_signal, Some(LoopSignalKind::EditThrashCycle));
        }
    }
}

#[test]
fn sim_loop_detector_recall_s3_bash_sleep_and_python_node_inline_polling() {
    // Bash shell `sleep` polling `epsilon swarm status`
    let mut bash_det = LoopDetector::new(enforce_config(WorkspaceMode::Inherit));
    let _ = bash_det.observe_turn(&bash_turn(
        "sleep 15 && epsilon swarm status",
        "worker: working",
        Some(0),
        false,
        None,
        None,
    ));
    let eval_bash = bash_det.observe_turn(&bash_turn(
        "sleep 20 && epsilon swarm status",
        "worker: working",
        Some(0),
        false,
        None,
        None,
    ));
    assert_eq!(
        eval_bash.triggered_signal,
        Some(LoopSignalKind::SleepPollSpin)
    );
    match eval_bash.action {
        InterventionAction::SoftNudge {
            recommended_command,
            message,
            ..
        } => {
            assert_eq!(
                recommended_command.as_deref(),
                Some("epsilon wait children")
            );
            assert!(message.contains("epsilon wait"));
        }
        other => panic!("expected SoftNudge recommending epsilon wait, got {other:?}"),
    }

    // Inline Python `time.sleep` polling `epsilon board tail`
    let mut py_det = LoopDetector::new(enforce_config(WorkspaceMode::Inherit));
    let py_cmd = "python3 -c 'import time, subprocess\nfor _ in range(3):\n  time.sleep(5)\n  subprocess.run([\"epsilon\", \"board\", \"tail\"])'";
    let _ = py_det.observe_turn(&bash_turn(py_cmd, "no posts", Some(0), false, None, None));
    let eval_py = py_det.observe_turn(&bash_turn(py_cmd, "no posts", Some(0), false, None, None));
    assert_eq!(
        eval_py.triggered_signal,
        Some(LoopSignalKind::SleepPollSpin)
    );

    // Inline Node `setTimeout` polling `epsilon task list`
    let mut node_det = LoopDetector::new(enforce_config(WorkspaceMode::Inherit));
    let node_cmd = "node -e 'setTimeout(() => console.log(\"epsilon task list\"), 5000)'";
    let _ = node_det.observe_turn(&bash_turn(node_cmd, "", Some(0), false, None, None));
    let eval_node = node_det.observe_turn(&bash_turn(node_cmd, "", Some(0), false, None, None));
    assert_eq!(
        eval_node.triggered_signal,
        Some(LoopSignalKind::SleepPollSpin)
    );

    // Calling `epsilon wait` resets the sleep-poll streak immediately!
    let reset_eval = node_det.observe_turn(&bash_turn(
        "epsilon wait children",
        "armed",
        Some(0),
        false,
        None,
        None,
    ));
    assert!(reset_eval.progress_reset_occurred);
    assert_eq!(reset_eval.stage, InterventionStage::Observing);
}

#[test]
fn sim_loop_detector_recall_s4_rapid_low_reclamation_compaction_loop() {
    let mut detector = LoopDetector::new(enforce_config(WorkspaceMode::Inherit));

    let c1 = detector.observe_compaction(&CompactionObservation {
        entry_id: Some(EntryId::from("ent-c1")),
        pre_tokens: 350_000,
        post_tokens: 310_000, // only ~114 milli reclamation!
        auto_compact_threshold: 350_000,
    });
    assert!(c1.triggered_signal.is_none());

    let c2 = detector.observe_compaction(&CompactionObservation {
        entry_id: Some(EntryId::from("ent-c2")),
        pre_tokens: 355_000,
        post_tokens: 320_000, // only ~98 milli reclamation, 2 compactions in 2 turns!
        auto_compact_threshold: 350_000,
    });
    assert_eq!(c2.triggered_signal, Some(LoopSignalKind::CompactionLoop));
    assert_eq!(c2.stage, InterventionStage::SoftNudge);
}

#[test]
fn sim_loop_detector_recall_s5_overlapping_reread_and_reset_on_mutation() {
    let mut detector = LoopDetector::new(enforce_config(WorkspaceMode::Inherit));

    assert!(
        detector
            .observe_turn(&bash_turn(
                "sed -n '1,100p' crates/epsilon-core/src/lib.rs",
                "code",
                Some(0),
                false,
                None,
                None,
            ))
            .triggered_signal
            .is_none()
    );
    assert!(
        detector
            .observe_turn(&bash_turn(
                "sed -n '1,100p' crates/epsilon-core/src/lib.rs",
                "code",
                Some(0),
                false,
                None,
                None,
            ))
            .triggered_signal
            .is_none()
    );
    let eval_s5 = detector.observe_turn(&bash_turn(
        "sed -n '50,150p' crates/epsilon-core/src/lib.rs",
        "code",
        Some(0),
        false,
        None,
        None,
    ));
    assert_eq!(
        eval_s5.triggered_signal,
        Some(LoopSignalKind::ReadOrScrollSpin)
    );

    // Mutating the file resets its S5 read history!
    let mut fresh = LoopDetector::new(enforce_config(WorkspaceMode::Inherit));
    let _ = fresh.observe_turn(&bash_turn(
        "cat src/app.rs",
        "v1",
        Some(0),
        false,
        None,
        None,
    ));
    let _ = fresh.observe_turn(&bash_turn(
        "cat src/app.rs",
        "v1",
        Some(0),
        false,
        None,
        None,
    ));
    let _ = fresh.observe_turn(&bash_turn(
        "epsilon patch --file src/app.rs",
        "ok",
        Some(0),
        false,
        None,
        Some(digest("h1", "d2", &["src/app.rs"])),
    ));
    let post_edit = fresh.observe_turn(&bash_turn(
        "cat src/app.rs",
        "v2",
        Some(0),
        false,
        None,
        None,
    ));
    assert!(
        post_edit.triggered_signal.is_none(),
        "re-reading a file after mutating it must NOT trigger S5"
    );
}

#[test]
fn sim_loop_detector_recall_s6_empty_max_tokens_and_malformed_streak() {
    let mut detector = LoopDetector::new(enforce_config(WorkspaceMode::Inherit));

    let t1 = TurnObservation {
        has_visible_text: false,
        finish_reason: Some("STOP".to_owned()),
        tool_observations: vec![],
        ..TurnObservation::default()
    };
    let t2 = TurnObservation {
        has_visible_text: true,
        finish_reason: Some("MAX_TOKENS".to_owned()),
        tool_observations: vec![],
        ..TurnObservation::default()
    };
    let t3 = TurnObservation {
        has_visible_text: false,
        finish_reason: Some("MALFORMED_FUNCTION_CALL".to_owned()),
        tool_observations: vec![],
        ..TurnObservation::default()
    };

    assert!(detector.observe_turn(&t1).triggered_signal.is_none());
    assert!(detector.observe_turn(&t2).triggered_signal.is_none());
    let eval = detector.observe_turn(&t3);
    assert_eq!(eval.triggered_signal, Some(LoopSignalKind::NoOpTurnStreak));
}

#[test]
fn sim_loop_detector_shadow_mode_vs_full_4_stage_ladder_inherit_guard_and_progress_reset() {
    // 1. Default shadow_mode == true: records counterfactuals with 0 interventions!
    let mut shadow = LoopDetector::with_default_shadow_mode();
    assert!(shadow.config().shadow_mode);
    shadow.record_checkpoint(EntryId::from("ent-ckpt-0"));

    for _ in 0..6 {
        let eval = shadow.observe_turn(&bash_turn(
            "sleep 10 && epsilon swarm status",
            "still working",
            Some(0),
            false,
            None,
            None,
        ));
        assert_eq!(eval.stage, InterventionStage::Observing);
        assert_eq!(eval.action, InterventionAction::None);
    }
    assert!(
        !shadow.shadow_observations().is_empty(),
        "shadow_mode must record counterfactual would_have_fired observations"
    );
    assert_eq!(shadow.total_session_rewinds(), 0);

    // 2. shadow_mode == false on WorkspaceMode::Inherit: walks Stage 1 -> Stage 2 -> Stage 3
    // (strictly ConversationOnly per [D35]/F3-C3!) -> Stage 4, bounded by max_rewinds_per_checkpoint!
    let mut cfg = enforce_config(WorkspaceMode::Inherit);
    cfg.max_rewinds_per_checkpoint = 1;
    let mut active = LoopDetector::new(cfg);
    active.record_checkpoint(EntryId::from("ent-ckpt-1"));

    // Turn 1: below k_s3_swarm=2
    let e1 = active.observe_turn(&bash_turn(
        "sleep 10 && epsilon swarm status",
        "working",
        Some(0),
        false,
        None,
        None,
    ));
    assert_eq!(e1.stage, InterventionStage::Observing);

    // Turn 2: Stage 1 SoftNudge
    let e2 = active.observe_turn(&bash_turn(
        "sleep 10 && epsilon swarm status",
        "working",
        Some(0),
        false,
        None,
        None,
    ));
    assert_eq!(e2.stage, InterventionStage::SoftNudge);
    assert!(matches!(e2.action, InterventionAction::SoftNudge { .. }));

    // Turn 3: Stage 2 HypothesisReset (tools disabled for 1 turn)
    let e3 = active.observe_turn(&bash_turn(
        "sleep 10 && epsilon swarm status",
        "working",
        Some(0),
        false,
        None,
        None,
    ));
    assert_eq!(e3.stage, InterventionStage::HypothesisReset);
    assert!(matches!(
        e3.action,
        InterventionAction::HypothesisReset {
            disable_tools: true,
            ..
        }
    ));

    // Turn 4: Stage 3 CheckpointRewind (strictly ConversationOnly on WorkspaceMode::Inherit!)
    let e4 = active.observe_turn(&bash_turn(
        "sleep 10 && epsilon swarm status",
        "working",
        Some(0),
        false,
        None,
        None,
    ));
    assert_eq!(e4.stage, InterventionStage::CheckpointRewind);
    match e4.action {
        InterventionAction::CheckpointRewind {
            ref target_checkpoint_id,
            workspace_policy,
            rewind_attempt,
            max_rewinds,
            ..
        } => {
            assert_eq!(target_checkpoint_id.as_str(), "ent-ckpt-1");
            assert_eq!(workspace_policy, RewindWorkspacePolicy::ConversationOnly);
            assert_eq!(rewind_attempt, 1);
            assert_eq!(max_rewinds, 1);
        }
        other => panic!("expected CheckpointRewind, got {other:?}"),
    }

    // Turn 5: Stage 4 EscalateAndHalt (tool-free handoff -> 1-hop bubble)
    let e5 = active.observe_turn(&bash_turn(
        "sleep 10 && epsilon swarm status",
        "working",
        Some(0),
        false,
        None,
        None,
    ));
    assert_eq!(e5.stage, InterventionStage::EscalateAndHalt);
    assert!(matches!(
        e5.action,
        InterventionAction::EscalateAndHalt {
            disable_tools: true,
            bubble_hops: 1,
            ..
        }
    ));

    // Verified progress immediately resets stage -> Observing, while rewind budget stays consumed!
    let mut progress_turn = bash_turn(
        "epsilon board post --file -",
        "posted #42",
        Some(0),
        false,
        None,
        None,
    );
    progress_turn.board_or_card_posted = true;
    let e_reset = active.observe_turn(&progress_turn);
    assert!(e_reset.progress_reset_occurred);
    assert_eq!(e_reset.stage, InterventionStage::Observing);
    assert_eq!(
        active.rewinds_for_checkpoint(&EntryId::from("ent-ckpt-1")),
        1,
        "rewind count is unbypassable and must NOT reset on progress"
    );

    // Next time the ladder reaches Stage 2 -> since max_rewinds_per_checkpoint (1) is exhausted,
    // it skips Stage 3 straight to Stage 4 EscalateAndHalt!
    let _ = active.observe_turn(&bash_turn(
        "sleep 5 && epsilon swarm status",
        "",
        Some(0),
        false,
        None,
        None,
    ));
    let _ = active.observe_turn(&bash_turn(
        "sleep 5 && epsilon swarm status",
        "",
        Some(0),
        false,
        None,
        None,
    )); // Stage 1
    let _ = active.observe_turn(&bash_turn(
        "sleep 5 && epsilon swarm status",
        "",
        Some(0),
        false,
        None,
        None,
    )); // Stage 2
    let e_skip = active.observe_turn(&bash_turn(
        "sleep 5 && epsilon swarm status",
        "",
        Some(0),
        false,
        None,
        None,
    ));
    assert_eq!(
        e_skip.stage,
        InterventionStage::EscalateAndHalt,
        "exhausted checkpoint rewind budget MUST skip Stage 3 and escalate straight to Stage 4"
    );
}

#[test]
fn sim_loop_detector_jsonl_replay_reproduces_bit_for_bit_identical_state() {
    let mut tree = SessionTree::new();
    let entries = vec![
        SessionEntry {
            id: EntryId::from("ent-0"),
            parent_id: None,
            ts_ms: 1_000,
            kind: EntryKind::SessionMeta(SessionMeta {
                session_id: SessionId::from("sess-replay-1"),
                project_key: "epsilon".to_owned(),
                workspace_path: "/work/epsilon".to_owned(),
                title: None,
                model: ModelConfig::new("gemini-4-neon"),
                created_at_ms: 1_000,
                head_id: None,
                swarm_id: None,
                agent_name: Some("maker".to_owned()),
                is_reflector: false,
                direnv_mode: None,
            }),
            idempotency_key: None,
        },
        SessionEntry {
            id: EntryId::from("ent-1"),
            parent_id: Some(EntryId::from("ent-0")),
            ts_ms: 1_010,
            kind: EntryKind::UserMessage {
                text: "implement feature".to_owned(),
                mode: PromptMode::default(),

                from: None,
                delegated_by: None,
            },
            idempotency_key: None,
        },
        SessionEntry {
            id: EntryId::from("ent-2"),
            parent_id: Some(EntryId::from("ent-1")),
            ts_ms: 1_020,
            kind: EntryKind::AssistantTurn {
                parts: vec![AssistantPart::ToolCall(ToolCall {
                    id: "c1".to_owned(),
                    tool: CoreTool::Bash,
                    arguments: json!({ "command": "epsilon swarm remove w1" }),
                    thought_signature: None,
                })],
                usage: Some(TokenUsage {
                    prompt_tokens: 10_000,
                    cached_tokens: 0,
                    output_tokens: 100,
                    thought_tokens: 0,
                    total_tokens: 10_100,
                }),
                finish_reason: Some("STOP".to_owned()),
            },
            idempotency_key: None,
        },
        SessionEntry {
            id: EntryId::from("ent-3"),
            parent_id: Some(EntryId::from("ent-2")),
            ts_ms: 1_030,
            kind: EntryKind::ToolResult(ToolResult {
                call_id: "c1".to_owned(),
                tool: CoreTool::Bash,
                output: "error: unrecognized subcommand 'remove' pid=101".to_owned(),
                is_error: true,
                skipped: false,
                exit_code: Some(2),
                spilled_log_path: None,
                task_id: None,
                image: None,
            }),
            idempotency_key: None,
        },
        SessionEntry {
            id: EntryId::from("ent-4"),
            parent_id: Some(EntryId::from("ent-3")),
            ts_ms: 1_040,
            kind: EntryKind::AssistantTurn {
                parts: vec![AssistantPart::ToolCall(ToolCall {
                    id: "c2".to_owned(),
                    tool: CoreTool::Bash,
                    arguments: json!({ "command": "epsilon swarm rm w1" }),
                    thought_signature: None,
                })],
                usage: None,
                finish_reason: Some("STOP".to_owned()),
            },
            idempotency_key: None,
        },
        SessionEntry {
            id: EntryId::from("ent-5"),
            parent_id: Some(EntryId::from("ent-4")),
            ts_ms: 1_050,
            kind: EntryKind::ToolResult(ToolResult {
                call_id: "c2".to_owned(),
                tool: CoreTool::Bash,
                output: "error: unrecognized subcommand 'rm' pid=202".to_owned(),
                is_error: true,
                skipped: false,
                exit_code: Some(2),
                spilled_log_path: None,
                task_id: None,
                image: None,
            }),
            idempotency_key: None,
        },
        SessionEntry {
            id: EntryId::from("ent-6"),
            parent_id: Some(EntryId::from("ent-5")),
            ts_ms: 1_060,
            kind: EntryKind::AssistantTurn {
                parts: vec![AssistantPart::ToolCall(ToolCall {
                    id: "c3".to_owned(),
                    tool: CoreTool::Bash,
                    arguments: json!({ "command": "epsilon swarm teardown w1" }),
                    thought_signature: None,
                })],
                usage: None,
                finish_reason: Some("STOP".to_owned()),
            },
            idempotency_key: None,
        },
        SessionEntry {
            id: EntryId::from("ent-7"),
            parent_id: Some(EntryId::from("ent-6")),
            ts_ms: 1_070,
            kind: EntryKind::ToolResult(ToolResult {
                call_id: "c3".to_owned(),
                tool: CoreTool::Bash,
                output: "error: unrecognized subcommand 'teardown' pid=303".to_owned(),
                is_error: true,
                skipped: false,
                exit_code: Some(2),
                spilled_log_path: None,
                task_id: None,
                image: None,
            }),
            idempotency_key: None,
        },
    ];
    for e in &entries {
        tree.append(e.clone()).expect("append entry");
    }

    let jsonl = tree.to_jsonl().expect("serialize tree");
    let reloaded = SessionTree::from_jsonl(&jsonl).expect("parse jsonl");

    let cfg = enforce_config(WorkspaceMode::Inherit);
    let d1 = LoopDetector::rebuild_from_entries(cfg.clone(), &entries);
    let d2 = LoopDetector::rebuild_from_tree(cfg, &reloaded).expect("rebuild from tree");

    assert_eq!(
        d1, d2,
        "JSONL replay MUST reproduce identical LoopDetector state"
    );
    assert_eq!(
        serde_json::to_string(&d1).unwrap(),
        serde_json::to_string(&d2).unwrap(),
        "serialized LoopDetector state MUST be byte-for-byte identical (PR-01/PR-02)"
    );
    assert_eq!(d1.stage(), InterventionStage::SoftNudge);

    // Verify JSONL-counted BranchSummary rewind entries enforce unbypassable max_rewinds_per_checkpoint
    // across reload (PR-02, F3-H3).
    let mut rewind_tree = reloaded.clone();
    rewind_tree
        .append(SessionEntry {
            id: EntryId::from("ent-bs-1"),
            parent_id: Some(EntryId::from("ent-0")),
            ts_ms: 1_080,
            kind: EntryKind::BranchSummary {
                summary: "rewound failed CLI guessing branch".to_owned(),
                abandoned_head_id: EntryId::from("ent-7"),
            },
            idempotency_key: None,
        })
        .expect("append BranchSummary");
    let rewind_jsonl = rewind_tree.to_jsonl().expect("serialize rewind tree");
    let rewind_reloaded = SessionTree::from_jsonl(&rewind_jsonl).expect("reload rewind tree");
    let d_rewound =
        LoopDetector::rebuild_from_tree(enforce_config(WorkspaceMode::Inherit), &rewind_reloaded)
            .expect("rebuild rewound tree");
    assert_eq!(d_rewound.rewinds_for_checkpoint(&EntryId::from("ent-0")), 1);
    assert_eq!(d_rewound.total_session_rewinds(), 1);
}

// ============================================================================
// 3. Bracha-Toueg Wait-For Graph Proofs (`F2-C5`, `F2-C6`, `F2-C1`)
// ============================================================================

fn wfg_edge(
    target: WfgNode,
    kind: WaitEdgeKind,
    lamport_ts: u64,
    peer: &str,
    op_id: &str,
) -> WfgEdge {
    WfgEdge {
        target,
        kind,
        lamport_ts,
        origin_peer: peer.to_owned(),
        op_id: op_id.to_owned(),
    }
}

#[test]
fn sim_wfg_direct_2_node_3_node_and_agent_card_agent_cycles_detected_100_percent() {
    let a = WfgNode::agent("scope-x", "A");
    let b = WfgNode::agent("scope-x", "B");
    let c = WfgNode::agent("scope-x", "C");
    let card = WfgNode::card("card-7");

    // 1. Direct 2-node cycle A <-> B + online admission rejection
    let mut g2 = WaitForGraph::new();
    g2.set_waiting(
        a.clone(),
        JoinCondition::All,
        vec![wfg_edge(
            b.clone(),
            WaitEdgeKind::SiblingHandoff,
            1,
            "p1",
            "p1:1",
        )],
    );
    g2.set_active(b.clone());
    assert!(!g2.analyze_deadlocks().has_deadlock());

    let reject = g2
        .check_wait_admission(
            b.clone(),
            JoinCondition::All,
            vec![wfg_edge(
                a.clone(),
                WaitEdgeKind::SiblingHandoff,
                2,
                "p1",
                "p1:2",
            )],
        )
        .expect_err("online admission MUST reject A <-> B cycle fail-closed");
    assert_eq!(
        reject.deadlocked_nodes,
        BTreeSet::from([a.clone(), b.clone()])
    );
    assert!(
        g2.check_wait_admission_core(
            b.clone(),
            JoinCondition::All,
            vec![wfg_edge(
                a.clone(),
                WaitEdgeKind::SiblingHandoff,
                2,
                "p1",
                "p1:2"
            )],
        )
        .is_err()
    );

    // 2. 3-node cycle A -> B -> C -> A
    let mut g3 = WaitForGraph::new();
    g3.set_waiting(
        a.clone(),
        JoinCondition::All,
        vec![wfg_edge(
            b.clone(),
            WaitEdgeKind::SiblingHandoff,
            1,
            "p1",
            "p1:1",
        )],
    );
    g3.set_waiting(
        b.clone(),
        JoinCondition::All,
        vec![wfg_edge(
            c.clone(),
            WaitEdgeKind::SiblingHandoff,
            2,
            "p1",
            "p1:2",
        )],
    );
    g3.set_waiting(
        c.clone(),
        JoinCondition::All,
        vec![wfg_edge(
            a.clone(),
            WaitEdgeKind::SiblingHandoff,
            3,
            "p1",
            "p1:3",
        )],
    );
    let res3 = g3.analyze_deadlocks();
    assert_eq!(
        res3.deadlocked_nodes,
        BTreeSet::from([a.clone(), b.clone(), c.clone()])
    );

    // 3. Indirect Agent -> Card -> Agent cycle
    let mut gc = WaitForGraph::new();
    gc.set_waiting(
        a.clone(),
        JoinCondition::All,
        vec![wfg_edge(
            card.clone(),
            WaitEdgeKind::AgentTargetedCard,
            10,
            "p1",
            "p1:10",
        )],
    );
    gc.set_waiting(
        card.clone(),
        JoinCondition::All,
        vec![wfg_edge(
            b.clone(),
            WaitEdgeKind::AgentTargetedCard,
            11,
            "p1",
            "p1:11",
        )],
    );
    gc.set_waiting(
        b.clone(),
        JoinCondition::All,
        vec![wfg_edge(
            a.clone(),
            WaitEdgeKind::SiblingHandoff,
            12,
            "p1",
            "p1:12",
        )],
    );
    let resc = gc.analyze_deadlocks();
    assert_eq!(resc.deadlocked_nodes, BTreeSet::from([a, b, card]));
}

#[test]
fn sim_wfg_sink_nodes_have_zero_false_positives() {
    let a = WfgNode::agent("scope-s", "A");
    let b = WfgNode::agent("scope-s", "B");
    let c = WfgNode::agent("scope-s", "C");
    let d = WfgNode::agent("scope-s", "D");

    let human = WfgNode::Sink(SinkKind::HumanCard {
        card_id: CardId::from("card-owner-approval"),
    });
    let ext = WfgNode::Sink(SinkKind::ExternalEvent {
        source: "github".to_owned(),
        topic: "ci_green".to_owned(),
    });
    let timer = WfgNode::Sink(SinkKind::Timer {
        timer_id: "sched-nightly".to_owned(),
    });
    let bg = WfgNode::Sink(SinkKind::BackgroundTask {
        task_id: TaskId::from("task-cargo-build"),
    });

    let mut g = WaitForGraph::new();
    g.set_waiting(
        a.clone(),
        JoinCondition::All,
        vec![wfg_edge(
            human,
            WaitEdgeKind::AgentTargetedCard,
            1,
            "p1",
            "p1:1",
        )],
    );
    g.set_waiting(
        b.clone(),
        JoinCondition::All,
        vec![wfg_edge(ext, WaitEdgeKind::SiblingHandoff, 2, "p1", "p1:2")],
    );
    g.set_waiting(
        c.clone(),
        JoinCondition::All,
        vec![wfg_edge(
            timer,
            WaitEdgeKind::SiblingHandoff,
            3,
            "p1",
            "p1:3",
        )],
    );
    g.set_waiting(
        d.clone(),
        JoinCondition::All,
        vec![
            wfg_edge(bg, WaitEdgeKind::ExplicitChild, 4, "p1", "p1:4"),
            wfg_edge(a, WaitEdgeKind::ExplicitChild, 5, "p1", "p1:5"),
        ],
    );

    let analysis = g.analyze_deadlocks();
    assert!(!analysis.has_deadlock());
    assert!(analysis.deadlocked_nodes.is_empty());
}

#[test]
fn sim_wfg_f2_c5_counterexamples_and_mixed_quorum_2_of_3() {
    let a = WfgNode::agent("scope-q", "A");
    let b = WfgNode::agent("scope-q", "B");
    let c = WfgNode::agent("scope-q", "C");
    let d = WfgNode::agent("scope-q", "D");
    let e = WfgNode::agent("scope-q", "E");

    // Counterexample 1 (False-Positive trap for Tarjan SCC):
    // A -> Any(B, C), B -> All(A), C = Working => 0 deadlock!
    let mut ce1 = WaitForGraph::new();
    ce1.set_waiting(
        a.clone(),
        JoinCondition::any(),
        vec![
            wfg_edge(b.clone(), WaitEdgeKind::SiblingHandoff, 1, "p1", "p1:1"),
            wfg_edge(c.clone(), WaitEdgeKind::SiblingHandoff, 2, "p1", "p1:2"),
        ],
    );
    ce1.set_waiting(
        b.clone(),
        JoinCondition::All,
        vec![wfg_edge(
            a.clone(),
            WaitEdgeKind::SiblingHandoff,
            3,
            "p1",
            "p1:3",
        )],
    );
    ce1.set_active(c.clone());
    assert!(
        !ce1.analyze_deadlocks().has_deadlock(),
        "F2-C5 Counterexample 1 MUST report 0 deadlock"
    );

    // Counterexample 2 (False-Negative trap for Tarjan SCC):
    // A -> Any(B, C), B -> All(A), C -> All(D, E), D -> All(C), E = Working => exact {A, B, C, D}!
    let mut ce2 = WaitForGraph::new();
    ce2.set_waiting(
        a.clone(),
        JoinCondition::any(),
        vec![
            wfg_edge(b.clone(), WaitEdgeKind::SiblingHandoff, 1, "p1", "p1:1"),
            wfg_edge(c.clone(), WaitEdgeKind::SiblingHandoff, 2, "p1", "p1:2"),
        ],
    );
    ce2.set_waiting(
        b.clone(),
        JoinCondition::All,
        vec![wfg_edge(
            a.clone(),
            WaitEdgeKind::SiblingHandoff,
            3,
            "p1",
            "p1:3",
        )],
    );
    ce2.set_waiting(
        c.clone(),
        JoinCondition::All,
        vec![
            wfg_edge(d.clone(), WaitEdgeKind::ExplicitChild, 4, "p1", "p1:4"),
            wfg_edge(e.clone(), WaitEdgeKind::ExplicitChild, 5, "p1", "p1:5"),
        ],
    );
    ce2.set_waiting(
        d.clone(),
        JoinCondition::All,
        vec![wfg_edge(
            c.clone(),
            WaitEdgeKind::ParentChild,
            6,
            "p1",
            "p1:6",
        )],
    );
    ce2.set_active(e.clone());
    let ce2_res = ce2.analyze_deadlocks();
    assert_eq!(
        ce2_res.deadlocked_nodes,
        BTreeSet::from([a.clone(), b.clone(), c.clone(), d.clone()]),
        "F2-C5 Counterexample 2 MUST report exact deadlocked set {{A, B, C, D}}"
    );
    assert!(ce2_res.unblocked_nodes.contains(&e));

    // Mixed Quorum { needed: 2 } with 3 targets {X, Y, Z}:
    let x = WfgNode::agent("scope-q", "X");
    let y = WfgNode::agent("scope-q", "Y");
    let z = WfgNode::agent("scope-q", "Z");

    // Case 1: 1 cyclic waiter (X -> A), 2 live (Y, Z) => A unblocks via Y+Z, then X unblocks via A -> 0 deadlock!
    let mut q_safe = WaitForGraph::new();
    q_safe.set_waiting(
        a.clone(),
        JoinCondition::Quorum { needed: 2 },
        vec![
            wfg_edge(x.clone(), WaitEdgeKind::ExplicitChild, 1, "p1", "p1:1"),
            wfg_edge(y.clone(), WaitEdgeKind::ExplicitChild, 2, "p1", "p1:2"),
            wfg_edge(z.clone(), WaitEdgeKind::ExplicitChild, 3, "p1", "p1:3"),
        ],
    );
    q_safe.set_waiting(
        x.clone(),
        JoinCondition::All,
        vec![wfg_edge(
            a.clone(),
            WaitEdgeKind::SiblingHandoff,
            4,
            "p1",
            "p1:4",
        )],
    );
    q_safe.set_active(y.clone());
    q_safe.set_active(z.clone());
    assert!(
        !q_safe.analyze_deadlocks().has_deadlock(),
        "Quorum(2 of 3) with 2 live targets MUST be deadlock-free"
    );

    // Case 2: 2 cyclic waiters (X -> A, Y -> A), 1 live (Z) => A only gets 1 < 2 -> {A, X, Y} deadlocked!
    let mut q_dead = WaitForGraph::new();
    q_dead.set_waiting(
        a.clone(),
        JoinCondition::Quorum { needed: 2 },
        vec![
            wfg_edge(x.clone(), WaitEdgeKind::ExplicitChild, 1, "p1", "p1:1"),
            wfg_edge(y.clone(), WaitEdgeKind::ExplicitChild, 2, "p1", "p1:2"),
            wfg_edge(z.clone(), WaitEdgeKind::ExplicitChild, 3, "p1", "p1:3"),
        ],
    );
    q_dead.set_waiting(
        x.clone(),
        JoinCondition::All,
        vec![wfg_edge(
            a.clone(),
            WaitEdgeKind::SiblingHandoff,
            4,
            "p1",
            "p1:4",
        )],
    );
    q_dead.set_waiting(
        y.clone(),
        JoinCondition::All,
        vec![wfg_edge(
            a.clone(),
            WaitEdgeKind::SiblingHandoff,
            5,
            "p1",
            "p1:5",
        )],
    );
    q_dead.set_active(z.clone());
    let q_dead_res = q_dead.analyze_deadlocks();
    assert_eq!(
        q_dead_res.deadlocked_nodes,
        BTreeSet::from([a, x, y]),
        "Quorum(2 of 3) with 2 cyclic and 1 live target MUST detect {{A, X, Y}}"
    );
    assert!(q_dead_res.unblocked_nodes.contains(&z));
}

#[test]
fn sim_wfg_f2_c6_and_f2_c1_deterministic_victim_selection_lease_guard_and_author_op_id() {
    let seed = 0x5130_F2C1u64;
    let mut rng = ChaCha8Rng::seed_from_u64(seed);

    let parent = WfgNode::agent("scope-v", "coordinator");
    let worker_a = WfgNode::agent("scope-v", "worker-a");
    let worker_b = WfgNode::agent("scope-v", "worker-b");

    // Cycle: coordinator --(ExplicitChild, ts=50)--> worker-a
    //        worker-a    --(SiblingHandoff, ts=10)--> worker-b
    //        worker-b    --(AgentTargetedCard, ts=12)--> coordinator
    // Even though ExplicitChild has higher lamport_ts (50), SiblingHandoff/AgentTargetedCard MUST
    // be preferred, and between those two, highest (lamport_ts, origin_peer, op_id) wins ->
    // worker-b's AgentTargetedCard (ts=12)!
    let edge_specs = vec![
        (
            parent.clone(),
            wfg_edge(
                worker_a.clone(),
                WaitEdgeKind::ExplicitChild,
                50,
                "peer-z",
                "peer-z:50",
            ),
        ),
        (
            worker_a.clone(),
            wfg_edge(
                worker_b.clone(),
                WaitEdgeKind::SiblingHandoff,
                10,
                "peer-a",
                "peer-a:10",
            ),
        ),
        (
            worker_b.clone(),
            wfg_edge(
                parent.clone(),
                WaitEdgeKind::AgentTargetedCard,
                12,
                "peer-b",
                "peer-b:12",
            ),
        ),
    ];

    let mut expected_dedup_key: Option<String> = None;

    for trial in 0..16u64 {
        let mut shuffled = edge_specs.clone();
        shuffled.shuffle(&mut rng);

        let mut g = WaitForGraph::new();
        for (waiter, e) in shuffled {
            g.add_wait_edge(waiter, JoinCondition::All, e);
        }

        // F2-C6: non-lease holder MUST fail closed!
        let non_holder = LeaseAuthority {
            is_active_writer_lease_holder: false,
            author_peer: format!("peer-nonholder-{trial}"),
            author_seq: trial + 1,
        };
        assert_eq!(
            g.select_deadlock_victim(&non_holder),
            Err(VictimSelectionError::NotActiveWriterLeaseHolder),
            "seed={seed:#x} trial={trial}: non-lease holder MUST be refused (F2-C6)"
        );

        // Lease holder emits strictly unique author op_id ("{author_peer}:{author_seq}") +
        // deterministic payload dedup_key (F2-C1)!
        let peer_id = format!("peer-lease-{}", trial % 3);
        let seq = 100 + trial;
        let holder = LeaseAuthority {
            is_active_writer_lease_holder: true,
            author_peer: peer_id.clone(),
            author_seq: seq,
        };
        let decision = g
            .select_deadlock_victim(&holder)
            .expect("lease holder must select deterministic victim");

        assert_eq!(decision.victim_waiter, worker_b);
        assert_eq!(decision.victim_edge.kind, WaitEdgeKind::AgentTargetedCard);
        assert_eq!(decision.victim_edge.lamport_ts, 12);
        assert_eq!(
            decision.op_id,
            format!("{peer_id}:{seq}"),
            "F2-C1: op_id MUST be strictly unique per author"
        );
        assert!(
            !decision.op_id.starts_with("deadlock_break:"),
            "F2-C1: op_id MUST NEVER be a cross-peer deterministic string"
        );
        assert!(decision.dedup_key.starts_with("deadlock_break:"));

        if let Some(ref prev_dedup) = expected_dedup_key {
            assert_eq!(
                prev_dedup, &decision.dedup_key,
                "F2-C1: payload dedup_key MUST converge deterministically across peers/orders"
            );
        } else {
            expected_dedup_key = Some(decision.dedup_key.clone());
        }
    }

    // Tie-break check when two SiblingHandoff edges share lamport_ts: highest (origin_peer, op_id) wins!
    let mut tie_graph = WaitForGraph::new();
    tie_graph.set_waiting(
        worker_a.clone(),
        JoinCondition::All,
        vec![wfg_edge(
            worker_b.clone(),
            WaitEdgeKind::SiblingHandoff,
            20,
            "peer-alpha",
            "peer-alpha:20",
        )],
    );
    tie_graph.set_waiting(
        worker_b.clone(),
        JoinCondition::All,
        vec![wfg_edge(
            worker_a.clone(),
            WaitEdgeKind::SiblingHandoff,
            20,
            "peer-beta",
            "peer-beta:1",
        )],
    );
    let tie_dec = tie_graph
        .select_deadlock_victim(&LeaseAuthority {
            is_active_writer_lease_holder: true,
            author_peer: "peer-coord".to_owned(),
            author_seq: 7,
        })
        .unwrap();
    assert_eq!(tie_dec.victim_waiter, worker_b);
    assert_eq!(tie_dec.victim_edge.origin_peer, "peer-beta");
    assert_eq!(tie_dec.op_id, "peer-coord:7");
}

// ============================================================================
// 4. ADR 0015 Review Fix Round Regression Proofs (MUST-FIX 1..5)
// ============================================================================

#[test]
fn sim_wfg_must_fix_1_impossible_quorum_never_clamped_by_out_degree() {
    let a = WfgNode::agent("scope-mf1", "A");
    let live = WfgNode::agent("scope-mf1", "Live");

    // Quorum { needed: 0 } and All with 0 targets remain vacuously unblocked.
    let mut g_vacuous = WaitForGraph::new();
    g_vacuous.set_waiting(a.clone(), JoinCondition::Quorum { needed: 0 }, vec![]);
    assert!(!g_vacuous.analyze_deadlocks().has_deadlock());
    g_vacuous.set_waiting(a.clone(), JoinCondition::All, vec![]);
    assert!(!g_vacuous.analyze_deadlocks().has_deadlock());

    // Quorum { needed: 2 } with 0 targets MUST fail closed as deadlocked.
    let mut g_empty = WaitForGraph::new();
    assert!(
        g_empty
            .check_wait_admission(a.clone(), JoinCondition::Quorum { needed: 2 }, vec![])
            .is_err(),
        "Quorum(needed=2) with 0 targets MUST be rejected fail-closed"
    );
    g_empty.set_waiting(a.clone(), JoinCondition::Quorum { needed: 2 }, vec![]);
    let res_empty = g_empty.analyze_deadlocks();
    assert_eq!(res_empty.deadlocked_nodes, BTreeSet::from([a.clone()]));
    assert_eq!(
        g_empty.select_deadlock_victim(&LeaseAuthority {
            is_active_writer_lease_holder: true,
            author_peer: "peer-1".to_owned(),
            author_seq: 1,
        }),
        Err(VictimSelectionError::NoBreakableEdge)
    );

    // Quorum { needed: 2 } with 1 unique live target (even with 2 duplicate edges!) MUST fail closed.
    let mut g_dup = WaitForGraph::new();
    g_dup.set_active(live.clone());
    let dup_edges = vec![
        wfg_edge(live.clone(), WaitEdgeKind::ExplicitChild, 1, "p1", "p1:1"),
        wfg_edge(live.clone(), WaitEdgeKind::SiblingHandoff, 2, "p1", "p1:2"),
    ];
    assert!(
        g_dup
            .check_wait_admission(
                a.clone(),
                JoinCondition::Quorum { needed: 2 },
                dup_edges.clone(),
            )
            .is_err(),
        "Quorum(needed=2) with 2 duplicate edges to 1 live target MUST fail closed"
    );
    g_dup.set_waiting(a.clone(), JoinCondition::Quorum { needed: 2 }, dup_edges);
    let res_dup = g_dup.analyze_deadlocks();
    assert_eq!(res_dup.deadlocked_nodes, BTreeSet::from([a]));
    assert!(res_dup.unblocked_nodes.contains(&live));
}

#[test]
fn sim_wfg_must_fix_2_victim_selection_ignores_bystander_tail_edge_and_breaks_cycle() {
    let a = WfgNode::agent("scope-mf2", "A");
    let b = WfgNode::agent("scope-mf2", "B");
    let c = WfgNode::agent("scope-mf2", "C");
    let x = WfgNode::agent("scope-mf2", "X");

    // Cycle A <-> B (lamport_ts 1 & 2) plus bystander C waiting Quorum(2) on [A, B, X]
    // where C -> B has a MUCH higher lamport_ts = 999 and SiblingHandoff priority!
    let mut g = WaitForGraph::new();
    g.set_active(x.clone());
    g.set_waiting(
        a.clone(),
        JoinCondition::All,
        vec![wfg_edge(
            b.clone(),
            WaitEdgeKind::ExplicitChild,
            1,
            "p1",
            "p1:1",
        )],
    );
    g.set_waiting(
        b.clone(),
        JoinCondition::All,
        vec![wfg_edge(
            a.clone(),
            WaitEdgeKind::ExplicitChild,
            2,
            "p1",
            "p1:2",
        )],
    );
    g.set_waiting(
        c.clone(),
        JoinCondition::Quorum { needed: 2 },
        vec![
            wfg_edge(a.clone(), WaitEdgeKind::SiblingHandoff, 998, "p9", "p9:998"),
            wfg_edge(b.clone(), WaitEdgeKind::SiblingHandoff, 999, "p9", "p9:999"),
            wfg_edge(x.clone(), WaitEdgeKind::SiblingHandoff, 997, "p9", "p9:997"),
        ],
    );

    let analysis = g.analyze_deadlocks();
    assert_eq!(
        analysis.deadlocked_nodes,
        BTreeSet::from([a.clone(), b.clone(), c.clone()])
    );

    let decision = g
        .select_deadlock_victim(&LeaseAuthority {
            is_active_writer_lease_holder: true,
            author_peer: "peer-coord".to_owned(),
            author_seq: 11,
        })
        .expect("must select a cycle edge inside {A, B}");
    assert_ne!(
        decision.victim_waiter, c,
        "MUST-FIX 2: bystander tail edge C -> B must NEVER be chosen as victim"
    );
    assert_eq!(decision.victim_waiter, b);
    assert_eq!(decision.victim_edge.target, a);

    // Pure impossible-quorum chain without any directed cycle fails closed with NoBreakableEdge.
    let mut g_chain = WaitForGraph::new();
    g_chain.set_active(x.clone());
    g_chain.set_waiting(
        b.clone(),
        JoinCondition::Quorum { needed: 2 },
        vec![wfg_edge(x, WaitEdgeKind::ExplicitChild, 1, "p1", "p1:1")],
    );
    g_chain.set_waiting(
        c.clone(),
        JoinCondition::All,
        vec![wfg_edge(b, WaitEdgeKind::SiblingHandoff, 2, "p1", "p1:2")],
    );
    assert_eq!(
        g_chain.select_deadlock_victim(&LeaseAuthority {
            is_active_writer_lease_holder: true,
            author_peer: "peer-coord".to_owned(),
            author_seq: 12,
        }),
        Err(VictimSelectionError::NoBreakableEdge)
    );
}

#[test]
fn sim_loop_detector_must_fix_3_tree_wide_rewind_counting_and_stage3_consistency() {
    // Part A: Abandoned sibling branch BranchSummary MUST be counted by rebuild_from_tree
    // without double-counting active-branch summaries!
    let mut tree = SessionTree::new();
    tree.append(SessionEntry {
        id: EntryId::from("ent-0"),
        parent_id: None,
        ts_ms: 1_000,
        kind: EntryKind::SessionMeta(SessionMeta {
            session_id: SessionId::from("sess-mf3"),
            project_key: "epsilon".to_owned(),
            workspace_path: "/work/epsilon".to_owned(),
            title: None,
            model: ModelConfig::new("gemini-4-neon"),
            created_at_ms: 1_000,
            head_id: None,
            swarm_id: None,
            agent_name: Some("maker".to_owned()),
            is_reflector: false,
            direnv_mode: None,
        }),
        idempotency_key: None,
    })
    .unwrap();
    tree.append(SessionEntry {
        id: EntryId::from("ent-bad-1"),
        parent_id: Some(EntryId::from("ent-0")),
        ts_ms: 1_010,
        kind: EntryKind::UserMessage {
            text: "attempt 1".to_owned(),
            mode: PromptMode::default(),

            from: None,
            delegated_by: None,
        },
        idempotency_key: None,
    })
    .unwrap();
    // Rewind #1 back to ent-0 -> creates branch 1 (will later be abandoned)
    tree.append(SessionEntry {
        id: EntryId::from("ent-bs-1"),
        parent_id: Some(EntryId::from("ent-0")),
        ts_ms: 1_020,
        kind: EntryKind::BranchSummary {
            summary: "rewind 1".to_owned(),
            abandoned_head_id: EntryId::from("ent-bad-1"),
        },
        idempotency_key: None,
    })
    .unwrap();
    tree.append(SessionEntry {
        id: EntryId::from("ent-bad-2"),
        parent_id: Some(EntryId::from("ent-bs-1")),
        ts_ms: 1_030,
        kind: EntryKind::UserMessage {
            text: "attempt 2".to_owned(),
            mode: PromptMode::default(),

            from: None,
            delegated_by: None,
        },
        idempotency_key: None,
    })
    .unwrap();
    // Rewind #2 back to ent-0 -> ent-bs-1 is now on an abandoned sibling branch, while ent-bs-2 is on active_branch!
    tree.append(SessionEntry {
        id: EntryId::from("ent-bs-2"),
        parent_id: Some(EntryId::from("ent-0")),
        ts_ms: 1_040,
        kind: EntryKind::BranchSummary {
            summary: "rewind 2".to_owned(),
            abandoned_head_id: EntryId::from("ent-bad-2"),
        },
        idempotency_key: None,
    })
    .unwrap();

    let mut cfg = enforce_config(WorkspaceMode::Inherit);
    cfg.max_rewinds_per_checkpoint = 2;
    let mut rebuilt = LoopDetector::rebuild_from_tree(cfg, &tree).expect("rebuild_from_tree");
    assert_eq!(
        rebuilt.rewinds_for_checkpoint(&EntryId::from("ent-0")),
        2,
        "MUST-FIX 3: rebuild_from_tree MUST count sibling-branch BranchSummary entries without double-counting"
    );
    assert_eq!(rebuilt.total_session_rewinds(), 2);

    // Since budget (2/2) is already exhausted across the tree, next loop episode skips Stage 3 -> Stage 4!
    let sleep_obs = bash_turn(
        "sleep 10 && epsilon swarm status",
        "",
        Some(0),
        false,
        None,
        None,
    );
    let _ = rebuilt.observe_turn(&sleep_obs); // streak 1
    let s1 = rebuilt.observe_turn(&sleep_obs); // Stage 1
    assert_eq!(s1.stage, InterventionStage::SoftNudge);
    let s2 = rebuilt.observe_turn(&sleep_obs); // Stage 2
    assert_eq!(s2.stage, InterventionStage::HypothesisReset);
    let s4 = rebuilt.observe_turn(&sleep_obs); // skips Stage 3 -> Stage 4!
    assert_eq!(s4.stage, InterventionStage::EscalateAndHalt);
    assert!(matches!(
        s4.action,
        InterventionAction::EscalateAndHalt { .. }
    ));

    // Part B: Stage 3 stage/action consistency when k_stage4_turns > 1 (never double-consumes rewind
    // and never emits EscalateAndHalt while stage == CheckpointRewind!).
    let mut hold_cfg = enforce_config(WorkspaceMode::Inherit);
    hold_cfg.k_stage4_turns = 2;
    hold_cfg.max_rewinds_per_checkpoint = 1;
    let mut hold = LoopDetector::new(hold_cfg);
    hold.record_checkpoint(EntryId::from("ent-ckpt-hold"));

    let _ = hold.observe_turn(&sleep_obs); // streak 1
    let _ = hold.observe_turn(&sleep_obs); // Stage 1
    let _ = hold.observe_turn(&sleep_obs); // Stage 2

    // Entering Stage 3: consumes rewind once (1/1) and emits CheckpointRewind.
    let enter_s3 = hold.observe_turn(&sleep_obs);
    assert_eq!(enter_s3.stage, InterventionStage::CheckpointRewind);
    assert!(matches!(
        enter_s3.action,
        InterventionAction::CheckpointRewind {
            rewind_attempt: 1,
            max_rewinds: 1,
            ..
        }
    ));
    assert_eq!(
        hold.rewinds_for_checkpoint(&EntryId::from("ent-ckpt-hold")),
        1
    );

    // Holding in Stage 3 for turn 2 of k_stage4_turns=2: stage == CheckpointRewind, action == None,
    // rewind count STILL 1 (NOT double-consumed, NOT mismatched EscalateAndHalt)!
    let stay_s3 = hold.observe_turn(&sleep_obs);
    assert_eq!(stay_s3.stage, InterventionStage::CheckpointRewind);
    assert_eq!(stay_s3.action, InterventionAction::None);
    assert_eq!(
        hold.rewinds_for_checkpoint(&EntryId::from("ent-ckpt-hold")),
        1
    );

    // Turn 3 in Stage 3 reaches k_stage4_turns=2 -> transitions cleanly to Stage 4 EscalateAndHalt!
    let enter_s4 = hold.observe_turn(&sleep_obs);
    assert_eq!(enter_s4.stage, InterventionStage::EscalateAndHalt);
    assert!(matches!(
        enter_s4.action,
        InterventionAction::EscalateAndHalt { .. }
    ));
}

#[test]
fn sim_loop_detector_must_fix_4_composed_pipeline_pagination_has_zero_s5_fp() {
    // Verify exact range composition for `tail -n +K file | head -n N`
    assert_eq!(
        parse_read_intent("tail -n +1 src/big.rs | head -n 100")
            .unwrap()
            .range,
        Some((1, 100))
    );
    assert_eq!(
        parse_read_intent("tail -n +101 src/big.rs | head -n 100")
            .unwrap()
            .range,
        Some((101, 200))
    );
    assert_eq!(
        parse_read_intent("tail -n +201 src/big.rs | head -n 100")
            .unwrap()
            .range,
        Some((201, 300))
    );

    // Verify exact range composition for `head -n M file | tail -n N`
    assert_eq!(
        parse_read_intent("head -n 200 src/big.rs | tail -n 100")
            .unwrap()
            .range,
        Some((101, 200))
    );
    assert_eq!(
        parse_read_intent("head -n 300 src/big.rs | tail -n 100")
            .unwrap()
            .range,
        Some((201, 300))
    );
    assert_eq!(
        parse_read_intent("head -n 400 src/big.rs | tail -n 100")
            .unwrap()
            .range,
        Some((301, 400))
    );

    // 5 consecutive `tail -n +K | head -n 100` paginated reads -> 0 S5 false positives!
    let mut det_tail_head = LoopDetector::new(enforce_config(WorkspaceMode::Inherit));
    for page in 0..5u64 {
        let start = page * 100 + 1;
        let eval = det_tail_head.observe_turn(&bash_turn(
            &format!("tail -n +{start} src/big.rs | head -n 100"),
            "lines",
            Some(0),
            false,
            None,
            None,
        ));
        assert!(
            eval.triggered_signal.is_none(),
            "tail -n +{start} | head -n 100 page {page} must NEVER false-trigger S5"
        );
    }

    // 4 consecutive `head -n M | tail -n 100` paginated reads -> 0 S5 false positives!
    let mut det_head_tail = LoopDetector::new(enforce_config(WorkspaceMode::Inherit));
    for end in [100u64, 200, 300, 400] {
        let eval = det_head_tail.observe_turn(&bash_turn(
            &format!("head -n {end} src/big.rs | tail -n 100"),
            "lines",
            Some(0),
            false,
            None,
            None,
        ));
        assert!(
            eval.triggered_signal.is_none(),
            "head -n {end} | tail -n 100 must NEVER false-trigger S5"
        );
    }

    // Sanity: repeating the EXACT same composed slice 3x STILL triggers S5!
    let mut det_repeat = LoopDetector::new(enforce_config(WorkspaceMode::Inherit));
    let _ = det_repeat.observe_turn(&bash_turn(
        "tail -n +101 src/big.rs | head -n 100",
        "",
        Some(0),
        false,
        None,
        None,
    ));
    let _ = det_repeat.observe_turn(&bash_turn(
        "tail -n +101 src/big.rs | head -n 100",
        "",
        Some(0),
        false,
        None,
        None,
    ));
    let eval_rep = det_repeat.observe_turn(&bash_turn(
        "head -n 200 src/big.rs | tail -n 100",
        "",
        Some(0),
        false,
        None,
        None,
    ));
    assert_eq!(
        eval_rep.triggered_signal,
        Some(LoopSignalKind::ReadOrScrollSpin)
    );
}

#[test]
fn sim_loop_detector_must_fix_5_compound_echo_commands_never_false_trigger_s6() {
    let mut detector = LoopDetector::new(enforce_config(WorkspaceMode::Inherit));

    let compound_cmds = [
        r#"echo "=== status ===" && git status"#,
        r#"echo "step 2"; cargo check"#,
        "echo \"step 3\"\ngit diff --stat",
        r#"echo "$(git rev-parse HEAD)""#,
        "echo `git branch --show-current`",
    ];
    for cmd in compound_cmds {
        let eval = detector.observe_turn(&bash_turn(cmd, "ok", Some(0), false, None, None));
        assert!(
            eval.triggered_signal.is_none(),
            "MUST-FIX 5: compound command `{cmd}` must NEVER false-trigger S6"
        );
        assert_eq!(eval.stage, InterventionStage::Observing);
    }

    // Plain pure no-op turns STILL trigger S6 at k_s6_streak = 3!
    let mut pure_noop = LoopDetector::new(enforce_config(WorkspaceMode::Inherit));
    assert!(
        pure_noop
            .observe_turn(&bash_turn(
                r#"echo "just chatting; still noop""#,
                "ok",
                Some(0),
                false,
                None,
                None
            ))
            .triggered_signal
            .is_none()
    );
    assert!(
        pure_noop
            .observe_turn(&bash_turn("true", "", Some(0), false, None, None))
            .triggered_signal
            .is_none()
    );
    let eval_s6 = pure_noop.observe_turn(&bash_turn(":", "", Some(0), false, None, None));
    assert_eq!(
        eval_s6.triggered_signal,
        Some(LoopSignalKind::NoOpTurnStreak)
    );
}
