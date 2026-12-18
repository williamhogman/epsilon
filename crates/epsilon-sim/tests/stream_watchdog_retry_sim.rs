//! Seeded `epsilon-sim` proofs for Slice S1.2 (Proposed ADR 0025 / ADR 0026):
//! - Adaptive 9-phase model stream watchdog (0 false aborts on healthy long turns,
//!   100% deterministic detection on wire-silence blackholes & comment-only heartbeat loops).
//! - Single-layer deterministic equal-jitter retry engine (`PR-01`, `PR-07`).
//! - 4-phase side-effect commit-boundary safety (iteration-2 retry has 0 duplicate tool
//!   executions; dropped stream with partial tool calls has 0 partial tool executions).

use std::sync::Arc;

use epsilon_core::{
    AgentLoop, AgentLoopConfig, AgentRuntimeDeps, BashRunResult, Clock, CoreError,
    ModelStreamEvent, RetryConfig, RetryDecision, RetryEngine, RetryFaultClass,
    SideEffectCommitPhase, StreamWatchdog, StreamWatchdogConfig, StreamWatchdogDecision,
    TurnRunSummary, WatchdogEnforcement, WorkspaceFs, classify_provider_error,
};
use epsilon_proto::{
    CoreTool, EntryKind, ModelConfig, PromptMode, ProviderErrorMeta, SessionId,
    StreamWatchdogPhase, ThinkingLevel, TokenUsage, ToolCall,
};
use epsilon_sim::{
    FakeFs, FakeModelClient, FakeProcessRunner, ScriptedBashOutcome, SeededRng, VirtualClock,
};
use serde_json::json;

fn enforce_watchdog_config() -> StreamWatchdogConfig {
    StreamWatchdogConfig::default().with_enforcement(WatchdogEnforcement::Enforce)
}

#[test]
fn zero_false_aborts_on_20_minute_streaming_thinking_with_periodic_progress() {
    let clock = VirtualClock::new(10_000);
    let cfg = enforce_watchdog_config();
    let mut wd = StreamWatchdog::new(cfg.clone(), 50_000, ThinkingLevel::Max, clock.now_ms());

    wd.begin_connecting(clock.now_ms());
    clock.advance(200);
    wd.on_connected(clock.now_ms());
    clock.advance(5_000);
    wd.on_stream_event(
        &ModelStreamEvent::ThoughtDelta {
            text: "Deep reasoning start.".to_owned(),
            thought_signature: Some("sig-start".to_owned()),
        },
        clock.now_ms(),
    );

    // Simulate a 20-minute (1,200,000 ms) StreamingThinking turn with wire progress every 30s.
    let mut slow_active_warns = 0u64;
    let total_steps = 40; // 40 * 30s = 20 minutes
    for step in 0..total_steps {
        clock.advance(30_000);
        // Evaluate right before the next chunk arrives (wire idle = 30s < 90s think_wire_idle_ms).
        let decision = wd.evaluate(clock.now_ms());
        assert!(
            !decision.should_abort(),
            "20-minute healthy StreamingThinking must NEVER abort at step {step}: {decision:?}"
        );
        if matches!(
            decision,
            StreamWatchdogDecision::SlowActiveWarn {
                phase: StreamWatchdogPhase::StreamingThinking,
                ..
            }
        ) {
            slow_active_warns += 1;
        }
        assert!(
            !matches!(decision, StreamWatchdogDecision::StallDetected { .. }),
            "healthy thinking must NEVER emit StallDetected: {decision:?}"
        );

        // Alternate between ThoughtDelta and buffered non-comment StreamProgress.
        let ev = if step % 2 == 0 {
            ModelStreamEvent::ThoughtDelta {
                text: format!("thought-chunk-{step}"),
                thought_signature: None,
            }
        } else {
            ModelStreamEvent::StreamProgress {
                phase: StreamWatchdogPhase::StreamingThinking,
                wire_bytes_received: (step as u64 + 1) * 512,
                is_comment_only: false,
            }
        };
        wd.on_stream_event(&ev, clock.now_ms());
    }

    assert!(
        slow_active_warns > 0,
        "20-minute StreamingThinking must emit advisory SlowActiveWarn without aborting"
    );

    wd.on_stream_event(
        &ModelStreamEvent::TextDelta {
            text: "Final answer.".to_owned(),
            thought_signature: None,
        },
        clock.now_ms(),
    );
    wd.on_stream_event(
        &ModelStreamEvent::Done {
            usage: None,
            finish_reason: Some("STOP".to_owned()),
        },
        clock.now_ms(),
    );
    let telemetry = wd.finish_telemetry(
        clock.now_ms(),
        "gemini",
        "gemini-4-neon",
        20_000,
        Some("h2".to_owned()),
        "completed",
        None,
    );
    assert_eq!(telemetry.shadow_stall_count, 0);
    assert_eq!(telemetry.slow_active_warnings, slow_active_warns);
}

#[test]
fn zero_false_aborts_on_400k_token_ttft_50kib_tool_args_and_server_tool() {
    let clock = VirtualClock::new(1_000);
    let cfg = enforce_watchdog_config();

    // 1. 400k-token prompt TTFT scaling with ThinkingLevel::XHigh.
    // Expected budget: 60s + 4 * 45s + 60s = 300s (300,000 ms).
    let mut wd = StreamWatchdog::new(cfg.clone(), 400_000, ThinkingLevel::XHigh, clock.now_ms());
    assert_eq!(wd.ttft_budget_ms(), 300_000);
    wd.begin_connecting(clock.now_ms());
    clock.advance(500);
    wd.on_connected(clock.now_ms());

    // Prefill takes 260s (> 105s small-prompt TTFT, < 300s scaled 400k TTFT) -> MUST stay Healthy!
    clock.advance(260_000);
    assert_eq!(wd.evaluate(clock.now_ms()), StreamWatchdogDecision::Healthy);

    // 2. ServerToolInProgress (web_search_call / code_execution) waits 90s (> 45s content_idle, < 120s server_tool_idle).
    wd.on_stream_event(
        &ModelStreamEvent::StreamProgress {
            phase: StreamWatchdogPhase::ServerToolInProgress,
            wire_bytes_received: 256,
            is_comment_only: false,
        },
        clock.now_ms(),
    );
    clock.advance(90_000);
    assert_eq!(wd.evaluate(clock.now_ms()), StreamWatchdogDecision::Healthy);

    // 3. 50 KiB buffered StreamingToolCallArgs emitting StreamProgress every 1 KiB every 3s (150s total).
    for kb in 1u64..=50 {
        clock.advance(3_000);
        wd.on_stream_event(
            &ModelStreamEvent::StreamProgress {
                phase: StreamWatchdogPhase::StreamingToolCallArgs,
                wire_bytes_received: 256 + kb * 1024,
                is_comment_only: false,
            },
            clock.now_ms(),
        );
        assert_eq!(
            wd.evaluate(clock.now_ms()),
            StreamWatchdogDecision::Healthy,
            "50 KiB buffered StreamingToolCallArgs must NEVER false-abort at {kb} KiB"
        );
    }
    assert!(wd.wire_bytes_received() >= 50 * 1024);
}

#[test]
fn deterministic_blackhole_detection_across_every_active_phase() {
    let phases = [
        StreamWatchdogPhase::Connecting,
        StreamWatchdogPhase::AwaitingFirstByte,
        StreamWatchdogPhase::ServerToolInProgress,
        StreamWatchdogPhase::StreamingThinking,
        StreamWatchdogPhase::StreamingContent,
        StreamWatchdogPhase::StreamingToolCallArgs,
        StreamWatchdogPhase::AwaitingDone,
        StreamWatchdogPhase::PersistentPolling,
    ];

    for enforcement in [WatchdogEnforcement::Observe, WatchdogEnforcement::Enforce] {
        let cfg = StreamWatchdogConfig::default().with_enforcement(enforcement);
        for phase in phases {
            let clock = VirtualClock::new(50_000);
            let mut wd =
                StreamWatchdog::new(cfg.clone(), 100_000, ThinkingLevel::High, clock.now_ms());
            wd.enter_phase(phase, clock.now_ms());
            let budget = wd
                .phase_budget_ms(phase)
                .expect("every non-idle phase has a budget");

            // 1 ms before budget -> NOT stalled.
            clock.advance(budget - 1);
            let before = wd.evaluate(clock.now_ms());
            assert!(
                !matches!(before, StreamWatchdogDecision::StallDetected { .. }),
                "phase {phase:?} must not stall 1ms before budget"
            );

            // Exactly at budget -> deterministically StallDetected.
            clock.advance(1);
            let at_budget = wd.evaluate(clock.now_ms());
            let expected_abort = enforcement == WatchdogEnforcement::Enforce;
            assert_eq!(
                at_budget,
                StreamWatchdogDecision::StallDetected {
                    phase,
                    idle_ms: budget,
                    comment_only_ms: 0,
                    would_abort: expected_abort,
                },
                "phase {phase:?} must deterministically stall at exact budget ({enforcement:?})"
            );
            assert_eq!(at_budget.should_abort(), expected_abort);
        }
    }
}

#[test]
fn comment_only_sse_heartbeat_loop_over_dead_backend_caught_by_comment_only_cap() {
    let clock = VirtualClock::new(1_000);
    let cfg = enforce_watchdog_config();
    let mut wd = StreamWatchdog::new(cfg.clone(), 10_000, ThinkingLevel::High, clock.now_ms());

    wd.begin_connecting(clock.now_ms());
    wd.on_connected(clock.now_ms());
    wd.on_stream_event(
        &ModelStreamEvent::TextDelta {
            text: "Starting...".to_owned(),
            thought_signature: None,
        },
        clock.now_ms(),
    );
    assert_eq!(wd.phase(), StreamWatchdogPhase::StreamingContent);

    // Proxy sends `: keep-alive` every 5s forever while upstream backend is deadlocked.
    // Wire silence never exceeds 5s (< 45s content_idle_ms), so short wire-idle never triggers,
    // but at `comment_only_cap_ms` (120s) the watchdog catches the dead backend deterministically!
    let mut detected_at_ms = None;
    let mut bytes = 64u64;
    for step in 1u64..=30 {
        clock.advance(5_000);
        bytes += 13;
        wd.on_stream_event(
            &ModelStreamEvent::StreamProgress {
                phase: StreamWatchdogPhase::StreamingContent,
                wire_bytes_received: bytes,
                is_comment_only: true,
            },
            clock.now_ms(),
        );
        let decision = wd.evaluate(clock.now_ms());
        let elapsed = step * 5_000;
        if elapsed < cfg.comment_only_cap_ms {
            assert_eq!(
                decision,
                StreamWatchdogDecision::Healthy,
                "comments must keep stream alive before comment_only_cap_ms (at {elapsed}ms)"
            );
        } else {
            assert!(
                matches!(
                    decision,
                    StreamWatchdogDecision::StallDetected {
                        phase: StreamWatchdogPhase::StreamingContent,
                        idle_ms: 0,
                        comment_only_ms,
                        would_abort: true,
                    } if comment_only_ms >= cfg.comment_only_cap_ms
                ),
                "comment-only loop must be caught at {elapsed}ms, got {decision:?}"
            );
            detected_at_ms = Some(elapsed);
            break;
        }
    }
    assert_eq!(detected_at_ms, Some(cfg.comment_only_cap_ms));
}

#[test]
fn equal_jitter_replay_is_deterministic_retry_after_clamped_and_single_layer_only() {
    let cfg = RetryConfig {
        max_retries: 3,
        base_backoff_ms: 1_000,
        max_backoff_ms: 30_000,
        inline_retry_max_ms: 10_000,
        total_retry_wall_cap_ms: 120_000,
        respect_retry_after: true,
    };

    let run_once = |seed: u64| -> Vec<RetryDecision> {
        let rng = SeededRng::new(seed);
        let mut engine = RetryEngine::new(cfg.clone());
        let meta = ProviderErrorMeta {
            provider: "gemini".to_owned(),
            http_status: Some(503),
            stream_phase: Some(StreamWatchdogPhase::AwaitingFirstByte),
            ..ProviderErrorMeta::default()
        };
        let mut out = Vec::new();
        // 4 consecutive failures: 3 retries + 1 Exhausted (single layer = 4 total attempts, NOT 4x4=16!).
        for _ in 0..4 {
            out.push(engine.evaluate(
                &meta,
                "Gemini API server error (HTTP 503): overloaded",
                SideEffectCommitPhase::PurePreTool,
                &rng,
            ));
        }
        out
    };

    let seq_a = run_once(0xDEAD_BEEF_CAFE_1234);
    let seq_b = run_once(0xDEAD_BEEF_CAFE_1234);
    assert_eq!(
        seq_a, seq_b,
        "PR-01: identical SeededRng seeds must produce identical retry schedules"
    );
    assert!(matches!(
        seq_a[0],
        RetryDecision::RetryInline {
            delay_ms: 500..=1_000,
            attempt: 1,
            clear_partial_draft: false,
        }
    ));
    assert!(matches!(
        seq_a[1],
        RetryDecision::RetryInline {
            delay_ms: 1_000..=2_000,
            attempt: 2,
            clear_partial_draft: false,
        }
    ));
    assert!(matches!(
        seq_a[2],
        RetryDecision::RetryInline {
            delay_ms: 2_000..=4_000,
            attempt: 3,
            clear_partial_draft: false,
        }
    ));
    assert!(matches!(seq_a[3], RetryDecision::Exhausted { .. }));

    // Verify Retry-After is respected verbatim when <= max_backoff_ms and clamped when > max_backoff_ms.
    let rng = SeededRng::new(99);
    let mut ra_engine = RetryEngine::new(cfg.clone());
    let ra_clamped = ProviderErrorMeta {
        provider: "openai".to_owned(),
        http_status: Some(429),
        retry_after_ms: Some(120_000),
        ..ProviderErrorMeta::default()
    };
    assert_eq!(
        ra_engine.evaluate(
            &ra_clamped,
            "rate limited",
            SideEffectCommitPhase::PurePreTool,
            &rng
        ),
        RetryDecision::RetryDeferred {
            delay_ms: 30_000,
            attempt: 1,
        }
    );

    let ra_short = ProviderErrorMeta {
        provider: "openai".to_owned(),
        http_status: Some(429),
        retry_after_ms: Some(7_500),
        ..ProviderErrorMeta::default()
    };
    assert_eq!(
        ra_engine.evaluate(
            &ra_short,
            "rate limited",
            SideEffectCommitPhase::PurePreTool,
            &rng
        ),
        RetryDecision::RetryInline {
            delay_ms: 7_500,
            attempt: 2,
            clear_partial_draft: false,
        }
    );

    // Non-retryable 401/400/context-length fail fast with 0 retries.
    for (status, msg, expected_class) in [
        (401, "invalid api key", RetryFaultClass::AuthFailed),
        (
            400,
            "maximum context length exceeded",
            RetryFaultClass::ContextLengthExceeded,
        ),
        (400, "malformed json", RetryFaultClass::BadRequest),
        (404, "model not found", RetryFaultClass::ModelNotFound),
    ] {
        let meta = ProviderErrorMeta {
            provider: "openai".to_owned(),
            http_status: Some(status),
            ..ProviderErrorMeta::default()
        };
        assert_eq!(classify_provider_error(&meta, msg), expected_class);
        assert!(matches!(
            RetryEngine::decide(
                &cfg,
                0,
                0,
                &meta,
                msg,
                SideEffectCommitPhase::PurePreTool,
                &rng
            ),
            RetryDecision::NonRetryable { .. }
        ));
    }
}

async fn run_iteration2_retry_scenario(seed: u64) -> (String, usize, TurnRunSummary) {
    let clock = Arc::new(VirtualClock::new(1_700_000_000_000));
    let rng = Arc::new(SeededRng::new(seed));
    let fs = Arc::new(FakeFs::new());
    let process = Arc::new(FakeProcessRunner::new());
    let model = Arc::new(FakeModelClient::new());

    let deps = AgentRuntimeDeps {
        clock: clock.clone(),
        rng: rng.clone(),
        fs: fs.clone(),
        process: process.clone(),
        model: model.clone(),
    };
    let mut loop_cfg = AgentLoopConfig::new(
        "/sessions/iter2-retry.jsonl",
        "/work/repo",
        "/logs",
        "/tmp/epsilon.sock",
    );
    loop_cfg.system_instruction = Some("deterministic test".to_owned());

    let mut agent = AgentLoop::create(
        deps,
        loop_cfg,
        Some(SessionId::from("sess-iter2-retry")),
        "epsilon",
        ModelConfig::new("gemini-4-neon"),
        None,
    )
    .await
    .expect("create agent");

    // Script 1 bash execution for iteration 1.
    process.push_outcome(ScriptedBashOutcome {
        chunks: Vec::new(),
        result: BashRunResult {
            exit_code: Some(0),
            tail_output: "step1-ok\n".to_owned(),
            truncated: false,
            spilled_log_path: None,
            backgrounded_task: None,
            cancelled: false,
            direnv_notice: None,
        },
    });

    // Iteration 1: model emits ToolCall(bash "echo step1") + Usage + Done.
    let iter1_usage = TokenUsage {
        prompt_tokens: 100,
        cached_tokens: 0,
        thought_tokens: 10,
        output_tokens: 20,
        total_tokens: 130,
    };
    model.push_turn(vec![
        Ok(ModelStreamEvent::ToolCall(ToolCall {
            id: "call_step1".to_owned(),
            tool: CoreTool::Bash,
            arguments: json!({ "command": "echo step1" }),
            thought_signature: None,
        })),
        Ok(ModelStreamEvent::Usage(iter1_usage)),
        Ok(ModelStreamEvent::Done {
            usage: Some(iter1_usage),
            finish_reason: Some("STOP".to_owned()),
        }),
    ]);

    // Iteration 2 (attempt 1): emits partial text, then drops stream prematurely (truncated EOF).
    model.push_turn(vec![
        Ok(ModelStreamEvent::TextDelta {
            text: "partial ghost text ".to_owned(),
            thought_signature: None,
        }),
        Err(CoreError::Model(
            "Gemini SSE stream ended prematurely without a finishReason (truncated stream)"
                .to_owned(),
        )),
    ]);

    // Iteration 2 (attempt 2): succeeds cleanly!
    let iter2_usage = TokenUsage {
        prompt_tokens: 160,
        cached_tokens: 100,
        thought_tokens: 5,
        output_tokens: 15,
        total_tokens: 180,
    };
    model.push_turn(vec![
        Ok(ModelStreamEvent::TextDelta {
            text: "step1 verified and complete.".to_owned(),
            thought_signature: None,
        }),
        Ok(ModelStreamEvent::Usage(iter2_usage)),
        Ok(ModelStreamEvent::Done {
            usage: Some(iter2_usage),
            finish_reason: Some("STOP".to_owned()),
        }),
    ]);

    let mut summary = TurnRunSummary::default();
    let err = agent
        .submit_prompt_into("run step1", PromptMode::Normal, &mut summary)
        .await
        .expect_err("iteration 2 attempt 1 must fail on truncated EOF");

    // Iteration 1 tool already ran once and committed to JSONL.
    assert_eq!(process.invocations().len(), 1);
    assert_eq!(summary.model_turns, 1);
    assert_eq!(summary.total_usage, iter1_usage);

    // RetryEngine evaluates under CommittedPrevToolOnly (iteration 1 committed, iteration 2 failed pre-commit).
    let mut retry_engine = RetryEngine::new(RetryConfig::default());
    let meta = ProviderErrorMeta {
        provider: "gemini".to_owned(),
        stream_phase: Some(StreamWatchdogPhase::StreamingContent),
        wire_bytes_received: 128,
        partial_output_emitted: true,
        ..ProviderErrorMeta::default()
    };
    let decision = retry_engine.evaluate(
        &meta,
        &err.to_string(),
        SideEffectCommitPhase::CommittedPrevToolOnly,
        rng.as_ref(),
    );
    match decision {
        RetryDecision::RetryInline {
            delay_ms,
            attempt: 1,
            clear_partial_draft: true,
        } => {
            clock.advance(delay_ms);
        }
        other => panic!("expected RetryInline(clear_partial_draft=true), got {other:?}"),
    }

    // Retry ONLY iteration 2 via run_pending_into(&mut summary).
    agent
        .run_pending_into(&mut summary)
        .await
        .expect("iteration 2 retry succeeds");

    // Strictly 0 duplicate executions of iteration-1 bash tool!
    let exec_count = process.invocations().len();
    assert_eq!(exec_count, 1);
    assert_eq!(summary.model_turns, 2);
    assert_eq!(summary.total_usage, iter1_usage.saturating_add(iter2_usage));

    let jsonl = fs
        .read_to_string("/sessions/iter2-retry.jsonl")
        .await
        .expect("read jsonl");
    // Verify ghost partial text was NEVER persisted to JSONL.
    assert!(!jsonl.contains("partial ghost text"));
    assert!(jsonl.contains("step1 verified and complete."));

    (jsonl, exec_count, summary)
}

#[tokio::test]
async fn iteration2_retry_executes_iteration1_tool_zero_duplicate_times_and_replays_identically() {
    let (jsonl_1, execs_1, sum_1) = run_iteration2_retry_scenario(0x1234_5678_9ABC_DEF0).await;
    let (jsonl_2, execs_2, sum_2) = run_iteration2_retry_scenario(0x1234_5678_9ABC_DEF0).await;

    assert_eq!(execs_1, 1);
    assert_eq!(execs_2, 1);
    assert_eq!(sum_1, sum_2);
    assert_eq!(
        jsonl_1, jsonl_2,
        "PR-01: two seeded runs of iteration-2 retry must yield byte-identical JSONL"
    );
}

#[tokio::test]
async fn dropped_stream_with_partial_tool_call_batch_executes_zero_tools_and_clears_draft() {
    let clock = Arc::new(VirtualClock::new(2_000_000_000));
    let rng = Arc::new(SeededRng::new(777));
    let fs = Arc::new(FakeFs::new());
    let process = Arc::new(FakeProcessRunner::new());
    let model = Arc::new(FakeModelClient::new());

    let deps = AgentRuntimeDeps {
        clock: clock.clone(),
        rng: rng.clone(),
        fs: fs.clone(),
        process: process.clone(),
        model: model.clone(),
    };
    let loop_cfg = AgentLoopConfig::new(
        "/sessions/partial-batch.jsonl",
        "/work/repo",
        "/logs",
        "/tmp/epsilon.sock",
    );
    let mut agent = AgentLoop::create(
        deps,
        loop_cfg,
        Some(SessionId::from("sess-partial-batch")),
        "epsilon",
        ModelConfig::new("gpt-6.3-astra"),
        None,
    )
    .await
    .expect("create agent");

    // Stream emits text + ToolCall #1 + buffered progress for ToolCall #2, then drops before Done!
    model.push_turn(vec![
        Ok(ModelStreamEvent::TextDelta {
            text: "Running two mutations...".to_owned(),
            thought_signature: None,
        }),
        Ok(ModelStreamEvent::ToolCall(ToolCall {
            id: "call_mut_1".to_owned(),
            tool: CoreTool::Bash,
            arguments: json!({ "command": "rm -rf /tmp/should-never-run" }),
            thought_signature: None,
        })),
        Ok(ModelStreamEvent::StreamProgress {
            phase: StreamWatchdogPhase::StreamingToolCallArgs,
            wire_bytes_received: 2048,
            is_comment_only: false,
        }),
        Err(CoreError::Model(
            "OpenAI SSE stream ended with incomplete function call 'bash' (slot call_mut_2)"
                .to_owned(),
        )),
    ]);

    let mut summary = TurnRunSummary::default();
    let err = agent
        .submit_prompt_into("apply batch", PromptMode::Normal, &mut summary)
        .await
        .expect_err("dropped stream mid-tool-call batch must fail closed");

    // PR-07: ZERO partial tool calls executed and ZERO half-finished AssistantTurn committed!
    assert_eq!(
        process.invocations().len(),
        0,
        "partial tool calls from an unterminated stream must NEVER execute"
    );
    let assistant_turns = agent
        .tree()
        .active_branch()
        .expect("active branch")
        .into_iter()
        .filter(|e| matches!(e.kind, EntryKind::AssistantTurn { .. }))
        .count();
    assert_eq!(
        assistant_turns, 0,
        "half-finished AssistantTurn must NEVER be committed to JSONL"
    );

    let meta = ProviderErrorMeta {
        provider: "openai".to_owned(),
        stream_phase: Some(StreamWatchdogPhase::StreamingToolCallArgs),
        wire_bytes_received: 2048,
        partial_output_emitted: true,
        ..ProviderErrorMeta::default()
    };

    // When retrying pre-execution dropped stream (`PurePreTool`), `clear_partial_draft` MUST be true!
    let mut pre_tool_engine = RetryEngine::new(RetryConfig::default());
    let pre_decision = pre_tool_engine.evaluate(
        &meta,
        &err.to_string(),
        SideEffectCommitPhase::PurePreTool,
        rng.as_ref(),
    );
    assert!(
        matches!(
            pre_decision,
            RetryDecision::RetryInline {
                attempt: 1,
                clear_partial_draft: true,
                ..
            }
        ),
        "dropped partial draft must set clear_partial_draft: true, got {pre_decision:?}"
    );

    // MidToolBatch and PostMutatingTool phases MUST fail closed (NonRetryable).
    let mut mid_engine = RetryEngine::new(RetryConfig::default());
    assert!(matches!(
        mid_engine.evaluate(
            &meta,
            &err.to_string(),
            SideEffectCommitPhase::MidToolBatch,
            rng.as_ref(),
        ),
        RetryDecision::NonRetryable { .. }
    ));
    assert!(matches!(
        mid_engine.evaluate(
            &meta,
            &err.to_string(),
            SideEffectCommitPhase::PostMutatingTool,
            rng.as_ref(),
        ),
        RetryDecision::NonRetryable { .. }
    ));
}

#[test]
fn gemini_mid_thinking_usage_chunks_keep_streaming_thinking_and_fire_slow_active_warn() {
    let clock = VirtualClock::new(10_000);
    let cfg = enforce_watchdog_config();
    let mut wd = StreamWatchdog::new(cfg.clone(), 50_000, ThinkingLevel::Max, clock.now_ms());

    wd.begin_connecting(clock.now_ms());
    clock.advance(100);
    wd.on_connected(clock.now_ms());
    clock.advance(1_000);

    // Gemini attaches usageMetadata to non-terminal mid-thinking chunks.
    // Feed [ThoughtDelta, Usage] separated by 60s (> 30s await_done_idle_ms, < 90s think_wire_idle_ms)
    // across 10 minutes: watchdog MUST remain in StreamingThinking (never collapse to AwaitingDone!),
    // MUST NOT false-abort, and MUST emit SlowActiveWarn once elapsed >= think_slow_active_warn_ms.
    let mut slow_active_warns = 0u64;
    for step in 0u64..10 {
        wd.on_stream_event(
            &ModelStreamEvent::ThoughtDelta {
                text: format!("thinking step {step}"),
                thought_signature: None,
            },
            clock.now_ms(),
        );
        wd.on_stream_event(
            &ModelStreamEvent::Usage(TokenUsage {
                prompt_tokens: 50_000,
                cached_tokens: 0,
                thought_tokens: (step + 1) * 500,
                output_tokens: 0,
                total_tokens: 50_000 + (step + 1) * 500,
            }),
            clock.now_ms(),
        );
        assert_eq!(
            wd.phase(),
            StreamWatchdogPhase::StreamingThinking,
            "non-terminal Usage must NOT transition StreamingThinking to AwaitingDone"
        );

        // Wait 60s (double the 30s AwaitingDone budget, safely inside the 90s StreamingThinking budget).
        clock.advance(60_000);
        let decision = wd.evaluate(clock.now_ms());
        assert!(
            !decision.should_abort(),
            "mid-thinking Usage must not collapse budget to 30s AwaitingDone at step {step}: {decision:?}"
        );
        assert!(
            !matches!(decision, StreamWatchdogDecision::StallDetected { .. }),
            "unexpected StallDetected during healthy Gemini thinking+usage stream: {decision:?}"
        );
        if matches!(
            decision,
            StreamWatchdogDecision::SlowActiveWarn {
                phase: StreamWatchdogPhase::StreamingThinking,
                ..
            }
        ) {
            slow_active_warns += 1;
        }
    }

    assert!(
        slow_active_warns > 0,
        "phase_entered_ms must not reset on mid-thinking Usage so SlowActiveWarn fires cleanly"
    );
}

#[test]
fn gemini_executable_code_and_finish_reason_progress_transitions_watchdog_phases() {
    let clock = VirtualClock::new(1_000);
    let cfg = enforce_watchdog_config();
    let mut wd = StreamWatchdog::new(cfg.clone(), 20_000, ThinkingLevel::High, clock.now_ms());

    wd.begin_connecting(clock.now_ms());
    wd.on_connected(clock.now_ms());

    // Simulate Gemini executable_code chunk: TextDelta followed by divergent ServerToolInProgress.
    wd.on_stream_event(
        &ModelStreamEvent::TextDelta {
            text: "```python\nprint(6*7)\n```\n".to_owned(),
            thought_signature: None,
        },
        clock.now_ms(),
    );
    wd.on_stream_event(
        &ModelStreamEvent::StreamProgress {
            phase: StreamWatchdogPhase::ServerToolInProgress,
            wire_bytes_received: 512,
            is_comment_only: false,
        },
        clock.now_ms(),
    );
    assert_eq!(wd.phase(), StreamWatchdogPhase::ServerToolInProgress);

    // Server-side code execution runs for 90s (> 45s content_idle_ms, < 120s server_tool_idle_ms):
    // MUST stay Healthy (0 false aborts!).
    clock.advance(90_000);
    assert_eq!(wd.evaluate(clock.now_ms()), StreamWatchdogDecision::Healthy);

    // Final chunk with TextDelta + Usage + finishReason emits explicit AwaitingDone StreamProgress.
    wd.on_stream_event(
        &ModelStreamEvent::TextDelta {
            text: "The answer is 42.".to_owned(),
            thought_signature: None,
        },
        clock.now_ms(),
    );
    wd.on_stream_event(
        &ModelStreamEvent::Usage(TokenUsage {
            prompt_tokens: 20_000,
            cached_tokens: 0,
            thought_tokens: 0,
            output_tokens: 10,
            total_tokens: 20_010,
        }),
        clock.now_ms(),
    );
    wd.on_stream_event(
        &ModelStreamEvent::StreamProgress {
            phase: StreamWatchdogPhase::AwaitingDone,
            wire_bytes_received: 1024,
            is_comment_only: false,
        },
        clock.now_ms(),
    );
    assert_eq!(wd.phase(), StreamWatchdogPhase::AwaitingDone);

    // If finalizer hangs for await_done_idle_ms (30s), watchdog detects AwaitingDone stall cleanly.
    clock.advance(cfg.await_done_idle_ms);
    assert_eq!(
        wd.evaluate(clock.now_ms()),
        StreamWatchdogDecision::StallDetected {
            phase: StreamWatchdogPhase::AwaitingDone,
            idle_ms: cfg.await_done_idle_ms,
            comment_only_ms: 0,
            would_abort: true,
        }
    );
}
