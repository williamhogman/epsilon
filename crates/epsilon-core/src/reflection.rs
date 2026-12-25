//! Pure deterministic Layer-2 core for `[D79]` Two-Speed Self-Reflection (`PR-01`, `PR-08`):
//! - Zero-token `SessionMetrics` extraction from `SessionMeta` + `SessionEntry` transcripts
//! - Deterministic `should_reflect` policy gating with hard zero-recursion invariant (`PR-08`)
//! - Deterministic cross-session `SynthesisDigest` aggregation over `sessions.jsonl` + `reflections.jsonl`
//!
//! Zero OS I/O, zero network, zero LLM tokens, and `BTreeMap`/`BTreeSet` only (`PR-01`).

use std::cmp::Reverse;
use std::collections::{BTreeMap, BTreeSet, VecDeque, btree_map::Entry};

use epsilon_proto::reflection::{
    DefectOutcomeSummary, MAX_DEFECT_KEY_LEN, OutcomeVerificationReport, OutcomeVerificationStatus,
    is_valid_defect_key,
};
use epsilon_proto::{
    AssistantPart, BoardEventKind, CausalClock, CausalProvenance, CoreTool, EntryKind, PeerId,
    ProjectSlug, ReflectionFinding, ReflectionPolicy, ReflectionRecord, ReflectionStatus,
    ReflectionTarget, SessionEntry, SessionId, SessionMeta, SessionMetrics, SessionOutcome,
    SkillNamespace, SkillRef, SwarmId, SynthesisDigest, TokenUsage, ToolCall,
};
use serde::{Deserialize, Serialize};

use crate::error::{CoreError, CoreResult};

/// Proposed initial anomaly threshold for tool errors (`[D79]`, TBD, measure first).
pub const DEFAULT_ANOMALY_TOOL_ERROR_THRESHOLD: u32 = 3;

/// Proposed minimum turns before low cache hit ratio triggers reflection (`[D79]`, TBD, measure first).
pub const DEFAULT_ANOMALY_MIN_TURNS_FOR_CACHE: u32 = 3;

/// Proposed minimum prompt tokens before low cache hit ratio triggers reflection (`[D79]`, TBD, measure first).
pub const DEFAULT_ANOMALY_MIN_PROMPT_TOKENS_FOR_CACHE: u64 = 20_000;

/// Low prompt prefix cache hit ratio anomaly threshold (`[D79]`, proposed; calibrated from live
/// `lovable-dev` telemetry showing single-session `cache_hit_ratio` `p50=0.936`).
pub const DEFAULT_ANOMALY_LOW_CACHE_HIT_RATIO: f64 = 0.75;

/// Proposed post-resolution per-defect deduplication cooldown in milliseconds
/// (`[D82]`, TBD, measure first).
pub const DEFAULT_DEFECT_COOLDOWN_MS: u64 = 24 * 60 * 60 * 1000;

/// Canonical declarative subscription ID and skill reference for built-in post-session
/// reflection and scheduled cross-session synthesis (`OPP-09`, ADR 0021).
pub const BUILTIN_SELF_REFLECT_SUBSCRIPTION_ID: &str = "builtin:self-reflect";

/// Canonical causal trigger prefix for `BoardEventKind::ScheduleFired` synthesis events
/// (`OPP-09`, ADR 0021; strictly matches `^[a-z0-9][a-z0-9_-]{0,63}$`).
pub const SCHEDULE_FIRED_SYNTHESIS_TRIGGER_PREFIX: &str = "ev_schedule_fired_";

/// Canonical scheduler routing target for recurring `BoardEventKind::ScheduleFired` synthesis
/// subscriptions (`OPP-09`, ADR 0021).
pub const SCHEDULE_FIRED_SYNTHESIS_TARGET: &str = "ev_schedule_fired_self_reflect";

/// Retired legacy synthetic session ID recognized strictly for `PR-02` read/migration
/// compatibility with pre-ADR-0021 `reflections.jsonl` and `scheduler.json` records.
const LEGACY_SYNTHESIS_SESSION_ID: &str = "sys-reflection-synthesis";

/// Proposed default UTC cron cadence for scheduled cross-session synthesis
/// (`[D82]`, TBD, measure first).
pub const DEFAULT_SYNTHESIS_CRON_EXPR: &str = "0 */6 * * *";

/// Proposed minimum unresolved finding count in one category to flag a recurring category
/// during scheduled synthesis gating (`[D82]`, TBD, measure first).
pub const DEFAULT_SYNTHESIS_RECURRING_THRESHOLD: u32 = 2;

/// Proposed default maximum causal wake-up depth before fail-closed anti-recursion rejection
/// (`OPP-09`, `PR-08`, ADR 0021, TBD, measure first).
pub const DEFAULT_MAX_CAUSAL_WAKE_DEPTH: u32 = 4;

/// Proposed bounded retention cap for legacy `delivered_op_ids` subscription cursor fallback
/// (`OPP-09`, `PR-08`, ADR 0021, TBD, measure first).
pub const MAX_DELIVERED_EVENT_CURSORS: usize = 4096;

/// Maximum per-peer out-of-order delivered sequence gap strictly above `delivered_clock[peer]`
/// before failing closed (`#7 §1.2C`, LB-6, `F2-H2`, TBD, measure first).
pub const MAX_OUT_OF_ORDER_GAP_PER_PEER: usize = 256;

/// Proposed bounded retention cap for archived terminal session `CausalProvenance` entries
/// (`OPP-09`, `PR-08`, ADR 0021, `#7 §3.2`, TBD, measure first). Active non-terminal sessions
/// are NEVER FIFO-evicted (`F2-C4`).
pub const MAX_TRACKED_PROVENANCE_SESSIONS: usize = 2048;

/// Proposed minimum unique session sample count before `calibrate_telemetry` emits empirical
/// calibration recommendations instead of `"TBD, measure first"` (scouts-next #6, TBD, measure first).
pub const DEFAULT_CALIBRATION_MIN_SAMPLES: usize = 10;

/// Canonical unmeasured threshold label required by `AGENTS.md` and ADR 0021 whenever
/// empirical telemetry is missing or below the minimum sample threshold.
pub const TBD_MEASURE_FIRST: &str = "TBD, measure first";

/// Build a canonical, deterministic `BoardEventKind::ScheduleFired` causal trigger ID for
/// scheduled cross-session synthesis (`OPP-09`, `PR-01`, `PR-08`).
///
/// Always conforms to `^[a-zA-Z0-9][a-zA-Z0-9_-]{0,63}$` (`<= 64` bytes) and begins with
/// [`SCHEDULE_FIRED_SYNTHESIS_TRIGGER_PREFIX`].
pub fn synthesis_schedule_trigger_id(schedule_id: &str, fired_at_ms: u64) -> String {
    let ts_suffix = format!("_{fired_at_ms}");
    let max_sched_len = 64usize
        .saturating_sub(SCHEDULE_FIRED_SYNTHESIS_TRIGGER_PREFIX.len())
        .saturating_sub(ts_suffix.len());
    let mut clean_sched = String::new();
    for ch in schedule_id.chars() {
        if clean_sched.len() >= max_sched_len {
            break;
        }
        if ch.is_ascii_alphanumeric() || ch == '_' || ch == '-' {
            clean_sched.push(ch.to_ascii_lowercase());
        }
    }
    if clean_sched.is_empty() {
        clean_sched.push_str("sched");
    }
    format!("{SCHEDULE_FIRED_SYNTHESIS_TRIGGER_PREFIX}{clean_sched}{ts_suffix}")
}

/// Returns `true` if `source_id` denotes a `BoardEventKind::ScheduleFired` synthesis trigger
/// (or a retired pre-ADR-0021 `"sys-reflection-synthesis"` record for `PR-02` compatibility).
pub fn is_synthesis_trigger_id(source_id: &str) -> bool {
    source_id == SCHEDULE_FIRED_SYNTHESIS_TARGET
        || source_id.starts_with(SCHEDULE_FIRED_SYNTHESIS_TRIGGER_PREFIX)
        || source_id == LEGACY_SYNTHESIS_SESSION_ID
}

/// Deterministic output of [`should_reflect`] with explicit human-readable reasons (`[D79]`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReflectionDecision {
    pub should_reflect: bool,
    pub reasons: Vec<String>,
}

/// Pure deterministic extraction of zero-token [`SessionMetrics`] from a session transcript
/// (`[D79]`, `PR-01`).
pub fn extract_session_metrics(
    meta: &SessionMeta,
    entries: &[SessionEntry],
    recorded_at_ms: u64,
    wall_ms: u64,
) -> SessionMetrics {
    extract_session_metrics_with_context(meta, entries, None, None, recorded_at_ms, wall_ms)
}

/// Pure deterministic extraction of zero-token [`SessionMetrics`] with optional resolved
/// `ProjectSlug` and terminal `SessionOutcome` override from the daemon turn driver (`[D79]`, `PR-01`).
pub fn extract_session_metrics_with_context(
    meta: &SessionMeta,
    entries: &[SessionEntry],
    project: Option<ProjectSlug>,
    outcome_override: Option<SessionOutcome>,
    recorded_at_ms: u64,
    wall_ms: u64,
) -> SessionMetrics {
    let mut assistant_turns: u32 = 0;
    let mut user_prompts: u32 = 0;
    let mut tool_errors: u32 = 0;
    let mut compactions: u32 = 0;
    let mut prompt_tokens: u64 = 0;
    let mut cached_tokens: u64 = 0;
    let mut output_tokens: u64 = 0;
    let mut total_tokens: u64 = 0;

    let mut derived_outcome = SessionOutcome::Unknown;

    // Keep outcome and raw error accounting in append order across the full tree.
    for entry in entries {
        match &entry.kind {
            EntryKind::SessionMeta(_) | EntryKind::ModelChange { .. } => {}
            EntryKind::UserMessage { .. } => {
                user_prompts = user_prompts.saturating_add(1);
                if derived_outcome == SessionOutcome::Unknown {
                    derived_outcome = SessionOutcome::Completed;
                }
            }
            EntryKind::AssistantTurn {
                usage,
                finish_reason,
                ..
            } => {
                assistant_turns = assistant_turns.saturating_add(1);
                if let Some(u) = usage {
                    prompt_tokens = prompt_tokens.saturating_add(u.prompt_tokens);
                    cached_tokens = cached_tokens.saturating_add(u.cached_tokens);
                    output_tokens = output_tokens.saturating_add(u.output_tokens);
                    let eff_total = u
                        .total_tokens
                        .max(u.prompt_tokens.saturating_add(u.output_tokens));
                    total_tokens = total_tokens.saturating_add(eff_total);
                }
                if finish_reason.as_deref().is_some_and(is_error_finish_reason) {
                    derived_outcome = SessionOutcome::Error;
                } else {
                    derived_outcome = SessionOutcome::Completed;
                }
            }
            EntryKind::ToolCall(_) => {}
            EntryKind::ToolResult(res) => {
                if tool_result_failed(res) {
                    tool_errors = tool_errors.saturating_add(1);
                    derived_outcome = SessionOutcome::Error;
                } else if derived_outcome == SessionOutcome::Unknown {
                    derived_outcome = SessionOutcome::Completed;
                }
            }
            EntryKind::Compaction { .. } => {
                compactions = compactions.saturating_add(1);
            }
            EntryKind::BranchSummary { .. } => {}
            EntryKind::SystemNotice { body, .. } => {
                let lower = body.to_ascii_lowercase();
                if lower.contains("turnerror")
                    || lower.contains("turn error")
                    || lower.contains("fatal error")
                {
                    derived_outcome = SessionOutcome::Error;
                }
            }
            EntryKind::Cancelled { .. } => {
                derived_outcome = SessionOutcome::Aborted;
            }
            EntryKind::CardRef { .. } => {}
        }
    }

    let (occurrences, orphan_results) = tool_call_occurrences(entries);
    let mut tool_calls = orphan_results;
    let mut sleep_calls: u32 = 0;
    let mut failed_bash_cmd_counts: BTreeMap<String, u32> = BTreeMap::new();
    for ToolOccurrence { call, failed } in occurrences {
        tool_calls = tool_calls.saturating_add(1);
        if call.tool == CoreTool::Bash
            && let Some(cmd) = call.arguments.get("command").and_then(|v| v.as_str())
        {
            if contains_sleep_heuristic(cmd) {
                sleep_calls = sleep_calls.saturating_add(1);
            }
            if failed && !cmd.trim().is_empty() {
                let count = failed_bash_cmd_counts
                    .entry(normalize_command(cmd))
                    .or_insert(0);
                *count = count.saturating_add(1);
            }
        }
    }

    let repeated_failed_cmds: u32 = failed_bash_cmd_counts
        .values()
        .filter(|&&count| count >= 2)
        .count()
        .try_into()
        .unwrap_or(u32::MAX);

    let turns = if assistant_turns > 0 {
        assistant_turns
    } else {
        user_prompts
    };

    let cache_hit_ratio = if prompt_tokens > 0 {
        ((cached_tokens as f64) / (prompt_tokens as f64)).clamp(0.0, 1.0)
    } else {
        0.0
    };

    let outcome = outcome_override.unwrap_or(derived_outcome);

    SessionMetrics {
        session_id: meta.session_id.clone(),
        project,
        swarm_id: meta.swarm_id.clone(),
        agent_name: meta.agent_name.clone(),
        recorded_at_ms,
        turns,
        tool_calls,
        tool_errors,
        repeated_failed_cmds,
        cache_hit_ratio,
        sleep_calls,
        compactions,
        prompt_tokens,
        cached_tokens,
        output_tokens,
        total_tokens,
        wall_ms,
        outcome,
    }
}

/// Pure deterministic sum of persisted `EntryKind::AssistantTurn` token usage across `entries`
/// (`[D79]`, `PR-01`).
///
/// Uses the exact same per-entry effective `total_tokens` fallback
/// (`total_tokens.max(prompt_tokens.saturating_add(output_tokens))`) as
/// [`extract_session_metrics_with_context`].
pub fn extract_persisted_session_usage(entries: &[SessionEntry]) -> TokenUsage {
    let mut acc = TokenUsage::default();
    for entry in entries {
        if let EntryKind::AssistantTurn { usage: Some(u), .. } = &entry.kind {
            acc.prompt_tokens = acc.prompt_tokens.saturating_add(u.prompt_tokens);
            acc.cached_tokens = acc.cached_tokens.saturating_add(u.cached_tokens);
            acc.thought_tokens = acc.thought_tokens.saturating_add(u.thought_tokens);
            acc.output_tokens = acc.output_tokens.saturating_add(u.output_tokens);
            let eff_total = u
                .total_tokens
                .max(u.prompt_tokens.saturating_add(u.output_tokens));
            acc.total_tokens = acc.total_tokens.saturating_add(eff_total);
        }
    }
    acc
}

/// Pure deterministic projection of cumulative token counters stored on a [`SessionMetrics`]
/// snapshot into a [`TokenUsage`] value (`[D79]`, `PR-01`).
pub fn session_metrics_usage(metrics: &SessionMetrics) -> TokenUsage {
    TokenUsage {
        prompt_tokens: metrics.prompt_tokens,
        cached_tokens: metrics.cached_tokens,
        thought_tokens: 0,
        output_tokens: metrics.output_tokens,
        total_tokens: metrics.total_tokens,
    }
}

/// Pure deterministic helper deriving the unpersisted token baseline between a previously
/// persisted [`SessionMetrics`] snapshot's token totals and the current persisted transcript
/// usage (`PR-01`).
///
/// Uses saturating subtraction on every field so older or partial telemetry never underflows.
pub fn unpersisted_usage_baseline_from_snapshot(
    latest_snapshot_usage: TokenUsage,
    persisted_usage: TokenUsage,
) -> TokenUsage {
    TokenUsage {
        prompt_tokens: latest_snapshot_usage
            .prompt_tokens
            .saturating_sub(persisted_usage.prompt_tokens),
        cached_tokens: latest_snapshot_usage
            .cached_tokens
            .saturating_sub(persisted_usage.cached_tokens),
        thought_tokens: 0,
        output_tokens: latest_snapshot_usage
            .output_tokens
            .saturating_sub(persisted_usage.output_tokens),
        total_tokens: latest_snapshot_usage
            .total_tokens
            .saturating_sub(persisted_usage.total_tokens),
    }
}

/// Pure deterministic helper combining extracted transcript [`SessionMetrics`] with cumulative
/// unpersisted model-attempt [`TokenUsage`] (e.g., failed or retried turns that did not persist
/// an `EntryKind::AssistantTurn`) (`[D79]`, `PR-01`).
///
/// Applies saturating arithmetic to all token counters, applies the exact same effective
/// `total_tokens` fallback (`total_tokens.max(prompt_tokens.saturating_add(output_tokens))`) as
/// [`extract_session_metrics_with_context`], and recomputes `cache_hit_ratio` over the combined
/// totals.
pub fn add_unpersisted_usage_to_metrics(
    mut metrics: SessionMetrics,
    unpersisted_usage: TokenUsage,
) -> SessionMetrics {
    if unpersisted_usage == TokenUsage::default() {
        return metrics;
    }
    let eff_unpersisted_total = unpersisted_usage.total_tokens.max(
        unpersisted_usage
            .prompt_tokens
            .saturating_add(unpersisted_usage.output_tokens),
    );
    metrics.prompt_tokens = metrics
        .prompt_tokens
        .saturating_add(unpersisted_usage.prompt_tokens);
    metrics.cached_tokens = metrics
        .cached_tokens
        .saturating_add(unpersisted_usage.cached_tokens);
    metrics.output_tokens = metrics
        .output_tokens
        .saturating_add(unpersisted_usage.output_tokens);
    metrics.total_tokens = metrics.total_tokens.saturating_add(eff_unpersisted_total);
    metrics.cache_hit_ratio = if metrics.prompt_tokens > 0 {
        ((metrics.cached_tokens as f64) / (metrics.prompt_tokens as f64)).clamp(0.0, 1.0)
    } else {
        0.0
    };
    metrics
}

/// Deterministic reflection policy gate (`[D79]`, `OPP-09`, `PR-01`, `PR-08`).
///
/// **HARD INVARIANT (`PR-08` causal anti-recursion)**: Evaluated strictly BEFORE `policy`:
/// - `provenance.no_recurse_inherited == true` -> `should_reflect = false` (`"causal_no_recurse_inherited"`)
/// - `provenance.has_cycle("builtin:self-reflect")` -> `should_reflect = false` (`"causal_cycle_detected"`)
/// - `provenance.wake_depth >= DEFAULT_MAX_CAUSAL_WAKE_DEPTH` -> `should_reflect = false`
///   (`"causal_wake_depth_exceeded=..."`)
///
/// Anomaly thresholds under `ReflectionPolicy::OnAnomaly` are proposed initial defaults
/// (`"TBD, measure first"`).
pub fn should_reflect(
    metrics: &SessionMetrics,
    policy: ReflectionPolicy,
    provenance: Option<&CausalProvenance>,
) -> ReflectionDecision {
    // Hard PR-08 causal anti-recursion invariant: checked strictly BEFORE policy.
    if let Some(prov) = provenance {
        if prov.no_recurse_inherited {
            return ReflectionDecision {
                should_reflect: false,
                reasons: vec!["causal_no_recurse_inherited".to_owned()],
            };
        }
        if prov.has_cycle(BUILTIN_SELF_REFLECT_SUBSCRIPTION_ID) {
            return ReflectionDecision {
                should_reflect: false,
                reasons: vec!["causal_cycle_detected".to_owned()],
            };
        }
        if prov.wake_depth >= DEFAULT_MAX_CAUSAL_WAKE_DEPTH {
            return ReflectionDecision {
                should_reflect: false,
                reasons: vec![format!("causal_wake_depth_exceeded={}", prov.wake_depth)],
            };
        }
    }

    match policy {
        ReflectionPolicy::Off => ReflectionDecision {
            should_reflect: false,
            reasons: vec!["policy_off".to_owned()],
        },
        ReflectionPolicy::Always => {
            if metrics.turns > 0 {
                ReflectionDecision {
                    should_reflect: true,
                    reasons: vec!["policy_always".to_owned()],
                }
            } else {
                ReflectionDecision {
                    should_reflect: false,
                    reasons: vec!["empty_session".to_owned()],
                }
            }
        }
        ReflectionPolicy::OnAnomaly => {
            // Proposed anomaly thresholds; TBD, measure first ([D79]).
            let mut reasons = Vec::new();
            if metrics.outcome == SessionOutcome::Error {
                reasons.push("session_error_outcome".to_owned());
            }
            if metrics.repeated_failed_cmds >= 1 {
                reasons.push(format!(
                    "repeated_failed_cmds={}",
                    metrics.repeated_failed_cmds
                ));
            }
            if metrics.sleep_calls >= 1 {
                reasons.push(format!("sleep_calls={}", metrics.sleep_calls));
            }
            if metrics.tool_errors >= DEFAULT_ANOMALY_TOOL_ERROR_THRESHOLD {
                reasons.push(format!("tool_errors={}", metrics.tool_errors));
            }
            if metrics.turns >= DEFAULT_ANOMALY_MIN_TURNS_FOR_CACHE
                && metrics.prompt_tokens >= DEFAULT_ANOMALY_MIN_PROMPT_TOKENS_FOR_CACHE
                && metrics.cache_hit_ratio.is_finite()
                && metrics.cache_hit_ratio < DEFAULT_ANOMALY_LOW_CACHE_HIT_RATIO
            {
                reasons.push(format!(
                    "low_cache_hit_ratio={:.3}",
                    metrics.cache_hit_ratio
                ));
            }
            ReflectionDecision {
                should_reflect: !reasons.is_empty(),
                reasons,
            }
        }
    }
}

/// Pure deterministic cross-session pattern mining over accumulated `sessions.jsonl` and
/// `reflections.jsonl` records (`[D79]`, `PR-01`).
///
/// Deduplicates `sessions` by `session_id` (retaining the latest cumulative snapshot per session)
/// so multi-turn sessions are never double-counted, and ignores non-finite `cache_hit_ratio` values
/// so `NaN`/`inf` can never poison `avg_cache_hit_ratio`.
pub fn build_synthesis_digest(
    sessions: &[SessionMetrics],
    reflections: &[ReflectionRecord],
) -> SynthesisDigest {
    let mut latest_by_session: BTreeMap<&SessionId, &SessionMetrics> = BTreeMap::new();
    for s in sessions {
        match latest_by_session.get(&s.session_id) {
            Some(prev) if s.recorded_at_ms < prev.recorded_at_ms => {}
            _ => {
                latest_by_session.insert(&s.session_id, s);
            }
        }
    }

    let total_sessions: u32 = latest_by_session.len().try_into().unwrap_or(u32::MAX);
    let mut anomalous_sessions: u32 = 0;
    let mut total_tool_errors: u64 = 0;
    let mut total_repeated_failed_cmds: u64 = 0;
    let mut total_sleep_calls: u64 = 0;
    let mut cache_ratio_sum: f64 = 0.0;
    let mut cache_ratio_samples: u64 = 0;

    for s in latest_by_session.values() {
        if should_reflect(s, ReflectionPolicy::OnAnomaly, None).should_reflect {
            anomalous_sessions = anomalous_sessions.saturating_add(1);
        }
        total_tool_errors = total_tool_errors.saturating_add(u64::from(s.tool_errors));
        total_repeated_failed_cmds =
            total_repeated_failed_cmds.saturating_add(u64::from(s.repeated_failed_cmds));
        total_sleep_calls = total_sleep_calls.saturating_add(u64::from(s.sleep_calls));
        if s.prompt_tokens > 0 && s.cache_hit_ratio.is_finite() {
            cache_ratio_sum += s.cache_hit_ratio.clamp(0.0, 1.0);
            cache_ratio_samples = cache_ratio_samples.saturating_add(1);
        }
    }

    let avg_cache_hit_ratio = if cache_ratio_samples > 0 {
        (cache_ratio_sum / (cache_ratio_samples as f64)).clamp(0.0, 1.0)
    } else {
        0.0
    };

    let total_reflections: u32 = reflections.len().try_into().unwrap_or(u32::MAX);
    let mut nothing_notable_count: u32 = 0;
    let mut defects_found_count: u32 = 0;
    let mut category_counts: BTreeMap<String, u32> = BTreeMap::new();

    for r in reflections {
        match r.status {
            ReflectionStatus::NothingNotable => {
                nothing_notable_count = nothing_notable_count.saturating_add(1);
            }
            ReflectionStatus::DefectsFound => {
                defects_found_count = defects_found_count.saturating_add(1);
                for f in &r.findings {
                    let entry = category_counts.entry(f.category.clone()).or_insert(0);
                    *entry = entry.saturating_add(1);
                }
            }
        }
    }

    let mut recurring_categories: Vec<(String, u32)> = category_counts.into_iter().collect();
    recurring_categories
        .sort_by(|a, b| Reverse(a.1).cmp(&Reverse(b.1)).then_with(|| a.0.cmp(&b.0)));

    let mut suggested_focus = defect_focus(reflections, &recurring_categories);
    if total_repeated_failed_cmds > 0 {
        suggested_focus.push(format!(
            "Eliminate repeated failed bash commands ({total_repeated_failed_cmds} repeated command cluster(s))"
        ));
    }
    if total_sleep_calls > 0 {
        suggested_focus.push(format!(
            "Replace polling sleep calls with event-driven awaits ({total_sleep_calls} sleep call(s))"
        ));
    }
    if cache_ratio_samples > 0 && avg_cache_hit_ratio < DEFAULT_ANOMALY_LOW_CACHE_HIT_RATIO {
        suggested_focus.push(format!(
            "Inspect prompt prefix churn lowering cache hit ratio (avg={avg_cache_hit_ratio:.3})"
        ));
    }

    SynthesisDigest {
        total_sessions,
        anomalous_sessions,
        total_reflections,
        nothing_notable_count,
        defects_found_count,
        total_tool_errors,
        total_repeated_failed_cmds,
        total_sleep_calls,
        avg_cache_hit_ratio,
        recurring_categories,
        suggested_focus,
    }
}

/// Prioritize recurring coordinator findings in the existing category slots (proposed, `[D82]`).
/// Even a stored key can be derived from private summary text. Use it only for grouping and
/// point to the exact finding in `telemetry reflections --json`.
fn defect_focus(reflections: &[ReflectionRecord], categories: &[(String, u32)]) -> Vec<String> {
    const LIMIT: usize = 3; // Existing category suggestion budget.
    let mut groups: BTreeMap<_, Vec<_>> = BTreeMap::new();
    for r in reflections {
        let project = r.project.as_ref().map(ProjectSlug::as_str);
        if r.status != ReflectionStatus::DefectsFound
            || project.is_some_and(|p| !ProjectSlug::is_valid(p))
        {
            continue;
        }
        for (index, f) in r.findings.iter().enumerate() {
            // Only a missing legacy key qualifies for the summary fallback.
            if f.defect_key.as_ref().is_some_and(|k| k.trim().is_empty()) {
                continue;
            }
            let key = normalize_defect_key(f);
            if is_valid_defect_key(&key) {
                groups
                    .entry((project, key))
                    .or_default()
                    .push((r, index, f));
            }
        }
    }

    let mut ranked = Vec::new();
    for ((project, _), reports) in groups {
        let resolved = reports
            .iter()
            .filter_map(|(r, _, f)| f.resolved_at_ms.or(r.resolved_at_ms))
            .max();
        let mut ids = BTreeSet::new();
        let mut latest = None;
        for (r, index, f) in reports {
            if f.target != ReflectionTarget::Coordinator
                || f.resolved_at_ms.is_some()
                || r.resolved_at_ms.is_some()
                || resolved.is_some_and(|at| r.recorded_at_ms <= at)
                || is_synthesis_trigger_id(r.source_session_id.as_str())
                // Generated reflection IDs and categories share the safe project slug alphabet.
                || !ProjectSlug::is_valid(&r.reflection_id)
                || !ProjectSlug::is_valid(&f.category)
            {
                continue;
            }
            ids.insert(&r.reflection_id);
            latest = latest.max(Some((
                r.recorded_at_ms,
                &r.reflection_id,
                Reverse(index),
                &f.category,
            )));
        }
        if ids.len() >= DEFAULT_SYNTHESIS_RECURRING_THRESHOLD as usize
            && let Some((_, id, Reverse(index), category)) = latest
        {
            ranked.push((ids.len(), project, category, id, index));
        }
    }
    // Stable sort preserves project/key order for ties.
    ranked.sort_by_key(|row| Reverse(row.0));
    let mut covered = BTreeSet::new();
    let mut focus = Vec::new();
    for (count, project, category, id, index) in ranked.into_iter().take(LIMIT) {
        covered.insert(category);
        let scope = project
            .map(|p| format!(" in project '{p}'"))
            .unwrap_or_default();
        focus.push(format!(
            "Investigate recurring '{category}' defect{scope} ({count} unresolved reflections, latest {id} findings[{index}])"
        ));
    }
    for (cat, count) in categories
        .iter()
        .filter(|(cat, _)| !covered.contains(cat) && ProjectSlug::is_valid(cat))
        .take(LIMIT - focus.len())
    {
        focus.push(format!(
            "Investigate recurring defect category '{cat}' ({count} finding(s))"
        ));
    }
    focus
}

/// Reason why a [`ReflectionFinding`] Card emission was suppressed by per-defect deduplication
/// or post-fix cooldown (`[D82]`, `PR-01`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "reason", rename_all = "snake_case")]
pub enum DefectSuppressionReason {
    OpenCard {
        card_id: String,
    },
    CooldownActive {
        resolved_at_ms: u64,
        cooldown_until_ms: u64,
    },
}

/// Deterministic zero-token scheduled synthesis gate decision (`[D82]`, `PR-01`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SynthesisGateDecision {
    pub should_synthesize: bool,
    pub status: ReflectionStatus,
    pub reasons: Vec<String>,
    pub digest: SynthesisDigest,
}

/// Pure deterministic deduplication of [`SessionMetrics`] by `session_id`, retaining the latest
/// cumulative snapshot `(recorded_at_ms, idx)` per unique session and preserving chronological
/// order `(recorded_at_ms, idx)` (`PR-01`).
pub fn deduplicate_sessions_latest(sessions: &[SessionMetrics]) -> Vec<SessionMetrics> {
    let mut latest: BTreeMap<&SessionId, (u64, usize, &SessionMetrics)> = BTreeMap::new();
    for (idx, s) in sessions.iter().enumerate() {
        match latest.get(&s.session_id) {
            Some(&(prev_ts, prev_idx, _)) if (s.recorded_at_ms, idx) < (prev_ts, prev_idx) => {}
            _ => {
                latest.insert(&s.session_id, (s.recorded_at_ms, idx, s));
            }
        }
    }
    let mut ordered: Vec<(u64, usize, SessionMetrics)> = latest
        .into_values()
        .map(|(ts, idx, s)| (ts, idx, s.clone()))
        .collect();
    ordered.sort_by_key(|a| (a.0, a.1));
    ordered.into_iter().map(|(_, _, s)| s).collect()
}

/// Pure deterministic per-finding defect key normalizer (`[D82]`, `PR-01`, `PR-08`).
///
/// - If `finding.defect_key` is `Some(k)` with non-empty trimmed content, returns lowercase `k`.
/// - Otherwise builds `"{category}:{slug}"` by lowercasing ASCII alphanumerics from
///   `finding.summary`, collapsing runs of non-alphanumeric chars to `-`, trimming edge `-`,
///   truncating safely on an ASCII boundary to `<= MAX_DEFECT_KEY_LEN`, and falling back to
///   `"unspecified"` if the slug is empty.
pub fn normalize_defect_key(finding: &ReflectionFinding) -> String {
    if let Some(ref explicit) = finding.defect_key {
        let trimmed = explicit.trim();
        if !trimmed.is_empty() {
            return trimmed.to_ascii_lowercase();
        }
    }

    let mut cat = String::new();
    for c in finding.category.trim().chars() {
        if c.is_ascii_alphanumeric() || c == '_' || c == '-' {
            cat.push(c.to_ascii_lowercase());
        }
    }
    let cat = cat.trim_matches(['-', '_']);
    let cat = if cat.is_empty() || !cat.as_bytes()[0].is_ascii_alphanumeric() {
        "defect"
    } else {
        cat
    };

    let mut slug = String::new();
    let mut last_dash = false;
    for c in finding.summary.chars() {
        if c.is_ascii_alphanumeric() {
            slug.push(c.to_ascii_lowercase());
            last_dash = false;
        } else if !slug.is_empty() && !last_dash {
            slug.push('-');
            last_dash = true;
        }
    }
    while slug.ends_with('-') {
        slug.pop();
    }
    if slug.is_empty() {
        slug.push_str("unspecified");
    }

    let prefix = format!("{cat}:");
    let max_slug_len = MAX_DEFECT_KEY_LEN.saturating_sub(prefix.len());
    if slug.len() > max_slug_len {
        slug.truncate(max_slug_len);
        while slug.ends_with('-') {
            slug.pop();
        }
        if slug.is_empty() {
            let fb = "unspecified";
            slug.push_str(&fb[..fb.len().min(max_slug_len)]);
        }
    }

    let mut combined = format!("{prefix}{slug}");
    if combined.len() > MAX_DEFECT_KEY_LEN {
        combined.truncate(MAX_DEFECT_KEY_LEN);
    }
    combined
}

/// Pure deterministic per-defect deduplication and cooldown check (`[D82]`, `PR-01`, `PR-08`).
///
/// Scans ALL matching historical `DefectsFound` entries so either an active open/responded Card
/// or the most recent active resolution cooldown suppresses duplicate Card emission cleanly.
pub fn check_defect_suppression(
    defect_key: &str,
    existing_reflections: &[ReflectionRecord],
    open_card_ids: &BTreeSet<String>,
    now_ms: u64,
    cooldown_ms: u64,
) -> Option<DefectSuppressionReason> {
    let target_key = defect_key.trim().to_ascii_lowercase();
    if target_key.is_empty() {
        return None;
    }

    let mut open_card: Option<String> = None;
    let mut latest_resolved_at_ms: Option<u64> = None;

    for record in existing_reflections {
        if record.status != ReflectionStatus::DefectsFound {
            continue;
        }
        let legacy_indexed_cards = record.suppressed_defect_keys.is_empty()
            && record.emitted_card_ids.len() == record.findings.len();
        for (idx, finding) in record.findings.iter().enumerate() {
            if normalize_defect_key(finding) != target_key {
                continue;
            }
            let candidate_card_id = finding.card_id.as_deref().or_else(|| {
                if legacy_indexed_cards {
                    record.emitted_card_ids.get(idx).map(String::as_str)
                } else {
                    None
                }
            });
            if let Some(cid) = candidate_card_id
                && open_card_ids.contains(cid)
                && open_card.is_none()
            {
                open_card = Some(cid.to_owned());
            }
            if let Some(res_ms) = finding.resolved_at_ms.or(record.resolved_at_ms) {
                latest_resolved_at_ms =
                    Some(latest_resolved_at_ms.map_or(res_ms, |prev| prev.max(res_ms)));
            }
        }
    }

    if let Some(card_id) = open_card {
        return Some(DefectSuppressionReason::OpenCard { card_id });
    }
    if let Some(resolved_at_ms) = latest_resolved_at_ms {
        let cooldown_until_ms = resolved_at_ms.saturating_add(cooldown_ms);
        if now_ms < cooldown_until_ms {
            return Some(DefectSuppressionReason::CooldownActive {
                resolved_at_ms,
                cooldown_until_ms,
            });
        }
    }
    None
}

/// Pure deterministic post-fix outcome & recurrence verification (`[D82]`, `[D4]`, `PR-01`).
pub fn verify_reflection_outcomes(
    reflections: &[ReflectionRecord],
    sessions: &[SessionMetrics],
) -> OutcomeVerificationReport {
    let dedup_sessions = deduplicate_sessions_latest(sessions);

    #[derive(Clone)]
    struct ResolvedMeta {
        resolved_at_ms: u64,
        record_idx: usize,
        finding_idx: usize,
        resolved_by_commit: Option<String>,
        category: String,
        project: Option<ProjectSlug>,
        source_reflection_id: String,
    }

    let mut defects: BTreeMap<String, Option<ResolvedMeta>> = BTreeMap::new();
    for (r_idx, record) in reflections.iter().enumerate() {
        if record.status != ReflectionStatus::DefectsFound {
            continue;
        }
        for (f_idx, finding) in record.findings.iter().enumerate() {
            let key = normalize_defect_key(finding);
            let entry = defects.entry(key).or_insert(None);
            if let Some(res_ms) = finding.resolved_at_ms.or(record.resolved_at_ms) {
                let candidate = ResolvedMeta {
                    resolved_at_ms: res_ms,
                    record_idx: r_idx,
                    finding_idx: f_idx,
                    resolved_by_commit: finding
                        .resolved_by_commit
                        .clone()
                        .or_else(|| record.resolved_by_commit.clone()),
                    category: finding.category.clone(),
                    project: record.project.clone(),
                    source_reflection_id: record.reflection_id.clone(),
                };
                let should_replace = match entry {
                    None => true,
                    Some(prev) => {
                        (
                            candidate.resolved_at_ms,
                            candidate.record_idx,
                            candidate.finding_idx,
                        ) >= (prev.resolved_at_ms, prev.record_idx, prev.finding_idx)
                    }
                };
                if should_replace {
                    *entry = Some(candidate);
                }
            }
        }
    }

    let mut unresolved_defects: u32 = 0;
    let mut resolved_defects: u32 = 0;
    let mut verified_non_recurring: u32 = 0;
    let mut recurred_defects: u32 = 0;
    let mut awaiting_verification: u32 = 0;
    let mut outcomes = Vec::new();

    for (defect_key, maybe_resolved) in defects {
        let Some(meta) = maybe_resolved else {
            unresolved_defects = unresolved_defects.saturating_add(1);
            continue;
        };
        resolved_defects = resolved_defects.saturating_add(1);

        let mut post_fix_sessions: u32 = 0;
        let mut post_fix_anomalous_sessions: u32 = 0;
        for s in &dedup_sessions {
            if s.recorded_at_ms <= meta.resolved_at_ms {
                continue;
            }
            if let Some(ref proj) = meta.project
                && s.project.as_ref() != Some(proj)
            {
                continue;
            }
            post_fix_sessions = post_fix_sessions.saturating_add(1);
            if should_reflect(s, ReflectionPolicy::OnAnomaly, None).should_reflect {
                post_fix_anomalous_sessions = post_fix_anomalous_sessions.saturating_add(1);
            }
        }

        let mut recurrence_count: u32 = 0;
        for r in reflections {
            if r.status != ReflectionStatus::DefectsFound {
                continue;
            }
            if r.recorded_at_ms <= meta.resolved_at_ms
                || r.reflection_id == meta.source_reflection_id
            {
                continue;
            }
            if let Some(ref proj) = meta.project
                && r.project.as_ref().is_some_and(|rp| rp != proj)
            {
                continue;
            }
            if r.findings
                .iter()
                .any(|f| normalize_defect_key(f) == defect_key)
            {
                recurrence_count = recurrence_count.saturating_add(1);
            }
        }

        let status = if recurrence_count > 0 {
            recurred_defects = recurred_defects.saturating_add(1);
            OutcomeVerificationStatus::Recurred
        } else if post_fix_sessions > 0 {
            verified_non_recurring = verified_non_recurring.saturating_add(1);
            OutcomeVerificationStatus::VerifiedNonRecurring
        } else {
            awaiting_verification = awaiting_verification.saturating_add(1);
            OutcomeVerificationStatus::AwaitingPostFixSessions
        };

        outcomes.push(DefectOutcomeSummary {
            defect_key,
            category: meta.category,
            project: meta.project,
            source_reflection_id: meta.source_reflection_id,
            resolved_by_commit: meta.resolved_by_commit,
            resolved_at_ms: meta.resolved_at_ms,
            post_fix_sessions,
            post_fix_anomalous_sessions,
            recurrence_count,
            status,
        });
    }

    OutcomeVerificationReport {
        total_defects: unresolved_defects.saturating_add(resolved_defects),
        unresolved_defects,
        resolved_defects,
        verified_non_recurring,
        recurred_defects,
        awaiting_verification,
        outcomes,
    }
}

/// Compute per-session post-watermark delta [`SessionMetrics`] between a post-watermark cumulative
/// snapshot (`latest`) and the same session's latest pre-watermark snapshot (`baseline`),
/// subtracting cumulative counters via `saturating_sub` (`[D82]`, `PR-01`).
pub fn session_metrics_delta(latest: &SessionMetrics, baseline: &SessionMetrics) -> SessionMetrics {
    let turns = latest.turns.saturating_sub(baseline.turns);
    let tool_calls = latest.tool_calls.saturating_sub(baseline.tool_calls);
    let tool_errors = latest.tool_errors.saturating_sub(baseline.tool_errors);
    let repeated_failed_cmds = latest
        .repeated_failed_cmds
        .saturating_sub(baseline.repeated_failed_cmds);
    let sleep_calls = latest.sleep_calls.saturating_sub(baseline.sleep_calls);
    let compactions = latest.compactions.saturating_sub(baseline.compactions);
    let prompt_tokens = latest.prompt_tokens.saturating_sub(baseline.prompt_tokens);
    let cached_tokens = latest.cached_tokens.saturating_sub(baseline.cached_tokens);
    let output_tokens = latest.output_tokens.saturating_sub(baseline.output_tokens);
    let total_tokens = latest.total_tokens.saturating_sub(baseline.total_tokens);
    let wall_ms = latest.wall_ms.saturating_sub(baseline.wall_ms);

    let cache_hit_ratio = if prompt_tokens > 0 {
        ((cached_tokens as f64) / (prompt_tokens as f64)).clamp(0.0, 1.0)
    } else {
        0.0
    };

    // Preserve a new post-watermark Error outcome, but do not re-flag a stale pre-watermark
    // Error outcome if no new turns/tools/tokens occurred since the baseline snapshot.
    let outcome = if latest.outcome == SessionOutcome::Error
        && baseline.outcome == SessionOutcome::Error
        && turns == 0
        && tool_calls == 0
        && tool_errors == 0
        && prompt_tokens == 0
    {
        SessionOutcome::Unknown
    } else {
        latest.outcome
    };

    SessionMetrics {
        session_id: latest.session_id.clone(),
        project: latest.project.clone(),
        swarm_id: latest.swarm_id.clone(),
        agent_name: latest.agent_name.clone(),
        recorded_at_ms: latest.recorded_at_ms,
        turns,
        tool_calls,
        tool_errors,
        repeated_failed_cmds,
        cache_hit_ratio,
        sleep_calls,
        compactions,
        prompt_tokens,
        cached_tokens,
        output_tokens,
        total_tokens,
        wall_ms,
        outcome,
    }
}

/// Deduplicate post-watermark session snapshots (`recorded_at_ms > since_ms`) by `session_id`
/// and subtract each session's latest pre-watermark snapshot (`recorded_at_ms <= since_ms`)
/// when one exists (`[D82]`, `PR-01`).
///
/// The driver records a terminal outcome for each turn. The latest in-window outcome survives
/// even when a prompt fails before producing an assistant turn, tool call, or token usage.
/// Sessions without any pre-watermark snapshot retain their full post-watermark snapshot
/// unchanged. Returns results in deterministic chronological `(recorded_at_ms, idx)` order.
pub fn post_watermark_session_deltas(
    sessions: &[SessionMetrics],
    since_ms: u64,
) -> Vec<SessionMetrics> {
    let mut pre_watermark: BTreeMap<&SessionId, (u64, usize, &SessionMetrics)> = BTreeMap::new();
    let mut post_watermark: BTreeMap<&SessionId, (u64, usize, &SessionMetrics)> = BTreeMap::new();

    for (idx, s) in sessions.iter().enumerate() {
        let map = if s.recorded_at_ms <= since_ms {
            &mut pre_watermark
        } else {
            &mut post_watermark
        };
        match map.get(&s.session_id) {
            Some(&(prev_ts, prev_idx, _)) if (s.recorded_at_ms, idx) < (prev_ts, prev_idx) => {}
            _ => {
                map.insert(&s.session_id, (s.recorded_at_ms, idx, s));
            }
        }
    }

    let mut ordered: Vec<(u64, usize, SessionMetrics)> = post_watermark
        .into_iter()
        .map(|(sid, (ts, idx, latest))| {
            let metrics = match pre_watermark.get(sid) {
                Some(&(_, _, baseline)) => SessionMetrics {
                    outcome: latest.outcome,
                    ..session_metrics_delta(latest, baseline)
                },
                None => latest.clone(),
            };
            (ts, idx, metrics)
        })
        .collect();
    ordered.sort_by_key(|(ts, idx, _)| (*ts, *idx));
    ordered.into_iter().map(|(_, _, m)| m).collect()
}

/// Pure deterministic zero-token gate for scheduled cross-session synthesis (`[D82]`, `PR-01`).
///
/// Evaluates per-session post-watermark deltas strictly after `since_ms` (`recorded_at_ms > since_ms`)
/// against each session's latest snapshot at-or-before `since_ms` (preserving full snapshots when a
/// session has no pre-watermark baseline) so clean post-watermark turns on long-lived sessions never
/// re-trigger anomalies on historical cumulative counters. Excludes already-resolved findings from
/// active recurrence triggers. Returns `should_synthesize = false` (`ReflectionStatus::NothingNotable`)
/// when nothing notable occurred since `since_ms` -> strictly zero LLM tokens and zero Cards.
pub fn evaluate_synthesis_gate(
    sessions: &[SessionMetrics],
    reflections: &[ReflectionRecord],
    since_ms: u64,
) -> SynthesisGateDecision {
    let delta_sessions = post_watermark_session_deltas(sessions, since_ms);
    let new_reflections: Vec<ReflectionRecord> = reflections
        .iter()
        .filter(|r| {
            r.recorded_at_ms > since_ms && !is_synthesis_trigger_id(r.source_session_id.as_str())
        })
        .cloned()
        .collect();

    let digest = build_synthesis_digest(&delta_sessions, &new_reflections);

    let mut unresolved_defects: u32 = 0;
    let mut unresolved_categories: BTreeMap<String, u32> = BTreeMap::new();
    for rec in &new_reflections {
        if rec.status != ReflectionStatus::DefectsFound {
            continue;
        }
        for finding in &rec.findings {
            if finding.resolved_at_ms.is_some() || rec.resolved_at_ms.is_some() {
                continue;
            }
            unresolved_defects = unresolved_defects.saturating_add(1);
            let entry = unresolved_categories
                .entry(finding.category.clone())
                .or_insert(0);
            *entry = entry.saturating_add(1);
        }
    }

    let mut reasons = Vec::new();
    if digest.anomalous_sessions > 0 {
        reasons.push(format!("anomalous_sessions={}", digest.anomalous_sessions));
    }
    if unresolved_defects > 0 {
        reasons.push(format!("unresolved_defects={unresolved_defects}"));
    }
    for (cat, count) in unresolved_categories {
        if count >= DEFAULT_SYNTHESIS_RECURRING_THRESHOLD {
            reasons.push(format!("recurring_category={cat}:{count}"));
        }
    }

    if reasons.is_empty() {
        SynthesisGateDecision {
            should_synthesize: false,
            status: ReflectionStatus::NothingNotable,
            reasons,
            digest,
        }
    } else {
        SynthesisGateDecision {
            should_synthesize: true,
            status: ReflectionStatus::DefectsFound,
            reasons,
            digest,
        }
    }
}

fn tool_result_failed(res: &epsilon_proto::ToolResult) -> bool {
    !res.skipped && (res.is_error || res.exit_code.is_some_and(|code| code != 0))
}

struct ToolOccurrence<'a> {
    call: &'a ToolCall,
    failed: bool,
}

// Providers allocate IDs against projected context. Match pending calls along each
// branch, but count a declaration only once across all its descendant results.
fn tool_call_occurrences<'a>(entries: &'a [SessionEntry]) -> (Vec<ToolOccurrence<'a>>, u32) {
    enum Step<'a> {
        Visit(usize),
        UndoCall(&'a str),
        UndoResult(&'a str, usize),
    }

    // Split at the same batch boundaries as repair_unmatched_tool_calls (ADR 0021).
    // Parentless linear transcripts use append order. Only link to earlier entries.
    let mut by_id: BTreeMap<_, usize> = BTreeMap::new();
    let mut children = vec![Vec::new(); entries.len()];
    let mut stack = Vec::new();
    for (i, entry) in entries.iter().enumerate() {
        let parent = match &entry.parent_id {
            Some(id) => by_id.get(id).copied(),
            None => i.checked_sub(1),
        };
        by_id.insert(&entry.id, i);
        if matches!(
            &entry.kind,
            EntryKind::ToolCall(_)
                | EntryKind::ToolResult(_)
                | EntryKind::ModelChange { .. }
                | EntryKind::CardRef { .. }
                | EntryKind::SessionMeta(_)
        ) && let Some(parent) = parent
        {
            children[parent].push(i);
        } else {
            stack.push(Step::Visit(i));
        }
    }
    drop(by_id);

    // Iterative depth-first traversal. Undo each pending-map change after the
    // subtree, so even a fork at every result uses linear space and no recursion.
    let mut pending = BTreeMap::new();
    let mut occurrences = Vec::new();
    let mut orphan_results: u32 = 0;
    while let Some(step) = stack.pop() {
        let i = match step {
            Step::Visit(i) => i,
            Step::UndoCall(id) => {
                pending.remove(id);
                continue;
            }
            Step::UndoResult(id, index) => {
                pending.insert(id, index);
                continue;
            }
        };
        let mut declare = |call: &'a ToolCall| {
            // An AssistantPart and a standalone ToolCall can describe one call.
            if let Entry::Vacant(slot) = pending.entry(call.id.as_str()) {
                slot.insert(occurrences.len());
                occurrences.push(ToolOccurrence {
                    call,
                    failed: false,
                });
                stack.push(Step::UndoCall(&call.id));
            }
        };
        match &entries[i].kind {
            EntryKind::AssistantTurn { parts, .. } => {
                for part in parts {
                    if let AssistantPart::ToolCall(call) = part {
                        declare(call);
                    }
                }
            }
            EntryKind::ToolCall(call) => declare(call),
            EntryKind::ToolResult(res) => {
                if let Some((id, index)) = pending.remove_entry(res.call_id.as_str()) {
                    // A sibling crash repair can close the same call as a real result.
                    // Its raw error still counts, but it cannot repeat the command.
                    if res.tool == CoreTool::Bash && tool_result_failed(res) {
                        occurrences[index].failed = true;
                    }
                    stack.push(Step::UndoResult(id, index));
                } else if !res.skipped {
                    orphan_results = orphan_results.saturating_add(1);
                }
            }
            _ => {}
        }
        stack.extend(children[i].iter().copied().map(Step::Visit));
    }
    (occurrences, orphan_results)
}

fn is_error_finish_reason(reason: &str) -> bool {
    let lower = reason.to_ascii_lowercase();
    lower.contains("error") || lower.contains("failed") || lower.contains("malformed")
}

/// Normalize a bash command string for deterministic duplicate-failure grouping:
/// collapse runs of ASCII whitespace into a single space and trim ends.
fn normalize_command(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    let mut in_ws = false;
    for ch in raw.trim().chars() {
        if ch.is_ascii_whitespace() {
            if !in_ws {
                out.push(' ');
                in_ws = true;
            }
        } else {
            out.push(ch);
            in_ws = false;
        }
    }
    out
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SleepScanState {
    CommandPos,
    AfterSleep,
    Arg,
}

struct ShellWord {
    start: usize,
    end: usize,
    has_quotes_or_escapes: bool,
    is_env_assignment: bool,
}

fn is_shell_word_break(b: u8) -> bool {
    matches!(
        b,
        b' ' | b'\t' | b'\r' | b'\n' | b';' | b'&' | b'|' | b'(' | b')' | b'<' | b'>' | b'`'
    )
}

fn is_valid_env_name(name: &[u8]) -> bool {
    let Some((&first, rest)) = name.split_first() else {
        return false;
    };
    (first.is_ascii_alphabetic() || first == b'_')
        && rest.iter().all(|&b| b.is_ascii_alphanumeric() || b == b'_')
}

fn skip_single_quoted(bytes: &[u8], i: &mut usize) {
    // Advance past opening `'`.
    *i += 1;
    while *i < bytes.len() {
        if bytes[*i] == b'\'' {
            *i += 1;
            break;
        }
        *i += 1;
    }
}

fn skip_double_quoted(bytes: &[u8], i: &mut usize) {
    // Advance past opening `"`.
    *i += 1;
    while *i < bytes.len() {
        match bytes[*i] {
            b'\\' => {
                *i = (*i + 2).min(bytes.len());
            }
            b'"' => {
                *i += 1;
                break;
            }
            _ => *i += 1,
        }
    }
}

fn read_shell_word(bytes: &[u8], i: &mut usize) -> ShellWord {
    let start = *i;
    let mut has_quotes_or_escapes = false;
    let mut is_env_assignment = false;
    let mut saw_eq = false;

    while *i < bytes.len() && !is_shell_word_break(bytes[*i]) {
        match bytes[*i] {
            b'\'' => {
                has_quotes_or_escapes = true;
                skip_single_quoted(bytes, i);
            }
            b'"' => {
                has_quotes_or_escapes = true;
                skip_double_quoted(bytes, i);
            }
            b'\\' => {
                has_quotes_or_escapes = true;
                *i = (*i + 2).min(bytes.len());
            }
            b'=' if !saw_eq => {
                saw_eq = true;
                if !has_quotes_or_escapes && is_valid_env_name(&bytes[start..*i]) {
                    is_env_assignment = true;
                }
                *i += 1;
            }
            _ => *i += 1,
        }
    }

    ShellWord {
        start,
        end: *i,
        has_quotes_or_escapes,
        is_env_assignment,
    }
}

fn parse_heredoc_delimiter(bytes: &[u8], i: &mut usize) -> Option<Vec<u8>> {
    while *i < bytes.len() && matches!(bytes[*i], b' ' | b'\t' | b'\r') {
        *i += 1;
    }
    if bytes.get(*i) == Some(&b'#') {
        return None;
    }
    let mut delim = Vec::new();
    let mut quoted = false;
    while *i < bytes.len() && !is_shell_word_break(bytes[*i]) {
        match bytes[*i] {
            quote @ (b'\'' | b'"') => {
                *i += 1;
                while *i < bytes.len() && bytes[*i] != quote {
                    if quote == b'"' && bytes[*i] == b'\\' && *i + 1 < bytes.len() {
                        delim.push(bytes[*i + 1]);
                        *i += 2;
                    } else {
                        delim.push(bytes[*i]);
                        *i += 1;
                    }
                }
                if *i == bytes.len() {
                    return None;
                }
                *i += 1;
                quoted = true;
            }
            b'\\' => {
                if *i + 1 < bytes.len() && bytes[*i + 1] != b'\n' {
                    delim.push(bytes[*i + 1]);
                    *i += 2;
                } else {
                    *i += 1;
                }
            }
            b => {
                delim.push(b);
                *i += 1;
            }
        }
    }
    // Both '' and "" supply a delimiter that matches an empty line after quote removal.
    (quoted || !delim.is_empty()).then_some(delim)
}

fn skip_heredoc_bodies(bytes: &[u8], i: &mut usize, pending: &mut Vec<(Vec<u8>, bool)>) {
    for (delim, strip_tabs) in pending.drain(..) {
        while *i < bytes.len() {
            let line_start = *i;
            while *i < bytes.len() && bytes[*i] != b'\n' {
                *i += 1;
            }
            let mut line_end = *i;
            if *i < bytes.len() && bytes[*i] == b'\n' {
                *i += 1;
            }
            if line_end > line_start && bytes[line_end - 1] == b'\r' {
                line_end -= 1;
            }
            let mut candidate = &bytes[line_start..line_end];
            if strip_tabs {
                while let Some(rest) = candidate.strip_prefix(b"\t") {
                    candidate = rest;
                }
            }
            if candidate == delim.as_slice() {
                break;
            }
        }
    }
}

fn skip_redirection_target(bytes: &[u8], i: &mut usize) {
    while *i < bytes.len() && matches!(bytes[*i], b' ' | b'\t' | b'\r') {
        *i += 1;
    }
    if *i < bytes.len() && !is_shell_word_break(bytes[*i]) && bytes[*i] != b'#' {
        let _ = read_shell_word(bytes, i);
    }
}

/// Pure deterministic shell-aware `sleep <digits>` heuristic for bash commands (`[D79]`).
///
/// Skips heredoc bodies (`<<` / `<<-`), single/double-quoted strings, and unquoted `#` comments,
/// and only matches `sleep` (or a path ending in `/sleep`) followed by whitespace and ASCII digits
/// when invoked in shell command position.
fn contains_sleep_heuristic(cmd: &str) -> bool {
    let bytes = cmd.as_bytes();
    let mut i = 0usize;
    let mut state = SleepScanState::CommandPos;
    let mut pending_heredocs: Vec<(Vec<u8>, bool)> = Vec::new();

    while i < bytes.len() {
        match bytes[i] {
            b' ' | b'\t' | b'\r' => {
                i += 1;
            }
            b'\n' => {
                i += 1;
                if !pending_heredocs.is_empty() {
                    skip_heredoc_bodies(bytes, &mut i, &mut pending_heredocs);
                }
                state = SleepScanState::CommandPos;
            }
            b'#' => {
                while i < bytes.len() && bytes[i] != b'\n' {
                    i += 1;
                }
            }
            b'\\' if i + 1 < bytes.len() && bytes[i + 1] == b'\n' => {
                // Line continuation: treat as horizontal whitespace.
                i += 2;
            }
            b'\\' if i + 2 < bytes.len() && bytes[i + 1] == b'\r' && bytes[i + 2] == b'\n' => {
                i += 3;
            }
            b';' => {
                i += 1;
                if i < bytes.len() && matches!(bytes[i], b';' | b'&') {
                    i += 1;
                    if i < bytes.len() && bytes[i] == b'&' {
                        i += 1;
                    }
                }
                state = SleepScanState::CommandPos;
            }
            b'|' => {
                i += 1;
                if i < bytes.len() && matches!(bytes[i], b'|' | b'&') {
                    i += 1;
                }
                state = SleepScanState::CommandPos;
            }
            b'&' => {
                if i + 1 < bytes.len() && bytes[i + 1] == b'>' {
                    i += 2;
                    if i < bytes.len() && bytes[i] == b'>' {
                        i += 1;
                    }
                    skip_redirection_target(bytes, &mut i);
                } else {
                    i += 1;
                    if i < bytes.len() && bytes[i] == b'&' {
                        i += 1;
                    }
                    state = SleepScanState::CommandPos;
                }
            }
            b'(' | b'`' => {
                i += 1;
                state = SleepScanState::CommandPos;
            }
            b')' => {
                i += 1;
                state = SleepScanState::Arg;
            }
            b'<' => {
                if i + 2 < bytes.len() && bytes[i + 1] == b'<' && bytes[i + 2] == b'<' {
                    // Here-string `<<<`.
                    i += 3;
                    skip_redirection_target(bytes, &mut i);
                } else if i + 1 < bytes.len() && bytes[i + 1] == b'<' {
                    // Heredoc `<<` or `<<-`.
                    i += 2;
                    let strip_tabs = if i < bytes.len() && bytes[i] == b'-' {
                        i += 1;
                        true
                    } else {
                        false
                    };
                    if let Some(delim) = parse_heredoc_delimiter(bytes, &mut i) {
                        pending_heredocs.push((delim, strip_tabs));
                    }
                } else {
                    i += 1;
                    if i < bytes.len() && matches!(bytes[i], b'&' | b'>') {
                        i += 1;
                    }
                    skip_redirection_target(bytes, &mut i);
                }
            }
            b'>' => {
                i += 1;
                if i < bytes.len() && matches!(bytes[i], b'>' | b'&' | b'|') {
                    i += 1;
                }
                skip_redirection_target(bytes, &mut i);
            }
            _ => {
                let word = read_shell_word(bytes, &mut i);
                let raw = &bytes[word.start..word.end];
                match state {
                    SleepScanState::CommandPos => {
                        if !word.has_quotes_or_escapes
                            && (raw == b"sleep" || raw.ends_with(b"/sleep"))
                        {
                            state = SleepScanState::AfterSleep;
                        } else if (!word.has_quotes_or_escapes
                            && matches!(
                                raw,
                                b"then"
                                    | b"do"
                                    | b"else"
                                    | b"elif"
                                    | b"if"
                                    | b"while"
                                    | b"until"
                                    | b"!"
                                    | b"{"
                                    | b"time"
                                    | b"exec"
                            ))
                            || word.is_env_assignment
                        {
                            state = SleepScanState::CommandPos;
                        } else {
                            state = SleepScanState::Arg;
                        }
                    }
                    SleepScanState::AfterSleep => {
                        if !word.has_quotes_or_escapes
                            && raw.first().is_some_and(u8::is_ascii_digit)
                        {
                            return true;
                        }
                        state = SleepScanState::Arg;
                    }
                    SleepScanState::Arg => {}
                }
            }
        }
    }

    false
}

// -----------------------------------------------------------------------------
// Board-native reflection events, declarative `builtin:self-reflect` subscription,
// durable `delivered_op_ids` cursor, and daemon-enforced `CausalProvenance`
// (`OPP-09`, `[D79]`, `[D82]`, `[D85]`, ADR 0021, `PR-01`, `PR-02`, `PR-08`).
// -----------------------------------------------------------------------------

fn default_true() -> bool {
    true
}

fn default_max_causal_wake_depth() -> u32 {
    DEFAULT_MAX_CAUSAL_WAKE_DEPTH
}

/// Fail-closed reason why a reactive/reflection wake-up was blocked by daemon-enforced
/// [`CausalProvenance`] anti-recursion (`OPP-09`, `PR-08`, ADR 0021).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "reason", rename_all = "snake_case")]
pub enum CausalWakeRejection {
    NoRecurseInherited {
        root_trigger_id: String,
    },
    CycleDetected {
        trigger_id: String,
        causation_chain: Vec<String>,
    },
    WakeDepthExceeded {
        wake_depth: u32,
        max_wake_depth: u32,
    },
    EmptyTriggerId,
}

/// Returns `true` when `provenance` represents an active causal ancestor rather than an empty
/// uninitialized [`CausalProvenance::default()`].
pub fn is_active_provenance(provenance: &CausalProvenance) -> bool {
    !provenance.root_trigger_id.is_empty()
        || !provenance.causation_chain.is_empty()
        || provenance.wake_depth > 0
        || provenance.no_recurse_inherited
}

/// Build a PR-02 compatibility [`CausalProvenance`] for legacy pre-ADR-0021 reflector sessions
/// persisted with `SessionMeta.is_reflector == true` (`PR-02`, `PR-08`).
pub fn legacy_no_recurse_provenance(session_id: &SessionId) -> CausalProvenance {
    let root = format!("legacy_reflector_{}", session_id.as_str());
    CausalProvenance {
        root_trigger_id: root.clone(),
        causation_chain: vec![root, BUILTIN_SELF_REFLECT_SUBSCRIPTION_ID.to_owned()],
        wake_depth: 1,
        no_recurse_inherited: true,
        structural_chain: Vec::new(),
        bubble_hops: 0,
    }
}

/// Daemon-enforced causal provenance transition for a reactive/reflection wake-up
/// (`OPP-09`, `PR-01`, `PR-08`, ADR 0021).
///
/// Fails closed on:
/// - empty `next_trigger_id`
/// - `parent.no_recurse_inherited == true`
/// - direct (`A -> A`) or indirect (`A -> B -> A`) cycles via `parent.has_cycle(next_trigger_id)`
/// - `next.wake_depth > max_wake_depth`
pub fn evaluate_causal_wake(
    parent: Option<&CausalProvenance>,
    next_trigger_id: &str,
    set_no_recurse: bool,
    max_wake_depth: u32,
) -> Result<CausalProvenance, CausalWakeRejection> {
    let trimmed = next_trigger_id.trim();
    if trimmed.is_empty() {
        return Err(CausalWakeRejection::EmptyTriggerId);
    }

    match parent.filter(|p| is_active_provenance(p)) {
        None => Ok(CausalProvenance {
            root_trigger_id: trimmed.to_owned(),
            causation_chain: vec![trimmed.to_owned()],
            wake_depth: 0,
            no_recurse_inherited: set_no_recurse,
            structural_chain: Vec::new(),
            bubble_hops: 0,
        }),
        Some(p) => {
            if p.no_recurse_inherited {
                return Err(CausalWakeRejection::NoRecurseInherited {
                    root_trigger_id: p.root_trigger_id.clone(),
                });
            }
            if p.has_cycle(trimmed) {
                return Err(CausalWakeRejection::CycleDetected {
                    trigger_id: trimmed.to_owned(),
                    causation_chain: p.causation_chain.clone(),
                });
            }
            let next = p.child(trimmed, set_no_recurse);
            if next.wake_depth > max_wake_depth {
                return Err(CausalWakeRejection::WakeDepthExceeded {
                    wake_depth: next.wake_depth,
                    max_wake_depth,
                });
            }
            Ok(next)
        }
    }
}

/// Unconditionally derive server-side child [`CausalProvenance`] when a parent session spawns
/// a child session or triggers downstream work (e.g. via `bash`), defeating client/env
/// flag-stripping (`OPP-09`, `PR-08`, ADR 0021).
///
/// Passing `client_requested_no_recurse == false` NEVER clears `parent.no_recurse_inherited`,
/// NEVER clears `causation_chain`, and NEVER resets `wake_depth`.
pub fn inherit_child_session_provenance(
    parent: Option<&CausalProvenance>,
    child_trigger_id: &str,
    client_requested_no_recurse: bool,
) -> CausalProvenance {
    let trigger = if child_trigger_id.trim().is_empty() {
        "child_spawn"
    } else {
        child_trigger_id.trim()
    };
    match parent.filter(|p| is_active_provenance(p)) {
        None => CausalProvenance {
            root_trigger_id: trigger.to_owned(),
            causation_chain: vec![trigger.to_owned()],
            wake_depth: 0,
            no_recurse_inherited: client_requested_no_recurse,
            structural_chain: Vec::new(),
            bubble_hops: 0,
        },
        Some(p) => p.child(trigger, client_requested_no_recurse),
    }
}

/// Split deterministic daemon-side registry mapping `SessionId -> CausalProvenance`
/// (`OPP-09`, `PR-01`, `PR-02`, `PR-08`, `#7 §3.2`, `F2-C4`).
///
/// - `active_sessions`: NEVER FIFO-evicted while a session's disposition is non-terminal
///   (`!is_terminal()`), closing the 2048-eviction provenance bypass on long-lived coordinators.
/// - `archived_terminal_sessions` + `archived_order`: bounded at
///   `MAX_TRACKED_PROVENANCE_SESSIONS` (only terminal sessions move here via
///   [`Self::mark_session_terminal`]).
/// - Legacy PR-02 `entries`/`insertion_order` fields are migrated into `active_sessions` on
///   [`Self::normalize`].
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct CausalProvenanceRegistry {
    /// Non-evicting map of currently live (non-terminal) sessions (`F2-C4`).
    #[serde(default)]
    pub active_sessions: BTreeMap<SessionId, CausalProvenance>,
    /// Bounded archive of terminal (`Stopped`/`Killed`) sessions (`F2-C4`).
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub archived_terminal_sessions: BTreeMap<SessionId, CausalProvenance>,
    /// FIFO eviction queue strictly for `archived_terminal_sessions`.
    #[serde(default, skip_serializing_if = "VecDeque::is_empty")]
    pub archived_order: VecDeque<SessionId>,
    /// Legacy PR-02 persisted field migrated into `active_sessions` by `normalize()`.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub entries: BTreeMap<SessionId, CausalProvenance>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub insertion_order: Vec<SessionId>,
}

impl CausalProvenanceRegistry {
    /// Normalize and migrate legacy PR-02 `entries` into `active_sessions` after deserialization.
    pub fn normalize(&mut self) {
        if !self.entries.is_empty() {
            let legacy = std::mem::take(&mut self.entries);
            for (sid, prov) in legacy {
                self.merge_into_active(sid, prov);
            }
        }
        self.insertion_order.clear();

        // Ensure no session exists in both active and archived simultaneously (active wins).
        for sid in self.active_sessions.keys() {
            self.archived_terminal_sessions.remove(sid);
        }
        self.archived_order
            .retain(|sid| self.archived_terminal_sessions.contains_key(sid));
        let seen: BTreeSet<SessionId> = self.archived_order.iter().cloned().collect();
        for sid in self.archived_terminal_sessions.keys() {
            if !seen.contains(sid) {
                self.archived_order.push_back(sid.clone());
            }
        }
        self.enforce_archive_cap();
    }

    pub fn get(&self, session_id: &SessionId) -> Option<&CausalProvenance> {
        self.active_sessions
            .get(session_id)
            .or_else(|| self.archived_terminal_sessions.get(session_id))
            .or_else(|| self.entries.get(session_id))
    }

    /// Iterate all tracked `(SessionId, CausalProvenance)` pairs across active and archived maps.
    pub fn all_entries(&self) -> impl Iterator<Item = (&SessionId, &CausalProvenance)> {
        self.active_sessions
            .iter()
            .chain(self.archived_terminal_sessions.iter())
            .chain(self.entries.iter())
    }

    fn merge_into_active(&mut self, session_id: SessionId, mut provenance: CausalProvenance) {
        if let Some(existing) = self
            .active_sessions
            .get(&session_id)
            .or_else(|| self.archived_terminal_sessions.get(&session_id))
        {
            provenance.no_recurse_inherited =
                existing.no_recurse_inherited || provenance.no_recurse_inherited;
            provenance.wake_depth = existing.wake_depth.max(provenance.wake_depth);
            provenance.bubble_hops = existing.bubble_hops.max(provenance.bubble_hops);
            if provenance.structural_chain.len() < existing.structural_chain.len() {
                provenance.structural_chain = existing.structural_chain.clone();
            }
        }
        self.archived_terminal_sessions.remove(&session_id);
        self.active_sessions.insert(session_id, provenance);
    }

    /// Record or update server-side provenance for a live session in `active_sessions`, NEVER
    /// FIFO-evicting active sessions and never weakening an existing `no_recurse_inherited` bit
    /// (`PR-08`, `F2-C4`).
    pub fn register(&mut self, session_id: SessionId, provenance: CausalProvenance) {
        self.merge_into_active(session_id, provenance);
    }

    /// Move a terminal (`Stopped` / `Killed`) session from `active_sessions` into the bounded
    /// `archived_terminal_sessions` archive (`#7 §3.2`, `F2-C4`).
    pub fn mark_session_terminal(&mut self, session_id: &SessionId) {
        if let Some(prov) = self.active_sessions.remove(session_id) {
            if !self.archived_terminal_sessions.contains_key(session_id) {
                self.archived_order.push_back(session_id.clone());
            }
            self.archived_terminal_sessions
                .insert(session_id.clone(), prov);
            self.enforce_archive_cap();
        }
    }

    /// Derive and register server-side provenance for a child session spawned by `parent_session_id`,
    /// monotonically preserving `no_recurse_inherited` even if the child stripped flags (`PR-08`).
    pub fn register_child_from_parent(
        &mut self,
        parent_session_id: &SessionId,
        child_session_id: SessionId,
        child_trigger_id: &str,
        client_requested_no_recurse: bool,
    ) -> CausalProvenance {
        let parent_prov = self.get(parent_session_id).cloned();
        let child_prov = inherit_child_session_provenance(
            parent_prov.as_ref(),
            child_trigger_id,
            client_requested_no_recurse,
        );
        self.register(child_session_id, child_prov.clone());
        child_prov
    }

    /// Resolve provenance for `meta`, falling back cleanly to PR-02 `legacy_no_recurse_provenance`
    /// for pre-ADR-0021 sessions persisted with `SessionMeta.is_reflector == true`.
    pub fn resolve_for_session_meta(&self, meta: &SessionMeta) -> Option<CausalProvenance> {
        if let Some(prov) = self.get(&meta.session_id) {
            return Some(prov.clone());
        }
        if meta.is_reflector {
            return Some(legacy_no_recurse_provenance(&meta.session_id));
        }
        None
    }

    fn enforce_archive_cap(&mut self) {
        while self.archived_terminal_sessions.len() > MAX_TRACKED_PROVENANCE_SESSIONS {
            if let Some(oldest) = self.archived_order.pop_front() {
                self.archived_terminal_sessions.remove(&oldest);
            } else {
                break;
            }
        }
    }
}

/// Canonical typed Board `Event` carrying zero-token reflection triggers over a Scope's causal log
/// (`OPP-09`, `[D79]`, `[D82]`, `[D85]`, ADR 0021, `PR-01`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ReflectionBoardEvent {
    /// Globally unique causal operation identifier used for idempotent offline sync & cursor dedup.
    pub op_id: String,
    /// Monotonic Lamport logical timestamp for deterministic multi-peer merge ordering (`PR-01`).
    pub lamport_ts: u64,
    /// Origin peer identifier (deterministic tie-breaker after `lamport_ts`).
    pub origin_peer: String,
    /// Wall-clock epoch milliseconds when the event was emitted.
    pub emitted_at_ms: u64,
    /// Canonical [`BoardEventKind`] (`SessionCompleted`, `AnomalyDetected`, `ScheduleFired`, etc.).
    pub kind: BoardEventKind,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub project: Option<ProjectSlug>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub swarm_id: Option<SwarmId>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_session_id: Option<SessionId>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub schedule_id: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub reasons: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub metrics: Option<SessionMetrics>,
    /// Daemon-enforced causal provenance carried on every reactive event (`OPP-09`, `PR-08`).
    #[serde(default)]
    pub provenance: CausalProvenance,
}

impl ReflectionBoardEvent {
    /// Canonical multi-peer deterministic ordering key `(lamport_ts, origin_peer, op_id)` (`PR-01`).
    pub fn canonical_key(&self) -> (u64, &str, &str) {
        (
            self.lamport_ts,
            self.origin_peer.as_str(),
            self.op_id.as_str(),
        )
    }
}

/// Pure deterministic causal log of [`ReflectionBoardEvent`]s supporting offline multi-peer merge
/// convergence (`OPP-09`, `PR-01`, ADR 0021).
#[derive(Debug, Clone, PartialEq, Default, Serialize, Deserialize)]
pub struct ReflectionBoardLog {
    #[serde(default)]
    events_by_op: BTreeMap<String, ReflectionBoardEvent>,
    #[serde(default)]
    lamport_clock: u64,
}

impl ReflectionBoardLog {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn lamport_clock(&self) -> u64 {
        self.lamport_clock
    }

    pub fn len(&self) -> usize {
        self.events_by_op.len()
    }

    pub fn is_empty(&self) -> bool {
        self.events_by_op.is_empty()
    }

    /// Allocate the next strictly monotonic Lamport timestamp for a local event.
    pub fn next_lamport_ts(&mut self) -> u64 {
        self.lamport_clock = self.lamport_clock.saturating_add(1);
        self.lamport_clock
    }

    /// Insert a single event idempotently by `op_id`. Returns `true` iff the event was new.
    pub fn insert(&mut self, event: ReflectionBoardEvent) -> bool {
        self.lamport_clock = self.lamport_clock.max(event.lamport_ts);
        if self.events_by_op.contains_key(&event.op_id) {
            return false;
        }
        self.events_by_op.insert(event.op_id.clone(), event);
        true
    }

    /// Idempotent, commutative, associative merge of remote events (`PR-01`).
    /// Returns the number of newly inserted events.
    pub fn merge<I>(&mut self, remote_events: I) -> usize
    where
        I: IntoIterator<Item = ReflectionBoardEvent>,
    {
        let mut added = 0usize;
        for ev in remote_events {
            if self.insert(ev) {
                added += 1;
            }
        }
        added
    }

    /// Return all events in canonical `(lamport_ts, origin_peer, op_id)` order (`PR-01`).
    pub fn canonical_events(&self) -> Vec<ReflectionBoardEvent> {
        let mut out: Vec<ReflectionBoardEvent> = self.events_by_op.values().cloned().collect();
        out.sort_by(|a, b| a.canonical_key().cmp(&b.canonical_key()));
        out
    }
}

/// Declarative Board-filter subscription matching typed [`BoardEventKind`] events
/// (`OPP-09`, ADR 0021, `PR-01`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BoardEventSubscription {
    pub subscription_id: String,
    pub skill_ref: SkillRef,
    pub event_kinds: BTreeSet<BoardEventKind>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub project_filter: Option<ProjectSlug>,
    #[serde(default = "default_true")]
    pub no_recurse: bool,
    #[serde(default = "default_max_causal_wake_depth")]
    pub max_wake_depth: u32,
}

impl BoardEventSubscription {
    /// Canonical declarative `builtin:self-reflect` subscription listening to
    /// `SessionCompleted`, `AnomalyDetected`, and `ScheduleFired` with `no_recurse = true`
    /// (`OPP-09`, ADR 0021).
    pub fn builtin_self_reflect() -> Self {
        let mut event_kinds = BTreeSet::new();
        event_kinds.insert(BoardEventKind::SessionCompleted);
        event_kinds.insert(BoardEventKind::AnomalyDetected);
        event_kinds.insert(BoardEventKind::ScheduleFired);
        Self {
            subscription_id: BUILTIN_SELF_REFLECT_SUBSCRIPTION_ID.to_owned(),
            skill_ref: SkillRef {
                namespace: SkillNamespace::Builtin,
                name: "self-reflect".to_owned(),
            },
            event_kinds,
            project_filter: None,
            no_recurse: true,
            max_wake_depth: DEFAULT_MAX_CAUSAL_WAKE_DEPTH,
        }
    }

    /// Returns `true` iff `event` matches this subscription's event kind and optional project filter.
    pub fn matches_filter(&self, event: &ReflectionBoardEvent) -> bool {
        if !self.event_kinds.contains(&event.kind) {
            return false;
        }
        if let Some(ref proj) = self.project_filter
            && event.project.as_ref() != Some(proj)
        {
            return false;
        }
        true
    }
}

/// Monotonic per-`origin_peer` compacted delivery watermark `(lamport_ts, op_id)` (`PR-01`, `PR-02`).
///
/// Matches the canonical ordering `(lamport_ts, origin_peer, op_id)` of [`ReflectionBoardEvent`]:
/// once an origin's oldest delivered entries are compacted out of the bounded exact
/// `delivered_op_ids` window, this watermark advances monotonically so historical events from that
/// origin are never replayed on restart/reconnect without suppressing unseen events from other peers.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct OriginWatermark {
    pub lamport_ts: u64,
    #[serde(default)]
    pub op_id: String,
}

impl OriginWatermark {
    /// Returns `true` iff `(lamport_ts, op_id)` is at or below this compacted watermark.
    pub fn covers(&self, lamport_ts: u64, op_id: &str) -> bool {
        (lamport_ts, op_id) <= (self.lamport_ts, self.op_id.as_str())
    }
}

/// Active metadata for an entry in [`SubscriptionDeliveryCursor::delivered_op_ids`], enabling
/// deterministic per-origin watermark compaction while keeping an exact out-of-order window.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct DeliveredOpMeta {
    pub origin_peer: String,
    pub lamport_ts: u64,
}

/// Monotone watermark cursor replacing 4096-FIFO eviction (`#7 §1.2C`, LB-6, `F2-H2`, `PR-01`,
/// `PR-02`, `PR-08`).
///
/// Tracks contiguous per-peer `author_seq` progress in `delivered_clock` (`O(|peers|)` storage,
/// zero historical replay storms) plus bounded out-of-order `above_watermark_seqs` with a
/// fail-closed gap guard (`MAX_OUT_OF_ORDER_GAP_PER_PEER`). Retains read/write compatibility with
/// pre-Rev-2 `legacy_delivered_op_ids` / `delivered_op_ids` / `origin_watermarks`.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct SubscriptionDeliveryCursor {
    #[serde(default)]
    pub subscription_id: String,
    /// Contiguous per-peer `author_seq` watermark: ALL ops with `seq <= delivered_clock[peer]`
    /// are permanently marked delivered with `O(|peers|)` storage (zero FIFO eviction!).
    #[serde(default)]
    pub delivered_clock: CausalClock,
    /// Out-of-order delivered `author_seq`s strictly above `delivered_clock[peer]`.
    /// Automatically folded into `delivered_clock` whenever the contiguous prefix advances.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub above_watermark_seqs: BTreeMap<PeerId, BTreeSet<u64>>,
    /// Legacy PR-02 read-only fallback for pre-Rev-2 persisted cursors without `author_seq`.
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub legacy_delivered_op_ids: BTreeSet<String>,
    #[serde(default)]
    pub delivered_op_ids: BTreeSet<String>,
    #[serde(default)]
    pub delivered_order: Vec<String>,
    #[serde(default)]
    pub max_lamport_ts: u64,
    /// Per-`origin_peer` compacted watermarks `(lamport_ts, op_id)` (PR-02 compatibility).
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub origin_watermarks: BTreeMap<String, OriginWatermark>,
    /// Per-op `(origin_peer, lamport_ts)` metadata for entries currently in `delivered_op_ids`.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub delivered_op_meta: BTreeMap<String, DeliveredOpMeta>,
}

fn parse_author_seq_op_id(origin_peer: &str, op_id: &str) -> Option<(PeerId, u64)> {
    let rest = op_id.strip_prefix(origin_peer)?.strip_prefix(':')?;
    let seq: u64 = rest.parse().ok()?;
    if seq == 0 {
        return None;
    }
    let peer = PeerId::parse(origin_peer).ok()?;
    Some((peer, seq))
}

impl SubscriptionDeliveryCursor {
    pub fn new(subscription_id: impl Into<String>) -> Self {
        Self {
            subscription_id: subscription_id.into(),
            delivered_clock: CausalClock::new(),
            above_watermark_seqs: BTreeMap::new(),
            legacy_delivered_op_ids: BTreeSet::new(),
            delivered_op_ids: BTreeSet::new(),
            delivered_order: Vec::new(),
            max_lamport_ts: 0,
            origin_watermarks: BTreeMap::new(),
            delivered_op_meta: BTreeMap::new(),
        }
    }

    /// Fold contiguous `above_watermark_seqs` entries into `delivered_clock` for every peer.
    fn compact_all_seq_watermarks(&mut self) {
        let peers: Vec<PeerId> = self.above_watermark_seqs.keys().cloned().collect();
        for peer in peers {
            self.compact_peer_seq_watermark(&peer);
        }
    }

    fn compact_peer_seq_watermark(&mut self, peer: &PeerId) {
        let mut wm = self.delivered_clock.get(peer);
        if let Some(seqs) = self.above_watermark_seqs.get_mut(peer) {
            seqs.retain(|&s| s > wm);
            while seqs.remove(&(wm.saturating_add(1))) {
                wm = wm.saturating_add(1);
            }
            if wm > 0 {
                self.delivered_clock.entries.insert(peer.clone(), wm);
            }
            if seqs.is_empty() {
                self.above_watermark_seqs.remove(peer);
            }
        }
    }

    /// Normalize cursor state after deserialization (`PR-02`, LB-6).
    pub fn normalize(&mut self) {
        self.compact_all_seq_watermarks();

        let mut seen = BTreeSet::new();
        self.delivered_order
            .retain(|op| self.delivered_op_ids.contains(op) && seen.insert(op.clone()));
        for op in &self.delivered_op_ids {
            if seen.insert(op.clone()) {
                self.delivered_order.push(op.clone());
            }
        }
        self.delivered_op_meta
            .retain(|op, _| self.delivered_op_ids.contains(op));

        // Prune active entries already covered by `origin_watermarks[meta.origin_peer]` so
        // redundant persisted entries never waste exact-window capacity.
        let mut covered_ops = BTreeSet::new();
        for (op_id, meta) in &self.delivered_op_meta {
            if self.is_covered_by_watermark(&meta.origin_peer, meta.lamport_ts, op_id) {
                covered_ops.insert(op_id.clone());
            }
        }
        if !covered_ops.is_empty() {
            for op_id in &covered_ops {
                self.delivered_op_ids.remove(op_id);
                self.delivered_op_meta.remove(op_id);
            }
            self.delivered_order.retain(|op| !covered_ops.contains(op));
        }

        for wm in self.origin_watermarks.values() {
            self.max_lamport_ts = self.max_lamport_ts.max(wm.lamport_ts);
        }
        for meta in self.delivered_op_meta.values() {
            self.max_lamport_ts = self.max_lamport_ts.max(meta.lamport_ts);
        }
        self.enforce_cap();
    }

    /// Returns `true` iff `(peer, seq)` or `op_id` has already been delivered (`#7 §1.2C`, LB-6).
    pub fn is_delivered_seq(&self, peer: &PeerId, seq: u64, op_id: &str) -> bool {
        (seq > 0 && seq <= self.delivered_clock.get(peer))
            || self
                .above_watermark_seqs
                .get(peer)
                .is_some_and(|s| s.contains(&seq))
            || self.legacy_delivered_op_ids.contains(op_id)
            || self.delivered_op_ids.contains(op_id)
    }

    /// Record `(peer, seq)` as delivered using contiguous `CausalClock` watermark folding with a
    /// fail-closed gap guard (`#7 §1.2C`, LB-6, `F2-H2`, `PROP-F2-04`).
    ///
    /// - Returns `Ok(false)` if `seq` was already delivered (`seq <= delivered_clock[peer]` or in
    ///   `above_watermark_seqs[peer]`).
    /// - Inserts `seq` into `above_watermark_seqs[peer]` and folds contiguous `wm + 1` entries
    ///   into `delivered_clock[peer]`, removing empty peer map entries.
    /// - **Fail-Closed Gap Guard**: NEVER evicts old entries! If `above_watermark_seqs[peer].len()
    ///   > MAX_OUT_OF_ORDER_GAP_PER_PEER`, rolls back the insert and returns
    ///   `Err(CoreError::InvalidState("subscription cursor out-of-order gap exceeded; sync incomplete"))`.
    pub fn mark_delivered_seq(
        &mut self,
        peer: &PeerId,
        seq: u64,
        lamport_ts: u64,
    ) -> CoreResult<bool> {
        if seq == 0 {
            return Err(CoreError::InvalidEntry(
                "subscription cursor author_seq must be >= 1".to_owned(),
            ));
        }
        self.max_lamport_ts = self.max_lamport_ts.max(lamport_ts);
        let wm = self.delivered_clock.get(peer);
        if seq <= wm {
            return Ok(false);
        }
        if self
            .above_watermark_seqs
            .get(peer)
            .is_some_and(|s| s.contains(&seq))
        {
            return Ok(false);
        }

        // Fast path: directly advances contiguous watermark without growing out-of-order set.
        if seq == wm.saturating_add(1) {
            self.delivered_clock.entries.insert(peer.clone(), seq);
            self.compact_peer_seq_watermark(peer);
            return Ok(true);
        }

        // Out-of-order path: enforce fail-closed gap guard BEFORE retaining.
        let current_gap = self.above_watermark_seqs.get(peer).map_or(0, BTreeSet::len);
        if current_gap >= MAX_OUT_OF_ORDER_GAP_PER_PEER {
            return Err(CoreError::InvalidState(
                "subscription cursor out-of-order gap exceeded; sync incomplete".to_owned(),
            ));
        }
        self.above_watermark_seqs
            .entry(peer.clone())
            .or_default()
            .insert(seq);
        self.compact_peer_seq_watermark(peer);
        Ok(true)
    }

    /// Returns `true` iff `op_id` is present in the active exact `delivered_op_ids` window or
    /// `legacy_delivered_op_ids`. Prefer [`Self::is_delivered_seq`], [`Self::contains_event`], or
    /// [`Self::is_delivered`] for full watermark coverage across compacted history.
    pub fn contains(&self, op_id: &str) -> bool {
        self.delivered_op_ids.contains(op_id) || self.legacy_delivered_op_ids.contains(op_id)
    }

    /// Returns `true` iff `(origin_peer, lamport_ts, op_id)` is covered by the compacted
    /// per-origin watermark or contiguous `delivered_clock`.
    pub fn is_covered_by_watermark(&self, origin_peer: &str, lamport_ts: u64, op_id: &str) -> bool {
        if let Some((peer, seq)) = parse_author_seq_op_id(origin_peer, op_id)
            && seq <= self.delivered_clock.get(&peer)
        {
            return true;
        }
        self.origin_watermarks
            .get(origin_peer)
            .is_some_and(|wm| wm.covers(lamport_ts, op_id))
    }

    /// Returns `true` iff `(origin_peer, lamport_ts, op_id)` was already delivered, via contiguous
    /// `delivered_clock`, `above_watermark_seqs`, `legacy_delivered_op_ids`, exact recent
    /// `delivered_op_ids`, or `origin_watermarks`.
    pub fn is_delivered(&self, origin_peer: &str, lamport_ts: u64, op_id: &str) -> bool {
        if let Some((peer, seq)) = parse_author_seq_op_id(origin_peer, op_id)
            && self.is_delivered_seq(&peer, seq, op_id)
        {
            return true;
        }
        self.delivered_op_ids.contains(op_id)
            || self.legacy_delivered_op_ids.contains(op_id)
            || self.is_covered_by_watermark(origin_peer, lamport_ts, op_id)
    }

    /// Returns `true` iff `event` was already delivered (watermark or exact window).
    pub fn contains_event(&self, event: &ReflectionBoardEvent) -> bool {
        self.is_delivered(&event.origin_peer, event.lamport_ts, &event.op_id)
    }

    /// Legacy API: record `op_id` without `origin_peer` metadata. Prefer
    /// [`Self::mark_delivered_seq`], [`Self::mark_delivered_event`], or
    /// [`Self::mark_delivered_with_origin`].
    pub fn mark_delivered(&mut self, op_id: impl Into<String>, lamport_ts: u64) -> bool {
        let op_id = op_id.into();
        self.max_lamport_ts = self.max_lamport_ts.max(lamport_ts);
        if !self.delivered_op_ids.insert(op_id.clone()) {
            return false;
        }
        self.delivered_order.push(op_id);
        self.enforce_cap();
        true
    }

    /// Record `(op_id, origin_peer, lamport_ts)` as delivered idempotently.
    ///
    /// Fallible variant of [`Self::mark_delivered_with_origin`] that propagates fail-closed
    /// `delivered_above_watermark` gap-guard errors (`LB-6`, MF-6) instead of swallowing them.
    pub fn try_mark_delivered_with_origin(
        &mut self,
        op_id: impl Into<String>,
        origin_peer: impl Into<String>,
        lamport_ts: u64,
    ) -> CoreResult<bool> {
        let op_id = op_id.into();
        let origin_peer = origin_peer.into();
        if let Some((peer, seq)) = parse_author_seq_op_id(&origin_peer, &op_id) {
            return self.mark_delivered_seq(&peer, seq, lamport_ts);
        }
        self.max_lamport_ts = self.max_lamport_ts.max(lamport_ts);
        if self.is_delivered(&origin_peer, lamport_ts, &op_id) {
            return Ok(false);
        }
        self.delivered_op_ids.insert(op_id.clone());
        self.delivered_order.push(op_id.clone());
        self.delivered_op_meta.insert(
            op_id,
            DeliveredOpMeta {
                origin_peer,
                lamport_ts,
            },
        );
        self.enforce_cap();
        Ok(true)
    }

    /// Fallible variant of [`Self::mark_delivered_event`] propagating gap-guard errors (`LB-6`,
    /// MF-6).
    pub fn try_mark_delivered_event(&mut self, event: &ReflectionBoardEvent) -> CoreResult<bool> {
        self.try_mark_delivered_with_origin(
            event.op_id.clone(),
            event.origin_peer.clone(),
            event.lamport_ts,
        )
    }

    /// When `op_id` uses the canonical Rev-2 author-unique format `"{origin_peer}:{seq}"`,
    /// routes directly into the `O(|peers|)` contiguous `delivered_clock` watermark (`LB-6`)!
    pub fn mark_delivered_with_origin(
        &mut self,
        op_id: impl Into<String>,
        origin_peer: impl Into<String>,
        lamport_ts: u64,
    ) -> bool {
        self.try_mark_delivered_with_origin(op_id, origin_peer, lamport_ts)
            .unwrap_or(false)
    }

    /// Record `event` as delivered idempotently using its `(origin_peer, lamport_ts, op_id)`.
    pub fn mark_delivered_event(&mut self, event: &ReflectionBoardEvent) -> bool {
        self.try_mark_delivered_event(event).unwrap_or(false)
    }

    fn advance_origin_watermark(&mut self, origin_peer: &str, lamport_ts: u64, op_id: &str) {
        self.max_lamport_ts = self.max_lamport_ts.max(lamport_ts);
        let entry = self
            .origin_watermarks
            .entry(origin_peer.to_owned())
            .or_insert_with(|| OriginWatermark {
                lamport_ts,
                op_id: op_id.to_owned(),
            });
        if (lamport_ts, op_id) > (entry.lamport_ts, entry.op_id.as_str()) {
            entry.lamport_ts = lamport_ts;
            entry.op_id = op_id.to_owned();
        }
    }

    fn enforce_cap(&mut self) {
        while self.delivered_op_ids.len() > MAX_DELIVERED_EVENT_CURSORS {
            let overflow = self.delivered_op_ids.len() - MAX_DELIVERED_EVENT_CURSORS;

            // Count active metadata-bearing entries vs legacy metadata-less entries.
            let mut by_origin: BTreeMap<String, Vec<(u64, String)>> = BTreeMap::new();
            let mut meta_active_count = 0usize;
            for (op_id, meta) in &self.delivered_op_meta {
                if self.delivered_op_ids.contains(op_id) {
                    meta_active_count += 1;
                    by_origin
                        .entry(meta.origin_peer.clone())
                        .or_default()
                        .push((meta.lamport_ts, op_id.clone()));
                }
            }
            let legacy_count = self
                .delivered_op_ids
                .len()
                .saturating_sub(meta_active_count);

            // Drain oldest metadata-less legacy entries FIRST before compacting any origin with
            // metadata so upgrading a full 4,096-entry pre-watermark cursor never pins legacy IDs
            // forever or starves newly arriving origins down to a 0-entry exact out-of-order window.
            if legacy_count > 0 {
                let mut to_evict = BTreeSet::new();
                for op_id in &self.delivered_order {
                    if to_evict.len() >= overflow {
                        break;
                    }
                    if !self.delivered_op_meta.contains_key(op_id)
                        && self.delivered_op_ids.contains(op_id)
                    {
                        to_evict.insert(op_id.clone());
                    }
                }
                if to_evict.len() < overflow {
                    for op_id in &self.delivered_op_ids {
                        if to_evict.len() >= overflow {
                            break;
                        }
                        if !self.delivered_op_meta.contains_key(op_id) {
                            to_evict.insert(op_id.clone());
                        }
                    }
                }
                if !to_evict.is_empty() {
                    for op_id in &to_evict {
                        self.delivered_op_ids.remove(op_id);
                    }
                    self.delivered_order.retain(|id| !to_evict.contains(id));
                    continue;
                }
            }

            for entries in by_origin.values_mut() {
                entries.sort();
            }

            // Compact from the origin with the largest active window (tie-breaking deterministically
            // by smallest `(lamport_ts, origin_peer, op_id)`), preserving out-of-order windows for
            // all active peers (`PR-01`).
            let chosen_origin = by_origin
                .iter()
                .max_by(|(origin_a, list_a), (origin_b, list_b)| {
                    list_a.len().cmp(&list_b.len()).then_with(|| {
                        let min_a = (&list_a[0].0, origin_a.as_str(), list_a[0].1.as_str());
                        let min_b = (&list_b[0].0, origin_b.as_str(), list_b[0].1.as_str());
                        min_b.cmp(&min_a)
                    })
                })
                .map(|(origin, _)| origin.clone());

            if let Some(origin) = chosen_origin {
                let entries = by_origin.remove(&origin).unwrap_or_default();
                let batch = overflow
                    .max((entries.len() / 16).min(256))
                    .min(entries.len());
                let mut evicted = BTreeSet::new();
                for (ts, op_id) in entries.into_iter().take(batch) {
                    self.advance_origin_watermark(&origin, ts, &op_id);
                    self.delivered_op_ids.remove(&op_id);
                    self.delivered_op_meta.remove(&op_id);
                    evicted.insert(op_id);
                }
                self.delivered_order.retain(|id| !evicted.contains(id));
            } else {
                break;
            }
        }
    }
}

/// Deterministic outcome of matching one [`ReflectionBoardEvent`] against a
/// [`BoardEventSubscription`] and its durable [`SubscriptionDeliveryCursor`] (`OPP-09`, `PR-01`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum SubscriptionMatchOutcome {
    Deliver {
        subscription_id: String,
        op_id: String,
        event_kind: BoardEventKind,
        child_provenance: CausalProvenance,
    },
    FilterMismatch,
    AlreadyDelivered {
        op_id: String,
    },
    CausalBlocked {
        op_id: String,
        rejection: CausalWakeRejection,
    },
    /// Out-of-order delivery gap exceeded `MAX_ABOVE_WATERMARK_OPS`; failed closed without
    /// delivering (`LB-6`, MF-6).
    GapGuardExceeded {
        op_id: String,
        reason: String,
    },
}

/// Match `event` against `subscription`, enforce `delivered_op_ids` idempotency and
/// [`CausalProvenance`] anti-recursion, and advance `cursor` deterministically (`OPP-09`, `PR-01`).
pub fn match_and_advance_subscription(
    subscription: &BoardEventSubscription,
    cursor: &mut SubscriptionDeliveryCursor,
    event: &ReflectionBoardEvent,
) -> SubscriptionMatchOutcome {
    if !subscription.matches_filter(event) {
        return SubscriptionMatchOutcome::FilterMismatch;
    }
    if cursor.contains_event(event) {
        return SubscriptionMatchOutcome::AlreadyDelivered {
            op_id: event.op_id.clone(),
        };
    }

    let root_or_existing = if is_active_provenance(&event.provenance) {
        event.provenance.clone()
    } else {
        CausalProvenance {
            root_trigger_id: event.op_id.clone(),
            causation_chain: vec![event.op_id.clone()],
            wake_depth: 0,
            no_recurse_inherited: false,
            structural_chain: Vec::new(),
            bubble_hops: 0,
        }
    };

    match evaluate_causal_wake(
        Some(&root_or_existing),
        &subscription.subscription_id,
        subscription.no_recurse,
        subscription.max_wake_depth,
    ) {
        Ok(child_provenance) => match cursor.try_mark_delivered_event(event) {
            Ok(_) => SubscriptionMatchOutcome::Deliver {
                subscription_id: subscription.subscription_id.clone(),
                op_id: event.op_id.clone(),
                event_kind: event.kind,
                child_provenance,
            },
            Err(err) => SubscriptionMatchOutcome::GapGuardExceeded {
                op_id: event.op_id.clone(),
                reason: err.to_string(),
            },
        },
        Err(rejection) => match cursor.try_mark_delivered_event(event) {
            Ok(_) => SubscriptionMatchOutcome::CausalBlocked {
                op_id: event.op_id.clone(),
                rejection,
            },
            Err(err) => SubscriptionMatchOutcome::GapGuardExceeded {
                op_id: event.op_id.clone(),
                reason: err.to_string(),
            },
        },
    }
}

/// Drain all newly matching, causally approved events from `log` in canonical
/// `(lamport_ts, origin_peer, op_id)` order, advancing `cursor.delivered_op_ids` (`OPP-09`, `PR-01`).
pub fn drain_subscription_events(
    subscription: &BoardEventSubscription,
    cursor: &mut SubscriptionDeliveryCursor,
    log: &ReflectionBoardLog,
) -> Vec<(ReflectionBoardEvent, CausalProvenance)> {
    let mut delivered = Vec::new();
    for event in log.canonical_events() {
        if let SubscriptionMatchOutcome::Deliver {
            child_provenance, ..
        } = match_and_advance_subscription(subscription, cursor, &event)
        {
            delivered.push((event, child_provenance));
        }
    }
    delivered
}

// -----------------------------------------------------------------------------
// Pure Layer-2 zero-token telemetry calibration analyzer (scouts-next #6, PR-01).
// -----------------------------------------------------------------------------

/// Deterministic nearest-rank duration quantiles in milliseconds (`PR-01`).
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct DurationQuantiles {
    pub sample_count: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub min_ms: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub p50_ms: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub p90_ms: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub p95_ms: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub p99_ms: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_ms: Option<u64>,
}

/// Deterministic prompt prefix `cache_hit_ratio` quantiles (`PR-01`).
#[derive(Debug, Clone, PartialEq, Default, Serialize, Deserialize)]
pub struct CacheHitQuantiles {
    pub sample_count: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub p10: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub p50: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub p90: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mean: Option<f64>,
}

/// Deterministic overall and per-session tool error rate quantiles (`PR-01`).
#[derive(Debug, Clone, PartialEq, Default, Serialize, Deserialize)]
pub struct ToolErrorRateQuantiles {
    pub sessions_with_tool_calls: u32,
    pub total_tool_calls: u64,
    pub total_tool_errors: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub overall_error_rate: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub p50: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub p90: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub p95: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub p99: Option<f64>,
}

/// Single operational threshold recommendation produced by [`calibrate_telemetry`].
///
/// Unmeasured or low-sample thresholds strictly carry `recommended_value = None` and
/// `status = "TBD, measure first"` (never invented numbers, per `AGENTS.md` and `[D4]`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CalibrationRecommendation {
    pub metric: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub recommended_value: Option<f64>,
    pub unit: String,
    pub status: String,
    pub rationale: String,
}

/// Zero-token deterministic calibration report returned by `telemetry.calibrate` and
/// `epsilon telemetry calibrate [--json]` (scouts-next #6, `PR-01`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct TelemetryCalibrationReport {
    pub total_unique_sessions: u32,
    pub min_samples_required: u32,
    pub sufficient_samples: bool,
    pub session_wall_ms: DurationQuantiles,
    pub turn_duration_ms: DurationQuantiles,
    pub bash_duration_status: String,
    pub cache_hit_ratio: CacheHitQuantiles,
    pub tool_error_rate: ToolErrorRateQuantiles,
    pub recommendations: Vec<CalibrationRecommendation>,
}

fn nearest_rank_u64(sorted: &[u64], p_num: usize, p_den: usize) -> Option<u64> {
    if sorted.is_empty() {
        return None;
    }
    let rank = sorted.len().saturating_mul(p_num).div_ceil(p_den);
    let idx = rank.saturating_sub(1).min(sorted.len() - 1);
    Some(sorted[idx])
}

fn nearest_rank_f64(sorted: &[f64], p_num: usize, p_den: usize) -> Option<f64> {
    if sorted.is_empty() {
        return None;
    }
    let rank = sorted.len().saturating_mul(p_num).div_ceil(p_den);
    let idx = rank.saturating_sub(1).min(sorted.len() - 1);
    Some(sorted[idx])
}

fn compute_duration_quantiles(mut samples: Vec<u64>) -> DurationQuantiles {
    samples.sort_unstable();
    let sample_count: u32 = samples.len().try_into().unwrap_or(u32::MAX);
    DurationQuantiles {
        sample_count,
        min_ms: samples.first().copied(),
        p50_ms: nearest_rank_u64(&samples, 50, 100),
        p90_ms: nearest_rank_u64(&samples, 90, 100),
        p95_ms: nearest_rank_u64(&samples, 95, 100),
        p99_ms: nearest_rank_u64(&samples, 99, 100),
        max_ms: samples.last().copied(),
    }
}

/// Pure deterministic zero-token calibration analyzer over recorded [`SessionMetrics`]
/// (scouts-next #6, `PR-01`, `[D4]`).
///
/// Deduplicates `sessions` by `session_id` (retaining latest cumulative snapshot), computes
/// nearest-rank quantiles for session/turn durations, `cache_hit_ratio`, and tool error rates,
/// and derives empirical lease heartbeat / TTL and anomaly recommendations ONLY when measured
/// sample counts meet `min_samples`; all unmeasured or low-sample thresholds are explicitly
/// labeled `"TBD, measure first"`.
pub fn calibrate_telemetry(
    sessions: &[SessionMetrics],
    min_samples: usize,
) -> TelemetryCalibrationReport {
    let min_samples = min_samples.max(1);
    let dedup = deduplicate_sessions_latest(sessions);
    let total_unique_sessions: u32 = dedup.len().try_into().unwrap_or(u32::MAX);
    let sufficient_samples = dedup.len() >= min_samples;

    let mut wall_samples: Vec<u64> = Vec::new();
    let mut turn_dur_samples: Vec<u64> = Vec::new();
    let mut cache_samples: Vec<f64> = Vec::new();
    let mut cache_sum: f64 = 0.0;
    let mut total_tool_calls: u64 = 0;
    let mut total_tool_errors: u64 = 0;
    let mut session_err_rates: Vec<f64> = Vec::new();

    for s in &dedup {
        if s.wall_ms > 0 {
            wall_samples.push(s.wall_ms);
            if s.turns > 0 {
                turn_dur_samples.push(s.wall_ms / u64::from(s.turns));
            }
        }
        if s.prompt_tokens > 0 && s.cache_hit_ratio.is_finite() {
            let clamped = s.cache_hit_ratio.clamp(0.0, 1.0);
            cache_samples.push(clamped);
            cache_sum += clamped;
        }
        total_tool_calls = total_tool_calls.saturating_add(u64::from(s.tool_calls));
        total_tool_errors = total_tool_errors.saturating_add(u64::from(s.tool_errors));
        if s.tool_calls > 0 {
            let rate = (f64::from(s.tool_errors) / f64::from(s.tool_calls)).clamp(0.0, 1.0);
            session_err_rates.push(rate);
        }
    }

    let session_wall_ms = compute_duration_quantiles(wall_samples);
    let turn_duration_ms = compute_duration_quantiles(turn_dur_samples);

    cache_samples.sort_by(f64::total_cmp);
    let cache_count: u32 = cache_samples.len().try_into().unwrap_or(u32::MAX);
    let cache_hit_ratio = CacheHitQuantiles {
        sample_count: cache_count,
        p10: nearest_rank_f64(&cache_samples, 10, 100),
        p50: nearest_rank_f64(&cache_samples, 50, 100),
        p90: nearest_rank_f64(&cache_samples, 90, 100),
        mean: if !cache_samples.is_empty() {
            Some((cache_sum / (cache_samples.len() as f64)).clamp(0.0, 1.0))
        } else {
            None
        },
    };

    session_err_rates.sort_by(f64::total_cmp);
    let sessions_with_tool_calls: u32 = session_err_rates.len().try_into().unwrap_or(u32::MAX);
    let overall_error_rate = if total_tool_calls > 0 {
        Some(((total_tool_errors as f64) / (total_tool_calls as f64)).clamp(0.0, 1.0))
    } else {
        None
    };
    let tool_error_rate = ToolErrorRateQuantiles {
        sessions_with_tool_calls,
        total_tool_calls,
        total_tool_errors,
        overall_error_rate,
        p50: nearest_rank_f64(&session_err_rates, 50, 100),
        p90: nearest_rank_f64(&session_err_rates, 90, 100),
        p95: nearest_rank_f64(&session_err_rates, 95, 100),
        p99: nearest_rank_f64(&session_err_rates, 99, 100),
    };

    let mut recommendations = Vec::new();

    // 1. Lease TTL & heartbeat derived from empirical turn_duration_ms p99 when enough samples exist.
    if (turn_duration_ms.sample_count as usize) >= min_samples
        && let Some(p99_ms) = turn_duration_ms.p99_ms
        && p99_ms > 0
    {
        let ttl_ms = p99_ms;
        let heartbeat_ms = (ttl_ms / 3).max(1);
        recommendations.push(CalibrationRecommendation {
            metric: "lease_ttl_ms".to_owned(),
            recommended_value: Some(ttl_ms as f64),
            unit: "ms".to_owned(),
            status: "calibrated".to_owned(),
            rationale: format!(
                "Empirical turn_duration_ms p99 across {} session(s)",
                turn_duration_ms.sample_count
            ),
        });
        recommendations.push(CalibrationRecommendation {
            metric: "lease_heartbeat_ms".to_owned(),
            recommended_value: Some(heartbeat_ms as f64),
            unit: "ms".to_owned(),
            status: "calibrated".to_owned(),
            rationale: format!(
                "Derived as lease_ttl_ms / 3 (3-heartbeat liveness budget over empirical turn p99={}ms)",
                ttl_ms
            ),
        });
    } else {
        recommendations.push(CalibrationRecommendation {
            metric: "lease_ttl_ms".to_owned(),
            recommended_value: None,
            unit: "ms".to_owned(),
            status: TBD_MEASURE_FIRST.to_owned(),
            rationale: format!(
                "Insufficient turn duration samples ({} < min_samples={min_samples}); {TBD_MEASURE_FIRST}",
                turn_duration_ms.sample_count
            ),
        });
        recommendations.push(CalibrationRecommendation {
            metric: "lease_heartbeat_ms".to_owned(),
            recommended_value: None,
            unit: "ms".to_owned(),
            status: TBD_MEASURE_FIRST.to_owned(),
            rationale: format!(
                "Insufficient turn duration samples ({} < min_samples={min_samples}); {TBD_MEASURE_FIRST}",
                turn_duration_ms.sample_count
            ),
        });
    }

    // 2. Low cache-hit anomaly threshold derived from empirical cache_hit_ratio p10.
    if (cache_hit_ratio.sample_count as usize) >= min_samples
        && let Some(p10) = cache_hit_ratio.p10
    {
        recommendations.push(CalibrationRecommendation {
            metric: "low_cache_hit_ratio".to_owned(),
            recommended_value: Some(p10),
            unit: "ratio".to_owned(),
            status: "calibrated".to_owned(),
            rationale: format!(
                "Empirical p10 of cache_hit_ratio across {} prompt-bearing session(s)",
                cache_hit_ratio.sample_count
            ),
        });
    } else {
        recommendations.push(CalibrationRecommendation {
            metric: "low_cache_hit_ratio".to_owned(),
            recommended_value: None,
            unit: "ratio".to_owned(),
            status: TBD_MEASURE_FIRST.to_owned(),
            rationale: format!(
                "Insufficient prompt-bearing cache samples ({} < min_samples={min_samples}); {TBD_MEASURE_FIRST}",
                cache_hit_ratio.sample_count
            ),
        });
    }

    // 3. Unmeasured operational fields remain explicitly labeled "TBD, measure first".
    recommendations.push(CalibrationRecommendation {
        metric: "bash_command_duration_ms".to_owned(),
        recommended_value: None,
        unit: "ms".to_owned(),
        status: TBD_MEASURE_FIRST.to_owned(),
        rationale: format!(
            "Per-bash-call durations are not yet recorded in SessionMetrics (only session wall_ms/turns); {TBD_MEASURE_FIRST}"
        ),
    });
    recommendations.push(CalibrationRecommendation {
        metric: "lease_pre_expiry_margin_ms".to_owned(),
        recommended_value: None,
        unit: "ms".to_owned(),
        status: TBD_MEASURE_FIRST.to_owned(),
        rationale: format!(
            "Foreground killpg teardown latency is not yet recorded in SessionMetrics; {TBD_MEASURE_FIRST}"
        ),
    });
    recommendations.push(CalibrationRecommendation {
        metric: "causal_wake_depth_limit".to_owned(),
        recommended_value: None,
        unit: "count".to_owned(),
        status: TBD_MEASURE_FIRST.to_owned(),
        rationale: format!(
            "Multi-agent causal fan-out depth is not yet recorded in SessionMetrics; {TBD_MEASURE_FIRST}"
        ),
    });

    TelemetryCalibrationReport {
        total_unique_sessions,
        min_samples_required: min_samples.try_into().unwrap_or(u32::MAX),
        sufficient_samples,
        session_wall_ms,
        turn_duration_ms,
        bash_duration_status: TBD_MEASURE_FIRST.to_owned(),
        cache_hit_ratio,
        tool_error_rate,
        recommendations,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use epsilon_proto::{
        EntryId, ModelConfig, ReflectionFinding, ReflectionTarget, SessionId, TokenUsage,
        ToolResult,
    };
    use serde_json::json;

    fn sample_meta(session_id: &str, is_reflector: bool) -> SessionMeta {
        SessionMeta {
            session_id: SessionId::from(session_id),
            project_key: "0123456789abcdef".to_owned(),
            workspace_path: "/work/epsilon".to_owned(),
            title: None,
            model: ModelConfig::new("gemini-4-neon"),
            created_at_ms: 100,
            head_id: Some(EntryId::from("ent-0")),
            swarm_id: None,
            agent_name: Some("worker-a".to_owned()),
            is_reflector,
            direnv_mode: None,
        }
    }

    fn entry(id: &str, ts_ms: u64, kind: EntryKind) -> SessionEntry {
        SessionEntry {
            id: EntryId::from(id),
            parent_id: None,
            ts_ms,
            kind,
            idempotency_key: None,
        }
    }

    fn bash_call(id: &str, command: &str) -> ToolCall {
        ToolCall {
            id: id.into(),
            tool: CoreTool::Bash,
            arguments: json!({ "command": command }),
            thought_signature: None,
        }
    }

    fn tool_turn(calls: impl IntoIterator<Item = ToolCall>) -> EntryKind {
        EntryKind::AssistantTurn {
            parts: calls.into_iter().map(AssistantPart::ToolCall).collect(),
            usage: None,
            finish_reason: None,
        }
    }

    fn bash_result(id: &str, exit_code: Option<i32>) -> EntryKind {
        EntryKind::ToolResult(ToolResult {
            call_id: id.into(),
            tool: CoreTool::Bash,
            output: String::new(),
            is_error: exit_code.is_some_and(|code| code != 0),
            skipped: exit_code.is_none(),
            exit_code,
            spilled_log_path: None,
            task_id: None,
            image: None,
        })
    }

    // Each row names its parent's index in append order, with SessionMeta at zero.
    fn tool_metrics(rows: impl IntoIterator<Item = (usize, EntryKind)>) -> SessionMetrics {
        let meta = sample_meta("sess-tools", false);
        let mut entries = vec![entry("ent-0", 100, EntryKind::SessionMeta(meta.clone()))];
        for (parent, kind) in rows {
            let i = entries.len();
            let mut next = entry(&format!("ent-{i}"), 100 + i as u64, kind);
            next.parent_id = Some(entries[parent].id.clone());
            entries.push(next);
        }
        extract_session_metrics_with_context(
            &meta,
            &entries,
            None,
            Some(SessionOutcome::Completed),
            200,
            100,
        )
    }

    #[test]
    fn reused_call_id_after_compaction_groups_only_matching_failures() {
        let compact = EntryKind::Compaction {
            summary: "checkpoint".into(),
            replaces_through_id: EntryId::from("ent-2"),
        };
        let metrics = tool_metrics([
            (0, tool_turn([bash_call("same", "exit 8")])),
            (1, bash_result("same", Some(8))),
            (2, compact),
            (3, tool_turn([bash_call("same", "exit 7")])),
            (4, bash_result("same", Some(7))),
        ]);
        assert_eq!(metrics.tool_calls, 2);
        assert_eq!(metrics.tool_errors, 2);
        assert_eq!(metrics.repeated_failed_cmds, 0);
        assert!(!should_reflect(&metrics, ReflectionPolicy::OnAnomaly, None).should_reflect);
    }

    #[test]
    fn reused_call_id_after_success_preserves_a_real_repeat_and_sleep() {
        let metrics = tool_metrics([
            (0, tool_turn([bash_call("same", "true")])),
            (1, bash_result("same", Some(0))),
            (
                2,
                EntryKind::Compaction {
                    summary: "checkpoint".into(),
                    replaces_through_id: EntryId::from("ent-2"),
                },
            ),
            (3, tool_turn([bash_call("same", "sleep 1 && exit 7")])),
            (4, bash_result("same", Some(7))),
            (5, tool_turn([bash_call("other", "sleep  1 && exit 7")])),
            (6, bash_result("other", Some(7))),
        ]);
        assert_eq!(metrics.tool_calls, 3);
        assert_eq!(metrics.tool_errors, 2);
        assert_eq!(metrics.repeated_failed_cmds, 1);
        assert_eq!(metrics.sleep_calls, 2);
    }

    #[test]
    fn reused_call_id_on_sibling_branches_restores_the_parent_batch() {
        let metrics = tool_metrics([
            (0, tool_turn([bash_call("same", "exit 8")])),
            (0, tool_turn([bash_call("same", "exit 7")])),
            (2, bash_result("same", Some(7))),
            (1, bash_result("same", Some(8))),
        ]);
        assert_eq!(metrics.tool_calls, 2);
        assert_eq!(metrics.tool_errors, 2);
        assert_eq!(metrics.repeated_failed_cmds, 0);
    }

    #[test]
    fn pending_calls_deduplicate_dual_records_and_consume_skips() {
        let sleep = bash_call("same", "sleep 1");
        let metrics = tool_metrics([
            (0, tool_turn([bash_call("first", "exit 7"), sleep.clone()])),
            (1, bash_result("first", Some(7))),
            (2, EntryKind::ToolCall(sleep.clone())),
            (3, bash_result("same", None)),
            (4, EntryKind::ToolCall(sleep)),
            (5, bash_result("same", Some(0))),
            (6, bash_result("orphan", None)),
            (7, bash_result("orphan", Some(7))),
        ]);
        assert_eq!(metrics.tool_calls, 4);
        assert_eq!(metrics.sleep_calls, 2);
        assert_eq!(metrics.tool_errors, 2);
        assert_eq!(metrics.repeated_failed_cmds, 0);
    }

    #[test]
    fn sibling_crash_repair_counts_an_error_without_repeating_the_call() {
        let image = ToolCall {
            id: "same".into(),
            tool: CoreTool::ViewImage,
            arguments: json!({ "path": "image.png" }),
            thought_signature: None,
        };
        let skipped = ToolResult {
            call_id: "same".into(),
            tool: CoreTool::ViewImage,
            output: String::new(),
            is_error: false,
            skipped: true,
            exit_code: None,
            spilled_log_path: None,
            task_id: None,
            image: None,
        };
        let turn = tool_turn([bash_call("same", "exit 7")]);
        let repair =
            crate::repair_unmatched_tool_calls(&[entry("ent-3", 103, turn.clone())], 105, || {
                EntryId::from("ent-5")
            })
            .pop()
            .expect("interrupted call");
        let mut rows = vec![
            (0, tool_turn([image])),
            (1, EntryKind::ToolResult(skipped)),
            (0, turn),
            (3, bash_result("same", Some(7))),
            (3, repair.kind),
        ];
        let metrics = tool_metrics(rows.clone());
        assert_eq!(metrics.tool_calls, 2);
        assert_eq!(metrics.tool_errors, 2);
        assert_eq!(metrics.repeated_failed_cmds, 0);
        assert!(!should_reflect(&metrics, ReflectionPolicy::OnAnomaly, None).should_reflect);

        rows.push((0, tool_turn([bash_call("same", "exit 7")])));
        rows.push((6, bash_result("same", Some(7))));
        assert_eq!(tool_metrics(rows).repeated_failed_cmds, 1);
    }

    #[test]
    fn forks_at_each_result_preserve_pending_calls_through_model_and_card_entries() {
        let batch = 64;
        let calls = (0..batch).map(|i| bash_call(&i.to_string(), "true"));
        let mut rows = vec![(0, tool_turn(calls))];
        for i in 0..batch {
            rows.push((i + 1, bash_result(&i.to_string(), Some(0))));
        }
        for i in 0..batch {
            for anchor in [
                EntryKind::ModelChange {
                    model: ModelConfig::new("gemini-4-neon"),
                },
                EntryKind::CardRef {
                    scope_id: epsilon_proto::ScopeId::new("scope").unwrap(),
                    card_id: format!("card-{i}"),
                    role: Default::default(),
                    tool_call_id: None,
                    title: None,
                    media_type: None,
                    file_count: None,
                },
            ] {
                rows.push((i + 1, anchor));
                rows.push((rows.len(), bash_result(&i.to_string(), Some(0))));
            }
        }
        let metrics = tool_metrics(rows);
        assert_eq!(metrics.tool_calls, batch as u32);
        assert_eq!(metrics.tool_errors, 0);
        assert_eq!(metrics.repeated_failed_cmds, 0);
    }

    #[test]
    fn zero_recursion_invariant_holds_under_all_policies() {
        let noisy_metrics = SessionMetrics {
            session_id: SessionId::from("sess-reflector"),
            project: Some(ProjectSlug::from("epsilon")),
            swarm_id: None,
            agent_name: Some("self-reflect".to_owned()),
            recorded_at_ms: 1000,
            turns: 5,
            tool_calls: 10,
            tool_errors: 8,
            repeated_failed_cmds: 3,
            cache_hit_ratio: 0.05,
            sleep_calls: 2,
            compactions: 1,
            prompt_tokens: 50_000,
            cached_tokens: 2_500,
            output_tokens: 1_000,
            total_tokens: 51_000,
            wall_ms: 5_000,
            outcome: SessionOutcome::Error,
        };

        let no_recurse_prov = CausalProvenance {
            root_trigger_id: "ev-root".to_owned(),
            causation_chain: vec![
                "ev-root".to_owned(),
                BUILTIN_SELF_REFLECT_SUBSCRIPTION_ID.to_owned(),
            ],
            wake_depth: 1,
            no_recurse_inherited: true,
            structural_chain: Vec::new(),
            bubble_hops: 0,
        };
        let cycle_prov = CausalProvenance {
            root_trigger_id: "ev-root".to_owned(),
            causation_chain: vec![
                "ev-root".to_owned(),
                BUILTIN_SELF_REFLECT_SUBSCRIPTION_ID.to_owned(),
            ],
            wake_depth: 1,
            no_recurse_inherited: false,
            structural_chain: Vec::new(),
            bubble_hops: 0,
        };
        let deep_prov = CausalProvenance {
            root_trigger_id: "ev-root".to_owned(),
            causation_chain: vec![
                "ev-root".to_owned(),
                "a".to_owned(),
                "b".to_owned(),
                "c".to_owned(),
                "d".to_owned(),
            ],
            wake_depth: DEFAULT_MAX_CAUSAL_WAKE_DEPTH,
            no_recurse_inherited: false,
            structural_chain: Vec::new(),
            bubble_hops: 0,
        };

        for policy in [
            ReflectionPolicy::Always,
            ReflectionPolicy::OnAnomaly,
            ReflectionPolicy::Off,
        ] {
            let d1 = should_reflect(&noisy_metrics, policy, Some(&no_recurse_prov));
            assert!(
                !d1.should_reflect,
                "PR-08 no_recurse violated for {policy:?}"
            );
            assert_eq!(d1.reasons, vec!["causal_no_recurse_inherited"]);

            let d2 = should_reflect(&noisy_metrics, policy, Some(&cycle_prov));
            assert!(
                !d2.should_reflect,
                "PR-08 cycle check violated for {policy:?}"
            );
            assert_eq!(d2.reasons, vec!["causal_cycle_detected"]);

            let d3 = should_reflect(&noisy_metrics, policy, Some(&deep_prov));
            assert!(
                !d3.should_reflect,
                "PR-08 wake_depth check violated for {policy:?}"
            );
            assert_eq!(
                d3.reasons,
                vec![format!(
                    "causal_wake_depth_exceeded={DEFAULT_MAX_CAUSAL_WAKE_DEPTH}"
                )]
            );
        }
    }

    #[test]
    fn on_anomaly_gate_distinguishes_clean_and_anomalous_sessions() {
        let clean = SessionMetrics {
            session_id: SessionId::from("sess-clean"),
            project: Some(ProjectSlug::from("epsilon")),
            swarm_id: None,
            agent_name: Some("maker".to_owned()),
            recorded_at_ms: 1_000,
            turns: 4,
            tool_calls: 6,
            tool_errors: 1,
            repeated_failed_cmds: 0,
            cache_hit_ratio: 0.80,
            sleep_calls: 0,
            compactions: 0,
            prompt_tokens: 30_000,
            cached_tokens: 24_000,
            output_tokens: 1_500,
            total_tokens: 31_500,
            wall_ms: 2_000,
            outcome: SessionOutcome::Completed,
        };
        let clean_dec = should_reflect(&clean, ReflectionPolicy::OnAnomaly, None);
        assert!(!clean_dec.should_reflect);
        assert!(clean_dec.reasons.is_empty());

        assert!(
            should_reflect(&clean, ReflectionPolicy::Always, None).should_reflect,
            "Always reflects non-empty non-reflector session"
        );
        assert!(
            !should_reflect(&clean, ReflectionPolicy::Off, None).should_reflect,
            "Off never reflects"
        );

        let with_repeat = SessionMetrics {
            repeated_failed_cmds: 1,
            ..clean.clone()
        };
        let dec = should_reflect(&with_repeat, ReflectionPolicy::OnAnomaly, None);
        assert!(dec.should_reflect);
        assert_eq!(dec.reasons, vec!["repeated_failed_cmds=1"]);

        let with_sleep = SessionMetrics {
            sleep_calls: 2,
            ..clean.clone()
        };
        let dec = should_reflect(&with_sleep, ReflectionPolicy::OnAnomaly, None);
        assert!(dec.should_reflect);
        assert_eq!(dec.reasons, vec!["sleep_calls=2"]);

        let with_error = SessionMetrics {
            outcome: SessionOutcome::Error,
            ..clean.clone()
        };
        let dec = should_reflect(&with_error, ReflectionPolicy::OnAnomaly, None);
        assert!(dec.should_reflect);
        assert_eq!(dec.reasons, vec!["session_error_outcome"]);

        let with_tool_errors = SessionMetrics {
            tool_errors: 3,
            ..clean.clone()
        };
        let dec = should_reflect(&with_tool_errors, ReflectionPolicy::OnAnomaly, None);
        assert!(dec.should_reflect);
        assert_eq!(dec.reasons, vec!["tool_errors=3"]);

        let with_low_cache = SessionMetrics {
            turns: 3,
            prompt_tokens: 25_000,
            cached_tokens: 18_500,
            cache_hit_ratio: 0.74,
            ..clean.clone()
        };
        let dec = should_reflect(&with_low_cache, ReflectionPolicy::OnAnomaly, None);
        assert!(dec.should_reflect);
        assert_eq!(dec.reasons, vec!["low_cache_hit_ratio=0.740"]);

        let at_threshold_cache = SessionMetrics {
            turns: 3,
            prompt_tokens: 25_000,
            cached_tokens: 18_750,
            cache_hit_ratio: 0.75,
            ..clean
        };
        let dec = should_reflect(&at_threshold_cache, ReflectionPolicy::OnAnomaly, None);
        assert!(!dec.should_reflect);
    }

    #[test]
    fn extract_session_metrics_counts_all_signals_deterministically() {
        let meta = sample_meta("sess-42", false);
        let entries = vec![
            entry("ent-0", 100, EntryKind::SessionMeta(meta.clone())),
            entry(
                "ent-1",
                110,
                EntryKind::UserMessage {
                    text: "run tests".to_owned(),
                    mode: Default::default(),

                    from: None,
                    delegated_by: None,
                },
            ),
            entry(
                "ent-2",
                120,
                EntryKind::AssistantTurn {
                    parts: vec![
                        AssistantPart::ToolCall(ToolCall {
                            id: "call-1".to_owned(),
                            tool: CoreTool::Bash,
                            arguments: json!({ "command": "cargo   test -p foo" }),
                            thought_signature: None,
                        }),
                        AssistantPart::ToolCall(ToolCall {
                            id: "call-2".to_owned(),
                            tool: CoreTool::Bash,
                            arguments: json!({ "command": "echo hi && sleep 5" }),
                            thought_signature: None,
                        }),
                    ],
                    usage: Some(TokenUsage {
                        prompt_tokens: 10_000,
                        cached_tokens: 5_000,
                        thought_tokens: 100,
                        output_tokens: 500,
                        total_tokens: 10_600,
                    }),
                    finish_reason: Some("STOP".to_owned()),
                },
            ),
            entry(
                "ent-3",
                130,
                EntryKind::ToolResult(ToolResult {
                    call_id: "call-1".to_owned(),
                    tool: CoreTool::Bash,
                    output: "failed".to_owned(),
                    is_error: false,
                    skipped: false,
                    exit_code: Some(1),
                    spilled_log_path: None,
                    task_id: None,
                    image: None,
                }),
            ),
            entry(
                "ent-4",
                140,
                EntryKind::ToolResult(ToolResult {
                    call_id: "call-2".to_owned(),
                    tool: CoreTool::Bash,
                    output: "hi".to_owned(),
                    is_error: false,
                    skipped: false,
                    exit_code: Some(0),
                    spilled_log_path: None,
                    task_id: None,
                    image: None,
                }),
            ),
            entry(
                "ent-5",
                150,
                EntryKind::AssistantTurn {
                    parts: vec![AssistantPart::ToolCall(ToolCall {
                        id: "call-3".to_owned(),
                        tool: CoreTool::Bash,
                        arguments: json!({ "command": "cargo test -p foo" }),
                        thought_signature: None,
                    })],
                    usage: Some(TokenUsage {
                        prompt_tokens: 10_000,
                        cached_tokens: 7_000,
                        thought_tokens: 0,
                        output_tokens: 200,
                        total_tokens: 10_200,
                    }),
                    finish_reason: Some("STOP".to_owned()),
                },
            ),
            entry(
                "ent-6",
                160,
                EntryKind::ToolResult(ToolResult {
                    call_id: "call-3".to_owned(),
                    tool: CoreTool::Bash,
                    output: "failed again".to_owned(),
                    is_error: true,
                    skipped: false,
                    exit_code: Some(101),
                    spilled_log_path: None,
                    task_id: None,
                    image: None,
                }),
            ),
            entry(
                "ent-7",
                170,
                EntryKind::Compaction {
                    summary: "compacted".to_owned(),
                    replaces_through_id: EntryId::from("ent-4"),
                },
            ),
            entry(
                "ent-8",
                180,
                EntryKind::AssistantTurn {
                    parts: vec![AssistantPart::Text {
                        text: "done".to_owned(),
                        thought_signature: None,
                    }],
                    usage: None,
                    finish_reason: Some("STOP".to_owned()),
                },
            ),
        ];

        let m = extract_session_metrics(&meta, &entries, 500, 400);
        assert_eq!(m.session_id, SessionId::from("sess-42"));
        assert_eq!(m.turns, 3);
        assert_eq!(m.tool_calls, 3);
        assert_eq!(m.tool_errors, 2);
        assert_eq!(m.repeated_failed_cmds, 1);
        assert_eq!(m.sleep_calls, 1);
        assert_eq!(m.compactions, 1);
        assert_eq!(m.prompt_tokens, 20_000);
        assert_eq!(m.cached_tokens, 12_000);
        assert_eq!(m.output_tokens, 700);
        assert_eq!(m.total_tokens, 20_800);
        assert!((m.cache_hit_ratio - 0.6).abs() < 1e-9);
        assert_eq!(m.wall_ms, 400);
        assert_eq!(m.outcome, SessionOutcome::Completed);

        // Sleep heuristic edge cases
        assert!(contains_sleep_heuristic("sleep 10"));
        assert!(contains_sleep_heuristic("foo && /bin/sleep 0.5"));
        assert!(!contains_sleep_heuristic("nosleep 5"));
        assert!(!contains_sleep_heuristic("cmd --sleep 5"));
        assert!(!contains_sleep_heuristic("sleep forever"));
    }

    #[test]
    fn build_synthesis_digest_is_deterministic_and_sorts_categories() {
        let s1 = SessionMetrics {
            session_id: SessionId::from("sess-1"),
            project: Some(ProjectSlug::from("epsilon")),
            swarm_id: None,
            agent_name: None,
            recorded_at_ms: 100,
            turns: 2,
            tool_calls: 2,
            tool_errors: 0,
            repeated_failed_cmds: 0,
            cache_hit_ratio: 0.80,
            sleep_calls: 0,
            compactions: 0,
            prompt_tokens: 10_000,
            cached_tokens: 8_000,
            output_tokens: 200,
            total_tokens: 10_200,
            wall_ms: 500,
            outcome: SessionOutcome::Completed,
        };
        let s2 = SessionMetrics {
            session_id: SessionId::from("sess-2"),
            tool_errors: 4,
            repeated_failed_cmds: 1,
            sleep_calls: 2,
            cache_hit_ratio: 0.20,
            cached_tokens: 2_000,
            outcome: SessionOutcome::Error,
            ..s1.clone()
        };
        let r1 = ReflectionRecord {
            reflection_id: "refl-1".to_owned(),
            source_session_id: SessionId::from("sess-1"),
            reflector_session_id: None,
            project: Some(ProjectSlug::from("epsilon")),
            swarm_id: None,
            recorded_at_ms: 110,
            status: ReflectionStatus::NothingNotable,
            summary: "Clean.".to_owned(),
            findings: vec![],
            emitted_card_ids: vec![],
            suppressed_defect_keys: vec![],
            resolved_by_commit: None,
            resolved_at_ms: None,
            recurrence_count: 0,
        };
        let r2 = ReflectionRecord {
            reflection_id: "refl-2".to_owned(),
            source_session_id: SessionId::from("sess-2"),
            reflector_session_id: Some(SessionId::from("sess-refl-2")),
            project: Some(ProjectSlug::from("epsilon")),
            swarm_id: None,
            recorded_at_ms: 210,
            status: ReflectionStatus::DefectsFound,
            summary: "Two issues.".to_owned(),
            findings: vec![
                ReflectionFinding {
                    category: "tool_error".to_owned(),
                    summary: "CLI flag confusion".to_owned(),
                    evidence: "exit_code=2".to_owned(),
                    target: ReflectionTarget::Coordinator,
                    proposed_fix: None,
                    defect_key: None,
                    card_id: None,
                    resolved_by_commit: None,
                    resolved_at_ms: None,
                    recurrence_count: 0,
                },
                ReflectionFinding {
                    category: "harness_bug".to_owned(),
                    summary: "Stale lock".to_owned(),
                    evidence: "ent-4".to_owned(),
                    target: ReflectionTarget::Coordinator,
                    proposed_fix: None,
                    defect_key: None,
                    card_id: None,
                    resolved_by_commit: None,
                    resolved_at_ms: None,
                    recurrence_count: 0,
                },
                ReflectionFinding {
                    category: "tool_error".to_owned(),
                    summary: "Second CLI error".to_owned(),
                    evidence: "exit_code=2".to_owned(),
                    target: ReflectionTarget::Owner,
                    proposed_fix: None,
                    defect_key: None,
                    card_id: None,
                    resolved_by_commit: None,
                    resolved_at_ms: None,
                    recurrence_count: 0,
                },
            ],
            emitted_card_ids: vec!["card-1".to_owned()],
            suppressed_defect_keys: vec![],
            resolved_by_commit: None,
            resolved_at_ms: None,
            recurrence_count: 0,
        };

        let digest = build_synthesis_digest(&[s1, s2], &[r1, r2]);
        assert_eq!(digest.total_sessions, 2);
        assert_eq!(digest.anomalous_sessions, 1);
        assert_eq!(digest.total_reflections, 2);
        assert_eq!(digest.nothing_notable_count, 1);
        assert_eq!(digest.defects_found_count, 1);
        assert_eq!(digest.total_tool_errors, 4);
        assert_eq!(digest.total_repeated_failed_cmds, 1);
        assert_eq!(digest.total_sleep_calls, 2);
        assert!((digest.avg_cache_hit_ratio - 0.50).abs() < 1e-9);
        assert_eq!(
            digest.recurring_categories,
            vec![("tool_error".to_owned(), 2), ("harness_bug".to_owned(), 1)]
        );
        assert!(!digest.suggested_focus.is_empty());
    }

    #[test]
    fn build_synthesis_digest_deduplicates_sessions_and_guards_nan_cache_ratio() {
        let turn1 = SessionMetrics {
            session_id: SessionId::from("sess-multi"),
            project: Some(ProjectSlug::from("epsilon")),
            swarm_id: None,
            agent_name: None,
            recorded_at_ms: 100,
            turns: 1,
            tool_calls: 1,
            tool_errors: 1,
            repeated_failed_cmds: 0,
            cache_hit_ratio: 0.40,
            sleep_calls: 1,
            compactions: 0,
            prompt_tokens: 1_000,
            cached_tokens: 400,
            output_tokens: 100,
            total_tokens: 1_100,
            wall_ms: 100,
            outcome: SessionOutcome::Completed,
        };
        // Later cumulative snapshot for the same session_id replaces turn1!
        let turn2 = SessionMetrics {
            recorded_at_ms: 200,
            turns: 2,
            tool_calls: 2,
            tool_errors: 2,
            sleep_calls: 1,
            cache_hit_ratio: 0.60,
            ..turn1.clone()
        };
        // Separate session with NaN cache_hit_ratio must not poison average!
        let nan_session = SessionMetrics {
            session_id: SessionId::from("sess-nan"),
            recorded_at_ms: 300,
            tool_errors: 0,
            sleep_calls: 0,
            cache_hit_ratio: f64::NAN,
            prompt_tokens: 5_000,
            ..turn1.clone()
        };

        let digest = build_synthesis_digest(&[turn1, turn2, nan_session], &[]);
        assert_eq!(digest.total_sessions, 2);
        assert_eq!(digest.anomalous_sessions, 1);
        assert_eq!(digest.total_tool_errors, 2);
        assert_eq!(digest.total_sleep_calls, 1);
        assert!(digest.avg_cache_hit_ratio.is_finite());
        assert!((digest.avg_cache_hit_ratio - 0.60).abs() < 1e-9);
    }

    #[test]
    fn contains_sleep_heuristic_matches_real_command_positions_only() {
        // True positives: real `sleep <digits>` in shell command position.
        for cmd in [
            "sleep 5",
            "sleep 0.5",
            "cmd && sleep 1",
            "cmd || sleep 3",
            "cmd | sleep 2",
            "cmd & sleep 1",
            "echo hi; sleep 4",
            "(sleep 1)",
            "while true; do sleep 2; done",
            "if true; then sleep 1; fi",
            "if false; then echo ok; else sleep 2; fi",
            "if false; then echo ok; elif sleep 1; then echo ok; fi",
            "FOO=1 sleep 5",
            "FOO=\"bar baz\" BAR=2 sleep 0.5",
            "foo && /bin/sleep 0.5",
            "cat <<'EOF'\necho ok\nEOF\nsleep 1",
            "echo \"a\\\"b\" && sleep 2",
            "# comment with <<EOF\nsleep 1",
        ] {
            assert!(
                contains_sleep_heuristic(cmd),
                "expected true for real sleep command: {cmd:?}"
            );
        }

        // False positives that MUST return false: heredocs, quotes, comments, args.
        for cmd in [
            "python3 - <<'PY'\nprint(\"sleep 0\")\nPY",
            "cat <<'EOF'\nsleep 5\nEOF",
            "cat <<EOF\nsleep 5\nEOF",
            "cat <<\"END\"\nsleep 5\nEND",
            "cat <<-EOF\n\tsleep 5\n\tEOF",
            "echo \"sleep 5\"",
            "echo \"foo \\\"sleep 5\\\" bar\"",
            "echo 'sleep 10'",
            "# sleep 5",
            "echo hi # sleep 5",
            "grep \"sleep 3\" foo.rs",
            "grep sleep 3 foo.rs",
            "nosleep 5",
            "cmd --sleep 5",
            "sleep forever",
            "sleep\n5",
            "echo $(date) sleep 5",
            "A=\"sleep 5\" echo ok",
            "cat <<< \"sleep 5\"",
            "",
            "\"unterminated sleep 5",
            "'unterminated sleep 5",
            "cat <<EOF\nsleep 5",
        ] {
            assert!(
                !contains_sleep_heuristic(cmd),
                "expected false for non-command/quoted/heredoc sleep: {cmd:?}"
            );
        }
    }

    #[test]
    fn sleep_metrics_respect_empty_heredoc_delimiters() {
        let meta = sample_meta("sess-heredoc", false);
        for (cmd, has_sleep) in [
            ("read -r payload <<''\nsleep 1\n\n", false),
            ("read -r payload << \"\"\nsleep 1\n\n", false),
            ("read -r payload <<-''\n\tsleep 1\n\t\n", false),
            ("read -r payload <<''\n\t\nsleep 1\n\n", false),
            ("read -r payload <<-''\n \nsleep 1\n\n", false),
            ("read -r payload <<''\ndata\n\nsleep 2\n", true),
            ("read -r payload <<-\"\"\n\tdata\n\t\nsleep 2\n", true),
            (
                "read -r payload <<'END' <<''\ndata\nEND\nsleep 1\n\n",
                false,
            ),
            (
                "read -r payload <<'' <<END\ndata\n\nvalue\nEND\nsleep 2\n",
                true,
            ),
            ("read -r payload <<< 'sleep 1'\n", false),
            ("read -r payload <<< ''\nsleep 2\n", true),
        ] {
            let call = ToolCall {
                id: "call-1".to_owned(),
                tool: CoreTool::Bash,
                arguments: json!({ "command": cmd }),
                thought_signature: None,
            };
            let entries = [entry("ent-0", 110, EntryKind::ToolCall(call))];
            let metrics = extract_session_metrics(&meta, &entries, 120, 20);
            assert_eq!(metrics.sleep_calls, u32::from(has_sleep), "{cmd:?}");
            let decision = should_reflect(&metrics, ReflectionPolicy::OnAnomaly, None);
            assert_eq!(decision.should_reflect, has_sleep, "{cmd:?}");
        }
    }

    #[test]
    fn heredoc_delimiter_rejects_missing_or_incomplete_words() {
        for raw in [
            "",
            "  \n",
            ";",
            "# comment",
            "\\\n",
            "'",
            "\"",
            "'incomplete",
            "\"incomplete",
        ] {
            assert_eq!(
                parse_heredoc_delimiter(raw.as_bytes(), &mut 0),
                None,
                "{raw:?}"
            );
        }
    }

    fn make_finding(category: &str, summary: &str, defect_key: Option<&str>) -> ReflectionFinding {
        ReflectionFinding {
            category: category.to_owned(),
            summary: summary.to_owned(),
            evidence: "ent-1: exit_code=1".to_owned(),
            target: ReflectionTarget::Coordinator,
            proposed_fix: None,
            defect_key: defect_key.map(ToOwned::to_owned),
            card_id: None,
            resolved_by_commit: None,
            resolved_at_ms: None,
            recurrence_count: 0,
        }
    }

    fn make_defect_record(
        refl_id: &str,
        recorded_at_ms: u64,
        project: Option<&str>,
        findings: Vec<ReflectionFinding>,
        emitted_card_ids: Vec<String>,
    ) -> ReflectionRecord {
        ReflectionRecord {
            reflection_id: refl_id.to_owned(),
            source_session_id: SessionId::from(format!("sess-{refl_id}")),
            reflector_session_id: None,
            project: project.map(ProjectSlug::from),
            swarm_id: None,
            recorded_at_ms,
            status: ReflectionStatus::DefectsFound,
            summary: "Defect found".to_owned(),
            findings,
            emitted_card_ids,
            suppressed_defect_keys: vec![],
            resolved_by_commit: None,
            resolved_at_ms: None,
            recurrence_count: 0,
        }
    }

    #[test]
    fn synthesis_focus_counts_distinct_reflections_even_when_cards_are_suppressed() {
        let key = "harness_bug:retry";
        let first = make_defect_record(
            "refl-a",
            1,
            Some("api"),
            vec![make_finding("harness_bug", "First", Some(key))],
            vec!["card-a".into()],
        );
        let repeated = make_finding(
            "harness_bug",
            "Different summary",
            Some(" Harness_Bug:Retry "),
        );
        let mut second = make_defect_record(
            "refl-b",
            2,
            Some("api"),
            vec![
                make_finding("tool_error", "Other", None),
                repeated.clone(),
                repeated,
            ],
            vec![],
        );
        second.suppressed_defect_keys.push(key.into());
        let mut records = vec![first, second.clone(), second];
        let gate = evaluate_synthesis_gate(&[], &records, 0);
        assert!(gate.should_synthesize);
        assert_eq!(
            gate.reasons,
            [
                "unresolved_defects=7",
                "recurring_category=harness_bug:5",
                "recurring_category=tool_error:2"
            ]
        );
        assert_eq!(gate.digest.total_reflections, 3);
        assert_eq!(
            gate.digest.recurring_categories,
            [("harness_bug".into(), 5), ("tool_error".into(), 2)]
        );
        assert_eq!(
            gate.digest.suggested_focus[0],
            "Investigate recurring 'harness_bug' defect in project 'api' (2 unresolved reflections, latest refl-b findings[1])"
        );
        records.reverse();
        assert_eq!(gate.digest, build_synthesis_digest(&[], &records));
    }

    #[test]
    fn synthesis_focus_only_counts_coordinator_reports_after_the_latest_project_fix() {
        let report = |id, at, project| {
            make_defect_record(
                id,
                at,
                Some(project),
                vec![make_finding("tool_error", "Flag", Some("tool_error:flag"))],
                vec![],
            )
        };
        let mut records = vec![
            report("old", 1, "api"),
            report("boundary", 3, "api"),
            report("new", 4, "api"),
            report("other", 5, "web"),
        ];
        let mut fixed = report("fixed", 2, "api");
        fixed.findings[0].resolved_at_ms = Some(3);
        records.push(fixed);
        let mut owner = report("question", 5, "api");
        owner.findings[0].target = ReflectionTarget::Owner;
        records.push(owner);
        let has_repeat = |records: &[ReflectionRecord]| {
            build_synthesis_digest(&[], records)
                .suggested_focus
                .iter()
                .any(|s| s.contains("unresolved reflections"))
        };
        assert!(!has_repeat(&records));
        records.push(report("again", 6, "api"));
        assert!(has_repeat(&records));
        records.last_mut().unwrap().resolved_at_ms = Some(7);
        assert!(!has_repeat(&records));
    }

    #[test]
    fn synthesis_focus_keeps_summary_keys_and_unsafe_references_private() {
        let finding = make_finding("tool_error", "Private value", None);
        let mut saved = finding.clone();
        saved.defect_key = Some(normalize_defect_key(&finding));
        saved.card_id = Some("private\ncard".into());
        let mut records = vec![
            make_defect_record("legacy", 1, None, vec![finding], vec![]),
            make_defect_record("saved", 2, None, vec![saved], vec![]),
        ];
        let focus =
            |records: &[ReflectionRecord]| build_synthesis_digest(&[], records).suggested_focus;
        assert_eq!(
            focus(&records)[0],
            "Investigate recurring 'tool_error' defect (2 unresolved reflections, latest saved findings[0])"
        );
        records[1].reflection_id = "private\nref".into();
        assert_eq!(
            focus(&records),
            ["Investigate recurring defect category 'tool_error' (2 finding(s))"]
        );
        for invalid in ["private\nkey", " "] {
            for r in &mut records {
                r.reflection_id = format!("safe-{}", r.recorded_at_ms);
                r.findings[0].defect_key = Some(invalid.into());
            }
            assert_eq!(
                focus(&records),
                ["Investigate recurring defect category 'tool_error' (2 finding(s))"]
            );
        }
    }

    #[test]
    fn normalize_defect_key_is_deterministic_bounded_and_handles_explicit_or_fallback() {
        let explicit = make_finding("tool_error", "Ignored", Some("  Tool_Error:Patch.Flag-1  "));
        assert_eq!(normalize_defect_key(&explicit), "tool_error:patch.flag-1");

        let auto = make_finding(
            "harness_bug",
            "  Ephemeral worktree CWD deleted!! (swarm kill) ",
            None,
        );
        assert_eq!(
            normalize_defect_key(&auto),
            "harness_bug:ephemeral-worktree-cwd-deleted-swarm-kill"
        );

        let symbols_only = make_finding("tool_error", "!!! ??? ---", None);
        assert_eq!(
            normalize_defect_key(&symbols_only),
            "tool_error:unspecified"
        );

        let huge_summary = "a".repeat(300);
        let bounded = make_finding("harness_bug", &huge_summary, None);
        let key = normalize_defect_key(&bounded);
        assert!(key.len() <= MAX_DEFECT_KEY_LEN);
        assert!(epsilon_proto::reflection::is_valid_defect_key(&key));
    }

    #[test]
    fn check_defect_suppression_enforces_open_card_and_latest_cooldown() {
        let mut f1 = make_finding("harness_bug", "Stale worktree cwd", None);
        f1.card_id = Some("card-open-1".to_owned());
        let r1 = make_defect_record(
            "r1",
            1_000,
            Some("epsilon"),
            vec![f1],
            vec!["card-open-1".to_owned()],
        );

        let key = normalize_defect_key(&r1.findings[0]);
        let open_cards = BTreeSet::from(["card-open-1".to_owned()]);
        assert_eq!(
            check_defect_suppression(&key, std::slice::from_ref(&r1), &open_cards, 2_000, 10_000),
            Some(DefectSuppressionReason::OpenCard {
                card_id: "card-open-1".to_owned()
            })
        );

        // Once card is closed and defect resolved at t=2_000 with cooldown 10_000 -> suppressed until 12_000.
        let mut r1_resolved = r1;
        r1_resolved.findings[0].resolved_at_ms = Some(2_000);
        r1_resolved.findings[0].resolved_by_commit = Some("abc1234".to_owned());
        let no_open = BTreeSet::new();
        assert_eq!(
            check_defect_suppression(
                &key,
                std::slice::from_ref(&r1_resolved),
                &no_open,
                11_999,
                10_000
            ),
            Some(DefectSuppressionReason::CooldownActive {
                resolved_at_ms: 2_000,
                cooldown_until_ms: 12_000,
            })
        );
        // At exact boundary 12_000 -> cooldown expired -> allowed!
        assert_eq!(
            check_defect_suppression(&key, &[r1_resolved], &no_open, 12_000, 10_000),
            None
        );
    }

    #[test]
    fn verify_reflection_outcomes_tracks_awaiting_verified_and_recurred() {
        let mut f_verified = make_finding("harness_bug", "Bug A", Some("harness_bug:a"));
        f_verified.resolved_at_ms = Some(2_000);
        f_verified.resolved_by_commit = Some("aaa1111".to_owned());

        let mut f_recurred = make_finding("tool_error", "Bug B", Some("tool_error:b"));
        f_recurred.resolved_at_ms = Some(2_000);
        f_recurred.resolved_by_commit = Some("bbb2222".to_owned());

        let mut f_awaiting = make_finding("flaky_test", "Bug C", Some("flaky_test:c"));
        f_awaiting.resolved_at_ms = Some(9_000);
        f_awaiting.resolved_by_commit = Some("ccc3333".to_owned());

        let f_unresolved = make_finding("prompt_gap", "Bug D", Some("prompt_gap:d"));

        let r1 = make_defect_record(
            "r1",
            1_000,
            Some("epsilon"),
            vec![f_verified, f_recurred, f_awaiting, f_unresolved],
            vec![],
        );
        // Post-fix recurrence of Bug B at t=4_000
        let r2 = make_defect_record(
            "r2",
            4_000,
            Some("epsilon"),
            vec![make_finding(
                "tool_error",
                "Bug B again",
                Some("tool_error:b"),
            )],
            vec![],
        );

        let clean_post_fix = SessionMetrics {
            session_id: SessionId::from("sess-post-1"),
            project: Some(ProjectSlug::from("epsilon")),
            swarm_id: None,
            agent_name: None,
            recorded_at_ms: 3_000,
            turns: 2,
            tool_calls: 2,
            tool_errors: 0,
            repeated_failed_cmds: 0,
            cache_hit_ratio: 0.9,
            sleep_calls: 0,
            compactions: 0,
            prompt_tokens: 1_000,
            cached_tokens: 900,
            output_tokens: 100,
            total_tokens: 1_100,
            wall_ms: 100,
            outcome: SessionOutcome::Completed,
        };
        let other_proj = SessionMetrics {
            session_id: SessionId::from("sess-other"),
            project: Some(ProjectSlug::from("other")),
            recorded_at_ms: 10_000,
            ..clean_post_fix.clone()
        };

        let report = verify_reflection_outcomes(&[r1, r2], &[clean_post_fix, other_proj]);
        assert_eq!(report.total_defects, 4);
        assert_eq!(report.unresolved_defects, 1);
        assert_eq!(report.resolved_defects, 3);
        assert_eq!(report.verified_non_recurring, 1);
        assert_eq!(report.recurred_defects, 1);
        assert_eq!(report.awaiting_verification, 1);
        assert_eq!(report.outcomes.len(), 3);
        // Sorted deterministically by defect_key: flaky_test:c, harness_bug:a, tool_error:b
        assert_eq!(report.outcomes[0].defect_key, "flaky_test:c");
        assert_eq!(
            report.outcomes[0].status,
            OutcomeVerificationStatus::AwaitingPostFixSessions
        );
        assert_eq!(report.outcomes[1].defect_key, "harness_bug:a");
        assert_eq!(
            report.outcomes[1].status,
            OutcomeVerificationStatus::VerifiedNonRecurring
        );
        assert_eq!(report.outcomes[1].post_fix_sessions, 1);
        assert_eq!(report.outcomes[1].recurrence_count, 0);
        assert_eq!(report.outcomes[2].defect_key, "tool_error:b");
        assert_eq!(
            report.outcomes[2].status,
            OutcomeVerificationStatus::Recurred
        );
        assert_eq!(report.outcomes[2].recurrence_count, 1);
    }

    #[test]
    fn evaluate_synthesis_gate_stays_silent_on_clean_and_resolved_records() {
        let clean = SessionMetrics {
            session_id: SessionId::from("sess-clean"),
            project: Some(ProjectSlug::from("epsilon")),
            swarm_id: None,
            agent_name: None,
            recorded_at_ms: 2_000,
            turns: 2,
            tool_calls: 2,
            tool_errors: 0,
            repeated_failed_cmds: 0,
            cache_hit_ratio: 0.9,
            sleep_calls: 0,
            compactions: 0,
            prompt_tokens: 1_000,
            cached_tokens: 900,
            output_tokens: 100,
            total_tokens: 1_100,
            wall_ms: 100,
            outcome: SessionOutcome::Completed,
        };
        let mut resolved_finding = make_finding("tool_error", "Fixed issue", None);
        resolved_finding.resolved_at_ms = Some(2_500);
        let r_resolved = make_defect_record(
            "r-res",
            2_100,
            Some("epsilon"),
            vec![resolved_finding],
            vec![],
        );

        // Only clean session + already-resolved defect after watermark -> strictly NothingNotable!
        let quiet = evaluate_synthesis_gate(std::slice::from_ref(&clean), &[r_resolved], 1_000);
        assert!(!quiet.should_synthesize);
        assert_eq!(quiet.status, ReflectionStatus::NothingNotable);
        assert!(quiet.reasons.is_empty());

        // New anomalous session + recurring unresolved defects -> triggers synthesis!
        let anom = SessionMetrics {
            session_id: SessionId::from("sess-anom"),
            recorded_at_ms: 3_000,
            sleep_calls: 1,
            ..clean
        };
        let r_unres = make_defect_record(
            "r-unres",
            3_100,
            Some("epsilon"),
            vec![
                make_finding("tool_error", "Flag error 1", None),
                make_finding("tool_error", "Flag error 2", None),
            ],
            vec![],
        );
        let active = evaluate_synthesis_gate(&[anom], &[r_unres], 2_500);
        assert!(active.should_synthesize);
        assert_eq!(active.status, ReflectionStatus::DefectsFound);
        assert!(active.reasons.iter().any(|r| r == "anomalous_sessions=1"));
        assert!(active.reasons.iter().any(|r| r == "unresolved_defects=2"));
        assert!(
            active
                .reasons
                .iter()
                .any(|r| r == "recurring_category=tool_error:2")
        );

        // Synthesis-authored findings (both canonical `BoardEventKind::ScheduleFired` trigger ID
        // and legacy pre-ADR-0021 `"sys-reflection-synthesis"` for PR-02) MUST NOT self-trigger
        // another synthesis run on the next cron tick (`PR-08`).
        let canonical_trigger = synthesis_schedule_trigger_id("sched-1", 4_000);
        assert!(is_synthesis_trigger_id(&canonical_trigger));
        assert!(is_synthesis_trigger_id(SCHEDULE_FIRED_SYNTHESIS_TARGET));
        assert!(is_synthesis_trigger_id("sys-reflection-synthesis"));
        assert!(!is_synthesis_trigger_id("sess-normal-1"));
        assert!(canonical_trigger.len() <= 64);

        for src_id in [canonical_trigger.as_str(), "sys-reflection-synthesis"] {
            let mut synth_self = make_defect_record(
                "r-synth-self",
                4_000,
                Some("epsilon"),
                vec![make_finding("harness_bug", "Cross-session pattern", None)],
                vec![],
            );
            synth_self.source_session_id = SessionId::from(src_id);
            let no_loop = evaluate_synthesis_gate(&[], &[synth_self], 3_500);
            assert!(
                !no_loop.should_synthesize,
                "synthesis-authored reflection '{src_id}' must never re-trigger scheduled synthesis"
            );
            assert_eq!(no_loop.status, ReflectionStatus::NothingNotable);
            assert!(no_loop.reasons.is_empty());
        }
    }

    #[test]
    fn causal_provenance_blocks_direct_indirect_cycles_depth_and_flag_stripping() {
        // Direct cycle A -> A
        let root_a = evaluate_causal_wake(None, "agent:a", false, 4).expect("root A");
        assert_eq!(
            evaluate_causal_wake(Some(&root_a), "agent:a", false, 4),
            Err(CausalWakeRejection::CycleDetected {
                trigger_id: "agent:a".to_owned(),
                causation_chain: vec!["agent:a".to_owned()],
            })
        );

        // Indirect cycle A -> B -> A
        let wake_b = evaluate_causal_wake(Some(&root_a), "agent:b", false, 4).expect("A -> B");
        assert_eq!(wake_b.wake_depth, 1);
        assert_eq!(
            evaluate_causal_wake(Some(&wake_b), "agent:a", false, 4),
            Err(CausalWakeRejection::CycleDetected {
                trigger_id: "agent:a".to_owned(),
                causation_chain: vec!["agent:a".to_owned(), "agent:b".to_owned()],
            })
        );

        // Depth cap enforcement
        let wake_c = evaluate_causal_wake(Some(&wake_b), "agent:c", false, 2).expect("depth 2");
        assert_eq!(wake_c.wake_depth, 2);
        assert_eq!(
            evaluate_causal_wake(Some(&wake_c), "agent:d", false, 2),
            Err(CausalWakeRejection::WakeDepthExceeded {
                wake_depth: 3,
                max_wake_depth: 2,
            })
        );

        // Server-side child provenance inheritance defeats bash flag-stripping
        let mut reg = CausalProvenanceRegistry::default();
        let refl_sid = SessionId::from("refl_sess_1");
        let refl_prov = evaluate_causal_wake(
            Some(&root_a),
            BUILTIN_SELF_REFLECT_SUBSCRIPTION_ID,
            true,
            DEFAULT_MAX_CAUSAL_WAKE_DEPTH,
        )
        .expect("reflector wake");
        assert!(refl_prov.no_recurse_inherited);
        reg.register(refl_sid.clone(), refl_prov);

        // Child spawned by reflector passes `client_requested_no_recurse = false` (flag stripped!)
        let child_sid = SessionId::from("child_from_bash");
        let child_prov =
            reg.register_child_from_parent(&refl_sid, child_sid.clone(), "bash:child", false);
        assert!(
            child_prov.no_recurse_inherited,
            "flag-stripping must never clear server-side no_recurse_inherited"
        );
        assert_eq!(child_prov.wake_depth, 2);
        assert!(child_prov.has_cycle(BUILTIN_SELF_REFLECT_SUBSCRIPTION_ID));

        assert_eq!(
            evaluate_causal_wake(
                Some(&child_prov),
                BUILTIN_SELF_REFLECT_SUBSCRIPTION_ID,
                true,
                DEFAULT_MAX_CAUSAL_WAKE_DEPTH
            ),
            Err(CausalWakeRejection::NoRecurseInherited {
                root_trigger_id: "agent:a".to_owned(),
            })
        );
    }

    #[test]
    fn board_subscription_matches_events_and_dedups_via_durable_cursor() {
        let sub = BoardEventSubscription::builtin_self_reflect();
        let mut cursor = SubscriptionDeliveryCursor::new(BUILTIN_SELF_REFLECT_SUBSCRIPTION_ID);
        let mut log = ReflectionBoardLog::new();

        let ev_completed = ReflectionBoardEvent {
            op_id: "op-1".to_owned(),
            lamport_ts: log.next_lamport_ts(),
            origin_peer: "peer-a".to_owned(),
            emitted_at_ms: 1_000,
            kind: BoardEventKind::SessionCompleted,
            project: Some(ProjectSlug::from("epsilon")),
            swarm_id: None,
            source_session_id: Some(SessionId::from("s1")),
            schedule_id: None,
            reasons: vec![],
            metrics: None,
            provenance: CausalProvenance::default(),
        };
        let ev_stall = ReflectionBoardEvent {
            op_id: "op-2".to_owned(),
            lamport_ts: log.next_lamport_ts(),
            origin_peer: "peer-a".to_owned(),
            emitted_at_ms: 1_100,
            kind: BoardEventKind::StallDetected,
            project: Some(ProjectSlug::from("epsilon")),
            swarm_id: None,
            source_session_id: None,
            schedule_id: None,
            reasons: vec![],
            metrics: None,
            provenance: CausalProvenance::default(),
        };
        let ev_schedule = ReflectionBoardEvent {
            op_id: "op-3".to_owned(),
            lamport_ts: log.next_lamport_ts(),
            origin_peer: "peer-a".to_owned(),
            emitted_at_ms: 1_200,
            kind: BoardEventKind::ScheduleFired,
            project: Some(ProjectSlug::from("epsilon")),
            swarm_id: None,
            source_session_id: None,
            schedule_id: Some("sched-1".to_owned()),
            reasons: vec!["anomalous_sessions=1".to_owned()],
            metrics: None,
            provenance: CausalProvenance::default(),
        };

        assert!(log.insert(ev_completed.clone()));
        assert!(log.insert(ev_stall));
        assert!(log.insert(ev_schedule));

        let delivered = drain_subscription_events(&sub, &mut cursor, &log);
        assert_eq!(delivered.len(), 2);
        assert_eq!(delivered[0].0.op_id, "op-1");
        assert!(delivered[0].1.no_recurse_inherited);
        assert_eq!(delivered[1].0.op_id, "op-3");
        assert!(cursor.contains("op-1"));
        assert!(!cursor.contains("op-2"));
        assert!(cursor.contains("op-3"));

        // Re-draining after JSON restart yields zero duplicates.
        let json = serde_json::to_string(&cursor).expect("serialize cursor");
        let mut reloaded: SubscriptionDeliveryCursor =
            serde_json::from_str(&json).expect("deserialize cursor");
        reloaded.normalize();
        let replay = drain_subscription_events(&sub, &mut reloaded, &log);
        assert!(replay.is_empty());
        assert_eq!(
            match_and_advance_subscription(&sub, &mut reloaded, &ev_completed),
            SubscriptionMatchOutcome::AlreadyDelivered {
                op_id: "op-1".to_owned()
            }
        );
    }

    fn make_reflection_event(
        op_id: impl Into<String>,
        origin_peer: impl Into<String>,
        lamport_ts: u64,
        kind: BoardEventKind,
    ) -> ReflectionBoardEvent {
        ReflectionBoardEvent {
            op_id: op_id.into(),
            lamport_ts,
            origin_peer: origin_peer.into(),
            emitted_at_ms: 1_000 + lamport_ts,
            kind,
            project: Some(ProjectSlug::from("epsilon")),
            swarm_id: None,
            source_session_id: Some(SessionId::from(format!("s-{lamport_ts}"))),
            schedule_id: None,
            reasons: vec![],
            metrics: None,
            provenance: CausalProvenance::default(),
        }
    }

    #[test]
    fn subscription_cursor_prevents_replay_storm_beyond_4096_events_across_restart() {
        let sub = BoardEventSubscription::builtin_self_reflect();
        let mut cursor = SubscriptionDeliveryCursor::new(BUILTIN_SELF_REFLECT_SUBSCRIPTION_ID);
        let mut log = ReflectionBoardLog::new();

        const TOTAL_EVENTS: u64 = 5_000;
        for i in 1..=TOTAL_EVENTS {
            let ts = log.next_lamport_ts();
            assert!(log.insert(make_reflection_event(
                format!("op-a-{i:05}"),
                "peer-a",
                ts,
                BoardEventKind::SessionCompleted,
            )));
        }

        let delivered = drain_subscription_events(&sub, &mut cursor, &log);
        assert_eq!(delivered.len(), TOTAL_EVENTS as usize);
        assert!(
            cursor.delivered_op_ids.len() <= MAX_DELIVERED_EVENT_CURSORS,
            "active delivered_op_ids must remain bounded at <= {MAX_DELIVERED_EVENT_CURSORS}"
        );
        assert!(
            cursor.origin_watermarks.contains_key("peer-a"),
            "compaction must advance peer-a monotonic watermark"
        );

        // Serialize, reload across simulated daemon restart, normalize, and re-scan ALL 5,000 events.
        let json = serde_json::to_string(&cursor).expect("serialize cursor");
        let mut reloaded: SubscriptionDeliveryCursor =
            serde_json::from_str(&json).expect("deserialize cursor");
        reloaded.normalize();

        let replayed = drain_subscription_events(&sub, &mut reloaded, &log);
        assert!(
            replayed.is_empty(),
            "re-scanning all {TOTAL_EVENTS} historical events after restart must yield ZERO replays, got {}",
            replayed.len()
        );

        // Verify every single event (both watermark-compacted and active-window) returns AlreadyDelivered.
        for ev in log.canonical_events() {
            assert_eq!(
                match_and_advance_subscription(&sub, &mut reloaded, &ev),
                SubscriptionMatchOutcome::AlreadyDelivered {
                    op_id: ev.op_id.clone()
                },
                "historical event '{}' must report AlreadyDelivered",
                ev.op_id
            );
        }
    }

    #[test]
    fn subscription_cursor_delivers_offline_merged_lower_lamport_peer_after_compaction() {
        let sub = BoardEventSubscription::builtin_self_reflect();
        let mut cursor = SubscriptionDeliveryCursor::new(BUILTIN_SELF_REFLECT_SUBSCRIPTION_ID);
        let mut log_a = ReflectionBoardLog::new();
        let mut log_b = ReflectionBoardLog::new();

        // Peer A delivers 5,000 events locally (>4096 cap), advancing peer-a's watermark.
        for i in 1..=5_000u64 {
            let ts = log_a.next_lamport_ts();
            log_a.insert(make_reflection_event(
                format!("op-a-{i:05}"),
                "peer-a",
                ts,
                BoardEventKind::SessionCompleted,
            ));
        }
        assert_eq!(
            drain_subscription_events(&sub, &mut cursor, &log_a).len(),
            5_000
        );

        // Persist & reload cursor across restart.
        let json = serde_json::to_string(&cursor).expect("serialize cursor");
        let mut cursor: SubscriptionDeliveryCursor =
            serde_json::from_str(&json).expect("deserialize cursor");
        cursor.normalize();

        // Offline Peer B produced 25 events with much LOWER lamport_ts (1..=25)!
        for i in 1..=25u64 {
            let ts = log_b.next_lamport_ts();
            log_b.insert(make_reflection_event(
                format!("op-b-{i:05}"),
                "peer-b",
                ts,
                BoardEventKind::AnomalyDetected,
            ));
        }

        // Partition heals: merge Peer B's lower-lamport events into Peer A's log.
        log_a.merge(log_b.canonical_events());

        let newly_delivered = drain_subscription_events(&sub, &mut cursor, &log_a);
        assert_eq!(
            newly_delivered.len(),
            25,
            "all 25 offline-merged events from peer-b must be delivered despite lower lamport_ts"
        );
        assert!(
            newly_delivered
                .iter()
                .all(|(ev, _)| ev.origin_peer == "peer-b"),
            "zero peer-a historical events may replay during peer-b merge"
        );

        // Persist & reload again, re-drain entire 5,025-event log -> strictly zero replays.
        let json2 = serde_json::to_string(&cursor).expect("serialize cursor 2");
        let mut cursor2: SubscriptionDeliveryCursor =
            serde_json::from_str(&json2).expect("deserialize cursor 2");
        cursor2.normalize();
        assert!(drain_subscription_events(&sub, &mut cursor2, &log_a).is_empty());
    }

    #[test]
    fn subscription_cursor_handles_out_of_order_same_lamport_ties_and_legacy_json() {
        let sub = BoardEventSubscription::builtin_self_reflect();
        let mut cursor = SubscriptionDeliveryCursor::new(BUILTIN_SELF_REFLECT_SUBSCRIPTION_ID);

        // 1. Fill peer-a past 4096 so peer-a compacts, then deliver peer-b out-of-order (ts=10 before ts=5).
        for i in 1..=5_000u64 {
            let ev = make_reflection_event(
                format!("op-a-{i:05}"),
                "peer-a",
                i,
                BoardEventKind::SessionCompleted,
            );
            assert!(matches!(
                match_and_advance_subscription(&sub, &mut cursor, &ev),
                SubscriptionMatchOutcome::Deliver { .. }
            ));
        }

        let b_10 = make_reflection_event("op-b-10", "peer-b", 10, BoardEventKind::AnomalyDetected);
        let b_5 = make_reflection_event("op-b-05", "peer-b", 5, BoardEventKind::AnomalyDetected);
        assert!(matches!(
            match_and_advance_subscription(&sub, &mut cursor, &b_10),
            SubscriptionMatchOutcome::Deliver { .. }
        ));
        assert!(
            matches!(
                match_and_advance_subscription(&sub, &mut cursor, &b_5),
                SubscriptionMatchOutcome::Deliver { .. }
            ),
            "out-of-order peer-b event at ts=5 must not be falsely suppressed by peer-b ts=10"
        );
        assert_eq!(
            match_and_advance_subscription(&sub, &mut cursor, &b_10),
            SubscriptionMatchOutcome::AlreadyDelivered {
                op_id: "op-b-10".to_owned()
            }
        );
        assert_eq!(
            match_and_advance_subscription(&sub, &mut cursor, &b_5),
            SubscriptionMatchOutcome::AlreadyDelivered {
                op_id: "op-b-05".to_owned()
            }
        );

        // 2. Concurrent tie at watermark boundary: same (origin_peer, lamport_ts) with distinct op_ids.
        let wm_a = cursor
            .origin_watermarks
            .get("peer-a")
            .expect("peer-a watermark present")
            .clone();
        let tie_after = make_reflection_event(
            format!("{}~tie-after", wm_a.op_id),
            "peer-a",
            wm_a.lamport_ts,
            BoardEventKind::SessionCompleted,
        );
        assert!(
            matches!(
                match_and_advance_subscription(&sub, &mut cursor, &tie_after),
                SubscriptionMatchOutcome::Deliver { .. }
            ),
            "unseen event with same lamport_ts and lexicographically greater op_id must still deliver"
        );
        assert_eq!(
            match_and_advance_subscription(&sub, &mut cursor, &tie_after),
            SubscriptionMatchOutcome::AlreadyDelivered {
                op_id: tie_after.op_id.clone()
            }
        );

        // 3. Backward-compatible deserialization of legacy cursor JSON lacking new watermark fields.
        let legacy_json = r#"{
            "subscription_id": "builtin:self-reflect",
            "delivered_op_ids": ["legacy-op-1", "legacy-op-2"],
            "delivered_order": ["legacy-op-1", "legacy-op-2"],
            "max_lamport_ts": 2
        }"#;
        let mut legacy: SubscriptionDeliveryCursor =
            serde_json::from_str(legacy_json).expect("deserialize legacy cursor");
        legacy.normalize();
        assert!(legacy.contains("legacy-op-1"));
        assert!(legacy.origin_watermarks.is_empty());
        let ev_legacy = make_reflection_event(
            "legacy-op-1",
            "peer-legacy",
            1,
            BoardEventKind::SessionCompleted,
        );
        assert_eq!(
            match_and_advance_subscription(&sub, &mut legacy, &ev_legacy),
            SubscriptionMatchOutcome::AlreadyDelivered {
                op_id: "legacy-op-1".to_owned()
            }
        );
    }

    #[test]
    fn subscription_cursor_upgrading_full_legacy_4096_preserves_new_origin_out_of_order_window() {
        let sub = BoardEventSubscription::builtin_self_reflect();

        // Simulate a pre-upgrade cursor at the full 4,096-entry legacy cap (`delivered_op_meta` empty).
        let mut cursor = SubscriptionDeliveryCursor::new(BUILTIN_SELF_REFLECT_SUBSCRIPTION_ID);
        for i in 1..=MAX_DELIVERED_EVENT_CURSORS {
            assert!(cursor.mark_delivered(format!("legacy-op-{i:04}"), i as u64));
        }
        assert_eq!(cursor.delivered_op_ids.len(), MAX_DELIVERED_EVENT_CURSORS);
        assert!(cursor.delivered_op_meta.is_empty());
        assert!(cursor.origin_watermarks.is_empty());

        // Deliver peer-b ts=10, then out-of-order peer-b ts=5.
        // Legacy metadata-less entries must drain FIRST so peer-b's exact window is NEVER starved!
        let b_10 = make_reflection_event("op-b-10", "peer-b", 10, BoardEventKind::AnomalyDetected);
        let b_5 = make_reflection_event("op-b-05", "peer-b", 5, BoardEventKind::AnomalyDetected);

        assert!(matches!(
            match_and_advance_subscription(&sub, &mut cursor, &b_10),
            SubscriptionMatchOutcome::Deliver { .. }
        ));
        assert!(
            cursor.origin_watermarks.is_empty(),
            "delivering 1 new event onto a full legacy cursor must evict legacy entry, not compact the new origin"
        );
        assert!(!cursor.contains("legacy-op-0001"));
        assert!(cursor.contains("op-b-10"));

        assert!(
            matches!(
                match_and_advance_subscription(&sub, &mut cursor, &b_5),
                SubscriptionMatchOutcome::Deliver { .. }
            ),
            "out-of-order peer-b event at ts=5 must deliver cleanly and NOT be falsely suppressed"
        );
        assert!(cursor.origin_watermarks.is_empty());
        assert!(!cursor.contains("legacy-op-0002"));
        assert!(cursor.contains("op-b-05"));

        // Replaying either returns AlreadyDelivered.
        assert_eq!(
            match_and_advance_subscription(&sub, &mut cursor, &b_10),
            SubscriptionMatchOutcome::AlreadyDelivered {
                op_id: "op-b-10".to_owned()
            }
        );
        assert_eq!(
            match_and_advance_subscription(&sub, &mut cursor, &b_5),
            SubscriptionMatchOutcome::AlreadyDelivered {
                op_id: "op-b-05".to_owned()
            }
        );

        // Also verify `normalize()` prunes redundant active entries already covered by `origin_watermarks`.
        cursor.origin_watermarks.insert(
            "peer-b".to_owned(),
            OriginWatermark {
                lamport_ts: 10,
                op_id: "op-b-10".to_owned(),
            },
        );
        cursor.normalize();
        assert!(!cursor.contains("op-b-10"));
        assert!(!cursor.contains("op-b-05"));
        assert!(cursor.contains_event(&b_10));
        assert!(cursor.contains_event(&b_5));
    }

    #[test]
    fn calibrate_telemetry_computes_exact_quantiles_and_marks_unmeasured_tbd() {
        // Low-sample case: recommendations must say "TBD, measure first".
        let few: Vec<SessionMetrics> = (1..=3)
            .map(|i| SessionMetrics {
                session_id: SessionId::from(format!("s-{i}")),
                project: Some(ProjectSlug::from("epsilon")),
                swarm_id: None,
                agent_name: None,
                recorded_at_ms: i * 1_000,
                turns: 2,
                tool_calls: 4,
                tool_errors: 1,
                repeated_failed_cmds: 0,
                cache_hit_ratio: 0.90,
                sleep_calls: 0,
                compactions: 0,
                prompt_tokens: 10_000,
                cached_tokens: 9_000,
                output_tokens: 500,
                total_tokens: 10_500,
                wall_ms: i * 2_000,
                outcome: SessionOutcome::Completed,
            })
            .collect();
        let low_report = calibrate_telemetry(&few, DEFAULT_CALIBRATION_MIN_SAMPLES);
        assert_eq!(low_report.total_unique_sessions, 3);
        assert!(!low_report.sufficient_samples);
        assert_eq!(low_report.bash_duration_status, TBD_MEASURE_FIRST);
        assert!(
            low_report
                .recommendations
                .iter()
                .all(|r| r.recommended_value.is_none() && r.status == TBD_MEASURE_FIRST),
            "insufficient samples must label every recommendation 'TBD, measure first'"
        );

        // Sufficient-sample case (10 unique sessions + duplicate older snapshot + NaN cache outlier).
        let mut sessions = Vec::new();
        // Older snapshot of s-1 that must be deduplicated away!
        sessions.push(SessionMetrics {
            session_id: SessionId::from("s-1"),
            project: Some(ProjectSlug::from("epsilon")),
            swarm_id: None,
            agent_name: None,
            recorded_at_ms: 50,
            turns: 1,
            tool_calls: 1,
            tool_errors: 1,
            repeated_failed_cmds: 0,
            cache_hit_ratio: f64::NAN,
            sleep_calls: 0,
            compactions: 0,
            prompt_tokens: 1_000,
            cached_tokens: 0,
            output_tokens: 100,
            total_tokens: 1_100,
            wall_ms: 999_999,
            outcome: SessionOutcome::Error,
        });
        for i in 1..=10u64 {
            sessions.push(SessionMetrics {
                session_id: SessionId::from(format!("s-{i}")),
                project: Some(ProjectSlug::from("epsilon")),
                swarm_id: None,
                agent_name: None,
                recorded_at_ms: i * 1_000,
                turns: 2,
                tool_calls: 10,
                tool_errors: if i >= 9 { 2 } else { 0 },
                repeated_failed_cmds: 0,
                cache_hit_ratio: 0.80 + (i as f64) * 0.01,
                sleep_calls: 0,
                compactions: 0,
                prompt_tokens: 10_000,
                cached_tokens: 8_000 + i * 100,
                output_tokens: 500,
                total_tokens: 10_500,
                // turn_duration_ms = wall_ms / 2 = i * 1_000 (1000..=10000ms)
                wall_ms: i * 2_000,
                outcome: SessionOutcome::Completed,
            });
        }

        let report = calibrate_telemetry(&sessions, 10);
        assert_eq!(report.total_unique_sessions, 10);
        assert!(report.sufficient_samples);
        assert_eq!(report.turn_duration_ms.p50_ms, Some(5_000));
        assert_eq!(report.turn_duration_ms.p90_ms, Some(9_000));
        assert_eq!(report.turn_duration_ms.p95_ms, Some(10_000));
        assert_eq!(report.turn_duration_ms.p99_ms, Some(10_000));
        assert!((report.cache_hit_ratio.p10.unwrap() - 0.81).abs() < 1e-9);
        assert!((report.cache_hit_ratio.p50.unwrap() - 0.85).abs() < 1e-9);
        assert!((report.tool_error_rate.overall_error_rate.unwrap() - 0.04).abs() < 1e-9);
        assert!((report.tool_error_rate.p90.unwrap() - 0.20).abs() < 1e-9);

        let ttl_rec = report
            .recommendations
            .iter()
            .find(|r| r.metric == "lease_ttl_ms")
            .unwrap();
        assert_eq!(ttl_rec.status, "calibrated");
        assert_eq!(ttl_rec.recommended_value, Some(10_000.0));

        let hb_rec = report
            .recommendations
            .iter()
            .find(|r| r.metric == "lease_heartbeat_ms")
            .unwrap();
        assert_eq!(hb_rec.status, "calibrated");
        assert_eq!(hb_rec.recommended_value, Some(3_333.0));

        let bash_rec = report
            .recommendations
            .iter()
            .find(|r| r.metric == "bash_command_duration_ms")
            .unwrap();
        assert_eq!(bash_rec.status, TBD_MEASURE_FIRST);
        assert_eq!(bash_rec.recommended_value, None);
    }

    #[test]
    fn post_watermark_keeps_a_second_terminal_error_without_counter_growth() {
        let meta = sample_meta("sess-retry", false);
        let prompt = |text: &str| EntryKind::UserMessage {
            text: text.into(),
            mode: Default::default(),
            from: None,
            delegated_by: None,
        };
        let entries = [
            entry("ent-1", 110, prompt("initial")),
            entry(
                "ent-2",
                120,
                EntryKind::AssistantTurn {
                    parts: vec![],
                    usage: Some(TokenUsage {
                        prompt_tokens: 100,
                        output_tokens: 10,
                        total_tokens: 110,
                        ..TokenUsage::default()
                    }),
                    finish_reason: Some("completed".into()),
                },
            ),
            entry("ent-3", 130, prompt("first failure")),
            entry("ent-4", 150, prompt("second failure")),
        ];
        let failed = |entries: &[SessionEntry], ts| {
            extract_session_metrics_with_context(
                &meta,
                entries,
                None,
                Some(SessionOutcome::Error),
                ts,
                0,
            )
        };
        let first = failed(&entries[..3], 140);
        let second = failed(&entries, 160);
        assert_eq!((first.turns, first.total_tokens), (1, 110));
        let watermarks = [first.recorded_at_ms, second.recorded_at_ms - 1];
        let sessions = [second, first];
        for watermark in watermarks {
            let deltas = post_watermark_session_deltas(&sessions, watermark);
            assert_eq!(deltas.len(), 1);
            let delta = &deltas[0];
            assert_eq!(
                (delta.turns, delta.tool_calls, delta.total_tokens),
                (0, 0, 0)
            );
            assert_eq!(delta.outcome, SessionOutcome::Error);
            let gate = evaluate_synthesis_gate(&sessions, &[], watermark);
            assert!(gate.should_synthesize);
            assert_eq!(gate.digest.anomalous_sessions, 1);
            assert_eq!(gate.reasons, ["anomalous_sessions=1"]);
        }
    }

    #[test]
    fn post_watermark_ignores_duplicate_errors_and_keeps_only_the_latest_outcome() {
        let first = SessionMetrics {
            outcome: SessionOutcome::Error,
            tool_errors: DEFAULT_ANOMALY_TOOL_ERROR_THRESHOLD,
            ..extract_session_metrics(&sample_meta("sess-recovered", false), &[], 100, 0)
        };
        assert_eq!(
            session_metrics_delta(&first, &first).outcome,
            SessionOutcome::Unknown
        );
        let retry = SessionMetrics {
            recorded_at_ms: 200,
            ..first.clone()
        };
        let duplicates = [retry.clone(), retry.clone()];
        let empty = evaluate_synthesis_gate(&duplicates, &[], 200);
        assert_eq!(empty.digest.total_sessions, 0);
        assert!(!empty.should_synthesize);

        for outcome in [
            SessionOutcome::Completed,
            SessionOutcome::Aborted,
            SessionOutcome::Unknown,
        ] {
            let latest = SessionMetrics {
                recorded_at_ms: 300,
                outcome,
                ..retry.clone()
            };
            let sessions = [first.clone(), retry.clone(), latest];
            assert_eq!(
                post_watermark_session_deltas(&sessions, 100)[0].outcome,
                outcome
            );
            let gate = evaluate_synthesis_gate(&sessions, &[], 100);
            assert_eq!(gate.digest.total_sessions, 1);
            assert_eq!(gate.digest.total_tool_errors, 0);
            assert_eq!(gate.status, ReflectionStatus::NothingNotable);
            assert!(!gate.should_synthesize);
        }
    }

    #[test]
    fn evaluate_synthesis_gate_uses_post_watermark_deltas_for_long_lived_sessions() {
        let base_coord = SessionMetrics {
            session_id: SessionId::from("sess-coord"),
            project: Some(ProjectSlug::from("epsilon")),
            swarm_id: None,
            agent_name: Some("coordinator".to_owned()),
            recorded_at_ms: 1_000,
            turns: 10,
            tool_calls: 20,
            tool_errors: 12,
            repeated_failed_cmds: 2,
            cache_hit_ratio: 0.50,
            sleep_calls: 1,
            compactions: 1,
            prompt_tokens: 40_000,
            cached_tokens: 20_000,
            output_tokens: 2_000,
            total_tokens: 42_000,
            wall_ms: 50_000,
            outcome: SessionOutcome::Completed,
        };
        // Clean post-watermark turn on the SAME long-lived session: cumulative counters unchanged.
        let clean_post_coord = SessionMetrics {
            recorded_at_ms: 2_000,
            turns: 11,
            tool_calls: 22,
            prompt_tokens: 50_000,
            cached_tokens: 29_500,
            cache_hit_ratio: 29_500.0 / 50_000.0,
            output_tokens: 2_300,
            total_tokens: 52_300,
            wall_ms: 55_000,
            ..base_coord.clone()
        };

        // Verify direct delta math (counters subtracted via saturating_sub, cache ratio recomputed).
        let delta_coord = session_metrics_delta(&clean_post_coord, &base_coord);
        assert_eq!(delta_coord.turns, 1);
        assert_eq!(delta_coord.tool_calls, 2);
        assert_eq!(delta_coord.tool_errors, 0);
        assert_eq!(delta_coord.repeated_failed_cmds, 0);
        assert_eq!(delta_coord.sleep_calls, 0);
        assert_eq!(delta_coord.compactions, 0);
        assert_eq!(delta_coord.prompt_tokens, 10_000);
        assert_eq!(delta_coord.cached_tokens, 9_500);
        assert_eq!(delta_coord.output_tokens, 300);
        assert_eq!(delta_coord.total_tokens, 10_300);
        assert!((delta_coord.cache_hit_ratio - 0.95).abs() < 1e-9);

        // 1. Clean post-watermark turn MUST stay silent (zero-token NothingNotable gate).
        let quiet =
            evaluate_synthesis_gate(&[base_coord.clone(), clean_post_coord.clone()], &[], 1_000);
        assert!(
            !quiet.should_synthesize,
            "clean post-watermark turn on session with pre-watermark errors must not re-trigger: {:?}",
            quiet.reasons
        );
        assert_eq!(quiet.status, ReflectionStatus::NothingNotable);
        assert_eq!(quiet.digest.total_sessions, 1);
        assert_eq!(quiet.digest.anomalous_sessions, 0);
        assert_eq!(quiet.digest.total_tool_errors, 0);
        assert_eq!(quiet.digest.total_repeated_failed_cmds, 0);
        assert_eq!(quiet.digest.total_sleep_calls, 0);

        // 2. Sub-threshold post-watermark delta (+1 tool_error on 4->5) stays silent with accurate count.
        let base_minor = SessionMetrics {
            session_id: SessionId::from("sess-dir-minor"),
            recorded_at_ms: 900,
            tool_errors: 4,
            repeated_failed_cmds: 0,
            sleep_calls: 0,
            ..base_coord.clone()
        };
        let post_minor = SessionMetrics {
            recorded_at_ms: 2_100,
            turns: 11,
            tool_errors: 5,
            ..base_minor.clone()
        };
        let minor_gate = evaluate_synthesis_gate(
            &[
                base_coord.clone(),
                clean_post_coord.clone(),
                base_minor.clone(),
                post_minor.clone(),
            ],
            &[],
            1_000,
        );
        assert!(!minor_gate.should_synthesize);
        assert_eq!(minor_gate.digest.total_sessions, 2);
        assert_eq!(minor_gate.digest.anomalous_sessions, 0);
        assert_eq!(minor_gate.digest.total_tool_errors, 1);

        // 3. NEW post-watermark errors (+3 tool_errors, +1 sleep_call) trigger with exact delta counts.
        let base_err = SessionMetrics {
            session_id: SessionId::from("sess-dir-new-err"),
            recorded_at_ms: 950,
            tool_errors: 4,
            repeated_failed_cmds: 1,
            sleep_calls: 1,
            ..base_coord.clone()
        };
        let post_err = SessionMetrics {
            recorded_at_ms: 2_200,
            turns: 13,
            tool_errors: 7,
            repeated_failed_cmds: 1,
            sleep_calls: 2,
            ..base_err.clone()
        };
        let flagged = evaluate_synthesis_gate(
            &[
                base_coord,
                clean_post_coord,
                base_minor,
                post_minor,
                base_err,
                post_err,
            ],
            &[],
            1_000,
        );
        assert!(flagged.should_synthesize);
        assert_eq!(flagged.status, ReflectionStatus::DefectsFound);
        assert_eq!(flagged.digest.total_sessions, 3);
        assert_eq!(flagged.digest.anomalous_sessions, 1);
        assert_eq!(flagged.digest.total_tool_errors, 4); // 0 + 1 + 3
        assert_eq!(flagged.digest.total_repeated_failed_cmds, 0);
        assert_eq!(flagged.digest.total_sleep_calls, 1);

        // 4. Brand-new session with NO pre-watermark snapshot preserves full post-watermark metrics.
        let brand_new = SessionMetrics {
            session_id: SessionId::from("sess-brand-new"),
            project: Some(ProjectSlug::from("epsilon")),
            swarm_id: None,
            agent_name: None,
            recorded_at_ms: 2_500,
            turns: 2,
            tool_calls: 3,
            tool_errors: 3,
            repeated_failed_cmds: 0,
            cache_hit_ratio: 0.9,
            sleep_calls: 0,
            compactions: 0,
            prompt_tokens: 2_000,
            cached_tokens: 1_800,
            output_tokens: 200,
            total_tokens: 2_200,
            wall_ms: 1_000,
            outcome: SessionOutcome::Completed,
        };
        let new_only = evaluate_synthesis_gate(&[brand_new], &[], 1_000);
        assert!(new_only.should_synthesize);
        assert_eq!(new_only.digest.total_sessions, 1);
        assert_eq!(new_only.digest.anomalous_sessions, 1);
        assert_eq!(new_only.digest.total_tool_errors, 3);
    }

    /// `PROP-F2-04` (`SubscriptionDeliveryCursor` Out-of-Order Watermark Invariant, LB-6):
    /// Feed 10,000 per-peer sequence numbers in arbitrary bounded shuffles -> assert
    /// `delivered_clock` advances to the exact contiguous prefix, `is_delivered_seq` never
    /// returns false negatives, and exceeding `MAX_OUT_OF_ORDER_GAP_PER_PEER` fails closed.
    #[test]
    fn prop_f2_04_subscription_delivery_cursor_watermark_and_gap_guard() {
        let mut seed: u64 = 0xF204_CAFE_1234_ABCD;
        let mut next_u64 = || {
            seed = seed
                .wrapping_mul(6364136223846793005)
                .wrapping_add(1442695040888963407);
            seed
        };

        let mut cursor = SubscriptionDeliveryCursor::new("builtin:supervisor");
        let peers = [
            PeerId::from("peer-alpha"),
            PeerId::from("peer-beta"),
            PeerId::from("peer-gamma"),
        ];

        // Feed 10,000 seqs per peer in bounded out-of-order windows (window <= 64 < MAX_OUT_OF_ORDER_GAP_PER_PEER).
        for peer in &peers {
            let mut delivered_oracle: BTreeSet<u64> = BTreeSet::new();
            let mut base = 1u64;
            while base <= 10_000 {
                let end = (base + 63).min(10_000);
                let mut batch: Vec<u64> = (base..=end).collect();
                for i in (1..batch.len()).rev() {
                    let j = (next_u64() as usize) % (i + 1);
                    batch.swap(i, j);
                }
                for seq in batch {
                    let op_id = format!("{}:{seq}", peer.as_str());
                    assert!(
                        !cursor.is_delivered_seq(peer, seq, &op_id),
                        "unseen seq {seq} must not be marked delivered"
                    );
                    let newly = cursor
                        .mark_delivered_seq(peer, seq, seq)
                        .expect("bounded shuffle within gap limit must succeed");
                    assert!(newly);
                    delivered_oracle.insert(seq);
                    // Duplicate delivery returns Ok(false).
                    assert!(!cursor.mark_delivered_seq(peer, seq, seq).unwrap());
                    assert!(cursor.is_delivered_seq(peer, seq, &op_id));
                }
                // After completing window `1..=end`, contiguous watermark MUST equal `end` and
                // `above_watermark_seqs` MUST be empty (O(|peers|) storage!).
                assert_eq!(cursor.delivered_clock.get(peer), end);
                assert!(!cursor.above_watermark_seqs.contains_key(peer));
                base = end + 1;
            }
            // Every historical seq 1..=10_000 remains permanently marked delivered!
            for sample in [1u64, 42, 4096, 4097, 5000, 9999, 10_000] {
                let op_id = format!("{}:{sample}", peer.as_str());
                assert!(cursor.is_delivered_seq(peer, sample, &op_id));
            }
            assert_eq!(delivered_oracle.len(), 10_000);
        }

        // Fail-closed gap guard: skip seq 10_001 and insert MAX_OUT_OF_ORDER_GAP_PER_PEER entries
        // above watermark -> succeeds; next out-of-order entry MUST fail closed without evicting!
        let peer = &peers[0];
        for offset in 2..=(MAX_OUT_OF_ORDER_GAP_PER_PEER as u64 + 1) {
            assert!(
                cursor
                    .mark_delivered_seq(peer, 10_000 + offset, 20_000 + offset)
                    .expect("gap up to cap allowed")
            );
        }
        let overflow_seq = 10_000 + MAX_OUT_OF_ORDER_GAP_PER_PEER as u64 + 2;
        let err = cursor
            .mark_delivered_seq(peer, overflow_seq, 30_000)
            .expect_err("exceeding MAX_OUT_OF_ORDER_GAP_PER_PEER must fail closed");
        assert!(err.to_string().contains("out-of-order gap exceeded"));
        // Verify ZERO eviction of existing watermark or above-watermark entries!
        assert_eq!(cursor.delivered_clock.get(peer), 10_000);
        assert_eq!(
            cursor.above_watermark_seqs[peer].len(),
            MAX_OUT_OF_ORDER_GAP_PER_PEER
        );
        assert!(cursor.is_delivered_seq(peer, 1, "peer-alpha:1"));
    }

    #[test]
    fn causal_provenance_registry_never_evicts_active_sessions() {
        let mut reg = CausalProvenanceRegistry::default();
        let coord = SessionId::from("sess-coord");
        reg.register(
            coord.clone(),
            CausalProvenance {
                root_trigger_id: "root-coord".to_owned(),
                causation_chain: vec!["root-coord".to_owned()],
                wake_depth: 1,
                no_recurse_inherited: true,
                structural_chain: Vec::new(),
                bubble_hops: 0,
            },
        );
        for i in 0..(MAX_TRACKED_PROVENANCE_SESSIONS + 500) {
            let sid = SessionId::from(format!("sess-worker-{i:04}"));
            reg.register_child_from_parent(&coord, sid.clone(), &format!("spawn-{i}"), false);
            reg.mark_session_terminal(&sid);
        }
        assert!(
            reg.active_sessions.contains_key(&coord),
            "long-lived active coordinator must NEVER be FIFO-evicted"
        );
        assert_eq!(reg.active_sessions.len(), 1);
        assert_eq!(
            reg.archived_terminal_sessions.len(),
            MAX_TRACKED_PROVENANCE_SESSIONS
        );
    }

    #[test]
    fn mf6_subscription_delivery_cursor_gap_guard_fails_closed_without_delivering() {
        let mut cursor = SubscriptionDeliveryCursor::default();
        // Saturate the out-of-order gap window (skipping seq 1 so watermark stays at 0).
        for i in 0..MAX_OUT_OF_ORDER_GAP_PER_PEER {
            let seq = (i as u64) + 2;
            cursor
                .try_mark_delivered_with_origin(format!("peer-gap:{seq}"), "peer-gap", seq)
                .expect("within gap budget");
        }
        let overflow_seq = (MAX_OUT_OF_ORDER_GAP_PER_PEER as u64) + 10;
        let overflow_event = ReflectionBoardEvent {
            op_id: format!("peer-gap:{overflow_seq}"),
            origin_peer: "peer-gap".to_owned(),
            lamport_ts: overflow_seq,
            emitted_at_ms: overflow_seq,
            kind: BoardEventKind::SessionCompleted,
            project: None,
            swarm_id: None,
            source_session_id: Some(SessionId::from("sess-gap")),
            schedule_id: None,
            reasons: Vec::new(),
            metrics: None,
            provenance: CausalProvenance::default(),
        };

        let err = cursor
            .try_mark_delivered_event(&overflow_event)
            .expect_err("MF-6: gap guard MUST propagate Err");
        assert!(err.to_string().contains("gap"));

        let sub = BoardEventSubscription::builtin_self_reflect();
        match match_and_advance_subscription(&sub, &mut cursor, &overflow_event) {
            SubscriptionMatchOutcome::GapGuardExceeded { op_id, reason } => {
                assert_eq!(op_id, overflow_event.op_id);
                assert!(reason.contains("gap"));
            }
            other => panic!(
                "MF-6: match_and_advance_subscription MUST fail closed with GapGuardExceeded, got {other:?}"
            ),
        }
    }

    #[test]
    fn add_unpersisted_usage_combines_fields_fallback_cache_ratio_and_saturates() {
        let meta = sample_meta("sess-unpersisted-unit", false);
        let entries = vec![entry(
            "e1",
            1001,
            EntryKind::AssistantTurn {
                parts: vec![AssistantPart::Text {
                    text: "ok".to_owned(),
                    thought_signature: None,
                }],
                usage: Some(TokenUsage {
                    prompt_tokens: 20,
                    cached_tokens: 10,
                    thought_tokens: 0,
                    output_tokens: 5,
                    total_tokens: 25,
                }),
                finish_reason: Some("STOP".to_owned()),
            },
        )];
        let base = extract_session_metrics_with_context(
            &meta,
            &entries,
            None,
            Some(SessionOutcome::Completed),
            2000,
            1000,
        );

        // Zero unpersisted usage is a strict no-op.
        assert_eq!(
            add_unpersisted_usage_to_metrics(base.clone(), TokenUsage::default()),
            base
        );

        // Persisted usage matches extracted metrics exactly.
        let persisted = extract_persisted_session_usage(&entries);
        assert_eq!(persisted.prompt_tokens, 20);
        assert_eq!(persisted.cached_tokens, 10);
        assert_eq!(persisted.output_tokens, 5);
        assert_eq!(persisted.total_tokens, 25);

        // total_tokens == 0 fallback uses prompt + output, and cache_hit_ratio recomputes cleanly.
        let combined = add_unpersisted_usage_to_metrics(
            base.clone(),
            TokenUsage {
                prompt_tokens: 20,
                cached_tokens: 20,
                thought_tokens: 0,
                output_tokens: 10,
                total_tokens: 0,
            },
        );
        assert_eq!(combined.prompt_tokens, 40);
        assert_eq!(combined.cached_tokens, 30);
        assert_eq!(combined.output_tokens, 15);
        assert_eq!(combined.total_tokens, 55);
        assert!((combined.cache_hit_ratio - 0.75).abs() < 1e-9);

        // Baseline delta derivation recovers exact unpersisted totals and never underflows.
        let baseline =
            unpersisted_usage_baseline_from_snapshot(session_metrics_usage(&combined), persisted);
        assert_eq!(baseline.prompt_tokens, 20);
        assert_eq!(baseline.cached_tokens, 20);
        assert_eq!(baseline.output_tokens, 10);
        assert_eq!(baseline.total_tokens, 30);
        let no_underflow = unpersisted_usage_baseline_from_snapshot(
            TokenUsage {
                prompt_tokens: 5,
                cached_tokens: 0,
                thought_tokens: 0,
                output_tokens: 1,
                total_tokens: 6,
            },
            persisted,
        );
        assert_eq!(no_underflow, TokenUsage::default());

        // Saturation near u64::MAX never overflows or exceeds 1.0 cache_hit_ratio.
        let saturated = add_unpersisted_usage_to_metrics(
            base,
            TokenUsage {
                prompt_tokens: u64::MAX - 5,
                cached_tokens: u64::MAX,
                thought_tokens: 0,
                output_tokens: u64::MAX - 2,
                total_tokens: 0,
            },
        );
        assert_eq!(saturated.prompt_tokens, u64::MAX);
        assert_eq!(saturated.cached_tokens, u64::MAX);
        assert_eq!(saturated.output_tokens, u64::MAX);
        assert_eq!(saturated.total_tokens, u64::MAX);
        assert!((saturated.cache_hit_ratio - 1.0).abs() < 1e-9);
    }
}
