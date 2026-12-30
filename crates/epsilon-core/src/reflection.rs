//! Pure deterministic zero-token session metrics extraction and reflection policy gating for
//! `[D79]` / `[D82]` Two-Speed Self-Reflection (`PR-01`, `PR-08`).
//!
//! Higher-level reflection logic (dedup, cooldown, outcome verification, cross-session synthesis,
//! and threshold calibration) lives in the declarative `builtin:self-reflect` skill
//! (`skills/self-reflect/SKILL.md`), keeping Rust core minimal and deterministic.
//!
//! Zero ambient OS, network, wall-clock, or `HashMap` access (ADR 0011).

use std::collections::BTreeMap;
use std::collections::btree_map::Entry;

use epsilon_proto::reflection::TelemetryStatus;
use epsilon_proto::{
    AssistantPart, CausalProvenance, CoreTool, EntryKind, ProjectSlug, ReflectionPolicy,
    SessionEntry, SessionId, SessionMeta, SessionMetrics, SessionOutcome, TokenUsage, ToolCall,
};
use serde::{Deserialize, Serialize};

/// Proposed initial anomaly threshold for raw tool errors (`[D79]`; `"TBD, measure first"`).
pub const DEFAULT_ANOMALY_TOOL_ERROR_THRESHOLD: u32 = 3;

/// Proposed minimum turns before evaluating low cache hit ratio (`"TBD, measure first"`).
pub const DEFAULT_ANOMALY_MIN_TURNS_FOR_CACHE: u32 = 3;

/// Proposed minimum prompt tokens before evaluating low cache hit ratio (`"TBD, measure first"`).
pub const DEFAULT_ANOMALY_MIN_PROMPT_TOKENS_FOR_CACHE: u64 = 20_000;

/// Proposed cache hit ratio floor below which a long session is flagged anomalous
/// (`"TBD, measure first"`).
pub const DEFAULT_ANOMALY_LOW_CACHE_HIT_RATIO: f64 = 0.75;

/// Built-in skill reference for read-only self-reflection (`[D79]`, `[D82]`).
pub const BUILTIN_SELF_REFLECT_SKILL_REF: &str = "builtin:self-reflect";

/// Hard upper bound on causal wake depth (`PR-08`, ADR 0021).
pub const DEFAULT_MAX_CAUSAL_WAKE_DEPTH: u32 = 4;

/// Result of deterministic reflection policy gating (`[D79]`, `PR-01`).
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
/// `ProjectSlug` and terminal `SessionOutcome` override from the daemon turn driver
/// (`[D79]`, `PR-01`).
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
            EntryKind::ToolCall(_)
            | EntryKind::BranchSummary { .. }
            | EntryKind::CardRef { .. } => {}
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
        outcome: outcome_override.unwrap_or(derived_outcome),
    }
}

/// Pure deterministic sum of persisted `EntryKind::AssistantTurn` token usage (`[D79]`, `PR-01`).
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

/// Project cumulative token counters stored on [`SessionMetrics`] into [`TokenUsage`] (`PR-01`).
pub fn session_metrics_usage(metrics: &SessionMetrics) -> TokenUsage {
    TokenUsage {
        prompt_tokens: metrics.prompt_tokens,
        cached_tokens: metrics.cached_tokens,
        thought_tokens: 0,
        output_tokens: metrics.output_tokens,
        total_tokens: metrics.total_tokens,
    }
}

/// Derive the unpersisted token baseline between a previous [`SessionMetrics`] snapshot and the
/// current persisted transcript usage using saturating arithmetic (`PR-01`).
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

/// Combine extracted transcript [`SessionMetrics`] with cumulative unpersisted model-attempt
/// [`TokenUsage`] (failed, cancelled, or compacted turns) (`[D79]`, `PR-01`).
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

/// Deterministic reflection policy gate (`[D79]`, `PR-01`, `PR-08`).
///
/// Hard causal anti-recursion checks (`no_recurse_inherited`, cycle, `wake_depth <= 4`) always
/// run strictly BEFORE evaluating `policy`.
pub fn should_reflect(
    metrics: &SessionMetrics,
    policy: ReflectionPolicy,
    provenance: Option<&CausalProvenance>,
) -> ReflectionDecision {
    if let Some(prov) = provenance {
        if prov.no_recurse_inherited {
            return ReflectionDecision {
                should_reflect: false,
                reasons: vec!["causal_no_recurse_inherited".to_owned()],
            };
        }
        if prov.has_cycle(BUILTIN_SELF_REFLECT_SKILL_REF) {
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

/// Keep only the latest cumulative [`SessionMetrics`] snapshot per unique `SessionId`, preserving
/// deterministic chronological order by `(recorded_at_ms, session_id)` (`PR-01`).
pub fn deduplicate_sessions_latest(sessions: &[SessionMetrics]) -> Vec<SessionMetrics> {
    let mut latest: BTreeMap<&SessionId, (usize, &SessionMetrics)> = BTreeMap::new();
    for (idx, m) in sessions.iter().enumerate() {
        match latest.get(&m.session_id) {
            Some(&(prev_idx, prev))
                if (prev.recorded_at_ms, prev.turns, prev_idx)
                    > (m.recorded_at_ms, m.turns, idx) => {}
            _ => {
                latest.insert(&m.session_id, (idx, m));
            }
        }
    }
    let mut out: Vec<SessionMetrics> = latest.into_values().map(|(_, m)| m.clone()).collect();
    out.sort_by(|a, b| {
        a.recorded_at_ms
            .cmp(&b.recorded_at_ms)
            .then_with(|| a.session_id.cmp(&b.session_id))
    });
    out
}

/// Pure deterministic zero-token [`TelemetryStatus`] summary over `sessions.jsonl` (`[D79]`,
/// `[D82]`, `PR-01`).
pub fn summarize_telemetry_status(
    sessions: &[SessionMetrics],
    project_policies: BTreeMap<String, ReflectionPolicy>,
    auto_reflection_enabled: bool,
    in_flight_reflectors: u32,
) -> TelemetryStatus {
    let unique = deduplicate_sessions_latest(sessions);
    let mut anomalous_sessions: u32 = 0;
    let mut total_tool_errors: u32 = 0;
    let mut total_repeated_failed_cmds: u32 = 0;
    let mut total_sleep_calls: u32 = 0;
    let mut cache_sum = 0.0_f64;
    let mut cache_count: u32 = 0;

    for m in &unique {
        if should_reflect(m, ReflectionPolicy::OnAnomaly, None).should_reflect {
            anomalous_sessions = anomalous_sessions.saturating_add(1);
        }
        total_tool_errors = total_tool_errors.saturating_add(m.tool_errors);
        total_repeated_failed_cmds =
            total_repeated_failed_cmds.saturating_add(m.repeated_failed_cmds);
        total_sleep_calls = total_sleep_calls.saturating_add(m.sleep_calls);
        if m.prompt_tokens > 0 && m.cache_hit_ratio.is_finite() {
            cache_sum += m.cache_hit_ratio.clamp(0.0, 1.0);
            cache_count = cache_count.saturating_add(1);
        }
    }

    TelemetryStatus {
        total_unique_sessions_audited: u32::try_from(unique.len()).unwrap_or(u32::MAX),
        anomalous_sessions,
        total_tool_errors,
        total_repeated_failed_cmds,
        total_sleep_calls,
        avg_cache_hit_ratio: (cache_count > 0)
            .then(|| (cache_sum / f64::from(cache_count)).clamp(0.0, 1.0)),
        project_policies,
        auto_reflection_enabled,
        in_flight_reflectors,
    }
}

fn tool_result_failed(res: &epsilon_proto::ToolResult) -> bool {
    !res.skipped && (res.is_error || res.exit_code.is_some_and(|code| code != 0))
}

struct ToolOccurrence<'a> {
    call: &'a ToolCall,
    failed: bool,
}

fn tool_call_occurrences<'a>(entries: &'a [SessionEntry]) -> (Vec<ToolOccurrence<'a>>, u32) {
    enum Step<'a> {
        Visit(usize),
        UndoCall(&'a str),
        UndoResult(&'a str, usize),
    }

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

/// Lightweight deterministic token scan detecting standalone `sleep <duration>` commands
/// without a full shell lexer (`[D79]`, `PR-01`).
pub(crate) fn contains_sleep_heuristic(cmd: &str) -> bool {
    for segment in cmd.split(['\n', ';', '|', '&']) {
        let trimmed = segment.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let mut tokens = trimmed.split_whitespace();
        let Some(first) = tokens.next() else {
            continue;
        };
        let cmd_word = first.rsplit('/').next().unwrap_or(first);
        if cmd_word == "sleep"
            && tokens
                .next()
                .is_some_and(|arg| arg.bytes().next().is_some_and(|b| b.is_ascii_digit()))
        {
            return true;
        }
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::scope::CausalProvenanceRegistry;
    use epsilon_proto::{
        AssistantPart, CoreTool, EntryId, EntryKind, ModelConfig, ProjectSlug, PromptMode,
        SessionEntry, SessionMeta, SessionOutcome, TokenUsage, ToolCall, ToolResult,
    };
    use serde_json::json;

    fn sample_meta(id: &str) -> SessionMeta {
        SessionMeta {
            session_id: SessionId::from(id),
            project_key: "proj".to_owned(),
            workspace_path: "/ws".to_owned(),
            title: None,
            model: ModelConfig::new("gemini-3.1-pro"),
            created_at_ms: 1_000,
            head_id: None,
            swarm_id: None,
            agent_name: Some("solo".to_owned()),
            is_reflector: false,
            direnv_mode: None,
        }
    }

    fn make_entry(id: &str, parent: Option<&str>, ts_ms: u64, kind: EntryKind) -> SessionEntry {
        SessionEntry {
            id: EntryId::from(id),
            parent_id: parent.map(EntryId::from),
            ts_ms,
            kind,
            idempotency_key: None,
        }
    }

    fn bash_call(id: &str, cmd: &str) -> ToolCall {
        ToolCall {
            id: id.to_owned(),
            tool: CoreTool::Bash,
            arguments: json!({"command": cmd}),
            thought_signature: None,
        }
    }

    fn bash_err(call_id: &str) -> ToolResult {
        ToolResult {
            call_id: call_id.to_owned(),
            tool: CoreTool::Bash,
            output: "err".to_owned(),
            is_error: true,
            skipped: false,
            exit_code: Some(1),
            spilled_log_path: None,
            task_id: None,
            image: None,
        }
    }

    #[test]
    fn extract_metrics_counts_turns_errors_sleep_and_repeated_failures() {
        let meta = sample_meta("sess-m1");
        let entries = vec![
            make_entry(
                "e1",
                None,
                1_000,
                EntryKind::UserMessage {
                    text: "run check".to_owned(),
                    mode: PromptMode::Normal,
                    from: None,
                    delegated_by: None,
                },
            ),
            make_entry(
                "e2",
                Some("e1"),
                1_100,
                EntryKind::AssistantTurn {
                    parts: vec![
                        AssistantPart::ToolCall(bash_call("c1", "cargo test")),
                        AssistantPart::ToolCall(bash_call("c2", "sleep 2 && cargo  test")),
                        AssistantPart::ToolCall(bash_call("c3", "cargo   test")),
                    ],
                    usage: Some(TokenUsage {
                        prompt_tokens: 1_000,
                        cached_tokens: 800,
                        thought_tokens: 0,
                        output_tokens: 200,
                        total_tokens: 1_200,
                    }),
                    finish_reason: Some("STOP".to_owned()),
                },
            ),
            make_entry(
                "e3",
                Some("e2"),
                1_200,
                EntryKind::ToolResult(bash_err("c1")),
            ),
            make_entry(
                "e4",
                Some("e3"),
                1_300,
                EntryKind::ToolResult(bash_err("c3")),
            ),
        ];
        let m = extract_session_metrics_with_context(
            &meta,
            &entries,
            Some(ProjectSlug::from("epsilon")),
            Some(SessionOutcome::Completed),
            2_000,
            1_000,
        );
        assert_eq!(m.turns, 1);
        assert_eq!(m.tool_calls, 3);
        assert_eq!(m.tool_errors, 2);
        assert_eq!(m.repeated_failed_cmds, 1);
        assert_eq!(m.sleep_calls, 1);
        assert!((m.cache_hit_ratio - 0.8).abs() < 1e-6);

        let d = should_reflect(&m, ReflectionPolicy::OnAnomaly, None);
        assert!(d.should_reflect);
        assert!(d.reasons.iter().any(|r| r.contains("sleep_calls")));
    }

    #[test]
    fn provenance_no_recurse_and_depth_gate_fail_closed() {
        let mut reg = CausalProvenanceRegistry::default();
        let parent = SessionId::from("sess-p");
        let child = SessionId::from("sess-c");
        let prov = reg.register_child_from_parent(&parent, child.clone(), "refl", true);
        assert!(prov.no_recurse_inherited);

        let meta = sample_meta("sess-c");
        let m = extract_session_metrics(&meta, &[], 1_000, 100);
        let d = should_reflect(&m, ReflectionPolicy::Always, Some(&prov));
        assert!(!d.should_reflect);
    }

    #[test]
    fn telemetry_status_deduplicates_sessions_and_tracks_anomalies() {
        let meta = sample_meta("sess-s1");
        let m1 = extract_session_metrics_with_context(
            &meta,
            &[],
            Some(ProjectSlug::from("alpha")),
            Some(SessionOutcome::Completed),
            1_000,
            100,
        );
        let mut m2 = m1.clone();
        m2.recorded_at_ms = 2_000;
        m2.tool_errors = DEFAULT_ANOMALY_TOOL_ERROR_THRESHOLD;
        let mut policies = BTreeMap::new();
        policies.insert("alpha".to_owned(), ReflectionPolicy::OnAnomaly);
        let st = summarize_telemetry_status(&[m1, m2], policies, true, 1);
        assert_eq!(st.total_unique_sessions_audited, 1);
        assert_eq!(st.total_tool_errors, DEFAULT_ANOMALY_TOOL_ERROR_THRESHOLD);
        assert_eq!(st.anomalous_sessions, 1);
        assert!(st.auto_reflection_enabled);
        assert_eq!(st.in_flight_reflectors, 1);
    }
}
