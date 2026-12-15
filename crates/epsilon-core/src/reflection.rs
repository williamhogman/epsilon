//! Pure deterministic Layer-2 core for `[D79]` Two-Speed Self-Reflection (`PR-01`, `PR-08`):
//! - Zero-token `SessionMetrics` extraction from `SessionMeta` + `SessionEntry` transcripts
//! - Deterministic `should_reflect` policy gating with hard zero-recursion invariant (`PR-08`)
//! - Deterministic cross-session `SynthesisDigest` aggregation over `sessions.jsonl` + `reflections.jsonl`
//!
//! Zero OS I/O, zero network, zero LLM tokens, and `BTreeMap`/`BTreeSet` only (`PR-01`).

use std::cmp::Reverse;
use std::collections::{BTreeMap, BTreeSet};

use epsilon_proto::{
    AssistantPart, CoreTool, EntryKind, ProjectSlug, ReflectionPolicy, ReflectionRecord,
    ReflectionStatus, SessionEntry, SessionId, SessionMeta, SessionMetrics, SessionOutcome,
    SynthesisDigest, ToolCall,
};
use serde::{Deserialize, Serialize};

/// Proposed initial anomaly threshold for tool errors (`[D79]`, TBD, measure first).
pub const DEFAULT_ANOMALY_TOOL_ERROR_THRESHOLD: u32 = 3;

/// Proposed minimum turns before low cache hit ratio triggers reflection (`[D79]`, TBD, measure first).
pub const DEFAULT_ANOMALY_MIN_TURNS_FOR_CACHE: u32 = 3;

/// Proposed minimum prompt tokens before low cache hit ratio triggers reflection (`[D79]`, TBD, measure first).
pub const DEFAULT_ANOMALY_MIN_PROMPT_TOKENS_FOR_CACHE: u64 = 20_000;

/// Proposed low prompt prefix cache hit ratio threshold (`[D79]`, TBD, measure first).
pub const DEFAULT_ANOMALY_LOW_CACHE_HIT_RATIO: f64 = 0.25;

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
    let mut tool_calls: u32 = 0;
    let mut tool_errors: u32 = 0;
    let mut sleep_calls: u32 = 0;
    let mut compactions: u32 = 0;
    let mut prompt_tokens: u64 = 0;
    let mut cached_tokens: u64 = 0;
    let mut output_tokens: u64 = 0;
    let mut total_tokens: u64 = 0;

    let mut seen_call_ids: BTreeSet<String> = BTreeSet::new();
    let mut bash_cmd_by_call_id: BTreeMap<String, String> = BTreeMap::new();
    let mut failed_bash_cmd_counts: BTreeMap<String, u32> = BTreeMap::new();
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
                parts,
                usage,
                finish_reason,
            } => {
                assistant_turns = assistant_turns.saturating_add(1);
                for part in parts {
                    if let AssistantPart::ToolCall(call) = part {
                        record_tool_call_entry(
                            call,
                            &mut seen_call_ids,
                            &mut bash_cmd_by_call_id,
                            &mut tool_calls,
                            &mut sleep_calls,
                        );
                    }
                }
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
            EntryKind::ToolCall(call) => {
                record_tool_call_entry(
                    call,
                    &mut seen_call_ids,
                    &mut bash_cmd_by_call_id,
                    &mut tool_calls,
                    &mut sleep_calls,
                );
            }
            EntryKind::ToolResult(res) => {
                if !res.skipped && !seen_call_ids.contains(&res.call_id) {
                    tool_calls = tool_calls.saturating_add(1);
                }
                let failed =
                    !res.skipped && (res.is_error || res.exit_code.is_some_and(|code| code != 0));
                if failed {
                    tool_errors = tool_errors.saturating_add(1);
                    if res.tool == CoreTool::Bash
                        && let Some(norm_cmd) = bash_cmd_by_call_id.get(&res.call_id)
                    {
                        let count = failed_bash_cmd_counts.entry(norm_cmd.clone()).or_insert(0);
                        *count = count.saturating_add(1);
                    }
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

/// Deterministic reflection policy gate (`[D79]`, `PR-01`, `PR-08`).
///
/// **HARD INVARIANT (`PR-08` zero recursion)**: When `is_reflector == true`, ALWAYS returns
/// `should_reflect = false` with reason `"reflector_session_excluded"` even when
/// `policy == ReflectionPolicy::Always`.
///
/// Anomaly thresholds under `ReflectionPolicy::OnAnomaly` are proposed initial defaults
/// (`"TBD, measure first"`).
pub fn should_reflect(
    metrics: &SessionMetrics,
    policy: ReflectionPolicy,
    is_reflector: bool,
) -> ReflectionDecision {
    // Hard PR-08 zero-recursion invariant: checked strictly BEFORE policy.
    if is_reflector {
        return ReflectionDecision {
            should_reflect: false,
            reasons: vec!["reflector_session_excluded".to_owned()],
        };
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
        if should_reflect(s, ReflectionPolicy::OnAnomaly, false).should_reflect {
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

    let mut suggested_focus = Vec::new();
    for (cat, count) in recurring_categories.iter().take(3) {
        suggested_focus.push(format!(
            "Investigate recurring defect category '{cat}' ({count} finding(s))"
        ));
    }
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

fn record_tool_call_entry(
    call: &ToolCall,
    seen_call_ids: &mut BTreeSet<String>,
    bash_cmd_by_call_id: &mut BTreeMap<String, String>,
    tool_calls: &mut u32,
    sleep_calls: &mut u32,
) {
    if !seen_call_ids.insert(call.id.clone()) {
        return;
    }
    *tool_calls = tool_calls.saturating_add(1);
    if call.tool == CoreTool::Bash
        && let Some(cmd) = call.arguments.get("command").and_then(|v| v.as_str())
    {
        if contains_sleep_heuristic(cmd) {
            *sleep_calls = sleep_calls.saturating_add(1);
        }
        let norm = normalize_command(cmd);
        if !norm.is_empty() {
            bash_cmd_by_call_id.insert(call.id.clone(), norm);
        }
    }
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
    let mut delim = Vec::new();
    while *i < bytes.len() && !is_shell_word_break(bytes[*i]) {
        match bytes[*i] {
            b'\'' => {
                *i += 1;
                while *i < bytes.len() && bytes[*i] != b'\'' {
                    delim.push(bytes[*i]);
                    *i += 1;
                }
                if *i < bytes.len() {
                    *i += 1;
                }
            }
            b'"' => {
                *i += 1;
                while *i < bytes.len() && bytes[*i] != b'"' {
                    if bytes[*i] == b'\\' && *i + 1 < bytes.len() {
                        delim.push(bytes[*i + 1]);
                        *i += 2;
                    } else {
                        delim.push(bytes[*i]);
                        *i += 1;
                    }
                }
                if *i < bytes.len() {
                    *i += 1;
                }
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
    if delim.is_empty() { None } else { Some(delim) }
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
        }
    }

    fn entry(id: &str, ts_ms: u64, kind: EntryKind) -> SessionEntry {
        SessionEntry {
            id: EntryId::from(id),
            parent_id: None,
            ts_ms,
            kind,
        }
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

        for policy in [
            ReflectionPolicy::Always,
            ReflectionPolicy::OnAnomaly,
            ReflectionPolicy::Off,
        ] {
            let decision = should_reflect(&noisy_metrics, policy, true);
            assert!(
                !decision.should_reflect,
                "PR-08 hard invariant violated for policy={policy:?}"
            );
            assert_eq!(decision.reasons, vec!["reflector_session_excluded"]);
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
        let clean_dec = should_reflect(&clean, ReflectionPolicy::OnAnomaly, false);
        assert!(!clean_dec.should_reflect);
        assert!(clean_dec.reasons.is_empty());

        assert!(
            should_reflect(&clean, ReflectionPolicy::Always, false).should_reflect,
            "Always reflects non-empty non-reflector session"
        );
        assert!(
            !should_reflect(&clean, ReflectionPolicy::Off, false).should_reflect,
            "Off never reflects"
        );

        let with_repeat = SessionMetrics {
            repeated_failed_cmds: 1,
            ..clean.clone()
        };
        let dec = should_reflect(&with_repeat, ReflectionPolicy::OnAnomaly, false);
        assert!(dec.should_reflect);
        assert_eq!(dec.reasons, vec!["repeated_failed_cmds=1"]);

        let with_sleep = SessionMetrics {
            sleep_calls: 2,
            ..clean.clone()
        };
        let dec = should_reflect(&with_sleep, ReflectionPolicy::OnAnomaly, false);
        assert!(dec.should_reflect);
        assert_eq!(dec.reasons, vec!["sleep_calls=2"]);

        let with_error = SessionMetrics {
            outcome: SessionOutcome::Error,
            ..clean.clone()
        };
        let dec = should_reflect(&with_error, ReflectionPolicy::OnAnomaly, false);
        assert!(dec.should_reflect);
        assert_eq!(dec.reasons, vec!["session_error_outcome"]);

        let with_tool_errors = SessionMetrics {
            tool_errors: 3,
            ..clean.clone()
        };
        let dec = should_reflect(&with_tool_errors, ReflectionPolicy::OnAnomaly, false);
        assert!(dec.should_reflect);
        assert_eq!(dec.reasons, vec!["tool_errors=3"]);

        let with_low_cache = SessionMetrics {
            turns: 3,
            prompt_tokens: 25_000,
            cached_tokens: 2_500,
            cache_hit_ratio: 0.10,
            ..clean
        };
        let dec = should_reflect(&with_low_cache, ReflectionPolicy::OnAnomaly, false);
        assert!(dec.should_reflect);
        assert_eq!(dec.reasons, vec!["low_cache_hit_ratio=0.100"]);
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
                },
                ReflectionFinding {
                    category: "harness_bug".to_owned(),
                    summary: "Stale lock".to_owned(),
                    evidence: "ent-4".to_owned(),
                    target: ReflectionTarget::Coordinator,
                    proposed_fix: None,
                },
                ReflectionFinding {
                    category: "tool_error".to_owned(),
                    summary: "Second CLI error".to_owned(),
                    evidence: "exit_code=2".to_owned(),
                    target: ReflectionTarget::Owner,
                    proposed_fix: None,
                },
            ],
            emitted_card_ids: vec!["card-1".to_owned()],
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
}
