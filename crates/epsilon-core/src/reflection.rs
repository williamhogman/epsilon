//! Pure deterministic Layer-2 core for `[D79]` Two-Speed Self-Reflection (`PR-01`, `PR-08`):
//! - Zero-token `SessionMetrics` extraction from `SessionMeta` + `SessionEntry` transcripts
//! - Deterministic `should_reflect` policy gating with hard zero-recursion invariant (`PR-08`)
//! - Deterministic cross-session `SynthesisDigest` aggregation over `sessions.jsonl` + `reflections.jsonl`
//!
//! Zero OS I/O, zero network, zero LLM tokens, and `BTreeMap`/`BTreeSet` only (`PR-01`).

use std::cmp::Reverse;
use std::collections::{BTreeMap, BTreeSet};

use epsilon_proto::reflection::{
    DefectOutcomeSummary, MAX_DEFECT_KEY_LEN, OutcomeVerificationReport, OutcomeVerificationStatus,
};
use epsilon_proto::{
    AssistantPart, CoreTool, EntryKind, ProjectSlug, ReflectionFinding, ReflectionPolicy,
    ReflectionRecord, ReflectionStatus, SessionEntry, SessionId, SessionMeta, SessionMetrics,
    SessionOutcome, SynthesisDigest, ToolCall,
};
use serde::{Deserialize, Serialize};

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

/// Reserved synthetic session ID for recurring scheduled cross-session synthesis triggers
/// (`[D82]`, TBD, measure first).
pub const SYNTHESIS_SCHEDULE_SESSION_ID: &str = "sys-reflection-synthesis";

/// Proposed default UTC cron cadence for scheduled cross-session synthesis
/// (`[D82]`, TBD, measure first).
pub const DEFAULT_SYNTHESIS_CRON_EXPR: &str = "0 */6 * * *";

/// Proposed minimum unresolved finding count in one category to flag a recurring category
/// during scheduled synthesis gating (`[D82]`, TBD, measure first).
pub const DEFAULT_SYNTHESIS_RECURRING_THRESHOLD: u32 = 2;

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
            if should_reflect(s, ReflectionPolicy::OnAnomaly, false).should_reflect {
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

/// Pure deterministic zero-token gate for scheduled cross-session synthesis (`[D82]`, `PR-01`).
///
/// Only evaluates records strictly after `since_ms` (`recorded_at_ms > since_ms`) and excludes
/// already-resolved findings from active recurrence triggers so fixed defects never re-trigger
/// synthesis. Returns `should_synthesize = false` (`ReflectionStatus::NothingNotable`) when
/// nothing notable occurred since `since_ms` -> strictly zero LLM tokens and zero Cards.
pub fn evaluate_synthesis_gate(
    sessions: &[SessionMetrics],
    reflections: &[ReflectionRecord],
    since_ms: u64,
) -> SynthesisGateDecision {
    let new_sessions: Vec<SessionMetrics> = sessions
        .iter()
        .filter(|s| s.recorded_at_ms > since_ms)
        .cloned()
        .collect();
    let new_reflections: Vec<ReflectionRecord> = reflections
        .iter()
        .filter(|r| {
            r.recorded_at_ms > since_ms
                && r.source_session_id.as_str() != SYNTHESIS_SCHEDULE_SESSION_ID
        })
        .cloned()
        .collect();

    let digest = build_synthesis_digest(&new_sessions, &new_reflections);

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
            cached_tokens: 18_500,
            cache_hit_ratio: 0.74,
            ..clean.clone()
        };
        let dec = should_reflect(&with_low_cache, ReflectionPolicy::OnAnomaly, false);
        assert!(dec.should_reflect);
        assert_eq!(dec.reasons, vec!["low_cache_hit_ratio=0.740"]);

        let at_threshold_cache = SessionMetrics {
            turns: 3,
            prompt_tokens: 25_000,
            cached_tokens: 18_750,
            cache_hit_ratio: 0.75,
            ..clean
        };
        let dec = should_reflect(&at_threshold_cache, ReflectionPolicy::OnAnomaly, false);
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

        // Synthesis-authored findings (`source_session_id == SYNTHESIS_SCHEDULE_SESSION_ID`) MUST
        // NOT self-trigger another synthesis run on the next cron tick (`PR-08`).
        let mut synth_self = make_defect_record(
            "r-synth-self",
            4_000,
            Some("epsilon"),
            vec![make_finding("harness_bug", "Cross-session pattern", None)],
            vec![],
        );
        synth_self.source_session_id = SessionId::from(SYNTHESIS_SCHEDULE_SESSION_ID);
        let no_loop = evaluate_synthesis_gate(&[], &[synth_self], 3_500);
        assert!(
            !no_loop.should_synthesize,
            "synthesis-authored reflection must never re-trigger scheduled synthesis"
        );
        assert_eq!(no_loop.status, ReflectionStatus::NothingNotable);
        assert!(no_loop.reasons.is_empty());
    }
}
