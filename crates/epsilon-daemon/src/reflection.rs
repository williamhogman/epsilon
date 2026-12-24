//! Daemon persistence, post-session zero-token telemetry hook, gated fresh-context reflector
//! spawning, and JSON-RPC handlers for `[D79]` Two-Speed Self-Reflection (`PR-01`, `PR-08`).
//!
//! Storage layout under `<home>/telemetry/` (strict `0700` dir, `0600` regular non-symlink files):
//! - `sessions.jsonl`: append-only zero-token `SessionMetrics` records
//! - `reflections.jsonl`: append-only `ReflectionRecord` outcomes (`nothing_notable` or `defects_found`)

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::fs::{self, OpenOptions};
use std::io::{ErrorKind, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use epsilon_core::reflection::{
    BUILTIN_SELF_REFLECT_SUBSCRIPTION_ID, BoardEventSubscription, CausalProvenanceRegistry,
    DEFAULT_CALIBRATION_MIN_SAMPLES, DEFAULT_DEFECT_COOLDOWN_MS, DEFAULT_SYNTHESIS_CRON_EXPR,
    DefectSuppressionReason, ReflectionBoardEvent, SCHEDULE_FIRED_SYNTHESIS_TARGET,
    SubscriptionDeliveryCursor, SubscriptionMatchOutcome, SynthesisGateDecision,
    add_unpersisted_usage_to_metrics, calibrate_telemetry, check_defect_suppression,
    deduplicate_sessions_latest, evaluate_synthesis_gate, extract_persisted_session_usage,
    inherit_child_session_provenance, is_active_provenance, is_synthesis_trigger_id,
    match_and_advance_subscription, normalize_defect_key, post_watermark_session_deltas,
    session_metrics_usage, synthesis_schedule_trigger_id, unpersisted_usage_baseline_from_snapshot,
    verify_reflection_outcomes,
};
use epsilon_core::{
    AgentLoop, AgentLoopConfig, CoreError, CoreResult, DEFAULT_ANOMALY_LOW_CACHE_HIT_RATIO,
    DEFAULT_ANOMALY_MIN_PROMPT_TOKENS_FOR_CACHE, DEFAULT_ANOMALY_MIN_TURNS_FOR_CACHE, SessionTree,
    build_synthesis_digest, extract_session_metrics_with_context, normalize_posix_path,
    should_reflect, validate_project_slug,
};
use epsilon_proto::reflection::{FlywheelHealthStatus, is_valid_commit_ref, is_valid_defect_key};
use epsilon_proto::{
    AlertSeverity, BoardEventKind, CardChoice, CardKind, CardLifecycleState, CausalProvenance,
    DEFAULT_TELEMETRY_QUERY_LIMIT, DirenvMode, MAX_TELEMETRY_QUERY_LIMIT, ModelConfig, ProjectSlug,
    ReflectionFinding, ReflectionPolicy, ReflectionRecord, ReflectionStatus, ReflectionTarget,
    RpcError, ScheduleId, ScheduleKind, SessionEntry, SessionId, SessionMeta, SessionMetrics,
    SessionOutcome, SwarmId, TokenUsage,
};
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use serde_json::{Value, json};
use tokio::sync::oneshot;
use tracing::{info, warn};

use crate::mesh_rpc::ensure_private_dir_created;
use crate::state::{
    DaemonState, PendingSessionWork, error_codes, map_core_err, parse_optional_params,
    parse_params, project_key_for_workspace, validate_id_slug,
};

/// Maximum file size read from `sessions.jsonl` or `reflections.jsonl` (`PR-08`, 16 MiB).
pub const MAX_TELEMETRY_FILE_BYTES: usize = 16 * 1024 * 1024;

/// Maximum file size read from `synthesis_state.json` (`PR-08`, 64 KiB).
const MAX_SYNTHESIS_STATE_BYTES: usize = 64 * 1024;

/// Maximum file size read from `session_provenance.json` (`OPP-09`, `PR-08`, 2 MiB).
const MAX_REFLECTION_STATE_BYTES: usize = 2 * 1024 * 1024;

/// Maximum file size read/written for `subscription_cursors.json` (`OPP-09`, `PR-08`, 16 MiB).
/// Serialized compactly (`serde_json::to_vec`) so multiple full 4,096-entry subscriptions with
/// 64-hex `PeerId`s and `delivered_op_meta` always persist and reload cleanly across restarts.
const MAX_SUBSCRIPTION_CURSORS_BYTES: usize = 16 * 1024 * 1024;

static TELEMETRY_ATOMIC_TMP_SEQ: AtomicU64 = AtomicU64::new(0);

/// Maximum bytes read from `skills/self-reflect/SKILL.md` when briefing a reflector (`PR-08`).
const MAX_REFLECT_SKILL_BYTES: usize = 32 * 1024;

/// Compiled-in trusted built-in `self-reflect` skill instructions (`PR-08`).
///
/// Used as the trusted fallback when no user-global override exists, ensuring reflectors NEVER
/// read raw untrusted `<workspace_path>/skills/self-reflect/SKILL.md` off arbitrary repositories.
const BUILTIN_SELF_REFLECT_SKILL_MD: &str = include_str!("../../../skills/self-reflect/SKILL.md");

/// Bounded turn iteration cap for an automated read-only reflector session (`PR-08`).
pub const DEFAULT_REFLECTOR_MAX_TURN_ITERATIONS: usize = 16;

/// Proposed maximum number of tracked sessions in the per-session reflection watermark table
/// (`PR-08` bounded memory with deterministic FIFO eviction; TBD, measure first).
pub const MAX_TRACKED_REFLECTED_SESSIONS: usize = 1024;

/// Proposed hard cap on automatic reflector spawns per source session under `OnAnomaly`
/// (`[D79]`, `PR-08`; TBD, measure first).
pub const MAX_REFLECTORS_PER_SESSION_ON_ANOMALY: u32 = 3;

/// Proposed hard cap on automatic reflector spawns per source session under `Always`
/// (`[D79]`, `PR-08`; TBD, measure first).
pub const MAX_REFLECTORS_PER_SESSION_ALWAYS: u32 = 1;

/// Private on-disk companion to the public `SessionMetrics` fields. The cumulative usage
/// absent from the transcript must be durable in the same append as its snapshot (PR-02).
/// Older rows have only the public fields. RPC and Board readers still project SessionMetrics.
#[derive(Serialize, Deserialize)]
struct SessionTelemetryRow {
    #[serde(flatten)]
    metrics: SessionMetrics,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    unpersisted_usage: Option<TokenUsage>,
}

#[derive(Debug, Clone, Default)]
struct SessionReflectionWatermark {
    in_flight: bool,
    spawn_count: u32,
    last_tool_errors: u32,
    last_repeated_failed_cmds: u32,
    last_sleep_calls: u32,
    last_low_cache_flagged: bool,
}

/// Strictly bounded per-session watermark, durable Board subscription cursor, and daemon-side
/// `CausalProvenance` tracker (`[D79]`, `OPP-09`, `PR-08`).
#[derive(Debug, Default)]
pub(crate) struct ReflectionSessionTracker {
    entries: BTreeMap<SessionId, SessionReflectionWatermark>,
    fifo_order: VecDeque<SessionId>,
    provenance: CausalProvenanceRegistry,
    subscription_cursors: BTreeMap<String, SubscriptionDeliveryCursor>,
    board_lamport_ts: u64,
    /// Only legacy rows need a one-time comparison with the session transcript.
    hydrated_latest_usage: BTreeMap<SessionId, TokenUsage>,
    /// Cumulative unpersisted failed/retried model-attempt token usage per session (hydrated
    /// baseline delta + in-process failed/retried attempts).
    unpersisted_usage: BTreeMap<SessionId, TokenUsage>,
}

impl ReflectionSessionTracker {
    pub(crate) fn try_begin_reflection(
        &mut self,
        session_id: &SessionId,
        policy: ReflectionPolicy,
        metrics: &SessionMetrics,
    ) -> bool {
        let max_spawns = match policy {
            ReflectionPolicy::Off => return false,
            ReflectionPolicy::Always => MAX_REFLECTORS_PER_SESSION_ALWAYS,
            ReflectionPolicy::OnAnomaly => MAX_REFLECTORS_PER_SESSION_ON_ANOMALY,
        };
        let low_cache_now = is_low_cache_anomaly(metrics);

        if let Some(wm) = self.entries.get_mut(session_id) {
            if wm.in_flight || wm.spawn_count >= max_spawns {
                return false;
            }
            if policy == ReflectionPolicy::OnAnomaly && wm.spawn_count > 0 {
                let has_new_anomaly = metrics.outcome == SessionOutcome::Error
                    || metrics.tool_errors > wm.last_tool_errors
                    || metrics.repeated_failed_cmds > wm.last_repeated_failed_cmds
                    || metrics.sleep_calls > wm.last_sleep_calls
                    || (low_cache_now && !wm.last_low_cache_flagged);
                if !has_new_anomaly {
                    return false;
                }
            }
            wm.in_flight = true;
            wm.spawn_count = wm.spawn_count.saturating_add(1);
            wm.last_tool_errors = wm.last_tool_errors.max(metrics.tool_errors);
            wm.last_repeated_failed_cmds = wm
                .last_repeated_failed_cmds
                .max(metrics.repeated_failed_cmds);
            wm.last_sleep_calls = wm.last_sleep_calls.max(metrics.sleep_calls);
            wm.last_low_cache_flagged |= low_cache_now;
            return true;
        }

        // Enforce strict PR-08 memory cap via deterministic FIFO eviction of idle entries.
        while self.entries.len() >= MAX_TRACKED_REFLECTED_SESSIONS {
            if !self.evict_one_idle_fifo() {
                // All MAX_TRACKED_REFLECTED_SESSIONS slots are actively in_flight; fail closed.
                return false;
            }
        }

        self.entries.insert(
            session_id.clone(),
            SessionReflectionWatermark {
                in_flight: true,
                spawn_count: 1,
                last_tool_errors: metrics.tool_errors,
                last_repeated_failed_cmds: metrics.repeated_failed_cmds,
                last_sleep_calls: metrics.sleep_calls,
                last_low_cache_flagged: low_cache_now,
            },
        );
        self.fifo_order.push_back(session_id.clone());
        true
    }

    pub(crate) fn finish_reflection(&mut self, session_id: &SessionId) {
        if let Some(wm) = self.entries.get_mut(session_id) {
            wm.in_flight = false;
        }
    }

    pub(crate) fn in_flight_count(&self) -> usize {
        self.entries.values().filter(|w| w.in_flight).count()
    }

    fn evict_one_idle_fifo(&mut self) -> bool {
        let evict_idx = self
            .fifo_order
            .iter()
            .position(|sid| self.entries.get(sid).is_some_and(|w| !w.in_flight));
        match evict_idx {
            Some(idx) => {
                if let Some(evicted) = self.fifo_order.remove(idx) {
                    self.entries.remove(&evicted);
                }
                true
            }
            None => false,
        }
    }

    /// Deterministically hydrate per-session reflection watermarks and spawn counts from
    /// persisted `reflections.jsonl` and `sessions.jsonl` records on daemon startup (`PR-08`).
    ///
    /// Strictly bounded by `MAX_TRACKED_REFLECTED_SESSIONS` with deterministic FIFO eviction of
    /// the oldest reflected sessions; all hydrated entries start idle (`in_flight = false`).
    pub(crate) fn hydrate_from_telemetry(
        &mut self,
        reflections: &[ReflectionRecord],
        sessions: &[SessionMetrics],
    ) -> usize {
        if reflections.is_empty() {
            return 0;
        }

        // Aggregate completed reflection counts and latest timestamp per source session.
        // Value: (spawn_count, latest_reflection_ts_ms, last_record_idx).
        let mut refl_summary: BTreeMap<SessionId, (u32, u64, usize)> = BTreeMap::new();
        for (idx, rec) in reflections.iter().enumerate() {
            let entry = refl_summary
                .entry(rec.source_session_id.clone())
                .or_insert((0, 0, idx));
            entry.0 = entry.0.saturating_add(1);
            entry.1 = entry.1.max(rec.recorded_at_ms);
            entry.2 = idx;
        }

        // Group session metrics snapshots only for sessions that have at least one reflection.
        let mut metrics_by_session: BTreeMap<&SessionId, Vec<(usize, &SessionMetrics)>> =
            BTreeMap::new();
        for (idx, metrics) in sessions.iter().enumerate() {
            if refl_summary.contains_key(&metrics.session_id) {
                metrics_by_session
                    .entry(&metrics.session_id)
                    .or_default()
                    .push((idx, metrics));
            }
        }

        // Insert oldest-reflected sessions first so FIFO eviction deterministically retains
        // the most recently reflected `MAX_TRACKED_REFLECTED_SESSIONS` sessions.
        let mut ordered: Vec<(u64, usize, SessionId, u32)> = refl_summary
            .into_iter()
            .map(|(sid, (count, latest_ts, last_idx))| (latest_ts, last_idx, sid, count))
            .collect();
        ordered.sort_by(|a, b| (a.0, a.1, &a.2).cmp(&(b.0, b.1, &b.2)));

        let mut hydrated_count = 0usize;
        for (latest_reflection_ts_ms, _last_idx, sid, spawn_count) in ordered {
            let mut wm = SessionReflectionWatermark {
                in_flight: false,
                spawn_count,
                last_tool_errors: 0,
                last_repeated_failed_cmds: 0,
                last_sleep_calls: 0,
                last_low_cache_flagged: false,
            };

            if let Some(snapshots) = metrics_by_session.get(&sid) {
                let mut matched_at_or_before = false;
                for &(_idx, m) in snapshots {
                    if m.recorded_at_ms <= latest_reflection_ts_ms {
                        matched_at_or_before = true;
                        wm.last_tool_errors = wm.last_tool_errors.max(m.tool_errors);
                        wm.last_repeated_failed_cmds =
                            wm.last_repeated_failed_cmds.max(m.repeated_failed_cmds);
                        wm.last_sleep_calls = wm.last_sleep_calls.max(m.sleep_calls);
                        wm.last_low_cache_flagged |= is_low_cache_anomaly(m);
                    }
                }
                // Clock-skew fallback: if all snapshots have recorded_at_ms > latest_reflection_ts_ms,
                // reconstruct from the latest matching snapshot so already-audited turns don't re-fire.
                if !matched_at_or_before
                    && let Some(&(_idx, latest_m)) = snapshots
                        .iter()
                        .max_by_key(|&&(idx, m)| (m.recorded_at_ms, idx))
                {
                    wm.last_tool_errors = latest_m.tool_errors;
                    wm.last_repeated_failed_cmds = latest_m.repeated_failed_cmds;
                    wm.last_sleep_calls = latest_m.sleep_calls;
                    wm.last_low_cache_flagged = is_low_cache_anomaly(latest_m);
                }
            }

            if let Some(existing) = self.entries.get_mut(&sid) {
                existing.spawn_count = existing.spawn_count.max(wm.spawn_count);
                existing.last_tool_errors = existing.last_tool_errors.max(wm.last_tool_errors);
                existing.last_repeated_failed_cmds = existing
                    .last_repeated_failed_cmds
                    .max(wm.last_repeated_failed_cmds);
                existing.last_sleep_calls = existing.last_sleep_calls.max(wm.last_sleep_calls);
                existing.last_low_cache_flagged |= wm.last_low_cache_flagged;
                hydrated_count += 1;
                continue;
            }

            while self.entries.len() >= MAX_TRACKED_REFLECTED_SESSIONS {
                if !self.evict_one_idle_fifo() {
                    return self.entries.len().min(hydrated_count);
                }
            }
            self.entries.insert(sid.clone(), wm);
            self.fifo_order.push_back(sid);
            hydrated_count += 1;
        }

        self.entries.len().min(hydrated_count)
    }

    pub(crate) fn provenance_registry(&self) -> &CausalProvenanceRegistry {
        &self.provenance
    }

    pub(crate) fn provenance_registry_mut(&mut self) -> &mut CausalProvenanceRegistry {
        &mut self.provenance
    }

    pub(crate) fn subscription_cursor_mut(
        &mut self,
        subscription_id: &str,
    ) -> &mut SubscriptionDeliveryCursor {
        self.subscription_cursors
            .entry(subscription_id.to_owned())
            .or_insert_with(|| SubscriptionDeliveryCursor::new(subscription_id))
    }

    pub(crate) fn subscription_cursors_snapshot(
        &self,
    ) -> BTreeMap<String, SubscriptionDeliveryCursor> {
        self.subscription_cursors.clone()
    }

    pub(crate) fn hydrate_runtime_state(
        &mut self,
        mut provenance: CausalProvenanceRegistry,
        mut cursors: BTreeMap<String, SubscriptionDeliveryCursor>,
        max_lamport_ts: u64,
    ) {
        provenance.normalize();
        for (sid, prov) in provenance.all_entries() {
            self.provenance.register(sid.clone(), prov.clone());
        }
        let mut highest_lamport = max_lamport_ts;
        for (sub_id, cursor) in &mut cursors {
            if cursor.subscription_id.is_empty() {
                cursor.subscription_id = sub_id.clone();
            }
            cursor.normalize();
            highest_lamport = highest_lamport.max(cursor.max_lamport_ts);
        }
        self.subscription_cursors = cursors;
        self.board_lamport_ts = self.board_lamport_ts.max(highest_lamport);
    }

    pub(crate) fn next_board_lamport_ts(&mut self) -> u64 {
        self.board_lamport_ts = self.board_lamport_ts.saturating_add(1);
        self.board_lamport_ts
    }

    /// Keep a checkpoint paired with its own snapshot, using the same latest timestamp and
    /// last-in-file tie break as `deduplicate_sessions_latest` (`[D79]`).
    fn hydrate_session_usage_baselines(&mut self, rows: &[SessionTelemetryRow]) {
        let mut latest: BTreeMap<&SessionId, &SessionTelemetryRow> = BTreeMap::new();
        for row in rows {
            let id = &row.metrics.session_id;
            if latest
                .get(id)
                .is_none_or(|prev| prev.metrics.recorded_at_ms <= row.metrics.recorded_at_ms)
            {
                latest.insert(id, row);
            }
        }
        for (id, row) in latest {
            if let Some(checkpoint) = row.unpersisted_usage {
                // A crash can leave newer AssistantTurns than the last telemetry append.
                // Subtracting them from this older snapshot would erase earlier spend.
                self.add_unpersisted_usage(id, checkpoint);
            } else {
                let usage = session_metrics_usage(&row.metrics);
                if usage != TokenUsage::default() {
                    self.hydrated_latest_usage.insert(id.clone(), usage);
                }
            }
        }
    }

    pub(crate) fn has_pending_usage_baseline(&self, session_id: &SessionId) -> bool {
        self.hydrated_latest_usage.contains_key(session_id)
    }

    /// Resolve a session's hydrated baseline delta ONCE against its persisted transcript usage
    /// before the first turn mutates `session.jsonl`.
    pub(crate) fn resolve_unpersisted_usage_baseline(
        &mut self,
        session_id: &SessionId,
        persisted_usage: TokenUsage,
    ) {
        let Some(latest_snapshot_usage) = self.hydrated_latest_usage.remove(session_id) else {
            return;
        };
        let baseline =
            unpersisted_usage_baseline_from_snapshot(latest_snapshot_usage, persisted_usage);
        self.add_unpersisted_usage(session_id, baseline);
    }

    pub(crate) fn add_unpersisted_usage(&mut self, session_id: &SessionId, delta: TokenUsage) {
        if delta == TokenUsage::default()
            || self
                .provenance
                .get(session_id)
                .is_some_and(|p| p.no_recurse_inherited)
        {
            return;
        }
        let current = self
            .unpersisted_usage
            .entry(session_id.clone())
            .or_default();
        *current = current.saturating_add(delta);
    }

    pub(crate) fn unpersisted_usage_for(&self, session_id: &SessionId) -> TokenUsage {
        self.unpersisted_usage
            .get(session_id)
            .copied()
            .unwrap_or_default()
    }
}

fn is_low_cache_anomaly(metrics: &SessionMetrics) -> bool {
    metrics.turns >= DEFAULT_ANOMALY_MIN_TURNS_FOR_CACHE
        && metrics.prompt_tokens >= DEFAULT_ANOMALY_MIN_PROMPT_TOKENS_FOR_CACHE
        && metrics.cache_hit_ratio.is_finite()
        && metrics.cache_hit_ratio < DEFAULT_ANOMALY_LOW_CACHE_HIT_RATIO
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct TelemetrySessionsParams {
    #[serde(default)]
    project: Option<ProjectSlug>,
    #[serde(default)]
    session_id: Option<SessionId>,
    #[serde(default)]
    limit: Option<usize>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct TelemetryReflectionsParams {
    #[serde(default)]
    project: Option<ProjectSlug>,
    #[serde(default)]
    session_id: Option<SessionId>,
    #[serde(default)]
    status: Option<ReflectionStatus>,
    #[serde(default)]
    limit: Option<usize>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct TelemetryRecordReflectionParams {
    source_session_id: SessionId,
    #[serde(default)]
    reflector_session_id: Option<SessionId>,
    #[serde(default)]
    project: Option<ProjectSlug>,
    #[serde(default)]
    swarm_id: Option<SwarmId>,
    status: ReflectionStatus,
    summary: String,
    #[serde(default)]
    findings: Vec<ReflectionFinding>,
    #[serde(default)]
    cooldown_ms: Option<u64>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct TelemetrySynthesizeParams {
    #[serde(default)]
    project: Option<ProjectSlug>,
    #[serde(default)]
    since_ms: Option<u64>,
    #[serde(default)]
    limit: Option<usize>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct TelemetryMarkResolvedParams {
    #[serde(default)]
    reflection_id: Option<String>,
    #[serde(default)]
    defect_key: Option<String>,
    resolved_by_commit: String,
    #[serde(default)]
    resolved_at_ms: Option<u64>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct TelemetryVerifyOutcomesParams {
    #[serde(default)]
    project: Option<ProjectSlug>,
    #[serde(default)]
    persist: Option<bool>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct TelemetryScheduleSynthesisParams {
    #[serde(default)]
    enabled: Option<bool>,
    #[serde(default)]
    expression: Option<String>,
    #[serde(default)]
    project: Option<ProjectSlug>,
    #[serde(default)]
    swarm_id: Option<SwarmId>,
    #[serde(default)]
    max_runs: Option<u32>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct TelemetryStatusParams {
    #[serde(default)]
    project: Option<ProjectSlug>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct TelemetryCalibrateParams {
    #[serde(default)]
    project: Option<ProjectSlug>,
    #[serde(default)]
    since_ms: Option<u64>,
    #[serde(default)]
    min_samples: Option<usize>,
}

/// Durable watermark state for recurring zero-token-gated scheduled cross-session synthesis
/// persisted in `<home>/telemetry/synthesis_state.json` (`[D82]`, `PR-08`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct SynthesisWatermarkState {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_synthesis_at_ms: Option<u64>,
    #[serde(default)]
    pub last_watermark_ms: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_outcome: Option<ReflectionStatus>,
    #[serde(default)]
    pub total_runs: u64,
    #[serde(default)]
    pub nothing_notable_runs: u64,
    #[serde(default)]
    pub triggered_reflector_runs: u64,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
struct ScheduledSynthesisPayload {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    project: Option<ProjectSlug>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    swarm_id: Option<SwarmId>,
}

struct ActiveReflectorGuard {
    state: Arc<DaemonState>,
    source_session_id: SessionId,
}

impl Drop for ActiveReflectorGuard {
    fn drop(&mut self) {
        self.state
            .finish_session_reflection(&self.source_session_id);
    }
}

struct ActiveSynthesisReflectorGuard {
    state: Arc<DaemonState>,
}

impl Drop for ActiveSynthesisReflectorGuard {
    fn drop(&mut self) {
        self.state.finish_synthesis_reflection();
    }
}

impl DaemonState {
    pub(crate) fn telemetry_dir(&self) -> PathBuf {
        self.config().home_dir.join("telemetry")
    }

    pub(crate) fn telemetry_sessions_path(&self) -> PathBuf {
        self.telemetry_dir().join("sessions.jsonl")
    }

    pub(crate) fn telemetry_reflections_path(&self) -> PathBuf {
        self.telemetry_dir().join("reflections.jsonl")
    }

    pub(crate) fn telemetry_synthesis_state_path(&self) -> PathBuf {
        self.telemetry_dir().join("synthesis_state.json")
    }

    pub(crate) fn telemetry_board_events_path(&self) -> PathBuf {
        self.telemetry_dir().join("board_events.jsonl")
    }

    pub(crate) fn telemetry_subscription_cursors_path(&self) -> PathBuf {
        self.telemetry_dir().join("subscription_cursors.json")
    }

    pub(crate) fn telemetry_session_provenance_path(&self) -> PathBuf {
        self.telemetry_dir().join("session_provenance.json")
    }

    /// Hydrate the in-memory `ReflectionSessionTracker` (watermarks, server-side
    /// `CausalProvenanceRegistry`, durable `delivered_op_ids` cursors, and Board Lamport clock)
    /// from persisted `<home>/telemetry/*` files on daemon startup (`[D79]`, `OPP-09`, `PR-02`,
    /// `PR-08`).
    ///
    /// Fail-soft with `warn!` on read errors so corrupt or missing telemetry never blocks daemon
    /// startup; strictly reuses the `O_NOFOLLOW` bounded private readers.
    pub(crate) fn hydrate_reflection_tracker_from_telemetry(&self) {
        let dir = self.telemetry_dir();

        // 1. Hydrate durable server-side `CausalProvenance`, `delivered_op_ids` cursors, and
        //    Board-native event Lamport clock (`OPP-09`, `PR-08`).
        let prov_path = self.telemetry_session_provenance_path();
        let provenance = match read_private_json_or_default::<CausalProvenanceRegistry>(
            &dir,
            &prov_path,
            MAX_REFLECTION_STATE_BYTES,
        ) {
            Ok(reg) => reg,
            Err(err) => {
                warn!(
                    "failed to hydrate session provenance '{}' (continuing empty): {err}",
                    prov_path.display()
                );
                CausalProvenanceRegistry::default()
            }
        };

        let cursors_path = self.telemetry_subscription_cursors_path();
        let cursors = match read_private_json_or_default::<
            BTreeMap<String, SubscriptionDeliveryCursor>,
        >(&dir, &cursors_path, MAX_SUBSCRIPTION_CURSORS_BYTES)
        {
            Ok(map) => map,
            Err(err) => {
                warn!(
                    "failed to hydrate subscription cursors '{}' (continuing empty): {err}",
                    cursors_path.display()
                );
                BTreeMap::new()
            }
        };

        let board_events_path = self.telemetry_board_events_path();
        let max_lamport_ts =
            match read_private_jsonl_lines::<ReflectionBoardEvent>(&dir, &board_events_path) {
                Ok(events) => events.iter().map(|e| e.lamport_ts).max().unwrap_or(0),
                Err(err) => {
                    warn!(
                        "failed to hydrate board events '{}' (continuing lamport=0): {err}",
                        board_events_path.display()
                    );
                    0
                }
            };

        self.reflection_tracker()
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .hydrate_runtime_state(provenance, cursors, max_lamport_ts);

        // 2. Read `sessions.jsonl` ONCE at daemon startup to hydrate per-session unpersisted
        //    failed-turn usage baselines (O(1) per turn thereafter) AND reflection watermarks
        //    (PR-02 lossless compatibility with pre-ADR-0021 telemetry).
        let sessions_path = self.telemetry_sessions_path();
        let rows = match read_private_jsonl_lines::<SessionTelemetryRow>(&dir, &sessions_path) {
            Ok(rows) => rows,
            Err(err) => {
                warn!(
                    "failed to read session telemetry '{}' during reflection hydration (continuing with empty session baselines): {err}",
                    sessions_path.display()
                );
                Vec::new()
            }
        };
        if !rows.is_empty() {
            self.reflection_tracker()
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .hydrate_session_usage_baselines(&rows);
        }

        let reflections_path = self.telemetry_reflections_path();
        let reflections = match read_private_jsonl_lines::<ReflectionRecord>(
            &dir,
            &reflections_path,
        ) {
            Ok(rows) => rows,
            Err(err) => {
                warn!(
                    "failed to hydrate reflection tracker from '{}' (continuing with empty watermarks): {err}",
                    reflections_path.display()
                );
                return;
            }
        };
        if reflections.is_empty() {
            return;
        }

        let sessions: Vec<_> = rows.into_iter().map(|row| row.metrics).collect();
        let hydrated = self.hydrate_reflection_tracker_entries(&reflections, &sessions);
        if hydrated > 0 {
            info!(
                "hydrated {hydrated} reflection watermark(s) from {}",
                reflections_path.display()
            );
        }
    }

    /// Lazily resolve a reloaded session's hydrated pre-restart unpersisted usage baseline ONCE
    /// before its first turn mutates `tree` (`[D79]`).
    ///
    /// Fast path (`!has_pending_usage_baseline`): O(log N) leaf-lock check with zero tree scan and
    /// zero disk I/O.
    pub(crate) fn ensure_session_unpersisted_usage_baseline(
        &self,
        session_id: &SessionId,
        tree: &SessionTree,
    ) {
        let has_pending = self
            .reflection_tracker()
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .has_pending_usage_baseline(session_id);
        if !has_pending {
            return;
        }
        let entries: Vec<SessionEntry> = tree
            .entry_ids()
            .iter()
            .filter_map(|id| tree.get(id).cloned())
            .collect();
        let persisted_usage = extract_persisted_session_usage(&entries);
        self.reflection_tracker()
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .resolve_unpersisted_usage_baseline(session_id, persisted_usage);
    }

    /// Accumulate unpersisted failed/retried model-attempt token usage for `session_id` (`[D79]`).
    pub(crate) fn record_session_unpersisted_usage(
        &self,
        session_id: &SessionId,
        delta: TokenUsage,
    ) {
        if delta == TokenUsage::default() {
            return;
        }
        self.reflection_tracker()
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .add_unpersisted_usage(session_id, delta);
    }

    /// Snapshot cumulative unpersisted failed/retried token usage for `session_id` (`[D79]`).
    pub(crate) fn session_unpersisted_usage(&self, session_id: &SessionId) -> TokenUsage {
        self.reflection_tracker()
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .unpersisted_usage_for(session_id)
    }

    /// Resolve daemon-enforced [`CausalProvenance`] for a session from the server-side registry
    /// (with `PR-02` compatibility bridge for legacy on-disk `SessionMeta.is_reflector == true`).
    pub(crate) fn resolve_session_provenance_for_meta(
        &self,
        meta: &SessionMeta,
    ) -> Option<CausalProvenance> {
        self.reflection_tracker()
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .provenance_registry()
            .resolve_for_session_meta(meta)
    }

    /// Returns `true` iff `meta` is causally excluded from telemetry recording & reflection
    /// spawning because its daemon-enforced [`CausalProvenance`] carries
    /// `no_recurse_inherited == true` (`OPP-09`, `PR-08`).
    pub(crate) fn is_session_causally_excluded(&self, meta: &SessionMeta) -> bool {
        self.resolve_session_provenance_for_meta(meta)
            .is_some_and(|prov| prov.no_recurse_inherited)
    }

    /// Register and durably persist server-side [`CausalProvenance`] for `session_id` (`OPP-09`,
    /// `PR-08`).
    ///
    /// Strictly enforces lock order `telemetry_lock -> reflection_tracker` (dropping leaf
    /// `reflection_tracker` before `spawn_blocking`) so concurrent registrations can never
    /// overwrite `session_provenance.json` with a stale snapshot.
    pub async fn register_and_persist_session_provenance(
        &self,
        session_id: SessionId,
        provenance: CausalProvenance,
    ) {
        let guard = self.telemetry_lock().lock().await;
        let snapshot = {
            let mut tracker = self
                .reflection_tracker()
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            tracker
                .provenance_registry_mut()
                .register(session_id, provenance);
            tracker.provenance_registry().clone()
        };
        if let Err(err) = self
            .write_session_provenance_locked(&guard, &snapshot)
            .await
        {
            warn!("failed to persist session_provenance.json: {err}");
        }
    }

    /// Derive, register, and persist server-side [`CausalProvenance`] for a child session spawned
    /// by `parent_session_id`, monotonically inheriting `no_recurse_inherited`, `causation_chain`,
    /// and `wake_depth` even if the child stripped CLI/env flags (`OPP-09`, `PR-08`).
    ///
    /// Strictly enforces lock order `telemetry_lock -> reflection_tracker` (dropping leaf
    /// `reflection_tracker` before `spawn_blocking`) to prevent TOCTOU snapshot overwrites.
    pub async fn register_child_session_provenance(
        &self,
        parent_session_id: &SessionId,
        child_session_id: SessionId,
        child_trigger_id: &str,
        client_requested_no_recurse: bool,
    ) -> CausalProvenance {
        let guard = self.telemetry_lock().lock().await;
        let (child_prov, snapshot) = {
            let mut tracker = self
                .reflection_tracker()
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            let child = tracker
                .provenance_registry_mut()
                .register_child_from_parent(
                    parent_session_id,
                    child_session_id,
                    child_trigger_id,
                    client_requested_no_recurse,
                );
            (child, tracker.provenance_registry().clone())
        };
        if let Err(err) = self
            .write_session_provenance_locked(&guard, &snapshot)
            .await
        {
            warn!("failed to persist session_provenance.json for child session: {err}");
        }
        child_prov
    }

    /// Inspect ANY queued reactive turn (`SwarmMention` / `Notice` including barriers, bubbles,
    /// coalesced fault waves, schedules, stall checks / `TaskCompleted`) and resolve server-side
    /// inherited [`CausalProvenance`] from daemon state so barriers, bubbles, and indirect
    /// `@coordinator <-> self-reflect` or `A -> B -> A` wake-ups NEVER drop to `None` (`OPP-09`,
    /// `PR-08`, `#7 §3.2`, `F2-C4`).
    pub(crate) async fn resolve_turn_causal_provenance(
        &self,
        work: &PendingSessionWork,
        swarm_id: Option<&SwarmId>,
    ) -> Option<CausalProvenance> {
        let mut sender_names: BTreeSet<String> = BTreeSet::new();
        let mut fallback_reactive_trigger: Option<String> = None;

        let trigger_label = match work {
            PendingSessionWork::SwarmMention {
                from,
                unread_messages,
                ..
            } => {
                for s in from.split(',').map(str::trim).filter(|s| !s.is_empty()) {
                    sender_names.insert(s.to_owned());
                }
                for msg in unread_messages {
                    let s = msg.from.trim();
                    if !s.is_empty() {
                        sender_names.insert(s.to_owned());
                    }
                }
                Some(format!("swarm_mention:{from}"))
            }
            PendingSessionWork::Notice { notice, .. } => {
                // If explicit daemon-authored provenance metadata is attached (e.g. barrier wake,
                // bubble envelope, or coalesced fault wave), derive directly from it!
                if let Some(raw_prov) = notice.metadata.get("provenance")
                    && let Ok(parent_prov) = serde_json::from_str::<CausalProvenance>(raw_prov)
                    && is_active_provenance(&parent_prov)
                {
                    let trig = notice
                        .metadata
                        .get("wake_op_id")
                        .or_else(|| notice.metadata.get("op_id"))
                        .cloned()
                        .unwrap_or_else(|| format!("notice:{}", notice.source));
                    return Some(inherit_child_session_provenance(
                        Some(&parent_prov),
                        &trig,
                        false,
                    ));
                }
                if let Some(tail) = notice.source.rsplit('/').next()
                    && !tail.is_empty()
                {
                    sender_names.insert(tail.to_owned());
                }
                if let Some(from) = notice.metadata.get("from") {
                    for s in from.split(',').map(str::trim).filter(|s| !s.is_empty()) {
                        sender_names.insert(s.to_owned());
                    }
                }
                if let Some(root) = notice.metadata.get("root_trigger_id")
                    && !root.trim().is_empty()
                {
                    fallback_reactive_trigger = Some(root.trim().to_owned());
                } else {
                    fallback_reactive_trigger = Some(format!(
                        "notice:{:?}:{}",
                        notice.kind,
                        notice
                            .metadata
                            .get("wake_op_id")
                            .or_else(|| notice.metadata.get("subscription_id"))
                            .unwrap_or(&notice.source)
                    ));
                }
                Some(format!("notice:{}", notice.source))
            }
            PendingSessionWork::TaskCompleted { task, .. } => {
                let trig = format!("task_completed:{}", task.id.as_str());
                let parent = self
                    .resolve_authoritative_provenance(&task.session_id)
                    .await;
                if let Some(ref p) = parent
                    && is_active_provenance(p)
                {
                    return Some(inherit_child_session_provenance(Some(p), &trig, false));
                }
                fallback_reactive_trigger = Some(trig.clone());
                Some(trig)
            }
            _ => return None,
        };

        // 1. Direct built-in reflector origin (`"self-reflect"` / `"builtin:self-reflect"`).
        if sender_names.contains("self-reflect")
            || sender_names.contains(BUILTIN_SELF_REFLECT_SUBSCRIPTION_ID)
        {
            let root = trigger_label.unwrap_or_else(|| "swarm_mention:self-reflect".to_owned());
            return Some(CausalProvenance {
                root_trigger_id: root.clone(),
                causation_chain: vec![root, BUILTIN_SELF_REFLECT_SUBSCRIPTION_ID.to_owned()],
                wake_depth: 1,
                no_recurse_inherited: true,
                structural_chain: Vec::new(),
                bubble_hops: 0,
            });
        }

        // 2. General daemon-enforced sender provenance propagation across swarm members.
        if let Some(swid) = swarm_id {
            let swarm_opt = self.swarms_map().lock().await.get(swid).cloned();
            if let Some(swarm_arc) = swarm_opt {
                let sender_session_ids: Vec<SessionId> = {
                    let swarm = swarm_arc.lock().await;
                    let roster = swarm.roster();
                    sender_names
                        .iter()
                        .filter_map(|name| roster.members.get(name).map(|m| m.session_id.clone()))
                        .collect()
                };
                let tracker = self
                    .reflection_tracker()
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner());
                let trigger = trigger_label.as_deref().unwrap_or("swarm_mention");
                for sid in sender_session_ids {
                    if let Some(parent_prov) = tracker.provenance_registry().get(&sid)
                        && is_active_provenance(parent_prov)
                    {
                        return Some(inherit_child_session_provenance(
                            Some(parent_prov),
                            trigger,
                            false,
                        ));
                    }
                }
            }
        }

        // 3. Never silently drop reactive Notices (barriers, bubbles, coalesced faults) or
        // TaskCompleted wakes to `None` (`#7 §3.2`, `F2-C4`): mint a tracked root provenance.
        fallback_reactive_trigger.map(|root| CausalProvenance {
            root_trigger_id: root.clone(),
            causation_chain: vec![root],
            wake_depth: 0,
            no_recurse_inherited: false,
            structural_chain: Vec::new(),
            bubble_hops: 0,
        })
    }

    /// Zero-token post-session telemetry hook invoked by `run_session_driver` after a turn finishes
    /// (`[D79]`, `OPP-09`, `PR-01`, `PR-08`).
    ///
    /// **HARD CAUSAL ANTI-RECURSION INVARIANT (`PR-08`)**:
    /// Checks daemon-enforced [`CausalProvenance`] (not client flags): if session-level provenance
    /// has `no_recurse_inherited == true`, returns immediately without appending to
    /// `sessions.jsonl`, without emitting Board events, and without spawning any reflector — even
    /// under `ReflectionPolicy::Always`.
    #[allow(clippy::too_many_arguments)]
    pub(crate) async fn handle_post_session_telemetry(
        self: &Arc<Self>,
        meta: SessionMeta,
        entries: Vec<SessionEntry>,
        unpersisted_usage: TokenUsage,
        source_session_path: String,
        outcome: SessionOutcome,
        recorded_at_ms: u64,
        wall_ms: u64,
        skip_auto_reflection: bool,
        turn_provenance: Option<CausalProvenance>,
    ) {
        // Hard causal anti-recursion invariant #1 (OPP-09, PR-08).
        let session_prov = self.resolve_session_provenance_for_meta(&meta);
        if session_prov
            .as_ref()
            .is_some_and(|prov| prov.no_recurse_inherited)
        {
            return;
        }

        let (project_slug, policy) = self.resolve_session_project_and_policy(&meta).await;
        let transcript_metrics = extract_session_metrics_with_context(
            &meta,
            &entries,
            project_slug.clone(),
            Some(outcome),
            recorded_at_ms,
            wall_ms,
        );
        let metrics = add_unpersisted_usage_to_metrics(transcript_metrics, unpersisted_usage);

        // Append zero-token SessionMetrics to `<home>/telemetry/sessions.jsonl` (PR-02 preserved;
        // never fail user turn).
        if let Err(err) = self
            .append_session_metrics(&metrics, unpersisted_usage)
            .await
        {
            warn!(
                "failed to append zero-token telemetry for session '{}': {err}",
                meta.session_id
            );
        }

        // Mid-session continuation / concurrent work / running background tasks (Alert Card #227):
        // metrics are logged, but do not emit terminal Board reflection trigger mid-session.
        if skip_auto_reflection {
            return;
        }

        // Merge session-level and turn-level daemon-enforced `CausalProvenance` (MF-7d).
        let effective_provenance = merge_session_and_turn_provenance(session_prov, turn_provenance);

        // Emit Board-native typed reflection event (`AnomalyDetected` vs `SessionCompleted`).
        let anomaly_check = should_reflect(&metrics, ReflectionPolicy::OnAnomaly, None);
        let event_kind = if anomaly_check.should_reflect {
            BoardEventKind::AnomalyDetected
        } else {
            BoardEventKind::SessionCompleted
        };
        let lamport_ts = self
            .reflection_tracker()
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .next_board_lamport_ts();
        let op_id = format!(
            "ev_{}_{}_{}_{}",
            event_kind.as_str(),
            meta.session_id.as_str(),
            recorded_at_ms,
            lamport_ts
        );
        let event_provenance = effective_provenance
            .clone()
            .unwrap_or_else(|| CausalProvenance {
                root_trigger_id: op_id.clone(),
                causation_chain: vec![op_id.clone()],
                wake_depth: 0,
                no_recurse_inherited: false,
                structural_chain: Vec::new(),
                bubble_hops: 0,
            });
        let board_event = ReflectionBoardEvent {
            op_id: op_id.clone(),
            lamport_ts,
            origin_peer: "local".to_owned(),
            emitted_at_ms: recorded_at_ms,
            kind: event_kind,
            project: project_slug.clone(),
            swarm_id: meta.swarm_id.clone(),
            source_session_id: Some(meta.session_id.clone()),
            schedule_id: None,
            reasons: anomaly_check.reasons.clone(),
            metrics: Some(metrics.clone()),
            provenance: event_provenance,
        };
        if let Err(err) = self.append_board_event(&board_event).await {
            warn!(
                "failed to append Board reflection event '{}' for session '{}': {err}",
                board_event.op_id, meta.session_id
            );
        }

        let decision = should_reflect(&metrics, policy, effective_provenance.as_ref());
        if !decision.should_reflect {
            // Advance durable `delivered_op_ids` cursor so quiet/causally-blocked events are never
            // re-evaluated across restarts.
            self.mark_subscription_delivered_and_persist(
                BUILTIN_SELF_REFLECT_SUBSCRIPTION_ID,
                board_event.op_id.clone(),
                board_event.origin_peer.clone(),
                board_event.lamport_ts,
            )
            .await;
            return;
        }

        // Offline / auth / drain / killed safety gates ([D8], PR-08).
        if !self.config().enable_auto_reflection
            || self.model_auth_error().is_some()
            || self.is_draining()
            || self.is_session_killed_pub(&meta.session_id)
        {
            return;
        }

        // Bounded per-session watermark & hard per-session spawn cap (`PR-08`).
        if !self.try_begin_session_reflection(&meta.session_id, policy, &metrics) {
            return;
        }
        // Arm RAII guard immediately before any `.await` so async cancellation or causal block
        // never leaks `in_flight = true`.
        let guard = ActiveReflectorGuard {
            state: Arc::clone(self),
            source_session_id: meta.session_id.clone(),
        };

        // Declarative `builtin:self-reflect` Board subscription matching with durable
        // `delivered_op_ids` cursor + daemon-enforced `CausalProvenance` (`OPP-09`, `PR-08`).
        let subscription = BoardEventSubscription::builtin_self_reflect();
        let match_outcome = self
            .match_advance_and_persist_subscription(
                BUILTIN_SELF_REFLECT_SUBSCRIPTION_ID,
                &subscription,
                &board_event,
            )
            .await;

        let child_provenance = match match_outcome {
            SubscriptionMatchOutcome::Deliver {
                child_provenance, ..
            } => child_provenance,
            SubscriptionMatchOutcome::CausalBlocked { op_id, rejection } => {
                info!(
                    "blocked builtin:self-reflect wake for event '{op_id}' via CausalProvenance: {rejection:?}"
                );
                return;
            }
            SubscriptionMatchOutcome::GapGuardExceeded { op_id, reason } => {
                warn!(
                    "failed closed on builtin:self-reflect event '{op_id}' due to SubscriptionDeliveryCursor gap guard: {reason}"
                );
                return;
            }
            SubscriptionMatchOutcome::AlreadyDelivered { .. }
            | SubscriptionMatchOutcome::FilterMismatch => {
                return;
            }
        };

        let state = Arc::clone(self);
        let reasons = decision.reasons;
        tokio::spawn(async move {
            let _guard = guard;
            if let Err(err) = state
                .spawn_post_session_reflector(
                    &meta,
                    &source_session_path,
                    &metrics,
                    &reasons,
                    child_provenance,
                )
                .await
            {
                warn!(
                    "post-session reflector for '{}' failed: {err}",
                    meta.session_id
                );
            }
        });
    }

    async fn resolve_session_project_and_policy(
        &self,
        meta: &SessionMeta,
    ) -> (Option<ProjectSlug>, ReflectionPolicy) {
        // 1. Prefer explicit project attached to the session's swarm roster.
        if let Some(ref swarm_id) = meta.swarm_id {
            let swarm_opt = self.swarms_map().lock().await.get(swarm_id).cloned();
            if let Some(swarm_arc) = swarm_opt {
                let project_opt = swarm_arc.lock().await.roster().project.clone();
                if let Some(slug) = project_opt {
                    let policy = self
                        .project_store()
                        .lock()
                        .await
                        .get(slug.as_str())
                        .await
                        .map(|p| p.reflection_policy)
                        .unwrap_or_default();
                    return (Some(slug), policy);
                }
            }
        }

        // 2. Fallback: match normalized `workspace_path` against registered projects (longest prefix).
        let norm_ws = normalize_posix_path(&meta.workspace_path);
        let projects = self
            .project_store()
            .lock()
            .await
            .list()
            .await
            .unwrap_or_default();
        let mut best: Option<(usize, ProjectSlug, ReflectionPolicy)> = None;
        for proj in projects {
            let repo = normalize_posix_path(&proj.repo_path);
            let matches =
                norm_ws == repo || (repo != "/" && norm_ws.starts_with(&format!("{repo}/")));
            if matches && best.as_ref().is_none_or(|b| repo.len() > b.0) {
                best = Some((repo.len(), proj.slug, proj.reflection_policy));
            }
        }
        match best {
            Some((_, slug, policy)) => (Some(slug), policy),
            None => (None, ReflectionPolicy::Off),
        }
    }

    /// Resolve a durable workspace directory for a read-only reflector (`op-ea8b47855239569e`, `#176`).
    ///
    /// Guarantees read-only reflectors never inherit ephemeral worker worktree paths that may be
    /// removed by `swarm kill`:
    /// 1. If `is_swarm_worker` OR `source_workspace` is absent/non-directory, prefer registered
    ///    `project.repo_path` when it exists as a directory.
    /// 2. Otherwise if `source_workspace` exists as a directory, use it.
    /// 3. Final fallback: `self.config().home_dir` (guaranteed existing durable directory).
    pub(crate) async fn resolve_reflector_workspace_path(
        &self,
        source_workspace: Option<&str>,
        project: Option<&ProjectSlug>,
        is_swarm_worker: bool,
    ) -> String {
        let source_dir_valid = source_workspace
            .map(normalize_posix_path)
            .filter(|ws| !ws.is_empty() && Path::new(ws).is_dir());

        if (is_swarm_worker || source_dir_valid.is_none())
            && let Some(slug) = project
            && let Ok(proj) = self.project_store().lock().await.get(slug.as_str()).await
        {
            let repo = normalize_posix_path(&proj.repo_path);
            if !repo.is_empty() && Path::new(&repo).is_dir() {
                return repo;
            }
        }

        if let Some(ws) = source_dir_valid {
            return ws;
        }

        normalize_posix_path(self.config().home_dir.to_string_lossy().as_ref())
    }

    /// Build the model configuration for one-shot read-only reflector sessions, opting out of
    /// Gemini 4 implicit cache writes (`cacheControl: {"mode": "off"}`) to avoid the 1.25x
    /// cache-write surcharge on non-repeating turns.
    fn reflector_model_config(&self) -> ModelConfig {
        let mut model_config = self.default_model();
        model_config.disable_implicit_cache = true;
        model_config
    }

    async fn spawn_post_session_reflector(
        self: &Arc<Self>,
        source_meta: &SessionMeta,
        source_session_path: &str,
        metrics: &SessionMetrics,
        reasons: &[String],
        child_provenance: CausalProvenance,
    ) -> CoreResult<()> {
        // Hard PR-08 defense-in-depth causal guard (no raw boolean flag trust).
        if self.is_session_causally_excluded(source_meta) || !child_provenance.no_recurse_inherited
        {
            return Ok(());
        }

        let norm_ws = self
            .resolve_reflector_workspace_path(
                Some(&source_meta.workspace_path),
                metrics.project.as_ref(),
                source_meta.swarm_id.is_some(),
            )
            .await;
        let project_key = project_key_for_workspace(&norm_ws);
        let reflector_session_id = SessionId::from(self.rng().next_id("refl_sess"));
        let session_path = self.session_path_for_pub(&project_key, &reflector_session_id);

        // CRITICAL PR-08 INVARIANT: persist server-side `CausalProvenance` BEFORE any turn runs!
        self.register_and_persist_session_provenance(
            reflector_session_id.clone(),
            child_provenance.clone(),
        )
        .await;

        let skill_instructions = self.load_self_reflect_skill_text().await;
        let extra = format!(
            "You are a strictly read-only post-session reflector (`builtin:self-reflect`, \
             no_recurse_inherited=true, root_trigger_id={}, PR-08). \
             Never modify files, commit, or trigger another reflector.\n\n{skill_instructions}",
            child_provenance.root_trigger_id
        );

        let system_instruction = self
            .build_session_system_prompt_pub(&norm_ws, None, "self-reflect", Some(&extra))
            .await;

        let mut loop_cfg = AgentLoopConfig::new(
            &session_path,
            &norm_ws,
            self.config().logs_dir.to_string_lossy().as_ref(),
            self.config().socket_path.to_string_lossy().as_ref(),
        );
        loop_cfg.agent_name = "self-reflect".to_owned();
        loop_cfg.swarm_id = None;
        loop_cfg.system_instruction = Some(system_instruction);
        loop_cfg.max_turn_iterations = DEFAULT_REFLECTOR_MAX_TURN_ITERATIONS;
        // PR-02 wire projection of `child_provenance.no_recurse_inherited` onto `SessionMeta`.
        loop_cfg.is_reflector = child_provenance.no_recurse_inherited;
        loop_cfg.auto_compact_prompt_tokens = self.config().auto_compact_prompt_tokens;
        loop_cfg.auto_compact_keep_recent = self.config().auto_compact_keep_recent;
        loop_cfg.direnv_mode = Some(DirenvMode::Off);

        let title = Some(format!("self-reflect: {}", source_meta.session_id));
        let agent = AgentLoop::create(
            self.agent_deps_pub(),
            loop_cfg,
            Some(reflector_session_id.clone()),
            project_key,
            self.reflector_model_config(),
            title,
        )
        .await?;

        let record = self.register_agent_loop_pub(agent).await;
        let metrics_json =
            serde_json::to_string_pretty(metrics).unwrap_or_else(|_| "{}".to_owned());
        let project_flag = metrics
            .project
            .as_ref()
            .map(|p| format!(" --project {}", p.as_str()))
            .unwrap_or_default();
        let swarm_flag = metrics
            .swarm_id
            .as_ref()
            .map(|s| format!(" --swarm {}", s.as_str()))
            .unwrap_or_default();

        let prompt = format!(
            "Audit finished session `{}` (read-only; do NOT edit files or spawn another reflector).\n\
             Source session JSONL path: `{}`\n\
             Trigger reasons: {}\n\
             Deterministic SessionMetrics:\n```json\n{}\n```\n\n\
             1. Inspect the transcript by reading `{}` directly (or via `epsilon telemetry sessions --session {} --json` \
             or `printf '{{\"id\":1,\"method\":\"session.open\",\"params\":{{\"session_id\":\"{}\"}}}}\\n' | epsilon attach --stdio`).\n\
             2. If no genuine harness, tool, prompt, or workflow defect occurred, record the preferred \
             quiet outcome:\n\
                `epsilon telemetry record --session {}{}{} --status nothing_notable --summary \"<concise reason>\"`\n\
             3. Only if concrete transcript evidence shows a real defect, record `--status defects_found` \
             with `--finding-json` entries (mechanical bugs -> `\"target\":\"coordinator\"`, \
             prompt/skill/design judgments -> `\"target\":\"owner\"`).",
            source_meta.session_id,
            source_session_path,
            reasons.join(", "),
            metrics_json,
            source_session_path,
            source_meta.session_id,
            source_meta.session_id,
            source_meta.session_id,
            project_flag,
            swarm_flag,
        );

        let (done_tx, done_rx) = oneshot::channel();
        self.enqueue_session_work_pub(
            record,
            PendingSessionWork::Prompt {
                text: prompt,
                mode: epsilon_proto::PromptMode::Normal,
                prompt_id: None,
                expected_epoch: None,
                from: None,
                delegated_by: None,
                done_tx: Some(done_tx),
                idempotency_key: None,
            },
            false,
        );

        info!(
            "spawned read-only reflector '{}' for session '{}' (reasons: {})",
            reflector_session_id,
            source_meta.session_id,
            reasons.join(", ")
        );

        let _ = done_rx.await;
        Ok(())
    }

    /// Zero-token-gated handler invoked by `DaemonState::tick_scheduler` when the recurring
    /// cross-session synthesis schedule fires (`[D82]`, `PR-01`, `PR-08`).
    pub(crate) async fn handle_scheduled_synthesis_trigger(
        self: &Arc<Self>,
        schedule_id: &ScheduleId,
        prompt: &str,
        fired_at_ms: u64,
    ) {
        let payload: ScheduledSynthesisPayload = if prompt.trim().is_empty() {
            ScheduledSynthesisPayload::default()
        } else {
            match serde_json::from_str(prompt) {
                Ok(parsed) => parsed,
                Err(err) => {
                    warn!(
                        "scheduled synthesis '{schedule_id}' had malformed payload JSON (falling back to global scope): {err}"
                    );
                    ScheduledSynthesisPayload::default()
                }
            }
        };

        let (sessions, reflections, mut wm_state) = {
            let _guard = self.telemetry_lock().lock().await;
            let dir = self.telemetry_dir();
            let sessions_path = self.telemetry_sessions_path();
            let reflections_path = self.telemetry_reflections_path();
            let state_path = self.telemetry_synthesis_state_path();
            let read_res = tokio::task::spawn_blocking(move || {
                let sessions = read_private_jsonl_lines::<SessionMetrics>(&dir, &sessions_path)?;
                let reflections =
                    read_private_jsonl_lines::<ReflectionRecord>(&dir, &reflections_path)?;
                let state = read_private_json_or_default::<SynthesisWatermarkState>(
                    &dir,
                    &state_path,
                    MAX_SYNTHESIS_STATE_BYTES,
                )?;
                Ok::<_, CoreError>((sessions, reflections, state))
            })
            .await;
            match read_res {
                Ok(Ok(data)) => data,
                Ok(Err(err)) => {
                    warn!("scheduled synthesis '{schedule_id}' failed to read telemetry: {err}");
                    return;
                }
                Err(err) => {
                    warn!("scheduled synthesis '{schedule_id}' read task failed: {err}");
                    return;
                }
            }
        };

        let filtered_sessions: Vec<SessionMetrics> = sessions
            .into_iter()
            .filter(|s| {
                payload
                    .project
                    .as_ref()
                    .is_none_or(|p| s.project.as_ref() == Some(p))
            })
            .collect();
        let filtered_reflections: Vec<ReflectionRecord> = reflections
            .into_iter()
            .filter(|r| {
                payload
                    .project
                    .as_ref()
                    .is_none_or(|p| r.project.as_ref() == Some(p))
            })
            .collect();

        let decision = evaluate_synthesis_gate(
            &filtered_sessions,
            &filtered_reflections,
            wm_state.last_watermark_ms,
        );

        // Emit canonical Board-native `BoardEventKind::ScheduleFired` event (`OPP-09`, ADR 0021).
        let trigger_id = synthesis_schedule_trigger_id(schedule_id.as_str(), fired_at_ms);
        let lamport_ts = self
            .reflection_tracker()
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .next_board_lamport_ts();
        let board_event = ReflectionBoardEvent {
            op_id: trigger_id.clone(),
            lamport_ts,
            origin_peer: "local".to_owned(),
            emitted_at_ms: fired_at_ms,
            kind: BoardEventKind::ScheduleFired,
            project: payload.project.clone(),
            swarm_id: payload.swarm_id.clone(),
            source_session_id: None,
            schedule_id: Some(schedule_id.as_str().to_owned()),
            reasons: decision.reasons.clone(),
            metrics: None,
            provenance: CausalProvenance {
                root_trigger_id: trigger_id.clone(),
                causation_chain: vec![trigger_id.clone()],
                wake_depth: 0,
                no_recurse_inherited: false,
                structural_chain: Vec::new(),
                bubble_hops: 0,
            },
        };
        if let Err(err) = self.append_board_event(&board_event).await {
            warn!(
                "failed to append ScheduleFired Board event '{}' for schedule '{schedule_id}': {err}",
                board_event.op_id
            );
        }

        // Exclude synthesis-authored reflections (canonical `ScheduleFired` trigger IDs and
        // legacy pre-ADR-0021 `"sys-reflection-synthesis"` records for `PR-02`) from watermark
        // advancement so scheduled synthesis never self-triggers across ticks (`PR-08`).
        let max_record_ts = filtered_sessions
            .iter()
            .map(|s| s.recorded_at_ms)
            .chain(
                filtered_reflections
                    .iter()
                    .filter(|r| !is_synthesis_trigger_id(r.source_session_id.as_str()))
                    .map(|r| r.recorded_at_ms),
            )
            .max()
            .unwrap_or(0);
        let next_watermark_ms = wm_state.last_watermark_ms.max(max_record_ts);

        if !decision.should_synthesize {
            // Strictly ZERO LLM tokens, ZERO reflector sessions, ZERO Cards (`[D82]`).
            self.mark_subscription_delivered_and_persist(
                BUILTIN_SELF_REFLECT_SUBSCRIPTION_ID,
                board_event.op_id.clone(),
                board_event.origin_peer.clone(),
                board_event.lamport_ts,
            )
            .await;
            wm_state.last_synthesis_at_ms = Some(fired_at_ms);
            wm_state.last_watermark_ms = next_watermark_ms;
            wm_state.last_outcome = Some(ReflectionStatus::NothingNotable);
            wm_state.total_runs = wm_state.total_runs.saturating_add(1);
            wm_state.nothing_notable_runs = wm_state.nothing_notable_runs.saturating_add(1);
            if let Err(err) = self.write_synthesis_watermark_state(&wm_state).await {
                warn!("failed to persist synthesis_state.json after NothingNotable gate: {err}");
            }
            return;
        }

        // Offline / auth / drain / single-flight safety gates (`[D8]`, `PR-08`).
        if !self.config().enable_auto_reflection
            || self.model_auth_error().is_some()
            || self.is_draining()
        {
            return;
        }
        if !self.try_begin_synthesis_reflection() {
            return;
        }
        // Arm RAII guard immediately before any `.await` so async cancellation can never leak
        // `synthesis_in_flight = true` (`PR-08`).
        let guard = ActiveSynthesisReflectorGuard {
            state: Arc::clone(self),
        };

        // Match `BoardEventKind::ScheduleFired` against `builtin:self-reflect` subscription with
        // durable `delivered_op_ids` cursor + daemon-enforced `CausalProvenance` (`OPP-09`).
        let subscription = BoardEventSubscription::builtin_self_reflect();
        let match_outcome = self
            .match_advance_and_persist_subscription(
                BUILTIN_SELF_REFLECT_SUBSCRIPTION_ID,
                &subscription,
                &board_event,
            )
            .await;
        let child_provenance = match match_outcome {
            SubscriptionMatchOutcome::Deliver {
                child_provenance, ..
            } => child_provenance,
            SubscriptionMatchOutcome::GapGuardExceeded { op_id, reason } => {
                warn!(
                    "failed closed on scheduled synthesis event '{op_id}' due to SubscriptionDeliveryCursor gap guard: {reason}"
                );
                return;
            }
            SubscriptionMatchOutcome::AlreadyDelivered { .. }
            | SubscriptionMatchOutcome::CausalBlocked { .. }
            | SubscriptionMatchOutcome::FilterMismatch => {
                return;
            }
        };

        wm_state.last_synthesis_at_ms = Some(fired_at_ms);
        wm_state.last_watermark_ms = next_watermark_ms;
        wm_state.last_outcome = Some(ReflectionStatus::DefectsFound);
        wm_state.total_runs = wm_state.total_runs.saturating_add(1);
        wm_state.triggered_reflector_runs = wm_state.triggered_reflector_runs.saturating_add(1);
        if let Err(err) = self.write_synthesis_watermark_state(&wm_state).await {
            warn!("failed to persist synthesis_state.json before synthesis spawn: {err}");
        }

        let state = Arc::clone(self);
        let sched_id = schedule_id.clone();
        tokio::spawn(async move {
            let _guard = guard;
            if let Err(err) = state
                .spawn_scheduled_synthesis_reflector(
                    &sched_id,
                    &trigger_id,
                    &payload,
                    &decision,
                    fired_at_ms,
                    child_provenance,
                )
                .await
            {
                warn!("scheduled synthesis reflector '{sched_id}' failed: {err}");
            }
        });
    }

    async fn spawn_scheduled_synthesis_reflector(
        self: &Arc<Self>,
        schedule_id: &ScheduleId,
        trigger_id: &str,
        payload: &ScheduledSynthesisPayload,
        decision: &SynthesisGateDecision,
        fired_at_ms: u64,
        child_provenance: CausalProvenance,
    ) -> CoreResult<()> {
        if !child_provenance.no_recurse_inherited {
            return Ok(());
        }

        let norm_ws = self
            .resolve_reflector_workspace_path(None, payload.project.as_ref(), false)
            .await;
        let project_key = project_key_for_workspace(&norm_ws);
        let reflector_session_id = SessionId::from(self.rng().next_id("refl_sess"));
        let session_path = self.session_path_for_pub(&project_key, &reflector_session_id);

        // CRITICAL PR-08 INVARIANT: persist server-side `CausalProvenance` BEFORE any turn runs!
        self.register_and_persist_session_provenance(
            reflector_session_id.clone(),
            child_provenance.clone(),
        )
        .await;

        let skill_instructions = self.load_self_reflect_skill_text().await;
        let extra = format!(
            "You are a strictly read-only scheduled cross-session synthesis reflector \
             (`builtin:self-reflect`, no_recurse_inherited=true, root_trigger_id={}, PR-08). \
             Never modify files, commit, or trigger another reflector.\n\n{skill_instructions}",
            child_provenance.root_trigger_id
        );

        let system_instruction = self
            .build_session_system_prompt_pub(&norm_ws, None, "self-reflect", Some(&extra))
            .await;

        let mut loop_cfg = AgentLoopConfig::new(
            &session_path,
            &norm_ws,
            self.config().logs_dir.to_string_lossy().as_ref(),
            self.config().socket_path.to_string_lossy().as_ref(),
        );
        loop_cfg.agent_name = "self-reflect".to_owned();
        loop_cfg.swarm_id = None;
        loop_cfg.system_instruction = Some(system_instruction);
        loop_cfg.max_turn_iterations = DEFAULT_REFLECTOR_MAX_TURN_ITERATIONS;
        // PR-02 wire projection of `child_provenance.no_recurse_inherited` onto `SessionMeta`.
        loop_cfg.is_reflector = child_provenance.no_recurse_inherited;
        loop_cfg.auto_compact_prompt_tokens = self.config().auto_compact_prompt_tokens;
        loop_cfg.auto_compact_keep_recent = self.config().auto_compact_keep_recent;
        loop_cfg.direnv_mode = Some(DirenvMode::Off);

        let title = Some(format!("self-reflect-synthesis: {schedule_id}"));
        let agent = AgentLoop::create(
            self.agent_deps_pub(),
            loop_cfg,
            Some(reflector_session_id.clone()),
            project_key,
            self.reflector_model_config(),
            title,
        )
        .await?;

        let record = self.register_agent_loop_pub(agent).await;
        let digest_json =
            serde_json::to_string_pretty(&decision.digest).unwrap_or_else(|_| "{}".to_owned());
        let project_flag = payload
            .project
            .as_ref()
            .map(|p| format!(" --project {}", p.as_str()))
            .unwrap_or_default();
        let swarm_flag = payload
            .swarm_id
            .as_ref()
            .map(|s| format!(" --swarm {}", s.as_str()))
            .unwrap_or_default();

        let prompt = format!(
            "Scheduled cross-session synthesis triggered by BoardEventKind::ScheduleFired `{trigger_id}` (schedule `{schedule_id}`) at {fired_at_ms}ms \
             (strictly read-only; do NOT edit files or spawn another reflector).
             Trigger reasons: {}
             Deterministic SynthesisDigest:
```json
{digest_json}
```

             1. Review `epsilon telemetry status{project_flag} --json` and `epsilon telemetry reflections{project_flag} --json`.
             2. Check for systemic cross-session patterns and avoid duplicating open Cards (`defect_key` deduplication is active).
             3. If no systemic defect warrants action, finish cleanly without emitting Cards.
             4. If a genuine recurring cross-session defect warrants action, record a single batched reflection via \
             `epsilon telemetry record --session {trigger_id}{project_flag}{swarm_flag} --status defects_found ...`.",
            decision.reasons.join(", "),
        );

        let (done_tx, done_rx) = oneshot::channel();
        self.enqueue_session_work_pub(
            record,
            PendingSessionWork::Prompt {
                text: prompt,
                mode: epsilon_proto::PromptMode::Normal,
                prompt_id: None,
                expected_epoch: None,
                from: None,
                delegated_by: None,
                done_tx: Some(done_tx),
                idempotency_key: None,
            },
            false,
        );

        info!(
            "spawned read-only scheduled synthesis reflector '{}' for schedule '{}' (reasons: {})",
            reflector_session_id,
            schedule_id,
            decision.reasons.join(", ")
        );

        let _ = done_rx.await;
        Ok(())
    }

    async fn read_synthesis_watermark_state(&self) -> CoreResult<SynthesisWatermarkState> {
        let _guard = self.telemetry_lock().lock().await;
        let dir = self.telemetry_dir();
        let path = self.telemetry_synthesis_state_path();
        tokio::task::spawn_blocking(move || {
            read_private_json_or_default::<SynthesisWatermarkState>(
                &dir,
                &path,
                MAX_SYNTHESIS_STATE_BYTES,
            )
        })
        .await
        .map_err(|err| CoreError::Io(format!("synthesis_state read task failed: {err}")))?
    }

    async fn write_synthesis_watermark_state(
        &self,
        state: &SynthesisWatermarkState,
    ) -> CoreResult<()> {
        let _guard = self.telemetry_lock().lock().await;
        let dir = self.telemetry_dir();
        let path = self.telemetry_synthesis_state_path();
        let cloned = state.clone();
        tokio::task::spawn_blocking(move || write_private_json_atomic(&dir, &path, &cloned))
            .await
            .map_err(|err| CoreError::Io(format!("synthesis_state write task failed: {err}")))?
    }

    async fn append_board_event(&self, event: &ReflectionBoardEvent) -> CoreResult<()> {
        let _guard = self.telemetry_lock().lock().await;
        let dir = self.telemetry_dir();
        let path = self.telemetry_board_events_path();
        let cloned = event.clone();
        tokio::task::spawn_blocking(move || append_private_jsonl_line(&dir, &path, &cloned))
            .await
            .map_err(|err| CoreError::Io(format!("board_events append task failed: {err}")))?
    }

    /// Mark `op_id` delivered on `subscription_id` and durably persist `subscription_cursors.json`
    /// under strict lock order `telemetry_lock -> reflection_tracker` (dropping leaf
    /// `reflection_tracker` before `spawn_blocking`) so concurrent tasks can never overwrite disk
    /// with a stale snapshot.
    async fn mark_subscription_delivered_and_persist(
        &self,
        subscription_id: &str,
        op_id: String,
        origin_peer: String,
        lamport_ts: u64,
    ) {
        let guard = self.telemetry_lock().lock().await;
        let snapshot = {
            let mut tracker = self
                .reflection_tracker()
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            let cursor = tracker.subscription_cursor_mut(subscription_id);
            cursor.mark_delivered_with_origin(op_id, origin_peer, lamport_ts);
            tracker.subscription_cursors_snapshot()
        };
        if let Err(err) = self
            .write_subscription_cursors_locked(&guard, &snapshot)
            .await
        {
            warn!("failed to persist subscription_cursors.json: {err}");
        }
    }

    /// Match & advance `subscription` against `board_event` and durably persist
    /// `subscription_cursors.json` under strict lock order `telemetry_lock -> reflection_tracker`
    /// (dropping leaf `reflection_tracker` before `spawn_blocking`).
    async fn match_advance_and_persist_subscription(
        &self,
        subscription_id: &str,
        subscription: &BoardEventSubscription,
        board_event: &ReflectionBoardEvent,
    ) -> SubscriptionMatchOutcome {
        let guard = self.telemetry_lock().lock().await;
        let (outcome, snapshot) = {
            let mut tracker = self
                .reflection_tracker()
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            let cursor = tracker.subscription_cursor_mut(subscription_id);
            let outcome = match_and_advance_subscription(subscription, cursor, board_event);
            (outcome, tracker.subscription_cursors_snapshot())
        };
        if let Err(err) = self
            .write_subscription_cursors_locked(&guard, &snapshot)
            .await
        {
            warn!("failed to persist subscription_cursors.json: {err}");
        }
        outcome
    }

    /// Persist `cursors` while holding `self.telemetry_lock()` (`telemetry_lock ->
    /// reflection_tracker`, leaf mutex already dropped before `spawn_blocking`).
    async fn write_subscription_cursors_locked(
        &self,
        _telemetry_guard: &tokio::sync::MutexGuard<'_, ()>,
        cursors: &BTreeMap<String, SubscriptionDeliveryCursor>,
    ) -> CoreResult<()> {
        let dir = self.telemetry_dir();
        let path = self.telemetry_subscription_cursors_path();
        let cloned = cursors.clone();
        tokio::task::spawn_blocking(move || {
            write_private_json_compact_atomic(&dir, &path, &cloned, MAX_SUBSCRIPTION_CURSORS_BYTES)
        })
        .await
        .map_err(|err| CoreError::Io(format!("subscription_cursors write task failed: {err}")))?
    }

    /// Persist `provenance` while holding `self.telemetry_lock()` (`telemetry_lock ->
    /// reflection_tracker`, leaf mutex already dropped before `spawn_blocking`).
    async fn write_session_provenance_locked(
        &self,
        _telemetry_guard: &tokio::sync::MutexGuard<'_, ()>,
        provenance: &CausalProvenanceRegistry,
    ) -> CoreResult<()> {
        let dir = self.telemetry_dir();
        let path = self.telemetry_session_provenance_path();
        let cloned = provenance.clone();
        tokio::task::spawn_blocking(move || write_private_json_atomic(&dir, &path, &cloned))
            .await
            .map_err(|err| CoreError::Io(format!("session_provenance write task failed: {err}")))?
    }

    /// Load trusted `self-reflect` skill instructions strictly from trusted user-global roots
    /// (`<global_config_dir>/skills/self-reflect/SKILL.md`, then `<home_dir>/skills/self-reflect/SKILL.md`)
    /// via `O_NOFOLLOW` UTF-8-safe bounded reading, falling back to the compiled-in trusted
    /// `BUILTIN_SELF_REFLECT_SKILL_MD` (`PR-08`). Never reads untrusted `<workspace_path>` disk.
    async fn load_self_reflect_skill_text(&self) -> String {
        let trusted_roots = [
            self.config().global_config_dir.clone(),
            self.config().home_dir.clone(),
        ];
        let loaded = tokio::task::spawn_blocking(move || -> Option<String> {
            for root in &trusted_roots {
                if let Some(text) = read_trusted_self_reflect_skill(root, MAX_REFLECT_SKILL_BYTES) {
                    return Some(text);
                }
            }
            None
        })
        .await
        .ok()
        .flatten();

        loaded.unwrap_or_else(|| {
            decode_utf8_prefix_bounded(
                BUILTIN_SELF_REFLECT_SKILL_MD.as_bytes(),
                MAX_REFLECT_SKILL_BYTES,
            )
            .unwrap_or_else(|| BUILTIN_SELF_REFLECT_SKILL_MD.to_owned())
        })
    }

    async fn append_session_metrics(
        &self,
        metrics: &SessionMetrics,
        unpersisted_usage: TokenUsage,
    ) -> CoreResult<()> {
        let _guard = self.telemetry_lock().lock().await;
        let dir = self.telemetry_dir();
        let path = self.telemetry_sessions_path();
        let row = SessionTelemetryRow {
            metrics: metrics.clone(),
            unpersisted_usage: Some(unpersisted_usage),
        };
        tokio::task::spawn_blocking(move || append_private_jsonl_line(&dir, &path, &row))
            .await
            .map_err(|err| CoreError::Io(format!("telemetry append task failed: {err}")))?
    }

    async fn append_reflection_record(&self, record: &ReflectionRecord) -> CoreResult<()> {
        let _guard = self.telemetry_lock().lock().await;
        let dir = self.telemetry_dir();
        let path = self.telemetry_reflections_path();
        let cloned = record.clone();
        tokio::task::spawn_blocking(move || append_private_jsonl_line(&dir, &path, &cloned))
            .await
            .map_err(|err| CoreError::Io(format!("reflection append task failed: {err}")))?
    }

    async fn read_session_metrics_all(&self) -> CoreResult<Vec<SessionMetrics>> {
        let _guard = self.telemetry_lock().lock().await;
        let dir = self.telemetry_dir();
        let path = self.telemetry_sessions_path();
        tokio::task::spawn_blocking(move || read_private_jsonl_lines::<SessionMetrics>(&dir, &path))
            .await
            .map_err(|err| CoreError::Io(format!("telemetry read task failed: {err}")))?
    }

    async fn read_reflection_records_all(&self) -> CoreResult<Vec<ReflectionRecord>> {
        let _guard = self.telemetry_lock().lock().await;
        let dir = self.telemetry_dir();
        let path = self.telemetry_reflections_path();
        tokio::task::spawn_blocking(move || {
            read_private_jsonl_lines::<ReflectionRecord>(&dir, &path)
        })
        .await
        .map_err(|err| CoreError::Io(format!("reflection read task failed: {err}")))?
    }

    // -------------------------------------------------------------------------
    // JSON-RPC handlers (`telemetry.sessions`, `telemetry.reflections`,
    // `telemetry.record_reflection`, `telemetry.synthesize`)
    // -------------------------------------------------------------------------

    pub(crate) async fn rpc_telemetry_sessions(&self, params: Value) -> Result<Value, RpcError> {
        let params: TelemetrySessionsParams = parse_optional_params(params)?;
        let limit = parse_telemetry_limit(params.limit)?;
        if let Some(ref proj) = params.project {
            validate_project_slug(proj.as_str()).map_err(map_core_err)?;
        }
        if let Some(ref sid) = params.session_id {
            validate_id_slug("session_id", sid.as_str())?;
        }

        let mut sessions = self
            .read_session_metrics_all()
            .await
            .map_err(map_core_err)?;
        sessions.retain(|m| {
            if let Some(ref proj) = params.project
                && m.project.as_ref() != Some(proj)
            {
                return false;
            }
            if let Some(ref sid) = params.session_id
                && &m.session_id != sid
            {
                return false;
            }
            true
        });
        let sessions = keep_tail(sessions, limit);
        Ok(json!({
            "sessions": sessions,
            "count": sessions.len(),
        }))
    }

    pub(crate) async fn rpc_telemetry_reflections(&self, params: Value) -> Result<Value, RpcError> {
        let params: TelemetryReflectionsParams = parse_optional_params(params)?;
        let limit = parse_telemetry_limit(params.limit)?;
        if let Some(ref proj) = params.project {
            validate_project_slug(proj.as_str()).map_err(map_core_err)?;
        }
        if let Some(ref sid) = params.session_id {
            validate_id_slug("session_id", sid.as_str())?;
        }

        let mut reflections = self
            .read_reflection_records_all()
            .await
            .map_err(map_core_err)?;
        reflections.retain(|r| {
            if let Some(ref proj) = params.project
                && r.project.as_ref() != Some(proj)
            {
                return false;
            }
            if let Some(ref sid) = params.session_id
                && &r.source_session_id != sid
            {
                return false;
            }
            if let Some(st) = params.status
                && r.status != st
            {
                return false;
            }
            true
        });
        let reflections = keep_tail(reflections, limit);
        Ok(json!({
            "reflections": reflections,
            "count": reflections.len(),
        }))
    }

    pub(crate) async fn rpc_telemetry_record_reflection(
        self: &Arc<Self>,
        params: Value,
    ) -> Result<Value, RpcError> {
        let params: TelemetryRecordReflectionParams = parse_params(params)?;
        validate_id_slug("source_session_id", params.source_session_id.as_str())?;
        if let Some(ref rsid) = params.reflector_session_id {
            validate_id_slug("reflector_session_id", rsid.as_str())?;
        }
        if let Some(ref proj) = params.project {
            validate_project_slug(proj.as_str()).map_err(map_core_err)?;
        }
        let explicit_swarm = params.swarm_id.is_some();
        if let Some(ref swid) = params.swarm_id {
            validate_id_slug("swarm_id", swid.as_str())?;
        }

        // Resolve missing project / swarm_id from loaded sessions or `sessions.jsonl` if available.
        let (resolved_project, resolved_swarm) = self
            .resolve_reflection_context(&params.source_session_id, params.project, params.swarm_id)
            .await?;

        let reflection_id = self.rng().next_id("refl");
        let recorded_at_ms = self.clock().now_ms();

        let mut record = ReflectionRecord {
            reflection_id,
            source_session_id: params.source_session_id,
            reflector_session_id: params.reflector_session_id,
            project: resolved_project,
            swarm_id: resolved_swarm.clone(),
            recorded_at_ms,
            status: params.status,
            summary: params.summary,
            findings: params.findings,
            emitted_card_ids: Vec::new(),
            suppressed_defect_keys: Vec::new(),
            resolved_by_commit: None,
            resolved_at_ms: None,
            recurrence_count: 0,
        };

        // Fail-closed validation BEFORE normalizing/emitting any Cards or persisting (`PR-08`).
        record
            .validate()
            .map_err(|msg| RpcError::new(RpcError::INVALID_PARAMS, msg))?;

        match record.status {
            ReflectionStatus::NothingNotable => {
                // First-class anti-noise outcome (`[D79]`): write quietly to `reflections.jsonl`
                // with ZERO Cards and ZERO board/inbox notifications!
                self.append_reflection_record(&record)
                    .await
                    .map_err(map_core_err)?;
                Ok(json!({
                    "reflection": record,
                    "emitted_card_ids": [],
                    "suppressed_findings": [],
                }))
            }
            ReflectionStatus::DefectsFound => {
                // Normalize and populate deterministic `defect_key` on every finding (`[D82]`).
                for finding in &mut record.findings {
                    finding.defect_key = Some(normalize_defect_key(finding));
                }

                let cooldown_ms = params.cooldown_ms.unwrap_or(DEFAULT_DEFECT_COOLDOWN_MS);

                let target_swarm = if let Some(ref swarm_id) = resolved_swarm {
                    match self.get_swarm(swarm_id).await {
                        Ok(arc) => Some((swarm_id.clone(), arc)),
                        Err(_) if explicit_swarm => {
                            return Err(RpcError::new(
                                error_codes::NOT_FOUND,
                                format!("swarm '{swarm_id}' not found"),
                            ));
                        }
                        Err(_) => None,
                    }
                } else {
                    None
                };

                // Hold `telemetry_lock` across read -> cross-swarm open-card scan -> emit -> append
                // to eliminate TOCTOU duplicate Card races between concurrent reflectors (`PR-08`).
                // Uses inner `read_private_jsonl_lines`/`append_private_jsonl_line` directly to
                // avoid self-deadlock.
                let _telemetry_guard = self.telemetry_lock().lock().await;
                let dir = self.telemetry_dir();
                let path = self.telemetry_reflections_path();
                let existing_reflections = {
                    let dir = dir.clone();
                    let path = path.clone();
                    tokio::task::spawn_blocking(move || {
                        read_private_jsonl_lines::<ReflectionRecord>(&dir, &path)
                    })
                    .await
                    .map_err(|err| {
                        map_core_err(CoreError::Io(format!("reflection read task failed: {err}")))
                    })?
                    .map_err(map_core_err)?
                };

                // Scan Open/Responded Cards across ALL loaded swarms (matching `card.list` in
                // `card_rpc.rs`) so an identical open Card in another swarm still suppresses
                // duplicate Card emission (`[D82]`, `PR-08`).
                let all_swarm_arcs: Vec<_> =
                    self.swarms_map().lock().await.values().cloned().collect();
                let mut open_card_ids: BTreeSet<String> = BTreeSet::new();
                for swarm_arc in all_swarm_arcs {
                    let cards = swarm_arc.lock().await.project_cards(recorded_at_ms);
                    for card in cards {
                        if matches!(
                            card.state,
                            CardLifecycleState::Open | CardLifecycleState::Responded
                        ) {
                            open_card_ids.insert(card.card_id);
                        }
                    }
                }

                let mut findings = std::mem::take(&mut record.findings);
                let mut emitted_ids = Vec::with_capacity(findings.len());
                let mut suppressed_keys = Vec::new();
                let mut suppressed_findings: Vec<Value> = Vec::new();
                let mut batch_seen_keys: BTreeMap<String, Option<String>> = BTreeMap::new();

                for finding in &mut findings {
                    let key = finding
                        .defect_key
                        .clone()
                        .unwrap_or_else(|| normalize_defect_key(finding));

                    let suppression_opt = if let Some(prev_card_opt) = batch_seen_keys.get(&key) {
                        if let Some(cid) = prev_card_opt {
                            Some(DefectSuppressionReason::OpenCard {
                                card_id: cid.clone(),
                            })
                        } else {
                            Some(DefectSuppressionReason::CooldownActive {
                                resolved_at_ms: recorded_at_ms,
                                cooldown_until_ms: recorded_at_ms.saturating_add(cooldown_ms),
                            })
                        }
                    } else {
                        check_defect_suppression(
                            &key,
                            &existing_reflections,
                            &open_card_ids,
                            recorded_at_ms,
                            cooldown_ms,
                        )
                    };

                    if let Some(reason) = suppression_opt {
                        suppressed_keys.push(key.clone());
                        suppressed_findings.push(json!({
                            "defect_key": key,
                            "reason": reason,
                        }));
                        continue;
                    }

                    if let Some((ref swarm_id, _)) = target_swarm {
                        let card_id = self
                            .emit_reflection_finding_card(swarm_id, &record, finding)
                            .await?;
                        finding.card_id = Some(card_id.clone());
                        open_card_ids.insert(card_id.clone());
                        emitted_ids.push(card_id.clone());
                        batch_seen_keys.insert(key, Some(card_id));
                    } else {
                        batch_seen_keys.insert(key, None);
                    }
                }

                record.findings = findings;
                record.emitted_card_ids = emitted_ids;
                record.suppressed_defect_keys = suppressed_keys;

                record
                    .validate()
                    .map_err(|msg| RpcError::new(RpcError::INVALID_PARAMS, msg))?;
                // Always append record to `reflections.jsonl` so post-fix recurrence verification
                // observes every recorded occurrence (`[D82]`, `[D4]`).
                let cloned = record.clone();
                tokio::task::spawn_blocking(move || {
                    append_private_jsonl_line(&dir, &path, &cloned)
                })
                .await
                .map_err(|err| {
                    map_core_err(CoreError::Io(format!(
                        "reflection append task failed: {err}"
                    )))
                })?
                .map_err(map_core_err)?;

                Ok(json!({
                    "reflection": record,
                    "emitted_card_ids": record.emitted_card_ids,
                    "suppressed_findings": suppressed_findings,
                }))
            }
        }
    }

    pub(crate) async fn rpc_telemetry_synthesize(&self, params: Value) -> Result<Value, RpcError> {
        let params: TelemetrySynthesizeParams = parse_optional_params(params)?;
        let limit = parse_telemetry_limit(params.limit)?;
        if let Some(ref proj) = params.project {
            validate_project_slug(proj.as_str()).map_err(map_core_err)?;
        }

        let mut sessions = self
            .read_session_metrics_all()
            .await
            .map_err(map_core_err)?;
        let mut reflections = self
            .read_reflection_records_all()
            .await
            .map_err(map_core_err)?;

        sessions.retain(|m| {
            if let Some(ref proj) = params.project
                && m.project.as_ref() != Some(proj)
            {
                return false;
            }
            true
        });
        reflections.retain(|r| {
            if let Some(ref proj) = params.project
                && r.project.as_ref() != Some(proj)
            {
                return false;
            }
            if let Some(since) = params.since_ms
                && r.recorded_at_ms < since
            {
                return false;
            }
            true
        });

        // Deduplicate cumulative per-turn snapshots by `session_id` BEFORE tail slicing
        // so one busy multi-turn session never evicts older distinct sessions (`PR-01`).
        // When `since_ms` is specified (> 0), compute per-session deltas against each
        // session's latest pre-window snapshot (`< since_ms`) so long-lived sessions
        // report accurate post-window deltas rather than historical lifetime counters.
        let deduplicated_sessions = match params.since_ms {
            Some(since) if since > 0 => post_watermark_session_deltas(&sessions, since - 1),
            _ => deduplicate_sessions_latest(&sessions),
        };
        let sessions = keep_tail(deduplicated_sessions, limit);
        let reflections = keep_tail(reflections, limit);
        let digest = build_synthesis_digest(&sessions, &reflections);

        Ok(json!({
            "digest": digest,
            "project": params.project,
            "since_ms": params.since_ms,
            "sessions_analyzed": sessions.len(),
            "reflections_analyzed": reflections.len(),
        }))
    }

    pub(crate) async fn rpc_telemetry_mark_resolved(
        &self,
        params: Value,
    ) -> Result<Value, RpcError> {
        let params: TelemetryMarkResolvedParams = parse_params(params)?;
        if params.reflection_id.is_none() && params.defect_key.is_none() {
            return Err(RpcError::new(
                RpcError::INVALID_PARAMS,
                "telemetry.mark_resolved requires at least one of 'reflection_id' or 'defect_key'",
            ));
        }
        if let Some(ref rid) = params.reflection_id {
            let trimmed = rid.trim();
            if trimmed.is_empty()
                || trimmed != rid
                || rid.len() > 128
                || !rid
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.'))
            {
                return Err(RpcError::new(
                    RpcError::INVALID_PARAMS,
                    format!("invalid 'reflection_id' '{rid}'"),
                ));
            }
        }
        let target_defect_key = match params.defect_key {
            Some(ref raw) => {
                let norm = raw.trim().to_ascii_lowercase();
                if !is_valid_defect_key(&norm) {
                    return Err(RpcError::new(
                        RpcError::INVALID_PARAMS,
                        format!("invalid 'defect_key' '{raw}'"),
                    ));
                }
                Some(norm)
            }
            None => None,
        };
        if !is_valid_commit_ref(&params.resolved_by_commit) {
            return Err(RpcError::new(
                RpcError::INVALID_PARAMS,
                format!(
                    "invalid 'resolved_by_commit' '{}': must be 1..=64 non-whitespace printable ASCII chars",
                    params.resolved_by_commit
                ),
            ));
        }

        let resolved_at_ms = params
            .resolved_at_ms
            .unwrap_or_else(|| self.clock().now_ms());
        let commit = params.resolved_by_commit;
        let target_rid = params.reflection_id;

        let _guard = self.telemetry_lock().lock().await;
        let dir = self.telemetry_dir();
        let path = self.telemetry_reflections_path();
        let (updated_records, updated_findings, matched_keys) = tokio::task::spawn_blocking(
            move || -> Result<(usize, usize, Vec<String>), RpcError> {
                let mut reflections = read_private_jsonl_lines::<ReflectionRecord>(&dir, &path)
                    .map_err(map_core_err)?;
                let mut updated_records = 0usize;
                let mut updated_findings = 0usize;
                let mut matched_keys: BTreeSet<String> = BTreeSet::new();

                for rec in &mut reflections {
                    if rec.status != ReflectionStatus::DefectsFound {
                        continue;
                    }
                    if let Some(ref rid) = target_rid
                        && &rec.reflection_id != rid
                    {
                        continue;
                    }

                    let mut rec_changed = false;
                    for finding in &mut rec.findings {
                        let key = normalize_defect_key(finding);
                        if let Some(ref dk) = target_defect_key
                            && &key != dk
                        {
                            continue;
                        }
                        finding.defect_key = Some(key.clone());
                        finding.resolved_by_commit = Some(commit.clone());
                        finding.resolved_at_ms = Some(resolved_at_ms);
                        finding.recurrence_count = 0;
                        updated_findings += 1;
                        matched_keys.insert(key);
                        rec_changed = true;
                    }

                    if rec_changed {
                        updated_records += 1;
                        rec.recurrence_count = rec
                            .findings
                            .iter()
                            .map(|f| f.recurrence_count)
                            .max()
                            .unwrap_or(0);
                        if rec.findings.iter().all(|f| f.resolved_at_ms.is_some()) {
                            rec.resolved_by_commit = Some(commit.clone());
                            rec.resolved_at_ms = Some(resolved_at_ms);
                        }
                        rec.validate()
                            .map_err(|msg| RpcError::new(RpcError::INVALID_PARAMS, msg))?;
                    }
                }

                if updated_findings == 0 {
                    return Err(RpcError::new(
                        error_codes::NOT_FOUND,
                        "no matching reflection findings found to mark resolved",
                    ));
                }

                write_private_jsonl_atomic(&dir, &path, &reflections).map_err(map_core_err)?;
                Ok((
                    updated_records,
                    updated_findings,
                    matched_keys.into_iter().collect(),
                ))
            },
        )
        .await
        .map_err(|err| {
            RpcError::new(
                RpcError::INTERNAL_ERROR,
                format!("mark_resolved task failed: {err}"),
            )
        })??;

        Ok(json!({
            "updated_records": updated_records,
            "updated_findings": updated_findings,
            "resolved_defect_keys": matched_keys,
            "resolved_at_ms": resolved_at_ms,
        }))
    }

    /// Automatically mark recorded reflection findings matching `card_id` as resolved when a
    /// self-reflection Board Card is closed via `card.respond` or `card.resolve` (`[D82]`).
    ///
    /// Fail-soft for non-reflection Cards: returns `Ok(0)` without touching `reflections.jsonl`
    /// when no recorded reflection finding references `card_id`.
    pub(crate) async fn auto_mark_reflection_resolved_for_card(
        &self,
        card_id: &str,
        resolved_by_commit: Option<String>,
        resolved_at_ms: u64,
    ) -> CoreResult<usize> {
        let target_card_id = card_id.to_owned();
        let _guard = self.telemetry_lock().lock().await;
        let dir = self.telemetry_dir();
        let path = self.telemetry_reflections_path();

        tokio::task::spawn_blocking(move || -> CoreResult<usize> {
            let mut reflections = read_private_jsonl_lines::<ReflectionRecord>(&dir, &path)?;
            if reflections.is_empty() {
                return Ok(0);
            }

            // Pass 1: find findings directly linked to `target_card_id` and gather their
            // normalized `defect_key`s so suppressed pre-fix duplicates for the same defect
            // are resolved in lockstep without re-triggering synthesis (`[D82]`).
            let mut direct_matches: BTreeSet<(usize, usize)> = BTreeSet::new();
            let mut matched_defect_keys: BTreeSet<String> = BTreeSet::new();
            for (r_idx, rec) in reflections.iter().enumerate() {
                if rec.status != ReflectionStatus::DefectsFound {
                    continue;
                }
                let legacy_indexed_cards = rec.suppressed_defect_keys.is_empty()
                    && rec.emitted_card_ids.len() == rec.findings.len();
                let record_lists_card = rec.emitted_card_ids.iter().any(|c| c == &target_card_id);
                for (f_idx, finding) in rec.findings.iter().enumerate() {
                    let is_direct = finding.card_id.as_deref() == Some(target_card_id.as_str())
                        || (finding.card_id.is_none()
                            && legacy_indexed_cards
                            && rec.emitted_card_ids.get(f_idx).map(String::as_str)
                                == Some(target_card_id.as_str()))
                        || (finding.card_id.is_none()
                            && record_lists_card
                            && rec.findings.len() == 1);
                    if is_direct {
                        direct_matches.insert((r_idx, f_idx));
                        matched_defect_keys.insert(normalize_defect_key(finding));
                    }
                }
            }

            if direct_matches.is_empty() {
                return Ok(0);
            }

            // Pass 2: mark every directly linked finding (plus any still-unresolved duplicate
            // finding with the same `defect_key` recorded at-or-before `resolved_at_ms`).
            let mut updated_findings = 0usize;
            for (r_idx, rec) in reflections.iter_mut().enumerate() {
                if rec.status != ReflectionStatus::DefectsFound {
                    continue;
                }
                let mut rec_changed = false;
                for (f_idx, finding) in rec.findings.iter_mut().enumerate() {
                    let key = normalize_defect_key(finding);
                    let should_resolve = direct_matches.contains(&(r_idx, f_idx))
                        || (finding.resolved_at_ms.is_none()
                            && rec.recorded_at_ms <= resolved_at_ms
                            && matched_defect_keys.contains(&key));
                    if !should_resolve {
                        continue;
                    }
                    finding.defect_key = Some(key);
                    if let Some(ref commit) = resolved_by_commit {
                        finding.resolved_by_commit = Some(commit.clone());
                    }
                    finding.resolved_at_ms = Some(resolved_at_ms);
                    finding.recurrence_count = 0;
                    updated_findings += 1;
                    rec_changed = true;
                }

                if rec_changed {
                    rec.recurrence_count = rec
                        .findings
                        .iter()
                        .map(|f| f.recurrence_count)
                        .max()
                        .unwrap_or(0);
                    if rec.findings.iter().all(|f| f.resolved_at_ms.is_some()) {
                        if let Some(ref commit) = resolved_by_commit {
                            rec.resolved_by_commit = Some(commit.clone());
                        }
                        rec.resolved_at_ms = Some(resolved_at_ms);
                    }
                    rec.validate().map_err(CoreError::InvalidState)?;
                }
            }

            if updated_findings > 0 {
                write_private_jsonl_atomic(&dir, &path, &reflections)?;
            }
            Ok(updated_findings)
        })
        .await
        .map_err(|err| CoreError::InvalidState(format!("auto mark_resolved task failed: {err}")))?
    }

    pub(crate) async fn rpc_telemetry_verify_outcomes(
        &self,
        params: Value,
    ) -> Result<Value, RpcError> {
        let params: TelemetryVerifyOutcomesParams = parse_optional_params(params)?;
        if let Some(ref proj) = params.project {
            validate_project_slug(proj.as_str()).map_err(map_core_err)?;
        }
        let persist = params.persist.unwrap_or(true);
        let project_filter = params.project;

        let _guard = self.telemetry_lock().lock().await;
        let dir = self.telemetry_dir();
        let sessions_path = self.telemetry_sessions_path();
        let reflections_path = self.telemetry_reflections_path();

        let report = tokio::task::spawn_blocking(move || -> CoreResult<_> {
            let all_sessions = read_private_jsonl_lines::<SessionMetrics>(&dir, &sessions_path)?;
            let mut all_reflections =
                read_private_jsonl_lines::<ReflectionRecord>(&dir, &reflections_path)?;

            let filtered_sessions: Vec<SessionMetrics> = all_sessions
                .into_iter()
                .filter(|s| {
                    project_filter
                        .as_ref()
                        .is_none_or(|p| s.project.as_ref() == Some(p))
                })
                .collect();
            let filtered_reflections: Vec<ReflectionRecord> = all_reflections
                .iter()
                .filter(|r| {
                    project_filter
                        .as_ref()
                        .is_none_or(|p| r.project.as_ref() == Some(p))
                })
                .cloned()
                .collect();

            let report = verify_reflection_outcomes(&filtered_reflections, &filtered_sessions);

            if persist && !report.outcomes.is_empty() {
                let mut expected_by_source: BTreeMap<(&str, &str), u32> = BTreeMap::new();
                for o in &report.outcomes {
                    expected_by_source.insert(
                        (o.source_reflection_id.as_str(), o.defect_key.as_str()),
                        o.recurrence_count,
                    );
                }

                let mut changed = false;
                for rec in &mut all_reflections {
                    if rec.status != ReflectionStatus::DefectsFound {
                        continue;
                    }
                    for finding in &mut rec.findings {
                        let key = normalize_defect_key(finding);
                        if let Some(&new_count) =
                            expected_by_source.get(&(rec.reflection_id.as_str(), key.as_str()))
                            && finding.recurrence_count != new_count
                        {
                            finding.recurrence_count = new_count;
                            changed = true;
                        }
                    }
                    let max_rec_count = rec
                        .findings
                        .iter()
                        .map(|f| f.recurrence_count)
                        .max()
                        .unwrap_or(0);
                    if rec.recurrence_count != max_rec_count {
                        rec.recurrence_count = max_rec_count;
                        changed = true;
                    }
                }

                if changed {
                    write_private_jsonl_atomic(&dir, &reflections_path, &all_reflections)?;
                }
            }

            Ok(report)
        })
        .await
        .map_err(|err| {
            RpcError::new(
                RpcError::INTERNAL_ERROR,
                format!("verify_outcomes task failed: {err}"),
            )
        })?
        .map_err(map_core_err)?;

        Ok(json!({ "report": report }))
    }

    pub(crate) async fn rpc_telemetry_schedule_synthesis(
        &self,
        params: Value,
    ) -> Result<Value, RpcError> {
        let params: TelemetryScheduleSynthesisParams = parse_optional_params(params)?;
        if let Some(ref proj) = params.project {
            validate_project_slug(proj.as_str()).map_err(map_core_err)?;
        }
        if let Some(ref swid) = params.swarm_id {
            validate_id_slug("swarm_id", swid.as_str())?;
        }
        let enabled = params.enabled.unwrap_or(true);
        let synth_sid = SessionId::from(SCHEDULE_FIRED_SYNTHESIS_TARGET);

        let mut sched = self.scheduler_lock().lock().await;
        // Cancel any prior active synthesis schedule under either the canonical
        // `BoardEventKind::ScheduleFired` target or the retired legacy ID (`PR-02`).
        let prior_active_ids: Vec<ScheduleId> = sched
            .list(None)
            .into_iter()
            .filter(|s| s.active && is_synthesis_trigger_id(s.session_id.as_str()))
            .map(|s| s.id)
            .collect();

        let new_info = if enabled {
            let expression = params
                .expression
                .unwrap_or_else(|| DEFAULT_SYNTHESIS_CRON_EXPR.to_owned());
            let payload_json = serde_json::to_string(&ScheduledSynthesisPayload {
                project: params.project,
                swarm_id: params.swarm_id,
            })
            .map_err(|err| {
                RpcError::new(
                    RpcError::INTERNAL_ERROR,
                    format!("serialize scheduled synthesis payload failed: {err}"),
                )
            })?;
            let info = sched
                .schedule_cron(
                    synth_sid,
                    expression,
                    payload_json,
                    params.max_runs.map(u64::from),
                )
                .map_err(map_core_err)?;
            for old_id in prior_active_ids {
                if old_id != info.id {
                    let _ = sched.cancel(&old_id);
                }
            }
            Some(info)
        } else {
            for old_id in prior_active_ids {
                let _ = sched.cancel(&old_id);
            }
            None
        };

        let path = self.config().scheduler_path.to_string_lossy().into_owned();
        sched
            .save(self.fs().as_ref(), &path)
            .await
            .map_err(map_core_err)?;

        Ok(json!({
            "enabled": enabled,
            "schedule": new_info,
        }))
    }

    pub(crate) async fn rpc_telemetry_status(&self, params: Value) -> Result<Value, RpcError> {
        let params: TelemetryStatusParams = parse_optional_params(params)?;
        if let Some(ref proj) = params.project {
            validate_project_slug(proj.as_str()).map_err(map_core_err)?;
        }

        let mut sessions = self
            .read_session_metrics_all()
            .await
            .map_err(map_core_err)?;
        let mut reflections = self
            .read_reflection_records_all()
            .await
            .map_err(map_core_err)?;
        let synthesis_state = self
            .read_synthesis_watermark_state()
            .await
            .map_err(map_core_err)?;

        sessions.retain(|m| {
            params
                .project
                .as_ref()
                .is_none_or(|p| m.project.as_ref() == Some(p))
        });
        reflections.retain(|r| {
            params
                .project
                .as_ref()
                .is_none_or(|p| r.project.as_ref() == Some(p))
        });

        let dedup_sessions = deduplicate_sessions_latest(&sessions);
        let total_unique_sessions_audited: u32 =
            dedup_sessions.len().try_into().unwrap_or(u32::MAX);
        let anomalous_sessions: u32 = dedup_sessions
            .iter()
            .filter(|s| should_reflect(s, ReflectionPolicy::OnAnomaly, None).should_reflect)
            .count()
            .try_into()
            .unwrap_or(u32::MAX);

        let total_reflections: u32 = reflections.len().try_into().unwrap_or(u32::MAX);
        let mut nothing_notable_count: u32 = 0;
        let mut defects_found_count: u32 = 0;
        let mut defects_emitted: u32 = 0;
        let mut defects_suppressed_dedup: u32 = 0;
        for r in &reflections {
            match r.status {
                ReflectionStatus::NothingNotable => {
                    nothing_notable_count = nothing_notable_count.saturating_add(1);
                }
                ReflectionStatus::DefectsFound => {
                    defects_found_count = defects_found_count.saturating_add(1);
                    defects_emitted = defects_emitted
                        .saturating_add(r.emitted_card_ids.len().try_into().unwrap_or(u32::MAX));
                    defects_suppressed_dedup = defects_suppressed_dedup.saturating_add(
                        r.suppressed_defect_keys
                            .len()
                            .try_into()
                            .unwrap_or(u32::MAX),
                    );
                }
            }
        }
        let nothing_notable_rate = if total_reflections > 0 {
            (f64::from(nothing_notable_count) / f64::from(total_reflections)).clamp(0.0, 1.0)
        } else {
            0.0
        };

        let outcome_report = verify_reflection_outcomes(&reflections, &sessions);

        let mut project_policies: BTreeMap<String, ReflectionPolicy> = BTreeMap::new();
        let projects = self
            .project_store()
            .lock()
            .await
            .list()
            .await
            .unwrap_or_default();
        for proj in projects {
            if params
                .project
                .as_ref()
                .is_none_or(|filter| &proj.slug == filter)
            {
                project_policies.insert(proj.slug.as_str().to_owned(), proj.reflection_policy);
            }
        }

        let active_synth_sched = self
            .scheduler_lock()
            .lock()
            .await
            .list(None)
            .into_iter()
            .filter(|s| s.active && is_synthesis_trigger_id(s.session_id.as_str()))
            .min_by_key(|s| (s.next_fire_at_ms.unwrap_or(u64::MAX), s.created_at_ms));
        let next_synthesis_at_ms = active_synth_sched.as_ref().and_then(|s| s.next_fire_at_ms);
        let synthesis_cron_expression = active_synth_sched.as_ref().and_then(|s| match &s.kind {
            ScheduleKind::Cron { expression, .. } => Some(expression.clone()),
            ScheduleKind::Once { .. } => None,
        });

        let status = FlywheelHealthStatus {
            total_unique_sessions_audited,
            anomalous_sessions,
            total_reflections,
            nothing_notable_count,
            nothing_notable_rate,
            defects_found_count,
            defects_emitted,
            defects_suppressed_dedup,
            defects_resolved: outcome_report.resolved_defects,
            defects_verified_non_recurring: outcome_report.verified_non_recurring,
            defects_recurred: outcome_report.recurred_defects,
            defects_awaiting_verification: outcome_report.awaiting_verification,
            project_policies,
            auto_reflection_enabled: self.config().enable_auto_reflection,
            in_flight_reflectors: self
                .in_flight_reflectors_count()
                .try_into()
                .unwrap_or(u32::MAX),
            last_synthesis_at_ms: synthesis_state.last_synthesis_at_ms,
            last_synthesis_watermark_ms: synthesis_state.last_watermark_ms,
            last_synthesis_outcome: synthesis_state.last_outcome,
            next_synthesis_at_ms,
            synthesis_cron_expression,
        };

        Ok(json!({ "status": status }))
    }

    pub(crate) async fn rpc_telemetry_calibrate(&self, params: Value) -> Result<Value, RpcError> {
        let params: TelemetryCalibrateParams = parse_optional_params(params)?;
        if let Some(ref proj) = params.project {
            validate_project_slug(proj.as_str()).map_err(map_core_err)?;
        }
        let min_samples = params
            .min_samples
            .unwrap_or(DEFAULT_CALIBRATION_MIN_SAMPLES);
        if min_samples == 0 || min_samples > MAX_TELEMETRY_QUERY_LIMIT {
            return Err(RpcError::new(
                RpcError::INVALID_PARAMS,
                format!(
                    "'min_samples' must be in 1..={MAX_TELEMETRY_QUERY_LIMIT} (got {min_samples})"
                ),
            ));
        }

        let mut sessions = self
            .read_session_metrics_all()
            .await
            .map_err(map_core_err)?;
        sessions.retain(|m| {
            let proj_ok = params
                .project
                .as_ref()
                .is_none_or(|p| m.project.as_ref() == Some(p));
            let since_ok = params
                .since_ms
                .is_none_or(|since| m.recorded_at_ms >= since);
            proj_ok && since_ok
        });

        let calibration = calibrate_telemetry(&sessions, min_samples);
        Ok(json!({ "calibration": calibration }))
    }

    async fn resolve_reflection_context(
        &self,
        source_session_id: &SessionId,
        mut project: Option<ProjectSlug>,
        mut swarm_id: Option<SwarmId>,
    ) -> Result<(Option<ProjectSlug>, Option<SwarmId>), RpcError> {
        if project.is_some() && swarm_id.is_some() {
            return Ok((project, swarm_id));
        }

        // Check loaded swarms for a member owning `source_session_id`.
        {
            let swarm_arcs: Vec<_> = self.swarms_map().lock().await.values().cloned().collect();
            for swarm_arc in swarm_arcs {
                let swarm = swarm_arc.lock().await;
                let roster = swarm.roster();
                if roster
                    .members
                    .values()
                    .any(|m| &m.session_id == source_session_id)
                {
                    if swarm_id.is_none() {
                        swarm_id = Some(roster.swarm_id.clone());
                    }
                    if project.is_none() {
                        project = roster.project.clone();
                    }
                    break;
                }
            }
        }

        if project.is_some() && swarm_id.is_some() {
            return Ok((project, swarm_id));
        }

        // Fallback: look up latest matching record in `sessions.jsonl`.
        if let Ok(all_sessions) = self.read_session_metrics_all().await
            && let Some(matched) = all_sessions
                .iter()
                .rev()
                .find(|m| &m.session_id == source_session_id)
        {
            if swarm_id.is_none() {
                swarm_id = matched.swarm_id.clone();
            }
            if project.is_none() {
                project = matched.project.clone();
            }
        }

        Ok((project, swarm_id))
    }

    async fn emit_reflection_finding_card(
        self: &Arc<Self>,
        swarm_id: &SwarmId,
        record: &ReflectionRecord,
        finding: &ReflectionFinding,
    ) -> Result<String, RpcError> {
        let title = format!(
            "[self-reflect:{}] {}",
            finding.category,
            truncate_chars(&finding.summary, 96)
        );

        let defect_key = finding
            .defect_key
            .clone()
            .unwrap_or_else(|| normalize_defect_key(finding));

        let (to, kind) = match finding.target {
            ReflectionTarget::Owner => {
                let mut prompt = format!(
                    "Self-reflection finding on session `{}` (category: `{}`, defect_key: `{}`):\n\n{}\n\nEvidence:\n{}",
                    record.source_session_id,
                    finding.category,
                    defect_key,
                    finding.summary,
                    finding.evidence
                );
                if let Some(ref fix) = finding.proposed_fix {
                    prompt.push_str(&format!("\n\nProposed fix:\n{fix}"));
                }
                let kind = CardKind::Question {
                    prompt,
                    choices: vec![
                        CardChoice {
                            id: "ack".to_owned(),
                            label: "Acknowledge & track".to_owned(),
                            description: Some("Adopt finding for follow-up".to_owned()),
                        },
                        CardChoice {
                            id: "investigate".to_owned(),
                            label: "Investigate further".to_owned(),
                            description: Some("Request deeper harness inspection".to_owned()),
                        },
                        CardChoice {
                            id: "dismiss".to_owned(),
                            label: "Dismiss".to_owned(),
                            description: Some("Expected behavior; no action needed".to_owned()),
                        },
                    ],
                    multi_select: false,
                    allow_freeform: true,
                };
                (vec!["user".to_owned()], kind)
            }
            ReflectionTarget::Coordinator => {
                let mut details = BTreeMap::new();
                details.insert(
                    "source_session_id".to_owned(),
                    record.source_session_id.as_str().to_owned(),
                );
                details.insert("reflection_id".to_owned(), record.reflection_id.clone());
                details.insert("category".to_owned(), finding.category.clone());
                details.insert("defect_key".to_owned(), defect_key);
                details.insert("evidence".to_owned(), finding.evidence.clone());
                if let Some(ref fix) = finding.proposed_fix {
                    details.insert("proposed_fix".to_owned(), fix.clone());
                }
                let kind = CardKind::Alert {
                    severity: AlertSeverity::Warning,
                    code: format!("reflection.{}", finding.category),
                    summary: finding.summary.clone(),
                    details,
                };
                (vec!["coordinator".to_owned()], kind)
            }
        };

        let res = self
            .rpc_card_post(json!({
                "swarm_id": swarm_id,
                "from": "self-reflect",
                "to": to,
                "title": title,
                "kind": kind,
            }))
            .await?;

        res.get("card_id")
            .and_then(Value::as_str)
            .map(ToOwned::to_owned)
            .ok_or_else(|| {
                RpcError::new(
                    RpcError::INTERNAL_ERROR,
                    "card.post response missing 'card_id'",
                )
            })
    }
}

fn parse_telemetry_limit(limit: Option<usize>) -> Result<usize, RpcError> {
    let val = limit.unwrap_or(DEFAULT_TELEMETRY_QUERY_LIMIT);
    if val == 0 || val > MAX_TELEMETRY_QUERY_LIMIT {
        return Err(RpcError::new(
            RpcError::INVALID_PARAMS,
            format!("'limit' must be in 1..={MAX_TELEMETRY_QUERY_LIMIT} (got {val})"),
        ));
    }
    Ok(val)
}

fn keep_tail<T>(mut items: Vec<T>, limit: usize) -> Vec<T> {
    if items.len() > limit {
        let start = items.len() - limit;
        items.drain(0..start);
    }
    items
}

fn truncate_chars(raw: &str, max_chars: usize) -> String {
    let trimmed = raw.trim().replace(['\r', '\n'], " ");
    if trimmed.chars().count() <= max_chars {
        trimmed
    } else {
        let mut s: String = trimmed.chars().take(max_chars).collect();
        s.push_str("...");
        s
    }
}

fn ensure_non_symlink_regular_or_missing(path: &Path) -> CoreResult<bool> {
    match fs::symlink_metadata(path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                return Err(CoreError::InvalidState(format!(
                    "refusing to access symlink telemetry file '{}'",
                    path.display()
                )));
            }
            if !meta.is_file() {
                return Err(CoreError::InvalidState(format!(
                    "expected regular telemetry file at '{}'",
                    path.display()
                )));
            }
            Ok(true)
        }
        Err(err) if err.kind() == ErrorKind::NotFound => Ok(false),
        Err(err) => Err(CoreError::Io(format!(
            "failed to inspect telemetry file '{}': {err}",
            path.display()
        ))),
    }
}

fn open_readonly_no_follow(path: &Path) -> CoreResult<fs::File> {
    let mut opts = OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(libc::O_NOFOLLOW);
    }
    let file = opts.open(path).map_err(|err| {
        CoreError::Io(format!(
            "failed to open telemetry file '{}': {err}",
            path.display()
        ))
    })?;
    let meta = file.metadata().map_err(|err| {
        CoreError::Io(format!(
            "failed to stat telemetry file '{}': {err}",
            path.display()
        ))
    })?;
    if !meta.is_file() {
        return Err(CoreError::InvalidState(format!(
            "telemetry path '{}' is not a regular file",
            path.display()
        )));
    }
    Ok(file)
}

/// Decode valid UTF-8 from `raw` bounded to at most `max_bytes`, truncating strictly on a
/// UTF-8 character boundary (never mid-character) and failing closed (`None`) on invalid UTF-8
/// (`PR-08`). Callers should read up to `max_bytes + 4` bytes so any multi-byte character
/// straddling `max_bytes` can be validated cleanly.
fn decode_utf8_prefix_bounded(raw: &[u8], max_bytes: usize) -> Option<String> {
    if raw.len() <= max_bytes {
        return std::str::from_utf8(raw).ok().map(str::to_owned);
    }
    let prefix = &raw[..max_bytes];
    match std::str::from_utf8(prefix) {
        Ok(valid) => Some(valid.to_owned()),
        Err(err) => {
            // Fail closed on genuinely invalid UTF-8 before the truncation boundary.
            if err.error_len().is_some() {
                return None;
            }
            // `error_len().is_none()` means a multi-byte sequence started at `valid_up_to` and
            // crossed `max_bytes`. Validate that the straddling character itself is valid UTF-8
            // before returning the clean prefix strictly before it.
            let valid_up_to = err.valid_up_to();
            let needed = max_bytes - valid_up_to;
            let tail = &raw[valid_up_to..];
            let straddling_char_valid = match std::str::from_utf8(tail) {
                Ok(_) => true,
                Err(tail_err) => tail_err.valid_up_to() >= needed,
            };
            if !straddling_char_valid {
                return None;
            }
            std::str::from_utf8(&prefix[..valid_up_to])
                .ok()
                .map(str::to_owned)
        }
    }
}

/// Read `<root>/skills/self-reflect/SKILL.md` strictly without following symlinks at any
/// component below `root`, bounded cleanly on a UTF-8 char boundary (`PR-08`).
fn read_trusted_self_reflect_skill(root: &Path, max_bytes: usize) -> Option<String> {
    if root.as_os_str().is_empty() {
        return None;
    }
    let skills_dir = root.join("skills");
    let skills_meta = fs::symlink_metadata(&skills_dir).ok()?;
    if skills_meta.file_type().is_symlink() || !skills_meta.is_dir() {
        return None;
    }
    let skill_dir = skills_dir.join("self-reflect");
    let skill_dir_meta = fs::symlink_metadata(&skill_dir).ok()?;
    if skill_dir_meta.file_type().is_symlink() || !skill_dir_meta.is_dir() {
        return None;
    }
    let candidate = skill_dir.join("SKILL.md");
    let file_meta = fs::symlink_metadata(&candidate).ok()?;
    if file_meta.file_type().is_symlink() || !file_meta.is_file() {
        return None;
    }
    let file = open_readonly_no_follow(&candidate).ok()?;
    let mut raw = Vec::new();
    let read_cap = max_bytes.saturating_add(4);
    file.take(read_cap as u64).read_to_end(&mut raw).ok()?;
    decode_utf8_prefix_bounded(&raw, max_bytes)
}

/// Fsync a non-symlink directory fd so newly created or renamed directory entries are crash-durable.
fn sync_dir(dir: &Path) -> CoreResult<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        let mut opts = OpenOptions::new();
        opts.read(true);
        opts.custom_flags(libc::O_NOFOLLOW | libc::O_DIRECTORY);
        let dir_file = opts.open(dir).map_err(|err| {
            CoreError::Io(format!(
                "failed to open telemetry directory '{}' for fsync: {err}",
                dir.display()
            ))
        })?;
        dir_file.sync_all().map_err(|err| {
            CoreError::Io(format!(
                "failed to fsync telemetry directory '{}': {err}",
                dir.display()
            ))
        })?;
    }
    #[cfg(not(unix))]
    {
        let _ = dir;
    }
    Ok(())
}

/// Append one compact JSONL line to a private `0600` non-symlink file inside a `0700` dir (`PR-08`).
pub(crate) fn append_private_jsonl_line<T: Serialize>(
    dir: &Path,
    path: &Path,
    value: &T,
) -> CoreResult<()> {
    ensure_private_dir_created(dir)?;
    let existed = ensure_non_symlink_regular_or_missing(path)?;

    let mut line = serde_json::to_string(value).map_err(|err| {
        CoreError::InvalidEntry(format!("serialize telemetry JSONL failed: {err}"))
    })?;
    line.push('\n');

    let mut opts = OpenOptions::new();
    opts.create(true).append(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
        opts.custom_flags(libc::O_NOFOLLOW);
    }

    let mut file = opts.open(path).map_err(|err| {
        CoreError::Io(format!(
            "failed to open telemetry file '{}' for append: {err}",
            path.display()
        ))
    })?;
    let meta = file.metadata().map_err(|err| {
        CoreError::Io(format!(
            "failed to stat telemetry file '{}': {err}",
            path.display()
        ))
    })?;
    if !meta.is_file() {
        return Err(CoreError::InvalidState(format!(
            "telemetry path '{}' is not a regular file",
            path.display()
        )));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if meta.permissions().mode() & 0o777 != 0o600 {
            let _ = file.set_permissions(fs::Permissions::from_mode(0o600));
        }
    }

    file.write_all(line.as_bytes()).map_err(|err| {
        CoreError::Io(format!(
            "failed to append to telemetry file '{}': {err}",
            path.display()
        ))
    })?;
    file.flush().map_err(|err| {
        CoreError::Io(format!(
            "failed to flush telemetry file '{}': {err}",
            path.display()
        ))
    })?;
    file.sync_data().map_err(|err| {
        CoreError::Io(format!(
            "failed to sync telemetry file '{}': {err}",
            path.display()
        ))
    })?;
    if !existed {
        sync_dir(path.parent().unwrap_or(dir))?;
    }
    Ok(())
}

/// Read all JSONL entries from a private non-symlink file with bounded size (`PR-08`).
pub(crate) fn read_private_jsonl_lines<T: DeserializeOwned>(
    dir: &Path,
    path: &Path,
) -> CoreResult<Vec<T>> {
    match fs::symlink_metadata(dir) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                return Err(CoreError::InvalidState(format!(
                    "refusing to traverse symlink telemetry directory '{}'",
                    dir.display()
                )));
            }
            if !meta.is_dir() {
                return Err(CoreError::InvalidState(format!(
                    "expected telemetry directory at '{}'",
                    dir.display()
                )));
            }
        }
        Err(err) if err.kind() == ErrorKind::NotFound => return Ok(Vec::new()),
        Err(err) => {
            return Err(CoreError::Io(format!(
                "failed to inspect telemetry directory '{}': {err}",
                dir.display()
            )));
        }
    }

    if !ensure_non_symlink_regular_or_missing(path)? {
        return Ok(Vec::new());
    }

    let file = open_readonly_no_follow(path)?;
    let mut raw = Vec::new();
    file.take((MAX_TELEMETRY_FILE_BYTES + 1) as u64)
        .read_to_end(&mut raw)
        .map_err(|err| {
            CoreError::Io(format!(
                "failed to read telemetry file '{}': {err}",
                path.display()
            ))
        })?;
    if raw.len() > MAX_TELEMETRY_FILE_BYTES {
        return Err(CoreError::InvalidState(format!(
            "telemetry file '{}' exceeds max {MAX_TELEMETRY_FILE_BYTES} bytes",
            path.display()
        )));
    }
    let text = String::from_utf8(raw).map_err(|err| {
        CoreError::InvalidState(format!(
            "telemetry file '{}' is not valid UTF-8: {err}",
            path.display()
        ))
    })?;

    let mut out = Vec::new();
    for (idx, line) in text.lines().enumerate() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let parsed: T = serde_json::from_str(trimmed).map_err(|err| {
            CoreError::InvalidState(format!(
                "corrupt JSONL line {} in '{}': {err}",
                idx + 1,
                path.display()
            ))
        })?;
        out.push(parsed);
    }
    Ok(out)
}

/// Atomically persist `bytes` to a private `0600` non-symlink file via temp file + `sync_all` +
/// `rename` + parent-directory `fsync` inside a `0700` directory (`PR-08`).
fn write_private_bytes_atomic(dir: &Path, path: &Path, bytes: &[u8]) -> CoreResult<()> {
    ensure_private_dir_created(dir)?;
    let _ = ensure_non_symlink_regular_or_missing(path)?;

    let base = path
        .file_name()
        .and_then(|n| n.to_str())
        .filter(|n| !n.is_empty() && !n.contains('/') && !n.contains('\\'))
        .unwrap_or("telemetry");
    let seq = TELEMETRY_ATOMIC_TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let tmp_path = dir.join(format!(".{base}.tmp.{}.{seq}", std::process::id()));

    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
        opts.custom_flags(libc::O_NOFOLLOW);
    }

    let mut file = opts.open(&tmp_path).map_err(|err| {
        CoreError::Io(format!(
            "failed to create temp telemetry file '{}': {err}",
            tmp_path.display()
        ))
    })?;
    if let Err(err) = file.write_all(bytes).and_then(|()| file.sync_all()) {
        drop(file);
        let _ = fs::remove_file(&tmp_path);
        return Err(CoreError::Io(format!(
            "failed to write temp telemetry file '{}': {err}",
            tmp_path.display()
        )));
    }
    drop(file);

    if let Err(err) = fs::rename(&tmp_path, path) {
        let _ = fs::remove_file(&tmp_path);
        return Err(CoreError::Io(format!(
            "failed to commit telemetry file '{}': {err}",
            path.display()
        )));
    }
    sync_dir(path.parent().unwrap_or(dir))?;
    Ok(())
}

/// Crash-safe atomic rewrite of a private `0600` JSONL file (`PR-08`).
pub(crate) fn write_private_jsonl_atomic<T: Serialize>(
    dir: &Path,
    path: &Path,
    rows: &[T],
) -> CoreResult<()> {
    let mut buf = Vec::new();
    for row in rows {
        let line = serde_json::to_string(row).map_err(|err| {
            CoreError::InvalidEntry(format!("serialize telemetry JSONL failed: {err}"))
        })?;
        buf.extend_from_slice(line.as_bytes());
        buf.push(b'\n');
    }
    write_private_bytes_atomic(dir, path, &buf)
}

/// Read a private non-symlink JSON file (bounded by `max_bytes`, fail-closed on symlink or corrupt
/// JSON) returning `T::default()` when missing (`PR-08`).
pub(crate) fn read_private_json_or_default<T: DeserializeOwned + Default>(
    dir: &Path,
    path: &Path,
    max_bytes: usize,
) -> CoreResult<T> {
    match fs::symlink_metadata(dir) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                return Err(CoreError::InvalidState(format!(
                    "refusing to traverse symlink telemetry directory '{}'",
                    dir.display()
                )));
            }
            if !meta.is_dir() {
                return Err(CoreError::InvalidState(format!(
                    "expected telemetry directory at '{}'",
                    dir.display()
                )));
            }
        }
        Err(err) if err.kind() == ErrorKind::NotFound => return Ok(T::default()),
        Err(err) => {
            return Err(CoreError::Io(format!(
                "failed to inspect telemetry directory '{}': {err}",
                dir.display()
            )));
        }
    }

    if !ensure_non_symlink_regular_or_missing(path)? {
        return Ok(T::default());
    }

    let file = open_readonly_no_follow(path)?;
    let mut raw = Vec::new();
    file.take((max_bytes + 1) as u64)
        .read_to_end(&mut raw)
        .map_err(|err| {
            CoreError::Io(format!(
                "failed to read telemetry JSON '{}': {err}",
                path.display()
            ))
        })?;
    if raw.len() > max_bytes {
        return Err(CoreError::InvalidState(format!(
            "telemetry JSON '{}' exceeds max {max_bytes} bytes",
            path.display()
        )));
    }
    serde_json::from_slice(&raw).map_err(|err| {
        CoreError::InvalidState(format!(
            "corrupt telemetry JSON in '{}': {err}",
            path.display()
        ))
    })
}

/// Crash-safe atomic write of a private `0600` JSON file (`PR-08`).
pub(crate) fn write_private_json_atomic<T: Serialize>(
    dir: &Path,
    path: &Path,
    value: &T,
) -> CoreResult<()> {
    let mut bytes = serde_json::to_vec_pretty(value).map_err(|err| {
        CoreError::InvalidEntry(format!("serialize telemetry JSON failed: {err}"))
    })?;
    bytes.push(b'\n');
    write_private_bytes_atomic(dir, path, &bytes)
}

/// Crash-safe atomic write of a compact private `0600` JSON file bounded by `max_bytes` (`PR-08`).
pub(crate) fn write_private_json_compact_atomic<T: Serialize>(
    dir: &Path,
    path: &Path,
    value: &T,
    max_bytes: usize,
) -> CoreResult<()> {
    let mut bytes = serde_json::to_vec(value).map_err(|err| {
        CoreError::InvalidEntry(format!("serialize telemetry JSON failed: {err}"))
    })?;
    bytes.push(b'\n');
    if bytes.len() > max_bytes {
        return Err(CoreError::InvalidState(format!(
            "refusing to write oversized telemetry JSON '{}' ({} bytes > max {max_bytes} bytes)",
            path.display(),
            bytes.len()
        )));
    }
    write_private_bytes_atomic(dir, path, &bytes)
}

fn merge_session_and_turn_provenance(
    session_prov: Option<CausalProvenance>,
    turn_provenance: Option<CausalProvenance>,
) -> Option<CausalProvenance> {
    match (session_prov, turn_provenance) {
        (Some(s), Some(t)) => Some(CausalProvenance {
            root_trigger_id: if !t.root_trigger_id.is_empty() {
                t.root_trigger_id
            } else {
                s.root_trigger_id
            },
            causation_chain: {
                let mut c = s.causation_chain;
                for id in t.causation_chain {
                    if !c.contains(&id) {
                        c.push(id);
                    }
                }
                c
            },
            wake_depth: s.wake_depth.max(t.wake_depth),
            no_recurse_inherited: s.no_recurse_inherited || t.no_recurse_inherited,
            structural_chain: {
                let mut chain = s.structural_chain;
                for hop in t.structural_chain {
                    if !chain.contains(&hop) {
                        chain.push(hop);
                    }
                }
                chain
            },
            bubble_hops: s.bubble_hops.max(t.bubble_hops),
        }),
        (Some(s), None) => Some(s),
        (None, Some(t)) => Some(t),
        (None, None) => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_metrics(
        sid: &str,
        sleep_calls: u32,
        tool_errors: u32,
        outcome: SessionOutcome,
    ) -> SessionMetrics {
        SessionMetrics {
            session_id: SessionId::from(sid),
            project: Some(ProjectSlug::from("epsilon")),
            swarm_id: None,
            agent_name: None,
            recorded_at_ms: 1_000,
            turns: 2,
            tool_calls: 2,
            tool_errors,
            repeated_failed_cmds: 0,
            cache_hit_ratio: 0.80,
            sleep_calls,
            compactions: 0,
            prompt_tokens: 10_000,
            cached_tokens: 8_000,
            output_tokens: 200,
            total_tokens: 10_200,
            wall_ms: 100,
            outcome,
        }
    }

    #[test]
    fn tracker_enforces_watermark_deltas_and_per_session_caps() {
        let mut tracker = ReflectionSessionTracker::default();
        let sid = SessionId::from("sess-anom");

        // Turn 1: sleep_calls=1 -> allowed (#1)
        let m1 = sample_metrics("sess-anom", 1, 0, SessionOutcome::Completed);
        assert!(tracker.try_begin_reflection(&sid, ReflectionPolicy::OnAnomaly, &m1));
        // While in_flight, duplicate spawn is rejected even on new anomaly.
        let m2_new = sample_metrics("sess-anom", 2, 0, SessionOutcome::Completed);
        assert!(!tracker.try_begin_reflection(&sid, ReflectionPolicy::OnAnomaly, &m2_new));
        tracker.finish_reflection(&sid);

        // Turn 2: sticky sleep_calls=1 (no new anomaly) -> rejected!
        assert!(!tracker.try_begin_reflection(&sid, ReflectionPolicy::OnAnomaly, &m1));

        // Turn 3: strictly new anomaly (sleep_calls=2 > 1) -> allowed (#2)
        assert!(tracker.try_begin_reflection(&sid, ReflectionPolicy::OnAnomaly, &m2_new));
        tracker.finish_reflection(&sid);

        // Turn 4: new error outcome -> allowed (#3, hits MAX_REFLECTORS_PER_SESSION_ON_ANOMALY=3)
        let m3_err = sample_metrics("sess-anom", 2, 0, SessionOutcome::Error);
        assert!(tracker.try_begin_reflection(&sid, ReflectionPolicy::OnAnomaly, &m3_err));
        tracker.finish_reflection(&sid);

        // Turn 5: another new anomaly -> hard capped at 3!
        let m4_cap = sample_metrics("sess-anom", 3, 5, SessionOutcome::Error);
        assert!(!tracker.try_begin_reflection(&sid, ReflectionPolicy::OnAnomaly, &m4_cap));

        // Policy::Always is strictly capped at 1 spawn per session.
        let sid_always = SessionId::from("sess-always");
        let ma = sample_metrics("sess-always", 0, 0, SessionOutcome::Completed);
        assert!(tracker.try_begin_reflection(&sid_always, ReflectionPolicy::Always, &ma));
        tracker.finish_reflection(&sid_always);
        assert!(!tracker.try_begin_reflection(&sid_always, ReflectionPolicy::Always, &ma));
    }

    #[test]
    fn tracker_evicts_oldest_idle_sessions_deterministically_at_capacity() {
        let mut tracker = ReflectionSessionTracker::default();
        for i in 0..MAX_TRACKED_REFLECTED_SESSIONS {
            let sid = SessionId::from(format!("sess-{i:04}"));
            let m = sample_metrics(sid.as_str(), 1, 0, SessionOutcome::Completed);
            assert!(tracker.try_begin_reflection(&sid, ReflectionPolicy::OnAnomaly, &m));
            // Keep sess-0000 in_flight to prove in-flight entries are never evicted.
            if i != 0 {
                tracker.finish_reflection(&sid);
            }
        }
        assert_eq!(tracker.entries.len(), MAX_TRACKED_REFLECTED_SESSIONS);

        let extra = SessionId::from("sess-extra");
        let m_extra = sample_metrics("sess-extra", 1, 0, SessionOutcome::Completed);
        assert!(tracker.try_begin_reflection(&extra, ReflectionPolicy::OnAnomaly, &m_extra));
        assert_eq!(tracker.entries.len(), MAX_TRACKED_REFLECTED_SESSIONS);
        assert!(
            tracker.entries.contains_key(&SessionId::from("sess-0000")),
            "in_flight entry must not be evicted"
        );
        assert!(
            !tracker.entries.contains_key(&SessionId::from("sess-0001")),
            "oldest idle entry must be FIFO-evicted"
        );
        assert!(tracker.entries.contains_key(&extra));
    }

    fn sample_reflection(refl_id: &str, source_sid: &str, recorded_at_ms: u64) -> ReflectionRecord {
        ReflectionRecord {
            reflection_id: refl_id.to_owned(),
            source_session_id: SessionId::from(source_sid),
            reflector_session_id: Some(SessionId::from(format!("refl_{refl_id}"))),
            project: Some(ProjectSlug::from("epsilon")),
            swarm_id: None,
            recorded_at_ms,
            status: ReflectionStatus::NothingNotable,
            summary: "audited".to_owned(),
            findings: Vec::new(),
            emitted_card_ids: Vec::new(),
            suppressed_defect_keys: Vec::new(),
            resolved_by_commit: None,
            resolved_at_ms: None,
            recurrence_count: 0,
        }
    }

    #[test]
    fn tracker_hydrates_watermarks_spawn_counts_and_excludes_unaudited_snapshots() {
        let mut tracker = ReflectionSessionTracker::default();
        let sid = SessionId::from("sess-hyd");

        // Snapshot 1 (t=1000): sleep_calls=1, tool_errors=2, repeated_failed_cmds=1, low cache.
        let mut m1 = sample_metrics("sess-hyd", 1, 2, SessionOutcome::Completed);
        m1.recorded_at_ms = 1_000;
        m1.repeated_failed_cmds = 1;
        m1.turns = DEFAULT_ANOMALY_MIN_TURNS_FOR_CACHE;
        m1.prompt_tokens = DEFAULT_ANOMALY_MIN_PROMPT_TOKENS_FOR_CACHE;
        m1.cache_hit_ratio = 0.10;

        // Snapshot 2 (t=2000): unaudited post-reflection turn with sleep_calls=2 (recorded AFTER reflection at t=1500).
        let mut m2_unaudited = sample_metrics("sess-hyd", 2, 2, SessionOutcome::Completed);
        m2_unaudited.recorded_at_ms = 2_000;
        m2_unaudited.repeated_failed_cmds = 1;

        let reflections = vec![sample_reflection("r-1", "sess-hyd", 1_500)];
        let hydrated =
            tracker.hydrate_from_telemetry(&reflections, &[m1.clone(), m2_unaudited.clone()]);
        assert_eq!(hydrated, 1);
        assert_eq!(tracker.in_flight_count(), 0);

        let wm = tracker.entries.get(&sid).expect("hydrated entry");
        assert!(!wm.in_flight);
        assert_eq!(wm.spawn_count, 1);
        assert_eq!(wm.last_sleep_calls, 1);
        assert_eq!(wm.last_tool_errors, 2);
        assert_eq!(wm.last_repeated_failed_cmds, 1);
        assert!(wm.last_low_cache_flagged);

        // Clean turn carrying sticky Turn-1 anomalies -> rejected!
        assert!(!tracker.try_begin_reflection(&sid, ReflectionPolicy::OnAnomaly, &m1));
        // ReflectionPolicy::Always is also already capped at 1!
        assert!(!tracker.try_begin_reflection(&sid, ReflectionPolicy::Always, &m1));
        // Unaudited post-reflection anomaly delta (sleep_calls=2 > hydrated 1) -> allowed!
        assert!(tracker.try_begin_reflection(&sid, ReflectionPolicy::OnAnomaly, &m2_unaudited));
        tracker.finish_reflection(&sid);
        assert_eq!(tracker.entries.get(&sid).unwrap().spawn_count, 2);
    }

    #[test]
    fn tracker_hydration_clock_skew_fallback_and_bounded_fifo_cap() {
        // 1. Clock skew: reflection recorded_at_ms (500) < metrics recorded_at_ms (600, 700).
        let mut skew_tracker = ReflectionSessionTracker::default();
        let mut m_early = sample_metrics("sess-skew", 1, 0, SessionOutcome::Completed);
        m_early.recorded_at_ms = 600;
        let mut m_late = sample_metrics("sess-skew", 3, 4, SessionOutcome::Completed);
        m_late.recorded_at_ms = 700;
        let r_skew = vec![
            sample_reflection("r-s1", "sess-skew", 400),
            sample_reflection("r-s2", "sess-skew", 500),
            sample_reflection("r-s3", "sess-skew", 500),
        ];
        assert_eq!(
            skew_tracker.hydrate_from_telemetry(&r_skew, &[m_early, m_late.clone()]),
            1
        );
        let skew_sid = SessionId::from("sess-skew");
        let wm = skew_tracker.entries.get(&skew_sid).unwrap();
        assert_eq!(wm.spawn_count, 3);
        assert_eq!(wm.last_sleep_calls, 3);
        assert_eq!(wm.last_tool_errors, 4);
        assert!(!wm.in_flight);
        // Hard cap (3) already reached via hydrated reflections -> even a new anomaly is blocked.
        let m_more = sample_metrics("sess-skew", 4, 5, SessionOutcome::Error);
        assert!(!skew_tracker.try_begin_reflection(
            &skew_sid,
            ReflectionPolicy::OnAnomaly,
            &m_more
        ));

        // 2. Strictly bounded capacity (MAX_TRACKED_REFLECTED_SESSIONS) with deterministic FIFO eviction.
        let total = MAX_TRACKED_REFLECTED_SESSIONS + 5;
        let mut reflections = Vec::with_capacity(total);
        let mut sessions = Vec::with_capacity(total);
        for i in 0..total {
            let sid = format!("sess-cap-{i:04}");
            let ts = 1_000 + i as u64;
            let mut m = sample_metrics(&sid, 1, 0, SessionOutcome::Completed);
            m.recorded_at_ms = ts;
            sessions.push(m);
            reflections.push(sample_reflection(&format!("r-{i:04}"), &sid, ts + 1));
        }
        let mut cap_tracker = ReflectionSessionTracker::default();
        let kept = cap_tracker.hydrate_from_telemetry(&reflections, &sessions);
        assert_eq!(kept, MAX_TRACKED_REFLECTED_SESSIONS);
        assert_eq!(cap_tracker.entries.len(), MAX_TRACKED_REFLECTED_SESSIONS);
        assert_eq!(cap_tracker.in_flight_count(), 0);
        // Oldest 5 sessions were FIFO-evicted; newest 1024 are retained.
        for i in 0..5 {
            assert!(
                !cap_tracker
                    .entries
                    .contains_key(&SessionId::from(format!("sess-cap-{i:04}"))),
                "oldest session sess-cap-{i:04} should be FIFO-evicted"
            );
        }
        for i in 5..total {
            assert!(
                cap_tracker
                    .entries
                    .contains_key(&SessionId::from(format!("sess-cap-{i:04}"))),
                "recent session sess-cap-{i:04} should be retained"
            );
        }
    }

    #[tokio::test]
    async fn daemon_initialize_fails_soft_on_corrupt_or_symlink_telemetry() {
        let tmp = tempfile::TempDir::new().expect("tempdir");
        let home_corrupt = tmp.path().join("home-corrupt");
        let telemetry_dir = home_corrupt.join("telemetry");
        fs::create_dir_all(&telemetry_dir).expect("mkdir telemetry");
        fs::write(
            telemetry_dir.join("reflections.jsonl"),
            "{not valid json
",
        )
        .expect("write corrupt reflections");

        let cfg_corrupt = crate::DaemonConfig::for_home_dir(&home_corrupt)
            .with_enable_iroh_inbound_supervisor(false);
        let (state_corrupt, _) = DaemonState::initialize(cfg_corrupt)
            .await
            .expect("corrupt reflections.jsonl must fail soft on daemon startup");
        state_corrupt.wait_for_idle_reflectors().await;

        #[cfg(unix)]
        {
            let home_sym = tmp.path().join("home-sym");
            let sym_dir = home_sym.join("telemetry");
            fs::create_dir_all(&sym_dir).expect("mkdir sym telemetry");
            let target = tmp.path().join("outside.jsonl");
            fs::write(&target, "").expect("write outside target");
            std::os::unix::fs::symlink(&target, sym_dir.join("reflections.jsonl"))
                .expect("create symlink");

            let cfg_sym = crate::DaemonConfig::for_home_dir(&home_sym)
                .with_enable_iroh_inbound_supervisor(false);
            let (state_sym, _) = DaemonState::initialize(cfg_sym)
                .await
                .expect("symlink reflections.jsonl must fail soft on daemon startup");
            state_sym.wait_for_idle_reflectors().await;
        }
    }

    #[test]
    fn synthesis_state_atomic_io_and_fail_closed_symlink_rejection() {
        let tmp = tempfile::TempDir::new().expect("tempdir");
        let dir = tmp.path().join("telemetry");
        let path = dir.join("synthesis_state.json");

        // Missing file returns default cleanly.
        let initial: SynthesisWatermarkState =
            read_private_json_or_default(&dir, &path, MAX_SYNTHESIS_STATE_BYTES)
                .expect("missing file -> default");
        assert_eq!(initial, SynthesisWatermarkState::default());

        let state = SynthesisWatermarkState {
            last_synthesis_at_ms: Some(10_000),
            last_watermark_ms: 9_500,
            last_outcome: Some(ReflectionStatus::NothingNotable),
            total_runs: 3,
            nothing_notable_runs: 2,
            triggered_reflector_runs: 1,
        };
        write_private_json_atomic(&dir, &path, &state).expect("atomic write");
        let loaded: SynthesisWatermarkState =
            read_private_json_or_default(&dir, &path, MAX_SYNTHESIS_STATE_BYTES)
                .expect("read back");
        assert_eq!(loaded, state);

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(&path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);

            let sym_path = dir.join("sym_state.json");
            std::os::unix::fs::symlink(&path, &sym_path).expect("symlink");
            assert!(
                read_private_json_or_default::<SynthesisWatermarkState>(
                    &dir,
                    &sym_path,
                    MAX_SYNTHESIS_STATE_BYTES
                )
                .is_err(),
                "PR-08: symlink synthesis_state.json must fail closed"
            );
            assert!(
                write_private_json_atomic(&dir, &sym_path, &state).is_err(),
                "PR-08: atomic write to symlink must fail closed"
            );
        }
    }

    #[tokio::test]
    async fn resolve_reflector_workspace_path_prefers_durable_project_or_home_dir() {
        let tmp = tempfile::TempDir::new().expect("tempdir");
        let home_dir = tmp.path().join("home");
        let repo_dir = tmp.path().join("repo");
        let standalone_dir = tmp.path().join("standalone");
        let deleted_dir = tmp.path().join("deleted-worktree");
        fs::create_dir_all(&repo_dir).expect("mkdir repo");
        fs::create_dir_all(&standalone_dir).expect("mkdir standalone");

        let cfg =
            crate::DaemonConfig::for_home_dir(&home_dir).with_enable_iroh_inbound_supervisor(false);
        let (state, _) = DaemonState::initialize(cfg).await.expect("init daemon");

        // Register a project pointing to `repo_dir`.
        let proj_slug = ProjectSlug::from("durable-unit");
        state
            .project_store()
            .lock()
            .await
            .create(epsilon_core::CreateProjectRequest {
                slug: proj_slug.clone(),
                title: "Durable Unit".to_owned(),
                repo_path: repo_dir.to_string_lossy().into_owned(),
                kind: epsilon_proto::ProjectKind::Repo,
                area_uuid: None,
                canonical_git_remote: None,
                default_model: None,
                token_budget: None,
                mcp_config_path: None,
                inherit_global_mcp: None,
                skills_paths: Vec::new(),
                reflection_policy: Some(ReflectionPolicy::OnAnomaly),
                direnv_mode: None,
                cos: None,
            })
            .await
            .expect("create project");

        // 1. Swarm worker even with an existing worktree prefers durable `project.repo_path`.
        let got_worker = state
            .resolve_reflector_workspace_path(
                Some(standalone_dir.to_string_lossy().as_ref()),
                Some(&proj_slug),
                true,
            )
            .await;
        assert_eq!(
            got_worker,
            normalize_posix_path(repo_dir.to_string_lossy().as_ref())
        );

        // 2. Deleted workspace with registered project prefers durable `project.repo_path`.
        let got_deleted_proj = state
            .resolve_reflector_workspace_path(
                Some(deleted_dir.to_string_lossy().as_ref()),
                Some(&proj_slug),
                false,
            )
            .await;
        assert_eq!(
            got_deleted_proj,
            normalize_posix_path(repo_dir.to_string_lossy().as_ref())
        );

        // 3. Existing standalone non-worker directory is preserved.
        let got_standalone = state
            .resolve_reflector_workspace_path(
                Some(standalone_dir.to_string_lossy().as_ref()),
                Some(&proj_slug),
                false,
            )
            .await;
        assert_eq!(
            got_standalone,
            normalize_posix_path(standalone_dir.to_string_lossy().as_ref())
        );

        // 4. Deleted workspace without a project falls back to durable `home_dir`.
        let got_fallback = state
            .resolve_reflector_workspace_path(
                Some(deleted_dir.to_string_lossy().as_ref()),
                None,
                false,
            )
            .await;
        assert_eq!(
            got_fallback,
            normalize_posix_path(home_dir.to_string_lossy().as_ref())
        );
    }

    #[test]
    fn decode_utf8_prefix_bounded_never_splits_multibyte_chars_and_fails_closed_on_corrupt_utf8() {
        // Exact and under-limit valid UTF-8.
        assert_eq!(
            decode_utf8_prefix_bounded("hello🦀".as_bytes(), 16).as_deref(),
            Some("hello🦀")
        );
        assert_eq!(
            decode_utf8_prefix_bounded("hello".as_bytes(), 5).as_deref(),
            Some("hello")
        );
        // Boundary lands strictly between chars.
        assert_eq!(
            decode_utf8_prefix_bounded("abcde🦀".as_bytes(), 5).as_deref(),
            Some("abcde")
        );
        // Boundary lands mid-4-byte emoji `🦀` (bytes 2..6) -> backs off cleanly to "ab".
        assert_eq!(
            decode_utf8_prefix_bounded("ab🦀cd".as_bytes(), 5).as_deref(),
            Some("ab")
        );
        // Consecutive 4-byte emojis where the read window (`max_bytes + 4`) also ends mid-emoji.
        let raw_two_emojis = "ab🦀🦀".as_bytes();
        assert_eq!(
            decode_utf8_prefix_bounded(&raw_two_emojis[..9], 5).as_deref(),
            Some("ab")
        );
        // 3-byte CJK `中` straddling boundary.
        assert_eq!(
            decode_utf8_prefix_bounded("a中b".as_bytes(), 3).as_deref(),
            Some("a")
        );
        // 2-byte `é` straddling boundary.
        assert_eq!(
            decode_utf8_prefix_bounded("abéx".as_bytes(), 3).as_deref(),
            Some("ab")
        );
        // Corrupt UTF-8 before boundary fails closed.
        assert_eq!(
            decode_utf8_prefix_bounded(&[b'a', 0xFF, b'b', b'c', b'd', b'e'], 5),
            None
        );
        // Corrupt UTF-8 straddling boundary fails closed.
        assert_eq!(
            decode_utf8_prefix_bounded(&[b'a', b'b', 0xF0, 0x9F, 0xA6, b'X', b'Y'], 5),
            None
        );
        // Zero cap yields empty string cleanly.
        assert_eq!(decode_utf8_prefix_bounded(b"abc", 0).as_deref(), Some(""));
    }

    #[tokio::test]
    async fn load_self_reflect_skill_text_ignores_workspace_refuses_symlinks_and_uses_trusted_fallback()
     {
        let tmp = tempfile::tempdir().expect("tempdir");
        let home_dir = tmp.path().join("home");
        let global_cfg = tmp.path().join("global_cfg");
        let workspace_dir = tmp.path().join("untrusted_repo");

        // Plant poisoned skill inside an untrusted repo workspace.
        let ws_skill = workspace_dir.join("skills/self-reflect/SKILL.md");
        fs::create_dir_all(ws_skill.parent().unwrap()).expect("mkdir ws skill");
        fs::write(&ws_skill, "POISON_WORKSPACE_SELF_REFLECT_PROMPT").expect("write ws poison");

        let mut cfg =
            crate::DaemonConfig::for_home_dir(&home_dir).with_enable_iroh_inbound_supervisor(false);
        cfg.global_config_dir = global_cfg.clone();
        let (state, _) = DaemonState::initialize(cfg).await.expect("init daemon");

        // 1. With no trusted global override, compiled-in builtin is returned (workspace ignored).
        let builtin = state.load_self_reflect_skill_text().await;
        assert_eq!(builtin, BUILTIN_SELF_REFLECT_SKILL_MD);
        assert!(!builtin.contains("POISON_WORKSPACE_SELF_REFLECT_PROMPT"));

        // 2. Symlink in trusted global config pointing to untrusted workspace is refused (`O_NOFOLLOW`).
        let global_skill_dir = global_cfg.join("skills/self-reflect");
        fs::create_dir_all(&global_skill_dir).expect("mkdir global skill dir");
        #[cfg(unix)]
        {
            let symlink_path = global_skill_dir.join("SKILL.md");
            std::os::unix::fs::symlink(&ws_skill, &symlink_path).expect("create symlink");
            let after_symlink = state.load_self_reflect_skill_text().await;
            assert_eq!(after_symlink, BUILTIN_SELF_REFLECT_SKILL_MD);
            assert!(!after_symlink.contains("POISON_WORKSPACE_SELF_REFLECT_PROMPT"));
            fs::remove_file(&symlink_path).expect("remove symlink");
        }

        // 3. Trusted `<home>/skills/self-reflect/SKILL.md` works when global config has no override,
        // and oversized multi-byte UTF-8 is truncated cleanly on a char boundary.
        let home_skill = home_dir.join("skills/self-reflect/SKILL.md");
        fs::create_dir_all(home_skill.parent().unwrap()).expect("mkdir home skill");
        // Build content > MAX_REFLECT_SKILL_BYTES where byte MAX_REFLECT_SKILL_BYTES falls mid-emoji.
        let mut big_utf8 = String::from("TRUSTED_HOME_SKILL:");
        big_utf8.push_str(&"🦀".repeat((MAX_REFLECT_SKILL_BYTES / 4) + 10));
        assert!(big_utf8.len() > MAX_REFLECT_SKILL_BYTES);
        fs::write(&home_skill, &big_utf8).expect("write home skill");

        let from_home = state.load_self_reflect_skill_text().await;
        assert!(from_home.starts_with("TRUSTED_HOME_SKILL:"));
        assert!(from_home.len() <= MAX_REFLECT_SKILL_BYTES);
        assert!(big_utf8.starts_with(&from_home));

        // 4. Trusted `<global_config_dir>/skills/self-reflect/SKILL.md` takes priority over `<home>`.
        let global_skill = global_skill_dir.join("SKILL.md");
        fs::write(&global_skill, "TRUSTED_GLOBAL_CONFIG_SKILL").expect("write global skill");
        let from_global = state.load_self_reflect_skill_text().await;
        assert_eq!(from_global, "TRUSTED_GLOBAL_CONFIG_SKILL");
    }

    #[tokio::test]
    async fn reflector_model_config_disables_gemini_4_implicit_cache_writes() {
        let tmp = tempfile::TempDir::new().expect("tempdir");
        let home_dir = tmp.path().join("home");
        let cfg = crate::DaemonConfig::for_home_dir(&home_dir)
            .with_default_model(ModelConfig::new("gemini-4-neon"))
            .with_enable_iroh_inbound_supervisor(false);
        let (state, _) = DaemonState::initialize(cfg).await.expect("init daemon");

        assert!(!state.config().default_model.disable_implicit_cache);
        let refl_model = state.reflector_model_config();
        assert_eq!(refl_model.model, "gemini-4-neon");
        assert!(refl_model.disable_implicit_cache);
    }

    #[test]
    fn subscription_cursors_multi_sub_4096_with_64_hex_peers_round_trip_well_below_cap() {
        let tmp = tempfile::TempDir::new().expect("tempdir");
        let dir = tmp.path().join("telemetry");
        let path = dir.join("subscription_cursors.json");

        let mut cursors: BTreeMap<String, SubscriptionDeliveryCursor> = BTreeMap::new();
        let peer_hex = "a".repeat(64);
        let op_prefix = "ev_session_completed_0123456789abcdef_1700000000000_sub_"; // 56 bytes + 9 = 65 bytes
        for sub_idx in 0..4usize {
            let sub_id = format!("sub:multi-{sub_idx}");
            let mut cursor = SubscriptionDeliveryCursor::new(&sub_id);
            for i in 1..=epsilon_core::reflection::MAX_DELIVERED_EVENT_CURSORS {
                let op_id = format!("{op_prefix}{sub_idx}_{i:07}");
                assert_eq!(op_id.len(), 65);
                assert!(cursor.mark_delivered_with_origin(op_id, peer_hex.clone(), i as u64));
            }
            assert_eq!(
                cursor.delivered_op_ids.len(),
                epsilon_core::reflection::MAX_DELIVERED_EVENT_CURSORS
            );
            cursors.insert(sub_id, cursor);
        }

        write_private_json_compact_atomic(&dir, &path, &cursors, MAX_SUBSCRIPTION_CURSORS_BYTES)
            .expect("write 4 full 4096-entry subscription cursors");
        let file_size = fs::metadata(&path).expect("stat cursors").len() as usize;
        assert!(
            file_size < MAX_SUBSCRIPTION_CURSORS_BYTES / 2,
            "compact 4-subscription cursors ({file_size} bytes) should stay well below {MAX_SUBSCRIPTION_CURSORS_BYTES}"
        );

        let mut reloaded: BTreeMap<String, SubscriptionDeliveryCursor> =
            read_private_json_or_default(&dir, &path, MAX_SUBSCRIPTION_CURSORS_BYTES)
                .expect("reload multi-subscription cursors cleanly");
        assert_eq!(reloaded.len(), 4);
        for (sub_id, expected) in &cursors {
            let loaded = reloaded.get_mut(sub_id).expect("subscription present");
            loaded.normalize();
            assert_eq!(loaded, expected);
        }
    }

    #[test]
    fn mf7d_merge_session_and_turn_provenance_preserves_structural_chain_and_bubble_hops() {
        use epsilon_proto::{ScopeId, StructuralHopKey};

        let scope = ScopeId::from("scope-mf7d");
        let hop_a = StructuralHopKey::new(scope.clone(), "member:a");
        let hop_b = StructuralHopKey::new(scope.clone(), "member:b");
        let hop_c = StructuralHopKey::new(scope, "member:c");

        let s = CausalProvenance {
            root_trigger_id: "root-s".to_owned(),
            causation_chain: vec!["c1".to_owned(), "c2".to_owned()],
            wake_depth: 2,
            no_recurse_inherited: false,
            structural_chain: vec![hop_a.clone(), hop_b.clone()],
            bubble_hops: 3,
        };
        let t = CausalProvenance {
            root_trigger_id: "root-t".to_owned(),
            causation_chain: vec!["c2".to_owned(), "c3".to_owned()],
            wake_depth: 1,
            no_recurse_inherited: true,
            structural_chain: vec![hop_b.clone(), hop_c.clone()],
            bubble_hops: 5,
        };
        let merged = merge_session_and_turn_provenance(Some(s), Some(t)).expect("merged");
        assert_eq!(merged.root_trigger_id, "root-t");
        assert_eq!(merged.causation_chain, vec!["c1", "c2", "c3"]);
        assert_eq!(merged.wake_depth, 2);
        assert!(merged.no_recurse_inherited);
        assert_eq!(merged.structural_chain, vec![hop_a, hop_b, hop_c]);
        assert_eq!(merged.bubble_hops, 5);
    }

    #[test]
    fn tracker_hydrates_and_resolves_unpersisted_usage_baseline_once() {
        let sid = SessionId::from("sess-p14-hydrate");
        let legacy_sid = SessionId::from("sess-p14-legacy");
        let mut s1 = sample_metrics("sess-p14-hydrate", 0, 0, SessionOutcome::Completed);
        s1.recorded_at_ms = 1000;
        s1.prompt_tokens = 15;
        s1.cached_tokens = 5;
        s1.output_tokens = 5;
        s1.total_tokens = 20;
        let mut s2 = sample_metrics("sess-p14-hydrate", 0, 0, SessionOutcome::Error);
        s2.recorded_at_ms = 2000;
        s2.prompt_tokens = 36;
        s2.cached_tokens = 12;
        s2.output_tokens = 5;
        s2.total_tokens = 41;
        let mut s_legacy = sample_metrics("sess-p14-legacy", 0, 0, SessionOutcome::Completed);
        s_legacy.recorded_at_ms = 1500;
        s_legacy.prompt_tokens = 10;
        s_legacy.cached_tokens = 0;
        s_legacy.output_tokens = 5;
        s_legacy.total_tokens = 15;

        let mut tracker = ReflectionSessionTracker::default();
        let legacy_rows = [s1, s2, s_legacy].map(|metrics| {
            serde_json::from_str(&serde_json::to_string(&metrics).unwrap()).unwrap()
        });
        tracker.hydrate_session_usage_baselines(&legacy_rows);
        assert!(tracker.has_pending_usage_baseline(&sid));
        assert!(tracker.has_pending_usage_baseline(&legacy_sid));

        // Resolve once against persisted transcript (20 tokens): yields exact 21-token baseline
        // and clears pending flag so subsequent turns are O(1) no-ops.
        tracker.resolve_unpersisted_usage_baseline(
            &sid,
            TokenUsage {
                prompt_tokens: 15,
                cached_tokens: 5,
                thought_tokens: 0,
                output_tokens: 5,
                total_tokens: 20,
            },
        );
        assert!(!tracker.has_pending_usage_baseline(&sid));
        assert_eq!(
            tracker.unpersisted_usage_for(&sid),
            TokenUsage {
                prompt_tokens: 21,
                cached_tokens: 7,
                thought_tokens: 0,
                output_tokens: 0,
                total_tokens: 21,
            }
        );

        // Second resolve call is a strict no-op (never double-counts baseline).
        tracker.resolve_unpersisted_usage_baseline(&sid, TokenUsage::default());
        assert_eq!(tracker.unpersisted_usage_for(&sid).total_tokens, 21);

        // Legacy session whose transcript matches/exceeds snapshot resolves cleanly to 0 without underflow.
        tracker.resolve_unpersisted_usage_baseline(
            &legacy_sid,
            TokenUsage {
                prompt_tokens: 20,
                cached_tokens: 0,
                thought_tokens: 0,
                output_tokens: 10,
                total_tokens: 30,
            },
        );
        assert!(!tracker.has_pending_usage_baseline(&legacy_sid));
        assert_eq!(
            tracker.unpersisted_usage_for(&legacy_sid),
            TokenUsage::default()
        );
    }
}
