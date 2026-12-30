//! Daemon persistence, zero-token post-session telemetry hook, gated `builtin:self-reflect`
//! reflector spawner, and canonical JSON-RPC handlers (`telemetry.sessions`, `telemetry.status`)
//! for `[D79]` / `[D82]` Two-Speed Self-Reflection (`PR-01`, `PR-08`).
//!
//! Storage layout under `<home>/telemetry/` (strict `0700` dir, `0600` regular non-symlink file):
//! - `sessions.jsonl`: append-only zero-token `SessionMetrics` records.

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use epsilon_core::{
    AgentLoop, AgentLoopConfig, BUILTIN_SELF_REFLECT_SKILL_REF, CausalProvenanceRegistry,
    CoreError, CoreResult, SessionTree, add_unpersisted_usage_to_metrics,
    extract_persisted_session_usage, extract_session_metrics_with_context,
    inherit_child_session_provenance, is_active_provenance, normalize_posix_path,
    session_metrics_usage, should_reflect, summarize_telemetry_status,
    unpersisted_usage_baseline_from_snapshot, validate_project_slug,
};
use epsilon_proto::{
    CausalProvenance, DEFAULT_TELEMETRY_QUERY_LIMIT, DirenvMode, MAX_TELEMETRY_QUERY_LIMIT,
    ModelConfig, ProjectSlug, ReflectionPolicy, RpcError, SessionEntry, SessionId, SessionMeta,
    SessionMetrics, SessionOutcome, SwarmId, TokenUsage,
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use tokio::sync::oneshot;
use tracing::{info, warn};

use crate::private_io::{append_private_jsonl_line, read_private_jsonl_lines};
use crate::state::{
    DaemonState, PendingSessionWork, map_core_err, parse_optional_params,
    project_key_for_workspace, validate_id_slug,
};

/// Maximum file size read from `sessions.jsonl` (`PR-08`, 16 MiB).
pub const MAX_TELEMETRY_FILE_BYTES: usize = 16 * 1024 * 1024;

/// Compiled-in `skills/self-reflect/SKILL.md` so reflectors never execute untrusted repo skills.
const BUILTIN_SELF_REFLECT_SKILL_MD: &str = include_str!("../../../skills/self-reflect/SKILL.md");

/// Bounded max tool-loop iterations for a read-only reflector session (`PR-08`).
pub const DEFAULT_REFLECTOR_MAX_TURN_ITERATIONS: usize = 16;

/// Bounded per-session reflection watermarks retained in memory (`PR-08`).
pub const MAX_TRACKED_REFLECTED_SESSIONS: usize = 1024;

/// Hard per-session reflector spawn cap under `OnAnomaly` (`PR-08`).
pub const MAX_REFLECTORS_PER_SESSION_ON_ANOMALY: u32 = 3;

/// Hard per-session reflector spawn cap under `Always` (`PR-08`).
pub const MAX_REFLECTORS_PER_SESSION_ALWAYS: u32 = 1;

/// `sessions.jsonl` row preserving `PR-02` `SessionMetrics` schema with optional internal
/// `unpersisted_usage` checkpoint for crash-safe cancelled/failed turn accounting.
#[derive(Debug, Clone, Serialize, Deserialize)]
struct SessionTelemetryRow {
    #[serde(flatten)]
    metrics: SessionMetrics,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    unpersisted_usage: Option<TokenUsage>,
}

#[derive(Debug, Clone, Default)]
struct SessionReflectionWatermark {
    in_flight: bool,
    reflected_count: u32,
    last_turns: u32,
    last_tool_errors: u32,
    last_repeated_failed_cmds: u32,
    last_sleep_calls: u32,
}

/// Bounded in-memory reflection & provenance tracker (`PR-08`).
#[derive(Debug, Default)]
pub(crate) struct ReflectionSessionTracker {
    provenance: CausalProvenanceRegistry,
    sessions: BTreeMap<SessionId, SessionReflectionWatermark>,
    order: VecDeque<SessionId>,
    unpersisted_usage: BTreeMap<SessionId, TokenUsage>,
    pending_usage_baselines: BTreeMap<SessionId, TokenUsage>,
}

impl ReflectionSessionTracker {
    pub(crate) fn provenance_registry(&self) -> &CausalProvenanceRegistry {
        &self.provenance
    }

    pub(crate) fn provenance_registry_mut(&mut self) -> &mut CausalProvenanceRegistry {
        &mut self.provenance
    }

    pub(crate) fn try_begin_reflection(
        &mut self,
        session_id: &SessionId,
        policy: ReflectionPolicy,
        metrics: &SessionMetrics,
    ) -> bool {
        let cap = match policy {
            ReflectionPolicy::Off => return false,
            ReflectionPolicy::Always => MAX_REFLECTORS_PER_SESSION_ALWAYS,
            ReflectionPolicy::OnAnomaly => MAX_REFLECTORS_PER_SESSION_ON_ANOMALY,
        };
        if let Some(entry) = self.sessions.get_mut(session_id) {
            if entry.in_flight || entry.reflected_count >= cap {
                return false;
            }
            if policy == ReflectionPolicy::OnAnomaly
                && entry.reflected_count > 0
                && metrics.tool_errors <= entry.last_tool_errors
                && metrics.repeated_failed_cmds <= entry.last_repeated_failed_cmds
                && metrics.sleep_calls <= entry.last_sleep_calls
                && metrics.turns <= entry.last_turns
            {
                return false;
            }
            entry.in_flight = true;
            entry.reflected_count = entry.reflected_count.saturating_add(1);
            entry.last_turns = metrics.turns;
            entry.last_tool_errors = metrics.tool_errors;
            entry.last_repeated_failed_cmds = metrics.repeated_failed_cmds;
            entry.last_sleep_calls = metrics.sleep_calls;
            return true;
        }
        while self.sessions.len() >= MAX_TRACKED_REFLECTED_SESSIONS {
            if !self.evict_one_idle_fifo() {
                return false;
            }
        }
        self.sessions.insert(
            session_id.clone(),
            SessionReflectionWatermark {
                in_flight: true,
                reflected_count: 1,
                last_turns: metrics.turns,
                last_tool_errors: metrics.tool_errors,
                last_repeated_failed_cmds: metrics.repeated_failed_cmds,
                last_sleep_calls: metrics.sleep_calls,
            },
        );
        self.order.push_back(session_id.clone());
        true
    }

    pub(crate) fn finish_reflection(&mut self, session_id: &SessionId) {
        if let Some(entry) = self.sessions.get_mut(session_id) {
            entry.in_flight = false;
        }
    }

    pub(crate) fn in_flight_count(&self) -> usize {
        self.sessions.values().filter(|w| w.in_flight).count()
    }

    fn evict_one_idle_fifo(&mut self) -> bool {
        let len = self.order.len();
        for _ in 0..len {
            let Some(id) = self.order.pop_front() else {
                break;
            };
            match self.sessions.get(&id) {
                Some(w) if w.in_flight => self.order.push_back(id),
                Some(_) => {
                    self.sessions.remove(&id);
                    return true;
                }
                None => {}
            }
        }
        false
    }

    fn hydrate_session_usage_baselines(&mut self, rows: &[SessionTelemetryRow]) {
        let mut latest_by_session: BTreeMap<SessionId, &SessionTelemetryRow> = BTreeMap::new();
        for row in rows {
            latest_by_session.insert(row.metrics.session_id.clone(), row);
        }
        for (id, row) in latest_by_session {
            if let Some(checkpoint) = row.unpersisted_usage {
                self.pending_usage_baselines.remove(&id);
                self.add_unpersisted_usage(&id, checkpoint);
            } else {
                let usage = session_metrics_usage(&row.metrics);
                if usage != TokenUsage::default() {
                    self.pending_usage_baselines.insert(id, usage);
                }
            }
        }
    }

    pub(crate) fn has_pending_usage_baseline(&self, session_id: &SessionId) -> bool {
        self.pending_usage_baselines.contains_key(session_id)
    }

    pub(crate) fn resolve_unpersisted_usage_baseline(
        &mut self,
        session_id: &SessionId,
        persisted_usage: TokenUsage,
    ) {
        let Some(latest_snapshot_usage) = self.pending_usage_baselines.remove(session_id) else {
            return;
        };
        let baseline =
            unpersisted_usage_baseline_from_snapshot(latest_snapshot_usage, persisted_usage);
        self.add_unpersisted_usage(session_id, baseline);
    }

    pub(crate) fn add_unpersisted_usage(&mut self, session_id: &SessionId, delta: TokenUsage) {
        if delta == TokenUsage::default() {
            return;
        }
        let slot = self
            .unpersisted_usage
            .entry(session_id.clone())
            .or_default();
        *slot = slot.saturating_add(delta);
    }

    pub(crate) fn unpersisted_usage_for(&self, session_id: &SessionId) -> TokenUsage {
        self.unpersisted_usage
            .get(session_id)
            .copied()
            .unwrap_or_default()
    }
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct TelemetrySessionsParams {
    #[serde(default)]
    session_id: Option<String>,
    #[serde(default)]
    project: Option<String>,
    #[serde(default)]
    swarm_id: Option<String>,
    #[serde(default)]
    anomalous_only: Option<bool>,
    #[serde(default)]
    limit: Option<usize>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct TelemetryStatusParams {
    #[serde(default)]
    project: Option<String>,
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

impl DaemonState {
    pub(crate) fn telemetry_dir(&self) -> PathBuf {
        self.config().home_dir.join("telemetry")
    }

    pub(crate) fn telemetry_sessions_path(&self) -> PathBuf {
        self.telemetry_dir().join("sessions.jsonl")
    }

    /// Hydrate unpersisted usage baselines from `<home>/telemetry/sessions.jsonl` on boot (`PR-08`).
    pub(crate) fn hydrate_reflection_tracker_from_telemetry(&self) {
        let dir = self.telemetry_dir();
        let sessions_path = self.telemetry_sessions_path();
        let rows = match read_private_jsonl_lines::<SessionTelemetryRow>(
            &dir,
            &sessions_path,
            MAX_TELEMETRY_FILE_BYTES as u64,
        ) {
            Ok(v) => v,
            Err(err) => {
                warn!("ignoring unreadable telemetry/sessions.jsonl on boot: {err}");
                Vec::new()
            }
        };
        if !rows.is_empty() {
            self.reflection_tracker()
                .lock()
                .unwrap_or_else(|p| p.into_inner())
                .hydrate_session_usage_baselines(&rows);
        }
    }

    pub(crate) fn ensure_session_unpersisted_usage_baseline(
        &self,
        session_id: &SessionId,
        tree: &SessionTree,
    ) {
        let needs_resolution = self
            .reflection_tracker()
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .has_pending_usage_baseline(session_id);
        if !needs_resolution {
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
            .unwrap_or_else(|p| p.into_inner())
            .resolve_unpersisted_usage_baseline(session_id, persisted_usage);
    }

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
            .unwrap_or_else(|p| p.into_inner())
            .add_unpersisted_usage(session_id, delta);
    }

    pub(crate) fn session_unpersisted_usage(&self, session_id: &SessionId) -> TokenUsage {
        self.reflection_tracker()
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .unpersisted_usage_for(session_id)
    }

    pub(crate) fn resolve_session_provenance_for_meta(
        &self,
        meta: &SessionMeta,
    ) -> Option<CausalProvenance> {
        self.reflection_tracker()
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .provenance_registry()
            .resolve_for_session_meta(meta)
    }

    pub(crate) fn is_session_causally_excluded(&self, meta: &SessionMeta) -> bool {
        meta.is_reflector
            || self
                .resolve_session_provenance_for_meta(meta)
                .is_some_and(|prov| prov.no_recurse_inherited)
    }

    pub async fn register_and_persist_session_provenance(
        &self,
        session_id: SessionId,
        provenance: CausalProvenance,
    ) {
        self.reflection_tracker()
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .provenance_registry_mut()
            .register(session_id, provenance);
    }

    pub async fn register_child_session_provenance(
        &self,
        parent_session_id: &SessionId,
        child_session_id: SessionId,
        child_trigger_id: &str,
        client_requested_no_recurse: bool,
    ) -> CausalProvenance {
        self.reflection_tracker()
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .provenance_registry_mut()
            .register_child_from_parent(
                parent_session_id,
                child_session_id,
                child_trigger_id,
                client_requested_no_recurse,
            )
    }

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
                fallback_reactive_trigger = Some(
                    notice
                        .metadata
                        .get("root_trigger_id")
                        .map(|s| s.trim().to_owned())
                        .filter(|s| !s.is_empty())
                        .unwrap_or_else(|| {
                            format!(
                                "notice:{:?}:{}",
                                notice.kind,
                                notice
                                    .metadata
                                    .get("wake_op_id")
                                    .or_else(|| notice.metadata.get("subscription_id"))
                                    .unwrap_or(&notice.source)
                            )
                        }),
                );
                Some(format!("notice:{}", notice.source))
            }
            PendingSessionWork::TaskCompleted { task, .. } => {
                let trig = format!("task_completed:{}", task.id.as_str());
                if let Some(ref p) = self
                    .resolve_authoritative_provenance(&task.session_id)
                    .await
                    && is_active_provenance(p)
                {
                    return Some(inherit_child_session_provenance(Some(p), &trig, false));
                }
                fallback_reactive_trigger = Some(trig.clone());
                Some(trig)
            }
            _ => return None,
        };

        if sender_names.contains("self-reflect")
            || sender_names.contains(BUILTIN_SELF_REFLECT_SKILL_REF)
        {
            let root = trigger_label.unwrap_or_else(|| "swarm_mention:self-reflect".to_owned());
            return Some(CausalProvenance {
                root_trigger_id: root.clone(),
                causation_chain: vec![root, BUILTIN_SELF_REFLECT_SKILL_REF.to_owned()],
                wake_depth: 1,
                no_recurse_inherited: true,
                structural_chain: Vec::new(),
                bubble_hops: 0,
            });
        }

        if let Some(swid) = swarm_id
            && let Some(swarm_arc) = self.swarms_map().lock().await.get(swid).cloned()
        {
            let sender_sids: Vec<SessionId> = {
                let swarm = swarm_arc.lock().await;
                let roster = swarm.roster();
                sender_names
                    .iter()
                    .filter_map(|n| roster.members.get(n).map(|m| m.session_id.clone()))
                    .collect()
            };
            let tracker = self
                .reflection_tracker()
                .lock()
                .unwrap_or_else(|p| p.into_inner());
            let trigger = trigger_label.as_deref().unwrap_or("swarm_mention");
            for sid in sender_sids {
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

        fallback_reactive_trigger.map(|root| CausalProvenance {
            root_trigger_id: root.clone(),
            causation_chain: vec![root],
            wake_depth: 0,
            no_recurse_inherited: false,
            structural_chain: Vec::new(),
            bubble_hops: 0,
        })
    }

    /// Zero-token post-session telemetry hook invoked after a turn finishes (`[D79]`, `PR-01`,
    /// `PR-08`). Reflector and `no_recurse_inherited` sessions exit immediately.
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
        if self.is_session_causally_excluded(&meta) {
            return;
        }

        let (project_slug, policy) = self.resolve_session_project_and_policy(&meta).await;
        let transcript_metrics = extract_session_metrics_with_context(
            &meta,
            &entries,
            project_slug,
            Some(outcome),
            recorded_at_ms,
            wall_ms,
        );
        let metrics = add_unpersisted_usage_to_metrics(transcript_metrics, unpersisted_usage);

        if let Err(err) = self
            .append_session_metrics(&metrics, unpersisted_usage)
            .await
        {
            warn!(
                "failed to append zero-token telemetry for session '{}': {err}",
                meta.session_id
            );
        }

        if skip_auto_reflection {
            return;
        }

        let session_prov = self.resolve_session_provenance_for_meta(&meta);
        let effective_prov = merge_session_and_turn_provenance(session_prov, turn_provenance);
        let decision = should_reflect(&metrics, policy, effective_prov.as_ref());
        if !decision.should_reflect
            || !self.config().enable_auto_reflection
            || self.model_auth_error().is_some()
            || self.is_draining()
            || self.is_session_killed_pub(&meta.session_id)
        {
            return;
        }

        if !self.try_begin_session_reflection(&meta.session_id, policy, &metrics) {
            return;
        }
        let guard = ActiveReflectorGuard {
            state: Arc::clone(self),
            source_session_id: meta.session_id.clone(),
        };
        let trigger_id = format!("self_reflect:{}:{recorded_at_ms}", meta.session_id.as_str());
        let child_prov =
            inherit_child_session_provenance(effective_prov.as_ref(), &trigger_id, true);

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
                    child_prov,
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
        if let Some(ref swarm_id) = meta.swarm_id
            && let Some(swarm_arc) = self.swarms_map().lock().await.get(swarm_id).cloned()
            && let Some(slug) = swarm_arc.lock().await.roster().project.clone()
        {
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

        source_dir_valid.unwrap_or_else(|| {
            normalize_posix_path(self.config().home_dir.to_string_lossy().as_ref())
        })
    }

    async fn spawn_post_session_reflector(
        self: &Arc<Self>,
        source_meta: &SessionMeta,
        source_session_path: &str,
        metrics: &SessionMetrics,
        reasons: &[String],
        child_provenance: CausalProvenance,
    ) -> CoreResult<()> {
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

        self.register_and_persist_session_provenance(
            reflector_session_id.clone(),
            child_provenance.clone(),
        )
        .await;

        let extra = format!(
            "You are a strictly read-only post-session reflector (`builtin:self-reflect`, \
             no_recurse_inherited=true, root_trigger_id={}, PR-08). \
             Never modify files, commit, or trigger another reflector.\n\n{BUILTIN_SELF_REFLECT_SKILL_MD}",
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
        loop_cfg.is_reflector = true;
        loop_cfg.auto_compact_prompt_tokens = self.config().auto_compact_prompt_tokens;
        loop_cfg.auto_compact_keep_recent = self.config().auto_compact_keep_recent;
        loop_cfg.direnv_mode = Some(DirenvMode::Off);

        let mut model_config: ModelConfig = self.default_model();
        model_config.disable_implicit_cache = true;

        let agent = AgentLoop::create(
            self.agent_deps_pub(),
            loop_cfg,
            Some(reflector_session_id.clone()),
            project_key,
            model_config,
            Some(format!("self-reflect: {}", source_meta.session_id)),
        )
        .await?;

        let record = self.register_agent_loop_pub(agent).await;
        let metrics_json =
            serde_json::to_string_pretty(metrics).unwrap_or_else(|_| "{}".to_owned());
        let prompt = format!(
            "Audit finished session `{}` (read-only; do NOT edit files or spawn another reflector).\n\
             Source session JSONL path: `{}`\n\
             Trigger reasons: {}\n\
             Deterministic SessionMetrics:\n```json\n{}\n```\n\n\
             Follow the `builtin:self-reflect` skill: inspect the transcript, check recent \
             `epsilon telemetry sessions --json` and open/recent Cards (`epsilon card list --json`) \
             for dedup & cooldown, exit quietly with `NothingNotable` if clean, or post an \
             evidence-backed Card (`epsilon card post` / `epsilon card ask`) only for genuine \
             harness, tool, test, prompt, or workflow defects.",
            source_meta.session_id,
            source_session_path,
            reasons.join(", "),
            metrics_json,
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

    async fn read_session_metrics_all(&self) -> CoreResult<Vec<SessionMetrics>> {
        let _guard = self.telemetry_lock().lock().await;
        let dir = self.telemetry_dir();
        let path = self.telemetry_sessions_path();
        tokio::task::spawn_blocking(move || {
            read_private_jsonl_lines(&dir, &path, MAX_TELEMETRY_FILE_BYTES as u64)
        })
        .await
        .map_err(|err| CoreError::Io(format!("telemetry read task failed: {err}")))?
    }

    /// Canonical RPC `telemetry.sessions`: list/filter zero-token `SessionMetrics` from
    /// `<home>/telemetry/sessions.jsonl` (`[D79]`, `PR-08`).
    pub(crate) async fn rpc_telemetry_sessions(&self, params: Value) -> Result<Value, RpcError> {
        let params: TelemetrySessionsParams = parse_optional_params(params)?;
        let limit = parse_telemetry_limit(params.limit)?;
        if let Some(ref sid) = params.session_id {
            validate_id_slug("session_id", sid)?;
        }
        if let Some(ref slug) = params.project {
            validate_project_slug(slug).map_err(map_core_err)?;
        }
        if let Some(ref sw) = params.swarm_id {
            validate_id_slug("swarm_id", sw)?;
        }
        let anomalous_only = params.anomalous_only.unwrap_or(false);

        let all = self
            .read_session_metrics_all()
            .await
            .map_err(map_core_err)?;
        let mut filtered: Vec<SessionMetrics> = all
            .into_iter()
            .filter(|m| {
                params
                    .session_id
                    .as_deref()
                    .is_none_or(|s| m.session_id.as_str() == s)
            })
            .filter(|m| {
                params
                    .project
                    .as_deref()
                    .is_none_or(|p| m.project.as_ref().is_some_and(|mp| mp.as_str() == p))
            })
            .filter(|m| {
                params
                    .swarm_id
                    .as_deref()
                    .is_none_or(|s| m.swarm_id.as_ref().is_some_and(|ms| ms.as_str() == s))
            })
            .filter(|m| {
                !anomalous_only
                    || should_reflect(m, ReflectionPolicy::OnAnomaly, None).should_reflect
            })
            .collect();
        let total = filtered.len();
        filtered = keep_tail(filtered, limit);
        Ok(json!({ "sessions": filtered, "total": total }))
    }

    /// Canonical RPC `telemetry.status`: zero-token telemetry & reflection health summary
    /// consumed by `epsilon telemetry status`, `epsilon status`, and mesh read-only proxy
    /// (`[D79]`, `[D82]`, `PR-01`, `PR-08`).
    pub(crate) async fn rpc_telemetry_status(&self, params: Value) -> Result<Value, RpcError> {
        let params: TelemetryStatusParams = parse_optional_params(params)?;
        if let Some(ref slug) = params.project {
            validate_project_slug(slug).map_err(map_core_err)?;
        }

        let sessions = self
            .read_session_metrics_all()
            .await
            .map_err(map_core_err)?;
        let filtered: Vec<SessionMetrics> = sessions
            .into_iter()
            .filter(|m| {
                params
                    .project
                    .as_deref()
                    .is_none_or(|p| m.project.as_ref().is_some_and(|mp| mp.as_str() == p))
            })
            .collect();

        let projects = self
            .project_store()
            .lock()
            .await
            .list()
            .await
            .map_err(map_core_err)?;
        let mut project_policies = BTreeMap::new();
        for proj in projects {
            if params
                .project
                .as_deref()
                .is_none_or(|p| proj.slug.as_str() == p)
            {
                project_policies.insert(proj.slug.as_str().to_owned(), proj.reflection_policy);
            }
        }

        let in_flight = u32::try_from(self.in_flight_reflectors_count()).unwrap_or(u32::MAX);
        let status = summarize_telemetry_status(
            &filtered,
            project_policies,
            self.config().enable_auto_reflection,
            in_flight,
        );
        Ok(json!({ "status": status }))
    }
}

fn parse_telemetry_limit(limit: Option<usize>) -> Result<usize, RpcError> {
    let val = limit.unwrap_or(DEFAULT_TELEMETRY_QUERY_LIMIT);
    if val == 0 || val > MAX_TELEMETRY_QUERY_LIMIT {
        return Err(RpcError::new(
            RpcError::INVALID_PARAMS,
            format!("'limit' must be between 1 and {MAX_TELEMETRY_QUERY_LIMIT}"),
        ));
    }
    Ok(val)
}

fn keep_tail<T>(mut items: Vec<T>, limit: usize) -> Vec<T> {
    if items.len() > limit {
        let drop_count = items.len() - limit;
        items.drain(..drop_count);
    }
    items
}

fn merge_session_and_turn_provenance(
    session_prov: Option<CausalProvenance>,
    turn_prov: Option<CausalProvenance>,
) -> Option<CausalProvenance> {
    match (session_prov, turn_prov) {
        (None, None) => None,
        (Some(s), None) => Some(s),
        (None, Some(t)) => Some(t),
        (Some(s), Some(t)) => {
            let mut chain = s.causation_chain;
            for hop in t.causation_chain {
                if !chain.contains(&hop) {
                    chain.push(hop);
                }
            }
            Some(CausalProvenance {
                root_trigger_id: if s.root_trigger_id.is_empty() {
                    t.root_trigger_id
                } else {
                    s.root_trigger_id
                },
                causation_chain: chain,
                wake_depth: s.wake_depth.max(t.wake_depth),
                no_recurse_inherited: s.no_recurse_inherited || t.no_recurse_inherited,
                structural_chain: if s.structural_chain.len() >= t.structural_chain.len() {
                    s.structural_chain
                } else {
                    t.structural_chain
                },
                bubble_hops: s.bubble_hops.max(t.bubble_hops),
            })
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    fn sample_metrics(id: &str, errors: u32, prompt: u64) -> SessionMetrics {
        SessionMetrics {
            session_id: SessionId::from(id),
            project: Some(ProjectSlug::from("proj")),
            swarm_id: None,
            agent_name: None,
            recorded_at_ms: 1_000,
            turns: 2,
            tool_calls: 2,
            tool_errors: errors,
            repeated_failed_cmds: 0,
            cache_hit_ratio: 0.8,
            sleep_calls: 0,
            compactions: 0,
            prompt_tokens: prompt,
            cached_tokens: 0,
            output_tokens: 100,
            total_tokens: prompt + 100,
            wall_ms: 500,
            outcome: SessionOutcome::Completed,
        }
    }

    #[test]
    fn tracker_caps_per_session_spawns_and_hydrates_unpersisted_usage() {
        let mut tracker = ReflectionSessionTracker::default();
        let sid = SessionId::from("sess-t1");
        let m1 = sample_metrics("sess-t1", 3, 500);
        assert!(tracker.try_begin_reflection(&sid, ReflectionPolicy::OnAnomaly, &m1));
        assert!(!tracker.try_begin_reflection(&sid, ReflectionPolicy::OnAnomaly, &m1));
        tracker.finish_reflection(&sid);
        assert!(!tracker.try_begin_reflection(&sid, ReflectionPolicy::OnAnomaly, &m1));
        let m2 = sample_metrics("sess-t1", 4, 500);
        assert!(tracker.try_begin_reflection(&sid, ReflectionPolicy::OnAnomaly, &m2));
        tracker.finish_reflection(&sid);

        let rows = vec![SessionTelemetryRow {
            metrics: m2,
            unpersisted_usage: Some(TokenUsage {
                prompt_tokens: 20,
                cached_tokens: 0,
                thought_tokens: 0,
                output_tokens: 5,
                total_tokens: 25,
            }),
        }];
        tracker.hydrate_session_usage_baselines(&rows);
        assert_eq!(tracker.unpersisted_usage_for(&sid).total_tokens, 25);
    }

    #[test]
    fn sessions_jsonl_uses_private_io_and_rejects_symlinks() {
        let tmp = TempDir::new().unwrap();
        let dir = tmp.path().join("telemetry");
        let path = dir.join("sessions.jsonl");
        let m = sample_metrics("sess-io", 0, 100);
        append_private_jsonl_line(&dir, &path, &m).unwrap();
        let rows: Vec<SessionMetrics> =
            read_private_jsonl_lines(&dir, &path, MAX_TELEMETRY_FILE_BYTES as u64).unwrap();
        assert_eq!(rows, vec![m]);

        #[cfg(unix)]
        {
            let target = tmp.path().join("outside.txt");
            std::fs::write(&target, "secret").unwrap();
            let sym = dir.join("sym.jsonl");
            std::os::unix::fs::symlink(&target, &sym).unwrap();
            assert!(
                read_private_jsonl_lines::<SessionMetrics>(
                    &dir,
                    &sym,
                    MAX_TELEMETRY_FILE_BYTES as u64,
                )
                .is_err()
            );
        }
    }
}
