//! Daemon persistence, post-session zero-token telemetry hook, gated fresh-context reflector
//! spawning, and JSON-RPC handlers for `[D79]` Two-Speed Self-Reflection (`PR-01`, `PR-08`).
//!
//! Storage layout under `<home>/telemetry/` (strict `0700` dir, `0600` regular non-symlink files):
//! - `sessions.jsonl`: append-only zero-token `SessionMetrics` records
//! - `reflections.jsonl`: append-only `ReflectionRecord` outcomes (`nothing_notable` or `defects_found`)

use std::collections::{BTreeMap, VecDeque};
use std::fs::{self, OpenOptions};
use std::io::{ErrorKind, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use epsilon_core::{
    AgentLoop, AgentLoopConfig, CoreError, CoreResult, DEFAULT_ANOMALY_LOW_CACHE_HIT_RATIO,
    DEFAULT_ANOMALY_MIN_PROMPT_TOKENS_FOR_CACHE, DEFAULT_ANOMALY_MIN_TURNS_FOR_CACHE,
    build_synthesis_digest, extract_session_metrics_with_context, normalize_posix_path,
    should_reflect, validate_project_slug,
};
use epsilon_proto::{
    AlertSeverity, CardChoice, CardKind, DEFAULT_TELEMETRY_QUERY_LIMIT, MAX_TELEMETRY_QUERY_LIMIT,
    ProjectSlug, ReflectionFinding, ReflectionPolicy, ReflectionRecord, ReflectionStatus,
    ReflectionTarget, RpcError, SessionEntry, SessionId, SessionMeta, SessionMetrics,
    SessionOutcome, SwarmId,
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

/// Maximum bytes read from `skills/self-reflect/SKILL.md` when briefing a reflector (`PR-08`).
const MAX_REFLECT_SKILL_BYTES: usize = 32 * 1024;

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

#[derive(Debug, Clone, Default)]
struct SessionReflectionWatermark {
    in_flight: bool,
    spawn_count: u32,
    last_tool_errors: u32,
    last_repeated_failed_cmds: u32,
    last_sleep_calls: u32,
    last_low_cache_flagged: bool,
}

/// Strictly bounded per-session watermark & spawn-cap tracker preventing multi-turn reflector
/// floods (`[D79]`, `PR-08`).
#[derive(Debug, Default)]
pub(crate) struct ReflectionSessionTracker {
    entries: BTreeMap<SessionId, SessionReflectionWatermark>,
    fifo_order: VecDeque<SessionId>,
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
            let evict_idx = self
                .fifo_order
                .iter()
                .position(|sid| self.entries.get(sid).is_some_and(|w| !w.in_flight));
            match evict_idx {
                Some(idx) => {
                    if let Some(evicted) = self.fifo_order.remove(idx) {
                        self.entries.remove(&evicted);
                    }
                }
                None => {
                    // All MAX_TRACKED_REFLECTED_SESSIONS slots are actively in_flight; fail closed.
                    return false;
                }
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

    pub(crate) fn telemetry_reflections_path(&self) -> PathBuf {
        self.telemetry_dir().join("reflections.jsonl")
    }

    /// Zero-token post-session telemetry hook invoked by `run_session_driver` after a turn finishes
    /// (`[D79]`, `PR-01`, `PR-08`).
    ///
    /// **HARD ZERO-RECURSION INVARIANT (`PR-08`)**:
    /// If `meta.is_reflector` is `true`, returns immediately without appending to `sessions.jsonl`
    /// and without spawning any reflector — even under `ReflectionPolicy::Always`.
    #[allow(clippy::too_many_arguments)]
    pub(crate) async fn handle_post_session_telemetry(
        self: &Arc<Self>,
        meta: SessionMeta,
        entries: Vec<SessionEntry>,
        source_session_path: String,
        outcome: SessionOutcome,
        recorded_at_ms: u64,
        wall_ms: u64,
        skip_auto_reflection: bool,
    ) {
        // Hard zero-recursion invariant #1 (PR-08).
        if meta.is_reflector {
            return;
        }

        let (project_slug, policy) = self.resolve_session_project_and_policy(&meta).await;
        let metrics = extract_session_metrics_with_context(
            &meta,
            &entries,
            project_slug.clone(),
            Some(outcome),
            recorded_at_ms,
            wall_ms,
        );

        // Append zero-token SessionMetrics to `<home>/telemetry/sessions.jsonl` (never fail user turn).
        if let Err(err) = self.append_session_metrics(&metrics).await {
            warn!(
                "failed to append zero-token telemetry for session '{}': {err}",
                meta.session_id
            );
        }

        // Break indirect `@coordinator <-> self-reflect` recursion (`PR-08`): never auto-reflect
        // on a turn woken by a `SwarmMention` from `"self-reflect"`.
        if skip_auto_reflection {
            return;
        }

        let decision = should_reflect(&metrics, policy, meta.is_reflector);
        if !decision.should_reflect {
            return;
        }

        // Hard zero-recursion invariant #2 + offline/drain safety gates ([D8], PR-08).
        if meta.is_reflector
            || !self.config().enable_auto_reflection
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

        let state = Arc::clone(self);
        let reasons = decision.reasons;
        tokio::spawn(async move {
            let _guard = ActiveReflectorGuard {
                state: Arc::clone(&state),
                source_session_id: meta.session_id.clone(),
            };
            if let Err(err) = state
                .spawn_post_session_reflector(&meta, &source_session_path, &metrics, &reasons)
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

    async fn spawn_post_session_reflector(
        self: &Arc<Self>,
        source_meta: &SessionMeta,
        source_session_path: &str,
        metrics: &SessionMetrics,
        reasons: &[String],
    ) -> CoreResult<()> {
        // Hard PR-08 defense-in-depth guard.
        if source_meta.is_reflector {
            return Ok(());
        }

        let norm_ws = normalize_posix_path(&source_meta.workspace_path);
        let project_key = project_key_for_workspace(&norm_ws);
        let reflector_session_id = SessionId::from(self.rng().next_id("refl_sess"));
        let session_path = self.session_path_for_pub(&project_key, &reflector_session_id);

        let skill_instructions = self.load_self_reflect_skill_text(&norm_ws).await;
        let extra = match skill_instructions {
            Some(skill) => format!(
                "You are a strictly read-only post-session reflector (is_reflector=true, PR-08). \
                 Never modify files, commit, or trigger another reflector.\n\n{skill}"
            ),
            None => "You are a strictly read-only post-session reflector (is_reflector=true, PR-08). \
                 Never modify files, commit, or trigger another reflector. Prefer `nothing_notable` \
                 via `epsilon telemetry record` whenever no genuine harness defect occurred."
                .to_owned(),
        };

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
        // CRITICAL PR-08 INVARIANT: persisted on disk inside root SessionMeta BEFORE any turn runs!
        loop_cfg.is_reflector = true;

        let title = Some(format!("self-reflect: {}", source_meta.session_id));
        let agent = AgentLoop::create(
            self.agent_deps_pub(),
            loop_cfg,
            Some(reflector_session_id.clone()),
            project_key,
            self.config().default_model.clone(),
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
                expected_epoch: None,
                done_tx: Some(done_tx),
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

    async fn load_self_reflect_skill_text(&self, workspace_path: &str) -> Option<String> {
        let candidate = Path::new(workspace_path)
            .join("skills")
            .join("self-reflect")
            .join("SKILL.md");
        tokio::task::spawn_blocking(move || -> Option<String> {
            let meta = fs::symlink_metadata(&candidate).ok()?;
            if meta.file_type().is_symlink() || !meta.is_file() {
                return None;
            }
            let file = open_readonly_no_follow(&candidate).ok()?;
            let mut raw = Vec::new();
            file.take((MAX_REFLECT_SKILL_BYTES + 1) as u64)
                .read_to_end(&mut raw)
                .ok()?;
            if raw.len() > MAX_REFLECT_SKILL_BYTES {
                raw.truncate(MAX_REFLECT_SKILL_BYTES);
            }
            String::from_utf8(raw).ok()
        })
        .await
        .ok()
        .flatten()
    }

    async fn append_session_metrics(&self, metrics: &SessionMetrics) -> CoreResult<()> {
        let _guard = self.telemetry_lock().lock().await;
        let dir = self.telemetry_dir();
        let path = self.telemetry_sessions_path();
        let cloned = metrics.clone();
        tokio::task::spawn_blocking(move || append_private_jsonl_line(&dir, &path, &cloned))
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
        };

        // Fail-closed validation BEFORE emitting any Cards or persisting to disk (`PR-08`).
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
                }))
            }
            ReflectionStatus::DefectsFound => {
                if let Some(ref swarm_id) = resolved_swarm {
                    let swarm_exists = self.get_swarm(swarm_id).await.is_ok();
                    if explicit_swarm && !swarm_exists {
                        return Err(RpcError::new(
                            error_codes::NOT_FOUND,
                            format!("swarm '{swarm_id}' not found"),
                        ));
                    }
                    if swarm_exists {
                        let mut emitted_ids = Vec::with_capacity(record.findings.len());
                        for finding in &record.findings {
                            let card_id = self
                                .emit_reflection_finding_card(swarm_id, &record, finding)
                                .await?;
                            emitted_ids.push(card_id);
                        }
                        record.emitted_card_ids = emitted_ids;
                    }
                }

                record
                    .validate()
                    .map_err(|msg| RpcError::new(RpcError::INVALID_PARAMS, msg))?;
                self.append_reflection_record(&record)
                    .await
                    .map_err(map_core_err)?;

                Ok(json!({
                    "reflection": record,
                    "emitted_card_ids": record.emitted_card_ids,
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
            if let Some(since) = params.since_ms
                && m.recorded_at_ms < since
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

        let sessions = keep_tail(sessions, limit);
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

        let (to, kind) = match finding.target {
            ReflectionTarget::Owner => {
                let mut prompt = format!(
                    "Self-reflection finding on session `{}` (category: `{}`):\n\n{}\n\nEvidence:\n{}",
                    record.source_session_id, finding.category, finding.summary, finding.evidence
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

/// Append one compact JSONL line to a private `0600` non-symlink file inside a `0700` dir (`PR-08`).
pub(crate) fn append_private_jsonl_line<T: Serialize>(
    dir: &Path,
    path: &Path,
    value: &T,
) -> CoreResult<()> {
    ensure_private_dir_created(dir)?;
    let _ = ensure_non_symlink_regular_or_missing(path)?;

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
            let _ = fs::set_permissions(path, fs::Permissions::from_mode(0o600));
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
}
