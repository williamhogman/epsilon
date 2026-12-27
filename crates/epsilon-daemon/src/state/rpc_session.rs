//! Session, task, and schedule JSON-RPC handlers plus on-disk session loading and loop registration.

use std::collections::{BTreeMap, VecDeque};
use std::sync::{Arc, Mutex as StdMutex};

use epsilon_core::{
    AgentLoop, AgentLoopConfig, COORDINATOR_NAME, CoreError, CoreResult, CreateSwarmConfig,
    DEFAULT_MAX_WAKE_DEPTH, DEFAULT_MESH_SCOPE_ID, DiscoveryConfig, SessionTree, SwarmManager,
    SwarmPromptContext, SystemPromptInput, TurnRunSummary, USER_AGENT_AGENT_ID,
    USER_AGENT_SCOPE_ID, build_system_prompt, discover_context, format_boot_skills_prompt,
    is_ed25519_peer_id_hex, join_posix_path, normalize_posix_path, parse_project_cos_agent_id,
    project_cos_agent_id, project_cos_scope_id, resolve_boot_skills, validate_project_slug,
    validate_spawn_provenance,
};
use epsilon_proto::{
    AgentKind, AgentLifecycleState, AgentRecord, AssistantPart, BootSkillSnapshot,
    CausalProvenance, CosRecord, DaemonEvent, EntryId, EntryKind, EventScope, McpServerInfo,
    MemberState, ModelConfig, PeerId, PromptMode, RpcError, ScopeId, ScopeKind, ScopeNode,
    ScopePolicy, SessionEntry, SessionId, SessionState, SkillNamespace, SkillRef, SwarmId, TaskId,
    TaskInfo, TaskState, UserAgentPlacement, WorkspaceMode,
};
use futures::StreamExt;
use serde_json::{Value, json};
use tokio::sync::{Mutex as AsyncMutex, mpsc, oneshot};

use super::driver::{SessionDriverGuard, fail_pending_work};
use super::params::{
    ModelInput, OptionalSessionIdParams, ScheduleCancelParams, ScheduleCreateParams,
    SessionCancelParams, SessionCompactParams, SessionCreateParams, SessionIdParams,
    SessionListParams, SessionOpenParams, SessionPromoteParams, SessionPromptParams,
    SessionSetModelParams, SessionSetToolsParams, SessionSwitchBranchParams, TaskIdParams,
    TaskInputParams, TaskListParams, TaskStatusParams, apply_model_tool_overrides, error_codes,
    map_core_err, map_serde_err, parse_optional_params, parse_params, resolve_updated_model_config,
    validate_id_slug, validate_model_config_rpc,
};
use super::{
    CachedDiskSessionSummary, CallerIdentity, DEFAULT_COMPACT_KEEP_RECENT, DaemonState,
    DispatchState, PendingSessionWork, SessionRecord, SessionSnapshot, SessionSummary,
    TurnWaitOutcome, project_key_for_workspace, sanitize_id_component,
};

#[cfg(test)]
mod task_list_tests;

/// Headroom reserved below `MAX_FRAME_BYTES` for JSON-RPC/event framing envelopes and metadata.
pub(super) const SESSION_OPEN_FRAME_HEADROOM_BYTES: usize = 512 * 1024;
/// Absolute hard ceiling for a single `session.open` or `SnapshotCatchUp` payload (15.5 MiB).
pub(super) const MAX_SESSION_OPEN_RESPONSE_BYTES: usize =
    crate::server::MAX_FRAME_BYTES - SESSION_OPEN_FRAME_HEADROOM_BYTES;
/// Default serialized byte budget for `session.open` responses (4 MiB).
pub(super) const DEFAULT_SESSION_OPEN_MAX_BYTES: usize = 4 * 1024 * 1024;
/// Default serialized byte budget for `SnapshotCatchUp` session payloads (4 MiB).
pub(super) const DEFAULT_SESSION_CATCHUP_MAX_BYTES: usize = DEFAULT_SESSION_OPEN_MAX_BYTES;

#[derive(Default)]
struct ByteCounter(usize);

impl std::io::Write for ByteCounter {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.0 = self.0.saturating_add(buf.len());
        Ok(buf.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

fn serialized_json_len_core<T: serde::Serialize + ?Sized>(v: &T) -> CoreResult<usize> {
    let mut counter = ByteCounter::default();
    serde_json::to_writer(&mut counter, v)
        .map_err(|err| CoreError::InvalidState(format!("JSON serialization failed: {err}")))?;
    Ok(counter.0)
}

pub(super) fn serialized_json_len<T: serde::Serialize + ?Sized>(v: &T) -> Result<usize, RpcError> {
    let mut counter = ByteCounter::default();
    serde_json::to_writer(&mut counter, v).map_err(map_serde_err)?;
    Ok(counter.0)
}

/// Build a byte-bounded `SnapshotCatchUp` payload for `EventScope::Session` (`PR-05`, `EPS-TRIAGE-005`).
///
/// Full sessions fitting within `DEFAULT_SESSION_CATCHUP_MAX_BYTES` (4 MiB) are emitted intact
/// for 100% backward compatibility. Larger sessions are clamped to the newest chronological
/// active-branch tail entries fitting within the budget while always including root `meta`,
/// `total_entries`, `returned_entries`, `has_more`, `next_before_id`, `truncated_by_bytes`,
/// and `latest_seq` — guaranteeing a catch-up frame NEVER exceeds `MAX_FRAME_BYTES`.
pub(super) fn build_session_catchup_snapshot(
    summary: SessionSummary,
    tree: &SessionTree,
    latest_seq: u64,
) -> Value {
    let soft_budget = DEFAULT_SESSION_CATCHUP_MAX_BYTES;
    let hard_budget = MAX_SESSION_OPEN_RESPONSE_BYTES;
    let total_entries = tree.len();
    let meta = tree.root_meta();

    let mut payload = serde_json::Map::with_capacity(12);
    payload.insert("found".to_owned(), json!(true));
    payload.insert(
        "session".to_owned(),
        serde_json::to_value(&summary).unwrap_or(Value::Null),
    );
    payload.insert(
        "meta".to_owned(),
        serde_json::to_value(meta).unwrap_or(Value::Null),
    );
    payload.insert("entries".to_owned(), json!([]));
    payload.insert("active_branch_ids".to_owned(), json!([]));
    payload.insert("total_entries".to_owned(), json!(total_entries));
    payload.insert("returned_entries".to_owned(), json!(0usize));
    payload.insert("has_more".to_owned(), json!(false));
    payload.insert("truncated_by_bytes".to_owned(), json!(false));
    payload.insert("latest_seq".to_owned(), json!(latest_seq));

    let base_bytes = serialized_json_len_core(&payload)
        .unwrap_or(0)
        .saturating_add(1024);

    // Fast path: measure full session (all entries + active_branch_ids) and emit intact when <= 4 MiB.
    let active_branch = tree.active_branch().unwrap_or_default();
    let mut full_bytes = base_bytes;
    let mut fits_full = true;
    for id in tree.entry_ids() {
        if let Some(entry) = tree.get(id) {
            let cost = serialized_json_len_core(entry)
                .unwrap_or(usize::MAX)
                .saturating_add(1);
            full_bytes = full_bytes.saturating_add(cost);
            if full_bytes > soft_budget {
                fits_full = false;
                break;
            }
        }
    }
    if fits_full {
        for entry in &active_branch {
            let id_cost = serialized_json_len_core(&entry.id)
                .unwrap_or(usize::MAX)
                .saturating_add(1);
            full_bytes = full_bytes.saturating_add(id_cost);
            if full_bytes > soft_budget {
                fits_full = false;
                break;
            }
        }
    }

    if fits_full {
        let entries: Vec<&SessionEntry> = tree
            .entry_ids()
            .iter()
            .filter_map(|id| tree.get(id))
            .collect();
        let active_branch_ids: Vec<&EntryId> = active_branch.iter().map(|e| &e.id).collect();
        let returned_entries = entries.len();
        payload.insert(
            "entries".to_owned(),
            serde_json::to_value(&entries).unwrap_or_else(|_| json!([])),
        );
        payload.insert(
            "active_branch_ids".to_owned(),
            serde_json::to_value(&active_branch_ids).unwrap_or_else(|_| json!([])),
        );
        payload.insert("returned_entries".to_owned(), json!(returned_entries));
        payload.insert("has_more".to_owned(), json!(false));
        payload.insert("truncated_by_bytes".to_owned(), json!(false));
    } else {
        let mut used_bytes = base_bytes;
        let mut truncated_by_bytes = false;
        let mut oversized_entry_id: Option<EntryId> = None;

        let tail_res = tree.active_branch_tail_while(None, None, |entry, page_len| {
            let entry_bytes = serialized_json_len_core(entry)?.saturating_add(1);
            let id_bytes = serialized_json_len_core(&entry.id)?.saturating_add(1);
            let cost = entry_bytes.saturating_add(id_bytes);
            if used_bytes.saturating_add(cost) > soft_budget {
                if page_len == 0 {
                    if base_bytes.saturating_add(cost) <= hard_budget {
                        used_bytes = base_bytes.saturating_add(cost);
                        if entry.parent_id.is_some() {
                            truncated_by_bytes = true;
                        }
                        Ok(true)
                    } else {
                        oversized_entry_id = Some(entry.id.clone());
                        truncated_by_bytes = true;
                        Ok(false)
                    }
                } else {
                    truncated_by_bytes = true;
                    Ok(false)
                }
            } else {
                used_bytes = used_bytes.saturating_add(cost);
                Ok(true)
            }
        });

        match tail_res {
            Ok(tail) => {
                let returned_entries = tail.entries.len();
                let active_branch_ids: Vec<&EntryId> = tail.entries.iter().map(|e| &e.id).collect();
                payload.insert(
                    "entries".to_owned(),
                    serde_json::to_value(&tail.entries).unwrap_or_else(|_| json!([])),
                );
                payload.insert(
                    "active_branch_ids".to_owned(),
                    serde_json::to_value(&active_branch_ids).unwrap_or_else(|_| json!([])),
                );
                payload.insert("returned_entries".to_owned(), json!(returned_entries));
                payload.insert("has_more".to_owned(), json!(tail.has_more));
                payload.insert("truncated_by_bytes".to_owned(), json!(truncated_by_bytes));
                if let Some(next_before) = tail.next_before_id {
                    payload.insert("next_before_id".to_owned(), json!(next_before));
                } else if let Some(ref oversized_id) = oversized_entry_id
                    && tree
                        .get(oversized_id)
                        .and_then(|e| e.parent_id.as_ref())
                        .is_some()
                {
                    payload.insert("next_before_id".to_owned(), json!(oversized_id));
                }
                if let Some(oversized_id) = oversized_entry_id {
                    payload.insert("oversized_entry_id".to_owned(), json!(oversized_id));
                }
            }
            Err(_) => {
                payload.insert("has_more".to_owned(), json!(total_entries > 0));
                payload.insert("truncated_by_bytes".to_owned(), json!(true));
            }
        }
    }

    // Final defense-in-depth: NEVER emit a SnapshotCatchUp frame exceeding MAX_FRAME_BYTES.
    let final_val = Value::Object(payload);
    let final_bytes = serialized_json_len_core(&final_val).unwrap_or(usize::MAX);
    if final_bytes.saturating_add(512) <= crate::server::MAX_FRAME_BYTES {
        return final_val;
    }

    json!({
        "found": true,
        "session": summary,
        "meta": meta,
        "entries": [],
        "active_branch_ids": [],
        "total_entries": total_entries,
        "returned_entries": 0,
        "has_more": total_entries > 0,
        "truncated_by_bytes": true,
        "latest_seq": latest_seq,
    })
}

impl DaemonState {
    pub(crate) async fn rpc_session_create(
        self: &Arc<Self>,
        params: Value,
    ) -> Result<Value, RpcError> {
        let params: SessionCreateParams = parse_params(params)?;
        let effective_mode = params.workspace_mode.unwrap_or(WorkspaceMode::Inherit);
        if matches!(
            effective_mode,
            WorkspaceMode::Inherit | WorkspaceMode::Worktree | WorkspaceMode::Fork
        ) && params.workspace_path.trim().is_empty()
        {
            return Err(RpcError::new(
                RpcError::INVALID_PARAMS,
                "workspace_path must not be empty",
            ));
        }
        if let Some(ref sid) = params.session_id {
            validate_id_slug("session_id", sid.as_str())?;
        }
        if let Some(ref swid) = params.swarm_id {
            validate_id_slug("swarm_id", swid.as_str())?;
        }
        if let Some(ref proj) = params.project {
            validate_project_slug(proj.as_str()).map_err(map_core_err)?;
        }
        if let Some(ref pinned) = params.pinned_node {
            PeerId::parse(pinned.as_str())
                .map_err(|msg| RpcError::new(RpcError::INVALID_PARAMS, msg))?;
        }

        let mut parsed_skills: Vec<SkillRef> = Vec::with_capacity(params.skills.len());
        for raw_skill in &params.skills {
            let parsed: SkillRef = raw_skill
                .parse()
                .map_err(|msg: String| RpcError::new(RpcError::INVALID_PARAMS, msg))?;
            parsed_skills.push(parsed);
        }

        let session_id = params
            .session_id
            .unwrap_or_else(|| SessionId::from(self.rng.next_id("sess")));
        let agent_scope_id = match params.scope_id {
            Some(explicit) => ScopeId::new(explicit.as_str())
                .map_err(|msg| RpcError::new(RpcError::INVALID_PARAMS, msg))?,
            None => derive_scope_id_for_session(&session_id),
        };

        // Resolve parent scope, inheritable ScopePolicy, and authorization ScopeKind (`OPP-03`).
        let (parent_scope_id, effective_policy, auth_scope_kind) = {
            let mut scopes = self.scope_store.lock().await;
            scopes.ensure_mesh_root(self.clock.now_ms());
            let parent_id = if let Some(ref explicit_parent) = params.parent_scope_id {
                let valid = ScopeId::new(explicit_parent.as_str())
                    .map_err(|msg| RpcError::new(RpcError::INVALID_PARAMS, msg))?;
                if scopes.get_scope(&valid).is_none() {
                    return Err(RpcError::new(
                        error_codes::NOT_FOUND,
                        format!("parent scope '{valid}' not found"),
                    ));
                }
                valid
            } else if let Some(ref proj) = params.project {
                let candidate = ScopeId::new(proj.as_str())
                    .map_err(|msg| RpcError::new(RpcError::INVALID_PARAMS, msg))?;
                if scopes.get_scope(&candidate).is_none() {
                    return Err(RpcError::new(
                        error_codes::NOT_FOUND,
                        format!("project scope '{candidate}' not found"),
                    ));
                }
                candidate
            } else {
                ScopeId::from(DEFAULT_MESH_SCOPE_ID)
            };

            let policy = scopes.effective_policy(&parent_id).map_err(map_core_err)?;
            let is_mesh_parent = scopes
                .is_mesh_level_scope(&parent_id)
                .map_err(map_core_err)?;
            let kind_for_auth = if is_mesh_parent {
                ScopeKind::Mesh
            } else {
                ScopeKind::Agent
            };
            (parent_id, policy, kind_for_auth)
        };

        // Enforce daemon-side causal provenance (sticky no_recurse, cycles, max_wake_depth, `PR-08`).
        let max_wake_depth = effective_policy
            .max_wake_depth
            .unwrap_or(DEFAULT_MAX_WAKE_DEPTH);
        let requested_no_recurse = params.no_recurse.unwrap_or(false)
            || params.is_reflector.unwrap_or(false)
            || parsed_skills
                .iter()
                .any(|s| s.namespace == SkillNamespace::Builtin && s.name == "self-reflect");
        let validated_provenance: Option<CausalProvenance> = if params.provenance.is_some()
            || params.trigger_op_id.is_some()
            || requested_no_recurse
        {
            let trigger_id = params
                .trigger_op_id
                .clone()
                .unwrap_or_else(|| self.rng.next_id("spawn"));
            Some(
                validate_spawn_provenance(
                    params.provenance.as_ref(),
                    &trigger_id,
                    max_wake_depth,
                    requested_no_recurse,
                )
                .map_err(map_core_err)?,
            )
        } else {
            None
        };

        let explicit_model = params.model.is_some();
        let mut model = params
            .model
            .map(ModelInput::into_config)
            .or_else(|| effective_policy.default_model.clone())
            .unwrap_or_else(|| self.default_model());
        apply_model_tool_overrides(
            &mut model,
            params.google_search,
            params.url_context,
            params.code_execution,
            params.cached_content.map(Some),
            params.persistent_mode,
        )?;
        validate_model_config_rpc(&model)?;
        // Fail closed when an explicit model is requested whose provider is not configured.
        // Omitted-model `session.create` stays allowed so bare `epsilon` TUI startup can open
        // and display its auth warning banner.
        if explicit_model {
            self.ensure_provider_configured_for_model(&model)?;
        }

        let _load_guard = self.session_load_lock.write().await;
        if self.sessions.lock().await.contains_key(&session_id) {
            return Err(RpcError::new(
                error_codes::INVALID_STATE,
                format!("session '{session_id}' already exists"),
            ));
        }

        // Provision workspace according to the orthogonal WorkspaceMode (`OPP-03`, ADR 0021).
        let (norm_ws, provisioned_branch) = match effective_mode {
            WorkspaceMode::Inherit => (normalize_posix_path(&params.workspace_path), None),
            WorkspaceMode::None => {
                let handle = self
                    .workspace
                    .create("", agent_scope_id.as_str(), WorkspaceMode::None)
                    .await
                    .map_err(map_core_err)?;
                let ws = normalize_posix_path(&handle.path);
                let _ = self.fs.create_dir_all(&ws).await;
                (ws, handle.branch)
            }
            WorkspaceMode::Isolated => {
                let home_str = self.config.home_dir.to_string_lossy().into_owned();
                let handle = self
                    .workspace
                    .create(&home_str, agent_scope_id.as_str(), WorkspaceMode::Isolated)
                    .await
                    .map_err(map_core_err)?;
                let ws = normalize_posix_path(&handle.path);
                let _ = self
                    .fs
                    .create_dir_all(&join_posix_path(&ws, "memory"))
                    .await;
                (ws, handle.branch)
            }
            WorkspaceMode::Worktree | WorkspaceMode::Fork => {
                let base_ws = normalize_posix_path(&params.workspace_path);
                let handle = self
                    .workspace
                    .create(&base_ws, agent_scope_id.as_str(), effective_mode)
                    .await
                    .map_err(map_core_err)?;
                (normalize_posix_path(&handle.path), handle.branch)
            }
        };

        let project_key = project_key_for_workspace(&norm_ws);
        let session_path = self.session_path_for(&project_key, &session_id);
        if self.fs.exists(&session_path).await.map_err(map_core_err)? {
            return Err(RpcError::new(
                error_codes::INVALID_STATE,
                format!("session file '{session_path}' already exists"),
            ));
        }

        let agent_name = params.agent_name.unwrap_or_else(|| "solo".to_owned());

        // Discover context (`AGENTS.md`, skills, `memory/MEMORY.md`) and resolve boot skills (`OPP-10`).
        let discovery_cfg = DiscoveryConfig::new(
            self.config.global_config_dir.to_string_lossy().as_ref(),
            &norm_ws,
        );
        let discovery = discover_context(self.fs.as_ref(), &discovery_cfg)
            .await
            .unwrap_or_default();
        let boot_snapshots: Vec<BootSkillSnapshot> = if parsed_skills.is_empty() {
            Vec::new()
        } else {
            resolve_boot_skills(
                &discovery,
                &parsed_skills,
                &effective_policy,
                auth_scope_kind,
            )
            .map_err(map_core_err)?
        };

        let boot_prompt = format_boot_skills_prompt(&boot_snapshots);
        let combined_extra: Option<String> =
            match (boot_prompt.is_empty(), params.extra_instructions.as_deref()) {
                (true, None) => None,
                (true, Some(extra)) => Some(extra.to_owned()),
                (false, None) => Some(boot_prompt),
                (false, Some(extra)) if extra.trim().is_empty() => Some(boot_prompt),
                (false, Some(extra)) => Some(format!("{boot_prompt}\n{extra}")),
            };

        let mcp_servers: Vec<McpServerInfo> = match self.mcp_client_for(Some(&norm_ws)).await {
            Ok(client) => client.list_servers().await.unwrap_or_default(),
            Err(_) => Vec::new(),
        };
        let swarm_ctx = params.swarm_id.as_ref().map(|sid| SwarmPromptContext {
            swarm_id: sid.clone(),
            agent_name: agent_name.clone(),
        });
        let system_instruction = build_system_prompt(&SystemPromptInput {
            workspace_path: &norm_ws,
            discovery: &discovery,
            mcp_servers: &mcp_servers,
            swarm: swarm_ctx.as_ref(),
            extra_instructions: combined_extra.as_deref(),
        });

        let mut loop_cfg = AgentLoopConfig::new(
            &session_path,
            &norm_ws,
            self.config.logs_dir.to_string_lossy().as_ref(),
            self.config.socket_path.to_string_lossy().as_ref(),
        );
        let session_caller_scope = params
            .swarm_id
            .as_ref()
            .map(|sid| ScopeId::from(sid.as_str()))
            .unwrap_or_else(|| agent_scope_id.clone());
        let session_caller_token = self.mint_session_caller_token(CallerIdentity {
            session_id: session_id.clone(),
            scope_id: session_caller_scope.clone(),
            swarm_id: params.swarm_id.clone(),
            member_name: Some(agent_name.clone()),
            role_or_skill: if params.swarm_id.is_some() {
                agent_name.clone()
            } else {
                "solo".to_owned()
            },
        });
        loop_cfg.agent_name = agent_name.clone();
        loop_cfg.swarm_id = params.swarm_id.clone();
        loop_cfg.scope_id = Some(session_caller_scope);
        loop_cfg.caller_token = Some(session_caller_token);
        loop_cfg.system_instruction = Some(system_instruction);
        loop_cfg.is_reflector = params.is_reflector.unwrap_or(false)
            || validated_provenance
                .as_ref()
                .is_some_and(|p| p.no_recurse_inherited);
        loop_cfg.auto_compact_prompt_tokens = self.config.auto_compact_prompt_tokens;
        loop_cfg.auto_compact_keep_recent = self.config.auto_compact_keep_recent;
        let swarm_direnv = if let Some(ref sid) = params.swarm_id {
            if let Some(swarm_arc) = self.swarms.lock().await.get(sid).cloned() {
                swarm_arc.lock().await.direnv_mode()
            } else {
                None
            }
        } else {
            None
        };
        loop_cfg.direnv_mode = self
            .resolve_effective_direnv_mode(
                params.direnv_mode,
                swarm_direnv,
                params.project.as_ref(),
                &norm_ws,
                loop_cfg.is_reflector,
            )
            .await;

        let agent = AgentLoop::create(
            self.agent_deps(),
            loop_cfg,
            Some(session_id.clone()),
            project_key,
            model.clone(),
            params.title.clone(),
        )
        .await
        .map_err(map_core_err)?;

        let record = self.register_agent_loop(agent).await;
        let summary = record.summary();

        // Register unified ScopeNode + AgentRecord + BootSkillSnapshots + CausalProvenance in ScopeStore.
        let display_name = summary
            .title
            .clone()
            .filter(|t| !t.trim().is_empty())
            .unwrap_or_else(|| summary.session_id.as_str().to_owned());
        let agent_id = summary.session_id.as_str().to_owned();
        let mut scope_policy = ScopePolicy::default();
        if let Some(persistent) = params.persistent {
            scope_policy.persistent = Some(persistent);
        }
        {
            let mut scopes = self.scope_store.lock().await;
            scopes.ensure_mesh_root(summary.created_at_ms);
            let scope_node = ScopeNode {
                scope_id: agent_scope_id.clone(),
                parent_id: Some(parent_scope_id),
                kind: ScopeKind::Agent,
                label: display_name.clone(),
                policy: scope_policy,
                workspace_mode: effective_mode,
                pinned_node: params.pinned_node.clone(),
                created_at_ms: summary.created_at_ms,
            };
            scopes.upsert_scope(scope_node).map_err(map_core_err)?;
            scopes
                .upsert_agent(AgentRecord {
                    agent_id: agent_id.clone(),
                    session_id: summary.session_id.clone(),
                    kind: AgentKind::Solo,
                    name: display_name,
                    state: AgentLifecycleState::from(summary.state),
                    model: summary.model.clone(),
                    workspace_path: summary.workspace_path.clone(),
                    workspace_mode: params.workspace_mode,
                    branch: provisioned_branch,
                    project: params.project,
                    swarm_id: summary.swarm_id.clone(),
                    host_peer: params.pinned_node,
                    parent: None,
                    depth: 0,
                    epoch: None,
                    created_at_ms: summary.created_at_ms,
                })
                .map_err(map_core_err)?;
            scopes
                .set_agent_scope(&agent_id, agent_scope_id)
                .map_err(map_core_err)?;
            if !boot_snapshots.is_empty() {
                scopes
                    .set_agent_boot_skills(&agent_id, boot_snapshots)
                    .map_err(map_core_err)?;
            }
            if let Some(prov) = validated_provenance {
                scopes.set_agent_provenance(&agent_id, prov);
            }
        }
        self.persist_scope_store().await.map_err(map_core_err)?;

        serde_json::to_value(summary).map_err(map_serde_err)
    }

    pub(super) async fn rpc_session_list(&self, params: Value) -> Result<Value, RpcError> {
        let params: SessionListParams = parse_optional_params(params)?;
        let ws_filter = params.workspace_path.as_deref().map(normalize_posix_path);
        let mut sessions = self
            .collect_session_summaries(ws_filter.as_deref())
            .await
            .map_err(map_core_err)?;
        if !params.include_system {
            sessions.retain(|s| !is_background_system_session(s));
        }
        Ok(json!({ "sessions": sessions }))
    }

    pub(super) async fn rpc_session_open(
        self: &Arc<Self>,
        params: Value,
    ) -> Result<Value, RpcError> {
        let params: SessionOpenParams = parse_params(params)?;
        validate_id_slug("session_id", params.session_id.as_str())?;
        if params.max_bytes == Some(0) {
            return Err(RpcError::new(
                RpcError::INVALID_PARAMS,
                "max_bytes must be at least 1",
            ));
        }
        let record = self
            .ensure_session_loaded(&params.session_id)
            .await
            .map_err(map_core_err)?;

        let include_active_branch = params.include_active_branch.unwrap_or(true);
        let tail_limit = params.tail_limit;
        let before_entry_id = params.before_entry_id.as_ref();
        let soft_budget = params
            .max_bytes
            .map(|b| b.min(MAX_SESSION_OPEN_RESPONSE_BYTES))
            .unwrap_or(DEFAULT_SESSION_OPEN_MAX_BYTES);
        let hard_budget = MAX_SESSION_OPEN_RESPONSE_BYTES;

        let build_open_payload = |summary: SessionSummary,
                                  tree: &SessionTree,
                                  latest_seq: u64|
         -> Result<Value, RpcError> {
            let total_entries = tree.len();
            let meta = tree.root_meta();
            let mut payload = serde_json::Map::with_capacity(11);
            payload.insert(
                "session".to_owned(),
                serde_json::to_value(summary).map_err(map_serde_err)?,
            );
            payload.insert(
                "meta".to_owned(),
                serde_json::to_value(meta).map_err(map_serde_err)?,
            );
            payload.insert("entries".to_owned(), json!([]));
            if include_active_branch {
                payload.insert("active_branch".to_owned(), json!([]));
            }
            payload.insert("total_entries".to_owned(), json!(total_entries));
            payload.insert("returned_entries".to_owned(), json!(0usize));
            payload.insert("has_more".to_owned(), json!(false));
            payload.insert("truncated_by_bytes".to_owned(), json!(false));
            payload.insert("latest_seq".to_owned(), json!(latest_seq));

            let base_bytes = serialized_json_len(&payload)?.saturating_add(512);

            let mut use_full_tree = tail_limit.is_none() && before_entry_id.is_none();
            let mut cached_branch: Option<Vec<&SessionEntry>> = None;
            if use_full_tree {
                let mut full_bytes = base_bytes;
                for id in tree.entry_ids() {
                    if let Some(entry) = tree.get(id) {
                        full_bytes = full_bytes
                            .saturating_add(serialized_json_len(entry)?.saturating_add(1));
                        if full_bytes > soft_budget {
                            use_full_tree = false;
                            break;
                        }
                    }
                }
                if use_full_tree && include_active_branch {
                    let branch = tree.active_branch().map_err(map_core_err)?;
                    for entry in &branch {
                        full_bytes = full_bytes
                            .saturating_add(serialized_json_len(entry)?.saturating_add(1));
                        if full_bytes > soft_budget {
                            use_full_tree = false;
                            break;
                        }
                    }
                    if use_full_tree {
                        cached_branch = Some(branch);
                    }
                }
            }

            if use_full_tree {
                let entries: Vec<&SessionEntry> = tree
                    .entry_ids()
                    .iter()
                    .filter_map(|id| tree.get(id))
                    .collect();
                let returned_entries = entries.len();
                payload.insert(
                    "entries".to_owned(),
                    serde_json::to_value(&entries).map_err(map_serde_err)?,
                );
                if include_active_branch {
                    let branch = match cached_branch {
                        Some(b) => b,
                        None => tree.active_branch().map_err(map_core_err)?,
                    };
                    payload.insert(
                        "active_branch".to_owned(),
                        serde_json::to_value(&branch).map_err(map_serde_err)?,
                    );
                }
                payload.insert("returned_entries".to_owned(), json!(returned_entries));
                payload.insert("has_more".to_owned(), json!(false));
                payload.insert("truncated_by_bytes".to_owned(), json!(false));
            } else {
                let multiplier = if include_active_branch {
                    2usize
                } else {
                    1usize
                };
                let mut used_bytes = base_bytes;
                let mut truncated_by_bytes = false;
                let tail = tree
                    .active_branch_tail_while(before_entry_id, tail_limit, |entry, page_len| {
                        let entry_bytes = serialized_json_len_core(entry)?.saturating_add(1);
                        let cost = entry_bytes.saturating_mul(multiplier);
                        if used_bytes.saturating_add(cost) > soft_budget {
                            if page_len == 0 {
                                if base_bytes.saturating_add(cost) <= hard_budget {
                                    used_bytes = base_bytes.saturating_add(cost);
                                    if entry.parent_id.is_some() {
                                        truncated_by_bytes = true;
                                    }
                                    Ok(true)
                                } else {
                                    Err(CoreError::InvalidState(format!(
                                        "session entry '{}' serialized size ({} bytes, include_active_branch={}) exceeds RPC frame limit ({} bytes); retry with include_active_branch=false or read session.jsonl directly",
                                        entry.id,
                                        entry_bytes,
                                        include_active_branch,
                                        crate::server::MAX_FRAME_BYTES
                                    )))
                                }
                            } else {
                                truncated_by_bytes = true;
                                Ok(false)
                            }
                        } else {
                            used_bytes = used_bytes.saturating_add(cost);
                            Ok(true)
                        }
                    })
                    .map_err(map_core_err)?;
                // Serialize directly from `&SessionEntry` references without deep cloning.
                let returned_entries = tail.entries.len();
                let entries_val = serde_json::to_value(&tail.entries).map_err(map_serde_err)?;
                if include_active_branch {
                    payload.insert("active_branch".to_owned(), entries_val.clone());
                }
                payload.insert("entries".to_owned(), entries_val);
                payload.insert("returned_entries".to_owned(), json!(returned_entries));
                payload.insert("has_more".to_owned(), json!(tail.has_more));
                payload.insert("truncated_by_bytes".to_owned(), json!(truncated_by_bytes));
                if let Some(next_before) = tail.next_before_id {
                    payload.insert("next_before_id".to_owned(), json!(next_before));
                }
            }

            let final_val = Value::Object(payload);
            let final_bytes = serialized_json_len(&final_val)?;
            if final_bytes.saturating_add(256) > crate::server::MAX_FRAME_BYTES {
                return Err(map_core_err(CoreError::InvalidState(format!(
                    "session.open response ({final_bytes} bytes) exceeds RPC frame limit ({} bytes)",
                    crate::server::MAX_FRAME_BYTES
                ))));
            }
            Ok(final_val)
        };

        // Never stall chat switches behind an active LLM/tool turn holding `record.agent` (`BE-1`).
        let latest_seq = self.events.latest_seq();
        if let Ok(agent) = record.agent.try_lock() {
            let summary = build_summary_from_agent(&agent);
            return build_open_payload(summary, agent.tree(), latest_seq);
        }
        {
            let snap = record
                .snapshot
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            if let Some(ref tree) = snap.tree {
                return build_open_payload(snap.summary.clone(), tree, latest_seq);
            }
        }
        let summary = record.summary();
        let raw = self
            .fs
            .read_to_string(&summary.session_path)
            .await
            .map_err(map_core_err)?;
        let mut tree = SessionTree::from_jsonl(&raw).map_err(map_core_err)?;
        if let Some(head) = summary.head_id.as_ref() {
            let _ = tree.switch_branch(head);
        }
        build_open_payload(summary, &tree, latest_seq)
    }

    pub(super) async fn rpc_session_prompt(
        self: &Arc<Self>,
        params: Value,
    ) -> Result<Value, RpcError> {
        let params: SessionPromptParams = parse_params(params)?;
        validate_id_slug("session_id", params.session_id.as_str())?;
        if params.text.trim().is_empty() {
            return Err(RpcError::new(
                RpcError::INVALID_PARAMS,
                "prompt text must not be empty",
            ));
        }
        if let Some(ref pid) = params.prompt_id
            && (pid.trim().is_empty() || pid.len() > 128)
        {
            return Err(RpcError::new(
                RpcError::INVALID_PARAMS,
                "prompt_id must be a non-empty string of at most 128 bytes",
            ));
        }
        if self.is_session_killed(&params.session_id) {
            return Err(RpcError::new(
                error_codes::INVALID_STATE,
                format!(
                    "session '{}' belongs to a killed worker and cannot accept prompts",
                    params.session_id
                ),
            ));
        }
        let record = self
            .ensure_session_loaded(&params.session_id)
            .await
            .map_err(map_core_err)?;

        // Fail closed if targeting a disabled or fenced remote CoS instance (`PR-08`).
        if let Some(ref cos_id) = record.cos_id {
            let cos_rec = self
                .cos_registry
                .lock()
                .await
                .get(cos_id)
                .await
                .map_err(map_core_err)?
                .ok_or_else(|| {
                    RpcError::new(
                        error_codes::NOT_FOUND,
                        format!("CoS '{cos_id}' is not initialized"),
                    )
                })?;
            if !cos_rec.enabled {
                return Err(RpcError::new(
                    error_codes::INVALID_STATE,
                    format!(
                        "CoS '{cos_id}' is disabled; enable it via cos.enable before prompting"
                    ),
                ));
            }
            let pinned_server = match &cos_rec.placement {
                UserAgentPlacement::Pinned { server_id } => server_id.as_str(),
            };
            if is_ed25519_peer_id_hex(pinned_server) {
                let local_peer = self.load_or_generate_bus_identity_key().await?.peer_id();
                self.cos_registry
                    .lock()
                    .await
                    .instance(cos_id)
                    .map_err(map_core_err)?
                    .assert_active_home_writer(local_peer.as_str())
                    .await
                    .map_err(map_core_err)?;
            }
        }

        // Fail closed on exhausted project token budgets before enqueuing a turn ([D62]).
        self.check_session_project_budget(&record)
            .await
            .map_err(map_core_err)?;

        if let Some(ref swid) = record.swarm_id {
            self.notify_swarm_activity(swid).await;
        }

        // Cancel any matching `Once` timers with `cancel_on: "any" | "user"`.
        {
            let mut sched = self.scheduler.lock().await;
            let cancelled = sched.notify_message(&params.session_id, "user");
            if !cancelled.is_empty() {
                let path = self.config.scheduler_path.to_string_lossy().into_owned();
                let _ = sched.save(self.fs.as_ref(), &path).await;
            }
        }

        let mode = params.mode.unwrap_or(PromptMode::Normal);
        let wait = params.wait.unwrap_or(false);

        let (done_tx, done_rx) = if wait {
            let (tx, rx) = oneshot::channel();
            (Some(tx), Some(rx))
        } else {
            (None, None)
        };

        let was_running = self.enqueue_session_work(
            record,
            PendingSessionWork::Prompt {
                text: params.text,
                mode,
                prompt_id: params.prompt_id,
                expected_epoch: None,
                from: None,
                delegated_by: None,
                done_tx,
                idempotency_key: None,
            },
            mode == PromptMode::Steer,
        );

        if let Some(rx) = done_rx {
            let summary = rx
                .await
                .map_err(|_| {
                    RpcError::new(
                        RpcError::INTERNAL_ERROR,
                        "session turn runner dropped before completing",
                    )
                })?
                .map_err(map_core_err)?;
            return Ok(json!({
                "session_id": params.session_id,
                "accepted": true,
                "mode": mode,
                "was_running": was_running,
                "summary": {
                    "model_turns": summary.model_turns,
                    "tool_calls_executed": summary.tool_calls_executed,
                    "tool_calls_skipped": summary.tool_calls_skipped,
                    "cancelled": summary.cancelled,
                    "total_usage": summary.total_usage,
                    "final_state": summary.final_state,
                }
            }));
        }

        Ok(json!({
            "session_id": params.session_id,
            "accepted": true,
            "mode": mode,
            "was_running": was_running,
        }))
    }

    pub(super) async fn rpc_session_cancel(
        self: &Arc<Self>,
        params: Value,
    ) -> Result<Value, RpcError> {
        let params: SessionCancelParams = parse_params(params)?;
        validate_id_slug("session_id", params.session_id.as_str())?;
        let record = self
            .ensure_session_loaded(&params.session_id)
            .await
            .map_err(map_core_err)?;

        // Cover all active/queued windows under the dispatch lock (`QUEUE-02`):
        // - Active turn, active compaction, or popped work awaiting `record.agent.lock()`
        //   (`in_turn || in_compact || pending_turn`): arm `control.request_cancel` so the
        //   in-flight driver/compaction consumes the cancel before executing any prompt.
        // - Spawned driver not yet holding popped work (`running` only, Window A): drain queued
        //   prompts and enqueue `ConsumeCancel` at the front of `inbox` instead of arming
        //   `control.request_cancel` on an empty inbox so any subsequent prompt submitted after
        //   `session.cancel` executes cleanly after `ConsumeCancel`.
        // - Genuinely idle (`!running && !in_turn && !in_compact && !pending_turn`): never arm
        //   `control.request_cancel` so future prompts are never poisoned.
        let (armed_driver, drained_prompt_waiters) = {
            let mut dispatch = record
                .dispatch
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            let mut drained_prompt_waiters = Vec::new();
            if dispatch.in_turn
                || dispatch.in_compact
                || dispatch.pending_turn
                || dispatch.running
                || !dispatch.inbox.is_empty()
            {
                let mut retained = VecDeque::with_capacity(dispatch.inbox.len());
                while let Some(item) = dispatch.inbox.pop_front() {
                    match item {
                        PendingSessionWork::Prompt { done_tx, .. } => {
                            if let Some(tx) = done_tx {
                                drained_prompt_waiters.push(tx);
                            }
                        }
                        PendingSessionWork::RunExistingHead { .. } => {}
                        other => retained.push_back(other),
                    }
                }
                dispatch.inbox = retained;
                record.control().clear_pending_queues();
            }

            let armed = if dispatch.in_turn || dispatch.in_compact || dispatch.pending_turn {
                record.control().request_cancel(params.reason.clone());
                dispatch.pending_cancel_reason = params.reason.clone();
                true
            } else if dispatch.running {
                dispatch.pending_cancel_reason = params.reason.clone();
                if !matches!(
                    dispatch.inbox.front(),
                    Some(PendingSessionWork::ConsumeCancel)
                ) {
                    dispatch.inbox.push_front(PendingSessionWork::ConsumeCancel);
                }
                true
            } else {
                false
            };
            (armed, drained_prompt_waiters)
        };
        for tx in drained_prompt_waiters {
            let _ = tx.send(Ok(TurnWaitOutcome {
                summary: TurnRunSummary {
                    cancelled: true,
                    final_state: SessionState::Idle,
                    ..TurnRunSummary::default()
                },
                end_entry_id: None,
                reply: String::new(),
            }));
        }
        if armed_driver {
            record.cancel_notify.notify_waiters();
        }

        let killed_fg = self
            .cancel_session_foreground(&params.session_id)
            .await
            .map_err(map_core_err)?;

        if !armed_driver {
            let mut agent = record.agent.lock().await;
            agent.cancel(params.reason).await.map_err(map_core_err)?;
            self.flush_session_events(&record).await;
        }

        Ok(json!({
            "session_id": params.session_id,
            "cancelled": true,
            "foreground_process_cancelled": killed_fg,
        }))
    }

    pub(super) async fn rpc_session_tree(
        self: &Arc<Self>,
        params: Value,
    ) -> Result<Value, RpcError> {
        let params: SessionIdParams = parse_params(params)?;
        validate_id_slug("session_id", params.session_id.as_str())?;
        let record = self
            .ensure_session_loaded(&params.session_id)
            .await
            .map_err(map_core_err)?;

        let (head_id, entries, active_branch_ids) = if let Ok(agent) = record.agent.try_lock() {
            let head = agent.tree().head_id().cloned();
            let entries = collect_tree_entries(agent.tree());
            let branch_ids: Vec<EntryId> = agent
                .tree()
                .active_branch()
                .map_err(map_core_err)?
                .into_iter()
                .map(|e| e.id.clone())
                .collect();
            (head, entries, branch_ids)
        } else {
            let maybe_from_snap = {
                let snap = record
                    .snapshot
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner());
                if let Some(ref tree) = snap.tree {
                    let head = snap
                        .summary
                        .head_id
                        .clone()
                        .or_else(|| tree.head_id().cloned());
                    let entries = collect_tree_entries(tree);
                    let branch_ids: Vec<EntryId> = tree
                        .active_branch()
                        .map_err(map_core_err)?
                        .into_iter()
                        .map(|e| e.id.clone())
                        .collect();
                    Some((head, entries, branch_ids))
                } else {
                    None
                }
            };
            match maybe_from_snap {
                Some(tuple) => tuple,
                None => {
                    let summary = record.summary();
                    let raw = self
                        .fs
                        .read_to_string(&summary.session_path)
                        .await
                        .map_err(map_core_err)?;
                    let tree = SessionTree::from_jsonl(&raw).map_err(map_core_err)?;
                    let head = summary.head_id.or_else(|| tree.head_id().cloned());
                    let entries = collect_tree_entries(&tree);
                    let branch_ids: Vec<EntryId> = tree
                        .active_branch()
                        .map_err(map_core_err)?
                        .into_iter()
                        .map(|e| e.id.clone())
                        .collect();
                    (head, entries, branch_ids)
                }
            }
        };

        Ok(json!({
            "session_id": params.session_id,
            "head_id": head_id,
            "entries": entries,
            "active_branch_ids": active_branch_ids,
        }))
    }

    /// Fail closed without blocking when a session is killed, terminating, or actively executing a
    /// turn, then acquire `record.agent` via non-blocking `try_lock()`. Prevents re-entrant
    /// self-deadlocks when an agent's own `bash` child invokes mutating session/swarm RPCs
    /// (`session.switch_branch`, `session.set_model`, `session.set_tools`, `swarm.model`) on
    /// itself while the active turn holds `record.agent.lock()`.
    pub(super) fn try_acquire_idle_agent<'a>(
        &self,
        record: &'a SessionRecord,
        op_name: &str,
    ) -> Result<tokio::sync::MutexGuard<'a, AgentLoop>, RpcError> {
        let mut dispatch = record
            .dispatch
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if dispatch.killed || self.is_session_killed(&record.session_id) {
            dispatch.killed = true;
            return Err(RpcError::new(
                error_codes::INVALID_STATE,
                format!(
                    "session '{}' is killed and cannot {op_name}",
                    record.session_id
                ),
            ));
        }
        if dispatch.terminating {
            return Err(RpcError::new(
                error_codes::INVALID_STATE,
                format!(
                    "session '{}' is terminating and cannot {op_name}",
                    record.session_id
                ),
            ));
        }
        if dispatch.in_turn || dispatch.running {
            return Err(RpcError::new(
                error_codes::INVALID_STATE,
                format!(
                    "session '{}' has an active turn and cannot {op_name}; retry once idle or cancel the turn first",
                    record.session_id
                ),
            ));
        }
        record.agent.try_lock().map_err(|_| {
            RpcError::new(
                error_codes::INVALID_STATE,
                format!(
                    "session '{}' agent is currently busy and cannot {op_name}; retry once idle",
                    record.session_id
                ),
            )
        })
    }

    pub(super) async fn rpc_session_switch_branch(
        self: &Arc<Self>,
        params: Value,
    ) -> Result<Value, RpcError> {
        let params: SessionSwitchBranchParams = parse_params(params)?;
        validate_id_slug("session_id", params.session_id.as_str())?;
        let record = self
            .ensure_session_loaded(&params.session_id)
            .await
            .map_err(map_core_err)?;

        let mut agent = self.try_acquire_idle_agent(&record, "switch branch")?;
        let cos_id_opt = self
            .assert_cos_model_writable_locked(&params.session_id)
            .await?;
        let previous = agent
            .switch_branch(&params.target_id, params.summary)
            .await
            .map_err(map_core_err)?;
        let new_head = agent.tree().head_id().cloned();
        let active_model = agent.model_config().clone();
        self.flush_session_events(&record).await;
        {
            let mut snap = record
                .snapshot
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            snap.summary.head_id = new_head.clone();
            snap.summary.model = active_model.clone();
        }
        if let Some(ref cos_id) = cos_id_opt {
            self.sync_cos_model_locked(cos_id, &active_model).await?;
        }
        drop(agent);

        Ok(json!({
            "session_id": params.session_id,
            "previous_head_id": previous,
            "new_head_id": new_head,
        }))
    }

    pub(super) async fn rpc_session_compact(
        self: &Arc<Self>,
        params: Value,
    ) -> Result<Value, RpcError> {
        let params: SessionCompactParams = parse_params(params)?;
        validate_id_slug("session_id", params.session_id.as_str())?;
        let record = self
            .ensure_session_loaded(&params.session_id)
            .await
            .map_err(map_core_err)?;

        let mut explicit_summary = params
            .summary
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_owned);
        let mut focus = params
            .focus
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_owned);
        let keep_recent_opt = params.keep_recent;

        // Deadlock elimination (`#192` P0 #2) + TOCTOU closure (`#203` MUST #2):
        // inspect `dispatch` BEFORE awaiting `record.agent.lock().await`. Fail closed on
        // `killed` or `terminating`; defer onto `dispatch.inbox` when a turn/driver is
        // active or the daemon is draining; otherwise atomically claim a panic-safe
        // `SessionDriverGuard` via `dispatch.begin_driver()` before releasing `dispatch`.
        let (deferred, driver_guard) = {
            let mut dispatch = record
                .dispatch
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            if dispatch.killed || self.is_session_killed(&record.session_id) {
                dispatch.killed = true;
                return Err(RpcError::new(
                    error_codes::INVALID_STATE,
                    format!(
                        "session '{}' is killed and cannot compact",
                        record.session_id
                    ),
                ));
            }
            if dispatch.terminating {
                return Err(RpcError::new(
                    error_codes::INVALID_STATE,
                    format!(
                        "session '{}' is terminating and cannot compact",
                        record.session_id
                    ),
                ));
            }
            if dispatch.in_turn || dispatch.running || self.is_draining() {
                dispatch.inbox.push_back(PendingSessionWork::Compact {
                    summary: explicit_summary.take(),
                    keep_recent: keep_recent_opt,
                    focus: focus.take(),
                });
                (true, None)
            } else {
                dispatch.begin_driver();
                (
                    false,
                    Some(SessionDriverGuard::new(
                        Arc::clone(self),
                        Arc::clone(&record),
                    )),
                )
            }
        };

        if deferred {
            return Ok(json!({
                "session_id": params.session_id,
                "deferred": true,
            }));
        }

        struct InCompactGuard<'a>(&'a SessionRecord);
        impl Drop for InCompactGuard<'_> {
            fn drop(&mut self) {
                let mut dispatch = self
                    .0
                    .dispatch
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner());
                dispatch.in_compact = false;
            }
        }

        let mut driver_guard = driver_guard.expect("idle compact acquired driver guard");
        let compact_result: Result<Option<SessionEntry>, RpcError> = async {
            let mut agent = record.agent.lock().await;
            let _in_compact_guard = {
                let mut dispatch = record
                    .dispatch
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner());
                if dispatch.killed || self.is_session_killed(&record.session_id) {
                    dispatch.killed = true;
                    return Err(RpcError::new(
                        error_codes::INVALID_STATE,
                        format!(
                            "session '{}' is killed and cannot compact",
                            record.session_id
                        ),
                    ));
                }
                if dispatch.terminating {
                    return Err(RpcError::new(
                        error_codes::INVALID_STATE,
                        format!(
                            "session '{}' is terminating and cannot compact",
                            record.session_id
                        ),
                    ));
                }
                dispatch.in_compact = true;
                InCompactGuard(&record)
            };

            if explicit_summary.is_none() && keep_recent_opt.is_none() {
                self.check_session_project_budget(&record)
                    .await
                    .map_err(map_core_err)?;
                agent.set_token_budget_hook(self.make_session_budget_hook(&record));
                let entry = self
                    .compact_with_model(&mut agent, focus.as_deref())
                    .await
                    .map_err(map_core_err)?;
                self.flush_session_events(&record).await;
                Ok(Some(entry))
            } else {
                let keep_recent = keep_recent_opt.unwrap_or(DEFAULT_COMPACT_KEEP_RECENT);
                self.append_lossless_compaction(
                    &record,
                    &mut agent,
                    explicit_summary.as_deref(),
                    keep_recent,
                    focus.as_deref(),
                    false,
                )
                .await
                .map_err(map_core_err)
            }
        }
        .await;

        // Release `dispatch.running` atomically or hand off to a driver if concurrent work
        // was enqueued while idle compaction held the driver slot (never strand inbox work).
        let should_spawn = {
            let mut dispatch = record
                .dispatch
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            let ctrl = record.control();
            let has_more_work = !dispatch.inbox.is_empty()
                || ctrl.has_pending_steer()
                || ctrl.has_pending_follow_up()
                || ctrl.is_cancel_requested();
            if !dispatch.terminating && !dispatch.killed && !self.is_draining() && has_more_work {
                dispatch.begin_driver();
                driver_guard.mark_loop_exited();
                true
            } else {
                dispatch.running = false;
                driver_guard.mark_loop_exited();
                false
            }
        };
        if should_spawn {
            self.spawn_session_driver(Arc::clone(&record));
        }
        drop(driver_guard);

        match compact_result? {
            Some(entry) => Ok(json!({
                "session_id": params.session_id,
                "deferred": false,
                "compacted": true,
                "entry": entry,
                "compaction": entry,
            })),
            None => Ok(json!({
                "session_id": params.session_id,
                "deferred": false,
                "compacted": false,
                "noop": true,
                "entry": Value::Null,
                "compaction": Value::Null,
            })),
        }
    }

    /// Fail-closed lossless Solo-to-Swarm promotion (`[D71]`, `PR-02`, ADR 0019).
    pub(super) async fn rpc_session_promote(
        self: &Arc<Self>,
        params: Value,
    ) -> Result<Value, RpcError> {
        struct PromoteTerminatingGuard {
            record: Arc<SessionRecord>,
            active: bool,
        }
        impl Drop for PromoteTerminatingGuard {
            fn drop(&mut self) {
                if self.active {
                    let mut dispatch = self
                        .record
                        .dispatch
                        .lock()
                        .unwrap_or_else(|poisoned| poisoned.into_inner());
                    dispatch.terminating = false;
                }
            }
        }

        let params: SessionPromoteParams = parse_params(params)?;
        validate_id_slug("session_id", params.session_id.as_str())?;
        validate_id_slug("swarm_id", params.swarm_id.as_str())?;

        if let Some(ref title) = params.title
            && title.trim().is_empty()
        {
            return Err(RpcError::new(
                RpcError::INVALID_PARAMS,
                "swarm title must not be empty",
            ));
        }
        if params.stall_timeout_ms == Some(0) {
            return Err(RpcError::new(
                RpcError::INVALID_PARAMS,
                "stall_timeout_ms must be > 0",
            ));
        }

        if let Some(ref slug) = params.project {
            validate_project_slug(slug.as_str()).map_err(map_core_err)?;
            self.project_store
                .lock()
                .await
                .get(slug.as_str())
                .await
                .map_err(map_core_err)?;
        }

        if self.is_session_killed(&params.session_id) {
            return Err(RpcError::new(
                error_codes::INVALID_STATE,
                format!(
                    "session '{}' is killed and cannot be promoted",
                    params.session_id
                ),
            ));
        }

        // Reject ANY persistent Chief of Staff session (`user-agent` or `cos.<slug>`).
        if let Some(cos) = self.find_cos_by_session_id(&params.session_id).await {
            return Err(RpcError::new(
                error_codes::INVALID_STATE,
                format!(
                    "session '{}' belongs to persistent CoS '{}' and cannot be promoted to a swarm",
                    params.session_id, cos.cos_id
                ),
            ));
        }

        // Reject if `swarm_id` already exists OR if `session_id` already belongs to any swarm.
        {
            let swarms_guard = self.swarms.lock().await;
            if swarms_guard.contains_key(&params.swarm_id) {
                return Err(RpcError::new(
                    error_codes::INVALID_STATE,
                    format!("swarm '{}' already exists", params.swarm_id),
                ));
            }
            let arcs: Vec<Arc<AsyncMutex<SwarmManager>>> = swarms_guard.values().cloned().collect();
            drop(swarms_guard);
            for swarm_arc in arcs {
                let swarm = swarm_arc.lock().await;
                if swarm
                    .roster()
                    .members
                    .values()
                    .any(|m| m.session_id == params.session_id)
                {
                    return Err(RpcError::new(
                        error_codes::INVALID_STATE,
                        format!(
                            "session '{}' is already a member of swarm '{}'",
                            params.session_id,
                            swarm.swarm_id()
                        ),
                    ));
                }
            }
        }

        let swarm_dir = join_posix_path(
            self.config.swarms_dir.to_string_lossy().as_ref(),
            params.swarm_id.as_str(),
        );
        let roster_path = join_posix_path(&swarm_dir, "roster.json");
        if self.fs.exists(&roster_path).await.map_err(map_core_err)? {
            return Err(RpcError::new(
                error_codes::INVALID_STATE,
                format!("swarm '{}' already exists on disk", params.swarm_id),
            ));
        }

        // Serialize against session loading/creation while validating and promoting.
        let _load_guard = self.session_load_lock.write().await;

        let record =
            if let Some(existing) = self.sessions.lock().await.get(&params.session_id).cloned() {
                existing
            } else {
                // Find persisted solo session under `sessions_dir/<project_key>/<session_id>.jsonl`.
                let sessions_root = self.config.sessions_dir.to_string_lossy().into_owned();
                let mut found_path: Option<String> = None;
                if self.fs.exists(&sessions_root).await.map_err(map_core_err)? {
                    let project_dirs = self.fs.list_dir(&sessions_root).await.unwrap_or_default();
                    for proj in project_dirs {
                        let candidate = join_posix_path(
                            &join_posix_path(&sessions_root, &proj),
                            &format!(
                                "{}.jsonl",
                                sanitize_id_component(params.session_id.as_str())
                            ),
                        );
                        if self.fs.exists(&candidate).await.map_err(map_core_err)? {
                            found_path = Some(candidate);
                            break;
                        }
                    }
                }
                let Some(solo_path) = found_path else {
                    return Err(RpcError::new(
                        error_codes::NOT_FOUND,
                        format!("solo session '{}' not found", params.session_id),
                    ));
                };
                self.load_solo_session_from_disk_unlocked(&solo_path)
                    .await
                    .map_err(map_core_err)?
            };

        if record.swarm_id.is_some() || record.agent_name.as_deref() == Some("user-agent") {
            return Err(RpcError::new(
                error_codes::INVALID_STATE,
                format!(
                    "session '{}' is already a swarm or User Agent session and cannot be promoted",
                    params.session_id
                ),
            ));
        }

        // Atomically verify idle state and freeze new driver starts on the old solo record.
        {
            let mut dispatch = record
                .dispatch
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            let ctrl = record.control();
            if dispatch.killed || self.is_session_killed(&params.session_id) {
                return Err(RpcError::new(
                    error_codes::INVALID_STATE,
                    format!(
                        "session '{}' is killed and cannot be promoted",
                        params.session_id
                    ),
                ));
            }
            if dispatch.running
                || dispatch.in_turn
                || dispatch.active_drivers > 0
                || dispatch.terminating
                || !dispatch.inbox.is_empty()
                || ctrl.has_pending_steer()
                || ctrl.has_pending_follow_up()
            {
                return Err(RpcError::new(
                    error_codes::INVALID_STATE,
                    format!(
                        "cannot promote session '{}' while a turn or queued work is active",
                        params.session_id
                    ),
                ));
            }
            dispatch.terminating = true;
        }
        let mut rollback = PromoteTerminatingGuard {
            record: Arc::clone(&record),
            active: true,
        };

        // Reject if any background task for this session is still running.
        if self
            .list_all_tasks(Some(&params.session_id))
            .await
            .into_iter()
            .any(|t| t.state == TaskState::Running)
        {
            return Err(RpcError::new(
                error_codes::INVALID_STATE,
                format!(
                    "cannot promote session '{}' while background tasks are running",
                    params.session_id
                ),
            ));
        }

        // Capture exact lossless `SessionTree` JSONL, `head_id`, workspace, and active model.
        let (solo_jsonl, preserved_entries, orig_head_id, model, old_session_path, workspace_path) = {
            let agent = record.agent.lock().await;
            let tree = agent.tree();
            let jsonl = tree.to_jsonl().map_err(map_core_err)?;
            let count = tree.len();
            let head = tree.head_id().cloned();
            let model = agent.model_config().clone();
            let path = agent.config().session_path.clone();
            let ws = agent.config().workspace_path.clone();
            (jsonl, count, head, model, path, ws)
        };

        // Re-check swarm existence after acquiring locks to eliminate TOCTOU races.
        if self.swarms.lock().await.contains_key(&params.swarm_id)
            || self.fs.exists(&roster_path).await.map_err(map_core_err)?
        {
            return Err(RpcError::new(
                error_codes::INVALID_STATE,
                format!("swarm '{}' already exists", params.swarm_id),
            ));
        }

        let title = params
            .title
            .map(|t| t.trim().to_owned())
            .unwrap_or_else(|| {
                record
                    .summary()
                    .title
                    .filter(|t| !t.trim().is_empty())
                    .unwrap_or_else(|| format!("Promoted {}", params.swarm_id))
            });

        struct SwarmOverrideCleanupGuard<'a> {
            state: &'a DaemonState,
            swarm_id: SwarmId,
            active: bool,
        }
        impl Drop for SwarmOverrideCleanupGuard<'_> {
            fn drop(&mut self) {
                if self.active {
                    self.state
                        .swarm_workspace_overrides
                        .lock()
                        .unwrap_or_else(|poisoned| poisoned.into_inner())
                        .remove(&self.swarm_id);
                }
            }
        }

        let override_slot = Arc::new(StdMutex::new(None));
        self.register_swarm_workspace_override(params.swarm_id.clone(), Arc::clone(&override_slot));
        let mut override_guard = SwarmOverrideCleanupGuard {
            state: self,
            swarm_id: params.swarm_id.clone(),
            active: true,
        };
        let mut manager = SwarmManager::promote_solo_session(
            self.swarm_deps_with_override(override_slot),
            CreateSwarmConfig {
                swarm_id: Some(params.swarm_id.clone()),
                title,
                base_repo_path: workspace_path.clone(),
                swarm_dir,
                coordinator_model: model,
                stall_timeout_ms: params.stall_timeout_ms,
                project: params.project,
            },
            &solo_jsonl,
        )
        .await
        .map_err(map_core_err)?;

        // Newly promoted coordinator starts truthfully in `Waiting` until its next turn.
        manager
            .set_member_state(COORDINATOR_NAME, MemberState::Waiting)
            .await
            .map_err(map_core_err)?;

        self.wire_swarm_events(&mut manager, params.swarm_id.clone());
        let roster = manager.roster().clone();
        let coord_session_path = manager.member_session_path(COORDINATOR_NAME);
        let coord_session_id = roster
            .members
            .get(COORDINATOR_NAME)
            .map(|m| m.session_id.clone())
            .ok_or_else(|| {
                RpcError::new(
                    RpcError::INTERNAL_ERROR,
                    "promoted swarm missing coordinator member",
                )
            })?;

        if let Some(timeout_ms) = params.stall_timeout_ms {
            let mut sched = self.scheduler.lock().await;
            sched
                .register_stall_monitor(
                    params.swarm_id.clone(),
                    coord_session_id.clone(),
                    timeout_ms,
                )
                .map_err(map_core_err)?;
            let path = self.config.scheduler_path.to_string_lossy().into_owned();
            sched
                .save(self.fs.as_ref(), &path)
                .await
                .map_err(map_core_err)?;
        }

        // Safely archive the original solo JSONL file without data loss (`*.bak` is ignored by
        // `.jsonl` session discovery so restarts resolve strictly to `sessions/coordinator.jsonl`).
        if self
            .fs
            .exists(&old_session_path)
            .await
            .map_err(map_core_err)?
        {
            let archive_path = format!(
                "{old_session_path}.promoted-{}.bak",
                params.swarm_id.as_str()
            );
            let orig_bytes = self
                .fs
                .read_to_string(&old_session_path)
                .await
                .map_err(map_core_err)?;
            self.fs
                .write_bytes(&archive_path, orig_bytes.as_bytes())
                .await
                .map_err(map_core_err)?;
            self.fs
                .remove_file(&old_session_path)
                .await
                .map_err(map_core_err)?;
        }

        override_guard.active = false;
        self.swarms
            .lock()
            .await
            .insert(params.swarm_id.clone(), Arc::new(AsyncMutex::new(manager)));

        // Swap the live `SessionRecord` in `self.sessions` to the promoted coordinator record.
        self.sessions.lock().await.remove(&coord_session_id);
        let new_record = self
            .load_swarm_member_session_unlocked(
                &params.swarm_id,
                COORDINATOR_NAME,
                &workspace_path,
                &coord_session_path,
            )
            .await
            .map_err(map_core_err)?;

        // Restore an in-memory branch-switched `head_id` if it differed from the JSONL tail.
        if let Some(ref expected_head) = orig_head_id {
            let mut agent = new_record.agent.lock().await;
            if agent.tree().head_id() != Some(expected_head) {
                let _ = agent.switch_branch(expected_head, None).await;
                let active_model = agent.model_config().clone();
                drop(agent);
                let mut snap = new_record
                    .snapshot
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner());
                snap.summary.head_id = Some(expected_head.clone());
                snap.summary.model = active_model;
            }
        }

        // Promotion committed: keep the retired solo record terminated and fail any late queued work.
        rollback.active = false;
        let stale_work: Vec<PendingSessionWork> = {
            let mut dispatch = record
                .dispatch
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            dispatch.inbox.drain(..).collect()
        };
        for work in stale_work {
            fail_pending_work(
                work,
                CoreError::InvalidState(format!(
                    "session '{}' was promoted into swarm '{}'; retry against the promoted coordinator",
                    params.session_id, params.swarm_id
                )),
            );
        }

        self.flush_swarm_events(&params.swarm_id).await;
        Ok(json!({
            "swarm_id": params.swarm_id,
            "coordinator_session_id": coord_session_id,
            "preserved_entries": preserved_entries,
            "roster": roster,
        }))
    }

    async fn validate_ephemeral_persistent_exclusion(
        &self,
        record: &SessionRecord,
        model: &epsilon_proto::ModelConfig,
    ) -> Result<(), RpcError> {
        if !model.persistent_mode {
            return Ok(());
        }
        if let (Some(swarm_id), Some(member_name)) = (&record.swarm_id, &record.agent_name)
            && let Some(swarm_arc) = self.swarms.lock().await.get(swarm_id).cloned()
        {
            let is_ephemeral = {
                let swarm = swarm_arc.lock().await;
                swarm.member(member_name).is_some_and(|m| m.ephemeral)
            };
            if is_ephemeral {
                return Err(RpcError::new(
                    RpcError::INVALID_PARAMS,
                    format!("ephemeral swarm worker '{member_name}' cannot enable persistent_mode"),
                ));
            }
        }
        Ok(())
    }

    pub(super) async fn rpc_session_set_model(
        self: &Arc<Self>,
        params: Value,
    ) -> Result<Value, RpcError> {
        let params: SessionSetModelParams = parse_params(params)?;
        validate_id_slug("session_id", params.session_id.as_str())?;
        let has_model_or_tool_update = params.model.is_some()
            || params.google_search.is_some()
            || params.url_context.is_some()
            || params.code_execution.is_some()
            || params.cached_content.is_some()
            || params.persistent_mode.is_some();
        if !has_model_or_tool_update && params.direnv_mode.is_none() {
            return Err(RpcError::new(
                RpcError::INVALID_PARAMS,
                "session.set_model requires 'model' or at least one tool / cached_content / persistent_mode / direnv_mode field",
            ));
        }

        let record = self
            .ensure_session_loaded(&params.session_id)
            .await
            .map_err(map_core_err)?;

        let mut agent = self.try_acquire_idle_agent(&record, "update model")?;
        if let Some(mode) = params.direnv_mode {
            agent.validate_direnv_mode(mode).map_err(map_core_err)?;
        }

        let (model, entry) = if has_model_or_tool_update {
            let explicit_model = params.model.is_some();
            let model = resolve_updated_model_config(
                agent.model_config(),
                params.model,
                params.google_search,
                params.url_context,
                params.code_execution,
                params.cached_content,
                params.persistent_mode,
            )?;
            if explicit_model {
                self.ensure_provider_configured_for_model(&model)?;
            }
            self.validate_ephemeral_persistent_exclusion(&record, &model)
                .await?;
            let cos_id_opt = self
                .assert_cos_model_writable_locked(&params.session_id)
                .await?;
            let entry = agent.set_model(model.clone()).await.map_err(map_core_err)?;
            self.flush_session_events(&record).await;
            if let Some(ref cos_id) = cos_id_opt {
                self.sync_cos_model_locked(cos_id, &model).await?;
            }
            (model, Some(entry))
        } else {
            (agent.model_config().clone(), None)
        };

        if let Some(mode) = params.direnv_mode {
            agent.set_direnv_mode(mode).map_err(map_core_err)?;
        }
        let direnv_mode = agent.config().direnv_mode;

        {
            let mut snap = record
                .snapshot
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            if has_model_or_tool_update {
                snap.summary.model = model.clone();
            }
            if let Some(mode) = params.direnv_mode {
                snap.summary.direnv_mode = Some(mode);
            }
        }
        drop(agent);

        Ok(json!({
            "session_id": params.session_id,
            "model": model,
            "direnv_mode": direnv_mode,
            "entry": entry,
        }))
    }

    pub(super) async fn rpc_session_set_tools(
        self: &Arc<Self>,
        params: Value,
    ) -> Result<Value, RpcError> {
        let params: SessionSetToolsParams = parse_params(params)?;
        validate_id_slug("session_id", params.session_id.as_str())?;
        if params.google_search.is_none()
            && params.url_context.is_none()
            && params.code_execution.is_none()
            && params.cached_content.is_none()
            && params.persistent_mode.is_none()
        {
            return Err(RpcError::new(
                RpcError::INVALID_PARAMS,
                "session.set_tools requires at least one of google_search, url_context, code_execution, cached_content, or persistent_mode",
            ));
        }

        let record = self
            .ensure_session_loaded(&params.session_id)
            .await
            .map_err(map_core_err)?;

        let mut agent = self.try_acquire_idle_agent(&record, "update tools")?;
        let model = resolve_updated_model_config(
            agent.model_config(),
            None,
            params.google_search,
            params.url_context,
            params.code_execution,
            params.cached_content,
            params.persistent_mode,
        )?;
        self.validate_ephemeral_persistent_exclusion(&record, &model)
            .await?;
        let cos_id_opt = self
            .assert_cos_model_writable_locked(&params.session_id)
            .await?;
        let entry = agent.set_model(model.clone()).await.map_err(map_core_err)?;
        self.flush_session_events(&record).await;
        {
            let mut snap = record
                .snapshot
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            snap.summary.model = model.clone();
        }
        if let Some(ref cos_id) = cos_id_opt {
            self.sync_cos_model_locked(cos_id, &model).await?;
        }
        drop(agent);

        Ok(json!({
            "session_id": params.session_id,
            "model": model,
            "entry": entry,
        }))
    }

    /// Return `Ok(Some(cos_id))` if `session_id` belongs to ANY persistent CoS instance
    /// (`user-agent` or `cos.<slug>`), enforcing active home-writer fencing when pinned to a
    /// 64-hex Ed25519 PeerId (`PR-08`), or `Ok(None)` for all other sessions.
    ///
    /// Caller MUST hold `record.agent` (strict lock hierarchy: `record.agent` -> `cos_registry`).
    async fn assert_cos_model_writable_locked(
        &self,
        session_id: &SessionId,
    ) -> Result<Option<ScopeId>, RpcError> {
        let records = self
            .cos_registry
            .lock()
            .await
            .list()
            .await
            .map_err(map_core_err)?;
        let Some(cos_record) = records.into_iter().find(|r| &r.session_id == session_id) else {
            return Ok(None);
        };
        let pinned_server = match &cos_record.placement {
            UserAgentPlacement::Pinned { server_id } => server_id.as_str(),
        };
        if is_ed25519_peer_id_hex(pinned_server) {
            let local_peer = self.load_or_generate_bus_identity_key().await?.peer_id();
            self.cos_registry
                .lock()
                .await
                .instance(&cos_record.cos_id)
                .map_err(map_core_err)?
                .assert_active_home_writer(local_peer.as_str())
                .await
                .map_err(map_core_err)?;
        }
        Ok(Some(cos_record.cos_id))
    }

    /// Persist a model change on any CoS session to its `meta.json` and mirror it into
    /// `ScopeStore` (`scopes/store.json`).
    ///
    /// Caller MUST hold `record.agent` (strict lock hierarchy: `record.agent` -> `cos_registry`,
    /// then `scope_store`).
    async fn sync_cos_model_locked(
        &self,
        cos_id: &ScopeId,
        model: &ModelConfig,
    ) -> Result<(), RpcError> {
        let updated = {
            let store = self
                .cos_registry
                .lock()
                .await
                .instance(cos_id)
                .map_err(map_core_err)?;
            store
                .update_model(model.clone())
                .await
                .map_err(map_core_err)?
        };
        self.mirror_cos_to_scope_store(&updated)
            .await
            .map_err(map_core_err)?;
        Ok(())
    }

    pub(super) async fn rpc_task_list(&self, params: Value) -> Result<Value, RpcError> {
        let params: TaskListParams = parse_optional_params(params)?;
        let session = params.session_id.as_ref();
        let tasks = if params.running {
            self.list_running_tasks(session).await
        } else {
            self.list_all_tasks(session).await
        };
        Ok(json!({ "tasks": tasks }))
    }

    async fn list_running_tasks(&self, session: Option<&SessionId>) -> Vec<TaskInfo> {
        let matches = |task: &TaskInfo| {
            task.state == TaskState::Running && session.is_none_or(|sid| sid == &task.session_id)
        };
        // Keep the same last-known fallback as list_all_tasks when a runner is
        // unavailable. Never hold the cache lock while consulting a runner.
        let mut candidates: BTreeMap<_, _> = self
            .tasks
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .values()
            .filter(|task| matches(task))
            .map(|task| (task.id.clone(), task.clone()))
            .collect();
        // Runner snapshots supersede the cache, including terminal rows. Avoid
        // looking up every historical task or writing a stale snapshot back.
        for runner in std::iter::once(self.process.clone()).chain(self.bound_sandbox_runners()) {
            for task in runner.list_tasks(None).await {
                if matches(&task) {
                    candidates.insert(task.id.clone(), task);
                } else {
                    candidates.remove(&task.id);
                }
            }
        }
        let mut unavailable = Vec::new();
        for task in candidates.values_mut() {
            if let Ok(fresh) = self.lookup_task_status(&task.id).await {
                *task = fresh;
            } else {
                unavailable.push((task.id.clone(), task.session_id.clone()));
            }
        }
        // Teardown can record an exit and unbind a sandbox during the lookup.
        // Recheck failed lookups only, so stale cache entries cannot mask a fresh status.
        if !unavailable.is_empty() {
            let cache = self
                .tasks
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            for (id, sid) in unavailable {
                if cache.get(&id).is_some_and(|latest| {
                    latest.state != TaskState::Running || latest.session_id != sid
                }) {
                    candidates.remove(&id);
                }
            }
        }
        candidates.into_values().filter(matches).collect()
    }

    pub(super) async fn rpc_task_status(&self, params: Value) -> Result<Value, RpcError> {
        let params: TaskStatusParams = parse_params(params)?;
        let info = self
            .lookup_task_status(&params.task_id)
            .await
            .map_err(map_core_err)?;
        self.record_task(info.clone());
        Ok(json!({ "task": info }))
    }

    pub(super) async fn rpc_task_input(&self, params: Value) -> Result<Value, RpcError> {
        let params: TaskInputParams = parse_params(params)?;
        let (_, remote_runner) = self
            .resolve_task_runner(&params.task_id)
            .await
            .map_err(map_core_err)?;
        if let Some(runner) = remote_runner {
            runner
                .send_input(&params.task_id, &params.input)
                .await
                .map_err(map_core_err)?;
        } else {
            self.process
                .send_input(&params.task_id, &params.input)
                .await
                .map_err(map_core_err)?;
        }
        Ok(json!({
            "task_id": params.task_id,
            "sent": true,
        }))
    }

    pub(super) async fn rpc_task_kill(self: &Arc<Self>, params: Value) -> Result<Value, RpcError> {
        let params: TaskIdParams = parse_params(params)?;
        let (before, remote_runner) = self
            .resolve_task_runner(&params.task_id)
            .await
            .map_err(map_core_err)?;
        let owner_sid = before.session_id.clone();
        let is_self_stop = params
            .caller_session_id
            .as_ref()
            .is_some_and(|caller| caller == &owner_sid);

        // Hold a session wakeup guard strictly BEFORE killing when this may be an external stop
        // so neither `maybe_transition_swarm_member_to_waiting` nor a concurrent turn exit can
        // transition the member to `Waiting` or arm/release a barrier before the external-kill
        // wakeup is enqueued.
        let wakeup_guard = (!is_self_stop).then(|| self.begin_session_wakeup(&owner_sid));

        struct ExternalKillAckGuard<'a> {
            pending_guard: Option<crate::os_seams::PendingTaskExitGuard>,
            drain_notify: &'a tokio::sync::Notify,
        }
        impl Drop for ExternalKillAckGuard<'_> {
            fn drop(&mut self) {
                drop(self.pending_guard.take());
                self.drain_notify.notify_waiters();
            }
        }

        let (updated_opt, transitioned_to_killed, ack_guard) = if let Some(runner) = remote_runner {
            if before.state == TaskState::Running {
                runner
                    .kill_task(&params.task_id)
                    .await
                    .map_err(map_core_err)?;
            }
            let updated_opt = runner.task_status(&params.task_id).await.ok();
            let transitioned = if let Some(ref updated) = updated_opt
                && before.state == TaskState::Running
                && updated.state == TaskState::Killed
            {
                self.claimed_external_kills
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner())
                    .insert(params.task_id.clone())
            } else {
                false
            };
            (updated_opt, transitioned, None)
        } else if let Some(os_runner) = &self.os_process {
            let reserve_exit_delivery = !is_self_stop;
            let (updated, transitioned, pending_guard) = os_runner
                .kill_task_with_outcome(&params.task_id, reserve_exit_delivery)
                .await
                .map_err(map_core_err)?;
            let guard = pending_guard.map(|pg| ExternalKillAckGuard {
                pending_guard: Some(pg),
                drain_notify: &self.drain_notify,
            });
            (Some(updated), transitioned, guard)
        } else {
            if before.state == TaskState::Running {
                self.process
                    .kill_task(&params.task_id)
                    .await
                    .map_err(map_core_err)?;
            }
            let updated_opt = self.process.task_status(&params.task_id).await.ok();
            let transitioned = if let Some(ref updated) = updated_opt
                && before.state == TaskState::Running
                && updated.state == TaskState::Killed
            {
                self.claimed_external_kills
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner())
                    .insert(params.task_id.clone())
            } else {
                false
            };
            (updated_opt, transitioned, None)
        };

        let final_state = updated_opt
            .as_ref()
            .map(|t| t.state.clone())
            .unwrap_or_else(|| before.state.clone());
        let already_exited = matches!(final_state, TaskState::Exited { .. });
        let already_failed = matches!(final_state, TaskState::Failed { .. });
        let killed = transitioned_to_killed || matches!(final_state, TaskState::Killed);
        let already_killed = !transitioned_to_killed && matches!(final_state, TaskState::Killed);

        if transitioned_to_killed && !is_self_stop {
            if let Some(updated) = updated_opt {
                self.handle_task_exited_with_wakeup(updated, wakeup_guard)
                    .await;
            } else {
                drop(wakeup_guard);
            }
            drop(ack_guard);
        } else {
            drop(wakeup_guard);
            drop(ack_guard);
            let updated_session = if let Some(updated) = updated_opt {
                let sid = updated.session_id.clone();
                self.record_task(updated);
                Some(sid)
            } else {
                None
            };
            self.drain_notify.notify_waiters();
            if let Some(sid) = updated_session {
                let record_opt = self.sessions.lock().await.get(&sid).cloned();
                if let Some(record) = record_opt {
                    self.maybe_transition_swarm_member_to_waiting(&record).await;
                }
            }
        }

        Ok(json!({
            "task_id": params.task_id,
            "killed": killed,
            "transitioned": transitioned_to_killed,
            "already_exited": already_exited,
            "already_failed": already_failed,
            "already_killed": already_killed,
            "state": final_state,
        }))
    }

    pub(super) async fn rpc_schedule_create(
        self: &Arc<Self>,
        mut params: Value,
    ) -> Result<Value, RpcError> {
        let caller = self.extract_caller_kind_from_params(&mut params)?;
        let params: ScheduleCreateParams = parse_params(params)?;
        validate_id_slug("session_id", params.session_id.as_str())?;
        let not_found_msg = format!("session '{}' not found", params.session_id);
        if !epsilon_core::reflection::is_synthesis_trigger_id(params.session_id.as_str()) {
            let record = self
                .ensure_session_loaded(&params.session_id)
                .await
                .map_err(map_core_err)?;
            // Phase 1 policy: agent callers MUST NOT create schedules targeting `user-agent`
            // (Global CoS); HumanOperator owner paths remain preserved.
            if matches!(caller, super::CallerKind::Agent(_)) {
                let ua_session_matches = {
                    let ua_scope = ScopeId::from(USER_AGENT_SCOPE_ID);
                    match self.cos_registry.lock().await.instance(&ua_scope) {
                        Ok(store) => store
                            .status()
                            .await
                            .ok()
                            .flatten()
                            .is_some_and(|ua| ua.session_id == params.session_id),
                        Err(_) => false,
                    }
                };
                let targets_user_agent = ua_session_matches
                    || params.session_id.as_str() == USER_AGENT_SCOPE_ID
                    || record
                        .cos_id
                        .as_ref()
                        .is_some_and(|cid| cid.as_str() == USER_AGENT_SCOPE_ID);
                if targets_user_agent {
                    return Err(RpcError::new(
                        error_codes::SECURITY_DENIED,
                        "agent callers cannot create schedules targeting user-agent (Global CoS)",
                    ));
                }
            }
            let target_project = if let Some(slug) = record.project_slug.clone() {
                Some(slug)
            } else if let Some(ref swid) = record.swarm_id {
                self.swarm_owning_project(swid).await
            } else if let Some(ref cid) = record.cos_id {
                self.scope_owning_project_including_cos(cid).await
            } else if let Ok(sc) = ScopeId::new(params.session_id.as_str()) {
                self.scope_owning_project_including_cos(&sc).await
            } else {
                None
            };
            self.enforce_single_voice_and_project_boundary(
                &caller,
                target_project.as_ref(),
                true,
                "schedule.create",
                Some(&not_found_msg),
            )
            .await?;
        } else if matches!(caller, super::CallerKind::Agent(_)) {
            let target_project = ScopeId::new(params.session_id.as_str()).ok();
            let owning_project = match target_project {
                Some(ref sc) => self.scope_owning_project_including_cos(sc).await,
                None => None,
            };
            self.enforce_single_voice_and_project_boundary(
                &caller,
                owning_project.as_ref(),
                true,
                "schedule.create",
                Some(&not_found_msg),
            )
            .await?;
        }
        let info = {
            let mut sched = self.scheduler.lock().await;
            let info = match params.kind.as_str() {
                "once" => {
                    if params.expression.is_some() || params.max_runs.is_some() {
                        return Err(RpcError::new(
                            RpcError::INVALID_PARAMS,
                            "once schedule must not specify expression or max_runs",
                        ));
                    }
                    let duration_ms = params.duration_ms.ok_or_else(|| {
                        RpcError::new(
                            RpcError::INVALID_PARAMS,
                            "once schedule requires duration_ms",
                        )
                    })?;
                    sched
                        .schedule_once(
                            params.session_id,
                            duration_ms,
                            params.prompt,
                            params.cancel_on,
                        )
                        .map_err(map_core_err)?
                }
                "cron" => {
                    if params.duration_ms.is_some() || params.cancel_on.is_some() {
                        return Err(RpcError::new(
                            RpcError::INVALID_PARAMS,
                            "cron schedule must not specify duration_ms or cancel_on",
                        ));
                    }
                    let expression = params.expression.ok_or_else(|| {
                        RpcError::new(
                            RpcError::INVALID_PARAMS,
                            "cron schedule requires expression",
                        )
                    })?;
                    sched
                        .schedule_cron(
                            params.session_id,
                            expression,
                            params.prompt,
                            params.max_runs,
                        )
                        .map_err(map_core_err)?
                }
                other => {
                    return Err(RpcError::new(
                        RpcError::INVALID_PARAMS,
                        format!("invalid schedule kind '{other}' (expected 'once' or 'cron')"),
                    ));
                }
            };
            let path = self.config.scheduler_path.to_string_lossy().into_owned();
            sched
                .save(self.fs.as_ref(), &path)
                .await
                .map_err(map_core_err)?;
            info
        };

        Ok(json!({ "schedule": info }))
    }

    pub(super) async fn rpc_schedule_list(&self, params: Value) -> Result<Value, RpcError> {
        let params: OptionalSessionIdParams = parse_optional_params(params)?;
        let schedules = self.scheduler.lock().await.list(params.session_id.as_ref());
        Ok(json!({ "schedules": schedules }))
    }

    pub(super) async fn rpc_schedule_cancel(&self, params: Value) -> Result<Value, RpcError> {
        let params: ScheduleCancelParams = parse_params(params)?;
        let (info, was_active) = {
            let mut sched = self.scheduler.lock().await;
            let (info, was_active) = sched
                .cancel_with_status(&params.schedule_id)
                .map_err(map_core_err)?;
            if was_active {
                let path = self.config.scheduler_path.to_string_lossy().into_owned();
                sched
                    .save(self.fs.as_ref(), &path)
                    .await
                    .map_err(map_core_err)?;
            }
            (info, was_active)
        };
        Ok(json!({
            "schedule": info,
            "cancelled": was_active,
            "already_inactive": !was_active,
        }))
    }

    pub(super) async fn build_session_system_prompt(
        &self,
        workspace_path: &str,
        swarm_id: Option<&SwarmId>,
        agent_name: &str,
        extra_instructions: Option<&str>,
    ) -> String {
        let discovery_cfg = DiscoveryConfig::new(
            self.config.global_config_dir.to_string_lossy().as_ref(),
            workspace_path,
        );
        let discovery = discover_context(self.fs.as_ref(), &discovery_cfg)
            .await
            .unwrap_or_default();

        let mcp_servers: Vec<McpServerInfo> = match self.mcp_client_for(Some(workspace_path)).await
        {
            Ok(client) => client.list_servers().await.unwrap_or_default(),
            Err(_) => Vec::new(),
        };

        let swarm_ctx = swarm_id.map(|sid| SwarmPromptContext {
            swarm_id: sid.clone(),
            agent_name: agent_name.to_owned(),
        });

        build_system_prompt(&SystemPromptInput {
            workspace_path,
            discovery: &discovery,
            mcp_servers: &mcp_servers,
            swarm: swarm_ctx.as_ref(),
            extra_instructions,
        })
    }

    pub(super) async fn register_agent_loop(
        self: &Arc<Self>,
        mut agent: AgentLoop,
    ) -> Arc<SessionRecord> {
        let session_id = agent.session_id().clone();
        // Fast check + atomic `entry()` insertion so two concurrent callers can NEVER overwrite
        // an existing live `AgentLoop` or spawn duplicate event forwarders.
        let mut sessions = self.sessions.lock().await;
        if let Some(existing) = sessions.get(&session_id) {
            return Arc::clone(existing);
        }

        let control = agent.control_handle();
        let summary = build_summary_from_agent(&agent);
        let swarm_id = summary.swarm_id.clone();
        let agent_name = summary.agent_name.clone();
        let (project_slug, cos_id) = if swarm_id.is_none() {
            if let Some(slug) = agent_name.as_deref().and_then(parse_project_cos_agent_id) {
                let cid = project_cos_scope_id(&slug).ok();
                (Some(slug), cid)
            } else if agent_name.as_deref() == Some(USER_AGENT_AGENT_ID) {
                (None, Some(ScopeId::from(USER_AGENT_SCOPE_ID)))
            } else {
                (None, None)
            }
        } else {
            (None, None)
        };

        let (ev_tx, mut ev_rx) = futures::channel::mpsc::unbounded::<DaemonEvent>();
        let (flush_tx, mut flush_rx) = mpsc::unbounded_channel::<oneshot::Sender<()>>();
        agent.set_event_sink(Some(ev_tx.clone()));

        let mut dispatch_state = DispatchState::default();
        if self.is_session_killed(&session_id) {
            dispatch_state.killed = true;
        }

        let record = Arc::new(SessionRecord {
            session_id: session_id.clone(),
            swarm_id,
            agent_name,
            project_slug,
            cos_id,
            control: StdMutex::new(control),
            cancel_notify: Arc::new(tokio::sync::Notify::new()),
            event_tx: ev_tx,
            flush_events_tx: flush_tx,
            dispatch: StdMutex::new(dispatch_state),
            snapshot: StdMutex::new(SessionSnapshot {
                summary,
                tree: None,
            }),
            agent: AsyncMutex::new(agent),
        });

        // Spawn flushable event forwarder updating snapshot/tasks and publishing to EventHub.
        let state = Arc::clone(self);
        let rec_weak = Arc::downgrade(&record);
        let sid_clone = session_id.clone();
        tokio::spawn(async move {
            let apply_event = |event: DaemonEvent| {
                if let Some(rec) = rec_weak.upgrade() {
                    let mut snap = rec
                        .snapshot
                        .lock()
                        .unwrap_or_else(|poisoned| poisoned.into_inner());
                    match &event {
                        DaemonEvent::SessionStateChanged { state: st, .. } => {
                            snap.summary.state = *st;
                        }
                        DaemonEvent::SessionEntryAppended { entry, .. } => {
                            if let Some(ref mut tree) = snap.tree {
                                let _ = tree.append(entry.clone());
                                snap.summary.entries_count = tree.len();
                            } else {
                                snap.summary.entries_count =
                                    snap.summary.entries_count.saturating_add(1);
                            }
                            snap.summary.head_id = Some(entry.id.clone());
                            if let EntryKind::ModelChange { model } = &entry.kind {
                                snap.summary.model = model.clone();
                            }
                        }
                        DaemonEvent::BranchSwitched { new_head_id, .. } => {
                            if let Some(ref mut tree) = snap.tree {
                                let _ = tree.switch_branch(new_head_id);
                            }
                            snap.summary.head_id = Some(new_head_id.clone());
                        }
                        DaemonEvent::ToolCompleted { result, .. } => {
                            if let Some(ref tid) = result.task_id {
                                let state_for_lookup = Arc::clone(&state);
                                let tid_clone = tid.clone();
                                tokio::spawn(async move {
                                    if let Ok(info) =
                                        state_for_lookup.lookup_task_status(&tid_clone).await
                                    {
                                        state_for_lookup.record_task(info);
                                    }
                                });
                            }
                        }
                        DaemonEvent::TaskExited { task } => {
                            state.record_task(task.clone());
                        }
                        _ => {}
                    }
                }
                state
                    .events
                    .publish(EventScope::Session(sid_clone.clone()), event);
            };

            loop {
                tokio::select! {
                    biased;
                    maybe_event = ev_rx.next() => {
                        match maybe_event {
                            Some(event) => apply_event(event),
                            None => break,
                        }
                    }
                    maybe_ack = flush_rx.recv() => {
                        while let Ok(event) = ev_rx.try_recv() {
                            apply_event(event);
                        }
                        if let Some(ack) = maybe_ack {
                            let _ = ack.send(());
                        }
                    }
                }
            }
        });

        sessions.insert(session_id, Arc::clone(&record));
        record
    }

    pub(super) async fn load_swarm_member_session(
        self: &Arc<Self>,
        swarm_id: &SwarmId,
        member_name: &str,
        workspace_path: &str,
        session_path: &str,
    ) -> CoreResult<Arc<SessionRecord>> {
        let _load_guard = self.session_load_lock.write().await;
        self.load_swarm_member_session_unlocked(swarm_id, member_name, workspace_path, session_path)
            .await
    }

    pub(super) async fn load_swarm_member_session_unlocked(
        self: &Arc<Self>,
        swarm_id: &SwarmId,
        member_name: &str,
        workspace_path: &str,
        session_path: &str,
    ) -> CoreResult<Arc<SessionRecord>> {
        let system_instruction = self
            .build_session_system_prompt(workspace_path, Some(swarm_id), member_name, None)
            .await;

        let (swarm_direnv, swarm_project) =
            if let Some(swarm_arc) = self.swarms.lock().await.get(swarm_id).cloned() {
                let swarm = swarm_arc.lock().await;
                (swarm.direnv_mode(), swarm.roster().project.clone())
            } else {
                (None, None)
            };

        let mut loop_cfg = AgentLoopConfig::new(
            session_path,
            workspace_path,
            self.config.logs_dir.to_string_lossy().as_ref(),
            self.config.socket_path.to_string_lossy().as_ref(),
        );
        loop_cfg.agent_name = member_name.to_owned();
        loop_cfg.swarm_id = Some(swarm_id.clone());
        loop_cfg.system_instruction = Some(system_instruction);
        loop_cfg.auto_compact_prompt_tokens = self.config.auto_compact_prompt_tokens;
        loop_cfg.auto_compact_keep_recent = self.config.auto_compact_keep_recent;
        loop_cfg.direnv_mode = self
            .resolve_effective_direnv_mode(
                None,
                swarm_direnv,
                swarm_project.as_ref(),
                workspace_path,
                false,
            )
            .await;

        let raw = self.fs.read_bytes(session_path).await?;
        let mut deps = self.agent_deps();
        let mut agent =
            AgentLoop::load_from_raw_bytes(deps.clone(), loop_cfg.clone(), &raw).await?;
        let sid = agent.session_id().clone();
        if let Some(entry) = self.session_sandbox_entry(&sid) {
            match entry {
                crate::compute_rpc::SessionSandboxEntry::Bound(binding) => {
                    deps.process = Arc::clone(&binding.runner);
                    loop_cfg.workspace_path = binding.handle.workspace_path.clone();
                    loop_cfg.sandbox_mode = Some(binding.handle.attachment);
                    agent = AgentLoop::load_from_raw_bytes(deps, loop_cfg, &raw)
                        .await?
                        .with_workspace_fs(Arc::clone(&binding.workspace_fs));
                }
                crate::compute_rpc::SessionSandboxEntry::Unavailable { handle, error } => {
                    return Err(CoreError::ComputeProviderUnavailable(format!(
                        "session '{}' is bound to sandbox '{}' on provider '{}' which is unavailable (refusing host-local fallback): {error}",
                        sid.as_str(),
                        handle.id,
                        handle.provider
                    )));
                }
            }
        }
        if let Some(existing) = self.sessions.lock().await.get(&sid).cloned() {
            return Ok(existing);
        }
        let swarm_token = self.mint_session_caller_token(CallerIdentity {
            session_id: sid.clone(),
            scope_id: ScopeId::from(swarm_id.as_str()),
            swarm_id: Some(swarm_id.clone()),
            member_name: Some(member_name.to_owned()),
            role_or_skill: member_name.to_owned(),
        });
        agent.set_caller_token(Some(swarm_token));
        Ok(self.register_agent_loop(agent).await)
    }

    pub(super) fn per_session_load_lock(&self, session_id: &SessionId) -> Arc<AsyncMutex<()>> {
        let mut locks = self
            .session_load_locks
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        Arc::clone(
            locks
                .entry(session_id.clone())
                .or_insert_with(|| Arc::new(AsyncMutex::new(()))),
        )
    }

    pub(super) async fn ensure_session_loaded(
        self: &Arc<Self>,
        session_id: &SessionId,
    ) -> CoreResult<Arc<SessionRecord>> {
        if let Some(record) = self.sessions.lock().await.get(session_id).cloned() {
            return Ok(record);
        }

        // Shared read barrier against exclusive create/promote/migrate/model-rewrite ops,
        // plus per-session mutex so distinct cold opens still run concurrently (`BE-4`).
        let _barrier_guard = self.session_load_lock.read().await;
        let per_session_lock = self.per_session_load_lock(session_id);
        let _load_guard = per_session_lock.lock().await;
        if let Some(record) = self.sessions.lock().await.get(session_id).cloned() {
            return Ok(record);
        }

        // Check persisted solo sessions under `sessions_dir/<project_key>/<session_id>.jsonl`.
        let sessions_root = self.config.sessions_dir.to_string_lossy().into_owned();
        if self.fs.exists(&sessions_root).await? {
            let project_dirs = self.fs.list_dir(&sessions_root).await.unwrap_or_default();
            for proj in project_dirs {
                let candidate = join_posix_path(
                    &join_posix_path(&sessions_root, &proj),
                    &format!("{}.jsonl", sanitize_id_component(session_id.as_str())),
                );
                if self.fs.exists(&candidate).await? {
                    return self.load_solo_session_from_disk_unlocked(&candidate).await;
                }
            }
        }

        // Check persisted swarm member sessions.
        let swarm_arcs: Vec<Arc<AsyncMutex<SwarmManager>>> =
            self.swarms.lock().await.values().cloned().collect();
        for swarm_arc in swarm_arcs {
            let found = {
                let swarm = swarm_arc.lock().await;
                swarm.roster().members.values().find_map(|m| {
                    if &m.session_id == session_id {
                        Some((
                            swarm.swarm_id().clone(),
                            m.name.clone(),
                            m.workspace_path.clone(),
                            swarm.member_session_path(&m.name),
                        ))
                    } else {
                        None
                    }
                })
            };
            if let Some((swid, name, ws_path, sess_path)) = found {
                return self
                    .load_swarm_member_session_unlocked(&swid, &name, &ws_path, &sess_path)
                    .await;
            }
        }

        // Check ALL persisted Chief of Staff sessions (`user-agent` and `cos.<slug>`).
        let cos_match = {
            let reg = self.cos_registry.lock().await;
            let list = reg.list().await?;
            match list.into_iter().find(|r| &r.session_id == session_id) {
                Some(rec) => {
                    let sess_path = reg.instance(&rec.cos_id)?.session_path();
                    Some((rec, sess_path))
                }
                None => None,
            }
        };
        if let Some((cos_rec, sess_path)) = cos_match {
            return self.load_cos_session_unlocked(&cos_rec, &sess_path).await;
        }

        Err(CoreError::NotFound(format!("session '{session_id}'")))
    }

    pub(super) async fn ensure_cos_session_loaded(
        self: &Arc<Self>,
        cos_record: &CosRecord,
        _session_path: &str,
    ) -> CoreResult<Arc<SessionRecord>> {
        if let Some(record) = self
            .sessions
            .lock()
            .await
            .get(&cos_record.session_id)
            .cloned()
        {
            return Ok(record);
        }
        let _barrier_guard = self.session_load_lock.read().await;
        let per_session_lock = self.per_session_load_lock(&cos_record.session_id);
        let _load_guard = per_session_lock.lock().await;
        if let Some(record) = self
            .sessions
            .lock()
            .await
            .get(&cos_record.session_id)
            .cloned()
        {
            return Ok(record);
        }
        // Re-read the latest persisted `CosRecord` under `session_load_lock` so a concurrent
        // migration/update cannot leave us loading a stale epoch or system prompt.
        let (fresh_cos, fresh_session_path) = {
            let store = self
                .cos_registry
                .lock()
                .await
                .instance(&cos_record.cos_id)?;
            let rec = store.require_record().await?;
            (rec, store.session_path())
        };
        self.load_cos_session_unlocked(&fresh_cos, &fresh_session_path)
            .await
    }

    pub(super) async fn load_cos_session_unlocked(
        self: &Arc<Self>,
        cos_record: &CosRecord,
        session_path: &str,
    ) -> CoreResult<Arc<SessionRecord>> {
        let agent_name = match &cos_record.project {
            Some(slug) => project_cos_agent_id(slug)?,
            None => USER_AGENT_AGENT_ID.to_owned(),
        };
        let (caller_member_name, role_or_skill) = if cos_record.project.is_some() {
            (agent_name.clone(), "project-cos".to_owned())
        } else {
            ("chief-of-staff".to_owned(), "chief-of-staff".to_owned())
        };
        let cos_caller_token = self.mint_session_caller_token(CallerIdentity {
            session_id: cos_record.session_id.clone(),
            scope_id: cos_record.cos_id.clone(),
            swarm_id: None,
            member_name: Some(caller_member_name),
            role_or_skill,
        });
        let mut loop_cfg = AgentLoopConfig::new(
            session_path,
            &cos_record.home_dir,
            self.config.logs_dir.to_string_lossy().as_ref(),
            self.config.socket_path.to_string_lossy().as_ref(),
        );
        loop_cfg.agent_name = agent_name;
        loop_cfg.swarm_id = None;
        loop_cfg.scope_id = Some(cos_record.cos_id.clone());
        loop_cfg.caller_token = Some(cos_caller_token);
        loop_cfg.system_instruction = Some(self.build_live_cos_system_prompt(cos_record).await);
        loop_cfg.auto_compact_prompt_tokens = self.config.auto_compact_prompt_tokens;
        loop_cfg.auto_compact_keep_recent = self.config.auto_compact_keep_recent;
        let agent = AgentLoop::load(self.agent_deps(), loop_cfg).await?;
        let sid = agent.session_id().clone();
        if let Some(existing) = self.sessions.lock().await.get(&sid).cloned() {
            return Ok(existing);
        }
        if agent.model_config() != &cos_record.model
            && self.is_cos_local_home_for_reconcile(cos_record).await
        {
            let reconciled = self
                .cos_registry
                .lock()
                .await
                .instance(&cos_record.cos_id)?
                .update_model(agent.model_config().clone())
                .await?;
            self.mirror_cos_to_scope_store(&reconciled).await?;
        }
        Ok(self.register_agent_loop(agent).await)
    }

    pub(super) async fn load_solo_session_from_disk_unlocked(
        self: &Arc<Self>,
        session_path: &str,
    ) -> CoreResult<Arc<SessionRecord>> {
        // Read raw bytes ONCE and parse ONLY line 1 for SessionMeta; defer workspace/MCP
        // system-prompt discovery lazily until first `session.prompt` (`BE-4`).
        let raw_bytes = self.fs.read_bytes(session_path).await?;
        let first_line_end = raw_bytes
            .iter()
            .position(|&b| b == b'\n')
            .unwrap_or(raw_bytes.len());
        let first_line = std::str::from_utf8(&raw_bytes[..first_line_end])
            .map_err(|err| CoreError::CorruptSessionLog {
                line: 1,
                message: err.to_string(),
            })?
            .trim();
        let root_entry: SessionEntry =
            serde_json::from_str(first_line).map_err(|err| CoreError::CorruptSessionLog {
                line: 1,
                message: err.to_string(),
            })?;
        let meta = match root_entry.kind {
            EntryKind::SessionMeta(meta) => meta,
            _ => {
                return Err(CoreError::InvalidState(format!(
                    "session '{session_path}' missing SessionMeta root"
                )));
            }
        };

        let agent_name = meta.agent_name.clone().unwrap_or_else(|| "solo".to_owned());
        let mut loop_cfg = AgentLoopConfig::new(
            session_path,
            &meta.workspace_path,
            self.config.logs_dir.to_string_lossy().as_ref(),
            self.config.socket_path.to_string_lossy().as_ref(),
        );
        loop_cfg.agent_name = agent_name.clone();
        loop_cfg.swarm_id = meta.swarm_id.clone();
        loop_cfg.system_instruction = None;
        loop_cfg.is_reflector = meta.is_reflector;
        loop_cfg.auto_compact_prompt_tokens = self.config.auto_compact_prompt_tokens;
        loop_cfg.auto_compact_keep_recent = self.config.auto_compact_keep_recent;
        loop_cfg.direnv_mode = self
            .resolve_effective_direnv_mode(
                meta.direnv_mode,
                None,
                None,
                &meta.workspace_path,
                meta.is_reflector,
            )
            .await;

        let mut deps = self.agent_deps();
        let mut agent =
            AgentLoop::load_from_raw_bytes(deps.clone(), loop_cfg.clone(), &raw_bytes).await?;
        let sid = agent.session_id().clone();
        if let Some(entry) = self.session_sandbox_entry(&sid) {
            match entry {
                crate::compute_rpc::SessionSandboxEntry::Bound(binding) => {
                    deps.process = Arc::clone(&binding.runner);
                    loop_cfg.workspace_path = binding.handle.workspace_path.clone();
                    loop_cfg.sandbox_mode = Some(binding.handle.attachment);
                    agent = AgentLoop::load_from_raw_bytes(deps, loop_cfg, &raw_bytes)
                        .await?
                        .with_workspace_fs(Arc::clone(&binding.workspace_fs));
                }
                crate::compute_rpc::SessionSandboxEntry::Unavailable { handle, error } => {
                    return Err(CoreError::ComputeProviderUnavailable(format!(
                        "session '{}' is bound to sandbox '{}' on provider '{}' which is unavailable (refusing host-local fallback): {error}",
                        sid.as_str(),
                        handle.id,
                        handle.provider
                    )));
                }
            }
        }
        let solo_scope = meta
            .swarm_id
            .as_ref()
            .map(|sw| ScopeId::from(sw.as_str()))
            .unwrap_or_else(|| ScopeId::from(sid.as_str()));
        let solo_token = self.mint_session_caller_token(CallerIdentity {
            session_id: sid.clone(),
            scope_id: solo_scope,
            swarm_id: meta.swarm_id.clone(),
            member_name: Some(agent_name.clone()),
            role_or_skill: if meta.swarm_id.is_some() {
                agent_name
            } else {
                "solo".to_owned()
            },
        });
        agent.set_caller_token(Some(solo_token));
        Ok(self.register_agent_loop(agent).await)
    }

    pub(crate) async fn build_session_system_prompt_pub(
        &self,
        workspace_path: &str,
        swarm_id: Option<&SwarmId>,
        agent_name: &str,
        extra_instructions: Option<&str>,
    ) -> String {
        self.build_session_system_prompt(workspace_path, swarm_id, agent_name, extra_instructions)
            .await
    }

    pub(crate) async fn register_agent_loop_pub(
        self: &Arc<Self>,
        agent: AgentLoop,
    ) -> Arc<SessionRecord> {
        self.register_agent_loop(agent).await
    }

    pub(crate) async fn collect_session_summaries(
        &self,
        workspace_filter: Option<&str>,
    ) -> CoreResult<Vec<SessionSummary>> {
        let mut by_id: BTreeMap<SessionId, SessionSummary> = BTreeMap::new();

        // 1. In-memory active sessions take precedence.
        {
            let map = self.sessions.lock().await;
            for (sid, rec) in map.iter() {
                let summary = rec.summary();
                if workspace_filter.is_none_or(|w| summary.workspace_path == w) {
                    by_id.insert(sid.clone(), summary);
                }
            }
        }

        // 2. Discover any persisted solo sessions not yet loaded in memory.
        let sessions_root = self.config.sessions_dir.to_string_lossy().into_owned();
        if self.fs.exists(&sessions_root).await? {
            for proj in self.fs.list_dir(&sessions_root).await.unwrap_or_default() {
                let proj_dir = join_posix_path(&sessions_root, &proj);
                let files = self.fs.list_dir(&proj_dir).await.unwrap_or_default();
                for file in files {
                    let Some(stem) = file.strip_suffix(".jsonl") else {
                        continue;
                    };
                    // Skip files whose SessionId is already loaded in memory BEFORE touching disk (`BE-3`).
                    if by_id.contains_key(&SessionId::from(stem)) {
                        continue;
                    }
                    let path = join_posix_path(&proj_dir, &file);

                    // On real OS filesystems, serve cached summary when (len, mtime_ns) is unchanged (`BE-3`).
                    let os_stat: Option<(u64, u128)> =
                        tokio::fs::metadata(&path).await.ok().map(|m| {
                            let mtime = m
                                .modified()
                                .ok()
                                .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
                                .map(|d| d.as_nanos())
                                .unwrap_or(0);
                            (m.len(), mtime)
                        });
                    if let Some((file_len, modified_ns)) = os_stat {
                        let cached = self
                            .session_summary_cache
                            .lock()
                            .unwrap_or_else(|poisoned| poisoned.into_inner())
                            .get(&path)
                            .and_then(|entry| {
                                if entry.file_len == file_len && entry.modified_ns == modified_ns {
                                    Some(entry.summary.clone())
                                } else {
                                    None
                                }
                            });
                        if let Some(summary) = cached {
                            if !by_id.contains_key(&summary.session_id)
                                && workspace_filter.is_none_or(|w| summary.workspace_path == w)
                            {
                                by_id.insert(summary.session_id.clone(), summary);
                            }
                            continue;
                        }
                    }

                    let Ok(raw) = self.fs.read_to_string(&path).await else {
                        continue;
                    };
                    let Ok(tree) = SessionTree::from_jsonl(&raw) else {
                        continue;
                    };
                    let Ok(branch) = tree.active_branch() else {
                        continue;
                    };
                    let Some(EntryKind::SessionMeta(meta)) = branch.first().map(|e| &e.kind) else {
                        continue;
                    };
                    let mut active_model = meta.model.clone();
                    for entry in &branch {
                        if let EntryKind::ModelChange { model } = &entry.kind {
                            active_model = model.clone();
                        }
                    }
                    let summary = SessionSummary {
                        session_id: meta.session_id.clone(),
                        project_key: meta.project_key.clone(),
                        workspace_path: meta.workspace_path.clone(),
                        session_path: path.clone(),
                        title: meta.title.clone(),
                        model: active_model,
                        state: SessionState::Idle,
                        head_id: tree.head_id().cloned(),
                        swarm_id: meta.swarm_id.clone(),
                        agent_name: meta.agent_name.clone(),
                        is_reflector: meta.is_reflector,
                        direnv_mode: meta.direnv_mode,
                        created_at_ms: meta.created_at_ms,
                        entries_count: tree.len(),
                    };
                    if let Some((file_len, modified_ns)) = os_stat {
                        self.session_summary_cache
                            .lock()
                            .unwrap_or_else(|poisoned| poisoned.into_inner())
                            .insert(
                                path,
                                CachedDiskSessionSummary {
                                    file_len,
                                    modified_ns,
                                    summary: summary.clone(),
                                },
                            );
                    }
                    if by_id.contains_key(&summary.session_id) {
                        continue;
                    }
                    if workspace_filter.is_some_and(|w| summary.workspace_path != w) {
                        continue;
                    }
                    by_id.insert(summary.session_id.clone(), summary);
                }
            }
        }

        // 3. Discover any persisted CoS sessions (`user-agent` and `cos.<slug>`) not yet in memory.
        let cos_list = self
            .cos_registry
            .lock()
            .await
            .list()
            .await
            .unwrap_or_default();
        for cos_rec in cos_list {
            if by_id.contains_key(&cos_rec.session_id) {
                continue;
            }
            let Ok(store) = self.cos_registry.lock().await.instance(&cos_rec.cos_id) else {
                continue;
            };
            let path = store.session_path();
            let Ok(raw) = self.fs.read_to_string(&path).await else {
                continue;
            };
            let Ok(tree) = SessionTree::from_jsonl(&raw) else {
                continue;
            };
            let Ok(branch) = tree.active_branch() else {
                continue;
            };
            let Some(EntryKind::SessionMeta(meta)) = branch.first().map(|e| &e.kind) else {
                continue;
            };
            let mut active_model = meta.model.clone();
            for entry in &branch {
                if let EntryKind::ModelChange { model } = &entry.kind {
                    active_model = model.clone();
                }
            }
            if workspace_filter.is_some_and(|w| meta.workspace_path != w) {
                continue;
            }
            by_id.insert(
                meta.session_id.clone(),
                SessionSummary {
                    session_id: meta.session_id.clone(),
                    project_key: meta.project_key.clone(),
                    workspace_path: meta.workspace_path.clone(),
                    session_path: path,
                    title: meta.title.clone(),
                    model: active_model,
                    state: SessionState::Idle,
                    head_id: tree.head_id().cloned(),
                    swarm_id: None,
                    agent_name: meta.agent_name.clone(),
                    is_reflector: meta.is_reflector,
                    direnv_mode: meta.direnv_mode,
                    created_at_ms: meta.created_at_ms,
                    entries_count: tree.len(),
                },
            );
        }

        Ok(by_id.into_values().collect())
    }

    pub(super) async fn list_all_tasks(&self, session_id: Option<&SessionId>) -> Vec<TaskInfo> {
        if let Some(os_runner) = &self.os_process {
            for info in os_runner.list_tasks(None) {
                self.record_task(info);
            }
        }
        for runner in self.bound_sandbox_runners() {
            for info in runner.list_tasks(None).await {
                self.record_task(info);
            }
        }

        let ids: Vec<TaskId> = {
            let guard = self
                .tasks
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            guard.keys().cloned().collect()
        };

        for id in ids {
            if let Ok(fresh) = self.lookup_task_status(&id).await {
                self.record_task(fresh);
            }
        }

        let guard = self
            .tasks
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        guard
            .values()
            .filter(|t| session_id.is_none_or(|sid| &t.session_id == sid))
            .cloned()
            .collect()
    }
}

pub(super) fn build_summary_from_agent(agent: &AgentLoop) -> SessionSummary {
    let branch = agent.tree().active_branch().unwrap_or_default();
    let meta = branch.first().and_then(|e| match &e.kind {
        EntryKind::SessionMeta(m) => Some(m),
        _ => None,
    });
    SessionSummary {
        session_id: agent.session_id().clone(),
        project_key: meta.map(|m| m.project_key.clone()).unwrap_or_default(),
        workspace_path: meta
            .map(|m| m.workspace_path.clone())
            .unwrap_or_else(|| agent.config().workspace_path.clone()),
        session_path: agent.config().session_path.clone(),
        title: meta.and_then(|m| m.title.clone()),
        model: agent.model_config().clone(),
        state: agent.state(),
        head_id: agent.tree().head_id().cloned(),
        swarm_id: agent.config().swarm_id.clone(),
        agent_name: Some(agent.config().agent_name.clone()),
        is_reflector: meta.is_some_and(|m| m.is_reflector),
        direnv_mode: agent
            .config()
            .direnv_mode
            .or_else(|| meta.and_then(|m| m.direnv_mode)),
        created_at_ms: meta.map(|m| m.created_at_ms).unwrap_or(0),
        entries_count: agent.tree().len(),
    }
}

/// Returns `true` iff a session is a background reflection or system audit session that should be
/// hidden from default `session.list` and gateway sidebar snapshots (`#309`).
///
/// Matches persisted `is_reflector == true`, session IDs starting with `"refl_"`, or titles
/// starting with `"self-reflect:"` (including legacy pre-Wave-2 audit sessions on disk).
pub(crate) fn is_background_system_session_parts(
    session_id: &str,
    title: Option<&str>,
    is_reflector: bool,
) -> bool {
    is_reflector
        || session_id.starts_with("refl_")
        || title.is_some_and(|t| t.starts_with("self-reflect:"))
}

pub(crate) fn is_background_system_session(summary: &SessionSummary) -> bool {
    is_background_system_session_parts(
        summary.session_id.as_str(),
        summary.title.as_deref(),
        summary.is_reflector,
    )
}

pub(super) fn collect_tree_entries(tree: &SessionTree) -> Vec<SessionEntry> {
    tree.entry_ids()
        .iter()
        .filter_map(|id| tree.get(id).cloned())
        .collect()
}

fn derive_scope_id_for_session(session_id: &SessionId) -> ScopeId {
    let mut sanitized: String = session_id
        .as_str()
        .chars()
        .map(|c| {
            let lower = c.to_ascii_lowercase();
            if lower.is_ascii_lowercase()
                || lower.is_ascii_digit()
                || matches!(lower, '.' | '_' | '-')
            {
                lower
            } else {
                '-'
            }
        })
        .collect();
    sanitized = sanitized.replace("..", "-");
    if sanitized.is_empty()
        || !sanitized
            .as_bytes()
            .first()
            .is_some_and(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
    {
        sanitized = format!("agent-{sanitized}");
    }
    if sanitized.len() > epsilon_proto::MAX_SCOPE_ID_LEN {
        sanitized.truncate(epsilon_proto::MAX_SCOPE_ID_LEN);
    }
    ScopeId::from(sanitized)
}

pub(super) fn extract_last_assistant_text(tree: &SessionTree) -> String {
    let Ok(branch) = tree.active_branch() else {
        return String::new();
    };
    for entry in branch.iter().rev() {
        if let EntryKind::AssistantTurn { parts, .. } = &entry.kind {
            let mut out = String::new();
            for part in parts {
                match part {
                    AssistantPart::Text { text, .. } => out.push_str(text),
                    AssistantPart::ExecutableCode { language, code, .. } => {
                        out.push_str(&epsilon_proto::render_executable_code_display(
                            language, code,
                        ));
                    }
                    AssistantPart::CodeExecutionResult {
                        outcome, output, ..
                    } => {
                        out.push_str(&epsilon_proto::render_code_execution_result_display(
                            outcome,
                            output.as_deref(),
                        ));
                    }
                    AssistantPart::Thought { .. } | AssistantPart::ToolCall(_) => {}
                }
            }
            return out;
        }
    }
    String::new()
}
