//! Project registry, user-agent lifecycle JSON-RPC handlers, and per-project token budget tracking.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, Weak};

use async_trait::async_trait;
use epsilon_bus::{Ed25519KeyPairExt, Ed25519Verifier};
use epsilon_core::{
    AgentLoop, AgentLoopConfig, CoreError, CoreResult, CreateProjectRequest, DEFAULT_MESH_SCOPE_ID,
    EffectiveProjectConfig, MAX_COS_DIGEST_SUMMARY_BYTES, MAX_COS_DIGEST_TOTAL_MEMORY_BYTES,
    SwarmManager, TokenBudgetHook, USER_AGENT_AGENT_ID, USER_AGENT_SCOPE_ID, UpdateProjectRequest,
    canonicalize_or_validate_git_remote, chief_of_staff_boot_snapshot, constant_time_eq,
    cos_to_agent_record, cos_to_scope_node, cos_to_summary, extract_cos_memory_digest,
    is_ed25519_peer_id_hex, load_effective_project_config, normalize_posix_path,
    parse_project_cos_scope_id, project_cos_agent_id, project_cos_boot_snapshot,
    project_cos_scope_id, resolve_cross_node_project_slug, sign_backup_snapshot, sign_epoch_fence,
    validate_project_cos_invariants, validate_project_slug,
};
use epsilon_proto::{
    AgentDisposition, AgentLifecycleState, ApprovalStatus, CardKind, CardLifecycleState,
    CosBoundaryPolicy, CosDigestSnapshot, CosRecord, EpochFenceNotice, MemberState, NodeTrustTier,
    PeerId, ProjectCosConfig, ProjectCosDigest, ProjectKind, ProjectRecord, ProjectSlug,
    PromptMode, ReplicationScope, RpcError, ScopeId, ScopeKind, ScopeNode, SwarmId, TokenBudget,
    TokenUsage, UserAgentBackupSnapshot, UserAgentPlacement, UserAgentRecord, WorkspaceMode,
};
use serde_json::{Value, json};
use tokio::sync::{Mutex as AsyncMutex, oneshot};
use tracing::warn;

use super::params::{
    CosDigestParams, CosDisableParams, CosEnableParams, CosListParams, CosPromptParams,
    CosStatusParams, EmptyParams, ModelInput, ProjectCreateParams, ProjectGetParams,
    ProjectResolveSlugParams, ProjectSlugParams, ProjectUpdateParams, UserAgentBackupApplyParams,
    UserAgentBackupExportParams, UserAgentFenceParams, UserAgentInitParams, UserAgentMigrateParams,
    UserAgentPromptParams, error_codes, map_core_err, parse_optional_params, parse_params,
    validate_model_config_rpc,
};

use super::{CallerIdentity, CallerKind, DaemonState, PendingSessionWork, SessionRecord};

impl DaemonState {
    pub(super) async fn rpc_project_create(&self, mut params: Value) -> Result<Value, RpcError> {
        let caller = self.extract_caller_kind_from_params(&mut params)?;
        if Self::caller_project_cos_slug(&caller).is_some() {
            return Err(RpcError::new(
                error_codes::INVALID_STATE,
                "project CoS cannot create projects ([D58])",
            ));
        }
        let params: ProjectCreateParams = parse_params(params)?;
        validate_project_slug(params.slug.as_str()).map_err(map_core_err)?;

        // Load checked-in `epsilon.toml` (with `.epsilon/worktree.toml` & `.epsilon/mcp.json`
        // fallbacks) when `repo_path` exists for a git-backed `Repo` project. Symlink escapes,
        // invalid `epsilon.toml`, and untrusted hooks/skills fail closed unless explicitly trusted.
        let repo_root_path = std::path::Path::new(&params.repo_path);
        let trust_repo_config = params.trust_repo_config.unwrap_or(false);
        let has_repo_path = !params.repo_path.trim().is_empty();
        let effective_cfg = if params.kind == ProjectKind::Repo
            && has_repo_path
            && self.fs.exists(&params.repo_path).await.unwrap_or(false)
        {
            super::verify_repo_relative_path_contained(
                repo_root_path,
                epsilon_core::PROJECT_CONFIG_FILENAME,
                epsilon_core::PROJECT_CONFIG_FILENAME,
                true,
            )
            .map_err(map_core_err)?;
            let eff = load_effective_project_config(self.fs.as_ref(), &params.repo_path)
                .await
                .map_err(map_core_err)?;
            eff.validate_untrusted_hooks_and_skills(trust_repo_config)
                .map_err(map_core_err)?;
            if let Some(ref rel_mcp) = eff.mcp_config_path {
                super::verify_repo_relative_path_contained(
                    repo_root_path,
                    rel_mcp,
                    "mcp.config_path",
                    false,
                )
                .map_err(map_core_err)?;
            }
            for rel_skill in &eff.skills_paths {
                super::verify_repo_relative_path_contained(
                    repo_root_path,
                    rel_skill,
                    "skills.paths",
                    false,
                )
                .map_err(map_core_err)?;
            }
            eff
        } else {
            EffectiveProjectConfig::default()
        };

        let title = match params.title {
            Some(t) => t,
            None => effective_cfg
                .project
                .name
                .clone()
                .unwrap_or_else(|| params.slug.as_str().to_owned()),
        };
        let default_model = match params.default_model {
            Some(m) => {
                let cfg = m.into_config();
                validate_model_config_rpc(&cfg)?;
                Some(cfg)
            }
            None => match effective_cfg.project.default_model.as_deref() {
                Some(m) => {
                    let cfg = ModelInput::Name(m.to_owned()).into_config();
                    validate_model_config_rpc(&cfg)?;
                    Some(cfg)
                }
                None => None,
            },
        };

        let eff_max_total = params.max_total_tokens.or(effective_cfg.budget.max_tokens);
        let eff_max_prompt = params
            .max_prompt_tokens
            .or(effective_cfg.budget.max_prompt_tokens);
        let eff_max_output = params
            .max_output_tokens
            .or(effective_cfg.budget.max_output_tokens);
        let token_budget = match (
            params.token_budget,
            eff_max_total,
            eff_max_prompt,
            eff_max_output,
        ) {
            (Some(mut b), max_total, max_prompt, max_output) => {
                if let Some(v) = max_total {
                    b.max_total_tokens = Some(v);
                }
                if let Some(v) = max_prompt {
                    b.max_prompt_tokens = Some(v);
                }
                if let Some(v) = max_output {
                    b.max_output_tokens = Some(v);
                }
                Some(b)
            }
            (None, None, None, None) => None,
            (None, max_total_tokens, max_prompt_tokens, max_output_tokens) => Some(TokenBudget {
                max_total_tokens,
                max_prompt_tokens,
                max_output_tokens,
                ..TokenBudget::default()
            }),
        };

        let validated_param_mcp = match params.mcp_config_path {
            Some(raw) => {
                let norm = super::validate_project_config_path_param(
                    &raw,
                    "mcp_config_path",
                    has_repo_path.then_some(repo_root_path),
                )
                .map_err(map_core_err)?;
                if norm.is_empty() { None } else { Some(norm) }
            }
            None => None,
        };
        let validated_param_skills = match params.skills_paths {
            Some(paths) => {
                let mut out = Vec::with_capacity(paths.len());
                for raw in paths {
                    let norm = super::validate_project_config_path_param(
                        &raw,
                        "skills_paths",
                        has_repo_path.then_some(repo_root_path),
                    )
                    .map_err(map_core_err)?;
                    if !norm.is_empty() {
                        out.push(norm);
                    }
                }
                Some(out)
            }
            None => None,
        };
        if let Some(ref cos_cfg) = params.cos {
            if cos_cfg.enabled {
                return Err(RpcError::new(
                    error_codes::INVALID_STATE,
                    "cannot set cos.enabled = true in project.create; create the project with cos.enabled = false and call cos.enable",
                ));
            }
            if let Some(ref m) = cos_cfg.model {
                validate_model_config_rpc(m)?;
            }
            if let Some(ref sm) = cos_cfg.schedule_model {
                validate_model_config_rpc(sm)?;
            }
        }

        let mcp_config_path = validated_param_mcp.or(effective_cfg.mcp_config_path);
        let skills_paths = validated_param_skills.unwrap_or(effective_cfg.skills_paths);

        let record = {
            let store = self.project_store.lock().await;
            let rec = store
                .create(CreateProjectRequest {
                    slug: params.slug,
                    title,
                    repo_path: params.repo_path,
                    kind: params.kind,
                    area_uuid: params.area_uuid,
                    canonical_git_remote: params.canonical_git_remote,
                    default_model,
                    token_budget,
                    mcp_config_path,
                    inherit_global_mcp: params.inherit_global_mcp,
                    skills_paths,
                    reflection_policy: params.reflection_policy,
                    direnv_mode: params.direnv_mode,
                    cos: params.cos,
                })
                .await
                .map_err(map_core_err)?;
            self.index_project_repo(&rec);
            rec
        };
        self.invalidate_workspace_mcp_pools_for_project(&record.slug, &record.repo_path)
            .await;
        self.mirror_project_to_scope_store(&record)
            .await
            .map_err(map_core_err)?;
        Ok(json!({ "project": record }))
    }

    pub(super) async fn rpc_project_list(&self, mut params: Value) -> Result<Value, RpcError> {
        let caller = self.extract_caller_kind_from_params(&mut params)?;
        let _: EmptyParams = parse_optional_params(params)?;
        let mut projects = self
            .project_store
            .lock()
            .await
            .list()
            .await
            .map_err(map_core_err)?;
        if let Some(owner_slug) = Self::caller_project_cos_slug(&caller) {
            projects.retain(|p| p.slug == owner_slug);
        } else if Self::is_global_cos_caller(&caller) {
            let sealed = self.sealed_project_slugs().await;
            projects.retain(|p| !p.is_sealed() && !sealed.contains(&p.slug));
        }
        Ok(json!({ "projects": projects }))
    }

    pub(super) async fn rpc_project_get(&self, mut params: Value) -> Result<Value, RpcError> {
        let caller = self.extract_caller_kind_from_params(&mut params)?;
        let params: ProjectGetParams = parse_params(params)?;
        validate_project_slug(params.slug.as_str()).map_err(map_core_err)?;
        self.enforce_single_voice_and_project_boundary(
            &caller,
            Some(&params.slug),
            false,
            "project.get",
            None,
        )
        .await?;
        let project = self
            .project_store
            .lock()
            .await
            .get(params.slug.as_str())
            .await
            .map_err(map_core_err)?;
        if Self::is_global_cos_caller(&caller)
            && (project.is_sealed() || self.is_project_sealed(&project.slug).await)
        {
            return Err(map_core_err(CoreError::NotFound(format!(
                "project '{}'",
                params.slug
            ))));
        }
        Ok(json!({ "project": project }))
    }

    pub(super) async fn rpc_project_update(&self, mut params: Value) -> Result<Value, RpcError> {
        let caller = self.extract_caller_kind_from_params(&mut params)?;
        let params: ProjectUpdateParams = parse_params(params)?;
        validate_project_slug(params.slug.as_str()).map_err(map_core_err)?;
        self.enforce_single_voice_and_project_boundary(
            &caller,
            Some(&params.slug),
            true,
            "project.update",
            None,
        )
        .await?;
        let default_model = match params.default_model {
            Some(Some(m)) => {
                let cfg = m.into_config();
                validate_model_config_rpc(&cfg)?;
                Some(Some(cfg))
            }
            Some(None) => Some(None),
            None => None,
        };
        if let Some(Some(ref cos_cfg)) = params.cos {
            if let Some(ref m) = cos_cfg.model {
                validate_model_config_rpc(m)?;
            }
            if let Some(ref sm) = cos_cfg.schedule_model {
                validate_model_config_rpc(sm)?;
            }
        }

        // Strict lock hierarchy: serialize per-slug CoS/project mutations without nesting
        // `project_store` and `cos_registry` simultaneously.
        let cos_lock = self.cos_init_lock(&params.slug);
        let _cos_guard = cos_lock.lock().await;

        let existing = self
            .project_store
            .lock()
            .await
            .get(params.slug.as_str())
            .await
            .map_err(map_core_err)?;

        let has_cap_override = params.max_total_tokens.is_some()
            || params.max_prompt_tokens.is_some()
            || params.max_output_tokens.is_some();
        let resolved_budget = if params.clear_budget == Some(true) {
            Some(None)
        } else if let Some(explicit_budget) = params.token_budget {
            Some(explicit_budget.map(|mut b| {
                if let Some(v) = params.max_total_tokens {
                    b.max_total_tokens = Some(v);
                }
                if let Some(v) = params.max_prompt_tokens {
                    b.max_prompt_tokens = Some(v);
                }
                if let Some(v) = params.max_output_tokens {
                    b.max_output_tokens = Some(v);
                }
                b
            }))
        } else if has_cap_override {
            let mut b = existing.token_budget.clone().unwrap_or_default();
            if let Some(v) = params.max_total_tokens {
                b.max_total_tokens = Some(v);
            }
            if let Some(v) = params.max_prompt_tokens {
                b.max_prompt_tokens = Some(v);
            }
            if let Some(v) = params.max_output_tokens {
                b.max_output_tokens = Some(v);
            }
            Some(Some(b))
        } else {
            None
        };
        let existing_repo_path = Some(existing.repo_path.clone());
        let effective_repo_for_paths = match params.repo_path.as_deref() {
            Some(rp) => Some(std::path::PathBuf::from(rp)),
            None => existing_repo_path.as_ref().map(std::path::PathBuf::from),
        };
        let validated_mcp_update = match params.mcp_config_path {
            Some(Some(raw)) => {
                let norm = super::validate_project_config_path_param(
                    &raw,
                    "mcp_config_path",
                    effective_repo_for_paths.as_deref(),
                )
                .map_err(map_core_err)?;
                Some(if norm.is_empty() { None } else { Some(norm) })
            }
            Some(None) => Some(None),
            None => None,
        };
        let validated_skills_update = match params.skills_paths {
            Some(paths) => {
                let mut out = Vec::with_capacity(paths.len());
                for raw in paths {
                    let norm = super::validate_project_config_path_param(
                        &raw,
                        "skills_paths",
                        effective_repo_for_paths.as_deref(),
                    )
                    .map_err(map_core_err)?;
                    if !norm.is_empty() {
                        out.push(norm);
                    }
                }
                Some(out)
            }
            None => None,
        };

        // Pre-validate candidate invariants BEFORE mutating `cos/meta.json` or `project.json`.
        let candidate_remote = match &params.canonical_git_remote {
            Some(opt) => opt.clone(),
            None => existing.canonical_git_remote.clone(),
        };
        let candidate_cos = match &params.cos {
            Some(opt) => opt.clone(),
            None => existing.cos.clone(),
        };
        let mut candidate_inherit = match params.inherit_global_mcp {
            Some(opt) => opt,
            None => existing.inherit_global_mcp,
        };
        if candidate_cos
            .as_ref()
            .is_some_and(|c| c.boundary == CosBoundaryPolicy::Sealed)
            && candidate_inherit.is_none()
        {
            candidate_inherit = Some(false);
        }
        validate_project_cos_invariants(
            existing.kind,
            candidate_remote.as_deref(),
            existing.area_uuid.as_deref(),
            candidate_inherit,
            candidate_cos.as_ref(),
        )
        .map_err(map_core_err)?;

        // If `cos/meta.json` already exists, validate & sync CoS metadata FIRST (`cos/meta.json`
        // is crash-recovery authority) before writing `project.json`.
        let cos_scope_id = project_cos_scope_id(&params.slug).map_err(map_core_err)?;
        let existing_cos_rec = self
            .cos_registry
            .lock()
            .await
            .get(&cos_scope_id)
            .await
            .map_err(map_core_err)?;
        let mut synced_cos_rec: Option<CosRecord> = None;
        if let Some(ref cur_cos) = existing_cos_rec {
            if matches!(params.cos, Some(None)) && cur_cos.enabled {
                return Err(RpcError::new(
                    error_codes::INVALID_STATE,
                    format!(
                        "cannot clear project.cos while CoS '{}' is enabled; call cos.disable first",
                        cur_cos.cos_id
                    ),
                ));
            }
            if let Some(Some(ref new_cos)) = params.cos {
                let current_server = match &cur_cos.placement {
                    UserAgentPlacement::Pinned { server_id } => server_id.as_str(),
                };
                if let Some(ref req_peer) = new_cos.pinned_node
                    && req_peer.as_str() != current_server
                {
                    return Err(RpcError::new(
                        error_codes::INVALID_STATE,
                        format!(
                            "cannot change pinned_node of CoS '{}' from '{}' to '{}' via project.update; use migration",
                            cur_cos.cos_id, current_server, req_peer
                        ),
                    ));
                }
                let updated_cos = self
                    .cos_registry
                    .lock()
                    .await
                    .project_cos(&params.slug)
                    .map_err(map_core_err)?
                    .update_config(
                        new_cos.boundary,
                        new_cos.replication_scope,
                        new_cos.model.clone(),
                        Some(new_cos.enabled),
                    )
                    .await
                    .map_err(map_core_err)?;
                synced_cos_rec = Some(updated_cos);
            }
        } else if let Some(Some(ref new_cos)) = params.cos
            && new_cos.enabled
        {
            return Err(RpcError::new(
                error_codes::INVALID_STATE,
                format!(
                    "cannot set cos.enabled = true for project '{}' via project.update before CoS is initialized; call cos.enable first",
                    params.slug
                ),
            ));
        }

        let mcp_changed = validated_mcp_update.is_some()
            || params.inherit_global_mcp.is_some()
            || params.cos.is_some();
        let record = self
            .project_store
            .lock()
            .await
            .update(
                params.slug.as_str(),
                UpdateProjectRequest {
                    title: params.title,
                    repo_path: params.repo_path,
                    canonical_git_remote: params.canonical_git_remote,
                    default_model,
                    token_budget: resolved_budget,
                    mcp_config_path: validated_mcp_update,
                    inherit_global_mcp: params.inherit_global_mcp,
                    skills_paths: validated_skills_update,
                    reflection_policy: params.reflection_policy,
                    direnv_mode: params.direnv_mode,
                    cos: params.cos,
                },
            )
            .await
            .map_err(map_core_err)?;
        self.index_project_repo(&record);
        let repo_changed = existing_repo_path.as_deref().is_some_and(|old| {
            normalize_posix_path(old) != normalize_posix_path(&record.repo_path)
        });
        if mcp_changed || repo_changed {
            // Invalidate cached workspace MCP pools for BOTH `repo_path` AND
            // `<home>/projects/<slug>/cos` (plus previous repo_path if moved).
            self.invalidate_workspace_mcp_pools_for_project(&record.slug, &record.repo_path)
                .await;
            if repo_changed && let Some(old_repo) = existing_repo_path.as_deref() {
                self.invalidate_workspace_mcp_pools_for_repo(old_repo).await;
            }
        }
        self.mirror_project_to_scope_store(&record)
            .await
            .map_err(map_core_err)?;
        if let Some(ref updated_cos) = synced_cos_rec {
            self.mirror_cos_to_scope_store(updated_cos)
                .await
                .map_err(map_core_err)?;
        }
        Ok(json!({ "project": record }))
    }

    pub(super) async fn rpc_project_delete(&self, mut params: Value) -> Result<Value, RpcError> {
        let caller = self.extract_caller_kind_from_params(&mut params)?;
        let params: ProjectSlugParams = parse_params(params)?;
        validate_project_slug(params.slug.as_str()).map_err(map_core_err)?;
        if matches!(caller, CallerKind::Agent(_)) {
            return Err(RpcError::new(
                error_codes::INVALID_STATE,
                "agents cannot delete projects",
            ));
        }

        let cos_lock = self.cos_init_lock(&params.slug);
        let _cos_guard = cos_lock.lock().await;

        // Fail closed if `cos.<slug>` currently has an active turn (`PR-08`).
        let cos_scope_id = project_cos_scope_id(&params.slug).map_err(map_core_err)?;
        let cos_record = self
            .cos_registry
            .lock()
            .await
            .get(&cos_scope_id)
            .await
            .map_err(map_core_err)?;
        if let Some(ref cos_rec) = cos_record
            && let Some(sess_rec) = self.sessions.lock().await.get(&cos_rec.session_id).cloned()
        {
            let is_active = {
                let d = sess_rec
                    .dispatch
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner());
                d.running || d.in_turn || d.in_compact || !d.inbox.is_empty()
            };
            if is_active {
                return Err(map_core_err(CoreError::InvalidState(format!(
                    "cannot delete project '{}': project CoS '{}' has an active turn",
                    params.slug, cos_rec.cos_id
                ))));
            }
        }

        // Fail closed if any active swarm still references this project (`[D62]`, ADR 0014):
        // refuse deletion when any referencing swarm has a `Working` member or any
        // non-coordinator worker in `Working` or `Waiting`.
        let swarm_arcs: Vec<Arc<AsyncMutex<SwarmManager>>> =
            self.swarms.lock().await.values().cloned().collect();
        for swarm_arc in swarm_arcs {
            let swarm = swarm_arc.lock().await;
            let roster = swarm.roster();
            if roster.project.as_ref() != Some(&params.slug) {
                continue;
            }
            let active_members: Vec<&str> = roster
                .members
                .values()
                .filter(|m| {
                    m.state == MemberState::Working
                        || (m.name != epsilon_core::COORDINATOR_NAME
                            && m.state == MemberState::Waiting)
                })
                .map(|m| m.name.as_str())
                .collect();
            if !active_members.is_empty() {
                return Err(map_core_err(CoreError::InvalidState(format!(
                    "cannot delete project '{}': active swarm '{}' still references it (active members: {})",
                    params.slug,
                    roster.swarm_id,
                    active_members.join(", ")
                ))));
            }
        }

        let project = {
            let store = self.project_store.lock().await;
            let proj = store
                .delete(params.slug.as_str())
                .await
                .map_err(map_core_err)?;
            self.unindex_project_repo(&proj.slug);
            proj
        };

        // Clean up `<home>/projects/<slug>/cos/meta.json` & evict any loaded CoS session so no
        // zombie CoS remains in memory or on disk.
        if let Ok(cos_store) = self.cos_registry.lock().await.project_cos(&project.slug) {
            let _ = cos_store.remove_meta_for_deleted_project().await;
        }
        if let Some(ref cos_rec) = cos_record {
            self.sessions.lock().await.remove(&cos_rec.session_id);
            self.revoke_caller_tokens_for_session(&cos_rec.session_id);
        }

        self.invalidate_workspace_mcp_pools_for_project(&project.slug, &project.repo_path)
            .await;

        let mut scope_changed = false;
        {
            let mut scopes = self.scope_store.lock().await;
            if let Ok(agent_id) = project_cos_agent_id(&project.slug)
                && scopes.remove_agent(&agent_id).is_some()
            {
                scope_changed = true;
            }
            if scopes.remove_scope(&cos_scope_id).is_ok() {
                scope_changed = true;
            }
            if let Ok(scope_id) = ScopeId::new(project.slug.as_str())
                && scopes.remove_scope(&scope_id).is_ok()
            {
                scope_changed = true;
            }
        }
        if scope_changed {
            let _ = self.persist_scope_store().await;
        }
        Ok(json!({ "project": project }))
    }

    pub(super) async fn rpc_project_resolve_slug(
        &self,
        mut params: Value,
    ) -> Result<Value, RpcError> {
        let _caller = self.extract_caller_kind_from_params(&mut params)?;
        let params: ProjectResolveSlugParams = parse_params(params)?;
        if params.repo_path.trim().is_empty() {
            return Err(RpcError::new(
                RpcError::INVALID_PARAMS,
                "project.resolve_slug 'repo_path' must not be empty",
            ));
        }

        let canonical_remote = match params.git_remote.as_deref() {
            Some(raw) if !raw.trim().is_empty() => {
                Some(canonicalize_or_validate_git_remote(raw).map_err(map_core_err)?)
            }
            _ => None,
        };

        let mut queried_peers: Vec<PeerId> = Vec::new();
        let peer_projects = match params.peer_projects {
            Some(explicit) => explicit,
            None => {
                let req_id = self.rng.next_id("catreq");
                queried_peers = self.broadcast_project_catalog_request(&req_id).await;
                self.local_project_summaries().await.map_err(map_core_err)?
            }
        };

        let resolution = resolve_cross_node_project_slug(
            params.proposed_slug.as_ref(),
            canonical_remote.as_deref(),
            &params.repo_path,
            &peer_projects,
        )
        .map_err(map_core_err)?;

        Ok(json!({
            "resolution": resolution,
            "canonical_git_remote": canonical_remote,
            "queried_peers": queried_peers,
        }))
    }

    fn require_human_operator_for_cos_lifecycle(
        caller: &CallerKind,
        rpc_name: &str,
    ) -> Result<(), RpcError> {
        if let CallerKind::Agent(id) = caller {
            return Err(RpcError::new(
                error_codes::INVALID_STATE,
                format!(
                    "agent '{}' cannot invoke owner-only CoS lifecycle RPC '{rpc_name}' ([D4], [D58])",
                    id.scope_id
                ),
            ));
        }
        Ok(())
    }

    pub(crate) async fn rpc_user_agent_init(&self, mut params: Value) -> Result<Value, RpcError> {
        let caller = self.extract_caller_kind_from_params(&mut params)?;
        Self::require_human_operator_for_cos_lifecycle(&caller, "user_agent.init")?;
        let params: UserAgentInitParams = parse_params(params)?;
        let model = params
            .model
            .map(ModelInput::into_config)
            .unwrap_or_else(|| self.default_model());
        validate_model_config_rpc(&model)?;
        let cos_record = self
            .cos_registry
            .lock()
            .await
            .mesh_cos()
            .init_pinned_cos(
                "Persistent User Agent",
                params.server_id,
                model,
                CosBoundaryPolicy::Standard,
                ReplicationScope::MeshWide,
            )
            .await
            .map_err(map_core_err)?;
        self.mirror_cos_to_scope_store(&cos_record)
            .await
            .map_err(map_core_err)?;
        Ok(json!({ "user_agent": cos_record.to_user_agent_record() }))
    }

    pub(crate) async fn rpc_user_agent_status(&self, mut params: Value) -> Result<Value, RpcError> {
        let caller = self.extract_caller_kind_from_params(&mut params)?;
        if Self::caller_project_cos_slug(&caller).is_some() {
            return Err(RpcError::new(
                error_codes::INVALID_STATE,
                "project CoS cannot inspect Global CoS status ([D58])",
            ));
        }
        let _: EmptyParams = parse_optional_params(params)?;
        let record = self
            .cos_registry
            .lock()
            .await
            .mesh_cos()
            .status()
            .await
            .map_err(map_core_err)?
            .map(|r| r.to_user_agent_record());
        Ok(json!({
            "initialized": record.is_some(),
            "user_agent": record,
        }))
    }

    pub(super) async fn rpc_user_agent_migrate(
        self: &Arc<Self>,
        mut params: Value,
    ) -> Result<Value, RpcError> {
        let caller = self.extract_caller_kind_from_params(&mut params)?;
        Self::require_human_operator_for_cos_lifecycle(&caller, "user_agent.migrate")?;
        let params: UserAgentMigrateParams = parse_params(params)?;

        // Serialize only against cold loads of the User Agent session via its per-session load
        // mutex (`per_session_load_lock`) rather than holding global `session_load_lock.write()`
        // across `rec.agent.lock().await`.
        // Strict lock hierarchy: `per_session_load_lock(ua_sid)` -> `record.agent` -> `cos_registry`.
        let current_sid = self
            .cos_registry
            .lock()
            .await
            .mesh_cos()
            .status()
            .await
            .map_err(map_core_err)?
            .map(|r| r.session_id);

        let per_session_lock = current_sid
            .as_ref()
            .map(|sid| self.per_session_load_lock(sid));
        let _load_guard = match per_session_lock.as_ref() {
            Some(lock) => Some(lock.lock().await),
            None => None,
        };

        let existing_record = match current_sid {
            Some(ref sid) => self.sessions.lock().await.get(sid).cloned(),
            None => None,
        };

        let mut agent_guard = if let Some(ref rec) = existing_record {
            Some(rec.agent.lock().await)
        } else {
            None
        };

        let new_server_id = params.server_id.clone();
        let (updated_cos, session_path) = {
            let store = self.cos_registry.lock().await.mesh_cos();
            let rec = store
                .migrate_home(params.expected_epoch, params.server_id)
                .await
                .map_err(map_core_err)?;
            (rec, store.session_path())
        };

        if let (Some(rec), Some(agent)) = (existing_record.as_ref(), agent_guard.as_mut()) {
            let cos_token = self.mint_session_caller_token(CallerIdentity {
                session_id: updated_cos.session_id.clone(),
                scope_id: updated_cos.cos_id.clone(),
                swarm_id: None,
                member_name: Some("chief-of-staff".to_owned()),
                role_or_skill: "chief-of-staff".to_owned(),
            });
            let mut loop_cfg = AgentLoopConfig::new(
                &session_path,
                &updated_cos.home_dir,
                self.config.logs_dir.to_string_lossy().as_ref(),
                self.config.socket_path.to_string_lossy().as_ref(),
            );
            loop_cfg.agent_name = USER_AGENT_AGENT_ID.to_owned();
            loop_cfg.swarm_id = None;
            loop_cfg.scope_id = Some(updated_cos.cos_id.clone());
            loop_cfg.caller_token = Some(cos_token);
            loop_cfg.system_instruction =
                Some(self.build_live_cos_system_prompt(&updated_cos).await);
            loop_cfg.auto_compact_prompt_tokens = self.config.auto_compact_prompt_tokens;
            loop_cfg.auto_compact_keep_recent = self.config.auto_compact_keep_recent;
            let mut reloaded = AgentLoop::load(self.agent_deps(), loop_cfg)
                .await
                .map_err(map_core_err)?;
            reloaded.set_event_sink(Some(rec.event_tx.clone()));
            {
                let _dispatch = rec
                    .dispatch
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner());
                rec.set_control(reloaded.control_handle());
            }
            **agent = reloaded;
        }
        drop(agent_guard);
        drop(_load_guard);
        self.mirror_cos_to_scope_store(&updated_cos)
            .await
            .map_err(map_core_err)?;
        let updated = updated_cos.to_user_agent_record();

        let (fence_notice, broadcast_peers) = if PeerId::is_valid(&new_server_id) {
            let bus_kp = self.load_or_generate_bus_identity_key().await?;
            let notice = sign_epoch_fence(
                updated.session_id.clone(),
                PeerId::from(new_server_id),
                updated.epoch,
                params.expected_epoch,
                updated.updated_at_ms,
                &bus_kp,
            )
            .map_err(map_core_err)?;
            let peers = self.broadcast_epoch_fence(&notice).await;
            (Some(notice), peers)
        } else {
            (None, Vec::new())
        };

        Ok(json!({
            "user_agent": updated,
            "fence_notice": fence_notice,
            "broadcast_peers": broadcast_peers,
        }))
    }

    /// Build the strict fail-closed issuer public-key allowlist for [`EpochFenceNotice`] (`PR-08`):
    /// `{ local daemon bus PeerId, Mesh Root CA public key, active non-revoked enrolled OwnerDevice
    /// peers, current pinned 64-hex home_peer (if active non-revoked non-EphemeralVm) }`.
    /// Unknown/un-enrolled keys and `EphemeralVm` peers are ALWAYS excluded.
    async fn allowed_epoch_fence_issuers(
        &self,
        current: &UserAgentRecord,
        local_peer: &PeerId,
    ) -> Result<BTreeSet<String>, RpcError> {
        let mut allowed = BTreeSet::new();
        allowed.insert(local_peer.as_str().to_owned());

        if let Some(ca_pub) = self
            .load_mesh_ca_public_key_hex()
            .await
            .map_err(map_core_err)?
        {
            allowed.insert(ca_pub);
        }

        let peer_store_opt = self
            .load_persisted_peer_store()
            .await
            .map_err(map_core_err)?;

        let pinned_server = match &current.placement {
            UserAgentPlacement::Pinned { server_id } => server_id.as_str(),
        };

        if let Some(ref ps) = peer_store_opt {
            // Allow active non-revoked OwnerDevice peers.
            for rec in ps.peers().values() {
                if !rec.revoked
                    && !ps.is_peer_revoked(&rec.peer_id)
                    && rec.trust_tier == NodeTrustTier::OwnerDevice
                {
                    allowed.insert(rec.peer_id.as_str().to_owned());
                }
            }
            // Allow current pinned 64-hex home_peer ONLY if active, non-revoked, and not EphemeralVm.
            if is_ed25519_peer_id_hex(pinned_server) {
                let pinned_peer = PeerId::from(pinned_server);
                if let Some(rec) = ps.peers().get(&pinned_peer)
                    && !rec.revoked
                    && !ps.is_peer_revoked(&pinned_peer)
                    && rec.trust_tier != NodeTrustTier::EphemeralVm
                {
                    allowed.insert(pinned_server.to_owned());
                }
            }
        } else if is_ed25519_peer_id_hex(pinned_server) {
            allowed.insert(pinned_server.to_owned());
        }

        Ok(allowed)
    }

    /// Fail-closed allowlist check for [`UserAgentBackupSnapshot`] issuers (`PR-08`).
    ///
    /// Rejects un-enrolled keypairs, revoked peers, and `EphemeralVm` peers — including on
    /// uninitialized backup nodes (`status() == None`) and non-hex logical `home_peer` strings.
    async fn authorize_backup_snapshot_issuer(
        &self,
        snapshot: &UserAgentBackupSnapshot,
    ) -> Result<(), RpcError> {
        let local_peer = self.load_or_generate_bus_identity_key().await?.peer_id();
        let peer_store_opt = self
            .load_persisted_peer_store()
            .await
            .map_err(map_core_err)?;
        let current_opt = self
            .cos_registry
            .lock()
            .await
            .mesh_cos()
            .status()
            .await
            .map_err(map_core_err)?
            .map(|r| r.to_user_agent_record());

        if let Some(ref ps) = peer_store_opt {
            if !is_ed25519_peer_id_hex(snapshot.home_peer.as_str()) {
                return Err(map_core_err(CoreError::InvalidState(format!(
                    "backup snapshot home_peer '{}' must be a 64-hex Ed25519 PeerId in a configured Personal Mesh",
                    snapshot.home_peer
                ))));
            }
            if !constant_time_eq(
                snapshot.issuer_public_key_hex.as_bytes(),
                snapshot.home_peer.as_str().as_bytes(),
            ) {
                return Err(map_core_err(CoreError::InvalidState(format!(
                    "backup snapshot issuer '{}' does not match pinned home_peer '{}'",
                    snapshot.issuer_public_key_hex, snapshot.home_peer
                ))));
            }
            let is_local = constant_time_eq(
                snapshot.issuer_public_key_hex.as_bytes(),
                local_peer.as_str().as_bytes(),
            );
            if !is_local {
                let rec = ps.peers().get(&snapshot.home_peer).ok_or_else(|| {
                    map_core_err(CoreError::InvalidState(format!(
                        "backup snapshot issuer '{}' is not an enrolled mesh peer",
                        snapshot.issuer_public_key_hex
                    )))
                })?;
                if rec.revoked || ps.is_peer_revoked(&rec.peer_id) {
                    return Err(map_core_err(CoreError::InvalidState(format!(
                        "backup snapshot issuer '{}' is revoked in mesh peer store",
                        snapshot.issuer_public_key_hex
                    ))));
                }
                if rec.trust_tier == NodeTrustTier::EphemeralVm {
                    return Err(map_core_err(CoreError::InvalidState(format!(
                        "ephemeral_vm peer '{}' is not authorized to replicate UserAgent backups",
                        snapshot.issuer_public_key_hex
                    ))));
                }
            }
            return Ok(());
        }

        // Standalone (no PeerStore): only local daemon bus key OR already-pinned 64-hex home_peer
        // may supply backups (prevents un-enrolled bootstrap or overwrite).
        let is_local = constant_time_eq(
            snapshot.issuer_public_key_hex.as_bytes(),
            local_peer.as_str().as_bytes(),
        );
        let is_current_pinned_home = current_opt.as_ref().is_some_and(|cur| {
            let pinned = match &cur.placement {
                UserAgentPlacement::Pinned { server_id } => server_id.as_str(),
            };
            is_ed25519_peer_id_hex(pinned)
                && constant_time_eq(snapshot.issuer_public_key_hex.as_bytes(), pinned.as_bytes())
        });
        if !is_local && !is_current_pinned_home {
            return Err(map_core_err(CoreError::InvalidState(format!(
                "backup snapshot issuer '{}' is not authorized (not local peer or pinned home)",
                snapshot.issuer_public_key_hex
            ))));
        }
        Ok(())
    }

    pub(crate) async fn apply_epoch_fence_notice(
        self: &Arc<Self>,
        notice: EpochFenceNotice,
    ) -> Result<Value, RpcError> {
        let local_peer = self.load_or_generate_bus_identity_key().await?.peer_id();

        // Serialize via the User Agent's `per_session_load_lock` (never global
        // `session_load_lock.write()` across `rec.agent.lock().await`) to eliminate AB-BA
        // deadlocks with child RPCs while preventing cold loads from observing stale epochs.
        let initial_record = self
            .cos_registry
            .lock()
            .await
            .mesh_cos()
            .require_record()
            .await
            .map_err(map_core_err)?;

        let per_session_lock = self.per_session_load_lock(&initial_record.session_id);
        let _load_guard = per_session_lock.lock().await;

        // Re-read under `per_session_lock` in case a concurrent migration/fence updated the record.
        let current_record = self
            .cos_registry
            .lock()
            .await
            .mesh_cos()
            .require_record()
            .await
            .map_err(map_core_err)?;

        let allowed_issuers = self
            .allowed_epoch_fence_issuers(&current_record.to_user_agent_record(), &local_peer)
            .await?;

        let existing_record = self
            .sessions
            .lock()
            .await
            .get(&current_record.session_id)
            .cloned();
        let mut agent_guard = if let Some(ref rec) = existing_record {
            Some(rec.agent.lock().await)
        } else {
            None
        };

        let (updated_cos, session_path) = {
            let mut store = self.cos_registry.lock().await.mesh_cos();
            let rec = store
                .apply_epoch_fence_with_allowlist(
                    &notice,
                    Some(local_peer.as_str()),
                    Some(&allowed_issuers),
                    &Ed25519Verifier,
                )
                .await
                .map_err(map_core_err)?;
            (rec, store.session_path())
        };

        if let (Some(rec), Some(agent)) = (existing_record.as_ref(), agent_guard.as_mut())
            && self.fs.exists(&session_path).await.unwrap_or(false)
        {
            let cos_token = self.mint_session_caller_token(CallerIdentity {
                session_id: updated_cos.session_id.clone(),
                scope_id: updated_cos.cos_id.clone(),
                swarm_id: None,
                member_name: Some("chief-of-staff".to_owned()),
                role_or_skill: "chief-of-staff".to_owned(),
            });
            let mut loop_cfg = AgentLoopConfig::new(
                &session_path,
                &updated_cos.home_dir,
                self.config.logs_dir.to_string_lossy().as_ref(),
                self.config.socket_path.to_string_lossy().as_ref(),
            );
            loop_cfg.agent_name = USER_AGENT_AGENT_ID.to_owned();
            loop_cfg.swarm_id = None;
            loop_cfg.scope_id = Some(updated_cos.cos_id.clone());
            loop_cfg.caller_token = Some(cos_token);
            loop_cfg.system_instruction =
                Some(self.build_live_cos_system_prompt(&updated_cos).await);
            loop_cfg.auto_compact_prompt_tokens = self.config.auto_compact_prompt_tokens;
            loop_cfg.auto_compact_keep_recent = self.config.auto_compact_keep_recent;
            let mut reloaded = AgentLoop::load(self.agent_deps(), loop_cfg)
                .await
                .map_err(map_core_err)?;
            reloaded.set_event_sink(Some(rec.event_tx.clone()));
            {
                let _dispatch = rec
                    .dispatch
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner());
                rec.set_control(reloaded.control_handle());
            }
            **agent = reloaded;
        }
        drop(agent_guard);
        drop(_load_guard);
        self.mirror_cos_to_scope_store(&updated_cos)
            .await
            .map_err(map_core_err)?;

        Ok(json!({
            "user_agent": updated_cos.to_user_agent_record(),
            "fenced": true,
            "new_epoch": updated_cos.epoch,
        }))
    }

    pub(super) async fn rpc_user_agent_fence(
        self: &Arc<Self>,
        mut params: Value,
    ) -> Result<Value, RpcError> {
        let caller = self.extract_caller_kind_from_params(&mut params)?;
        Self::require_human_operator_for_cos_lifecycle(&caller, "user_agent.fence")?;
        let params: UserAgentFenceParams = parse_params(params)?;
        self.apply_epoch_fence_notice(params.notice).await
    }

    pub(super) async fn rpc_user_agent_backup_export(
        &self,
        mut params: Value,
    ) -> Result<Value, RpcError> {
        let caller = self.extract_caller_kind_from_params(&mut params)?;
        Self::require_human_operator_for_cos_lifecycle(&caller, "user_agent.backup.export")?;
        let params: UserAgentBackupExportParams = parse_optional_params(params)?;
        let bus_kp = self.load_or_generate_bus_identity_key().await?;
        let local_server_id = params
            .local_server_id
            .unwrap_or_else(|| bus_kp.peer_id().as_str().to_owned());

        let (record, tree) = {
            let store = self.cos_registry.lock().await.mesh_cos();
            store
                .assert_active_home_writer(&local_server_id)
                .await
                .map_err(map_core_err)?;
            let rec = store
                .require_record()
                .await
                .map_err(map_core_err)?
                .to_user_agent_record();
            let tree = store.load_session_tree().await.map_err(map_core_err)?;
            (rec, tree)
        };

        let entries: Vec<_> = tree
            .entry_ids()
            .iter()
            .filter_map(|id| tree.get(id).cloned())
            .collect();
        let home_peer = match &record.placement {
            UserAgentPlacement::Pinned { server_id } => PeerId::parse(server_id.clone())
                .map_err(|err| map_core_err(CoreError::InvalidEntry(err)))?,
        };
        let now_ms = self.clock.now_ms();
        let snapshot = sign_backup_snapshot(
            record.session_id,
            home_peer,
            record.epoch,
            entries,
            now_ms,
            &bus_kp,
        )
        .map_err(map_core_err)?;
        Ok(json!({ "snapshot": snapshot }))
    }

    pub(super) async fn rpc_user_agent_backup_apply(
        &self,
        mut params: Value,
    ) -> Result<Value, RpcError> {
        let caller = self.extract_caller_kind_from_params(&mut params)?;
        Self::require_human_operator_for_cos_lifecycle(&caller, "user_agent.backup.apply")?;
        let params: UserAgentBackupApplyParams = parse_params(params)?;
        self.authorize_backup_snapshot_issuer(&params.snapshot)
            .await?;

        let entries_count = params.snapshot.entries.len();
        let (applied_epoch, backup_path, cos_rec) = {
            let mut store = self.cos_registry.lock().await.mesh_cos();
            let epoch = store
                .apply_backup_snapshot(&params.snapshot, &Ed25519Verifier)
                .await
                .map_err(map_core_err)?;
            let backup_path = store.backup_session_path();
            let rec = store.require_record().await.map_err(map_core_err)?;
            (epoch, backup_path, rec)
        };
        self.mirror_cos_to_scope_store(&cos_rec)
            .await
            .map_err(map_core_err)?;
        Ok(json!({
            "applied": true,
            "epoch": applied_epoch,
            "entries_count": entries_count,
            "backup_path": backup_path,
            "user_agent": cos_rec.to_user_agent_record(),
        }))
    }

    pub(super) async fn rpc_user_agent_prompt(
        self: &Arc<Self>,
        mut params: Value,
    ) -> Result<Value, RpcError> {
        let caller = self.extract_caller_kind_from_params(&mut params)?;
        if let CallerKind::Agent(id) = caller {
            return Err(RpcError::new(
                error_codes::INVALID_STATE,
                format!(
                    "agent '{}' cannot prompt Global CoS ('user-agent'): cascade DAG is strictly downward-only",
                    id.scope_id
                ),
            ));
        }
        let params: UserAgentPromptParams = parse_params(params)?;
        if params.prompt.trim().is_empty() {
            return Err(RpcError::new(
                RpcError::INVALID_PARAMS,
                "user_agent.prompt 'prompt' must not be empty",
            ));
        }

        let (cos_record, session_path) = {
            let store = self.cos_registry.lock().await.mesh_cos();
            let rec = match params.expected_epoch {
                Some(expected) => store.assert_epoch(expected).await.map_err(map_core_err)?,
                None => store.require_record().await.map_err(map_core_err)?,
            };
            (rec, store.session_path())
        };
        let ua_record = cos_record.to_user_agent_record();

        // Fail closed on fenced mesh-peer-pinned servers (`[D56]`, `[D71]`, `PR-08`): when the
        // User Agent is pinned to a 64-hex Ed25519 PeerId, only that pinned home may write.
        let pinned_server = match &cos_record.placement {
            UserAgentPlacement::Pinned { server_id } => server_id.as_str(),
        };
        if is_ed25519_peer_id_hex(pinned_server) {
            let local_peer = self.load_or_generate_bus_identity_key().await?.peer_id();
            self.cos_registry
                .lock()
                .await
                .mesh_cos()
                .assert_active_home_writer(local_peer.as_str())
                .await
                .map_err(map_core_err)?;
        }

        let record = self
            .ensure_cos_session_loaded(&cos_record, &session_path)
            .await
            .map_err(map_core_err)?;

        // Re-verify epoch fence immediately before enqueuing if caller supplied one.
        if let Some(expected) = params.expected_epoch {
            self.cos_registry
                .lock()
                .await
                .mesh_cos()
                .assert_epoch(expected)
                .await
                .map_err(map_core_err)?;
        }

        let mode = params.mode.unwrap_or(PromptMode::Normal);
        let wait = params.wait.unwrap_or(true);
        let (done_tx, done_rx) = if wait {
            let (tx, rx) = oneshot::channel();
            (Some(tx), Some(rx))
        } else {
            (None, None)
        };

        let was_running = self.enqueue_session_work(
            Arc::clone(&record),
            PendingSessionWork::Prompt {
                text: params.prompt,
                mode,
                prompt_id: None,
                expected_epoch: params.expected_epoch,
                from: None,
                delegated_by: None,
                done_tx,
                idempotency_key: None,
            },
            mode == PromptMode::Steer,
        );

        if let Some(rx) = done_rx {
            let outcome = rx
                .await
                .map_err(|_| {
                    RpcError::new(
                        RpcError::INTERNAL_ERROR,
                        "user-agent turn runner dropped before completing",
                    )
                })?
                .map_err(map_core_err)?;
            return Ok(json!({
                "session_id": ua_record.session_id,
                "cos_id": USER_AGENT_SCOPE_ID,
                "epoch": ua_record.epoch,
                "status": "completed",
                "accepted": true,
                "mode": mode,
                "was_running": was_running,
                "reply": outcome.reply,
                "end_entry_id": outcome.end_entry_id,
                "provenance_chain": "user",
                "summary": {
                    "model_turns": outcome.summary.model_turns,
                    "tool_calls_executed": outcome.summary.tool_calls_executed,
                    "tool_calls_skipped": outcome.summary.tool_calls_skipped,
                    "cancelled": outcome.summary.cancelled,
                    "total_usage": outcome.summary.total_usage,
                    "final_state": outcome.summary.final_state,
                }
            }));
        }

        Ok(json!({
            "session_id": ua_record.session_id,
            "cos_id": USER_AGENT_SCOPE_ID,
            "epoch": ua_record.epoch,
            "status": "queued",
            "accepted": true,
            "mode": mode,
            "was_running": was_running,
            "reply": Value::Null,
            "end_entry_id": Value::Null,
            "provenance_chain": "user",
        }))
    }

    // -------------------------------------------------------------------------
    // Multi-CoS Registry & Lifecycle RPCs (`cos.*`)
    // -------------------------------------------------------------------------

    fn resolve_cos_target_id(
        cos_id: Option<ScopeId>,
        project: Option<ProjectSlug>,
    ) -> Result<ScopeId, RpcError> {
        match (cos_id, project) {
            (Some(cid), Some(slug)) => {
                let expected = project_cos_scope_id(&slug).map_err(map_core_err)?;
                if cid != expected {
                    return Err(RpcError::new(
                        RpcError::INVALID_PARAMS,
                        format!(
                            "conflicting 'cos_id' ('{cid}') and 'project' ('{slug}' -> '{expected}')"
                        ),
                    ));
                }
                Ok(cid)
            }
            (None, Some(slug)) => project_cos_scope_id(&slug).map_err(map_core_err),
            (Some(cid), None) => {
                if !epsilon_core::is_cos_scope_id(&cid) {
                    return Err(RpcError::new(
                        RpcError::INVALID_PARAMS,
                        format!(
                            "invalid 'cos_id' '{cid}': expected '{USER_AGENT_SCOPE_ID}' or 'cos.<project-slug>'"
                        ),
                    ));
                }
                Ok(cid)
            }
            (None, None) => Ok(ScopeId::from(USER_AGENT_SCOPE_ID)),
        }
    }

    pub(super) async fn rpc_cos_list(&self, mut params: Value) -> Result<Value, RpcError> {
        let caller = self.extract_caller_kind_from_params(&mut params)?;
        let params: CosListParams = parse_optional_params(params)?;
        let include_disabled = params.include_disabled.unwrap_or(false);
        let caller_is_global_cos = Self::is_global_cos_caller(&caller);
        let sealed_slugs = if caller_is_global_cos {
            self.sealed_project_slugs().await
        } else {
            BTreeSet::new()
        };

        let records = self
            .cos_registry
            .lock()
            .await
            .list()
            .await
            .map_err(map_core_err)?;
        let caller_project_cos = Self::caller_project_cos_slug(&caller);
        let summaries: Vec<_> = records
            .iter()
            .filter(|rec| include_disabled || rec.enabled)
            .filter(|rec| {
                if let Some(ref owner_slug) = caller_project_cos {
                    return rec.project.as_ref() == Some(owner_slug);
                }
                if !caller_is_global_cos {
                    return true;
                }
                if rec.boundary == CosBoundaryPolicy::Sealed {
                    return false;
                }
                rec.project
                    .as_ref()
                    .is_none_or(|slug| !sealed_slugs.contains(slug))
            })
            .map(cos_to_summary)
            .collect();
        Ok(json!({ "cos_agents": summaries }))
    }

    pub(super) async fn rpc_cos_enable(&self, mut params: Value) -> Result<Value, RpcError> {
        let caller = self.extract_caller_kind_from_params(&mut params)?;
        Self::require_human_operator_for_cos_lifecycle(&caller, "cos.enable")?;
        let params: CosEnableParams = parse_params(params)?;
        validate_project_slug(params.project.as_str()).map_err(map_core_err)?;

        let explicit_server = match (params.server, params.pinned_node) {
            (Some(a), Some(b)) if a != b => {
                return Err(RpcError::new(
                    RpcError::INVALID_PARAMS,
                    format!("conflicting 'server' ('{a}') and 'pinned_node' ('{b}')"),
                ));
            }
            (Some(a), _) | (_, Some(a)) => Some(a),
            (None, None) => None,
        };

        let cos_lock = self.cos_init_lock(&params.project);
        let _cos_guard = cos_lock.lock().await;

        let project = self
            .project_store
            .lock()
            .await
            .get(params.project.as_str())
            .await
            .map_err(map_core_err)?;

        let boundary = params
            .boundary
            .or_else(|| project.cos.as_ref().map(|c| c.boundary))
            .unwrap_or(CosBoundaryPolicy::Standard);
        let replication_scope = match params.replication_scope {
            Some(rs) => rs,
            None => {
                if boundary == CosBoundaryPolicy::Sealed {
                    ReplicationScope::OwnerDevicesOnly
                } else {
                    project
                        .cos
                        .as_ref()
                        .map(|c| c.replication_scope)
                        .unwrap_or(ReplicationScope::MeshWide)
                }
            }
        };
        let model = match params.model {
            Some(m) => {
                let cfg = m.into_config();
                validate_model_config_rpc(&cfg)?;
                cfg
            }
            None => project
                .cos
                .as_ref()
                .and_then(|c| c.model.clone())
                .or_else(|| project.default_model.clone())
                .unwrap_or_else(|| self.default_model()),
        };

        let server_id = match explicit_server {
            Some(s) => s,
            None => match project.cos.as_ref().and_then(|c| c.pinned_node.clone()) {
                Some(peer) => peer.as_str().to_owned(),
                None => match self.load_or_generate_bus_identity_key().await {
                    Ok(kp) => kp.peer_id().as_str().to_owned(),
                    Err(_) => "local".to_owned(),
                },
            },
        };

        let pinned_peer = PeerId::parse(server_id.clone()).ok();
        let next_cos_cfg = ProjectCosConfig {
            enabled: true,
            boundary,
            replication_scope,
            pinned_node: pinned_peer,
            model: Some(model.clone()),
            schedule_model: project.cos.as_ref().and_then(|c| c.schedule_model.clone()),
        };
        let effective_inherit =
            if boundary == CosBoundaryPolicy::Sealed && project.inherit_global_mcp.is_none() {
                Some(false)
            } else {
                project.inherit_global_mcp
            };
        validate_project_cos_invariants(
            project.kind,
            project.canonical_git_remote.as_deref(),
            project.area_uuid.as_deref(),
            effective_inherit,
            Some(&next_cos_cfg),
        )
        .map_err(map_core_err)?;

        // Write `cos/meta.json` FIRST (`cos/meta.json` is crash-recovery authority), THEN update
        // `project.json` and mirror child scope `Mesh -> Project(<slug>) -> cos.<slug>`.
        let cos_record = self
            .cos_registry
            .lock()
            .await
            .enable_project_cos(&project, server_id, model, boundary, replication_scope)
            .await
            .map_err(map_core_err)?;

        let updated_project = self
            .project_store
            .lock()
            .await
            .update(
                project.slug.as_str(),
                UpdateProjectRequest {
                    cos: Some(Some(next_cos_cfg)),
                    ..UpdateProjectRequest::default()
                },
            )
            .await
            .map_err(map_core_err)?;

        self.invalidate_workspace_mcp_pools_for_project(
            &updated_project.slug,
            &updated_project.repo_path,
        )
        .await;
        self.mirror_project_to_scope_store(&updated_project)
            .await
            .map_err(map_core_err)?;
        self.mirror_cos_to_scope_store(&cos_record)
            .await
            .map_err(map_core_err)?;

        Ok(json!({
            "cos": cos_record,
            "project": updated_project,
        }))
    }

    pub(super) async fn rpc_cos_disable(&self, mut params: Value) -> Result<Value, RpcError> {
        let caller = self.extract_caller_kind_from_params(&mut params)?;
        Self::require_human_operator_for_cos_lifecycle(&caller, "cos.disable")?;
        let params: CosDisableParams = parse_params(params)?;
        validate_project_slug(params.project.as_str()).map_err(map_core_err)?;

        let cos_lock = self.cos_init_lock(&params.project);
        let _cos_guard = cos_lock.lock().await;

        let project = self
            .project_store
            .lock()
            .await
            .get(params.project.as_str())
            .await
            .map_err(map_core_err)?;

        // Write `cos/meta.json` FIRST (preserving `session.jsonl`, `MEMORY.md`, and `epoch`
        // losslessly), THEN update `project.json`.
        let cos_record = self
            .cos_registry
            .lock()
            .await
            .disable_project_cos(&params.project)
            .await
            .map_err(map_core_err)?;

        let next_cos_cfg = ProjectCosConfig {
            enabled: false,
            boundary: cos_record.boundary,
            replication_scope: cos_record.replication_scope,
            pinned_node: match &cos_record.placement {
                UserAgentPlacement::Pinned { server_id } => PeerId::parse(server_id.clone()).ok(),
            },
            model: Some(cos_record.model.clone()),
            schedule_model: project.cos.as_ref().and_then(|c| c.schedule_model.clone()),
        };
        let updated_project = self
            .project_store
            .lock()
            .await
            .update(
                project.slug.as_str(),
                UpdateProjectRequest {
                    cos: Some(Some(next_cos_cfg)),
                    ..UpdateProjectRequest::default()
                },
            )
            .await
            .map_err(map_core_err)?;

        // Revoke all active caller tokens for the disabled Project CoS session immediately so
        // any retained `$EPSILON_CALLER_TOKEN` fails closed after disable.
        self.revoke_caller_tokens_for_session(&cos_record.session_id);

        self.mirror_cos_to_scope_store(&cos_record)
            .await
            .map_err(map_core_err)?;

        Ok(json!({
            "cos": cos_record,
            "project": updated_project,
        }))
    }

    pub(super) async fn rpc_cos_status(&self, mut params: Value) -> Result<Value, RpcError> {
        let caller = self.extract_caller_kind_from_params(&mut params)?;
        let params: CosStatusParams = parse_optional_params(params)?;
        let target_cos_id = Self::resolve_cos_target_id(params.cos_id, params.project)?;

        let target_project_opt = parse_project_cos_scope_id(&target_cos_id);
        if Self::caller_project_cos_slug(&caller).is_some() {
            self.enforce_single_voice_and_project_boundary(
                &caller,
                target_project_opt.as_ref(),
                false,
                "cos.status",
                None,
            )
            .await?;
        }

        if let Some(slug) = parse_project_cos_scope_id(&target_cos_id) {
            let proj_res = self.project_store.lock().await.get(slug.as_str()).await;
            let not_found_err = || {
                RpcError::new(
                    error_codes::NOT_FOUND,
                    format!("project CoS '{target_cos_id}' not found"),
                )
            };
            let proj = match proj_res {
                Ok(p) => p,
                Err(CoreError::NotFound(_)) => return Err(not_found_err()),
                Err(err) => return Err(map_core_err(err)),
            };
            if Self::is_global_cos_caller(&caller) && proj.is_sealed() {
                // Uniform NOT_FOUND: zero existence oracle for Global CoS.
                return Err(not_found_err());
            }
        }

        let record = self
            .cos_registry
            .lock()
            .await
            .get(&target_cos_id)
            .await
            .map_err(map_core_err)?;
        if Self::is_global_cos_caller(&caller)
            && record
                .as_ref()
                .is_some_and(|r| r.boundary == CosBoundaryPolicy::Sealed)
        {
            return Err(RpcError::new(
                error_codes::NOT_FOUND,
                format!("project CoS '{target_cos_id}' not found"),
            ));
        }

        Ok(json!({
            "cos_id": target_cos_id,
            "initialized": record.is_some(),
            "cos": record,
        }))
    }

    async fn read_file_mtime_ms(path: &str) -> Option<u64> {
        tokio::fs::metadata(path)
            .await
            .ok()?
            .modified()
            .ok()?
            .duration_since(std::time::UNIX_EPOCH)
            .ok()
            .map(|d| d.as_millis() as u64)
    }

    async fn resolve_local_peer_id_if_available(&self) -> Option<PeerId> {
        let key_path = self.config.home_dir.join("bus.key");
        let _guard = self.bus_key_lock.lock().await;
        tokio::task::spawn_blocking(move || epsilon_bus::Ed25519KeyPair::load_from_file(&key_path))
            .await
            .ok()
            .and_then(Result::ok)
            .map(|kp| kp.peer_id())
    }

    pub(super) async fn rpc_cos_digest(&self, mut params: Value) -> Result<Value, RpcError> {
        let caller = self.extract_caller_kind_from_params(&mut params)?;
        let params: CosDigestParams = parse_optional_params(params)?;
        let include_memory = params.include_memory.unwrap_or(true);
        let caller_is_global_cos = Self::is_global_cos_caller(&caller);
        let now_ms = self.clock.now_ms();

        // Projects from ProjectStore::list() are already deterministically sorted by slug ASC (`PR-01`).
        let all_projects = self
            .project_store
            .lock()
            .await
            .list()
            .await
            .map_err(map_core_err)?;

        let caller_project_cos = Self::caller_project_cos_slug(&caller);
        let sealed = if caller_is_global_cos {
            self.sealed_project_slugs().await
        } else {
            BTreeSet::new()
        };
        let projects: Vec<ProjectRecord> = if let Some(ref filter_slug) = params.project {
            validate_project_slug(filter_slug.as_str()).map_err(map_core_err)?;
            if caller_project_cos.is_some() {
                self.enforce_single_voice_and_project_boundary(
                    &caller,
                    Some(filter_slug),
                    false,
                    "cos.digest",
                    None,
                )
                .await?;
            }
            let found = all_projects
                .into_iter()
                .find(|p| &p.slug == filter_slug)
                .filter(|p| !caller_is_global_cos || (!p.is_sealed() && !sealed.contains(&p.slug)));
            match found {
                Some(p) => vec![p],
                None => {
                    return Err(RpcError::new(
                        error_codes::NOT_FOUND,
                        format!("project '{filter_slug}' not found"),
                    ));
                }
            }
        } else if let Some(ref owner_slug) = caller_project_cos {
            all_projects
                .into_iter()
                .filter(|p| &p.slug == owner_slug)
                .collect()
        } else if caller_is_global_cos {
            all_projects
                .into_iter()
                .filter(|p| !p.is_sealed() && !sealed.contains(&p.slug))
                .collect()
        } else {
            all_projects
        };

        // Gather live per-project swarm, member, approval, and card metrics deterministically.
        #[derive(Default)]
        struct ProjectMetrics {
            active_swarms: usize,
            working_members: usize,
            blocked_or_stalled_members: usize,
            open_approvals: usize,
            open_questions: usize,
            open_alerts: usize,
            latest_activity_ms: Option<u64>,
            counted_approval_ids: BTreeSet<String>,
        }
        let mut metrics_by_slug: BTreeMap<ProjectSlug, ProjectMetrics> = BTreeMap::new();
        let allowed_slugs: BTreeSet<ProjectSlug> =
            projects.iter().map(|p| p.slug.clone()).collect();

        // 1. Pending ApprovalStore records per project.
        {
            let _guard = self.dispatch_lock().lock().await;
            if let Ok(store) = self.load_approval_store().await {
                for rec in store.list(true, now_ms) {
                    if rec.status != ApprovalStatus::Pending {
                        continue;
                    }
                    if allowed_slugs.contains(&rec.project) {
                        let m = metrics_by_slug.entry(rec.project.clone()).or_default();
                        m.open_approvals += 1;
                        m.counted_approval_ids.insert(rec.approval_id.clone());
                        m.counted_approval_ids.insert(rec.dispatch_id.clone());
                        m.latest_activity_ms = Some(
                            m.latest_activity_ms
                                .map_or(rec.created_at_ms, |prev| prev.max(rec.created_at_ms)),
                        );
                    }
                }
            }
        }

        // 2. Active non-archived swarms, members, and open swarm cards.
        let swarm_arcs: Vec<Arc<AsyncMutex<SwarmManager>>> =
            self.swarms.lock().await.values().cloned().collect();
        for swarm_arc in swarm_arcs {
            let swarm = swarm_arc.lock().await;
            let roster = swarm.roster();
            if roster.archived {
                continue;
            }
            let Some(ref slug) = roster.project else {
                continue;
            };
            if !allowed_slugs.contains(slug) {
                continue;
            }
            let m = metrics_by_slug.entry(slug.clone()).or_default();
            m.active_swarms += 1;
            m.latest_activity_ms = Some(
                m.latest_activity_ms
                    .map_or(roster.created_at_ms, |prev| prev.max(roster.created_at_ms)),
            );

            for member in roster.members.values() {
                if member.state == MemberState::Working {
                    m.working_members += 1;
                }
                let disp = member
                    .disposition
                    .clone()
                    .or_else(|| self.session_disposition(&member.session_id));
                if matches!(
                    disp,
                    Some(AgentDisposition::Blocked { .. } | AgentDisposition::Faulted { .. })
                ) {
                    m.blocked_or_stalled_members += 1;
                }
            }

            for entry in swarm.board_entries(0) {
                m.latest_activity_ms = Some(
                    m.latest_activity_ms
                        .map_or(entry.ts_ms, |prev| prev.max(entry.ts_ms)),
                );
            }

            for card in swarm.project_cards(now_ms) {
                m.latest_activity_ms = Some(
                    m.latest_activity_ms
                        .map_or(card.created_at_ms, |prev| prev.max(card.created_at_ms)),
                );
                if card.state != CardLifecycleState::Open {
                    continue;
                }
                match &card.kind {
                    CardKind::Approval {
                        approval_id,
                        dispatch_id,
                        ..
                    } => {
                        if !m.counted_approval_ids.contains(approval_id)
                            && !m.counted_approval_ids.contains(dispatch_id)
                            && !m.counted_approval_ids.contains(&card.card_id)
                        {
                            m.open_approvals += 1;
                            m.counted_approval_ids.insert(card.card_id.clone());
                        }
                    }
                    CardKind::Question { .. } => m.open_questions += 1,
                    CardKind::Alert { .. } => m.open_alerts += 1,
                    _ => {}
                }
            }
        }

        // 3. Standalone non-swarm cards posted directly to `<slug>` or `cos.<slug>` scopes.
        for slug in &allowed_slugs {
            let mut candidate_scopes = Vec::with_capacity(2);
            if let Ok(sc) = ScopeId::new(slug.as_str()) {
                candidate_scopes.push(sc);
            }
            if let Ok(cos_sc) = project_cos_scope_id(slug) {
                candidate_scopes.push(cos_sc);
            }
            for sc in candidate_scopes {
                let Ok(entries) = self.load_scope_board_entries(&sc).await else {
                    continue;
                };
                if entries.is_empty() {
                    continue;
                }
                let m = metrics_by_slug.entry(slug.clone()).or_default();
                for entry in &entries {
                    m.latest_activity_ms = Some(
                        m.latest_activity_ms
                            .map_or(entry.ts_ms, |prev| prev.max(entry.ts_ms)),
                    );
                }
                let (cards, _) = crate::card_rpc::project_scope_cards(&sc, &entries, now_ms);
                for card in cards {
                    m.latest_activity_ms = Some(
                        m.latest_activity_ms
                            .map_or(card.created_at_ms, |prev| prev.max(card.created_at_ms)),
                    );
                    if card.state != CardLifecycleState::Open {
                        continue;
                    }
                    match &card.kind {
                        CardKind::Approval {
                            approval_id,
                            dispatch_id,
                            ..
                        } => {
                            if !m.counted_approval_ids.contains(approval_id)
                                && !m.counted_approval_ids.contains(dispatch_id)
                                && !m.counted_approval_ids.contains(&card.card_id)
                            {
                                m.open_approvals += 1;
                                m.counted_approval_ids.insert(card.card_id.clone());
                            }
                        }
                        CardKind::Question { .. } => m.open_questions += 1,
                        CardKind::Alert { .. } => m.open_alerts += 1,
                        _ => {}
                    }
                }
            }
        }

        // 4. Online status + bounded memory extraction per project (`<= 512 B/project`, `<= 8 KiB` total).
        let local_peer_id = self.resolve_local_peer_id_if_available().await;
        let online_peers: BTreeSet<PeerId> = self
            .remote_gateway_snapshots()
            .lock()
            .await
            .iter()
            .filter(|(_, snap)| snap.online)
            .map(|(peer_id, _)| peer_id.clone())
            .collect();

        let mut remaining_memory_budget = MAX_COS_DIGEST_TOTAL_MEMORY_BYTES;
        let mut digest_projects: Vec<ProjectCosDigest> = Vec::with_capacity(projects.len());

        for proj in projects {
            let cos_scope_id = project_cos_scope_id(&proj.slug).map_err(map_core_err)?;
            let cos_store = self
                .cos_registry
                .lock()
                .await
                .project_cos(&proj.slug)
                .map_err(map_core_err)?;
            let cos_rec = self
                .cos_registry
                .lock()
                .await
                .get(&cos_scope_id)
                .await
                .map_err(map_core_err)?;

            let boundary = cos_rec
                .as_ref()
                .map(|r| r.boundary)
                .or_else(|| proj.cos.as_ref().map(|c| c.boundary))
                .unwrap_or(CosBoundaryPolicy::Standard);

            let (pinned_node, pinned_node_online) = match &cos_rec {
                Some(rec) => {
                    let server_id = match &rec.placement {
                        UserAgentPlacement::Pinned { server_id } => server_id.as_str(),
                    };
                    let peer = PeerId::parse(server_id).ok();
                    let is_online = !is_ed25519_peer_id_hex(server_id)
                        || local_peer_id
                            .as_ref()
                            .is_some_and(|lp| lp.as_str() == server_id)
                        || peer.as_ref().is_some_and(|p| online_peers.contains(p));
                    (peer, is_online)
                }
                None => {
                    let peer = proj.cos.as_ref().and_then(|c| c.pinned_node.clone());
                    let is_online = match peer.as_ref() {
                        None => false,
                        Some(p) if !is_ed25519_peer_id_hex(p.as_str()) => true,
                        Some(p) if local_peer_id.as_ref() == Some(p) => true,
                        Some(p) => online_peers.contains(p),
                    };
                    (peer, is_online)
                }
            };

            let mut memory_summary = None;
            let mut memory_stale = false;
            let mut memory_updated_at_ms = None;

            if include_memory
                && remaining_memory_budget > 0
                && let Some(ref rec) = cos_rec
            {
                let per_project_cap = MAX_COS_DIGEST_SUMMARY_BYTES.min(remaining_memory_budget);
                let (raw_mem, stale, mtime_path) = if pinned_node_online {
                    let raw = cos_store.read_raw_memory_markdown().await.ok().flatten();
                    (raw, false, cos_store.memory_path())
                } else {
                    match cos_store.read_backup_memory_markdown().await.ok().flatten() {
                        Some(backup) => (Some(backup), true, cos_store.backup_memory_path()),
                        None => {
                            let local = cos_store.read_raw_memory_markdown().await.ok().flatten();
                            let is_stale = local.is_some();
                            (local, is_stale, cos_store.memory_path())
                        }
                    }
                };
                if let Some(raw) = raw_mem
                    && let Some(extracted) = extract_cos_memory_digest(&raw, per_project_cap)
                {
                    remaining_memory_budget =
                        remaining_memory_budget.saturating_sub(extracted.len());
                    memory_summary = Some(extracted);
                    memory_stale = stale;
                    memory_updated_at_ms = Self::read_file_mtime_ms(&mtime_path)
                        .await
                        .or(Some(rec.updated_at_ms));
                }
            }

            let m = metrics_by_slug.remove(&proj.slug).unwrap_or_default();
            digest_projects.push(ProjectCosDigest {
                slug: proj.slug,
                title: proj.title,
                kind: proj.kind,
                cos_id: cos_rec.as_ref().map(|r| r.cos_id.clone()),
                cos_enabled: cos_rec.as_ref().is_some_and(|r| r.enabled),
                boundary,
                pinned_node,
                pinned_node_online,
                epoch: cos_rec.as_ref().map(|r| r.epoch),
                active_swarms: m.active_swarms,
                working_members: m.working_members,
                blocked_or_stalled_members: m.blocked_or_stalled_members,
                open_approvals: m.open_approvals,
                open_questions: m.open_questions,
                open_alerts: m.open_alerts,
                latest_activity_ms: m.latest_activity_ms,
                memory_summary,
                memory_stale,
                memory_updated_at_ms,
            });
        }

        let snapshot = CosDigestSnapshot {
            generated_at_ms: now_ms,
            projects: digest_projects,
        };
        serde_json::to_value(snapshot)
            .map_err(|err| RpcError::new(RpcError::INTERNAL_ERROR, err.to_string()))
    }

    pub(super) async fn rpc_cos_prompt(
        self: &Arc<Self>,
        mut params: Value,
    ) -> Result<Value, RpcError> {
        const DEFAULT_COS_PROMPT_TIMEOUT_MS: u64 = 120_000;
        const MIN_COS_PROMPT_TIMEOUT_MS: u64 = 1_000;
        const MAX_COS_PROMPT_TIMEOUT_MS: u64 = 600_000;

        let caller = self.extract_caller_kind_from_params(&mut params)?;
        let params: CosPromptParams = parse_params(params)?;
        if params.prompt.trim().is_empty() {
            return Err(RpcError::new(
                RpcError::INVALID_PARAMS,
                "cos.prompt 'prompt' must not be empty",
            ));
        }

        let target_cos_id = Self::resolve_cos_target_id(params.cos_id, params.project)?;

        // Target: Global CoS (`user-agent`). Strictly HumanOperator only (2-level DAG).
        if target_cos_id.as_str() == USER_AGENT_SCOPE_ID {
            if let CallerKind::Agent(id) = caller {
                return Err(RpcError::new(
                    error_codes::INVALID_STATE,
                    format!(
                        "agent '{}' cannot prompt Global CoS ('user-agent'): cascade DAG is strictly downward-only",
                        id.scope_id
                    ),
                ));
            }
            let mut forwarded = serde_json::Map::new();
            forwarded.insert("prompt".to_owned(), json!(params.prompt));
            if let Some(ep) = params.expected_epoch {
                forwarded.insert("expected_epoch".to_owned(), json!(ep));
            }
            if let Some(mode) = params.mode {
                forwarded.insert("mode".to_owned(), json!(mode));
            }
            if let Some(wait) = params.wait {
                forwarded.insert("wait".to_owned(), json!(wait));
            }
            return self.rpc_user_agent_prompt(Value::Object(forwarded)).await;
        }

        // Target: Project CoS (`cos.<slug>`). Enforce strict 2-level downward-only DAG:
        // - HumanOperator -> cos.<slug> (enabled): ALLOWED
        // - Global CoS ("user-agent") -> cos.<slug> (Standard && enabled): ALLOWED (no Steer)
        // - Any other agent (cos.<slug>, swarm worker, solo): FORBIDDEN fail-closed
        let target_slug_str = parse_project_cos_scope_id(&target_cos_id).ok_or_else(|| {
            RpcError::new(
                RpcError::INVALID_PARAMS,
                format!("invalid project CoS target '{target_cos_id}'"),
            )
        })?;
        let target_slug = ProjectSlug::from(target_slug_str.as_str());

        let (caller_is_global_cos, prompt_from, prompt_delegated_by, provenance_chain) =
            match &caller {
                CallerKind::HumanOperator => (false, None, None, "user".to_owned()),
                CallerKind::Agent(id) if id.scope_id.as_str() == USER_AGENT_SCOPE_ID => (
                    true,
                    Some("chief-of-staff".to_owned()),
                    Some("user".to_owned()),
                    format!("user{}chief-of-staff", epsilon_core::DELEGATION_CHAIN_SEP),
                ),
                CallerKind::Agent(id) => {
                    return Err(RpcError::new(
                        error_codes::INVALID_STATE,
                        format!(
                            "agent '{}' is forbidden from calling cos.prompt on '{target_cos_id}': cascade DAG allows only HumanOperator or Global CoS downward delegation",
                            id.scope_id
                        ),
                    ));
                }
            };

        let not_found_err = || {
            RpcError::new(
                error_codes::NOT_FOUND,
                format!("project CoS '{target_cos_id}' not found"),
            )
        };

        // Uniform NOT_FOUND anti-oracle for Global CoS targeting Sealed or missing projects.
        if caller_is_global_cos && self.is_project_sealed(&target_slug).await {
            return Err(not_found_err());
        }

        // Load Project CoS record WITHOUT silent lazy-init.
        let (cos_record, session_path) = {
            let store = self
                .cos_registry
                .lock()
                .await
                .instance(&target_cos_id)
                .map_err(map_core_err)?;
            let Some(rec) = store.status().await.map_err(map_core_err)? else {
                return Err(not_found_err());
            };
            if caller_is_global_cos && rec.boundary == CosBoundaryPolicy::Sealed {
                return Err(not_found_err());
            }
            if !rec.enabled {
                return Err(RpcError::new(
                    error_codes::INVALID_STATE,
                    format!("project CoS '{target_cos_id}' is disabled"),
                ));
            }
            if let Some(expected) = params.expected_epoch {
                store.assert_epoch(expected).await.map_err(map_core_err)?;
            }
            (rec, store.session_path())
        };

        let mode = params.mode.unwrap_or(PromptMode::Normal);
        if caller_is_global_cos && mode == PromptMode::Steer {
            return Err(RpcError::new(
                error_codes::INVALID_STATE,
                format!(
                    "Global CoS cannot use PromptMode::Steer on '{target_cos_id}' (must never preempt an active owner conversation); use Normal or FollowUp"
                ),
            ));
        }

        // Fail closed on fenced mesh-peer-pinned servers (`[D56]`, `[D71]`, `PR-08`).
        let pinned_server = match &cos_record.placement {
            UserAgentPlacement::Pinned { server_id } => server_id.as_str(),
        };
        if is_ed25519_peer_id_hex(pinned_server) {
            let local_peer = self.load_or_generate_bus_identity_key().await?.peer_id();
            self.cos_registry
                .lock()
                .await
                .instance(&target_cos_id)
                .map_err(map_core_err)?
                .assert_active_home_writer(local_peer.as_str())
                .await
                .map_err(map_core_err)?;
        }

        // Load ONLY the target `cos.<slug>` session; NEVER acquire `GlobalCoS.agent.lock()`.
        let record = self
            .ensure_cos_session_loaded(&cos_record, &session_path)
            .await
            .map_err(map_core_err)?;

        // Re-verify epoch fence immediately before enqueuing if caller supplied one.
        if let Some(expected) = params.expected_epoch {
            self.cos_registry
                .lock()
                .await
                .instance(&target_cos_id)
                .map_err(map_core_err)?
                .assert_epoch(expected)
                .await
                .map_err(map_core_err)?;
        }

        let wait = params.wait.unwrap_or(true);
        let timeout_ms = params
            .timeout_ms
            .unwrap_or(DEFAULT_COS_PROMPT_TIMEOUT_MS)
            .clamp(MIN_COS_PROMPT_TIMEOUT_MS, MAX_COS_PROMPT_TIMEOUT_MS);
        let (done_tx, done_rx) = if wait {
            let (tx, rx) = oneshot::channel();
            (Some(tx), Some(rx))
        } else {
            (None, None)
        };

        let was_running = self.enqueue_session_work(
            Arc::clone(&record),
            PendingSessionWork::Prompt {
                text: params.prompt,
                mode,
                prompt_id: params.idempotency_key,
                expected_epoch: params.expected_epoch,
                from: prompt_from,
                delegated_by: prompt_delegated_by,
                done_tx,
                idempotency_key: None,
            },
            mode == PromptMode::Steer,
        );

        if let Some(rx) = done_rx {
            match tokio::time::timeout(std::time::Duration::from_millis(timeout_ms), rx).await {
                Ok(Ok(Ok(outcome))) => {
                    return Ok(json!({
                        "session_id": cos_record.session_id,
                        "cos_id": target_cos_id,
                        "project": target_slug,
                        "epoch": cos_record.epoch,
                        "status": "completed",
                        "accepted": true,
                        "mode": mode,
                        "was_running": was_running,
                        "reply": outcome.reply,
                        "end_entry_id": outcome.end_entry_id,
                        "provenance_chain": provenance_chain,
                        "summary": {
                            "model_turns": outcome.summary.model_turns,
                            "tool_calls_executed": outcome.summary.tool_calls_executed,
                            "tool_calls_skipped": outcome.summary.tool_calls_skipped,
                            "cancelled": outcome.summary.cancelled,
                            "total_usage": outcome.summary.total_usage,
                            "final_state": outcome.summary.final_state,
                        }
                    }));
                }
                Ok(Ok(Err(core_err))) => return Err(map_core_err(core_err)),
                Ok(Err(_)) => {
                    return Err(RpcError::new(
                        RpcError::INTERNAL_ERROR,
                        format!(
                            "project CoS '{target_cos_id}' turn runner dropped before completing"
                        ),
                    ));
                }
                Err(_elapsed) => {
                    // Timeout: return `timed_out_in_progress` cleanly WITHOUT killing or
                    // corrupting the in-flight `cos.<slug>` turn!
                    return Ok(json!({
                        "session_id": cos_record.session_id,
                        "cos_id": target_cos_id,
                        "project": target_slug,
                        "epoch": cos_record.epoch,
                        "status": "timed_out_in_progress",
                        "accepted": true,
                        "mode": mode,
                        "was_running": was_running,
                        "reply": Value::Null,
                        "end_entry_id": Value::Null,
                        "provenance_chain": provenance_chain,
                    }));
                }
            }
        }

        Ok(json!({
            "session_id": cos_record.session_id,
            "cos_id": target_cos_id,
            "project": target_slug,
            "epoch": cos_record.epoch,
            "status": "queued",
            "accepted": true,
            "mode": mode,
            "was_running": was_running,
            "reply": Value::Null,
            "end_entry_id": Value::Null,
            "provenance_chain": provenance_chain,
        }))
    }

    fn strip_cos_target_and_require_mesh_cos(
        params: Value,
        op_name: &str,
    ) -> Result<Value, RpcError> {
        let mut map = match params {
            Value::Null => serde_json::Map::new(),
            Value::Object(m) => m,
            _ => {
                return Err(RpcError::new(
                    RpcError::INVALID_PARAMS,
                    format!("{op_name} expects a JSON object"),
                ));
            }
        };
        let cos_id: Option<ScopeId> = match map.remove("cos_id") {
            None | Some(Value::Null) => None,
            Some(v) => Some(serde_json::from_value(v).map_err(|err| {
                RpcError::new(RpcError::INVALID_PARAMS, format!("invalid 'cos_id': {err}"))
            })?),
        };
        let project: Option<ProjectSlug> = match map.remove("project") {
            None | Some(Value::Null) => None,
            Some(v) => Some(serde_json::from_value(v).map_err(|err| {
                RpcError::new(
                    RpcError::INVALID_PARAMS,
                    format!("invalid 'project': {err}"),
                )
            })?),
        };
        let target = Self::resolve_cos_target_id(cos_id, project)?;
        if target.as_str() != USER_AGENT_SCOPE_ID {
            return Err(RpcError::new(
                error_codes::INVALID_STATE,
                format!(
                    "project CoS migration/fencing/backup is not yet enabled in v1 ('{op_name}' on '{target}')"
                ),
            ));
        }
        // Also check embedded `notice.cos_id` / `snapshot.cos_id` if present.
        for nested_key in ["notice", "snapshot"] {
            if let Some(nested_cid) = map
                .get(nested_key)
                .and_then(|v| v.get("cos_id"))
                .and_then(Value::as_str)
                && nested_cid != USER_AGENT_SCOPE_ID
            {
                return Err(RpcError::new(
                    error_codes::INVALID_STATE,
                    format!(
                        "project CoS migration/fencing/backup is not yet enabled in v1 ('{op_name}' on '{nested_cid}')"
                    ),
                ));
            }
        }
        Ok(Value::Object(map))
    }

    pub(super) async fn rpc_cos_migrate(
        self: &Arc<Self>,
        mut params: Value,
    ) -> Result<Value, RpcError> {
        let caller = self.extract_caller_kind_from_params(&mut params)?;
        Self::require_human_operator_for_cos_lifecycle(&caller, "cos.migrate")?;
        let forwarded = Self::strip_cos_target_and_require_mesh_cos(params, "cos.migrate")?;
        self.rpc_user_agent_migrate(forwarded).await
    }

    pub(super) async fn rpc_cos_fence(
        self: &Arc<Self>,
        mut params: Value,
    ) -> Result<Value, RpcError> {
        let caller = self.extract_caller_kind_from_params(&mut params)?;
        Self::require_human_operator_for_cos_lifecycle(&caller, "cos.fence")?;
        let forwarded = Self::strip_cos_target_and_require_mesh_cos(params, "cos.fence")?;
        self.rpc_user_agent_fence(forwarded).await
    }

    pub(super) async fn rpc_cos_backup_export(&self, mut params: Value) -> Result<Value, RpcError> {
        let caller = self.extract_caller_kind_from_params(&mut params)?;
        Self::require_human_operator_for_cos_lifecycle(&caller, "cos.backup.export")?;
        let forwarded = Self::strip_cos_target_and_require_mesh_cos(params, "cos.backup.export")?;
        self.rpc_user_agent_backup_export(forwarded).await
    }

    pub(super) async fn rpc_cos_backup_apply(&self, mut params: Value) -> Result<Value, RpcError> {
        let caller = self.extract_caller_kind_from_params(&mut params)?;
        Self::require_human_operator_for_cos_lifecycle(&caller, "cos.backup.apply")?;
        let forwarded = Self::strip_cos_target_and_require_mesh_cos(params, "cos.backup.apply")?;
        self.rpc_user_agent_backup_apply(forwarded).await
    }

    /// Build the live system prompt for ANY Chief of Staff instance (Global CoS or `cos.<slug>`)
    /// using [`CosInstanceStore::build_live_system_prompt`]:
    /// - Injects bounded `~/.epsilon/owner-context.md` (`<= 2 KiB`) and isolated
    ///   `<cos_home>/memory/MEMORY.md` (`<= 32 KiB`).
    /// - Passes ONLY non-`Sealed` projects to Global CoS (`"user-agent"`).
    /// - Passes ONLY `[owning_project]` to a Project CoS (`"cos.<slug>"`).
    pub(super) async fn build_live_cos_system_prompt(&self, record: &CosRecord) -> String {
        let all_projects = self
            .project_store
            .lock()
            .await
            .list()
            .await
            .unwrap_or_default();
        let filtered_projects: Vec<ProjectRecord> = match &record.project {
            Some(slug) => all_projects
                .into_iter()
                .filter(|p| &p.slug == slug)
                .collect(),
            None => {
                let sealed = self.sealed_project_slugs().await;
                all_projects
                    .into_iter()
                    .filter(|p| !p.is_sealed() && !sealed.contains(&p.slug))
                    .collect()
            }
        };

        let store_res = self.cos_registry.lock().await.instance(&record.cos_id);
        match store_res {
            Ok(store) => match store.build_live_system_prompt(&filtered_projects).await {
                Ok(prompt) => prompt,
                Err(_) => {
                    let mem = store.read_memory_markdown().await.ok().flatten();
                    let owner = store.read_owner_context_markdown().await.ok().flatten();
                    epsilon_core::build_cos_system_prompt(
                        record,
                        &filtered_projects,
                        mem.as_deref(),
                        owner.as_deref(),
                    )
                }
            },
            Err(_) => epsilon_core::build_cos_system_prompt(record, &filtered_projects, None, None),
        }
    }

    /// Mirror a created or updated [`ProjectRecord`] into the unified [`ScopeStore`] (`OPP-03`, ADR 0021).
    pub(crate) async fn mirror_project_to_scope_store(
        &self,
        record: &ProjectRecord,
    ) -> CoreResult<()> {
        let scope_id = ScopeId::new(record.slug.as_str()).map_err(CoreError::InvalidEntry)?;
        {
            let mut scopes = self.scope_store.lock().await;
            scopes.ensure_mesh_root(record.created_at_ms);
            let mut policy = scopes
                .get_scope(&scope_id)
                .map(|n| n.policy.clone())
                .unwrap_or_default();
            policy.default_model = record.default_model.clone();
            policy.token_budget = record.token_budget.clone();
            policy.reflection_policy = Some(record.reflection_policy);
            policy.mcp_config_path = record.mcp_config_path.clone();
            scopes.upsert_scope(ScopeNode {
                scope_id,
                parent_id: Some(ScopeId::from(DEFAULT_MESH_SCOPE_ID)),
                kind: ScopeKind::Project,
                label: record.title.clone(),
                policy,
                workspace_mode: WorkspaceMode::Inherit,
                pinned_node: None,
                created_at_ms: record.created_at_ms,
            })?;
        }
        self.persist_scope_store().await
    }

    /// Mirror ANY persistent Chief of Staff [`CosRecord`] (Global CoS `"user-agent"` or Project CoS
    /// `"cos.<slug>"`) into the unified [`ScopeStore`] (`OPP-03`, `OPP-10`, ADR 0021).
    pub(crate) async fn mirror_cos_to_scope_store(&self, record: &CosRecord) -> CoreResult<()> {
        let agent_id = match &record.project {
            Some(slug) => project_cos_agent_id(slug)?,
            None => USER_AGENT_AGENT_ID.to_owned(),
        };
        let boot_skill = if record.is_mesh_cos() {
            chief_of_staff_boot_snapshot()
        } else {
            project_cos_boot_snapshot()
        };
        {
            let mut scopes = self.scope_store.lock().await;
            scopes.ensure_mesh_root(record.created_at_ms);
            scopes.upsert_scope(cos_to_scope_node(record))?;
            scopes.upsert_agent(cos_to_agent_record(record, AgentLifecycleState::Idle))?;
            scopes.set_agent_scope(&agent_id, record.cos_id.clone())?;
            if scopes.agent_boot_skills(&agent_id).is_empty() {
                scopes.set_agent_boot_skills(&agent_id, vec![boot_skill])?;
            }
        }
        self.persist_scope_store().await
    }

    pub(super) async fn swarm_project_slug(&self, swarm_id: &SwarmId) -> Option<ProjectSlug> {
        let swarm_arc = self.swarms.lock().await.get(swarm_id).cloned()?;
        let swarm = swarm_arc.lock().await;
        swarm.roster().project.clone()
    }

    /// Update `project_repo_index`. Callers MUST hold `self.project_store` lock so index
    /// mutations stay strictly serialized with `project_store` create/update/delete.
    fn index_project_repo(&self, project: &ProjectRecord) {
        let canon = if project.repo_path.trim().is_empty() {
            None
        } else {
            Some(
                std::fs::canonicalize(&project.repo_path)
                    .unwrap_or_else(|_| std::path::PathBuf::from(&project.repo_path)),
            )
        };
        let mut idx = self
            .project_repo_index
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        match canon {
            Some(path) => {
                idx.insert(project.slug.clone(), path);
            }
            None => {
                idx.remove(&project.slug);
            }
        }
    }

    /// Remove `slug` from `project_repo_index`. Callers MUST hold `self.project_store` lock.
    fn unindex_project_repo(&self, slug: &ProjectSlug) {
        self.project_repo_index
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .remove(slug);
    }

    fn resolve_workspace_project_slug(&self, ws_raw: &str) -> Option<ProjectSlug> {
        if ws_raw.trim().is_empty() {
            return None;
        }
        // Snapshot the small in-memory index and release `StdMutex` BEFORE doing any
        // filesystem canonicalization (never hold `StdMutex` across disk I/O or other locks).
        let entries: Vec<(ProjectSlug, std::path::PathBuf)> = {
            let guard = self
                .project_repo_index
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            if guard.is_empty() {
                return None;
            }
            guard.iter().map(|(k, v)| (k.clone(), v.clone())).collect()
        };
        let ws_canon =
            std::fs::canonicalize(ws_raw).unwrap_or_else(|_| std::path::PathBuf::from(ws_raw));
        let mut best: Option<(usize, ProjectSlug)> = None;
        for (slug, repo_canon) in entries {
            if ws_canon == repo_canon || ws_canon.starts_with(&repo_canon) {
                let score = repo_canon.as_os_str().len();
                if best.as_ref().is_none_or(|(best_len, _)| score > *best_len) {
                    best = Some((score, slug));
                }
            }
        }
        best.map(|(_, slug)| slug)
    }

    async fn resolve_session_target_project_slug(
        &self,
        swarm_id: Option<&SwarmId>,
        project_slug: Option<&ProjectSlug>,
        workspace_path: &str,
    ) -> Option<(ProjectSlug, bool)> {
        if let Some(swid) = swarm_id
            && let Some(slug) = self.swarm_project_slug(swid).await
        {
            return Some((slug, false));
        }
        if let Some(slug) = project_slug {
            return Some((slug.clone(), false));
        }
        self.resolve_workspace_project_slug(workspace_path)
            .map(|slug| (slug, true))
    }

    pub(super) fn make_session_budget_hook(
        self: &Arc<Self>,
        record: &SessionRecord,
    ) -> Option<Arc<dyn TokenBudgetHook>> {
        let workspace_path = record
            .snapshot
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .summary
            .workspace_path
            .clone();
        if record.swarm_id.is_none() && record.project_slug.is_none() {
            let has_projects = !self
                .project_repo_index
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .is_empty();
            if !has_projects {
                return None;
            }
        }
        Some(Arc::new(DaemonProjectBudgetHook {
            state: Arc::downgrade(self),
            swarm_id: record.swarm_id.clone(),
            project_slug: record.project_slug.clone(),
            workspace_path,
        }))
    }

    pub(super) async fn check_target_project_budget(
        &self,
        swarm_id: Option<&SwarmId>,
        project_slug: Option<&ProjectSlug>,
        workspace_path: &str,
    ) -> CoreResult<Option<ProjectSlug>> {
        let Some((project_slug, inferred_from_workspace)) = self
            .resolve_session_target_project_slug(swarm_id, project_slug, workspace_path)
            .await
        else {
            return Ok(None);
        };
        let store = self.project_store.lock().await;
        match store.check_budget(project_slug.as_str()).await {
            Ok(_) => Ok(Some(project_slug)),
            Err(CoreError::NotFound(_)) if inferred_from_workspace => {
                // Project was deleted concurrently between index snapshot and store lock.
                self.unindex_project_repo(&project_slug);
                Ok(None)
            }
            Err(err) => Err(err),
        }
    }

    pub(super) async fn record_target_project_usage(
        &self,
        swarm_id: Option<&SwarmId>,
        project_slug: Option<&ProjectSlug>,
        workspace_path: &str,
        usage: TokenUsage,
    ) -> CoreResult<()> {
        let Some((project_slug, inferred_from_workspace)) = self
            .resolve_session_target_project_slug(swarm_id, project_slug, workspace_path)
            .await
        else {
            return Ok(());
        };
        let store = self.project_store.lock().await;
        match store.record_usage(project_slug.as_str(), usage).await {
            Ok(_) => Ok(()),
            Err(CoreError::NotFound(_)) if inferred_from_workspace => {
                self.unindex_project_repo(&project_slug);
                Ok(())
            }
            Err(err) => {
                warn!(
                    "failed to record token usage for project '{}' (workspace '{}'): {err}",
                    project_slug, workspace_path
                );
                Err(err)
            }
        }
    }

    pub(super) async fn check_session_project_budget(
        &self,
        record: &SessionRecord,
    ) -> CoreResult<Option<ProjectSlug>> {
        // Acquire and release `record.snapshot` before touching `project_repo_index` or disk.
        let workspace_path = record
            .snapshot
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .summary
            .workspace_path
            .clone();
        self.check_target_project_budget(
            record.swarm_id.as_ref(),
            record.project_slug.as_ref(),
            &workspace_path,
        )
        .await
    }
}

struct DaemonProjectBudgetHook {
    state: Weak<DaemonState>,
    swarm_id: Option<SwarmId>,
    project_slug: Option<ProjectSlug>,
    workspace_path: String,
}

#[async_trait]
impl TokenBudgetHook for DaemonProjectBudgetHook {
    async fn check_budget(&self) -> CoreResult<()> {
        let Some(state) = self.state.upgrade() else {
            return Err(CoreError::InvalidState(
                "daemon state dropped before project token budget could be checked".to_owned(),
            ));
        };
        state
            .check_target_project_budget(
                self.swarm_id.as_ref(),
                self.project_slug.as_ref(),
                &self.workspace_path,
            )
            .await
            .map(|_| ())
    }

    async fn record_usage(&self, usage: TokenUsage) -> CoreResult<()> {
        let Some(state) = self.state.upgrade() else {
            return Err(CoreError::InvalidState(
                "daemon state dropped before project token usage could be recorded".to_owned(),
            ));
        };
        state
            .record_target_project_usage(
                self.swarm_id.as_ref(),
                self.project_slug.as_ref(),
                &self.workspace_path,
                usage,
            )
            .await
    }
}
