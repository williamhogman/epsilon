//! Project registry, user-agent lifecycle JSON-RPC handlers, and per-project token budget tracking.

use std::collections::BTreeSet;
use std::sync::{Arc, Weak};

use async_trait::async_trait;
use epsilon_bus::Ed25519Verifier;
use epsilon_core::{
    AgentLoop, AgentLoopConfig, CoreError, CoreResult, CreateProjectRequest, DEFAULT_MESH_SCOPE_ID,
    EffectiveProjectConfig, SwarmManager, TokenBudgetHook, USER_AGENT_AGENT_ID,
    USER_AGENT_SCOPE_ID, UpdateProjectRequest, build_user_agent_system_prompt_with_projects,
    canonicalize_or_validate_git_remote, chief_of_staff_boot_snapshot, constant_time_eq,
    is_ed25519_peer_id_hex, load_effective_project_config, normalize_posix_path,
    resolve_cross_node_project_slug, sign_backup_snapshot, sign_epoch_fence,
    user_agent_to_agent_record, user_agent_to_scope_node, validate_project_slug,
};
use epsilon_proto::{
    AgentLifecycleState, EpochFenceNotice, MemberState, NodeTrustTier, PeerId, ProjectRecord,
    ProjectSlug, PromptMode, RpcError, ScopeId, ScopeKind, ScopeNode, SwarmId, TokenBudget,
    TokenUsage, UserAgentBackupSnapshot, UserAgentPlacement, UserAgentRecord, WorkspaceMode,
};
use serde_json::{Value, json};
use tokio::sync::{Mutex as AsyncMutex, oneshot};
use tracing::warn;

use super::params::{
    EmptyParams, ModelInput, ProjectCreateParams, ProjectGetParams, ProjectResolveSlugParams,
    ProjectSlugParams, ProjectUpdateParams, UserAgentBackupApplyParams,
    UserAgentBackupExportParams, UserAgentFenceParams, UserAgentInitParams, UserAgentMigrateParams,
    UserAgentPromptParams, map_core_err, parse_optional_params, parse_params,
    validate_model_config_rpc,
};

use super::{DaemonState, PendingSessionWork, SessionRecord};

impl DaemonState {
    pub(super) async fn rpc_project_create(&self, params: Value) -> Result<Value, RpcError> {
        let params: ProjectCreateParams = parse_params(params)?;
        validate_project_slug(params.slug.as_str()).map_err(map_core_err)?;

        // Load checked-in `epsilon.toml` (with `.epsilon/worktree.toml` & `.epsilon/mcp.json`
        // fallbacks) when `repo_path` exists. Symlink escapes, invalid `epsilon.toml`, and
        // untrusted hooks/skills fail closed unless explicitly trusted.
        let repo_root_path = std::path::Path::new(&params.repo_path);
        let trust_repo_config = params.trust_repo_config.unwrap_or(false);
        let effective_cfg = if self.fs.exists(&params.repo_path).await.unwrap_or(false) {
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
                    Some(repo_root_path),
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
                        Some(repo_root_path),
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

        let mcp_config_path = validated_param_mcp.or(effective_cfg.mcp_config_path);
        let skills_paths = validated_param_skills.unwrap_or(effective_cfg.skills_paths);

        let record = {
            let store = self.project_store.lock().await;
            let rec = store
                .create(CreateProjectRequest {
                    slug: params.slug,
                    title,
                    repo_path: params.repo_path,
                    kind: epsilon_proto::ProjectKind::Repo,
                    area_uuid: None,
                    canonical_git_remote: params.canonical_git_remote,
                    default_model,
                    token_budget,
                    mcp_config_path,
                    inherit_global_mcp: None,
                    skills_paths,
                    reflection_policy: params.reflection_policy,
                    direnv_mode: params.direnv_mode,
                    cos: None,
                })
                .await
                .map_err(map_core_err)?;
            self.index_project_repo(&rec);
            rec
        };
        self.invalidate_workspace_mcp_pools_for_repo(&record.repo_path)
            .await;
        self.mirror_project_to_scope_store(&record)
            .await
            .map_err(map_core_err)?;
        Ok(json!({ "project": record }))
    }

    pub(super) async fn rpc_project_list(&self, params: Value) -> Result<Value, RpcError> {
        let _: EmptyParams = parse_optional_params(params)?;
        let projects = self
            .project_store
            .lock()
            .await
            .list()
            .await
            .map_err(map_core_err)?;
        Ok(json!({ "projects": projects }))
    }

    pub(super) async fn rpc_project_get(&self, params: Value) -> Result<Value, RpcError> {
        let params: ProjectGetParams = parse_params(params)?;
        validate_project_slug(params.slug.as_str()).map_err(map_core_err)?;
        let project = self
            .project_store
            .lock()
            .await
            .get(params.slug.as_str())
            .await
            .map_err(map_core_err)?;
        Ok(json!({ "project": project }))
    }

    pub(super) async fn rpc_project_update(&self, params: Value) -> Result<Value, RpcError> {
        let params: ProjectUpdateParams = parse_params(params)?;
        validate_project_slug(params.slug.as_str()).map_err(map_core_err)?;
        let default_model = match params.default_model {
            Some(Some(m)) => {
                let cfg = m.into_config();
                validate_model_config_rpc(&cfg)?;
                Some(Some(cfg))
            }
            Some(None) => Some(None),
            None => None,
        };
        let has_cap_override = params.max_total_tokens.is_some()
            || params.max_prompt_tokens.is_some()
            || params.max_output_tokens.is_some();
        let store = self.project_store.lock().await;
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
            let existing = store
                .get(params.slug.as_str())
                .await
                .map_err(map_core_err)?;
            let mut b = existing.token_budget.unwrap_or_default();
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
        let existing_repo_path = store
            .get(params.slug.as_str())
            .await
            .ok()
            .map(|r| r.repo_path);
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
        let mcp_changed = validated_mcp_update.is_some();
        let record = store
            .update(
                params.slug.as_str(),
                UpdateProjectRequest {
                    title: params.title,
                    repo_path: params.repo_path,
                    canonical_git_remote: params.canonical_git_remote,
                    default_model,
                    token_budget: resolved_budget,
                    mcp_config_path: validated_mcp_update,
                    inherit_global_mcp: None,
                    skills_paths: validated_skills_update,
                    reflection_policy: params.reflection_policy,
                    direnv_mode: params.direnv_mode,
                    cos: None,
                },
            )
            .await
            .map_err(map_core_err)?;
        self.index_project_repo(&record);
        drop(store);
        let repo_changed = existing_repo_path.as_deref().is_some_and(|old| {
            normalize_posix_path(old) != normalize_posix_path(&record.repo_path)
        });
        if mcp_changed || repo_changed {
            // Invalidate only cached workspace MCP pools matching this project (and its previous
            // repo path if moved) so unrelated workspaces keep their live persistent servers.
            self.invalidate_workspace_mcp_pools_for_repo(&record.repo_path)
                .await;
            if repo_changed && let Some(old_repo) = existing_repo_path.as_deref() {
                self.invalidate_workspace_mcp_pools_for_repo(old_repo).await;
            }
        }
        self.mirror_project_to_scope_store(&record)
            .await
            .map_err(map_core_err)?;
        Ok(json!({ "project": record }))
    }

    pub(super) async fn rpc_project_delete(&self, params: Value) -> Result<Value, RpcError> {
        let params: ProjectSlugParams = parse_params(params)?;
        validate_project_slug(params.slug.as_str()).map_err(map_core_err)?;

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
        self.invalidate_workspace_mcp_pools_for_repo(&project.repo_path)
            .await;
        if let Ok(scope_id) = ScopeId::new(project.slug.as_str()) {
            let removed = {
                let mut scopes = self.scope_store.lock().await;
                scopes.remove_scope(&scope_id).is_ok()
            };
            if removed {
                let _ = self.persist_scope_store().await;
            }
        }
        Ok(json!({ "project": project }))
    }

    pub(super) async fn rpc_project_resolve_slug(&self, params: Value) -> Result<Value, RpcError> {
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

    pub(crate) async fn rpc_user_agent_init(&self, params: Value) -> Result<Value, RpcError> {
        let params: UserAgentInitParams = parse_params(params)?;
        let model = params
            .model
            .map(ModelInput::into_config)
            .unwrap_or_else(|| self.default_model());
        validate_model_config_rpc(&model)?;
        let record = self
            .user_agent_store
            .lock()
            .await
            .init_pinned(params.server_id, model)
            .await
            .map_err(map_core_err)?;
        self.mirror_user_agent_to_scope_store(&record)
            .await
            .map_err(map_core_err)?;
        Ok(json!({ "user_agent": record }))
    }

    pub(crate) async fn rpc_user_agent_status(&self, params: Value) -> Result<Value, RpcError> {
        let _: EmptyParams = parse_optional_params(params)?;
        let record = self
            .user_agent_store
            .lock()
            .await
            .status()
            .await
            .map_err(map_core_err)?;
        Ok(json!({
            "initialized": record.is_some(),
            "user_agent": record,
        }))
    }

    pub(super) async fn rpc_user_agent_migrate(
        self: &Arc<Self>,
        params: Value,
    ) -> Result<Value, RpcError> {
        let params: UserAgentMigrateParams = parse_params(params)?;

        // Serialize only against cold loads of the User Agent session via its per-session load
        // mutex (`per_session_load_lock`) rather than holding global `session_load_lock.write()`
        // across `rec.agent.lock().await`. Holding global `session_load_lock.write()` across an
        // active User Agent turn AB-BA deadlocks whenever the User Agent's own `bash` child invokes
        // any CLI command calling `ensure_session_loaded` (`session_load_lock.read()`) or
        // `session.create` (`session_load_lock.write()`).
        // Strict lock hierarchy: `per_session_load_lock(ua_sid)` -> `record.agent` -> `user_agent_store`.
        let current_sid = self
            .user_agent_store
            .lock()
            .await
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
        let (updated, session_path) = {
            let store = self.user_agent_store.lock().await;
            let rec = store
                .migrate_home(params.expected_epoch, params.server_id)
                .await
                .map_err(map_core_err)?;
            (rec, store.session_path())
        };

        if let (Some(rec), Some(agent)) = (existing_record.as_ref(), agent_guard.as_mut()) {
            let mut loop_cfg = AgentLoopConfig::new(
                &session_path,
                &updated.home_dir,
                self.config.logs_dir.to_string_lossy().as_ref(),
                self.config.socket_path.to_string_lossy().as_ref(),
            );
            loop_cfg.agent_name = "user-agent".to_owned();
            loop_cfg.swarm_id = None;
            loop_cfg.system_instruction =
                Some(self.build_live_user_agent_system_prompt(&updated).await);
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
        self.mirror_user_agent_to_scope_store(&updated)
            .await
            .map_err(map_core_err)?;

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
            .user_agent_store
            .lock()
            .await
            .status()
            .await
            .map_err(map_core_err)?;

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
            .user_agent_store
            .lock()
            .await
            .require_record()
            .await
            .map_err(map_core_err)?;

        let per_session_lock = self.per_session_load_lock(&initial_record.session_id);
        let _load_guard = per_session_lock.lock().await;

        // Re-read under `per_session_lock` in case a concurrent migration/fence updated the record.
        let current_record = self
            .user_agent_store
            .lock()
            .await
            .require_record()
            .await
            .map_err(map_core_err)?;

        let allowed_issuers = self
            .allowed_epoch_fence_issuers(&current_record, &local_peer)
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

        let (updated, session_path) = {
            let mut store = self.user_agent_store.lock().await;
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
            let mut loop_cfg = AgentLoopConfig::new(
                &session_path,
                &updated.home_dir,
                self.config.logs_dir.to_string_lossy().as_ref(),
                self.config.socket_path.to_string_lossy().as_ref(),
            );
            loop_cfg.agent_name = "user-agent".to_owned();
            loop_cfg.swarm_id = None;
            loop_cfg.system_instruction =
                Some(self.build_live_user_agent_system_prompt(&updated).await);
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
        self.mirror_user_agent_to_scope_store(&updated)
            .await
            .map_err(map_core_err)?;

        Ok(json!({
            "user_agent": updated,
            "fenced": true,
            "new_epoch": updated.epoch,
        }))
    }

    pub(super) async fn rpc_user_agent_fence(
        self: &Arc<Self>,
        params: Value,
    ) -> Result<Value, RpcError> {
        let params: UserAgentFenceParams = parse_params(params)?;
        self.apply_epoch_fence_notice(params.notice).await
    }

    pub(super) async fn rpc_user_agent_backup_export(
        &self,
        params: Value,
    ) -> Result<Value, RpcError> {
        let params: UserAgentBackupExportParams = parse_optional_params(params)?;
        let bus_kp = self.load_or_generate_bus_identity_key().await?;
        let local_server_id = params
            .local_server_id
            .unwrap_or_else(|| bus_kp.peer_id().as_str().to_owned());

        let (record, tree) = {
            let store = self.user_agent_store.lock().await;
            store
                .assert_active_home_writer(&local_server_id)
                .await
                .map_err(map_core_err)?;
            let rec = store.require_record().await.map_err(map_core_err)?;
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
        params: Value,
    ) -> Result<Value, RpcError> {
        let params: UserAgentBackupApplyParams = parse_params(params)?;
        self.authorize_backup_snapshot_issuer(&params.snapshot)
            .await?;

        let entries_count = params.snapshot.entries.len();
        let (applied_epoch, backup_path, record) = {
            let mut store = self.user_agent_store.lock().await;
            let epoch = store
                .apply_backup_snapshot(&params.snapshot, &Ed25519Verifier)
                .await
                .map_err(map_core_err)?;
            let backup_path = store.backup_session_path();
            let rec = store.require_record().await.map_err(map_core_err)?;
            (epoch, backup_path, rec)
        };
        self.mirror_user_agent_to_scope_store(&record)
            .await
            .map_err(map_core_err)?;
        Ok(json!({
            "applied": true,
            "epoch": applied_epoch,
            "entries_count": entries_count,
            "backup_path": backup_path,
            "user_agent": record,
        }))
    }

    pub(super) async fn rpc_user_agent_prompt(
        self: &Arc<Self>,
        params: Value,
    ) -> Result<Value, RpcError> {
        let params: UserAgentPromptParams = parse_params(params)?;
        if params.prompt.trim().is_empty() {
            return Err(RpcError::new(
                RpcError::INVALID_PARAMS,
                "user_agent.prompt 'prompt' must not be empty",
            ));
        }

        let (ua_record, session_path) = {
            let store = self.user_agent_store.lock().await;
            let rec = match params.expected_epoch {
                Some(expected) => store.assert_epoch(expected).await.map_err(map_core_err)?,
                None => store.require_record().await.map_err(map_core_err)?,
            };
            (rec, store.session_path())
        };

        // Fail closed on fenced mesh-peer-pinned servers (`[D56]`, `[D71]`, `PR-08`): when the
        // User Agent is pinned to a 64-hex Ed25519 PeerId, only that pinned home may write.
        let pinned_server = match &ua_record.placement {
            UserAgentPlacement::Pinned { server_id } => server_id.as_str(),
        };
        if is_ed25519_peer_id_hex(pinned_server) {
            let local_peer = self.load_or_generate_bus_identity_key().await?.peer_id();
            self.user_agent_store
                .lock()
                .await
                .assert_active_home_writer(local_peer.as_str())
                .await
                .map_err(map_core_err)?;
        }

        let record = self
            .ensure_user_agent_session_loaded(&ua_record, &session_path)
            .await
            .map_err(map_core_err)?;

        // Re-verify epoch fence immediately before enqueuing if caller supplied one.
        if let Some(expected) = params.expected_epoch {
            self.user_agent_store
                .lock()
                .await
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
                done_tx,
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
                "epoch": ua_record.epoch,
                "accepted": true,
                "mode": mode,
                "was_running": was_running,
                "reply": outcome.reply,
                "end_entry_id": outcome.end_entry_id,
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
            "epoch": ua_record.epoch,
            "accepted": true,
            "mode": mode,
            "was_running": was_running,
        }))
    }

    /// Build the Chief of Staff system prompt enriched with deterministic live workspace ground
    /// truth (0-project onboarding guidance vs sorted list of registered projects).
    pub(super) async fn build_live_user_agent_system_prompt(
        &self,
        record: &UserAgentRecord,
    ) -> String {
        let projects = self
            .project_store
            .lock()
            .await
            .list()
            .await
            .unwrap_or_default();
        build_user_agent_system_prompt_with_projects(record, &projects)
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

    /// Mirror a persistent Mesh-scoped User Agent record into the unified [`ScopeStore`]
    /// with its `builtin:chief-of-staff` boot snapshot (`OPP-03`, `OPP-10`, ADR 0021).
    pub(crate) async fn mirror_user_agent_to_scope_store(
        &self,
        record: &UserAgentRecord,
    ) -> CoreResult<()> {
        {
            let mut scopes = self.scope_store.lock().await;
            scopes.ensure_mesh_root(record.created_at_ms);
            scopes.upsert_scope(user_agent_to_scope_node(record))?;
            scopes.upsert_agent(user_agent_to_agent_record(
                record,
                AgentLifecycleState::Idle,
            ))?;
            scopes.set_agent_scope(USER_AGENT_AGENT_ID, ScopeId::from(USER_AGENT_SCOPE_ID))?;
            if scopes.agent_boot_skills(USER_AGENT_AGENT_ID).is_empty() {
                scopes.set_agent_boot_skills(
                    USER_AGENT_AGENT_ID,
                    vec![chief_of_staff_boot_snapshot()],
                )?;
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
        workspace_path: &str,
    ) -> Option<(ProjectSlug, bool)> {
        if let Some(swid) = swarm_id
            && let Some(slug) = self.swarm_project_slug(swid).await
        {
            return Some((slug, false));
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
        if record.swarm_id.is_none() {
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
            workspace_path,
        }))
    }

    pub(super) async fn check_target_project_budget(
        &self,
        swarm_id: Option<&SwarmId>,
        workspace_path: &str,
    ) -> CoreResult<Option<ProjectSlug>> {
        let Some((project_slug, inferred_from_workspace)) = self
            .resolve_session_target_project_slug(swarm_id, workspace_path)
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
        workspace_path: &str,
        usage: TokenUsage,
    ) -> CoreResult<()> {
        let Some((project_slug, inferred_from_workspace)) = self
            .resolve_session_target_project_slug(swarm_id, workspace_path)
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
        self.check_target_project_budget(record.swarm_id.as_ref(), &workspace_path)
            .await
    }
}

struct DaemonProjectBudgetHook {
    state: Weak<DaemonState>,
    swarm_id: Option<SwarmId>,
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
            .check_target_project_budget(self.swarm_id.as_ref(), &self.workspace_path)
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
            .record_target_project_usage(self.swarm_id.as_ref(), &self.workspace_path, usage)
            .await
    }
}
