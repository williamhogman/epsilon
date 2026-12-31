//! Multi-agent swarm and shared board JSON-RPC handlers, recursive teardown, wake-up delivery,
//! and workspace override guards (`ADR 0007`, `ADR 0008`).

use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, Mutex as StdMutex};
use std::time::Duration;

use async_trait::async_trait;
use epsilon_bus::Ed25519Verifier;
use epsilon_core::{
    AddWorkerRequest, AgentLoop, CoreError, CoreResult, CreateSwarmConfig, DEFAULT_MAX_WAKE_DEPTH,
    DirtyStatus, DisarmReason, LeaseAuthority, RequirementVictimDecision, SalvageReport, SwarmDeps,
    SwarmManager, WakeUpDelivery, WakeUpMode, WfgNode, WorkspaceBackend, WorkspaceHandle,
    join_posix_path, normalize_posix_path, sweep_deadlocks_until_free, validate_project_slug,
};
use epsilon_proto::{
    AgentDisposition, ApprovalDecisionKind, ApprovalStatus, BoardResolution, BoardResolutionStatus,
    CardKind, CardLifecycleState, DaemonEvent, EventScope, MemberState, RpcError, ScheduleId,
    ScopeId, SessionId, SwarmId, SystemNoticeKind, TaskId, TaskState, WorkspaceMode,
};
use futures::StreamExt;
use serde_json::{Value, json};
use tokio::sync::{Mutex as AsyncMutex, mpsc, oneshot};

use super::driver::fail_pending_work;
use super::params::{
    BoardPostParams, BoardTailParams, ModelInput, SwarmAddParams, SwarmArchiveParams,
    SwarmCreateParams, SwarmIdParams, SwarmKillParams, SwarmListParams, SwarmModelParams,
    apply_model_tool_overrides, error_codes, map_core_err, normalize_rpc_cached_content,
    parse_optional_params, parse_params, resolve_updated_model_config, validate_id_slug,
    validate_model_config_rpc,
};
use super::rpc_session::build_summary_from_agent;
use super::{CallerKind, DaemonState, PendingSessionWork, SandboxSalvageRecord, SessionRecord};
use crate::mesh_dispatch::{RemoteKillDispatchParams, RemoteSpawnDispatchParams};

/// Bounded wait for `record.agent.lock()` after requesting turn cancellation and killing the
/// foreground process during `swarm.kill` so a wedged turn can never hang teardown indefinitely
/// (initial provisional bound; `"TBD, measure first"`).
pub(super) const SWARM_KILL_AGENT_LOCK_TIMEOUT: Duration = Duration::from_secs(5);

/// RAII guard tracking an in-flight swarm member wake-up between `SwarmManager` transition and
/// `enqueue_session_work` so a draining driver cannot clobber `Working` back to `Waiting`.
pub(crate) struct WakeupGuard {
    pub(super) state: Arc<DaemonState>,
    pub(super) session_id: SessionId,
}

impl Drop for WakeupGuard {
    fn drop(&mut self) {
        self.state.end_session_wakeup(&self.session_id);
    }
}

/// Verified board sender identity returned by [`DaemonState::resolve_and_authorize_board_sender`].
pub(crate) struct ResolvedBoardSender {
    pub(crate) effective_from: String,
    pub(crate) is_cross_swarm: bool,
}

/// Cancellation-safe RAII guard granting a verified cross-swarm sender temporary capability to
/// post to the target swarm's board, revoking it on normal exit, error, panic, or future drop.
pub(crate) struct ScopedCrossSwarmActorGuard<'a> {
    pub(crate) swarm: &'a mut SwarmManager,
    actor: Option<String>,
}

impl<'a> ScopedCrossSwarmActorGuard<'a> {
    pub(crate) fn enter(
        swarm: &'a mut SwarmManager,
        sender: &ResolvedBoardSender,
    ) -> Result<Self, RpcError> {
        let actor = if sender.is_cross_swarm && !swarm.can_post_to_board(&sender.effective_from) {
            swarm
                .authorize_scope_actor(sender.effective_from.clone())
                .map_err(map_core_err)?;
            Some(sender.effective_from.clone())
        } else {
            None
        };
        Ok(Self { swarm, actor })
    }
}

impl Drop for ScopedCrossSwarmActorGuard<'_> {
    fn drop(&mut self) {
        if let Some(actor) = self.actor.take() {
            self.swarm.revoke_scope_actor(&actor);
        }
    }
}

/// Map `CoreError` from board posting/resolving into a clear, actionable `RpcError`
/// (`EPS-TRIAGE-003`, `PR-08`).
pub(crate) fn map_board_sender_core_err(
    err: CoreError,
    target_swarm_id: &SwarmId,
    sender: &str,
) -> RpcError {
    if matches!(&err, CoreError::NotFound(msg) if msg == &format!("swarm member '{sender}'")) {
        if sender == "solo" {
            return RpcError::new(
                error_codes::NOT_FOUND,
                format!(
                    "unknown swarm member 'solo' in swarm '{target_swarm_id}': 'solo' is a solo-session identity (inherited from $EPSILON_AGENT without $EPSILON_SWARM), not a member of swarm '{target_swarm_id}'; solo sessions cannot impersonate 'user' or swarm members — post from an active swarm member (with $EPSILON_SWARM) or an operator session"
                ),
            );
        }
        return RpcError::new(
            error_codes::NOT_FOUND,
            format!(
                "unknown swarm member '{sender}' in swarm '{target_swarm_id}': sender must be an active member of '{target_swarm_id}', a verified cross-swarm member (via 'from_swarm'), or an authorized system/scope actor"
            ),
        );
    }
    map_core_err(err)
}

impl DaemonState {
    pub(crate) async fn rpc_swarm_create(
        self: &Arc<Self>,
        mut params: Value,
    ) -> Result<Value, RpcError> {
        let caller = self.extract_caller_kind_from_params(&mut params)?;
        let params: SwarmCreateParams = parse_params(params)?;
        self.enforce_single_voice_and_project_boundary(
            &caller,
            params.project.as_ref(),
            true,
            "swarm.create",
            None,
        )
        .await?;
        if params.title.trim().is_empty() {
            return Err(RpcError::new(
                RpcError::INVALID_PARAMS,
                "swarm title must not be empty",
            ));
        }
        if params.base_repo_path.trim().is_empty() {
            return Err(RpcError::new(
                RpcError::INVALID_PARAMS,
                "swarm base_repo_path must not be empty",
            ));
        }
        if let Some(ref swid) = params.swarm_id {
            validate_id_slug("swarm_id", swid.as_str())?;
        }

        let swarm_id = params
            .swarm_id
            .unwrap_or_else(|| SwarmId::from(self.rng.next_id("swarm")));
        if self.swarms.lock().await.contains_key(&swarm_id) {
            return Err(RpcError::new(
                error_codes::INVALID_STATE,
                format!("swarm '{swarm_id}' already exists"),
            ));
        }

        let swarm_dir = join_posix_path(
            self.config.swarms_dir.to_string_lossy().as_ref(),
            swarm_id.as_str(),
        );
        let project_record = if let Some(ref slug) = params.project {
            validate_project_slug(slug.as_str()).map_err(map_core_err)?;
            Some(
                self.project_store
                    .lock()
                    .await
                    .get(slug.as_str())
                    .await
                    .map_err(map_core_err)?,
            )
        } else {
            None
        };

        let shared_cached_content = normalize_rpc_cached_content(params.shared_cached_content)?;
        let mut coordinator_model = params
            .coordinator_model
            .map(ModelInput::into_config)
            .or_else(|| {
                project_record
                    .as_ref()
                    .and_then(|proj| proj.default_model.clone())
            })
            .unwrap_or_else(|| self.default_model());
        apply_model_tool_overrides(
            &mut coordinator_model,
            params.google_search,
            params.url_context,
            params.code_execution,
            None,
            params.persistent_mode,
        )?;
        validate_model_config_rpc(&coordinator_model)?;
        self.ensure_provider_configured_for_model(&coordinator_model)?;

        let override_slot = Arc::new(StdMutex::new(None));
        self.register_swarm_workspace_override(swarm_id.clone(), Arc::clone(&override_slot));
        let mut manager = SwarmManager::create_with_shared_cache(
            self.swarm_deps_with_override(override_slot),
            CreateSwarmConfig {
                swarm_id: Some(swarm_id.clone()),
                title: params.title,
                base_repo_path: params.base_repo_path,
                swarm_dir,
                coordinator_model,
                stall_timeout_ms: params.stall_timeout_ms,
                project: params.project,
            },
            shared_cached_content.clone(),
        )
        .await
        .map_err(map_core_err)?;

        if let Some(mode) = params.direnv_mode {
            manager
                .set_direnv_mode(Some(mode))
                .await
                .map_err(map_core_err)?;
        }

        // A newly created swarm coordinator has no active turn yet; start truthfully in `Waiting`
        // until a turn actually begins (`run_session_driver` transitions it to `Working`).
        manager
            .set_member_state(epsilon_core::COORDINATOR_NAME, MemberState::Waiting)
            .await
            .map_err(map_core_err)?;

        self.wire_swarm_events(&mut manager, swarm_id.clone());
        let roster = manager.roster().clone();
        let coord_session_path = manager.member_session_path(epsilon_core::COORDINATOR_NAME);
        let coord_member = roster.members.get(epsilon_core::COORDINATOR_NAME).cloned();

        if let Some(timeout_ms) = params.stall_timeout_ms
            && let Some(ref coord) = coord_member
        {
            let mut sched = self.scheduler.lock().await;
            sched
                .register_stall_monitor(swarm_id.clone(), coord.session_id.clone(), timeout_ms)
                .map_err(map_core_err)?;
            let path = self.config.scheduler_path.to_string_lossy().into_owned();
            sched
                .save(self.fs.as_ref(), &path)
                .await
                .map_err(map_core_err)?;
        }

        self.swarms
            .lock()
            .await
            .insert(swarm_id.clone(), Arc::new(AsyncMutex::new(manager)));

        if let Some(coord) = coord_member {
            let _ = self
                .load_swarm_member_session(
                    &swarm_id,
                    epsilon_core::COORDINATOR_NAME,
                    &coord.workspace_path,
                    &coord_session_path,
                )
                .await
                .map_err(map_core_err)?;
        }

        self.flush_swarm_events(&swarm_id).await;
        let _ = self.sync_agent_tree_snapshot().await;
        Ok(json!({
            "roster": roster,
            "shared_cached_content": shared_cached_content,
        }))
    }

    pub(super) async fn rpc_swarm_list(&self, mut params: Value) -> Result<Value, RpcError> {
        let caller = self.extract_caller_kind_from_params(&mut params)?;
        let params: SwarmListParams = parse_optional_params(params)?;
        if let Some(ref slug) = params.project {
            validate_project_slug(slug.as_str()).map_err(map_core_err)?;
        }
        let caller_is_agent = matches!(caller, CallerKind::Agent(_));
        let caller_project_cos = Self::caller_project_cos_slug(&caller);
        if let Some(ref requested_project) = params.project
            && caller_is_agent
        {
            self.enforce_single_voice_and_project_boundary(
                &caller,
                Some(requested_project),
                false,
                "swarm.list",
                None,
            )
            .await?;
        }
        let sealed_slugs = if caller_is_agent {
            self.sealed_project_slugs().await
        } else {
            BTreeSet::new()
        };
        let arcs: Vec<Arc<AsyncMutex<SwarmManager>>> =
            self.swarms.lock().await.values().cloned().collect();
        let mut rosters = Vec::with_capacity(arcs.len());
        for swarm_arc in arcs {
            let roster = swarm_arc.lock().await.roster().clone();
            if !params.include_archived && roster.archived {
                continue;
            }
            if let Some(ref owner_slug) = caller_project_cos
                && roster.project.as_ref() != Some(owner_slug)
            {
                continue;
            }
            if caller_is_agent
                && let Some(ref slug) = roster.project
                && !self
                    .caller_can_access_project(&caller, slug, &sealed_slugs)
                    .await
            {
                continue;
            }
            if params
                .project
                .as_ref()
                .is_none_or(|slug| roster.project.as_ref() == Some(slug))
            {
                rosters.push(roster);
            }
        }
        Ok(json!({ "swarms": rosters }))
    }

    pub(crate) async fn rpc_swarm_archive(&self, mut params: Value) -> Result<Value, RpcError> {
        let caller = self.extract_caller_kind_from_params(&mut params)?;
        let params: SwarmArchiveParams = parse_params(params)?;
        validate_id_slug("swarm_id", params.swarm_id.as_str())?;
        let swarm_arc = self.get_swarm(&params.swarm_id).await?;
        let target_project = self.swarm_owning_project(&params.swarm_id).await;
        let not_found_msg = format!("swarm '{}' not found", params.swarm_id);
        self.enforce_single_voice_and_project_boundary(
            &caller,
            target_project.as_ref(),
            true,
            "swarm.archive",
            Some(&not_found_msg),
        )
        .await?;

        // Collect loaded `SessionRecord`s for current members BEFORE acquiring `swarm_arc` for the
        // atomic guard + persist step so we never nest `swarm_arc -> self.sessions`.
        let loaded_records: BTreeMap<SessionId, Arc<SessionRecord>> =
            if !params.unarchive && !params.force {
                let sids: Vec<SessionId> = {
                    let swarm = swarm_arc.lock().await;
                    swarm
                        .roster()
                        .members
                        .values()
                        .map(|m| m.session_id.clone())
                        .collect()
                };
                let sessions = self.sessions.lock().await;
                sids.into_iter()
                    .filter_map(|sid| sessions.get(&sid).cloned().map(|rec| (sid, rec)))
                    .collect()
            } else {
                BTreeMap::new()
            };

        let roster = {
            let mut swarm = swarm_arc.lock().await;
            if !params.unarchive && !params.force {
                for (name, member) in &swarm.roster().members {
                    if member.state == MemberState::Killed {
                        continue;
                    }
                    let driver_active = loaded_records.get(&member.session_id).is_some_and(|rec| {
                        let dispatch = rec
                            .dispatch
                            .lock()
                            .unwrap_or_else(|poisoned| poisoned.into_inner());
                        dispatch.in_turn || dispatch.running
                    });
                    let has_tasks = self.has_running_tasks_for_session(&member.session_id);
                    let waking = self.is_session_waking(&member.session_id);
                    if member.state == MemberState::Working || driver_active || has_tasks || waking
                    {
                        return Err(RpcError::new(
                            error_codes::INVALID_STATE,
                            format!(
                                "cannot archive swarm '{}' while member '{}' is working or has active tasks (pass force=true to override)",
                                params.swarm_id, name
                            ),
                        ));
                    }
                }
            }
            swarm
                .set_archived(!params.unarchive)
                .await
                .map_err(map_core_err)?
        };

        // Stop stall-check timers on archived swarms and restore them on unarchive.
        {
            let mut sched = self.scheduler.lock().await;
            let mut changed = false;
            if roster.archived {
                if sched.stall_monitor(&params.swarm_id).is_some() {
                    sched.remove_stall_monitor(&params.swarm_id);
                    changed = true;
                }
            } else if let Some(timeout_ms) = roster.stall_timeout_ms
                && let Some(coord) = roster.members.get(epsilon_core::COORDINATOR_NAME)
                && sched.stall_monitor(&params.swarm_id).is_none()
            {
                sched
                    .register_stall_monitor(
                        params.swarm_id.clone(),
                        coord.session_id.clone(),
                        timeout_ms,
                    )
                    .map_err(map_core_err)?;
                changed = true;
            }
            if changed {
                let path = self.config.scheduler_path.to_string_lossy().into_owned();
                sched
                    .save(self.fs.as_ref(), &path)
                    .await
                    .map_err(map_core_err)?;
            }
        }
        self.sync_swarm_stall_status(&params.swarm_id).await;
        self.flush_swarm_events(&params.swarm_id).await;
        let _ = self.sync_agent_tree_snapshot().await;

        Ok(json!({
            "swarm_id": params.swarm_id,
            "archived": roster.archived,
            "archived_at_ms": roster.archived_at_ms,
            "roster": roster,
        }))
    }

    pub(super) async fn rpc_swarm_status(&self, mut params: Value) -> Result<Value, RpcError> {
        let caller = self.extract_caller_kind_from_params(&mut params)?;
        let params: SwarmIdParams = parse_params(params)?;
        validate_id_slug("swarm_id", params.swarm_id.as_str())?;
        let swarm_arc = self.get_swarm(&params.swarm_id).await?;
        let target_project = self.swarm_owning_project(&params.swarm_id).await;
        let not_found_msg = format!("swarm '{}' not found", params.swarm_id);
        self.enforce_single_voice_and_project_boundary(
            &caller,
            target_project.as_ref(),
            false,
            "swarm.status",
            Some(&not_found_msg),
        )
        .await?;
        let (roster, last_board_seq, shared_cached_content) = {
            let swarm = swarm_arc.lock().await;
            (
                swarm.roster().clone(),
                swarm.last_board_seq(),
                swarm.shared_cached_content().map(str::to_owned),
            )
        };
        let mut last_settled = BTreeMap::new();
        for (name, member) in &roster.members {
            if let Some(settled) = self.session_last_settled(&member.session_id) {
                last_settled.insert(name.clone(), settled);
            }
        }
        Ok(json!({
            "roster": roster,
            "last_board_seq": last_board_seq,
            "shared_cached_content": shared_cached_content,
            "last_settled": last_settled,
        }))
    }

    pub(super) async fn rpc_swarm_tree(&self, mut params: Value) -> Result<Value, RpcError> {
        let caller = self.extract_caller_kind_from_params(&mut params)?;
        let params: SwarmIdParams = parse_params(params)?;
        validate_id_slug("swarm_id", params.swarm_id.as_str())?;
        let swarm_arc = self.get_swarm(&params.swarm_id).await?;
        let target_project = self.swarm_owning_project(&params.swarm_id).await;
        let not_found_msg = format!("swarm '{}' not found", params.swarm_id);
        self.enforce_single_voice_and_project_boundary(
            &caller,
            target_project.as_ref(),
            false,
            "swarm.tree",
            Some(&not_found_msg),
        )
        .await?;
        let swarm = swarm_arc.lock().await;
        let tree = swarm.build_tree();
        Ok(json!({
            "swarm_id": params.swarm_id,
            "tree": tree,
        }))
    }

    /// Alias/entry point for agent-callable `swarm.spawn` routing through the exact same
    /// server-side `EPSILON_CALLER_TOKEN` provenance & `ScopeRecoveryBudgetState` gate (`#7 §3.2`,
    /// `F2-C4`, `INT-F2-02`).
    pub async fn rpc_swarm_spawn(self: &Arc<Self>, params: Value) -> Result<Value, RpcError> {
        self.rpc_swarm_add(&crate::mesh_authz::RpcCallerContext::LocalUnix, params)
            .await
    }

    pub(crate) async fn rpc_swarm_add(
        self: &Arc<Self>,
        caller: &crate::mesh_authz::RpcCallerContext,
        mut params: Value,
    ) -> Result<Value, RpcError> {
        let caller_kind = self.extract_caller_kind_from_params(&mut params)?;
        let params: SwarmAddParams = parse_params(params)?;
        validate_id_slug("swarm_id", params.swarm_id.as_str())?;

        // Inbound remote `/epsilon/rpc/1` `swarm.add` ALWAYS enforces `daemon.drain`, `SEC-10`
        // anti-hop, and `[D68]` `InboundPolicyEngine` + `ApprovalQueueStore` (`Off`/`Ask`/`Auto`)
        // fail-closed for all cross-node dispatches (`dispatch_id` set), non-`OwnerDevice` peers,
        // project-scoped peers, any call targeting an `OwnerDevice`, and any explicit `Off`/`Ask`
        // restriction in `inbound-policy.json`. Unscoped `OwnerDevice` direct management of a
        // non-restricted `DevServer` (`epsilon --node <dev-server> swarm add`, ADR 0024) executes
        // directly after `mesh_authz`.
        if let crate::mesh_authz::RpcCallerContext::MeshPeer(mesh_peer) = caller {
            if self.is_draining() {
                return Err(crate::state::mesh_rpc_error(
                    epsilon_proto::MeshErrorKind::PolicyDenied,
                    "target daemon is draining and refusing new inbound remote dispatches",
                ));
            }
            if params.node.is_some() || params.node_selector.is_some() {
                return Err(crate::state::mesh_rpc_error(
                    epsilon_proto::MeshErrorKind::AuthDenied,
                    "remote mesh peer cannot chain multi-hop swarm.add forwarding (SEC-10)",
                ));
            }
            if self
                .requires_d68_remote_dispatch_gate(
                    mesh_peer,
                    params.dispatch_id.as_deref(),
                    &params.swarm_id,
                    params.project.as_ref(),
                )
                .await?
            {
                let resolved_model = match params.model {
                    Some(model_input) => {
                        let mut cfg = model_input.into_config();
                        apply_model_tool_overrides(
                            &mut cfg,
                            params.google_search,
                            params.url_context,
                            params.code_execution,
                            None,
                            params.persistent_mode,
                        )?;
                        validate_model_config_rpc(&cfg)?;
                        Some(cfg)
                    }
                    None => None,
                };
                return self
                    .handle_remote_rpc_swarm_add(
                        mesh_peer,
                        crate::mesh_dispatch::InboundRemoteSpawnParams {
                            swarm_id: params.swarm_id,
                            project: params.project,
                            dispatch_id: params.dispatch_id,
                            member_name: params.name,
                            brief: params.brief.unwrap_or_default(),
                            model: resolved_model,
                            workspace_mode: params.workspace_mode.unwrap_or(WorkspaceMode::Inherit),
                            start: params.start.unwrap_or(true),
                            git_bundle_b64: params.git_bundle_b64,
                            git_ref: params.git_ref,
                            dispatch_ttl_ms: params.dispatch_ttl_ms,
                        },
                    )
                    .await;
            }
        } else if params.git_bundle_b64.is_some() {
            return Err(RpcError::new(
                RpcError::INVALID_PARAMS,
                "'git_bundle_b64' is only accepted on remote /epsilon/rpc/1 swarm.add calls",
            ));
        }

        let swarm_arc = self.get_swarm(&params.swarm_id).await?;
        let target_project = self.swarm_owning_project(&params.swarm_id).await;
        let not_found_msg = format!("swarm '{}' not found", params.swarm_id);
        self.enforce_single_voice_and_project_boundary(
            &caller_kind,
            target_project.as_ref(),
            true,
            "swarm.spawn",
            Some(&not_found_msg),
        )
        .await?;

        let compute_provider = if let Some(ref raw_provider) = params.provider {
            let trimmed = raw_provider.trim();
            if trimmed.is_empty() {
                return Err(RpcError::new(
                    RpcError::INVALID_PARAMS,
                    "'provider' must not be empty",
                ));
            }
            if params.node.is_some() || params.node_selector.is_some() {
                return Err(RpcError::new(
                    RpcError::INVALID_PARAMS,
                    "cannot combine 'provider' with remote mesh 'node' or 'node_selector'",
                ));
            }
            if params.attachment == Some(epsilon_proto::AttachmentMode::MeshPeer) {
                return Err(RpcError::new(
                    RpcError::INVALID_PARAMS,
                    "attachment 'mesh_peer' is not yet supported in Phase 1; use 'remote_exec' or omit '--attachment'",
                ));
            }
            let resolved = self
                .compute_registry()
                .resolve_provider_name(Some(trimmed))
                .map_err(map_core_err)?;
            let caps = self
                .compute_registry()
                .capabilities(Some(&resolved))
                .await
                .map_err(map_core_err)?;
            if !caps.remote_exec || !caps.file_io {
                return Err(map_core_err(CoreError::InvalidState(format!(
                    "compute provider '{resolved}' cannot host a RemoteExec swarm worker: requires capabilities remote_exec=true and file_io=true (reported remote_exec={}, file_io={})",
                    caps.remote_exec, caps.file_io
                ))));
            }
            self.compute_registry()
                .ensure_reconciled_for_allocation()
                .await
                .map_err(map_core_err)?;
            let approve_budget = params.approve_budget.unwrap_or(false);
            let requested_instances = params.shards.unwrap_or(1);
            let budget = self.compute_registry().budget();
            if !budget.owner_approved && !approve_budget {
                return Err(map_core_err(CoreError::InvalidState(
                    "owner approval required for external compute spend ([D8]); set budget.owner_approved=true in compute.json or pass --approve-budget".to_owned(),
                )));
            }
            let projected_active = budget.active_instances.saturating_add(requested_instances);
            if projected_active > budget.max_instances {
                return Err(map_core_err(CoreError::InvalidState(format!(
                    "compute instance cap reached ({} active + {} requested > {} max)",
                    budget.active_instances, requested_instances, budget.max_instances
                ))));
            }
            Some((resolved, approve_budget))
        } else {
            None
        };

        // F2-C4: Authenticate `EPSILON_CALLER_TOKEN` / verified mesh CoS provenance server-side,
        // IGNORING any client-supplied `params.provenance`, and enforce `ScopeRecoveryBudgetState`
        // + `StructuralHopKey`!
        let _ignored_client_prov = params.provenance;
        let _ignored_parsed_token = params.caller_token;
        let agent_authored_prov = if let CallerKind::Agent(ref caller) = caller_kind {
            let trigger_id = format!("swarm-spawn:{}:{}", params.name, self.clock.now_ms());
            let target_actor = format!("member:{}", params.name);
            let spawn_count = params.shards.unwrap_or(1).max(1) as usize;
            Some(
                self.enforce_agent_spawn_provenance_and_budget_n(
                    caller,
                    &trigger_id,
                    &target_actor,
                    DEFAULT_MAX_WAKE_DEPTH,
                    false,
                    spawn_count,
                )
                .await?,
            )
        } else {
            None
        };

        let requester = params
            .requester
            .unwrap_or_else(|| epsilon_core::COORDINATOR_NAME.to_owned());
        let brief = params.brief.unwrap_or_default();
        let start = params.start.unwrap_or(true);
        let workspace_mode = params.workspace_mode.unwrap_or(WorkspaceMode::Inherit);
        let ephemeral = params.ephemeral.unwrap_or(false);
        let explicit_persistent = params.persistent_mode == Some(true)
            || matches!(
                &params.model,
                Some(ModelInput::Config(cfg)) if cfg.persistent_mode == Some(true)
            );
        if ephemeral && explicit_persistent {
            return Err(RpcError::new(
                RpcError::INVALID_PARAMS,
                "ephemeral and persistent_mode are mutually exclusive",
            ));
        }

        if params.node.is_some() || params.node_selector.is_some() {
            if ephemeral {
                return Err(RpcError::new(
                    RpcError::INVALID_PARAMS,
                    "ephemeral is not supported for remote swarm.add dispatch",
                ));
            }
            if params.workspace_dir.is_some() {
                return Err(RpcError::new(
                    RpcError::INVALID_PARAMS,
                    "workspace_dir is forbidden for remote swarm.add dispatch ([D68])",
                ));
            }
            if params.fork_from_member.is_some() {
                return Err(RpcError::new(
                    RpcError::INVALID_PARAMS,
                    "fork_from_member is not supported for remote swarm.add dispatch",
                ));
            }
            if params.shards.is_some() {
                return Err(RpcError::new(
                    RpcError::INVALID_PARAMS,
                    "shards is not supported for remote swarm.add dispatch",
                ));
            }
            let has_tool_override = params.google_search.is_some()
                || params.url_context.is_some()
                || params.code_execution.is_some()
                || params.persistent_mode.is_some();
            let resolved_model = match params.model {
                Some(model_input) => {
                    let mut cfg = model_input.into_config();
                    apply_model_tool_overrides(
                        &mut cfg,
                        params.google_search,
                        params.url_context,
                        params.code_execution,
                        None,
                        params.persistent_mode,
                    )?;
                    validate_model_config_rpc(&cfg)?;
                    Some(cfg)
                }
                None if has_tool_override => {
                    let swarm = swarm_arc.lock().await;
                    if let Some(req_member) = swarm.member(&requester) {
                        let mut cfg = req_member.model.clone();
                        apply_model_tool_overrides(
                            &mut cfg,
                            params.google_search,
                            params.url_context,
                            params.code_execution,
                            None,
                            params.persistent_mode,
                        )?;
                        validate_model_config_rpc(&cfg)?;
                        Some(cfg)
                    } else {
                        None
                    }
                }
                None => None,
            };
            return self
                .dispatch_remote_spawn(
                    &swarm_arc,
                    RemoteSpawnDispatchParams {
                        swarm_id: params.swarm_id,
                        requester,
                        member_name: params.name,
                        workspace_mode,
                        model: resolved_model,
                        brief,
                        start,
                        node: params.node,
                        node_selector: params.node_selector,
                        sync_git_bundle: params.sync_git_bundle.unwrap_or(false),
                        git_ref: params.git_ref,
                        dispatch_ttl_ms: params.dispatch_ttl_ms,
                        await_ack_ms: params.await_ack_ms,
                    },
                )
                .await;
        }

        let validated_workspace_dir = match params.workspace_dir {
            None => None,
            Some(raw_dir) => {
                if workspace_mode != WorkspaceMode::Inherit {
                    return Err(RpcError::new(
                        RpcError::INVALID_PARAMS,
                        "workspace_dir is only allowed with workspace_mode 'inherit'",
                    ));
                }
                let trimmed = raw_dir.trim();
                if trimmed.is_empty() {
                    return Err(RpcError::new(
                        RpcError::INVALID_PARAMS,
                        "workspace_dir must not be empty",
                    ));
                }
                let meta = tokio::fs::metadata(trimmed).await.map_err(|_| {
                    RpcError::new(
                        RpcError::INVALID_PARAMS,
                        format!("workspace_dir '{trimmed}' does not exist"),
                    )
                })?;
                if !meta.is_dir() {
                    return Err(RpcError::new(
                        RpcError::INVALID_PARAMS,
                        format!("workspace_dir '{trimmed}' is not a directory"),
                    ));
                }
                let resolved = tokio::fs::canonicalize(trimmed)
                    .await
                    .map(|p| p.to_string_lossy().into_owned())
                    .unwrap_or_else(|_| normalize_posix_path(trimmed));
                Some(resolved)
            }
        };

        let cached_content_override = match params.cached_content {
            None => None,
            Some(None) => Some(None),
            Some(Some(raw)) => Some(normalize_rpc_cached_content(Some(raw))?),
        };

        // When `--provider` is specified, validate target member names and provision ALL remote
        // sandboxes BEFORE mutating the swarm roster so a provider failure can NEVER persist an
        // unbound worker capable of falling back to host-local execution (`[D8]`).
        let mut pre_provisioned: BTreeMap<String, crate::compute_rpc::SandboxSessionBinding> =
            BTreeMap::new();
        if let Some((ref provider_name, approve_budget)) = compute_provider {
            let planned_names: Vec<String> = match params.shards {
                None => vec![params.name.clone()],
                Some(0) => {
                    return Err(RpcError::new(
                        RpcError::INVALID_PARAMS,
                        "shard count must be at least 1",
                    ));
                }
                Some(count) => (1..=count)
                    .map(|idx| format!("{}-{idx}", params.name))
                    .collect(),
            };
            {
                let swarm = swarm_arc.lock().await;
                let requester_member = swarm.member(&requester).ok_or_else(|| {
                    map_core_err(CoreError::NotFound(format!("swarm member '{requester}'")))
                })?;
                if requester_member.state == epsilon_proto::MemberState::Killed {
                    return Err(map_core_err(CoreError::InvalidState(format!(
                        "killed member '{requester}' cannot spawn workers"
                    ))));
                }
                for worker_name in &planned_names {
                    validate_id_slug("name", worker_name)?;
                    if swarm.member(worker_name).is_some() {
                        return Err(map_core_err(CoreError::InvalidState(format!(
                            "swarm member '{worker_name}' already exists"
                        ))));
                    }
                }
                if let Some(ref src_name) = params.fork_from_member
                    && swarm.member(src_name).is_none()
                {
                    return Err(map_core_err(CoreError::NotFound(format!(
                        "fork source member '{src_name}'"
                    ))));
                }
                if let Some(ref model_input) = params.model {
                    let cfg = model_input.clone().into_config();
                    self.ensure_provider_configured_for_model(&cfg)?;
                } else {
                    self.ensure_provider_configured_for_model(&requester_member.model)?;
                }
            }

            for worker_name in planned_names {
                let raw_sbx_name = format!("{}-{}", params.swarm_id, worker_name)
                    .to_ascii_lowercase()
                    .chars()
                    .map(|c| {
                        if c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-' || c == '_' {
                            c
                        } else {
                            '-'
                        }
                    })
                    .take(63)
                    .collect::<String>();
                let sbx_name = if raw_sbx_name
                    .as_bytes()
                    .first()
                    .is_some_and(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
                {
                    raw_sbx_name
                } else {
                    format!("s{raw_sbx_name}").chars().take(63).collect()
                };
                let spec = epsilon_proto::SandboxSpec {
                    name: sbx_name,
                    provider: provider_name.clone(),
                    profile: params.profile.clone(),
                    image: None,
                    workdir: None,
                    attachment: params.attachment,
                    ttl_secs: None,
                    idle_timeout_secs: None,
                    env: BTreeMap::new(),
                    provider_options: Value::Null,
                    estimated_cost_cents: 0,
                };
                let step = async {
                    let handle = self
                        .compute_registry()
                        .provision(spec, approve_budget)
                        .await?;
                    self.build_sandbox_binding(handle)
                }
                .await;
                match step {
                    Ok(binding) => {
                        pre_provisioned.insert(worker_name, binding);
                    }
                    Err(err) => {
                        // Best-effort cleanup of any earlier shards provisioned in this call;
                        // swarm roster has NOT been mutated. Any uncertain allocation remains
                        // conservatively counted in the budget and surfaced in `--orphans`.
                        for (_, prev) in pre_provisioned {
                            let _ = self
                                .compute_registry()
                                .destroy(Some(&prev.handle.provider), &prev.handle.id, true)
                                .await;
                        }
                        return Err(map_core_err(err));
                    }
                }
            }
        }

        let add_result: Result<_, RpcError> = async {
            let mut swarm = swarm_arc.lock().await;
            let _workspace_dir_guard = validated_workspace_dir
                .as_ref()
                .map(|dir| self.activate_swarm_workspace_override(&params.swarm_id, dir.clone()));
            let has_tool_override = params.google_search.is_some()
                || params.url_context.is_some()
                || params.code_execution.is_some()
                || params.persistent_mode.is_some();
            let resolved_model = match params.model {
                Some(model_input) => {
                    let mut cfg = model_input.into_config();
                    apply_model_tool_overrides(
                        &mut cfg,
                        params.google_search,
                        params.url_context,
                        params.code_execution,
                        None,
                        params.persistent_mode,
                    )?;
                    validate_model_config_rpc(&cfg)?;
                    Some(cfg)
                }
                None if has_tool_override => {
                    if let Some(req_member) = swarm.member(&requester) {
                        let mut cfg = req_member.model.clone();
                        apply_model_tool_overrides(
                            &mut cfg,
                            params.google_search,
                            params.url_context,
                            params.code_execution,
                            None,
                            params.persistent_mode,
                        )?;
                        validate_model_config_rpc(&cfg)?;
                        Some(cfg)
                    } else {
                        None
                    }
                }
                None => None,
            };
            if let Some(ref cfg) = resolved_model {
                self.ensure_provider_configured_for_model(cfg)?;
            } else if let Some(req_member) = swarm.member(&requester) {
                self.ensure_provider_configured_for_model(&req_member.model)?;
            }
            let members = swarm
                .add_worker_with_cache_override(
                    AddWorkerRequest {
                        requester,
                        name: params.name,
                        workspace_mode,
                        fork_from_member: params.fork_from_member,
                        model: resolved_model,
                        shards: params.shards,
                        brief: brief.clone(),
                        ephemeral,
                    },
                    cached_content_override,
                    start,
                )
                .await
                .map_err(map_core_err)?;
            let mut guards = Vec::new();
            let paths: Vec<(String, SessionId, String, String)> = members
                .iter()
                .map(|m| {
                    if start && !brief.trim().is_empty() {
                        guards.push(self.begin_session_wakeup(&m.session_id));
                    }
                    (
                        m.name.clone(),
                        m.session_id.clone(),
                        m.workspace_path.clone(),
                        swarm.member_session_path(&m.name),
                    )
                })
                .collect();
            Ok((members, paths, guards))
        }
        .await;

        let (spawned, session_paths, mut wakeup_guards) = match add_result {
            Ok(ok) => ok,
            Err(err) => {
                for (_, prev) in pre_provisioned {
                    let _ = self
                        .compute_registry()
                        .destroy(Some(&prev.handle.provider), &prev.handle.id, true)
                        .await;
                }
                return Err(err);
            }
        };

        // Phase 1: Seed and bind every pre-provisioned compute sandbox BEFORE loading sessions or
        // enqueueing initial turns. On ANY seeding or binding failure, roll back completely:
        // destroy the current + remaining pre-provisioned sandboxes, unbind and destroy every
        // earlier shard's bound sandbox, and roll back ALL newly added workers from `SwarmManager`
        // so zero orphan workers or leaked compute budget slots remain (`BOX-08`, `WS-02`).
        let mut bound_so_far: Vec<(SessionId, epsilon_proto::SandboxHandle)> = Vec::new();
        for (name, session_id, workspace_path, _session_path) in &session_paths {
            if let Some(binding) = pre_provisioned.remove(name) {
                // Seed host-local sandboxes from the worker's assigned checkout (`BOX-08`, `PR-06`)
                // so `RemoteExec` bash sees the assigned `inherit` or `worktree` checkout while
                // keeping sandbox path containment (`PR-08`) intact.
                if binding.handle.metadata.get("backend").map(String::as_str) == Some("local")
                    && let Err(err) = epsilon_compute::seed_local_sandbox_workspace(
                        std::path::Path::new(workspace_path),
                        std::path::Path::new(&binding.handle.workspace_path),
                    )
                    .await
                {
                    let _ = self
                        .compute_registry()
                        .destroy(Some(&binding.handle.provider), &binding.handle.id, true)
                        .await;
                    self.rollback_failed_swarm_add_sandboxes(
                        &swarm_arc,
                        &spawned,
                        wakeup_guards,
                        pre_provisioned,
                        bound_so_far,
                    )
                    .await;
                    return Err(map_core_err(err));
                }
                let handle = binding.handle.clone();
                if let Err(err) = self.bind_session_sandbox(session_id.clone(), binding) {
                    let _ = self
                        .compute_registry()
                        .destroy(Some(&handle.provider), &handle.id, true)
                        .await;
                    self.rollback_failed_swarm_add_sandboxes(
                        &swarm_arc,
                        &spawned,
                        wakeup_guards,
                        pre_provisioned,
                        bound_so_far,
                    )
                    .await;
                    return Err(map_core_err(err));
                }
                bound_so_far.push((session_id.clone(), handle));
            }
        }
        let provisioned_sandboxes: Vec<epsilon_proto::SandboxHandle> =
            bound_so_far.into_iter().map(|(_, h)| h).collect();

        // Phase 2: All sandboxes are seeded and bound; now load member sessions and enqueue work.
        for (name, _session_id, workspace_path, session_path) in session_paths {
            let record = self
                .load_swarm_member_session(&params.swarm_id, &name, &workspace_path, &session_path)
                .await
                .map_err(map_core_err)?;
            if let Some(ref prov) = agent_authored_prov {
                self.register_and_persist_session_provenance(
                    record.session_id.clone(),
                    prov.clone(),
                )
                .await;
                let mut scopes = self.scope_store.lock().await;
                scopes.set_agent_provenance(format!("{}/{}", params.swarm_id, name), prov.clone());
            }
            if start && !brief.trim().is_empty() {
                let guard = wakeup_guards
                    .iter()
                    .position(|g| g.session_id == record.session_id)
                    .map(|idx| wakeup_guards.remove(idx));
                self.enqueue_session_work_with_wakeup(
                    record,
                    PendingSessionWork::RunExistingHead {
                        expected_head_id: None,
                    },
                    false,
                    guard,
                );
            }
        }
        drop(wakeup_guards);

        self.flush_swarm_events(&params.swarm_id).await;
        self.notify_swarm_activity(&params.swarm_id).await;
        self.sync_swarm_stall_status(&params.swarm_id).await;
        let _ = self.sync_agent_tree_snapshot().await;
        let mut response = json!({ "members": spawned });
        if !provisioned_sandboxes.is_empty() {
            response["sandboxes"] =
                serde_json::to_value(&provisioned_sandboxes).unwrap_or(Value::Null);
        }
        if let Some(prov) = agent_authored_prov {
            response["provenance"] = serde_json::to_value(prov).unwrap_or(Value::Null);
        }
        Ok(response)
    }

    /// Execute the single-lease Bracha-Toueg WFG sweep on `scope_id` strictly on the Scope's
    /// single `ActiveWriterLease` holder AFTER `SyncPendingHold` clears (`#7 §2.2`, `F2-C6`).
    ///
    /// `[D35]`-safe: NEVER kills processes or touches worktrees; ONLY disarms victim barrier
    /// subscriptions (`DisarmReason::DeadlockBroken`) and wakes victims via replicated
    /// `SessionAppend(wake_op_id)`.
    pub async fn run_scope_wfg_sweep(
        self: &Arc<Self>,
        scope_id: &ScopeId,
        authority: &LeaseAuthority,
        sync_pending_hold_cleared: bool,
    ) -> CoreResult<Vec<RequirementVictimDecision>> {
        let mut all_nodes = BTreeSet::new();
        let mut wait_reqs = BTreeMap::new();
        let mut sub_to_session: BTreeMap<String, SessionId> = BTreeMap::new();

        for barrier in self.active_barriers_snapshot().values() {
            if &barrier.scope_id != scope_id || !barrier.status.is_armed() {
                continue;
            }
            let node = WfgNode::agent(
                barrier.scope_id.clone(),
                barrier
                    .owner_member
                    .clone()
                    .unwrap_or_else(|| barrier.owner_session_id.as_str().to_owned()),
            );
            let req = crate::agent_rpc::build_wait_requirement(
                &barrier.scope_id,
                &barrier.subscription_id,
                barrier.wait_rank,
                barrier.armed_lamport_ts,
                &barrier.predicate,
                &barrier.latches,
                &barrier.human_card_ids,
            );
            all_nodes.insert(node.clone());
            for t in &req.pending_targets {
                all_nodes.insert(t.clone());
            }
            sub_to_session.insert(
                barrier.subscription_id.clone(),
                barrier.owner_session_id.clone(),
            );
            wait_reqs.insert(node, req);
        }

        let decisions = sweep_deadlocks_until_free(
            &all_nodes,
            &mut wait_reqs,
            authority,
            sync_pending_hold_cleared,
        )
        .map_err(|err| CoreError::InvalidState(err.to_string()))?;

        for decision in &decisions {
            self.disarm_barrier(&decision.subscription_id, DisarmReason::DeadlockBroken);
            if let Some(target_sid) = sub_to_session.get(&decision.subscription_id) {
                let mut metadata = BTreeMap::new();
                metadata.insert("dedup_key".to_owned(), decision.dedup_key.clone());
                metadata.insert(
                    "subscription_id".to_owned(),
                    decision.subscription_id.clone(),
                );
                metadata.insert("op_id".to_owned(), decision.op_id.clone());
                let wake_op_id = format!("wake:deadlock:{}", decision.dedup_key);
                let _ = self
                    .commit_and_dispatch_replicated_wake(
                        target_sid,
                        &wake_op_id,
                        SystemNoticeKind::StallCheck,
                        "daemon:wfg",
                        format!(
                            "DeadlockBroken: disarmed subscription '{}' to break cycle across {} node(s) ([D35] worktrees untouched).",
                            decision.subscription_id,
                            decision.deadlocked_nodes.len()
                        ),
                        metadata,
                        true,
                    )
                    .await;
            }
        }
        Ok(decisions)
    }

    pub(crate) async fn rpc_swarm_model(
        self: &Arc<Self>,
        mut params: Value,
    ) -> Result<Value, RpcError> {
        let caller = self.extract_caller_kind_from_params(&mut params)?;
        let params: SwarmModelParams = parse_params(params)?;
        validate_id_slug("swarm_id", params.swarm_id.as_str())?;
        let _ = self.get_swarm(&params.swarm_id).await?;
        let target_project = self.swarm_owning_project(&params.swarm_id).await;
        let not_found_msg = format!("swarm '{}' not found", params.swarm_id);
        self.enforce_single_voice_and_project_boundary(
            &caller,
            target_project.as_ref(),
            true,
            "swarm.model",
            Some(&not_found_msg),
        )
        .await?;
        if params.model.is_none()
            && params.google_search.is_none()
            && params.url_context.is_none()
            && params.code_execution.is_none()
            && params.cached_content.is_none()
            && params.persistent_mode.is_none()
        {
            return Err(RpcError::new(
                RpcError::INVALID_PARAMS,
                "swarm.model requires 'model' or at least one tool / cached_content / persistent_mode field",
            ));
        }

        let swarm_arc = self.get_swarm(&params.swarm_id).await?;
        let requester = params
            .requester
            .unwrap_or_else(|| epsilon_core::COORDINATOR_NAME.to_owned());

        let SwarmModelParams {
            swarm_id,
            member,
            model: model_input,
            google_search,
            url_context,
            code_execution,
            cached_content,
            persistent_mode,
            ..
        } = params;

        // Resolve target member's session_id so we can serialize cleanly with any loaded AgentLoop
        // and write exactly ONE canonical `ModelChange` entry to JSONL without sibling forks.
        let target_session_id = {
            let swarm = swarm_arc.lock().await;
            swarm.member(&member).map(|m| m.session_id.clone())
        };

        let existing_record = match target_session_id {
            Some(ref sid) => {
                if let Some(rec) = self.sessions.lock().await.get(sid).cloned() {
                    Some(rec)
                } else {
                    // Hold only the target session's per-session load mutex (under a shared read
                    // barrier) so no concurrent RPC can cold-load this session while
                    // `SwarmManager::set_member_model` updates its JSONL on disk, without blocking
                    // unrelated session loads across the daemon.
                    let _barrier_guard = self.session_load_lock.read().await;
                    let per_session_lock = self.per_session_load_lock(sid);
                    let _load_guard = per_session_lock.lock().await;
                    if let Some(rec) = self.sessions.lock().await.get(sid).cloned() {
                        Some(rec)
                    } else {
                        let updated = {
                            let mut swarm = swarm_arc.lock().await;
                            let current = swarm
                                .member(&member)
                                .ok_or_else(|| {
                                    map_core_err(CoreError::NotFound(format!(
                                        "swarm member '{member}'"
                                    )))
                                })?
                                .model
                                .clone();
                            let next = resolve_updated_model_config(
                                &current,
                                model_input,
                                google_search,
                                url_context,
                                code_execution,
                                cached_content,
                                persistent_mode,
                            )?;
                            self.ensure_provider_configured_for_model(&next)?;
                            swarm
                                .set_member_model(&requester, &member, next)
                                .await
                                .map_err(map_core_err)?
                        };
                        drop(_load_guard);
                        self.flush_swarm_events(&swarm_id).await;
                        return Ok(json!({ "member": updated }));
                    }
                }
            }
            None => {
                // Unknown member: fail closed with canonical NotFound error.
                return Err(map_core_err(CoreError::NotFound(format!(
                    "swarm member '{member}'"
                ))));
            }
        };

        let record = existing_record.expect("resolved existing session record");
        // Fail closed when the target worker is currently executing a turn (preventing
        // self-referential deadlocks when a worker's own `bash` child runs `epsilon swarm model`
        // on itself), and acquire `record.agent` BEFORE `swarm_arc` (consistent lock hierarchy).
        let mut agent = self.try_acquire_idle_agent(&record, "update swarm member model")?;
        let updated = {
            let mut swarm = swarm_arc.lock().await;
            let current = swarm
                .member(&member)
                .ok_or_else(|| {
                    map_core_err(CoreError::NotFound(format!("swarm member '{member}'")))
                })?
                .model
                .clone();
            let next = resolve_updated_model_config(
                &current,
                model_input,
                google_search,
                url_context,
                code_execution,
                cached_content,
                persistent_mode,
            )?;
            self.ensure_provider_configured_for_model(&next)?;
            swarm
                .set_member_model(&requester, &member, next)
                .await
                .map_err(map_core_err)?
        };

        // Reload the `AgentLoop` cleanly from disk so in-memory `tree` and `model_config` match
        // `roster.json` and the single `ModelChange` written by `SwarmManager::set_member_model`.
        let mut reloaded = AgentLoop::load(self.agent_deps(), agent.config().clone())
            .await
            .map_err(map_core_err)?;
        reloaded.set_event_sink(Some(record.event_tx.clone()));
        let new_summary = build_summary_from_agent(&reloaded);
        let new_head_entry = reloaded
            .tree()
            .head_id()
            .and_then(|id| reloaded.tree().get(id))
            .cloned();
        {
            let _dispatch = record
                .dispatch
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            record.set_control(reloaded.control_handle());
        }
        *agent = reloaded;
        self.flush_session_events(&record).await;
        {
            let mut snap = record
                .snapshot
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            snap.summary = new_summary;
        }
        if let Some(entry) = new_head_entry {
            self.events.publish(
                EventScope::Session(updated.session_id.clone()),
                DaemonEvent::SessionEntryAppended {
                    session_id: updated.session_id.clone(),
                    entry,
                },
            );
        }
        drop(agent);

        self.flush_swarm_events(&swarm_id).await;
        let _ = self.sync_agent_tree_snapshot().await;
        Ok(json!({ "member": updated }))
    }

    pub(crate) async fn rpc_swarm_kill(
        self: &Arc<Self>,
        rpc_caller: &crate::mesh_authz::RpcCallerContext,
        mut params: Value,
    ) -> Result<Value, RpcError> {
        let caller = self.extract_caller_kind_from_params(&mut params)?;
        let params: SwarmKillParams = parse_params(params)?;
        validate_id_slug("swarm_id", params.swarm_id.as_str())?;

        // Inbound remote `/epsilon/rpc/1` `swarm.kill` ALWAYS enforces `daemon.drain`, `SEC-10`
        // anti-hop, and `[D68]` `InboundPolicyEngine` + `ApprovalQueueStore` fail-closed (exact
        // same predicate as `swarm.add`).
        if let crate::mesh_authz::RpcCallerContext::MeshPeer(mesh_peer) = rpc_caller {
            if self.is_draining() {
                return Err(crate::state::mesh_rpc_error(
                    epsilon_proto::MeshErrorKind::PolicyDenied,
                    "target daemon is draining and refusing new inbound remote dispatches",
                ));
            }
            if self
                .requires_d68_remote_dispatch_gate(
                    mesh_peer,
                    params.dispatch_id.as_deref(),
                    &params.swarm_id,
                    params.project.as_ref(),
                )
                .await?
            {
                return self
                    .handle_remote_rpc_swarm_kill(
                        mesh_peer,
                        crate::mesh_dispatch::InboundRemoteKillParams {
                            swarm_id: params.swarm_id,
                            project: params.project,
                            dispatch_id: params.dispatch_id,
                            member_name: params.member,
                            force: params.force.unwrap_or(false),
                            recursive: params.recursive.unwrap_or(false),
                            dispatch_ttl_ms: params.dispatch_ttl_ms,
                        },
                    )
                    .await;
            }
        }

        let swarm_arc = self.get_swarm(&params.swarm_id).await?;
        let target_project = self.swarm_owning_project(&params.swarm_id).await;
        let not_found_msg = format!("swarm '{}' not found", params.swarm_id);
        self.enforce_single_voice_and_project_boundary(
            &caller,
            target_project.as_ref(),
            true,
            "swarm.kill",
            Some(&not_found_msg),
        )
        .await?;
        let requester = params
            .requester
            .unwrap_or_else(|| epsilon_core::COORDINATOR_NAME.to_owned());
        let force = params.force.unwrap_or(false);
        let recursive = params.recursive.unwrap_or(false);
        let salvage = params.salvage.unwrap_or(false);

        // Route remote proxy member kills over `/epsilon/rpc/1` before touching local workspaces.
        let remote_host_peer = {
            let swarm = swarm_arc.lock().await;
            swarm
                .member(&params.member)
                .and_then(|m| m.host_peer.clone())
        };
        if let Some(target_peer) = remote_host_peer {
            if matches!(rpc_caller, crate::mesh_authz::RpcCallerContext::MeshPeer(_)) {
                return Err(crate::state::mesh_rpc_error(
                    epsilon_proto::MeshErrorKind::AuthDenied,
                    "remote mesh peer cannot chain multi-hop swarm.kill forwarding (SEC-10)",
                ));
            }
            if salvage {
                return Err(map_core_err(CoreError::InvalidState(
                    "remote swarm.kill does not yet support salvage=true; salvage directly on the host node before killing".to_owned(),
                )));
            }
            {
                let swarm = swarm_arc.lock().await;
                if params.member == epsilon_core::COORDINATOR_NAME {
                    return Err(map_core_err(CoreError::InvalidState(
                        "cannot kill the swarm coordinator".to_owned(),
                    )));
                }
                let req_member = swarm.member(&requester).ok_or_else(|| {
                    map_core_err(CoreError::NotFound(format!("swarm member '{requester}'")))
                })?;
                if req_member.state == MemberState::Killed {
                    return Err(map_core_err(CoreError::InvalidState(format!(
                        "killed member '{requester}' cannot kill other workers"
                    ))));
                }
                let target_member = swarm.member(&params.member).ok_or_else(|| {
                    map_core_err(CoreError::NotFound(format!(
                        "swarm member '{}'",
                        params.member
                    )))
                })?;
                if target_member.state == MemberState::Killed {
                    return Err(map_core_err(CoreError::InvalidState(format!(
                        "swarm member '{}' is already killed",
                        params.member
                    ))));
                }
                if requester != epsilon_core::COORDINATOR_NAME
                    && target_member.spawned_by.as_deref() != Some(requester.as_str())
                {
                    return Err(map_core_err(CoreError::InvalidState(format!(
                        "worker '{requester}' may only kill helpers it added (not '{}')",
                        params.member
                    ))));
                }
            }
            return self
                .dispatch_remote_kill(
                    &swarm_arc,
                    RemoteKillDispatchParams {
                        swarm_id: params.swarm_id,
                        requester,
                        member_name: params.member,
                        target_peer,
                        force,
                        recursive,
                        dispatch_ttl_ms: params.dispatch_ttl_ms,
                        await_ack_ms: params.await_ack_ms,
                    },
                )
                .await;
        }

        if recursive {
            return self
                .rpc_swarm_kill_recursive(
                    &params.swarm_id,
                    &swarm_arc,
                    &requester,
                    &params.member,
                    force,
                    salvage,
                )
                .await;
        }

        // 1. Validate member existence, non-coordinator, non-killed, and helper ownership BEFORE
        //    disturbing any running turn or workspace.
        let (target_session_id, isolated_handle, extra_merged_refs) = {
            let swarm = swarm_arc.lock().await;
            if params.member == epsilon_core::COORDINATOR_NAME {
                return Err(map_core_err(CoreError::InvalidState(
                    "cannot kill the swarm coordinator".to_owned(),
                )));
            }
            let req_member = swarm.member(&requester).ok_or_else(|| {
                map_core_err(CoreError::NotFound(format!("swarm member '{requester}'")))
            })?;
            if req_member.state == MemberState::Killed {
                return Err(map_core_err(CoreError::InvalidState(format!(
                    "killed member '{requester}' cannot kill other workers"
                ))));
            }
            let target_member = swarm.member(&params.member).ok_or_else(|| {
                map_core_err(CoreError::NotFound(format!(
                    "swarm member '{}'",
                    params.member
                )))
            })?;
            if target_member.state == MemberState::Killed {
                return Err(map_core_err(CoreError::InvalidState(format!(
                    "swarm member '{}' is already killed",
                    params.member
                ))));
            }
            if requester != epsilon_core::COORDINATOR_NAME
                && target_member.spawned_by.as_deref() != Some(requester.as_str())
            {
                return Err(map_core_err(CoreError::InvalidState(format!(
                    "worker '{requester}' may only kill helpers it added (not '{}')",
                    params.member
                ))));
            }
            let handle = if target_member.workspace_mode != WorkspaceMode::Inherit {
                Some(
                    swarm
                        .workspace_handle(&params.member)
                        .cloned()
                        .unwrap_or_else(|| WorkspaceHandle {
                            name: params.member.clone(),
                            path: target_member.workspace_path.clone(),
                            branch: target_member.branch.clone(),
                            mode: target_member.workspace_mode,
                            backend: self.workspace.name().to_owned(),
                        }),
                )
            } else {
                None
            };
            let extra_refs = swarm.parent_merged_refs(&params.member);
            (target_member.session_id.clone(), handle, extra_refs)
        };

        // 2. Fast-fail on an already-dirty worktree when `!force` so uncommitted changes and any
        //    live worker session remain completely untouched (`PR-09`). When `salvage == true`
        //    with `!force`, uncommitted working-tree files will be salvaged after stopping the
        //    worker, but unmerged commits still fail closed (`[D35]`) because `salvage()` captures
        //    working-tree diffs/files rather than unmerged branch commits.
        if !force && let Some(ref handle) = isolated_handle {
            let dirty = self
                .workspace
                .is_dirty_with_merged_refs(handle, &extra_merged_refs)
                .await
                .map_err(map_core_err)?;
            if !salvage && dirty.has_uncommitted_work() {
                return Err(map_core_err(CoreError::DirtyWorkspace {
                    path: handle.path.clone(),
                    reason: format!(
                        "{} uncommitted file(s), {} unmerged commit(s)",
                        dirty.uncommitted_files.len(),
                        dirty.unmerged_commits
                    ),
                }));
            }
            if salvage && dirty.unmerged_commits > 0 {
                return Err(map_core_err(CoreError::DirtyWorkspace {
                    path: handle.path.clone(),
                    reason: format!(
                        "{} uncommitted file(s), {} unmerged commit(s); salvage preserves uncommitted files/patches only (merge commits first or pass force=true with salvage=true)",
                        dirty.uncommitted_files.len(),
                        dirty.unmerged_commits
                    ),
                }));
            }
        }
        // Fast-fail on an already-dirty bound compute sandbox when `!force && !salvage` so
        // uncommitted changes and any live worker session/tasks remain completely untouched.
        if !force && !salvage {
            self.prepare_session_sandbox_for_kill(&target_session_id, false, false)
                .await
                .map_err(map_core_err)?;
        }

        // 3. Stop the worker cleanly BEFORE salvaging or removing its worktree: pause new
        //    dispatch, cancel any running foreground turn/bash, wait with a bounded timeout for
        //    `record.agent` lock to prove the turn stopped, and kill all running background bash
        //    tasks owned by this session.
        let existing_record = self.sessions.lock().await.get(&target_session_id).cloned();
        let cancel_reason = format!("worker '{}' killed", params.member);
        if let Some(ref record) = existing_record {
            {
                let mut dispatch = record
                    .dispatch
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner());
                dispatch.terminating = true;
                if dispatch.in_turn || dispatch.in_compact {
                    record.control().request_cancel(Some(cancel_reason.clone()));
                    dispatch.pending_cancel_reason = Some(cancel_reason.clone());
                }
            }
            record.cancel_notify.notify_waiters();
        }
        let _ = self.cancel_session_foreground(&target_session_id).await;

        let agent_guard = if let Some(ref record) = existing_record {
            match tokio::time::timeout(SWARM_KILL_AGENT_LOCK_TIMEOUT, record.agent.lock()).await {
                Ok(guard) => Some(guard),
                Err(_) => {
                    self.kill_session_running_tasks(&target_session_id).await;
                    let resume = Self::prepare_rollback_single_record(record, self.is_draining());
                    if let Some(rec) = resume {
                        self.spawn_session_driver(rec);
                    }
                    self.drain_notify.notify_waiters();
                    return Err(RpcError::new(
                        error_codes::INVALID_STATE,
                        format!(
                            "timed out after {}ms waiting for worker '{}' (session '{}') to stop after cancellation; worktree was preserved untouched",
                            SWARM_KILL_AGENT_LOCK_TIMEOUT.as_millis(),
                            params.member,
                            target_session_id
                        ),
                    ));
                }
            }
        } else {
            None
        };

        self.kill_session_running_tasks(&target_session_id).await;
        self.drain_notify.notify_waiters();

        // 3.5. When `salvage == true`, capture dirty working-tree files/patches via
        //      `WorkspaceBackend::salvage()` BEFORE removing the worktree (`[D35]`/`PR-09`).
        //      Fail closed if salvage fails so uncommitted work is NEVER destroyed.
        let mut salvage_report: Option<SalvageReport> = None;
        let mut effective_force = force;
        if salvage && let Some(ref handle) = isolated_handle {
            let dirty_res = self
                .workspace
                .is_dirty_with_merged_refs(handle, &extra_merged_refs)
                .await;
            let dirty = match dirty_res {
                Ok(d) => d,
                Err(err) => {
                    let resume = existing_record
                        .as_ref()
                        .and_then(|r| Self::prepare_rollback_single_record(r, self.is_draining()));
                    drop(agent_guard);
                    if let Some(rec) = resume {
                        self.spawn_session_driver(rec);
                    }
                    return Err(map_core_err(err));
                }
            };
            if !force && dirty.unmerged_commits > 0 {
                let resume = existing_record
                    .as_ref()
                    .and_then(|r| Self::prepare_rollback_single_record(r, self.is_draining()));
                drop(agent_guard);
                if let Some(rec) = resume {
                    self.spawn_session_driver(rec);
                }
                return Err(map_core_err(CoreError::DirtyWorkspace {
                    path: handle.path.clone(),
                    reason: format!(
                        "{} uncommitted file(s), {} unmerged commit(s); salvage preserves uncommitted files/patches only (merge commits first or pass force=true with salvage=true)",
                        dirty.uncommitted_files.len(),
                        dirty.unmerged_commits
                    ),
                }));
            }
            if dirty.has_uncommitted_work() {
                match self.workspace.salvage(handle).await {
                    Ok(report) => {
                        salvage_report = Some(report);
                        effective_force = true;
                    }
                    Err(err) => {
                        let resume = existing_record.as_ref().and_then(|r| {
                            Self::prepare_rollback_single_record(r, self.is_draining())
                        });
                        drop(agent_guard);
                        if let Some(rec) = resume {
                            self.spawn_session_driver(rec);
                        }
                        return Err(map_core_err(err));
                    }
                }
            }
        }

        // 3.6. If this worker is bound to a compute sandbox, inspect dirty state and (when
        //      `salvage == true`) durably persist the salvage archive (`0600`) BEFORE mutating
        //      the swarm roster or destroying the sandbox (`PR-09`, `[D35]`). Fails closed on
        //      dirty state (`!force && !salvage`) or any provider/validation/disk error.
        let sandbox_salvage = match self
            .prepare_session_sandbox_for_kill(&target_session_id, force, salvage)
            .await
        {
            Ok(rec) => rec,
            Err(err) => {
                let resume = existing_record
                    .as_ref()
                    .and_then(|r| Self::prepare_rollback_single_record(r, self.is_draining()));
                drop(agent_guard);
                if let Some(rec) = resume {
                    self.spawn_session_driver(rec);
                }
                return Err(map_core_err(err));
            }
        };

        // 4. Execute `SwarmManager::kill_worker` (re-checking `is_dirty` unless `effective_force`
        //    and removing the worktree safely now that no process in this worker is running and
        //    any requested salvage has completed). Pre-suppress any requester `swarm wait` tasks
        //    obsoleted by this kill BEFORE `MemberStateChanged(Killed)` is emitted so no stale
        //    `TaskCompleted` wakeup can race in.
        let killed_set: BTreeSet<String> = [params.member.clone()].into_iter().collect();
        let (kill_result, requester_session_id, pre_suppressed, post_kill_states) = {
            let mut swarm = swarm_arc.lock().await;
            let req_sid = swarm.member(&requester).map(|m| m.session_id.clone());
            let predicted_states = Self::predicted_post_kill_roster_states(&swarm, &killed_set);
            let pre_suppressed = match req_sid.as_ref() {
                Some(sid) => {
                    self.pre_suppress_obsoleted_swarm_wait_tasks(
                        &params.swarm_id,
                        sid,
                        &killed_set,
                        &predicted_states,
                    )
                    .await
                }
                None => Vec::new(),
            };
            let res = swarm
                .kill_worker(&requester, &params.member, effective_force)
                .await;
            let actual_states = if res.is_ok() {
                Self::roster_member_states(&swarm)
            } else {
                BTreeMap::new()
            };
            (res, req_sid, pre_suppressed, actual_states)
        };

        let killed = match kill_result {
            Ok(killed) => killed,
            Err(err) => {
                // Kill was refused (e.g. worker dirtied the worktree right before stopping):
                // rollback pre-suppressed wait tasks and restore session dispatch cleanly so the
                // worker is NOT marked permanently dead.
                self.rollback_suppressed_swarm_wait_tasks(&pre_suppressed);
                let resume = existing_record
                    .as_ref()
                    .and_then(|r| Self::prepare_rollback_single_record(r, self.is_draining()));
                drop(agent_guard);
                if let Some(rec) = resume {
                    self.spawn_session_driver(rec);
                }
                return Err(map_core_err(err));
            }
        };

        // 5. Permanently mark this session killed so no late task-exit, scheduler trigger, or
        //    prompt can ever revive the dead worker.
        self.mark_session_killed(&killed.session_id);
        if let Some(ref record) = existing_record {
            let (drained_inbox, drained_waiters) = {
                let mut dispatch = record
                    .dispatch
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner());
                dispatch.killed = true;
                dispatch.terminating = false;
                (
                    std::mem::take(&mut dispatch.inbox),
                    std::mem::take(&mut dispatch.control_waiters),
                )
            };
            for item in drained_inbox {
                fail_pending_work(item, CoreError::InvalidState(cancel_reason.clone()));
            }
            for tx in drained_waiters {
                let _ = tx.send(Err(CoreError::InvalidState(cancel_reason.clone())));
            }
        }
        drop(agent_guard);
        self.teardown_session_sandbox(&killed.session_id, force || sandbox_salvage.is_some())
            .await;
        self.cleanup_session_tmp(&killed.session_id);

        if let Some(req_sid) = requester_session_id.as_ref() {
            self.finalize_obsoleted_swarm_wait_tasks(
                &params.swarm_id,
                req_sid,
                &killed_set,
                &post_kill_states,
                &pre_suppressed,
            )
            .await;
        }

        self.finalize_killed_members_teardown(
            &params.swarm_id,
            &swarm_arc,
            std::slice::from_ref(&killed),
        )
        .await;

        self.flush_swarm_events(&params.swarm_id).await;
        self.notify_swarm_activity(&params.swarm_id).await;
        self.sync_swarm_stall_status(&params.swarm_id).await;
        let _ = self.sync_agent_tree_snapshot().await;
        let mut out = json!({ "member": killed });
        if let Some(report) = salvage_report
            && let Some(obj) = out.as_object_mut()
        {
            obj.insert("salvage_report".to_owned(), json!(report));
        }
        if let Some(sbx_salvage) = sandbox_salvage
            && let Some(obj) = out.as_object_mut()
        {
            obj.insert("sandbox_salvage".to_owned(), json!(sbx_salvage));
        }
        Ok(out)
    }

    pub(super) async fn rollback_failed_swarm_add_sandboxes(
        &self,
        swarm_arc: &Arc<AsyncMutex<SwarmManager>>,
        spawned: &[epsilon_proto::SwarmMember],
        wakeup_guards: Vec<WakeupGuard>,
        pre_provisioned: BTreeMap<String, crate::compute_rpc::SandboxSessionBinding>,
        bound_so_far: Vec<(SessionId, epsilon_proto::SandboxHandle)>,
    ) {
        for (_, rem) in pre_provisioned {
            let _ = self
                .compute_registry()
                .destroy(Some(&rem.handle.provider), &rem.handle.id, true)
                .await;
        }
        for (sid, handle) in bound_so_far.into_iter().rev() {
            let _ = self.unbind_session_sandbox(&sid);
            let _ = self
                .compute_registry()
                .destroy(Some(&handle.provider), &handle.id, true)
                .await;
        }
        let names: Vec<String> = spawned.iter().map(|m| m.name.clone()).collect();
        {
            let mut swarm = swarm_arc.lock().await;
            if let Err(err) = swarm.rollback_added_workers(&names).await {
                tracing::warn!(
                    "failed rolling back swarm workers {:?} after sandbox setup failure: {err}",
                    names
                );
            }
        }
        drop(wakeup_guards);
    }

    fn prepare_rollback_single_record(
        record: &Arc<SessionRecord>,
        is_draining: bool,
    ) -> Option<Arc<SessionRecord>> {
        let mut dispatch = record
            .dispatch
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        dispatch.terminating = false;
        if !dispatch.running && !dispatch.inbox.is_empty() && !dispatch.killed && !is_draining {
            dispatch.begin_driver();
            Some(Arc::clone(record))
        } else {
            None
        }
    }

    #[allow(clippy::type_complexity)]
    pub(super) fn collect_live_subtree_targets(
        swarm: &SwarmManager,
        root_member: &str,
        backend_name: &str,
    ) -> Result<Vec<(String, SessionId, Option<(WorkspaceHandle, Vec<String>)>)>, RpcError> {
        let postorder = swarm.subtree_postorder(root_member).map_err(map_core_err)?;
        let mut out = Vec::with_capacity(postorder.len());
        for name in postorder {
            if name == epsilon_core::COORDINATOR_NAME {
                return Err(map_core_err(CoreError::InvalidState(
                    "cannot kill the swarm coordinator".to_owned(),
                )));
            }
            if let Some(m) = swarm.member(&name)
                && m.state != MemberState::Killed
            {
                let handle_and_refs =
                    if m.workspace_mode != WorkspaceMode::Inherit {
                        let handle = swarm.workspace_handle(&name).cloned().unwrap_or_else(|| {
                            WorkspaceHandle {
                                name: name.clone(),
                                path: m.workspace_path.clone(),
                                branch: m.branch.clone(),
                                mode: m.workspace_mode,
                                backend: backend_name.to_owned(),
                            }
                        });
                        let extra_refs = swarm.parent_merged_refs(&name);
                        Some((handle, extra_refs))
                    } else {
                        None
                    };
                out.push((name, m.session_id.clone(), handle_and_refs));
            }
        }
        Ok(out)
    }

    pub(super) fn prepare_rollback_paused_records(
        paused_records: &BTreeMap<SessionId, (String, Arc<SessionRecord>)>,
        is_draining: bool,
    ) -> Vec<Arc<SessionRecord>> {
        let mut to_resume = Vec::new();
        for (_name, record) in paused_records.values() {
            let mut dispatch = record
                .dispatch
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            dispatch.terminating = false;
            if !dispatch.running && !dispatch.inbox.is_empty() && !dispatch.killed && !is_draining {
                dispatch.begin_driver();
                to_resume.push(Arc::clone(record));
            }
        }
        to_resume
    }

    /// Step-4 irreversible post-kill teardown (`#7 §4.3 #4`, `INV-W2`, `INV-W5`):
    ///
    /// Runs ONLY AFTER all quiescence & dirty checks have succeeded (or `force == true`):
    /// 1. Mark terminal `AgentDisposition::Killed` & clean per-session tmp dir.
    /// 2. Disarm all barrier subscriptions owned by killed sessions (`DisarmReason::Teardown`).
    /// 3. Cancel active scheduler triggers owned by killed sessions.
    /// 4. Dismiss orphaned open `Question`/`Approval` Cards authored by killed members AND revoke
    ///    their pending `ApprovalStore` records.
    async fn finalize_killed_members_teardown(
        self: &Arc<Self>,
        swarm_id: &SwarmId,
        swarm_arc: &Arc<AsyncMutex<SwarmManager>>,
        killed_members: &[epsilon_proto::SwarmMember],
    ) {
        if killed_members.is_empty() {
            return;
        }
        let killed_names: BTreeSet<&str> = killed_members.iter().map(|m| m.name.as_str()).collect();
        for member in killed_members {
            self.set_session_disposition(
                &member.session_id,
                AgentDisposition::Killed {
                    reason: format!("member '{}' killed", member.name),
                },
            );
            self.disarm_barriers_for_session(&member.session_id, DisarmReason::Teardown);
            self.cleanup_session_tmp(&member.session_id);
        }

        // Cancel active schedules owned by any killed member.
        {
            let mut sched = self.scheduler.lock().await;
            let mut changed = false;
            for member in killed_members {
                let active_ids: Vec<ScheduleId> = sched
                    .list(Some(&member.session_id))
                    .into_iter()
                    .filter(|s| s.active)
                    .map(|s| s.id)
                    .collect();
                for id in active_ids {
                    let _ = sched.cancel(&id);
                    changed = true;
                }
            }
            if changed {
                let path = self.config.scheduler_path.to_string_lossy().into_owned();
                let _ = sched.save(self.fs.as_ref(), &path).await;
            }
        }

        // Dismiss orphaned open Question/Approval Cards authored by killed members & revoke
        // backing pending ApprovalStore records.
        let now_ms = self.clock.now_ms();
        let orphaned_cards: Vec<(String, String, Option<String>)> = {
            let swarm = swarm_arc.lock().await;
            swarm
                .project_cards(now_ms)
                .into_iter()
                .filter(|c| {
                    c.state == CardLifecycleState::Open && killed_names.contains(c.from.as_str())
                })
                .filter_map(|c| match c.kind {
                    CardKind::Question { .. } => Some((c.card_id, c.from, None)),
                    CardKind::Approval { approval_id, .. } => {
                        Some((c.card_id, c.from, Some(approval_id)))
                    }
                    _ => None,
                })
                .collect()
        };

        if !orphaned_cards.is_empty() {
            // Revoke backing pending ApprovalStore records first.
            let approval_ids: Vec<String> = orphaned_cards
                .iter()
                .filter_map(|(_, _, aid)| aid.clone())
                .collect();
            if !approval_ids.is_empty() {
                let _guard = self.dispatch_lock().lock().await;
                if let Ok(mut approvals) = self.load_approval_store().await
                    && let Ok(bus_kp) = self.load_or_generate_bus_identity_key().await
                {
                    let local_peer = bus_kp.peer_id();
                    for aid in approval_ids {
                        if approvals
                            .get(&aid)
                            .is_some_and(|rec| rec.status == ApprovalStatus::Pending)
                        {
                            let _ = approvals
                                .decide(
                                    self.fs().as_ref(),
                                    &aid,
                                    ApprovalDecisionKind::Deny,
                                    "daemon:swarm_kill",
                                    now_ms,
                                    &local_peer,
                                    &bus_kp,
                                )
                                .await;
                        }
                    }
                }
            }

            // Dismiss orphaned Cards on the swarm's durable causal board.
            if let Ok(bus_kp) = self.load_or_generate_bus_identity_key().await {
                let author_peer = bus_kp.peer_id();
                let mut swarm = swarm_arc.lock().await;
                for (card_id, author_member, _) in orphaned_cards {
                    let resolution = BoardResolution {
                        status: BoardResolutionStatus::Dismissed,
                        chosen_option: None,
                        rationale: Some(format!(
                            "dismissed automatically: member '{author_member}' killed"
                        )),
                        resolved_by: Some("system".to_owned()),
                        resolved_at_ms: Some(now_ms),
                        resolver_op_id: None,
                    };
                    let _ = swarm
                        .resolve_board_entry_signed(
                            "system",
                            &card_id,
                            resolution,
                            format!("dismissed orphaned card '{card_id}' (member '{author_member}' killed)"),
                            author_peer.clone(),
                            &bus_kp,
                            &Ed25519Verifier,
                        )
                        .await;
                }
            }
        }
        let _ = swarm_id;
    }

    pub(super) async fn rpc_swarm_kill_recursive(
        self: &Arc<Self>,
        swarm_id: &SwarmId,
        swarm_arc: &Arc<AsyncMutex<SwarmManager>>,
        requester: &str,
        root_member: &str,
        force: bool,
        salvage: bool,
    ) -> Result<Value, RpcError> {
        const MAX_CONVERGENCE_ITERS: usize = 16;

        // Step 1: Validate requester, root target, ownership, and snapshot live post-order
        //         targets under `swarm_arc` lock BEFORE any mutation (`#7 §4.3 #1`).
        #[allow(clippy::type_complexity)]
        let mut targets: Vec<(String, SessionId, Option<(WorkspaceHandle, Vec<String>)>)> = {
            let swarm = swarm_arc.lock().await;
            if root_member == epsilon_core::COORDINATOR_NAME {
                return Err(map_core_err(CoreError::InvalidState(
                    "cannot kill the swarm coordinator".to_owned(),
                )));
            }
            let req_member = swarm.member(requester).ok_or_else(|| {
                map_core_err(CoreError::NotFound(format!("swarm member '{requester}'")))
            })?;
            if req_member.state == MemberState::Killed {
                return Err(map_core_err(CoreError::InvalidState(format!(
                    "killed member '{requester}' cannot kill other workers"
                ))));
            }
            let target_member = swarm.member(root_member).ok_or_else(|| {
                map_core_err(CoreError::NotFound(format!("swarm member '{root_member}'")))
            })?;
            if target_member.state == MemberState::Killed {
                return Err(map_core_err(CoreError::InvalidState(format!(
                    "swarm member '{root_member}' is already killed"
                ))));
            }
            if requester != epsilon_core::COORDINATOR_NAME
                && !swarm.is_strict_ancestor(requester, root_member)
            {
                return Err(map_core_err(CoreError::InvalidState(format!(
                    "worker '{requester}' may only kill subtrees it owns (not '{root_member}')"
                ))));
            }
            Self::collect_live_subtree_targets(&swarm, root_member, self.workspace.name())?
        };

        let mut salvage_reports: BTreeMap<String, SalvageReport> = BTreeMap::new();
        let mut sandbox_salvages: BTreeMap<String, SandboxSalvageRecord> = BTreeMap::new();

        // ---------------------------------------------------------------------
        // `force == false` (`#7 §4.3`, `F2-H3`, `INV-W5`, `INT-F2-11`):
        // Strict fail-closed quiescence pre-gate + non-destructive freeze + read-only dirty check
        // with ZERO cancellations, ZERO `Cancelled` JSONL entries, ZERO task kills, ZERO
        // subscription disarms, and ZERO card dismissals on any error!
        // ---------------------------------------------------------------------
        let killed_members: Vec<epsilon_proto::SwarmMember> = if !force {
            // Step 2: Fail-closed quiescence pre-gate BEFORE ANY mutation!
            let mut loaded_records: BTreeMap<SessionId, (String, Arc<SessionRecord>)> =
                BTreeMap::new();
            {
                let sessions = self.sessions.lock().await;
                for (name, sid, _) in &targets {
                    if let Some(rec) = sessions.get(sid).cloned() {
                        loaded_records.insert(sid.clone(), (name.clone(), rec));
                    }
                }
            }

            for (name, sid, _) in &targets {
                let running_tasks = self.has_running_tasks_for_session(sid);
                let (running, in_turn, in_compact, active_drivers) = loaded_records
                    .get(sid)
                    .map(|(_, rec)| {
                        let d = rec
                            .dispatch
                            .lock()
                            .unwrap_or_else(|poisoned| poisoned.into_inner());
                        (d.running, d.in_turn, d.in_compact, d.active_drivers)
                    })
                    .unwrap_or((false, false, false, 0));
                if running || in_turn || in_compact || active_drivers > 0 || running_tasks {
                    return Err(map_core_err(CoreError::InvalidState(format!(
                        "ERR_SUBTREE_ACTIVE: cannot non-force kill active subtree member '{name}' (running={running}, in_turn={in_turn}, active_drivers={active_drivers}, running_tasks={running_tasks}); stop or cancel first, or pass --force"
                    ))));
                }
            }

            // Step 3a: Non-destructive freeze (`dispatch.terminating = true` ONLY; zero cancel /
            //          zero foreground kill / zero background task kill). Re-checks quiescence
            //          atomically under each `dispatch` lock.
            let mut frozen_records: BTreeMap<SessionId, (String, Arc<SessionRecord>)> =
                BTreeMap::new();
            for (sid, (name, record)) in &loaded_records {
                let became_active = {
                    let mut dispatch = record
                        .dispatch
                        .lock()
                        .unwrap_or_else(|poisoned| poisoned.into_inner());
                    let running_tasks = self.has_running_tasks_for_session(sid);
                    if dispatch.running
                        || dispatch.in_turn
                        || dispatch.in_compact
                        || dispatch.active_drivers > 0
                        || running_tasks
                    {
                        Some((
                            dispatch.running,
                            dispatch.in_turn,
                            dispatch.active_drivers,
                            running_tasks,
                        ))
                    } else {
                        dispatch.terminating = true;
                        None
                    }
                };
                if let Some((running, in_turn, active_drivers, running_tasks)) = became_active {
                    let to_resume =
                        Self::prepare_rollback_paused_records(&frozen_records, self.is_draining());
                    for rec in to_resume {
                        self.spawn_session_driver(rec);
                    }
                    return Err(map_core_err(CoreError::InvalidState(format!(
                        "ERR_SUBTREE_ACTIVE: cannot non-force kill active subtree member '{name}' (running={running}, in_turn={in_turn}, active_drivers={active_drivers}, running_tasks={running_tasks}); stop or cancel first, or pass --force"
                    ))));
                }
                frozen_records.insert(sid.clone(), (name.clone(), Arc::clone(record)));
            }

            // Step 3b: Re-verify under `swarm_arc` that no descendant was spawned concurrently.
            {
                let swarm = swarm_arc.lock().await;
                let fresh_targets = match Self::collect_live_subtree_targets(
                    &swarm,
                    root_member,
                    self.workspace.name(),
                ) {
                    Ok(list) => list,
                    Err(err) => {
                        drop(swarm);
                        let to_resume = Self::prepare_rollback_paused_records(
                            &frozen_records,
                            self.is_draining(),
                        );
                        for rec in to_resume {
                            self.spawn_session_driver(rec);
                        }
                        return Err(err);
                    }
                };
                let target_sids: BTreeSet<&SessionId> =
                    targets.iter().map(|(_, sid, _)| sid).collect();
                let changed = fresh_targets.len() != targets.len()
                    || fresh_targets
                        .iter()
                        .any(|(_, sid, _)| !target_sids.contains(sid));
                if changed {
                    drop(swarm);
                    let to_resume =
                        Self::prepare_rollback_paused_records(&frozen_records, self.is_draining());
                    for rec in to_resume {
                        self.spawn_session_driver(rec);
                    }
                    return Err(map_core_err(CoreError::InvalidState(format!(
                        "ERR_SUBTREE_CHANGED: subtree under '{root_member}' changed concurrently during non-force kill; retry once quiescent or pass --force"
                    ))));
                }
                // `MF-4`: Detect any initially-unloaded target that got loaded or started a
                // running task concurrently before dirty checks.
                let newly_loaded = {
                    let sessions = self.sessions.lock().await;
                    fresh_targets.iter().any(|(_, sid, _)| {
                        sessions.contains_key(sid) && !frozen_records.contains_key(sid)
                    })
                };
                let newly_active_task = fresh_targets
                    .iter()
                    .any(|(_, sid, _)| self.has_running_tasks_for_session(sid));
                if newly_loaded || newly_active_task {
                    drop(swarm);
                    let to_resume =
                        Self::prepare_rollback_paused_records(&frozen_records, self.is_draining());
                    for rec in to_resume {
                        self.spawn_session_driver(rec);
                    }
                    return Err(map_core_err(CoreError::InvalidState(format!(
                        "ERR_SUBTREE_ACTIVE: subtree under '{root_member}' became active concurrently during non-force kill (newly_loaded={newly_loaded}, newly_active_task={newly_active_task}); stop or cancel first, or pass --force"
                    ))));
                }
            }

            // Step 3c: Read-only `is_dirty_with_merged_refs()` across ALL targets; if ANY is
            //          dirty, restore `terminating = false` on ALL targets and fail closed with
            //          100% byte-identical pre-call state (`INV-W5`).
            for (name, sid, handle_opt) in &targets {
                if let Some((handle, extra_refs)) = handle_opt {
                    let dirty = match self
                        .workspace
                        .is_dirty_with_merged_refs(handle, extra_refs)
                        .await
                    {
                        Ok(d) => d,
                        Err(err) => {
                            let to_resume = Self::prepare_rollback_paused_records(
                                &frozen_records,
                                self.is_draining(),
                            );
                            for rec in to_resume {
                                self.spawn_session_driver(rec);
                            }
                            return Err(map_core_err(err));
                        }
                    };
                    if !salvage && dirty.has_uncommitted_work() {
                        let to_resume = Self::prepare_rollback_paused_records(
                            &frozen_records,
                            self.is_draining(),
                        );
                        for rec in to_resume {
                            self.spawn_session_driver(rec);
                        }
                        return Err(map_core_err(CoreError::DirtyWorkspace {
                            path: handle.path.clone(),
                            reason: format!(
                                "subtree member '{name}' has {} uncommitted file(s), {} unmerged commit(s)",
                                dirty.uncommitted_files.len(),
                                dirty.unmerged_commits
                            ),
                        }));
                    }
                    if salvage && dirty.unmerged_commits > 0 {
                        let to_resume = Self::prepare_rollback_paused_records(
                            &frozen_records,
                            self.is_draining(),
                        );
                        for rec in to_resume {
                            self.spawn_session_driver(rec);
                        }
                        return Err(map_core_err(CoreError::DirtyWorkspace {
                            path: handle.path.clone(),
                            reason: format!(
                                "subtree member '{name}' has {} uncommitted file(s), {} unmerged commit(s); salvage preserves uncommitted files/patches only (merge commits first or pass force=true with salvage=true)",
                                dirty.uncommitted_files.len(),
                                dirty.unmerged_commits
                            ),
                        }));
                    }
                }
                // Also inspect bound compute sandboxes when `!salvage` so dirty sandboxes fail
                // closed before acquiring agent locks or mutating any subtree state (`PR-09`).
                if !salvage
                    && let Err(err) = self
                        .prepare_session_sandbox_for_kill(sid, false, false)
                        .await
                {
                    let to_resume =
                        Self::prepare_rollback_paused_records(&frozen_records, self.is_draining());
                    for rec in to_resume {
                        self.spawn_session_driver(rec);
                    }
                    return Err(map_core_err(err));
                }
            }

            // Step 3d: Acquire sorted `agent` locks on quiescent targets + re-verify under
            //          `swarm_arc` immediately before irreversible Step 4.
            let mut agent_guards = Vec::with_capacity(frozen_records.len());
            for (sid, (name, record)) in &frozen_records {
                match tokio::time::timeout(SWARM_KILL_AGENT_LOCK_TIMEOUT, record.agent.lock()).await
                {
                    Ok(guard) => agent_guards.push(guard),
                    Err(_) => {
                        let to_resume = Self::prepare_rollback_paused_records(
                            &frozen_records,
                            self.is_draining(),
                        );
                        drop(agent_guards);
                        for rec in to_resume {
                            self.spawn_session_driver(rec);
                        }
                        return Err(map_core_err(CoreError::InvalidState(format!(
                            "ERR_SUBTREE_ACTIVE: subtree worker '{name}' (session '{sid}') held agent lock during non-force kill; worktrees preserved untouched"
                        ))));
                    }
                }
            }

            let mut swarm = swarm_arc.lock().await;
            let fresh_targets = match Self::collect_live_subtree_targets(
                &swarm,
                root_member,
                self.workspace.name(),
            ) {
                Ok(list) => list,
                Err(err) => {
                    drop(swarm);
                    let to_resume =
                        Self::prepare_rollback_paused_records(&frozen_records, self.is_draining());
                    drop(agent_guards);
                    for rec in to_resume {
                        self.spawn_session_driver(rec);
                    }
                    return Err(err);
                }
            };
            let target_sids: BTreeSet<&SessionId> = targets.iter().map(|(_, sid, _)| sid).collect();
            let changed = fresh_targets.len() != targets.len()
                || fresh_targets
                    .iter()
                    .any(|(_, sid, _)| !target_sids.contains(sid));
            if changed {
                drop(swarm);
                let to_resume =
                    Self::prepare_rollback_paused_records(&frozen_records, self.is_draining());
                drop(agent_guards);
                for rec in to_resume {
                    self.spawn_session_driver(rec);
                }
                return Err(map_core_err(CoreError::InvalidState(format!(
                    "ERR_SUBTREE_CHANGED: subtree under '{root_member}' changed concurrently during non-force kill; retry once quiescent or pass --force"
                ))));
            }
            // `MF-4`: Re-verify under `swarm_arc` + `agent_guards` that no initially-unloaded
            // target was concurrently loaded into `self.sessions` or started a running task!
            let newly_loaded = {
                let sessions = self.sessions.lock().await;
                fresh_targets.iter().any(|(_, sid, _)| {
                    sessions.contains_key(sid) && !frozen_records.contains_key(sid)
                })
            };
            let newly_active_task = fresh_targets
                .iter()
                .any(|(_, sid, _)| self.has_running_tasks_for_session(sid));
            if newly_loaded || newly_active_task {
                drop(swarm);
                let to_resume =
                    Self::prepare_rollback_paused_records(&frozen_records, self.is_draining());
                drop(agent_guards);
                for rec in to_resume {
                    self.spawn_session_driver(rec);
                }
                return Err(map_core_err(CoreError::InvalidState(format!(
                    "ERR_SUBTREE_ACTIVE: subtree under '{root_member}' became active concurrently during non-force kill (newly_loaded={newly_loaded}, newly_active_task={newly_active_task}); stop or cancel first, or pass --force"
                ))));
            }

            // Optional [D35] salvage before worktree removal when `salvage == true`.
            let mut effective_force = false;
            if salvage {
                for (name, _sid, handle_opt) in &targets {
                    if let Some((handle, extra_refs)) = handle_opt {
                        let dirty = match self
                            .workspace
                            .is_dirty_with_merged_refs(handle, extra_refs)
                            .await
                        {
                            Ok(d) => d,
                            Err(err) => {
                                drop(swarm);
                                let to_resume = Self::prepare_rollback_paused_records(
                                    &frozen_records,
                                    self.is_draining(),
                                );
                                drop(agent_guards);
                                for rec in to_resume {
                                    self.spawn_session_driver(rec);
                                }
                                return Err(map_core_err(err));
                            }
                        };
                        if dirty.unmerged_commits > 0 {
                            drop(swarm);
                            let to_resume = Self::prepare_rollback_paused_records(
                                &frozen_records,
                                self.is_draining(),
                            );
                            drop(agent_guards);
                            for rec in to_resume {
                                self.spawn_session_driver(rec);
                            }
                            return Err(map_core_err(CoreError::DirtyWorkspace {
                                path: handle.path.clone(),
                                reason: format!(
                                    "subtree member '{name}' has {} uncommitted file(s), {} unmerged commit(s); salvage preserves uncommitted files/patches only (merge commits first or pass force=true with salvage=true)",
                                    dirty.uncommitted_files.len(),
                                    dirty.unmerged_commits
                                ),
                            }));
                        }
                        if dirty.has_uncommitted_work() {
                            match self.workspace.salvage(handle).await {
                                Ok(report) => {
                                    salvage_reports.insert(name.clone(), report);
                                    effective_force = true;
                                }
                                Err(err) => {
                                    drop(swarm);
                                    let to_resume = Self::prepare_rollback_paused_records(
                                        &frozen_records,
                                        self.is_draining(),
                                    );
                                    drop(agent_guards);
                                    for rec in to_resume {
                                        self.spawn_session_driver(rec);
                                    }
                                    return Err(map_core_err(err));
                                }
                            }
                        }
                    }
                }
            }

            // Final TOCTOU-free bound-sandbox dirty verification / `[D35]` salvage under
            // `swarm_arc` + `agent_guards` BEFORE irreversible Step 4.
            for (name, sid, _) in &targets {
                match self
                    .prepare_session_sandbox_for_kill(sid, false, salvage)
                    .await
                {
                    Ok(Some(rec)) => {
                        sandbox_salvages.insert(name.clone(), rec);
                    }
                    Ok(None) => {}
                    Err(err) => {
                        drop(swarm);
                        let to_resume = Self::prepare_rollback_paused_records(
                            &frozen_records,
                            self.is_draining(),
                        );
                        drop(agent_guards);
                        for rec in to_resume {
                            self.spawn_session_driver(rec);
                        }
                        return Err(map_core_err(err));
                    }
                }
            }

            // Step 4: Irreversible post-order teardown. Pre-suppress obsoleted requester
            //         `swarm wait` tasks BEFORE `MemberStateChanged(Killed)` is emitted.
            let killed_set: BTreeSet<String> = targets.iter().map(|(n, _, _)| n.clone()).collect();
            let requester_session_id = swarm.member(requester).map(|m| m.session_id.clone());
            let predicted_states = Self::predicted_post_kill_roster_states(&swarm, &killed_set);
            let pre_suppressed = match requester_session_id.as_ref() {
                Some(sid) => {
                    self.pre_suppress_obsoleted_swarm_wait_tasks(
                        swarm_id,
                        sid,
                        &killed_set,
                        &predicted_states,
                    )
                    .await
                }
                None => Vec::new(),
            };
            let kill_result = swarm
                .kill_worker_subtree(requester, root_member, effective_force)
                .await;
            let post_kill_states = if kill_result.is_ok() {
                Self::roster_member_states(&swarm)
            } else {
                BTreeMap::new()
            };
            drop(swarm);

            match kill_result {
                Ok(list) => {
                    for member in &list {
                        self.mark_session_killed(&member.session_id);
                        let record_opt = frozen_records
                            .get(&member.session_id)
                            .map(|(_, rec)| Arc::clone(rec));
                        let record_opt = match record_opt {
                            Some(rec) => Some(rec),
                            None => self.sessions.lock().await.get(&member.session_id).cloned(),
                        };
                        if let Some(record) = record_opt {
                            let cancel_reason = format!("worker '{}' killed", member.name);
                            let (drained_inbox, drained_waiters) = {
                                let mut dispatch = record
                                    .dispatch
                                    .lock()
                                    .unwrap_or_else(|poisoned| poisoned.into_inner());
                                dispatch.killed = true;
                                dispatch.terminating = false;
                                (
                                    std::mem::take(&mut dispatch.inbox),
                                    std::mem::take(&mut dispatch.control_waiters),
                                )
                            };
                            for item in drained_inbox {
                                fail_pending_work(
                                    item,
                                    CoreError::InvalidState(cancel_reason.clone()),
                                );
                            }
                            for tx in drained_waiters {
                                let _ =
                                    tx.send(Err(CoreError::InvalidState(cancel_reason.clone())));
                            }
                        }
                    }
                    drop(agent_guards);
                    if let Some(req_sid) = requester_session_id.as_ref() {
                        let actual_killed: BTreeSet<String> =
                            list.iter().map(|m| m.name.clone()).collect();
                        self.finalize_obsoleted_swarm_wait_tasks(
                            swarm_id,
                            req_sid,
                            &actual_killed,
                            &post_kill_states,
                            &pre_suppressed,
                        )
                        .await;
                    }
                    list
                }
                Err(err) => {
                    self.rollback_suppressed_swarm_wait_tasks(&pre_suppressed);
                    let to_resume =
                        Self::prepare_rollback_paused_records(&frozen_records, self.is_draining());
                    drop(agent_guards);
                    for rec in to_resume {
                        self.spawn_session_driver(rec);
                    }
                    return Err(map_core_err(err));
                }
            }
        } else {
            // -----------------------------------------------------------------
            // `force == true`: bounded convergence loop cancelling active turns
            // and background tasks, optional `[D35]` salvage, then Step 4.
            // -----------------------------------------------------------------
            let mut paused_records: BTreeMap<SessionId, (String, Arc<SessionRecord>)> =
                BTreeMap::new();
            let mut converged: Option<Vec<epsilon_proto::SwarmMember>> = None;

            for _iter in 0..MAX_CONVERGENCE_ITERS {
                let mut loaded_records: BTreeMap<SessionId, (String, Arc<SessionRecord>)> =
                    BTreeMap::new();
                {
                    let sessions = self.sessions.lock().await;
                    for (name, sid, _) in &targets {
                        if let Some(rec) = sessions.get(sid).cloned() {
                            loaded_records.insert(sid.clone(), (name.clone(), rec));
                        }
                    }
                }

                for (sid, (name, record)) in &loaded_records {
                    paused_records
                        .entry(sid.clone())
                        .or_insert_with(|| (name.clone(), Arc::clone(record)));
                    let cancel_reason =
                        format!("worker '{name}' killed (recursive from '{root_member}')");
                    {
                        let mut dispatch = record
                            .dispatch
                            .lock()
                            .unwrap_or_else(|poisoned| poisoned.into_inner());
                        dispatch.terminating = true;
                        if dispatch.in_turn || dispatch.in_compact {
                            record.control().request_cancel(Some(cancel_reason.clone()));
                            dispatch.pending_cancel_reason = Some(cancel_reason);
                        }
                    }
                    record.cancel_notify.notify_waiters();
                    let _ = self.cancel_session_foreground(sid).await;
                }
                for (_name, sid, _) in &targets {
                    if !loaded_records.contains_key(sid) {
                        let _ = self.cancel_session_foreground(sid).await;
                    }
                }

                let mut agent_guards = Vec::with_capacity(loaded_records.len());
                for (sid, (name, record)) in &loaded_records {
                    match tokio::time::timeout(SWARM_KILL_AGENT_LOCK_TIMEOUT, record.agent.lock())
                        .await
                    {
                        Ok(guard) => agent_guards.push(guard),
                        Err(_) => {
                            for (_tname, tsid, _) in &targets {
                                self.kill_session_running_tasks(tsid).await;
                            }
                            let to_resume = Self::prepare_rollback_paused_records(
                                &paused_records,
                                self.is_draining(),
                            );
                            drop(agent_guards);
                            for rec in to_resume {
                                self.spawn_session_driver(rec);
                            }
                            self.drain_notify.notify_waiters();
                            return Err(RpcError::new(
                                error_codes::INVALID_STATE,
                                format!(
                                    "timed out after {}ms waiting for subtree worker '{name}' (session '{sid}') to stop after cancellation; worktrees were preserved untouched",
                                    SWARM_KILL_AGENT_LOCK_TIMEOUT.as_millis()
                                ),
                            ));
                        }
                    }
                }

                for (_name, sid, _) in &targets {
                    self.kill_session_running_tasks(sid).await;
                }
                self.drain_notify.notify_waiters();

                let mut swarm = swarm_arc.lock().await;
                let fresh_targets = match Self::collect_live_subtree_targets(
                    &swarm,
                    root_member,
                    self.workspace.name(),
                ) {
                    Ok(list) => list,
                    Err(err) => {
                        drop(swarm);
                        let to_resume = Self::prepare_rollback_paused_records(
                            &paused_records,
                            self.is_draining(),
                        );
                        drop(agent_guards);
                        for record in to_resume {
                            self.spawn_session_driver(record);
                        }
                        return Err(err);
                    }
                };

                let target_sids: BTreeSet<&SessionId> =
                    targets.iter().map(|(_, sid, _)| sid).collect();
                let missing_descendant = fresh_targets
                    .iter()
                    .any(|(_, sid, _)| !target_sids.contains(sid));
                let newly_loaded_unlocked = {
                    let sessions = self.sessions.lock().await;
                    fresh_targets.iter().any(|(_, sid, _)| {
                        sessions.contains_key(sid) && !loaded_records.contains_key(sid)
                    })
                };

                if missing_descendant || newly_loaded_unlocked {
                    drop(swarm);
                    drop(agent_guards);
                    targets = fresh_targets;
                    continue;
                }

                if salvage {
                    for (name, sid, handle_opt) in &targets {
                        if let Some((handle, extra_refs)) = handle_opt {
                            let dirty = match self
                                .workspace
                                .is_dirty_with_merged_refs(handle, extra_refs)
                                .await
                            {
                                Ok(d) => d,
                                Err(err) => {
                                    drop(swarm);
                                    let to_resume = Self::prepare_rollback_paused_records(
                                        &paused_records,
                                        self.is_draining(),
                                    );
                                    drop(agent_guards);
                                    for rec in to_resume {
                                        self.spawn_session_driver(rec);
                                    }
                                    return Err(map_core_err(err));
                                }
                            };
                            if dirty.has_uncommitted_work() {
                                match self.workspace.salvage(handle).await {
                                    Ok(report) => {
                                        salvage_reports.insert(name.clone(), report);
                                    }
                                    Err(err) => {
                                        drop(swarm);
                                        let to_resume = Self::prepare_rollback_paused_records(
                                            &paused_records,
                                            self.is_draining(),
                                        );
                                        drop(agent_guards);
                                        for rec in to_resume {
                                            self.spawn_session_driver(rec);
                                        }
                                        return Err(map_core_err(err));
                                    }
                                }
                            }
                        }
                        // Also salvage bound compute sandboxes on `force && salvage` (`[D35]`, `PR-09`).
                        match self.prepare_session_sandbox_for_kill(sid, true, true).await {
                            Ok(Some(rec)) => {
                                sandbox_salvages.insert(name.clone(), rec);
                            }
                            Ok(None) => {}
                            Err(err) => {
                                drop(swarm);
                                let to_resume = Self::prepare_rollback_paused_records(
                                    &paused_records,
                                    self.is_draining(),
                                );
                                drop(agent_guards);
                                for rec in to_resume {
                                    self.spawn_session_driver(rec);
                                }
                                return Err(map_core_err(err));
                            }
                        }
                    }
                }

                let killed_set: BTreeSet<String> =
                    targets.iter().map(|(n, _, _)| n.clone()).collect();
                let requester_session_id = swarm.member(requester).map(|m| m.session_id.clone());
                let predicted_states = Self::predicted_post_kill_roster_states(&swarm, &killed_set);
                let pre_suppressed = match requester_session_id.as_ref() {
                    Some(sid) => {
                        self.pre_suppress_obsoleted_swarm_wait_tasks(
                            swarm_id,
                            sid,
                            &killed_set,
                            &predicted_states,
                        )
                        .await
                    }
                    None => Vec::new(),
                };
                let kill_result = swarm
                    .kill_worker_subtree(requester, root_member, true)
                    .await;
                let post_kill_states = if kill_result.is_ok() {
                    Self::roster_member_states(&swarm)
                } else {
                    BTreeMap::new()
                };
                drop(swarm);

                match kill_result {
                    Ok(list) => {
                        for member in &list {
                            self.mark_session_killed(&member.session_id);
                            let record_opt = loaded_records
                                .get(&member.session_id)
                                .map(|(_, rec)| Arc::clone(rec));
                            let record_opt = match record_opt {
                                Some(rec) => Some(rec),
                                None => self.sessions.lock().await.get(&member.session_id).cloned(),
                            };
                            if let Some(record) = record_opt {
                                let name = &member.name;
                                let cancel_reason = format!("worker '{name}' killed");
                                let (drained_inbox, drained_waiters) = {
                                    let mut dispatch = record
                                        .dispatch
                                        .lock()
                                        .unwrap_or_else(|poisoned| poisoned.into_inner());
                                    dispatch.killed = true;
                                    dispatch.terminating = false;
                                    (
                                        std::mem::take(&mut dispatch.inbox),
                                        std::mem::take(&mut dispatch.control_waiters),
                                    )
                                };
                                for item in drained_inbox {
                                    fail_pending_work(
                                        item,
                                        CoreError::InvalidState(cancel_reason.clone()),
                                    );
                                }
                                for tx in drained_waiters {
                                    let _ = tx
                                        .send(Err(CoreError::InvalidState(cancel_reason.clone())));
                                }
                            }
                        }

                        let killed_sids: BTreeSet<&SessionId> =
                            list.iter().map(|m| &m.session_id).collect();
                        let leftover: BTreeMap<SessionId, (String, Arc<SessionRecord>)> =
                            paused_records
                                .iter()
                                .filter(|(sid, _)| !killed_sids.contains(sid))
                                .map(|(sid, v)| (sid.clone(), v.clone()))
                                .collect();
                        let leftover_to_resume = if leftover.is_empty() {
                            Vec::new()
                        } else {
                            Self::prepare_rollback_paused_records(&leftover, self.is_draining())
                        };
                        drop(agent_guards);
                        if let Some(req_sid) = requester_session_id.as_ref() {
                            let actual_killed: BTreeSet<String> =
                                list.iter().map(|m| m.name.clone()).collect();
                            self.finalize_obsoleted_swarm_wait_tasks(
                                swarm_id,
                                req_sid,
                                &actual_killed,
                                &post_kill_states,
                                &pre_suppressed,
                            )
                            .await;
                        }
                        for record in leftover_to_resume {
                            self.spawn_session_driver(record);
                        }
                        converged = Some(list);
                        break;
                    }
                    Err(err) => {
                        self.rollback_suppressed_swarm_wait_tasks(&pre_suppressed);
                        let to_resume = Self::prepare_rollback_paused_records(
                            &paused_records,
                            self.is_draining(),
                        );
                        drop(agent_guards);
                        for record in to_resume {
                            self.spawn_session_driver(record);
                        }
                        return Err(map_core_err(err));
                    }
                }
            }

            let Some(list) = converged else {
                let to_resume =
                    Self::prepare_rollback_paused_records(&paused_records, self.is_draining());
                for record in to_resume {
                    self.spawn_session_driver(record);
                }
                return Err(map_core_err(CoreError::InvalidState(format!(
                    "recursive kill of '{root_member}' failed to converge after {MAX_CONVERGENCE_ITERS} iterations due to concurrent subtree changes"
                ))));
            };
            list
        };

        for member in &killed_members {
            let sandbox_force = force || sandbox_salvages.contains_key(&member.name);
            self.teardown_session_sandbox(&member.session_id, sandbox_force)
                .await;
        }
        self.finalize_killed_members_teardown(swarm_id, swarm_arc, &killed_members)
            .await;

        self.flush_swarm_events(swarm_id).await;
        self.notify_swarm_activity(swarm_id).await;
        self.sync_swarm_stall_status(swarm_id).await;

        let root_killed = killed_members
            .iter()
            .find(|m| m.name == root_member)
            .cloned();
        let mut out = json!({
            "member": root_killed,
            "killed_members": killed_members,
        });
        if !salvage_reports.is_empty()
            && let Some(obj) = out.as_object_mut()
        {
            if let Some(root_report) = salvage_reports.get(root_member) {
                obj.insert("salvage_report".to_owned(), json!(root_report));
            }
            obj.insert("salvage_reports".to_owned(), json!(salvage_reports));
        }
        if !sandbox_salvages.is_empty()
            && let Some(obj) = out.as_object_mut()
        {
            if let Some(root_sbx) = sandbox_salvages.get(root_member) {
                obj.insert("sandbox_salvage".to_owned(), json!(root_sbx));
            }
            obj.insert("sandbox_salvages".to_owned(), json!(sandbox_salvages));
        }
        Ok(out)
    }

    /// Resolve and authorize a board sender against `target_swarm_id`, enforcing fail-closed
    /// cross-swarm identity verification (`PR-08`, `EPS-TRIAGE-001`, `EPS-TRIAGE-003`).
    pub(crate) async fn resolve_and_authorize_board_sender(
        &self,
        target_swarm_id: &SwarmId,
        raw_from: &str,
        from_swarm: Option<&SwarmId>,
    ) -> Result<ResolvedBoardSender, RpcError> {
        let trimmed_from = raw_from.trim();
        if trimmed_from.is_empty() {
            return Err(RpcError::new(
                RpcError::INVALID_PARAMS,
                "board sender 'from' must not be empty",
            ));
        }

        // Anti-forgery: callers must never supply a raw `swarm:<src>/<member>` (or `@swarm:...`)
        // string in `from`.
        if trimmed_from
            .trim_start_matches('@')
            .to_ascii_lowercase()
            .starts_with("swarm:")
        {
            return Err(RpcError::new(
                RpcError::INVALID_PARAMS,
                format!(
                    "swarm-qualified sender '{trimmed_from}' cannot be passed raw in 'from'; pass plain member name in 'from' with 'from_swarm'"
                ),
            ));
        }

        if let Some(source_swarm_id) = from_swarm {
            validate_id_slug("from_swarm", source_swarm_id.as_str())?;
            // `coordinator` is a reserved member role in `is_reserved_system_slug` (so workers
            // cannot claim it in `swarm.add`), but it IS a real swarm member that legitimately
            // posts cross-swarm. Reject only non-member reserved system/owner/broadcast actors.
            if epsilon_core::is_authorized_system_actor(trimmed_from)
                || (epsilon_core::is_reserved_system_slug(trimmed_from)
                    && trimmed_from != epsilon_core::COORDINATOR_NAME)
            {
                return Err(RpcError::new(
                    RpcError::INVALID_PARAMS,
                    format!(
                        "reserved system/owner actor '{trimmed_from}' cannot specify 'from_swarm'"
                    ),
                ));
            }
            if trimmed_from
                .chars()
                .any(|c| c.is_control() || c.is_whitespace() || matches!(c, '/' | ':' | '@'))
            {
                return Err(RpcError::new(
                    RpcError::INVALID_PARAMS,
                    format!(
                        "cross-swarm board sender '{trimmed_from}' must not contain whitespace, control characters, '/', ':', or '@'"
                    ),
                ));
            }

            if source_swarm_id == target_swarm_id {
                return Ok(ResolvedBoardSender {
                    effective_from: trimmed_from.to_owned(),
                    is_cross_swarm: false,
                });
            }

            let source_swarm_arc = self
                .swarms
                .lock()
                .await
                .get(source_swarm_id)
                .cloned()
                .ok_or_else(|| {
                    RpcError::new(
                        error_codes::NOT_FOUND,
                        format!(
                            "unknown source swarm '{source_swarm_id}' for cross-swarm board post from '{trimmed_from}' to '{target_swarm_id}'"
                        ),
                    )
                })?;

            // Lock `source_swarm_arc` in a narrow lexical scope and drop it before returning so two
            // swarm locks are NEVER held simultaneously.
            let source_project = {
                let source_swarm = source_swarm_arc.lock().await;
                if source_swarm.roster().archived {
                    return Err(RpcError::new(
                        error_codes::INVALID_STATE,
                        format!(
                            "archived source swarm '{source_swarm_id}' cannot post cross-swarm to '{target_swarm_id}'"
                        ),
                    ));
                }
                let Some(member) = source_swarm.member(trimmed_from) else {
                    return Err(RpcError::new(
                        error_codes::NOT_FOUND,
                        format!(
                            "unknown swarm member '{trimmed_from}' in source swarm '{source_swarm_id}' (cannot post cross-swarm to '{target_swarm_id}')"
                        ),
                    ));
                };
                if member.state == MemberState::Killed {
                    return Err(RpcError::new(
                        error_codes::INVALID_STATE,
                        format!(
                            "killed member '{trimmed_from}' in source swarm '{source_swarm_id}' cannot post cross-swarm to '{target_swarm_id}'"
                        ),
                    ));
                }
                source_swarm.roster().project.clone()
            };

            // Enforce `Sealed` project boundary containment (`PR-08`): reject cross-swarm
            // `board.post` whenever source and target do not belong to the same project and either
            // side belongs to a `Sealed` project.
            let target_project = self.swarm_project_for(target_swarm_id).await;
            if source_project != target_project {
                let source_sealed = match source_project.as_ref() {
                    Some(slug) => self.is_project_sealed(slug).await,
                    None => false,
                };
                let target_sealed = match target_project.as_ref() {
                    Some(slug) => self.is_project_sealed(slug).await,
                    None => false,
                };
                if source_sealed || target_sealed {
                    return Err(RpcError::new(
                        error_codes::INVALID_STATE,
                        format!(
                            "cross-swarm board.post from '{source_swarm_id}' to '{target_swarm_id}' rejected: cannot cross a Sealed project boundary"
                        ),
                    ));
                }
            }

            return Ok(ResolvedBoardSender {
                effective_from: format!("swarm:{source_swarm_id}/{trimmed_from}"),
                is_cross_swarm: true,
            });
        }

        Ok(ResolvedBoardSender {
            effective_from: trimmed_from.to_owned(),
            is_cross_swarm: false,
        })
    }

    pub(crate) fn enter_cross_swarm_actor_guard<'a>(
        swarm: &'a mut SwarmManager,
        sender: &ResolvedBoardSender,
    ) -> Result<ScopedCrossSwarmActorGuard<'a>, RpcError> {
        ScopedCrossSwarmActorGuard::enter(swarm, sender)
    }

    pub(crate) fn map_board_sender_core_err(
        err: CoreError,
        target_swarm_id: &SwarmId,
        sender: &str,
    ) -> RpcError {
        map_board_sender_core_err(err, target_swarm_id, sender)
    }

    pub(crate) async fn rpc_board_post_resolved(
        self: &Arc<Self>,
        swarm_id: SwarmId,
        sender: ResolvedBoardSender,
        body: String,
        explicit_to: Vec<String>,
        urgent: bool,
    ) -> Result<Value, RpcError> {
        let swarm_arc = self.get_swarm(&swarm_id).await?;
        let bus_kp = self.load_or_generate_bus_identity_key().await?;
        let author_peer = bus_kp.peer_id();
        let (message, wake_ups, member_meta, wakeup_guards) = {
            let mut swarm = swarm_arc.lock().await;
            let guard = ScopedCrossSwarmActorGuard::enter(&mut swarm, &sender)?;
            let (msg, _env, wakes) = guard
                .swarm
                .post_board_signed(
                    &sender.effective_from,
                    body,
                    &explicit_to,
                    urgent,
                    author_peer,
                    &bus_kp,
                    &Ed25519Verifier,
                )
                .await
                .map_err(|err| map_board_sender_core_err(err, &swarm_id, &sender.effective_from))?;
            let mut meta = BTreeMap::new();
            let mut guards = Vec::with_capacity(wakes.len());
            for w in &wakes {
                if let Some(m) = guard.swarm.member(&w.member) {
                    if m.host_peer.is_some() {
                        continue;
                    }
                    guards.push(self.begin_session_wakeup(&w.session_id));
                    meta.insert(
                        w.member.clone(),
                        (
                            m.workspace_path.clone(),
                            guard.swarm.member_session_path(&w.member),
                        ),
                    );
                }
            }
            (msg, wakes, meta, guards)
        };

        self.deliver_board_wakeups(
            &swarm_id,
            &sender.effective_from,
            message.seq,
            &wake_ups,
            &member_meta,
            wakeup_guards,
        )
        .await
        .map_err(map_core_err)?;

        self.flush_swarm_events(&swarm_id).await;
        self.notify_swarm_activity(&swarm_id).await;
        self.sync_swarm_stall_status(&swarm_id).await;
        Ok(json!({
            "message": message,
            "wake_ups": wake_ups,
        }))
    }

    #[allow(dead_code)]
    pub(crate) async fn rpc_board_post(self: &Arc<Self>, params: Value) -> Result<Value, RpcError> {
        let params: BoardPostParams = parse_params(params)?;
        validate_id_slug("swarm_id", params.swarm_id.as_str())?;
        let sender = self
            .resolve_and_authorize_board_sender(&params.swarm_id, &params.from, None)
            .await?;
        self.rpc_board_post_resolved(
            params.swarm_id,
            sender,
            params.body,
            params.to.unwrap_or_default(),
            params.urgent.unwrap_or(false),
        )
        .await
    }

    pub(crate) async fn rpc_board_tail(&self, mut params: Value) -> Result<Value, RpcError> {
        let caller = self.extract_caller_kind_from_params(&mut params)?;
        let params: BoardTailParams = parse_params(params)?;
        validate_id_slug("swarm_id", params.swarm_id.as_str())?;
        let swarm_arc = self.get_swarm(&params.swarm_id).await?;
        let target_project = self.swarm_owning_project(&params.swarm_id).await;
        let not_found_msg = format!("swarm '{}' not found", params.swarm_id);
        self.enforce_single_voice_and_project_boundary(
            &caller,
            target_project.as_ref(),
            false,
            "board.tail",
            Some(&not_found_msg),
        )
        .await?;
        let (messages, last_seq, contiguous_read_since, caller_session_id) = {
            let mut swarm = swarm_arc.lock().await;
            let since_seq = params.since_seq.unwrap_or(0);
            let canonical = params.canonical.unwrap_or(false);
            let mut messages = if canonical {
                swarm
                    .canonical_board_messages()
                    .into_iter()
                    .filter(|m| m.seq > since_seq)
                    .collect()
            } else {
                swarm.board_tail(since_seq)
            };
            let last_seq = swarm.last_board_seq();
            let (truncated, dropped_last_seq) = if let Some(limit) = params.limit {
                if messages.len() > limit {
                    let drop_count = messages.len() - limit;
                    let last_dropped = messages[drop_count - 1].seq;
                    messages.drain(..drop_count);
                    (true, Some(last_dropped))
                } else {
                    (false, None)
                }
            } else {
                (false, None)
            };

            let caller_member = match &caller {
                CallerKind::Agent(identity)
                    if identity.swarm_id.as_ref() == Some(&params.swarm_id) =>
                {
                    identity.member_name.as_deref().and_then(|member_name| {
                        swarm
                            .member(member_name)
                            .filter(|m| {
                                m.session_id == identity.session_id
                                    && m.state != MemberState::Killed
                                    && m.host_peer.is_none()
                            })
                            .map(|_| (member_name.to_owned(), identity.session_id.clone()))
                    })
                }
                _ => None,
            };

            let contiguous_read_since = if params.limit == Some(0) || (canonical && truncated) {
                None
            } else {
                Some(dropped_last_seq.unwrap_or(since_seq))
            };

            // Enforce `<= 4 MiB` response frame guard BEFORE mutating the member's board cursor
            // (`[Q-BOARD-TAIL-CAUSAL-FRAME]`, `PR-08`).
            let candidate_payload = json!({
                "swarm_id": params.swarm_id,
                "last_seq": last_seq,
                "messages": &messages,
            });
            let encoded_len = serde_json::to_vec(&candidate_payload)
                .map(|b| b.len())
                .unwrap_or(usize::MAX);
            if encoded_len > epsilon_proto::MAX_BOARD_READ_FRAME_BYTES {
                return Err(RpcError::new(
                    RpcError::INVALID_PARAMS,
                    format!(
                        "board.tail response ({encoded_len} bytes) exceeded maximum frame budget ({} bytes); narrow query with 'since_seq' or 'limit'",
                        epsilon_proto::MAX_BOARD_READ_FRAME_BYTES
                    ),
                ));
            }

            let caller_session_id = if let Some((member_name, session_id)) = caller_member {
                if let Some(effective_since_seq) = contiguous_read_since {
                    swarm
                        .advance_member_board_cursor(
                            &member_name,
                            &session_id,
                            effective_since_seq,
                            last_seq,
                        )
                        .await
                        .map_err(map_core_err)?;
                }
                Some(session_id)
            } else {
                None
            };

            (messages, last_seq, contiguous_read_since, caller_session_id)
        };

        if let Some(session_id) = caller_session_id {
            let returned_seqs: BTreeSet<u64> = messages.iter().map(|m| m.seq).collect();
            self.record_board_tail_read(
                &session_id,
                &params.swarm_id,
                contiguous_read_since,
                last_seq,
                &returned_seqs,
            )
            .await;
        }

        Ok(json!({
            "swarm_id": params.swarm_id,
            "last_seq": last_seq,
            "messages": messages,
        }))
    }

    pub(super) fn swarm_deps_with_override(
        &self,
        override_slot: Arc<StdMutex<Option<String>>>,
    ) -> SwarmDeps {
        SwarmDeps {
            clock: Arc::clone(&self.clock),
            rng: Arc::clone(&self.rng),
            fs: Arc::clone(&self.fs),
            workspace: Arc::new(InheritOverrideWorkspaceBackend {
                inner: Arc::clone(&self.workspace),
                override_dir: override_slot,
            }),
        }
    }

    pub(super) fn register_swarm_workspace_override(
        &self,
        swarm_id: SwarmId,
        slot: Arc<StdMutex<Option<String>>>,
    ) {
        self.swarm_workspace_overrides
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .insert(swarm_id, slot);
    }

    pub(super) fn activate_swarm_workspace_override(
        &self,
        swarm_id: &SwarmId,
        dir: String,
    ) -> Option<WorkspaceOverrideGuard> {
        let slot = self
            .swarm_workspace_overrides
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .get(swarm_id)
            .cloned()?;
        *slot.lock().unwrap_or_else(|poisoned| poisoned.into_inner()) = Some(dir);
        Some(WorkspaceOverrideGuard { slot })
    }

    pub(super) fn wire_swarm_events(
        self: &Arc<Self>,
        manager: &mut SwarmManager,
        swarm_id: SwarmId,
    ) {
        let (ev_tx, mut ev_rx) = futures::channel::mpsc::unbounded::<DaemonEvent>();
        let (flush_tx, mut flush_rx) = mpsc::unbounded_channel::<oneshot::Sender<()>>();
        manager.set_event_sink(Some(ev_tx));
        {
            let mut flushers = self
                .swarm_event_flushers
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            flushers.insert(swarm_id.clone(), flush_tx);
        }
        let events = Arc::clone(&self.events);
        tokio::spawn(async move {
            loop {
                tokio::select! {
                    biased;
                    maybe_event = ev_rx.next() => {
                        match maybe_event {
                            Some(event) => {
                                events.publish(EventScope::Swarm(swarm_id.clone()), event);
                            }
                            None => break,
                        }
                    }
                    maybe_ack = flush_rx.recv() => {
                        while let Ok(event) = ev_rx.try_recv() {
                            events.publish(EventScope::Swarm(swarm_id.clone()), event);
                        }
                        if let Some(ack) = maybe_ack {
                            let _ = ack.send(());
                        }
                    }
                }
            }
        });
    }

    pub(crate) fn begin_session_wakeup(self: &Arc<Self>, session_id: &SessionId) -> WakeupGuard {
        let mut map = self
            .waking_sessions
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        *map.entry(session_id.clone()).or_insert(0) += 1;
        WakeupGuard {
            state: Arc::clone(self),
            session_id: session_id.clone(),
        }
    }

    pub(super) fn end_session_wakeup(&self, session_id: &SessionId) {
        let mut map = self
            .waking_sessions
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if let Some(count) = map.get_mut(session_id) {
            if *count <= 1 {
                map.remove(session_id);
            } else {
                *count -= 1;
            }
        }
    }

    pub(super) fn is_session_waking(&self, session_id: &SessionId) -> bool {
        self.waking_sessions
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .contains_key(session_id)
    }

    pub(crate) async fn deliver_board_wakeups(
        self: &Arc<Self>,
        swarm_id: &SwarmId,
        from: &str,
        message_seq: u64,
        wake_ups: &[WakeUpDelivery],
        member_meta: &BTreeMap<String, (String, String)>,
        wakeup_guards: Vec<WakeupGuard>,
    ) -> CoreResult<()> {
        self.deliver_board_wakeups_reporting(
            swarm_id,
            from,
            message_seq,
            wake_ups,
            member_meta,
            wakeup_guards,
        )
        .await
        .map(|_| ())
    }

    /// Deliver local Board wake-ups and return the exact member names whose live local sessions
    /// received delivery (either newly enqueued or already satisfied via `board.tail`, excluding
    /// remote proxies `host_peer.is_some()`, concurrently killed sessions, and failed session loads).
    pub(crate) async fn deliver_board_wakeups_reporting(
        self: &Arc<Self>,
        swarm_id: &SwarmId,
        from: &str,
        message_seq: u64,
        wake_ups: &[WakeUpDelivery],
        member_meta: &BTreeMap<String, (String, String)>,
        mut wakeup_guards: Vec<WakeupGuard>,
    ) -> CoreResult<Vec<String>> {
        let (board_entry, remote_proxies) =
            if let Some(swarm_arc) = self.swarms.lock().await.get(swarm_id).cloned() {
                let swarm = swarm_arc.lock().await;
                let entry = swarm
                    .board_entries(message_seq.saturating_sub(1))
                    .into_iter()
                    .find(|e| e.seq == message_seq);
                let proxies: BTreeSet<String> = swarm
                    .roster()
                    .members
                    .iter()
                    .filter(|(_, m)| m.host_peer.is_some())
                    .map(|(name, _)| name.clone())
                    .collect();
                (entry, proxies)
            } else {
                (None, BTreeSet::new())
            };

        let mut delivered: Vec<String> = Vec::new();
        let mut first_error: Option<CoreError> = None;
        for delivery in wake_ups {
            let wakeup_guard = wakeup_guards
                .iter()
                .position(|g| g.session_id == delivery.session_id)
                .map(|idx| wakeup_guards.remove(idx));
            if remote_proxies.contains(&delivery.member)
                || self.is_session_killed(&delivery.session_id)
            {
                drop(wakeup_guard);
                continue;
            }
            {
                let mut sched = self.scheduler.lock().await;
                let cancelled = match board_entry.as_ref() {
                    Some(entry) => sched.notify_board_entry(&delivery.session_id, entry),
                    None => sched.notify_message(&delivery.session_id, from),
                };
                if !cancelled.is_empty() {
                    let path = self.config.scheduler_path.to_string_lossy().into_owned();
                    let _ = sched.save(self.fs.as_ref(), &path).await;
                }
            }

            let existing_record = self
                .sessions
                .lock()
                .await
                .get(&delivery.session_id)
                .cloned();
            let record = match existing_record {
                Some(r) => r,
                None => {
                    if let Some((ws_path, sess_path)) = member_meta.get(&delivery.member) {
                        match self
                            .load_swarm_member_session(
                                swarm_id,
                                &delivery.member,
                                ws_path,
                                sess_path,
                            )
                            .await
                        {
                            Ok(r) => r,
                            Err(err) => {
                                tracing::warn!(
                                    swarm_id = %swarm_id,
                                    member = %delivery.member,
                                    error = %err,
                                    "failed to load swarm member session for board wake-up; continuing delivery to remaining local recipients"
                                );
                                drop(wakeup_guard);
                                first_error.get_or_insert(err);
                                continue;
                            }
                        }
                    } else {
                        drop(wakeup_guard);
                        continue;
                    }
                }
            };

            if self.is_session_killed(&record.session_id) {
                drop(wakeup_guard);
                continue;
            }
            self.enqueue_session_work_with_wakeup(
                record,
                PendingSessionWork::SwarmMention {
                    swarm_id: swarm_id.clone(),
                    from: from.to_owned(),
                    board_seq: message_seq,
                    unread_messages: delivery.unread_messages.clone(),
                    idempotency_key: None,
                },
                delivery.delivery_mode == WakeUpMode::QueueSteer,
                wakeup_guard,
            );
            delivered.push(delivery.member.clone());
        }
        if let Some(err) = first_error {
            return Err(err);
        }
        Ok(delivered)
    }

    fn roster_member_states(swarm: &SwarmManager) -> BTreeMap<String, MemberState> {
        swarm
            .roster()
            .members
            .iter()
            .map(|(name, member)| (name.clone(), member.state))
            .collect()
    }

    fn predicted_post_kill_roster_states(
        swarm: &SwarmManager,
        killed_members: &BTreeSet<String>,
    ) -> BTreeMap<String, MemberState> {
        swarm
            .roster()
            .members
            .iter()
            .map(|(name, member)| {
                let state = if killed_members.contains(name) {
                    MemberState::Killed
                } else {
                    member.state
                };
                (name.clone(), state)
            })
            .collect()
    }

    async fn pre_suppress_obsoleted_swarm_wait_tasks(
        &self,
        swarm_id: &SwarmId,
        requester_session_id: &SessionId,
        killed_members: &BTreeSet<String>,
        post_kill_roster_states: &BTreeMap<String, MemberState>,
    ) -> Vec<TaskId> {
        let tasks = self.list_all_tasks(Some(requester_session_id)).await;
        let candidate_ids: Vec<TaskId> = tasks
            .into_iter()
            .filter(|task| task.state == TaskState::Running)
            .filter(|task| {
                parse_swarm_wait_task_target(&task.command, swarm_id).is_some_and(|target| {
                    is_swarm_wait_task_obsoleted(
                        &target,
                        swarm_id,
                        killed_members,
                        post_kill_roster_states,
                    )
                })
            })
            .map(|task| task.id)
            .collect();
        if candidate_ids.is_empty() {
            return Vec::new();
        }
        let mut suppressed = self
            .suppressed_task_wakeups
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let mut inserted = Vec::with_capacity(candidate_ids.len());
        for tid in candidate_ids {
            if suppressed.insert(tid.clone()) {
                inserted.push(tid);
            }
        }
        inserted
    }

    fn rollback_suppressed_swarm_wait_tasks(&self, task_ids: &[TaskId]) {
        if task_ids.is_empty() {
            return;
        }
        let mut suppressed = self
            .suppressed_task_wakeups
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        for tid in task_ids {
            suppressed.remove(tid);
        }
    }

    async fn finalize_obsoleted_swarm_wait_tasks(
        &self,
        swarm_id: &SwarmId,
        requester_session_id: &SessionId,
        killed_members: &BTreeSet<String>,
        post_kill_roster_states: &BTreeMap<String, MemberState>,
        pre_suppressed: &[TaskId],
    ) {
        // 1. Collect all running obsoleted `swarm wait` tasks (union of pre_suppressed + fresh scan).
        let mut target_ids: BTreeSet<TaskId> = pre_suppressed.iter().cloned().collect();
        let current_tasks = self.list_all_tasks(Some(requester_session_id)).await;
        for task in current_tasks {
            if task.state == TaskState::Running
                && parse_swarm_wait_task_target(&task.command, swarm_id).is_some_and(|target| {
                    is_swarm_wait_task_obsoleted(
                        &target,
                        swarm_id,
                        killed_members,
                        post_kill_roster_states,
                    )
                })
            {
                self.suppressed_task_wakeups
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner())
                    .insert(task.id.clone());
                target_ids.insert(task.id);
            }
        }

        // 2. Silently tear down running obsoleted `swarm wait` tasks while publishing honest
        //    `TaskExited` observability.
        for tid in &target_ids {
            if let Some(os_runner) = &self.os_process {
                if let Ok((updated, transitioned, _)) =
                    os_runner.kill_task_with_outcome(tid, false).await
                    && transitioned
                {
                    self.suppressed_task_wakeups
                        .lock()
                        .unwrap_or_else(|poisoned| poisoned.into_inner())
                        .remove(tid);
                    self.record_task(updated.clone());
                    self.events.publish(
                        EventScope::Session(requester_session_id.clone()),
                        DaemonEvent::TaskExited { task: updated },
                    );
                }
            } else {
                let before = self.process.task_status(tid).await.ok();
                let _ = self.process.kill_task(tid).await;
                if let Ok(updated) = self.process.task_status(tid).await {
                    self.record_task(updated.clone());
                    if before
                        .as_ref()
                        .is_some_and(|b| b.state == TaskState::Running)
                        && updated.state == TaskState::Killed
                    {
                        self.suppressed_task_wakeups
                            .lock()
                            .unwrap_or_else(|poisoned| poisoned.into_inner())
                            .remove(tid);
                        self.events.publish(
                            EventScope::Session(requester_session_id.clone()),
                            DaemonEvent::TaskExited { task: updated },
                        );
                    }
                }
            }
        }

        // 3. Prune already-queued stale `TaskCompleted` / `TaskCompletedBatch` entries for
        //    obsoleted `swarm wait` tasks from the requester's `dispatch.inbox` (Timeline B).
        let requester_record = self
            .sessions
            .lock()
            .await
            .get(requester_session_id)
            .cloned();
        if let Some(record) = requester_record {
            let mut pruned_tasks = Vec::new();
            {
                let mut dispatch = record
                    .dispatch
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner());
                let old_inbox = std::mem::take(&mut dispatch.inbox);
                for item in old_inbox {
                    match item {
                        PendingSessionWork::TaskCompleted {
                            task,
                            idempotency_key,
                        } => {
                            let obsolete = parse_swarm_wait_task_target(&task.command, swarm_id)
                                .is_some_and(|target| {
                                    is_swarm_wait_task_obsoleted(
                                        &target,
                                        swarm_id,
                                        killed_members,
                                        post_kill_roster_states,
                                    )
                                });
                            if obsolete {
                                pruned_tasks.push(task);
                            } else {
                                dispatch.inbox.push_back(PendingSessionWork::TaskCompleted {
                                    task,
                                    idempotency_key,
                                });
                            }
                        }
                        PendingSessionWork::TaskCompletedBatch(tasks) => {
                            let mut kept = Vec::with_capacity(tasks.len());
                            for task in tasks {
                                let obsolete =
                                    parse_swarm_wait_task_target(&task.command, swarm_id)
                                        .is_some_and(|target| {
                                            is_swarm_wait_task_obsoleted(
                                                &target,
                                                swarm_id,
                                                killed_members,
                                                post_kill_roster_states,
                                            )
                                        });
                                if obsolete {
                                    pruned_tasks.push(task);
                                } else {
                                    kept.push(task);
                                }
                            }
                            if !kept.is_empty() {
                                dispatch
                                    .inbox
                                    .push_back(PendingSessionWork::TaskCompletedBatch(kept));
                            }
                        }
                        other => dispatch.inbox.push_back(other),
                    }
                }
            }
            for task in pruned_tasks {
                self.events.publish(
                    EventScope::Session(requester_session_id.clone()),
                    DaemonEvent::TaskExited { task },
                );
            }
        }

        self.drain_notify.notify_waiters();
    }

    pub(crate) async fn notify_swarm_activity(&self, swarm_id: &SwarmId) {
        self.scheduler.lock().await.notify_swarm_activity(swarm_id);
    }

    /// Emit a signed typed Board `Event` (`BoardEventKind`) onto a loaded swarm's Board and
    /// evaluate any `cancel_on` schedule hooks matching that event (`OPP-13`, ADR 0021).
    pub(crate) async fn emit_swarm_board_event(
        &self,
        swarm_id: &SwarmId,
        event_kind: epsilon_proto::BoardEventKind,
        summary: String,
        details: BTreeMap<String, String>,
    ) {
        let Some(swarm_arc) = self.swarms.lock().await.get(swarm_id).cloned() else {
            return;
        };
        let Ok(bus_kp) = self.load_or_generate_bus_identity_key().await else {
            return;
        };
        let author_peer = bus_kp.peer_id();
        let (entry, member_sessions) = {
            let mut swarm = swarm_arc.lock().await;
            let Ok((entry, _env)) = swarm
                .post_board_event_signed(
                    epsilon_core::SYSTEM_ACTOR_NAME,
                    event_kind,
                    summary,
                    details,
                    None,
                    None,
                    author_peer,
                    &bus_kp,
                    &Ed25519Verifier,
                )
                .await
            else {
                return;
            };
            let sessions: Vec<SessionId> = swarm
                .roster()
                .members
                .values()
                .filter(|m| m.state != MemberState::Killed)
                .map(|m| m.session_id.clone())
                .collect();
            (entry, sessions)
        };

        let mut any_cancelled = false;
        {
            let mut sched = self.scheduler.lock().await;
            for sid in &member_sessions {
                if !sched.notify_board_entry(sid, &entry).is_empty() {
                    any_cancelled = true;
                }
            }
            if any_cancelled {
                let path = self.config.scheduler_path.to_string_lossy().into_owned();
                let _ = sched.save(self.fs.as_ref(), &path).await;
            }
        }
    }

    /// Find the loaded swarm owning `session_id`, if any (`OPP-13`).
    pub(crate) async fn find_swarm_id_for_session(
        &self,
        session_id: &SessionId,
    ) -> Option<SwarmId> {
        let swarm_arcs: Vec<(SwarmId, Arc<AsyncMutex<SwarmManager>>)> = self
            .swarms
            .lock()
            .await
            .iter()
            .map(|(k, v)| (k.clone(), Arc::clone(v)))
            .collect();
        for (swarm_id, swarm_arc) in swarm_arcs {
            let swarm = swarm_arc.lock().await;
            if swarm
                .roster()
                .members
                .values()
                .any(|m| &m.session_id == session_id)
            {
                return Some(swarm_id);
            }
        }
        None
    }

    pub(crate) async fn sync_swarm_stall_status(&self, swarm_id: &SwarmId) {
        let Some(swarm_arc) = self.swarms.lock().await.get(swarm_id).cloned() else {
            return;
        };
        let (all_waiting, has_active_workers, escalation_eligible) = {
            let swarm = swarm_arc.lock().await;
            let (all_waiting, has_active_workers) = swarm.stall_readiness();
            let escalation_eligible = swarm.has_unresolved_work_for_escalation();
            (all_waiting, has_active_workers, escalation_eligible)
        };
        let should_persist = {
            let mut sched = self.scheduler.lock().await;
            let was_pending = sched.has_pending_stall_escalation(swarm_id);
            sched.report_swarm_waiting_with_escalation(
                swarm_id,
                all_waiting,
                has_active_workers,
                escalation_eligible,
            );
            let now_pending = sched.has_pending_stall_escalation(swarm_id);
            was_pending != now_pending
        };
        if should_persist {
            let sched = self.scheduler.lock().await;
            let path = self.config.scheduler_path.to_string_lossy().into_owned();
            let _ = sched.save(self.fs.as_ref(), &path).await;
        }
    }

    pub(crate) async fn get_swarm(
        &self,
        swarm_id: &SwarmId,
    ) -> Result<Arc<AsyncMutex<SwarmManager>>, RpcError> {
        self.swarms
            .lock()
            .await
            .get(swarm_id)
            .cloned()
            .ok_or_else(|| {
                RpcError::new(
                    error_codes::NOT_FOUND,
                    format!("swarm '{swarm_id}' not found"),
                )
            })
    }
}

pub(super) struct WorkspaceOverrideGuard {
    pub(super) slot: Arc<StdMutex<Option<String>>>,
}

impl Drop for WorkspaceOverrideGuard {
    fn drop(&mut self) {
        *self
            .slot
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner()) = None;
    }
}

pub(super) struct InheritOverrideWorkspaceBackend {
    pub(super) inner: Arc<dyn WorkspaceBackend>,
    pub(super) override_dir: Arc<StdMutex<Option<String>>>,
}

#[async_trait]
impl WorkspaceBackend for InheritOverrideWorkspaceBackend {
    fn name(&self) -> &'static str {
        self.inner.name()
    }

    async fn detect(&self, repo_path: &str) -> CoreResult<bool> {
        self.inner.detect(repo_path).await
    }

    async fn create(
        &self,
        repo_path: &str,
        name: &str,
        mode: WorkspaceMode,
    ) -> CoreResult<WorkspaceHandle> {
        if mode == WorkspaceMode::Inherit {
            let override_path = self
                .override_dir
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .clone();
            if let Some(path) = override_path {
                return Ok(WorkspaceHandle {
                    name: name.to_owned(),
                    path,
                    branch: None,
                    mode: WorkspaceMode::Inherit,
                    backend: self.inner.name().to_owned(),
                });
            }
        }
        self.inner.create(repo_path, name, mode).await
    }

    async fn fork(&self, source: &WorkspaceHandle, new_name: &str) -> CoreResult<WorkspaceHandle> {
        self.inner.fork(source, new_name).await
    }

    async fn is_dirty(&self, handle: &WorkspaceHandle) -> CoreResult<DirtyStatus> {
        self.inner.is_dirty(handle).await
    }

    async fn is_dirty_with_merged_refs(
        &self,
        handle: &WorkspaceHandle,
        extra_merged_refs: &[String],
    ) -> CoreResult<DirtyStatus> {
        self.inner
            .is_dirty_with_merged_refs(handle, extra_merged_refs)
            .await
    }

    async fn remove(&self, handle: &WorkspaceHandle, force: bool) -> CoreResult<()> {
        self.inner.remove(handle, force).await
    }

    async fn remove_with_merged_refs(
        &self,
        handle: &WorkspaceHandle,
        force: bool,
        extra_merged_refs: &[String],
    ) -> CoreResult<()> {
        self.inner
            .remove_with_merged_refs(handle, force, extra_merged_refs)
            .await
    }

    async fn salvage(&self, handle: &WorkspaceHandle) -> CoreResult<SalvageReport> {
        self.inner.salvage(handle).await
    }
}

/// Parsed target of a background `epsilon swarm wait` task command.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct SwarmWaitTaskTarget {
    pub(super) swarm_id: SwarmId,
    pub(super) members: BTreeSet<String>,
    pub(super) any: bool,
}

fn tokenize_simple_shell_command(command: &str) -> Option<Vec<String>> {
    // Fail closed on any shell chaining, subshell, pipeline, redirection, backgrounding, or newline.
    if command.trim().is_empty()
        || command.contains("&&")
        || command.contains("||")
        || command.contains("$(")
        || command.contains([';', '|', '`', '\n', '\r', '>', '<', '&'])
    {
        return None;
    }

    let mut tokens = Vec::new();
    let mut current = String::new();
    let mut in_single = false;
    let mut in_double = false;
    let mut escaped = false;
    let mut saw_token_char = false;

    for ch in command.chars() {
        if escaped {
            current.push(ch);
            escaped = false;
            saw_token_char = true;
            continue;
        }
        if in_single {
            if ch == '\'' {
                in_single = false;
            } else {
                current.push(ch);
            }
            saw_token_char = true;
            continue;
        }
        if in_double {
            match ch {
                '"' => in_double = false,
                '\\' => escaped = true,
                _ => current.push(ch),
            }
            saw_token_char = true;
            continue;
        }
        match ch {
            '\'' => {
                in_single = true;
                saw_token_char = true;
            }
            '"' => {
                in_double = true;
                saw_token_char = true;
            }
            '\\' => {
                escaped = true;
                saw_token_char = true;
            }
            c if c.is_whitespace() => {
                if saw_token_char {
                    tokens.push(std::mem::take(&mut current));
                    saw_token_char = false;
                }
            }
            c => {
                current.push(c);
                saw_token_char = true;
            }
        }
    }

    if in_single || in_double || escaped {
        return None;
    }
    if saw_token_char {
        tokens.push(current);
    }
    Some(tokens)
}

fn parse_env_assignment(tok: &str) -> Option<(&str, &str)> {
    let (key, val) = tok.split_once('=')?;
    let mut chars = key.chars();
    let first = chars.next()?;
    if !(first.is_ascii_alphabetic() || first == '_') {
        return None;
    }
    if !chars.all(|c| c.is_ascii_alphanumeric() || c == '_') {
        return None;
    }
    Some((key, val))
}

/// Conservatively parse a simple single-command `epsilon ... swarm wait ...` invocation.
///
/// Fails closed (`None`) on any compound shell script, pipeline, subshell, redirection,
/// non-`epsilon` binary, or unrecognized flag so unrelated background tasks are NEVER suppressed.
pub(super) fn parse_swarm_wait_task_target(
    command: &str,
    default_swarm_id: &SwarmId,
) -> Option<SwarmWaitTaskTarget> {
    let tokens = tokenize_simple_shell_command(command)?;
    let mut idx = 0usize;
    let mut effective_default_swarm = default_swarm_id.clone();

    // Skip optional leading simple `KEY=VAL` environment assignments (respecting `EPSILON_SWARM`).
    while idx < tokens.len() {
        if let Some((key, val)) = parse_env_assignment(&tokens[idx]) {
            if key == "EPSILON_SWARM" && !val.trim().is_empty() {
                effective_default_swarm = SwarmId::from(val.trim());
            }
            idx += 1;
        } else {
            break;
        }
    }

    let bin = tokens.get(idx)?.as_str();
    if bin != "epsilon" && !bin.ends_with("/epsilon") {
        return None;
    }
    idx += 1;

    // Skip optional global flags before `swarm`.
    while idx < tokens.len() {
        let tok = tokens[idx].as_str();
        if tok == "swarm" {
            break;
        }
        match tok {
            "--no-autostart" | "--json" => {
                idx += 1;
            }
            "--socket" | "--home" | "--config" => {
                idx += 2;
                if idx > tokens.len() {
                    return None;
                }
            }
            t if t.starts_with("--socket=")
                || t.starts_with("--home=")
                || t.starts_with("--config=") =>
            {
                idx += 1;
            }
            _ => return None,
        }
    }

    if tokens.get(idx).map(String::as_str) != Some("swarm") {
        return None;
    }
    idx += 1;
    if tokens.get(idx).map(String::as_str) != Some("wait") {
        return None;
    }
    idx += 1;

    let mut explicit_swarm: Option<SwarmId> = None;
    let mut members: BTreeSet<String> = BTreeSet::new();
    let mut any = false;

    while idx < tokens.len() {
        let tok = tokens[idx].as_str();
        match tok {
            "--any" => {
                any = true;
                idx += 1;
            }
            "--json" | "--no-autostart" => {
                idx += 1;
            }
            "--swarm" | "-s" => {
                let val = tokens.get(idx + 1)?.trim();
                if val.is_empty() {
                    return None;
                }
                explicit_swarm = Some(SwarmId::from(val));
                idx += 2;
            }
            t if t.starts_with("--swarm=") => {
                let val = t.strip_prefix("--swarm=")?.trim();
                if val.is_empty() {
                    return None;
                }
                explicit_swarm = Some(SwarmId::from(val));
                idx += 1;
            }
            "--members" | "-m" => {
                let val = tokens.get(idx + 1)?;
                for part in val.split(',') {
                    let trimmed = part.trim();
                    if !trimmed.is_empty() {
                        members.insert(trimmed.to_owned());
                    }
                }
                idx += 2;
            }
            t if t.starts_with("--members=") => {
                let val = t.strip_prefix("--members=")?;
                for part in val.split(',') {
                    let trimmed = part.trim();
                    if !trimmed.is_empty() {
                        members.insert(trimmed.to_owned());
                    }
                }
                idx += 1;
            }
            "--timeout-ms" | "--socket" | "--home" | "--config" => {
                idx += 2;
                if idx > tokens.len() {
                    return None;
                }
            }
            t if t.starts_with("--timeout-ms=")
                || t.starts_with("--socket=")
                || t.starts_with("--home=")
                || t.starts_with("--config=") =>
            {
                idx += 1;
            }
            _ => return None,
        }
    }

    Some(SwarmWaitTaskTarget {
        swarm_id: explicit_swarm.unwrap_or(effective_default_swarm),
        members,
        any,
    })
}

/// Determine whether a parsed `epsilon swarm wait` task is obsoleted by killing `killed_members`
/// in `swarm_id`, given the post-kill roster member states.
pub(super) fn is_swarm_wait_task_obsoleted(
    target: &SwarmWaitTaskTarget,
    swarm_id: &SwarmId,
    killed_members: &BTreeSet<String>,
    post_kill_roster_states: &BTreeMap<String, MemberState>,
) -> bool {
    if &target.swarm_id != swarm_id || killed_members.is_empty() {
        return false;
    }
    if !target.members.is_empty() {
        let intersects_killed = target.members.iter().any(|m| killed_members.contains(m));
        if !intersects_killed {
            return false;
        }
        if !target.any {
            target
                .members
                .iter()
                .all(|m| post_kill_roster_states.get(m) == Some(&MemberState::Killed))
        } else {
            let has_clean_settlement = target.members.iter().any(|m| {
                matches!(
                    post_kill_roster_states.get(m),
                    Some(MemberState::Waiting | MemberState::Stopped)
                )
            });
            !has_clean_settlement
        }
    } else {
        // Watching all non-coordinator workers: obsoleted iff zero live non-coordinator workers remain.
        !post_kill_roster_states.iter().any(|(name, state)| {
            name != epsilon_core::COORDINATOR_NAME && *state != MemberState::Killed
        })
    }
}

#[cfg(test)]
mod swarm_wait_suppression_tests {
    use super::*;

    #[test]
    fn parse_swarm_wait_task_target_accepts_valid_and_rejects_compound_or_unrelated() {
        let default_sw = SwarmId::from("sw-default");

        let parsed = parse_swarm_wait_task_target(
            "/usr/local/bin/epsilon --no-autostart --socket /tmp/d.sock swarm wait --members w1,w2 --timeout-ms 5000 --json",
            &default_sw,
        )
        .expect("valid swarm wait");
        assert_eq!(parsed.swarm_id, default_sw);
        assert_eq!(
            parsed.members,
            BTreeSet::from(["w1".to_owned(), "w2".to_owned()])
        );
        assert!(!parsed.any);

        let parsed_explicit = parse_swarm_wait_task_target(
            "epsilon swarm wait -s sw-other -m w1 --members=w3 --any",
            &default_sw,
        )
        .expect("explicit swarm and repeatable members");
        assert_eq!(parsed_explicit.swarm_id, SwarmId::from("sw-other"));
        assert_eq!(
            parsed_explicit.members,
            BTreeSet::from(["w1".to_owned(), "w3".to_owned()])
        );
        assert!(parsed_explicit.any);

        // Compound scripts, pipelines, redirections, and other subcommands MUST fail closed.
        assert_eq!(
            parse_swarm_wait_task_target(
                "epsilon swarm wait --members w1 && echo done",
                &default_sw
            ),
            None
        );
        assert_eq!(
            parse_swarm_wait_task_target("epsilon swarm wait --members w1; echo done", &default_sw),
            None
        );
        assert_eq!(
            parse_swarm_wait_task_target("epsilon swarm wait --members w1 | cat", &default_sw),
            None
        );
        assert_eq!(
            parse_swarm_wait_task_target("epsilon swarm wait --members w1 > out.json", &default_sw),
            None
        );
        assert_eq!(
            parse_swarm_wait_task_target("epsilon swarm status", &default_sw),
            None
        );
        assert_eq!(parse_swarm_wait_task_target("sleep 10", &default_sw), None);
    }

    #[test]
    fn is_swarm_wait_task_obsoleted_respects_partial_kills_any_and_all_workers() {
        let sw = SwarmId::from("sw-1");
        let other_sw = SwarmId::from("sw-2");

        // Partial kill on `--members w1,w2` while w2 is still Working -> NOT obsoleted.
        let target_all = SwarmWaitTaskTarget {
            swarm_id: sw.clone(),
            members: BTreeSet::from(["w1".to_owned(), "w2".to_owned()]),
            any: false,
        };
        let killed_w1 = BTreeSet::from(["w1".to_owned()]);
        let states_partial = BTreeMap::from([
            ("coordinator".to_owned(), MemberState::Working),
            ("w1".to_owned(), MemberState::Killed),
            ("w2".to_owned(), MemberState::Working),
        ]);
        assert!(!is_swarm_wait_task_obsoleted(
            &target_all,
            &sw,
            &killed_w1,
            &states_partial
        ));

        // Killing w2 when w1 is already Killed -> obsoleted!
        let killed_w2 = BTreeSet::from(["w2".to_owned()]);
        let states_both_killed = BTreeMap::from([
            ("coordinator".to_owned(), MemberState::Working),
            ("w1".to_owned(), MemberState::Killed),
            ("w2".to_owned(), MemberState::Killed),
        ]);
        assert!(is_swarm_wait_task_obsoleted(
            &target_all,
            &sw,
            &killed_w2,
            &states_both_killed
        ));

        // Wrong swarm -> never obsoleted.
        assert!(!is_swarm_wait_task_obsoleted(
            &target_all,
            &other_sw,
            &killed_w2,
            &states_both_killed
        ));

        // `--any` with w1 Killed and w2 Waiting -> NOT obsoleted (w2 cleanly settled).
        let target_any = SwarmWaitTaskTarget {
            swarm_id: sw.clone(),
            members: BTreeSet::from(["w1".to_owned(), "w2".to_owned()]),
            any: true,
        };
        let states_w2_waiting = BTreeMap::from([
            ("coordinator".to_owned(), MemberState::Working),
            ("w1".to_owned(), MemberState::Killed),
            ("w2".to_owned(), MemberState::Waiting),
        ]);
        assert!(!is_swarm_wait_task_obsoleted(
            &target_any,
            &sw,
            &killed_w1,
            &states_w2_waiting
        ));
        // `--any` with w1 Killed and w2 still Working -> obsoleted (no clean settlement).
        assert!(is_swarm_wait_task_obsoleted(
            &target_any,
            &sw,
            &killed_w1,
            &states_partial
        ));

        // Empty `--members` (all workers): only obsoleted when zero live workers remain.
        let target_empty = SwarmWaitTaskTarget {
            swarm_id: sw.clone(),
            members: BTreeSet::new(),
            any: false,
        };
        assert!(!is_swarm_wait_task_obsoleted(
            &target_empty,
            &sw,
            &killed_w1,
            &states_partial
        ));
        assert!(is_swarm_wait_task_obsoleted(
            &target_empty,
            &sw,
            &killed_w2,
            &states_both_killed
        ));
    }
}
