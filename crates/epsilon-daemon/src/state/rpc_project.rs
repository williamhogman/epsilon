//! Project registry, user-agent lifecycle JSON-RPC handlers, and per-project token budget tracking.

use std::sync::Arc;

use epsilon_core::{
    AgentLoop, AgentLoopConfig, CoreError, CoreResult, CreateProjectRequest, SwarmManager,
    UpdateProjectRequest, build_user_agent_system_prompt, validate_project_slug,
};
use epsilon_proto::{
    MemberState, ProjectSlug, PromptMode, RpcError, SwarmId, TokenBudget, TokenUsage,
};
use serde_json::{Value, json};
use tokio::sync::{Mutex as AsyncMutex, oneshot};
use tracing::warn;

use super::params::{
    EmptyParams, ModelInput, ProjectCreateParams, ProjectSlugParams, ProjectUpdateParams,
    UserAgentInitParams, UserAgentMigrateParams, UserAgentPromptParams, map_core_err,
    parse_optional_params, parse_params, validate_model_config_rpc,
};
use super::rpc_session::extract_last_assistant_text;
use super::{DaemonState, PendingSessionWork, SessionRecord};

impl DaemonState {
    pub(super) async fn rpc_project_create(&self, params: Value) -> Result<Value, RpcError> {
        let params: ProjectCreateParams = parse_params(params)?;
        validate_project_slug(params.slug.as_str()).map_err(map_core_err)?;
        let title = match params.title {
            Some(t) => t,
            None => params.slug.as_str().to_owned(),
        };
        let default_model = match params.default_model {
            Some(m) => {
                let cfg = m.into_config();
                validate_model_config_rpc(&cfg)?;
                Some(cfg)
            }
            None => None,
        };
        let token_budget = match (
            params.token_budget,
            params.max_total_tokens,
            params.max_prompt_tokens,
            params.max_output_tokens,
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

        let record = self
            .project_store
            .lock()
            .await
            .create(CreateProjectRequest {
                slug: params.slug,
                title,
                repo_path: params.repo_path,
                default_model,
                token_budget,
                mcp_config_path: params.mcp_config_path,
                skills_paths: params.skills_paths.unwrap_or_default(),
            })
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
        let params: ProjectSlugParams = parse_params(params)?;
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
        let record = self
            .project_store
            .lock()
            .await
            .update(
                params.slug.as_str(),
                UpdateProjectRequest {
                    title: params.title,
                    repo_path: params.repo_path,
                    default_model,
                    token_budget: params.token_budget,
                    mcp_config_path: params.mcp_config_path,
                    skills_paths: params.skills_paths,
                },
            )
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

        let project = self
            .project_store
            .lock()
            .await
            .delete(params.slug.as_str())
            .await
            .map_err(map_core_err)?;
        Ok(json!({ "project": project }))
    }

    pub(super) async fn rpc_user_agent_init(&self, params: Value) -> Result<Value, RpcError> {
        let params: UserAgentInitParams = parse_params(params)?;
        let model = params
            .model
            .map(ModelInput::into_config)
            .unwrap_or_else(|| self.config.default_model.clone());
        validate_model_config_rpc(&model)?;
        let record = self
            .user_agent_store
            .lock()
            .await
            .init_pinned(params.server_id, model)
            .await
            .map_err(map_core_err)?;
        Ok(json!({ "user_agent": record }))
    }

    pub(super) async fn rpc_user_agent_status(&self, params: Value) -> Result<Value, RpcError> {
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

        // Hold `session_load_lock` across checking `self.sessions` and migrating `user_agent_store`
        // so a concurrent `ensure_user_agent_session_loaded` can never load a stale pre-migration
        // epoch system prompt. Lock hierarchy: `session_load_lock` -> `record.agent` -> `user_agent_store`.
        let _load_guard = self.session_load_lock.lock().await;

        // Check if the User Agent session is currently loaded so we can serialize with any active
        // turn and refresh its system instruction atomically on migration.
        let current_sid = self
            .user_agent_store
            .lock()
            .await
            .status()
            .await
            .map_err(map_core_err)?
            .map(|r| r.session_id);

        let existing_record = match current_sid {
            Some(ref sid) => self.sessions.lock().await.get(sid).cloned(),
            None => None,
        };

        let mut agent_guard = if let Some(ref rec) = existing_record {
            Some(rec.agent.lock().await)
        } else {
            None
        };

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
            loop_cfg.system_instruction = Some(build_user_agent_system_prompt(&updated));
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

        Ok(json!({ "user_agent": updated }))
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
                expected_epoch: params.expected_epoch,
                done_tx,
            },
            mode == PromptMode::Steer,
        );

        if let Some(rx) = done_rx {
            let summary = rx
                .await
                .map_err(|_| {
                    RpcError::new(
                        RpcError::INTERNAL_ERROR,
                        "user-agent turn runner dropped before completing",
                    )
                })?
                .map_err(map_core_err)?;
            let reply = {
                let agent = record.agent.lock().await;
                extract_last_assistant_text(agent.tree())
            };
            return Ok(json!({
                "session_id": ua_record.session_id,
                "epoch": ua_record.epoch,
                "accepted": true,
                "mode": mode,
                "was_running": was_running,
                "reply": reply,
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
            "session_id": ua_record.session_id,
            "epoch": ua_record.epoch,
            "accepted": true,
            "mode": mode,
            "was_running": was_running,
        }))
    }

    pub(super) async fn swarm_project_slug(&self, swarm_id: &SwarmId) -> Option<ProjectSlug> {
        let swarm_arc = self.swarms.lock().await.get(swarm_id).cloned()?;
        let swarm = swarm_arc.lock().await;
        swarm.roster().project.clone()
    }

    pub(super) async fn check_session_project_budget(
        &self,
        record: &SessionRecord,
    ) -> CoreResult<Option<ProjectSlug>> {
        let Some(ref swarm_id) = record.swarm_id else {
            return Ok(None);
        };
        let Some(project_slug) = self.swarm_project_slug(swarm_id).await else {
            return Ok(None);
        };
        self.project_store
            .lock()
            .await
            .check_budget(project_slug.as_str())
            .await?;
        Ok(Some(project_slug))
    }

    pub(super) async fn record_session_project_usage(
        &self,
        record: &SessionRecord,
        usage: TokenUsage,
    ) {
        let Some(ref swarm_id) = record.swarm_id else {
            return;
        };
        let Some(project_slug) = self.swarm_project_slug(swarm_id).await else {
            return;
        };
        if let Err(err) = self
            .project_store
            .lock()
            .await
            .record_usage(project_slug.as_str(), usage)
            .await
        {
            warn!(
                "failed to record token usage for project '{}' (swarm '{}'): {err}",
                project_slug, swarm_id
            );
        }
    }
}
