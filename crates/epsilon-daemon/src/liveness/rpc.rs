//! Daemon JSON-RPC handlers for liveness observability and operator interventions (`#6`, `#11 §1.6`):
//! - `agent.health` (`ScopedRead`)
//! - `agent.forensics` (`ScopedRead`)
//! - `agent.snooze_grace` (`ProjectMutate`)
//! - `agent.nudge` (`OwnerAdmin`)
//! - `agent.unstick` (`OwnerAdmin`)
//! - `agent.salvage` (`OwnerAdmin`)

use std::sync::Arc;

use epsilon_proto::{
    AgentHealthSnapshot, DaemonEvent, EventScope, FaultClass, LivenessConfidence, LivenessTier,
    RpcError, SessionId, SignalCompleteness, WorktreeLivenessCheck,
};
use serde::Deserialize;
use serde_json::{Value, json};

use crate::error_codes;
use crate::state::{DaemonState, map_core_err};

#[derive(Debug, Default, Deserialize)]
struct AgentHealthParams {
    #[serde(default)]
    session_id: Option<String>,
    #[serde(default)]
    refresh: bool,
}

#[derive(Debug, Deserialize)]
struct AgentForensicsParams {
    session_id: String,
    #[serde(default)]
    bundle_id: Option<String>,
    #[serde(default)]
    capture_now: bool,
}

#[derive(Debug, Deserialize)]
struct AgentSnoozeGraceParams {
    session_id: String,
    #[serde(default)]
    duration_ms: Option<u64>,
    #[serde(default)]
    until_tool_exit: bool,
    #[serde(default)]
    reason: Option<String>,
}

#[derive(Debug, Deserialize)]
struct AgentNudgeParams {
    session_id: String,
    #[serde(default)]
    message: Option<String>,
}

#[derive(Debug, Deserialize)]
struct AgentUnstickParams {
    session_id: String,
    #[serde(default)]
    grace_ms: Option<u64>,
    #[serde(default)]
    reason: Option<String>,
}

#[derive(Debug, Deserialize)]
struct AgentSalvageParams {
    session_id: String,
    #[serde(default)]
    worktree_path: Option<String>,
    #[serde(default)]
    force: bool,
}

fn parse_params<T: for<'de> Deserialize<'de>>(params: Value, method: &str) -> Result<T, RpcError> {
    let val = if params.is_null() {
        Value::Object(Default::default())
    } else {
        params
    };
    serde_json::from_value(val).map_err(|err| {
        RpcError::new(
            RpcError::INVALID_PARAMS,
            format!("invalid params for '{method}': {err}"),
        )
    })
}

/// Dispatch any of the 6 Feature-1 `agent.*` liveness RPC methods.
pub(crate) async fn dispatch_liveness_rpc(
    state: &Arc<DaemonState>,
    method: &str,
    params: Value,
) -> Result<Value, RpcError> {
    match method {
        "agent.health" => rpc_agent_health(state, params).await,
        "agent.forensics" => rpc_agent_forensics(state, params).await,
        "agent.snooze_grace" => rpc_agent_snooze_grace(state, params).await,
        "agent.nudge" => rpc_agent_nudge(state, params).await,
        "agent.unstick" => rpc_agent_unstick(state, params).await,
        "agent.salvage" => rpc_agent_salvage(state, params).await,
        _ => Err(RpcError::new(
            RpcError::METHOD_NOT_FOUND,
            format!("unknown liveness rpc method '{method}'"),
        )),
    }
}

async fn rpc_agent_health(state: &Arc<DaemonState>, mut params: Value) -> Result<Value, RpcError> {
    let caller = state.extract_caller_kind_from_params(&mut params)?;
    let req: AgentHealthParams = parse_params(params, "agent.health")?;
    let now_ms = state.clock().now_ms();
    let registry = state.os_process().and_then(|p| p.watchdog_registry());

    if req.refresh
        && let Some(reg) = registry.as_ref()
    {
        let reg_clone = Arc::clone(reg);
        let _ = tokio::task::spawn_blocking(move || reg_clone.sample_now_sync()).await;
    }

    if let Some(sid_raw) = req.session_id {
        let sid = SessionId::from(sid_raw);
        let target_project = state
            .resolve_session_owning_project_including_cos(&sid)
            .await;
        let not_found_msg = format!("session '{sid}' not found");
        state
            .enforce_single_voice_and_project_boundary(
                &caller,
                target_project.as_ref(),
                false,
                "agent.health",
                Some(&not_found_msg),
            )
            .await?;
        let snapshot = registry
            .as_ref()
            .and_then(|reg| reg.snapshot_health(&sid))
            .unwrap_or_else(|| idle_health_snapshot(sid.clone(), now_ms, registry.as_deref()));
        let badge = epsilon_core::project_agent_status_badge(&snapshot, now_ms);
        return Ok(json!({
            "session_id": sid,
            "health": snapshot,
            "badge": badge,
            "watchdog_mode": registry.as_ref().map(|r| r.watchdog_mode()).unwrap_or_default(),
            "enforcement_mode": registry.as_ref().map(|r| r.enforcement_mode()).unwrap_or_default(),
            "containment": registry.as_ref().map(|r| r.cgroup_manager().mode().as_str()).unwrap_or("non_cgroup_pidfd"),
        }));
    }

    let caller_is_global_cos = DaemonState::is_global_cos_caller(&caller);
    let caller_project_cos = DaemonState::caller_project_cos_slug(&caller);
    let sealed = if caller_is_global_cos {
        state.sealed_project_slugs().await
    } else {
        std::collections::BTreeSet::new()
    };

    let snapshots = registry
        .as_ref()
        .map(|reg| reg.list_health())
        .unwrap_or_default();
    let mut entries: Vec<Value> = Vec::with_capacity(snapshots.len());
    for snapshot in snapshots {
        if caller_project_cos.is_some() || caller_is_global_cos {
            let proj = state
                .resolve_session_owning_project_including_cos(&snapshot.session_id)
                .await;
            if let Some(ref cos_slug) = caller_project_cos {
                if proj.as_ref() != Some(cos_slug) {
                    continue;
                }
            } else if caller_is_global_cos && proj.as_ref().is_some_and(|p| sealed.contains(p)) {
                continue;
            }
        }
        let badge = epsilon_core::project_agent_status_badge(&snapshot, now_ms);
        entries.push(json!({
            "session_id": snapshot.session_id,
            "health": snapshot,
            "badge": badge,
        }));
    }
    Ok(json!({
        "sessions": entries,
        "watchdog_mode": registry.as_ref().map(|r| r.watchdog_mode()).unwrap_or_default(),
        "enforcement_mode": registry.as_ref().map(|r| r.enforcement_mode()).unwrap_or_default(),
        "containment": registry.as_ref().map(|r| r.cgroup_manager().mode().as_str()).unwrap_or("non_cgroup_pidfd"),
    }))
}

async fn rpc_agent_forensics(
    state: &Arc<DaemonState>,
    mut params: Value,
) -> Result<Value, RpcError> {
    let caller = state.extract_caller_kind_from_params(&mut params)?;
    let req: AgentForensicsParams = parse_params(params, "agent.forensics")?;
    let sid = SessionId::from(req.session_id);
    let not_found_msg = format!("session '{sid}' not found");
    if matches!(caller, crate::state::CallerKind::Agent(_)) && !state.session_exists(&sid).await {
        return Err(RpcError::new(error_codes::NOT_FOUND, &not_found_msg));
    }
    let target_project = state
        .resolve_session_owning_project_including_cos(&sid)
        .await;
    state
        .enforce_single_voice_and_project_boundary(
            &caller,
            target_project.as_ref(),
            false,
            "agent.forensics",
            Some(&not_found_msg),
        )
        .await?;
    let Some(reg) = state.os_process().and_then(|p| p.watchdog_registry()) else {
        return Ok(json!({ "session_id": sid, "forensic": Value::Null }));
    };

    let bundle = if req.capture_now {
        let reg_clone = Arc::clone(&reg);
        let sid_clone = sid.clone();
        let captured = tokio::task::spawn_blocking(move || {
            reg_clone.capture_forensics_bounded(
                &sid_clone,
                FaultClass::ToolSubprocessWedged,
                "on-demand agent.forensics capture".to_owned(),
            )
        })
        .await
        .map_err(|err| RpcError::new(RpcError::INTERNAL_ERROR, err.to_string()))?;

        state.events_hub().publish(
            EventScope::Session(sid.clone()),
            DaemonEvent::ForensicCaptured {
                session_id: sid.clone(),
                bundle_id: captured.bundle_id.clone(),
                status: captured.status.clone(),
                bundle_path: captured.bundle_path.clone(),
                bundle_sha256: captured.bundle_sha256.clone(),
                fault_class: captured.fault_class,
                summary: captured.summary.clone(),
            },
        );
        Some(captured)
    } else {
        reg.latest_forensic(&sid, req.bundle_id.as_deref())
    };

    Ok(json!({
        "session_id": sid,
        "forensic": bundle,
    }))
}

async fn rpc_agent_snooze_grace(
    state: &Arc<DaemonState>,
    mut params: Value,
) -> Result<Value, RpcError> {
    let caller = state.extract_caller_kind_from_params(&mut params)?;
    let req: AgentSnoozeGraceParams = parse_params(params, "agent.snooze_grace")?;
    let sid = SessionId::from(req.session_id);
    let not_found_msg = format!("session '{sid}' not found");
    if matches!(caller, crate::state::CallerKind::Agent(_)) && !state.session_exists(&sid).await {
        return Err(RpcError::new(error_codes::NOT_FOUND, &not_found_msg));
    }
    let target_project = state
        .resolve_session_owning_project_including_cos(&sid)
        .await;
    state
        .enforce_single_voice_and_project_boundary(
            &caller,
            target_project.as_ref(),
            true,
            "agent.snooze_grace",
            Some(&not_found_msg),
        )
        .await?;
    let now_ms = state.clock().now_ms();
    let Some(reg) = state.os_process().and_then(|p| p.watchdog_registry()) else {
        return Err(RpcError::new(
            RpcError::INTERNAL_ERROR,
            "watchdog registry unavailable for this daemon instance",
        ));
    };

    let snooze = reg
        .snooze_grace(
            &sid,
            req.duration_ms,
            req.until_tool_exit,
            req.reason,
            now_ms,
        )
        .map_err(|msg| RpcError::new(RpcError::INVALID_REQUEST, msg))?;

    Ok(json!({
        "session_id": sid,
        "grace_snooze": snooze,
    }))
}

async fn rpc_agent_nudge(state: &Arc<DaemonState>, mut params: Value) -> Result<Value, RpcError> {
    let caller = state.extract_caller_kind_from_params(&mut params)?;
    let req: AgentNudgeParams = parse_params(params, "agent.nudge")?;
    let sid = SessionId::from(req.session_id);
    let not_found_msg = format!("session '{sid}' not found");
    if matches!(caller, crate::state::CallerKind::Agent(_)) && !state.session_exists(&sid).await {
        return Err(RpcError::new(error_codes::NOT_FOUND, &not_found_msg));
    }
    let target_project = state
        .resolve_session_owning_project_including_cos(&sid)
        .await;
    state
        .enforce_single_voice_and_project_boundary(
            &caller,
            target_project.as_ref(),
            true,
            "agent.nudge",
            Some(&not_found_msg),
        )
        .await?;
    let outcome = if let Some(reg) = state.os_process().and_then(|p| p.watchdog_registry()) {
        let reg_clone = Arc::clone(&reg);
        let sid_clone = sid.clone();
        tokio::task::spawn_blocking(move || reg_clone.nudge_session_subprocess(&sid_clone))
            .await
            .map_err(|err| RpcError::new(RpcError::INTERNAL_ERROR, err.to_string()))?
            .map_err(map_core_err)?
    } else {
        "no_os_process_runner".to_owned()
    };

    Ok(json!({
        "session_id": sid,
        "outcome": outcome,
        "message": req.message,
    }))
}

async fn rpc_agent_unstick(state: &Arc<DaemonState>, mut params: Value) -> Result<Value, RpcError> {
    let caller = state.extract_caller_kind_from_params(&mut params)?;
    let req: AgentUnstickParams = parse_params(params, "agent.unstick")?;
    let sid = SessionId::from(req.session_id);
    let not_found_msg = format!("session '{sid}' not found");
    if matches!(caller, crate::state::CallerKind::Agent(_)) && !state.session_exists(&sid).await {
        return Err(RpcError::new(error_codes::NOT_FOUND, &not_found_msg));
    }
    let target_project = state
        .resolve_session_owning_project_including_cos(&sid)
        .await;
    state
        .enforce_single_voice_and_project_boundary(
            &caller,
            target_project.as_ref(),
            true,
            "agent.unstick",
            Some(&not_found_msg),
        )
        .await?;
    let Some(os_runner) = state.os_process() else {
        return Err(RpcError::new(
            RpcError::INTERNAL_ERROR,
            "agent.unstick requires OsProcessRunner",
        ));
    };
    let grace_ms = req.grace_ms.unwrap_or_else(|| os_runner.kill_grace_ms());
    let outcome = os_runner
        .evict_task_for_drain(&sid, grace_ms)
        .await
        .map_err(map_core_err)?;

    if let Some(ref bundle) = outcome.forensic {
        state.events_hub().publish(
            EventScope::Session(sid.clone()),
            DaemonEvent::ForensicCaptured {
                session_id: sid.clone(),
                bundle_id: bundle.bundle_id.clone(),
                status: bundle.status.clone(),
                bundle_path: bundle.bundle_path.clone(),
                bundle_sha256: bundle.bundle_sha256.clone(),
                fault_class: bundle.fault_class,
                summary: bundle.summary.clone(),
            },
        );
    }

    Ok(json!({
        "session_id": sid,
        "reason": req.reason,
        "outcome": outcome,
    }))
}

async fn rpc_agent_salvage(state: &Arc<DaemonState>, mut params: Value) -> Result<Value, RpcError> {
    let caller = state.extract_caller_kind_from_params(&mut params)?;
    let req: AgentSalvageParams = parse_params(params, "agent.salvage")?;
    let sid = SessionId::from(req.session_id);
    let not_found_msg = format!("session '{sid}' not found");
    if matches!(caller, crate::state::CallerKind::Agent(_)) && !state.session_exists(&sid).await {
        return Err(RpcError::new(error_codes::NOT_FOUND, &not_found_msg));
    }
    let target_project = state
        .resolve_session_owning_project_including_cos(&sid)
        .await;
    state
        .enforce_single_voice_and_project_boundary(
            &caller,
            target_project.as_ref(),
            true,
            "agent.salvage",
            Some(&not_found_msg),
        )
        .await?;
    let session_ws = state.session_workspace_path(&sid).await.ok_or_else(|| {
        RpcError::new(
            RpcError::INVALID_PARAMS,
            format!("session '{sid}' not found or has no bound workspace"),
        )
    })?;
    let worktree_path = match req.worktree_path {
        Some(raw_wt) => {
            // MF-7: Caller-supplied `worktree_path` MUST canonicalize to (or inside)
            // `session_workspace_path(&sid)` — fail closed otherwise.
            let canon_ws = std::fs::canonicalize(&session_ws).map_err(|err| {
                RpcError::new(
                    RpcError::INVALID_PARAMS,
                    format!("failed to resolve workspace root for session '{sid}': {err}"),
                )
            })?;
            let canon_req = std::fs::canonicalize(&raw_wt).map_err(|err| {
                RpcError::new(
                    RpcError::INVALID_PARAMS,
                    format!("failed to resolve worktree_path '{raw_wt}': {err}"),
                )
            })?;
            if !canon_req.starts_with(&canon_ws) {
                return Err(RpcError::new(
                    RpcError::INVALID_PARAMS,
                    format!(
                        "worktree_path '{raw_wt}' is outside session '{sid}' workspace '{}'",
                        canon_ws.display()
                    ),
                ));
            }
            canon_req.to_string_lossy().into_owned()
        }
        None => session_ws,
    };

    let liveness = if let Some(reg) = state.os_process().and_then(|p| p.watchdog_registry()) {
        let reg_clone = Arc::clone(&reg);
        let wt_clone = worktree_path.clone();
        let sid_clone = sid.clone();
        tokio::task::spawn_blocking(move || {
            reg_clone.check_worktree_in_use_sync(&wt_clone, &sid_clone)
        })
        .await
        .map_err(|err| RpcError::new(RpcError::INTERNAL_ERROR, err.to_string()))?
        .map_err(map_core_err)?
    } else {
        WorktreeLivenessCheck::Clear
    };

    // Fail closed if worktree is in use or indeterminate unless `--force` is explicitly set.
    let blocked = !req.force && !matches!(liveness, WorktreeLivenessCheck::Clear);
    if blocked {
        return Ok(json!({
            "session_id": sid,
            "worktree_path": worktree_path,
            "liveness": liveness,
            "salvaged": false,
            "blocked_by_live_processes": true,
        }));
    }

    let handle = epsilon_core::WorkspaceHandle {
        name: sid.as_str().to_owned(),
        path: worktree_path.clone(),
        branch: None,
        mode: epsilon_proto::WorkspaceMode::Inherit,
        backend: "git-worktree".to_owned(),
    };
    let dirty = state
        .workspace_backend()
        .is_dirty(&handle)
        .await
        .map_err(map_core_err)?;

    Ok(json!({
        "session_id": sid,
        "worktree_path": worktree_path,
        "liveness": liveness,
        "dirty": dirty,
        "salvaged": true,
        "blocked_by_live_processes": false,
    }))
}

fn idle_health_snapshot(
    session_id: SessionId,
    now_ms: u64,
    registry: Option<&super::ProcessWatchdogRegistry>,
) -> AgentHealthSnapshot {
    AgentHealthSnapshot {
        session_id,
        tier: LivenessTier::Active,
        confidence: LivenessConfidence::Medium,
        completeness: if cfg!(target_os = "linux") {
            SignalCompleteness::Full
        } else {
            SignalCompleteness::Partial
        },
        updated_at_ms: now_ms,
        elapsed_ms: 0,
        quiescent_ms: 0,
        active_proc: None,
        active_pid: None,
        wchan: None,
        cpu_pct_x10: None,
        disk_io_bps: None,
        psi_summary: None,
        wait_or_block_reason: None,
        fault_class: None,
        grace_snooze: None,
        latest_forensic_id: None,
        recovery_stage: None,
        is_blocked_human_or_cap: false,
        is_idle_or_stopped: true,
        is_faulted: false,
        salvaged: false,
        tool_or_phase: None,
        task_id: None,
        containment: registry.map(|r| r.cgroup_manager().mode().as_str().to_owned()),
        max_wall_ms: None,
        enforcement_track: None,
    }
}
