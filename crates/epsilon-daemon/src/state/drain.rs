//! Daemon lifecycle RPCs (`daemon.ping`, `daemon.info`, `daemon.drain`), graceful drain
//! revival manifests (`drain_revive.json`), and startup session resumption (`[D63]`).

use std::collections::BTreeMap;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::Duration;

use epsilon_core::QueuedSystemNotice;
use epsilon_proto::{
    BoardMessage, MemberState, PromptMode, RpcError, SessionId, SwarmId, SystemNoticeKind,
    TaskInfo, TaskState,
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use tracing::warn;

use super::driver::build_swarm_mention_notice;
use super::params::{
    DaemonDrainParams, EmptyParams, error_codes, parse_optional_params, validate_id_slug,
};
use super::{
    DEFAULT_DRAIN_TIMEOUT_MS, DRAIN_REVIVE_FILENAME, DaemonState, PendingSessionWork, SessionRecord,
};

const DRAIN_REVIVE_SCHEMA_VERSION: u32 = 1;

/// One typed pending work item persisted in `drain_revive.json` across graceful daemon restart (`[D63]`).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum DrainReviveWork {
    Prompt {
        text: String,
        mode: PromptMode,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        expected_epoch: Option<u64>,
    },
    Notice {
        notice_kind: SystemNoticeKind,
        source: String,
        body: String,
        #[serde(default)]
        metadata: BTreeMap<String, String>,
    },
    SwarmMention {
        swarm_id: SwarmId,
        from: String,
        board_seq: u64,
        #[serde(default)]
        unread_messages: Vec<BoardMessage>,
    },
    TaskCompleted {
        task: TaskInfo,
    },
    Compact {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        summary: Option<String>,
        keep_recent: usize,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        focus: Option<String>,
    },
    RunExistingHead,
}

/// Per-session queued work entry recorded by `daemon.drain` for startup auto-revival (`[D63]`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DrainReviveEntry {
    pub session_id: SessionId,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub swarm_id: Option<SwarmId>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub member: Option<String>,
    /// Pre-drain swarm member state captured while live rosters are intact so startup revival
    /// distinguishes live (`Working`/`Waiting`) members from explicitly `Stopped`/`Killed` ones.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub member_state: Option<MemberState>,
    #[serde(default)]
    pub queued_prompts: Vec<String>,
    #[serde(default)]
    pub pending_work: Vec<DrainReviveWork>,
}

/// Versioned manifest atomically written to `<home_dir>/drain_revive.json` during drain (`[D63]`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DrainReviveManifest {
    pub version: u32,
    pub created_at_ms: u64,
    pub entries: Vec<DrainReviveEntry>,
}

impl DaemonState {
    // -------------------------------------------------------------------------
    // RPC Handlers
    // -------------------------------------------------------------------------

    pub(super) async fn rpc_daemon_ping(&self, params: Value) -> Result<Value, RpcError> {
        let _: EmptyParams = parse_optional_params(params)?;
        Ok(json!({
            "ok": true,
            "ts_ms": self.clock.now_ms(),
            "latest_seq": self.events.latest_seq(),
        }))
    }

    pub(super) async fn rpc_daemon_info(&self, params: Value) -> Result<Value, RpcError> {
        let _: EmptyParams = parse_optional_params(params)?;
        let sessions_count = self.sessions.lock().await.len();
        let swarms_count = self.swarms.lock().await.len();
        let all_tasks = self.list_all_tasks(None).await;
        let tasks_count = all_tasks.len();
        let running_tasks = self.running_tasks_count().await;
        let active_turns = self.active_drivers_count().await;
        let schedules_count = self.scheduler.lock().await.list(None).len();
        Ok(json!({
            "pid": std::process::id(),
            "home_dir": self.config.home_dir.to_string_lossy(),
            "socket_path": self.config.socket_path.to_string_lossy(),
            "sessions_count": sessions_count,
            "swarms_count": swarms_count,
            "tasks_count": tasks_count,
            "schedules_count": schedules_count,
            "latest_seq": self.events.latest_seq(),
            "default_model": self.config.default_model,
            "model_configured": self.model_auth_error.is_none(),
            "model_auth_error": self.model_auth_error,
            "draining": self.is_draining(),
            "active_turns": active_turns,
            "running_tasks": running_tasks,
            "iroh_relay_mode": self.config.iroh_relay_config.mode_str(),
            "daemon_version": env!("CARGO_PKG_VERSION"),
            "rpc_protocol_version": epsilon_proto::RPC_PROTOCOL_VERSION_CURRENT,
            "rpc_protocol_min": epsilon_proto::RPC_PROTOCOL_VERSION_MIN,
            "capabilities": epsilon_bus::DEFAULT_NODE_CAPABILITIES,
            "iroh_bind_port": self.config.iroh_bind_port,
            "direnv_mode": self.config.direnv_mode,
            "direnv_available": self.direnv_available(),
        }))
    }

    pub(super) async fn rpc_daemon_drain(
        self: &Arc<Self>,
        params: Value,
    ) -> Result<Value, RpcError> {
        let params: DaemonDrainParams = parse_optional_params(params)?;
        if params.cancel_drain == Some(true) {
            let was_draining = self.draining.swap(false, Ordering::SeqCst);
            let revive_path = self.drain_revive_path();
            if let Err(err) = tokio::fs::remove_file(&revive_path).await
                && err.kind() != std::io::ErrorKind::NotFound
            {
                warn!(
                    "failed to remove '{}' during cancel_drain: {err}",
                    revive_path.display()
                );
            }
            if was_draining {
                self.resume_paused_sessions().await;
                if let Some(transport) = self.iroh_transport().await {
                    let inbound_running = self
                        .iroh_inbound_supervisor_slot()
                        .lock()
                        .unwrap_or_else(|poisoned| poisoned.into_inner())
                        .as_ref()
                        .is_some_and(|h| !h.is_finished());
                    if !inbound_running {
                        self.spawn_iroh_inbound_supervisor(Arc::clone(&transport));
                    }
                    let acceptor_running = self
                        .iroh_rpc_stream_acceptor_slot()
                        .lock()
                        .unwrap_or_else(|poisoned| poisoned.into_inner())
                        .as_ref()
                        .is_some_and(|h| !h.is_finished());
                    if !acceptor_running {
                        self.spawn_iroh_rpc_stream_acceptor(Arc::clone(&transport));
                    }
                    let endpoints_running = {
                        let mut slot = self
                            .iroh_endpoint_tasks_slot()
                            .lock()
                            .unwrap_or_else(|poisoned| poisoned.into_inner());
                        slot.retain(|h| !h.is_finished());
                        !slot.is_empty()
                    };
                    if !endpoints_running {
                        self.spawn_iroh_endpoint_refresh_tasks(transport);
                    }
                }
                self.drain_notify.notify_waiters();
            }
            let active_turns = self.active_drivers_count().await;
            let running_tasks = self.running_tasks_count().await;
            return Ok(json!({
                "drained": false,
                "timed_out": false,
                "cancelled": was_draining,
                "draining": false,
                "active_turns": active_turns,
                "running_tasks": running_tasks,
                "revive_count": 0,
            }));
        }

        self.draining.store(true, Ordering::SeqCst);
        self.drain_notify.notify_waiters();
        let timeout_ms = params.timeout_ms.unwrap_or(DEFAULT_DRAIN_TIMEOUT_MS);
        let deadline = tokio::time::Instant::now() + Duration::from_millis(timeout_ms);

        let mut timed_out = false;
        let mut cancelled = false;
        loop {
            let notified = self.drain_notify.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();

            if !self.is_draining() {
                cancelled = true;
                break;
            }

            let active_turns = self.active_drivers_count().await;
            let running_tasks = self.running_tasks_count().await;
            if active_turns == 0 && running_tasks == 0 {
                break;
            }

            let now = tokio::time::Instant::now();
            if now >= deadline {
                timed_out = true;
                break;
            }

            let poll_sleep = Duration::from_millis(25).min(deadline.saturating_duration_since(now));
            tokio::select! {
                _ = &mut notified => {}
                _ = tokio::time::sleep(poll_sleep) => {}
            }
        }

        let active_turns = self.active_drivers_count().await;
        let running_tasks = self.running_tasks_count().await;

        if cancelled || !self.is_draining() {
            return Ok(json!({
                "drained": false,
                "timed_out": false,
                "cancelled": true,
                "draining": false,
                "active_turns": active_turns,
                "running_tasks": running_tasks,
                "revive_count": 0,
            }));
        }

        let entries = self.collect_drain_revive_entries().await;
        let revive_count = entries.len();
        self.write_drain_revive_manifest_async(entries)
            .await
            .map_err(|err| {
                RpcError::new(
                    error_codes::IO_ERROR,
                    format!("failed to persist drain revive manifest: {err}"),
                )
            })?;

        let drained = !timed_out && active_turns == 0 && running_tasks == 0;
        Ok(json!({
            "drained": drained,
            "timed_out": timed_out,
            "active_turns": active_turns,
            "running_tasks": running_tasks,
            "revive_count": revive_count,
        }))
    }

    /// Count sessions with an active session driver (`dispatch.running`, `dispatch.in_turn`,
    /// or post-loop teardown still executing).
    ///
    /// Reported as `active_turns` in `daemon.info` / `daemon.drain` and awaited by
    /// `daemon.drain` so draining strictly waits until pre-turn popped work, active turns,
    /// post-turn event flushes, P0.4 fault alerts, and `Working -> Waiting` transitions finish.
    pub(super) async fn active_drivers_count(&self) -> usize {
        let records: Vec<Arc<SessionRecord>> =
            self.sessions.lock().await.values().cloned().collect();
        records
            .iter()
            .filter(|rec| {
                let dispatch = rec
                    .dispatch
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner());
                dispatch.running || dispatch.in_turn || dispatch.active_drivers > 0
            })
            .count()
    }

    pub(super) async fn running_tasks_count(&self) -> usize {
        if let Some(os_runner) = &self.os_process {
            return os_runner.running_or_pending_tasks_count();
        }
        self.list_all_tasks(None)
            .await
            .into_iter()
            .filter(|t| t.state == TaskState::Running)
            .count()
    }

    pub(super) fn has_running_tasks_for_session(&self, session_id: &SessionId) -> bool {
        if let Some(os_runner) = &self.os_process {
            return os_runner
                .list_tasks(Some(session_id))
                .iter()
                .any(|t| t.state == TaskState::Running);
        }
        let guard = self
            .tasks
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        guard
            .values()
            .any(|t| &t.session_id == session_id && t.state == TaskState::Running)
    }

    pub(super) fn drain_revive_path(&self) -> PathBuf {
        self.config.home_dir.join(DRAIN_REVIVE_FILENAME)
    }

    pub(super) async fn collect_drain_revive_entries(&self) -> Vec<DrainReviveEntry> {
        let records: Vec<Arc<SessionRecord>> =
            self.sessions.lock().await.values().cloned().collect();
        let mut entries = Vec::new();
        for record in records {
            if self.is_session_killed(&record.session_id) {
                continue;
            }
            let (queued_prompts, pending_work) = {
                let dispatch = record
                    .dispatch
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner());
                if dispatch.killed {
                    continue;
                }
                let mut prompts = Vec::new();
                let mut work_items = Vec::new();
                for item in &dispatch.inbox {
                    match item {
                        PendingSessionWork::Prompt {
                            text,
                            mode,
                            expected_epoch,
                            ..
                        } => {
                            prompts.push(text.clone());
                            work_items.push(DrainReviveWork::Prompt {
                                text: text.clone(),
                                mode: *mode,
                                expected_epoch: *expected_epoch,
                            });
                        }
                        PendingSessionWork::Notice { notice, .. } => {
                            prompts.push(notice.body.clone());
                            work_items.push(DrainReviveWork::Notice {
                                notice_kind: notice.kind,
                                source: notice.source.clone(),
                                body: notice.body.clone(),
                                metadata: notice.metadata.clone(),
                            });
                        }
                        PendingSessionWork::SwarmMention {
                            swarm_id,
                            from,
                            board_seq,
                            unread_messages,
                        } => {
                            let notice = build_swarm_mention_notice(
                                swarm_id,
                                from,
                                *board_seq,
                                unread_messages,
                                1,
                            );
                            prompts.push(notice.body);
                            work_items.push(DrainReviveWork::SwarmMention {
                                swarm_id: swarm_id.clone(),
                                from: from.clone(),
                                board_seq: *board_seq,
                                unread_messages: unread_messages.clone(),
                            });
                        }
                        PendingSessionWork::TaskCompleted(task) => {
                            prompts.push(format!("task:{}", task.id));
                            work_items.push(DrainReviveWork::TaskCompleted { task: task.clone() });
                        }
                        PendingSessionWork::TaskCompletedBatch(tasks) => {
                            for task in tasks {
                                prompts.push(format!("task:{}", task.id));
                                work_items
                                    .push(DrainReviveWork::TaskCompleted { task: task.clone() });
                            }
                        }
                        PendingSessionWork::Compact {
                            summary,
                            keep_recent,
                            focus,
                        } => {
                            work_items.push(DrainReviveWork::Compact {
                                summary: summary.clone(),
                                keep_recent: *keep_recent,
                                focus: focus.clone(),
                            });
                        }
                        PendingSessionWork::RunExistingHead => {
                            work_items.push(DrainReviveWork::RunExistingHead);
                        }
                        PendingSessionWork::ConsumeCancel => {}
                    }
                }
                let ctrl = record.control();
                if work_items.is_empty()
                    && (ctrl.has_pending_steer() || ctrl.has_pending_follow_up())
                {
                    work_items.push(DrainReviveWork::RunExistingHead);
                }
                (prompts, work_items)
            };

            if !pending_work.is_empty() {
                let member_state = if let (Some(swarm_id), Some(member_name)) =
                    (&record.swarm_id, &record.agent_name)
                {
                    let swarm_opt = self.swarms.lock().await.get(swarm_id).cloned();
                    if let Some(swarm_arc) = swarm_opt {
                        let swarm = swarm_arc.lock().await;
                        swarm.member(member_name).map(|m| m.state)
                    } else {
                        None
                    }
                } else {
                    None
                };
                if matches!(
                    member_state,
                    Some(MemberState::Killed | MemberState::Stopped)
                ) {
                    continue;
                }
                entries.push(DrainReviveEntry {
                    session_id: record.session_id.clone(),
                    swarm_id: record.swarm_id.clone(),
                    member: record.agent_name.clone(),
                    member_state,
                    queued_prompts,
                    pending_work,
                });
            }
        }
        entries
    }

    pub(super) fn write_drain_revive_manifest(
        &self,
        entries: &[DrainReviveEntry],
    ) -> std::io::Result<()> {
        let home_dir = self.config.home_dir.clone();
        let final_path = self.drain_revive_path();
        let seq = self.revive_temp_seq.fetch_add(1, Ordering::Relaxed);
        let created_at_ms = self.clock.now_ms();
        write_drain_revive_manifest_sync(&home_dir, &final_path, seq, created_at_ms, entries)
    }

    pub(super) async fn write_drain_revive_manifest_async(
        &self,
        entries: Vec<DrainReviveEntry>,
    ) -> std::io::Result<()> {
        let home_dir = self.config.home_dir.clone();
        let final_path = self.drain_revive_path();
        let seq = self.revive_temp_seq.fetch_add(1, Ordering::Relaxed);
        let created_at_ms = self.clock.now_ms();
        tokio::task::spawn_blocking(move || {
            write_drain_revive_manifest_sync(&home_dir, &final_path, seq, created_at_ms, &entries)
        })
        .await
        .map_err(|err| std::io::Error::other(format!("drain manifest writer task failed: {err}")))?
    }

    pub(super) async fn revive_from_drain_manifest(self: &Arc<Self>) {
        let revive_path = self.drain_revive_path();
        let raw = match tokio::fs::read_to_string(&revive_path).await {
            Ok(content) => content,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => return,
            Err(err) => {
                warn!(
                    "failed to read drain revive manifest '{}': {err}",
                    revive_path.display()
                );
                self.quarantine_corrupt_revive_manifest(&revive_path).await;
                return;
            }
        };

        let manifest = match serde_json::from_str::<DrainReviveManifest>(&raw) {
            Ok(parsed) if parsed.version == DRAIN_REVIVE_SCHEMA_VERSION => parsed,
            Ok(parsed) => {
                warn!(
                    "ignoring drain revive manifest '{}' with unsupported version {}",
                    revive_path.display(),
                    parsed.version
                );
                self.quarantine_corrupt_revive_manifest(&revive_path).await;
                return;
            }
            Err(err) => {
                warn!(
                    "ignoring corrupt drain revive manifest '{}': {err}",
                    revive_path.display()
                );
                self.quarantine_corrupt_revive_manifest(&revive_path).await;
                return;
            }
        };

        // Fail-closed validation of all slugs before queueing anything.
        for entry in &manifest.entries {
            if validate_id_slug("session_id", entry.session_id.as_str()).is_err() {
                warn!(
                    "ignoring corrupt drain revive manifest '{}' with invalid session_id '{}'",
                    revive_path.display(),
                    entry.session_id
                );
                self.quarantine_corrupt_revive_manifest(&revive_path).await;
                return;
            }
            if let Some(ref swid) = entry.swarm_id
                && validate_id_slug("swarm_id", swid.as_str()).is_err()
            {
                warn!(
                    "ignoring corrupt drain revive manifest '{}' with invalid swarm_id '{}'",
                    revive_path.display(),
                    swid
                );
                self.quarantine_corrupt_revive_manifest(&revive_path).await;
                return;
            }
        }

        for entry in manifest.entries {
            if self.is_session_killed(&entry.session_id) {
                continue;
            }

            let mut wakeup_guard = None;
            let record_res = if let (Some(swarm_id), Some(member_name)) =
                (&entry.swarm_id, &entry.member)
            {
                let swarm_opt = self.swarms.lock().await.get(swarm_id).cloned();
                let Some(swarm_arc) = swarm_opt else {
                    warn!(
                        "skipping drain revive for session '{}': swarm '{}' not found",
                        entry.session_id, swarm_id
                    );
                    continue;
                };
                let member_info = {
                    let mut swarm = swarm_arc.lock().await;
                    let Some(m) = swarm.member(member_name) else {
                        warn!(
                            "skipping drain revive for session '{}': member '{}' not found in swarm '{}'",
                            entry.session_id, member_name, swarm_id
                        );
                        continue;
                    };
                    // Never resurrect `Killed` or explicitly `Stopped` members: allow reviving a
                    // member whose roster state became `Stopped` via boot-time `mark_all_stopped`
                    // ONLY when `drain_revive.json` recorded a live pre-drain state
                    // (`Working` or `Waiting`).
                    let live_pre_drain = matches!(
                        entry.member_state,
                        Some(MemberState::Working | MemberState::Waiting)
                    );
                    if m.state == MemberState::Killed
                        || (m.state == MemberState::Stopped && !live_pre_drain)
                        || matches!(
                            entry.member_state,
                            Some(MemberState::Killed | MemberState::Stopped)
                        )
                        || m.session_id != entry.session_id
                    {
                        continue;
                    }
                    let workspace_path = m.workspace_path.clone();
                    wakeup_guard = Some(self.begin_session_wakeup(&entry.session_id));
                    let _ = swarm
                        .set_member_state(member_name, MemberState::Working)
                        .await;
                    (workspace_path, swarm.member_session_path(member_name))
                };
                self.load_swarm_member_session(
                    swarm_id,
                    member_name,
                    &member_info.0,
                    &member_info.1,
                )
                .await
            } else {
                self.ensure_session_loaded(&entry.session_id).await
            };

            let record = match record_res {
                Ok(rec) => rec,
                Err(err) => {
                    warn!(
                        "skipping drain revive for session '{}': failed to load session: {err}",
                        entry.session_id
                    );
                    drop(wakeup_guard);
                    continue;
                }
            };

            if !entry.pending_work.is_empty() {
                for item in entry.pending_work {
                    let (work, urgent) = match item {
                        DrainReviveWork::Prompt {
                            text,
                            mode,
                            expected_epoch,
                        } => (
                            PendingSessionWork::Prompt {
                                text,
                                mode,
                                expected_epoch,
                                done_tx: None,
                            },
                            mode == PromptMode::Steer,
                        ),
                        DrainReviveWork::Notice {
                            notice_kind,
                            source,
                            body,
                            metadata,
                        } => (
                            PendingSessionWork::Notice {
                                notice: QueuedSystemNotice {
                                    kind: notice_kind,
                                    source,
                                    body,
                                    metadata,
                                },
                                done_tx: None,
                            },
                            false,
                        ),
                        DrainReviveWork::SwarmMention {
                            swarm_id,
                            from,
                            board_seq,
                            unread_messages,
                        } => (
                            PendingSessionWork::SwarmMention {
                                swarm_id,
                                from,
                                board_seq,
                                unread_messages,
                            },
                            false,
                        ),
                        DrainReviveWork::TaskCompleted { task } => {
                            (PendingSessionWork::TaskCompleted(task), false)
                        }
                        DrainReviveWork::Compact {
                            summary,
                            keep_recent,
                            focus,
                        } => (
                            PendingSessionWork::Compact {
                                summary,
                                keep_recent,
                                focus,
                            },
                            false,
                        ),
                        DrainReviveWork::RunExistingHead => {
                            (PendingSessionWork::RunExistingHead, false)
                        }
                    };
                    self.enqueue_session_work(Arc::clone(&record), work, urgent);
                }
            } else if !entry.queued_prompts.is_empty() {
                for text in entry.queued_prompts {
                    self.enqueue_session_work(
                        Arc::clone(&record),
                        PendingSessionWork::Prompt {
                            text,
                            mode: PromptMode::FollowUp,
                            expected_epoch: None,
                            done_tx: None,
                        },
                        false,
                    );
                }
            } else {
                self.enqueue_session_work(
                    Arc::clone(&record),
                    PendingSessionWork::RunExistingHead,
                    false,
                );
            }

            drop(wakeup_guard);
        }

        // Consume manifest cleanly after queueing all entries so it cannot replay twice.
        if let Err(err) = tokio::fs::remove_file(&revive_path).await
            && err.kind() != std::io::ErrorKind::NotFound
        {
            warn!(
                "failed to remove consumed drain revive manifest '{}': {err}",
                revive_path.display()
            );
        }
    }

    pub(super) async fn quarantine_corrupt_revive_manifest(&self, path: &Path) {
        let corrupt_path = self
            .config
            .home_dir
            .join(format!("{DRAIN_REVIVE_FILENAME}.corrupt"));
        if tokio::fs::rename(path, &corrupt_path).await.is_err() {
            let _ = tokio::fs::remove_file(path).await;
        }
    }

    pub(super) async fn resume_paused_sessions(self: &Arc<Self>) {
        let records: Vec<Arc<SessionRecord>> =
            self.sessions.lock().await.values().cloned().collect();
        for record in records {
            if self.is_session_killed(&record.session_id) {
                continue;
            }
            let should_spawn = {
                let mut dispatch = record
                    .dispatch
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner());
                let ctrl = record.control();
                let has_work = !dispatch.inbox.is_empty()
                    || ctrl.has_pending_steer()
                    || ctrl.has_pending_follow_up()
                    || ctrl.is_cancel_requested();
                if !dispatch.running
                    && !dispatch.killed
                    && !dispatch.terminating
                    && has_work
                    && !self.is_draining()
                {
                    dispatch.begin_driver();
                    true
                } else {
                    false
                }
            };
            if should_spawn {
                self.spawn_session_driver(record);
            }
        }
    }
}

fn write_drain_revive_manifest_sync(
    home_dir: &Path,
    final_path: &Path,
    seq: u64,
    created_at_ms: u64,
    entries: &[DrainReviveEntry],
) -> std::io::Result<()> {
    std::fs::create_dir_all(home_dir)?;
    let manifest = DrainReviveManifest {
        version: DRAIN_REVIVE_SCHEMA_VERSION,
        created_at_ms,
        entries: entries.to_vec(),
    };
    let payload = serde_json::to_vec_pretty(&manifest)
        .map_err(|err| std::io::Error::other(format!("serialize drain manifest: {err}")))?;

    let tmp_name = format!(".{DRAIN_REVIVE_FILENAME}.tmp.{}.{seq}", std::process::id());
    let tmp_path = home_dir.join(tmp_name);

    let write_result = (|| -> std::io::Result<()> {
        #[cfg(unix)]
        let mut file = {
            use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
            let f = std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(&tmp_path)?;
            std::fs::set_permissions(&tmp_path, std::fs::Permissions::from_mode(0o600))?;
            f
        };
        #[cfg(not(unix))]
        let mut file = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&tmp_path)?;

        file.write_all(&payload)?;
        file.sync_all()?;
        drop(file);
        std::fs::rename(&tmp_path, final_path)?;
        Ok(())
    })();

    if write_result.is_err() {
        let _ = std::fs::remove_file(&tmp_path);
    }
    write_result
}
