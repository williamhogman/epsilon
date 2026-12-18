//! Per-session deterministic work queue, turn driver loop, work coalescing, fault alerting,
//! and post-turn swarm state transitions.

use std::collections::{BTreeMap, VecDeque};
use std::sync::Arc;

use epsilon_core::{CoreError, CoreResult, QueuedSystemNotice, TurnRunSummary, WorkspaceHandle};
use epsilon_proto::{
    BoardMessage, CausalProvenance, DaemonEvent, EntryKind, EventScope, MemberState, PromptMode,
    ScheduleId, SessionEntry, SessionId, SessionMeta, SessionOutcome, SessionState, SwarmId,
    SystemNoticeKind, TaskInfo, TokenUsage, WorkspaceMode,
};
use tokio::sync::oneshot;
use tracing::{info, warn};

use super::compaction::last_assistant_prompt_tokens;
use super::rpc_session::collect_tree_entries;
use super::{DaemonState, PendingSessionWork, SessionRecord, clone_core_error};

/// Panic-safe RAII guard ensuring every `run_session_driver` exit path (normal return,
/// cancellation, or panic) clears dispatch flags when needed, decrements `active_drivers`,
/// and wakes `daemon.drain` waiters.
pub(super) struct SessionDriverGuard {
    pub(super) state: Arc<DaemonState>,
    pub(super) record: Arc<SessionRecord>,
    pub(super) loop_exited: bool,
}

impl SessionDriverGuard {
    pub(super) fn new(state: Arc<DaemonState>, record: Arc<SessionRecord>) -> Self {
        Self {
            state,
            record,
            loop_exited: false,
        }
    }

    /// Record that the driver loop already cleared `dispatch.running = false` and
    /// `dispatch.in_turn = false` cleanly so `Drop` only decrements `active_drivers`
    /// without clobbering any newer driver spawned concurrently.
    pub(super) fn mark_loop_exited(&mut self) {
        self.loop_exited = true;
    }
}

impl Drop for SessionDriverGuard {
    fn drop(&mut self) {
        {
            let mut dispatch = self
                .record
                .dispatch
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            if !self.loop_exited {
                dispatch.in_turn = false;
                dispatch.running = false;
                dispatch.pending_cancel_reason = None;
            }
            dispatch.active_drivers = dispatch.active_drivers.saturating_sub(1);
        }
        self.state.drain_notify.notify_waiters();
    }
}

impl DaemonState {
    /// Enqueue work onto a session's deterministic runner. Returns `true` if a turn was already
    /// actively running (urgent steers interrupt mid-turn via `AgentControlHandle`; follow-ups
    /// and non-urgent work queue in `dispatch.inbox` with honest `done_tx` completion semantics).
    pub(super) fn enqueue_session_work(
        self: &Arc<Self>,
        record: Arc<SessionRecord>,
        work: PendingSessionWork,
        urgent: bool,
    ) -> bool {
        let draining = self.is_draining();
        let should_spawn = {
            let mut dispatch = record
                .dispatch
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            if dispatch.killed || self.is_session_killed(&record.session_id) {
                dispatch.killed = true;
                fail_pending_work(
                    work,
                    CoreError::InvalidState(format!(
                        "session '{}' is killed and cannot run new turns",
                        record.session_id
                    )),
                );
                return false;
            }
            if dispatch.running {
                match work {
                    PendingSessionWork::Prompt {
                        text,
                        mode: PromptMode::Steer,
                        expected_epoch,
                        done_tx,
                    } => {
                        if !draining && dispatch.in_turn && expected_epoch.is_none() {
                            record.control().enqueue_steer(text);
                            if let Some(tx) = done_tx {
                                dispatch.control_waiters.push(tx);
                            }
                        } else {
                            dispatch.inbox.push_front(PendingSessionWork::Prompt {
                                text,
                                mode: PromptMode::Steer,
                                expected_epoch,
                                done_tx,
                            });
                        }
                    }
                    PendingSessionWork::Prompt {
                        text,
                        mode,
                        expected_epoch,
                        done_tx,
                    } => {
                        // Queue non-urgent prompts (`Normal` / `FollowUp`) onto `dispatch.inbox` so
                        // they execute right after the active turn settles to `Idle` AND `done_tx`
                        // receives the real `TurnRunSummary`!
                        dispatch.inbox.push_back(PendingSessionWork::Prompt {
                            text,
                            mode,
                            expected_epoch,
                            done_tx,
                        });
                    }
                    PendingSessionWork::Notice { notice, done_tx } => {
                        if !draining && urgent && dispatch.in_turn {
                            record.control().enqueue_system_notice(notice, true);
                            if let Some(tx) = done_tx {
                                dispatch.control_waiters.push(tx);
                            }
                        } else if urgent {
                            dispatch
                                .inbox
                                .push_front(PendingSessionWork::Notice { notice, done_tx });
                        } else {
                            dispatch
                                .inbox
                                .push_back(PendingSessionWork::Notice { notice, done_tx });
                        }
                    }
                    PendingSessionWork::SwarmMention {
                        swarm_id,
                        from,
                        board_seq,
                        unread_messages,
                    } => {
                        if !draining && urgent && dispatch.in_turn {
                            let notice = build_swarm_mention_notice(
                                &swarm_id,
                                &from,
                                board_seq,
                                &unread_messages,
                                1,
                            );
                            record.control().enqueue_system_notice(notice, true);
                        } else if urgent {
                            dispatch.inbox.push_front(PendingSessionWork::SwarmMention {
                                swarm_id,
                                from,
                                board_seq,
                                unread_messages,
                            });
                        } else {
                            dispatch.inbox.push_back(PendingSessionWork::SwarmMention {
                                swarm_id,
                                from,
                                board_seq,
                                unread_messages,
                            });
                        }
                    }
                    PendingSessionWork::TaskCompleted(task) => {
                        dispatch
                            .inbox
                            .push_back(PendingSessionWork::TaskCompleted(task));
                    }
                    PendingSessionWork::TaskCompletedBatch(tasks) => {
                        dispatch
                            .inbox
                            .push_back(PendingSessionWork::TaskCompletedBatch(tasks));
                    }
                    PendingSessionWork::Compact {
                        summary,
                        keep_recent,
                        focus,
                    } => {
                        dispatch.inbox.push_back(PendingSessionWork::Compact {
                            summary,
                            keep_recent,
                            focus,
                        });
                    }
                    PendingSessionWork::RunExistingHead | PendingSessionWork::ConsumeCancel => {}
                }
                return true;
            } else if dispatch.terminating || draining {
                // Hold work cleanly in `dispatch.inbox` without starting new LLM turns while
                // `rpc_swarm_kill` is stopping the worker OR while daemon drain mode is active.
                if urgent {
                    dispatch.inbox.push_front(work);
                } else {
                    dispatch.inbox.push_back(work);
                }
                return false;
            } else {
                dispatch.begin_driver();
                if urgent {
                    dispatch.inbox.push_front(work);
                } else {
                    dispatch.inbox.push_back(work);
                }
                true
            }
        };

        if should_spawn {
            self.spawn_session_driver(record);
        }
        false
    }

    pub(crate) fn enqueue_session_work_pub(
        self: &Arc<Self>,
        record: Arc<SessionRecord>,
        work: PendingSessionWork,
        urgent: bool,
    ) -> bool {
        self.enqueue_session_work(record, work, urgent)
    }

    /// Spawn `run_session_driver` paired with a panic-safe `SessionDriverGuard`.
    ///
    /// Caller must have already called `dispatch.begin_driver()` under `record.dispatch` lock.
    pub(super) fn spawn_session_driver(self: &Arc<Self>, record: Arc<SessionRecord>) {
        let state = Arc::clone(self);
        let guard = SessionDriverGuard::new(Arc::clone(self), Arc::clone(&record));
        tokio::spawn(async move {
            state.run_session_driver(record, guard).await;
        });
    }

    pub(super) async fn run_session_driver(
        self: &Arc<Self>,
        record: Arc<SessionRecord>,
        mut driver_guard: SessionDriverGuard,
    ) {
        let mut final_waiters: Option<FinalTurnWaiters> = None;
        let mut final_telemetry: Option<PostTurnTelemetrySnapshot> = None;

        loop {
            let next_work = {
                let mut dispatch = record
                    .dispatch
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner());
                if dispatch.terminating || dispatch.killed || self.is_draining() {
                    dispatch.running = false;
                    driver_guard.mark_loop_exited();
                    break;
                }
                match dispatch.inbox.pop_front() {
                    Some(item) => coalesce_next_work(item, &mut dispatch.inbox),
                    None => {
                        let ctrl = record.control();
                        if ctrl.has_pending_steer() || ctrl.has_pending_follow_up() {
                            PendingSessionWork::RunExistingHead
                        } else if ctrl.is_cancel_requested() {
                            PendingSessionWork::ConsumeCancel
                        } else {
                            dispatch.running = false;
                            driver_guard.mark_loop_exited();
                            break;
                        }
                    }
                }
            };

            let mut agent = record.agent.lock().await;

            {
                let mut dispatch = record
                    .dispatch
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner());
                if dispatch.killed {
                    dispatch.running = false;
                    driver_guard.mark_loop_exited();
                    fail_pending_work(
                        next_work,
                        CoreError::InvalidState(format!(
                            "session '{}' was killed",
                            record.session_id
                        )),
                    );
                    break;
                }
                if dispatch.terminating || self.is_draining() {
                    dispatch.inbox.push_front(next_work);
                    dispatch.running = false;
                    driver_guard.mark_loop_exited();
                    break;
                }
                if !matches!(next_work, PendingSessionWork::Compact { .. }) {
                    dispatch.in_turn = true;
                }
            }

            if let PendingSessionWork::Compact {
                summary,
                keep_recent,
                focus,
            } = next_work
            {
                if let Err(err) = self
                    .append_lossless_compaction(
                        &record,
                        &mut agent,
                        summary.as_deref(),
                        keep_recent,
                        focus.as_deref(),
                        false,
                    )
                    .await
                {
                    warn!(
                        "deferred compaction failed for session '{}': {err}",
                        record.session_id
                    );
                }
                drop(agent);
                let exiting = {
                    let mut dispatch = record
                        .dispatch
                        .lock()
                        .unwrap_or_else(|poisoned| poisoned.into_inner());
                    let ctrl = record.control();
                    let has_more_work = !dispatch.inbox.is_empty()
                        || ctrl.has_pending_steer()
                        || ctrl.has_pending_follow_up()
                        || ctrl.is_cancel_requested();
                    let exiting = dispatch.terminating
                        || dispatch.killed
                        || self.is_draining()
                        || !has_more_work;
                    if exiting {
                        dispatch.running = false;
                        driver_guard.mark_loop_exited();
                    }
                    exiting
                };
                if exiting {
                    break;
                }
                continue;
            }

            let was_run_existing_head = matches!(next_work, PendingSessionWork::RunExistingHead);
            let was_consume_cancel = matches!(next_work, PendingSessionWork::ConsumeCancel);
            // Daemon-enforced `CausalProvenance` propagation (`OPP-09`, `PR-08`): inherit
            // server-side provenance for reactive turns woken by `"self-reflect"` or any
            // causally-tracked sender so indirect `A -> B -> A` loops are blocked fail-closed.
            let turn_provenance = self
                .resolve_turn_causal_provenance(&next_work, record.swarm_id.as_ref())
                .await;
            let turn_started_ms = self.clock.now_ms();
            let preflight = if was_consume_cancel {
                Ok(())
            } else {
                // Re-verify monotonic User Agent epoch fence AFTER acquiring `record.agent` and
                // BEFORE executing the prompt so a concurrent `user_agent.migrate` fails closed
                // without mutating `session.jsonl`.
                let epoch_res = match &next_work {
                    PendingSessionWork::Prompt {
                        expected_epoch: Some(expected),
                        ..
                    } => self
                        .user_agent_store
                        .lock()
                        .await
                        .assert_epoch(*expected)
                        .await
                        .map(|_| ()),
                    _ => Ok(()),
                };
                match epoch_res {
                    Ok(()) => self.check_session_project_budget(&record).await.map(|_| ()),
                    Err(err) => Err(err),
                }
            };

            let mut budget_blocked_control = preflight.is_err() && was_run_existing_head;

            if preflight.is_ok()
                && !matches!(next_work, PendingSessionWork::ConsumeCancel)
                && let (Some(swarm_id), Some(member_name)) = (&record.swarm_id, &record.agent_name)
                && let Some(swarm_arc) = self.swarms.lock().await.get(swarm_id).cloned()
            {
                let mut swarm = swarm_arc.lock().await;
                if swarm.member(member_name).is_some_and(|m| {
                    m.state != MemberState::Working && m.state != MemberState::Killed
                }) {
                    let _ = swarm
                        .set_member_state(member_name, MemberState::Working)
                        .await;
                }
            }

            let (mut result, done_tx) = match preflight {
                Err(preflight_err) => {
                    let done_tx = match next_work {
                        PendingSessionWork::Prompt { done_tx, .. }
                        | PendingSessionWork::Notice { done_tx, .. } => done_tx,
                        _ => None,
                    };
                    (Err(preflight_err), done_tx)
                }
                Ok(()) => match next_work {
                    PendingSessionWork::Prompt {
                        text,
                        mode,
                        expected_epoch: _,
                        done_tx,
                    } => (agent.submit_prompt(text, mode).await, done_tx),
                    PendingSessionWork::Notice { notice, done_tx } => {
                        let res = match agent
                            .deliver_system_notice(
                                notice.kind,
                                notice.source,
                                notice.body,
                                notice.metadata,
                            )
                            .await
                        {
                            Ok(_) => agent.run_pending().await,
                            Err(err) => Err(err),
                        };
                        (res, done_tx)
                    }
                    PendingSessionWork::SwarmMention {
                        swarm_id,
                        from,
                        board_seq,
                        unread_messages,
                    } => {
                        let notice = build_swarm_mention_notice(
                            &swarm_id,
                            &from,
                            board_seq,
                            &unread_messages,
                            unread_messages.len().max(1),
                        );
                        let res = match agent
                            .deliver_system_notice(
                                notice.kind,
                                notice.source,
                                notice.body,
                                notice.metadata,
                            )
                            .await
                        {
                            Ok(_) => agent.run_pending().await,
                            Err(err) => Err(err),
                        };
                        (res, None)
                    }
                    PendingSessionWork::TaskCompleted(task) => {
                        let res = match agent.deliver_task_completed(&task).await {
                            Ok(_) => agent.run_pending().await,
                            Err(err) => Err(err),
                        };
                        (res, None)
                    }
                    PendingSessionWork::TaskCompletedBatch(tasks) => {
                        for task in &tasks {
                            let _ = record
                                .event_tx
                                .unbounded_send(DaemonEvent::TaskExited { task: task.clone() });
                        }
                        let notice = build_task_completed_batch_notice(&tasks);
                        let res = match agent
                            .deliver_system_notice(
                                notice.kind,
                                notice.source,
                                notice.body,
                                notice.metadata,
                            )
                            .await
                        {
                            Ok(_) => agent.run_pending().await,
                            Err(err) => Err(err),
                        };
                        (res, None)
                    }
                    PendingSessionWork::Compact { .. } => {
                        unreachable!("PendingSessionWork::Compact handled before turn dispatch")
                    }
                    PendingSessionWork::RunExistingHead => (agent.run_pending().await, None),
                    PendingSessionWork::ConsumeCancel => {
                        let reason = record
                            .dispatch
                            .lock()
                            .unwrap_or_else(|poisoned| poisoned.into_inner())
                            .pending_cancel_reason
                            .take();
                        let _ = agent.cancel(reason).await;
                        (
                            Ok(TurnRunSummary {
                                cancelled: true,
                                final_state: agent.state(),
                                ..TurnRunSummary::default()
                            }),
                            None,
                        )
                    }
                },
            };

            // Record turn 1's token usage IMMEDIATELY before entering the steer/follow-up drain
            // loop so subsequent `check_session_project_budget` checks observe turn 1's spend AND
            // turn 1's usage is never lost if a follow-up hits the budget cap or errors (`[D62]`).
            if let Ok(ref summary) = result
                && summary.total_usage != TokenUsage::default()
            {
                self.record_session_project_usage(&record, summary.total_usage)
                    .await;
            }

            // Before setting `in_turn = false` and releasing `agent`, drain any steer/follow-up
            // or unconsumed cancel that arrived right as `agent` finished its turn!
            loop {
                let ctrl = record.control();
                if ctrl.is_cancel_requested() {
                    let reason = record
                        .dispatch
                        .lock()
                        .unwrap_or_else(|poisoned| poisoned.into_inner())
                        .pending_cancel_reason
                        .take();
                    let _ = agent.cancel(reason).await;
                    if let Ok(ref mut summary) = result {
                        summary.cancelled = true;
                        summary.final_state = agent.state();
                    }
                    continue;
                }
                if ctrl.has_pending_steer() || ctrl.has_pending_follow_up() {
                    if let Err(budget_err) = self.check_session_project_budget(&record).await {
                        budget_blocked_control = true;
                        result = Err(budget_err);
                        let mut dispatch = record
                            .dispatch
                            .lock()
                            .unwrap_or_else(|poisoned| poisoned.into_inner());
                        dispatch.in_turn = false;
                        dispatch.pending_cancel_reason = None;
                        break;
                    }
                    match agent.run_pending().await {
                        Ok(extra) => {
                            if extra.total_usage != TokenUsage::default() {
                                self.record_session_project_usage(&record, extra.total_usage)
                                    .await;
                            }
                            if let Ok(ref mut summary) = result {
                                merge_turn_summaries(summary, extra);
                            } else {
                                result = Ok(extra);
                            }
                        }
                        Err(err) => {
                            result = Err(err);
                            let mut dispatch = record
                                .dispatch
                                .lock()
                                .unwrap_or_else(|poisoned| poisoned.into_inner());
                            dispatch.in_turn = false;
                            dispatch.pending_cancel_reason = None;
                            break;
                        }
                    }
                    continue;
                }

                // Atomically verify under `dispatch` lock before clearing `in_turn` so no
                // concurrent steer or cancel can slip into `control` unnoticed.
                let mut dispatch = record
                    .dispatch
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner());
                let ctrl_again = record.control();
                if ctrl_again.is_cancel_requested()
                    || ctrl_again.has_pending_steer()
                    || ctrl_again.has_pending_follow_up()
                {
                    continue;
                }
                dispatch.in_turn = false;
                dispatch.pending_cancel_reason = None;
                break;
            }

            // Between-turn lossless auto-compaction (`#192` P0 #2, ADR 0004): after the turn
            // completes and `dispatch.in_turn` is cleared, compact earlier entries into a single
            // lossless `EntryKind::Compaction` node when prompt tokens reach the configured
            // threshold and enough entries exist beyond `auto_compact_keep_recent`.
            if let Ok(ref summary) = result
                && !summary.cancelled
                && summary.model_turns > 0
                && !self.is_draining()
                && let Some(threshold) = self.config.auto_compact_prompt_tokens
            {
                let observed_prompt_tokens = last_assistant_prompt_tokens(&agent)
                    .unwrap_or(summary.total_usage.prompt_tokens);
                if observed_prompt_tokens >= threshold {
                    match self
                        .append_lossless_compaction(
                            &record,
                            &mut agent,
                            None,
                            self.config.auto_compact_keep_recent,
                            Some("between-turn auto-compaction"),
                            true,
                        )
                        .await
                    {
                        Ok(Some(entry)) => {
                            info!(
                                "auto-compacted session '{}' at prompt_tokens={} (threshold={}, entry={})",
                                record.session_id, observed_prompt_tokens, threshold, entry.id
                            );
                        }
                        Ok(None) => {}
                        Err(err) => {
                            warn!(
                                "auto-compaction failed for session '{}': {err}",
                                record.session_id
                            );
                        }
                    }
                }
            }

            // Flush session event forwarder BEFORE resolving waiters or releasing `agent` so
            // `EventHub` and `record.snapshot` reflect the finished turn immediately and cannot
            // race with another `record.agent` holder (such as `rpc_session_compact`).
            self.flush_session_events(&record).await;

            let mut turn_err_msg: Option<String> = None;
            if let Err(ref err) = result {
                warn!("session '{}' turn error: {err}", record.session_id);
                let msg = err.to_string();
                turn_err_msg = Some(msg.clone());
                let was_idle = {
                    let mut snap = record
                        .snapshot
                        .lock()
                        .unwrap_or_else(|poisoned| poisoned.into_inner());
                    let was_idle = snap.summary.state == SessionState::Idle;
                    snap.summary.state = SessionState::Idle;
                    was_idle
                };
                let scope = EventScope::Session(record.session_id.clone());
                self.events.publish(
                    scope.clone(),
                    DaemonEvent::TurnError {
                        session_id: record.session_id.clone(),
                        message: msg,
                    },
                );
                if !was_idle {
                    self.events.publish(
                        scope,
                        DaemonEvent::SessionStateChanged {
                            session_id: record.session_id.clone(),
                            state: SessionState::Idle,
                        },
                    );
                }
            }

            // Snapshot transcript for zero-token `[D79]` post-session telemetry while holding
            // `agent` (hard `PR-08` zero-recursion check: immediately skip reflector sessions!).
            let post_turn_telemetry: Option<PostTurnTelemetrySnapshot> = if was_consume_cancel {
                None
            } else {
                let meta_opt = agent.tree().active_branch().ok().and_then(|b| {
                    b.first().and_then(|e| match &e.kind {
                        EntryKind::SessionMeta(m) => Some(m.clone()),
                        _ => None,
                    })
                });
                match meta_opt {
                    Some(meta) if !self.is_session_causally_excluded(&meta) => {
                        let entries = collect_tree_entries(agent.tree());
                        let source_session_path = agent.config().session_path.clone();
                        let outcome = match &result {
                            Err(_) => SessionOutcome::Error,
                            Ok(s) if s.cancelled => SessionOutcome::Aborted,
                            Ok(_) => SessionOutcome::Completed,
                        };
                        let recorded_at_ms = self.clock.now_ms();
                        let wall_ms = if meta.created_at_ms > 0 {
                            recorded_at_ms.saturating_sub(meta.created_at_ms)
                        } else {
                            recorded_at_ms.saturating_sub(turn_started_ms)
                        };
                        Some(PostTurnTelemetrySnapshot {
                            meta,
                            entries,
                            source_session_path,
                            outcome,
                            recorded_at_ms,
                            wall_ms,
                            turn_provenance,
                        })
                    }
                    _ => None,
                }
            };

            drop(agent);

            // P0.4: Surface unrecoverable non-coordinator worker turn errors to `@coordinator`
            // on the swarm's durable board so crashed workers never silently hang in `waiting`.
            if let Some(err_text) = turn_err_msg
                && let (Some(swarm_id), Some(member_name)) = (&record.swarm_id, &record.agent_name)
                && member_name != epsilon_core::COORDINATOR_NAME
            {
                let should_alert = {
                    let dispatch = record
                        .dispatch
                        .lock()
                        .unwrap_or_else(|poisoned| poisoned.into_inner());
                    !dispatch.killed
                        && !dispatch.terminating
                        && !self.is_session_killed(&record.session_id)
                };
                if should_alert {
                    self.post_worker_turn_error_alert(
                        swarm_id,
                        member_name,
                        &record.session_id,
                        &err_text,
                    )
                    .await;
                }
            }

            let (control_waiters, exiting) = {
                let mut dispatch = record
                    .dispatch
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner());
                let waiters = std::mem::take(&mut dispatch.control_waiters);
                let ctrl = record.control();
                let has_more_work = !dispatch.inbox.is_empty()
                    || (!budget_blocked_control
                        && (ctrl.has_pending_steer() || ctrl.has_pending_follow_up()))
                    || ctrl.is_cancel_requested();
                let exiting =
                    dispatch.terminating || dispatch.killed || self.is_draining() || !has_more_work;
                if exiting {
                    dispatch.running = false;
                    driver_guard.mark_loop_exited();
                }
                (waiters, exiting)
            };
            if exiting {
                final_telemetry = post_turn_telemetry;
                final_waiters = Some(FinalTurnWaiters {
                    control_waiters,
                    done_tx,
                    result,
                });
                break;
            }
            if let Some(snap) = post_turn_telemetry {
                // Continuation turn (`!exiting` because queued inbox / steer / follow-up work is
                // immediately continuing): still log zero-token `[D79]` metrics, but NEVER fire
                // post-session auto-reflection mid-session (Alert Card #227).
                self.handle_post_session_telemetry(
                    snap.meta,
                    snap.entries,
                    snap.source_session_path,
                    snap.outcome,
                    snap.recorded_at_ms,
                    snap.wall_ms,
                    true,
                    snap.turn_provenance,
                )
                .await;
            }
            resolve_turn_waiters(control_waiters, done_tx, result);
        }

        // Driver exited (`dispatch.running == false`): persist `[D79]` post-session telemetry
        // BEFORE dropping `driver_guard` (so `daemon.drain` waits cleanly) and BEFORE resolving
        // `final_waiters` (so `session.prompt(wait: true)` observes `sessions.jsonl` written),
        // without delaying `dispatch.running = false` for `TurnCompleted` subscribers.
        if let Some(snap) = final_telemetry {
            let has_concurrent_work = {
                let dispatch = record
                    .dispatch
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner());
                let ctrl = record.control();
                dispatch.running
                    || !dispatch.inbox.is_empty()
                    || ctrl.has_pending_steer()
                    || ctrl.has_pending_follow_up()
            };
            let skip_auto_reflection =
                has_concurrent_work || self.has_running_tasks_for_session(&record.session_id);
            self.handle_post_session_telemetry(
                snap.meta,
                snap.entries,
                snap.source_session_path,
                snap.outcome,
                snap.recorded_at_ms,
                snap.wall_ms,
                skip_auto_reflection,
                snap.turn_provenance,
            )
            .await;
        }

        // Driver exited (`dispatch.running == false`). For clean turn completions of `--ephemeral`
        // workers, attempt safe non-forced auto-retire (`PR-09`) BEFORE transitioning to `Waiting`
        // so `MemberStateChanged(Killed)` is emitted cleanly without a spurious `Waiting` race.
        let turn_succeeded = final_waiters
            .as_ref()
            .is_some_and(|w| matches!(&w.result, Ok(summary) if !summary.cancelled));
        let auto_retired = if turn_succeeded {
            self.maybe_auto_retire_ephemeral_member(&record).await
        } else {
            false
        };
        if !auto_retired {
            // Transition non-killed swarm member from `Working` -> `Waiting` ONLY if no new work,
            // running background tasks, or concurrent board/stall wake-up arrived (P0.3).
            self.maybe_transition_swarm_member_to_waiting(&record).await;
        }
        // Drop `driver_guard` BEFORE resolving final waiters so both `daemon.drain` waiters
        // and `session.prompt(wait: true)` callers observe `active_drivers == 0` immediately.
        drop(driver_guard);
        if let Some(waiters) = final_waiters {
            resolve_turn_waiters(waiters.control_waiters, waiters.done_tx, waiters.result);
        }
    }

    pub(super) async fn post_worker_turn_error_alert(
        self: &Arc<Self>,
        swarm_id: &SwarmId,
        member_name: &str,
        session_id: &SessionId,
        err_text: &str,
    ) {
        let Some(swarm_arc) = self.swarms.lock().await.get(swarm_id).cloned() else {
            return;
        };

        let sanitized = sanitize_fault_alert_text(err_text, 400);
        let body = format!(
            "[daemon fault alert] @coordinator worker '{member_name}' (session '{session_id}') hit an unrecoverable turn error: {sanitized}"
        );
        let explicit_to = vec![epsilon_core::COORDINATOR_NAME.to_owned()];

        let post_outcome = {
            let mut swarm = swarm_arc.lock().await;
            let res = swarm
                .post_board(member_name, body, &explicit_to, false)
                .await;
            match res {
                Ok((msg, wakes)) => {
                    let mut meta = BTreeMap::new();
                    let mut guards = Vec::with_capacity(wakes.len());
                    for w in &wakes {
                        guards.push(self.begin_session_wakeup(&w.session_id));
                        if let Some(m) = swarm.member(&w.member) {
                            meta.insert(
                                w.member.clone(),
                                (
                                    m.workspace_path.clone(),
                                    swarm.member_session_path(&w.member),
                                ),
                            );
                        }
                    }
                    Ok((msg, wakes, meta, guards))
                }
                Err(err) => Err(err),
            }
        };

        match post_outcome {
            Ok((msg, wakes, meta, guards)) => {
                if let Err(err) = self
                    .deliver_board_wakeups(swarm_id, member_name, msg.seq, &wakes, &meta)
                    .await
                {
                    warn!(
                        "failed to wake coordinator for worker '{member_name}' turn error in swarm '{swarm_id}': {err}"
                    );
                }
                drop(guards);
                self.flush_swarm_events(swarm_id).await;
                self.notify_swarm_activity(swarm_id).await;
                self.sync_swarm_stall_status(swarm_id).await;
            }
            Err(err) => {
                warn!(
                    "failed to post worker fault alert for '{member_name}' in swarm '{swarm_id}': {err}"
                );
            }
        }
    }

    /// Safely auto-retire (`force = false`) an `--ephemeral` non-coordinator worker after a clean
    /// turn completion when it is idle, has no live descendants, and the daemon is not draining.
    ///
    /// Strictly enforces `PR-09`: if an isolated worktree/fork has uncommitted changes or unmerged
    /// commits, returns `false` without removing the worktree or marking the member killed so the
    /// caller leaves the member safely in `MemberState::Waiting`.
    pub(super) async fn maybe_auto_retire_ephemeral_member(
        self: &Arc<Self>,
        record: &Arc<SessionRecord>,
    ) -> bool {
        let (Some(swarm_id), Some(member_name)) = (&record.swarm_id, &record.agent_name) else {
            return false;
        };
        if member_name == epsilon_core::COORDINATOR_NAME || self.is_draining() {
            return false;
        }
        let Some(swarm_arc) = self.swarms.lock().await.get(swarm_id).cloned() else {
            return false;
        };

        // 1. Check ephemeral flag, state, live descendants, and workspace handle under `swarm_arc`
        //    BEFORE taking `record.dispatch` / `record.agent` (matches `rpc_swarm_kill` lock order).
        let isolated_check = {
            let swarm = swarm_arc.lock().await;
            let Some(member) = swarm.member(member_name) else {
                return false;
            };
            if !member.ephemeral
                || member.state == MemberState::Killed
                || member.host_peer.is_some()
                || swarm.has_live_descendants(member_name)
            {
                return false;
            }
            if member.workspace_mode != WorkspaceMode::Inherit {
                let handle = swarm
                    .workspace_handle(member_name)
                    .cloned()
                    .unwrap_or_else(|| WorkspaceHandle {
                        name: member_name.clone(),
                        path: member.workspace_path.clone(),
                        branch: member.branch.clone(),
                        mode: member.workspace_mode,
                        backend: self.workspace.name().to_owned(),
                    });
                let extra_refs = swarm.parent_merged_refs(member_name);
                Some((handle, extra_refs))
            } else {
                None
            }
        };

        // 2. Fast PR-09 dirty check outside locks so dirty worktrees are left untouched in Waiting.
        if let Some((ref handle, ref extra_refs)) = isolated_check {
            match self
                .workspace
                .is_dirty_with_merged_refs(handle, extra_refs)
                .await
            {
                Ok(dirty) if dirty.has_uncommitted_work() => {
                    warn!(
                        "ephemeral worker '{}' in swarm '{}' has uncommitted/unmerged work in '{}' ({} uncommitted file(s), {} unmerged commit(s)); skipping auto-retire to protect work (PR-09)",
                        member_name,
                        swarm_id,
                        handle.path,
                        dirty.uncommitted_files.len(),
                        dirty.unmerged_commits
                    );
                    return false;
                }
                Ok(_) => {}
                Err(err) => {
                    warn!(
                        "ephemeral worker '{}' in swarm '{}' failed dirty check ({err}); skipping auto-retire fail-closed",
                        member_name, swarm_id
                    );
                    return false;
                }
            }
        }

        // 3. Atomically verify `still_idle` and pause new dispatch (`terminating = true`).
        let acquired_terminating = {
            let mut dispatch = record
                .dispatch
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            let ctrl = record.control();
            let still_idle = !dispatch.running
                && !dispatch.killed
                && !dispatch.terminating
                && dispatch.inbox.is_empty()
                && !ctrl.has_pending_steer()
                && !ctrl.has_pending_follow_up()
                && !self.is_session_waking(&record.session_id)
                && !self.has_running_tasks_for_session(&record.session_id)
                && !self.is_draining();
            if still_idle {
                dispatch.terminating = true;
                true
            } else {
                false
            }
        };
        if !acquired_terminating {
            return false;
        }

        // 4. Acquire `record.agent` before `swarm_arc` (exact `rpc_swarm_kill` lock order).
        let agent_guard = record.agent.lock().await;

        // 5. Final atomic validation + non-forced `kill_worker(COORDINATOR_NAME, member_name, false)`.
        let kill_outcome: Option<CoreResult<epsilon_proto::SwarmMember>> = {
            let mut swarm = swarm_arc.lock().await;
            let still_eligible = {
                let dispatch = record
                    .dispatch
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner());
                let ctrl = record.control();
                !dispatch.running
                    && !dispatch.killed
                    && dispatch.inbox.is_empty()
                    && !ctrl.has_pending_steer()
                    && !ctrl.has_pending_follow_up()
                    && !self.is_session_waking(&record.session_id)
                    && !self.has_running_tasks_for_session(&record.session_id)
                    && !self.is_draining()
            };
            let member_ok = swarm.member(member_name).is_some_and(|m| {
                m.ephemeral
                    && m.state != MemberState::Killed
                    && m.host_peer.is_none()
                    && !swarm.has_live_descendants(member_name)
            });
            if still_eligible && member_ok {
                Some(
                    swarm
                        .kill_worker(epsilon_core::COORDINATOR_NAME, member_name, false)
                        .await,
                )
            } else {
                None
            }
        };

        let killed = match kill_outcome {
            Some(Ok(killed)) => killed,
            Some(Err(err)) => {
                warn!(
                    "ephemeral worker '{}' in swarm '{}' failed safe auto-retire (leaving in waiting): {err}",
                    member_name, swarm_id
                );
                let should_resume = {
                    let mut dispatch = record
                        .dispatch
                        .lock()
                        .unwrap_or_else(|poisoned| poisoned.into_inner());
                    dispatch.terminating = false;
                    if !dispatch.running
                        && !dispatch.inbox.is_empty()
                        && !dispatch.killed
                        && !self.is_draining()
                    {
                        dispatch.begin_driver();
                        true
                    } else {
                        false
                    }
                };
                drop(agent_guard);
                if should_resume {
                    self.spawn_session_driver(Arc::clone(record));
                }
                return false;
            }
            None => {
                let should_resume = {
                    let mut dispatch = record
                        .dispatch
                        .lock()
                        .unwrap_or_else(|poisoned| poisoned.into_inner());
                    dispatch.terminating = false;
                    if !dispatch.running
                        && !dispatch.inbox.is_empty()
                        && !dispatch.killed
                        && !self.is_draining()
                    {
                        dispatch.begin_driver();
                        true
                    } else {
                        false
                    }
                };
                drop(agent_guard);
                if should_resume {
                    self.spawn_session_driver(Arc::clone(record));
                }
                return false;
            }
        };

        // 6. Permanently mark session killed and drain any late work/waiters cleanly.
        let retire_reason = format!("ephemeral worker '{member_name}' auto-retired");
        self.mark_session_killed(&killed.session_id);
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
            fail_pending_work(item, CoreError::InvalidState(retire_reason.clone()));
        }
        for tx in drained_waiters {
            let _ = tx.send(Err(CoreError::InvalidState(retire_reason.clone())));
        }
        drop(agent_guard);
        self.cleanup_session_tmp(&killed.session_id);

        // 7. Cancel any active schedules owned by the retired worker.
        {
            let mut sched = self.scheduler.lock().await;
            let active_ids: Vec<ScheduleId> = sched
                .list(Some(&killed.session_id))
                .into_iter()
                .filter(|s| s.active)
                .map(|s| s.id)
                .collect();
            if !active_ids.is_empty() {
                for id in active_ids {
                    let _ = sched.cancel(&id);
                }
                let path = self.config.scheduler_path.to_string_lossy().into_owned();
                let _ = sched.save(self.fs.as_ref(), &path).await;
            }
        }

        self.flush_swarm_events(swarm_id).await;
        self.notify_swarm_activity(swarm_id).await;
        self.sync_swarm_stall_status(swarm_id).await;
        info!(
            "auto-retired ephemeral worker '{}' (session '{}') in swarm '{}'",
            member_name, killed.session_id, swarm_id
        );
        true
    }

    pub(super) async fn maybe_transition_swarm_member_to_waiting(&self, record: &SessionRecord) {
        if let (Some(swarm_id), Some(member_name)) = (&record.swarm_id, &record.agent_name) {
            let swarm_opt = self.swarms.lock().await.get(swarm_id).cloned();
            if let Some(swarm_arc) = swarm_opt {
                let transitioned = {
                    let mut swarm = swarm_arc.lock().await;
                    let still_idle = {
                        let dispatch = record
                            .dispatch
                            .lock()
                            .unwrap_or_else(|poisoned| poisoned.into_inner());
                        let ctrl = record.control();
                        !dispatch.running
                            && !dispatch.killed
                            && !dispatch.terminating
                            && dispatch.inbox.is_empty()
                            && !ctrl.has_pending_steer()
                            && !ctrl.has_pending_follow_up()
                            && !self.is_session_waking(&record.session_id)
                            && !self.has_running_tasks_for_session(&record.session_id)
                    };
                    if still_idle
                        && let Some(m) = swarm.member(member_name)
                        && m.state == MemberState::Working
                    {
                        let _ = swarm
                            .set_member_state(member_name, MemberState::Waiting)
                            .await;
                        true
                    } else {
                        false
                    }
                };
                if transitioned {
                    self.flush_swarm_events(swarm_id).await;
                    if member_name != epsilon_core::COORDINATOR_NAME {
                        self.notify_swarm_activity(swarm_id).await;
                    }
                    self.sync_swarm_stall_status(swarm_id).await;
                }
            }
        }
    }
}

/// Coalesce consecutive queued `TaskCompleted` or `SwarmMention` follow-up items for the same
/// session into a single turn (`#57` P0.1 / P1.3).
pub(super) fn coalesce_next_work(
    first: PendingSessionWork,
    inbox: &mut VecDeque<PendingSessionWork>,
) -> PendingSessionWork {
    match first {
        PendingSessionWork::TaskCompleted(first_task) => {
            let mut batch = vec![first_task];
            while matches!(
                inbox.front(),
                Some(
                    PendingSessionWork::TaskCompleted(_)
                        | PendingSessionWork::TaskCompletedBatch(_)
                )
            ) {
                match inbox.pop_front() {
                    Some(PendingSessionWork::TaskCompleted(task)) => batch.push(task),
                    Some(PendingSessionWork::TaskCompletedBatch(tasks)) => batch.extend(tasks),
                    _ => break,
                }
            }
            if batch.len() == 1 {
                PendingSessionWork::TaskCompleted(batch.pop().expect("single task"))
            } else {
                PendingSessionWork::TaskCompletedBatch(batch)
            }
        }
        PendingSessionWork::TaskCompletedBatch(mut batch) => {
            while matches!(
                inbox.front(),
                Some(
                    PendingSessionWork::TaskCompleted(_)
                        | PendingSessionWork::TaskCompletedBatch(_)
                )
            ) {
                match inbox.pop_front() {
                    Some(PendingSessionWork::TaskCompleted(task)) => batch.push(task),
                    Some(PendingSessionWork::TaskCompletedBatch(tasks)) => batch.extend(tasks),
                    _ => break,
                }
            }
            if batch.len() == 1 {
                PendingSessionWork::TaskCompleted(batch.pop().expect("single task"))
            } else {
                PendingSessionWork::TaskCompletedBatch(batch)
            }
        }
        PendingSessionWork::SwarmMention {
            swarm_id,
            mut from,
            mut board_seq,
            unread_messages,
        } => {
            let mut by_seq: BTreeMap<u64, BoardMessage> = BTreeMap::new();
            for msg in unread_messages {
                by_seq.insert(msg.seq, msg);
            }
            let mut senders: Vec<String> = vec![from.clone()];
            while let Some(PendingSessionWork::SwarmMention {
                swarm_id: next_swarm,
                ..
            }) = inbox.front()
            {
                if next_swarm != &swarm_id {
                    break;
                }
                if let Some(PendingSessionWork::SwarmMention {
                    from: next_from,
                    board_seq: next_seq,
                    unread_messages: next_unread,
                    ..
                }) = inbox.pop_front()
                {
                    if next_seq >= board_seq {
                        board_seq = next_seq;
                    }
                    if !senders.contains(&next_from) {
                        senders.push(next_from);
                    }
                    for msg in next_unread {
                        by_seq.insert(msg.seq, msg);
                    }
                }
            }
            if senders.len() > 1 {
                from = senders.join(",");
            }
            let merged_unread: Vec<BoardMessage> = by_seq.into_values().collect();
            if let Some(last) = merged_unread.last()
                && last.seq > board_seq
            {
                board_seq = last.seq;
            }
            PendingSessionWork::SwarmMention {
                swarm_id,
                from,
                board_seq,
                unread_messages: merged_unread,
            }
        }
        other => other,
    }
}

pub(super) fn build_swarm_mention_notice(
    swarm_id: &SwarmId,
    from: &str,
    board_seq: u64,
    unread_messages: &[BoardMessage],
    coalesced_count: usize,
) -> QueuedSystemNotice {
    let mut by_seq: BTreeMap<u64, &BoardMessage> = BTreeMap::new();
    for unread in unread_messages {
        by_seq.insert(unread.seq, unread);
    }
    let mut body_lines = Vec::with_capacity(by_seq.len());
    for unread in by_seq.values() {
        body_lines.push(format!(
            "[#{} from @{}] {}",
            unread.seq, unread.from, unread.body
        ));
    }
    let mut metadata = BTreeMap::new();
    metadata.insert("swarm_id".to_owned(), swarm_id.as_str().to_owned());
    metadata.insert("from".to_owned(), from.to_owned());
    metadata.insert("board_seq".to_owned(), board_seq.to_string());
    if coalesced_count > 1 {
        metadata.insert("coalesced_count".to_owned(), coalesced_count.to_string());
    }
    QueuedSystemNotice {
        kind: SystemNoticeKind::SwarmMention,
        source: format!("swarm:{swarm_id}/{from}"),
        body: body_lines.join("\n"),
        metadata,
    }
}

pub(super) fn build_task_completed_batch_notice(tasks: &[TaskInfo]) -> QueuedSystemNotice {
    let mut lines = Vec::with_capacity(tasks.len() + 1);
    lines.push(format!("{} background tasks finished:", tasks.len()));
    let mut ids = Vec::with_capacity(tasks.len());
    for task in tasks {
        ids.push(task.id.as_str().to_owned());
        let command_summary = epsilon_core::truncate_command_summary(&task.command, 200);
        lines.push(format!(
            "- Background task {} (`{}`) finished with state {:?}. Log: {}",
            task.id,
            command_summary,
            task.state,
            task.log_path.as_deref().unwrap_or("none")
        ));
    }
    let mut metadata = BTreeMap::new();
    metadata.insert("count".to_owned(), tasks.len().to_string());
    metadata.insert("task_ids".to_owned(), ids.join(","));
    if let Some(last) = tasks.last() {
        metadata.insert("task_id".to_owned(), last.id.as_str().to_owned());
        if let Some(log_path) = &last.log_path {
            metadata.insert("log_path".to_owned(), log_path.clone());
        }
    }
    QueuedSystemNotice {
        kind: SystemNoticeKind::TaskCompleted,
        source: "tasks:batch".to_owned(),
        body: lines.join("\n"),
        metadata,
    }
}

pub(super) fn sanitize_fault_alert_text(raw: &str, max_chars: usize) -> String {
    let normalized = raw.replace('@', "(at)").replace(['\r', '\n'], " ");
    let trimmed = normalized.trim();
    if trimmed.chars().count() <= max_chars {
        trimmed.to_owned()
    } else {
        let truncated: String = trimmed.chars().take(max_chars).collect();
        format!("{truncated}...")
    }
}

pub(super) fn merge_turn_summaries(base: &mut TurnRunSummary, extra: TurnRunSummary) {
    base.model_turns = base.model_turns.saturating_add(extra.model_turns);
    base.tool_calls_executed = base
        .tool_calls_executed
        .saturating_add(extra.tool_calls_executed);
    base.tool_calls_skipped = base
        .tool_calls_skipped
        .saturating_add(extra.tool_calls_skipped);
    base.cancelled |= extra.cancelled;
    base.total_usage = base.total_usage.saturating_add(extra.total_usage);
    base.final_state = extra.final_state;
}

struct PostTurnTelemetrySnapshot {
    meta: SessionMeta,
    entries: Vec<SessionEntry>,
    source_session_path: String,
    outcome: SessionOutcome,
    recorded_at_ms: u64,
    wall_ms: u64,
    turn_provenance: Option<CausalProvenance>,
}

pub(super) struct FinalTurnWaiters {
    pub(super) control_waiters: Vec<oneshot::Sender<CoreResult<TurnRunSummary>>>,
    pub(super) done_tx: Option<oneshot::Sender<CoreResult<TurnRunSummary>>>,
    pub(super) result: CoreResult<TurnRunSummary>,
}

pub(super) fn resolve_turn_waiters(
    control_waiters: Vec<oneshot::Sender<CoreResult<TurnRunSummary>>>,
    done_tx: Option<oneshot::Sender<CoreResult<TurnRunSummary>>>,
    result: CoreResult<TurnRunSummary>,
) {
    for waiter in control_waiters {
        let cloned = match &result {
            Ok(summary) => Ok(summary.clone()),
            Err(err) => Err(clone_core_error(err)),
        };
        let _ = waiter.send(cloned);
    }
    if let Some(tx) = done_tx {
        let _ = tx.send(result);
    }
}

pub(super) fn fail_pending_work(work: PendingSessionWork, err: CoreError) {
    match work {
        PendingSessionWork::Prompt {
            done_tx: Some(tx), ..
        }
        | PendingSessionWork::Notice {
            done_tx: Some(tx), ..
        } => {
            let _ = tx.send(Err(err));
        }
        _ => {}
    }
}
