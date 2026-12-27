//! Per-session deterministic work queue, turn driver loop, work coalescing, fault alerting,
//! and post-turn swarm state transitions.

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::sync::Arc;
use std::time::Duration;

use epsilon_core::{
    AgentLoop, CoreError, CoreResult, DirectChildSnapshot, QueuedSystemNotice, SessionTree,
    SwarmManager, TurnExitContext, TurnExitDecision, TurnRunSummary, WorkspaceHandle,
    classify_turn_exit, is_cos_agent_id,
};
use epsilon_proto::{
    AgentDisposition, AssistantPart, BoardMessage, BoardPayload, CausalProvenance, DaemonEvent,
    EntryId, EntryKind, EventScope, FaultClass, MemberState, PromptMode, ScheduleId, SessionEntry,
    SessionId, SessionMeta, SessionOutcome, SessionState, SwarmId, SystemNoticeKind, TaskInfo,
    TaskState, TokenUsage, WorkspaceMode,
};
use tokio::sync::oneshot;
use tracing::{info, warn};

use super::compaction::last_assistant_prompt_tokens;
use super::rpc_session::{
    collect_tree_entries, is_background_system_session, is_background_system_session_parts,
};
use super::rpc_swarm::WakeupGuard;
use super::{
    DEFAULT_COMPACT_KEEP_RECENT, DaemonState, MAX_TRANSIENT_TURN_RETRIES, PendingSessionWork,
    SessionRecord, SettledTurnOutcome, TurnWaitOutcome, clone_core_error,
};

/// Panic-safe RAII guard ensuring every `run_session_driver` exit path (normal return,
/// cancellation, or panic) clears dispatch flags when needed, decrements `active_drivers`,
/// and wakes `daemon.drain` waiters.
pub(super) struct SessionDriverGuard {
    pub(super) state: Arc<DaemonState>,
    pub(super) record: Arc<SessionRecord>,
    pub(super) loop_exited: bool,
    pub(super) active_done_tx: Option<oneshot::Sender<CoreResult<TurnWaitOutcome>>>,
}

impl SessionDriverGuard {
    pub(super) fn new(state: Arc<DaemonState>, record: Arc<SessionRecord>) -> Self {
        Self {
            state,
            record,
            loop_exited: false,
            active_done_tx: None,
        }
    }

    /// Record that the driver loop already cleared `dispatch.running = false` and
    /// `dispatch.in_turn = false` cleanly so `Drop` only decrements `active_drivers`
    /// without clobbering any newer driver spawned concurrently.
    pub(super) fn mark_loop_exited(&mut self) {
        self.loop_exited = true;
    }

    pub(super) fn set_active_done_tx(
        &mut self,
        done_tx: Option<oneshot::Sender<CoreResult<TurnWaitOutcome>>>,
    ) {
        self.active_done_tx = done_tx;
    }

    pub(super) fn take_active_done_tx(
        &mut self,
    ) -> Option<oneshot::Sender<CoreResult<TurnWaitOutcome>>> {
        self.active_done_tx.take()
    }
}

/// Double-panic / cancellation-safe RAII guard held by the async panic cleanup task spawned from
/// [`SessionDriverGuard::drop`]. Guarantees `dispatch.running` and `dispatch.active_drivers` can
/// never leak even if the cleanup task itself panics or is cancelled during shutdown.
struct PanicCleanupGuard {
    state: Arc<DaemonState>,
    record: Arc<SessionRecord>,
    armed: bool,
    released_running: bool,
}

impl Drop for PanicCleanupGuard {
    fn drop(&mut self) {
        if self.armed {
            {
                let mut dispatch = self
                    .record
                    .dispatch
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner());
                if !self.released_running {
                    dispatch.pending_turn = false;
                    dispatch.in_turn = false;
                    dispatch.in_compact = false;
                    dispatch.running = false;
                    dispatch.pending_cancel_reason = None;
                }
                dispatch.active_drivers = dispatch.active_drivers.saturating_sub(1);
            }
            self.state.drain_notify.notify_waiters();
        }
    }
}

impl Drop for SessionDriverGuard {
    fn drop(&mut self) {
        if self.loop_exited {
            {
                let mut dispatch = self
                    .record
                    .dispatch
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner());
                dispatch.active_drivers = dispatch.active_drivers.saturating_sub(1);
            }
            self.state.drain_notify.notify_waiters();
            return;
        }

        let err_msg = "session driver terminated unexpectedly".to_owned();
        let done_tx = self.active_done_tx.take();

        if let Ok(handle) = tokio::runtime::Handle::try_current() {
            // Keep `dispatch.running = true` and `dispatch.active_drivers` held across the
            // async panic cleanup task so concurrent prompts queue cleanly into `dispatch.inbox`,
            // `daemon.drain` waits for cleanup, and no replacement driver can race with
            // `cancel_for_drain_without_entry()` or `TurnError` publication.
            let drained_waiters = {
                let mut dispatch = self
                    .record
                    .dispatch
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner());
                dispatch.pending_turn = false;
                dispatch.in_turn = false;
                dispatch.in_compact = false;
                dispatch.pending_cancel_reason = None;
                std::mem::take(&mut dispatch.control_waiters)
            };

            let state = Arc::clone(&self.state);
            let record = Arc::clone(&self.record);
            handle.spawn(async move {
                let mut cleanup_guard = PanicCleanupGuard {
                    state: Arc::clone(&state),
                    record: Arc::clone(&record),
                    armed: true,
                    released_running: false,
                };

                // 1. Flush pre-panic session events so `TurnError` and
                //    `SessionStateChanged { Idle }` are ordered strictly after pre-panic events.
                state.flush_session_events(&record).await;

                // 2. Publish `TurnError` while we still hold `dispatch.running = true` so it can
                //    never interleave with a subsequent turn's event stream.
                let scope = EventScope::Session(record.session_id.clone());
                state.events.publish(
                    scope.clone(),
                    DaemonEvent::TurnError {
                        session_id: record.session_id.clone(),
                        message: err_msg.clone(),
                    },
                );

                // 3. Lock `record.agent` and cancel any orphaned foreground subprocess / dirty
                //    turn state back to `Idle`.
                let (emitted_idle_via_agent, end_entry_id) = {
                    let mut agent = record.agent.lock().await;
                    let emitted = if agent.state() != SessionState::Idle {
                        agent.cancel_for_drain_without_entry().await;
                        true
                    } else {
                        false
                    };
                    (emitted, agent.tree().head_id().cloned())
                };
                state.record_session_last_settled(
                    &record.session_id,
                    end_entry_id,
                    SettledTurnOutcome::Faulted,
                    true,
                    Some(err_msg.clone()),
                );

                // 4. Flush post-cancel events.
                state.flush_session_events(&record).await;

                // 5. Reset snapshot state to `Idle` and publish `SessionStateChanged { Idle }` if
                //    the agent cancel path did not already emit it.
                {
                    let mut snap = record
                        .snapshot
                        .lock()
                        .unwrap_or_else(|poisoned| poisoned.into_inner());
                    snap.summary.state = SessionState::Idle;
                }
                if !emitted_idle_via_agent {
                    state.events.publish(
                        scope,
                        DaemonEvent::SessionStateChanged {
                            session_id: record.session_id.clone(),
                            state: SessionState::Idle,
                        },
                    );
                }

                // 6. Decide under `record.dispatch` lock whether to hand off directly to a fresh
                //    driver for queued inbox / control work, or release `dispatch.running` and
                //    `active_drivers`.
                let handoff_guard = {
                    let mut dispatch = record
                        .dispatch
                        .lock()
                        .unwrap_or_else(|poisoned| poisoned.into_inner());
                    let ctrl = record.control();
                    let has_pending_work = !dispatch.inbox.is_empty()
                        || ctrl.has_pending_steer()
                        || ctrl.has_pending_follow_up()
                        || ctrl.is_cancel_requested();
                    if has_pending_work
                        && !dispatch.killed
                        && !dispatch.terminating
                        && !state.is_draining()
                    {
                        // Transfer our held `dispatch.running = true` and `active_drivers` slot
                        // directly to the new `SessionDriverGuard` without dropping to 0 or
                        // double-incrementing.
                        cleanup_guard.armed = false;
                        Some(SessionDriverGuard::new(
                            Arc::clone(&state),
                            Arc::clone(&record),
                        ))
                    } else {
                        dispatch.running = false;
                        cleanup_guard.released_running = true;
                        None
                    }
                };

                if let Some(new_guard) = handoff_guard {
                    let state_clone = Arc::clone(&state);
                    let record_clone = Arc::clone(&record);
                    tokio::spawn(async move {
                        state_clone
                            .run_session_driver(record_clone, new_guard)
                            .await;
                    });
                    if !drained_waiters.is_empty() || done_tx.is_some() {
                        resolve_turn_waiters(
                            drained_waiters,
                            done_tx,
                            Err(CoreError::Model(err_msg)),
                            None,
                        );
                    }
                } else {
                    // `dispatch.running` is now `false` while `active_drivers` is still held by
                    // `cleanup_guard`, matching normal driver exit so
                    // `maybe_transition_swarm_member_to_waiting` observes `!dispatch.running`
                    // while `daemon.drain` still waits for swarm cleanup.
                    let _ = state
                        .maybe_transition_swarm_member_to_waiting(&record)
                        .await;
                    {
                        let mut dispatch = record
                            .dispatch
                            .lock()
                            .unwrap_or_else(|poisoned| poisoned.into_inner());
                        dispatch.active_drivers = dispatch.active_drivers.saturating_sub(1);
                        cleanup_guard.armed = false;
                    }
                    state.drain_notify.notify_waiters();
                    if !drained_waiters.is_empty() || done_tx.is_some() {
                        resolve_turn_waiters(
                            drained_waiters,
                            done_tx,
                            Err(CoreError::Model(err_msg)),
                            None,
                        );
                    }
                }
            });
        } else {
            // Runtime already tearing down: fall back cleanly to synchronous reset.
            let drained_waiters = {
                let mut dispatch = self
                    .record
                    .dispatch
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner());
                dispatch.pending_turn = false;
                dispatch.in_turn = false;
                dispatch.in_compact = false;
                dispatch.running = false;
                dispatch.pending_cancel_reason = None;
                dispatch.active_drivers = dispatch.active_drivers.saturating_sub(1);
                std::mem::take(&mut dispatch.control_waiters)
            };
            {
                let mut snap = self
                    .record
                    .snapshot
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner());
                snap.summary.state = SessionState::Idle;
            }
            self.state.record_session_last_settled(
                &self.record.session_id,
                self.record.snapshot_head_id(),
                SettledTurnOutcome::Faulted,
                true,
                Some(err_msg.clone()),
            );
            let scope = EventScope::Session(self.record.session_id.clone());
            self.state.events.publish(
                scope.clone(),
                DaemonEvent::TurnError {
                    session_id: self.record.session_id.clone(),
                    message: err_msg.clone(),
                },
            );
            self.state.events.publish(
                scope,
                DaemonEvent::SessionStateChanged {
                    session_id: self.record.session_id.clone(),
                    state: SessionState::Idle,
                },
            );
            if !drained_waiters.is_empty() || done_tx.is_some() {
                resolve_turn_waiters(
                    drained_waiters,
                    done_tx,
                    Err(CoreError::Model(err_msg)),
                    None,
                );
            }
            self.state.drain_notify.notify_waiters();
        }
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
        self.enqueue_session_work_with_wakeup(record, work, urgent, None)
    }

    /// Enqueue work onto a session's deterministic runner, atomically releasing an optional
    /// [`WakeupGuard`] under `record.dispatch` lock strictly AFTER placing work (or calling
    /// `dispatch.begin_driver()`) and strictly BEFORE releasing `record.dispatch` or spawning the
    /// session driver. Lock order is strictly `record.dispatch -> waking_sessions`.
    pub(crate) fn enqueue_session_work_with_wakeup(
        self: &Arc<Self>,
        record: Arc<SessionRecord>,
        work: PendingSessionWork,
        urgent: bool,
        wakeup_guard: Option<WakeupGuard>,
    ) -> bool {
        // T12 / F2-H2: Human `PromptMode::Steer` interrupts a session holding armed one-shot
        // barriers -> transition armed barriers to `BarrierStatus::SuspendedBySteer` so the agent
        // never silently re-sleeps on stale barrier state.
        let mut work = work;
        if let PendingSessionWork::Prompt {
            ref mut text,
            mode: PromptMode::Steer,
            ..
        } = work
        {
            let suspended =
                self.suspend_barriers_for_steer(&record.session_id, self.clock.now_ms());
            if !suspended.is_empty() {
                let mut notice = String::from(
                    "\n[System Notice: Suspended armed one-shot barrier(s) due to urgent steer — explicitly call wait.resume or wait.cancel:\n",
                );
                for (sub_id, remaining) in suspended {
                    notice.push_str(&format!(
                        "- barrier '{sub_id}' remaining branches: [{}]\n",
                        remaining.join(", ")
                    ));
                }
                notice.push(']');
                text.push_str(&notice);
            }
        }

        let draining = self.is_draining();
        let should_spawn = 'dispatch_lock: {
            let mut dispatch = record
                .dispatch
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            if dispatch.killed || self.is_session_killed(&record.session_id) {
                dispatch.killed = true;
                drop(wakeup_guard);
                fail_pending_work(
                    work,
                    CoreError::InvalidState(format!(
                        "session '{}' is killed and cannot run new turns",
                        record.session_id
                    )),
                );
                return false;
            }
            let filtered_work = match work {
                PendingSessionWork::SwarmMention {
                    swarm_id,
                    from,
                    board_seq,
                    unread_messages,
                    idempotency_key,
                } => match dispatch.tailed_board_reads.get(&swarm_id) {
                    Some(tracker) => prune_swarm_mention_work(
                        swarm_id,
                        from,
                        board_seq,
                        unread_messages,
                        idempotency_key,
                        |seq| tracker.contains(seq),
                    ),
                    None => Some(PendingSessionWork::SwarmMention {
                        swarm_id,
                        from,
                        board_seq,
                        unread_messages,
                        idempotency_key,
                    }),
                },
                other => Some(other),
            };
            let Some(work) = filtered_work else {
                // Every message in this SwarmMention was already returned to this session via
                // `board.tail`.
                //
                // If no driver is currently running and we hold a `wakeup_guard`, `SwarmManager`
                // transitioned this member to `Working` and/or a departing driver skipped
                // `Working -> Waiting` while `is_session_waking` was true. Spawn a zero-turn
                // driver on the empty inbox so it cleanly settles `Working -> Waiting` without
                // running an LLM turn or stranding `MemberState::Working` (`PR-06`).
                if !dispatch.running && !dispatch.terminating && !draining && wakeup_guard.is_some()
                {
                    dispatch.begin_driver();
                    drop(wakeup_guard);
                    break 'dispatch_lock true;
                }
                let was_running = dispatch.running;
                drop(wakeup_guard);
                return was_running;
            };
            if dispatch.running {
                match work {
                    PendingSessionWork::Prompt {
                        text,
                        mode: PromptMode::Steer,
                        prompt_id,
                        expected_epoch,
                        from,
                        delegated_by,
                        done_tx,
                        idempotency_key,
                    } => {
                        if !draining
                            && dispatch.in_turn
                            && expected_epoch.is_none()
                            && from.is_none()
                            && delegated_by.is_none()
                            && idempotency_key.is_none()
                        {
                            record.control().enqueue_steer_with_key(text, prompt_id);
                            if let Some(tx) = done_tx {
                                dispatch.control_waiters.push(tx);
                            }
                        } else {
                            insert_queued_steer(
                                &mut dispatch.inbox,
                                PendingSessionWork::Prompt {
                                    text,
                                    mode: PromptMode::Steer,
                                    prompt_id,
                                    expected_epoch,
                                    from,
                                    delegated_by,
                                    done_tx,
                                    idempotency_key,
                                },
                            );
                        }
                    }
                    PendingSessionWork::Prompt {
                        text,
                        mode,
                        prompt_id,
                        expected_epoch,
                        from,
                        delegated_by,
                        done_tx,
                        idempotency_key,
                    } => {
                        // Queue non-urgent prompts (`Normal` / `FollowUp`) onto `dispatch.inbox` so
                        // they execute right after the active turn settles to `Idle` AND `done_tx`
                        // receives the real `TurnWaitOutcome`!
                        dispatch.inbox.push_back(PendingSessionWork::Prompt {
                            text,
                            mode,
                            prompt_id,
                            expected_epoch,
                            from,
                            delegated_by,
                            done_tx,
                            idempotency_key,
                        });
                    }
                    PendingSessionWork::Notice {
                        notice,
                        done_tx,
                        idempotency_key,
                    } => {
                        if !draining && urgent && dispatch.in_turn && idempotency_key.is_none() {
                            record.control().enqueue_system_notice(notice, true);
                            if let Some(tx) = done_tx {
                                dispatch.control_waiters.push(tx);
                            }
                        } else if urgent {
                            insert_queued_urgent(
                                &mut dispatch.inbox,
                                PendingSessionWork::Notice {
                                    notice,
                                    done_tx,
                                    idempotency_key,
                                },
                            );
                        } else {
                            dispatch.inbox.push_back(PendingSessionWork::Notice {
                                notice,
                                done_tx,
                                idempotency_key,
                            });
                        }
                    }
                    PendingSessionWork::SwarmMention {
                        swarm_id,
                        from,
                        board_seq,
                        unread_messages,
                        idempotency_key,
                    } => {
                        if !draining && urgent && dispatch.in_turn && idempotency_key.is_none() {
                            let notice = build_swarm_mention_notice(
                                &swarm_id,
                                &from,
                                board_seq,
                                &unread_messages,
                                1,
                            );
                            record.control().enqueue_system_notice(notice, true);
                        } else if urgent {
                            insert_queued_urgent(
                                &mut dispatch.inbox,
                                PendingSessionWork::SwarmMention {
                                    swarm_id,
                                    from,
                                    board_seq,
                                    unread_messages,
                                    idempotency_key,
                                },
                            );
                        } else {
                            dispatch.inbox.push_back(PendingSessionWork::SwarmMention {
                                swarm_id,
                                from,
                                board_seq,
                                unread_messages,
                                idempotency_key,
                            });
                        }
                    }
                    PendingSessionWork::TaskCompleted {
                        task,
                        idempotency_key,
                    } => {
                        dispatch.inbox.push_back(PendingSessionWork::TaskCompleted {
                            task,
                            idempotency_key,
                        });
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
                    PendingSessionWork::RunExistingHead { .. }
                    | PendingSessionWork::ConsumeCancel => {}
                }
                drop(wakeup_guard);
                return true;
            } else if dispatch.terminating || draining {
                // Hold work cleanly in `dispatch.inbox` without starting new LLM turns while
                // `rpc_swarm_kill` is stopping the worker OR while daemon drain mode is active.
                enqueue_work_into_inbox(&mut dispatch.inbox, work, urgent);
                drop(wakeup_guard);
                return false;
            } else {
                dispatch.begin_driver();
                enqueue_work_into_inbox(&mut dispatch.inbox, work, urgent);
                drop(wakeup_guard);
                true
            }
        };

        if should_spawn {
            self.spawn_session_driver(record);
        }
        false
    }

    /// Atomically enqueue an ordered batch of revived work items from `drain_revive.json`
    /// (`QUEUE-06`), preserving exact relative order and handing off any [`WakeupGuard`]
    /// under `record.dispatch` without racing a newly spawned driver.
    pub(super) fn enqueue_revived_work_batch_with_wakeup(
        self: &Arc<Self>,
        record: Arc<SessionRecord>,
        mut items: Vec<(PendingSessionWork, bool)>,
        mut wakeup_guard: Option<WakeupGuard>,
    ) -> bool {
        if items.is_empty() {
            drop(wakeup_guard);
            return false;
        }
        for (work, _) in &mut items {
            if let PendingSessionWork::Prompt {
                ref mut text,
                mode: PromptMode::Steer,
                ..
            } = *work
            {
                let suspended =
                    self.suspend_barriers_for_steer(&record.session_id, self.clock.now_ms());
                if !suspended.is_empty() {
                    let mut notice = String::from(
                        "\n[System Notice: Suspended armed one-shot barrier(s) due to urgent steer — explicitly call wait.resume or wait.cancel:\n",
                    );
                    for (sub_id, remaining) in suspended {
                        notice.push_str(&format!(
                            "- barrier '{sub_id}' remaining branches: [{}]\n",
                            remaining.join(", ")
                        ));
                    }
                    notice.push(']');
                    text.push_str(&notice);
                }
            }
        }

        let draining = self.is_draining();
        let (should_spawn, fallback_items) = {
            let mut dispatch = record
                .dispatch
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            if dispatch.killed || self.is_session_killed(&record.session_id) {
                dispatch.killed = true;
                drop(wakeup_guard);
                let msg = format!(
                    "session '{}' is killed and cannot run new turns",
                    record.session_id
                );
                for (work, _) in items {
                    fail_pending_work(work, CoreError::InvalidState(msg.clone()));
                }
                return false;
            }
            if !dispatch.running && !dispatch.terminating && !draining {
                dispatch.begin_driver();
                for (work, _) in items {
                    dispatch.inbox.push_back(work);
                }
                drop(wakeup_guard.take());
                (true, Vec::new())
            } else {
                (false, items)
            }
        };

        if should_spawn {
            self.spawn_session_driver(record);
            return true;
        }
        for (work, urgent) in fallback_items {
            self.enqueue_session_work_with_wakeup(
                Arc::clone(&record),
                work,
                urgent,
                wakeup_guard.take(),
            );
        }
        drop(wakeup_guard);
        true
    }

    pub(crate) fn enqueue_session_work_pub(
        self: &Arc<Self>,
        record: Arc<SessionRecord>,
        work: PendingSessionWork,
        urgent: bool,
    ) -> bool {
        self.enqueue_session_work(record, work, urgent)
    }

    /// Record exact board messages returned to `session_id` by `rpc_board_tail` and prune any
    /// already-read `PendingSessionWork::SwarmMention` entries for `swarm_id` from
    /// `dispatch.inbox` so they are not re-delivered after turn end (`PR-06`).
    pub(super) async fn record_board_tail_read(
        &self,
        session_id: &SessionId,
        swarm_id: &SwarmId,
        contiguous_read_since: Option<u64>,
        last_seq: u64,
        returned_seqs: &BTreeSet<u64>,
    ) {
        let Some(record) = self.sessions.lock().await.get(session_id).cloned() else {
            return;
        };
        let mut dispatch = record
            .dispatch
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        dispatch
            .tailed_board_reads
            .entry(swarm_id.clone())
            .or_default()
            .record_read(contiguous_read_since, last_seq, returned_seqs);
        if returned_seqs.is_empty() || dispatch.inbox.is_empty() {
            return;
        }
        let mut new_inbox = VecDeque::with_capacity(dispatch.inbox.len());
        while let Some(work) = dispatch.inbox.pop_front() {
            match work {
                PendingSessionWork::SwarmMention {
                    swarm_id: work_swarm,
                    from,
                    board_seq,
                    unread_messages,
                    idempotency_key,
                } if work_swarm == *swarm_id => {
                    if let Some(remaining) = prune_swarm_mention_work(
                        work_swarm,
                        from,
                        board_seq,
                        unread_messages,
                        idempotency_key,
                        |seq| returned_seqs.contains(&seq),
                    ) {
                        new_inbox.push_back(remaining);
                    }
                }
                other => new_inbox.push_back(other),
            }
        }
        dispatch.inbox = new_inbox;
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
        let mut final_had_turn_error = false;
        let mut completion_candidate: Option<CompletionNoticeCandidate> = None;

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
                let next_work = match dispatch.inbox.pop_front() {
                    Some(item) => coalesce_next_work(item, &mut dispatch.inbox),
                    None => {
                        let ctrl = record.control();
                        if ctrl.has_pending_steer() || ctrl.has_pending_follow_up() {
                            PendingSessionWork::RunExistingHead {
                                expected_head_id: None,
                            }
                        } else if ctrl.is_cancel_requested() {
                            PendingSessionWork::ConsumeCancel
                        } else {
                            dispatch.running = false;
                            driver_guard.mark_loop_exited();
                            break;
                        }
                    }
                };
                dispatch.pending_turn = !matches!(
                    next_work,
                    PendingSessionWork::ConsumeCancel | PendingSessionWork::Compact { .. }
                );
                next_work
            };

            let mut agent = record.agent.lock().await;
            agent.set_token_budget_hook(self.make_session_budget_hook(&record));

            enum PreTurnDecision {
                Proceed,
                BreakKilled,
                BreakPaused,
                InterceptedCancel {
                    reason: Option<String>,
                    waiters: Vec<oneshot::Sender<CoreResult<TurnWaitOutcome>>>,
                },
            }

            let pre_turn = {
                let mut dispatch = record
                    .dispatch
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner());
                dispatch.pending_turn = false;
                if dispatch.killed {
                    dispatch.running = false;
                    driver_guard.mark_loop_exited();
                    PreTurnDecision::BreakKilled
                } else if dispatch.terminating || self.is_draining() {
                    dispatch.running = false;
                    driver_guard.mark_loop_exited();
                    PreTurnDecision::BreakPaused
                } else {
                    let ctrl = record.control();
                    if ctrl.is_cancel_requested()
                        && !ctrl.is_drain_interrupt_requested()
                        && !matches!(
                            next_work,
                            PendingSessionWork::ConsumeCancel | PendingSessionWork::Compact { .. }
                        )
                    {
                        let reason = dispatch.pending_cancel_reason.take();
                        let waiters = std::mem::take(&mut dispatch.control_waiters);
                        PreTurnDecision::InterceptedCancel { reason, waiters }
                    } else {
                        if !matches!(next_work, PendingSessionWork::Compact { .. }) {
                            dispatch.in_turn = true;
                        }
                        PreTurnDecision::Proceed
                    }
                }
            };

            match pre_turn {
                PreTurnDecision::Proceed => {}
                PreTurnDecision::BreakKilled => {
                    fail_pending_work(
                        next_work,
                        CoreError::InvalidState(format!(
                            "session '{}' was killed",
                            record.session_id
                        )),
                    );
                    break;
                }
                PreTurnDecision::BreakPaused => {
                    let mut dispatch = record
                        .dispatch
                        .lock()
                        .unwrap_or_else(|poisoned| poisoned.into_inner());
                    dispatch.inbox.push_front(next_work);
                    break;
                }
                PreTurnDecision::InterceptedCancel { reason, waiters } => {
                    // Window B (`QUEUE-02`): explicit cancel arrived after popping `next_work`
                    // from `dispatch.inbox` and before entering the turn. Consume cancel BEFORE
                    // appending `UserMessage` or invoking the model so the cancelled prompt never
                    // executes and JSONL never records `Cancelled` before `UserMessage`.
                    let _ = agent.cancel(reason).await;
                    self.flush_session_events(&record).await;
                    let cancelled_outcome = TurnWaitOutcome {
                        summary: TurnRunSummary {
                            cancelled: true,
                            final_state: agent.state(),
                            ..TurnRunSummary::default()
                        },
                        end_entry_id: None,
                        reply: String::new(),
                    };
                    let done_tx = match next_work {
                        PendingSessionWork::Prompt { done_tx, .. }
                        | PendingSessionWork::Notice { done_tx, .. } => done_tx,
                        _ => None,
                    };
                    resolve_turn_waiters(waiters, done_tx, Ok(cancelled_outcome), None);
                    drop(agent);
                    let (dropped_followups, exiting) = {
                        let mut dispatch = record
                            .dispatch
                            .lock()
                            .unwrap_or_else(|poisoned| poisoned.into_inner());
                        let dropped = if !self.is_draining() {
                            record.control().clear_pending_follow_ups();
                            pop_leading_follow_up_waiters(&mut dispatch.inbox)
                        } else {
                            Vec::new()
                        };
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
                        (dropped, exiting)
                    };
                    resolve_dropped_follow_ups(dropped_followups, true);
                    if exiting {
                        break;
                    }
                    continue;
                }
            }

            if let PendingSessionWork::Compact {
                summary,
                keep_recent,
                focus,
            } = next_work
            {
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

                let _in_compact_guard = {
                    let mut dispatch = record
                        .dispatch
                        .lock()
                        .unwrap_or_else(|poisoned| poisoned.into_inner());
                    dispatch.in_compact = true;
                    InCompactGuard(&record)
                };

                // Mirror the idle `session.compact` semantics (`COMPACT-03`): when neither
                // `summary` nor `keep_recent` was specified, run model-backed `agent.compact`
                // rather than silently substituting `keep_recent = DEFAULT_COMPACT_KEEP_RECENT`.
                let compact_res: CoreResult<()> = if summary.is_none() && keep_recent.is_none() {
                    match self.compact_with_model(&mut agent, focus.as_deref()).await {
                        Ok(_) => {
                            self.flush_session_events(&record).await;
                            Ok(())
                        }
                        Err(err) => Err(err),
                    }
                } else {
                    self.append_lossless_compaction(
                        &record,
                        &mut agent,
                        summary.as_deref(),
                        keep_recent.unwrap_or(DEFAULT_COMPACT_KEEP_RECENT),
                        focus.as_deref(),
                        false,
                    )
                    .await
                    .map(|_| ())
                };
                if let Err(err) = compact_res {
                    warn!(
                        "deferred compaction failed for session '{}': {err}",
                        record.session_id
                    );
                }
                drop(_in_compact_guard);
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

            // Seed snapshot tree mirror right before holding `agent` across a multi-second turn (`BE-1`).
            {
                let mut snap = record
                    .snapshot
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner());
                if snap.tree.is_none() {
                    snap.tree = Some(agent.tree().clone());
                }
            }
            let was_run_existing_head =
                matches!(next_work, PendingSessionWork::RunExistingHead { .. });
            let was_consume_cancel = matches!(next_work, PendingSessionWork::ConsumeCancel);
            // Refresh Chief of Staff deterministic workspace ground truth before each turn for
            // BOTH Global CoS (`user-agent`) and every Project CoS (`cos.<slug>`) so newly
            // registered/removed projects and updated `MEMORY.md` / `owner-context.md` are
            // reflected immediately (while remaining byte-identical when unchanged to keep
            // implicit prompt caching warm).
            let mut refreshed_cos = false;
            let resolved_cos_for_turn = if !was_consume_cancel
                && record.swarm_id.is_none()
                && (record.cos_id.is_some()
                    || record.agent_name.as_deref().is_some_and(is_cos_agent_id))
            {
                if let Some(ref cid) = record.cos_id {
                    self.cos_registry
                        .lock()
                        .await
                        .get(cid)
                        .await
                        .ok()
                        .flatten()
                        .filter(|r| r.session_id == record.session_id)
                } else {
                    self.find_cos_by_session_id(&record.session_id).await
                }
            } else {
                None
            };
            if let Some(ref cos_record) = resolved_cos_for_turn {
                let prompt = self.build_live_cos_system_prompt(cos_record).await;
                agent.set_system_instruction(Some(prompt));
                refreshed_cos = true;
            }
            if !refreshed_cos && !was_consume_cancel && !agent.has_system_instruction() {
                // Lazily build workspace/MCP system prompt right before running a turn if deferred at cold open (`BE-4`).
                let summary = record.summary();
                let agent_name = summary.agent_name.as_deref().unwrap_or("solo");
                let prompt = self
                    .build_session_system_prompt(
                        &summary.workspace_path,
                        summary.swarm_id.as_ref(),
                        agent_name,
                        None,
                    )
                    .await;
                agent.set_system_instruction(Some(prompt));
            }
            // Daemon-enforced `CausalProvenance` propagation (`OPP-09`, `PR-08`): inherit
            // server-side provenance for reactive turns woken by `"self-reflect"` or any
            // causally-tracked sender so indirect `A -> B -> A` loops are blocked fail-closed.
            let turn_provenance = self
                .resolve_turn_causal_provenance(&next_work, record.swarm_id.as_ref())
                .await;
            let turn_started_ms = self.clock.now_ms();
            let (preflight, preflight_epoch_failed) = if was_consume_cancel {
                (Ok(()), false)
            } else {
                // Re-verify monotonic CoS epoch fence against THIS session's OWN `CosInstanceStore`
                // AFTER acquiring `record.agent` and BEFORE executing the prompt so a concurrent
                // migration or disable fails closed without mutating `session.jsonl`.
                let cos_preflight = if let Some(ref cos_id) = record.cos_id {
                    let store = self.cos_registry.lock().await.instance(cos_id);
                    match store {
                        Ok(instance) => match &next_work {
                            PendingSessionWork::Prompt {
                                expected_epoch: Some(expected),
                                ..
                            } => match instance.assert_epoch(*expected).await {
                                Ok(rec) if !rec.enabled => Err(CoreError::InvalidState(format!(
                                    "CoS '{cos_id}' is disabled"
                                ))),
                                Ok(_) => Ok(()),
                                Err(err) => Err(err),
                            },
                            _ => match instance.require_record().await {
                                Ok(rec) if !rec.enabled => Err(CoreError::InvalidState(format!(
                                    "CoS '{cos_id}' is disabled"
                                ))),
                                Ok(_) => Ok(()),
                                Err(err) => Err(err),
                            },
                        },
                        Err(err) => Err(err),
                    }
                } else {
                    match &next_work {
                        PendingSessionWork::Prompt {
                            expected_epoch: Some(expected),
                            ..
                        } => match self.find_cos_by_session_id(&record.session_id).await {
                            Some(cos_rec) => {
                                let store =
                                    self.cos_registry.lock().await.instance(&cos_rec.cos_id);
                                match store {
                                    Ok(instance) => {
                                        instance.assert_epoch(*expected).await.map(|_| ())
                                    }
                                    Err(err) => Err(err),
                                }
                            }
                            None => Err(CoreError::InvalidState(format!(
                                "expected_epoch {expected} supplied for non-CoS session '{}'",
                                record.session_id
                            ))),
                        },
                        _ => Ok(()),
                    }
                };
                match cos_preflight {
                    Ok(()) => (
                        self.check_session_project_budget(&record).await.map(|_| ()),
                        false,
                    ),
                    Err(err) => (Err(err), true),
                }
            };

            let mut budget_blocked_control = preflight.is_err() && was_run_existing_head;
            let mut board_seq_before_turn: Option<u64> = None;

            if preflight.is_ok()
                && !matches!(next_work, PendingSessionWork::ConsumeCancel)
                && let (Some(swarm_id), Some(member_name)) = (&record.swarm_id, &record.agent_name)
                && let Some(swarm_arc) = self.swarms.lock().await.get(swarm_id).cloned()
            {
                let mut swarm = swarm_arc.lock().await;
                if member_name != epsilon_core::COORDINATOR_NAME {
                    board_seq_before_turn = Some(swarm.last_board_seq());
                }
                if swarm.member(member_name).is_some_and(|m| {
                    m.state != MemberState::Working && m.state != MemberState::Killed
                }) {
                    let _ = swarm
                        .set_member_state(member_name, MemberState::Working)
                        .await;
                }
            }

            if !was_consume_cancel {
                self.ensure_session_unpersisted_usage_baseline(&record.session_id, agent.tree());
            }

            let start_head_id = agent.tree().head_id().cloned();
            let mut retry_aborted_by_drain = false;
            let mut consume_cancel_was_drain = false;
            let primary_result = match preflight {
                Err(preflight_err) => {
                    let done_tx = match next_work {
                        PendingSessionWork::Prompt { done_tx, .. }
                        | PendingSessionWork::Notice { done_tx, .. } => done_tx,
                        _ => None,
                    };
                    driver_guard.set_active_done_tx(done_tx);
                    Err(preflight_err)
                }
                Ok(())
                    if !was_consume_cancel
                        && record.control().is_cancel_requested()
                        && !record.control().is_drain_interrupt_requested() =>
                {
                    let done_tx = match next_work {
                        PendingSessionWork::Prompt { done_tx, .. }
                        | PendingSessionWork::Notice { done_tx, .. } => done_tx,
                        _ => None,
                    };
                    driver_guard.set_active_done_tx(done_tx);
                    let reason = record
                        .dispatch
                        .lock()
                        .unwrap_or_else(|poisoned| poisoned.into_inner())
                        .pending_cancel_reason
                        .take();
                    let _ = agent.cancel(reason).await;
                    Ok(TurnRunSummary {
                        cancelled: true,
                        final_state: agent.state(),
                        ..TurnRunSummary::default()
                    })
                }
                Ok(()) => match next_work {
                    PendingSessionWork::Prompt {
                        text,
                        mode,
                        prompt_id,
                        expected_epoch: _,
                        from,
                        delegated_by,
                        done_tx,
                        idempotency_key,
                    } => {
                        driver_guard.set_active_done_tx(done_tx);
                        let _delegation_guard = if record.cos_id.is_some() {
                            let mut hops: Vec<String> = Vec::new();
                            if let Some(ref db) = delegated_by {
                                for h in db.split(epsilon_core::DELEGATION_CHAIN_SEP) {
                                    let t = h.trim();
                                    if !t.is_empty() {
                                        hops.push(t.to_owned());
                                    }
                                }
                            }
                            if let Some(ref sender) = from {
                                let t = sender.trim();
                                if !t.is_empty() {
                                    hops.push(t.to_owned());
                                }
                            }
                            if hops.is_empty() {
                                // Direct human owner turn into CoS.
                                hops.push("user".to_owned());
                            }
                            Some(self.enter_active_turn_delegation(record.session_id.clone(), hops))
                        } else {
                            None
                        };
                        let mut summary = TurnRunSummary::default();
                        let initial = match idempotency_key {
                            Some(key) => {
                                match agent.append_idempotent_user_message(text, mode, &key).await {
                                    Ok(Some(_)) => agent.run_pending_into(&mut summary).await,
                                    Ok(None) => {
                                        summary.final_state = agent.state();
                                        Ok(())
                                    }
                                    Err(err) => Err(err),
                                }
                            }
                            None => {
                                agent
                                    .submit_prompt_with_provenance_into(
                                        text,
                                        mode,
                                        prompt_id,
                                        from,
                                        delegated_by,
                                        &mut summary,
                                    )
                                    .await
                            }
                        };
                        let (res, aborted_by_drain) = self
                            .finish_or_retry_transient_turn(&record, &mut agent, summary, initial)
                            .await;
                        retry_aborted_by_drain |= aborted_by_drain;
                        res
                    }
                    PendingSessionWork::Notice {
                        notice,
                        done_tx,
                        idempotency_key,
                    } => {
                        driver_guard.set_active_done_tx(done_tx);
                        let append_res = match idempotency_key {
                            Some(key) => {
                                agent
                                    .append_idempotent_system_notice(
                                        notice.kind,
                                        notice.source,
                                        notice.body,
                                        notice.metadata,
                                        &key,
                                    )
                                    .await
                            }
                            None => agent
                                .deliver_system_notice(
                                    notice.kind,
                                    notice.source,
                                    notice.body,
                                    notice.metadata,
                                )
                                .await
                                .map(Some),
                        };
                        match append_res {
                            Ok(Some(_)) => {
                                let mut summary = TurnRunSummary::default();
                                let initial = agent.run_pending_into(&mut summary).await;
                                let (res, aborted_by_drain) = self
                                    .finish_or_retry_transient_turn(
                                        &record, &mut agent, summary, initial,
                                    )
                                    .await;
                                retry_aborted_by_drain |= aborted_by_drain;
                                res
                            }
                            Ok(None) => Ok(TurnRunSummary {
                                final_state: agent.state(),
                                ..TurnRunSummary::default()
                            }),
                            Err(err) => Err(err),
                        }
                    }
                    PendingSessionWork::SwarmMention {
                        swarm_id,
                        from,
                        board_seq,
                        unread_messages,
                        idempotency_key,
                    } => {
                        let notice = build_swarm_mention_notice(
                            &swarm_id,
                            &from,
                            board_seq,
                            &unread_messages,
                            unread_messages.len().max(1),
                        );
                        let append_res = match idempotency_key {
                            Some(key) => {
                                agent
                                    .append_idempotent_system_notice(
                                        notice.kind,
                                        notice.source,
                                        notice.body,
                                        notice.metadata,
                                        &key,
                                    )
                                    .await
                            }
                            None => agent
                                .deliver_system_notice(
                                    notice.kind,
                                    notice.source,
                                    notice.body,
                                    notice.metadata,
                                )
                                .await
                                .map(Some),
                        };
                        match append_res {
                            Ok(Some(_)) => {
                                let mut summary = TurnRunSummary::default();
                                let initial = agent.run_pending_into(&mut summary).await;
                                let (res, aborted_by_drain) = self
                                    .finish_or_retry_transient_turn(
                                        &record, &mut agent, summary, initial,
                                    )
                                    .await;
                                retry_aborted_by_drain |= aborted_by_drain;
                                res
                            }
                            Ok(None) => Ok(TurnRunSummary {
                                final_state: agent.state(),
                                ..TurnRunSummary::default()
                            }),
                            Err(err) => Err(err),
                        }
                    }
                    PendingSessionWork::TaskCompleted {
                        task,
                        idempotency_key,
                    } => {
                        let append_res = match idempotency_key {
                            Some(key) => agent.deliver_idempotent_task_completed(&task, &key).await,
                            None => agent.deliver_task_completed(&task).await.map(Some),
                        };
                        match append_res {
                            Ok(Some(_)) => {
                                let mut summary = TurnRunSummary::default();
                                let initial = agent.run_pending_into(&mut summary).await;
                                let (res, aborted_by_drain) = self
                                    .finish_or_retry_transient_turn(
                                        &record, &mut agent, summary, initial,
                                    )
                                    .await;
                                retry_aborted_by_drain |= aborted_by_drain;
                                res
                            }
                            Ok(None) => Ok(TurnRunSummary {
                                final_state: agent.state(),
                                ..TurnRunSummary::default()
                            }),
                            Err(err) => Err(err),
                        }
                    }
                    PendingSessionWork::TaskCompletedBatch(tasks) => {
                        for task in &tasks {
                            let _ = record
                                .event_tx
                                .unbounded_send(DaemonEvent::TaskExited { task: task.clone() });
                        }
                        let notice = build_task_completed_batch_notice(&tasks);
                        match agent
                            .deliver_system_notice(
                                notice.kind,
                                notice.source,
                                notice.body,
                                notice.metadata,
                            )
                            .await
                        {
                            Ok(_) => {
                                let mut summary = TurnRunSummary::default();
                                let initial = agent.run_pending_into(&mut summary).await;
                                let (res, aborted_by_drain) = self
                                    .finish_or_retry_transient_turn(
                                        &record, &mut agent, summary, initial,
                                    )
                                    .await;
                                retry_aborted_by_drain |= aborted_by_drain;
                                res
                            }
                            Err(err) => Err(err),
                        }
                    }
                    PendingSessionWork::Compact { .. } => {
                        unreachable!("PendingSessionWork::Compact handled before turn dispatch")
                    }
                    PendingSessionWork::RunExistingHead { expected_head_id } => {
                        // F2-C8 Trace A & D: Atomic CAS guard against `session.tree().head_id()`
                        // prevents duplicate turns if `AssistantTurn` already committed.
                        let cas_ok = match expected_head_id {
                            Some(ref expected) => agent.tree().head_id() == Some(expected),
                            None => true,
                        };
                        if !cas_ok {
                            Ok(TurnRunSummary {
                                final_state: agent.state(),
                                ..TurnRunSummary::default()
                            })
                        } else {
                            let mut summary = TurnRunSummary::default();
                            let initial = agent.run_pending_into(&mut summary).await;
                            let (res, aborted_by_drain) = self
                                .finish_or_retry_transient_turn(
                                    &record, &mut agent, summary, initial,
                                )
                                .await;
                            retry_aborted_by_drain |= aborted_by_drain;
                            res
                        }
                    }
                    PendingSessionWork::ConsumeCancel => {
                        let is_drain_cancel = record.control().is_drain_interrupt_requested();
                        consume_cancel_was_drain = is_drain_cancel;
                        let reason = record
                            .dispatch
                            .lock()
                            .unwrap_or_else(|poisoned| poisoned.into_inner())
                            .pending_cancel_reason
                            .take();
                        if is_drain_cancel {
                            agent.cancel_for_drain_without_entry().await;
                        } else {
                            let _ = agent.cancel(reason).await;
                        }
                        Ok(TurnRunSummary {
                            cancelled: true,
                            final_state: agent.state(),
                            ..TurnRunSummary::default()
                        })
                    }
                },
            };

            // Preserve any unrecoverable primary turn error BEFORE entering the control drain loop
            // so an overlapping Steer/FollowUp turn succeeding can never silently drop
            // `DaemonEvent::TurnError`, the P0.4 worker fault alert, or caller A's error result.
            let primary_turn_error: Option<(String, bool)> = primary_result
                .as_ref()
                .err()
                .map(|err| (err.to_string(), retry_aborted_by_drain));
            let mut control_turn_error: Option<(String, bool)> = None;

            // Per-turn token usage is persisted immediately inside `AgentLoop` via the attached
            // `TokenBudgetHook` (`CAP-01`, `CAP-03`, `[D62]`) before returning to this loop.

            // Track whether the prerequisite turn completed cleanly (`QUEUE-03`, `[D14]`):
            // follow-up turns run ONLY after clean completion, never after model errors or
            // explicit user cancellation (while preserving queued follow-ups on graceful drain
            // so `drain_revive.json` retains them for `QUEUE-06`).
            // A stale `expected_epoch` preflight rejection never executed a turn; let any
            // subsequent queued prompts evaluate their own `expected_epoch` fence independently.
            let mut prerequisite_outcome = if preflight_epoch_failed {
                PrerequisiteOutcome::Clean
            } else {
                classify_prerequisite_outcome(
                    &primary_result,
                    retry_aborted_by_drain || consume_cancel_was_drain,
                    self.is_draining(),
                )
            };

            // Attribute caller A's own reply and end_entry_id (plus any in-loop steer/notice
            // drained inside `agent_loop.rs` after A completed) IMMEDIATELY BEFORE entering the
            // control drain loop so neither overlapping steers/follow-ups nor late cancels can
            // steal or clobber A's completed outcome (`EPS-TRIAGE-007`).
            let (mut primary_outcome, mut control_outcome): (
                CoreResult<TurnWaitOutcome>,
                Option<CoreResult<TurnWaitOutcome>>,
            ) = match primary_result {
                Ok(summary) => {
                    let (primary, in_loop_control) = build_primary_and_in_loop_control_outcomes(
                        agent.tree(),
                        start_head_id.as_ref(),
                        summary,
                    );
                    (Ok(primary), in_loop_control.map(Ok))
                }
                Err(err) => (Err(err), None),
            };

            // Before setting `in_turn = false` and releasing `agent`, drain any steer/follow-up
            // or unconsumed cancel that arrived right as `agent` finished its turn!
            let mut drain_cancel_marked_cancelled = false;
            loop {
                let ctrl = record.control();
                if ctrl.is_cancel_requested() {
                    let is_drain_cancel = ctrl.is_drain_interrupt_requested();
                    let reason = record
                        .dispatch
                        .lock()
                        .unwrap_or_else(|poisoned| poisoned.into_inner())
                        .pending_cancel_reason
                        .take();
                    if is_drain_cancel {
                        agent.cancel_for_drain_without_entry().await;
                        prerequisite_outcome = PrerequisiteOutcome::DrainInterrupted;
                    } else {
                        let _ = agent.cancel(reason).await;
                        if !self.is_draining() {
                            prerequisite_outcome = PrerequisiteOutcome::UserCancelled;
                            ctrl.clear_pending_follow_ups();
                        }
                    }
                    let final_state = agent.state();
                    // Never clobber an already cleanly completed turn (`model_turns > 0 && !cancelled`)
                    // when a cancel arrives right as/after `AssistantTurn` was durably appended.
                    if let Some(Ok(ref mut ctrl_out)) = control_outcome {
                        if ctrl_out.summary.model_turns == 0 && !ctrl_out.summary.cancelled {
                            ctrl_out.summary.cancelled = true;
                            ctrl_out.summary.final_state = final_state;
                            ctrl_out.reply.clear();
                            if is_drain_cancel {
                                drain_cancel_marked_cancelled = true;
                            }
                        }
                    } else if let Ok(ref mut prim_out) = primary_outcome
                        && prim_out.summary.model_turns == 0
                        && !prim_out.summary.cancelled
                    {
                        prim_out.summary.cancelled = true;
                        prim_out.summary.final_state = final_state;
                        prim_out.reply.clear();
                        if is_drain_cancel {
                            drain_cancel_marked_cancelled = true;
                        }
                    }
                    continue;
                }
                if matches!(
                    prerequisite_outcome,
                    PrerequisiteOutcome::Failed | PrerequisiteOutcome::UserCancelled
                ) && !self.is_draining()
                {
                    ctrl.clear_pending_follow_ups();
                }
                let allow_follow_up = prerequisite_outcome == PrerequisiteOutcome::Clean;
                if ctrl.has_pending_steer() || (allow_follow_up && ctrl.has_pending_follow_up()) {
                    if let Err(budget_err) = self.check_session_project_budget(&record).await {
                        budget_blocked_control = true;
                        control_turn_error = Some((budget_err.to_string(), false));
                        control_outcome = Some(Err(budget_err));
                        if !self.is_draining() {
                            prerequisite_outcome = PrerequisiteOutcome::Failed;
                            ctrl.clear_pending_follow_ups();
                        }
                        let mut dispatch = record
                            .dispatch
                            .lock()
                            .unwrap_or_else(|poisoned| poisoned.into_inner());
                        dispatch.in_turn = false;
                        dispatch.pending_cancel_reason = None;
                        break;
                    }
                    let ctrl_start_head = agent.tree().head_id().cloned();
                    let mut extra_summary = TurnRunSummary::default();
                    let extra_initial = agent.run_pending_into(&mut extra_summary).await;
                    let (extra_res, extra_aborted_by_drain) = self
                        .finish_or_retry_transient_turn(
                            &record,
                            &mut agent,
                            extra_summary,
                            extra_initial,
                        )
                        .await;
                    prerequisite_outcome = classify_prerequisite_outcome(
                        &extra_res,
                        extra_aborted_by_drain,
                        self.is_draining(),
                    );
                    match extra_res {
                        Ok(extra) => {
                            let ctrl_out = build_latest_turn_wait_outcome(
                                agent.tree(),
                                ctrl_start_head.as_ref(),
                                extra,
                            );
                            match &mut control_outcome {
                                Some(Ok(existing)) => {
                                    merge_turn_summaries(&mut existing.summary, ctrl_out.summary);
                                    if ctrl_out.end_entry_id.is_some() {
                                        existing.end_entry_id = ctrl_out.end_entry_id;
                                    }
                                    if !ctrl_out.reply.is_empty() || existing.summary.cancelled {
                                        existing.reply = ctrl_out.reply;
                                    }
                                }
                                _ => {
                                    control_outcome = Some(Ok(ctrl_out));
                                }
                            }
                        }
                        Err(err) => {
                            control_turn_error = Some((err.to_string(), extra_aborted_by_drain));
                            control_outcome = Some(Err(err));
                            if !extra_aborted_by_drain && !self.is_draining() {
                                ctrl.clear_pending_follow_ups();
                            }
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
                if matches!(
                    prerequisite_outcome,
                    PrerequisiteOutcome::Failed | PrerequisiteOutcome::UserCancelled
                ) && !self.is_draining()
                {
                    ctrl_again.clear_pending_follow_ups();
                }
                let allow_follow_up_again = prerequisite_outcome == PrerequisiteOutcome::Clean;
                if ctrl_again.is_cancel_requested()
                    || ctrl_again.has_pending_steer()
                    || (allow_follow_up_again && ctrl_again.has_pending_follow_up())
                {
                    continue;
                }
                dispatch.in_turn = false;
                dispatch.pending_cancel_reason = None;
                break;
            }

            let effective_outcome = control_outcome.as_ref().unwrap_or(&primary_outcome);

            // Between-turn lossless auto-compaction (`#192` P0 #2, ADR 0004): after the turn
            // completes and `dispatch.in_turn` is cleared, compact earlier entries into a single
            // lossless `EntryKind::Compaction` node when prompt tokens reach the configured
            // threshold and enough entries exist beyond `auto_compact_keep_recent`.
            if let Ok(outcome) = effective_outcome
                && !outcome.summary.cancelled
                && outcome.summary.model_turns > 0
                && !self.is_draining()
                && let Some(threshold) = self.config.auto_compact_prompt_tokens
            {
                let observed_prompt_tokens = last_assistant_prompt_tokens(&agent)
                    .unwrap_or(outcome.summary.total_usage.prompt_tokens);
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

            let mut turn_error_events: Vec<String> = Vec::new();
            if let Some((ref primary_msg, _)) = primary_turn_error {
                turn_error_events.push(primary_msg.clone());
            }
            if let Some((ref control_msg, _)) = control_turn_error {
                turn_error_events.push(control_msg.clone());
            }
            let had_turn_error = !turn_error_events.is_empty();
            let worker_fault_alert_msg: Option<String> =
                match (primary_turn_error.as_ref(), control_turn_error.as_ref()) {
                    (Some((msg, false)), _) => Some(msg.clone()),
                    (_, Some((msg, false))) => Some(msg.clone()),
                    _ => None,
                };
            if had_turn_error {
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
                for msg in turn_error_events {
                    warn!("session '{}' turn error: {msg}", record.session_id);
                    self.events.publish(
                        scope.clone(),
                        DaemonEvent::TurnError {
                            session_id: record.session_id.clone(),
                            message: msg,
                        },
                    );
                }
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
            let meta_opt = if was_consume_cancel {
                None
            } else {
                agent.tree().active_branch().ok().and_then(|b| {
                    b.first().and_then(|e| match &e.kind {
                        EntryKind::SessionMeta(m) => Some(m.clone()),
                        _ => None,
                    })
                })
            };
            let is_system_or_reflector_excluded = match &meta_opt {
                Some(meta) => {
                    meta.is_reflector
                        || self.is_session_causally_excluded(meta)
                        || is_background_system_session_parts(
                            meta.session_id.as_str(),
                            meta.title.as_deref(),
                            meta.is_reflector,
                        )
                }
                None => is_background_system_session(&record.summary()),
            } || turn_provenance
                .as_ref()
                .is_some_and(|p| p.no_recurse_inherited);
            if let Some(seq_before) = board_seq_before_turn {
                let clean_completion = !was_consume_cancel
                    && !had_turn_error
                    && matches!(effective_outcome, Ok(o) if !o.summary.cancelled && o.summary.model_turns > 0);
                completion_candidate = Some(CompletionNoticeCandidate {
                    board_seq_before_turn: seq_before,
                    excluded: is_system_or_reflector_excluded,
                    clean_completion,
                });
            } else {
                completion_candidate = None;
            }
            let post_turn_telemetry: Option<PostTurnTelemetrySnapshot> = if was_consume_cancel {
                None
            } else {
                match meta_opt {
                    Some(meta) if !self.is_session_causally_excluded(&meta) => {
                        let entries = collect_tree_entries(agent.tree());
                        let source_session_path = agent.config().session_path.clone();
                        let outcome = if had_turn_error {
                            SessionOutcome::Error
                        } else {
                            match effective_outcome {
                                Err(_) => SessionOutcome::Error,
                                Ok(o) if o.summary.cancelled => SessionOutcome::Aborted,
                                Ok(_) => SessionOutcome::Completed,
                            }
                        };
                        let recorded_at_ms = self.clock.now_ms();
                        let wall_ms = if meta.created_at_ms > 0 {
                            recorded_at_ms.saturating_sub(meta.created_at_ms)
                        } else {
                            recorded_at_ms.saturating_sub(turn_started_ms)
                        };
                        let unpersisted_usage = self.session_unpersisted_usage(&record.session_id);
                        Some(PostTurnTelemetrySnapshot {
                            meta,
                            entries,
                            unpersisted_usage,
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

            // F2-C8 Trace D: Preserve exact drain interrupt classification BEFORE dropping `agent`
            // so `PurePreTool`/`CommittedPrevToolOnly` push `RunExistingHead { expected_head_id }`
            // (with ZERO `EntryKind::Cancelled` written) and `MidToolInterrupted` records a
            // `DrainResumed` wake carrying the `[D35]` salvage ref.
            let effective_drain_phase = effective_outcome
                .as_ref()
                .ok()
                .and_then(|o| o.summary.drain_interrupt_phase)
                .or_else(|| {
                    primary_outcome
                        .as_ref()
                        .ok()
                        .and_then(|o| o.summary.drain_interrupt_phase)
                });
            if let Some(phase) = effective_drain_phase {
                match phase {
                    epsilon_proto::DrainInterruptPhase::PurePreTool
                    | epsilon_proto::DrainInterruptPhase::CommittedPrevToolOnly => {
                        let expected_head_id = agent.tree().head_id().cloned();
                        let mut dispatch = record
                            .dispatch
                            .lock()
                            .unwrap_or_else(|poisoned| poisoned.into_inner());
                        if !dispatch.killed
                            && !dispatch.terminating
                            && !matches!(
                                dispatch.inbox.front(),
                                Some(PendingSessionWork::RunExistingHead { .. })
                            )
                        {
                            dispatch
                                .inbox
                                .push_front(PendingSessionWork::RunExistingHead {
                                    expected_head_id,
                                });
                        }
                    }
                    epsilon_proto::DrainInterruptPhase::MidToolInterrupted => {
                        self.drain
                            .record_mid_tool_interrupt(&record.session_id, phase);
                    }
                }
            }

            // Record distinct `last_settled` turn result (`EPS-TRIAGE-002`) strictly BEFORE
            // dropping `agent`, posting fault alerts, transitioning swarm member state to
            // `Waiting`, or resolving waiters.
            let drain_interrupted = retry_aborted_by_drain
                || (was_consume_cancel && consume_cancel_was_drain)
                || drain_cancel_marked_cancelled
                || primary_turn_error.as_ref().is_some_and(|(_, d)| *d)
                || control_turn_error.as_ref().is_some_and(|(_, d)| *d)
                || effective_drain_phase.is_some();
            if !drain_interrupted {
                let settled_end_entry_id = effective_outcome
                    .as_ref()
                    .ok()
                    .and_then(|o| o.end_entry_id.clone())
                    .or_else(|| agent.tree().head_id().cloned());
                if had_turn_error {
                    let settled_err = primary_turn_error
                        .as_ref()
                        .filter(|(_, d)| !*d)
                        .map(|(m, _)| m.clone())
                        .or_else(|| {
                            control_turn_error
                                .as_ref()
                                .filter(|(_, d)| !*d)
                                .map(|(m, _)| m.clone())
                        });
                    self.record_session_last_settled(
                        &record.session_id,
                        settled_end_entry_id,
                        SettledTurnOutcome::Faulted,
                        true,
                        settled_err,
                    );
                } else if was_consume_cancel
                    || matches!(effective_outcome, Ok(o) if o.summary.cancelled)
                {
                    self.record_session_last_settled(
                        &record.session_id,
                        settled_end_entry_id,
                        SettledTurnOutcome::Cancelled,
                        false,
                        None,
                    );
                } else if matches!(effective_outcome, Ok(o) if o.summary.model_turns > 0)
                    || matches!(&primary_outcome, Ok(o) if o.summary.model_turns > 0)
                {
                    self.record_session_last_settled(
                        &record.session_id,
                        settled_end_entry_id,
                        SettledTurnOutcome::Completed,
                        false,
                        None,
                    );
                }
            }

            drop(agent);

            // P0.4: Surface unrecoverable swarm turn errors without silent hangs in `waiting`:
            // - Non-coordinator workers post `[daemon fault alert]` to their live parent /
            //   `@coordinator` (or emit a deduplicated `@user` `worker_orphaned_fault` Alert Card
            //   if no live parent exists).
            // - Coordinator `TurnError`s NEVER post a board message to `@coordinator` (preventing
            //   recursive self-wake loops), and instead emit 1 deduplicated `@user`
            //   `coordinator_turn_fault` Alert Card visible in `inbox.list` / `card.list`.
            if let Some(err_text) = worker_fault_alert_msg
                && !is_system_or_reflector_excluded
                && let (Some(swarm_id), Some(member_name)) = (&record.swarm_id, &record.agent_name)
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
                    if member_name == epsilon_core::COORDINATOR_NAME {
                        self.post_coordinator_turn_error_alert(
                            swarm_id,
                            &record.session_id,
                            &err_text,
                        )
                        .await;
                    } else {
                        self.post_worker_turn_error_alert(
                            swarm_id,
                            member_name,
                            &record.session_id,
                            &err_text,
                        )
                        .await;
                    }
                }
            }

            let (control_waiters, dropped_followups, dropped_due_to_cancel, exiting) = {
                let mut dispatch = record
                    .dispatch
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner());
                let waiters = std::mem::take(&mut dispatch.control_waiters);
                let ctrl = record.control();
                let (dropped_followups, dropped_due_to_cancel) = if !self.is_draining()
                    && matches!(
                        prerequisite_outcome,
                        PrerequisiteOutcome::Failed | PrerequisiteOutcome::UserCancelled
                    ) {
                    ctrl.clear_pending_follow_ups();
                    (
                        pop_leading_follow_up_waiters(&mut dispatch.inbox),
                        prerequisite_outcome == PrerequisiteOutcome::UserCancelled,
                    )
                } else {
                    (Vec::new(), false)
                };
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
                (waiters, dropped_followups, dropped_due_to_cancel, exiting)
            };
            resolve_dropped_follow_ups(dropped_followups, dropped_due_to_cancel);
            let done_tx = driver_guard.take_active_done_tx();
            if exiting {
                final_had_turn_error = had_turn_error;
                final_telemetry = post_turn_telemetry;
                final_waiters = Some(FinalTurnWaiters {
                    control_waiters,
                    done_tx,
                    primary_result: primary_outcome,
                    control_result: control_outcome,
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
                    snap.unpersisted_usage,
                    snap.source_session_path,
                    snap.outcome,
                    snap.recorded_at_ms,
                    snap.wall_ms,
                    true,
                    snap.turn_provenance,
                )
                .await;
            }
            resolve_turn_waiters(control_waiters, done_tx, primary_outcome, control_outcome);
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
            let skip_auto_reflection = has_concurrent_work
                || self.has_running_tasks_for_session(&record.session_id)
                || self.is_session_waking(&record.session_id);
            self.handle_post_session_telemetry(
                snap.meta,
                snap.entries,
                snap.unpersisted_usage,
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
        let turn_succeeded = !final_had_turn_error
            && final_waiters.as_ref().is_some_and(|w| {
                let effective = w.control_result.as_ref().unwrap_or(&w.primary_result);
                matches!(effective, Ok(outcome) if !outcome.summary.cancelled)
            });
        let auto_retired = if turn_succeeded {
            self.maybe_auto_retire_ephemeral_member(&record).await
        } else {
            false
        };
        if !auto_retired {
            // Transition non-killed swarm member from `Working` -> `Waiting` ONLY if no new work,
            // running background tasks, or concurrent board/stall wake-up arrived (P0.3).
            // Clean-drain completion notices (`S0.3`) still post even while draining so parent
            // wake-ups are captured into `drain_revive.json`.
            let transitioned = self.maybe_transition_swarm_member_to_waiting(&record).await;
            if transitioned
                && let Some(cand) = completion_candidate
                && cand.clean_completion
                && !cand.excluded
            {
                self.maybe_post_worker_completion_notice(&record, cand.board_seq_before_turn)
                    .await;
            }
        }
        // Drop `driver_guard` BEFORE resolving final waiters so both `daemon.drain` waiters
        // and `session.prompt(wait: true)` callers observe `active_drivers == 0` immediately.
        drop(driver_guard);
        if let Some(waiters) = final_waiters {
            resolve_turn_waiters(
                waiters.control_waiters,
                waiters.done_tx,
                waiters.primary_result,
                waiters.control_result,
            );
        }
    }

    async fn finish_or_retry_transient_turn(
        &self,
        record: &SessionRecord,
        agent: &mut AgentLoop,
        mut summary: TurnRunSummary,
        mut result: CoreResult<()>,
    ) -> (CoreResult<TurnRunSummary>, bool) {
        let mut retry_idx: usize = 0;
        let mut aborted_by_drain = false;
        while let Err(ref err) = result {
            // Never blindly retry non-idempotent Persistent (`background: true`) turns (`[D48]`).
            if agent.model_config().persistent_mode
                || !is_transient_model_error(err)
                || retry_idx >= MAX_TRANSIENT_TURN_RETRIES
            {
                break;
            }
            let backoff_ms = self
                .config
                .transient_retry_base_backoff_ms
                .saturating_mul(1u64 << retry_idx);
            warn!(
                "session '{}' transient model error (retry {}/{}, backoff={}ms): {}",
                record.session_id,
                retry_idx + 1,
                MAX_TRANSIENT_TURN_RETRIES,
                backoff_ms,
                err
            );
            // Flush session events from the failed attempt BEFORE publishing `TurnRetryScheduled`
            // so `clear_partial_draft: true` is strictly ordered after any partial `TurnTextDelta`
            // frames emitted before the transient error (`CLI-01`).
            self.flush_session_events(record).await;
            self.events.publish(
                EventScope::Session(record.session_id.clone()),
                DaemonEvent::TurnRetryScheduled {
                    session_id: record.session_id.clone(),
                    fault_class: classify_transient_fault_class(err),
                    attempt: (retry_idx + 1) as u32,
                    backoff_ms,
                    clear_partial_draft: true,
                },
            );
            match self.wait_transient_retry_backoff(record, backoff_ms).await {
                RetryWaitOutcome::Proceed => {}
                RetryWaitOutcome::Cancelled => {
                    let reason = record
                        .dispatch
                        .lock()
                        .unwrap_or_else(|poisoned| poisoned.into_inner())
                        .pending_cancel_reason
                        .take();
                    let _ = agent.cancel(reason).await;
                    summary.cancelled = true;
                    summary.final_state = agent.state();
                    self.record_session_unpersisted_usage(
                        &record.session_id,
                        summary.unpersisted_usage,
                    );
                    return (Ok(summary), false);
                }
                RetryWaitOutcome::Draining => {
                    // F2-C7 / Live Bug LB-4: Queue `RunExistingHead { expected_head_id }` to the
                    // FRONT of `dispatch.inbox` BEFORE driver exits so `collect_drain_revive_entries`
                    // captures the exact CAS head in `drain_revive.json` instead of dropping the turn.
                    let expected_head_id = agent.tree().head_id().cloned();
                    {
                        let mut dispatch = record
                            .dispatch
                            .lock()
                            .unwrap_or_else(|poisoned| poisoned.into_inner());
                        if !dispatch.killed
                            && !dispatch.terminating
                            && !matches!(
                                dispatch.inbox.front(),
                                Some(PendingSessionWork::RunExistingHead { .. })
                            )
                        {
                            dispatch
                                .inbox
                                .push_front(PendingSessionWork::RunExistingHead {
                                    expected_head_id,
                                });
                        }
                    }
                    aborted_by_drain = true;
                    break;
                }
            }
            if let Err(budget_err) = self.check_session_project_budget(record).await {
                self.record_session_unpersisted_usage(
                    &record.session_id,
                    summary.unpersisted_usage,
                );
                return (Err(budget_err), false);
            }
            retry_idx += 1;
            // Retry directly via `run_pending_into()` on the existing session head so
            // `UserMessage` / `SystemNotice` entries are NEVER duplicated in JSONL (`#309`) AND
            // prior iterations' `TurnRunSummary` usage/counts accumulate losslessly (`[D62]`).
            result = agent.run_pending_into(&mut summary).await;
        }
        self.record_session_unpersisted_usage(&record.session_id, summary.unpersisted_usage);
        match result {
            Ok(()) => (Ok(summary), aborted_by_drain),
            Err(err) => (Err(err), aborted_by_drain),
        }
    }

    async fn wait_transient_retry_backoff(
        &self,
        record: &SessionRecord,
        backoff_ms: u64,
    ) -> RetryWaitOutcome {
        let check_abort = || -> Option<RetryWaitOutcome> {
            if record.control().is_drain_interrupt_requested() {
                return Some(RetryWaitOutcome::Draining);
            }
            if record.control().is_cancel_requested() {
                return Some(RetryWaitOutcome::Cancelled);
            }
            let dispatch = record
                .dispatch
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            if dispatch.killed || dispatch.terminating || self.is_session_killed(&record.session_id)
            {
                return Some(RetryWaitOutcome::Cancelled);
            }
            if self.is_draining() {
                return Some(RetryWaitOutcome::Draining);
            }
            None
        };

        if let Some(outcome) = check_abort() {
            return outcome;
        }
        if backoff_ms == 0 {
            return RetryWaitOutcome::Proceed;
        }

        let sleep = tokio::time::sleep(Duration::from_millis(backoff_ms));
        tokio::pin!(sleep);
        loop {
            let cancel_notified = record.cancel_notify.notified();
            let drain_notified = self.drain_notify.notified();
            tokio::pin!(cancel_notified);
            tokio::pin!(drain_notified);
            // Register waiters eagerly BEFORE `check_abort()` so concurrent `notify_waiters()`
            // calls from `session.cancel`, `swarm.kill`, or `daemon.drain` can never be lost.
            cancel_notified.as_mut().enable();
            drain_notified.as_mut().enable();
            if let Some(outcome) = check_abort() {
                return outcome;
            }
            tokio::select! {
                () = &mut sleep => {
                    return check_abort().unwrap_or(RetryWaitOutcome::Proceed);
                }
                () = &mut cancel_notified => {
                    if let Some(outcome) = check_abort() {
                        return outcome;
                    }
                }
                () = &mut drain_notified => {
                    if let Some(outcome) = check_abort() {
                        return outcome;
                    }
                }
            }
        }
    }

    pub(super) async fn post_coordinator_turn_error_alert(
        self: &Arc<Self>,
        swarm_id: &SwarmId,
        session_id: &SessionId,
        err_text: &str,
    ) {
        if !self.swarms.lock().await.contains_key(swarm_id) {
            return;
        }
        let Ok(scope_id) = epsilon_proto::ScopeId::new(swarm_id.as_str()) else {
            return;
        };
        let sanitized = sanitize_fault_alert_text(err_text, 400);
        let dedup_key = format!("coordinator_fault:{swarm_id}");
        let mut details = BTreeMap::new();
        details.insert("swarm_id".to_owned(), swarm_id.as_str().to_owned());
        details.insert(
            "member".to_owned(),
            epsilon_core::COORDINATOR_NAME.to_owned(),
        );
        details.insert("session_id".to_owned(), session_id.as_str().to_owned());
        let _ = self
            .emit_deduplicated_escalation_card(
                &scope_id,
                &dedup_key,
                "coordinator_turn_fault",
                epsilon_proto::AlertSeverity::Error,
                Some(format!("Coordinator faulted in swarm '{swarm_id}'")),
                format!(
                    "Coordinator (session '{session_id}') in swarm '{swarm_id}' hit an unrecoverable turn error: {sanitized}"
                ),
                details,
                Some(epsilon_core::COORDINATOR_NAME.to_owned()),
            )
            .await;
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

        let post_outcome = {
            let mut swarm = swarm_arc.lock().await;
            let Some(parent_target) = resolve_worker_parent_target(&swarm, member_name) else {
                drop(swarm);
                // Phase 1 failure reporting: orphaned worker with NO live parent/coordinator MUST
                // NOT silently drop an unrecoverable turn error — emit 1 deduplicated @user Alert Card.
                if let Ok(scope_id) = epsilon_proto::ScopeId::new(swarm_id.as_str()) {
                    let dedup_key = format!("orphan_fault:{swarm_id}:{member_name}");
                    let mut details = BTreeMap::new();
                    details.insert("swarm_id".to_owned(), swarm_id.as_str().to_owned());
                    details.insert("member".to_owned(), member_name.to_owned());
                    details.insert("session_id".to_owned(), session_id.as_str().to_owned());
                    let _ = self
                        .emit_deduplicated_escalation_card(
                            &scope_id,
                            &dedup_key,
                            "worker_orphaned_fault",
                            epsilon_proto::AlertSeverity::Error,
                            Some(format!(
                                "Worker '{member_name}' faulted with no live coordinator"
                            )),
                            format!(
                                "Worker '{member_name}' (session '{session_id}') in swarm '{swarm_id}' hit an unrecoverable turn error with no live parent or coordinator: {sanitized}"
                            ),
                            details,
                            Some(member_name.to_owned()),
                        )
                        .await;
                }
                return;
            };
            let body = format!(
                "[daemon fault alert] @{parent_target} worker '{member_name}' (session '{session_id}') hit an unrecoverable turn error: {sanitized}"
            );
            let explicit_to = vec![parent_target.clone()];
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
                    Ok((parent_target, msg, wakes, meta, guards))
                }
                Err(err) => Err(err),
            }
        };

        match post_outcome {
            Ok((parent_target, msg, wakes, meta, guards)) => {
                if let Err(err) = self
                    .deliver_board_wakeups(swarm_id, member_name, msg.seq, &wakes, &meta, guards)
                    .await
                {
                    warn!(
                        "failed to wake parent '{parent_target}' for worker '{member_name}' turn error in swarm '{swarm_id}': {err}"
                    );
                }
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

    pub(super) async fn maybe_post_worker_completion_notice(
        self: &Arc<Self>,
        record: &SessionRecord,
        board_seq_before_turn: u64,
    ) {
        let (Some(swarm_id), Some(member_name)) = (&record.swarm_id, &record.agent_name) else {
            return;
        };
        if member_name == epsilon_core::COORDINATOR_NAME {
            return;
        }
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
                && !self.is_session_killed(&record.session_id)
                && !self.is_session_waking(&record.session_id)
                && !self.has_running_tasks_for_session(&record.session_id)
        };
        if !still_idle {
            return;
        }

        let Some(swarm_arc) = self.swarms.lock().await.get(swarm_id).cloned() else {
            return;
        };

        let post_outcome = {
            let mut swarm = swarm_arc.lock().await;
            // Re-verify `still_idle` atomically inside `swarm_arc` (dropping leaf
            // `record.dispatch` before any `.await`) to close the TOCTOU window against
            // concurrent prompts, wake-ups, or background tasks. Note: workers finishing cleanly
            // during `daemon.drain` MUST still post their completion notice so the parent's
            // wake-up is queued into `dispatch.inbox` and captured in `drain_revive.json`.
            let still_idle_locked = {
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
                    && !self.is_session_killed(&record.session_id)
                    && !self.is_session_waking(&record.session_id)
                    && !self.has_running_tasks_for_session(&record.session_id)
            };
            if !still_idle_locked
                || swarm
                    .member(member_name)
                    .is_none_or(|m| m.state != MemberState::Waiting)
            {
                return;
            }
            let Some(parent_target) = resolve_worker_parent_target(&swarm, member_name) else {
                return;
            };
            if worker_addressed_parent_since(
                &swarm,
                member_name,
                &parent_target,
                board_seq_before_turn,
            ) {
                return;
            }
            let body = format!(
                "[daemon completion notice] @{parent_target} worker '{member_name}' (session '{}') finished its turn and returned to waiting without mentioning @{parent_target}. Check its output or retire it if done.",
                record.session_id
            );
            let explicit_to = vec![parent_target.clone()];
            let res = swarm
                .post_board(epsilon_core::SYSTEM_ACTOR_NAME, body, &explicit_to, false)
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
                    Ok((parent_target, msg, wakes, meta, guards))
                }
                Err(err) => Err(err),
            }
        };

        match post_outcome {
            Ok((parent_target, msg, wakes, meta, guards)) => {
                if let Err(err) = self
                    .deliver_board_wakeups(
                        swarm_id,
                        epsilon_core::SYSTEM_ACTOR_NAME,
                        msg.seq,
                        &wakes,
                        &meta,
                        guards,
                    )
                    .await
                {
                    warn!(
                        "failed to wake parent '{parent_target}' for worker '{member_name}' completion in swarm '{swarm_id}': {err}"
                    );
                }
                self.flush_swarm_events(swarm_id).await;
                self.notify_swarm_activity(swarm_id).await;
                self.sync_swarm_stall_status(swarm_id).await;
            }
            Err(err) => {
                warn!(
                    "failed to post worker completion notice for '{member_name}' in swarm '{swarm_id}': {err}"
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
                    let ctrl = record.control();
                    let has_pending = !dispatch.inbox.is_empty()
                        || ctrl.has_pending_steer()
                        || ctrl.has_pending_follow_up()
                        || ctrl.is_cancel_requested();
                    if !dispatch.running && has_pending && !dispatch.killed && !self.is_draining() {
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
                    let ctrl = record.control();
                    let has_pending = !dispatch.inbox.is_empty()
                        || ctrl.has_pending_steer()
                        || ctrl.has_pending_follow_up()
                        || ctrl.is_cancel_requested();
                    if !dispatch.running && has_pending && !dispatch.killed && !self.is_draining() {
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

    /// Commit a replicated wake `SessionEntry` carrying `idempotency_key = Some(wake_op_id)`
    /// to `session.jsonl` (fsynced BEFORE turn start!) and, ONLY if newly committed, enqueue
    /// `PendingSessionWork::RunExistingHead` (`#7 §1.3`, `F2-C3`, `INT-F2-01`).
    ///
    /// Returns `Ok(true)` iff the wake was newly committed and dispatched, or `Ok(false)` if
    /// `wake_op_id` was already committed in `session.jsonl` (idempotent no-op).
    #[allow(clippy::too_many_arguments)]
    pub async fn commit_and_dispatch_replicated_wake(
        self: &Arc<Self>,
        session_id: &SessionId,
        wake_op_id: &str,
        notice_kind: SystemNoticeKind,
        source: impl Into<String>,
        body: impl Into<String>,
        metadata: BTreeMap<String, String>,
        dispatch_turn: bool,
    ) -> CoreResult<bool> {
        let record = self.ensure_session_loaded(session_id).await?;
        let committed_entry = {
            let mut agent = record.agent.lock().await;
            agent
                .append_idempotent_system_notice(notice_kind, source, body, metadata, wake_op_id)
                .await?
        };
        let newly_committed = committed_entry.is_some();
        if let Some(entry) = committed_entry
            && dispatch_turn
        {
            self.enqueue_session_work(
                record,
                PendingSessionWork::RunExistingHead {
                    expected_head_id: Some(entry.id),
                },
                false,
            );
        }
        Ok(newly_committed)
    }

    /// Evaluate Turn-Exit Classification Precedence #1..#11 (`#7 §1.4`, `F2-H1`, `F2-H2`) for
    /// `record`, enforcing:
    /// - Precedence #5: unacknowledged direct-child faults (`fault_acked_epoch < fault_epoch`)
    ///   keep the parent `Working` and flush a coalesced batch (Wave-2 hold released!).
    /// - Precedence #7: ONLY `BarrierStatus::Armed` (never `SuspendedBySteer`) enters `Waiting`.
    /// - Precedence #10: `WorkingChildrenImplicit` counts strictly `AgentDisposition::Working`
    ///   children (never `Blocked`/`Faulted`/`Waiting`/`Idle`/`Stopped`/`Killed`).
    pub(crate) async fn evaluate_session_turn_exit(
        &self,
        record: &SessionRecord,
    ) -> TurnExitDecision {
        let current = self
            .session_disposition(&record.session_id)
            .unwrap_or(AgentDisposition::Working);
        let barriers = self.active_barriers_snapshot();
        let armed_barrier_wait = barriers.values().find_map(|b| {
            if b.owner_session_id == record.session_id && b.once && b.status.is_armed() {
                let only_human_cards = match b.predicate.evaluate(&b.latches, &b.human_card_ids) {
                    epsilon_core::BarrierEvaluation::Pending {
                        only_human_cards_remaining,
                        ..
                    } => only_human_cards_remaining,
                    epsilon_core::BarrierEvaluation::Ready { .. } => false,
                };
                Some((b.wait_reason.clone(), only_human_cards))
            } else {
                None
            }
        });

        let mut direct_children = Vec::new();
        if let (Some(swarm_id), Some(member_name)) = (&record.swarm_id, &record.agent_name)
            && let Some(swarm_arc) = self.swarms.lock().await.get(swarm_id).cloned()
        {
            let swarm = swarm_arc.lock().await;
            for child in swarm.roster().members.values() {
                if child.parent.as_deref() != Some(member_name.as_str()) {
                    continue;
                }
                let disp = child
                    .disposition
                    .clone()
                    .or_else(|| self.session_disposition(&child.session_id))
                    .unwrap_or(match child.state {
                        MemberState::Working => AgentDisposition::Working,
                        MemberState::Waiting => AgentDisposition::Idle {
                            implicit: true,
                            summary: None,
                        },
                        MemberState::Stopped => AgentDisposition::Stopped {
                            reason: "stopped".to_owned(),
                        },
                        MemberState::Killed => AgentDisposition::Killed {
                            reason: "killed".to_owned(),
                        },
                    });
                let covered = barriers.values().any(|b| {
                    b.owner_session_id == record.session_id
                        && b.status.is_armed()
                        && b.predicate.covers_child(&child.name, child.dispatch_epoch)
                });
                direct_children.push(DirectChildSnapshot {
                    member: child.name.clone(),
                    disposition: disp,
                    fault_counters: child.fault_counters,
                    covered_by_active_barrier: covered,
                });
            }
        }

        let ctx = TurnExitContext {
            current_disposition: current,
            unrecovered_fault: None,
            prev_fault_epoch: 0,
            sync_pending_hold: false,
            cooldown_scheduled: false,
            direct_children,
            explicit_blocked: None,
            open_human_card_block: None,
            armed_barrier_wait,
            active_escalated_bubble: false,
            has_running_background_tasks: self.has_running_tasks_for_session(&record.session_id),
            explicit_done: false,
            summary: None,
        };
        let decision = classify_turn_exit(&ctx);
        self.set_session_disposition(&record.session_id, decision.next_disposition.clone());
        decision
    }

    pub(super) async fn maybe_transition_swarm_member_to_waiting(
        &self,
        record: &SessionRecord,
    ) -> bool {
        if self.is_session_waking(&record.session_id) {
            return false;
        }
        let exit_decision = self.evaluate_session_turn_exit(record).await;
        if !exit_decision.flush_unacked_children.is_empty() {
            // Precedence #5: DO NOT SLEEP while unacked child faults exist!
            return false;
        }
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
                    return true;
                }
            }
        }
        false
    }
}

#[derive(Debug, Clone, Copy)]
struct CompletionNoticeCandidate {
    board_seq_before_turn: u64,
    excluded: bool,
    clean_completion: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RetryWaitOutcome {
    Proceed,
    Cancelled,
    Draining,
}

/// Fail-closed classifier identifying transient model transport/provider failures eligible for
/// bounded exponential backoff retry (`#309`).
///
/// Strictly returns `false` for non-`CoreError::Model` errors (`Cancelled`, `InvalidState`,
/// validation/budget errors) and for client/auth errors (`HTTP 400/401/403/404/422`,
/// `INVALID_ARGUMENT`, `UNAUTHENTICATED`, `PERMISSION_DENIED`).
pub fn is_transient_model_error(err: &CoreError) -> bool {
    let CoreError::Model(msg) = err else {
        return false;
    };
    let lower = msg.to_ascii_lowercase();

    // Fail-closed deny-list: never retry client/auth/validation/policy/budget failures.
    if has_http_status_code(&lower, 400)
        || has_http_status_code(&lower, 401)
        || has_http_status_code(&lower, 403)
        || has_http_status_code(&lower, 404)
        || has_http_status_code(&lower, 422)
        || lower.contains("invalid_argument")
        || lower.contains("unauthenticated")
        || lower.contains("permission_denied")
        || lower.contains("bad request")
        || lower.contains("unauthorized")
        || lower.contains("forbidden")
        || lower.contains("blocked prompt")
        || lower.contains("configuration error")
        || lower.contains("not configured")
        || lower.contains("not logged in")
        || lower.contains("exceeded max_turn_iterations")
        || lower.contains("budget exhausted")
        || lower.contains("budget exceeded")
        || lower.contains("persistentpolling")
        || lower.contains("background response")
    {
        return false;
    }

    // Transient HTTP status codes.
    if has_http_status_code(&lower, 429)
        || has_http_status_code(&lower, 500)
        || has_http_status_code(&lower, 502)
        || has_http_status_code(&lower, 503)
        || has_http_status_code(&lower, 504)
    {
        return true;
    }

    // Transient provider / gRPC status tokens.
    if lower.contains("resource_exhausted")
        || lower.contains("unavailable")
        || lower.contains("deadline_exceeded")
        || has_uppercase_token(msg, "INTERNAL")
        || lower.contains("internal server error")
        || lower.contains("internal error")
        || lower.contains("server error")
        || lower.contains("rate limited")
        || lower.contains("too many requests")
        || lower.contains("bad gateway")
        || lower.contains("gateway timeout")
        || lower.contains("overloaded")
    {
        return true;
    }

    // Transient transport / mid-stream drops, watchdog stalls, premature EOFs, and HTTP/2 resets.
    lower.contains("stream stalled")
        || lower.contains("wire silence")
        || lower.contains("comment-only")
        || lower.contains("provider_stream_stalled")
        || lower.contains("truncated stream")
        || lower.contains("ended prematurely")
        || lower.contains("ended unexpectedly")
        || lower.contains("ended without any response")
        || lower.contains("ended with [done] before terminal")
        || lower.contains("incomplete function call")
        || lower.contains("rst_stream")
        || lower.contains("goaway")
        || lower.contains("http2 error")
        || lower.contains("connection reset")
        || lower.contains("connection refused")
        || lower.contains("connection closed")
        || lower.contains("connection aborted")
        || lower.contains("broken pipe")
        || lower.contains("timed out")
        || lower.contains("timeout")
        || lower.contains("unexpected eof")
        || lower.contains("early eof")
        || lower.contains("eof while")
        || lower.contains("stream drop")
        || lower.contains("stream dropped")
        || lower.contains("dropped mid-stream")
        || lower.contains("stream closed")
        || lower.contains("stream reset")
        || lower.contains("error decoding response body")
        || lower.contains("error reading a body")
        || lower.contains("incomplete message")
        || lower.contains("body error")
        || lower.contains("dns error")
        || lower.contains("failed to lookup address")
        || lower.contains("network unreachable")
        || lower.contains("try again")
}

fn classify_transient_fault_class(err: &CoreError) -> FaultClass {
    let lower = err.to_string().to_ascii_lowercase();
    if lower.contains("did not reach a terminal state") || lower.contains("persistentpolling") {
        FaultClass::ProviderPersistentPollTimeout
    } else if lower.contains("stream stalled")
        || lower.contains("wire silence")
        || lower.contains("comment-only")
        || lower.contains("provider_stream_stalled")
        || lower.contains("timeout")
        || lower.contains("timed out")
    {
        FaultClass::ProviderStreamStalled
    } else {
        FaultClass::ProviderStreamDropped
    }
}

fn has_http_status_code(lower: &str, code: u16) -> bool {
    let code_str = code.to_string();
    let patterns = [
        format!("http {code_str}"),
        format!("http/1.1 {code_str}"),
        format!("http/2 {code_str}"),
        format!("status {code_str}"),
        format!("status: {code_str}"),
        format!("status={code_str}"),
        format!("code {code_str}"),
        format!("code: {code_str}"),
        format!("code\": {code_str}"),
        format!("code\":{code_str}"),
    ];
    patterns.iter().any(|pat| contains_token(lower, pat))
}

fn contains_token(haystack: &str, needle: &str) -> bool {
    let bytes = haystack.as_bytes();
    let mut start = 0;
    while let Some(offset) = haystack[start..].find(needle) {
        let idx = start + offset;
        let end = idx + needle.len();
        let before_ok = idx == 0 || !bytes[idx - 1].is_ascii_alphanumeric();
        let after_ok = end == bytes.len() || !bytes[end].is_ascii_alphanumeric();
        if before_ok && after_ok {
            return true;
        }
        start = idx + 1;
    }
    false
}

fn has_uppercase_token(raw: &str, token: &str) -> bool {
    let bytes = raw.as_bytes();
    let mut start = 0;
    while let Some(offset) = raw[start..].find(token) {
        let idx = start + offset;
        let end = idx + token.len();
        let before_ok =
            idx == 0 || !(bytes[idx - 1].is_ascii_alphanumeric() || bytes[idx - 1] == b'_');
        let after_ok =
            end == bytes.len() || !(bytes[end].is_ascii_alphanumeric() || bytes[end] == b'_');
        if before_ok && after_ok {
            return true;
        }
        start = idx + 1;
    }
    false
}

/// Resolve the active parent lead for a non-coordinator swarm worker (`#309`).
///
/// Prefers `spawned_by` (falling back to `parent`), then falls back to `coordinator` when the
/// immediate parent is missing or killed. Returns `None` for `coordinator`, killed/missing
/// workers, archived swarms, or when no live target exists.
pub(super) fn resolve_worker_parent_target(
    swarm: &SwarmManager,
    member_name: &str,
) -> Option<String> {
    if member_name == epsilon_core::COORDINATOR_NAME || swarm.roster().archived {
        return None;
    }
    let member = swarm.member(member_name)?;
    if member.state == MemberState::Killed {
        return None;
    }
    if let Some(parent_name) = member.spawned_by.as_deref().or(member.parent.as_deref())
        && parent_name != member_name
        && swarm
            .member(parent_name)
            .is_some_and(|p| p.state != MemberState::Killed)
    {
        return Some(parent_name.to_owned());
    }
    if swarm
        .member(epsilon_core::COORDINATOR_NAME)
        .is_some_and(|c| c.state != MemberState::Killed)
    {
        return Some(epsilon_core::COORDINATOR_NAME.to_owned());
    }
    None
}

fn worker_addressed_parent_since(
    swarm: &SwarmManager,
    member_name: &str,
    parent_name: &str,
    since_seq: u64,
) -> bool {
    swarm.board_entries(since_seq).iter().any(|entry| {
        if entry.from != member_name {
            return false;
        }
        let mentioned = entry.mentions.iter().any(|m| {
            let clean = m.trim_start_matches('@');
            clean == parent_name || clean == epsilon_core::BROADCAST_TARGET_NAME
        });
        if mentioned {
            return true;
        }
        if let Some(BoardPayload::Card(card)) = &entry.payload
            && card.to.iter().any(|t| {
                let clean = t.trim_start_matches('@');
                clean == parent_name || clean == epsilon_core::BROADCAST_TARGET_NAME
            })
        {
            return true;
        }
        false
    })
}

/// Prune already-read board messages (where `is_read(msg.seq)` is true) from a queued
/// `PendingSessionWork::SwarmMention`. Returns `None` when every message in the item has been
/// read, or an updated `SwarmMention` preserving all remaining unread messages verbatim (`PR-06`).
pub(super) fn prune_swarm_mention_work(
    swarm_id: SwarmId,
    from: String,
    board_seq: u64,
    unread_messages: Vec<BoardMessage>,
    idempotency_key: Option<String>,
    mut is_read: impl FnMut(u64) -> bool,
) -> Option<PendingSessionWork> {
    if unread_messages.is_empty() {
        return if is_read(board_seq) {
            None
        } else {
            Some(PendingSessionWork::SwarmMention {
                swarm_id,
                from,
                board_seq,
                unread_messages,
                idempotency_key,
            })
        };
    }
    let remaining: Vec<BoardMessage> = unread_messages
        .into_iter()
        .filter(|msg| !is_read(msg.seq))
        .collect();
    if remaining.is_empty() {
        return None;
    }
    let next_board_seq = remaining.iter().map(|m| m.seq).max().unwrap_or(board_seq);
    let mut senders: Vec<String> = Vec::new();
    for msg in &remaining {
        if !senders.contains(&msg.from) {
            senders.push(msg.from.clone());
        }
    }
    let next_from = if senders.is_empty() {
        from
    } else {
        senders.join(",")
    };
    Some(PendingSessionWork::SwarmMention {
        swarm_id,
        from: next_from,
        board_seq: next_board_seq,
        unread_messages: remaining,
        idempotency_key,
    })
}

/// Coalesce consecutive queued `TaskCompleted` or `SwarmMention` follow-up items for the same
/// session into a single turn (`#57` P0.1 / P1.3).
pub(super) fn coalesce_next_work(
    first: PendingSessionWork,
    inbox: &mut VecDeque<PendingSessionWork>,
) -> PendingSessionWork {
    match first {
        PendingSessionWork::TaskCompleted {
            task: first_task,
            idempotency_key: None,
        } => {
            let mut batch = vec![first_task];
            while matches!(
                inbox.front(),
                Some(
                    PendingSessionWork::TaskCompleted {
                        idempotency_key: None,
                        ..
                    } | PendingSessionWork::TaskCompletedBatch(_)
                )
            ) {
                match inbox.pop_front() {
                    Some(PendingSessionWork::TaskCompleted { task, .. }) => batch.push(task),
                    Some(PendingSessionWork::TaskCompletedBatch(tasks)) => batch.extend(tasks),
                    _ => break,
                }
            }
            if batch.len() == 1 {
                PendingSessionWork::TaskCompleted {
                    task: batch.pop().expect("single task"),
                    idempotency_key: None,
                }
            } else {
                PendingSessionWork::TaskCompletedBatch(batch)
            }
        }
        PendingSessionWork::TaskCompletedBatch(mut batch) => {
            while matches!(
                inbox.front(),
                Some(
                    PendingSessionWork::TaskCompleted {
                        idempotency_key: None,
                        ..
                    } | PendingSessionWork::TaskCompletedBatch(_)
                )
            ) {
                match inbox.pop_front() {
                    Some(PendingSessionWork::TaskCompleted { task, .. }) => batch.push(task),
                    Some(PendingSessionWork::TaskCompletedBatch(tasks)) => batch.extend(tasks),
                    _ => break,
                }
            }
            if batch.len() == 1 {
                PendingSessionWork::TaskCompleted {
                    task: batch.pop().expect("single task"),
                    idempotency_key: None,
                }
            } else {
                PendingSessionWork::TaskCompletedBatch(batch)
            }
        }
        PendingSessionWork::SwarmMention {
            swarm_id,
            mut from,
            mut board_seq,
            unread_messages,
            idempotency_key: None,
        } => {
            let mut by_seq: BTreeMap<u64, BoardMessage> = BTreeMap::new();
            for msg in unread_messages {
                by_seq.insert(msg.seq, msg);
            }
            let mut senders: Vec<String> = vec![from.clone()];
            while let Some(PendingSessionWork::SwarmMention {
                swarm_id: next_swarm,
                idempotency_key: None,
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
                idempotency_key: None,
            }
        }
        other => other,
    }
}

/// Maximum UTF-8 byte length for a single formatted entry inside a `SwarmMention` notice
/// before evidence-preserving truncation applies (proposed default).
pub(super) const SWARM_MENTION_ENTRY_MAX_BYTES: usize = 2_048;

/// Maximum aggregate UTF-8 byte length for a `SwarmMention` notice body before bounded
/// truncation and on-demand retrieval pointers apply (proposed default).
pub(super) const SWARM_MENTION_NOTICE_MAX_BYTES: usize = 8_192;

/// Minimum per-entry byte budget when splitting `SWARM_MENTION_NOTICE_MAX_BYTES` evenly across
/// all unread messages before rolling earlier messages into an aggregate omission header
/// (proposed default).
const SWARM_MENTION_MIN_FAIR_ENTRY_BYTES: usize = 256;

fn floor_utf8_boundary(s: &str, max_bytes: usize) -> usize {
    let mut end = max_bytes.min(s.len());
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    end
}

fn joined_byte_len(lines: &[String]) -> usize {
    if lines.is_empty() {
        return 0;
    }
    let content: usize = lines.iter().map(String::len).sum();
    content + (lines.len() - 1)
}

fn format_swarm_mention_entry_marker(
    swarm_id: &SwarmId,
    unread: &BoardMessage,
    omitted_bytes: usize,
) -> String {
    let since_seq = unread.seq.saturating_sub(1);
    let mut provenance = format!("seq=#{}", unread.seq);
    if let Some(op_id) = unread
        .op_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        provenance.push_str(&format!(" op_id={op_id}"));
    }
    if let Some(delegated_by) = unread
        .delegated_by
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        provenance.push_str(&format!(" delegated_by={delegated_by}"));
    }
    format!(
        "... [{omitted_bytes} bytes omitted; {provenance}; retrieve: epsilon board tail --swarm {swarm_id} --since {since_seq}]"
    )
}

fn format_swarm_mention_aggregate_marker(
    swarm_id: &SwarmId,
    omitted_messages: &[&BoardMessage],
) -> String {
    debug_assert!(!omitted_messages.is_empty());
    let first = omitted_messages[0];
    let last = omitted_messages[omitted_messages.len() - 1];
    let since_seq = first.seq.saturating_sub(1);
    let omitted_bytes: usize = omitted_messages.iter().map(|m| m.body.len()).sum();
    if omitted_messages.len() == 1 {
        let mut provenance = format!("seq=#{}", first.seq);
        if let Some(op_id) = first
            .op_id
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            provenance.push_str(&format!(" op_id={op_id}"));
        }
        format!(
            "... [1 earlier unread message omitted ({omitted_bytes} bytes omitted; {provenance}); retrieve: epsilon board tail --swarm {swarm_id} --since {since_seq}]"
        )
    } else {
        format!(
            "... [{} earlier unread messages omitted ({omitted_bytes} bytes omitted; seq=#{}..=#{}); retrieve: epsilon board tail --swarm {swarm_id} --since {since_seq}]",
            omitted_messages.len(),
            first.seq,
            last.seq,
        )
    }
}

fn format_swarm_mention_entry(
    swarm_id: &SwarmId,
    unread: &BoardMessage,
    max_bytes: usize,
) -> (String, bool) {
    let header = format!("[#{} from @{}] ", unread.seq, unread.from);
    let full_len = header.len().saturating_add(unread.body.len());
    if full_len <= max_bytes {
        let mut out = String::with_capacity(full_len);
        out.push_str(&header);
        out.push_str(&unread.body);
        return (out, false);
    }

    // `omitted_bytes <= unread.body.len()`, so formatting `unread.body.len()` yields an exact
    // upper bound on the marker length.
    let max_marker_len =
        format_swarm_mention_entry_marker(swarm_id, unread, unread.body.len()).len();
    let overhead = header.len().saturating_add(max_marker_len);
    if overhead <= max_bytes {
        let remaining = max_bytes - overhead;
        // Reserve 1 byte for a space between a non-empty excerpt and the marker.
        let excerpt_end = if remaining > 1 {
            floor_utf8_boundary(&unread.body, (remaining - 1).min(unread.body.len()))
        } else {
            0
        };
        let omitted_bytes = unread.body.len() - excerpt_end;
        let marker = format_swarm_mention_entry_marker(swarm_id, unread, omitted_bytes);
        let sep = if excerpt_end > 0 { " " } else { "" };
        let mut out = String::with_capacity(header.len() + excerpt_end + sep.len() + marker.len());
        out.push_str(&header);
        out.push_str(&unread.body[..excerpt_end]);
        out.push_str(sep);
        out.push_str(&marker);
        debug_assert!(out.len() <= max_bytes);
        return (out, true);
    }

    // Pathological fallback (e.g., adversarial multi-KiB `from`/`op_id`/`swarm_id` or tiny cap):
    // clamp on a valid UTF-8 char boundary so the hard byte bound never fails or panics.
    let marker = format_swarm_mention_entry_marker(swarm_id, unread, unread.body.len());
    let combined = format!("{header}{marker}");
    let cut = floor_utf8_boundary(&combined, max_bytes);
    (combined[..cut].to_owned(), true)
}

fn format_swarm_mention_body(
    swarm_id: &SwarmId,
    messages: &[&BoardMessage],
    entry_max_bytes: usize,
    total_max_bytes: usize,
) -> (String, bool) {
    if messages.is_empty() {
        return (String::new(), false);
    }

    // 1. Per-entry bounded pass (preserves normal/short notices 100% byte-for-byte verbatim).
    let effective_entry_cap = entry_max_bytes.min(total_max_bytes);
    let mut any_truncated = false;
    let mut entry_lines = Vec::with_capacity(messages.len());
    for unread in messages {
        let (line, truncated) = format_swarm_mention_entry(swarm_id, unread, effective_entry_cap);
        any_truncated |= truncated;
        entry_lines.push(line);
    }
    if joined_byte_len(&entry_lines) <= total_max_bytes {
        return (entry_lines.join("\n"), any_truncated);
    }

    // 2. Fair-share per-entry tightening when all unread messages can still retain meaningful
    // excerpts and individual retrieval pointers inside `total_max_bytes`.
    let separators = messages.len().saturating_sub(1);
    let fair_cap = total_max_bytes.saturating_sub(separators) / messages.len();
    if messages.len() > 1 && fair_cap >= SWARM_MENTION_MIN_FAIR_ENTRY_BYTES {
        let fair_lines: Vec<String> = messages
            .iter()
            .map(|unread| format_swarm_mention_entry(swarm_id, unread, fair_cap).0)
            .collect();
        if joined_byte_len(&fair_lines) <= total_max_bytes {
            return (fair_lines.join("\n"), true);
        }
    }

    // 3. Newest-first tail packing with an explicit earlier-messages omission header so the most
    // recent mentions remain visible in chronological order and every omitted message is
    // accounted for with an exact seq range, byte count, and retrieval pointer.
    let mut kept_rev: Vec<String> = Vec::new();
    let mut kept_bytes: usize = 0;
    let mut split_idx = messages.len();

    for idx in (0..messages.len()).rev() {
        let candidate = &entry_lines[idx];
        let next_kept_bytes = if kept_rev.is_empty() {
            candidate.len()
        } else {
            kept_bytes + 1 + candidate.len()
        };
        let required = if idx == 0 {
            next_kept_bytes
        } else {
            let agg_marker = format_swarm_mention_aggregate_marker(swarm_id, &messages[..idx]);
            agg_marker.len() + 1 + next_kept_bytes
        };
        if required <= total_max_bytes {
            kept_rev.push(candidate.clone());
            kept_bytes = next_kept_bytes;
            split_idx = idx;
        } else {
            break;
        }
    }

    if kept_rev.is_empty() {
        let last_idx = messages.len() - 1;
        if last_idx == 0 {
            let (only, _) = format_swarm_mention_entry(swarm_id, messages[0], total_max_bytes);
            return (only, true);
        }
        let agg_marker = format_swarm_mention_aggregate_marker(swarm_id, &messages[..last_idx]);
        if agg_marker.len() + 1 < total_max_bytes {
            let avail = total_max_bytes - agg_marker.len() - 1;
            let (newest, _) = format_swarm_mention_entry(swarm_id, messages[last_idx], avail);
            return (format!("{agg_marker}\n{newest}"), true);
        }
        let full_agg = format_swarm_mention_aggregate_marker(swarm_id, messages);
        let cut = floor_utf8_boundary(&full_agg, total_max_bytes);
        return (full_agg[..cut].to_owned(), true);
    }

    kept_rev.reverse();
    if split_idx == 0 {
        return (kept_rev.join("\n"), true);
    }
    let agg_marker = format_swarm_mention_aggregate_marker(swarm_id, &messages[..split_idx]);
    let mut lines = Vec::with_capacity(kept_rev.len() + 1);
    lines.push(agg_marker);
    lines.extend(kept_rev);
    let body = lines.join("\n");
    debug_assert!(body.len() <= total_max_bytes);
    (body, true)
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
    let ordered: Vec<&BoardMessage> = by_seq.values().copied().collect();
    let (body, truncated) = format_swarm_mention_body(
        swarm_id,
        &ordered,
        SWARM_MENTION_ENTRY_MAX_BYTES,
        SWARM_MENTION_NOTICE_MAX_BYTES,
    );
    let mut metadata = BTreeMap::new();
    metadata.insert("swarm_id".to_owned(), swarm_id.as_str().to_owned());
    metadata.insert("from".to_owned(), from.to_owned());
    metadata.insert("board_seq".to_owned(), board_seq.to_string());
    if coalesced_count > 1 {
        metadata.insert("coalesced_count".to_owned(), coalesced_count.to_string());
    }
    if truncated {
        metadata.insert("truncated".to_owned(), "true".to_owned());
    }
    QueuedSystemNotice {
        kind: SystemNoticeKind::SwarmMention,
        source: format!("swarm:{swarm_id}/{from}"),
        body,
        metadata,
    }
}

pub(super) fn build_task_completed_batch_notice(tasks: &[TaskInfo]) -> QueuedSystemNotice {
    let mut lines = Vec::with_capacity(tasks.len() + 1);
    lines.push(format!(
        "Queued task completion results ({} finished; only these listed task IDs, not other running tasks):",
        tasks.len()
    ));
    let mut ids = Vec::with_capacity(tasks.len());
    let mut finished_by_id = BTreeMap::new();
    for task in tasks {
        let command_summary = epsilon_core::truncate_command_summary(
            &task.command,
            epsilon_core::DEFAULT_COMMAND_SUMMARY_MAX_CHARS,
        );
        ids.push(task.id.as_str().to_owned());
        if let Some(finished_at_ms) = task.finished_at_ms {
            finished_by_id.insert(task.id.as_str(), finished_at_ms);
        }
        let line = epsilon_core::agent_loop::format_task_exit_line(task, &command_summary);
        lines.push(format!("- {line}"));
    }
    let mut metadata = BTreeMap::new();
    metadata.insert("count".to_owned(), tasks.len().to_string());
    metadata.insert("task_ids".to_owned(), ids.join(","));
    if !finished_by_id.is_empty()
        && let Ok(encoded) = serde_json::to_string(&finished_by_id)
    {
        metadata.insert("finished_at_ms_by_task_id".to_owned(), encoded);
    }
    if tasks.iter().any(|t| t.state == TaskState::Killed) {
        metadata.insert("cancelled_externally".to_owned(), "true".to_owned());
    }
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

fn assistant_turn_text(parts: &[AssistantPart]) -> String {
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
    out
}

fn final_non_tool_assistant_turn_text(kind: &EntryKind) -> Option<String> {
    let EntryKind::AssistantTurn { parts, .. } = kind else {
        return None;
    };
    if parts
        .iter()
        .any(|p| matches!(p, AssistantPart::ToolCall(_)))
    {
        return None;
    }
    Some(assistant_turn_text(parts))
}

pub(super) fn extract_latest_assistant_turn_between(
    tree: &SessionTree,
    start_head_id: Option<&EntryId>,
    end_id: &EntryId,
) -> (Option<EntryId>, String) {
    let Ok(branch) = tree.active_branch() else {
        return (None, String::new());
    };
    let Some(end_idx) = branch.iter().position(|e| &e.id == end_id) else {
        return (None, String::new());
    };
    let start_idx = match start_head_id {
        Some(start_id) => match branch.iter().position(|e| &e.id == start_id) {
            Some(idx) => idx + 1,
            None => return (None, String::new()),
        },
        None => 0,
    };
    if start_idx > end_idx {
        return (None, String::new());
    }
    let slice = &branch[start_idx..=end_idx];

    for entry in slice.iter().rev() {
        if let EntryKind::AssistantTurn { parts, .. } = &entry.kind {
            return (Some(entry.id.clone()), assistant_turn_text(parts));
        }
    }
    (None, String::new())
}

pub(super) fn build_latest_turn_wait_outcome(
    tree: &SessionTree,
    start_head_id: Option<&EntryId>,
    summary: TurnRunSummary,
) -> TurnWaitOutcome {
    let current_head = tree.head_id().cloned();
    if summary.cancelled {
        let end_entry_id = current_head.filter(|head| Some(head) != start_head_id);
        return TurnWaitOutcome {
            summary,
            end_entry_id,
            reply: String::new(),
        };
    }
    let Some(end_id) = current_head else {
        return TurnWaitOutcome {
            summary,
            end_entry_id: None,
            reply: String::new(),
        };
    };
    let (assistant_entry_id, reply) =
        extract_latest_assistant_turn_between(tree, start_head_id, &end_id);
    let end_entry_id =
        assistant_entry_id.or_else(|| (Some(&end_id) != start_head_id).then_some(end_id));
    TurnWaitOutcome {
        summary,
        end_entry_id,
        reply,
    }
}

pub(super) fn build_primary_and_in_loop_control_outcomes(
    tree: &SessionTree,
    start_head_id: Option<&EntryId>,
    summary: TurnRunSummary,
) -> (TurnWaitOutcome, Option<TurnWaitOutcome>) {
    let current_head = tree.head_id().cloned();
    if summary.cancelled {
        let end_entry_id = current_head.filter(|head| Some(head) != start_head_id);
        return (
            TurnWaitOutcome {
                summary,
                end_entry_id,
                reply: String::new(),
            },
            None,
        );
    }
    let Some(end_id) = current_head else {
        return (
            TurnWaitOutcome {
                summary,
                end_entry_id: None,
                reply: String::new(),
            },
            None,
        );
    };

    if let Ok(branch) = tree.active_branch()
        && let Some(end_idx) = branch.iter().position(|e| e.id == end_id)
    {
        let start_idx = match start_head_id {
            Some(start_id) => branch
                .iter()
                .position(|e| &e.id == start_id)
                .map(|idx| idx + 1),
            None => Some(0),
        };
        if let Some(start_idx) = start_idx
            && start_idx <= end_idx
        {
            let slice = &branch[start_idx..=end_idx];
            let mut last_final_primary_assistant: Option<(EntryId, String)> = None;
            for (offset, entry) in slice.iter().enumerate() {
                if offset > 0
                    && matches!(
                        entry.kind,
                        EntryKind::UserMessage {
                            mode: PromptMode::Steer,
                            ..
                        } | EntryKind::SystemNotice { .. }
                    )
                    && let Some((primary_id, primary_reply)) = last_final_primary_assistant.take()
                {
                    let (ctrl_reply_id, ctrl_reply) =
                        extract_latest_assistant_turn_between(tree, Some(&primary_id), &end_id);
                    let primary = TurnWaitOutcome {
                        summary: summary.clone(),
                        end_entry_id: Some(primary_id),
                        reply: primary_reply,
                    };
                    let in_loop_control = Some(TurnWaitOutcome {
                        summary,
                        end_entry_id: ctrl_reply_id.or(Some(end_id)),
                        reply: ctrl_reply,
                    });
                    return (primary, in_loop_control);
                }
                if let Some(text) = final_non_tool_assistant_turn_text(&entry.kind) {
                    last_final_primary_assistant = Some((entry.id.clone(), text));
                }
            }
        }
    }

    (
        build_latest_turn_wait_outcome(tree, start_head_id, summary),
        None,
    )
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
    base.unpersisted_usage = base
        .unpersisted_usage
        .saturating_add(extra.unpersisted_usage);
    base.final_state = extra.final_state;
    if extra.drain_interrupt_phase.is_some() {
        base.drain_interrupt_phase = extra.drain_interrupt_phase;
    }
}

struct PostTurnTelemetrySnapshot {
    meta: SessionMeta,
    entries: Vec<SessionEntry>,
    unpersisted_usage: TokenUsage,
    source_session_path: String,
    outcome: SessionOutcome,
    recorded_at_ms: u64,
    wall_ms: u64,
    turn_provenance: Option<CausalProvenance>,
}

pub(super) struct FinalTurnWaiters {
    pub(super) control_waiters: Vec<oneshot::Sender<CoreResult<TurnWaitOutcome>>>,
    pub(super) done_tx: Option<oneshot::Sender<CoreResult<TurnWaitOutcome>>>,
    pub(super) primary_result: CoreResult<TurnWaitOutcome>,
    pub(super) control_result: Option<CoreResult<TurnWaitOutcome>>,
}

pub(super) fn resolve_turn_waiters(
    control_waiters: Vec<oneshot::Sender<CoreResult<TurnWaitOutcome>>>,
    done_tx: Option<oneshot::Sender<CoreResult<TurnWaitOutcome>>>,
    primary_result: CoreResult<TurnWaitOutcome>,
    control_result: Option<CoreResult<TurnWaitOutcome>>,
) {
    let waiter_source = control_result.as_ref().unwrap_or(&primary_result);
    for waiter in control_waiters {
        let cloned = match waiter_source {
            Ok(outcome) => Ok(outcome.clone()),
            Err(err) => Err(clone_core_error(err)),
        };
        let _ = waiter.send(cloned);
    }
    if let Some(tx) = done_tx {
        let _ = tx.send(primary_result);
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

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PrerequisiteOutcome {
    Clean,
    Failed,
    UserCancelled,
    DrainInterrupted,
}

fn classify_prerequisite_outcome(
    res: &CoreResult<TurnRunSummary>,
    aborted_by_drain: bool,
    is_draining: bool,
) -> PrerequisiteOutcome {
    if aborted_by_drain
        || is_draining
        || matches!(res, Ok(summary) if summary.drain_interrupt_phase.is_some())
    {
        return PrerequisiteOutcome::DrainInterrupted;
    }
    match res {
        Err(_) => PrerequisiteOutcome::Failed,
        Ok(summary) if summary.cancelled => PrerequisiteOutcome::UserCancelled,
        Ok(_) => PrerequisiteOutcome::Clean,
    }
}

fn pop_leading_follow_up_waiters(
    inbox: &mut VecDeque<PendingSessionWork>,
) -> Vec<oneshot::Sender<CoreResult<TurnWaitOutcome>>> {
    let mut waiters = Vec::new();
    while matches!(
        inbox.front(),
        Some(PendingSessionWork::Prompt {
            mode: PromptMode::FollowUp,
            ..
        })
    ) {
        if let Some(PendingSessionWork::Prompt {
            done_tx: Some(tx), ..
        }) = inbox.pop_front()
        {
            waiters.push(tx);
        }
    }
    waiters
}

fn resolve_dropped_follow_ups(
    waiters: Vec<oneshot::Sender<CoreResult<TurnWaitOutcome>>>,
    cancelled: bool,
) {
    for tx in waiters {
        if cancelled {
            let _ = tx.send(Ok(TurnWaitOutcome {
                summary: TurnRunSummary {
                    cancelled: true,
                    final_state: SessionState::Idle,
                    ..TurnRunSummary::default()
                },
                end_entry_id: None,
                reply: String::new(),
            }));
        } else {
            let _ = tx.send(Err(CoreError::InvalidState(
                "follow-up cancelled: prerequisite turn failed".to_owned(),
            )));
        }
    }
}

fn is_queued_steer_target(item: &PendingSessionWork) -> bool {
    matches!(
        item,
        PendingSessionWork::Prompt {
            mode: PromptMode::Normal,
            ..
        } | PendingSessionWork::RunExistingHead { .. }
            | PendingSessionWork::Notice { .. }
            | PendingSessionWork::SwarmMention { .. }
            | PendingSessionWork::TaskCompleted { .. }
            | PendingSessionWork::TaskCompletedBatch(_)
    )
}

/// Insert a queued `PromptMode::Steer` outside an active turn without reversing arrival order
/// or jumping ahead of a not-yet-started target turn (`QUEUE-04`).
fn insert_queued_steer(inbox: &mut VecDeque<PendingSessionWork>, work: PendingSessionWork) {
    let mut pos = 0;
    while pos < inbox.len() && matches!(inbox[pos], PendingSessionWork::ConsumeCancel) {
        pos += 1;
    }
    if inbox.get(pos).is_some_and(is_queued_steer_target) {
        pos += 1;
    }
    while pos < inbox.len()
        && matches!(
            inbox[pos],
            PendingSessionWork::Prompt {
                mode: PromptMode::Steer,
                ..
            }
        )
    {
        pos += 1;
    }
    inbox.insert(pos, work);
}

/// Insert an urgent `Notice`/`SwarmMention` outside an active turn while preserving FIFO arrival
/// order among consecutive urgent items (`QUEUE-04`).
fn insert_queued_urgent(inbox: &mut VecDeque<PendingSessionWork>, work: PendingSessionWork) {
    let mut pos = 0;
    while pos < inbox.len() && matches!(inbox[pos], PendingSessionWork::ConsumeCancel) {
        pos += 1;
    }
    while pos < inbox.len()
        && matches!(
            inbox[pos],
            PendingSessionWork::Prompt {
                mode: PromptMode::Steer,
                ..
            } | PendingSessionWork::Notice { .. }
                | PendingSessionWork::SwarmMention { .. }
        )
    {
        pos += 1;
    }
    inbox.insert(pos, work);
}

fn enqueue_work_into_inbox(
    inbox: &mut VecDeque<PendingSessionWork>,
    work: PendingSessionWork,
    urgent: bool,
) {
    if matches!(
        work,
        PendingSessionWork::Prompt {
            mode: PromptMode::Steer,
            ..
        }
    ) {
        insert_queued_steer(inbox, work);
    } else if urgent {
        insert_queued_urgent(inbox, work);
    } else {
        inbox.push_back(work);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn transient_model_error_classifier_is_strictly_fail_closed() {
        // Positive transient cases
        for msg in [
            "Gemini API rate limited (HTTP 429): RESOURCE_EXHAUSTED",
            "Gemini API server error (HTTP 500): INTERNAL",
            "OpenAI API server error (HTTP 502): bad gateway",
            "Gemini API server error (HTTP 503): UNAVAILABLE",
            "OpenAI API server error (HTTP 504): DEADLINE_EXCEEDED",
            "OpenAI SSE stream error: connection reset by peer",
            "connection refused connecting to upstream",
            "connection closed before message completed",
            "request timed out awaiting response",
            "unexpected EOF while reading SSE stream",
            "stream dropped mid-stream",
            "gRPC status: INTERNAL error from provider",
            "HTTP 503 service unavailable",
        ] {
            assert!(
                is_transient_model_error(&CoreError::Model(msg.to_owned())),
                "expected transient=true for: {msg}"
            );
        }

        // Strict non-transient model errors
        for msg in [
            "Gemini API bad request (HTTP 400): INVALID_ARGUMENT: bad tool schema",
            "Gemini API bad request (HTTP 400): request timeout field must be positive",
            "Gemini API unauthorized (HTTP 401): UNAUTHENTICATED",
            "Gemini API forbidden (HTTP 403): PERMISSION_DENIED: service unavailable for key",
            "OpenAI API not found (HTTP 404): model does not exist",
            "OpenAI API HTTP error (HTTP 422): invalid input",
            "Gemini blocked prompt: SAFETY",
            "model configuration error: missing API key",
            "simulated ENOSPC / upstream failure mentioning @all",
            "no scripted turn queued in FakeModelClient",
            "exceeded max_turn_iterations (100)",
            "project budget exhausted",
            "OpenAI provider stream stalled in PersistentPolling (comment-only keepalive cap 900000ms exceeded after 900001ms)",
            "OpenAI background response resp_123 did not reach a terminal state after 600 polls",
        ] {
            assert!(
                !is_transient_model_error(&CoreError::Model(msg.to_owned())),
                "expected transient=false for: {msg}"
            );
        }

        // Non-Model CoreError variants MUST ALWAYS return false.
        assert!(!is_transient_model_error(&CoreError::Cancelled));
        assert!(!is_transient_model_error(&CoreError::InvalidState(
            "HTTP 503 budget exceeded".to_owned()
        )));
        assert!(!is_transient_model_error(&CoreError::Io(
            "connection reset".to_owned()
        )));
        assert!(!is_transient_model_error(&CoreError::InvalidEntry(
            "HTTP 500".to_owned()
        )));
    }

    #[test]
    fn build_task_completed_batch_notice_pairs_per_id_finished_at_ms_without_fabrication() {
        let tasks = vec![
            TaskInfo {
                id: epsilon_proto::TaskId::from("task-1"),
                session_id: SessionId::from("sess-batch"),
                command: "echo one".to_owned(),
                cwd: "/repo".to_owned(),
                state: TaskState::Exited { exit_code: 0 },
                started_at_ms: 10,
                finished_at_ms: Some(1_001),
                log_path: Some("/logs/1.log".to_owned()),
            },
            TaskInfo {
                id: epsilon_proto::TaskId::from("task-2"),
                session_id: SessionId::from("sess-batch"),
                command: "sleep 60".to_owned(),
                cwd: "/repo".to_owned(),
                state: TaskState::Killed,
                started_at_ms: 20,
                finished_at_ms: None,
                log_path: Some("/logs/2.log".to_owned()),
            },
            TaskInfo {
                id: epsilon_proto::TaskId::from("task-3"),
                session_id: SessionId::from("sess-batch"),
                command: "echo three".to_owned(),
                cwd: "/repo".to_owned(),
                state: TaskState::Exited { exit_code: 2 },
                started_at_ms: 30,
                finished_at_ms: Some(3_003),
                log_path: Some("/logs/3.log".to_owned()),
            },
        ];

        let notice = build_task_completed_batch_notice(&tasks);
        assert_eq!(notice.kind, SystemNoticeKind::TaskCompleted);
        assert_eq!(notice.source, "tasks:batch");
        let lines: Vec<&str> = notice.body.lines().collect();
        assert_eq!(lines.len(), 4);
        assert!(lines[0].contains("Queued task completion results"));
        assert!(lines[0].contains("not other running tasks"));
        assert!(lines[1].contains("task-1 finished_at_ms=1001"));
        assert!(lines[2].contains("task-2 (`sleep 60`) was cancelled externally"));
        assert!(!lines[2].contains("finished_at_ms"));
        assert!(lines[3].contains("task-3 finished_at_ms=3003"));

        assert_eq!(notice.metadata.get("count").map(String::as_str), Some("3"));
        assert_eq!(
            notice.metadata.get("task_ids").map(String::as_str),
            Some("task-1,task-2,task-3")
        );
        assert_eq!(
            notice.metadata.get("task_id").map(String::as_str),
            Some("task-3")
        );
        assert_eq!(
            notice
                .metadata
                .get("cancelled_externally")
                .map(String::as_str),
            Some("true")
        );
        assert_eq!(
            notice
                .metadata
                .get("finished_at_ms_by_task_id")
                .map(String::as_str),
            Some(r#"{"task-1":1001,"task-3":3003}"#)
        );

        let all_none = vec![TaskInfo {
            id: epsilon_proto::TaskId::from("task-n1"),
            session_id: SessionId::from("sess-batch"),
            command: "echo n1".to_owned(),
            cwd: "/repo".to_owned(),
            state: TaskState::Exited { exit_code: 0 },
            started_at_ms: 10,
            finished_at_ms: None,
            log_path: None,
        }];
        let none_notice = build_task_completed_batch_notice(&all_none);
        assert!(!none_notice.body.contains("finished_at_ms"));
        assert!(
            !none_notice
                .metadata
                .contains_key("finished_at_ms_by_task_id")
        );
    }

    #[test]
    fn assistant_turn_text_renders_executable_code_and_code_execution_result() {
        let parts = vec![
            AssistantPart::Thought {
                text: "hidden chain of thought".to_owned(),
                thought_signature: Some("sig-thought".to_owned()),
            },
            AssistantPart::Text {
                text: "Running calculation:\n".to_owned(),
                thought_signature: None,
            },
            AssistantPart::ExecutableCode {
                language: "PYTHON".to_owned(),
                code: "print(6 * 7)\n".to_owned(),
                thought_signature: Some("sig-code".to_owned()),
            },
            AssistantPart::CodeExecutionResult {
                outcome: "OUTCOME_OK".to_owned(),
                output: Some("42\n".to_owned()),
                thought_signature: None,
            },
            AssistantPart::ToolCall(epsilon_proto::ToolCall {
                id: "call-1".to_owned(),
                tool: epsilon_proto::CoreTool::Bash,
                arguments: serde_json::json!({"command": "echo ignored"}),
                thought_signature: None,
            }),
            AssistantPart::Text {
                text: "Answer is 42.".to_owned(),
                thought_signature: None,
            },
        ];

        assert_eq!(
            assistant_turn_text(&parts),
            "Running calculation:\n```python\nprint(6 * 7)\n```\n[code_execution:OUTCOME_OK]\n42\nAnswer is 42."
        );
    }
}
