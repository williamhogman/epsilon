//! Daemon lifecycle RPCs (`daemon.ping`, `daemon.info`, `daemon.drain`), single-flight
//! [`DrainController`], atomic `session.jsonl` CAS revival manifests (`drain_revive.json` v2),
//! and startup session resumption (`[D63]`, `[D35]`, `#7 §4.1–§4.2`, `F2-C7`, `F2-C8`, `LB-5`).

use std::collections::{BTreeMap, BTreeSet};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex as StdMutex, OnceLock};
use std::time::Duration;

use epsilon_core::{
    ActiveWriterLease, CoreError, CoreResult, QueuedSystemNotice, ScopeSyncOpKind,
    USER_AGENT_AGENT_ID, WorkspaceHandle, project_cos_agent_id,
};
use epsilon_proto::{
    AgentDisposition, BlockReason, BoardMessage, DrainInterruptPhase, DrainPhase, DrainPolicy,
    DrainSnapshot, EntryId, EntryKind, ForensicBundle, LivenessTier, MemberState, PeerId,
    PromptMode, RpcError, ScopeId, SessionEntry, SessionId, SwarmId, SystemNoticeKind, TaskId,
    TaskInfo, TaskState, WorkspaceMode,
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use tokio::sync::{Mutex as AsyncMutex, Notify, watch};
use tokio::task::JoinHandle;
use tracing::warn;

use super::driver::build_swarm_mention_notice;
use super::params::{
    DaemonDrainParams, EmptyParams, error_codes, parse_optional_params, validate_id_slug,
};
use super::{
    DEFAULT_DRAIN_TIMEOUT_MS, DRAIN_REVIVE_FILENAME, DaemonState, PendingSessionWork, SessionRecord,
};

const DRAIN_REVIVE_SCHEMA_VERSION_V1: u32 = 1;
const DRAIN_REVIVE_SCHEMA_VERSION: u32 = 2;

/// Provisional grace window (ms) for Phase-1 early eviction of `ConfirmedWedged` subprocesses
/// under `DrainPolicy::EvictStuckThenInterruptActive` (`"TBD, measure first"`).
const EARLY_EVICT_GRACE_MS: u64 = 500;

/// Provisional grace window (ms) for Phase-2 eviction of remaining active subprocesses
/// (`"TBD, measure first"`).
const PHASE2_EVICT_GRACE_MS: u64 = 500;

/// Provisional bounded wait (ms) for interrupted session drivers to flush & exit during Phase 2
/// (`"TBD, measure first"`).
const PHASE2_INTERRUPT_WAIT_MS: u64 = 3_000;

/// Provisional default budget (ms) for `SIGTERM`/`SIGINT` shutdown drain (`"TBD, measure first"`).
pub const DEFAULT_SHUTDOWN_DRAIN_BUDGET_MS: u64 = 5_000;

/// Captured forensic & `[D35]` salvage summary for one session evicted during Phase 1 or Phase 2.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DrainEvictionSummary {
    pub session_id: SessionId,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub task_id: Option<TaskId>,
    pub evicted: bool,
    pub teardown_outcome: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub forensic: Option<ForensicBundle>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub salvage_ref: Option<String>,
    #[serde(default)]
    pub d_state_survivor_pids: Vec<u32>,
}

/// Outcome returned by [`DaemonState::complete_scope_anti_entropy_and_revive`] once a mesh scope
/// finishes anti-entropy and clears `ActiveWriterLease` `SyncPendingHold` (`#7 §4.2 #2`, `F2-C8`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ScopeSyncReviveOutcome {
    /// Local peer holds the active-writer lease: applied pending revives via Steps 3–5.
    AppliedLocalLeaseHolder {
        applied_count: usize,
        skipped_count: usize,
    },
    /// Another peer took over the active-writer lease (`epoch + 1`): discarded local pending
    /// revives cleanly (zero split-brain duplicate live agents!).
    DiscardedRemoteLeaseHolder {
        holder_peer: PeerId,
        discarded_count: usize,
    },
}

/// One typed pending work item persisted in `drain_revive.json` across graceful daemon restart
/// (`[D63]`, `#7 §4.2`, schema `version: 2`, `PR-02` readable for `v1`).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum DrainReviveWork {
    Prompt {
        #[serde(default, skip_serializing_if = "String::is_empty")]
        revive_op_id: String,
        text: String,
        mode: PromptMode,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        expected_epoch: Option<u64>,
    },
    Notice {
        #[serde(default, skip_serializing_if = "String::is_empty")]
        revive_op_id: String,
        notice_kind: SystemNoticeKind,
        source: String,
        body: String,
        #[serde(default)]
        metadata: BTreeMap<String, String>,
    },
    SwarmMention {
        #[serde(default, skip_serializing_if = "String::is_empty")]
        revive_op_id: String,
        swarm_id: SwarmId,
        from: String,
        board_seq: u64,
        #[serde(default)]
        unread_messages: Vec<BoardMessage>,
    },
    TaskCompleted {
        #[serde(default, skip_serializing_if = "String::is_empty")]
        revive_op_id: String,
        task: TaskInfo,
    },
    Compact {
        #[serde(default, skip_serializing_if = "String::is_empty")]
        revive_op_id: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        summary: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        keep_recent: Option<usize>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        focus: Option<String>,
    },
    RunExistingHead {
        /// Atomic CAS guard against `session.tree().head_id()` (`F2-C8` Trace A & D).
        /// `None` only when deserializing legacy v1 manifests (`PR-02`).
        #[serde(default, skip_serializing_if = "Option::is_none")]
        expected_head_id: Option<EntryId>,
        #[serde(default, skip_serializing_if = "String::is_empty")]
        revive_op_id: String,
    },
    DrainResumed {
        #[serde(default, skip_serializing_if = "String::is_empty")]
        revive_op_id: String,
        phase: DrainInterruptPhase,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        salvage_ref: Option<String>,
        summary: String,
    },
}

/// Per-session queued work entry recorded by `daemon.drain` for startup auto-revival (`[D63]`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DrainReviveEntry {
    pub session_id: SessionId,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub swarm_id: Option<SwarmId>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub member: Option<String>,
    /// Pre-drain swarm member state captured while live rosters are intact.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub member_state: Option<MemberState>,
    /// Optional owning [`ScopeId`] for mesh-replicated scopes (`#7 §4.2 #2`, `F2-C8`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scope_id: Option<ScopeId>,
    /// True when this entry belongs to a mesh-replicated scope and MUST be gated behind
    /// `ActiveWriterLease::mark_sync_ready()` (`SyncPendingHold`) on boot (`#7 §4.2 #2`).
    #[serde(default)]
    pub mesh_replicated: bool,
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

struct DrainControllerInner {
    next_drain_id: u64,
    drain_id: u64,
    phase: DrainPhase,
    policy: Option<DrainPolicy>,
    /// True once `Phase2InterruptAndSalvage` has been entered for `drain_id`.
    entered_point_of_no_return: bool,
    /// True once Phase 3 has atomically persisted `drain_revive.json` & reaped process groups.
    phase3_manifest_written: bool,
    active_turns: usize,
    running_tasks: usize,
    revive_count: usize,
    timed_out: bool,
    /// Non-mutating `[D35]` salvage refs captured per session during Phase 1/2.
    salvage_refs: BTreeMap<SessionId, String>,
    /// Phase-1 early-eviction and Phase-2 `DrainResumed` work items merged into Phase 3 manifest.
    phase2_revives: BTreeMap<SessionId, Vec<DrainReviveWork>>,
    /// Captured forensic & salvage outcomes from early wedged evictions / Phase-2 interrupts.
    evicted_sessions: BTreeMap<SessionId, DrainEvictionSummary>,
    /// Snapshot of entries persisted by Phase 3 so `DaemonState::shutdown()` never clobbers
    /// Phase-3 entries with a partial inbox-only manifest.
    last_phase3_entries: Vec<DrainReviveEntry>,
}

impl Default for DrainControllerInner {
    fn default() -> Self {
        Self {
            next_drain_id: 1,
            drain_id: 0,
            phase: DrainPhase::Idle,
            policy: None,
            entered_point_of_no_return: false,
            phase3_manifest_written: false,
            active_turns: 0,
            running_tasks: 0,
            revive_count: 0,
            timed_out: false,
            salvage_refs: BTreeMap::new(),
            phase2_revives: BTreeMap::new(),
            evicted_sessions: BTreeMap::new(),
            last_phase3_entries: Vec::new(),
        }
    }
}

impl DrainControllerInner {
    fn to_snapshot(&self) -> DrainSnapshot {
        DrainSnapshot {
            drain_id: self.drain_id,
            phase: self.phase,
            policy: self.policy,
            active_turns: self.active_turns,
            running_tasks: self.running_tasks,
            revive_count: self.revive_count,
            timed_out: self.timed_out,
        }
    }

    fn is_in_flight(&self) -> bool {
        matches!(
            self.phase,
            DrainPhase::Phase0Quiesce
                | DrainPhase::Phase1Cooperative
                | DrainPhase::Phase2InterruptAndSalvage
                | DrainPhase::Phase3ManifestAndReap
        )
    }
}

/// Single-flight graceful drain controller owned by [`DaemonState`] (`#7 §4.1`, `F2-C7`).
///
/// Orchestration executes on `task_slot` (NEVER inside `client_tasks`) so `SIGTERM`/`SIGINT`
/// awaits Phase 3 completion without aborting active salvage or overwriting `drain_revive.json`.
pub struct DrainController {
    /// Serializes start/cancel/phase transitions (NEVER held across `.await`).
    inner: StdMutex<DrainControllerInner>,
    /// Public drain numbers restart at 1. Keep a single boot ID across repeated
    /// snapshots of this daemon's inbox, including the final shutdown flush.
    prompt_boot_id: OnceLock<String>,
    /// Monotonic broadcast of drain state for RPC waiters & `SIGTERM` shutdown.
    snapshot_tx: watch::Sender<DrainSnapshot>,
    /// Owned `JoinHandle` of the single-flight drain task (NEVER inside `client_tasks`!).
    task_slot: AsyncMutex<Option<JoinHandle<DrainSnapshot>>>,
    /// Notified when `Phase2InterruptAndSalvage` is entered (deterministic test & observer hook).
    phase2_entered_notify: Arc<Notify>,
    /// Optional deterministic test barrier armed strictly by integration tests to hold Phase 2.
    phase2_test_hold: StdMutex<Option<Arc<Notify>>>,
}

impl Default for DrainController {
    fn default() -> Self {
        Self::new()
    }
}

impl DrainController {
    pub fn new() -> Self {
        let inner = DrainControllerInner::default();
        let initial = inner.to_snapshot();
        let (snapshot_tx, _rx) = watch::channel(initial);
        Self {
            inner: StdMutex::new(inner),
            prompt_boot_id: OnceLock::new(),
            snapshot_tx,
            task_slot: AsyncMutex::new(None),
            phase2_entered_notify: Arc::new(Notify::new()),
            phase2_test_hold: StdMutex::new(None),
        }
    }

    pub fn snapshot(&self) -> DrainSnapshot {
        self.inner
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .to_snapshot()
    }

    pub fn subscribe(&self) -> watch::Receiver<DrainSnapshot> {
        self.snapshot_tx.subscribe()
    }

    pub fn has_completed_phase3(&self) -> bool {
        self.inner
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .phase3_manifest_written
    }

    pub fn evicted_sessions_snapshot(&self) -> BTreeMap<SessionId, DrainEvictionSummary> {
        self.inner
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .evicted_sessions
            .clone()
    }

    pub fn last_phase3_entries_snapshot(&self) -> Vec<DrainReviveEntry> {
        self.inner
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .last_phase3_entries
            .clone()
    }

    pub fn salvage_refs_snapshot(&self) -> BTreeMap<SessionId, String> {
        self.inner
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .salvage_refs
            .clone()
    }

    /// Arm a deterministic Phase-2 barrier for integration testing (`INT-F2-05`, `INT-F2-06`).
    /// Returns `(phase2_entered, release_phase2)`.
    pub fn arm_phase2_hold(&self) -> (Arc<Notify>, Arc<Notify>) {
        let release = Arc::new(Notify::new());
        *self
            .phase2_test_hold
            .lock()
            .unwrap_or_else(|p| p.into_inner()) = Some(Arc::clone(&release));
        (Arc::clone(&self.phase2_entered_notify), release)
    }

    /// Record a `MidToolInterrupted` session from `driver.rs` so Phase 3 persists a `DrainResumed`
    /// entry carrying any `[D35]` salvage ref captured during Phase 1/2 (`#7 §4.2`, `F2-C8`).
    pub(crate) fn record_mid_tool_interrupt(
        &self,
        session_id: &SessionId,
        phase: DrainInterruptPhase,
    ) {
        let mut inner = self.inner.lock().unwrap_or_else(|p| p.into_inner());
        let drain_id = inner.drain_id;
        let salvage_ref = inner.salvage_refs.get(session_id).cloned();
        let summary = match &salvage_ref {
            Some(sref) => format!(
                "Turn interrupted mid-tool during graceful daemon drain (drain_id={drain_id}); non-mutating [D35] salvage captured at '{sref}'. Inspect workspace state before continuing; do not blindly re-run side-effecting commands."
            ),
            None => format!(
                "Turn interrupted mid-tool during graceful daemon drain (drain_id={drain_id}). Inspect workspace state before continuing; do not blindly re-run side-effecting commands."
            ),
        };
        let revive_op_id = format!("revive:{drain_id}:{session_id}:drain_resumed");
        let list = inner.phase2_revives.entry(session_id.clone()).or_default();
        if !list
            .iter()
            .any(|w| matches!(w, DrainReviveWork::DrainResumed { .. }))
        {
            list.push(DrainReviveWork::DrainResumed {
                revive_op_id,
                phase,
                salvage_ref,
                summary,
            });
        }
    }

    fn record_salvage_ref(&self, session_id: &SessionId, salvage_ref: String) {
        let mut inner = self.inner.lock().unwrap_or_else(|p| p.into_inner());
        inner
            .salvage_refs
            .insert(session_id.clone(), salvage_ref.clone());
        if let Some(list) = inner.phase2_revives.get_mut(session_id) {
            for item in list.iter_mut() {
                if let DrainReviveWork::DrainResumed {
                    salvage_ref: existing,
                    ..
                } = item
                    && existing.is_none()
                {
                    *existing = Some(salvage_ref.clone());
                }
            }
        }
    }

    fn record_eviction(&self, summary: DrainEvictionSummary) {
        let mut inner = self.inner.lock().unwrap_or_else(|p| p.into_inner());
        if let Some(ref sref) = summary.salvage_ref {
            inner
                .salvage_refs
                .insert(summary.session_id.clone(), sref.clone());
        }
        inner
            .evicted_sessions
            .insert(summary.session_id.clone(), summary);
    }

    fn publish_snapshot_locked(&self, inner: &DrainControllerInner) {
        let _ = self.snapshot_tx.send(inner.to_snapshot());
    }

    /// Start a single-flight drain or attach read-only to an active drain (`#7 §4.1 #1`, `F2-C7`).
    pub async fn start_or_attach(
        self: &Arc<Self>,
        state: Arc<DaemonState>,
        policy: DrainPolicy,
        timeout_ms: u64,
        attach_wait: bool,
    ) -> Result<DrainSnapshot, RpcError> {
        enum Action {
            Attach(u64, watch::Receiver<DrainSnapshot>),
            Start(u64),
        }

        // Fast-path: if a drain is already in-flight, attach or reject without contending on
        // `task_slot`.
        let fast_attach = {
            let inner = self.inner.lock().unwrap_or_else(|p| p.into_inner());
            if inner.is_in_flight() {
                if attach_wait {
                    Some(Action::Attach(inner.drain_id, self.snapshot_tx.subscribe()))
                } else {
                    return Err(RpcError::new(
                        error_codes::ALREADY_DRAINING,
                        format!(
                            "ALREADY_DRAINING: drain {} is already active in phase {:?}",
                            inner.drain_id, inner.phase
                        ),
                    )
                    .with_data(json!({
                        "code": "ALREADY_DRAINING",
                        "drain_id": inner.drain_id,
                        "phase": inner.phase,
                        "active_turns": inner.active_turns,
                        "running_tasks": inner.running_tasks,
                    })));
                }
            } else {
                None
            }
        };

        // Start path (`MF-2`): acquire `task_slot` BEFORE transitioning `inner` to
        // `Phase0Quiesce`, re-check `inner.is_in_flight()`, and unconditionally `.await` any
        // prior `JoinHandle` from `slot.take()` before spawning the new `run_drain_task`.
        let action = if let Some(action) = fast_attach {
            action
        } else {
            let mut slot = self.task_slot.lock().await;
            let race_attach = {
                let inner = self.inner.lock().unwrap_or_else(|p| p.into_inner());
                if inner.is_in_flight() {
                    if attach_wait {
                        Some(Action::Attach(inner.drain_id, self.snapshot_tx.subscribe()))
                    } else {
                        return Err(RpcError::new(
                            error_codes::ALREADY_DRAINING,
                            format!(
                                "ALREADY_DRAINING: drain {} is already active in phase {:?}",
                                inner.drain_id, inner.phase
                            ),
                        )
                        .with_data(json!({
                            "code": "ALREADY_DRAINING",
                            "drain_id": inner.drain_id,
                            "phase": inner.phase,
                            "active_turns": inner.active_turns,
                            "running_tasks": inner.running_tasks,
                        })));
                    }
                } else {
                    None
                }
            };
            if let Some(action) = race_attach {
                drop(slot);
                action
            } else {
                if let Some(prev) = slot.take() {
                    let _ = prev.await;
                }
                let start_or_attach = {
                    let mut inner = self.inner.lock().unwrap_or_else(|p| p.into_inner());
                    if inner.is_in_flight() {
                        if attach_wait {
                            Action::Attach(inner.drain_id, self.snapshot_tx.subscribe())
                        } else {
                            return Err(RpcError::new(
                                error_codes::ALREADY_DRAINING,
                                format!(
                                    "ALREADY_DRAINING: drain {} is already active in phase {:?}",
                                    inner.drain_id, inner.phase
                                ),
                            )
                            .with_data(json!({
                                "code": "ALREADY_DRAINING",
                                "drain_id": inner.drain_id,
                                "phase": inner.phase,
                                "active_turns": inner.active_turns,
                                "running_tasks": inner.running_tasks,
                            })));
                        }
                    } else {
                        let drain_id = inner.next_drain_id;
                        inner.next_drain_id = inner.next_drain_id.saturating_add(1);
                        inner.drain_id = drain_id;
                        inner.phase = DrainPhase::Phase0Quiesce;
                        inner.policy = Some(policy);
                        inner.entered_point_of_no_return = false;
                        inner.phase3_manifest_written = false;
                        inner.timed_out = false;
                        inner.revive_count = 0;
                        inner.salvage_refs.clear();
                        inner.phase2_revives.clear();
                        inner.evicted_sessions.clear();
                        inner.last_phase3_entries.clear();
                        state.draining.store(true, Ordering::SeqCst);
                        self.publish_snapshot_locked(&inner);
                        Action::Start(drain_id)
                    }
                };
                match start_or_attach {
                    Action::Attach(active_id, rx) => {
                        drop(slot);
                        Action::Attach(active_id, rx)
                    }
                    Action::Start(drain_id) => {
                        let rx = self.snapshot_tx.subscribe();
                        let controller = Arc::clone(self);
                        let state_for_task = Arc::clone(&state);
                        *slot = Some(tokio::spawn(async move {
                            controller
                                .run_drain_task(state_for_task, drain_id, policy, timeout_ms, false)
                                .await
                        }));
                        drop(slot);
                        Action::Attach(drain_id, rx)
                    }
                }
            }
        };

        match action {
            Action::Attach(active_id, mut rx) => {
                let _ = rx
                    .wait_for(|s| {
                        s.drain_id == active_id
                            && matches!(s.phase, DrainPhase::Complete | DrainPhase::Cancelled)
                    })
                    .await;
                Ok(rx.borrow().clone())
            }
            Action::Start(_) => unreachable!("Start path converts to Attach after spawning"),
        }
    }

    /// Cancel an active Phase-0/Phase-1 (or non-destructive `StrictWait`) drain with matching
    /// `drain_id`, failing closed on missing/mismatched `drain_id` (`INVALID_DRAIN_ID`) or once
    /// `Phase2InterruptAndSalvage` has been entered (`DRAIN_PAST_POINT_OF_NO_RETURN`, `#7 §4.1 #2`).
    pub async fn cancel_drain(
        self: &Arc<Self>,
        state: &Arc<DaemonState>,
        req_drain_id: Option<u64>,
    ) -> Result<(DrainSnapshot, bool), RpcError> {
        let Some(req_id) = req_drain_id else {
            return Err(RpcError::new(
                error_codes::INVALID_DRAIN_ID,
                "INVALID_DRAIN_ID: cancel_drain requires matching drain_id",
            )
            .with_data(json!({
                "code": "INVALID_DRAIN_ID",
            })));
        };

        let did_cancel = {
            let mut inner = self.inner.lock().unwrap_or_else(|p| p.into_inner());
            if req_id == 0 || req_id != inner.drain_id {
                return Err(RpcError::new(
                    error_codes::INVALID_DRAIN_ID,
                    format!(
                        "INVALID_DRAIN_ID: requested drain_id {req_id} does not match active drain_id {}",
                        inner.drain_id
                    ),
                )
                .with_data(json!({
                    "code": "INVALID_DRAIN_ID",
                    "requested_drain_id": req_id,
                    "active_drain_id": inner.drain_id,
                })));
            }

            if inner.phase == DrainPhase::Cancelled {
                return Ok((inner.to_snapshot(), false));
            }

            let past_point_of_no_return = matches!(
                inner.phase,
                DrainPhase::Phase2InterruptAndSalvage | DrainPhase::Phase3ManifestAndReap
            ) || (inner.phase == DrainPhase::Complete
                && inner.entered_point_of_no_return);
            if past_point_of_no_return {
                return Err(RpcError::new(
                    error_codes::DRAIN_PAST_POINT_OF_NO_RETURN,
                    format!(
                        "DRAIN_PAST_POINT_OF_NO_RETURN: drain {} is in phase {:?} and cannot be cancelled",
                        inner.drain_id, inner.phase
                    ),
                )
                .with_data(json!({
                    "code": "DRAIN_PAST_POINT_OF_NO_RETURN",
                    "drain_id": inner.drain_id,
                    "phase": inner.phase,
                })));
            }

            inner.phase = DrainPhase::Cancelled;
            inner.phase3_manifest_written = false;
            inner.timed_out = false;
            inner.revive_count = 0;
            inner.last_phase3_entries.clear();
            state.draining.store(false, Ordering::SeqCst);
            self.publish_snapshot_locked(&inner);
            true
        };

        state.drain_notify.notify_waiters();

        // Wait for any in-flight drain task owned in `task_slot` to exit BEFORE unlinking
        // `drain_revive.json` and resuming paused sessions (`MF-2`).
        let prev_handle = self.task_slot.lock().await.take();
        if let Some(handle) = prev_handle {
            let _ = handle.await;
        }

        // Remove partial `drain_revive.json` (ignoring NotFound).
        let revive_path = state.drain_revive_path();
        if let Err(err) = tokio::fs::remove_file(&revive_path).await
            && err.kind() != std::io::ErrorKind::NotFound
        {
            warn!(
                "failed to remove '{}' during cancel_drain: {err}",
                revive_path.display()
            );
        }

        if did_cancel {
            state.resume_paused_sessions().await;
            // Live Bug LB-5: idempotent supervisor check prevents duplicate iroh supervisors.
            state.ensure_iroh_supervisors_running().await;
            state.drain_notify.notify_waiters();
        }

        let active_turns = state.active_drivers_count().await;
        let running_tasks = state.running_tasks_count().await;
        let snap = {
            let mut inner = self.inner.lock().unwrap_or_else(|p| p.into_inner());
            inner.active_turns = active_turns;
            inner.running_tasks = running_tasks;
            self.publish_snapshot_locked(&inner);
            inner.to_snapshot()
        };
        Ok((snap, did_cancel))
    }

    /// Invoked by `SIGTERM`/`SIGINT` (`server.rs`) BEFORE aborting `client_tasks` or running
    /// `DaemonState::shutdown()` (`#7 §4.1 #3`, `F2-C7`, `INT-F2-06`):
    ///
    /// - If a drain is already in-flight (Phase 0/1/2/3), awaits its owned `task_slot` handle to
    ///   completion.
    /// - If a Phase-3 drain already completed while draining, returns its snapshot WITHOUT
    ///   overwriting `drain_revive.json`.
    /// - Otherwise runs a bounded `EvictStuckThenInterruptActive` drain on `task_slot` through
    ///   Phase 3.
    pub async fn begin_or_await_for_shutdown(
        self: &Arc<Self>,
        state: Arc<DaemonState>,
        policy: DrainPolicy,
        shutdown_drain_budget_ms: u64,
    ) -> DrainSnapshot {
        // Hold `task_slot` across shutdown drain coordination (`MF-2`) so no concurrent RPC
        // `start_or_attach` can race between Step 1, Step 2, and Step 3.
        let mut slot = self.task_slot.lock().await;

        // 1. If a drain task is currently owned in `task_slot`, await it cleanly first!
        //    - If it is `EvictStuckThenInterruptActive` OR already in Phase 2/3, ALWAYS await
        //      it through Phase 3 completion (NEVER abort active salvage/reap!).
        //    - If it is a `StrictWait` still in Phase 0/1, await up to `shutdown_drain_budget_ms`
        //      before upgrading cleanly into bounded Phase 2+3 shutdown drain.
        if let Some(mut handle) = slot.take() {
            let (is_strict_wait, past_p2) = {
                let inner = self.inner.lock().unwrap_or_else(|p| p.into_inner());
                (
                    inner.policy == Some(DrainPolicy::StrictWait),
                    inner.phase >= DrainPhase::Phase2InterruptAndSalvage,
                )
            };
            if is_strict_wait && !past_p2 {
                if tokio::time::timeout(
                    Duration::from_millis(shutdown_drain_budget_ms),
                    &mut handle,
                )
                .await
                .is_err()
                {
                    handle.abort();
                    let _ = handle.await;
                }
            } else {
                let _ = handle.await;
            }
        }

        // 2. Check whether Phase 3 already completed while still draining (`MF-1`):
        //    NEVER overwrite an already-persisted Phase-3 `drain_revive.json` or wipe
        //    `phase2_revives`/`salvage_refs` even if a D-state/straggler survivor left
        //    `active_turns > 0` or `running_tasks > 0`.
        {
            let inner = self.inner.lock().unwrap_or_else(|p| p.into_inner());
            if inner.phase == DrainPhase::Complete
                && inner.phase3_manifest_written
                && state.is_draining()
            {
                return inner.to_snapshot();
            }
        }

        // 3. Otherwise start a shutdown drain on `task_slot` and await Phase 3 completion.
        let was_already_draining = state.is_draining();
        let drain_id = {
            let mut inner = self.inner.lock().unwrap_or_else(|p| p.into_inner());
            let id = inner.next_drain_id;
            inner.next_drain_id = inner.next_drain_id.saturating_add(1);
            inner.drain_id = id;
            inner.phase = DrainPhase::Phase0Quiesce;
            inner.policy = Some(policy);
            inner.entered_point_of_no_return = false;
            inner.phase3_manifest_written = false;
            inner.timed_out = false;
            inner.revive_count = 0;
            inner.salvage_refs.clear();
            inner.phase2_revives.clear();
            inner.evicted_sessions.clear();
            state.draining.store(true, Ordering::SeqCst);
            self.publish_snapshot_locked(&inner);
            id
        };

        let controller = Arc::clone(self);
        let state_for_task = Arc::clone(&state);
        let handle = tokio::spawn(async move {
            controller
                .run_drain_task(
                    state_for_task,
                    drain_id,
                    policy,
                    shutdown_drain_budget_ms,
                    !was_already_draining,
                )
                .await
        });
        handle.await.unwrap_or_else(|_| self.snapshot())
    }

    /// Execute the single-flight drain state machine (`Phase0 -> Phase1 -> [Phase2] -> Phase3`).
    async fn run_drain_task(
        self: Arc<Self>,
        state: Arc<DaemonState>,
        drain_id: u64,
        policy: DrainPolicy,
        timeout_ms: u64,
        skip_empty_manifest_on_idle_shutdown: bool,
    ) -> DrainSnapshot {
        // ---------------------------------------------------------------------
        // Phase 0: Quiesce — wake transient retry backoff sleepers (`LB-4`).
        // ---------------------------------------------------------------------
        state.drain_notify.notify_waiters();

        {
            let mut inner = self.inner.lock().unwrap_or_else(|p| p.into_inner());
            if inner.drain_id != drain_id || inner.phase == DrainPhase::Cancelled {
                return inner.to_snapshot();
            }
            inner.phase = DrainPhase::Phase1Cooperative;
            self.publish_snapshot_locked(&inner);
        }

        // ---------------------------------------------------------------------
        // Phase 1: Cooperative grace (with early eviction of `ConfirmedWedged`
        // sessions under `DrainPolicy::EvictStuckThenInterruptActive`).
        // ---------------------------------------------------------------------
        let deadline = tokio::time::Instant::now() + Duration::from_millis(timeout_ms);
        let mut timed_out = false;
        let mut early_evicted: BTreeSet<SessionId> = BTreeSet::new();

        loop {
            let notified = state.drain_notify.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();

            if self.is_cancelled_for(drain_id) || !state.is_draining() {
                return self.snapshot();
            }

            if policy == DrainPolicy::EvictStuckThenInterruptActive {
                self.evict_confirmed_wedged_sessions_early(&state, drain_id, &mut early_evicted)
                    .await;
            }

            let active_turns = state.active_drivers_count().await;
            let running_tasks = state.running_tasks_count().await;
            {
                let mut inner = self.inner.lock().unwrap_or_else(|p| p.into_inner());
                if inner.drain_id != drain_id || inner.phase == DrainPhase::Cancelled {
                    return inner.to_snapshot();
                }
                inner.active_turns = active_turns;
                inner.running_tasks = running_tasks;
                self.publish_snapshot_locked(&inner);
            }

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

        if self.is_cancelled_for(drain_id) || !state.is_draining() {
            return self.snapshot();
        }

        // ---------------------------------------------------------------------
        // StrictWait path: never enters Phase 2 (no turns interrupted/salvaged).
        // ---------------------------------------------------------------------
        if policy == DrainPolicy::StrictWait {
            let active_turns = state.active_drivers_count().await;
            let running_tasks = state.running_tasks_count().await;
            let entries = state.collect_drain_revive_entries_for_drain(drain_id).await;
            let revive_count = entries.len();
            // Re-check cancellation immediately before persisting `drain_revive.json` (`MF-2`).
            if self.is_cancelled_for(drain_id) || !state.is_draining() {
                return self.snapshot();
            }
            if let Err(err) = state
                .write_drain_revive_manifest_async(entries.clone())
                .await
            {
                warn!("failed to persist StrictWait drain revive manifest: {err}");
            }
            let mut inner = self.inner.lock().unwrap_or_else(|p| p.into_inner());
            if inner.drain_id != drain_id || inner.phase == DrainPhase::Cancelled {
                return inner.to_snapshot();
            }
            inner.active_turns = active_turns;
            inner.running_tasks = running_tasks;
            inner.revive_count = revive_count;
            inner.timed_out = timed_out;
            inner.phase = DrainPhase::Complete;
            self.publish_snapshot_locked(&inner);
            return inner.to_snapshot();
        }

        // ---------------------------------------------------------------------
        // Phase 2: Interrupt & non-mutating [D35] salvage (POINT OF NO RETURN).
        // ---------------------------------------------------------------------
        {
            let mut inner = self.inner.lock().unwrap_or_else(|p| p.into_inner());
            if inner.drain_id != drain_id || inner.phase == DrainPhase::Cancelled {
                return inner.to_snapshot();
            }
            inner.phase = DrainPhase::Phase2InterruptAndSalvage;
            inner.entered_point_of_no_return = true;
            self.publish_snapshot_locked(&inner);
        }
        self.phase2_entered_notify.notify_waiters();

        // Optional deterministic test hold (None in production).
        let hold_opt = self
            .phase2_test_hold
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .take();
        if let Some(release_notify) = hold_opt {
            release_notify.notified().await;
        }

        self.interrupt_and_salvage_remaining_active(&state, drain_id, &early_evicted)
            .await;

        // ---------------------------------------------------------------------
        // Phase 3: Atomic manifest persistence (v2, 0600 + fsync + rename)
        // and process-group reaping.
        // ---------------------------------------------------------------------
        {
            let mut inner = self.inner.lock().unwrap_or_else(|p| p.into_inner());
            inner.phase = DrainPhase::Phase3ManifestAndReap;
            self.publish_snapshot_locked(&inner);
        }

        let entries = state.collect_drain_revive_entries_for_drain(drain_id).await;
        let revive_count = entries.len();
        let should_write_manifest = !(skip_empty_manifest_on_idle_shutdown && entries.is_empty());
        if should_write_manifest
            && let Err(err) = state
                .write_drain_revive_manifest_async(entries.clone())
                .await
        {
            warn!("failed to persist Phase-3 drain revive manifest: {err}");
        }

        if let Some(os_runner) = &state.os_process {
            os_runner.terminate_all_active_tasks_on_shutdown().await;
        }

        let active_turns = state.active_drivers_count().await;
        let running_tasks = state.running_tasks_count().await;
        let mut inner = self.inner.lock().unwrap_or_else(|p| p.into_inner());
        inner.active_turns = active_turns;
        inner.running_tasks = running_tasks;
        inner.revive_count = revive_count;
        inner.timed_out = timed_out && (active_turns > 0 || running_tasks > 0);
        inner.phase3_manifest_written = should_write_manifest;
        inner.last_phase3_entries = entries;
        inner.phase = DrainPhase::Complete;
        self.publish_snapshot_locked(&inner);
        inner.to_snapshot()
    }

    fn is_cancelled_for(&self, drain_id: u64) -> bool {
        let inner = self.inner.lock().unwrap_or_else(|p| p.into_inner());
        inner.drain_id != drain_id || inner.phase == DrainPhase::Cancelled
    }

    /// Under `EvictStuckThenInterruptActive`, Phase 1 checks `OsProcessRunner::snapshot_health`
    /// and evicts `ConfirmedWedged` sessions early with immutable forensics + non-mutating `[D35]`
    /// salvage while letting healthy active workers finish cooperatively.
    async fn evict_confirmed_wedged_sessions_early(
        &self,
        state: &Arc<DaemonState>,
        drain_id: u64,
        already_evicted: &mut BTreeSet<SessionId>,
    ) {
        let Some(os_runner) = state.os_process.as_ref() else {
            return;
        };

        let candidate_sessions = state.active_or_task_sessions().await;
        for (sid, record_opt) in candidate_sessions {
            if already_evicted.contains(&sid) {
                continue;
            }
            let Some(health) = os_runner.snapshot_health(&sid) else {
                continue;
            };
            if health.tier != LivenessTier::ConfirmedWedged {
                continue;
            }

            already_evicted.insert(sid.clone());

            // 1. Capture non-mutating [D35] salvage ref BEFORE evicting subprocesses.
            let salvage_ref = state.salvage_session_workspace_non_mutating(&sid).await;
            if let Some(ref sref) = salvage_ref {
                self.record_salvage_ref(&sid, sref.clone());
            }

            // 2. Signal drain interrupt on the session's control handle BEFORE evicting OS tasks
            //    so `AgentLoop` sees `is_drain == true` and writes ZERO `EntryKind::Cancelled`!
            if let Some(ref record) = record_opt {
                record.control().request_drain_interrupt();
                record.cancel_notify.notify_waiters();
            }

            // 3. Evict wedged subprocesses via Slice 2A's `evict_task_for_drain` (captures
            //    Stage-3 `ForensicBundle` + runs Stage-5 graduated teardown).
            match os_runner
                .evict_task_for_drain(&sid, EARLY_EVICT_GRACE_MS)
                .await
            {
                Ok(outcome) => {
                    let forensic_summary = outcome
                        .forensic
                        .as_ref()
                        .map(|f| format!("bundle_id={}", f.bundle_id))
                        .unwrap_or_else(|| "no_forensic".to_owned());
                    self.record_eviction(DrainEvictionSummary {
                        session_id: sid.clone(),
                        task_id: outcome.task_id.clone(),
                        evicted: outcome.evicted,
                        teardown_outcome: outcome.teardown_outcome.clone(),
                        forensic: outcome.forensic.clone(),
                        salvage_ref: salvage_ref.clone(),
                        d_state_survivor_pids: outcome.d_state_survivor_pids.clone(),
                    });
                    // Record `DrainResumed` so post-restart recovery receives forensics + salvage.
                    let mut inner = self.inner.lock().unwrap_or_else(|p| p.into_inner());
                    let revive_op_id = format!("revive:{drain_id}:{sid}:wedged_evict");
                    let summary = match &salvage_ref {
                        Some(sref) => format!(
                            "Wedged subprocess evicted early during daemon drain ({forensic_summary}, outcome={}); non-mutating [D35] salvage captured at '{sref}'. Inspect workspace state before continuing.",
                            outcome.teardown_outcome
                        ),
                        None => format!(
                            "Wedged subprocess evicted early during daemon drain ({forensic_summary}, outcome={}). Inspect workspace state before continuing.",
                            outcome.teardown_outcome
                        ),
                    };
                    let list = inner.phase2_revives.entry(sid.clone()).or_default();
                    if !list
                        .iter()
                        .any(|w| matches!(w, DrainReviveWork::DrainResumed { .. }))
                    {
                        list.push(DrainReviveWork::DrainResumed {
                            revive_op_id,
                            phase: DrainInterruptPhase::MidToolInterrupted,
                            salvage_ref,
                            summary,
                        });
                    }
                }
                Err(err) => {
                    warn!("Phase-1 early wedged eviction failed for session '{sid}': {err}");
                }
            }
        }
    }

    /// Phase 2: Capture non-mutating `[D35]` salvage refs, interrupt remaining active turns without
    /// writing `EntryKind::Cancelled`, evict remaining active subprocesses, and await clean driver
    /// exit within a bounded window.
    async fn interrupt_and_salvage_remaining_active(
        &self,
        state: &Arc<DaemonState>,
        drain_id: u64,
        already_evicted: &BTreeSet<SessionId>,
    ) {
        let remaining = state.active_or_task_sessions().await;
        if remaining.is_empty() {
            return;
        }

        let mut had_running_task: BTreeSet<SessionId> = BTreeSet::new();

        for (sid, record_opt) in &remaining {
            let has_task = state.has_running_tasks_for_session(sid);
            if has_task {
                had_running_task.insert(sid.clone());
            }

            // 1. Non-mutating [D35] salvage ref for any dirty workspace.
            let salvage_ref = if let Some(existing) = self
                .inner
                .lock()
                .unwrap_or_else(|p| p.into_inner())
                .salvage_refs
                .get(sid)
                .cloned()
            {
                Some(existing)
            } else {
                let sref = state.salvage_session_workspace_non_mutating(sid).await;
                if let Some(ref s) = sref {
                    self.record_salvage_ref(sid, s.clone());
                }
                sref
            };

            // 2. Request drain interrupt BEFORE killing OS tasks so `AgentLoop` classifies
            //    `PurePreTool | CommittedPrevToolOnly | MidToolInterrupted` with ZERO
            //    `EntryKind::Cancelled` written to `session.jsonl` (`F2-C8` Trace D)!
            if let Some(record) = record_opt {
                record.control().request_drain_interrupt();
                record.cancel_notify.notify_waiters();
            }

            // 3. Evict active foreground/background OS tasks (if not already evicted in Phase 1).
            if !already_evicted.contains(sid) {
                if let Some(os_runner) = &state.os_process {
                    if let Ok(outcome) = os_runner
                        .evict_task_for_drain(sid, PHASE2_EVICT_GRACE_MS)
                        .await
                        && outcome.evicted
                    {
                        had_running_task.insert(sid.clone());
                        self.record_eviction(DrainEvictionSummary {
                            session_id: sid.clone(),
                            task_id: outcome.task_id,
                            evicted: outcome.evicted,
                            teardown_outcome: outcome.teardown_outcome,
                            forensic: outcome.forensic,
                            salvage_ref: salvage_ref.clone(),
                            d_state_survivor_pids: outcome.d_state_survivor_pids,
                        });
                    }
                } else {
                    let _ = state.cancel_session_foreground(sid).await;
                }
            }
        }

        // 4. Wait bounded window for interrupted drivers to finish exiting so `driver.rs`
        //    commits `RunExistingHead { expected_head_id }` or `record_mid_tool_interrupt`.
        let wait_deadline =
            tokio::time::Instant::now() + Duration::from_millis(PHASE2_INTERRUPT_WAIT_MS);
        loop {
            let notified = state.drain_notify.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();

            if state.active_drivers_count().await == 0 {
                break;
            }
            let now = tokio::time::Instant::now();
            if now >= wait_deadline {
                break;
            }
            let slice = Duration::from_millis(25).min(wait_deadline.saturating_duration_since(now));
            tokio::select! {
                _ = &mut notified => {}
                _ = tokio::time::sleep(slice) => {}
            }
        }

        // 5. Any session whose background task was evicted in Phase 2 without an active turn
        //    calling `record_mid_tool_interrupt` still receives a `DrainResumed` notice carrying
        //    its `[D35]` salvage ref.
        for sid in had_running_task {
            let has_inbox_or_phase2 = {
                let inner = self.inner.lock().unwrap_or_else(|p| p.into_inner());
                inner.phase2_revives.contains_key(&sid)
            };
            if !has_inbox_or_phase2 {
                let salvage_ref = self
                    .inner
                    .lock()
                    .unwrap_or_else(|p| p.into_inner())
                    .salvage_refs
                    .get(&sid)
                    .cloned();
                let mut inner = self.inner.lock().unwrap_or_else(|p| p.into_inner());
                let revive_op_id = format!("revive:{drain_id}:{sid}:drain_resumed");
                let summary = match &salvage_ref {
                    Some(sref) => format!(
                        "Active task interrupted during graceful daemon drain (drain_id={drain_id}); non-mutating [D35] salvage captured at '{sref}'."
                    ),
                    None => format!(
                        "Active task interrupted during graceful daemon drain (drain_id={drain_id})."
                    ),
                };
                inner
                    .phase2_revives
                    .entry(sid)
                    .or_default()
                    .push(DrainReviveWork::DrainResumed {
                        revive_op_id,
                        phase: DrainInterruptPhase::MidToolInterrupted,
                        salvage_ref,
                        summary,
                    });
            }
        }
    }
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
        let projects_count = self
            .project_store
            .lock()
            .await
            .list()
            .await
            .map(|projects| projects.len())
            .unwrap_or(0);
        let all_tasks = self.list_all_tasks(None).await;
        let tasks_count = all_tasks.len();
        let running_tasks = self.running_tasks_count().await;
        let active_turns = self.active_drivers_count().await;
        let schedules_count = self.scheduler.lock().await.list(None).len();
        let drain_snap = self.drain.snapshot();
        let runtime = self.provider_runtime_snapshot();
        let default_provider = crate::provider::provider_for_model(&runtime.default_model.model);
        let env_path = crate::env_file::daemon_env_path(&self.config.home_dir);
        Ok(json!({
            "pid": std::process::id(),
            "home_dir": self.config.home_dir.to_string_lossy(),
            "socket_path": self.config.socket_path.to_string_lossy(),
            "sessions_count": sessions_count,
            "swarms_count": swarms_count,
            "projects_count": projects_count,
            "tasks_count": tasks_count,
            "schedules_count": schedules_count,
            "latest_seq": self.events.latest_seq(),
            "default_model": runtime.default_model,
            "default_model_name": runtime.default_model.model,
            "default_provider": default_provider.as_str(),
            "model_configured": runtime.model_auth_error.is_none(),
            "model_auth_error": runtime.model_auth_error,
            "providers": {
                "gemini": {
                    "configured": runtime.gemini_configured,
                    "error": runtime.gemini_error,
                },
                "openai": {
                    "configured": runtime.openai_configured,
                    "error": runtime.openai_error,
                },
            },
            "env_file_path": env_path.to_string_lossy(),
            "env_file_loaded": runtime.env_file_loaded,
            "draining": self.is_draining(),
            "drain_id": drain_snap.drain_id,
            "drain_phase": drain_snap.phase,
            "drain_policy": drain_snap.policy,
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

    /// Hot-reload `<home_dir>/daemon.env`, rebuild native Gemini/OpenAI provider clients, and
    /// update effective `default_model` & readiness atomically without restarting the daemon.
    ///
    /// Rejects non-object or unknown params fail-closed, and leaves the previous working runtime
    /// untouched if `daemon.env` fails permission or syntax validation.
    pub(super) async fn rpc_daemon_reload_config(&self, params: Value) -> Result<Value, RpcError> {
        match params {
            Value::Null => {}
            Value::Object(ref map) if map.is_empty() => {}
            Value::Object(map) => {
                let keys: Vec<String> = map.keys().cloned().collect();
                return Err(RpcError::new(
                    RpcError::INVALID_PARAMS,
                    format!(
                        "daemon.reload_config accepts no parameters; unexpected field(s): {}",
                        keys.join(", ")
                    ),
                ));
            }
            _ => {
                return Err(RpcError::new(
                    RpcError::INVALID_PARAMS,
                    "daemon.reload_config params must be an empty JSON object or null",
                ));
            }
        }

        let snap = self
            .reload_provider_runtime()
            .map_err(|err| RpcError::new(error_codes::INVALID_STATE, err))?;
        let env_path = crate::env_file::daemon_env_path(&self.config.home_dir);
        let default_provider = crate::provider::provider_for_model(&snap.default_model.model);
        Ok(json!({
            "reloaded": true,
            "env_file": env_path.to_string_lossy(),
            "env_file_loaded": snap.env_file_loaded,
            "default_model": snap.default_model.model,
            "default_provider": default_provider.as_str(),
            "model_configured": snap.model_auth_error.is_none(),
            "model_auth_error": snap.model_auth_error,
            "providers": {
                "gemini": {
                    "configured": snap.gemini_configured,
                    "error": snap.gemini_error,
                },
                "openai": {
                    "configured": snap.openai_configured,
                    "error": snap.openai_error,
                },
            },
        }))
    }

    /// Strictly local-Unix-only RPC (`daemon.configure_provider`) to safely merge provider API
    /// credentials and/or default model into `<home_dir>/daemon.env` (atomic mode `0600`,
    /// `O_NOFOLLOW`, fail-closed on symlinks or bad permissions) and hot-reload provider runtime.
    ///
    /// Security invariants (`PR-08`):
    /// - Reachable ONLY via `try_dispatch_local_s2b_rpc` (`RpcCallerContext::LocalUnix`).
    /// - Never registered in `DaemonRpcMethod`, remote mesh, or `ReadOnlyProxyMethod`.
    /// - Zero secret values are ever echoed in responses, errors, or logs.
    pub(super) async fn rpc_daemon_configure_provider(
        &self,
        params: Value,
    ) -> Result<Value, RpcError> {
        const MAX_PROVIDER_FIELD_BYTES: usize = 4 * 1024;
        let Some(map) = params.as_object() else {
            return Err(RpcError::new(
                RpcError::INVALID_PARAMS,
                "daemon.configure_provider params must be a JSON object",
            ));
        };

        for key in map.keys() {
            if !matches!(
                key.as_str(),
                "gemini_api_key" | "openai_api_key" | "default_model"
            ) {
                return Err(RpcError::new(
                    RpcError::INVALID_PARAMS,
                    format!("daemon.configure_provider unexpected field '{key}'"),
                ));
            }
        }

        let extract_field = |field_name: &str| -> Result<Option<String>, RpcError> {
            match map.get(field_name) {
                None | Some(Value::Null) => Ok(None),
                Some(Value::String(raw)) => {
                    if raw.len() > MAX_PROVIDER_FIELD_BYTES {
                        return Err(RpcError::new(
                            RpcError::INVALID_PARAMS,
                            format!(
                                "daemon.configure_provider field '{field_name}' exceeds {MAX_PROVIDER_FIELD_BYTES} bytes"
                            ),
                        ));
                    }
                    if raw.bytes().any(|b| b < 0x20 || b == 0x7f) {
                        return Err(RpcError::new(
                            RpcError::INVALID_PARAMS,
                            format!(
                                "daemon.configure_provider field '{field_name}' must not contain control characters or newlines"
                            ),
                        ));
                    }
                    let trimmed = raw.trim();
                    if trimmed.is_empty() {
                        Ok(None)
                    } else {
                        Ok(Some(trimmed.to_owned()))
                    }
                }
                Some(_) => Err(RpcError::new(
                    RpcError::INVALID_PARAMS,
                    format!(
                        "daemon.configure_provider field '{field_name}' must be a string or null"
                    ),
                )),
            }
        };

        let gemini_api_key = extract_field("gemini_api_key")?;
        let openai_api_key = extract_field("openai_api_key")?;
        let default_model = extract_field("default_model")?;

        if gemini_api_key.is_none() && openai_api_key.is_none() && default_model.is_none() {
            return Err(RpcError::new(
                RpcError::INVALID_PARAMS,
                "daemon.configure_provider requires at least one non-empty field (gemini_api_key, openai_api_key, or default_model)",
            ));
        }

        let env_path = crate::env_file::daemon_env_path(&self.config.home_dir);
        let existing = crate::env_file::load_daemon_env_file(&env_path)
            .map_err(|err| RpcError::new(error_codes::INVALID_STATE, err))?;
        let mut entries = existing.unwrap_or_default();

        if let Some(key) = gemini_api_key {
            entries.insert("GEMINI_API_KEY".to_owned(), key);
        }
        if let Some(key) = openai_api_key {
            entries.insert("OPENAI_API_KEY".to_owned(), key);
        }
        if let Some(model) = default_model {
            entries.insert("EPSILON_DEFAULT_MODEL".to_owned(), model);
        }

        crate::env_file::write_daemon_env_file_atomic(&env_path, &entries)
            .map_err(|err| RpcError::new(error_codes::INVALID_STATE, err))?;

        let snap = self
            .reload_provider_runtime()
            .map_err(|err| RpcError::new(error_codes::INVALID_STATE, err))?;
        let default_provider = crate::provider::provider_for_model(&snap.default_model.model);
        Ok(json!({
            "reloaded": true,
            "env_file": env_path.to_string_lossy(),
            "env_file_loaded": snap.env_file_loaded,
            "default_model": snap.default_model.model,
            "default_provider": default_provider.as_str(),
            "model_configured": snap.model_auth_error.is_none(),
            "model_auth_error": snap.model_auth_error,
            "providers": {
                "gemini": {
                    "configured": snap.gemini_configured,
                    "error": snap.gemini_error,
                },
                "openai": {
                    "configured": snap.openai_configured,
                    "error": snap.openai_error,
                },
            },
        }))
    }

    pub(super) async fn rpc_daemon_drain(
        self: &Arc<Self>,
        params: Value,
    ) -> Result<Value, RpcError> {
        let params: DaemonDrainParams = parse_optional_params(params)?;
        if params.cancel_drain == Some(true) {
            let (snap, cancelled) = self.drain.cancel_drain(self, params.drain_id).await?;
            return Ok(json!({
                "drain_id": snap.drain_id,
                "phase": snap.phase,
                "policy": snap.policy,
                "drained": false,
                "timed_out": false,
                "cancelled": cancelled,
                "draining": self.is_draining(),
                "active_turns": snap.active_turns,
                "running_tasks": snap.running_tasks,
                "revive_count": 0,
            }));
        }

        let policy = params.policy.unwrap_or(DrainPolicy::StrictWait);
        let timeout_ms = params.timeout_ms.unwrap_or(DEFAULT_DRAIN_TIMEOUT_MS);
        let attach_wait = params.attach_wait.unwrap_or(false);

        let snap = self
            .drain
            .start_or_attach(Arc::clone(self), policy, timeout_ms, attach_wait)
            .await?;

        if snap.phase == DrainPhase::Cancelled {
            return Ok(json!({
                "drain_id": snap.drain_id,
                "phase": snap.phase,
                "policy": snap.policy,
                "drained": false,
                "timed_out": false,
                "cancelled": true,
                "draining": self.is_draining(),
                "active_turns": snap.active_turns,
                "running_tasks": snap.running_tasks,
                "revive_count": 0,
            }));
        }

        let drained = !snap.timed_out && snap.active_turns == 0 && snap.running_tasks == 0;
        Ok(json!({
            "drain_id": snap.drain_id,
            "phase": snap.phase,
            "policy": snap.policy,
            "drained": drained,
            "timed_out": snap.timed_out,
            "cancelled": false,
            "draining": self.is_draining(),
            "active_turns": snap.active_turns,
            "running_tasks": snap.running_tasks,
            "revive_count": snap.revive_count,
        }))
    }

    /// Count sessions with an active session driver (`dispatch.running`, `dispatch.in_turn`,
    /// or post-loop teardown still executing).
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

    /// Return all sessions that currently have an active driver OR a running OS/background task.
    pub(super) async fn active_or_task_sessions(
        &self,
    ) -> Vec<(SessionId, Option<Arc<SessionRecord>>)> {
        let mut by_sid: BTreeMap<SessionId, Option<Arc<SessionRecord>>> = BTreeMap::new();
        let records: Vec<Arc<SessionRecord>> =
            self.sessions.lock().await.values().cloned().collect();
        for rec in records {
            let is_active = {
                let dispatch = rec
                    .dispatch
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner());
                dispatch.running || dispatch.in_turn || dispatch.active_drivers > 0
            };
            if is_active || self.has_running_tasks_for_session(&rec.session_id) {
                by_sid.insert(rec.session_id.clone(), Some(rec));
            }
        }
        for task in self.list_all_tasks(None).await {
            if task.state == TaskState::Running {
                by_sid.entry(task.session_id).or_insert(None);
            }
        }
        by_sid.into_iter().collect()
    }

    /// Capture a non-mutating `[D35]` salvage snapshot for `session_id` if its workspace is dirty
    /// (isolated worktree, fork, or git repo). Never modifies the working tree or index.
    pub(super) async fn salvage_session_workspace_non_mutating(
        &self,
        session_id: &SessionId,
    ) -> Option<String> {
        let record = self.sessions.lock().await.get(session_id).cloned()?;
        let (handle, extra_refs) =
            if let (Some(swarm_id), Some(member_name)) = (&record.swarm_id, &record.agent_name) {
                let swarm_arc = self.swarms.lock().await.get(swarm_id).cloned()?;
                let swarm = swarm_arc.lock().await;
                let member = swarm.member(member_name)?;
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
                let extra = swarm.parent_merged_refs(member_name);
                (handle, extra)
            } else {
                let summary = record.summary();
                (
                    WorkspaceHandle {
                        name: sanitize_salvage_name(session_id.as_str()),
                        path: summary.workspace_path,
                        branch: None,
                        mode: WorkspaceMode::Inherit,
                        backend: self.workspace.name().to_owned(),
                    },
                    Vec::new(),
                )
            };

        let dirty = self
            .workspace
            .is_dirty_with_merged_refs(&handle, &extra_refs)
            .await
            .ok()?;
        if !dirty.has_uncommitted_work() {
            return None;
        }
        match self.workspace.salvage(&handle).await {
            Ok(report) => report
                .patch_path
                .or_else(|| report.preserved_files.first().cloned())
                .or_else(|| Some(format!("salvaged:{}", handle.name))),
            Err(err) => {
                warn!(
                    "non-mutating [D35] drain salvage skipped for session '{}': {err}",
                    session_id
                );
                None
            }
        }
    }

    pub(super) async fn running_tasks_count(&self) -> usize {
        if let Some(os_runner) = &self.os_process {
            let mut count = os_runner.running_or_pending_tasks_count();
            for runner in self.bound_sandbox_runners() {
                count += runner
                    .list_tasks(None)
                    .await
                    .into_iter()
                    .filter(|t| t.state == TaskState::Running)
                    .count();
            }
            return count;
        }
        self.list_all_tasks(None)
            .await
            .into_iter()
            .filter(|t| t.state == TaskState::Running)
            .count()
    }

    fn has_running_sandbox_tasks_for_session(&self, session_id: &SessionId) -> bool {
        matches!(
            self.session_sandbox_entry(session_id),
            Some(crate::compute_rpc::SessionSandboxEntry::Bound(binding))
                if binding.runner.has_running_tasks_sync(Some(session_id))
        )
    }

    pub fn has_running_tasks_for_session(&self, session_id: &SessionId) -> bool {
        if self.has_running_sandbox_tasks_for_session(session_id) {
            return true;
        }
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

    /// Peek valid session IDs from `<home_dir>/drain_revive.json` BEFORE
    /// `reload_persisted_swarms()` so persisted `Working` members scheduled for drain revival are
    /// NOT falsely faulted with `RuntimeDaemonCrash` (`#7 §4.2 #1`).
    pub(super) async fn peek_reviving_session_ids(&self) -> BTreeSet<SessionId> {
        let revive_path = self.drain_revive_path();
        let Ok(raw) = tokio::fs::read_to_string(&revive_path).await else {
            return BTreeSet::new();
        };
        let Ok(manifest) = serde_json::from_str::<DrainReviveManifest>(&raw) else {
            return BTreeSet::new();
        };
        if manifest.version != DRAIN_REVIVE_SCHEMA_VERSION_V1
            && manifest.version != DRAIN_REVIVE_SCHEMA_VERSION
        {
            return BTreeSet::new();
        }
        manifest
            .entries
            .into_iter()
            .filter(|e| validate_id_slug("session_id", e.session_id.as_str()).is_ok())
            .map(|e| e.session_id)
            .collect()
    }

    pub(super) async fn collect_drain_revive_entries(&self) -> Vec<DrainReviveEntry> {
        let drain_id = self.drain.snapshot().drain_id;
        self.collect_drain_revive_entries_for_drain(drain_id).await
    }

    pub(super) async fn collect_drain_revive_entries_for_drain(
        &self,
        drain_id: u64,
    ) -> Vec<DrainReviveEntry> {
        let phase2_map: BTreeMap<SessionId, Vec<DrainReviveWork>> = self
            .drain
            .inner
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .phase2_revives
            .clone();

        let records: Vec<Arc<SessionRecord>> =
            self.sessions.lock().await.values().cloned().collect();
        let mut entries = Vec::new();
        let mut seen_sessions: BTreeSet<SessionId> = BTreeSet::new();

        for record in records {
            if self.is_session_killed(&record.session_id) {
                continue;
            }
            if self
                .session_disposition(&record.session_id)
                .as_ref()
                .is_some_and(AgentDisposition::is_terminal)
            {
                continue;
            }

            let session_head = record.snapshot_head_id();
            let (queued_prompts, mut pending_work) = {
                let dispatch = record
                    .dispatch
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner());
                if dispatch.killed {
                    continue;
                }
                let mut prompts = Vec::new();
                let mut work_items = Vec::new();
                let mut idx: usize = 0;

                if let Some(p2_items) = phase2_map.get(&record.session_id) {
                    for p2 in p2_items {
                        if let DrainReviveWork::DrainResumed { summary, .. } = p2 {
                            prompts.push(summary.clone());
                        }
                        work_items.push(p2.clone());
                    }
                }

                for item in &dispatch.inbox {
                    let op_seq = idx;
                    idx = idx.saturating_add(1);
                    match item {
                        PendingSessionWork::Prompt {
                            text,
                            mode,
                            expected_epoch,
                            idempotency_key,
                            ..
                        } => {
                            prompts.push(text.clone());
                            let revive_op_id = match idempotency_key {
                                Some(existing_key) => existing_key.clone(),
                                None => {
                                    let boot_id = self
                                        .drain
                                        .prompt_boot_id
                                        .get_or_init(|| self.rng.next_id("boot"));
                                    format!(
                                        "revive:{drain_id}-{boot_id}:{}:prompt:{op_seq}",
                                        record.session_id
                                    )
                                }
                            };
                            work_items.push(DrainReviveWork::Prompt {
                                revive_op_id,
                                text: text.clone(),
                                mode: *mode,
                                expected_epoch: *expected_epoch,
                            });
                        }
                        PendingSessionWork::Notice {
                            notice,
                            idempotency_key,
                            ..
                        } => {
                            prompts.push(notice.body.clone());
                            let revive_op_id = match idempotency_key {
                                Some(existing_key) => existing_key.clone(),
                                None => format!(
                                    "revive:{drain_id}:{}:notice:{op_seq}",
                                    record.session_id
                                ),
                            };
                            work_items.push(DrainReviveWork::Notice {
                                revive_op_id,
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
                            idempotency_key,
                        } => {
                            let notice = build_swarm_mention_notice(
                                swarm_id,
                                from,
                                *board_seq,
                                unread_messages,
                                1,
                            );
                            prompts.push(notice.body);
                            let revive_op_id = match idempotency_key {
                                Some(existing_key) => existing_key.clone(),
                                None => format!(
                                    "revive:{drain_id}:{}:mention:{swarm_id}:{board_seq}:{op_seq}",
                                    record.session_id
                                ),
                            };
                            work_items.push(DrainReviveWork::SwarmMention {
                                revive_op_id,
                                swarm_id: swarm_id.clone(),
                                from: from.clone(),
                                board_seq: *board_seq,
                                unread_messages: unread_messages.clone(),
                            });
                        }
                        PendingSessionWork::TaskCompleted {
                            task,
                            idempotency_key,
                        } => {
                            prompts.push(format!("task:{}", task.id));
                            let revive_op_id = match idempotency_key {
                                Some(existing_key) => existing_key.clone(),
                                None => format!(
                                    "revive:{drain_id}:{}:task:{}:{op_seq}",
                                    record.session_id, task.id
                                ),
                            };
                            work_items.push(DrainReviveWork::TaskCompleted {
                                revive_op_id,
                                task: task.clone(),
                            });
                        }
                        PendingSessionWork::TaskCompletedBatch(tasks) => {
                            for (sub_idx, task) in tasks.iter().enumerate() {
                                prompts.push(format!("task:{}", task.id));
                                work_items.push(DrainReviveWork::TaskCompleted {
                                    revive_op_id: format!(
                                        "revive:{drain_id}:{}:task:{}:{op_seq}:{sub_idx}",
                                        record.session_id, task.id
                                    ),
                                    task: task.clone(),
                                });
                            }
                        }
                        PendingSessionWork::Compact {
                            summary,
                            keep_recent,
                            focus,
                        } => {
                            work_items.push(DrainReviveWork::Compact {
                                revive_op_id: format!(
                                    "revive:{drain_id}:{}:compact:{op_seq}",
                                    record.session_id
                                ),
                                summary: summary.clone(),
                                keep_recent: *keep_recent,
                                focus: focus.clone(),
                            });
                        }
                        PendingSessionWork::RunExistingHead { expected_head_id } => {
                            let head = expected_head_id.clone().or_else(|| session_head.clone());
                            let head_tag = head
                                .as_ref()
                                .map(|id| id.as_str().to_owned())
                                .unwrap_or_else(|| "none".to_owned());
                            work_items.push(DrainReviveWork::RunExistingHead {
                                expected_head_id: head,
                                revive_op_id: format!(
                                    "revive:{drain_id}:{}:head:{head_tag}",
                                    record.session_id
                                ),
                            });
                        }
                        PendingSessionWork::ConsumeCancel => {}
                    }
                }
                let ctrl = record.control();
                if work_items.is_empty()
                    && (ctrl.has_pending_steer() || ctrl.has_pending_follow_up())
                {
                    let head_tag = session_head
                        .as_ref()
                        .map(|id| id.as_str().to_owned())
                        .unwrap_or_else(|| "none".to_owned());
                    work_items.push(DrainReviveWork::RunExistingHead {
                        expected_head_id: session_head.clone(),
                        revive_op_id: format!(
                            "revive:{drain_id}:{}:head:{head_tag}",
                            record.session_id
                        ),
                    });
                }
                (prompts, work_items)
            };

            // Backfill `expected_head_id` from live `AgentLoop` when snapshot head was empty.
            let needs_head = pending_work.iter().any(|w| {
                matches!(
                    w,
                    DrainReviveWork::RunExistingHead {
                        expected_head_id: None,
                        ..
                    }
                )
            });
            if needs_head {
                let head_from_agent = record.agent.lock().await.tree().head_id().cloned();
                if let Some(head) = head_from_agent {
                    for w in &mut pending_work {
                        if let DrainReviveWork::RunExistingHead {
                            expected_head_id,
                            revive_op_id,
                        } = w
                            && expected_head_id.is_none()
                        {
                            *expected_head_id = Some(head.clone());
                            *revive_op_id = format!(
                                "revive:{drain_id}:{}:head:{}",
                                record.session_id,
                                head.as_str()
                            );
                        }
                    }
                }
            }

            if !pending_work.is_empty() {
                let (member_state, member_is_terminal) =
                    if let (Some(swarm_id), Some(member_name)) =
                        (&record.swarm_id, &record.agent_name)
                    {
                        let swarm_opt = self.swarms.lock().await.get(swarm_id).cloned();
                        if let Some(swarm_arc) = swarm_opt {
                            let swarm = swarm_arc.lock().await;
                            match swarm.member(member_name) {
                                Some(m) => (
                                    Some(m.state),
                                    matches!(m.state, MemberState::Killed | MemberState::Stopped)
                                        || m.disposition
                                            .as_ref()
                                            .is_some_and(AgentDisposition::is_terminal),
                                ),
                                None => (None, false),
                            }
                        } else {
                            (None, false)
                        }
                    } else {
                        (None, false)
                    };
                if member_is_terminal {
                    continue;
                }

                let (scope_id, mesh_replicated) = self
                    .resolve_entry_scope_and_replication(
                        &record.session_id,
                        record.swarm_id.as_ref(),
                    )
                    .await;

                seen_sessions.insert(record.session_id.clone());
                entries.push(DrainReviveEntry {
                    session_id: record.session_id.clone(),
                    swarm_id: record.swarm_id.clone(),
                    member: record.agent_name.clone(),
                    member_state,
                    scope_id,
                    mesh_replicated,
                    queued_prompts,
                    pending_work,
                });
            }
        }

        // Include any Phase-2 revives for sessions that had running tasks without a loaded record.
        for (sid, work_items) in phase2_map {
            if seen_sessions.contains(&sid) || work_items.is_empty() || self.is_session_killed(&sid)
            {
                continue;
            }
            let (scope_id, mesh_replicated) =
                self.resolve_entry_scope_and_replication(&sid, None).await;
            entries.push(DrainReviveEntry {
                session_id: sid,
                swarm_id: None,
                member: None,
                member_state: None,
                scope_id,
                mesh_replicated,
                queued_prompts: Vec::new(),
                pending_work: work_items,
            });
        }

        entries
    }

    async fn resolve_entry_scope_and_replication(
        &self,
        session_id: &SessionId,
        swarm_id: Option<&SwarmId>,
    ) -> (Option<ScopeId>, bool) {
        let scope_id = if let Some(swid) = swarm_id {
            ScopeId::new(swid.as_str()).ok()
        } else {
            let scopes = self.scope_store.lock().await;
            scopes
                .get_agent_by_session(session_id)
                .and_then(|a| a.project.as_ref())
                .and_then(|p| ScopeId::new(p.as_str()).ok())
        };

        let mut replicated = false;
        if let Some(ref sc) = scope_id {
            if self
                .scope_leases
                .lock()
                .unwrap_or_else(|p| p.into_inner())
                .contains_key(sc)
            {
                replicated = true;
            }
            if !replicated && self.scope_sync_logs.lock().await.contains_key(sc) {
                replicated = true;
            }
        }
        if !replicated
            && let Some(swid) = swarm_id
            && self.swarm_syncs.lock().await.contains_key(swid)
        {
            replicated = true;
        }
        (scope_id, replicated)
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

    /// Persist or unlink `drain_revive.json` based on remaining `pending_sync_revives`
    /// (Step 5 of the 5-step atomic boot revive, `#7 §4.2 #5`).
    pub(super) async fn sync_or_unlink_drain_revive_manifest(&self) {
        let remaining: Vec<DrainReviveEntry> = {
            let guard = self.pending_sync_revives.lock().await;
            guard.values().flatten().cloned().collect()
        };
        let revive_path = self.drain_revive_path();
        if remaining.is_empty() {
            if let Err(err) = tokio::fs::remove_file(&revive_path).await
                && err.kind() != std::io::ErrorKind::NotFound
            {
                warn!(
                    "failed to remove consumed drain revive manifest '{}': {err}",
                    revive_path.display()
                );
            }
        } else if let Err(err) = self.write_drain_revive_manifest_async(remaining).await {
            warn!(
                "failed to shrink drain revive manifest '{}' to pending sync scopes: {err}",
                revive_path.display()
            );
        }
    }

    /// Exact 5-step atomic boot revive (`#7 §4.2`, `F2-C8`, `LB-5`):
    ///
    /// - ZERO `drain_revive_applied.json` dual-write: `session.jsonl` (`expected_head_id` CAS +
    ///   `SessionEntry.idempotency_key`) is the single atomic source of truth!
    /// - Partitions `local_only_entries` vs `mesh_replicated_entries` (holding mesh entries in
    ///   `pending_sync_revives` under `AgentDisposition::Blocked(SyncPending)` until anti-entropy
    ///   + `ActiveWriterLease::mark_sync_ready()` completes).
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
            Ok(parsed)
                if parsed.version == DRAIN_REVIVE_SCHEMA_VERSION_V1
                    || parsed.version == DRAIN_REVIVE_SCHEMA_VERSION =>
            {
                parsed
            }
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

        // Step 2: Partition local-only entries vs mesh-replicated entries.
        let mut local_only_entries = Vec::new();
        let mut mesh_replicated_entries: BTreeMap<ScopeId, Vec<DrainReviveEntry>> = BTreeMap::new();

        for entry in manifest.entries {
            let (resolved_scope, runtime_replicated) = self
                .resolve_entry_scope_and_replication(&entry.session_id, entry.swarm_id.as_ref())
                .await;
            let is_mesh = entry.mesh_replicated || runtime_replicated;
            if is_mesh {
                let scope_id = entry
                    .scope_id
                    .clone()
                    .or(resolved_scope)
                    .or_else(|| {
                        entry
                            .swarm_id
                            .as_ref()
                            .and_then(|s| ScopeId::new(s.as_str()).ok())
                    })
                    .unwrap_or_else(|| ScopeId::from("mesh-root"));

                // Hold non-terminal mesh sessions in `AgentDisposition::Blocked(SyncPending)`.
                if !self.is_entry_member_terminal(&entry).await {
                    self.set_session_disposition(
                        &entry.session_id,
                        AgentDisposition::Blocked {
                            reason: BlockReason::SyncPending,
                        },
                    );
                    if let (Some(swarm_id), Some(member_name)) = (&entry.swarm_id, &entry.member)
                        && let Some(swarm_arc) = self.swarms.lock().await.get(swarm_id).cloned()
                    {
                        let mut swarm = swarm_arc.lock().await;
                        if swarm.member(member_name).is_some_and(|m| {
                            !m.disposition
                                .as_ref()
                                .is_some_and(AgentDisposition::is_terminal)
                                && !matches!(m.state, MemberState::Stopped | MemberState::Killed)
                        }) {
                            let _ = swarm
                                .set_member_disposition(
                                    member_name,
                                    AgentDisposition::Blocked {
                                        reason: BlockReason::SyncPending,
                                    },
                                )
                                .await;
                        }
                    }
                }
                mesh_replicated_entries
                    .entry(scope_id)
                    .or_default()
                    .push(entry);
            } else {
                local_only_entries.push(entry);
            }
        }

        if !mesh_replicated_entries.is_empty() {
            let mut pending = self.pending_sync_revives.lock().await;
            for (scope_id, list) in mesh_replicated_entries {
                pending.entry(scope_id).or_default().extend(list);
            }
        }

        // Steps 3 & 4: Apply local-only entries immediately via single-truth session.jsonl CAS.
        for entry in local_only_entries {
            let _ = self
                .apply_single_drain_revive_entry(entry, None, None)
                .await;
        }

        // Step 5: Shrink manifest to remaining `pending_sync_revives` or unlink once empty.
        self.sync_or_unlink_drain_revive_manifest().await;
    }

    /// Release or discard `pending_sync_revives[scope_id]` once anti-entropy finishes and
    /// `ActiveWriterLease::mark_sync_ready()` has cleared `SyncPendingHold` (`#7 §4.2 #2`,
    /// `F2-C8`, `INT-F2-09`).
    pub async fn complete_scope_anti_entropy_and_revive(
        self: &Arc<Self>,
        scope_id: &ScopeId,
        lease: ActiveWriterLease,
        local_peer: &PeerId,
    ) -> CoreResult<ScopeSyncReviveOutcome> {
        if !lease.is_sync_ready() {
            return Err(CoreError::InvalidState(format!(
                "refusing to release pending_sync_revives for scope '{scope_id}': ActiveWriterLease SyncPendingHold is still active"
            )));
        }

        if lease.is_expired() {
            return Err(CoreError::InvalidState(format!(
                "refusing to release pending_sync_revives for scope '{scope_id}': ActiveWriterLease has expired"
            )));
        }

        self.register_scope_lease(scope_id.clone(), lease.clone());

        let entries = {
            let mut pending = self.pending_sync_revives.lock().await;
            pending.remove(scope_id).unwrap_or_default()
        };

        if lease.holder_peer() != local_peer {
            let discarded_count = entries.len();
            let summary = Some(format!(
                "discarded local revive: lease held by remote peer '{}'",
                lease.holder_peer()
            ));
            for entry in &entries {
                self.clear_sync_pending_disposition(entry, summary.clone())
                    .await;
            }
            self.sync_or_unlink_drain_revive_manifest().await;
            return Ok(ScopeSyncReviveOutcome::DiscardedRemoteLeaseHolder {
                holder_peer: lease.holder_peer().clone(),
                discarded_count,
            });
        }

        let mut applied_count = 0usize;
        let mut skipped_count = 0usize;
        for entry in entries {
            if self
                .apply_single_drain_revive_entry(entry, Some(scope_id), Some(local_peer))
                .await
            {
                applied_count += 1;
            } else {
                skipped_count += 1;
            }
        }

        self.sync_or_unlink_drain_revive_manifest().await;
        Ok(ScopeSyncReviveOutcome::AppliedLocalLeaseHolder {
            applied_count,
            skipped_count,
        })
    }

    /// Clear a temporary `AgentDisposition::Blocked { reason: BlockReason::SyncPending }` hold
    /// back to `AgentDisposition::Idle { implicit: true, summary }` in BOTH
    /// `self.session_dispositions` and persisted swarm member state (when `swarm_id`/`member`
    /// exists and is non-terminal), preventing permanent `SyncPending` leaks after anti-entropy
    /// completes (`MF-3`).
    async fn clear_sync_pending_disposition(
        &self,
        entry: &DrainReviveEntry,
        summary: Option<String>,
    ) {
        if matches!(
            self.session_disposition(&entry.session_id),
            Some(AgentDisposition::Blocked {
                reason: BlockReason::SyncPending
            })
        ) {
            self.set_session_disposition(
                &entry.session_id,
                AgentDisposition::Idle {
                    implicit: true,
                    summary: summary.clone(),
                },
            );
        }

        if let (Some(swarm_id), Some(member_name)) = (&entry.swarm_id, &entry.member)
            && let Some(swarm_arc) = self.swarms.lock().await.get(swarm_id).cloned()
        {
            let mut swarm = swarm_arc.lock().await;
            let should_clear = swarm.member(member_name).is_some_and(|m| {
                matches!(
                    m.disposition,
                    Some(AgentDisposition::Blocked {
                        reason: BlockReason::SyncPending
                    })
                ) && !matches!(m.state, MemberState::Stopped | MemberState::Killed)
            });
            if should_clear {
                let _ = swarm
                    .set_member_disposition(
                        member_name,
                        AgentDisposition::Idle {
                            implicit: true,
                            summary,
                        },
                    )
                    .await;
            }
        }
    }

    async fn is_entry_member_terminal(&self, entry: &DrainReviveEntry) -> bool {
        if self.is_session_killed(&entry.session_id)
            || self
                .session_disposition(&entry.session_id)
                .as_ref()
                .is_some_and(AgentDisposition::is_terminal)
            || matches!(
                entry.member_state,
                Some(MemberState::Stopped | MemberState::Killed)
            )
        {
            return true;
        }
        if let (Some(swarm_id), Some(member_name)) = (&entry.swarm_id, &entry.member)
            && let Some(swarm_arc) = self.swarms.lock().await.get(swarm_id).cloned()
        {
            let swarm = swarm_arc.lock().await;
            if let Some(m) = swarm.member(member_name) {
                return m
                    .disposition
                    .as_ref()
                    .is_some_and(AgentDisposition::is_terminal)
                    || matches!(m.state, MemberState::Stopped | MemberState::Killed)
                    || m.session_id != entry.session_id;
            }
        }
        false
    }

    /// Validate a fenced revived `DrainReviveWork::Prompt` against persisted CoS metadata
    /// (`cos_registry`, covering BOTH `user-agent` and every `cos.<slug>`), failing closed on
    /// missing/unreadable metadata, session mismatch, disabled CoS, or epoch mismatch.
    /// Caller MUST already hold `record.agent` to preserve the strict lock hierarchy
    /// (`per_session_load_lock -> record.agent -> cos_registry`).
    async fn verify_revive_prompt_epoch_fence(
        &self,
        session_id: &SessionId,
        expected_epoch: u64,
    ) -> Result<(), String> {
        match self.cos_registry.lock().await.list().await {
            Ok(records) => {
                let Some(cos_rec) = records.into_iter().find(|r| &r.session_id == session_id)
                else {
                    return Err(format!(
                        "revived session '{session_id}' does not match any initialized CoS instance (expected epoch {expected_epoch})"
                    ));
                };
                if !cos_rec.enabled {
                    return Err(format!(
                        "revived CoS '{}' is disabled (expected epoch {expected_epoch})",
                        cos_rec.cos_id
                    ));
                }
                if cos_rec.epoch != expected_epoch {
                    return Err(format!(
                        "CoS '{}' expected epoch {expected_epoch}, actual epoch is {}",
                        cos_rec.cos_id, cos_rec.epoch
                    ));
                }
                Ok(())
            }
            Err(err) => Err(format!(
                "CoS registry metadata is unreadable (expected epoch {expected_epoch}): {err}"
            )),
        }
    }

    /// Execute Steps 3 & 4 of atomic boot revive for a single [`DrainReviveEntry`].
    /// Returns `true` iff at least one work item was dispatched (or newly committed).
    async fn apply_single_drain_revive_entry(
        self: &Arc<Self>,
        mut entry: DrainReviveEntry,
        mesh_scope_id: Option<&ScopeId>,
        mesh_local_peer: Option<&PeerId>,
    ) -> bool {
        // Step 3: Strict terminal-state skip (`LB-5`, `INV-W2`).
        if self.is_session_killed(&entry.session_id)
            || self
                .session_disposition(&entry.session_id)
                .as_ref()
                .is_some_and(AgentDisposition::is_terminal)
            || matches!(
                entry.member_state,
                Some(MemberState::Stopped | MemberState::Killed)
            )
        {
            return false;
        }

        let mut swarm_member_ref: Option<(Arc<AsyncMutex<epsilon_core::SwarmManager>>, String)> =
            None;
        let record_res = if let (Some(swarm_id), Some(member_name)) =
            (&entry.swarm_id, &entry.member)
        {
            let swarm_opt = self.swarms.lock().await.get(swarm_id).cloned();
            let Some(swarm_arc) = swarm_opt else {
                warn!(
                    "skipping drain revive for session '{}': swarm '{}' not found",
                    entry.session_id, swarm_id
                );
                return false;
            };
            let member_info = {
                let swarm = swarm_arc.lock().await;
                let Some(m) = swarm.member(member_name) else {
                    warn!(
                        "skipping drain revive for session '{}': member '{}' not found in swarm '{}'",
                        entry.session_id, member_name, swarm_id
                    );
                    return false;
                };
                // Step 3 (`#7 §4.2 #3`, `LB-5`, `INV-W2`): NEVER resurrect ANY member with
                // `disposition.is_terminal()` OR `matches!(state, Stopped | Killed)` OR
                // mismatched `session_id`!
                if m.disposition
                    .as_ref()
                    .is_some_and(AgentDisposition::is_terminal)
                    || matches!(m.state, MemberState::Stopped | MemberState::Killed)
                    || m.session_id != entry.session_id
                {
                    return false;
                }
                (
                    m.workspace_path.clone(),
                    swarm.member_session_path(member_name),
                )
            };
            swarm_member_ref = Some((swarm_arc, member_name.clone()));
            self.load_swarm_member_session(swarm_id, member_name, &member_info.0, &member_info.1)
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
                if mesh_scope_id.is_some() {
                    self.clear_sync_pending_disposition(
                        &entry,
                        Some(format!(
                            "anti-entropy complete: failed to load session: {err}"
                        )),
                    )
                    .await;
                }
                return false;
            }
        };

        // Normalize legacy `queued_prompts` or empty `pending_work` into typed `DrainReviveWork`.
        let mut work_items: Vec<DrainReviveWork> = if !entry.pending_work.is_empty() {
            std::mem::take(&mut entry.pending_work)
        } else if !entry.queued_prompts.is_empty() {
            std::mem::take(&mut entry.queued_prompts)
                .into_iter()
                .enumerate()
                .map(|(idx, text)| DrainReviveWork::Prompt {
                    revive_op_id: format!("revive:legacy:{}:prompt:{idx}", entry.session_id),
                    text,
                    mode: PromptMode::FollowUp,
                    expected_epoch: None,
                })
                .collect()
        } else {
            vec![DrainReviveWork::RunExistingHead {
                expected_head_id: None,
                revive_op_id: format!("revive:legacy:{}:head", entry.session_id),
            }]
        };

        // Step 4: Single-truth `session.jsonl` CAS (`expected_head_id`) / `idempotency_key`
        // commit + fsync BEFORE spawning the turn driver (`#7 §4.2 #4`, `F2-C8`, `INT-F2-08`,
        // `QUEUE-06`). Strict single invariant: pre-commit an uncommitted `DrainReviveWork` item
        // to `session.jsonl` ONLY when `queued_work.is_empty()`. Once `queued_work` is non-empty
        // (whether due to a prior `RunExistingHead`, `Prompt`, `Compact`, or notice/task), NEVER
        // mutate `session.jsonl` here; defer subsequent uncommitted items onto `queued_work` in
        // exact FIFO order with their deterministic `idempotency_key` preserved so no earlier
        // `RunExistingHead` CAS is invalidated and no follow-up turns merge.
        let mut queued_work: Vec<(PendingSessionWork, bool)> = Vec::new();
        let mut rejected_prompt_head_ids: BTreeSet<EntryId> = BTreeSet::new();
        let mut committed_mesh_entries: Vec<SessionEntry> = Vec::new();
        let push_run_head =
            |queued_work: &mut Vec<(PendingSessionWork, bool)>, head_id: EntryId, urgent: bool| {
                if let Some((
                    PendingSessionWork::RunExistingHead {
                        expected_head_id: Some(prev_id),
                    },
                    prev_urgent,
                )) = queued_work.last_mut()
                {
                    *prev_id = head_id;
                    *prev_urgent |= urgent;
                } else if queued_work.is_empty() {
                    queued_work.push((
                        PendingSessionWork::RunExistingHead {
                            expected_head_id: Some(head_id),
                        },
                        urgent,
                    ));
                }
            };

        {
            let mut agent = record.agent.lock().await;
            // A cold lookup can return a solo shadow, or a valid JSONL log whose
            // root names a different session. Do not send any part of a fenced
            // entry (including a paired RunExistingHead) to the wrong agent.
            if work_items.iter().any(|work| {
                matches!(
                    work,
                    DrainReviveWork::Prompt {
                        expected_epoch: Some(_),
                        ..
                    }
                )
            }) {
                let cos_expected = {
                    let reg = self.cos_registry.lock().await;
                    reg.list()
                        .await
                        .ok()
                        .and_then(|list| {
                            list.into_iter().find(|r| r.session_id == entry.session_id)
                        })
                        .and_then(|rec| {
                            let sess_path = reg.instance(&rec.cos_id).ok()?.session_path();
                            let expected_agent_name = match &rec.project {
                                Some(slug) => project_cos_agent_id(slug).ok()?,
                                None => USER_AGENT_AGENT_ID.to_owned(),
                            };
                            Some((sess_path, expected_agent_name))
                        })
                };
                let config = agent.config();
                let matches_cos =
                    cos_expected
                        .as_ref()
                        .is_some_and(|(session_path, expected_agent_name)| {
                            record.session_id == entry.session_id
                                && agent.session_id() == &entry.session_id
                                && record.swarm_id.is_none()
                                && record.agent_name.as_deref()
                                    == Some(expected_agent_name.as_str())
                                && config.session_path == *session_path
                                && config.swarm_id.is_none()
                                && config.agent_name == *expected_agent_name
                                && agent.tree().root_meta().is_some_and(|meta| {
                                    meta.swarm_id.is_none()
                                        && meta.agent_name.as_deref()
                                            == Some(expected_agent_name.as_str())
                                })
                        });
                if !matches_cos {
                    warn!(
                        session_id = %entry.session_id,
                        record_session_id = %record.session_id,
                        loaded_session_id = %agent.session_id(),
                        "skipping fenced drain entry: loaded session does not match any initialized CoS log"
                    );
                    work_items.clear();
                }
            }
            for (idx, item) in work_items.into_iter().enumerate() {
                match item {
                    DrainReviveWork::RunExistingHead {
                        expected_head_id, ..
                    } => {
                        if let Some(expected) = expected_head_id {
                            // Atomic CAS guard against `session.tree().head_id()`: if
                            // `AssistantTurn` committed 1ms before drain cancel OR a prior boot
                            // already ran this head, CAS fails safely (0 duplicate turns!).
                            if agent.tree().head_id() == Some(&expected) {
                                push_run_head(&mut queued_work, expected, false);
                            }
                        } else if let Some(head) = agent.tree().head_id().cloned() {
                            push_run_head(&mut queued_work, head, false);
                        }
                    }
                    DrainReviveWork::Prompt {
                        revive_op_id,
                        text,
                        mode,
                        expected_epoch,
                    } => {
                        let key = normalize_revive_op_id(
                            revive_op_id,
                            &entry.session_id,
                            "prompt",
                            idx,
                            &text,
                        );
                        // Re-verify monotonic CoS epoch fence under `record.agent` BEFORE
                        // checking pre-committed `idempotency_key` CAS recovery, committing to
                        // `session.jsonl`, or queueing subsequent turns. Fail closed on mismatch
                        // or missing/unreadable CoS metadata (`P10`).
                        let fence = match expected_epoch {
                            Some(expected) => {
                                self.verify_revive_prompt_epoch_fence(&entry.session_id, expected)
                                    .await
                            }
                            None => Ok(()),
                        };
                        if let Err(reason) = &fence {
                            warn!(
                                session_id = %entry.session_id,
                                revive_op_id = %key,
                                ?expected_epoch,
                                mode = ?mode,
                                "dropping stale fenced revived Prompt: {reason}"
                            );
                        }
                        if let Some(existing_id) =
                            agent.tree().entry_id_by_idempotency_key(&key).cloned()
                        {
                            // Older daemons reused prompt keys across boots. A different
                            // payload cannot establish either recovery or rejection of this
                            // head. An identical but ambiguous stale prompt stays fenced.
                            if !matches!(agent.tree().get(&existing_id).map(|e| &e.kind),
                                Some(EntryKind::UserMessage { text: prior, mode: prior_mode, .. })
                                    if prior == &text && *prior_mode == mode
                            ) {
                                warn!(session_id = %entry.session_id, revive_op_id = %key,
                                    "skipping revived Prompt with a conflicting idempotency key");
                                continue;
                            }
                            if fence.is_err() {
                                rejected_prompt_head_ids.insert(existing_id);
                                continue;
                            }
                            // Already committed in `session.jsonl`: zero duplicate JSONL entry!
                            // Resume ONLY if this entry is still the unanswered head (i.e. prior
                            // boot crashed after JSONL fsync before completing the model turn).
                            if agent.tree().head_id() == Some(&existing_id) {
                                push_run_head(
                                    &mut queued_work,
                                    existing_id,
                                    mode == PromptMode::Steer,
                                );
                            }
                        } else if fence.is_ok() {
                            if queued_work.is_empty() {
                                match agent.append_idempotent_user_message(text, mode, &key).await {
                                    Ok(Some(committed)) => {
                                        push_run_head(
                                            &mut queued_work,
                                            committed.id.clone(),
                                            mode == PromptMode::Steer,
                                        );
                                        committed_mesh_entries.push(committed);
                                    }
                                    Ok(None) => {}
                                    Err(err) => {
                                        warn!(
                                            "failed to commit revived Prompt for '{}': {err}",
                                            entry.session_id
                                        );
                                    }
                                }
                            } else {
                                // Earlier work (turn or compaction) is already queued: defer
                                // committing this prompt until prior items execute (`QUEUE-06`).
                                queued_work.push((
                                    PendingSessionWork::Prompt {
                                        text,
                                        mode,
                                        prompt_id: None,
                                        expected_epoch,
                                        from: None,
                                        delegated_by: None,
                                        done_tx: None,
                                        idempotency_key: Some(key),
                                    },
                                    mode == PromptMode::Steer,
                                ));
                            }
                        }
                    }
                    DrainReviveWork::DrainResumed {
                        revive_op_id,
                        phase,
                        salvage_ref,
                        summary,
                    } => {
                        let key = normalize_revive_op_id(
                            revive_op_id,
                            &entry.session_id,
                            "drain_resumed",
                            idx,
                            &summary,
                        );
                        if let Some(existing_id) =
                            agent.tree().entry_id_by_idempotency_key(&key).cloned()
                        {
                            if agent.tree().head_id() == Some(&existing_id) {
                                push_run_head(&mut queued_work, existing_id, false);
                            }
                        } else {
                            let mut metadata = BTreeMap::new();
                            metadata.insert(
                                "interrupt_phase".to_owned(),
                                serde_json::to_string(&phase)
                                    .unwrap_or_else(|_| "\"mid_tool_interrupted\"".to_owned())
                                    .trim_matches('"')
                                    .to_owned(),
                            );
                            if let Some(sref) = salvage_ref {
                                metadata.insert("salvage_ref".to_owned(), sref);
                            }
                            if queued_work.is_empty() {
                                match agent
                                    .append_idempotent_system_notice(
                                        SystemNoticeKind::DrainResumed,
                                        "daemon:drain",
                                        summary,
                                        metadata,
                                        &key,
                                    )
                                    .await
                                {
                                    Ok(Some(committed)) => {
                                        push_run_head(
                                            &mut queued_work,
                                            committed.id.clone(),
                                            false,
                                        );
                                        committed_mesh_entries.push(committed);
                                    }
                                    Ok(None) => {}
                                    Err(err) => {
                                        warn!(
                                            "failed to commit revived DrainResumed for '{}': {err}",
                                            entry.session_id
                                        );
                                    }
                                }
                            } else {
                                queued_work.push((
                                    PendingSessionWork::Notice {
                                        notice: QueuedSystemNotice {
                                            kind: SystemNoticeKind::DrainResumed,
                                            source: "daemon:drain".to_owned(),
                                            body: summary,
                                            metadata,
                                        },
                                        done_tx: None,
                                        idempotency_key: Some(key),
                                    },
                                    false,
                                ));
                            }
                        }
                    }
                    DrainReviveWork::Notice {
                        revive_op_id,
                        notice_kind,
                        source,
                        body,
                        metadata,
                    } => {
                        let key = normalize_revive_op_id(
                            revive_op_id,
                            &entry.session_id,
                            "notice",
                            idx,
                            &body,
                        );
                        if let Some(existing_id) =
                            agent.tree().entry_id_by_idempotency_key(&key).cloned()
                        {
                            if agent.tree().head_id() == Some(&existing_id) {
                                push_run_head(&mut queued_work, existing_id, false);
                            }
                        } else if queued_work.is_empty() {
                            match agent
                                .append_idempotent_system_notice(
                                    notice_kind,
                                    source,
                                    body,
                                    metadata,
                                    &key,
                                )
                                .await
                            {
                                Ok(Some(committed)) => {
                                    push_run_head(&mut queued_work, committed.id.clone(), false);
                                    committed_mesh_entries.push(committed);
                                }
                                Ok(None) => {}
                                Err(err) => {
                                    warn!(
                                        "failed to commit revived Notice for '{}': {err}",
                                        entry.session_id
                                    );
                                }
                            }
                        } else {
                            queued_work.push((
                                PendingSessionWork::Notice {
                                    notice: QueuedSystemNotice {
                                        kind: notice_kind,
                                        source,
                                        body,
                                        metadata,
                                    },
                                    done_tx: None,
                                    idempotency_key: Some(key),
                                },
                                false,
                            ));
                        }
                    }
                    DrainReviveWork::SwarmMention {
                        revive_op_id,
                        swarm_id,
                        from,
                        board_seq,
                        unread_messages,
                    } => {
                        let key = normalize_revive_op_id(
                            revive_op_id,
                            &entry.session_id,
                            "mention",
                            idx,
                            &format!("{swarm_id}:{board_seq}"),
                        );
                        if let Some(existing_id) =
                            agent.tree().entry_id_by_idempotency_key(&key).cloned()
                        {
                            if agent.tree().head_id() == Some(&existing_id) {
                                push_run_head(&mut queued_work, existing_id, false);
                            }
                        } else if queued_work.is_empty() {
                            let notice = build_swarm_mention_notice(
                                &swarm_id,
                                &from,
                                board_seq,
                                &unread_messages,
                                1,
                            );
                            match agent
                                .append_idempotent_system_notice(
                                    notice.kind,
                                    notice.source,
                                    notice.body,
                                    notice.metadata,
                                    &key,
                                )
                                .await
                            {
                                Ok(Some(committed)) => {
                                    push_run_head(&mut queued_work, committed.id.clone(), false);
                                    committed_mesh_entries.push(committed);
                                }
                                Ok(None) => {}
                                Err(err) => {
                                    warn!(
                                        "failed to commit revived SwarmMention for '{}': {err}",
                                        entry.session_id
                                    );
                                }
                            }
                        } else {
                            queued_work.push((
                                PendingSessionWork::SwarmMention {
                                    swarm_id,
                                    from,
                                    board_seq,
                                    unread_messages,
                                    idempotency_key: Some(key),
                                },
                                false,
                            ));
                        }
                    }
                    DrainReviveWork::TaskCompleted { revive_op_id, task } => {
                        let key = normalize_revive_op_id(
                            revive_op_id,
                            &entry.session_id,
                            "task",
                            idx,
                            task.id.as_str(),
                        );
                        if let Some(existing_id) =
                            agent.tree().entry_id_by_idempotency_key(&key).cloned()
                        {
                            if agent.tree().head_id() == Some(&existing_id) {
                                push_run_head(&mut queued_work, existing_id, false);
                            }
                        } else if queued_work.is_empty() {
                            match agent.deliver_idempotent_task_completed(&task, &key).await {
                                Ok(Some(committed)) => {
                                    push_run_head(&mut queued_work, committed.id.clone(), false);
                                    committed_mesh_entries.push(committed);
                                }
                                Ok(None) => {}
                                Err(err) => {
                                    warn!(
                                        "failed to commit revived TaskCompleted for '{}': {err}",
                                        entry.session_id
                                    );
                                }
                            }
                        } else {
                            queued_work.push((
                                PendingSessionWork::TaskCompleted {
                                    task,
                                    idempotency_key: Some(key),
                                },
                                false,
                            ));
                        }
                    }
                    DrainReviveWork::Compact {
                        revive_op_id,
                        summary,
                        keep_recent,
                        focus,
                    } => {
                        let key = normalize_revive_op_id(
                            revive_op_id,
                            &entry.session_id,
                            "compact",
                            idx,
                            focus.as_deref().unwrap_or(""),
                        );
                        if !agent.tree().contains_idempotency_key(&key) {
                            queued_work.push((
                                PendingSessionWork::Compact {
                                    summary,
                                    keep_recent,
                                    focus,
                                },
                                false,
                            ));
                        }
                    }
                }
            }
        }

        // For mesh-replicated scopes, replicate newly committed entries as
        // `ScopeSyncOpKind::SessionAppend` when a `ScopeSyncLog` is attached.
        if let (Some(scope_id), Some(local_peer)) = (mesh_scope_id, mesh_local_peer)
            && !committed_mesh_entries.is_empty()
            && let Ok(bus_kp) = self.load_or_generate_bus_identity_key().await
        {
            let mut logs = self.scope_sync_logs.lock().await;
            if let Some(log) = logs.get_mut(scope_id) {
                for committed in committed_mesh_entries {
                    let env = log.create_signed_author_envelope(
                        local_peer.clone(),
                        self.clock.now_ms(),
                        ScopeSyncOpKind::SessionAppend {
                            session_id: entry.session_id.clone(),
                            entry: committed,
                        },
                        &bus_kp,
                    );
                    let _ = log.apply_verified_local_envelope(env);
                }
            }
        }

        // Apply the veto after considering every work item so neither ordering
        // of a paired RunExistingHead can resume a rejected pre-committed prompt.
        queued_work.retain(|(work, _)| match work {
            PendingSessionWork::RunExistingHead {
                expected_head_id: Some(id),
            } => !rejected_prompt_head_ids.contains(id),
            _ => true,
        });
        let will_dispatch = !queued_work.is_empty();
        let mut wakeup_guard = None;
        if will_dispatch {
            if let Some((swarm_arc, member_name)) = swarm_member_ref {
                let mut swarm = swarm_arc.lock().await;
                wakeup_guard = Some(self.begin_session_wakeup(&entry.session_id));
                let _ = swarm
                    .set_member_state(&member_name, MemberState::Working)
                    .await;
                let _ = swarm
                    .set_member_disposition(&member_name, AgentDisposition::Working)
                    .await;
            }
            self.set_session_disposition(&entry.session_id, AgentDisposition::Working);
        } else if mesh_scope_id.is_some() {
            // `MF-3`: CAS/idempotency skipped dispatch for a non-terminal mesh entry; clear its
            // temporary `Blocked(SyncPending)` hold in both session & swarm state.
            self.clear_sync_pending_disposition(
                &entry,
                Some("anti-entropy complete: revive entry already satisfied".to_string()),
            )
            .await;
        }

        self.enqueue_revived_work_batch_with_wakeup(Arc::clone(&record), queued_work, wakeup_guard)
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

fn normalize_revive_op_id(
    explicit: String,
    session_id: &SessionId,
    kind: &str,
    idx: usize,
    seed: &str,
) -> String {
    if !explicit.trim().is_empty() {
        return explicit;
    }
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    for b in seed.as_bytes() {
        hash ^= u64::from(*b);
        hash = hash.wrapping_mul(0x0100_0000_01b3);
    }
    format!("revive:v1:{session_id}:{kind}:{idx}:{hash:016x}")
}

fn sanitize_salvage_name(raw: &str) -> String {
    let out: String = raw
        .chars()
        .map(|c| {
            if c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-' || c == '_' || c == '.' {
                c
            } else if c.is_ascii_uppercase() {
                c.to_ascii_lowercase()
            } else {
                '-'
            }
        })
        .collect();
    if out.is_empty() {
        "session".to_owned()
    } else {
        out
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
