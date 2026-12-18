//! Pure deterministic 8-stage graduated stuck-recovery playbook engine and canonical
//! 9-state surface status-badge projection (Proposed ADR 0026).
//!
//! Enforces invariants `INV-S1..INV-S6` and mandatory red-team hardening patches:
//! - **F1-C5**: `ForensicCaptureStatus::Degraded` (e.g. `ENOSPC` / timeout) still permits
//!   Stage-5 interrupt so a disk-filling process can be killed.
//! - **F1-H6**: `FaultClass::ToolUnkillableDState` is non-retryable and skips Stage 7
//!   directly to Stage 8 (`BubbleEscalate`).
//! - **F2-C1**: Every emitted event / sync op carries a strictly unique per-author
//!   `op_id = "{peer_id}:{seq}"` plus a typed payload `dedup_key` (NEVER cross-peer
//!   deterministic `op_id`s!).

use epsilon_proto::{
    AgentHealthSnapshot, AgentStatusBadge, BadgeTone, DaemonEvent, FaultClass, ForensicBundle,
    ForensicCaptureStatus, GraceSnooze, LivenessTier, SessionId, StuckRecoveryStage, WatchdogMode,
};
use serde::{Deserialize, Serialize};

use crate::seams::SalvageReport;
use crate::subprocess_watchdog::format_compact_duration_ms;

/// Typed configuration for [`StuckRecoveryEngine`].
///
/// Every operational threshold is `"TBD, measure first"` and defaults strictly to
/// [`WatchdogMode::Observe`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StuckRecoveryConfig {
    /// Rollout mode; defaults strictly to [`WatchdogMode::Observe`].
    pub watchdog_mode: WatchdogMode,
    /// Maximum bounded Stage-7 contextual retries (`AGENTS.md` <=3 maker / <=1 reviewer, TBD, measure first).
    pub max_contextual_retries: u32,
    /// Non-destructive Stage-4 soft-nudge confirmation window in ms (TBD, measure first).
    pub stage4_nudge_grace_ms: u64,
    /// Per **F1-C5**, allow Stage-5 interrupt when Stage-3 forensics recorded
    /// [`ForensicCaptureStatus::Degraded`] (e.g., `ENOSPC` / timeout) with in-memory summary.
    pub allow_degraded_forensics_kill: bool,
}

impl Default for StuckRecoveryConfig {
    fn default() -> Self {
        Self {
            watchdog_mode: WatchdogMode::Observe,
            // Bounded by AGENTS.md <=3 maker rounds; final tuning TBD, measure first.
            max_contextual_retries: 3,
            stage4_nudge_grace_ms: 15_000,
            allow_degraded_forensics_kill: true,
        }
    }
}

/// Mobile intervention actions governed by `INV-S6` (`[D70]`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MobileInterventionKind {
    InspectForensics,
    SnoozeGrace,
    Nudge,
    Unstick,
    KillAndSalvage,
}

impl MobileInterventionKind {
    /// Fail-closed `INV-S6` check: returns `true` iff this intervention MUST carry an
    /// Ed25519 `SignedMobileInterventionDecision` over the mobile relay (`[D70]`).
    pub fn requires_ed25519_signature(&self) -> bool {
        match self {
            Self::InspectForensics | Self::SnoozeGrace => false,
            Self::Nudge | Self::Unstick | Self::KillAndSalvage => true,
        }
    }
}

/// Structured invariant violation returned when a guarded transition is rejected fail-closed.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "violation", rename_all = "snake_case")]
pub enum PlaybookGuardViolation {
    /// `INV-S1`: Stage 5 attempted while `WatchdogMode::Observe` is active without operator override.
    ObserveModeBlocksInterrupt,
    /// `INV-S1`: Stage 5 attempted without `ConfirmedWedged` (or exempt instant fault / operator override).
    NotConfirmedWedged { observed_tier: LivenessTier },
    /// `INV-S1` / `INV-S4`: Active operator `GraceSnooze` blocks automatic Stages 4–5.
    GraceSnoozeActive,
    /// `INV-S1`: Stage 3 forensic capture has not been recorded yet.
    ForensicsMissing,
    /// `INV-S1`: Degraded forensics disallowed by explicit policy.
    ForensicsDegradedDisallowed { reason: String },
    /// `INV-S2` (`[D35]`/`PR-09`): Dirty worktree cannot be removed or reset before verified salvage.
    DirtyWorktreeUnsalvaged,
    /// `INV-S3`: Healthy/slow-active/human-blocked session is immune to Stages 4–5.
    HealthyOrHumanBlockedImmune,
}

/// Unique per-author event/sync-op metadata enforcing **F2-C1**.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PlaybookOpMeta {
    /// Strictly unique per author: `"{peer_id}:{author_seq}"` (NEVER cross-peer deterministic!).
    pub op_id: String,
    /// Typed payload idempotency key folded deterministically at projection time.
    pub dedup_key: String,
}

/// Decision returned by Stage 7 (`plan_contextual_retry`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "decision", rename_all = "snake_case")]
pub enum RetryDecision {
    /// Proceed with bounded Stage-7 contextual retry injecting structured forensic context.
    ContextualRetry {
        attempt: u32,
        forensic_summary: String,
        event: DaemonEvent,
    },
    /// Fault is non-retryable (**F1-H6**) or retry budget exhausted -> advance to Stage 8 (`BubbleEscalate`).
    EscalateToStage8 { reason: String, event: DaemonEvent },
}

/// Pure deterministic 8-stage graduated stuck-recovery playbook state machine (`INV-S1..INV-S6`).
#[derive(Debug, Clone)]
pub struct StuckRecoveryEngine {
    peer_id: String,
    author_seq: u64,
    session_id: SessionId,
    recovery_id: String,
    config: StuckRecoveryConfig,
    stage: StuckRecoveryStage,
    fault_class: Option<FaultClass>,
    forensic_bundle: Option<ForensicBundle>,
    grace_snooze: Option<GraceSnooze>,
    worktree_dirty: bool,
    salvage_verified: bool,
    salvage_report: Option<SalvageReport>,
    retry_count: u32,
    nudge_started_at_ms: Option<u64>,
    emitted_events: Vec<DaemonEvent>,
}

impl StuckRecoveryEngine {
    pub fn new(
        peer_id: impl Into<String>,
        session_id: SessionId,
        recovery_id: impl Into<String>,
        config: StuckRecoveryConfig,
    ) -> Self {
        Self {
            peer_id: peer_id.into(),
            author_seq: 0,
            session_id,
            recovery_id: recovery_id.into(),
            config,
            stage: StuckRecoveryStage::Observe,
            fault_class: None,
            forensic_bundle: None,
            grace_snooze: None,
            worktree_dirty: false,
            salvage_verified: false,
            salvage_report: None,
            retry_count: 0,
            nudge_started_at_ms: None,
            emitted_events: Vec::new(),
        }
    }

    pub fn stage(&self) -> StuckRecoveryStage {
        self.stage
    }

    pub fn fault_class(&self) -> Option<FaultClass> {
        self.fault_class
    }

    pub fn retry_count(&self) -> u32 {
        self.retry_count
    }

    pub fn forensic_bundle(&self) -> Option<&ForensicBundle> {
        self.forensic_bundle.as_ref()
    }

    pub fn salvage_report(&self) -> Option<&SalvageReport> {
        self.salvage_report.as_ref()
    }

    pub fn emitted_events(&self) -> &[DaemonEvent] {
        &self.emitted_events
    }

    /// Update current dirty-worktree status (`INV-S2`, `[D35]`).
    pub fn set_worktree_dirty(&mut self, dirty: bool) {
        self.worktree_dirty = dirty;
        if dirty {
            self.salvage_verified = false;
        }
    }

    /// Attach or clear an operator `GraceSnooze` (`INV-S4`).
    pub fn set_grace_snooze(&mut self, snooze: Option<GraceSnooze>) {
        self.grace_snooze = snooze;
    }

    /// Expire `until_tool_exit` grace snooze cleanly when the supervised tool exits (`INV-S4`).
    pub fn clear_grace_snooze_on_tool_exit(&mut self) {
        if self
            .grace_snooze
            .as_ref()
            .is_some_and(|s| s.until_tool_exit)
        {
            self.grace_snooze = None;
        }
    }

    /// Allocate the next **F2-C1** unique per-author `op_id` (`"{peer_id}:{seq}"`) + typed
    /// payload `dedup_key` for a playbook transition.
    fn next_op_meta(&mut self, stage: StuckRecoveryStage, suffix: &str) -> PlaybookOpMeta {
        self.author_seq = self.author_seq.saturating_add(1);
        PlaybookOpMeta {
            op_id: format!("{}:{}", self.peer_id, self.author_seq),
            dedup_key: format!(
                "stuck:{}:{}:s{}:{}",
                self.session_id.as_str(),
                self.recovery_id,
                stage.stage_number(),
                suffix
            ),
        }
    }

    fn emit_stage_event(
        &mut self,
        stage: StuckRecoveryStage,
        suffix: &str,
        outcome: impl Into<String>,
    ) -> DaemonEvent {
        let meta = self.next_op_meta(stage, suffix);
        let ev = DaemonEvent::StuckRecoveryStageChanged {
            session_id: self.session_id.clone(),
            recovery_id: self.recovery_id.clone(),
            op_id: meta.op_id,
            dedup_key: Some(meta.dedup_key),
            stage,
            outcome: outcome.into(),
        };
        self.emitted_events.push(ev.clone());
        ev
    }

    /// **Stage 1 (`Observe`) + Stage 2 (`Classify`)**:
    ///
    /// Enforces **`INV-S3`**: `Active`, `SlowActive`, `WaitingExternal`, `ResourceStarved`,
    /// `is_blocked_human_or_cap`, and active `GraceSnooze` exit immediately to `Resolved` with
    /// **0 nudge and 0 kill**.
    pub fn observe_and_classify(
        &mut self,
        snapshot: &AgentHealthSnapshot,
        now_ms: u64,
    ) -> DaemonEvent {
        let effective_snooze = snapshot
            .grace_snooze
            .as_ref()
            .or(self.grace_snooze.as_ref());
        let snoozed = effective_snooze.is_some_and(|s| s.is_active(now_ms));

        let immune = snoozed
            || snapshot.is_blocked_human_or_cap
            || snapshot.is_idle_or_stopped
            || matches!(
                snapshot.tier,
                LivenessTier::Active
                    | LivenessTier::SlowActive
                    | LivenessTier::WaitingExternal
                    | LivenessTier::ResourceStarved
            );

        if immune {
            self.stage = StuckRecoveryStage::Resolved;
            let reason = if snoozed {
                "immune:grace_snooze_active"
            } else if snapshot.is_blocked_human_or_cap {
                "immune:blocked_human_or_cap"
            } else {
                "immune:healthy_or_waiting"
            };
            return self.emit_stage_event(StuckRecoveryStage::Resolved, "immune", reason);
        }

        self.stage = StuckRecoveryStage::Classify;
        self.fault_class = snapshot.fault_class;
        self.emit_stage_event(
            StuckRecoveryStage::Classify,
            "classified",
            format!("tier={:?} fault={:?}", snapshot.tier, snapshot.fault_class),
        )
    }

    /// **Stage 3 (`ForensicCapture`)**: record an immutable pre-mutation [`ForensicBundle`]
    /// (`Committed` or **F1-C5** `Degraded`).
    pub fn record_forensic_capture(&mut self, bundle: ForensicBundle) -> Vec<DaemonEvent> {
        self.stage = StuckRecoveryStage::ForensicCapture;
        self.fault_class = Some(bundle.fault_class);
        let captured_ev = DaemonEvent::ForensicCaptured {
            session_id: self.session_id.clone(),
            bundle_id: bundle.bundle_id.clone(),
            status: bundle.status.clone(),
            bundle_path: bundle.bundle_path.clone(),
            bundle_sha256: bundle.bundle_sha256.clone(),
            fault_class: bundle.fault_class,
            summary: bundle.summary.clone(),
        };
        self.emitted_events.push(captured_ev.clone());
        let outcome = match &bundle.status {
            ForensicCaptureStatus::Committed => format!("committed:{}", bundle.bundle_id),
            ForensicCaptureStatus::Degraded { reason } => {
                format!("degraded:{}:{}", bundle.bundle_id, reason)
            }
        };
        self.forensic_bundle = Some(bundle);
        let stage_ev =
            self.emit_stage_event(StuckRecoveryStage::ForensicCapture, "forensics", outcome);
        vec![captured_ev, stage_ev]
    }

    /// **Stage 4 (`SoftNudge`)**: non-destructive progress probe (zero kill).
    ///
    /// Rejects fail-closed under active `GraceSnooze` (`INV-S4`) or healthy/immune state (`INV-S3`).
    pub fn enter_stage4_soft_nudge(
        &mut self,
        snapshot: &AgentHealthSnapshot,
        now_ms: u64,
    ) -> Result<DaemonEvent, PlaybookGuardViolation> {
        let effective_snooze = snapshot
            .grace_snooze
            .as_ref()
            .or(self.grace_snooze.as_ref());
        if effective_snooze.is_some_and(|s| s.is_active(now_ms)) {
            return Err(PlaybookGuardViolation::GraceSnoozeActive);
        }
        if snapshot.is_blocked_human_or_cap
            || matches!(
                snapshot.tier,
                LivenessTier::Active
                    | LivenessTier::SlowActive
                    | LivenessTier::WaitingExternal
                    | LivenessTier::ResourceStarved
            )
        {
            return Err(PlaybookGuardViolation::HealthyOrHumanBlockedImmune);
        }

        self.stage = StuckRecoveryStage::SoftNudge;
        self.nudge_started_at_ms = Some(now_ms);
        Ok(self.emit_stage_event(StuckRecoveryStage::SoftNudge, "nudge", "soft_nudge_started"))
    }

    /// **Stage 5 (`Interrupt`) Guard (`INV-S1` + `INV-S3` + F1-C5)**:
    ///
    /// Structurally unreachable unless:
    /// 1. `GraceSnooze` is NOT active at `now_ms` (`INV-S4`),
    /// 2. Target is NOT immune under `INV-S3` (`Active`, `SlowActive`, `WaitingExternal`,
    ///    `ResourceStarved`, `is_blocked_human_or_cap`, `is_idle_or_stopped`),
    /// 3. `WatchdogMode::Enforce` (or explicit `operator_override`),
    /// 4. `snapshot.tier == ConfirmedWedged` or `snapshot.fault_class == Some(ProviderStreamStalled)`
    ///    (never falling back to stale `self.fault_class`!), AND
    /// 5. Stage 3 `ForensicBundle` was captured (`Committed` OR **F1-C5** `Degraded` when enabled).
    pub fn enter_stage5_interrupt(
        &mut self,
        snapshot: &AgentHealthSnapshot,
        now_ms: u64,
        operator_override: bool,
    ) -> Result<DaemonEvent, PlaybookGuardViolation> {
        let effective_snooze = snapshot
            .grace_snooze
            .as_ref()
            .or(self.grace_snooze.as_ref());
        if !operator_override && effective_snooze.is_some_and(|s| s.is_active(now_ms)) {
            return Err(PlaybookGuardViolation::GraceSnoozeActive);
        }

        // INV-S3: Healthy, slow-active, waiting, starved, human-blocked, or idle/stopped
        // sessions are strictly immune to automatic Stage-5 interruption!
        if !operator_override
            && (snapshot.is_blocked_human_or_cap
                || snapshot.is_idle_or_stopped
                || matches!(
                    snapshot.tier,
                    LivenessTier::Active
                        | LivenessTier::SlowActive
                        | LivenessTier::WaitingExternal
                        | LivenessTier::ResourceStarved
                ))
        {
            return Err(PlaybookGuardViolation::HealthyOrHumanBlockedImmune);
        }

        if !operator_override && self.config.watchdog_mode == WatchdogMode::Observe {
            return Err(PlaybookGuardViolation::ObserveModeBlocksInterrupt);
        }

        // INV-S1: Require current snapshot confirmation (never fall back to stale `self.fault_class`!).
        let tier_allows = snapshot.tier == LivenessTier::ConfirmedWedged
            || snapshot.fault_class == Some(FaultClass::ProviderStreamStalled);
        if !operator_override && !tier_allows {
            return Err(PlaybookGuardViolation::NotConfirmedWedged {
                observed_tier: snapshot.tier,
            });
        }

        let Some(bundle) = self.forensic_bundle.as_ref() else {
            return Err(PlaybookGuardViolation::ForensicsMissing);
        };
        if let ForensicCaptureStatus::Degraded { reason } = &bundle.status
            && !self.config.allow_degraded_forensics_kill
        {
            return Err(PlaybookGuardViolation::ForensicsDegradedDisallowed {
                reason: reason.clone(),
            });
        }

        self.stage = StuckRecoveryStage::Interrupt;
        let outcome = if operator_override {
            "interrupt_operator_override"
        } else {
            "interrupt_confirmed_wedged"
        };
        Ok(self.emit_stage_event(StuckRecoveryStage::Interrupt, "interrupt", outcome))
    }

    /// **Stage 6 (`Salvage`, `INV-S2` / `[D35]` / `PR-09`)**: record verified salvage report.
    pub fn record_stage6_salvage(&mut self, report: SalvageReport) -> DaemonEvent {
        self.stage = StuckRecoveryStage::Salvage;
        self.salvage_verified = true;
        let notes = report.notes.clone();
        self.salvage_report = Some(report);
        self.emit_stage_event(StuckRecoveryStage::Salvage, "salvage", notes)
    }

    /// **`INV-S2` (`[D35]`/`PR-09`) Guard**: verify dirty worktree is either clean, salvaged,
    /// or explicitly forced before any destructive removal or reset.
    pub fn check_worktree_removal_allowed(
        &self,
        force: bool,
    ) -> Result<(), PlaybookGuardViolation> {
        if self.worktree_dirty && !self.salvage_verified && !force {
            return Err(PlaybookGuardViolation::DirtyWorktreeUnsalvaged);
        }
        Ok(())
    }

    /// **Stage 7 (`ContextualRetry`) vs Stage 8 (`BubbleEscalate`)**:
    ///
    /// Enforces **F1-H6**: if `fault_class.is_retryable()` is `false` (specifically
    /// `FaultClass::ToolUnkillableDState`!), refuses Stage 7 and escalates straight to Stage 8!
    pub fn plan_contextual_retry(&mut self, fault_class: FaultClass) -> RetryDecision {
        self.fault_class = Some(fault_class);

        if !fault_class.is_retryable() {
            self.stage = StuckRecoveryStage::BubbleEscalate;
            let reason = format!("non_retryable_fault:{}", fault_class.short_label());
            let event = self.emit_stage_event(
                StuckRecoveryStage::BubbleEscalate,
                "non_retryable",
                reason.clone(),
            );
            return RetryDecision::EscalateToStage8 { reason, event };
        }

        if self.retry_count >= self.config.max_contextual_retries {
            self.stage = StuckRecoveryStage::BubbleEscalate;
            let reason = format!(
                "retry_budget_exhausted:{}/{}",
                self.retry_count, self.config.max_contextual_retries
            );
            let event = self.emit_stage_event(
                StuckRecoveryStage::BubbleEscalate,
                "budget_exhausted",
                reason.clone(),
            );
            return RetryDecision::EscalateToStage8 { reason, event };
        }

        self.retry_count = self.retry_count.saturating_add(1);
        self.stage = StuckRecoveryStage::ContextualRetry;
        let forensic_summary = self
            .forensic_bundle
            .as_ref()
            .map(|b| b.summary.clone())
            .unwrap_or_else(|| format!("fault={}", fault_class.short_label()));
        let attempt = self.retry_count;
        let event = self.emit_stage_event(
            StuckRecoveryStage::ContextualRetry,
            &format!("retry_{attempt}"),
            format!("attempt={attempt}/{}", self.config.max_contextual_retries),
        );
        RetryDecision::ContextualRetry {
            attempt,
            forensic_summary,
            event,
        }
    }

    /// Explicitly escalate to **Stage 8 (`BubbleEscalate`)** (e.g., forced `daemon.drain` eviction).
    pub fn escalate_stage8(&mut self, reason: impl Into<String>) -> DaemonEvent {
        self.stage = StuckRecoveryStage::BubbleEscalate;
        self.emit_stage_event(StuckRecoveryStage::BubbleEscalate, "escalate", reason)
    }
}

/// Pure deterministic projection from [`AgentHealthSnapshot`] into the canonical 9-state
/// surface [`AgentStatusBadge`] shared identically across TUI, WebUI, and iOS Companion (`#12` §3.1).
///
/// Covers all 9 canonical states:
/// 1. `Idle`/`Stopped` (`BadgeTone::IdleOrStopped`)
/// 2. `Grace+Nm` (`BadgeTone::GraceSnoozed`)
/// 3. `Blocked` (`BadgeTone::Blocked`)
/// 4. `Stuck` / `Faulted` (`BadgeTone::Stuck`)
/// 5. `Suspected` (`BadgeTone::Suspected`)
/// 6. `Starved` (`BadgeTone::Starved`)
/// 7. `Waiting` (`BadgeTone::Waiting`)
/// 8. `Slow-Active` (`BadgeTone::SlowActive`)
/// 9. `Working` (`BadgeTone::Working`)
pub fn project_agent_status_badge(snapshot: &AgentHealthSnapshot, now_ms: u64) -> AgentStatusBadge {
    // 1. Idle / Stopped
    if snapshot.is_idle_or_stopped {
        let label = snapshot
            .tool_or_phase
            .as_deref()
            .filter(|s| !s.is_empty())
            .unwrap_or("Idle")
            .to_owned();
        return AgentStatusBadge {
            tone: BadgeTone::IdleOrStopped,
            dot: "·".to_owned(),
            css_class: "dot-idle".to_owned(),
            label,
        };
    }

    // 2. Grace Snoozed (operator explicitly extended grace window)
    if let Some(snooze) = snapshot.grace_snooze.as_ref()
        && snooze.is_active(now_ms)
    {
        let proc_name = snapshot.active_proc.as_deref().unwrap_or("task");
        let label = if let Some(rem) = snooze.remaining_ms(now_ms) {
            format!(
                "Grace +{} ({proc_name}, snoozed)",
                format_compact_duration_ms(rem)
            )
        } else {
            format!("Grace ({proc_name}, until exit)")
        };
        return AgentStatusBadge {
            tone: BadgeTone::GraceSnoozed,
            dot: "⏱".to_owned(),
            css_class: "dot-snoozed".to_owned(),
            label,
        };
    }

    // 3. Blocked (Human Approval / Inbox Card / Budget Cap — NEVER flagged stuck!)
    if snapshot.is_blocked_human_or_cap {
        let reason = snapshot
            .wait_or_block_reason
            .as_deref()
            .unwrap_or("Inbox Card");
        return AgentStatusBadge {
            tone: BadgeTone::Blocked,
            dot: "◆".to_owned(),
            css_class: "dot-blocked".to_owned(),
            label: format!("Blocked ({reason})"),
        };
    }

    let dur = format_compact_duration_ms(snapshot.elapsed_ms);
    let q_dur = format_compact_duration_ms(if snapshot.quiescent_ms > 0 {
        snapshot.quiescent_ms
    } else {
        snapshot.elapsed_ms
    });
    let proc_name = snapshot.active_proc.as_deref().unwrap_or("process");

    // 4. Faulted / Stuck (ConfirmedWedged or Stage 5..8)
    if snapshot.is_faulted {
        let fault = snapshot
            .fault_class
            .map(|f| f.short_label())
            .unwrap_or("stuck");
        let suffix = if snapshot.salvaged {
            ", salvaged ✓"
        } else {
            ""
        };
        return AgentStatusBadge {
            tone: BadgeTone::Stuck,
            dot: "⚠".to_owned(),
            css_class: "dot-faulted".to_owned(),
            label: format!("Faulted ({fault}{suffix})"),
        };
    }

    let in_late_recovery = snapshot
        .recovery_stage
        .is_some_and(|s| s.stage_number() >= 5);
    if snapshot.tier == LivenessTier::ConfirmedWedged || in_late_recovery {
        let detail = snapshot
            .wchan
            .as_deref()
            .or_else(|| snapshot.fault_class.map(|f| f.short_label()))
            .unwrap_or("wedged");
        return AgentStatusBadge {
            tone: BadgeTone::Stuck,
            dot: "✖".to_owned(),
            css_class: "dot-stuck".to_owned(),
            label: format!("Stuck ({q_dur}, {detail} in {proc_name})"),
        };
    }

    // 5. Suspected Quiescent (Stages 1..4 soft probe)
    if snapshot.tier == LivenessTier::SuspectedQuiescent {
        let sig = snapshot.wchan.as_deref().unwrap_or("quiet");
        return AgentStatusBadge {
            tone: BadgeTone::Suspected,
            dot: "!".to_owned(),
            css_class: "dot-suspected".to_owned(),
            label: format!("Suspected ({q_dur}, {sig} in {proc_name})"),
        };
    }

    // 6. Resource-Starved (thrashing/OOM pressure, NOT deadlock!)
    if snapshot.tier == LivenessTier::ResourceStarved {
        let psi = snapshot.psi_summary.as_deref().unwrap_or("pressure");
        return AgentStatusBadge {
            tone: BadgeTone::Starved,
            dot: "▲".to_owned(),
            css_class: "dot-starved".to_owned(),
            label: format!("Starved ({dur}, {psi} in {proc_name})"),
        };
    }

    // 7. Waiting (Healthy external/children/cooldown/lock wait)
    if snapshot.tier == LivenessTier::WaitingExternal {
        let reason = snapshot
            .wait_or_block_reason
            .as_deref()
            .unwrap_or("external");
        return AgentStatusBadge {
            tone: BadgeTone::Waiting,
            dot: "○".to_owned(),
            css_class: "dot-waiting".to_owned(),
            label: format!("Waiting ({reason})"),
        };
    }

    // 8. Slow-Active (Healthy quiet build burning CPU/IO!)
    if snapshot.tier == LivenessTier::SlowActive {
        let metric = if let Some(cpu_x10) = snapshot.cpu_pct_x10 {
            format!("{proc_name} {}% CPU", cpu_x10 / 10)
        } else if let Some(bps) = snapshot.disk_io_bps {
            format!("{proc_name} {} KB/s", bps / 1_024)
        } else {
            proc_name.to_owned()
        };
        return AgentStatusBadge {
            tone: BadgeTone::SlowActive,
            dot: "◐".to_owned(),
            css_class: "dot-slow-active".to_owned(),
            label: format!("Slow-Active ({dur}, {metric})"),
        };
    }

    // 9. Working (Normal active progress)
    let phase = snapshot
        .tool_or_phase
        .as_deref()
        .or(snapshot.active_proc.as_deref())
        .unwrap_or("active");
    AgentStatusBadge {
        tone: BadgeTone::Working,
        dot: "●".to_owned(),
        css_class: "dot-working".to_owned(),
        label: format!("Working ({dur}, {phase})"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn inv_s6_mobile_signature_policy_is_fail_closed() {
        assert!(!MobileInterventionKind::InspectForensics.requires_ed25519_signature());
        assert!(!MobileInterventionKind::SnoozeGrace.requires_ed25519_signature());
        assert!(MobileInterventionKind::Nudge.requires_ed25519_signature());
        assert!(MobileInterventionKind::Unstick.requires_ed25519_signature());
        assert!(MobileInterventionKind::KillAndSalvage.requires_ed25519_signature());
    }
}
