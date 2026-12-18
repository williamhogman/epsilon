//! Pure deterministic subprocess watchdog state machine, wrapper-heartbeat output
//! filter, and structured `SubprocessStuckReport` formatter (Proposed ADR 0026).
//!
//! Zero OS calls, zero `tokio`, zero `HashMap`, 100% deterministic under `Clock` (`PR-01`).

use std::collections::VecDeque;

use epsilon_proto::{
    AgentHealthSnapshot, EnforcementMode, EscalationLevel, FaultClass, ForensicBundle,
    ForensicCaptureStatus, GraceSnooze, LivenessTier, SessionId, SignalCompleteness,
    SubprocessStuckCause, SubprocessStuckReport, TaskId, WatchdogMode,
};
use serde::{Deserialize, Serialize};

use crate::liveness::{
    LivenessClassification, LivenessClassifier, LivenessConfig, LivenessVerdict, ProcessIdentity,
    ProcessTreeSample, ThreadRunState,
};
use crate::seams::{PipeLeakCheckOutcome, SignalDeliveryOutcome, SignalTarget};

/// Parses a `cargo-nextest` `SLOW [> Ns]` wrapper heartbeat
/// (`^\s*SLOW \[>\s*[0-9]+(?:\.[0-9]+)?s\]`), handling ANSI escapes anywhere inside the line
/// and returning the extracted duration token (e.g. `"60.000s"`).
pub fn parse_nextest_slow_heartbeat(line: &str) -> Option<String> {
    let stripped = strip_ansi_escapes_trimmed(line);
    let rest = stripped.strip_prefix("SLOW [>")?;
    let rest = rest.trim_start();
    let close = rest.find(']')?;
    let inner = rest[..close].trim();
    let num = inner.strip_suffix('s')?;
    if num.is_empty() {
        return None;
    }
    let mut seen_dot = false;
    let mut seen_digit = false;
    for b in num.bytes() {
        if b.is_ascii_digit() {
            seen_digit = true;
        } else if b == b'.' && !seen_dot {
            seen_dot = true;
        } else {
            return None;
        }
    }
    if !seen_digit {
        return None;
    }
    Some(inner.to_owned())
}

/// Returns `true` if `line` is a pure `\r` spinner / progress redraw line carrying no
/// semantic progress (e.g., `\r⠋`, `\r/`, `\r   `).
pub fn is_pure_cr_spinner_line(line: &str) -> bool {
    if !line.contains('\r') {
        return false;
    }
    let cleaned = strip_ansi_escapes_trimmed(line);
    if cleaned.is_empty() {
        return true;
    }
    cleaned.chars().all(|c| {
        c.is_whitespace()
            || matches!(c, '|' | '/' | '-' | '\\' | '.' | '*' | '·')
            || ('\u{2800}'..='\u{28FF}').contains(&c)
    })
}

/// Returns `true` if `line` is a non-progress wrapper heartbeat or pure `\r` spinner that
/// must NOT advance `meaningful_bytes_total` or reset watchdog quiescence.
pub fn is_wrapper_heartbeat_line(line: &str) -> bool {
    parse_nextest_slow_heartbeat(line).is_some() || is_pure_cr_spinner_line(line)
}

fn strip_ansi_escapes_trimmed(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut chars = input.chars().peekable();
    while let Some(c) = chars.next() {
        if c == '\x1b' && chars.peek() == Some(&'[') {
            let _ = chars.next();
            for next in chars.by_ref() {
                if ('@'..='~').contains(&next) {
                    break;
                }
            }
        } else if c != '\r' {
            out.push(c);
        }
    }
    out.trim().to_owned()
}

/// Bounded line-level output tracker splitting raw output from meaningful progress output
/// and folding repetitive wrapper heartbeats for forensic tails (`#17`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OutputActivityTracker {
    pub raw_bytes_total: u64,
    pub meaningful_bytes_total: u64,
    pub last_meaningful_output_ms: u64,
    pub wrapper_heartbeat_lines: u64,
    max_lines: usize,
    pending_fragment: String,
    pending_counted_meaningful_bytes: u64,
    lines: VecDeque<String>,
}

impl OutputActivityTracker {
    pub fn new(started_at_ms: u64, max_lines: usize) -> Self {
        Self {
            raw_bytes_total: 0,
            meaningful_bytes_total: 0,
            last_meaningful_output_ms: started_at_ms,
            wrapper_heartbeat_lines: 0,
            max_lines: max_lines.max(16),
            pending_fragment: String::new(),
            pending_counted_meaningful_bytes: 0,
            lines: VecDeque::new(),
        }
    }

    /// Ingest a live stdout/stderr chunk at `now_ms`.
    ///
    /// Wrapper heartbeat lines (`SLOW [> Ns]`, pure `\r` spinners), including fragments split
    /// across pipe reads or containing ANSI escapes, increment `raw_bytes_total` and are
    /// retained for folded forensic tails, but NEVER increment `meaningful_bytes_total` or
    /// `last_meaningful_output_ms`.
    pub fn ingest_chunk(&mut self, chunk: &str, now_ms: u64) {
        if chunk.is_empty() {
            return;
        }
        self.raw_bytes_total = self.raw_bytes_total.saturating_add(chunk.len() as u64);
        self.pending_fragment.push_str(chunk);

        while let Some(pos) = self.pending_fragment.find('\n') {
            let line = self.pending_fragment[..pos].to_owned();
            self.pending_fragment.drain(..=pos);
            let already_counted = std::mem::take(&mut self.pending_counted_meaningful_bytes);
            self.record_complete_line(line, now_ms, already_counted);
        }

        // For unterminated trailing fragments, hold off advancing meaningful output while the
        // fragment could still be whitespace, a `\r` spinner, or a split `SLOW [>` heartbeat.
        if !self.pending_fragment.is_empty() {
            let stripped = strip_ansi_escapes_trimmed(&self.pending_fragment);
            let potentially_heartbeat = stripped.is_empty()
                || "SLOW [>".starts_with(&stripped)
                || stripped.starts_with("SLOW [>")
                || is_pure_cr_spinner_line(&self.pending_fragment);
            if !potentially_heartbeat {
                let total_pending = self.pending_fragment.len() as u64;
                let delta = total_pending.saturating_sub(self.pending_counted_meaningful_bytes);
                if delta > 0 {
                    self.meaningful_bytes_total = self.meaningful_bytes_total.saturating_add(delta);
                    self.pending_counted_meaningful_bytes = total_pending;
                    self.last_meaningful_output_ms = now_ms;
                }
            }
        }
    }

    /// Flush any trailing unterminated line fragment (e.g., before capturing a forensic tail).
    pub fn flush_pending(&mut self, now_ms: u64) {
        if !self.pending_fragment.is_empty() {
            let line = std::mem::take(&mut self.pending_fragment);
            let already_counted = std::mem::take(&mut self.pending_counted_meaningful_bytes);
            self.record_complete_line(line, now_ms, already_counted);
        }
    }

    fn record_complete_line(&mut self, line: String, now_ms: u64, already_counted: u64) {
        if is_wrapper_heartbeat_line(&line) {
            self.wrapper_heartbeat_lines = self.wrapper_heartbeat_lines.saturating_add(1);
        } else if !strip_ansi_escapes_trimmed(&line).is_empty() {
            let line_total = (line.len() + 1) as u64;
            let remaining = line_total.saturating_sub(already_counted);
            self.meaningful_bytes_total = self.meaningful_bytes_total.saturating_add(remaining);
            self.last_meaningful_output_ms = now_ms;
        }
        self.lines.push_back(line);
        while self.lines.len() > self.max_lines {
            let _ = self.lines.pop_front();
        }
    }

    /// Build a bounded forensic output tail that folds consecutive wrapper heartbeat runs
    /// so real pre-hang test/compiler output stays visible above the fold!
    pub fn build_deduplicated_tail(&self, max_bytes: usize) -> String {
        let mut folded: Vec<String> = Vec::new();
        let mut slow_run_count: u64 = 0;
        let mut slow_first: Option<String> = None;
        let mut slow_last: Option<String> = None;
        let mut spinner_run_count: u64 = 0;

        let flush_runs = |out: &mut Vec<String>,
                          slow_cnt: &mut u64,
                          first: &mut Option<String>,
                          last: &mut Option<String>,
                          spin_cnt: &mut u64| {
            if *slow_cnt > 0 {
                let range = match (first.take(), last.take()) {
                    (Some(a), Some(b)) if a != b => format!(": {a}..{b}"),
                    (Some(a), _) => format!(": {a}"),
                    _ => String::new(),
                };
                out.push(format!(
                    "[folded {} identical nextest SLOW warnings{}]",
                    *slow_cnt, range
                ));
                *slow_cnt = 0;
            }
            if *spin_cnt > 0 {
                out.push(format!("[folded {} spinner redraw lines]", *spin_cnt));
                *spin_cnt = 0;
            }
        };

        for line in &self.lines {
            if let Some(dur) = parse_nextest_slow_heartbeat(line) {
                if spinner_run_count > 0 {
                    flush_runs(
                        &mut folded,
                        &mut slow_run_count,
                        &mut slow_first,
                        &mut slow_last,
                        &mut spinner_run_count,
                    );
                }
                if slow_first.is_none() {
                    slow_first = Some(dur.clone());
                }
                slow_last = Some(dur);
                slow_run_count += 1;
            } else if is_pure_cr_spinner_line(line) {
                if slow_run_count > 0 {
                    flush_runs(
                        &mut folded,
                        &mut slow_run_count,
                        &mut slow_first,
                        &mut slow_last,
                        &mut spinner_run_count,
                    );
                }
                spinner_run_count += 1;
            } else {
                flush_runs(
                    &mut folded,
                    &mut slow_run_count,
                    &mut slow_first,
                    &mut slow_last,
                    &mut spinner_run_count,
                );
                folded.push(line.clone());
            }
        }
        flush_runs(
            &mut folded,
            &mut slow_run_count,
            &mut slow_first,
            &mut slow_last,
            &mut spinner_run_count,
        );

        let joined = folded.join("\n");
        if joined.len() <= max_bytes {
            return joined;
        }
        // Keep the trailing `max_bytes` on a valid UTF-8 char boundary.
        let mut start = joined.len().saturating_sub(max_bytes);
        while start < joined.len() && !joined.is_char_boundary(start) {
            start += 1;
        }
        joined[start..].to_owned()
    }
}

/// Typed configuration for [`SubprocessWatchdogFsm`].
///
/// Every operational threshold is `"TBD, measure first"` and defaults strictly to
/// [`WatchdogMode::Observe`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SubprocessWatchdogConfig {
    /// Rollout mode; defaults strictly to [`WatchdogMode::Observe`].
    pub watchdog_mode: WatchdogMode,
    /// Canonical 5-state enforcement mode; defaults strictly to [`EnforcementMode::Observe`].
    #[serde(default)]
    pub enforcement_mode: EnforcementMode,
    /// Upper clamp on foreground `BashArgs.wait_ms` before auto-backgrounding (TBD, measure first).
    pub max_foreground_wait_ms: u64,
    /// Grace window between `SoftWarn` + forensic capture and `SIGTERM` (TBD, measure first).
    pub soft_warn_to_sigterm_ms: u64,
    /// Grace window between `SIGTERM` and `SIGKILL` so `cargo`/`git` unlink locks (TBD, measure first).
    pub sigterm_grace_ms: u64,
    /// Grace window awaiting stdout/stderr EOF after kill before aborting readers (TBD, measure first).
    pub pipe_leak_grace_ms: u64,
    /// Grace window after closing foreground stdin pipe on `StdinBlocked` (TBD, measure first).
    pub stdin_eof_grace_ms: u64,
    /// Bounded rescan passes during `SIGKILL` teardown (TBD, measure first).
    pub max_sigkill_rescan_passes: u32,
    /// Maximum operator grace-snooze extensions per tool execution (`F1-H5`, TBD, measure first).
    #[serde(default = "default_max_snooze_extensions")]
    pub max_snooze_extensions: u32,
    /// Maximum tail bytes embedded in [`SubprocessStuckReport::deduplicated_tail`] (TBD, measure first).
    pub report_tail_max_bytes: usize,
    /// Maximum lines retained in the bounded ring buffer (TBD, measure first).
    pub output_ring_max_lines: usize,
    /// Underlying cross-platform liveness classifier configuration.
    pub liveness: LivenessConfig,
}

const fn default_max_snooze_extensions() -> u32 {
    3
}

impl Default for SubprocessWatchdogConfig {
    fn default() -> Self {
        Self {
            watchdog_mode: WatchdogMode::Observe,
            enforcement_mode: EnforcementMode::Observe,
            // All values below are "TBD, measure first" placeholders for Observe mode.
            max_foreground_wait_ms: 120_000,
            soft_warn_to_sigterm_ms: 10_000,
            sigterm_grace_ms: 5_000,
            pipe_leak_grace_ms: 2_000,
            stdin_eof_grace_ms: 2_000,
            max_sigkill_rescan_passes: 3,
            max_snooze_extensions: default_max_snooze_extensions(),
            report_tail_max_bytes: 8_192,
            output_ring_max_lines: 1_024,
            liveness: LivenessConfig::default(),
        }
    }
}

/// Pure deterministic state of [`SubprocessWatchdogFsm`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WatchdogState {
    Running {
        started_at_ms: u64,
        last_progress_at_ms: u64,
    },
    SlowActive {
        since_ms: u64,
        summary: String,
    },
    ResourceStarved {
        since_ms: u64,
        psi_summary: String,
    },
    WaitingExternal {
        since_ms: u64,
        reason: String,
    },
    SuspectedQuiescent {
        since_ms: u64,
        consecutive_windows: u32,
        primary_leaf: Option<ProcessIdentity>,
        cause_hint: SubprocessStuckCause,
    },
    SoftWarned {
        warned_at_ms: u64,
        cause: SubprocessStuckCause,
        stdin_closed_at_ms: Option<u64>,
    },
    Escalating {
        level: EscalationLevel,
        entered_at_ms: u64,
        cause: SubprocessStuckCause,
        forensic_bundle_id: String,
    },
    Terminated {
        report: Box<SubprocessStuckReport>,
    },
    Exited,
}

/// Typed side-effect commands emitted by [`SubprocessWatchdogFsm`] for the daemon/sim driver.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WatchdogAction {
    EmitHealth(Box<AgentHealthSnapshot>),
    CaptureForensics {
        cause: SubprocessStuckCause,
        fault_class: FaultClass,
        deduplicated_tail: String,
    },
    SoftWarn {
        cause: SubprocessStuckCause,
        message: String,
    },
    CloseStdinIfForegroundPrompt,
    SendSigTerm {
        targets: Vec<SignalTarget>,
        send_sigcont: bool,
    },
    SendSigKill {
        targets: Vec<SignalTarget>,
    },
    CheckPipeLeakAndAbortReaders,
    FinalizeStuck(Box<SubprocessStuckReport>),
}

/// Pure deterministic watchdog FSM supervising a single foreground or background `bash` tree.
///
/// Supports seamless foreground -> background transfer via [`Self::promote_to_background`]
/// without discarding quiescence or output-filter history.
#[derive(Debug, Clone)]
pub struct SubprocessWatchdogFsm {
    session_id: SessionId,
    task_id: Option<TaskId>,
    is_background: bool,
    config: SubprocessWatchdogConfig,
    classifier: LivenessClassifier,
    output: OutputActivityTracker,
    state: WatchdogState,
    grace_snooze: Option<GraceSnooze>,
    snooze_extensions_used: u32,
    wall_soft_warned: bool,
    forensic_bundle: Option<ForensicBundle>,
    last_classification: Option<LivenessClassification>,
    last_targets: Vec<SignalTarget>,
    surviving_pids: Vec<u32>,
    leaked_pipe_pids: Vec<u32>,
    sigkill_passes: u32,
    started_at_ms: u64,
    last_progress_at_ms: u64,
}

impl SubprocessWatchdogFsm {
    pub fn new(
        session_id: SessionId,
        started_at_ms: u64,
        config: SubprocessWatchdogConfig,
    ) -> Self {
        let output = OutputActivityTracker::new(started_at_ms, config.output_ring_max_lines);
        let classifier = LivenessClassifier::new(config.liveness.clone());
        Self {
            session_id,
            task_id: None,
            is_background: false,
            config,
            classifier,
            output,
            state: WatchdogState::Running {
                started_at_ms,
                last_progress_at_ms: started_at_ms,
            },
            grace_snooze: None,
            snooze_extensions_used: 0,
            wall_soft_warned: false,
            forensic_bundle: None,
            last_classification: None,
            last_targets: Vec::new(),
            surviving_pids: Vec::new(),
            leaked_pipe_pids: Vec::new(),
            sigkill_passes: 0,
            started_at_ms,
            last_progress_at_ms: started_at_ms,
        }
    }

    pub fn state(&self) -> &WatchdogState {
        &self.state
    }

    pub fn is_background(&self) -> bool {
        self.is_background
    }

    pub fn task_id(&self) -> Option<&TaskId> {
        self.task_id.as_ref()
    }

    pub fn output_tracker(&self) -> &OutputActivityTracker {
        &self.output
    }

    pub fn classifier(&self) -> &LivenessClassifier {
        &self.classifier
    }

    /// Clamp LLM-supplied foreground `wait_ms` against `max_foreground_wait_ms`.
    pub fn clamp_foreground_wait_ms(&self, requested_ms: Option<u64>) -> u64 {
        let default_cap = self.config.max_foreground_wait_ms;
        requested_ms.map_or(default_cap, |ms| ms.min(default_cap))
    }

    /// Seamlessly transfer this live foreground watchdog into a background task handle
    /// **without resetting quiescence history, classifier state, or output tracker**!
    pub fn promote_to_background(&mut self, task_id: TaskId) {
        self.is_background = true;
        self.task_id = Some(task_id);
    }

    /// Set or clear an active operator `GraceSnooze` (`INV-S4`).
    pub fn set_grace_snooze(&mut self, snooze: Option<GraceSnooze>) {
        self.grace_snooze = snooze;
    }

    /// Apply a bounded operator `GraceSnooze` extension (`F1-H5`, `agent.snooze_grace`).
    pub fn apply_grace_snooze(
        &mut self,
        duration_ms: Option<u64>,
        until_tool_exit: bool,
        reason: Option<String>,
        now_ms: u64,
    ) -> Result<GraceSnooze, String> {
        if self.snooze_extensions_used >= self.config.max_snooze_extensions {
            return Err(format!(
                "grace snooze extension cap ({}) exhausted for this tool call",
                self.config.max_snooze_extensions
            ));
        }
        let snooze_until_ms = if until_tool_exit {
            None
        } else {
            let delta = duration_ms.unwrap_or(60_000);
            let base = self
                .grace_snooze
                .as_ref()
                .and_then(|s| s.snooze_until_ms)
                .map_or(now_ms, |prev| prev.max(now_ms));
            Some(base.saturating_add(delta))
        };
        let snooze = GraceSnooze {
            snooze_until_ms,
            until_tool_exit,
            reason,
        };
        self.snooze_extensions_used = self.snooze_extensions_used.saturating_add(1);
        self.grace_snooze = Some(snooze.clone());
        Ok(snooze)
    }

    pub fn snooze_extensions_used(&self) -> u32 {
        self.snooze_extensions_used
    }

    fn effective_enforcing(&self) -> bool {
        self.config.watchdog_mode == WatchdogMode::Enforce
            || self.config.enforcement_mode.is_enforcing()
    }

    /// Record a live stdout/stderr chunk through the wrapper-heartbeat filter.
    pub fn on_output_chunk(&mut self, chunk: &str, now_ms: u64) {
        self.output.ingest_chunk(chunk, now_ms);
    }

    /// Record a captured Stage-3 [`ForensicBundle`] (`Committed` OR `Degraded` per **F1-C5**).
    pub fn on_forensics_captured(&mut self, bundle: ForensicBundle) {
        self.forensic_bundle = Some(bundle);
    }

    /// Record the result of a `SIGTERM` or `SIGKILL` delivery pass.
    pub fn on_signal_outcome(
        &mut self,
        level: EscalationLevel,
        outcome: &SignalDeliveryOutcome,
        now_ms: u64,
    ) -> Vec<WatchdogAction> {
        self.surviving_pids = outcome.surviving_pids.clone();
        let WatchdogState::Escalating {
            cause,
            forensic_bundle_id,
            ..
        } = self.state.clone()
        else {
            return Vec::new();
        };

        // If the tree is now completely gone -> advance immediately to Level 4 PipeLeakCheck!
        if outcome.surviving_pids.is_empty() {
            self.state = WatchdogState::Escalating {
                level: EscalationLevel::PipeLeakCheck,
                entered_at_ms: now_ms,
                cause,
                forensic_bundle_id,
            };
            return vec![WatchdogAction::CheckPipeLeakAndAbortReaders];
        }

        // F1-H6: If all surviving PIDs after SIGKILL are uninterruptible `STAT D`, stop
        // retrying immediately, classify `UnkillableDState`, and move to PipeLeakCheck so the
        // daemon reaper never hangs forever!
        if level == EscalationLevel::SigKill {
            self.sigkill_passes = self.sigkill_passes.saturating_add(1);
            let only_d_state_left = !outcome.d_state_survivor_pids.is_empty()
                && outcome.d_state_survivor_pids.len() == outcome.surviving_pids.len();
            if only_d_state_left || self.sigkill_passes >= self.config.max_sigkill_rescan_passes {
                let final_cause = if !outcome.d_state_survivor_pids.is_empty() {
                    SubprocessStuckCause::UnkillableDState
                } else {
                    cause
                };
                self.state = WatchdogState::Escalating {
                    level: EscalationLevel::PipeLeakCheck,
                    entered_at_ms: now_ms,
                    cause: final_cause,
                    forensic_bundle_id,
                };
                return vec![WatchdogAction::CheckPipeLeakAndAbortReaders];
            }
        }

        Vec::new()
    }

    /// Complete Level 4 pipe-leak check and finalize the structured [`SubprocessStuckReport`].
    pub fn on_pipe_leak_checked(&mut self, outcome: &PipeLeakCheckOutcome) -> Vec<WatchdogAction> {
        self.leaked_pipe_pids = outcome.leaked_pipe_pids.clone();
        let (cause, escalation) = match &self.state {
            WatchdogState::Escalating { level, cause, .. } => (*cause, *level),
            WatchdogState::SoftWarned { cause, .. } => (*cause, EscalationLevel::SoftWarn),
            _ => return Vec::new(),
        };

        let report = Box::new(self.build_stuck_report(cause, escalation));
        self.state = WatchdogState::Terminated {
            report: report.clone(),
        };
        vec![WatchdogAction::FinalizeStuck(report)]
    }

    /// Feed the next [`ProcessTreeSample`] into the watchdog FSM and receive deterministic
    /// [`WatchdogAction`]s to execute.
    pub fn on_sample(&mut self, sample: &ProcessTreeSample) -> Vec<WatchdogAction> {
        if matches!(
            self.state,
            WatchdogState::Terminated { .. } | WatchdogState::Exited
        ) {
            return Vec::new();
        }

        let now = sample.sampled_at_ms;
        // Overlay FSM-tracked output counters and grace snooze onto the sample when the caller
        // fed live chunks via `on_output_chunk` / `set_grace_snooze`.
        let mut effective = sample.clone();
        if self.output.raw_bytes_total > effective.raw_output_bytes {
            effective.raw_output_bytes = self.output.raw_bytes_total;
        }
        if self.output.meaningful_bytes_total > effective.meaningful_output_bytes {
            effective.meaningful_output_bytes = self.output.meaningful_bytes_total;
        }
        if effective.grace_snooze.is_none() {
            effective.grace_snooze = self.grace_snooze.clone();
        }

        self.last_targets = build_leaf_first_targets(&effective);
        let verdict = self.classifier.classify(&effective);

        match verdict {
            LivenessVerdict::RootExited => {
                self.state = WatchdogState::Exited;
                Vec::new()
            }
            LivenessVerdict::PidReused { .. } => {
                // Immediately abort any escalation on PID reuse!
                self.state = WatchdogState::Exited;
                Vec::new()
            }
            LivenessVerdict::Classified(cls) => self.handle_classification(&effective, *cls, now),
        }
    }

    fn handle_classification(
        &mut self,
        sample: &ProcessTreeSample,
        cls: LivenessClassification,
        now: u64,
    ) -> Vec<WatchdogAction> {
        let mut actions = Vec::new();
        self.last_classification = Some(cls.clone());

        let snooze_active = sample
            .grace_snooze
            .as_ref()
            .is_some_and(|s| s.is_active(now));

        let mut health = cls.to_health_snapshot(
            self.session_id.clone(),
            now,
            sample.grace_snooze.clone(),
            Some("bash".to_owned()),
        );
        health.latest_forensic_id = self.forensic_bundle.as_ref().map(|b| b.bundle_id.clone());
        health.task_id = self.task_id.clone();
        health.max_wall_ms = self.config.liveness.max_wall_ms;
        health.enforcement_track = cls.enforcement_track;

        // If we are already in Escalating (SIGTERM/SIGKILL), advance timers deterministically.
        if let WatchdogState::Escalating {
            level,
            entered_at_ms,
            cause,
            ref forensic_bundle_id,
        } = self.state.clone()
        {
            actions.push(WatchdogAction::EmitHealth(Box::new(health)));
            let in_level_ms = now.saturating_sub(entered_at_ms);
            match level {
                EscalationLevel::SigTerm if in_level_ms >= self.config.sigterm_grace_ms => {
                    self.state = WatchdogState::Escalating {
                        level: EscalationLevel::SigKill,
                        entered_at_ms: now,
                        cause,
                        forensic_bundle_id: forensic_bundle_id.clone(),
                    };
                    actions.push(WatchdogAction::SendSigKill {
                        targets: self.last_targets.clone(),
                    });
                }
                EscalationLevel::SigKill if in_level_ms >= self.config.pipe_leak_grace_ms => {
                    let only_d_state = sample.nodes.values().all(|n| {
                        n.threads.as_available().is_some_and(|ts| {
                            ts.iter()
                                .any(|t| matches!(t.state, ThreadRunState::UninterruptibleD))
                        })
                    });
                    let next_cause = if only_d_state && !sample.nodes.is_empty() {
                        SubprocessStuckCause::UnkillableDState
                    } else {
                        cause
                    };
                    self.surviving_pids = sample.nodes.keys().map(|id| id.pid).collect();
                    self.state = WatchdogState::Escalating {
                        level: EscalationLevel::PipeLeakCheck,
                        entered_at_ms: now,
                        cause: next_cause,
                        forensic_bundle_id: forensic_bundle_id.clone(),
                    };
                    actions.push(WatchdogAction::CheckPipeLeakAndAbortReaders);
                }
                _ => {}
            }
            return actions;
        }

        actions.push(WatchdogAction::EmitHealth(Box::new(health)));

        // F1-H5: Soft warning when approaching snoozeable `max_wall_ms` ceiling
        // (fixed-point integer math: `elapsed_ms >= (max_wall_ms * ratio_milli) / 1000`).
        if let Some(max_wall_ms) = self.config.liveness.max_wall_ms
            && !self.wall_soft_warned
            && !snooze_active
            && cls.tier != LivenessTier::ConfirmedWedged
        {
            let warn_at = max_wall_ms
                .saturating_mul(u64::from(self.config.liveness.wall_soft_warn_ratio_milli))
                / 1_000;
            if cls.elapsed_ms >= warn_at && warn_at > 0 {
                self.wall_soft_warned = true;
                actions.push(WatchdogAction::SoftWarn {
                    cause: SubprocessStuckCause::WallClockCeiling,
                    message: format!(
                        "subprocess approaching max_wall_ms ceiling ({}ms / {}ms); call agent.snooze_grace to extend",
                        cls.elapsed_ms, max_wall_ms
                    ),
                });
            }
        }

        match cls.tier {
            LivenessTier::Active => {
                self.last_progress_at_ms = now;
                self.state = WatchdogState::Running {
                    started_at_ms: self.started_at_ms,
                    last_progress_at_ms: now,
                };
            }
            LivenessTier::SlowActive => {
                self.last_progress_at_ms = now;
                let proc_name = cls.primary_comm.as_deref().unwrap_or("process");
                let summary = match cls.cpu_pct_x10 {
                    Some(cpu) => format!("{proc_name} {}% CPU", cpu / 10),
                    None => proc_name.to_owned(),
                };
                self.state = WatchdogState::SlowActive {
                    since_ms: now,
                    summary,
                };
            }
            LivenessTier::ResourceStarved => {
                self.state = WatchdogState::ResourceStarved {
                    since_ms: now,
                    psi_summary: cls
                        .psi_summary
                        .clone()
                        .unwrap_or_else(|| "resource pressure".to_owned()),
                };
            }
            LivenessTier::WaitingExternal => {
                let reason = format!("{:?}", cls.wait_reason);
                self.state = WatchdogState::WaitingExternal {
                    since_ms: now,
                    reason,
                };
            }
            LivenessTier::SuspectedQuiescent => {
                let cause_hint = cls
                    .stuck_cause
                    .unwrap_or(SubprocessStuckCause::UnknownQuiescent);
                let since_ms = match self.state {
                    WatchdogState::SuspectedQuiescent { since_ms, .. } => since_ms,
                    _ => now,
                };
                self.state = WatchdogState::SuspectedQuiescent {
                    since_ms,
                    consecutive_windows: cls.quiescent_windows,
                    primary_leaf: cls.primary_leaf,
                    cause_hint,
                };
            }
            LivenessTier::ConfirmedWedged => {
                let cause = cls
                    .stuck_cause
                    .unwrap_or(SubprocessStuckCause::UnknownQuiescent);
                let fault_class = cls.fault_class.unwrap_or_else(|| cause.to_fault_class());

                match self.state.clone() {
                    WatchdogState::SoftWarned {
                        warned_at_ms,
                        stdin_closed_at_ms,
                        ..
                    } => {
                        // Never auto-kill in Observe mode, under GraceSnooze, or under Partial
                        // completeness (except deterministic Track-A physical faults:
                        // max_wall_ms, StoppedProcess, or wchan-verified StdinBlocked).
                        let has_wchan_verified_stdin = cause == SubprocessStuckCause::StdinBlocked
                            && sample.nodes.values().any(|n| {
                                n.threads.as_available().is_some_and(|ts| {
                                    ts.iter().any(|t| {
                                        t.blocked_on_stdin_pipe.is_some()
                                            && t.wchan.as_available().is_some()
                                    })
                                })
                            });
                        let partial_blocked = sample.completeness == SignalCompleteness::Partial
                            && !(matches!(
                                cause,
                                SubprocessStuckCause::WallClockCeiling
                                    | SubprocessStuckCause::StoppedProcess
                            ) || has_wchan_verified_stdin)
                            && !self.config.liveness.allow_partial_auto_confirm;
                        if !self.effective_enforcing() || snooze_active || partial_blocked {
                            return actions;
                        }

                        // INV-S1 + F1-C5: Require forensic capture attempt (`Committed` OR `Degraded`)
                        // before emitting SIGTERM!
                        let Some(bundle) = self.forensic_bundle.as_ref() else {
                            return actions;
                        };

                        // Foreground non-interactive stdin close grace before SIGTERM.
                        if cause == SubprocessStuckCause::StdinBlocked
                            && !self.is_background
                            && stdin_closed_at_ms.is_none()
                        {
                            self.state = WatchdogState::SoftWarned {
                                warned_at_ms,
                                cause,
                                stdin_closed_at_ms: Some(now),
                            };
                            actions.push(WatchdogAction::CloseStdinIfForegroundPrompt);
                            return actions;
                        }

                        let gate_ms = match stdin_closed_at_ms {
                            Some(closed_at) => {
                                now.saturating_sub(closed_at) >= self.config.stdin_eof_grace_ms
                            }
                            None => {
                                now.saturating_sub(warned_at_ms)
                                    >= self.config.soft_warn_to_sigterm_ms
                            }
                        };

                        if gate_ms {
                            let send_sigcont = cause == SubprocessStuckCause::StoppedProcess;
                            self.state = WatchdogState::Escalating {
                                level: EscalationLevel::SigTerm,
                                entered_at_ms: now,
                                cause,
                                forensic_bundle_id: bundle.bundle_id.clone(),
                            };
                            actions.push(WatchdogAction::SendSigTerm {
                                targets: self.last_targets.clone(),
                                send_sigcont,
                            });
                        }
                    }
                    _ => {
                        // Enter Level 1: SoftWarn + Stage-3 Forensic Capture (0 kill!).
                        self.output.flush_pending(now);
                        let tail = self
                            .output
                            .build_deduplicated_tail(self.config.report_tail_max_bytes);
                        let proc_desc = cls.primary_comm.as_deref().unwrap_or("subprocess");
                        let wchan_desc = cls.primary_wchan.as_deref().unwrap_or("unknown");
                        self.state = WatchdogState::SoftWarned {
                            warned_at_ms: now,
                            cause,
                            stdin_closed_at_ms: None,
                        };
                        actions.push(WatchdogAction::CaptureForensics {
                            cause,
                            fault_class,
                            deduplicated_tail: tail,
                        });
                        actions.push(WatchdogAction::SoftWarn {
                            cause,
                            message: format!(
                                "subprocess `{proc_desc}` confirmed wedged ({}, wchan={wchan_desc})",
                                cause.as_str()
                            ),
                        });
                    }
                }
            }
        }

        actions
    }

    fn build_stuck_report(
        &self,
        cause: SubprocessStuckCause,
        escalation: EscalationLevel,
    ) -> SubprocessStuckReport {
        let cls = self.last_classification.as_ref();
        let bundle = self.forensic_bundle.as_ref();
        let deduplicated_tail = bundle
            .map(|b| b.deduplicated_tail.clone())
            .filter(|t| !t.is_empty())
            .unwrap_or_else(|| {
                self.output
                    .build_deduplicated_tail(self.config.report_tail_max_bytes)
            });

        let suggested_next_step = match cause {
            SubprocessStuckCause::DeadlockFutex | SubprocessStuckCause::NextestWrapperStall => {
                "Inspect the deadlocked leaf process/test (blocked in futex/wait), check async mutex or barrier ordering, and re-run with a focused test filter and debug logging.".to_owned()
            }
            SubprocessStuckCause::StdinBlocked => {
                "Command blocked awaiting interactive stdin; pass non-interactive flags (or redirect </dev/null) before retrying.".to_owned()
            }
            SubprocessStuckCause::UnkillableDState => {
                "Process survived SIGKILL in uninterruptible kernel sleep (STAT D); do NOT blindly retry — inspect host disk/NFS/FUSE health first.".to_owned()
            }
            SubprocessStuckCause::WallClockCeiling => {
                "Command exceeded max_wall_ms ceiling (possible infinite spinloop); inspect CPU hotspot or extend grace snooze if legitimate.".to_owned()
            }
            SubprocessStuckCause::StoppedProcess => {
                "Process was stopped (STAT T / SIGSTOP) without an attached debugger; verify job-control or terminal signals.".to_owned()
            }
            _ => {
                "Review the captured forensic bundle and deduplicated output tail to diagnose the stall before retrying.".to_owned()
            }
        };

        SubprocessStuckReport {
            cause,
            quiescent_ms: cls.map_or(0, |c| c.quiescent_ms),
            total_elapsed_ms: cls.map_or(0, |c| c.elapsed_ms),
            primary_hung_pid: cls.and_then(|c| c.primary_leaf.map(|id| id.pid)),
            primary_hung_cmdline: cls.and_then(|c| c.primary_cmdline.clone()),
            primary_wchan: cls.and_then(|c| c.primary_wchan.clone()),
            lock_holder_summary: cls.and_then(|c| c.lock_holder_summary.clone()),
            escalation_reached: escalation,
            surviving_pids: self.surviving_pids.clone(),
            leaked_pipe_pids: self.leaked_pipe_pids.clone(),
            forensic_bundle_id: bundle
                .map(|b| b.bundle_id.clone())
                .unwrap_or_else(|| "forensic-unavailable".to_owned()),
            forensic_bundle_path: bundle.and_then(|b| b.bundle_path.clone()),
            forensic_bundle_sha256: bundle.and_then(|b| b.bundle_sha256.clone()),
            forensic_status: bundle.map(|b| b.status.clone()).unwrap_or_else(|| {
                ForensicCaptureStatus::Degraded {
                    reason: "not_captured".to_owned(),
                }
            }),
            deduplicated_tail,
            suggested_next_step,
            worktree_preserved: true,
            enforcement_track: Some(cause.enforcement_track()),
            retryable: cause.to_fault_class().is_retryable(),
        }
    }
}

/// Build deterministic deepest-leaf-first signal targets from a [`ProcessTreeSample`].
fn build_leaf_first_targets(sample: &ProcessTreeSample) -> Vec<SignalTarget> {
    let mut targets: Vec<SignalTarget> = sample
        .nodes
        .values()
        .map(|node| SignalTarget {
            identity: node.identity,
            pgid: node.pgid,
            depth: if node.identity == sample.root {
                0
            } else if node.is_leaf {
                2
            } else {
                1
            },
        })
        .collect();
    // Deepest leaves first (depth descending), deterministic tie-break on identity.
    targets.sort_by(|a, b| {
        b.depth
            .cmp(&a.depth)
            .then_with(|| a.identity.cmp(&b.identity))
    });
    targets
}

/// Render a structured `[SUBPROCESS_STUCK ...]` tool result / background notice (`#17` §2.6).
pub fn format_subprocess_stuck_report(report: &SubprocessStuckReport) -> String {
    let mut out = String::new();
    out.push_str(&format!(
        "[SUBPROCESS_STUCK cause={} quiescent={} elapsed={} escalation={}]\n",
        report.cause.as_str(),
        format_compact_duration_ms(report.quiescent_ms),
        format_compact_duration_ms(report.total_elapsed_ms),
        report.escalation_reached.as_str(),
    ));
    if let Some(pid) = report.primary_hung_pid {
        let wchan = report.primary_wchan.as_deref().unwrap_or("unknown");
        out.push_str(&format!("Hung process: PID {pid} (wchan={wchan})\n"));
    }
    if let Some(cmd) = report.primary_hung_cmdline.as_deref() {
        out.push_str(&format!("Command:      {cmd}\n"));
    }
    if let Some(lock) = report.lock_holder_summary.as_deref() {
        out.push_str(&format!("Lock holder:  {lock}\n"));
    }
    out.push_str(&format!(
        "Worktree:     {}\n",
        if report.worktree_preserved {
            "PRESERVED (uncommitted changes untouched, [D35])"
        } else {
            "SALVAGED"
        }
    ));
    match &report.forensic_status {
        ForensicCaptureStatus::Committed => {
            let path = report
                .forensic_bundle_path
                .as_deref()
                .unwrap_or(&report.forensic_bundle_id);
            let sha = report
                .forensic_bundle_sha256
                .as_deref()
                .unwrap_or("pending");
            out.push_str(&format!("Forensics:    {path} (sha256:{sha})\n"));
        }
        ForensicCaptureStatus::Degraded { reason } => {
            out.push_str(&format!(
                "Forensics:    DEGRADED ({reason}; bundle_id={})\n",
                report.forensic_bundle_id
            ));
        }
    }
    if !report.surviving_pids.is_empty() {
        out.push_str(&format!("Survivors:    {:?}\n", report.surviving_pids));
    }
    if !report.leaked_pipe_pids.is_empty() {
        out.push_str(&format!("Pipe leaks:   {:?}\n", report.leaked_pipe_pids));
    }
    if !report.deduplicated_tail.is_empty() {
        out.push_str("--- last meaningful output (wrapper heartbeats folded) ---\n");
        out.push_str(&report.deduplicated_tail);
        if !report.deduplicated_tail.ends_with('\n') {
            out.push('\n');
        }
    }
    out.push_str("--- suggested next step ---\n");
    out.push_str(&report.suggested_next_step);
    out
}

pub(crate) fn format_compact_duration_ms(ms: u64) -> String {
    let total_secs = ms / 1_000;
    if total_secs < 60 {
        format!("{total_secs}s")
    } else if total_secs < 3_600 {
        let mins = total_secs / 60;
        let secs = total_secs % 60;
        if secs == 0 {
            format!("{mins}m")
        } else {
            format!("{mins}m{secs}s")
        }
    } else {
        let hours = total_secs / 3_600;
        let mins = (total_secs % 3_600) / 60;
        format!("{hours}h{mins}m")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn heartbeat_filter_detects_nextest_slow_and_cr_spinners_and_folds_tail() {
        assert_eq!(
            parse_nextest_slow_heartbeat("        SLOW [> 60.000s] (1/4) epsilon-daemon test_a")
                .as_deref(),
            Some("60.000s")
        );
        assert_eq!(
            parse_nextest_slow_heartbeat("SLOW [>36600.000s] test_b").as_deref(),
            Some("36600.000s")
        );
        assert!(is_pure_cr_spinner_line("\r⠋ "));
        assert!(!is_wrapper_heartbeat_line(
            "        PASS [   0.294s] (1/4) reactive_swarm_events"
        ));

        let mut tracker = OutputActivityTracker::new(1_000, 1_024);
        tracker.ingest_chunk("PASS [0.294s] (1/4) test_one\n", 2_000);
        assert!(tracker.meaningful_bytes_total > 0);
        let meaningful_after_pass = tracker.meaningful_bytes_total;
        for i in 1..=610u64 {
            let line = format!(
                "        SLOW [> {}.000s] epsilon-daemon hung_test\n",
                i * 60
            );
            tracker.ingest_chunk(&line, 2_000 + i * 60_000);
        }
        assert_eq!(tracker.meaningful_bytes_total, meaningful_after_pass);
        assert_eq!(tracker.last_meaningful_output_ms, 2_000);
        assert_eq!(tracker.wrapper_heartbeat_lines, 610);

        let tail = tracker.build_deduplicated_tail(4_096);
        assert!(tail.contains("PASS [0.294s] (1/4) test_one"));
        assert!(tail.contains("[folded 610 identical nextest SLOW warnings: 60.000s..36600.000s]"));
    }
}
