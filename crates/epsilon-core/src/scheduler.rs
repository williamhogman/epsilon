use std::collections::BTreeMap;
use std::sync::Arc;

use epsilon_proto::{
    BoardEntry, BoardEventKind, ScheduleId, ScheduleInfo, ScheduleKind, SessionId, SwarmId,
};
use serde::{Deserialize, Serialize};

use crate::error::{CoreError, CoreResult};
use crate::seams::{Clock, RngSource, WorkspaceFs};

/// Parsed 5-field standard cron expression (`minute hour day-of-month month day-of-week`) in UTC.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CronExpr {
    raw: String,
    minute: CronField,
    hour: CronField,
    day_of_month: CronField,
    month: CronField,
    day_of_week: CronField,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct CronField {
    mask: u64,
    is_wildcard: bool,
}

impl CronField {
    fn matches(&self, value: u8) -> bool {
        value < 64 && ((self.mask >> value) & 1) == 1
    }
}

impl CronExpr {
    /// Parse a standard 5-field cron expression (`min hour dom month dow`), failing closed on any
    /// syntax or range error (`PR-08`).
    pub fn parse(expr: &str) -> CoreResult<Self> {
        let fields: Vec<&str> = expr.split_whitespace().collect();
        if fields.len() != 5 {
            return Err(CoreError::InvalidEntry(format!(
                "cron expression '{expr}' must have exactly 5 whitespace-separated fields (got {})",
                fields.len()
            )));
        }

        let minute = parse_cron_field(fields[0], 0, 59, false, "minute")?;
        let hour = parse_cron_field(fields[1], 0, 23, false, "hour")?;
        let day_of_month = parse_cron_field(fields[2], 1, 31, false, "day-of-month")?;
        let month = parse_cron_field(fields[3], 1, 12, false, "month")?;
        let day_of_week = parse_cron_field(fields[4], 0, 7, true, "day-of-week")?;

        Ok(Self {
            raw: expr.trim().to_owned(),
            minute,
            hour,
            day_of_month,
            month,
            day_of_week,
        })
    }

    /// Return the normalized source expression string.
    pub fn as_str(&self) -> &str {
        &self.raw
    }

    /// Compute the next UTC timestamp in milliseconds strictly after `after_ms`.
    ///
    /// Returns `None` if no calendar date matches within 8 years (for example Feb 31).
    pub fn next_fire_after(&self, after_ms: u64) -> Option<u64> {
        let next_minute_epoch = after_ms.checked_div(60_000)?.checked_add(1)?;
        let start_days = (next_minute_epoch / 1_440) as i64;
        let rem_mins = (next_minute_epoch % 1_440) as u32;
        let (mut year, mut month, mut day) = civil_from_days(start_days);
        let mut hour = (rem_mins / 60) as u8;
        let mut minute = (rem_mins % 60) as u8;

        let max_year = year.saturating_add(8);

        while year <= max_year {
            if !self.month.matches(month) {
                month += 1;
                if month > 12 {
                    month = 1;
                    year += 1;
                }
                day = 1;
                hour = 0;
                minute = 0;
                continue;
            }

            let dim = days_in_month(year, month);
            if day > dim {
                month += 1;
                if month > 12 {
                    month = 1;
                    year += 1;
                }
                day = 1;
                hour = 0;
                minute = 0;
                continue;
            }

            let days = days_from_civil(year, month, day);
            let dow = (days + 4).rem_euclid(7) as u8; // 0 = Sunday .. 6 = Saturday
            let day_matches = if !self.day_of_month.is_wildcard && !self.day_of_week.is_wildcard {
                self.day_of_month.matches(day) || self.day_of_week.matches(dow)
            } else {
                self.day_of_month.matches(day) && self.day_of_week.matches(dow)
            };

            if !day_matches {
                day += 1;
                hour = 0;
                minute = 0;
                continue;
            }

            if !self.hour.matches(hour) {
                hour += 1;
                if hour > 23 {
                    hour = 0;
                    day += 1;
                }
                minute = 0;
                continue;
            }

            if !self.minute.matches(minute) {
                minute += 1;
                if minute > 59 {
                    minute = 0;
                    hour += 1;
                    if hour > 23 {
                        hour = 0;
                        day += 1;
                    }
                }
                continue;
            }

            let total_secs = days
                .checked_mul(86_400)?
                .checked_add(i64::from(hour) * 3_600)?
                .checked_add(i64::from(minute) * 60)?;
            let total_secs_u64 = u64::try_from(total_secs).ok()?;
            return total_secs_u64.checked_mul(1_000);
        }

        None
    }
}

fn parse_cron_field(
    token: &str,
    min: u8,
    max: u8,
    wrap_sunday: bool,
    label: &str,
) -> CoreResult<CronField> {
    if token.is_empty() {
        return Err(CoreError::InvalidEntry(format!("empty cron {label} field")));
    }
    let is_wildcard = token == "*";
    let mut mask = 0u64;

    for part in token.split(',') {
        if part.is_empty() {
            return Err(CoreError::InvalidEntry(format!(
                "empty list element in cron {label} field '{token}'"
            )));
        }
        let (range_part, step) = match part.split_once('/') {
            Some((lhs, rhs)) => {
                let s: u8 = rhs.parse().map_err(|_| {
                    CoreError::InvalidEntry(format!(
                        "invalid step '{rhs}' in cron {label} field '{token}'"
                    ))
                })?;
                if s == 0 {
                    return Err(CoreError::InvalidEntry(format!(
                        "step must be >= 1 in cron {label} field '{token}'"
                    )));
                }
                (lhs, s)
            }
            None => (part, 1u8),
        };

        let (start, end) = if range_part == "*" {
            (min, if wrap_sunday { 6 } else { max })
        } else if let Some((a_str, b_str)) = range_part.split_once('-') {
            let a = parse_bound_u8(a_str, min, max, label, token)?;
            let b = parse_bound_u8(b_str, min, max, label, token)?;
            if a > b {
                return Err(CoreError::InvalidEntry(format!(
                    "reversed range '{range_part}' in cron {label} field '{token}'"
                )));
            }
            (a, b)
        } else {
            let a = parse_bound_u8(range_part, min, max, label, token)?;
            if part.contains('/') {
                let start = if wrap_sunday && a == 7 { 0 } else { a };
                (start, if wrap_sunday { 6 } else { max })
            } else {
                (a, a)
            }
        };

        let mut val = start;
        loop {
            let normalized = if wrap_sunday && val == 7 { 0 } else { val };
            mask |= 1u64 << normalized;
            match val.checked_add(step) {
                Some(next) if next <= end => val = next,
                _ => break,
            }
        }
    }

    if mask == 0 {
        return Err(CoreError::InvalidEntry(format!(
            "cron {label} field '{token}' matched no values"
        )));
    }

    Ok(CronField { mask, is_wildcard })
}

fn parse_bound_u8(raw: &str, min: u8, max: u8, label: &str, full: &str) -> CoreResult<u8> {
    let val: u8 = raw.parse().map_err(|_| {
        CoreError::InvalidEntry(format!(
            "invalid integer '{raw}' in cron {label} field '{full}'"
        ))
    })?;
    if val < min || val > max {
        return Err(CoreError::InvalidEntry(format!(
            "value {val} out of range [{min}..={max}] in cron {label} field '{full}'"
        )));
    }
    Ok(val)
}

fn is_leap_year(year: i32) -> bool {
    (year % 4 == 0 && year % 100 != 0) || (year % 400 == 0)
}

fn days_in_month(year: i32, month: u8) -> u8 {
    match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 => {
            if is_leap_year(year) {
                29
            } else {
                28
            }
        }
        _ => 0,
    }
}

/// Howard Hinnant's civil-from-days conversion (days since 1970-01-01 -> UTC Y-M-D).
fn civil_from_days(z: i64) -> (i32, u8, u8) {
    let z = z + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = (y + if m <= 2 { 1 } else { 0 }) as i32;
    (year, m as u8, d as u8)
}

/// Howard Hinnant's days-from-civil conversion (UTC Y-M-D -> days since 1970-01-01).
fn days_from_civil(year: i32, month: u8, day: u8) -> i64 {
    let y = i64::from(year) - if month <= 2 { 1 } else { 0 };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = (y - era * 400) as u64;
    let m = u64::from(month);
    let d = u64::from(day);
    let doy = (153 * (if m > 2 { m - 3 } else { m + 9 }) + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe as i64 - 719_468
}

/// Trigger emitted by `Scheduler::tick` when a timer, cron job, or stall monitor fires.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum SchedulerTrigger {
    ScheduleFired {
        schedule_id: ScheduleId,
        session_id: SessionId,
        prompt: String,
        fired_at_ms: u64,
    },
    SwarmStallCheck {
        swarm_id: SwarmId,
        coordinator_session_id: SessionId,
        stalled_for_ms: u64,
        fired_at_ms: u64,
    },
    /// 2nd-tier deterministic upward escalation emitted when a swarm remains stalled with open
    /// work for another `timeout_ms` after coordinator-first `SwarmStallCheck` (Phase 1, zero
    /// automatic upward LLM wakes).
    SwarmStallEscalation {
        swarm_id: SwarmId,
        coordinator_session_id: SessionId,
        waiting_since_ms: u64,
        stalled_for_ms: u64,
        fired_at_ms: u64,
    },
}

impl SchedulerTrigger {
    /// Canonical typed [`BoardEventKind`] corresponding to this trigger (`OPP-13`, ADR 0021).
    pub const fn board_event_kind(&self) -> BoardEventKind {
        match self {
            Self::ScheduleFired { .. } => BoardEventKind::ScheduleFired,
            Self::SwarmStallCheck { .. } | Self::SwarmStallEscalation { .. } => {
                BoardEventKind::StallDetected
            }
        }
    }

    /// Build the canonical `(event_kind, summary, details)` tuple for emitting a typed Board Event
    /// onto a Scope/Swarm Board (`OPP-13`, `PR-01`, ADR 0021).
    pub fn to_board_event(&self) -> (BoardEventKind, String, BTreeMap<String, String>) {
        let mut details = BTreeMap::new();
        match self {
            Self::ScheduleFired {
                schedule_id,
                session_id,
                prompt,
                fired_at_ms,
            } => {
                details.insert("schedule_id".to_owned(), schedule_id.as_str().to_owned());
                details.insert("session_id".to_owned(), session_id.as_str().to_owned());
                details.insert("fired_at_ms".to_owned(), fired_at_ms.to_string());
                (
                    BoardEventKind::ScheduleFired,
                    format!("Schedule '{schedule_id}' fired: {prompt}"),
                    details,
                )
            }
            Self::SwarmStallCheck {
                swarm_id,
                coordinator_session_id,
                stalled_for_ms,
                fired_at_ms,
            } => {
                details.insert("swarm_id".to_owned(), swarm_id.as_str().to_owned());
                details.insert(
                    "coordinator_session_id".to_owned(),
                    coordinator_session_id.as_str().to_owned(),
                );
                details.insert("stalled_for_ms".to_owned(), stalled_for_ms.to_string());
                details.insert("fired_at_ms".to_owned(), fired_at_ms.to_string());
                (
                    BoardEventKind::StallDetected,
                    format!(
                        "Swarm '{swarm_id}' stalled: all active members waiting for {stalled_for_ms}ms"
                    ),
                    details,
                )
            }
            Self::SwarmStallEscalation {
                swarm_id,
                coordinator_session_id,
                waiting_since_ms,
                stalled_for_ms,
                fired_at_ms,
            } => {
                details.insert("swarm_id".to_owned(), swarm_id.as_str().to_owned());
                details.insert(
                    "coordinator_session_id".to_owned(),
                    coordinator_session_id.as_str().to_owned(),
                );
                details.insert("waiting_since_ms".to_owned(), waiting_since_ms.to_string());
                details.insert("stalled_for_ms".to_owned(), stalled_for_ms.to_string());
                details.insert("fired_at_ms".to_owned(), fired_at_ms.to_string());
                details.insert("escalated_to_user".to_owned(), "true".to_owned());
                (
                    BoardEventKind::StallDetected,
                    format!(
                        "Swarm '{swarm_id}' remains stalled ({stalled_for_ms}ms) after coordinator check; escalated to @user"
                    ),
                    details,
                )
            }
        }
    }
}

/// Single-source-of-truth durable stall monitor state machine shared by `Scheduler` and
/// `SwarmManager` (`OPP-13`, ADR 0007, ADR 0021).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StallMonitorEntry {
    pub swarm_id: SwarmId,
    pub coordinator_session_id: SessionId,
    pub timeout_ms: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub waiting_since_ms: Option<u64>,
    /// Set to `true` after a `SwarmStallCheck` / `StallDetected` fires so the monitor does not
    /// re-arm endlessly while idle until genuine new board or worker activity occurs.
    #[serde(default)]
    pub fired: bool,
    /// Timestamp when coordinator-first `SwarmStallCheck` was emitted for the current stall episode.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub coordinator_notified_at_ms: Option<u64>,
    /// Set to `true` once 2nd-tier deterministic `@user` escalation has fired for this stall episode.
    #[serde(default)]
    pub escalated_to_user: bool,
    /// Original `waiting_since_ms` that initiated the current stall episode (used as deterministic
    /// `dedup_key` suffix `stall:<swarm_id>:<waiting_since>`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub initial_waiting_since_ms: Option<u64>,
    /// Snapshot of whether the swarm is currently all-waiting with open work (prevents escalating
    /// if the swarm finished work or is actively running).
    #[serde(default)]
    pub currently_waiting_with_open_work: bool,
    /// True iff the swarm currently has genuine unresolved work (open non-user-blocking cards,
    /// active/dispatched workers, unacked faults, or non-system board work) warranting 2nd-tier
    /// `@user` escalation. Unstarted idle workers with zero evidence of work stay `false`.
    #[serde(default)]
    pub escalation_eligible: bool,
}

impl StallMonitorEntry {
    /// Construct a new stall monitor entry, failing closed if `timeout_ms == 0` (`PR-08`).
    pub fn new(
        swarm_id: SwarmId,
        coordinator_session_id: SessionId,
        timeout_ms: u64,
    ) -> CoreResult<Self> {
        if timeout_ms == 0 {
            return Err(CoreError::InvalidEntry(
                "stall monitor timeout_ms must be > 0".to_owned(),
            ));
        }
        Ok(Self {
            swarm_id,
            coordinator_session_id,
            timeout_ms,
            waiting_since_ms: None,
            fired: false,
            coordinator_notified_at_ms: None,
            escalated_to_user: false,
            initial_waiting_since_ms: None,
            currently_waiting_with_open_work: false,
            escalation_eligible: false,
        })
    }

    /// Clear the one-shot `fired` and `escalated_to_user` latches upon genuine new swarm activity.
    pub fn notify_activity(&mut self) {
        self.fired = false;
        self.waiting_since_ms = None;
        self.coordinator_notified_at_ms = None;
        self.escalated_to_user = false;
        self.initial_waiting_since_ms = None;
        self.currently_waiting_with_open_work = false;
        self.escalation_eligible = false;
    }

    /// Mark the current stall episode as escalated to `@user` so subsequent ticks never re-emit.
    pub fn mark_escalated(&mut self) {
        self.fired = true;
        self.escalated_to_user = true;
        self.waiting_since_ms = None;
    }

    /// Arm or disarm the stall timer according to whether all active members are waiting with open
    /// work. Never re-arms `SwarmStallCheck` while `fired == true`.
    ///
    /// Fails closed on 2nd-tier `@user` escalation (`escalation_eligible = false`); callers that
    /// have verified genuine unresolved work must call [`Self::report_waiting_with_escalation`].
    pub fn report_waiting(&mut self, all_waiting: bool, has_open_work: bool, now_ms: u64) {
        self.report_waiting_with_escalation(all_waiting, has_open_work, false, now_ms);
    }

    /// Arm or disarm the stall timer and explicitly specify whether the swarm has genuine
    /// unresolved work eligible for 2nd-tier `@user` escalation.
    pub fn report_waiting_with_escalation(
        &mut self,
        all_waiting: bool,
        has_open_work: bool,
        escalation_eligible: bool,
        now_ms: u64,
    ) {
        self.currently_waiting_with_open_work = all_waiting && has_open_work;
        self.escalation_eligible = all_waiting && has_open_work && escalation_eligible;
        if all_waiting && has_open_work {
            if !self.fired && self.waiting_since_ms.is_none() {
                self.waiting_since_ms = Some(now_ms);
            }
        } else {
            self.waiting_since_ms = None;
            if !has_open_work {
                self.coordinator_notified_at_ms = None;
                self.initial_waiting_since_ms = None;
            }
        }
    }

    /// Evaluate the 1st-tier coordinator stall check against `now_ms`. When elapsed waiting time
    /// reaches `timeout_ms`, latches `fired = true`, records `coordinator_notified_at_ms = Some(now_ms)`,
    /// clears `waiting_since_ms`, and returns `Some(elapsed_ms)`.
    pub fn check_elapsed(&mut self, now_ms: u64) -> Option<u64> {
        let since_ms = self.waiting_since_ms?;
        let elapsed = now_ms.saturating_sub(since_ms);
        if elapsed >= self.timeout_ms {
            self.waiting_since_ms = None;
            self.fired = true;
            self.coordinator_notified_at_ms = Some(now_ms);
            self.initial_waiting_since_ms = Some(since_ms);
            Some(elapsed)
        } else {
            None
        }
    }

    /// Evaluate the 2nd-tier deterministic `@user` escalation against `now_ms`.
    ///
    /// Deliberately **read-only** for crash/restart durability: does NOT set `escalated_to_user = true`
    /// inside `tick()`. Callers MUST append the durable deduplicated `@user` Alert Card FIRST and
    /// ONLY call [`Self::mark_escalated`] + persist `scheduler.json` AFTER the durable Card append
    /// succeeds. If a crash happens before Card append, restart retries cleanly; if a crash happens
    /// between Card append and scheduler save, restart retries and `dedup_key` prevents duplicates.
    ///
    /// Returns `Some((waiting_since_ms, total_stalled_ms))`.
    pub fn check_escalation(&self, now_ms: u64) -> Option<(u64, u64)> {
        if !self.fired
            || self.escalated_to_user
            || !self.currently_waiting_with_open_work
            || !self.escalation_eligible
        {
            return None;
        }
        let notified_at = self.coordinator_notified_at_ms?;
        if now_ms.saturating_sub(notified_at) >= self.timeout_ms {
            let waiting_since = self
                .initial_waiting_since_ms
                .unwrap_or_else(|| notified_at.saturating_sub(self.timeout_ms));
            let total_stalled = now_ms.saturating_sub(waiting_since);
            Some((waiting_since, total_stalled))
        } else {
            None
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct PersistedSchedulerState {
    schedules: Vec<ScheduleInfo>,
    stall_monitors: Vec<StallMonitorEntry>,
}

#[derive(Debug, Clone)]
struct ScheduleEntry {
    info: ScheduleInfo,
    cron: Option<CronExpr>,
}

/// Pure deterministic scheduler behind `Clock` and `RngSource` supporting `Once` timers
/// (with `cancel_on`), 5-field `Cron` expressions, and swarm stall monitors (`PR-01`, `PR-06`, ADR 0007).
pub struct Scheduler {
    clock: Arc<dyn Clock>,
    rng: Arc<dyn RngSource>,
    schedules: BTreeMap<ScheduleId, ScheduleEntry>,
    stall_monitors: BTreeMap<SwarmId, StallMonitorEntry>,
}

impl Scheduler {
    pub fn new(clock: Arc<dyn Clock>, rng: Arc<dyn RngSource>) -> Self {
        Self {
            clock,
            rng,
            schedules: BTreeMap::new(),
            stall_monitors: BTreeMap::new(),
        }
    }

    /// Schedule a one-shot timer firing `duration_ms` from `clock.now_ms()`.
    ///
    /// When `cancel_on` is `Some("any")`, any incoming message to `session_id` cancels the timer
    /// early; when `Some("<sender>")`, a message from `<sender>` cancels it early.
    pub fn schedule_once(
        &mut self,
        session_id: SessionId,
        duration_ms: u64,
        prompt: impl Into<String>,
        cancel_on: Option<String>,
    ) -> CoreResult<ScheduleInfo> {
        let prompt = prompt.into();
        if prompt.trim().is_empty() {
            return Err(CoreError::InvalidEntry(
                "schedule prompt must not be empty".to_owned(),
            ));
        }
        let now_ms = self.clock.now_ms();
        let fire_at_ms = now_ms.saturating_add(duration_ms);
        let id = ScheduleId::from(self.rng.next_id("sched"));
        let info = ScheduleInfo {
            id: id.clone(),
            session_id,
            kind: ScheduleKind::Once {
                fire_at_ms,
                cancel_on,
            },
            prompt,
            runs: 0,
            active: true,
            created_at_ms: now_ms,
            next_fire_at_ms: Some(fire_at_ms),
        };
        self.schedules.insert(
            id,
            ScheduleEntry {
                info: info.clone(),
                cron: None,
            },
        );
        Ok(info)
    }

    /// Schedule a recurring 5-field UTC cron job (`min hour dom month dow`) with optional `max_runs`.
    pub fn schedule_cron(
        &mut self,
        session_id: SessionId,
        expression: impl Into<String>,
        prompt: impl Into<String>,
        max_runs: Option<u64>,
    ) -> CoreResult<ScheduleInfo> {
        let prompt = prompt.into();
        if prompt.trim().is_empty() {
            return Err(CoreError::InvalidEntry(
                "schedule prompt must not be empty".to_owned(),
            ));
        }
        if max_runs == Some(0) {
            return Err(CoreError::InvalidEntry(
                "cron max_runs must be >= 1 when specified".to_owned(),
            ));
        }
        let expr_str = expression.into();
        let parsed = CronExpr::parse(&expr_str)?;
        let now_ms = self.clock.now_ms();
        let next_fire = parsed.next_fire_after(now_ms).ok_or_else(|| {
            CoreError::InvalidEntry(format!(
                "cron expression '{expr_str}' has no upcoming fire date"
            ))
        })?;
        let id = ScheduleId::from(self.rng.next_id("sched"));
        let info = ScheduleInfo {
            id: id.clone(),
            session_id,
            kind: ScheduleKind::Cron {
                expression: parsed.as_str().to_owned(),
                max_runs,
            },
            prompt,
            runs: 0,
            active: true,
            created_at_ms: now_ms,
            next_fire_at_ms: Some(next_fire),
        };
        self.schedules.insert(
            id,
            ScheduleEntry {
                info: info.clone(),
                cron: Some(parsed),
            },
        );
        Ok(info)
    }

    /// Look up a schedule by ID.
    pub fn get(&self, id: &ScheduleId) -> Option<&ScheduleInfo> {
        self.schedules.get(id).map(|e| &e.info)
    }

    /// List all schedules (optionally filtered to one `session_id`) in deterministic `ScheduleId` order.
    pub fn list(&self, session_id: Option<&SessionId>) -> Vec<ScheduleInfo> {
        self.schedules
            .values()
            .filter(|e| session_id.is_none_or(|sid| &e.info.session_id == sid))
            .map(|e| e.info.clone())
            .collect()
    }

    /// Cancel an existing schedule by ID, returning `(updated_info, was_active)` where
    /// `was_active` is `true` iff this call transitioned the schedule from active to inactive
    /// (`SCHED-02`).
    pub fn cancel_with_status(&mut self, id: &ScheduleId) -> CoreResult<(ScheduleInfo, bool)> {
        let entry = self
            .schedules
            .get_mut(id)
            .ok_or_else(|| CoreError::NotFound(format!("schedule '{id}'")))?;
        let was_active = entry.info.active;
        entry.info.active = false;
        entry.info.next_fire_at_ms = None;
        Ok((entry.info.clone(), was_active))
    }

    /// Cancel an existing schedule by ID.
    pub fn cancel(&mut self, id: &ScheduleId) -> CoreResult<ScheduleInfo> {
        self.cancel_with_status(id).map(|(info, _)| info)
    }

    /// Roll back a single counted run when firing delivery failed because the target session
    /// could not be loaded (`SCHED-01`).
    pub fn rollback_undelivered_run(&mut self, id: &ScheduleId) -> bool {
        if let Some(entry) = self.schedules.get_mut(id) {
            entry.info.runs = entry.info.runs.saturating_sub(1);
            true
        } else {
            false
        }
    }

    /// Cancel matching `Once` timers (`cancel_on = "any"` or `cancel_on = sender`) only if the
    /// scheduler receives this notification before their deadline.
    pub fn notify_message(&mut self, session_id: &SessionId, sender: &str) -> Vec<ScheduleId> {
        self.cancel_matching_once(session_id, |cond| cond == "any" || cond == sender)
    }

    /// Notify the scheduler that a canonical [`BoardEntry`] (including `Card`, `CardResponse`,
    /// `Resolve`, or typed `BoardEventKind` Event) arrived for `session_id` (`OPP-13`, ADR 0021).
    ///
    /// Only notifications received before the deadline can cancel a timer, regardless of the
    /// entry timestamp. Internal `CardTriage` snooze/unsnooze ops never cancel worker timers.
    /// Typed Board Events match `cancel_on = "event:<event_kind>"`, `cancel_on = "<event_kind>"`,
    /// `cancel_on = "any"`, or `cancel_on = entry.from`.
    pub fn notify_board_entry(
        &mut self,
        session_id: &SessionId,
        entry: &BoardEntry,
    ) -> Vec<ScheduleId> {
        if crate::swarm::extract_card_triage(entry).is_some() {
            return Vec::new();
        }
        let event_kind = crate::swarm::extract_board_event(entry).map(|ev| ev.event_kind);
        let sender = entry.from.as_str();
        self.cancel_matching_once(session_id, |cond| {
            if cond == "any" || cond == sender {
                return true;
            }
            if let Some(kind) = event_kind {
                let kind_str = kind.as_str();
                if cond == kind_str
                    || cond
                        .strip_prefix("event:")
                        .is_some_and(|suffix| suffix == kind_str)
                {
                    return true;
                }
            }
            false
        })
    }

    fn cancel_matching_once<F>(&mut self, session_id: &SessionId, predicate: F) -> Vec<ScheduleId>
    where
        F: Fn(&str) -> bool,
    {
        let now_ms = self.clock.now_ms();
        let mut cancelled = Vec::new();
        for (id, entry) in &mut self.schedules {
            if !entry.info.active || &entry.info.session_id != session_id {
                continue;
            }
            if let ScheduleKind::Once {
                fire_at_ms,
                cancel_on: Some(cond),
            } = &entry.info.kind
                && now_ms < *fire_at_ms
                && predicate(cond)
            {
                entry.info.active = false;
                entry.info.next_fire_at_ms = None;
                cancelled.push(id.clone());
            }
        }
        cancelled
    }

    /// Register or update a stall monitor for a swarm (ADR 0007, OPP-13).
    pub fn register_stall_monitor(
        &mut self,
        swarm_id: SwarmId,
        coordinator_session_id: SessionId,
        timeout_ms: u64,
    ) -> CoreResult<()> {
        let monitor = StallMonitorEntry::new(swarm_id.clone(), coordinator_session_id, timeout_ms)?;
        self.stall_monitors.insert(swarm_id, monitor);
        Ok(())
    }

    /// Remove a swarm stall monitor.
    pub fn remove_stall_monitor(&mut self, swarm_id: &SwarmId) {
        self.stall_monitors.remove(swarm_id);
    }

    /// Inspect a registered swarm stall monitor.
    pub fn stall_monitor(&self, swarm_id: &SwarmId) -> Option<&StallMonitorEntry> {
        self.stall_monitors.get(swarm_id)
    }

    /// Record genuine new swarm activity (new board post or member state/roster change),
    /// clearing the one-shot `fired` latch so a future genuine stall can alert once again.
    pub fn notify_swarm_activity(&mut self, swarm_id: &SwarmId) {
        if let Some(mon) = self.stall_monitors.get_mut(swarm_id) {
            mon.notify_activity();
        }
    }

    /// Return `true` iff `swarm_id` has a persisted, unescalated 2nd-tier stall episode (`fired == true`
    /// && `!escalated_to_user` && `coordinator_notified_at_ms.is_some()` && `currently_waiting_with_open_work`).
    pub fn has_pending_stall_escalation(&self, swarm_id: &SwarmId) -> bool {
        self.stall_monitors.get(swarm_id).is_some_and(|mon| {
            mon.fired
                && !mon.escalated_to_user
                && mon.coordinator_notified_at_ms.is_some()
                && mon.currently_waiting_with_open_work
                && mon.escalation_eligible
        })
    }

    /// Mark a swarm's current stall episode as already escalated to `@user` (for example when the
    /// coordinator session was killed/unavailable during the 1st-tier `SwarmStallCheck`).
    pub fn mark_stall_escalated(&mut self, swarm_id: &SwarmId) {
        if let Some(mon) = self.stall_monitors.get_mut(swarm_id) {
            mon.mark_escalated();
        }
    }

    /// Report whether all active members of a swarm are currently `Waiting` while open work exists.
    ///
    /// Once a `SwarmStallCheck` fires (`fired == true`), this method will NOT re-arm the stall
    /// timer until [`Self::notify_swarm_activity`] clears the latch.
    pub fn report_swarm_waiting(
        &mut self,
        swarm_id: &SwarmId,
        all_waiting: bool,
        has_open_work: bool,
    ) {
        let now_ms = self.clock.now_ms();
        if let Some(mon) = self.stall_monitors.get_mut(swarm_id) {
            mon.report_waiting(all_waiting, has_open_work, now_ms);
        }
    }

    /// Report waiting status AND explicit 2nd-tier unresolved-work escalation eligibility.
    pub fn report_swarm_waiting_with_escalation(
        &mut self,
        swarm_id: &SwarmId,
        all_waiting: bool,
        has_open_work: bool,
        escalation_eligible: bool,
    ) {
        let now_ms = self.clock.now_ms();
        if let Some(mon) = self.stall_monitors.get_mut(swarm_id) {
            mon.report_waiting_with_escalation(
                all_waiting,
                has_open_work,
                escalation_eligible,
                now_ms,
            );
        }
    }

    /// Evaluate the virtual/wall clock and emit all due schedule and stall-monitor triggers in
    /// exact deterministic order (`(fire_at_ms, schedule_id)` followed by `swarm_id`).
    pub fn tick(&mut self) -> Vec<SchedulerTrigger> {
        let now_ms = self.clock.now_ms();
        let mut due: Vec<(u64, ScheduleId)> = self
            .schedules
            .iter()
            .filter_map(|(id, entry)| {
                if entry.info.active
                    && let Some(fire_at) = entry.info.next_fire_at_ms
                    && fire_at <= now_ms
                {
                    Some((fire_at, id.clone()))
                } else {
                    None
                }
            })
            .collect();
        due.sort();

        let mut triggers = Vec::with_capacity(due.len());

        for (_fire_at, id) in due {
            let Some(entry) = self.schedules.get_mut(&id) else {
                continue;
            };
            entry.info.runs = entry.info.runs.saturating_add(1);
            triggers.push(SchedulerTrigger::ScheduleFired {
                schedule_id: entry.info.id.clone(),
                session_id: entry.info.session_id.clone(),
                prompt: entry.info.prompt.clone(),
                fired_at_ms: now_ms,
            });

            match &entry.info.kind {
                ScheduleKind::Once { .. } => {
                    entry.info.active = false;
                    entry.info.next_fire_at_ms = None;
                }
                ScheduleKind::Cron { max_runs, .. } => {
                    if max_runs.is_some_and(|max| entry.info.runs >= max) {
                        entry.info.active = false;
                        entry.info.next_fire_at_ms = None;
                    } else if let Some(ref cron) = entry.cron {
                        entry.info.next_fire_at_ms = cron.next_fire_after(now_ms);
                        if entry.info.next_fire_at_ms.is_none() {
                            entry.info.active = false;
                        }
                    } else {
                        entry.info.active = false;
                        entry.info.next_fire_at_ms = None;
                    }
                }
            }
        }

        // Evaluate swarm stall monitors in deterministic SwarmId order using the unified
        // `StallMonitorEntry` 2-tier state machine (`OPP-13`, Phase 1 Upward Escalation).
        for mon in self.stall_monitors.values_mut() {
            if let Some(elapsed) = mon.check_elapsed(now_ms) {
                triggers.push(SchedulerTrigger::SwarmStallCheck {
                    swarm_id: mon.swarm_id.clone(),
                    coordinator_session_id: mon.coordinator_session_id.clone(),
                    stalled_for_ms: elapsed,
                    fired_at_ms: now_ms,
                });
            } else if let Some((waiting_since_ms, total_stalled_ms)) = mon.check_escalation(now_ms)
            {
                triggers.push(SchedulerTrigger::SwarmStallEscalation {
                    swarm_id: mon.swarm_id.clone(),
                    coordinator_session_id: mon.coordinator_session_id.clone(),
                    waiting_since_ms,
                    stalled_for_ms: total_stalled_ms,
                    fired_at_ms: now_ms,
                });
            }
        }

        triggers
    }

    /// Persist all schedules and stall monitors deterministically to `WorkspaceFs`.
    pub async fn save(&self, fs: &dyn WorkspaceFs, path: &str) -> CoreResult<()> {
        let state = PersistedSchedulerState {
            schedules: self.schedules.values().map(|e| e.info.clone()).collect(),
            stall_monitors: self.stall_monitors.values().cloned().collect(),
        };
        let json = serde_json::to_string_pretty(&state)
            .map_err(|err| CoreError::InvalidEntry(err.to_string()))?;
        fs.write_bytes(path, json.as_bytes()).await
    }

    /// Reload persisted schedules and stall monitors from `WorkspaceFs`, failing closed on corruption.
    pub async fn load(
        clock: Arc<dyn Clock>,
        rng: Arc<dyn RngSource>,
        fs: &dyn WorkspaceFs,
        path: &str,
    ) -> CoreResult<Self> {
        let raw = fs.read_to_string(path).await?;
        let state: PersistedSchedulerState = serde_json::from_str(&raw)
            .map_err(|err| CoreError::InvalidEntry(format!("corrupt scheduler state: {err}")))?;

        let mut scheduler = Self::new(clock, rng);
        for info in state.schedules {
            let cron = match &info.kind {
                ScheduleKind::Cron { expression, .. } => Some(CronExpr::parse(expression)?),
                ScheduleKind::Once { .. } => None,
            };
            scheduler
                .schedules
                .insert(info.id.clone(), ScheduleEntry { info, cron });
        }
        for mon in state.stall_monitors {
            scheduler.stall_monitors.insert(mon.swarm_id.clone(), mon);
        }
        Ok(scheduler)
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicU64, Ordering};

    use epsilon_proto::{BoardEntryKind, BoardPayload, CardKind, CardPayload, CardTriageOp};

    use super::*;
    use crate::swarm::{BOARD_EVENT_TYPE_TAG, BoardEventPayload, CARD_TRIAGE_TYPE_TAG};

    struct TestClock(AtomicU64);
    impl Clock for TestClock {
        fn now_ms(&self) -> u64 {
            self.0.load(Ordering::SeqCst)
        }
    }

    struct TestRng(AtomicU64);
    impl RngSource for TestRng {
        fn next_u64(&self) -> u64 {
            self.0.fetch_add(1, Ordering::SeqCst)
        }
        fn next_id(&self, prefix: &str) -> String {
            format!("{prefix}-{}", self.next_u64())
        }
    }

    #[test]
    fn stall_monitor_entry_state_machine_and_trigger_board_events() {
        assert!(
            StallMonitorEntry::new(SwarmId::from("sw-1"), SessionId::from("s-1"), 0).is_err(),
            "zero timeout must fail closed"
        );
        let mut mon = StallMonitorEntry::new(SwarmId::from("sw-1"), SessionId::from("s-1"), 5_000)
            .expect("valid monitor");
        mon.report_waiting(true, true, 1_000);
        assert_eq!(mon.waiting_since_ms, Some(1_000));
        assert!(mon.check_elapsed(5_999).is_none());
        assert_eq!(mon.check_elapsed(6_000), Some(5_000));
        assert!(mon.fired);
        assert!(mon.waiting_since_ms.is_none());

        // Latch prevents re-arming until notify_activity.
        mon.report_waiting(true, true, 7_000);
        assert!(mon.waiting_since_ms.is_none());
        mon.notify_activity();
        assert!(!mon.fired);
        mon.report_waiting(true, true, 8_000);
        assert_eq!(mon.waiting_since_ms, Some(8_000));

        let sched_trig = SchedulerTrigger::ScheduleFired {
            schedule_id: ScheduleId::from("sched-1"),
            session_id: SessionId::from("s-1"),
            prompt: "check".to_owned(),
            fired_at_ms: 9_000,
        };
        assert_eq!(sched_trig.board_event_kind(), BoardEventKind::ScheduleFired);
        let (kind, summary, details) = sched_trig.to_board_event();
        assert_eq!(kind, BoardEventKind::ScheduleFired);
        assert!(summary.contains("sched-1"));
        assert_eq!(
            details.get("schedule_id").map(String::as_str),
            Some("sched-1")
        );

        let stall_trig = SchedulerTrigger::SwarmStallCheck {
            swarm_id: SwarmId::from("sw-1"),
            coordinator_session_id: SessionId::from("s-1"),
            stalled_for_ms: 5_000,
            fired_at_ms: 6_000,
        };
        assert_eq!(stall_trig.board_event_kind(), BoardEventKind::StallDetected);
        let (kind, summary, details) = stall_trig.to_board_event();
        assert_eq!(kind, BoardEventKind::StallDetected);
        assert!(summary.contains("sw-1"));
        assert_eq!(
            details.get("stalled_for_ms").map(String::as_str),
            Some("5000")
        );
    }

    #[test]
    fn notify_board_entry_cancels_on_canonical_entries_and_typed_events_but_ignores_triage() {
        let clock = Arc::new(TestClock(AtomicU64::new(1_000)));
        let rng = Arc::new(TestRng(AtomicU64::new(1)));
        let mut sched = Scheduler::new(clock, rng);
        let sid = SessionId::from("sess-coord");

        let s_ev_prefixed = sched
            .schedule_once(
                sid.clone(),
                10_000,
                "wait stall",
                Some("event:stall_detected".to_owned()),
            )
            .unwrap();
        let s_ev_bare = sched
            .schedule_once(
                sid.clone(),
                10_000,
                "wait sched",
                Some("schedule_fired".to_owned()),
            )
            .unwrap();
        let s_sender = sched
            .schedule_once(
                sid.clone(),
                10_000,
                "wait worker",
                Some("worker-1".to_owned()),
            )
            .unwrap();
        let s_any = sched
            .schedule_once(sid.clone(), 10_000, "wait any", Some("any".to_owned()))
            .unwrap();

        // Internal CardTriage snooze op must NEVER cancel timers (even `cancel_on = "any"`).
        let triage_op = CardTriageOp {
            card_id: "card-1".to_owned(),
            actor: "user".to_owned(),
            snoozed_until_ms: Some(99_000),
            wake_on_activity: true,
            updated_at_ms: 1_500,

            recommendation: None,
        };
        let triage_entry = BoardEntry {
            seq: 1,
            swarm_id: SwarmId::from("sw-1"),
            from: "user".to_owned(),
            delegated_by: None,
            mentions: vec![],
            body: "triage".to_owned(),
            ts_ms: 1_500,
            op_id: Some("op-t1".to_owned()),
            origin_peer: None,
            lamport_ts: Some(1),
            kind: BoardEntryKind::Card,
            thread_id: None,
            reply_to: Some("card-1".to_owned()),
            payload: Some(BoardPayload::Card(Box::new(CardPayload {
                title: None,
                parent_card_id: Some("card-1".to_owned()),
                to: vec![],
                expires_at_ms: None,
                dedup_key: None,
                reply_to_member: None,
                kind: CardKind::Custom {
                    type_tag: CARD_TRIAGE_TYPE_TAG.to_owned(),
                    schema_version: 1,
                    body_md: "snoozed".to_owned(),
                    actions: vec![],
                    data_json: Some(serde_json::to_value(&triage_op).unwrap()),
                },
            }))),
            resolves_op_id: None,
            resolution: None,
        };
        assert!(sched.notify_board_entry(&sid, &triage_entry).is_empty());

        // Typed StallDetected Board Event cancels `event:stall_detected` and `any`.
        let stall_event = BoardEntry {
            seq: 2,
            swarm_id: SwarmId::from("sw-1"),
            from: "system".to_owned(),
            delegated_by: None,
            mentions: vec![],
            body: "[event:stall_detected] stalled".to_owned(),
            ts_ms: 2_000,
            op_id: Some("op-ev1".to_owned()),
            origin_peer: None,
            lamport_ts: Some(2),
            kind: BoardEntryKind::Card,
            thread_id: None,
            reply_to: None,
            payload: Some(BoardPayload::Card(Box::new(CardPayload {
                title: None,
                parent_card_id: None,
                to: vec![],
                expires_at_ms: None,
                dedup_key: None,
                reply_to_member: None,
                kind: CardKind::Custom {
                    type_tag: BOARD_EVENT_TYPE_TAG.to_owned(),
                    schema_version: 1,
                    body_md: "stalled".to_owned(),
                    actions: vec![],
                    data_json: Some(
                        serde_json::to_value(BoardEventPayload {
                            event_kind: BoardEventKind::StallDetected,
                            summary: "stalled".to_owned(),
                            details: BTreeMap::new(),
                        })
                        .unwrap(),
                    ),
                },
            }))),
            resolves_op_id: None,
            resolution: None,
        };
        let c1 = sched.notify_board_entry(&sid, &stall_event);
        assert!(c1.contains(&s_ev_prefixed.id));
        assert!(c1.contains(&s_any.id));
        assert!(!c1.contains(&s_ev_bare.id));
        assert!(!c1.contains(&s_sender.id));

        // Typed ScheduleFired Board Event cancels `schedule_fired`.
        let sched_event = BoardEntry {
            seq: 3,
            payload: Some(BoardPayload::Card(Box::new(CardPayload {
                title: None,
                parent_card_id: None,
                to: vec![],
                expires_at_ms: None,
                dedup_key: None,
                reply_to_member: None,
                kind: CardKind::Custom {
                    type_tag: BOARD_EVENT_TYPE_TAG.to_owned(),
                    schema_version: 1,
                    body_md: "fired".to_owned(),
                    actions: vec![],
                    data_json: Some(
                        serde_json::to_value(BoardEventPayload {
                            event_kind: BoardEventKind::ScheduleFired,
                            summary: "fired".to_owned(),
                            details: BTreeMap::new(),
                        })
                        .unwrap(),
                    ),
                },
            }))),
            ..stall_event
        };
        let c2 = sched.notify_board_entry(&sid, &sched_event);
        assert_eq!(c2, vec![s_ev_bare.id]);

        // Plain message from worker-1 cancels `worker-1`.
        let msg_entry = BoardEntry {
            seq: 4,
            swarm_id: SwarmId::from("sw-1"),
            from: "worker-1".to_owned(),
            delegated_by: None,
            mentions: vec!["coordinator".to_owned()],
            body: "done".to_owned(),
            ts_ms: 3_000,
            op_id: Some("op-m1".to_owned()),
            origin_peer: None,
            lamport_ts: Some(4),
            kind: BoardEntryKind::Message,
            thread_id: None,
            reply_to: None,
            payload: None,
            resolves_op_id: None,
            resolution: None,
        };
        let c3 = sched.notify_board_entry(&sid, &msg_entry);
        assert_eq!(c3, vec![s_sender.id]);
    }

    fn assert_cancel_window(
        condition: &str,
        notify: impl FnOnce(&mut Scheduler, &SessionId) -> Vec<ScheduleId>,
    ) {
        let clock = Arc::new(TestClock(AtomicU64::new(1_000)));
        let rng = Arc::new(TestRng(AtomicU64::new(1)));
        let mut sched = Scheduler::new(clock.clone(), rng);
        let sid = SessionId::from("sess-coord");
        let [future, due, overdue] = [101, 100, 99].map(|duration| {
            sched
                .schedule_once(sid.clone(), duration, "check", Some(condition.to_owned()))
                .unwrap()
        });

        clock.0.store(1_100, Ordering::SeqCst);
        assert_eq!(notify(&mut sched, &sid), vec![future.id], "{condition}");
        assert_eq!(sched.get(&due.id), Some(&due));
        assert_eq!(sched.get(&overdue.id), Some(&overdue));

        // Delay the tick until all three deadlines have passed.
        clock.0.store(1_102, Ordering::SeqCst);
        assert_eq!(
            sched.tick(),
            [overdue, due].map(|info| SchedulerTrigger::ScheduleFired {
                schedule_id: info.id,
                session_id: info.session_id,
                prompt: info.prompt,
                fired_at_ms: 1_102,
            })
        );
        assert!(sched.tick().is_empty());
    }

    #[test]
    fn sched_07_matching_messages_cancel_only_before_the_deadline() {
        for condition in ["user", "any"] {
            assert_cancel_window(condition, |sched, sid| sched.notify_message(sid, "user"));
        }
    }

    #[test]
    fn sched_07_board_replies_and_typed_events_use_notification_time() {
        let reply = BoardEntry {
            seq: 1,
            swarm_id: SwarmId::from("sw-1"),
            from: "worker".to_owned(),
            delegated_by: None,
            mentions: vec!["coordinator".to_owned()],
            body: "done".to_owned(),
            ts_ms: 1_000,
            op_id: None,
            origin_peer: None,
            lamport_ts: None,
            kind: BoardEntryKind::Message,
            thread_id: None,
            reply_to: None,
            payload: None,
            resolves_op_id: None,
            resolution: None,
        };
        assert_cancel_window("worker", |sched, sid| sched.notify_board_entry(sid, &reply));

        let payload = BoardEventPayload {
            event_kind: BoardEventKind::ScheduleFired,
            summary: "fired".to_owned(),
            details: BTreeMap::new(),
        };
        let event = BoardEntry {
            from: "system".to_owned(),
            body: "[event:schedule_fired] fired".to_owned(),
            kind: BoardEntryKind::Card,
            payload: Some(BoardPayload::Card(Box::new(CardPayload {
                title: None,
                parent_card_id: None,
                to: vec![],
                expires_at_ms: None,
                dedup_key: None,
                reply_to_member: None,
                kind: CardKind::Custom {
                    type_tag: BOARD_EVENT_TYPE_TAG.to_owned(),
                    schema_version: 1,
                    body_md: payload.summary.clone(),
                    actions: vec![],
                    data_json: Some(serde_json::to_value(payload).unwrap()),
                },
            }))),
            ..reply
        };
        for condition in ["event:schedule_fired", "schedule_fired", "any", "system"] {
            assert_cancel_window(condition, |sched, sid| {
                sched.notify_board_entry(sid, &event)
            });
        }
    }

    #[test]
    fn sched_07_zero_duration_is_due_and_explicit_cancel_still_works() {
        let clock = Arc::new(TestClock(AtomicU64::new(1_000)));
        let rng = Arc::new(TestRng(AtomicU64::new(1)));
        let mut sched = Scheduler::new(clock.clone(), rng);
        let sid = SessionId::from("sess-coord");
        let immediate = sched
            .schedule_once(sid.clone(), 0, "now", Some("any".to_owned()))
            .unwrap();
        let manual = sched
            .schedule_once(sid.clone(), 100, "later", Some("user".to_owned()))
            .unwrap();

        // The first timer is already due and the second expects a different sender.
        assert!(sched.notify_message(&sid, "worker").is_empty());
        assert_eq!(sched.get(&manual.id), Some(&manual));
        clock.0.store(1_101, Ordering::SeqCst);
        let (cancelled, was_active) = sched.cancel_with_status(&manual.id).unwrap();
        assert!(was_active);
        assert!(!cancelled.active);
        assert!(matches!(
            sched.tick().as_slice(),
            [SchedulerTrigger::ScheduleFired { schedule_id, .. }] if schedule_id == &immediate.id
        ));
        assert!(sched.tick().is_empty());
    }

    #[test]
    fn sched01_and_sched02_cancel_status_and_undelivered_run_rollback() {
        let clock = Arc::new(TestClock(AtomicU64::new(10_000)));
        let rng = Arc::new(TestRng(AtomicU64::new(1)));
        let mut sched = Scheduler::new(clock.clone(), rng);
        let sid = SessionId::from("sess-1");

        // Active schedule: first cancel transitions active -> inactive (was_active == true),
        // second cancel reports already inactive (was_active == false).
        let active_info = sched
            .schedule_once(sid.clone(), 5_000, "active probe", None)
            .expect("schedule active");
        let (cancelled_info, was_active) = sched
            .cancel_with_status(&active_info.id)
            .expect("cancel active");
        assert!(was_active);
        assert!(!cancelled_info.active);
        let (again_info, was_active_again) = sched
            .cancel_with_status(&active_info.id)
            .expect("cancel already inactive");
        assert!(!was_active_again);
        assert!(!again_info.active);

        // Already-fired one-shot: cancel_with_status returns was_active == false.
        let once_info = sched
            .schedule_once(sid.clone(), 1_000, "once probe", None)
            .expect("schedule once");
        clock.0.store(12_000, Ordering::SeqCst);
        let fired = sched.tick();
        assert_eq!(fired.len(), 1);
        assert_eq!(sched.get(&once_info.id).unwrap().runs, 1);
        assert!(!sched.get(&once_info.id).unwrap().active);

        let (post_fire_cancel, post_fire_was_active) = sched
            .cancel_with_status(&once_info.id)
            .expect("cancel already fired");
        assert!(!post_fire_was_active);
        assert!(!post_fire_cancel.active);

        // Rolling back an undelivered run decrements `runs` without reactivating the schedule.
        assert!(sched.rollback_undelivered_run(&once_info.id));
        let rolled = sched.get(&once_info.id).unwrap();
        assert_eq!(rolled.runs, 0);
        assert!(!rolled.active);
    }

    #[test]
    fn stall_monitor_two_tier_escalation_and_legacy_serde_compat() {
        // Legacy JSON without new fields deserializes cleanly (PR-02).
        let legacy: StallMonitorEntry = serde_json::from_str(
            r#"{
                "swarm_id": "sw-legacy",
                "coordinator_session_id": "sess-c",
                "timeout_ms": 5000,
                "waiting_since_ms": 1000,
                "fired": false
            }"#,
        )
        .expect("legacy StallMonitorEntry deserializes");
        assert_eq!(legacy.coordinator_notified_at_ms, None);
        assert!(!legacy.escalated_to_user);

        let clock = Arc::new(TestClock(AtomicU64::new(1_000)));
        let rng = Arc::new(TestRng(AtomicU64::new(1)));
        let mut sched = Scheduler::new(clock.clone(), rng);
        let swid = SwarmId::from("sw-2tier");
        sched
            .register_stall_monitor(swid.clone(), SessionId::from("sess-coord"), 5_000)
            .expect("register");
        sched.report_swarm_waiting_with_escalation(&swid, true, true, true);

        // 1st timeout_ms -> SwarmStallCheck (coordinator-first).
        clock.0.store(6_000, Ordering::SeqCst);
        let t1 = sched.tick();
        assert_eq!(t1.len(), 1);
        assert!(matches!(t1[0], SchedulerTrigger::SwarmStallCheck { .. }));
        assert_eq!(
            sched
                .stall_monitor(&swid)
                .unwrap()
                .coordinator_notified_at_ms,
            Some(6_000)
        );
        assert!(!sched.stall_monitor(&swid).unwrap().escalated_to_user);

        // Before 2nd timeout_ms -> nothing.
        clock.0.store(10_999, Ordering::SeqCst);
        assert!(sched.tick().is_empty());

        // At 2nd timeout_ms (still waiting with open work, no notify_activity) -> 1 SwarmStallEscalation.
        clock.0.store(11_000, Ordering::SeqCst);
        let t2 = sched.tick();
        assert_eq!(t2.len(), 1);
        assert!(matches!(
            t2[0],
            SchedulerTrigger::SwarmStallEscalation {
                waiting_since_ms: 1_000,
                stalled_for_ms: 10_000,
                fired_at_ms: 11_000,
                ..
            }
        ));
        // Crash/restart ordering: tick() does NOT latch escalated_to_user until durable Card append
        // succeeds and caller calls mark_stall_escalated(&swid).
        assert!(!sched.stall_monitor(&swid).unwrap().escalated_to_user);
        let retry = sched.tick();
        assert_eq!(retry.len(), 1);
        assert!(matches!(
            retry[0],
            SchedulerTrigger::SwarmStallEscalation {
                waiting_since_ms: 1_000,
                ..
            }
        ));

        // Caller marks escalated ONLY after durable Card append succeeds.
        sched.mark_stall_escalated(&swid);
        assert!(sched.stall_monitor(&swid).unwrap().escalated_to_user);

        // Subsequent ticks produce zero duplicate escalations until genuine activity occurs.
        for step in 1..=5 {
            clock.0.store(11_000 + step * 5_000, Ordering::SeqCst);
            assert!(sched.tick().is_empty());
        }

        // Genuine activity clears both latches cleanly.
        sched.notify_swarm_activity(&swid);
        let mon = sched.stall_monitor(&swid).unwrap();
        assert!(!mon.fired);
        assert!(!mon.escalated_to_user);
        assert_eq!(mon.coordinator_notified_at_ms, None);
    }
}
