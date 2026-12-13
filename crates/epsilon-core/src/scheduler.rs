use std::collections::BTreeMap;
use std::sync::Arc;

use epsilon_proto::{ScheduleId, ScheduleInfo, ScheduleKind, SessionId, SwarmId};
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
}

/// Durable registration for a swarm stall monitor inside `Scheduler` (ADR 0007).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StallMonitorEntry {
    pub swarm_id: SwarmId,
    pub coordinator_session_id: SessionId,
    pub timeout_ms: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub waiting_since_ms: Option<u64>,
    /// Set to `true` after a `SwarmStallCheck` fires so the monitor does not re-arm
    /// endlessly while idle until genuine new board or worker activity occurs.
    #[serde(default)]
    pub fired: bool,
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

    /// Cancel an existing schedule by ID.
    pub fn cancel(&mut self, id: &ScheduleId) -> CoreResult<ScheduleInfo> {
        let entry = self
            .schedules
            .get_mut(id)
            .ok_or_else(|| CoreError::NotFound(format!("schedule '{id}'")))?;
        entry.info.active = false;
        entry.info.next_fire_at_ms = None;
        Ok(entry.info.clone())
    }

    /// Notify the scheduler that a message from `sender` arrived for `session_id`, cancelling any
    /// matching `Once` timers with `cancel_on = "any"` or `cancel_on = sender`.
    pub fn notify_message(&mut self, session_id: &SessionId, sender: &str) -> Vec<ScheduleId> {
        let mut cancelled = Vec::new();
        for (id, entry) in &mut self.schedules {
            if !entry.info.active || &entry.info.session_id != session_id {
                continue;
            }
            if let ScheduleKind::Once {
                cancel_on: Some(cond),
                ..
            } = &entry.info.kind
                && (cond == "any" || cond == sender)
            {
                entry.info.active = false;
                entry.info.next_fire_at_ms = None;
                cancelled.push(id.clone());
            }
        }
        cancelled
    }

    /// Register or update a stall monitor for a swarm (ADR 0007).
    pub fn register_stall_monitor(
        &mut self,
        swarm_id: SwarmId,
        coordinator_session_id: SessionId,
        timeout_ms: u64,
    ) -> CoreResult<()> {
        if timeout_ms == 0 {
            return Err(CoreError::InvalidEntry(
                "stall monitor timeout_ms must be > 0".to_owned(),
            ));
        }
        self.stall_monitors.insert(
            swarm_id.clone(),
            StallMonitorEntry {
                swarm_id,
                coordinator_session_id,
                timeout_ms,
                waiting_since_ms: None,
                fired: false,
            },
        );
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
            mon.fired = false;
            mon.waiting_since_ms = None;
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
        if let Some(mon) = self.stall_monitors.get_mut(swarm_id) {
            if all_waiting && has_open_work {
                if !mon.fired && mon.waiting_since_ms.is_none() {
                    mon.waiting_since_ms = Some(self.clock.now_ms());
                }
            } else {
                mon.waiting_since_ms = None;
            }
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

        // Evaluate swarm stall monitors in deterministic SwarmId order.
        for mon in self.stall_monitors.values_mut() {
            if let Some(since_ms) = mon.waiting_since_ms {
                let elapsed = now_ms.saturating_sub(since_ms);
                if elapsed >= mon.timeout_ms {
                    mon.waiting_since_ms = None;
                    mon.fired = true;
                    triggers.push(SchedulerTrigger::SwarmStallCheck {
                        swarm_id: mon.swarm_id.clone(),
                        coordinator_session_id: mon.coordinator_session_id.clone(),
                        stalled_for_ms: elapsed,
                        fired_at_ms: now_ms,
                    });
                }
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
