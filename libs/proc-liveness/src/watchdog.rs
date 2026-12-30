//! Pure deterministic subprocess watchdog state machine, wrapper-heartbeat output
//! filter, and structured `SubprocessStuckReport` formatter (Proposed ADR 0026).
//!
//! Zero OS calls, zero `tokio`, zero `HashMap`, 100% deterministic under `Clock` (`PR-01`).

use std::collections::VecDeque;

use serde::{Deserialize, Serialize};

use crate::classifier::{
    LivenessClassification, LivenessClassifier, LivenessConfig, LivenessVerdict, ProcessIdentity,
    ProcessTreeSample, ThreadRunState,
};
use crate::types::{
    AgentHealthSnapshot, EnforcementMode, EscalationLevel, FaultClass, ForensicBundle,
    ForensicCaptureStatus, GraceSnooze, LivenessTier, PipeLeakCheckOutcome, SignalCompleteness,
    SignalDeliveryOutcome, SignalTarget, SubprocessStuckCause, SubprocessStuckReport, WatchdogMode,
};

const SLOW_PREFIX: &[u8] = b"SLOW [>";
/// Maximum duration token length accepted inside `SLOW [> <duration>]` (e.g. `36600.000s`).
const MAX_SLOW_DURATION_BYTES: usize = 64;
/// Maximum trailing UTF-8 bytes retained per line in `OutputActivityTracker` for forensic tails.
const MAX_RETAINED_LINE_BYTES: usize = 8_192;
/// Rolling hysteresis bound for in-progress pending line tails before compacting back to
/// `MAX_RETAINED_LINE_BYTES` (amortized O(1) per byte).
const PENDING_TAIL_RETAIN_BYTES: usize = MAX_RETAINED_LINE_BYTES * 2;
/// Total byte budget across retained ring entries so multi-MiB lines cannot grow RAM unboundedly.
const MAX_RING_RETAINED_BYTES: usize = 64 * 1024;

fn is_spinner_char(c: char) -> bool {
    c.is_whitespace()
        || matches!(c, '|' | '/' | '-' | '\\' | '.' | '*' | '·')
        || ('\u{2800}'..='\u{28FF}').contains(&c)
}

fn truncate_tail_utf8_str(text: &str, max_bytes: usize) -> &str {
    if text.len() <= max_bytes {
        return text;
    }
    let mut start = text.len() - max_bytes;
    while start < text.len() && !text.is_char_boundary(start) {
        start += 1;
    }
    &text[start..]
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum AnsiParseState {
    Normal,
    SawEsc,
    InCsi,
}

/// Streaming O(1)-memory DFA matching `^\s*SLOW \[>\s*[0-9]+(?:\.[0-9]+)?s\s*\]` (including
/// leading/trailing dot forms accepted by the original parser) over ANSI-stripped characters.
#[derive(Debug, Clone, PartialEq, Eq)]
enum SlowHeartbeatDfa {
    BeforePrefix,
    MatchingPrefix(usize),
    AfterOpenBracket,
    InNumber {
        seen_dot: bool,
        seen_digit: bool,
        buf: String,
    },
    AfterS {
        duration: String,
    },
    Matched(String),
    Impossible,
}

impl SlowHeartbeatDfa {
    fn feed(&mut self, c: char) {
        match self {
            Self::Matched(_) | Self::Impossible => {}
            Self::BeforePrefix => {
                if c.is_whitespace() {
                    return;
                }
                if c == SLOW_PREFIX[0] as char {
                    *self = Self::MatchingPrefix(1);
                } else {
                    *self = Self::Impossible;
                }
            }
            Self::MatchingPrefix(idx) => {
                if c == SLOW_PREFIX[*idx] as char {
                    *idx += 1;
                    if *idx == SLOW_PREFIX.len() {
                        *self = Self::AfterOpenBracket;
                    }
                } else {
                    *self = Self::Impossible;
                }
            }
            Self::AfterOpenBracket => {
                if c.is_whitespace() {
                    return;
                }
                if c.is_ascii_digit() {
                    let mut buf = String::with_capacity(16);
                    buf.push(c);
                    *self = Self::InNumber {
                        seen_dot: false,
                        seen_digit: true,
                        buf,
                    };
                } else if c == '.' {
                    let mut buf = String::with_capacity(16);
                    buf.push('.');
                    *self = Self::InNumber {
                        seen_dot: true,
                        seen_digit: false,
                        buf,
                    };
                } else {
                    *self = Self::Impossible;
                }
            }
            Self::InNumber {
                seen_dot,
                seen_digit,
                buf,
            } => {
                if c.is_ascii_digit() {
                    if buf.len() < MAX_SLOW_DURATION_BYTES {
                        buf.push(c);
                        *seen_digit = true;
                    } else {
                        *self = Self::Impossible;
                    }
                } else if c == '.' && !*seen_dot {
                    if buf.len() < MAX_SLOW_DURATION_BYTES {
                        buf.push('.');
                        *seen_dot = true;
                    } else {
                        *self = Self::Impossible;
                    }
                } else if c == 's' && *seen_digit {
                    let mut duration = std::mem::take(buf);
                    duration.push('s');
                    *self = Self::AfterS { duration };
                } else {
                    *self = Self::Impossible;
                }
            }
            Self::AfterS { duration } => {
                if c.is_whitespace() {
                    return;
                }
                if c == ']' {
                    let matched = std::mem::take(duration);
                    *self = Self::Matched(matched);
                } else {
                    *self = Self::Impossible;
                }
            }
        }
    }

    fn is_impossible(&self) -> bool {
        matches!(self, Self::Impossible)
    }

    fn is_matched(&self) -> bool {
        matches!(self, Self::Matched(_))
    }

    fn into_matched(self) -> Option<String> {
        match self {
            Self::Matched(dur) => Some(dur),
            _ => None,
        }
    }
}

/// Parses a `cargo-nextest` `SLOW [> Ns]` wrapper heartbeat
/// (`^\s*SLOW \[>\s*[0-9]+(?:\.[0-9]+)?s\]`), handling ANSI escapes anywhere inside the line
/// and returning the extracted duration token (e.g. `"60.000s"`).
pub fn parse_nextest_slow_heartbeat(line: &str) -> Option<String> {
    let mut ansi = AnsiParseState::Normal;
    let mut dfa = SlowHeartbeatDfa::BeforePrefix;
    for c in line.chars() {
        match ansi {
            AnsiParseState::Normal => {
                if c == '\x1b' {
                    ansi = AnsiParseState::SawEsc;
                } else if c != '\r' {
                    dfa.feed(c);
                }
            }
            AnsiParseState::SawEsc => {
                if c == '[' {
                    ansi = AnsiParseState::InCsi;
                } else {
                    ansi = AnsiParseState::Normal;
                    dfa.feed('\x1b');
                    if c == '\x1b' {
                        ansi = AnsiParseState::SawEsc;
                    } else if c != '\r' {
                        dfa.feed(c);
                    }
                }
            }
            AnsiParseState::InCsi => {
                if ('@'..='~').contains(&c) {
                    ansi = AnsiParseState::Normal;
                }
            }
        }
        if dfa.is_impossible() || dfa.is_matched() {
            break;
        }
    }
    if ansi == AnsiParseState::SawEsc && !dfa.is_impossible() && !dfa.is_matched() {
        dfa.feed('\x1b');
    }
    dfa.into_matched()
}

/// Returns `true` if `line` is a pure `\r` spinner / progress redraw line carrying no
/// semantic progress (e.g., `\r⠋`, `\r/`, `\r   `).
pub fn is_pure_cr_spinner_line(line: &str) -> bool {
    if !line.contains('\r') {
        return false;
    }
    let mut ansi = AnsiParseState::Normal;
    for c in line.chars() {
        match ansi {
            AnsiParseState::Normal => {
                if c == '\x1b' {
                    ansi = AnsiParseState::SawEsc;
                } else if c != '\r' && !is_spinner_char(c) {
                    return false;
                }
            }
            AnsiParseState::SawEsc => {
                if c == '[' {
                    ansi = AnsiParseState::InCsi;
                } else {
                    // Dangling `\x1b` becomes a literal non-spinner character.
                    return false;
                }
            }
            AnsiParseState::InCsi => {
                if ('@'..='~').contains(&c) {
                    ansi = AnsiParseState::Normal;
                }
            }
        }
    }
    ansi != AnsiParseState::SawEsc
}

/// Returns `true` if `line` is a non-progress wrapper heartbeat or pure `\r` spinner that
/// must NOT advance `meaningful_bytes_total` or reset watchdog quiescence.
pub fn is_wrapper_heartbeat_line(line: &str) -> bool {
    parse_nextest_slow_heartbeat(line).is_some() || is_pure_cr_spinner_line(line)
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum PendingDecision {
    Undecided,
    NextestSlow(String),
    Meaningful,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct PendingLineState {
    raw_bytes: u64,
    counted_meaningful_bytes: u64,
    tail_excerpt: String,
    ansi_state: AnsiParseState,
    has_cr: bool,
    has_non_whitespace: bool,
    all_spinner_chars: bool,
    slow_dfa: SlowHeartbeatDfa,
    decision: PendingDecision,
}

impl PendingLineState {
    fn new() -> Self {
        Self {
            raw_bytes: 0,
            counted_meaningful_bytes: 0,
            tail_excerpt: String::new(),
            ansi_state: AnsiParseState::Normal,
            has_cr: false,
            has_non_whitespace: false,
            all_spinner_chars: true,
            slow_dfa: SlowHeartbeatDfa::BeforePrefix,
            decision: PendingDecision::Undecided,
        }
    }

    fn reset(&mut self) {
        self.raw_bytes = 0;
        self.counted_meaningful_bytes = 0;
        self.tail_excerpt.clear();
        self.ansi_state = AnsiParseState::Normal;
        self.has_cr = false;
        self.has_non_whitespace = false;
        self.all_spinner_chars = true;
        self.slow_dfa = SlowHeartbeatDfa::BeforePrefix;
        self.decision = PendingDecision::Undecided;
    }

    fn append_tail_excerpt(&mut self, seg: &str) {
        if seg.is_empty() {
            return;
        }
        if seg.len() >= MAX_RETAINED_LINE_BYTES {
            let tail = truncate_tail_utf8_str(seg, MAX_RETAINED_LINE_BYTES);
            self.tail_excerpt.clear();
            self.tail_excerpt.push_str(tail);
            return;
        }
        self.tail_excerpt.push_str(seg);
        if self.tail_excerpt.len() > PENDING_TAIL_RETAIN_BYTES {
            let mut keep_from = self.tail_excerpt.len() - MAX_RETAINED_LINE_BYTES;
            while keep_from < self.tail_excerpt.len()
                && !self.tail_excerpt.is_char_boundary(keep_from)
            {
                keep_from += 1;
            }
            self.tail_excerpt.drain(..keep_from);
        }
    }

    fn feed_stripped_char(&mut self, c: char) {
        if !is_spinner_char(c) {
            self.all_spinner_chars = false;
        }
        if !c.is_whitespace() {
            self.has_non_whitespace = true;
        }
        self.slow_dfa.feed(c);
        if self.slow_dfa.is_matched() {
            let dfa = std::mem::replace(&mut self.slow_dfa, SlowHeartbeatDfa::Impossible);
            if let Some(dur) = dfa.into_matched() {
                self.decision = PendingDecision::NextestSlow(dur);
                self.tail_excerpt.clear();
            }
        } else if self.slow_dfa.is_impossible()
            && !self.all_spinner_chars
            && self.has_non_whitespace
        {
            self.decision = PendingDecision::Meaningful;
        }
    }

    fn feed_segment(&mut self, seg: &str) {
        if seg.is_empty() {
            return;
        }
        self.raw_bytes = self.raw_bytes.saturating_add(seg.len() as u64);
        if !matches!(self.decision, PendingDecision::NextestSlow(_)) {
            self.append_tail_excerpt(seg);
        }
        if self.decision != PendingDecision::Undecided {
            return;
        }
        for c in seg.chars() {
            if c == '\r' {
                self.has_cr = true;
            }
            match self.ansi_state {
                AnsiParseState::Normal => {
                    if c == '\x1b' {
                        self.ansi_state = AnsiParseState::SawEsc;
                    } else if c != '\r' {
                        self.feed_stripped_char(c);
                    }
                }
                AnsiParseState::SawEsc => {
                    if c == '[' {
                        self.ansi_state = AnsiParseState::InCsi;
                    } else {
                        self.ansi_state = AnsiParseState::Normal;
                        self.feed_stripped_char('\x1b');
                        if c == '\x1b' {
                            self.ansi_state = AnsiParseState::SawEsc;
                        } else if c != '\r' {
                            self.feed_stripped_char(c);
                        }
                    }
                }
                AnsiParseState::InCsi => {
                    if ('@'..='~').contains(&c) {
                        self.ansi_state = AnsiParseState::Normal;
                    }
                }
            }
            if self.decision != PendingDecision::Undecided {
                break;
            }
        }
    }

    fn is_potentially_heartbeat(&self) -> bool {
        match self.decision {
            PendingDecision::NextestSlow(_) => true,
            PendingDecision::Meaningful => false,
            PendingDecision::Undecided => {
                !self.has_non_whitespace
                    || (self.has_cr && self.all_spinner_chars)
                    || !self.slow_dfa.is_impossible()
            }
        }
    }

    fn take_completed(&mut self) -> CompletedLine {
        if self.ansi_state == AnsiParseState::SawEsc && self.decision == PendingDecision::Undecided
        {
            self.ansi_state = AnsiParseState::Normal;
            self.feed_stripped_char('\x1b');
        }
        let raw_bytes = self.raw_bytes;
        let already_counted = self.counted_meaningful_bytes;
        let kind = match std::mem::replace(&mut self.decision, PendingDecision::Undecided) {
            PendingDecision::NextestSlow(dur) => CompletedLineKind::NextestSlow(dur),
            PendingDecision::Meaningful => {
                let tail =
                    truncate_tail_utf8_str(&self.tail_excerpt, MAX_RETAINED_LINE_BYTES).to_owned();
                CompletedLineKind::Meaningful(tail)
            }
            PendingDecision::Undecided => {
                if self.has_cr && self.all_spinner_chars {
                    CompletedLineKind::CrSpinner
                } else if self.has_non_whitespace {
                    let tail = truncate_tail_utf8_str(&self.tail_excerpt, MAX_RETAINED_LINE_BYTES)
                        .to_owned();
                    CompletedLineKind::Meaningful(tail)
                } else {
                    let tail = truncate_tail_utf8_str(&self.tail_excerpt, MAX_RETAINED_LINE_BYTES)
                        .to_owned();
                    CompletedLineKind::Blank(tail)
                }
            }
        };
        self.reset();
        CompletedLine {
            raw_bytes,
            already_counted,
            kind,
        }
    }
}

enum CompletedLineKind {
    NextestSlow(String),
    CrSpinner,
    Meaningful(String),
    Blank(String),
}

struct CompletedLine {
    raw_bytes: u64,
    already_counted: u64,
    kind: CompletedLineKind,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum TrackedEntry {
    Line(String),
    NextestSlowRun {
        count: u64,
        first: String,
        last: String,
    },
    SpinnerRun {
        count: u64,
    },
}

impl TrackedEntry {
    fn approx_bytes(&self) -> usize {
        match self {
            Self::Line(s) => s.len(),
            Self::NextestSlowRun { first, last, .. } => first.len() + last.len() + 64,
            Self::SpinnerRun { .. } => 48,
        }
    }

    fn render(&self) -> String {
        match self {
            Self::Line(line) => line.clone(),
            Self::NextestSlowRun { count, first, last } => {
                let range = if first != last {
                    format!(": {first}..{last}")
                } else {
                    format!(": {first}")
                };
                format!("[folded {count} identical nextest SLOW warnings{range}]")
            }
            Self::SpinnerRun { count } => format!("[folded {count} spinner redraw lines]"),
        }
    }
}

/// Bounded line-level output tracker splitting raw output from meaningful progress output
/// and folding repetitive wrapper heartbeats for forensic tails (`#17`).
///
/// Strictly O(N) time and O(1) memory on arbitrary chunk sizes, multi-MiB single lines, and
/// high-frequency newline streams.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OutputActivityTracker {
    pub raw_bytes_total: u64,
    pub meaningful_bytes_total: u64,
    pub last_meaningful_output_ms: u64,
    pub wrapper_heartbeat_lines: u64,
    max_lines: usize,
    pending: PendingLineState,
    lines: VecDeque<TrackedEntry>,
    retained_bytes: usize,
}

impl OutputActivityTracker {
    pub fn new(started_at_ms: u64, max_lines: usize) -> Self {
        Self {
            raw_bytes_total: 0,
            meaningful_bytes_total: 0,
            last_meaningful_output_ms: started_at_ms,
            wrapper_heartbeat_lines: 0,
            max_lines: max_lines.max(16),
            pending: PendingLineState::new(),
            lines: VecDeque::new(),
            retained_bytes: 0,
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

        let mut rest = chunk;
        while let Some(pos) = rest.find('\n') {
            let seg = &rest[..pos];
            rest = &rest[pos + 1..];
            self.pending.feed_segment(seg);
            let completed = self.pending.take_completed();
            self.record_completed(completed, now_ms);
        }

        if !rest.is_empty() {
            self.pending.feed_segment(rest);
        }

        // For unterminated trailing fragments, hold off advancing meaningful output while the
        // fragment could still be whitespace, a `\r` spinner, or a split `SLOW [>` heartbeat.
        if self.pending.raw_bytes > 0 && !self.pending.is_potentially_heartbeat() {
            let total_pending = self.pending.raw_bytes;
            let delta = total_pending.saturating_sub(self.pending.counted_meaningful_bytes);
            if delta > 0 {
                self.meaningful_bytes_total = self.meaningful_bytes_total.saturating_add(delta);
                self.pending.counted_meaningful_bytes = total_pending;
                self.last_meaningful_output_ms = now_ms;
            }
        }
    }

    /// Flush any trailing unterminated line fragment (e.g., before capturing a forensic tail).
    pub fn flush_pending(&mut self, now_ms: u64) {
        if self.pending.raw_bytes > 0 {
            let completed = self.pending.take_completed();
            self.record_completed(completed, now_ms);
        }
    }

    fn record_completed(&mut self, completed: CompletedLine, now_ms: u64) {
        match completed.kind {
            CompletedLineKind::NextestSlow(dur) => {
                self.wrapper_heartbeat_lines = self.wrapper_heartbeat_lines.saturating_add(1);
                if let Some(TrackedEntry::NextestSlowRun { count, last, .. }) =
                    self.lines.back_mut()
                {
                    *count = count.saturating_add(1);
                    self.retained_bytes = self
                        .retained_bytes
                        .saturating_sub(last.len())
                        .saturating_add(dur.len());
                    *last = dur;
                    return;
                }
                let entry = TrackedEntry::NextestSlowRun {
                    count: 1,
                    first: dur.clone(),
                    last: dur,
                };
                self.push_entry(entry);
            }
            CompletedLineKind::CrSpinner => {
                self.wrapper_heartbeat_lines = self.wrapper_heartbeat_lines.saturating_add(1);
                if let Some(TrackedEntry::SpinnerRun { count }) = self.lines.back_mut() {
                    *count = count.saturating_add(1);
                    return;
                }
                self.push_entry(TrackedEntry::SpinnerRun { count: 1 });
            }
            CompletedLineKind::Meaningful(line) => {
                let line_total = completed.raw_bytes.saturating_add(1);
                let remaining = line_total.saturating_sub(completed.already_counted);
                self.meaningful_bytes_total = self.meaningful_bytes_total.saturating_add(remaining);
                self.last_meaningful_output_ms = now_ms;
                self.push_entry(TrackedEntry::Line(line));
            }
            CompletedLineKind::Blank(line) => {
                self.push_entry(TrackedEntry::Line(line));
            }
        }
    }

    fn push_entry(&mut self, entry: TrackedEntry) {
        self.retained_bytes = self.retained_bytes.saturating_add(entry.approx_bytes());
        self.lines.push_back(entry);
        while self.lines.len() > self.max_lines
            || (self.retained_bytes > MAX_RING_RETAINED_BYTES && self.lines.len() > 1)
        {
            if let Some(evicted) = self.lines.pop_front() {
                self.retained_bytes = self.retained_bytes.saturating_sub(evicted.approx_bytes());
            }
        }
    }

    /// Build a bounded forensic output tail that folds consecutive wrapper heartbeat runs
    /// so real pre-hang test/compiler output stays visible above the fold!
    pub fn build_deduplicated_tail(&self, max_bytes: usize) -> String {
        if max_bytes == 0 || self.lines.is_empty() {
            return String::new();
        }
        let mut rev_parts: Vec<String> = Vec::new();
        let mut acc_bytes: usize = 0;
        for entry in self.lines.iter().rev() {
            let rendered = entry.render();
            let sep = usize::from(!rev_parts.is_empty());
            acc_bytes = acc_bytes.saturating_add(rendered.len()).saturating_add(sep);
            rev_parts.push(rendered);
            if acc_bytes >= max_bytes {
                break;
            }
        }
        rev_parts.reverse();
        let joined = rev_parts.join("\n");
        if joined.len() <= max_bytes {
            return joined;
        }
        truncate_tail_utf8_str(&joined, max_bytes).to_owned()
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
pub enum WatchdogAction<SessionKey = String, TaskKey = String> {
    EmitHealth(Box<AgentHealthSnapshot<SessionKey, TaskKey>>),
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
pub struct SubprocessWatchdogFsm<
    SessionKey = String,
    TaskKey = String,
    PeerKey = String,
    ProjectKey = String,
> {
    session_id: SessionKey,
    task_id: Option<TaskKey>,
    is_background: bool,
    config: SubprocessWatchdogConfig,
    classifier: LivenessClassifier,
    output: OutputActivityTracker,
    state: WatchdogState,
    grace_snooze: Option<GraceSnooze>,
    snooze_extensions_used: u32,
    wall_soft_warned: bool,
    forensic_bundle: Option<ForensicBundle<SessionKey, PeerKey, ProjectKey>>,
    last_classification: Option<LivenessClassification>,
    last_targets: Vec<SignalTarget>,
    surviving_pids: Vec<u32>,
    leaked_pipe_pids: Vec<u32>,
    sigkill_passes: u32,
    started_at_ms: u64,
    last_progress_at_ms: u64,
}

impl<SessionKey, TaskKey, PeerKey, ProjectKey>
    SubprocessWatchdogFsm<SessionKey, TaskKey, PeerKey, ProjectKey>
where
    SessionKey: Clone,
    TaskKey: Clone,
{
    pub fn new(
        session_id: SessionKey,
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

    pub fn task_id(&self) -> Option<&TaskKey> {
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
    pub fn promote_to_background(&mut self, task_id: TaskKey) {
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
    pub fn on_forensics_captured(
        &mut self,
        bundle: ForensicBundle<SessionKey, PeerKey, ProjectKey>,
    ) {
        self.forensic_bundle = Some(bundle);
    }

    /// Record the result of a `SIGTERM` or `SIGKILL` delivery pass.
    pub fn on_signal_outcome(
        &mut self,
        level: EscalationLevel,
        outcome: &SignalDeliveryOutcome,
        now_ms: u64,
    ) -> Vec<WatchdogAction<SessionKey, TaskKey>> {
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
    pub fn on_pipe_leak_checked(
        &mut self,
        outcome: &PipeLeakCheckOutcome,
    ) -> Vec<WatchdogAction<SessionKey, TaskKey>> {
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
    pub fn on_sample(
        &mut self,
        sample: &ProcessTreeSample,
    ) -> Vec<WatchdogAction<SessionKey, TaskKey>> {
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
    ) -> Vec<WatchdogAction<SessionKey, TaskKey>> {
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

pub fn format_compact_duration_ms(ms: u64) -> String {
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

    #[test]
    fn output_activity_tracker_bounds_memory_on_multi_mib_single_and_multi_line_streams() {
        // (1) 4 MiB single line without newlines arriving in 4 KiB UTF-8 chunks.
        let mut tracker = OutputActivityTracker::new(1_000, 256);
        let chunk_4k = "🚀ab".repeat(682) + "xx"; // 682 * 6 + 2 = 4094 bytes (valid UTF-8)
        let chunks = 1024usize;
        let expected_bytes = (chunk_4k.len() * chunks) as u64;
        for i in 0..chunks {
            tracker.ingest_chunk(&chunk_4k, 2_000 + i as u64);
        }
        assert_eq!(tracker.raw_bytes_total, expected_bytes);
        assert_eq!(tracker.meaningful_bytes_total, expected_bytes);
        assert_eq!(
            tracker.last_meaningful_output_ms,
            2_000 + (chunks - 1) as u64
        );
        assert!(
            tracker.pending.tail_excerpt.len() <= PENDING_TAIL_RETAIN_BYTES,
            "pending tail_excerpt grew unboundedly: {}",
            tracker.pending.tail_excerpt.len()
        );
        tracker.flush_pending(9_999);
        assert_eq!(tracker.lines.len(), 1);
        assert!(tracker.retained_bytes <= MAX_RETAINED_LINE_BYTES);
        let tail = tracker.build_deduplicated_tail(128);
        assert!(tail.len() <= 128);
        assert!(tail.ends_with("🚀abxx"));

        // (2) 4 MiB pure `\r` spinner without newlines must stay O(1) RAM and 0 meaningful bytes.
        let mut spinner_tracker = OutputActivityTracker::new(1_000, 64);
        let spin_chunk = "\r⠋\r⠙\r⠹\r⠸".repeat(256); // 4096 bytes
        for i in 0..1024u64 {
            spinner_tracker.ingest_chunk(&spin_chunk, 2_000 + i);
        }
        assert_eq!(
            spinner_tracker.raw_bytes_total,
            (spin_chunk.len() * 1024) as u64
        );
        assert_eq!(spinner_tracker.meaningful_bytes_total, 0);
        assert_eq!(spinner_tracker.last_meaningful_output_ms, 1_000);
        assert!(spinner_tracker.pending.tail_excerpt.len() <= PENDING_TAIL_RETAIN_BYTES);
        spinner_tracker.ingest_chunk("\n", 9_000);
        assert_eq!(spinner_tracker.wrapper_heartbeat_lines, 1);
        assert_eq!(spinner_tracker.meaningful_bytes_total, 0);
        assert_eq!(
            spinner_tracker.build_deduplicated_tail(256),
            "[folded 1 spinner redraw lines]"
        );

        // (3) 4 MiB SLOW heartbeat line must stay O(1) RAM and 0 meaningful bytes.
        let mut slow_tracker = OutputActivityTracker::new(1_000, 64);
        slow_tracker.ingest_chunk("   SLOW [> 60.000s] ", 2_000);
        let filler = "a".repeat(4096);
        for i in 0..1024u64 {
            slow_tracker.ingest_chunk(&filler, 3_000 + i);
        }
        assert_eq!(slow_tracker.meaningful_bytes_total, 0);
        assert!(slow_tracker.pending.tail_excerpt.is_empty());
        slow_tracker.ingest_chunk("\n", 9_000);
        assert_eq!(slow_tracker.wrapper_heartbeat_lines, 1);
        assert_eq!(slow_tracker.meaningful_bytes_total, 0);
        assert_eq!(
            slow_tracker.build_deduplicated_tail(256),
            "[folded 1 identical nextest SLOW warnings: 60.000s]"
        );

        // (4) 64 lines of 128 KiB each (8 MiB total) stay strictly within MAX_RING_RETAINED_BYTES.
        let mut big_lines = OutputActivityTracker::new(0, 1_024);
        let body = "m".repeat(128 * 1024);
        for i in 0..64u64 {
            let line = format!("{body}END_{i:03}\n");
            big_lines.ingest_chunk(&line, i);
        }
        assert!(
            big_lines.retained_bytes <= MAX_RING_RETAINED_BYTES,
            "retained_bytes {} exceeded budget {}",
            big_lines.retained_bytes,
            MAX_RING_RETAINED_BYTES
        );
        let tail = big_lines.build_deduplicated_tail(2048);
        assert!(tail.len() <= 2048);
        assert!(tail.ends_with("END_063"));

        // (5) Single chunk containing 40,000 short newline-delimited lines.
        let mut many_lines = OutputActivityTracker::new(0, 64);
        let payload = "012345678\n".repeat(40_000);
        many_lines.ingest_chunk(&payload, 42);
        assert_eq!(many_lines.raw_bytes_total, payload.len() as u64);
        assert_eq!(many_lines.meaningful_bytes_total, payload.len() as u64);
        assert_eq!(many_lines.last_meaningful_output_ms, 42);
        assert!(
            many_lines
                .build_deduplicated_tail(64)
                .ends_with("012345678")
        );
    }

    #[test]
    fn output_activity_tracker_preserves_split_ansi_heartbeat_and_utf8_boundaries() {
        // Split right across an ANSI CSI escape and inside the SLOW duration token.
        let mut tracker = OutputActivityTracker::new(1_000, 64);
        for (i, part) in [
            "   \x1b",
            "[33mSLOW ",
            "[> \x1b[1m60.0",
            "00\x1b[0ms] hung_test",
            "\n",
        ]
        .iter()
        .enumerate()
        {
            tracker.ingest_chunk(part, 2_000 + i as u64);
        }
        assert_eq!(tracker.meaningful_bytes_total, 0);
        assert_eq!(tracker.last_meaningful_output_ms, 1_000);
        assert_eq!(tracker.wrapper_heartbeat_lines, 1);

        // False `SLOW ` prefix turns meaningful once contradicted.
        tracker.ingest_chunk("SLOW ", 3_000);
        assert_eq!(tracker.meaningful_bytes_total, 0);
        tracker.ingest_chunk("NOT_SLOW\n", 4_000);
        assert_eq!(tracker.meaningful_bytes_total, 14);
        assert_eq!(tracker.last_meaningful_output_ms, 4_000);

        // Unclosed `SLOW [> 60.000s` terminated by newline is meaningful, not a heartbeat.
        tracker.ingest_chunk("SLOW [> 60.000s\n", 5_000);
        assert_eq!(tracker.meaningful_bytes_total, 30);
        assert_eq!(tracker.wrapper_heartbeat_lines, 1);

        // Dangling `\x1b` before newline counts as meaningful, not blank/spinner.
        tracker.ingest_chunk("\x1b\n", 6_000);
        assert_eq!(tracker.meaningful_bytes_total, 32);

        // Multi-byte UTF-8 tail truncation lands cleanly on a char boundary.
        let mut utf8_tracker = OutputActivityTracker::new(0, 16);
        utf8_tracker.ingest_chunk("🚀🎉🔥\n", 10);
        let tail = utf8_tracker.build_deduplicated_tail(5);
        assert_eq!(tail, "🔥");

        // Direct parser edge cases match original contract.
        assert_eq!(
            parse_nextest_slow_heartbeat("SLOW [> .5s]").as_deref(),
            Some(".5s")
        );
        assert_eq!(
            parse_nextest_slow_heartbeat("SLOW [> 5.s]").as_deref(),
            Some("5.s")
        );
        assert_eq!(
            parse_nextest_slow_heartbeat("SLOW [> 60s   ]").as_deref(),
            Some("60s")
        );
        assert_eq!(parse_nextest_slow_heartbeat("SLOW [> .s]"), None);
        assert_eq!(parse_nextest_slow_heartbeat("SLOW [> s]"), None);
        assert_eq!(parse_nextest_slow_heartbeat("SLOW [> 60 0s]"), None);
        assert!(is_pure_cr_spinner_line("\r\x1b[32m⠋\x1b[0m"));
        assert!(is_pure_cr_spinner_line("\r   "));
        assert!(!is_pure_cr_spinner_line("\r\x1b"));
        assert!(!is_pure_cr_spinner_line("\rhello"));
        assert!(!is_pure_cr_spinner_line("⠋"));
    }
}
