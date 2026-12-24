//! Pure deterministic 9-phase adaptive model stream watchdog (Proposed ADR 0026, `PR-01`).
//!
//! Performs zero wall-clock or OS I/O; callers supply monotonic millisecond timestamps from
//! [`crate::seams::Clock`] so every stall decision and telemetry record replays identically.
//!
//! Every operational duration threshold lives in [`StreamWatchdogConfig`] and is explicitly
//! marked `"TBD, measure first"` pending Observe-mode calibration on live turn corpora.

use std::collections::BTreeMap;

use epsilon_proto::{ProviderErrorMeta, StreamWatchdogPhase, ThinkingLevel};
use serde::{Deserialize, Serialize};

use crate::seams::{ModelPart, ModelRequest, ModelStreamEvent};

/// Enforcement mode for [`StreamWatchdog`].
///
/// Defaults to [`WatchdogEnforcement::Observe`] so uncalibrated thresholds record telemetry
/// without aborting healthy turns.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WatchdogEnforcement {
    /// Observe-only calibration mode: detects and records shadow stalls with
    /// `would_abort: false`, never aborting active model streams.
    #[default]
    Observe,
    /// Active enforcement mode: emits `StallDetected { would_abort: true }` when a phase
    /// wire-idle budget or comment-only heartbeat cap is exceeded.
    Enforce,
}

/// Typed operational budgets for [`StreamWatchdog`].
///
/// All durations are `"TBD, measure first"` initial operational defaults pending live
/// `model_streams.jsonl` calibration. Notice there is intentionally **NO** total thinking
/// duration cap and **NO** global total-request timeout (`AP-2`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StreamWatchdogConfig {
    /// Whether detected stalls abort streams (`Enforce`) or only emit telemetry (`Observe`).
    #[serde(default)]
    pub enforcement: WatchdogEnforcement,
    /// `Connecting` phase DNS + TCP + TLS handshake budget in ms (`"TBD, measure first"`).
    pub connect_timeout_ms: u64,
    /// Base `AwaitingFirstByte` (TTFT) budget in ms (`"TBD, measure first"`).
    pub ttft_base_ms: u64,
    /// Additional `AwaitingFirstByte` budget in ms per 100k estimated prompt tokens
    /// (`"TBD, measure first"`).
    pub ttft_per_100k_prompt_tokens_ms: u64,
    /// Additional `AwaitingFirstByte` budget in ms keyed by [`ThinkingLevel`]
    /// (`"TBD, measure first"`).
    pub ttft_reasoning_bonus_ms: BTreeMap<ThinkingLevel, u64>,
    /// Sustained wire-silence budget in ms for `StreamingThinking` (`"TBD, measure first"`).
    /// There is **NO** hard total thinking duration cap.
    pub think_wire_idle_ms: u64,
    /// Elapsed `StreamingThinking` time in ms after which a healthy active reasoning stream
    /// emits non-aborting [`StreamWatchdogDecision::SlowActiveWarn`] (`"TBD, measure first"`).
    pub think_slow_active_warn_ms: u64,
    /// Sustained wire-silence budget in ms for `StreamingContent` (`"TBD, measure first"`).
    pub content_idle_ms: u64,
    /// Sustained wire-silence budget in ms for `StreamingToolCallArgs` (`"TBD, measure first"`).
    pub tool_args_idle_ms: u64,
    /// Sustained wire-silence budget in ms for `ServerToolInProgress` (`"TBD, measure first"`).
    pub server_tool_idle_ms: u64,
    /// Sustained wire-silence budget in ms for `AwaitingDone` (`"TBD, measure first"`).
    pub await_done_idle_ms: u64,
    /// Sustained stalled-status budget in ms for `PersistentPolling` (`"TBD, measure first"`).
    pub persistent_poll_idle_ms: u64,
    /// Maximum duration in ms accepting SSE `:` keepalive comments with zero semantic JSON
    /// events (`"TBD, measure first"`).
    pub comment_only_cap_ms: u64,
}

impl Default for StreamWatchdogConfig {
    fn default() -> Self {
        let mut ttft_reasoning_bonus_ms = BTreeMap::new();
        ttft_reasoning_bonus_ms.insert(ThinkingLevel::Off, 0);
        ttft_reasoning_bonus_ms.insert(ThinkingLevel::Minimal, 0);
        ttft_reasoning_bonus_ms.insert(ThinkingLevel::Low, 5_000);
        ttft_reasoning_bonus_ms.insert(ThinkingLevel::Medium, 15_000);
        ttft_reasoning_bonus_ms.insert(ThinkingLevel::High, 30_000);
        ttft_reasoning_bonus_ms.insert(ThinkingLevel::XHigh, 60_000);
        ttft_reasoning_bonus_ms.insert(ThinkingLevel::Max, 90_000);

        Self {
            enforcement: WatchdogEnforcement::Observe,
            connect_timeout_ms: 15_000,
            ttft_base_ms: 60_000,
            ttft_per_100k_prompt_tokens_ms: 45_000,
            ttft_reasoning_bonus_ms,
            think_wire_idle_ms: 90_000,
            think_slow_active_warn_ms: 180_000,
            content_idle_ms: 45_000,
            tool_args_idle_ms: 45_000,
            server_tool_idle_ms: 120_000,
            await_done_idle_ms: 30_000,
            persistent_poll_idle_ms: 300_000,
            comment_only_cap_ms: 120_000,
        }
    }
}

impl StreamWatchdogConfig {
    /// Default operational configuration with active stream stall enforcement enabled.
    pub fn enforced_default() -> Self {
        Self::default().with_enforcement(WatchdogEnforcement::Enforce)
    }

    /// Build a [`StreamWatchdogConfig`] starting from [`Self::enforced_default`] and honoring
    /// optional environment overrides via a pure lookup closure (ignoring invalid or zero values).
    pub fn from_env_lookup<F>(lookup: F) -> Self
    where
        F: Fn(&str) -> Option<String>,
    {
        let mut cfg = Self::enforced_default();
        if let Some(mode) = lookup("EPSILON_STREAM_WATCHDOG_MODE") {
            match mode.trim().to_ascii_lowercase().as_str() {
                "enforce" => cfg.enforcement = WatchdogEnforcement::Enforce,
                "observe" => cfg.enforcement = WatchdogEnforcement::Observe,
                _ => {}
            }
        }
        let parse_pos_ms = |key: &str| -> Option<u64> {
            lookup(key)
                .and_then(|raw| raw.trim().parse::<u64>().ok())
                .filter(|&ms| ms > 0)
        };
        if let Some(ms) = parse_pos_ms("EPSILON_STREAM_CONNECT_TIMEOUT_MS") {
            cfg.connect_timeout_ms = ms;
        }
        if let Some(ms) = parse_pos_ms("EPSILON_STREAM_TTFT_BASE_MS") {
            cfg.ttft_base_ms = ms;
        }
        if let Some(ms) = parse_pos_ms("EPSILON_STREAM_THINK_IDLE_MS") {
            cfg.think_wire_idle_ms = ms;
        }
        if let Some(ms) = parse_pos_ms("EPSILON_STREAM_CONTENT_IDLE_MS") {
            cfg.content_idle_ms = ms;
        }
        if let Some(ms) = parse_pos_ms("EPSILON_STREAM_TOOL_ARGS_IDLE_MS") {
            cfg.tool_args_idle_ms = ms;
        }
        if let Some(ms) = parse_pos_ms("EPSILON_STREAM_SERVER_TOOL_IDLE_MS") {
            cfg.server_tool_idle_ms = ms;
        }
        if let Some(ms) = parse_pos_ms("EPSILON_STREAM_AWAIT_DONE_IDLE_MS") {
            cfg.await_done_idle_ms = ms;
        }
        if let Some(ms) = parse_pos_ms("EPSILON_STREAM_PERSISTENT_POLL_IDLE_MS") {
            cfg.persistent_poll_idle_ms = ms;
        }
        if let Some(ms) = parse_pos_ms("EPSILON_STREAM_COMMENT_CAP_MS") {
            cfg.comment_only_cap_ms = ms;
        }
        cfg
    }

    /// Return a clone with the requested [`WatchdogEnforcement`] mode.
    pub fn with_enforcement(mut self, enforcement: WatchdogEnforcement) -> Self {
        self.enforcement = enforcement;
        self
    }

    /// Compute the deterministic adaptive `AwaitingFirstByte` TTFT budget:
    /// `ttft_base_ms + ttft_per_100k_prompt_tokens_ms * ceil(est_prompt_tokens / 100_000) + bonus(thinking_level)`.
    pub fn ttft_budget_ms(&self, est_prompt_tokens: u64, thinking_level: ThinkingLevel) -> u64 {
        let blocks = est_prompt_tokens.div_ceil(100_000);
        let token_scaled = self.ttft_per_100k_prompt_tokens_ms.saturating_mul(blocks);
        let reasoning_bonus = self
            .ttft_reasoning_bonus_ms
            .get(&thinking_level)
            .copied()
            .unwrap_or(0);
        self.ttft_base_ms
            .saturating_add(token_scaled)
            .saturating_add(reasoning_bonus)
    }
}

/// Structured evaluation outcome returned by [`StreamWatchdog::evaluate`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "decision", rename_all = "snake_case")]
pub enum StreamWatchdogDecision {
    /// Stream is actively progressing within its phase wire-idle and comment-only budgets.
    Healthy,
    /// Stream is healthy and wire-alive during an extended phase (such as deep
    /// `StreamingThinking`); advisory telemetry only, NEVER aborts.
    SlowActiveWarn {
        phase: StreamWatchdogPhase,
        phase_elapsed_ms: u64,
        idle_ms: u64,
    },
    /// Sustained wire silence or comment-only proxy heartbeat loop exceeded budget.
    /// `would_abort` is `true` only when `WatchdogEnforcement::Enforce` is active.
    StallDetected {
        phase: StreamWatchdogPhase,
        idle_ms: u64,
        comment_only_ms: u64,
        would_abort: bool,
    },
}

impl StreamWatchdogDecision {
    /// Returns `true` if and only if the caller should actively abort the stream.
    pub const fn should_abort(&self) -> bool {
        matches!(
            self,
            Self::StallDetected {
                would_abort: true,
                ..
            }
        )
    }
}

/// Serializable JSONL calibration telemetry record (`model_streams.jsonl`, Observe-first).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ModelStreamTelemetryRecord {
    pub provider: String,
    pub model: String,
    pub thinking_level: ThinkingLevel,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub http_version: Option<String>,
    pub est_prompt_tokens: u64,
    pub cached_tokens: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub connect_ms: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub headers_ms: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ttft_ms: Option<u64>,
    pub max_inter_chunk_gap_ms_by_phase: BTreeMap<StreamWatchdogPhase, u64>,
    pub comment_only_max_streak_ms: u64,
    pub total_turn_ms: u64,
    pub wire_bytes_received: u64,
    pub slow_active_warnings: u64,
    pub shadow_stall_count: u64,
    pub enforcement: WatchdogEnforcement,
    pub outcome: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error_class: Option<String>,
}

/// Pure deterministic 9-phase adaptive model stream watchdog state machine (`PR-01`).
#[derive(Debug, Clone)]
pub struct StreamWatchdog {
    config: StreamWatchdogConfig,
    est_prompt_tokens: u64,
    thinking_level: ThinkingLevel,
    phase: StreamWatchdogPhase,
    started_at_ms: u64,
    phase_entered_ms: u64,
    last_wire_activity_ms: u64,
    last_semantic_progress_ms: u64,
    saw_comment_since_semantic: bool,
    wire_bytes_received: u64,
    partial_output_emitted: bool,
    connect_ms: Option<u64>,
    headers_ms: Option<u64>,
    ttft_ms: Option<u64>,
    max_inter_chunk_gap_ms_by_phase: BTreeMap<StreamWatchdogPhase, u64>,
    comment_only_max_streak_ms: u64,
    slow_active_warnings: u64,
    shadow_stall_count: u64,
}

impl StreamWatchdog {
    /// Construct a new watchdog starting in [`StreamWatchdogPhase::Idle`] at `start_ms`.
    pub fn new(
        config: StreamWatchdogConfig,
        est_prompt_tokens: u64,
        thinking_level: ThinkingLevel,
        start_ms: u64,
    ) -> Self {
        Self {
            config,
            est_prompt_tokens,
            thinking_level,
            phase: StreamWatchdogPhase::Idle,
            started_at_ms: start_ms,
            phase_entered_ms: start_ms,
            last_wire_activity_ms: start_ms,
            last_semantic_progress_ms: start_ms,
            saw_comment_since_semantic: false,
            wire_bytes_received: 0,
            partial_output_emitted: false,
            connect_ms: None,
            headers_ms: None,
            ttft_ms: None,
            max_inter_chunk_gap_ms_by_phase: BTreeMap::new(),
            comment_only_max_streak_ms: 0,
            slow_active_warnings: 0,
            shadow_stall_count: 0,
        }
    }

    /// Access the watchdog configuration.
    pub fn config(&self) -> &StreamWatchdogConfig {
        &self.config
    }

    /// Current active phase of the stream lifecycle.
    pub const fn phase(&self) -> StreamWatchdogPhase {
        self.phase
    }

    /// Total HTTP body wire bytes observed so far.
    pub const fn wire_bytes_received(&self) -> u64 {
        self.wire_bytes_received
    }

    /// Whether any visible/partial model output (`ThoughtDelta`, `TextDelta`, `ToolCall`) has
    /// been emitted on this attempt.
    pub const fn partial_output_emitted(&self) -> bool {
        self.partial_output_emitted
    }

    /// Adaptive `AwaitingFirstByte` budget for this turn's prompt size and thinking level.
    pub fn ttft_budget_ms(&self) -> u64 {
        self.config
            .ttft_budget_ms(self.est_prompt_tokens, self.thinking_level)
    }

    /// Return the configured wire-idle budget for `phase`, or `None` for `Idle`.
    pub fn phase_budget_ms(&self, phase: StreamWatchdogPhase) -> Option<u64> {
        match phase {
            StreamWatchdogPhase::Idle => None,
            StreamWatchdogPhase::Connecting => Some(self.config.connect_timeout_ms),
            StreamWatchdogPhase::AwaitingFirstByte => Some(self.ttft_budget_ms()),
            StreamWatchdogPhase::ServerToolInProgress => Some(self.config.server_tool_idle_ms),
            StreamWatchdogPhase::StreamingThinking => Some(self.config.think_wire_idle_ms),
            StreamWatchdogPhase::StreamingContent => Some(self.config.content_idle_ms),
            StreamWatchdogPhase::StreamingToolCallArgs => Some(self.config.tool_args_idle_ms),
            StreamWatchdogPhase::AwaitingDone => Some(self.config.await_done_idle_ms),
            StreamWatchdogPhase::PersistentPolling => Some(self.config.persistent_poll_idle_ms),
        }
    }

    /// Return the next monotonic deadline (in ms) at which either the active phase's wire-idle
    /// budget or the comment-only keepalive cap will expire, or `None` when `Idle`.
    pub fn next_deadline_ms(&self) -> Option<u64> {
        let budget_ms = self.phase_budget_ms(self.phase)?;
        let wire_deadline = self.last_wire_activity_ms.saturating_add(budget_ms);
        if self.saw_comment_since_semantic {
            let effective_comment_cap = self.config.comment_only_cap_ms.max(budget_ms);
            let comment_deadline = self
                .last_semantic_progress_ms
                .saturating_add(effective_comment_cap);
            Some(wire_deadline.min(comment_deadline))
        } else {
            Some(wire_deadline)
        }
    }

    /// Begin establishing connection (`Connecting`).
    pub fn begin_connecting(&mut self, now_ms: u64) {
        self.started_at_ms = now_ms;
        self.transition_phase(StreamWatchdogPhase::Connecting, now_ms);
        self.last_wire_activity_ms = now_ms;
        self.last_semantic_progress_ms = now_ms;
        self.saw_comment_since_semantic = false;
    }

    /// Mark transport connection established and enter `AwaitingFirstByte`.
    pub fn on_connected(&mut self, now_ms: u64) {
        if self.connect_ms.is_none() {
            self.connect_ms = Some(now_ms.saturating_sub(self.started_at_ms));
        }
        self.record_gap(now_ms);
        self.last_wire_activity_ms = now_ms;
        self.last_semantic_progress_ms = now_ms;
        self.saw_comment_since_semantic = false;
        self.transition_phase(StreamWatchdogPhase::AwaitingFirstByte, now_ms);
    }

    /// Record HTTP response headers arrival while awaiting first SSE frame.
    pub fn on_headers_received(&mut self, now_ms: u64) {
        if self.headers_ms.is_none() {
            self.headers_ms = Some(now_ms.saturating_sub(self.started_at_ms));
        }
        self.record_gap(now_ms);
        self.last_wire_activity_ms = now_ms;
        self.last_semantic_progress_ms = now_ms;
        self.saw_comment_since_semantic = false;
        if matches!(
            self.phase,
            StreamWatchdogPhase::Idle | StreamWatchdogPhase::Connecting
        ) {
            self.transition_phase(StreamWatchdogPhase::AwaitingFirstByte, now_ms);
        }
    }

    /// Explicitly transition into `phase` with semantic progress at `now_ms`.
    pub fn enter_phase(&mut self, phase: StreamWatchdogPhase, now_ms: u64) {
        self.record_gap(now_ms);
        self.last_wire_activity_ms = now_ms;
        self.last_semantic_progress_ms = now_ms;
        self.saw_comment_since_semantic = false;
        self.transition_phase(phase, now_ms);
    }

    /// Record an SSE `:` comment-only heartbeat at `now_ms`.
    ///
    /// Resets short wire-idle detection without advancing semantic progress so
    /// [`StreamWatchdogConfig::comment_only_cap_ms`] still catches heartbeating proxies over a
    /// dead upstream backend.
    pub fn on_wire_comment(&mut self, wire_bytes_received: u64, now_ms: u64) {
        self.record_gap(now_ms);
        self.wire_bytes_received = self.wire_bytes_received.max(wire_bytes_received);
        self.last_wire_activity_ms = now_ms;
        self.saw_comment_since_semantic = true;
        let streak = now_ms.saturating_sub(self.last_semantic_progress_ms);
        self.comment_only_max_streak_ms = self.comment_only_max_streak_ms.max(streak);
    }

    /// Record a `PersistentPolling` poll response at `now_ms`.
    ///
    /// When `status_changed_or_grew` is `true`, advances semantic progress; otherwise only
    /// refreshes wire liveness so a job wedged in `queued`/`in_progress` is caught once it
    /// exceeds `persistent_poll_idle_ms` / `comment_only_cap_ms`.
    pub fn on_persistent_poll(&mut self, now_ms: u64, status_changed_or_grew: bool) {
        self.record_gap(now_ms);
        self.transition_phase(StreamWatchdogPhase::PersistentPolling, now_ms);
        self.last_wire_activity_ms = now_ms;
        if status_changed_or_grew {
            self.last_semantic_progress_ms = now_ms;
            self.saw_comment_since_semantic = false;
        } else {
            self.saw_comment_since_semantic = true;
            let streak = now_ms.saturating_sub(self.last_semantic_progress_ms);
            self.comment_only_max_streak_ms = self.comment_only_max_streak_ms.max(streak);
        }
    }

    /// Observe one [`ModelStreamEvent`] at monotonic timestamp `now_ms`.
    pub fn on_stream_event(&mut self, event: &ModelStreamEvent, now_ms: u64) {
        match event {
            ModelStreamEvent::StreamProgress {
                phase,
                wire_bytes_received,
                is_comment_only,
            } => {
                if *is_comment_only {
                    self.on_wire_comment(*wire_bytes_received, now_ms);
                } else {
                    self.record_gap(now_ms);
                    self.wire_bytes_received = self.wire_bytes_received.max(*wire_bytes_received);
                    if self.ttft_ms.is_none()
                        && !matches!(
                            phase,
                            StreamWatchdogPhase::Idle | StreamWatchdogPhase::Connecting
                        )
                    {
                        self.ttft_ms = Some(now_ms.saturating_sub(self.started_at_ms));
                    }
                    self.last_wire_activity_ms = now_ms;
                    self.last_semantic_progress_ms = now_ms;
                    self.saw_comment_since_semantic = false;
                    self.transition_phase(*phase, now_ms);
                }
            }
            ModelStreamEvent::ThoughtDelta { text, .. } => {
                self.record_gap(now_ms);
                if self.ttft_ms.is_none() {
                    self.ttft_ms = Some(now_ms.saturating_sub(self.started_at_ms));
                }
                self.wire_bytes_received =
                    self.wire_bytes_received.saturating_add(text.len() as u64);
                self.partial_output_emitted = true;
                self.last_wire_activity_ms = now_ms;
                self.last_semantic_progress_ms = now_ms;
                self.saw_comment_since_semantic = false;
                self.transition_phase(StreamWatchdogPhase::StreamingThinking, now_ms);
            }
            ModelStreamEvent::TextDelta { text, .. } => {
                self.record_gap(now_ms);
                if self.ttft_ms.is_none() {
                    self.ttft_ms = Some(now_ms.saturating_sub(self.started_at_ms));
                }
                self.wire_bytes_received =
                    self.wire_bytes_received.saturating_add(text.len() as u64);
                self.partial_output_emitted = true;
                self.last_wire_activity_ms = now_ms;
                self.last_semantic_progress_ms = now_ms;
                self.saw_comment_since_semantic = false;
                self.transition_phase(StreamWatchdogPhase::StreamingContent, now_ms);
            }
            ModelStreamEvent::ToolCall(_) => {
                self.record_gap(now_ms);
                if self.ttft_ms.is_none() {
                    self.ttft_ms = Some(now_ms.saturating_sub(self.started_at_ms));
                }
                self.partial_output_emitted = true;
                self.last_wire_activity_ms = now_ms;
                self.last_semantic_progress_ms = now_ms;
                self.saw_comment_since_semantic = false;
                self.transition_phase(StreamWatchdogPhase::StreamingToolCallArgs, now_ms);
            }
            ModelStreamEvent::ExecutableCode { code, .. } => {
                self.record_gap(now_ms);
                if self.ttft_ms.is_none() {
                    self.ttft_ms = Some(now_ms.saturating_sub(self.started_at_ms));
                }
                self.wire_bytes_received =
                    self.wire_bytes_received.saturating_add(code.len() as u64);
                self.partial_output_emitted = true;
                self.last_wire_activity_ms = now_ms;
                self.last_semantic_progress_ms = now_ms;
                self.saw_comment_since_semantic = false;
                self.transition_phase(StreamWatchdogPhase::ServerToolInProgress, now_ms);
            }
            ModelStreamEvent::CodeExecutionResult { output, .. } => {
                self.record_gap(now_ms);
                if self.ttft_ms.is_none() {
                    self.ttft_ms = Some(now_ms.saturating_sub(self.started_at_ms));
                }
                let output_bytes = output.as_deref().map_or(0, str::len) as u64;
                self.wire_bytes_received = self.wire_bytes_received.saturating_add(output_bytes);
                self.partial_output_emitted = true;
                self.last_wire_activity_ms = now_ms;
                self.last_semantic_progress_ms = now_ms;
                self.saw_comment_since_semantic = false;
                self.transition_phase(StreamWatchdogPhase::ServerToolInProgress, now_ms);
            }
            ModelStreamEvent::Usage(_) => {
                self.record_gap(now_ms);
                if self.ttft_ms.is_none() {
                    self.ttft_ms = Some(now_ms.saturating_sub(self.started_at_ms));
                }
                self.last_wire_activity_ms = now_ms;
                self.last_semantic_progress_ms = now_ms;
                self.saw_comment_since_semantic = false;
                // Do NOT transition to AwaitingDone on Usage(_): Gemini attaches
                // usageMetadata to non-terminal mid-thinking/mid-content/mid-server-tool
                // chunks. Entering AwaitingDone happens strictly via explicit
                // StreamProgress { phase: AwaitingDone, .. } or enter_phase(AwaitingDone, ..).
            }
            ModelStreamEvent::Done { .. } => {
                self.record_gap(now_ms);
                if self.ttft_ms.is_none() {
                    self.ttft_ms = Some(now_ms.saturating_sub(self.started_at_ms));
                }
                self.last_wire_activity_ms = now_ms;
                self.last_semantic_progress_ms = now_ms;
                self.saw_comment_since_semantic = false;
                self.transition_phase(StreamWatchdogPhase::Idle, now_ms);
            }
        }
    }

    /// Deterministically evaluate watchdog health at `now_ms`.
    pub fn evaluate(&mut self, now_ms: u64) -> StreamWatchdogDecision {
        let Some(budget_ms) = self.phase_budget_ms(self.phase) else {
            return StreamWatchdogDecision::Healthy;
        };

        let idle_ms = now_ms.saturating_sub(self.last_wire_activity_ms);
        let comment_only_ms = if self.saw_comment_since_semantic {
            now_ms.saturating_sub(self.last_semantic_progress_ms)
        } else {
            0
        };

        if self.phase != StreamWatchdogPhase::Idle {
            let entry = self
                .max_inter_chunk_gap_ms_by_phase
                .entry(self.phase)
                .or_insert(0);
            *entry = (*entry).max(idle_ms);
        }
        self.comment_only_max_streak_ms = self.comment_only_max_streak_ms.max(comment_only_ms);

        // Effective comment-only cap is at least the phase budget so proxy keepalives during a
        // large-prompt TTFT prefill never abort earlier than pure wire silence would.
        let effective_comment_cap_ms = self.config.comment_only_cap_ms.max(budget_ms);
        let wire_stalled = idle_ms >= budget_ms;
        let comment_loop_stalled =
            self.saw_comment_since_semantic && comment_only_ms >= effective_comment_cap_ms;

        if wire_stalled || comment_loop_stalled {
            self.shadow_stall_count = self.shadow_stall_count.saturating_add(1);
            let would_abort = matches!(self.config.enforcement, WatchdogEnforcement::Enforce);
            return StreamWatchdogDecision::StallDetected {
                phase: self.phase,
                idle_ms,
                comment_only_ms,
                would_abort,
            };
        }

        // StreamingThinking has NO total thinking duration cap; emit non-aborting SlowActiveWarn
        // when healthy reasoning runs longer than `think_slow_active_warn_ms`.
        let phase_elapsed_ms = now_ms.saturating_sub(self.phase_entered_ms);
        if self.phase == StreamWatchdogPhase::StreamingThinking
            && phase_elapsed_ms >= self.config.think_slow_active_warn_ms
        {
            self.slow_active_warnings = self.slow_active_warnings.saturating_add(1);
            return StreamWatchdogDecision::SlowActiveWarn {
                phase: self.phase,
                phase_elapsed_ms,
                idle_ms,
            };
        }

        StreamWatchdogDecision::Healthy
    }

    /// Build structured [`ProviderErrorMeta`] capturing the watchdog's current stream phase,
    /// wire byte count, and whether partial output was already emitted.
    pub fn provider_error_meta(&self, provider: impl Into<String>) -> ProviderErrorMeta {
        ProviderErrorMeta {
            provider: provider.into(),
            http_status: None,
            retry_after_ms: None,
            provider_code: Some("provider_stream_stalled".to_owned()),
            request_id: None,
            stream_phase: Some(self.phase),
            wire_bytes_received: self.wire_bytes_received,
            partial_output_emitted: self.partial_output_emitted,
            is_cached_content_error: false,
            is_payload_size_limit: false,
        }
    }

    /// Build a serializable JSONL calibration record (`model_streams.jsonl`) at turn end.
    #[allow(clippy::too_many_arguments)]
    pub fn finish_telemetry(
        &self,
        now_ms: u64,
        provider: impl Into<String>,
        model: impl Into<String>,
        cached_tokens: u64,
        http_version: Option<String>,
        outcome: impl Into<String>,
        error_class: Option<String>,
    ) -> ModelStreamTelemetryRecord {
        ModelStreamTelemetryRecord {
            provider: provider.into(),
            model: model.into(),
            thinking_level: self.thinking_level,
            http_version,
            est_prompt_tokens: self.est_prompt_tokens,
            cached_tokens,
            connect_ms: self.connect_ms,
            headers_ms: self.headers_ms,
            ttft_ms: self.ttft_ms,
            max_inter_chunk_gap_ms_by_phase: self.max_inter_chunk_gap_ms_by_phase.clone(),
            comment_only_max_streak_ms: self.comment_only_max_streak_ms,
            total_turn_ms: now_ms.saturating_sub(self.started_at_ms),
            wire_bytes_received: self.wire_bytes_received,
            slow_active_warnings: self.slow_active_warnings,
            shadow_stall_count: self.shadow_stall_count,
            enforcement: self.config.enforcement,
            outcome: outcome.into(),
            error_class,
        }
    }

    fn record_gap(&mut self, now_ms: u64) {
        if self.phase == StreamWatchdogPhase::Idle {
            return;
        }
        let gap = now_ms.saturating_sub(self.last_wire_activity_ms);
        let entry = self
            .max_inter_chunk_gap_ms_by_phase
            .entry(self.phase)
            .or_insert(0);
        *entry = (*entry).max(gap);
    }

    fn transition_phase(&mut self, next: StreamWatchdogPhase, now_ms: u64) {
        if self.phase != next {
            self.phase = next;
            self.phase_entered_ms = now_ms;
        }
    }
}

/// Deterministically estimate prompt tokens from a [`ModelRequest`] (~4 bytes/token heuristic)
/// for adaptive `AwaitingFirstByte` TTFT budget scaling (`PR-01`).
pub fn estimate_prompt_tokens(req: &ModelRequest) -> u64 {
    let mut bytes: u64 = 0;
    if let Some(ref sys) = req.system_instruction {
        bytes = bytes.saturating_add(sys.len() as u64);
    }
    for msg in &req.contents {
        for part in &msg.parts {
            match part {
                ModelPart::Text { text, .. } | ModelPart::Thought { text, .. } => {
                    bytes = bytes.saturating_add(text.len() as u64);
                }
                ModelPart::FunctionCall(call) => {
                    bytes = bytes.saturating_add(call.arguments.to_string().len() as u64);
                }
                ModelPart::FunctionResponse(res) => {
                    bytes = bytes.saturating_add(res.output.len() as u64);
                }
                ModelPart::InlineImage(img) => {
                    bytes = bytes.saturating_add(img.base64_data.len() as u64);
                }
                ModelPart::ExecutableCode { language, code, .. } => {
                    bytes = bytes
                        .saturating_add(language.len() as u64)
                        .saturating_add(code.len() as u64);
                }
                ModelPart::CodeExecutionResult {
                    outcome, output, ..
                } => {
                    bytes = bytes
                        .saturating_add(outcome.len() as u64)
                        .saturating_add(output.as_deref().map_or(0, str::len) as u64);
                }
            }
        }
    }
    for tool in &req.tools {
        bytes = bytes
            .saturating_add(tool.name.len() as u64)
            .saturating_add(tool.description.len() as u64)
            .saturating_add(tool.parameters_schema.to_string().len() as u64);
    }
    bytes.div_ceil(4)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_config_uses_observe_mode_and_scales_ttft_deterministically() {
        let cfg = StreamWatchdogConfig::default();
        assert_eq!(cfg.enforcement, WatchdogEnforcement::Observe);

        let small_low = cfg.ttft_budget_ms(10_000, ThinkingLevel::Low);
        let large_high = cfg.ttft_budget_ms(400_000, ThinkingLevel::High);
        let large_max = cfg.ttft_budget_ms(400_000, ThinkingLevel::Max);

        assert_eq!(
            small_low,
            cfg.ttft_base_ms + cfg.ttft_per_100k_prompt_tokens_ms + 5_000
        );
        assert_eq!(
            large_high,
            cfg.ttft_base_ms + 4 * cfg.ttft_per_100k_prompt_tokens_ms + 30_000
        );
        assert!(large_max > large_high);
        assert!(large_high > small_low);
    }

    #[test]
    fn observe_mode_reports_would_abort_false_while_enforce_reports_true() {
        let obs_cfg = StreamWatchdogConfig::default();
        let mut obs = StreamWatchdog::new(obs_cfg.clone(), 1_000, ThinkingLevel::High, 0);
        obs.enter_phase(StreamWatchdogPhase::StreamingContent, 1_000);
        let d_obs = obs.evaluate(1_000 + obs_cfg.content_idle_ms);
        assert!(matches!(
            d_obs,
            StreamWatchdogDecision::StallDetected {
                phase: StreamWatchdogPhase::StreamingContent,
                would_abort: false,
                ..
            }
        ));
        assert!(!d_obs.should_abort());

        let enf_cfg = obs_cfg.with_enforcement(WatchdogEnforcement::Enforce);
        let mut enf = StreamWatchdog::new(enf_cfg.clone(), 1_000, ThinkingLevel::High, 0);
        enf.enter_phase(StreamWatchdogPhase::StreamingContent, 1_000);
        let d_enf = enf.evaluate(1_000 + enf_cfg.content_idle_ms);
        assert!(matches!(
            d_enf,
            StreamWatchdogDecision::StallDetected {
                phase: StreamWatchdogPhase::StreamingContent,
                would_abort: true,
                ..
            }
        ));
        assert!(d_enf.should_abort());
    }

    #[test]
    fn telemetry_record_serializes_cleanly_as_single_line_jsonl() {
        let cfg = StreamWatchdogConfig::default();
        let mut wd = StreamWatchdog::new(cfg, 25_000, ThinkingLevel::XHigh, 1_000);
        wd.begin_connecting(1_000);
        wd.on_connected(1_120);
        wd.on_headers_received(1_250);
        wd.on_stream_event(
            &ModelStreamEvent::ThoughtDelta {
                text: "reasoning".to_owned(),
                thought_signature: None,
            },
            2_500,
        );
        wd.on_stream_event(
            &ModelStreamEvent::Done {
                usage: None,
                finish_reason: Some("STOP".to_owned()),
            },
            4_000,
        );

        let rec = wd.finish_telemetry(
            4_000,
            "gemini",
            "gemini-4-neon",
            12_000,
            Some("h2".to_owned()),
            "completed",
            None,
        );
        let line = serde_json::to_string(&rec).expect("serialize telemetry");
        assert!(!line.contains('\n'));
        let decoded: ModelStreamTelemetryRecord =
            serde_json::from_str(&line).expect("deserialize telemetry");
        assert_eq!(decoded, rec);
        assert_eq!(decoded.connect_ms, Some(120));
        assert_eq!(decoded.headers_ms, Some(250));
        assert_eq!(decoded.ttft_ms, Some(1_500));
        assert_eq!(decoded.total_turn_ms, 3_000);
    }

    #[test]
    fn enforced_default_enables_enforcement_without_mutating_observe_default() {
        assert_eq!(
            StreamWatchdogConfig::default().enforcement,
            WatchdogEnforcement::Observe
        );
        let enforced = StreamWatchdogConfig::enforced_default();
        assert_eq!(enforced.enforcement, WatchdogEnforcement::Enforce);
        assert_eq!(
            enforced.content_idle_ms,
            StreamWatchdogConfig::default().content_idle_ms
        );
    }

    #[test]
    fn from_env_lookup_applies_valid_overrides_and_ignores_invalid_or_zero_values() {
        let mut env = BTreeMap::new();
        env.insert(
            "EPSILON_STREAM_WATCHDOG_MODE".to_owned(),
            "  ObSeRvE ".to_owned(),
        );
        env.insert(
            "EPSILON_STREAM_CONNECT_TIMEOUT_MS".to_owned(),
            "8000".to_owned(),
        );
        env.insert("EPSILON_STREAM_TTFT_BASE_MS".to_owned(), "0".to_owned());
        env.insert("EPSILON_STREAM_THINK_IDLE_MS".to_owned(), "abc".to_owned());
        env.insert(
            "EPSILON_STREAM_CONTENT_IDLE_MS".to_owned(),
            "12000".to_owned(),
        );
        env.insert(
            "EPSILON_STREAM_TOOL_ARGS_IDLE_MS".to_owned(),
            "15000".to_owned(),
        );
        env.insert(
            "EPSILON_STREAM_SERVER_TOOL_IDLE_MS".to_owned(),
            "60000".to_owned(),
        );
        env.insert(
            "EPSILON_STREAM_AWAIT_DONE_IDLE_MS".to_owned(),
            "5000".to_owned(),
        );
        env.insert(
            "EPSILON_STREAM_PERSISTENT_POLL_IDLE_MS".to_owned(),
            "90000".to_owned(),
        );
        env.insert(
            "EPSILON_STREAM_COMMENT_CAP_MS".to_owned(),
            "25000".to_owned(),
        );

        let cfg = StreamWatchdogConfig::from_env_lookup(|k| env.get(k).cloned());
        let base = StreamWatchdogConfig::enforced_default();
        assert_eq!(cfg.enforcement, WatchdogEnforcement::Observe);
        assert_eq!(cfg.connect_timeout_ms, 8_000);
        // Zero and non-numeric values fall back cleanly to defaults.
        assert_eq!(cfg.ttft_base_ms, base.ttft_base_ms);
        assert_eq!(cfg.think_wire_idle_ms, base.think_wire_idle_ms);
        assert_eq!(cfg.content_idle_ms, 12_000);
        assert_eq!(cfg.tool_args_idle_ms, 15_000);
        assert_eq!(cfg.server_tool_idle_ms, 60_000);
        assert_eq!(cfg.await_done_idle_ms, 5_000);
        assert_eq!(cfg.persistent_poll_idle_ms, 90_000);
        assert_eq!(cfg.comment_only_cap_ms, 25_000);

        // Invalid mode falls back to Enforce default.
        let mut invalid_mode = BTreeMap::new();
        invalid_mode.insert(
            "EPSILON_STREAM_WATCHDOG_MODE".to_owned(),
            "unknown".to_owned(),
        );
        let cfg2 = StreamWatchdogConfig::from_env_lookup(|k| invalid_mode.get(k).cloned());
        assert_eq!(cfg2.enforcement, WatchdogEnforcement::Enforce);
    }

    #[test]
    fn next_deadline_ms_tracks_wire_idle_and_comment_only_cap() {
        let mut cfg = StreamWatchdogConfig::enforced_default();
        cfg.content_idle_ms = 5_000;
        cfg.comment_only_cap_ms = 12_000;

        let mut wd = StreamWatchdog::new(cfg, 0, ThinkingLevel::Off, 1_000);
        assert_eq!(wd.next_deadline_ms(), None);

        wd.enter_phase(StreamWatchdogPhase::StreamingContent, 1_000);
        assert_eq!(wd.next_deadline_ms(), Some(6_000));

        // Comment refreshes wire deadline to 4_000 + 5_000 = 9_000 while comment cap is 1_000 + 12_000 = 13_000.
        wd.on_wire_comment(16, 4_000);
        assert_eq!(wd.next_deadline_ms(), Some(9_000));

        // Another comment at 10_000 pushes wire deadline to 15_000, so comment cap (13_000) wins!
        wd.on_wire_comment(32, 10_000);
        assert_eq!(wd.next_deadline_ms(), Some(13_000));

        // Semantic progress clears the comment streak and restores pure wire deadline.
        wd.on_stream_event(
            &ModelStreamEvent::TextDelta {
                text: "ok".to_owned(),
                thought_signature: None,
            },
            11_000,
        );
        assert_eq!(wd.next_deadline_ms(), Some(16_000));
    }
}
