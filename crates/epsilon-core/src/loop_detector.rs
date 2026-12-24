//! Pure deterministic, zero-float cognitive `LoopDetector` (`S1..S6`), fixed-point
//! `ProgressEntropy` anti-false-positive damper, and 4-stage graduated cognitive ladder
//! (Proposed ADR 0026 §2.4, `PR-01`, `PR-02`, `[D4]`, `[D10]`, `[D35]`).
//!
//! Design invariants:
//! - Strictly pure deterministic Rust: zero floating-point arithmetic (`u32` milli-units `0..=1000`),
//!   zero `HashMap`/`HashSet` (ADR 0011), zero `tokio`, zero wall-clock calls, zero LLM calls.
//! - Defaults to `shadow_mode: true` (`Observe` only: records counterfactual `would_have_fired`
//!   telemetry with zero automated interventions until calibrated and explicitly opted into
//!   `shadow_mode: false`).
//! - Evaluates at committed turn and compaction boundaries and rebuilds bit-for-bit identically
//!   from append-only `SessionEntry` history (`PR-01`/`PR-02`).
//! - Honors `[D35]`/`F3-C3`: `WorkspaceMode::Inherit` is strictly `ConversationOnly` on Stage 3
//!   rewind and NEVER reverts a shared checkout.

use std::collections::{BTreeMap, BTreeSet, VecDeque};

use epsilon_proto::{
    AssistantPart, CoreTool, EntryId, EntryKind, SessionEntry, ToolCall, ToolResult, WorkspaceMode,
};
use serde::{Deserialize, Serialize};

use crate::error::CoreResult;
use crate::session_tree::SessionTree;

/// Six orthogonal deterministic cognitive stuckness signals (`S1..S6`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LoopSignalKind {
    /// S1: Same `(normalized_cmd_hash | cmd_family, exit_code, error_fingerprint)` repeating
    /// without verified progress (exempts `{grep, rg, diff, cmp, test}` exit code `1`).
    CmdErrRepeat,
    /// S2: `WorkspaceDigest` `A -> B -> A` oscillation OR repeated edits to the same file(s)
    /// with identical `error_fingerprint` and `test_pass_delta <= 0`.
    EditThrashCycle,
    /// S3: Consecutive shell `sleep` or inline interpreter (`time.sleep`/`setTimeout`) polling
    /// spins -> steers to `epsilon wait`.
    SleepPollSpin,
    /// S4: Rapid compaction cadence with low fixed-point token reclamation ratio.
    CompactionLoop,
    /// S5: Stagnant identical or overlapping `(target, range, query)` re-reads with 0 intervening
    /// mutation or compaction (truncation alone never triggers).
    ReadOrScrollSpin,
    /// S6: Consecutive empty, thought-only, `MAX_TOKENS`, `MALFORMED_FUNCTION_CALL`, or pure
    /// no-op turns (strictly exempts a single post-`view_image` turn).
    NoOpTurnStreak,
}

/// 4-stage graduated cognitive intervention ladder (`Observing -> Stage 1..4`).
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default, Serialize, Deserialize,
)]
#[serde(rename_all = "snake_case")]
pub enum InterventionStage {
    /// Stage 0: telemetry & sliding window observation only.
    #[default]
    Observing,
    /// Stage 1: targeted diagnostic `SystemNotice(LoopIntervention)` before next turn.
    SoftNudge,
    /// Stage 2: 1 tool-disabled (`tools: []`) forced self-reflection turn.
    HypothesisReset,
    /// Stage 3: bounded checkpoint rewind (`ConversationOnly` on `WorkspaceMode::Inherit`).
    CheckpointRewind,
    /// Stage 4: final tool-disabled handoff -> halt & bubble 1 hop to `@parent`.
    EscalateAndHalt,
}

/// Workspace handling policy for Stage 3 `CheckpointRewind` (`[D35]`/`F3-C3`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RewindWorkspacePolicy {
    /// Mandatory on `WorkspaceMode::Inherit`, `None`, `Isolated`, and non-`S2` signals:
    /// rewinds session conversation branch only and never touches working-tree files.
    ConversationOnly,
    /// Permitted only on isolated `Worktree`/`Fork` workspaces under `S2` edit thrashing
    /// (after mandatory `[D35]` pre-salvage).
    RestoreIsolatedWorktree,
}

/// Concrete intervention emitted when `shadow_mode == false` (or captured counterfactually in
/// `shadow_mode == true`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum InterventionAction {
    None,
    SoftNudge {
        signal: LoopSignalKind,
        message: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        recommended_command: Option<String>,
    },
    HypothesisReset {
        signal: LoopSignalKind,
        /// Always `true`: Stage 2 executes 1 turn with `tools: []`.
        disable_tools: bool,
        prompt: String,
        strip_stale_images: bool,
        pin_cli_anchors: bool,
    },
    CheckpointRewind {
        signal: LoopSignalKind,
        target_checkpoint_id: EntryId,
        workspace_policy: RewindWorkspacePolicy,
        rewind_attempt: u32,
        max_rewinds: u32,
    },
    EscalateAndHalt {
        signal: LoopSignalKind,
        /// Always `true`: final handoff turn runs tool-free before halting.
        disable_tools: bool,
        handoff_prompt: String,
        /// Strict 1-hop upward escalation to `@parent` (or Owner Attention Inbox at root).
        bubble_hops: u8,
    },
}

/// Counterfactual telemetry recorded when a signal would fire under `shadow_mode: true`
/// (or mirroring the fired intervention when `shadow_mode: false`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CounterfactualObservation {
    pub turn_index: u64,
    pub signal: LoopSignalKind,
    pub would_have_stage: InterventionStage,
    pub would_have_action: InterventionAction,
    pub progress: ProgressEntropy,
    pub detail: String,
}

/// Fixed-point (`0..=1000` milli-units, zero floats) progress & novelty summary over the
/// active stagnation window.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProgressEntropy {
    /// Composite forward novelty score in integer milli-units (`0..=1000`).
    pub novelty_milli: u32,
    /// Distinct files modified in the active window.
    pub new_files_modified: u32,
    /// Distinct non-oscillating `WorkspaceDigest` states observed in the active window.
    pub unique_workspace_states: u32,
    /// Prior error fingerprints resolved in the current turn / active window.
    pub resolved_errors: u32,
    /// Net test pass delta (`passed_now - passed_prev` or `failed_prev - failed_now`).
    pub test_pass_delta: i32,
    /// Whether git `HEAD` commit SHA advanced.
    pub git_head_advanced: bool,
    /// Whether a durable board post or card action succeeded.
    pub board_or_card_posted: bool,
    /// Distinct non-overlapping `(target, range, query)` read frontiers explored.
    pub novel_read_frontiers: u32,
}

impl ProgressEntropy {
    /// True when verified forward progress credit was observed on this turn.
    pub const fn has_verified_progress(&self) -> bool {
        self.resolved_errors > 0
            || self.test_pass_delta > 0
            || self.git_head_advanced
            || self.board_or_card_posted
    }

    /// Joint Stuckness Damper gate for `S1`, `S2`, and `S5`.
    ///
    /// Returns `true` iff the turn has ZERO verified progress credit AND `novelty_milli`
    /// is strictly below `p_low_milli`.
    pub const fn allows_cognitive_signal(&self, p_low_milli: u32) -> bool {
        self.resolved_errors == 0
            && self.test_pass_delta <= 0
            && !self.git_head_advanced
            && !self.board_or_card_posted
            && self.novelty_milli < p_low_milli
    }
}

/// Pure deterministic workspace state digest injected at turn boundaries (computed in RAM
/// by `FakeWorkspaceBackend` for `PR-01` simulation).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WorkspaceDigest {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub head_sha: Option<String>,
    /// Canonical hash of workspace diff + modified files.
    pub tree_digest: String,
    #[serde(default)]
    pub modified_files: BTreeSet<String>,
}

/// Canonical read-only inspection target/range/query extracted from a `bash` command (`S5`).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct ReadIntent {
    pub target: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub range: Option<(u64, u64)>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub query: Option<String>,
}

impl ReadIntent {
    /// Returns `true` when two reads inspect the exact same target and either identical
    /// `(range, query)` or overlapping explicit line/byte ranges.
    ///
    /// Sequential non-overlapping slices such as `(1, 100)` and `(101, 200)` return `false`.
    /// A full-file read (`range: None`) followed by a ranged paginated slice (`range: Some(..)`)
    /// also returns `false` so truncating `cat` -> paginated `sed -n` never false-triggers.
    pub fn overlaps(&self, other: &Self) -> bool {
        if self.target != other.target {
            return false;
        }
        match (self.range, other.range) {
            (Some((a1, b1)), Some((a2, b2))) => {
                if self.query != other.query {
                    return false;
                }
                let (lo1, hi1) = if a1 <= b1 { (a1, b1) } else { (b1, a1) };
                let (lo2, hi2) = if a2 <= b2 { (a2, b2) } else { (b2, a2) };
                lo1 <= hi2 && lo2 <= hi1
            }
            (None, None) => self.query == other.query,
            (Some(_), None) | (None, Some(_)) => false,
        }
    }
}

/// Outcome classification for a single command invocation (`S1`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CommandOutcomeClass {
    Success,
    /// Exit code `1` from `{grep, rg, fgrep, egrep, diff, cmp, test, [}` without error diagnostics.
    BenignQueryMiss,
    Error,
}

/// Single tool invocation observed within a committed turn.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TurnToolObservation {
    pub tool: CoreTool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub command: Option<String>,
    #[serde(default)]
    pub output: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stderr_snippet: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exit_code: Option<i32>,
    #[serde(default)]
    pub is_error: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub spilled_log_path: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub workspace_digest: Option<WorkspaceDigest>,
}

/// Committed turn observation evaluated at turn boundaries.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct TurnObservation {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub entry_id: Option<EntryId>,
    #[serde(default)]
    pub has_visible_text: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub finish_reason: Option<String>,
    #[serde(default)]
    pub tool_observations: Vec<TurnToolObservation>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub workspace_digest: Option<WorkspaceDigest>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub prompt_tokens: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub test_passed_count: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub test_failed_count: Option<u32>,
    #[serde(default)]
    pub board_or_card_posted: bool,
    /// Optional safe checkpoint recorded at/before this turn (used by Stage 3 rewind).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub checkpoint_id: Option<EntryId>,
}

/// Compaction boundary observation (`S4`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CompactionObservation {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub entry_id: Option<EntryId>,
    pub pre_tokens: u64,
    pub post_tokens: u64,
    /// Optional configured auto-compaction prompt token threshold (`0` if unknown).
    #[serde(default)]
    pub auto_compact_threshold: u64,
}

/// Result returned by `LoopDetector::observe_turn` and `LoopDetector::observe_compaction`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LoopEvaluation {
    pub turn_index: u64,
    pub stage: InterventionStage,
    pub shadow_mode: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub triggered_signal: Option<LoopSignalKind>,
    pub action: InterventionAction,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub would_have_fired: Option<CounterfactualObservation>,
    pub progress: ProgressEntropy,
    pub progress_reset_occurred: bool,
}

/// Typed operational knobs for `LoopDetector`.
///
/// Every numeric threshold below is **"TBD, measure first"** (`AGENTS.md`, Proposed ADR 0026 §5)
/// and MUST NOT be treated as a finalized production constant prior to shadow-mode calibration.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LoopDetectorConfig {
    /// Observe-first safety switch. Defaults to `true` (`Observe`: zero automated interventions,
    /// counterfactual telemetry only). Set `false` only for enforcement simulation proofs or after
    /// calibration graduation.
    pub shadow_mode: bool,
    /// Workspace isolation mode of the session (`WorkspaceMode::Inherit` forces
    /// `RewindWorkspacePolicy::ConversationOnly` per `[D35]`/`F3-C3`).
    pub workspace_mode: WorkspaceMode,
    /// Sliding window length in committed turns (`W`). Status: TBD, measure first.
    pub window_turns: usize,
    /// `S1` exact `(normalized_cmd_hash, exit_code, error_fingerprint)` repeat threshold (`K_s1_exact`).
    /// Status: TBD, measure first.
    pub k_s1_exact: u32,
    /// `S1` family `(cmd_family, exit_code, error_fingerprint)` repeat threshold (`K_s1_family`).
    /// Status: TBD, measure first.
    pub k_s1_family: u32,
    /// `S2` `WorkspaceDigest` `A -> B -> A` oscillation count threshold (`K_s2_cycles`).
    /// Status: TBD, measure first.
    pub k_s2_cycles: u32,
    /// `S2` same-file(s) + identical `error_fingerprint` zero-progress edit streak (`K_s2_edits`).
    /// Status: TBD, measure first.
    pub k_s2_edits: u32,
    /// `S3` swarm/board/task sleep-poll turn threshold (`K_s3_swarm`). Status: TBD, measure first.
    pub k_s3_swarm: u32,
    /// `S3` generic non-swarm sleep-poll consecutive turn threshold (`K_s3_generic`).
    /// Status: TBD, measure first.
    pub k_s3_generic: u32,
    /// `S4` compaction cadence lookback window in turns (`W_comp_turns`). Status: TBD, measure first.
    pub w_comp_turns: u64,
    /// `S4` minimum compactions within `w_comp_turns` (`K_s4_count`). Status: TBD, measure first.
    pub k_s4_count: u32,
    /// `S4` minimum token reclamation ratio in integer milli-units `0..=1000` (`R_s4_min_milli`).
    /// Status: TBD, measure first.
    pub r_s4_min_milli: u32,
    /// `S4` post-compaction threshold floor ratio in integer milli-units `0..=1000`
    /// (`P_s4_floor_milli`). Status: TBD, measure first.
    pub p_s4_floor_milli: u32,
    /// `S5` identical/overlapping re-read count with 0 intervening mutation/compaction
    /// (`K_s5_rereads`). Status: TBD, measure first.
    pub k_s5_rereads: u32,
    /// `S6` consecutive empty/thought-only/`MAX_TOKENS`/`MALFORMED_FUNCTION_CALL`/no-op turn streak
    /// (`K_s6_streak`). Status: TBD, measure first.
    pub k_s6_streak: u32,
    /// `ProgressEntropy` novelty gate ceiling in integer milli-units `0..=1000` (`P_low_milli`).
    /// Status: TBD, measure first.
    pub p_low_milli: u32,
    /// Persisting turns at Stage 1 before escalating to Stage 2 (`K_stage2`). Status: TBD, measure first.
    pub k_stage2_turns: u32,
    /// Persisting turns at Stage 2 before escalating to Stage 3 (`K_stage3`). Status: TBD, measure first.
    pub k_stage3_turns: u32,
    /// Persisting turns at Stage 3 before escalating to Stage 4 (`K_stage4`). Status: TBD, measure first.
    pub k_stage4_turns: u32,
    /// Maximum rewinds allowed per checkpoint target (`max_rewinds_per_checkpoint`, JSONL-counted).
    /// Status: TBD, measure first.
    pub max_rewinds_per_checkpoint: u32,
    /// Maximum total agent-initiated rewinds across the session (`F3-H3` ladder-farming defense).
    /// Status: TBD, measure first.
    pub max_rewinds_per_session: u32,
}

impl Default for LoopDetectorConfig {
    fn default() -> Self {
        Self {
            shadow_mode: true,
            workspace_mode: WorkspaceMode::Inherit,
            window_turns: 12,
            k_s1_exact: 3,
            k_s1_family: 3,
            k_s2_cycles: 1,
            k_s2_edits: 3,
            k_s3_swarm: 2,
            k_s3_generic: 3,
            w_comp_turns: 20,
            k_s4_count: 2,
            r_s4_min_milli: 250,
            p_s4_floor_milli: 800,
            k_s5_rereads: 3,
            k_s6_streak: 3,
            p_low_milli: 400,
            k_stage2_turns: 1,
            k_stage3_turns: 1,
            k_stage4_turns: 1,
            max_rewinds_per_checkpoint: 2,
            max_rewinds_per_session: 4,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct ErrorRecord {
    turn_index: u64,
    exact_key: (u64, i32, String),
    family_key: (String, i32, String),
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct DigestRecord {
    turn_index: u64,
    tree_digest: String,
    head_sha: Option<String>,
    modified_files: BTreeSet<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct TailNoveltyEntry {
    turn_index: u64,
    is_novel: bool,
    new_files_count: u32,
    novel_read_count: u32,
}

/// Pure deterministic cognitive loop detector (`PR-01`/`PR-02`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LoopDetector {
    config: LoopDetectorConfig,
    turn_index: u64,
    stage: InterventionStage,
    turns_at_stage: u32,
    shadow_stage: InterventionStage,
    shadow_turns_at_stage: u32,
    active_signal: Option<LoopSignalKind>,
    shadow_active_signal: Option<LoopSignalKind>,

    // S1 state
    error_window: VecDeque<ErrorRecord>,
    active_family_errors: BTreeMap<String, BTreeSet<String>>,
    last_error_fingerprint: Option<String>,

    // S2 state
    digest_window: VecDeque<DigestRecord>,
    last_head_sha: Option<String>,
    oscillation_turns: VecDeque<u64>,
    same_file_edit_streak: u32,
    last_edit_files: BTreeSet<String>,
    last_edit_error_fp: Option<String>,

    // S3 state
    swarm_sleep_streak: u32,
    generic_sleep_streak: u32,

    // S4 state
    compaction_turns: VecDeque<u64>,

    // S5 state
    read_history: VecDeque<(u64, ReadIntent)>,

    // S6 state
    noop_streak: u32,
    last_turn_had_view_image: bool,

    // ProgressEntropy tracking over active stagnation tail
    tail_novelty: VecDeque<TailNoveltyEntry>,
    seen_files_in_tail: BTreeSet<String>,
    seen_digests_in_tail: BTreeSet<String>,
    seen_error_keys_in_tail: BTreeSet<(String, i32, String)>,
    seen_reads_in_tail: Vec<ReadIntent>,
    last_test_passed: Option<u32>,
    last_test_failed: Option<u32>,

    // Stage 3 checkpoint & JSONL-counted rewind guard (unbypassable)
    active_checkpoint_id: Option<EntryId>,
    rewinds_per_checkpoint: BTreeMap<EntryId, u32>,
    total_session_rewinds: u32,

    // Counterfactual shadow telemetry
    shadow_observations: Vec<CounterfactualObservation>,
}

impl LoopDetector {
    /// Create a new pure `LoopDetector` with the given configuration.
    pub fn new(config: LoopDetectorConfig) -> Self {
        Self {
            config,
            turn_index: 0,
            stage: InterventionStage::Observing,
            turns_at_stage: 0,
            shadow_stage: InterventionStage::Observing,
            shadow_turns_at_stage: 0,
            active_signal: None,
            shadow_active_signal: None,
            error_window: VecDeque::new(),
            active_family_errors: BTreeMap::new(),
            last_error_fingerprint: None,
            digest_window: VecDeque::new(),
            last_head_sha: None,
            oscillation_turns: VecDeque::new(),
            same_file_edit_streak: 0,
            last_edit_files: BTreeSet::new(),
            last_edit_error_fp: None,
            swarm_sleep_streak: 0,
            generic_sleep_streak: 0,
            compaction_turns: VecDeque::new(),
            read_history: VecDeque::new(),
            noop_streak: 0,
            last_turn_had_view_image: false,
            tail_novelty: VecDeque::new(),
            seen_files_in_tail: BTreeSet::new(),
            seen_digests_in_tail: BTreeSet::new(),
            seen_error_keys_in_tail: BTreeSet::new(),
            seen_reads_in_tail: Vec::new(),
            last_test_passed: None,
            last_test_failed: None,
            active_checkpoint_id: None,
            rewinds_per_checkpoint: BTreeMap::new(),
            total_session_rewinds: 0,
            shadow_observations: Vec::new(),
        }
    }

    /// Create a `LoopDetector` with default `shadow_mode: true` (`Observe`) config.
    pub fn with_default_shadow_mode() -> Self {
        Self::new(LoopDetectorConfig::default())
    }

    pub fn config(&self) -> &LoopDetectorConfig {
        &self.config
    }

    pub fn turn_index(&self) -> u64 {
        self.turn_index
    }

    /// Current live intervention stage (always `Observing` while `shadow_mode == true`).
    pub fn stage(&self) -> InterventionStage {
        self.stage
    }

    /// Current counterfactual stage tracked under `shadow_mode`.
    pub fn shadow_stage(&self) -> InterventionStage {
        self.shadow_stage
    }

    /// Recorded counterfactual observations (`would_have_fired` log).
    pub fn shadow_observations(&self) -> &[CounterfactualObservation] {
        &self.shadow_observations
    }

    /// Record a safe checkpoint target for Stage 3 `CheckpointRewind`.
    pub fn record_checkpoint(&mut self, checkpoint_id: EntryId) {
        self.active_checkpoint_id = Some(checkpoint_id);
    }

    /// Record a committed JSONL rewind (`EntryKind::BranchSummary` / `BranchSwitch`) to enforce
    /// unbypassable `max_rewinds_per_checkpoint` and `max_rewinds_per_session` budgets across
    /// daemon restarts (`PR-02`, `F3-H3`).
    pub fn record_committed_rewind(&mut self, checkpoint_id: &EntryId) {
        let count = self
            .rewinds_per_checkpoint
            .entry(checkpoint_id.clone())
            .or_insert(0);
        *count = count.saturating_add(1);
        self.total_session_rewinds = self.total_session_rewinds.saturating_add(1);
    }

    pub fn rewinds_for_checkpoint(&self, checkpoint_id: &EntryId) -> u32 {
        self.rewinds_per_checkpoint
            .get(checkpoint_id)
            .copied()
            .unwrap_or(0)
    }

    pub fn total_session_rewinds(&self) -> u32 {
        self.total_session_rewinds
    }

    /// Rebuild an identical `LoopDetector` from a slice of committed `SessionEntry` records
    /// (`PR-01`/`PR-02`).
    pub fn rebuild_from_entries(config: LoopDetectorConfig, entries: &[SessionEntry]) -> Self {
        let mut detector = Self::new(config);
        detector.replay_entries(entries);
        detector
    }

    fn replay_entries(&mut self, entries: &[SessionEntry]) {
        let mut idx = 0usize;
        let mut last_prompt_tokens: Option<u64> = None;

        while idx < entries.len() {
            let entry = &entries[idx];
            match &entry.kind {
                EntryKind::SessionMeta(_) => {
                    self.record_checkpoint(entry.id.clone());
                    idx += 1;
                }
                EntryKind::BranchSummary {
                    abandoned_head_id, ..
                } => {
                    let target_ckpt = entry.parent_id.as_ref().unwrap_or(abandoned_head_id);
                    self.record_committed_rewind(target_ckpt);
                    idx += 1;
                }
                EntryKind::Compaction { .. } => {
                    let pre_tokens = last_prompt_tokens.unwrap_or(0);
                    let post_tokens = find_next_prompt_tokens(&entries[idx + 1..]).unwrap_or(0);
                    self.observe_compaction(&CompactionObservation {
                        entry_id: Some(entry.id.clone()),
                        pre_tokens,
                        post_tokens,
                        auto_compact_threshold: 0,
                    });
                    idx += 1;
                }
                EntryKind::AssistantTurn {
                    parts,
                    usage,
                    finish_reason,
                } => {
                    if let Some(u) = usage {
                        last_prompt_tokens = Some(u.prompt_tokens);
                    }
                    let has_visible_text = parts.iter().any(|p| match p {
                        AssistantPart::Text { text, .. } => !text.trim().is_empty(),
                        AssistantPart::ExecutableCode { code, .. } => !code.trim().is_empty(),
                        AssistantPart::CodeExecutionResult {
                            outcome, output, ..
                        } => {
                            !outcome.trim().is_empty()
                                || output.as_deref().is_some_and(|o| !o.trim().is_empty())
                        }
                        AssistantPart::Thought { .. } | AssistantPart::ToolCall(_) => false,
                    });
                    let mut calls_by_id: BTreeMap<String, &ToolCall> = BTreeMap::new();
                    let mut ordered_calls: Vec<&ToolCall> = Vec::new();
                    for part in parts {
                        if let AssistantPart::ToolCall(call) = part {
                            calls_by_id.insert(call.id.clone(), call);
                            ordered_calls.push(call);
                        }
                    }

                    // Consume immediately following ToolResult entries matching this turn's calls.
                    let mut results_by_call: BTreeMap<String, &ToolResult> = BTreeMap::new();
                    let mut j = idx + 1;
                    while j < entries.len() {
                        match &entries[j].kind {
                            EntryKind::ToolResult(res) => {
                                results_by_call.insert(res.call_id.clone(), res);
                                j += 1;
                            }
                            EntryKind::ToolCall(call) => {
                                calls_by_id.insert(call.id.clone(), call);
                                ordered_calls.push(call);
                                j += 1;
                            }
                            _ => break,
                        }
                    }

                    let mut tool_observations = Vec::new();
                    for call in ordered_calls {
                        let cmd = if call.tool == CoreTool::Bash {
                            call.arguments
                                .get("command")
                                .and_then(serde_json::Value::as_str)
                                .map(ToOwned::to_owned)
                        } else {
                            None
                        };
                        if let Some(res) = results_by_call.get(&call.id) {
                            tool_observations.push(TurnToolObservation {
                                tool: call.tool,
                                command: cmd,
                                output: res.output.clone(),
                                stderr_snippet: None,
                                exit_code: res.exit_code,
                                is_error: res.is_error,
                                spilled_log_path: res.spilled_log_path.clone(),
                                workspace_digest: None,
                            });
                        } else {
                            tool_observations.push(TurnToolObservation {
                                tool: call.tool,
                                command: cmd,
                                output: String::new(),
                                stderr_snippet: None,
                                exit_code: None,
                                is_error: false,
                                spilled_log_path: None,
                                workspace_digest: None,
                            });
                        }
                    }

                    let obs = TurnObservation {
                        entry_id: Some(entry.id.clone()),
                        has_visible_text,
                        finish_reason: finish_reason.clone(),
                        tool_observations,
                        workspace_digest: None,
                        prompt_tokens: usage.as_ref().map(|u| u.prompt_tokens),
                        test_passed_count: None,
                        test_failed_count: None,
                        board_or_card_posted: false,
                        checkpoint_id: None,
                    };
                    self.observe_turn(&obs);
                    idx = j;
                }
                _ => {
                    idx += 1;
                }
            }
        }
    }

    /// Rebuild an identical `LoopDetector` from a `SessionTree` (`PR-01`/`PR-02`).
    ///
    /// Replays turns and compactions along `tree.active_branch()?` while tallying
    /// `EntryKind::BranchSummary` rewind budgets across the ENTIRE tree (`tree.entry_ids()`)
    /// without double-counting active-branch summaries, so abandoned sibling branches can NEVER
    /// reset `max_rewinds_per_checkpoint` or `max_rewinds_per_session` across restarts (`F3-H3`).
    pub fn rebuild_from_tree(config: LoopDetectorConfig, tree: &SessionTree) -> CoreResult<Self> {
        let branch = tree.active_branch()?;
        let active_ids: BTreeSet<&EntryId> = branch.iter().map(|entry| &entry.id).collect();
        let owned: Vec<SessionEntry> = branch.into_iter().cloned().collect();

        let mut detector = Self::new(config);
        for id in tree.entry_ids() {
            if active_ids.contains(id) {
                continue;
            }
            if let Some(entry) = tree.get(id)
                && let EntryKind::BranchSummary {
                    abandoned_head_id, ..
                } = &entry.kind
            {
                let target_ckpt = entry.parent_id.as_ref().unwrap_or(abandoned_head_id);
                detector.record_committed_rewind(target_ckpt);
            }
        }

        detector.replay_entries(&owned);
        Ok(detector)
    }

    /// Evaluate a committed compaction boundary (`S4`).
    pub fn observe_compaction(&mut self, obs: &CompactionObservation) -> LoopEvaluation {
        self.turn_index = self.turn_index.saturating_add(1);
        let now_turn = self.turn_index;

        // Post-compaction re-grounding is legitimate: clear S5 read history.
        self.read_history.clear();
        self.seen_reads_in_tail.clear();

        self.compaction_turns.push_back(now_turn);
        let min_turn = now_turn.saturating_sub(self.config.w_comp_turns);
        while self.compaction_turns.front().is_some_and(|&t| t < min_turn) {
            self.compaction_turns.pop_front();
        }

        let reclamation_milli = compute_reclamation_milli(obs.pre_tokens, obs.post_tokens);
        let post_floor_milli = if obs.auto_compact_threshold > 0 {
            compute_ratio_milli(obs.post_tokens, obs.auto_compact_threshold)
        } else {
            0
        };

        let recent_count = self.compaction_turns.len() as u32;
        let low_reclamation = reclamation_milli < self.config.r_s4_min_milli
            || (obs.auto_compact_threshold > 0 && post_floor_milli >= self.config.p_s4_floor_milli);

        let progress = ProgressEntropy::default();
        let triggered = if recent_count >= self.config.k_s4_count && low_reclamation {
            Some((
                LoopSignalKind::CompactionLoop,
                format!(
                    "{recent_count} compactions within {} turns with reclamation {reclamation_milli}/1000 milli (post_floor {post_floor_milli}/1000)",
                    self.config.w_comp_turns
                ),
            ))
        } else {
            None
        };

        self.finalize_evaluation(now_turn, triggered, progress, false)
    }

    /// Evaluate a committed turn boundary across `S1`, `S2`, `S3`, `S5`, `S6` and `ProgressEntropy`.
    pub fn observe_turn(&mut self, obs: &TurnObservation) -> LoopEvaluation {
        self.turn_index = self.turn_index.saturating_add(1);
        let now_turn = self.turn_index;

        if let Some(ckpt) = &obs.checkpoint_id {
            self.record_checkpoint(ckpt.clone());
        }

        let window_start = now_turn.saturating_sub(self.config.window_turns as u64);
        self.prune_windows(window_start);

        // Track view_image exemption for S6.
        let this_turn_has_view_image = obs
            .tool_observations
            .iter()
            .any(|t| t.tool == CoreTool::ViewImage);
        let post_view_image_exempt = self.last_turn_had_view_image;
        self.last_turn_had_view_image = this_turn_has_view_image;

        // 1. Parse turn signals & progress credits.
        let mut resolved_errors = 0u32;
        let mut git_head_advanced = false;
        let mut board_or_card_posted = obs.board_or_card_posted;
        let mut turn_had_error = false;
        let mut turn_error_fp: Option<String> = None;
        let mut turn_new_error_key = false;
        let mut turn_novel_reads = 0u32;
        let mut turn_has_productive_cmd = false;
        let mut turn_called_epsilon_wait = false;
        let mut turn_had_swarm_sleep = false;
        let mut turn_had_generic_sleep = false;
        let mut turn_inferred_mutated_files: BTreeSet<String> = BTreeSet::new();
        let mut turn_had_mutation_cmd = false;

        let mut parsed_passed: Option<u32> = obs.test_passed_count;
        let mut parsed_failed: Option<u32> = obs.test_failed_count;

        let effective_digest = obs.workspace_digest.clone().or_else(|| {
            obs.tool_observations
                .iter()
                .rev()
                .find_map(|t| t.workspace_digest.clone())
        });

        for tool_obs in &obs.tool_observations {
            if tool_obs.tool == CoreTool::ViewImage {
                turn_has_productive_cmd = true;
                continue;
            }
            let cmd = tool_obs.command.as_deref().unwrap_or("");
            if is_epsilon_wait_command(cmd) {
                turn_called_epsilon_wait = true;
                turn_has_productive_cmd = true;
            }
            if is_board_or_card_post_command(cmd)
                && tool_obs.exit_code == Some(0)
                && !tool_obs.is_error
            {
                board_or_card_posted = true;
            }
            if is_git_commit_command(cmd) && tool_obs.exit_code == Some(0) && !tool_obs.is_error {
                git_head_advanced = true;
            }

            // Auto-parse test pass/fail counts when not explicitly provided.
            if (parsed_passed.is_none() || parsed_failed.is_none())
                && let Some((p, f)) = parse_test_counts(&tool_obs.output)
            {
                if parsed_passed.is_none() {
                    parsed_passed = Some(p);
                }
                if parsed_failed.is_none() {
                    parsed_failed = Some(f);
                }
            }

            // S3 sleep/poll detection.
            match detect_sleep_poll(cmd) {
                SleepPollKind::SwarmPoll => {
                    turn_had_swarm_sleep = true;
                }
                SleepPollKind::GenericSleep => {
                    turn_had_generic_sleep = true;
                }
                SleepPollKind::None => {}
            }

            // Track mutating commands (resets S5 read history for mutated targets).
            let mutated = detect_mutated_files_from_command(cmd);
            if !mutated.is_empty() || is_generic_mutation_command(cmd) {
                turn_had_mutation_cmd = true;
                for file in mutated {
                    self.clear_read_history_for_target(&file);
                    turn_inferred_mutated_files.insert(file);
                }
            }

            // S5 read-intent tracking (never triggers on truncation alone!).
            if let Some(intent) = parse_read_intent(cmd) {
                let already_seen_overlap = self
                    .seen_reads_in_tail
                    .iter()
                    .any(|prev| prev.overlaps(&intent));
                if !already_seen_overlap {
                    turn_novel_reads = turn_novel_reads.saturating_add(1);
                    self.seen_reads_in_tail.push(intent.clone());
                }
                self.read_history.push_back((now_turn, intent));
                turn_has_productive_cmd = true;
            }

            // S1 outcome classification & error bucketing.
            let outcome = classify_command_outcome(
                cmd,
                tool_obs.exit_code,
                tool_obs.is_error,
                &tool_obs.output,
                tool_obs.stderr_snippet.as_deref(),
            );
            let family = extract_cmd_family(cmd);
            match outcome {
                CommandOutcomeClass::Success => {
                    if let Some(prior_errs) = self.active_family_errors.remove(&family) {
                        resolved_errors = resolved_errors.saturating_add(prior_errs.len() as u32);
                    }
                    if !is_pure_noop_bash(cmd) {
                        turn_has_productive_cmd = true;
                    }
                }
                CommandOutcomeClass::BenignQueryMiss => {
                    // Strictly excluded from S1 error buckets!
                    turn_has_productive_cmd = true;
                }
                CommandOutcomeClass::Error => {
                    turn_had_error = true;
                    let ec = tool_obs.exit_code.unwrap_or(-1);
                    let err_fp = compute_error_fingerprint(
                        &tool_obs.output,
                        tool_obs.stderr_snippet.as_deref(),
                    );
                    let exact_hash = normalize_command_hash(cmd);
                    let fam_key = (family.clone(), ec, err_fp.clone());
                    if !self.seen_error_keys_in_tail.contains(&fam_key) {
                        // A brand-new error fingerprint for a family whose previous error
                        // disappeared indicates forward diagnostic movement (e.g. fixed E0308,
                        // now seeing a new downstream error).
                        if let Some(prev_set) = self.active_family_errors.get(&family)
                            && !prev_set.contains(&err_fp)
                            && !prev_set.is_empty()
                        {
                            resolved_errors = resolved_errors.saturating_add(1);
                        }
                        self.seen_error_keys_in_tail.insert(fam_key.clone());
                        turn_new_error_key = true;
                    }
                    self.active_family_errors
                        .entry(family)
                        .or_default()
                        .insert(err_fp.clone());
                    self.error_window.push_back(ErrorRecord {
                        turn_index: now_turn,
                        exact_key: (exact_hash, ec, err_fp.clone()),
                        family_key: fam_key,
                    });
                    turn_error_fp = Some(err_fp);
                }
            }
        }

        // Compute test_pass_delta from explicit or auto-parsed counts.
        let mut test_pass_delta = 0i32;
        if let Some(passed) = parsed_passed {
            if let Some(prev_passed) = self.last_test_passed {
                let dp = (passed as i64 - prev_passed as i64)
                    .clamp(i32::MIN as i64, i32::MAX as i64) as i32;
                test_pass_delta = dp;
            }
            self.last_test_passed = Some(passed);
        }
        if let Some(failed) = parsed_failed {
            if let Some(prev_failed) = self.last_test_failed {
                let df = (prev_failed as i64 - failed as i64)
                    .clamp(i32::MIN as i64, i32::MAX as i64) as i32;
                if df > test_pass_delta {
                    test_pass_delta = df;
                }
            }
            self.last_test_failed = Some(failed);
        }

        // 2. WorkspaceDigest & S2 tracking.
        let mut turn_new_files = 0u32;
        let mut turn_reverted_to_prior_digest = false;
        let mut turn_new_digest = false;
        let mut digest_changed = false;

        if let Some(digest) = &effective_digest {
            for f in &digest.modified_files {
                self.clear_read_history_for_target(f);
                if self.seen_files_in_tail.insert(f.clone()) {
                    turn_new_files = turn_new_files.saturating_add(1);
                }
            }
            if let (Some(prev_head), Some(curr_head)) = (&self.last_head_sha, &digest.head_sha)
                && prev_head != curr_head
            {
                git_head_advanced = true;
            }
            if digest.head_sha.is_some() {
                self.last_head_sha = digest.head_sha.clone();
            }

            let prev_digest_str = self.digest_window.back().map(|d| d.tree_digest.as_str());
            if prev_digest_str != Some(digest.tree_digest.as_str()) {
                digest_changed = true;
            }

            // Check A -> B -> A oscillation: current digest matches an earlier digest at distance >= 2
            // with at least one distinct intermediate digest and unchanged HEAD.
            let has_cycle = self.detect_digest_oscillation(digest);
            if has_cycle {
                turn_reverted_to_prior_digest = true;
                let failing_persists = turn_had_error
                    || !self.active_family_errors.is_empty()
                    || self.last_error_fingerprint.is_some();
                if failing_persists && !git_head_advanced {
                    self.oscillation_turns.push_back(now_turn);
                }
            } else if self.seen_digests_in_tail.insert(digest.tree_digest.clone()) {
                turn_new_digest = true;
            }

            self.digest_window.push_back(DigestRecord {
                turn_index: now_turn,
                tree_digest: digest.tree_digest.clone(),
                head_sha: digest.head_sha.clone(),
                modified_files: digest.modified_files.clone(),
            });
        } else {
            for f in &turn_inferred_mutated_files {
                if self.seen_files_in_tail.insert(f.clone()) {
                    turn_new_files = turn_new_files.saturating_add(1);
                }
            }
        }

        // Track S2 Trigger B: repeated edits to the exact same file subset with identical
        // error_fingerprint and test_pass_delta <= 0.
        let active_edit_files: BTreeSet<String> = effective_digest
            .as_ref()
            .map(|d| d.modified_files.clone())
            .filter(|s| !s.is_empty())
            .unwrap_or(turn_inferred_mutated_files);
        let effective_err_fp = turn_error_fp
            .clone()
            .or_else(|| self.last_error_fingerprint.clone());
        if let Some(ref fp) = turn_error_fp {
            self.last_error_fingerprint = Some(fp.clone());
        } else if resolved_errors > 0 && self.active_family_errors.is_empty() {
            self.last_error_fingerprint = None;
        }

        if (!active_edit_files.is_empty() && (digest_changed || turn_had_mutation_cmd))
            && test_pass_delta <= 0
            && resolved_errors == 0
        {
            if let Some(ref err_fp) = effective_err_fp {
                if active_edit_files == self.last_edit_files
                    && self.last_edit_error_fp.as_deref() == Some(err_fp.as_str())
                {
                    self.same_file_edit_streak = self.same_file_edit_streak.saturating_add(1);
                } else {
                    self.same_file_edit_streak = 1;
                    self.last_edit_files = active_edit_files;
                    self.last_edit_error_fp = Some(err_fp.clone());
                }
            } else {
                self.same_file_edit_streak = 0;
                self.last_edit_files.clear();
                self.last_edit_error_fp = None;
            }
        } else if resolved_errors > 0 || test_pass_delta > 0 || git_head_advanced {
            self.same_file_edit_streak = 0;
            self.last_edit_files.clear();
            self.last_edit_error_fp = None;
        }

        // 3. S3 sleep-poll streak update.
        if turn_called_epsilon_wait || board_or_card_posted || git_head_advanced {
            self.swarm_sleep_streak = 0;
            self.generic_sleep_streak = 0;
        } else if turn_had_swarm_sleep {
            self.swarm_sleep_streak = self.swarm_sleep_streak.saturating_add(1);
            self.generic_sleep_streak = 0;
        } else if turn_had_generic_sleep && !digest_changed && !board_or_card_posted {
            self.generic_sleep_streak = self.generic_sleep_streak.saturating_add(1);
            self.swarm_sleep_streak = 0;
        } else {
            self.swarm_sleep_streak = 0;
            self.generic_sleep_streak = 0;
        }

        // 4. S6 no-op turn streak update (strictly exempting a single post-view_image turn!).
        let is_noop = is_noop_turn(obs, turn_has_productive_cmd);
        if is_noop {
            if !post_view_image_exempt {
                self.noop_streak = self.noop_streak.saturating_add(1);
            }
        } else {
            self.noop_streak = 0;
        }

        // 5. Compute fixed-point ProgressEntropy (zero floats!).
        let verified_progress = resolved_errors > 0
            || test_pass_delta > 0
            || git_head_advanced
            || board_or_card_posted
            || turn_called_epsilon_wait;

        let is_turn_novel = !turn_reverted_to_prior_digest
            && (turn_new_files > 0
                || turn_novel_reads > 0
                || turn_new_error_key
                || (turn_new_digest && !turn_had_error)
                || verified_progress);

        self.tail_novelty.push_back(TailNoveltyEntry {
            turn_index: now_turn,
            is_novel: is_turn_novel,
            new_files_count: turn_new_files,
            novel_read_count: turn_novel_reads,
        });
        while self.tail_novelty.len() > self.config.window_turns.max(1) {
            self.tail_novelty.pop_front();
        }

        let novelty_milli = if turn_reverted_to_prior_digest {
            // Reverting to a prior failing digest yields zero forward novelty.
            0
        } else {
            let total = self.tail_novelty.len() as u64;
            let novel = self.tail_novelty.iter().filter(|e| e.is_novel).count() as u64;
            compute_ratio_milli(novel, total)
        };

        let progress = ProgressEntropy {
            novelty_milli,
            new_files_modified: self.seen_files_in_tail.len() as u32,
            unique_workspace_states: self.seen_digests_in_tail.len() as u32,
            resolved_errors,
            test_pass_delta,
            git_head_advanced,
            board_or_card_posted,
            novel_read_frontiers: self.seen_reads_in_tail.len() as u32,
        };

        // Verified progress resets stage -> Observing and clears stagnation streaks!
        if verified_progress {
            self.reset_on_verified_progress();
            return self.finalize_evaluation(now_turn, None, progress, true);
        }

        // 6. Evaluate signals in deterministic priority order.
        let cognitive_gate_open = progress.allows_cognitive_signal(self.config.p_low_milli);

        let triggered = self
            .check_s3_sleep_poll()
            .or_else(|| self.check_s6_noop())
            .or_else(|| {
                if cognitive_gate_open {
                    self.check_s2_edit_thrash()
                        .or_else(|| self.check_s1_cmd_err_repeat())
                        .or_else(|| self.check_s5_read_scroll_spin())
                } else {
                    None
                }
            });

        self.finalize_evaluation(now_turn, triggered, progress, false)
    }

    fn detect_digest_oscillation(&self, current: &WorkspaceDigest) -> bool {
        let len = self.digest_window.len();
        if len < 2 {
            return false;
        }
        // Must have a distinct immediate predecessor (t - 1) so consecutive unchanged digests
        // during read-only inspection do not count as A -> B -> A oscillation.
        let Some(prev) = self.digest_window.back() else {
            return false;
        };
        if prev.tree_digest == current.tree_digest {
            return false;
        }
        for earlier in self.digest_window.iter().take(len - 1) {
            if earlier.tree_digest == current.tree_digest && earlier.head_sha == current.head_sha {
                return true;
            }
        }
        false
    }

    fn check_s1_cmd_err_repeat(&self) -> Option<(LoopSignalKind, String)> {
        let mut exact_counts: BTreeMap<&(u64, i32, String), u32> = BTreeMap::new();
        let mut family_counts: BTreeMap<&(String, i32, String), u32> = BTreeMap::new();
        for rec in &self.error_window {
            *exact_counts.entry(&rec.exact_key).or_insert(0) += 1;
            *family_counts.entry(&rec.family_key).or_insert(0) += 1;
        }
        for ((_, ec, fp), count) in exact_counts {
            if count >= self.config.k_s1_exact {
                return Some((
                    LoopSignalKind::CmdErrRepeat,
                    format!("exact command repeated {count}x with exit_code={ec} err_fp={fp}"),
                ));
            }
        }
        for ((family, ec, fp), count) in family_counts {
            if count >= self.config.k_s1_family {
                return Some((
                    LoopSignalKind::CmdErrRepeat,
                    format!(
                        "cmd_family '{family}' repeated {count}x with exit_code={ec} err_fp={fp}"
                    ),
                ));
            }
        }
        None
    }

    fn check_s2_edit_thrash(&self) -> Option<(LoopSignalKind, String)> {
        let cycle_hits = self.oscillation_turns.len() as u32;
        if cycle_hits >= self.config.k_s2_cycles {
            return Some((
                LoopSignalKind::EditThrashCycle,
                format!("WorkspaceDigest A -> B -> A oscillation detected ({cycle_hits}x)"),
            ));
        }
        if self.same_file_edit_streak >= self.config.k_s2_edits {
            return Some((
                LoopSignalKind::EditThrashCycle,
                format!(
                    "same file set edited {}x with identical error fingerprint and test_pass_delta <= 0",
                    self.same_file_edit_streak
                ),
            ));
        }
        None
    }

    fn check_s3_sleep_poll(&self) -> Option<(LoopSignalKind, String)> {
        if self.swarm_sleep_streak >= self.config.k_s3_swarm {
            return Some((
                LoopSignalKind::SleepPollSpin,
                format!(
                    "swarm/board/task sleep-polling detected for {} consecutive turns; use `epsilon wait`",
                    self.swarm_sleep_streak
                ),
            ));
        }
        if self.generic_sleep_streak >= self.config.k_s3_generic {
            return Some((
                LoopSignalKind::SleepPollSpin,
                format!(
                    "generic sleep-polling detected for {} consecutive turns with zero progress",
                    self.generic_sleep_streak
                ),
            ));
        }
        None
    }

    fn check_s5_read_scroll_spin(&self) -> Option<(LoopSignalKind, String)> {
        for (idx, (_, intent)) in self.read_history.iter().enumerate() {
            let mut overlap_count = 1u32;
            for (_, other) in self.read_history.iter().skip(idx + 1) {
                if intent.overlaps(other) {
                    overlap_count = overlap_count.saturating_add(1);
                }
            }
            if overlap_count >= self.config.k_s5_rereads {
                return Some((
                    LoopSignalKind::ReadOrScrollSpin,
                    format!(
                        "stagnant overlapping read of '{}' ({overlap_count}x) with 0 intervening mutations or compaction",
                        intent.target
                    ),
                ));
            }
        }
        None
    }

    fn check_s6_noop(&self) -> Option<(LoopSignalKind, String)> {
        if self.noop_streak >= self.config.k_s6_streak {
            return Some((
                LoopSignalKind::NoOpTurnStreak,
                format!(
                    "{} consecutive empty/thought-only/malformed/no-op turns",
                    self.noop_streak
                ),
            ));
        }
        None
    }

    fn reset_on_verified_progress(&mut self) {
        self.stage = InterventionStage::Observing;
        self.turns_at_stage = 0;
        self.active_signal = None;
        self.shadow_stage = InterventionStage::Observing;
        self.shadow_turns_at_stage = 0;
        self.shadow_active_signal = None;
        self.error_window.clear();
        self.oscillation_turns.clear();
        self.same_file_edit_streak = 0;
        self.swarm_sleep_streak = 0;
        self.generic_sleep_streak = 0;
        self.noop_streak = 0;
        self.tail_novelty.clear();
        self.seen_files_in_tail.clear();
        self.seen_digests_in_tail.clear();
        self.seen_error_keys_in_tail.clear();
        self.seen_reads_in_tail.clear();
    }

    fn clear_read_history_for_target(&mut self, target: &str) {
        self.read_history
            .retain(|(_, intent)| !targets_match(&intent.target, target));
        self.seen_reads_in_tail
            .retain(|intent| !targets_match(&intent.target, target));
    }

    fn prune_windows(&mut self, window_start: u64) {
        while self
            .error_window
            .front()
            .is_some_and(|r| r.turn_index < window_start)
        {
            self.error_window.pop_front();
        }
        while self
            .digest_window
            .front()
            .is_some_and(|r| r.turn_index < window_start)
        {
            self.digest_window.pop_front();
        }
        while self
            .oscillation_turns
            .front()
            .is_some_and(|&t| t < window_start)
        {
            self.oscillation_turns.pop_front();
        }
        while self
            .read_history
            .front()
            .is_some_and(|(t, _)| *t < window_start)
        {
            self.read_history.pop_front();
        }
    }

    fn finalize_evaluation(
        &mut self,
        now_turn: u64,
        triggered: Option<(LoopSignalKind, String)>,
        progress: ProgressEntropy,
        progress_reset_occurred: bool,
    ) -> LoopEvaluation {
        let Some((signal, detail)) = triggered else {
            return LoopEvaluation {
                turn_index: now_turn,
                stage: self.stage,
                shadow_mode: self.config.shadow_mode,
                triggered_signal: None,
                action: InterventionAction::None,
                would_have_fired: None,
                progress,
                progress_reset_occurred,
            };
        };

        if self.config.shadow_mode {
            // Advance counterfactual shadow stage ONLY — never mutate live stage or rewind budgets!
            let prev_stage = self.shadow_stage;
            let mut next_stage =
                self.compute_next_stage(self.shadow_stage, self.shadow_turns_at_stage);
            let entered = next_stage != prev_stage;
            if entered
                && next_stage == InterventionStage::CheckpointRewind
                && self.can_rewind().is_none()
            {
                next_stage = InterventionStage::EscalateAndHalt;
            }
            if next_stage != prev_stage {
                self.shadow_stage = next_stage;
                self.shadow_turns_at_stage = 1;
            } else {
                self.shadow_turns_at_stage = self.shadow_turns_at_stage.saturating_add(1);
            }
            self.shadow_active_signal = Some(signal);

            let would_action =
                self.build_action_for_stage(self.shadow_stage, signal, &detail, entered, false);
            let obs = CounterfactualObservation {
                turn_index: now_turn,
                signal,
                would_have_stage: self.shadow_stage,
                would_have_action: would_action,
                progress,
                detail,
            };
            self.shadow_observations.push(obs.clone());

            LoopEvaluation {
                turn_index: now_turn,
                stage: InterventionStage::Observing,
                shadow_mode: true,
                triggered_signal: Some(signal),
                action: InterventionAction::None,
                would_have_fired: Some(obs),
                progress,
                progress_reset_occurred,
            }
        } else {
            // Enforcement mode: walk graduated ladder Observing -> Stage1 -> Stage2 -> Stage3 -> Stage4.
            let prev_stage = self.stage;
            let mut next_stage = self.compute_next_stage(self.stage, self.turns_at_stage);
            let entered = next_stage != prev_stage;
            if entered
                && next_stage == InterventionStage::CheckpointRewind
                && self.can_rewind().is_none()
            {
                next_stage = InterventionStage::EscalateAndHalt;
            }
            if next_stage != prev_stage {
                self.stage = next_stage;
                self.turns_at_stage = 1;
            } else {
                self.turns_at_stage = self.turns_at_stage.saturating_add(1);
            }
            self.active_signal = Some(signal);
            self.shadow_stage = self.stage;
            self.shadow_turns_at_stage = self.turns_at_stage;
            self.shadow_active_signal = Some(signal);

            let action = self.build_action_for_stage(self.stage, signal, &detail, entered, true);
            let obs = CounterfactualObservation {
                turn_index: now_turn,
                signal,
                would_have_stage: self.stage,
                would_have_action: action.clone(),
                progress,
                detail,
            };

            LoopEvaluation {
                turn_index: now_turn,
                stage: self.stage,
                shadow_mode: false,
                triggered_signal: Some(signal),
                action,
                would_have_fired: Some(obs),
                progress,
                progress_reset_occurred,
            }
        }
    }

    fn can_rewind(&self) -> Option<(&EntryId, u32)> {
        let ckpt = self.active_checkpoint_id.as_ref()?;
        let ckpt_used = self.rewinds_for_checkpoint(ckpt);
        if ckpt_used >= self.config.max_rewinds_per_checkpoint {
            return None;
        }
        if self.total_session_rewinds >= self.config.max_rewinds_per_session {
            return None;
        }
        Some((ckpt, ckpt_used))
    }

    fn compute_next_stage(
        &self,
        current: InterventionStage,
        turns_at_current: u32,
    ) -> InterventionStage {
        match current {
            InterventionStage::Observing => InterventionStage::SoftNudge,
            InterventionStage::SoftNudge => {
                if turns_at_current >= self.config.k_stage2_turns {
                    InterventionStage::HypothesisReset
                } else {
                    InterventionStage::SoftNudge
                }
            }
            InterventionStage::HypothesisReset => {
                if turns_at_current >= self.config.k_stage3_turns {
                    if self.can_rewind().is_some() {
                        InterventionStage::CheckpointRewind
                    } else {
                        InterventionStage::EscalateAndHalt
                    }
                } else {
                    InterventionStage::HypothesisReset
                }
            }
            InterventionStage::CheckpointRewind => {
                if turns_at_current >= self.config.k_stage4_turns {
                    InterventionStage::EscalateAndHalt
                } else {
                    InterventionStage::CheckpointRewind
                }
            }
            InterventionStage::EscalateAndHalt => InterventionStage::EscalateAndHalt,
        }
    }

    fn build_action_for_stage(
        &mut self,
        stage: InterventionStage,
        signal: LoopSignalKind,
        detail: &str,
        entered_stage: bool,
        commit_rewind_budget: bool,
    ) -> InterventionAction {
        match stage {
            InterventionStage::Observing => InterventionAction::None,
            InterventionStage::SoftNudge => {
                let recommended_command = if signal == LoopSignalKind::SleepPollSpin {
                    Some("epsilon wait children".to_owned())
                } else {
                    None
                };
                let message = match signal {
                    LoopSignalKind::SleepPollSpin => format!(
                        "LoopDetector Stage 1 (SoftNudge): {detail}. Stop sleeping/polling and run `epsilon wait children` (or `epsilon wait all` / `epsilon wait event`) and end your turn."
                    ),
                    _ => format!(
                        "LoopDetector Stage 1 (SoftNudge): {detail}. Change approach rather than repeating the same failing step."
                    ),
                };
                InterventionAction::SoftNudge {
                    signal,
                    message,
                    recommended_command,
                }
            }
            InterventionStage::HypothesisReset => InterventionAction::HypothesisReset {
                signal,
                disable_tools: true,
                prompt: format!(
                    "LoopDetector Stage 2 (HypothesisReset, tools disabled for 1 turn): {detail}. State (1) the failed hypothesis, (2) why repeated attempts matched, (3) a genuinely different plan, or (4) whether to rewind/escalate."
                ),
                strip_stale_images: signal == LoopSignalKind::CompactionLoop,
                pin_cli_anchors: signal == LoopSignalKind::CompactionLoop,
            },
            InterventionStage::CheckpointRewind => {
                // Consume rewind budget and emit CheckpointRewind ONLY on the transition INTO
                // CheckpointRewind so holding in Stage 3 when `k_stage4_turns > 1` neither
                // double-consumes rewind budget nor emits a mismatched EscalateAndHalt action.
                if !entered_stage {
                    return InterventionAction::None;
                }
                let Some((ckpt_ref, ckpt_used)) = self.can_rewind() else {
                    return InterventionAction::None;
                };
                let ckpt = ckpt_ref.clone();
                let attempt = ckpt_used.saturating_add(1);
                let workspace_policy = match (self.config.workspace_mode, signal) {
                    (
                        WorkspaceMode::Worktree | WorkspaceMode::Fork,
                        LoopSignalKind::EditThrashCycle,
                    ) => RewindWorkspacePolicy::RestoreIsolatedWorktree,
                    // [D35]/F3-C3: WorkspaceMode::Inherit MUST strictly be ConversationOnly!
                    _ => RewindWorkspacePolicy::ConversationOnly,
                };
                if commit_rewind_budget {
                    self.record_committed_rewind(&ckpt);
                }
                InterventionAction::CheckpointRewind {
                    signal,
                    target_checkpoint_id: ckpt,
                    workspace_policy,
                    rewind_attempt: attempt,
                    max_rewinds: self.config.max_rewinds_per_checkpoint,
                }
            }
            InterventionStage::EscalateAndHalt => self.build_escalate_action(signal, detail),
        }
    }

    fn build_escalate_action(&self, signal: LoopSignalKind, detail: &str) -> InterventionAction {
        InterventionAction::EscalateAndHalt {
            signal,
            disable_tools: true,
            handoff_prompt: format!(
                "LoopDetector Stage 4 (EscalateAndHalt, tools disabled): {detail}. Produce a concise handoff summarizing root-cause evidence and blockers, then halt for 1-hop escalation to @parent."
            ),
            bubble_hops: 1,
        }
    }
}

/// Pure fixed-point integer ratio in milli-units (`0..=1000`, zero floats).
pub fn compute_ratio_milli(numerator: u64, denominator: u64) -> u32 {
    if denominator == 0 {
        return 0;
    }
    let scaled = (u128::from(numerator) * 1000) / u128::from(denominator);
    scaled.min(1000) as u32
}

/// Pure fixed-point token reclamation ratio in milli-units (`0..=1000`, zero floats).
pub fn compute_reclamation_milli(pre_tokens: u64, post_tokens: u64) -> u32 {
    if pre_tokens == 0 {
        return 0;
    }
    let reclaimed = pre_tokens.saturating_sub(post_tokens);
    compute_ratio_milli(reclaimed, pre_tokens)
}

/// Classify a command outcome into `Success`, `BenignQueryMiss`, or `Error` (`S1`).
///
/// Strictly exempts `{grep, rg, fgrep, egrep, diff, cmp, test, [}` with `exit_code == Some(1)`
/// when stderr does not contain a fatal error diagnostic.
pub fn classify_command_outcome(
    command: &str,
    exit_code: Option<i32>,
    is_error: bool,
    output: &str,
    stderr_snippet: Option<&str>,
) -> CommandOutcomeClass {
    if exit_code == Some(0) && !is_error {
        return CommandOutcomeClass::Success;
    }
    if exit_code == Some(1) {
        let bin = extract_primary_binary(command);
        if matches!(
            bin.as_str(),
            "grep" | "rg" | "fgrep" | "egrep" | "diff" | "cmp" | "test" | "["
        ) {
            let err_text = stderr_snippet.unwrap_or(output);
            if !has_benign_query_fatal_stderr(err_text) {
                return CommandOutcomeClass::BenignQueryMiss;
            }
        }
    }
    if is_error || exit_code != Some(0) {
        CommandOutcomeClass::Error
    } else {
        CommandOutcomeClass::Success
    }
}

fn has_benign_query_fatal_stderr(text: &str) -> bool {
    let lower = text.to_ascii_lowercase();
    lower.contains("no such file or directory")
        || lower.contains("permission denied")
        || lower.contains("invalid option")
        || lower.contains("unrecognized option")
        || lower.contains("regex parse error")
        || lower.contains("fatal:")
}

/// Extract the primary executable basename from a shell command (skipping env assignments and
/// common transparent wrappers).
pub fn extract_primary_binary(command: &str) -> String {
    let tokens = split_simple_shell_tokens(command);
    let mut i = 0usize;
    while i < tokens.len() {
        let tok = tokens[i].as_str();
        if is_env_assignment(tok)
            || matches!(
                tok,
                "env" | "time" | "nice" | "nohup" | "command" | "tools/dev"
            )
        {
            i += 1;
            continue;
        }
        if tok == "timeout" {
            i += 2;
            continue;
        }
        return basename_str(tok).to_owned();
    }
    String::new()
}

/// Extract `(binary, subcommand)` family key for `S1` bucketing.
pub fn extract_cmd_family(command: &str) -> String {
    let tokens = split_simple_shell_tokens(command);
    let mut i = 0usize;
    while i < tokens.len() {
        let tok = tokens[i].as_str();
        if is_env_assignment(tok)
            || matches!(
                tok,
                "env" | "time" | "nice" | "nohup" | "command" | "tools/dev"
            )
        {
            i += 1;
            continue;
        }
        if tok == "timeout" {
            i += 2;
            continue;
        }
        let bin = if tok.starts_with("./") || tok.starts_with("scripts/") {
            tok.trim_start_matches("./").to_owned()
        } else {
            basename_str(tok).to_owned()
        };
        if let Some(sub) = tokens.get(i + 1) {
            let sub_s = sub.as_str();
            if !sub_s.starts_with('-')
                && !matches!(sub_s, "|" | "||" | "&&" | ";" | ">" | ">>" | "<")
                && matches!(
                    bin.as_str(),
                    "epsilon"
                        | "cargo"
                        | "git"
                        | "npm"
                        | "pnpm"
                        | "yarn"
                        | "docker"
                        | "kubectl"
                        | "nix"
                        | "hr"
                        | "node"
                        | "python"
                        | "python3"
                )
            {
                let sub_norm = basename_str(sub_s);
                return format!("{bin} {sub_norm}");
            }
        }
        return bin;
    }
    String::new()
}

/// Compute a deterministic 64-bit FNV-1a hash of a volatile-stripped normalized command string.
pub fn normalize_command_hash(command: &str) -> u64 {
    let normalized = strip_volatile_tokens(command);
    fnv1a_64(normalized.as_bytes())
}

/// Compute a deterministic error fingerprint stripping volatile hex addresses, timestamps,
/// timings, line numbers, PIDs, temp paths, and epsilon entity IDs (`S1`).
pub fn compute_error_fingerprint(output: &str, stderr_snippet: Option<&str>) -> String {
    let source = stderr_snippet
        .filter(|s| !s.trim().is_empty())
        .unwrap_or(output);
    let selected = select_diagnostic_lines(source);
    let normalized = strip_volatile_tokens(&selected);
    format!("{:016x}", fnv1a_64(normalized.as_bytes()))
}

fn select_diagnostic_lines(text: &str) -> String {
    let non_empty: Vec<&str> = text
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .collect();
    if non_empty.is_empty() {
        return String::new();
    }
    // Prefer explicit diagnostic lines when present.
    let mut diag: Vec<&str> = Vec::new();
    for line in &non_empty {
        let lower = line.to_ascii_lowercase();
        if line.starts_with("error[")
            || line.starts_with("error:")
            || lower.contains("traceback (most recent call last)")
            || lower.contains("exception")
            || lower.contains("modulenotfounderror")
            || lower.contains("syntaxerror")
            || lower.contains("typeerror")
            || lower.contains("evalerror")
            || lower.contains("unrecognized subcommand")
            || lower.contains("unexpected argument")
            || lower.contains("target text not found")
            || lower.contains("panicked at")
            || lower.contains("assertion failed")
            || lower.starts_with("failed")
        {
            diag.push(line);
            if diag.len() >= 6 {
                break;
            }
        }
    }
    if !diag.is_empty() {
        return diag.join("\n");
    }
    let start = non_empty.len().saturating_sub(6);
    non_empty[start..].join("\n")
}

/// Deterministic, zero-regex volatile token scrubber for command & error fingerprinting.
pub fn strip_volatile_tokens(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut prev_space = true;
    let mut prev_two = ["", ""];
    for raw_word in input.split_whitespace() {
        let word = if (prev_two[0].eq_ignore_ascii_case("unrecognized")
            && prev_two[1].eq_ignore_ascii_case("subcommand"))
            || (prev_two[0].eq_ignore_ascii_case("unexpected")
                && prev_two[1].eq_ignore_ascii_case("argument"))
        {
            "<arg>".to_owned()
        } else {
            normalize_single_token(raw_word)
        };
        prev_two[0] = prev_two[1];
        prev_two[1] = raw_word.trim_matches(|c: char| !c.is_ascii_alphanumeric());
        if word.is_empty() {
            continue;
        }
        if !prev_space {
            out.push(' ');
        }
        out.push_str(&word);
        prev_space = false;
    }
    out
}

fn normalize_single_token(raw: &str) -> String {
    // Strip temp paths like /tmp/... or /var/folders/...
    if raw.starts_with("/tmp/") || raw.starts_with("/var/tmp/") {
        return "<tmp>".to_owned();
    }
    // Strip epsilon IDs: sess-..., ent-..., task-..., call-..., op-..., card-...
    let trimmed = raw
        .trim_matches(|c: char| matches!(c, ',' | ';' | ')' | '(' | '[' | ']' | '\'' | '"' | ':'));
    for prefix in ["sess-", "ent-", "task-", "call-", "op-", "card-", "swm-"] {
        if let Some(rest) = trimmed.strip_prefix(prefix)
            && !rest.is_empty()
            && rest
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-')
        {
            return "<id>".to_owned();
        }
    }
    // Strip hex addresses 0x...
    if let Some(hex) = trimmed
        .strip_prefix("0x")
        .or_else(|| trimmed.strip_prefix("0X"))
        && !hex.is_empty()
        && hex.chars().all(|c| c.is_ascii_hexdigit())
    {
        return "<hex>".to_owned();
    }
    // Strip ISO timestamps / dates / clock times (e.g. 2026-12-18T14:22:10Z, 14:22:10.123)
    if looks_like_timestamp(trimmed) {
        return "<ts>".to_owned();
    }
    // Strip durations like 12.34s, 450ms, 120us, 2m3s
    if looks_like_duration(trimmed) {
        return "<dur>".to_owned();
    }
    // Strip PID=12345 or pid=12345
    let lower = trimmed.to_ascii_lowercase();
    if let Some(rest) = lower.strip_prefix("pid=")
        && !rest.is_empty()
        && rest.chars().all(|c| c.is_ascii_digit())
    {
        return "pid=<pid>".to_owned();
    }
    // Strip file:line:col or file:line suffixes
    if let Some(stripped_loc) = strip_file_line_col(trimmed) {
        return stripped_loc;
    }
    // Strip standalone pure numeric tokens (line numbers, PIDs, port numbers, counts)
    if !trimmed.is_empty() && trimmed.chars().all(|c| c.is_ascii_digit()) {
        return "<num>".to_owned();
    }
    trimmed.to_ascii_lowercase()
}

fn looks_like_timestamp(s: &str) -> bool {
    let bytes = s.as_bytes();
    // YYYY-MM-DD...
    if bytes.len() >= 10
        && bytes[0..4].iter().all(u8::is_ascii_digit)
        && bytes[4] == b'-'
        && bytes[5..7].iter().all(u8::is_ascii_digit)
        && bytes[7] == b'-'
        && bytes[8..10].iter().all(u8::is_ascii_digit)
    {
        return true;
    }
    // HH:MM:SS...
    if bytes.len() >= 8
        && bytes[0..2].iter().all(u8::is_ascii_digit)
        && bytes[2] == b':'
        && bytes[3..5].iter().all(u8::is_ascii_digit)
        && bytes[5] == b':'
        && bytes[6..8].iter().all(u8::is_ascii_digit)
    {
        return true;
    }
    false
}

fn looks_like_duration(s: &str) -> bool {
    for suffix in ["ms", "us", "ns", "s"] {
        if let Some(num) = s.strip_suffix(suffix)
            && !num.is_empty()
            && num.chars().all(|c| c.is_ascii_digit() || c == '.')
            && num.chars().any(|c| c.is_ascii_digit())
        {
            return true;
        }
    }
    false
}

fn strip_file_line_col(s: &str) -> Option<String> {
    let mut parts: Vec<&str> = s.split(':').collect();
    if parts.len() < 2 {
        return None;
    }
    let mut stripped_any = false;
    while parts.len() >= 2 {
        let last = *parts.last()?;
        if !last.is_empty() && last.chars().all(|c| c.is_ascii_digit()) {
            parts.pop();
            stripped_any = true;
        } else {
            break;
        }
    }
    if stripped_any && !parts.is_empty() && !parts[0].is_empty() {
        Some(format!("{}:<loc>", parts.join(":").to_ascii_lowercase()))
    } else {
        None
    }
}

fn fnv1a_64(bytes: &[u8]) -> u64 {
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    for &b in bytes {
        hash ^= u64::from(b);
        hash = hash.wrapping_mul(0x0100_0000_01b3);
    }
    hash
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SleepPollKind {
    None,
    GenericSleep,
    SwarmPoll,
}

fn references_epsilon_poll_target(lower: &str) -> bool {
    lower.contains("epsilon swarm")
        || lower.contains("epsilon board")
        || lower.contains("epsilon task")
        || (lower.contains("epsilon")
            && (lower.contains("\"swarm\"")
                || lower.contains("'swarm'")
                || lower.contains("\"board\"")
                || lower.contains("'board'")
                || lower.contains("\"task\"")
                || lower.contains("'task'")))
}

fn detect_sleep_poll(command: &str) -> SleepPollKind {
    let has_shell_sleep = contains_shell_sleep_command(command);
    let has_inline_sleep = contains_inline_interpreter_sleep_poll(command);
    if !has_shell_sleep && !has_inline_sleep {
        return SleepPollKind::None;
    }
    let lower = command.to_ascii_lowercase();
    if references_epsilon_poll_target(&lower) {
        SleepPollKind::SwarmPoll
    } else {
        SleepPollKind::GenericSleep
    }
}

/// Detects inline Python/Node/Ruby/Perl polling loops using `time.sleep`, `asyncio.sleep`,
/// or `setTimeout` alongside swarm/board/task polling or loop constructs (`S3`).
pub fn contains_inline_interpreter_sleep_poll(command: &str) -> bool {
    let lower = command.to_ascii_lowercase();
    let uses_interpreter = lower.contains("python")
        || lower.contains("node")
        || lower.contains("ruby")
        || lower.contains("perl");
    if !uses_interpreter {
        return false;
    }
    let has_sleep_call = lower.contains("time.sleep(")
        || lower.contains("asyncio.sleep(")
        || lower.contains("settimeout(");
    if !has_sleep_call {
        return false;
    }
    references_epsilon_poll_target(&lower)
        || lower.contains("status")
        || lower.contains("tail")
        || lower.contains("poll")
        || lower.contains("while ")
        || lower.contains("while(")
        || lower.contains("for ")
}

/// Quote-, comment-, and heredoc-safe shell command-position `sleep <num>` detector (`S3`).
pub fn contains_shell_sleep_command(cmd: &str) -> bool {
    #[derive(Clone, Copy, PartialEq, Eq)]
    enum State {
        CommandPos,
        AfterSleep,
        Arg,
    }

    let bytes = cmd.as_bytes();
    let mut i = 0usize;
    let mut state = State::CommandPos;
    let mut pending_heredocs: Vec<(Vec<u8>, bool)> = Vec::new();

    while i < bytes.len() {
        match bytes[i] {
            b' ' | b'\t' | b'\r' => i += 1,
            b'\n' => {
                i += 1;
                if !pending_heredocs.is_empty() {
                    skip_heredoc_bodies(bytes, &mut i, &mut pending_heredocs);
                }
                state = State::CommandPos;
            }
            b'#' => {
                while i < bytes.len() && bytes[i] != b'\n' {
                    i += 1;
                }
            }
            b';' | b'|' | b'&' | b'(' | b'`' => {
                if (bytes[i] == b'|' && i + 1 < bytes.len() && matches!(bytes[i + 1], b'|' | b'&'))
                    || (bytes[i] == b'&' && i + 1 < bytes.len() && bytes[i + 1] == b'&')
                {
                    i += 2;
                } else {
                    i += 1;
                }
                state = State::CommandPos;
            }
            b')' => {
                i += 1;
                state = State::Arg;
            }
            b'<' if i + 1 < bytes.len() && bytes[i + 1] == b'<' => {
                if i + 2 < bytes.len() && bytes[i + 2] == b'<' {
                    i += 3;
                    skip_word(bytes, &mut i);
                } else {
                    i += 2;
                    let strip_tabs = if i < bytes.len() && bytes[i] == b'-' {
                        i += 1;
                        true
                    } else {
                        false
                    };
                    if let Some(delim) = read_heredoc_delim(bytes, &mut i) {
                        pending_heredocs.push((delim, strip_tabs));
                    }
                }
            }
            b'>' | b'<' => {
                i += 1;
                if i < bytes.len() && matches!(bytes[i], b'>' | b'&' | b'|') {
                    i += 1;
                }
                skip_word(bytes, &mut i);
            }
            _ => {
                let (word, quoted) = read_shell_word(bytes, &mut i);
                match state {
                    State::CommandPos => {
                        if !quoted && (word == b"sleep" || word.ends_with(b"/sleep")) {
                            state = State::AfterSleep;
                        } else if !quoted
                            && (matches!(
                                word.as_slice(),
                                b"then"
                                    | b"do"
                                    | b"else"
                                    | b"elif"
                                    | b"if"
                                    | b"while"
                                    | b"until"
                                    | b"!"
                                    | b"env"
                                    | b"time"
                                    | b"command"
                            ) || is_env_assignment_bytes(&word))
                        {
                            state = State::CommandPos;
                        } else {
                            state = State::Arg;
                        }
                    }
                    State::AfterSleep => {
                        if word.first().is_some_and(u8::is_ascii_digit) {
                            return true;
                        }
                        state = State::Arg;
                    }
                    State::Arg => {}
                }
            }
        }
    }
    false
}

fn read_shell_word(bytes: &[u8], i: &mut usize) -> (Vec<u8>, bool) {
    let mut out = Vec::new();
    let mut quoted = false;
    while *i < bytes.len() {
        match bytes[*i] {
            b' ' | b'\t' | b'\r' | b'\n' | b';' | b'|' | b'&' | b'(' | b')' | b'<' | b'>'
            | b'`' => break,
            b'\'' => {
                quoted = true;
                *i += 1;
                while *i < bytes.len() && bytes[*i] != b'\'' {
                    out.push(bytes[*i]);
                    *i += 1;
                }
                if *i < bytes.len() {
                    *i += 1;
                }
            }
            b'"' => {
                quoted = true;
                *i += 1;
                while *i < bytes.len() && bytes[*i] != b'"' {
                    if bytes[*i] == b'\\' && *i + 1 < bytes.len() {
                        *i += 1;
                    }
                    out.push(bytes[*i]);
                    *i += 1;
                }
                if *i < bytes.len() {
                    *i += 1;
                }
            }
            b'\\' => {
                quoted = true;
                *i += 1;
                if *i < bytes.len() {
                    out.push(bytes[*i]);
                    *i += 1;
                }
            }
            b => {
                out.push(b);
                *i += 1;
            }
        }
    }
    (out, quoted)
}

fn skip_word(bytes: &[u8], i: &mut usize) {
    while *i < bytes.len() && matches!(bytes[*i], b' ' | b'\t') {
        *i += 1;
    }
    let _ = read_shell_word(bytes, i);
}

fn read_heredoc_delim(bytes: &[u8], i: &mut usize) -> Option<Vec<u8>> {
    while *i < bytes.len() && matches!(bytes[*i], b' ' | b'\t') {
        *i += 1;
    }
    let (word, _) = read_shell_word(bytes, i);
    if word.is_empty() { None } else { Some(word) }
}

fn skip_heredoc_bodies(bytes: &[u8], i: &mut usize, pending: &mut Vec<(Vec<u8>, bool)>) {
    for (delim, strip_tabs) in pending.drain(..) {
        while *i < bytes.len() {
            let line_start = *i;
            while *i < bytes.len() && bytes[*i] != b'\n' {
                *i += 1;
            }
            let mut line = &bytes[line_start..*i];
            if line.ends_with(b"\r") {
                line = &line[..line.len() - 1];
            }
            if strip_tabs {
                while line.starts_with(b"\t") {
                    line = &line[1..];
                }
            }
            if *i < bytes.len() && bytes[*i] == b'\n' {
                *i += 1;
            }
            if line == delim.as_slice() {
                break;
            }
        }
    }
}

fn is_env_assignment_bytes(word: &[u8]) -> bool {
    let Some(eq) = word.iter().position(|&b| b == b'=') else {
        return false;
    };
    eq > 0
        && word[..eq]
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || *b == b'_')
}

/// Parse read-only file/log/diff inspection commands into a canonical `ReadIntent` (`S5`).
pub fn parse_read_intent(command: &str) -> Option<ReadIntent> {
    let trimmed = command.trim();
    if trimmed.is_empty() {
        return None;
    }
    // Reject commands that clearly mutate files via shell redirection (ignoring `2>&1` / `/dev/null`).
    if has_file_output_redirect(trimmed) {
        return None;
    }

    // Split on top-level pipes `|` to handle common patterns such as
    // `nl -ba path.rs | sed -n '101,200p'` or `git show HEAD | sed -n '1,100p'`.
    let stages: Vec<Vec<String>> = trimmed
        .split('|')
        .map(split_simple_shell_tokens)
        .filter(|s| !s.is_empty())
        .collect();
    if stages.is_empty() {
        return None;
    }

    let first = &stages[0];
    let bin = basename_str(&first[0]);

    let mut intent = match bin {
        "sed" => parse_sed_read(first)?,
        "head" => parse_head_read(first)?,
        "tail" => parse_tail_read(first)?,
        "cat" | "nl" | "less" | "more" => {
            let target = last_non_flag_arg(&first[1..])?;
            ReadIntent {
                target,
                range: None,
                query: None,
            }
        }
        "rg" | "grep" | "egrep" | "fgrep" => {
            let args: Vec<&str> = first[1..]
                .iter()
                .map(String::as_str)
                .filter(|a| !a.starts_with('-'))
                .collect();
            let query = args.first()?.to_string();
            let target = args
                .get(1)
                .map(|s| (*s).to_owned())
                .unwrap_or_else(|| ".".to_owned());
            ReadIntent {
                target,
                range: None,
                query: Some(query),
            }
        }
        "git" => {
            let sub = first.get(1).map(String::as_str)?;
            if matches!(sub, "show" | "diff" | "log") {
                let rest = first[2..].join(" ");
                ReadIntent {
                    target: format!("git:{sub}"),
                    range: None,
                    query: if rest.is_empty() { None } else { Some(rest) },
                }
            } else {
                return None;
            }
        }
        "epsilon"
            if first.get(1).map(String::as_str) == Some("board")
                && first.get(2).map(String::as_str) == Some("tail") =>
        {
            let rest = first[3..].join(" ");
            ReadIntent {
                target: "epsilon:board".to_owned(),
                range: None,
                query: if rest.is_empty() { None } else { Some(rest) },
            }
        }
        _ => return None,
    };

    // Compose downstream `sed -n 'A,Bp'` / `head -n N` / `tail -n N` / `tail -n +K` range slicers
    // onto the existing range rather than overwriting (e.g., `tail -n +101 file | head -n 100`
    // composes to `(101, 200)` and `head -n 200 file | tail -n 100` composes to `(101, 200)`).
    for stage in stages.iter().skip(1) {
        let sbin = basename_str(&stage[0]);
        if sbin == "sed" {
            if let Some((a, b)) = extract_sed_range(stage) {
                intent.range = Some(match intent.range {
                    Some((lo, hi)) => {
                        let new_lo = lo.saturating_add(a.saturating_sub(1)).min(hi);
                        let new_hi = if b == u64::MAX {
                            hi
                        } else {
                            lo.saturating_add(b.saturating_sub(1)).min(hi)
                        };
                        (new_lo, new_hi)
                    }
                    None => (a, b),
                });
            }
        } else if sbin == "head" {
            if let Some(n) = extract_n_flag(stage) {
                let count = n.max(1);
                intent.range = Some(match intent.range {
                    Some((lo, hi)) => (lo, lo.saturating_add(count.saturating_sub(1)).min(hi)),
                    None => (1, count),
                });
            }
        } else if sbin == "tail"
            && let Some(arg) = extract_tail_n_raw(stage)
        {
            if let Some(start) = arg.strip_prefix('+').and_then(|v| v.parse::<u64>().ok()) {
                let offset = start.saturating_sub(1);
                intent.range = Some(match intent.range {
                    Some((lo, hi)) => (lo.saturating_add(offset).min(hi), hi),
                    None => (start.max(1), u64::MAX),
                });
            } else if let Ok(n) = arg.parse::<u64>() {
                match intent.range {
                    Some((lo, hi)) if hi < u64::MAX && n > 0 => {
                        let new_lo = hi.saturating_sub(n.saturating_sub(1)).max(lo);
                        intent.range = Some((new_lo, hi));
                    }
                    _ => {
                        intent.query = Some(match &intent.query {
                            Some(q) => format!("{q}|tail:{n}"),
                            None => format!("tail:{n}"),
                        });
                    }
                }
            }
        }
    }

    Some(intent)
}

fn parse_sed_read(tokens: &[String]) -> Option<ReadIntent> {
    // Reject in-place editing (`sed -i`).
    if tokens.iter().any(|t| t == "-i" || t.starts_with("-i")) {
        return None;
    }
    let range = extract_sed_range(tokens);
    let target = last_non_flag_arg(&tokens[1..])?;
    // Ensure target is not the sed script itself.
    if target.ends_with('p') && parse_line_range_expr(&target).is_some() {
        return None;
    }
    Some(ReadIntent {
        target,
        range,
        query: None,
    })
}

fn extract_sed_range(tokens: &[String]) -> Option<(u64, u64)> {
    for tok in tokens.iter().skip(1) {
        if let Some(r) = parse_line_range_expr(tok) {
            return Some(r);
        }
    }
    None
}

fn parse_line_range_expr(raw: &str) -> Option<(u64, u64)> {
    let s = raw.trim_matches(|c| c == '\'' || c == '"');
    let body = s.strip_suffix('p')?;
    if let Some((a, b)) = body.split_once(',') {
        let start = a.trim().parse::<u64>().ok()?;
        let end = if b.trim() == "$" {
            u64::MAX
        } else {
            b.trim().parse::<u64>().ok()?
        };
        Some((start, end))
    } else {
        let line = body.trim().parse::<u64>().ok()?;
        Some((line, line))
    }
}

fn parse_head_read(tokens: &[String]) -> Option<ReadIntent> {
    let n = extract_n_flag(tokens).unwrap_or(10);
    let target = last_non_flag_arg(&tokens[1..])?;
    Some(ReadIntent {
        target,
        range: Some((1, n)),
        query: None,
    })
}

fn parse_tail_read(tokens: &[String]) -> Option<ReadIntent> {
    let n_raw = extract_tail_n_raw(tokens);
    let target = last_non_flag_arg(&tokens[1..])?;
    if let Some(arg) = n_raw {
        if let Some(start) = arg.strip_prefix('+').and_then(|v| v.parse::<u64>().ok()) {
            return Some(ReadIntent {
                target,
                range: Some((start, u64::MAX)),
                query: None,
            });
        }
        if let Ok(n) = arg.parse::<u64>() {
            return Some(ReadIntent {
                target,
                range: None,
                query: Some(format!("tail:{n}")),
            });
        }
    }
    Some(ReadIntent {
        target,
        range: None,
        query: Some("tail:10".to_owned()),
    })
}

fn extract_n_flag(tokens: &[String]) -> Option<u64> {
    let mut i = 1usize;
    while i < tokens.len() {
        let t = tokens[i].as_str();
        if matches!(t, "-n" | "-c") {
            if let Some(val) = tokens.get(i + 1) {
                return val.parse::<u64>().ok();
            }
        } else if let Some(rest) = t.strip_prefix("-n").or_else(|| t.strip_prefix("-c"))
            && !rest.is_empty()
        {
            return rest.parse::<u64>().ok();
        }
        i += 1;
    }
    None
}

fn extract_tail_n_raw(tokens: &[String]) -> Option<String> {
    let mut i = 1usize;
    while i < tokens.len() {
        let t = tokens[i].as_str();
        if matches!(t, "-n" | "-c") {
            return tokens.get(i + 1).cloned();
        } else if let Some(rest) = t.strip_prefix("-n").or_else(|| t.strip_prefix("-c"))
            && !rest.is_empty()
        {
            return Some(rest.to_owned());
        }
        i += 1;
    }
    None
}

fn last_non_flag_arg(args: &[String]) -> Option<String> {
    let mut i = 0usize;
    let mut positional: Vec<&str> = Vec::new();
    while i < args.len() {
        let a = args[i].as_str();
        if matches!(a, "-n" | "-c" | "-e" | "-f" | "-A" | "-B" | "-C") {
            i += 2;
            continue;
        }
        if !a.starts_with('-') {
            positional.push(a);
        }
        i += 1;
    }
    positional.last().map(|s| (*s).to_owned())
}

fn has_file_output_redirect(cmd: &str) -> bool {
    let bytes = cmd.as_bytes();
    let mut i = 0usize;
    let mut in_single = false;
    let mut in_double = false;
    while i < bytes.len() {
        match bytes[i] {
            b'\'' if !in_double => in_single = !in_single,
            b'"' if !in_single => in_double = !in_double,
            b'>' if !in_single && !in_double => {
                // Allow fd-to-fd like `2>&1`
                if i + 1 < bytes.len() && bytes[i + 1] == b'&' {
                    i += 2;
                    continue;
                }
                return true;
            }
            _ => {}
        }
        i += 1;
    }
    false
}

fn is_noop_turn(obs: &TurnObservation, has_productive_cmd: bool) -> bool {
    if !obs.has_visible_text && obs.tool_observations.is_empty() {
        return true;
    }
    if let Some(reason) = obs.finish_reason.as_deref() {
        let upper = reason.to_ascii_uppercase();
        if (upper == "MAX_TOKENS" || upper == "MALFORMED_FUNCTION_CALL") && !has_productive_cmd {
            return true;
        }
    }
    if !obs.tool_observations.is_empty()
        && obs.tool_observations.iter().all(|t| {
            t.tool == CoreTool::Bash && is_pure_noop_bash(t.command.as_deref().unwrap_or(""))
        })
    {
        return true;
    }
    false
}

fn has_unquoted_shell_compound_or_subst(cmd: &str) -> bool {
    let bytes = cmd.as_bytes();
    let mut i = 0usize;
    let mut in_single = false;
    let mut in_double = false;
    while i < bytes.len() {
        match bytes[i] {
            b'\\' if !in_single => {
                i = (i + 2).min(bytes.len());
                continue;
            }
            b'\'' if !in_double => in_single = !in_single,
            b'"' if !in_single => in_double = !in_double,
            // Command substitution executes even inside double quotes.
            b'$' if !in_single && i + 1 < bytes.len() && bytes[i + 1] == b'(' => return true,
            b'`' if !in_single => return true,
            // Unquoted compound separators / pipelines / background / newlines.
            b';' | b'&' | b'|' | b'\n' if !in_single && !in_double => return true,
            _ => {}
        }
        i += 1;
    }
    false
}

fn is_pure_noop_bash(cmd: &str) -> bool {
    let trimmed = cmd.trim();
    if trimmed.is_empty() {
        return true;
    }
    if has_unquoted_shell_compound_or_subst(trimmed) || has_file_output_redirect(trimmed) {
        return false;
    }
    let tokens = split_simple_shell_tokens(trimmed);
    let Some(first) = tokens.first().map(String::as_str) else {
        return true;
    };
    matches!(first, "true" | ":" | "echo")
}

fn is_epsilon_wait_command(cmd: &str) -> bool {
    let tokens = split_simple_shell_tokens(cmd);
    tokens
        .windows(2)
        .any(|w| basename_str(&w[0]) == "epsilon" && w[1] == "wait")
}

fn is_board_or_card_post_command(cmd: &str) -> bool {
    let tokens = split_simple_shell_tokens(cmd);
    tokens.windows(3).any(|w| {
        basename_str(&w[0]) == "epsilon"
            && ((w[1] == "board" && w[2] == "post")
                || (w[1] == "card" && matches!(w[2].as_str(), "create" | "respond" | "update")))
    })
}

fn is_git_commit_command(cmd: &str) -> bool {
    let tokens = split_simple_shell_tokens(cmd);
    tokens
        .windows(2)
        .any(|w| basename_str(&w[0]) == "git" && w[1] == "commit")
}

fn detect_mutated_files_from_command(cmd: &str) -> BTreeSet<String> {
    let mut files = BTreeSet::new();
    // Detect `FILE: <path>` blocks in `epsilon patch --stdin` heredocs.
    for line in cmd.lines() {
        if let Some(rest) = line.trim().strip_prefix("FILE:") {
            let path = rest.trim();
            if !path.is_empty() {
                files.insert(path.to_owned());
            }
        }
    }
    // Detect `epsilon patch --file <path>`
    let tokens = split_simple_shell_tokens(cmd);
    for pair in tokens.windows(2) {
        if pair[0] == "--file" && !pair[1].starts_with('-') {
            files.insert(pair[1].clone());
        }
    }
    // Detect `sed -i ... <file>`
    if tokens.first().is_some_and(|t| basename_str(t) == "sed")
        && tokens.iter().any(|t| t == "-i" || t.starts_with("-i"))
        && let Some(target) = last_non_flag_arg(&tokens[1..])
    {
        files.insert(target);
    }
    files
}

fn is_generic_mutation_command(cmd: &str) -> bool {
    let lower = cmd.to_ascii_lowercase();
    lower.contains("epsilon patch") || has_file_output_redirect(cmd)
}

fn targets_match(intent_target: &str, mutated_file: &str) -> bool {
    intent_target == mutated_file
        || intent_target.ends_with(&format!("/{mutated_file}"))
        || mutated_file.ends_with(&format!("/{intent_target}"))
}

/// Parse `(passed, failed)` test counts from common Rust/Python/JS test runner outputs.
pub fn parse_test_counts(output: &str) -> Option<(u32, u32)> {
    let mut last: Option<(u32, u32)> = None;
    for line in output.lines() {
        let lower = line.to_ascii_lowercase();
        if !lower.contains("passed") {
            continue;
        }
        let words: Vec<&str> = lower
            .split(|c: char| !c.is_ascii_alphanumeric())
            .filter(|w| !w.is_empty())
            .collect();
        let mut passed: Option<u32> = None;
        let mut failed: u32 = 0;
        for w in words.windows(2) {
            if w[1] == "passed" {
                if let Ok(n) = w[0].parse::<u32>() {
                    passed = Some(n);
                }
            } else if w[1] == "failed"
                && let Ok(n) = w[0].parse::<u32>()
            {
                failed = n;
            }
        }
        if let Some(p) = passed {
            last = Some((p, failed));
        }
    }
    last
}

fn find_next_prompt_tokens(entries: &[SessionEntry]) -> Option<u64> {
    for e in entries {
        if let EntryKind::AssistantTurn { usage: Some(u), .. } = &e.kind {
            return Some(u.prompt_tokens);
        }
    }
    None
}

fn split_simple_shell_tokens(input: &str) -> Vec<String> {
    let mut tokens = Vec::new();
    let mut current = String::new();
    let mut chars = input.chars().peekable();
    let mut in_single = false;
    let mut in_double = false;

    while let Some(c) = chars.next() {
        match c {
            '\'' if !in_double => {
                in_single = !in_single;
            }
            '"' if !in_single => {
                in_double = !in_double;
            }
            '\\' if !in_single => {
                if let Some(next) = chars.next() {
                    current.push(next);
                }
            }
            c if c.is_whitespace() && !in_single && !in_double => {
                if !current.is_empty() {
                    tokens.push(std::mem::take(&mut current));
                }
            }
            _ => current.push(c),
        }
    }
    if !current.is_empty() {
        tokens.push(current);
    }
    tokens
}

fn is_env_assignment(tok: &str) -> bool {
    let Some((k, _)) = tok.split_once('=') else {
        return false;
    };
    !k.is_empty() && k.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
}

fn basename_str(path: &str) -> &str {
    path.rsplit('/').next().unwrap_or(path)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_config_is_shadow_mode_observe_and_inherit_conversation_only() {
        let cfg = LoopDetectorConfig::default();
        assert!(cfg.shadow_mode);
        assert_eq!(cfg.workspace_mode, WorkspaceMode::Inherit);
    }

    #[test]
    fn benign_query_miss_exempts_grep_rg_diff_cmp_test_exit_1() {
        for cmd in [
            "grep foo src/lib.rs",
            "rg 'nonexistent' crates/",
            "diff a.txt b.txt",
            "cmp a.bin b.bin",
            "test -f missing.txt",
            "[ -d /no/such/dir ]",
        ] {
            assert_eq!(
                classify_command_outcome(cmd, Some(1), true, "", None),
                CommandOutcomeClass::BenignQueryMiss,
                "expected BenignQueryMiss for `{cmd}`"
            );
        }
        assert_eq!(
            classify_command_outcome(
                "grep foo missing.rs",
                Some(1),
                true,
                "grep: missing.rs: No such file or directory",
                None
            ),
            CommandOutcomeClass::Error
        );
    }

    #[test]
    fn read_intent_distinguishes_paginated_slices_from_overlapping_rereads() {
        let r1 = parse_read_intent("sed -n '1,100p' crates/epsilon-core/src/lib.rs").unwrap();
        let r2 = parse_read_intent("sed -n '101,200p' crates/epsilon-core/src/lib.rs").unwrap();
        let r3 =
            parse_read_intent("nl -ba crates/epsilon-core/src/lib.rs | sed -n '50,150p'").unwrap();
        assert!(!r1.overlaps(&r2));
        assert!(r1.overlaps(&r3));
        assert!(r2.overlaps(&r3));
    }

    #[test]
    fn error_fingerprint_strips_volatile_tokens() {
        let fp1 = compute_error_fingerprint(
            "error[E0308]: mismatched types at src/foo.rs:42:13 (0x7ffe1234abcd) pid=99123 sess-abcdef123456 in 1.23s at 2026-12-18T10:11:12Z",
            None,
        );
        let fp2 = compute_error_fingerprint(
            "error[E0308]: mismatched types at src/foo.rs:88:4 (0xdeadbeef0000) pid=44556 sess-998877665544 in 9.87s at 2026-12-19T23:59:59Z",
            None,
        );
        assert_eq!(fp1, fp2);
    }

    #[test]
    fn shell_and_inline_sleep_detectors_work_accurately() {
        assert!(contains_shell_sleep_command(
            "sleep 10 && epsilon swarm status"
        ));
        assert!(!contains_shell_sleep_command("echo 'sleep 10'"));
        assert!(contains_inline_interpreter_sleep_poll(
            "python3 -c 'import time, subprocess\nwhile True:\n  time.sleep(5)\n  subprocess.run([\"epsilon\", \"swarm\", \"status\"])'"
        ));
        assert!(contains_inline_interpreter_sleep_poll(
            "node -e 'setTimeout(() => console.log(\"epsilon board tail\"), 3000)'"
        ));
    }
}
