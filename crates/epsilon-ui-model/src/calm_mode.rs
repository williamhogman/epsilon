//! Pure-Rust calm-mode transcript folding & prompt classification (`[D77]`, ADR 0025).
//!
//! Shared identically across Web, macOS, iOS, and TUI so every client collapses execution
//! traces into the same compact `ActivityPill` when `show_trace == false`.

use std::collections::BTreeMap;

use epsilon_proto::SessionState;
use serde::{Deserialize, Serialize};

use crate::artifact_state::TurnArtifactItem;
use crate::state::{WebTranscriptItem, WebUiState};

/// Semantic classification of a user prompt entry in the transcript.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum UserPromptKind {
    Human,
    Daemon,
    SystemNotice,
    SwarmMention,
    DelegatedBrief,
}

/// Classify a user prompt text for calm-mode presentation.
pub fn classify_user_prompt(text: &str) -> UserPromptKind {
    let trimmed = text.trim_start();
    if trimmed.starts_with("[daemon ") || trimmed.starts_with("[daemon]") {
        return UserPromptKind::Daemon;
    }
    if trimmed.starts_with("[System Notice") {
        return UserPromptKind::SystemNotice;
    }
    if trimmed.starts_with("[SwarmMention]") {
        return UserPromptKind::SwarmMention;
    }
    let first_line = trimmed.lines().next().unwrap_or("");
    if trimmed.starts_with("[Delegated")
        || trimmed.starts_with("Delegated by ")
        || trimmed.starts_with("Task brief:")
        || trimmed.starts_with("Swarm task:")
        || trimmed.starts_with("You are Maker ")
        || trimmed.starts_with("You are Reviewer ")
        || trimmed.starts_with("You are Coordinator ")
        || trimmed.starts_with("You are Worker ")
        || trimmed.starts_with("You are an agent in swarm ")
        || (trimmed.starts_with("You are ") && first_line.contains(" in swarm "))
    {
        return UserPromptKind::DelegatedBrief;
    }
    UserPromptKind::Human
}

/// Return `true` when `text` is an internal daemon wakeup notice rather than human speech.
pub fn is_internal_wakeup_prompt(text: &str) -> bool {
    let trimmed = text.trim_start();
    trimmed.starts_with("[System Notice (") || trimmed.starts_with("[SwarmMention]")
}

/// Return `true` when the active transcript contains trace items hidden in calm mode.
pub fn has_trace_items(state: &WebUiState) -> bool {
    state.transcript.iter().any(|item| match item {
        WebTranscriptItem::BashBlock(_)
        | WebTranscriptItem::SystemNotice { .. }
        | WebTranscriptItem::Compaction { .. }
        | WebTranscriptItem::BranchSummary { .. }
        | WebTranscriptItem::ModelChange { .. } => true,
        WebTranscriptItem::UserMessage { text, .. } => is_internal_wakeup_prompt(text),
        WebTranscriptItem::AssistantTurn(turn) => turn.thought.is_some() || turn.usage.is_some(),
        WebTranscriptItem::ImageAttachment(_)
        | WebTranscriptItem::TurnError { .. }
        | WebTranscriptItem::Cancelled { .. } => false,
    })
}

/// Extract the backing `EntryId` string for a transcript item, if any.
pub fn item_entry_id(item: &WebTranscriptItem) -> Option<&str> {
    match item {
        WebTranscriptItem::UserMessage { id, .. }
        | WebTranscriptItem::SystemNotice { id, .. }
        | WebTranscriptItem::Compaction { id, .. }
        | WebTranscriptItem::BranchSummary { id, .. }
        | WebTranscriptItem::ModelChange { id, .. }
        | WebTranscriptItem::Cancelled { id, .. } => id.as_ref().map(|e| e.as_str()),
        WebTranscriptItem::AssistantTurn(turn) => turn.id.as_ref().map(|e| e.as_str()),
        WebTranscriptItem::BashBlock(_)
        | WebTranscriptItem::ImageAttachment(_)
        | WebTranscriptItem::TurnError { .. } => None,
    }
}

/// Map transcript turn indices to deduplicated Turn Artifact Strip entries.
pub fn build_turn_artifact_map(state: &WebUiState) -> BTreeMap<usize, Vec<TurnArtifactItem>> {
    let mut by_turn: BTreeMap<usize, Vec<TurnArtifactItem>> = BTreeMap::new();
    if state.turn_artifacts.is_empty() {
        return by_turn;
    }

    let mut by_entry_id: BTreeMap<&str, usize> = BTreeMap::new();
    let mut latest_completed_idx: Option<usize> = None;

    for (idx, item) in state.transcript.iter().enumerate() {
        if let WebTranscriptItem::AssistantTurn(turn) = item {
            let rendered = state.show_trace || !turn.text.is_empty();
            if !rendered {
                continue;
            }
            if let Some(eid) = &turn.id {
                by_entry_id.insert(eid.as_str(), idx);
            }
            if !turn.streaming {
                latest_completed_idx = Some(idx);
            }
        }
    }

    for art in &state.turn_artifacts {
        let matched = art
            .entry_id
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .and_then(|eid| by_entry_id.get(eid).copied())
            .or(latest_completed_idx);
        if let Some(target_idx) = matched {
            by_turn.entry(target_idx).or_default().push(art.clone());
        }
    }

    by_turn
}

/// Pure-Rust accumulator for calm-mode execution trace pills (`[D77]`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ActivitySummary {
    pub steps: usize,
    pub running: bool,
    pub failed: usize,
    pub active_tool: Option<String>,
    pub active_command: Option<String>,
    pub active_lines: usize,
    pub thinking_active: bool,
}

/// Materialized calm-mode activity pill projected for any client renderer.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ActivityPillView {
    pub is_live: bool,
    pub is_error: bool,
    pub label: String,
    pub command_preview: Option<String>,
    pub steps: usize,
    pub failed: usize,
}

impl ActivitySummary {
    /// Materialize this accumulator into a renderer-independent [`ActivityPillView`] and reset it.
    pub fn flush_pill(
        &mut self,
        tail_session_state: Option<SessionState>,
    ) -> Option<ActivityPillView> {
        let live_tail = tail_session_state.is_some_and(|st| {
            matches!(
                st,
                SessionState::Streaming
                    | SessionState::RunningTool
                    | SessionState::Compacting
                    | SessionState::Waiting
            )
        });
        let is_live = self.running || live_tail;
        if self.steps == 0 && !is_live {
            return None;
        }
        let (label, command_preview) = if is_live {
            let step_suffix = if self.steps > 0 {
                let w = if self.steps == 1 { "step" } else { "steps" };
                format!(" · {} {w}", self.steps)
            } else {
                String::new()
            };
            if let Some(tool) = &self.active_tool {
                let lines_suffix = if self.active_lines > 0 {
                    format!(" · {} lines", self.active_lines)
                } else {
                    String::new()
                };
                (
                    format!("Running {tool}{step_suffix}{lines_suffix}"),
                    self.active_command.clone(),
                )
            } else if tail_session_state == Some(SessionState::Compacting) {
                ("Compacting conversation context…".to_owned(), None)
            } else if self.thinking_active {
                (format!("Thinking…{step_suffix}"), None)
            } else if tail_session_state == Some(SessionState::RunningTool) {
                (
                    format!("Running tool…{step_suffix}"),
                    self.active_command.clone(),
                )
            } else {
                (
                    format!("Working…{step_suffix}"),
                    self.active_command.clone(),
                )
            }
        } else if self.failed > 0 {
            let step_word = if self.steps == 1 { "step" } else { "steps" };
            (
                format!(
                    "Completed {} {step_word} · {} failed",
                    self.steps, self.failed
                ),
                None,
            )
        } else {
            let step_word = if self.steps == 1 { "step" } else { "steps" };
            (format!("Completed in {} {step_word}", self.steps), None)
        };

        let pill = ActivityPillView {
            is_live,
            is_error: !is_live && self.failed > 0,
            label,
            command_preview,
            steps: self.steps,
            failed: self.failed,
        };
        *self = Self::default();
        Some(pill)
    }
}
