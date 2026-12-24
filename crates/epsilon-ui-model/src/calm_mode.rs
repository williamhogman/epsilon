//! Pure-Rust calm-mode transcript folding & prompt classification (`[D77]`, ADR 0025).
//!
//! Shared identically across Web, macOS, iOS, and TUI so every client collapses execution
//! traces into the same compact `ActivityPill` when `show_trace == false`.

use std::collections::BTreeMap;

use epsilon_proto::{EntryId, ProjectSlug, ScopeId, SessionState};
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::artifact_state::TurnArtifactItem;
use crate::state::{BashBlockView, WebTranscriptItem, WebUiState, truncate_single_line};

/// Semantic classification of a user prompt entry in the transcript.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum UserPromptKind {
    Human,
    Daemon,
    SystemNotice,
    SwarmMention,
    DelegatedBrief,
    /// Cascaded brief delivered from Global Chief of Staff (`from == "chief-of-staff"`) into `cos.<slug>`.
    CosDelegation,
}

/// Lifecycle status projected onto a persisted [`DelegationHandoffPill`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DelegationPillStatus {
    Completed,
    InProgress,
    Queued,
    Failed,
}

/// Pure deterministic handoff pill linking a Global CoS delegation turn to `cos.<slug>` (`PR-01`).
///
/// Extracted deterministically from persisted `session.jsonl` turns (`BashBlock` running
/// `epsilon cos ask --project <slug>` and/or its structured JSON stdout) so clickable pills
/// survive browser reload and TUI restart in both calm mode and trace mode.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DelegationHandoffPill {
    pub target_slug: ProjectSlug,
    pub target_cos_id: ScopeId,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_entry_id: Option<EntryId>,
    pub status: DelegationPillStatus,
    pub summary: String,
}

/// Classify a user message entry using structured sender provenance (`from`, `delegated_by`)
/// before falling back to text-prefix heuristics.
pub fn classify_user_message(
    text: &str,
    from: Option<&str>,
    delegated_by: Option<&str>,
) -> UserPromptKind {
    if let Some(sender) = from.map(str::trim).filter(|s| !s.is_empty())
        && (sender.eq_ignore_ascii_case("chief-of-staff")
            || sender.eq_ignore_ascii_case("user-agent"))
    {
        return UserPromptKind::CosDelegation;
    }
    if let Some(chain) = delegated_by.map(str::trim).filter(|s| !s.is_empty())
        && chain
            .split("->")
            .any(|hop| hop.trim().eq_ignore_ascii_case("chief-of-staff"))
    {
        return UserPromptKind::CosDelegation;
    }
    classify_user_prompt(text)
}

/// Format a raw delegation provenance chain (`"user->chief-of-staff"`, `"user"`, etc.)
/// into a calm human-readable label (while preserving the raw chain for tooltips).
pub fn format_delegation_chain_display(delegated_by: &str) -> String {
    let trimmed = delegated_by.trim();
    if trimmed.is_empty() {
        return String::new();
    }
    let hops: Vec<&str> = trimmed
        .split("->")
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .collect();
    if hops.len() == 2
        && hops[0].eq_ignore_ascii_case("user")
        && (hops[1].eq_ignore_ascii_case("chief-of-staff")
            || hops[1].eq_ignore_ascii_case("user-agent"))
    {
        return "via Global CoS · on behalf of you".to_owned();
    }
    if hops.len() == 1 && hops[0].eq_ignore_ascii_case("user") {
        return "on behalf of you".to_owned();
    }
    if hops.len() > 1 {
        let pretty: Vec<String> = hops
            .into_iter()
            .map(|h| {
                if h.eq_ignore_ascii_case("chief-of-staff") || h.eq_ignore_ascii_case("user-agent")
                {
                    "Global CoS".to_owned()
                } else if h.eq_ignore_ascii_case("user") {
                    "you".to_owned()
                } else {
                    h.to_owned()
                }
            })
            .collect();
        return format!("via {}", pretty.join(" → "));
    }
    format!("delegated by {trimmed}")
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

fn is_valid_slug_token(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 64
        && s.bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'_')
}

/// Extract `--project <slug>` / `--project=<slug>` / `-p <slug>` from an `epsilon cos ask` command.
fn extract_cos_ask_slug_from_command(command: &str) -> Option<String> {
    let mut tokens: Vec<String> = Vec::new();
    let mut cur = String::new();
    let mut quote: Option<char> = None;
    let mut chars = command.chars().peekable();
    while let Some(ch) = chars.next() {
        match quote {
            Some(q) if ch == q => {
                quote = None;
            }
            Some(_) => cur.push(ch),
            None => match ch {
                '\'' | '"' => quote = Some(ch),
                '\\' => {
                    if let Some(next) = chars.next() {
                        cur.push(next);
                    }
                }
                c if c.is_whitespace() => {
                    if !cur.is_empty() {
                        tokens.push(std::mem::take(&mut cur));
                    }
                }
                ';' | '|' | '&' | '\n' => {
                    if !cur.is_empty() {
                        tokens.push(std::mem::take(&mut cur));
                    }
                    tokens.push(ch.to_string());
                }
                _ => cur.push(ch),
            },
        }
    }
    if !cur.is_empty() {
        tokens.push(cur);
    }

    // Locate `cos` followed by `ask` within any command segment.
    let mut idx = 0usize;
    while idx + 1 < tokens.len() {
        if tokens[idx] == "cos" && tokens[idx + 1] == "ask" {
            let mut j = idx + 2;
            while j < tokens.len() {
                let tok = tokens[j].as_str();
                if matches!(tok, ";" | "|" | "&" | "&&" | "||") {
                    break;
                }
                if tok == "--" {
                    break;
                }
                if tok == "--project" || tok == "-p" {
                    if let Some(val) = tokens.get(j + 1) {
                        let slug = val.trim().to_ascii_lowercase();
                        if is_valid_slug_token(&slug) {
                            return Some(slug);
                        }
                    }
                    j += 2;
                    continue;
                }
                if let Some(rest) = tok.strip_prefix("--project=") {
                    let slug = rest.trim().to_ascii_lowercase();
                    if is_valid_slug_token(&slug) {
                        return Some(slug);
                    }
                }
                j += 1;
            }
        }
        idx += 1;
    }
    None
}

fn parse_delegation_json_output(output: &str) -> Option<Value> {
    let trimmed = output.trim();
    if trimmed.is_empty() {
        return None;
    }
    if let Ok(val) = serde_json::from_str::<Value>(trimmed)
        && val.is_object()
    {
        return Some(val);
    }
    // Fallback: locate the last JSON object embedded in mixed stdout/stderr.
    let start = trimmed.rfind('{')?;
    let end = trimmed.rfind('}')?;
    if start < end
        && let Ok(val) = serde_json::from_str::<Value>(&trimmed[start..=end])
        && val.is_object()
    {
        return Some(val);
    }
    // Second fallback: find the first '{' to last '}' (handles nested objects like `summary`).
    let first_start = trimmed.find('{')?;
    if first_start < end
        && let Ok(val) = serde_json::from_str::<Value>(&trimmed[first_start..=end])
        && val.is_object()
    {
        return Some(val);
    }
    None
}

/// Extract a persisted [`DelegationHandoffPill`] from a `BashBlockView` executing
/// `epsilon cos ask --project <slug>` and/or returning structured `cos.prompt` JSON stdout.
pub fn extract_delegation_pill_from_bash(block: &BashBlockView) -> Option<DelegationHandoffPill> {
    let cmd_slug = extract_cos_ask_slug_from_command(&block.command);
    let output_text = if !block.stdout.trim().is_empty() {
        block.stdout.clone()
    } else {
        block.combined_output()
    };
    let parsed_json = parse_delegation_json_output(&output_text).filter(|obj| {
        let has_cos_id = obj
            .get("cos_id")
            .and_then(Value::as_str)
            .is_some_and(|s| s.starts_with("cos."));
        let has_project = obj
            .get("project")
            .and_then(Value::as_str)
            .is_some_and(|s| !s.trim().is_empty());
        let has_status_or_session = obj.get("status").is_some() || obj.get("session_id").is_some();
        (has_cos_id && has_project && has_status_or_session)
            || (cmd_slug.is_some() && (has_cos_id || has_project))
    });

    let slug_str = parsed_json
        .as_ref()
        .and_then(|v| v.get("project").and_then(Value::as_str))
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| is_valid_slug_token(s))
        .or(cmd_slug)?;

    let cos_id_str = parsed_json
        .as_ref()
        .and_then(|v| v.get("cos_id").and_then(Value::as_str))
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToOwned::to_owned)
        .unwrap_or_else(|| format!("cos.{slug_str}"));

    let target_entry_id = parsed_json
        .as_ref()
        .and_then(|v| {
            v.get("end_entry_id")
                .or_else(|| v.get("target_entry_id"))
                .and_then(Value::as_str)
        })
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(EntryId::from);

    let status = match parsed_json
        .as_ref()
        .and_then(|v| v.get("status").and_then(Value::as_str))
    {
        Some("completed") => DelegationPillStatus::Completed,
        Some("timed_out_in_progress") | Some("in_progress") | Some("running") => {
            DelegationPillStatus::InProgress
        }
        Some("queued") => DelegationPillStatus::Queued,
        Some("failed") | Some("error") => DelegationPillStatus::Failed,
        _ if block.running => DelegationPillStatus::InProgress,
        _ if block.is_failed() => DelegationPillStatus::Failed,
        _ => DelegationPillStatus::Completed,
    };

    let summary = parsed_json
        .as_ref()
        .and_then(|v| v.get("reply").and_then(Value::as_str))
        .and_then(|reply| reply.lines().map(str::trim).find(|l| !l.is_empty()))
        .map(|line| truncate_single_line(line, 120))
        .or_else(|| {
            if parsed_json.is_some() {
                None
            } else {
                output_text
                    .lines()
                    .map(str::trim)
                    .find(|l| !l.is_empty() && !l.starts_with('{'))
                    .map(|line| truncate_single_line(line, 120))
            }
        })
        .unwrap_or_else(|| match status {
            DelegationPillStatus::Completed => format!("Delegated to {cos_id_str}"),
            DelegationPillStatus::InProgress => format!("{cos_id_str} working…"),
            DelegationPillStatus::Queued => format!("Queued for {cos_id_str}"),
            DelegationPillStatus::Failed => format!("Delegation to {cos_id_str} failed"),
        });

    Some(DelegationHandoffPill {
        target_slug: ProjectSlug::from(slug_str),
        target_cos_id: ScopeId::from(cos_id_str),
        target_entry_id,
        status,
        summary,
    })
}

/// Extract a [`DelegationHandoffPill`] from a `SystemNotice` with `source == "cos.delegate"`
/// (if emitted by the daemon).
pub fn extract_delegation_pill_from_notice(
    source: &str,
    body: &str,
) -> Option<DelegationHandoffPill> {
    if source.trim() != "cos.delegate" {
        return None;
    }
    let val = parse_delegation_json_output(body)?;
    let slug_str = val
        .get("target_slug")
        .or_else(|| val.get("project"))
        .and_then(Value::as_str)?
        .trim()
        .to_ascii_lowercase();
    if !is_valid_slug_token(&slug_str) {
        return None;
    }
    let cos_id_str = val
        .get("target_cos_id")
        .or_else(|| val.get("cos_id"))
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToOwned::to_owned)
        .unwrap_or_else(|| format!("cos.{slug_str}"));
    let target_entry_id = val
        .get("target_entry_id")
        .or_else(|| val.get("end_entry_id"))
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(EntryId::from);
    let status = match val.get("status").and_then(Value::as_str) {
        Some("timed_out_in_progress") | Some("in_progress") => DelegationPillStatus::InProgress,
        Some("queued") => DelegationPillStatus::Queued,
        Some("failed") | Some("error") => DelegationPillStatus::Failed,
        _ => DelegationPillStatus::Completed,
    };
    let summary = val
        .get("summary")
        .or_else(|| val.get("reply"))
        .and_then(Value::as_str)
        .map(|s| truncate_single_line(s.trim(), 120))
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| format!("Delegated to {cos_id_str}"));
    Some(DelegationHandoffPill {
        target_slug: ProjectSlug::from(slug_str),
        target_cos_id: ScopeId::from(cos_id_str),
        target_entry_id,
        status,
        summary,
    })
}

/// Push a pill into `pills`, deduplicating by `(target_slug, target_entry_id)` so a
/// `BashBlock` and matching `cos.delegate` notice never render duplicate handoff pills.
pub fn push_dedup_delegation_pill(
    pills: &mut Vec<DelegationHandoffPill>,
    pill: DelegationHandoffPill,
) {
    if let Some(existing) = pills.iter_mut().find(|p| {
        p.target_slug == pill.target_slug
            && (p.target_entry_id == pill.target_entry_id
                || p.target_entry_id.is_none()
                || pill.target_entry_id.is_none())
    }) {
        if existing.target_entry_id.is_none() && pill.target_entry_id.is_some() {
            existing.target_entry_id = pill.target_entry_id;
        }
        existing.status = pill.status;
        if !pill.summary.is_empty() {
            existing.summary = pill.summary;
        }
    } else {
        pills.push(pill);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn bash_block(
        command: &str,
        output: &str,
        running: bool,
        exit_code: Option<i32>,
    ) -> BashBlockView {
        BashBlockView {
            call_id: "call-1".to_owned(),
            task_id: None,
            command: command.to_owned(),
            cwd: None,
            stdout: output.to_owned(),
            stderr: String::new(),
            output_summary: None,
            collapsed: false,
            user_toggled: false,
            running,
            exit_code,
            is_error: exit_code.is_some_and(|c| c != 0),
            skipped: false,
            spilled_log_path: None,
        }
    }

    #[test]
    fn extract_delegation_pill_parses_structured_json_stdout() {
        let block = bash_block(
            r#"epsilon cos ask --project atlas --json "Check release readiness""#,
            r#"{"cos_id":"cos.atlas","project":"atlas","session_id":"cos-atlas-1","end_entry_id":"e-42","status":"completed","reply":"All 3 release checks passed.\nDetails follow."}"#,
            false,
            Some(0),
        );
        let pill = extract_delegation_pill_from_bash(&block).expect("delegation pill");
        assert_eq!(pill.target_slug.as_str(), "atlas");
        assert_eq!(pill.target_cos_id.as_str(), "cos.atlas");
        assert_eq!(
            pill.target_entry_id.as_ref().map(|e| e.as_str()),
            Some("e-42")
        );
        assert_eq!(pill.status, DelegationPillStatus::Completed);
        assert_eq!(pill.summary, "All 3 release checks passed.");
    }

    #[test]
    fn extract_delegation_pill_handles_running_and_plain_text_and_timeout() {
        let running = bash_block(
            r#"epsilon cos ask --project=finances "Summarize Q4""#,
            "",
            true,
            None,
        );
        let p_run = extract_delegation_pill_from_bash(&running).expect("running pill");
        assert_eq!(p_run.target_slug.as_str(), "finances");
        assert_eq!(p_run.status, DelegationPillStatus::InProgress);
        assert_eq!(p_run.target_entry_id, None);

        let timeout = bash_block(
            r#"epsilon cos ask -p atlas --json "Long task""#,
            r#"{"cos_id":"cos.atlas","project":"atlas","session_id":"s1","status":"timed_out_in_progress","reply":null,"end_entry_id":null}"#,
            false,
            Some(0),
        );
        let p_to = extract_delegation_pill_from_bash(&timeout).expect("timeout pill");
        assert_eq!(p_to.status, DelegationPillStatus::InProgress);
        assert_eq!(p_to.target_entry_id, None);

        let unrelated = bash_block("epsilon status --json", r#"{"ok":true}"#, false, Some(0));
        assert!(extract_delegation_pill_from_bash(&unrelated).is_none());
    }

    #[test]
    fn classify_user_message_distinguishes_cos_delegation_and_human() {
        assert_eq!(
            classify_user_message("Check release", Some("chief-of-staff"), Some("user")),
            UserPromptKind::CosDelegation
        );
        assert_eq!(
            classify_user_message("Check release", None, Some("user->chief-of-staff")),
            UserPromptKind::CosDelegation
        );
        assert_eq!(
            classify_user_message("Check release", None, None),
            UserPromptKind::Human
        );
    }

    #[test]
    fn format_delegation_chain_display_renders_clean_copy() {
        assert_eq!(
            format_delegation_chain_display("user->chief-of-staff"),
            "via Global CoS · on behalf of you"
        );
        assert_eq!(format_delegation_chain_display("user"), "on behalf of you");
    }
}
