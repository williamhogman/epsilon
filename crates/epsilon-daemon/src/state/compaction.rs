//! Lossless session-tree compaction selection, summary synthesis, and between-turn auto-compaction
//! (`ADR 0004`).

use std::collections::HashSet;
use std::sync::Arc;

use epsilon_core::{AgentLoop, CoreError, CoreResult};
use epsilon_proto::{AssistantPart, DaemonEvent, EntryId, EntryKind, SessionEntry};

use super::{DaemonState, SessionRecord};

const MAX_LOSSLESS_COMPACTION_SUMMARY_BYTES: usize = 6_000;

impl DaemonState {
    pub(super) async fn append_lossless_compaction(
        self: &Arc<Self>,
        record: &Arc<SessionRecord>,
        agent: &mut AgentLoop,
        explicit_summary: Option<&str>,
        keep_recent: usize,
        focus: Option<&str>,
        auto_mode: bool,
    ) -> CoreResult<Option<SessionEntry>> {
        let branch = agent.tree().active_branch()?;
        if branch.is_empty() {
            if auto_mode {
                return Ok(None);
            }
            return Err(CoreError::InvalidState(
                "cannot compact an empty session tree".to_owned(),
            ));
        }

        let projected = agent.tree().project_context()?;
        if auto_mode && projected.len() <= keep_recent.saturating_add(1) {
            return Ok(None);
        }

        let Some(replaces_idx) = select_lossless_compaction_replaces_idx(&branch, keep_recent)
        else {
            return Ok(None);
        };

        let replaces_through_id = branch[replaces_idx].id.clone();
        let kept_ids: HashSet<&EntryId> = branch
            .iter()
            .skip(replaces_idx + 1)
            .map(|entry| &entry.id)
            .collect();
        let compacted_entries: Vec<&SessionEntry> = projected
            .iter()
            .copied()
            .filter(|entry| !kept_ids.contains(&entry.id))
            .collect();

        if auto_mode && compacted_entries.is_empty() {
            return Ok(None);
        }

        let summary = match explicit_summary.map(str::trim).filter(|s| !s.is_empty()) {
            Some(text) => text.to_owned(),
            None => synthesize_lossless_compaction_summary(
                &compacted_entries,
                &replaces_through_id,
                focus,
            ),
        };

        let entry = SessionEntry {
            id: EntryId::from(self.rng.next_id("ent")),
            parent_id: agent.tree().head_id().cloned(),
            ts_ms: self.clock.now_ms(),
            kind: EntryKind::Compaction {
                summary,
                replaces_through_id,
            },
        };

        agent.tree().validate_append(&entry)?;
        let line = serde_json::to_string(&entry)
            .map_err(|err| CoreError::InvalidEntry(err.to_string()))?;
        self.fs
            .append_line(&agent.config().session_path, &line)
            .await?;

        let mut reloaded = AgentLoop::load(self.agent_deps(), agent.config().clone()).await?;
        let post_projected = reloaded.tree().project_context()?;
        if has_orphaned_tool_result(&post_projected) {
            return Err(CoreError::InvalidState(
                "lossless compaction invariant violated: orphaned ToolResult in projected context"
                    .to_owned(),
            ));
        }
        reloaded.set_event_sink(Some(record.event_tx.clone()));
        {
            let _dispatch = record
                .dispatch
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            record.set_control(reloaded.control_handle());
        }
        *agent = reloaded;

        let _ = record
            .event_tx
            .unbounded_send(DaemonEvent::SessionEntryAppended {
                session_id: record.session_id.clone(),
                entry: entry.clone(),
            });
        self.flush_session_events(record).await;

        Ok(Some(entry))
    }
}

pub(super) fn has_orphaned_tool_result(entries: &[&SessionEntry]) -> bool {
    let mut seen_call_ids: HashSet<&str> = HashSet::new();
    for entry in entries {
        match &entry.kind {
            EntryKind::AssistantTurn { parts, .. } => {
                for part in parts {
                    if let AssistantPart::ToolCall(call) = part {
                        seen_call_ids.insert(call.id.as_str());
                    }
                }
            }
            EntryKind::ToolCall(call) => {
                seen_call_ids.insert(call.id.as_str());
            }
            EntryKind::ToolResult(result) if !seen_call_ids.contains(result.call_id.as_str()) => {
                return true;
            }
            _ => {}
        }
    }
    false
}

pub(super) fn is_unsafe_compaction_cut(branch: &[&SessionEntry], replaces_idx: usize) -> bool {
    let kept_start = replaces_idx + 1;
    kept_start < branch.len()
        && (matches!(branch[kept_start].kind, EntryKind::ToolResult(_))
            || has_orphaned_tool_result(&branch[kept_start..]))
}

/// Choose a safe lossless compaction cut index `replaces_idx` on `branch` (`#203` MUST #1 & #3).
///
/// - Counts entries strictly after `last_compaction_idx` (`new_since_last`). When
///   `new_since_last <= effective_keep`, returns `None` (clean no-op) so consecutive
///   compactions never advance `replaces_through_id` past/over the previous compaction node
///   and wipe `keep_recent` verbatim entries.
/// - Ensures `branch[replaces_idx + 1..]` NEVER starts with or contains an orphaned
///   `EntryKind::ToolResult` whose owning `AssistantTurn(ToolCall)` was compacted away:
///   prefers stepping `replaces_idx` backward while staying strictly after `SessionMeta`
///   (index `0`) and any prior compaction node (`prev_idx`), or advances forward past the
///   orphaned `ToolResult` run (stopping strictly before `branch.len() - 1`, or returning
///   `None` if no safe compaction boundary exists).
pub(super) fn select_lossless_compaction_replaces_idx(
    branch: &[&SessionEntry],
    keep_recent: usize,
) -> Option<usize> {
    if branch.is_empty() {
        return None;
    }

    let last_compaction_idx = branch
        .iter()
        .rposition(|entry| matches!(entry.kind, EntryKind::Compaction { .. }));

    let effective_keep = keep_recent.min(branch.len().saturating_sub(1));
    let new_since_last = match last_compaction_idx {
        Some(prev) => branch.len().saturating_sub(1).saturating_sub(prev),
        None => branch.len().saturating_sub(1),
    };
    if new_since_last <= effective_keep {
        return None;
    }

    let min_replaces_idx = last_compaction_idx.map_or(1, |prev| prev + 1);
    let mut replaces_idx = branch
        .len()
        .saturating_sub(1)
        .saturating_sub(effective_keep);
    debug_assert!(replaces_idx >= min_replaces_idx);

    if is_unsafe_compaction_cut(branch, replaces_idx) {
        let mut back_idx = replaces_idx;
        let mut found_back = false;
        while back_idx > min_replaces_idx {
            back_idx -= 1;
            if !is_unsafe_compaction_cut(branch, back_idx) {
                replaces_idx = back_idx;
                found_back = true;
                break;
            }
        }
        if !found_back {
            let mut fwd_idx = replaces_idx;
            let last_idx = branch.len().saturating_sub(1);
            let mut found_fwd = false;
            while fwd_idx + 1 < last_idx {
                fwd_idx += 1;
                if !is_unsafe_compaction_cut(branch, fwd_idx) {
                    replaces_idx = fwd_idx;
                    found_fwd = true;
                    break;
                }
            }
            if !found_fwd {
                return None;
            }
        }
    }

    if is_unsafe_compaction_cut(branch, replaces_idx) {
        return None;
    }

    Some(replaces_idx)
}

pub(super) fn last_assistant_prompt_tokens(agent: &AgentLoop) -> Option<u64> {
    let branch = agent.tree().active_branch().ok()?;
    for entry in branch.iter().rev() {
        match &entry.kind {
            EntryKind::Compaction { .. } => return None,
            EntryKind::AssistantTurn {
                usage: Some(usage), ..
            } => return Some(usage.prompt_tokens),
            _ => {}
        }
    }
    None
}

pub(super) fn truncate_utf8_chars(text: &str, max_bytes: usize) -> String {
    let compact: String = text.split_whitespace().collect::<Vec<_>>().join(" ");
    if compact.len() <= max_bytes {
        return compact;
    }
    let mut end = max_bytes;
    while end > 0 && !compact.is_char_boundary(end) {
        end -= 1;
    }
    format!("{}...", &compact[..end])
}

pub(super) fn synthesize_lossless_compaction_summary(
    entries: &[&SessionEntry],
    replaces_through_id: &EntryId,
    focus: Option<&str>,
) -> String {
    let mut out = format!(
        "Lossless compaction of {} earlier entry(s) through {replaces_through_id}.",
        entries.len()
    );
    if let Some(focus_text) = focus.map(str::trim).filter(|s| !s.is_empty()) {
        out.push_str(&format!("\nFocus: {focus_text}"));
    }

    let mut lines = Vec::new();
    for entry in entries {
        let item = match &entry.kind {
            EntryKind::SessionMeta(meta) => Some(format!(
                "- [meta] workspace={} model={}",
                meta.workspace_path, meta.model.model
            )),
            EntryKind::Compaction { summary, .. } => Some(format!(
                "- [prior-compaction] {}",
                truncate_utf8_chars(summary, 1_500)
            )),
            EntryKind::UserMessage { text, .. } => {
                Some(format!("- [user] {}", truncate_utf8_chars(text, 240)))
            }
            EntryKind::AssistantTurn { parts, .. } => {
                let mut text_buf = String::new();
                let mut tools = Vec::new();
                for part in parts {
                    match part {
                        AssistantPart::Text { text, .. } => {
                            if !text_buf.is_empty() {
                                text_buf.push(' ');
                            }
                            text_buf.push_str(text);
                        }
                        AssistantPart::ToolCall(call) => {
                            tools.push(format!("{:?}", call.tool));
                        }
                        AssistantPart::Thought { .. } => {}
                    }
                }
                let excerpt = if !text_buf.trim().is_empty() {
                    truncate_utf8_chars(&text_buf, 240)
                } else if !tools.is_empty() {
                    format!("invoked tools: {}", tools.join(", "))
                } else {
                    "assistant turn".to_owned()
                };
                Some(format!("- [assistant] {excerpt}"))
            }
            EntryKind::ToolCall(call) => {
                Some(format!("- [tool-call] {:?} ({})", call.tool, call.id))
            }
            EntryKind::ToolResult(res) => Some(format!(
                "- [tool-result] {:?} error={} {}",
                res.tool,
                res.is_error,
                truncate_utf8_chars(&res.output, 160)
            )),
            EntryKind::SystemNotice {
                kind, source, body, ..
            } => Some(format!(
                "- [notice:{kind:?}] {source}: {}",
                truncate_utf8_chars(body, 200)
            )),
            EntryKind::BranchSummary { summary, .. } => Some(format!(
                "- [branch-summary] {}",
                truncate_utf8_chars(summary, 240)
            )),
            EntryKind::ModelChange { model } => Some(format!("- [model-change] {}", model.model)),
            EntryKind::Cancelled { reason } => Some(format!(
                "- [cancelled] {}",
                reason.as_deref().unwrap_or("cancelled")
            )),
        };
        if let Some(line) = item {
            lines.push(line);
        }
    }

    if !lines.is_empty() {
        out.push_str("\nSummary:\n");
        for line in lines {
            if out.len() + line.len() + 1 > MAX_LOSSLESS_COMPACTION_SUMMARY_BYTES {
                out.push_str("- [truncated additional compacted entries; full raw history preserved in JSONL]\n");
                break;
            }
            out.push_str(&line);
            out.push('\n');
        }
    }

    out.trim_end().to_owned()
}
