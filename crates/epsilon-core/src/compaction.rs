//! Deterministic lossless session-tree compaction selection, verification, and summary synthesis
//! (`ADR 0004`, `COMPACT-02`, `COMPACT-04`).

use std::collections::BTreeSet;

use epsilon_proto::{AssistantPart, CoreTool, EntryId, EntryKind, SessionEntry, ToolCall};

use crate::error::{CoreError, CoreResult};
use crate::seams::WorkspaceFs;
use crate::session_tree::SessionTree;

pub const DEFAULT_AUTO_COMPACT_KEEP_RECENT: usize = 16;
pub const MAX_LOSSLESS_COMPACTION_SUMMARY_BYTES: usize = 6_000;
pub const MAX_PRIOR_COMPACTION_PREVIEW_BYTES: usize = 900;
pub const MAX_FOCUS_BYTES: usize = 240;
pub const MAX_BASH_PREVIEW_BYTES: usize = 60;
pub const MAX_TOOL_SUMMARY_BYTES: usize = 320;

/// Pure planned lossless compaction ready for durable append.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LosslessCompactionPlan {
    pub replaces_through_id: EntryId,
    pub summary: String,
}

/// Plan a lossless compaction against `tree` without performing any I/O.
///
/// Returns `Ok(None)` when no safe compaction cut exists (or when `auto_mode` sees too few
/// entries beyond `keep_recent`).
pub fn plan_lossless_compaction(
    tree: &SessionTree,
    explicit_summary: Option<&str>,
    keep_recent: usize,
    focus: Option<&str>,
    auto_mode: bool,
) -> CoreResult<Option<LosslessCompactionPlan>> {
    let branch = tree.active_branch()?;
    if branch.is_empty() {
        if auto_mode {
            return Ok(None);
        }
        return Err(CoreError::InvalidState(
            "cannot compact an empty session tree".to_owned(),
        ));
    }

    let projected = tree.project_context()?;
    if auto_mode && projected.len() <= keep_recent.saturating_add(1) {
        return Ok(None);
    }

    let Some(replaces_idx) = select_lossless_compaction_replaces_idx(&branch, keep_recent) else {
        return Ok(None);
    };

    let replaces_through_id = branch[replaces_idx].id.clone();
    let kept_ids: BTreeSet<&EntryId> = branch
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
        None => {
            synthesize_lossless_compaction_summary(&compacted_entries, &replaces_through_id, focus)
        }
    };

    Ok(Some(LosslessCompactionPlan {
        replaces_through_id,
        summary,
    }))
}

/// Verify a candidate `Compaction` entry against a trial `SessionTree` clone strictly BEFORE
/// writing to disk (`PR-02`, `PR-08`).
pub async fn persist_verified_compaction_entry(
    fs: &dyn WorkspaceFs,
    session_path: &str,
    tree: &SessionTree,
    entry: &SessionEntry,
) -> CoreResult<()> {
    tree.validate_append(entry)?;
    let mut trial_tree = tree.clone();
    trial_tree.append(entry.clone())?;
    let trial_projected = trial_tree.project_context()?;
    if has_orphaned_tool_result(&trial_projected) {
        return Err(CoreError::InvalidState(
            "lossless compaction invariant violated: orphaned ToolResult in projected context"
                .to_owned(),
        ));
    }
    let line =
        serde_json::to_string(entry).map_err(|err| CoreError::InvalidEntry(err.to_string()))?;
    fs.append_line(session_path, &line).await
}

/// Returns `true` iff any `EntryKind::ToolResult` in `entries` has no preceding matching tool call.
pub fn has_orphaned_tool_result(entries: &[&SessionEntry]) -> bool {
    let mut seen_call_ids: BTreeSet<&str> = BTreeSet::new();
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

/// Returns `true` when cutting through `replaces_idx` would leave an orphaned `ToolResult`
/// in `branch[replaces_idx + 1..]`.
pub fn is_unsafe_compaction_cut(branch: &[&SessionEntry], replaces_idx: usize) -> bool {
    let kept_start = replaces_idx + 1;
    kept_start < branch.len()
        && (matches!(branch[kept_start].kind, EntryKind::ToolResult(_))
            || has_orphaned_tool_result(&branch[kept_start..]))
}

/// Choose a safe lossless compaction cut index `replaces_idx` on `branch`.
///
/// - Counts entries strictly after `last_compaction_idx` (`new_since_last`). When
///   `new_since_last <= effective_keep`, returns `None` (clean no-op) so consecutive
///   compactions never advance `replaces_through_id` past/over the previous compaction node
///   and wipe `keep_recent` verbatim entries.
/// - Ensures `branch[replaces_idx + 1..]` NEVER starts with or contains an orphaned
///   `EntryKind::ToolResult` whose owning `AssistantTurn(ToolCall)` was compacted away.
pub fn select_lossless_compaction_replaces_idx(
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

/// Return the most recent `AssistantTurn`'s reported `prompt_tokens` strictly after the latest
/// `Compaction` node on the active branch (returning `None` if already compacted since the last
/// assistant turn).
pub fn last_assistant_prompt_tokens(tree: &SessionTree) -> Option<u64> {
    let branch = tree.active_branch().ok()?;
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

/// Collapse whitespace and truncate `text` to at most `max_bytes` UTF-8 bytes plus `"..."` when
/// truncated.
pub fn truncate_utf8_chars(text: &str, max_bytes: usize) -> String {
    let compact = normalize_whitespace(text);
    if compact.len() <= max_bytes {
        return compact;
    }
    let end = floor_char_boundary(&compact, max_bytes);
    format!("{}...", &compact[..end])
}

fn normalize_whitespace(text: &str) -> String {
    text.split_whitespace().collect::<Vec<_>>().join(" ")
}

fn floor_char_boundary(s: &str, max_bytes: usize) -> usize {
    let mut end = max_bytes.min(s.len());
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    end
}

fn ceil_char_boundary(s: &str, min_bytes: usize) -> usize {
    let mut start = min_bytes.min(s.len());
    while start < s.len() && !s.is_char_boundary(start) {
        start += 1;
    }
    start
}

fn truncate_utf8_strict(compact: &str, max_bytes: usize) -> String {
    if compact.len() <= max_bytes {
        return compact.to_owned();
    }
    if max_bytes <= 3 {
        let end = floor_char_boundary(compact, max_bytes);
        return compact[..end].to_owned();
    }
    let end = floor_char_boundary(compact, max_bytes - 3);
    format!("{}...", &compact[..end])
}

fn extract_focus_keywords(focus: &str) -> Vec<String> {
    let mut keywords = Vec::new();
    for raw in focus.split(|c: char| !c.is_alphanumeric()) {
        let lower = raw.to_ascii_lowercase();
        if lower.len() >= 3 && !keywords.contains(&lower) {
            keywords.push(lower);
        }
    }
    keywords
}

fn split_focus_segments(text: &str) -> Vec<String> {
    let mut segments = Vec::new();
    for raw_line in text.lines() {
        let line = raw_line.trim();
        if line.is_empty() {
            continue;
        }
        let mut start = 0usize;
        let bytes = line.as_bytes();
        let mut idx = 0usize;
        while idx < bytes.len() {
            let is_boundary = if matches!(bytes[idx], b'.' | b';' | b'!' | b'?')
                && idx + 1 < bytes.len()
                && bytes[idx + 1] == b' '
            {
                Some((idx + 1, idx + 2))
            } else if bytes[idx] == b'|'
                && idx > 0
                && bytes[idx - 1] == b' '
                && idx + 1 < bytes.len()
                && bytes[idx + 1] == b' '
            {
                // A preceding boundary may have consumed the space before this pipe.
                // End at the pipe and let normalize_whitespace trim any remaining space.
                Some((idx, idx + 2))
            } else {
                None
            };
            if let Some((seg_end, next_start)) = is_boundary {
                let seg = normalize_whitespace(&line[start..seg_end]);
                if !seg.is_empty() {
                    segments.push(seg);
                }
                start = next_start;
                idx = next_start;
            } else {
                idx += 1;
            }
        }
        if start < line.len() {
            let seg = normalize_whitespace(&line[start..]);
            if !seg.is_empty() {
                segments.push(seg);
            }
        }
    }
    segments
}

fn window_around_keyword(seg: &str, keywords: &[String], max_bytes: usize) -> String {
    if seg.len() <= max_bytes {
        return seg.to_owned();
    }
    if max_bytes == 0 {
        return String::new();
    }
    let lower = seg.to_ascii_lowercase();
    let mut match_pos: Option<usize> = None;
    for kw in keywords {
        if let Some(pos) = lower.rfind(kw.as_str()) {
            match_pos = Some(match_pos.map_or(pos, |cur| cur.max(pos)));
        }
    }
    let Some(pos) = match_pos else {
        return truncate_utf8_strict(seg, max_bytes);
    };

    let target_end = (pos.saturating_add(max_bytes / 2)).min(seg.len());
    let target_start = target_end.saturating_sub(max_bytes);
    let mut win_start = ceil_char_boundary(seg, target_start);
    let win_end = floor_char_boundary(seg, target_end);
    if win_start > 0
        && win_start < pos
        && let Some(rel_space) = seg[win_start..pos].find(' ')
    {
        let candidate = win_start + rel_space + 1;
        if candidate <= pos {
            win_start = candidate;
        }
    }
    if win_start >= win_end {
        return truncate_utf8_strict(seg, max_bytes);
    }
    seg[win_start..win_end].trim().to_owned()
}

/// Deterministically excerpt `text` strictly within `max_bytes` UTF-8 bytes.
///
/// When `text` exceeds `max_bytes` and `focus` provides keywords (`len >= 3`), preserves a head
/// prefix PLUS the best-matching focus segment/window so focus-named decisions near the end of
/// a long prior compaction summary are not silently clipped (`COMPACT-04`).
pub fn excerpt_with_focus(text: &str, max_bytes: usize, focus: Option<&str>) -> String {
    let compact = normalize_whitespace(text);
    if compact.len() <= max_bytes {
        return compact;
    }
    if max_bytes == 0 {
        return String::new();
    }
    let Some(focus_text) = focus.map(str::trim).filter(|s| !s.is_empty()) else {
        return truncate_utf8_strict(&compact, max_bytes);
    };
    let keywords = extract_focus_keywords(focus_text);
    if keywords.is_empty() {
        return truncate_utf8_strict(&compact, max_bytes);
    }

    let segments = split_focus_segments(text);
    let mut best: Option<(usize, usize, &str)> = None;
    for (idx, seg) in segments.iter().enumerate() {
        let lower = seg.to_ascii_lowercase();
        let hits = keywords
            .iter()
            .filter(|kw| lower.contains(kw.as_str()))
            .count();
        if hits > 0
            && best.is_none_or(|(best_hits, best_idx, _)| (hits, idx) > (best_hits, best_idx))
        {
            best = Some((hits, idx, seg.as_str()));
        }
    }

    let Some((_, _, best_seg)) = best else {
        return truncate_utf8_strict(&compact, max_bytes);
    };

    const SEP: &str = " ... ";
    if max_bytes <= SEP.len() + 16 {
        return truncate_utf8_strict(&compact, max_bytes);
    }

    let match_budget = (max_bytes / 2)
        .max(160)
        .min(max_bytes.saturating_sub(SEP.len() + 16));
    let snippet = if best_seg.len() <= match_budget {
        best_seg.to_owned()
    } else {
        window_around_keyword(best_seg, &keywords, match_budget)
    };
    if snippet.is_empty() {
        return truncate_utf8_strict(&compact, max_bytes);
    }

    let head_budget = max_bytes.saturating_sub(SEP.len() + snippet.len());
    let head_end = floor_char_boundary(&compact, head_budget);
    let head_prefix = compact[..head_end].trim_end();
    if head_prefix.contains(&snippet) {
        return truncate_utf8_strict(&compact, max_bytes);
    }
    if head_prefix.is_empty() {
        return snippet;
    }

    let combined = format!("{head_prefix}{SEP}{snippet}");
    debug_assert!(combined.len() <= max_bytes);
    combined
}

/// Deterministically synthesize a bounded lossless compaction summary (`<= 6,000` bytes).
pub fn synthesize_lossless_compaction_summary(
    entries: &[&SessionEntry],
    replaces_through_id: &EntryId,
    focus: Option<&str>,
) -> String {
    let mut out = format!(
        "Lossless compaction of {} earlier entry(s) through {replaces_through_id}.",
        entries.len()
    );
    let trimmed_focus = focus.map(str::trim).filter(|s| !s.is_empty());
    if let Some(focus_text) = trimmed_focus {
        out.push_str(&format!(
            "\nFocus: {}",
            truncate_utf8_chars(focus_text, MAX_FOCUS_BYTES)
        ));
    }

    enum LineSlot<'a> {
        Ready(String),
        PriorCompaction(&'a str),
    }

    let mut slots: Vec<LineSlot<'_>> = Vec::with_capacity(entries.len());
    for entry in entries {
        let slot = match &entry.kind {
            EntryKind::SessionMeta(meta) => Some(LineSlot::Ready(format!(
                "- [meta] workspace={} model={}",
                meta.workspace_path, meta.model.model
            ))),
            EntryKind::Compaction { summary, .. } => Some(LineSlot::PriorCompaction(summary)),
            EntryKind::UserMessage { text, .. } => Some(LineSlot::Ready(format!(
                "- [user] {}",
                excerpt_with_focus(text, 240, trimmed_focus)
            ))),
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
                            tools.push(format_tool_call_preview(call));
                        }
                        AssistantPart::ExecutableCode { language, code, .. } => {
                            let rendered =
                                epsilon_proto::render_executable_code_display(language, code);
                            if !text_buf.is_empty() {
                                text_buf.push(' ');
                            }
                            text_buf.push_str(&rendered);
                        }
                        AssistantPart::CodeExecutionResult {
                            outcome, output, ..
                        } => {
                            let rendered = epsilon_proto::render_code_execution_result_display(
                                outcome,
                                output.as_deref(),
                            );
                            if !text_buf.is_empty() {
                                text_buf.push(' ');
                            }
                            text_buf.push_str(&rendered);
                        }
                        AssistantPart::Thought { .. } => {}
                    }
                }
                let excerpt = if !text_buf.trim().is_empty() {
                    excerpt_with_focus(&text_buf, 240, trimmed_focus)
                } else if !tools.is_empty() {
                    truncate_utf8_chars(
                        &format!("invoked tools: {}", tools.join(", ")),
                        MAX_TOOL_SUMMARY_BYTES,
                    )
                } else {
                    "assistant turn".to_owned()
                };
                Some(LineSlot::Ready(format!("- [assistant] {excerpt}")))
            }
            EntryKind::ToolCall(call) => Some(LineSlot::Ready(format!(
                "- [tool-call] {:?} ({})",
                call.tool, call.id
            ))),
            EntryKind::ToolResult(res) => Some(LineSlot::Ready(format!(
                "- [tool-result] {:?} error={} {}",
                res.tool,
                res.is_error,
                truncate_utf8_chars(&res.output, 160)
            ))),
            EntryKind::SystemNotice {
                kind, source, body, ..
            } => Some(LineSlot::Ready(format!(
                "- [notice:{kind:?}] {source}: {}",
                truncate_utf8_chars(body, 200)
            ))),
            EntryKind::BranchSummary { summary, .. } => Some(LineSlot::Ready(format!(
                "- [branch-summary] {}",
                excerpt_with_focus(summary, 240, trimmed_focus)
            ))),
            EntryKind::ModelChange { model } => {
                Some(LineSlot::Ready(format!("- [model-change] {}", model.model)))
            }
            EntryKind::Cancelled { reason } => Some(LineSlot::Ready(format!(
                "- [cancelled] {}",
                truncate_utf8_chars(reason.as_deref().unwrap_or("cancelled"), 200)
            ))),
            EntryKind::CardRef {
                scope_id,
                card_id,
                title,
                ..
            } => Some(LineSlot::Ready(format!(
                "- [artifact] {} (epsilon://artifact/{card_id}?scope={scope_id})",
                truncate_utf8_chars(title.as_deref().unwrap_or(card_id.as_str()), 160)
            ))),
        };
        if let Some(slot) = slot {
            slots.push(slot);
        }
    }

    // Capacity-aware prior-compaction budget (`COMPACT-04`): compute non-prior line bytes first
    // so prior compaction summaries use available spare capacity within
    // `MAX_LOSSLESS_COMPACTION_SUMMARY_BYTES` (with at least `MAX_PRIOR_COMPACTION_PREVIEW_BYTES`
    // floor before the head/tail clamp when other lines are large).
    const PRIOR_PREFIX: &str = "- [prior-compaction] ";
    let summary_header_bytes = "\nSummary:\n".len();
    let available_for_all_lines = MAX_LOSSLESS_COMPACTION_SUMMARY_BYTES
        .saturating_sub(out.len())
        .saturating_sub(summary_header_bytes);
    let non_prior_bytes: usize = slots
        .iter()
        .filter_map(|slot| match slot {
            LineSlot::Ready(line) => Some(line.len() + 1),
            LineSlot::PriorCompaction(_) => None,
        })
        .sum();
    let prior_count = slots
        .iter()
        .filter(|slot| matches!(slot, LineSlot::PriorCompaction(_)))
        .count();
    let prior_line_overhead = PRIOR_PREFIX.len() + 1;
    let spare = available_for_all_lines.saturating_sub(non_prior_bytes);
    let per_prior_budget = spare.checked_div(prior_count).map_or(
        MAX_PRIOR_COMPACTION_PREVIEW_BYTES,
        |per_slot_total| {
            per_slot_total
                .saturating_sub(prior_line_overhead)
                .max(MAX_PRIOR_COMPACTION_PREVIEW_BYTES)
        },
    );

    let lines: Vec<String> = slots
        .into_iter()
        .map(|slot| match slot {
            LineSlot::Ready(line) => line,
            LineSlot::PriorCompaction(summary) => format!(
                "{PRIOR_PREFIX}{}",
                excerpt_with_focus(summary, per_prior_budget, trimmed_focus)
            ),
        })
        .collect();

    if !lines.is_empty() {
        out.push_str("\nSummary:\n");
        let all_lines_bytes: usize = lines
            .iter()
            .map(|l| l.len() + 1)
            .sum::<usize>()
            .saturating_sub(1);
        if out.len().saturating_add(all_lines_bytes) <= MAX_LOSSLESS_COMPACTION_SUMMARY_BYTES {
            for line in &lines {
                out.push_str(line);
                out.push('\n');
            }
        } else {
            let remaining_budget = MAX_LOSSLESS_COMPACTION_SUMMARY_BYTES.saturating_sub(out.len());
            let max_marker_len = format!(
                "- [omitted {} earlier compacted entries; full raw history preserved in JSONL]\n",
                lines.len()
            )
            .len();
            let content_budget = remaining_budget.saturating_sub(max_marker_len);
            let head_budget = content_budget / 4;

            let mut head_count = 0usize;
            let mut head_used = 0usize;
            for line in &lines {
                let cost = line.len() + 1;
                if head_used.saturating_add(cost) > head_budget {
                    break;
                }
                head_used += cost;
                head_count += 1;
            }

            let tail_budget = content_budget.saturating_sub(head_used);
            let mut tail_rev: Vec<String> = Vec::new();
            let mut tail_used = 0usize;
            for line in lines[head_count..].iter().rev() {
                let cost = line.len() + 1;
                if tail_used.saturating_add(cost) > tail_budget {
                    break;
                }
                tail_used += cost;
                tail_rev.push(line.clone());
            }
            // Guarantee that the very newest entry right before `replaces_through_id` is never
            // completely dropped even if it is unusually long.
            if tail_rev.is_empty()
                && head_count < lines.len()
                && tail_budget > 4
                && let Some(newest) = lines.last()
            {
                tail_rev.push(truncate_utf8_chars(newest, tail_budget.saturating_sub(4)));
            }
            tail_rev.reverse();

            for line in &lines[..head_count] {
                out.push_str(line);
                out.push('\n');
            }
            let omitted = lines.len().saturating_sub(head_count + tail_rev.len());
            if omitted > 0 {
                let marker = format!(
                    "- [omitted {omitted} earlier compacted entries; full raw history preserved in JSONL]"
                );
                if out.len().saturating_add(marker.len()) <= MAX_LOSSLESS_COMPACTION_SUMMARY_BYTES {
                    out.push_str(&marker);
                    out.push('\n');
                }
            }
            for line in &tail_rev {
                out.push_str(line);
                out.push('\n');
            }
        }
    }

    let trimmed = out.trim_end().to_owned();
    debug_assert!(trimmed.len() <= MAX_LOSSLESS_COMPACTION_SUMMARY_BYTES);
    trimmed
}

fn format_tool_call_preview(call: &ToolCall) -> String {
    if call.tool == CoreTool::Bash
        && let Some(cmd) = call
            .arguments
            .get("command")
            .and_then(serde_json::Value::as_str)
    {
        let preview = truncate_utf8_chars(cmd, MAX_BASH_PREVIEW_BYTES);
        if !preview.is_empty() {
            return format!("Bash(`{preview}`)");
        }
    }
    format!("{:?}", call.tool)
}

#[cfg(test)]
mod tests {
    use super::*;
    use epsilon_proto::{ModelConfig, PromptMode, SessionId, SessionMeta};

    fn make_entry(id: &str, kind: EntryKind) -> SessionEntry {
        SessionEntry {
            id: EntryId::from(id),
            parent_id: None,
            ts_ms: 1_000,
            kind,
            idempotency_key: None,
        }
    }

    #[test]
    fn compact04_focus_segments_skip_adjacent_separators() {
        assert_eq!(split_focus_segments("a. | b"), ["a.", "b"]);
        assert_eq!(split_focus_segments("a | | b"), ["a", "b"]);
        assert_eq!(
            split_focus_segments("å; | β! | | 中? | 🦀 | x|y"),
            ["å;", "β!", "中?", "🦀", "x|y"]
        );
    }

    #[test]
    fn compact04_summary_selects_focus_after_adjacent_separators() {
        // The first pipe is at byte 256, immediately after the sentence boundary.
        let entry = make_entry(
            "ent-user",
            EntryKind::UserMessage {
                text: format!("{}. | | auto-compaction ✓ | unrelated", "é".repeat(127)),
                mode: PromptMode::Normal,
                from: None,
                delegated_by: None,
            },
        );
        let summary = synthesize_lossless_compaction_summary(
            &[&entry],
            &entry.id,
            Some("in-turn auto-compaction"),
        );
        let (_, excerpt) = summary.rsplit_once("- [user] ").unwrap();
        assert!(excerpt.starts_with('é'));
        assert!(excerpt.ends_with(" ... auto-compaction ✓"));
        assert!(excerpt.len() <= 240);
    }

    #[test]
    fn compact04_excerpt_with_focus_handles_utf8_boundaries_and_preserves_tail_decision() {
        let mut text = String::from("HEAD_ANCHOR_✓ ");
        while text.len() < 1_400 {
            text.push_str("padding_✓_context_line; ");
        }
        text.push_str("Final decision: keep flag OFF");

        for budget in [80usize, 120, 200, 500, 900] {
            let excerpt = excerpt_with_focus(&text, budget, Some("flag decision"));
            assert!(
                excerpt.len() <= budget,
                "excerpt exceeded budget {budget}: {}",
                excerpt.len()
            );
            assert!(
                excerpt.contains("keep flag OFF"),
                "budget={budget} dropped focus decision: {excerpt}"
            );
            assert!(
                excerpt.contains("HEAD_ANCHOR"),
                "budget={budget} dropped head anchor: {excerpt}"
            );
        }
    }

    #[test]
    fn compact04_recompaction_uses_spare_capacity_and_focus_excerpt_within_6000_bytes() {
        // (a) Exact 1,015-byte prior summary ending with "keep flag OFF".
        let tail = "keep flag OFF";
        let mut prior_1015 = String::from("Prior notes: ");
        while prior_1015.len() + tail.len() < 1_015 {
            prior_1015.push_str("context item; ");
        }
        prior_1015.truncate(1_015 - tail.len());
        prior_1015.push_str(tail);
        assert_eq!(prior_1015.len(), 1_015);

        let entries_small = [
            make_entry(
                "ent-meta",
                EntryKind::SessionMeta(SessionMeta {
                    session_id: SessionId::from("sess-c4"),
                    project_key: "epsilon".to_owned(),
                    workspace_path: "/work/repo".to_owned(),
                    title: None,
                    model: ModelConfig::new("gemini-4-neon"),
                    created_at_ms: 1_000,
                    head_id: None,
                    swarm_id: None,
                    agent_name: None,
                    is_reflector: false,
                    direnv_mode: None,
                }),
            ),
            make_entry(
                "ent-c1",
                EntryKind::Compaction {
                    summary: prior_1015,
                    replaces_through_id: EntryId::from("ent-meta"),
                },
            ),
            make_entry(
                "ent-u1",
                EntryKind::UserMessage {
                    text: "status update".to_owned(),
                    mode: PromptMode::Normal,
                    from: None,
                    delegated_by: None,
                },
            ),
        ];
        let refs_small: Vec<&SessionEntry> = entries_small.iter().collect();
        let summary_small = synthesize_lossless_compaction_summary(
            &refs_small,
            &EntryId::from("ent-u1"),
            Some("flag decision"),
        );
        assert!(summary_small.len() <= MAX_LOSSLESS_COMPACTION_SUMMARY_BYTES);
        assert!(
            summary_small.contains("keep flag OFF"),
            "1,015-byte prior summary decision must survive recompaction: {summary_small}"
        );

        // (b) Oversized >6,000-byte prior summary ending with "keep flag OFF".
        let mut prior_big = String::from("PRIOR_HEAD_ANCHOR: ");
        while prior_big.len() < 7_200 {
            prior_big.push_str("older background detail segment; ");
        }
        prior_big.push_str("Final flag decision: keep flag OFF");
        assert!(prior_big.len() > MAX_LOSSLESS_COMPACTION_SUMMARY_BYTES);

        let entries_big = [
            entries_small[0].clone(),
            make_entry(
                "ent-c1-big",
                EntryKind::Compaction {
                    summary: prior_big,
                    replaces_through_id: EntryId::from("ent-meta"),
                },
            ),
            entries_small[2].clone(),
        ];
        let refs_big: Vec<&SessionEntry> = entries_big.iter().collect();
        let summary_big = synthesize_lossless_compaction_summary(
            &refs_big,
            &EntryId::from("ent-u1"),
            Some("flag decision"),
        );
        assert!(
            summary_big.len() <= MAX_LOSSLESS_COMPACTION_SUMMARY_BYTES,
            "summary exceeded 6,000 bytes: {}",
            summary_big.len()
        );
        assert!(
            summary_big.contains("PRIOR_HEAD_ANCHOR"),
            "head anchor must survive oversized focus excerpt: {summary_big}"
        );
        assert!(
            summary_big.contains("keep flag OFF"),
            "focus-named decision must survive >6,000-byte prior summary: {summary_big}"
        );
    }
}
