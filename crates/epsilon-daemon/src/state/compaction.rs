//! Lossless session-tree compaction selection, summary synthesis, and between-turn auto-compaction
//! (`ADR 0004`).

use std::collections::HashSet;
use std::sync::Arc;

use epsilon_core::{AgentLoop, CoreError, CoreResult, SessionTree, WorkspaceFs};
use epsilon_proto::{
    AssistantPart, CoreTool, DaemonEvent, EntryId, EntryKind, SessionEntry, ToolCall,
};

use super::{DaemonState, SessionRecord};

const MAX_LOSSLESS_COMPACTION_SUMMARY_BYTES: usize = 6_000;
const MAX_PRIOR_COMPACTION_PREVIEW_BYTES: usize = 900;
const MAX_FOCUS_BYTES: usize = 240;
const MAX_BASH_PREVIEW_BYTES: usize = 60;
const MAX_TOOL_SUMMARY_BYTES: usize = 320;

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
            idempotency_key: None,
        };

        persist_verified_compaction_entry(
            self.fs.as_ref(),
            &agent.config().session_path,
            agent.tree(),
            &entry,
        )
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
        reloaded.set_token_budget_hook(agent.token_budget_hook());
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

/// Verify a candidate `Compaction` entry against a trial `SessionTree` clone strictly BEFORE
/// writing to disk (`compaction.rs:86` pre-write verify fix, `PR-02`, `PR-08`).
pub(super) async fn persist_verified_compaction_entry(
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
        out.push_str(&format!(
            "\nFocus: {}",
            truncate_utf8_chars(focus_text, MAX_FOCUS_BYTES)
        ));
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
                truncate_utf8_chars(summary, MAX_PRIOR_COMPACTION_PREVIEW_BYTES)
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
                    truncate_utf8_chars(&text_buf, 240)
                } else if !tools.is_empty() {
                    truncate_utf8_chars(
                        &format!("invoked tools: {}", tools.join(", ")),
                        MAX_TOOL_SUMMARY_BYTES,
                    )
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
                truncate_utf8_chars(reason.as_deref().unwrap_or("cancelled"), 200)
            )),
            EntryKind::CardRef {
                scope_id,
                card_id,
                title,
                ..
            } => Some(format!(
                "- [artifact] {} (epsilon://artifact/{card_id}?scope={scope_id})",
                truncate_utf8_chars(title.as_deref().unwrap_or(card_id.as_str()), 160)
            )),
        };
        if let Some(line) = item {
            lines.push(line);
        }
    }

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
    use epsilon_proto::{ModelConfig, PromptMode, SessionId, SessionMeta, ToolResult};
    use serde_json::json;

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
    fn synthesize_summary_preserves_head_tail_and_bash_previews_within_budget() {
        let mut entries = Vec::new();
        entries.push(make_entry(
            "ent-0",
            EntryKind::SessionMeta(SessionMeta {
                session_id: SessionId::from("sess-comp"),
                project_key: "epsilon".to_owned(),
                workspace_path: "/work/epsilon".to_owned(),
                title: None,
                model: ModelConfig::new("gemini-4-neon"),
                created_at_ms: 1_000,
                head_id: None,
                swarm_id: None,
                agent_name: None,
                is_reflector: false,
                direnv_mode: None,
            }),
        ));
        entries.push(make_entry(
            "ent-1",
            EntryKind::UserMessage {
                text: "Initial assignment brief: close all three reflection defects".to_owned(),
                mode: PromptMode::default(),

                from: None,
                delegated_by: None,
            },
        ));

        for idx in 0..60usize {
            let cmd = if idx == 58 {
                "echo step_058_utf8_boundary_test_padding_0123456789abcdef_✓_tail_after_check"
                    .to_owned()
            } else if idx == 59 {
                "cargo nextest run -p epsilon-daemon --test reflection_integration\n&& echo 'done final_recent_step_059'"
                    .to_owned()
            } else {
                format!(
                    "echo step_{idx:03} && cargo test -p epsilon-daemon test_case_{idx:03}_long_suffix"
                )
            };
            entries.push(make_entry(
                &format!("ent-call-{idx:03}"),
                EntryKind::AssistantTurn {
                    parts: vec![AssistantPart::ToolCall(ToolCall {
                        id: format!("c-{idx:03}"),
                        tool: CoreTool::Bash,
                        arguments: json!({ "command": cmd }),
                        thought_signature: None,
                    })],
                    usage: None,
                    finish_reason: Some("STOP".to_owned()),
                },
            ));
            entries.push(make_entry(
                &format!("ent-res-{idx:03}"),
                EntryKind::ToolResult(ToolResult {
                    call_id: format!("c-{idx:03}"),
                    tool: CoreTool::Bash,
                    output: format!(
                        "output for step_{idx:03}: passed all checks for iteration {idx:03}"
                    ),
                    is_error: false,
                    skipped: false,
                    exit_code: Some(0),
                    spilled_log_path: None,
                    task_id: None,
                    image: None,
                }),
            ));
        }
        assert!(entries.len() > 100);

        let refs: Vec<&SessionEntry> = entries.iter().collect();
        let last_id = entries.last().unwrap().id.clone();
        let summary = synthesize_lossless_compaction_summary(&refs, &last_id, Some("keep tail"));

        assert!(
            summary.len() <= MAX_LOSSLESS_COMPACTION_SUMMARY_BYTES,
            "summary exceeded budget: {} > {}",
            summary.len(),
            MAX_LOSSLESS_COMPACTION_SUMMARY_BYTES
        );
        let head_meta_pos = summary
            .find("- [meta] workspace=/work/epsilon model=gemini-4-neon")
            .expect("head must preserve [meta]");
        let head_brief_pos = summary
            .find("Initial assignment brief: close all three reflection defects")
            .expect("head must preserve initial brief");
        let omit_pos = summary
            .find("- [omitted ")
            .expect("omission marker must appear when middle entries are omitted");
        assert!(
            summary.contains(" earlier compacted entries; full raw history preserved in JSONL]"),
            "omission marker must match expected phrasing: {summary}"
        );
        let tail_prev_pos = summary
            .find("step_058")
            .expect("tail must preserve penultimate entries");
        let tail_last_cmd_pos = summary
            .find("Bash(`cargo nextest run -p epsilon-daemon --test reflection_integr...")
            .expect("tail must include truncated single-line Bash preview for newest turn");
        let tail_last_res_pos = summary
            .find("output for step_059")
            .expect("tail must preserve newest tool result");

        assert!(head_meta_pos < head_brief_pos);
        assert!(head_brief_pos < omit_pos);
        assert!(omit_pos < tail_prev_pos);
        assert!(tail_prev_pos < tail_last_cmd_pos);
        assert!(tail_last_cmd_pos < tail_last_res_pos);
    }

    #[test]
    fn synthesize_summary_emits_all_lines_verbatim_when_within_budget() {
        let entries = [
            make_entry(
                "ent-0",
                EntryKind::SessionMeta(SessionMeta {
                    session_id: SessionId::from("sess-small"),
                    project_key: "epsilon".to_owned(),
                    workspace_path: "/work/small".to_owned(),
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
                "ent-1",
                EntryKind::UserMessage {
                    text: "check git status".to_owned(),
                    mode: PromptMode::default(),

                    from: None,
                    delegated_by: None,
                },
            ),
            make_entry(
                "ent-2",
                EntryKind::AssistantTurn {
                    parts: vec![AssistantPart::ToolCall(ToolCall {
                        id: "c-1".to_owned(),
                        tool: CoreTool::Bash,
                        arguments: json!({ "command": "git status\n  -sb" }),
                        thought_signature: None,
                    })],
                    usage: None,
                    finish_reason: Some("STOP".to_owned()),
                },
            ),
        ];
        let refs: Vec<&SessionEntry> = entries.iter().collect();
        let summary = synthesize_lossless_compaction_summary(&refs, &EntryId::from("ent-2"), None);

        assert!(!summary.contains("omitted"));
        assert!(summary.contains("- [meta] workspace=/work/small model=gemini-4-neon"));
        assert!(summary.contains("- [user] check git status"));
        assert!(summary.contains("- [assistant] invoked tools: Bash(`git status -sb`)"));
    }

    #[test]
    fn synthesize_summary_425_entries_preserves_prior_compaction_head_and_newest_entries() {
        let mut entries = Vec::with_capacity(430);
        entries.push(make_entry(
            "ent-meta",
            EntryKind::SessionMeta(SessionMeta {
                session_id: SessionId::from("sess-425"),
                project_key: "epsilon".to_owned(),
                workspace_path: "/work/epsilon".to_owned(),
                title: None,
                model: ModelConfig::new("gemini-4-neon"),
                created_at_ms: 1_000,
                head_id: None,
                swarm_id: None,
                agent_name: None,
                is_reflector: false,
                direnv_mode: None,
            }),
        ));
        // A large prior compaction summary (~2,400 bytes) that previously exceeded `head_budget`
        // (1,500+ bytes) and got silently dropped from the head.
        entries.push(make_entry(
            "ent-prior-comp",
            EntryKind::Compaction {
                summary: format!(
                    "PRIOR_COMPACTION_ANCHOR_KEEP_ME {}",
                    "historical context token ".repeat(100)
                ),
                replaces_through_id: EntryId::from("ent-old"),
            },
        ));

        for idx in 0..423usize {
            let kind = if idx % 2 == 0 {
                EntryKind::AssistantTurn {
                    parts: vec![AssistantPart::ToolCall(ToolCall {
                        id: format!("c-{idx:04}"),
                        tool: CoreTool::Bash,
                        arguments: json!({
                            "command": format!("cargo nextest run step_{idx:04}")
                        }),
                        thought_signature: None,
                    })],
                    usage: None,
                    finish_reason: Some("STOP".to_owned()),
                }
            } else {
                EntryKind::ToolResult(ToolResult {
                    call_id: format!("c-{:04}", idx - 1),
                    tool: CoreTool::Bash,
                    output: format!("result_marker_for_entry_{idx:04}: ok"),
                    is_error: false,
                    skipped: false,
                    exit_code: Some(0),
                    spilled_log_path: None,
                    task_id: None,
                    image: None,
                })
            };
            entries.push(make_entry(&format!("ent-{idx:04}"), kind));
        }
        assert_eq!(entries.len(), 425);

        let refs: Vec<&SessionEntry> = entries.iter().collect();
        let last_id = entries.last().unwrap().id.clone();
        let summary = synthesize_lossless_compaction_summary(&refs, &last_id, None);

        assert!(
            summary.len() <= MAX_LOSSLESS_COMPACTION_SUMMARY_BYTES,
            "summary exceeded budget: {} > {}",
            summary.len(),
            MAX_LOSSLESS_COMPACTION_SUMMARY_BYTES
        );
        let meta_pos = summary
            .find("- [meta] workspace=/work/epsilon model=gemini-4-neon")
            .expect("SessionMeta must survive in head");
        let prior_pos = summary
            .find("- [prior-compaction] PRIOR_COMPACTION_ANCHOR_KEEP_ME")
            .expect("prior-compaction must fit and survive in head");
        let omit_pos = summary
            .find("- [omitted ")
            .expect("middle omission marker must appear");

        // The newest entries right before `replaces_through_id` MUST be preserved!
        let recent_410_pos = summary
            .find("step_0410")
            .expect("recent step_0410 must be preserved in newest-first tail");
        let newest_cmd_pos = summary
            .find("step_0422")
            .expect("newest command entry_0422 must be preserved");
        let newest_res_pos = summary
            .find("result_marker_for_entry_0421: ok")
            .expect("newest tool result entry_0421 must be preserved");

        assert!(meta_pos < prior_pos);
        assert!(prior_pos < omit_pos);
        assert!(omit_pos < recent_410_pos);
        assert!(recent_410_pos < newest_res_pos);
        assert!(newest_res_pos < newest_cmd_pos);
    }

    #[tokio::test]
    async fn pre_write_verify_rejects_orphaned_tool_result_without_modifying_session_jsonl() {
        let dir = tempfile::tempdir().expect("tempdir");
        let session_path = dir.path().join("session.jsonl");
        let session_path_str = session_path.to_str().expect("utf8 path");
        let fs = crate::os_seams::OsWorkspaceFs::new();

        let mut tree = SessionTree::new();
        let seed_entries = vec![
            SessionEntry {
                id: EntryId::from("ent-0"),
                parent_id: None,
                ts_ms: 1_000,
                kind: EntryKind::SessionMeta(SessionMeta {
                    session_id: SessionId::from("sess-prewrite"),
                    project_key: "epsilon".to_owned(),
                    workspace_path: "/work/epsilon".to_owned(),
                    title: None,
                    model: ModelConfig::new("gemini-4-neon"),
                    created_at_ms: 1_000,
                    head_id: None,
                    swarm_id: None,
                    agent_name: None,
                    is_reflector: false,
                    direnv_mode: None,
                }),
                idempotency_key: None,
            },
            SessionEntry {
                id: EntryId::from("ent-1"),
                parent_id: Some(EntryId::from("ent-0")),
                ts_ms: 1_001,
                kind: EntryKind::UserMessage {
                    text: "run cargo check".to_owned(),
                    mode: PromptMode::default(),

                    from: None,
                    delegated_by: None,
                },
                idempotency_key: None,
            },
            SessionEntry {
                id: EntryId::from("ent-2"),
                parent_id: Some(EntryId::from("ent-1")),
                ts_ms: 1_002,
                kind: EntryKind::AssistantTurn {
                    parts: vec![AssistantPart::ToolCall(ToolCall {
                        id: "call-orphan-1".to_owned(),
                        tool: CoreTool::Bash,
                        arguments: json!({ "command": "cargo check" }),
                        thought_signature: None,
                    })],
                    usage: None,
                    finish_reason: Some("STOP".to_owned()),
                },
                idempotency_key: None,
            },
            SessionEntry {
                id: EntryId::from("ent-3"),
                parent_id: Some(EntryId::from("ent-2")),
                ts_ms: 1_003,
                kind: EntryKind::ToolResult(ToolResult {
                    call_id: "call-orphan-1".to_owned(),
                    tool: CoreTool::Bash,
                    output: "Finished dev profile".to_owned(),
                    is_error: false,
                    skipped: false,
                    exit_code: Some(0),
                    spilled_log_path: None,
                    task_id: None,
                    image: None,
                }),
                idempotency_key: None,
            },
            SessionEntry {
                id: EntryId::from("ent-4"),
                parent_id: Some(EntryId::from("ent-3")),
                ts_ms: 1_004,
                kind: EntryKind::AssistantTurn {
                    parts: vec![AssistantPart::Text {
                        text: "check passed".to_owned(),
                        thought_signature: None,
                    }],
                    usage: None,
                    finish_reason: Some("STOP".to_owned()),
                },
                idempotency_key: None,
            },
        ];

        for e in seed_entries {
            tree.append(e.clone()).expect("append seed entry");
            let line = serde_json::to_string(&e).expect("serialize seed entry");
            fs.append_line(session_path_str, &line)
                .await
                .expect("write seed line");
        }

        let before_bytes = std::fs::read(&session_path).expect("read session.jsonl before");

        // Replacing through ent-2 compacts away AssistantTurn(ToolCall("call-orphan-1")) while
        // leaving ent-3 ToolResult("call-orphan-1") orphaned in the projected context!
        let bad_compaction = SessionEntry {
            id: EntryId::from("ent-bad-compact"),
            parent_id: Some(EntryId::from("ent-4")),
            ts_ms: 1_005,
            kind: EntryKind::Compaction {
                summary: "bad cut splitting tool call from tool result".to_owned(),
                replaces_through_id: EntryId::from("ent-2"),
            },
            idempotency_key: None,
        };

        let err = persist_verified_compaction_entry(&fs, session_path_str, &tree, &bad_compaction)
            .await
            .expect_err("must reject compaction that orphans ToolResult BEFORE writing to disk");
        assert!(
            matches!(err, CoreError::InvalidState(ref msg) if msg.contains("orphaned ToolResult")),
            "unexpected error: {err:?}"
        );

        let after_bytes = std::fs::read(&session_path).expect("read session.jsonl after");
        assert_eq!(
            before_bytes, after_bytes,
            "session.jsonl on disk MUST be 100% unmodified when pre-write verification fails"
        );

        // Sanity: a safe compaction replacing through ent-3 (after the ToolResult) succeeds and
        // persists exactly one valid Compaction line.
        let good_compaction = SessionEntry {
            id: EntryId::from("ent-good-compact"),
            parent_id: Some(EntryId::from("ent-4")),
            ts_ms: 1_006,
            kind: EntryKind::Compaction {
                summary: "safe cut through ToolResult".to_owned(),
                replaces_through_id: EntryId::from("ent-3"),
            },
            idempotency_key: None,
        };
        persist_verified_compaction_entry(&fs, session_path_str, &tree, &good_compaction)
            .await
            .expect("safe compaction must succeed");

        let reloaded = SessionTree::from_jsonl(
            &std::fs::read_to_string(&session_path).expect("read updated session.jsonl"),
        )
        .expect("reloaded session.jsonl must parse cleanly");
        assert_eq!(reloaded.len(), 6);
        assert!(!has_orphaned_tool_result(
            &reloaded.project_context().expect("project reloaded")
        ));
    }
}
