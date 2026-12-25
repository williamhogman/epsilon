//! Lossless session-tree compaction selection, summary synthesis, and between-turn auto-compaction
//! (`ADR 0004`).

use std::sync::{Arc, Weak};

use async_trait::async_trait;
#[cfg(test)]
pub(super) use epsilon_core::select_lossless_compaction_replaces_idx;
use epsilon_core::{AgentLoop, CoreError, CoreResult, TokenBudgetHook, plan_lossless_compaction};
#[cfg(test)]
use epsilon_core::{
    MAX_LOSSLESS_COMPACTION_SUMMARY_BYTES, SessionTree, WorkspaceFs,
    synthesize_lossless_compaction_summary,
};
pub(super) use epsilon_core::{has_orphaned_tool_result, persist_verified_compaction_entry};
#[cfg(test)]
use epsilon_proto::{AssistantPart, CoreTool, ToolCall};
use epsilon_proto::{DaemonEvent, EntryId, EntryKind, SessionEntry, SessionId, TokenUsage};

use super::{DaemonState, SessionRecord};

/// Model-backed compaction records the last cumulative usage once through this hook, even
/// on a stream error or cancellation. A Compaction node carries no AssistantTurn usage.
struct CompactionUsageHook {
    state: Weak<DaemonState>,
    session_id: SessionId,
    budget: Option<Arc<dyn TokenBudgetHook>>,
}

#[async_trait]
impl TokenBudgetHook for CompactionUsageHook {
    async fn check_budget(&self) -> CoreResult<()> {
        if let Some(budget) = &self.budget {
            budget.check_budget().await?;
        }
        Ok(())
    }

    async fn record_usage(&self, usage: TokenUsage) -> CoreResult<()> {
        // Normalize per attempt before accumulation. Keep the observation even if budget
        // persistence fails, and forward the original sample to the existing budget hook.
        if let Some(state) = self.state.upgrade() {
            let mut observed = usage;
            observed.total_tokens = usage
                .total_tokens
                .max(usage.prompt_tokens.saturating_add(usage.output_tokens));
            state.record_session_unpersisted_usage(&self.session_id, observed);
        }
        if let Some(budget) = &self.budget {
            budget.record_usage(usage).await?;
        }
        Ok(())
    }
}

impl DaemonState {
    pub(super) async fn compact_with_model(
        self: &Arc<Self>,
        agent: &mut AgentLoop,
        focus: Option<&str>,
    ) -> CoreResult<SessionEntry> {
        // Ordinary turns account via their transcript and TurnRunSummary. Restore their
        // hook even if the compaction future is dropped before returning.
        struct RestoreBudget<'a> {
            agent: &'a mut AgentLoop,
            budget: Option<Arc<dyn TokenBudgetHook>>,
        }
        impl Drop for RestoreBudget<'_> {
            fn drop(&mut self) {
                self.agent.set_token_budget_hook(self.budget.take());
            }
        }

        self.ensure_session_unpersisted_usage_baseline(agent.session_id(), agent.tree());
        let budget = agent.token_budget_hook();
        agent.set_token_budget_hook(Some(Arc::new(CompactionUsageHook {
            state: Arc::downgrade(self),
            session_id: agent.session_id().clone(),
            budget: budget.clone(),
        })));
        let guard = RestoreBudget { agent, budget };
        guard.agent.compact(focus).await
    }

    pub(super) async fn append_lossless_compaction(
        self: &Arc<Self>,
        record: &Arc<SessionRecord>,
        agent: &mut AgentLoop,
        explicit_summary: Option<&str>,
        keep_recent: usize,
        focus: Option<&str>,
        auto_mode: bool,
    ) -> CoreResult<Option<SessionEntry>> {
        let Some(plan) = plan_lossless_compaction(
            agent.tree(),
            explicit_summary,
            keep_recent,
            focus,
            auto_mode,
        )?
        else {
            return Ok(None);
        };

        let entry = SessionEntry {
            id: EntryId::from(self.rng.next_id("ent")),
            parent_id: agent.tree().head_id().cloned(),
            ts_ms: self.clock.now_ms(),
            kind: EntryKind::Compaction {
                summary: plan.summary,
                replaces_through_id: plan.replaces_through_id,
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

pub(super) fn last_assistant_prompt_tokens(agent: &AgentLoop) -> Option<u64> {
    epsilon_core::last_assistant_prompt_tokens(agent.tree())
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
