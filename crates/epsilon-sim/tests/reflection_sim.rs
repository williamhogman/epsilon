//! Deterministic simulation tests for `[D79]` / `[D82]` zero-token telemetry extraction,
//! anomaly gating, causal provenance `no_recurse_inherited`, and `TelemetryStatus` summary.

use std::collections::BTreeMap;

use epsilon_core::{
    CausalProvenanceRegistry, DEFAULT_ANOMALY_TOOL_ERROR_THRESHOLD,
    MAX_TRACKED_PROVENANCE_SESSIONS, extract_session_metrics_with_context, should_reflect,
    summarize_telemetry_status,
};
use epsilon_proto::{
    AssistantPart, CausalProvenance, CoreTool, EntryId, EntryKind, ModelConfig, ProjectSlug,
    PromptMode, ReflectionPolicy, SessionEntry, SessionId, SessionMeta, SessionOutcome, TokenUsage,
    ToolCall, ToolResult,
};
use serde_json::json;

fn make_meta(id: &str, is_reflector: bool) -> SessionMeta {
    SessionMeta {
        session_id: SessionId::from(id),
        project_key: "proj".to_owned(),
        workspace_path: "/sim/repo".to_owned(),
        title: None,
        model: ModelConfig::new("gemini-3.1-pro"),
        created_at_ms: 1_000,
        head_id: None,
        swarm_id: None,
        agent_name: Some("worker".to_owned()),
        is_reflector,
        direnv_mode: None,
    }
}

fn make_entry(id: &str, parent: Option<&str>, ts_ms: u64, kind: EntryKind) -> SessionEntry {
    SessionEntry {
        id: EntryId::from(id),
        parent_id: parent.map(EntryId::from),
        ts_ms,
        kind,
        idempotency_key: None,
    }
}

#[test]
fn sim_deterministic_metrics_extraction_and_status_summary_replay_byte_identically() {
    let run = || {
        let meta = make_meta("sess-sim-1", false);
        let entries = vec![
            make_entry(
                "e1",
                None,
                1_000,
                EntryKind::UserMessage {
                    text: "run tests".to_owned(),
                    mode: PromptMode::Normal,
                    from: None,
                    delegated_by: None,
                },
            ),
            make_entry(
                "e2",
                Some("e1"),
                1_100,
                EntryKind::AssistantTurn {
                    parts: vec![
                        AssistantPart::ToolCall(ToolCall {
                            id: "c1".to_owned(),
                            tool: CoreTool::Bash,
                            arguments: json!({"command": "cargo test"}),
                            thought_signature: None,
                        }),
                        AssistantPart::ToolCall(ToolCall {
                            id: "c2".to_owned(),
                            tool: CoreTool::Bash,
                            arguments: json!({"command": "sleep 1 && cargo test"}),
                            thought_signature: None,
                        }),
                        AssistantPart::ToolCall(ToolCall {
                            id: "c3".to_owned(),
                            tool: CoreTool::Bash,
                            arguments: json!({"command": "cargo  test"}),
                            thought_signature: None,
                        }),
                    ],
                    usage: Some(TokenUsage {
                        prompt_tokens: 2_000,
                        cached_tokens: 1_500,
                        thought_tokens: 0,
                        output_tokens: 300,
                        total_tokens: 2_300,
                    }),
                    finish_reason: Some("STOP".to_owned()),
                },
            ),
            make_entry(
                "e3",
                Some("e2"),
                1_200,
                EntryKind::ToolResult(ToolResult {
                    call_id: "c1".to_owned(),
                    tool: CoreTool::Bash,
                    output: "failed".to_owned(),
                    is_error: true,
                    skipped: false,
                    exit_code: Some(1),
                    spilled_log_path: None,
                    task_id: None,
                    image: None,
                }),
            ),
            make_entry(
                "e4",
                Some("e3"),
                1_300,
                EntryKind::ToolResult(ToolResult {
                    call_id: "c3".to_owned(),
                    tool: CoreTool::Bash,
                    output: "failed".to_owned(),
                    is_error: true,
                    skipped: false,
                    exit_code: Some(1),
                    spilled_log_path: None,
                    task_id: None,
                    image: None,
                }),
            ),
        ];

        let m = extract_session_metrics_with_context(
            &meta,
            &entries,
            Some(ProjectSlug::from("sim-proj")),
            Some(SessionOutcome::Completed),
            2_000,
            1_000,
        );
        let mut policies = BTreeMap::new();
        policies.insert("sim-proj".to_owned(), ReflectionPolicy::OnAnomaly);
        let status = summarize_telemetry_status(std::slice::from_ref(&m), policies, true, 0);
        (
            serde_json::to_string(&m).unwrap(),
            serde_json::to_string(&status).unwrap(),
        )
    };

    assert_eq!(run(), run(), "deterministic replay must be byte-identical");
}

#[test]
fn sim_provenance_no_recurse_and_bounded_eviction_invariants() {
    let mut reg = CausalProvenanceRegistry::default();
    let root_sid = SessionId::from("sess-root");
    reg.register(root_sid.clone(), CausalProvenance::default());
    let refl_sid = SessionId::from("sess-refl");
    let prov = reg.register_child_from_parent(&root_sid, refl_sid.clone(), "self_reflect", true);
    assert!(prov.no_recurse_inherited);

    let mut anomalous = extract_session_metrics_with_context(
        &make_meta("sess-refl", true),
        &[],
        Some(ProjectSlug::from("sim-proj")),
        Some(SessionOutcome::Error),
        2_000,
        500,
    );
    anomalous.tool_errors = DEFAULT_ANOMALY_TOOL_ERROR_THRESHOLD + 5;
    let dec = should_reflect(&anomalous, ReflectionPolicy::Always, Some(&prov));
    assert!(!dec.should_reflect, "no_recurse_inherited must fail closed");

    for i in 0..(MAX_TRACKED_PROVENANCE_SESSIONS + 25) {
        let sid = SessionId::from(format!("sess-term-{i}"));
        reg.register_child_from_parent(&root_sid, sid.clone(), "w", false);
        reg.mark_session_terminal(&sid);
    }
    assert!(reg.active_sessions.contains_key(&root_sid));
    assert_eq!(
        reg.archived_terminal_sessions.len(),
        MAX_TRACKED_PROVENANCE_SESSIONS
    );
}
