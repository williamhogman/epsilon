//! Deterministic tests for `epsilon-tui` recovery from stream stalls, retry draft clearing,
//! `session.open` wire shape deserialization, and daemon `build_snapshot_consistent` catch-up.

use epsilon_proto::{
    AssistantPart, DaemonEvent, EntryId, EntryKind, EventEnvelope, EventScope, FaultClass,
    ModelConfig, SessionEntry, SessionId, SessionMeta, SessionState,
};
use epsilon_tui::{AppState, ConnectionTarget, SessionSnapshot, WebTranscriptItem};
use serde_json::json;

fn sample_meta_entry(sid: &SessionId, head_id: Option<&EntryId>) -> SessionEntry {
    SessionEntry {
        id: EntryId::from("e-meta"),
        parent_id: None,
        ts_ms: 1_000,
        idempotency_key: None,
        kind: EntryKind::SessionMeta(SessionMeta {
            session_id: sid.clone(),
            project_key: "proj-test".to_owned(),
            workspace_path: "/tmp/ws".to_owned(),
            title: Some("Recovery test".to_owned()),
            model: ModelConfig::new("gemini-4-neon"),
            created_at_ms: 1_000,
            head_id: head_id.cloned(),
            swarm_id: None,
            agent_name: None,
            is_reflector: false,
            direnv_mode: None,
        }),
    }
}

#[test]
fn tui_daemon_snapshot_catch_up_without_top_level_meta_applies_and_clears_frozen_stream() {
    let sid = SessionId::from("sess-catchup");
    let scope = EventScope::Session(sid.clone());
    let mut app = AppState::new(ConnectionTarget::Local);

    // Put TUI into an active streaming state with frozen partial text/thought and seq=40.
    assert!(app.apply_event(EventEnvelope {
        seq: 38,
        scope: scope.clone(),
        event: DaemonEvent::TurnStarted {
            session_id: sid.clone(),
            turn_entry_id: None,
        },
    }));
    assert!(app.apply_event(EventEnvelope {
        seq: 39,
        scope: scope.clone(),
        event: DaemonEvent::ThoughtDelta {
            session_id: sid.clone(),
            delta: "frozen thought...".to_owned(),
        },
    }));
    assert!(app.apply_event(EventEnvelope {
        seq: 40,
        scope: scope.clone(),
        event: DaemonEvent::TurnTextDelta {
            session_id: sid.clone(),
            delta: "frozen partial".to_owned(),
        },
    }));
    assert_eq!(app.session_state(), SessionState::Streaming);
    assert_eq!(app.last_seq(&scope), 40);
    assert!(app.transcript().iter().any(|item| matches!(
        item,
        WebTranscriptItem::AssistantTurn(turn) if turn.streaming && turn.text == "frozen partial"
    )));

    // Exact daemon `build_snapshot_consistent` JSON shape:
    // {"found":true,"session":...,"entries":...,"active_branch_ids":...} — NO top-level "meta"!
    let final_id = EntryId::from("e-final");
    let entries = vec![
        sample_meta_entry(&sid, Some(&final_id)),
        SessionEntry {
            id: final_id.clone(),
            parent_id: Some(EntryId::from("e-meta")),
            ts_ms: 2_000,
            idempotency_key: None,
            kind: EntryKind::AssistantTurn {
                parts: vec![AssistantPart::Text {
                    text: "Recovered final answer".to_owned(),
                    thought_signature: None,
                }],
                usage: None,
                finish_reason: Some("STOP".to_owned()),
            },
        },
    ];
    let daemon_snapshot_json = json!({
        "found": true,
        "session": {
            "session_id": sid.as_str(),
            "project_key": "proj-test",
            "workspace_path": "/tmp/ws",
            "title": "Recovery test",
            "model": ModelConfig::new("gemini-4-neon"),
            "state": "idle",
            "head_id": final_id.as_str(),
            "created_at_ms": 1_000
        },
        "entries": entries,
        "active_branch_ids": ["e-meta", final_id.as_str()]
    });

    assert!(
        app.apply_event(EventEnvelope {
            seq: 55,
            scope: scope.clone(),
            event: DaemonEvent::SnapshotCatchUp {
                scope: scope.clone(),
                latest_seq: 55,
                snapshot: daemon_snapshot_json,
            },
        }),
        "daemon SnapshotCatchUp JSON without top-level meta must apply cleanly"
    );

    assert_eq!(app.session_state(), SessionState::Idle);
    assert_eq!(app.last_seq(&scope), 55);
    assert!(
        !app.transcript()
            .iter()
            .any(|item| matches!(item, WebTranscriptItem::AssistantTurn(turn) if turn.streaming)),
        "frozen streaming spinner/turn must be cleared after catch-up"
    );
    assert!(
        app.transcript().iter().any(|item| matches!(
            item,
            WebTranscriptItem::AssistantTurn(turn)
                if !turn.streaming && turn.text == "Recovered final answer"
        )),
        "transcript must reflect recovered committed turn"
    );
    assert!(
        !app.transcript().iter().any(|item| matches!(
            item,
            WebTranscriptItem::AssistantTurn(turn) if turn.text.contains("frozen partial")
        )),
        "frozen partial text must not linger after catch-up"
    );
}

#[test]
fn tui_session_open_wire_json_deserializes_latest_seq_and_session_state() {
    let sid = SessionId::from("sess-open-wire");
    let open_json = json!({
        "session": {
            "session_id": sid.as_str(),
            "project_key": "proj-open",
            "workspace_path": "/tmp/open-ws",
            "title": "Opened session",
            "model": ModelConfig::new("gpt-5"),
            "state": "waiting",
            "head_id": "e-1",
            "created_at_ms": 1_234
        },
        "entries": [sample_meta_entry(&sid, Some(&EntryId::from("e-1")))],
        "latest_seq": 88
    });

    let snap: SessionSnapshot =
        serde_json::from_value(open_json).expect("session.open payload must deserialize");
    assert_eq!(snap.meta.session_id, sid);
    assert_eq!(snap.meta.model.model, "gpt-5");
    assert_eq!(snap.state, SessionState::Waiting);
    assert_eq!(snap.last_seq, 88);
    assert_eq!(snap.meta.head_id, Some(EntryId::from("e-1")));

    // Verify `found: false` fails closed.
    let missing_json = json!({
        "found": false,
        "entries": []
    });
    assert!(
        serde_json::from_value::<SessionSnapshot>(missing_json).is_err(),
        "found=false snapshot must fail closed"
    );
}

#[test]
fn tui_turn_retry_scheduled_clears_partial_draft_before_attempt_two() {
    let sid = SessionId::from("sess-retry");
    let scope = EventScope::Session(sid.clone());
    let mut app = AppState::new(ConnectionTarget::Local);

    assert!(app.apply_event(EventEnvelope {
        seq: 1,
        scope: scope.clone(),
        event: DaemonEvent::TurnStarted {
            session_id: sid.clone(),
            turn_entry_id: None,
        },
    }));
    assert!(app.apply_event(EventEnvelope {
        seq: 2,
        scope: scope.clone(),
        event: DaemonEvent::ThoughtDelta {
            session_id: sid.clone(),
            delta: "attempt-1 thought".to_owned(),
        },
    }));
    assert!(app.apply_event(EventEnvelope {
        seq: 3,
        scope: scope.clone(),
        event: DaemonEvent::TurnTextDelta {
            session_id: sid.clone(),
            delta: "Attempt 1 stale prefix ".to_owned(),
        },
    }));

    // Stall retry fires with `clear_partial_draft: true`.
    assert!(app.apply_event(EventEnvelope {
        seq: 4,
        scope: scope.clone(),
        event: DaemonEvent::TurnRetryScheduled {
            session_id: sid.clone(),
            fault_class: FaultClass::ProviderStreamStalled,
            attempt: 1,
            backoff_ms: 500,
            clear_partial_draft: true,
        },
    }));

    // Attempt 2 streams clean replacement text.
    assert!(app.apply_event(EventEnvelope {
        seq: 5,
        scope: scope.clone(),
        event: DaemonEvent::TurnTextDelta {
            session_id: sid.clone(),
            delta: "Attempt 2 clean answer".to_owned(),
        },
    }));

    let active_turns: Vec<_> = app
        .transcript()
        .iter()
        .filter_map(|item| match item {
            WebTranscriptItem::AssistantTurn(turn) => Some(turn),
            _ => None,
        })
        .collect();
    assert_eq!(active_turns.len(), 1);
    assert_eq!(
        active_turns[0].text, "Attempt 2 clean answer",
        "attempt-2 text must NOT concatenate onto attempt-1 partial draft"
    );
    assert!(
        active_turns[0].thought.is_none(),
        "attempt-1 partial thought must be cleared on retry"
    );
}
