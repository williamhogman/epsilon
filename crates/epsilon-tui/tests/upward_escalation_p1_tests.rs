use std::collections::BTreeMap;

use crossterm::event::{KeyCode, KeyEvent, KeyModifiers};
use epsilon_proto::{InboxProjectionItem, InboxProjectionSnapshot, InboxTier, ProjectSlug};
use epsilon_tui::{ActiveView, AppState, ConnectionTarget, render};
use ratatui::Terminal;
use ratatui::backend::TestBackend;

fn render_to_string(state: &AppState, width: u16, height: u16) -> String {
    let backend = TestBackend::new(width, height);
    let mut terminal = Terminal::new(backend).expect("terminal");
    terminal.draw(|f| render(f, state)).expect("draw");
    let buf = terminal.backend().buffer();
    let mut out = String::new();
    for y in 0..buf.area.height {
        for x in 0..buf.area.width {
            out.push_str(buf[(x, y)].symbol());
        }
        out.push('\n');
    }
    out
}

#[test]
fn tui_inbox_renders_advisory_answer_delivery_quiet_handoff_and_fails_closed_on_unknown_project_discuss()
 {
    let mut state = AppState::new(ConnectionTarget::Local);

    let mut q_meta = BTreeMap::new();
    q_meta.insert("cos_triage_by".to_owned(), "cos.atlas".to_owned());
    q_meta.insert(
        "cos_triage_recommendation".to_owned(),
        "Double-check schema migration.".to_owned(),
    );
    q_meta.insert("answer_delivery_status".to_owned(), "recorded".to_owned());

    let mut h_meta = BTreeMap::new();
    h_meta.insert("quiet_handoff".to_owned(), "true".to_owned());
    h_meta.insert("answer_delivery_status".to_owned(), "resumed".to_owned());
    h_meta.insert(
        "answer_resumed_targets".to_owned(),
        "coordinator".to_owned(),
    );

    let snap = InboxProjectionSnapshot::from_items(
        vec![
            InboxProjectionItem {
                id: "card-unknown".to_owned(),
                card_id: Some("card-unknown".to_owned()),
                tier: InboxTier::Questions,
                card_kind: Some("question".to_owned()),
                project_slug: Some(ProjectSlug::from("unloaded-private")),
                title: "Confirm deployment".to_owned(),
                summary: "Ready to deploy?".to_owned(),
                from: Some("maker-1".to_owned()),
                status: "responded".to_owned(),
                created_at_ms: 100,
                updated_at_ms: 100,
                metadata: q_meta,
                ..InboxProjectionItem::default()
            },
            InboxProjectionItem {
                id: "card-handoff".to_owned(),
                card_id: Some("card-handoff".to_owned()),
                tier: InboxTier::AlertsAndUpdates,
                card_kind: Some("handoff".to_owned()),
                title: "Build finished".to_owned(),
                summary: "All tests green".to_owned(),
                from: Some("maker-2".to_owned()),
                status: "open".to_owned(),
                created_at_ms: 200,
                updated_at_ms: 200,
                metadata: h_meta,
                ..InboxProjectionItem::default()
            },
        ],
        300,
        1,
        None,
    );

    state.apply_inbox_projection(snap, vec![], vec![], 2);
    state.active_view = ActiveView::InboxOverlay;
    let frame = render_to_string(&state, 120, 30);

    assert!(
        frame.contains("Advisory · cos.atlas recommends: Double-check schema migration."),
        "frame:\n{frame}"
    );
    assert!(
        frame.contains("[answer: recorded (target not resumed)]"),
        "frame:\n{frame}"
    );
    assert!(frame.contains("[quiet handoff]"), "frame:\n{frame}");
    assert!(
        frame.contains("[answer: resumed @coordinator]"),
        "frame:\n{frame}"
    );

    // Press `c` ("Discuss") on the unknown/unloaded project card -> MUST fail closed!
    let _ = state.handle_key(KeyEvent::new(KeyCode::Char('c'), KeyModifiers::NONE));
    assert_eq!(state.active_view, ActiveView::InboxOverlay);
    assert!(
        state
            .status_message
            .as_deref()
            .is_some_and(|m| m.contains("privacy boundary")),
        "status_message: {:?}",
        state.status_message
    );
}
