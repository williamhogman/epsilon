use super::*;
use crate::commands::board_routing::{ExplicitResponseKind, WakeStatus};

// An intermediary appends the answer before the question. Wall time is
// deliberately skewed. Both entries have the same implicit thread root.
fn reversed_pair() -> [BoardEntry; 2] {
    serde_json::from_value(json!([
        {
            "seq": 1, "swarm_id": "build", "from": "worker", "body": "I decline",
            "ts_ms": 10, "op_id": "answer", "origin_peer": "b", "lamport_ts": 3,
            "reply_to": "question"
        },
        {
            "seq": 2, "swarm_id": "build", "from": "lead", "body": "@worker please check",
            "ts_ms": 20, "op_id": "question", "origin_peer": "a", "lamport_ts": 2,
            "mentions": ["worker"]
        }
    ]))
    .unwrap()
}

#[test]
fn exact_reordered_reply_is_visible_in_text_and_json_and_clears_pending() {
    let mut entries = reversed_pair();
    for _ in 0..2 {
        let reports = select_board_routing_reports(&entries, None, Some(2), false, None).unwrap();
        let report = &reports[0];
        assert_eq!(
            report.delivery.wake_status,
            WakeStatus::NotRecordedInBoardLog
        );
        assert!(report.delivery.unconfirmed.is_empty());
        assert!(format_board_routing_report(report).contains("@worker (#1 reply_to)"));
        assert_eq!(
            serde_json::to_value(report).unwrap()["delivery"]["explicit_responses"],
            json!([{"member":"worker","seq":1,"kind":"reply_to"}])
        );
        assert!(
            select_board_routing_reports(&entries, None, None, true, Some(1))
                .unwrap()
                .is_empty()
        );
        entries.reverse();
    }
}

#[test]
fn earlier_local_rows_require_distinct_exact_operations_and_strictly_advancing_clocks() {
    for (index, key, value) in [
        (0, "lamport_ts", json!(null)),
        (1, "lamport_ts", json!(null)),
        (0, "lamport_ts", json!(1)),
        (0, "lamport_ts", json!(2)),
        (1, "lamport_ts", json!(0)),
        (0, "op_id", json!(null)),
        (0, "op_id", json!("question")),
        (0, "op_id", json!("")),
        (1, "op_id", json!(null)),
        (0, "swarm_id", json!("docs")),
        (0, "reply_to", json!("sibling")),
        (0, "reply_to", json!(null)),
        (0, "resolves_op_id", json!("sibling")),
        (0, "from", json!("swarm:docs/worker")),
        (0, "kind", json!("card_response")),
        (1, "kind", json!("card")),
        (1, "kind", json!("decision_request")),
    ] {
        let mut pair = serde_json::to_value(reversed_pair()).unwrap();
        for row in pair.as_array_mut().unwrap() {
            row["thread_id"] = json!("shared");
        }
        pair[index][key] = value;
        let entries: Vec<BoardEntry> = serde_json::from_value(pair.clone()).unwrap();
        let report = analyze_board_entry_routing_report(&entries, 1);
        assert_eq!(report.delivery.unconfirmed, ["worker"], "{pair}");
        assert!(report.delivery.explicit_responses.is_empty(), "{pair}");
        assert!(report.delivery.later_unlinked_posts.is_empty(), "{pair}");
    }
    for duplicate in reversed_pair() {
        let mut rows = reversed_pair().to_vec();
        rows.push(BoardEntry {
            seq: 3,
            from: "lead".into(),
            ..duplicate
        });
        assert_eq!(
            analyze_board_entry_routing_report(&rows, 1)
                .delivery
                .unconfirmed,
            ["worker"]
        );
    }
}

#[test]
fn exact_resolve_keeps_priority_over_reply_and_unlinked_activity_stays_local() {
    let [mut resolve, mut target] = reversed_pair();
    let mut reply = resolve.clone();
    reply.seq = 3;
    reply.op_id = Some("later".into());
    resolve.resolves_op_id = resolve.reply_to.take();
    resolve.resolution = Some(serde_json::from_value(json!({"status":"rejected"})).unwrap());
    target.mentions.push("peer".into());
    let update = BoardEntry {
        seq: 4,
        from: "peer".into(),
        reply_to: None,
        op_id: Some("update".into()),
        ..reply.clone()
    };
    let entries = [resolve, target, reply, update];
    let reports = select_board_routing_reports(&entries, None, None, true, Some(1)).unwrap();
    let status = &reports[0].delivery;
    assert_eq!(
        status.explicit_responses[0].kind,
        ExplicitResponseKind::Resolves
    );
    assert_eq!(status.explicit_responses[0].seq, 1);
    assert_eq!(status.unconfirmed, ["peer"]);
    assert_eq!(status.later_unlinked_posts[0].seq, 4);
}

#[test]
fn reordered_broadcast_distinguishes_same_named_foreign_recipient_and_sender() {
    let [mut reply, mut target] = reversed_pair();
    target.mentions.push("all".into());
    target.from = "swarm:source/worker".into();
    reply.from = "swarm:docs/worker".into();
    let status = analyze_board_entry_routing_report(&[reply.clone(), target.clone()], 1).delivery;
    assert_eq!(status.unconfirmed, ["worker"]);
    assert_eq!(
        status.broadcast_explicit_responses[0].member,
        "swarm:docs/worker"
    );
    reply.from.clone_from(&target.from);
    let status = analyze_board_entry_routing_report(&[reply.clone(), target.clone()], 1).delivery;
    assert!(status.broadcast_explicit_responses.is_empty());
    reply.from = "worker".into();
    let status = analyze_board_entry_routing_report(&[reply, target], 1).delivery;
    assert!(status.unconfirmed.is_empty());
    assert_eq!(
        status.broadcast_explicit_responses,
        status.explicit_responses
    );
}

#[test]
fn filtered_board_uses_earlier_rows_as_context_only() {
    let entries = reversed_pair();
    let initial = &entries[1..];
    for thread in [false, true] {
        for seq in [None, Some(2)] {
            let (cursor, targets) = routing_history_request(initial, seq, 1, thread)
                .unwrap()
                .unwrap();
            assert_eq!(cursor, 0);
            assert_eq!(targets, BTreeSet::from([2]));
            check_routing_history(initial, &entries, cursor).unwrap();
            let out =
                select_board_routing_reports(&entries, Some(&targets), seq, false, None).unwrap();
            assert_eq!(out.len(), 1);
            assert_eq!(out[0].seq, 2);
            assert!(out[0].delivery.unconfirmed.is_empty());
        }
    }
    assert!(
        routing_history_request(&entries, None, 0, false)
            .unwrap()
            .is_none()
    );
    assert!(
        routing_history_request(&[], None, 1, true)
            .unwrap()
            .is_none()
    );
    assert!(routing_history_request(initial, Some(3), 2, false).is_err());
    let [mut reply, mut target] = entries;
    target.lamport_ts = None;
    reply.lamport_ts = None;
    reply.seq = 3;
    let legacy = [target, reply];
    assert!(
        routing_history_request(&legacy, Some(2), 1, false)
            .unwrap()
            .is_none()
    );
    assert_eq!(
        routing_history_request(&legacy, Some(2), 1, true)
            .unwrap()
            .unwrap()
            .0,
        1
    );
    assert!(
        analyze_board_entry_routing_report(&legacy, 0)
            .delivery
            .unconfirmed
            .is_empty()
    );
}

#[test]
fn second_read_cannot_replace_the_target_or_drop_a_later_response() {
    let [mut reply, target] = reversed_pair();
    reply.seq = 3;
    let initial = [target, reply];
    let mut changed = initial.clone();
    changed[0].op_id = Some("replacement".into());
    assert!(check_routing_history(&initial, &changed, 0).is_err());
    assert!(check_routing_history(&initial, &initial[..1], 0).is_err());
    assert!(check_routing_history(&initial, &initial[1..], 0).is_err());
}

#[test]
fn routing_rejects_mixed_boards_and_inconsistent_history() {
    let board = SwarmId::from("build");
    let rows = reversed_pair();
    let valid = json!({"swarm_id":"build", "last_seq":2, "entries":rows});
    assert_eq!(routing_entries(valid.clone(), &board).unwrap().1, 2);
    for (field, invalid) in [
        ("/swarm_id", json!("docs")),
        ("/entries/0/swarm_id", json!("docs")),
        ("/last_seq", json!(1)),
    ] {
        let mut bad = valid.clone();
        *bad.pointer_mut(field).unwrap() = invalid;
        assert!(routing_entries(bad, &board).is_err());
    }
    let mut duplicates = rows.to_vec();
    duplicates.push(rows[1].clone());
    assert!(check_routing_history(&rows, &duplicates, 0).is_err());
}
