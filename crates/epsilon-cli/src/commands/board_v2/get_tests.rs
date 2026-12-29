use epsilon_proto::{RpcRequest, RpcResponse, ServerFrame};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};

use super::*;
use crate::commands::{Commands, parse_cli_from};

fn get_args(args: &[&str]) -> BoardArgs {
    let cli = parse_cli_from(args.iter().copied()).unwrap();
    let Some(Commands::Board(board)) = cli.command else {
        panic!("expected board command");
    };
    board
}

fn reply() -> Value {
    let requested = json!({
        "swarm_id": "sw-synth", "seq": 9, "from": "lead", "delegated_by": "user",
        "mentions": ["worker"], "body": "Evidence for @worker\nsecond line\n", "ts_ms": 100,
        "op_id": "op-9", "origin_peer": "node-a", "lamport_ts": 12,
        "thread_id": "review", "reply_to": "op-7", "kind": "handoff",
        "payload": {"type": "handoff", "artifacts": ["report.txt"]},
        "future_field": "keep"
    });
    let later = json!({
        "swarm_id": "sw-synth", "seq": 10, "from": "worker", "ts_ms": 110,
        "body": "Newer post", "op_id": "op-10", "resolves_op_id": "op-9",
        "resolution": {"status": "approved", "resolver_op_id": "op-10"}
    });
    let mut resolved = requested.clone();
    resolved["is_resolved"] = json!(true);
    resolved["effective_resolution"] = later["resolution"].clone();
    json!({
        "swarm_id": "sw-synth", "last_seq": 10, "entries": [resolved, later],
        "messages": [requested, later],
    })
}

fn select(value: &Value, seq: u64, json_out: bool) -> CliResult<BoardGetOutput> {
    board_get_output(
        value,
        &SwarmId::from("sw-synth"),
        NonZeroU64::new(seq).unwrap(),
        json_out,
    )
}

#[test]
fn board_get_parses_one_positive_sequence_and_board_flags() {
    let cli = parse_cli_from([
        "epsilon", "board", "get", "9", "--swarm", "sw-synth", "--json",
    ])
    .expect("board get --json");
    assert!(cli.json);
    let Some(Commands::Board(args)) = cli.command else {
        panic!("expected Board");
    };
    assert!(
        matches!(args.command, BoardCommands::Get { swarm: Some(swarm), seq }
        if swarm == "sw-synth" && seq.get() == 9)
    );
    let cli = parse_cli_from(["epsilon", "board", "get", "1"]).expect("board get");
    assert!(!cli.json);
    let Some(Commands::Board(args)) = cli.command else {
        panic!("expected Board");
    };
    assert!(matches!(args.command, BoardCommands::Get { swarm: None, seq } if seq.get() == 1));
    for suffix in ["", "0", "-1", "abc", "9 10", "9 --since 8", "9 --limit 1"] {
        let argv = ["epsilon", "board", "get"]
            .into_iter()
            .chain(suffix.split_whitespace());
        assert!(parse_cli_from(argv).is_err(), "accepted get {suffix}");
    }
}

#[test]
fn board_get_selects_earlier_entry_and_preserves_body_and_causal_fields() {
    let mut value = reply();
    for _ in 0..2 {
        let BoardGetOutput::Json(raw) = select(&value, 9, true).unwrap() else {
            panic!("expected JSON");
        };
        assert_eq!(raw, json!({"entry": reply()["entries"][0]}));
        let BoardGetOutput::Human(line) = select(&value, 9, false).unwrap() else {
            panic!("expected text");
        };
        assert!(line.starts_with("#9 [lead] [delegated by user]"));
        assert!(line.ends_with("Evidence for @worker\nsecond line\n"));
        assert!(!line.contains("Newer post"));
        for field in [
            "handoff",
            "thread:review",
            "op:op-9",
            "origin_peer:node-a",
            "lamport_ts:12",
            "reply_to:op-7",
            "resolver_op_id:op-10",
            "RESOLVED:approved",
        ] {
            assert!(line.contains(field), "missing {field}");
        }
        for key in ["entries", "messages"] {
            value[key].as_array_mut().unwrap().reverse();
        }
    }
}

#[test]
fn board_get_includes_resolution_ops_and_never_substitutes_a_neighbor() {
    let mut value = reply();
    for key in ["entries", "messages"] {
        value[key].as_array_mut().unwrap().remove(0);
    }
    let empty = json!({"swarm_id":"sw-synth", "last_seq":10, "entries":[]});
    for json_out in [false, true] {
        let missing = select(&value, 9, json_out).unwrap_err();
        assert!(missing.to_string().contains("#9 not found"));
        let missing = select(&empty, 11, json_out).unwrap_err();
        assert!(missing.to_string().contains("#11 not found"));
    }
    let BoardGetOutput::Json(raw) = select(&value, 10, true).unwrap() else {
        panic!("expected JSON");
    };
    assert_eq!(raw["entry"]["resolution"]["status"], "approved");
    let BoardGetOutput::Human(line) = select(&value, 10, false).unwrap() else {
        panic!("expected text");
    };
    assert!(line.contains("resolves_op_id:op-9"));
}

#[test]
fn board_get_rejects_duplicate_malformed_or_mismatched_results() {
    let mut duplicate = reply();
    duplicate["entries"][1]["seq"] = json!(9);
    assert!(
        select(&duplicate, 9, true)
            .unwrap_err()
            .to_string()
            .contains("duplicate board entry seq #9")
    );
    for (pointer, replacement) in [
        ("/swarm_id", json!("other")),
        ("/last_seq", json!(9)),
        ("/last_seq", json!("10")),
        ("/entries", Value::Null),
        ("/entries/1", json!({})),
        ("/entries/0/body", json!([])),
        ("/entries/0/swarm_id", json!("other")),
        ("/entries/1/seq", json!(8)),
        ("/entries/0/is_resolved", json!(false)),
        ("/entries/0/kind", json!("system_alert")),
        ("/messages", json!({})),
        ("/messages/1/body", json!("different")),
    ] {
        let mut value = reply();
        *value.pointer_mut(pointer).unwrap() = replacement;
        for json_out in [false, true] {
            let err = select(&value, 9, json_out).unwrap_err();
            assert!(err.to_string().contains("board.list"), "{pointer}: {err}");
        }
    }
}

#[tokio::test]
async fn board_get_only_calls_board_list_with_the_exact_lower_bound() {
    for json_out in [false, true] {
        let args = get_args(&["epsilon", "board", "get", "9", "--swarm", "sw-synth"]);
        let (client, server) = tokio::io::duplex(1024);
        let (reader, writer) = tokio::io::split(client);
        let rpc =
            RpcClient::connect_io(reader, writer).with_default_caller_token(Some("fixture".into()));
        let (result, ()) = tokio::join!(
            async move { run_board_v2_command(&rpc, args, json_out).await },
            async move {
                let (reader, mut writer) = tokio::io::split(server);
                let mut lines = BufReader::new(reader).lines();
                let line = lines.next_line().await.unwrap().expect("missing request");
                let request: RpcRequest = serde_json::from_str(&line).unwrap();
                assert_eq!(request.method, "board.list");
                assert_eq!(
                    request.params,
                    json!({
                        "swarm_id": "sw-synth", "since_seq": 8, "include_resolutions": true,
                        "caller_token": "fixture",
                    })
                );
                let response = ServerFrame::response(RpcResponse::ok(request.id, reply()));
                let mut wire = serde_json::to_vec(&response).unwrap();
                wire.push(b'\n');
                writer.write_all(&wire).await.unwrap();
                assert!(
                    lines.next_line().await.unwrap().is_none(),
                    "unexpected second request"
                );
            }
        );
        result.unwrap();
    }
}
