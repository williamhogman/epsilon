use epsilon_proto::{RpcRequest, RpcResponse, ServerFrame};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};

use super::*;

// Use the real client over an in-memory stream. Check the exact request on
// each call, including the absence of a retry for errors other than skew.
async fn run(
    session: Option<&str>,
    running: bool,
    json_out: bool,
    script: Vec<(Value, Result<Value, RpcError>)>,
) -> CliResult<TaskListOutput> {
    let (client, server) = tokio::io::duplex(1024);
    let (reader, writer) = tokio::io::split(client);
    let rpc = RpcClient::connect_io(reader, writer);
    let (result, ()) = tokio::join!(
        async move { task_list(&rpc, session, running, json_out).await },
        async move {
            let (reader, mut writer) = tokio::io::split(server);
            let mut lines = BufReader::new(reader).lines();
            let mut replies = script.into_iter();
            while let Some(line) = lines.next_line().await.unwrap() {
                let request: RpcRequest = serde_json::from_str(&line).unwrap();
                let (params, reply) = replies.next().expect("unexpected retry");
                assert_eq!(request.method, "task.list");
                assert_eq!(request.params, params);
                let response = match reply {
                    Ok(value) => RpcResponse::ok(request.id, value),
                    Err(err) => RpcResponse::err(request.id, err),
                };
                let mut wire = serde_json::to_vec(&ServerFrame::response(response)).unwrap();
                wire.push(b'\n');
                writer.write_all(&wire).await.unwrap();
            }
            assert!(replies.next().is_none(), "missing request");
        }
    );
    result
}

fn row(id: &str, session: &str, state: TaskState) -> Value {
    json!({
        "id": id, "session_id": session, "command": "build", "cwd": "/",
        "state": state, "started_at_ms": 0, "future_field": true,
    })
}

#[tokio::test]
async fn running_first_is_stable_and_only_changes_human_output() {
    let reply = json!({
        "tasks": [
            row("a", "one", TaskState::Exited { exit_code: 0 }),
            row("b", "two", TaskState::Running),
            row("c", "one", TaskState::Killed),
            row("d", "one", TaskState::Running),
            row("e", "two", TaskState::Failed { message: "failed".into() }),
        ],
        "extra": true,
    });
    let script = || vec![(json!({}), Ok(reply.clone()))];
    let TaskListOutput::Human(tasks) = run(None, false, false, script()).await.unwrap() else {
        panic!("expected human output");
    };
    let ids: Vec<_> = tasks.iter().map(|t| t.id.as_str()).collect();
    assert_eq!(ids, ["b", "d", "a", "c", "e"]);
    let TaskListOutput::Json(raw) = run(None, false, true, script()).await.unwrap() else {
        panic!("expected JSON");
    };
    assert_eq!(raw, reply);

    // A Daemon that ignores the filter can return the entire history.
    let ignored = vec![(json!({"running": true}), Ok(reply.clone()))];
    let TaskListOutput::Json(raw) = run(None, true, true, ignored).await.unwrap() else {
        panic!("expected JSON");
    };
    assert_eq!(
        raw,
        json!({"tasks": [reply["tasks"][1], reply["tasks"][3]], "extra": true})
    );
    let ignored = vec![(json!({"running": true}), Ok(reply))];
    let TaskListOutput::Human(tasks) = run(None, true, false, ignored).await.unwrap() else {
        panic!("expected human output");
    };
    let ids: Vec<_> = tasks.iter().map(|t| t.id.as_str()).collect();
    assert_eq!(ids, ["b", "d"]);
}

const LEGACY: &str = "invalid params: unknown field `running`, expected `session_id`";

#[tokio::test]
async fn strict_legacy_retry_preserves_session_and_filters_locally() {
    let running = row("b", "one", TaskState::Running);
    let reply = json!({"tasks": [row("a", "one", TaskState::Killed), running]});
    let script = vec![
        (
            json!({"session_id":"one","running":true}),
            Err(RpcError::new(RpcError::INVALID_PARAMS, LEGACY)),
        ),
        (json!({"session_id":"one"}), Ok(reply)),
    ];
    let TaskListOutput::Json(raw) = run(Some("one"), true, true, script).await.unwrap() else {
        panic!("expected JSON");
    };
    assert_eq!(raw, json!({"tasks": [running]}));
}

#[tokio::test]
async fn refuses_unrelated_errors_and_repeated_rejections() {
    let legacy = RpcError::new(RpcError::INVALID_PARAMS, LEGACY);
    for err in [
        RpcError::new(RpcError::INVALID_PARAMS, "bad session_id"),
        RpcError::new(RpcError::INVALID_PARAMS, format!("{LEGACY} (other)")),
        RpcError::new(epsilon_daemon::error_codes::MESH_AUTH_DENIED, LEGACY),
        legacy.clone().with_data(json!({"reason":"denied"})),
    ] {
        let script = vec![(json!({"running":true}), Err(err.clone()))];
        assert!(matches!(
            run(None, true, false, script).await,
            Err(CliError::Rpc(RpcClientError::Rpc {code, message, data}))
              if code == err.code && message == err.message && data == err.data
        ));
    }
    let script = vec![
        (json!({"running":true}), Err(legacy.clone())),
        (json!({}), Err(legacy.clone())),
    ];
    assert!(run(None, true, false, script).await.is_err());
    assert!(
        run(None, false, false, vec![(json!({}), Err(legacy))])
            .await
            .is_err()
    );
}

#[tokio::test]
async fn invalid_or_out_of_scope_rows_never_look_like_no_tasks() {
    let mut contradictory = row("a", "one", TaskState::Running);
    contradictory["finished_at_ms"] = json!(1);
    for reply in [
        Value::Null,
        json!({}),
        json!({"tasks":{}}),
        json!({"tasks":[{"state":{"state":"killed"}}]}),
        json!({"tasks":[row("a", "two", TaskState::Killed)]}),
        json!({"tasks":[contradictory]}),
    ] {
        for json_out in [false, true] {
            let script = vec![(
                json!({"session_id":"one","running":true}),
                Ok(reply.clone()),
            )];
            assert!(run(Some("one"), true, json_out, script).await.is_err());
        }
    }
    let script = vec![(json!({"session_id":"one"}), Ok(json!({"tasks":[null]})))];
    assert!(run(Some("one"), false, false, script).await.is_err());
}

#[tokio::test]
async fn task_state_requires_an_object_with_a_string_tag_before_filtering() {
    for invalid in [json!(["running"]), json!(["killed"]), json!({"state":0})] {
        let mut bad = row("bad", "one", TaskState::Running);
        bad["state"] = invalid;
        let reply = json!({"tasks":[row("ok", "one", TaskState::Running), bad]});
        for json_out in [false, true] {
            for running in [false, true] {
                let params = if running {
                    json!({"running":true})
                } else {
                    json!({})
                };
                let script = vec![(params, Ok(reply.clone()))];
                assert!(matches!(
                    run(None, running, json_out, script).await,
                    Err(CliError::Rpc(RpcClientError::Protocol(_)))
                ));
            }
        }
    }
}
