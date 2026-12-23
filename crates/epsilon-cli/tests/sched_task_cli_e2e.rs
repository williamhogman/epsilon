//! Offline CLI regression tests for `SCHED-02` (`epsilon schedule cancel`) and
//! `TASK-01` (`epsilon task kill`).
#![cfg(unix)]

use std::process::{Output, Stdio};
use std::time::Duration;

use epsilon_proto::{RpcRequest, RpcResponse, ServerFrame};
use serde_json::{Value, json};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::UnixListener;
use tokio::process::Command;

async fn exchange(cli_args: &[&str], expected_method: &str, result: Value) -> (Value, Output) {
    let home = tempfile::tempdir_in("/tmp").unwrap();
    let socket = home.path().join("cli.sock");
    let listener = UnixListener::bind(&socket).unwrap();
    let child = Command::new(env!("CARGO_BIN_EXE_epsilon"))
        .env_clear()
        .env("HOME", home.path())
        .args(["--local", "--no-autostart", "--home"])
        .arg(home.path())
        .arg("--sock")
        .arg(&socket)
        .args(cli_args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true)
        .spawn()
        .expect("spawn epsilon CLI");
    let response = async {
        let (stream, _) = listener.accept().await.unwrap();
        let (reader, mut writer) = stream.into_split();
        let mut lines = BufReader::new(reader).lines();
        let mut params = Value::Null;
        for (method, body) in [
            (
                "daemon.ping",
                json!({"ok": true, "ts_ms": 1, "latest_seq": 0}),
            ),
            (expected_method, result),
        ] {
            let line = lines.next_line().await.unwrap().unwrap();
            let request: RpcRequest = serde_json::from_str(&line).unwrap();
            assert_eq!(request.method, method);
            params = request.params;
            let reply = ServerFrame::response(RpcResponse::ok(request.id, body));
            let mut frame = serde_json::to_vec(&reply).unwrap();
            frame.push(b'\n');
            writer.write_all(&frame).await.unwrap();
        }
        params
    };
    let (params, output) = tokio::time::timeout(Duration::from_secs(20), async {
        tokio::join!(response, child.wait_with_output())
    })
    .await
    .expect("CLI exchange did not complete");
    (params, output.unwrap())
}

fn stdout_ok(output: Output) -> String {
    assert!(output.status.success(), "{output:?}");
    String::from_utf8(output.stdout).unwrap()
}

#[tokio::test]
async fn sched02_schedule_cancel_distinguishes_already_inactive_from_cancelled() {
    let (_, inactive_out) = exchange(
        &["schedule", "cancel", "sched-1"],
        "schedule.cancel",
        json!({
            "schedule": { "id": "sched-1", "active": false, "runs": 1 },
            "cancelled": false,
            "already_inactive": true,
        }),
    )
    .await;
    assert_eq!(
        stdout_ok(inactive_out).trim(),
        "schedule sched-1 is already inactive"
    );

    let (_, cancelled_out) = exchange(
        &["schedule", "cancel", "sched-2"],
        "schedule.cancel",
        json!({
            "schedule": { "id": "sched-2", "active": false, "runs": 0 },
            "cancelled": true,
            "already_inactive": false,
        }),
    )
    .await;
    assert_eq!(
        stdout_ok(cancelled_out).trim(),
        "cancelled schedule sched-2"
    );
}

#[tokio::test]
async fn task01_task_kill_distinguishes_already_exited_already_killed_and_killed() {
    let (_, exited_out) = exchange(
        &["task", "kill", "task-exit7"],
        "task.kill",
        json!({
            "task_id": "task-exit7",
            "killed": false,
            "transitioned": false,
            "already_exited": true,
            "already_failed": false,
            "already_killed": false,
            "state": { "state": "exited", "exit_code": 7 },
        }),
    )
    .await;
    assert_eq!(
        stdout_ok(exited_out).trim(),
        "task task-exit7 already exited (exit code 7)"
    );

    let (_, already_killed_out) = exchange(
        &["task", "kill", "task-dead"],
        "task.kill",
        json!({
            "task_id": "task-dead",
            "killed": true,
            "transitioned": false,
            "already_exited": false,
            "already_failed": false,
            "already_killed": true,
            "state": { "state": "killed" },
        }),
    )
    .await;
    assert_eq!(
        stdout_ok(already_killed_out).trim(),
        "task task-dead was already killed"
    );

    let (_, fresh_kill_out) = exchange(
        &["task", "kill", "task-live"],
        "task.kill",
        json!({
            "task_id": "task-live",
            "killed": true,
            "transitioned": true,
            "already_exited": false,
            "already_failed": false,
            "already_killed": false,
            "state": { "state": "killed" },
        }),
    )
    .await;
    assert_eq!(stdout_ok(fresh_kill_out).trim(), "killed task task-live");
}
