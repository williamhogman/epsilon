//! Exercise the real CLI against a private Unix socket with a readiness handshake.
#![cfg(unix)]

use std::process::{Output, Stdio};
use std::time::Duration;

use clap::Parser;
use epsilon_cli::commands::Cli;
use epsilon_proto::{RpcRequest, RpcResponse, ServerFrame};
use serde_json::{Value, json};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::UnixListener;
use tokio::process::Command;

async fn exchange(args: &[&str], result: Value) -> (Value, Output) {
    // A worker's TMPDIR may already exceed the Unix socket path limit.
    let home = tempfile::tempdir_in("/tmp").unwrap();
    let socket = home.path().join("open.sock");
    let listener = UnixListener::bind(&socket).unwrap();
    // Spawn before the handshake deadline. macOS can block in posix_spawn
    // while verifying a freshly linked executable.
    let child = Command::new(env!("CARGO_BIN_EXE_epsilon"))
        .env_clear()
        .env("HOME", home.path())
        .args(["--local", "--no-autostart", "--home"])
        .arg(home.path())
        .arg("--sock")
        .arg(&socket)
        .arg("session")
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true)
        .spawn()
        .expect("spawn session CLI");
    let response = async {
        let (stream, _) = listener.accept().await.unwrap();
        let (reader, mut writer) = stream.into_split();
        let mut lines = BufReader::new(reader).lines();
        let mut params = Value::Null;
        for (method, body) in [
            ("daemon.ping", json!({"ok":true,"ts_ms":1,"latest_seq":0})),
            ("session.open", result),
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
    // Same cold binary startup allowance as cli_e2e.rs.
    let (params, output) = tokio::time::timeout(Duration::from_secs(20), async {
        tokio::join!(response, child.wait_with_output())
    })
    .await
    .expect("session inspection did not complete");
    (params, output.unwrap())
}

fn success(output: Output) -> String {
    assert!(output.status.success(), "{output:?}");
    String::from_utf8(output.stdout).unwrap()
}

#[tokio::test]
async fn session_summary_and_tools_request_metadata_only() {
    let result = json!({
        "session": {"session_id":"sess-demo", "state":"streaming", "model":{"model":"current"}},
        "meta": {"model":{"model":"initial"}},
        "total_entries": 13, "entries": [], "has_more": true
    });
    let meta = json!({"session_id":"sess-demo","tail_limit":0,"include_active_branch":false});
    let (params, output) = exchange(&["open", "sess-demo"], result.clone()).await;
    assert_eq!(params, meta);
    assert_eq!(
        success(output).trim(),
        "session sess-demo state=streaming model=current entries=13"
    );
    let (params, output) = exchange(&["tools", "--session", "sess-demo", "--json"], result).await;
    assert_eq!(params, meta);
    assert_eq!(
        serde_json::from_str::<Value>(&success(output)).unwrap(),
        json!({"session_id":"sess-demo","model":{"model":"current"}})
    );
}

#[tokio::test]
async fn session_open_full_json_preserves_both_branches_and_unknown_fields() {
    let result = json!({
        "session": {"session_id":"sess-demo","state":"idle"},
        "entries":[{"id":"root"},{"id":"side"},{"id":"head"}],
        "active_branch":[{"id":"root"},{"id":"head"}],
        "total_entries":3, "has_more":false, "extra":"kept"
    });
    let (params, output) = exchange(&["open", "sess-demo", "--json"], result.clone()).await;
    assert_eq!(params, json!({"session_id":"sess-demo"}));
    assert_eq!(
        serde_json::from_str::<Value>(&success(output)).unwrap(),
        result
    );
}

#[tokio::test]
async fn session_open_page_forwards_limit_and_exclusive_cursor() {
    let result = json!({
        "session":{"session_id":"sess-demo","state":"waiting","model":{"model":"current"}},
        "entries":[{"id":"b"},{"id":"c"}], "total_entries":5,
        "has_more":true, "next_before_id":"b"
    });
    let (params, output) = exchange(
        &[
            "open",
            "sess-demo",
            "--tail-limit",
            "2",
            "--before-entry-id",
            "d",
            "--json",
        ],
        result.clone(),
    )
    .await;
    assert_eq!(
        params,
        json!({
            "session_id":"sess-demo","tail_limit":2,"before_entry_id":"d","include_active_branch":false
        })
    );
    assert_eq!(
        serde_json::from_str::<Value>(&success(output)).unwrap(),
        result
    );
    let (params, output) = exchange(&["open", "sess-demo", "--tail", "2"], result).await;
    assert_eq!(
        params,
        json!({
            "session_id":"sess-demo","tail_limit":2,"include_active_branch":false
        })
    );
    assert_eq!(
        success(output).trim(),
        "session sess-demo state=waiting model=current entries=5 page_entries=2 next_before_id=b"
    );
}

#[test]
fn session_open_rejects_ambiguous_or_empty_pages_before_connecting() {
    for args in [
        &["--before-entry-id", "ent-before"][..],
        &["--tail-limit", "0"],
        &["--tail-limit", "-1"],
        &["--tail-limit", "1", "--before-entry-id", ""],
    ] {
        assert!(
            Cli::try_parse_from(
                ["epsilon", "session", "open", "sess-demo"]
                    .into_iter()
                    .chain(args.iter().copied())
            )
            .is_err()
        );
    }
}

#[tokio::test]
async fn session_summary_never_invents_idle_or_an_empty_history() {
    for snapshot in [
        json!({"session":{"state":"streaming"},"entries":[]}),
        json!({"session":{},"total_entries":13,"entries":[]}),
        json!({"session":{"state":""},"total_entries":13,"entries":[]}),
    ] {
        let (_, output) = exchange(&["open", "sess-demo"], snapshot).await;
        assert!(!output.status.success());
        assert!(output.stdout.is_empty());
        assert!(
            String::from_utf8(output.stderr)
                .unwrap()
                .contains("session.open missing")
        );
    }
}
