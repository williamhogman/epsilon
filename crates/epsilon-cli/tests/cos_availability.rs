//! Run the CLI against a private socket. Only the readiness ping and the requested RPC are expected.
#![cfg(unix)]

use std::process::{Output, Stdio};
use std::time::Duration;

use epsilon_daemon::error_codes;
use epsilon_proto::{RpcError, RpcRequest, RpcResponse, ServerFrame};
use serde_json::{Value, json};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::UnixListener;
use tokio::process::Command;

async fn exchange(args: &str, method: &str, reply: Result<Value, RpcError>) -> Output {
    let home = tempfile::tempdir_in("/tmp").unwrap();
    let socket = home.path().join("cos.sock");
    let listener = UnixListener::bind(&socket).unwrap();
    let child = Command::new(env!("CARGO_BIN_EXE_epsilon"))
        .env_clear()
        .env("HOME", home.path())
        .env("EPSILON_CALLER_TOKEN", "private-token")
        .args(["--local", "--no-autostart", "--home"])
        .arg(home.path())
        .arg("--sock")
        .arg(&socket)
        .args(args.split_ascii_whitespace())
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true)
        .spawn()
        .unwrap();
    let respond = async {
        let (stream, _) = listener.accept().await.unwrap();
        let (reader, mut writer) = stream.into_split();
        let mut lines = BufReader::new(reader).lines();
        for (expected, result) in [("daemon.ping", Ok(json!({"ok": true}))), (method, reply)] {
            let line = lines.next_line().await.unwrap().expect("missing request");
            let req: RpcRequest = serde_json::from_str(&line).unwrap();
            assert_eq!(req.method, expected);
            if expected == method {
                assert_eq!(req.params["caller_token"], "private-token");
            }
            let response = match result {
                Ok(body) => RpcResponse::ok(req.id, body),
                Err(err) => RpcResponse::err(req.id, err),
            };
            let mut frame = serde_json::to_vec(&ServerFrame::response(response)).unwrap();
            frame.push(b'\n');
            writer.write_all(&frame).await.unwrap();
        }
        assert!(
            lines.next_line().await.unwrap().is_none(),
            "unexpected retry"
        );
    };
    // Same cold-start allowance as session_open_e2e.
    let ((), output) = tokio::time::timeout(Duration::from_secs(20), async {
        tokio::join!(respond, child.wait_with_output())
    })
    .await
    .expect("CLI exchange timed out");
    output.unwrap()
}

fn failure(output: Output) -> String {
    assert_eq!(output.status.code(), Some(1));
    assert!(output.stdout.is_empty());
    String::from_utf8(output.stderr).unwrap()
}

#[tokio::test]
async fn missing_method_names_the_actual_call_and_scope_without_request_values() {
    for (args, method, scope) in [
        (
            "cos status --project private-slug --json",
            "cos.status",
            "Project CoS",
        ),
        ("user-agent status", "user_agent.status", "Global CoS"),
        (
            "user-agent digest --project private-slug --no-memory",
            "cos.digest",
            "Project CoS",
        ),
        ("cos digest", "cos.digest", "the digest across Projects"),
        ("cos list", "cos.list", "Global and Project CoS"),
        (
            "cos init --project private-slug",
            "cos.enable",
            "Project CoS",
        ),
        (
            "cos init --server private-server",
            "user_agent.init",
            "Global CoS",
        ),
        (
            "cos enable --project private-slug",
            "cos.enable",
            "Project CoS",
        ),
        (
            "cos disable --project private-slug",
            "cos.disable",
            "Project CoS",
        ),
        (
            "cos migrate --server private-server --expected-epoch 1 --project private-slug",
            "cos.migrate",
            "Project CoS",
        ),
        (
            "cos migrate --server private-server --expected-epoch 1",
            "user_agent.migrate",
            "Global CoS",
        ),
        (
            "cos ask --project private-slug private-prompt",
            "cos.prompt",
            "Project CoS",
        ),
        (
            "user-agent ask private-prompt",
            "user_agent.prompt",
            "Global CoS",
        ),
    ] {
        let error = RpcError::new(RpcError::METHOD_NOT_FOUND, "no such operation")
            .with_data(json!({"method": "private-data"}));
        let stderr = failure(exchange(args, method, Err(error)).await);
        assert!(
            stderr.contains(&format!("`{method}` is unavailable for {scope}.")),
            "{stderr}"
        );
        assert!(stderr.contains("selected daemon") && stderr.contains("placement"));
        assert!(stderr.contains("method support"));
        assert!(stderr.contains("error: RPC server returned error -32601: no such operation\n"));
        assert!(!stderr.contains("private-"));
    }
}

#[tokio::test]
async fn other_codes_and_unrelated_methods_keep_the_original_error() {
    let message = "METHOD_NOT_FOUND (-32601): unknown method cos.status";
    for code in [
        error_codes::NOT_FOUND,
        error_codes::SECURITY_DENIED,
        RpcError::INVALID_PARAMS,
    ] {
        let stderr = failure(
            exchange(
                "cos status --project alpha",
                "cos.status",
                Err(RpcError::new(code, message)),
            )
            .await,
        );
        assert_eq!(
            stderr,
            format!("error: RPC server returned error {code}: {message}\n")
        );
    }
    let error = RpcError::new(RpcError::METHOD_NOT_FOUND, message);
    let stderr = failure(exchange("project list", "project.list", Err(error)).await);
    assert_eq!(
        stderr,
        format!("error: RPC server returned error -32601: {message}\n")
    );
}

#[tokio::test]
async fn successful_digest_keeps_json_and_emits_no_hint() {
    let reply = json!({"projects": [], "extra": "preserved"});
    let output = exchange("cos digest --json", "cos.digest", Ok(reply.clone())).await;
    assert!(output.status.success());
    assert!(output.stderr.is_empty());
    assert_eq!(
        serde_json::from_slice::<Value>(&output.stdout).unwrap(),
        reply
    );
}
