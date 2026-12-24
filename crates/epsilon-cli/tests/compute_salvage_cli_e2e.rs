//! Deterministic E2E regression test for `BOX-03`: plain `epsilon compute destroy --salvage`
//! decodes and persists the returned salvage artifact atomically and prints its saved file path.
#![cfg(unix)]

use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;
use std::process::Stdio;
use std::time::Duration;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use epsilon_proto::{RpcRequest, RpcResponse, ServerFrame};
use serde_json::{Value, json};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::UnixListener;
use tokio::process::Command;

#[tokio::test]
async fn box03_plain_compute_destroy_salvage_persists_decoded_artifact_and_prints_path() {
    let home = tempfile::tempdir_in("/tmp").expect("tempdir in /tmp");
    let socket = home.path().join("compute.sock");
    let listener = UnixListener::bind(&socket).expect("bind mock socket");

    let expected_bytes = b"unique patch bytes";
    let b64 = BASE64_STANDARD.encode(expected_bytes);
    let mock_result = json!({
        "destroyed": true,
        "salvage": {
            "dirty": true,
            "artifact_b64": b64,
            "summary": "1 modified file"
        },
        "budget": {
            "max_instances": 2,
            "max_spend_cents": 1000,
            "active_instances": 0,
            "spent_cents": 0,
            "owner_approved": true
        }
    });

    let child = Command::new(env!("CARGO_BIN_EXE_epsilon"))
        .env_clear()
        .env("HOME", home.path())
        .args(["--local", "--no-autostart", "--home"])
        .arg(home.path())
        .arg("--sock")
        .arg(&socket)
        .args(["compute", "destroy", "sbx-box03", "--salvage"])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true)
        .spawn()
        .expect("spawn compute destroy CLI");

    let server = async {
        let (stream, _) = listener.accept().await.expect("accept");
        let (reader, mut writer) = stream.into_split();
        let mut lines = BufReader::new(reader).lines();
        let mut destroy_params = Value::Null;
        for (method, body) in [
            ("daemon.ping", json!({"ok":true,"ts_ms":1,"latest_seq":0})),
            ("compute.destroy", mock_result),
        ] {
            let line = lines
                .next_line()
                .await
                .expect("read line")
                .expect("rpc line");
            let request: RpcRequest = serde_json::from_str(&line).expect("parse RpcRequest");
            assert_eq!(request.method, method);
            destroy_params = request.params;
            let reply = ServerFrame::response(RpcResponse::ok(request.id, body));
            let mut frame = serde_json::to_vec(&reply).expect("encode reply");
            frame.push(b'\n');
            writer.write_all(&frame).await.expect("write reply");
        }
        destroy_params
    };

    let (params, output_res) = tokio::time::timeout(Duration::from_secs(20), async {
        tokio::join!(server, child.wait_with_output())
    })
    .await
    .expect("CLI exchange timed out");

    assert_eq!(params["id"], json!("sbx-box03"));
    assert_eq!(params["salvage"], json!(true));

    let output = output_res.expect("wait_with_output");
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        output.status.success(),
        "expected exit 0, got {:?}; stdout={stdout:?} stderr={stderr:?}",
        output.status
    );

    // Plain output MUST include `saved_to=<path>` pointing to a durable file containing exact bytes!
    let marker = "saved_to=";
    let start = stdout
        .find(marker)
        .unwrap_or_else(|| panic!("expected '{marker}' in plain stdout, got: {stdout:?}"));
    let rest = &stdout[start + marker.len()..];
    let saved_path_str = rest
        .trim_end_matches(|c: char| c.is_whitespace() || c == ')')
        .split_whitespace()
        .next()
        .expect("saved path token")
        .trim_end_matches(')');
    let saved_path = PathBuf::from(saved_path_str);
    assert!(
        saved_path.starts_with(home.path().join("salvage")),
        "expected salvage artifact inside home/salvage, got: {}",
        saved_path.display()
    );
    assert_eq!(
        std::fs::read(&saved_path).expect("read saved salvage artifact"),
        expected_bytes,
        "persisted salvage file must contain exact decoded bytes"
    );
    let mode = std::fs::metadata(&saved_path)
        .expect("stat saved artifact")
        .permissions()
        .mode()
        & 0o777;
    assert_eq!(mode, 0o600, "salvage artifact must have 0600 permissions");
}
