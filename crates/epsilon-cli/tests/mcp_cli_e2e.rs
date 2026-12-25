//! End-to-end CLI regression tests for MCP protocol validation, structured JSON errors,
//! and workspace-scoped stdio execution (`MCP-01`, `MCP-02`, `MCP-03`, `MCP-07`).

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command as StdCommand;
use std::sync::Arc;

use epsilon_daemon::{DaemonConfig, DaemonServer};
use serde_json::{Value, json};

fn epsilon_bin() -> &'static str {
    env!("CARGO_BIN_EXE_epsilon")
}

const HERMETIC_STRIP_ENV_VARS: &[&str] = &[
    "EPSILON_SOCK",
    "EPSILON_HOME",
    "EPSILON_SWARM",
    "EPSILON_AGENT",
    "EPSILON_SESSION",
    "EPSILON_MODEL",
    "EPSILON_SSH_BIN",
    "EPSILON_CALLER_TOKEN",
    "EPSILON_NODE",
];

struct UnconfiguredTestModel;

impl epsilon_core::ModelClient for UnconfiguredTestModel {
    fn stream_turn<'life0, 'async_trait>(
        &'life0 self,
        _req: epsilon_core::ModelRequest,
    ) -> std::pin::Pin<
        Box<
            dyn std::future::Future<
                    Output = epsilon_core::CoreResult<epsilon_core::ModelEventStream>,
                > + Send
                + 'async_trait,
        >,
    >
    where
        'life0: 'async_trait,
        Self: 'async_trait,
    {
        Box::pin(async {
            Err(epsilon_core::CoreError::Model(
                "Gemini model client is not configured (isolated MCP CLI E2E test)".to_owned(),
            ))
        })
    }
}

fn run_epsilon_mcp(home: &Path, sock: &Path, args: Vec<String>) -> std::process::Output {
    let mut cmd = StdCommand::new(epsilon_bin());
    for var in HERMETIC_STRIP_ENV_VARS {
        cmd.env_remove(var);
    }
    cmd.env("EPSILON_IROH_RELAY", "local")
        .arg("--home")
        .arg(home)
        .arg("--sock")
        .arg(sock)
        .arg("--no-autostart")
        .args(args)
        .output()
        .expect("execute epsilon mcp CLI command")
}

fn parse_combined_json(out: &std::process::Output) -> Value {
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.is_empty(),
        "expected empty stderr so combined output is valid JSON; stdout={stdout:?}, stderr={stderr:?}"
    );
    let mut combined = Vec::with_capacity(out.stdout.len() + out.stderr.len());
    combined.extend_from_slice(&out.stdout);
    combined.extend_from_slice(&out.stderr);
    serde_json::from_slice(&combined).unwrap_or_else(|err| {
        panic!("expected combined stdout+stderr to parse as valid JSON ({err}): stdout={stdout:?}, stderr={stderr:?}")
    })
}

const FAULT_SERVER_PY: &str = r#"import json, os, sys, time

def send(obj):
    sys.stdout.write(json.dumps(obj, separators=(",", ":")) + "\n")
    sys.stdout.flush()

for raw in sys.stdin:
    line = raw.strip()
    if not line:
        continue
    req = json.loads(line)
    method = req.get("method")
    req_id = req.get("id")
    params = req.get("params") or {}

    if method == "initialize":
        send({
            "jsonrpc": "2.0",
            "id": req_id,
            "result": {
                "protocolVersion": os.environ.get("MOCK_PROTOCOL_VERSION", "2025-03-26"),
                "capabilities": {"tools": {}},
                "serverInfo": {"name": "fault-mock", "version": "1.0"},
            },
        })
    elif method == "notifications/initialized":
        continue
    elif method == "tools/call":
        name = params.get("name")
        if name == "crash":
            sys.stderr.write("simulated crash\n")
            sys.stderr.flush()
            os._exit(9)
        elif name == "hang":
            time.sleep(10.0)
        elif name == "null_content":
            send({
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {"content": None, "isError": False},
            })
        elif name == "tool_err":
            send({
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {
                    "content": [{"type": "text", "text": "tool reported controlled error"}],
                    "isError": True,
                },
            })
        else:
            send({
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {"content": [{"type": "text", "text": os.getcwd()}], "isError": False},
            })
"#;

#[tokio::test]
async fn mcp03_cli_crash_timeout_malformed_and_tool_error_emit_structured_json() {
    let home = tempfile::tempdir().expect("tempdir daemon home");
    let ws_a = tempfile::tempdir().expect("tempdir workspace A");
    let ws_b = tempfile::tempdir().expect("tempdir workspace B");

    // Workspace A: fault-injection servers for MCP-01, MCP-02, MCP-03.
    let fault_script = ws_a.path().join("fault_server.py");
    fs::write(&fault_script, FAULT_SERVER_PY).expect("write fault_server.py");
    fs::create_dir_all(ws_a.path().join(".epsilon")).expect("mkdir .epsilon in A");
    fs::write(
        ws_a.path().join(".epsilon/mcp.json"),
        serde_json::to_string_pretty(&json!({
            "mcpServers": {
                "fault": {
                    "command": "python3",
                    "args": [fault_script.to_string_lossy()],
                    "timeout_ms": 500
                },
                "badver": {
                    "command": "python3",
                    "args": [fault_script.to_string_lossy()],
                    "env": {
                        "MOCK_PROTOCOL_VERSION": "not-an-mcp-version"
                    },
                    "timeout_ms": 2000
                }
            }
        }))
        .expect("serialize workspace A mcp.json"),
    )
    .expect("write workspace A mcp.json");

    // Workspace B: local relative `./server.py` (exists ONLY in B, NOT in A or daemon cwd).
    fs::write(ws_b.path().join("server.py"), FAULT_SERVER_PY).expect("write B/server.py");
    assert!(!ws_a.path().join("server.py").exists());
    fs::create_dir_all(ws_b.path().join(".epsilon")).expect("mkdir .epsilon in B");
    fs::write(
        ws_b.path().join(".epsilon/mcp.json"),
        serde_json::to_string_pretty(&json!({
            "mcpServers": {
                "local_b": {
                    "command": "python3",
                    "args": ["./server.py"],
                    "timeout_ms": 5000
                }
            }
        }))
        .expect("serialize workspace B mcp.json"),
    )
    .expect("write workspace B mcp.json");

    let cfg = DaemonConfig::for_home_dir(home.path()).with_model(Arc::new(UnconfiguredTestModel));
    let sock = cfg.socket_path.clone();
    let running = DaemonServer::bind(cfg).await.expect("bind daemon").spawn();

    let run_cli = |args: Vec<String>| {
        let home_path = home.path().to_path_buf();
        let sock_path = sock.clone();
        tokio::task::spawn_blocking(move || run_epsilon_mcp(&home_path, &sock_path, args))
    };

    let ws_a_str = ws_a.path().to_string_lossy().into_owned();
    let ws_b_str = ws_b.path().to_string_lossy().into_owned();

    // 1. Server crash mid-call -> non-zero exit, structured JSON with kind == "crash", empty stderr.
    let crash_out = run_cli(vec![
        "mcp".into(),
        "--cwd".into(),
        ws_a_str.clone(),
        "call".into(),
        "fault".into(),
        "crash".into(),
    ])
    .await
    .expect("join crash CLI");
    assert!(!crash_out.status.success(), "crash call must exit non-zero");
    let crash_json = parse_combined_json(&crash_out);
    assert_eq!(crash_json["server"], "fault");
    assert_eq!(crash_json["tool"], "crash");
    assert_eq!(crash_json["is_error"], true);
    assert_eq!(crash_json["error"]["kind"], "crash");
    assert!(
        crash_json["error"]["message"]
            .as_str()
            .is_some_and(|s| !s.is_empty())
    );

    // 2. Server timeout (timeout_ms exceeded) -> non-zero exit, structured JSON with kind == "timeout", empty stderr.
    let timeout_out = run_cli(vec![
        "mcp".into(),
        "--cwd".into(),
        ws_a_str.clone(),
        "call".into(),
        "fault".into(),
        "hang".into(),
    ])
    .await
    .expect("join timeout CLI");
    assert!(
        !timeout_out.status.success(),
        "timeout call must exit non-zero"
    );
    let timeout_json = parse_combined_json(&timeout_out);
    assert_eq!(timeout_json["server"], "fault");
    assert_eq!(timeout_json["tool"], "hang");
    assert_eq!(timeout_json["is_error"], true);
    assert_eq!(timeout_json["error"]["kind"], "timeout");

    // 3. MCP-01 null content (`{"content": null}`) -> non-zero exit, kind == "malformed_result",
    //    empty stderr, and `mcp servers --json` reports Unhealthy.
    let null_out = run_cli(vec![
        "mcp".into(),
        "--cwd".into(),
        ws_a_str.clone(),
        "call".into(),
        "fault".into(),
        "null_content".into(),
    ])
    .await
    .expect("join null_content CLI");
    assert!(
        !null_out.status.success(),
        "null content call must exit non-zero"
    );
    let null_json = parse_combined_json(&null_out);
    assert_eq!(null_json["server"], "fault");
    assert_eq!(null_json["tool"], "null_content");
    assert_eq!(null_json["is_error"], true);
    assert_eq!(null_json["error"]["kind"], "malformed_result");

    let servers_out = run_cli(vec![
        "mcp".into(),
        "--cwd".into(),
        ws_a_str.clone(),
        "servers".into(),
        "--json".into(),
    ])
    .await
    .expect("join servers CLI");
    assert!(
        servers_out.status.success(),
        "mcp servers --json should succeed"
    );
    let servers_json = parse_combined_json(&servers_out);
    let fault_entry = servers_json["servers"]
        .as_array()
        .expect("servers array")
        .iter()
        .find(|s| s["name"] == "fault")
        .expect("fault server entry");
    assert!(
        fault_entry["health"].get("unhealthy").is_some()
            || fault_entry["health"].get("Unhealthy").is_some()
            || fault_entry["health"]["status"] == "unhealthy",
        "fault server must be Unhealthy after null content, got: {fault_entry}"
    );

    // 4. Control: tool returns `isError: true` -> non-zero exit, valid McpCallResult JSON on stdout,
    //    AND empty stderr so combined stdout+stderr parses cleanly as valid JSON.
    let tool_err_out = run_cli(vec![
        "mcp".into(),
        "--cwd".into(),
        ws_a_str.clone(),
        "call".into(),
        "fault".into(),
        "tool_err".into(),
    ])
    .await
    .expect("join tool_err CLI");
    assert!(
        !tool_err_out.status.success(),
        "isError:true tool call must exit non-zero"
    );
    let tool_err_json = parse_combined_json(&tool_err_out);
    assert_eq!(tool_err_json["server"], "fault");
    assert_eq!(tool_err_json["tool"], "tool_err");
    assert_eq!(tool_err_json["is_error"], true);
    assert_eq!(
        tool_err_json["content"][0]["text"],
        "tool reported controlled error"
    );

    // 5. MCP-02 unrecognized protocolVersion on `mcp restart --json` -> non-zero exit,
    //    structured JSON with error.kind == "protocol_error", empty stderr.
    let badver_out = run_cli(vec![
        "mcp".into(),
        "--cwd".into(),
        ws_a_str.clone(),
        "restart".into(),
        "badver".into(),
        "--json".into(),
    ])
    .await
    .expect("join badver restart CLI");
    assert!(
        !badver_out.status.success(),
        "unrecognized protocolVersion restart must exit non-zero"
    );
    let badver_json = parse_combined_json(&badver_out);
    assert_eq!(badver_json["server"], "badver");
    assert_eq!(badver_json["error"]["kind"], "protocol_error");

    // Invalid JSON arguments on `mcp call --json` -> structured JSON with kind == "invalid_arguments".
    let bad_args_out = run_cli(vec![
        "mcp".into(),
        "--cwd".into(),
        ws_a_str.clone(),
        "call".into(),
        "fault".into(),
        "tool_err".into(),
        "--json".into(),
        "{not-json".into(),
    ])
    .await
    .expect("join invalid args CLI");
    assert!(!bad_args_out.status.success());
    let bad_args_json = parse_combined_json(&bad_args_out);
    assert_eq!(bad_args_json["is_error"], true);
    assert_eq!(bad_args_json["error"]["kind"], "invalid_arguments");

    // 6. MCP-07 end-to-end: daemon running outside Workspace B invokes Workspace B's
    //    `python3 ./server.py` with `--cwd <Workspace B>` and receives Workspace B's cwd.
    let ws_b_out = run_cli(vec![
        "mcp".into(),
        "--cwd".into(),
        ws_b_str,
        "call".into(),
        "local_b".into(),
        "get_cwd".into(),
    ])
    .await
    .expect("join ws_b CLI");
    assert!(
        ws_b_out.status.success(),
        "workspace B relative ./server.py call must succeed; stdout={}, stderr={}",
        String::from_utf8_lossy(&ws_b_out.stdout),
        String::from_utf8_lossy(&ws_b_out.stderr)
    );
    let ws_b_json = parse_combined_json(&ws_b_out);
    assert_eq!(ws_b_json["server"], "local_b");
    assert_eq!(ws_b_json["is_error"], false);
    let reported_cwd = PathBuf::from(
        ws_b_json["content"][0]["text"]
            .as_str()
            .expect("reported cwd text"),
    );
    assert_eq!(
        fs::canonicalize(&reported_cwd).expect("canonicalize reported cwd"),
        fs::canonicalize(ws_b.path()).expect("canonicalize ws_b"),
        "daemon must spawn Workspace B's stdio server in Workspace B's cwd"
    );

    running.shutdown().await.expect("shutdown daemon");
}
