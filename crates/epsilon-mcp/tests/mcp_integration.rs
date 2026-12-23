//! Integration and fault-injection tests for `epsilon-mcp` (`PR-04`, `PR-08`, ADR 0006).

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use epsilon_core::{CoreError, McpClient};
use epsilon_mcp::{
    DEFAULT_INITIALIZE_TIMEOUT_MS, DEFAULT_TIMEOUT_MS, McpConfig, McpPool, McpServerSpec,
    McpTransportSpec, filter_tools,
};
use epsilon_proto::{McpServerHealth, McpTransportKind};
use serde_json::{Value, json};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::Mutex;

static TEMP_DIR_SEQ: AtomicU64 = AtomicU64::new(0);

struct TestTempDir {
    path: PathBuf,
}

impl TestTempDir {
    fn new(label: &str) -> Self {
        let seq = TEMP_DIR_SEQ.fetch_add(1, Ordering::Relaxed);
        let pid = std::process::id();
        let path = std::env::temp_dir().join(format!("epsilon-mcp-test-{label}-{pid}-{seq}"));
        fs::create_dir_all(&path).expect("create temp test dir");
        Self { path }
    }

    fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for TestTempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

const MOCK_STDIO_SERVER_PY: &str = r#"import json
import os
import sys
import threading
import time

write_lock = threading.Lock()
state_lock = threading.Lock()
counter = 0
initialized = False

def send(obj):
    line = json.dumps(obj, separators=(",", ":")) + "\n"
    with write_lock:
        sys.stdout.write(line)
        sys.stdout.flush()

def handle_echo(req_id, args):
    delay_ms = int(args.get("delay_ms", 0))
    if delay_ms > 0:
        time.sleep(delay_ms / 1000.0)
    send({
        "jsonrpc": "2.0",
        "id": req_id,
        "result": {
            "content": [{"type": "text", "text": str(args.get("msg", ""))}],
            "isError": False,
        },
    })

for raw_line in sys.stdin:
    line = raw_line.strip()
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
                "protocolVersion": params.get("protocolVersion", "2025-03-26"),
                "capabilities": {"tools": {}},
                "serverInfo": {"name": "mock-stdio", "version": "1.0.0"},
            },
        })
    elif method == "notifications/initialized":
        initialized = True
    elif method == "tools/list":
        # Emit an unsolicited notification first to confirm notifications are skipped cleanly.
        send({"jsonrpc": "2.0", "method": "notifications/message", "params": {"info": "listing"}})
        send({
            "jsonrpc": "2.0",
            "id": req_id,
            "result": {
                "tools": [
                    {
                        "name": "counter_inc",
                        "description": "Increment persistent in-memory counter",
                        "inputSchema": {"type": "object", "properties": {}},
                    },
                    {
                        "name": "echo",
                        "description": "Echo a message with optional delay_ms",
                        "inputSchema": {
                            "type": "object",
                            "properties": {
                                "msg": {"type": "string"},
                                "delay_ms": {"type": "integer"},
                            },
                        },
                    },
                    {
                        "name": "crash_now",
                        "description": "Terminate immediately without responding",
                        "inputSchema": {"type": "object"},
                    },
                    {
                        "name": "slow_hang",
                        "description": "Sleep far beyond client timeout",
                        "inputSchema": {"type": "object"},
                    },
                    {
                        "name": "corrupt_json",
                        "description": "Emit invalid JSON on stdout",
                        "inputSchema": {"type": "object"},
                    },
                    {
                        "name": "rpc_error",
                        "description": "Return a JSON-RPC error object",
                        "inputSchema": {"type": "object"},
                    },
                    {
                        "name": "tool_error",
                        "description": "Return a tool-level isError result",
                        "inputSchema": {"type": "object"},
                    },
                ]
            },
        })
    elif method == "tools/call":
        name = params.get("name")
        args = params.get("arguments") or {}
        if name == "counter_inc":
            with state_lock:
                counter += 1
                current = counter
            send({
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {
                    "content": [{
                        "type": "text",
                        "text": json.dumps({
                            "count": current,
                            "pid": os.getpid(),
                            "initialized": initialized,
                            "env_tag": os.environ.get("EPSILON_TEST_TAG", ""),
                        }),
                    }],
                    "isError": False,
                },
            })
        elif name == "echo":
            t = threading.Thread(target=handle_echo, args=(req_id, args), daemon=True)
            t.start()
        elif name == "crash_now":
            sys.stderr.write("fatal: simulated mid-call crash\n")
            sys.stderr.flush()
            os._exit(42)
        elif name == "slow_hang":
            time.sleep(30.0)
        elif name == "corrupt_json":
            with write_lock:
                sys.stdout.write("<<<not-valid-json-frame>>>\n")
                sys.stdout.flush()
        elif name == "rpc_error":
            send({
                "jsonrpc": "2.0",
                "id": req_id,
                "error": {"code": -32602, "message": "simulated invalid params"},
            })
        elif name == "tool_error":
            send({
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {
                    "content": [{"type": "text", "text": "tool failed gracefully"}],
                    "isError": True,
                },
            })
        elif name == "wrong_id":
            send({
                "jsonrpc": "2.0",
                "id": 999999,
                "result": {
                    "content": [{"type": "text", "text": "mismatched response id"}],
                    "isError": False,
                },
            })
        else:
            send({
                "jsonrpc": "2.0",
                "id": req_id,
                "error": {"code": -32601, "message": f"unknown tool: {name}"},
            })
    else:
        if req_id is not None:
            send({
                "jsonrpc": "2.0",
                "id": req_id,
                "error": {"code": -32601, "message": f"unknown method: {method}"},
            })
"#;

fn write_mock_stdio_script(dir: &TestTempDir) -> PathBuf {
    let script_path = dir.path().join("mock_mcp_server.py");
    fs::write(&script_path, MOCK_STDIO_SERVER_PY).expect("write mock stdio script");
    script_path
}

fn stdio_pool_for_script(script_path: &Path, timeout_ms: u64) -> McpPool {
    let mut env = BTreeMap::new();
    env.insert("EPSILON_TEST_TAG".to_string(), "m1-mcp".to_string());

    let mut servers = BTreeMap::new();
    servers.insert(
        "mock".to_string(),
        McpServerSpec {
            name: "mock".to_string(),
            description: "Local Python mock stdio MCP server".to_string(),
            timeout_ms,
            initialize_timeout_ms: None,
            transport: McpTransportSpec::Stdio {
                command: "python3".to_string(),
                args: vec!["-u".to_string(), script_path.display().to_string()],
                env,
            },
        },
    );
    McpPool::from_config(McpConfig { servers })
}

fn parse_counter_payload(content: &Value) -> (u64, u32, bool, String) {
    let text = content
        .as_array()
        .and_then(|arr| arr.first())
        .and_then(|item| item.get("text"))
        .and_then(Value::as_str)
        .expect("counter text content");
    let obj: Value = serde_json::from_str(text).expect("valid JSON inside counter text");
    (
        obj["count"].as_u64().expect("count"),
        obj["pid"].as_u64().expect("pid") as u32,
        obj["initialized"].as_bool().expect("initialized"),
        obj["env_tag"].as_str().expect("env_tag").to_string(),
    )
}

// ============================================================================
// 1. Config parsing, merging, and fail-closed validation tests (PR-08)
// ============================================================================

#[test]
fn config_parses_stdio_and_http_and_merges_project_over_global() {
    let dir = TestTempDir::new("config-merge");
    let global_path = dir.path().join("global-mcp.json");
    let project_path = dir.path().join("project-mcp.json");

    fs::write(
        &global_path,
        r#"{
            "mcpServers": {
                "zeta": {
                    "command": "python3",
                    "args": ["-m", "zeta"],
                    "description": "Global zeta server"
                },
                "shared": {
                    "url": "https://global.example.com/mcp",
                    "headers": { "Authorization": "Bearer global" },
                    "description": "Global shared",
                    "timeout_ms": 5000
                }
            }
        }"#,
    )
    .expect("write global config");

    fs::write(
        &project_path,
        r#"{
            "mcpServers": {
                "alpha": {
                    "url": "http://127.0.0.1:8080/mcp",
                    "description": "Project alpha server"
                },
                "shared": {
                    "command": "/usr/bin/env",
                    "args": ["mock-shared"],
                    "env": { "MODE": "project" },
                    "description": "Project override for shared",
                    "timeout_ms": 12000
                }
            }
        }"#,
    )
    .expect("write project config");

    let merged = McpConfig::load_merged(Some(&global_path), Some(&project_path))
        .expect("merged config should load");

    // Deterministic BTreeMap key order: alpha, shared, zeta.
    let keys: Vec<&str> = merged.servers.keys().map(String::as_str).collect();
    assert_eq!(keys, vec!["alpha", "shared", "zeta"]);

    // Default timeout applied when omitted.
    assert_eq!(merged.servers["alpha"].timeout_ms, DEFAULT_TIMEOUT_MS);
    assert_eq!(
        merged.servers["alpha"].transport_kind(),
        McpTransportKind::StreamableHttp
    );
    assert_eq!(merged.servers["zeta"].timeout_ms, DEFAULT_TIMEOUT_MS);
    assert_eq!(
        merged.servers["zeta"].transport_kind(),
        McpTransportKind::Stdio
    );

    // Project overrides global for `shared`.
    let shared = &merged.servers["shared"];
    assert_eq!(shared.description, "Project override for shared");
    assert_eq!(shared.timeout_ms, 12_000);
    assert_eq!(shared.initialize_timeout_ms, None);
    assert_eq!(
        shared.initialize_timeout(),
        Duration::from_millis(DEFAULT_INITIALIZE_TIMEOUT_MS)
    );
    assert_eq!(shared.transport_kind(), McpTransportKind::Stdio);

    // Short per-call timeout_ms still receives the load-resilient initialize floor unless overridden.
    let parsed = McpConfig::from_json_str(
        r#"{
            "mcpServers": {
                "short_default_init": {"command": "echo", "timeout_ms": 1500},
                "long_default_init": {"command": "echo", "timeout_ms": 45000},
                "explicit_init": {"command": "echo", "timeout_ms": 1500, "initialize_timeout_ms": 20000}
            }
        }"#,
    )
    .expect("parse initialize_timeout_ms variants");
    assert_eq!(
        parsed.servers["short_default_init"].timeout(),
        Duration::from_millis(1_500)
    );
    assert_eq!(
        parsed.servers["short_default_init"].initialize_timeout(),
        Duration::from_millis(DEFAULT_INITIALIZE_TIMEOUT_MS)
    );
    assert_eq!(
        parsed.servers["long_default_init"].initialize_timeout(),
        Duration::from_millis(45_000)
    );
    assert_eq!(
        parsed.servers["explicit_init"].timeout(),
        Duration::from_millis(1_500)
    );
    assert_eq!(
        parsed.servers["explicit_init"].initialize_timeout(),
        Duration::from_millis(20_000)
    );
}

#[test]
fn config_missing_optional_files_succeed_empty_but_malformed_file_fails_closed() {
    let dir = TestTempDir::new("config-optional");
    let missing = dir.path().join("does-not-exist.json");
    let empty = McpConfig::load_merged(Some(&missing), None).expect("missing optional file is ok");
    assert!(empty.servers.is_empty());

    let corrupt = dir.path().join("corrupt.json");
    fs::write(&corrupt, "{ not json").expect("write corrupt config");
    let err = McpConfig::load_merged(Some(&corrupt), None).unwrap_err();
    assert!(matches!(err, CoreError::Mcp(_)));
}

#[test]
fn config_validation_fails_closed_on_invalid_specs() {
    let bad_cases = [
        // Malformed JSON
        ("{", "malformed"),
        // Missing required mcpServers key
        ("{}", "mcpServers"),
        // Unknown top-level field
        (r#"{"mcpServers": {}, "extra": true}"#, "unknown field"),
        // Empty server name
        (r#"{"mcpServers": {"": {"command": "echo"}}}"#, "empty"),
        // Whitespace-only server name
        (r#"{"mcpServers": {"   ": {"command": "echo"}}}"#, "empty"),
        // Leading/trailing whitespace in server name
        (
            r#"{"mcpServers": {" foo": {"command": "echo"}}}"#,
            "whitespace",
        ),
        // Missing both command and url
        (
            r#"{"mcpServers": {"broken": {"description": "none"}}}"#,
            "either 'command'",
        ),
        // Specifying both command and url
        (
            r#"{"mcpServers": {"both": {"command": "echo", "url": "http://127.0.0.1:9000"}}}"#,
            "both 'command' and 'url'",
        ),
        // Empty stdio command
        (
            r#"{"mcpServers": {"badcmd": {"command": "   "}}}"#,
            "must not be empty",
        ),
        // Invalid URL scheme
        (
            r#"{"mcpServers": {"ftp": {"url": "ftp://example.com/mcp"}}}"#,
            "scheme",
        ),
        // Invalid URL syntax
        (
            r#"{"mcpServers": {"badurl": {"url": "not a url"}}}"#,
            "invalid url",
        ),
        // Zero timeout
        (
            r#"{"mcpServers": {"zero": {"command": "echo", "timeout_ms": 0}}}"#,
            "timeout_ms=0",
        ),
        (
            r#"{"mcpServers": {"zero_init": {"command": "echo", "initialize_timeout_ms": 0}}}"#,
            "initialize_timeout_ms=0",
        ),
        // Cross-transport field mismatch: headers on stdio
        (
            r#"{"mcpServers": {"mix1": {"command": "echo", "headers": {"X-A": "1"}}}}"#,
            "headers",
        ),
        // Cross-transport field mismatch: args on HTTP
        (
            r#"{"mcpServers": {"mix2": {"url": "https://example.com/mcp", "args": ["--flag"]}}}"#,
            "args",
        ),
        // Cross-transport field mismatch: env on HTTP
        (
            r#"{"mcpServers": {"mix3": {"url": "https://example.com/mcp", "env": {"A": "B"}}}}"#,
            "env",
        ),
        // Invalid HTTP header name
        (
            r#"{"mcpServers": {"badhdr": {"url": "https://example.com/mcp", "headers": {"Bad Header": "1"}}}}"#,
            "invalid HTTP header",
        ),
    ];

    for (raw, expected_substr) in bad_cases {
        let err = McpConfig::from_json_str(raw)
            .expect_err(&format!("expected fail-closed error for: {raw}"));
        let msg = err.to_string();
        assert!(
            msg.contains(expected_substr),
            "error '{msg}' did not contain '{expected_substr}' for input: {raw}"
        );
    }
}

// ============================================================================
// 2. Stdio transport integration & fault-injection tests (PR-04, PR-08)
// ============================================================================

#[tokio::test]
async fn stdio_lifecycle_stateful_persistence_and_tool_filtering() {
    let dir = TestTempDir::new("stdio-lifecycle");
    let script = write_mock_stdio_script(&dir);
    let pool = stdio_pool_for_script(&script, 5_000);

    // Server starts Stopped (lazy connect).
    let initial = pool.list_servers().await.expect("list_servers");
    assert_eq!(initial.len(), 1);
    assert_eq!(initial[0].name, "mock");
    assert_eq!(initial[0].transport, McpTransportKind::Stdio);
    assert_eq!(initial[0].health, McpServerHealth::Stopped);

    // First list_tools lazily spawns + handshakes and transitions server to Healthy.
    let all_tools = pool.list_tools("mock", None).await.expect("list_tools all");
    assert_eq!(all_tools.len(), 7);
    let names: Vec<&str> = all_tools.iter().map(|t| t.name.as_str()).collect();
    assert_eq!(
        names,
        vec![
            "corrupt_json",
            "counter_inc",
            "crash_now",
            "echo",
            "rpc_error",
            "slow_hang",
            "tool_error",
        ]
    );

    let after_connect = pool.list_servers().await.expect("list_servers healthy");
    assert_eq!(after_connect[0].health, McpServerHealth::Healthy);

    // Tool filtering matches case-insensitively on name or description.
    let filtered = pool
        .list_tools("mock", Some("PERSISTENT"))
        .await
        .expect("list_tools filtered");
    assert_eq!(filtered.len(), 1);
    assert_eq!(filtered[0].name, "counter_inc");
    assert_eq!(filter_tools(all_tools.clone(), Some("   ")).len(), 7);

    // Multiple stateful calls reuse the SAME persistent child process (counter 1 -> 2 -> 3).
    let r1 = pool
        .call_tool("mock", "counter_inc", json!({}))
        .await
        .expect("call 1");
    let (c1, pid1, init1, tag1) = parse_counter_payload(&r1.content);
    assert_eq!(c1, 1);
    assert!(init1);
    assert_eq!(tag1, "m1-mcp");
    assert!(!r1.is_error);

    let r2 = pool
        .call_tool("mock", "counter_inc", Value::Null)
        .await
        .expect("call 2");
    let (c2, pid2, _, _) = parse_counter_payload(&r2.content);
    assert_eq!(c2, 2);
    assert_eq!(pid2, pid1, "connection must persist across calls");

    // Clean JSON-RPC application error returns CoreError::Mcp WITHOUT killing healthy connection.
    let rpc_err = pool
        .call_tool("mock", "rpc_error", json!({}))
        .await
        .unwrap_err();
    assert!(rpc_err.to_string().contains("simulated invalid params"));
    assert_eq!(
        pool.list_servers().await.unwrap()[0].health,
        McpServerHealth::Healthy
    );

    // Tool-level isError=true propagates cleanly without breaking persistent state.
    let tool_err = pool
        .call_tool("mock", "tool_error", json!({}))
        .await
        .expect("tool_error returns structured McpCallResult");
    assert!(tool_err.is_error);

    let r3 = pool
        .call_tool("mock", "counter_inc", json!({}))
        .await
        .expect("call 3");
    let (c3, pid3, _, _) = parse_counter_payload(&r3.content);
    assert_eq!(c3, 3);
    assert_eq!(pid3, pid1);

    // Clean shutdown marks server Stopped.
    pool.shutdown().await;
    assert_eq!(
        pool.list_servers().await.unwrap()[0].health,
        McpServerHealth::Stopped
    );
}

#[tokio::test]
async fn stdio_concurrent_multiplexed_requests_match_by_id() {
    let dir = TestTempDir::new("stdio-mux");
    let script = write_mock_stdio_script(&dir);
    let pool = Arc::new(stdio_pool_for_script(&script, 5_000));

    // Eager connect first.
    let info = pool.connect_server("mock").await.expect("connect_server");
    assert_eq!(info.health, McpServerHealth::Healthy);

    // Send a slow request and a fast request concurrently so responses arrive out of order.
    let p1 = Arc::clone(&pool);
    let p2 = Arc::clone(&pool);
    let slow = tokio::spawn(async move {
        p1.call_tool(
            "mock",
            "echo",
            json!({"msg": "slow-first", "delay_ms": 120}),
        )
        .await
    });
    let fast = tokio::spawn(async move {
        p2.call_tool("mock", "echo", json!({"msg": "fast-second", "delay_ms": 0}))
            .await
    });

    let fast_res = fast.await.unwrap().expect("fast call");
    let slow_res = slow.await.unwrap().expect("slow call");

    assert_eq!(fast_res.content[0]["text"], json!("fast-second"));
    assert_eq!(slow_res.content[0]["text"], json!("slow-first"));

    pool.shutdown().await;
}

#[tokio::test]
async fn stdio_mid_call_crash_marks_unhealthy_and_recovers_on_restart_and_retry() {
    let dir = TestTempDir::new("stdio-crash");
    let script = write_mock_stdio_script(&dir);
    let pool = stdio_pool_for_script(&script, 5_000);

    let r1 = pool
        .call_tool("mock", "counter_inc", json!({}))
        .await
        .expect("initial call");
    let (c1, pid1, _, _) = parse_counter_payload(&r1.content);
    assert_eq!(c1, 1);

    // Trigger abrupt process exit mid-call.
    let crash_err = pool
        .call_tool("mock", "crash_now", json!({}))
        .await
        .expect_err("crash must return structured CoreError::Mcp");
    assert!(matches!(crash_err, CoreError::Mcp(_)));
    let err_msg = crash_err.to_string();
    assert!(
        err_msg.contains("EOF") || err_msg.contains("exited") || err_msg.contains("crash"),
        "unexpected crash error message: {err_msg}"
    );

    // Server must be marked Unhealthy with a diagnostic reason.
    let servers = pool.list_servers().await.expect("list_servers");
    assert!(matches!(
        servers[0].health,
        McpServerHealth::Unhealthy { ref reason } if !reason.is_empty()
    ));

    // Explicit restart_server recovers cleanly with a brand-new process.
    let restarted = pool
        .restart_server("mock")
        .await
        .expect("restart_server recovers");
    assert_eq!(restarted.health, McpServerHealth::Healthy);

    let r2 = pool
        .call_tool("mock", "counter_inc", json!({}))
        .await
        .expect("call after restart");
    let (c2, pid2, _, _) = parse_counter_payload(&r2.content);
    assert_eq!(c2, 1, "restarted process starts fresh counter");
    assert_ne!(pid2, pid1, "restarted process must have a new PID");

    // Crash again and verify automatic reconnect on next retry without calling restart_server.
    let _ = pool
        .call_tool("mock", "crash_now", json!({}))
        .await
        .expect_err("second crash");
    assert!(matches!(
        pool.list_servers().await.unwrap()[0].health,
        McpServerHealth::Unhealthy { .. }
    ));

    let r3 = pool
        .call_tool("mock", "counter_inc", json!({}))
        .await
        .expect("retry after crash should cleanly reconnect");
    let (c3, pid3, _, _) = parse_counter_payload(&r3.content);
    assert_eq!(c3, 1);
    assert_ne!(pid3, pid2);
    assert_eq!(
        pool.list_servers().await.unwrap()[0].health,
        McpServerHealth::Healthy
    );

    pool.shutdown().await;
}

#[tokio::test]
async fn stdio_timeout_kills_hung_process_and_marks_unhealthy() {
    let dir = TestTempDir::new("stdio-timeout");
    let script = write_mock_stdio_script(&dir);
    let pool = stdio_pool_for_script(&script, 4_000);
    assert_eq!(
        pool.config().servers["mock"].timeout(),
        Duration::from_secs(4),
        "per-tool-call timeout remains short for slow_hang"
    );
    assert_eq!(
        pool.config().servers["mock"].initialize_timeout(),
        Duration::from_millis(DEFAULT_INITIALIZE_TIMEOUT_MS),
        "startup/initialize handshake uses load-resilient floor"
    );

    let r1 = pool
        .call_tool("mock", "counter_inc", json!({}))
        .await
        .expect("initial call");
    let (_, hung_pid, _, _) = parse_counter_payload(&r1.content);

    let started = Instant::now();
    let err = pool
        .call_tool("mock", "slow_hang", json!({}))
        .await
        .expect_err("hang must time out");
    let elapsed = started.elapsed();

    assert!(err.to_string().contains("timed out"), "got: {err}");
    assert!(
        elapsed < Duration::from_secs(12),
        "timeout took too long: {elapsed:?}"
    );
    assert!(matches!(
        pool.list_servers().await.unwrap()[0].health,
        McpServerHealth::Unhealthy { .. }
    ));

    // Verify the hung child process was killed and reaped (os.kill(pid, 0) must fail).
    let check = tokio::process::Command::new("python3")
        .args([
            "-c",
            "import os, sys\ntry:\n os.kill(int(sys.argv[1]), 0)\n sys.exit(0)\nexcept ProcessLookupError:\n sys.exit(1)\n",
            &hung_pid.to_string(),
        ])
        .status()
        .await
        .expect("run pid liveness check");
    assert!(
        !check.success(),
        "hung stdio MCP process pid={hung_pid} should have been killed on timeout"
    );

    // Recovery via restart_server works cleanly after timeout.
    let recovered = pool.restart_server("mock").await.expect("recover");
    assert_eq!(recovered.health, McpServerHealth::Healthy);
    pool.shutdown().await;
}

#[tokio::test]
async fn stdio_corrupt_json_fails_closed_and_isolates_healthy_peers() {
    let dir = TestTempDir::new("stdio-corrupt");
    let script = write_mock_stdio_script(&dir);

    let mut servers = BTreeMap::new();
    for name in ["healthy", "corrupt"] {
        servers.insert(
            name.to_string(),
            McpServerSpec {
                name: name.to_string(),
                description: format!("Server {name}"),
                timeout_ms: 5_000,
                initialize_timeout_ms: None,
                transport: McpTransportSpec::Stdio {
                    command: "python3".to_string(),
                    args: vec!["-u".to_string(), script.display().to_string()],
                    env: BTreeMap::new(),
                },
            },
        );
    }
    let pool = McpPool::from_config(McpConfig { servers });

    // Connect both servers.
    let infos = pool.connect_all().await;
    assert_eq!(infos.len(), 2);
    assert!(infos.iter().all(|i| i.health == McpServerHealth::Healthy));

    // Corrupt JSON on `corrupt` fails closed and marks only `corrupt` Unhealthy.
    let err = pool
        .call_tool("corrupt", "corrupt_json", json!({}))
        .await
        .expect_err("corrupt JSON must fail closed");
    assert!(err.to_string().contains("malformed JSON-RPC"), "got: {err}");

    let status_map: BTreeMap<String, McpServerHealth> = pool
        .list_servers()
        .await
        .unwrap()
        .into_iter()
        .map(|s| (s.name, s.health))
        .collect();
    assert!(matches!(
        status_map["corrupt"],
        McpServerHealth::Unhealthy { .. }
    ));
    assert_eq!(status_map["healthy"], McpServerHealth::Healthy);

    // `healthy` continues working with zero disruption (`PR-04`).
    let ok = pool
        .call_tool("healthy", "counter_inc", json!({}))
        .await
        .expect("healthy peer unaffected");
    assert_eq!(parse_counter_payload(&ok.content).0, 1);

    pool.shutdown().await;
}

async fn pid_is_present_or_zombie(pid: u32) -> bool {
    let status = tokio::process::Command::new("python3")
        .args([
            "-c",
            "import os, sys\ntry:\n os.kill(int(sys.argv[1]), 0)\n sys.exit(0)\nexcept ProcessLookupError:\n sys.exit(1)\n",
            &pid.to_string(),
        ])
        .status()
        .await
        .expect("run pid liveness/zombie check");
    status.success()
}

#[tokio::test]
async fn stdio_idle_crash_reaps_zombie_reports_unhealthy_and_recovers_on_restart() {
    let dir = TestTempDir::new("stdio-idle-crash");
    let script = write_mock_stdio_script(&dir);
    let pool = stdio_pool_for_script(&script, 5_000);

    // Connect and verify Healthy persistent child process.
    let r1 = pool
        .call_tool("mock", "counter_inc", json!({}))
        .await
        .expect("initial call");
    let (c1, pid1, _, _) = parse_counter_payload(&r1.content);
    assert_eq!(c1, 1);
    assert_eq!(
        pool.list_servers().await.expect("list_servers")[0].health,
        McpServerHealth::Healthy
    );

    // Kill the stdio child process externally while idle (no in-flight request).
    let kill_status = tokio::process::Command::new("python3")
        .args([
            "-c",
            "import os, signal, sys; os.kill(int(sys.argv[1]), signal.SIGKILL)",
            &pid1.to_string(),
        ])
        .status()
        .await
        .expect("send SIGKILL to idle stdio server");
    assert!(kill_status.success(), "SIGKILL to pid={pid1} failed");

    // Wait bounded time for EOF handling in read_stdout_loop to reap the child and record fault.
    let deadline = Instant::now() + Duration::from_secs(2);
    let unhealthy_reason = loop {
        let servers = pool.list_servers().await.expect("list_servers");
        if let McpServerHealth::Unhealthy { reason } = &servers[0].health {
            break reason.clone();
        }
        assert!(
            Instant::now() < deadline,
            "idle stdio crash never transitioned server to Unhealthy; still {:?}",
            servers[0].health
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    };
    assert!(
        unhealthy_reason.contains("EOF") || unhealthy_reason.contains("exited"),
        "unexpected unhealthy reason: {unhealthy_reason}"
    );

    // Child must already be reaped (os.kill(pid, 0) fails with ProcessLookupError; zero <defunct> zombies).
    assert!(
        !pid_is_present_or_zombie(pid1).await,
        "idle-crashed stdio child pid={pid1} remained unreaped (zombie)"
    );

    // restart_server recovers cleanly with a brand-new process.
    let restarted = pool
        .restart_server("mock")
        .await
        .expect("restart_server recovers after idle crash");
    assert_eq!(restarted.health, McpServerHealth::Healthy);

    let r2 = pool
        .call_tool("mock", "counter_inc", json!({}))
        .await
        .expect("call after restart");
    let (c2, pid2, _, _) = parse_counter_payload(&r2.content);
    assert_eq!(c2, 1);
    assert_ne!(pid2, pid1);

    pool.shutdown().await;
}

#[tokio::test]
async fn stdio_unknown_response_id_fails_closed_immediately_and_marks_unhealthy() {
    let dir = TestTempDir::new("stdio-unknown-id");
    let script = write_mock_stdio_script(&dir);
    // Use a long 10s timeout so we prove immediate fail-closed well before timeout.
    let pool = stdio_pool_for_script(&script, 10_000);

    let r1 = pool
        .call_tool("mock", "counter_inc", json!({}))
        .await
        .expect("initial call");
    let (_, pid1, _, _) = parse_counter_payload(&r1.content);
    assert_eq!(
        pool.list_servers().await.expect("list_servers")[0].health,
        McpServerHealth::Healthy
    );

    let started = Instant::now();
    let err = pool
        .call_tool("mock", "wrong_id", json!({}))
        .await
        .expect_err("unknown response id must fail closed immediately");
    let elapsed = started.elapsed();

    assert!(matches!(err, CoreError::Mcp(_)));
    let msg = err.to_string();
    assert!(
        msg.contains("unknown id 999999"),
        "expected unknown id diagnostic, got: {msg}"
    );
    assert!(
        elapsed < Duration::from_secs(2),
        "unknown response id waited too long ({elapsed:?}) instead of failing closed immediately"
    );

    // Server must immediately transition to Unhealthy and kill/reap the misbehaving child.
    let servers = pool.list_servers().await.expect("list_servers");
    assert!(matches!(
        &servers[0].health,
        McpServerHealth::Unhealthy { reason } if reason.contains("unknown id 999999")
    ));
    assert!(
        !pid_is_present_or_zombie(pid1).await,
        "misbehaving stdio child pid={pid1} should have been killed and reaped"
    );

    // Explicit restart_server recovers cleanly with a fresh process.
    let restarted = pool
        .restart_server("mock")
        .await
        .expect("restart_server recovers after unknown id fault");
    assert_eq!(restarted.health, McpServerHealth::Healthy);
    let r2 = pool
        .call_tool("mock", "counter_inc", json!({}))
        .await
        .expect("call after restart");
    let (c2, pid2, _, _) = parse_counter_payload(&r2.content);
    assert_eq!(c2, 1);
    assert_ne!(pid2, pid1);

    pool.shutdown().await;
}

// ============================================================================
// 3. Streamable HTTP / SSE transport tests via local TcpListener (PR-04, PR-08)
// ============================================================================

struct MockHttpState {
    session_seq: AtomicUsize,
    sessions: Mutex<BTreeMap<String, u64>>,
    seen_custom_header: Mutex<Option<String>>,
    seen_session_headers: Mutex<Vec<String>>,
}

impl MockHttpState {
    fn new() -> Arc<Self> {
        Arc::new(Self {
            session_seq: AtomicUsize::new(0),
            sessions: Mutex::new(BTreeMap::new()),
            seen_custom_header: Mutex::new(None),
            seen_session_headers: Mutex::new(Vec::new()),
        })
    }
}

async fn spawn_mock_http_server(
    state: Arc<MockHttpState>,
) -> (String, tokio::task::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind loopback TcpListener");
    let addr = listener.local_addr().expect("local_addr");
    let url = format!("http://{addr}/mcp");

    let handle = tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = listener.accept().await else {
                break;
            };
            let st = Arc::clone(&state);
            tokio::spawn(async move {
                let _ = handle_http_conn(stream, st).await;
            });
        }
    });

    (url, handle)
}

async fn read_http_request(stream: &mut TcpStream) -> Option<(BTreeMap<String, String>, Vec<u8>)> {
    let mut buf = Vec::new();
    let mut tmp = [0u8; 4096];
    let header_end;
    loop {
        let n = stream.read(&mut tmp).await.ok()?;
        if n == 0 {
            return None;
        }
        buf.extend_from_slice(&tmp[..n]);
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            header_end = pos + 4;
            break;
        }
    }

    let header_str = std::str::from_utf8(&buf[..header_end]).ok()?;
    let mut headers = BTreeMap::new();
    for line in header_str.lines().skip(1) {
        if let Some((k, v)) = line.split_once(':') {
            headers.insert(k.trim().to_ascii_lowercase(), v.trim().to_string());
        }
    }
    let content_len: usize = headers
        .get("content-length")
        .and_then(|v| v.parse().ok())
        .unwrap_or(0);

    while buf.len() < header_end + content_len {
        let n = stream.read(&mut tmp).await.ok()?;
        if n == 0 {
            break;
        }
        buf.extend_from_slice(&tmp[..n]);
    }

    let body = buf[header_end..header_end + content_len.min(buf.len() - header_end)].to_vec();
    Some((headers, body))
}

async fn write_http_response(
    stream: &mut TcpStream,
    status: &str,
    content_type: &str,
    extra_headers: &[(&str, &str)],
    body: &[u8],
) {
    let mut resp = format!(
        "HTTP/1.1 {status}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nConnection: close\r\n",
        body.len()
    );
    for (k, v) in extra_headers {
        resp.push_str(&format!("{k}: {v}\r\n"));
    }
    resp.push_str("\r\n");
    let _ = stream.write_all(resp.as_bytes()).await;
    let _ = stream.write_all(body).await;
    let _ = stream.flush().await;
}

async fn handle_http_conn(mut stream: TcpStream, state: Arc<MockHttpState>) -> std::io::Result<()> {
    let Some((headers, body)) = read_http_request(&mut stream).await else {
        return Ok(());
    };

    if let Some(custom) = headers.get("x-custom-token") {
        *state.seen_custom_header.lock().await = Some(custom.clone());
    }
    let incoming_sid = headers.get("mcp-session-id").cloned();
    if let Some(ref sid) = incoming_sid {
        state.seen_session_headers.lock().await.push(sid.clone());
    }

    let req: Value = match serde_json::from_slice(&body) {
        Ok(v) => v,
        Err(_) => {
            write_http_response(
                &mut stream,
                "400 Bad Request",
                "text/plain",
                &[],
                b"invalid json",
            )
            .await;
            return Ok(());
        }
    };

    let method = req.get("method").and_then(Value::as_str).unwrap_or("");
    let req_id = req.get("id").and_then(Value::as_u64);
    let params = req.get("params").cloned().unwrap_or_else(|| json!({}));

    match method {
        "initialize" => {
            let seq = state.session_seq.fetch_add(1, Ordering::Relaxed) + 1;
            let sid = format!("sess-{seq}");
            state.sessions.lock().await.insert(sid.clone(), 0);
            let payload = json!({
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {
                    "protocolVersion": "2025-03-26",
                    "capabilities": {"tools": {}},
                    "serverInfo": {"name": "mock-http", "version": "1.0.0"}
                }
            });
            write_http_response(
                &mut stream,
                "200 OK",
                "application/json",
                &[("Mcp-Session-Id", &sid)],
                payload.to_string().as_bytes(),
            )
            .await;
        }
        "notifications/initialized" => {
            write_http_response(&mut stream, "202 Accepted", "application/json", &[], b"").await;
        }
        "tools/list" => {
            let cursor = params.get("cursor").and_then(Value::as_str);
            let payload = if cursor.is_none() {
                json!({
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "result": {
                        "tools": [
                            {"name": "json_inc", "description": "JSON stateful counter", "inputSchema": {"type": "object"}},
                            {"name": "sse_inc", "description": "SSE stateful counter", "inputSchema": {"type": "object"}}
                        ],
                        "nextCursor": "page-2"
                    }
                })
            } else {
                json!({
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "result": {
                        "tools": [
                            {"name": "fail_500", "description": "Return HTTP 500", "inputSchema": {"type": "object"}},
                            {"name": "bad_json", "description": "Return malformed JSON", "inputSchema": {"type": "object"}},
                            {"name": "bad_sse", "description": "Return malformed SSE JSON", "inputSchema": {"type": "object"}},
                            {"name": "hang", "description": "Hang past timeout", "inputSchema": {"type": "object"}}
                        ]
                    }
                })
            };
            write_http_response(
                &mut stream,
                "200 OK",
                "application/json; charset=utf-8",
                &[],
                payload.to_string().as_bytes(),
            )
            .await;
        }
        "tools/call" => {
            let tool = params.get("name").and_then(Value::as_str).unwrap_or("");
            match tool {
                "json_inc" => {
                    let sid = incoming_sid.unwrap_or_else(|| "missing".to_string());
                    let count = {
                        let mut map = state.sessions.lock().await;
                        let entry = map.entry(sid.clone()).or_insert(0);
                        *entry += 1;
                        *entry
                    };
                    let payload = json!({
                        "jsonrpc": "2.0",
                        "id": req_id,
                        "result": {
                            "content": [{"type": "text", "text": format!("{sid}:{count}")}],
                            "isError": false
                        }
                    });
                    write_http_response(
                        &mut stream,
                        "200 OK",
                        "application/json",
                        &[],
                        payload.to_string().as_bytes(),
                    )
                    .await;
                }
                "sse_inc" => {
                    let sid = incoming_sid.unwrap_or_else(|| "missing".to_string());
                    let count = {
                        let mut map = state.sessions.lock().await;
                        let entry = map.entry(sid.clone()).or_insert(0);
                        *entry += 1;
                        *entry
                    };
                    let rpc_json = json!({
                        "jsonrpc": "2.0",
                        "id": req_id,
                        "result": {
                            "content": [{"type": "text", "text": format!("sse:{sid}:{count}")}],
                            "isError": false
                        }
                    })
                    .to_string();

                    // Stream raw SSE with comment + interleaved notification + fragmented final event.
                    let head = "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nConnection: close\r\n\r\n";
                    let _ = stream.write_all(head.as_bytes()).await;
                    let part1 = ": keep-alive comment\r\nevent: message\r\ndata: {\"jsonrpc\":\"2.0\",\"method\":\"notifications/progress\"}\r\n\r\n";
                    let _ = stream.write_all(part1.as_bytes()).await;
                    let _ = stream.flush().await;

                    let split = rpc_json.len() / 2;
                    let part2 = format!("event: message\ndata: {}", &rpc_json[..split]);
                    let _ = stream.write_all(part2.as_bytes()).await;
                    let _ = stream.flush().await;
                    let part3 = format!("{}\n\n", &rpc_json[split..]);
                    let _ = stream.write_all(part3.as_bytes()).await;
                    let _ = stream.flush().await;
                }
                "fail_500" => {
                    write_http_response(
                        &mut stream,
                        "500 Internal Server Error",
                        "text/plain",
                        &[],
                        b"simulated server 500",
                    )
                    .await;
                }
                "bad_json" => {
                    write_http_response(
                        &mut stream,
                        "200 OK",
                        "application/json",
                        &[],
                        b"{not-valid-json",
                    )
                    .await;
                }
                "bad_sse" => {
                    write_http_response(
                        &mut stream,
                        "200 OK",
                        "text/event-stream",
                        &[],
                        b"data: {not-valid-sse-json\n\n",
                    )
                    .await;
                }
                "hang" => {
                    tokio::time::sleep(Duration::from_secs(30)).await;
                }
                _ => {
                    let payload = json!({
                        "jsonrpc": "2.0",
                        "id": req_id,
                        "error": {"code": -32601, "message": "unknown tool"}
                    });
                    write_http_response(
                        &mut stream,
                        "200 OK",
                        "application/json",
                        &[],
                        payload.to_string().as_bytes(),
                    )
                    .await;
                }
            }
        }
        _ => {
            write_http_response(&mut stream, "404 Not Found", "text/plain", &[], b"unknown").await;
        }
    }

    Ok(())
}

fn http_pool(url: String, timeout_ms: u64) -> McpPool {
    let mut headers = BTreeMap::new();
    headers.insert("X-Custom-Token".to_string(), "secret-token".to_string());

    let mut servers = BTreeMap::new();
    servers.insert(
        "remote".to_string(),
        McpServerSpec {
            name: "remote".to_string(),
            description: "Local mock Streamable HTTP MCP server".to_string(),
            timeout_ms,
            initialize_timeout_ms: None,
            transport: McpTransportSpec::StreamableHttp { url, headers },
        },
    );
    McpPool::from_config(McpConfig { servers })
}

#[tokio::test]
async fn http_json_and_sse_with_session_id_persistence_and_pagination() {
    let state = MockHttpState::new();
    let (url, server_handle) = spawn_mock_http_server(Arc::clone(&state)).await;
    let pool = http_pool(url, 5_000);

    // list_tools traverses 2 paginated pages and preserves session id from initialize.
    let tools = pool.list_tools("remote", None).await.expect("list_tools");
    assert_eq!(tools.len(), 6);
    assert_eq!(
        state.seen_custom_header.lock().await.as_deref(),
        Some("secret-token")
    );

    // JSON call increments session counter to 1.
    let r1 = pool
        .call_tool("remote", "json_inc", json!({}))
        .await
        .expect("json_inc");
    assert_eq!(r1.content[0]["text"], json!("sess-1:1"));

    // SSE call reuses the SAME Mcp-Session-Id (`sess-1`), incrementing counter to 2.
    let r2 = pool
        .call_tool("remote", "sse_inc", json!({}))
        .await
        .expect("sse_inc");
    assert_eq!(r2.content[0]["text"], json!("sse:sess-1:2"));

    // Every request after initialize carried `sess-1`.
    let seen = state.seen_session_headers.lock().await.clone();
    assert!(
        seen.len() >= 4,
        "expected >=4 sessioned requests, got {seen:?}"
    );
    assert!(seen.iter().all(|s| s == "sess-1"));

    pool.shutdown().await;
    server_handle.abort();
}

#[tokio::test]
async fn http_500_malformed_payloads_and_timeout_isolate_faults_and_recover() {
    let state = MockHttpState::new();
    let (url, server_handle) = spawn_mock_http_server(Arc::clone(&state)).await;
    let pool = http_pool(url, 4_000);

    // Initial healthy call establishes sess-1.
    let ok1 = pool
        .call_tool("remote", "json_inc", json!({}))
        .await
        .expect("initial call");
    assert_eq!(ok1.content[0]["text"], json!("sess-1:1"));

    // HTTP 500 -> structured CoreError::Mcp + Unhealthy.
    let err_500 = pool
        .call_tool("remote", "fail_500", json!({}))
        .await
        .expect_err("HTTP 500 must fail");
    assert!(err_500.to_string().contains("500"), "got: {err_500}");
    assert!(matches!(
        pool.list_servers().await.unwrap()[0].health,
        McpServerHealth::Unhealthy { .. }
    ));

    // restart_server establishes a brand-new session (`sess-2`) and marks Healthy.
    let restarted = pool
        .restart_server("remote")
        .await
        .expect("restart recovers");
    assert_eq!(restarted.health, McpServerHealth::Healthy);
    let ok2 = pool
        .call_tool("remote", "json_inc", json!({}))
        .await
        .expect("call after restart");
    assert_eq!(ok2.content[0]["text"], json!("sess-2:1"));

    // Malformed JSON body fails closed and marks Unhealthy.
    let err_json = pool
        .call_tool("remote", "bad_json", json!({}))
        .await
        .expect_err("malformed JSON must fail");
    assert!(
        err_json.to_string().contains("malformed JSON-RPC"),
        "got: {err_json}"
    );
    assert!(matches!(
        pool.list_servers().await.unwrap()[0].health,
        McpServerHealth::Unhealthy { .. }
    ));

    // Retry reconnects cleanly (`sess-3`), then malformed SSE fails closed.
    let err_sse = pool
        .call_tool("remote", "bad_sse", json!({}))
        .await
        .expect_err("malformed SSE must fail");
    assert!(
        err_sse.to_string().contains("malformed JSON-RPC"),
        "got: {err_sse}"
    );
    assert!(matches!(
        pool.list_servers().await.unwrap()[0].health,
        McpServerHealth::Unhealthy { .. }
    ));

    // Timeout on hung HTTP endpoint returns promptly and marks Unhealthy.
    let started = Instant::now();
    let err_timeout = pool
        .call_tool("remote", "hang", json!({}))
        .await
        .expect_err("hung HTTP must time out");
    let elapsed = started.elapsed();
    assert!(
        err_timeout.to_string().contains("timed out"),
        "got: {err_timeout}"
    );
    assert!(
        elapsed < Duration::from_secs(12),
        "timeout took too long: {elapsed:?}"
    );
    assert!(matches!(
        pool.list_servers().await.unwrap()[0].health,
        McpServerHealth::Unhealthy { .. }
    ));

    pool.shutdown().await;
    server_handle.abort();
}

#[tokio::test]
async fn mcp01_null_and_non_array_tools_call_content_fails_closed_and_marks_unhealthy() {
    let dir = TestTempDir::new("mcp01-null-content");
    let script = dir.path().join("mcp01_server.py");
    fs::write(
        &script,
        r#"import json, sys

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
                "protocolVersion": "2025-03-26",
                "capabilities": {"tools": {}},
                "serverInfo": {"name": "mcp01", "version": "1.0"},
            },
        })
    elif method == "notifications/initialized":
        continue
    elif method == "tools/call":
        name = params.get("name")
        if name == "empty_content":
            content = []
        elif name == "null_content":
            content = None
        elif name == "string_content":
            content = "text"
        elif name == "null_item_content":
            content = [None]
        else:
            content = [{"type": "text", "text": "ok"}]
        send({
            "jsonrpc": "2.0",
            "id": req_id,
            "result": {"content": content, "isError": False},
        })
"#,
    )
    .expect("write mcp01 script");

    let pool = stdio_pool_for_script(&script, 5_000);

    // Control: empty array content `[]` is valid per MCP spec.
    let empty_res = pool
        .call_tool("mock", "empty_content", json!({}))
        .await
        .expect("empty content array should succeed");
    assert_eq!(empty_res.content, json!([]));
    assert!(!empty_res.is_error);
    assert_eq!(
        pool.list_servers().await.expect("list_servers")[0].health,
        McpServerHealth::Healthy
    );

    // Null content must fail closed and mark server Unhealthy.
    let null_err = pool
        .call_tool("mock", "null_content", json!({}))
        .await
        .expect_err("null content must fail");
    assert!(
        null_err
            .to_string()
            .contains("malformed MCP tools/call result"),
        "unexpected error for null content: {null_err}"
    );
    assert!(matches!(
        pool.list_servers().await.expect("list_servers")[0].health,
        McpServerHealth::Unhealthy { ref reason } if reason.contains("malformed MCP tools/call result")
    ));

    // Non-array string content must fail closed and mark server Unhealthy.
    let str_err = pool
        .call_tool("mock", "string_content", json!({}))
        .await
        .expect_err("string content must fail");
    assert!(
        str_err
            .to_string()
            .contains("malformed MCP tools/call result"),
        "unexpected error for string content: {str_err}"
    );
    assert!(matches!(
        pool.list_servers().await.expect("list_servers")[0].health,
        McpServerHealth::Unhealthy { .. }
    ));

    // Array with non-object item `[null]` must fail closed and mark server Unhealthy.
    let item_err = pool
        .call_tool("mock", "null_item_content", json!({}))
        .await
        .expect_err("[null] content must fail");
    assert!(
        item_err
            .to_string()
            .contains("content item must be a JSON object"),
        "unexpected error for [null] content: {item_err}"
    );
    assert!(matches!(
        pool.list_servers().await.expect("list_servers")[0].health,
        McpServerHealth::Unhealthy { .. }
    ));

    pool.shutdown().await;
}

#[tokio::test]
async fn mcp02_unrecognized_protocol_version_rejected_on_initialize_and_restart() {
    let dir = TestTempDir::new("mcp02-proto-version");
    let script = dir.path().join("mcp02_server.py");
    fs::write(
        &script,
        r#"import json, os, sys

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
    if method == "initialize":
        send({
            "jsonrpc": "2.0",
            "id": req_id,
            "result": {
                "protocolVersion": os.environ.get("MOCK_PROTOCOL_VERSION", "2025-03-26"),
                "capabilities": {"tools": {}},
                "serverInfo": {"name": "mcp02", "version": "1.0"},
            },
        })
    elif method == "notifications/initialized":
        continue
    elif method == "tools/call":
        send({
            "jsonrpc": "2.0",
            "id": req_id,
            "result": {"content": [{"type": "text", "text": "pong"}], "isError": False},
        })
"#,
    )
    .expect("write mcp02 script");

    let make_pool = |version: &str| {
        let mut env = BTreeMap::new();
        env.insert("MOCK_PROTOCOL_VERSION".to_string(), version.to_string());
        let mut servers = BTreeMap::new();
        servers.insert(
            "ver".to_string(),
            McpServerSpec {
                name: "ver".to_string(),
                description: "protocolVersion test server".to_string(),
                transport: McpTransportSpec::Stdio {
                    command: "python3".to_string(),
                    args: vec![script.to_string_lossy().into_owned()],
                    env,
                },
                timeout_ms: 5_000,
                initialize_timeout_ms: Some(DEFAULT_INITIALIZE_TIMEOUT_MS),
            },
        );
        McpPool::from_config(McpConfig { servers })
    };

    // Unrecognized protocolVersion must be rejected and leave server Unhealthy.
    let bad_pool = make_pool("not-an-mcp-version");
    let restart_err = bad_pool
        .restart_server("ver")
        .await
        .expect_err("unrecognized protocolVersion must fail restart");
    assert!(
        restart_err
            .to_string()
            .contains("unsupported MCP protocolVersion 'not-an-mcp-version'"),
        "unexpected error: {restart_err}"
    );
    assert!(matches!(
        bad_pool.list_servers().await.expect("list_servers")[0].health,
        McpServerHealth::Unhealthy { ref reason }
            if reason.contains("unsupported MCP protocolVersion 'not-an-mcp-version'")
    ));
    let call_err = bad_pool
        .call_tool("ver", "ping", json!({}))
        .await
        .expect_err("unrecognized protocolVersion must fail call_tool");
    assert!(
        call_err
            .to_string()
            .contains("unsupported MCP protocolVersion"),
        "unexpected error: {call_err}"
    );
    bad_pool.shutdown().await;

    // Supported versions must negotiate cleanly and reach Healthy.
    for valid in ["2024-11-05", "2025-03-26"] {
        let good_pool = make_pool(valid);
        let info = good_pool
            .restart_server("ver")
            .await
            .expect("supported protocolVersion should succeed");
        assert_eq!(info.health, McpServerHealth::Healthy);
        let res = good_pool
            .call_tool("ver", "ping", json!({}))
            .await
            .expect("call after valid handshake should succeed");
        assert!(!res.is_error);
        good_pool.shutdown().await;
    }
}

#[tokio::test]
async fn mcp04_exited_server_with_helper_holding_stdout_reaped_and_marked_unhealthy() {
    let dir = TestTempDir::new("mcp04-helper-stdout-zombie");
    let script = dir.path().join("mcp04_server.py");
    let helper_pid_file = dir.path().join("helper.pid");
    let trigger_file = dir.path().join("exit.trigger");

    fs::write(
        &script,
        r#"import json, os, subprocess, sys, threading, time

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
                "protocolVersion": "2025-03-26",
                "capabilities": {"tools": {}},
                "serverInfo": {"name": "mcp04", "version": "1.0"},
            },
        })
    elif method == "notifications/initialized":
        continue
    elif method == "tools/call":
        args = params.get("arguments") or {}
        helper = subprocess.Popen(
            ["sleep", "30"],
            stdin=subprocess.DEVNULL,
            stdout=sys.stdout,
            stderr=sys.stderr,
        )
        with open(args["helper_pid_file"], "w") as fh:
            fh.write(str(helper.pid))

        trigger = args["trigger_file"]
        def exit_when_triggered():
            while not os.path.exists(trigger):
                time.sleep(0.005)
            os._exit(7)

        threading.Thread(target=exit_when_triggered, daemon=True).start()
        send({
            "jsonrpc": "2.0",
            "id": req_id,
            "result": {
                "content": [{
                    "type": "text",
                    "text": json.dumps({"server_pid": os.getpid(), "helper_pid": helper.pid}),
                }],
                "isError": False,
            },
        })
"#,
    )
    .expect("write mcp04 script");

    let pool = stdio_pool_for_script(&script, 5_000);
    let reply = pool
        .call_tool(
            "mock",
            "spawn_and_exit",
            json!({
                "helper_pid_file": helper_pid_file.to_string_lossy(),
                "trigger_file": trigger_file.to_string_lossy(),
            }),
        )
        .await
        .expect("initial call before exit must succeed");

    let text = reply.content[0]["text"].as_str().expect("text payload");
    let info: Value = serde_json::from_str(text).expect("parse pid json");
    let server_pid = info["server_pid"].as_u64().expect("server_pid") as u32;
    let helper_pid = info["helper_pid"].as_u64().expect("helper_pid") as u32;
    assert_eq!(
        fs::read_to_string(&helper_pid_file)
            .expect("read helper pid file")
            .trim()
            .parse::<u32>()
            .expect("parse helper pid"),
        helper_pid
    );
    assert_eq!(
        pool.list_servers().await.expect("list_servers")[0].health,
        McpServerHealth::Healthy
    );
    assert!(pid_is_present_or_zombie(server_pid).await);
    assert!(pid_is_present_or_zombie(helper_pid).await);

    // Trigger server exit(7) while helper `sleep 30` still holds stdout/stderr open.
    fs::write(&trigger_file, "go\n").expect("write exit trigger");

    let deadline = Instant::now() + Duration::from_secs(3);
    let unhealthy_reason = loop {
        let servers = pool.list_servers().await.expect("list_servers");
        if let McpServerHealth::Unhealthy { reason } = &servers[0].health {
            break reason.clone();
        }
        assert!(
            Instant::now() < deadline,
            "exited server with helper holding stdout never became Unhealthy; still {:?}",
            servers[0].health
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    };
    assert!(
        unhealthy_reason.contains("exited") && unhealthy_reason.contains('7'),
        "expected exit status 7 in unhealthy reason, got: {unhealthy_reason}"
    );

    // Server must already be reaped (zero zombie) and helper must also be terminated.
    assert!(
        !pid_is_present_or_zombie(server_pid).await,
        "exited server pid={server_pid} remained unreaped/zombie"
    );
    assert!(
        !pid_is_present_or_zombie(helper_pid).await,
        "lingering helper pid={helper_pid} was not terminated on server exit"
    );

    pool.shutdown().await;
}

#[tokio::test]
async fn mcp05_restart_terminates_old_server_helper_processes() {
    let dir = TestTempDir::new("mcp05-restart-helper-cleanup");
    let script = dir.path().join("mcp05_server.py");
    let helper_pid_file = dir.path().join("helper.pid");

    fs::write(
        &script,
        r#"import json, os, subprocess, sys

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
                "protocolVersion": "2025-03-26",
                "capabilities": {"tools": {}},
                "serverInfo": {"name": "mcp05", "version": "1.0"},
            },
        })
    elif method == "notifications/initialized":
        continue
    elif method == "tools/call":
        args = params.get("arguments") or {}
        helper = subprocess.Popen(
            ["sleep", "30"],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        with open(args["helper_pid_file"], "w") as fh:
            fh.write(str(helper.pid))
        send({
            "jsonrpc": "2.0",
            "id": req_id,
            "result": {
                "content": [{
                    "type": "text",
                    "text": json.dumps({"server_pid": os.getpid(), "helper_pid": helper.pid}),
                }],
                "isError": False,
            },
        })
"#,
    )
    .expect("write mcp05 script");

    let pool = stdio_pool_for_script(&script, 5_000);
    let r1 = pool
        .call_tool(
            "mock",
            "spawn_helper",
            json!({ "helper_pid_file": helper_pid_file.to_string_lossy() }),
        )
        .await
        .expect("first call spawning detached helper");
    let info1: Value =
        serde_json::from_str(r1.content[0]["text"].as_str().expect("text")).expect("json");
    let server_pid_1 = info1["server_pid"].as_u64().expect("server_pid_1") as u32;
    let helper_pid_1 = info1["helper_pid"].as_u64().expect("helper_pid_1") as u32;
    assert!(pid_is_present_or_zombie(server_pid_1).await);
    assert!(pid_is_present_or_zombie(helper_pid_1).await);

    // Restart must terminate both the old server and its detached-stdio helper.
    let restarted = pool
        .restart_server("mock")
        .await
        .expect("restart_server should succeed");
    assert_eq!(restarted.health, McpServerHealth::Healthy);
    assert!(
        !pid_is_present_or_zombie(server_pid_1).await,
        "old server pid={server_pid_1} survived restart"
    );
    assert!(
        !pid_is_present_or_zombie(helper_pid_1).await,
        "old helper pid={helper_pid_1} survived restart"
    );

    let r2 = pool
        .call_tool(
            "mock",
            "spawn_helper",
            json!({ "helper_pid_file": helper_pid_file.to_string_lossy() }),
        )
        .await
        .expect("second call after restart");
    let info2: Value =
        serde_json::from_str(r2.content[0]["text"].as_str().expect("text")).expect("json");
    let server_pid_2 = info2["server_pid"].as_u64().expect("server_pid_2") as u32;
    let helper_pid_2 = info2["helper_pid"].as_u64().expect("helper_pid_2") as u32;
    assert_ne!(server_pid_2, server_pid_1);

    pool.shutdown().await;
    assert!(
        !pid_is_present_or_zombie(server_pid_2).await,
        "server pid={server_pid_2} survived shutdown"
    );
    assert!(
        !pid_is_present_or_zombie(helper_pid_2).await,
        "helper pid={helper_pid_2} survived shutdown"
    );
}

#[tokio::test]
async fn mcp07_workspace_pool_spawns_stdio_server_in_workspace_cwd() {
    let dir_a = TestTempDir::new("mcp07-ws-a");
    let dir_b = TestTempDir::new("mcp07-ws-b");
    fs::create_dir_all(dir_b.path().join(".epsilon")).expect("create .epsilon in B");

    // Put `./server.py` ONLY inside Workspace B (not A, not process cwd).
    let server_b = dir_b.path().join("server.py");
    fs::write(
        &server_b,
        r#"import json, os, sys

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
    if method == "initialize":
        send({
            "jsonrpc": "2.0",
            "id": req_id,
            "result": {
                "protocolVersion": "2025-03-26",
                "capabilities": {"tools": {}},
                "serverInfo": {"name": "ws-b-server", "version": "1.0"},
            },
        })
    elif method == "notifications/initialized":
        continue
    elif method == "tools/call":
        send({
            "jsonrpc": "2.0",
            "id": req_id,
            "result": {
                "content": [{"type": "text", "text": os.getcwd()}],
                "isError": False,
            },
        })
"#,
    )
    .expect("write server.py in B");
    assert!(!dir_a.path().join("server.py").exists());

    fs::write(
        dir_b.path().join(".epsilon/mcp.json"),
        serde_json::to_string_pretty(&json!({
            "mcpServers": {
                "ws_local": {
                    "command": "python3",
                    "args": ["./server.py"]
                }
            }
        }))
        .expect("serialize mcp.json"),
    )
    .expect("write .epsilon/mcp.json in B");

    let pool = McpPool::load_for_workspace(dir_b.path()).expect("load pool for workspace B");
    assert_eq!(pool.workspace_root(), Some(dir_b.path()));

    let res = pool
        .call_tool("ws_local", "get_cwd", json!({}))
        .await
        .expect("python3 ./server.py should resolve and run in workspace B");
    let reported_cwd = PathBuf::from(res.content[0]["text"].as_str().expect("cwd text"));
    let expected_b = fs::canonicalize(dir_b.path()).expect("canonicalize B");
    let actual_b = fs::canonicalize(&reported_cwd).expect("canonicalize reported cwd");
    assert_eq!(
        actual_b, expected_b,
        "stdio server must run in workspace B, not daemon/process cwd"
    );

    pool.shutdown().await;
}

#[cfg(unix)]
#[tokio::test]
async fn mcp08_pool_rebuild_with_config_preserves_unchanged_replaces_changed_and_stops_removed() {
    let dir = TestTempDir::new("mcp08-rebuild");
    let server_script = dir.path().join("tagged_server.py");
    fs::write(
        &server_script,
        r#"import json, os, sys

tag = "default"
for arg in sys.argv[1:]:
    if arg.startswith("--tag="):
        tag = arg.split("=", 1)[1]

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
    if method == "initialize":
        send({
            "jsonrpc": "2.0",
            "id": req_id,
            "result": {
                "protocolVersion": "2025-03-26",
                "capabilities": {"tools": {}},
                "serverInfo": {"name": "tagged", "version": "1.0"},
            },
        })
    elif method == "notifications/initialized":
        continue
    elif method == "tools/call":
        send({
            "jsonrpc": "2.0",
            "id": req_id,
            "result": {
                "content": [{"type": "text", "text": json.dumps({"pid": os.getpid(), "tag": tag})}],
                "isError": False,
            },
        })
"#,
    )
    .expect("write tagged_server.py");

    let script_str = server_script.to_string_lossy().into_owned();
    let cfg_v1 = McpConfig::from_json_str(
        &serde_json::to_string(&json!({
            "mcpServers": {
                "alpha": { "command": "python3", "args": [&script_str, "--tag=alpha-v1"] },
                "beta":  { "command": "python3", "args": [&script_str, "--tag=beta-v1"] },
                "gamma": { "command": "python3", "args": [&script_str, "--tag=gamma-v1"] },
                "delta": { "command": "python3", "args": [&script_str, "--tag=delta-v1"] }
            }
        }))
        .expect("serialize v1"),
    )
    .expect("parse v1");

    let pool_v1 = McpPool::from_config_for_workspace(cfg_v1, dir.path());

    async fn call_info(pool: &McpPool, srv: &str) -> (i32, String) {
        let res = pool
            .call_tool(srv, "whoami", json!({}))
            .await
            .expect("call whoami");
        let payload: Value = serde_json::from_str(res.content[0]["text"].as_str().expect("text"))
            .expect("json payload");
        (
            payload["pid"].as_i64().expect("pid") as i32,
            payload["tag"].as_str().expect("tag").to_owned(),
        )
    }

    let (alpha_pid_1, alpha_tag_1) = call_info(&pool_v1, "alpha").await;
    let (beta_pid_1, _) = call_info(&pool_v1, "beta").await;
    let (gamma_pid_1, gamma_tag_1) = call_info(&pool_v1, "gamma").await;
    let (delta_pid_1, delta_tag_1) = call_info(&pool_v1, "delta").await;
    assert_eq!(alpha_tag_1, "alpha-v1");
    assert_eq!(gamma_tag_1, "gamma-v1");
    assert_eq!(delta_tag_1, "delta-v1");

    // Update: alpha forced-replaced with new args, beta removed, gamma unchanged, delta changed.
    let cfg_v2 = McpConfig::from_json_str(
        &serde_json::to_string(&json!({
            "mcpServers": {
                "alpha": { "command": "python3", "args": [&script_str, "--tag=alpha-v2"] },
                "gamma": { "command": "python3", "args": [&script_str, "--tag=gamma-v1"] },
                "delta": { "command": "python3", "args": [&script_str, "--tag=delta-v2"] }
            }
        }))
        .expect("serialize v2"),
    )
    .expect("parse v2");

    let pool_v2 = pool_v1.rebuild_with_config(cfg_v2, Some("alpha")).await;
    assert_eq!(pool_v2.workspace_root(), Some(dir.path()));
    assert!(!pool_v2.config().servers.contains_key("beta"));
    assert!(pool_v2.config().servers.contains_key("alpha"));
    assert!(pool_v2.config().servers.contains_key("gamma"));
    assert!(pool_v2.config().servers.contains_key("delta"));

    let is_alive = |pid: i32| {
        // SAFETY: kill(pid, 0) only probes process existence without delivering a signal.
        let rc = unsafe { libc::kill(pid, 0) };
        if rc == 0 {
            true
        } else {
            std::io::Error::last_os_error().raw_os_error() != Some(libc::ESRCH)
        }
    };

    // Retired entries (alpha v1, beta v1, delta v1) must already be terminated and reaped.
    assert!(!is_alive(alpha_pid_1), "old alpha must be stopped");
    assert!(!is_alive(beta_pid_1), "removed beta must be stopped");
    assert!(!is_alive(delta_pid_1), "changed delta must be stopped");
    // Unchanged gamma must stay alive with the exact same PID.
    assert!(is_alive(gamma_pid_1), "unchanged gamma must stay alive");

    let (alpha_pid_2, alpha_tag_2) = call_info(&pool_v2, "alpha").await;
    let (gamma_pid_2, gamma_tag_2) = call_info(&pool_v2, "gamma").await;
    let (delta_pid_2, delta_tag_2) = call_info(&pool_v2, "delta").await;
    assert_ne!(alpha_pid_2, alpha_pid_1);
    assert_eq!(alpha_tag_2, "alpha-v2");
    assert_eq!(gamma_pid_2, gamma_pid_1);
    assert_eq!(gamma_tag_2, "gamma-v1");
    assert_ne!(delta_pid_2, delta_pid_1);
    assert_eq!(delta_tag_2, "delta-v2");

    let beta_err = pool_v2
        .call_tool("beta", "whoami", json!({}))
        .await
        .expect_err("removed beta must fail as not configured");
    assert!(
        beta_err.to_string().contains("not configured"),
        "unexpected error: {beta_err}"
    );

    pool_v2.shutdown().await;
}
