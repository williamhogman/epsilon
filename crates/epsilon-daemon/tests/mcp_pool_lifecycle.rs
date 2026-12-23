//! Deterministic offline daemon regression tests for MCP pool concurrency, config reload on
//! restart, and scoped Project create/update/delete pool invalidation (`MCP-06`, `MCP-08..10`).

#![cfg(unix)]

use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use epsilon_daemon::{DaemonConfig, DaemonState};
use epsilon_proto::{RpcError, RpcOutcome, RpcRequest};
use serde_json::{Value, json};
use tempfile::TempDir;

static RPC_SEQ: AtomicU64 = AtomicU64::new(1);

async fn rpc_call(
    state: &Arc<DaemonState>,
    method: &str,
    params: Value,
) -> Result<Value, RpcError> {
    let id = RPC_SEQ.fetch_add(1, Ordering::Relaxed);
    let resp = state
        .handle_request(RpcRequest::new(id, method, params))
        .await;
    match resp.outcome {
        RpcOutcome::Ok(val) => Ok(val),
        RpcOutcome::Err(err) => Err(err),
    }
}

fn pid_is_alive(pid: i32) -> bool {
    // SAFETY: kill(pid, 0) only probes whether the PID exists without sending a signal.
    let rc = unsafe { libc::kill(pid, 0) };
    if rc == 0 {
        true
    } else {
        std::io::Error::last_os_error().raw_os_error() != Some(libc::ESRCH)
    }
}

/// Write a local offline stdio MCP fake server that embeds its own OS PID and `--tag=<value>`
/// argument in both `tools/list` and `tools/call` responses.
fn write_fake_mcp_server(dir: &Path) -> PathBuf {
    let script_path = dir.join("fake_mcp_server.py");
    fs::write(
        &script_path,
        r#"import json, os, sys

tag = "default"
for arg in sys.argv[1:]:
    if arg.startswith("--tag="):
        tag = arg.split("=", 1)[1]

pid = os.getpid()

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
                "serverInfo": {"name": "fake-mcp", "version": "1.0"},
            },
        })
    elif method == "notifications/initialized":
        continue
    elif method == "tools/list":
        send({
            "jsonrpc": "2.0",
            "id": req_id,
            "result": {
                "tools": [
                    {
                        "name": f"pid_{pid}",
                        "description": f"tag={tag}",
                        "inputSchema": {"type": "object"},
                    }
                ]
            },
        })
    elif method == "tools/call":
        send({
            "jsonrpc": "2.0",
            "id": req_id,
            "result": {
                "content": [
                    {
                        "type": "text",
                        "text": json.dumps({"pid": pid, "tag": tag}),
                    }
                ],
                "isError": False,
            },
        })
"#,
    )
    .expect("write fake_mcp_server.py");
    script_path
}

fn write_mcp_json(path: &Path, servers: Value) {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).expect("create mcp.json parent dir");
    }
    fs::write(
        path,
        serde_json::to_string_pretty(&json!({ "mcpServers": servers }))
            .expect("serialize mcp.json"),
    )
    .expect("write mcp.json");
}

async fn call_whoami(
    state: &Arc<DaemonState>,
    workspace: Option<&str>,
    server: &str,
) -> (i32, String) {
    let mut params = json!({
        "server": server,
        "tool": "whoami",
        "arguments": {},
    });
    if let Some(ws) = workspace {
        params["workspace_path"] = json!(ws);
    }
    let res = rpc_call(state, "mcp.call", params)
        .await
        .expect("mcp.call whoami must succeed");
    let text = res["result"]["content"][0]["text"]
        .as_str()
        .expect("text content");
    let payload: Value = serde_json::from_str(text).expect("json payload");
    (
        payload["pid"].as_i64().expect("pid") as i32,
        payload["tag"].as_str().expect("tag").to_owned(),
    )
}

async fn list_server_names(state: &Arc<DaemonState>, workspace: Option<&str>) -> BTreeSet<String> {
    let params = match workspace {
        Some(ws) => json!({ "workspace_path": ws }),
        None => json!({}),
    };
    let res = rpc_call(state, "mcp.servers", params)
        .await
        .expect("mcp.servers must succeed");
    res["servers"]
        .as_array()
        .expect("servers array")
        .iter()
        .map(|s| s["name"].as_str().expect("server name").to_owned())
        .collect()
}

async fn init_isolated_daemon(root: &Path) -> Arc<DaemonState> {
    let cfg = DaemonConfig::for_home_dir(root.join("daemon-home"));
    let (state, _hub) = DaemonState::initialize(cfg)
        .await
        .expect("initialize isolated DaemonState");
    state
}

#[tokio::test]
async fn mcp06_concurrent_cold_workspace_mcp_tools_shares_single_pool_and_pid() {
    let tmp = TempDir::new().expect("tempdir");
    let ws = tmp.path().join("cold-workspace");
    fs::create_dir_all(ws.join(".epsilon")).expect("create .epsilon");

    let script = write_fake_mcp_server(tmp.path());
    let script_str = script.to_string_lossy().into_owned();

    // Pad valid MCP JSON with ~2 MB of leading whitespace so cold config reads overlap heavily.
    let body = serde_json::to_string(&json!({
        "mcpServers": {
            "pid_srv": {
                "command": "python3",
                "args": [&script_str, "--tag=concurrent"]
            }
        }
    }))
    .expect("serialize config");
    let mut padded = String::with_capacity(2 * 1024 * 1024 + body.len() + 1);
    for _ in 0..(2 * 1024 * 1024) {
        padded.push(' ');
    }
    padded.push_str(&body);
    fs::write(ws.join(".epsilon/mcp.json"), padded).expect("write 2MB-padded mcp.json");

    let state = init_isolated_daemon(tmp.path()).await;
    let ws_str = ws.to_string_lossy().into_owned();

    // Launch 12 concurrent cold `mcp.tools` requests against the same workspace.
    let handles: Vec<_> = (0..12)
        .map(|_| {
            let state = Arc::clone(&state);
            let ws_str = ws_str.clone();
            tokio::spawn(async move {
                rpc_call(
                    &state,
                    "mcp.tools",
                    json!({
                        "server": "pid_srv",
                        "workspace_path": ws_str,
                    }),
                )
                .await
            })
        })
        .collect();
    let mut results = Vec::with_capacity(handles.len());
    for handle in handles {
        results.push(handle.await.expect("concurrent mcp.tools task panicked"));
    }

    let mut distinct_pids = BTreeSet::new();
    for (idx, res) in results.into_iter().enumerate() {
        let val = res.unwrap_or_else(|err| panic!("concurrent mcp.tools #{idx} failed: {err:?}"));
        let tools = val["tools"].as_array().expect("tools array");
        assert_eq!(tools.len(), 1, "expected 1 tool from fake server");
        let name = tools[0]["name"].as_str().expect("tool name");
        let pid: i32 = name
            .strip_prefix("pid_")
            .expect("tool name formatted as pid_<PID>")
            .parse()
            .expect("numeric pid");
        distinct_pids.insert(pid);
    }

    assert_eq!(
        distinct_pids.len(),
        1,
        "all 12 concurrent cold mcp.tools calls must share exactly 1 persistent server PID, got {distinct_pids:?}"
    );

    let shared_pid = *distinct_pids.iter().next().expect("one pid");
    assert!(pid_is_alive(shared_pid), "shared server must remain alive");

    state.shutdown().await;
    assert!(
        !pid_is_alive(shared_pid),
        "shared server must be terminated on daemon shutdown"
    );
}

#[tokio::test]
async fn mcp08_restart_reloads_edited_workspace_mcp_config_and_drops_removed_servers() {
    let tmp = TempDir::new().expect("tempdir");
    let ws = tmp.path().join("workspace-mcp08");
    let mcp_json_path = ws.join(".epsilon/mcp.json");
    let script = write_fake_mcp_server(tmp.path());
    let script_str = script.to_string_lossy().into_owned();

    write_mcp_json(
        &mcp_json_path,
        json!({
            "alpha": { "command": "python3", "args": [&script_str, "--tag=v1"] },
            "beta":  { "command": "python3", "args": [&script_str, "--tag=beta-v1"] },
            "gamma": { "command": "python3", "args": [&script_str, "--tag=gamma-v1"] }
        }),
    );

    let state = init_isolated_daemon(tmp.path()).await;
    let ws_str = ws.to_string_lossy().into_owned();

    // Warm all 3 servers and record initial PIDs and tags.
    let (alpha_pid_1, alpha_tag_1) = call_whoami(&state, Some(&ws_str), "alpha").await;
    let (beta_pid_1, _) = call_whoami(&state, Some(&ws_str), "beta").await;
    let (gamma_pid_1, gamma_tag_1) = call_whoami(&state, Some(&ws_str), "gamma").await;
    assert_eq!(alpha_tag_1, "v1");
    assert_eq!(gamma_tag_1, "gamma-v1");
    assert_eq!(
        list_server_names(&state, Some(&ws_str)).await,
        BTreeSet::from(["alpha".into(), "beta".into(), "gamma".into()])
    );

    // Edit `.epsilon/mcp.json` on disk: change `alpha` to `--tag=v2`, remove `beta`, keep `gamma`.
    write_mcp_json(
        &mcp_json_path,
        json!({
            "alpha": { "command": "python3", "args": [&script_str, "--tag=v2"] },
            "gamma": { "command": "python3", "args": [&script_str, "--tag=gamma-v1"] }
        }),
    );

    // Restart `alpha` — must reload config, launch `alpha` with `--tag=v2`, stop & drop `beta`,
    // and preserve `gamma`'s live persistent process untouched.
    let restart_res = rpc_call(
        &state,
        "mcp.restart",
        json!({
            "server": "alpha",
            "workspace_path": &ws_str,
        }),
    )
    .await
    .expect("mcp.restart alpha must succeed");
    assert_eq!(restart_res["server"]["name"], "alpha");

    let (alpha_pid_2, alpha_tag_2) = call_whoami(&state, Some(&ws_str), "alpha").await;
    assert_ne!(alpha_pid_2, alpha_pid_1, "alpha must spawn a new PID");
    assert_eq!(alpha_tag_2, "v2", "restarted alpha must use updated args");
    assert!(
        !pid_is_alive(alpha_pid_1),
        "old alpha PID must be terminated"
    );

    assert_eq!(
        list_server_names(&state, Some(&ws_str)).await,
        BTreeSet::from(["alpha".into(), "gamma".into()]),
        "removed beta must no longer be listed"
    );
    assert!(
        !pid_is_alive(beta_pid_1),
        "removed beta process must be terminated"
    );

    let beta_tools_err = rpc_call(
        &state,
        "mcp.tools",
        json!({
            "server": "beta",
            "workspace_path": &ws_str,
        }),
    )
    .await
    .expect_err("mcp.tools on removed beta must fail");
    assert!(
        beta_tools_err.message.contains("not configured"),
        "expected not configured error for beta tools, got: {}",
        beta_tools_err.message
    );

    let beta_call_err = rpc_call(
        &state,
        "mcp.call",
        json!({
            "server": "beta",
            "tool": "whoami",
            "arguments": {},
            "workspace_path": &ws_str,
        }),
    )
    .await
    .expect_err("mcp.call on removed beta must fail");
    assert!(
        beta_call_err.message.contains("not configured"),
        "expected not configured error for beta call, got: {}",
        beta_call_err.message
    );

    // Unchanged `gamma` must still be running on its exact original PID!
    let (gamma_pid_2, gamma_tag_2) = call_whoami(&state, Some(&ws_str), "gamma").await;
    assert_eq!(
        gamma_pid_2, gamma_pid_1,
        "unchanged gamma must keep its live PID across alpha restart"
    );
    assert_eq!(gamma_tag_2, "gamma-v1");

    // Fail-closed reload: malformed JSON on disk must fail `mcp.restart` without disrupting `gamma`.
    fs::write(&mcp_json_path, "{ invalid json !!!").expect("write malformed json");
    let bad_restart = rpc_call(
        &state,
        "mcp.restart",
        json!({
            "server": "alpha",
            "workspace_path": &ws_str,
        }),
    )
    .await
    .expect_err("malformed mcp.json must fail closed on restart");
    assert!(
        !bad_restart.message.is_empty(),
        "expected descriptive error on malformed json"
    );

    let (gamma_pid_3, _) = call_whoami(&state, Some(&ws_str), "gamma").await;
    assert_eq!(
        gamma_pid_3, gamma_pid_1,
        "failed config reload must leave existing pool and gamma intact"
    );

    state.shutdown().await;
    assert!(!pid_is_alive(alpha_pid_2));
    assert!(!pid_is_alive(gamma_pid_1));
}

#[tokio::test]
async fn mcp08_restart_reloads_global_mcp_config_when_no_workspace_path() {
    let tmp = TempDir::new().expect("tempdir");
    let daemon_home = tmp.path().join("daemon-home");
    let global_mcp_json = daemon_home.join("config/mcp.json");
    let script = write_fake_mcp_server(tmp.path());
    let script_str = script.to_string_lossy().into_owned();

    write_mcp_json(
        &global_mcp_json,
        json!({
            "g_alpha": { "command": "python3", "args": [&script_str, "--tag=gv1"] },
            "g_beta":  { "command": "python3", "args": [&script_str, "--tag=gbeta"] }
        }),
    );

    let cfg = DaemonConfig::for_home_dir(daemon_home);
    let (state, _hub) = DaemonState::initialize(cfg)
        .await
        .expect("init isolated daemon");

    let (pid_1, tag_1) = call_whoami(&state, None, "g_alpha").await;
    let (beta_pid, _) = call_whoami(&state, None, "g_beta").await;
    assert_eq!(tag_1, "gv1");

    write_mcp_json(
        &global_mcp_json,
        json!({
            "g_alpha": { "command": "python3", "args": [&script_str, "--tag=gv2"] }
        }),
    );

    rpc_call(&state, "mcp.restart", json!({ "server": "g_alpha" }))
        .await
        .expect("global mcp.restart g_alpha must succeed");

    let (pid_2, tag_2) = call_whoami(&state, None, "g_alpha").await;
    assert_ne!(pid_2, pid_1);
    assert_eq!(tag_2, "gv2");
    assert!(!pid_is_alive(beta_pid), "removed global server must stop");
    assert_eq!(
        list_server_names(&state, None).await,
        BTreeSet::from(["g_alpha".into()])
    );

    state.shutdown().await;
    assert!(!pid_is_alive(pid_2));
}

#[tokio::test]
async fn mcp09_project_create_and_delete_invalidate_workspace_mcp_pool() {
    let tmp = TempDir::new().expect("tempdir");
    let ws = tmp.path().join("workspace-mcp09");
    fs::create_dir_all(ws.join(".epsilon")).expect("create .epsilon");

    let script = write_fake_mcp_server(tmp.path());
    let script_str = script.to_string_lossy().into_owned();

    write_mcp_json(
        &ws.join(".epsilon/mcp.json"),
        json!({
            "default_srv": { "command": "python3", "args": [&script_str, "--tag=default"] }
        }),
    );
    write_mcp_json(
        &ws.join("override.json"),
        json!({
            "override_only": { "command": "python3", "args": [&script_str, "--tag=override"] }
        }),
    );

    let state = init_isolated_daemon(tmp.path()).await;
    let ws_str = ws.to_string_lossy().into_owned();

    // 1. Warm workspace W before any Project exists -> sees `default_srv`, NOT `override_only`.
    assert_eq!(
        list_server_names(&state, Some(&ws_str)).await,
        BTreeSet::from(["default_srv".into()])
    );
    let (default_pid_1, default_tag_1) = call_whoami(&state, Some(&ws_str), "default_srv").await;
    assert_eq!(default_tag_1, "default");

    // 2. Create Project for W with `mcp_config_path: "override.json"` (NO project.update!).
    rpc_call(
        &state,
        "project.create",
        json!({
            "slug": "proj-mcp09",
            "repo_path": &ws_str,
            "mcp_config_path": "override.json",
        }),
    )
    .await
    .expect("project.create must succeed");

    // Cached pool must have been invalidated & old `default_srv` stopped immediately.
    assert!(
        !pid_is_alive(default_pid_1),
        "default_srv from invalidated pool must be shut down on project.create"
    );
    assert_eq!(
        list_server_names(&state, Some(&ws_str)).await,
        BTreeSet::from(["override_only".into()]),
        "project.create must activate override.json immediately"
    );
    let (override_pid, override_tag) = call_whoami(&state, Some(&ws_str), "override_only").await;
    assert_eq!(override_tag, "override");

    // 3. Delete Project -> override pool must be invalidated & stopped immediately.
    rpc_call(&state, "project.delete", json!({ "slug": "proj-mcp09" }))
        .await
        .expect("project.delete must succeed");

    assert!(
        !pid_is_alive(override_pid),
        "override_only server must be shut down on project.delete"
    );
    assert_eq!(
        list_server_names(&state, Some(&ws_str)).await,
        BTreeSet::from(["default_srv".into()]),
        "project.delete must revert workspace to default .epsilon/mcp.json"
    );

    let override_err = rpc_call(
        &state,
        "mcp.call",
        json!({
            "server": "override_only",
            "tool": "whoami",
            "arguments": {},
            "workspace_path": &ws_str,
        }),
    )
    .await
    .expect_err("override_only must no longer launch after project.delete");
    assert!(
        override_err.message.contains("not configured"),
        "expected not configured error for override_only, got: {}",
        override_err.message
    );

    let (default_pid_2, default_tag_2) = call_whoami(&state, Some(&ws_str), "default_srv").await;
    assert_eq!(default_tag_2, "default");

    state.shutdown().await;
    assert!(!pid_is_alive(default_pid_2));
}

#[tokio::test]
async fn mcp10_project_update_invalidates_only_target_workspace_not_unrelated_workspaces() {
    let tmp = TempDir::new().expect("tempdir");
    let ws_a = tmp.path().join("proj-a");
    let ws_a_sibling = tmp.path().join("proj-a-sibling");
    let ws_b = tmp.path().join("workspace-b");
    fs::create_dir_all(ws_a.join(".epsilon")).expect("create A .epsilon");
    fs::create_dir_all(ws_a_sibling.join(".epsilon")).expect("create A-sibling .epsilon");
    fs::create_dir_all(ws_b.join(".epsilon")).expect("create B .epsilon");

    let script = write_fake_mcp_server(tmp.path());
    let script_str = script.to_string_lossy().into_owned();

    write_mcp_json(
        &ws_a.join(".epsilon/mcp.json"),
        json!({
            "srv_a": { "command": "python3", "args": [&script_str, "--tag=a-default"] }
        }),
    );
    write_mcp_json(
        &ws_a.join("alt.json"),
        json!({
            "srv_a": { "command": "python3", "args": [&script_str, "--tag=a-alt"] }
        }),
    );
    write_mcp_json(
        &ws_a_sibling.join(".epsilon/mcp.json"),
        json!({
            "srv_sib": { "command": "python3", "args": [&script_str, "--tag=sibling"] }
        }),
    );
    write_mcp_json(
        &ws_b.join(".epsilon/mcp.json"),
        json!({
            "srv_b": { "command": "python3", "args": [&script_str, "--tag=b"] }
        }),
    );

    let state = init_isolated_daemon(tmp.path()).await;
    let ws_a_str = ws_a.to_string_lossy().into_owned();
    let ws_a_sib_str = ws_a_sibling.to_string_lossy().into_owned();
    let ws_b_str = ws_b.to_string_lossy().into_owned();

    // Warm A, A-sibling (prefix-adjacent path!), and unrelated workspace B.
    let (a_pid_1, _) = call_whoami(&state, Some(&ws_a_str), "srv_a").await;
    let (sib_pid_1, _) = call_whoami(&state, Some(&ws_a_sib_str), "srv_sib").await;
    let (b_pid_1, _) = call_whoami(&state, Some(&ws_b_str), "srv_b").await;

    // 1. Create Project A -> must NOT disturb B or A-sibling!
    rpc_call(
        &state,
        "project.create",
        json!({
            "slug": "proj-a",
            "repo_path": &ws_a_str,
            "mcp_config_path": ".epsilon/mcp.json",
        }),
    )
    .await
    .expect("project.create proj-a");

    assert!(!pid_is_alive(a_pid_1), "A pool invalidated on create");
    assert!(pid_is_alive(b_pid_1), "B must survive Project A create");
    assert!(
        pid_is_alive(sib_pid_1),
        "A-sibling must survive Project A create (no prefix collision)"
    );
    let (a_pid_2, a_tag_2) = call_whoami(&state, Some(&ws_a_str), "srv_a").await;
    assert_ne!(a_pid_2, a_pid_1);
    assert_eq!(a_tag_2, "a-default");

    // 2. Repeat `project.update --mcp-config` with the SAME path on Project A -> B & A-sibling stay alive!
    rpc_call(
        &state,
        "project.update",
        json!({
            "slug": "proj-a",
            "mcp_config_path": ".epsilon/mcp.json",
        }),
    )
    .await
    .expect("project.update proj-a with same path");

    let (b_pid_2, _) = call_whoami(&state, Some(&ws_b_str), "srv_b").await;
    let (sib_pid_2, _) = call_whoami(&state, Some(&ws_a_sib_str), "srv_sib").await;
    assert_eq!(
        b_pid_2, b_pid_1,
        "unrelated Workspace B must keep its exact live server PID across Project A update"
    );
    assert_eq!(
        sib_pid_2, sib_pid_1,
        "prefix-adjacent A-sibling must keep its exact live server PID across Project A update"
    );

    // 3. Update Project A to a different mcp_config_path ("alt.json") -> A refreshes, B & A-sibling untouched!
    rpc_call(
        &state,
        "project.update",
        json!({
            "slug": "proj-a",
            "mcp_config_path": "alt.json",
        }),
    )
    .await
    .expect("project.update proj-a with alt.json");

    let (a_pid_3, a_tag_3) = call_whoami(&state, Some(&ws_a_str), "srv_a").await;
    assert_ne!(a_pid_3, a_pid_2);
    assert_eq!(a_tag_3, "a-alt");

    let (b_pid_3, _) = call_whoami(&state, Some(&ws_b_str), "srv_b").await;
    let (sib_pid_3, _) = call_whoami(&state, Some(&ws_a_sib_str), "srv_sib").await;
    assert_eq!(b_pid_3, b_pid_1, "B must stay on original PID");
    assert_eq!(sib_pid_3, sib_pid_1, "A-sibling must stay on original PID");

    // 4. Delete Project A -> B & A-sibling still keep their exact original PIDs!
    rpc_call(&state, "project.delete", json!({ "slug": "proj-a" }))
        .await
        .expect("project.delete proj-a");

    let (b_pid_4, _) = call_whoami(&state, Some(&ws_b_str), "srv_b").await;
    let (sib_pid_4, _) = call_whoami(&state, Some(&ws_a_sib_str), "srv_sib").await;
    assert_eq!(b_pid_4, b_pid_1, "B must survive Project A delete");
    assert_eq!(
        sib_pid_4, sib_pid_1,
        "A-sibling must survive Project A delete"
    );

    state.shutdown().await;
    assert!(!pid_is_alive(b_pid_1));
    assert!(!pid_is_alive(sib_pid_1));
    assert!(!pid_is_alive(a_pid_3));
}
