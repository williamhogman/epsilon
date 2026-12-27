//! Unit tests for `epsilon` CLI runtime helpers, bounded I/O, TUI hydration, drain, and transfer logic.

use std::fs;
use std::path::{Path, PathBuf};

use epsilon_proto::{SwarmTreeNode, WorkspaceMode};
use epsilon_tui::{AppState, ConnectionTarget};
use epsilon_web::WasmAssetSource;
use serde_json::{Value, json};

use super::daemon::{
    DrainOutcome, append_upgrade_log, daemon_tracing_use_ansi, drain_running_daemon,
};
use super::gemini::load_cache_create_payloads;
use super::session::read_bounded_tail_lines;
use super::transfer::{CpDirection, parse_cp_endpoints, parse_single_local_bundle_head};
use super::tui_web::{hydrate_tui_state, hydrate_tui_state_with_swarm, resolve_web_wasm_source};
use super::*;

#[test]
fn parse_duration_ms_handles_ms_humantime_and_rejects_invalid() {
    assert_eq!(parse_duration_ms("5000").unwrap(), 5_000);
    assert_eq!(parse_duration_ms("250ms").unwrap(), 250);
    assert_eq!(parse_duration_ms("10s").unwrap(), 10_000);
    assert_eq!(parse_duration_ms("5m").unwrap(), 300_000);
    assert_eq!(parse_duration_ms("2h").unwrap(), 7_200_000);
    assert_eq!(parse_duration_ms("1d").unwrap(), 86_400_000);
    assert_eq!(parse_duration_ms("1m30s").unwrap(), 90_000);
    assert_eq!(parse_duration_ms("1h2m3s4ms").unwrap(), 3_723_004);

    for bad in ["", "0", "0s", "-5s", "10w", "abc", "5m30", "ms"] {
        assert!(
            parse_duration_ms(bad).is_err(),
            "expected duration '{bad}' to fail closed"
        );
    }
}
#[test]
fn remote_mcp_workspace_omits_local_cwd_and_preserves_explicit_remote_path() {
    assert_eq!(resolve_mcp_workspace_path(true, None).unwrap(), None);
    assert_eq!(
        resolve_mcp_workspace_path(true, Some(Path::new("rel/remote/dir"))).unwrap(),
        Some("rel/remote/dir".to_owned())
    );
    assert!(resolve_mcp_workspace_path(false, None).unwrap().is_some());
}
#[test]
fn resolve_daemon_model_prefers_cli_flag_over_env_over_default() {
    assert_eq!(
        resolve_daemon_model_from(
            Some("gemini-4-neon".to_owned()),
            Some("gemini-4-carbon".to_owned()),
        ),
        Some("gemini-4-neon".to_owned())
    );
    assert_eq!(
        resolve_daemon_model_from(None, Some("gemini-4-carbon".to_owned())),
        Some("gemini-4-carbon".to_owned())
    );
    assert_eq!(resolve_daemon_model_from(None, None), None);
}
#[tokio::test]
async fn hydrate_tui_state_sets_warning_when_model_is_unconfigured() {
    use epsilon_tui::{ChannelTransport, ConnectionStatus, TransportError};

    async fn run_hydration(model_configured: bool, auth_err: Option<&str>) -> AppState {
        let (transport, mut handle) =
            ChannelTransport::pair(ConnectionStatus::connected(ConnectionTarget::Local));
        let info_payload = json!({
            "pid": 1234,
            "home_dir": "/tmp/eps",
            "socket_path": "/tmp/eps/daemon.sock",
            "model_configured": model_configured,
            "model_auth_error": auth_err,
        });
        let responder = tokio::spawn(async move {
            while let Some(call) = handle.rpc_rx.recv().await {
                let resp = match call.method.as_str() {
                    "daemon.info" => Ok(info_payload.clone()),
                    "session.list" => Ok(json!({ "sessions": [] })),
                    "session.create" => Ok(json!({ "session_id": "sess-hydrate" })),
                    "session.open" => Ok(json!({
                        "meta": {
                            "session_id": "sess-hydrate",
                            "project_key": "proj",
                            "workspace_path": "/tmp/ws",
                            "model": { "model": "gemini-4-neon", "thinking_level": "high" },
                            "created_at_ms": 1
                        },
                        "state": "idle",
                        "entries": [],
                        "tree_entries": [],
                        "running_tasks": [],
                        "last_seq": 0,
                        "prompt_templates": []
                    })),
                    "events.subscribe" => Ok(json!({ "subscribed": true })),
                    other => Err(TransportError::Rpc {
                        code: -32601,
                        message: format!("unexpected method {other}"),
                        data: None,
                    }),
                };
                let _ = call.reply.send(resp);
            }
        });

        let state = hydrate_tui_state(
            &transport,
            ConnectionTarget::Local,
            Some("/tmp/ws".to_owned()),
            None,
            None,
            &GeminiToolFlags::default(),
            false,
            None,
        )
        .await
        .expect("hydrate_tui_state");
        drop(transport);
        let _ = responder.await;
        state
    }

    let unconfigured =
        run_hydration(false, Some("configuration error: GEMINI_API_KEY missing")).await;
    let msg = unconfigured
        .status_message
        .as_deref()
        .expect("expected startup warning when model_configured is false");
    assert!(msg.contains("Warning:"), "got: {msg}");
    assert!(msg.contains("epsilon setup"), "got: {msg}");
    assert!(msg.contains("hot-reloads automatically"), "got: {msg}");
    assert!(!msg.contains("epsilon daemon stop"), "got: {msg}");

    let configured = run_hydration(true, None).await;
    assert!(
        configured.status_message.is_none(),
        "expected no startup warning when model_configured is true, got: {:?}",
        configured.status_message
    );
}
#[test]
fn cache_create_payload_loader_enforces_cumulative_bounds_empty_paths_and_regular_files() {
    let tmp = tempfile::TempDir::new().expect("tempdir");
    let small = tmp.path().join("small.txt");
    fs::write(&small, "123456").expect("write small");
    let sys_file = tmp.path().join("sys.txt");
    fs::write(&sys_file, "abcd").expect("write sys");

    // Exact boundary succeeds (4 + 6 + 6 = 16 bytes)
    let (sys, contents) = load_cache_create_payloads(
        None,
        Some(sys_file.to_str().unwrap()),
        std::slice::from_ref(&small),
        &["uvwxyz".to_owned()],
        16,
        io::empty(),
    )
    .expect("exact budget should succeed");
    assert_eq!(sys.as_deref(), Some("abcd"));
    assert_eq!(contents, vec![json!("123456"), json!("uvwxyz")]);

    // Cumulative over-budget across --system + --file fails closed with CliError::Usage
    let over_err = load_cache_create_payloads(
        Some("12345678901".to_owned()),
        None,
        std::slice::from_ref(&small),
        &[],
        16,
        io::empty(),
    )
    .expect_err("cumulative --system + --file over budget must fail closed");
    assert!(
        matches!(over_err, CliError::Usage(ref msg) if msg.contains("exceeds remaining cache create payload budget")),
        "unexpected err: {over_err:?}"
    );

    // Single oversized --system-file fails closed with CliError::Usage
    let big = tmp.path().join("big.txt");
    fs::write(&big, "0123456789abcdefX").expect("write big");
    let sys_big_err =
        load_cache_create_payloads(None, Some(big.to_str().unwrap()), &[], &[], 16, io::empty())
            .expect_err("oversized --system-file must fail closed");
    assert!(
        matches!(sys_big_err, CliError::Usage(ref msg) if msg.contains("exceeds remaining cache create payload budget")),
        "unexpected err: {sys_big_err:?}"
    );

    // Bounded stdin (`--system-file -`): even an infinite reader fails closed promptly!
    let stdin_over = load_cache_create_payloads(None, Some("-"), &[], &[], 16, io::repeat(b'a'))
        .expect_err("oversized stdin must fail closed without reading unboundedly");
    assert!(
        matches!(stdin_over, CliError::Usage(ref msg) if msg.contains("exceeded remaining cache create payload budget")),
        "unexpected err: {stdin_over:?}"
    );

    // Valid bounded stdin succeeds
    let (stdin_sys, _) = load_cache_create_payloads(
        None,
        Some("-"),
        &[],
        &[],
        16,
        io::Cursor::new(b"hello stdin"),
    )
    .expect("bounded stdin should succeed");
    assert_eq!(stdin_sys.as_deref(), Some("hello stdin"));

    // Empty paths fail closed with CliError::Usage
    for empty in ["", "   "] {
        let err_sys = load_cache_create_payloads(None, Some(empty), &[], &[], 16, io::empty())
            .expect_err("empty --system-file must fail closed");
        assert!(
            matches!(err_sys, CliError::Usage(ref msg) if msg.contains("must not be empty")),
            "unexpected err: {err_sys:?}"
        );

        let err_file =
            load_cache_create_payloads(None, None, &[PathBuf::from(empty)], &[], 16, io::empty())
                .expect_err("empty --file must fail closed");
        assert!(
            matches!(err_file, CliError::Usage(ref msg) if msg.contains("must not be empty")),
            "unexpected err: {err_file:?}"
        );
    }

    // Directory fails closed with CliError::Usage
    let dir_err = load_cache_create_payloads(
        None,
        None,
        &[tmp.path().to_path_buf()],
        &[],
        16,
        io::empty(),
    )
    .expect_err("directory --file must fail closed");
    assert!(
        matches!(dir_err, CliError::Usage(ref msg) if msg.contains("regular file")),
        "unexpected err: {dir_err:?}"
    );

    // Invalid UTF-8 file fails closed with CliError::Usage
    let non_utf8 = tmp.path().join("bin.dat");
    fs::write(&non_utf8, [0xFF, 0xFE, 0x00]).expect("write non-utf8");
    let utf8_err = load_cache_create_payloads(None, None, &[non_utf8], &[], 16, io::empty())
        .expect_err("non-UTF-8 --file must fail closed");
    assert!(
        matches!(utf8_err, CliError::Usage(ref msg) if msg.contains("not valid UTF-8")),
        "unexpected err: {utf8_err:?}"
    );
}
#[cfg(unix)]
#[test]
fn cache_create_payload_loader_rejects_fifo_and_symlink_to_fifo_and_accepts_regular_symlink() {
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt;
    use std::os::unix::fs::symlink;

    let tmp = tempfile::TempDir::new().expect("tempdir");
    let fifo = tmp.path().join("cache.fifo");
    let c_fifo = CString::new(fifo.as_os_str().as_bytes()).expect("CString");
    // SAFETY: c_fifo is a valid NUL-terminated path pointer for mkfifo(2).
    assert_eq!(unsafe { libc::mkfifo(c_fifo.as_ptr(), 0o600) }, 0);

    let fifo_link = tmp.path().join("cache-fifo-link");
    symlink(&fifo, &fifo_link).expect("symlink to fifo");

    for bad_path in [&fifo, &fifo_link] {
        let err_file = load_cache_create_payloads(
            None,
            None,
            std::slice::from_ref(bad_path),
            &[],
            1024,
            io::empty(),
        )
        .expect_err("FIFO --file must fail closed without blocking");
        assert!(
            matches!(err_file, CliError::Usage(ref msg) if msg.contains("regular file")),
            "unexpected err: {err_file:?}"
        );

        let err_sys = load_cache_create_payloads(
            None,
            Some(bad_path.to_str().unwrap()),
            &[],
            &[],
            1024,
            io::empty(),
        )
        .expect_err("FIFO --system-file must fail closed without blocking");
        assert!(
            matches!(err_sys, CliError::Usage(ref msg) if msg.contains("regular file")),
            "unexpected err: {err_sys:?}"
        );
    }

    // Symlink to regular file succeeds cleanly
    let regular = tmp.path().join("regular.txt");
    fs::write(&regular, "symlinked prefix").expect("write regular");
    let regular_link = tmp.path().join("regular-link.txt");
    symlink(&regular, &regular_link).expect("symlink to regular");

    let (_, contents) =
        load_cache_create_payloads(None, None, &[regular_link], &[], 1024, io::empty())
            .expect("symlink to regular file should succeed");
    assert_eq!(contents, vec![json!("symlinked prefix")]);
}
#[test]
fn read_bounded_tail_lines_handles_normal_large_missing_and_non_regular_files() {
    let tmp = tempfile::TempDir::new().expect("tempdir");

    // Missing file -> Ok(None)
    let missing = tmp.path().join("does-not-exist.log");
    assert_eq!(
        read_bounded_tail_lines(&missing, 5, 1024).expect("missing file"),
        None
    );

    // Normal multi-line log
    let log = tmp.path().join("task.log");
    let content: String = (1..=10).map(|i| format!("line-{i}\n")).collect();
    fs::write(&log, &content).expect("write log");
    assert_eq!(
        read_bounded_tail_lines(&log, 3, 4096).expect("tail 3"),
        Some(vec![
            "line-8".to_owned(),
            "line-9".to_owned(),
            "line-10".to_owned(),
        ])
    );
    // Requesting more lines than present returns all lines cleanly.
    assert_eq!(
        read_bounded_tail_lines(&log, 50, 4096)
            .expect("tail 50")
            .unwrap()
            .len(),
        10
    );

    // Large file exceeding max_bytes window reads only bounded tail without partial first line.
    let big = tmp.path().join("big.log");
    let big_content: String = (1..=200)
        .map(|i| format!("entry-{i:04}-payload-0123456789\n"))
        .collect();
    fs::write(&big, &big_content).expect("write big log");
    let bounded = read_bounded_tail_lines(&big, 5, 256)
        .expect("bounded tail")
        .expect("some lines");
    assert_eq!(
        bounded,
        vec![
            "entry-0196-payload-0123456789",
            "entry-0197-payload-0123456789",
            "entry-0198-payload-0123456789",
            "entry-0199-payload-0123456789",
            "entry-0200-payload-0123456789",
        ]
    );

    // Directory fails closed with CliError::Usage.
    let dir_err =
        read_bounded_tail_lines(tmp.path(), 5, 1024).expect_err("directory must fail closed");
    assert!(
        matches!(dir_err, CliError::Usage(ref msg) if msg.contains("regular file")),
        "unexpected err: {dir_err:?}"
    );
}
#[tokio::test]
async fn hydrate_tui_state_forwards_persistent_mode_only_when_enabled() {
    use epsilon_tui::{ChannelTransport, ConnectionStatus, TransportError};

    async fn capture_calls(
        explicit_session: Option<&str>,
        persistent: bool,
        direnv_mode: Option<epsilon_proto::DirenvMode>,
    ) -> Vec<(String, Value)> {
        let (transport, mut handle) =
            ChannelTransport::pair(ConnectionStatus::connected(ConnectionTarget::Local));
        let responder = tokio::spawn(async move {
            let mut seen = Vec::new();
            while let Some(call) = handle.rpc_rx.recv().await {
                seen.push((call.method.clone(), call.params.clone()));
                let resp = match call.method.as_str() {
                    "daemon.info" => Ok(json!({
                        "pid": 1234,
                        "home_dir": "/tmp/eps",
                        "socket_path": "/tmp/eps/daemon.sock",
                        "model_configured": true,
                    })),
                    "session.list" => Ok(json!({ "sessions": [] })),
                    "session.create" => Ok(json!({ "session_id": "sess-fresh" })),
                    "session.set_tools" => Ok(json!({ "ok": true })),
                    "session.open" => Ok(json!({
                        "meta": {
                            "session_id": "sess-fresh",
                            "project_key": "proj",
                            "workspace_path": "/tmp/ws",
                            "model": { "model": "gemini-4-neon", "thinking_level": "high" },
                            "created_at_ms": 1
                        },
                        "state": "idle",
                        "entries": [],
                        "tree_entries": [],
                        "running_tasks": [],
                        "last_seq": 0,
                        "prompt_templates": []
                    })),
                    "events.subscribe" => Ok(json!({ "subscribed": true })),
                    other => Err(TransportError::Rpc {
                        code: -32601,
                        message: format!("unexpected method {other}"),
                        data: None,
                    }),
                };
                let _ = call.reply.send(resp);
            }
            seen
        });

        let _ = hydrate_tui_state(
            &transport,
            ConnectionTarget::Local,
            Some("/tmp/ws".to_owned()),
            explicit_session,
            None,
            &GeminiToolFlags::default(),
            persistent,
            direnv_mode,
        )
        .await
        .expect("hydrate_tui_state");
        drop(transport);
        responder.await.expect("responder join")
    }

    // Fresh session with persistent=true and direnv_mode=Some(On) sends both on `session.create`.
    let calls_create_on = capture_calls(None, true, Some(epsilon_proto::DirenvMode::On)).await;
    let create_params = calls_create_on
        .iter()
        .find(|(m, _)| m == "session.create")
        .map(|(_, p)| p)
        .expect("session.create call");
    assert_eq!(create_params["persistent_mode"], json!(true));
    assert_eq!(create_params["direnv_mode"], json!("on"));

    // Fresh session with persistent=false and direnv_mode=None omits both.
    let calls_create_off = capture_calls(None, false, None).await;
    let create_params_off = calls_create_off
        .iter()
        .find(|(m, _)| m == "session.create")
        .map(|(_, p)| p)
        .expect("session.create call");
    assert!(create_params_off.get("persistent_mode").is_none());
    assert!(create_params_off.get("direnv_mode").is_none());

    // Resumed session with persistent=true sends `"persistent_mode": true` on `session.set_tools`.
    let calls_resume_on = capture_calls(Some("sess-existing"), true, None).await;
    let tools_params = calls_resume_on
        .iter()
        .find(|(m, _)| m == "session.set_tools")
        .map(|(_, p)| p)
        .expect("session.set_tools call");
    assert_eq!(tools_params["persistent_mode"], json!(true));

    // Resumed session with explicit direnv_mode forwards `"direnv_mode"` on `session.set_tools`.
    let calls_resume_direnv =
        capture_calls(Some("sess-existing"), false, Some(DirenvMode::Auto)).await;
    let direnv_params = calls_resume_direnv
        .iter()
        .find(|(m, _)| m == "session.set_tools")
        .map(|(_, p)| p)
        .expect("session.set_tools call for direnv");
    assert_eq!(direnv_params["direnv_mode"], json!("auto"));
}
#[test]
fn daemon_tracing_disables_ansi_when_stderr_is_not_a_tty() {
    assert!(!daemon_tracing_use_ansi(false));
    assert!(daemon_tracing_use_ansi(true));
}
#[cfg(unix)]
#[tokio::test]
async fn drain_running_daemon_fails_closed_on_cancelled_and_non_drained_without_force() {
    use epsilon_proto::{RpcRequest, RpcResponse, ServerFrame};
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
    use tokio::net::UnixListener;

    async fn run_mock_drain(
        drain_reply: Value,
        force: bool,
    ) -> (CliResult<DrainOutcome>, Vec<(String, Value)>) {
        let dir = tempfile::TempDir::new().expect("tempdir");
        let sock = dir.path().join("mock-daemon.sock");
        let listener = UnixListener::bind(&sock).expect("bind mock unix socket");

        let server = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.expect("accept");
            let (reader, mut writer) = stream.into_split();
            let mut lines = BufReader::new(reader).lines();
            let mut calls = Vec::new();
            while let Ok(Some(line)) = lines.next_line().await {
                let req: RpcRequest = serde_json::from_str(&line).expect("parse RpcRequest");
                let is_cancel = req
                    .params
                    .get("cancel_drain")
                    .and_then(Value::as_bool)
                    .unwrap_or(false);
                calls.push((req.method.clone(), req.params.clone()));
                let payload = if is_cancel {
                    json!({
                        "drained": false,
                        "timed_out": false,
                        "cancelled": true,
                        "draining": false,
                        "active_turns": 0,
                        "running_tasks": 0,
                        "revive_count": 0,
                    })
                } else {
                    drain_reply.clone()
                };
                let frame = ServerFrame::Response(RpcResponse::ok(req.id, payload));
                let mut encoded = serde_json::to_string(&frame).expect("encode frame");
                encoded.push('\n');
                writer.write_all(encoded.as_bytes()).await.expect("write");
                writer.flush().await.expect("flush");
            }
            calls
        });

        let result = drain_running_daemon(&sock, 250, force).await;
        let calls = server.await.expect("mock server join");
        (result, calls)
    }

    // 1. Concurrent cancel (`cancelled: true`): must fail closed IMMEDIATELY even with
    //    `force = true`, and must NOT send a redundant `cancel_drain` RPC.
    for force in [false, true] {
        let (res, calls) = run_mock_drain(
            json!({
                "drained": false,
                "timed_out": false,
                "cancelled": true,
                "draining": false,
                "active_turns": 1,
                "running_tasks": 0,
                "revive_count": 0,
            }),
            force,
        )
        .await;
        let err = res.expect_err("cancelled drain must fail closed");
        assert!(
            err.to_string().contains("cancelled"),
            "expected cancelled error message, got: {err}"
        );
        assert_eq!(
            calls.len(),
            1,
            "cancelled drain must not send a second cancel_drain RPC (force={force}): {calls:?}"
        );
    }

    // 2. Unexpected non-drained response (`drained: false, timed_out: false, cancelled: false`)
    //    without `--force`: must send `cancel_drain: true` and fail closed.
    let (res, calls) = run_mock_drain(
        json!({
            "drained": false,
            "timed_out": false,
            "active_turns": 1,
            "running_tasks": 0,
            "revive_count": 0,
        }),
        false,
    )
    .await;
    assert!(res.is_err(), "!drained && !force must fail closed");
    assert_eq!(
        calls.len(),
        2,
        "must call cancel_drain before failing closed"
    );
    assert_eq!(calls[1].0, "daemon.drain");
    assert_eq!(calls[1].1["cancel_drain"], json!(true));

    // 3. Timed-out drain without `--force`: must cancel drain and fail closed.
    let (res, calls) = run_mock_drain(
        json!({
            "drained": false,
            "timed_out": true,
            "active_turns": 0,
            "running_tasks": 1,
            "revive_count": 0,
        }),
        false,
    )
    .await;
    assert!(res.is_err(), "timed_out && !force must fail closed");
    assert_eq!(calls.len(), 2);
    assert_eq!(calls[1].1["cancel_drain"], json!(true));

    // 4. Timed-out drain WITH `--force`: proceeds without cancelling drain.
    let (res, calls) = run_mock_drain(
        json!({
            "drained": false,
            "timed_out": true,
            "active_turns": 0,
            "running_tasks": 1,
            "revive_count": 2,
        }),
        true,
    )
    .await;
    let outcome = res.expect("timed_out with force should succeed");
    assert!(!outcome.drained);
    assert_eq!(outcome.revive_count, 2);
    assert_eq!(calls.len(), 1);
}
#[test]
fn format_swarm_tree_renders_deterministic_ascii_hierarchy() {
    let tree = SwarmTreeNode {
        name: "coordinator".to_owned(),
        parent: None,
        depth: 0,
        state: epsilon_proto::MemberState::Waiting,
        model: "gemini-4-neon".to_owned(),
        workspace_mode: WorkspaceMode::Inherit,
        branch: None,
        session_id: SessionId::from("sess-coord"),
        children: vec![
            SwarmTreeNode {
                name: "worker-a".to_owned(),
                parent: Some("coordinator".to_owned()),
                depth: 1,
                state: epsilon_proto::MemberState::Working,
                model: "gemini-4-neon".to_owned(),
                workspace_mode: WorkspaceMode::Worktree,
                branch: Some("epsilon/worker-a".to_owned()),
                session_id: SessionId::from("sess-a"),
                children: vec![SwarmTreeNode {
                    name: "helper-1".to_owned(),
                    parent: Some("worker-a".to_owned()),
                    depth: 2,
                    state: epsilon_proto::MemberState::Waiting,
                    model: "gemini-4-neon".to_owned(),
                    workspace_mode: WorkspaceMode::Inherit,
                    branch: None,
                    session_id: SessionId::from("sess-h1"),
                    children: Vec::new(),
                }],
            },
            SwarmTreeNode {
                name: "worker-b".to_owned(),
                parent: Some("coordinator".to_owned()),
                depth: 1,
                state: epsilon_proto::MemberState::Stopped,
                model: "gpt-6.3-astra".to_owned(),
                workspace_mode: WorkspaceMode::Fork,
                branch: Some("epsilon/worker-b".to_owned()),
                session_id: SessionId::from("sess-b"),
                children: Vec::new(),
            },
        ],
    };
    let rendered = format_swarm_tree(&tree);
    assert_eq!(
        rendered,
        concat!(
            "coordinator [waiting] depth=0 model=gemini-4-neon mode=Inherit branch=- session=sess-coord
",
            "|-- worker-a [working] depth=1 model=gemini-4-neon mode=Worktree branch=epsilon/worker-a session=sess-a
",
            "|   `-- helper-1 [waiting] depth=2 model=gemini-4-neon mode=Inherit branch=- session=sess-h1
",
            "`-- worker-b [stopped] depth=1 model=gpt-6.3-astra mode=Fork branch=epsilon/worker-b session=sess-b
",
        )
    );
}
#[test]
fn resolve_web_wasm_source_enforces_explicit_validation_and_candidate_order() {
    let tmp = tempfile::tempdir().unwrap();
    let valid_bytes = b"\0asm\x01\x00\x00\x00";

    // 1. Explicit missing path fails closed with Usage error.
    let missing = tmp.path().join("nope.wasm");
    assert!(matches!(
        resolve_web_wasm_source(Some(&missing), None),
        Err(CliError::Usage(_))
    ));

    // 2. Explicit invalid magic fails closed with Usage error.
    let bad_wasm = tmp.path().join("bad.wasm");
    fs::write(&bad_wasm, b"not-wasm").unwrap();
    assert!(matches!(
        resolve_web_wasm_source(Some(&bad_wasm), None),
        Err(CliError::Usage(_))
    ));

    // 3. Explicit valid path succeeds.
    let good_wasm = tmp.path().join("good.wasm");
    fs::write(&good_wasm, valid_bytes).unwrap();
    let (src, loaded) = resolve_web_wasm_source(Some(&good_wasm), None).unwrap();
    assert!(loaded);
    assert!(matches!(src, WasmAssetSource::FilePath(p) if p == good_wasm));

    // 4. Auto-discovery checks <exe_dir>, <exe_dir>/../..., <exe_dir>/../../... in order.
    let exe_dir = tmp.path().join("target/debug/deps");
    fs::create_dir_all(&exe_dir).unwrap();

    // None present -> Unavailable, wasm_loaded = false.
    let (src, loaded) = resolve_web_wasm_source(None, Some(&exe_dir)).unwrap();
    assert!(!loaded);
    assert!(matches!(src, WasmAssetSource::Unavailable));

    // Grandparent candidate (<exe_dir>/../../wasm32-unknown-unknown/release/epsilon_web_ui.wasm).
    let gp_wasm = tmp
        .path()
        .join("target/wasm32-unknown-unknown/release/epsilon_web_ui.wasm");
    fs::create_dir_all(gp_wasm.parent().unwrap()).unwrap();
    fs::write(&gp_wasm, valid_bytes).unwrap();
    let (src, loaded) = resolve_web_wasm_source(None, Some(&exe_dir)).unwrap();
    assert!(loaded);
    assert!(matches!(src, WasmAssetSource::FilePath(p) if p == gp_wasm));

    // Parent candidate overrides grandparent.
    let parent_wasm = tmp
        .path()
        .join("target/debug/wasm32-unknown-unknown/release/epsilon_web_ui.wasm");
    fs::create_dir_all(parent_wasm.parent().unwrap()).unwrap();
    fs::write(&parent_wasm, valid_bytes).unwrap();
    let (src, loaded) = resolve_web_wasm_source(None, Some(&exe_dir)).unwrap();
    assert!(loaded);
    assert!(matches!(src, WasmAssetSource::FilePath(p) if p == parent_wasm));

    // Installed share candidate (<exe_dir>/../share/epsilon/epsilon_web_ui.wasm) overrides parent target dir.
    let share_wasm = tmp
        .path()
        .join("target/debug/share/epsilon/epsilon_web_ui.wasm");
    fs::create_dir_all(share_wasm.parent().unwrap()).unwrap();
    fs::write(&share_wasm, valid_bytes).unwrap();
    let (src, loaded) = resolve_web_wasm_source(None, Some(&exe_dir)).unwrap();
    assert!(loaded);
    assert!(matches!(src, WasmAssetSource::FilePath(p) if p == share_wasm));

    // Sibling candidate overrides share candidate.
    let sibling_wasm = exe_dir.join("epsilon_web_ui.wasm");
    fs::write(&sibling_wasm, valid_bytes).unwrap();
    let (src, loaded) = resolve_web_wasm_source(None, Some(&exe_dir)).unwrap();
    assert!(loaded);
    assert!(matches!(src, WasmAssetSource::FilePath(p) if p == sibling_wasm));
}
#[test]
fn resolve_web_wasm_source_discovers_fhs_share_path_and_rejects_invalid_magic() {
    let tmp = tempfile::tempdir().unwrap();
    let bin_dir = tmp.path().join("bin");
    fs::create_dir_all(&bin_dir).unwrap();
    // Simulate installed binary at <root>/bin/epsilon.
    let exe_path = bin_dir.join("epsilon");
    fs::write(&exe_path, b"").unwrap();
    let exe_dir = exe_path.parent().unwrap();

    let share_wasm = tmp.path().join("share/epsilon/epsilon_web_ui.wasm");
    fs::create_dir_all(share_wasm.parent().unwrap()).unwrap();

    // Invalid magic fails closed (Unavailable, wasm_loaded = false).
    fs::write(&share_wasm, b"not-wasm").unwrap();
    let (src, loaded) = resolve_web_wasm_source(None, Some(exe_dir)).unwrap();
    assert!(!loaded);
    assert!(matches!(src, WasmAssetSource::Unavailable));

    // Valid WASM magic (\0asm) is discovered from <root>/share/epsilon/epsilon_web_ui.wasm.
    fs::write(&share_wasm, b"\0asm\x01\x00\x00\x00").unwrap();
    let (src, loaded) = resolve_web_wasm_source(None, Some(exe_dir)).unwrap();
    assert!(loaded);
    assert!(matches!(src, WasmAssetSource::FilePath(p) if p == share_wasm));
}
#[tokio::test]
async fn web_command_rejects_conflicting_transport_and_ssh_injection_fail_closed() {
    let conflict_cli =
        parse_cli_from(["epsilon", "--ssh", "remote-box", "--node", "orcrist", "web"]).unwrap();
    let conflict_err = run_cli(conflict_cli)
        .await
        .expect_err("--ssh + --node must fail closed for web");
    assert!(
        matches!(conflict_err, CliError::Usage(ref msg) if msg.contains("--node") && msg.contains("--ssh")),
        "unexpected conflict error: {conflict_err:?}"
    );

    let injected_cli = parse_cli_from(["epsilon", "--ssh", "-oProxyCommand=id", "web"]).unwrap();
    let injected_err = run_cli(injected_cli)
        .await
        .expect_err("injected SSH host must fail closed for web");
    assert!(
        matches!(
            injected_err,
            CliError::Ssh(crate::ssh::SshError::InvalidHost { .. })
        ),
        "unexpected injection error: {injected_err:?}"
    );
}
#[test]
fn parse_cp_endpoints_requires_exactly_one_remote_prefix_and_safe_rel_path() {
    assert!(matches!(
        parse_cp_endpoints("local.bin", "remote:dir/file.bin"),
        Ok(CpDirection::Upload {
            remote_rel: "dir/file.bin",
            ..
        })
    ));
    assert!(matches!(
        parse_cp_endpoints("remote:dir/file.bin", "local.bin"),
        Ok(CpDirection::Download {
            remote_rel: "dir/file.bin",
            ..
        })
    ));
    // Neither remote or both remote MUST fail closed.
    assert!(parse_cp_endpoints("a.bin", "b.bin").is_err());
    assert!(parse_cp_endpoints("remote:a.bin", "remote:b.bin").is_err());
    // Traversal and option injection in remote path MUST fail closed.
    assert!(parse_cp_endpoints("a.bin", "remote:../escape.bin").is_err());
    assert!(parse_cp_endpoints("remote:/etc/passwd", "out.bin").is_err());
    assert!(parse_cp_endpoints("a.bin", "remote:-flag").is_err());
}
#[tokio::test]
async fn ssh_key_without_ssh_host_fails_closed() {
    let cli = parse_cli_from(["epsilon", "--ssh-key", "/tmp/id_ed25519", "swarm", "list"])
        .expect("parse cli");
    let err = run_cli(cli)
        .await
        .expect_err("--ssh-key without --ssh must fail closed");
    assert!(
        matches!(err, CliError::Usage(ref msg) if msg.contains("--ssh-key")),
        "unexpected error: {err:?}"
    );
}
#[test]
fn parse_single_local_bundle_head_rejects_crafted_plus_oid_and_non_refs() {
    let oid = "0123456789abcdef0123456789abcdef01234567";
    assert_eq!(
        parse_single_local_bundle_head(format!("{oid} HEAD\n").as_bytes()).unwrap(),
        (oid.to_owned(), "HEAD".to_owned())
    );
    assert_eq!(
        parse_single_local_bundle_head(format!("{oid} refs/heads/main\n").as_bytes()).unwrap(),
        (oid.to_owned(), "refs/heads/main".to_owned())
    );
    for crafted_ref in [
        format!("+{oid}"),
        "+refs/heads/main".to_owned(),
        oid.to_owned(),
        "main".to_owned(),
        "HEAD~1".to_owned(),
        "^HEAD".to_owned(),
        "@".to_owned(),
        "refs/heads/foo.lock/bar".to_owned(),
    ] {
        let line = format!("{oid} {crafted_ref}\n");
        assert!(
            parse_single_local_bundle_head(line.as_bytes()).is_err(),
            "expected crafted local bundle head '{crafted_ref}' to be rejected"
        );
    }
}
#[cfg(unix)]
#[test]
fn append_upgrade_log_refuses_symlinks_and_fifo_without_touching_targets() {
    use std::os::unix::fs::{PermissionsExt, symlink};

    let temp = tempfile::TempDir::new().expect("tempdir");
    let victim_dir = temp.path().join("victim-dir");
    fs::create_dir(&victim_dir).expect("create victim_dir");
    fs::set_permissions(&victim_dir, fs::Permissions::from_mode(0o755))
        .expect("chmod victim_dir 0755");
    let victim_file = temp.path().join("victim.txt");
    fs::write(&victim_file, b"untouched").expect("write victim_file");
    fs::set_permissions(&victim_file, fs::Permissions::from_mode(0o644))
        .expect("chmod victim_file 0644");

    // Symlinked `<home>/logs` must not be followed or chmodded.
    let home_a = temp.path().join("home-a");
    fs::create_dir(&home_a).expect("create home_a");
    symlink(&victim_dir, home_a.join("logs")).expect("symlink logs");
    append_upgrade_log(&home_a.join("logs").join("upgrade.log"), "test", "payload");
    assert_eq!(
        fs::metadata(&victim_dir).unwrap().permissions().mode() & 0o777,
        0o755
    );
    assert!(!victim_dir.join("upgrade.log").exists());

    // Symlinked `<home>/logs/upgrade.log` must not be followed, appended, or chmodded.
    let home_b = temp.path().join("home-b");
    let logs_b = home_b.join("logs");
    fs::create_dir_all(&logs_b).expect("create logs_b");
    let log_link = logs_b.join("upgrade.log");
    symlink(&victim_file, &log_link).expect("symlink upgrade.log");
    append_upgrade_log(&log_link, "test", "payload");
    assert_eq!(
        fs::metadata(&victim_file).unwrap().permissions().mode() & 0o777,
        0o644
    );
    assert_eq!(fs::read(&victim_file).unwrap(), b"untouched");

    // FIFO must fail closed immediately without blocking.
    let fifo_path = logs_b.join("fifo.log");
    let fifo_cstr =
        std::ffi::CString::new(fifo_path.as_os_str().as_encoded_bytes()).expect("fifo CString");
    // SAFETY: `fifo_cstr` is a valid NUL-terminated path for POSIX `mkfifo`.
    assert_eq!(unsafe { libc::mkfifo(fifo_cstr.as_ptr(), 0o644) }, 0);
    append_upgrade_log(&fifo_path, "test", "payload");

    // Positive control: normal log file is written with 0600 inside 0700 dir.
    let normal_log = temp.path().join("home-c").join("logs").join("upgrade.log");
    append_upgrade_log(&normal_log, "ok", "k=v");
    let content = fs::read_to_string(&normal_log).expect("read normal_log");
    assert!(content.contains("stage=ok k=v"));
    assert_eq!(
        fs::metadata(&normal_log).unwrap().permissions().mode() & 0o777,
        0o600
    );
    assert_eq!(
        fs::metadata(normal_log.parent().unwrap())
            .unwrap()
            .permissions()
            .mode()
            & 0o777,
        0o700
    );
}

#[test]
fn resolve_iroh_relay_precedence_and_upgrade_preservation_and_validation() {
    use crate::connect::{DaemonEndpoints, daemon_autostart_args_with_options};
    use epsilon_bus::RelayConfig;

    // 1. Live daemon resolution: explicit --iroh-relay > $EPSILON_IROH_RELAY > default `public`.
    assert_eq!(
        resolve_daemon_iroh_relay_from(None, None).expect("default public"),
        RelayConfig::PublicDefault
    );
    assert_eq!(
        resolve_daemon_iroh_relay_from(None, Some("local")).expect("env local"),
        RelayConfig::DisabledLocalOnly
    );
    assert_eq!(
        resolve_daemon_iroh_relay_from(Some("public"), Some("local")).expect("cli wins over env"),
        RelayConfig::PublicDefault
    );
    let custom =
        resolve_daemon_iroh_relay_from(Some("https://relay.example.com:8443"), Some("local"))
            .expect("custom https relay");
    assert_eq!(custom.mode_str(), "https://relay.example.com:8443/");

    // 2. Fail-closed on invalid values in CLI or env.
    for bad in [
        "",
        "   ",
        "ftp://relay.example.com",
        "invalid-mode",
        "https://",
    ] {
        assert!(
            parse_iroh_relay_arg(bad).is_err(),
            "expected '{bad}' to fail closed"
        );
    }
    assert!(resolve_daemon_iroh_relay_from(None, Some("bogus")).is_err());

    // 3. Upgrade resolution: explicit --iroh-relay > $EPSILON_IROH_RELAY > running daemon mode > `public`.
    assert_eq!(
        resolve_upgrade_iroh_relay_from(None, None, Some("local")).expect("preserve running local"),
        RelayConfig::DisabledLocalOnly
    );
    assert_eq!(
        resolve_upgrade_iroh_relay_from(None, None, Some("https://relay.example.com/"))
            .expect("preserve running custom")
            .mode_str(),
        "https://relay.example.com/"
    );
    assert_eq!(
        resolve_upgrade_iroh_relay_from(None, None, None).expect("fallback to public"),
        RelayConfig::PublicDefault
    );
    assert_eq!(
        resolve_upgrade_iroh_relay_from(None, Some("local"), Some("public"))
            .expect("env overrides running daemon"),
        RelayConfig::DisabledLocalOnly
    );
    assert_eq!(
        resolve_upgrade_iroh_relay_from(Some("public"), Some("local"), Some("local"))
            .expect("cli overrides env and running daemon"),
        RelayConfig::PublicDefault
    );

    // 4. Autostart args pass `--iroh-relay=<mode>` explicitly when provided.
    let ep = DaemonEndpoints::resolve_from(
        Some(Path::new("/tmp/eps-home")),
        None,
        Some(Path::new("/tmp/eps-home/daemon.sock")),
        None,
    );
    let args = daemon_autostart_args_with_options(&ep, Some("gemini-4-neon"), Some("local"));
    assert!(
        args.contains(&std::ffi::OsString::from("--iroh-relay=local")),
        "expected --iroh-relay=local in {args:?}"
    );
}

#[cfg(unix)]
#[tokio::test]
async fn board_routing_and_post_visibility_runtime_mock_rpc() {
    use std::collections::BTreeSet;

    use epsilon_daemon::RpcClient;
    use epsilon_proto::{BoardEntry, RpcRequest, RpcResponse, ServerFrame};
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
    use tokio::net::UnixListener;

    use super::board_routing::ExplicitResponseKind;
    use super::board_v2::select_board_routing_reports;

    async fn with_dynamic_mock_rpc<H, F, Fut>(
        handler: H,
        f: F,
    ) -> (CliResult<()>, Vec<(String, Value)>)
    where
        H: Fn(&str, &Value) -> Value + Send + 'static,
        F: FnOnce(RpcClient) -> Fut,
        Fut: std::future::Future<Output = CliResult<()>>,
    {
        let dir = tempfile::TempDir::new().expect("tempdir");
        let sock = dir.path().join("mock-board-routing.sock");
        let listener = UnixListener::bind(&sock).expect("bind mock unix socket");

        let server = tokio::spawn(async move {
            let mut captured = Vec::new();
            let (stream, _) = listener.accept().await.expect("accept");
            let (reader, mut writer) = stream.into_split();
            let mut lines = BufReader::new(reader).lines();
            while let Ok(Some(line)) = lines.next_line().await {
                let req: RpcRequest = serde_json::from_str(&line).expect("parse RpcRequest");
                let reply = handler(&req.method, &req.params);
                captured.push((req.method.clone(), req.params.clone()));
                let frame = ServerFrame::Response(RpcResponse::ok(req.id, reply));
                let mut encoded = serde_json::to_string(&frame).expect("encode frame");
                encoded.push('\n');
                writer.write_all(encoded.as_bytes()).await.expect("write");
                writer.flush().await.expect("flush");
            }
            captured
        });

        let client = RpcClient::connect_unix(&sock)
            .await
            .expect("connect mock rpc");
        let res = f(client).await;
        let captured = server.await.expect("join mock server");
        (res, captured)
    }

    async fn with_capturing_mock_rpc<F, Fut>(
        reply: Value,
        f: F,
    ) -> (CliResult<()>, Vec<(String, Value)>)
    where
        F: FnOnce(RpcClient) -> Fut,
        Fut: std::future::Future<Output = CliResult<()>>,
    {
        with_dynamic_mock_rpc(move |_, _| reply.clone(), f).await
    }

    // #10 in `thr-synth` routed to worker-1 & worker-2.
    let synth_entry_10 = json!({
        "seq": 10,
        "swarm_id": "sw-synth",
        "from": "lead-alpha",
        "mentions": ["worker-1", "worker-2"],
        "body": "Assigning @worker-1 @worker-2 and noting `@worker-3`",
        "ts_ms": 1000,
        "op_id": "op-10",
        "kind": "message",
        "thread_id": "thr-synth",
        "is_resolved": false
    });
    // #11: Cross-thread direct causal reply to `op-10` from worker-1 (no `thread_id` set).
    // A single thread-filtered `board.list` would drop this; two-pass fetch captures it!
    let synth_entry_11 = json!({
        "seq": 11,
        "swarm_id": "sw-synth",
        "from": "worker-1",
        "mentions": ["lead-alpha"],
        "body": "Direct reply from worker-1",
        "ts_ms": 1010,
        "op_id": "op-11",
        "kind": "message",
        "reply_to": "op-10",
        "is_resolved": false
    });
    // #12: Later unlinked post from worker-2 (no `reply_to`, no `thread_id`).
    // MUST NOT clear worker-2 from `unconfirmed`!
    let synth_entry_12 = json!({
        "seq": 12,
        "swarm_id": "sw-synth",
        "from": "worker-2",
        "mentions": [],
        "body": "Unrelated status note from worker-2",
        "ts_ms": 1020,
        "op_id": "op-12",
        "kind": "message",
        "is_resolved": false
    });
    let all_rows = vec![
        synth_entry_10.clone(),
        synth_entry_11.clone(),
        synth_entry_12.clone(),
    ];

    let make_filtering_handler = |rows: Vec<Value>| {
        move |_method: &str, params: &Value| {
            let since = params.get("since_seq").and_then(Value::as_u64).unwrap_or(0);
            let tid = params.get("thread_id").and_then(Value::as_str);
            let filtered: Vec<Value> = rows
                .iter()
                .filter(|row| {
                    let seq_ok = row
                        .get("seq")
                        .and_then(Value::as_u64)
                        .is_some_and(|s| s > since);
                    let thread_ok = match tid {
                        Some(want) => row.get("thread_id").and_then(Value::as_str) == Some(want),
                        None => true,
                    };
                    seq_ok && thread_ok
                })
                .cloned()
                .collect();
            json!({
                "swarm_id": "sw-synth",
                "last_seq": 12,
                "entries": filtered,
                "messages": filtered,
            })
        }
    };

    // Verify semantic result directly on the exact same two-pass selection:
    // #10 sees cross-thread #11 (`ReplyTo` from worker-1) AND keeps worker-2 unconfirmed
    // despite unlinked #12!
    let typed_all: Vec<BoardEntry> = all_rows
        .iter()
        .map(|v| serde_json::from_value(v.clone()).expect("BoardEntry"))
        .collect();
    let thread_targets = BTreeSet::from([10u64]);
    let thread_reports =
        select_board_routing_reports(&typed_all, Some(&thread_targets), None, true, Some(1))
            .expect("two-pass thread pending report");
    assert_eq!(thread_reports.len(), 1);
    assert_eq!(thread_reports[0].seq, 10);
    assert_eq!(thread_reports[0].delivery.explicit_responses.len(), 1);
    assert_eq!(
        thread_reports[0].delivery.explicit_responses[0].member,
        "worker-1"
    );
    assert_eq!(
        thread_reports[0].delivery.explicit_responses[0].kind,
        ExplicitResponseKind::ReplyTo
    );
    assert_eq!(thread_reports[0].delivery.unconfirmed, vec!["worker-2"]);
    assert_eq!(thread_reports[0].delivery.later_unlinked_posts.len(), 1);
    assert_eq!(thread_reports[0].delivery.later_unlinked_posts[0].seq, 12);

    // 1. `board routing` valid calls in both text and --json modes with genuine mock filtering.
    for json_out in [false, true] {
        // `--thread thr-synth` MUST make two read-only `board.list` calls:
        // Pass 1 filtered by `thread_id: "thr-synth"`, Pass 2 unfiltered from `min_seq - 1` (9).
        let (res, calls) = with_dynamic_mock_rpc(
            make_filtering_handler(all_rows.clone()),
            |client| async move {
                run_board_v2_command(
                    &client,
                    BoardArgs {
                        json: json_out,
                        command: BoardCommands::Routing {
                            swarm: Some("sw-synth".to_owned()),
                            seq: None,
                            since: Some(5),
                            limit: Some(1),
                            thread: Some("thr-synth".to_owned()),
                            pending_only: true,
                        },
                    },
                )
                .await
            },
        )
        .await;
        res.expect("valid board routing with --thread must succeed");
        assert_eq!(calls.len(), 2, "expected two-pass board.list for --thread");
        assert_eq!(calls[0].0, "board.list");
        assert_eq!(calls[0].1["swarm_id"], json!("sw-synth"));
        assert_eq!(calls[0].1["include_resolutions"], json!(true));
        assert_eq!(calls[0].1["since_seq"], json!(5));
        assert_eq!(calls[0].1["thread_id"], json!("thr-synth"));
        assert_eq!(calls[1].0, "board.list");
        assert_eq!(calls[1].1["swarm_id"], json!("sw-synth"));
        assert_eq!(calls[1].1["include_resolutions"], json!(true));
        assert_eq!(calls[1].1["since_seq"], json!(9));
        assert!(
            calls[1].1.get("thread_id").is_none(),
            "pass 2 must omit thread_id so cross-thread causal responses are visible"
        );

        // Empty `--thread` match issues only Pass 1 (no redundant Pass 2) and succeeds.
        let (empty_thr_res, empty_thr_calls) = with_dynamic_mock_rpc(
            make_filtering_handler(all_rows.clone()),
            |client| async move {
                run_board_v2_command(
                    &client,
                    BoardArgs {
                        json: json_out,
                        command: BoardCommands::Routing {
                            swarm: Some("sw-synth".to_owned()),
                            seq: None,
                            since: None,
                            limit: None,
                            thread: Some("thr-empty".to_owned()),
                            pending_only: false,
                        },
                    },
                )
                .await
            },
        )
        .await;
        empty_thr_res.expect("empty --thread match must succeed cleanly");
        assert_eq!(empty_thr_calls.len(), 1);

        // `--seq 10` without `--thread` makes 1 call with `since_seq = 9`.
        let (seq_res, seq_calls) = with_dynamic_mock_rpc(
            make_filtering_handler(all_rows.clone()),
            |client| async move {
                run_board_v2_command(
                    &client,
                    BoardArgs {
                        json: json_out,
                        command: BoardCommands::Routing {
                            swarm: Some("sw-synth".to_owned()),
                            seq: Some(10),
                            since: None,
                            limit: None,
                            thread: None,
                            pending_only: false,
                        },
                    },
                )
                .await
            },
        )
        .await;
        seq_res.expect("valid board routing --seq 10 must succeed");
        assert_eq!(seq_calls.len(), 1);
        assert_eq!(seq_calls[0].0, "board.list");
        assert_eq!(seq_calls[0].1["since_seq"], json!(9));
        assert_eq!(seq_calls[0].1["include_resolutions"], json!(true));

        // `--seq 99` missing fails closed with CliError::Usage.
        let (missing_res, _) = with_dynamic_mock_rpc(
            make_filtering_handler(all_rows.clone()),
            |client| async move {
                run_board_v2_command(
                    &client,
                    BoardArgs {
                        json: json_out,
                        command: BoardCommands::Routing {
                            swarm: Some("sw-synth".to_owned()),
                            seq: Some(99),
                            since: None,
                            limit: None,
                            thread: None,
                            pending_only: false,
                        },
                    },
                )
                .await
            },
        )
        .await;
        let missing_err = missing_res.expect_err("missing --seq must fail closed");
        assert!(
            matches!(missing_err, CliError::Usage(_))
                && missing_err.to_string().contains("#99 not found"),
            "unexpected missing seq err: {missing_err}"
        );

        // Duplicate `seq` in `board.list` fails closed.
        let dup_reply = json!({
            "swarm_id": "sw-synth",
            "last_seq": 10,
            "entries": [synth_entry_10.clone(), synth_entry_10.clone()],
            "messages": [synth_entry_10.clone(), synth_entry_10.clone()],
        });
        let (dup_res, _) = with_capturing_mock_rpc(dup_reply, |client| async move {
            run_board_v2_command(
                &client,
                BoardArgs {
                    json: json_out,
                    command: BoardCommands::Routing {
                        swarm: Some("sw-synth".to_owned()),
                        seq: None,
                        since: None,
                        limit: None,
                        thread: None,
                        pending_only: false,
                    },
                },
            )
            .await
        })
        .await;
        let dup_err = dup_res.expect_err("duplicate seq must fail closed");
        assert!(
            dup_err.to_string().contains("duplicate board entry seq"),
            "unexpected duplicate seq err: {dup_err}"
        );

        // `--limit 0` fails closed before issuing any RPC.
        let (zero_limit_res, zero_calls) = with_dynamic_mock_rpc(
            make_filtering_handler(all_rows.clone()),
            |client| async move {
                run_board_v2_command(
                    &client,
                    BoardArgs {
                        json: json_out,
                        command: BoardCommands::Routing {
                            swarm: Some("sw-synth".to_owned()),
                            seq: None,
                            since: None,
                            limit: Some(0),
                            thread: None,
                            pending_only: false,
                        },
                    },
                )
                .await
            },
        )
        .await;
        assert!(matches!(zero_limit_res, Err(CliError::Usage(_))));
        assert!(zero_calls.is_empty(), "--limit 0 must fail before RPC");

        // Malformed `board.list` responses fail closed.
        for bad_payload in [
            json!({}),
            json!({ "entries": [{}] }),
            json!({ "entries": [synth_entry_10.clone(), {}] }),
            json!({ "entries": [synth_entry_10.clone()], "messages": [{}] }),
        ] {
            let (bad_res, _) = with_capturing_mock_rpc(bad_payload.clone(), |client| async move {
                run_board_v2_command(
                    &client,
                    BoardArgs {
                        json: json_out,
                        command: BoardCommands::Routing {
                            swarm: Some("sw-synth".to_owned()),
                            seq: None,
                            since: None,
                            limit: None,
                            thread: None,
                            pending_only: false,
                        },
                    },
                )
                .await
            })
            .await;
            let err = bad_res.expect_err("malformed board.list payload must fail closed");
            assert!(
                err.to_string().contains("board.list"),
                "expected board.list context in err: {err}"
            );
        }
    }

    // 2. `board post` v1 (legacy) and v2 paths in both text and --json modes.
    let v1_post_reply = json!({
        "message": {
            "seq": 20,
            "swarm_id": "sw-synth",
            "from": "lead-alpha",
            "mentions": ["lead-alpha"],
            "body": "Synthetic status: `@worker-1`, `@worker-2`, `@worker-3`, `@worker-4`",
            "ts_ms": 2000
        },
        "wake_ups": [
            { "member": "lead-alpha", "session_id": "sess-lead" }
        ]
    });
    let v2_post_reply = json!({
        "entry": {
            "seq": 21,
            "swarm_id": "sw-synth",
            "from": "lead-alpha",
            "mentions": ["worker-1"],
            "body": "Handoff for @worker-1\n```\n@worker-2\n```",
            "ts_ms": 2010,
            "op_id": "op-21",
            "kind": "handoff",
            "thread_id": "thr-synth"
        },
        "wake_ups": [
            { "member": "worker-1", "session_id": "sess-w1" }
        ]
    });

    for json_out in [false, true] {
        // Legacy v1 path
        let (v1_res, v1_calls) =
            with_capturing_mock_rpc(v1_post_reply.clone(), |client| async move {
                run_board_v2_command(
                    &client,
                    BoardArgs {
                        json: json_out,
                        command: BoardCommands::Post {
                            swarm: Some("sw-synth".to_owned()),
                            from: Some("lead-alpha".to_owned()),
                            delegated_by: None,
                            to: vec!["@lead-alpha".to_owned()],
                            urgent: false,
                            kind: None,
                            thread: None,
                            reply_to: None,
                            payload_json: None,
                            file: None,
                            message: vec![
                                "Synthetic status: `@worker-1`, `@worker-2`, `@worker-3`, `@worker-4`"
                                    .to_owned(),
                            ],
                        },
                    },
                )
                .await
            })
            .await;
        v1_res.expect("board post v1 path must succeed");
        assert_eq!(v1_calls.len(), 1);
        assert_eq!(v1_calls[0].0, "board.post");
        assert_eq!(v1_calls[0].1["swarm_id"], json!("sw-synth"));
        assert_eq!(v1_calls[0].1["to"], json!(["@lead-alpha"]));

        // v2 path
        let (v2_res, v2_calls) =
            with_capturing_mock_rpc(v2_post_reply.clone(), |client| async move {
                run_board_v2_command(
                    &client,
                    BoardArgs {
                        json: json_out,
                        command: BoardCommands::Post {
                            swarm: Some("sw-synth".to_owned()),
                            from: Some("lead-alpha".to_owned()),
                            delegated_by: None,
                            to: vec![],
                            urgent: false,
                            kind: Some("handoff".to_owned()),
                            thread: Some("thr-synth".to_owned()),
                            reply_to: None,
                            payload_json: None,
                            file: None,
                            message: vec!["Handoff for @worker-1\n```\n@worker-2\n```".to_owned()],
                        },
                    },
                )
                .await
            })
            .await;
        v2_res.expect("board post v2 path must succeed");
        assert_eq!(v2_calls.len(), 1);
        assert_eq!(v2_calls[0].0, "board.post");
        assert_eq!(v2_calls[0].1["kind"], json!("handoff"));
        assert_eq!(v2_calls[0].1["thread_id"], json!("thr-synth"));
    }
}

#[tokio::test]
async fn hydrate_tui_state_with_swarm_attaches_coordinator_session_and_subscribes_swarm() {
    use epsilon_tui::{ChannelTransport, ConnectionStatus, TransportError};

    let (transport, mut handle) =
        ChannelTransport::pair(ConnectionStatus::connected(ConnectionTarget::Local));
    let seen = std::sync::Arc::new(std::sync::Mutex::new(Vec::<(String, Value)>::new()));
    let seen_bg = std::sync::Arc::clone(&seen);
    let responder = tokio::spawn(async move {
        while let Some(call) = handle.rpc_rx.recv().await {
            seen_bg
                .lock()
                .unwrap()
                .push((call.method.clone(), call.params.clone()));
            let resp = match call.method.as_str() {
                "daemon.info" => Ok(json!({
                    "pid": 42,
                    "home_dir": "/tmp/eps",
                    "socket_path": "/tmp/eps/daemon.sock",
                    "model_configured": true,
                })),
                "session.list" => Ok(json!({ "sessions": [] })),
                "swarm.status" => Ok(json!({
                    "roster": {
                        "swarm_id": "sw-attach",
                        "title": "Attach Demo",
                        "base_repo_path": "/tmp/ws",
                        "created_at_ms": 1,
                        "members": {
                            "coordinator": {
                                "name": "coordinator",
                                "session_id": "sess-coord-99",
                                "state": "waiting",
                                "model": { "model": "gemini-4-neon", "thinking_level": "high" },
                                "workspace_mode": "inherit",
                                "workspace_path": "/tmp/ws",
                                "depth": 0,
                                "last_board_seq": 0
                            }
                        }
                    }
                })),
                "session.open" => Ok(json!({
                    "meta": {
                        "session_id": "sess-coord-99",
                        "project_key": "proj",
                        "workspace_path": "/tmp/ws",
                        "swarm_id": "sw-attach",
                        "agent_name": "coordinator",
                        "model": { "model": "gemini-4-neon", "thinking_level": "high" },
                        "created_at_ms": 1
                    },
                    "state": "idle",
                    "entries": [],
                    "tree_entries": [],
                    "running_tasks": [],
                    "last_seq": 0,
                    "prompt_templates": []
                })),
                "events.subscribe" => Ok(json!({ "subscribed": true })),
                other => Err(TransportError::Rpc {
                    code: -32601,
                    message: format!("unexpected method {other}"),
                    data: None,
                }),
            };
            let _ = call.reply.send(resp);
        }
    });

    let _state = hydrate_tui_state_with_swarm(
        &transport,
        ConnectionTarget::Local,
        Some("/tmp/ws".to_owned()),
        None,
        Some("sw-attach"),
        None,
        &GeminiToolFlags::default(),
        false,
        None,
    )
    .await
    .expect("hydrate_tui_state_with_swarm");
    drop(transport);
    let _ = responder.await;

    let calls = seen.lock().unwrap();
    assert!(
        calls
            .iter()
            .any(|(m, p)| m == "swarm.status" && p["swarm_id"] == json!("sw-attach"))
    );
    assert!(
        calls
            .iter()
            .any(|(m, p)| m == "session.open" && p["session_id"] == json!("sess-coord-99"))
    );
    assert!(calls.iter().any(|(m, p)| {
        m == "events.subscribe"
            && p["scope"] == json!(epsilon_proto::EventScope::Swarm(SwarmId::from("sw-attach")))
    }));
}
