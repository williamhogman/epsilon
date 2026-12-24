//! Exercise the real CLI against a private Unix socket with a readiness handshake.
#![cfg(unix)]

use std::collections::BTreeSet;
use std::fs;
use std::path::PathBuf;
use std::process::{Output, Stdio};
use std::time::Duration;

use clap::Parser;
use epsilon_cli::commands::Cli;
use epsilon_core::SessionTree;
use epsilon_daemon::{DaemonConfig, DaemonServer, RpcClient};
use epsilon_proto::{
    EntryId, EntryKind, ModelConfig, PromptMode, RpcRequest, RpcResponse, ServerFrame,
    SessionEntry, SessionId, SessionMeta,
};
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

#[tokio::test]
async fn cli_session_open_over_16mib_supports_summary_default_json_and_lossless_pagination() {
    const MAX_FRAME_BYTES: u64 = 16 * 1024 * 1024;

    // A worker's TMPDIR may already exceed the Unix socket path limit.
    let tmp = tempfile::tempdir_in("/tmp").expect("tempdir in /tmp");
    let home_dir = tmp.path().join("home");
    let ws_dir = tmp.path().join("ws");
    fs::create_dir_all(&ws_dir).expect("mkdir ws");

    // Seed session via real daemon, then overwrite session.jsonl with >16 MiB (581 entries).
    let seed = DaemonServer::bind(DaemonConfig::for_home_dir(&home_dir))
        .await
        .expect("bind seed daemon")
        .spawn();
    let seed_client = RpcClient::connect_unix(seed.socket_path())
        .await
        .expect("connect seed daemon");
    let created = seed_client
        .call(
            "session.create",
            json!({
                "workspace_path": ws_dir.to_string_lossy(),
                "title": "CLI >16MiB Paging E2E",
            }),
        )
        .await
        .expect("session.create");
    let sid = SessionId::from(created["session_id"].as_str().expect("session_id"));
    let session_path = PathBuf::from(created["session_path"].as_str().expect("session_path"));
    drop(seed_client);
    seed.shutdown().await.expect("shutdown seed daemon");

    let mut tree = SessionTree::new();
    let root_id = EntryId::from("e0");
    tree.append(SessionEntry {
        id: root_id.clone(),
        parent_id: None,
        ts_ms: 1_000,
        kind: EntryKind::SessionMeta(SessionMeta {
            session_id: sid.clone(),
            project_key: "proj-cli-e2e".to_owned(),
            workspace_path: ws_dir.to_string_lossy().into_owned(),
            title: Some("CLI >16MiB Paging E2E".to_owned()),
            model: ModelConfig::new("gemini-2.5-pro"),
            created_at_ms: 1_000,
            head_id: None,
            swarm_id: None,
            agent_name: None,
            is_reflector: false,
            direnv_mode: None,
        }),
        idempotency_key: None,
    })
    .expect("append root");
    let mut prev = root_id;
    let filler = "z".repeat(32 * 1024);
    for i in 1..=580usize {
        let id = EntryId::from(format!("e{i}"));
        tree.append(SessionEntry {
            id: id.clone(),
            parent_id: Some(prev),
            ts_ms: 1_000 + i as u64,
            kind: EntryKind::UserMessage {
                text: format!("cli-entry-{i}:{filler}"),
                mode: PromptMode::Normal,

                from: None,
                delegated_by: None,
            },
            idempotency_key: None,
        })
        .expect("append entry");
        prev = id;
    }
    let jsonl = tree.to_jsonl().expect("serialize session tree");
    fs::write(&session_path, &jsonl).expect("write >16 MiB session.jsonl");
    let file_len = fs::metadata(&session_path).expect("metadata").len();
    assert!(
        file_len > MAX_FRAME_BYTES,
        "fixture must exceed 16 MiB MAX_FRAME_BYTES, got {file_len} bytes"
    );
    let disk_tree = SessionTree::from_jsonl(&jsonl).expect("parse disk tree");

    let daemon = DaemonServer::bind(DaemonConfig::for_home_dir(&home_dir))
        .await
        .expect("bind daemon")
        .spawn();
    let sock = daemon.socket_path().to_path_buf();

    let run_cli = |args: Vec<String>| {
        let home_dir = home_dir.clone();
        let sock = sock.clone();
        async move {
            let child = Command::new(env!("CARGO_BIN_EXE_epsilon"))
                .env_clear()
                .env("HOME", &home_dir)
                .args(["--local", "--no-autostart", "--home"])
                .arg(&home_dir)
                .arg("--sock")
                .arg(&sock)
                .args(&args)
                .stdin(Stdio::null())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .kill_on_drop(true)
                .spawn()
                .expect("spawn epsilon CLI");
            let out = tokio::time::timeout(Duration::from_secs(20), child.wait_with_output())
                .await
                .expect("CLI command timed out")
                .expect("wait_with_output");
            success(out)
        }
    };

    // 1. Lightweight summary (`session open <id>`): succeeds without downloading transcript.
    let summary_stdout = run_cli(vec![
        "session".to_owned(),
        "open".to_owned(),
        sid.as_str().to_owned(),
    ])
    .await;
    assert_eq!(
        summary_stdout.trim(),
        format!(
            "session {} state=idle model=gemini-2.5-pro entries={}",
            sid,
            disk_tree.len()
        )
    );

    // 2. Default JSON (`session open <id> --json`): byte-bounded tail, no silent truncation.
    let default_json_stdout = run_cli(vec![
        "session".to_owned(),
        "open".to_owned(),
        sid.as_str().to_owned(),
        "--json".to_owned(),
    ])
    .await;
    let default_val: Value =
        serde_json::from_str(&default_json_stdout).expect("parse default session open json");
    assert_eq!(default_val["has_more"], json!(true));
    assert_eq!(default_val["truncated_by_bytes"], json!(true));
    assert_eq!(
        default_val["total_entries"].as_u64(),
        Some(disk_tree.len() as u64)
    );
    let default_entries: Vec<SessionEntry> =
        serde_json::from_value(default_val["entries"].clone()).expect("parse default entries");
    assert!(!default_entries.is_empty());
    assert!(default_entries.len() < disk_tree.len());
    assert_eq!(
        default_val["returned_entries"].as_u64(),
        Some(default_entries.len() as u64)
    );
    assert!(default_val["meta"].is_object());
    assert!(
        default_val["next_before_id"].as_str().is_some(),
        "byte-bounded default JSON must emit next_before_id"
    );

    // 3. Incremental pagination (`--tail-limit 200 [--before-entry-id <cursor>] --json`):
    //    reassembles all 581 entries with zero gaps and zero duplicates.
    let mut pages_rev: Vec<Vec<SessionEntry>> = Vec::new();
    let mut cursor: Option<String> = None;
    let mut seen_cursors = BTreeSet::new();
    let mut page_count = 0usize;

    loop {
        let mut args = vec![
            "session".to_owned(),
            "open".to_owned(),
            sid.as_str().to_owned(),
            "--tail-limit".to_owned(),
            "200".to_owned(),
            "--json".to_owned(),
        ];
        if let Some(ref before) = cursor {
            args.push("--before-entry-id".to_owned());
            args.push(before.clone());
        }
        let stdout = run_cli(args).await;
        let page: Value = serde_json::from_str(&stdout).expect("parse page json");
        page_count += 1;
        assert!(
            page.get("active_branch").is_none(),
            "paged CLI request passes include_active_branch=false"
        );
        let entries: Vec<SessionEntry> =
            serde_json::from_value(page["entries"].clone()).expect("parse page entries");
        assert!(
            !entries.is_empty(),
            "every page before root must make forward progress"
        );
        assert_eq!(
            page["returned_entries"].as_u64(),
            Some(entries.len() as u64)
        );
        pages_rev.push(entries);

        if page["has_more"] == json!(false) {
            assert!(page.get("next_before_id").is_none());
            break;
        }
        let next = page["next_before_id"]
            .as_str()
            .expect("next_before_id when has_more=true")
            .to_owned();
        assert!(
            seen_cursors.insert(next.clone()),
            "cursor must strictly advance (repeated '{next}')"
        );
        cursor = Some(next);
    }

    assert!(
        page_count >= 5,
        "18 MiB session at 4 MiB default budget must span >= 5 pages, got {page_count}"
    );

    let assembled: Vec<SessionEntry> = pages_rev.into_iter().rev().flatten().collect();
    let expected: Vec<SessionEntry> = disk_tree
        .active_branch()
        .expect("disk active branch")
        .into_iter()
        .cloned()
        .collect();
    assert_eq!(
        assembled.len(),
        expected.len(),
        "zero gaps, zero duplicates"
    );
    let unique_ids: BTreeSet<&str> = assembled.iter().map(|e| e.id.as_str()).collect();
    assert_eq!(unique_ids.len(), expected.len(), "zero duplicate entry IDs");
    for (got, want) in assembled.iter().zip(expected.iter()) {
        assert_eq!(got.id, want.id);
        assert_eq!(got.parent_id, want.parent_id);
        assert_eq!(got.ts_ms, want.ts_ms);
        assert_eq!(
            serde_json::to_value(&got.kind).unwrap(),
            serde_json::to_value(&want.kind).unwrap()
        );
    }

    daemon.shutdown().await.expect("shutdown daemon");
}
