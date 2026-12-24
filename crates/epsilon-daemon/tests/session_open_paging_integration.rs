//! Integration tests for `EPS-TRIAGE-005`: byte-bounded paginated `session.open` and
//! byte-bounded `events.subscribe` / `SnapshotCatchUp` over real 16 MiB framed Unix sockets
//! (zero live API calls `[D8]`).

use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::Duration;

use epsilon_core::SessionTree;
use epsilon_daemon::{DaemonConfig, DaemonServer, RpcClient};
use epsilon_proto::{
    DaemonEvent, EntryId, EntryKind, EventScope, ModelConfig, PromptMode, SessionEntry, SessionId,
    SessionMeta, SessionState,
};
use serde_json::{Value, json};
use tempfile::TempDir;

const MAX_FRAME_BYTES: u64 = 16 * 1024 * 1024;

/// Write a synthetic active-branch `session.jsonl` on disk strictly larger than `min_bytes`
/// and return `(session_path, disk_tree)`.
fn write_large_session_jsonl(
    session_path: &Path,
    session_id: &SessionId,
    workspace_path: &str,
    entry_payload_bytes: usize,
    entry_count: usize,
) -> SessionTree {
    let mut tree = SessionTree::new();
    let root_id = EntryId::from("e0");
    let meta = SessionMeta {
        session_id: session_id.clone(),
        project_key: "proj-paging-test".to_owned(),
        workspace_path: workspace_path.to_owned(),
        title: Some("Oversized CoS Session".to_owned()),
        model: ModelConfig::new("gemini-2.5-pro"),
        created_at_ms: 1_700_000_000_000,
        head_id: None,
        swarm_id: None,
        agent_name: None,
        is_reflector: false,
        direnv_mode: None,
    };
    tree.append(SessionEntry {
        id: root_id.clone(),
        parent_id: None,
        ts_ms: 1_700_000_000_000,
        kind: EntryKind::SessionMeta(meta),
        idempotency_key: None,
    })
    .expect("append root meta");

    let mut prev = root_id;
    let filler = "a".repeat(entry_payload_bytes);
    for i in 1..=entry_count {
        let id = EntryId::from(format!("e{i}"));
        let text = format!("entry-{i:04}:{filler}");
        tree.append(SessionEntry {
            id: id.clone(),
            parent_id: Some(prev.clone()),
            ts_ms: 1_700_000_000_000 + i as u64,
            kind: EntryKind::UserMessage {
                text,
                mode: PromptMode::Normal,

                from: None,
                delegated_by: None,
            },
            idempotency_key: None,
        })
        .expect("append user message");
        prev = id;
    }

    let jsonl = tree.to_jsonl().expect("serialize session tree");
    fs::write(session_path, &jsonl).expect("write session.jsonl");
    SessionTree::from_jsonl(&jsonl).expect("parse written session.jsonl")
}

async fn create_session_and_overwrite_jsonl(
    home_dir: &Path,
    workspace_dir: &Path,
    entry_payload_bytes: usize,
    entry_count: usize,
) -> (SessionId, PathBuf, SessionTree) {
    let cfg = DaemonConfig::for_home_dir(home_dir);
    let daemon = DaemonServer::bind(cfg).await.expect("bind seed").spawn();
    let client = RpcClient::connect_unix(daemon.socket_path())
        .await
        .expect("connect seed");
    let created = client
        .call(
            "session.create",
            json!({
                "workspace_path": workspace_dir.to_string_lossy(),
                "title": "Oversized CoS Session",
            }),
        )
        .await
        .expect("session.create");
    let sid = SessionId::from(created["session_id"].as_str().unwrap());
    let session_path = PathBuf::from(created["session_path"].as_str().unwrap());
    drop(client);
    daemon.shutdown().await.expect("shutdown seed");

    let disk_tree = write_large_session_jsonl(
        &session_path,
        &sid,
        &workspace_dir.to_string_lossy(),
        entry_payload_bytes,
        entry_count,
    );
    (sid, session_path, disk_tree)
}

#[tokio::test]
async fn session_open_over_16mib_paginates_cleanly_over_real_rpc_socket() {
    let tmp = TempDir::new().expect("tempdir");
    let home_dir = tmp.path().join("home");
    let ws_dir = tmp.path().join("ws");
    fs::create_dir_all(&ws_dir).expect("mkdir ws");

    // ~18 MiB across 580 entries (~32 KiB each) strictly exceeding MAX_FRAME_BYTES (16 MiB).
    let (sid, session_path, disk_tree) =
        create_session_and_overwrite_jsonl(&home_dir, &ws_dir, 32 * 1024, 580).await;
    let file_len = fs::metadata(&session_path).expect("metadata").len();
    assert!(
        file_len > MAX_FRAME_BYTES,
        "test fixture must exceed 16 MiB MAX_FRAME_BYTES, got {file_len} bytes"
    );

    let daemon = DaemonServer::bind(DaemonConfig::for_home_dir(&home_dir))
        .await
        .expect("bind daemon")
        .spawn();
    let client = RpcClient::connect_unix(daemon.socket_path())
        .await
        .expect("connect");

    // 1. Default `session.open` MUST succeed over real 16 MiB RPC framing with byte-bounded tail.
    let first_page = client
        .call("session.open", json!({ "session_id": sid }))
        .await
        .expect("default session.open must succeed on >16 MiB session");
    assert_eq!(first_page["has_more"], json!(true));
    assert_eq!(first_page["truncated_by_bytes"], json!(true));
    assert_eq!(
        first_page["total_entries"].as_u64(),
        Some(disk_tree.len() as u64)
    );
    let first_entries: Vec<SessionEntry> =
        serde_json::from_value(first_page["entries"].clone()).expect("parse first page entries");
    assert!(!first_entries.is_empty());
    assert!(first_entries.len() < disk_tree.len());
    assert_eq!(
        first_page["returned_entries"].as_u64(),
        Some(first_entries.len() as u64)
    );
    assert!(
        first_page["meta"].is_object(),
        "root meta must always be present even on bounded tail pages"
    );

    // 2. Paginate backwards from `next_before_id` until `has_more == false`.
    let mut pages_rev: Vec<Vec<SessionEntry>> = vec![first_entries];
    let mut cursor = first_page["next_before_id"]
        .as_str()
        .expect("next_before_id on first page")
        .to_owned();
    let mut seen_cursors = BTreeSet::from([cursor.clone()]);
    let mut page_count = 1usize;

    loop {
        let page = client
            .call(
                "session.open",
                json!({
                    "session_id": sid,
                    "before_entry_id": cursor,
                    "include_active_branch": false,
                }),
            )
            .await
            .expect("paginated session.open");
        page_count += 1;
        assert!(
            page.get("active_branch").is_none(),
            "include_active_branch=false must omit active_branch"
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
        cursor = next;
    }

    assert!(
        page_count >= 5,
        "18 MiB session at 4 MiB default budget must span multiple pages, got {page_count}"
    );

    // 3. Reassemble chronologically and verify EXACT 1:1 match with SessionTree::from_jsonl on disk!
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

    daemon.shutdown().await.expect("shutdown");
}

#[tokio::test]
async fn session_open_clamping_validation_small_branched_compat_and_oversized_single_entry() {
    let tmp = TempDir::new().expect("tempdir");
    let home_dir = tmp.path().join("home");
    let ws_dir = tmp.path().join("ws");
    fs::create_dir_all(&ws_dir).expect("mkdir ws");

    // A. Moderate session (20 entries of 4 KiB each) for tail_limit + max_bytes + cursor tests.
    let (sid, _path, disk_tree) =
        create_session_and_overwrite_jsonl(&home_dir, &ws_dir, 4 * 1024, 20).await;

    // B. Create a second session with an oversized single entry (> 15.5 MiB = 16,252,928 bytes) on disk.
    let (sid_huge, huge_path, _) =
        create_session_and_overwrite_jsonl(&home_dir, &ws_dir, 16_300_000, 1).await;
    assert!(
        fs::metadata(&huge_path).expect("huge meta").len() > 16_252_928,
        "oversized entry fixture must exceed 15.5 MiB hard budget"
    );

    let daemon = DaemonServer::bind(DaemonConfig::for_home_dir(&home_dir))
        .await
        .expect("bind daemon")
        .spawn();
    let client = RpcClient::connect_unix(daemon.socket_path())
        .await
        .expect("connect");

    // 1. `max_bytes: 0` fails closed with INVALID_PARAMS.
    let err_zero = client
        .call("session.open", json!({ "session_id": sid, "max_bytes": 0 }))
        .await
        .expect_err("max_bytes=0 must fail closed");
    assert!(
        err_zero.to_string().contains("max_bytes"),
        "unexpected error: {err_zero}"
    );

    // 2. Unknown `before_entry_id` fails closed even when `tail_limit == 0`.
    let err_missing = client
        .call(
            "session.open",
            json!({
                "session_id": sid,
                "before_entry_id": "nonexistent-entry",
                "tail_limit": 0,
            }),
        )
        .await
        .expect_err("unknown before_entry_id must fail closed");
    assert!(
        err_missing.to_string().contains("nonexistent-entry"),
        "unexpected error: {err_missing}"
    );

    // 3. `tail_limit` + tight `max_bytes` clamps below `tail_limit` with `truncated_by_bytes: true`.
    let clamped = client
        .call(
            "session.open",
            json!({
                "session_id": sid,
                "tail_limit": 15,
                "max_bytes": 16_384,
                "include_active_branch": false,
            }),
        )
        .await
        .expect("clamped session.open");
    assert_eq!(clamped["has_more"], json!(true));
    assert_eq!(clamped["truncated_by_bytes"], json!(true));
    let clamped_len = clamped["entries"].as_array().unwrap().len();
    assert!(
        (1..15).contains(&clamped_len),
        "expected byte budget to clamp below tail_limit=15, got {clamped_len}"
    );

    // 4. `before_entry_id` WITHOUT `tail_limit` paginates cleanly strictly before cursor.
    let before_only = client
        .call(
            "session.open",
            json!({
                "session_id": sid,
                "before_entry_id": "e5",
                "include_active_branch": false,
            }),
        )
        .await
        .expect("before_entry_id without tail_limit");
    let before_ids: Vec<&str> = before_only["entries"]
        .as_array()
        .unwrap()
        .iter()
        .map(|e| e["id"].as_str().unwrap())
        .collect();
    assert_eq!(before_ids, vec!["e0", "e1", "e2", "e3", "e4"]);
    assert_eq!(before_only["has_more"], json!(false));
    assert_eq!(before_only["truncated_by_bytes"], json!(false));
    assert_eq!(before_only["total_entries"], json!(disk_tree.len()));

    // 5. Small branched session backward compatibility: full `entries` (including off-branch)
    //    AND `active_branch` returned with `has_more: false`.
    let branched_create = client
        .call(
            "session.create",
            json!({ "workspace_path": ws_dir.to_string_lossy(), "title": "Branched" }),
        )
        .await
        .expect("create branched");
    let b_sid = SessionId::from(branched_create["session_id"].as_str().unwrap());
    let b_path = PathBuf::from(branched_create["session_path"].as_str().unwrap());
    drop(client);
    daemon
        .shutdown()
        .await
        .expect("shutdown before writing branch");

    let mut b_tree = SessionTree::from_jsonl(&fs::read_to_string(&b_path).unwrap()).unwrap();
    let root_id = b_tree.head_id().unwrap().clone();
    b_tree
        .append(SessionEntry {
            id: EntryId::from("branch-a"),
            parent_id: Some(root_id.clone()),
            ts_ms: 10,
            kind: EntryKind::UserMessage {
                text: "branch A".to_owned(),
                mode: PromptMode::Normal,

                from: None,
                delegated_by: None,
            },
            idempotency_key: None,
        })
        .unwrap();
    b_tree.switch_branch(&root_id).unwrap();
    b_tree
        .append(SessionEntry {
            id: EntryId::from("branch-b"),
            parent_id: Some(root_id.clone()),
            ts_ms: 20,
            kind: EntryKind::UserMessage {
                text: "branch B".to_owned(),
                mode: PromptMode::Normal,

                from: None,
                delegated_by: None,
            },
            idempotency_key: None,
        })
        .unwrap();
    fs::write(&b_path, b_tree.to_jsonl().unwrap()).unwrap();

    let daemon = DaemonServer::bind(DaemonConfig::for_home_dir(&home_dir))
        .await
        .expect("rebind daemon")
        .spawn();
    let client = RpcClient::connect_unix(daemon.socket_path())
        .await
        .expect("reconnect");

    let b_open = client
        .call("session.open", json!({ "session_id": b_sid }))
        .await
        .expect("open small branched");
    assert_eq!(b_open["has_more"], json!(false));
    assert_eq!(b_open["truncated_by_bytes"], json!(false));
    assert_eq!(b_open["total_entries"], json!(3));
    assert_eq!(b_open["returned_entries"], json!(3));
    let all_ids: Vec<&str> = b_open["entries"]
        .as_array()
        .unwrap()
        .iter()
        .map(|e| e["id"].as_str().unwrap())
        .collect();
    assert_eq!(all_ids, vec![root_id.as_str(), "branch-a", "branch-b"]);
    let active_ids: Vec<&str> = b_open["active_branch"]
        .as_array()
        .unwrap()
        .iter()
        .map(|e| e["id"].as_str().unwrap())
        .collect();
    assert_eq!(active_ids, vec![root_id.as_str(), "branch-b"]);

    // 6. Oversized single entry (> 15.5 MiB) fails closed with RPC error WITHOUT closing connection.
    let err_huge = client
        .call(
            "session.open",
            json!({
                "session_id": sid_huge,
                "include_active_branch": false,
            }),
        )
        .await
        .expect_err("single >15.5 MiB entry must fail closed");
    assert!(
        err_huge.to_string().contains("exceeds RPC frame limit"),
        "expected frame limit error, got: {err_huge}"
    );
    // Same connection MUST remain alive and healthy!
    let ping = client
        .call("daemon.ping", json!({}))
        .await
        .expect("RPC connection must remain open after oversized entry error");
    assert_eq!(ping["ok"], json!(true));

    daemon.shutdown().await.expect("shutdown");
}

#[tokio::test]
async fn events_subscribe_snapshot_catchup_over_16mib_covers_evicted_cursor_seq_reset_lag_and_oversized()
 {
    let tmp = TempDir::new().expect("tempdir");
    let home_dir = tmp.path().join("home");
    let ws_dir = tmp.path().join("ws");
    fs::create_dir_all(&ws_dir).expect("mkdir ws");

    // Create > 16 MiB synthetic transcript (~18 MiB across 580 entries).
    let (sid, session_path, disk_tree) =
        create_session_and_overwrite_jsonl(&home_dir, &ws_dir, 32 * 1024, 580).await;
    assert!(
        fs::metadata(&session_path).expect("metadata").len() > MAX_FRAME_BYTES,
        "fixture must exceed 16 MiB"
    );

    // Also create a session with a single oversized > 15.5 MiB (16,252,928 bytes) entry for catch-up edge case.
    let (sid_huge, _huge_path, _) =
        create_session_and_overwrite_jsonl(&home_dir, &ws_dir, 16_300_000, 1).await;

    // Small event ring (8 slots, broadcast buffer 256) so ring eviction & broadcast lag are fast
    // and deterministic!
    let cfg = DaemonConfig::for_home_dir(&home_dir).with_event_ring_capacity(8);
    let daemon = DaemonServer::bind(cfg).await.expect("bind").spawn();
    let client = RpcClient::connect_unix(daemon.socket_path())
        .await
        .expect("connect");

    // -------------------------------------------------------------------------
    // (a) Stale / evicted cursor (`after_seq: 1` evicted from 8-slot ring)
    // -------------------------------------------------------------------------
    for i in 0..16u64 {
        daemon.state().events().publish(
            EventScope::Session(sid.clone()),
            DaemonEvent::TurnTextDelta {
                session_id: sid.clone(),
                delta: format!("evict-{i}"),
            },
        );
    }

    let (ack_a, mut rx_a) = client
        .subscribe(EventScope::Session(sid.clone()), Some(1))
        .await
        .expect("subscribe with evicted cursor must succeed");
    assert_eq!(ack_a["snapshot_required"], json!(true));

    let catchup_a = tokio::time::timeout(Duration::from_secs(10), rx_a.recv())
        .await
        .expect("catchup_a timeout")
        .expect("catchup_a envelope");
    let (snap_a, latest_seq_a) = match catchup_a.event {
        DaemonEvent::SnapshotCatchUp {
            scope,
            latest_seq,
            snapshot,
        } => {
            assert_eq!(scope, EventScope::Session(sid.clone()));
            (snapshot, latest_seq)
        }
        other => panic!("expected SnapshotCatchUp, got {other:?}"),
    };
    assert_eq!(snap_a["found"], json!(true));
    assert_eq!(snap_a["has_more"], json!(true));
    assert_eq!(snap_a["truncated_by_bytes"], json!(true));
    assert!(
        snap_a["meta"].is_object(),
        "SnapshotCatchUp must include root SessionMeta even when clamped"
    );
    assert_eq!(snap_a["latest_seq"], json!(latest_seq_a));
    assert_eq!(snap_a["total_entries"], json!(disk_tree.len()));
    let snap_entries: Vec<SessionEntry> =
        serde_json::from_value(snap_a["entries"].clone()).expect("parse catchup entries");
    let snap_branch_ids: Vec<String> =
        serde_json::from_value(snap_a["active_branch_ids"].clone()).expect("parse branch ids");
    assert!(!snap_entries.is_empty());
    assert!(snap_entries.len() < disk_tree.len());
    assert_eq!(snap_a["returned_entries"], json!(snap_entries.len()));
    assert_eq!(snap_branch_ids.len(), snap_entries.len());

    // Live events published after SnapshotCatchUp MUST arrive in strict PR-05 order, zero dups.
    let live_env = daemon.state().events().publish(
        EventScope::Session(sid.clone()),
        DaemonEvent::SessionStateChanged {
            session_id: sid.clone(),
            state: SessionState::Idle,
        },
    );
    let got_live = tokio::time::timeout(Duration::from_secs(5), rx_a.recv())
        .await
        .expect("live_a timeout")
        .expect("live_a envelope");
    assert!(got_live.seq > latest_seq_a);
    assert_eq!(got_live.seq, live_env.seq);

    // Paginate backwards from SnapshotCatchUp's `next_before_id` via `session.open` and prove
    // 100% 1:1 recovery of disk entries with ZERO gaps and ZERO duplicates!
    let mut pages_rev: Vec<Vec<SessionEntry>> = vec![snap_entries];
    let mut cursor = snap_a["next_before_id"]
        .as_str()
        .expect("next_before_id in SnapshotCatchUp")
        .to_owned();
    loop {
        let page = client
            .call(
                "session.open",
                json!({
                    "session_id": sid,
                    "before_entry_id": cursor,
                    "include_active_branch": false,
                }),
            )
            .await
            .expect("paginate after SnapshotCatchUp");
        let entries: Vec<SessionEntry> =
            serde_json::from_value(page["entries"].clone()).expect("parse page");
        pages_rev.push(entries);
        if page["has_more"] == json!(false) {
            break;
        }
        cursor = page["next_before_id"].as_str().unwrap().to_owned();
    }
    let recovered: Vec<SessionEntry> = pages_rev.into_iter().rev().flatten().collect();
    let expected: Vec<SessionEntry> = disk_tree
        .active_branch()
        .unwrap()
        .into_iter()
        .cloned()
        .collect();
    assert_eq!(recovered.len(), expected.len());
    for (got, want) in recovered.iter().zip(expected.iter()) {
        assert_eq!(got.id, want.id);
    }

    // -------------------------------------------------------------------------
    // (b) Daemon sequence reset (`after_seq: 999_999 > latest_seq`)
    // -------------------------------------------------------------------------
    let client_b = RpcClient::connect_unix(daemon.socket_path())
        .await
        .expect("connect_b");
    let (ack_b, mut rx_b) = client_b
        .subscribe(EventScope::Session(sid.clone()), Some(999_999))
        .await
        .expect("subscribe seq reset");
    assert_eq!(ack_b["snapshot_required"], json!(true));
    let catchup_b = tokio::time::timeout(Duration::from_secs(10), rx_b.recv())
        .await
        .expect("catchup_b timeout")
        .expect("catchup_b envelope");
    let latest_seq_b = match catchup_b.event {
        DaemonEvent::SnapshotCatchUp {
            latest_seq,
            snapshot,
            ..
        } => {
            assert_eq!(snapshot["has_more"], json!(true));
            assert_eq!(snapshot["truncated_by_bytes"], json!(true));
            assert!(snapshot["meta"].is_object());
            latest_seq
        }
        other => panic!("expected SnapshotCatchUp for seq reset, got {other:?}"),
    };
    let live_b = daemon.state().events().publish(
        EventScope::Session(sid.clone()),
        DaemonEvent::TurnTextDelta {
            session_id: sid.clone(),
            delta: "post-seq-reset-live".to_owned(),
        },
    );
    let got_live_b = tokio::time::timeout(Duration::from_secs(5), rx_b.recv())
        .await
        .expect("live_b timeout")
        .expect("live_b envelope");
    assert!(got_live_b.seq > latest_seq_b);
    assert_eq!(got_live_b.seq, live_b.seq);
    drop(client_b);

    // -------------------------------------------------------------------------
    // (c) Slow-subscriber lag (`RecvError::Lagged` -> `catch_up_snapshot`)
    // -------------------------------------------------------------------------
    let client_c = RpcClient::connect_unix(daemon.socket_path())
        .await
        .expect("connect_c");
    let (ack_c, mut rx_c) = client_c
        .subscribe(EventScope::Session(sid.clone()), None)
        .await
        .expect("subscribe live_c");
    assert_eq!(ack_c["snapshot_required"], json!(false));

    // Publish 350 events synchronously without yielding on current-thread tokio runtime,
    // deterministically overflowing the 256-slot broadcast buffer -> RecvError::Lagged!
    for i in 0..350u64 {
        daemon.state().events().publish(
            EventScope::Session(sid.clone()),
            DaemonEvent::TurnTextDelta {
                session_id: sid.clone(),
                delta: format!("lag-burst-{i}"),
            },
        );
    }

    // Drain until we observe the bounded SnapshotCatchUp triggered by RecvError::Lagged.
    let mut saw_lag_catchup_seq = None;
    let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
    while tokio::time::Instant::now() < deadline {
        let env = tokio::time::timeout_at(deadline, rx_c.recv())
            .await
            .expect("timed out waiting for lag SnapshotCatchUp")
            .expect("subscriber must NOT disconnect on >16 MiB lag catchup");
        if let DaemonEvent::SnapshotCatchUp {
            scope,
            latest_seq,
            snapshot,
        } = env.event
        {
            assert_eq!(scope, EventScope::Session(sid.clone()));
            assert_eq!(snapshot["has_more"], json!(true));
            assert_eq!(snapshot["truncated_by_bytes"], json!(true));
            assert!(snapshot["meta"].is_object());
            saw_lag_catchup_seq = Some(latest_seq);
            break;
        }
    }
    let lag_seq =
        saw_lag_catchup_seq.expect("must receive bounded SnapshotCatchUp on RecvError::Lagged");

    // Verify subsequent live event flows cleanly in strict PR-05 order after lag recovery!
    let post_lag = daemon.state().events().publish(
        EventScope::Session(sid.clone()),
        DaemonEvent::TurnTextDelta {
            session_id: sid.clone(),
            delta: "post-lag-live".to_owned(),
        },
    );
    let mut saw_post_lag = false;
    let mut prev_seq = lag_seq;
    let post_deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    while tokio::time::Instant::now() < post_deadline {
        let env = tokio::time::timeout_at(post_deadline, rx_c.recv())
            .await
            .expect("post-lag live event timeout")
            .expect("post-lag stream stayed open");
        assert!(
            env.seq > prev_seq,
            "strict monotonic seq after lag catch-up"
        );
        prev_seq = env.seq;
        if env.seq == post_lag.seq {
            saw_post_lag = true;
            break;
        }
    }
    assert!(saw_post_lag, "must receive post-lag live event cleanly");
    drop(client_c);

    // -------------------------------------------------------------------------
    // (d) Single oversized (> 15.5 MiB) entry in SnapshotCatchUp MUST NOT disconnect!
    // -------------------------------------------------------------------------
    let client_d = RpcClient::connect_unix(daemon.socket_path())
        .await
        .expect("connect_d");
    let (ack_d, mut rx_d) = client_d
        .subscribe(EventScope::Session(sid_huge.clone()), Some(999_999))
        .await
        .expect("subscribe oversized session");
    assert_eq!(ack_d["snapshot_required"], json!(true));
    let catchup_d = tokio::time::timeout(Duration::from_secs(10), rx_d.recv())
        .await
        .expect("catchup_d timeout")
        .expect("oversized SnapshotCatchUp must not disconnect subscriber");
    match catchup_d.event {
        DaemonEvent::SnapshotCatchUp {
            latest_seq,
            snapshot,
            ..
        } => {
            assert_eq!(snapshot["entries"], json!([]));
            assert_eq!(snapshot["active_branch_ids"], json!([]));
            assert_eq!(snapshot["has_more"], json!(true));
            assert_eq!(snapshot["truncated_by_bytes"], json!(true));
            assert_eq!(snapshot["oversized_entry_id"], json!("e1"));
            assert!(snapshot["meta"].is_object());
            // Connection remains alive for subsequent live events!
            let live_d = daemon.state().events().publish(
                EventScope::Session(sid_huge.clone()),
                DaemonEvent::TurnTextDelta {
                    session_id: sid_huge.clone(),
                    delta: "alive-after-oversized-catchup".to_owned(),
                },
            );
            let got_d = tokio::time::timeout(Duration::from_secs(5), rx_d.recv())
                .await
                .expect("live_d timeout")
                .expect("live_d envelope");
            assert!(got_d.seq > latest_seq);
            assert_eq!(got_d.seq, live_d.seq);
        }
        other => panic!("expected metadata-only SnapshotCatchUp, got {other:?}"),
    }
    let ping: Value = client_d
        .call("daemon.ping", json!({}))
        .await
        .expect("connection healthy after oversized SnapshotCatchUp");
    assert_eq!(ping["ok"], json!(true));

    daemon.shutdown().await.expect("shutdown");
}
