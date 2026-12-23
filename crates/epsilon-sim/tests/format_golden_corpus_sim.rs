//! Frozen Schema / Format Golden Corpus Verification Suite (`crates/epsilon-sim`, `PR-01`, `PR-02`, `PR-08`).
//!
//! Guarantees backwards-compatible wire and persistence stability across `epsilon-proto` and
//! `epsilon-core` formats:
//! - Every fixture file under `tests/golden_formats/` MUST be declared in `MANIFEST.json` and
//!   exercised by this suite (no orphaned or untested fixtures).
//! - Every positive golden record MUST deserialize cleanly into current `epsilon-proto` /
//!   `epsilon-core` types AND re-serialize to an identical canonical `serde_json::Value`
//!   (catching silent field drops, tag renames, or default drift).
//! - Every negative golden record in `corrupt_negative_v1.jsonl` MUST fail closed (`Err`).

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};

use epsilon_core::{
    ActiveWriterLease, ActiveWriterLeasePolicy, LeaseGuardDecision, ScopeSyncEnvelope,
    ScopeSyncOpKind, SessionTree,
};
use epsilon_proto::{
    BashArgs, BoardEntry, BoardMessage, BoardPayload, Card, CardTriageOp, DaemonEvent, EntryId,
    EventEnvelope, InboxProjectionItem, RpcRequest, RpcResponse, ScheduleInfo, ScopeKind,
    ScopeNode, ServerFrame, SessionEntry, SignedJoinCert, SwarmRoster, SwarmTreeNode, TaskInfo,
    ToolCall, ViewImageArgs, WorkspaceMode,
};
use serde_json::Value;

#[derive(Debug)]
struct ManifestFixture {
    file: String,
    format_id: String,
    version: String,
    kind: String,
    record_count: usize,
    description: String,
}

#[derive(Debug)]
struct GoldenManifest {
    manifest_version: u64,
    fixtures: Vec<ManifestFixture>,
}

/// Assert canonical round-trip equality: deserialize frozen `golden` JSON into `$ty`, re-serialize
/// to `serde_json::Value`, and require exact `Value` equality to catch field drops, tag renames,
/// or default drift.
macro_rules! assert_canonical_roundtrip {
    ($ty:ty, $ctx:expr, $golden:expr) => {{
        let ctx = $ctx;
        let golden: &Value = $golden;
        let parsed: $ty = serde_json::from_value(golden.clone()).unwrap_or_else(|e| {
            panic!("[{ctx}] failed to deserialize golden JSON: {e}\njson={golden}")
        });
        let reserialized = serde_json::to_value(&parsed)
            .unwrap_or_else(|e| panic!("[{ctx}] failed to re-serialize parsed value: {e}"));
        assert_eq!(
            &reserialized, golden,
            "[{ctx}] canonical JSON round-trip drifted!\n  golden:       {golden}\n  reserialized: {reserialized}"
        );
        parsed
    }};
}

fn golden_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests")
        .join("golden_formats")
}

fn req_str<'a>(obj: &'a serde_json::Map<String, Value>, key: &str, ctx: &str) -> &'a str {
    obj.get(key)
        .and_then(Value::as_str)
        .unwrap_or_else(|| panic!("[{ctx}] missing string field '{key}'"))
}

fn req_u64(obj: &serde_json::Map<String, Value>, key: &str, ctx: &str) -> u64 {
    obj.get(key)
        .and_then(Value::as_u64)
        .unwrap_or_else(|| panic!("[{ctx}] missing u64 field '{key}'"))
}

fn load_manifest() -> GoldenManifest {
    let manifest_path = golden_dir().join("MANIFEST.json");
    let raw = fs::read_to_string(&manifest_path)
        .unwrap_or_else(|e| panic!("failed to read {}: {e}", manifest_path.display()));
    let root: Value = serde_json::from_str(&raw)
        .unwrap_or_else(|e| panic!("failed to parse {}: {e}", manifest_path.display()));
    let obj = root
        .as_object()
        .expect("MANIFEST.json top-level must be a JSON object");
    let manifest_version = req_u64(obj, "manifest_version", "MANIFEST.json");
    let _desc = req_str(obj, "description", "MANIFEST.json");
    let fixtures_arr = obj
        .get("fixtures")
        .and_then(Value::as_array)
        .expect("MANIFEST.json missing 'fixtures' array");

    let mut fixtures = Vec::with_capacity(fixtures_arr.len());
    for (idx, item) in fixtures_arr.iter().enumerate() {
        let ctx = format!("MANIFEST.json#fixtures[{idx}]");
        let fobj = item
            .as_object()
            .unwrap_or_else(|| panic!("[{ctx}] fixture entry must be a JSON object"));
        fixtures.push(ManifestFixture {
            file: req_str(fobj, "file", &ctx).to_owned(),
            format_id: req_str(fobj, "format_id", &ctx).to_owned(),
            version: req_str(fobj, "version", &ctx).to_owned(),
            kind: req_str(fobj, "kind", &ctx).to_owned(),
            record_count: req_u64(fobj, "record_count", &ctx) as usize,
            description: req_str(fobj, "description", &ctx).to_owned(),
        });
    }

    GoldenManifest {
        manifest_version,
        fixtures,
    }
}

fn read_fixture(file: &str) -> String {
    let path = golden_dir().join(file);
    fs::read_to_string(&path).unwrap_or_else(|e| panic!("failed to read {}: {e}", path.display()))
}

fn non_empty_lines(raw: &str) -> Vec<(usize, &str)> {
    raw.lines()
        .enumerate()
        .filter_map(|(idx, line)| {
            let trimmed = line.trim();
            if trimmed.is_empty() {
                None
            } else {
                Some((idx + 1, trimmed))
            }
        })
        .collect()
}

fn parse_typed_wrapper(file: &str, line_no: usize, line: &str) -> (String, Value) {
    let ctx = format!("{file}:{line_no}");
    let val: Value =
        serde_json::from_str(line).unwrap_or_else(|e| panic!("[{ctx}] invalid wrapper JSON: {e}"));
    let obj = val
        .as_object()
        .unwrap_or_else(|| panic!("[{ctx}] wrapper must be a JSON object"));
    let record_type = req_str(obj, "record_type", &ctx).to_owned();
    let payload = obj
        .get("payload")
        .unwrap_or_else(|| panic!("[{ctx}] missing 'payload' field"))
        .clone();
    (record_type, payload)
}

fn verify_session_tree_fixture(expected_count: usize) {
    let raw = read_fixture("session_tree_v1.jsonl");
    let lines = non_empty_lines(&raw);
    assert_eq!(
        lines.len(),
        expected_count,
        "session_tree_v1.jsonl record count mismatch vs MANIFEST.json"
    );

    for (line_no, line) in &lines {
        let golden: Value = serde_json::from_str(line)
            .unwrap_or_else(|e| panic!("session_tree_v1.jsonl:{line_no} invalid JSON: {e}"));
        let _entry = assert_canonical_roundtrip!(
            SessionEntry,
            format!("session_tree_v1.jsonl:{line_no}"),
            &golden
        );
    }

    // Verify full SessionTree replay, lineage integrity, compaction, branch summary, and re-export.
    let tree = SessionTree::from_jsonl(&raw)
        .expect("session_tree_v1.jsonl must parse cleanly via SessionTree::from_jsonl");
    assert_eq!(tree.len(), expected_count);
    assert!(
        tree.root_meta().is_some(),
        "session_tree_v1.jsonl must begin with SessionMeta"
    );
    assert!(
        tree.contains_idempotency_key("wake:sw_golden:7"),
        "SessionTree must index idempotency_key from golden SystemNotice"
    );

    let active_branch = tree.active_branch().expect("active_branch must succeed");
    assert!(!active_branch.is_empty());

    // Switch to compaction branch head (`ent_0009`) and verify compaction projection succeeds.
    let mut tree_for_compaction = tree.clone();
    tree_for_compaction
        .switch_branch(&EntryId::from("ent_0009"))
        .expect("switch to compaction branch");
    let projected = tree_for_compaction
        .project_context()
        .expect("project_context on golden compaction branch must succeed");
    assert_eq!(
        projected.first().map(|e| e.id.as_str()),
        Some("ent_0009"),
        "compaction projection must start with compaction node ent_0009"
    );

    let exported = tree.to_jsonl().expect("SessionTree::to_jsonl must succeed");
    let reparsed = SessionTree::from_jsonl(&exported)
        .expect("re-exported session_tree_v1.jsonl must parse cleanly");
    assert_eq!(reparsed, tree);
}

fn verify_board_v2_fixture(expected_count: usize) {
    let raw = read_fixture("board_v2_entries.jsonl");
    let lines = non_empty_lines(&raw);
    assert_eq!(
        lines.len(),
        expected_count,
        "board_v2_entries.jsonl record count mismatch vs MANIFEST.json"
    );

    let mut seen_types = BTreeSet::new();
    for (line_no, line) in &lines {
        let (record_type, payload) = parse_typed_wrapper("board_v2_entries.jsonl", *line_no, line);
        let ctx = format!("board_v2_entries.jsonl:{line_no}:{record_type}");
        seen_types.insert(record_type.clone());
        match record_type.as_str() {
            "board_message" => {
                let _msg = assert_canonical_roundtrip!(BoardMessage, &ctx, &payload);
            }
            "board_entry" => {
                let entry = assert_canonical_roundtrip!(BoardEntry, &ctx, &payload);
                if let Some(ref entry_payload) = entry.payload {
                    assert_eq!(
                        entry_payload.kind(),
                        entry.kind,
                        "[{ctx}] payload kind must match BoardEntry.kind"
                    );
                    match entry_payload {
                        BoardPayload::Card(card) => {
                            card.validate()
                                .unwrap_or_else(|e| panic!("[{ctx}] CardPayload::validate: {e}"));
                        }
                        BoardPayload::CardResponse(resp) => {
                            resp.validate().unwrap_or_else(|e| {
                                panic!("[{ctx}] CardResponsePayload::validate: {e}")
                            });
                        }
                        _ => {}
                    }
                }
            }
            "card" => {
                let _card = assert_canonical_roundtrip!(Card, &ctx, &payload);
            }
            "card_triage_op" => {
                let triage = assert_canonical_roundtrip!(CardTriageOp, &ctx, &payload);
                triage
                    .validate()
                    .unwrap_or_else(|e| panic!("[{ctx}] CardTriageOp::validate: {e}"));
            }
            "inbox_projection_item" => {
                let _item = assert_canonical_roundtrip!(InboxProjectionItem, &ctx, &payload);
            }
            other => panic!("unexpected record_type '{other}' in board_v2_entries.jsonl:{line_no}"),
        }
    }

    for required in [
        "board_message",
        "board_entry",
        "card",
        "card_triage_op",
        "inbox_projection_item",
    ] {
        assert!(
            seen_types.contains(required),
            "board_v2_entries.jsonl missing required record_type '{required}'"
        );
    }
}

fn verify_rpc_wire_lines(lines: &[(usize, &str)], expected_count: usize) {
    assert_eq!(
        lines.len(),
        expected_count,
        "rpc_wire_v1.jsonl record count mismatch vs MANIFEST.json"
    );

    let mut seen_types = BTreeSet::new();
    let mut known_daemon_events = 0usize;
    let mut unknown_daemon_events = 0usize;
    for (line_no, line) in lines {
        let (record_type, payload) = parse_typed_wrapper("rpc_wire_v1.jsonl", *line_no, line);
        let ctx = format!("rpc_wire_v1.jsonl:{line_no}:{record_type}");
        seen_types.insert(record_type.clone());
        match record_type.as_str() {
            "rpc_request" => {
                let req = assert_canonical_roundtrip!(RpcRequest, &ctx, &payload);
                req.must_understand()
                    .unwrap_or_else(|e| panic!("[{ctx}] must_understand failed: {e}"));
            }
            "rpc_response" => {
                let _resp = assert_canonical_roundtrip!(RpcResponse, &ctx, &payload);
            }
            "event_envelope" => {
                let env = assert_canonical_roundtrip!(EventEnvelope, &ctx, &payload);
                assert!(
                    !matches!(env.event, DaemonEvent::Unknown { .. }),
                    "[{ctx}] known EventEnvelope event silently deserialized as DaemonEvent::Unknown: {:?}",
                    env.event
                );
                known_daemon_events += 1;
            }
            "server_frame" => {
                let frame = assert_canonical_roundtrip!(ServerFrame, &ctx, &payload);
                if let ServerFrame::Event(env) = &frame {
                    assert!(
                        !matches!(env.event, DaemonEvent::Unknown { .. }),
                        "[{ctx}] known ServerFrame::Event silently deserialized as DaemonEvent::Unknown: {:?}",
                        env.event
                    );
                    known_daemon_events += 1;
                }
            }
            "daemon_event" => {
                let ev = assert_canonical_roundtrip!(DaemonEvent, &ctx, &payload);
                assert!(
                    !matches!(ev, DaemonEvent::Unknown { .. }),
                    "[{ctx}] known daemon_event silently deserialized as DaemonEvent::Unknown: {ev:?}"
                );
                known_daemon_events += 1;
            }
            "daemon_event_unknown" => {
                let ev = assert_canonical_roundtrip!(DaemonEvent, &ctx, &payload);
                assert!(
                    matches!(ev, DaemonEvent::Unknown { .. }),
                    "[{ctx}] daemon_event_unknown record must deserialize as DaemonEvent::Unknown, got: {ev:?}"
                );
                unknown_daemon_events += 1;
            }
            other => panic!("unexpected record_type '{other}' in rpc_wire_v1.jsonl:{line_no}"),
        }
    }

    for required in [
        "rpc_request",
        "rpc_response",
        "event_envelope",
        "server_frame",
        "daemon_event",
        "daemon_event_unknown",
    ] {
        assert!(
            seen_types.contains(required),
            "rpc_wire_v1.jsonl missing required record_type '{required}'"
        );
    }
    assert!(
        known_daemon_events >= 5,
        "rpc_wire_v1.jsonl must verify at least 5 known DaemonEvent variants, saw {known_daemon_events}"
    );
    assert!(
        unknown_daemon_events >= 1,
        "rpc_wire_v1.jsonl must exercise forward-compatible DaemonEvent::Unknown round-trip"
    );
}

fn verify_rpc_wire_fixture(expected_count: usize) {
    let raw = read_fixture("rpc_wire_v1.jsonl");
    let lines = non_empty_lines(&raw);
    verify_rpc_wire_lines(&lines, expected_count);
}

fn verify_scope_sync_fixture(expected_count: usize) {
    let raw = read_fixture("scope_sync_v1.jsonl");
    let lines = non_empty_lines(&raw);
    assert_eq!(
        lines.len(),
        expected_count,
        "scope_sync_v1.jsonl record count mismatch vs MANIFEST.json"
    );

    let mut seen_types = BTreeSet::new();
    for (line_no, line) in &lines {
        let (record_type, payload) = parse_typed_wrapper("scope_sync_v1.jsonl", *line_no, line);
        let ctx = format!("scope_sync_v1.jsonl:{line_no}:{record_type}");
        seen_types.insert(record_type.clone());
        match record_type.as_str() {
            "scope_sync_envelope" => {
                let env = assert_canonical_roundtrip!(ScopeSyncEnvelope, &ctx, &payload);
                assert!(
                    !env.canonical_bytes().is_empty(),
                    "[{ctx}] canonical_bytes must be non-empty"
                );
            }
            "active_writer_lease_policy" => {
                let policy = assert_canonical_roundtrip!(ActiveWriterLeasePolicy, &ctx, &payload);
                policy
                    .validate()
                    .unwrap_or_else(|e| panic!("[{ctx}] policy validate failed: {e}"));
            }
            "active_writer_lease" => {
                let lease = assert_canonical_roundtrip!(ActiveWriterLease, &ctx, &payload);
                assert!(lease.epoch() >= 1);
            }
            "lease_guard_decision" => {
                let _dec = assert_canonical_roundtrip!(LeaseGuardDecision, &ctx, &payload);
            }
            "signed_join_cert" => {
                let _cert = assert_canonical_roundtrip!(SignedJoinCert, &ctx, &payload);
            }
            other => panic!("unexpected record_type '{other}' in scope_sync_v1.jsonl:{line_no}"),
        }
    }

    for required in [
        "scope_sync_envelope",
        "active_writer_lease_policy",
        "active_writer_lease",
        "lease_guard_decision",
        "signed_join_cert",
    ] {
        assert!(
            seen_types.contains(required),
            "scope_sync_v1.jsonl missing required record_type '{required}'"
        );
    }
}

fn verify_swarm_and_task_fixture(expected_count: usize) {
    assert_eq!(expected_count, 1);
    let raw = read_fixture("swarm_and_task_v1.json");
    let golden: Value = serde_json::from_str(&raw)
        .unwrap_or_else(|e| panic!("swarm_and_task_v1.json invalid JSON: {e}"));
    let obj = golden
        .as_object()
        .expect("swarm_and_task_v1.json top-level must be an object");

    let expected_keys: BTreeSet<&str> = [
        "swarm_roster",
        "swarm_tree",
        "tasks",
        "schedules",
        "cards",
        "scope_nodes",
    ]
    .into_iter()
    .collect();
    let actual_keys: BTreeSet<&str> = obj.keys().map(String::as_str).collect();
    assert_eq!(
        actual_keys, expected_keys,
        "swarm_and_task_v1.json must contain strictly the expected top-level sections"
    );

    let roster = assert_canonical_roundtrip!(
        SwarmRoster,
        "swarm_and_task_v1.json#swarm_roster",
        &obj["swarm_roster"]
    );
    assert_eq!(roster.members.len(), 2);

    let _tree = assert_canonical_roundtrip!(
        SwarmTreeNode,
        "swarm_and_task_v1.json#swarm_tree",
        &obj["swarm_tree"]
    );

    let tasks =
        assert_canonical_roundtrip!(Vec<TaskInfo>, "swarm_and_task_v1.json#tasks", &obj["tasks"]);
    assert_eq!(tasks.len(), 4);

    let schedules = assert_canonical_roundtrip!(
        Vec<ScheduleInfo>,
        "swarm_and_task_v1.json#schedules",
        &obj["schedules"]
    );
    assert_eq!(schedules.len(), 2);

    let cards =
        assert_canonical_roundtrip!(Vec<Card>, "swarm_and_task_v1.json#cards", &obj["cards"]);
    assert_eq!(cards.len(), 4);

    let scope_nodes = assert_canonical_roundtrip!(
        Vec<ScopeNode>,
        "swarm_and_task_v1.json#scope_nodes",
        &obj["scope_nodes"]
    );
    assert_eq!(scope_nodes.len(), 2);
}

fn verify_corrupt_negative_fixture(expected_count: usize) {
    let raw = read_fixture("corrupt_negative_v1.jsonl");
    let lines = non_empty_lines(&raw);
    assert_eq!(
        lines.len(),
        expected_count,
        "corrupt_negative_v1.jsonl record count mismatch vs MANIFEST.json"
    );

    let mut seen_cases = BTreeSet::new();
    for (line_no, line) in &lines {
        let ctx = format!("corrupt_negative_v1.jsonl:{line_no}");
        let val: Value = serde_json::from_str(line)
            .unwrap_or_else(|e| panic!("[{ctx}] invalid wrapper JSON: {e}"));
        let obj = val
            .as_object()
            .unwrap_or_else(|| panic!("[{ctx}] negative case must be a JSON object"));
        let case = req_str(obj, "case", &ctx);
        let target_type = req_str(obj, "target_type", &ctx);
        let raw_json = req_str(obj, "raw_json", &ctx);

        assert!(
            seen_cases.insert(case.to_owned()),
            "duplicate negative case '{case}' in {ctx}"
        );

        let result: Result<(), String> = match target_type {
            "session_entry" => serde_json::from_str::<SessionEntry>(raw_json)
                .map(|_| ())
                .map_err(|e| e.to_string()),
            "session_tree_jsonl" => SessionTree::from_jsonl(raw_json)
                .map(|_| ())
                .map_err(|e| e.to_string()),
            "rpc_response" => serde_json::from_str::<RpcResponse>(raw_json)
                .map(|_| ())
                .map_err(|e| e.to_string()),
            "tool_call" => serde_json::from_str::<ToolCall>(raw_json)
                .map(|_| ())
                .map_err(|e| e.to_string()),
            "bash_args" => serde_json::from_str::<BashArgs>(raw_json)
                .map(|_| ())
                .map_err(|e| e.to_string()),
            "view_image_args" => serde_json::from_str::<ViewImageArgs>(raw_json)
                .map(|_| ())
                .map_err(|e| e.to_string()),
            "board_entry" => serde_json::from_str::<BoardEntry>(raw_json)
                .map(|_| ())
                .map_err(|e| e.to_string()),
            "card" => serde_json::from_str::<Card>(raw_json)
                .map(|_| ())
                .map_err(|e| e.to_string()),
            "scope_kind" => serde_json::from_str::<ScopeKind>(raw_json)
                .map(|_| ())
                .map_err(|e| e.to_string()),
            "scope_sync_op_kind" => serde_json::from_str::<ScopeSyncOpKind>(raw_json)
                .map(|_| ())
                .map_err(|e| e.to_string()),
            "daemon_event" => serde_json::from_str::<DaemonEvent>(raw_json)
                .map(|_| ())
                .map_err(|e| e.to_string()),
            "workspace_mode" => serde_json::from_str::<WorkspaceMode>(raw_json)
                .map(|_| ())
                .map_err(|e| e.to_string()),
            other => panic!("unknown target_type '{other}' in {ctx}"),
        };

        assert!(
            result.is_err(),
            "negative golden case '{case}' (target_type='{target_type}') MUST fail closed, but unexpectedly succeeded!\nraw_json={raw_json}"
        );
    }
}

#[test]
fn golden_format_manifest_is_complete_and_every_fixture_is_exercised() {
    let manifest = load_manifest();
    assert_eq!(manifest.manifest_version, 1);
    assert!(!manifest.fixtures.is_empty());

    // Collect every fixture file physically present under tests/golden_formats/ (excluding MANIFEST.json).
    let mut disk_files = BTreeSet::new();
    for entry in fs::read_dir(golden_dir()).expect("read golden_formats dir") {
        let entry = entry.expect("dir entry");
        let path = entry.path();
        assert!(
            path.is_file(),
            "unexpected non-file entry in golden_formats/: {}",
            path.display()
        );
        let name = entry
            .file_name()
            .into_string()
            .expect("UTF-8 fixture filename");
        if name != "MANIFEST.json" {
            disk_files.insert(name);
        }
    }

    let mut manifest_by_file = BTreeMap::new();
    for fixture in &manifest.fixtures {
        assert!(!fixture.format_id.trim().is_empty());
        assert!(!fixture.version.trim().is_empty());
        assert!(!fixture.description.trim().is_empty());
        assert!(
            matches!(fixture.kind.as_str(), "positive" | "negative"),
            "invalid kind '{}' for {}",
            fixture.kind,
            fixture.file
        );
        assert!(
            manifest_by_file
                .insert(fixture.file.clone(), fixture)
                .is_none(),
            "duplicate MANIFEST.json entry for '{}'",
            fixture.file
        );
    }

    let declared_files: BTreeSet<String> = manifest_by_file.keys().cloned().collect();
    assert_eq!(
        disk_files, declared_files,
        "MANIFEST.json fixtures MUST match exact files on disk (no orphaned or missing fixtures)"
    );

    // Exercise every single declared fixture and ensure zero untested files remain.
    let mut exercised = BTreeSet::new();
    for (file, fixture) in &manifest_by_file {
        match file.as_str() {
            "session_tree_v1.jsonl" => verify_session_tree_fixture(fixture.record_count),
            "board_v2_entries.jsonl" => verify_board_v2_fixture(fixture.record_count),
            "rpc_wire_v1.jsonl" => verify_rpc_wire_fixture(fixture.record_count),
            "scope_sync_v1.jsonl" => verify_scope_sync_fixture(fixture.record_count),
            "swarm_and_task_v1.json" => verify_swarm_and_task_fixture(fixture.record_count),
            "corrupt_negative_v1.jsonl" => verify_corrupt_negative_fixture(fixture.record_count),
            other => panic!("unhandled golden fixture '{other}' declared in MANIFEST.json"),
        }
        exercised.insert(file.clone());
    }

    assert_eq!(
        exercised, declared_files,
        "every declared golden fixture must be exercised"
    );
}

#[test]
fn golden_session_tree_v1_roundtrips_and_replays_cleanly() {
    let manifest = load_manifest();
    let f = manifest
        .fixtures
        .iter()
        .find(|f| f.file == "session_tree_v1.jsonl")
        .expect("session_tree_v1.jsonl in manifest");
    verify_session_tree_fixture(f.record_count);
}

#[test]
fn golden_board_v2_entries_roundtrip_canonically() {
    let manifest = load_manifest();
    let f = manifest
        .fixtures
        .iter()
        .find(|f| f.file == "board_v2_entries.jsonl")
        .expect("board_v2_entries.jsonl in manifest");
    verify_board_v2_fixture(f.record_count);
}

#[test]
fn golden_rpc_wire_v1_roundtrips_canonically() {
    let manifest = load_manifest();
    let f = manifest
        .fixtures
        .iter()
        .find(|f| f.file == "rpc_wire_v1.jsonl")
        .expect("rpc_wire_v1.jsonl in manifest");
    verify_rpc_wire_fixture(f.record_count);
}

#[test]
#[should_panic(expected = "silently deserialized as DaemonEvent::Unknown")]
fn golden_rpc_wire_v1_rejects_renamed_known_daemon_event_tag() {
    // Proves that renaming any known DaemonEvent type tag in rpc_wire_v1.jsonl fails the
    // known-event check loudly instead of silently round-tripping via DaemonEvent::Unknown.
    let manifest = load_manifest();
    let f = manifest
        .fixtures
        .iter()
        .find(|f| f.file == "rpc_wire_v1.jsonl")
        .expect("rpc_wire_v1.jsonl in manifest");
    let mutated = read_fixture("rpc_wire_v1.jsonl").replacen(
        "\"type\":\"turn_completed\"",
        "\"type\":\"turn_completed_renamed\"",
        1,
    );
    let lines = non_empty_lines(&mutated);
    verify_rpc_wire_lines(&lines, f.record_count);
}

#[test]
fn golden_scope_sync_v1_roundtrips_canonically() {
    let manifest = load_manifest();
    let f = manifest
        .fixtures
        .iter()
        .find(|f| f.file == "scope_sync_v1.jsonl")
        .expect("scope_sync_v1.jsonl in manifest");
    verify_scope_sync_fixture(f.record_count);
}

#[test]
fn golden_swarm_and_task_v1_roundtrips_canonically() {
    let manifest = load_manifest();
    let f = manifest
        .fixtures
        .iter()
        .find(|f| f.file == "swarm_and_task_v1.json")
        .expect("swarm_and_task_v1.json in manifest");
    verify_swarm_and_task_fixture(f.record_count);
}

#[test]
fn golden_corrupt_negative_v1_fails_closed_on_every_record() {
    let manifest = load_manifest();
    let f = manifest
        .fixtures
        .iter()
        .find(|f| f.file == "corrupt_negative_v1.jsonl")
        .expect("corrupt_negative_v1.jsonl in manifest");
    verify_corrupt_negative_fixture(f.record_count);
}
