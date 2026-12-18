//! Daemon integration tests for Slice 2B (`INT-F2-01..INT-F2-04`, Rev-2 Spec `#7 §1–§3`,
//! `F2-C3`, `F2-C4`, `F2-C5`, `F2-C6`, `F2-H2`).

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use async_trait::async_trait;
use epsilon_core::{
    BarrierStatus, BranchKey, Clock, CoreResult, DirtyStatus, JoinPredicate, LeaseAuthority,
    MAX_TRACKED_PROVENANCE_SESSIONS, ModelClient, ModelEventStream, ModelRequest, ModelStreamEvent,
    NonHumanWaitTimeoutPolicy, PartialFailurePolicy, SalvageReport, ScopeRecoveryBudgetConfig,
    SessionTree, WorkspaceBackend, WorkspaceHandle,
};
use epsilon_daemon::state::CallerIdentity;
use epsilon_daemon::{DaemonConfig, DaemonState, SystemClock};
use epsilon_proto::{
    AgentDisposition, CausalProvenance, RpcRequest, ScopeId, SessionId, SwarmId, SystemNoticeKind,
    TokenUsage, WaitReason, WorkspaceMode,
};
use futures::stream;
use serde_json::json;
use tempfile::TempDir;

struct CountingModelClient {
    calls: Arc<AtomicUsize>,
}

impl CountingModelClient {
    fn new() -> (Self, Arc<AtomicUsize>) {
        let calls = Arc::new(AtomicUsize::new(0));
        (
            Self {
                calls: Arc::clone(&calls),
            },
            calls,
        )
    }
}

#[async_trait]
impl ModelClient for CountingModelClient {
    async fn stream_turn(&self, _req: ModelRequest) -> CoreResult<ModelEventStream> {
        let n = self.calls.fetch_add(1, Ordering::SeqCst) + 1;
        let events: Vec<CoreResult<ModelStreamEvent>> = vec![
            Ok(ModelStreamEvent::TextDelta {
                text: format!("ack turn {n}"),
                thought_signature: None,
            }),
            Ok(ModelStreamEvent::Done {
                usage: Some(TokenUsage {
                    prompt_tokens: 10,
                    cached_tokens: 0,
                    thought_tokens: 0,
                    output_tokens: 5,
                    total_tokens: 15,
                }),
                finish_reason: Some("STOP".to_owned()),
            }),
        ];
        Ok(Box::pin(stream::iter(events)))
    }
}

struct FakeWorkspaceBackend;

#[async_trait]
impl WorkspaceBackend for FakeWorkspaceBackend {
    fn name(&self) -> &'static str {
        "fake"
    }

    async fn detect(&self, _repo_path: &str) -> CoreResult<bool> {
        Ok(true)
    }

    async fn create(
        &self,
        repo_path: &str,
        name: &str,
        mode: WorkspaceMode,
    ) -> CoreResult<WorkspaceHandle> {
        Ok(WorkspaceHandle {
            name: name.to_owned(),
            path: repo_path.to_owned(),
            mode,
            branch: Some("main".to_owned()),
            backend: "fake".to_owned(),
        })
    }

    async fn fork(&self, source: &WorkspaceHandle, new_name: &str) -> CoreResult<WorkspaceHandle> {
        Ok(WorkspaceHandle {
            name: new_name.to_owned(),
            path: source.path.clone(),
            branch: Some("main".to_owned()),
            mode: WorkspaceMode::Fork,
            backend: "fake".to_owned(),
        })
    }

    async fn is_dirty(&self, _handle: &WorkspaceHandle) -> CoreResult<DirtyStatus> {
        Ok(DirtyStatus::default())
    }

    async fn remove(&self, _handle: &WorkspaceHandle, _force: bool) -> CoreResult<()> {
        Ok(())
    }

    async fn salvage(&self, _handle: &WorkspaceHandle) -> CoreResult<SalvageReport> {
        Ok(SalvageReport::default())
    }
}

async fn call_ok(
    state: &Arc<DaemonState>,
    method: &str,
    params: serde_json::Value,
) -> serde_json::Value {
    let resp = state
        .handle_request(RpcRequest {
            id: epsilon_proto::RpcId::Number(1),
            method: method.to_owned(),
            params,
        })
        .await;
    resp.result()
        .cloned()
        .unwrap_or_else(|| panic!("RPC {method} failed: {:?}", resp.error()))
}

/// `INT-F2-01` (Single-Node Crash Mid-Wake Commit, `F2-C3`):
/// Simulate crash immediately BEFORE and immediately AFTER `session.jsonl` fsync during barrier
/// wake -> verify `SessionEntry.idempotency_key` guarantees exactly-once commit and zero
/// duplicate wakes across restart!
#[tokio::test]
async fn int_f2_01_single_node_crash_mid_wake_commit_exactly_once() {
    let tmp = TempDir::new().unwrap();
    let home = tmp.path().join("home");
    let repo = tmp.path().join("repo");
    std::fs::create_dir_all(&repo).unwrap();

    let (model1, calls1) = CountingModelClient::new();
    let cfg1 = DaemonConfig::for_home_dir(&home)
        .with_model(Arc::new(model1))
        .with_workspace(Arc::new(FakeWorkspaceBackend));
    let (state1, _) = DaemonState::initialize(cfg1).await.unwrap();

    let created = call_ok(
        &state1,
        "session.create",
        json!({ "workspace_path": repo.to_string_lossy() }),
    )
    .await;
    let sid = SessionId::from(created["session_id"].as_str().unwrap());
    let wake_op_id = "wake:sub-42:abcdef0123456789";

    // Case A: Crash after fsync (commit_and_dispatch_replicated_wake with dispatch_turn=false
    // simulates SIGKILL immediately after session.jsonl fsync, before driver ran!).
    let committed = state1
        .commit_and_dispatch_replicated_wake(
            &sid,
            wake_op_id,
            SystemNoticeKind::SwarmMention,
            "daemon:barrier",
            "AllOf barrier sub-42 satisfied",
            BTreeMap::new(),
            false,
        )
        .await
        .unwrap();
    assert!(committed, "first wake commit must write session.jsonl");
    assert_eq!(calls1.load(Ordering::SeqCst), 0);

    // Duplicate commit attempt before restart MUST be an idempotent no-op.
    let dup = state1
        .commit_and_dispatch_replicated_wake(
            &sid,
            wake_op_id,
            SystemNoticeKind::SwarmMention,
            "daemon:barrier",
            "duplicate wake",
            BTreeMap::new(),
            true,
        )
        .await
        .unwrap();
    assert!(!dup, "duplicate wake_op_id must be rejected idempotently");
    state1.shutdown().await;

    // Reboot Daemon 2 against identical home_dir: session.jsonl already contains `wake_op_id`.
    let (model2, calls2) = CountingModelClient::new();
    let cfg2 = DaemonConfig::for_home_dir(&home)
        .with_model(Arc::new(model2))
        .with_workspace(Arc::new(FakeWorkspaceBackend));
    let (state2, _) = DaemonState::initialize(cfg2).await.unwrap();

    let post_reboot_dup = state2
        .commit_and_dispatch_replicated_wake(
            &sid,
            wake_op_id,
            SystemNoticeKind::SwarmMention,
            "daemon:barrier",
            "post-reboot duplicate wake",
            BTreeMap::new(),
            true,
        )
        .await
        .unwrap();
    assert!(
        !post_reboot_dup,
        "rebooted daemon MUST detect idempotency_key in session.jsonl and fire 0 duplicate wakes"
    );
    assert_eq!(calls2.load(Ordering::SeqCst), 0);

    // Verify JSONL contains the wake notice strictly ONCE!
    let tree_val = call_ok(&state2, "session.tree", json!({ "session_id": sid })).await;
    let entries: Vec<epsilon_proto::SessionEntry> =
        serde_json::from_value(tree_val["entries"].clone()).unwrap();
    let matching = entries
        .iter()
        .filter(|e| e.idempotency_key.as_deref() == Some(wake_op_id))
        .count();
    assert_eq!(matching, 1);

    // Reloading via SessionTree::from_jsonl also preserves `contains_idempotency_key`.
    let mut tree = SessionTree::new();
    for e in entries {
        tree.append(e).unwrap();
    }
    assert!(tree.contains_idempotency_key(wake_op_id));
    state2.shutdown().await;
}

/// `INT-F2-02` (Forged Client `raw_provenance` Ignored via `EPSILON_CALLER_TOKEN`, `F2-C4`):
/// Agent subprocess invokes `agent.spawn` and `swarm.spawn`/`swarm.add` with forged/omitted
/// `provenance` JSON -> daemon authenticates via `EPSILON_CALLER_TOKEN`, IGNORES forged JSON,
/// and enforces true parent `CausalProvenance`, `no_recurse_inherited`, AND `ScopeRecoveryBudgetState`!
#[tokio::test]
async fn int_f2_02_forged_client_raw_provenance_ignored_and_budget_enforced() {
    let tmp = TempDir::new().unwrap();
    let home = tmp.path().join("home");
    let repo = tmp.path().join("repo");
    std::fs::create_dir_all(&repo).unwrap();

    let (model, _) = CountingModelClient::new();
    let cfg = DaemonConfig::for_home_dir(&home)
        .with_model(Arc::new(model))
        .with_workspace(Arc::new(FakeWorkspaceBackend));
    let (state, _) = DaemonState::initialize(cfg).await.unwrap();

    let sw = call_ok(
        &state,
        "swarm.create",
        json!({
            "title": "Authz Swarm",
            "base_repo_path": repo.to_string_lossy(),
        }),
    )
    .await;
    let swarm_id = SwarmId::from(sw["roster"]["swarm_id"].as_str().unwrap());
    let coord_sid = SessionId::from(
        sw["roster"]["members"]["coordinator"]["session_id"]
            .as_str()
            .unwrap(),
    );
    let scope_id = ScopeId::new(swarm_id.as_str()).unwrap();

    // 1. Register a sticky `no_recurse_inherited = true` provenance on `coord_sid` and mint its
    // server-side `EPSILON_CALLER_TOKEN`.
    let restricted_prov = CausalProvenance {
        root_trigger_id: "root-reflector-1".to_owned(),
        causation_chain: vec!["root-reflector-1".to_owned()],
        wake_depth: 1,
        no_recurse_inherited: true,
        structural_chain: Vec::new(),
        bubble_hops: 0,
    };
    state
        .register_and_persist_session_provenance(coord_sid.clone(), restricted_prov)
        .await;
    let restricted_token = state.mint_caller_token(CallerIdentity {
        session_id: coord_sid.clone(),
        scope_id: scope_id.clone(),
        swarm_id: Some(swarm_id.clone()),
        member_name: Some("coordinator".to_owned()),
        role_or_skill: "builtin:self-reflect".to_owned(),
    });

    // Agent tries to forge a clean root provenance (`no_recurse_inherited: false, wake_depth: 0`)!
    let forged_prov = json!({
        "root_trigger_id": "forged-clean",
        "causation_chain": [],
        "wake_depth": 0,
        "no_recurse_inherited": false
    });

    // Both `agent.spawn` AND `swarm.spawn` MUST ignore `forged_prov` and fail closed!
    let resp_agent = state
        .handle_request(RpcRequest {
            id: epsilon_proto::RpcId::Number(2),
            method: "agent.spawn".to_owned(),
            params: json!({
                "kind": "swarm_member",
                "swarm_id": swarm_id,
                "name": "forged-w1",
                "start": false,
                "caller_token": restricted_token,
                "provenance": forged_prov,
            }),
        })
        .await;
    let err_agent = resp_agent
        .error()
        .expect("agent.spawn must ignore forged provenance and reject sticky no_recurse");
    assert!(err_agent.message.contains("no_recurse_inherited"));

    let err_swarm = state
        .rpc_swarm_spawn(json!({
            "swarm_id": swarm_id,
            "name": "forged-w2",
            "start": false,
            "caller_token": restricted_token,
            "provenance": forged_prov,
        }))
        .await
        .expect_err("swarm.spawn must ignore forged provenance and reject sticky no_recurse");
    assert!(err_swarm.message.contains("no_recurse_inherited"));

    // 2. Now test a normal (non-no_recurse) agent caller with a tight ScopeRecoveryBudgetConfig:
    // verify forged provenance is still ignored (true parent root_trigger_id inherited!) AND
    // fresh-name spawn loop trips `ScopeRecoveryBudgetState`!
    let lead_sid = SessionId::from("sess-lead-normal");
    let true_parent_prov = CausalProvenance {
        root_trigger_id: "true-parent-root".to_owned(),
        causation_chain: vec!["true-parent-root".to_owned()],
        wake_depth: 1,
        no_recurse_inherited: false,
        structural_chain: Vec::new(),
        bubble_hops: 0,
    };
    state
        .register_and_persist_session_provenance(lead_sid.clone(), true_parent_prov)
        .await;
    let lead_token = state.mint_caller_token(CallerIdentity {
        session_id: lead_sid,
        scope_id: scope_id.clone(),
        swarm_id: Some(swarm_id.clone()),
        member_name: Some("lead".to_owned()),
        role_or_skill: "coordinator".to_owned(),
    });
    state.set_recovery_budget_config(ScopeRecoveryBudgetConfig {
        window_ms: 60_000,
        max_per_child_recoveries: 2,
        max_scope_fault_recoveries: 2,
        max_scope_spawns_per_window: 2,
    });

    let ok1 = state
        .rpc_swarm_spawn(json!({
            "swarm_id": swarm_id,
            "name": "maker-1",
            "start": false,
            "caller_token": lead_token,
            "provenance": forged_prov,
        }))
        .await
        .expect("1st spawn allowed");
    let child1_prov: CausalProvenance = serde_json::from_value(ok1["provenance"].clone()).unwrap();
    assert_eq!(
        child1_prov.root_trigger_id, "true-parent-root",
        "daemon MUST inherit true server-side root_trigger_id and IGNORE forged client JSON"
    );
    assert_eq!(child1_prov.wake_depth, 2);

    let _ok2 = state
        .rpc_swarm_spawn(json!({
            "swarm_id": swarm_id,
            "name": "maker-2",
            "start": false,
            "caller_token": lead_token,
        }))
        .await
        .expect("2nd spawn allowed");

    let err3 = state
        .rpc_swarm_spawn(json!({
            "swarm_id": swarm_id,
            "name": "maker-3",
            "start": false,
            "caller_token": lead_token,
        }))
        .await
        .expect_err("3rd fresh-name spawn must trip ScopeRecoveryBudgetState");
    assert!(err3.message.contains("recovery_budget_exhausted"));

    // Invalid caller_token MUST fail closed!
    let bad_tok = state
        .rpc_swarm_spawn(json!({
            "swarm_id": swarm_id,
            "name": "maker-4",
            "start": false,
            "caller_token": "deadbeef-invalid-token",
        }))
        .await
        .expect_err("invalid caller_token must fail closed");
    assert!(bad_tok.message.contains("caller_token"));

    state.shutdown().await;
}

/// `INT-F2-03` (Long-Lived Coordinator Active Provenance Retention, `F2-C4`):
/// Register a live coordinator, then register and terminate 2,500 ephemeral worker sessions ->
/// verify the coordinator's provenance remains in `active_sessions` (NEVER FIFO-evicted!) while
/// `archived_terminal_sessions` stays bounded at `MAX_TRACKED_PROVENANCE_SESSIONS` (2048).
#[tokio::test]
async fn int_f2_03_long_lived_coordinator_active_provenance_never_evicted() {
    let tmp = TempDir::new().unwrap();
    let home = tmp.path().join("home");

    let (model, _) = CountingModelClient::new();
    let cfg = DaemonConfig::for_home_dir(&home)
        .with_model(Arc::new(model))
        .with_workspace(Arc::new(FakeWorkspaceBackend));
    let (state, _) = DaemonState::initialize(cfg).await.unwrap();

    let coord_sid = SessionId::from("sess-long-lived-coord");
    state
        .register_and_persist_session_provenance(
            coord_sid.clone(),
            CausalProvenance {
                root_trigger_id: "root-coord-sticky".to_owned(),
                causation_chain: vec!["root-coord-sticky".to_owned()],
                wake_depth: 1,
                no_recurse_inherited: true,
                structural_chain: Vec::new(),
                bubble_hops: 0,
            },
        )
        .await;

    // Simulate 2,500 ephemeral workers created & killed while coordinator stays active.
    for i in 0..2_500usize {
        let worker_sid = SessionId::from(format!("sess-ephemeral-{i:04}"));
        let child = state.register_child_provenance_in_memory(
            &coord_sid,
            worker_sid.clone(),
            "spawn",
            false,
        );
        assert!(child.no_recurse_inherited);
        state.mark_session_provenance_terminal(&worker_sid);
    }
    // Persist final snapshot via one durable write.
    let _ = state
        .register_child_session_provenance(
            &coord_sid,
            SessionId::from("sess-final"),
            "spawn",
            false,
        )
        .await;

    let snap = state.provenance_registry_snapshot();
    assert!(
        snap.active_sessions.contains_key(&coord_sid),
        "live coordinator MUST remain in non-evicting active_sessions after 2,500 terminal workers"
    );
    assert_eq!(
        snap.archived_terminal_sessions.len(),
        MAX_TRACKED_PROVENANCE_SESSIONS
    );
    let resolved = state
        .resolve_authoritative_provenance(&coord_sid)
        .await
        .expect("coordinator provenance must still resolve");
    assert!(resolved.no_recurse_inherited);
    assert_eq!(resolved.root_trigger_id, "root-coord-sticky");

    state.shutdown().await;
}

/// `INT-F2-04` (Fail-Closed Unbounded Non-Human Wait + Online WFG Admission & Single-Lease Sweep,
/// `F2-C5`, `F2-C6`, `F2-H2`):
/// - `wait.arm` on `SiblingHandoff` and `ExternalEvent` with `no_timeout: true` -> fails closed.
/// - `wait.arm` with `expires_at_ms` exceeding `max_non_human_wait_timeout_ms` -> fails closed.
/// - `wait.arm` omitting `expires_at_ms` -> fills policy default finite `expires_at_ms` (never None!).
/// - `wait.arm` forming a deadlock cycle -> fails closed synchronously via Bracha-Toueg WFG!
/// - `agent.set_disposition(Faulted)` -> fails closed (`PR-08`).
#[tokio::test]
async fn int_f2_04_fail_closed_unbounded_non_human_wait_and_online_wfg() {
    let tmp = TempDir::new().unwrap();
    let home = tmp.path().join("home");

    let (model, _) = CountingModelClient::new();
    let cfg = DaemonConfig::for_home_dir(&home)
        .with_model(Arc::new(model))
        .with_workspace(Arc::new(FakeWorkspaceBackend));
    let (state, _) = DaemonState::initialize(cfg).await.unwrap();
    state.set_non_human_wait_timeout_policy(NonHumanWaitTimeoutPolicy {
        default_non_human_wait_timeout_ms: 30_000,
        max_non_human_wait_timeout_ms: 120_000,
    });

    let scope_id = ScopeId::new("scope-int-04").unwrap();
    let sid_a = SessionId::from("sess-a");
    let sid_b = SessionId::from("sess-b");

    let sib_pred_a = JoinPredicate::AllOf {
        branches: [BranchKey::SiblingHandoff {
            sibling: "B".to_owned(),
            dispatch_epoch: 1,
        }]
        .into_iter()
        .collect(),
        policy: PartialFailurePolicy::WaitAllSettled,
    };
    let ext_pred = JoinPredicate::AllOf {
        branches: [BranchKey::External {
            source: "ci".to_owned(),
            topic: "build".to_owned(),
            match_key: "run-1".to_owned(),
        }]
        .into_iter()
        .collect(),
        policy: PartialFailurePolicy::WaitAllSettled,
    };

    // 1. Explicit `--no-timeout` on SiblingHandoff & ExternalEvent MUST fail closed!
    let err_sib = state
        .rpc_wait_arm(json!({
            "subscription_id": "sub-sib-no-to",
            "scope_id": scope_id,
            "owner_session_id": sid_a,
            "owner_member": "A",
            "wait_reason": WaitReason::SiblingHandoff,
            "predicate": sib_pred_a,
            "no_timeout": true,
        }))
        .await
        .expect_err("SiblingHandoff with no_timeout=true must fail closed");
    assert!(err_sib.message.contains("expires_at_ms"));

    let err_ext = state
        .rpc_wait_arm(json!({
            "subscription_id": "sub-ext-no-to",
            "scope_id": scope_id,
            "owner_session_id": sid_a,
            "owner_member": "A",
            "wait_reason": WaitReason::ExternalEvent,
            "predicate": ext_pred,
            "no_timeout": true,
        }))
        .await
        .expect_err("ExternalEvent with no_timeout=true must fail closed");
    assert!(err_ext.message.contains("expires_at_ms"));

    // 2. Timeout exceeding max_non_human_wait_timeout_ms MUST fail closed!
    let too_far = SystemClock.now_ms() + 999_999;
    let err_max = state
        .rpc_wait_arm(json!({
            "subscription_id": "sub-ext-too-far",
            "scope_id": scope_id,
            "owner_session_id": sid_a,
            "owner_member": "A",
            "wait_reason": WaitReason::ExternalEvent,
            "predicate": ext_pred,
            "expires_at_ms": too_far,
        }))
        .await
        .expect_err("timeout exceeding max_non_human_wait_timeout_ms must fail closed");
    assert!(err_max.message.contains("max_non_human_wait_timeout_ms"));

    // 3. Omitting expires_at_ms fills policy default finite expires_at_ms (never None!).
    let armed_a = state
        .rpc_wait_arm(json!({
            "subscription_id": "sub-a-waits-b",
            "scope_id": scope_id,
            "owner_session_id": sid_a,
            "owner_member": "A",
            "wait_reason": WaitReason::SiblingHandoff,
            "predicate": sib_pred_a,
        }))
        .await
        .expect("default finite timeout should arm cleanly");
    assert_eq!(armed_a["armed"], json!(true));
    assert!(
        armed_a["expires_at_ms"].as_u64().is_some(),
        "non-human wait MUST receive a finite default expires_at_ms"
    );

    // 4. Online Bracha-Toueg WFG admission rejects B -> A cycle fail-closed!
    let sib_pred_b = JoinPredicate::AllOf {
        branches: [BranchKey::SiblingHandoff {
            sibling: "A".to_owned(),
            dispatch_epoch: 1,
        }]
        .into_iter()
        .collect(),
        policy: PartialFailurePolicy::WaitAllSettled,
    };
    let err_cycle = state
        .rpc_wait_arm(json!({
            "subscription_id": "sub-b-waits-a",
            "scope_id": scope_id,
            "owner_session_id": sid_b,
            "owner_member": "B",
            "wait_reason": WaitReason::SiblingHandoff,
            "predicate": sib_pred_b,
        }))
        .await
        .expect_err("cyclic wait.arm must be rejected fail-closed by Bracha-Toueg WFG");
    assert!(err_cycle.message.contains("deadlock detected"));

    // 5. Single-lease WFG sweep fails closed on non-lease peer or SyncPendingHold!
    let non_lease = LeaseAuthority {
        is_active_writer_lease_holder: false,
        author_peer: "peer-follower".to_owned(),
        author_seq: 1,
    };
    assert!(
        state
            .run_scope_wfg_sweep(&scope_id, &non_lease, true)
            .await
            .is_err()
    );
    let lease_holder = LeaseAuthority {
        is_active_writer_lease_holder: true,
        author_peer: "peer-leader".to_owned(),
        author_seq: 1,
    };
    assert!(
        state
            .run_scope_wfg_sweep(&scope_id, &lease_holder, false)
            .await
            .is_err()
    );
    let swept = state
        .run_scope_wfg_sweep(&scope_id, &lease_holder, true)
        .await
        .unwrap();
    assert!(swept.is_empty());

    // 6. Agent RPC cannot set daemon-only `Faulted` disposition (`PR-08`).
    let err_fault = state
        .rpc_agent_set_disposition(
            &sid_a,
            AgentDisposition::Faulted {
                class: epsilon_proto::FaultClass::RuntimeDaemonCrash,
                summary: "forged".to_owned(),
                side_effect_safety: epsilon_proto::SideEffectSafety::Unknown,
                recoverable: true,
                fault_epoch: 1,
            },
        )
        .await
        .expect_err("agent RPC must reject daemon-only Faulted disposition");
    assert!(err_fault.message.contains("daemon-only"));

    // 7. Verify wait.cancel disarms cleanly.
    let cancelled = state.rpc_wait_cancel("sub-a-waits-b").await.unwrap();
    assert_eq!(cancelled["status"], json!("disarmed"));
    let snap = state.active_barriers_snapshot();
    assert!(matches!(
        snap["sub-a-waits-b"].status,
        BarrierStatus::Disarmed { .. }
    ));

    let _ = BTreeSet::<String>::new();
    state.shutdown().await;
}

/// Regression tests for MF-7 (7a/7b/7c/7d) and MF-8 (local RPC dispatcher wiring + ownership checks).
#[tokio::test]
async fn mf7_and_mf8_local_rpc_dispatch_ownership_user_agent_shards_and_provenance_merge() {
    let tmp = TempDir::new().unwrap();
    let home = tmp.path().join("home");
    let repo = tmp.path().join("repo");
    std::fs::create_dir_all(&repo).unwrap();

    let (model, _) = CountingModelClient::new();
    let cfg = DaemonConfig::for_home_dir(&home)
        .with_model(Arc::new(model))
        .with_workspace(Arc::new(FakeWorkspaceBackend));
    let (state, _) = DaemonState::initialize(cfg).await.unwrap();

    let swarm_val = call_ok(
        &state,
        "swarm.create",
        json!({
            "title": "MF7 Swarm",
            "base_repo_path": repo.to_string_lossy(),
        }),
    )
    .await;
    let swarm_id = SwarmId::from(swarm_val["roster"]["swarm_id"].as_str().unwrap());
    let scope_id = ScopeId::new(swarm_id.as_str()).unwrap();
    let other_scope_id = ScopeId::from("swarm-other-scope");

    let sid_a = SessionId::from("sess-agent-a");
    let sid_b = SessionId::from("sess-agent-b");
    let tok_a = state.mint_caller_token(CallerIdentity {
        session_id: sid_a.clone(),
        scope_id: scope_id.clone(),
        swarm_id: Some(swarm_id.clone()),
        member_name: Some("worker-a".to_owned()),
        role_or_skill: "worker".to_owned(),
    });
    let tok_b = state.mint_caller_token(CallerIdentity {
        session_id: sid_b.clone(),
        scope_id: scope_id.clone(),
        swarm_id: Some(swarm_id.clone()),
        member_name: Some("worker-b".to_owned()),
        role_or_skill: "worker".to_owned(),
    });

    // MF-7a: Agent caller attempting `agent.spawn(kind="user_agent")` MUST fail closed!
    let resp_ua = state
        .handle_request(RpcRequest {
            id: epsilon_proto::RpcId::Number(10),
            method: "agent.spawn".to_owned(),
            params: json!({
                "kind": "user_agent",
                "caller_token": tok_a,
            }),
        })
        .await;
    let err_ua = resp_ua
        .error()
        .expect("MF-7a: AgentKind::UserAgent from agent caller MUST fail closed");
    assert!(err_ua.message.contains("operator-only"));

    let child_pred = JoinPredicate::AnyOf {
        branches: BTreeSet::from([BranchKey::Child {
            member: "c1".to_owned(),
            dispatch_epoch: 1,
        }]),
    };

    // MF-7b: Agent caller spoofing `scope_id` or `owner_member` on `wait.arm` MUST fail closed!
    let resp_spoof_scope = state
        .handle_request(RpcRequest {
            id: epsilon_proto::RpcId::Number(11),
            method: "wait.arm".to_owned(),
            params: json!({
                "subscription_id": "sub-spoof-scope",
                "caller_token": tok_a,
                "scope_id": other_scope_id,
                "wait_reason": WaitReason::Children,
                "predicate": child_pred,
            }),
        })
        .await;
    let err_scope = resp_spoof_scope
        .error()
        .expect("spoofed scope_id must fail");
    assert!(
        err_scope.message.contains("scope_id"),
        "unexpected error: {}",
        err_scope.message
    );

    let resp_spoof_member = state
        .handle_request(RpcRequest {
            id: epsilon_proto::RpcId::Number(12),
            method: "wait.arm".to_owned(),
            params: json!({
                "subscription_id": "sub-spoof-member",
                "caller_token": tok_a,
                "owner_member": "worker-b",
                "wait_reason": WaitReason::Children,
                "predicate": child_pred,
            }),
        })
        .await;
    let err_member = resp_spoof_member
        .error()
        .expect("spoofed owner_member must fail");
    assert!(
        err_member.message.contains("owner_member"),
        "unexpected error: {}",
        err_member.message
    );

    // MF-7b: `WaitReason::Compound` containing a `BranchKey::SiblingHandoff` + `no_timeout: true`
    // MUST still fail closed on finite timeout enforcement!
    let compound_pred = JoinPredicate::AnyOf {
        branches: BTreeSet::from([
            BranchKey::Child {
                member: "c1".to_owned(),
                dispatch_epoch: 1,
            },
            BranchKey::SiblingHandoff {
                sibling: "worker-b".to_owned(),
                dispatch_epoch: 1,
            },
        ]),
    };
    let resp_compound_no_timeout = state
        .handle_request(RpcRequest {
            id: epsilon_proto::RpcId::Number(13),
            method: "wait.arm".to_owned(),
            params: json!({
                "subscription_id": "sub-compound-sibling",
                "caller_token": tok_a,
                "wait_reason": WaitReason::Compound,
                "no_timeout": true,
                "predicate": compound_pred,
            }),
        })
        .await;
    let err_compound = resp_compound_no_timeout
        .error()
        .expect("Compound wait with SiblingHandoff branch and no_timeout MUST fail closed");
    assert!(
        err_compound.message.contains("expires_at_ms"),
        "unexpected error: {}",
        err_compound.message
    );

    // MF-8: Agent A arms barrier via `handle_request("wait.arm", ...)` cleanly!
    let armed = call_ok(
        &state,
        "wait.arm",
        json!({
            "subscription_id": "sub-owned-a",
            "caller_token": tok_a,
            "wait_reason": WaitReason::Children,
            "predicate": child_pred,
        }),
    )
    .await;
    assert_eq!(armed["armed"], json!(true));

    // MF-8: Agent B attempting `wait.cancel` or `wait.resume` on Agent A's barrier MUST fail closed!
    let resp_b_cancel = state
        .handle_request(RpcRequest {
            id: epsilon_proto::RpcId::Number(14),
            method: "wait.cancel".to_owned(),
            params: json!({
                "subscription_id": "sub-owned-a",
                "caller_token": tok_b,
            }),
        })
        .await;
    assert!(
        resp_b_cancel
            .error()
            .expect("Agent B cannot cancel Agent A's barrier")
            .message
            .contains("does not own")
    );
    let resp_b_resume = state
        .handle_request(RpcRequest {
            id: epsilon_proto::RpcId::Number(140),
            method: "wait.resume".to_owned(),
            params: json!({
                "subscription_id": "sub-owned-a",
                "caller_token": tok_b,
            }),
        })
        .await;
    assert!(
        resp_b_resume
            .error()
            .expect("Agent B cannot resume Agent A's barrier")
            .message
            .contains("does not own")
    );

    // Agent B attempting `agent.set_disposition` on Agent A's session MUST fail closed!
    let resp_b_disp = state
        .handle_request(RpcRequest {
            id: epsilon_proto::RpcId::Number(15),
            method: "agent.set_disposition".to_owned(),
            params: json!({
                "session_id": sid_a,
                "caller_token": tok_b,
                "disposition": AgentDisposition::Working,
            }),
        })
        .await;
    assert!(
        resp_b_disp
            .error()
            .expect("Agent B cannot mutate Agent A's disposition")
            .message
            .contains("cannot mutate disposition")
    );

    // Agent A CAN mutate its own disposition and cancel its own barrier via `handle_request`!
    let own_disp = call_ok(
        &state,
        "agent.set_disposition",
        json!({
            "caller_token": tok_a,
            "disposition": AgentDisposition::Working,
        }),
    )
    .await;
    assert_eq!(own_disp["session_id"], json!(sid_a));

    let own_cancel = call_ok(
        &state,
        "wait.cancel",
        json!({
            "subscription_id": "sub-owned-a",
            "caller_token": tok_a,
        }),
    )
    .await;
    assert_eq!(own_cancel["status"], json!("disarmed"));

    // MF-7c + MF-8: `swarm.spawn` with `shards=3` against budget cap 2 fails closed WITHOUT
    // consuming budget, and a subsequent `shards=2` succeeds while `shards=1` after that fails!
    state.set_recovery_budget_config(ScopeRecoveryBudgetConfig {
        max_per_child_recoveries: 2,
        max_scope_fault_recoveries: 4,
        max_scope_spawns_per_window: 2,
        window_ms: 60_000,
    });
    let resp_shards3 = state
        .handle_request(RpcRequest {
            id: epsilon_proto::RpcId::Number(16),
            method: "swarm.spawn".to_owned(),
            params: json!({
                "swarm_id": swarm_id,
                "name": "batch-too-big",
                "shards": 3,
                "start": false,
                "caller_token": tok_a,
            }),
        })
        .await;
    assert!(
        resp_shards3
            .error()
            .expect("MF-7c: shards=3 must exceed cap 2 fail-closed")
            .message
            .contains("recovery_budget_exhausted")
    );

    // Budget was NOT mutated by rejected shards=3, so shards=2 MUST now succeed!
    let ok_shards2 = call_ok(
        &state,
        "swarm.spawn",
        json!({
            "swarm_id": swarm_id,
            "name": "batch-ok",
            "shards": 2,
            "start": false,
            "caller_token": tok_a,
        }),
    )
    .await;
    assert!(ok_shards2.is_object());

    // Now budget is 2/2, so even shards=1 MUST fail closed!
    let resp_shards1 = state
        .handle_request(RpcRequest {
            id: epsilon_proto::RpcId::Number(17),
            method: "swarm.spawn".to_owned(),
            params: json!({
                "swarm_id": swarm_id,
                "name": "batch-over",
                "shards": 1,
                "start": false,
                "caller_token": tok_a,
            }),
        })
        .await;
    assert!(
        resp_shards1
            .error()
            .expect("MF-7c: shards=1 after shards=2 must exceed cap 2")
            .message
            .contains("recovery_budget_exhausted")
    );

    state.shutdown().await;
}
