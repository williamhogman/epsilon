//! Deterministic simulation tests for Wave 2a (ADR 0014, `[D45]`, `[D56]`..`[D58]`, `[D62]`):
//! - First-class `ProjectStore` CRUD, path-traversal hygiene, `TokenBudget` fail-closed, `PR-01` determinism
//! - Hierarchical `SwarmTree`, legacy `roster.json` backfill, cycle-safe traversal, atomic `PR-09` recursive subtree kill
//! - Pinned `UserAgentStore` init, monotonic `epoch` fencing, home migration, strict 2-tool chief-of-staff prompt
//! - `StallCheck` silence without active workers & single-fire anti-spam latch

use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use epsilon_core::{
    AddWorkerRequest, COORDINATOR_NAME, Clock, CoreError, CoreResult, CreateProjectRequest,
    CreateSwarmConfig, DirtyStatus, ProjectStore, RngSource, SalvageReport, Scheduler,
    SchedulerTrigger, SwarmDeps, SwarmManager, UpdateProjectRequest, UserAgentStore,
    WorkspaceBackend, WorkspaceFs, WorkspaceHandle, build_user_agent_system_prompt,
    validate_project_slug,
};
use epsilon_proto::{
    EntryId, EntryKind, MemberState, ModelConfig, ProjectSlug, PromptMode, SessionEntry, SessionId,
    SwarmId, TokenBudget, TokenUsage, UserAgentPlacement, WorkspaceMode,
};
use epsilon_sim::{FakeFs, FakeWorkspaceBackend, SeededRng, VirtualClock};

/// Wrapper around `FakeWorkspaceBackend` that records exact removal order to verify post-order teardown.
struct RecordingWorkspaceBackend {
    inner: FakeWorkspaceBackend,
    removed_order: Mutex<Vec<String>>,
}

impl RecordingWorkspaceBackend {
    fn new() -> Self {
        Self {
            inner: FakeWorkspaceBackend::new(),
            removed_order: Mutex::new(Vec::new()),
        }
    }

    fn set_dirty(&self, name: &str, status: DirtyStatus) -> CoreResult<()> {
        self.inner.set_dirty(name, status)
    }

    fn removed_order(&self) -> Vec<String> {
        self.removed_order
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .clone()
    }

    fn list_names(&self) -> Vec<String> {
        self.inner.list_names()
    }
}

#[async_trait]
impl WorkspaceBackend for RecordingWorkspaceBackend {
    fn name(&self) -> &'static str {
        self.inner.name()
    }

    async fn create(
        &self,
        base_repo: &str,
        name: &str,
        mode: WorkspaceMode,
    ) -> CoreResult<WorkspaceHandle> {
        self.inner.create(base_repo, name, mode).await
    }

    async fn fork(&self, source: &WorkspaceHandle, name: &str) -> CoreResult<WorkspaceHandle> {
        self.inner.fork(source, name).await
    }

    async fn is_dirty(&self, handle: &WorkspaceHandle) -> CoreResult<DirtyStatus> {
        self.inner.is_dirty(handle).await
    }

    async fn detect(&self, path: &str) -> CoreResult<bool> {
        self.inner.detect(path).await
    }

    async fn salvage(&self, handle: &WorkspaceHandle) -> CoreResult<SalvageReport> {
        self.inner.salvage(handle).await
    }

    async fn remove(&self, handle: &WorkspaceHandle, force: bool) -> CoreResult<()> {
        self.inner.remove(handle, force).await?;
        self.removed_order
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .push(handle.name.clone());
        Ok(())
    }
}

async fn run_project_store_scenario(seed_start_ms: u64) -> (String, Vec<ProjectSlug>) {
    let clock = Arc::new(VirtualClock::new(seed_start_ms));
    let fs = Arc::new(FakeFs::new());
    let store = ProjectStore::new("/home/sim/.epsilon", Arc::clone(&fs), clock.clone());

    // Strict slug hygiene (path traversal and invalid characters fail closed).
    for bad in [
        "",
        "../escape",
        "a/b",
        "a\\b",
        "Upper",
        "-dash",
        "_under",
        "has space",
        &"a".repeat(65),
    ] {
        assert!(
            validate_project_slug(bad).is_err(),
            "slug '{bad}' must be rejected"
        );
    }

    // Create in unsorted order to verify deterministic BTreeMap listing.
    let zeta = store
        .create(CreateProjectRequest {
            slug: ProjectSlug::from("zeta"),
            title: "Zeta Service".to_owned(),
            repo_path: "/repos/zeta".to_owned(),
            canonical_git_remote: None,
            default_model: Some(ModelConfig::new("gemini-4-neon")),
            token_budget: Some(TokenBudget {
                max_total_tokens: Some(1000),
                max_prompt_tokens: Some(700),
                max_output_tokens: Some(400),
                ..TokenBudget::default()
            }),
            mcp_config_path: Some("/repos/zeta/mcp.json".to_owned()),
            skills_paths: vec!["/repos/zeta/skills".to_owned()],
            reflection_policy: None,
        })
        .await
        .expect("create zeta");
    assert_eq!(zeta.created_at_ms, seed_start_ms);

    // Duplicate creation fails closed.
    let dup = store
        .create(CreateProjectRequest {
            slug: ProjectSlug::from("zeta"),
            title: "Dup".to_owned(),
            repo_path: "/repos/zeta".to_owned(),
            canonical_git_remote: None,
            default_model: None,
            token_budget: None,
            mcp_config_path: None,
            skills_paths: Vec::new(),
            reflection_policy: None,
        })
        .await;
    assert!(matches!(dup, Err(CoreError::InvalidState(_))));

    clock.advance(50);
    store
        .create(CreateProjectRequest {
            slug: ProjectSlug::from("alpha"),
            title: "Alpha Core".to_owned(),
            repo_path: "/repos/alpha".to_owned(),
            canonical_git_remote: None,
            default_model: None,
            token_budget: None,
            mcp_config_path: None,
            skills_paths: Vec::new(),
            reflection_policy: None,
        })
        .await
        .expect("create alpha");

    let listed = store.list().await.expect("list projects");
    let slugs: Vec<ProjectSlug> = listed.iter().map(|p| p.slug.clone()).collect();
    assert_eq!(
        slugs,
        vec![ProjectSlug::from("alpha"), ProjectSlug::from("zeta")]
    );

    // Update alpha title & default model.
    clock.advance(25);
    let updated = store
        .update(
            "alpha",
            UpdateProjectRequest {
                title: Some("Alpha Updated".to_owned()),
                default_model: Some(Some(ModelConfig::new("gpt-6.3-astra"))),
                ..UpdateProjectRequest::default()
            },
        )
        .await
        .expect("update alpha");
    assert_eq!(updated.title, "Alpha Updated");
    assert_eq!(updated.updated_at_ms, seed_start_ms + 75);

    // TokenBudget fail-closed enforcement ([D62]).
    assert!(store.check_budget("zeta").await.is_ok());
    clock.advance(10);
    store
        .record_usage(
            "zeta",
            TokenUsage {
                prompt_tokens: 600,
                cached_tokens: 0,
                thought_tokens: 50,
                output_tokens: 200,
                total_tokens: 850,
            },
        )
        .await
        .expect("record usage 1");
    assert!(store.check_budget("zeta").await.is_ok());

    clock.advance(10);
    store
        .record_usage(
            "zeta",
            TokenUsage {
                prompt_tokens: 120,
                cached_tokens: 0,
                thought_tokens: 0,
                output_tokens: 50,
                total_tokens: 170,
            },
        )
        .await
        .expect("record usage 2");
    let budget_err = store
        .check_budget("zeta")
        .await
        .expect_err("exceeded budget must fail closed");
    assert!(
        budget_err
            .to_string()
            .contains("total token budget exceeded"),
        "unexpected error: {budget_err}"
    );

    // Delete alpha and verify it is no longer listed.
    let deleted = store.delete("alpha").await.expect("delete alpha");
    assert_eq!(deleted.slug.as_str(), "alpha");
    assert!(matches!(
        store.get("alpha").await,
        Err(CoreError::NotFound(_))
    ));

    let zeta_json = fs
        .read_to_string("/home/sim/.epsilon/projects/zeta/project.json")
        .await
        .expect("read zeta project.json");
    let final_slugs = store
        .list()
        .await
        .expect("list final")
        .into_iter()
        .map(|p| p.slug)
        .collect();
    (zeta_json, final_slugs)
}

#[tokio::test]
async fn project_store_crud_budget_fail_closed_and_pr01_determinism() {
    let (json_a, slugs_a) = run_project_store_scenario(1_700_000_000_000).await;
    let (json_b, slugs_b) = run_project_store_scenario(1_700_000_000_000).await;
    assert_eq!(json_a, json_b, "PR-01 byte-identical project.json replay");
    assert_eq!(slugs_a, vec![ProjectSlug::from("zeta")]);
    assert_eq!(slugs_a, slugs_b);
}

#[tokio::test]
async fn swarm_tree_hierarchy_legacy_backfill_and_cycle_safety() {
    let seed = 0x5EED_2A01u64;
    let clock = Arc::new(VirtualClock::new(10_000));
    let rng = Arc::new(SeededRng::new(seed));
    let fs = Arc::new(FakeFs::new());
    let ws = Arc::new(FakeWorkspaceBackend::new());
    let deps = SwarmDeps {
        clock: clock.clone(),
        rng: rng.clone(),
        fs: fs.clone(),
        workspace: ws.clone(),
    };

    let mut swarm = SwarmManager::create(
        deps.clone(),
        CreateSwarmConfig {
            swarm_id: Some(SwarmId::from("tree-sim")),
            title: "Tree Sim".to_owned(),
            base_repo_path: "/repo".to_owned(),
            swarm_dir: "/state/swarms/tree-sim".to_owned(),
            coordinator_model: ModelConfig::new("gemini-4-neon"),
            stall_timeout_ms: None,
            project: Some(ProjectSlug::from("epsilon")),
        },
    )
    .await
    .expect("create swarm");

    // coordinator (0) -> worker-a (1) -> helper-1 (2) -> sub-1 (3), and worker-b (1)
    swarm
        .add_worker(AddWorkerRequest {
            requester: COORDINATOR_NAME.to_owned(),
            name: "worker-b".to_owned(),
            workspace_mode: WorkspaceMode::Worktree,
            fork_from_member: None,
            model: None,
            shards: None,
            brief: String::new(),
            ephemeral: false,
        })
        .await
        .expect("add worker-b");
    swarm
        .add_worker(AddWorkerRequest {
            requester: COORDINATOR_NAME.to_owned(),
            name: "worker-a".to_owned(),
            workspace_mode: WorkspaceMode::Worktree,
            fork_from_member: None,
            model: None,
            shards: None,
            brief: String::new(),
            ephemeral: false,
        })
        .await
        .expect("add worker-a");
    swarm
        .add_worker(AddWorkerRequest {
            requester: "worker-a".to_owned(),
            name: "helper-1".to_owned(),
            workspace_mode: WorkspaceMode::Inherit,
            fork_from_member: None,
            model: None,
            shards: None,
            brief: String::new(),
            ephemeral: false,
        })
        .await
        .expect("add helper-1");
    swarm
        .add_worker(AddWorkerRequest {
            requester: "helper-1".to_owned(),
            name: "sub-1".to_owned(),
            workspace_mode: WorkspaceMode::Worktree,
            fork_from_member: None,
            model: None,
            shards: None,
            brief: String::new(),
            ephemeral: false,
        })
        .await
        .expect("add sub-1");

    assert_eq!(swarm.member(COORDINATOR_NAME).unwrap().depth, 0);
    assert_eq!(swarm.member("worker-a").unwrap().depth, 1);
    assert_eq!(
        swarm.member("worker-a").unwrap().parent.as_deref(),
        Some(COORDINATOR_NAME)
    );
    assert_eq!(swarm.member("helper-1").unwrap().depth, 2);
    assert_eq!(
        swarm.member("helper-1").unwrap().parent.as_deref(),
        Some("worker-a")
    );
    assert_eq!(swarm.member("sub-1").unwrap().depth, 3);

    let tree = swarm.build_tree();
    assert_eq!(tree.name, COORDINATOR_NAME);
    assert_eq!(tree.depth, 0);
    assert_eq!(tree.children.len(), 2);
    // Deterministic alphabetical order: worker-a before worker-b
    assert_eq!(tree.children[0].name, "worker-a");
    assert_eq!(tree.children[1].name, "worker-b");
    assert_eq!(tree.children[0].children[0].name, "helper-1");
    assert_eq!(tree.children[0].children[0].children[0].name, "sub-1");

    let desc = swarm
        .descendants_postorder("worker-a")
        .expect("descendants");
    assert_eq!(desc, vec!["sub-1", "helper-1"]);
    assert_eq!(
        swarm.subtree_postorder("worker-a").expect("subtree"),
        vec!["sub-1", "helper-1", "worker-a"]
    );
    assert!(swarm.descendants_postorder("worker-b").unwrap().is_empty());

    // Backwards-compatible legacy roster.json WITHOUT parent/depth/project fields.
    let legacy_dir = "/state/swarms/legacy";
    let legacy_json = r#"{
        "swarm_id": "legacy",
        "title": "Legacy Roster",
        "base_repo_path": "/repo",
        "members": {
            "coordinator": {
                "name": "coordinator",
                "session_id": "sess-c",
                "state": "waiting",
                "model": {"model": "gemini-4-neon"},
                "workspace_mode": "inherit",
                "workspace_path": "/repo"
            },
            "w1": {
                "name": "w1",
                "session_id": "sess-w1",
                "state": "waiting",
                "model": {"model": "gemini-4-neon"},
                "workspace_mode": "inherit",
                "workspace_path": "/repo",
                "spawned_by": "coordinator"
            },
            "h1": {
                "name": "h1",
                "session_id": "sess-h1",
                "state": "waiting",
                "model": {"model": "gemini-4-neon"},
                "workspace_mode": "inherit",
                "workspace_path": "/repo",
                "spawned_by": "w1"
            }
        },
        "created_at_ms": 100
    }"#;
    fs.write_bytes("/state/swarms/legacy/roster.json", legacy_json.as_bytes())
        .await
        .expect("write legacy roster");
    let loaded_legacy = SwarmManager::load(deps.clone(), legacy_dir)
        .await
        .expect("load legacy roster");
    assert_eq!(
        loaded_legacy.member("w1").unwrap().parent.as_deref(),
        Some("coordinator")
    );
    assert_eq!(loaded_legacy.member("w1").unwrap().depth, 1);
    assert_eq!(
        loaded_legacy.member("h1").unwrap().parent.as_deref(),
        Some("w1")
    );
    assert_eq!(loaded_legacy.member("h1").unwrap().depth, 2);

    // Corrupted cyclic roster.json must NOT infinite-loop on load/build_tree/descendants_postorder!
    let cyclic_dir = "/state/swarms/cyclic";
    let cyclic_json = r#"{
        "swarm_id": "cyclic",
        "title": "Cyclic Roster",
        "base_repo_path": "/repo",
        "members": {
            "coordinator": {
                "name": "coordinator",
                "session_id": "sess-c",
                "state": "waiting",
                "model": {"model": "gemini-4-neon"},
                "workspace_mode": "inherit",
                "workspace_path": "/repo"
            },
            "a": {
                "name": "a",
                "session_id": "sess-a",
                "state": "waiting",
                "model": {"model": "gemini-4-neon"},
                "workspace_mode": "inherit",
                "workspace_path": "/repo",
                "parent": "b"
            },
            "b": {
                "name": "b",
                "session_id": "sess-b",
                "state": "waiting",
                "model": {"model": "gemini-4-neon"},
                "workspace_mode": "inherit",
                "workspace_path": "/repo",
                "parent": "a"
            }
        },
        "created_at_ms": 200
    }"#;
    fs.write_bytes("/state/swarms/cyclic/roster.json", cyclic_json.as_bytes())
        .await
        .expect("write cyclic roster");
    let loaded_cyclic = SwarmManager::load(deps, cyclic_dir)
        .await
        .expect("load cyclic roster without hanging");
    let cyc_tree = loaded_cyclic.build_tree();
    assert_eq!(cyc_tree.name, COORDINATOR_NAME);
    let cyc_desc = loaded_cyclic
        .descendants_postorder("a")
        .expect("cycle-safe descendants");
    assert_eq!(cyc_desc, vec!["b"]);
    assert!(!loaded_cyclic.is_strict_ancestor("coordinator", "a"));
}

#[tokio::test]
async fn swarm_kill_worker_subtree_atomic_pr09_dirty_child_refusal_and_postorder() {
    let seed = 0x5EED_2A02u64;
    let clock = Arc::new(VirtualClock::new(20_000));
    let rng = Arc::new(SeededRng::new(seed));
    let fs = Arc::new(FakeFs::new());
    let ws = Arc::new(RecordingWorkspaceBackend::new());
    let deps = SwarmDeps {
        clock,
        rng,
        fs,
        workspace: ws.clone(),
    };

    let mut swarm = SwarmManager::create(
        deps,
        CreateSwarmConfig {
            swarm_id: Some(SwarmId::from("subtree-pr09")),
            title: "PR-09 Subtree".to_owned(),
            base_repo_path: "/repo".to_owned(),
            swarm_dir: "/state/swarms/subtree-pr09".to_owned(),
            coordinator_model: ModelConfig::new("gemini-4-neon"),
            stall_timeout_ms: None,
            project: None,
        },
    )
    .await
    .expect("create swarm");

    for (req, name) in [
        (COORDINATOR_NAME, "worker-a"),
        (COORDINATOR_NAME, "worker-b"),
        ("worker-a", "helper-1"),
        ("helper-1", "sub-1"),
    ] {
        swarm
            .add_worker(AddWorkerRequest {
                requester: req.to_owned(),
                name: name.to_owned(),
                workspace_mode: WorkspaceMode::Worktree,
                fork_from_member: None,
                model: None,
                shards: None,
                brief: String::new(),
                ephemeral: false,
            })
            .await
            .expect("add worker");
    }

    // Ownership guard: peer worker-b may NOT kill worker-a's subtree.
    let unauth = swarm
        .kill_worker_subtree("worker-b", "worker-a", true)
        .await;
    assert!(matches!(unauth, Err(CoreError::InvalidState(_))));

    // Mark deepest child `sub-1` dirty while parent `worker-a` and middle `helper-1` are clean.
    ws.set_dirty(
        "sub-1",
        DirtyStatus {
            is_dirty: true,
            uncommitted_files: vec!["src/wip.rs".to_owned()],
            unmerged_commits: 0,
        },
    )
    .expect("mark sub-1 dirty");

    // Atomic PR-09 refusal: dirty child MUST leave parent, middle, and child ALL intact!
    let dirty_err = swarm
        .kill_worker_subtree(COORDINATOR_NAME, "worker-a", false)
        .await
        .expect_err("dirty child must fail closed atomically");
    assert!(
        matches!(dirty_err, CoreError::DirtyWorkspace { .. }),
        "expected DirtyWorkspace, got {dirty_err:?}"
    );
    assert!(
        ws.removed_order().is_empty(),
        "ZERO worktrees may be removed"
    );
    for alive in ["worker-a", "helper-1", "sub-1", "worker-b"] {
        assert_ne!(
            swarm.member(alive).unwrap().state,
            MemberState::Killed,
            "member '{alive}' must remain alive after atomic PR-09 refusal"
        );
    }
    assert_eq!(ws.list_names().len(), 4);

    // Clean `sub-1` and kill recursively: worktrees MUST be removed in post-order (children first).
    ws.set_dirty("sub-1", DirtyStatus::default())
        .expect("clean sub-1");
    let killed = swarm
        .kill_worker_subtree(COORDINATOR_NAME, "worker-a", false)
        .await
        .expect("clean recursive kill succeeds");
    let killed_names: Vec<&str> = killed.iter().map(|m| m.name.as_str()).collect();
    assert_eq!(killed_names, vec!["sub-1", "helper-1", "worker-a"]);
    assert_eq!(ws.removed_order(), vec!["sub-1", "helper-1", "worker-a"]);
    for dead in ["sub-1", "helper-1", "worker-a"] {
        assert_eq!(swarm.member(dead).unwrap().state, MemberState::Killed);
    }
    // Sibling `worker-b` remains untouched.
    assert_ne!(swarm.member("worker-b").unwrap().state, MemberState::Killed);
}

#[tokio::test]
async fn user_agent_pinned_init_monotonic_epoch_fence_and_migration() {
    let seed = 0x5EED_2A03u64;
    let clock = Arc::new(VirtualClock::new(50_000));
    let rng = Arc::new(SeededRng::new(seed));
    let fs = Arc::new(FakeFs::new());
    let store = UserAgentStore::new("/home/sim/.epsilon", fs.clone(), clock.clone(), rng.clone());

    assert!(store.status().await.expect("status").is_none());
    assert!(matches!(
        store.require_record().await,
        Err(CoreError::NotFound(_))
    ));

    // Init pinned at epoch 1.
    let rec = store
        .init_pinned("home-srv-1", ModelConfig::new("gemini-4-neon"))
        .await
        .expect("init pinned");
    assert_eq!(rec.epoch, 1);
    assert_eq!(
        rec.placement,
        UserAgentPlacement::Pinned {
            server_id: "home-srv-1".to_owned()
        }
    );
    assert_eq!(rec.home_dir, "/home/sim/.epsilon/user-agent");

    // Duplicate init fails closed.
    assert!(matches!(
        store
            .init_pinned("home-srv-2", ModelConfig::new("gemini-4-neon"))
            .await,
        Err(CoreError::InvalidState(_))
    ));

    // Chief-of-staff system prompt upholds strict 2-tool core ([D57]).
    let prompt = build_user_agent_system_prompt(&rec);
    assert!(prompt.contains("home-srv-1"));
    assert!(prompt.contains("epoch 1"));
    assert!(prompt.contains("`bash`"));
    assert!(prompt.contains("`view_image`"));
    assert!(prompt.contains("epsilon"));

    // Epoch fencing checks.
    assert!(store.assert_epoch(1).await.is_ok());
    assert!(matches!(
        store.assert_epoch(0).await,
        Err(CoreError::InvalidState(_))
    ));
    assert!(matches!(
        store.assert_epoch(2).await,
        Err(CoreError::InvalidState(_))
    ));

    // Non-increasing next.epoch fails closed.
    let mut non_monotonic = rec.clone();
    non_monotonic.epoch = 1;
    assert!(matches!(
        store.write_fenced_epoch_transition(1, non_monotonic).await,
        Err(CoreError::InvalidState(_))
    ));

    // Migrate home bumps epoch 1 -> 2.
    clock.advance(500);
    let migrated = store
        .migrate_home(1, "home-srv-2")
        .await
        .expect("migrate home");
    assert_eq!(migrated.epoch, 2);
    assert_eq!(
        migrated.placement,
        UserAgentPlacement::Pinned {
            server_id: "home-srv-2".to_owned()
        }
    );
    assert_eq!(migrated.updated_at_ms, 50_500);

    // Stale epoch 1 migration AND stale epoch 1 session append fail closed!
    assert!(matches!(
        store.migrate_home(1, "home-srv-3").await,
        Err(CoreError::InvalidState(_))
    ));
    let tree = store.load_session_tree().await.expect("load session tree");
    let head_id = tree.head_id().cloned();
    let entry = SessionEntry {
        id: EntryId::from(rng.next_id("ent")),
        parent_id: head_id,
        ts_ms: clock.now_ms(),
        kind: EntryKind::UserMessage {
            text: "Status across projects?".to_owned(),
            mode: PromptMode::Normal,
        },
    };
    assert!(matches!(
        store.append_entry_fenced(1, entry.clone()).await,
        Err(CoreError::InvalidState(_))
    ));

    // Current epoch 2 append succeeds durably.
    store
        .append_entry_fenced(2, entry)
        .await
        .expect("epoch 2 append succeeds");
    let reloaded_tree = store.load_session_tree().await.expect("reload tree");
    assert_eq!(reloaded_tree.active_branch().unwrap().len(), 2);
}

#[tokio::test]
async fn stall_check_silent_without_active_workers_and_never_spams_overnight() {
    let seed = 0x5EED_2A04u64;
    let clock = Arc::new(VirtualClock::new(100_000));
    let rng = Arc::new(SeededRng::new(seed));
    let fs = Arc::new(FakeFs::new());
    let ws = Arc::new(FakeWorkspaceBackend::new());
    let deps = SwarmDeps {
        clock: clock.clone(),
        rng: rng.clone(),
        fs,
        workspace: ws,
    };

    // 1. SwarmManager with 0 non-coordinator workers: coordinator waiting overnight -> ZERO stall alerts.
    let mut swarm = SwarmManager::create(
        deps,
        CreateSwarmConfig {
            swarm_id: Some(SwarmId::from("idle-swarm")),
            title: "Idle".to_owned(),
            base_repo_path: "/repo".to_owned(),
            swarm_dir: "/state/swarms/idle-swarm".to_owned(),
            coordinator_model: ModelConfig::new("gemini-4-neon"),
            stall_timeout_ms: Some(300_000),
            project: None,
        },
    )
    .await
    .expect("create swarm");
    swarm
        .set_member_state(COORDINATOR_NAME, MemberState::Waiting)
        .await
        .expect("coord waiting");
    clock.advance(8 * 60 * 60 * 1_000); // 8 hours
    assert!(
        swarm.check_stall().await.unwrap().is_none(),
        "must not fire StallCheck with 0 active non-coordinator workers"
    );

    // 2. Scheduler one-shot latch: fires once when stalled, does NOT spam every 5m until new activity.
    let mut sched = Scheduler::new(clock.clone(), rng);
    let swid = SwarmId::from("active-swarm");
    sched
        .register_stall_monitor(swid.clone(), SessionId::from("sess-coord"), 300_000)
        .expect("register monitor");
    sched.report_swarm_waiting(&swid, true, true);

    clock.advance(300_000);
    let first = sched.tick();
    assert_eq!(first.len(), 1);
    assert!(matches!(first[0], SchedulerTrigger::SwarmStallCheck { .. }));

    // Simulate coordinator finishing its StallCheck turn and returning to Waiting without new work.
    for _ in 0..20 {
        sched.report_swarm_waiting(&swid, false, true);
        sched.report_swarm_waiting(&swid, true, true);
        clock.advance(300_000);
        assert!(
            sched.tick().is_empty(),
            "must NOT re-arm StallCheck until notify_swarm_activity"
        );
    }

    // Genuine new board/worker activity clears latch and allows future stall alert.
    sched.notify_swarm_activity(&swid);
    sched.report_swarm_waiting(&swid, true, true);
    clock.advance(300_000);
    let after_activity = sched.tick();
    assert_eq!(after_activity.len(), 1);
    assert!(matches!(
        after_activity[0],
        SchedulerTrigger::SwarmStallCheck { .. }
    ));
}
