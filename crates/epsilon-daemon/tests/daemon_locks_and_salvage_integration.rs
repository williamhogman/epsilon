//! Integration tests for Phase 0 / Slice S0.1 `[D35]` / `PR-09` `WorkspaceBackend::salvage()`
//! wiring into `swarm.kill` (single & recursive, clean & dirty, unmerged commits, fail-closed on
//! salvage error).

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use async_trait::async_trait;
use epsilon_core::{
    CoreError, CoreResult, DirtyStatus, ModelClient, ModelEventStream, ModelRequest,
    ModelStreamEvent, SalvageReport, WorkspaceBackend, WorkspaceHandle,
};
use epsilon_daemon::{DaemonConfig, DaemonState, error_codes};
use epsilon_proto::{RpcId, RpcOutcome, RpcRequest, TokenUsage, WorkspaceMode};
use epsilon_workspace::GitWorktreeBackend;
use futures::stream;
use serde_json::{Value, json};
use tempfile::TempDir;

struct StubModelClient;

#[async_trait]
impl ModelClient for StubModelClient {
    async fn stream_turn(&self, _req: ModelRequest) -> CoreResult<ModelEventStream> {
        Ok(Box::pin(stream::iter(vec![Ok(ModelStreamEvent::Done {
            usage: Some(TokenUsage::default()),
            finish_reason: Some("STOP".to_owned()),
        })])))
    }
}

fn init_git_repo(dir: &Path) {
    std::fs::create_dir_all(dir).expect("create repo dir");
    for args in [
        vec!["init", "-q"],
        vec!["config", "user.email", "test@epsilon.local"],
        vec!["config", "user.name", "Epsilon Test"],
    ] {
        let status = std::process::Command::new("git")
            .args(&args)
            .current_dir(dir)
            .status()
            .expect("git init");
        assert!(status.success(), "git {args:?} failed");
    }
    std::fs::write(dir.join("tracked.txt"), "line1\n").expect("write tracked.txt");
    for args in [
        vec!["add", "tracked.txt"],
        vec!["commit", "-q", "-m", "initial commit"],
    ] {
        let status = std::process::Command::new("git")
            .args(&args)
            .current_dir(dir)
            .status()
            .expect("git commit");
        assert!(status.success(), "git {args:?} failed");
    }
}

async fn rpc_ok(state: &Arc<DaemonState>, method: &str, params: Value) -> Value {
    let resp = state
        .handle_request(RpcRequest::new(RpcId::from(1u64), method, params))
        .await;
    match resp.outcome {
        RpcOutcome::Ok(val) => val,
        RpcOutcome::Err(err) => panic!("expected {method} ok, got error: {err:?}"),
    }
}

async fn rpc_err(state: &Arc<DaemonState>, method: &str, params: Value) -> epsilon_proto::RpcError {
    let resp = state
        .handle_request(RpcRequest::new(RpcId::from(1u64), method, params))
        .await;
    match resp.outcome {
        RpcOutcome::Err(err) => err,
        RpcOutcome::Ok(val) => panic!("expected {method} error, got ok: {val:?}"),
    }
}

#[tokio::test]
async fn swarm_kill_with_salvage_rescues_dirty_git_worktree_files_and_patch() {
    let tmp = TempDir::new().unwrap();
    let home = tmp.path().join("home");
    let repo = tmp.path().join("repo");
    init_git_repo(&repo);

    let cfg = DaemonConfig::for_home_dir(&home)
        .with_model(Arc::new(StubModelClient))
        .with_workspace(Arc::new(GitWorktreeBackend::new()));
    let (state, _hub) = DaemonState::initialize(cfg).await.unwrap();

    let created = rpc_ok(
        &state,
        "swarm.create",
        json!({
            "base_repo_path": repo.to_string_lossy(),
            "title": "salvage-test",
        }),
    )
    .await;
    let swarm_id = created["roster"]["swarm_id"].as_str().unwrap().to_owned();

    let added = rpc_ok(
        &state,
        "swarm.add",
        json!({
            "swarm_id": swarm_id,
            "name": "worker-dirty",
            "workspace_mode": "worktree",
        }),
    )
    .await;
    let wt_path = PathBuf::from(added["members"][0]["workspace_path"].as_str().unwrap());
    assert!(wt_path.is_dir(), "worktree created");

    // Dirty both a tracked file and a brand-new untracked file inside the worker's worktree.
    std::fs::write(
        wt_path.join("tracked.txt"),
        "line1\nsalvaged-tracked-edit\n",
    )
    .unwrap();
    std::fs::write(
        wt_path.join("untracked_notes.txt"),
        "precious uncommitted work\n",
    )
    .unwrap();

    // 1. Default `swarm.kill` (force=false, salvage=false) MUST still fail closed (`PR-09`).
    let pr09_err = rpc_err(
        &state,
        "swarm.kill",
        json!({
            "swarm_id": swarm_id,
            "member": "worker-dirty",
        }),
    )
    .await;
    assert_eq!(pr09_err.code, error_codes::DIRTY_WORKSPACE);
    assert!(
        wt_path.is_dir(),
        "worktree must remain intact after PR-09 refusal"
    );

    // 2. `swarm.kill` with `salvage: true` MUST preserve uncommitted files + patch before removing.
    let kill_val = rpc_ok(
        &state,
        "swarm.kill",
        json!({
            "swarm_id": swarm_id,
            "member": "worker-dirty",
            "salvage": true,
        }),
    )
    .await;
    assert_eq!(kill_val["member"]["state"], json!("killed"));
    assert!(
        !wt_path.exists(),
        "worktree should be removed after successful salvage"
    );

    let report: SalvageReport = serde_json::from_value(kill_val["salvage_report"].clone())
        .expect("salvage_report must be present in swarm.kill response");
    let patch_path = PathBuf::from(
        report
            .patch_path
            .as_deref()
            .expect("tracked diff must produce changes.patch"),
    );
    assert!(
        patch_path.is_file(),
        "salvage patch file must exist on disk"
    );
    let patch_body = std::fs::read_to_string(&patch_path).unwrap();
    assert!(
        patch_body.contains("salvaged-tracked-edit"),
        "changes.patch must contain modified tracked content: {patch_body}"
    );
    assert!(
        report.preserved_files.contains(&"tracked.txt".to_owned()),
        "preserved_files must include tracked.txt: {:?}",
        report.preserved_files
    );
    assert!(
        report
            .preserved_files
            .contains(&"untracked_notes.txt".to_owned()),
        "preserved_files must include untracked_notes.txt: {:?}",
        report.preserved_files
    );

    let salvage_dir = patch_path.parent().expect("salvage dir");
    let rescued_untracked =
        std::fs::read_to_string(salvage_dir.join("files").join("untracked_notes.txt"))
            .expect("rescued untracked file on disk");
    assert_eq!(rescued_untracked, "precious uncommitted work\n");

    state.shutdown().await;
}

#[tokio::test]
async fn swarm_kill_with_force_and_salvage_rescues_before_removing() {
    let tmp = TempDir::new().unwrap();
    let home = tmp.path().join("home");
    let repo = tmp.path().join("repo");
    init_git_repo(&repo);

    let cfg = DaemonConfig::for_home_dir(&home)
        .with_model(Arc::new(StubModelClient))
        .with_workspace(Arc::new(GitWorktreeBackend::new()));
    let (state, _hub) = DaemonState::initialize(cfg).await.unwrap();

    let created = rpc_ok(
        &state,
        "swarm.create",
        json!({
            "base_repo_path": repo.to_string_lossy(),
            "title": "force-salvage-test",
        }),
    )
    .await;
    let swarm_id = created["roster"]["swarm_id"].as_str().unwrap().to_owned();

    let added = rpc_ok(
        &state,
        "swarm.add",
        json!({
            "swarm_id": swarm_id,
            "name": "worker-force",
            "workspace_mode": "worktree",
        }),
    )
    .await;
    let wt_path = PathBuf::from(added["members"][0]["workspace_path"].as_str().unwrap());
    std::fs::write(wt_path.join("tracked.txt"), "line1\nforce-salvaged\n").unwrap();

    let kill_val = rpc_ok(
        &state,
        "swarm.kill",
        json!({
            "swarm_id": swarm_id,
            "member": "worker-force",
            "force": true,
            "salvage": true,
        }),
    )
    .await;
    assert_eq!(kill_val["member"]["state"], json!("killed"));
    assert!(!wt_path.exists());
    let report: SalvageReport =
        serde_json::from_value(kill_val["salvage_report"].clone()).expect("salvage_report");
    let patch_body = std::fs::read_to_string(report.patch_path.as_deref().unwrap()).unwrap();
    assert!(patch_body.contains("force-salvaged"));

    state.shutdown().await;
}

#[tokio::test]
async fn swarm_kill_salvage_without_force_refuses_unmerged_commits() {
    let tmp = TempDir::new().unwrap();
    let home = tmp.path().join("home");
    let repo = tmp.path().join("repo");
    init_git_repo(&repo);

    let cfg = DaemonConfig::for_home_dir(&home)
        .with_model(Arc::new(StubModelClient))
        .with_workspace(Arc::new(GitWorktreeBackend::new()));
    let (state, _hub) = DaemonState::initialize(cfg).await.unwrap();

    let created = rpc_ok(
        &state,
        "swarm.create",
        json!({
            "base_repo_path": repo.to_string_lossy(),
            "title": "unmerged-commit-test",
        }),
    )
    .await;
    let swarm_id = created["roster"]["swarm_id"].as_str().unwrap().to_owned();

    let added = rpc_ok(
        &state,
        "swarm.add",
        json!({
            "swarm_id": swarm_id,
            "name": "worker-committed",
            "workspace_mode": "worktree",
        }),
    )
    .await;
    let wt_path = PathBuf::from(added["members"][0]["workspace_path"].as_str().unwrap());

    // Create an unmerged commit inside the worker's worktree.
    std::fs::write(wt_path.join("committed.txt"), "important commit\n").unwrap();
    for args in [
        vec!["add", "committed.txt"],
        vec!["commit", "-q", "-m", "unmerged worker commit"],
    ] {
        let status = std::process::Command::new("git")
            .args(&args)
            .current_dir(&wt_path)
            .status()
            .expect("git commit in worktree");
        assert!(status.success(), "git {args:?} failed");
    }

    // `salvage: true` WITHOUT `force: true` MUST fail closed so `git branch -D` never destroys
    // unmerged commits that `salvage()` does not capture (`[D35]`).
    let err = rpc_err(
        &state,
        "swarm.kill",
        json!({
            "swarm_id": swarm_id,
            "member": "worker-committed",
            "salvage": true,
        }),
    )
    .await;
    assert_eq!(err.code, error_codes::DIRTY_WORKSPACE);
    assert!(
        wt_path.is_dir(),
        "worktree with unmerged commits must remain intact"
    );

    state.shutdown().await;
}

struct FailingSalvageWorkspace {
    inner: GitWorktreeBackend,
    remove_called: AtomicBool,
}

#[async_trait]
impl WorkspaceBackend for FailingSalvageWorkspace {
    fn name(&self) -> &'static str {
        self.inner.name()
    }

    async fn detect(&self, repo_path: &str) -> CoreResult<bool> {
        self.inner.detect(repo_path).await
    }

    async fn create(
        &self,
        repo_path: &str,
        name: &str,
        mode: WorkspaceMode,
    ) -> CoreResult<WorkspaceHandle> {
        self.inner.create(repo_path, name, mode).await
    }

    async fn fork(&self, source: &WorkspaceHandle, new_name: &str) -> CoreResult<WorkspaceHandle> {
        self.inner.fork(source, new_name).await
    }

    async fn is_dirty(&self, handle: &WorkspaceHandle) -> CoreResult<DirtyStatus> {
        self.inner.is_dirty(handle).await
    }

    async fn is_dirty_with_merged_refs(
        &self,
        handle: &WorkspaceHandle,
        extra_merged_refs: &[String],
    ) -> CoreResult<DirtyStatus> {
        self.inner
            .is_dirty_with_merged_refs(handle, extra_merged_refs)
            .await
    }

    async fn remove(&self, handle: &WorkspaceHandle, force: bool) -> CoreResult<()> {
        self.remove_called.store(true, Ordering::SeqCst);
        self.inner.remove(handle, force).await
    }

    async fn remove_with_merged_refs(
        &self,
        handle: &WorkspaceHandle,
        force: bool,
        extra_merged_refs: &[String],
    ) -> CoreResult<()> {
        self.remove_called.store(true, Ordering::SeqCst);
        self.inner
            .remove_with_merged_refs(handle, force, extra_merged_refs)
            .await
    }

    async fn salvage(&self, _handle: &WorkspaceHandle) -> CoreResult<SalvageReport> {
        Err(CoreError::Io(
            "simulated disk full during salvage".to_owned(),
        ))
    }
}

#[tokio::test]
async fn swarm_kill_with_salvage_fails_closed_when_salvage_errors() {
    let tmp = TempDir::new().unwrap();
    let home = tmp.path().join("home");
    let repo = tmp.path().join("repo");
    init_git_repo(&repo);

    let ws = Arc::new(FailingSalvageWorkspace {
        inner: GitWorktreeBackend::new(),
        remove_called: AtomicBool::new(false),
    });
    let cfg = DaemonConfig::for_home_dir(&home)
        .with_model(Arc::new(StubModelClient))
        .with_workspace(ws.clone());
    let (state, _hub) = DaemonState::initialize(cfg).await.unwrap();

    let created = rpc_ok(
        &state,
        "swarm.create",
        json!({
            "base_repo_path": repo.to_string_lossy(),
            "title": "salvage-error-test",
        }),
    )
    .await;
    let swarm_id = created["roster"]["swarm_id"].as_str().unwrap().to_owned();

    let added = rpc_ok(
        &state,
        "swarm.add",
        json!({
            "swarm_id": swarm_id,
            "name": "worker-fail-salvage",
            "workspace_mode": "worktree",
        }),
    )
    .await;
    let wt_path = PathBuf::from(added["members"][0]["workspace_path"].as_str().unwrap());
    std::fs::write(wt_path.join("precious.txt"), "do not destroy\n").unwrap();

    let err = rpc_err(
        &state,
        "swarm.kill",
        json!({
            "swarm_id": swarm_id,
            "member": "worker-fail-salvage",
            "force": true,
            "salvage": true,
        }),
    )
    .await;
    assert_eq!(err.code, error_codes::IO_ERROR);
    assert!(
        !ws.remove_called.load(Ordering::SeqCst),
        "remove must NEVER be called when salvage fails ([D35])"
    );
    assert!(
        wt_path.join("precious.txt").is_file(),
        "dirty file must remain intact on disk when salvage fails"
    );

    state.shutdown().await;
}

#[tokio::test]
async fn swarm_kill_recursive_with_salvage_rescues_dirty_subtree() {
    let tmp = TempDir::new().unwrap();
    let home = tmp.path().join("home");
    let repo = tmp.path().join("repo");
    init_git_repo(&repo);

    let cfg = DaemonConfig::for_home_dir(&home)
        .with_model(Arc::new(StubModelClient))
        .with_workspace(Arc::new(GitWorktreeBackend::new()));
    let (state, _hub) = DaemonState::initialize(cfg).await.unwrap();

    let created = rpc_ok(
        &state,
        "swarm.create",
        json!({
            "base_repo_path": repo.to_string_lossy(),
            "title": "recursive-salvage-test",
        }),
    )
    .await;
    let swarm_id = created["roster"]["swarm_id"].as_str().unwrap().to_owned();

    let parent = rpc_ok(
        &state,
        "swarm.add",
        json!({
            "swarm_id": swarm_id,
            "name": "worker-parent",
            "workspace_mode": "worktree",
        }),
    )
    .await;
    let parent_wt = PathBuf::from(parent["members"][0]["workspace_path"].as_str().unwrap());

    let child = rpc_ok(
        &state,
        "swarm.add",
        json!({
            "swarm_id": swarm_id,
            "requester": "worker-parent",
            "name": "worker-child",
            "workspace_mode": "fork",
        }),
    )
    .await;
    let child_wt = PathBuf::from(child["members"][0]["workspace_path"].as_str().unwrap());

    std::fs::write(parent_wt.join("parent_dirty.txt"), "parent work\n").unwrap();
    std::fs::write(child_wt.join("child_dirty.txt"), "child work\n").unwrap();

    let kill_val = rpc_ok(
        &state,
        "swarm.kill",
        json!({
            "swarm_id": swarm_id,
            "member": "worker-parent",
            "recursive": true,
            "salvage": true,
        }),
    )
    .await;
    assert!(!parent_wt.exists());
    assert!(!child_wt.exists());
    let reports: std::collections::BTreeMap<String, SalvageReport> =
        serde_json::from_value(kill_val["salvage_reports"].clone())
            .expect("salvage_reports map must be returned");
    assert!(
        reports
            .get("worker-parent")
            .is_some_and(|r| r.preserved_files.contains(&"parent_dirty.txt".to_owned())),
        "parent dirty file must be salvaged: {reports:?}"
    );
    assert!(
        reports
            .get("worker-child")
            .is_some_and(|r| r.preserved_files.contains(&"child_dirty.txt".to_owned())),
        "child dirty file must be salvaged: {reports:?}"
    );

    state.shutdown().await;
}

#[tokio::test]
async fn ws01_swarm_kill_salvage_without_force_preserves_staged_mm_edit() {
    let tmp = TempDir::new().unwrap();
    let home = tmp.path().join("home");
    let repo = tmp.path().join("repo");
    init_git_repo(&repo);

    let cfg = DaemonConfig::for_home_dir(&home)
        .with_model(Arc::new(StubModelClient))
        .with_workspace(Arc::new(GitWorktreeBackend::new()));
    let (state, _hub) = DaemonState::initialize(cfg).await.unwrap();

    let created = rpc_ok(
        &state,
        "swarm.create",
        json!({
            "base_repo_path": repo.to_string_lossy(),
            "title": "ws01-mm-kill-salvage",
        }),
    )
    .await;
    let swarm_id = created["roster"]["swarm_id"].as_str().unwrap().to_owned();

    let added = rpc_ok(
        &state,
        "swarm.add",
        json!({
            "swarm_id": swarm_id,
            "name": "worker-mm",
            "workspace_mode": "worktree",
        }),
    )
    .await;
    let wt_path = PathBuf::from(added["members"][0]["workspace_path"].as_str().unwrap());

    // Stage a distinct edit to tracked.txt, then restore ONLY the working copy to HEAD bytes (`MM`).
    let head_bytes = std::fs::read_to_string(wt_path.join("tracked.txt")).unwrap();
    let staged_bytes = "line1\nstaged-only-precious-edit\n";
    std::fs::write(wt_path.join("tracked.txt"), staged_bytes).unwrap();
    let add_status = std::process::Command::new("git")
        .args(["add", "tracked.txt"])
        .current_dir(&wt_path)
        .status()
        .expect("git add");
    assert!(add_status.success());
    std::fs::write(wt_path.join("tracked.txt"), &head_bytes).unwrap();

    // Plain `swarm.kill` without force/salvage MUST refuse.
    let err = rpc_err(
        &state,
        "swarm.kill",
        json!({
            "swarm_id": swarm_id,
            "member": "worker-mm",
        }),
    )
    .await;
    assert_eq!(err.code, error_codes::DIRTY_WORKSPACE);
    assert!(wt_path.exists());

    // `swarm.kill --salvage` without `--force` MUST preserve the staged bytes before removing.
    let kill_val = rpc_ok(
        &state,
        "swarm.kill",
        json!({
            "swarm_id": swarm_id,
            "member": "worker-mm",
            "salvage": true,
        }),
    )
    .await;
    assert_eq!(kill_val["member"]["state"], json!("killed"));
    assert!(!wt_path.exists());

    let report: SalvageReport =
        serde_json::from_value(kill_val["salvage_report"].clone()).expect("salvage_report");
    let patch_path = PathBuf::from(
        report
            .patch_path
            .as_deref()
            .expect("staged-only MM edit must produce staged.patch"),
    );
    assert_eq!(
        patch_path.file_name().and_then(|s| s.to_str()),
        Some("staged.patch")
    );
    let patch_body = std::fs::read_to_string(&patch_path).unwrap();
    assert!(
        patch_body.contains("staged-only-precious-edit"),
        "staged.patch must contain staged bytes: {patch_body}"
    );
    let salvage_dir = patch_path.parent().expect("salvage dir");
    assert_eq!(
        std::fs::read_to_string(salvage_dir.join("staged").join("tracked.txt")).unwrap(),
        staged_bytes
    );

    state.shutdown().await;
}

#[tokio::test]
async fn ws02_failed_sharded_spawn_rolls_back_earlier_worktree_branch_session_and_roster() {
    let tmp = TempDir::new().unwrap();
    let home = tmp.path().join("home");
    let repo = tmp.path().join("repo");
    init_git_repo(&repo);

    let cfg = DaemonConfig::for_home_dir(&home)
        .with_model(Arc::new(StubModelClient))
        .with_workspace(Arc::new(GitWorktreeBackend::new()));
    let (state, _hub) = DaemonState::initialize(cfg).await.unwrap();

    // Swarm A claims `pair-2` in the shared git repository.
    let swarm_a = rpc_ok(
        &state,
        "swarm.create",
        json!({
            "base_repo_path": repo.to_string_lossy(),
            "title": "ws02-swarm-a",
        }),
    )
    .await;
    let swarm_a_id = swarm_a["roster"]["swarm_id"].as_str().unwrap().to_owned();
    let pair2_added = rpc_ok(
        &state,
        "swarm.add",
        json!({
            "swarm_id": swarm_a_id,
            "name": "pair-2",
            "workspace_mode": "worktree",
            "start": false,
        }),
    )
    .await;
    let pair2_wt = PathBuf::from(
        pair2_added["members"][0]["workspace_path"]
            .as_str()
            .unwrap(),
    );
    assert!(pair2_wt.exists());

    // Swarm B tries to spawn `pair` with `--shard 2` -> `pair-1` succeeds, `pair-2` collides!
    let swarm_b = rpc_ok(
        &state,
        "swarm.create",
        json!({
            "base_repo_path": repo.to_string_lossy(),
            "title": "ws02-swarm-b",
        }),
    )
    .await;
    let swarm_b_id = swarm_b["roster"]["swarm_id"].as_str().unwrap().to_owned();

    let err = rpc_err(
        &state,
        "swarm.add",
        json!({
            "swarm_id": swarm_b_id,
            "name": "pair",
            "workspace_mode": "worktree",
            "shards": 2,
            "start": false,
        }),
    )
    .await;
    assert_eq!(err.code, error_codes::WORKSPACE_ERROR);

    // 1. Live roster of Swarm B MUST NOT contain `pair-1` or `pair-2`.
    let b_status = rpc_ok(&state, "swarm.status", json!({ "swarm_id": swarm_b_id })).await;
    let b_members = b_status["roster"]["members"]
        .as_object()
        .expect("members object");
    assert!(
        !b_members.contains_key("pair-1"),
        "pair-1 leaked into Swarm B live roster: {b_members:?}"
    );
    assert!(
        !b_members.contains_key("pair-2"),
        "pair-2 leaked into Swarm B live roster: {b_members:?}"
    );

    // 2. `pair-1` worktree directory MUST NOT exist (rolled back).
    let wt_parent = pair2_wt.parent().expect("worktree parent");
    let pair1_wt = wt_parent.join("pair-1");
    assert!(
        !pair1_wt.exists(),
        "orphan pair-1 worktree directory remained at {}",
        pair1_wt.display()
    );

    // 3. `epsilon/pair-1` branch MUST NOT exist, while Swarm A's `epsilon/pair-2` MUST remain intact.
    let pair1_branch = std::process::Command::new("git")
        .args(["branch", "--list", "epsilon/pair-1"])
        .current_dir(&repo)
        .output()
        .expect("git branch list pair-1");
    assert!(
        String::from_utf8_lossy(&pair1_branch.stdout)
            .trim()
            .is_empty(),
        "orphan branch epsilon/pair-1 remained: {}",
        String::from_utf8_lossy(&pair1_branch.stdout)
    );
    let pair2_branch = std::process::Command::new("git")
        .args(["branch", "--list", "epsilon/pair-2"])
        .current_dir(&repo)
        .output()
        .expect("git branch list pair-2");
    assert!(
        String::from_utf8_lossy(&pair2_branch.stdout).contains("epsilon/pair-2"),
        "Swarm A's epsilon/pair-2 branch must remain untouched"
    );
    assert!(
        pair2_wt.exists(),
        "Swarm A's pair-2 worktree must remain untouched"
    );

    // 4. `pair-1.jsonl` session file in Swarm B MUST NOT exist.
    let pair1_jsonl = home
        .join("swarms")
        .join(&swarm_b_id)
        .join("sessions")
        .join("pair-1.jsonl");
    assert!(
        !pair1_jsonl.exists(),
        "orphan session file remained at {}",
        pair1_jsonl.display()
    );

    state.shutdown().await;
}
