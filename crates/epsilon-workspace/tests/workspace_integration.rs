use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};

use epsilon_core::{CoreError, WorkspaceBackend};
use epsilon_proto::WorkspaceMode;
use epsilon_workspace::{
    CompositeWorkspaceBackend, GitWorktreeBackend, HyperrepoBackend, WorktreeRoot,
};

static TEMP_SEQ: AtomicU64 = AtomicU64::new(1);

struct TestTempDir {
    path: PathBuf,
}

impl TestTempDir {
    fn new(label: &str) -> Self {
        let seq = TEMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let pid = std::process::id();
        let path = std::env::temp_dir().join(format!("epsilon-ws-test-{label}-{pid}-{seq}"));
        if path.exists() {
            let _ = fs::remove_dir_all(&path);
        }
        fs::create_dir_all(&path).expect("create test tempdir");
        let canonical = fs::canonicalize(&path).unwrap_or(path);
        Self { path: canonical }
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

fn run_git(repo: &Path, args: &[&str]) -> String {
    let output = Command::new("git")
        .arg("-C")
        .arg(repo)
        .args(args)
        .output()
        .unwrap_or_else(|err| panic!("failed to run git {:?}: {err}", args));
    assert!(
        output.status.success(),
        "git {:?} failed in {}:\nstdout: {}\nstderr: {}",
        args,
        repo.display(),
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    String::from_utf8_lossy(&output.stdout).trim().to_owned()
}

fn init_test_repo(root: &Path) -> PathBuf {
    let repo = root.join("repo");
    fs::create_dir_all(&repo).expect("create repo dir");
    run_git(&repo, &["init", "-b", "main"]);
    run_git(&repo, &["config", "user.name", "Epsilon Test"]);
    run_git(&repo, &["config", "user.email", "test@epsilon.local"]);
    run_git(&repo, &["config", "commit.gpgsign", "false"]);

    fs::write(repo.join(".gitignore"), "*.log\n").expect("write .gitignore");
    fs::write(repo.join("README.md"), "# Test Repo\ninitial line\n").expect("write README.md");
    fs::write(repo.join("staged.txt"), "before staged edit\n").expect("write staged.txt");
    fs::write(repo.join("delete_me.txt"), "to be deleted\n").expect("write delete_me.txt");

    run_git(&repo, &["add", "."]);
    run_git(&repo, &["commit", "-m", "initial commit"]);
    repo
}

#[tokio::test]
async fn pr06_git_worktree_create_isolated_branch_and_clean_tree() {
    let tmp = TestTempDir::new("git-create");
    let repo = init_test_repo(tmp.path());
    let repo_str = repo.to_str().unwrap();

    let non_git = tmp.path().join("not-a-repo");
    fs::create_dir_all(&non_git).unwrap();

    let backend = GitWorktreeBackend::new()
        .with_worktree_root(WorktreeRoot::Directory(tmp.path().join("wt")));

    assert!(backend.detect(repo_str).await.unwrap());
    assert!(!backend.detect(non_git.to_str().unwrap()).await.unwrap());

    let handle = backend
        .create(repo_str, "worker-1", WorkspaceMode::Worktree)
        .await
        .expect("create worker-1 worktree");

    assert_eq!(handle.name, "worker-1");
    assert_eq!(handle.branch.as_deref(), Some("epsilon/worker-1"));
    assert_eq!(handle.mode, WorkspaceMode::Worktree);
    assert_eq!(handle.backend, "git-worktree");
    assert_ne!(Path::new(&handle.path), repo.as_path());
    assert!(Path::new(&handle.path).join("README.md").is_file());

    // Branch inside the worktree matches handle.branch.
    let wt_branch = run_git(
        Path::new(&handle.path),
        &["rev-parse", "--abbrev-ref", "HEAD"],
    );
    assert_eq!(wt_branch, "epsilon/worker-1");

    // Newly created worktree is clean and parent repo status is untouched.
    let status = backend.is_dirty(&handle).await.unwrap();
    assert!(!status.is_dirty);
    assert!(!status.has_uncommitted_work());
    assert!(status.uncommitted_files.is_empty());
    assert_eq!(status.unmerged_commits, 0);
    assert!(run_git(&repo, &["status", "--porcelain=v1"]).is_empty());

    // Clean worktree removes cleanly without --force.
    backend
        .remove(&handle, false)
        .await
        .expect("remove clean worktree");
    assert!(!Path::new(&handle.path).exists());

    // Default WorktreeRoot::Sibling also creates cleanly outside the repo without polluting status.
    let sibling_backend = GitWorktreeBackend::new();
    let sibling_handle = sibling_backend
        .create(repo_str, "worker-sibling", WorkspaceMode::Worktree)
        .await
        .expect("create sibling worktree");
    assert!(Path::new(&sibling_handle.path).is_dir());
    assert!(run_git(&repo, &["status", "--porcelain=v1"]).is_empty());
    sibling_backend
        .remove(&sibling_handle, false)
        .await
        .expect("remove clean sibling worktree");
    assert!(!Path::new(&sibling_handle.path).exists());
}

#[tokio::test]
async fn pr09_git_worktree_dirty_guard_salvage_and_force_remove() {
    let tmp = TestTempDir::new("git-dirty-guard");
    let repo = init_test_repo(tmp.path());
    let salvage_dest = tmp.path().join("salvage-out");

    let backend = GitWorktreeBackend::new()
        .with_worktree_root(WorktreeRoot::Directory(tmp.path().join("wt")))
        .with_salvage_root(tmp.path().join("default-salvage"));

    let handle = backend
        .create(
            repo.to_str().unwrap(),
            "worker-dirty",
            WorkspaceMode::Worktree,
        )
        .await
        .expect("create worktree");
    let wt_path = Path::new(&handle.path);

    // Modify a tracked file and create a new untracked file.
    fs::write(wt_path.join("README.md"), "# Test Repo\nworker edit\n").unwrap();
    fs::write(wt_path.join("notes.txt"), "important worker findings\n").unwrap();

    let status = backend.is_dirty(&handle).await.unwrap();
    assert!(status.is_dirty);
    assert!(status.has_uncommitted_work());
    assert_eq!(status.uncommitted_files, vec!["README.md", "notes.txt"]);
    assert_eq!(status.unmerged_commits, 0);

    // PR-09: remove(force=false) MUST fail closed with DirtyWorkspace and preserve files!
    let err = backend.remove(&handle, false).await.unwrap_err();
    assert!(
        matches!(err, CoreError::DirtyWorkspace { .. }),
        "expected DirtyWorkspace, got {err:?}"
    );
    assert!(wt_path.exists());
    assert_eq!(
        fs::read_to_string(wt_path.join("README.md")).unwrap(),
        "# Test Repo\nworker edit\n"
    );
    assert_eq!(
        fs::read_to_string(wt_path.join("notes.txt")).unwrap(),
        "important worker findings\n"
    );

    // Salvage rescues both dirty files and the git diff patch without mutating the worktree.
    let report = backend
        .salvage_to(&handle, &salvage_dest)
        .await
        .expect("salvage dirty worktree");
    assert_eq!(report.preserved_files, vec!["README.md", "notes.txt"]);
    let patch_path = report.patch_path.expect("patch should be generated");
    let patch_text = fs::read_to_string(&patch_path).unwrap();
    assert!(patch_text.contains("worker edit"));
    assert_eq!(
        fs::read_to_string(salvage_dest.join("files/notes.txt")).unwrap(),
        "important worker findings\n"
    );
    assert_eq!(
        fs::read_to_string(salvage_dest.join("files/README.md")).unwrap(),
        "# Test Repo\nworker edit\n"
    );

    // Trait salvage() also succeeds using configured salvage_root.
    let default_report = backend.salvage(&handle).await.expect("default salvage");
    assert_eq!(
        default_report.preserved_files,
        vec!["README.md", "notes.txt"]
    );

    // remove(force=true) cleans up the dirty worktree completely.
    backend
        .remove(&handle, true)
        .await
        .expect("force remove dirty worktree");
    assert!(!wt_path.exists());
}

#[tokio::test]
async fn pr09_git_worktree_unmerged_commits_block_remove_without_force() {
    let tmp = TestTempDir::new("git-unmerged");
    let repo = init_test_repo(tmp.path());

    let backend = GitWorktreeBackend::new()
        .with_worktree_root(WorktreeRoot::Directory(tmp.path().join("wt")));

    let handle = backend
        .create(
            repo.to_str().unwrap(),
            "worker-commit",
            WorkspaceMode::Worktree,
        )
        .await
        .expect("create worktree");
    let wt_path = Path::new(&handle.path);

    // Commit a new file inside the worktree so working tree is clean, but 1 commit is unmerged.
    fs::write(wt_path.join("committed.rs"), "pub fn work() {}\n").unwrap();
    run_git(wt_path, &["add", "committed.rs"]);
    run_git(wt_path, &["commit", "-m", "worker commit"]);

    let status = backend.is_dirty(&handle).await.unwrap();
    assert!(status.is_dirty);
    assert!(status.has_uncommitted_work());
    assert!(status.uncommitted_files.is_empty());
    assert_eq!(status.unmerged_commits, 1);

    let err = backend.remove(&handle, false).await.unwrap_err();
    assert!(
        matches!(err, CoreError::DirtyWorkspace { .. }),
        "expected DirtyWorkspace for unmerged commit, got {err:?}"
    );
    assert!(wt_path.join("committed.rs").is_file());

    backend
        .remove(&handle, true)
        .await
        .expect("force remove worktree with unmerged commit");
    assert!(!wt_path.exists());
}

#[tokio::test]
async fn pr06_git_worktree_fork_copies_dirty_state_without_mutating_source() {
    let tmp = TestTempDir::new("git-fork");
    let repo = init_test_repo(tmp.path());

    let backend = GitWorktreeBackend::new()
        .with_worktree_root(WorktreeRoot::Directory(tmp.path().join("wt")));

    let source = backend
        .create(
            repo.to_str().unwrap(),
            "worker-src",
            WorkspaceMode::Worktree,
        )
        .await
        .expect("create source worktree");
    let src_path = Path::new(&source.path);

    // Create a rich dirty state in source:
    // 1. Unstaged tracked modification
    fs::write(src_path.join("README.md"), "# Test Repo\nunstaged edit\n").unwrap();
    // 2. Staged tracked modification
    fs::write(src_path.join("staged.txt"), "after staged edit\n").unwrap();
    run_git(src_path, &["add", "staged.txt"]);
    // 3. Deleted tracked file
    fs::remove_file(src_path.join("delete_me.txt")).unwrap();
    // 4. Nested untracked non-ignored file
    fs::create_dir_all(src_path.join("nested/sub")).unwrap();
    fs::write(src_path.join("nested/sub/draft.txt"), "untracked payload\n").unwrap();
    // 5. Gitignored file (must NOT be copied)
    fs::write(src_path.join("debug.log"), "ignored log\n").unwrap();

    let src_status_before = run_git(src_path, &["status", "--porcelain=v1", "-uall"]);

    let forked = backend
        .fork(&source, "worker-fork")
        .await
        .expect("fork dirty worktree");
    let fork_path = Path::new(&forked.path);

    assert_eq!(forked.name, "worker-fork");
    assert_eq!(forked.branch.as_deref(), Some("epsilon/worker-fork"));
    assert_eq!(forked.mode, WorkspaceMode::Fork);
    assert_ne!(fork_path, src_path);

    // Verify all uncommitted tracked + untracked non-ignored changes landed in the fork.
    assert_eq!(
        fs::read_to_string(fork_path.join("README.md")).unwrap(),
        "# Test Repo\nunstaged edit\n"
    );
    assert_eq!(
        fs::read_to_string(fork_path.join("staged.txt")).unwrap(),
        "after staged edit\n"
    );
    assert!(!fork_path.join("delete_me.txt").exists());
    assert_eq!(
        fs::read_to_string(fork_path.join("nested/sub/draft.txt")).unwrap(),
        "untracked payload\n"
    );
    assert!(
        !fork_path.join("debug.log").exists(),
        "gitignored files must not be copied into forked worktree"
    );

    // Verify source worktree was NOT mutated.
    let src_status_after = run_git(src_path, &["status", "--porcelain=v1", "-uall"]);
    assert_eq!(src_status_before, src_status_after);
    assert!(src_path.join("debug.log").is_file());

    backend.remove(&forked, true).await.unwrap();
    backend.remove(&source, true).await.unwrap();
}

#[tokio::test]
async fn pr06_inherit_mode_never_deletes_parent_repo() {
    let tmp = TestTempDir::new("git-inherit");
    let repo = init_test_repo(tmp.path());
    let backend = GitWorktreeBackend::new();

    let handle = backend
        .create(repo.to_str().unwrap(), "checker-1", WorkspaceMode::Inherit)
        .await
        .expect("create inherit workspace");
    assert_eq!(handle.mode, WorkspaceMode::Inherit);
    assert_eq!(handle.branch, None);
    assert_eq!(Path::new(&handle.path), repo.as_path());

    // Even force removal of an inherited workspace must never delete the shared repo.
    backend.remove(&handle, true).await.unwrap();
    assert!(repo.join("README.md").is_file());
}

#[tokio::test]
async fn pr08_rejects_invalid_worker_names_across_backends() {
    let tmp = TestTempDir::new("invalid-names");
    let repo = init_test_repo(tmp.path());
    let repo_str = repo.to_str().unwrap();

    let git_backend = GitWorktreeBackend::new()
        .with_worktree_root(WorktreeRoot::Directory(tmp.path().join("wt")));
    let composite = CompositeWorkspaceBackend::with_backends(
        HyperrepoBackend::new().with_hr_bin(tmp.path().join("missing-hr")),
        git_backend.clone(),
    );

    let valid_src = git_backend
        .create(repo_str, "valid-src", WorkspaceMode::Worktree)
        .await
        .unwrap();

    for bad in ["", "../escape", "foo/bar", "--force", "BadCase", "a.b"] {
        assert!(
            git_backend
                .create(repo_str, bad, WorkspaceMode::Worktree)
                .await
                .is_err(),
            "GitWorktreeBackend::create must reject '{bad}'"
        );
        assert!(
            git_backend.fork(&valid_src, bad).await.is_err(),
            "GitWorktreeBackend::fork must reject '{bad}'"
        );
        assert!(
            composite
                .create(repo_str, bad, WorkspaceMode::Worktree)
                .await
                .is_err(),
            "CompositeWorkspaceBackend::create must reject '{bad}'"
        );
        assert!(
            composite.fork(&valid_src, bad).await.is_err(),
            "CompositeWorkspaceBackend::fork must reject '{bad}'"
        );
    }

    git_backend.remove(&valid_src, false).await.unwrap();
}

#[cfg(unix)]
#[tokio::test]
async fn pr06_pr09_composite_auto_selects_mock_hyperrepo_and_enforces_dirty_guard() {
    use std::os::unix::fs::PermissionsExt;

    let tmp = TestTempDir::new("mock-hr");
    let hr_repo = init_test_repo(tmp.path());
    fs::create_dir_all(hr_repo.join(".hyperrepo")).unwrap();

    // Plain repo without `.hyperrepo` to verify automatic fallback to GitWorktreeBackend.
    let plain_parent = tmp.path().join("plain-host");
    fs::create_dir_all(&plain_parent).unwrap();
    let plain_repo = init_test_repo(&plain_parent);

    let log_file = tmp.path().join("hr.log");
    let wt_base = tmp.path().join("hr-worktrees");
    fs::create_dir_all(&wt_base).unwrap();

    // Executable mock `hr` CLI script using real git worktrees underneath so git status works too.
    let mock_hr = tmp.path().join("mock-hr");
    let script = format!(
        r#"#!/usr/bin/env bash
set -euo pipefail
LOG="{log}"
WT_BASE="{wt_base}"
echo "$*" >> "$LOG"
cmd="${{1:-}}"
shift || true
case "$cmd" in
  status)
    if [ ! -d ".hyperrepo" ]; then
      exit 1
    fi
    echo "status=ok"
    ;;
  create)
    name="$1"
    dest="$WT_BASE/$name"
    git worktree add -b "hr/$name" "$dest" HEAD >/dev/null 2>&1
    echo "path=$dest"
    echo "branch=hr/$name"
    ;;
  fork)
    src="$1"
    dst="$2"
    dest="$WT_BASE/$dst"
    git worktree add -b "hr/$dst" "$dest" "hr/$src" >/dev/null 2>&1
    echo "path=$dest"
    echo "branch=hr/$dst"
    ;;
  remove)
    force=0
    if [ "${{1:-}}" = "--force" ]; then
      force=1
      shift
    fi
    name="$1"
    dest="$WT_BASE/$name"
    if [ "$force" -eq 1 ]; then
      git worktree remove --force "$dest" >/dev/null 2>&1
    else
      git worktree remove "$dest" >/dev/null 2>&1
    fi
    ;;
  salvage)
    # Simulate minimal hr without native salvage so epsilon exercises its git/file fallback.
    exit 2
    ;;
  *)
    echo "unexpected hr command: $cmd" >&2
    exit 1
    ;;
esac
"#,
        log = log_file.display(),
        wt_base = wt_base.display()
    );
    fs::write(&mock_hr, script).expect("write mock hr script");
    let mut perms = fs::metadata(&mock_hr).unwrap().permissions();
    perms.set_mode(0o755);
    fs::set_permissions(&mock_hr, perms).unwrap();

    let hr_backend = HyperrepoBackend::new()
        .with_hr_bin(&mock_hr)
        .with_salvage_root(tmp.path().join("hr-salvage"));
    let git_backend = GitWorktreeBackend::new()
        .with_worktree_root(WorktreeRoot::Directory(tmp.path().join("plain-wt")));
    let composite = CompositeWorkspaceBackend::with_backends(hr_backend, git_backend);

    // 1. Auto-selection picks hyperrepo for `.hyperrepo` repo, git-worktree for plain repo.
    assert_eq!(
        composite
            .select_backend_name(hr_repo.to_str().unwrap())
            .await
            .unwrap(),
        "hyperrepo"
    );
    assert_eq!(
        composite
            .select_backend_name(plain_repo.to_str().unwrap())
            .await
            .unwrap(),
        "git-worktree"
    );

    let plain_handle = composite
        .create(
            plain_repo.to_str().unwrap(),
            "plain-worker",
            WorkspaceMode::Worktree,
        )
        .await
        .expect("create plain git fallback worktree");
    assert_eq!(plain_handle.backend, "git-worktree");
    composite.remove(&plain_handle, false).await.unwrap();

    // 2. Create and fork through Composite -> HyperrepoBackend (`hr create` / `hr fork`).
    let worker_a = composite
        .create(
            hr_repo.to_str().unwrap(),
            "worker-a",
            WorkspaceMode::Worktree,
        )
        .await
        .expect("create hyperrepo worktree");
    assert_eq!(worker_a.backend, "hyperrepo");
    assert_eq!(worker_a.branch.as_deref(), Some("hr/worker-a"));

    let worker_b = composite
        .fork(&worker_a, "worker-b")
        .await
        .expect("fork hyperrepo worktree");
    assert_eq!(worker_b.backend, "hyperrepo");
    assert_eq!(worker_b.mode, WorkspaceMode::Fork);
    assert_eq!(worker_b.branch.as_deref(), Some("hr/worker-b"));

    // 3. Modify a file in worker-a and verify PR-09 teardown guard blocks BEFORE calling `hr remove`!
    let wt_a = Path::new(&worker_a.path);
    fs::write(
        wt_a.join("README.md"),
        "# Test Repo\nhyperrepo dirty edit\n",
    )
    .unwrap();
    fs::write(wt_a.join("new_file.txt"), "unsaved hr file\n").unwrap();

    let dirty = composite.is_dirty(&worker_a).await.unwrap();
    assert!(dirty.is_dirty);
    assert!(dirty.has_uncommitted_work());
    assert_eq!(dirty.uncommitted_files, vec!["README.md", "new_file.txt"]);

    let remove_err = composite.remove(&worker_a, false).await.unwrap_err();
    assert!(
        matches!(remove_err, CoreError::DirtyWorkspace { .. }),
        "expected DirtyWorkspace before hr remove, got {remove_err:?}"
    );
    assert!(wt_a.join("new_file.txt").is_file());

    // Prove `hr remove` was NEVER invoked when force=false!
    let log_before_force = fs::read_to_string(&log_file).unwrap();
    assert!(log_before_force.contains("create worker-a"));
    assert!(log_before_force.contains("fork worker-a worker-b"));
    assert!(
        !log_before_force.contains("remove"),
        "PR-09 violation: hr remove was called despite dirty workspace:\n{log_before_force}"
    );

    // 4. Salvage rescues files cleanly (falling back when mock `hr salvage` exits 2).
    let report = composite
        .salvage(&worker_a)
        .await
        .expect("salvage hyperrepo worktree");
    assert_eq!(report.preserved_files, vec!["README.md", "new_file.txt"]);
    assert!(report.patch_path.is_some());

    // 5. Force removal calls `hr remove --force worker-a`, and clean worker-b calls `hr remove worker-b`.
    composite
        .remove(&worker_a, true)
        .await
        .expect("force remove dirty hr worktree");
    composite
        .remove(&worker_b, false)
        .await
        .expect("remove clean hr worktree");

    let log_after = fs::read_to_string(&log_file).unwrap();
    assert!(log_after.contains("remove --force worker-a"));
    assert!(log_after.contains("remove worker-b"));
    assert!(
        log_after.contains("salvage -- worker-a "),
        "expected `--` separator before positional args in hr salvage, log:\n{log_after}"
    );
    assert!(!wt_a.exists());
    assert!(!Path::new(&worker_b.path).exists());
}

#[cfg(unix)]
#[tokio::test]
async fn hyperrepo_fork_inherits_base_ref_and_propagates_record_base_ref_errors() {
    use std::os::unix::fs::PermissionsExt;

    let tmp = TestTempDir::new("hr-base-ref");
    let hr_repo = init_test_repo(tmp.path());
    fs::create_dir_all(hr_repo.join(".hyperrepo")).unwrap();

    let wt_base = tmp.path().join("hr-wt");
    fs::create_dir_all(&wt_base).unwrap();

    let mock_hr = tmp.path().join("mock-hr-baseref");
    let script = format!(
        r#"#!/usr/bin/env bash
set -euo pipefail
WT_BASE="{wt_base}"
cmd="${{1:-}}"
shift || true
case "$cmd" in
  status)
    echo "status=ok"
    ;;
  create)
    name="$1"
    dest="$WT_BASE/$name"
    git worktree add -b "hr/$name" -- "$dest" HEAD >/dev/null 2>&1
    if [ "$name" = "fail-create" ]; then
      gitdir="$(git -C "$dest" rev-parse --absolute-git-dir)"
      mkdir -p "$gitdir/epsilon-base-ref"
    fi
    echo "path=$dest"
    echo "branch=hr/$name"
    ;;
  fork)
    src="$1"
    dst="$2"
    dest="$WT_BASE/$dst"
    git worktree add -b "hr/$dst" -- "$dest" "hr/$src" >/dev/null 2>&1
    if [ "$dst" = "fail-fork" ]; then
      gitdir="$(git -C "$dest" rev-parse --absolute-git-dir)"
      mkdir -p "$gitdir/epsilon-base-ref"
    fi
    echo "path=$dest"
    echo "branch=hr/$dst"
    ;;
  remove)
    force=0
    if [ "${{1:-}}" = "--force" ]; then
      force=1
      shift
    fi
    name="$1"
    dest="$WT_BASE/$name"
    if [ "$force" -eq 1 ]; then
      git worktree remove --force -- "$dest" >/dev/null 2>&1
    else
      git worktree remove -- "$dest" >/dev/null 2>&1
    fi
    ;;
  *)
    echo "unexpected hr command: $cmd" >&2
    exit 1
    ;;
esac
"#,
        wt_base = wt_base.display()
    );
    fs::write(&mock_hr, script).expect("write mock hr script");
    let mut perms = fs::metadata(&mock_hr).unwrap().permissions();
    perms.set_mode(0o755);
    fs::set_permissions(&mock_hr, perms).unwrap();

    let backend = HyperrepoBackend::new().with_hr_bin(&mock_hr);

    // 1. Create worker-a, commit inside it, then fork into worker-b.
    // worker-b MUST inherit worker-a's base ref so the unmerged commit stays protected under PR-09.
    let worker_a = backend
        .create(
            hr_repo.to_str().unwrap(),
            "worker-a",
            WorkspaceMode::Worktree,
        )
        .await
        .expect("create worker-a");
    let wt_a = Path::new(&worker_a.path);
    fs::write(wt_a.join("unmerged.txt"), "important committed work\n").unwrap();
    run_git(wt_a, &["add", "unmerged.txt"]);
    run_git(wt_a, &["commit", "-m", "worker-a unmerged commit"]);

    let worker_b = backend
        .fork(&worker_a, "worker-b")
        .await
        .expect("fork worker-a -> worker-b");

    let dirty_b = backend.is_dirty(&worker_b).await.unwrap();
    assert!(dirty_b.is_dirty);
    assert_eq!(dirty_b.unmerged_commits, 1);

    let err = backend.remove(&worker_b, false).await.unwrap_err();
    assert!(
        matches!(err, CoreError::DirtyWorkspace { .. }),
        "expected DirtyWorkspace for forked worktree with inherited unmerged commit, got {err:?}"
    );

    // 2. record_base_ref failures MUST propagate fail-closed on both create and fork.
    let create_err = backend
        .create(
            hr_repo.to_str().unwrap(),
            "fail-create",
            WorkspaceMode::Worktree,
        )
        .await
        .expect_err("create must propagate record_base_ref error");
    assert!(
        matches!(create_err, CoreError::Io(_)),
        "expected CoreError::Io from failed record_base_ref on create, got {create_err:?}"
    );

    let fork_err = backend
        .fork(&worker_a, "fail-fork")
        .await
        .expect_err("fork must propagate record_base_ref error");
    assert!(
        matches!(fork_err, CoreError::Io(_)),
        "expected CoreError::Io from failed record_base_ref on fork, got {fork_err:?}"
    );

    backend.remove(&worker_b, true).await.unwrap();
    backend.remove(&worker_a, true).await.unwrap();
}

#[tokio::test]
async fn pr09_missing_base_ref_on_linked_worktree_uses_main_head_and_fails_closed() {
    let tmp = TestTempDir::new("missing-base-ref");
    let repo = init_test_repo(tmp.path());

    let backend = GitWorktreeBackend::new()
        .with_worktree_root(WorktreeRoot::Directory(tmp.path().join("wt")));

    let handle = backend
        .create(
            repo.to_str().unwrap(),
            "worker-no-marker",
            WorkspaceMode::Worktree,
        )
        .await
        .expect("create worktree");
    let wt_path = Path::new(&handle.path);

    // Commit a change inside the worktree, then remove its epsilon-base-ref marker.
    fs::write(wt_path.join("work.rs"), "pub fn unmerged() {}\n").unwrap();
    run_git(wt_path, &["add", "work.rs"]);
    run_git(wt_path, &["commit", "-m", "unmerged worker commit"]);

    let wt_gitdir = PathBuf::from(run_git(wt_path, &["rev-parse", "--absolute-git-dir"]));
    let marker = wt_gitdir.join("epsilon-base-ref");
    assert!(marker.is_file());
    fs::remove_file(&marker).expect("delete epsilon-base-ref marker");

    // Without epsilon-base-ref, git_dirty_status must compare against main repo HEAD (never 0).
    let status = backend.is_dirty(&handle).await.unwrap();
    assert!(status.is_dirty);
    assert_eq!(status.unmerged_commits, 1);

    let err = backend.remove(&handle, false).await.unwrap_err();
    assert!(
        matches!(err, CoreError::DirtyWorkspace { .. }),
        "expected DirtyWorkspace when epsilon-base-ref is missing, got {err:?}"
    );

    // If main repository HEAD cannot be resolved, is_dirty must fail closed (Err), never Ok(0).
    let main_head_file = repo.join(".git/HEAD");
    let original_head = fs::read_to_string(&main_head_file).unwrap();
    fs::write(
        &main_head_file,
        "ref: refs/heads/nonexistent-unborn-branch\n",
    )
    .unwrap();

    let fail_closed = backend.is_dirty(&handle).await;
    // Restore HEAD before asserting so Drop / cleanup always succeeds cleanly.
    fs::write(&main_head_file, original_head).unwrap();

    assert!(
        fail_closed.is_err(),
        "expected is_dirty to fail closed when main repo HEAD cannot be resolved, got {fail_closed:?}"
    );

    backend.remove(&handle, true).await.unwrap();
}

#[tokio::test]
async fn pr06_fork_and_salvage_isolate_hostile_user_git_diff_config() {
    let tmp = TestTempDir::new("hostile-git-config");
    let repo = init_test_repo(tmp.path());

    // Configure hostile diff settings that break naive `git diff` / `git apply` pipelines.
    run_git(&repo, &["config", "diff.noprefix", "true"]);
    run_git(&repo, &["config", "diff.mnemonicPrefix", "true"]);
    run_git(&repo, &["config", "diff.relative", "true"]);
    run_git(&repo, &["config", "diff.external", "/bin/false"]);
    run_git(&repo, &["config", "color.diff", "always"]);

    let backend = GitWorktreeBackend::new()
        .with_worktree_root(WorktreeRoot::Directory(tmp.path().join("wt")));

    let source = backend
        .create(
            repo.to_str().unwrap(),
            "worker-cfg-src",
            WorkspaceMode::Worktree,
        )
        .await
        .expect("create source worktree");
    let src_path = Path::new(&source.path);

    // Include trailing whitespace to also exercise `--whitespace=nowarn` in `git apply`.
    fs::write(
        src_path.join("README.md"),
        "# Test Repo\nhostile config edit   \n",
    )
    .unwrap();
    fs::write(src_path.join("staged.txt"), "staged under hostile config\n").unwrap();
    run_git(src_path, &["add", "staged.txt"]);
    fs::remove_file(src_path.join("delete_me.txt")).unwrap();

    let forked = backend
        .fork(&source, "worker-cfg-fork")
        .await
        .expect("fork must succeed despite hostile git diff config");
    let fork_path = Path::new(&forked.path);
    assert_eq!(
        fs::read_to_string(fork_path.join("README.md")).unwrap(),
        "# Test Repo\nhostile config edit   \n"
    );
    assert_eq!(
        fs::read_to_string(fork_path.join("staged.txt")).unwrap(),
        "staged under hostile config\n"
    );
    assert!(!fork_path.join("delete_me.txt").exists());

    let salvage_dest = tmp.path().join("salvage-hostile-cfg");
    let report = backend
        .salvage_to(&source, &salvage_dest)
        .await
        .expect("salvage must succeed despite hostile git diff config");
    let patch_text = fs::read_to_string(report.patch_path.expect("patch path")).unwrap();
    assert!(patch_text.contains("--- a/README.md"));
    assert!(patch_text.contains("+++ b/README.md"));
    assert!(
        !patch_text.contains('\x1b'),
        "salvage patch must not contain ANSI color sequences"
    );

    backend.remove(&forked, true).await.unwrap();
    backend.remove(&source, true).await.unwrap();
}

#[tokio::test]
async fn pr08_dash_prefixed_worktree_root_and_invalid_root_rejection() {
    let tmp = TestTempDir::new("dash-root");
    let repo = init_test_repo(tmp.path());
    let repo_str = repo.to_str().unwrap();

    // Empty and traversal WorktreeRoot::Directory values must fail closed.
    let empty_backend =
        GitWorktreeBackend::new().with_worktree_root(WorktreeRoot::Directory(PathBuf::from("")));
    assert!(
        empty_backend
            .create(repo_str, "worker-empty", WorkspaceMode::Worktree)
            .await
            .is_err()
    );

    let traversal_backend = GitWorktreeBackend::new()
        .with_worktree_root(WorktreeRoot::Directory(PathBuf::from("../escape-wt")));
    assert!(
        traversal_backend
            .create(repo_str, "worker-trav", WorkspaceMode::Worktree)
            .await
            .is_err()
    );

    // Dash-prefixed WorktreeRoot::Directory succeeds across create, fork, salvage, and remove.
    let dash_root = tmp.path().join("-dash-wt-root");
    let dash_backend =
        GitWorktreeBackend::new().with_worktree_root(WorktreeRoot::Directory(dash_root.clone()));

    let handle = dash_backend
        .create(repo_str, "worker-dash", WorkspaceMode::Worktree)
        .await
        .expect("create worktree under dash-prefixed directory");
    assert!(Path::new(&handle.path).starts_with(&dash_root));

    let forked = dash_backend
        .fork(&handle, "worker-dash-fork")
        .await
        .expect("fork worktree under dash-prefixed directory");
    assert!(Path::new(&forked.path).starts_with(&dash_root));

    dash_backend
        .remove(&forked, false)
        .await
        .expect("remove forked dash worktree");
    dash_backend
        .remove(&handle, false)
        .await
        .expect("remove dash worktree");
    assert!(!Path::new(&handle.path).exists());
}

#[tokio::test]
async fn pr06_pr09_fork_and_salvage_preserve_untracked_nested_git_repo_and_symlinks() {
    let tmp = TestTempDir::new("nested-subrepo");
    let repo = init_test_repo(tmp.path());

    // Create an outside directory to verify symlinks inside untracked dirs are preserved as links
    // and never dereferenced/copied from outside.
    let outside_dir = tmp.path().join("outside-target");
    fs::create_dir_all(&outside_dir).unwrap();
    fs::write(outside_dir.join("external.txt"), "do not dereference\n").unwrap();

    let backend = GitWorktreeBackend::new()
        .with_worktree_root(WorktreeRoot::Directory(tmp.path().join("wt")));

    let source = backend
        .create(
            repo.to_str().unwrap(),
            "worker-nested",
            WorkspaceMode::Worktree,
        )
        .await
        .expect("create worktree");
    let src_path = Path::new(&source.path);

    // Create an untracked nested git repository with commits, nested subdirs, and symlinks.
    let subrepo = src_path.join("subrepo");
    fs::create_dir_all(subrepo.join("nested")).unwrap();
    run_git(&subrepo, &["init", "-b", "main"]);
    run_git(&subrepo, &["config", "user.name", "Epsilon Test"]);
    run_git(&subrepo, &["config", "user.email", "test@epsilon.local"]);
    run_git(&subrepo, &["config", "commit.gpgsign", "false"]);
    fs::write(subrepo.join("inner.txt"), "committed inner content\n").unwrap();
    fs::write(subrepo.join("nested/deep.txt"), "deep nested payload\n").unwrap();
    run_git(&subrepo, &["add", "."]);
    run_git(&subrepo, &["commit", "-m", "nested initial commit"]);
    fs::write(subrepo.join("wip.txt"), "uncommitted nested wip\n").unwrap();

    #[cfg(unix)]
    {
        use std::os::unix::fs::symlink;
        symlink(&outside_dir, subrepo.join("ext_dir_link")).unwrap();
        symlink("inner.txt", subrepo.join("rel_link")).unwrap();
    }

    // 1. Fork must recursively copy the entire untracked nested git repo and preserve symlinks.
    let forked = backend
        .fork(&source, "worker-nested-fork")
        .await
        .expect("fork worktree with untracked nested git repo");
    let fork_subrepo = Path::new(&forked.path).join("subrepo");
    assert!(fork_subrepo.join(".git/HEAD").is_file());
    assert_eq!(
        fs::read_to_string(fork_subrepo.join("inner.txt")).unwrap(),
        "committed inner content\n"
    );
    assert_eq!(
        fs::read_to_string(fork_subrepo.join("nested/deep.txt")).unwrap(),
        "deep nested payload\n"
    );
    assert_eq!(
        fs::read_to_string(fork_subrepo.join("wip.txt")).unwrap(),
        "uncommitted nested wip\n"
    );
    assert_eq!(
        run_git(&fork_subrepo, &["rev-list", "--count", "HEAD"]),
        "1"
    );

    #[cfg(unix)]
    {
        let ext_meta = fs::symlink_metadata(fork_subrepo.join("ext_dir_link")).unwrap();
        assert!(
            ext_meta.file_type().is_symlink(),
            "fork must preserve directory symlink without dereferencing it"
        );
        assert_eq!(
            fs::read_link(fork_subrepo.join("ext_dir_link")).unwrap(),
            outside_dir
        );
        let rel_meta = fs::symlink_metadata(fork_subrepo.join("rel_link")).unwrap();
        assert!(rel_meta.file_type().is_symlink());
        assert_eq!(
            fs::read_link(fork_subrepo.join("rel_link")).unwrap(),
            Path::new("inner.txt")
        );
    }

    // 2. Salvage must also recursively preserve the entire untracked nested git repo and symlinks.
    let salvage_dest = tmp.path().join("salvage-subrepo");
    let report = backend
        .salvage_to(&source, &salvage_dest)
        .await
        .expect("salvage worktree with untracked nested git repo");
    assert!(
        report.preserved_files.iter().any(|p| p == "subrepo/"),
        "expected subrepo/ in preserved_files, got {:?}",
        report.preserved_files
    );

    let salvaged_subrepo = salvage_dest.join("files/subrepo");
    assert!(salvaged_subrepo.join(".git/HEAD").is_file());
    assert_eq!(
        fs::read_to_string(salvaged_subrepo.join("inner.txt")).unwrap(),
        "committed inner content\n"
    );
    assert_eq!(
        fs::read_to_string(salvaged_subrepo.join("nested/deep.txt")).unwrap(),
        "deep nested payload\n"
    );
    assert_eq!(
        fs::read_to_string(salvaged_subrepo.join("wip.txt")).unwrap(),
        "uncommitted nested wip\n"
    );

    #[cfg(unix)]
    {
        let ext_meta = fs::symlink_metadata(salvaged_subrepo.join("ext_dir_link")).unwrap();
        assert!(
            ext_meta.file_type().is_symlink(),
            "salvage must preserve directory symlink without dereferencing it"
        );
        assert_eq!(
            fs::read_link(salvaged_subrepo.join("ext_dir_link")).unwrap(),
            outside_dir
        );
    }

    backend.remove(&forked, true).await.unwrap();
    backend.remove(&source, true).await.unwrap();
}

#[tokio::test]
async fn pr09_git_worktree_merged_branch_allows_clean_remove_without_force() {
    let tmp = TestTempDir::new("git-merged-clean-remove");
    let repo = init_test_repo(tmp.path());
    let repo_str = repo.to_str().unwrap();

    let backend = GitWorktreeBackend::new()
        .with_worktree_root(WorktreeRoot::Directory(tmp.path().join("wt")));

    // 1. --no-ff merge: blocked before merge, clean and removable without --force after merge.
    let noff = backend
        .create(repo_str, "worker-noff", WorkspaceMode::Worktree)
        .await
        .expect("create worker-noff worktree");
    let noff_path = Path::new(&noff.path);

    fs::write(
        noff_path.join("noff.rs"),
        "pub fn noff() {}
",
    )
    .unwrap();
    run_git(noff_path, &["add", "noff.rs"]);
    run_git(noff_path, &["commit", "-m", "worker-noff commit"]);

    let pre_merge = backend.is_dirty(&noff).await.unwrap();
    assert!(pre_merge.is_dirty);
    assert_eq!(pre_merge.unmerged_commits, 1);
    assert!(pre_merge.uncommitted_files.is_empty());

    let pre_err = backend.remove(&noff, false).await.unwrap_err();
    assert!(
        matches!(pre_err, CoreError::DirtyWorkspace { .. }),
        "expected DirtyWorkspace before --no-ff merge, got {pre_err:?}"
    );

    run_git(
        &repo,
        &[
            "merge",
            "--no-ff",
            "-m",
            "merge worker-noff",
            "epsilon/worker-noff",
        ],
    );

    let post_merge = backend.is_dirty(&noff).await.unwrap();
    assert!(!post_merge.is_dirty);
    assert!(!post_merge.has_uncommitted_work());
    assert!(post_merge.uncommitted_files.is_empty());
    assert_eq!(post_merge.unmerged_commits, 0);

    backend
        .remove(&noff, false)
        .await
        .expect("clean remove without --force must succeed after --no-ff merge");
    assert!(!noff_path.exists());
    assert!(
        run_git(&repo, &["branch", "--list", "epsilon/worker-noff"]).is_empty(),
        "merged worker branch should be deleted via git branch -d"
    );

    // 2. Fast-forward merge: blocked before merge, clean and removable without --force after ff merge.
    let ff = backend
        .create(repo_str, "worker-ff", WorkspaceMode::Worktree)
        .await
        .expect("create worker-ff worktree");
    let ff_path = Path::new(&ff.path);

    fs::write(
        ff_path.join("ff.rs"),
        "pub fn ff() {}
",
    )
    .unwrap();
    run_git(ff_path, &["add", "ff.rs"]);
    run_git(ff_path, &["commit", "-m", "worker-ff commit"]);

    let pre_ff = backend.is_dirty(&ff).await.unwrap();
    assert!(pre_ff.is_dirty);
    assert_eq!(pre_ff.unmerged_commits, 1);
    assert!(matches!(
        backend.remove(&ff, false).await.unwrap_err(),
        CoreError::DirtyWorkspace { .. }
    ));

    run_git(&repo, &["merge", "--ff-only", "epsilon/worker-ff"]);

    let post_ff = backend.is_dirty(&ff).await.unwrap();
    assert!(!post_ff.is_dirty);
    assert!(!post_ff.has_uncommitted_work());
    assert!(post_ff.uncommitted_files.is_empty());
    assert_eq!(post_ff.unmerged_commits, 0);

    backend
        .remove(&ff, false)
        .await
        .expect("clean remove without --force must succeed after fast-forward merge");
    assert!(!ff_path.exists());
    assert!(
        run_git(&repo, &["branch", "--list", "epsilon/worker-ff"]).is_empty(),
        "fast-forward merged worker branch should be deleted via git branch -d"
    );

    // 3. Partial merge: commit C1 is merged into main, then worker commits C2 -> exact unmerged count == 1.
    let partial = backend
        .create(repo_str, "worker-partial", WorkspaceMode::Worktree)
        .await
        .expect("create worker-partial worktree");
    let partial_path = Path::new(&partial.path);

    fs::write(
        partial_path.join("part1.rs"),
        "pub fn part1() {}
",
    )
    .unwrap();
    run_git(partial_path, &["add", "part1.rs"]);
    run_git(partial_path, &["commit", "-m", "partial commit 1"]);
    run_git(
        &repo,
        &[
            "merge",
            "--no-ff",
            "-m",
            "merge partial 1",
            "epsilon/worker-partial",
        ],
    );

    fs::write(
        partial_path.join("part2.rs"),
        "pub fn part2() {}
",
    )
    .unwrap();
    run_git(partial_path, &["add", "part2.rs"]);
    run_git(partial_path, &["commit", "-m", "partial commit 2"]);

    let partial_status = backend.is_dirty(&partial).await.unwrap();
    assert!(partial_status.is_dirty);
    assert_eq!(partial_status.unmerged_commits, 1);
    assert!(matches!(
        backend.remove(&partial, false).await.unwrap_err(),
        CoreError::DirtyWorkspace { .. }
    ));

    // 4. Fail closed if main repo HEAD is unborn/unresolvable when recorded_base..HEAD > 0.
    let main_head_file = repo.join(".git/HEAD");
    let original_head = fs::read_to_string(&main_head_file).unwrap();
    fs::write(
        &main_head_file,
        "ref: refs/heads/nonexistent-unborn-branch
",
    )
    .unwrap();
    let unborn_res = backend.is_dirty(&partial).await;
    fs::write(&main_head_file, original_head).unwrap();
    assert!(
        unborn_res.is_err(),
        "expected is_dirty to fail closed when main repo HEAD is unborn, got {unborn_res:?}"
    );

    // Merging the remaining commit clears unmerged_commits and permits clean removal.
    run_git(
        &repo,
        &[
            "merge",
            "--no-ff",
            "-m",
            "merge partial 2",
            "epsilon/worker-partial",
        ],
    );
    let final_status = backend.is_dirty(&partial).await.unwrap();
    assert!(!final_status.is_dirty);
    assert_eq!(final_status.unmerged_commits, 0);
    backend
        .remove(&partial, false)
        .await
        .expect("clean remove after merging remaining commit");
    assert!(!partial_path.exists());
}

#[tokio::test]
async fn pr09_git_worktree_merged_branch_with_uncommitted_file_still_blocks_remove() {
    let tmp = TestTempDir::new("git-merged-still-dirty");
    let repo = init_test_repo(tmp.path());
    let repo_str = repo.to_str().unwrap();

    let backend = GitWorktreeBackend::new()
        .with_worktree_root(WorktreeRoot::Directory(tmp.path().join("wt")));

    let handle = backend
        .create(repo_str, "worker-merged-dirty", WorkspaceMode::Worktree)
        .await
        .expect("create worktree");
    let wt_path = Path::new(&handle.path);

    // Commit and merge the branch into main.
    fs::write(
        wt_path.join("merged.rs"),
        "pub fn merged() {}
",
    )
    .unwrap();
    run_git(wt_path, &["add", "merged.rs"]);
    run_git(wt_path, &["commit", "-m", "worker merged commit"]);
    run_git(
        &repo,
        &[
            "merge",
            "--no-ff",
            "-m",
            "merge worker-merged-dirty",
            "epsilon/worker-merged-dirty",
        ],
    );

    // Clean immediately after merge.
    let clean = backend.is_dirty(&handle).await.unwrap();
    assert!(!clean.is_dirty);
    assert_eq!(clean.unmerged_commits, 0);

    // Add both an untracked file and a tracked modification after merge: PR-09 MUST still block!
    fs::write(
        wt_path.join("leftover.txt"),
        "unsaved scratch work
",
    )
    .unwrap();
    fs::write(
        wt_path.join("README.md"),
        "# Test Repo
late dirty edit
",
    )
    .unwrap();

    let dirty = backend.is_dirty(&handle).await.unwrap();
    assert!(dirty.is_dirty);
    assert!(dirty.has_uncommitted_work());
    assert_eq!(dirty.unmerged_commits, 0);
    assert_eq!(dirty.uncommitted_files, vec!["README.md", "leftover.txt"]);

    let err = backend.remove(&handle, false).await.unwrap_err();
    assert!(
        matches!(err, CoreError::DirtyWorkspace { .. }),
        "expected DirtyWorkspace when merged worktree has uncommitted files, got {err:?}"
    );
    assert!(wt_path.exists());
    assert_eq!(
        fs::read_to_string(wt_path.join("leftover.txt")).unwrap(),
        "unsaved scratch work
"
    );
    assert_eq!(
        fs::read_to_string(wt_path.join("README.md")).unwrap(),
        "# Test Repo
late dirty edit
"
    );

    // Once uncommitted files are removed/reverted, clean remove without --force succeeds.
    fs::remove_file(wt_path.join("leftover.txt")).unwrap();
    run_git(wt_path, &["checkout", "--", "README.md"]);
    let cleaned = backend.is_dirty(&handle).await.unwrap();
    assert!(!cleaned.is_dirty);
    assert_eq!(cleaned.unmerged_commits, 0);
    assert!(cleaned.uncommitted_files.is_empty());

    backend
        .remove(&handle, false)
        .await
        .expect("remove succeeds after cleaning uncommitted files on merged branch");
    assert!(!wt_path.exists());
}

#[tokio::test]
async fn pr09_git_worktree_ancestry_check_handles_detached_side_branches_and_non_linked_repo() {
    let tmp = TestTempDir::new("git-ancestry-edges");
    let repo = init_test_repo(tmp.path());
    let repo_str = repo.to_str().unwrap();

    let backend = GitWorktreeBackend::new()
        .with_worktree_root(WorktreeRoot::Directory(tmp.path().join("wt")));

    let handle = backend
        .create(repo_str, "worker-edges", WorkspaceMode::Worktree)
        .await
        .expect("create worktree");
    let wt_path = Path::new(&handle.path);

    // Advance main with a new commit so main_head != recorded_base.
    fs::write(
        repo.join("main_only.txt"),
        "main advanced
",
    )
    .unwrap();
    run_git(&repo, &["add", "main_only.txt"]);
    run_git(&repo, &["commit", "-m", "advance main"]);
    let main_head = run_git(&repo, &["rev-parse", "HEAD"]);

    // 1. Linked worktree detached at main_head: recorded_base..HEAD == 1, but wt_head == main_head
    //    so all commits are already in main -> unmerged_commits == 0.
    run_git(wt_path, &["checkout", "--detach", &main_head]);
    let at_main = backend.is_dirty(&handle).await.unwrap();
    assert!(!at_main.is_dirty);
    assert_eq!(at_main.unmerged_commits, 0);

    // 2. Linked worktree commits on a detached HEAD or side branch not in main: MUST stay dirty!
    fs::write(
        wt_path.join("detached_work.txt"),
        "unmerged detached work
",
    )
    .unwrap();
    run_git(wt_path, &["add", "detached_work.txt"]);
    run_git(wt_path, &["commit", "-m", "detached unmerged commit"]);
    let detached_dirty = backend.is_dirty(&handle).await.unwrap();
    assert!(detached_dirty.is_dirty);
    assert_eq!(detached_dirty.unmerged_commits, 1);
    assert!(matches!(
        backend.remove(&handle, false).await.unwrap_err(),
        CoreError::DirtyWorkspace { .. }
    ));

    run_git(wt_path, &["checkout", "-b", "side-unmerged"]);
    let side_dirty = backend.is_dirty(&handle).await.unwrap();
    assert!(side_dirty.is_dirty);
    assert_eq!(side_dirty.unmerged_commits, 1);
    assert!(matches!(
        backend.remove(&handle, false).await.unwrap_err(),
        CoreError::DirtyWorkspace { .. }
    ));

    // 3. Non-linked main repository with explicit base_ref=HEAD~1 MUST NOT be fooled by
    //    comparing its own HEAD against itself.
    let base_backend = GitWorktreeBackend::new().with_base_ref("HEAD~1");
    let inherit = base_backend
        .create(repo_str, "worker-inherit-base", WorkspaceMode::Inherit)
        .await
        .expect("create inherit handle");
    let inherit_status = base_backend.is_dirty(&inherit).await.unwrap();
    assert!(inherit_status.is_dirty);
    assert_eq!(inherit_status.unmerged_commits, 1);

    backend.remove(&handle, true).await.unwrap();
    run_git(&repo, &["branch", "-D", "side-unmerged"]);
}
