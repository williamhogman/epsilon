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
    assert!(!wt_a.exists());
    assert!(!Path::new(&worker_b.path).exists());
}
