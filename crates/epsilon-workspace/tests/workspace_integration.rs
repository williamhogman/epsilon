use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};

use epsilon_core::{CoreError, WorkspaceBackend};
use epsilon_proto::WorkspaceMode;
use epsilon_workspace::{
    CompositeWorkspaceBackend, GitWorktreeBackend, HrSeverity, HrTier, HyperrepoBackend,
    WorktreeRoot, create_workspace_backend, detect_available_backend,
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
fn write_executable_script(path: &Path, script: &str) {
    use std::os::unix::fs::PermissionsExt;
    fs::write(path, script).expect("write executable script");
    let mut perms = fs::metadata(path).unwrap().permissions();
    perms.set_mode(0o755);
    fs::set_permissions(path, perms).unwrap();
}

#[cfg(unix)]
#[tokio::test]
async fn pr06_pr09_composite_auto_selects_mock_hyperrepo_and_enforces_dirty_guard() {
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

    // Executable mock `hr` strictly enforcing the real open-source `hr-cli` global `--json`
    // argv contract (`hr [--config <file>] [--json] <command> ...`) and real JSON replies.
    let mock_hr = tmp.path().join("mock-hr");
    let script = format!(
        r#"#!/usr/bin/env bash
set -euo pipefail
LOG="{log}"
WT_BASE="{wt_base}"
echo "$*" >> "$LOG"

json=0
while [ $# -gt 0 ]; do
  case "$1" in
    --json) json=1; shift ;;
    --config) shift 2 ;;
    *) break ;;
  esac
done

if [ "$json" -ne 1 ]; then
  echo "mock-hr requires --json global flag before subcommand" >&2
  exit 2
fi

cmd="${{1:-}}"
shift || true

ulid_for() {{
  case "$1" in
    worker-a) echo "01ARZ3NDEKTSV4RRFFQ69G5FA1" ;;
    worker-b) echo "01ARZ3NDEKTSV4RRFFQ69G5FA2" ;;
    *) echo "01ARZ3NDEKTSV4RRFFQ69G5FA9" ;;
  esac
}}

case "$cmd" in
  hello)
    printf '{{"reply":"hello","api_version":1,"agent_version":"0.1.0","tier":"rootless","session":4,"snapfs_up":true,"server_up":true}}\n'
    ;;
  doctor)
    printf '{{"reply":"doctor","tier":"rootless","kernel":"6.12.0","findings":[{{"check":"doctor.store.version","severity":"ok","message":"as designed"}}]}}\n'
    ;;
  create)
    base=""
    branch=""
    name=""
    while [ $# -gt 0 ]; do
      case "$1" in
        --base) base="$2"; shift 2 ;;
        --branch) branch="$2"; shift 2 ;;
        --link) shift 2 ;;
        --*)
          printf '{{"error":{{"kind":"invalid","code":"cli.usage","message":"unknown option %s"}}}}\n' "$1"
          exit 2
          ;;
        *) name="$1"; shift ;;
      esac
    done
    if [ -z "$base" ]; then
      printf '{{"error":{{"kind":"invalid","code":"cli.usage","message":"hr create: --base is required"}}}}\n'
      exit 2
    fi
    dest="$WT_BASE/$name"
    if [ -n "$branch" ]; then
      git worktree add -b "$branch" "$dest" "$base" >/dev/null 2>&1
    else
      git worktree add --detach "$dest" "$base" >/dev/null 2>&1
    fi
    head_sha="$(git -C "$dest" rev-parse HEAD)"
    id="$(ulid_for "$name")"
    printf '{{"reply":"created","worktree":{{"id":"%s","name":"%s","state":"live","slot":"s001","path":"%s","base":"%s","view":"v1-1000-1000","tier":"rootless","created_unix_ms":1734000000000}},"template_hit":true,"net_requests":0,"steps":[{{"name":"mount","dur_ns":280000}}]}}\n' \
      "$id" "$name" "$dest" "$head_sha"
    ;;
  fork)
    branch=""
    src=""
    dst=""
    while [ $# -gt 0 ]; do
      case "$1" in
        --branch) branch="$2"; shift 2 ;;
        --link) shift 2 ;;
        --*)
          printf '{{"error":{{"kind":"invalid","code":"cli.usage","message":"unknown option %s"}}}}\n' "$1"
          exit 2
          ;;
        *)
          if [ -z "$src" ]; then src="$1"; else dst="$1"; fi
          shift
          ;;
      esac
    done
    dest="$WT_BASE/$dst"
    src_sha="$(git -C "$WT_BASE/$src" rev-parse HEAD)"
    if [ -n "$branch" ]; then
      git worktree add -b "$branch" "$dest" "$src_sha" >/dev/null 2>&1
    else
      git worktree add --detach "$dest" "$src_sha" >/dev/null 2>&1
    fi
    id="$(ulid_for "$dst")"
    printf '{{"reply":"created","worktree":{{"id":"%s","name":"%s","state":"live","slot":"s002","path":"%s","base":"%s","view":"v1-1000-1000","tier":"rootless","created_unix_ms":1734000000001}},"template_hit":true,"net_requests":0,"steps":[]}}\n' \
      "$id" "$dst" "$dest" "$src_sha"
    ;;
  status)
    target="${{1:-.}}"
    if [ "$target" = "." ]; then
      if [ ! -d ".hyperrepo" ]; then
        printf '{{"error":{{"kind":"missing","code":"worktree.unknown","message":"not a hyperrepo worktree"}}}}\n'
        exit 4
      fi
      printf '{{"status":{{"clean":true,"trusted":true,"doubts":[],"dir":"%s","entries":[],"stderr":"","git_code":0,"health":{{"worktree":{{"id":"01ARZ3NDEKTSV4RRFFQ69G5FA0","name":"root","state":"live","slot":"s000","path":"%s","base":"deadbeef00000000000000000000000000000000","view":"v1-1000-1000","tier":"rootless","created_unix_ms":1}},"mounted":true,"session_current":true,"snapfs_up":true}}}}}}\n' "$PWD" "$PWD"
      exit 0
    fi
    dest="$WT_BASE/$target"
    id="$(ulid_for "$target")"
    head_sha="$(git -C "$dest" rev-parse HEAD)"
    porcelain="$(git -C "$dest" status --porcelain=v2)"
    if [ -z "$porcelain" ]; then
      printf '{{"status":{{"clean":true,"trusted":true,"doubts":[],"dir":"%s","entries":[],"stderr":"","git_code":0,"health":{{"worktree":{{"id":"%s","name":"%s","state":"live","slot":"s001","path":"%s","base":"%s","view":"v1-1000-1000","tier":"rootless","created_unix_ms":1}},"mounted":true,"session_current":true,"snapfs_up":true}}}}}}\n' \
        "$dest" "$id" "$target" "$dest" "$head_sha"
      exit 0
    else
      entries_json="$(python3 -c 'import json,sys; print(json.dumps(sys.stdin.read().splitlines()))' <<< "$porcelain")"
      printf '{{"status":{{"clean":false,"trusted":true,"doubts":[],"dir":"%s","entries":%s,"stderr":"","git_code":0,"health":{{"worktree":{{"id":"%s","name":"%s","state":"live","slot":"s001","path":"%s","base":"%s","view":"v1-1000-1000","tier":"rootless","created_unix_ms":1}},"mounted":true,"session_current":true,"snapfs_up":true}}}}}}\n' \
        "$dest" "$entries_json" "$id" "$target" "$dest" "$head_sha"
      exit 1
    fi
    ;;
  remove)
    force=0
    if [ "${{1:-}}" = "--force" ]; then
      force=1
      shift
    fi
    name="$1"
    dest="$WT_BASE/$name"
    id="$(ulid_for "$name")"
    if [ "$force" -eq 1 ]; then
      git worktree remove --force "$dest" >/dev/null 2>&1
    else
      git worktree remove "$dest" >/dev/null 2>&1
    fi
    printf '{{"reply":"removed","id":"%s","condemned":false,"steps":[]}}\n' "$id"
    ;;
  salvage)
    # Real hr-cli rejects `--` as an unknown flag and requires a 26-char ULID + dest!
    if [ "${{1:-}}" = "--" ]; then
      printf '{{"error":{{"kind":"invalid","code":"cli.usage","message":"hr salvage: unknown option --"}}}}\n'
      exit 2
    fi
    # Simulate offline upper unavailable so epsilon verifies its git/file fallback rescues everything.
    printf '{{"error":{{"kind":"missing","code":"worktree.unknown","message":"upper directory absent for %s"}}}}\n' "${{1:-}}"
    exit 4
    ;;
  *)
    printf '{{"error":{{"kind":"invalid","code":"cli.usage","message":"unknown command %s"}}}}\n' "$cmd"
    exit 2
    ;;
esac
"#,
        log = log_file.display(),
        wt_base = wt_base.display()
    );
    write_executable_script(&mock_hr, &script);

    let hr_backend = HyperrepoBackend::new()
        .with_hr_bin(&mock_hr)
        .with_salvage_root(tmp.path().join("hr-salvage"));
    let git_backend = GitWorktreeBackend::new()
        .with_worktree_root(WorktreeRoot::Directory(tmp.path().join("plain-wt")));
    let composite = CompositeWorkspaceBackend::with_backends(hr_backend.clone(), git_backend);

    // 0. Probe health directly via `hr --json hello` and `hr --json doctor`.
    let health = hr_backend
        .probe_health(&hr_repo)
        .await
        .expect("probe_health succeeds");
    assert!(health.is_healthy());
    assert_eq!(health.hello.tier, Some(HrTier::Rootless));
    assert!(hr_backend.is_available(&hr_repo).await);
    assert!(!hr_backend.is_available(&plain_repo).await);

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

    // 2. Create and fork through Composite -> HyperrepoBackend (`hr --json create --base ...`).
    let worker_a = composite
        .create(
            hr_repo.to_str().unwrap(),
            "worker-a",
            WorkspaceMode::Worktree,
        )
        .await
        .expect("create hyperrepo worktree");
    assert_eq!(worker_a.backend, "hyperrepo");
    assert_eq!(worker_a.branch.as_deref(), Some("epsilon/worker-a"));

    let worker_b = composite
        .fork(&worker_a, "worker-b")
        .await
        .expect("fork hyperrepo worktree");
    assert_eq!(worker_b.backend, "hyperrepo");
    assert_eq!(worker_b.mode, WorkspaceMode::Fork);
    assert_eq!(worker_b.branch.as_deref(), Some("epsilon/worker-b"));

    // 3. Modify a file in worker-a and verify PR-09 teardown guard blocks BEFORE calling `hr remove`!
    let wt_a = Path::new(&worker_a.path);
    fs::write(
        wt_a.join("README.md"),
        "# Test Repo\nhyperrepo dirty edit\n",
    )
    .unwrap();
    fs::write(wt_a.join("new_file.txt"), "unsaved hr file\n").unwrap();

    // `hr --json status worker-a` exits 1 (`EXIT_NO`) with dirty porcelain v2 JSON: MUST succeed
    // and return `DirtyStatus { is_dirty: true, ... }`, NEVER crash on exit code 1!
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
    assert!(log_before_force.contains("--json create --base "));
    assert!(log_before_force.contains("--branch epsilon/worker-a worker-a"));
    assert!(log_before_force.contains("--json fork --branch epsilon/worker-b worker-a worker-b"));
    assert!(
        !log_before_force.contains("--json remove"),
        "PR-09 violation: hr remove was called despite dirty workspace:\n{log_before_force}"
    );

    // 4. Salvage invokes `hr --json salvage <ULID> <dest>` (no `--` flag) and cleanly falls back
    //    to git/file salvage when mock `hr salvage` exits 4.
    let report = composite
        .salvage(&worker_a)
        .await
        .expect("salvage hyperrepo worktree");
    assert_eq!(report.preserved_files, vec!["README.md", "new_file.txt"]);
    assert!(report.patch_path.is_some());

    // 5. Force removal calls `hr --json remove --force worker-a`, and clean worker-b calls
    //    `hr --json remove worker-b`.
    composite
        .remove(&worker_a, true)
        .await
        .expect("force remove dirty hr worktree");
    composite
        .remove(&worker_b, false)
        .await
        .expect("remove clean hr worktree");

    let log_after = fs::read_to_string(&log_file).unwrap();
    assert!(log_after.contains("--json remove --force worker-a"));
    assert!(log_after.contains("--json remove worker-b"));
    assert!(
        log_after.contains("--json salvage 01ARZ3NDEKTSV4RRFFQ69G5FA1 "),
        "expected real hr-cli salvage <ULID> <dest> argv, log:\n{log_after}"
    );
    assert!(!wt_a.exists());
    assert!(!Path::new(&worker_b.path).exists());
}

#[cfg(unix)]
#[tokio::test]
async fn hyperrepo_fork_inherits_base_ref_and_propagates_record_base_ref_errors() {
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
while [ $# -gt 0 ]; do
  case "$1" in
    --json) shift ;;
    --config) shift 2 ;;
    *) break ;;
  esac
done
cmd="${{1:-}}"
shift || true
case "$cmd" in
  hello)
    printf '{{"reply":"hello","api_version":1,"agent_version":"0.1.0","tier":"privileged","session":1,"snapfs_up":true,"server_up":true}}\n'
    ;;
  doctor)
    printf '{{"reply":"doctor","tier":"privileged","kernel":"6.12.0","findings":[]}}\n'
    ;;
  status)
    target="${{1:-.}}"
    dest="$WT_BASE/$target"
    head_sha="$(git -C "$dest" rev-parse HEAD)"
    printf '{{"status":{{"clean":true,"trusted":true,"doubts":[],"dir":"%s","entries":[],"stderr":"","git_code":0,"health":{{"worktree":{{"id":"01ARZ3NDEKTSV4RRFFQ69G5FA1","name":"%s","state":"live","slot":"s001","path":"%s","base":"%s","view":"v1-1000-1000","tier":"privileged","created_unix_ms":1}},"mounted":true,"session_current":true,"snapfs_up":true}}}}}}\n' \
      "$dest" "$target" "$dest" "$head_sha"
    ;;
  create)
    base=""
    branch=""
    name=""
    while [ $# -gt 0 ]; do
      case "$1" in
        --base) base="$2"; shift 2 ;;
        --branch) branch="$2"; shift 2 ;;
        *) name="$1"; shift ;;
      esac
    done
    dest="$WT_BASE/$name"
    git worktree add -b "$branch" -- "$dest" "$base" >/dev/null 2>&1
    if [ "$name" = "fail-create" ]; then
      gitdir="$(git -C "$dest" rev-parse --absolute-git-dir)"
      mkdir -p "$gitdir/epsilon-base-ref"
    fi
    head_sha="$(git -C "$dest" rev-parse HEAD)"
    printf '{{"reply":"created","worktree":{{"id":"01ARZ3NDEKTSV4RRFFQ69G5FA1","name":"%s","state":"live","slot":"s001","path":"%s","base":"%s","view":"v1-1000-1000","tier":"privileged","created_unix_ms":1}},"template_hit":true,"net_requests":0,"steps":[]}}\n' \
      "$name" "$dest" "$head_sha"
    ;;
  fork)
    branch=""
    src=""
    dst=""
    while [ $# -gt 0 ]; do
      case "$1" in
        --branch) branch="$2"; shift 2 ;;
        *)
          if [ -z "$src" ]; then src="$1"; else dst="$1"; fi
          shift
          ;;
      esac
    done
    dest="$WT_BASE/$dst"
    src_sha="$(git -C "$WT_BASE/$src" rev-parse HEAD)"
    git worktree add -b "$branch" -- "$dest" "$src_sha" >/dev/null 2>&1
    if [ "$dst" = "fail-fork" ]; then
      gitdir="$(git -C "$dest" rev-parse --absolute-git-dir)"
      mkdir -p "$gitdir/epsilon-base-ref"
    fi
    printf '{{"reply":"created","worktree":{{"id":"01ARZ3NDEKTSV4RRFFQ69G5FA2","name":"%s","state":"live","slot":"s002","path":"%s","base":"%s","view":"v1-1000-1000","tier":"privileged","created_unix_ms":2}},"template_hit":true,"net_requests":0,"steps":[]}}\n' \
      "$dst" "$dest" "$src_sha"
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
    printf '{{"reply":"removed","id":"01ARZ3NDEKTSV4RRFFQ69G5FA1","condemned":false,"steps":[]}}\n'
    ;;
  *)
    printf '{{"error":{{"kind":"invalid","code":"cli.usage","message":"unexpected command %s"}}}}\n' "$cmd"
    exit 2
    ;;
esac
"#,
        wt_base = wt_base.display()
    );
    write_executable_script(&mock_hr, &script);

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

#[cfg(unix)]
#[tokio::test]
async fn hyperrepo_detection_falls_back_when_hello_or_doctor_unhealthy() {
    let tmp = TestTempDir::new("hr-detect-health");
    let repo = init_test_repo(tmp.path());
    fs::create_dir_all(repo.join(".hyperrepo")).unwrap();
    let repo_str = repo.to_str().unwrap();

    // (a) Agent unavailable (exit 6, `control.io`) => detect returns false, fallback to git-worktree.
    let mock_down = tmp.path().join("mock-hr-down");
    write_executable_script(
        &mock_down,
        r#"#!/usr/bin/env bash
printf '{"error":{"kind":"unavailable","code":"control.io","message":"connection refused"}}\n'
exit 6
"#,
    );
    let backend_down = HyperrepoBackend::new().with_hr_bin(&mock_down);
    assert!(!backend_down.detect(repo_str).await.unwrap());
    assert!(backend_down.probe_health(&repo).await.is_err());
    let comp_down =
        CompositeWorkspaceBackend::with_backends(backend_down, GitWorktreeBackend::new());
    assert_eq!(
        comp_down.select_backend_name(repo_str).await.unwrap(),
        "git-worktree"
    );

    // (b) `hello` reports `tier: null` => not ready, detect returns false.
    let mock_no_tier = tmp.path().join("mock-hr-notier");
    write_executable_script(
        &mock_no_tier,
        r#"#!/usr/bin/env bash
case "${2:-}" in
  hello)
    printf '{"reply":"hello","api_version":1,"agent_version":"0.1.0","tier":null,"session":null,"snapfs_up":true,"server_up":true}\n'
    ;;
  doctor)
    printf '{"reply":"doctor","tier":null,"kernel":"6.12.0","findings":[{"check":"doctor.probe.overlay","severity":"failure","message":"no usable mount tier"}]}\n'
    exit 1
    ;;
esac
"#,
    );
    let backend_no_tier = HyperrepoBackend::new().with_hr_bin(&mock_no_tier);
    assert!(!backend_no_tier.detect(repo_str).await.unwrap());
    let health_no_tier = backend_no_tier.probe_health(&repo).await.unwrap();
    assert!(!health_no_tier.is_healthy());
    assert!(!health_no_tier.hello.is_ready());
    let doc = health_no_tier.doctor.as_ref().unwrap();
    assert!(doc.has_failures());
    assert_eq!(doc.findings[0].severity, HrSeverity::Failure);

    // (c) `hello` is ready, but `doctor` exits 1 with a failure finding => detect returns false.
    let mock_bad_doc = tmp.path().join("mock-hr-baddoc");
    write_executable_script(
        &mock_bad_doc,
        r#"#!/usr/bin/env bash
case "${2:-}" in
  hello)
    printf '{"reply":"hello","api_version":1,"agent_version":"0.1.0","tier":"privileged","session":2,"snapfs_up":true,"server_up":true}\n'
    ;;
  doctor)
    printf '{"reply":"doctor","tier":"privileged","kernel":"6.12.0","findings":[{"check":"doctor.snapfs.up","severity":"failure","message":"snapfs stalled"}]}\n'
    exit 1
    ;;
esac
"#,
    );
    let backend_bad_doc = HyperrepoBackend::new().with_hr_bin(&mock_bad_doc);
    assert!(!backend_bad_doc.detect(repo_str).await.unwrap());
    assert!(
        !backend_bad_doc
            .probe_health(&repo)
            .await
            .unwrap()
            .is_healthy()
    );

    // (d) Mounted worktree without `.hyperrepo` detected via `hr --json status .` with
    //     `mounted: true, session_current: true`.
    let mounted_parent = tmp.path().join("mounted-slot");
    fs::create_dir_all(&mounted_parent).unwrap();
    let mounted_repo = init_test_repo(&mounted_parent);
    let mock_mounted = tmp.path().join("mock-hr-mounted");
    write_executable_script(
        &mock_mounted,
        r#"#!/usr/bin/env bash
case "${2:-}" in
  hello)
    printf '{"reply":"hello","api_version":1,"agent_version":"0.1.0","tier":"privileged","session":7,"snapfs_up":true,"server_up":true}\n'
    ;;
  doctor)
    printf '{"reply":"doctor","tier":"privileged","kernel":"6.12.0","findings":[{"check":"doctor.store.version","severity":"ok","message":"ok"}]}\n'
    ;;
  status)
    printf '{"status":{"clean":true,"trusted":true,"doubts":[],"dir":"%s","entries":[],"stderr":"","git_code":0,"health":{"worktree":{"id":"01ARZ3NDEKTSV4RRFFQ69G5FA7","name":"slot7","state":"live","slot":"s007","path":"%s","base":"deadbeef00000000000000000000000000000000","view":"v1-1000-1000","tier":"privileged","created_unix_ms":1},"mounted":true,"session_current":true,"snapfs_up":true}}}\n' "$PWD" "$PWD"
    ;;
esac
"#,
    );
    let backend_mounted = HyperrepoBackend::new().with_hr_bin(&mock_mounted);
    assert!(backend_mounted.is_available(&mounted_repo).await);
}

#[cfg(unix)]
#[tokio::test]
async fn hyperrepo_pr09_untrusted_status_and_late_refusal_fail_closed() {
    let tmp = TestTempDir::new("hr-untrusted");
    let repo = init_test_repo(tmp.path());
    fs::create_dir_all(repo.join(".hyperrepo")).unwrap();
    let wt_dir = tmp.path().join("wt-slot");
    fs::create_dir_all(&wt_dir).unwrap();
    let log_file = tmp.path().join("hr-untrusted.log");

    // Create a real clean linked worktree so stock git says clean, while `hr status` says
    // `trusted: false` (stale snapfs session). PR-09 MUST still fail closed!
    run_git(
        &repo,
        &[
            "worktree",
            "add",
            "-b",
            "epsilon/stale-worker",
            wt_dir.to_str().unwrap(),
            "HEAD",
        ],
    );

    let mode_file = tmp.path().join("mode.txt");
    fs::write(&mode_file, "untrusted").unwrap();

    let mock_hr = tmp.path().join("mock-hr-untrusted");
    let script = format!(
        r#"#!/usr/bin/env bash
set -euo pipefail
echo "$*" >> "{log}"
MODE="$(cat "{mode}")"
cmd="${{2:-}}"
case "$cmd" in
  status)
    if [ "$MODE" = "untrusted" ]; then
      printf '{{"status":{{"clean":false,"trusted":false,"doubts":["the overlay is bound to a snapshot session that is gone"],"dir":"{wt}","entries":[],"stderr":"","git_code":0,"health":{{"worktree":{{"id":"01ARZ3NDEKTSV4RRFFQ69G5FA3","name":"stale-worker","state":"live","slot":"s003","path":"{wt}","base":"deadbeef00000000000000000000000000000000","view":"v1-1000-1000","tier":"privileged","created_unix_ms":1}},"mounted":true,"session_current":false,"snapfs_up":true}}}}}}\n'
      exit 1
    else
      printf '{{"status":{{"clean":true,"trusted":true,"doubts":[],"dir":"{wt}","entries":[],"stderr":"","git_code":0,"health":{{"worktree":{{"id":"01ARZ3NDEKTSV4RRFFQ69G5FA3","name":"stale-worker","state":"live","slot":"s003","path":"{wt}","base":"deadbeef00000000000000000000000000000000","view":"v1-1000-1000","tier":"privileged","created_unix_ms":1}},"mounted":true,"session_current":true,"snapfs_up":true}}}}}}\n'
      exit 0
    fi
    ;;
  remove)
    if [ "$MODE" = "late-refusal" ] && [ "${{3:-}}" != "--force" ]; then
      printf '{{"error":{{"kind":"refused","code":"worktree.work_exists","message":"worktree holds late uncommitted work"}}}}\n'
      exit 3
    fi
    printf '{{"reply":"removed","id":"01ARZ3NDEKTSV4RRFFQ69G5FA3","condemned":true,"steps":[]}}\n'
    ;;
esac
"#,
        log = log_file.display(),
        mode = mode_file.display(),
        wt = wt_dir.display(),
    );
    write_executable_script(&mock_hr, &script);

    let backend = HyperrepoBackend::new().with_hr_bin(&mock_hr);
    let handle = epsilon_core::WorkspaceHandle {
        name: "stale-worker".to_owned(),
        path: wt_dir.to_str().unwrap().to_owned(),
        branch: Some("epsilon/stale-worker".to_owned()),
        mode: WorkspaceMode::Worktree,
        backend: "hyperrepo".to_owned(),
    };

    // 1. Untrusted `hr status` fails closed on both `dirty_status` and non-force teardown.
    let status_err = backend.dirty_status(&handle).await.unwrap_err();
    assert!(
        status_err.to_string().contains("cannot be trusted"),
        "expected fail-closed untrusted status error, got: {status_err}"
    );
    let remove_err = backend.teardown_worktree(&handle, false).await.unwrap_err();
    assert!(remove_err.to_string().contains("cannot be trusted"));
    let log_so_far = fs::read_to_string(&log_file).unwrap();
    assert!(
        !log_so_far.contains("remove"),
        "hr remove must NOT be invoked when status is untrusted: {log_so_far}"
    );

    // 2. Late `worktree.work_exists` refusal from `hr remove` maps to typed `DirtyWorkspace`.
    fs::write(&mode_file, "late-refusal").unwrap();
    let late_err = backend.teardown_worktree(&handle, false).await.unwrap_err();
    assert!(
        matches!(late_err, CoreError::DirtyWorkspace { .. }),
        "expected CoreError::DirtyWorkspace on worktree.work_exists, got: {late_err:?}"
    );

    // 3. Operator force teardown (`force=true`) succeeds even on condemned/busy mount.
    fs::write(&mode_file, "untrusted").unwrap();
    backend
        .teardown_worktree(&handle, true)
        .await
        .expect("force teardown succeeds");
    assert!(
        fs::read_to_string(&log_file)
            .unwrap()
            .contains("--json remove --force stale-worker")
    );

    // Clean up git worktree metadata.
    run_git(
        &repo,
        &["worktree", "remove", "--force", wt_dir.to_str().unwrap()],
    );
}

#[cfg(unix)]
#[tokio::test]
async fn hyperrepo_native_salvage_rescues_upper_files_via_ulid_without_double_dash() {
    let tmp = TestTempDir::new("hr-native-salvage");
    let repo = init_test_repo(tmp.path());
    fs::create_dir_all(repo.join(".hyperrepo")).unwrap();
    let wt_base = tmp.path().join("hr-wt");
    fs::create_dir_all(&wt_base).unwrap();
    let log_file = tmp.path().join("salvage.log");

    let mock_hr = tmp.path().join("mock-hr-salvage");
    let script = format!(
        r#"#!/usr/bin/env bash
set -euo pipefail
echo "$*" >> "{log}"
WT_BASE="{wt_base}"
while [ $# -gt 0 ]; do
  case "$1" in
    --json) shift ;;
    --config) shift 2 ;;
    *) break ;;
  esac
done
cmd="${{1:-}}"
shift || true
case "$cmd" in
  create)
    base=""
    branch=""
    name=""
    while [ $# -gt 0 ]; do
      case "$1" in
        --base) base="$2"; shift 2 ;;
        --branch) branch="$2"; shift 2 ;;
        *) name="$1"; shift ;;
      esac
    done
    dest="$WT_BASE/$name"
    git worktree add -b "$branch" "$dest" "$base" >/dev/null 2>&1
    head_sha="$(git -C "$dest" rev-parse HEAD)"
    printf '{{"reply":"created","worktree":{{"id":"01ARZ3NDEKTSV4RRFFQ69G5FA5","name":"%s","state":"live","slot":"s005","path":"%s","base":"%s","view":"v1-1000-1000","tier":"rootless","created_unix_ms":1}},"template_hit":false,"net_requests":0,"steps":[]}}\n' \
      "$name" "$dest" "$head_sha"
    ;;
  salvage)
    id="$1"
    dest="$2"
    if [ "$id" != "01ARZ3NDEKTSV4RRFFQ69G5FA5" ]; then
      printf '{{"error":{{"kind":"invalid","code":"cli.usage","message":"bad worktree id %s"}}}}\n' "$id"
      exit 2
    fi
    mkdir -p "$dest/src"
    cp "$WT_BASE/salvage-worker/README.md" "$dest/README.md"
    cp "$WT_BASE/salvage-worker/src/draft.rs" "$dest/src/draft.rs"
    printf '{{"salvaged":{{"files":2,"dest":"%s"}}}}\n' "$dest"
    ;;
  remove)
    shift || true
    git worktree remove --force "$WT_BASE/salvage-worker" >/dev/null 2>&1
    printf '{{"reply":"removed","id":"01ARZ3NDEKTSV4RRFFQ69G5FA5","condemned":false,"steps":[]}}\n'
    ;;
esac
"#,
        log = log_file.display(),
        wt_base = wt_base.display(),
    );
    write_executable_script(&mock_hr, &script);

    let backend = HyperrepoBackend::new().with_hr_bin(&mock_hr);
    let handle = backend
        .create_worktree(
            repo.to_str().unwrap(),
            "salvage-worker",
            None,
            None,
            WorkspaceMode::Worktree,
        )
        .await
        .expect("create worktree");

    let wt_path = Path::new(&handle.path);
    fs::create_dir_all(wt_path.join("src")).unwrap();
    fs::write(wt_path.join("README.md"), "# Edited\n").unwrap();
    fs::write(wt_path.join("src/draft.rs"), "pub fn rescued() {}\n").unwrap();

    let salvage_dest = tmp.path().join("native-salvage-out");
    let report = backend
        .salvage_to(&handle, &salvage_dest)
        .await
        .expect("native hr salvage succeeds");
    assert_eq!(report.preserved_files, vec!["README.md", "src/draft.rs"]);
    assert!(report.notes.contains("salvaged 2 file(s) via hr salvage"));
    assert_eq!(
        fs::read_to_string(salvage_dest.join("src/draft.rs")).unwrap(),
        "pub fn rescued() {}\n"
    );

    let log = fs::read_to_string(&log_file).unwrap();
    assert!(
        log.contains("--json salvage 01ARZ3NDEKTSV4RRFFQ69G5FA5 "),
        "expected ULID salvage invocation without `--`, got:\n{log}"
    );
    assert!(!log.contains("salvage -- "));

    backend.teardown_worktree(&handle, true).await.unwrap();
}

#[cfg(unix)]
#[tokio::test]
async fn hyperrepo_pr08_flag_injection_rejected_before_spawning_hr() {
    let tmp = TestTempDir::new("hr-pr08");
    let repo = init_test_repo(tmp.path());
    fs::create_dir_all(repo.join(".hyperrepo")).unwrap();
    let repo_str = repo.to_str().unwrap();

    let invoked_marker = tmp.path().join("hr-was-invoked");
    let spy_hr = tmp.path().join("spy-hr");
    write_executable_script(
        &spy_hr,
        &format!(
            "#!/usr/bin/env bash\ntouch \"{}\"\nexit 99\n",
            invoked_marker.display()
        ),
    );

    let backend = HyperrepoBackend::new().with_hr_bin(&spy_hr);

    // Malicious worker names MUST fail closed before `hr` is ever spawned.
    for bad_name in [
        "--force",
        "-x",
        "../escape",
        "a/b",
        "Upper",
        "has space",
        "",
    ] {
        assert!(
            backend
                .create_worktree(
                    repo_str,
                    bad_name,
                    Some("HEAD"),
                    None,
                    WorkspaceMode::Worktree
                )
                .await
                .is_err(),
            "create_worktree must reject worker name '{bad_name}'"
        );
        let bad_handle = epsilon_core::WorkspaceHandle {
            name: bad_name.to_owned(),
            path: repo_str.to_owned(),
            branch: None,
            mode: WorkspaceMode::Worktree,
            backend: "hyperrepo".to_owned(),
        };
        assert!(backend.dirty_status(&bad_handle).await.is_err());
        assert!(backend.teardown_worktree(&bad_handle, false).await.is_err());
        assert!(
            backend
                .salvage_to(&bad_handle, &tmp.path().join("salvage-bad"))
                .await
                .is_err()
        );
    }

    // Malicious base refs & branch names MUST fail closed before `hr` is ever spawned.
    for bad_ref in [
        "--force",
        "-b",
        "HEAD@{0}",
        "a..b",
        "refs/heads/bad.lock",
        "$(whoami)",
        "has space",
        "",
    ] {
        assert!(
            backend
                .create_worktree(
                    repo_str,
                    "good-worker",
                    Some(bad_ref),
                    None,
                    WorkspaceMode::Worktree
                )
                .await
                .is_err(),
            "create_worktree must reject base_ref '{bad_ref}'"
        );
        assert!(
            backend
                .create_worktree(
                    repo_str,
                    "good-worker",
                    Some("HEAD"),
                    Some(bad_ref),
                    WorkspaceMode::Worktree
                )
                .await
                .is_err(),
            "create_worktree must reject branch '{bad_ref}'"
        );
    }

    assert!(
        !invoked_marker.exists(),
        "PR-08 violation: hr binary was spawned despite invalid worker name or ref!"
    );
}

#[tokio::test]
async fn hyperrepo_optional_live_hr_probe_is_deterministic_offline() {
    let tmp = TestTempDir::new("hr-live-optional");
    let repo = init_test_repo(tmp.path());
    let repo_str = repo.to_str().unwrap();

    // Default helper factory functions in lib.rs work cleanly offline.
    let composite = create_workspace_backend();
    let selected = detect_available_backend(repo_str)
        .await
        .expect("at least git-worktree backend is available");
    assert!(
        selected == "git-worktree" || selected == "hyperrepo",
        "unexpected backend '{selected}'"
    );
    assert_eq!(composite.name(), "composite");

    // Optional live `hr` check: cleanly no-op when `hr` is absent from PATH (`[D8]`).
    let hr_bin = std::env::var_os("EPSILON_LIVE_HR_BIN")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("hr"));
    let live_backend = HyperrepoBackend::new().with_hr_bin(&hr_bin);

    // If `hr` is not installed or hyperrepod is not running in this test sandbox,
    // `probe_health` returns an error and `is_available` returns `false` cleanly.
    match live_backend.probe_health(&repo).await {
        Ok(health) => {
            assert!(health.hello.api_version >= 1);
            assert!(health.doctor.is_some());
        }
        Err(_) => {
            assert!(!live_backend.is_available(&repo).await);
        }
    }
}

#[tokio::test]
async fn pr09_depth1_director_merging_depth2_child_removes_cleanly_without_force_and_fails_closed_otherwise()
 {
    let tmp = TestTempDir::new("pr09-parent-branch");
    let repo = init_test_repo(tmp.path());

    let git_backend = GitWorktreeBackend::new()
        .with_worktree_root(WorktreeRoot::Directory(tmp.path().join("wt")));
    let composite = CompositeWorkspaceBackend::with_backends(
        HyperrepoBackend::new().with_hr_bin(tmp.path().join("missing-hr-bin")),
        git_backend.clone(),
    );

    // Depth-1 Director worktree (`epsilon/ui-director`) and depth-2 child worktree (`epsilon/ui-maker`).
    let director = composite
        .create(
            repo.to_str().unwrap(),
            "ui-director",
            WorkspaceMode::Worktree,
        )
        .await
        .expect("create director worktree");
    let child = composite
        .create(repo.to_str().unwrap(), "ui-maker", WorkspaceMode::Worktree)
        .await
        .expect("create child worktree");

    let director_path = Path::new(&director.path);
    let child_path = Path::new(&child.path);
    let parent_refs = vec![director.branch.clone().expect("director branch")];

    // Depth-2 child commits work not yet in `main` OR `epsilon/ui-director`.
    fs::write(
        child_path.join("depth2.rs"),
        "pub fn widget() -> u32 { 42 }\n",
    )
    .unwrap();
    run_git(child_path, &["add", "depth2.rs"]);
    run_git(child_path, &["commit", "-m", "depth-2 specialist commit"]);

    // 1. Before merging into director: fails closed even with parent_refs.
    let before_merge = composite
        .is_dirty_with_merged_refs(&child, &parent_refs)
        .await
        .expect("dirty check before merge");
    assert!(before_merge.is_dirty);
    assert_eq!(before_merge.unmerged_commits, 1);
    let err_before = composite
        .remove_with_merged_refs(&child, false, &parent_refs)
        .await
        .expect_err("unmerged child must fail closed");
    assert!(matches!(err_before, CoreError::DirtyWorkspace { .. }));

    // Passing child's own branch must never self-waive unmerged commits.
    let own_ref = vec![child.branch.clone().expect("child branch")];
    let own_status = composite
        .is_dirty_with_merged_refs(&child, &own_ref)
        .await
        .expect("own branch check");
    assert!(own_status.is_dirty);
    assert_eq!(own_status.unmerged_commits, 1);

    // Passing literal "HEAD" in extra_merged_refs must fail closed (`Err`).
    assert!(
        composite
            .is_dirty_with_merged_refs(&child, &["HEAD".to_owned()])
            .await
            .is_err(),
        "literal HEAD in extra_merged_refs must be rejected"
    );

    // 2. Depth-1 Director merges child branch into `epsilon/ui-director` (NOT `main`!).
    run_git(
        director_path,
        &[
            "merge",
            "--no-ff",
            "-m",
            "merge ui-maker into ui-director",
            child.branch.as_deref().unwrap(),
        ],
    );

    // Without parent_refs, main-only check STILL reports 1 unmerged commit.
    let main_only = composite.is_dirty(&child).await.expect("main-only check");
    assert!(main_only.is_dirty);
    assert_eq!(main_only.unmerged_commits, 1);

    // 3. Even when commits are merged into parent branch, any uncommitted/untracked file MUST
    //    still fail closed (`PR-09`).
    let dirty_file = child_path.join("untracked.tmp");
    fs::write(&dirty_file, "unsaved draft\n").unwrap();
    let dirty_with_file = composite
        .is_dirty_with_merged_refs(&child, &parent_refs)
        .await
        .expect("dirty file check");
    assert!(dirty_with_file.is_dirty);
    assert_eq!(dirty_with_file.unmerged_commits, 0);
    assert_eq!(dirty_with_file.uncommitted_files, vec!["untracked.tmp"]);
    let err_file = composite
        .remove_with_merged_refs(&child, false, &parent_refs)
        .await
        .expect_err("untracked file must fail closed even after parent merge");
    assert!(matches!(err_file, CoreError::DirtyWorkspace { .. }));
    fs::remove_file(&dirty_file).unwrap();

    // 4. Clean child merged into parent Director branch reports clean and removes WITHOUT --force.
    let clean_status = composite
        .is_dirty_with_merged_refs(&child, &parent_refs)
        .await
        .expect("clean check after parent merge");
    assert!(!clean_status.is_dirty);
    assert_eq!(clean_status.unmerged_commits, 0);
    assert!(clean_status.uncommitted_files.is_empty());

    composite
        .remove_with_merged_refs(&child, false, &parent_refs)
        .await
        .expect("merged depth-2 child worktree must remove cleanly without --force");
    assert!(
        !child_path.exists(),
        "child worktree directory must be removed"
    );

    // Verify the merged `epsilon/ui-maker` branch was also cleaned up (no stale branch leak).
    let branches = run_git(&repo, &["branch", "--list", "epsilon/ui-maker"]);
    assert!(
        branches.trim().is_empty(),
        "merged child branch should be deleted cleanly, got: {branches}"
    );

    // Cleanup director worktree.
    composite.remove(&director, true).await.unwrap();
}

#[tokio::test]
async fn ws01_salvage_preserves_staged_index_edit_when_worktree_restored_to_head() {
    let tmp = TestTempDir::new("ws01-salvage-mm-head");
    let repo = init_test_repo(tmp.path());
    let wt_root = tmp.path().join("worktrees");
    let salvage_dest = tmp.path().join("salvage-mm");

    let backend = GitWorktreeBackend::new().with_worktree_root(WorktreeRoot::Directory(wt_root));
    let handle = backend
        .create(
            repo.to_str().unwrap(),
            "ws01-mm-worker",
            WorkspaceMode::Worktree,
        )
        .await
        .expect("create worktree");
    let wt_path = Path::new(&handle.path);

    let head_bytes = fs::read_to_string(wt_path.join("README.md")).unwrap();
    let staged_bytes = "# Test Repo\nprecious staged-only edit\n";
    fs::write(wt_path.join("README.md"), staged_bytes).unwrap();
    run_git(wt_path, &["add", "README.md"]);
    // Restore ONLY the working copy to HEAD bytes -> `git status --porcelain` shows `MM`.
    fs::write(wt_path.join("README.md"), &head_bytes).unwrap();

    let porcelain = run_git(wt_path, &["status", "--porcelain"]);
    assert!(
        porcelain.contains("MM README.md"),
        "expected MM status, got: {porcelain:?}"
    );
    assert_eq!(
        run_git(wt_path, &["show", ":README.md"]),
        staged_bytes.trim()
    );

    let report = backend
        .salvage_to(&handle, &salvage_dest)
        .await
        .expect("salvage MM worktree");

    // `patch_path` MUST point to `staged.patch` when working tree == HEAD.
    let patch_path = PathBuf::from(
        report
            .patch_path
            .as_deref()
            .expect("staged-only MM edit must produce staged.patch in patch_path"),
    );
    assert_eq!(
        patch_path.file_name().and_then(|s| s.to_str()),
        Some("staged.patch")
    );
    let patch_text = fs::read_to_string(&patch_path).unwrap();
    assert!(
        patch_text.contains("precious staged-only edit"),
        "staged.patch must contain the staged edit: {patch_text}"
    );
    assert_eq!(
        fs::read_to_string(salvage_dest.join("staged/README.md")).unwrap(),
        staged_bytes
    );
    assert_eq!(
        fs::read_to_string(salvage_dest.join("files/README.md")).unwrap(),
        head_bytes
    );

    // Verify `staged.patch` applies cleanly onto a fresh checkout at HEAD to recover exact bytes.
    let verify_handle = backend
        .create(
            repo.to_str().unwrap(),
            "ws01-verify-apply",
            WorkspaceMode::Worktree,
        )
        .await
        .expect("create verify worktree");
    run_git(
        Path::new(&verify_handle.path),
        &["apply", patch_path.to_str().unwrap()],
    );
    assert_eq!(
        fs::read_to_string(Path::new(&verify_handle.path).join("README.md")).unwrap(),
        staged_bytes
    );

    backend.remove(&handle, true).await.unwrap();
    backend.remove(&verify_handle, true).await.unwrap();
}

#[tokio::test]
async fn ws01_salvage_preserves_both_distinct_staged_and_unstaged_edits() {
    let tmp = TestTempDir::new("ws01-salvage-both");
    let repo = init_test_repo(tmp.path());
    let wt_root = tmp.path().join("worktrees");
    let salvage_dest = tmp.path().join("salvage-both");

    let backend = GitWorktreeBackend::new().with_worktree_root(WorktreeRoot::Directory(wt_root));
    let handle = backend
        .create(
            repo.to_str().unwrap(),
            "ws01-both-worker",
            WorkspaceMode::Worktree,
        )
        .await
        .expect("create worktree");
    let wt_path = Path::new(&handle.path);

    let staged_bytes = "# Test Repo\nversion-staged-in-index\n";
    let unstaged_bytes = "# Test Repo\nversion-unstaged-on-disk\n";
    fs::write(wt_path.join("README.md"), staged_bytes).unwrap();
    run_git(wt_path, &["add", "README.md"]);
    fs::write(wt_path.join("README.md"), unstaged_bytes).unwrap();

    let report = backend
        .salvage_to(&handle, &salvage_dest)
        .await
        .expect("salvage worktree with distinct staged and unstaged edits");

    let changes_patch = PathBuf::from(
        report
            .patch_path
            .as_deref()
            .expect("changes.patch should be reported in patch_path"),
    );
    assert_eq!(
        changes_patch.file_name().and_then(|s| s.to_str()),
        Some("changes.patch")
    );
    assert!(
        fs::read_to_string(&changes_patch)
            .unwrap()
            .contains("version-unstaged-on-disk")
    );
    let staged_patch = salvage_dest.join("staged.patch");
    assert!(staged_patch.is_file(), "staged.patch must also be written");
    assert!(
        fs::read_to_string(&staged_patch)
            .unwrap()
            .contains("version-staged-in-index")
    );
    assert_eq!(
        fs::read_to_string(salvage_dest.join("files/README.md")).unwrap(),
        unstaged_bytes
    );
    assert_eq!(
        fs::read_to_string(salvage_dest.join("staged/README.md")).unwrap(),
        staged_bytes
    );
    assert!(report.notes.contains("staged.patch"));

    backend.remove(&handle, true).await.unwrap();
}

#[tokio::test]
async fn ws01_fork_preserves_staged_index_and_worktree_mm_state() {
    let tmp = TestTempDir::new("ws01-fork-mm");
    let repo = init_test_repo(tmp.path());
    let wt_root = tmp.path().join("worktrees");

    let backend = GitWorktreeBackend::new().with_worktree_root(WorktreeRoot::Directory(wt_root));
    let source = backend
        .create(
            repo.to_str().unwrap(),
            "ws01-fork-src",
            WorkspaceMode::Worktree,
        )
        .await
        .expect("create source worktree");
    let src_path = Path::new(&source.path);

    let head_bytes = fs::read_to_string(src_path.join("README.md")).unwrap();
    let staged_bytes = "# Test Repo\nforked staged-only index bytes\n";
    fs::write(src_path.join("README.md"), staged_bytes).unwrap();
    run_git(src_path, &["add", "README.md"]);
    fs::write(src_path.join("README.md"), &head_bytes).unwrap();

    // Also stage a brand-new file then delete it from the working tree (`AD`).
    let ad_bytes = "staged-new-then-deleted\n";
    fs::write(src_path.join("staged_deleted.txt"), ad_bytes).unwrap();
    run_git(src_path, &["add", "staged_deleted.txt"]);
    fs::remove_file(src_path.join("staged_deleted.txt")).unwrap();

    let forked = backend
        .fork(&source, "ws01-fork-dst")
        .await
        .expect("fork MM+AD worktree");
    let dst_path = Path::new(&forked.path);

    // Forked worktree MUST preserve BOTH the staged index bytes AND the working-copy bytes.
    let show_readme = Command::new("git")
        .arg("-C")
        .arg(dst_path)
        .args(["show", ":README.md"])
        .output()
        .expect("git show :README.md");
    assert!(show_readme.status.success());
    assert_eq!(show_readme.stdout, staged_bytes.as_bytes());
    assert_eq!(
        fs::read_to_string(dst_path.join("README.md")).unwrap(),
        head_bytes
    );
    let show_ad = Command::new("git")
        .arg("-C")
        .arg(dst_path)
        .args(["show", ":staged_deleted.txt"])
        .output()
        .expect("git show :staged_deleted.txt");
    assert!(show_ad.status.success());
    assert_eq!(show_ad.stdout, ad_bytes.as_bytes());
    assert!(!dst_path.join("staged_deleted.txt").exists());
    let dst_porcelain = run_git(dst_path, &["status", "--porcelain"]);
    assert!(
        dst_porcelain.contains("MM README.md"),
        "forked worktree should keep MM status, got: {dst_porcelain:?}"
    );
    assert!(
        dst_porcelain.contains("AD staged_deleted.txt"),
        "forked worktree should keep AD status, got: {dst_porcelain:?}"
    );

    backend.remove(&forked, true).await.unwrap();
    backend.remove(&source, true).await.unwrap();
}
