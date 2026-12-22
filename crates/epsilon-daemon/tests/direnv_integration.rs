//! Comprehensive integration tests for first-class, fail-closed `direnv` integration and
//! `--iroh-port` daemon config validation (`PR-08`).
//!
//! Covers all required cases deterministically using isolated `XDG_DATA_HOME` / `DIRENV_CONFIG`
//! temp dirs and fake `direnv` executables (plus real `direnv` + `git worktree` verification
//! whenever `direnv` and `git` are installed on `PATH`).

#![cfg(unix)]

use std::collections::BTreeMap;
use std::os::unix::fs::{PermissionsExt, symlink};
use std::path::{Path, PathBuf};
use std::process::Command as StdCommand;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use async_trait::async_trait;
use epsilon_core::{
    BashOutputEvent, BashRunRequest, BashRunResult, Clock, CoreError, CoreResult, ModelClient,
    ModelEventStream, ModelRequest, ModelStreamEvent, ProcessRunner,
};
use epsilon_daemon::{
    DaemonConfig, DaemonState, DirenvConfig, DirenvResolution, OsDirenvResolver, OsProcessRunner,
    SystemClock, SystemRng, detect_verified_linked_worktree, is_direnv_on_path,
};
use epsilon_proto::{
    CoreTool, DirenvMode, ProjectSlug, RpcId, RpcRequest, SessionId, TaskId, TaskInfo, ToolCall,
};
use futures::channel::mpsc::UnboundedSender;
use futures::stream;
use serde_json::{Value, json};
use tempfile::TempDir;

struct FrozenClock(AtomicU64);

impl FrozenClock {
    fn new(start_ms: u64) -> Self {
        Self(AtomicU64::new(start_ms))
    }

    fn advance(&self, delta_ms: u64) {
        self.0.fetch_add(delta_ms, Ordering::SeqCst);
    }
}

impl Clock for FrozenClock {
    fn now_ms(&self) -> u64 {
        self.0.load(Ordering::SeqCst)
    }
}

fn write_executable_script(dir: &Path, name: &str, body: &str) -> PathBuf {
    let path = dir.join(name);
    std::fs::write(&path, body).expect("write script");
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).expect("chmod 755");
    path
}

fn bash_req(
    session: &str,
    call: &str,
    cwd: &Path,
    cmd: &str,
    mode: Option<DirenvMode>,
) -> BashRunRequest {
    BashRunRequest {
        session_id: SessionId::from(session),
        call_id: call.to_owned(),
        command: cmd.to_owned(),
        cwd: cwd.to_string_lossy().into_owned(),
        env: BTreeMap::new(),
        wait_ms: Some(15_000),
        background: false,
        direnv_mode: mode,
        stdin_open: None,
    }
}

fn make_runner(
    logs_dir: &Path,
    clock: Arc<dyn Clock>,
    config: DirenvConfig,
    default_mode: DirenvMode,
    exe_dir: Option<PathBuf>,
) -> OsProcessRunner {
    let resolver = Arc::new(OsDirenvResolver::new(config, Arc::clone(&clock)));
    OsProcessRunner::new(logs_dir, clock, Arc::new(SystemRng))
        .with_exe_dir(exe_dir)
        .with_direnv_mode(default_mode)
        .with_direnv_resolver(resolver)
}

/// Write a deterministic fake `direnv` script driven by files inside `state_dir` / `XDG_DATA_HOME`.
///
/// Behavior:
/// - Tracks every invocation in `<state_dir>/invocations.log` (`<args> @ <pwd>`).
/// - Fails loudly (exit 99) if `allow` is ever called (proving epsilon NEVER auto-allows!).
/// - For `status --json`: checks `<pwd>/.envrc` (or ancestor inside `<state_dir>/root`):
///   - Looks up state file in `$XDG_DATA_HOME/direnv/deny/<hash>` -> allowed=2
///   - Else `$XDG_DATA_HOME/direnv/allow/<hash>` -> allowed=0
///   - Else -> allowed=1
/// - For `export json`: appends to `<state_dir>/export_count.log` and executes behavior controlled
///   by `<state_dir>/export_behavior` (`ok` | `fail` | `corrupt` | `sleep` | `slow_ok`).
fn install_fake_direnv(tmp: &Path) -> (PathBuf, PathBuf, PathBuf, PathBuf) {
    let bin_dir = tmp.join("fake-bin");
    let state_dir = tmp.join("fake-state");
    let xdg_data = tmp.join("xdg-data");
    let cfg_dir = tmp.join("direnv-cfg");
    std::fs::create_dir_all(&bin_dir).expect("mkdir fake-bin");
    std::fs::create_dir_all(&state_dir).expect("mkdir fake-state");
    std::fs::create_dir_all(xdg_data.join("direnv/allow")).expect("mkdir allow");
    std::fs::create_dir_all(xdg_data.join("direnv/deny")).expect("mkdir deny");
    std::fs::create_dir_all(&cfg_dir).expect("mkdir cfg");

    let script = format!(
        r#"#!/usr/bin/env bash
set -euo pipefail
STATE_DIR="{state_dir}"
echo "$* @ $(pwd)" >> "$STATE_DIR/invocations.log"

if [[ "${{1:-}}" == "allow" ]]; then
  echo "FORBIDDEN: epsilon must never call direnv allow" >&2
  exit 99
fi

find_rc() {{
  local d="$(pwd)"
  while true; do
    if [[ -e "$d/.envrc" ]]; then
      echo "$d/.envrc"
      return 0
    fi
    if [[ "$d" == "{tmp_root}" || "$d" == "/" ]]; then
      return 1
    fi
    d="$(dirname "$d")"
  done
}}

rc_key() {{
  printf '%s' "$1" | tr '/ ' '__'
}}

if [[ "${{1:-}}" == "status" && "${{2:-}}" == "--json" ]]; then
  if rc="$(find_rc)"; then
    key="$(rc_key "$rc")"
    if [[ -f "$XDG_DATA_HOME/direnv/deny/$key" ]]; then
      allowed=2
    elif [[ -f "$XDG_DATA_HOME/direnv/allow/$key" ]]; then
      allowed=0
    else
      allowed=1
    fi
    printf '{{"state":{{"foundRC":{{"path":"%s","allowed":%d}},"loadedRC":null}}}}\n' "$rc" "$allowed"
  else
    printf '{{"state":{{"foundRC":null,"loadedRC":null}}}}\n'
  fi
  exit 0
fi

if [[ "${{1:-}}" == "export" && "${{2:-}}" == "json" ]]; then
  # Verify EPSILON_* was stripped from direnv subprocess environment.
  if [[ -n "${{EPSILON_SOCK:-}}" || -n "${{EPSILON_AGENT:-}}" ]]; then
    echo "LEAKED EPSILON_* into direnv subprocess" >&2
    exit 98
  fi
  echo "$(pwd)" >> "$STATE_DIR/export_count.log"
  behavior="ok"
  if [[ -f "$STATE_DIR/export_behavior" ]]; then
    behavior="$(cat "$STATE_DIR/export_behavior")"
  fi
  case "$behavior" in
    ok)
      rc="$(find_rc)"
      val="$(cat "$rc")"
      printf '{{"FROM_DIRENV":"%s","EVAL_DIR":"%s","EPSILON_SOCK":"hijacked","EPSILON_AGENT":"hijacked","EPSILON_SESSION":"hijacked","EPSILON_SWARM":"hijacked","UNSET_TARGET":null,"PATH":"/direnv/custom/bin:%s","DIRENV_DIR":"-%s","DIRENV_FILE":"%s","DIRENV_DIFF":"diff1","DIRENV_WATCHES":"watch1","DIRENV_ACTIVE":"1"}}\n' \
        "$val" "$(pwd)" "$PATH" "$(pwd)" "$rc"
      exit 0
      ;;
    slow_ok)
      sleep 0.25
      rc="$(find_rc)"
      val="$(cat "$rc")"
      printf '{{"FROM_DIRENV":"%s","DIRENV_DIR":"-%s","DIRENV_FILE":"%s","DIRENV_DIFF":"diff1","DIRENV_WATCHES":"watch1"}}\n' \
        "$val" "$(pwd)" "$rc"
      exit 0
      ;;
    fail)
      printf '\033[31mboom: .envrc syntax error\033[0m\n' >&2
      printf '{{"PARTIAL_VAR":"must_not_leak"}}\n'
      exit 1
      ;;
    corrupt)
      printf '{{not valid json\n'
      exit 0
      ;;
    sleep)
      # Spawn a grandchild sleep in the same process group to prove killpg reaps both.
      sleep 30 &
      echo $! > "$STATE_DIR/grandchild.pid"
      wait
      exit 0
      ;;
    hold_stdout)
      # Parent exits 0 immediately while a grandchild inherits stdout and holds the pipe open.
      sleep 30 &
      echo $! > "$STATE_DIR/hold_stdout_gc.pid"
      exit 0
      ;;
    slow_cancel)
      # Signal that direnv export has started, then wait before returning valid JSON.
      echo "started" > "$STATE_DIR/slow_cancel.started"
      sleep 5
      rc="$(find_rc)"
      val="$(cat "$rc")"
      printf '{{"FROM_DIRENV":"%s","DIRENV_DIR":"-%s","DIRENV_FILE":"%s","DIRENV_DIFF":"diff1","DIRENV_WATCHES":"watch1"}}\n' \
        "$val" "$(pwd)" "$rc"
      exit 0
      ;;
    *)
      echo "unknown behavior: $behavior" >&2
      exit 2
      ;;
  esac
fi

echo "unexpected args: $*" >&2
exit 2
"#,
        state_dir = state_dir.display(),
        tmp_root = tmp.display(),
    );

    let bin = write_executable_script(&bin_dir, "direnv", &script);
    (bin, state_dir, xdg_data, cfg_dir)
}

fn fake_allow(xdg_data: &Path, rc_path: &Path) {
    let canon = std::fs::canonicalize(rc_path).unwrap_or_else(|_| rc_path.to_path_buf());
    let key = canon.to_string_lossy().replace(['/', ' '], "_");
    let _ = std::fs::remove_file(xdg_data.join("direnv/deny").join(&key));
    std::fs::write(xdg_data.join("direnv/allow").join(&key), b"allowed").expect("write allow");
}

fn fake_block(xdg_data: &Path, rc_path: &Path) {
    let canon = std::fs::canonicalize(rc_path).unwrap_or_else(|_| rc_path.to_path_buf());
    let key = canon.to_string_lossy().replace(['/', ' '], "_");
    let _ = std::fs::remove_file(xdg_data.join("direnv/allow").join(&key));
    std::fs::write(xdg_data.join("direnv/deny").join(&key), b"blocked").expect("write deny");
}

/// Case 1: Untrusted `.envrc` is NEVER auto-allowed (`auto` skips + notice; `on` fails closed).
#[tokio::test]
async fn case1_untrusted_envrc_never_auto_allowed() {
    let tmp = TempDir::new().expect("tempdir");
    let (fake_bin, state_dir, xdg_data, cfg_dir) = install_fake_direnv(tmp.path());
    let repo = tmp.path().join("repo");
    std::fs::create_dir_all(&repo).expect("mkdir repo");
    std::fs::write(repo.join(".envrc"), "secret_untrusted").expect("write .envrc");

    let clock: Arc<dyn Clock> = Arc::new(FrozenClock::new(10_000));
    let runner = make_runner(
        &tmp.path().join("logs"),
        clock,
        DirenvConfig::default()
            .with_direnv_bin(&fake_bin)
            .with_xdg_data_home(&xdg_data)
            .with_direnv_config_dir(&cfg_dir),
        DirenvMode::Auto,
        None,
    );

    // `auto`: runs bash with clean env, emits actionable notice naming `.envrc` and `direnv allow`.
    let res = runner
        .run_bash(
            bash_req(
                "s1",
                "c1",
                &repo,
                "printf 'val=%s' \"${FROM_DIRENV:-unset}\"",
                Some(DirenvMode::Auto),
            ),
            None,
        )
        .await
        .expect("auto mode must not fail on untrusted .envrc");
    assert_eq!(res.exit_code, Some(0));
    assert_eq!(res.tail_output, "val=unset");
    let notice = res
        .direnv_notice
        .expect("expected notice for untrusted .envrc");
    assert!(notice.contains(".envrc"), "notice={notice}");
    assert!(notice.contains("direnv allow"), "notice={notice}");

    // `on`: fails closed without running bash or direnv export.
    let err = runner
        .run_bash(
            bash_req(
                "s1",
                "c2",
                &repo,
                "echo should_not_run",
                Some(DirenvMode::On),
            ),
            None,
        )
        .await
        .expect_err("on mode must fail closed on untrusted .envrc");
    assert!(
        matches!(err, CoreError::Process(ref m) if m.contains(".envrc") && m.contains("direnv allow")),
        "err={err}"
    );

    // Verify `direnv export json` and `direnv allow` were NEVER executed.
    assert!(
        !state_dir.join("export_count.log").exists(),
        "export must never execute for untrusted .envrc"
    );
    let inv = std::fs::read_to_string(state_dir.join("invocations.log")).expect("invocations");
    assert!(
        !inv.contains("allow"),
        "direnv allow must never be called: {inv}"
    );
}

/// Case 2: Allowed `.envrc` loads vars, applies `null` unsets, strips `DIRENV_*`,
/// preserves `EPSILON_*`, and keeps `exe_dir` first on `PATH`.
#[tokio::test]
async fn case2_allowed_envrc_merges_env_strips_direnv_preserves_epsilon_and_exe_dir_first() {
    let tmp = TempDir::new().expect("tempdir");
    let (fake_bin, _state_dir, xdg_data, cfg_dir) = install_fake_direnv(tmp.path());
    let repo = tmp.path().join("repo");
    let exe_dir = tmp.path().join("epsilon-bin");
    std::fs::create_dir_all(&repo).expect("mkdir repo");
    std::fs::create_dir_all(&exe_dir).expect("mkdir exe_dir");
    let rc_path = repo.join(".envrc");
    std::fs::write(&rc_path, "allowed_payload_42").expect("write .envrc");
    fake_allow(&xdg_data, &rc_path);

    let clock: Arc<dyn Clock> = Arc::new(FrozenClock::new(20_000));
    let runner = make_runner(
        &tmp.path().join("logs"),
        clock,
        DirenvConfig::default()
            .with_direnv_bin(&fake_bin)
            .with_xdg_data_home(&xdg_data)
            .with_direnv_config_dir(&cfg_dir),
        DirenvMode::Auto,
        Some(exe_dir.clone()),
    );

    let mut req = bash_req(
        "s2",
        "c1",
        &repo,
        "printf 'FROM=%s|SOCK=%s|AGENT=%s|SESS=%s|SWARM=%s|UNSET=%s|DIRENV_DIR=%s|DIRENV_ACTIVE=%s|PATH0=%s|PATH_HAS=%s' \
         \"${FROM_DIRENV:-}\" \"${EPSILON_SOCK:-}\" \"${EPSILON_AGENT:-}\" \"${EPSILON_SESSION:-}\" \
         \"${EPSILON_SWARM:-}\" \"${UNSET_TARGET:-__UNSET__}\" \"${DIRENV_DIR:-__STRIPPED__}\" \
         \"${DIRENV_ACTIVE:-__STRIPPED__}\" \"${PATH%%:*}\" \"$(echo \"$PATH\" | grep -o '/direnv/custom/bin' || true)\"",
        Some(DirenvMode::Auto),
    );
    req.env
        .insert("EPSILON_SOCK".to_owned(), "/real/daemon.sock".to_owned());
    req.env
        .insert("EPSILON_AGENT".to_owned(), "maker-1".to_owned());
    req.env
        .insert("EPSILON_SESSION".to_owned(), "sess-real".to_owned());
    req.env
        .insert("EPSILON_SWARM".to_owned(), "swarm-real".to_owned());

    let res = runner.run_bash(req, None).await.expect("allowed run_bash");
    assert_eq!(res.exit_code, Some(0));
    assert_eq!(res.direnv_notice, None);

    let out = res.tail_output;
    assert!(out.contains("FROM=allowed_payload_42|"), "out={out}");
    assert!(
        out.contains("SOCK=/real/daemon.sock|"),
        "EPSILON_SOCK clobbered: {out}"
    );
    assert!(
        out.contains("AGENT=maker-1|"),
        "EPSILON_AGENT clobbered: {out}"
    );
    assert!(
        out.contains("SESS=sess-real|"),
        "EPSILON_SESSION clobbered: {out}"
    );
    assert!(
        out.contains("SWARM=swarm-real|"),
        "EPSILON_SWARM clobbered: {out}"
    );
    assert!(out.contains("UNSET=__UNSET__|"), "null unset failed: {out}");
    assert!(
        out.contains("DIRENV_DIR=__STRIPPED__|"),
        "DIRENV_DIR leaked: {out}"
    );
    assert!(
        out.contains("DIRENV_ACTIVE=__STRIPPED__|"),
        "DIRENV_ACTIVE leaked: {out}"
    );
    assert!(
        out.contains(&format!("PATH0={}|", exe_dir.display())),
        "exe_dir must be first on PATH: {out}"
    );
    assert!(
        out.contains("PATH_HAS=/direnv/custom/bin"),
        "direnv PATH entry missing: {out}"
    );
}

/// Case 3: `direnv block` invalidates the warm cache immediately with 0 ms clock advance.
#[tokio::test]
async fn case3_direnv_block_invalidates_cache_with_zero_ms_lag() {
    let tmp = TempDir::new().expect("tempdir");
    let (fake_bin, state_dir, xdg_data, cfg_dir) = install_fake_direnv(tmp.path());
    let repo = tmp.path().join("repo");
    std::fs::create_dir_all(&repo).expect("mkdir repo");
    let rc_path = repo.join(".envrc");
    std::fs::write(&rc_path, "v1_allowed").expect("write .envrc");
    fake_allow(&xdg_data, &rc_path);

    let frozen_clock = Arc::new(FrozenClock::new(50_000));
    let runner = make_runner(
        &tmp.path().join("logs"),
        frozen_clock.clone(),
        DirenvConfig::default()
            .with_direnv_bin(&fake_bin)
            .with_xdg_data_home(&xdg_data)
            .with_direnv_config_dir(&cfg_dir)
            .with_soft_ttl_ms(60_000),
        DirenvMode::Auto,
        None,
    );

    // Cold call populates cache (1 export).
    let r1 = runner
        .run_bash(
            bash_req("s3", "c1", &repo, "printf '%s' \"$FROM_DIRENV\"", None),
            None,
        )
        .await
        .expect("cold run");
    assert_eq!(r1.tail_output, "v1_allowed");

    // Hot hit at exact same timestamp: ZERO extra subprocesses!
    let inv_before = std::fs::read_to_string(state_dir.join("invocations.log")).unwrap();
    let r2 = runner
        .run_bash(
            bash_req("s3", "c2", &repo, "printf '%s' \"$FROM_DIRENV\"", None),
            None,
        )
        .await
        .expect("hot run");
    assert_eq!(r2.tail_output, "v1_allowed");
    let inv_after = std::fs::read_to_string(state_dir.join("invocations.log")).unwrap();
    assert_eq!(inv_before, inv_after, "hot hit must run zero subprocesses");

    // Block `.envrc` with ZERO clock advance (0 ms lag).
    fake_block(&xdg_data, &rc_path);

    let r3 = runner
        .run_bash(
            bash_req(
                "s3",
                "c3",
                &repo,
                "printf '%s' \"${FROM_DIRENV:-blocked_unset}\"",
                Some(DirenvMode::Auto),
            ),
            None,
        )
        .await
        .expect("auto after block");
    assert_eq!(r3.tail_output, "blocked_unset");
    assert!(
        r3.direnv_notice
            .as_deref()
            .is_some_and(|n| n.contains("blocked")),
        "expected blocked notice, got {:?}",
        r3.direnv_notice
    );

    let err = runner
        .run_bash(
            bash_req("s3", "c4", &repo, "echo nope", Some(DirenvMode::On)),
            None,
        )
        .await
        .expect_err("on after block must fail closed immediately");
    assert!(err.to_string().contains("blocked"), "err={err}");
}

/// Helper to build a pure-FS linked git worktree layout matching `git worktree add`.
fn setup_pure_fs_worktree(main_root: &Path, wt_root: &Path, name: &str) {
    let common_git = main_root.join(".git");
    let wt_git_dir = common_git.join("worktrees").join(name);
    std::fs::create_dir_all(&wt_git_dir).expect("mkdir wt gitdir");
    std::fs::create_dir_all(wt_root).expect("mkdir wt_root");
    let canon_wt = std::fs::canonicalize(wt_root).expect("canon wt");
    let canon_wt_git = std::fs::canonicalize(&wt_git_dir).expect("canon wt git");
    std::fs::write(
        wt_root.join(".git"),
        format!("gitdir: {}\n", canon_wt_git.display()),
    )
    .expect("write wt .git");
    std::fs::write(wt_git_dir.join("commondir"), "../..\n").expect("write commondir");
    std::fs::write(
        wt_git_dir.join("gitdir"),
        format!("{}/.git\n", canon_wt.display()),
    )
    .expect("write back gitdir");
}

/// Case 4: Linked git worktree with identical or gitignored `.envrc` inherits allowed main repo
/// env & shares cache; modified `.envrc` fails closed; spoofed `.git` file is rejected fail-closed!
#[tokio::test]
async fn case4_linked_worktree_inheritance_divergence_and_anti_spoofing() {
    let tmp = TempDir::new().expect("tempdir");
    let (fake_bin, state_dir, xdg_data, cfg_dir) = install_fake_direnv(tmp.path());

    let main_repo = tmp.path().join("main-repo");
    std::fs::create_dir_all(&main_repo).expect("mkdir main_repo");
    let main_rc = main_repo.join(".envrc");
    std::fs::write(&main_rc, "main_trusted_env").expect("write main .envrc");
    fake_allow(&xdg_data, &main_rc);

    let wt_identical = tmp.path().join("wt-identical");
    setup_pure_fs_worktree(&main_repo, &wt_identical, "wt-identical");
    std::fs::write(wt_identical.join(".envrc"), "main_trusted_env")
        .expect("write identical .envrc");

    let wt_gitignored = tmp.path().join("wt-gitignored");
    setup_pure_fs_worktree(&main_repo, &wt_gitignored, "wt-gitignored");
    // Intentionally NO `.envrc` inside `wt_gitignored`.

    let wt_diverged = tmp.path().join("wt-diverged");
    setup_pure_fs_worktree(&main_repo, &wt_diverged, "wt-diverged");
    std::fs::write(wt_diverged.join(".envrc"), "EVIL_MODIFIED_ENVRC")
        .expect("write diverged .envrc");

    // Spoof 1: `.git` points directly at another valid worktree's gitdir (bidirectional mismatch).
    let spoof_direct = tmp.path().join("spoof-direct");
    std::fs::create_dir_all(&spoof_direct).expect("mkdir spoof_direct");
    let canon_real_wt_git =
        std::fs::canonicalize(main_repo.join(".git/worktrees/wt-identical")).unwrap();
    std::fs::write(
        spoof_direct.join(".git"),
        format!("gitdir: {}\n", canon_real_wt_git.display()),
    )
    .expect("write spoof .git");
    std::fs::write(spoof_direct.join(".envrc"), "main_trusted_env").expect("write spoof .envrc");

    // Spoof 2: attacker creates fake gitdir outside `<main>/.git/worktrees` with forged commondir+gitdir.
    let spoof_external = tmp.path().join("spoof-external");
    let fake_gitdir = tmp.path().join("attacker-gitdir");
    std::fs::create_dir_all(&spoof_external).expect("mkdir spoof_external");
    std::fs::create_dir_all(&fake_gitdir).expect("mkdir fake_gitdir");
    let canon_main_git = std::fs::canonicalize(main_repo.join(".git")).unwrap();
    let canon_spoof_ext = std::fs::canonicalize(&spoof_external).unwrap();
    let canon_fake_gitdir = std::fs::canonicalize(&fake_gitdir).unwrap();
    std::fs::write(
        spoof_external.join(".git"),
        format!("gitdir: {}\n", canon_fake_gitdir.display()),
    )
    .unwrap();
    std::fs::write(
        fake_gitdir.join("commondir"),
        format!("{}\n", canon_main_git.display()),
    )
    .unwrap();
    std::fs::write(
        fake_gitdir.join("gitdir"),
        format!("{}/.git\n", canon_spoof_ext.display()),
    )
    .unwrap();
    std::fs::write(spoof_external.join(".envrc"), "main_trusted_env").unwrap();

    // Spoof 3: symlinked `.git` file.
    let spoof_symlink = tmp.path().join("spoof-symlink");
    std::fs::create_dir_all(&spoof_symlink).expect("mkdir spoof_symlink");
    symlink(wt_identical.join(".git"), spoof_symlink.join(".git")).expect("symlink .git");

    // Pure-FS detection sanity checks:
    assert!(
        detect_verified_linked_worktree(&std::fs::canonicalize(&wt_identical).unwrap()).is_some()
    );
    assert!(
        detect_verified_linked_worktree(&std::fs::canonicalize(&wt_gitignored).unwrap()).is_some()
    );
    assert!(
        detect_verified_linked_worktree(&std::fs::canonicalize(&spoof_direct).unwrap()).is_none()
    );
    assert!(
        detect_verified_linked_worktree(&std::fs::canonicalize(&spoof_external).unwrap()).is_none()
    );
    assert!(
        detect_verified_linked_worktree(&std::fs::canonicalize(&spoof_symlink).unwrap()).is_none()
    );

    let clock: Arc<dyn Clock> = Arc::new(FrozenClock::new(100_000));
    let runner = make_runner(
        &tmp.path().join("logs"),
        clock,
        DirenvConfig::default()
            .with_direnv_bin(&fake_bin)
            .with_xdg_data_home(&xdg_data)
            .with_direnv_config_dir(&cfg_dir),
        DirenvMode::Auto,
        None,
    );

    let canon_main = std::fs::canonicalize(&main_repo).unwrap();

    // 1. Identical `.envrc` in verified worktree inherits main_repo env and evaluates in `main_root`!
    let r_ident = runner
        .run_bash(
            bash_req(
                "s4",
                "c1",
                &wt_identical,
                "printf '%s|%s' \"$FROM_DIRENV\" \"$EVAL_DIR\"",
                Some(DirenvMode::On),
            ),
            None,
        )
        .await
        .expect("identical worktree inherits trust");
    assert_eq!(
        r_ident.tail_output,
        format!("main_trusted_env|{}", canon_main.display())
    );

    // 2. Gitignored `.envrc` (absent in worktree) inherits AND shares the exact same cache entry!
    let exports_before = std::fs::read_to_string(state_dir.join("export_count.log")).unwrap();
    let r_ign = runner
        .run_bash(
            bash_req(
                "s4",
                "c2",
                &wt_gitignored,
                "printf '%s|%s' \"$FROM_DIRENV\" \"$EVAL_DIR\"",
                Some(DirenvMode::On),
            ),
            None,
        )
        .await
        .expect("gitignored worktree inherits trust");
    assert_eq!(
        r_ign.tail_output,
        format!("main_trusted_env|{}", canon_main.display())
    );
    let exports_after = std::fs::read_to_string(state_dir.join("export_count.log")).unwrap();
    assert_eq!(
        exports_before.lines().count(),
        1,
        "expected exactly 1 export before"
    );
    assert_eq!(
        exports_after.lines().count(),
        1,
        "gitignored worktree must share main_root cache without re-running export"
    );

    // 3. Modified `.envrc` in worktree -> diverged: fails closed in `on`, skips + notice in `auto`.
    let err_div = runner
        .run_bash(
            bash_req("s4", "c3", &wt_diverged, "echo nope", Some(DirenvMode::On)),
            None,
        )
        .await
        .expect_err("diverged worktree must fail closed in on mode");
    assert!(err_div.to_string().contains("diverged"), "err={err_div}");

    let r_div_auto = runner
        .run_bash(
            bash_req(
                "s4",
                "c4",
                &wt_diverged,
                "printf '%s' \"${FROM_DIRENV:-clean}\"",
                Some(DirenvMode::Auto),
            ),
            None,
        )
        .await
        .expect("diverged auto skips cleanly");
    assert_eq!(r_div_auto.tail_output, "clean");
    assert!(
        r_div_auto
            .direnv_notice
            .as_deref()
            .is_some_and(|n| n.contains("diverged")),
        "notice={:?}",
        r_div_auto.direnv_notice
    );

    // 4. Spoofed `.git` files MUST be rejected fail-closed in `on` mode and never inherit!
    for (label, dir) in [
        ("spoof_direct", &spoof_direct),
        ("spoof_external", &spoof_external),
    ] {
        let err = runner
            .run_bash(
                bash_req("s4", label, dir, "echo nope", Some(DirenvMode::On)),
                None,
            )
            .await
            .expect_err("spoofed worktree must fail closed");
        assert!(
            err.to_string().contains("unallowed"),
            "{label} should be rejected as unallowed: {err}"
        );
    }

    // 5. Blocked worktree `.envrc` NEVER inherits even if identical to allowed main repo!
    fake_block(&xdg_data, &wt_identical.join(".envrc"));
    let err_blk = runner
        .run_bash(
            bash_req("s4", "c5", &wt_identical, "echo nope", Some(DirenvMode::On)),
            None,
        )
        .await
        .expect_err("blocked worktree .envrc must never inherit from main_root");
    assert!(err_blk.to_string().contains("blocked"), "err={err_blk}");
}

/// Case 5: Allowed `.envrc` failing (`rc != 0`), corrupt JSON, or timeout:
/// `auto` runs clean base env + notice (zero partial env); `on` fails closed and kills process group.
#[tokio::test]
async fn case5_eval_failure_corrupt_json_and_timeout_process_group_cleanup() {
    let tmp = TempDir::new().expect("tempdir");
    let (fake_bin, state_dir, xdg_data, cfg_dir) = install_fake_direnv(tmp.path());
    let repo = tmp.path().join("repo");
    std::fs::create_dir_all(&repo).expect("mkdir repo");
    let rc_path = repo.join(".envrc");
    std::fs::write(&rc_path, "failing_rc").expect("write .envrc");
    fake_allow(&xdg_data, &rc_path);

    let clock = Arc::new(FrozenClock::new(200_000));
    let runner = make_runner(
        &tmp.path().join("logs"),
        clock.clone(),
        DirenvConfig::default()
            .with_direnv_bin(&fake_bin)
            .with_xdg_data_home(&xdg_data)
            .with_direnv_config_dir(&cfg_dir)
            .with_export_timeout(Duration::from_millis(800))
            .with_kill_grace_ms(100),
        DirenvMode::Auto,
        None,
    );

    // 5a. Non-zero exit (`rc != 0`) with ANSI stderr & partial stdout JSON:
    std::fs::write(state_dir.join("export_behavior"), "fail").unwrap();
    let r_fail = runner
        .run_bash(
            bash_req(
                "s5",
                "c1",
                &repo,
                "printf '%s' \"${PARTIAL_VAR:-clean}\"",
                Some(DirenvMode::Auto),
            ),
            None,
        )
        .await
        .expect("auto fallback on rc != 0");
    assert_eq!(r_fail.tail_output, "clean", "must apply ZERO partial env");
    let notice = r_fail.direnv_notice.expect("expected failure notice");
    assert!(notice.contains("[epsilon direnv]"), "notice={notice}");
    assert!(
        notice.contains("boom: .envrc syntax error"),
        "notice={notice}"
    );
    assert!(
        !notice.contains('\x1b'),
        "ANSI escapes must be stripped: {notice:?}"
    );

    let err_fail = runner
        .run_bash(
            bash_req("s5", "c2", &repo, "echo nope", Some(DirenvMode::On)),
            None,
        )
        .await
        .expect_err("on mode fails closed on rc != 0");
    assert!(!err_fail.to_string().contains('\x1b'));
    assert!(err_fail.to_string().contains("boom: .envrc syntax error"));

    // 5b. Corrupt JSON output:
    std::fs::write(state_dir.join("export_behavior"), "corrupt").unwrap();
    let r_corrupt = runner
        .run_bash(
            bash_req("s5", "c3", &repo, "printf 'ok'", Some(DirenvMode::Auto)),
            None,
        )
        .await
        .expect("auto fallback on corrupt JSON");
    assert_eq!(r_corrupt.tail_output, "ok");
    assert!(
        r_corrupt
            .direnv_notice
            .as_deref()
            .is_some_and(|n| n.contains("corrupt JSON")),
        "notice={:?}",
        r_corrupt.direnv_notice
    );
    assert!(
        runner
            .run_bash(
                bash_req("s5", "c4", &repo, "echo nope", Some(DirenvMode::On)),
                None
            )
            .await
            .is_err()
    );

    // 5c. Timeout: terminates entire process group (including grandchild `sleep 30`).
    std::fs::write(state_dir.join("export_behavior"), "sleep").unwrap();
    let err_timeout = runner
        .run_bash(
            bash_req("s5", "c5", &repo, "echo nope", Some(DirenvMode::On)),
            None,
        )
        .await
        .expect_err("on mode fails closed on timeout");
    assert!(
        err_timeout.to_string().contains("timed out"),
        "err={err_timeout}"
    );
    let gc_pid_raw =
        std::fs::read_to_string(state_dir.join("grandchild.pid")).expect("grandchild pid");
    let gc_pid: i32 = gc_pid_raw.trim().parse().expect("parse pid");
    // Give kernel a brief moment to reap the SIGKILLed grandchild.
    tokio::time::sleep(Duration::from_millis(50)).await;
    // SAFETY: signal 0 probes whether the grandchild process still exists.
    let alive = unsafe { libc::kill(gc_pid, 0) } == 0;
    assert!(
        !alive,
        "grandchild pid {gc_pid} must be terminated on timeout"
    );
}

/// Case 6: Missing `direnv` binary: `auto` falls back, `on` fails closed, `off` skips.
#[tokio::test]
async fn case6_missing_direnv_binary_auto_on_off() {
    let tmp = TempDir::new().expect("tempdir");
    let repo = tmp.path().join("repo");
    std::fs::create_dir_all(&repo).expect("mkdir repo");
    std::fs::write(repo.join(".envrc"), "export X=1").expect("write .envrc");

    let clock: Arc<dyn Clock> = Arc::new(FrozenClock::new(300_000));
    let runner = make_runner(
        &tmp.path().join("logs"),
        clock,
        DirenvConfig::default().with_direnv_bin(tmp.path().join("does-not-exist-direnv")),
        DirenvMode::Auto,
        None,
    );
    assert!(!runner.direnv_available());

    let r_auto = runner
        .run_bash(
            bash_req(
                "s6",
                "c1",
                &repo,
                "printf 'auto_ok'",
                Some(DirenvMode::Auto),
            ),
            None,
        )
        .await
        .expect("auto falls back gracefully");
    assert_eq!(r_auto.tail_output, "auto_ok");
    assert_eq!(r_auto.direnv_notice, None);

    let err_on = runner
        .run_bash(
            bash_req("s6", "c2", &repo, "echo nope", Some(DirenvMode::On)),
            None,
        )
        .await
        .expect_err("on must fail closed when direnv binary is missing");
    assert!(err_on.to_string().contains("not found"), "err={err_on}");

    let r_off = runner
        .run_bash(
            bash_req("s6", "c3", &repo, "printf 'off_ok'", Some(DirenvMode::Off)),
            None,
        )
        .await
        .expect("off skips completely");
    assert_eq!(r_off.tail_output, "off_ok");
    assert_eq!(r_off.direnv_notice, None);
}

/// Case 7: Parallel single-flight: N concurrent `run_bash` calls on cold cache invoke
/// `direnv export json` strictly once.
#[tokio::test]
async fn case7_parallel_single_flight_invokes_export_exactly_once() {
    let tmp = TempDir::new().expect("tempdir");
    let (fake_bin, state_dir, xdg_data, cfg_dir) = install_fake_direnv(tmp.path());
    let repo = tmp.path().join("repo");
    std::fs::create_dir_all(&repo).expect("mkdir repo");
    let rc_path = repo.join(".envrc");
    std::fs::write(&rc_path, "shared_sf_value").expect("write .envrc");
    fake_allow(&xdg_data, &rc_path);
    std::fs::write(state_dir.join("export_behavior"), "slow_ok").unwrap();

    let clock: Arc<dyn Clock> = Arc::new(FrozenClock::new(400_000));
    let runner = Arc::new(make_runner(
        &tmp.path().join("logs"),
        clock,
        DirenvConfig::default()
            .with_direnv_bin(&fake_bin)
            .with_xdg_data_home(&xdg_data)
            .with_direnv_config_dir(&cfg_dir),
        DirenvMode::Auto,
        None,
    ));

    let mut handles = Vec::new();
    for i in 0..8 {
        let r = Arc::clone(&runner);
        let dir = repo.clone();
        handles.push(tokio::spawn(async move {
            r.run_bash(
                bash_req(
                    &format!("sf-sess-{i}"),
                    &format!("call-{i}"),
                    &dir,
                    "printf '%s' \"$FROM_DIRENV\"",
                    Some(DirenvMode::On),
                ),
                None,
            )
            .await
        }));
    }

    for h in handles {
        let res = h.await.expect("join").expect("run_bash");
        assert_eq!(res.exit_code, Some(0));
        assert_eq!(res.tail_output, "shared_sf_value");
    }

    let exports = std::fs::read_to_string(state_dir.join("export_count.log")).expect("export log");
    assert_eq!(
        exports.lines().count(),
        1,
        "expected exactly 1 `direnv export json` invocation across 8 parallel callers, got:\n{exports}"
    );
}

/// Real `direnv` + real `git worktree` end-to-end test (runs whenever `direnv` is on `PATH`).
#[tokio::test]
async fn real_direnv_and_git_worktree_end_to_end() {
    if !is_direnv_on_path() {
        return;
    }

    let tmp = TempDir::new().expect("tempdir");
    let xdg_data = tmp.path().join("xdg_data");
    let cfg_dir = tmp.path().join("cfg");
    let main_repo = tmp.path().join("main-repo");
    let wt_repo = tmp.path().join("wt-repo");
    std::fs::create_dir_all(&xdg_data).unwrap();
    std::fs::create_dir_all(&cfg_dir).unwrap();
    std::fs::create_dir_all(&main_repo).unwrap();

    // Initialize a real git repo and create a real linked worktree.
    let run_git = |cwd: &Path, args: &[&str]| {
        let out = StdCommand::new("git")
            .args(args)
            .current_dir(cwd)
            .env("GIT_AUTHOR_NAME", "Tester")
            .env("GIT_AUTHOR_EMAIL", "tester@example.com")
            .env("GIT_COMMITTER_NAME", "Tester")
            .env("GIT_COMMITTER_EMAIL", "tester@example.com")
            .output()
            .expect("spawn git");
        assert!(
            out.status.success(),
            "git {args:?} failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    };

    run_git(&main_repo, &["init", "-b", "main"]);
    std::fs::write(main_repo.join("README.md"), "hello\n").unwrap();
    std::fs::write(
        main_repo.join(".envrc"),
        "export REAL_DIRENV_MARKER=loaded_from_real_direnv\nunset REAL_UNSET_VAR\n",
    )
    .unwrap();
    run_git(&main_repo, &["add", "README.md", ".envrc"]);
    run_git(&main_repo, &["commit", "-m", "init"]);
    run_git(
        &main_repo,
        &[
            "worktree",
            "add",
            "-b",
            "worker-1",
            wt_repo.to_str().unwrap(),
        ],
    );

    let clock = Arc::new(FrozenClock::new(500_000));
    let resolver = Arc::new(OsDirenvResolver::new(
        DirenvConfig::default()
            .with_xdg_data_home(&xdg_data)
            .with_direnv_config_dir(&cfg_dir),
        clock.clone(),
    ));

    // 1. Before `direnv allow`, untrusted `.envrc` fails closed in `On` and skips with notice in `Auto`.
    assert!(resolver.resolve(&main_repo, DirenvMode::On).await.is_err());
    let auto_untrusted = resolver
        .resolve(&main_repo, DirenvMode::Auto)
        .await
        .unwrap();
    assert!(
        matches!(auto_untrusted, DirenvResolution::Skipped { notice: Some(ref n) } if n.contains("direnv allow"))
    );

    // 2. Owner explicitly runs `direnv allow` in main_repo (isolated XDG_DATA_HOME).
    let allow_out = StdCommand::new("direnv")
        .arg("allow")
        .current_dir(&main_repo)
        .env("XDG_DATA_HOME", &xdg_data)
        .env("DIRENV_CONFIG", &cfg_dir)
        .output()
        .expect("direnv allow");
    assert!(allow_out.status.success());

    // 3. Main repo resolves cleanly; linked worktree inherits without ever allowing the worktree!
    let main_res = resolver
        .resolve(&main_repo, DirenvMode::On)
        .await
        .expect("main resolve");
    let DirenvResolution::Applied { delta } = main_res else {
        panic!("expected Applied");
    };
    assert_eq!(
        delta.vars.get("REAL_DIRENV_MARKER"),
        Some(&Some("loaded_from_real_direnv".to_owned()))
    );
    assert!(!delta.vars.keys().any(|k| k.starts_with("DIRENV_")));

    let wt_res = resolver
        .resolve(&wt_repo, DirenvMode::On)
        .await
        .expect("wt resolve");
    let DirenvResolution::Applied { delta: wt_delta } = wt_res else {
        panic!("expected Applied for linked worktree");
    };
    assert_eq!(
        wt_delta.vars.get("REAL_DIRENV_MARKER"),
        Some(&Some("loaded_from_real_direnv".to_owned()))
    );

    // 4. Owner runs `direnv deny` in main_repo -> immediate 0ms invalidation!
    let deny_out = StdCommand::new("direnv")
        .arg("deny")
        .current_dir(&main_repo)
        .env("XDG_DATA_HOME", &xdg_data)
        .env("DIRENV_CONFIG", &cfg_dir)
        .output()
        .expect("direnv deny");
    assert!(deny_out.status.success());
    assert!(
        resolver.resolve(&main_repo, DirenvMode::On).await.is_err(),
        "direnv deny must invalidate cache immediately at 0ms"
    );

    // Advance clock just to verify FrozenClock helper compiles cleanly.
    clock.advance(10);
}

// -----------------------------------------------------------------------------
// Daemon RPC wiring, precedence (`session > project > daemon`), reflector Off, & iroh_bind_port
// -----------------------------------------------------------------------------

struct RecordingProcessRunner {
    seen_modes: Arc<std::sync::Mutex<Vec<Option<DirenvMode>>>>,
}

#[async_trait]
impl ProcessRunner for RecordingProcessRunner {
    async fn run_bash(
        &self,
        req: BashRunRequest,
        _output_tx: Option<UnboundedSender<BashOutputEvent>>,
    ) -> CoreResult<BashRunResult> {
        self.seen_modes.lock().unwrap().push(req.direnv_mode);
        Ok(BashRunResult {
            exit_code: Some(0),
            tail_output: "ok".to_owned(),
            truncated: false,
            spilled_log_path: None,
            backgrounded_task: None,
            cancelled: false,
            direnv_notice: None,
        })
    }

    async fn spawn_background(&self, _req: BashRunRequest) -> CoreResult<TaskInfo> {
        Err(CoreError::Process("unused".to_owned()))
    }
    async fn task_status(&self, _task_id: &TaskId) -> CoreResult<TaskInfo> {
        Err(CoreError::NotFound("unused".to_owned()))
    }
    async fn send_input(&self, _task_id: &TaskId, _input: &str) -> CoreResult<()> {
        Ok(())
    }
    async fn kill_task(&self, _task_id: &TaskId) -> CoreResult<()> {
        Ok(())
    }
    async fn cancel_foreground(&self, _session_id: &SessionId) -> CoreResult<bool> {
        Ok(false)
    }
}

struct OneBashThenDoneModel;

#[async_trait]
impl ModelClient for OneBashThenDoneModel {
    async fn stream_turn(&self, req: ModelRequest) -> CoreResult<ModelEventStream> {
        let already_ran = req.contents.iter().any(|m| {
            m.parts
                .iter()
                .any(|p| matches!(p, epsilon_core::ModelPart::FunctionResponse(_)))
        });
        let events: Vec<CoreResult<ModelStreamEvent>> = if already_ran {
            vec![
                Ok(ModelStreamEvent::TextDelta {
                    text: "done".to_owned(),
                    thought_signature: None,
                }),
                Ok(ModelStreamEvent::Done {
                    usage: None,
                    finish_reason: Some("STOP".to_owned()),
                }),
            ]
        } else {
            vec![
                Ok(ModelStreamEvent::ToolCall(ToolCall {
                    id: "call-1".to_owned(),
                    tool: CoreTool::Bash,
                    arguments: json!({ "command": "echo hi" }),
                    thought_signature: None,
                })),
                Ok(ModelStreamEvent::Done {
                    usage: None,
                    finish_reason: Some("STOP".to_owned()),
                }),
            ]
        };
        Ok(Box::pin(stream::iter(events)))
    }
}

async fn rpc_ok(state: &Arc<DaemonState>, method: &str, params: Value) -> Value {
    let resp = state
        .handle_request(RpcRequest::new(RpcId::Number(1), method, params))
        .await;
    resp.result()
        .cloned()
        .unwrap_or_else(|| panic!("rpc {method} failed: {:?}", resp.error()))
}

#[tokio::test]
async fn daemon_rpc_direnv_precedence_info_and_iroh_port_validation() {
    let tmp = TempDir::new().expect("tempdir");

    // `iroh_bind_port: Some(0)` fails closed in DaemonConfig::validate!
    let bad_cfg =
        DaemonConfig::for_home_dir(tmp.path().join("bad-home")).with_iroh_bind_port(Some(0), true);
    assert!(
        bad_cfg.validate().is_err(),
        "iroh_bind_port Some(0) must fail closed"
    );

    let seen_modes = Arc::new(std::sync::Mutex::new(Vec::new()));
    let proc_runner = Arc::new(RecordingProcessRunner {
        seen_modes: Arc::clone(&seen_modes),
    });

    let repo_a = tmp.path().join("repo-a");
    let repo_b = tmp.path().join("repo-b");
    std::fs::create_dir_all(&repo_a).unwrap();
    std::fs::create_dir_all(&repo_b).unwrap();

    let cfg = DaemonConfig::for_home_dir(tmp.path().join("home"))
        .with_direnv_mode(DirenvMode::Off)
        .with_iroh_bind_port(Some(41_234), true)
        .with_process(proc_runner)
        .with_model(Arc::new(OneBashThenDoneModel))
        .with_clock(Arc::new(SystemClock));
    let (state, _) = DaemonState::initialize(cfg).await.expect("init daemon");

    // 1. daemon.info reports direnv_mode, direnv_available, and iroh_bind_port.
    let info = rpc_ok(&state, "daemon.info", json!({})).await;
    assert_eq!(info["direnv_mode"], json!("off"));
    assert!(info["direnv_available"].is_boolean());
    assert_eq!(info["iroh_bind_port"], json!(41_234));

    // 2. project.create + project.update wire direnv_mode (including clearing to null).
    let created_proj = rpc_ok(
        &state,
        "project.create",
        json!({
            "slug": ProjectSlug::from("proj-a"),
            "title": "Proj A",
            "repo_path": repo_a.to_string_lossy(),
            "direnv_mode": "on",
        }),
    )
    .await;
    assert_eq!(created_proj["project"]["direnv_mode"], json!("on"));

    // 3. Precedence check:
    //    - Session with no override in `repo_b` (no project) -> inherits daemon `Off`.
    //    - Session with no override in `proj-a` -> inherits project `On` over daemon `Off`.
    //    - Session with explicit `Auto` in `proj-a` -> session `Auto` overrides project `On`.
    //    - Reflector session in `proj-a` -> ALWAYS `Off` even though project is `On`.
    let s_daemon = rpc_ok(
        &state,
        "session.create",
        json!({ "workspace_path": repo_b.to_string_lossy() }),
    )
    .await;
    let s_proj = rpc_ok(
        &state,
        "session.create",
        json!({
            "workspace_path": repo_a.to_string_lossy(),
            "project": "proj-a",
        }),
    )
    .await;
    let s_override = rpc_ok(
        &state,
        "session.create",
        json!({
            "workspace_path": repo_a.to_string_lossy(),
            "project": "proj-a",
            "direnv_mode": "auto",
        }),
    )
    .await;
    let s_reflector = rpc_ok(
        &state,
        "session.create",
        json!({
            "workspace_path": repo_a.to_string_lossy(),
            "project": "proj-a",
            "is_reflector": true,
        }),
    )
    .await;

    for sid in [
        s_daemon["session_id"].as_str().unwrap(),
        s_proj["session_id"].as_str().unwrap(),
        s_override["session_id"].as_str().unwrap(),
        s_reflector["session_id"].as_str().unwrap(),
    ] {
        rpc_ok(
            &state,
            "session.prompt",
            json!({ "session_id": sid, "text": "run bash", "wait": true }),
        )
        .await;
    }

    let modes = seen_modes.lock().unwrap().clone();
    assert_eq!(
        modes,
        vec![
            Some(DirenvMode::Off),  // daemon default
            Some(DirenvMode::On),   // project override
            Some(DirenvMode::Auto), // session override
            Some(DirenvMode::Off),  // reflector always Off
        ]
    );

    // 4. project.update clears direnv_mode back to null cleanly.
    let updated_proj = rpc_ok(
        &state,
        "project.update",
        json!({
            "slug": "proj-a",
            "direnv_mode": null,
        }),
    )
    .await;
    assert!(updated_proj["project"].get("direnv_mode").is_none());

    // 5. swarm.create accepts `direnv_mode` and persists it on coordinator session.
    let swarm_res = rpc_ok(
        &state,
        "swarm.create",
        json!({
            "title": "Direnv Swarm",
            "base_repo_path": repo_b.to_string_lossy(),
            "direnv_mode": "on",
        }),
    )
    .await;
    let coord_sid = swarm_res["roster"]["members"]["coordinator"]["session_id"]
        .as_str()
        .unwrap();
    rpc_ok(
        &state,
        "session.prompt",
        json!({ "session_id": coord_sid, "text": "run bash", "wait": true }),
    )
    .await;
    assert_eq!(
        seen_modes.lock().unwrap().last().copied(),
        Some(Some(DirenvMode::On))
    );
}

/// Regression test (Review Finding #1): refreshing the shared `main_root` cache entry after
/// `direnv block worktree_1` must NEVER silently revalidate `worktree_1`'s cached binding, and
/// modifying/removing `<wt>/.git` must invalidate the worktree hot hit immediately.
#[tokio::test]
async fn regression_finding1_main_refresh_never_revalidates_blocked_worktree_and_git_pointer_change_invalidates()
 {
    let tmp = TempDir::new().expect("tempdir");
    let (fake_bin, _state_dir, xdg_data, cfg_dir) = install_fake_direnv(tmp.path());

    let main_repo = tmp.path().join("main-repo");
    std::fs::create_dir_all(&main_repo).unwrap();
    let main_rc = main_repo.join(".envrc");
    std::fs::write(&main_rc, "main_env_v1").unwrap();
    fake_allow(&xdg_data, &main_rc);

    let wt1 = tmp.path().join("wt-1");
    setup_pure_fs_worktree(&main_repo, &wt1, "wt-1");
    std::fs::write(wt1.join(".envrc"), "main_env_v1").unwrap();

    let wt2 = tmp.path().join("wt-2");
    setup_pure_fs_worktree(&main_repo, &wt2, "wt-2");
    std::fs::write(wt2.join(".envrc"), "main_env_v1").unwrap();

    let clock = Arc::new(FrozenClock::new(600_000));
    let runner = make_runner(
        &tmp.path().join("logs"),
        clock.clone(),
        DirenvConfig::default()
            .with_direnv_bin(&fake_bin)
            .with_xdg_data_home(&xdg_data)
            .with_direnv_config_dir(&cfg_dir)
            .with_soft_ttl_ms(60_000),
        DirenvMode::Auto,
        None,
    );

    // 1. Warm cache for both `main_repo`, `wt1`, and `wt2`.
    let r_main = runner
        .run_bash(
            bash_req(
                "rf1",
                "c1",
                &main_repo,
                "printf '%s' \"$FROM_DIRENV\"",
                Some(DirenvMode::On),
            ),
            None,
        )
        .await
        .expect("main warm");
    assert_eq!(r_main.tail_output, "main_env_v1");

    let r_wt1 = runner
        .run_bash(
            bash_req(
                "rf1",
                "c2",
                &wt1,
                "printf '%s' \"$FROM_DIRENV\"",
                Some(DirenvMode::On),
            ),
            None,
        )
        .await
        .expect("wt1 inherits warm");
    assert_eq!(r_wt1.tail_output, "main_env_v1");

    let r_wt2 = runner
        .run_bash(
            bash_req(
                "rf1",
                "c3",
                &wt2,
                "printf '%s' \"$FROM_DIRENV\"",
                Some(DirenvMode::On),
            ),
            None,
        )
        .await
        .expect("wt2 inherits warm");
    assert_eq!(r_wt2.tail_output, "main_env_v1");

    // 2. Block `wt1/.envrc` explicitly.
    fake_block(&xdg_data, &wt1.join(".envrc"));

    // 3. Run `bash` in `main_repo`: this misses hot hit on changed `deny_dir`, re-validates
    //    `main_repo`, and updates the shared `CacheEntry`'s fingerprint to match the new `deny_dir`!
    let r_main2 = runner
        .run_bash(
            bash_req(
                "rf1",
                "c4",
                &main_repo,
                "printf '%s' \"$FROM_DIRENV\"",
                Some(DirenvMode::On),
            ),
            None,
        )
        .await
        .expect("main still allowed after wt1 block");
    assert_eq!(r_main2.tail_output, "main_env_v1");

    // 4. Immediately run `bash` in `wt1` (0 ms lag): MUST be blocked, NEVER served cached delta!
    let err_wt1 = runner
        .run_bash(
            bash_req("rf1", "c5", &wt1, "echo must_not_run", Some(DirenvMode::On)),
            None,
        )
        .await
        .expect_err("blocked wt1 must fail closed even after main_repo refreshed shared cache");
    assert!(
        err_wt1.to_string().contains("blocked"),
        "expected blocked error, got: {err_wt1}"
    );

    let auto_wt1 = runner
        .run_bash(
            bash_req(
                "rf1",
                "c6",
                &wt1,
                "printf '%s' \"${FROM_DIRENV:-blocked_clean}\"",
                Some(DirenvMode::Auto),
            ),
            None,
        )
        .await
        .expect("auto mode skips blocked wt1");
    assert_eq!(auto_wt1.tail_output, "blocked_clean");
    assert!(
        auto_wt1
            .direnv_notice
            .as_deref()
            .is_some_and(|n| n.contains("blocked"))
    );

    // 5. Removing `wt2/.git` (breaking linked worktree link) must immediately invalidate `wt2`'s
    //    cached binding at 0 ms lag so `wt2`'s unallowed `.envrc` is no longer trusted!
    std::fs::remove_file(wt2.join(".git")).expect("remove wt2 .git");
    let err_wt2 = runner
        .run_bash(
            bash_req("rf1", "c7", &wt2, "echo must_not_run", Some(DirenvMode::On)),
            None,
        )
        .await
        .expect_err("removing wt2/.git must invalidate worktree inheritance immediately");
    assert!(
        err_wt2.to_string().contains("unallowed"),
        "expected unallowed error after .git removal, got: {err_wt2}"
    );
}

/// Regression test (Review Finding #2): creating a closer unallowed `.envrc` in an intermediate
/// ancestor directory within soft TTL must immediately invalidate the hot cache hit.
#[tokio::test]
async fn regression_finding2_closer_ancestor_envrc_invalidates_hot_cache_immediately() {
    let tmp = TempDir::new().expect("tempdir");
    let (fake_bin, _state_dir, xdg_data, cfg_dir) = install_fake_direnv(tmp.path());

    let repo = tmp.path().join("repo");
    let sub = repo.join("sub");
    let dir = sub.join("dir");
    std::fs::create_dir_all(&dir).unwrap();
    let root_rc = repo.join(".envrc");
    std::fs::write(&root_rc, "root_allowed_val").unwrap();
    fake_allow(&xdg_data, &root_rc);

    let clock = Arc::new(FrozenClock::new(700_000));
    let runner = make_runner(
        &tmp.path().join("logs"),
        clock,
        DirenvConfig::default()
            .with_direnv_bin(&fake_bin)
            .with_xdg_data_home(&xdg_data)
            .with_direnv_config_dir(&cfg_dir)
            .with_soft_ttl_ms(60_000),
        DirenvMode::Auto,
        None,
    );

    // 1. Warm cache from nested `repo/sub/dir` hitting `repo/.envrc`.
    let r1 = runner
        .run_bash(
            bash_req(
                "rf2",
                "c1",
                &dir,
                "printf '%s' \"$FROM_DIRENV\"",
                Some(DirenvMode::On),
            ),
            None,
        )
        .await
        .expect("initial nested run");
    assert_eq!(r1.tail_output, "root_allowed_val");

    // 2. Create a closer unallowed `repo/sub/.envrc` with ZERO clock advance (within soft TTL).
    std::fs::write(sub.join(".envrc"), "untrusted_sub_val").unwrap();

    // 3. Next `bash` in `repo/sub/dir` MUST miss hot cache and fail closed (`On`) / skip + notice (`Auto`).
    let err_on = runner
        .run_bash(
            bash_req("rf2", "c2", &dir, "echo nope", Some(DirenvMode::On)),
            None,
        )
        .await
        .expect_err("closer unallowed repo/sub/.envrc must fail closed immediately");
    assert!(
        err_on.to_string().contains("unallowed") && err_on.to_string().contains("sub/.envrc"),
        "unexpected error: {err_on}"
    );

    let r_auto = runner
        .run_bash(
            bash_req(
                "rf2",
                "c3",
                &dir,
                "printf '%s' \"${FROM_DIRENV:-clean_after_closer}\"",
                Some(DirenvMode::Auto),
            ),
            None,
        )
        .await
        .expect("auto skips closer unallowed .envrc");
    assert_eq!(r_auto.tail_output, "clean_after_closer");
    assert!(
        r_auto
            .direnv_notice
            .as_deref()
            .is_some_and(|n| n.contains("sub/.envrc")),
        "notice={:?}",
        r_auto.direnv_notice
    );
}

/// Regression test (Review Finding #3): cancelling a foreground session during `direnv` resolution
/// or immediately after `bash` spawn never leaks/spawns `bash` and never loses cancellation wakeups.
#[tokio::test]
async fn regression_finding3_cancellation_during_direnv_and_post_direnv_never_leaks_bash() {
    let tmp = TempDir::new().expect("tempdir");
    let (fake_bin, state_dir, xdg_data, cfg_dir) = install_fake_direnv(tmp.path());

    let repo = tmp.path().join("repo");
    std::fs::create_dir_all(&repo).unwrap();
    let rc_path = repo.join(".envrc");
    std::fs::write(&rc_path, "cancel_val").unwrap();
    fake_allow(&xdg_data, &rc_path);
    std::fs::write(state_dir.join("export_behavior"), "slow_cancel").unwrap();

    let clock = Arc::new(FrozenClock::new(800_000));
    let runner = Arc::new(make_runner(
        &tmp.path().join("logs"),
        clock,
        DirenvConfig::default()
            .with_direnv_bin(&fake_bin)
            .with_xdg_data_home(&xdg_data)
            .with_direnv_config_dir(&cfg_dir),
        DirenvMode::Auto,
        None,
    ));

    // 3a. Cancel during `direnv export json`: `bash` must NEVER be spawned!
    let bash_marker = tmp.path().join("bash_ran.marker");
    let sid_a = SessionId::from("rf3-during-direnv");
    let runner_a = Arc::clone(&runner);
    let repo_a = repo.clone();
    let marker_a = bash_marker.clone();
    let run_task = tokio::spawn(async move {
        runner_a
            .run_bash(
                bash_req(
                    "rf3-during-direnv",
                    "c1",
                    &repo_a,
                    &format!("touch '{}' && echo ran", marker_a.display()),
                    Some(DirenvMode::On),
                ),
                None,
            )
            .await
    });

    // Wait until fake direnv has started running `export json`.
    let started_flag = state_dir.join("slow_cancel.started");
    for _ in 0..500 {
        if started_flag.exists() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert!(
        started_flag.exists(),
        "slow_cancel direnv should have started"
    );

    let cancelled_ok = runner
        .cancel_foreground(&sid_a)
        .await
        .expect("cancel_foreground");
    assert!(
        cancelled_ok,
        "expected active foreground handle during direnv resolve"
    );

    let res_a = tokio::time::timeout(Duration::from_secs(2), run_task)
        .await
        .expect("run_bash must return promptly on cancel during direnv")
        .expect("join")
        .expect("run_bash Ok");
    assert!(res_a.cancelled, "expected cancelled=true");
    assert_eq!(res_a.exit_code, None);
    assert!(
        !bash_marker.exists(),
        "bash must NEVER be spawned when cancelled during direnv resolution"
    );

    // Cancellation leaves the shared export running. Wait for it here so it
    // cannot consume phase 3b's deadline for observing the child PID.
    let resolution = runner
        .direnv_resolver()
        .resolve(&repo, DirenvMode::On)
        .await
        .expect("shared direnv export must finish");
    assert!(matches!(resolution, DirenvResolution::Applied { .. }));
    assert!(
        !bash_marker.exists(),
        "cancelled bash ran after direnv finished"
    );

    // 3b. Post-direnv cancellation: `bash` child is reaped cleanly!
    std::fs::write(state_dir.join("export_behavior"), "ok").unwrap();
    let bash_pid_file = tmp.path().join("bash_child.pid");
    let sid_b = SessionId::from("rf3-post-direnv");
    let runner_b = Arc::clone(&runner);
    let repo_b = repo.clone();
    let pid_file_b = bash_pid_file.clone();
    let run_task_b = tokio::spawn(async move {
        runner_b
            .run_bash(
                bash_req(
                    "rf3-post-direnv",
                    "c2",
                    &repo_b,
                    &format!("sleep 30 & echo $! > '{}'; wait", pid_file_b.display()),
                    Some(DirenvMode::On),
                ),
                None,
            )
            .await
    });

    for _ in 0..500 {
        if bash_pid_file.exists()
            && !std::fs::read_to_string(&bash_pid_file)
                .unwrap_or_default()
                .trim()
                .is_empty()
        {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert!(
        bash_pid_file.exists(),
        "bash child should have written pid file"
    );
    let child_pid: i32 = std::fs::read_to_string(&bash_pid_file)
        .unwrap()
        .trim()
        .parse()
        .expect("parse bash grandchild pid");

    assert!(
        runner
            .cancel_foreground(&sid_b)
            .await
            .expect("cancel post-direnv")
    );
    let res_b = tokio::time::timeout(Duration::from_secs(2), run_task_b)
        .await
        .expect("run_bash must return promptly on post-direnv cancel")
        .expect("join")
        .expect("run_bash Ok");
    assert!(res_b.cancelled, "expected cancelled=true");
    tokio::time::sleep(Duration::from_millis(50)).await;
    // SAFETY: signal 0 probes whether the grandchild sleep process is still alive.
    let alive = unsafe { libc::kill(child_pid, 0) } == 0;
    assert!(
        !alive,
        "bash grandchild pid {child_pid} must be reaped after cancel"
    );
}

/// Regression test (Review Finding #4): if a `direnv` subprocess exits 0 while a grandchild holds
/// stdout open, `stdout_task` drain timeout MUST fail closed (never caching an empty `DirenvDelta`
/// as `Applied`) and terminate the process group.
#[tokio::test]
async fn regression_finding4_stdout_drain_timeout_fails_closed_and_kills_pgid() {
    let tmp = TempDir::new().expect("tempdir");
    let (fake_bin, state_dir, xdg_data, cfg_dir) = install_fake_direnv(tmp.path());

    let repo = tmp.path().join("repo");
    std::fs::create_dir_all(&repo).unwrap();
    let rc_path = repo.join(".envrc");
    std::fs::write(&rc_path, "hold_stdout_val").unwrap();
    fake_allow(&xdg_data, &rc_path);
    std::fs::write(state_dir.join("export_behavior"), "hold_stdout").unwrap();

    let clock = Arc::new(FrozenClock::new(900_000));
    let runner = make_runner(
        &tmp.path().join("logs"),
        clock,
        DirenvConfig::default()
            .with_direnv_bin(&fake_bin)
            .with_xdg_data_home(&xdg_data)
            .with_direnv_config_dir(&cfg_dir)
            .with_kill_grace_ms(100),
        DirenvMode::Auto,
        None,
    );

    // Must fail closed in `On` mode (NOT silently return Applied with empty DirenvDelta!).
    let err = runner
        .run_bash(
            bash_req(
                "rf4",
                "c1",
                &repo,
                "echo must_not_run",
                Some(DirenvMode::On),
            ),
            None,
        )
        .await
        .expect_err("stdout drain timeout must fail closed in On mode");
    assert!(
        err.to_string().contains("timed out draining direnv stdout"),
        "unexpected error: {err}"
    );

    // Grandchild holding stdout open must have been terminated via process group kill.
    let gc_pid: i32 = std::fs::read_to_string(state_dir.join("hold_stdout_gc.pid"))
        .expect("read hold_stdout_gc.pid")
        .trim()
        .parse()
        .expect("parse gc pid");
    tokio::time::sleep(Duration::from_millis(50)).await;
    // SAFETY: signal 0 probes whether the grandchild still exists.
    let alive = unsafe { libc::kill(gc_pid, 0) } == 0;
    assert!(
        !alive,
        "grandchild pid {gc_pid} holding stdout open must be killed"
    );

    // In `Auto` mode, must NOT have cached an empty `Applied` entry — must re-evaluate and emit notice.
    let r_auto = runner
        .run_bash(
            bash_req(
                "rf4",
                "c2",
                &repo,
                "printf 'clean_auto'",
                Some(DirenvMode::Auto),
            ),
            None,
        )
        .await
        .expect("auto mode runs clean base env with notice");
    assert_eq!(r_auto.tail_output, "clean_auto");
    assert!(
        r_auto
            .direnv_notice
            .as_deref()
            .is_some_and(|n| n.contains("timed out draining direnv stdout")),
        "expected stdout drain timeout notice, got: {:?}",
        r_auto.direnv_notice
    );
}
