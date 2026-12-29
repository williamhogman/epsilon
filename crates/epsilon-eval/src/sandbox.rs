//! Isolated temporary `EPSILON_HOME`, git workspace, and real `epsilon daemon` sandbox.
//!
//! Guarantees zero contamination of the caller's real `~/.epsilon`, zero leaked credentials
//! in deterministic/mock runs, and fail-closed cleanup of child daemon processes on drop.

use std::ffi::OsStr;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Output, Stdio};
use std::time::{Duration, Instant};

use serde_json::Value;
use tempfile::TempDir;

#[derive(Debug, Clone)]
pub struct CmdResult {
    pub exit_code: i32,
    pub stdout: String,
    pub stderr: String,
}

impl CmdResult {
    pub fn success(&self) -> bool {
        self.exit_code == 0
    }

    pub fn parse_json(&self) -> Result<Value, String> {
        serde_json::from_str(self.stdout.trim()).map_err(|e| {
            format!(
                "invalid JSON stdout (exit={}): {e}\nstdout:\n{}\nstderr:\n{}",
                self.exit_code, self.stdout, self.stderr
            )
        })
    }

    pub fn parse_jsonl(&self) -> Vec<Value> {
        self.stdout
            .lines()
            .filter_map(|line| serde_json::from_str::<Value>(line.trim()).ok())
            .collect()
    }
}

#[derive(Debug, Clone)]
pub struct ProviderEnv {
    pub openai_base_url: Option<String>,
    pub openai_api_key: Option<String>,
    pub gemini_base_url: Option<String>,
    pub gemini_api_key: Option<String>,
    pub default_model: String,
    pub inherit_live_creds: bool,
}

impl ProviderEnv {
    pub fn mock_openai(base_url: String) -> Self {
        Self {
            openai_base_url: Some(base_url),
            openai_api_key: Some("sk-eval-mock-key".to_owned()),
            gemini_base_url: None,
            gemini_api_key: None,
            default_model: "gpt-5".to_owned(),
            inherit_live_creds: false,
        }
    }

    pub fn mock_dual(base_url: String) -> Self {
        Self {
            openai_base_url: Some(base_url.clone()),
            openai_api_key: Some("sk-eval-mock-key".to_owned()),
            gemini_base_url: Some(base_url),
            gemini_api_key: Some("gem-eval-mock-key".to_owned()),
            default_model: "gpt-5".to_owned(),
            inherit_live_creds: false,
        }
    }

    pub fn live(model: String) -> Self {
        Self {
            openai_base_url: None,
            openai_api_key: None,
            gemini_base_url: None,
            gemini_api_key: None,
            default_model: model,
            inherit_live_creds: true,
        }
    }
}

pub struct EvalSandbox {
    _temp: TempDir,
    keep_temp: bool,
    pub home_dir: PathBuf,
    pub sock_path: PathBuf,
    pub workspace_dir: PathBuf,
    pub epsilon_bin: PathBuf,
    provider: ProviderEnv,
    daemon: Option<Child>,
    daemon_log: PathBuf,
}

impl EvalSandbox {
    pub fn new(
        epsilon_bin: PathBuf,
        provider: ProviderEnv,
        keep_temp: bool,
    ) -> Result<Self, String> {
        let temp = tempfile::Builder::new()
            .prefix("eps-eval-")
            .tempdir()
            .map_err(|e| format!("create temp dir: {e}"))?;
        let root = temp.path().to_path_buf();
        let home_dir = root.join("home");
        let workspace_dir = root.join("ws");
        fs::create_dir_all(&home_dir).map_err(|e| format!("mkdir home: {e}"))?;
        fs::create_dir_all(&workspace_dir).map_err(|e| format!("mkdir ws: {e}"))?;
        let sock_path = home_dir.join("d.sock");
        let daemon_log = root.join("daemon.log");

        Ok(Self {
            _temp: temp,
            keep_temp,
            home_dir,
            sock_path,
            workspace_dir,
            epsilon_bin,
            provider,
            daemon: None,
            daemon_log,
        })
    }

    pub fn root_path(&self) -> &Path {
        self._temp.path()
    }

    pub fn init_git_workspace(&self) -> Result<(), String> {
        Self::init_git_repo(&self.workspace_dir)
    }

    pub fn init_git_repo(dir: &Path) -> Result<(), String> {
        for args in [
            vec!["init", "-q"],
            vec!["config", "user.name", "Epsilon Eval"],
            vec!["config", "user.email", "eval@epsilon.local"],
            vec!["config", "commit.gpgsign", "false"],
        ] {
            let out = Command::new("git")
                .args(&args)
                .current_dir(dir)
                .output()
                .map_err(|e| format!("git {:?}: {e}", args))?;
            if !out.status.success() {
                return Err(format!(
                    "git {:?} failed: {}",
                    args,
                    String::from_utf8_lossy(&out.stderr)
                ));
            }
        }
        // Ensure at least one commit exists when files are present, or create .gitkeep.
        let has_entries = fs::read_dir(dir)
            .map_err(|e| format!("read_dir {}: {e}", dir.display()))?
            .filter_map(|e| e.ok())
            .any(|e| e.file_name() != OsStr::new(".git"));
        if !has_entries {
            fs::write(dir.join("README.md"), "# Eval Workspace\n")
                .map_err(|e| format!("write README.md: {e}"))?;
        }
        for args in [vec!["add", "-A"], vec!["commit", "-q", "-m", "seed"]] {
            let out = Command::new("git")
                .args(&args)
                .current_dir(dir)
                .output()
                .map_err(|e| format!("git {:?}: {e}", args))?;
            if !out.status.success() {
                return Err(format!(
                    "git {:?} failed: {}",
                    args,
                    String::from_utf8_lossy(&out.stderr)
                ));
            }
        }
        Ok(())
    }

    pub fn copy_seed_dir(&self, seed_dir: &Path) -> Result<(), String> {
        copy_dir_recursive(seed_dir, &self.workspace_dir)
    }

    pub fn start_daemon(&mut self) -> Result<(), String> {
        if self.daemon.is_some() {
            return Ok(());
        }
        let log_file = fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(&self.daemon_log)
            .map_err(|e| format!("open daemon log: {e}"))?;
        let log_err = log_file
            .try_clone()
            .map_err(|e| format!("clone daemon log handle: {e}"))?;

        let mut cmd = self.base_command(&self.workspace_dir);
        cmd.args([
            "--local",
            "--no-autostart",
            "daemon",
            "--model",
            &self.provider.default_model,
            "--iroh-relay",
            "local",
            "--direnv",
            "off",
        ])
        .stdin(Stdio::null())
        .stdout(Stdio::from(log_file))
        .stderr(Stdio::from(log_err));

        let child = cmd
            .spawn()
            .map_err(|e| format!("spawn epsilon daemon: {e}"))?;
        self.daemon = Some(child);

        // Poll `epsilon daemon status --json` until ready (bounded 15s).
        let deadline = Instant::now() + Duration::from_secs(15);
        while Instant::now() < deadline {
            if let Some(child) = self.daemon.as_mut()
                && let Ok(Some(status)) = child.try_wait()
            {
                let log_tail = fs::read_to_string(&self.daemon_log).unwrap_or_default();
                return Err(format!(
                    "epsilon daemon exited prematurely with {status}\nlog:\n{log_tail}"
                ));
            }
            if self.sock_path.exists() {
                let res = self.run_cli(&["daemon", "status", "--json"]);
                if let Ok(r) = res
                    && r.success()
                {
                    return Ok(());
                }
            }
            std::thread::sleep(Duration::from_millis(50));
        }

        let log_tail = fs::read_to_string(&self.daemon_log).unwrap_or_default();
        Err(format!(
            "epsilon daemon did not become ready within 15s\nlog:\n{log_tail}"
        ))
    }

    pub fn stop_daemon(&mut self) -> Result<(), String> {
        if let Some(mut child) = self.daemon.take() {
            // Try graceful stop first via CLI.
            let _ = self.run_cli(&["daemon", "stop"]);
            let deadline = Instant::now() + Duration::from_secs(5);
            while Instant::now() < deadline {
                match child.try_wait() {
                    Ok(Some(_)) => return Ok(()),
                    Ok(None) => std::thread::sleep(Duration::from_millis(40)),
                    Err(_) => break,
                }
            }
            let _ = child.kill();
            let _ = child.wait();
        }
        Ok(())
    }

    pub fn abrupt_kill_daemon(&mut self) -> Result<(), String> {
        if let Some(mut child) = self.daemon.take() {
            let _ = child.kill();
            let _ = child.wait();
        }
        let _ = fs::remove_file(&self.sock_path);
        Ok(())
    }

    pub fn restart_daemon(&mut self, abrupt: bool) -> Result<(), String> {
        if abrupt {
            self.abrupt_kill_daemon()?;
        } else {
            self.stop_daemon()?;
        }
        self.start_daemon()
    }

    pub fn run_cli(&self, args: &[&str]) -> Result<CmdResult, String> {
        self.run_cli_in(&self.workspace_dir, args, &[], None)
    }

    pub fn run_cli_in(
        &self,
        cwd: &Path,
        args: &[&str],
        extra_env: &[(&str, &str)],
        stdin_bytes: Option<&[u8]>,
    ) -> Result<CmdResult, String> {
        let mut cmd = self.base_command(cwd);
        cmd.arg("--local").arg("--no-autostart").args(args);
        for (k, v) in extra_env {
            cmd.env(k, v);
        }
        let output: Output = if let Some(input) = stdin_bytes {
            cmd.stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped());
            let mut child = cmd
                .spawn()
                .map_err(|e| format!("spawn epsilon {:?}: {e}", args))?;
            if let Some(mut stdin) = child.stdin.take() {
                use std::io::Write as _;
                let _ = stdin.write_all(input);
            }
            child
                .wait_with_output()
                .map_err(|e| format!("wait epsilon {:?}: {e}", args))?
        } else {
            cmd.stdin(Stdio::null())
                .output()
                .map_err(|e| format!("exec epsilon {:?}: {e}", args))?
        };
        Ok(CmdResult {
            exit_code: output.status.code().unwrap_or(-1),
            stdout: String::from_utf8_lossy(&output.stdout).into_owned(),
            stderr: String::from_utf8_lossy(&output.stderr).into_owned(),
        })
    }

    pub fn spawn_cli_async(
        &self,
        args: &[&str],
        extra_env: &[(&str, &str)],
    ) -> Result<tokio::process::Child, String> {
        let mut cmd = tokio::process::Command::new(&self.epsilon_bin);
        self.apply_env_tokio(&mut cmd, &self.workspace_dir);
        cmd.arg("--local")
            .arg("--no-autostart")
            .args(args)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        for (k, v) in extra_env {
            cmd.env(k, v);
        }
        cmd.spawn()
            .map_err(|e| format!("spawn async epsilon {:?}: {e}", args))
    }

    pub fn daemon_log_contents(&self) -> String {
        fs::read_to_string(&self.daemon_log).unwrap_or_default()
    }

    fn base_command(&self, cwd: &Path) -> Command {
        let mut cmd = Command::new(&self.epsilon_bin);
        cmd.current_dir(cwd);
        for var in ISOLATED_ENV_VARS {
            cmd.env_remove(var);
        }
        if !self.provider.inherit_live_creds {
            for var in PROVIDER_ENV_VARS {
                cmd.env_remove(var);
            }
        }
        cmd.env("EPSILON_HOME", &self.home_dir);
        cmd.env("EPSILON_SOCK", &self.sock_path);
        cmd.env("EPSILON_MODEL", &self.provider.default_model);
        cmd.env("HOME", &self.home_dir);
        if let Some(bin_dir) = self.epsilon_bin.parent() {
            let old_path = std::env::var_os("PATH").unwrap_or_default();
            let mut new_path = std::ffi::OsString::from(bin_dir);
            new_path.push(":");
            new_path.push(old_path);
            cmd.env("PATH", new_path);
        }
        if let Some(ref url) = self.provider.openai_base_url {
            cmd.env("OPENAI_BASE_URL", url);
        }
        if let Some(ref key) = self.provider.openai_api_key {
            cmd.env("OPENAI_API_KEY", key);
        }
        if let Some(ref url) = self.provider.gemini_base_url {
            cmd.env("GEMINI_API_BASE_URL", url);
        }
        if let Some(ref key) = self.provider.gemini_api_key {
            cmd.env("GEMINI_API_KEY", key);
        }
        cmd
    }

    fn apply_env_tokio(&self, cmd: &mut tokio::process::Command, cwd: &Path) {
        cmd.current_dir(cwd);
        for var in ISOLATED_ENV_VARS {
            cmd.env_remove(var);
        }
        if !self.provider.inherit_live_creds {
            for var in PROVIDER_ENV_VARS {
                cmd.env_remove(var);
            }
        }
        cmd.env("EPSILON_HOME", &self.home_dir);
        cmd.env("EPSILON_SOCK", &self.sock_path);
        cmd.env("EPSILON_MODEL", &self.provider.default_model);
        cmd.env("HOME", &self.home_dir);
        if let Some(bin_dir) = self.epsilon_bin.parent() {
            let old_path = std::env::var_os("PATH").unwrap_or_default();
            let mut new_path = std::ffi::OsString::from(bin_dir);
            new_path.push(":");
            new_path.push(old_path);
            cmd.env("PATH", new_path);
        }
        if let Some(ref url) = self.provider.openai_base_url {
            cmd.env("OPENAI_BASE_URL", url);
        }
        if let Some(ref key) = self.provider.openai_api_key {
            cmd.env("OPENAI_API_KEY", key);
        }
        if let Some(ref url) = self.provider.gemini_base_url {
            cmd.env("GEMINI_API_BASE_URL", url);
        }
        if let Some(ref key) = self.provider.gemini_api_key {
            cmd.env("GEMINI_API_KEY", key);
        }
    }
}

impl Drop for EvalSandbox {
    fn drop(&mut self) {
        if let Some(mut child) = self.daemon.take() {
            let _ = child.kill();
            let _ = child.wait();
        }
        if self.keep_temp {
            // Preserve temp contents by copying path notice only; TempDir cleans up unless persisted.
            eprintln!("note: sandbox root was {}", self._temp.path().display());
        }
    }
}

const ISOLATED_ENV_VARS: &[&str] = &[
    "EPSILON_HOME",
    "EPSILON_SOCK",
    "EPSILON_NODE",
    "EPSILON_SWARM",
    "EPSILON_AGENT",
    "EPSILON_SESSION",
    "EPSILON_MODEL",
    "EPSILON_DEFAULT_MODEL",
    "EPSILON_SSH_KEY",
    "EPSILON_CALLER_TOKEN",
    "EPSILON_WORKSPACE_PATH",
    "EPSILON_IROH_PORT",
    "EPSILON_IROH_RELAY",
    "EPSILON_DIRENV",
    "EPSILON_SCOPE",
    "EPSILON_PROJECT",
];

const PROVIDER_ENV_VARS: &[&str] = &[
    "OPENAI_API_KEY",
    "OPENAI_BASE_URL",
    "GEMINI_API_KEY",
    "GOOGLE_API_KEY",
    "GEMINI_API_BASE_URL",
    "GOOGLE_CLOUD_PROJECT",
    "GOOGLE_CLOUD_LOCATION",
    "GOOGLE_APPLICATION_CREDENTIALS",
    "GOOGLE_OAUTH_ACCESS_TOKEN",
    "CLOUDSDK_CONFIG",
];

pub fn copy_dir_recursive(src: &Path, dst: &Path) -> Result<(), String> {
    fs::create_dir_all(dst).map_err(|e| format!("mkdir {}: {e}", dst.display()))?;
    for entry in fs::read_dir(src).map_err(|e| format!("read_dir {}: {e}", src.display()))? {
        let entry = entry.map_err(|e| format!("dir entry: {e}"))?;
        let ty = entry.file_type().map_err(|e| format!("file_type: {e}"))?;
        let dest_path = dst.join(entry.file_name());
        if ty.is_dir() {
            copy_dir_recursive(&entry.path(), &dest_path)?;
        } else if ty.is_file() {
            fs::copy(entry.path(), &dest_path).map_err(|e| {
                format!(
                    "copy {} -> {}: {e}",
                    entry.path().display(),
                    dest_path.display()
                )
            })?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                if let Ok(meta) = fs::metadata(entry.path()) {
                    let _ = fs::set_permissions(
                        &dest_path,
                        fs::Permissions::from_mode(meta.permissions().mode()),
                    );
                }
            }
        }
    }
    Ok(())
}
