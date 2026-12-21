//! Built-in host-local sandbox provider implementing [`SandboxProvider`] and
//! [`SandboxExecTransport`] with zero external binary dependencies (`PR-08`, `PR-09`).

use std::collections::BTreeMap;
use std::path::{Component, Path, PathBuf};
use std::process::Stdio;
use std::sync::{Arc, Mutex as StdMutex};
use std::time::Duration;

use async_trait::async_trait;
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use epsilon_core::{
    Clock, CoreError, CoreResult, RngSource, SandboxExecTransport, SandboxProvider,
    validate_sandbox_id, validate_sandbox_spec,
};
use epsilon_proto::{
    AttachmentMode, COMPUTE_PROTOCOL_VERSION_V1, ProviderCapabilities, SandboxExecChunk,
    SandboxExecOutputStream, SandboxExecRequest, SandboxExecResult, SandboxHandle,
    SandboxSalvageFormat, SandboxSalvageResult, SandboxSignal, SandboxSpec, SandboxState,
};
use futures::channel::mpsc::UnboundedSender;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::process::{ChildStdin, Command};
use tokio::sync::Mutex as AsyncMutex;

const EXEC_READ_CHUNK_BYTES: usize = 64 * 1024;

#[derive(Debug, Clone)]
struct LocalSandboxRecord {
    handle: SandboxHandle,
    sandbox_dir: PathBuf,
    workspace_dir: PathBuf,
    env: BTreeMap<String, String>,
}

struct ActiveExecHandle {
    pid: Option<u32>,
    stdin: Arc<AsyncMutex<Option<ChildStdin>>>,
}

/// Built-in host-local sandbox provider isolating each sandbox under `<root_dir>/<sandbox_id>/workspace`.
///
/// Enforces fail-closed path containment (`PR-08`), process-group cancellation, live streaming
/// stdout/stderr output chunks, and git dirty-worktree salvage protection (`PR-09`).
pub struct LocalComputeProvider {
    name: String,
    root_dir: PathBuf,
    clock: Arc<dyn Clock>,
    rng: Arc<dyn RngSource>,
    sandboxes: StdMutex<BTreeMap<String, LocalSandboxRecord>>,
    active_execs: StdMutex<BTreeMap<(String, String), ActiveExecHandle>>,
}

impl LocalComputeProvider {
    /// Construct a new local sandbox provider rooted at `root_dir`.
    pub fn new(
        name: impl Into<String>,
        root_dir: impl Into<PathBuf>,
        clock: Arc<dyn Clock>,
        rng: Arc<dyn RngSource>,
    ) -> Self {
        Self {
            name: name.into(),
            root_dir: root_dir.into(),
            clock,
            rng,
            sandboxes: StdMutex::new(BTreeMap::new()),
            active_execs: StdMutex::new(BTreeMap::new()),
        }
    }

    fn lock_sandboxes(&self) -> std::sync::MutexGuard<'_, BTreeMap<String, LocalSandboxRecord>> {
        self.sandboxes
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    fn lock_execs(
        &self,
    ) -> std::sync::MutexGuard<'_, BTreeMap<(String, String), ActiveExecHandle>> {
        self.active_execs
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    fn get_running_record(&self, id: &str) -> CoreResult<LocalSandboxRecord> {
        let guard = self.lock_sandboxes();
        let rec = guard
            .get(id)
            .cloned()
            .ok_or_else(|| CoreError::NotFound(format!("local sandbox '{id}'")))?;
        if rec.handle.state != SandboxState::Running {
            return Err(CoreError::InvalidState(format!(
                "local sandbox '{id}' is not running (state: {:?})",
                rec.handle.state
            )));
        }
        Ok(rec)
    }

    /// Resolve a requested path strictly inside `record.workspace_dir` (`PR-08`).
    fn resolve_contained_path(record: &LocalSandboxRecord, raw_path: &str) -> CoreResult<PathBuf> {
        if raw_path.is_empty() || raw_path.contains('\0') || raw_path.contains('\\') {
            return Err(CoreError::InvalidEntry(format!(
                "invalid sandbox path '{raw_path}'"
            )));
        }
        let ws_canon = std::fs::canonicalize(&record.workspace_dir).map_err(|err| {
            CoreError::Io(format!(
                "failed canonicalizing sandbox workspace '{}': {err}",
                record.workspace_dir.display()
            ))
        })?;
        let ws_str = ws_canon.to_string_lossy();
        let virtual_root = record.handle.workspace_path.trim_end_matches('/');

        let rel_str = if raw_path == virtual_root || raw_path == ws_str.as_ref() {
            ""
        } else if let Some(stripped) = raw_path.strip_prefix(&format!("{virtual_root}/")) {
            stripped
        } else if let Some(stripped) = raw_path.strip_prefix(&format!("{ws_str}/")) {
            stripped
        } else if !raw_path.starts_with('/') {
            raw_path
        } else {
            return Err(CoreError::InvalidEntry(format!(
                "path '{raw_path}' escapes sandbox workspace '{}'",
                record.handle.workspace_path
            )));
        };

        // Walk each component from `ws_canon` using `symlink_metadata` (lstat) so BOTH escaping
        // symlinks AND dangling symlinks targeting outside paths are rejected fail-closed (`PR-08`).
        let mut resolved = ws_canon.clone();
        for comp in Path::new(rel_str).components() {
            match comp {
                Component::Normal(seg) => {
                    resolved.push(seg);
                    match std::fs::symlink_metadata(&resolved) {
                        Ok(meta) if meta.file_type().is_symlink() => {
                            let target = std::fs::canonicalize(&resolved).map_err(|_| {
                                CoreError::InvalidEntry(format!(
                                    "path '{raw_path}' traverses dangling symlink"
                                ))
                            })?;
                            if !target.starts_with(&ws_canon) {
                                return Err(CoreError::InvalidEntry(format!(
                                    "path '{raw_path}' escapes sandbox workspace via symlink"
                                )));
                            }
                            resolved = target;
                        }
                        Ok(_) => {}
                        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
                        Err(err) => {
                            return Err(CoreError::Io(format!(
                                "failed inspecting sandbox path component '{}': {err}",
                                resolved.display()
                            )));
                        }
                    }
                }
                Component::CurDir => {}
                Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                    return Err(CoreError::InvalidEntry(format!(
                        "path '{raw_path}' contains forbidden traversal component"
                    )));
                }
            }
        }
        Ok(resolved)
    }

    async fn inspect_git_dirty(workspace_dir: &Path) -> CoreResult<Option<String>> {
        if !workspace_dir.join(".git").exists() {
            return Ok(None);
        }
        let safe_path = std::env::var("PATH")
            .ok()
            .filter(|p| !p.is_empty())
            .unwrap_or_else(|| "/usr/local/bin:/usr/bin:/bin".to_owned());
        let output = Command::new("git")
            .env_clear()
            .env("PATH", &safe_path)
            .env("HOME", workspace_dir)
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .args(["status", "--porcelain"])
            .current_dir(workspace_dir)
            .output()
            .await
            .map_err(|err| CoreError::Io(format!("failed running git status in sandbox: {err}")))?;
        if !output.status.success() {
            return Err(CoreError::Io(format!(
                "git status failed in sandbox: {}",
                String::from_utf8_lossy(&output.stderr)
            )));
        }
        let stdout = String::from_utf8_lossy(&output.stdout).trim().to_owned();
        if stdout.is_empty() {
            Ok(None)
        } else {
            Ok(Some(stdout))
        }
    }
}

#[async_trait]
impl SandboxProvider for LocalComputeProvider {
    fn provider_name(&self) -> &str {
        &self.name
    }

    async fn capabilities(&self) -> CoreResult<ProviderCapabilities> {
        Ok(ProviderCapabilities {
            protocol_version: COMPUTE_PROTOCOL_VERSION_V1,
            remote_exec: true,
            mesh_peer: false,
            pause_resume: false,
            file_io: true,
            git_sync: false,
            salvage_export: true,
            control_callback: false,
            supported_profiles: vec!["local".to_owned()],
        })
    }

    async fn provision(&self, spec: &SandboxSpec) -> CoreResult<SandboxHandle> {
        validate_sandbox_spec(spec)?;
        if spec.attachment == Some(AttachmentMode::MeshPeer) {
            return Err(CoreError::InvalidState(format!(
                "local provider '{}' only supports 'remote_exec' attachment mode",
                self.name
            )));
        }

        let id = self.rng.next_id("sbx");
        let sandbox_dir = self.root_dir.join(&id);
        let workspace_dir = sandbox_dir.join("workspace");
        tokio::fs::create_dir_all(&workspace_dir)
            .await
            .map_err(|err| {
                CoreError::Io(format!(
                    "failed creating local sandbox workspace '{}': {err}",
                    workspace_dir.display()
                ))
            })?;
        let canon_ws = std::fs::canonicalize(&workspace_dir).unwrap_or(workspace_dir.clone());
        let workspace_path = canon_ws.to_string_lossy().into_owned();

        let mut metadata = BTreeMap::new();
        metadata.insert("backend".to_owned(), "local".to_owned());
        if let Some(ref profile) = spec.profile {
            metadata.insert("profile".to_owned(), profile.clone());
        }

        let handle = SandboxHandle {
            id: id.clone(),
            name: spec.name.clone(),
            provider: self.name.clone(),
            state: SandboxState::Running,
            attachment: AttachmentMode::RemoteExec,
            workspace_path,
            peer_id: None,
            metadata,
            estimated_cost_cents: spec.estimated_cost_cents,
            created_at_ms: self.clock.now_ms(),
        };

        self.lock_sandboxes().insert(
            id,
            LocalSandboxRecord {
                handle: handle.clone(),
                sandbox_dir,
                workspace_dir: canon_ws,
                env: spec.env.clone(),
            },
        );
        Ok(handle)
    }

    async fn status(&self, id: &str) -> CoreResult<SandboxHandle> {
        validate_sandbox_id(id)?;
        self.lock_sandboxes()
            .get(id)
            .map(|r| r.handle.clone())
            .ok_or_else(|| CoreError::NotFound(format!("local sandbox '{id}'")))
    }

    async fn destroy(&self, id: &str, force: bool) -> CoreResult<()> {
        validate_sandbox_id(id)?;
        let record = self
            .lock_sandboxes()
            .get(id)
            .cloned()
            .ok_or_else(|| CoreError::NotFound(format!("local sandbox '{id}'")))?;
        if record.handle.state == SandboxState::Destroyed {
            return Err(CoreError::InvalidState(format!(
                "local sandbox '{id}' is already destroyed"
            )));
        }

        if !force
            && let Some(dirty_summary) = Self::inspect_git_dirty(&record.workspace_dir).await?
        {
            return Err(CoreError::DirtyWorkspace {
                path: record.handle.workspace_path,
                reason: format!("uncommitted git changes:\n{dirty_summary}"),
            });
        }

        if record.sandbox_dir.exists() {
            tokio::fs::remove_dir_all(&record.sandbox_dir)
                .await
                .map_err(|err| {
                    CoreError::Io(format!(
                        "failed removing local sandbox '{}': {err}",
                        record.sandbox_dir.display()
                    ))
                })?;
        }

        if let Some(rec) = self.lock_sandboxes().get_mut(id) {
            rec.handle.state = SandboxState::Destroyed;
        }
        Ok(())
    }

    async fn list(&self) -> CoreResult<Vec<SandboxHandle>> {
        Ok(self
            .lock_sandboxes()
            .values()
            .map(|r| r.handle.clone())
            .collect())
    }

    async fn salvage(
        &self,
        id: &str,
        _workspace_path: &str,
        format: SandboxSalvageFormat,
    ) -> CoreResult<SandboxSalvageResult> {
        validate_sandbox_id(id)?;
        let record = self
            .lock_sandboxes()
            .get(id)
            .cloned()
            .ok_or_else(|| CoreError::NotFound(format!("local sandbox '{id}'")))?;

        let Some(dirty_summary) = Self::inspect_git_dirty(&record.workspace_dir).await? else {
            return Ok(SandboxSalvageResult {
                dirty: false,
                artifact_b64: None,
                summary: "workspace clean".to_owned(),
            });
        };

        // Export a deterministic diff / patch payload for salvage (`PR-09`).
        let safe_path = std::env::var("PATH")
            .ok()
            .filter(|p| !p.is_empty())
            .unwrap_or_else(|| "/usr/local/bin:/usr/bin:/bin".to_owned());
        let diff_out = Command::new("git")
            .env_clear()
            .env("PATH", &safe_path)
            .env("HOME", &record.workspace_dir)
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .args(["diff", "HEAD"])
            .current_dir(&record.workspace_dir)
            .output()
            .await
            .map_err(|err| CoreError::Io(format!("failed running git diff for salvage: {err}")))?;

        let mut payload = diff_out.stdout;
        if payload.is_empty() {
            payload = format!("# untracked files ({format:?})\n{dirty_summary}\n").into_bytes();
        }
        Ok(SandboxSalvageResult {
            dirty: true,
            artifact_b64: Some(BASE64_STANDARD.encode(&payload)),
            summary: format!("uncommitted changes ({format:?}): {dirty_summary}"),
        })
    }
}

#[async_trait]
impl SandboxExecTransport for LocalComputeProvider {
    async fn exec(
        &self,
        req: SandboxExecRequest,
        output_tx: Option<UnboundedSender<SandboxExecChunk>>,
    ) -> CoreResult<SandboxExecResult> {
        validate_sandbox_id(&req.id)?;
        let record = self.get_running_record(&req.id)?;
        let cwd = if req.cwd.trim().is_empty() {
            record.workspace_dir.clone()
        } else {
            Self::resolve_contained_path(&record, &req.cwd)?
        };

        let sandbox_tmp = record.sandbox_dir.join("tmp");
        std::fs::create_dir_all(&sandbox_tmp)
            .map_err(|err| CoreError::Io(format!("failed creating sandbox tmp dir: {err}")))?;

        let mut cmd = Command::new("bash");
        cmd.env_clear()
            .arg("-c")
            .arg(&req.command)
            .current_dir(&cwd)
            .stdin(if req.stdin_open {
                Stdio::piped()
            } else {
                Stdio::null()
            })
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true);
        // Minimal isolated sandbox environment (RFC §4.3): never inherit ambient host variables or
        // secrets; retain only safe PATH + sandbox-local HOME/TMPDIR + locale + explicit env inputs.
        let safe_path = std::env::var("PATH")
            .ok()
            .filter(|p| !p.is_empty())
            .unwrap_or_else(|| "/usr/local/bin:/usr/bin:/bin".to_owned());
        cmd.env("PATH", safe_path);
        cmd.env("HOME", &record.workspace_dir);
        cmd.env("TMPDIR", &sandbox_tmp);
        cmd.env(
            "LANG",
            std::env::var("LANG")
                .ok()
                .filter(|v| !v.is_empty())
                .unwrap_or_else(|| "C.UTF-8".to_owned()),
        );
        if let Ok(lc) = std::env::var("LC_ALL")
            && !lc.is_empty()
        {
            cmd.env("LC_ALL", lc);
        }
        #[cfg(unix)]
        {
            // Put child in its own process group so TERM/KILL cancels descendants cleanly.
            unsafe {
                cmd.pre_exec(|| {
                    libc::setpgid(0, 0);
                    Ok(())
                });
            }
        }
        for (k, v) in &record.env {
            cmd.env(k, v);
        }
        for (k, v) in &req.env {
            cmd.env(k, v);
        }

        let mut child = cmd
            .spawn()
            .map_err(|err| CoreError::Process(format!("failed spawning sandbox bash: {err}")))?;
        let pid = child.id();
        let stdin = Arc::new(AsyncMutex::new(child.stdin.take()));
        let stdout = child.stdout.take();
        let stderr = child.stderr.take();

        let key = (req.id.clone(), req.exec_id.clone());
        self.lock_execs().insert(
            key.clone(),
            ActiveExecHandle {
                pid,
                stdin: Arc::clone(&stdin),
            },
        );

        let exec_id_out = req.exec_id.clone();
        let tx_out = output_tx.clone();
        let out_task = tokio::spawn(async move {
            if let Some(mut stream) = stdout {
                let mut buf = vec![0u8; EXEC_READ_CHUNK_BYTES];
                loop {
                    match stream.read(&mut buf).await {
                        Ok(0) | Err(_) => break,
                        Ok(n) => {
                            if let Some(ref tx) = tx_out {
                                let _ = tx.unbounded_send(SandboxExecChunk {
                                    exec_id: exec_id_out.clone(),
                                    stream: SandboxExecOutputStream::Stdout,
                                    data_b64: BASE64_STANDARD.encode(&buf[..n]),
                                });
                            }
                        }
                    }
                }
            }
        });

        let exec_id_err = req.exec_id.clone();
        let tx_err = output_tx;
        let err_task = tokio::spawn(async move {
            if let Some(mut stream) = stderr {
                let mut buf = vec![0u8; EXEC_READ_CHUNK_BYTES];
                loop {
                    match stream.read(&mut buf).await {
                        Ok(0) | Err(_) => break,
                        Ok(n) => {
                            if let Some(ref tx) = tx_err {
                                let _ = tx.unbounded_send(SandboxExecChunk {
                                    exec_id: exec_id_err.clone(),
                                    stream: SandboxExecOutputStream::Stderr,
                                    data_b64: BASE64_STANDARD.encode(&buf[..n]),
                                });
                            }
                        }
                    }
                }
            }
        });

        let wait_res = if let Some(ms) = req.timeout_ms {
            match tokio::time::timeout(Duration::from_millis(ms), child.wait()).await {
                Ok(res) => Ok(res),
                Err(_) => {
                    signal_pid_group(pid, SandboxSignal::Kill);
                    let _ = child.kill().await;
                    let _ = child.wait().await;
                    Err(())
                }
            }
        } else {
            Ok(child.wait().await)
        };

        let _ = out_task.await;
        let _ = err_task.await;
        self.lock_execs().remove(&key);

        match wait_res {
            Err(()) => Ok(SandboxExecResult {
                exit_code: -1,
                signal: Some(9),
                timed_out: true,
            }),
            Ok(Ok(status)) => {
                #[cfg(unix)]
                let signal = std::os::unix::process::ExitStatusExt::signal(&status);
                #[cfg(not(unix))]
                let signal = None;
                Ok(SandboxExecResult {
                    exit_code: status.code().unwrap_or(-1),
                    signal,
                    timed_out: false,
                })
            }
            Ok(Err(err)) => Err(CoreError::Process(format!(
                "local sandbox exec wait failed: {err}"
            ))),
        }
    }

    async fn exec_stdin(
        &self,
        sandbox_id: &str,
        exec_id: &str,
        data: &[u8],
        eof: bool,
    ) -> CoreResult<()> {
        validate_sandbox_id(sandbox_id)?;
        let stdin_arc = {
            let guard = self.lock_execs();
            guard
                .get(&(sandbox_id.to_owned(), exec_id.to_owned()))
                .map(|h| Arc::clone(&h.stdin))
                .ok_or_else(|| {
                    CoreError::NotFound(format!(
                        "exec '{exec_id}' not active in sandbox '{sandbox_id}'"
                    ))
                })?
        };
        let mut guard = stdin_arc.lock().await;
        if let Some(stdin) = guard.as_mut() {
            if !data.is_empty() {
                stdin
                    .write_all(data)
                    .await
                    .map_err(|err| CoreError::Process(format!("stdin write failed: {err}")))?;
                stdin
                    .flush()
                    .await
                    .map_err(|err| CoreError::Process(format!("stdin flush failed: {err}")))?;
            }
            if eof {
                *guard = None;
            }
            Ok(())
        } else {
            Err(CoreError::InvalidState(format!(
                "stdin is not open for exec '{exec_id}'"
            )))
        }
    }

    async fn exec_cancel(
        &self,
        sandbox_id: &str,
        exec_id: &str,
        signal: SandboxSignal,
    ) -> CoreResult<bool> {
        validate_sandbox_id(sandbox_id)?;
        let pid = self
            .lock_execs()
            .get(&(sandbox_id.to_owned(), exec_id.to_owned()))
            .and_then(|h| h.pid);
        Ok(signal_pid_group(pid, signal))
    }

    async fn read_file(&self, sandbox_id: &str, path: &str, max_bytes: u64) -> CoreResult<Vec<u8>> {
        validate_sandbox_id(sandbox_id)?;
        let record = self.get_running_record(sandbox_id)?;
        let resolved = Self::resolve_contained_path(&record, path)?;
        let meta = tokio::fs::metadata(&resolved)
            .await
            .map_err(|err| CoreError::Io(format!("read_file stat '{path}' failed: {err}")))?;
        if meta.len() > max_bytes {
            return Err(CoreError::InvalidEntry(format!(
                "file '{path}' size {} exceeds max_bytes ({max_bytes})",
                meta.len()
            )));
        }
        tokio::fs::read(&resolved)
            .await
            .map_err(|err| CoreError::Io(format!("read_file '{path}' failed: {err}")))
    }

    async fn write_file(
        &self,
        sandbox_id: &str,
        path: &str,
        data: &[u8],
        mode: u32,
    ) -> CoreResult<u64> {
        validate_sandbox_id(sandbox_id)?;
        let record = self.get_running_record(sandbox_id)?;
        let resolved = Self::resolve_contained_path(&record, path)?;
        if let Some(parent) = resolved.parent() {
            tokio::fs::create_dir_all(parent)
                .await
                .map_err(|err| CoreError::Io(format!("write_file mkdir failed: {err}")))?;
        }
        tokio::fs::write(&resolved, data)
            .await
            .map_err(|err| CoreError::Io(format!("write_file '{path}' failed: {err}")))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ =
                std::fs::set_permissions(&resolved, std::fs::Permissions::from_mode(mode & 0o777));
        }
        Ok(data.len() as u64)
    }
}

#[cfg(unix)]
fn signal_pid_group(pid: Option<u32>, signal: SandboxSignal) -> bool {
    let Some(pid) = pid else {
        return false;
    };
    let sig = match signal {
        SandboxSignal::Term => libc::SIGTERM,
        SandboxSignal::Kill => libc::SIGKILL,
    };
    // Signal the entire process group (-pid), falling back to single pid.
    let pgid = -(pid as libc::pid_t);
    let res = unsafe { libc::kill(pgid, sig) };
    if res == 0 {
        return true;
    }
    unsafe { libc::kill(pid as libc::pid_t, sig) == 0 }
}

#[cfg(not(unix))]
fn signal_pid_group(_pid: Option<u32>, _signal: SandboxSignal) -> bool {
    false
}
