//! Built-in host-local sandbox provider implementing [`SandboxProvider`] and
//! [`SandboxExecTransport`] with zero external binary dependencies (`PR-08`, `PR-09`).

use std::collections::{BTreeMap, BTreeSet};
use std::io::Write as _;
use std::path::{Component, Path, PathBuf};
use std::process::Stdio;
use std::sync::atomic::{AtomicU64, Ordering};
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
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::process::{ChildStdin, Command};
use tokio::sync::{Mutex as AsyncMutex, watch};

const EXEC_READ_CHUNK_BYTES: usize = 64 * 1024;
const SANDBOX_METADATA_FILENAME: &str = "sandbox.json";
const SANDBOX_METADATA_SCHEMA_VERSION: u32 = 1;
const DESTROY_EXEC_REAP_TIMEOUT: Duration = Duration::from_secs(5);

#[derive(Debug, Clone, Serialize, Deserialize)]
struct PersistedLocalSandbox {
    schema_version: u32,
    handle: SandboxHandle,
    #[serde(default)]
    env: BTreeMap<String, String>,
}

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
    done_rx: watch::Receiver<bool>,
}

struct TempDirGuard(PathBuf);

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// Built-in host-local sandbox provider isolating each sandbox under `<root_dir>/<sandbox_id>/workspace`.
///
/// Enforces fail-closed path containment (`PR-08`), process-group cancellation, live streaming
/// stdout/stderr output chunks, durable metadata recovery across restart (`BOX-09`), and
/// byte-complete dirty-workspace salvage protection (`PR-09`, `BOX-01`, `BOX-02`).
pub struct LocalComputeProvider {
    name: String,
    root_dir: PathBuf,
    clock: Arc<dyn Clock>,
    rng: Arc<dyn RngSource>,
    sandboxes: StdMutex<BTreeMap<String, LocalSandboxRecord>>,
    active_execs: StdMutex<BTreeMap<(String, String), ActiveExecHandle>>,
    cancelled_execs: StdMutex<BTreeSet<(String, String)>>,
}

impl LocalComputeProvider {
    /// Construct a new local sandbox provider rooted at `root_dir`, reloading any live persisted
    /// sandboxes found under `root_dir` so restarts preserve inventory and worker attachments
    /// (`BOX-09`).
    pub fn new(
        name: impl Into<String>,
        root_dir: impl Into<PathBuf>,
        clock: Arc<dyn Clock>,
        rng: Arc<dyn RngSource>,
    ) -> Self {
        let name = name.into();
        let root_dir = root_dir.into();
        let recovered = load_persisted_sandboxes(&name, &root_dir);
        Self {
            name,
            root_dir,
            clock,
            rng,
            sandboxes: StdMutex::new(recovered),
            active_execs: StdMutex::new(BTreeMap::new()),
            cancelled_execs: StdMutex::new(BTreeSet::new()),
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

    fn lock_cancelled(&self) -> std::sync::MutexGuard<'_, BTreeSet<(String, String)>> {
        self.cancelled_execs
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

    /// Inspect whether `workspace_dir` contains uncommitted Git changes OR non-empty files in a
    /// non-Git workspace (`PR-09`, `BOX-02`).
    async fn inspect_workspace_dirty(workspace_dir: &Path) -> CoreResult<Option<String>> {
        if workspace_dir.join(".git").exists() {
            let safe_path = safe_env_path();
            let output = Command::new("git")
                .env_clear()
                .env("PATH", &safe_path)
                .env("HOME", workspace_dir)
                .env("GIT_CONFIG_NOSYSTEM", "1")
                .args(["status", "--porcelain=v1", "-uall"])
                .current_dir(workspace_dir)
                .output()
                .await
                .map_err(|err| {
                    CoreError::Io(format!("failed running git status in sandbox: {err}"))
                })?;
            if !output.status.success() {
                return Err(CoreError::Io(format!(
                    "git status failed in sandbox: {}",
                    String::from_utf8_lossy(&output.stderr)
                )));
            }
            let stdout = String::from_utf8_lossy(&output.stdout).trim().to_owned();
            if stdout.is_empty() {
                return Ok(None);
            }
            return Ok(Some(stdout));
        }

        // Non-Git workspace (`BOX-02`): an empty directory is clean; any present entry is dirty so
        // plain `destroy` fails closed instead of silently deleting files.
        let entries = std::fs::read_dir(workspace_dir).map_err(|err| {
            CoreError::Io(format!(
                "failed reading non-git sandbox workspace '{}': {err}",
                workspace_dir.display()
            ))
        })?;
        let mut names = Vec::new();
        let mut total = 0usize;
        for entry in entries {
            let entry = entry.map_err(|err| {
                CoreError::Io(format!(
                    "failed inspecting entry in non-git sandbox workspace '{}': {err}",
                    workspace_dir.display()
                ))
            })?;
            total += 1;
            if names.len() < 20 {
                names.push(entry.file_name().to_string_lossy().into_owned());
            }
        }
        names.sort();
        if total == 0 {
            Ok(None)
        } else {
            let suffix = if total > names.len() {
                format!(", ... (+{} more)", total - names.len())
            } else {
                String::new()
            };
            Ok(Some(format!(
                "non-git workspace contains {total} item(s): {}{suffix}",
                names.join(", ")
            )))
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

        let record = LocalSandboxRecord {
            handle: handle.clone(),
            sandbox_dir,
            workspace_dir: canon_ws,
            env: spec.env.clone(),
        };
        if let Err(err) = persist_sandbox_metadata(&record) {
            let _ = tokio::fs::remove_dir_all(&record.sandbox_dir).await;
            return Err(err);
        }
        self.lock_sandboxes().insert(id, record);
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
            && let Some(dirty_summary) =
                Self::inspect_workspace_dirty(&record.workspace_dir).await?
        {
            return Err(CoreError::DirtyWorkspace {
                path: record.handle.workspace_path,
                reason: format!("uncommitted workspace changes:\n{dirty_summary}"),
            });
        }

        // Transition to `Destroyed` BEFORE cancelling active execs so no new exec can start
        // concurrently during teardown (`BOX-05`).
        if let Some(rec) = self.lock_sandboxes().get_mut(id) {
            rec.handle.state = SandboxState::Destroyed;
        }

        // Kill and reap ALL active exec process groups owned by this sandbox BEFORE deleting files
        // or returning success (`BOX-05`).
        let mut wait_rxs = Vec::new();
        {
            let execs = self.lock_execs();
            for ((sbx_id, _exec_id), handle) in execs.iter() {
                if sbx_id == id {
                    signal_pid_group(handle.pid, SandboxSignal::Kill);
                    wait_rxs.push(handle.done_rx.clone());
                }
            }
        }
        for mut rx in wait_rxs {
            let _ =
                tokio::time::timeout(DESTROY_EXEC_REAP_TIMEOUT, rx.wait_for(|&done| done)).await;
        }
        self.lock_cancelled().retain(|(sbx_id, _)| sbx_id != id);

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

        let Some(dirty_summary) = Self::inspect_workspace_dirty(&record.workspace_dir).await?
        else {
            return Ok(SandboxSalvageResult {
                dirty: false,
                artifact_b64: None,
                summary: "workspace clean".to_owned(),
            });
        };

        // Export a byte-complete, self-contained recoverable artifact covering tracked edits,
        // staged changes, untracked files, and non-Git files (`PR-09`, `BOX-01`, `BOX-02`).
        // Fail closed on any export error — NEVER substitute a filename-only status summary!
        let payload = match format {
            SandboxSalvageFormat::GitBundle => {
                export_git_bundle(
                    &record.sandbox_dir,
                    &record.workspace_dir,
                    &record.handle.workspace_path,
                    &self.rng,
                    self.clock.now_ms(),
                )
                .await?
            }
            SandboxSalvageFormat::TarZst => {
                export_tar_zst(
                    &record.sandbox_dir,
                    &record.workspace_dir,
                    &record.handle.workspace_path,
                    &self.rng,
                )
                .await?
            }
        };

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

        let key = (req.id.clone(), req.exec_id.clone());
        if self.lock_cancelled().remove(&key) {
            return Ok(SandboxExecResult {
                exit_code: -1,
                signal: Some(9),
                timed_out: false,
            });
        }

        let mut child = cmd
            .spawn()
            .map_err(|err| CoreError::Process(format!("failed spawning sandbox bash: {err}")))?;
        let pid = child.id();
        let stdin = Arc::new(AsyncMutex::new(child.stdin.take()));
        let stdout = child.stdout.take();
        let stderr = child.stderr.take();
        let (done_tx, done_rx) = watch::channel(false);

        let cancelled_during_spawn = {
            let mut execs = self.lock_execs();
            let cancelled = self.lock_cancelled().remove(&key)
                || self
                    .lock_sandboxes()
                    .get(&req.id)
                    .is_none_or(|r| r.handle.state != SandboxState::Running);
            if !cancelled {
                execs.insert(
                    key.clone(),
                    ActiveExecHandle {
                        pid,
                        stdin: Arc::clone(&stdin),
                        done_rx,
                    },
                );
            }
            cancelled
        };
        if cancelled_during_spawn {
            signal_pid_group(pid, SandboxSignal::Kill);
            let _ = child.kill().await;
            let _ = child.wait().await;
            let _ = done_tx.send(true);
            return Ok(SandboxExecResult {
                exit_code: -1,
                signal: Some(9),
                timed_out: false,
            });
        }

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
        let _ = done_tx.send(true);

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
        let key = (sandbox_id.to_owned(), exec_id.to_owned());
        let execs = self.lock_execs();
        if let Some(handle) = execs.get(&key) {
            return Ok(signal_pid_group(handle.pid, signal));
        }
        // Record cancellation intent so an in-flight `spawn_background` that has not registered
        // its pid yet terminates immediately on spawn (`BOX-05`).
        self.lock_cancelled().insert(key);
        Ok(true)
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

fn safe_env_path() -> String {
    std::env::var("PATH")
        .ok()
        .filter(|p| !p.is_empty())
        .unwrap_or_else(|| "/usr/local/bin:/usr/bin:/bin".to_owned())
}

fn persist_sandbox_metadata(record: &LocalSandboxRecord) -> CoreResult<()> {
    static TMP_SEQ: AtomicU64 = AtomicU64::new(1);
    let target = record.sandbox_dir.join(SANDBOX_METADATA_FILENAME);
    let persisted = PersistedLocalSandbox {
        schema_version: SANDBOX_METADATA_SCHEMA_VERSION,
        handle: record.handle.clone(),
        env: record.env.clone(),
    };
    let payload = serde_json::to_string_pretty(&persisted).map_err(|err| {
        CoreError::InvalidEntry(format!("failed serializing local sandbox metadata: {err}"))
    })?;
    let seq = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let tmp_path = record.sandbox_dir.join(format!(
        ".{SANDBOX_METADATA_FILENAME}.tmp-{}-{seq}",
        std::process::id()
    ));

    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
        opts.custom_flags(libc::O_NOFOLLOW);
    }
    let mut file = opts.open(&tmp_path).map_err(|err| {
        CoreError::Io(format!(
            "failed creating temp sandbox metadata '{}': {err}",
            tmp_path.display()
        ))
    })?;
    let write_res = (|| -> std::io::Result<()> {
        file.write_all(payload.as_bytes())?;
        file.write_all(b"\n")?;
        file.sync_all()?;
        Ok(())
    })();
    drop(file);
    if let Err(err) = write_res {
        let _ = std::fs::remove_file(&tmp_path);
        return Err(CoreError::Io(format!(
            "failed writing temp sandbox metadata '{}': {err}",
            tmp_path.display()
        )));
    }
    if let Err(err) = std::fs::rename(&tmp_path, &target) {
        let _ = std::fs::remove_file(&tmp_path);
        return Err(CoreError::Io(format!(
            "failed persisting sandbox metadata '{}': {err}",
            target.display()
        )));
    }
    Ok(())
}

fn load_persisted_sandboxes(
    provider_name: &str,
    root_dir: &Path,
) -> BTreeMap<String, LocalSandboxRecord> {
    let mut out = BTreeMap::new();
    let Ok(entries) = std::fs::read_dir(root_dir) else {
        return out;
    };
    for entry in entries.flatten() {
        let sandbox_dir = entry.path();
        let Ok(dir_meta) = std::fs::symlink_metadata(&sandbox_dir) else {
            continue;
        };
        if !dir_meta.file_type().is_dir() {
            continue;
        }
        let dir_name = entry.file_name().to_string_lossy().into_owned();
        if validate_sandbox_id(&dir_name).is_err() {
            continue;
        }
        let meta_path = sandbox_dir.join(SANDBOX_METADATA_FILENAME);
        let Ok(meta_stat) = std::fs::symlink_metadata(&meta_path) else {
            continue;
        };
        if !meta_stat.file_type().is_file() {
            continue;
        }
        let workspace_dir = sandbox_dir.join("workspace");
        let Ok(ws_stat) = std::fs::symlink_metadata(&workspace_dir) else {
            continue;
        };
        if !ws_stat.file_type().is_dir() {
            continue;
        }
        let Ok(raw) = std::fs::read_to_string(&meta_path) else {
            continue;
        };
        let Ok(mut persisted) = serde_json::from_str::<PersistedLocalSandbox>(&raw) else {
            continue;
        };
        if persisted.schema_version != SANDBOX_METADATA_SCHEMA_VERSION
            || persisted.handle.provider != provider_name
            || persisted.handle.id != dir_name
            || persisted.handle.state == SandboxState::Destroyed
        {
            continue;
        }
        let canon_ws = std::fs::canonicalize(&workspace_dir).unwrap_or(workspace_dir);
        persisted.handle.workspace_path = canon_ws.to_string_lossy().into_owned();
        out.insert(
            dir_name,
            LocalSandboxRecord {
                handle: persisted.handle,
                sandbox_dir,
                workspace_dir: canon_ws,
                env: persisted.env,
            },
        );
    }
    out
}

async fn run_git_cmd(
    args: &[&str],
    cwd: &Path,
    extra_env: &[(&str, &std::ffi::OsStr)],
) -> CoreResult<std::process::Output> {
    let safe_path = safe_env_path();
    let mut cmd = Command::new("git");
    cmd.env_clear()
        .env("PATH", &safe_path)
        .env("HOME", cwd)
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .args(args)
        .current_dir(cwd);
    for (k, v) in extra_env {
        cmd.env(k, v);
    }
    cmd.output()
        .await
        .map_err(|err| CoreError::Io(format!("failed running git {}: {err}", args.join(" "))))
}

async fn export_git_bundle(
    sandbox_dir: &Path,
    workspace_dir: &Path,
    workspace_path_str: &str,
    rng: &Arc<dyn RngSource>,
    now_ms: u64,
) -> CoreResult<Vec<u8>> {
    let fail = |reason: String| CoreError::DirtyWorkspace {
        path: workspace_path_str.to_owned(),
        reason,
    };
    let tmp_dir = sandbox_dir.join(format!(".salvage-tmp-{}", rng.next_id("sal")));
    std::fs::create_dir_all(&tmp_dir)
        .map_err(|err| fail(format!("failed creating salvage temp dir: {err}")))?;
    let _cleanup = TempDirGuard(tmp_dir.clone());

    let tmp_git_dir = tmp_dir.join("repo.git");
    let init_out = run_git_cmd(
        &["init", "--bare", "-q", &tmp_git_dir.to_string_lossy()],
        &tmp_dir,
        &[],
    )
    .await
    .map_err(|err| fail(err.to_string()))?;
    if !init_out.status.success() {
        return Err(fail(format!(
            "git init --bare failed for salvage: {}",
            String::from_utf8_lossy(&init_out.stderr).trim()
        )));
    }

    let git_date = format!("@{} +0000", now_ms / 1000);
    let author_env = [
        ("GIT_AUTHOR_NAME", std::ffi::OsStr::new("epsilon")),
        ("GIT_AUTHOR_EMAIL", std::ffi::OsStr::new("epsilon@local")),
        ("GIT_COMMITTER_NAME", std::ffi::OsStr::new("epsilon")),
        ("GIT_COMMITTER_EMAIL", std::ffi::OsStr::new("epsilon@local")),
        ("GIT_AUTHOR_DATE", std::ffi::OsStr::new(&git_date)),
        ("GIT_COMMITTER_DATE", std::ffi::OsStr::new(&git_date)),
    ];

    let is_git = workspace_dir.join(".git").exists();
    let mut head_oid: Option<String> = None;
    let mut real_git_dir_opt: Option<PathBuf> = None;

    if is_git {
        let git_dir_out = run_git_cmd(&["rev-parse", "--absolute-git-dir"], workspace_dir, &[])
            .await
            .map_err(|err| fail(err.to_string()))?;
        if !git_dir_out.status.success() {
            return Err(fail(format!(
                "git rev-parse --absolute-git-dir failed during salvage: {}",
                String::from_utf8_lossy(&git_dir_out.stderr).trim()
            )));
        }
        let real_git_dir = PathBuf::from(String::from_utf8_lossy(&git_dir_out.stdout).trim());
        let alternates_path = tmp_git_dir.join("objects").join("info").join("alternates");
        if let Some(parent) = alternates_path.parent() {
            std::fs::create_dir_all(parent)
                .map_err(|err| fail(format!("failed creating git alternates dir: {err}")))?;
        }
        let objects_line = format!("{}\n", real_git_dir.join("objects").display());
        std::fs::write(&alternates_path, objects_line)
            .map_err(|err| fail(format!("failed writing git alternates: {err}")))?;
        real_git_dir_opt = Some(real_git_dir);

        let head_out = run_git_cmd(&["rev-parse", "--verify", "HEAD"], workspace_dir, &[])
            .await
            .map_err(|err| fail(err.to_string()))?;
        if head_out.status.success() {
            let oid = String::from_utf8_lossy(&head_out.stdout).trim().to_owned();
            if !oid.is_empty() {
                let upd = run_git_cmd(
                    &[
                        "--git-dir",
                        &tmp_git_dir.to_string_lossy(),
                        "update-ref",
                        "refs/heads/salvage-base",
                        &oid,
                    ],
                    &tmp_dir,
                    &[],
                )
                .await
                .map_err(|err| fail(err.to_string()))?;
                if !upd.status.success() {
                    return Err(fail(format!(
                        "git update-ref salvage-base failed: {}",
                        String::from_utf8_lossy(&upd.stderr).trim()
                    )));
                }
                head_oid = Some(oid);
            }
        }
    }

    let worktree_index = tmp_dir.join("worktree.index");
    let wt_env = [
        ("GIT_DIR", tmp_git_dir.as_os_str()),
        ("GIT_WORK_TREE", workspace_dir.as_os_str()),
        ("GIT_INDEX_FILE", worktree_index.as_os_str()),
    ];
    let add_args: &[&str] = if is_git {
        &["add", "-A"]
    } else {
        &["add", "-A", "-f"]
    };
    let add_out = run_git_cmd(add_args, workspace_dir, &wt_env)
        .await
        .map_err(|err| fail(err.to_string()))?;
    if !add_out.status.success() {
        return Err(fail(format!(
            "git add failed during salvage: {}",
            String::from_utf8_lossy(&add_out.stderr).trim()
        )));
    }

    let tree_out = run_git_cmd(&["write-tree"], workspace_dir, &wt_env)
        .await
        .map_err(|err| fail(err.to_string()))?;
    if !tree_out.status.success() {
        return Err(fail(format!(
            "git write-tree failed during salvage: {}",
            String::from_utf8_lossy(&tree_out.stderr).trim()
        )));
    }
    let worktree_tree = String::from_utf8_lossy(&tree_out.stdout).trim().to_owned();

    let mut commit_env: Vec<(&str, &std::ffi::OsStr)> = vec![("GIT_DIR", tmp_git_dir.as_os_str())];
    commit_env.extend_from_slice(&author_env);
    let mut commit_args: Vec<&str> = vec!["commit-tree", &worktree_tree];
    if let Some(ref parent) = head_oid {
        commit_args.push("-p");
        commit_args.push(parent);
    }
    commit_args.push("-m");
    commit_args.push("epsilon sandbox salvage worktree");
    let commit_out = run_git_cmd(&commit_args, &tmp_dir, &commit_env)
        .await
        .map_err(|err| fail(err.to_string()))?;
    if !commit_out.status.success() {
        return Err(fail(format!(
            "git commit-tree failed during salvage: {}",
            String::from_utf8_lossy(&commit_out.stderr).trim()
        )));
    }
    let salvage_oid = String::from_utf8_lossy(&commit_out.stdout)
        .trim()
        .to_owned();

    let upd = run_git_cmd(
        &[
            "--git-dir",
            &tmp_git_dir.to_string_lossy(),
            "update-ref",
            "refs/heads/salvage",
            &salvage_oid,
        ],
        &tmp_dir,
        &[],
    )
    .await
    .map_err(|err| fail(err.to_string()))?;
    if !upd.status.success() {
        return Err(fail(format!(
            "git update-ref salvage failed: {}",
            String::from_utf8_lossy(&upd.stderr).trim()
        )));
    }

    let sym = run_git_cmd(
        &[
            "--git-dir",
            &tmp_git_dir.to_string_lossy(),
            "symbolic-ref",
            "HEAD",
            "refs/heads/salvage",
        ],
        &tmp_dir,
        &[],
    )
    .await
    .map_err(|err| fail(err.to_string()))?;
    if !sym.status.success() {
        return Err(fail(format!(
            "git symbolic-ref HEAD failed during salvage: {}",
            String::from_utf8_lossy(&sym.stderr).trim()
        )));
    }

    // Preserve distinct staged index contents when they differ from the working tree.
    if let Some(real_git_dir) = real_git_dir_opt {
        let real_index = real_git_dir.join("index");
        if real_index.is_file() {
            let staged_index = tmp_dir.join("staged.index");
            if std::fs::copy(&real_index, &staged_index).is_ok() {
                let idx_env = [
                    ("GIT_DIR", tmp_git_dir.as_os_str()),
                    ("GIT_INDEX_FILE", staged_index.as_os_str()),
                ];
                if let Ok(st_out) = run_git_cmd(&["write-tree"], &tmp_dir, &idx_env).await
                    && st_out.status.success()
                {
                    let staged_tree = String::from_utf8_lossy(&st_out.stdout).trim().to_owned();
                    if !staged_tree.is_empty() && staged_tree != worktree_tree {
                        let mut st_args = vec!["commit-tree", staged_tree.as_str()];
                        if let Some(ref parent) = head_oid {
                            st_args.push("-p");
                            st_args.push(parent);
                        }
                        st_args.push("-m");
                        st_args.push("epsilon sandbox salvage staged index");
                        if let Ok(st_commit) = run_git_cmd(&st_args, &tmp_dir, &commit_env).await
                            && st_commit.status.success()
                        {
                            let st_oid =
                                String::from_utf8_lossy(&st_commit.stdout).trim().to_owned();
                            let _ = run_git_cmd(
                                &[
                                    "--git-dir",
                                    &tmp_git_dir.to_string_lossy(),
                                    "update-ref",
                                    "refs/heads/salvage-index",
                                    &st_oid,
                                ],
                                &tmp_dir,
                                &[],
                            )
                            .await;
                        }
                    }
                }
            }
        }
    }

    let bundle_path = tmp_dir.join("salvage.bundle");
    let bundle_out = run_git_cmd(
        &[
            "--git-dir",
            &tmp_git_dir.to_string_lossy(),
            "bundle",
            "create",
            &bundle_path.to_string_lossy(),
            "HEAD",
            "--all",
        ],
        &tmp_dir,
        &[],
    )
    .await
    .map_err(|err| fail(err.to_string()))?;
    if !bundle_out.status.success() {
        return Err(fail(format!(
            "git bundle create failed during salvage: {}",
            String::from_utf8_lossy(&bundle_out.stderr).trim()
        )));
    }

    let bytes = std::fs::read(&bundle_path)
        .map_err(|err| fail(format!("failed reading exported salvage git bundle: {err}")))?;
    if !(bytes.starts_with(b"# v2 git bundle") || bytes.starts_with(b"# v3 git bundle")) {
        return Err(fail(
            "exported salvage git bundle failed header validation".to_owned(),
        ));
    }
    Ok(bytes)
}

async fn export_tar_zst(
    sandbox_dir: &Path,
    workspace_dir: &Path,
    workspace_path_str: &str,
    rng: &Arc<dyn RngSource>,
) -> CoreResult<Vec<u8>> {
    let fail = |reason: String| CoreError::DirtyWorkspace {
        path: workspace_path_str.to_owned(),
        reason,
    };
    let tmp_dir = sandbox_dir.join(format!(".salvage-tmp-{}", rng.next_id("sal")));
    std::fs::create_dir_all(&tmp_dir)
        .map_err(|err| fail(format!("failed creating salvage temp dir: {err}")))?;
    let _cleanup = TempDirGuard(tmp_dir.clone());

    let archive_path = tmp_dir.join("salvage.tar.zst");
    let safe_path = safe_env_path();
    let out = Command::new("tar")
        .env_clear()
        .env("PATH", &safe_path)
        .arg("--zstd")
        .arg("-cf")
        .arg(&archive_path)
        .arg("-C")
        .arg(workspace_dir)
        .arg(".")
        .output()
        .await
        .map_err(|err| fail(format!("failed running tar --zstd for salvage: {err}")))?;
    if !out.status.success() {
        return Err(fail(format!(
            "tar --zstd failed during salvage: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        )));
    }
    let bytes = std::fs::read(&archive_path)
        .map_err(|err| fail(format!("failed reading salvage tar.zst archive: {err}")))?;
    if bytes.is_empty() {
        return Err(fail("exported salvage tar.zst archive is empty".to_owned()));
    }
    Ok(bytes)
}

/// Seed a freshly provisioned local sandbox workspace (`target_dir`) from a worker's assigned
/// checkout (`source_dir`) so `RemoteExec` bash sees the assigned checkout in both `inherit` and
/// `worktree` modes while preserving full sandbox isolation (`PR-06`, `PR-08`, `BOX-08`).
pub async fn seed_local_sandbox_workspace(source_dir: &Path, target_dir: &Path) -> CoreResult<()> {
    if !source_dir.is_dir() {
        return Err(CoreError::NotFound(format!(
            "source workspace '{}' does not exist",
            source_dir.display()
        )));
    }
    if !target_dir.is_dir() {
        return Err(CoreError::NotFound(format!(
            "target local sandbox workspace '{}' does not exist",
            target_dir.display()
        )));
    }

    if source_dir.join(".git").exists() {
        let head_out = run_git_cmd(&["rev-parse", "--verify", "HEAD"], source_dir, &[]).await?;
        if head_out.status.success() {
            let head_oid = String::from_utf8_lossy(&head_out.stdout).trim().to_owned();
            let clone_out = run_git_cmd(
                &[
                    "clone",
                    "--local",
                    "--no-hardlinks",
                    "--no-checkout",
                    "--quiet",
                    "--",
                    &source_dir.to_string_lossy(),
                    &target_dir.to_string_lossy(),
                ],
                target_dir,
                &[],
            )
            .await?;
            if !clone_out.status.success() {
                return Err(CoreError::Io(format!(
                    "git clone into local sandbox failed: {}",
                    String::from_utf8_lossy(&clone_out.stderr).trim()
                )));
            }
            let co_out = run_git_cmd(
                &["checkout", "--quiet", "-B", "sandbox", &head_oid],
                target_dir,
                &[],
            )
            .await?;
            if !co_out.status.success() {
                return Err(CoreError::Io(format!(
                    "git checkout in local sandbox failed: {}",
                    String::from_utf8_lossy(&co_out.stderr).trim()
                )));
            }
            // Detach from host repo origin so sandbox commands cannot push back to host.
            let _ = run_git_cmd(&["remote", "remove", "origin"], target_dir, &[]).await;

            // Overlay any uncommitted working-tree changes/untracked files from `source_dir`
            // (preserving clean `git status` when `source_dir` itself is clean).
            let status_out = run_git_cmd(
                &["status", "--porcelain=v1", "-z", "-uall"],
                source_dir,
                &[],
            )
            .await?;
            if status_out.status.success() && !status_out.stdout.is_empty() {
                overlay_git_dirty_paths(source_dir, target_dir, &status_out.stdout)?;
            }
            return Ok(());
        }

        // Unborn Git repository (e.g. `git init` with no commits yet): initialize standalone repo
        // and copy any non-`.git` working files.
        let init_out = run_git_cmd(&["init", "--quiet"], target_dir, &[]).await?;
        if !init_out.status.success() {
            return Err(CoreError::Io(format!(
                "git init in local sandbox failed: {}",
                String::from_utf8_lossy(&init_out.stderr).trim()
            )));
        }
        copy_dir_contents_safe(source_dir, source_dir, target_dir)?;
        return Ok(());
    }

    copy_dir_contents_safe(source_dir, source_dir, target_dir)
}

fn overlay_git_dirty_paths(source_dir: &Path, target_dir: &Path, raw: &[u8]) -> CoreResult<()> {
    let source_canon =
        std::fs::canonicalize(source_dir).unwrap_or_else(|_| source_dir.to_path_buf());
    let mut parts = raw.split(|&b| b == 0);
    while let Some(entry) = parts.next() {
        if entry.len() < 4 {
            continue;
        }
        let x = entry[0];
        let y = entry[1];
        let rel_bytes = &entry[3..];
        let Ok(rel_str) = std::str::from_utf8(rel_bytes) else {
            continue;
        };
        let old_rel_opt = if matches!(x, b'R' | b'C') || matches!(y, b'R' | b'C') {
            parts.next().and_then(|b| std::str::from_utf8(b).ok())
        } else {
            None
        };
        if let Some(old_rel) = old_rel_opt
            && is_safe_relative_path(old_rel)
            && !source_dir.join(old_rel).exists()
        {
            let _ = std::fs::remove_file(target_dir.join(old_rel));
        }
        if !is_safe_relative_path(rel_str) {
            continue;
        }
        let src = source_dir.join(rel_str);
        let dst = target_dir.join(rel_str);
        match std::fs::symlink_metadata(&src) {
            Ok(meta) if meta.file_type().is_file() => {
                if let Some(parent) = dst.parent() {
                    std::fs::create_dir_all(parent).map_err(|err| {
                        CoreError::Io(format!("failed creating sandbox subdir: {err}"))
                    })?;
                }
                std::fs::copy(&src, &dst).map_err(|err| {
                    CoreError::Io(format!(
                        "failed copying '{}' into local sandbox: {err}",
                        src.display()
                    ))
                })?;
            }
            Ok(meta) if meta.file_type().is_symlink() => {
                if let Ok(resolved) = std::fs::canonicalize(&src)
                    && resolved.starts_with(&source_canon)
                    && resolved.is_file()
                {
                    if let Some(parent) = dst.parent() {
                        let _ = std::fs::create_dir_all(parent);
                    }
                    let _ = std::fs::copy(&resolved, &dst);
                }
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                let _ = std::fs::remove_file(&dst);
            }
            _ => {}
        }
    }
    Ok(())
}

fn is_safe_relative_path(rel: &str) -> bool {
    if rel.is_empty() || rel.starts_with('/') || rel.contains('\0') {
        return false;
    }
    for comp in Path::new(rel).components() {
        match comp {
            Component::Normal(seg) if seg != ".git" => {}
            Component::CurDir => {}
            _ => return false,
        }
    }
    true
}

fn copy_dir_contents_safe(root: &Path, src_dir: &Path, dst_dir: &Path) -> CoreResult<()> {
    let root_canon = std::fs::canonicalize(root).unwrap_or_else(|_| root.to_path_buf());
    let entries = std::fs::read_dir(src_dir).map_err(|err| {
        CoreError::Io(format!(
            "failed reading source dir '{}': {err}",
            src_dir.display()
        ))
    })?;
    for entry in entries {
        let entry = entry.map_err(|err| {
            CoreError::Io(format!(
                "failed reading entry in '{}': {err}",
                src_dir.display()
            ))
        })?;
        let name = entry.file_name();
        if name == ".git" {
            continue;
        }
        let src_path = entry.path();
        let dst_path = dst_dir.join(&name);
        let meta = std::fs::symlink_metadata(&src_path).map_err(|err| {
            CoreError::Io(format!("failed inspecting '{}': {err}", src_path.display()))
        })?;
        if meta.file_type().is_dir() {
            std::fs::create_dir_all(&dst_path).map_err(|err| {
                CoreError::Io(format!("failed creating '{}': {err}", dst_path.display()))
            })?;
            copy_dir_contents_safe(&root_canon, &src_path, &dst_path)?;
        } else if meta.file_type().is_file() {
            std::fs::copy(&src_path, &dst_path).map_err(|err| {
                CoreError::Io(format!(
                    "failed copying '{}' -> '{}': {err}",
                    src_path.display(),
                    dst_path.display()
                ))
            })?;
        } else if meta.file_type().is_symlink()
            && let Ok(resolved) = std::fs::canonicalize(&src_path)
            && resolved.starts_with(&root_canon)
            && resolved.is_file()
        {
            std::fs::copy(&resolved, &dst_path).map_err(|err| {
                CoreError::Io(format!(
                    "failed copying symlink target '{}' -> '{}': {err}",
                    resolved.display(),
                    dst_path.display()
                ))
            })?;
        }
    }
    Ok(())
}
