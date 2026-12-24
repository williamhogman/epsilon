//! `RemoteProcessRunner` implementing [`ProcessRunner`] over [`SandboxExecTransport`]
//! (`epsilon-compute-v1`, `PR-03`, `PR-04`, `PR-08`).

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex as StdMutex};
use std::time::Duration;

use async_trait::async_trait;
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use epsilon_core::{
    BashOutputEvent, BashRunRequest, BashRunResult, Clock, CoreError, CoreResult, ProcessRunner,
    RngSource, SandboxExecTransport,
};
use epsilon_proto::{
    SandboxExecChunk, SandboxExecOutputStream, SandboxExecRequest, SandboxSignal, SessionId,
    StreamChannel, TaskId, TaskInfo, TaskState,
};
use futures::StreamExt;
use futures::channel::mpsc::{self, UnboundedSender};
use tokio::fs::{File, OpenOptions};
use tokio::io::AsyncWriteExt;
use tokio::sync::{Mutex as AsyncMutex, Notify, watch};

const DEFAULT_SPILL_THRESHOLD_BYTES: usize = 24 * 1024;
const MAX_COLLECTED_TAIL_BYTES: usize = 256 * 1024;
const KILL_REAP_RETRY_MS: u64 = 200;
const KILL_REAP_TIMEOUT: Duration = Duration::from_secs(5);
const FG_CANCEL_GRACE: Duration = Duration::from_millis(300);

/// Callback invoked whenever a daemon-supervised remote sandbox background task exits naturally or
/// fails (explicitly killed tasks suppress natural exit wake-up callbacks, matching
/// `OsProcessRunner` semantics in `PR-03`).
pub type TaskExitCallback = Arc<dyn Fn(TaskInfo) + Send + Sync>;

#[derive(Clone)]
struct RemoteForegroundHandle {
    exec_id: String,
    cancel_notify: Arc<Notify>,
    cancelled: Arc<AtomicBool>,
}

struct RemoteTaskRecord {
    exec_id: String,
    info: TaskInfo,
    killed: Arc<AtomicBool>,
    done_rx: watch::Receiver<bool>,
}

struct RemoteOutputCapture {
    raw_prefix: Vec<u8>,
    tail_buf: String,
    total_bytes: usize,
    spill_threshold_bytes: usize,
    truncated: bool,
    log_path: Option<String>,
    log_file: Option<File>,
    spilled: bool,
}

impl RemoteOutputCapture {
    fn new(log_path: Option<String>, spill_threshold_bytes: usize) -> Self {
        Self {
            raw_prefix: Vec::new(),
            tail_buf: String::new(),
            total_bytes: 0,
            spill_threshold_bytes,
            truncated: false,
            log_path,
            log_file: None,
            spilled: false,
        }
    }

    async fn append_bytes(&mut self, raw: &[u8]) {
        if raw.is_empty() {
            return;
        }
        self.total_bytes = self.total_bytes.saturating_add(raw.len());

        if let Some(ref mut file) = self.log_file {
            if file.write_all(raw).await.is_ok() {
                let _ = file.flush().await;
            }
        } else if self.log_path.is_some() && self.total_bytes > self.spill_threshold_bytes {
            if self.activate_log_file().await
                && let Some(ref mut file) = self.log_file
                && file.write_all(raw).await.is_ok()
            {
                let _ = file.flush().await;
            }
        } else {
            self.raw_prefix.extend_from_slice(raw);
        }

        let text = String::from_utf8_lossy(raw);
        self.tail_buf.push_str(&text);
        if self.tail_buf.len() > MAX_COLLECTED_TAIL_BYTES {
            let keep_from = self.tail_buf.len().saturating_sub(MAX_COLLECTED_TAIL_BYTES);
            let mut cut = keep_from;
            while cut < self.tail_buf.len() && !self.tail_buf.is_char_boundary(cut) {
                cut += 1;
            }
            self.tail_buf.drain(..cut);
        }
        if self.total_bytes > self.spill_threshold_bytes {
            self.truncated = true;
        }
    }

    async fn activate_log_file(&mut self) -> bool {
        // Never reopen with `.truncate(true)` if output was already spilled (even if
        // `flush_and_close()` already closed `self.log_file` during a `wait_ms` promotion race).
        if self.spilled || self.log_file.is_some() {
            return true;
        }
        let Some(ref path_str) = self.log_path else {
            return false;
        };
        let path = Path::new(path_str);
        if let Some(parent) = path.parent()
            && !parent.as_os_str().is_empty()
            && tokio::fs::create_dir_all(parent).await.is_err()
        {
            return false;
        }
        let mut opts = OpenOptions::new();
        opts.create(true).write(true).truncate(true);
        #[cfg(unix)]
        {
            opts.mode(0o600);
        }
        let Ok(mut file) = opts.open(path).await else {
            return false;
        };
        if !self.raw_prefix.is_empty() {
            if file.write_all(&self.raw_prefix).await.is_err() || file.flush().await.is_err() {
                return false;
            }
            self.raw_prefix.clear();
        }
        self.log_file = Some(file);
        self.spilled = true;
        true
    }

    async fn flush_and_close(&mut self) {
        if let Some(mut file) = self.log_file.take() {
            let _ = file.flush().await;
        }
    }

    fn snapshot_result(&self) -> (String, bool, Option<String>) {
        let log_path = if self.spilled {
            self.log_path.clone()
        } else {
            None
        };
        (self.tail_buf.clone(), self.truncated, log_path)
    }
}

/// Host-side [`ProcessRunner`] adapter executing `bash` commands inside a remote sandbox via
/// [`SandboxExecTransport`], keeping session state and LLM keys strictly on the trusted host.
///
/// Supports bounded foreground output with complete host-side spill logs (`BOX-07`, `PR-03`),
/// `wait_ms` auto-backgrounding promotion (`BOX-06`), supervised background tasks with host log
/// capture and reactive exit callbacks (`BOX-04`), and synchronous kill-and-reap teardown
/// (`BOX-05`).
pub struct RemoteProcessRunner {
    transport: Arc<dyn SandboxExecTransport>,
    sandbox_id: String,
    workspace_path: String,
    default_timeout_ms: u64,
    spill_threshold_bytes: usize,
    logs_dir: Option<PathBuf>,
    exit_callback: Option<TaskExitCallback>,
    clock: Arc<dyn Clock>,
    rng: Arc<dyn RngSource>,
    foreground: StdMutex<BTreeMap<SessionId, RemoteForegroundHandle>>,
    tasks: Arc<StdMutex<BTreeMap<TaskId, RemoteTaskRecord>>>,
}

impl RemoteProcessRunner {
    /// Construct a new remote process runner bound to `sandbox_id` and `workspace_path`.
    pub fn new(
        transport: Arc<dyn SandboxExecTransport>,
        sandbox_id: impl Into<String>,
        workspace_path: impl Into<String>,
        default_timeout_ms: u64,
        clock: Arc<dyn Clock>,
        rng: Arc<dyn RngSource>,
    ) -> Self {
        Self {
            transport,
            sandbox_id: sandbox_id.into(),
            workspace_path: workspace_path.into(),
            default_timeout_ms,
            spill_threshold_bytes: DEFAULT_SPILL_THRESHOLD_BYTES,
            logs_dir: None,
            exit_callback: None,
            clock,
            rng,
            foreground: StdMutex::new(BTreeMap::new()),
            tasks: Arc::new(StdMutex::new(BTreeMap::new())),
        }
    }

    /// Configure the host directory where complete untruncated spill logs and background task logs
    /// are persisted (`BOX-04`, `BOX-07`).
    pub fn with_logs_dir(mut self, logs_dir: impl Into<PathBuf>) -> Self {
        self.logs_dir = Some(logs_dir.into());
        self
    }

    /// Register a callback invoked whenever a supervised background task exits naturally or fails
    /// (`BOX-04`, `PR-03`).
    pub fn with_exit_callback(mut self, callback: TaskExitCallback) -> Self {
        self.exit_callback = Some(callback);
        self
    }

    /// Configure the byte threshold above which foreground stdout/stderr spills verbatim to disk.
    pub fn with_spill_threshold_bytes(mut self, bytes: usize) -> Self {
        self.spill_threshold_bytes = bytes;
        self
    }

    /// Return the sandbox identifier bound to this runner.
    pub fn sandbox_id(&self) -> &str {
        &self.sandbox_id
    }

    /// Return the remote workspace root path inside the sandbox.
    pub fn workspace_path(&self) -> &str {
        &self.workspace_path
    }

    /// Snapshot all known supervised background tasks (optionally filtered by `session_id`).
    pub fn list_tasks_sync(&self, session_id: Option<&SessionId>) -> Vec<TaskInfo> {
        Self::lock_tasks(&self.tasks)
            .values()
            .filter(|rec| session_id.is_none_or(|sid| &rec.info.session_id == sid))
            .map(|rec| rec.info.clone())
            .collect()
    }

    fn log_path_for(&self, stem: &str) -> Option<String> {
        self.logs_dir.as_ref().map(|dir| {
            let safe = sanitize_filename_component(stem);
            dir.join(format!("{safe}.log"))
                .to_string_lossy()
                .into_owned()
        })
    }

    fn lock_fg(&self) -> std::sync::MutexGuard<'_, BTreeMap<SessionId, RemoteForegroundHandle>> {
        self.foreground
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    fn lock_tasks(
        tasks: &Arc<StdMutex<BTreeMap<TaskId, RemoteTaskRecord>>>,
    ) -> std::sync::MutexGuard<'_, BTreeMap<TaskId, RemoteTaskRecord>> {
        tasks
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }
}

fn sanitize_filename_component(raw: &str) -> String {
    let cleaned: String = raw
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.') {
                c
            } else {
                '_'
            }
        })
        .take(96)
        .collect();
    if cleaned.is_empty() {
        "remote".to_owned()
    } else {
        cleaned
    }
}

fn finalize_remote_task_completion(
    tasks: &Arc<StdMutex<BTreeMap<TaskId, RemoteTaskRecord>>>,
    task_id: &TaskId,
    killed: &AtomicBool,
    outcome: CoreResult<epsilon_proto::SandboxExecResult>,
    finished_ms: u64,
) -> Option<TaskInfo> {
    let mut guard = RemoteProcessRunner::lock_tasks(tasks);
    let entry = guard.get_mut(task_id)?;
    if killed.load(Ordering::SeqCst) || entry.info.state != TaskState::Running {
        entry.info.finished_at_ms.get_or_insert(finished_ms);
        return None;
    }
    match outcome {
        Ok(res) => {
            entry.info.state = if res.timed_out || res.signal.is_some() {
                TaskState::Killed
            } else {
                TaskState::Exited {
                    exit_code: res.exit_code,
                }
            };
        }
        Err(err) => {
            entry.info.state = TaskState::Failed {
                message: err.to_string(),
            };
        }
    }
    entry.info.finished_at_ms = Some(finished_ms);
    Some(entry.info.clone())
}

#[async_trait]
impl ProcessRunner for RemoteProcessRunner {
    async fn run_bash(
        &self,
        req: BashRunRequest,
        output_tx: Option<UnboundedSender<BashOutputEvent>>,
    ) -> CoreResult<BashRunResult> {
        if req.background {
            drop(output_tx);
            let task = self.spawn_background(req).await?;
            return Ok(BashRunResult {
                exit_code: None,
                tail_output: String::new(),
                truncated: false,
                spilled_log_path: task.log_path.clone(),
                backgrounded_task: Some(task),
                cancelled: false,
                direnv_notice: None,
            });
        }

        let exec_id = self.rng.next_id("exec");
        let started_at_ms = self.clock.now_ms();
        let cwd = if req.cwd.trim().is_empty() {
            self.workspace_path.clone()
        } else {
            req.cwd.clone()
        };
        let wait_ms = req.wait_ms.unwrap_or(self.default_timeout_ms);
        let spill_log_path = self.log_path_for(&format!(
            "remote-{}-{}-{}",
            req.session_id.as_str(),
            req.call_id,
            exec_id
        ));

        let cancel_notify = Arc::new(Notify::new());
        let cancelled = Arc::new(AtomicBool::new(false));
        self.lock_fg().insert(
            req.session_id.clone(),
            RemoteForegroundHandle {
                exec_id: exec_id.clone(),
                cancel_notify: Arc::clone(&cancel_notify),
                cancelled: Arc::clone(&cancelled),
            },
        );

        let (chunk_tx, mut chunk_rx) = mpsc::unbounded::<SandboxExecChunk>();
        let live_tx = Arc::new(StdMutex::new(output_tx));
        let capture = Arc::new(AsyncMutex::new(RemoteOutputCapture::new(
            spill_log_path,
            self.spill_threshold_bytes,
        )));

        let collector_live = Arc::clone(&live_tx);
        let collector_capture = Arc::clone(&capture);
        let collector = tokio::spawn(async move {
            while let Some(chunk) = chunk_rx.next().await {
                let decoded = BASE64_STANDARD
                    .decode(chunk.data_b64.as_bytes())
                    .unwrap_or_default();
                if decoded.is_empty() {
                    continue;
                }
                {
                    let guard = collector_live
                        .lock()
                        .unwrap_or_else(|poisoned| poisoned.into_inner());
                    if let Some(ref tx) = *guard {
                        let channel = match chunk.stream {
                            SandboxExecOutputStream::Stdout => StreamChannel::Stdout,
                            SandboxExecOutputStream::Stderr => StreamChannel::Stderr,
                        };
                        let _ = tx.unbounded_send(BashOutputEvent {
                            channel,
                            chunk: String::from_utf8_lossy(&decoded).into_owned(),
                        });
                    }
                }
                collector_capture.lock().await.append_bytes(&decoded).await;
            }
        });

        // Do NOT forward `wait_ms` into `SandboxExecRequest.timeout_ms`: `wait_ms` is the
        // foreground-to-background promotion threshold, NEVER a kill timeout (`BOX-06`).
        let stdin_open = epsilon_core::should_open_bash_stdin(&req);
        let exec_req = SandboxExecRequest {
            id: self.sandbox_id.clone(),
            exec_id: exec_id.clone(),
            command: req.command.clone(),
            cwd: cwd.clone(),
            env: req.env,
            timeout_ms: None,
            stdin_open,
        };

        let transport = Arc::clone(&self.transport);
        let exec_capture = Arc::clone(&capture);
        let mut exec_handle = tokio::spawn(async move {
            let res = transport.exec(exec_req, Some(chunk_tx)).await;
            let _ = collector.await;
            exec_capture.lock().await.flush_and_close().await;
            res
        });

        let wait_cancel = cancel_notify.notified();
        tokio::pin!(wait_cancel);
        wait_cancel.as_mut().enable();

        let sleep_fut = tokio::time::sleep(Duration::from_millis(wait_ms));
        tokio::pin!(sleep_fut);

        enum FgSelect {
            Cancelled,
            Completed(Result<CoreResult<epsilon_proto::SandboxExecResult>, tokio::task::JoinError>),
            Backgrounded,
        }

        let selected = if cancelled.load(Ordering::SeqCst) {
            FgSelect::Cancelled
        } else {
            tokio::select! {
                biased;
                () = &mut wait_cancel => FgSelect::Cancelled,
                res = &mut exec_handle => FgSelect::Completed(res),
                () = &mut sleep_fut => FgSelect::Backgrounded,
            }
        };

        match selected {
            FgSelect::Cancelled => {
                self.lock_fg().remove(&req.session_id);
                let _ = live_tx
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner())
                    .take();
                let _ = self
                    .transport
                    .exec_cancel(&self.sandbox_id, &exec_id, SandboxSignal::Term)
                    .await;
                if tokio::time::timeout(FG_CANCEL_GRACE, &mut exec_handle)
                    .await
                    .is_err()
                {
                    let _ = self
                        .transport
                        .exec_cancel(&self.sandbox_id, &exec_id, SandboxSignal::Kill)
                        .await;
                    let _ = tokio::time::timeout(KILL_REAP_TIMEOUT, &mut exec_handle).await;
                }
                let (tail_output, truncated, spilled_log_path) =
                    capture.lock().await.snapshot_result();
                Ok(BashRunResult {
                    exit_code: None,
                    tail_output,
                    truncated,
                    spilled_log_path,
                    backgrounded_task: None,
                    cancelled: true,
                    direnv_notice: None,
                })
            }
            FgSelect::Completed(join_res) => {
                self.lock_fg().remove(&req.session_id);
                let _ = live_tx
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner())
                    .take();
                let outcome = join_res.map_err(|err| {
                    CoreError::Process(format!("remote bash exec task panicked: {err}"))
                })??;
                let (tail_output, truncated, spilled_log_path) =
                    capture.lock().await.snapshot_result();
                let was_cancelled = cancelled.load(Ordering::SeqCst)
                    || (outcome.signal.is_some() && !outcome.timed_out);
                Ok(BashRunResult {
                    exit_code: if outcome.signal.is_some() {
                        None
                    } else {
                        Some(outcome.exit_code)
                    },
                    tail_output,
                    truncated,
                    spilled_log_path,
                    backgrounded_task: None,
                    cancelled: was_cancelled,
                    direnv_notice: None,
                })
            }
            FgSelect::Backgrounded => {
                // Promote running command into a daemon-supervised background Task (`BOX-06`,
                // `PR-03`) without killing or interrupting the sandbox process!
                self.lock_fg().remove(&req.session_id);
                let _ = live_tx
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner())
                    .take();

                let (tail_so_far, truncated, log_path) = {
                    let mut cap = capture.lock().await;
                    cap.activate_log_file().await;
                    cap.snapshot_result()
                };

                let task_id = TaskId::from(self.rng.next_id("task"));
                let info = TaskInfo {
                    id: task_id.clone(),
                    session_id: req.session_id.clone(),
                    command: req.command.clone(),
                    cwd,
                    state: TaskState::Running,
                    started_at_ms,
                    finished_at_ms: None,
                    log_path: log_path.clone(),
                };
                let killed = Arc::new(AtomicBool::new(false));
                let (done_tx, done_rx) = watch::channel(false);
                Self::lock_tasks(&self.tasks).insert(
                    task_id.clone(),
                    RemoteTaskRecord {
                        exec_id,
                        info: info.clone(),
                        killed: Arc::clone(&killed),
                        done_rx,
                    },
                );

                let tasks = Arc::clone(&self.tasks);
                let clock = Arc::clone(&self.clock);
                let exit_cb = self.exit_callback.clone();
                let task_id_bg = task_id.clone();
                tokio::spawn(async move {
                    let outcome = match exec_handle.await {
                        Ok(res) => res,
                        Err(err) => Err(CoreError::Process(format!(
                            "promoted remote task join error: {err}"
                        ))),
                    };
                    let finished_ms = clock.now_ms();
                    let completed_info = finalize_remote_task_completion(
                        &tasks,
                        &task_id_bg,
                        &killed,
                        outcome,
                        finished_ms,
                    );
                    let _ = done_tx.send(true);
                    if let (Some(done_info), Some(cb)) = (completed_info, exit_cb) {
                        cb(done_info);
                    }
                });

                Ok(BashRunResult {
                    exit_code: None,
                    tail_output: tail_so_far,
                    truncated,
                    spilled_log_path: log_path,
                    backgrounded_task: Some(info),
                    cancelled: false,
                    direnv_notice: None,
                })
            }
        }
    }

    async fn spawn_background(&self, req: BashRunRequest) -> CoreResult<TaskInfo> {
        let task_id = TaskId::from(self.rng.next_id("task"));
        let exec_id = self.rng.next_id("exec");
        let cwd = if req.cwd.trim().is_empty() {
            self.workspace_path.clone()
        } else {
            req.cwd.clone()
        };
        let now_ms = self.clock.now_ms();
        let raw_log_path = self.log_path_for(&format!("task-{}", task_id.as_str()));
        let capture = Arc::new(AsyncMutex::new(RemoteOutputCapture::new(
            raw_log_path,
            self.spill_threshold_bytes,
        )));
        let log_path = {
            let mut cap = capture.lock().await;
            if cap.activate_log_file().await {
                cap.log_path.clone()
            } else {
                None
            }
        };

        let info = TaskInfo {
            id: task_id.clone(),
            session_id: req.session_id.clone(),
            command: req.command.clone(),
            cwd: cwd.clone(),
            state: TaskState::Running,
            started_at_ms: now_ms,
            finished_at_ms: None,
            log_path,
        };

        let killed = Arc::new(AtomicBool::new(false));
        let (done_tx, done_rx) = watch::channel(false);

        Self::lock_tasks(&self.tasks).insert(
            task_id.clone(),
            RemoteTaskRecord {
                exec_id: exec_id.clone(),
                info: info.clone(),
                killed: Arc::clone(&killed),
                done_rx,
            },
        );

        let transport = Arc::clone(&self.transport);
        let tasks = Arc::clone(&self.tasks);
        let clock = Arc::clone(&self.clock);
        let exit_cb = self.exit_callback.clone();
        let sandbox_id = self.sandbox_id.clone();
        let task_id_bg = task_id.clone();
        let stdin_open = epsilon_core::should_open_bash_stdin(&req);
        let exec_req = SandboxExecRequest {
            id: sandbox_id,
            exec_id,
            command: req.command,
            cwd,
            env: req.env,
            timeout_ms: None,
            stdin_open,
        };

        let (chunk_tx, mut chunk_rx) = mpsc::unbounded::<SandboxExecChunk>();
        let collector_capture = Arc::clone(&capture);
        let collector = tokio::spawn(async move {
            while let Some(chunk) = chunk_rx.next().await {
                let decoded = BASE64_STANDARD
                    .decode(chunk.data_b64.as_bytes())
                    .unwrap_or_default();
                if !decoded.is_empty() {
                    collector_capture.lock().await.append_bytes(&decoded).await;
                }
            }
        });

        tokio::spawn(async move {
            let outcome = transport.exec(exec_req, Some(chunk_tx)).await;
            let _ = collector.await;
            capture.lock().await.flush_and_close().await;
            let finished_ms = clock.now_ms();
            let completed_info =
                finalize_remote_task_completion(&tasks, &task_id_bg, &killed, outcome, finished_ms);
            let _ = done_tx.send(true);
            if let (Some(done_info), Some(cb)) = (completed_info, exit_cb) {
                cb(done_info);
            }
        });

        Ok(info)
    }

    async fn task_status(&self, task_id: &TaskId) -> CoreResult<TaskInfo> {
        Self::lock_tasks(&self.tasks)
            .get(task_id)
            .map(|entry| entry.info.clone())
            .ok_or_else(|| CoreError::NotFound(format!("remote sandbox task '{task_id}'")))
    }

    async fn send_input(&self, task_id: &TaskId, input: &str) -> CoreResult<()> {
        let exec_id = Self::lock_tasks(&self.tasks)
            .get(task_id)
            .map(|entry| entry.exec_id.clone())
            .ok_or_else(|| CoreError::NotFound(format!("remote sandbox task '{task_id}'")))?;
        self.transport
            .exec_stdin(&self.sandbox_id, &exec_id, input.as_bytes(), false)
            .await
    }

    async fn kill_task(&self, task_id: &TaskId) -> CoreResult<()> {
        let finished_ms = self.clock.now_ms();
        let (exec_id, mut done_rx) = {
            let mut guard = Self::lock_tasks(&self.tasks);
            let entry = guard
                .get_mut(task_id)
                .ok_or_else(|| CoreError::NotFound(format!("remote sandbox task '{task_id}'")))?;
            entry.killed.store(true, Ordering::SeqCst);
            if entry.info.state == TaskState::Running {
                entry.info.state = TaskState::Killed;
                entry.info.finished_at_ms.get_or_insert(finished_ms);
            }
            (entry.exec_id.clone(), entry.done_rx.clone())
        };

        let _ = self
            .transport
            .exec_cancel(&self.sandbox_id, &exec_id, SandboxSignal::Kill)
            .await?;

        // Wait until the remote exec task has actually terminated and been reaped so no work can
        // continue after `kill_task` / `swarm.kill` reports success (`BOX-05`).
        if !*done_rx.borrow()
            && tokio::time::timeout(
                Duration::from_millis(KILL_REAP_RETRY_MS),
                done_rx.wait_for(|&done| done),
            )
            .await
            .is_err()
        {
            let _ = self
                .transport
                .exec_cancel(&self.sandbox_id, &exec_id, SandboxSignal::Kill)
                .await;
            let _ = tokio::time::timeout(KILL_REAP_TIMEOUT, done_rx.wait_for(|&done| done)).await;
        }
        Ok(())
    }

    async fn cancel_foreground(&self, session_id: &SessionId) -> CoreResult<bool> {
        let handle = self.lock_fg().get(session_id).cloned();
        let Some(handle) = handle else {
            return Ok(false);
        };
        handle.cancelled.store(true, Ordering::SeqCst);
        handle.cancel_notify.notify_waiters();
        self.transport
            .exec_cancel(&self.sandbox_id, &handle.exec_id, SandboxSignal::Term)
            .await
    }

    async fn list_tasks(&self, session_id: Option<&SessionId>) -> Vec<TaskInfo> {
        self.list_tasks_sync(session_id)
    }

    fn has_running_tasks_sync(&self, session_id: Option<&SessionId>) -> bool {
        Self::lock_tasks(&self.tasks).values().any(|entry| {
            entry.info.state == TaskState::Running
                && session_id.is_none_or(|sid| &entry.info.session_id == sid)
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn activate_log_file_after_spill_and_close_preserves_spilled_log_bytes() {
        let dir = tempfile::tempdir().expect("tempdir");
        let log_path = dir.path().join("spill-race.log");
        let mut capture =
            RemoteOutputCapture::new(Some(log_path.to_string_lossy().into_owned()), 1024);

        let chunk1 = vec![b'A'; 512];
        let chunk2 = vec![b'B'; 1024];
        let chunk3 = vec![b'C'; 512];
        capture.append_bytes(&chunk1).await;
        capture.append_bytes(&chunk2).await;
        capture.append_bytes(&chunk3).await;
        assert!(capture.spilled, "output beyond threshold must spill");
        assert!(
            capture.log_file.is_some(),
            "spill file must be open before close"
        );

        // Simulate `exec_handle` completing and calling `flush_and_close()` before the
        // `FgSelect::Backgrounded` promotion path calls `activate_log_file()`.
        capture.flush_and_close().await;
        assert!(capture.log_file.is_none());
        assert!(capture.spilled);

        assert!(
            capture.activate_log_file().await,
            "activate_log_file must report active for an already-spilled log"
        );
        let (_tail, truncated, reported_path) = capture.snapshot_result();
        assert!(truncated);
        assert_eq!(
            reported_path.as_deref(),
            Some(log_path.to_string_lossy().as_ref())
        );

        let mut expected = Vec::with_capacity(2048);
        expected.extend_from_slice(&chunk1);
        expected.extend_from_slice(&chunk2);
        expected.extend_from_slice(&chunk3);
        let on_disk = std::fs::read(&log_path).expect("read spilled log");
        assert_eq!(
            on_disk, expected,
            "activate_log_file MUST NOT truncate an already-spilled closed log file"
        );
    }
}
