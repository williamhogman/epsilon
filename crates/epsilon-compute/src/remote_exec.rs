//! `RemoteProcessRunner` implementing [`ProcessRunner`] over [`SandboxExecTransport`]
//! (`epsilon-compute-v1`, `PR-04`, `PR-08`).

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex as StdMutex};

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

const MAX_COLLECTED_TAIL_BYTES: usize = 256 * 1024;

#[derive(Debug, Clone)]
struct RemoteTaskRecord {
    exec_id: String,
    info: TaskInfo,
}

/// Host-side [`ProcessRunner`] adapter executing `bash` commands inside a remote sandbox via
/// [`SandboxExecTransport`], keeping session state and LLM keys strictly on the trusted host.
pub struct RemoteProcessRunner {
    transport: Arc<dyn SandboxExecTransport>,
    sandbox_id: String,
    workspace_path: String,
    default_timeout_ms: u64,
    clock: Arc<dyn Clock>,
    rng: Arc<dyn RngSource>,
    foreground: StdMutex<BTreeMap<SessionId, String>>,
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
            clock,
            rng,
            foreground: StdMutex::new(BTreeMap::new()),
            tasks: Arc::new(StdMutex::new(BTreeMap::new())),
        }
    }

    /// Return the sandbox identifier bound to this runner.
    pub fn sandbox_id(&self) -> &str {
        &self.sandbox_id
    }

    /// Return the remote workspace root path inside the sandbox.
    pub fn workspace_path(&self) -> &str {
        &self.workspace_path
    }

    fn lock_fg(&self) -> std::sync::MutexGuard<'_, BTreeMap<SessionId, String>> {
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

#[async_trait]
impl ProcessRunner for RemoteProcessRunner {
    async fn run_bash(
        &self,
        req: BashRunRequest,
        output_tx: Option<UnboundedSender<BashOutputEvent>>,
    ) -> CoreResult<BashRunResult> {
        if req.background {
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
        let cwd = if req.cwd.trim().is_empty() {
            self.workspace_path.clone()
        } else {
            req.cwd.clone()
        };

        self.lock_fg()
            .insert(req.session_id.clone(), exec_id.clone());

        let (chunk_tx, mut chunk_rx) = mpsc::unbounded::<SandboxExecChunk>();
        let forward_tx = output_tx;
        let collector = tokio::spawn(async move {
            let mut collected = String::new();
            let mut truncated = false;
            while let Some(chunk) = chunk_rx.next().await {
                let decoded = BASE64_STANDARD
                    .decode(chunk.data_b64.as_bytes())
                    .unwrap_or_default();
                let text = String::from_utf8_lossy(&decoded).into_owned();
                if let Some(ref tx) = forward_tx {
                    let channel = match chunk.stream {
                        SandboxExecOutputStream::Stdout => StreamChannel::Stdout,
                        SandboxExecOutputStream::Stderr => StreamChannel::Stderr,
                    };
                    let _ = tx.unbounded_send(BashOutputEvent {
                        channel,
                        chunk: text.clone(),
                    });
                }
                if collected.len() + text.len() <= MAX_COLLECTED_TAIL_BYTES {
                    collected.push_str(&text);
                } else {
                    truncated = true;
                    let remain = MAX_COLLECTED_TAIL_BYTES.saturating_sub(collected.len());
                    if remain > 0 {
                        let mut cut = remain.min(text.len());
                        while cut > 0 && !text.is_char_boundary(cut) {
                            cut -= 1;
                        }
                        collected.push_str(&text[..cut]);
                    }
                }
            }
            (collected, truncated)
        });

        let stdin_open = req.stdin_open.unwrap_or(false);
        let exec_req = SandboxExecRequest {
            id: self.sandbox_id.clone(),
            exec_id: exec_id.clone(),
            command: req.command,
            cwd,
            env: req.env,
            timeout_ms: Some(req.wait_ms.unwrap_or(self.default_timeout_ms)),
            stdin_open,
        };

        let exec_res = self.transport.exec(exec_req, Some(chunk_tx)).await;
        self.lock_fg().remove(&req.session_id);

        let (tail_output, truncated) = collector.await.unwrap_or_default();
        let outcome = exec_res?;
        let cancelled = outcome.signal.is_some() && !outcome.timed_out;

        Ok(BashRunResult {
            exit_code: if outcome.signal.is_some() {
                None
            } else {
                Some(outcome.exit_code)
            },
            tail_output,
            truncated,
            spilled_log_path: None,
            backgrounded_task: None,
            cancelled,
            direnv_notice: None,
        })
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
        let info = TaskInfo {
            id: task_id.clone(),
            session_id: req.session_id.clone(),
            command: req.command.clone(),
            cwd: cwd.clone(),
            state: TaskState::Running,
            started_at_ms: now_ms,
            finished_at_ms: None,
            log_path: None,
        };

        Self::lock_tasks(&self.tasks).insert(
            task_id.clone(),
            RemoteTaskRecord {
                exec_id: exec_id.clone(),
                info: info.clone(),
            },
        );

        let transport = Arc::clone(&self.transport);
        let tasks = Arc::clone(&self.tasks);
        let clock = Arc::clone(&self.clock);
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

        tokio::spawn(async move {
            let outcome = transport.exec(exec_req, None).await;
            let finished_ms = clock.now_ms();
            let mut guard = Self::lock_tasks(&tasks);
            if let Some(entry) = guard.get_mut(&task_id_bg)
                && entry.info.state != TaskState::Killed
            {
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
        let exec_id = Self::lock_tasks(&self.tasks)
            .get(task_id)
            .map(|entry| entry.exec_id.clone())
            .ok_or_else(|| CoreError::NotFound(format!("remote sandbox task '{task_id}'")))?;
        let _ = self
            .transport
            .exec_cancel(&self.sandbox_id, &exec_id, SandboxSignal::Kill)
            .await?;
        let finished_ms = self.clock.now_ms();
        let mut guard = Self::lock_tasks(&self.tasks);
        if let Some(entry) = guard.get_mut(task_id) {
            entry.info.state = TaskState::Killed;
            entry.info.finished_at_ms = Some(finished_ms);
        }
        Ok(())
    }

    async fn cancel_foreground(&self, session_id: &SessionId) -> CoreResult<bool> {
        let exec_id = self.lock_fg().get(session_id).cloned();
        let Some(exec_id) = exec_id else {
            return Ok(false);
        };
        self.transport
            .exec_cancel(&self.sandbox_id, &exec_id, SandboxSignal::Term)
            .await
    }
}
