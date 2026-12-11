use std::collections::{BTreeMap, VecDeque};
use std::sync::Mutex;

use async_trait::async_trait;
use epsilon_core::{
    BashOutputEvent, BashRunRequest, BashRunResult, CoreError, CoreResult, ProcessRunner,
};
use epsilon_proto::{SessionId, TaskId, TaskInfo, TaskState};
use futures::channel::mpsc::UnboundedSender;

/// Scripted outcome for a single `FakeProcessRunner::run_bash` invocation.
#[derive(Debug, Clone)]
pub struct ScriptedBashOutcome {
    pub chunks: Vec<BashOutputEvent>,
    pub result: BashRunResult,
}

type BashHook = Box<dyn FnOnce(&BashRunRequest) + Send>;

struct QueuedBashOutcome {
    outcome: ScriptedBashOutcome,
    on_run: Option<BashHook>,
}

impl std::fmt::Debug for QueuedBashOutcome {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("QueuedBashOutcome")
            .field("outcome", &self.outcome)
            .field("has_hook", &self.on_run.is_some())
            .finish()
    }
}

#[derive(Debug, Default)]
struct FakeProcessState {
    scripted: VecDeque<QueuedBashOutcome>,
    invocations: Vec<BashRunRequest>,
    tasks: BTreeMap<TaskId, TaskInfo>,
    task_inputs: BTreeMap<TaskId, Vec<String>>,
    cancelled_sessions: Vec<SessionId>,
    next_task_seq: u64,
}

/// Deterministic process seam for scripted `bash` execution and background task tests (`PR-01`, `PR-03`).
#[derive(Debug, Default)]
pub struct FakeProcessRunner {
    state: Mutex<FakeProcessState>,
}

impl FakeProcessRunner {
    pub fn new() -> Self {
        Self::default()
    }

    /// Queue the next scripted foreground `bash` outcome.
    pub fn push_outcome(&self, outcome: ScriptedBashOutcome) {
        self.lock().scripted.push_back(QueuedBashOutcome {
            outcome,
            on_run: None,
        });
    }

    /// Queue the next scripted foreground `bash` outcome with a deterministic callback invoked
    /// while the command is running (for example to enqueue a mid-turn `steer` in `PR-10` tests).
    pub fn push_outcome_with_hook<F>(&self, outcome: ScriptedBashOutcome, on_run: F)
    where
        F: FnOnce(&BashRunRequest) + Send + 'static,
    {
        self.lock().scripted.push_back(QueuedBashOutcome {
            outcome,
            on_run: Some(Box::new(on_run)),
        });
    }

    /// Inspect all recorded `BashRunRequest`s in invocation order.
    pub fn invocations(&self) -> Vec<BashRunRequest> {
        self.lock().invocations.clone()
    }

    /// Inspect all session IDs for which `cancel_foreground` was invoked.
    pub fn cancelled_sessions(&self) -> Vec<SessionId> {
        self.lock().cancelled_sessions.clone()
    }

    /// Inspect recorded stdin lines delivered to a background task.
    pub fn task_inputs(&self, task_id: &TaskId) -> Vec<String> {
        self.lock()
            .task_inputs
            .get(task_id)
            .cloned()
            .unwrap_or_default()
    }

    /// Transition a simulated background task to `Exited`.
    pub fn finish_task(
        &self,
        task_id: &TaskId,
        exit_code: i32,
        finished_at_ms: u64,
    ) -> CoreResult<TaskInfo> {
        let mut guard = self.lock();
        let task = guard
            .tasks
            .get_mut(task_id)
            .ok_or_else(|| CoreError::NotFound(format!("task '{task_id}'")))?;
        task.state = TaskState::Exited { exit_code };
        task.finished_at_ms = Some(finished_at_ms);
        Ok(task.clone())
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, FakeProcessState> {
        self.state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }
}

#[async_trait]
impl ProcessRunner for FakeProcessRunner {
    async fn run_bash(
        &self,
        req: BashRunRequest,
        output_tx: Option<UnboundedSender<BashOutputEvent>>,
    ) -> CoreResult<BashRunResult> {
        let queued = {
            let mut guard = self.lock();
            guard.invocations.push(req.clone());
            let queued = guard.scripted.pop_front().ok_or_else(|| {
                CoreError::Process(
                    "no scripted bash outcome queued in FakeProcessRunner".to_owned(),
                )
            })?;
            if let Some(ref task) = queued.outcome.result.backgrounded_task {
                guard.tasks.insert(task.id.clone(), task.clone());
            }
            queued
        };
        if let Some(hook) = queued.on_run {
            hook(&req);
        }
        if let Some(tx) = output_tx {
            for chunk in queued.outcome.chunks {
                let _ = tx.unbounded_send(chunk);
            }
        }
        Ok(queued.outcome.result)
    }

    async fn spawn_background(&self, req: BashRunRequest) -> CoreResult<TaskInfo> {
        let mut guard = self.lock();
        guard.next_task_seq += 1;
        let id = TaskId::from(format!("task-{}", guard.next_task_seq));
        let info = TaskInfo {
            id: id.clone(),
            session_id: req.session_id.clone(),
            command: req.command.clone(),
            cwd: req.cwd.clone(),
            state: TaskState::Running,
            started_at_ms: 0,
            finished_at_ms: None,
            log_path: Some(format!("/tmp/{id}.log")),
        };
        guard.invocations.push(req);
        guard.tasks.insert(id, info.clone());
        Ok(info)
    }

    async fn task_status(&self, task_id: &TaskId) -> CoreResult<TaskInfo> {
        self.lock()
            .tasks
            .get(task_id)
            .cloned()
            .ok_or_else(|| CoreError::NotFound(format!("task '{task_id}'")))
    }

    async fn send_input(&self, task_id: &TaskId, input: &str) -> CoreResult<()> {
        let mut guard = self.lock();
        if !guard.tasks.contains_key(task_id) {
            return Err(CoreError::NotFound(format!("task '{task_id}'")));
        }
        guard
            .task_inputs
            .entry(task_id.clone())
            .or_default()
            .push(input.to_owned());
        Ok(())
    }

    async fn kill_task(&self, task_id: &TaskId) -> CoreResult<()> {
        let mut guard = self.lock();
        let task = guard
            .tasks
            .get_mut(task_id)
            .ok_or_else(|| CoreError::NotFound(format!("task '{task_id}'")))?;
        task.state = TaskState::Killed;
        Ok(())
    }

    async fn cancel_foreground(&self, session_id: &SessionId) -> CoreResult<bool> {
        let mut guard = self.lock();
        guard.cancelled_sessions.push(session_id.clone());
        Ok(true)
    }
}
