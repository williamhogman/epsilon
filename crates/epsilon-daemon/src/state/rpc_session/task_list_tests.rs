use epsilon_core::{BashOutputEvent, BashRunRequest, BashRunResult, ProcessRunner};
use epsilon_proto::{RpcRequest, SandboxHandle};
use futures::channel::mpsc::UnboundedSender;

use super::*;
use crate::compute_rpc::{SandboxSessionBinding, SessionSandboxEntry};
use crate::{DaemonConfig, MultiProviderModelClient};

fn task(id: &str, session: &str, state: TaskState) -> TaskInfo {
    TaskInfo {
        id: id.into(),
        session_id: session.into(),
        command: "build".into(),
        cwd: "/".into(),
        state,
        started_at_ms: 0,
        finished_at_ms: None,
        log_path: None,
    }
}

#[derive(Default)]
struct Runner {
    listed: Vec<TaskInfo>,
    fresh: Vec<TaskInfo>,
    lookups: StdMutex<Vec<TaskId>>,
    record_on_lookup: StdMutex<Option<(std::sync::Weak<DaemonState>, TaskInfo)>>,
}

#[async_trait::async_trait]
impl ProcessRunner for Runner {
    async fn list_tasks(&self, session: Option<&SessionId>) -> Vec<TaskInfo> {
        self.listed
            .iter()
            .filter(|t| session.is_none_or(|sid| sid == &t.session_id))
            .cloned()
            .collect()
    }

    async fn task_status(&self, id: &TaskId) -> CoreResult<TaskInfo> {
        self.lookups.lock().unwrap().push(id.clone());
        if let Some((state, update)) = self.record_on_lookup.lock().unwrap().as_ref()
            && &update.id == id
        {
            state.upgrade().unwrap().record_task(update.clone());
        }
        self.fresh
            .iter()
            .find(|t| &t.id == id)
            .cloned()
            .ok_or_else(|| CoreError::NotFound(id.to_string()))
    }

    async fn run_bash(
        &self,
        _: BashRunRequest,
        _: Option<UnboundedSender<BashOutputEvent>>,
    ) -> CoreResult<BashRunResult> {
        unreachable!()
    }
    async fn spawn_background(&self, _: BashRunRequest) -> CoreResult<TaskInfo> {
        unreachable!()
    }
    async fn send_input(&self, _: &TaskId, _: &str) -> CoreResult<()> {
        unreachable!()
    }
    async fn kill_task(&self, _: &TaskId) -> CoreResult<()> {
        unreachable!()
    }
    async fn cancel_foreground(&self, _: &SessionId) -> CoreResult<bool> {
        unreachable!()
    }
}

async fn init(home: &std::path::Path, runner: Arc<Runner>) -> Arc<DaemonState> {
    let config = DaemonConfig::for_home_dir(home)
        .with_model(Arc::new(MultiProviderModelClient::new(None, None)))
        .with_process(runner);
    DaemonState::initialize(config).await.unwrap().0
}

#[tokio::test]
async fn running_filters_before_refresh_then_rechecks_host_and_sandbox_results() {
    use TaskState::{Exited, Killed, Running};

    let home = tempfile::tempdir().unwrap();
    let live = task("live", "one", Running);
    let other = task("other", "two", Running);
    let remote = task("remote", "one", Running);
    let cached = task("cached", "one", Running);
    let host = Arc::new(Runner {
        listed: vec![
            live.clone(),
            other.clone(),
            task("done", "one", Killed),
            task("exiting", "one", Running),
        ],
        fresh: vec![
            live.clone(),
            other.clone(),
            task("exiting", "one", Exited { exit_code: 0 }),
        ],
        ..Runner::default()
    });
    let state = init(home.path(), host.clone()).await;
    state.record_task(cached.clone());
    state.record_task(task("done", "one", Running));
    state.record_task(task("remote-done", "one", Running));
    state.record_task(task("other", "one", Running));
    state.record_task(task("live", "one", Killed));

    let sandbox = Arc::new(Runner {
        listed: vec![
            remote.clone(),
            task("remote-done", "one", Killed),
            task("moving", "one", Running),
        ],
        fresh: vec![remote.clone(), task("moving", "two", Running)],
        ..Runner::default()
    });
    let handle: SandboxHandle = serde_json::from_value(json!({
        "id":"box", "name":"box", "provider":"fake", "state":"running",
        "attachment":"remote_exec", "workspace_path":"/"
    }))
    .unwrap();
    state.session_sandboxes.lock().unwrap().insert(
        "one".into(),
        SessionSandboxEntry::Bound(SandboxSessionBinding {
            handle,
            runner: sandbox.clone(),
            workspace_fs: state.fs.clone(),
        }),
    );

    let reply = state
        .handle_request(RpcRequest::new(
            1u64,
            "task.list",
            json!({
                "session_id":"one", "running":true
            }),
        ))
        .await;
    assert_eq!(
        reply.result(),
        Some(&json!({"tasks":[cached, live, remote]}))
    );
    let ids = |runner: &Runner| {
        runner
            .lookups
            .lock()
            .unwrap()
            .iter()
            .map(ToString::to_string)
            .collect::<Vec<_>>()
    };
    assert_eq!(
        ids(&host),
        ["cached", "exiting", "live", "moving", "remote"]
    );
    assert_eq!(ids(&sandbox), ["cached", "moving", "remote"]);

    let all = state.rpc_task_list(json!({"running":true})).await.unwrap();
    assert_eq!(
        all,
        json!({"tasks":[cached, live, task("moving", "two", Running), other, remote]})
    );
}

#[tokio::test]
async fn task_list_defaults_and_schedule_parameters_stay_compatible() {
    let home = tempfile::tempdir().unwrap();
    let state = init(home.path(), Arc::new(Runner::default())).await;
    let a = task("a", "one", TaskState::Exited { exit_code: 0 });
    let b = task("b", "two", TaskState::Running);
    state.record_task(b.clone());
    state.record_task(a.clone());
    for params in [Value::Null, json!({}), json!({"running":false})] {
        assert_eq!(
            state.rpc_task_list(params).await.unwrap(),
            json!({"tasks":[a,b]})
        );
    }
    assert_eq!(
        state
            .rpc_task_list(json!({"session_id":"one"}))
            .await
            .unwrap(),
        json!({"tasks":[a]})
    );
    assert_eq!(
        state
            .rpc_task_list(json!({"session_id":"one","running":true}))
            .await
            .unwrap(),
        json!({"tasks":[]})
    );
    for params in [
        json!({"running":"true"}),
        json!({"running":1}),
        json!({"running":null}),
        json!({"running":true,"typo":true}),
        json!({"running":true,"session_id":1}),
    ] {
        assert_eq!(
            state.rpc_task_list(params).await.unwrap_err().code,
            RpcError::INVALID_PARAMS
        );
    }
    // schedule.list still uses the exact strict params of legacy task.list.
    let legacy = state
        .rpc_schedule_list(json!({"running":true}))
        .await
        .unwrap_err();
    assert_eq!(
        legacy,
        RpcError::new(
            RpcError::INVALID_PARAMS,
            "invalid params: unknown field `running`, expected `session_id`"
        )
    );
}

#[tokio::test]
async fn missing_status_does_not_resurrect_a_task_completed_during_lookup() {
    use TaskState::{Killed, Running};

    let home = tempfile::tempdir().unwrap();
    let fresh = task("fresh", "one", Running);
    let unknown = task("unknown", "one", Running);
    let host = Arc::new(Runner {
        listed: vec![fresh.clone()],
        fresh: vec![fresh.clone()],
        ..Runner::default()
    });
    let state = init(home.path(), host.clone()).await;
    state.record_task(task("fresh", "one", Killed));
    state.record_task(unknown.clone());
    // The failed lookup races with teardown or a change in session scope.
    for update in [task("gone", "one", Killed), task("gone", "two", Running)] {
        state.record_task(task("gone", "one", Running));
        *host.record_on_lookup.lock().unwrap() = Some((Arc::downgrade(&state), update));
        let reply = state
            .rpc_task_list(json!({"running":true,"session_id":"one"}))
            .await
            .unwrap();
        assert_eq!(reply, json!({"tasks":[fresh, unknown]}));
    }
}
