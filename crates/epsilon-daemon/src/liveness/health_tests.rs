use super::*;

// Hold sampler commands until the test explicitly delivers a sample. Drop the
// receiver first so shutdown never waits on the single-slot test queue.
struct Harness {
    commands: mpsc::Receiver<SamplerCommand>,
    registry: ProcessWatchdogRegistry,
}

impl Harness {
    fn new(home: &Path) -> Self {
        let (cmd_tx, commands) = mpsc::sync_channel(1);
        Self {
            commands,
            registry: ProcessWatchdogRegistry {
                home_dir: home.to_owned(),
                forensics_dir: home.join("forensics"),
                guard: KillSafetyGuard::for_current_process(None),
                cgroup_mgr: Arc::new(CgroupV2Manager::non_cgroup()),
                active_tasks: Arc::new(ActiveTasksStore::new(home)),
                shm_slot: Arc::default(),
                shared: Arc::default(),
                sampler: DedicatedSamplerThread {
                    cmd_tx,
                    handle: Mutex::new(None),
                },
                watchdog_mode: WatchdogMode::Observe,
                enforcement_mode: EnforcementMode::Observe,
                max_snooze_extensions: SubprocessWatchdogConfig::default().max_snooze_extensions,
            },
        }
    }

    fn register(&self, key: &str, sample: &AgentHealthSnapshot) -> Arc<str> {
        let pid = sample.active_pid.unwrap();
        self.registry.register_task(SupervisedTaskRegistration {
            task_key: key.to_owned(),
            session_id: sample.session_id.clone(),
            task_id: sample.task_id.clone(),
            root: ProcessIdentity {
                pid,
                start_token: 1,
            },
            root_pgid: pid as i32,
            cwd: String::new(),
            proc_tag: key.to_owned(),
            cgroup_path: None,
            foreground_non_interactive: sample.task_id.is_none(),
            foreground_wait_ms: None,
            daemon_stdin_pipe: None,
            started_at_ms: 0,
            max_wall_ms: None,
        });
        let SamplerCommand::RegisterTask(_, registration) = self.commands.try_recv().unwrap()
        else {
            panic!("expected registration");
        };
        registration
    }

    fn publish(&self, registration: &Arc<str>, sample: &AgentHealthSnapshot) {
        self.registry
            .shared
            .lock()
            .unwrap()
            .publish_health(registration, Box::new(sample.clone()));
    }
}

fn sample(session: &str, task: Option<&str>, pid: u32) -> AgentHealthSnapshot {
    serde_json::from_value(serde_json::json!({
        "session_id": session, "task_id": task, "active_pid": pid,
        "tier": "active", "confidence": "high", "completeness": "full",
        "updated_at_ms": 1, "elapsed_ms": 1,
    }))
    .unwrap()
}

#[test]
fn unregister_fences_late_health_even_with_a_full_queue_and_reused_key() {
    let dir = tempfile::tempdir().unwrap();
    let sampler = Harness::new(dir.path());
    let registry = &sampler.registry;
    let old = sample("session", Some("task"), 1);
    let sid = &old.session_id;
    let registration = sampler.register("key", &old);
    sampler.publish(&registration, &old);
    assert_eq!(registry.snapshot_health(sid).as_ref(), Some(&old));

    registry.update_task_output("key", 0, 0, String::new());
    registry.unregister_task("key", sid, None);
    assert!(registry.snapshot_health(sid).is_none());
    assert!(registry.list_health().is_empty());
    sampler.publish(&registration, &old);
    assert!(registry.snapshot_health(sid).is_none());
    assert!(registry.list_health().is_empty());
    assert!(matches!(
        sampler.commands.try_recv(),
        Ok(SamplerCommand::UpdateOutput { .. })
    ));

    let new = sample("session", Some("task"), 2);
    let replacement = sampler.register("key", &new);
    sampler.publish(&replacement, &new);
    sampler.publish(&registration, &old);
    assert_eq!(registry.snapshot_health(sid).as_ref(), Some(&new));
    assert_eq!(registry.list_health(), vec![new]);
}

#[test]
fn unregister_preserves_latest_live_sibling_across_promotion_and_sessions() {
    let dir = tempfile::tempdir().unwrap();
    let sampler = Harness::new(dir.path());
    let registry = &sampler.registry;
    let other = sample("b", Some("other"), 1);
    let background = sample("a", Some("sibling"), 2);
    let foreground = sample("a", None, 3);
    let sid = &foreground.session_id;
    let other_key = sampler.register("other", &other);
    let background_key = sampler.register("bg", &background);
    let foreground_key = sampler.register("fg", &foreground);
    sampler.publish(&other_key, &other);
    sampler.publish(&foreground_key, &foreground);
    sampler.publish(&background_key, &background);
    sampler.publish(&foreground_key, &foreground);
    assert_eq!(
        registry.list_health(),
        vec![foreground.clone(), other.clone()]
    );

    // Reap while the latest sample is still the pre-promotion one without a TaskId.
    registry.promote_task_to_background("fg", TaskId::from("promoted"));
    registry.unregister_task("fg", sid, None);
    sampler.publish(&foreground_key, &sample("a", Some("promoted"), 3));
    assert_eq!(registry.snapshot_health(sid).as_ref(), Some(&background));
    assert_eq!(registry.list_health(), vec![background, other.clone()]);

    registry.unregister_task("bg", sid, None);
    assert!(registry.snapshot_health(sid).is_none());
    assert_eq!(registry.list_health(), vec![other]);
}

#[test]
fn unregister_distinguishes_foreground_tasks_without_task_ids() {
    let dir = tempfile::tempdir().unwrap();
    let sampler = Harness::new(dir.path());
    let registry = &sampler.registry;
    let first = sample("session", None, 1);
    let second = sample("session", None, 2);
    let sid = &first.session_id;
    let first_key = sampler.register("first", &first);
    let second_key = sampler.register("second", &second);
    sampler.publish(&first_key, &first);
    sampler.publish(&second_key, &second);

    registry.unregister_task("first", sid, None);
    sampler.publish(&first_key, &first);
    assert_eq!(registry.snapshot_health(sid).as_ref(), Some(&second));
    assert!(matches!(
        sampler.commands.try_recv(),
        Ok(SamplerCommand::UnregisterTask { .. })
    ));

    let promoted = sample("session", Some("promoted"), 2);
    registry.promote_task_to_background("second", TaskId::from("promoted"));
    sampler.publish(&second_key, &promoted);
    assert_eq!(registry.list_health(), vec![promoted]);
    registry.unregister_task("second", sid, None);
    assert!(registry.list_health().is_empty());
}
