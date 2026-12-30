use std::collections::{BTreeMap, VecDeque};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use epsilon_core::{
    AddWorkerRequest, AgentLoop, AgentLoopConfig, AgentRuntimeDeps, BashOutputEvent,
    BashRunRequest, BashRunResult, COORDINATOR_NAME, Clock, CoreError, CoreResult,
    CreateSwarmConfig, CronExpr, DEFAULT_MAX_TURN_ITERATIONS, DirtyStatus, DiscoveryConfig,
    ModelClient, ModelEventStream, ModelMessageRole, ModelPart, ModelRequest, ModelStreamEvent,
    ProcessRunner, SalvageReport, Scheduler, SchedulerTrigger, SessionTree, SwarmDeps,
    SwarmManager, SwarmPromptContext, SystemPromptInput, ToolRegistry, WakeUpMode,
    WorkspaceBackend, WorkspaceFs, WorkspaceHandle, build_system_prompt, detect_image_mime,
    discover_context, encode_base64, parse_mentions,
};
use epsilon_proto::{
    CoreTool, DaemonEvent, EntryKind, McpServerHealth, McpServerInfo, McpTransportKind,
    MemberState, ModelConfig, PromptMode, SessionId, SessionState, StreamChannel, SwarmId,
    SystemNoticeKind, TaskId, TaskInfo, TaskState, TokenUsage, ToolCall, WorkspaceMode,
};
use epsilon_sim::{
    FakeFs, FakeModelClient, FakeProcessRunner, FakeWorkspaceBackend, ScriptedBashOutcome,
    SeededRng, VirtualClock,
};
use futures::StreamExt;
use futures::channel::mpsc::UnboundedSender;
use futures::channel::oneshot;
use serde_json::json;

struct SimHarness {
    clock: Arc<VirtualClock>,
    fs: Arc<FakeFs>,
    process: Arc<FakeProcessRunner>,
    model: Arc<FakeModelClient>,
    deps: AgentRuntimeDeps,
}

fn make_deps(seed: u64, start_ms: u64) -> SimHarness {
    let clock = Arc::new(VirtualClock::new(start_ms));
    let rng = Arc::new(SeededRng::new(seed));
    let fs = Arc::new(FakeFs::new());
    let process = Arc::new(FakeProcessRunner::new());
    let model = Arc::new(FakeModelClient::new());
    let deps = AgentRuntimeDeps {
        clock: clock.clone(),
        rng,
        fs: fs.clone(),
        process: process.clone(),
        model: model.clone(),
    };
    SimHarness {
        clock,
        fs,
        process,
        model,
        deps,
    }
}

fn minimal_png_bytes() -> Vec<u8> {
    vec![0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A, 0x00, 0x00]
}

fn minimal_jpeg_bytes() -> Vec<u8> {
    vec![0xFF, 0xD8, 0xFF, 0xE0, 0x00, 0x10]
}

fn minimal_gif_bytes() -> Vec<u8> {
    b"GIF89a\x01\x00\x01\x00".to_vec()
}

fn minimal_webp_bytes() -> Vec<u8> {
    b"RIFF\x10\x00\x00\x00WEBPVP8 ".to_vec()
}

#[test]
fn fake_clock_advance_saturates_without_wrapping() {
    let clock = VirtualClock::new(u64::MAX - 5);
    assert_eq!(clock.advance(10), u64::MAX);
    assert_eq!(clock.now_ms(), u64::MAX);
    assert_eq!(clock.advance(100), u64::MAX);
    assert_eq!(clock.now_ms(), u64::MAX);
}

#[tokio::test]
async fn fake_fs_default_initializes_root_dir() {
    let fs = FakeFs::default();
    assert!(fs.exists("/").await.unwrap());
    assert_eq!(fs.list_dir("/").await.unwrap(), Vec::<String>::new());
}

#[tokio::test]
async fn fake_process_runner_registers_backgrounded_task() {
    let proc = FakeProcessRunner::new();
    let task_id = TaskId::from("bg-auto-1");
    let bg_info = TaskInfo {
        id: task_id.clone(),
        session_id: SessionId::from("sess-bg"),
        command: "cargo build --release".to_owned(),
        cwd: "/work/repo".to_owned(),
        state: TaskState::Running,
        started_at_ms: 1_000,
        finished_at_ms: None,
        log_path: Some("/tmp/bg-auto-1.log".to_owned()),
    };
    proc.push_outcome(ScriptedBashOutcome {
        chunks: Vec::new(),
        result: BashRunResult {
            exit_code: None,
            tail_output: "Compiling...".to_owned(),
            truncated: false,
            spilled_log_path: Some("/tmp/bg-auto-1.log".to_owned()),
            backgrounded_task: Some(bg_info),
            cancelled: false,
            direnv_notice: None,
        },
    });

    let res = proc
        .run_bash(
            epsilon_core::BashRunRequest {
                session_id: SessionId::from("sess-bg"),
                call_id: "call-bg".to_owned(),
                command: "cargo build --release".to_owned(),
                cwd: "/work/repo".to_owned(),
                env: BTreeMap::new(),
                wait_ms: Some(1_000),
                background: false,
                direnv_mode: None,
                stdin_open: None,
            },
            None,
        )
        .await
        .unwrap();
    assert!(res.backgrounded_task.is_some());

    let status = proc.task_status(&task_id).await.unwrap();
    assert_eq!(status.state, TaskState::Running);
    let finished = proc.finish_task(&task_id, 0, 5_000).unwrap();
    assert_eq!(finished.state, TaskState::Exited { exit_code: 0 });
}

#[test]
fn base64_rfc4648_vectors() {
    assert_eq!(encode_base64(b""), "");
    assert_eq!(encode_base64(b"f"), "Zg==");
    assert_eq!(encode_base64(b"fo"), "Zm8=");
    assert_eq!(encode_base64(b"foo"), "Zm9v");
    assert_eq!(encode_base64(b"foob"), "Zm9vYg==");
    assert_eq!(encode_base64(b"fooba"), "Zm9vYmE=");
    assert_eq!(encode_base64(b"foobar"), "Zm9vYmFy");
}

#[tokio::test]
async fn discovery_agents_order_skills_metadata_only_prompts_and_system_prompt() {
    let fs = FakeFs::new();
    fs.write_bytes("/home/dev/.config/epsilon/AGENTS.md", b"GLOBAL RULES")
        .await
        .unwrap();
    fs.write_bytes("/work/AGENTS.md", b"PARENT RULES")
        .await
        .unwrap();
    fs.write_bytes("/work/repo/AGENTS.md", b"REPO RULES")
        .await
        .unwrap();
    fs.write_bytes("/work/repo/crates/app/AGENTS.md", b"CWD RULES")
        .await
        .unwrap();

    // Global skill + workspace override skill (secret body MUST NEVER enter system prompt).
    fs.write_bytes(
        "/home/dev/.config/epsilon/skills/rust-check/SKILL.md",
        b"---\nname: rust-check\ndescription: Global rust skill\n---\nSECRET_GLOBAL_BODY_DO_NOT_LEAK",
    )
    .await
    .unwrap();
    fs.write_bytes(
        "/work/repo/.epsilon/skills/rust-check/SKILL.md",
        b"---\nname: rust-check\ndescription: Workspace rust verification skill\n---\nSECRET_WORKSPACE_BODY_DO_NOT_LEAK",
    )
    .await
    .unwrap();
    fs.write_bytes(
        "/work/repo/.epsilon/skills/deploy/SKILL.md",
        b"# Deploy Skill\n\nDeploy release artifacts safely.\n\nSECRET_DEPLOY_STEPS_BODY",
    )
    .await
    .unwrap();

    // Prompt templates (global + workspace override).
    fs.write_bytes(
        "/home/dev/.config/epsilon/prompts/review.md",
        b"Global review prompt",
    )
    .await
    .unwrap();
    fs.write_bytes(
        "/work/repo/.epsilon/prompts/review.md",
        b"Workspace review prompt",
    )
    .await
    .unwrap();
    fs.write_bytes(
        "/work/repo/.epsilon/prompts/fix.md",
        b"Fix failing tests carefully.",
    )
    .await
    .unwrap();

    let cfg = DiscoveryConfig::new("/home/dev/.config/epsilon", "/work/repo")
        .with_cwd("/work/repo/crates/app");
    let bundle = discover_context(&fs, &cfg).await.unwrap();

    // Exact deterministic AGENTS.md order: global -> ancestors -> workspace root -> cwd.
    let agent_paths: Vec<&str> = bundle.agents_docs.iter().map(|d| d.path.as_str()).collect();
    assert_eq!(
        agent_paths,
        vec![
            "/home/dev/.config/epsilon/AGENTS.md",
            "/work/AGENTS.md",
            "/work/repo/AGENTS.md",
            "/work/repo/crates/app/AGENTS.md",
        ]
    );

    // Skills sorted by name; global skills cannot be shadowed by repo-local `.epsilon/skills` ([D85]).
    assert_eq!(bundle.skills.len(), 2);
    assert_eq!(bundle.skills[0].name, "deploy");
    assert_eq!(
        bundle.skills[0].description,
        "Deploy release artifacts safely."
    );
    assert_eq!(bundle.skills[1].name, "rust-check");
    assert_eq!(bundle.skills[1].description, "Global rust skill");
    assert_eq!(
        bundle.skills[1].path,
        "/home/dev/.config/epsilon/skills/rust-check/SKILL.md"
    );

    // Prompts exposed as /<name>, workspace overrides global.
    assert_eq!(bundle.prompts.len(), 2);
    assert_eq!(
        bundle.find_prompt("/review").unwrap().content,
        "Workspace review prompt"
    );
    assert_eq!(bundle.find_prompt("fix").unwrap().command, "/fix");

    let mcp_servers = vec![
        McpServerInfo {
            name: "zeta".to_owned(),
            description: "Zeta search server".to_owned(),
            transport: McpTransportKind::StreamableHttp,
            health: McpServerHealth::Healthy,
        },
        McpServerInfo {
            name: "alpha".to_owned(),
            description: "Alpha docs server".to_owned(),
            transport: McpTransportKind::Stdio,
            health: McpServerHealth::Healthy,
        },
    ];
    let swarm_ctx = SwarmPromptContext {
        swarm_id: SwarmId::from("swarm-1"),
        agent_name: "maker-1".to_owned(),
    };

    let sys_prompt = build_system_prompt(&SystemPromptInput {
        workspace_path: "/work/repo",
        discovery: &bundle,
        mcp_servers: &mcp_servers,
        swarm: Some(&swarm_ctx),
        extra_instructions: Some("Stay concise."),
    });

    // Strictly two core tools listed, plus CLI helpers (`epsilon patch`, `epsilon board post --file -`).
    assert!(sys_prompt.contains("- `bash`:"));
    assert!(sys_prompt.contains("- `view_image`:"));
    assert!(!sys_prompt.contains("- `read`:"));
    assert!(!sys_prompt.contains("- `edit`:"));
    assert!(sys_prompt.contains("`epsilon patch`"));
    assert!(sys_prompt.contains("`epsilon board post --file -`"));
    assert!(sys_prompt.contains("`epsilon send`"));
    assert!(sys_prompt.contains("`epsilon tree`"));
    assert!(sys_prompt.contains("`epsilon spawn`"));
    assert!(sys_prompt.contains("`epsilon digest`"));
    assert!(sys_prompt.contains("`epsilon wait`"));
    assert!(sys_prompt.contains("`epsilon agent`"));
    assert!(sys_prompt.contains("`epsilon mcp`"));
    assert!(sys_prompt.contains("`epsilon task`"));
    assert!(sys_prompt.contains("`epsilon schedule`"));
    assert!(sys_prompt.contains("`epsilon board`"));
    assert!(!sys_prompt.contains("`epsilon swarm`"));

    // Skill metadata present, full bodies NEVER dumped into base system prompt (ADR 0006).
    assert!(sys_prompt.contains("global:rust-check"));
    assert!(sys_prompt.contains("Global rust skill"));
    assert!(!sys_prompt.contains("Workspace rust verification skill"));
    assert!(!sys_prompt.contains("SECRET_WORKSPACE_BODY_DO_NOT_LEAK"));
    assert!(!sys_prompt.contains("SECRET_GLOBAL_BODY_DO_NOT_LEAK"));
    assert!(!sys_prompt.contains("SECRET_DEPLOY_STEPS_BODY"));

    // MCP servers sorted deterministically (alpha before zeta).
    let alpha_pos = sys_prompt.find("- `alpha`: Alpha docs server").unwrap();
    let zeta_pos = sys_prompt.find("- `zeta`: Zeta search server").unwrap();
    assert!(alpha_pos < zeta_pos);
}

async fn run_solo_scenario(seed: u64) -> (String, Vec<DaemonEvent>, usize) {
    let SimHarness {
        clock,
        fs,
        process,
        model,
        deps,
    } = make_deps(seed, 1_700_000_000_000);
    fs.write_bytes("/work/repo/AGENTS.md", b"Always verify.")
        .await
        .unwrap();
    fs.write_bytes("/work/repo/ui.png", &minimal_png_bytes())
        .await
        .unwrap();

    let discovery = discover_context(
        fs.as_ref(),
        &DiscoveryConfig::new("/home/dev/.config/epsilon", "/work/repo"),
    )
    .await
    .unwrap();
    let sys_prompt = build_system_prompt(&SystemPromptInput {
        workspace_path: "/work/repo",
        discovery: &discovery,
        mcp_servers: &[],
        swarm: None,
        extra_instructions: None,
    });

    let mut cfg = AgentLoopConfig::new(
        "/state/sessions/solo.jsonl",
        "/work/repo",
        "/state/logs",
        "/run/epsilon.sock",
    );
    cfg.system_instruction = Some(sys_prompt);

    let mut agent = AgentLoop::create(
        deps,
        cfg,
        None,
        "epsilon",
        ModelConfig::new("gemini-2.5-pro"),
        Some("solo-replay".to_owned()),
    )
    .await
    .unwrap();

    let (ev_tx, mut ev_rx) = futures::channel::mpsc::unbounded();
    agent.set_event_sink(Some(ev_tx));

    // Turn 1: emits thought + bash + view_image tool calls.
    model.push_turn(vec![
        Ok(ModelStreamEvent::ThoughtDelta {
            text: "Inspect build and UI.".to_owned(),
            thought_signature: Some("sig-t1==".to_owned()),
        }),
        Ok(ModelStreamEvent::ToolCall(ToolCall {
            id: "c1".to_owned(),
            tool: CoreTool::Bash,
            arguments: json!({ "command": "cargo test" }),
            thought_signature: Some("sig-c1==".to_owned()),
        })),
        Ok(ModelStreamEvent::ToolCall(ToolCall {
            id: "c2".to_owned(),
            tool: CoreTool::ViewImage,
            arguments: json!({ "path": "ui.png" }),
            thought_signature: Some("sig-c2==".to_owned()),
        })),
        Ok(ModelStreamEvent::Done {
            usage: Some(TokenUsage {
                prompt_tokens: 100,
                cached_tokens: 20,
                thought_tokens: 15,
                output_tokens: 10,
                total_tokens: 145,
            }),
            finish_reason: Some("STOP".to_owned()),
        }),
    ]);

    process.push_outcome(ScriptedBashOutcome {
        chunks: vec![BashOutputEvent {
            channel: StreamChannel::Stdout,
            chunk: "all tests passed\n".to_owned(),
        }],
        result: BashRunResult {
            exit_code: Some(0),
            tail_output: "all tests passed\n".to_owned(),
            truncated: false,
            spilled_log_path: None,
            backgrounded_task: None,
            cancelled: false,
            direnv_notice: None,
        },
    });

    // Turn 2: final answer after tool results.
    model.push_turn(vec![
        Ok(ModelStreamEvent::TextDelta {
            text: "Tests pass and UI screenshot looks clean.".to_owned(),
            thought_signature: Some("sig-final==".to_owned()),
        }),
        Ok(ModelStreamEvent::Done {
            usage: Some(TokenUsage {
                prompt_tokens: 160,
                cached_tokens: 40,
                thought_tokens: 5,
                output_tokens: 12,
                total_tokens: 217,
            }),
            finish_reason: Some("STOP".to_owned()),
        }),
    ]);

    // Turn 3: compaction summary.
    model.push_turn(vec![
        Ok(ModelStreamEvent::TextDelta {
            text: "Goal: verified build & UI screenshot.".to_owned(),
            thought_signature: None,
        }),
        Ok(ModelStreamEvent::Done {
            usage: None,
            finish_reason: Some("STOP".to_owned()),
        }),
    ]);

    clock.advance(250);
    let summary = agent
        .submit_prompt("Verify tests and inspect ui.png", PromptMode::Normal)
        .await
        .unwrap();
    assert_eq!(summary.model_turns, 2, "replay seed={seed}");
    assert_eq!(summary.tool_calls_executed, 2, "replay seed={seed}");

    clock.advance(500);
    agent.compact(Some("verification")).await.unwrap();

    let jsonl = fs
        .read_to_string("/state/sessions/solo.jsonl")
        .await
        .unwrap();
    let mut events = Vec::new();
    while let Ok(ev) = ev_rx.try_recv() {
        events.push(ev);
    }
    (jsonl, events, model.requests().len())
}

#[tokio::test]
async fn pr01_solo_agent_loop_double_run_byte_identical() {
    let seed = 0x5EED_0001u64;
    let (jsonl_a, events_a, reqs_a) = run_solo_scenario(seed).await;
    let (jsonl_b, events_b, reqs_b) = run_solo_scenario(seed).await;

    assert_eq!(
        jsonl_a, jsonl_b,
        "PR-01 replay seed={seed}: JSONL logs must be byte-identical"
    );
    assert_eq!(
        events_a, events_b,
        "PR-01 replay seed={seed}: DaemonEvent sequence must be identical"
    );
    assert_eq!(reqs_a, reqs_b, "PR-01 replay seed={seed}");

    // Distinct seed yields distinct IDs.
    let (jsonl_c, _, _) = run_solo_scenario(seed + 1).await;
    assert_ne!(jsonl_a, jsonl_c, "PR-01 replay seed={seed}");
}

async fn run_swarm_scenario(seed: u64) -> (String, String, String, Vec<SchedulerTrigger>) {
    let clock = Arc::new(VirtualClock::new(1_700_000_000_000));
    let rng = Arc::new(SeededRng::new(seed));
    let fs = Arc::new(FakeFs::new());
    let ws = Arc::new(FakeWorkspaceBackend::new());

    let deps = SwarmDeps {
        clock: clock.clone(),
        rng: rng.clone(),
        fs: fs.clone(),
        workspace: ws.clone(),
    };

    let mut swarm = SwarmManager::create(
        deps,
        CreateSwarmConfig {
            swarm_id: None,
            title: "m1-swarm".to_owned(),
            base_repo_path: "/work/repo".to_owned(),
            swarm_dir: "/state/swarms/s1".to_owned(),
            coordinator_model: ModelConfig::new("gemini-2.5-pro"),
            stall_timeout_ms: Some(30_000),
            project: None,
        },
    )
    .await
    .unwrap();

    clock.advance(1_000);
    let shards = swarm
        .add_worker(AddWorkerRequest {
            requester: COORDINATOR_NAME.to_owned(),
            name: "maker".to_owned(),
            workspace_mode: WorkspaceMode::Worktree,
            fork_from_member: None,
            model: None,
            shards: Some(2),
            brief: "Implement assigned module.".to_owned(),
            ephemeral: false,
        })
        .await
        .unwrap();
    assert_eq!(shards.len(), 2, "replay seed={seed}");

    clock.advance(500);
    let _forked = swarm
        .add_worker(AddWorkerRequest {
            requester: COORDINATOR_NAME.to_owned(),
            name: "checker".to_owned(),
            workspace_mode: WorkspaceMode::Inherit,
            fork_from_member: Some("maker-1".to_owned()),
            model: None,
            shards: None,
            brief: "Verify maker-1 changes.".to_owned(),
            ephemeral: false,
        })
        .await
        .unwrap();

    swarm
        .set_member_state("maker-1", MemberState::Waiting)
        .await
        .unwrap();
    clock.advance(500);
    let (_msg, wakes) = swarm
        .post_board(
            COORDINATOR_NAME,
            "Please check @maker-1 and @checker now.",
            &[],
            false,
        )
        .await
        .unwrap();
    assert_eq!(wakes.len(), 2, "replay seed={seed}");

    let mut scheduler = Scheduler::new(clock.clone(), rng.clone());
    let coord_sid = swarm.member(COORDINATOR_NAME).unwrap().session_id.clone();
    scheduler
        .schedule_once(coord_sid.clone(), 5_000, "Check progress", None)
        .unwrap();
    scheduler
        .schedule_cron(coord_sid.clone(), "*/5 * * * *", "Periodic sync", Some(1))
        .unwrap();
    scheduler
        .register_stall_monitor(swarm.swarm_id().clone(), coord_sid, 10_000)
        .unwrap();
    scheduler.report_swarm_waiting(swarm.swarm_id(), true, true);

    clock.advance(600_000);
    let triggers = scheduler.tick();

    let roster_json = fs
        .read_to_string("/state/swarms/s1/roster.json")
        .await
        .unwrap();
    let board_jsonl = fs
        .read_to_string("/state/swarms/s1/sync.jsonl")
        .await
        .unwrap();
    let checker_jsonl = fs
        .read_to_string("/state/swarms/s1/sessions/checker.jsonl")
        .await
        .unwrap();
    (roster_json, board_jsonl, checker_jsonl, triggers)
}

#[tokio::test]
async fn pr01_swarm_and_scheduler_double_run_byte_identical() {
    let seed = 0x5EED_0002u64;
    let run_a = run_swarm_scenario(seed).await;
    let run_b = run_swarm_scenario(seed).await;

    assert_eq!(
        run_a.0, run_b.0,
        "PR-01 replay seed={seed}: roster.json must be byte-identical"
    );
    assert_eq!(
        run_a.1, run_b.1,
        "PR-01 replay seed={seed}: board.jsonl must be byte-identical"
    );
    assert_eq!(
        run_a.2, run_b.2,
        "PR-01 replay seed={seed}: forked session JSONL must be byte-identical"
    );
    assert_eq!(
        run_a.3, run_b.3,
        "PR-01 replay seed={seed}: scheduler triggers must be identical"
    );
}

#[tokio::test]
async fn pr02_crash_reload_branch_switch_and_lossless_compaction() {
    let seed = 0x5EED_0003u64;
    let SimHarness {
        clock, model, deps, ..
    } = make_deps(seed, 1_700_000_010_000);
    let cfg = AgentLoopConfig::new(
        "/state/sessions/crash-test.jsonl",
        "/work/repo",
        "/state/logs",
        "/run/epsilon.sock",
    );

    let mut agent = AgentLoop::create(
        deps.clone(),
        cfg.clone(),
        Some(SessionId::from("sess-pr02")),
        "epsilon",
        ModelConfig::new("gemini-2.5-pro"),
        None,
    )
    .await
    .unwrap();

    // Turn 1 with interleaved thought + signature + text.
    model.push_turn(vec![
        Ok(ModelStreamEvent::ThoughtDelta {
            text: "Plan step 1.".to_owned(),
            thought_signature: Some("sig-thought-pr02==".to_owned()),
        }),
        Ok(ModelStreamEvent::TextDelta {
            text: "Completed step 1.".to_owned(),
            thought_signature: Some("sig-text-pr02==".to_owned()),
        }),
        Ok(ModelStreamEvent::Done {
            usage: None,
            finish_reason: Some("STOP".to_owned()),
        }),
    ]);
    agent
        .submit_prompt("Do step 1", PromptMode::Normal)
        .await
        .unwrap();
    let step1_head = agent.tree().head_id().unwrap().clone();

    // Turn 2 on main branch.
    clock.advance(100);
    model.push_turn(vec![
        Ok(ModelStreamEvent::TextDelta {
            text: "Completed step 2.".to_owned(),
            thought_signature: None,
        }),
        Ok(ModelStreamEvent::Done {
            usage: None,
            finish_reason: Some("STOP".to_owned()),
        }),
    ]);
    agent
        .submit_prompt("Do step 2", PromptMode::Normal)
        .await
        .unwrap();

    // Lossless compaction.
    clock.advance(100);
    model.push_turn(vec![
        Ok(ModelStreamEvent::TextDelta {
            text: "Summary: steps 1 and 2 completed cleanly.".to_owned(),
            thought_signature: None,
        }),
        Ok(ModelStreamEvent::Done {
            usage: None,
            finish_reason: Some("STOP".to_owned()),
        }),
    ]);
    let compact_entry = agent.compact(Some("preserve decisions")).await.unwrap();
    assert!(
        matches!(compact_entry.kind, EntryKind::Compaction { .. }),
        "replay seed={seed}"
    );
    let full_len_before_crash = agent.tree().len();

    // Simulate crash & reload from FakeFs JSONL!
    let mut reloaded = AgentLoop::load(deps, cfg).await.unwrap();
    assert_eq!(
        reloaded.tree().len(),
        full_len_before_crash,
        "PR-02 replay seed={seed}: lossless raw history must survive reload"
    );
    assert_eq!(
        reloaded.tree().head_id(),
        Some(&compact_entry.id),
        "PR-02 replay seed={seed}"
    );

    // Projected ModelRequest starts from the Compaction summary (1 message).
    let req_after_compact = reloaded.project_model_request().unwrap();
    assert_eq!(
        req_after_compact.contents.len(),
        1,
        "PR-02 replay seed={seed}"
    );
    assert!(matches!(
        &req_after_compact.contents[0].parts[0],
        ModelPart::Text { text, .. } if text.contains("Summary: steps 1 and 2 completed cleanly.")
    ));

    // Switch branch back to step1_head via /tree without mutating history!
    let prev_head = reloaded
        .switch_branch(
            &step1_head,
            Some("Trying alternative branch from step 1".to_owned()),
        )
        .await
        .unwrap();
    assert_eq!(prev_head, Some(compact_entry.id));

    // Branch projection now preserves step 1's verbatim AssistantTurn thought_signatures!
    let req_on_fork = reloaded.project_model_request().unwrap();
    let model_msg = req_on_fork
        .contents
        .iter()
        .find(|m| m.role == ModelMessageRole::Model)
        .expect("model turn present on forked branch");
    assert_eq!(
        model_msg.parts,
        vec![
            ModelPart::Thought {
                text: "Plan step 1.".to_owned(),
                thought_signature: Some("sig-thought-pr02==".to_owned()),
            },
            ModelPart::Text {
                text: "Completed step 1.".to_owned(),
                thought_signature: Some("sig-text-pr02==".to_owned()),
            },
        ],
        "PR-07 replay seed={seed}: thought_signatures and part ordering must project verbatim"
    );
    // Original raw entries are still present in the tree.
    assert_eq!(reloaded.tree().len(), full_len_before_crash + 1);
}

#[tokio::test]
async fn pr03_bash_env_tail_spilling_and_background_wakeup() {
    let seed = 0x5EED_0004u64;
    let SimHarness {
        clock,
        fs,
        process,
        model,
        deps,
    } = make_deps(seed, 1_700_000_020_000);

    let mut cfg = AgentLoopConfig::new(
        "/state/sessions/pr03-bash.jsonl",
        "/work/repo",
        "/state/spilled",
        "/run/epsilon-test.sock",
    );
    cfg.agent_name = "worker-a".to_owned();
    cfg.swarm_id = Some(SwarmId::from("swarm-9"));
    cfg.bash_tail_max_bytes = 32; // Small cap to verify truncation + spilled log!

    let mut agent = AgentLoop::create(
        deps,
        cfg,
        Some(SessionId::from("sess-pr03")),
        "epsilon",
        ModelConfig::new("gemini-2.5-pro"),
        None,
    )
    .await
    .unwrap();

    let big_output = format!("HEADER-{}-TAIL_END_MARKER", "x".repeat(120));

    // Turn 1: bash command with huge output (truncated + spilled).
    model.push_turn(vec![
        Ok(ModelStreamEvent::ToolCall(ToolCall {
            id: "call-big".to_owned(),
            tool: CoreTool::Bash,
            arguments: json!({ "command": "cat big.log", "cwd": "sub" }),
            thought_signature: None,
        })),
        Ok(ModelStreamEvent::Done {
            usage: None,
            finish_reason: Some("STOP".to_owned()),
        }),
    ]);
    process.push_outcome(ScriptedBashOutcome {
        chunks: vec![BashOutputEvent {
            channel: StreamChannel::Stdout,
            chunk: big_output.clone(),
        }],
        result: BashRunResult {
            exit_code: Some(0),
            tail_output: big_output.clone(),
            truncated: false,
            spilled_log_path: None,
            backgrounded_task: None,
            cancelled: false,
            direnv_notice: None,
        },
    });

    // Turn 2: bash command that auto-backgrounds via wait_ms.
    let bg_task_id = TaskId::from("task-auto-42");
    model.push_turn(vec![
        Ok(ModelStreamEvent::ToolCall(ToolCall {
            id: "call-long".to_owned(),
            tool: CoreTool::Bash,
            arguments: json!({ "command": "cargo test --all", "wait_ms": 500 }),
            thought_signature: None,
        })),
        Ok(ModelStreamEvent::Done {
            usage: None,
            finish_reason: Some("STOP".to_owned()),
        }),
    ]);
    process.push_outcome(ScriptedBashOutcome {
        chunks: Vec::new(),
        result: BashRunResult {
            exit_code: None,
            tail_output: "running suite...".to_owned(),
            truncated: false,
            spilled_log_path: Some("/state/spilled/task-auto-42.log".to_owned()),
            backgrounded_task: Some(TaskInfo {
                id: bg_task_id.clone(),
                session_id: SessionId::from("sess-pr03"),
                command: "cargo test --all".to_owned(),
                cwd: "/work/repo".to_owned(),
                state: TaskState::Running,
                started_at_ms: clock.now_ms(),
                finished_at_ms: None,
                log_path: Some("/state/spilled/task-auto-42.log".to_owned()),
            }),
            cancelled: false,
            direnv_notice: None,
        },
    });

    // Turn 3: model pauses waiting for background completion notice.
    model.push_turn(vec![
        Ok(ModelStreamEvent::TextDelta {
            text: "Waiting for background task notification.".to_owned(),
            thought_signature: None,
        }),
        Ok(ModelStreamEvent::Done {
            usage: None,
            finish_reason: Some("STOP".to_owned()),
        }),
    ]);

    agent
        .submit_prompt("Run logs and full suite", PromptMode::Normal)
        .await
        .unwrap();

    // Verify strictly 2 tools exposed to model.
    let reqs = model.requests();
    for req in &reqs {
        let names: Vec<&str> = req.tools.iter().map(|t| t.name.as_str()).collect();
        assert_eq!(
            names,
            vec!["bash", "view_image"],
            "PR-03 replay seed={seed}"
        );
    }

    // Verify injected environment variables & cwd resolution.
    let invs = process.invocations();
    assert_eq!(invs.len(), 2, "replay seed={seed}");
    assert_eq!(invs[0].cwd, "/work/repo/sub");
    assert_eq!(
        invs[0].env.get("EPSILON_SOCK").map(String::as_str),
        Some("/run/epsilon-test.sock")
    );
    assert_eq!(
        invs[0].env.get("EPSILON_AGENT").map(String::as_str),
        Some("worker-a")
    );
    assert_eq!(
        invs[0].env.get("EPSILON_SESSION").map(String::as_str),
        Some("sess-pr03")
    );
    assert_eq!(
        invs[0].env.get("EPSILON_SWARM").map(String::as_str),
        Some("swarm-9")
    );
    assert_eq!(
        invs[0]
            .env
            .get(epsilon_core::ENV_EPSILON_NODE)
            .map(String::as_str),
        Some("")
    );

    // Verify spilled full log file was written via WorkspaceFs and bounded tail returned.
    let spill_path = "/state/spilled/sess-pr03-call-big.log";
    assert!(
        fs.exists(spill_path).await.unwrap(),
        "PR-03 replay seed={seed}"
    );
    assert_eq!(fs.read_to_string(spill_path).await.unwrap(), big_output);

    let tool_results: Vec<_> = agent
        .tree()
        .active_branch()
        .unwrap()
        .into_iter()
        .filter_map(|e| match &e.kind {
            EntryKind::ToolResult(r) => Some(r.clone()),
            _ => None,
        })
        .collect();
    assert_eq!(
        tool_results[0].spilled_log_path.as_deref(),
        Some(spill_path)
    );
    assert!(tool_results[0].output.contains("TAIL_END_MARKER"));
    assert!(!tool_results[0].output.contains("HEADER-"));
    assert_eq!(tool_results[1].task_id.as_ref(), Some(&bg_task_id));

    // Now simulate reactive background task completion wake-up without polling!
    clock.advance(4_000);
    let exited = process.finish_task(&bg_task_id, 0, clock.now_ms()).unwrap();
    agent.deliver_task_completed(&exited).await.unwrap();

    model.push_turn(vec![
        Ok(ModelStreamEvent::TextDelta {
            text: "Background task succeeded with exit code 0.".to_owned(),
            thought_signature: None,
        }),
        Ok(ModelStreamEvent::Done {
            usage: None,
            finish_reason: Some("STOP".to_owned()),
        }),
    ]);

    let wake_summary = agent.run_pending().await.unwrap();
    assert_eq!(wake_summary.model_turns, 1, "PR-03 replay seed={seed}");
    assert_eq!(wake_summary.final_state, SessionState::Idle);
    assert!(
        agent
            .tree()
            .active_branch()
            .unwrap()
            .iter()
            .any(|e| matches!(
                e.kind,
                EntryKind::SystemNotice {
                    kind: SystemNoticeKind::TaskCompleted,
                    ..
                }
            )),
        "PR-03 replay seed={seed}"
    );
}

#[tokio::test]
async fn pr03_view_image_magic_bytes_size_bound_and_inline_projection() {
    let seed = 0x5EED_0005u64;
    let SimHarness {
        fs, model, deps, ..
    } = make_deps(seed, 1_700_000_030_000);

    // Direct MIME magic-byte detector coverage.
    assert_eq!(detect_image_mime(&minimal_png_bytes()), Some("image/png"));
    assert_eq!(detect_image_mime(&minimal_jpeg_bytes()), Some("image/jpeg"));
    assert_eq!(detect_image_mime(&minimal_gif_bytes()), Some("image/gif"));
    assert_eq!(detect_image_mime(&minimal_webp_bytes()), Some("image/webp"));
    assert_eq!(detect_image_mime(b"not an image at all"), None);

    fs.write_bytes("/work/repo/ok.webp", &minimal_webp_bytes())
        .await
        .unwrap();
    fs.write_bytes("/work/repo/fake.png", b"plain text pretending to be png")
        .await
        .unwrap();
    let mut big_png = minimal_png_bytes();
    big_png.extend(vec![0u8; 200]);
    fs.write_bytes("/work/repo/too-big.png", &big_png)
        .await
        .unwrap();

    let mut cfg = AgentLoopConfig::new(
        "/state/sessions/pr03-img.jsonl",
        "/work/repo",
        "/state/logs",
        "/run/epsilon.sock",
    );
    cfg.view_image_max_bytes = 64;

    let mut agent = AgentLoop::create(
        deps,
        cfg,
        Some(SessionId::from("sess-img")),
        "epsilon",
        ModelConfig::new("gemini-2.5-pro"),
        None,
    )
    .await
    .unwrap();

    model.push_turn(vec![
        Ok(ModelStreamEvent::ToolCall(ToolCall {
            id: "img-ok".to_owned(),
            tool: CoreTool::ViewImage,
            arguments: json!({ "path": "ok.webp" }),
            thought_signature: None,
        })),
        Ok(ModelStreamEvent::ToolCall(ToolCall {
            id: "img-bad-magic".to_owned(),
            tool: CoreTool::ViewImage,
            arguments: json!({ "path": "fake.png" }),
            thought_signature: None,
        })),
        Ok(ModelStreamEvent::ToolCall(ToolCall {
            id: "img-too-big".to_owned(),
            tool: CoreTool::ViewImage,
            arguments: json!({ "path": "too-big.png" }),
            thought_signature: None,
        })),
        Ok(ModelStreamEvent::ToolCall(ToolCall {
            id: "img-missing".to_owned(),
            tool: CoreTool::ViewImage,
            arguments: json!({ "path": "nope.png" }),
            thought_signature: None,
        })),
        Ok(ModelStreamEvent::Done {
            usage: None,
            finish_reason: Some("STOP".to_owned()),
        }),
    ]);

    model.push_turn(vec![
        Ok(ModelStreamEvent::TextDelta {
            text: "Inspected valid image and noted invalid ones.".to_owned(),
            thought_signature: None,
        }),
        Ok(ModelStreamEvent::Done {
            usage: None,
            finish_reason: Some("STOP".to_owned()),
        }),
    ]);

    let summary = agent
        .submit_prompt("Inspect images", PromptMode::Normal)
        .await
        .unwrap();
    assert_eq!(summary.tool_calls_executed, 4, "PR-03 replay seed={seed}");

    // Second ModelRequest MUST include ModelPart::InlineImage for ok.webp and structured errors for the other 3!
    let reqs = model.requests();
    assert_eq!(reqs.len(), 2, "replay seed={seed}");
    let tool_msg = reqs[1]
        .contents
        .iter()
        .find(|m| m.role == ModelMessageRole::Tool)
        .expect("tool response message present");

    let inline_images: Vec<_> = tool_msg
        .parts
        .iter()
        .filter_map(|p| match p {
            ModelPart::InlineImage(img) => Some(img),
            _ => None,
        })
        .collect();
    assert_eq!(inline_images.len(), 1, "PR-03 replay seed={seed}");
    assert_eq!(inline_images[0].mime_type, "image/webp");
    assert_eq!(
        inline_images[0].base64_data,
        encode_base64(&minimal_webp_bytes())
    );

    let responses: Vec<_> = tool_msg
        .parts
        .iter()
        .filter_map(|p| match p {
            ModelPart::FunctionResponse(r) => Some(r),
            _ => None,
        })
        .collect();
    assert_eq!(responses.len(), 4);
    assert!(!responses[0].is_error);
    assert!(responses[1].is_error);
    assert!(responses[2].is_error);
    assert!(responses[3].is_error);
}

#[tokio::test]
async fn pr06_swarm_board_mentions_sharding_fork_and_ownership() {
    let seed = 0x5EED_0006u64;
    // Verify mention parsing ignores emails, inline code spans, and fenced code blocks
    // while handling @all + explicit_to deterministically.
    assert_eq!(
        parse_mentions(
            "Hi @worker-2 and @worker-1 (not `@ghost`), email dev@example.com about @all!\n```\n@ghost-fence\n```",
            &["@checker".to_owned()]
        ),
        vec!["all", "checker", "worker-1", "worker-2"]
    );

    let clock = Arc::new(VirtualClock::new(1_700_000_040_000));
    let rng = Arc::new(SeededRng::new(seed));
    let fs = Arc::new(FakeFs::new());
    let ws = Arc::new(FakeWorkspaceBackend::new());
    let deps = SwarmDeps {
        clock: clock.clone(),
        rng: rng.clone(),
        fs: fs.clone(),
        workspace: ws.clone(),
    };

    let mut swarm = SwarmManager::create(
        deps.clone(),
        CreateSwarmConfig {
            swarm_id: Some(SwarmId::from("swarm-pr06")),
            title: "pr06".to_owned(),
            base_repo_path: "/work/repo".to_owned(),
            swarm_dir: "/state/swarms/pr06".to_owned(),
            coordinator_model: ModelConfig::new("gemini-2.5-pro"),
            stall_timeout_ms: Some(15_000),
            project: None,
        },
    )
    .await
    .unwrap();

    // Sharded spawn creates worker-1..worker-3.
    let workers = swarm
        .add_worker(AddWorkerRequest {
            requester: COORDINATOR_NAME.to_owned(),
            name: "worker".to_owned(),
            workspace_mode: WorkspaceMode::Worktree,
            fork_from_member: None,
            model: None,
            shards: Some(3),
            brief: "Shard task".to_owned(),
            ephemeral: false,
        })
        .await
        .unwrap();
    let names: Vec<&str> = workers.iter().map(|w| w.name.as_str()).collect();
    assert_eq!(
        names,
        vec!["worker-1", "worker-2", "worker-3"],
        "replay seed={seed}"
    );

    // worker-1 spawns a helper with --fork worker-1.
    let helpers = swarm
        .add_worker(AddWorkerRequest {
            requester: "worker-1".to_owned(),
            name: "helper".to_owned(),
            workspace_mode: WorkspaceMode::Fork,
            fork_from_member: Some("worker-1".to_owned()),
            model: None,
            shards: None,
            brief: "Check edge case.".to_owned(),
            ephemeral: false,
        })
        .await
        .unwrap();
    assert_eq!(helpers.len(), 1);
    assert_eq!(helpers[0].spawned_by.as_deref(), Some("worker-1"));

    // Verify forked session tree inherited worker-1's brief AND appended helper's brief.
    let helper_jsonl = fs
        .read_to_string(&swarm.member_session_path("helper"))
        .await
        .unwrap();
    let helper_tree = SessionTree::from_jsonl(&helper_jsonl).unwrap();
    let texts: Vec<String> = helper_tree
        .active_branch()
        .unwrap()
        .into_iter()
        .filter_map(|e| match &e.kind {
            EntryKind::UserMessage { text, .. } => Some(text.clone()),
            _ => None,
        })
        .collect();
    assert_eq!(
        texts,
        vec!["Shard task", "Check edge case."],
        "PR-06 replay seed={seed}"
    );

    // Helper ownership checks (ADR 0007):
    // - worker-2 CANNOT kill worker-1's helper.
    assert!(matches!(
        swarm.kill_worker("worker-2", "helper", false).await,
        Err(CoreError::InvalidState(_))
    ));
    // - nobody can kill coordinator.
    assert!(matches!(
        swarm
            .kill_worker(COORDINATOR_NAME, COORDINATOR_NAME, true)
            .await,
        Err(CoreError::InvalidState(_))
    ));
    // - worker-1 CAN kill its own clean helper.
    let killed_helper = swarm
        .kill_worker("worker-1", "helper", false)
        .await
        .unwrap();
    assert_eq!(killed_helper.state, MemberState::Killed);

    // Put worker-1 into Waiting, worker-2 into Stopped, keep worker-3 Working.
    swarm
        .set_member_state("worker-1", MemberState::Waiting)
        .await
        .unwrap();
    swarm
        .set_member_state("worker-2", MemberState::Stopped)
        .await
        .unwrap();

    // Post 1: unmentioned informational post (seq = 1) does not address non-coordinator workers.
    let (m1, w1) = swarm
        .post_board(COORDINATOR_NAME, "Build started on CI.", &[], false)
        .await
        .unwrap();
    assert_eq!(m1.seq, 1);
    assert!(w1.is_empty());

    // Post 2: mention @worker-1 and @worker-2 -> both wake to Working and receive only seq 2
    // (unmentioned seq 1 is filtered from non-coordinator worker wake-ups while kept in board_tail).
    clock.advance(200);
    let (m2, w2) = swarm
        .post_board(
            COORDINATOR_NAME,
            "@worker-1 @worker-2 please review CI results.",
            &[],
            false,
        )
        .await
        .unwrap();
    assert_eq!(m2.seq, 2);
    assert_eq!(w2.len(), 2, "PR-06 replay seed={seed}");
    assert_eq!(w2[0].member, "worker-1");
    assert_eq!(w2[0].previous_state, MemberState::Waiting);
    assert_eq!(w2[0].new_state, MemberState::Working);
    assert_eq!(w2[0].delivery_mode, WakeUpMode::WakeFromSleep);
    assert_eq!(w2[0].unread_messages.len(), 1);
    assert_eq!(w2[0].unread_messages[0].seq, 2);

    assert_eq!(w2[1].member, "worker-2");
    assert_eq!(w2[1].previous_state, MemberState::Stopped);
    assert_eq!(w2[1].new_state, MemberState::Working);
    assert_eq!(w2[1].delivery_mode, WakeUpMode::WakeFromSleep);
    assert_eq!(w2[1].unread_messages.len(), 1);
    assert_eq!(w2[1].unread_messages[0].seq, 2);

    // Post 3: urgent mention to already-Working @worker-3 queues as QueueSteer.
    let (m3, w3) = swarm
        .post_board(COORDINATOR_NAME, "@worker-3 stop and rebase!", &[], true)
        .await
        .unwrap();
    assert_eq!(m3.seq, 3);
    assert_eq!(w3.len(), 1);
    assert_eq!(w3[0].delivery_mode, WakeUpMode::QueueSteer);

    // Reload swarm from FakeFs and verify board durability + monotonic ordering!
    let mut reloaded = SwarmManager::load(deps, "/state/swarms/pr06")
        .await
        .unwrap();
    assert_eq!(reloaded.last_board_seq(), 3, "PR-06 replay seed={seed}");
    let tail = reloaded.board_tail(1);
    assert_eq!(tail.len(), 2);
    assert_eq!(tail[0].seq, 2);
    assert_eq!(tail[1].seq, 3);

    // Stall monitor test via SwarmManager: put all active members into Waiting.
    for name in [COORDINATOR_NAME, "worker-1", "worker-2", "worker-3"] {
        reloaded
            .set_member_state(name, MemberState::Waiting)
            .await
            .unwrap();
    }
    clock.advance(14_999);
    assert!(reloaded.check_stall().await.unwrap().is_none());
    clock.advance(1);
    let stall = reloaded
        .check_stall()
        .await
        .unwrap()
        .expect("stall alert fires at timeout_ms");
    assert_eq!(stall.stalled_for_ms, 15_000, "PR-06 replay seed={seed}");
    assert_eq!(
        reloaded.member(COORDINATOR_NAME).unwrap().state,
        MemberState::Working
    );
}

#[tokio::test]
async fn pr06_scheduler_once_cron_cancel_on_and_stall_monitor() {
    let seed = 0x5EED_0007u64;
    // Start at exact UTC 2024-02-28T23:55:00Z = 1709164500_000 ms (right before leap day 2024-02-29!).
    let start_ms: u64 = 1_709_164_500_000;
    let clock = Arc::new(VirtualClock::new(start_ms));
    let rng = Arc::new(SeededRng::new(seed));
    let fs = Arc::new(FakeFs::new());

    // Fail-closed cron validation tests.
    for bad in [
        "* * * *",
        "*/0 * * * *",
        "60 * * * *",
        "0 24 * * *",
        "10-5 * * * *",
        "0 0 32 1 *",
        "0 0 1 13 *",
        "0 0 * * 8",
    ] {
        assert!(
            CronExpr::parse(bad).is_err(),
            "PR-08 replay seed={seed}: expected invalid cron '{bad}' to fail closed"
        );
    }

    // Leap day cron fires on 2024-02-29T00:00:00Z (5 minutes after start_ms).
    let leap = CronExpr::parse("0 0 29 2 *").unwrap();
    assert_eq!(
        leap.next_fire_after(start_ms),
        Some(start_ms + 5 * 60_000),
        "replay seed={seed}"
    );
    // Impossible date Feb 31 returns None cleanly.
    let impossible = CronExpr::parse("0 0 31 2 *").unwrap();
    assert_eq!(impossible.next_fire_after(start_ms), None);

    // Sunday = 7 normalizes to Sunday = 0.
    let sun7 = CronExpr::parse("0 12 * * 7").unwrap();
    let sun0 = CronExpr::parse("0 12 * * 0").unwrap();
    assert_eq!(
        sun7.next_fire_after(start_ms),
        sun0.next_fire_after(start_ms)
    );

    let mut sched = Scheduler::new(clock.clone(), rng.clone());
    let sid = SessionId::from("sess-sched");

    // Once timer with cancel_on = "worker-1".
    let once_sender = sched
        .schedule_once(
            sid.clone(),
            10_000,
            "Wait for worker-1",
            Some("worker-1".to_owned()),
        )
        .unwrap();
    // Once timer with cancel_on = "any".
    let once_any = sched
        .schedule_once(sid.clone(), 10_000, "Wait for any", Some("any".to_owned()))
        .unwrap();
    // Unconditional Once timer.
    let once_keep = sched
        .schedule_once(sid.clone(), 10_000, "Must fire", None)
        .unwrap();
    // Cron every 5 minutes with max_runs = 2.
    let cron = sched
        .schedule_cron(sid.clone(), "*/5 * * * *", "5-min tick", Some(2))
        .unwrap();

    // Message from worker-2 cancels once_any, NOT once_sender!
    let cancelled = sched.notify_message(&sid, "worker-2");
    assert_eq!(cancelled, vec![once_any.id.clone()], "replay seed={seed}");
    assert!(sched.get(&once_sender.id).unwrap().active);
    assert!(!sched.get(&once_any.id).unwrap().active);

    // Message from worker-1 cancels once_sender!
    let cancelled_2 = sched.notify_message(&sid, "worker-1");
    assert_eq!(cancelled_2, vec![once_sender.id.clone()]);

    // Register swarm stall monitor in scheduler.
    let swarm_id = SwarmId::from("swarm-mon");
    sched
        .register_stall_monitor(swarm_id.clone(), sid.clone(), 20_000)
        .unwrap();
    sched.report_swarm_waiting(&swarm_id, true, true);

    // Save & reload scheduler durability test!
    sched
        .save(fs.as_ref(), "/state/scheduler.json")
        .await
        .unwrap();
    let mut reloaded = Scheduler::load(
        clock.clone(),
        rng.clone(),
        fs.as_ref(),
        "/state/scheduler.json",
    )
    .await
    .unwrap();

    // Advance 10s -> only once_keep fires.
    clock.advance(10_000);
    let t1 = reloaded.tick();
    assert_eq!(t1.len(), 1, "PR-06 replay seed={seed}");
    assert!(matches!(
        &t1[0],
        SchedulerTrigger::ScheduleFired { schedule_id, .. } if schedule_id == &once_keep.id
    ));

    // Advance another 10s (total 20s) -> stall monitor fires!
    clock.advance(10_000);
    let t2 = reloaded.tick();
    assert_eq!(t2.len(), 1, "PR-06 replay seed={seed}");
    assert!(matches!(
        &t2[0],
        SchedulerTrigger::SwarmStallCheck {
            stalled_for_ms: 20_000,
            ..
        }
    ));

    // Advance to 5 minutes -> cron run #1 fires.
    clock.set(start_ms + 5 * 60_000);
    let t3 = reloaded.tick();
    assert_eq!(t3.len(), 1);
    assert!(matches!(
        &t3[0],
        SchedulerTrigger::ScheduleFired { schedule_id, .. } if schedule_id == &cron.id
    ));
    assert!(reloaded.get(&cron.id).unwrap().active);

    // Advance to 10 minutes -> cron run #2 fires and deactivates due to max_runs = 2.
    clock.set(start_ms + 10 * 60_000);
    let t4 = reloaded.tick();
    assert_eq!(t4.len(), 1);
    assert!(!reloaded.get(&cron.id).unwrap().active);
    assert_eq!(reloaded.get(&cron.id).unwrap().runs, 2);

    // Advance to 15 minutes -> no more cron triggers!
    clock.set(start_ms + 15 * 60_000);
    assert!(reloaded.tick().is_empty());
}

#[tokio::test]
async fn pr09_swarm_kill_refuses_dirty_worktree_unless_forced() {
    let seed = 0x5EED_0009u64;
    let clock = Arc::new(VirtualClock::new(1_700_000_050_000));
    let rng = Arc::new(SeededRng::new(seed));
    let fs = Arc::new(FakeFs::new());
    let ws = Arc::new(FakeWorkspaceBackend::new());
    let deps = SwarmDeps {
        clock,
        rng,
        fs,
        workspace: ws.clone(),
    };

    let mut swarm = SwarmManager::create(
        deps,
        CreateSwarmConfig {
            swarm_id: Some(SwarmId::from("swarm-pr09")),
            title: "pr09".to_owned(),
            base_repo_path: "/work/repo".to_owned(),
            swarm_dir: "/state/swarms/pr09".to_owned(),
            coordinator_model: ModelConfig::new("gemini-2.5-pro"),
            stall_timeout_ms: None,
            project: None,
        },
    )
    .await
    .unwrap();

    swarm
        .add_worker(AddWorkerRequest {
            requester: COORDINATOR_NAME.to_owned(),
            name: "author".to_owned(),
            workspace_mode: WorkspaceMode::Worktree,
            fork_from_member: None,
            model: None,
            shards: None,
            brief: "Edit files".to_owned(),
            ephemeral: false,
        })
        .await
        .unwrap();

    // Case 1: uncommitted files -> kill without --force fails closed!
    ws.set_dirty(
        "author",
        DirtyStatus {
            is_dirty: true,
            uncommitted_files: vec!["src/lib.rs".to_owned()],
            unmerged_commits: 0,
        },
    )
    .unwrap();
    let err = swarm
        .kill_worker(COORDINATOR_NAME, "author", false)
        .await
        .unwrap_err();
    assert!(
        matches!(err, CoreError::DirtyWorkspace { .. }),
        "PR-09 replay seed={seed}: expected DirtyWorkspace, got {err:?}"
    );
    assert_eq!(swarm.member("author").unwrap().state, MemberState::Working);
    assert!(ws.get("author").is_some());

    // Case 2: unmerged commits only -> kill without --force also fails closed!
    ws.set_dirty(
        "author",
        DirtyStatus {
            is_dirty: false,
            uncommitted_files: Vec::new(),
            unmerged_commits: 2,
        },
    )
    .unwrap();
    let err2 = swarm
        .kill_worker(COORDINATOR_NAME, "author", false)
        .await
        .unwrap_err();
    assert!(matches!(err2, CoreError::DirtyWorkspace { .. }));
    assert_eq!(swarm.member("author").unwrap().state, MemberState::Working);

    // Case 3: kill with --force succeeds, removes worktree, marks member Killed!
    let killed = swarm
        .kill_worker(COORDINATOR_NAME, "author", true)
        .await
        .unwrap();
    assert_eq!(
        killed.state,
        MemberState::Killed,
        "PR-09 replay seed={seed}"
    );
    assert!(ws.get("author").is_none());
}

#[tokio::test]
async fn pr10_mid_turn_steer_skips_unstarted_batch_tools_and_followup_waits_for_idle() {
    let seed = 0x5EED_0010u64;
    let SimHarness {
        process,
        model,
        deps,
        ..
    } = make_deps(seed, 1_700_000_060_000);
    let cfg = AgentLoopConfig::new(
        "/state/sessions/pr10.jsonl",
        "/work/repo",
        "/state/logs",
        "/run/epsilon.sock",
    );

    let mut agent = AgentLoop::create(
        deps,
        cfg,
        Some(SessionId::from("sess-pr10")),
        "epsilon",
        ModelConfig::new("gemini-2.5-pro"),
        None,
    )
    .await
    .unwrap();

    let (ev_tx, mut ev_rx) = futures::channel::mpsc::unbounded();
    agent.set_event_sink(Some(ev_tx));

    // Turn 1: model emits a batch of 3 bash tool calls!
    model.push_turn(vec![
        Ok(ModelStreamEvent::ToolCall(ToolCall {
            id: "batch-1".to_owned(),
            tool: CoreTool::Bash,
            arguments: json!({ "command": "echo step-1" }),
            thought_signature: None,
        })),
        Ok(ModelStreamEvent::ToolCall(ToolCall {
            id: "batch-2".to_owned(),
            tool: CoreTool::Bash,
            arguments: json!({ "command": "echo step-2-should-skip" }),
            thought_signature: None,
        })),
        Ok(ModelStreamEvent::ToolCall(ToolCall {
            id: "batch-3".to_owned(),
            tool: CoreTool::Bash,
            arguments: json!({ "command": "echo step-3-should-skip" }),
            thought_signature: None,
        })),
        Ok(ModelStreamEvent::Done {
            usage: None,
            finish_reason: Some("STOP".to_owned()),
        }),
    ]);

    // While batch-1 is running, enqueue BOTH a follow-up and an urgent steer!
    let ctrl = agent.control_handle();
    process.push_outcome_with_hook(
        ScriptedBashOutcome {
            chunks: Vec::new(),
            result: BashRunResult {
                exit_code: Some(0),
                tail_output: "step-1 done\n".to_owned(),
                truncated: false,
                spilled_log_path: None,
                backgrounded_task: None,
                cancelled: false,
                direnv_notice: None,
            },
        },
        move |_req| {
            ctrl.enqueue_follow_up("After you finish, write a changelog.");
            ctrl.enqueue_steer("STOP remaining steps and pivot to plan B!");
        },
    );

    // Turn 2: immediate response to steering prompt (no tool calls -> transitions to Idle).
    model.push_turn(vec![
        Ok(ModelStreamEvent::TextDelta {
            text: "Pivoted immediately to plan B.".to_owned(),
            thought_signature: None,
        }),
        Ok(ModelStreamEvent::Done {
            usage: None,
            finish_reason: Some("STOP".to_owned()),
        }),
    ]);

    // Turn 3: response to queued follow-up ONLY AFTER reaching Idle!
    model.push_turn(vec![
        Ok(ModelStreamEvent::TextDelta {
            text: "Changelog written.".to_owned(),
            thought_signature: None,
        }),
        Ok(ModelStreamEvent::Done {
            usage: None,
            finish_reason: Some("STOP".to_owned()),
        }),
    ]);

    let summary = agent
        .submit_prompt("Execute 3-step plan A", PromptMode::Normal)
        .await
        .unwrap();

    assert_eq!(summary.model_turns, 3, "PR-10 replay seed={seed}");
    assert_eq!(summary.tool_calls_executed, 1, "PR-10 replay seed={seed}");
    assert_eq!(summary.tool_calls_skipped, 2, "PR-10 replay seed={seed}");
    assert_eq!(summary.final_state, SessionState::Idle);

    // ProcessRunner must have executed ONLY batch-1!
    let invs = process.invocations();
    assert_eq!(invs.len(), 1, "PR-10 replay seed={seed}");
    assert_eq!(invs[0].call_id, "batch-1");

    // Inspect exact JSONL branch ordering:
    // [SessionMeta, User(Normal), AssistantTurn(3 calls), ToolResult(batch-1, skipped=false),
    //  ToolResult(batch-2, skipped=true), ToolResult(batch-3, skipped=true),
    //  User(Steer), AssistantTurn(Plan B), User(FollowUp), AssistantTurn(Changelog)]
    let branch = agent.tree().active_branch().unwrap();
    assert_eq!(branch.len(), 10, "PR-10 replay seed={seed}");

    match &branch[3].kind {
        EntryKind::ToolResult(r) => {
            assert_eq!(r.call_id, "batch-1");
            assert!(!r.skipped);
        }
        other => panic!("expected batch-1 ToolResult, got {other:?}"),
    }
    match &branch[4].kind {
        EntryKind::ToolResult(r) => {
            assert_eq!(r.call_id, "batch-2");
            assert!(
                r.skipped,
                "PR-10 replay seed={seed}: batch-2 must be skipped"
            );
        }
        other => panic!("expected batch-2 ToolResult, got {other:?}"),
    }
    match &branch[5].kind {
        EntryKind::ToolResult(r) => {
            assert_eq!(r.call_id, "batch-3");
            assert!(
                r.skipped,
                "PR-10 replay seed={seed}: batch-3 must be skipped"
            );
        }
        other => panic!("expected batch-3 ToolResult, got {other:?}"),
    }
    assert!(matches!(
        &branch[6].kind,
        EntryKind::UserMessage {
            mode: PromptMode::Steer,
            text,

        from: None,
        delegated_by: None,
    } if text.contains("pivot to plan B")
    ));
    assert!(matches!(
        &branch[8].kind,
        EntryKind::UserMessage {
            mode: PromptMode::FollowUp,
            text,

        from: None,
        delegated_by: None,
    } if text.contains("changelog")
    ));

    // Verify Turn 2's ModelRequest saw the steer message and NOT the follow-up message!
    let reqs = model.requests();
    assert_eq!(reqs.len(), 3);
    let req2_texts: Vec<String> = reqs[1]
        .contents
        .iter()
        .flat_map(|m| m.parts.iter())
        .filter_map(|p| match p {
            ModelPart::Text { text, .. } => Some(text.clone()),
            _ => None,
        })
        .collect();
    assert!(req2_texts.iter().any(|t| t.contains("pivot to plan B")));
    assert!(!req2_texts.iter().any(|t| t.contains("changelog")));

    // Verify Idle was reached between Turn 2 (steer) and Turn 3 (follow-up)!
    let mut states = Vec::new();
    while let Ok(ev) = ev_rx.try_recv() {
        if let DaemonEvent::SessionStateChanged { state, .. } = ev {
            states.push(state);
        }
    }
    // Streaming -> RunningTool -> Streaming -> Idle -> Streaming -> Idle
    assert_eq!(
        states,
        vec![
            SessionState::Streaming,
            SessionState::RunningTool,
            SessionState::Streaming,
            SessionState::Idle,
            SessionState::Streaming,
            SessionState::Idle,
        ],
        "PR-10 replay seed={seed}: follow_up must wait for Idle"
    );
}

#[tokio::test]
async fn explicit_cancel_records_cancelled_entry_and_stops_loop() {
    let seed = 0x5EED_0011u64;
    let SimHarness {
        process,
        model,
        deps,
        ..
    } = make_deps(seed, 1_700_000_070_000);
    let cfg = AgentLoopConfig::new(
        "/state/sessions/cancel.jsonl",
        "/work/repo",
        "/state/logs",
        "/run/epsilon.sock",
    );

    let mut agent = AgentLoop::create(
        deps,
        cfg,
        Some(SessionId::from("sess-cancel")),
        "epsilon",
        ModelConfig::new("gemini-2.5-pro"),
        None,
    )
    .await
    .unwrap();

    model.push_turn(vec![
        Ok(ModelStreamEvent::ToolCall(ToolCall {
            id: "c1".to_owned(),
            tool: CoreTool::Bash,
            arguments: json!({ "command": "sleep 999" }),
            thought_signature: None,
        })),
        Ok(ModelStreamEvent::Done {
            usage: None,
            finish_reason: Some("STOP".to_owned()),
        }),
    ]);

    let ctrl = agent.control_handle();
    process.push_outcome_with_hook(
        ScriptedBashOutcome {
            chunks: Vec::new(),
            result: BashRunResult {
                exit_code: None,
                tail_output: String::new(),
                truncated: false,
                spilled_log_path: None,
                backgrounded_task: None,
                cancelled: true,
                direnv_notice: None,
            },
        },
        move |_| {
            ctrl.request_cancel(Some("user pressed Ctrl-C".to_owned()));
        },
    );

    let summary = agent
        .submit_prompt("Run long job", PromptMode::Normal)
        .await
        .unwrap();
    assert!(summary.cancelled, "replay seed={seed}");
    assert_eq!(summary.final_state, SessionState::Idle);
    assert_eq!(
        process.cancelled_sessions(),
        vec![SessionId::from("sess-cancel")]
    );
    assert!(matches!(
        &agent.tree().active_branch().unwrap().last().unwrap().kind,
        EntryKind::Cancelled { reason: Some(r) } if r == "user pressed Ctrl-C"
    ));

    // Sanity check ToolRegistry contract remains strictly 2 tools.
    assert_eq!(ToolRegistry::core_tools().len(), 2);
}

#[tokio::test]
async fn must1_inherit_workspace_uses_spawning_parent_workspace_path() {
    let seed = 0x5EED_0101u64;
    let clock = Arc::new(VirtualClock::new(1_700_000_100_000));
    let rng = Arc::new(SeededRng::new(seed));
    let fs = Arc::new(FakeFs::new());
    let ws = Arc::new(FakeWorkspaceBackend::new());
    let deps = SwarmDeps {
        clock,
        rng,
        fs,
        workspace: ws,
    };

    let mut swarm = SwarmManager::create(
        deps,
        CreateSwarmConfig {
            swarm_id: Some(SwarmId::from("swarm-must1")),
            title: "must1".to_owned(),
            base_repo_path: "/work/base-repo".to_owned(),
            swarm_dir: "/state/swarms/must1".to_owned(),
            coordinator_model: ModelConfig::new("gemini-2.5-pro"),
            stall_timeout_ms: None,
            project: None,
        },
    )
    .await
    .unwrap();

    // Coordinator spawns maker-1 with isolated Worktree.
    let makers = swarm
        .add_worker(AddWorkerRequest {
            requester: COORDINATOR_NAME.to_owned(),
            name: "maker".to_owned(),
            workspace_mode: WorkspaceMode::Worktree,
            fork_from_member: None,
            model: None,
            shards: Some(1),
            brief: "Implement feature".to_owned(),
            ephemeral: false,
        })
        .await
        .unwrap();
    let maker_1 = &makers[0];
    assert_eq!(maker_1.name, "maker-1");
    assert_ne!(
        maker_1.workspace_path, "/work/base-repo",
        "replay seed={seed}: worktree must isolate from base_repo_path"
    );

    // maker-1 spawns helper checker with WorkspaceMode::Inherit -> must inherit maker-1's worktree!
    let checkers = swarm
        .add_worker(AddWorkerRequest {
            requester: "maker-1".to_owned(),
            name: "checker".to_owned(),
            workspace_mode: WorkspaceMode::Inherit,
            fork_from_member: None,
            model: None,
            shards: None,
            brief: "Verify maker-1 worktree".to_owned(),
            ephemeral: false,
        })
        .await
        .unwrap();
    let checker = &checkers[0];
    assert_eq!(
        checker.workspace_path, maker_1.workspace_path,
        "MUST-1 replay seed={seed}: Inherit worker must inherit spawning parent's workspace_path"
    );
}

struct LiveStreamBarrierProcessRunner {
    release_rx: Mutex<Option<oneshot::Receiver<()>>>,
    finished: Arc<AtomicBool>,
}

#[async_trait]
impl ProcessRunner for LiveStreamBarrierProcessRunner {
    async fn run_bash(
        &self,
        _req: BashRunRequest,
        output_tx: Option<UnboundedSender<BashOutputEvent>>,
    ) -> CoreResult<BashRunResult> {
        if let Some(ref tx) = output_tx {
            let _ = tx.unbounded_send(BashOutputEvent {
                channel: StreamChannel::Stdout,
                chunk: "live-chunk-1\n".to_owned(),
            });
        }
        let rx = self
            .release_rx
            .lock()
            .unwrap()
            .take()
            .expect("release receiver present");
        let _ = rx.await;
        if let Some(ref tx) = output_tx {
            let _ = tx.unbounded_send(BashOutputEvent {
                channel: StreamChannel::Stdout,
                chunk: "live-chunk-2\n".to_owned(),
            });
        }
        self.finished.store(true, Ordering::SeqCst);
        Ok(BashRunResult {
            exit_code: Some(0),
            tail_output: "live-chunk-1\nlive-chunk-2\n".to_owned(),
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
        Err(CoreError::Process("unused".to_owned()))
    }

    async fn send_input(&self, _task_id: &TaskId, _input: &str) -> CoreResult<()> {
        Err(CoreError::Process("unused".to_owned()))
    }

    async fn kill_task(&self, _task_id: &TaskId) -> CoreResult<()> {
        Err(CoreError::Process("unused".to_owned()))
    }

    async fn cancel_foreground(&self, _session_id: &SessionId) -> CoreResult<bool> {
        Ok(false)
    }
}

#[tokio::test]
async fn must2_bash_output_chunks_stream_live_before_run_bash_resolves() {
    let seed = 0x5EED_0102u64;
    let clock = Arc::new(VirtualClock::new(1_700_000_110_000));
    let rng = Arc::new(SeededRng::new(seed));
    let fs = Arc::new(FakeFs::new());
    let model = Arc::new(FakeModelClient::new());
    let (release_tx, release_rx) = oneshot::channel::<()>();
    let finished = Arc::new(AtomicBool::new(false));
    let process = Arc::new(LiveStreamBarrierProcessRunner {
        release_rx: Mutex::new(Some(release_rx)),
        finished: finished.clone(),
    });
    let deps = AgentRuntimeDeps {
        clock,
        rng,
        fs,
        process,
        model: model.clone(),
    };

    let cfg = AgentLoopConfig::new(
        "/state/sessions/must2.jsonl",
        "/work/repo",
        "/state/logs",
        "/run/epsilon.sock",
    );
    let mut agent = AgentLoop::create(
        deps,
        cfg,
        Some(SessionId::from("sess-must2")),
        "epsilon",
        ModelConfig::new("gemini-2.5-pro"),
        None,
    )
    .await
    .unwrap();

    let (ev_tx, mut ev_rx) = futures::channel::mpsc::unbounded();
    agent.set_event_sink(Some(ev_tx));

    model.push_turn(vec![
        Ok(ModelStreamEvent::ToolCall(ToolCall {
            id: "live-1".to_owned(),
            tool: CoreTool::Bash,
            arguments: json!({ "command": "echo streaming" }),
            thought_signature: None,
        })),
        Ok(ModelStreamEvent::Done {
            usage: None,
            finish_reason: Some("STOP".to_owned()),
        }),
    ]);
    model.push_turn(vec![
        Ok(ModelStreamEvent::TextDelta {
            text: "All streamed.".to_owned(),
            thought_signature: None,
        }),
        Ok(ModelStreamEvent::Done {
            usage: None,
            finish_reason: Some("STOP".to_owned()),
        }),
    ]);

    let run_agent = async {
        let res = agent
            .submit_prompt("Stream bash output live", PromptMode::Normal)
            .await
            .unwrap();
        // Drop the event sink so ev_rx closes cleanly once the turn settles.
        agent.set_event_sink(None);
        res
    };

    let observe = async {
        let mut release_tx = Some(release_tx);
        let mut observed_chunks = Vec::new();
        let mut chunk1_was_live = false;
        while let Some(ev) = ev_rx.next().await {
            if let DaemonEvent::BashOutputChunk { chunk, .. } = ev {
                if chunk == "live-chunk-1\n" {
                    chunk1_was_live = !finished.load(Ordering::SeqCst);
                    if let Some(tx) = release_tx.take() {
                        let _ = tx.send(());
                    }
                }
                observed_chunks.push(chunk);
            }
        }
        (observed_chunks, chunk1_was_live)
    };

    let (summary, (observed_chunks, chunk1_was_live)) =
        futures::future::join(run_agent, observe).await;
    assert_eq!(summary.tool_calls_executed, 1, "MUST-2 replay seed={seed}");
    assert!(
        chunk1_was_live,
        "MUST-2 replay seed={seed}: first BashOutputChunk must be emitted live before run_bash resolves"
    );
    assert_eq!(
        observed_chunks,
        vec!["live-chunk-1\n", "live-chunk-2\n"],
        "MUST-2 replay seed={seed}"
    );
}

#[tokio::test]
async fn must3_failed_fs_append_does_not_desync_head_id_from_disk() {
    let seed = 0x5EED_0103u64;
    let SimHarness {
        fs, model, deps, ..
    } = make_deps(seed, 1_700_000_120_000);
    let cfg = AgentLoopConfig::new(
        "/state/sessions/must3.jsonl",
        "/work/repo",
        "/state/logs",
        "/run/epsilon.sock",
    );

    let mut agent = AgentLoop::create(
        deps.clone(),
        cfg.clone(),
        Some(SessionId::from("sess-must3")),
        "epsilon",
        ModelConfig::new("gemini-2.5-pro"),
        None,
    )
    .await
    .unwrap();

    let head_before = agent.tree().head_id().cloned().unwrap();
    let len_before = agent.tree().len();

    // Inject transient disk write failure on the next append_line call.
    fs.fail_next_append("injected transient disk full");
    let err = agent
        .submit_prompt("This write fails transiently", PromptMode::Normal)
        .await
        .unwrap_err();
    assert!(
        matches!(err, CoreError::Io(_)),
        "MUST-3 replay seed={seed}: expected Io error, got {err:?}"
    );

    // In-memory tree and head_id MUST remain unchanged and consistent with disk!
    assert_eq!(
        agent.tree().head_id(),
        Some(&head_before),
        "MUST-3 replay seed={seed}: head_id must not advance when append_line fails"
    );
    assert_eq!(agent.tree().len(), len_before, "MUST-3 replay seed={seed}");
    assert_eq!(agent.state(), SessionState::Idle);

    // Subsequent prompt succeeds and remains cleanly reloadable via SessionTree::from_jsonl!
    model.push_turn(vec![
        Ok(ModelStreamEvent::TextDelta {
            text: "Recovered cleanly.".to_owned(),
            thought_signature: None,
        }),
        Ok(ModelStreamEvent::Done {
            usage: None,
            finish_reason: Some("STOP".to_owned()),
        }),
    ]);
    let summary = agent
        .submit_prompt("Retry after transient error", PromptMode::Normal)
        .await
        .unwrap();
    assert_eq!(summary.model_turns, 1);

    let raw = fs.read_to_string(&cfg.session_path).await.unwrap();
    let reloaded_tree = SessionTree::from_jsonl(&raw).unwrap();
    assert_eq!(
        reloaded_tree,
        *agent.tree(),
        "MUST-3 replay seed={seed}: JSONL on disk must reload cleanly without orphan parent_id"
    );
    let reloaded_agent = AgentLoop::load(deps, cfg).await.unwrap();
    assert_eq!(reloaded_agent.tree().len(), len_before + 2);
}

#[tokio::test]
async fn must4a_run_pending_always_restores_idle_state_on_error() {
    let seed = 0x5EED_0104u64;
    let SimHarness { model, deps, .. } = make_deps(seed, 1_700_000_130_000);
    let cfg = AgentLoopConfig::new(
        "/state/sessions/must4a.jsonl",
        "/work/repo",
        "/state/logs",
        "/run/epsilon.sock",
    );

    let mut agent = AgentLoop::create(
        deps,
        cfg,
        Some(SessionId::from("sess-must4a")),
        "epsilon",
        ModelConfig::new("gemini-2.5-pro"),
        None,
    )
    .await
    .unwrap();

    let (ev_tx, mut ev_rx) = futures::channel::mpsc::unbounded();
    agent.set_event_sink(Some(ev_tx));

    // Case 1: stream_turn fails immediately (no scripted turn queued).
    let err1 = agent
        .submit_prompt("Trigger stream_turn error", PromptMode::Normal)
        .await
        .unwrap_err();
    assert!(matches!(err1, CoreError::Model(_)));
    assert_eq!(
        agent.state(),
        SessionState::Idle,
        "MUST-4a replay seed={seed}: state must reset to Idle on stream_turn error"
    );

    // Case 2: mid-stream error after partial delta.
    model.push_turn(vec![
        Ok(ModelStreamEvent::TextDelta {
            text: "partial...".to_owned(),
            thought_signature: None,
        }),
        Err(CoreError::Model("connection reset mid-stream".to_owned())),
    ]);
    let err2 = agent
        .submit_prompt("Trigger mid-stream error", PromptMode::Normal)
        .await
        .unwrap_err();
    assert!(matches!(err2, CoreError::Model(_)));
    assert_eq!(
        agent.state(),
        SessionState::Idle,
        "MUST-4a replay seed={seed}: state must reset to Idle on mid-stream error"
    );

    let mut states = Vec::new();
    while let Ok(ev) = ev_rx.try_recv() {
        if let DaemonEvent::SessionStateChanged { state, .. } = ev {
            states.push(state);
        }
    }
    assert_eq!(
        states,
        vec![
            SessionState::Streaming,
            SessionState::Idle,
            SessionState::Streaming,
            SessionState::Idle,
        ],
        "MUST-4a replay seed={seed}"
    );
}

#[tokio::test]
async fn must4b_mid_batch_cancel_records_skipped_tool_results_before_cancelled_and_allows_followup()
{
    let seed = 0x5EED_0105u64;
    let SimHarness {
        process,
        model,
        deps,
        ..
    } = make_deps(seed, 1_700_000_140_000);
    let cfg = AgentLoopConfig::new(
        "/state/sessions/must4b.jsonl",
        "/work/repo",
        "/state/logs",
        "/run/epsilon.sock",
    );

    let mut agent = AgentLoop::create(
        deps,
        cfg,
        Some(SessionId::from("sess-must4b")),
        "epsilon",
        ModelConfig::new("gemini-2.5-pro"),
        None,
    )
    .await
    .unwrap();

    // Turn 1: model emits a batch of 3 tool calls.
    model.push_turn(vec![
        Ok(ModelStreamEvent::ToolCall(ToolCall {
            id: "c-batch-1".to_owned(),
            tool: CoreTool::Bash,
            arguments: json!({ "command": "sleep 99" }),
            thought_signature: None,
        })),
        Ok(ModelStreamEvent::ToolCall(ToolCall {
            id: "c-batch-2".to_owned(),
            tool: CoreTool::Bash,
            arguments: json!({ "command": "echo never-run-2" }),
            thought_signature: None,
        })),
        Ok(ModelStreamEvent::ToolCall(ToolCall {
            id: "c-batch-3".to_owned(),
            tool: CoreTool::Bash,
            arguments: json!({ "command": "echo never-run-3" }),
            thought_signature: None,
        })),
        Ok(ModelStreamEvent::Done {
            usage: None,
            finish_reason: Some("STOP".to_owned()),
        }),
    ]);

    let ctrl = agent.control_handle();
    process.push_outcome_with_hook(
        ScriptedBashOutcome {
            chunks: Vec::new(),
            result: BashRunResult {
                exit_code: None,
                tail_output: String::new(),
                truncated: false,
                spilled_log_path: None,
                backgrounded_task: None,
                cancelled: true,
                direnv_notice: None,
            },
        },
        move |_| {
            ctrl.request_cancel(Some("user cancelled mid-batch".to_owned()));
        },
    );

    let summary = agent
        .submit_prompt("Run 3-tool batch", PromptMode::Normal)
        .await
        .unwrap();
    assert!(summary.cancelled, "MUST-4b replay seed={seed}");
    assert_eq!(summary.tool_calls_executed, 1, "MUST-4b replay seed={seed}");
    assert_eq!(summary.tool_calls_skipped, 2, "MUST-4b replay seed={seed}");
    assert_eq!(summary.final_state, SessionState::Idle);
    assert_eq!(process.invocations().len(), 1);

    // Branch ordering:
    // [SessionMeta, User, AssistantTurn(3 calls), ToolResult(c-batch-1),
    //  ToolResult(c-batch-2, skipped=true), ToolResult(c-batch-3, skipped=true), Cancelled]
    let branch = agent.tree().active_branch().unwrap();
    assert_eq!(branch.len(), 7, "MUST-4b replay seed={seed}");
    match &branch[3].kind {
        EntryKind::ToolResult(r) => {
            assert_eq!(r.call_id, "c-batch-1");
            assert!(!r.skipped);
        }
        other => panic!("expected c-batch-1 ToolResult, got {other:?}"),
    }
    for (idx, expected_id) in [(4, "c-batch-2"), (5, "c-batch-3")] {
        match &branch[idx].kind {
            EntryKind::ToolResult(r) => {
                assert_eq!(r.call_id, expected_id);
                assert!(r.skipped, "MUST-4b replay seed={seed}");
                assert!(!r.is_error, "MUST-4b replay seed={seed}");
                assert_eq!(r.output, "Skipped due to cancellation");
            }
            other => panic!("expected skipped ToolResult for {expected_id}, got {other:?}"),
        }
    }
    assert!(matches!(
        &branch[6].kind,
        EntryKind::Cancelled { reason: Some(r) } if r == "user cancelled mid-batch"
    ));

    // Follow-up turn must project ALL 3 FunctionResponses right after the 3 FunctionCalls!
    model.push_turn(vec![
        Ok(ModelStreamEvent::TextDelta {
            text: "Acknowledged cancellation and ready for next task.".to_owned(),
            thought_signature: None,
        }),
        Ok(ModelStreamEvent::Done {
            usage: None,
            finish_reason: Some("STOP".to_owned()),
        }),
    ]);
    let followup = agent
        .submit_prompt("Do something else instead", PromptMode::Normal)
        .await
        .unwrap();
    assert_eq!(followup.model_turns, 1);
    assert_eq!(followup.final_state, SessionState::Idle);

    let reqs = model.requests();
    assert_eq!(reqs.len(), 2);
    let model_idx = reqs[1]
        .contents
        .iter()
        .position(|m| m.role == ModelMessageRole::Model)
        .expect("model message present");
    let tool_msg = &reqs[1].contents[model_idx + 1];
    assert_eq!(tool_msg.role, ModelMessageRole::Tool);
    let resp_ids: Vec<&str> = tool_msg
        .parts
        .iter()
        .filter_map(|p| match p {
            ModelPart::FunctionResponse(r) => Some(r.call_id.as_str()),
            _ => None,
        })
        .collect();
    assert_eq!(
        resp_ids,
        vec!["c-batch-1", "c-batch-2", "c-batch-3"],
        "MUST-4b replay seed={seed}: zero dangling FunctionCalls on follow-up turn"
    );
}

#[test]
fn must5_cron_sunday_7_step_matches_sunday_0_step() {
    // 2024-03-02T23:59:00Z (Saturday 23:59 UTC; next midnight is Sunday 2024-03-03T00:00:00Z).
    let start_ms: u64 = 1_709_423_940_000;
    let day_ms: u64 = 86_400_000;

    let collect_fires = |expr: &str, count: usize| -> Vec<u64> {
        let cron = CronExpr::parse(expr).unwrap();
        let mut cursor = start_ms;
        let mut out = Vec::with_capacity(count);
        for _ in 0..count {
            let next = cron.next_fire_after(cursor).expect("upcoming fire");
            out.push(next);
            cursor = next;
        }
        out
    };

    // 7/2 must match Sun, Tue, Thu, Sat — identical to 0/2!
    let fires_7_2 = collect_fires("0 0 * * 7/2", 8);
    let fires_0_2 = collect_fires("0 0 * * 0/2", 8);
    assert_eq!(fires_7_2, fires_0_2, "MUST-5: 7/2 must equal 0/2");
    // Sun (day 0), Tue (day 2), Thu (day 4), Sat (day 6), Sun (day 7)
    let sun_midnight = start_ms + 60_000;
    assert_eq!(
        &fires_7_2[..5],
        &[
            sun_midnight,
            sun_midnight + 2 * day_ms,
            sun_midnight + 4 * day_ms,
            sun_midnight + 6 * day_ms,
            sun_midnight + 7 * day_ms,
        ]
    );

    // 7/1 must match all 7 days of the week — identical to 0/1 and *!
    let fires_7_1 = collect_fires("0 0 * * 7/1", 7);
    let fires_0_1 = collect_fires("0 0 * * 0/1", 7);
    let fires_star = collect_fires("0 0 * * *", 7);
    assert_eq!(fires_7_1, fires_0_1, "MUST-5: 7/1 must equal 0/1");
    assert_eq!(fires_7_1, fires_star, "MUST-5: 7/1 must match all 7 days");
}

#[tokio::test]
async fn must6_model_change_persists_across_set_member_model_and_fork_override() {
    let seed = 0x5EED_0106u64;
    let clock = Arc::new(VirtualClock::new(1_700_000_150_000));
    let rng = Arc::new(SeededRng::new(seed));
    let fs = Arc::new(FakeFs::new());
    let ws = Arc::new(FakeWorkspaceBackend::new());
    let swarm_deps = SwarmDeps {
        clock: clock.clone(),
        rng: rng.clone(),
        fs: fs.clone(),
        workspace: ws.clone(),
    };

    let mut swarm = SwarmManager::create(
        swarm_deps.clone(),
        CreateSwarmConfig {
            swarm_id: Some(SwarmId::from("swarm-must6")),
            title: "must6".to_owned(),
            base_repo_path: "/work/repo".to_owned(),
            swarm_dir: "/state/swarms/must6".to_owned(),
            coordinator_model: ModelConfig::new("gemini-2.5-pro"),
            stall_timeout_ms: None,
            project: None,
        },
    )
    .await
    .unwrap();

    swarm
        .add_worker(AddWorkerRequest {
            requester: COORDINATOR_NAME.to_owned(),
            name: "maker".to_owned(),
            workspace_mode: WorkspaceMode::Worktree,
            fork_from_member: None,
            model: None,
            shards: None,
            brief: "Start work".to_owned(),
            ephemeral: false,
        })
        .await
        .unwrap();

    // Update maker's model via set_member_model, stop swarm, reload both SwarmManager and AgentLoop.
    let flash_model = ModelConfig::new("gemini-2.5-flash");
    swarm
        .set_member_model(COORDINATOR_NAME, "maker", flash_model.clone())
        .await
        .unwrap();
    swarm.mark_all_stopped().await.unwrap();

    let mut reloaded_swarm = SwarmManager::load(swarm_deps, "/state/swarms/must6")
        .await
        .unwrap();
    assert_eq!(
        reloaded_swarm.member("maker").unwrap().model,
        flash_model,
        "MUST-6 replay seed={seed}: roster must preserve updated model"
    );

    let agent_deps = AgentRuntimeDeps {
        clock: clock.clone(),
        rng: rng.clone(),
        fs: fs.clone(),
        process: Arc::new(FakeProcessRunner::new()),
        model: Arc::new(FakeModelClient::new()),
    };
    let maker_cfg = AgentLoopConfig::new(
        reloaded_swarm.member_session_path("maker"),
        reloaded_swarm
            .member("maker")
            .unwrap()
            .workspace_path
            .clone(),
        "/state/logs",
        "/run/epsilon.sock",
    );
    let revived_maker = AgentLoop::load(agent_deps.clone(), maker_cfg)
        .await
        .unwrap();
    assert_eq!(
        revived_maker.model_config(),
        &flash_model,
        "MUST-6 replay seed={seed}: reviving Stopped member must reload ModelChange from JSONL"
    );

    // Fork from maker (which now has SessionMeta(pro) -> ModelChange(flash)) with --model pro-exp!
    let exp_model = ModelConfig::new("gemini-2.5-pro-exp");
    reloaded_swarm
        .add_worker(AddWorkerRequest {
            requester: COORDINATOR_NAME.to_owned(),
            name: "forked-exp".to_owned(),
            workspace_mode: WorkspaceMode::Fork,
            fork_from_member: Some("maker".to_owned()),
            model: Some(exp_model.clone()),
            shards: None,
            brief: "Audit with exp model".to_owned(),
            ephemeral: false,
        })
        .await
        .unwrap();

    let forked_cfg = AgentLoopConfig::new(
        reloaded_swarm.member_session_path("forked-exp"),
        reloaded_swarm
            .member("forked-exp")
            .unwrap()
            .workspace_path
            .clone(),
        "/state/logs",
        "/run/epsilon.sock",
    );
    let loaded_fork = AgentLoop::load(agent_deps.clone(), forked_cfg)
        .await
        .unwrap();
    assert_eq!(
        loaded_fork.model_config(),
        &exp_model,
        "MUST-6 replay seed={seed}: forked worker must load overridden model even after parent ModelChange"
    );
    assert!(
        loaded_fork
            .tree()
            .active_branch()
            .unwrap()
            .iter()
            .any(|e| matches!(&e.kind, EntryKind::ModelChange { model } if model == &exp_model)),
        "MUST-6 replay seed={seed}: forked JSONL must persist ModelChange entry"
    );

    // Also verify forking back to the original root model (gemini-2.5-pro) overrides parent's flash!
    let orig_pro = ModelConfig::new("gemini-2.5-pro");
    reloaded_swarm
        .add_worker(AddWorkerRequest {
            requester: COORDINATOR_NAME.to_owned(),
            name: "forked-pro".to_owned(),
            workspace_mode: WorkspaceMode::Inherit,
            fork_from_member: Some("maker".to_owned()),
            model: Some(orig_pro.clone()),
            shards: None,
            brief: "Audit with pro".to_owned(),
            ephemeral: false,
        })
        .await
        .unwrap();
    let forked_pro_cfg = AgentLoopConfig::new(
        reloaded_swarm.member_session_path("forked-pro"),
        reloaded_swarm
            .member("forked-pro")
            .unwrap()
            .workspace_path
            .clone(),
        "/state/logs",
        "/run/epsilon.sock",
    );
    let loaded_fork_pro = AgentLoop::load(agent_deps, forked_pro_cfg).await.unwrap();
    assert_eq!(
        loaded_fork_pro.model_config(),
        &orig_pro,
        "MUST-6 replay seed={seed}: forked worker overriding back to root model must still persist ModelChange"
    );
}

struct FailOnIsDirtyWorkspaceBackend {
    inner: FakeWorkspaceBackend,
    is_dirty_called: AtomicBool,
}

#[async_trait]
impl WorkspaceBackend for FailOnIsDirtyWorkspaceBackend {
    fn name(&self) -> &'static str {
        self.inner.name()
    }

    async fn detect(&self, repo_path: &str) -> CoreResult<bool> {
        self.inner.detect(repo_path).await
    }

    async fn create(
        &self,
        repo_path: &str,
        name: &str,
        mode: WorkspaceMode,
    ) -> CoreResult<WorkspaceHandle> {
        self.inner.create(repo_path, name, mode).await
    }

    async fn fork(&self, source: &WorkspaceHandle, new_name: &str) -> CoreResult<WorkspaceHandle> {
        self.inner.fork(source, new_name).await
    }

    async fn is_dirty(&self, _handle: &WorkspaceHandle) -> CoreResult<DirtyStatus> {
        self.is_dirty_called.store(true, Ordering::SeqCst);
        Err(CoreError::Workspace(
            "corrupt worktree git index".to_owned(),
        ))
    }

    async fn remove(&self, handle: &WorkspaceHandle, force: bool) -> CoreResult<()> {
        self.inner.remove(handle, force).await
    }

    async fn salvage(&self, handle: &WorkspaceHandle) -> CoreResult<SalvageReport> {
        self.inner.salvage(handle).await
    }
}

#[tokio::test]
async fn should2_and_should4_sanitized_spilled_log_and_force_kill_skips_is_dirty() {
    let seed = 0x5EED_0107u64;

    // SHOULD-2: call.id with path traversal chars is sanitized to [A-Za-z0-9_-].
    let SimHarness {
        fs,
        process,
        model,
        deps,
        ..
    } = make_deps(seed, 1_700_000_160_000);
    let mut cfg = AgentLoopConfig::new(
        "/state/sessions/should2.jsonl",
        "/work/repo",
        "/state/spilled",
        "/run/epsilon.sock",
    );
    cfg.bash_tail_max_bytes = 16;

    let mut agent = AgentLoop::create(
        deps,
        cfg,
        Some(SessionId::from("sess-san")),
        "epsilon",
        ModelConfig::new("gemini-2.5-pro"),
        None,
    )
    .await
    .unwrap();

    model.push_turn(vec![
        Ok(ModelStreamEvent::ToolCall(ToolCall {
            id: "../../evil/call?1".to_owned(),
            tool: CoreTool::Bash,
            arguments: json!({ "command": "echo big" }),
            thought_signature: None,
        })),
        Ok(ModelStreamEvent::Done {
            usage: None,
            finish_reason: Some("STOP".to_owned()),
        }),
    ]);
    process.push_outcome(ScriptedBashOutcome {
        chunks: Vec::new(),
        result: BashRunResult {
            exit_code: Some(0),
            tail_output: "0123456789abcdefghijklmnopqrstuvwxyz".to_owned(),
            truncated: false,
            spilled_log_path: None,
            backgrounded_task: None,
            cancelled: false,
            direnv_notice: None,
        },
    });
    model.push_turn(vec![
        Ok(ModelStreamEvent::TextDelta {
            text: "Done.".to_owned(),
            thought_signature: None,
        }),
        Ok(ModelStreamEvent::Done {
            usage: None,
            finish_reason: Some("STOP".to_owned()),
        }),
    ]);

    agent
        .submit_prompt("Trigger spill", PromptMode::Normal)
        .await
        .unwrap();
    let expected_spill = "/state/spilled/sess-san-______evil_call_1.log";
    assert!(
        fs.exists(expected_spill).await.unwrap(),
        "SHOULD-2 replay seed={seed}: spilled log must be sanitized inside spilled_log_dir"
    );

    // SHOULD-4: force kill skips is_dirty even when is_dirty would error.
    let ws = Arc::new(FailOnIsDirtyWorkspaceBackend {
        inner: FakeWorkspaceBackend::new(),
        is_dirty_called: AtomicBool::new(false),
    });
    let swarm_deps = SwarmDeps {
        clock: Arc::new(VirtualClock::new(1_700_000_160_000)),
        rng: Arc::new(SeededRng::new(seed)),
        fs: Arc::new(FakeFs::new()),
        workspace: ws.clone(),
    };
    let mut swarm = SwarmManager::create(
        swarm_deps,
        CreateSwarmConfig {
            swarm_id: Some(SwarmId::from("swarm-should4")),
            title: "should4".to_owned(),
            base_repo_path: "/work/repo".to_owned(),
            swarm_dir: "/state/swarms/should4".to_owned(),
            coordinator_model: ModelConfig::new("gemini-2.5-pro"),
            stall_timeout_ms: None,
            project: None,
        },
    )
    .await
    .unwrap();
    swarm
        .add_worker(AddWorkerRequest {
            requester: COORDINATOR_NAME.to_owned(),
            name: "broken-wt".to_owned(),
            workspace_mode: WorkspaceMode::Worktree,
            fork_from_member: None,
            model: None,
            shards: None,
            brief: "Work".to_owned(),
            ephemeral: false,
        })
        .await
        .unwrap();

    let killed = swarm
        .kill_worker(COORDINATOR_NAME, "broken-wt", true)
        .await
        .unwrap();
    assert_eq!(killed.state, MemberState::Killed);
    assert!(
        !ws.is_dirty_called.load(Ordering::SeqCst),
        "SHOULD-4 replay seed={seed}: force kill must skip is_dirty"
    );
}

#[tokio::test]
async fn p01_auto_backgrounded_bash_includes_no_sleep_polling_guidance() {
    let seed = 0x5EED_0201u64;
    let SimHarness {
        clock,
        process,
        model,
        deps,
        ..
    } = make_deps(seed, 1_700_000_201_000);

    let cfg = AgentLoopConfig::new(
        "/state/sessions/p01-bg-guidance.jsonl",
        "/work/repo",
        "/state/spilled",
        "/run/epsilon-test.sock",
    );
    let mut agent = AgentLoop::create(
        deps,
        cfg,
        Some(SessionId::from("sess-p01")),
        "epsilon",
        ModelConfig::new("gemini-2.5-pro"),
        None,
    )
    .await
    .unwrap();

    // Turn 1: bash command that auto-backgrounds via wait_ms + explicit background: true command.
    let auto_task_id = TaskId::from("task-auto-99");
    model.push_turn(vec![
        Ok(ModelStreamEvent::ToolCall(ToolCall {
            id: "call-auto-bg".to_owned(),
            tool: CoreTool::Bash,
            arguments: json!({ "command": "cargo test --workspace", "wait_ms": 500 }),
            thought_signature: None,
        })),
        Ok(ModelStreamEvent::ToolCall(ToolCall {
            id: "call-explicit-bg".to_owned(),
            tool: CoreTool::Bash,
            arguments: json!({ "command": "tail -f app.log", "background": true }),
            thought_signature: None,
        })),
        Ok(ModelStreamEvent::Done {
            usage: None,
            finish_reason: Some("STOP".to_owned()),
        }),
    ]);

    process.push_outcome(ScriptedBashOutcome {
        chunks: Vec::new(),
        result: BashRunResult {
            exit_code: None,
            tail_output: "compiling...".to_owned(),
            truncated: false,
            spilled_log_path: Some("/state/spilled/task-auto-99.log".to_owned()),
            backgrounded_task: Some(TaskInfo {
                id: auto_task_id.clone(),
                session_id: SessionId::from("sess-p01"),
                command: "cargo test --workspace".to_owned(),
                cwd: "/work/repo".to_owned(),
                state: TaskState::Running,
                started_at_ms: clock.now_ms(),
                finished_at_ms: None,
                log_path: Some("/state/spilled/task-auto-99.log".to_owned()),
            }),
            cancelled: false,
            direnv_notice: None,
        },
    });

    // Turn 2: model ends its turn without polling to await completion wake-up.
    model.push_turn(vec![
        Ok(ModelStreamEvent::TextDelta {
            text: "Ending turn to wait for automatic completion wake-up.".to_owned(),
            thought_signature: None,
        }),
        Ok(ModelStreamEvent::Done {
            usage: None,
            finish_reason: Some("STOP".to_owned()),
        }),
    ]);

    agent
        .submit_prompt("Run background checks", PromptMode::Normal)
        .await
        .unwrap();

    let tool_results: Vec<_> = agent
        .tree()
        .active_branch()
        .unwrap()
        .into_iter()
        .filter_map(|e| match &e.kind {
            EntryKind::ToolResult(r) => Some(r.clone()),
            _ => None,
        })
        .collect();
    assert_eq!(tool_results.len(), 2, "P0.1 replay seed={seed}");

    let auto_out = &tool_results[0].output;
    assert!(
        auto_out.contains("task-auto-99"),
        "expected task ID in auto-bg output: {auto_out}"
    );
    assert!(
        auto_out.contains("/state/spilled/task-auto-99.log"),
        "expected log path in auto-bg output: {auto_out}"
    );
    assert!(
        auto_out.contains("Do NOT poll with `sleep`"),
        "expected explicit no-sleep-polling guidance: {auto_out}"
    );
    assert!(
        auto_out.contains("end your turn without further tool calls"),
        "expected end-turn wake-up guidance: {auto_out}"
    );
    assert!(
        auto_out.contains("wait_ms"),
        "expected wait_ms inline-wait guidance: {auto_out}"
    );

    let explicit_out = &tool_results[1].output;
    assert!(
        explicit_out.contains("Do NOT poll with `sleep`"),
        "expected explicit no-sleep-polling guidance on background=true: {explicit_out}"
    );
}

type StreamEventStep = (
    CoreResult<ModelStreamEvent>,
    Option<Box<dyn FnOnce() + Send>>,
);

#[derive(Default)]
struct HookedModelState {
    turns: VecDeque<Vec<StreamEventStep>>,
    requests: Vec<ModelRequest>,
}

/// Deterministic `ModelClient` that can execute a hook immediately before yielding a scripted
/// stream event (used to deterministically inject mid-stream `QueueSteer` interrupts).
#[derive(Default)]
struct HookedModelClient {
    state: Mutex<HookedModelState>,
}

impl HookedModelClient {
    fn push_turn(&self, steps: Vec<StreamEventStep>) {
        self.state.lock().unwrap().turns.push_back(steps);
    }

    fn requests(&self) -> Vec<ModelRequest> {
        self.state.lock().unwrap().requests.clone()
    }
}

#[async_trait]
impl ModelClient for HookedModelClient {
    async fn stream_turn(&self, req: ModelRequest) -> CoreResult<ModelEventStream> {
        let steps = {
            let mut guard = self.state.lock().unwrap();
            guard.requests.push(req);
            guard.turns.pop_front().ok_or_else(|| {
                CoreError::Model("no scripted turn queued in HookedModelClient".to_owned())
            })?
        };
        let stream = futures::stream::unfold(steps.into_iter(), |mut iter| async move {
            let (ev, hook) = iter.next()?;
            if let Some(f) = hook {
                f();
            }
            Some((ev, iter))
        });
        Ok(Box::pin(stream))
    }
}

#[tokio::test]
async fn p04_mid_stream_steer_after_thought_only_does_not_persist_partial_assistant_turn() {
    let seed = 0x5EED_0204u64;
    let clock = Arc::new(VirtualClock::new(1_700_000_204_000));
    let rng = Arc::new(SeededRng::new(seed));
    let fs = Arc::new(FakeFs::new());
    let process = Arc::new(FakeProcessRunner::new());
    let model = Arc::new(HookedModelClient::default());
    let deps = AgentRuntimeDeps {
        clock,
        rng,
        fs,
        process,
        model: model.clone(),
    };

    let cfg = AgentLoopConfig::new(
        "/state/sessions/p04-thought-steer.jsonl",
        "/work/repo",
        "/state/spilled",
        "/run/epsilon-test.sock",
    );
    let mut agent = AgentLoop::create(
        deps,
        cfg,
        Some(SessionId::from("sess-p04-thought")),
        "epsilon",
        ModelConfig::new("gemini-2.5-pro"),
        None,
    )
    .await
    .unwrap();

    // Part A: Steer arrives after ThoughtDelta ONLY (no Text or ToolCall received yet).
    let ctrl = agent.control_handle();
    model.push_turn(vec![
        (
            Ok(ModelStreamEvent::ThoughtDelta {
                text: "Internal reasoning before any output...".to_owned(),
                thought_signature: None,
            }),
            None,
        ),
        (
            Ok(ModelStreamEvent::TextDelta {
                text: "This text must never be ingested because steer aborted stream.".to_owned(),
                thought_signature: None,
            }),
            Some(Box::new(move || {
                ctrl.enqueue_steer("Pivot immediately to plan B!");
            })),
        ),
        (
            Ok(ModelStreamEvent::Done {
                usage: None,
                finish_reason: Some("STOP".to_owned()),
            }),
            None,
        ),
    ]);

    model.push_turn(vec![
        (
            Ok(ModelStreamEvent::TextDelta {
                text: "Executed plan B cleanly.".to_owned(),
                thought_signature: None,
            }),
            None,
        ),
        (
            Ok(ModelStreamEvent::Done {
                usage: Some(TokenUsage {
                    prompt_tokens: 12,
                    output_tokens: 6,
                    ..TokenUsage::default()
                }),
                finish_reason: Some("STOP".to_owned()),
            }),
            None,
        ),
    ]);

    let summary = agent
        .submit_prompt("Start plan A", PromptMode::Normal)
        .await
        .unwrap();
    assert_eq!(summary.final_state, SessionState::Idle);

    // Branch must contain strictly: [SessionMeta, User(Normal), User(Steer), AssistantTurn(Plan B)].
    // No empty or thought-only partial AssistantTurn may be persisted!
    let branch = agent.tree().active_branch().unwrap();
    assert_eq!(branch.len(), 4, "P0.4 replay seed={seed}: {branch:?}");
    assert!(matches!(
        &branch[1].kind,
        EntryKind::UserMessage {
            mode: PromptMode::Normal,
            ..
        }
    ));
    assert!(matches!(
        &branch[2].kind,
        EntryKind::UserMessage {
            mode: PromptMode::Steer,
            text,

        from: None,
        delegated_by: None,
    } if text == "Pivot immediately to plan B!"
    ));
    assert!(matches!(
        &branch[3].kind,
        EntryKind::AssistantTurn { parts, .. } if parts.iter().any(|p| matches!(
            p,
            epsilon_proto::AssistantPart::Text { text, .. } if text == "Executed plan B cleanly."
        ))
    ));

    // Turn 2's projected ModelRequest must contain NO corrupted thought-only Model turn!
    let reqs = model.requests();
    assert_eq!(reqs.len(), 2);
    assert!(
        reqs[1]
            .contents
            .iter()
            .all(|msg| msg.role == ModelMessageRole::User),
        "P0.4 replay seed={seed}: steered request must not contain partial Model turn: {:?}",
        reqs[1].contents
    );

    // Part B: If a ToolCall was already emitted before mid-stream steer, PR-10 persistence and
    // skipped ToolResult semantics remain completely intact!
    let ctrl2 = agent.control_handle();
    model.push_turn(vec![
        (
            Ok(ModelStreamEvent::ThoughtDelta {
                text: "Planning tool call".to_owned(),
                thought_signature: Some("sig-1".to_owned()),
            }),
            None,
        ),
        (
            Ok(ModelStreamEvent::ToolCall(ToolCall {
                id: "call-mid-stream".to_owned(),
                tool: CoreTool::Bash,
                arguments: json!({ "command": "echo should-skip" }),
                thought_signature: None,
            })),
            None,
        ),
        (
            Ok(ModelStreamEvent::Done {
                usage: None,
                finish_reason: Some("STOP".to_owned()),
            }),
            Some(Box::new(move || {
                ctrl2.enqueue_steer("Skip that tool and answer directly.");
            })),
        ),
    ]);
    model.push_turn(vec![
        (
            Ok(ModelStreamEvent::TextDelta {
                text: "Answered directly without running skipped tool.".to_owned(),
                thought_signature: None,
            }),
            None,
        ),
        (
            Ok(ModelStreamEvent::Done {
                usage: None,
                finish_reason: Some("STOP".to_owned()),
            }),
            None,
        ),
    ]);

    let summary2 = agent
        .submit_prompt("Run a tool", PromptMode::Normal)
        .await
        .unwrap();
    assert_eq!(summary2.tool_calls_executed, 0);
    assert_eq!(summary2.tool_calls_skipped, 1);

    let branch2 = agent.tree().active_branch().unwrap();
    // Added: User(Normal), AssistantTurn(Thought+ToolCall), ToolResult(skipped), User(Steer), AssistantTurn(direct)
    assert_eq!(branch2.len(), 9, "P0.4 PR-10 replay seed={seed}");
    assert!(matches!(
        &branch2[6].kind,
        EntryKind::ToolResult(r) if r.call_id == "call-mid-stream" && r.skipped
    ));
}

#[tokio::test]
async fn p22_spilled_bash_output_uses_head_and_tail_truncation_within_budget() {
    let seed = 0x5EED_0222u64;
    let SimHarness {
        fs,
        process,
        model,
        deps,
        ..
    } = make_deps(seed, 1_700_000_222_000);

    let mut cfg = AgentLoopConfig::new(
        "/state/sessions/p22-head-tail.jsonl",
        "/work/repo",
        "/state/spilled",
        "/run/epsilon-test.sock",
    );
    cfg.bash_tail_max_bytes = 256;

    let mut agent = AgentLoop::create(
        deps,
        cfg,
        Some(SessionId::from("sess-p22")),
        "epsilon",
        ModelConfig::new("gemini-2.5-pro"),
        None,
    )
    .await
    .unwrap();

    let big_output = format!(
        "HEAD_START_🦀_{}{}_TAIL_FINISH_中",
        "🦀中é".repeat(80),
        "z".repeat(400)
    );

    model.push_turn(vec![
        Ok(ModelStreamEvent::ToolCall(ToolCall {
            id: "call-headtail".to_owned(),
            tool: CoreTool::Bash,
            arguments: json!({ "command": "cat huge_utf8.log" }),
            thought_signature: None,
        })),
        Ok(ModelStreamEvent::Done {
            usage: None,
            finish_reason: Some("STOP".to_owned()),
        }),
    ]);
    process.push_outcome(ScriptedBashOutcome {
        chunks: vec![BashOutputEvent {
            channel: StreamChannel::Stdout,
            chunk: big_output.clone(),
        }],
        result: BashRunResult {
            exit_code: Some(0),
            tail_output: big_output.clone(),
            truncated: false,
            spilled_log_path: None,
            backgrounded_task: None,
            cancelled: false,
            direnv_notice: None,
        },
    });
    model.push_turn(vec![
        Ok(ModelStreamEvent::TextDelta {
            text: "Inspected head and tail.".to_owned(),
            thought_signature: None,
        }),
        Ok(ModelStreamEvent::Done {
            usage: None,
            finish_reason: Some("STOP".to_owned()),
        }),
    ]);

    agent
        .submit_prompt("Read huge UTF-8 output", PromptMode::Normal)
        .await
        .unwrap();

    let expected_spill = "/state/spilled/sess-p22-call-headtail.log";
    assert_eq!(
        fs.read_to_string(expected_spill).await.unwrap(),
        big_output,
        "P2.2 replay seed={seed}: spilled log must retain exact full output"
    );

    let tool_result = agent
        .tree()
        .active_branch()
        .unwrap()
        .into_iter()
        .find_map(|e| match &e.kind {
            EntryKind::ToolResult(r) => Some(r.clone()),
            _ => None,
        })
        .expect("ToolResult present");

    assert_eq!(
        tool_result.spilled_log_path.as_deref(),
        Some(expected_spill)
    );
    assert!(
        tool_result.output.len() <= 256,
        "P2.2 replay seed={seed}: output len {} exceeded max_bytes 256",
        tool_result.output.len()
    );
    assert!(
        tool_result.output.starts_with("HEAD_START_🦀"),
        "expected head prefix preserved: {}",
        tool_result.output
    );
    assert!(
        tool_result.output.ends_with("TAIL_FINISH_中"),
        "expected tail suffix preserved: {}",
        tool_result.output
    );
    assert!(
        tool_result
            .output
            .contains(&format!("bytes omitted; full log: {expected_spill}] ...")),
        "expected inline omission marker with full log path: {}",
        tool_result.output
    );
}

async fn run_board_filtering_scenario(
    seed: u64,
) -> (String, String, Vec<Vec<epsilon_core::WakeUpDelivery>>) {
    let clock = Arc::new(VirtualClock::new(1_700_000_090_000));
    let rng = Arc::new(SeededRng::new(seed));
    let fs = Arc::new(FakeFs::new());
    let ws = Arc::new(FakeWorkspaceBackend::new());
    let deps = SwarmDeps {
        clock: clock.clone(),
        rng: rng.clone(),
        fs: fs.clone(),
        workspace: ws.clone(),
    };

    let mut swarm = SwarmManager::create(
        deps,
        CreateSwarmConfig {
            swarm_id: Some(SwarmId::from("swarm-p21")),
            title: "p21-board-filtering".to_owned(),
            base_repo_path: "/work/repo".to_owned(),
            swarm_dir: "/state/swarms/p21".to_owned(),
            coordinator_model: ModelConfig::new("gemini-2.5-pro"),
            stall_timeout_ms: None,
            project: None,
        },
    )
    .await
    .unwrap();

    swarm
        .add_worker(AddWorkerRequest {
            requester: COORDINATOR_NAME.to_owned(),
            name: "worker".to_owned(),
            workspace_mode: WorkspaceMode::Worktree,
            fork_from_member: None,
            model: None,
            shards: Some(3),
            brief: "Run assigned task.".to_owned(),
            ephemeral: false,
        })
        .await
        .unwrap();

    let mut all_wakes = Vec::new();

    // Seq 1: worker-1 posts to @coordinator with code-quoted `@worker-2` and fenced @worker-3.
    // Only coordinator should wake; sender's cursor stays at 0 (advances strictly on delivery).
    clock.advance(100);
    let (m1, w1) = swarm
        .post_board(
            "worker-1",
            "Report for @coordinator: do not ping `@worker-2`\n```bash\nepsilon board post --to @worker-3 hi\n```",
            &[],
            false,
        )
        .await
        .unwrap();
    assert_eq!(m1.seq, 1, "replay seed={seed}");
    assert_eq!(m1.mentions, vec!["coordinator"], "replay seed={seed}");
    assert_eq!(w1.len(), 1, "replay seed={seed}");
    assert_eq!(w1[0].member, COORDINATOR_NAME);
    assert_eq!(swarm.member("worker-1").unwrap().last_board_seq, 0);
    assert_eq!(swarm.member(COORDINATOR_NAME).unwrap().last_board_seq, 1);
    all_wakes.push(w1);

    // Seq 2: worker-2 posts unmentioned status update (stays unread for coordinator).
    clock.advance(100);
    let (m2, w2) = swarm
        .post_board("worker-2", "Worker-2 running local checks.", &[], false)
        .await
        .unwrap();
    assert_eq!(m2.seq, 2);
    assert!(w2.is_empty());
    assert_eq!(swarm.member("worker-2").unwrap().last_board_seq, 0);
    all_wakes.push(w2);

    // Seq 3: worker-2 reports to @coordinator -> coordinator sees full unread board context [2, 3].
    clock.advance(100);
    let (m3, w3) = swarm
        .post_board("worker-2", "@coordinator worker-2 large report", &[], false)
        .await
        .unwrap();
    assert_eq!(m3.seq, 3);
    assert_eq!(w3.len(), 1);
    assert_eq!(w3[0].member, COORDINATOR_NAME);
    let coord_seqs_3: Vec<u64> = w3[0].unread_messages.iter().map(|m| m.seq).collect();
    assert_eq!(
        coord_seqs_3,
        vec![2, 3],
        "coordinator must keep full unread board context (replay seed={seed})"
    );
    all_wakes.push(w3);

    // Seq 4: coordinator posts an unmentioned note -> cursor stays at 3 (delivery cursor only).
    clock.advance(100);
    let (m4, w4) = swarm
        .post_board(
            COORDINATOR_NAME,
            "Coordinator tracking slice progress.",
            &[],
            false,
        )
        .await
        .unwrap();
    assert_eq!(m4.seq, 4);
    assert!(w4.is_empty());
    assert_eq!(swarm.member(COORDINATOR_NAME).unwrap().last_board_seq, 3);
    all_wakes.push(w4);

    // Seq 5: coordinator wakes worker-3 (whose last_board_seq is still 0!).
    // worker-3 must ONLY receive seq 5 (no unrelated sibling chatter from seq 1..4!).
    clock.advance(100);
    assert_eq!(swarm.member("worker-3").unwrap().last_board_seq, 0);
    let (m5, w5) = swarm
        .post_board(COORDINATOR_NAME, "@worker-3 please audit slice", &[], false)
        .await
        .unwrap();
    assert_eq!(m5.seq, 5);
    assert_eq!(w5.len(), 1);
    assert_eq!(w5[0].member, "worker-3");
    let w3_seqs_5: Vec<u64> = w5[0].unread_messages.iter().map(|m| m.seq).collect();
    assert_eq!(
        w3_seqs_5,
        vec![5],
        "non-coordinator worker must not receive unrelated sibling chatter (replay seed={seed})"
    );
    all_wakes.push(w5);

    // Seq 6: coordinator wakes worker-1 -> worker-1 must NOT self-echo seq 1 or see seq 2..5.
    clock.advance(100);
    let (m6, w6) = swarm
        .post_board(
            COORDINATOR_NAME,
            "@worker-1 please address feedback",
            &[],
            false,
        )
        .await
        .unwrap();
    assert_eq!(m6.seq, 6);
    assert_eq!(w6.len(), 1);
    assert_eq!(w6[0].member, "worker-1");
    let w1_seqs_6: Vec<u64> = w6[0].unread_messages.iter().map(|m| m.seq).collect();
    assert_eq!(
        w1_seqs_6,
        vec![6],
        "worker-1 must not self-echo own posts or unrelated chatter (replay seed={seed})"
    );
    all_wakes.push(w6);

    // Seq 7: worker-3 explicitly self-mentions @worker-3 alongside @coordinator.
    // worker-3's cursor stays at 5, coordinator wakes and does NOT self-echo seq 4..6!
    clock.advance(100);
    let (m7, w7) = swarm
        .post_board(
            "worker-3",
            "@coordinator audit complete (note for @worker-3)",
            &[],
            false,
        )
        .await
        .unwrap();
    assert_eq!(m7.seq, 7);
    assert_eq!(w7.len(), 1);
    assert_eq!(w7[0].member, COORDINATOR_NAME);
    let coord_seqs_7: Vec<u64> = w7[0].unread_messages.iter().map(|m| m.seq).collect();
    assert_eq!(
        coord_seqs_7,
        vec![7],
        "coordinator must never self-echo its own posts seq 4..6 (replay seed={seed})"
    );
    assert_eq!(swarm.member("worker-3").unwrap().last_board_seq, 5);
    all_wakes.push(w7);

    // Seq 8: coordinator wakes worker-3 again -> even though worker-3.last_board_seq was 5,
    // seq 7 was authored by worker-3 so `entry.from != target` MUST prevent self-echo!
    clock.advance(100);
    let (m8, w8) = swarm
        .post_board(COORDINATOR_NAME, "@worker-3 thanks, wrap up", &[], false)
        .await
        .unwrap();
    assert_eq!(m8.seq, 8);
    assert_eq!(w8.len(), 1);
    assert_eq!(w8[0].member, "worker-3");
    let w3_seqs_8: Vec<u64> = w8[0].unread_messages.iter().map(|m| m.seq).collect();
    assert_eq!(
        w3_seqs_8,
        vec![8],
        "entry.from == target must always be excluded from unread slices (replay seed={seed})"
    );
    all_wakes.push(w8);

    // Seq 9: @all broadcast wakes all workers with [seq 9], never self-wakes coordinator.
    clock.advance(100);
    let (m9, w9) = swarm
        .post_board(COORDINATOR_NAME, "@all freeze merges now", &[], false)
        .await
        .unwrap();
    assert_eq!(m9.seq, 9);
    let broadcast_members: Vec<&str> = w9.iter().map(|w| w.member.as_str()).collect();
    assert_eq!(broadcast_members, vec!["worker-1", "worker-2", "worker-3"]);
    for delivery in &w9 {
        let seqs: Vec<u64> = delivery.unread_messages.iter().map(|m| m.seq).collect();
        assert_eq!(seqs, vec![9], "replay seed={seed}");
    }
    all_wakes.push(w9);

    // Durable board_tail(0) must still return all 9 messages unchanged in monotonic order.
    let full_tail = swarm.board_tail(0);
    let full_seqs: Vec<u64> = full_tail.iter().map(|m| m.seq).collect();
    assert_eq!(full_seqs, vec![1, 2, 3, 4, 5, 6, 7, 8, 9]);

    let roster_json = fs
        .read_to_string("/state/swarms/p21/roster.json")
        .await
        .unwrap();
    let board_jsonl = fs
        .read_to_string("/state/swarms/p21/sync.jsonl")
        .await
        .unwrap();
    (roster_json, board_jsonl, all_wakes)
}

#[tokio::test]
async fn pr06_board_no_self_echo_and_filtered_worker_unread_with_pr01_determinism() {
    let seed = 0x5EED_0013u64;
    let run_a = run_board_filtering_scenario(seed).await;
    let run_b = run_board_filtering_scenario(seed).await;

    assert_eq!(
        run_a.0, run_b.0,
        "PR-01 replay seed={seed}: roster.json must be byte-identical"
    );
    assert_eq!(
        run_a.1, run_b.1,
        "PR-01 replay seed={seed}: board.jsonl must be byte-identical"
    );
    assert_eq!(
        run_a.2, run_b.2,
        "PR-01 replay seed={seed}: wake-up deliveries must be identical"
    );
}

async fn run_post_board_preserves_sender_unread_scenario(
    seed: u64,
) -> (String, String, Vec<Vec<epsilon_core::WakeUpDelivery>>) {
    let clock = Arc::new(VirtualClock::new(1_700_000_095_000));
    let rng = Arc::new(SeededRng::new(seed));
    let fs = Arc::new(FakeFs::new());
    let ws = Arc::new(FakeWorkspaceBackend::new());
    let deps = SwarmDeps {
        clock: clock.clone(),
        rng: rng.clone(),
        fs: fs.clone(),
        workspace: ws.clone(),
    };

    let mut swarm = SwarmManager::create(
        deps.clone(),
        CreateSwarmConfig {
            swarm_id: Some(SwarmId::from("swarm-129")),
            title: "pr06-sender-unread-preservation".to_owned(),
            base_repo_path: "/work/repo".to_owned(),
            swarm_dir: "/state/swarms/129".to_owned(),
            coordinator_model: ModelConfig::new("gemini-2.5-pro"),
            stall_timeout_ms: None,
            project: None,
        },
    )
    .await
    .unwrap();

    swarm
        .add_worker(AddWorkerRequest {
            requester: COORDINATOR_NAME.to_owned(),
            name: "worker".to_owned(),
            workspace_mode: WorkspaceMode::Worktree,
            fork_from_member: None,
            model: None,
            shards: Some(3),
            brief: "Execute assigned slice.".to_owned(),
            ephemeral: false,
        })
        .await
        .unwrap();

    let mut all_wakes = Vec::new();

    // Exact #129 + Card #167 Option (A) trace:
    // Seq 1: worker-1 posts mentioning ONLY @worker-2 (not bundled into coordinator catch-up).
    clock.advance(100);
    let (m1, w1) = swarm
        .post_board("worker-1", "@worker-2 handoff ready", &[], false)
        .await
        .unwrap();
    assert_eq!(m1.seq, 1, "replay seed={seed}");
    assert_eq!(w1.len(), 1, "replay seed={seed}");
    assert_eq!(w1[0].member, "worker-2");
    assert_eq!(swarm.member(COORDINATOR_NAME).unwrap().last_board_seq, 0);
    all_wakes.push(w1);

    // Seq 2: worker-1 posts an unmentioned status update (stays unread for coordinator).
    clock.advance(100);
    let (m2_unmentioned, w2_unmentioned) = swarm
        .post_board("worker-1", "worker-1 handoff status logged.", &[], false)
        .await
        .unwrap();
    assert_eq!(m2_unmentioned.seq, 2, "replay seed={seed}");
    assert!(w2_unmentioned.is_empty());
    assert_eq!(swarm.member(COORDINATOR_NAME).unwrap().last_board_seq, 0);
    all_wakes.push(w2_unmentioned);

    // Seq 3: coordinator posts to @worker-3 -> MUST NOT jump coordinator.last_board_seq past seq 2!
    clock.advance(100);
    let (m3, w3) = swarm
        .post_board(COORDINATOR_NAME, "@worker-3 start verification", &[], false)
        .await
        .unwrap();
    assert_eq!(m3.seq, 3, "replay seed={seed}");
    assert_eq!(w3.len(), 1, "replay seed={seed}");
    assert_eq!(w3[0].member, "worker-3");
    assert_eq!(
        swarm.member(COORDINATOR_NAME).unwrap().last_board_seq,
        0,
        "posting must never jump sender cursor past unread messages (replay seed={seed})"
    );
    all_wakes.push(w3);

    // Seq 4: worker-2 posts to @coordinator -> coordinator MUST receive [seq 2, seq 4]
    // (preserving unmentioned seq 2 across seq 3, excluding @worker-2-only seq 1 per Card #167
    // Option A, and excluding its own seq 3).
    clock.advance(100);
    let (m4, w4) = swarm
        .post_board("worker-2", "@coordinator handoff verified", &[], false)
        .await
        .unwrap();
    assert_eq!(m4.seq, 4, "replay seed={seed}");
    assert_eq!(w4.len(), 1, "replay seed={seed}");
    assert_eq!(w4[0].member, COORDINATOR_NAME);
    let coord_seqs_4: Vec<u64> = w4[0].unread_messages.iter().map(|m| m.seq).collect();
    assert_eq!(
        coord_seqs_4,
        vec![2, 4],
        "PR-06 #129 + Card #167 Option A: coordinator must receive [2, 4] without dropping unmentioned seq 2, bundling @worker-2-only seq 1, or self-echoing seq 3 (replay seed={seed})"
    );
    assert_eq!(swarm.member(COORDINATOR_NAME).unwrap().last_board_seq, 4);
    all_wakes.push(w4);

    // Also verify unmentioned status update + reload durability:
    // Seq 5: worker-1 posts unmentioned status update (coordinator is not woken).
    clock.advance(100);
    let (m5, w5) = swarm
        .post_board("worker-1", "Background benchmark finished.", &[], false)
        .await
        .unwrap();
    assert_eq!(m5.seq, 5, "replay seed={seed}");
    assert!(w5.is_empty());
    all_wakes.push(w5);

    // Seq 6: coordinator posts to @worker-1 (must keep coordinator.last_board_seq at 4).
    clock.advance(100);
    let (m6, w6) = swarm
        .post_board(COORDINATOR_NAME, "@worker-1 proceed to cleanup", &[], false)
        .await
        .unwrap();
    assert_eq!(m6.seq, 6, "replay seed={seed}");
    assert_eq!(swarm.member(COORDINATOR_NAME).unwrap().last_board_seq, 4);
    all_wakes.push(w6);

    // Reload swarm from durable files and wake coordinator at seq 7 -> must receive [5, 7].
    let mut reloaded = SwarmManager::load(deps, "/state/swarms/129").await.unwrap();
    assert_eq!(reloaded.member(COORDINATOR_NAME).unwrap().last_board_seq, 4);
    clock.advance(100);
    let (m7, w7) = reloaded
        .post_board("worker-3", "@coordinator checks green", &[], false)
        .await
        .unwrap();
    assert_eq!(m7.seq, 7, "replay seed={seed}");
    assert_eq!(w7.len(), 1, "replay seed={seed}");
    assert_eq!(w7[0].member, COORDINATOR_NAME);
    let coord_seqs_7: Vec<u64> = w7[0].unread_messages.iter().map(|m| m.seq).collect();
    assert_eq!(
        coord_seqs_7,
        vec![5, 7],
        "PR-06 reload regression #129: coordinator must receive [5, 7] across restart (replay seed={seed})"
    );
    assert_eq!(reloaded.member(COORDINATOR_NAME).unwrap().last_board_seq, 7);
    all_wakes.push(w7);

    let roster_json = fs
        .read_to_string("/state/swarms/129/roster.json")
        .await
        .unwrap();
    let board_jsonl = fs
        .read_to_string("/state/swarms/129/sync.jsonl")
        .await
        .unwrap();
    (roster_json, board_jsonl, all_wakes)
}

#[tokio::test]
async fn pr06_post_board_does_not_drop_sender_unread_messages_with_pr01_determinism() {
    let seed = 0x5EED_0129u64;
    let run_a = run_post_board_preserves_sender_unread_scenario(seed).await;
    let run_b = run_post_board_preserves_sender_unread_scenario(seed).await;

    assert_eq!(
        run_a.0, run_b.0,
        "PR-01 replay seed={seed}: roster.json must be byte-identical"
    );
    assert_eq!(
        run_a.1, run_b.1,
        "PR-01 replay seed={seed}: board.jsonl must be byte-identical"
    );
    assert_eq!(
        run_a.2, run_b.2,
        "PR-01 replay seed={seed}: wake-up deliveries must be identical"
    );
}

fn request_budget_warning_count(req: &ModelRequest) -> usize {
    req.contents
        .iter()
        .flat_map(|msg| msg.parts.iter())
        .filter(|part| match part {
            ModelPart::Text { text, .. } => {
                text.contains("[System Notice (Info) from agent_loop:turn_budget]")
            }
            _ => false,
        })
        .count()
}

async fn run_turn_budget_warning_scenario(
    seed: u64,
    max_turn_iterations: usize,
    tool_turns: usize,
) -> (String, Vec<ModelRequest>, usize) {
    let SimHarness {
        fs,
        process,
        model,
        deps,
        ..
    } = make_deps(seed, 1_700_000_200_000);

    for step in 0..tool_turns {
        model.push_turn(vec![
            Ok(ModelStreamEvent::ToolCall(ToolCall {
                id: format!("call-step-{step}"),
                tool: CoreTool::Bash,
                arguments: json!({ "command": format!("echo step-{step}") }),
                thought_signature: None,
            })),
            Ok(ModelStreamEvent::Done {
                usage: Some(TokenUsage {
                    prompt_tokens: 10,
                    cached_tokens: 0,
                    thought_tokens: 0,
                    output_tokens: 5,
                    total_tokens: 15,
                }),
                finish_reason: Some("STOP".to_owned()),
            }),
        ]);
        process.push_outcome(ScriptedBashOutcome {
            chunks: Vec::new(),
            result: BashRunResult {
                exit_code: Some(0),
                tail_output: format!("step-{step}\n"),
                truncated: false,
                spilled_log_path: None,
                backgrounded_task: None,
                cancelled: false,
                direnv_notice: None,
            },
        });
    }

    // Final clean summary turn.
    model.push_turn(vec![
        Ok(ModelStreamEvent::TextDelta {
            text: "Wrapped up cleanly before hitting cap.".to_owned(),
            thought_signature: None,
        }),
        Ok(ModelStreamEvent::Done {
            usage: Some(TokenUsage {
                prompt_tokens: 20,
                cached_tokens: 0,
                thought_tokens: 0,
                output_tokens: 8,
                total_tokens: 28,
            }),
            finish_reason: Some("STOP".to_owned()),
        }),
    ]);

    let mut cfg = AgentLoopConfig::new(
        "/state/sessions/budget.jsonl",
        "/work/repo",
        "/state/logs",
        "/run/epsilon.sock",
    );
    assert_eq!(cfg.max_turn_iterations, 128);
    cfg.max_turn_iterations = max_turn_iterations;

    let mut agent = AgentLoop::create(
        deps,
        cfg,
        Some(SessionId::from("sess-budget")),
        "proj",
        ModelConfig::new("gemini-4-neon"),
        Some("budget test".to_owned()),
    )
    .await
    .unwrap();

    let summary = agent
        .submit_prompt("Execute multi-step task", PromptMode::Normal)
        .await
        .unwrap();
    assert_eq!(summary.model_turns, tool_turns + 1);
    assert_eq!(summary.tool_calls_executed, tool_turns);
    assert_eq!(summary.final_state, SessionState::Idle);

    let budget_notice_entries = agent
        .tree()
        .active_branch()
        .unwrap()
        .into_iter()
        .filter(|entry| {
            matches!(
                &entry.kind,
                EntryKind::SystemNotice {
                    kind: SystemNoticeKind::Info,
                    source,
                    ..
                } if source == "agent_loop:turn_budget"
            )
        })
        .count();

    let jsonl = fs
        .read_to_string("/state/sessions/budget.jsonl")
        .await
        .unwrap();
    (jsonl, model.requests(), budget_notice_entries)
}

#[tokio::test]
async fn p0_turn_budget_default_128_and_soft_warning_fires_once() {
    assert_eq!(DEFAULT_MAX_TURN_ITERATIONS, 128);

    // 1. max_turn_iterations = 10 -> 80% threshold = 8.
    //    Run 9 tool turns + 1 final summary turn (10 total turns):
    //    - Requests 0..=7 see 0 budget warnings.
    //    - Request 8 (iteration 8) and Request 9 (iteration 9) both see strictly 1 injected notice.
    //    - Session JSONL persists strictly 1 `agent_loop:turn_budget` SystemNotice.
    let seed = 0x5EED_0192u64;
    let (jsonl_a, reqs_a, notice_count_a) = run_turn_budget_warning_scenario(seed, 10, 9).await;
    let (jsonl_b, _reqs_b, notice_count_b) = run_turn_budget_warning_scenario(seed, 10, 9).await;
    assert_eq!(
        jsonl_a, jsonl_b,
        "PR-01 replay seed={seed}: budget warning JSONL must be byte-identical"
    );
    assert_eq!(notice_count_a, 1);
    assert_eq!(notice_count_b, 1);
    assert_eq!(reqs_a.len(), 10);
    for (idx, req) in reqs_a.iter().enumerate() {
        let count = request_budget_warning_count(req);
        if idx < 8 {
            assert_eq!(
                count, 0,
                "request {idx} must not have soft budget warning before 80% threshold"
            );
        } else {
            assert_eq!(
                count, 1,
                "request {idx} must carry exactly one soft budget warning at/after 80% threshold"
            );
        }
    }
    assert!(jsonl_a.contains("8/10 iterations used (2 remaining before hard cap)"));

    // 2. Boundary max_turn_iterations = 5 -> 80% threshold = 4 (fires once before turn index 4).
    let (jsonl_5, reqs_5, notice_count_5) = run_turn_budget_warning_scenario(seed + 1, 5, 4).await;
    assert_eq!(notice_count_5, 1);
    assert_eq!(reqs_5.len(), 5);
    assert_eq!(request_budget_warning_count(&reqs_5[3]), 0);
    assert_eq!(request_budget_warning_count(&reqs_5[4]), 1);
    assert!(jsonl_5.contains("4/5 iterations used (1 remaining before hard cap)"));

    // 3. Below minimum threshold (max_turn_iterations = 4 < 5): zero soft warnings emitted.
    let (_jsonl_4, reqs_4, notice_count_4) = run_turn_budget_warning_scenario(seed + 2, 4, 3).await;
    assert_eq!(notice_count_4, 0);
    assert_eq!(reqs_4.len(), 4);
    assert!(reqs_4.iter().all(|r| request_budget_warning_count(r) == 0));
}
