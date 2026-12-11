use std::collections::BTreeMap;
use std::sync::Arc;

use epsilon_core::{
    AddWorkerRequest, AgentLoop, AgentLoopConfig, AgentRuntimeDeps, BashOutputEvent, BashRunResult,
    COORDINATOR_NAME, Clock, CoreError, CreateSwarmConfig, CronExpr, DirtyStatus, DiscoveryConfig,
    ModelMessageRole, ModelPart, ModelStreamEvent, ProcessRunner, Scheduler, SchedulerTrigger,
    SessionTree, SwarmDeps, SwarmManager, SwarmPromptContext, SystemPromptInput, ToolRegistry,
    WakeUpMode, WorkspaceFs, build_system_prompt, detect_image_mime, discover_context,
    encode_base64, parse_mentions,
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

    // Skills sorted by name, workspace overrides global.
    assert_eq!(bundle.skills.len(), 2);
    assert_eq!(bundle.skills[0].name, "deploy");
    assert_eq!(
        bundle.skills[0].description,
        "Deploy release artifacts safely."
    );
    assert_eq!(bundle.skills[1].name, "rust-check");
    assert_eq!(
        bundle.skills[1].description,
        "Workspace rust verification skill"
    );
    assert_eq!(
        bundle.skills[1].path,
        "/work/repo/.epsilon/skills/rust-check/SKILL.md"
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

    // Strictly two core tools listed.
    assert!(sys_prompt.contains("- `bash`:"));
    assert!(sys_prompt.contains("- `view_image`:"));
    assert!(!sys_prompt.contains("- `read`:"));
    assert!(!sys_prompt.contains("- `edit`:"));

    // Skill metadata present, full bodies NEVER dumped into base system prompt (ADR 0006).
    assert!(sys_prompt.contains("rust-check"));
    assert!(sys_prompt.contains("Workspace rust verification skill"));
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
        .read_to_string("/state/swarms/s1/board.jsonl")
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
    // Verify mention parsing ignores emails and handles @all + explicit_to deterministically.
    assert_eq!(
        parse_mentions(
            "Hi @worker-2 and @worker-1, email dev@example.com about @all!",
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

    // Post 1: unmentioned informational post (seq = 1) so worker-1 & worker-2 have an unread post.
    let (m1, w1) = swarm
        .post_board(COORDINATOR_NAME, "Build started on CI.", &[], false)
        .await
        .unwrap();
    assert_eq!(m1.seq, 1);
    assert!(w1.is_empty());

    // Post 2: mention @worker-1 and @worker-2 -> both wake to Working and receive unread seq 1 & 2!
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
    assert_eq!(w2[0].unread_messages.len(), 2);

    assert_eq!(w2[1].member, "worker-2");
    assert_eq!(w2[1].previous_state, MemberState::Stopped);
    assert_eq!(w2[1].new_state, MemberState::Working);
    assert_eq!(w2[1].delivery_mode, WakeUpMode::WakeFromSleep);
    assert_eq!(w2[1].unread_messages.len(), 2);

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
        } if text.contains("pivot to plan B")
    ));
    assert!(matches!(
        &branch[8].kind,
        EntryKind::UserMessage {
            mode: PromptMode::FollowUp,
            text,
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
