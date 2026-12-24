//! Layer 2 — Trajectory, Compaction, Steering & Swarm Efficiency Eval Runner.
//!
//! Runs identical isolated workspace, daemon, telemetry extraction, and strictly
//! mechanical `grade.sh` verification in both `--mock` (loopback scripted server,
//! 0 API cost) and `--live --model <m> --max-tokens <cap>` (opt-in live LLM) modes.

use std::fs;
use std::path::Path;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use serde_json::{Value, json};

use super::mock_server::LoopbackMockServer;
use super::sandbox::{EvalSandbox, ProviderEnv};
use super::schema::{
    CaseResult, CaseStatus, EvalSuite, LoadedCase, RunMode, TrajectorySpec, round4,
};

#[derive(Debug, Clone)]
pub struct TrajectoryRunOptions {
    pub mode: RunMode,
    pub live_model: Option<String>,
    pub max_tokens_cap: Option<u64>,
    pub keep_temp: bool,
}

#[derive(Debug, Default)]
struct ExtractedTelemetry {
    turns: u64,
    prompt_tokens: u64,
    output_tokens: u64,
    total_tokens: u64,
    tool_calls: u64,
    tool_errors: u64,
    tool_commands: Vec<String>,
    coordinator_tokens: u64,
    worker_tokens: u64,
    session_ids: Vec<String>,
    over_budget_rejected: bool,
}

impl ExtractedTelemetry {
    fn absorb_run_jsonl(&mut self, frames: &[Value], is_coordinator: bool) {
        let mut saw_summary_usage = false;
        let mut saw_summary_turns = false;
        let mut saw_summary_tools = false;
        let mut frame_total_tokens = 0u64;
        let mut ev_prompt = 0u64;
        let mut ev_output = 0u64;
        let mut ev_total = 0u64;
        let mut ev_turns = 0u64;
        let mut ev_tools = 0u64;

        for frame in frames {
            if let Some(usage) = frame.get("total_usage").or_else(|| frame.get("usage")) {
                let p = usage
                    .get("prompt_tokens")
                    .and_then(Value::as_u64)
                    .unwrap_or(0);
                let o = usage
                    .get("output_tokens")
                    .and_then(Value::as_u64)
                    .unwrap_or(0);
                let t = usage
                    .get("total_tokens")
                    .and_then(Value::as_u64)
                    .unwrap_or(p + o);
                self.prompt_tokens = self.prompt_tokens.saturating_add(p);
                self.output_tokens = self.output_tokens.saturating_add(o);
                self.total_tokens = self.total_tokens.saturating_add(t);
                frame_total_tokens = frame_total_tokens.saturating_add(t);
                saw_summary_usage = true;
            }
            if let Some(mt) = frame.get("model_turns").and_then(Value::as_u64) {
                self.turns = self.turns.saturating_add(mt);
                saw_summary_turns = true;
            }
            if let Some(tc) = frame.get("tool_calls_executed").and_then(Value::as_u64) {
                self.tool_calls = self.tool_calls.saturating_add(tc);
                saw_summary_tools = true;
            }
            if let Some(ev) = frame.get("event") {
                let ev_kind = ev.get("type").and_then(Value::as_str).unwrap_or("");
                match ev_kind {
                    "turn_completed" | "TurnCompleted" => {
                        ev_turns += 1;
                        if let Some(usage) = ev.get("usage") {
                            let p = usage
                                .get("prompt_tokens")
                                .and_then(Value::as_u64)
                                .unwrap_or(0);
                            let o = usage
                                .get("output_tokens")
                                .and_then(Value::as_u64)
                                .unwrap_or(0);
                            let t = usage
                                .get("total_tokens")
                                .and_then(Value::as_u64)
                                .unwrap_or(p + o);
                            ev_prompt = ev_prompt.saturating_add(p);
                            ev_output = ev_output.saturating_add(o);
                            ev_total = ev_total.saturating_add(t);
                        }
                    }
                    "tool_call_started" | "ToolCallStarted" => {
                        ev_tools += 1;
                        if let Some(cmd) = ev
                            .get("call")
                            .and_then(|c| c.get("arguments"))
                            .and_then(|a| a.get("command"))
                            .and_then(Value::as_str)
                        {
                            self.tool_commands.push(cmd.to_owned());
                        }
                    }
                    "tool_call_completed" | "ToolCallCompleted"
                        if ev.get("is_error").and_then(Value::as_bool).unwrap_or(false) =>
                    {
                        self.tool_errors += 1;
                    }
                    _ => {}
                }
            }
        }
        if !saw_summary_usage {
            self.prompt_tokens = self.prompt_tokens.saturating_add(ev_prompt);
            self.output_tokens = self.output_tokens.saturating_add(ev_output);
            self.total_tokens = self.total_tokens.saturating_add(ev_total);
            frame_total_tokens = frame_total_tokens.saturating_add(ev_total);
        }
        if !saw_summary_turns {
            self.turns = self.turns.saturating_add(ev_turns);
        }
        if !saw_summary_tools {
            self.tool_calls = self.tool_calls.saturating_add(ev_tools);
        }
        if is_coordinator {
            self.coordinator_tokens = self.coordinator_tokens.saturating_add(frame_total_tokens);
        } else {
            self.worker_tokens = self.worker_tokens.saturating_add(frame_total_tokens);
        }
    }

    fn absorb_session_open_json(&mut self, open_json: &Value, is_coordinator: bool) {
        let Some(entries) = open_json.get("entries").and_then(Value::as_array) else {
            return;
        };
        let mut session_tokens = 0u64;
        for entry in entries {
            let Some(kind) = entry.get("kind") else {
                continue;
            };
            let kind_type = kind.get("type").and_then(Value::as_str).unwrap_or("");
            match kind_type {
                "assistant_turn" | "AssistantTurn" => {
                    self.turns += 1;
                    if let Some(usage) = kind.get("usage") {
                        let p = usage
                            .get("prompt_tokens")
                            .and_then(Value::as_u64)
                            .unwrap_or(0);
                        let o = usage
                            .get("output_tokens")
                            .and_then(Value::as_u64)
                            .unwrap_or(0);
                        let t = usage
                            .get("total_tokens")
                            .and_then(Value::as_u64)
                            .unwrap_or(p + o);
                        self.prompt_tokens = self.prompt_tokens.saturating_add(p);
                        self.output_tokens = self.output_tokens.saturating_add(o);
                        self.total_tokens = self.total_tokens.saturating_add(t);
                        session_tokens = session_tokens.saturating_add(t);
                    }
                    if let Some(parts) = kind.get("parts").and_then(Value::as_array) {
                        for part in parts {
                            if let Some(call) = part.get("call").or_else(|| {
                                if part.get("type").and_then(Value::as_str) == Some("tool_call") {
                                    Some(part)
                                } else {
                                    None
                                }
                            }) {
                                self.tool_calls += 1;
                                if let Some(cmd) = call
                                    .get("arguments")
                                    .and_then(|a| a.get("command"))
                                    .and_then(Value::as_str)
                                {
                                    self.tool_commands.push(cmd.to_owned());
                                }
                            }
                        }
                    }
                }
                "tool_result" | "ToolResult" => {
                    let is_err = kind
                        .get("result")
                        .and_then(|r| r.get("is_error"))
                        .or_else(|| kind.get("is_error"))
                        .and_then(Value::as_bool)
                        .unwrap_or(false);
                    if is_err {
                        self.tool_errors += 1;
                    }
                }
                _ => {}
            }
        }
        if is_coordinator {
            self.coordinator_tokens = self.coordinator_tokens.saturating_add(session_tokens);
        } else {
            self.worker_tokens = self.worker_tokens.saturating_add(session_tokens);
        }
    }
}

pub async fn run_trajectory_case(
    case: &LoadedCase,
    epsilon_bin: &Path,
    opts: &TrajectoryRunOptions,
) -> CaseResult {
    let start = Instant::now();
    let Some(traj) = case.spec.trajectory.as_ref() else {
        return CaseResult {
            id: case.spec.id.clone(),
            suite: EvalSuite::Trajectory,
            category: case.spec.category.clone(),
            status: CaseStatus::Error,
            duration_ms: start.elapsed().as_millis() as u64,
            turns: 0,
            prompt_tokens: 0,
            output_tokens: 0,
            total_tokens: 0,
            tool_calls: 0,
            tool_errors: 0,
            harness_friction_rate: 0.0,
            compaction_retention: None,
            swarm_overhead: None,
            failure_reason: Some("trajectory case missing [trajectory] section".to_owned()),
        };
    };

    let res = execute_trajectory(case, traj, epsilon_bin, opts).await;
    let duration_ms = start.elapsed().as_millis() as u64;

    match res {
        Ok((telemetry, compaction_retention, swarm_overhead)) => CaseResult {
            id: case.spec.id.clone(),
            suite: EvalSuite::Trajectory,
            category: case.spec.category.clone(),
            status: CaseStatus::Pass,
            duration_ms,
            turns: telemetry.turns,
            prompt_tokens: telemetry.prompt_tokens,
            output_tokens: telemetry.output_tokens,
            total_tokens: telemetry.total_tokens,
            tool_calls: telemetry.tool_calls,
            tool_errors: telemetry.tool_errors,
            harness_friction_rate: CaseResult::compute_friction_rate(
                telemetry.tool_calls,
                telemetry.tool_errors,
            ),
            compaction_retention,
            swarm_overhead,
            failure_reason: None,
        },
        Err((telemetry, reason)) => CaseResult {
            id: case.spec.id.clone(),
            suite: EvalSuite::Trajectory,
            category: case.spec.category.clone(),
            status: CaseStatus::Fail,
            duration_ms,
            turns: telemetry.turns,
            prompt_tokens: telemetry.prompt_tokens,
            output_tokens: telemetry.output_tokens,
            total_tokens: telemetry.total_tokens,
            tool_calls: telemetry.tool_calls,
            tool_errors: telemetry.tool_errors,
            harness_friction_rate: CaseResult::compute_friction_rate(
                telemetry.tool_calls,
                telemetry.tool_errors,
            ),
            compaction_retention: None,
            swarm_overhead: None,
            failure_reason: Some(reason),
        },
    }
}

#[allow(clippy::result_large_err)]
async fn execute_trajectory(
    case: &LoadedCase,
    traj: &TrajectorySpec,
    epsilon_bin: &Path,
    opts: &TrajectoryRunOptions,
) -> Result<(ExtractedTelemetry, Option<f64>, Option<f64>), (ExtractedTelemetry, String)> {
    let mut telemetry = ExtractedTelemetry::default();

    // 1. Set up mock server (in mock/deterministic mode) or live provider env.
    let (mock_server, provider_env, model_name) = match opts.mode {
        RunMode::Live => {
            let model = opts
                .live_model
                .clone()
                .filter(|m| !m.trim().is_empty())
                .ok_or_else(|| {
                    (
                        ExtractedTelemetry::default(),
                        "--live requires --model".to_owned(),
                    )
                })?;
            if opts.max_tokens_cap.unwrap_or(0) == 0 {
                return Err((
                    ExtractedTelemetry::default(),
                    "--live requires --max-tokens <cap> (> 0)".to_owned(),
                ));
            }
            (None, ProviderEnv::live(model.clone()), model)
        }
        RunMode::Mock | RunMode::Deterministic => {
            let rules = LoopbackMockServer::from_mock_replies(&traj.mock_replies);
            let server = LoopbackMockServer::start(rules)
                .await
                .map_err(|e| (ExtractedTelemetry::default(), e))?;
            let env = ProviderEnv::mock_openai(server.base_url());
            (Some(server), env, "gpt-5".to_owned())
        }
    };

    let mut sb = EvalSandbox::new(epsilon_bin.to_path_buf(), provider_env, opts.keep_temp)
        .map_err(|e| (ExtractedTelemetry::default(), e))?;

    // 2. Copy seed repo & initialize isolated git repository.
    let seed_dir = case.dir.join("seed");
    if seed_dir.is_dir() {
        sb.copy_seed_dir(&seed_dir)
            .map_err(|e| (ExtractedTelemetry::default(), e))?;
    }
    sb.init_git_workspace()
        .map_err(|e| (ExtractedTelemetry::default(), e))?;
    sb.start_daemon()
        .map_err(|e| (ExtractedTelemetry::default(), e))?;

    // 3. Enforce hard project token cap if requested (always minimum of case cap and CLI `--max-tokens`).
    let effective_cap = match (traj.project_max_tokens, opts.max_tokens_cap) {
        (Some(a), Some(b)) => Some(a.min(b)),
        (Some(a), None) => Some(a),
        (None, Some(b)) => Some(b),
        (None, None) => None,
    };
    let project_slug = format!(
        "eval-{}",
        case.spec
            .id
            .chars()
            .filter(|c| c.is_ascii_alphanumeric() || *c == '-')
            .take(24)
            .collect::<String>()
            .to_ascii_lowercase()
    );
    if let Some(cap) = effective_cap {
        let cap_str = cap.to_string();
        let proj = sb
            .run_cli(&[
                "project",
                "--json",
                "add",
                sb.workspace_dir.to_str().unwrap(),
                "--slug",
                &project_slug,
                "--model",
                &model_name,
                "--max-tokens",
                &cap_str,
            ])
            .map_err(|e| (ExtractedTelemetry::default(), e))?;
        if !proj.success() {
            return Err((
                telemetry,
                format!("project add with cap failed: {}", proj.stderr),
            ));
        }
    }

    // 4. Execute the declarative workflow.
    let mut swarm_overhead = None;
    match traj.workflow.as_str() {
        "single" | "compaction" | "background" | "budget" => {
            if let Err(err) = run_sequential_prompts(&sb, traj, &model_name, &mut telemetry).await {
                let _ = sb.stop_daemon();
                if let Some(ms) = mock_server {
                    ms.shutdown().await;
                }
                return Err((telemetry, err));
            }
        }
        "steer" => {
            if let Err(err) = run_steer_workflow(&sb, traj, &model_name, &mut telemetry).await {
                let _ = sb.stop_daemon();
                if let Some(ms) = mock_server {
                    ms.shutdown().await;
                }
                return Err((telemetry, err));
            }
        }
        "swarm" => match run_swarm_workflow(
            &sb,
            traj,
            &model_name,
            effective_cap.map(|_| project_slug.as_str()),
            &mut telemetry,
        )
        .await
        {
            Ok(overhead) => swarm_overhead = Some(overhead),
            Err(err) => {
                let _ = sb.stop_daemon();
                if let Some(ms) = mock_server {
                    ms.shutdown().await;
                }
                return Err((telemetry, err));
            }
        },
        other => {
            let _ = sb.stop_daemon();
            if let Some(ms) = mock_server {
                ms.shutdown().await;
            }
            return Err((
                telemetry,
                format!("unsupported trajectory workflow '{other}'"),
            ));
        }
    }

    // Pull authoritative token/tool telemetry from `session --json open` for all touched sessions
    // when run_jsonl didn't capture full tool calls (e.g. swarm member sessions).
    if telemetry.turns == 0 || (traj.workflow == "swarm" && telemetry.total_tokens == 0) {
        let sids = telemetry.session_ids.clone();
        for (idx, sid) in sids.iter().enumerate() {
            if let Ok(open) = sb.run_cli(&["session", "--json", "open", sid])
                && open.success()
                && let Ok(val) = open.parse_json()
            {
                telemetry.absorb_session_open_json(&val, idx == 0 && traj.workflow == "swarm");
            }
        }
    }

    // Recompute swarm_overhead cleanly if workflow == "swarm".
    if traj.workflow == "swarm" && telemetry.total_tokens > 0 {
        swarm_overhead = Some(round4(
            (telemetry.coordinator_tokens as f64) / (telemetry.total_tokens as f64),
        ));
    }

    // Compute compaction_retention mechanically when retention_markers are specified.
    let compaction_retention = if !traj.retention_markers.is_empty() {
        let target_path = traj
            .retention_file
            .as_deref()
            .map(|rel| sb.workspace_dir.join(rel))
            .unwrap_or_else(|| sb.workspace_dir.join("output.txt"));
        let contents = fs::read_to_string(&target_path).unwrap_or_default();
        let matched = traj
            .retention_markers
            .iter()
            .filter(|m| contents.contains(m.as_str()))
            .count();
        Some(round4(
            (matched as f64) / (traj.retention_markers.len() as f64),
        ))
    } else {
        None
    };

    // Write trace JSON for the mechanical grader script (`grade.sh`).
    let trace_path = sb.root_path().join("eval-trace.json");
    let trace_payload = json!({
        "case_id": case.spec.id,
        "mode": opts.mode.as_str(),
        "model": model_name,
        "turns": telemetry.turns,
        "prompt_tokens": telemetry.prompt_tokens,
        "output_tokens": telemetry.output_tokens,
        "total_tokens": telemetry.total_tokens,
        "tool_calls": telemetry.tool_calls,
        "tool_errors": telemetry.tool_errors,
        "tool_commands": telemetry.tool_commands,
        "session_ids": telemetry.session_ids,
        "over_budget_rejected": telemetry.over_budget_rejected,
        "compaction_retention": compaction_retention,
        "swarm_overhead": swarm_overhead,
    });
    fs::write(
        &trace_path,
        serde_json::to_string_pretty(&trace_payload).unwrap_or_default(),
    )
    .map_err(|e| {
        (
            ExtractedTelemetry::default(),
            format!("write eval-trace.json: {e}"),
        )
    })?;

    // 5. Run strictly mechanical grader (`grade.sh`).
    let grader_rel = traj.grader.as_deref().unwrap_or("grade.sh");
    let grader_path = case.dir.join(grader_rel);
    if !grader_path.is_file() {
        let _ = sb.stop_daemon();
        if let Some(ms) = mock_server {
            ms.shutdown().await;
        }
        return Err((
            telemetry,
            format!(
                "missing mechanical grader script: {}",
                grader_path.display()
            ),
        ));
    }

    let grade_out = Command::new("bash")
        .arg(&grader_path)
        .current_dir(&sb.workspace_dir)
        .env("EVAL_WORKSPACE", &sb.workspace_dir)
        .env("EVAL_HOME", &sb.home_dir)
        .env("EVAL_TRACE", &trace_path)
        .env("EVAL_CASE_DIR", &case.dir)
        .stdin(Stdio::null())
        .output()
        .map_err(|e| {
            (
                ExtractedTelemetry::default(),
                format!("exec grader {}: {e}", grader_path.display()),
            )
        })?;

    let _ = sb.stop_daemon();
    if let Some(ms) = mock_server {
        ms.shutdown().await;
    }

    if !grade_out.status.success() {
        let stdout = String::from_utf8_lossy(&grade_out.stdout);
        let stderr = String::from_utf8_lossy(&grade_out.stderr);
        return Err((
            telemetry,
            format!(
                "grader failed (exit={}):\nstdout: {}\nstderr: {}",
                grade_out.status.code().unwrap_or(-1),
                stdout.trim(),
                stderr.trim()
            ),
        ));
    }

    Ok((telemetry, compaction_retention, swarm_overhead))
}

async fn run_sequential_prompts(
    sb: &EvalSandbox,
    traj: &TrajectorySpec,
    model_name: &str,
    telemetry: &mut ExtractedTelemetry,
) -> Result<(), String> {
    let mut session_id: Option<String> = None;

    for (idx, prompt) in traj.prompts.iter().enumerate() {
        let res = if let Some(ref sid) = session_id {
            let mode = prompt.mode.as_deref().unwrap_or("normal");
            sb.run_cli(&[
                "run",
                "--json",
                "--session",
                sid,
                "--mode",
                mode,
                &prompt.text,
            ])?
        } else {
            sb.run_cli(&["run", "--json", "--model", model_name, &prompt.text])?
        };
        if !res.success() {
            return Err(format!(
                "prompt #{} failed (exit={}): stderr={}\nstdout={}",
                idx + 1,
                res.exit_code,
                res.stderr,
                res.stdout
            ));
        }
        let frames = res.parse_jsonl();
        telemetry.absorb_run_jsonl(&frames, false);
        if session_id.is_none() {
            let sid = extract_session_id(&frames)?;
            telemetry.session_ids.push(sid.clone());
            session_id = Some(sid);
        }

        if prompt.compact_after {
            let sid = session_id
                .as_deref()
                .ok_or_else(|| "cannot compact before session creation".to_owned())?;
            let compact = sb.run_cli(&["session", "--json", "compact", "--session", sid])?;
            if !compact.success() {
                return Err(format!(
                    "session compact failed: stdout={} stderr={}",
                    compact.stdout, compact.stderr
                ));
            }
        }
    }

    // Optional budget-exhaustion check.
    if let Some(ref followup) = traj.over_budget_followup_prompt {
        let sid = session_id
            .as_deref()
            .ok_or_else(|| "over_budget_followup_prompt requires an active session".to_owned())?;
        let over = sb.run_cli(&["run", "--json", "--session", sid, followup])?;
        if over.success() {
            return Err(
                "expected over-budget follow-up prompt to fail closed, but it succeeded".to_owned(),
            );
        }
        telemetry.over_budget_rejected = true;
    }

    // Also pull full tool command trace from authoritative session entries.
    if let Some(ref sid) = session_id
        && let Ok(open) = sb.run_cli(&["session", "--json", "open", sid])
        && open.success()
        && let Ok(val) = open.parse_json()
    {
        extract_tool_commands_from_session(&val, &mut telemetry.tool_commands);
    }

    Ok(())
}

async fn run_steer_workflow(
    sb: &EvalSandbox,
    traj: &TrajectorySpec,
    model_name: &str,
    telemetry: &mut ExtractedTelemetry,
) -> Result<(), String> {
    if traj.prompts.len() < 2 {
        return Err("steer workflow requires at least 2 prompts (initial + steer)".to_owned());
    }
    // Establish session with prompt[0] if prompt.len() >= 3, else create session via first prompt.
    let (session_id, active_idx, steer_idx) = if traj.prompts.len() >= 3 {
        let seed = sb.run_cli(&[
            "run",
            "--json",
            "--model",
            model_name,
            &traj.prompts[0].text,
        ])?;
        if !seed.success() {
            return Err(format!("steer seed turn failed: {}", seed.stderr));
        }
        let frames = seed.parse_jsonl();
        telemetry.absorb_run_jsonl(&frames, false);
        let sid = extract_session_id(&frames)?;
        telemetry.session_ids.push(sid.clone());
        (sid, 1usize, 2usize)
    } else {
        let seed = sb.run_cli(&["run", "--json", "--model", model_name, "Initialize session"])?;
        if !seed.success() {
            return Err(format!("steer init turn failed: {}", seed.stderr));
        }
        let frames = seed.parse_jsonl();
        telemetry.absorb_run_jsonl(&frames, false);
        let sid = extract_session_id(&frames)?;
        telemetry.session_ids.push(sid.clone());
        (sid, 0usize, 1usize)
    };

    let active_prompt = &traj.prompts[active_idx];
    let steer_prompt = &traj.prompts[steer_idx];
    let delay_ms = steer_prompt.steer_delay_ms.unwrap_or(250);

    let child = sb.spawn_cli_async(
        &[
            "run",
            "--json",
            "--session",
            &session_id,
            &active_prompt.text,
        ],
        &[],
    )?;
    tokio::time::sleep(Duration::from_millis(delay_ms)).await;

    let steer_res = sb.run_cli(&[
        "run",
        "--json",
        "--session",
        &session_id,
        "--mode",
        "steer",
        &steer_prompt.text,
    ])?;
    let active_out = child
        .wait_with_output()
        .await
        .map_err(|e| format!("wait active steer turn: {e}"))?;
    if !active_out.status.success() {
        return Err(format!(
            "active turn failed during steer: {}",
            String::from_utf8_lossy(&active_out.stderr)
        ));
    }
    if !steer_res.success() {
        return Err(format!("steer prompt failed: {}", steer_res.stderr));
    }

    let active_stdout = String::from_utf8_lossy(&active_out.stdout);
    let active_frames: Vec<Value> = active_stdout
        .lines()
        .filter_map(|l| serde_json::from_str(l.trim()).ok())
        .collect();
    telemetry.absorb_run_jsonl(&active_frames, false);

    if let Ok(open) = sb.run_cli(&["session", "--json", "open", &session_id])
        && open.success()
        && let Ok(val) = open.parse_json()
    {
        extract_tool_commands_from_session(&val, &mut telemetry.tool_commands);
    }

    Ok(())
}

async fn run_swarm_workflow(
    sb: &EvalSandbox,
    traj: &TrajectorySpec,
    model_name: &str,
    project_slug: Option<&str>,
    telemetry: &mut ExtractedTelemetry,
) -> Result<f64, String> {
    let swarm_id = "sw-traj-eval";
    let ws_str = sb.workspace_dir.to_str().unwrap();
    let mut create_args = vec![
        "swarm",
        "--json",
        "create",
        "Trajectory Eval Swarm",
        "--id",
        swarm_id,
        "--repo",
        ws_str,
        "--model",
        model_name,
    ];
    if let Some(slug) = project_slug {
        create_args.push("--project");
        create_args.push(slug);
    }
    let sw = sb.run_cli(&create_args)?;
    if !sw.success() {
        return Err(format!("swarm create failed: {}", sw.stderr));
    }
    let sw_json = sw.parse_json()?;
    let coord_sid = sw_json
        .get("roster")
        .and_then(|r| r.get("members"))
        .and_then(|m| m.get("coordinator"))
        .and_then(|c| c.get("session_id"))
        .or_else(|| sw_json.get("coordinator_session_id"))
        .or_else(|| {
            sw_json
                .get("swarm")
                .and_then(|s| s.get("coordinator_session_id"))
        })
        .and_then(Value::as_str)
        .map(str::to_owned);
    if let Some(ref csid) = coord_sid {
        telemetry.session_ids.push(csid.clone());
    }

    // Spawn each worker in its configured workspace mode (`worktree` or `inherit`) and await completion.
    let mut worker_names = Vec::new();
    let mut worker_paths: Vec<(String, String)> = Vec::new();
    for worker in &traj.swarm_workers {
        let ws_mode = worker.workspace.as_deref().unwrap_or("worktree");
        let add = sb.run_cli(&[
            "swarm",
            "--json",
            "add",
            &worker.name,
            "--swarm",
            swarm_id,
            "--workspace",
            ws_mode,
            "--model",
            model_name,
            "--brief",
            &worker.brief,
        ])?;
        if !add.success() {
            return Err(format!(
                "swarm add '{}' failed: stdout={} stderr={}",
                worker.name, add.stdout, add.stderr
            ));
        }
        let add_json = add.parse_json()?;
        let first_member = add_json
            .get("members")
            .and_then(Value::as_array)
            .and_then(|arr| arr.first())
            .or_else(|| add_json.get("member"));
        if let Some(sid) = first_member
            .and_then(|m| m.get("session_id"))
            .or_else(|| add_json.get("session_id"))
            .and_then(Value::as_str)
        {
            telemetry.session_ids.push(sid.to_owned());
        }
        if let Some(wpath) = first_member
            .and_then(|m| m.get("workspace_path"))
            .or_else(|| add_json.get("workspace_path"))
            .and_then(Value::as_str)
        {
            worker_paths.push((worker.name.clone(), wpath.to_owned()));
        }
        worker_names.push(worker.name.clone());
    }

    if !worker_names.is_empty() {
        let members_csv = worker_names.join(",");
        let wait = sb.run_cli(&[
            "swarm",
            "--json",
            "wait",
            "--swarm",
            swarm_id,
            "--members",
            &members_csv,
            "--timeout-ms",
            "60000",
        ])?;
        if !wait.success() {
            return Err(format!(
                "swarm wait workers failed: stdout={} stderr={}",
                wait.stdout, wait.stderr
            ));
        }
    }

    // Optional fresh-context Reviewer worker (`--no-cached-content`, read-only review).
    if let Some(ref rev_brief) = traj.swarm_reviewer_brief {
        let add_rev = sb.run_cli(&[
            "swarm",
            "--json",
            "add",
            "reviewer",
            "--swarm",
            swarm_id,
            "--workspace",
            "inherit",
            "--no-cached-content",
            "--model",
            model_name,
            "--brief",
            rev_brief,
        ])?;
        if !add_rev.success() {
            return Err(format!("spawn reviewer failed: {}", add_rev.stderr));
        }
        let rev_json = add_rev.parse_json()?;
        if let Some(sid) = rev_json
            .get("members")
            .and_then(Value::as_array)
            .and_then(|arr| arr.first())
            .and_then(|m| m.get("session_id"))
            .or_else(|| rev_json.get("member").and_then(|m| m.get("session_id")))
            .or_else(|| rev_json.get("session_id"))
            .and_then(Value::as_str)
        {
            telemetry.session_ids.push(sid.to_owned());
        }
        let wait_rev = sb.run_cli(&[
            "swarm",
            "--json",
            "wait",
            "--swarm",
            swarm_id,
            "--members",
            "reviewer",
            "--timeout-ms",
            "60000",
        ])?;
        if !wait_rev.success() {
            return Err(format!("swarm wait reviewer failed: {}", wait_rev.stderr));
        }
    }

    // Optional targeted fix prompt after review finding.
    if let (Some(fix_worker), Some(fix_prompt)) = (
        traj.swarm_fix_worker.as_deref(),
        traj.swarm_fix_prompt.as_deref(),
    ) {
        let post = sb.run_cli(&[
            "board",
            "--json",
            "post",
            "--swarm",
            swarm_id,
            "--from",
            "coordinator",
            "--to",
            &format!("@{fix_worker}"),
            fix_prompt,
        ])?;
        if !post.success() {
            return Err(format!("board post fix prompt failed: {}", post.stderr));
        }
        let wait_fix = sb.run_cli(&[
            "swarm",
            "--json",
            "wait",
            "--swarm",
            swarm_id,
            "--members",
            fix_worker,
            "--timeout-ms",
            "60000",
        ])?;
        if !wait_fix.success() {
            return Err(format!("swarm wait after fix failed: {}", wait_fix.stderr));
        }
    }

    // Run final coordinator integration prompt if configured in `traj.prompts`.
    if let (Some(csid), Some(coord_prompt)) = (coord_sid.as_deref(), traj.prompts.first()) {
        let coord_run = sb.run_cli(&["run", "--json", "--session", csid, &coord_prompt.text])?;
        if !coord_run.success() {
            return Err(format!(
                "coordinator integration failed: {}",
                coord_run.stderr
            ));
        }
        telemetry.absorb_run_jsonl(&coord_run.parse_jsonl(), true);
    }

    // Cleanly collect worker session telemetry from `session open`!
    let all_sids = telemetry.session_ids.clone();
    for sid in &all_sids {
        if coord_sid.as_deref() == Some(sid.as_str()) {
            continue;
        }
        if let Ok(open) = sb.run_cli(&["session", "--json", "open", sid])
            && open.success()
            && let Ok(val) = open.parse_json()
        {
            telemetry.absorb_session_open_json(&val, false);
        }
    }

    // Clean up worktree workers cleanly (fail closed if dirty? Workers should have committed!).
    for (wname, _) in &worker_paths {
        let _ = sb.run_cli(&["swarm", "kill", wname, "--swarm", swarm_id, "--force"]);
    }

    let overhead = if telemetry.total_tokens > 0 {
        round4((telemetry.coordinator_tokens as f64) / (telemetry.total_tokens as f64))
    } else {
        0.0
    };
    Ok(overhead)
}

fn extract_session_id(frames: &[Value]) -> Result<String, String> {
    for frame in frames {
        if let Some(id) = frame.get("session_id").and_then(Value::as_str)
            && !id.is_empty()
        {
            return Ok(id.to_owned());
        }
        if let Some(id) = frame
            .get("event")
            .and_then(|e| e.get("session_id"))
            .and_then(Value::as_str)
            && !id.is_empty()
        {
            return Ok(id.to_owned());
        }
    }
    Err(format!(
        "could not locate session_id in run --json frames: {frames:?}"
    ))
}

fn extract_tool_commands_from_session(open_json: &Value, out: &mut Vec<String>) {
    let Some(entries) = open_json.get("entries").and_then(Value::as_array) else {
        return;
    };
    for entry in entries {
        let Some(parts) = entry
            .get("kind")
            .and_then(|k| k.get("parts"))
            .and_then(Value::as_array)
        else {
            continue;
        };
        for part in parts {
            let cmd = part
                .get("call")
                .and_then(|c| c.get("arguments"))
                .and_then(|a| a.get("command"))
                .or_else(|| part.get("arguments").and_then(|a| a.get("command")))
                .and_then(Value::as_str);
            if let Some(c) = cmd
                && !out.iter().any(|existing| existing == c)
            {
                out.push(c.to_owned());
            }
        }
    }
}
