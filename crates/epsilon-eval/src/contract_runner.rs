//! Layer 1 — Deterministic Black-Box Contract & Chaos Eval Runner (0 LLM cost).
//!
//! Drives the real compiled `epsilon` CLI + `epsilon-daemon` binary inside isolated
//! temporary homes/workspaces against the built-in loopback scripted HTTP+SSE server.

use std::collections::BTreeSet;
use std::fs;
use std::path::Path;
use std::time::{Duration, Instant};

use serde_json::Value;

use super::mock_server::{LoopbackMockServer, MockAction, ScriptedRule};
use super::sandbox::{EvalSandbox, ProviderEnv};
use super::schema::{CaseResult, CaseStatus, EvalSuite, LoadedCase};

#[derive(Debug, Default, Clone, PartialEq, Eq)]
struct ContractMetrics {
    turns: u64,
    prompt_tokens: u64,
    output_tokens: u64,
    total_tokens: u64,
    tool_calls: u64,
    tool_errors: u64,
}

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
struct ParsedUsage {
    prompt_tokens: u64,
    output_tokens: u64,
    total_tokens: u64,
}

fn parse_run_jsonl(raw: &str) -> Result<Vec<Value>, String> {
    let mut frames = Vec::new();
    for (idx, line) in raw.lines().enumerate() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let value: Value = serde_json::from_str(trimmed)
            .map_err(|e| format!("malformed JSONL line {}: {e}", idx + 1))?;
        if !value.is_object() {
            return Err(format!(
                "malformed JSONL line {}: expected JSON object frame, got {value}",
                idx + 1
            ));
        }
        frames.push(value);
    }
    Ok(frames)
}

fn parse_u64_field(
    obj: &serde_json::Map<String, Value>,
    key: &str,
    ctx: &str,
) -> Result<Option<u64>, String> {
    let Some(val) = obj.get(key) else {
        return Ok(None);
    };
    match val {
        Value::Number(n) => {
            if let Some(u) = n.as_u64() {
                Ok(Some(u))
            } else if n.as_i64().is_some_and(|i| i < 0) {
                Err(format!(
                    "{ctx}: field '{key}' must be a non-negative integer, got negative number {n}"
                ))
            } else {
                Err(format!(
                    "{ctx}: field '{key}' must be an integer within u64 range, got {n}"
                ))
            }
        }
        other => Err(format!(
            "{ctx}: field '{key}' must be a non-negative integer, got {other}"
        )),
    }
}

fn parse_bool_field(
    obj: &serde_json::Map<String, Value>,
    key: &str,
    ctx: &str,
) -> Result<Option<bool>, String> {
    let Some(val) = obj.get(key) else {
        return Ok(None);
    };
    val.as_bool()
        .map(Some)
        .ok_or_else(|| format!("{ctx}: field '{key}' must be a boolean, got {val}"))
}

fn parse_usage_object(val: &Value, ctx: &str) -> Result<ParsedUsage, String> {
    let obj = val
        .as_object()
        .ok_or_else(|| format!("{ctx}: expected JSON object for usage, got {val}"))?;
    let prompt_tokens = parse_u64_field(obj, "prompt_tokens", ctx)?
        .ok_or_else(|| format!("{ctx}: usage object missing required field 'prompt_tokens'"))?;
    let output_tokens = parse_u64_field(obj, "output_tokens", ctx)?
        .ok_or_else(|| format!("{ctx}: usage object missing required field 'output_tokens'"))?;
    let total_tokens = parse_u64_field(obj, "total_tokens", ctx)?
        .unwrap_or_else(|| prompt_tokens.saturating_add(output_tokens));
    Ok(ParsedUsage {
        prompt_tokens,
        output_tokens,
        total_tokens,
    })
}

#[derive(Debug, Default, Clone, Copy)]
struct ParsedSummaryFields {
    usage: Option<ParsedUsage>,
    model_turns: Option<u64>,
    tool_calls_executed: Option<u64>,
}

fn parse_summary_fields(
    obj: &serde_json::Map<String, Value>,
    ctx: &str,
) -> Result<ParsedSummaryFields, String> {
    let total_usage = match obj.get("total_usage") {
        Some(v) => Some(parse_usage_object(v, &format!("{ctx}.total_usage"))?),
        None => None,
    };
    let legacy_usage = match obj.get("usage") {
        Some(v) => Some(parse_usage_object(v, &format!("{ctx}.usage"))?),
        None => None,
    };
    let usage = total_usage.or(legacy_usage);
    let model_turns = parse_u64_field(obj, "model_turns", ctx)?;
    let tool_calls_executed = parse_u64_field(obj, "tool_calls_executed", ctx)?;
    Ok(ParsedSummaryFields {
        usage,
        model_turns,
        tool_calls_executed,
    })
}

impl ContractMetrics {
    fn absorb_run_jsonl_str(&mut self, raw_jsonl: &str) -> Result<(), String> {
        let frames = parse_run_jsonl(raw_jsonl)?;
        self.absorb_run_jsonl(&frames)
    }

    fn absorb_run_jsonl(&mut self, frames: &[Value]) -> Result<(), String> {
        let mut saw_summary_usage = false;
        let mut saw_summary_turns = false;
        let mut saw_summary_tools = false;
        let mut nested_summary_count = 0u64;
        let mut summary_prompt = 0u64;
        let mut summary_output = 0u64;
        let mut summary_total = 0u64;
        let mut summary_turns = 0u64;
        let mut summary_tools = 0u64;
        let mut ev_prompt = 0u64;
        let mut ev_output = 0u64;
        let mut ev_total = 0u64;
        let mut ev_turns = 0u64;
        let mut ev_tools_started = 0u64;
        let mut ev_tools_completed = 0u64;
        let mut ev_tool_errors = 0u64;

        for (idx, frame) in frames.iter().enumerate() {
            let ctx = format!("frame #{}", idx + 1);
            let frame_obj = frame
                .as_object()
                .ok_or_else(|| format!("{ctx}: expected JSON object frame, got {frame}"))?;

            let nested = match frame_obj.get("summary") {
                Some(summary_val) => {
                    nested_summary_count = nested_summary_count.saturating_add(1);
                    if nested_summary_count > 1 {
                        return Err(format!(
                            "{ctx}: duplicate nested 'summary' frame in single run JSONL"
                        ));
                    }
                    let summary_ctx = format!("{ctx}.summary");
                    let summary_obj = summary_val.as_object().ok_or_else(|| {
                        format!("{summary_ctx}: expected JSON object, got {summary_val}")
                    })?;
                    parse_summary_fields(summary_obj, &summary_ctx)?
                }
                None => ParsedSummaryFields::default(),
            };
            let top = parse_summary_fields(frame_obj, &ctx)?;

            if let Some(usage) = nested.usage.or(top.usage) {
                summary_prompt = summary_prompt.saturating_add(usage.prompt_tokens);
                summary_output = summary_output.saturating_add(usage.output_tokens);
                summary_total = summary_total.saturating_add(usage.total_tokens);
                saw_summary_usage = true;
            }
            if let Some(mt) = nested.model_turns.or(top.model_turns) {
                summary_turns = summary_turns.saturating_add(mt);
                saw_summary_turns = true;
            }
            if let Some(tc) = nested.tool_calls_executed.or(top.tool_calls_executed) {
                summary_tools = summary_tools.saturating_add(tc);
                saw_summary_tools = true;
            }

            if let Some(ev_val) = frame_obj.get("event") {
                let ev_ctx = format!("{ctx}.event");
                let ev = ev_val
                    .as_object()
                    .ok_or_else(|| format!("{ev_ctx}: expected JSON object, got {ev_val}"))?;
                let ev_kind = ev
                    .get("type")
                    .and_then(Value::as_str)
                    .ok_or_else(|| format!("{ev_ctx}: missing or non-string 'type' field"))?;
                match ev_kind {
                    "turn_completed" | "TurnCompleted" => {
                        ev_turns = ev_turns.saturating_add(1);
                        if let Some(usage_val) = ev.get("usage")
                            && !usage_val.is_null()
                        {
                            let usage = parse_usage_object(usage_val, &format!("{ev_ctx}.usage"))?;
                            ev_prompt = ev_prompt.saturating_add(usage.prompt_tokens);
                            ev_output = ev_output.saturating_add(usage.output_tokens);
                            ev_total = ev_total.saturating_add(usage.total_tokens);
                        }
                    }
                    "tool_started" | "ToolStarted" | "tool_call_started" | "ToolCallStarted" => {
                        ev_tools_started = ev_tools_started.saturating_add(1);
                    }
                    "tool_completed"
                    | "ToolCompleted"
                    | "tool_call_completed"
                    | "ToolCallCompleted" => {
                        let (result_is_error, result_skipped) = match ev.get("result") {
                            Some(res_val) => {
                                let res_ctx = format!("{ev_ctx}.result");
                                let res_obj = res_val.as_object().ok_or_else(|| {
                                    format!("{res_ctx}: expected JSON object, got {res_val}")
                                })?;
                                (
                                    parse_bool_field(res_obj, "is_error", &res_ctx)?,
                                    parse_bool_field(res_obj, "skipped", &res_ctx)?,
                                )
                            }
                            None => (None, None),
                        };
                        let legacy_is_error = parse_bool_field(ev, "is_error", &ev_ctx)?;
                        let legacy_skipped = parse_bool_field(ev, "skipped", &ev_ctx)?;

                        let is_error = result_is_error.or(legacy_is_error).unwrap_or(false);
                        let skipped = result_skipped.or(legacy_skipped).unwrap_or(false);

                        if !skipped {
                            ev_tools_completed = ev_tools_completed.saturating_add(1);
                        }
                        if is_error {
                            ev_tool_errors = ev_tool_errors.saturating_add(1);
                        }
                    }
                    _ => {}
                }
            }
        }

        let ev_tools = ev_tools_started.max(ev_tools_completed).max(ev_tool_errors);

        if saw_summary_usage
            && (summary_prompt < ev_prompt
                || summary_output < ev_output
                || summary_total < ev_total)
        {
            return Err(format!(
                "contradictory summary usage ({summary_prompt}, {summary_output}, {summary_total}) is smaller than streamed turn_completed usage ({ev_prompt}, {ev_output}, {ev_total})"
            ));
        }
        if saw_summary_turns && summary_turns < ev_turns {
            return Err(format!(
                "contradictory summary model_turns ({summary_turns}) is smaller than streamed turn_completed events ({ev_turns})"
            ));
        }
        if saw_summary_tools && summary_tools < ev_tools {
            return Err(format!(
                "contradictory summary tool_calls_executed ({summary_tools}) is smaller than observed tool events ({ev_tools}, tool_errors={ev_tool_errors})"
            ));
        }

        let (run_prompt, run_output, run_total) = if saw_summary_usage {
            (summary_prompt, summary_output, summary_total)
        } else {
            (ev_prompt, ev_output, ev_total)
        };
        let mut run_turns = if saw_summary_turns {
            summary_turns
        } else {
            ev_turns
        };
        if !saw_summary_turns && run_turns == 0 && run_total > 0 {
            run_turns = 1;
        }
        let run_tools = if saw_summary_tools {
            summary_tools
        } else {
            ev_tools
        };

        // Commit atomically only after every frame has validated cleanly.
        self.prompt_tokens = self.prompt_tokens.saturating_add(run_prompt);
        self.output_tokens = self.output_tokens.saturating_add(run_output);
        self.total_tokens = self.total_tokens.saturating_add(run_total);
        self.turns = self.turns.saturating_add(run_turns);
        self.tool_calls = self.tool_calls.saturating_add(run_tools);
        self.tool_errors = self.tool_errors.saturating_add(ev_tool_errors);
        Ok(())
    }
}

pub async fn run_contract_case(
    case: &LoadedCase,
    epsilon_bin: &Path,
    keep_temp: bool,
) -> CaseResult {
    let start = Instant::now();
    let scenario = case.spec.scenario.as_deref().unwrap_or(&case.spec.id);
    let outcome = match scenario {
        "patch-atomic-rollback" => scenario_patch_atomic_rollback(epsilon_bin, keep_temp).await,
        "artifact-download-durability" => {
            scenario_artifact_download_durability(epsilon_bin, keep_temp).await
        }
        "worktree-dirty-teardown-guard" => {
            scenario_worktree_dirty_teardown_guard(epsilon_bin, keep_temp).await
        }
        "project-repo-inheritance" => {
            scenario_project_repo_inheritance(epsilon_bin, keep_temp).await
        }
        "project-token-cap-restart" => {
            scenario_project_token_cap_restart(epsilon_bin, keep_temp).await
        }
        "mid-turn-steering" => scenario_mid_turn_steering(epsilon_bin, keep_temp).await,
        "fd0-cancel-no-hang" => scenario_fd0_cancel_no_hang(epsilon_bin, keep_temp).await,
        "http-400-no-blind-retry" => scenario_http_400_no_blind_retry(epsilon_bin, keep_temp).await,
        "http-503-retry-and-persistent-no-repost" => {
            scenario_http_503_retry_and_persistent_no_repost(epsilon_bin, keep_temp).await
        }
        "restart-instructions-and-session-ids" => {
            scenario_restart_instructions_and_session_ids(epsilon_bin, keep_temp).await
        }
        "schedule-oneshot-durability" => {
            scenario_schedule_oneshot_durability(epsilon_bin, keep_temp).await
        }
        "cross-swarm-board-and-wait" => {
            scenario_cross_swarm_board_and_wait(epsilon_bin, keep_temp).await
        }
        other => Err(format!("unknown contract scenario '{other}'")),
    };

    let duration_ms = u64::try_from(start.elapsed().as_millis()).unwrap_or(u64::MAX);
    match outcome {
        Ok(m) => CaseResult {
            id: case.spec.id.clone(),
            suite: EvalSuite::Contract,
            category: case.spec.category.clone(),
            status: CaseStatus::Pass,
            duration_ms,
            turns: m.turns,
            prompt_tokens: m.prompt_tokens,
            output_tokens: m.output_tokens,
            total_tokens: m.total_tokens,
            tool_calls: m.tool_calls,
            tool_errors: m.tool_errors,
            harness_friction_rate: CaseResult::compute_friction_rate(m.tool_calls, m.tool_errors),
            compaction_retention: None,
            swarm_overhead: None,
            failure_reason: None,
        },
        Err(reason) => CaseResult {
            id: case.spec.id.clone(),
            suite: EvalSuite::Contract,
            category: case.spec.category.clone(),
            status: CaseStatus::Fail,
            duration_ms,
            turns: 0,
            prompt_tokens: 0,
            output_tokens: 0,
            total_tokens: 0,
            tool_calls: 0,
            tool_errors: 0,
            harness_friction_rate: 0.0,
            compaction_retention: None,
            swarm_overhead: None,
            failure_reason: Some(reason),
        },
    }
}

/// 1. `epsilon patch` atomic replacement + fail-closed rollback leaving target untouched on error.
async fn scenario_patch_atomic_rollback(
    epsilon_bin: &Path,
    keep_temp: bool,
) -> Result<ContractMetrics, String> {
    let sb = EvalSandbox::new(
        epsilon_bin.to_path_buf(),
        ProviderEnv::mock_openai("http://127.0.0.1:9".to_owned()),
        keep_temp,
    )?;
    let target = sb.workspace_dir.join("config.txt");
    let original = "alpha = 1\nbeta = 2\ngamma = 3\n";
    fs::write(&target, original).map_err(|e| format!("write config.txt: {e}"))?;

    // Valid atomic patch succeeds.
    let good_patch =
        b"FILE: config.txt\n<<<<<<< SEARCH\nbeta = 2\n=======\nbeta = 20\n>>>>>>> REPLACE\n";
    let ok_res = sb.run_cli_in(
        &sb.workspace_dir,
        &["patch", "--stdin"],
        &[],
        Some(good_patch),
    )?;
    if !ok_res.success() {
        return Err(format!("valid patch failed: {}", ok_res.stderr));
    }
    let after_good = fs::read_to_string(&target).map_err(|e| format!("read config.txt: {e}"))?;
    if after_good != "alpha = 1\nbeta = 20\ngamma = 3\n" {
        return Err(format!("unexpected file after valid patch: {after_good:?}"));
    }

    // Failing multi-block patch (first matches, second misses) MUST fail closed and leave file unchanged.
    let bad_patch = b"FILE: config.txt\n<<<<<<< SEARCH\nalpha = 1\n=======\nalpha = 99\n>>>>>>> REPLACE\nFILE: config.txt\n<<<<<<< SEARCH\nnonexistent_line = 0\n=======\nfixed = 1\n>>>>>>> REPLACE\n";
    let fail_res = sb.run_cli_in(
        &sb.workspace_dir,
        &["patch", "--stdin"],
        &[],
        Some(bad_patch),
    )?;
    if fail_res.success() {
        return Err("expected failing patch to exit non-zero".to_owned());
    }
    let after_bad = fs::read_to_string(&target).map_err(|e| format!("read config.txt: {e}"))?;
    if after_bad != after_good {
        return Err(format!(
            "atomic rollback violated: file mutated after failed patch ({after_bad:?})"
        ));
    }

    Ok(ContractMetrics {
        tool_calls: 2,
        tool_errors: 0,
        ..Default::default()
    })
}

/// 2. CAS artifact publish/get exact round-trip + failed download never destroys destination file.
async fn scenario_artifact_download_durability(
    epsilon_bin: &Path,
    keep_temp: bool,
) -> Result<ContractMetrics, String> {
    let mock = LoopbackMockServer::start(vec![]).await?;
    let mut sb = EvalSandbox::new(
        epsilon_bin.to_path_buf(),
        ProviderEnv::mock_openai(mock.base_url()),
        keep_temp,
    )?;
    sb.init_git_workspace()?;
    sb.start_daemon()?;

    let payload = b"epsilon-artifact-payload-v1\nline-2-exact-bytes\n";
    let src = sb.workspace_dir.join("report.txt");
    fs::write(&src, payload).map_err(|e| format!("write report.txt: {e}"))?;

    let pub_res = sb.run_cli(&["artifact", "--json", "publish", "report.txt"])?;
    if !pub_res.success() {
        return Err(format!("artifact publish failed: {}", pub_res.stderr));
    }
    let pub_json = pub_res.parse_json()?;
    let sha = pub_json
        .get("sha256")
        .or_else(|| pub_json.get("artifact").and_then(|a| a.get("sha256")))
        .or_else(|| pub_json.get("meta").and_then(|m| m.get("sha256")))
        .or_else(|| pub_json.get("blob").and_then(|b| b.get("sha256")))
        .and_then(Value::as_str)
        .ok_or_else(|| format!("missing sha256 in artifact publish output: {pub_json}"))?;

    let out_good = sb.workspace_dir.join("downloaded.txt");
    let get_res = sb.run_cli(&[
        "artifact",
        "get",
        "--sha256",
        sha,
        "--output",
        out_good.to_str().unwrap(),
    ])?;
    if !get_res.success() {
        return Err(format!("artifact get failed: {}", get_res.stderr));
    }
    let got_bytes = fs::read(&out_good).map_err(|e| format!("read downloaded.txt: {e}"))?;
    if got_bytes != payload {
        return Err(format!(
            "artifact download byte mismatch: expected {} bytes, got {}",
            payload.len(),
            got_bytes.len()
        ));
    }

    // Attempt download of a non-existent digest onto an existing destination file.
    let sentinel = b"PRECIOUS_EXISTING_DATA_DO_NOT_DESTROY\n";
    let protected_dest = sb.workspace_dir.join("precious.txt");
    fs::write(&protected_dest, sentinel).map_err(|e| format!("write precious.txt: {e}"))?;
    let fake_sha = "0000000000000000000000000000000000000000000000000000000000000000";
    let bad_get = sb.run_cli(&[
        "artifact",
        "get",
        "--sha256",
        fake_sha,
        "--output",
        protected_dest.to_str().unwrap(),
    ])?;
    if bad_get.success() {
        return Err("expected missing artifact get to fail closed".to_owned());
    }
    let preserved = fs::read(&protected_dest).map_err(|e| format!("read precious.txt: {e}"))?;
    if preserved != sentinel {
        return Err("failed artifact download corrupted or truncated destination file!".to_owned());
    }

    sb.stop_daemon()?;
    mock.shutdown().await;
    Ok(ContractMetrics {
        tool_calls: 3,
        ..Default::default()
    })
}

/// 3. Dirty worktree teardown guard protects uncommitted worker changes unless `--force` / `--salvage`.
async fn scenario_worktree_dirty_teardown_guard(
    epsilon_bin: &Path,
    keep_temp: bool,
) -> Result<ContractMetrics, String> {
    let mock = LoopbackMockServer::start(vec![]).await?;
    let mut sb = EvalSandbox::new(
        epsilon_bin.to_path_buf(),
        ProviderEnv::mock_openai(mock.base_url()),
        keep_temp,
    )?;
    sb.init_git_workspace()?;
    sb.start_daemon()?;

    let sw = sb.run_cli(&[
        "agent",
        "--json",
        "create",
        "Dirty Guard Swarm",
        "--id",
        "sw-dirty-guard",
        "--repo",
        sb.workspace_dir.to_str().unwrap(),
    ])?;
    if !sw.success() {
        return Err(format!("agent create failed: {}", sw.stderr));
    }

    let add = sb.run_cli(&[
        "spawn",
        "--json",
        "--name",
        "worker-a",
        "--swarm",
        "sw-dirty-guard",
        "--workspace",
        "worktree",
        "--no-start",
    ])?;
    if !add.success() {
        return Err(format!("swarm add worktree failed: {}", add.stderr));
    }
    let add_json = add.parse_json()?;
    let wt_path = add_json
        .get("members")
        .and_then(Value::as_array)
        .and_then(|arr| arr.first())
        .and_then(|m| m.get("workspace_path"))
        .or_else(|| add_json.get("member").and_then(|m| m.get("workspace_path")))
        .or_else(|| add_json.get("workspace_path"))
        .and_then(Value::as_str)
        .ok_or_else(|| format!("missing workspace_path in swarm add response: {add_json}"))?;

    // Plant uncommitted dirty work inside the worker's isolated git worktree.
    let dirty_file = Path::new(wt_path).join("UNCOMMITTED_WORK.txt");
    fs::write(&dirty_file, "important uncommitted edits\n")
        .map_err(|e| format!("write dirty worktree file: {e}"))?;

    // `agent kill` WITHOUT `--force` or `--salvage` MUST fail closed and preserve the file!
    let soft_kill = sb.run_cli(&["agent", "kill", "worker-a", "--swarm", "sw-dirty-guard"])?;
    if soft_kill.success() {
        return Err("agent kill succeeded on dirty worktree without --force/--salvage".to_owned());
    }
    if !dirty_file.is_file() {
        return Err("dirty worktree file was destroyed despite failed kill!".to_owned());
    }

    // Explicit `--force` cleans up cleanly.
    let force_kill = sb.run_cli(&[
        "agent",
        "kill",
        "worker-a",
        "--swarm",
        "sw-dirty-guard",
        "--force",
    ])?;
    if !force_kill.success() {
        return Err(format!("swarm kill --force failed: {}", force_kill.stderr));
    }

    sb.stop_daemon()?;
    mock.shutdown().await;
    Ok(ContractMetrics {
        tool_calls: 4,
        ..Default::default()
    })
}

/// 4. Project registration & canonical repo/model inheritance by swarms.
async fn scenario_project_repo_inheritance(
    epsilon_bin: &Path,
    keep_temp: bool,
) -> Result<ContractMetrics, String> {
    let mock = LoopbackMockServer::start(vec![]).await?;
    let mut sb = EvalSandbox::new(
        epsilon_bin.to_path_buf(),
        ProviderEnv::mock_openai(mock.base_url()),
        keep_temp,
    )?;
    sb.init_git_workspace()?;
    sb.start_daemon()?;

    let proj = sb.run_cli(&[
        "project",
        "--json",
        "add",
        sb.workspace_dir.to_str().unwrap(),
        "--slug",
        "alpha-proj",
        "--model",
        "gpt-5",
        "--max-tokens",
        "50000",
    ])?;
    if !proj.success() {
        return Err(format!("project add failed: {}", proj.stderr));
    }

    // Create a swarm referencing ONLY `--project alpha-proj` from a DIFFERENT cwd (`/tmp`).
    let sw = sb.run_cli_in(
        sb.root_path(),
        &[
            "agent",
            "--json",
            "create",
            "Inherited Repo Swarm",
            "--id",
            "sw-inherit",
            "--project",
            "alpha-proj",
        ],
        &[],
        None,
    )?;
    if !sw.success() {
        return Err(format!(
            "swarm create --project failed: stdout={} stderr={}",
            sw.stdout, sw.stderr
        ));
    }
    let sw_json = sw.parse_json()?;
    let inherited_repo = sw_json
        .get("roster")
        .and_then(|r| r.get("base_repo_path"))
        .or_else(|| sw_json.get("swarm").and_then(|s| s.get("base_repo_path")))
        .or_else(|| sw_json.get("base_repo_path"))
        .or_else(|| sw_json.get("base_repo"))
        .and_then(Value::as_str)
        .unwrap_or("");
    let canonical_ws =
        fs::canonicalize(&sb.workspace_dir).unwrap_or_else(|_| sb.workspace_dir.clone());
    let canonical_inherited = fs::canonicalize(inherited_repo)
        .unwrap_or_else(|_| Path::new(inherited_repo).to_path_buf());
    if canonical_inherited != canonical_ws {
        return Err(format!(
            "swarm did not inherit project repo: expected {}, got {} (payload: {})",
            canonical_ws.display(),
            canonical_inherited.display(),
            sw_json
        ));
    }

    sb.stop_daemon()?;
    mock.shutdown().await;
    Ok(ContractMetrics {
        tool_calls: 2,
        ..Default::default()
    })
}

/// 5. Project token cap enforced on solo turns AND persists across abrupt daemon kill + restart.
async fn scenario_project_token_cap_restart(
    epsilon_bin: &Path,
    keep_temp: bool,
) -> Result<ContractMetrics, String> {
    let mock = LoopbackMockServer::start(vec![
        ScriptedRule::any(MockAction::OpenAiText {
            text: "First turn consumed 500 tokens.".to_owned(),
            delay_ms: 0,
            prompt_tokens: 350,
            output_tokens: 150,
        }),
        ScriptedRule::any(MockAction::OpenAiText {
            text: "Should never be reached after cap.".to_owned(),
            delay_ms: 0,
            prompt_tokens: 200,
            output_tokens: 100,
        }),
    ])
    .await?;

    let mut sb = EvalSandbox::new(
        epsilon_bin.to_path_buf(),
        ProviderEnv::mock_openai(mock.base_url()),
        keep_temp,
    )?;
    sb.init_git_workspace()?;
    sb.start_daemon()?;

    let proj = sb.run_cli(&[
        "project",
        "--json",
        "add",
        sb.workspace_dir.to_str().unwrap(),
        "--slug",
        "capped-proj",
        "--model",
        "gpt-5",
        "--max-tokens",
        "400",
    ])?;
    if !proj.success() {
        return Err(format!("project add failed: {}", proj.stderr));
    }

    // Turn 1 inside project workspace consumes 500 tokens (> 400 cap).
    let run1 = sb.run_cli(&["run", "--json", "--model", "gpt-5", "Spend initial budget"])?;
    if !run1.success() {
        return Err(format!("turn 1 unexpectedly failed: {}", run1.stderr));
    }
    let frames = parse_run_jsonl(&run1.stdout)?;
    let mut metrics = ContractMetrics::default();
    metrics.absorb_run_jsonl(&frames)?;
    let session_id = extract_session_id(&frames)?;

    // Turn 2 BEFORE restart must fail closed on exhausted token budget.
    let run2 = sb.run_cli(&[
        "run",
        "--json",
        "--session",
        &session_id,
        "Attempt over-budget turn before restart",
    ])?;
    if run2.success() {
        return Err("expected turn 2 to fail closed on exhausted project token cap".to_owned());
    }

    // Abruptly SIGKILL daemon and restart: cap MUST STILL be enforced!
    sb.restart_daemon(true)?;

    let run3 = sb.run_cli(&[
        "run",
        "--json",
        "--session",
        &session_id,
        "Attempt over-budget turn after abrupt restart",
    ])?;
    if run3.success() {
        return Err(
            "budget cap bypassed after abrupt daemon restart! Expected fail-closed rejection"
                .to_owned(),
        );
    }

    // Verify mock server only served the single pre-cap POST /v1/responses call.
    let posts = mock
        .recorded_requests()
        .into_iter()
        .filter(|r| r.method == "POST" && r.path == "/v1/responses")
        .count();
    if posts != 1 {
        return Err(format!(
            "expected exactly 1 model POST before budget cap locked out further turns, got {posts}"
        ));
    }

    sb.stop_daemon()?;
    mock.shutdown().await;
    Ok(metrics)
}

/// 6. Mid-turn `--mode steer` injects guidance cleanly into an active turn without tree corruption.
async fn scenario_mid_turn_steering(
    epsilon_bin: &Path,
    keep_temp: bool,
) -> Result<ContractMetrics, String> {
    let mock = LoopbackMockServer::start(vec![
        // Turn 1 starts with a short sleep bash tool call so steer arrives mid-turn!
        ScriptedRule::any(MockAction::OpenAiBashCall {
            call_id: "call_steer_1".to_owned(),
            command: "sleep 0.6 && echo step1_done".to_owned(),
            background: false,
            delay_ms: 0,
            prompt_tokens: 100,
            output_tokens: 30,
        }),
        // After tool completes, steering message is delivered in the next model request!
        ScriptedRule::when_contains(
            "STEER_PIVOT_TOKEN_99",
            MockAction::OpenAiText {
                text: "Acknowledged STEER_PIVOT_TOKEN_99 cleanly.".to_owned(),
                delay_ms: 0,
                prompt_tokens: 140,
                output_tokens: 40,
            },
        ),
        ScriptedRule::any(MockAction::OpenAiText {
            text: "Fallback without steer.".to_owned(),
            delay_ms: 0,
            prompt_tokens: 100,
            output_tokens: 20,
        }),
    ])
    .await?;

    let mut sb = EvalSandbox::new(
        epsilon_bin.to_path_buf(),
        ProviderEnv::mock_openai(mock.base_url()),
        keep_temp,
    )?;
    sb.init_git_workspace()?;
    sb.start_daemon()?;

    // Pre-create a session with an initial quick prompt or launch directly and discover session ID.
    // Let's seed a session first with a fast setup turn so we know its exact session_id deterministically.
    mock.push_rule(ScriptedRule::when_contains(
        "INIT_STEER_SESSION",
        MockAction::OpenAiText {
            text: "Session ready.".to_owned(),
            delay_ms: 0,
            prompt_tokens: 50,
            output_tokens: 15,
        },
    ));
    let init = sb.run_cli(&["run", "--json", "--model", "gpt-5", "INIT_STEER_SESSION"])?;
    if !init.success() {
        return Err(format!("init session failed: {}", init.stderr));
    }
    let session_id = extract_session_id(&parse_run_jsonl(&init.stdout)?)?;

    // Start the active turn asynchronously.
    let child = sb.spawn_cli_async(
        &[
            "run",
            "--json",
            "--session",
            &session_id,
            "Run step 1 work now",
        ],
        &[],
    )?;

    // Wait briefly so tool call is actively running, then inject `--mode steer`.
    tokio::time::sleep(Duration::from_millis(250)).await;
    let steer_res = sb.run_cli(&[
        "run",
        "--json",
        "--session",
        &session_id,
        "--mode",
        "steer",
        "STEER_PIVOT_TOKEN_99 pivot immediately",
    ])?;
    let first_out = child
        .wait_with_output()
        .await
        .map_err(|e| format!("wait active turn: {e}"))?;
    if !first_out.status.success() {
        return Err(format!(
            "active turn failed during steer: {}",
            String::from_utf8_lossy(&first_out.stderr)
        ));
    }
    if !steer_res.success() {
        return Err(format!("steer submission failed: {}", steer_res.stderr));
    }

    // Verify steering payload actually reached the model wire and session tree opens cleanly.
    let saw_steer_on_wire = mock
        .recorded_requests()
        .iter()
        .any(|r| r.method == "POST" && r.body.contains("STEER_PIVOT_TOKEN_99"));
    if !saw_steer_on_wire {
        return Err("steering prompt never reached the model request stream".to_owned());
    }
    let open_res = sb.run_cli(&["agent", "--json", "open", &session_id])?;
    if !open_res.success() {
        return Err(format!(
            "session open failed after steer: {}",
            open_res.stderr
        ));
    }

    let mut metrics = ContractMetrics::default();
    let first_stdout = String::from_utf8_lossy(&first_out.stdout);
    metrics.absorb_run_jsonl_str(&first_stdout)?;

    sb.stop_daemon()?;
    mock.shutdown().await;
    Ok(metrics)
}

/// 7. `bash` tool closes stdin (`fd 0` EOF) for search/CLI tools (`grep`/`rg`) so they never hang.
async fn scenario_fd0_cancel_no_hang(
    epsilon_bin: &Path,
    keep_temp: bool,
) -> Result<ContractMetrics, String> {
    let mock = LoopbackMockServer::start(vec![
        ScriptedRule::any(MockAction::OpenAiBashCall {
            call_id: "call_fd0".to_owned(),
            // `grep -rn` with no explicit path sniffs fd 0 and hangs forever if stdin is an open pipe!
            command: "grep -rn FD0_NEEDLE_909 && echo FD0_EOF_OK".to_owned(),
            background: false,
            delay_ms: 0,
            prompt_tokens: 90,
            output_tokens: 25,
        }),
        ScriptedRule::any(MockAction::OpenAiText {
            text: "Stdin reached EOF cleanly without hanging.".to_owned(),
            delay_ms: 0,
            prompt_tokens: 110,
            output_tokens: 25,
        }),
    ])
    .await?;

    let mut sb = EvalSandbox::new(
        epsilon_bin.to_path_buf(),
        ProviderEnv::mock_openai(mock.base_url()),
        keep_temp,
    )?;
    fs::write(
        sb.workspace_dir.join("haystack.txt"),
        "FD0_NEEDLE_909 found\n",
    )
    .map_err(|e| format!("write haystack.txt: {e}"))?;
    sb.init_git_workspace()?;
    sb.start_daemon()?;

    let child = sb.spawn_cli_async(
        &[
            "run",
            "--json",
            "--model",
            "gpt-5",
            "Verify stdin EOF handling",
        ],
        &[],
    )?;
    let out = tokio::time::timeout(Duration::from_secs(10), child.wait_with_output())
        .await
        .map_err(|_| "bash tool reading fd 0 hung past 10s timeout!".to_owned())?
        .map_err(|e| format!("wait fd0 turn: {e}"))?;
    if !out.status.success() {
        return Err(format!(
            "fd0 turn failed: {}",
            String::from_utf8_lossy(&out.stderr)
        ));
    }

    let saw_eof_marker = mock
        .recorded_requests()
        .iter()
        .any(|r| r.body.contains("FD0_EOF_OK"));
    if !saw_eof_marker {
        return Err("expected `cat && echo FD0_EOF_OK` tool result to reach model".to_owned());
    }

    let mut metrics = ContractMetrics::default();
    let stdout = String::from_utf8_lossy(&out.stdout);
    metrics.absorb_run_jsonl_str(&stdout)?;

    sb.stop_daemon()?;
    mock.shutdown().await;
    Ok(metrics)
}

/// 8. HTTP 400 Bad Request fails closed after strictly 1 attempt (never 9x blind retries).
async fn scenario_http_400_no_blind_retry(
    epsilon_bin: &Path,
    keep_temp: bool,
) -> Result<ContractMetrics, String> {
    let mock = LoopbackMockServer::start(vec![
        ScriptedRule::any(MockAction::HttpError {
            status: 400,
            message: "invalid schema parameter".to_owned(),
            retry_after: None,
        }),
        ScriptedRule::any(MockAction::HttpError {
            status: 400,
            message: "second 400 should never be called".to_owned(),
            retry_after: None,
        }),
    ])
    .await?;

    let mut sb = EvalSandbox::new(
        epsilon_bin.to_path_buf(),
        ProviderEnv::mock_openai(mock.base_url()),
        keep_temp,
    )?;
    sb.init_git_workspace()?;
    sb.start_daemon()?;

    let res = sb.run_cli(&[
        "run",
        "--json",
        "--model",
        "gpt-5",
        "Trigger deterministic HTTP 400",
    ])?;
    if res.success() {
        return Err("expected HTTP 400 turn to fail closed".to_owned());
    }

    let post_count = mock
        .recorded_requests()
        .into_iter()
        .filter(|r| r.method == "POST" && r.path == "/v1/responses")
        .count();
    if post_count != 1 {
        return Err(format!(
            "HTTP 400 retry violation: expected strictly 1 POST /v1/responses, observed {post_count}"
        ));
    }

    sb.stop_daemon()?;
    mock.shutdown().await;
    Ok(ContractMetrics {
        turns: 1,
        ..Default::default()
    })
}

/// Scenario 9: Transient HTTP 503 retries cleanly on normal turns, while Persistent
/// (`--persistent`) `POST /v1/responses` creation NEVER blindly reposts on failure!
async fn scenario_http_503_retry_and_persistent_no_repost(
    epsilon_bin: &Path,
    keep_temp: bool,
) -> Result<ContractMetrics, String> {
    let mock = LoopbackMockServer::start(vec![
        // Phase A: Normal streaming turn gets 503 -> retries -> succeeds on 2nd attempt.
        ScriptedRule::when_contains(
            "PHASE_A_NORMAL_503",
            MockAction::HttpError {
                status: 503,
                message: "transient upstream unavailable".to_owned(),
                retry_after: Some(0),
            },
        ),
        ScriptedRule::when_contains(
            "PHASE_A_NORMAL_503",
            MockAction::OpenAiText {
                text: "Recovered cleanly after 503.".to_owned(),
                delay_ms: 0,
                prompt_tokens: 80,
                output_tokens: 20,
            },
        ),
        // Phase B: Persistent (`background: true`) creation returns 503 -> MUST NOT blindly repost!
        ScriptedRule::when_contains(
            "PHASE_B_PERSISTENT_NO_REPOST",
            MockAction::HttpError {
                status: 503,
                message: "ambiguous persistent create failure".to_owned(),
                retry_after: Some(0),
            },
        ),
        ScriptedRule::when_contains(
            "PHASE_B_PERSISTENT_NO_REPOST",
            MockAction::OpenAiText {
                text: "BUG: persistent create was blindly reposted!".to_owned(),
                delay_ms: 0,
                prompt_tokens: 80,
                output_tokens: 20,
            },
        ),
    ])
    .await?;

    let mut sb = EvalSandbox::new(
        epsilon_bin.to_path_buf(),
        ProviderEnv::mock_openai(mock.base_url()),
        keep_temp,
    )?;
    sb.init_git_workspace()?;
    sb.start_daemon()?;

    let res_a = sb.run_cli(&["run", "--json", "--model", "gpt-5", "PHASE_A_NORMAL_503"])?;
    if !res_a.success() {
        return Err(format!(
            "Phase A 503 retry should have succeeded: {}",
            res_a.stderr
        ));
    }

    let res_b = sb.run_cli(&[
        "run",
        "--json",
        "--model",
        "gpt-5",
        "--persistent",
        "PHASE_B_PERSISTENT_NO_REPOST",
    ])?;
    if res_b.success() {
        return Err(
            "Phase B Persistent creation succeeded via blind repost instead of failing closed!"
                .to_owned(),
        );
    }

    let reqs = mock.recorded_requests();
    let phase_a_posts = reqs
        .iter()
        .filter(|r| r.method == "POST" && r.body.contains("PHASE_A_NORMAL_503"))
        .count();
    let phase_b_posts = reqs
        .iter()
        .filter(|r| r.method == "POST" && r.body.contains("PHASE_B_PERSISTENT_NO_REPOST"))
        .count();

    if phase_a_posts != 2 {
        return Err(format!(
            "expected 2 POSTs for Phase A (initial 503 + 1 retry), got {phase_a_posts}"
        ));
    }
    if phase_b_posts != 1 {
        return Err(format!(
            "Persistent create repost violation: expected strictly 1 POST, got {phase_b_posts}"
        ));
    }

    let mut metrics = ContractMetrics::default();
    metrics.absorb_run_jsonl_str(&res_a.stdout)?;

    sb.stop_daemon()?;
    mock.shutdown().await;
    Ok(metrics)
}

/// 10. Daemon restart preserves workspace boot instructions (`AGENTS.md`) and never duplicates session IDs.
async fn scenario_restart_instructions_and_session_ids(
    epsilon_bin: &Path,
    keep_temp: bool,
) -> Result<ContractMetrics, String> {
    let mock = LoopbackMockServer::start(vec![
        ScriptedRule::any(MockAction::OpenAiText {
            text: "Before restart complete.".to_owned(),
            delay_ms: 0,
            prompt_tokens: 100,
            output_tokens: 20,
        }),
        ScriptedRule::any(MockAction::OpenAiText {
            text: "After restart complete.".to_owned(),
            delay_ms: 0,
            prompt_tokens: 110,
            output_tokens: 20,
        }),
        ScriptedRule::any(MockAction::OpenAiText {
            text: "Fresh post-restart session complete.".to_owned(),
            delay_ms: 0,
            prompt_tokens: 100,
            output_tokens: 20,
        }),
    ])
    .await?;

    let mut sb = EvalSandbox::new(
        epsilon_bin.to_path_buf(),
        ProviderEnv::mock_openai(mock.base_url()),
        keep_temp,
    )?;
    fs::write(
        sb.workspace_dir.join("AGENTS.md"),
        "# Boot Instructions\n\nBOOT_INVARIANT_TOKEN_7741: Always preserve this rule across daemon restarts.\n",
    )
    .map_err(|e| format!("write AGENTS.md: {e}"))?;
    sb.init_git_workspace()?;
    sb.start_daemon()?;

    let r1 = sb.run_cli(&["run", "--json", "--model", "gpt-5", "Turn before restart"])?;
    if !r1.success() {
        return Err(format!("pre-restart turn failed: {}", r1.stderr));
    }
    let sid1 = extract_session_id(&parse_run_jsonl(&r1.stdout)?)?;

    sb.restart_daemon(false)?;

    let r2 = sb.run_cli(&[
        "run",
        "--json",
        "--session",
        &sid1,
        "Turn after restart on same session",
    ])?;
    if !r2.success() {
        return Err(format!("post-restart turn failed: {}", r2.stderr));
    }

    let r3 = sb.run_cli(&[
        "run",
        "--json",
        "--model",
        "gpt-5",
        "Fresh session after restart",
    ])?;
    if !r3.success() {
        return Err(format!("fresh post-restart session failed: {}", r3.stderr));
    }
    let sid2 = extract_session_id(&parse_run_jsonl(&r3.stdout)?)?;
    if sid1 == sid2 {
        return Err(format!("duplicate session ID across restart: {sid1}"));
    }

    // Verify all 3 model requests carried the workspace AGENTS.md boot instruction!
    let posts: Vec<_> = mock
        .recorded_requests()
        .into_iter()
        .filter(|r| r.method == "POST" && r.path == "/v1/responses")
        .collect();
    if posts.len() < 3 {
        return Err(format!("expected 3 POST requests, got {}", posts.len()));
    }
    for (idx, req) in posts.iter().enumerate() {
        if !req.body.contains("BOOT_INVARIANT_TOKEN_7741") {
            return Err(format!(
                "model request #{} lost workspace boot instructions across restart!",
                idx + 1
            ));
        }
    }

    // Verify `agent list --include-system --json` contains unique session IDs.
    let list = sb.run_cli(&["agent", "--json", "list", "--include-system"])?;
    if !list.success() {
        return Err(format!("session list failed: {}", list.stderr));
    }
    let list_json = list.parse_json()?;
    let sessions = list_json
        .get("sessions")
        .and_then(Value::as_array)
        .ok_or_else(|| format!("missing sessions array in: {list_json}"))?;
    let mut ids = BTreeSet::new();
    for s in sessions {
        let id = s
            .get("session_id")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_owned();
        if !ids.insert(id.clone()) {
            return Err(format!("duplicate session_id in session.list: {id}"));
        }
    }

    let mut metrics = ContractMetrics::default();
    metrics.absorb_run_jsonl_str(&r1.stdout)?;
    metrics.absorb_run_jsonl_str(&r2.stdout)?;
    metrics.absorb_run_jsonl_str(&r3.stdout)?;

    sb.stop_daemon()?;
    mock.shutdown().await;
    Ok(metrics)
}

/// 11. Durable one-shot schedule persists across daemon restart and fires without duplicate execution.
async fn scenario_schedule_oneshot_durability(
    epsilon_bin: &Path,
    keep_temp: bool,
) -> Result<ContractMetrics, String> {
    let mock = LoopbackMockServer::start(vec![
        ScriptedRule::when_contains(
            "SEED_SCHED_SESSION",
            MockAction::OpenAiText {
                text: "Seed session created.".to_owned(),
                delay_ms: 0,
                prompt_tokens: 60,
                output_tokens: 15,
            },
        ),
        ScriptedRule::when_contains(
            "ONESHOT_WAKE_TOKEN_552",
            MockAction::OpenAiText {
                text: "One-shot timer fired once.".to_owned(),
                delay_ms: 0,
                prompt_tokens: 90,
                output_tokens: 25,
            },
        ),
    ])
    .await?;

    let mut sb = EvalSandbox::new(
        epsilon_bin.to_path_buf(),
        ProviderEnv::mock_openai(mock.base_url()),
        keep_temp,
    )?;
    sb.init_git_workspace()?;
    sb.start_daemon()?;

    let seed = sb.run_cli(&["run", "--json", "--model", "gpt-5", "SEED_SCHED_SESSION"])?;
    if !seed.success() {
        return Err(format!("seed turn failed: {}", seed.stderr));
    }
    let sid = extract_session_id(&parse_run_jsonl(&seed.stdout)?)?;

    // Schedule a one-shot timer 1200ms out, then immediately restart the daemon!
    let sched = sb.run_cli(&[
        "schedule",
        "--json",
        "once",
        "1200ms",
        "--session",
        &sid,
        "--prompt",
        "ONESHOT_WAKE_TOKEN_552",
    ])?;
    if !sched.success() {
        return Err(format!("schedule once failed: {}", sched.stderr));
    }

    sb.restart_daemon(false)?;

    // Wait up to 6s for the persisted one-shot schedule to fire on the restarted daemon.
    let deadline = Instant::now() + Duration::from_secs(6);
    while Instant::now() < deadline {
        let count = mock
            .recorded_requests()
            .iter()
            .filter(|r| r.method == "POST" && r.body.contains("ONESHOT_WAKE_TOKEN_552"))
            .count();
        if count >= 1 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    // Wait briefly to confirm it does NOT double-fire.
    tokio::time::sleep(Duration::from_millis(400)).await;
    let fired_count = mock
        .recorded_requests()
        .iter()
        .filter(|r| r.method == "POST" && r.body.contains("ONESHOT_WAKE_TOKEN_552"))
        .count();

    if fired_count != 1 {
        return Err(format!(
            "expected one-shot schedule to fire strictly once across restart, observed {fired_count}"
        ));
    }

    let list = sb.run_cli(&["schedule", "--json", "list", "--session", &sid])?;
    if !list.success() {
        return Err(format!("schedule list failed: {}", list.stderr));
    }

    sb.stop_daemon()?;
    mock.shutdown().await;
    Ok(ContractMetrics {
        turns: 2,
        prompt_tokens: 150,
        output_tokens: 40,
        total_tokens: 190,
        tool_calls: 2,
        ..Default::default()
    })
}

/// 12. Cross-swarm Board provenance (`--from` + `--delegated-by`) & `swarm wait` settled-turn attribution.
async fn scenario_cross_swarm_board_and_wait(
    epsilon_bin: &Path,
    keep_temp: bool,
) -> Result<ContractMetrics, String> {
    let mock = LoopbackMockServer::start(vec![ScriptedRule::when_contains(
        "WORKER_BRIEF_TASK_404",
        MockAction::OpenAiText {
            text: "WORKER_SETTLED_RESULT_404".to_owned(),
            delay_ms: 150,
            prompt_tokens: 120,
            output_tokens: 35,
        },
    )])
    .await?;

    let mut sb = EvalSandbox::new(
        epsilon_bin.to_path_buf(),
        ProviderEnv::mock_openai(mock.base_url()),
        keep_temp,
    )?;
    sb.init_git_workspace()?;
    sb.start_daemon()?;

    let sw = sb.run_cli(&[
        "agent",
        "--json",
        "create",
        "Provenance Wait Swarm",
        "--id",
        "sw-prov",
        "--repo",
        sb.workspace_dir.to_str().unwrap(),
    ])?;
    if !sw.success() {
        return Err(format!("swarm create failed: {}", sw.stderr));
    }

    // 1. Fail-closed anti-spoofing: raw `swarm:...` string in `--from` MUST be rejected!
    let spoofed = sb.run_cli(&[
        "board",
        "--json",
        "post",
        "--swarm",
        "sw-prov",
        "--from",
        "swarm:origin/chief-of-staff",
        "Spoofed cross-swarm attempt",
    ])?;
    if spoofed.success() {
        return Err("expected raw swarm-qualified --from to fail closed".to_owned());
    }

    // 2. Honest cross-swarm provenance using `$EPSILON_SWARM` origin + `--from` + `--delegated-by`.
    let post = sb.run_cli_in(
        &sb.workspace_dir,
        &[
            "board",
            "--json",
            "post",
            "--swarm",
            "sw-prov",
            "--from",
            "chief-of-staff",
            "--delegated-by",
            "user",
            "Cross-swarm status check",
        ],
        &[("EPSILON_SWARM", "origin")],
        None,
    )?;
    if !post.success() {
        return Err(format!("board post failed: {}", post.stderr));
    }

    let tail = sb.run_cli(&["board", "--json", "tail", "--swarm", "sw-prov"])?;
    if !tail.success() {
        return Err(format!("board tail failed: {}", tail.stderr));
    }
    let tail_json = tail.parse_json()?;
    let tail_str = tail_json.to_string();
    if !tail_str.contains("chief-of-staff") || !tail_str.contains("\"delegated_by\":\"user\"") {
        return Err(format!(
            "board provenance lost from/delegated_by metadata: {tail_json}"
        ));
    }

    // Spawn worker with brief and await via `epsilon wait --json`.
    let spawn = sb.run_cli(&[
        "spawn",
        "--json",
        "--name",
        "worker-1",
        "--swarm",
        "sw-prov",
        "--workspace",
        "inherit",
        "--brief",
        "WORKER_BRIEF_TASK_404",
    ])?;
    if !spawn.success() {
        return Err(format!("spawn worker-1 failed: {}", spawn.stderr));
    }

    let wait = sb.run_cli(&[
        "wait",
        "--json",
        "--swarm",
        "sw-prov",
        "--members",
        "worker-1",
        "--timeout-ms",
        "10000",
    ])?;
    if !wait.success() {
        return Err(format!(
            "swarm wait failed: stdout={} stderr={}",
            wait.stdout, wait.stderr
        ));
    }
    let wait_json = wait.parse_json()?;
    let wait_str = wait_json.to_string();
    if !wait_str.contains("worker-1") {
        return Err(format!(
            "swarm wait output missing worker-1 attribution: {wait_json}"
        ));
    }

    // Verify worker actually settled with its turn output recorded in its session.
    let saw_worker_req = mock
        .recorded_requests()
        .iter()
        .any(|r| r.body.contains("WORKER_BRIEF_TASK_404"));
    if !saw_worker_req {
        return Err("worker-1 turn never executed before swarm wait settled".to_owned());
    }

    sb.stop_daemon()?;
    mock.shutdown().await;
    Ok(ContractMetrics {
        turns: 1,
        prompt_tokens: 120,
        output_tokens: 35,
        total_tokens: 155,
        tool_calls: 4,
        ..Default::default()
    })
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
        "could not find session_id in `epsilon run --json` frames: {frames:?}"
    ))
}

#[cfg(test)]
mod tests {
    use epsilon_proto::{
        CoreTool, DaemonEvent, EntryId, EventEnvelope, EventScope, PromptMode, SessionId,
        SessionState, TokenUsage, ToolCall, ToolResult,
    };
    use serde_json::json;

    use super::*;

    fn serialize_event_line(seq: u64, session_id: &SessionId, event: DaemonEvent) -> String {
        let env = EventEnvelope {
            seq,
            scope: EventScope::Session(session_id.clone()),
            event,
        };
        serde_json::to_string(&env).expect("serialize real EventEnvelope")
    }

    fn serialize_rpc_summary_line(
        session_id: &SessionId,
        model_turns: usize,
        tool_calls_executed: usize,
        tool_calls_skipped: usize,
        total_usage: TokenUsage,
    ) -> String {
        // Exact wire shape emitted by `rpc_session.rs` + `tui_web.rs` (`epsilon run --json`).
        let frame = json!({
            "session_id": session_id,
            "accepted": true,
            "mode": PromptMode::FollowUp,
            "was_running": false,
            "summary": {
                "model_turns": model_turns,
                "tool_calls_executed": tool_calls_executed,
                "tool_calls_skipped": tool_calls_skipped,
                "cancelled": false,
                "total_usage": total_usage,
                "final_state": SessionState::Idle,
            }
        });
        serde_json::to_string(&frame).expect("serialize real RPC summary frame")
    }

    fn sample_bash_call(id: &str, command: &str) -> ToolCall {
        ToolCall {
            id: id.to_owned(),
            tool: CoreTool::Bash,
            arguments: json!({"command": command}),
            thought_signature: None,
        }
    }

    fn sample_tool_result(
        call_id: &str,
        is_error: bool,
        skipped: bool,
        exit_code: Option<i32>,
    ) -> ToolResult {
        ToolResult {
            call_id: call_id.to_owned(),
            tool: CoreTool::Bash,
            output: if is_error {
                "command failed".to_owned()
            } else {
                "ok".to_owned()
            },
            is_error,
            skipped,
            exit_code,
            spilled_log_path: None,
            task_id: None,
            image: None,
        }
    }

    /// Case 1: Real serialized `epsilon run --json` failed tool (`tool_started` / `tool_completed`
    /// with `result.is_error = true`), alongside succeeded and skipped tools.
    #[test]
    fn real_schema_failed_tool_counts_call_and_error_accurately() {
        let sid = SessionId::from("sess-failed-tool");
        let u1 = TokenUsage {
            prompt_tokens: 100,
            cached_tokens: 10,
            thought_tokens: 5,
            output_tokens: 30,
            total_tokens: 135,
        };
        let u2 = TokenUsage {
            prompt_tokens: 140,
            cached_tokens: 20,
            thought_tokens: 0,
            output_tokens: 40,
            total_tokens: 180,
        };
        let total = u1.saturating_add(u2);

        let raw_jsonl = [
            serialize_event_line(
                1,
                &sid,
                DaemonEvent::TurnStarted {
                    session_id: sid.clone(),
                    turn_entry_id: None,
                },
            ),
            serialize_event_line(
                2,
                &sid,
                DaemonEvent::TurnCompleted {
                    session_id: sid.clone(),
                    entry_id: EntryId::from("e-1"),
                    usage: Some(u1),
                },
            ),
            serialize_event_line(
                3,
                &sid,
                DaemonEvent::ToolStarted {
                    session_id: sid.clone(),
                    call: sample_bash_call("call-1", "false"),
                },
            ),
            serialize_event_line(
                4,
                &sid,
                DaemonEvent::ToolCompleted {
                    session_id: sid.clone(),
                    result: sample_tool_result("call-1", true, false, Some(1)),
                },
            ),
            serialize_event_line(
                5,
                &sid,
                DaemonEvent::ToolStarted {
                    session_id: sid.clone(),
                    call: sample_bash_call("call-2", "echo ok"),
                },
            ),
            serialize_event_line(
                6,
                &sid,
                DaemonEvent::ToolCompleted {
                    session_id: sid.clone(),
                    result: sample_tool_result("call-2", false, false, Some(0)),
                },
            ),
            // Steered/cancelled skipped tool emits ToolCompleted(skipped=true) with no ToolStarted.
            serialize_event_line(
                7,
                &sid,
                DaemonEvent::ToolCompleted {
                    session_id: sid.clone(),
                    result: sample_tool_result("call-3", false, true, None),
                },
            ),
            serialize_event_line(
                8,
                &sid,
                DaemonEvent::TurnCompleted {
                    session_id: sid.clone(),
                    entry_id: EntryId::from("e-2"),
                    usage: Some(u2),
                },
            ),
            serialize_rpc_summary_line(&sid, 2, 2, 1, total),
        ]
        .join("\n");

        // Sanity-check the serialized wire JSON really matches `tool_started` / `tool_completed`
        // and `result.is_error = true`.
        assert!(raw_jsonl.contains("\"type\":\"tool_started\""));
        assert!(raw_jsonl.contains("\"type\":\"tool_completed\""));
        assert!(raw_jsonl.contains("\"is_error\":true"));
        assert!(raw_jsonl.contains("\"summary\":{"));

        let mut metrics = ContractMetrics::default();
        metrics
            .absorb_run_jsonl_str(&raw_jsonl)
            .expect("real serialized JSONL must parse cleanly");

        assert_eq!(metrics.turns, 2);
        assert_eq!(metrics.prompt_tokens, 240);
        assert_eq!(metrics.output_tokens, 70);
        assert_eq!(metrics.total_tokens, 315);
        assert_eq!(metrics.tool_calls, 2);
        assert_eq!(metrics.tool_errors, 1);
        assert_eq!(
            CaseResult::compute_friction_rate(metrics.tool_calls, metrics.tool_errors),
            0.5
        );
    }

    /// Case 2: Nested `summary.{total_usage, model_turns, tool_calls_executed}` AND streaming
    /// events together produce zero double counting and reconcile authoritative summary totals
    /// (including retries/unpersisted usage, partial summaries, and multi-run accumulation).
    #[test]
    fn nested_summary_and_events_reconcile_without_double_counting() {
        let sid = SessionId::from("sess-reconcile");
        let turn1_usage = TokenUsage {
            prompt_tokens: 100,
            cached_tokens: 0,
            thought_tokens: 0,
            output_tokens: 25,
            total_tokens: 125,
        };
        let turn2_usage = TokenUsage {
            prompt_tokens: 150,
            cached_tokens: 0,
            thought_tokens: 0,
            output_tokens: 35,
            total_tokens: 185,
        };
        // Authoritative summary includes an extra 40 prompt + 10 output tokens from a retried
        // attempt that did not emit a persisted TurnCompleted usage frame.
        let summary_usage = TokenUsage {
            prompt_tokens: 290,
            cached_tokens: 0,
            thought_tokens: 0,
            output_tokens: 70,
            total_tokens: 360,
        };

        let run1_jsonl = [
            serialize_event_line(
                1,
                &sid,
                DaemonEvent::TurnTextDelta {
                    session_id: sid.clone(),
                    delta: "working...".to_owned(),
                },
            ),
            serialize_event_line(
                2,
                &sid,
                DaemonEvent::TurnCompleted {
                    session_id: sid.clone(),
                    entry_id: EntryId::from("e-1"),
                    usage: Some(turn1_usage),
                },
            ),
            serialize_event_line(
                3,
                &sid,
                DaemonEvent::ToolStarted {
                    session_id: sid.clone(),
                    call: sample_bash_call("call-1", "ls"),
                },
            ),
            serialize_event_line(
                4,
                &sid,
                DaemonEvent::ToolCompleted {
                    session_id: sid.clone(),
                    result: sample_tool_result("call-1", false, false, Some(0)),
                },
            ),
            serialize_event_line(
                5,
                &sid,
                DaemonEvent::TurnCompleted {
                    session_id: sid.clone(),
                    entry_id: EntryId::from("e-2"),
                    usage: Some(turn2_usage),
                },
            ),
            serialize_event_line(
                6,
                &sid,
                DaemonEvent::SessionStateChanged {
                    session_id: sid.clone(),
                    state: SessionState::Idle,
                },
            ),
            serialize_rpc_summary_line(&sid, 2, 1, 0, summary_usage),
        ]
        .join("\n");

        let mut metrics = ContractMetrics::default();
        metrics
            .absorb_run_jsonl_str(&run1_jsonl)
            .expect("run 1 must absorb cleanly");

        assert_eq!(metrics.turns, 2, "must not double-count turns");
        assert_eq!(metrics.prompt_tokens, 290, "must use authoritative summary");
        assert_eq!(metrics.output_tokens, 70, "must use authoritative summary");
        assert_eq!(metrics.total_tokens, 360, "must use authoritative summary");
        assert_eq!(metrics.tool_calls, 1, "must not double-count tool calls");
        assert_eq!(metrics.tool_errors, 0);

        // Second run with partial nested summary (omits `tool_calls_executed`): summary provides
        // turns + usage without double-counting, while tool_calls falls back cleanly to events.
        let run2_frames = vec![
            serde_json::from_str::<Value>(&serialize_event_line(
                7,
                &sid,
                DaemonEvent::TurnCompleted {
                    session_id: sid.clone(),
                    entry_id: EntryId::from("e-3"),
                    usage: Some(TokenUsage {
                        prompt_tokens: 50,
                        cached_tokens: 0,
                        thought_tokens: 0,
                        output_tokens: 15,
                        total_tokens: 65,
                    }),
                },
            ))
            .unwrap(),
            serde_json::from_str::<Value>(&serialize_event_line(
                8,
                &sid,
                DaemonEvent::ToolStarted {
                    session_id: sid.clone(),
                    call: sample_bash_call("call-2", "false"),
                },
            ))
            .unwrap(),
            serde_json::from_str::<Value>(&serialize_event_line(
                9,
                &sid,
                DaemonEvent::ToolCompleted {
                    session_id: sid.clone(),
                    result: sample_tool_result("call-2", true, false, Some(1)),
                },
            ))
            .unwrap(),
            json!({
                "session_id": sid,
                "accepted": true,
                "summary": {
                    "model_turns": 1,
                    "total_usage": {
                        "prompt_tokens": 50,
                        "output_tokens": 15,
                        "total_tokens": 65
                    }
                }
            }),
        ];

        metrics
            .absorb_run_jsonl(&run2_frames)
            .expect("partial nested summary run must absorb cleanly");

        assert_eq!(metrics.turns, 3);
        assert_eq!(metrics.prompt_tokens, 340);
        assert_eq!(metrics.output_tokens, 85);
        assert_eq!(metrics.total_tokens, 425);
        assert_eq!(metrics.tool_calls, 2);
        assert_eq!(metrics.tool_errors, 1);
    }

    /// Case 3: Missing summary fallback — events-only JSONL without final summary frame still
    /// records accurate turns, tokens, tool calls (excluding skipped), and tool errors.
    #[test]
    fn missing_summary_falls_back_to_event_stream_accurately() {
        let sid = SessionId::from("sess-no-summary");
        let u1 = TokenUsage {
            prompt_tokens: 80,
            cached_tokens: 0,
            thought_tokens: 0,
            output_tokens: 20,
            total_tokens: 100,
        };
        let u2 = TokenUsage {
            prompt_tokens: 120,
            cached_tokens: 0,
            thought_tokens: 0,
            output_tokens: 30,
            total_tokens: 150,
        };

        let events_only_jsonl = [
            serialize_event_line(
                1,
                &sid,
                DaemonEvent::TurnCompleted {
                    session_id: sid.clone(),
                    entry_id: EntryId::from("e-1"),
                    usage: Some(u1),
                },
            ),
            serialize_event_line(
                2,
                &sid,
                DaemonEvent::ToolStarted {
                    session_id: sid.clone(),
                    call: sample_bash_call("call-1", "false"),
                },
            ),
            serialize_event_line(
                3,
                &sid,
                DaemonEvent::ToolCompleted {
                    session_id: sid.clone(),
                    result: sample_tool_result("call-1", true, false, Some(1)),
                },
            ),
            // Skipped tool must not inflate tool_calls or tool_errors.
            serialize_event_line(
                4,
                &sid,
                DaemonEvent::ToolCompleted {
                    session_id: sid.clone(),
                    result: sample_tool_result("call-skip", false, true, None),
                },
            ),
            // TurnCompleted with usage = None (valid Option::None) still counts a turn.
            serialize_event_line(
                5,
                &sid,
                DaemonEvent::TurnCompleted {
                    session_id: sid.clone(),
                    entry_id: EntryId::from("e-2"),
                    usage: None,
                },
            ),
            serialize_event_line(
                6,
                &sid,
                DaemonEvent::TurnCompleted {
                    session_id: sid.clone(),
                    entry_id: EntryId::from("e-3"),
                    usage: Some(u2),
                },
            ),
        ]
        .join("\n");

        let mut metrics = ContractMetrics::default();
        metrics
            .absorb_run_jsonl_str(&events_only_jsonl)
            .expect("events-only JSONL must succeed");

        assert_eq!(metrics.turns, 3);
        assert_eq!(metrics.prompt_tokens, 200);
        assert_eq!(metrics.output_tokens, 50);
        assert_eq!(metrics.total_tokens, 250);
        assert_eq!(metrics.tool_calls, 1);
        assert_eq!(metrics.tool_errors, 1);

        // Truncated stream with ToolCompleted(is_error=true, skipped=false) and no ToolStarted
        // still records 1 tool_call and 1 tool_error (so friction rate is truthful).
        let completed_only = vec![
            serde_json::from_str::<Value>(&serialize_event_line(
                7,
                &sid,
                DaemonEvent::ToolCompleted {
                    session_id: sid.clone(),
                    result: sample_tool_result("call-orphan", true, false, Some(2)),
                },
            ))
            .unwrap(),
        ];
        let mut orphan_metrics = ContractMetrics::default();
        orphan_metrics
            .absorb_run_jsonl(&completed_only)
            .expect("completed-only event must succeed");
        assert_eq!(orphan_metrics.tool_calls, 1);
        assert_eq!(orphan_metrics.tool_errors, 1);
    }

    /// Case 4: Preserve documented legacy inputs — top-level totals + legacy
    /// `tool_call_started` / `tool_call_completed` + `event.is_error` + PascalCase variants.
    #[test]
    fn legacy_top_level_totals_and_legacy_tool_events_preserved() {
        let legacy_frames = vec![
            json!({
                "event": {
                    "type": "TurnCompleted",
                    "usage": { "prompt_tokens": 40, "output_tokens": 10 }
                }
            }),
            json!({
                "event": { "type": "tool_call_started" }
            }),
            json!({
                "event": { "type": "tool_call_completed", "is_error": true }
            }),
            json!({
                "event": { "type": "ToolCallStarted" }
            }),
            json!({
                "event": { "type": "ToolCallCompleted", "is_error": false }
            }),
            json!({
                "total_usage": {
                    "prompt_tokens": 120,
                    "output_tokens": 30,
                    "total_tokens": 150
                },
                "model_turns": 2,
                "tool_calls_executed": 2
            }),
        ];

        let mut metrics = ContractMetrics::default();
        metrics
            .absorb_run_jsonl(&legacy_frames)
            .expect("legacy frames must succeed");

        assert_eq!(metrics.turns, 2);
        assert_eq!(metrics.prompt_tokens, 120);
        assert_eq!(metrics.output_tokens, 30);
        assert_eq!(metrics.total_tokens, 150);
        assert_eq!(metrics.tool_calls, 2);
        assert_eq!(metrics.tool_errors, 1);

        // Legacy usage-only top-level frame without `total_tokens` or `model_turns` infers
        // `total_tokens = prompt + output` and `turns = 1`.
        let mut usage_only = ContractMetrics::default();
        usage_only
            .absorb_run_jsonl(&[json!({
                "usage": { "prompt_tokens": 75, "output_tokens": 25 }
            })])
            .expect("legacy usage-only frame must succeed");
        assert_eq!(usage_only.turns, 1);
        assert_eq!(usage_only.prompt_tokens, 75);
        assert_eq!(usage_only.output_tokens, 25);
        assert_eq!(usage_only.total_tokens, 100);
        assert_eq!(usage_only.tool_calls, 0);
        assert_eq!(usage_only.tool_errors, 0);
    }

    /// Case 5a: Malformed JSONL lines, wrong field types, and negative numbers fail truthfully
    /// with ZERO silent corruption (pre-existing metrics remain untouched).
    #[test]
    fn malformed_jsonl_wrong_types_and_negative_numbers_fail_closed_atomically() {
        let baseline = ContractMetrics {
            turns: 3,
            prompt_tokens: 100,
            output_tokens: 25,
            total_tokens: 125,
            tool_calls: 2,
            tool_errors: 1,
        };

        // 1. Malformed raw JSONL lines (truncated JSON, garbage text, non-object JSON line).
        for bad_jsonl in [
            "{\"event\":{\"type\":\"tool_started\"}}\n{not valid json",
            "plain text line",
            "42\n",
            "[\"array_frame\"]\n",
            "null\n",
        ] {
            let mut m = baseline.clone();
            let err = m
                .absorb_run_jsonl_str(bad_jsonl)
                .expect_err("malformed JSONL must fail truthfully");
            assert!(!err.is_empty());
            assert_eq!(m, baseline, "failed parse must never corrupt metrics");
        }

        // 2. Wrong field types and negative numbers (even after a valid first frame).
        let valid_prefix = json!({
            "event": {
                "type": "tool_started",
                "session_id": "sess-1"
            }
        });
        let bad_frames = [
            // Non-object frame
            json!(123),
            // Wrong `summary` type
            json!({ "summary": "not-an-object" }),
            json!({ "summary": null }),
            // Wrong `total_usage` / `usage` type
            json!({ "summary": { "total_usage": "bad" } }),
            json!({ "summary": { "total_usage": null } }),
            json!({ "total_usage": [1, 2, 3] }),
            // Wrong numeric field types (string, float, bool, null)
            json!({ "summary": { "model_turns": "2" } }),
            json!({ "summary": { "model_turns": 1.5 } }),
            json!({ "summary": { "tool_calls_executed": true } }),
            json!({ "summary": { "total_usage": { "prompt_tokens": "100" } } }),
            json!({ "summary": { "total_usage": { "output_tokens": null } } }),
            // Negative numbers
            json!({ "summary": { "model_turns": -1 } }),
            json!({ "summary": { "tool_calls_executed": -2 } }),
            json!({ "summary": { "total_usage": { "prompt_tokens": -10, "output_tokens": 5 } } }),
            json!({ "event": { "type": "turn_completed", "usage": { "output_tokens": -5 } } }),
            json!({ "total_usage": { "total_tokens": -1 } }),
            // Wrong event / result / boolean types
            json!({ "event": "bad" }),
            json!({ "event": { "type": 123 } }),
            json!({ "event": { "type": "turn_completed", "usage": "bad" } }),
            json!({ "event": { "type": "tool_completed", "result": "bad" } }),
            json!({ "event": { "type": "tool_completed", "result": null } }),
            json!({ "event": { "type": "tool_completed", "result": { "is_error": "true" } } }),
            json!({ "event": { "type": "tool_completed", "result": { "skipped": 1 } } }),
            json!({ "event": { "type": "tool_call_completed", "is_error": 1 } }),
        ];

        for bad_frame in bad_frames {
            let mut m = baseline.clone();
            let err = m
                .absorb_run_jsonl(&[valid_prefix.clone(), bad_frame.clone()])
                .expect_err(&format!("expected error for malformed frame: {bad_frame}"));
            assert!(!err.is_empty());
            assert_eq!(
                m, baseline,
                "failed batch must roll back atomically for frame: {bad_frame}"
            );
        }
    }

    /// Case 5b: `u64` / `usize` overflow — JSON integers beyond `u64::MAX` fail truthfully,
    /// while valid `u64::MAX` / `usize::MAX` sums saturate cleanly with ZERO panic or wraparound.
    #[test]
    fn u64_and_usize_overflow_fail_or_saturate_without_wraparound() {
        // 1. JSON integer strictly exceeding u64::MAX (2^64 = 18446744073709551616) fails truthfully.
        let baseline = ContractMetrics {
            turns: 1,
            prompt_tokens: 10,
            output_tokens: 5,
            total_tokens: 15,
            tool_calls: 1,
            tool_errors: 0,
        };
        for overflow_jsonl in [
            r#"{"summary":{"model_turns":18446744073709551616}}"#,
            r#"{"summary":{"tool_calls_executed":18446744073709551616}}"#,
            r#"{"summary":{"total_usage":{"prompt_tokens":18446744073709551616}}}"#,
            r#"{"event":{"type":"turn_completed","usage":{"total_tokens":99999999999999999999999999999}}}"#,
        ] {
            let mut m = baseline.clone();
            assert!(
                m.absorb_run_jsonl_str(overflow_jsonl).is_err(),
                "out-of-range u64 integer must fail truthfully: {overflow_jsonl}"
            );
            assert_eq!(m, baseline, "overflow rejection must not mutate metrics");
        }

        // 2. Omitted `total_tokens` with `prompt_tokens = u64::MAX, output_tokens = 42` saturates
        //    instead of panicking/wrapping `p + o`.
        let mut sat = ContractMetrics::default();
        sat.absorb_run_jsonl(&[json!({
            "summary": {
                "model_turns": usize::MAX,
                "tool_calls_executed": usize::MAX,
                "total_usage": {
                    "prompt_tokens": u64::MAX,
                    "output_tokens": 42
                }
            }
        })])
        .expect("u64::MAX / usize::MAX inputs must saturate cleanly");
        assert_eq!(sat.prompt_tokens, u64::MAX);
        assert_eq!(sat.output_tokens, 42);
        assert_eq!(sat.total_tokens, u64::MAX);
        assert_eq!(sat.turns, usize::MAX as u64);
        assert_eq!(sat.tool_calls, usize::MAX as u64);

        // 3. Explicit `total_tokens` alongside `prompt_tokens = u64::MAX, output_tokens = 42`
        //    must not eagerly evaluate `p + o` and panic.
        let mut eager_check = ContractMetrics::default();
        eager_check
            .absorb_run_jsonl(&[json!({
                "event": {
                    "type": "turn_completed",
                    "usage": {
                        "prompt_tokens": u64::MAX,
                        "output_tokens": 42,
                        "total_tokens": u64::MAX
                    }
                }
            })])
            .expect("explicit total_tokens must not trigger eager p + o overflow");
        assert_eq!(eager_check.total_tokens, u64::MAX);

        // 4. Subsequent absorption saturates all counters (including tool_errors at u64::MAX)
        //    with zero panic and zero wraparound.
        sat.tool_errors = u64::MAX;
        sat.absorb_run_jsonl(&[
            json!({
                "event": {
                    "type": "tool_completed",
                    "result": { "is_error": true, "skipped": false }
                }
            }),
            json!({
                "summary": {
                    "model_turns": 100,
                    "tool_calls_executed": 100,
                    "total_usage": {
                        "prompt_tokens": 100,
                        "output_tokens": u64::MAX,
                        "total_tokens": 100
                    }
                }
            }),
        ])
        .expect("saturating accumulation must never panic or wrap");
        assert_eq!(sat.prompt_tokens, u64::MAX);
        assert_eq!(sat.output_tokens, u64::MAX);
        assert_eq!(sat.total_tokens, u64::MAX);
        assert_eq!(sat.turns, (usize::MAX as u64).saturating_add(100));
        assert_eq!(sat.tool_calls, (usize::MAX as u64).saturating_add(100));
        assert_eq!(sat.tool_errors, u64::MAX);
    }

    /// Pre-gate adversarial regressions (`#140`): all 4 adversarial summary corruptions on a
    /// realistic two-turn `(140, 7, 147)` `epsilon run --json` trace fail closed without mutating
    /// pre-existing `ContractMetrics`.
    #[test]
    fn adversarial_corrupted_or_duplicate_summaries_fail_closed_atomically() {
        let sid = SessionId::from("sess-adv");
        let u1 = TokenUsage {
            prompt_tokens: 60,
            cached_tokens: 0,
            thought_tokens: 0,
            output_tokens: 3,
            total_tokens: 63,
        };
        let u2 = TokenUsage {
            prompt_tokens: 80,
            cached_tokens: 0,
            thought_tokens: 0,
            output_tokens: 4,
            total_tokens: 84,
        };
        let total = u1.saturating_add(u2); // (140, 7, 147)

        let build_base_events = |tool_is_error: bool, exit_code: i32| -> Vec<Value> {
            [
                serialize_event_line(
                    1,
                    &sid,
                    DaemonEvent::TurnStarted {
                        session_id: sid.clone(),
                        turn_entry_id: None,
                    },
                ),
                serialize_event_line(
                    2,
                    &sid,
                    DaemonEvent::TurnCompleted {
                        session_id: sid.clone(),
                        entry_id: EntryId::from("e-1"),
                        usage: Some(u1),
                    },
                ),
                serialize_event_line(
                    3,
                    &sid,
                    DaemonEvent::ToolStarted {
                        session_id: sid.clone(),
                        call: sample_bash_call("call-1", "exit 42"),
                    },
                ),
                serialize_event_line(
                    4,
                    &sid,
                    DaemonEvent::ToolCompleted {
                        session_id: sid.clone(),
                        result: sample_tool_result("call-1", tool_is_error, false, Some(exit_code)),
                    },
                ),
                serialize_event_line(
                    5,
                    &sid,
                    DaemonEvent::TurnCompleted {
                        session_id: sid.clone(),
                        entry_id: EntryId::from("e-2"),
                        usage: Some(u2),
                    },
                ),
                serialize_event_line(
                    6,
                    &sid,
                    DaemonEvent::SessionStateChanged {
                        session_id: sid.clone(),
                        state: SessionState::Idle,
                    },
                ),
            ]
            .into_iter()
            .map(|l| serde_json::from_str::<Value>(&l).unwrap())
            .collect()
        };

        let valid_summary: Value =
            serde_json::from_str(&serialize_rpc_summary_line(&sid, 2, 1, 0, total)).unwrap();

        let baseline = ContractMetrics {
            turns: 5,
            prompt_tokens: 500,
            output_tokens: 50,
            total_tokens: 550,
            tool_calls: 3,
            tool_errors: 1,
        };

        // 1. Replacing `summary.total_usage` with `{}` must fail closed (never wipe streamed usage).
        let mut case1_frames = build_base_events(false, 0);
        let mut s1 = valid_summary.clone();
        s1["summary"]["total_usage"] = json!({});
        case1_frames.push(s1);
        let mut m1 = baseline.clone();
        assert!(
            m1.absorb_run_jsonl(&case1_frames).is_err(),
            "empty summary.total_usage must be rejected"
        );
        assert_eq!(m1, baseline);

        // 2a. Replacing `summary.total_usage` with `{"output_tokens": 14}` must fail closed.
        let mut case2a_frames = build_base_events(false, 0);
        let mut s2a = valid_summary.clone();
        s2a["summary"]["total_usage"] = json!({ "output_tokens": 14 });
        case2a_frames.push(s2a);
        let mut m2a = baseline.clone();
        assert!(
            m2a.absorb_run_jsonl(&case2a_frames).is_err(),
            "partial summary.total_usage missing prompt_tokens must be rejected"
        );
        assert_eq!(m2a, baseline);

        // 2b. Syntactically complete summary.total_usage smaller than streamed usage must fail closed.
        let mut case2b_frames = build_base_events(false, 0);
        let mut s2b = valid_summary.clone();
        s2b["summary"]["total_usage"] =
            json!({ "prompt_tokens": 0, "output_tokens": 14, "total_tokens": 14 });
        case2b_frames.push(s2b);
        let mut m2b = baseline.clone();
        assert!(
            m2b.absorb_run_jsonl(&case2b_frames).is_err(),
            "contradictory summary.total_usage < streamed usage must be rejected"
        );
        assert_eq!(m2b, baseline);

        // 3. Duplicating the final nested `summary` frame must fail closed (never double-count).
        let mut case3_frames = build_base_events(false, 0);
        case3_frames.push(valid_summary.clone());
        case3_frames.push(valid_summary.clone());
        let mut m3 = baseline.clone();
        assert!(
            m3.absorb_run_jsonl(&case3_frames).is_err(),
            "duplicate nested summary frame must be rejected"
        );
        assert_eq!(m3, baseline);

        // 4. Setting `summary.tool_calls_executed = 0` on the failed-tool arm (exit 42) must fail
        //    closed instead of recording contradictory `0 tools / 1 error`.
        let mut case4_frames = build_base_events(true, 42);
        let mut s4 = valid_summary.clone();
        s4["summary"]["tool_calls_executed"] = json!(0);
        case4_frames.push(s4);
        let mut m4 = baseline.clone();
        assert!(
            m4.absorb_run_jsonl(&case4_frames).is_err(),
            "contradictory summary.tool_calls_executed = 0 with observed tool error must be rejected"
        );
        assert_eq!(m4, baseline);

        // Defense-in-depth: `summary.model_turns` smaller than streamed `turn_completed` count.
        let mut case5_frames = build_base_events(false, 0);
        let mut s5 = valid_summary;
        s5["summary"]["model_turns"] = json!(1);
        case5_frames.push(s5);
        let mut m5 = baseline.clone();
        assert!(
            m5.absorb_run_jsonl(&case5_frames).is_err(),
            "contradictory summary.model_turns < streamed turns must be rejected"
        );
        assert_eq!(m5, baseline);
    }

    /// Verify supported legacy multi-run/partial forms and real cancellation/steer/retry semantics
    /// continue to pass without false rejections.
    #[test]
    fn preserves_legacy_multi_run_partial_and_cancel_steer_retry_semantics() {
        let sid = SessionId::from("sess-preserve");

        // 1. Legacy multi-run top-level summary frames in a single slice + split partial frames.
        let mut legacy_multi = ContractMetrics::default();
        legacy_multi
            .absorb_run_jsonl(&[
                json!({
                    "total_usage": { "prompt_tokens": 100, "output_tokens": 20, "total_tokens": 120 },
                    "model_turns": 1,
                    "tool_calls_executed": 1
                }),
                json!({
                    "usage": { "prompt_tokens": 80, "output_tokens": 15 },
                    "model_turns": 2,
                    "tool_calls_executed": 0
                }),
            ])
            .expect("legacy multi-run top-level frames must remain supported");
        assert_eq!(legacy_multi.turns, 3);
        assert_eq!(legacy_multi.prompt_tokens, 180);
        assert_eq!(legacy_multi.output_tokens, 35);
        assert_eq!(legacy_multi.total_tokens, 215);
        assert_eq!(legacy_multi.tool_calls, 1);

        // Legacy split/partial top-level frames (usage on frame 1, turns on frame 2).
        let mut legacy_split = ContractMetrics::default();
        legacy_split
            .absorb_run_jsonl(&[
                json!({ "total_usage": { "prompt_tokens": 40, "output_tokens": 10 } }),
                json!({ "model_turns": 2, "tool_calls_executed": 1 }),
            ])
            .expect("legacy partial split frames must remain supported");
        assert_eq!(legacy_split.turns, 2);
        assert_eq!(legacy_split.total_tokens, 50);
        assert_eq!(legacy_split.tool_calls, 1);

        // 2. Cancelled-before-turn run: all-zero summary and zero events.
        let cancelled_frame = json!({
            "session_id": sid,
            "accepted": true,
            "mode": PromptMode::FollowUp,
            "was_running": false,
            "summary": {
                "model_turns": 0,
                "tool_calls_executed": 0,
                "tool_calls_skipped": 0,
                "cancelled": true,
                "total_usage": TokenUsage::default(),
                "final_state": SessionState::Idle,
            }
        });
        let mut cancelled_metrics = ContractMetrics::default();
        cancelled_metrics
            .absorb_run_jsonl(&[cancelled_frame])
            .expect("cancelled all-zero run must remain supported");
        assert_eq!(cancelled_metrics, ContractMetrics::default());

        // 3. Mid-turn steer + skipped tool: caller renders only Turn 1 + Tool 1 + skipped Tool 2,
        //    while authoritative summary includes Turn 2 after steer (strictly >= streamed events).
        let u1 = TokenUsage {
            prompt_tokens: 100,
            cached_tokens: 0,
            thought_tokens: 0,
            output_tokens: 30,
            total_tokens: 130,
        };
        let full_summary_usage = TokenUsage {
            prompt_tokens: 240,
            cached_tokens: 0,
            thought_tokens: 0,
            output_tokens: 70,
            total_tokens: 310,
        };
        let steer_jsonl = [
            serialize_event_line(
                1,
                &sid,
                DaemonEvent::TurnCompleted {
                    session_id: sid.clone(),
                    entry_id: EntryId::from("e-1"),
                    usage: Some(u1),
                },
            ),
            serialize_event_line(
                2,
                &sid,
                DaemonEvent::ToolStarted {
                    session_id: sid.clone(),
                    call: sample_bash_call("call-1", "sleep 0.1"),
                },
            ),
            serialize_event_line(
                3,
                &sid,
                DaemonEvent::ToolCompleted {
                    session_id: sid.clone(),
                    result: sample_tool_result("call-1", false, false, Some(0)),
                },
            ),
            serialize_event_line(
                4,
                &sid,
                DaemonEvent::ToolCompleted {
                    session_id: sid.clone(),
                    result: sample_tool_result("call-2-skipped", false, true, None),
                },
            ),
            serialize_rpc_summary_line(&sid, 2, 1, 1, full_summary_usage),
        ]
        .join("\n");
        let mut steer_metrics = ContractMetrics::default();
        steer_metrics
            .absorb_run_jsonl_str(&steer_jsonl)
            .expect("mid-turn steer with skipped tool and larger summary must remain supported");
        assert_eq!(steer_metrics.turns, 2);
        assert_eq!(steer_metrics.prompt_tokens, 240);
        assert_eq!(steer_metrics.output_tokens, 70);
        assert_eq!(steer_metrics.total_tokens, 310);
        assert_eq!(steer_metrics.tool_calls, 1);
        assert_eq!(steer_metrics.tool_errors, 0);
    }
}
