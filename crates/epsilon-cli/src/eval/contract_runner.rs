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

#[derive(Debug, Default)]
struct ContractMetrics {
    turns: u64,
    prompt_tokens: u64,
    output_tokens: u64,
    total_tokens: u64,
    tool_calls: u64,
    tool_errors: u64,
}

impl ContractMetrics {
    fn absorb_run_jsonl(&mut self, frames: &[Value]) {
        let mut saw_summary_usage = false;
        let mut saw_summary_turns = false;
        let mut saw_summary_tools = false;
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
                    "tool_call_started" | "ToolCallStarted" => ev_tools += 1,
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
        }
        if !saw_summary_turns {
            self.turns = self.turns.saturating_add(ev_turns);
        }
        if !saw_summary_tools {
            self.tool_calls = self.tool_calls.saturating_add(ev_tools);
        }
        if self.turns == 0 && self.total_tokens > 0 {
            self.turns = 1;
        }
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

    let duration_ms = start.elapsed().as_millis() as u64;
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
        "swarm",
        "--json",
        "create",
        "Dirty Guard Swarm",
        "--id",
        "sw-dirty-guard",
        "--repo",
        sb.workspace_dir.to_str().unwrap(),
    ])?;
    if !sw.success() {
        return Err(format!("swarm create failed: {}", sw.stderr));
    }

    let add = sb.run_cli(&[
        "swarm",
        "--json",
        "add",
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

    // `swarm kill` WITHOUT `--force` or `--salvage` MUST fail closed and preserve the file!
    let soft_kill = sb.run_cli(&["swarm", "kill", "worker-a", "--swarm", "sw-dirty-guard"])?;
    if soft_kill.success() {
        return Err("swarm kill succeeded on dirty worktree without --force/--salvage".to_owned());
    }
    if !dirty_file.is_file() {
        return Err("dirty worktree file was destroyed despite failed kill!".to_owned());
    }

    // Explicit `--force` cleans up cleanly.
    let force_kill = sb.run_cli(&[
        "swarm",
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
            "swarm",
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
    let frames = run1.parse_jsonl();
    let mut metrics = ContractMetrics::default();
    metrics.absorb_run_jsonl(&frames);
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
    let session_id = extract_session_id(&init.parse_jsonl())?;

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
    let open_res = sb.run_cli(&["session", "--json", "open", &session_id])?;
    if !open_res.success() {
        return Err(format!(
            "session open failed after steer: {}",
            open_res.stderr
        ));
    }

    let mut metrics = ContractMetrics::default();
    let first_stdout = String::from_utf8_lossy(&first_out.stdout);
    let frames: Vec<Value> = first_stdout
        .lines()
        .filter_map(|l| serde_json::from_str(l.trim()).ok())
        .collect();
    metrics.absorb_run_jsonl(&frames);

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
    let frames: Vec<Value> = stdout
        .lines()
        .filter_map(|l| serde_json::from_str(l.trim()).ok())
        .collect();
    metrics.absorb_run_jsonl(&frames);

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
    metrics.absorb_run_jsonl(&res_a.parse_jsonl());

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
    let sid1 = extract_session_id(&r1.parse_jsonl())?;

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
    let sid2 = extract_session_id(&r3.parse_jsonl())?;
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

    // Verify `session list --json` contains unique session IDs.
    let list = sb.run_cli(&["session", "--json", "list"])?;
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
    metrics.absorb_run_jsonl(&r1.parse_jsonl());
    metrics.absorb_run_jsonl(&r2.parse_jsonl());
    metrics.absorb_run_jsonl(&r3.parse_jsonl());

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
    let sid = extract_session_id(&seed.parse_jsonl())?;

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
        "swarm",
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

    // Spawn worker with brief and await via `swarm wait --json`.
    let spawn = sb.run_cli(&[
        "swarm",
        "--json",
        "add",
        "worker-1",
        "--swarm",
        "sw-prov",
        "--workspace",
        "inherit",
        "--brief",
        "WORKER_BRIEF_TASK_404",
    ])?;
    if !spawn.success() {
        return Err(format!("swarm add worker-1 failed: {}", spawn.stderr));
    }

    let wait = sb.run_cli(&[
        "swarm",
        "--json",
        "wait",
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
