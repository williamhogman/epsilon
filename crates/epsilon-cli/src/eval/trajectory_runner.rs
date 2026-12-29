//! Layer 2 — Trajectory, Compaction, Steering & Swarm Efficiency Eval Runner.
//!
//! Runs identical isolated workspace, daemon, telemetry extraction, and strictly
//! mechanical `grade.sh` verification in both `--mock` (loopback scripted server,
//! 0 API cost) and `--live --model <m> --max-tokens <cap>` (opt-in live LLM) modes.

use std::collections::BTreeMap;
use std::convert::Infallible;
use std::fs;
use std::net::SocketAddr;
use std::path::Path;
use std::process::{Command, Stdio};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use bytes::Bytes;
use epsilon_proto::{ProjectKind, ProjectRecord, TokenBudget};
use http::header::{CONTENT_TYPE, RETRY_AFTER};
use http::{HeaderValue, Method, Request, Response, StatusCode};
use http_body_util::{BodyExt, Full};
use hyper::body::Incoming;
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper_util::rt::TokioIo;
use serde_json::{Value, json};
use tokio::net::TcpListener;
use tokio::sync::oneshot;

use super::mock_server::LoopbackMockServer;
use super::sandbox::{CmdResult, EvalSandbox, ProviderEnv};
use super::schema::{
    CaseAccounting, CaseReport, CaseResult, CaseStatus, DiffHygiene, EvalSuite, LoadedCase,
    MockReplySpec, RoleAccounting, RunMode, TrajectorySpec, UsageStatus, UsdCapStatus,
    estimate_cost_usd, evaluate_usd_cap, round4,
};

#[derive(Debug, Clone)]
pub struct TrajectoryRunOptions {
    pub mode: RunMode,
    pub live_model: Option<String>,
    pub max_tokens_cap: Option<u64>,
    pub usd_cap: Option<f64>,
    pub keep_temp: bool,
}

#[derive(Debug, Default, Clone)]
struct RoleAccumulator {
    turns: u64,
    observed_turns_with_usage: u64,
    missing_usage_count: u64,
    /// Set when any single-page `session.open` response for this role was truncated,
    /// paginated (`has_more` / `truncated_by_bytes` / cursor / count mismatch), missing
    /// `entries`, or carried malformed pagination metadata.
    incomplete_session_open: bool,
    observed_prompt_tokens: u64,
    observed_output_tokens: u64,
    observed_tokens: u64,
    observed_cached_input_tokens: Option<u64>,
    observed_cache_write_tokens: Option<u64>,
    observed_reasoning_tokens: Option<u64>,
    retry_count: u64,
    tool_calls: u64,
    tool_errors: u64,
}

impl RoleAccumulator {
    fn is_usage_complete(&self) -> bool {
        self.missing_usage_count == 0 && !self.incomplete_session_open
    }

    /// Record a usage JSON object without zero-filling missing core counters.
    /// If either `prompt_tokens`/`input_tokens` or `output_tokens` is missing, any present
    /// counters are preserved in `observed_*` AND `missing_usage_count` is incremented so
    /// `usage_complete` stays `false` ("unknown stays unknown").
    fn record_usage_obj(&mut self, usage: &Value) {
        let p_opt = usage
            .get("prompt_tokens")
            .or_else(|| usage.get("input_tokens"))
            .and_then(Value::as_u64);
        let o_opt = usage.get("output_tokens").and_then(Value::as_u64);
        let t_opt = usage.get("total_tokens").and_then(Value::as_u64);

        let p = p_opt.unwrap_or(0);
        let o = o_opt.unwrap_or(0);
        let t = t_opt
            .unwrap_or(p.saturating_add(o))
            .max(p.saturating_add(o));

        self.observed_prompt_tokens = self.observed_prompt_tokens.saturating_add(p);
        self.observed_output_tokens = self.observed_output_tokens.saturating_add(o);
        self.observed_tokens = self.observed_tokens.saturating_add(t);

        if p_opt.is_some() && o_opt.is_some() {
            self.observed_turns_with_usage = self.observed_turns_with_usage.saturating_add(1);
        } else {
            self.missing_usage_count = self.missing_usage_count.saturating_add(1);
        }

        if let Some(cached) = usage
            .get("cached_tokens")
            .or_else(|| usage.get("cached_input_tokens"))
            .or_else(|| {
                usage
                    .get("input_tokens_details")
                    .and_then(|d| d.get("cached_tokens"))
            })
            .and_then(Value::as_u64)
        {
            self.observed_cached_input_tokens = Some(
                self.observed_cached_input_tokens
                    .unwrap_or(0)
                    .saturating_add(cached),
            );
        }

        if let Some(cw) = usage
            .get("cache_write_tokens")
            .or_else(|| usage.get("cache_creation_input_tokens"))
            .and_then(Value::as_u64)
        {
            self.observed_cache_write_tokens = Some(
                self.observed_cache_write_tokens
                    .unwrap_or(0)
                    .saturating_add(cw),
            );
        }

        if let Some(reasoning) = usage
            .get("thought_tokens")
            .or_else(|| usage.get("reasoning_tokens"))
            .or_else(|| {
                usage
                    .get("output_tokens_details")
                    .and_then(|d| d.get("reasoning_tokens"))
            })
            .and_then(Value::as_u64)
        {
            self.observed_reasoning_tokens = Some(
                self.observed_reasoning_tokens
                    .unwrap_or(0)
                    .saturating_add(reasoning),
            );
        }
    }

    fn record_unpersisted_usage_obj(&mut self, usage: &Value) {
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
            .unwrap_or(p.saturating_add(o))
            .max(p.saturating_add(o));
        if t == 0 && p == 0 && o == 0 {
            return;
        }
        self.observed_prompt_tokens = self.observed_prompt_tokens.saturating_add(p);
        self.observed_output_tokens = self.observed_output_tokens.saturating_add(o);
        self.observed_tokens = self.observed_tokens.saturating_add(t);
        if let Some(cached) = usage.get("cached_tokens").and_then(Value::as_u64) {
            self.observed_cached_input_tokens = Some(
                self.observed_cached_input_tokens
                    .unwrap_or(0)
                    .saturating_add(cached),
            );
        }
        if let Some(reasoning) = usage.get("thought_tokens").and_then(Value::as_u64) {
            self.observed_reasoning_tokens = Some(
                self.observed_reasoning_tokens
                    .unwrap_or(0)
                    .saturating_add(reasoning),
            );
        }
        if self.retry_count == 0 {
            self.retry_count = 1;
        }
    }

    fn finalize(&self, role: &str, model: Option<&str>) -> RoleAccounting {
        let usage_complete = self.is_usage_complete();
        let usage_status = if usage_complete {
            UsageStatus::Complete
        } else if self.observed_turns_with_usage > 0 {
            UsageStatus::Partial
        } else {
            UsageStatus::Unknown
        };
        let actual_tokens = usage_complete.then_some(self.observed_tokens);
        let cached_input_tokens = if usage_complete {
            self.observed_cached_input_tokens
        } else {
            None
        };
        let cache_write_tokens = if usage_complete {
            self.observed_cache_write_tokens
        } else {
            None
        };
        let reasoning_tokens = if usage_complete {
            self.observed_reasoning_tokens
        } else {
            None
        };
        let cache_hit_ratio = if usage_complete && self.observed_prompt_tokens > 0 {
            cached_input_tokens.map(|c| {
                round4(((c as f64) / (self.observed_prompt_tokens as f64)).clamp(0.0, 1.0))
            })
        } else {
            None
        };
        let estimated_usd = estimate_cost_usd(
            model,
            self.observed_prompt_tokens,
            cached_input_tokens,
            cache_write_tokens,
            self.observed_output_tokens,
            usage_complete,
        );
        RoleAccounting {
            role: role.to_owned(),
            turns: self.turns,
            observed_prompt_tokens: self.observed_prompt_tokens,
            observed_output_tokens: self.observed_output_tokens,
            observed_tokens: self.observed_tokens,
            actual_tokens,
            cached_input_tokens,
            observed_cached_input_tokens: self.observed_cached_input_tokens,
            cache_write_tokens,
            observed_cache_write_tokens: self.observed_cache_write_tokens,
            reasoning_tokens,
            observed_reasoning_tokens: self.observed_reasoning_tokens,
            cache_hit_ratio,
            retry_count: self.retry_count,
            missing_usage_count: self.missing_usage_count,
            usage_complete,
            usage_status,
            estimated_usd,
            tool_calls: self.tool_calls,
            tool_errors: self.tool_errors,
        }
    }
}

#[derive(Debug, Default)]
struct ExtractedTelemetry {
    roles: BTreeMap<String, RoleAccumulator>,
    tool_commands: Vec<String>,
    session_ids: Vec<String>,
    session_roles: Vec<(String, String)>,
    over_budget_rejected: bool,
    board_entries: Vec<Value>,
    board_causal_replies: Vec<Value>,
    diff_hygiene: Option<DiffHygiene>,
    model_name: Option<String>,
    effective_token_cap: Option<u64>,
    effective_usd_cap: Option<f64>,
    container_cpu_secs: Option<f64>,
}

impl ExtractedTelemetry {
    fn role_mut(&mut self, role: &str) -> &mut RoleAccumulator {
        self.roles.entry(role.to_owned()).or_default()
    }

    fn mark_missing_usage(&mut self, role: &str) {
        let acc = self.role_mut(role);
        acc.missing_usage_count = acc.missing_usage_count.saturating_add(1);
    }

    fn reconcile_probe_usage(&mut self, budget: &TokenBudget, role: &str) {
        let prompt = self.total_prompt_tokens();
        let output = self.total_output_tokens();
        let total = self.total_observed_tokens();
        if budget.spent_prompt_tokens == prompt
            && budget.spent_output_tokens == output
            && budget.spent_total_tokens == total
        {
            return;
        }
        // The Project proves at least this much was spent, even when a session
        // page is unavailable. Never assign a gap to a particular Swarm member.
        if budget.spent_total_tokens > total
            || budget.spent_prompt_tokens > prompt
            || budget.spent_output_tokens > output
        {
            let gap = self.role_mut("unknown");
            gap.observed_tokens += budget.spent_total_tokens.saturating_sub(total);
            gap.observed_prompt_tokens += budget.spent_prompt_tokens.saturating_sub(prompt);
            gap.observed_output_tokens += budget.spent_output_tokens.saturating_sub(output);
            self.mark_missing_usage("unknown");
        } else if self.is_usage_complete() {
            self.mark_missing_usage(role);
        }
    }

    fn confirm_budget_rejection(&mut self, budget: &TokenBudget, role: &str) -> Result<(), String> {
        self.reconcile_probe_usage(budget, role);
        if !self.is_usage_complete() {
            return Err("budget follow-up usage does not reconcile with the Project".to_owned());
        }
        self.over_budget_rejected = true;
        Ok(())
    }

    fn record_session(&mut self, sid: String, role: &str) {
        if !self.session_ids.iter().any(|s| s == &sid) {
            self.session_ids.push(sid.clone());
        }
        if !self.session_roles.iter().any(|(s, _)| s == &sid) {
            self.session_roles.push((sid, role.to_owned()));
        }
    }

    fn total_turns(&self) -> u64 {
        self.roles.values().map(|r| r.turns).sum()
    }

    fn total_prompt_tokens(&self) -> u64 {
        self.roles.values().map(|r| r.observed_prompt_tokens).sum()
    }

    fn total_output_tokens(&self) -> u64 {
        self.roles.values().map(|r| r.observed_output_tokens).sum()
    }

    fn total_observed_tokens(&self) -> u64 {
        self.roles.values().map(|r| r.observed_tokens).sum()
    }

    fn total_tool_calls(&self) -> u64 {
        self.roles.values().map(|r| r.tool_calls).sum()
    }

    fn total_tool_errors(&self) -> u64 {
        self.roles.values().map(|r| r.tool_errors).sum()
    }

    fn total_retry_count(&self) -> u64 {
        self.roles.values().map(|r| r.retry_count).sum()
    }

    fn total_missing_usage_count(&self) -> u64 {
        self.roles.values().map(|r| r.missing_usage_count).sum()
    }

    fn coordinator_observed_tokens(&self) -> u64 {
        self.roles
            .get("coordinator")
            .map_or(0, |r| r.observed_tokens)
    }

    fn is_usage_complete(&self) -> bool {
        self.roles.values().all(RoleAccumulator::is_usage_complete)
    }

    fn usage_status(&self) -> UsageStatus {
        if self.is_usage_complete() {
            UsageStatus::Complete
        } else if self.roles.values().any(|r| r.observed_turns_with_usage > 0) {
            UsageStatus::Partial
        } else {
            UsageStatus::Unknown
        }
    }

    fn build_accounting(&self, wall_clock_ms: u64) -> CaseAccounting {
        let model = self.model_name.as_deref();
        let role_accounting: BTreeMap<String, RoleAccounting> = self
            .roles
            .iter()
            .map(|(role, acc)| (role.clone(), acc.finalize(role, model)))
            .collect();

        let observed_tokens = self.total_observed_tokens();
        let observed_prompt = self.total_prompt_tokens();
        let observed_output = self.total_output_tokens();
        let missing_usage_count = self.total_missing_usage_count();
        let usage_complete = self.is_usage_complete();
        let usage_status = self.usage_status();

        let sum_role_opt = |f: fn(&RoleAccumulator) -> Option<u64>| -> Option<u64> {
            let mut any = false;
            let mut sum = 0u64;
            for acc in self.roles.values() {
                if let Some(v) = f(acc) {
                    any = true;
                    sum = sum.saturating_add(v);
                }
            }
            any.then_some(sum)
        };

        let observed_cached_input_tokens = sum_role_opt(|r| r.observed_cached_input_tokens);
        let observed_cache_write_tokens = sum_role_opt(|r| r.observed_cache_write_tokens);
        let observed_reasoning_tokens = sum_role_opt(|r| r.observed_reasoning_tokens);

        let cached_input_tokens = if usage_complete {
            observed_cached_input_tokens
        } else {
            None
        };
        let cache_write_tokens = if usage_complete {
            observed_cache_write_tokens
        } else {
            None
        };
        let reasoning_tokens = if usage_complete {
            observed_reasoning_tokens
        } else {
            None
        };
        let cache_hit_ratio = if usage_complete && observed_prompt > 0 {
            cached_input_tokens
                .map(|c| round4(((c as f64) / (observed_prompt as f64)).clamp(0.0, 1.0)))
        } else {
            None
        };

        let actual_tokens = usage_complete.then_some(observed_tokens);
        let capped_tokens = actual_tokens.map(|actual| match self.effective_token_cap {
            Some(cap) => actual.min(cap),
            None => actual,
        });

        let estimated_usd = estimate_cost_usd(
            model,
            observed_prompt,
            cached_input_tokens,
            cache_write_tokens,
            observed_output,
            usage_complete,
        );
        // Strict lower bound from already-observed partial tokens (used only to detect definite
        // usd_cap exceedance even when usage is incomplete; NEVER leaked into `estimated_usd`).
        let observed_usd = estimate_cost_usd(
            model,
            observed_prompt,
            observed_cached_input_tokens,
            observed_cache_write_tokens,
            observed_output,
            true,
        );
        let (usd_cap_exceeded, usd_cap_status) =
            evaluate_usd_cap(self.effective_usd_cap, estimated_usd, observed_usd);

        let token_cap_exceeded = self
            .effective_token_cap
            .is_some_and(|cap| observed_tokens > cap);
        let cap_exceeded = token_cap_exceeded || usd_cap_exceeded == Some(true);

        CaseAccounting {
            trial_index: None,
            model: self.model_name.clone(),
            cached_input_tokens,
            observed_cached_input_tokens,
            cache_write_tokens,
            observed_cache_write_tokens,
            reasoning_tokens,
            observed_reasoning_tokens,
            cache_hit_ratio,
            retry_count: self.total_retry_count(),
            missing_usage_count,
            usage_complete,
            usage_status,
            observed_tokens: Some(observed_tokens),
            token_cap: self.effective_token_cap,
            actual_tokens,
            capped_tokens,
            cap_exceeded,
            estimated_usd,
            usd_cap: self.effective_usd_cap,
            usd_cap_exceeded,
            usd_cap_status,
            wall_clock_ms: Some(wall_clock_ms),
            container_cpu_secs: self.container_cpu_secs,
            diff_hygiene: self.diff_hygiene.clone(),
            role_accounting,
        }
    }

    fn absorb_run_jsonl(&mut self, frames: &[Value], role: &str) {
        let mut ev_turns = 0u64;
        let mut ev_tools = 0u64;
        let mut ev_tool_errors = 0u64;
        let mut ev_retries = 0u64;
        let mut ev_acc = RoleAccumulator::default();

        let mut summary_turns: Option<u64> = None;
        let mut summary_tools: Option<u64> = None;
        let mut summary_total_usage: Option<Value> = None;
        let mut summary_unpersisted_usage: Option<Value> = None;

        for frame in frames {
            // Check nested `summary` (authoritative `epsilon run --json` response envelope)
            // as well as legacy top-level fields.
            let summary_obj = frame.get("summary").unwrap_or(frame);
            if let Some(mt) = summary_obj.get("model_turns").and_then(Value::as_u64) {
                summary_turns = Some(summary_turns.unwrap_or(0).saturating_add(mt));
            }
            if let Some(tc) = summary_obj
                .get("tool_calls_executed")
                .and_then(Value::as_u64)
            {
                summary_tools = Some(summary_tools.unwrap_or(0).saturating_add(tc));
            }
            if let Some(usage) = summary_obj
                .get("total_usage")
                .or_else(|| frame.get("total_usage"))
                .or_else(|| frame.get("usage"))
                && usage.is_object()
            {
                summary_total_usage = Some(usage.clone());
            }
            if let Some(unpersisted) = summary_obj.get("unpersisted_usage")
                && unpersisted.is_object()
            {
                summary_unpersisted_usage = Some(unpersisted.clone());
            }

            if let Some(ev) = frame.get("event") {
                let ev_kind = ev.get("type").and_then(Value::as_str).unwrap_or("");
                match ev_kind {
                    "turn_completed" | "TurnCompleted" => {
                        ev_turns = ev_turns.saturating_add(1);
                        ev_acc.turns = ev_acc.turns.saturating_add(1);
                        match ev.get("usage") {
                            Some(usage) if usage.is_object() => {
                                ev_acc.record_usage_obj(usage);
                            }
                            _ => {
                                ev_acc.missing_usage_count =
                                    ev_acc.missing_usage_count.saturating_add(1);
                            }
                        }
                    }
                    "turn_retry_scheduled" | "TurnRetryScheduled" => {
                        ev_retries = ev_retries.saturating_add(1);
                    }
                    "tool_started" | "tool_call_started" | "ToolStarted" | "ToolCallStarted" => {
                        ev_tools = ev_tools.saturating_add(1);
                        if let Some(cmd) = ev
                            .get("call")
                            .and_then(|c| c.get("arguments"))
                            .and_then(|a| a.get("command"))
                            .and_then(Value::as_str)
                        {
                            self.tool_commands.push(cmd.to_owned());
                        }
                    }
                    "tool_completed"
                    | "tool_call_completed"
                    | "ToolCompleted"
                    | "ToolCallCompleted" => {
                        let is_err = ev
                            .get("result")
                            .and_then(|r| r.get("is_error"))
                            .or_else(|| ev.get("is_error"))
                            .and_then(Value::as_bool)
                            .unwrap_or(false);
                        if is_err {
                            ev_tool_errors = ev_tool_errors.saturating_add(1);
                        }
                    }
                    _ => {}
                }
            }
        }

        let acc = self.role_mut(role);
        acc.retry_count = acc.retry_count.saturating_add(ev_retries);
        acc.tool_errors = acc.tool_errors.saturating_add(ev_tool_errors);
        acc.tool_calls = acc
            .tool_calls
            .saturating_add(summary_tools.unwrap_or(ev_tools).max(ev_tools));

        if ev_turns > 0 {
            acc.turns = acc.turns.saturating_add(ev_turns);
            acc.observed_turns_with_usage = acc
                .observed_turns_with_usage
                .saturating_add(ev_acc.observed_turns_with_usage);
            acc.missing_usage_count = acc
                .missing_usage_count
                .saturating_add(ev_acc.missing_usage_count);
            acc.observed_prompt_tokens = acc
                .observed_prompt_tokens
                .saturating_add(ev_acc.observed_prompt_tokens);
            acc.observed_output_tokens = acc
                .observed_output_tokens
                .saturating_add(ev_acc.observed_output_tokens);
            acc.observed_tokens = acc.observed_tokens.saturating_add(ev_acc.observed_tokens);
            if let Some(v) = ev_acc.observed_cached_input_tokens {
                acc.observed_cached_input_tokens = Some(
                    acc.observed_cached_input_tokens
                        .unwrap_or(0)
                        .saturating_add(v),
                );
            }
            if let Some(v) = ev_acc.observed_cache_write_tokens {
                acc.observed_cache_write_tokens = Some(
                    acc.observed_cache_write_tokens
                        .unwrap_or(0)
                        .saturating_add(v),
                );
            }
            if let Some(v) = ev_acc.observed_reasoning_tokens {
                acc.observed_reasoning_tokens =
                    Some(acc.observed_reasoning_tokens.unwrap_or(0).saturating_add(v));
            }
            if let Some(mt) = summary_turns
                && mt > ev_turns
            {
                let missed = mt.saturating_sub(ev_turns);
                acc.turns = acc.turns.saturating_add(missed);
                acc.missing_usage_count = acc.missing_usage_count.saturating_add(missed);
            }
            if let Some(unpersisted) = summary_unpersisted_usage.as_ref() {
                acc.record_unpersisted_usage_obj(unpersisted);
            }
        } else if let Some(mt) = summary_turns
            && mt > 0
        {
            acc.turns = acc.turns.saturating_add(mt);
            if let Some(usage) = summary_total_usage.as_ref() {
                let p = usage
                    .get("prompt_tokens")
                    .or_else(|| usage.get("input_tokens"))
                    .and_then(Value::as_u64);
                let o = usage.get("output_tokens").and_then(Value::as_u64);
                let t = usage.get("total_tokens").and_then(Value::as_u64);
                if p.is_some()
                    && o.is_some()
                    && (t.unwrap_or(0) > 0 || p.unwrap_or(0) > 0 || o.unwrap_or(0) > 0)
                {
                    acc.record_usage_obj(usage);
                } else {
                    // Never zero-fill missing or empty summary usage counters.
                    acc.missing_usage_count = acc.missing_usage_count.saturating_add(mt);
                }
            } else {
                acc.missing_usage_count = acc.missing_usage_count.saturating_add(mt);
            }
            if let Some(unpersisted) = summary_unpersisted_usage.as_ref() {
                acc.record_unpersisted_usage_obj(unpersisted);
            }
        }
    }

    /// Absorb per-turn usage, tool calls, and commands from a single `session --json open`
    /// response.
    ///
    /// Single-page truncation limit: this runner reads only the single JSON page returned by
    /// `epsilon session --json open <sid>` and intentionally does NOT perform unbounded
    /// multi-page crawling over `next_before_id` cursors. Because the daemon (`rpc_session.rs`)
    /// can fall back to a partial active-branch tail page when a session exceeds the RPC byte
    /// budget, any partial, truncated, or malformed pagination metadata marks the role
    /// incomplete while still absorbing all entries present on the page to preserve honest
    /// observed lower bounds.
    fn absorb_session_open_json(&mut self, open_json: &Value, role: &str) {
        let Some(entries) = open_json.get("entries").and_then(Value::as_array) else {
            // Never silently zero-fill a session response that lacks `entries`.
            let acc = self.role_mut(role);
            acc.incomplete_session_open = true;
            acc.missing_usage_count = acc.missing_usage_count.saturating_add(1);
            return;
        };
        let page_incomplete = session_open_page_is_incomplete(open_json, entries.len());
        let mut commands = Vec::new();
        {
            let acc = self.role_mut(role);
            if page_incomplete {
                acc.incomplete_session_open = true;
                acc.missing_usage_count = acc.missing_usage_count.saturating_add(1);
            }
            for entry in entries {
                let Some(kind) = entry.get("kind") else {
                    continue;
                };
                let kind_type = kind.get("type").and_then(Value::as_str).unwrap_or("");
                match kind_type {
                    "assistant_turn" | "AssistantTurn" => {
                        acc.turns = acc.turns.saturating_add(1);
                        match kind.get("usage") {
                            Some(usage) if usage.is_object() => {
                                acc.record_usage_obj(usage);
                            }
                            _ => {
                                acc.missing_usage_count = acc.missing_usage_count.saturating_add(1);
                            }
                        }
                        if let Some(parts) = kind.get("parts").and_then(Value::as_array) {
                            for part in parts {
                                if let Some(call) = part.get("call").or_else(|| {
                                    if part.get("kind").and_then(Value::as_str) == Some("tool_call")
                                        || part.get("type").and_then(Value::as_str)
                                            == Some("tool_call")
                                    {
                                        Some(part)
                                    } else {
                                        None
                                    }
                                }) {
                                    acc.tool_calls = acc.tool_calls.saturating_add(1);
                                    if let Some(cmd) = call
                                        .get("arguments")
                                        .and_then(|a| a.get("command"))
                                        .and_then(Value::as_str)
                                    {
                                        commands.push(cmd.to_owned());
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
                            acc.tool_errors = acc.tool_errors.saturating_add(1);
                        }
                    }
                    _ => {}
                }
            }
        }
        for cmd in commands {
            if !self.tool_commands.iter().any(|existing| existing == &cmd) {
                self.tool_commands.push(cmd);
            }
        }
    }

    // The streamed runs and persisted session overlap. The session also
    // includes turns started by Board notifications, before or between runs.
    // Reconcile before adding any other sessions with the same role.
    fn reconcile_probe_session(&mut self, open: &Value, sid: &str, role: &str) {
        if open["session"]["session_id"] != sid || open["meta"]["session_id"] != sid {
            self.mark_missing_usage(role);
            return;
        }
        let streamed = std::mem::take(self.role_mut(role));
        self.absorb_session_open_json(open, role);
        let acc = self.role_mut(role);
        // A truncated session or incomplete run can still provide a lower
        // bound. Neither source can erase a gap reported by the other.
        acc.incomplete_session_open |= streamed.incomplete_session_open;
        acc.missing_usage_count = acc.missing_usage_count.max(streamed.missing_usage_count);
        if acc.turns < streamed.turns
            || acc.observed_tokens < streamed.observed_tokens
            || acc.observed_prompt_tokens < streamed.observed_prompt_tokens
            || acc.observed_output_tokens < streamed.observed_output_tokens
        {
            acc.incomplete_session_open = true;
            acc.missing_usage_count = acc.missing_usage_count.max(1);
        }
        acc.turns = acc.turns.max(streamed.turns);
        acc.observed_turns_with_usage = acc
            .observed_turns_with_usage
            .max(streamed.observed_turns_with_usage);
        acc.observed_tokens = acc.observed_tokens.max(streamed.observed_tokens);
        acc.observed_prompt_tokens = acc
            .observed_prompt_tokens
            .max(streamed.observed_prompt_tokens);
        acc.observed_output_tokens = acc
            .observed_output_tokens
            .max(streamed.observed_output_tokens);
        acc.observed_cached_input_tokens = acc
            .observed_cached_input_tokens
            .max(streamed.observed_cached_input_tokens);
        acc.observed_cache_write_tokens = acc
            .observed_cache_write_tokens
            .max(streamed.observed_cache_write_tokens);
        acc.observed_reasoning_tokens = acc
            .observed_reasoning_tokens
            .max(streamed.observed_reasoning_tokens);
        acc.retry_count = streamed.retry_count;
        acc.tool_calls = acc.tool_calls.max(streamed.tool_calls);
        acc.tool_errors = acc.tool_errors.max(streamed.tool_errors);
    }

    fn absorb_daemon_log_retries(&mut self, daemon_log: &str) {
        let mut by_role: BTreeMap<String, u64> = BTreeMap::new();
        for line in daemon_log.lines() {
            if !line.contains("transient model error (retry ") {
                continue;
            }
            let matched_role = self
                .session_roles
                .iter()
                .find(|(sid, _)| line.contains(sid.as_str()))
                .map(|(_, role)| role.clone())
                .unwrap_or_else(|| "unknown".to_owned());
            *by_role.entry(matched_role).or_insert(0) += 1;
        }
        for (role, count) in by_role {
            let acc = self.role_mut(&role);
            acc.retry_count = acc.retry_count.max(count);
        }
    }

    fn absorb_mock_wire_metrics(&mut self, wire: &ExtendedMockMetrics) {
        for (role, retries) in &wire.retries_by_role {
            if *retries > 0 {
                let acc = self.role_mut(role);
                acc.retry_count = acc.retry_count.max(*retries);
            }
        }
        for (role, cw) in &wire.cache_write_by_role {
            let acc = self.role_mut(role);
            acc.observed_cache_write_tokens =
                Some(acc.observed_cache_write_tokens.unwrap_or(0).max(*cw));
        }
    }
}

/// Inspect `session.open` pagination/truncation metadata and fail closed whenever a single-page
/// response may have omitted earlier session entries or carries malformed pagination flags.
///
/// Single-page truncation limit: `trajectory_runner` reads only the single JSON page returned by
/// `epsilon session --json open <sid>` (no unbounded cursor paging). Real daemon responses from
/// `rpc_session.rs` emit `has_more`, `truncated_by_bytes`, `total_entries`, `returned_entries`,
/// and optional `next_before_id` / `oversized_entry_id`. Any indicator of omitted history or any
/// malformed (e.g., non-boolean / non-integer) pagination field returns `true` so callers keep
/// accounting incomplete and never report `complete == true` or `within-cap`.
///
/// Legacy untruncated responses that omit pagination metadata altogether — as well as complete
/// daemon responses with `has_more: false`, `truncated_by_bytes: false`, no cursor, and
/// consistent entry counts — return `false`.
fn session_open_page_is_incomplete(open_json: &Value, entries_len: usize) -> bool {
    let entries_len_u64 = entries_len as u64;

    let has_more = match open_json.get("has_more") {
        None => false,
        Some(Value::Bool(flag)) => *flag,
        Some(_) => return true,
    };
    if has_more {
        return true;
    }

    let truncated_by_bytes = match open_json.get("truncated_by_bytes") {
        None => false,
        Some(Value::Bool(flag)) => *flag,
        Some(_) => return true,
    };
    if truncated_by_bytes {
        return true;
    }

    match open_json.get("next_before_id") {
        None | Some(Value::Null) => {}
        Some(_) => return true,
    }

    match open_json.get("oversized_entry_id") {
        None | Some(Value::Null) => {}
        Some(_) => return true,
    }

    if let Some(returned_val) = open_json.get("returned_entries") {
        let Some(returned) = returned_val.as_u64() else {
            return true;
        };
        if returned != entries_len_u64 {
            return true;
        }
    }

    if let Some(total_val) = open_json.get("total_entries") {
        let Some(total) = total_val.as_u64() else {
            return true;
        };
        if entries_len_u64 != total {
            return true;
        }
    }

    false
}

enum ActiveMockServer {
    Standard(LoopbackMockServer),
    Extended(ExtendedTrajectoryMockServer),
}

impl ActiveMockServer {
    fn base_url(&self) -> String {
        match self {
            Self::Standard(s) => s.base_url(),
            Self::Extended(e) => e.base_url(),
        }
    }

    fn extended_metrics(&self) -> Option<ExtendedMockMetrics> {
        match self {
            Self::Standard(_) => None,
            Self::Extended(e) => Some(e.metrics()),
        }
    }

    async fn shutdown(self) {
        match self {
            Self::Standard(s) => s.shutdown().await,
            Self::Extended(e) => e.shutdown().await,
        }
    }
}

pub async fn run_trajectory_case(
    case: &LoadedCase,
    epsilon_bin: &Path,
    opts: &TrajectoryRunOptions,
) -> CaseReport {
    let start = Instant::now();
    let Some(traj) = case.spec.trajectory.as_ref() else {
        let duration_ms = start.elapsed().as_millis() as u64;
        return CaseReport::from_result(CaseResult {
            id: case.spec.id.clone(),
            suite: EvalSuite::Trajectory,
            category: case.spec.category.clone(),
            status: CaseStatus::Error,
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
            failure_reason: Some("trajectory case missing [trajectory] section".to_owned()),
        });
    };

    let res = execute_trajectory(case, traj, epsilon_bin, opts, start).await;
    let duration_ms = start.elapsed().as_millis() as u64;

    match res {
        Ok((telemetry, compaction_retention, swarm_overhead)) => {
            let accounting = telemetry.build_accounting(duration_ms);
            let tool_calls = telemetry.total_tool_calls();
            let tool_errors = telemetry.total_tool_errors();
            CaseReport {
                result: CaseResult {
                    id: case.spec.id.clone(),
                    suite: EvalSuite::Trajectory,
                    category: case.spec.category.clone(),
                    status: CaseStatus::Pass,
                    duration_ms,
                    turns: telemetry.total_turns(),
                    prompt_tokens: telemetry.total_prompt_tokens(),
                    output_tokens: telemetry.total_output_tokens(),
                    total_tokens: telemetry.total_observed_tokens(),
                    tool_calls,
                    tool_errors,
                    harness_friction_rate: CaseResult::compute_friction_rate(
                        tool_calls,
                        tool_errors,
                    ),
                    compaction_retention,
                    swarm_overhead,
                    failure_reason: None,
                },
                accounting,
            }
        }
        Err((telemetry, reason)) => {
            let accounting = telemetry.build_accounting(duration_ms);
            let tool_calls = telemetry.total_tool_calls();
            let tool_errors = telemetry.total_tool_errors();
            CaseReport {
                result: CaseResult {
                    id: case.spec.id.clone(),
                    suite: EvalSuite::Trajectory,
                    category: case.spec.category.clone(),
                    status: CaseStatus::Fail,
                    duration_ms,
                    turns: telemetry.total_turns(),
                    prompt_tokens: telemetry.total_prompt_tokens(),
                    output_tokens: telemetry.total_output_tokens(),
                    total_tokens: telemetry.total_observed_tokens(),
                    tool_calls,
                    tool_errors,
                    harness_friction_rate: CaseResult::compute_friction_rate(
                        tool_calls,
                        tool_errors,
                    ),
                    compaction_retention: None,
                    swarm_overhead: None,
                    failure_reason: Some(reason),
                },
                accounting,
            }
        }
    }
}

#[allow(clippy::result_large_err)]
async fn execute_trajectory(
    case: &LoadedCase,
    traj: &TrajectorySpec,
    epsilon_bin: &Path,
    opts: &TrajectoryRunOptions,
    start: Instant,
) -> Result<(ExtractedTelemetry, Option<f64>, Option<f64>), (ExtractedTelemetry, String)> {
    let mut telemetry = ExtractedTelemetry::default();

    if traj.workflow == "steer" && traj.over_budget_followup_prompt.is_some() {
        return Err((
            telemetry,
            "over_budget_followup_prompt is unsupported in steer workflows".to_owned(),
        ));
    }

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
            let server = if traj
                .mock_replies
                .iter()
                .any(MockReplySpec::uses_extended_accounting)
            {
                let ext = ExtendedTrajectoryMockServer::start(traj)
                    .await
                    .map_err(|e| (ExtractedTelemetry::default(), e))?;
                ActiveMockServer::Extended(ext)
            } else {
                let rules = LoopbackMockServer::from_mock_replies(&traj.mock_replies);
                let std_srv = LoopbackMockServer::start(rules)
                    .await
                    .map_err(|e| (ExtractedTelemetry::default(), e))?;
                ActiveMockServer::Standard(std_srv)
            };
            let env = ProviderEnv::mock_openai(server.base_url());
            (Some(server), env, "gpt-5".to_owned())
        }
    };

    telemetry.model_name = Some(model_name.clone());
    telemetry.container_cpu_secs = resolve_container_cpu_secs(traj);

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
    telemetry.effective_token_cap = effective_cap;
    telemetry.effective_usd_cap = match (traj.usd_cap, opts.usd_cap) {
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
    let workflow = match traj.workflow.as_str() {
        "single" | "compaction" | "background" | "budget" => run_sequential_prompts(
            &sb,
            traj,
            &model_name,
            opts.usd_cap,
            &project_slug,
            &mut telemetry,
        )
        .await
        .map(|()| None),
        "steer" => run_steer_workflow(&sb, traj, &model_name, &mut telemetry)
            .await
            .map(|()| None),
        "swarm" => {
            run_swarm_workflow(
                &sb,
                traj,
                &model_name,
                effective_cap.map(|_| project_slug.as_str()),
                &mut telemetry,
            )
            .await
        }
        other => Err(format!("unsupported trajectory workflow '{other}'")),
    };

    // Pull authoritative token/tool telemetry from `session --json open` for all touched sessions
    // when run_jsonl didn't capture full turns (e.g., if events were missed).
    if workflow.is_ok() && telemetry.total_turns() == 0 {
        let sroles = telemetry.session_roles.clone();
        for (sid, role) in &sroles {
            if let Ok(open) = sb.run_cli(&["session", "--json", "open", sid])
                && open.success()
                && let Ok(val) = open.parse_json()
            {
                telemetry.absorb_session_open_json(&val, role);
            }
        }
    }

    // Failures also incur retries and cache writes. Snapshot both sources before teardown.
    telemetry.absorb_daemon_log_retries(&sb.daemon_log_contents());
    if let Some(ref ms) = mock_server
        && let Some(wire_metrics) = ms.extended_metrics()
    {
        telemetry.absorb_mock_wire_metrics(&wire_metrics);
    }

    let mut swarm_overhead = match workflow {
        Ok(overhead) => overhead,
        Err(err) => {
            let _ = sb.stop_daemon();
            if let Some(ms) = mock_server {
                ms.shutdown().await;
            }
            return Err((telemetry, err));
        }
    };

    // Recompute swarm_overhead cleanly if workflow == "swarm" and usage is complete.
    if traj.workflow == "swarm" {
        let total = telemetry.total_observed_tokens();
        swarm_overhead = if telemetry.is_usage_complete() && total > 0 {
            Some(round4(
                (telemetry.coordinator_observed_tokens() as f64) / (total as f64),
            ))
        } else {
            None
        };
    }

    // Compute diff hygiene cheaply from isolated workspace git state.
    telemetry.diff_hygiene = compute_diff_hygiene(&sb.workspace_dir);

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

    // Build authoritative accounting snapshot for EVAL_TRACE before running grade.sh.
    let wall_clock_ms = start.elapsed().as_millis() as u64;
    let accounting = telemetry.build_accounting(wall_clock_ms);

    // Write trace JSON for the mechanical grader script (`grade.sh`).
    let trace_path = sb.root_path().join("eval-trace.json");
    let trace_payload = json!({
        "case_id": case.spec.id,
        "mode": opts.mode.as_str(),
        "model": model_name,
        "turns": telemetry.total_turns(),
        "prompt_tokens": telemetry.total_prompt_tokens(),
        "output_tokens": telemetry.total_output_tokens(),
        "total_tokens": telemetry.total_observed_tokens(),
        "observed_tokens": accounting.observed_tokens,
        "actual_tokens": accounting.actual_tokens,
        "token_cap": accounting.token_cap,
        "capped_tokens": accounting.capped_tokens,
        "cap_exceeded": accounting.cap_exceeded,
        "cached_input_tokens": accounting.cached_input_tokens,
        "observed_cached_input_tokens": accounting.observed_cached_input_tokens,
        "cache_write_tokens": accounting.cache_write_tokens,
        "observed_cache_write_tokens": accounting.observed_cache_write_tokens,
        "reasoning_tokens": accounting.reasoning_tokens,
        "observed_reasoning_tokens": accounting.observed_reasoning_tokens,
        "cache_hit_ratio": accounting.cache_hit_ratio,
        "retry_count": accounting.retry_count,
        "missing_usage_count": accounting.missing_usage_count,
        "usage_complete": accounting.usage_complete,
        "usage_status": accounting.usage_status,
        "estimated_usd": accounting.estimated_usd,
        "usd_cap": accounting.usd_cap,
        "usd_cap_exceeded": accounting.usd_cap_exceeded,
        "usd_cap_status": accounting.usd_cap_status,
        "wall_clock_ms": accounting.wall_clock_ms,
        "container_cpu_secs": accounting.container_cpu_secs,
        "role_accounting": accounting.role_accounting,
        "diff_hygiene": accounting.diff_hygiene,
        "tool_calls": telemetry.total_tool_calls(),
        "tool_errors": telemetry.total_tool_errors(),
        "tool_commands": telemetry.tool_commands,
        "session_ids": telemetry.session_ids,
        "over_budget_rejected": telemetry.over_budget_rejected,
        "compaction_retention": compaction_retention,
        "swarm_overhead": swarm_overhead,
        "board_message_count": telemetry.board_entries.len(),
        "board_entries": telemetry.board_entries,
        "board_causal_replies": telemetry.board_causal_replies,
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

    // Fail closed when the caller explicitly passed CLI `--max-usd`: eval-side post-turn
    // ceiling MUST fail the case if spend exceeded `usd_cap` OR could not be verified (`Unknown`).
    if let Some(cli_usd_cap) = opts.usd_cap {
        let effective_cap = accounting.usd_cap.unwrap_or(cli_usd_cap);
        match accounting.usd_cap_status {
            Some(UsdCapStatus::Exceeded) => {
                return Err((
                    telemetry,
                    format!(
                        "eval-side --max-usd ceiling exceeded (estimated_usd={:?}, usd_cap=${:.6}; note: --max-usd is an eval-side accounting/post-turn ceiling, hard daemon enforcement requires --max-tokens)",
                        accounting.estimated_usd, effective_cap
                    ),
                ));
            }
            Some(UsdCapStatus::Unknown) | None => {
                return Err((
                    telemetry,
                    format!(
                        "eval-side --max-usd ceiling (${:.6}) could not be verified because estimated_usd is unknown (usage_status={}, missing_usage_count={}); failing closed instead of treating unknown spend as within-cap",
                        effective_cap,
                        accounting.usage_status.as_str(),
                        accounting.missing_usage_count
                    ),
                ));
            }
            Some(UsdCapStatus::WithinCap) => {}
        }
    }

    Ok((telemetry, compaction_retention, swarm_overhead))
}

fn read_probe_budget(sb: &EvalSandbox, slug: &str, cap: u64) -> Option<TokenBudget> {
    let path = sb.home_dir.join("projects").join(slug).join("project.json");
    let project: ProjectRecord = serde_json::from_slice(&fs::read(path).ok()?).ok()?;
    let budget = project.token_budget?;
    (project.slug.as_str() == slug
        && project.kind == ProjectKind::Repo
        && fs::canonicalize(project.repo_path).ok()? == fs::canonicalize(&sb.workspace_dir).ok()?
        && budget.max_total_tokens == Some(cap)
        && budget.max_prompt_tokens.is_none()
        && budget.max_output_tokens.is_none())
    .then_some(budget)
}

fn rejected_for_total_cap(output: &CmdResult, slug: &str, budget: &TokenBudget) -> bool {
    let Some(reason) = budget.exceeded() else {
        return false;
    };
    // The CLI prints RPC failures on stderr even in JSON mode. Reconstruct
    // the whole diagnostic from the same types used by the Daemon and CLI.
    let error = epsilon_core::CoreError::InvalidState(format!("project '{slug}' {reason}"));
    let rpc = epsilon_daemon::RpcClientError::from(epsilon_daemon::state::map_core_err(error));
    let formatted = crate::transport::format_rpc_client_error(&rpc);
    output.exit_code == 1
        && output.stdout.is_empty()
        && output.stderr == format!("error: {formatted}\n")
}

fn run_budget_followup(
    sb: &EvalSandbox,
    telemetry: &mut ExtractedTelemetry,
    project_slug: Option<&str>,
    session_id: Option<&str>,
    role: &str,
    prompt: &str,
) -> Result<TokenBudget, String> {
    let sid = session_id.filter(|s| !s.trim().is_empty()).ok_or_else(|| {
        telemetry.mark_missing_usage(role);
        format!("over_budget_followup_prompt requires a {role} session")
    })?;
    let (Some(slug), Some(cap)) = (project_slug, telemetry.effective_token_cap) else {
        return Err("over_budget_followup_prompt requires a Project token cap".to_owned());
    };
    let before = read_probe_budget(sb, slug, cap)
        .ok_or_else(|| "cannot verify the configured Project token cap".to_owned())?;
    let output = sb
        .run_cli(&["run", "--json", "--session", sid, prompt])
        .inspect_err(|_| telemetry.mark_missing_usage(role))?;
    let after = read_probe_budget(sb, slug, cap);
    if after.as_ref() == Some(&before) && rejected_for_total_cap(&output, slug, &before) {
        return Ok(before);
    }

    record_unexpected_followup(telemetry, role, sid, &output, &before, after.as_ref());
    if output.success() {
        return Err(
            "expected over-budget follow-up prompt to fail closed, but it succeeded".to_owned(),
        );
    }
    Err(format!(
        "follow-up failed without a verified Project total-token rejection (exit={})",
        output.exit_code
    ))
}

fn collect_probe_history(
    sb: &EvalSandbox,
    telemetry: &mut ExtractedTelemetry,
    sid: &str,
    role: &str,
) {
    if let Ok(open) = sb.run_cli(&["session", "--json", "open", sid])
        && open.success()
        && let Ok(val) = open.parse_json()
    {
        telemetry.reconcile_probe_session(&val, sid, role);
    } else {
        telemetry.mark_missing_usage(role);
    }
}

fn finish_budget_probe(
    sb: &EvalSandbox,
    telemetry: &mut ExtractedTelemetry,
    project_slug: Option<&str>,
    role: &str,
    result: Result<TokenBudget, String>,
) -> Result<(), String> {
    // Check cumulative spend after collecting every session, including on
    // failures. A matching delta alone says nothing about earlier wakes.
    let budget = project_slug
        .zip(telemetry.effective_token_cap)
        .and_then(|(slug, cap)| read_probe_budget(sb, slug, cap));
    if let Some(current) = budget {
        if result.as_ref().is_ok_and(|before| *before == current) {
            return telemetry.confirm_budget_rejection(&current, role);
        }
        telemetry.reconcile_probe_usage(&current, role);
    } else {
        telemetry.mark_missing_usage(role);
    }
    Err(result
        .err()
        .unwrap_or_else(|| "Project budget changed or unavailable after follow-up".to_owned()))
}

// A probe that actually ran consumes budget even though the case fails.
fn record_unexpected_followup(
    telemetry: &mut ExtractedTelemetry,
    role: &str,
    sid: &str,
    output: &CmdResult,
    before: &TokenBudget,
    after: Option<&TokenBudget>,
) {
    let mut frames = output.parse_jsonl();
    frames.retain(|f| {
        f.get("session_id").is_none_or(|id| id == sid)
            && f["event"].get("session_id").is_none_or(|id| id == sid)
    });
    let prior = telemetry.role_mut(role).clone();
    telemetry.absorb_run_jsonl(&frames, role);
    let acc = telemetry.role_mut(role);
    let added_turns = acc.turns.saturating_sub(prior.turns);
    let added_tokens = acc.observed_tokens.saturating_sub(prior.observed_tokens);
    let prompt = acc
        .observed_prompt_tokens
        .saturating_sub(prior.observed_prompt_tokens);
    let output_tokens = acc
        .observed_output_tokens
        .saturating_sub(prior.observed_output_tokens);
    let complete = output.success()
        && frames.len() == output.stdout.lines().count()
        && frames.iter().all(Value::is_object)
        && added_turns > 0
        && frames.last().is_some_and(|last| {
            let usage = &last["summary"]["total_usage"];
            last["accepted"].as_bool() == Some(true)
                && last["session_id"] == sid
                && last["summary"]["model_turns"] == added_turns
                && usage["total_tokens"] == added_tokens
                && usage["prompt_tokens"] == prompt
                && usage["output_tokens"] == output_tokens
        })
        && after.is_some_and(|b| {
            b.spent_total_tokens.checked_sub(before.spent_total_tokens) == Some(added_tokens)
                && b.spent_prompt_tokens
                    .checked_sub(before.spent_prompt_tokens)
                    == Some(prompt)
                && b.spent_output_tokens
                    .checked_sub(before.spent_output_tokens)
                    == Some(output_tokens)
        });
    if !complete {
        // A partial summary may cover more than the received events. Keep its
        // observed counters as lower bounds without counting the same turn twice.
        if let Some(last) = frames.last()
            && last["session_id"] == sid
            && last["summary"]["total_usage"].is_object()
        {
            let mut summary = RoleAccumulator::default();
            summary.record_usage_obj(&last["summary"]["total_usage"]);
            acc.observed_prompt_tokens = acc.observed_prompt_tokens.max(
                prior
                    .observed_prompt_tokens
                    .saturating_add(summary.observed_prompt_tokens),
            );
            acc.observed_output_tokens = acc.observed_output_tokens.max(
                prior
                    .observed_output_tokens
                    .saturating_add(summary.observed_output_tokens),
            );
            acc.observed_tokens = acc.observed_tokens.max(
                prior
                    .observed_tokens
                    .saturating_add(summary.observed_tokens),
            );
        }
        if acc.missing_usage_count == prior.missing_usage_count {
            telemetry.mark_missing_usage(role);
        }
    }
}

async fn run_sequential_prompts(
    sb: &EvalSandbox,
    traj: &TrajectorySpec,
    model_name: &str,
    cli_usd_cap: Option<f64>,
    project_slug: &str,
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
        telemetry.absorb_run_jsonl(&frames, "worker");
        if session_id.is_none() {
            let sid = extract_session_id(&frames)?;
            telemetry.record_session(sid.clone(), "worker");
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

        // Post-turn eval-side USD ceiling check when CLI `--max-usd` is active: stop further turns
        // immediately if observed/estimated spend already exceeded the ceiling.
        if let Some(cap) = cli_usd_cap {
            let snapshot = telemetry.build_accounting(0);
            if snapshot.usd_cap_exceeded == Some(true) {
                return Err(format!(
                    "eval-side --max-usd post-turn ceiling exceeded after prompt #{} (estimated_usd={:?}, usd_cap=${:.6})",
                    idx + 1,
                    snapshot.estimated_usd,
                    cap
                ));
            }
        }
    }

    // Optional budget-exhaustion check.
    if let Some(ref followup) = traj.over_budget_followup_prompt {
        let result = run_budget_followup(
            sb,
            telemetry,
            Some(project_slug),
            session_id.as_deref(),
            "worker",
            followup,
        );
        if let Some(sid) = session_id.as_deref() {
            collect_probe_history(sb, telemetry, sid, "worker");
        }
        return finish_budget_probe(sb, telemetry, Some(project_slug), "worker", result);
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
        let sid = extract_session_id(&frames)?;
        telemetry.record_session(sid.clone(), "worker");
        (sid, 1usize, 2usize)
    } else {
        let seed = sb.run_cli(&["run", "--json", "--model", model_name, "Initialize session"])?;
        if !seed.success() {
            return Err(format!("steer init turn failed: {}", seed.stderr));
        }
        let frames = seed.parse_jsonl();
        let sid = extract_session_id(&frames)?;
        telemetry.record_session(sid.clone(), "worker");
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

    // Under mid-turn `--mode steer`, `CLI-04` prompt ownership handoff splits live JSONL
    // event output across the two concurrent CLI invocations. Collect authoritative per-turn
    // usage/tool telemetry from `session --json open` (zero double-counting, zero dropped turns),
    // plus any retries or unpersisted partial-stream usage from both CLI streams.
    match sb.run_cli(&["session", "--json", "open", &session_id]) {
        Ok(open) if open.success() => match open.parse_json() {
            Ok(val) => {
                telemetry.absorb_session_open_json(&val, "worker");
                extract_tool_commands_from_session(&val, &mut telemetry.tool_commands);
            }
            Err(_) => {
                telemetry.role_mut("worker").missing_usage_count = telemetry
                    .role_mut("worker")
                    .missing_usage_count
                    .saturating_add(1);
            }
        },
        _ => {
            telemetry.role_mut("worker").missing_usage_count = telemetry
                .role_mut("worker")
                .missing_usage_count
                .saturating_add(1);
        }
    }

    let active_stdout = String::from_utf8_lossy(&active_out.stdout);
    let active_frames: Vec<Value> = active_stdout
        .lines()
        .filter_map(|l| serde_json::from_str(l.trim()).ok())
        .collect();
    let steer_frames = steer_res.parse_jsonl();
    for frame in active_frames.iter().chain(steer_frames.iter()) {
        if let Some(ev) = frame.get("event")
            && matches!(
                ev.get("type").and_then(Value::as_str).unwrap_or(""),
                "turn_retry_scheduled" | "TurnRetryScheduled" | "turn_error" | "TurnError"
            )
        {
            telemetry.role_mut("worker").retry_count =
                telemetry.role_mut("worker").retry_count.saturating_add(1);
        }
        if let Some(unpersisted) = frame
            .get("summary")
            .and_then(|s| s.get("unpersisted_usage"))
            && unpersisted.is_object()
        {
            telemetry
                .role_mut("worker")
                .record_unpersisted_usage_obj(unpersisted);
        }
    }

    Ok(())
}

struct SwarmWaitTarget {
    name: String,
    session_id: String,
    turn_seq: u64,
    end_entry_id: Option<epsilon_proto::EntryId>,
}

fn record_swarm_target(
    telemetry: &mut ExtractedTelemetry,
    name: &str,
    added: &Value,
) -> Result<SwarmWaitTarget, String> {
    let [member] = added["members"]
        .as_array()
        .map(Vec::as_slice)
        .unwrap_or_default()
    else {
        return Err(format!("swarm add '{name}' did not return one member"));
    };
    let sid = member["session_id"]
        .as_str()
        .filter(|_| member["name"] == name)
        .filter(|sid| !sid.trim().is_empty() && !telemetry.session_ids.iter().any(|id| id == *sid))
        .ok_or_else(|| format!("swarm add '{name}' did not identify a unique session"))?;
    telemetry.record_session(sid.to_owned(), classify_swarm_member_role(name));
    Ok(SwarmWaitTarget {
        name: name.to_owned(),
        session_id: sid.to_owned(),
        turn_seq: 0,
        end_entry_id: None,
    })
}

// A zero exit means the wait settled, including when a turn faulted or was cancelled.
fn validate_swarm_wait(
    stdout: &str,
    swarm_id: &str,
    targets: &mut [SwarmWaitTarget],
) -> Result<(), String> {
    use epsilon_proto::MemberState;

    let result: crate::commands::SwarmWaitResult =
        serde_json::from_str(stdout).map_err(|e| format!("invalid wait result: {e}"))?;
    if result.swarm_id.as_str() != swarm_id || !result.settled || result.timed_out {
        return Err("wrong Swarm or unsettled wait".to_owned());
    }
    if targets.is_empty() || result.members.len() != targets.len() {
        return Err("unexpected member count".to_owned());
    }
    for target in targets {
        let name = target.name.as_str();
        let member = result
            .members
            .iter()
            .find(|m| m.name == name)
            .ok_or_else(|| format!("missing member '{name}'"))?;
        // These trajectories never spawn ephemeral members.
        if member.session_id.as_str() != target.session_id
            || member.ephemeral
            || !matches!(member.state, MemberState::Waiting | MemberState::Stopped)
        {
            return Err(format!("unexpected session or state for '{name}'"));
        }
        let turn = member
            .last_settled
            .as_ref()
            .ok_or_else(|| format!("missing settled turn for '{name}'"))?;
        if member.faulted
            || member.error.is_some()
            || turn.faulted
            || turn.error.is_some()
            || json!(turn.outcome) != "completed"
        {
            return Err(format!("member '{name}' faulted or did not complete"));
        }
        // A fix must advance beyond the original worker turn. A prior fault can
        // legitimately survive a later, successfully completed turn.
        if turn.session_id != member.session_id
            || turn.turn_seq <= target.turn_seq
            || turn.turn_id != format!("{}:turn-{}", turn.session_id, turn.turn_seq)
            || turn.last_fault.as_ref().is_some_and(|fault| {
                fault.session_id != member.session_id
                    || fault.turn_seq == 0
                    || fault.turn_seq >= turn.turn_seq
                    || fault.turn_id != format!("{}:turn-{}", fault.session_id, fault.turn_seq)
            })
        {
            return Err(format!("stale or inconsistent settled turn for '{name}'"));
        }
        target.turn_seq = turn.turn_seq;
        target.end_entry_id = turn.end_entry_id.clone();
    }
    if result.any_faulted {
        return Err("wait reported a fault".to_owned());
    }
    Ok(())
}

fn wait_for_swarm_turns(
    sb: &EvalSandbox,
    swarm_id: &str,
    phase: &str,
    targets: &mut [SwarmWaitTarget],
    telemetry: &mut ExtractedTelemetry,
) -> Result<(), String> {
    let names = targets
        .iter()
        .map(|t| t.name.as_str())
        .collect::<Vec<_>>()
        .join(",");
    sb.run_cli(&[
        "swarm",
        "--json",
        "wait",
        "--swarm",
        swarm_id,
        "--members",
        &names,
        "--timeout-ms",
        "60000",
    ])
    .and_then(|wait| {
        if !wait.success() {
            return Err(format!("exit {}", wait.exit_code));
        }
        validate_swarm_wait(&wait.stdout, swarm_id, targets)
    })
    .inspect_err(|_| {
        // A failed attempt can lack an assistant entry even when earlier turns
        // have complete usage. Mark the affected roles incomplete.
        for role in targets
            .iter()
            .map(|t| classify_swarm_member_role(&t.name))
            .collect::<std::collections::BTreeSet<_>>()
        {
            telemetry.mark_missing_usage(role);
        }
    })
    .map_err(|e| format!("swarm wait {phase} ({names}) failed: {e}"))
}

fn collect_swarm_session(
    sb: &EvalSandbox,
    telemetry: &mut ExtractedTelemetry,
    sid: &str,
    role: &str,
) {
    if let Ok(open) = sb.run_cli(&["session", "--json", "open", sid])
        && open.success()
        && let Ok(val) = open.parse_json()
    {
        telemetry.absorb_session_open_json(&val, role);
    } else {
        telemetry.mark_missing_usage(role);
    }
}

fn fix_post_args<'a>(swarm_id: &'a str, recipient: &'a str, prompt: &'a str) -> [&'a str; 11] {
    [
        "board",
        "--json",
        "post",
        "--swarm",
        swarm_id,
        "--from",
        "coordinator",
        "--to",
        recipient,
        "--",
        prompt,
    ]
}

fn validate_fix_post(
    stdout: &str,
    swarm_id: &str,
    target: &SwarmWaitTarget,
    prompt: &str,
) -> Result<epsilon_proto::BoardMessage, String> {
    use epsilon_core::{WakeUpDelivery, WakeUpMode};
    use epsilon_proto::{BoardEntry, BoardMessage, MemberState};

    #[derive(serde::Deserialize)]
    struct Post {
        entry: BoardEntry,
        message: BoardMessage,
        wake_ups: Vec<WakeUpDelivery>,
    }
    let post: Post =
        serde_json::from_str(stdout).map_err(|_| "invalid Board fix response".to_owned())?;
    let msg = post.message;
    if msg.swarm_id.as_str() != swarm_id
        || msg.seq == 0
        || msg.op_id.as_deref().is_none_or(|id| id.trim().is_empty())
        || msg.from != "coordinator"
        || msg.delegated_by.is_some()
        || prompt.trim().is_empty()
        || msg.body != prompt
        || msg.mentions != epsilon_core::parse_mentions(prompt, std::slice::from_ref(&target.name))
        || post.entry != BoardEntry::from_message(msg.clone())
    {
        return Err("Board fix response did not match the requested message".to_owned());
    }
    // Other mentions can also wake members. Exactly one delivery must bind
    // this worker and its original Session to the message just posted.
    let mut deliveries = post
        .wake_ups
        .iter()
        .filter(|wake| wake.member == target.name || wake.session_id.as_str() == target.session_id);
    let Some(wake) = deliveries.next() else {
        return Err(format!("missing Board fix wake for '{}'", target.name));
    };
    if deliveries.next().is_some()
        || wake.member != target.name
        || wake.session_id.as_str() != target.session_id
        || wake.new_state != MemberState::Working
        || !matches!(
            (wake.previous_state, wake.delivery_mode),
            (
                MemberState::Waiting | MemberState::Stopped,
                WakeUpMode::WakeFromSleep
            ) | (MemberState::Working, WakeUpMode::QueueFollowUp)
        )
        || !wake
            .unread_messages
            .iter()
            .filter(|m| m.seq == msg.seq || m.op_id == msg.op_id)
            .eq(std::iter::once(&msg))
    {
        return Err(format!("inconsistent Board fix wake for '{}'", target.name));
    }
    Ok(msg)
}

fn confirm_fix_append(
    mut file: impl std::io::Read + std::io::Seek,
    offset: u64,
    msg: &epsilon_proto::BoardMessage,
) -> Result<(), String> {
    use std::io::{BufRead, BufReader, SeekFrom};

    file.seek(SeekFrom::Start(offset))
        .map_err(|e| format!("seek Board after fix: {e}"))?;
    let expected = epsilon_proto::BoardEntry::from_message(msg.clone());
    for line in BufReader::new(file).lines() {
        let line = line.map_err(|e| format!("read Board after fix: {e}"))?;
        if serde_json::from_str::<epsilon_proto::BoardEntry>(&line)
            .is_ok_and(|entry| entry == expected)
        {
            return Ok(());
        }
    }
    Err("Board fix response lacks a matching new journal entry".to_owned())
}

fn post_swarm_fix(
    sb: &EvalSandbox,
    swarm_id: &str,
    target: &SwarmWaitTarget,
    prompt: &str,
) -> Result<epsilon_proto::BoardMessage, String> {
    // Bound the receipt to a new append, even if a previous post used identical text.
    let board = sb
        .home_dir
        .join("swarms")
        .join(swarm_id)
        .join("board.jsonl");
    let offset = match fs::metadata(&board) {
        Ok(meta) => meta.len(),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => 0,
        Err(e) => return Err(format!("read Board before fix: {e}")),
    };
    let post = sb.run_cli(&fix_post_args(
        swarm_id,
        &format!("@{}", target.name),
        prompt,
    ))?;
    if !post.success() {
        return Err(format!("board post fix prompt failed: {}", post.stderr));
    }
    let msg = validate_fix_post(&post.stdout, swarm_id, target, prompt)?;
    let file = fs::File::open(board).map_err(|e| format!("open Board after fix: {e}"))?;
    confirm_fix_append(file, offset, &msg)?;
    Ok(msg)
}

// A worker can finish a separate turn during review. Require the exact Board
// wake on the active branch leading to the assistant entry named by this wait.
fn completed_fix_turn(
    open: &Value,
    target: &SwarmWaitTarget,
    msg: &epsilon_proto::BoardMessage,
) -> bool {
    let (Some(branch), Some(end_id)) = (open["active_branch"].as_array(), &target.end_entry_id)
    else {
        return false;
    };
    for info in [&open["session"], &open["meta"]] {
        if info["session_id"] != target.session_id
            || info["agent_name"] != target.name
            || info["swarm_id"] != msg.swarm_id.as_str()
        {
            return false;
        }
    }
    let Some(end) = branch.iter().position(|e| e["id"] == end_id.as_str()) else {
        return false;
    };
    if end_id.as_str().trim().is_empty() || branch[end]["kind"]["type"] != "assistant_turn" {
        return false;
    }
    let seq = msg.seq.to_string();
    let Some(wake) = branch[..end].iter().rposition(|entry| {
        let kind = &entry["kind"];
        let metadata = &kind["metadata"];
        kind["type"] == "system_notice"
            && kind["kind"] == "swarm_mention"
            && kind["body"].as_str().is_some_and(|body| !body.is_empty())
            && metadata["swarm_id"] == msg.swarm_id.as_str()
            && metadata["board_seq"] == seq
            && metadata["from"].as_str().is_some_and(|from| {
                from.split(',').any(|sender| sender == msg.from)
                    && kind["source"] == format!("swarm:{}/{from}", msg.swarm_id)
            })
    }) else {
        return false;
    };
    branch[wake..=end].windows(2).all(|pair| {
        pair[0]["id"]
            .as_str()
            .is_some_and(|id| !id.is_empty() && pair[1]["parent_id"] == id)
    })
}

async fn run_swarm_workflow(
    sb: &EvalSandbox,
    traj: &TrajectorySpec,
    model_name: &str,
    project_slug: Option<&str>,
    telemetry: &mut ExtractedTelemetry,
) -> Result<Option<f64>, String> {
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
        telemetry.record_session(csid.clone(), "coordinator");
    }
    let mut worker_paths = Vec::new();
    if let Err(err) =
        run_swarm_members(sb, traj, model_name, swarm_id, telemetry, &mut worker_paths)
    {
        // Even a failed turn can follow committed tool use and Coordinator wakes.
        // Capture every known session once, before teardown.
        for (sid, role) in &telemetry.session_roles.clone() {
            collect_swarm_session(sb, telemetry, sid, role);
        }
        if telemetry.is_usage_complete() {
            telemetry.mark_missing_usage("unknown");
        }
        return Err(err);
    }

    // Run final coordinator integration prompt if configured in `traj.prompts`.
    let integration =
        if let (Some(csid), Some(coord_prompt)) = (coord_sid.as_deref(), traj.prompts.first()) {
            sb.run_cli(&["run", "--json", "--session", csid, &coord_prompt.text])
                .and_then(|run| {
                    if run.success() || traj.over_budget_followup_prompt.is_some() {
                        telemetry.absorb_run_jsonl(&run.parse_jsonl(), "coordinator");
                    }
                    if run.success() {
                        Ok(())
                    } else {
                        Err(format!("coordinator integration failed: {}", run.stderr))
                    }
                })
        } else {
            Ok(())
        };

    // Run the probe at the same turn boundary. Defer its verdict until all
    // worker and reviewer usage is included, even on a failed case.
    let probe = if let Some(followup) = traj.over_budget_followup_prompt.as_ref() {
        // A failed integration precludes a probe, but still has incurred spend.
        let result = integration
            .inspect_err(|_| telemetry.mark_missing_usage("coordinator"))
            .and_then(|()| {
                run_budget_followup(
                    sb,
                    telemetry,
                    project_slug,
                    coord_sid.as_deref(),
                    "coordinator",
                    followup,
                )
            });
        if let Some(sid) = coord_sid.as_deref() {
            collect_probe_history(sb, telemetry, sid, "coordinator");
        }
        Some(result)
    } else {
        integration?;
        None
    };

    // Cleanly collect worker + reviewer session telemetry from `session open` (preserving exact role)!
    // Never zero-fill missing or unreadable sessions: flag `missing_usage_count` if `session open` fails.
    for (sid, role) in &telemetry.session_roles.clone() {
        if coord_sid.as_deref() != Some(sid.as_str()) {
            collect_swarm_session(sb, telemetry, sid, role);
        }
    }

    if let Some(result) = probe {
        finish_budget_probe(sb, telemetry, project_slug, "coordinator", result)?;
    }

    // Capture authoritative Board entries + causal `reply_to` links before teardown!
    collect_board_telemetry(sb, swarm_id, telemetry);

    // Clean up worktree workers cleanly.
    for (wname, _) in &worker_paths {
        let _ = sb.run_cli(&["swarm", "kill", wname, "--swarm", swarm_id, "--force"]);
    }

    let total = telemetry.total_observed_tokens();
    let overhead = if telemetry.is_usage_complete() && total > 0 {
        Some(round4(
            (telemetry.coordinator_observed_tokens() as f64) / (total as f64),
        ))
    } else {
        None
    };
    Ok(overhead)
}

fn collect_board_telemetry(sb: &EvalSandbox, swarm_id: &str, telemetry: &mut ExtractedTelemetry) {
    // Prefer the authoritative append-only Board v2 journal (`<home>/swarms/<id>/board.jsonl`)
    // so full v2 causal fields (`op_id`, `thread_id`, `reply_to`, `resolves_op_id`) are never
    // stripped by legacy `board.tail` v1 projection.
    let board_path = sb
        .home_dir
        .join("swarms")
        .join(swarm_id)
        .join("board.jsonl");
    let entries: Vec<Value> = if let Ok(raw) = fs::read_to_string(&board_path) {
        raw.lines()
            .filter_map(|line| {
                let trimmed = line.trim();
                if trimmed.is_empty() {
                    None
                } else {
                    serde_json::from_str::<Value>(trimmed).ok()
                }
            })
            .collect()
    } else {
        let Ok(tail) = sb.run_cli(&["board", "--json", "tail", "--swarm", swarm_id]) else {
            return;
        };
        if !tail.success() {
            return;
        }
        let Ok(val) = tail.parse_json() else {
            return;
        };
        val.get("entries")
            .or_else(|| val.get("messages"))
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_default()
    };

    let mut by_op_id: BTreeMap<String, (String, u64, Option<String>)> = BTreeMap::new();
    for entry in &entries {
        if let Some(op_id) = entry.get("op_id").and_then(Value::as_str) {
            let from = entry
                .get("from")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_owned();
            let seq = entry.get("seq").and_then(Value::as_u64).unwrap_or(0);
            let thread_id = entry
                .get("thread_id")
                .and_then(Value::as_str)
                .map(str::to_owned);
            by_op_id.insert(op_id.to_owned(), (from, seq, thread_id));
        }
    }

    let mut causal_replies = Vec::new();
    for entry in &entries {
        let Some(reply_to) = entry.get("reply_to").and_then(Value::as_str) else {
            continue;
        };
        if let Some((parent_from, parent_seq, _)) = by_op_id.get(reply_to) {
            let from = entry.get("from").and_then(Value::as_str).unwrap_or("");
            let op_id = entry.get("op_id").and_then(Value::as_str).unwrap_or("");
            let seq = entry.get("seq").and_then(Value::as_u64).unwrap_or(0);
            let thread_id = entry.get("thread_id").and_then(Value::as_str);
            causal_replies.push(json!({
                "op_id": op_id,
                "seq": seq,
                "from": from,
                "reply_to": reply_to,
                "parent_from": parent_from,
                "parent_seq": parent_seq,
                "cross_agent": !from.is_empty() && !parent_from.is_empty() && from != parent_from,
                "thread_id": thread_id,
            }));
        }
    }

    telemetry.board_entries = entries;
    telemetry.board_causal_replies = causal_replies;
}

fn run_swarm_members(
    sb: &EvalSandbox,
    traj: &TrajectorySpec,
    model_name: &str,
    swarm_id: &str,
    telemetry: &mut ExtractedTelemetry,
    worker_paths: &mut Vec<(String, String)>,
) -> Result<(), String> {
    // Spawn each worker in its configured workspace mode (`worktree` or `inherit`) and await completion.
    let mut workers = Vec::new();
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
        workers.push(record_swarm_target(telemetry, &worker.name, &add_json)?);
        if let Some(wpath) = add_json["members"][0]["workspace_path"].as_str() {
            worker_paths.push((worker.name.clone(), wpath.to_owned()));
        }
    }

    if !workers.is_empty() {
        wait_for_swarm_turns(sb, swarm_id, "workers", &mut workers, telemetry)?;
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
        let reviewer = record_swarm_target(telemetry, "reviewer", &add_rev.parse_json()?)?;
        wait_for_swarm_turns(sb, swarm_id, "reviewer", &mut [reviewer], telemetry)?;
    }

    // Optional targeted fix prompt after review finding.
    if let (Some(fix_worker), Some(fix_prompt)) = (
        traj.swarm_fix_worker.as_deref(),
        traj.swarm_fix_prompt.as_deref(),
    ) {
        let target = workers
            .iter_mut()
            .find(|w| w.name == fix_worker)
            .ok_or_else(|| format!("unknown fix worker '{fix_worker}'"))?;
        let message = post_swarm_fix(sb, swarm_id, target, fix_prompt)?;
        wait_for_swarm_turns(
            sb,
            swarm_id,
            "after fix",
            std::slice::from_mut(target),
            telemetry,
        )?;
        let open = sb.run_cli(&["session", "--json", "open", &target.session_id])?;
        if !open.success() || !completed_fix_turn(&open.parse_json()?, target, &message) {
            return Err(format!(
                "no completed turn for the Board fix wake of '{fix_worker}'"
            ));
        }
    }
    Ok(())
}

fn diff_hygiene_status(git: &mut Command) -> Option<Vec<u8>> {
    // Reserve this child's stderr for diagnostics. Trace2 targets can also come from Git config.
    for target in [
        "GIT_TRACE",
        "GIT_TRACE_BARE",
        "GIT_TRACE_CURL",
        "GIT_TRACE_FSMONITOR",
        "GIT_TRACE_PACKET",
        "GIT_TRACE_PACKFILE",
        "GIT_TRACE_PACK_ACCESS",
        "GIT_TRACE_PERFORMANCE",
        "GIT_TRACE_REFS",
        "GIT_TRACE_SETUP",
        "GIT_TRACE_SHALLOW",
        "GIT_TRACE_UNTRACKED_STATS",
        "GIT_TRACE_WORKING_TREE_ENCODING",
        "GIT_TRACE2",
        "GIT_TRACE2_EVENT",
        "GIT_TRACE2_PERF",
    ] {
        git.env(target, "0");
    }
    let status = git
        .args(["status", "--porcelain", "--untracked-files=all"])
        .stdin(Stdio::null())
        .output()
        .ok()?;
    // Git can skip unreadable directories and warn on stderr while exiting successfully.
    if !status.status.success() || !status.stderr.is_empty() {
        return None;
    }
    Some(status.stdout)
}

fn compute_diff_hygiene(workspace: &Path) -> Option<DiffHygiene> {
    let status = diff_hygiene_status(Command::new("git").current_dir(workspace))?;
    let mut untracked = 0u64;
    let mut staged = 0u64;
    let mut modified = 0u64;
    for line in String::from_utf8_lossy(&status).lines() {
        let bytes = line.as_bytes();
        if bytes.len() < 2 {
            continue;
        }
        if bytes[0] == b'?' && bytes[1] == b'?' {
            untracked += 1;
        } else {
            if bytes[0] != b' ' && bytes[0] != b'?' {
                staged += 1;
            }
            if bytes[1] != b' ' && bytes[1] != b'?' {
                modified += 1;
            }
        }
    }

    let commit_count = Command::new("git")
        .args(["rev-list", "--count", "HEAD"])
        .current_dir(workspace)
        .stdin(Stdio::null())
        .output()
        .ok()
        .filter(|o| o.status.success())
        .and_then(|o| {
            String::from_utf8_lossy(&o.stdout)
                .trim()
                .parse::<u64>()
                .ok()
        })
        .unwrap_or(0);

    Some(DiffHygiene {
        clean_working_tree: untracked == 0 && staged == 0 && modified == 0,
        untracked_files: untracked,
        modified_files: modified,
        staged_files: staged,
        commit_count,
    })
}

fn resolve_container_cpu_secs(traj: &TrajectorySpec) -> Option<f64> {
    if let Some(v) = traj.container_cpu_secs
        && v.is_finite()
        && v >= 0.0
    {
        return Some(round4(v));
    }
    if let Ok(raw) = std::env::var("EPSILON_EVAL_CONTAINER_CPU_SECS")
        && let Ok(v) = raw.trim().parse::<f64>()
        && v.is_finite()
        && v >= 0.0
    {
        return Some(round4(v));
    }
    None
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

// ============================================================================
// Eval-only Extended Loopback Mock Server (cache / reasoning / retries / omit_usage)
// ============================================================================

#[derive(Debug, Default, Clone)]
struct ExtendedMockMetrics {
    retries_by_role: BTreeMap<String, u64>,
    cache_write_by_role: BTreeMap<String, u64>,
}

impl ExtendedMockMetrics {
    fn record_cache_write(&mut self, role: String, tokens: u64) {
        let total = self.cache_write_by_role.entry(role).or_default();
        *total = total.saturating_add(tokens);
    }
}

#[derive(Debug, Clone)]
struct ExtendedMockRule {
    call_id: String,
    match_contains: Option<String>,
    bash_command: Option<String>,
    bash_background: bool,
    text: String,
    delay_ms: u64,
    prompt_tokens: u64,
    output_tokens: u64,
    cached_input_tokens: Option<u64>,
    cache_write_tokens: Option<u64>,
    reasoning_tokens: Option<u64>,
    omit_usage: bool,
    remaining_retries: u64,
    role: Option<String>,
}

struct ExtendedMockState {
    rules: Vec<ExtendedMockRule>,
    call_seq: u64,
    metrics: ExtendedMockMetrics,
}

struct ExtendedTrajectoryMockServer {
    addr: SocketAddr,
    state: Arc<Mutex<ExtendedMockState>>,
    shutdown_tx: Option<oneshot::Sender<()>>,
    join_handle: Option<tokio::task::JoinHandle<()>>,
}

impl ExtendedTrajectoryMockServer {
    fn rules(traj: &TrajectorySpec) -> Vec<ExtendedMockRule> {
        // A single worker can mention other roles in its prompt.
        let default_role = match traj.workflow.as_str() {
            "single" | "compaction" | "background" | "budget" | "steer" => Some("worker"),
            _ => None,
        };
        traj.mock_replies
            .iter()
            .enumerate()
            .map(|(idx, spec)| ExtendedMockRule {
                call_id: format!("call_eval_{}", idx + 1),
                match_contains: spec.match_contains.clone(),
                bash_command: spec.bash_command.clone(),
                bash_background: spec.bash_background,
                text: spec
                    .text
                    .clone()
                    .unwrap_or_else(|| "Task completed.".to_owned()),
                delay_ms: spec.delay_ms.unwrap_or(0),
                prompt_tokens: spec.prompt_tokens,
                output_tokens: spec.output_tokens,
                cached_input_tokens: spec.cached_input_tokens,
                cache_write_tokens: spec.cache_write_tokens,
                reasoning_tokens: spec.reasoning_tokens,
                omit_usage: spec.omit_usage,
                remaining_retries: spec.retry_before_success,
                role: spec.role.as_deref().or(default_role).map(str::to_owned),
            })
            .collect()
    }

    async fn start(traj: &TrajectorySpec) -> Result<Self, String> {
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .map_err(|e| format!("bind extended mock server: {e}"))?;
        let addr = listener
            .local_addr()
            .map_err(|e| format!("extended mock server local_addr: {e}"))?;

        let state = Arc::new(Mutex::new(ExtendedMockState {
            rules: Self::rules(traj),
            call_seq: 0,
            metrics: ExtendedMockMetrics::default(),
        }));

        let (shutdown_tx, mut shutdown_rx) = oneshot::channel::<()>();
        let accept_state = Arc::clone(&state);

        let join_handle = tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = &mut shutdown_rx => break,
                    accepted = listener.accept() => {
                        let Ok((stream, _peer)) = accepted else {
                            break;
                        };
                        let conn_state = Arc::clone(&accept_state);
                        tokio::spawn(async move {
                            let io = TokioIo::new(stream);
                            let svc = service_fn(move |req: Request<Incoming>| {
                                let req_state = Arc::clone(&conn_state);
                                async move { Ok::<_, Infallible>(handle_extended_request(req, req_state).await) }
                            });
                            let _ = http1::Builder::new().serve_connection(io, svc).await;
                        });
                    }
                }
            }
        });

        Ok(Self {
            addr,
            state,
            shutdown_tx: Some(shutdown_tx),
            join_handle: Some(join_handle),
        })
    }

    fn base_url(&self) -> String {
        format!("http://{}", self.addr)
    }

    fn metrics(&self) -> ExtendedMockMetrics {
        self.state.lock().unwrap().metrics.clone()
    }

    async fn shutdown(mut self) {
        if let Some(tx) = self.shutdown_tx.take() {
            let _ = tx.send(());
        }
        if let Some(handle) = self.join_handle.take() {
            let _ = handle.await;
        }
    }
}

impl Drop for ExtendedTrajectoryMockServer {
    fn drop(&mut self) {
        if let Some(tx) = self.shutdown_tx.take() {
            let _ = tx.send(());
        }
        if let Some(handle) = self.join_handle.take() {
            handle.abort();
        }
    }
}

fn classify_swarm_member_role(member_name: &str) -> &'static str {
    let lower = member_name.trim().to_ascii_lowercase();
    if lower == "coordinator"
        || lower.starts_with("coordinator-")
        || lower.ends_with("-coordinator")
    {
        "coordinator"
    } else if lower == "reviewer"
        || lower.starts_with("reviewer-")
        || lower.ends_with("-reviewer")
        || lower.contains("review")
    {
        "reviewer"
    } else {
        "worker"
    }
}

fn infer_role_from_body(explicit: Option<&str>, body: &str) -> String {
    if let Some(r) = explicit {
        return classify_swarm_member_role(r).to_owned();
    }
    if body.contains("FRESH_REVIEW") || body.contains("reviewer") {
        "reviewer".to_owned()
    } else if body.contains("COORD_") || body.contains("coordinator") {
        "coordinator".to_owned()
    } else {
        "worker".to_owned()
    }
}

enum ExtendedDispatch {
    Transient503,
    Rule(Box<ExtendedMockRule>),
}

async fn handle_extended_request(
    req: Request<Incoming>,
    state: Arc<Mutex<ExtendedMockState>>,
) -> Response<Full<Bytes>> {
    let method = req.method().clone();
    let path = req.uri().path().to_owned();
    let body_bytes = req
        .into_body()
        .collect()
        .await
        .map(|c| c.to_bytes())
        .unwrap_or_default();
    let body_str = String::from_utf8_lossy(&body_bytes).into_owned();
    let parsed_json = serde_json::from_str::<Value>(&body_str).ok();

    if method == Method::GET && path == "/v1/models" {
        return ext_json_response(
            StatusCode::OK,
            json!({
                "object": "list",
                "data": [{ "id": "gpt-5", "object": "model" }]
            }),
        );
    }

    if method != Method::POST || path != "/v1/responses" {
        return ext_error_response(
            StatusCode::NOT_FOUND,
            &format!("extended mock unhandled route {method} {path}"),
            None,
        );
    }

    let is_background = parsed_json
        .as_ref()
        .and_then(|v| v.get("background"))
        .and_then(Value::as_bool)
        .unwrap_or(false);

    let (dispatch, resp_id) = {
        let mut guard = state.lock().unwrap();
        let pos = guard
            .rules
            .iter()
            .position(|r| {
                r.match_contains
                    .as_deref()
                    .is_some_and(|needle| body_str.contains(needle))
            })
            .or_else(|| guard.rules.iter().position(|r| r.match_contains.is_none()));

        if let Some(idx) = pos {
            let role = infer_role_from_body(guard.rules[idx].role.as_deref(), &body_str);
            if guard.rules[idx].remaining_retries > 0 {
                guard.rules[idx].remaining_retries -= 1;
                *guard.metrics.retries_by_role.entry(role).or_insert(0) += 1;
                (ExtendedDispatch::Transient503, String::new())
            } else {
                let rule = guard.rules.remove(idx);
                if let Some(cw) = rule.cache_write_tokens {
                    guard.metrics.record_cache_write(role, cw);
                }
                guard.call_seq += 1;
                let id = format!("resp_eval_{}", guard.call_seq);
                (ExtendedDispatch::Rule(Box::new(rule)), id)
            }
        } else {
            guard.call_seq += 1;
            let id = format!("resp_eval_{}", guard.call_seq);
            (
                ExtendedDispatch::Rule(Box::new(ExtendedMockRule {
                    call_id: format!("call_eval_fb_{}", guard.call_seq),
                    match_contains: None,
                    bash_command: None,
                    bash_background: false,
                    text: "Mock turn completed.".to_owned(),
                    delay_ms: 0,
                    prompt_tokens: 60,
                    output_tokens: 20,
                    cached_input_tokens: None,
                    cache_write_tokens: None,
                    reasoning_tokens: None,
                    omit_usage: false,
                    remaining_retries: 0,
                    role: None,
                })),
                id,
            )
        }
    };

    match dispatch {
        ExtendedDispatch::Transient503 => ext_error_response(
            StatusCode::SERVICE_UNAVAILABLE,
            "simulated transient 503 for retry accounting",
            Some(0),
        ),
        ExtendedDispatch::Rule(rule) => {
            if rule.delay_ms > 0 {
                tokio::time::sleep(Duration::from_millis(rule.delay_ms)).await;
            }
            if let Some(ref command) = rule.bash_command {
                let mut args_obj = serde_json::Map::new();
                args_obj.insert("command".to_owned(), Value::String(command.clone()));
                if rule.bash_background {
                    args_obj.insert("background".to_owned(), Value::Bool(true));
                }
                let args_str = Value::Object(args_obj).to_string();
                let completed_obj = ext_build_completed_response(
                    &resp_id,
                    "",
                    Some((&rule.call_id, "bash", &args_str)),
                    &rule,
                );
                if is_background {
                    return ext_json_response(StatusCode::OK, completed_obj);
                }
                ext_sse_response(ext_build_tool_call_sse(
                    &resp_id,
                    &rule.call_id,
                    "bash",
                    &args_str,
                    completed_obj,
                ))
            } else {
                let completed_obj = ext_build_completed_response(&resp_id, &rule.text, None, &rule);
                if is_background {
                    return ext_json_response(StatusCode::OK, completed_obj);
                }
                ext_sse_response(ext_build_text_sse(&resp_id, &rule.text, completed_obj))
            }
        }
    }
}

fn ext_build_completed_response(
    resp_id: &str,
    text: &str,
    tool_call: Option<(&str, &str, &str)>,
    rule: &ExtendedMockRule,
) -> Value {
    let mut output = Vec::new();
    if !text.is_empty() {
        output.push(json!({
            "type": "message",
            "id": format!("msg_{resp_id}"),
            "role": "assistant",
            "status": "completed",
            "content": [{
                "type": "output_text",
                "text": text
            }]
        }));
    }
    if let Some((call_id, name, arguments)) = tool_call {
        output.push(json!({
            "type": "function_call",
            "id": format!("fc_{resp_id}"),
            "call_id": call_id,
            "name": name,
            "arguments": arguments,
            "status": "completed"
        }));
    }
    let mut obj = serde_json::Map::new();
    obj.insert("id".to_owned(), json!(resp_id));
    obj.insert("object".to_owned(), json!("response"));
    obj.insert("status".to_owned(), json!("completed"));
    obj.insert("output".to_owned(), Value::Array(output));

    if !rule.omit_usage {
        let mut usage = serde_json::Map::new();
        usage.insert("input_tokens".to_owned(), json!(rule.prompt_tokens));
        usage.insert("output_tokens".to_owned(), json!(rule.output_tokens));
        usage.insert(
            "total_tokens".to_owned(),
            json!(rule.prompt_tokens.saturating_add(rule.output_tokens)),
        );
        if let Some(cached) = rule.cached_input_tokens {
            usage.insert(
                "input_tokens_details".to_owned(),
                json!({ "cached_tokens": cached }),
            );
        }
        if let Some(reasoning) = rule.reasoning_tokens {
            usage.insert(
                "output_tokens_details".to_owned(),
                json!({ "reasoning_tokens": reasoning }),
            );
        }
        obj.insert("usage".to_owned(), Value::Object(usage));
    }
    Value::Object(obj)
}

fn ext_build_text_sse(resp_id: &str, text: &str, completed_response: Value) -> String {
    let created = json!({
        "type": "response.created",
        "response": { "id": resp_id, "status": "in_progress" }
    });
    let delta = json!({
        "type": "response.output_text.delta",
        "item_id": format!("msg_{resp_id}"),
        "output_index": 0,
        "delta": text
    });
    let completed = json!({
        "type": "response.completed",
        "response": completed_response
    });
    format!(
        "event: response.created\ndata: {created}\n\n\
         event: response.output_text.delta\ndata: {delta}\n\n\
         event: response.completed\ndata: {completed}\n\n\
         data: [DONE]\n\n"
    )
}

fn ext_build_tool_call_sse(
    resp_id: &str,
    call_id: &str,
    name: &str,
    arguments: &str,
    completed_response: Value,
) -> String {
    let created = json!({
        "type": "response.created",
        "response": { "id": resp_id, "status": "in_progress" }
    });
    let item_added = json!({
        "type": "response.output_item.added",
        "output_index": 0,
        "item": {
            "type": "function_call",
            "id": format!("fc_{resp_id}"),
            "call_id": call_id,
            "name": name,
            "arguments": "",
            "status": "in_progress"
        }
    });
    let args_done = json!({
        "type": "response.function_call_arguments.done",
        "item_id": format!("fc_{resp_id}"),
        "output_index": 0,
        "arguments": arguments
    });
    let item_done = json!({
        "type": "response.output_item.done",
        "output_index": 0,
        "item": {
            "type": "function_call",
            "id": format!("fc_{resp_id}"),
            "call_id": call_id,
            "name": name,
            "arguments": arguments,
            "status": "completed"
        }
    });
    let completed = json!({
        "type": "response.completed",
        "response": completed_response
    });
    format!(
        "event: response.created\ndata: {created}\n\n\
         event: response.output_item.added\ndata: {item_added}\n\n\
         event: response.function_call_arguments.done\ndata: {args_done}\n\n\
         event: response.output_item.done\ndata: {item_done}\n\n\
         event: response.completed\ndata: {completed}\n\n\
         data: [DONE]\n\n"
    )
}

fn ext_sse_response(body: String) -> Response<Full<Bytes>> {
    let mut resp = Response::new(Full::new(Bytes::from(body)));
    *resp.status_mut() = StatusCode::OK;
    resp.headers_mut().insert(
        CONTENT_TYPE,
        HeaderValue::from_static("text/event-stream; charset=utf-8"),
    );
    resp
}

fn ext_json_response(status: StatusCode, body: Value) -> Response<Full<Bytes>> {
    let mut resp = Response::new(Full::new(Bytes::from(body.to_string())));
    *resp.status_mut() = status;
    resp.headers_mut()
        .insert(CONTENT_TYPE, HeaderValue::from_static("application/json"));
    resp
}

fn ext_error_response(
    status: StatusCode,
    message: &str,
    retry_after: Option<u64>,
) -> Response<Full<Bytes>> {
    let mut resp = ext_json_response(
        status,
        json!({
            "error": {
                "message": message,
                "type": "server_error",
                "code": status.as_u16().to_string()
            }
        }),
    );
    if let Some(secs) = retry_after
        && let Ok(hv) = HeaderValue::from_str(&secs.to_string())
    {
        resp.headers_mut().insert(RETRY_AFTER, hv);
    }
    resp
}

#[cfg(test)]
mod budget_probe_tests {
    use super::*;

    fn spent(cap: u64) -> TokenBudget {
        TokenBudget {
            max_total_tokens: Some(cap),
            spent_prompt_tokens: 290,
            spent_output_tokens: 75,
            spent_total_tokens: 365,
            ..Default::default()
        }
    }

    #[test]
    fn rejection_requires_the_exact_project_total_cap_error() {
        let mut out = CmdResult {
            exit_code: 1,
            stdout: String::new(),
            stderr: "error: project 'eval' total token budget exceeded (365 >= 350)\n".into(),
        };
        assert!(rejected_for_total_cap(&out, "eval", &spent(350)));
        assert!(!rejected_for_total_cap(&out, "other", &spent(350)));
        assert!(!rejected_for_total_cap(&out, "eval", &spent(365)));
        assert!(!rejected_for_total_cap(&out, "eval", &spent(400)));
        for error in [
            "error: prompt must not be empty\n".to_owned(),
            format!(
                "error: not found: {}",
                out.stderr.trim_start_matches("error: ")
            ),
            out.stderr.replace("365", "364"),
            out.stderr.replace("total token", "prompt token"),
            out.stderr.repeat(2),
        ] {
            assert!(!rejected_for_total_cap(
                &CmdResult {
                    stderr: error,
                    ..out.clone()
                },
                "eval",
                &spent(350)
            ));
        }
        out.stderr = out.stderr.replace("350", "365");
        assert!(rejected_for_total_cap(&out, "eval", &spent(365)));
        out.exit_code = 2;
        assert!(!rejected_for_total_cap(&out, "eval", &spent(365)));
        out.exit_code = 1;
        out.stdout = r#"{"accepted":true}"#.into();
        assert!(!rejected_for_total_cap(&out, "eval", &spent(365)));
    }

    #[test]
    fn probe_requires_an_active_session_and_the_configured_project() {
        let sb = EvalSandbox::new(
            "unused".into(),
            ProviderEnv::mock_openai(String::new()),
            false,
        )
        .unwrap();
        let mut t = ExtractedTelemetry {
            effective_token_cap: Some(350),
            ..Default::default()
        };
        let err = run_budget_followup(&sb, &mut t, Some("eval"), None, "coordinator", "probe")
            .unwrap_err();
        assert!(err.contains("coordinator session"));
        let dir = sb.home_dir.join("projects/eval");
        fs::create_dir_all(&dir).unwrap();
        let path = dir.join("project.json");
        let mut project = json!({
            "slug":"eval", "title":"Test", "repo_path":sb.workspace_dir,
            "created_at_ms":0,"updated_at_ms":0,"token_budget":spent(350)
        });
        fs::write(&path, project.to_string()).unwrap();
        assert_eq!(read_probe_budget(&sb, "eval", 350), Some(spent(350)));
        assert!(read_probe_budget(&sb, "eval", 365).is_none());
        project["slug"] = json!("foreign");
        fs::write(&path, project.to_string()).unwrap();
        assert!(read_probe_budget(&sb, "eval", 350).is_none());
        fs::write(&path, "{").unwrap();
        assert!(read_probe_budget(&sb, "eval", 350).is_none());
    }

    #[test]
    fn rejection_requires_reconciled_usage_across_roles() {
        let measured = || {
            let mut t = ExtractedTelemetry::default();
            for (role, p, o) in [("worker", 150, 45), ("coordinator", 140, 30)] {
                t.role_mut(role)
                    .record_usage_obj(&json!({"prompt_tokens":p,"output_tokens":o}));
            }
            t
        };
        let mut complete = measured();
        complete
            .confirm_budget_rejection(&spent(350), "coordinator")
            .unwrap();
        assert!(complete.over_budget_rejected);
        let mut t = measured();
        let mut wrong = spent(350);
        wrong.spent_total_tokens += 1;
        assert!(t.confirm_budget_rejection(&wrong, "coordinator").is_err());
        assert!(!t.over_budget_rejected);
        assert!(!t.is_usage_complete());
        assert!(
            t.confirm_budget_rejection(&spent(350), "coordinator")
                .is_err()
        );
        assert!(!t.over_budget_rejected);
    }

    #[test]
    fn successful_probe_charges_the_requesting_role_once() {
        for role in ["worker", "coordinator"] {
            let mut t = ExtractedTelemetry {
                effective_token_cap: Some(400),
                ..Default::default()
            };
            t.absorb_run_jsonl(
                &[json!({"summary":{
                    "model_turns":2,
                    "total_usage":{"prompt_tokens":290,"output_tokens":75,"total_tokens":365}
                }})],
                role,
            );
            let usage = json!({"prompt_tokens":60,"output_tokens":20,"total_tokens":80});
            let event = json!({"event":{"type":"turn_completed","session_id":"s","usage":usage}});
            let terminal = json!({
                "session_id":"s","accepted":true,
                "summary":{"model_turns":1,"total_usage":usage}
            });
            let out = CmdResult {
                exit_code: 0,
                stdout: format!("{event}\n{terminal}\n"),
                stderr: String::new(),
            };
            let after = TokenBudget {
                spent_prompt_tokens: 350,
                spent_output_tokens: 95,
                spent_total_tokens: 445,
                ..spent(400)
            };
            record_unexpected_followup(&mut t, role, "s", &out, &spent(400), Some(&after));
            let a = t.build_accounting(0);
            assert!(a.usage_complete && a.cap_exceeded);
            assert_eq!(a.actual_tokens, Some(445));
            assert_eq!(t.roles[role].turns, 3);
            assert_eq!(t.roles[role].observed_tokens, 445);
            assert!(!t.over_budget_rejected);
        }
    }

    #[test]
    fn incomplete_probe_preserves_observations_without_claiming_complete_usage() {
        let mut t = ExtractedTelemetry::default();
        let terminal = json!({
            "session_id":"s","accepted":true,
            "summary":{"model_turns":1,"total_usage":{"total_tokens":80}}
        });
        let out = CmdResult {
            exit_code: 0,
            stdout: format!("{{\n{terminal}\n"),
            stderr: String::new(),
        };
        record_unexpected_followup(&mut t, "worker", "s", &out, &spent(400), None);
        assert_eq!(t.total_turns(), 1);
        assert_eq!(t.total_observed_tokens(), 80);
        assert_eq!(t.build_accounting(0).actual_tokens, None);
        assert!(!t.over_budget_rejected);
    }

    fn history(turns: &[(u64, u64)]) -> Value {
        let entries: Vec<_> = turns.iter().map(|(p, o)| json!({
            "kind":{"type":"assistant_turn","usage":{"prompt_tokens":p,"output_tokens":o,"total_tokens":p+o}}
        })).collect();
        json!({
            "session":{"session_id":"s"}, "meta":{"session_id":"s"},
            "entries":entries, "has_more":false, "truncated_by_bytes":false,
            "total_entries":turns.len(), "returned_entries":turns.len()
        })
    }

    #[test]
    fn coordinator_wake_counts_on_rejection_and_success_without_replaying_the_probe() {
        let before = TokenBudget {
            spent_prompt_tokens: 350,
            spent_output_tokens: 95,
            spent_total_tokens: 445,
            ..spent(445)
        };
        let mut denied = ExtractedTelemetry::default();
        denied.reconcile_probe_session(&history(&[(140, 30)]), "s", "coordinator");
        denied.absorb_session_open_json(&history(&[(150, 45), (60, 20)]), "worker");
        denied
            .confirm_budget_rejection(&before, "coordinator")
            .unwrap();
        assert!(denied.over_budget_rejected);
        assert_eq!(denied.total_turns(), 3);
        assert_eq!(denied.build_accounting(0).actual_tokens, Some(445));

        let mut admitted = ExtractedTelemetry {
            effective_token_cap: Some(500),
            ..Default::default()
        };
        let after = TokenBudget {
            spent_prompt_tokens: 410,
            spent_output_tokens: 115,
            spent_total_tokens: 525,
            ..spent(500)
        };
        let out = CmdResult {
            exit_code: 0,
            stderr: String::new(),
            stdout: json!({"accepted":true,"session_id":"s","summary":{"model_turns":1,
                "total_usage":{"prompt_tokens":60,"output_tokens":20,"total_tokens":80}}})
            .to_string(),
        };
        let before = TokenBudget {
            max_total_tokens: Some(500),
            ..before
        };
        record_unexpected_followup(
            &mut admitted,
            "coordinator",
            "s",
            &out,
            &before,
            Some(&after),
        );
        admitted.reconcile_probe_session(&history(&[(140, 30), (60, 20)]), "s", "coordinator");
        admitted.absorb_session_open_json(&history(&[(150, 45), (60, 20)]), "worker");
        admitted.reconcile_probe_usage(&after, "coordinator");
        let a = admitted.build_accounting(0);
        assert_eq!(admitted.total_turns(), 4);
        assert_eq!(a.role_accounting["coordinator"].actual_tokens, Some(250));
        assert_eq!(a.role_accounting["worker"].actual_tokens, Some(275));
        assert_eq!(a.actual_tokens, Some(525));
        assert!(a.cap_exceeded && !admitted.over_budget_rejected);
    }

    #[test]
    fn incomplete_history_keeps_project_lower_bound_without_assigning_the_gap() {
        let mut t = ExtractedTelemetry {
            effective_token_cap: Some(350),
            ..Default::default()
        };
        let mut page = history(&[(150, 45)]);
        page["has_more"] = json!(true);
        t.reconcile_probe_session(&page, "s", "coordinator");
        assert!(
            t.confirm_budget_rejection(&spent(350), "coordinator")
                .is_err()
        );
        let a = t.build_accounting(0);
        assert_eq!(a.observed_tokens, Some(365));
        assert!(a.cap_exceeded && !t.over_budget_rejected);
        assert_eq!(a.actual_tokens, None);
        assert_eq!(a.role_accounting["coordinator"].observed_tokens, 195);
        assert_eq!(a.role_accounting["coordinator"].actual_tokens, None);
        assert_eq!(a.role_accounting["unknown"].observed_tokens, 170);
        assert_eq!(a.role_accounting["unknown"].turns, 0);
    }

    #[test]
    fn incomplete_or_foreign_session_cannot_erase_streamed_observations() {
        for sid in ["s", "other"] {
            let mut t = ExtractedTelemetry::default();
            t.absorb_run_jsonl(
                &[json!({"summary":{"model_turns":2,
                "total_usage":{"prompt_tokens":290,"output_tokens":75,"total_tokens":365}}})],
                "worker",
            );
            let mut page = history(&[(140, 30)]);
            page["truncated_by_bytes"] = json!(true);
            t.reconcile_probe_session(&page, sid, "worker");
            assert!(t.confirm_budget_rejection(&spent(350), "worker").is_err());
            assert_eq!(t.total_turns(), 2);
            assert_eq!(t.total_observed_tokens(), 365);
            assert_eq!(t.build_accounting(0).actual_tokens, None);
        }
    }

    #[test]
    fn terminal_error_is_not_a_retry_and_wire_metrics_count_once_on_failed_probes() {
        let mut t = ExtractedTelemetry::default();
        let out = CmdResult {
            exit_code: 1,
            stdout: json!({"event":{"type":"turn_error","session_id":"s"}}).to_string(),
            stderr: String::new(),
        };
        record_unexpected_followup(&mut t, "coordinator", "s", &out, &spent(350), None);
        t.reconcile_probe_session(&history(&[(150, 45), (140, 30)]), "s", "coordinator");
        assert_eq!(t.total_retry_count(), 0);
        t.absorb_run_jsonl(
            &[json!({"event":{"type":"turn_retry_scheduled"}})],
            "worker",
        );
        t.absorb_mock_wire_metrics(&ExtendedMockMetrics {
            retries_by_role: BTreeMap::from([("worker".to_owned(), 1)]),
            cache_write_by_role: BTreeMap::from([("worker".to_owned(), 20)]),
        });
        let a = t.build_accounting(0);
        assert_eq!(a.role_accounting["coordinator"].retry_count, 0);
        assert_eq!(a.role_accounting["worker"].retry_count, 1);
        assert_eq!(a.retry_count, 1);
        assert_eq!(a.observed_cache_write_tokens, Some(20));
        assert_eq!(a.cache_write_tokens, None);
        assert!(!a.usage_complete);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn diff_hygiene_counts_untracked_files_even_when_hidden_or_grouped() {
        let repo = tempfile::tempdir().unwrap();
        let dir = repo.path();
        fs::write(dir.join(".gitignore"), "!*\n*.ignored\n").unwrap();
        EvalSandbox::init_git_repo(dir).unwrap();
        fs::create_dir(dir.join("notes")).unwrap();
        for path in ["notes.txt", "notes/a", "notes/b", "notes/c.ignored"] {
            fs::write(dir.join(path), "").unwrap();
        }

        for mode in ["no", "normal"] {
            let status = Command::new("git")
                .args(["config", "status.showUntrackedFiles", mode])
                .current_dir(dir)
                .status()
                .unwrap();
            assert!(status.success());
            let hygiene = compute_diff_hygiene(dir).unwrap();
            assert!(!hygiene.clean_working_tree, "mode={mode}");
            assert_eq!(hygiene.untracked_files, 3, "mode={mode}");
            assert_eq!(hygiene.modified_files, 0);
            assert_eq!(hygiene.staged_files, 0);
        }
    }

    #[test]
    fn diff_hygiene_is_unavailable_when_git_status_warns() {
        let repo = tempfile::tempdir().unwrap();
        let dir = repo.path();
        EvalSandbox::init_git_repo(dir).unwrap();
        assert!(compute_diff_hygiene(dir).unwrap().clean_working_tree);

        // An overlong exclude path triggers a read warning even for privileged test users.
        let config = Command::new("git")
            .args(["config", "core.excludesFile"])
            .arg("x".repeat(libc::PATH_MAX as usize))
            .current_dir(dir)
            .status()
            .unwrap();
        assert!(config.success());
        let status = Command::new("git")
            .args(["status", "--porcelain", "--untracked-files=all"])
            .current_dir(dir)
            .output()
            .unwrap();
        assert!(status.status.success());
        assert!(status.stdout.is_empty());
        assert!(!status.stderr.is_empty());
        assert!(compute_diff_hygiene(dir).is_none());
    }

    #[test]
    fn diff_hygiene_status_ignores_environment_and_config_tracing() {
        let repo = tempfile::tempdir().unwrap();
        let dir = repo.path();
        EvalSandbox::init_git_repo(dir).unwrap();
        let config = dir.join(".git/trace-config");
        fs::write(
            &config,
            "[trace2]\nnormalTarget = 2\neventTarget = 2\nperfTarget = 2\n",
        )
        .unwrap();
        let mut git = Command::new("git");
        git.current_dir(dir)
            .env("GIT_TRACE", "1")
            .env("GIT_TRACE_SETUP", "1")
            .env("GIT_CONFIG_GLOBAL", config)
            .env_remove("GIT_TRACE2")
            .env_remove("GIT_TRACE2_EVENT")
            .env_remove("GIT_TRACE2_PERF");
        assert!(diff_hygiene_status(&mut git).unwrap().is_empty());
    }

    #[test]
    fn telemetry_preserves_unknown_on_missing_usage_per_role_and_aggregate() {
        let mut t = ExtractedTelemetry {
            model_name: Some("gpt-5".to_owned()),
            effective_token_cap: Some(500),
            ..ExtractedTelemetry::default()
        };
        t.absorb_run_jsonl(
            &[
                json!({
                    "event": {
                        "type": "turn_retry_scheduled",
                        "session_id": "s1"
                    }
                }),
                json!({
                    "event": {
                        "type": "turn_completed",
                        "session_id": "s1",
                        "usage": {
                            "prompt_tokens": 120,
                            "cached_tokens": 60,
                            "thought_tokens": 10,
                            "output_tokens": 40,
                            "total_tokens": 160
                        }
                    }
                }),
            ],
            "worker",
        );
        t.absorb_session_open_json(
            &json!({
                "entries": [
                    {
                        "kind": {
                            "type": "assistant_turn",
                            "usage": null,
                            "parts": []
                        }
                    }
                ]
            }),
            "reviewer",
        );

        let acct = t.build_accounting(420);
        assert_eq!(acct.missing_usage_count, 1);
        assert!(!acct.usage_complete);
        assert_eq!(acct.usage_status, UsageStatus::Partial);
        assert_eq!(acct.observed_tokens, Some(160));
        assert_eq!(acct.actual_tokens, None);
        assert_eq!(acct.capped_tokens, None);
        assert_eq!(acct.estimated_usd, None);
        assert_eq!(acct.retry_count, 1);
        assert!(!acct.cap_exceeded);
        assert_eq!(acct.container_cpu_secs, None);

        let worker = &acct.role_accounting["worker"];
        assert!(worker.usage_complete);
        assert_eq!(worker.actual_tokens, Some(160));
        assert_eq!(worker.cached_input_tokens, Some(60));
        assert_eq!(worker.reasoning_tokens, Some(10));
        assert_eq!(worker.cache_hit_ratio, Some(0.5));
        assert_eq!(worker.retry_count, 1);
        assert!(worker.estimated_usd.is_some());

        let reviewer = &acct.role_accounting["reviewer"];
        assert!(!reviewer.usage_complete);
        assert_eq!(reviewer.usage_status, UsageStatus::Unknown);
        assert_eq!(reviewer.missing_usage_count, 1);
        assert_eq!(reviewer.actual_tokens, None);
        assert_eq!(reviewer.estimated_usd, None);
    }

    #[test]
    fn absorb_run_jsonl_handles_untagged_top_level_summary_without_double_counting() {
        // Exact untagged top-level JSON shape emitted by real `epsilon run --json`.
        let untagged_summary = json!({
            "accepted": true,
            "mode": "normal",
            "session_id": "sess-123",
            "was_running": false,
            "summary": {
                "cancelled": false,
                "final_state": "idle",
                "model_turns": 2,
                "tool_calls_executed": 1,
                "tool_calls_skipped": 0,
                "total_usage": {
                    "prompt_tokens": 300,
                    "output_tokens": 90,
                    "cached_tokens": 120,
                    "thought_tokens": 15,
                    "total_tokens": 390
                }
            }
        });

        // Case 1: Standalone untagged summary frame (no preceding event frames).
        let mut t1 = ExtractedTelemetry {
            model_name: Some("gpt-5".to_owned()),
            ..ExtractedTelemetry::default()
        };
        t1.absorb_run_jsonl(std::slice::from_ref(&untagged_summary), "coordinator");
        let a1 = t1.build_accounting(100);
        assert!(a1.usage_complete);
        assert_eq!(a1.actual_tokens, Some(390));
        assert_eq!(a1.cached_input_tokens, Some(120));
        assert_eq!(a1.reasoning_tokens, Some(15));
        assert_eq!(t1.total_turns(), 2);
        assert_eq!(t1.total_tool_calls(), 1);

        // Case 2: Preceding per-turn event frames + untagged summary frame -> ZERO double-counting!
        let mut t2 = ExtractedTelemetry {
            model_name: Some("gpt-5".to_owned()),
            ..ExtractedTelemetry::default()
        };
        t2.absorb_run_jsonl(
            &[
                json!({
                    "event": {
                        "type": "tool_started",
                        "session_id": "sess-123",
                        "call": { "arguments": { "command": "echo ok" } }
                    }
                }),
                json!({
                    "event": {
                        "type": "turn_completed",
                        "session_id": "sess-123",
                        "usage": {
                            "prompt_tokens": 140,
                            "output_tokens": 50,
                            "cached_tokens": 40,
                            "thought_tokens": 10,
                            "total_tokens": 190
                        }
                    }
                }),
                json!({
                    "event": {
                        "type": "turn_completed",
                        "session_id": "sess-123",
                        "usage": {
                            "prompt_tokens": 160,
                            "output_tokens": 40,
                            "cached_tokens": 80,
                            "thought_tokens": 5,
                            "total_tokens": 200
                        }
                    }
                }),
                untagged_summary,
            ],
            "coordinator",
        );
        let a2 = t2.build_accounting(100);
        assert!(a2.usage_complete);
        assert_eq!(a2.actual_tokens, Some(390));
        assert_eq!(a2.cached_input_tokens, Some(120));
        assert_eq!(a2.reasoning_tokens, Some(15));
        assert_eq!(t2.total_turns(), 2);
        assert_eq!(t2.total_tool_calls(), 1);
    }

    #[test]
    fn missing_counters_and_missing_session_entries_never_zero_fill() {
        let mut t = ExtractedTelemetry {
            model_name: Some("gpt-5".to_owned()),
            ..ExtractedTelemetry::default()
        };
        // Partial usage object missing `output_tokens` must mark usage incomplete, not zero-fill!
        t.absorb_run_jsonl(
            &[json!({
                "event": {
                    "type": "turn_completed",
                    "session_id": "sess-p",
                    "usage": {
                        "prompt_tokens": 100,
                        "total_tokens": 100
                    }
                }
            })],
            "worker",
        );
        // Session open response missing `entries` must also mark missing usage!
        t.absorb_session_open_json(&json!({ "session_id": "sess-r" }), "reviewer");

        let acct = t.build_accounting(50);
        assert!(!acct.usage_complete);
        assert_eq!(acct.missing_usage_count, 2);
        assert_eq!(acct.actual_tokens, None);
        assert_eq!(acct.estimated_usd, None);
        assert_eq!(acct.observed_tokens, Some(100));
        assert!(!acct.role_accounting["worker"].usage_complete);
        assert!(!acct.role_accounting["reviewer"].usage_complete);
    }

    #[test]
    fn extended_mock_cache_writes_saturate_per_role() {
        let max_toml_integer = i64::MAX as u64;
        for (first, expected) in [(0, u64::MAX - 1), (1, u64::MAX), (2, u64::MAX)] {
            let mut metrics = ExtendedMockMetrics::default();
            for tokens in [first, max_toml_integer, max_toml_integer] {
                metrics.record_cache_write("worker".to_owned(), tokens);
            }
            metrics.record_cache_write("reviewer".to_owned(), 1);
            assert_eq!(metrics.cache_write_by_role["worker"], expected);
            assert_eq!(metrics.cache_write_by_role["reviewer"], 1);
        }
    }

    fn extended_mock_rules(workflow: &str) -> Vec<ExtendedMockRule> {
        let traj = serde_json::from_value(json!({
            "workflow": workflow,
            "mock_replies": [
                {"retry_before_success": 1, "cache_write_tokens": 20},
                {"role": "reviewer"},
                {"role": "coordinator"},
                {"role": "worker"}
            ]
        }))
        .unwrap();
        ExtendedTrajectoryMockServer::rules(&traj)
    }

    #[test]
    fn extended_mock_single_worker_ignores_role_mentions() {
        for workflow in ["single", "compaction", "background", "budget", "steer"] {
            let rules = extended_mock_rules(workflow);
            for body in [
                "ask the reviewer",
                "ask the coordinator",
                "FRESH_REVIEW",
                "COORD_",
            ] {
                assert_eq!(
                    infer_role_from_body(rules[0].role.as_deref(), body),
                    "worker",
                    "{workflow}: {body}"
                );
            }
        }
    }

    #[test]
    fn extended_mock_preserves_explicit_roles() {
        for workflow in ["single", "swarm"] {
            let rules = extended_mock_rules(workflow);
            assert_eq!(rules[1].role.as_deref(), Some("reviewer"));
            assert_eq!(rules[2].role.as_deref(), Some("coordinator"));
            assert_eq!(rules[3].role.as_deref(), Some("worker"));
        }
    }

    #[test]
    fn extended_mock_preserves_body_fallback_for_other_workflows() {
        for workflow in ["swarm", "unsupported"] {
            let rules = extended_mock_rules(workflow);
            let hint = rules[0].role.as_deref();
            assert_eq!(infer_role_from_body(hint, "FRESH_REVIEW"), "reviewer");
            assert_eq!(infer_role_from_body(hint, "COORD_"), "coordinator");
            assert_eq!(infer_role_from_body(hint, "ordinary prompt"), "worker");
        }
    }

    #[test]
    fn role_classification_never_misclassifies_reviewers() {
        assert_eq!(classify_swarm_member_role("coordinator"), "coordinator");
        assert_eq!(classify_swarm_member_role("reviewer"), "reviewer");
        assert_eq!(
            classify_swarm_member_role("reviewer-correctness"),
            "reviewer"
        );
        assert_eq!(classify_swarm_member_role("fresh-review"), "reviewer");
        assert_eq!(classify_swarm_member_role("worker-math"), "worker");
        assert_eq!(classify_swarm_member_role("maker-eval"), "worker");
    }

    #[test]
    fn over_usd_cap_sets_cap_exceeded_even_when_within_token_cap() {
        let mut t = ExtractedTelemetry {
            model_name: Some("gpt-5".to_owned()),
            effective_token_cap: Some(100_000),
            effective_usd_cap: Some(0.0005),
            ..ExtractedTelemetry::default()
        };
        // 1000 input ($0.00125) + 100 output ($0.00100) = $0.00225 > $0.0005,
        // while total_tokens = 1100 <= token_cap = 100_000!
        t.absorb_run_jsonl(
            &[json!({
                "event": {
                    "type": "turn_completed",
                    "session_id": "sess-usd",
                    "usage": {
                        "prompt_tokens": 1000,
                        "output_tokens": 100,
                        "cached_tokens": 0,
                        "thought_tokens": 0,
                        "total_tokens": 1100
                    }
                }
            })],
            "worker",
        );

        let acct = t.build_accounting(100);
        assert!(acct.usage_complete);
        assert_eq!(acct.actual_tokens, Some(1100));
        assert_eq!(acct.token_cap, Some(100_000));
        assert_eq!(acct.estimated_usd, Some(0.00225));
        assert_eq!(acct.usd_cap, Some(0.0005));
        assert_eq!(acct.usd_cap_exceeded, Some(true));
        assert_eq!(acct.usd_cap_status, Some(UsdCapStatus::Exceeded));
        assert!(
            acct.cap_exceeded,
            "cap_exceeded MUST be true when usd_cap is exceeded even if token_cap is not"
        );
    }

    #[test]
    fn unknown_usd_against_usd_cap_stays_unknown_and_never_reports_within_cap() {
        // 1. Missing usage with observed spend under usd_cap -> usd_cap_exceeded = None, status = Unknown.
        let mut partial_under = ExtractedTelemetry {
            model_name: Some("gpt-5".to_owned()),
            effective_token_cap: Some(10_000),
            effective_usd_cap: Some(0.05),
            ..ExtractedTelemetry::default()
        };
        partial_under.absorb_run_jsonl(
            &[
                json!({
                    "event": {
                        "type": "turn_completed",
                        "session_id": "s1",
                        "usage": {
                            "prompt_tokens": 100,
                            "output_tokens": 50,
                            "cached_tokens": 0,
                            "thought_tokens": 0,
                            "total_tokens": 150
                        }
                    }
                }),
                json!({
                    "event": {
                        "type": "turn_completed",
                        "session_id": "s1",
                        "usage": null
                    }
                }),
            ],
            "worker",
        );
        let a_under = partial_under.build_accounting(80);
        assert!(!a_under.usage_complete);
        assert_eq!(a_under.estimated_usd, None);
        assert_eq!(a_under.usd_cap, Some(0.05));
        assert_eq!(a_under.usd_cap_exceeded, None);
        assert_eq!(a_under.usd_cap_status, Some(UsdCapStatus::Unknown));
        assert!(!a_under.cap_exceeded);

        // 2. Missing usage where ALREADY-observed partial spend exceeds usd_cap -> cap_exceeded = true,
        //    usd_cap_status = Exceeded, while estimated_usd STILL remains None!
        let mut partial_over = ExtractedTelemetry {
            model_name: Some("gpt-5".to_owned()),
            effective_token_cap: Some(100_000),
            effective_usd_cap: Some(0.0005),
            ..ExtractedTelemetry::default()
        };
        partial_over.absorb_run_jsonl(
            &[
                json!({
                    "event": {
                        "type": "turn_completed",
                        "session_id": "s2",
                        "usage": {
                            "prompt_tokens": 1000,
                            "output_tokens": 100,
                            "cached_tokens": 0,
                            "thought_tokens": 0,
                            "total_tokens": 1100
                        }
                    }
                }),
                json!({
                    "event": {
                        "type": "turn_completed",
                        "session_id": "s2",
                        "usage": null
                    }
                }),
            ],
            "worker",
        );
        let a_over = partial_over.build_accounting(80);
        assert!(!a_over.usage_complete);
        assert_eq!(a_over.estimated_usd, None);
        assert_eq!(a_over.usd_cap_exceeded, Some(true));
        assert_eq!(a_over.usd_cap_status, Some(UsdCapStatus::Exceeded));
        assert!(a_over.cap_exceeded);

        // 3. Unpriced/unknown model with usd_cap -> usd_cap_exceeded = None, status = Unknown.
        let mut unpriced = ExtractedTelemetry {
            model_name: Some("custom-unpriced-model".to_owned()),
            effective_usd_cap: Some(0.10),
            ..ExtractedTelemetry::default()
        };
        unpriced.absorb_run_jsonl(
            &[json!({
                "event": {
                    "type": "turn_completed",
                    "session_id": "s3",
                    "usage": {
                        "prompt_tokens": 100,
                        "output_tokens": 50,
                        "cached_tokens": 0,
                        "thought_tokens": 0,
                        "total_tokens": 150
                    }
                }
            })],
            "worker",
        );
        let a_unpriced = unpriced.build_accounting(50);
        assert!(a_unpriced.usage_complete);
        assert_eq!(a_unpriced.estimated_usd, None);
        assert_eq!(a_unpriced.usd_cap_exceeded, None);
        assert_eq!(a_unpriced.usd_cap_status, Some(UsdCapStatus::Unknown));
    }

    #[test]
    fn session_open_tail_page_has_more_marks_incomplete_while_preserving_observed_lower_bounds() {
        let mut t = ExtractedTelemetry {
            model_name: Some("gpt-5".to_owned()),
            effective_token_cap: Some(10_000),
            effective_usd_cap: Some(0.05),
            ..ExtractedTelemetry::default()
        };
        // Real daemon tail-page shape emitted by `rpc_session.rs` when full tree exceeds budget.
        t.absorb_session_open_json(
            &json!({
                "entries": [
                    {
                        "id": "entry-004",
                        "kind": {
                            "type": "assistant_turn",
                            "usage": {
                                "prompt_tokens": 200,
                                "cached_tokens": 50,
                                "thought_tokens": 15,
                                "output_tokens": 60,
                                "total_tokens": 260
                            },
                            "parts": []
                        }
                    }
                ],
                "total_entries": 4,
                "returned_entries": 1,
                "has_more": true,
                "truncated_by_bytes": false,
                "next_before_id": "entry-004"
            }),
            "worker",
        );

        assert!(!t.is_usage_complete());
        let acct = t.build_accounting(100);
        assert!(!acct.usage_complete);
        assert_eq!(acct.usage_status, UsageStatus::Partial);
        assert_eq!(acct.missing_usage_count, 1);

        // Observed lower bounds MUST be preserved honestly.
        assert_eq!(t.total_turns(), 1);
        assert_eq!(t.total_prompt_tokens(), 200);
        assert_eq!(t.total_output_tokens(), 60);
        assert_eq!(acct.observed_tokens, Some(260));
        assert_eq!(acct.observed_cached_input_tokens, Some(50));
        assert_eq!(acct.observed_reasoning_tokens, Some(15));

        // Complete-only fields and cap verdict MUST remain unknown, never within-cap.
        assert_eq!(acct.actual_tokens, None);
        assert_eq!(acct.capped_tokens, None);
        assert_eq!(acct.cached_input_tokens, None);
        assert_eq!(acct.reasoning_tokens, None);
        assert_eq!(acct.cache_hit_ratio, None);
        assert_eq!(acct.estimated_usd, None);
        assert_eq!(acct.usd_cap_exceeded, None);
        assert_eq!(acct.usd_cap_status, Some(UsdCapStatus::Unknown));
        assert!(!acct.cap_exceeded);

        let worker = &acct.role_accounting["worker"];
        assert!(!worker.usage_complete);
        assert_eq!(worker.usage_status, UsageStatus::Partial);
        assert_eq!(worker.turns, 1);
        assert_eq!(worker.observed_tokens, 260);
        assert_eq!(worker.actual_tokens, None);
        assert_eq!(worker.estimated_usd, None);
    }

    #[test]
    fn session_open_truncated_by_bytes_marks_incomplete_and_never_within_cap() {
        let mut t = ExtractedTelemetry {
            model_name: Some("gpt-5".to_owned()),
            effective_token_cap: Some(5_000),
            effective_usd_cap: Some(0.05),
            ..ExtractedTelemetry::default()
        };
        t.absorb_session_open_json(
            &json!({
                "entries": [
                    {
                        "id": "entry-002",
                        "kind": {
                            "type": "assistant_turn",
                            "usage": {
                                "prompt_tokens": 100,
                                "output_tokens": 40,
                                "total_tokens": 140
                            },
                            "parts": []
                        }
                    }
                ],
                "has_more": false,
                "truncated_by_bytes": true
            }),
            "worker",
        );

        assert!(!t.is_usage_complete());
        let acct = t.build_accounting(75);
        assert!(!acct.usage_complete);
        assert_eq!(acct.usage_status, UsageStatus::Partial);
        assert_eq!(acct.missing_usage_count, 1);
        assert_eq!(acct.observed_tokens, Some(140));
        assert_eq!(acct.actual_tokens, None);
        assert_eq!(acct.capped_tokens, None);
        assert_eq!(acct.estimated_usd, None);
        assert_eq!(acct.usd_cap_exceeded, None);
        assert_eq!(acct.usd_cap_status, Some(UsdCapStatus::Unknown));
        assert_ne!(acct.usd_cap_status, Some(UsdCapStatus::WithinCap));
        assert!(!acct.role_accounting["worker"].usage_complete);
    }

    #[test]
    fn session_open_zero_entry_page_with_cursor_and_has_more_is_incomplete() {
        let mut t = ExtractedTelemetry {
            model_name: Some("gpt-5".to_owned()),
            effective_token_cap: Some(1_000),
            effective_usd_cap: Some(0.05),
            ..ExtractedTelemetry::default()
        };
        t.absorb_session_open_json(
            &json!({
                "entries": [],
                "total_entries": 3,
                "returned_entries": 0,
                "has_more": true,
                "truncated_by_bytes": false,
                "next_before_id": "entry-003"
            }),
            "worker",
        );

        assert!(!t.is_usage_complete());
        let acct = t.build_accounting(50);
        assert!(!acct.usage_complete);
        assert_eq!(acct.usage_status, UsageStatus::Unknown);
        assert_eq!(acct.missing_usage_count, 1);
        assert_eq!(t.total_turns(), 0);
        assert_eq!(acct.observed_tokens, Some(0));
        assert_eq!(acct.actual_tokens, None);
        assert_eq!(acct.capped_tokens, None);
        assert_eq!(acct.estimated_usd, None);
        assert_eq!(acct.usd_cap_exceeded, None);
        assert_eq!(acct.usd_cap_status, Some(UsdCapStatus::Unknown));
        assert_ne!(acct.usd_cap_status, Some(UsdCapStatus::WithinCap));
        assert!(!acct.cap_exceeded);
        assert!(!acct.role_accounting["worker"].usage_complete);
        assert_eq!(
            acct.role_accounting["worker"].usage_status,
            UsageStatus::Unknown
        );
    }

    #[test]
    fn session_open_truncated_early_expensive_turn_under_cap_unknown_over_cap_exceeds() {
        // 1. Real default-unfiltered coordinator session truncation shape reproduced on orcrist:
        //    first page returns 537 of 560 entries with BOTH `has_more = true` and
        //    `truncated_by_bytes = true` (omitting earlier turns, e.g. +11 turns / +323,142
        //    tokens that would exceed `max_tokens` and `usd_cap`). Observed tail totals sit below
        //    both caps, so accounting MUST stay incomplete/unknown and NEVER report `WithinCap`.
        let mut under = ExtractedTelemetry {
            model_name: Some("gpt-5".to_owned()),
            effective_token_cap: Some(250_000),
            effective_usd_cap: Some(0.05),
            ..ExtractedTelemetry::default()
        };
        let mut page_entries = Vec::with_capacity(537);
        for idx in 24..560 {
            page_entries.push(json!({
                "id": format!("entry-{idx:03}"),
                "kind": {
                    "type": "tool_result",
                    "is_error": false
                }
            }));
        }
        page_entries.push(json!({
            "id": "entry-560",
            "kind": {
                "type": "assistant_turn",
                "usage": {
                    "prompt_tokens": 100,
                    "output_tokens": 50,
                    "total_tokens": 150
                },
                "parts": []
            }
        }));
        assert_eq!(page_entries.len(), 537);
        under.absorb_session_open_json(
            &json!({
                "entries": page_entries,
                "total_entries": 560,
                "returned_entries": 537,
                "has_more": true,
                "truncated_by_bytes": true,
                "next_before_id": "entry-024",
                "latest_seq": 560
            }),
            "coordinator",
        );
        assert!(!under.is_usage_complete());
        let a_under = under.build_accounting(90);
        assert!(!a_under.usage_complete);
        assert_eq!(a_under.usage_status, UsageStatus::Partial);
        assert_eq!(a_under.missing_usage_count, 1);
        assert_eq!(a_under.observed_tokens, Some(150));
        assert_eq!(a_under.actual_tokens, None);
        assert_eq!(a_under.capped_tokens, None);
        assert_eq!(a_under.estimated_usd, None);
        assert_eq!(a_under.usd_cap_exceeded, None);
        assert_eq!(a_under.usd_cap_status, Some(UsdCapStatus::Unknown));
        assert_ne!(a_under.usd_cap_status, Some(UsdCapStatus::WithinCap));
        assert!(!a_under.cap_exceeded);
        assert!(!a_under.role_accounting["coordinator"].usage_complete);

        // 2. Observed partial lower bound ALREADY exceeds `usd_cap` ($0.00225 > $0.0005):
        //    MUST still fail closed as Exceeded while keeping `usage_complete == false` and
        //    `estimated_usd == None`.
        let mut over_usd = ExtractedTelemetry {
            model_name: Some("gpt-5".to_owned()),
            effective_token_cap: Some(100_000),
            effective_usd_cap: Some(0.0005),
            ..ExtractedTelemetry::default()
        };
        over_usd.absorb_session_open_json(
            &json!({
                "entries": [
                    {
                        "id": "entry-005",
                        "kind": {
                            "type": "assistant_turn",
                            "usage": {
                                "prompt_tokens": 1000,
                                "output_tokens": 100,
                                "total_tokens": 1100
                            },
                            "parts": []
                        }
                    }
                ],
                "total_entries": 5,
                "returned_entries": 1,
                "has_more": true,
                "truncated_by_bytes": true,
                "next_before_id": "entry-005"
            }),
            "worker",
        );
        let a_over_usd = over_usd.build_accounting(90);
        assert!(!a_over_usd.usage_complete);
        assert_eq!(a_over_usd.observed_tokens, Some(1100));
        assert_eq!(a_over_usd.actual_tokens, None);
        assert_eq!(a_over_usd.estimated_usd, None);
        assert_eq!(a_over_usd.usd_cap_exceeded, Some(true));
        assert_eq!(a_over_usd.usd_cap_status, Some(UsdCapStatus::Exceeded));
        assert!(a_over_usd.cap_exceeded);

        // 3. Observed partial lower bound ALREADY exceeds `token_cap` (600 > 500) while
        //    observed USD sits under `usd_cap`: `cap_exceeded` MUST still trigger true while
        //    `usd_cap_status` stays `Unknown` and `usage_complete` stays `false`.
        let mut over_tokens = ExtractedTelemetry {
            model_name: Some("gpt-5".to_owned()),
            effective_token_cap: Some(500),
            effective_usd_cap: Some(1.0),
            ..ExtractedTelemetry::default()
        };
        over_tokens.absorb_session_open_json(
            &json!({
                "entries": [
                    {
                        "id": "entry-005",
                        "kind": {
                            "type": "assistant_turn",
                            "usage": {
                                "prompt_tokens": 400,
                                "output_tokens": 200,
                                "total_tokens": 600
                            },
                            "parts": []
                        }
                    }
                ],
                "has_more": true
            }),
            "worker",
        );
        let a_over_tokens = over_tokens.build_accounting(90);
        assert!(!a_over_tokens.usage_complete);
        assert_eq!(a_over_tokens.observed_tokens, Some(600));
        assert_eq!(a_over_tokens.actual_tokens, None);
        assert_eq!(a_over_tokens.capped_tokens, None);
        assert_eq!(a_over_tokens.estimated_usd, None);
        assert_eq!(a_over_tokens.usd_cap_exceeded, None);
        assert_eq!(a_over_tokens.usd_cap_status, Some(UsdCapStatus::Unknown));
        assert!(a_over_tokens.cap_exceeded);
    }

    #[test]
    fn session_open_malformed_pagination_flags_fail_closed_with_lower_bounds() {
        let turn_entry = json!({
            "id": "entry-001",
            "kind": {
                "type": "assistant_turn",
                "usage": {
                    "prompt_tokens": 120,
                    "output_tokens": 30,
                    "total_tokens": 150
                },
                "parts": []
            }
        });

        let malformed_payloads = vec![
            json!({ "entries": [&turn_entry], "has_more": "false" }),
            json!({ "entries": [&turn_entry], "has_more": 0 }),
            json!({ "entries": [&turn_entry], "has_more": null }),
            json!({ "entries": [&turn_entry], "truncated_by_bytes": "no" }),
            json!({ "entries": [&turn_entry], "truncated_by_bytes": 1 }),
            json!({ "entries": [&turn_entry], "truncated_by_bytes": null }),
            json!({ "entries": [&turn_entry], "next_before_id": 42 }),
            json!({ "entries": [&turn_entry], "returned_entries": "1" }),
            json!({
                "entries": [&turn_entry],
                "total_entries": 3,
                "returned_entries": 1,
                "has_more": false,
                "truncated_by_bytes": false
            }),
        ];

        for (idx, payload) in malformed_payloads.iter().enumerate() {
            let mut t = ExtractedTelemetry {
                model_name: Some("gpt-5".to_owned()),
                effective_token_cap: Some(10_000),
                effective_usd_cap: Some(0.05),
                ..ExtractedTelemetry::default()
            };
            t.absorb_session_open_json(payload, "worker");

            assert!(
                !t.is_usage_complete(),
                "malformed payload #{idx} MUST fail closed as incomplete"
            );
            let acct = t.build_accounting(60);
            assert!(!acct.usage_complete, "case #{idx}");
            assert_eq!(acct.usage_status, UsageStatus::Partial, "case #{idx}");
            assert_eq!(acct.missing_usage_count, 1, "case #{idx}");
            assert_eq!(
                t.total_turns(),
                1,
                "case #{idx} must preserve observed turns"
            );
            assert_eq!(
                acct.observed_tokens,
                Some(150),
                "case #{idx} must preserve observed lower-bound tokens"
            );
            assert_eq!(acct.actual_tokens, None, "case #{idx}");
            assert_eq!(acct.capped_tokens, None, "case #{idx}");
            assert_eq!(acct.estimated_usd, None, "case #{idx}");
            assert_eq!(acct.usd_cap_exceeded, None, "case #{idx}");
            assert_eq!(
                acct.usd_cap_status,
                Some(UsdCapStatus::Unknown),
                "case #{idx}"
            );
        }
    }

    #[test]
    fn session_open_legacy_and_untruncated_controls_remain_complete() {
        let turn_entry = json!({
            "id": "entry-001",
            "kind": {
                "type": "assistant_turn",
                "usage": {
                    "prompt_tokens": 100,
                    "output_tokens": 50,
                    "total_tokens": 150
                },
                "parts": []
            }
        });

        // 1. Legacy untruncated control omitting `has_more` / `truncated_by_bytes`.
        let mut legacy = ExtractedTelemetry {
            model_name: Some("gpt-5".to_owned()),
            effective_token_cap: Some(1_000),
            effective_usd_cap: Some(0.05),
            ..ExtractedTelemetry::default()
        };
        legacy.absorb_session_open_json(&json!({ "entries": [&turn_entry] }), "worker");
        assert!(legacy.is_usage_complete());
        let a_legacy = legacy.build_accounting(50);
        assert!(a_legacy.usage_complete);
        assert_eq!(a_legacy.usage_status, UsageStatus::Complete);
        assert_eq!(a_legacy.missing_usage_count, 0);
        assert_eq!(a_legacy.observed_tokens, Some(150));
        assert_eq!(a_legacy.actual_tokens, Some(150));
        assert_eq!(a_legacy.capped_tokens, Some(150));
        assert_eq!(a_legacy.estimated_usd, Some(0.000625));
        assert_eq!(a_legacy.usd_cap_exceeded, Some(false));
        assert_eq!(a_legacy.usd_cap_status, Some(UsdCapStatus::WithinCap));
        assert!(!a_legacy.cap_exceeded);
        assert!(a_legacy.role_accounting["worker"].usage_complete);

        // 2. Modern untruncated control with explicit `has_more: false, truncated_by_bytes: false`.
        let mut modern = ExtractedTelemetry {
            model_name: Some("gpt-5".to_owned()),
            effective_token_cap: Some(1_000),
            effective_usd_cap: Some(0.05),
            ..ExtractedTelemetry::default()
        };
        modern.absorb_session_open_json(
            &json!({
                "entries": [&turn_entry],
                "total_entries": 1,
                "returned_entries": 1,
                "has_more": false,
                "truncated_by_bytes": false,
                "next_before_id": null
            }),
            "worker",
        );
        assert!(modern.is_usage_complete());
        let a_modern = modern.build_accounting(50);
        assert!(a_modern.usage_complete);
        assert_eq!(a_modern.usage_status, UsageStatus::Complete);
        assert_eq!(a_modern.missing_usage_count, 0);
        assert_eq!(a_modern.observed_tokens, Some(150));
        assert_eq!(a_modern.actual_tokens, Some(150));
        assert_eq!(a_modern.capped_tokens, Some(150));
        assert_eq!(a_modern.estimated_usd, Some(0.000625));
        assert_eq!(a_modern.usd_cap_exceeded, Some(false));
        assert_eq!(a_modern.usd_cap_status, Some(UsdCapStatus::WithinCap));
        assert!(!a_modern.cap_exceeded);
        assert!(a_modern.role_accounting["worker"].usage_complete);
    }

    fn wait_target(name: &str) -> SwarmWaitTarget {
        SwarmWaitTarget {
            name: name.to_owned(),
            session_id: format!("sess-{name}"),
            turn_seq: 0,
            end_entry_id: None,
        }
    }

    fn completed_wait(name: &str, seq: u64) -> Value {
        let sid = format!("sess-{name}");
        json!({
            "swarm_id": "test", "settled": true, "timed_out": false, "any_faulted": false,
            "members": [{
                "name": name, "session_id": sid, "state": "waiting", "ephemeral": false,
                "faulted": false, "error": null, "branch": null,
                "last_settled": {
                    "session_id": sid, "turn_seq": seq, "turn_id": format!("{sid}:turn-{seq}"),
                    "outcome": "completed", "faulted": false, "settled_at_ms": seq,
                    "end_entry_id": format!("entry-{seq}"),
                }
            }]
        })
    }

    #[test]
    fn swarm_wait_requires_exact_spawned_members_and_sessions() {
        let mut telemetry = ExtractedTelemetry::default();
        let mut result = completed_wait("worker-b", 1);
        let other = completed_wait("worker-a", 1);
        let b = record_swarm_target(&mut telemetry, "worker-b", &result).unwrap();
        assert!(record_swarm_target(&mut telemetry, "worker-a", &result).is_err());
        assert!(record_swarm_target(&mut telemetry, "worker-b", &result).is_err());
        let a = record_swarm_target(&mut telemetry, "worker-a", &other).unwrap();
        result["members"][0]["state"] = json!("stopped");
        result["members"]
            .as_array_mut()
            .unwrap()
            .push(other["members"][0].clone());
        validate_swarm_wait(&result.to_string(), "test", &mut [a, b]).unwrap();

        let rejects = |value: &Value| {
            assert!(
                validate_swarm_wait(
                    &value.to_string(),
                    "test",
                    &mut [wait_target("worker-a"), wait_target("worker-b")]
                )
                .is_err()
            );
        };
        rejects(&other);
        let mut extra = result.clone();
        extra["members"]
            .as_array_mut()
            .unwrap()
            .push(other["members"][0].clone());
        rejects(&extra);
        let mut duplicate = result.clone();
        duplicate["members"][0] = other["members"][0].clone();
        rejects(&duplicate);
        result["members"][0]["session_id"] = json!("other");
        result["members"][0]["last_settled"]["session_id"] = json!("other");
        result["members"][0]["last_settled"]["turn_id"] = json!("other:turn-1");
        rejects(&result);
    }

    #[test]
    fn swarm_wait_rejects_malformed_or_contradictory_completion() {
        let check = |raw: &str| validate_swarm_wait(raw, "test", &mut [wait_target("reviewer")]);
        assert!(check("{").is_err());
        let valid = completed_wait("reviewer", 1);
        for (path, value) in [
            ("/swarm_id", json!("other")),
            ("/settled", json!(false)),
            ("/timed_out", json!(true)),
            ("/any_faulted", json!(true)),
            ("/any_faulted", json!("false")),
            ("/members/0/state", json!("working")),
            ("/members/0/state", json!("killed")),
            ("/members/0/state", json!("unknown")),
            ("/members/0/ephemeral", json!(true)),
            ("/members/0/faulted", json!(true)),
            ("/members/0/error", json!("error")),
            ("/members/0/last_settled", Value::Null),
            ("/members/0/last_settled/session_id", json!("other")),
            ("/members/0/last_settled/turn_id", json!("other:turn-1")),
            ("/members/0/last_settled/faulted", json!(true)),
            ("/members/0/last_settled/outcome", json!("cancelled")),
            ("/members/0/last_settled/outcome", json!("faulted")),
        ] {
            let mut bad = valid.clone();
            *bad.pointer_mut(path).unwrap() = value;
            assert!(check(&bad.to_string()).is_err(), "{bad}");
        }
        let mut missing = valid.clone();
        missing.as_object_mut().unwrap().remove("any_faulted");
        assert!(check(&missing.to_string()).is_err());
        let mut bad = valid;
        bad["members"][0]["last_settled"]["error"] = json!("error");
        assert!(check(&bad.to_string()).is_err());
        bad["any_faulted"] = json!(true);
        bad["members"][0]["faulted"] = json!(true);
        bad["members"][0]["error"] = json!("error");
        bad["members"][0]["last_settled"]["outcome"] = json!("faulted");
        bad["members"][0]["last_settled"]["faulted"] = json!(true);
        assert!(check(&bad.to_string()).unwrap_err().contains("reviewer"));
    }

    #[test]
    fn swarm_wait_requires_a_new_turn_after_the_fix_prompt() {
        let mut worker = [wait_target("worker")];
        let first = completed_wait("worker", 1).to_string();
        validate_swarm_wait(&first, "test", &mut worker).unwrap();
        assert!(validate_swarm_wait(&first, "test", &mut worker).is_err());
        let next = completed_wait("worker", 2).to_string();
        validate_swarm_wait(&next, "test", &mut worker).unwrap();
    }

    #[test]
    fn swarm_wait_accepts_recovery_without_requiring_usage() {
        let mut result = completed_wait("reviewer", 2);
        let check =
            |v: &Value| validate_swarm_wait(&v.to_string(), "test", &mut [wait_target("reviewer")]);
        check(&result).unwrap();
        result["members"][0]["last_settled"]["last_fault"] = json!({
            "session_id": "sess-reviewer", "turn_seq": 1, "turn_id": "sess-reviewer:turn-1",
            "error": "previous error", "settled_at_ms": 1,
        });
        check(&result).unwrap();
        let fault = &mut result["members"][0]["last_settled"]["last_fault"];
        fault["turn_seq"] = json!(2);
        fault["turn_id"] = json!("sess-reviewer:turn-2");
        assert!(check(&result).is_err());
    }

    #[test]
    fn swarm_fix_prompt_is_one_literal_board_argument() {
        use crate::commands::{BoardArgs, BoardCommands, Commands, parse_cli_from};

        for prompt in ["--help", "--urgent", "--", "-h", "", "  ", "fix\n@peer"] {
            let args = ["epsilon", "--local", "--no-autostart"]
                .into_iter()
                .chain(fix_post_args("test", "@worker", prompt));
            let cli = parse_cli_from(args).unwrap();
            let Some(Commands::Board(BoardArgs {
                json: true,
                command:
                    BoardCommands::Post {
                        message,
                        to,
                        urgent: false,
                        ..
                    },
            })) = cli.command
            else {
                panic!("unexpected command for {prompt:?}");
            };
            assert_eq!(message, [prompt]);
            assert_eq!(to, ["@worker"]);
        }
    }

    fn fix_receipt(prompt: &str) -> Value {
        let msg = json!({
            "swarm_id": "test", "seq": 3, "op_id": "op-fix", "ts_ms": 3,
            "from": "coordinator", "body": prompt,
            "mentions": epsilon_core::parse_mentions(prompt, &["worker".to_owned()]),
        });
        json!({
            "entry": msg, "message": msg,
            "wake_ups": [{
                "member": "worker", "session_id": "sess-worker", "new_state": "working",
                "previous_state": "waiting", "delivery_mode": "wake_from_sleep",
                "unread_messages": [msg],
            }]
        })
    }

    #[test]
    fn swarm_fix_requires_the_posted_message_in_the_target_session_wake() {
        let target = wait_target("worker");
        let check = |v: &Value| validate_fix_post(&v.to_string(), "test", &target, "--help");
        let valid = fix_receipt("--help");
        check(&valid).unwrap();
        assert!(validate_fix_post("usage", "test", &target, "--help").is_err());
        for prompt in ["", "  "] {
            assert!(
                validate_fix_post(&fix_receipt(prompt).to_string(), "test", &target, prompt)
                    .is_err()
            );
        }
        for (path, value) in [
            ("/message/from", json!("reviewer")),
            ("/message/swarm_id", json!("other")),
            ("/message/body", json!("different")),
            ("/message/mentions", json!([])),
            ("/entry/op_id", json!("other")),
            ("/wake_ups", json!([])),
            ("/wake_ups/0/member", json!("other")),
            ("/wake_ups/0/session_id", json!("other")),
            ("/wake_ups/0/new_state", json!("waiting")),
            ("/wake_ups/0/previous_state", json!("working")),
            ("/wake_ups/0/delivery_mode", json!("queue_steer")),
            ("/wake_ups/0/unread_messages", json!([])),
            ("/wake_ups/0/unread_messages/0/seq", json!(1)),
            ("/wake_ups/0/unread_messages/0/op_id", json!("other")),
        ] {
            let mut bad = valid.clone();
            *bad.pointer_mut(path).unwrap() = value;
            assert!(check(&bad).is_err(), "{bad}");
        }
        let mut duplicate = valid.clone();
        duplicate["wake_ups"]
            .as_array_mut()
            .unwrap()
            .push(valid["wake_ups"][0].clone());
        assert!(check(&duplicate).is_err());
    }

    #[test]
    fn swarm_fix_rejects_a_replayed_board_receipt() {
        use std::io::Cursor;

        let receipt = fix_receipt("fix");
        let msg =
            validate_fix_post(&receipt.to_string(), "test", &wait_target("worker"), "fix").unwrap();
        let line = format!("{}\n", receipt["entry"]);
        let previous_end = line.len() as u64;
        confirm_fix_append(Cursor::new(line.as_bytes()), 0, &msg).unwrap();
        assert!(confirm_fix_append(Cursor::new(line.as_bytes()), previous_end, &msg).is_err());
    }

    #[test]
    fn swarm_fix_accepts_a_queued_wake_with_other_recipients() {
        let prompt = "fix for @peer";
        let mut receipt = fix_receipt(prompt);
        let mut peer = receipt["wake_ups"][0].clone();
        peer["member"] = json!("peer");
        peer["session_id"] = json!("sess-peer");
        receipt["wake_ups"][0]["previous_state"] = json!("working");
        receipt["wake_ups"][0]["delivery_mode"] = json!("queue_follow_up");
        receipt["wake_ups"].as_array_mut().unwrap().insert(0, peer);
        validate_fix_post(&receipt.to_string(), "test", &wait_target("worker"), prompt).unwrap();
    }

    #[test]
    fn swarm_fix_requires_the_matching_notice_before_the_settled_reply() {
        let mut worker = [wait_target("worker")];
        let msg =
            validate_fix_post(&fix_receipt("fix").to_string(), "test", &worker[0], "fix").unwrap();
        let info = json!({"swarm_id":"test", "agent_name":"worker", "session_id":"sess-worker"});
        let open = json!({
            "session":info, "meta":info, "active_branch":[
                {"id":"earlier", "kind":{"type":"system_notice","kind":"swarm_mention",
                    "source":"swarm:test/reviewer", "body":"[#2 from @reviewer] fix",
                    "metadata":{"swarm_id":"test","from":"reviewer","board_seq":"2"}}},
                {"id":"entry-2","parent_id":"earlier", "kind":{"type":"assistant_turn"}},
                {"id":"wake","parent_id":"entry-2", "kind":{"type":"system_notice","kind":"swarm_mention",
                    "source":"swarm:test/coordinator","body":"[#3 from @coordinator] fix",
                    "metadata":{"swarm_id":"test","from":"coordinator","board_seq":"3"}}},
                {"id":"entry-3","parent_id":"wake", "kind":{"type":"assistant_turn"}}
            ]
        });
        validate_swarm_wait(
            &completed_wait("worker", 2).to_string(),
            "test",
            &mut worker,
        )
        .unwrap();
        assert!(!completed_fix_turn(&open, &worker[0], &msg));
        validate_swarm_wait(
            &completed_wait("worker", 3).to_string(),
            "test",
            &mut worker,
        )
        .unwrap();
        assert!(completed_fix_turn(&open, &worker[0], &msg));
        for (path, value) in [
            ("/session/session_id", json!("other")),
            ("/meta/agent_name", json!("peer")),
            ("/meta/swarm_id", json!("other")),
            ("/active_branch/2/kind/metadata/board_seq", json!("2")),
            ("/active_branch/2/kind/metadata/from", json!("reviewer")),
            ("/active_branch/3/parent_id", json!("earlier")),
            ("/active_branch/3/kind/type", json!("tool_result")),
        ] {
            let mut bad = open.clone();
            *bad.pointer_mut(path).unwrap() = value;
            assert!(!completed_fix_turn(&bad, &worker[0], &msg), "{bad}");
        }
    }
}
