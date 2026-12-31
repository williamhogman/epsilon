//! Read-only, node-local observations for `epsilon agent status --activity` (proposed).
//! Each list is sampled separately. Never infer roster transitions from these reads.

use std::collections::{BTreeMap, BTreeSet};
use std::time::{Duration, UNIX_EPOCH};

use epsilon_daemon::{RpcClient, RpcClientError, SessionSummary};
use epsilon_proto::{
    AgentDisposition, AgentHealthSnapshot, AgentStatusBadge, MemberState, RpcError, SessionId,
    SwarmRoster, TaskId, TaskInfo, TaskState,
};
use serde::{Deserialize, de::DeserializeOwned};
use serde_json::{Value, json};

use super::{CliError, CliResult};
use crate::commands::daemon::format_utc_timestamp;

#[cfg(test)]
mod tests;

#[derive(Deserialize)]
struct HealthRow {
    session_id: SessionId,
    health: AgentHealthSnapshot,
    badge: AgentStatusBadge,
}

#[derive(Default)]
struct TaskSummary {
    running: BTreeSet<TaskId>,
    swarm_waits: BTreeSet<TaskId>,
    last_event: Option<u64>,
}

// Recognize a direct CLI invocation only. A script that mentions a wait,
// possibly in a comment or as an argument, tells us nothing about its phase.
fn is_swarm_wait(command: &str) -> bool {
    use crate::commands::Cli;
    use clap::Parser;

    let command = command.trim_matches([' ', '\t', '\r', '\n']);
    let words = command.split_ascii_whitespace();
    let is_canonical_wait = words.clone().take(2).eq(["epsilon", "wait"])
        || words.clone().take(3).eq(["epsilon", "agent", "wait"]);
    is_canonical_wait
        && command
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"-_,. =\t".contains(&b))
        && Cli::try_parse_from(words).is_ok()
}

fn rows<T: DeserializeOwned>(mut response: Value, key: &str) -> CliResult<Vec<T>> {
    // Missing or malformed lists must never look like an empty task list.
    let rows = response.get_mut(key).map(Value::take).unwrap_or_default();
    Ok(serde_json::from_value(rows)?)
}

pub(crate) async fn collect(client: &RpcClient, roster: &SwarmRoster) -> CliResult<Value> {
    let sessions = rows(client.call("session.list", json!({})).await?, "sessions")?;
    let tasks = rows(client.call("task.list", json!({})).await?, "tasks")?;
    // A single-session health lookup can synthesize an idle snapshot. Only use
    // the cached list, without requesting a fresh sample or opening sessions.
    let health = match client.call("agent.health", json!({})).await {
        Ok(value) => rows(value, "sessions")?,
        Err(RpcClientError::Rpc {
            code: RpcError::METHOD_NOT_FOUND,
            ..
        }) => Vec::new(),
        Err(err) => return Err(err.into()),
    };
    project(roster, sessions, tasks, health)
}

fn project(
    roster: &SwarmRoster,
    sessions: Vec<SessionSummary>,
    tasks: Vec<TaskInfo>,
    health: Vec<HealthRow>,
) -> CliResult<Value> {
    let mut by_session = BTreeMap::new();
    for session in sessions {
        if by_session
            .insert(session.session_id.clone(), session)
            .is_some()
        {
            return Err(CliError::Usage("duplicate session in session.list".into()));
        }
    }
    let mut seen_tasks = BTreeSet::new();
    let mut by_task = BTreeMap::<SessionId, TaskSummary>::new();
    for task in tasks {
        if !seen_tasks.insert(task.id.clone()) {
            return Err(CliError::Usage("duplicate task in task.list".into()));
        }
        let summary = by_task.entry(task.session_id).or_default();
        if matches!(task.state, TaskState::Running) {
            if task.finished_at_ms.is_some() {
                return Err(CliError::Usage("running task has a finish time".into()));
            }
            if is_swarm_wait(&task.command) {
                summary.swarm_waits.insert(task.id.clone());
            }
            summary.running.insert(task.id);
        }
        summary.last_event = summary
            .last_event
            .max(Some(task.started_at_ms))
            .max(task.finished_at_ms);
    }
    let mut by_health = BTreeMap::new();
    for item in health {
        let h = item.health;
        if item.session_id != h.session_id || by_health.contains_key(&item.session_id) {
            return Err(CliError::Usage("ambiguous session in agent.health".into()));
        }
        // The badge label, tool names, command lines and task logs can contain
        // arbitrary workspace content. Only project typed signals.
        by_health.insert(
            item.session_id,
            json!({
                "tone": item.badge.tone,
                "confidence": h.confidence,
                "completeness": h.completeness,
                "updated_at_ms": h.updated_at_ms,
                "elapsed_ms": h.elapsed_ms,
                "quiescent_ms": h.quiescent_ms,
                "task_id": h.task_id,
            }),
        );
    }

    let mut result = json!({});
    for (name, member) in &roster.members {
        if name != &member.name {
            return Err(CliError::Usage("inconsistent name in swarm.status".into()));
        }
        let sid = &member.session_id;
        let row = &mut result[name];
        match &member.disposition {
            Some(AgentDisposition::Waiting { reason }) => row["waiting_for"] = json!(reason),
            Some(AgentDisposition::Blocked { reason }) => row["blocked_on"] = json!(reason),
            _ => {}
        }
        if member.host_peer.is_some() {
            row["unavailable"] = json!("host_peer");
            continue;
        }
        let Some(session) = by_session.get(sid) else {
            row["unavailable"] = json!("session_not_listed");
            continue;
        };
        if session.swarm_id.as_ref() != Some(&roster.swarm_id)
            || session.agent_name.as_ref() != Some(name)
        {
            row["unavailable"] = json!("session_mismatch");
            continue;
        }
        let tasks = by_task.remove(sid).unwrap_or_default();
        row["session_state"] = json!(session.state);
        row["entries_count"] = json!(session.entries_count);
        row["head_id"] = json!(session.head_id);
        row["running_tasks"] = json!(tasks.running.len());
        row["running_task_ids"] = json!(tasks.running);
        row["swarm_wait_task_ids"] = json!(tasks.swarm_waits);
        row["last_task_event_ms"] = json!(tasks.last_event);
        row["last_health_sample"] = by_health.remove(sid).unwrap_or_default();
    }
    Ok(result)
}

fn timestamp(ms: u64) -> String {
    UNIX_EPOCH
        .checked_add(Duration::from_millis(ms))
        .map(format_utc_timestamp)
        .unwrap_or_else(|| format!("{ms}ms"))
}

pub(crate) fn render(row: &Value, state: MemberState) -> String {
    let mut parts = Vec::new();
    if let Some(wait) = row["waiting_for"]["wait_kind"].as_str() {
        parts.push(format!("waiting_for={wait}"));
    }
    if let Some(block) = row["blocked_on"].as_str() {
        parts.push(format!("blocked_on={block}"));
    }
    if let Some(reason) = row["unavailable"].as_str() {
        parts.push(format!("activity=unknown ({reason})"));
        return parts.join(" ");
    }
    parts.push(format!(
        "session_state={} entries={} running_tasks={}",
        row["session_state"].as_str().unwrap_or("unknown"),
        row["entries_count"],
        row["running_tasks"]
    ));
    if row["running_tasks"] != 0 {
        parts.push(format!("ids={}", row["running_task_ids"]));
    }
    if let Some(waits) = row["swarm_wait_task_ids"]
        .as_array()
        .filter(|v| !v.is_empty())
    {
        parts.push(format!("swarm_wait_tasks={}", waits.len()));
    }
    if let Some(ms) = row["last_task_event_ms"].as_u64() {
        parts.push(format!("last_task_event={}", timestamp(ms)));
    }
    let health = &row["last_health_sample"];
    if let Some(ms) = health["updated_at_ms"].as_u64() {
        let label = match state {
            MemberState::Stopped | MemberState::Killed => "historical_health",
            MemberState::Working | MemberState::Waiting => "last_health_sample",
        };
        parts.push(format!(
            "{label}={} at={} quiet_ms={} confidence={} signals={}",
            health["tone"].as_str().unwrap_or("unknown"),
            timestamp(ms),
            health["quiescent_ms"],
            health["confidence"].as_str().unwrap_or("unknown"),
            health["completeness"].as_str().unwrap_or("unknown")
        ));
    } else {
        parts.push("last_health_sample=unknown".into());
    }
    parts.join(" ")
}
