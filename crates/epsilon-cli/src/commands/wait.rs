//! Reactive zero-busy-polling wait engine (`epsilon wait` / `epsilon agent wait`, ADR 0007, ADR 0028).

use std::collections::{BTreeMap, BTreeSet};
use std::time::{Duration, Instant};

use clap::Args;
use epsilon_daemon::RpcClient;
use epsilon_proto::{
    DaemonEvent, EntryId, EventEnvelope, EventScope, MemberState, SessionId, SwarmId, SwarmRoster,
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use tokio::sync::mpsc;

use super::{CliError, CliResult, print_json, resolve_swarm_id};

/// Arguments for `epsilon wait` and `epsilon agent wait`.
#[derive(Debug, Args, Clone)]
pub struct WaitArgs {
    /// Target swarm or board scope ID (defaults to `$EPSILON_SWARM`).
    #[arg(long, value_name = "ID")]
    pub swarm: Option<String>,
    /// Agent/member name(s) to watch (comma-separated or repeatable; defaults to all non-coordinator non-killed members).
    #[arg(long, value_name = "NAMES", value_delimiter = ',')]
    pub members: Vec<String>,
    /// Bounded timeout in milliseconds (default: 300000; must be >= 1).
    #[arg(long, value_name = "MS")]
    pub timeout_ms: Option<u64>,
    /// Return as soon as ANY watched member reaches a settled state (`waiting`, `stopped`, or `killed`).
    #[arg(long)]
    pub any: bool,
}

/// Execute `epsilon wait` / `epsilon agent wait` via reactive `events.subscribe` (zero busy-polling).
pub async fn run_wait_command(client: &RpcClient, args: WaitArgs, json_out: bool) -> CliResult<()> {
    let swarm_id = resolve_swarm_id(args.swarm)?;
    let resolved_timeout_ms = args.timeout_ms.unwrap_or(DEFAULT_SWARM_WAIT_TIMEOUT_MS);
    if resolved_timeout_ms == 0 {
        return Err(CliError::Usage(
            "`--timeout-ms` must be at least 1".to_owned(),
        ));
    }
    let timeout = Duration::from_millis(resolved_timeout_ms);
    let result = await_swarm_members(client, &swarm_id, &args.members, timeout, args.any).await?;
    if json_out {
        print_json(&json!(result))?;
    } else {
        print!("{}", format_swarm_wait_result(&result));
    }
    validate_swarm_wait_exit(&result, args.any, resolved_timeout_ms, json_out)?;
    Ok(())
}

fn member_state_str(state: epsilon_proto::MemberState) -> &'static str {
    match state {
        epsilon_proto::MemberState::Working => "working",
        epsilon_proto::MemberState::Waiting => "waiting",
        epsilon_proto::MemberState::Stopped => "stopped",
        epsilon_proto::MemberState::Killed => "killed",
    }
}

fn validate_swarm_wait_exit(
    result: &SwarmWaitResult,
    any: bool,
    resolved_timeout_ms: u64,
    json_out: bool,
) -> CliResult<()> {
    let report_err = |message: String| {
        if json_out {
            CliError::ReportedJson(message)
        } else {
            CliError::Usage(message)
        }
    };
    if result.timed_out {
        return Err(report_err(format!(
            "timed out waiting for swarm '{}' after {}ms",
            result.swarm_id, resolved_timeout_ms
        )));
    }
    let killed_non_ephemeral: Vec<&str> = result
        .members
        .iter()
        .filter(|m| m.state == MemberState::Killed && !m.ephemeral)
        .map(|m| m.name.as_str())
        .collect();
    let has_clean_settlement = result.members.iter().any(|m| {
        matches!(m.state, MemberState::Waiting | MemberState::Stopped)
            || (m.state == MemberState::Killed && m.ephemeral)
    });
    if (!killed_non_ephemeral.is_empty() && !any)
        || (any && !killed_non_ephemeral.is_empty() && !has_clean_settlement)
    {
        return Err(report_err(format!(
            "watched swarm member(s) killed in swarm '{}': {}",
            result.swarm_id,
            killed_non_ephemeral.join(", ")
        )));
    }
    Ok(())
}

/// Default bounded timeout for `epsilon wait` when `--timeout-ms` is omitted (5 minutes).
pub const DEFAULT_SWARM_WAIT_TIMEOUT_MS: u64 = 300_000;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SwarmSettledTurnOutcome {
    Completed,
    Faulted,
    Cancelled,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SwarmSettledTurnFault {
    pub session_id: SessionId,
    pub turn_seq: u64,
    pub turn_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub end_entry_id: Option<EntryId>,
    pub error: String,
    pub settled_at_ms: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SwarmSettledTurnResult {
    pub session_id: SessionId,
    pub turn_seq: u64,
    pub turn_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub end_entry_id: Option<EntryId>,
    pub outcome: SwarmSettledTurnOutcome,
    pub faulted: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    pub settled_at_ms: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_fault: Option<SwarmSettledTurnFault>,
}

/// Per-member status returned by `epsilon wait`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SwarmWaitMemberStatus {
    pub name: String,
    pub session_id: SessionId,
    pub state: MemberState,
    pub branch: Option<String>,
    pub ephemeral: bool,
    pub faulted: bool,
    pub error: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_settled: Option<SwarmSettledTurnResult>,
}

/// Structured outcome of `epsilon wait`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SwarmWaitResult {
    pub swarm_id: SwarmId,
    pub settled: bool,
    pub timed_out: bool,
    pub any_faulted: bool,
    pub members: Vec<SwarmWaitMemberStatus>,
}

fn is_settled_member_state(state: MemberState) -> bool {
    matches!(
        state,
        MemberState::Waiting | MemberState::Stopped | MemberState::Killed
    )
}

fn is_wait_settled(
    watched_names: &[String],
    states: &BTreeMap<String, MemberState>,
    any: bool,
) -> bool {
    if watched_names.is_empty() {
        return true;
    }
    if any {
        watched_names.iter().any(|name| {
            states
                .get(name)
                .copied()
                .is_some_and(is_settled_member_state)
        })
    } else {
        watched_names.iter().all(|name| {
            states
                .get(name)
                .copied()
                .is_some_and(is_settled_member_state)
        })
    }
}

async fn fetch_swarm_status_snapshot(
    client: &RpcClient,
    swarm_id: &SwarmId,
) -> CliResult<(SwarmRoster, BTreeMap<String, SwarmSettledTurnResult>)> {
    let val = client
        .call("swarm.status", json!({ "swarm_id": swarm_id }))
        .await?;
    let roster =
        serde_json::from_value::<SwarmRoster>(val.get("roster").cloned().unwrap_or(Value::Null))
            .map_err(|err| CliError::Usage(format!("invalid swarm.status response: {err}")))?;
    let last_settled = match val.get("last_settled") {
        Some(raw) if !raw.is_null() => serde_json::from_value::<
            BTreeMap<String, SwarmSettledTurnResult>,
        >(raw.clone())
        .map_err(|err| CliError::Usage(format!("invalid swarm.status last_settled: {err}")))?,
        _ => BTreeMap::new(),
    };
    Ok((roster, last_settled))
}

fn sync_states_from_roster(
    watched_names: &[String],
    roster: &SwarmRoster,
    states: &mut BTreeMap<String, MemberState>,
) {
    for name in watched_names {
        if let Some(member) = roster.members.get(name) {
            states.insert(name.clone(), member.state);
        }
    }
}

fn extract_fault_alert_message(body: &str) -> String {
    const MARKER: &str = "hit an unrecoverable turn error: ";
    if let Some(idx) = body.find(MARKER) {
        body[idx + MARKER.len()..].trim().to_owned()
    } else {
        body.trim().to_owned()
    }
}

fn apply_fault_event(
    event: &DaemonEvent,
    swarm_id: &SwarmId,
    watched_states: &BTreeMap<String, MemberState>,
    session_to_member: &BTreeMap<SessionId, String>,
    faults: &mut BTreeMap<String, String>,
) {
    match event {
        DaemonEvent::TurnError {
            session_id,
            message,
        } => {
            if let Some(member_name) = session_to_member.get(session_id) {
                faults.insert(member_name.clone(), message.clone());
            }
        }
        DaemonEvent::BoardPosted { message }
            if &message.swarm_id == swarm_id
                && watched_states.contains_key(&message.from)
                && message.body.starts_with("[daemon fault alert]") =>
        {
            let parsed = extract_fault_alert_message(&message.body);
            faults.entry(message.from.clone()).or_insert(parsed);
        }
        _ => {}
    }
}

fn apply_wait_event(
    event: &DaemonEvent,
    swarm_id: &SwarmId,
    session_to_member: &BTreeMap<SessionId, String>,
    states: &mut BTreeMap<String, MemberState>,
    faults: &mut BTreeMap<String, String>,
) -> bool {
    match event {
        DaemonEvent::MemberStateChanged {
            swarm_id: ev_swarm,
            member,
            state,
        } if ev_swarm == swarm_id => {
            if states.contains_key(member) {
                states.insert(member.clone(), *state);
                return true;
            }
            false
        }
        DaemonEvent::TurnError { .. } | DaemonEvent::BoardPosted { .. } => {
            apply_fault_event(event, swarm_id, states, session_to_member, faults);
            false
        }
        DaemonEvent::SnapshotCatchUp { .. } => true,
        _ => false,
    }
}

fn drain_buffered_events(
    rx: &mut mpsc::UnboundedReceiver<EventEnvelope>,
    swarm_id: &SwarmId,
    session_to_member: &BTreeMap<SessionId, String>,
    states: &mut BTreeMap<String, MemberState>,
    faults: &mut BTreeMap<String, String>,
) {
    while let Ok(env) = rx.try_recv() {
        let _ = apply_wait_event(&env.event, swarm_id, session_to_member, states, faults);
    }
}

fn drain_buffered_faults(
    rx: &mut mpsc::UnboundedReceiver<EventEnvelope>,
    swarm_id: &SwarmId,
    watched_states: &BTreeMap<String, MemberState>,
    session_to_member: &BTreeMap<SessionId, String>,
    faults: &mut BTreeMap<String, String>,
) {
    while let Ok(env) = rx.try_recv() {
        apply_fault_event(
            &env.event,
            swarm_id,
            watched_states,
            session_to_member,
            faults,
        );
    }
}

#[allow(clippy::too_many_arguments)]
fn build_wait_result(
    swarm_id: &SwarmId,
    watched_names: &[String],
    roster: &SwarmRoster,
    states: &BTreeMap<String, MemberState>,
    faults: &BTreeMap<String, String>,
    last_settled: &BTreeMap<String, SwarmSettledTurnResult>,
    settled: bool,
    timed_out: bool,
) -> SwarmWaitResult {
    let mut members = Vec::with_capacity(watched_names.len());
    let mut any_faulted = false;
    for name in watched_names {
        if let Some(member) = roster.members.get(name) {
            let state = states.get(name).copied().unwrap_or(member.state);
            let member_last_settled = last_settled.get(name).cloned();
            let (faulted, error) = if let Some(live_err) = faults.get(name).cloned() {
                (true, Some(live_err))
            } else if is_settled_member_state(state)
                && member_last_settled.as_ref().is_some_and(|ls| ls.faulted)
            {
                (
                    true,
                    member_last_settled.as_ref().and_then(|ls| ls.error.clone()),
                )
            } else {
                (false, None)
            };
            if faulted {
                any_faulted = true;
            }
            members.push(SwarmWaitMemberStatus {
                name: member.name.clone(),
                session_id: member.session_id.clone(),
                state,
                branch: member.branch.clone(),
                ephemeral: member.ephemeral,
                faulted,
                error,
                last_settled: member_last_settled,
            });
        }
    }
    SwarmWaitResult {
        swarm_id: swarm_id.clone(),
        settled,
        timed_out,
        any_faulted,
        members,
    }
}

/// Wait reactively via `events.subscribe` (zero busy-polling, zero sleep loops) until watched
/// swarm members reach a settled state (`waiting`, `stopped`, or `killed`) or `timeout` expires.
pub async fn await_swarm_members(
    client: &RpcClient,
    swarm_id: &SwarmId,
    requested_members: &[String],
    timeout: Duration,
    any: bool,
) -> CliResult<SwarmWaitResult> {
    if timeout.is_zero() {
        return Err(CliError::Usage(
            "`--timeout-ms` must be at least 1".to_owned(),
        ));
    }

    // 1. Register atomic swarm event subscription BEFORE initial `swarm.status` so zero
    //    member transitions can race past (`PR-05`).
    let (swarm_ack, mut rx) = client
        .subscribe(EventScope::Swarm(swarm_id.clone()), None)
        .await?;
    let initial_seq = swarm_ack.get("latest_seq").and_then(Value::as_u64);

    // 2. Fetch initial `swarm.status`, resolve target member list, and map `session_id -> member`.
    let (mut roster, mut last_settled) = fetch_swarm_status_snapshot(client, swarm_id).await?;
    let watched_names: Vec<String> = if requested_members.is_empty() {
        roster
            .members
            .values()
            .filter(|m| m.name != epsilon_core::COORDINATOR_NAME && m.state != MemberState::Killed)
            .map(|m| m.name.clone())
            .collect()
    } else {
        let mut seen = BTreeSet::new();
        let mut names = Vec::with_capacity(requested_members.len());
        for raw in requested_members {
            let trimmed = raw.trim();
            if trimmed.is_empty() {
                return Err(CliError::Usage(
                    "`--members` must not contain empty member names".to_owned(),
                ));
            }
            if !roster.members.contains_key(trimmed) {
                return Err(CliError::Usage(format!(
                    "unknown swarm member '{trimmed}' in swarm '{swarm_id}'"
                )));
            }
            if seen.insert(trimmed.to_owned()) {
                names.push(trimmed.to_owned());
            }
        }
        names
    };

    let mut states = BTreeMap::new();
    let mut session_to_member = BTreeMap::new();
    let mut faults = BTreeMap::new();
    for name in &watched_names {
        if let Some(member) = roster.members.get(name) {
            states.insert(name.clone(), member.state);
            session_to_member.insert(member.session_id.clone(), name.clone());
        }
    }

    // 3. Empty live non-coordinator roster settles immediately with zero extra RPCs.
    if watched_names.is_empty() {
        return Ok(build_wait_result(
            swarm_id,
            &watched_names,
            &roster,
            &states,
            &faults,
            &last_settled,
            true,
            false,
        ));
    }

    // 4. Subscribe each watched member's session scope with `after_seq = initial_seq` on the
    //    same multiplexed connection BEFORE checking the fast-path so any `TurnError` emitted
    //    between Step 1 (`events.subscribe`) and Step 2 (`swarm.status`) is replayed into `rx`.
    for sid in session_to_member.keys() {
        let params = match initial_seq {
            Some(seq) => json!({ "scope": EventScope::Session(sid.clone()), "after_seq": seq }),
            None => json!({ "scope": EventScope::Session(sid.clone()) }),
        };
        client.call("events.subscribe", params).await?;
    }

    // 4b. Fast-path when initial `swarm.status` already showed settled members: issue a fresh
    //     `swarm.status` round-trip on the same FIFO connection (which both acts as a strict FIFO
    //     barrier guaranteeing all replayed `TurnError` / `BoardPosted` frames from Step 1->2
    //     have arrived in `rx`, AND re-verifies no member was re-woken to `Working`).
    if is_wait_settled(&watched_names, &states, any) {
        (roster, last_settled) = fetch_swarm_status_snapshot(client, swarm_id).await?;
        sync_states_from_roster(&watched_names, &roster, &mut states);
        if is_wait_settled(&watched_names, &states, any) {
            drain_buffered_faults(&mut rx, swarm_id, &states, &session_to_member, &mut faults);
            return Ok(build_wait_result(
                swarm_id,
                &watched_names,
                &roster,
                &states,
                &faults,
                &last_settled,
                true,
                false,
            ));
        }
    }

    // 5. Reactively await events until settled or bounded timeout expires.
    let deadline = Instant::now() + timeout;
    loop {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            drain_buffered_events(
                &mut rx,
                swarm_id,
                &session_to_member,
                &mut states,
                &mut faults,
            );
            (roster, last_settled) = fetch_swarm_status_snapshot(client, swarm_id).await?;
            sync_states_from_roster(&watched_names, &roster, &mut states);
            let settled = is_wait_settled(&watched_names, &states, any);
            return Ok(build_wait_result(
                swarm_id,
                &watched_names,
                &roster,
                &states,
                &faults,
                &last_settled,
                settled,
                !settled,
            ));
        }

        match tokio::time::timeout(remaining, rx.recv()).await {
            Err(_) => {
                // Final check on deadline boundary in case a transition landed concurrently.
                drain_buffered_events(
                    &mut rx,
                    swarm_id,
                    &session_to_member,
                    &mut states,
                    &mut faults,
                );
                (roster, last_settled) = fetch_swarm_status_snapshot(client, swarm_id).await?;
                sync_states_from_roster(&watched_names, &roster, &mut states);
                let settled = is_wait_settled(&watched_names, &states, any);
                return Ok(build_wait_result(
                    swarm_id,
                    &watched_names,
                    &roster,
                    &states,
                    &faults,
                    &last_settled,
                    settled,
                    !settled,
                ));
            }
            Ok(None) => {
                return Err(CliError::Usage(
                    "daemon event stream closed while waiting for swarm members".to_owned(),
                ));
            }
            Ok(Some(env)) => {
                let mut check_settled = apply_wait_event(
                    &env.event,
                    swarm_id,
                    &session_to_member,
                    &mut states,
                    &mut faults,
                );
                let mut snapshot_fresh = false;
                if matches!(env.event, DaemonEvent::SnapshotCatchUp { .. }) {
                    drain_buffered_events(
                        &mut rx,
                        swarm_id,
                        &session_to_member,
                        &mut states,
                        &mut faults,
                    );
                    (roster, last_settled) = fetch_swarm_status_snapshot(client, swarm_id).await?;
                    sync_states_from_roster(&watched_names, &roster, &mut states);
                    check_settled = true;
                    snapshot_fresh = true;
                }
                if check_settled && is_wait_settled(&watched_names, &states, any) {
                    // Drain any already-buffered events BEFORE fetching authoritative `swarm.status`,
                    // then re-check `is_wait_settled` against the fresh roster so a stale `Waiting`
                    // event followed by a re-wake (`Working`) never falsely reports `settled: true`.
                    if !snapshot_fresh {
                        drain_buffered_events(
                            &mut rx,
                            swarm_id,
                            &session_to_member,
                            &mut states,
                            &mut faults,
                        );
                        (roster, last_settled) =
                            fetch_swarm_status_snapshot(client, swarm_id).await?;
                        sync_states_from_roster(&watched_names, &roster, &mut states);
                    }
                    if is_wait_settled(&watched_names, &states, any) {
                        drain_buffered_faults(
                            &mut rx,
                            swarm_id,
                            &states,
                            &session_to_member,
                            &mut faults,
                        );
                        return Ok(build_wait_result(
                            swarm_id,
                            &watched_names,
                            &roster,
                            &states,
                            &faults,
                            &last_settled,
                            true,
                            false,
                        ));
                    }
                }
            }
        }
    }
}

/// Format a crisp one-line header + per-member status lines for `epsilon wait`.
pub fn format_swarm_wait_result(result: &SwarmWaitResult) -> String {
    let status_label = if result.timed_out {
        "timed_out"
    } else if result.settled {
        "settled"
    } else {
        "pending"
    };
    let settled_count = result
        .members
        .iter()
        .filter(|m| is_settled_member_state(m.state))
        .count();
    let faulted_count = result.members.iter().filter(|m| m.faulted).count();
    let mut out = format!(
        "swarm {} {} ({}/{} settled, faulted={})\n",
        result.swarm_id,
        status_label,
        settled_count,
        result.members.len(),
        faulted_count
    );
    for m in &result.members {
        let branch = m.branch.as_deref().unwrap_or("-");
        let ephemeral_suffix = if m.ephemeral { "  [ephemeral]" } else { "" };
        let fault_suffix = match m.error.as_deref() {
            Some(err) => format!("  [fault: {err}]"),
            None if m.faulted => "  [fault]".to_owned(),
            None => String::new(),
        };
        out.push_str(&format!(
            "  {}  {}  branch={}{}{}\n",
            m.name,
            member_state_str(m.state),
            branch,
            ephemeral_suffix,
            fault_suffix
        ));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn swarm_wait_exit_code_fails_on_non_ephemeral_kill_and_allows_ephemeral_auto_retire() {
        let mk = |name: &str, state: MemberState, ephemeral: bool| SwarmWaitMemberStatus {
            name: name.to_owned(),
            session_id: SessionId::from(format!("sess-{name}")),
            state,
            branch: None,
            ephemeral,
            faulted: false,
            error: None,
            last_settled: None,
        };

        // 1. Non-ephemeral killed -> Err (non-zero CLI exit).
        let killed_non_eph = SwarmWaitResult {
            swarm_id: SwarmId::from("sw-1"),
            settled: true,
            timed_out: false,
            any_faulted: false,
            members: vec![mk("w1", MemberState::Killed, false)],
        };
        let err = validate_swarm_wait_exit(&killed_non_eph, false, 5_000, false)
            .expect_err("non-ephemeral killed member must exit non-zero");
        assert!(matches!(err, CliError::Usage(_)));
        assert!(err.to_string().contains("watched swarm member(s) killed"));
        assert!(err.to_string().contains("w1"));
        let err_json = validate_swarm_wait_exit(&killed_non_eph, false, 5_000, true)
            .expect_err("non-ephemeral killed member in JSON mode must exit non-zero");
        assert!(matches!(err_json, CliError::ReportedJson(_)));
        assert!(
            err_json
                .to_string()
                .contains("watched swarm member(s) killed")
        );

        // 2. Ephemeral auto-retired -> Ok (exit 0).
        let killed_eph = SwarmWaitResult {
            swarm_id: SwarmId::from("sw-1"),
            settled: true,
            timed_out: false,
            any_faulted: false,
            members: vec![mk("w-eph", MemberState::Killed, true)],
        };
        validate_swarm_wait_exit(&killed_eph, false, 5_000, false)
            .expect("ephemeral auto-retire must exit 0");

        // 3. `--any` with one clean Waiting + one non-ephemeral Killed -> Ok (exit 0).
        let any_with_clean = SwarmWaitResult {
            swarm_id: SwarmId::from("sw-1"),
            settled: true,
            timed_out: false,
            any_faulted: false,
            members: vec![
                mk("w1", MemberState::Killed, false),
                mk("w2", MemberState::Waiting, false),
            ],
        };
        validate_swarm_wait_exit(&any_with_clean, true, 5_000, false)
            .expect("--any with clean Waiting settlement must exit 0");
        validate_swarm_wait_exit(&any_with_clean, false, 5_000, false)
            .expect_err("non-any with killed non-ephemeral member must exit non-zero");

        // 4. `--any` with one non-ephemeral Killed + one Working -> Err (non-zero).
        let any_only_killed = SwarmWaitResult {
            swarm_id: SwarmId::from("sw-1"),
            settled: true,
            timed_out: false,
            any_faulted: false,
            members: vec![
                mk("w1", MemberState::Killed, false),
                mk("w2", MemberState::Working, false),
            ],
        };
        validate_swarm_wait_exit(&any_only_killed, true, 5_000, false)
            .expect_err("--any settled solely by non-ephemeral kill must exit non-zero");
    }

    #[tokio::test]
    async fn run_swarm_command_wait_returns_error_when_non_ephemeral_member_is_killed() {
        let tmp = tempfile::TempDir::new().expect("tempdir");
        let repo_dir = tmp.path().join("repo");
        std::fs::create_dir_all(&repo_dir).unwrap();
        let run_git = |args: &[&str]| {
            let out = std::process::Command::new("git")
                .current_dir(&repo_dir)
                .args(args)
                .output()
                .expect("git");
            assert!(out.status.success());
        };
        run_git(&["init", "-q"]);
        run_git(&["config", "user.email", "t@e.local"]);
        run_git(&["config", "user.name", "Test"]);
        run_git(&["commit", "--allow-empty", "-q", "-m", "init"]);

        struct StubTestModel;

        #[async_trait::async_trait]
        impl epsilon_core::ModelClient for StubTestModel {
            async fn stream_turn(
                &self,
                _req: epsilon_core::ModelRequest,
            ) -> epsilon_core::CoreResult<epsilon_core::ModelEventStream> {
                Ok(Box::pin(futures::stream::iter(vec![Ok(
                    epsilon_core::ModelStreamEvent::Done {
                        usage: None,
                        finish_reason: Some("STOP".to_owned()),
                    },
                )])))
            }
        }

        let daemon = epsilon_daemon::DaemonServer::bind(
            epsilon_daemon::DaemonConfig::for_home_dir(tmp.path().join("home"))
                .with_model(std::sync::Arc::new(StubTestModel)),
        )
        .await
        .expect("bind")
        .spawn();
        let client = RpcClient::connect_unix(daemon.socket_path())
            .await
            .expect("connect");

        let created = client
            .call(
                "swarm.create",
                json!({
                    "title": "cli-wait-kill-exit",
                    "base_repo_path": repo_dir.to_string_lossy(),
                }),
            )
            .await
            .expect("swarm.create");
        let swarm_id = created["roster"]["swarm_id"].as_str().unwrap().to_owned();
        client
            .call(
                "swarm.add",
                json!({
                    "swarm_id": swarm_id,
                    "name": "w1",
                    "workspace_mode": "inherit",
                    "brief": "",
                    "start": false,
                }),
            )
            .await
            .expect("swarm.add");
        client
            .call(
                "swarm.kill",
                json!({ "swarm_id": swarm_id, "member": "w1" }),
            )
            .await
            .expect("swarm.kill");

        let err = run_wait_command(
            &client,
            WaitArgs {
                swarm: Some(swarm_id),
                members: vec!["w1".to_owned()],
                timeout_ms: Some(5_000),
                any: false,
            },
            true,
        )
        .await
        .expect_err("SwarmCommands::Wait must fail when non-ephemeral w1 was killed");
        assert!(err.to_string().contains("watched swarm member(s) killed"));

        daemon.shutdown().await.expect("shutdown");
    }
}
