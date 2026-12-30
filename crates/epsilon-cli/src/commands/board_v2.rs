//! Board v2 CLI handler (`[D75]`, ADR 0020).
//!
//! Owned by `prim-board-v2` during Phase 2.

use std::collections::{BTreeMap, BTreeSet};
use std::num::NonZeroU64;

use epsilon_core::{CanonicalBoardKind, canonical_board_kind};
use epsilon_daemon::RpcClient;
use epsilon_proto::{
    BoardEntry, BoardEntryKind, BoardMessage, BoardPayload, BoardResolutionStatus,
    BoardThreadSummary, ResolvedBoardEntry, SwarmId,
};
use serde_json::{Value, json};

use super::board_routing::{
    BoardRoutingReport, analyze_board_entry_routing_report, analyze_post_routing,
    extract_woken_members_from_post_response, format_board_routing_report,
    format_post_routing_lines, may_have_earlier_response,
};
use super::{
    BoardArgs, BoardCommands, CliError, CliResult, ENV_EPSILON_AGENT, ENV_EPSILON_SWARM,
    non_empty_env_string, print_json, read_optional_text_or_file, resolve_swarm_id,
};

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct ResolvedCliBoardSender {
    pub(super) from: String,
    pub(super) from_swarm: Option<SwarmId>,
}

/// Deterministically resolve CLI board sender identity (`from` + optional originating
/// `from_swarm`) without ever silently rewriting solo or agent identities (`PR-08`).
pub(super) fn resolve_cli_board_sender(
    target_swarm: &SwarmId,
    cli_from: Option<String>,
    env_agent: Option<String>,
    env_swarm: Option<String>,
) -> ResolvedCliBoardSender {
    let env_agent = env_agent
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty());
    let env_swarm = env_swarm
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty());

    match cli_from {
        None => match env_agent {
            Some(agent) => {
                let from_swarm = if epsilon_core::is_authorized_system_actor(&agent) {
                    None
                } else {
                    env_swarm
                        .map(SwarmId::from)
                        .filter(|src| src != target_swarm)
                };
                ResolvedCliBoardSender {
                    from: agent,
                    from_swarm,
                }
            }
            None => ResolvedCliBoardSender {
                from: "user".to_owned(),
                from_swarm: None,
            },
        },
        Some(explicit) => {
            let trimmed = explicit.trim().to_owned();
            let from_swarm = if env_agent.as_deref() == Some(trimmed.as_str())
                && !epsilon_core::is_authorized_system_actor(&trimmed)
            {
                env_swarm
                    .map(SwarmId::from)
                    .filter(|src| src != target_swarm)
            } else {
                None
            };
            ResolvedCliBoardSender {
                from: trimmed,
                from_swarm,
            }
        }
    }
}

pub(super) async fn run_board_v2_command(
    client: &RpcClient,
    args: BoardArgs,
    json_out: bool,
) -> CliResult<()> {
    match args.command {
        BoardCommands::Post {
            swarm,
            from,
            delegated_by,
            to,
            urgent,
            kind,
            thread,
            reply_to,
            payload_json,
            file,
            message,
        } => {
            let swarm_id = resolve_swarm_id(swarm)?;
            let resolved_sender = resolve_cli_board_sender(
                &swarm_id,
                from,
                non_empty_env_string(ENV_EPSILON_AGENT),
                non_empty_env_string(ENV_EPSILON_SWARM),
            );

            let inline = if message.is_empty() {
                None
            } else {
                Some(message.join(" "))
            };
            let body = match read_optional_text_or_file(inline, file.as_deref())? {
                Some(text) if !text.trim().is_empty() => text,
                _ => {
                    return Err(CliError::Usage(
                        "`epsilon board post` requires a non-empty message or `--file <path|->`"
                            .to_owned(),
                    ));
                }
            };

            let is_plain_v1 = kind.is_none()
                && thread.is_none()
                && reply_to.is_none()
                && payload_json.is_none()
                && delegated_by.is_none();

            if is_plain_v1 {
                let mut params = json!({
                    "swarm_id": swarm_id,
                    "from": resolved_sender.from,
                    "body": body,
                    "urgent": urgent,
                });
                if let Some(obj) = params.as_object_mut() {
                    if let Some(src_swarm) = resolved_sender.from_swarm {
                        obj.insert("from_swarm".to_owned(), json!(src_swarm));
                    }
                    if !to.is_empty() {
                        obj.insert("to".to_owned(), json!(to));
                    }
                }

                let val = client.call("board.post", params).await?;
                if json_out {
                    print_json(&val)?;
                } else if let Some(msg) = val
                    .get("message")
                    .and_then(|v| serde_json::from_value::<BoardMessage>(v.clone()).ok())
                {
                    let delegated_suffix = msg
                        .delegated_by
                        .as_deref()
                        .map(|d| format!(" [delegated by {d}]"))
                        .unwrap_or_default();
                    println!("#{} from @{}{} posted", msg.seq, msg.from, delegated_suffix);
                    let woken = extract_woken_members_from_post_response(&val);
                    let analysis = analyze_post_routing(
                        &msg.body,
                        BoardEntryKind::Message,
                        Some(&to),
                        &msg.mentions,
                        woken,
                    );
                    for line in format_post_routing_lines(&analysis) {
                        println!("{line}");
                    }
                } else {
                    print_json(&val)?;
                }
                return Ok(());
            }

            let parsed_payload: Option<BoardPayload> =
                match payload_json {
                    Some(raw) => Some(serde_json::from_str(&raw).map_err(|err| {
                        CliError::Usage(format!("invalid `--payload-json`: {err}"))
                    })?),
                    None => None,
                };

            let parsed_kind: BoardEntryKind = match kind {
                Some(raw) => raw.parse().map_err(CliError::Usage)?,
                None => parsed_payload
                    .as_ref()
                    .map_or(BoardEntryKind::Message, BoardPayload::kind),
            };

            if let Some(ref payload) = parsed_payload
                && payload.kind() != parsed_kind
            {
                return Err(CliError::Usage(format!(
                    "`--payload-json` kind '{}' does not match `--kind` '{}'",
                    payload.kind(),
                    parsed_kind
                )));
            }

            let thread_id = validate_cli_optional_id("--thread", thread)?;
            let reply_to = validate_cli_optional_id("--reply-to", reply_to)?;

            let mut params = json!({
                "swarm_id": swarm_id,
                "from": resolved_sender.from,
                "body": body,
                "urgent": urgent,
                "kind": parsed_kind,
            });
            if let Some(obj) = params.as_object_mut() {
                if let Some(src_swarm) = resolved_sender.from_swarm {
                    obj.insert("from_swarm".to_owned(), json!(src_swarm));
                }
                if !to.is_empty() {
                    obj.insert("to".to_owned(), json!(to));
                }
                if let Some(tid) = thread_id {
                    obj.insert("thread_id".to_owned(), json!(tid));
                }
                if let Some(parent) = reply_to {
                    obj.insert("reply_to".to_owned(), json!(parent));
                }
                if let Some(payload) = parsed_payload {
                    obj.insert("payload".to_owned(), json!(payload));
                }
                if let Some(d) = delegated_by {
                    obj.insert("delegated_by".to_owned(), json!(d));
                }
            }

            let val = client.call("board.post", params).await?;
            if json_out {
                print_json(&val)?;
            } else if let Some(entry) = val
                .get("entry")
                .or_else(|| val.get("message"))
                .and_then(|v| serde_json::from_value::<BoardEntry>(v.clone()).ok())
            {
                println!("{}", format_posted_entry_line(&entry));
                let woken = extract_woken_members_from_post_response(&val);
                let analysis = analyze_post_routing(
                    &entry.body,
                    entry.kind,
                    Some(&to),
                    &entry.mentions,
                    woken,
                );
                for line in format_post_routing_lines(&analysis) {
                    println!("{line}");
                }
                if let Some(note) = reply_to_advisory(entry.reply_to.as_deref()) {
                    println!("{note}");
                }
            } else {
                print_json(&val)?;
            }
        }
        BoardCommands::Get { swarm, seq } => {
            let swarm_id = resolve_swarm_id(swarm)?;
            let response = client
                .call(
                    "board.list",
                    json!({
                        "swarm_id": swarm_id,
                        "since_seq": seq.get() - 1,
                        "include_resolutions": true,
                    }),
                )
                .await?;
            match board_get_output(&response, &swarm_id, seq, json_out)? {
                BoardGetOutput::Json(value) => print_json(&value)?,
                BoardGetOutput::Human(line) => println!("{line}"),
            }
        }
        BoardCommands::Tail {
            swarm,
            since,
            limit,
            kind,
            thread,
            open_only,
        } => {
            if limit == Some(0) {
                return Err(CliError::Usage(
                    "`--limit` / `-n` must be greater than 0".to_owned(),
                ));
            }
            if kind.is_none() && thread.is_none() && !open_only {
                let swarm_id = resolve_swarm_id(swarm)?;
                let mut params = json!({ "swarm_id": swarm_id });
                if let Some(seq) = since
                    && let Some(obj) = params.as_object_mut()
                {
                    obj.insert("since_seq".to_owned(), json!(seq));
                }
                if let Some(n) = limit
                    && let Some(obj) = params.as_object_mut()
                {
                    obj.insert("limit".to_owned(), json!(n));
                }
                let mut val = client.call("board.tail", params).await?;
                if let Some(n) = limit
                    && let Some(arr) = val.get_mut("messages").and_then(Value::as_array_mut)
                    && arr.len() > n
                {
                    let drop_count = arr.len() - n;
                    arr.drain(..drop_count);
                }
                if json_out {
                    print_json(&val)?;
                } else {
                    let messages: Vec<BoardMessage> = val
                        .get("messages")
                        .cloned()
                        .and_then(|v| serde_json::from_value(v).ok())
                        .unwrap_or_default();
                    for msg in messages {
                        let delegated_suffix = msg
                            .delegated_by
                            .as_deref()
                            .map(|d| format!(" [delegated by {d}]"))
                            .unwrap_or_default();
                        println!(
                            "#{} [{}]{} {}",
                            msg.seq, msg.from, delegated_suffix, msg.body
                        );
                    }
                }
                return Ok(());
            }

            let swarm_id = resolve_swarm_id(swarm)?;
            let parsed_kind: Option<BoardEntryKind> = match kind {
                Some(raw) => Some(raw.parse().map_err(CliError::Usage)?),
                None => None,
            };
            let thread_id = validate_cli_optional_id("--thread", thread)?;

            let mut params = json!({
                "swarm_id": swarm_id,
                "open_only": open_only,
            });
            if let Some(obj) = params.as_object_mut() {
                if let Some(seq) = since {
                    obj.insert("since_seq".to_owned(), json!(seq));
                }
                if let Some(k) = parsed_kind {
                    obj.insert("kind".to_owned(), json!(k));
                }
                if let Some(tid) = thread_id {
                    obj.insert("thread_id".to_owned(), json!(tid));
                }
            }

            let mut val = client.call("board.list", params).await?;
            if let Some(n) = limit {
                trim_json_array_tail(&mut val, "messages", n);
                trim_json_array_tail(&mut val, "entries", n);
            }

            if json_out {
                print_json(&val)?;
            } else {
                let entries: Vec<ResolvedBoardEntry> = val
                    .get("entries")
                    .cloned()
                    .and_then(|v| serde_json::from_value(v).ok())
                    .unwrap_or_default();
                for entry in &entries {
                    println!("{}", format_resolved_entry_line(entry));
                }
            }
        }
        BoardCommands::Resolve {
            op_id,
            swarm,
            from,
            status,
            choice,
            rationale,
        } => {
            let swarm_id = resolve_swarm_id(swarm)?;
            let resolved_sender = resolve_cli_board_sender(
                &swarm_id,
                from,
                non_empty_env_string(ENV_EPSILON_AGENT),
                non_empty_env_string(ENV_EPSILON_SWARM),
            );
            let target_op_id = validate_cli_required_id("<OP_ID>", &op_id)?;
            let parsed_status: BoardResolutionStatus = status.parse().map_err(CliError::Usage)?;

            let mut params = json!({
                "swarm_id": swarm_id,
                "from": resolved_sender.from,
                "target_op_id": target_op_id,
                "status": parsed_status,
            });
            if let Some(obj) = params.as_object_mut() {
                if let Some(src_swarm) = resolved_sender.from_swarm {
                    obj.insert("from_swarm".to_owned(), json!(src_swarm));
                }
                if let Some(c) = choice.filter(|s| !s.trim().is_empty()) {
                    obj.insert("chosen_option".to_owned(), json!(c));
                }
                if let Some(r) = rationale.filter(|s| !s.trim().is_empty()) {
                    obj.insert("rationale".to_owned(), json!(r));
                }
            }

            let val = client.call("board.resolve", params).await?;
            if json_out {
                print_json(&val)?;
            } else {
                let seq_suffix = val
                    .get("entry")
                    .and_then(|e| e.get("seq"))
                    .and_then(Value::as_u64)
                    .map(|s| format!(" (#{s})"))
                    .unwrap_or_default();
                let choice_suffix = val
                    .get("resolution")
                    .and_then(|r| r.get("chosen_option"))
                    .and_then(Value::as_str)
                    .map(|c| format!(" choice={c}"))
                    .unwrap_or_default();
                println!("resolved {target_op_id} as {parsed_status}{choice_suffix}{seq_suffix}");
            }
        }
        BoardCommands::Threads { swarm, open_only } => {
            let swarm_id = resolve_swarm_id(swarm)?;
            let val = client
                .call(
                    "board.threads",
                    json!({
                        "swarm_id": swarm_id,
                        "open_only": open_only,
                    }),
                )
                .await?;
            if json_out {
                print_json(&val)?;
            } else {
                let threads: Vec<BoardThreadSummary> = val
                    .get("threads")
                    .cloned()
                    .and_then(|v| serde_json::from_value(v).ok())
                    .unwrap_or_default();
                if threads.is_empty() {
                    println!("no board threads");
                } else {
                    for thread in &threads {
                        println!("{}", format_thread_summary_line(thread));
                    }
                }
            }
        }
        BoardCommands::Open { swarm } => {
            let swarm_id = resolve_swarm_id(swarm)?;
            let val = client
                .call(
                    "board.list",
                    json!({
                        "swarm_id": swarm_id,
                        "canonical": true,
                        "kind": BoardEntryKind::DecisionRequest,
                        "open_only": true,
                    }),
                )
                .await?;
            if json_out {
                print_json(&val)?;
            } else {
                let entries: Vec<ResolvedBoardEntry> = val
                    .get("entries")
                    .cloned()
                    .and_then(|v| serde_json::from_value(v).ok())
                    .unwrap_or_default();
                if entries.is_empty() {
                    println!("no open decisions");
                } else {
                    for entry in &entries {
                        println!("{}", format_resolved_entry_line(entry));
                    }
                }
            }
        }
        BoardCommands::Routing {
            swarm,
            seq,
            since,
            limit,
            thread,
            pending_only,
        } => {
            if limit == Some(0) {
                return Err(CliError::Usage(
                    "`--limit` / `-n` must be greater than 0".to_owned(),
                ));
            }
            let swarm_id = resolve_swarm_id(swarm)?;
            let thread_id = validate_cli_optional_id("--thread", thread)?;

            // The daemon selects targets, including implicit thread membership.
            let effective_since = seq.map(|s| s.saturating_sub(1)).or(since);
            let mut params = json!({
                "swarm_id": swarm_id,
                "include_resolutions": true,
            });
            if let Some(tid) = &thread_id {
                params["thread_id"] = json!(tid);
            }
            if let Some(cursor) = effective_since {
                params["since_seq"] = json!(cursor);
            }
            let since = effective_since.unwrap_or(0);
            let thread = thread_id.as_deref();
            let (entries, last_seq) = routing_window(
                client.call("board.list", params).await?,
                &swarm_id,
                since,
                thread,
            )?;
            let reports = if let Some((cursor, targets)) =
                routing_history_request(&entries, seq, since, thread.is_some())?
            {
                // Include cross-thread responses and, when needed, earlier local appends.
                let history_params = json!({
                    "swarm_id": swarm_id,
                    "include_resolutions": true,
                    "since_seq": cursor,
                });
                let (mut history, history_last_seq) = routing_window(
                    client.call("board.list", history_params).await?,
                    &swarm_id,
                    cursor,
                    None,
                )?;
                if history_last_seq < last_seq || !history.iter().any(|e| e.seq == last_seq) {
                    return Err(CliError::Usage(
                        "invalid `board.list` daemon response: history lost the original cursor"
                            .to_owned(),
                    ));
                }
                let extra = check_routing_history(&entries, &history, cursor)?;
                // A thread filter can hide cross-thread rows. Only the daemon
                // can determine membership for rows without an explicit thread.
                if extra.values().any(|e| {
                    e.seq > since
                        && e.seq <= last_seq
                        && thread.is_none_or(|tid| e.thread_id.as_deref() == Some(tid))
                }) {
                    return Err(CliError::Usage(
                        "invalid `board.list` daemon response: new row in previously read range"
                            .to_owned(),
                    ));
                }
                // Report at the first read's cursor. A concurrent append must
                // remain visible when the caller resumes after last_seq.
                history.retain(|e| e.seq <= last_seq);
                select_board_routing_reports(&history, Some(&targets), seq, pending_only, limit)?
            } else {
                select_board_routing_reports(&entries, None, seq, pending_only, limit)?
            };

            if json_out {
                print_json(&json!({
                    "swarm_id": swarm_id,
                    "last_seq": last_seq,
                    "entries": reports,
                }))?;
            } else if reports.is_empty() {
                println!("no matching board entries");
            } else {
                for report in &reports {
                    println!("{}", format_board_routing_report(report));
                }
            }
        }
    }
    Ok(())
}

#[derive(Debug)]
enum BoardGetOutput {
    Json(Value),
    Human(String),
}

fn board_get_output(
    response: &Value,
    swarm_id: &SwarmId,
    seq: NonZeroU64,
    json_out: bool,
) -> CliResult<BoardGetOutput> {
    let (entries, messages) = parse_board_list_response(response)?;
    let target = seq.get();
    if response["swarm_id"].as_str() != Some(swarm_id.as_str()) {
        return Err(CliError::Usage(
            "invalid `board.list` daemon response: missing or mismatched swarm_id".to_owned(),
        ));
    }
    let last_seq = response["last_seq"].as_u64().ok_or_else(|| {
        CliError::Usage(
            "invalid `board.list` daemon response: missing or invalid last_seq".to_owned(),
        )
    })?;
    validate_unique_board_seqs(entries.iter().map(|r| &r.entry))?;
    if entries
        .iter()
        .any(|r| &r.entry.swarm_id != swarm_id || !(target..=last_seq).contains(&r.entry.seq))
    {
        return Err(CliError::Usage(
            "invalid `board.list` daemon response: entry outside requested swarm or sequence range"
                .to_owned(),
        ));
    }
    if entries.iter().any(|r| {
        r.is_resolved != r.effective_resolution.is_some()
            || r.entry
                .payload
                .as_ref()
                .is_some_and(|p| p.kind() != r.entry.kind)
    }) {
        return Err(CliError::Usage(
            "invalid `board.list` daemon response: inconsistent resolution or payload kind"
                .to_owned(),
        ));
    }
    if let Some(messages) = messages
        && !messages.iter().eq(entries.iter().map(|r| &r.entry))
    {
        return Err(CliError::Usage(
            "invalid `board.list` daemon response: messages disagree with entries".to_owned(),
        ));
    }
    let (index, entry) = entries
        .into_iter()
        .enumerate()
        .find(|(_, r)| r.entry.seq == target)
        .ok_or_else(|| CliError::Usage(format!("board entry #{target} not found")))?;
    if json_out {
        // Preserve additive fields on the requested entry only.
        Ok(BoardGetOutput::Json(
            json!({ "entry": response["entries"][index] }),
        ))
    } else {
        Ok(BoardGetOutput::Human(format_board_entry(&entry, true)))
    }
}

fn parse_board_list_response(
    val: &Value,
) -> CliResult<(Vec<ResolvedBoardEntry>, Option<Vec<BoardEntry>>)> {
    if !val.is_object() {
        return Err(CliError::Usage(
            "invalid `board.list` daemon response: expected JSON object".to_owned(),
        ));
    }
    let entries_val = val.get("entries").ok_or_else(|| {
        CliError::Usage("invalid `board.list` daemon response: missing `entries` field".to_owned())
    })?;
    if !entries_val.is_array() {
        return Err(CliError::Usage(
            "invalid `board.list` daemon response: `entries` must be an array".to_owned(),
        ));
    }
    let entries: Vec<ResolvedBoardEntry> =
        serde_json::from_value(entries_val.clone()).map_err(|err| {
            CliError::Usage(format!(
                "invalid `board.list` daemon response: invalid `entries` field: {err}"
            ))
        })?;
    let messages = if let Some(messages_val) = val.get("messages") {
        if !messages_val.is_array() {
            return Err(CliError::Usage(
                "invalid `board.list` daemon response: `messages` must be an array".to_owned(),
            ));
        }
        Some(serde_json::from_value(messages_val.clone()).map_err(|err| {
            CliError::Usage(format!(
                "invalid `board.list` daemon response: invalid `messages` field: {err}"
            ))
        })?)
    } else {
        None
    };
    Ok((entries, messages))
}

fn validate_unique_board_seqs<'a>(
    entries: impl IntoIterator<Item = &'a BoardEntry>,
) -> CliResult<BTreeSet<u64>> {
    let mut seen = BTreeSet::new();
    for entry in entries {
        if !seen.insert(entry.seq) {
            return Err(CliError::Usage(format!(
                "invalid `board.list` daemon response: duplicate board entry seq #{}",
                entry.seq
            )));
        }
    }
    Ok(seen)
}

fn routing_entries(value: Value, swarm: &SwarmId) -> CliResult<(Vec<BoardEntry>, u64)> {
    let (resolved, messages) = parse_board_list_response(&value)?;
    let entries: Vec<_> = resolved.into_iter().map(|r| r.entry).collect();
    if messages.as_ref().is_some_and(|rows| rows != &entries) {
        return Err(CliError::Usage(
            "invalid `board.list` daemon response: `messages` and `entries` disagree".to_owned(),
        ));
    }
    let last_seq = match value.get("last_seq") {
        Some(cursor) => cursor.as_u64().ok_or_else(|| {
            CliError::Usage("invalid `board.list` daemon response: invalid `last_seq`".to_owned())
        })?,
        None => entries.iter().map(|e| e.seq).max().unwrap_or(0),
    };
    if value
        .get("swarm_id")
        .is_some_and(|id| id.as_str() != Some(swarm.as_str()))
        || entries
            .iter()
            .any(|e| &e.swarm_id != swarm || e.seq > last_seq)
    {
        return Err(CliError::Usage(
            "invalid `board.list` daemon response: inconsistent swarm or sequence range".to_owned(),
        ));
    }
    Ok((entries, last_seq))
}

fn routing_window(
    value: Value,
    swarm: &SwarmId,
    since: u64,
    thread: Option<&str>,
) -> CliResult<(Vec<BoardEntry>, u64)> {
    let (entries, last_seq) = routing_entries(value, swarm)?;
    // last_seq is global. With resolutions included, only a thread filter
    // can hide the last row of a nonempty suffix.
    if entries.iter().any(|e| {
        e.seq <= since
            || thread
                .zip(e.thread_id.as_deref())
                .is_some_and(|(requested, actual)| requested != actual)
    }) || (thread.is_none() && last_seq > since && !entries.iter().any(|e| e.seq == last_seq))
    {
        return Err(CliError::Usage(
            "invalid `board.list` daemon response: inconsistent filter or cursor".to_owned(),
        ));
    }
    Ok((entries, last_seq))
}

/// Only fetch a second list if a filter might have hidden a response.
/// Its extra rows provide context, never additional report targets.
fn routing_history_request(
    entries: &[BoardEntry],
    seq: Option<u64>,
    since: u64,
    thread: bool,
) -> CliResult<Option<(u64, BTreeSet<u64>)>> {
    if !thread && since == 0 {
        return Ok(None);
    }
    let seen = validate_unique_board_seqs(entries)?;
    let targets = if let Some(seq) = seq {
        if !seen.contains(&seq) {
            return Err(CliError::Usage(format!("board entry #{seq} not found")));
        }
        BTreeSet::from([seq])
    } else {
        entries
            .iter()
            .filter(|e| {
                !e.is_resolution_op() && canonical_board_kind(e) != CanonicalBoardKind::Event
            })
            .map(|e| e.seq)
            .collect()
    };
    let Some(&first) = targets.first() else {
        return Ok(None);
    };
    if entries
        .iter()
        .any(|e| targets.contains(&e.seq) && may_have_earlier_response(e))
    {
        return Ok(Some((0, targets)));
    }
    Ok(thread.then_some((first.saturating_sub(1), targets)))
}

/// Board entries are append-only. A new read cannot replace a selected
/// target or discard an already visible response. Return the additional
/// history rows so the caller can check what the first filter could hide.
fn check_routing_history<'a>(
    initial: &[BoardEntry],
    history: &'a [BoardEntry],
    cursor: u64,
) -> CliResult<BTreeMap<u64, &'a BoardEntry>> {
    let mut by_seq: BTreeMap<_, _> = history.iter().map(|e| (e.seq, e)).collect();
    if by_seq.len() != history.len() {
        validate_unique_board_seqs(history)?;
    }
    for entry in initial.iter().filter(|e| e.seq > cursor) {
        let seq = entry.seq;
        let Some(current) = by_seq.remove(&seq) else {
            return Err(CliError::Usage(format!("board entry #{seq} not found")));
        };
        if current != entry {
            return Err(CliError::Usage(format!(
                "invalid `board.list` daemon response: board entry #{seq} changed between reads"
            )));
        }
    }
    Ok(by_seq)
}

pub(super) fn select_board_routing_reports(
    all_entries: &[BoardEntry],
    target_seqs: Option<&BTreeSet<u64>>,
    seq: Option<u64>,
    pending_only: bool,
    limit: Option<usize>,
) -> CliResult<Vec<BoardRoutingReport>> {
    if limit == Some(0) {
        return Err(CliError::Usage(
            "`--limit` / `-n` must be greater than 0".to_owned(),
        ));
    }

    let seen_seqs = validate_unique_board_seqs(all_entries)?;
    let mut sorted_entries = all_entries.to_vec();
    sorted_entries.sort_by_key(|entry| entry.seq);

    let mut reports: Vec<BoardRoutingReport> = if let Some(target_seq) = seq {
        if let Some(allowed) = target_seqs
            && !allowed.contains(&target_seq)
        {
            return Err(CliError::Usage(format!(
                "board entry #{target_seq} not found"
            )));
        }
        let Some(idx) = sorted_entries.iter().position(|e| e.seq == target_seq) else {
            return Err(CliError::Usage(format!(
                "board entry #{target_seq} not found"
            )));
        };
        vec![analyze_board_entry_routing_report(&sorted_entries, idx)]
    } else if let Some(allowed) = target_seqs {
        for &expected_seq in allowed {
            if !seen_seqs.contains(&expected_seq) {
                return Err(CliError::Usage(format!(
                    "board entry #{expected_seq} not found"
                )));
            }
        }
        sorted_entries
            .iter()
            .enumerate()
            .filter(|(_, entry)| allowed.contains(&entry.seq))
            .map(|(idx, _)| analyze_board_entry_routing_report(&sorted_entries, idx))
            .collect()
    } else {
        sorted_entries
            .iter()
            .enumerate()
            .filter(|(_, entry)| {
                !entry.is_resolution_op()
                    && canonical_board_kind(entry) != CanonicalBoardKind::Event
            })
            .map(|(idx, _)| analyze_board_entry_routing_report(&sorted_entries, idx))
            .collect()
    };

    if pending_only {
        reports.retain(|report| !report.delivery.unconfirmed.is_empty());
    }
    if let Some(n) = limit
        && reports.len() > n
    {
        let drop_count = reports.len() - n;
        reports.drain(..drop_count);
    }

    Ok(reports)
}

fn validate_cli_required_id(flag: &str, raw: &str) -> CliResult<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(CliError::Usage(format!("{flag} must not be empty")));
    }
    if trimmed.len() > 256 || trimmed.chars().any(char::is_control) {
        return Err(CliError::Usage(format!(
            "{flag} must be <= 256 chars and contain no control characters"
        )));
    }
    Ok(trimmed.to_owned())
}

fn validate_cli_optional_id(flag: &str, raw: Option<String>) -> CliResult<Option<String>> {
    match raw {
        None => Ok(None),
        Some(v) => Ok(Some(validate_cli_required_id(flag, &v)?)),
    }
}

fn trim_json_array_tail(val: &mut Value, field: &str, limit: usize) {
    if let Some(arr) = val.get_mut(field).and_then(Value::as_array_mut)
        && arr.len() > limit
    {
        let drop_count = arr.len() - limit;
        arr.drain(..drop_count);
    }
}

fn format_posted_entry_line(entry: &BoardEntry) -> String {
    let delegated_suffix = entry
        .delegated_by
        .as_deref()
        .map(|d| format!(" [delegated by {d}]"))
        .unwrap_or_default();
    let mut parts = vec![format!(
        "#{} [{}] from @{}{} posted",
        entry.seq, entry.kind, entry.from, delegated_suffix
    )];
    if let Some(ref oid) = entry.op_id {
        parts.push(format!("(op: {oid})"));
    }
    if let Some(ref tid) = entry.thread_id {
        parts.push(format!("(thread: {tid})"));
    }
    parts.join(" ")
}

fn reply_to_advisory(reply_to: Option<&str>) -> Option<&'static str> {
    let parent = reply_to?;
    let digits = parent.strip_prefix('#').unwrap_or(parent);
    (!digits.is_empty() && digits.bytes().all(|b| b.is_ascii_digit())).then_some(
        "  note: --reply-to used a literal operation ID. If you meant a sequence number, \
         copy the parent's .entry.op_id from `epsilon board get <SEQ> --swarm <ID> --json`.",
    )
}

fn format_resolved_entry_line(resolved: &ResolvedBoardEntry) -> String {
    format_board_entry(resolved, false)
}

fn format_board_entry(resolved: &ResolvedBoardEntry, show_causal_links: bool) -> String {
    let entry = &resolved.entry;
    let mut badges = Vec::new();
    if entry.is_resolution_op() {
        if let Some(ref res) = entry.resolution {
            badges.push(format!("resolve:{}", res.status));
        } else {
            badges.push("resolve".to_owned());
        }
    } else if !entry.kind.is_default() {
        badges.push(entry.kind.to_string());
    }
    if let Some(ref tid) = entry.thread_id {
        badges.push(format!("thread:{tid}"));
    }
    if let Some(ref oid) = entry.op_id {
        badges.push(format!("op:{oid}"));
    }
    if show_causal_links {
        if let Some(ref peer) = entry.origin_peer {
            badges.push(format!("origin_peer:{peer}"));
        }
        if let Some(ts) = entry.lamport_ts {
            badges.push(format!("lamport_ts:{ts}"));
        }
        if let Some(ref parent) = entry.reply_to {
            badges.push(format!("reply_to:{parent}"));
        }
        if let Some(ref target) = entry.resolves_op_id {
            badges.push(format!("resolves_op_id:{target}"));
        }
        if let Some(resolver) = resolved
            .effective_resolution
            .as_ref()
            .and_then(|r| r.resolver_op_id.as_deref())
        {
            badges.push(format!("resolver_op_id:{resolver}"));
        }
    }
    if resolved.is_resolved {
        if let Some(ref res) = resolved.effective_resolution {
            let mut label = format!("RESOLVED:{}", res.status);
            if let Some(ref choice) = res.chosen_option {
                label.push('=');
                label.push_str(choice);
            }
            badges.push(label);
        } else {
            badges.push("RESOLVED".to_owned());
        }
    } else if !entry.is_resolution_op()
        && matches!(
            entry.kind,
            BoardEntryKind::DecisionRequest | BoardEntryKind::SystemAlert
        )
    {
        badges.push("OPEN".to_owned());
    }

    let delegated_suffix = entry
        .delegated_by
        .as_deref()
        .map(|d| format!(" [delegated by {d}]"))
        .unwrap_or_default();
    if badges.is_empty() {
        format!(
            "#{} [{}]{} {}",
            entry.seq, entry.from, delegated_suffix, entry.body
        )
    } else {
        format!(
            "#{} [{}]{} ({}) {}",
            entry.seq,
            entry.from,
            delegated_suffix,
            badges.join(", "),
            entry.body
        )
    }
}

fn format_thread_summary_line(thread: &BoardThreadSummary) -> String {
    let state = if thread.resolved {
        match &thread.resolution {
            Some(res) => format!("resolved:{}", res.status),
            None => "resolved".to_owned(),
        }
    } else if thread.open_decision_count > 0 {
        format!("open({} decision(s))", thread.open_decision_count)
    } else {
        "open".to_owned()
    };
    format!(
        "{} [{}] {} entries={} by @{}: {}",
        thread.thread_id,
        thread.root_kind,
        state,
        thread.entry_count,
        thread.root_from,
        thread.root_body_preview
    )
}

#[cfg(test)]
mod get_tests;
#[cfg(test)]
mod routing_tests;

#[cfg(test)]
mod tests {
    use epsilon_proto::{
        BoardEntry, BoardEntryKind, BoardResolution, BoardResolutionStatus, BoardThreadSummary,
        ResolvedBoardEntry, SwarmId,
    };

    use super::{
        ResolvedCliBoardSender, format_posted_entry_line, format_resolved_entry_line,
        format_thread_summary_line, resolve_cli_board_sender, select_board_routing_reports,
        validate_cli_optional_id,
    };
    use crate::commands::{BoardArgs, BoardCommands, Commands, parse_cli_from};

    #[test]
    fn reply_to_advisory_explains_literal_decimal_ids() {
        for parent in ["7", "#7", "007", "0", "18446744073709551616"] {
            let note = super::reply_to_advisory(Some(parent)).expect("sequence-like ID");
            assert!(note.contains("--reply-to used a literal operation ID"));
            assert!(note.contains(".entry.op_id"));
            assert!(note.contains("epsilon board get <SEQ> --swarm <ID> --json"));
        }
    }

    #[test]
    fn reply_to_advisory_ignores_missing_and_other_ids() {
        assert_eq!(super::reply_to_advisory(None), None);
        for parent in ["", "#", "##7", "op-7", "7a", "123é", "７", "#٧"] {
            assert_eq!(super::reply_to_advisory(Some(parent)), None, "{parent}");
        }
    }

    #[test]
    fn board_v2_cli_flags_and_subcommands_parse_cleanly() {
        let post = parse_cli_from([
            "epsilon",
            "board",
            "post",
            "--swarm",
            "sw-1",
            "--kind",
            "decision_request",
            "--thread",
            "thr-arch",
            "--reply-to",
            "op-root",
            "--payload-json",
            r#"{"type":"decision_request","question":"Use worktree or fork?","options":["worktree","fork"],"blocking":true}"#,
            "Need a backend decision",
        ])
        .expect("board post v2 parses");
        match post.command {
            Some(Commands::Board(BoardArgs {
                command:
                    BoardCommands::Post {
                        kind,
                        thread,
                        reply_to,
                        payload_json,
                        message,
                        ..
                    },
                ..
            })) => {
                assert_eq!(kind.as_deref(), Some("decision_request"));
                assert_eq!(thread.as_deref(), Some("thr-arch"));
                assert_eq!(reply_to.as_deref(), Some("op-root"));
                assert!(payload_json.is_some());
                assert_eq!(message, vec!["Need a backend decision"]);
            }
            other => panic!("unexpected parse: {other:?}"),
        }

        let resolve = parse_cli_from([
            "epsilon",
            "board",
            "resolve",
            "op-42",
            "--swarm",
            "sw-1",
            "--status",
            "approved",
            "--choice",
            "fork",
            "--rationale",
            "Isolated snapshots",
            "--json",
        ])
        .expect("board resolve parses");
        assert!(resolve.json);
        match resolve.command {
            Some(Commands::Board(BoardArgs {
                command:
                    BoardCommands::Resolve {
                        op_id,
                        status,
                        choice,
                        rationale,
                        ..
                    },
            })) => {
                assert_eq!(op_id, "op-42");
                assert_eq!(status, "approved");
                assert_eq!(choice.as_deref(), Some("fork"));
                assert_eq!(rationale.as_deref(), Some("Isolated snapshots"));
            }
            other => panic!("unexpected parse: {other:?}"),
        }

        let threads = parse_cli_from(["epsilon", "board", "threads", "--open-only"])
            .expect("board threads parses");
        assert!(matches!(
            threads.command,
            Some(Commands::Board(BoardArgs {
                command: BoardCommands::Threads {
                    open_only: true,
                    ..
                },
                ..
            }))
        ));

        let open = parse_cli_from(["epsilon", "board", "open", "--swarm", "sw-1"])
            .expect("board open parses");
        assert!(matches!(
            open.command,
            Some(Commands::Board(BoardArgs {
                command: BoardCommands::Open { .. },
                ..
            }))
        ));

        let routing = parse_cli_from([
            "epsilon",
            "board",
            "routing",
            "--swarm",
            "sw-synth",
            "--since",
            "3",
            "-n",
            "5",
            "--thread",
            "thr-synth",
            "--pending-only",
            "--json",
        ])
        .expect("board routing parses");
        assert!(routing.json);
        match routing.command {
            Some(Commands::Board(BoardArgs {
                command:
                    BoardCommands::Routing {
                        swarm,
                        seq,
                        since,
                        limit,
                        thread,
                        pending_only,
                    },
            })) => {
                assert_eq!(swarm.as_deref(), Some("sw-synth"));
                assert_eq!(seq, None);
                assert_eq!(since, Some(3));
                assert_eq!(limit, Some(5));
                assert_eq!(thread.as_deref(), Some("thr-synth"));
                assert!(pending_only);
            }
            other => panic!("unexpected parse: {other:?}"),
        }

        let routing_seq = parse_cli_from([
            "epsilon", "board", "routing", "--swarm", "sw-synth", "--seq", "12",
        ])
        .expect("board routing --seq parses");
        assert!(!routing_seq.json);
        assert!(matches!(
            routing_seq.command,
            Some(Commands::Board(BoardArgs {
                command: BoardCommands::Routing {
                    seq: Some(12),
                    since: None,
                    limit: None,
                    ..
                },
            }))
        ));

        // `--seq` conflicts with `--since` and `--limit`.
        assert!(
            parse_cli_from(["epsilon", "board", "routing", "--seq", "12", "--since", "5"]).is_err()
        );
        assert!(
            parse_cli_from(["epsilon", "board", "routing", "--seq", "12", "--limit", "2"]).is_err()
        );
        assert!(parse_cli_from(["epsilon", "board", "routing", "--seq", "12", "-n", "2"]).is_err());
    }

    #[test]
    fn board_routing_selection_sorts_rejects_duplicate_seq_and_keeps_unlinked_pending() {
        let e1 = BoardEntry {
            seq: 1,
            swarm_id: SwarmId::from("sw-synth"),
            from: "lead-alpha".to_owned(),
            delegated_by: None,
            mentions: vec!["worker-1".to_owned()],
            body: "Task for @worker-1".to_owned(),
            ts_ms: 100,
            op_id: Some("op-1".to_owned()),
            origin_peer: None,
            lamport_ts: Some(1),
            kind: BoardEntryKind::DecisionRequest,
            thread_id: Some("thr-1".to_owned()),
            reply_to: None,
            payload: None,
            resolves_op_id: None,
            resolution: None,
        };
        let e2 = BoardEntry {
            seq: 2,
            swarm_id: SwarmId::from("sw-synth"),
            from: "worker-1".to_owned(),
            delegated_by: None,
            mentions: vec![],
            body: "resolved".to_owned(),
            ts_ms: 110,
            op_id: Some("op-2".to_owned()),
            origin_peer: None,
            lamport_ts: Some(2),
            kind: BoardEntryKind::Message,
            thread_id: Some("thr-1".to_owned()),
            reply_to: None,
            payload: None,
            resolves_op_id: Some("op-1".to_owned()),
            resolution: Some(BoardResolution {
                status: BoardResolutionStatus::Approved,
                chosen_option: None,
                rationale: None,
                resolved_by: Some("worker-1".to_owned()),
                resolved_at_ms: Some(110),
                resolver_op_id: Some("op-2".to_owned()),
            }),
        };
        let e3 = BoardEntry {
            seq: 3,
            swarm_id: SwarmId::from("sw-synth"),
            from: "lead-alpha".to_owned(),
            delegated_by: None,
            mentions: vec!["worker-2".to_owned()],
            body: "Still waiting on @worker-2".to_owned(),
            ts_ms: 120,
            op_id: Some("op-3".to_owned()),
            origin_peer: None,
            lamport_ts: Some(3),
            kind: BoardEntryKind::Message,
            thread_id: None,
            reply_to: None,
            payload: None,
            resolves_op_id: None,
            resolution: None,
        };
        // #4: later unlinked post from worker-2 MUST NOT clear #3 from unconfirmed / --pending-only!
        let e4 = BoardEntry {
            seq: 4,
            swarm_id: SwarmId::from("sw-synth"),
            from: "worker-2".to_owned(),
            delegated_by: None,
            mentions: vec![],
            body: "unrelated status note".to_owned(),
            ts_ms: 130,
            op_id: Some("op-4".to_owned()),
            origin_peer: None,
            lamport_ts: Some(4),
            kind: BoardEntryKind::Message,
            thread_id: None,
            reply_to: None,
            payload: None,
            resolves_op_id: None,
            resolution: None,
        };

        // Pass unsorted entries to verify deterministic sorting by `seq` before reporting/limit.
        let unsorted = vec![e4.clone(), e3.clone(), e1.clone(), e2.clone()];

        let all =
            select_board_routing_reports(&unsorted, None, None, false, None).expect("all reports");
        assert_eq!(all.iter().map(|r| r.seq).collect::<Vec<_>>(), vec![1, 3, 4]);
        assert!(all[0].delivery.unconfirmed.is_empty());
        assert_eq!(all[0].delivery.explicit_responses.len(), 1);
        assert_eq!(all[0].delivery.explicit_responses[0].seq, 2);
        assert_eq!(all[1].delivery.unconfirmed, vec!["worker-2"]);
        assert_eq!(all[1].delivery.later_unlinked_posts.len(), 1);
        assert_eq!(all[1].delivery.later_unlinked_posts[0].seq, 4);

        // `--pending-only` MUST still include #3 even though worker-2 posted unlinked #4.
        let pending = select_board_routing_reports(&unsorted, None, None, true, None)
            .expect("pending reports");
        assert_eq!(pending.len(), 1);
        assert_eq!(pending[0].seq, 3);
        assert_eq!(pending[0].delivery.unconfirmed, vec!["worker-2"]);

        // `--limit 2` on unsorted input returns the last 2 entries in ascending seq order (#3, #4).
        let limited = select_board_routing_reports(&unsorted, None, None, false, Some(2))
            .expect("limited reports");
        assert_eq!(
            limited.iter().map(|r| r.seq).collect::<Vec<_>>(),
            vec![3, 4]
        );

        // Duplicate `seq` MUST fail closed.
        let dup_entries = vec![e1.clone(), e1];
        let dup_err = select_board_routing_reports(&dup_entries, None, None, false, None)
            .expect_err("duplicate seq must fail closed");
        assert!(dup_err.to_string().contains("duplicate board entry seq #1"));

        // `--limit 0` fails closed.
        assert!(select_board_routing_reports(&unsorted, None, None, false, Some(0)).is_err());

        // `--seq 99` missing fails closed.
        let missing = select_board_routing_reports(&unsorted, None, Some(99), false, None)
            .expect_err("missing seq must fail closed");
        assert!(missing.to_string().contains("#99 not found"));
    }

    #[test]
    fn board_v2_cli_formatters_and_id_validation() {
        assert!(validate_cli_optional_id("--thread", Some("   ".to_owned())).is_err());
        assert!(validate_cli_optional_id("--thread", Some("bad\nid".to_owned())).is_err());
        assert_eq!(
            validate_cli_optional_id("--thread", Some(" thr-1 ".to_owned())).unwrap(),
            Some("thr-1".to_owned())
        );

        let entry = BoardEntry {
            seq: 4,
            swarm_id: SwarmId::from("sw-1"),
            from: "coordinator".to_owned(),
            delegated_by: None,
            mentions: vec![],
            body: "Pick backend".to_owned(),
            ts_ms: 100,
            op_id: Some("op-4".to_owned()),
            origin_peer: None,
            lamport_ts: Some(4),
            kind: BoardEntryKind::DecisionRequest,
            thread_id: Some("thr-1".to_owned()),
            reply_to: None,
            payload: None,
            resolves_op_id: None,
            resolution: None,
        };
        let posted = format_posted_entry_line(&entry);
        assert!(posted.contains("#4 [decision_request] from @coordinator posted"));
        assert!(posted.contains("(op: op-4)"));
        assert!(posted.contains("(thread: thr-1)"));

        let resolved = ResolvedBoardEntry {
            entry,
            is_resolved: true,
            effective_resolution: Some(BoardResolution {
                status: BoardResolutionStatus::Approved,
                chosen_option: Some("hyperrepo".to_owned()),
                rationale: None,
                resolved_by: Some("user".to_owned()),
                resolved_at_ms: Some(200),
                resolver_op_id: Some("op-5".to_owned()),
            }),
        };
        let line = format_resolved_entry_line(&resolved);
        assert!(line.contains("RESOLVED:approved=hyperrepo"));

        let summary = BoardThreadSummary {
            thread_id: "thr-1".to_owned(),
            root_seq: 4,
            root_op_id: Some("op-4".to_owned()),
            root_kind: BoardEntryKind::DecisionRequest,
            root_from: "coordinator".to_owned(),
            root_body_preview: "Pick backend".to_owned(),
            entry_count: 2,
            latest_seq: 5,
            latest_ts_ms: 200,
            participants: vec!["coordinator".to_owned(), "user".to_owned()],
            open_decision_count: 0,
            resolved: true,
            resolution: resolved.effective_resolution,
        };
        let tline = format_thread_summary_line(&summary);
        assert!(tline.contains("thr-1 [decision_request] resolved:approved entries=2"));
    }

    #[test]
    fn resolve_cli_board_sender_preserves_cross_swarm_and_blocks_impersonation() {
        let build = SwarmId::from("build");

        // Operator default (neither CLI --from nor env set).
        assert_eq!(
            resolve_cli_board_sender(&build, None, None, None),
            ResolvedCliBoardSender {
                from: "user".to_owned(),
                from_swarm: None,
            }
        );

        // Same-swarm inherited env omits `from_swarm`.
        assert_eq!(
            resolve_cli_board_sender(
                &build,
                None,
                Some("coordinator".to_owned()),
                Some("build".to_owned()),
            ),
            ResolvedCliBoardSender {
                from: "coordinator".to_owned(),
                from_swarm: None,
            }
        );

        // Cross-swarm inherited env preserves originating `$EPSILON_SWARM`.
        assert_eq!(
            resolve_cli_board_sender(
                &build,
                None,
                Some("coordinator".to_owned()),
                Some("quality".to_owned()),
            ),
            ResolvedCliBoardSender {
                from: "coordinator".to_owned(),
                from_swarm: Some(SwarmId::from("quality")),
            }
        );

        // Cross-swarm redundant explicit `--from coordinator` matching `$EPSILON_AGENT` keeps `from_swarm`.
        assert_eq!(
            resolve_cli_board_sender(
                &build,
                Some(" coordinator ".to_owned()),
                Some("coordinator".to_owned()),
                Some("quality".to_owned()),
            ),
            ResolvedCliBoardSender {
                from: "coordinator".to_owned(),
                from_swarm: Some(SwarmId::from("quality")),
            }
        );

        // Solo session inherited env (`EPSILON_AGENT=solo`, no `EPSILON_SWARM`) NEVER rewrites to `user`.
        assert_eq!(
            resolve_cli_board_sender(&build, None, Some("solo".to_owned()), None),
            ResolvedCliBoardSender {
                from: "solo".to_owned(),
                from_swarm: None,
            }
        );

        // Authorized system/owner actor never attaches `from_swarm` even if `$EPSILON_SWARM` is set.
        assert_eq!(
            resolve_cli_board_sender(
                &build,
                None,
                Some("user".to_owned()),
                Some("quality".to_owned()),
            ),
            ResolvedCliBoardSender {
                from: "user".to_owned(),
                from_swarm: None,
            }
        );
        assert_eq!(
            resolve_cli_board_sender(
                &build,
                Some("system".to_owned()),
                Some("system".to_owned()),
                Some("quality".to_owned()),
            ),
            ResolvedCliBoardSender {
                from: "system".to_owned(),
                from_swarm: None,
            }
        );

        // Explicit different `--from` does not inherit an unrelated `$EPSILON_SWARM`.
        assert_eq!(
            resolve_cli_board_sender(
                &build,
                Some("lead-alpha".to_owned()),
                Some("coordinator".to_owned()),
                Some("quality".to_owned()),
            ),
            ResolvedCliBoardSender {
                from: "lead-alpha".to_owned(),
                from_swarm: None,
            }
        );
        assert_eq!(
            resolve_cli_board_sender(
                &build,
                Some("user".to_owned()),
                Some("coordinator".to_owned()),
                Some("quality".to_owned()),
            ),
            ResolvedCliBoardSender {
                from: "user".to_owned(),
                from_swarm: None,
            }
        );
    }
}
