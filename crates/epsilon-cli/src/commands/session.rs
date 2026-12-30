//! Session tools, background task, schedule, and MCP CLI subcommands
//! (ADRs 0005, 0006, 0007, 0008).

use std::fs;
use std::io::{self, IsTerminal, Read, Seek, SeekFrom};
use std::path::Path;

use epsilon_daemon::{RpcClient, RpcClientError};
use epsilon_proto::{
    McpCallResult, McpServerInfo, McpToolInfo, ModelConfig, RpcError, ScheduleInfo, ScheduleKind,
    TaskInfo, TaskState,
};
use serde::Deserialize;
use serde_json::{Value, json};

use super::{
    CliError, CliResult, McpArgs, McpCommands, ScheduleArgs, ScheduleCommands, SessionArgs,
    SessionCommands, TaskArgs, TaskCommands, bool_toggle_pair, parse_duration_ms, print_json,
    read_stdin_to_string, resolve_mcp_workspace_path, resolve_session_id,
};

#[cfg(test)]
mod task_list_tests;

/// Maximum visible character width for `task.command` in `epsilon task list`.
const TASK_LIST_COMMAND_MAX_CHARS: usize = 80;

/// Maximum byte window read from the end of a task log file for `epsilon task status --tail`.
const TASK_STATUS_TAIL_MAX_BYTES: usize = 256 * 1024;

pub(super) fn format_task_command_preview(command: &str, max_chars: usize) -> String {
    let mut out = String::new();
    let mut iter = command
        .chars()
        .map(|c| if c == '\r' || c == '\n' { ' ' } else { c });
    for c in iter.by_ref().take(max_chars) {
        out.push(c);
    }
    if iter.next().is_some() {
        if max_chars <= 3 {
            return ".".repeat(max_chars);
        }
        let truncated: String = out.chars().take(max_chars - 3).collect();
        format!("{truncated}...")
    } else {
        out
    }
}

pub(super) fn read_bounded_tail_lines(
    path: &Path,
    num_lines: usize,
    max_bytes: usize,
) -> CliResult<Option<Vec<String>>> {
    if num_lines == 0 || max_bytes == 0 {
        return Ok(Some(Vec::new()));
    }

    let meta = match fs::metadata(path) {
        Ok(m) => m,
        Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(err) => return Err(CliError::Io(err)),
    };
    if !meta.is_file() {
        return Err(CliError::Usage(format!(
            "task log '{}' must be a regular file",
            path.display()
        )));
    }

    let mut opts = fs::OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(libc::O_NONBLOCK);
    }
    let mut file = match opts.open(path) {
        Ok(f) => f,
        Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(err) => return Err(CliError::Io(err)),
    };

    let fmeta = file.metadata()?;
    if !fmeta.is_file() {
        return Err(CliError::Usage(format!(
            "task log '{}' must be a regular file",
            path.display()
        )));
    }

    let file_len = fmeta.len();
    let start_offset = file_len.saturating_sub(max_bytes as u64);
    if start_offset > 0 {
        file.seek(SeekFrom::Start(start_offset))?;
    }

    let mut buf = Vec::with_capacity(
        usize::try_from(file_len.saturating_sub(start_offset))
            .unwrap_or(max_bytes)
            .min(max_bytes),
    );
    file.take(max_bytes as u64).read_to_end(&mut buf)?;

    let text = String::from_utf8_lossy(&buf);
    let slice = if start_offset > 0 {
        match text.find('\n') {
            Some(pos) => &text[pos + 1..],
            None => text.as_ref(),
        }
    } else {
        text.as_ref()
    };

    let mut lines: Vec<String> = slice.lines().map(ToOwned::to_owned).collect();
    if lines.len() > num_lines {
        let drop_count = lines.len() - num_lines;
        lines.drain(..drop_count);
    }
    Ok(Some(lines))
}

enum TaskListOutput {
    Json(Value),
    Human(Vec<TaskInfo>),
}

async fn task_list(
    client: &RpcClient,
    session: Option<&str>,
    running: bool,
    json_out: bool,
) -> CliResult<TaskListOutput> {
    let params = match session {
        Some(sid) => json!({ "session_id": sid }),
        None => json!({}),
    };
    let mut query = params.clone();
    if running {
        query["running"] = json!(true);
    }

    let mut reply = match client.call("task.list", query).await {
        // Only a legacy Daemon rejecting this exact optional field warrants a retry.
        Err(RpcClientError::Rpc {
            code: RpcError::INVALID_PARAMS,
            message,
            data: None,
        }) if running
            && message == "invalid params: unknown field `running`, expected `session_id`" =>
        {
            client.call("task.list", params).await?
        }
        result => result?,
    };

    // Older Daemons can also ignore the filter. Validate every row before discarding
    // terminal tasks, and preserve the original JSON including any extra fields.
    let rows = reply
        .get_mut("tasks")
        .and_then(Value::as_array_mut)
        .ok_or_else(|| RpcClientError::Protocol("task.list requires a tasks array".into()))?;
    let mut tasks = Vec::new();
    for row in std::mem::take(rows) {
        // Serde also accepts positional arrays for some tagged unit variants.
        if !row.is_object() || !row["state"].is_object() || !row["state"]["state"].is_string() {
            return Err(RpcClientError::Protocol("invalid task.list row".into()).into());
        }
        let task = TaskInfo::deserialize(&row)?;
        if session.is_some_and(|sid| sid != task.session_id.as_str()) {
            return Err(
                RpcClientError::Protocol("task.list returned another session".into()).into(),
            );
        }
        if task.state == TaskState::Running && task.finished_at_ms.is_some() {
            return Err(RpcClientError::Protocol("running task has a finish time".into()).into());
        }
        if running && task.state != TaskState::Running {
            continue;
        }
        if json_out {
            rows.push(row);
        } else {
            tasks.push(task);
        }
    }
    if json_out {
        Ok(TaskListOutput::Json(reply))
    } else {
        tasks.sort_by_key(|task| task.state != TaskState::Running);
        Ok(TaskListOutput::Human(tasks))
    }
}

pub(super) async fn run_task_command(
    client: &RpcClient,
    is_remote: bool,
    args: TaskArgs,
    json_out: bool,
) -> CliResult<()> {
    match args.command {
        TaskCommands::List { session, running } => {
            match task_list(client, session.as_deref(), running, json_out).await? {
                TaskListOutput::Json(val) => print_json(&val)?,
                TaskListOutput::Human(tasks) if tasks.is_empty() => println!("no tasks"),
                TaskListOutput::Human(tasks) => {
                    for task in tasks {
                        println!(
                            "{}\t{:?}\tsession={}\t{}",
                            task.id,
                            task.state,
                            task.session_id,
                            format_task_command_preview(&task.command, TASK_LIST_COMMAND_MAX_CHARS)
                        );
                    }
                }
            }
        }
        TaskCommands::Status { id, tail } => {
            if tail == Some(0) {
                return Err(CliError::Usage(
                    "`--tail` must be greater than 0".to_owned(),
                ));
            }
            if is_remote && tail.is_some() {
                return Err(CliError::Usage(
                    "`task status --tail` is not supported for remote log paths".to_owned(),
                ));
            }
            let mut val = client.call("task.status", json!({ "task_id": id })).await?;
            let parsed_task = val
                .get("task")
                .and_then(|v| serde_json::from_value::<TaskInfo>(v.clone()).ok());
            let tail_lines = match (
                tail,
                parsed_task.as_ref().and_then(|t| t.log_path.as_deref()),
            ) {
                (Some(n), Some(log_path)) => {
                    read_bounded_tail_lines(Path::new(log_path), n, TASK_STATUS_TAIL_MAX_BYTES)?
                }
                _ => None,
            };
            if json_out {
                if tail.is_some()
                    && let Some(obj) = val.as_object_mut()
                {
                    obj.insert(
                        "log_tail".to_owned(),
                        match tail_lines {
                            Some(lines) => json!(lines),
                            None => Value::Null,
                        },
                    );
                }
                print_json(&val)?;
            } else if let Some(task) = parsed_task {
                println!(
                    "{} state={:?} session={} cwd={} log={} cmd={}",
                    task.id,
                    task.state,
                    task.session_id,
                    task.cwd,
                    task.log_path.as_deref().unwrap_or("-"),
                    epsilon_core::truncate_command_summary(&task.command, 200)
                );
                if let Some(lines) = tail_lines {
                    println!("--- log tail ({} lines) ---", lines.len());
                    for line in lines {
                        println!("{line}");
                    }
                }
            } else {
                print_json(&val)?;
            }
        }
        TaskCommands::Input { id, text } => {
            let val = client
                .call("task.input", json!({ "task_id": id, "input": text }))
                .await?;
            if json_out {
                print_json(&val)?;
            } else {
                println!("sent input to task {id}");
            }
        }
        TaskCommands::Kill { id } => {
            let mut payload = json!({ "task_id": id });
            if let Ok(caller_sid) = std::env::var("EPSILON_SESSION") {
                let trimmed = caller_sid.trim();
                if !trimmed.is_empty() {
                    payload["caller_session_id"] = json!(trimmed);
                }
            }
            let val = client.call("task.kill", payload).await?;
            if json_out {
                print_json(&val)?;
            } else {
                let state = val
                    .get("state")
                    .cloned()
                    .and_then(|s| serde_json::from_value::<TaskState>(s).ok());
                match state {
                    Some(TaskState::Exited { exit_code }) => {
                        println!("task {id} already exited (exit code {exit_code})");
                    }
                    Some(TaskState::Failed { message }) => {
                        println!("task {id} already failed ({message})");
                    }
                    Some(TaskState::Killed)
                        if val.get("already_killed").and_then(Value::as_bool) == Some(true) =>
                    {
                        println!("task {id} was already killed");
                    }
                    _ if val.get("already_exited").and_then(Value::as_bool) == Some(true) => {
                        println!("task {id} already exited");
                    }
                    _ if val.get("already_failed").and_then(Value::as_bool) == Some(true) => {
                        println!("task {id} already failed");
                    }
                    _ if val.get("killed").and_then(Value::as_bool) == Some(false) => {
                        println!("task {id} was not running and was not killed");
                    }
                    _ => {
                        println!("killed task {id}");
                    }
                }
            }
        }
    }
    Ok(())
}

// -----------------------------------------------------------------------------
// Schedule commands
// -----------------------------------------------------------------------------

pub(super) async fn run_schedule_command(
    client: &RpcClient,
    args: ScheduleArgs,
    json_out: bool,
) -> CliResult<()> {
    match args.command {
        ScheduleCommands::Once {
            duration,
            prompt,
            session,
            cancel_on,
        } => {
            let duration_ms = parse_duration_ms(&duration)?;
            let session_id = resolve_session_id(session)?;
            let mut params = json!({
                "session_id": session_id,
                "kind": "once",
                "duration_ms": duration_ms,
                "prompt": prompt,
            });
            if let Some(cond) = cancel_on
                && let Some(obj) = params.as_object_mut()
            {
                obj.insert("cancel_on".to_owned(), Value::String(cond));
            }
            let val = client.call("schedule.create", params).await?;
            if json_out {
                print_json(&val)?;
            } else if let Some(info) = val
                .get("schedule")
                .and_then(|v| serde_json::from_value::<ScheduleInfo>(v.clone()).ok())
            {
                println!(
                    "scheduled once {} session={} duration_ms={}",
                    info.id, info.session_id, duration_ms
                );
            } else {
                print_json(&val)?;
            }
        }
        ScheduleCommands::Cron {
            expr,
            prompt,
            session,
            max_runs,
        } => {
            let session_id = resolve_session_id(session)?;
            let mut params = json!({
                "session_id": session_id,
                "kind": "cron",
                "expression": expr,
                "prompt": prompt,
            });
            if let Some(limit) = max_runs
                && let Some(obj) = params.as_object_mut()
            {
                obj.insert("max_runs".to_owned(), json!(limit));
            }
            let val = client.call("schedule.create", params).await?;
            if json_out {
                print_json(&val)?;
            } else if let Some(info) = val
                .get("schedule")
                .and_then(|v| serde_json::from_value::<ScheduleInfo>(v.clone()).ok())
            {
                println!("scheduled cron {} session={}", info.id, info.session_id);
            } else {
                print_json(&val)?;
            }
        }
        ScheduleCommands::List { session } => {
            let params = match session {
                Some(sid) => json!({ "session_id": sid }),
                None => json!({}),
            };
            let val = client.call("schedule.list", params).await?;
            if json_out {
                print_json(&val)?;
            } else {
                let schedules: Vec<ScheduleInfo> = val
                    .get("schedules")
                    .cloned()
                    .and_then(|v| serde_json::from_value(v).ok())
                    .unwrap_or_default();
                if schedules.is_empty() {
                    println!("no schedules");
                } else {
                    for s in schedules {
                        let kind_label = match &s.kind {
                            ScheduleKind::Once { fire_at_ms, .. } => {
                                format!("once@{fire_at_ms}")
                            }
                            ScheduleKind::Cron { expression, .. } => {
                                format!("cron({expression})")
                            }
                        };
                        println!(
                            "{}\t{}\tactive={}\truns={}\tsession={}\t{}",
                            s.id, kind_label, s.active, s.runs, s.session_id, s.prompt
                        );
                    }
                }
            }
        }
        ScheduleCommands::Cancel { id } => {
            let val = client
                .call("schedule.cancel", json!({ "schedule_id": id }))
                .await?;
            if json_out {
                print_json(&val)?;
            } else if val.get("cancelled").and_then(Value::as_bool) == Some(false) {
                println!("schedule {id} is already inactive");
            } else {
                println!("cancelled schedule {id}");
            }
        }
    }
    Ok(())
}

// -----------------------------------------------------------------------------
// MCP commands
// -----------------------------------------------------------------------------

pub(super) async fn run_mcp_command(
    client: &RpcClient,
    is_remote: bool,
    args: McpArgs,
    json_out: bool,
) -> CliResult<()> {
    let workspace_res = resolve_mcp_workspace_path(is_remote, args.cwd.as_deref());

    match args.command {
        McpCommands::Servers => {
            let workspace_path = match workspace_res {
                Ok(ws) => ws,
                Err(err) => {
                    return Err(if json_out {
                        emit_mcp_error_json(None, err)
                    } else {
                        err
                    });
                }
            };
            let mut params = json!({});
            if let Some(ws) = workspace_path
                && let Some(obj) = params.as_object_mut()
            {
                obj.insert("workspace_path".to_owned(), Value::String(ws));
            }
            let val = match client.call("mcp.servers", params).await {
                Ok(val) => val,
                Err(err) => {
                    return Err(if json_out {
                        emit_mcp_error_json(None, err.into())
                    } else {
                        err.into()
                    });
                }
            };
            if json_out {
                print_json(&val)?;
            } else {
                let servers: Vec<McpServerInfo> = val
                    .get("servers")
                    .cloned()
                    .and_then(|v| serde_json::from_value(v).ok())
                    .unwrap_or_default();
                if servers.is_empty() {
                    println!("no MCP servers configured");
                } else {
                    for s in servers {
                        println!(
                            "{}\t{:?}\t{:?}\t{}",
                            s.name, s.transport, s.health, s.description
                        );
                    }
                }
            }
        }
        McpCommands::Tools { server, filter } => {
            let workspace_path = match workspace_res {
                Ok(ws) => ws,
                Err(err) => {
                    return Err(if json_out {
                        emit_mcp_error_json(Some(&server), err)
                    } else {
                        err
                    });
                }
            };
            let mut params = json!({ "server": server });
            if let Some(obj) = params.as_object_mut() {
                if let Some(f) = filter {
                    obj.insert("filter".to_owned(), Value::String(f));
                }
                if let Some(ws) = workspace_path {
                    obj.insert("workspace_path".to_owned(), Value::String(ws));
                }
            }
            let val = match client.call("mcp.tools", params).await {
                Ok(val) => val,
                Err(err) => {
                    return Err(if json_out {
                        emit_mcp_error_json(Some(&server), err.into())
                    } else {
                        err.into()
                    });
                }
            };
            if json_out {
                print_json(&val)?;
            } else {
                let tools: Vec<McpToolInfo> = val
                    .get("tools")
                    .cloned()
                    .and_then(|v| serde_json::from_value(v).ok())
                    .unwrap_or_default();
                if tools.is_empty() {
                    println!("no tools found");
                } else {
                    for tool in tools {
                        println!("{}\t{}", tool.name, tool.description);
                    }
                }
            }
        }
        McpCommands::Call { server, tool, args } => {
            let workspace_path = match workspace_res {
                Ok(ws) => ws,
                Err(err) => return Err(emit_mcp_call_error_json(&server, &tool, err)),
            };
            let arguments = match parse_mcp_call_arguments(args.as_deref()) {
                Ok(arguments) => arguments,
                Err(err) => return Err(emit_mcp_call_error_json(&server, &tool, err)),
            };
            let mut params = json!({
                "server": server,
                "tool": tool,
                "arguments": arguments,
            });
            if let Some(ws) = workspace_path
                && let Some(obj) = params.as_object_mut()
            {
                obj.insert("workspace_path".to_owned(), Value::String(ws));
            }
            let val = match client.call("mcp.call", params).await {
                Ok(val) => val,
                Err(err) => return Err(emit_mcp_call_error_json(&server, &tool, err.into())),
            };
            if let Some(call_res) = val
                .get("result")
                .and_then(|v| serde_json::from_value::<McpCallResult>(v.clone()).ok())
            {
                print_json(&serde_json::to_value(&call_res)?)?;
                if call_res.is_error {
                    return Err(CliError::ReportedJson(format!(
                        "MCP tool '{}/{}' returned an error: {}",
                        call_res.server, call_res.tool, call_res.content
                    )));
                }
            } else {
                print_json(&val)?;
            }
        }
        McpCommands::Restart { server } => {
            let workspace_path = match workspace_res {
                Ok(ws) => ws,
                Err(err) => {
                    return Err(if json_out {
                        emit_mcp_error_json(Some(&server), err)
                    } else {
                        err
                    });
                }
            };
            let mut params = json!({ "server": server });
            if let Some(ws) = workspace_path
                && let Some(obj) = params.as_object_mut()
            {
                obj.insert("workspace_path".to_owned(), Value::String(ws));
            }
            let val = match client.call("mcp.restart", params).await {
                Ok(val) => val,
                Err(err) => {
                    return Err(if json_out {
                        emit_mcp_error_json(Some(&server), err.into())
                    } else {
                        err.into()
                    });
                }
            };
            if json_out {
                print_json(&val)?;
            } else if let Some(info) = val
                .get("server")
                .and_then(|v| serde_json::from_value::<McpServerInfo>(v.clone()).ok())
            {
                println!(
                    "restarted MCP server {} (health: {:?})",
                    info.name, info.health
                );
            } else {
                print_json(&val)?;
            }
        }
    }
    Ok(())
}

fn mcp_error_details(err: &CliError) -> (&'static str, Option<i64>, String) {
    let message = err.to_string();
    let (code, lower) = match err {
        CliError::Rpc(RpcClientError::Rpc {
            code,
            message: rpc_msg,
            ..
        }) => (Some(i64::from(*code)), rpc_msg.to_ascii_lowercase()),
        _ => (None, message.to_ascii_lowercase()),
    };
    let primary = lower
        .split(" (stderr:")
        .next()
        .unwrap_or(&lower)
        .split("; stderr:")
        .next()
        .unwrap_or(&lower);
    let kind = match err {
        CliError::Json(_) => "invalid_arguments",
        _ if primary.contains("timed out") || primary.contains("timeout") => "timeout",
        _ if primary.contains("unsupported mcp protocolversion") => "protocol_error",
        _ if primary.contains("malformed") => "malformed_result",
        _ if primary.contains("protocolversion") => "protocol_error",
        _ if primary.contains("exited")
            || primary.contains("eof")
            || primary.contains("broken pipe")
            || primary.contains("writing to mcp stdio")
            || primary.contains("reader terminated") =>
        {
            "crash"
        }
        _ if primary.contains("tool arguments must be a json object")
            || primary.contains("must not be empty") =>
        {
            "invalid_arguments"
        }
        CliError::Rpc(RpcClientError::Rpc { .. }) => "rpc_error",
        _ => "mcp_error",
    };
    (kind, code, message)
}

fn build_mcp_error_object(err: &CliError) -> (Value, String) {
    let (kind, code, message) = mcp_error_details(err);
    let mut err_obj = serde_json::Map::new();
    err_obj.insert("kind".to_owned(), Value::String(kind.to_owned()));
    if let Some(code) = code {
        err_obj.insert("code".to_owned(), json!(code));
    }
    err_obj.insert("message".to_owned(), Value::String(message.clone()));
    (Value::Object(err_obj), message)
}

fn emit_mcp_call_error_json(server: &str, tool: &str, err: CliError) -> CliError {
    let (error_obj, message) = build_mcp_error_object(&err);
    let payload = json!({
        "server": server,
        "tool": tool,
        "is_error": true,
        "error": error_obj,
    });
    if let Err(io_err) = print_json(&payload) {
        return io_err;
    }
    CliError::ReportedJson(message)
}

fn emit_mcp_error_json(server: Option<&str>, err: CliError) -> CliError {
    let (error_obj, message) = build_mcp_error_object(&err);
    let mut payload = serde_json::Map::new();
    if let Some(server) = server {
        payload.insert("server".to_owned(), Value::String(server.to_owned()));
    }
    payload.insert("error".to_owned(), error_obj);
    if let Err(io_err) = print_json(&Value::Object(payload)) {
        return io_err;
    }
    CliError::ReportedJson(message)
}

fn parse_mcp_call_arguments(raw_arg: Option<&str>) -> CliResult<Value> {
    let json_text = match raw_arg {
        Some("-") => read_stdin_to_string()?,
        Some(text) => text.to_owned(),
        None => {
            if !io::stdin().is_terminal() {
                let piped = read_stdin_to_string()?;
                if piped.trim().is_empty() {
                    return Ok(json!({}));
                }
                piped
            } else {
                return Ok(json!({}));
            }
        }
    };
    let parsed: Value = serde_json::from_str(json_text.trim())?;
    Ok(parsed)
}

// -----------------------------------------------------------------------------
// Session inspection and tools
// -----------------------------------------------------------------------------

/// A zero-length tail retrieves just the session metadata. Omitting the limit preserves
/// the complete snapshot, including off-branch entries, for existing JSON consumers.
pub(super) async fn open_snapshot(
    client: &RpcClient,
    session_id: &epsilon_proto::SessionId,
    tail_limit: Option<usize>,
    before_entry_id: Option<String>,
) -> CliResult<Value> {
    let mut params = json!({ "session_id": session_id });
    if let Some(limit) = tail_limit {
        params["tail_limit"] = json!(limit);
        params["include_active_branch"] = json!(false);
        if let Some(cursor) = before_entry_id {
            params["before_entry_id"] = Value::String(cursor);
        }
    }
    client.call("session.open", params).await.map_err(|err| {
        if tail_limit != Some(0)
            && let RpcClientError::Disconnected(reason) = &err
            && reason.starts_with("server frame exceeded maximum size (")
        {
            return CliError::Usage(format!(
                "{err}\nRequest a smaller page with --tail-limit <COUNT> --json. Each entry must fit in one frame."
            ));
        }
        err.into()
    })
}

pub(super) async fn run_session_command(
    client: &RpcClient,
    args: SessionArgs,
    json_out: bool,
) -> CliResult<()> {
    match args.command {
        SessionCommands::List { include_system } => {
            let mut params = serde_json::Map::new();
            if include_system {
                params.insert("include_system".to_owned(), json!(true));
            }
            let val = client.call("session.list", Value::Object(params)).await?;
            if json_out {
                print_json(&val)?;
            } else {
                let sessions = val
                    .get("sessions")
                    .and_then(Value::as_array)
                    .map(Vec::as_slice)
                    .unwrap_or(&[]);
                if sessions.is_empty() {
                    println!("no sessions");
                } else {
                    for item in sessions {
                        let meta = item.get("meta").unwrap_or(item);
                        let sid = meta
                            .get("session_id")
                            .and_then(Value::as_str)
                            .unwrap_or("-");
                        let model = meta
                            .get("model")
                            .and_then(|m| m.get("model"))
                            .and_then(Value::as_str)
                            .unwrap_or("-");
                        let state = item.get("state").and_then(Value::as_str).unwrap_or("idle");
                        let title = meta
                            .get("title")
                            .or_else(|| meta.get("agent_name"))
                            .or_else(|| meta.get("project_key"))
                            .and_then(Value::as_str)
                            .unwrap_or("-");
                        println!("{sid}\t{state}\tmodel={model}\t{title}");
                    }
                }
            }
        }
        SessionCommands::Open {
            session_id,
            tail_limit,
            before_entry_id,
        } => {
            let sid = resolve_session_id(session_id)?;
            let limit = tail_limit.map(|n| n.get()).or((!json_out).then_some(0));
            let val = open_snapshot(client, &sid, limit, before_entry_id).await?;
            if json_out {
                print_json(&val)?;
            } else {
                let summary = val.get("session").unwrap_or(&val);
                let model = summary
                    .pointer("/model/model")
                    .or_else(|| val.pointer("/meta/model/model"))
                    .and_then(Value::as_str)
                    .unwrap_or("-");
                let state = summary
                    .get("state")
                    .and_then(Value::as_str)
                    .filter(|s| !s.trim().is_empty())
                    .ok_or_else(|| CliError::Usage("session.open missing state".into()))?;
                let total = val
                    .get("total_entries")
                    .or_else(|| summary.get("entries_count"))
                    .and_then(Value::as_u64)
                    .ok_or_else(|| CliError::Usage("session.open missing entry count".into()))?;
                let mut line = format!("session {sid} state={state} model={model} entries={total}");
                if tail_limit.is_some() {
                    let entries = val["entries"]
                        .as_array()
                        .ok_or_else(|| CliError::Usage("session.open missing page".into()))?;
                    line.push_str(&format!(" page_entries={}", entries.len()));
                    if let Some(cursor) = val["next_before_id"].as_str() {
                        line.push_str(&format!(" next_before_id={cursor}"));
                    }
                }
                println!("{line}");
            }
        }
        SessionCommands::Tree { session_id } => {
            let sid = resolve_session_id(session_id)?;
            let val = client
                .call("session.tree", json!({ "session_id": sid }))
                .await?;
            if json_out {
                print_json(&val)?;
            } else {
                let entries = val
                    .get("entries")
                    .and_then(Value::as_array)
                    .map(Vec::as_slice)
                    .unwrap_or(&[]);
                if entries.is_empty() {
                    println!("session {sid}: no tree entries");
                } else {
                    println!("session {sid}: {} tree entry/entries", entries.len());
                    for entry in entries {
                        let id = entry.get("id").and_then(Value::as_str).unwrap_or("-");
                        let parent = entry
                            .get("parent_id")
                            .and_then(Value::as_str)
                            .unwrap_or("root");
                        println!("  {id} (parent={parent})");
                    }
                }
            }
        }
        SessionCommands::Tools {
            session,
            tools,
            persistent,
            no_persistent,
        } => {
            let session_id = resolve_session_id(session)?;
            let resolved_tools = tools.resolve().map_err(CliError::Usage)?;
            let pm = bool_toggle_pair(persistent, no_persistent);

            let has_mutation = resolved_tools.has_any() || pm.is_some();

            if !has_mutation {
                let opened = open_snapshot(client, &session_id, Some(0), None).await?;
                if json_out {
                    print_json(&json!({
                        "session_id": session_id,
                        "model": opened.get("session").and_then(|s| s.get("model")).cloned().unwrap_or(Value::Null),
                    }))?;
                } else if let Some(model) = opened
                    .get("session")
                    .and_then(|s| s.get("model"))
                    .cloned()
                    .and_then(|v| serde_json::from_value::<ModelConfig>(v).ok())
                {
                    println!(
                        "session {} model={} search={} url_context={} code_exec={}",
                        session_id,
                        model.model,
                        model.google_search,
                        model.url_context,
                        model.code_execution,
                    );
                } else {
                    print_json(&opened)?;
                }
                return Ok(());
            }

            let mut params = json!({ "session_id": session_id });
            if let Some(obj) = params.as_object_mut() {
                resolved_tools.apply_to_params(obj);
                if let Some(v) = pm {
                    obj.insert("persistent_mode".to_owned(), json!(v));
                }
            }

            let val = client.call("session.set_tools", params).await?;
            if json_out {
                print_json(&val)?;
            } else if let Some(model) = val
                .get("model")
                .cloned()
                .and_then(|v| serde_json::from_value::<ModelConfig>(v).ok())
            {
                println!(
                    "updated session {} model={} search={} url_context={} code_exec={}",
                    session_id,
                    model.model,
                    model.google_search,
                    model.url_context,
                    model.code_execution,
                );
            } else {
                print_json(&val)?;
            }
        }
        SessionCommands::Compact {
            session,
            keep_recent,
            summary,
            focus,
        } => {
            let session_id = resolve_session_id(session)?;
            let mut params = json!({
                "session_id": session_id,
                "keep_recent": keep_recent.unwrap_or(epsilon_daemon::DEFAULT_COMPACT_KEEP_RECENT),
            });
            if let Some(obj) = params.as_object_mut() {
                if let Some(text) = summary {
                    obj.insert("summary".to_owned(), Value::String(text));
                }
                if let Some(focus_text) = focus {
                    obj.insert("focus".to_owned(), Value::String(focus_text));
                }
            }
            let val = client.call("session.compact", params).await?;
            if json_out {
                print_json(&val)?;
            } else if val.get("deferred").and_then(Value::as_bool) == Some(true) {
                println!(
                    "session {} compaction deferred until current turn yields",
                    session_id
                );
            } else if val.get("noop").and_then(Value::as_bool) == Some(true) {
                println!(
                    "session {} compaction skipped (no additional entries beyond keep-recent)",
                    session_id
                );
            } else if let Some(entry_id) = val
                .get("compaction")
                .or_else(|| val.get("entry"))
                .and_then(|e| e.get("id"))
                .and_then(Value::as_str)
            {
                println!("compacted session {} entry={}", session_id, entry_id);
            } else {
                print_json(&val)?;
            }
        }
        SessionCommands::Promote {
            session_id,
            swarm,
            title,
            project,
        } => {
            let mut params = json!({
                "session_id": session_id,
                "swarm_id": swarm,
            });
            if let Some(obj) = params.as_object_mut() {
                if let Some(t) = title {
                    obj.insert("title".to_owned(), Value::String(t));
                }
                if let Some(p) = project {
                    obj.insert("project".to_owned(), Value::String(p));
                }
            }
            let val = client.call("session.promote", params).await?;
            if json_out {
                print_json(&val)?;
            } else {
                let swid = val
                    .get("swarm_id")
                    .and_then(Value::as_str)
                    .unwrap_or(&swarm);
                let coord_sid = val
                    .get("coordinator_session_id")
                    .and_then(Value::as_str)
                    .unwrap_or(&session_id);
                let preserved = val
                    .get("preserved_entries")
                    .and_then(Value::as_u64)
                    .unwrap_or(0);
                println!(
                    "promoted session {coord_sid} -> swarm {swid} coordinator ({preserved} preserved entries)"
                );
            }
        }
    }
    Ok(())
}
