//! Swarm coordination, project registry, user-agent, and board CLI subcommands
//! (ADRs 0007, 0010, 0014).

mod activity;

use std::collections::{BTreeMap, BTreeSet};
use std::str::FromStr;
use std::time::Duration;

use epsilon_daemon::{RpcClient, RpcClientError, RpcClientResult};
use epsilon_proto::{
    BoardMessage, DaemonEvent, DaemonRpcMethod, DirenvMode, EntryId, EventEnvelope, EventScope,
    MemberState, ProjectRecord, ProjectSlugResolution, ReflectionPolicy, RpcError, SessionId,
    SwarmId, SwarmMember, SwarmRoster, SwarmTreeNode, UserAgentPlacement, UserAgentRecord,
    WorkspaceMode,
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use tokio::sync::mpsc;
use tokio::time::Instant;

use super::board_v2::resolve_cli_board_sender;
use super::{
    BoardArgs, BoardCommands, CliError, CliResult, CliWorkspaceMode, ENV_EPSILON_AGENT,
    ENV_EPSILON_SWARM, ProjectArgs, ProjectCommands, SwarmArgs, SwarmCommands, UserAgentArgs,
    UserAgentCommands, bool_toggle_pair, non_empty_env_string, print_json,
    read_optional_text_or_file, resolve_local_workspace, resolve_requester, resolve_swarm_id,
};

/// Resolve and fail-closed validate an optional `--prompt` / `--prompt-file` BEFORE creating a
/// swarm so missing, unreadable, or empty inputs never leave an orphan swarm behind (`PR-08`).
pub(super) fn resolve_initial_swarm_prompt(
    prompt: Option<String>,
    prompt_file: Option<&str>,
) -> CliResult<Option<String>> {
    if prompt.is_none() && prompt_file.is_none() {
        return Ok(None);
    }
    let text = match read_optional_text_or_file(prompt, prompt_file) {
        Ok(Some(text)) => text,
        Ok(None) => return Ok(None),
        Err(err) => {
            if let Some(path) = prompt_file {
                return Err(CliError::Usage(format!(
                    "failed to read `--prompt-file` '{path}': {err}"
                )));
            }
            return Err(err);
        }
    };
    if text.trim().is_empty() {
        return Err(CliError::Usage(
            "`epsilon swarm create` `--prompt` / `--prompt-file` must not be empty".to_owned(),
        ));
    }
    Ok(Some(text))
}

pub(super) async fn run_swarm_command(
    client: &RpcClient,
    is_remote: bool,
    args: SwarmArgs,
) -> CliResult<()> {
    let json_out = args.json;
    match args.command {
        SwarmCommands::Create {
            title,
            repo,
            project,
            id,
            model,
            gemini_tools,
            persistent,
            stall_timeout_ms,
            direnv,
            prompt,
            prompt_file,
        } => {
            // Validate initial prompt before making any mutating RPC so invalid/missing/empty
            // `--prompt` / `--prompt-file` fails closed without creating an orphan swarm.
            let initial_prompt = resolve_initial_swarm_prompt(prompt, prompt_file.as_deref())?;

            let base_repo_path = if let Some(explicit_repo) = repo.as_deref() {
                if is_remote {
                    explicit_repo.to_string_lossy().into_owned()
                } else {
                    resolve_local_workspace(Some(explicit_repo))?
                }
            } else if let Some(ref slug) = project {
                let proj_val = client.call("project.get", json!({ "slug": slug })).await?;
                proj_val
                    .get("project")
                    .and_then(|p| p.get("repo_path"))
                    .and_then(Value::as_str)
                    .filter(|s| !s.trim().is_empty())
                    .ok_or_else(|| {
                        CliError::Usage(format!(
                            "project '{slug}' did not report a repo_path; pass explicit `--repo <path>`"
                        ))
                    })?
                    .to_owned()
            } else if is_remote {
                return Err(CliError::Usage(
                    "remote `swarm create` requires an explicit remote `--repo <path>` (or `--project <slug>`)"
                        .to_owned(),
                ));
            } else {
                resolve_local_workspace(None)?
            };
            let mut params = json!({
                "title": title,
                "base_repo_path": base_repo_path,
            });
            if let Some(obj) = params.as_object_mut() {
                if let Some(proj) = project {
                    obj.insert("project".to_owned(), Value::String(proj));
                }
                if let Some(swid) = id {
                    obj.insert("swarm_id".to_owned(), Value::String(swid));
                }
                if let Some(m) = model {
                    obj.insert("coordinator_model".to_owned(), Value::String(m));
                }
                gemini_tools.insert_enabled_into(obj, false);
                if let Some(shared_cache) = gemini_tools.cached_content {
                    obj.insert(
                        "shared_cached_content".to_owned(),
                        Value::String(shared_cache),
                    );
                }
                if persistent {
                    obj.insert("persistent_mode".to_owned(), json!(true));
                }
                if let Some(ms) = stall_timeout_ms {
                    obj.insert("stall_timeout_ms".to_owned(), json!(ms));
                }
                if let Some(mode) = direnv {
                    obj.insert("direnv_mode".to_owned(), json!(mode));
                }
            }
            let mut val = client.call("swarm.create", params).await?;
            let roster = val
                .get("roster")
                .and_then(|v| serde_json::from_value::<SwarmRoster>(v.clone()).ok());
            let swarm_id = roster.as_ref().map(|r| r.swarm_id.clone()).or_else(|| {
                val.get("swarm_id")
                    .and_then(Value::as_str)
                    .map(SwarmId::from)
            });

            let initial_post = if let Some(prompt_body) = initial_prompt {
                let target_swarm = swarm_id.as_ref().ok_or_else(|| {
                    CliError::Usage(
                        "swarm.create response missing swarm_id for initial prompt post".to_owned(),
                    )
                })?;
                let resolved_sender = resolve_cli_board_sender(
                    target_swarm,
                    None,
                    non_empty_env_string(ENV_EPSILON_AGENT),
                    non_empty_env_string(ENV_EPSILON_SWARM),
                );
                let mut post_params = json!({
                    "swarm_id": target_swarm,
                    "from": resolved_sender.from,
                    "to": ["coordinator"],
                    "body": prompt_body,
                    "urgent": false,
                });
                if let Some(src_swarm) = resolved_sender.from_swarm
                    && let Some(obj) = post_params.as_object_mut()
                {
                    obj.insert("from_swarm".to_owned(), json!(src_swarm));
                }
                let post_val = client.call("board.post", post_params).await?;
                if let Some(obj) = val.as_object_mut() {
                    obj.insert("initial_post".to_owned(), post_val.clone());
                }
                Some(post_val)
            } else {
                None
            };

            if json_out {
                print_json(&val)?;
            } else if let Some(roster) = roster {
                println!(
                    "created swarm {} ({}) repo={}",
                    roster.swarm_id, roster.title, roster.base_repo_path
                );
                if let Some(ref post_val) = initial_post {
                    let seq = post_val
                        .pointer("/message/seq")
                        .or_else(|| post_val.get("seq"))
                        .and_then(Value::as_u64)
                        .unwrap_or(1);
                    println!("dispatched initial prompt to @coordinator (board #{seq})");
                }
                println!("next:");
                println!("  epsilon swarm status --swarm {}", roster.swarm_id);
                println!("  epsilon board tail --swarm {}", roster.swarm_id);
                println!("  epsilon --swarm {}", roster.swarm_id);
            } else {
                print_json(&val)?;
            }
        }
        SwarmCommands::List {
            project,
            include_archived,
        } => {
            let mut params = serde_json::Map::new();
            if let Some(proj) = project {
                params.insert("project".to_owned(), Value::String(proj));
            }
            if include_archived {
                params.insert("include_archived".to_owned(), json!(true));
            }
            let val = client.call("swarm.list", Value::Object(params)).await?;
            if json_out {
                print_json(&val)?;
            } else {
                let swarms: Vec<SwarmRoster> = val
                    .get("swarms")
                    .cloned()
                    .and_then(|v| serde_json::from_value(v).ok())
                    .unwrap_or_default();
                if swarms.is_empty() {
                    println!("no swarms");
                } else {
                    for roster in swarms {
                        let proj_suffix = roster
                            .project
                            .as_ref()
                            .map(|p| format!("\tproject={p}"))
                            .unwrap_or_default();
                        let archived_suffix = if roster.archived { "\t[archived]" } else { "" };
                        println!(
                            "{}\t{}\tmembers={}\trepo={}{proj_suffix}{archived_suffix}",
                            roster.swarm_id,
                            roster.title,
                            roster.members.len(),
                            roster.base_repo_path
                        );
                    }
                }
            }
        }
        SwarmCommands::Tree { swarm } => {
            let swarm_id = resolve_swarm_id(swarm)?;
            let val = client
                .call("swarm.tree", json!({ "swarm_id": swarm_id }))
                .await?;
            if json_out {
                print_json(&val)?;
            } else if let Some(tree) = val
                .get("tree")
                .and_then(|v| serde_json::from_value::<SwarmTreeNode>(v.clone()).ok())
            {
                print!("{}", format_swarm_tree(&tree));
            } else {
                print_json(&val)?;
            }
        }
        SwarmCommands::Status { swarm, activity } => {
            let swarm_id = resolve_swarm_id(swarm)?;
            let mut val = client
                .call("swarm.status", json!({ "swarm_id": swarm_id }))
                .await?;
            if activity {
                let roster: SwarmRoster = serde_json::from_value(val["roster"].clone())?;
                if roster.swarm_id != swarm_id {
                    return Err(CliError::Usage(
                        "swarm.status returned a different swarm".into(),
                    ));
                }
                val["activity"] = activity::collect(client, &roster).await?;
            }
            if json_out {
                print_json(&val)?;
            } else if let Some(roster) = val
                .get("roster")
                .and_then(|v| serde_json::from_value::<SwarmRoster>(v.clone()).ok())
            {
                let last_seq = val
                    .get("last_board_seq")
                    .and_then(Value::as_u64)
                    .unwrap_or(0);
                let shared_cache_suffix = val
                    .get("shared_cached_content")
                    .and_then(Value::as_str)
                    .map(|c| format!(" shared_cache={c}"))
                    .unwrap_or_default();
                println!(
                    "swarm {} ({}) board_seq={}{shared_cache_suffix}",
                    roster.swarm_id, roster.title, last_seq
                );
                for member in roster.members.values() {
                    let branch = member.branch.as_deref().unwrap_or("-");
                    let ephemeral_badge = if member.ephemeral { " [ephemeral]" } else { "" };
                    println!(
                        "  {:<16} {:<8} model={} mode={:?} branch={} session={}{ephemeral_badge}",
                        member.name,
                        member_state_str(member.state),
                        member.model.model,
                        member.workspace_mode,
                        branch,
                        member.session_id
                    );
                    if activity {
                        println!(
                            "    {}",
                            activity::render(&val["activity"][&member.name], member.state)
                        );
                    }
                }
            } else {
                print_json(&val)?;
            }
        }
        SwarmCommands::Add {
            name,
            swarm,
            workspace,
            workspace_dir,
            fork,
            model,
            gemini_tools,
            no_cached_content,
            persistent,
            no_persistent,
            ephemeral,
            shard,
            brief,
            brief_file,
            no_start,
            requester,
            node,
            node_selector,
            provider,
            profile,
            attachment,
            approve_budget,
        } => {
            let swarm_id = resolve_swarm_id(swarm)?;
            let requester_name = resolve_requester(requester, &swarm_id);
            let brief_text = read_optional_text_or_file(brief, brief_file.as_deref())?;
            let ws_mode: WorkspaceMode = workspace.into();
            let resolved_workspace_dir = match workspace_dir {
                None => None,
                Some(dir) => {
                    if workspace != CliWorkspaceMode::Inherit {
                        return Err(CliError::Usage(
                            "`--workspace-dir` is only allowed with `--workspace inherit`"
                                .to_owned(),
                        ));
                    }
                    let resolved = if is_remote {
                        dir.to_string_lossy().into_owned()
                    } else {
                        resolve_local_workspace(Some(&dir))?
                    };
                    Some(resolved)
                }
            };
            if workspace == CliWorkspaceMode::Inherit && !is_remote {
                warn_if_inherit_git_tree_dirty(resolved_workspace_dir.as_deref());
            }
            let mut params = json!({
                "swarm_id": swarm_id,
                "requester": requester_name,
                "name": name,
                "workspace_mode": ws_mode,
                "start": !no_start,
            });
            if let Some(obj) = params.as_object_mut() {
                if let Some(dir) = resolved_workspace_dir {
                    obj.insert("workspace_dir".to_owned(), Value::String(dir));
                }
                if let Some(src) = fork {
                    obj.insert("fork_from_member".to_owned(), Value::String(src));
                }
                if let Some(m) = model {
                    obj.insert("model".to_owned(), Value::String(m));
                }
                gemini_tools.insert_enabled_into(obj, true);
                if no_cached_content {
                    obj.insert("cached_content".to_owned(), Value::Null);
                }
                if let Some(enabled) = bool_toggle_pair(persistent, no_persistent) {
                    obj.insert("persistent_mode".to_owned(), json!(enabled));
                }
                if ephemeral {
                    obj.insert("ephemeral".to_owned(), json!(true));
                }
                if let Some(n) = shard {
                    obj.insert("shards".to_owned(), json!(n));
                }
                if let Some(b) = brief_text {
                    obj.insert("brief".to_owned(), Value::String(b));
                }
                if let Some(n) = node {
                    obj.insert("node".to_owned(), Value::String(n));
                }
                if let Some(sel) = node_selector {
                    obj.insert("node_selector".to_owned(), Value::String(sel));
                }
                if let Some(prov) = provider {
                    obj.insert("provider".to_owned(), Value::String(prov));
                }
                if let Some(prof) = profile {
                    obj.insert("profile".to_owned(), Value::String(prof));
                }
                if let Some(att) = crate::commands::compute::cli_attachment_to_wire(attachment)? {
                    obj.insert("attachment".to_owned(), json!(att));
                }
                if approve_budget {
                    obj.insert("approve_budget".to_owned(), json!(true));
                }
            }
            let val = client.call("swarm.add", params).await?;
            if json_out {
                print_json(&val)?;
            } else {
                let members: Vec<SwarmMember> = val
                    .get("members")
                    .cloned()
                    .and_then(|v| serde_json::from_value(v).ok())
                    .unwrap_or_default();
                for m in members {
                    let ephemeral_badge = if m.ephemeral { " [ephemeral]" } else { "" };
                    println!(
                        "added worker {} state={} session={} workspace={}{ephemeral_badge}",
                        m.name,
                        member_state_str(m.state),
                        m.session_id,
                        m.workspace_path
                    );
                }
            }
        }
        SwarmCommands::Model {
            name,
            model,
            google_search,
            no_google_search,
            url_context,
            no_url_context,
            code_execution,
            no_code_execution,
            cached_content,
            clear_cached_content,
            persistent,
            no_persistent,
            swarm,
            requester,
        } => {
            let swarm_id = resolve_swarm_id(swarm)?;
            let requester_name = resolve_requester(requester, &swarm_id);
            let gs = bool_toggle_pair(google_search, no_google_search);
            let uc = bool_toggle_pair(url_context, no_url_context);
            let ce = bool_toggle_pair(code_execution, no_code_execution);
            let pm = bool_toggle_pair(persistent, no_persistent);
            if model.is_none()
                && gs.is_none()
                && uc.is_none()
                && ce.is_none()
                && pm.is_none()
                && cached_content.is_none()
                && !clear_cached_content
            {
                return Err(CliError::Usage(
                    "`epsilon swarm model` requires a model identifier or at least one tool/cache/persistent flag"
                        .to_owned(),
                ));
            }
            let mut params = json!({
                "swarm_id": swarm_id,
                "requester": requester_name,
                "member": name,
            });
            if let Some(obj) = params.as_object_mut() {
                if let Some(m) = model {
                    obj.insert("model".to_owned(), Value::String(m));
                }
                if let Some(v) = gs {
                    obj.insert("google_search".to_owned(), json!(v));
                }
                if let Some(v) = uc {
                    obj.insert("url_context".to_owned(), json!(v));
                }
                if let Some(v) = ce {
                    obj.insert("code_execution".to_owned(), json!(v));
                }
                if let Some(v) = pm {
                    obj.insert("persistent_mode".to_owned(), json!(v));
                }
                if clear_cached_content {
                    obj.insert("cached_content".to_owned(), Value::Null);
                } else if let Some(c) = cached_content {
                    obj.insert("cached_content".to_owned(), Value::String(c));
                }
            }
            let val = client.call("swarm.model", params).await?;
            if json_out {
                print_json(&val)?;
            } else if let Some(member) = val
                .get("member")
                .and_then(|v| serde_json::from_value::<SwarmMember>(v.clone()).ok())
            {
                println!(
                    "updated {} model -> {} (search={} url_context={} code_exec={} cache={})",
                    member.name,
                    member.model.model,
                    member.model.google_search,
                    member.model.url_context,
                    member.model.code_execution,
                    member.model.cached_content.as_deref().unwrap_or("-"),
                );
            } else {
                print_json(&val)?;
            }
        }
        SwarmCommands::Kill {
            name,
            swarm,
            recursive,
            force,
            salvage,
            requester,
        } => {
            let swarm_id = resolve_swarm_id(swarm)?;
            let requester_name = resolve_requester(requester, &swarm_id);
            let mut params = json!({
                "swarm_id": swarm_id,
                "requester": requester_name,
                "member": name,
                "force": force,
            });
            if recursive && let Some(obj) = params.as_object_mut() {
                obj.insert("recursive".to_owned(), json!(true));
            }
            if salvage && let Some(obj) = params.as_object_mut() {
                obj.insert("salvage".to_owned(), json!(true));
            }
            let val = client.call("swarm.kill", params).await?;
            if json_out {
                print_json(&val)?;
            } else if let Some(rendered) = format_swarm_kill_output(&val) {
                print!("{rendered}");
            } else {
                print_json(&val)?;
            }
        }
        SwarmCommands::Archive {
            swarm_id,
            unarchive,
            force,
        } => {
            let mut params = json!({
                "swarm_id": swarm_id,
            });
            if let Some(obj) = params.as_object_mut() {
                if unarchive {
                    obj.insert("unarchive".to_owned(), json!(true));
                }
                if force {
                    obj.insert("force".to_owned(), json!(true));
                }
            }
            let val = client.call("swarm.archive", params).await?;
            if json_out {
                print_json(&val)?;
            } else {
                let action = if unarchive { "unarchived" } else { "archived" };
                println!("{action} swarm {swarm_id}");
            }
        }
        SwarmCommands::Wait {
            swarm,
            members,
            timeout_ms,
            any,
        } => {
            let swarm_id = resolve_swarm_id(swarm)?;
            let resolved_timeout_ms = timeout_ms.unwrap_or(DEFAULT_SWARM_WAIT_TIMEOUT_MS);
            if resolved_timeout_ms == 0 {
                return Err(CliError::Usage(
                    "`--timeout-ms` must be at least 1".to_owned(),
                ));
            }
            let timeout = Duration::from_millis(resolved_timeout_ms);
            let result = await_swarm_members(client, &swarm_id, &members, timeout, any).await?;
            if json_out {
                print_json(&json!(result))?;
            } else {
                print!("{}", format_swarm_wait_result(&result));
            }
            validate_swarm_wait_exit(&result, any, resolved_timeout_ms, json_out)?;
        }
    }
    Ok(())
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

/// Default bounded timeout for `epsilon swarm wait` when `--timeout-ms` is omitted (5 minutes).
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

/// Per-member status returned by `epsilon swarm wait`.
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

/// Structured outcome of `epsilon swarm wait`.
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

/// Format a crisp one-line header + per-member status lines for `epsilon swarm wait`.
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

/// Format a [`SwarmTreeNode`] hierarchy as a deterministic ASCII tree showing depth, state,
/// model, workspace mode, branch, and session ID (`[D45]`, ADR 0014).
pub fn format_swarm_tree(root: &SwarmTreeNode) -> String {
    fn render_node(
        node: &SwarmTreeNode,
        prefix: &str,
        is_root: bool,
        is_last: bool,
        out: &mut String,
    ) {
        let connector = if is_root {
            ""
        } else if is_last {
            "`-- "
        } else {
            "|-- "
        };
        let branch = node.branch.as_deref().unwrap_or("-");
        out.push_str(&format!(
            "{prefix}{connector}{} [{}] depth={} model={} mode={:?} branch={} session={}\n",
            node.name,
            member_state_str(node.state),
            node.depth,
            node.model,
            node.workspace_mode,
            branch,
            node.session_id
        ));
        let child_prefix = if is_root {
            String::new()
        } else if is_last {
            format!("{prefix}    ")
        } else {
            format!("{prefix}|   ")
        };
        let len = node.children.len();
        for (idx, child) in node.children.iter().enumerate() {
            render_node(child, &child_prefix, false, idx + 1 == len, out);
        }
    }

    let mut out = String::new();
    render_node(root, "", true, true, &mut out);
    out
}

// -----------------------------------------------------------------------------
// Project commands (ADR 0014, [D58], [D62])
// -----------------------------------------------------------------------------

/// Inspect a local workspace directory via `git status --porcelain` and warn on stderr when
/// spawning a worker with `--workspace inherit` against a dirty git working tree.
pub(super) fn warn_if_inherit_git_tree_dirty(workspace_dir: Option<&str>) {
    let target = match workspace_dir {
        Some(dir) => std::path::PathBuf::from(dir),
        None => match std::env::current_dir() {
            Ok(dir) => dir,
            Err(_) => return,
        },
    };
    if is_git_working_tree_dirty(&target) {
        eprintln!(
            "warning: git working tree at '{}' has uncommitted changes; `--workspace inherit` shares this checkout with the worker. Pass `--workspace worktree` for an isolated worktree.",
            target.display()
        );
    }
}

pub(super) fn is_git_working_tree_dirty(dir: &std::path::Path) -> bool {
    std::process::Command::new("git")
        .arg("-C")
        .arg(dir)
        .args(["status", "--porcelain"])
        .output()
        .ok()
        .filter(|out| out.status.success())
        .is_some_and(|out| !String::from_utf8_lossy(&out.stdout).trim().is_empty())
}

pub(super) async fn run_project_command(
    client: &RpcClient,
    is_remote: bool,
    args: ProjectArgs,
) -> CliResult<()> {
    let json_out = args.json;
    match args.command {
        ProjectCommands::Add {
            path,
            slug,
            remote,
            title,
            model,
            max_tokens,
            mcp_config,
            skills_paths,
            reflect,
            direnv,
            trust_repo_config,
        } => {
            if is_remote {
                return Err(CliError::Usage(
                    "`epsilon project add` auto-detects a local repository; for remote nodes use `epsilon project create <slug> --repo <remote-path>`"
                        .to_owned(),
                ));
            }
            let parsed_reflect = reflect
                .as_deref()
                .map(|r| ReflectionPolicy::from_str(r).map_err(CliError::Usage))
                .transpose()?;
            let repo_info = super::setup::detect_repo_info(path.as_deref())?;
            let repo_root_path = std::path::Path::new(&repo_info.repo_root);
            let cfg_path = repo_root_path.join(epsilon_core::PROJECT_CONFIG_FILENAME);
            let parsed_cfg = match std::fs::symlink_metadata(&cfg_path) {
                Ok(meta) => {
                    if meta.file_type().is_symlink() {
                        return Err(CliError::Usage(format!(
                            "refusing symlink '{}' for {}",
                            cfg_path.display(),
                            epsilon_core::PROJECT_CONFIG_FILENAME
                        )));
                    }
                    let canon_repo = std::fs::canonicalize(repo_root_path)?;
                    let canon_cfg = std::fs::canonicalize(&cfg_path)?;
                    if !canon_cfg.starts_with(&canon_repo) {
                        return Err(CliError::Usage(format!(
                            "'{}' escapes repository root '{}'",
                            cfg_path.display(),
                            canon_repo.display()
                        )));
                    }
                    let raw = std::fs::read_to_string(&canon_cfg)?;
                    let cfg = epsilon_core::parse_project_config(&raw)?;
                    cfg.validate_untrusted_hooks_and_skills(trust_repo_config)?;
                    Some(cfg)
                }
                Err(err) if err.kind() == std::io::ErrorKind::NotFound => None,
                Err(err) => return Err(CliError::Io(err)),
            };

            let effective_slug = slug
                .or_else(|| parsed_cfg.as_ref().and_then(|c| c.project.slug.clone()))
                .unwrap_or(repo_info.derived_slug);
            let effective_title = title
                .or_else(|| parsed_cfg.as_ref().and_then(|c| c.project.name.clone()))
                .unwrap_or(repo_info.derived_title);
            let effective_remote = remote.or(repo_info.origin_remote);
            let effective_model = model.or_else(|| {
                parsed_cfg
                    .as_ref()
                    .and_then(|c| c.project.default_model.clone())
            });
            let effective_max_tokens =
                max_tokens.or_else(|| parsed_cfg.as_ref().and_then(|c| c.budget.max_tokens));
            let effective_mcp =
                mcp_config.or_else(|| parsed_cfg.as_ref().and_then(|c| c.mcp.config_path.clone()));
            let effective_skills = if !skills_paths.is_empty() {
                skills_paths
            } else {
                parsed_cfg
                    .as_ref()
                    .map(|c| c.skills.paths.clone())
                    .unwrap_or_default()
            };

            let mut params = json!({
                "slug": effective_slug,
                "repo_path": repo_info.repo_root,
                "title": effective_title,
            });
            if let Some(obj) = params.as_object_mut() {
                if let Some(r) = effective_remote {
                    obj.insert("canonical_git_remote".to_owned(), Value::String(r));
                }
                if let Some(m) = effective_model {
                    obj.insert("default_model".to_owned(), Value::String(m));
                }
                if let Some(v) = effective_max_tokens {
                    obj.insert("max_total_tokens".to_owned(), json!(v));
                }
                if let Some(mcp) = effective_mcp {
                    obj.insert("mcp_config_path".to_owned(), Value::String(mcp));
                }
                if !effective_skills.is_empty() {
                    obj.insert("skills_paths".to_owned(), json!(effective_skills));
                }
                if let Some(policy) = parsed_reflect {
                    obj.insert("reflection_policy".to_owned(), json!(policy));
                }
                if let Some(mode) = direnv {
                    obj.insert("direnv_mode".to_owned(), json!(mode));
                }
                if trust_repo_config {
                    obj.insert("trust_repo_config".to_owned(), json!(true));
                }
            }
            let val = client.call("project.create", params).await?;
            if json_out {
                print_json(&val)?;
            } else if let Some(proj) = val
                .get("project")
                .and_then(|v| serde_json::from_value::<ProjectRecord>(v.clone()).ok())
            {
                println!(
                    "added project {} ({}) repo={}",
                    proj.slug, proj.title, proj.repo_path
                );
            } else {
                print_json(&val)?;
            }
        }
        ProjectCommands::Create {
            slug,
            repo,
            remote,
            title,
            model,
            max_tokens,
            max_prompt_tokens,
            max_output_tokens,
            mcp_config,
            skills_paths,
            reflect,
            direnv,
            trust_repo_config,
        } => {
            let parsed_reflect = reflect
                .as_deref()
                .map(|r| ReflectionPolicy::from_str(r).map_err(CliError::Usage))
                .transpose()?;
            let repo_path = if is_remote {
                repo.to_string_lossy().into_owned()
            } else {
                resolve_local_workspace(Some(repo.as_path()))?
            };
            let mut params = json!({
                "slug": slug,
                "repo_path": repo_path,
            });
            if let Some(obj) = params.as_object_mut() {
                if let Some(r) = remote {
                    obj.insert("canonical_git_remote".to_owned(), Value::String(r));
                }
                if let Some(t) = title {
                    obj.insert("title".to_owned(), Value::String(t));
                }
                if let Some(m) = model {
                    obj.insert("default_model".to_owned(), Value::String(m));
                }
                if let Some(v) = max_tokens {
                    obj.insert("max_total_tokens".to_owned(), json!(v));
                }
                if let Some(v) = max_prompt_tokens {
                    obj.insert("max_prompt_tokens".to_owned(), json!(v));
                }
                if let Some(v) = max_output_tokens {
                    obj.insert("max_output_tokens".to_owned(), json!(v));
                }
                if let Some(mcp) = mcp_config {
                    obj.insert("mcp_config_path".to_owned(), Value::String(mcp));
                }
                if !skills_paths.is_empty() {
                    obj.insert("skills_paths".to_owned(), json!(skills_paths));
                }
                if let Some(policy) = parsed_reflect {
                    obj.insert("reflection_policy".to_owned(), json!(policy));
                }
                if let Some(mode) = direnv {
                    obj.insert("direnv_mode".to_owned(), json!(mode));
                }
                if trust_repo_config {
                    obj.insert("trust_repo_config".to_owned(), json!(true));
                }
            }
            let val = client.call("project.create", params).await?;
            if json_out {
                print_json(&val)?;
            } else if let Some(proj) = val
                .get("project")
                .and_then(|v| serde_json::from_value::<ProjectRecord>(v.clone()).ok())
            {
                println!(
                    "created project {} ({}) reflect={} repo={}",
                    proj.slug, proj.title, proj.reflection_policy, proj.repo_path
                );
            } else {
                print_json(&val)?;
            }
        }
        ProjectCommands::Update {
            slug,
            repo,
            remote,
            title,
            model,
            max_tokens,
            clear_budget,
            mcp_config,
            clear_mcp_config,
            skills_paths,
            clear_skills_paths,
            reflect,
            direnv,
            clear_direnv,
        } => {
            let parsed_reflect = reflect
                .as_deref()
                .map(|r| ReflectionPolicy::from_str(r).map_err(CliError::Usage))
                .transpose()?;
            let mut params = json!({ "slug": slug });
            if let Some(obj) = params.as_object_mut() {
                if let Some(repo_p) = repo {
                    let repo_path = if is_remote {
                        repo_p.to_string_lossy().into_owned()
                    } else {
                        resolve_local_workspace(Some(repo_p.as_path()))?
                    };
                    obj.insert("repo_path".to_owned(), Value::String(repo_path));
                }
                if let Some(r) = remote {
                    obj.insert("canonical_git_remote".to_owned(), Value::String(r));
                }
                if let Some(t) = title {
                    obj.insert("title".to_owned(), Value::String(t));
                }
                if let Some(m) = model {
                    obj.insert("default_model".to_owned(), Value::String(m));
                }
                if clear_budget {
                    obj.insert("clear_budget".to_owned(), json!(true));
                } else if let Some(max_tok) = max_tokens {
                    obj.insert("max_total_tokens".to_owned(), json!(max_tok));
                }
                if clear_mcp_config {
                    obj.insert("mcp_config_path".to_owned(), Value::Null);
                } else if let Some(mcp) = mcp_config {
                    obj.insert("mcp_config_path".to_owned(), Value::String(mcp));
                }
                if clear_skills_paths {
                    obj.insert("skills_paths".to_owned(), json!([]));
                } else if !skills_paths.is_empty() {
                    obj.insert("skills_paths".to_owned(), json!(skills_paths));
                }
                if let Some(policy) = parsed_reflect {
                    obj.insert("reflection_policy".to_owned(), json!(policy));
                }
                if clear_direnv {
                    obj.insert("direnv_mode".to_owned(), Value::Null);
                } else if let Some(mode) = direnv {
                    obj.insert("direnv_mode".to_owned(), json!(mode));
                }
            }
            let val = client.call("project.update", params).await?;
            if json_out {
                print_json(&val)?;
            } else if let Some(proj) = val
                .get("project")
                .and_then(|v| serde_json::from_value::<ProjectRecord>(v.clone()).ok())
            {
                println!(
                    "updated project {} ({}) reflect={} repo={}",
                    proj.slug, proj.title, proj.reflection_policy, proj.repo_path
                );
            } else {
                print_json(&val)?;
            }
        }
        ProjectCommands::List => {
            let val = client.call("project.list", json!({})).await?;
            if json_out {
                print_json(&val)?;
            } else {
                let projects: Vec<ProjectRecord> = val
                    .get("projects")
                    .cloned()
                    .and_then(|v| serde_json::from_value(v).ok())
                    .unwrap_or_default();
                if projects.is_empty() {
                    println!("no projects");
                } else {
                    for proj in projects {
                        let model = proj
                            .default_model
                            .as_ref()
                            .map(|m| m.model.as_str())
                            .unwrap_or("-");
                        let budget = proj
                            .token_budget
                            .as_ref()
                            .map(|b| {
                                format!(
                                    "{}/{}",
                                    b.spent_total_tokens,
                                    b.max_total_tokens
                                        .map(|m| m.to_string())
                                        .unwrap_or_else(|| "inf".to_owned())
                                )
                            })
                            .unwrap_or_else(|| "-".to_owned());
                        println!(
                            "{}\t{}\tmodel={}\treflect={}\ttokens={}\trepo={}",
                            proj.slug,
                            proj.title,
                            model,
                            proj.reflection_policy,
                            budget,
                            proj.repo_path
                        );
                    }
                }
            }
        }
        ProjectCommands::Show { slug } => {
            let val = client.call("project.get", json!({ "slug": slug })).await?;
            if json_out {
                print_json(&val)?;
            } else if let Some(proj) = val
                .get("project")
                .and_then(|v| serde_json::from_value::<ProjectRecord>(v.clone()).ok())
            {
                println!("project {} ({})", proj.slug, proj.title);
                println!("  repo:  {}", proj.repo_path);
                println!("  reflect: {}", proj.reflection_policy);
                println!(
                    "  direnv_mode: {}",
                    proj.direnv_mode
                        .as_ref()
                        .map_or("inherit", DirenvMode::as_str)
                );
                if let Some(ref remote) = proj.canonical_git_remote {
                    println!("  remote: {remote}");
                }
                if let Some(ref model) = proj.default_model {
                    println!("  model: {}", model.model);
                }
                if let Some(ref budget) = proj.token_budget {
                    println!(
                        "  token_budget: spent_total={} max_total={:?} spent_prompt={} max_prompt={:?} spent_output={} max_output={:?}",
                        budget.spent_total_tokens,
                        budget.max_total_tokens,
                        budget.spent_prompt_tokens,
                        budget.max_prompt_tokens,
                        budget.spent_output_tokens,
                        budget.max_output_tokens
                    );
                }
                if let Some(ref mcp) = proj.mcp_config_path {
                    println!("  mcp_config: {mcp}");
                }
                if !proj.skills_paths.is_empty() {
                    println!("  skills_paths: {}", proj.skills_paths.join(", "));
                }
            } else {
                print_json(&val)?;
            }
        }
        ProjectCommands::Delete { slug } => {
            let val = client
                .call("project.delete", json!({ "slug": slug }))
                .await?;
            if json_out {
                print_json(&val)?;
            } else if let Some(proj) = val
                .get("project")
                .and_then(|v| serde_json::from_value::<ProjectRecord>(v.clone()).ok())
            {
                println!("deleted project {}", proj.slug);
            } else {
                print_json(&val)?;
            }
        }
        ProjectCommands::ResolveSlug { repo, remote, slug } => {
            let repo_path = if is_remote {
                repo.to_string_lossy().into_owned()
            } else {
                resolve_local_workspace(Some(repo.as_path()))?
            };
            let mut params = json!({
                "repo_path": repo_path,
            });
            if let Some(obj) = params.as_object_mut() {
                if let Some(r) = remote {
                    obj.insert("git_remote".to_owned(), Value::String(r));
                }
                if let Some(s) = slug {
                    obj.insert("proposed_slug".to_owned(), Value::String(s));
                }
            }
            let val = client.call("project.resolve_slug", params).await?;
            if json_out {
                print_json(&val)?;
            } else if let Some(res) = val
                .get("resolution")
                .and_then(|v| serde_json::from_value::<ProjectSlugResolution>(v.clone()).ok())
            {
                match res {
                    ProjectSlugResolution::AutoLinked {
                        slug,
                        matched_peers,
                        canonical_remote,
                        ..
                    } => {
                        let peers: Vec<&str> = matched_peers.iter().map(|p| p.as_str()).collect();
                        println!(
                            "auto_linked slug={} remote={} peers={}",
                            slug,
                            canonical_remote,
                            peers.join(",")
                        );
                    }
                    ProjectSlugResolution::New { slug } => {
                        println!("new slug={slug}");
                    }
                    ProjectSlugResolution::Collision {
                        slug,
                        conflicting_peers,
                        suggested_slug,
                    } => {
                        let peers: Vec<&str> =
                            conflicting_peers.iter().map(|p| p.as_str()).collect();
                        println!(
                            "collision slug={} suggested={} conflicting_peers={}",
                            slug,
                            suggested_slug,
                            peers.join(",")
                        );
                    }
                }
            } else {
                print_json(&val)?;
            }
        }
    }
    Ok(())
}

// -----------------------------------------------------------------------------
// User Agent commands (ADR 0014, [D56], [D57])
// -----------------------------------------------------------------------------

fn build_cos_enable_params(
    project: String,
    server: Option<String>,
    model: Option<String>,
    boundary: Option<String>,
    replication: Option<String>,
) -> Value {
    let mut map = serde_json::Map::new();
    map.insert("project".to_owned(), Value::String(project));
    if let Some(srv) = server {
        map.insert("server".to_owned(), Value::String(srv));
    }
    if let Some(m) = model {
        map.insert("model".to_owned(), Value::String(m));
    }
    if let Some(b) = boundary {
        map.insert("boundary".to_owned(), Value::String(b));
    }
    if let Some(r) = replication {
        map.insert("replication_scope".to_owned(), Value::String(r));
    }
    Value::Object(map)
}

/// Human digest (proposed). Read only displayed fields from the original reply:
/// ProjectCosDigest's serde defaults would turn absent observations into zeros.
fn format_cos_digest(reply: &Value, requested_project: Option<&str>) -> CliResult<String> {
    let projects = reply
        .get("projects")
        .and_then(Value::as_array)
        .ok_or_else(|| CliError::Usage("invalid cos.digest projects list".into()))?;
    if projects.is_empty() {
        return Ok("no projects in digest\n".into());
    }

    let mut output = String::new();
    let mut previous_slug: Option<&str> = None;
    for (index, project) in projects.iter().enumerate() {
        // Keep arbitrary reply text out of diagnostics as well as stdout.
        let invalid =
            |key: &str| CliError::Usage(format!("invalid cos.digest projects[{index}].{key}"));
        let slug = project
            .get("slug")
            .and_then(Value::as_str)
            .filter(|s| epsilon_proto::ProjectSlug::is_valid(s))
            .ok_or_else(|| invalid("slug"))?;
        if requested_project.is_some_and(|expected| expected != slug)
            || previous_slug.is_some_and(|prev| prev >= slug)
        {
            return Err(invalid("slug"));
        }
        previous_slug = Some(slug);

        let field = |key: &str, valid: fn(&Value) -> bool| match project.get(key) {
            None => Ok("unknown".to_owned()),
            Some(value) if valid(value) => Ok(value.to_string()),
            Some(_) => Err(invalid(key)),
        };
        let count = |key| field(key, Value::is_u64);
        // Working is a roster state. Blocked and Faulted are dispositions.
        output.push_str(&format!(
            "{slug}: members working={} blocked/faulted={}  unarchived_swarms={}\n  \
             open_approvals={} open_questions={} open_alerts={}  cos_enabled={}\n",
            count("working_members")?,
            count("blocked_or_stalled_members")?,
            count("active_swarms")?,
            count("open_approvals")?,
            count("open_questions")?,
            count("open_alerts")?,
            field("cos_enabled", Value::is_boolean)?,
        ));
    }
    Ok(output)
}

// Keep the RPC error intact. Only the fixed method name and scope belong in the hint.
async fn call_cos(
    client: &RpcClient,
    method: DaemonRpcMethod,
    params: Value,
) -> RpcClientResult<Value> {
    let scope = match (method, params.get("project").is_some()) {
        (DaemonRpcMethod::CosList, _) => "Global and Project CoS",
        (DaemonRpcMethod::CosDigest, false) => "the digest across Projects",
        (_, true) => "Project CoS",
        (_, false) => "Global CoS",
    };
    let name = method.as_method_name();
    client.call(name, params).await.inspect_err(|error| {
        if let RpcClientError::Rpc {
            code: RpcError::METHOD_NOT_FOUND,
            ..
        } = error
        {
            eprintln!(
                "hint: `{name}` is unavailable for {scope}. Check the selected daemon and CoS placement. \
                 Verify method support even if the versions match."
            );
        }
    })
}

pub(super) async fn run_user_agent_command(
    client: &RpcClient,
    args: UserAgentArgs,
) -> CliResult<()> {
    let json_out = args.json;
    match args.command {
        UserAgentCommands::List { include_disabled } => {
            let val = call_cos(
                client,
                DaemonRpcMethod::CosList,
                json!({ "include_disabled": include_disabled }),
            )
            .await?;
            if json_out {
                print_json(&val)?;
            } else if let Some(items) = val.get("cos_agents").and_then(Value::as_array) {
                if items.is_empty() {
                    println!("no CoS instances configured");
                } else {
                    for item in items {
                        let cid = item
                            .get("cos_id")
                            .and_then(Value::as_str)
                            .unwrap_or("unknown");
                        let enabled = item
                            .get("enabled")
                            .and_then(Value::as_bool)
                            .unwrap_or(false);
                        let boundary = item
                            .get("boundary")
                            .and_then(Value::as_str)
                            .unwrap_or("standard");
                        let epoch = item.get("epoch").and_then(Value::as_u64).unwrap_or(0);
                        let sid = item
                            .get("session_id")
                            .and_then(Value::as_str)
                            .unwrap_or("-");
                        println!(
                            "{cid} enabled={enabled} boundary={boundary} epoch={epoch} session={sid}"
                        );
                    }
                }
            } else {
                print_json(&val)?;
            }
        }
        UserAgentCommands::Init {
            project,
            server,
            model,
            boundary,
            replication,
        } => {
            if let Some(slug) = project {
                let params =
                    build_cos_enable_params(slug.clone(), server, model, boundary, replication);
                let val = call_cos(client, DaemonRpcMethod::CosEnable, params).await?;
                if json_out {
                    print_json(&val)?;
                } else if let Some(cos) = val.get("cos") {
                    let cid = cos.get("cos_id").and_then(Value::as_str).unwrap_or("cos");
                    let sid = cos.get("session_id").and_then(Value::as_str).unwrap_or("-");
                    let epoch = cos.get("epoch").and_then(Value::as_u64).unwrap_or(0);
                    println!("enabled {cid} project={slug} session={sid} epoch={epoch}");
                } else {
                    print_json(&val)?;
                }
            } else {
                let server = server.ok_or_else(|| {
                    CliError::Usage(
                        "--server <ID> is required when initializing Global CoS (omit only with --project <slug>)"
                            .to_owned(),
                    )
                })?;
                let mut params = json!({ "server_id": server });
                if let Some(m) = model
                    && let Some(obj) = params.as_object_mut()
                {
                    obj.insert("model".to_owned(), Value::String(m));
                }
                let val = call_cos(client, DaemonRpcMethod::UserAgentInit, params).await?;
                if json_out {
                    print_json(&val)?;
                } else if let Some(rec) = val
                    .get("user_agent")
                    .and_then(|v| serde_json::from_value::<UserAgentRecord>(v.clone()).ok())
                {
                    let UserAgentPlacement::Pinned { server_id } = &rec.placement;
                    println!(
                        "initialized user-agent session={} server={} epoch={} model={}",
                        rec.session_id, server_id, rec.epoch, rec.model.model
                    );
                } else {
                    print_json(&val)?;
                }
            }
        }
        UserAgentCommands::Enable {
            project,
            server,
            model,
            boundary,
            replication,
        } => {
            let params =
                build_cos_enable_params(project.clone(), server, model, boundary, replication);
            let val = call_cos(client, DaemonRpcMethod::CosEnable, params).await?;
            if json_out {
                print_json(&val)?;
            } else if let Some(cos) = val.get("cos") {
                let cid = cos.get("cos_id").and_then(Value::as_str).unwrap_or("cos");
                let sid = cos.get("session_id").and_then(Value::as_str).unwrap_or("-");
                let epoch = cos.get("epoch").and_then(Value::as_u64).unwrap_or(0);
                println!("enabled {cid} project={project} session={sid} epoch={epoch}");
            } else {
                print_json(&val)?;
            }
        }
        UserAgentCommands::Disable { project } => {
            let val = call_cos(
                client,
                DaemonRpcMethod::CosDisable,
                json!({ "project": project }),
            )
            .await?;
            if json_out {
                print_json(&val)?;
            } else {
                println!("disabled cos.{project}");
            }
        }
        UserAgentCommands::Status { project } => {
            if let Some(slug) = project {
                let val = call_cos(
                    client,
                    DaemonRpcMethod::CosStatus,
                    json!({ "project": slug }),
                )
                .await?;
                if json_out {
                    print_json(&val)?;
                } else if let Some(cos) = val.get("cos").filter(|v| !v.is_null()) {
                    let cid = cos.get("cos_id").and_then(Value::as_str).unwrap_or("cos");
                    let sid = cos.get("session_id").and_then(Value::as_str).unwrap_or("-");
                    let enabled = cos.get("enabled").and_then(Value::as_bool).unwrap_or(false);
                    let epoch = cos.get("epoch").and_then(Value::as_u64).unwrap_or(0);
                    let boundary = cos
                        .get("boundary")
                        .and_then(Value::as_str)
                        .unwrap_or("standard");
                    println!(
                        "{cid} enabled={enabled} boundary={boundary} epoch={epoch} session={sid}"
                    );
                } else {
                    println!("cos.{slug} not initialized");
                }
            } else {
                let val = call_cos(client, DaemonRpcMethod::UserAgentStatus, json!({})).await?;
                if json_out {
                    print_json(&val)?;
                } else if let Some(rec) = val
                    .get("user_agent")
                    .and_then(|v| serde_json::from_value::<UserAgentRecord>(v.clone()).ok())
                {
                    let UserAgentPlacement::Pinned { server_id } = &rec.placement;
                    println!(
                        "user-agent session={} placement=pinned({}) epoch={} model={} home={}",
                        rec.session_id, server_id, rec.epoch, rec.model.model, rec.home_dir
                    );
                } else {
                    println!("user-agent not initialized");
                }
            }
        }
        UserAgentCommands::Digest { project, no_memory } => {
            let mut map = serde_json::Map::new();
            if let Some(slug) = &project {
                map.insert("project".to_owned(), Value::String(slug.clone()));
            }
            map.insert("include_memory".to_owned(), Value::Bool(!no_memory));
            let val = call_cos(client, DaemonRpcMethod::CosDigest, Value::Object(map)).await?;
            if json_out {
                print_json(&val)?;
            } else {
                print!("{}", format_cos_digest(&val, project.as_deref())?);
            }
        }
        UserAgentCommands::Migrate {
            project,
            server,
            expected_epoch,
        } => {
            let val = if let Some(slug) = project {
                call_cos(
                    client,
                    DaemonRpcMethod::CosMigrate,
                    json!({
                        "project": slug,
                        "server_id": server,
                        "expected_epoch": expected_epoch,
                    }),
                )
                .await?
            } else {
                call_cos(
                    client,
                    DaemonRpcMethod::UserAgentMigrate,
                    json!({
                        "server_id": server,
                        "expected_epoch": expected_epoch,
                    }),
                )
                .await?
            };
            if json_out {
                print_json(&val)?;
            } else if let Some(cos_val) = val.get("cos")
                && let Some(cos_id) = cos_val.get("cos_id").and_then(Value::as_str)
                && let Some(epoch) = cos_val.get("epoch").and_then(Value::as_u64)
                && let Some(server_id) = cos_val
                    .get("placement")
                    .and_then(|p| p.get("server_id"))
                    .and_then(Value::as_str)
            {
                println!("migrated {cos_id} -> server={server_id} epoch={epoch}");
            } else if let Some(rec) = val
                .get("user_agent")
                .and_then(|v| serde_json::from_value::<UserAgentRecord>(v.clone()).ok())
            {
                let UserAgentPlacement::Pinned { server_id } = &rec.placement;
                println!(
                    "migrated user-agent -> server={} epoch={}",
                    server_id, rec.epoch
                );
            } else {
                print_json(&val)?;
            }
        }
        UserAgentCommands::Ask {
            project,
            expected_epoch,
            no_wait,
            timeout_ms,
            file,
            prompt,
        } => {
            let text = if let Some(file_arg) = file {
                if !prompt.is_empty() {
                    return Err(CliError::Usage(
                        "cannot combine positional PROMPT with --file".to_owned(),
                    ));
                }
                if file_arg == "-" {
                    use std::io::Read as _;
                    let mut buf = String::new();
                    std::io::stdin()
                        .read_to_string(&mut buf)
                        .map_err(CliError::Io)?;
                    buf
                } else {
                    std::fs::read_to_string(&file_arg).map_err(CliError::Io)?
                }
            } else {
                prompt.join(" ")
            };
            if text.trim().is_empty() {
                return Err(CliError::Usage("prompt must not be empty".to_owned()));
            }
            let wait = !no_wait;
            let (method, mut params) = if let Some(slug) = project {
                let mut m = json!({
                    "project": slug,
                    "prompt": text,
                    "wait": wait,
                });
                if let Some(ms) = timeout_ms
                    && let Some(obj) = m.as_object_mut()
                {
                    obj.insert("timeout_ms".to_owned(), json!(ms));
                }
                (DaemonRpcMethod::CosPrompt, m)
            } else {
                (
                    DaemonRpcMethod::UserAgentPrompt,
                    json!({
                        "prompt": text,
                        "wait": wait,
                    }),
                )
            };
            if let Some(ep) = expected_epoch
                && let Some(obj) = params.as_object_mut()
            {
                obj.insert("expected_epoch".to_owned(), json!(ep));
            }
            let val = call_cos(client, method, params).await?;
            if json_out {
                print_json(&val)?;
            } else if let Some(reply) = val.get("reply").and_then(Value::as_str) {
                println!("{reply}");
            } else if let Some(status) = val.get("status").and_then(Value::as_str) {
                let cid = val.get("cos_id").and_then(Value::as_str).unwrap_or("cos");
                let sid = val.get("session_id").and_then(Value::as_str).unwrap_or("-");
                println!("{cid} status={status} session={sid}");
            } else {
                print_json(&val)?;
            }
        }
    }
    Ok(())
}

// -----------------------------------------------------------------------------
// Board commands
// -----------------------------------------------------------------------------

pub(super) async fn run_board_command_legacy(client: &RpcClient, args: BoardArgs) -> CliResult<()> {
    let json_out = args.json;
    match args.command {
        BoardCommands::Post {
            swarm,
            from,
            delegated_by,
            to,
            urgent,
            file,
            message,
            ..
        } => {
            let swarm_id = resolve_swarm_id(swarm)?;
            let sender = from
                .or_else(|| non_empty_env_string(ENV_EPSILON_AGENT))
                .unwrap_or_else(|| "user".to_owned());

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

            let mut params = json!({
                "swarm_id": swarm_id,
                "from": sender,
                "body": body,
                "urgent": urgent,
            });
            if let Some(obj) = params.as_object_mut() {
                if !to.is_empty() {
                    obj.insert("to".to_owned(), json!(to));
                }
                if let Some(ref d) = delegated_by {
                    obj.insert("delegated_by".to_owned(), json!(d));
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
                let woken = super::board_routing::extract_woken_members_from_post_response(&val);
                let analysis = super::board_routing::analyze_post_routing(
                    &msg.body,
                    epsilon_proto::BoardEntryKind::Message,
                    Some(&to),
                    &msg.mentions,
                    woken,
                );
                for line in super::board_routing::format_post_routing_lines(&analysis) {
                    println!("{line}");
                }
            } else {
                print_json(&val)?;
            }
        }
        BoardCommands::Tail {
            swarm,
            since,
            limit,
            ..
        } => {
            if limit == Some(0) {
                return Err(CliError::Usage(
                    "`--limit` / `-n` must be greater than 0".to_owned(),
                ));
            }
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
        }
        BoardCommands::Get { .. }
        | BoardCommands::Resolve { .. }
        | BoardCommands::Threads { .. }
        | BoardCommands::Open { .. }
        | BoardCommands::Routing { .. } => {
            return Err(CliError::Usage(
                "board v2 subcommand pending implementation".to_owned(),
            ));
        }
    }
    Ok(())
}

pub(crate) fn format_swarm_kill_output(val: &Value) -> Option<String> {
    let mut out = String::new();
    let is_pending = val.get("pending").and_then(Value::as_bool) == Some(true);

    if is_pending {
        let member = val
            .get("member")
            .and_then(|v| serde_json::from_value::<SwarmMember>(v.clone()).ok())?;
        let dispatch_id = val.get("dispatch_id").and_then(Value::as_str);
        let target_peer = val.get("target_peer").and_then(Value::as_str);
        let ack = val.get("ack");
        let ack_status = ack
            .and_then(|a| a.get("status"))
            .and_then(|s| s.get("status").or(Some(s)))
            .and_then(Value::as_str);
        let approval_id = ack
            .and_then(|a| a.get("status"))
            .and_then(|s| s.get("approval_id"))
            .and_then(Value::as_str);

        let mut details = vec![format!("session {}", member.session_id)];
        if let Some(aid) = approval_id {
            details.push(format!("approval {aid}"));
        }
        if let Some(did) = dispatch_id {
            details.push(format!("dispatch {did}"));
        }
        if let Some(peer) = target_peer {
            details.push(format!("target {peer}"));
        }
        if ack_status == Some("pending_approval") {
            out.push_str(&format!(
                "kill pending approval for worker {} ({})\n",
                member.name,
                details.join(", ")
            ));
        } else {
            out.push_str(&format!(
                "kill pending remote acknowledgement for worker {} ({})\n",
                member.name,
                details.join(", ")
            ));
        }
        return Some(out);
    }

    if let Some(killed_list) = val
        .get("killed_members")
        .and_then(|v| serde_json::from_value::<Vec<SwarmMember>>(v.clone()).ok())
    {
        for member in killed_list {
            out.push_str(&format!(
                "killed worker {} (session {})\n",
                member.name, member.session_id
            ));
        }
        if let Some(reports) = val.get("salvage_reports").and_then(Value::as_object) {
            for (member_name, report) in reports {
                if let Some(notes) = report.get("notes").and_then(Value::as_str) {
                    out.push_str(&format!("salvaged {member_name}: {notes}\n"));
                }
            }
        }
        if let Some(sbx_reports) = val.get("sandbox_salvages").and_then(Value::as_object) {
            for (member_name, report) in sbx_reports {
                if let Some(path) = report.get("saved_path").and_then(Value::as_str) {
                    out.push_str(&format!(
                        "salvaged sandbox {member_name}: saved_to={path}\n"
                    ));
                }
            }
        }
        return Some(out);
    }

    if let Some(member) = val
        .get("member")
        .and_then(|v| serde_json::from_value::<SwarmMember>(v.clone()).ok())
    {
        out.push_str(&format!(
            "killed worker {} (session {})\n",
            member.name, member.session_id
        ));
        if let Some(notes) = val
            .get("salvage_report")
            .and_then(|r| r.get("notes"))
            .and_then(Value::as_str)
        {
            out.push_str(&format!("salvaged: {notes}\n"));
        }
        if let Some(path) = val
            .get("sandbox_salvage")
            .and_then(|r| r.get("saved_path"))
            .and_then(Value::as_str)
        {
            out.push_str(&format!("salvaged sandbox: saved_to={path}\n"));
        }
        return Some(out);
    }

    None
}

fn member_state_str(state: epsilon_proto::MemberState) -> &'static str {
    match state {
        epsilon_proto::MemberState::Working => "working",
        epsilon_proto::MemberState::Waiting => "waiting",
        epsilon_proto::MemberState::Stopped => "stopped",
        epsilon_proto::MemberState::Killed => "killed",
    }
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use clap::Parser;

    use super::*;
    use crate::commands::{Cli, Commands, ProjectArgs, ProjectCommands};

    #[test]
    fn cos_digest_shows_roster_and_open_counts_per_project_without_private_text() {
        let snapshot: epsilon_proto::CosDigestSnapshot = serde_json::from_value(json!({
            "generated_at_ms": 1000,
            "projects": [{
                "slug": "alpha", "title": "Private title", "cos_enabled": true,
                "active_swarms": 53, "working_members": 1, "blocked_or_stalled_members": 0,
                "open_approvals": 0, "open_questions": 1, "open_alerts": 45,
                "latest_activity_ms": 900, "memory_summary": "Private\n\u{1b}[2J"
            }, {
                "slug": "beta", "title": "Private area", "kind": "area", "boundary": "sealed",
                "cos_enabled": false, "active_swarms": 1, "working_members": 0,
                "blocked_or_stalled_members": 2, "open_approvals": 3,
                "open_questions": 0, "open_alerts": 0
            }]
        }))
        .unwrap();
        let reply = serde_json::to_value(snapshot).unwrap();
        assert_eq!(
            format_cos_digest(&reply, None).unwrap(),
            concat!(
                "alpha: members working=1 blocked/faulted=0  unarchived_swarms=53\n",
                "  open_approvals=0 open_questions=1 open_alerts=45  cos_enabled=true\n",
                "beta: members working=0 blocked/faulted=2  unarchived_swarms=1\n",
                "  open_approvals=3 open_questions=0 open_alerts=0  cos_enabled=false\n",
            )
        );
        assert!(format_cos_digest(&reply, Some("alpha")).is_err());
    }

    #[test]
    fn cos_digest_preserves_empty_output_and_distinguishes_missing_from_zero() {
        assert_eq!(
            format_cos_digest(&json!({"projects": []}), None).unwrap(),
            "no projects in digest\n"
        );
        let legacy = json!({"projects": [{"slug": "alpha", "open_questions": 0}]});
        assert_eq!(
            format_cos_digest(&legacy, Some("alpha")).unwrap(),
            concat!(
                "alpha: members working=unknown blocked/faulted=unknown  unarchived_swarms=unknown\n",
                "  open_approvals=unknown open_questions=0 open_alerts=unknown  cos_enabled=unknown\n",
            )
        );
    }

    #[test]
    fn cos_digest_rejects_malformed_replies_without_echoing_values_or_partial_rows() {
        for reply in [
            json!({}),
            json!({"projects": null}),
            json!({"projects": {}}),
        ] {
            assert!(format_cos_digest(&reply, None).is_err());
        }
        for bad in [
            json!(null),
            json!({}),
            json!({"slug": "private\n\u{1b}[2J"}),
            json!({"slug": "alpha"}),
            json!({"slug": "beta", "cos_enabled": "private"}),
            json!({"slug": "beta", "active_swarms": null}),
            json!({"slug": "beta", "working_members": -1}),
            json!({"slug": "beta", "blocked_or_stalled_members": 1.5}),
            json!({"slug": "beta", "open_approvals": true}),
            json!({"slug": "beta", "open_questions": []}),
            json!({"slug": "beta", "open_alerts": "private"}),
        ] {
            let reply = json!({"projects": [{"slug": "alpha"}, bad]});
            let error = format_cos_digest(&reply, None).unwrap_err().to_string();
            assert!(error.starts_with("invalid cos.digest projects[1]."));
            assert!(!error.contains("private") && !error.contains("alpha"));
        }
    }

    #[test]
    fn cos_digest_keeps_full_width_counts_separate() {
        let max = u64::MAX;
        let reply = json!({"projects": [{
            "slug": "alpha", "open_approvals": max, "open_questions": max, "open_alerts": max
        }]});
        let text = format_cos_digest(&reply, None).unwrap();
        assert!(text.contains(&format!(
            "open_approvals={max} open_questions={max} open_alerts={max}"
        )));
    }

    #[test]
    fn project_create_remote_and_resolve_slug_cli_flags_parse() {
        let cli = Cli::try_parse_from([
            "epsilon",
            "project",
            "create",
            "app",
            "--repo",
            "/work/app",
            "--remote",
            "git@example.com:Org/App.git",
            "--json",
        ])
        .expect("project create --remote parses");
        match cli.command {
            Some(Commands::Project(ProjectArgs {
                json: true,
                command:
                    ProjectCommands::Create {
                        slug, repo, remote, ..
                    },
            })) => {
                assert_eq!(slug, "app");
                assert_eq!(repo, PathBuf::from("/work/app"));
                assert_eq!(remote.as_deref(), Some("git@example.com:Org/App.git"));
            }
            other => panic!("unexpected parse: {other:?}"),
        }

        let cli2 = Cli::try_parse_from([
            "epsilon",
            "project",
            "resolve-slug",
            "--repo",
            "/work/app",
            "--remote",
            "https://example.com/org/app/",
            "--slug",
            "app",
            "--json",
        ])
        .expect("project resolve-slug parses");
        match cli2.command {
            Some(Commands::Project(ProjectArgs {
                json: true,
                command: ProjectCommands::ResolveSlug { repo, remote, slug },
            })) => {
                assert_eq!(repo, PathBuf::from("/work/app"));
                assert_eq!(remote.as_deref(), Some("https://example.com/org/app/"));
                assert_eq!(slug.as_deref(), Some("app"));
            }
            other => panic!("unexpected parse: {other:?}"),
        }
    }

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

        let err = run_swarm_command(
            &client,
            false,
            SwarmArgs {
                json: true,
                command: SwarmCommands::Wait {
                    swarm: Some(swarm_id),
                    members: vec!["w1".to_owned()],
                    timeout_ms: Some(5_000),
                    any: false,
                },
            },
        )
        .await
        .expect_err("SwarmCommands::Wait must fail when non-ephemeral w1 was killed");
        assert!(err.to_string().contains("watched swarm member(s) killed"));

        daemon.shutdown().await.expect("shutdown");
    }

    #[test]
    fn mesh_05_format_swarm_kill_output_distinguishes_pending_from_confirmed() {
        use epsilon_proto::{
            MemberState, ModelConfig, PeerId, SessionId, SwarmMember, WorkspaceMode,
        };
        use serde_json::json;

        let member = SwarmMember {
            name: "remote-w".to_owned(),
            session_id: SessionId::from("sess-remote-w"),
            state: MemberState::Working,
            model: ModelConfig::new("gemini-4-neon"),
            workspace_mode: WorkspaceMode::Worktree,
            workspace_path: "remote://peer-b/epsilon/remote-w".to_owned(),
            branch: None,
            spawned_by: Some("coordinator".to_owned()),
            parent: Some("coordinator".to_owned()),
            depth: 1,
            last_board_seq: 0,
            host_peer: Some(PeerId::from("peer-b")),
            ephemeral: false,
            dispatch_epoch: 0,
            fault_counters: Default::default(),
            disposition: None,
        };

        // 1. Pending remote acknowledgement (`ack: null`, `pending: true`).
        let pending_null = json!({
            "member": member,
            "dispatch_id": "disp-kill-1",
            "target_peer": "peer-b",
            "ack": null,
            "pending": true,
        });
        let rendered_null = super::format_swarm_kill_output(&pending_null).expect("rendered");
        assert!(
            !rendered_null.contains("killed worker"),
            "pending kill must never claim 'killed worker': {rendered_null}"
        );
        assert!(rendered_null.contains("pending"));
        assert!(rendered_null.contains("remote-w"));
        assert!(rendered_null.contains("disp-kill-1"));

        // 2. Pending approval (`ack: PendingApproval`, `pending: true`).
        let pending_approval = json!({
            "member": member,
            "dispatch_id": "disp-kill-2",
            "target_peer": "peer-b",
            "ack": {
                "dispatch_id": "disp-kill-2",
                "status": {
                    "status": "pending_approval",
                    "approval_id": "appr-99",
                    "expires_at_ms": 99999
                },
                "responder_peer": "peer-b",
                "handled_at_ms": 1000,
                "signature_hex": "aa"
            },
            "pending": true,
        });
        let rendered_appr = super::format_swarm_kill_output(&pending_approval).expect("rendered");
        assert!(
            !rendered_appr.contains("killed worker"),
            "pending approval kill must never claim 'killed worker': {rendered_appr}"
        );
        assert!(rendered_appr.contains("pending approval"));
        assert!(rendered_appr.contains("appr-99"));

        // 3. Confirmed kill (`pending` absent / false).
        let mut killed_member = member;
        killed_member.state = MemberState::Killed;
        let confirmed = json!({
            "member": killed_member,
            "dispatch_id": "disp-kill-3",
            "target_peer": "peer-b",
            "ack": {
                "dispatch_id": "disp-kill-3",
                "status": {
                    "status": "killed",
                    "member_name": "remote-w"
                },
                "responder_peer": "peer-b",
                "handled_at_ms": 2000,
                "signature_hex": "bb"
            },
        });
        let rendered_confirmed = super::format_swarm_kill_output(&confirmed).expect("rendered");
        assert!(rendered_confirmed.contains("killed worker remote-w (session sess-remote-w)"));
    }
}
