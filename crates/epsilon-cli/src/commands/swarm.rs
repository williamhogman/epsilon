//! Swarm coordination, project registry, user-agent, and board CLI subcommands
//! (ADRs 0007, 0010, 0014).

use epsilon_daemon::RpcClient;
use std::str::FromStr;

use epsilon_proto::{
    BoardMessage, DirenvMode, ProjectRecord, ProjectSlugResolution, ReflectionPolicy, SwarmMember,
    SwarmRoster, SwarmTreeNode, UserAgentPlacement, UserAgentRecord, WorkspaceMode,
};
use serde_json::{Value, json};

use super::{
    BoardArgs, BoardCommands, CliError, CliResult, CliWorkspaceMode, ENV_EPSILON_AGENT,
    ProjectArgs, ProjectCommands, SwarmArgs, SwarmCommands, UserAgentArgs, UserAgentCommands,
    bool_toggle_pair, non_empty_env_string, print_json, read_optional_text_or_file,
    resolve_local_workspace, resolve_requester, resolve_swarm_id,
};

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
        } => {
            let base_repo_path = if is_remote {
                if let Some(remote_repo) = repo.as_deref() {
                    remote_repo.to_string_lossy().into_owned()
                } else if let Some(ref slug) = project {
                    let proj_val = client.call("project.get", json!({ "slug": slug })).await?;
                    proj_val
                        .get("project")
                        .and_then(|p| p.get("repo_path"))
                        .and_then(Value::as_str)
                        .filter(|s| !s.trim().is_empty())
                        .ok_or_else(|| {
                            CliError::Usage(format!(
                                "remote project '{slug}' did not report a repo_path; pass explicit `--repo <path>`"
                            ))
                        })?
                        .to_owned()
                } else {
                    return Err(CliError::Usage(
                        "remote `swarm create` requires an explicit remote `--repo <path>` (or `--project <slug>`)"
                            .to_owned(),
                    ));
                }
            } else {
                resolve_local_workspace(repo.as_deref())?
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
            let val = client.call("swarm.create", params).await?;
            if json_out {
                print_json(&val)?;
            } else if let Some(roster) = val
                .get("roster")
                .and_then(|v| serde_json::from_value::<SwarmRoster>(v.clone()).ok())
            {
                println!(
                    "created swarm {} ({}) repo={}",
                    roster.swarm_id, roster.title, roster.base_repo_path
                );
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
        SwarmCommands::Status { swarm } => {
            let swarm_id = resolve_swarm_id(swarm)?;
            let val = client
                .call("swarm.status", json!({ "swarm_id": swarm_id }))
                .await?;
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
                    println!(
                        "  {:<16} {:<8} model={} mode={:?} branch={} session={}",
                        member.name,
                        member_state_str(member.state),
                        member.model.model,
                        member.workspace_mode,
                        branch,
                        member.session_id
                    );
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
            shard,
            brief,
            brief_file,
            no_start,
            requester,
            node,
            node_selector,
        } => {
            let swarm_id = resolve_swarm_id(swarm)?;
            let requester_name = resolve_requester(requester);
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
                if persistent {
                    obj.insert("persistent_mode".to_owned(), json!(true));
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
                    println!(
                        "added worker {} state={} session={} workspace={}",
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
            let requester_name = resolve_requester(requester);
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
            let requester_name = resolve_requester(requester);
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
            } else if let Some(killed_list) = val
                .get("killed_members")
                .and_then(|v| serde_json::from_value::<Vec<SwarmMember>>(v.clone()).ok())
            {
                for member in killed_list {
                    println!(
                        "killed worker {} (session {})",
                        member.name, member.session_id
                    );
                }
                if let Some(reports) = val.get("salvage_reports").and_then(Value::as_object) {
                    for (member_name, report) in reports {
                        if let Some(notes) = report.get("notes").and_then(Value::as_str) {
                            println!("salvaged {member_name}: {notes}");
                        }
                    }
                }
            } else if let Some(member) = val
                .get("member")
                .and_then(|v| serde_json::from_value::<SwarmMember>(v.clone()).ok())
            {
                println!(
                    "killed worker {} (session {})",
                    member.name, member.session_id
                );
                if let Some(notes) = val
                    .get("salvage_report")
                    .and_then(|r| r.get("notes"))
                    .and_then(Value::as_str)
                {
                    println!("salvaged: {notes}");
                }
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
    }
    Ok(())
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

pub(super) async fn run_project_command(
    client: &RpcClient,
    is_remote: bool,
    args: ProjectArgs,
) -> CliResult<()> {
    let json_out = args.json;
    match args.command {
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

pub(super) async fn run_user_agent_command(
    client: &RpcClient,
    args: UserAgentArgs,
) -> CliResult<()> {
    let json_out = args.json;
    match args.command {
        UserAgentCommands::Init { server, model } => {
            let mut params = json!({ "server_id": server });
            if let Some(m) = model
                && let Some(obj) = params.as_object_mut()
            {
                obj.insert("model".to_owned(), Value::String(m));
            }
            let val = client.call("user_agent.init", params).await?;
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
        UserAgentCommands::Status => {
            let val = client.call("user_agent.status", json!({})).await?;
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
        UserAgentCommands::Migrate {
            server,
            expected_epoch,
        } => {
            let val = client
                .call(
                    "user_agent.migrate",
                    json!({
                        "server_id": server,
                        "expected_epoch": expected_epoch,
                    }),
                )
                .await?;
            if json_out {
                print_json(&val)?;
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
            expected_epoch,
            prompt,
        } => {
            let text = prompt.join(" ");
            if text.trim().is_empty() {
                return Err(CliError::Usage("prompt must not be empty".to_owned()));
            }
            let mut params = json!({
                "prompt": text,
                "wait": true,
            });
            if let Some(ep) = expected_epoch
                && let Some(obj) = params.as_object_mut()
            {
                obj.insert("expected_epoch".to_owned(), json!(ep));
            }
            let val = client.call("user_agent.prompt", params).await?;
            if json_out {
                print_json(&val)?;
            } else if let Some(reply) = val.get("reply").and_then(Value::as_str) {
                println!("{reply}");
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
        BoardCommands::Resolve { .. }
        | BoardCommands::Threads { .. }
        | BoardCommands::Open { .. } => {
            return Err(CliError::Usage(
                "board v2 subcommand pending implementation".to_owned(),
            ));
        }
    }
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

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use clap::Parser;

    use crate::commands::{Cli, Commands, ProjectArgs, ProjectCommands};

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
}
