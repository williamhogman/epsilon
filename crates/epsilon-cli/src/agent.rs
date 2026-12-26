//! Unified Layer-2 `epsilon agent {list,get,tree,spawn}` CLI subcommand (`[D73]`, `OPP-03`,
//! ADR 0020, ADR 0021).

use std::str::FromStr;

use clap::{Args, Subcommand};
use epsilon_daemon::{RpcClient, RpcClientError, error_codes, state::ENV_EPSILON_CALLER_TOKEN};
use epsilon_proto::{
    AgentKind, AgentLifecycleState, AgentRecord, AgentTreeNode, ProjectSlug, SkillRef,
    WorkspaceMode,
};
use serde_json::{Map, Value, json};

use crate::commands::{
    CliError, CliResult, CliWorkspaceMode, ENV_EPSILON_AGENT, ENV_EPSILON_SESSION,
    non_empty_env_string, print_json, read_optional_text_or_file,
};

/// Arguments for `epsilon agent`.
#[derive(Debug, Args)]
pub struct AgentArgs {
    /// Emit machine-readable JSON output.
    #[arg(long, global = true)]
    pub json: bool,

    #[command(subcommand)]
    pub command: AgentCommands,
}

#[derive(Debug, Subcommand)]
pub enum AgentCommands {
    /// List unified Layer-2 agents (solo sessions, swarm members, and User Agent).
    List {
        /// Optional filter by kind (`solo`, `swarm_member`, or `user_agent`).
        #[arg(long, value_name = "KIND")]
        kind: Option<String>,
        /// Optional filter by swarm ID.
        #[arg(long, value_name = "ID")]
        swarm: Option<String>,
        /// Optional filter by project slug.
        #[arg(long, value_name = "SLUG")]
        project: Option<String>,
    },
    /// Inspect one agent by `agent_id` or `session_id`.
    Get {
        /// Agent identifier (`<session_id>`, `<swarm_id>/<name>`, or `user-agent`).
        agent_id: String,
    },
    /// Render the unified hierarchical agent tree across solo, swarm, and User Agent.
    Tree {
        /// Optional filter by swarm ID.
        #[arg(long, value_name = "ID")]
        swarm: Option<String>,
    },
    /// Spawn a unified agent with skills, workspace isolation, and placement affinity.
    Spawn(AgentSpawnArgs),
}

/// Arguments for `epsilon agent spawn`.
#[derive(Debug, Args, Clone)]
pub struct AgentSpawnArgs {
    /// Name slug for a Solo agent or Swarm member.
    #[arg(long, value_name = "NAME")]
    pub name: Option<String>,
    /// Kind (`solo`, `swarm_member`, or `user_agent`). Defaults to `swarm_member` with `--swarm`,
    /// otherwise `solo`. Only a local operator can initialize a User Agent.
    #[arg(long, value_name = "KIND")]
    pub kind: Option<String>,
    /// Explicit parent selection is unsupported for `agent spawn`.
    #[arg(long, value_name = "ID")]
    pub parent: Option<String>,
    /// Optional target swarm ID (implies `swarm_member` unless `--kind` is set).
    #[arg(long, value_name = "ID")]
    pub swarm: Option<String>,
    /// Owning Project slug for a Solo agent. A Swarm determines its members' Project.
    #[arg(long, value_name = "SLUG")]
    pub project: Option<String>,
    /// Boot a Solo agent or Swarm member with a Skill (repeatable). Use `builtin:<name>` or
    /// `global:<name>`. Outside Mesh scope, `repo:<name>` also works if explicitly allowlisted.
    /// For a User Agent, omit this or specify `builtin:chief-of-staff` once.
    ///
    /// By default, a Skill starts a Swarm member's first turn even without `--brief` or
    /// `--brief-file`. Use `--no-start` to stage the member.
    #[arg(long = "skill", value_name = "NS:NAME")]
    pub skills: Vec<String>,
    /// Workspace isolation mode. A User Agent uses its own home even with `inherit`.
    #[arg(long, value_enum, default_value_t = CliWorkspaceMode::Inherit)]
    pub workspace: CliWorkspaceMode,
    /// Placement affinity node label or `PeerId`. Required for `--kind user_agent`.
    /// This does not select a remote daemon.
    #[arg(long, value_name = "NODE")]
    pub pin: Option<String>,
    /// Override model identifier for the spawned agent.
    #[arg(long, value_name = "MODEL")]
    pub model: Option<String>,
    /// Inline assignment brief for a Swarm member.
    #[arg(long, value_name = "TEXT", conflicts_with = "brief_file")]
    pub brief: Option<String>,
    /// Read a Swarm member's assignment brief from a file path, or `-` for stdin.
    #[arg(long, value_name = "PATH|-")]
    pub brief_file: Option<String>,
    /// Enable persistent mode for a Solo agent or Swarm member.
    #[arg(long)]
    pub persistent: bool,
    /// Stage a Swarm member without starting a turn, even with a Skill or brief.
    /// Solo and User Agent spawns already start idle.
    #[arg(long)]
    pub no_start: bool,
}

fn resolve_agent_spawn_kind(args: &AgentSpawnArgs) -> CliResult<AgentKind> {
    match args.kind.as_deref() {
        Some(raw) => serde_json::from_value::<AgentKind>(Value::String(raw.trim().to_owned()))
            .map_err(|_| {
                CliError::Usage(format!(
                    "invalid `--kind` '{raw}' (expected solo, swarm_member, or user_agent)"
                ))
            }),
        None if args.swarm.is_some() => Ok(AgentKind::SwarmMember),
        None => Ok(AgentKind::Solo),
    }
}

/// Both `agent.spawn` and `session.create` take canonical namespaced strings (ADR 0021).
pub(crate) fn parse_boot_skill(raw: &str) -> Result<String, String> {
    SkillRef::from_str(raw.trim()).map(|skill| skill.to_string())
}

fn validate_user_agent_spawn(args: &AgentSpawnArgs) -> CliResult<()> {
    for (flag, present) in [
        ("--swarm", args.swarm.is_some()),
        ("--parent", args.parent.is_some()),
        ("--name", args.name.is_some()),
        ("--project", args.project.is_some()),
        ("--brief", args.brief.is_some()),
        ("--brief-file", args.brief_file.is_some()),
        ("--persistent", args.persistent),
    ] {
        if present {
            return Err(CliError::Usage(format!(
                "`--kind user_agent` cannot be combined with `{flag}`"
            )));
        }
    }
    if args.workspace != CliWorkspaceMode::Inherit {
        return Err(CliError::Usage(
            "a User Agent uses its own home. Omit `--workspace`".to_owned(),
        ));
    }
    if args.pin.is_none() {
        return Err(CliError::Usage(
            "`--kind user_agent` requires `--pin <NODE>`".to_owned(),
        ));
    }
    Ok(())
}

/// Validate and build the canonical `agent.spawn` RPC payload deterministically (`PR-01`, `PR-08`).
pub fn build_agent_spawn_params(args: &AgentSpawnArgs) -> CliResult<Value> {
    let kind = resolve_agent_spawn_kind(args)?;
    // Reject unsupported options before reading any assignment from a file or stdin.
    match kind {
        AgentKind::Solo => {}
        AgentKind::UserAgent => validate_user_agent_spawn(args)?,
        AgentKind::SwarmMember => {
            if args.parent.is_some() {
                return Err(CliError::Usage(
                    "`--parent` is not supported when spawning a Swarm member".to_owned(),
                ));
            }
            if args.project.is_some() {
                return Err(CliError::Usage(
                    "omit `--project` because the Swarm determines the Project".to_owned(),
                ));
            }
        }
    }

    if let Some(ref name) = args.name
        && name.trim().is_empty()
    {
        return Err(CliError::Usage("`--name` must not be empty".to_owned()));
    }
    if let Some(ref pin) = args.pin
        && pin.trim().is_empty()
    {
        return Err(CliError::Usage("`--pin` must not be empty".to_owned()));
    }
    if let Some(ref project) = args.project {
        ProjectSlug::parse(project).map_err(CliError::Usage)?;
    }

    let mut canonical_skills = Vec::with_capacity(args.skills.len());
    for raw_skill in &args.skills {
        canonical_skills.push(parse_boot_skill(raw_skill).map_err(CliError::Usage)?);
    }

    let brief_text = read_optional_text_or_file(args.brief.clone(), args.brief_file.as_deref())?;
    let ws_mode: WorkspaceMode = args.workspace.into();

    let mut params = Map::new();
    params.insert("kind".to_owned(), json!(kind));
    params.insert("workspace_mode".to_owned(), json!(ws_mode));
    if kind != AgentKind::UserAgent {
        params.insert("start".to_owned(), json!(!args.no_start));
    }

    if let Some(ref name) = args.name {
        params.insert("name".to_owned(), Value::String(name.trim().to_owned()));
    }
    if let Some(ref parent) = args.parent {
        if parent.trim().is_empty() {
            return Err(CliError::Usage("`--parent` must not be empty".to_owned()));
        }
        params.insert("parent".to_owned(), Value::String(parent.trim().to_owned()));
    }
    if let Some(ref swarm_id) = args.swarm {
        if swarm_id.trim().is_empty() {
            return Err(CliError::Usage("`--swarm` must not be empty".to_owned()));
        }
        params.insert(
            "swarm_id".to_owned(),
            Value::String(swarm_id.trim().to_owned()),
        );
    }
    if let Some(ref project) = args.project {
        params.insert("project".to_owned(), Value::String(project.clone()));
    }
    if !canonical_skills.is_empty() {
        params.insert("skills".to_owned(), json!(canonical_skills));
    }
    if let Some(ref pin) = args.pin {
        params.insert(
            "pinned_node".to_owned(),
            Value::String(pin.trim().to_owned()),
        );
    }
    if let Some(ref model) = args.model {
        params.insert("model".to_owned(), Value::String(model.clone()));
    }
    if let Some(brief) = brief_text {
        params.insert("brief".to_owned(), Value::String(brief));
    }
    if args.persistent {
        params.insert("persistent_mode".to_owned(), json!(true));
    }
    if kind == AgentKind::SwarmMember {
        let requester = non_empty_env_string(ENV_EPSILON_AGENT)
            .unwrap_or_else(|| epsilon_core::COORDINATOR_NAME.to_owned());
        params.insert("requester".to_owned(), Value::String(requester));
    }
    Ok(Value::Object(params))
}

/// Prepare the wire-level `agent.spawn` RPC payload (`PR-01`, `PR-08`). The command checks
/// whether the target and requested Skills are supported immediately before dispatch.
///
/// Preserves [`build_agent_spawn_params`] as the logical builder while enforcing kind-specific
/// fail-closed compatibility checks at the RPC boundary:
/// - `AgentKind::Solo`: rejects unsupported/cross-kind options (`--swarm`, `--brief`,
///   `--brief-file`, `--parent`), omits the swarm-only `start` field (both with and without
///   `--no-start`, since solo spawns create an idle session with zero implicit model work), and
///   populates `workspace_path` from the local working directory for local
///   `inherit`/`worktree`/`fork` spawns.
/// - `AgentKind::SwarmMember`: the builder rejects `--parent` and `--project` and preserves
///   `start`, `requester`, `swarm_id` and `brief`.
/// - `AgentKind::UserAgent`: the builder requires a pin and omits `start` because initialization
///   never starts a turn.
pub fn prepare_agent_spawn_rpc_params(args: &AgentSpawnArgs, is_remote: bool) -> CliResult<Value> {
    match resolve_agent_spawn_kind(args)? {
        AgentKind::Solo => {
            if args.swarm.is_some() {
                return Err(CliError::Usage(
                    "`--kind solo` cannot be combined with `--swarm`".to_owned(),
                ));
            }
            if args.brief.is_some() || args.brief_file.is_some() {
                return Err(CliError::Usage(
                    "`--brief` and `--brief-file` are not supported for solo `agent spawn`; solo spawns create an idle session without starting a turn".to_owned(),
                ));
            }
            if args.parent.is_some() {
                return Err(CliError::Usage(
                    "`--parent` is not supported for solo `agent spawn`".to_owned(),
                ));
            }
        }
        AgentKind::SwarmMember | AgentKind::UserAgent => return build_agent_spawn_params(args),
    }

    let mut params = build_agent_spawn_params(args)?;
    if let Some(obj) = params.as_object_mut() {
        obj.remove("start");
        if !is_remote
            && matches!(
                args.workspace,
                CliWorkspaceMode::Inherit | CliWorkspaceMode::Worktree | CliWorkspaceMode::Fork
            )
            && let Ok(cwd) = std::env::current_dir()
        {
            obj.entry("workspace_path".to_owned())
                .or_insert_with(|| Value::String(cwd.to_string_lossy().into_owned()));
        }
    }
    Ok(params)
}

fn prepare_agent_spawn_dispatch(
    args: &AgentSpawnArgs,
    is_remote: bool,
    has_env: impl Fn(&str) -> bool,
) -> CliResult<Value> {
    let params = prepare_agent_spawn_rpc_params(args, is_remote)?;
    if params["kind"] == json!(AgentKind::UserAgent) {
        // SSH can lose caller identity. Keep User Agent initialization local on every transport.
        if is_remote {
            return Err(CliError::Usage(
                "`--kind user_agent` requires a local operator. Run on the target host with `--local`"
                    .to_owned(),
            ));
        }
        // The live User Agent prompt always uses the built-in Chief of Staff Skill.
        if let Some(skills) = params.get("skills")
            && skills != &json!(["builtin:chief-of-staff"])
        {
            return Err(CliError::Usage(
                "a User Agent only supports its default Skill. Omit `--skill` or pass `--skill builtin:chief-of-staff` once"
                    .to_owned(),
            ));
        }
        // These markers can only reject an invocation. The daemon still authenticates callers.
        if [
            ENV_EPSILON_AGENT,
            ENV_EPSILON_SESSION,
            ENV_EPSILON_CALLER_TOKEN,
        ]
        .into_iter()
        .any(has_env)
        {
            return Err(CliError::Usage(
                "`--kind user_agent` is operator-only. Run outside an agent session".to_owned(),
            ));
        }
    }
    Ok(params)
}

/// Execute `epsilon agent {list,get,tree,spawn}` against the connected daemon RPC client (`[D73]`, ADR 0020, ADR 0024).
pub async fn run_agent_command(
    client: &RpcClient,
    is_remote: bool,
    args: AgentArgs,
) -> CliResult<()> {
    let json_out = args.json;
    match args.command {
        AgentCommands::List {
            kind,
            swarm,
            project,
        } => {
            let mut params = Map::new();
            if let Some(kind) = kind {
                params.insert("kind".to_owned(), Value::String(kind));
            }
            if let Some(ref swarm_id) = swarm {
                params.insert("swarm_id".to_owned(), Value::String(swarm_id.clone()));
            }
            if let Some(project) = project {
                params.insert("project".to_owned(), Value::String(project));
            }
            let val = client.call("agent.list", Value::Object(params)).await?;
            if json_out {
                print_json(&val)?;
            } else {
                let agents: Vec<AgentRecord> = serde_json::from_value(
                    val.get("agents").cloned().unwrap_or_else(|| json!([])),
                )?;
                print!("{}", format_agent_list(&agents));
            }
        }
        AgentCommands::Get { agent_id } => {
            if agent_id.trim().is_empty() {
                return Err(CliError::Usage("agent_id must not be empty".to_owned()));
            }
            let val = match client
                .call("agent.get", json!({ "agent_id": agent_id }))
                .await
            {
                Ok(val) => val,
                Err(RpcClientError::Rpc {
                    code: error_codes::NOT_FOUND,
                    ..
                }) => {
                    client
                        .call("agent.get", json!({ "session_id": agent_id }))
                        .await?
                }
                Err(err) => return Err(err.into()),
            };
            if json_out {
                print_json(&val)?;
            } else {
                let agent_val = val.get("agent").cloned().ok_or_else(|| {
                    CliError::Usage("daemon returned agent.get response without 'agent'".to_owned())
                })?;
                let agent: AgentRecord = serde_json::from_value(agent_val)?;
                print!("{}", format_agent_detail(&agent));
            }
        }
        AgentCommands::Tree { swarm } => {
            let mut params = Map::new();
            if let Some(ref swarm_id) = swarm {
                params.insert("swarm_id".to_owned(), Value::String(swarm_id.clone()));
            }
            let val = client.call("agent.tree", Value::Object(params)).await?;
            if json_out {
                print_json(&val)?;
            } else {
                let roots: Vec<AgentTreeNode> =
                    serde_json::from_value(val.get("roots").cloned().unwrap_or_else(|| json!([])))?;
                if roots.is_empty() {
                    println!("no agents");
                } else {
                    print!("{}", format_agent_tree(&roots));
                }
            }
        }
        AgentCommands::Spawn(spawn_args) => {
            let params = prepare_agent_spawn_dispatch(&spawn_args, is_remote, |name| {
                std::env::var_os(name).is_some()
            })?;
            let val = client.call("agent.spawn", params).await?;
            if json_out {
                print_json(&val)?;
            } else if let Some(agent) = val
                .get("agent")
                .cloned()
                .and_then(|v| serde_json::from_value::<AgentRecord>(v).ok())
            {
                print!("{}", format_agent_detail(&agent));
            } else {
                print_json(&val)?;
            }
        }
    }
    Ok(())
}

/// Format a flat slice of [`AgentRecord`]s deterministically for human-readable CLI output (`PR-01`).
pub fn format_agent_list(agents: &[AgentRecord]) -> String {
    if agents.is_empty() {
        return "no agents\n".to_owned();
    }
    let mut out = String::new();
    for agent in agents {
        out.push_str(&format!(
            "{} [{}/{}] model={} session={}",
            agent.agent_id,
            agent_kind_str(agent.kind),
            agent_state_str(agent.state),
            agent.model.model,
            agent.session_id
        ));
        if let Some(ref project) = agent.project {
            out.push_str(&format!(" project={project}"));
        }
        if let Some(ref host_peer) = agent.host_peer {
            out.push_str(&format!(" peer={host_peer}"));
        }
        if let Some(epoch) = agent.epoch {
            out.push_str(&format!(" epoch={epoch}"));
        }
        out.push_str(&format!(" workspace={}\n", agent.workspace_path));
    }
    out
}

/// Format a single [`AgentRecord`] as deterministic multi-line key-value detail (`PR-01`).
pub fn format_agent_detail(agent: &AgentRecord) -> String {
    let mut out = String::new();
    out.push_str(&format!("agent_id: {}\n", agent.agent_id));
    out.push_str(&format!("session_id: {}\n", agent.session_id));
    out.push_str(&format!("kind: {}\n", agent_kind_str(agent.kind)));
    out.push_str(&format!("name: {}\n", agent.name));
    out.push_str(&format!("state: {}\n", agent_state_str(agent.state)));
    out.push_str(&format!("model: {}\n", agent.model.model));
    out.push_str(&format!("workspace: {}\n", agent.workspace_path));
    if let Some(mode) = agent.workspace_mode {
        out.push_str(&format!("workspace_mode: {}\n", workspace_mode_str(mode)));
    }
    if let Some(ref branch) = agent.branch {
        out.push_str(&format!("branch: {branch}\n"));
    }
    if let Some(ref project) = agent.project {
        out.push_str(&format!("project: {project}\n"));
    }
    if let Some(ref swarm_id) = agent.swarm_id {
        out.push_str(&format!("swarm_id: {swarm_id}\n"));
    }
    if let Some(ref host_peer) = agent.host_peer {
        out.push_str(&format!("host_peer: {host_peer}\n"));
    }
    if let Some(ref parent) = agent.parent {
        out.push_str(&format!("parent: {parent}\n"));
    }
    out.push_str(&format!("depth: {}\n", agent.depth));
    if let Some(epoch) = agent.epoch {
        out.push_str(&format!("epoch: {epoch}\n"));
    }
    out.push_str(&format!("created_at_ms: {}\n", agent.created_at_ms));
    out
}

/// Format unified [`AgentTreeNode`] roots as a deterministic ASCII hierarchy across User Agent,
/// nested Swarms, and Solo sessions (`[D73]`, `PR-01`, ADR 0020).
pub fn format_agent_tree(roots: &[AgentTreeNode]) -> String {
    fn render_node(
        node: &AgentTreeNode,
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
        let agent = &node.agent;
        out.push_str(&format!(
            "{prefix}{connector}{} [{}/{}] depth={} model={} session={}",
            agent.agent_id,
            agent_kind_str(agent.kind),
            agent_state_str(agent.state),
            agent.depth,
            agent.model.model,
            agent.session_id
        ));
        if let Some(mode) = agent.workspace_mode {
            out.push_str(&format!(" mode={}", workspace_mode_str(mode)));
        }
        if let Some(ref branch) = agent.branch {
            out.push_str(&format!(" branch={branch}"));
        }
        if let Some(ref project) = agent.project {
            out.push_str(&format!(" project={project}"));
        }
        if let Some(ref host_peer) = agent.host_peer {
            out.push_str(&format!(" peer={host_peer}"));
        }
        if let Some(epoch) = agent.epoch {
            out.push_str(&format!(" epoch={epoch}"));
        }
        out.push('\n');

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
    for root in roots {
        render_node(root, "", true, true, &mut out);
    }
    out
}

fn agent_kind_str(kind: AgentKind) -> &'static str {
    match kind {
        AgentKind::Solo => "solo",
        AgentKind::SwarmMember => "swarm_member",
        AgentKind::UserAgent => "user_agent",
    }
}

fn agent_state_str(state: AgentLifecycleState) -> &'static str {
    match state {
        AgentLifecycleState::Idle => "idle",
        AgentLifecycleState::Working => "working",
        AgentLifecycleState::Waiting => "waiting",
        AgentLifecycleState::Streaming => "streaming",
        AgentLifecycleState::RunningTool => "running_tool",
        AgentLifecycleState::Compacting => "compacting",
        AgentLifecycleState::Stopped => "stopped",
        AgentLifecycleState::Killed => "killed",
    }
}

fn workspace_mode_str(mode: WorkspaceMode) -> &'static str {
    match mode {
        WorkspaceMode::Inherit => "inherit",
        WorkspaceMode::Worktree => "worktree",
        WorkspaceMode::Fork => "fork",
        WorkspaceMode::None => "none",
        WorkspaceMode::Isolated => "isolated",
    }
}

#[cfg(test)]
mod tests {
    use epsilon_proto::{ModelConfig, PeerId, ProjectSlug, SessionId, SwarmId};

    use super::*;
    use crate::commands::{Commands, parse_cli_from};

    fn sample_agent(
        agent_id: &str,
        session_id: &str,
        kind: AgentKind,
        name: &str,
        state: AgentLifecycleState,
    ) -> AgentRecord {
        AgentRecord {
            agent_id: agent_id.to_owned(),
            session_id: SessionId::from(session_id),
            kind,
            name: name.to_owned(),
            state,
            model: ModelConfig::new("gemini-4-neon"),
            workspace_path: "/repo".to_owned(),
            workspace_mode: None,
            branch: None,
            project: None,
            swarm_id: None,
            host_peer: None,
            parent: None,
            depth: 0,
            epoch: None,
            created_at_ms: 100,
        }
    }

    #[test]
    fn format_agent_tree_empty_returns_empty_string() {
        assert_eq!(format_agent_tree(&[]), "");
    }

    #[test]
    fn format_agent_tree_renders_deterministic_ascii_across_all_agent_kinds() {
        let mut ua = sample_agent(
            "user-agent",
            "ua-sess-1",
            AgentKind::UserAgent,
            "user-agent",
            AgentLifecycleState::Idle,
        );
        ua.host_peer = Some(PeerId::from("home-box-1"));
        ua.epoch = Some(2);

        let mut coord = sample_agent(
            "sw-1/coordinator",
            "sess-coord",
            AgentKind::SwarmMember,
            "coordinator",
            AgentLifecycleState::Waiting,
        );
        coord.workspace_mode = Some(WorkspaceMode::Inherit);
        coord.project = Some(ProjectSlug::from("epsilon"));
        coord.swarm_id = Some(SwarmId::from("sw-1"));

        let mut director = sample_agent(
            "sw-1/director",
            "sess-dir",
            AgentKind::SwarmMember,
            "director",
            AgentLifecycleState::Working,
        );
        director.workspace_mode = Some(WorkspaceMode::Worktree);
        director.branch = Some("epsilon/director".to_owned());
        director.project = Some(ProjectSlug::from("epsilon"));
        director.swarm_id = Some(SwarmId::from("sw-1"));
        director.parent = Some("coordinator".to_owned());
        director.depth = 1;

        let mut remote_leaf = sample_agent(
            "sw-1/remote-leaf",
            "sess-leaf",
            AgentKind::SwarmMember,
            "remote-leaf",
            AgentLifecycleState::Working,
        );
        remote_leaf.workspace_mode = Some(WorkspaceMode::Worktree);
        remote_leaf.project = Some(ProjectSlug::from("epsilon"));
        remote_leaf.swarm_id = Some(SwarmId::from("sw-1"));
        remote_leaf.host_peer = Some(PeerId::from("peer-remote-01"));
        remote_leaf.parent = Some("director".to_owned());
        remote_leaf.depth = 2;

        let mut sibling = sample_agent(
            "sw-1/reviewer",
            "sess-rev",
            AgentKind::SwarmMember,
            "reviewer",
            AgentLifecycleState::Waiting,
        );
        sibling.workspace_mode = Some(WorkspaceMode::Inherit);
        sibling.project = Some(ProjectSlug::from("epsilon"));
        sibling.swarm_id = Some(SwarmId::from("sw-1"));
        sibling.parent = Some("coordinator".to_owned());
        sibling.depth = 1;

        let solo = sample_agent(
            "sess-solo-1",
            "sess-solo-1",
            AgentKind::Solo,
            "Quick fix",
            AgentLifecycleState::Idle,
        );

        let roots = vec![
            AgentTreeNode {
                agent: ua,
                children: Vec::new(),
            },
            AgentTreeNode {
                agent: coord,
                children: vec![
                    AgentTreeNode {
                        agent: director,
                        children: vec![AgentTreeNode {
                            agent: remote_leaf,
                            children: Vec::new(),
                        }],
                    },
                    AgentTreeNode {
                        agent: sibling,
                        children: Vec::new(),
                    },
                ],
            },
            AgentTreeNode {
                agent: solo,
                children: Vec::new(),
            },
        ];

        let rendered = format_agent_tree(&roots);
        let expected = concat!(
            "user-agent [user_agent/idle] depth=0 model=gemini-4-neon session=ua-sess-1 peer=home-box-1 epoch=2\n",
            "sw-1/coordinator [swarm_member/waiting] depth=0 model=gemini-4-neon session=sess-coord mode=inherit project=epsilon\n",
            "|-- sw-1/director [swarm_member/working] depth=1 model=gemini-4-neon session=sess-dir mode=worktree branch=epsilon/director project=epsilon\n",
            "|   `-- sw-1/remote-leaf [swarm_member/working] depth=2 model=gemini-4-neon session=sess-leaf mode=worktree project=epsilon peer=peer-remote-01\n",
            "`-- sw-1/reviewer [swarm_member/waiting] depth=1 model=gemini-4-neon session=sess-rev mode=inherit project=epsilon\n",
            "sess-solo-1 [solo/idle] depth=0 model=gemini-4-neon session=sess-solo-1\n",
        );
        assert_eq!(rendered, expected);
    }

    #[test]
    fn format_agent_list_and_detail_are_deterministic() {
        assert_eq!(format_agent_list(&[]), "no agents\n");

        let mut rec = sample_agent(
            "sw-1/worker",
            "sess-w1",
            AgentKind::SwarmMember,
            "worker",
            AgentLifecycleState::Working,
        );
        rec.workspace_mode = Some(WorkspaceMode::Worktree);
        rec.branch = Some("epsilon/worker".to_owned());
        rec.project = Some(ProjectSlug::from("epsilon"));
        rec.swarm_id = Some(SwarmId::from("sw-1"));
        rec.parent = Some("coordinator".to_owned());
        rec.depth = 1;

        let list = format_agent_list(std::slice::from_ref(&rec));
        assert_eq!(
            list,
            "sw-1/worker [swarm_member/working] model=gemini-4-neon session=sess-w1 project=epsilon workspace=/repo\n"
        );

        let detail = format_agent_detail(&rec);
        assert!(detail.contains("agent_id: sw-1/worker\n"));
        assert!(detail.contains("session_id: sess-w1\n"));
        assert!(detail.contains("workspace_mode: worktree\n"));
        assert!(detail.contains("parent: coordinator\n"));
        assert!(detail.contains("depth: 1\n"));
    }

    #[test]
    fn cli_parses_agent_list_get_and_tree_subcommands() {
        let cli_list = parse_cli_from([
            "epsilon",
            "agent",
            "list",
            "--kind",
            "swarm_member",
            "--swarm",
            "sw-1",
            "--project",
            "epsilon",
            "--json",
        ])
        .expect("agent list parses");
        match cli_list.command {
            Some(Commands::Agent(args)) => {
                assert!(args.json);
                match args.command {
                    AgentCommands::List {
                        kind,
                        swarm,
                        project,
                    } => {
                        assert_eq!(kind.as_deref(), Some("swarm_member"));
                        assert_eq!(swarm.as_deref(), Some("sw-1"));
                        assert_eq!(project.as_deref(), Some("epsilon"));
                    }
                    other => panic!("expected List, got {other:?}"),
                }
            }
            other => panic!("expected Agent, got {other:?}"),
        }

        let cli_get = parse_cli_from(["epsilon", "agent", "get", "user-agent", "--json"])
            .expect("agent get parses");
        match cli_get.command {
            Some(Commands::Agent(args)) => {
                assert!(args.json);
                match args.command {
                    AgentCommands::Get { agent_id } => assert_eq!(agent_id, "user-agent"),
                    other => panic!("expected Get, got {other:?}"),
                }
            }
            other => panic!("expected Agent, got {other:?}"),
        }

        let cli_tree = parse_cli_from(["epsilon", "agent", "tree", "--swarm", "sw-1"])
            .expect("agent tree parses");
        match cli_tree.command {
            Some(Commands::Agent(args)) => {
                assert!(!args.json);
                match args.command {
                    AgentCommands::Tree { swarm } => assert_eq!(swarm.as_deref(), Some("sw-1")),
                    other => panic!("expected Tree, got {other:?}"),
                }
            }
            other => panic!("expected Agent, got {other:?}"),
        }
    }

    #[test]
    fn spawn_help_explains_skill_only_start_and_staging() {
        let err = parse_cli_from(["epsilon", "agent", "spawn", "--help"]).expect_err("spawn help");
        assert_eq!(err.kind(), clap::error::ErrorKind::DisplayHelp);
        let help = err.to_string();
        let help = help.split_whitespace().collect::<Vec<_>>().join(" ");
        for hint in [
            "By default, a Skill starts a Swarm member's first turn",
            "even without `--brief` or `--brief-file`",
            "Use `--no-start` to stage the member",
            "Solo and User Agent spawns already start idle",
            "For a User Agent, omit this or specify `builtin:chief-of-staff` once",
        ] {
            assert!(help.contains(hint), "missing {hint} in {help}");
        }
    }

    fn parse_spawn_args<I, T>(argv: I) -> AgentSpawnArgs
    where
        I: IntoIterator<Item = T>,
        T: Into<std::ffi::OsString> + Clone,
    {
        let cli = parse_cli_from(argv).expect("agent spawn cli parses");
        match cli.command {
            Some(Commands::Agent(args)) => match args.command {
                AgentCommands::Spawn(spawn) => spawn,
                other => panic!("expected Spawn, got {other:?}"),
            },
            other => panic!("expected Agent, got {other:?}"),
        }
    }

    fn pinned_user_agent(extra: &[&str]) -> AgentSpawnArgs {
        let base = [
            "epsilon",
            "agent",
            "spawn",
            "--kind",
            "user_agent",
            "--pin",
            "home",
        ];
        parse_spawn_args(base.into_iter().chain(extra.iter().copied()))
    }

    async fn assert_no_spawn_rpc(args: AgentArgs, is_remote: bool, reason: &str) {
        use tokio::io::AsyncReadExt;

        // A single byte would prove a request escaped. Reading it drops the peer so an
        // unexpected call also fails promptly without a timeout or a real daemon.
        let (client, mut peer) = tokio::io::duplex(1);
        let (reader, writer) = tokio::io::split(client);
        let rpc = RpcClient::connect_io(reader, writer);
        let (result, bytes) = tokio::join!(
            async move { run_agent_command(&rpc, is_remote, args).await },
            async move { peer.read(&mut [0]).await.expect("inspect RPC stream") },
        );
        assert_eq!(bytes, 0, "unexpected RPC for {reason}");
        assert!(
            matches!(&result, Err(CliError::Usage(msg)) if msg.contains(reason)),
            "expected usage error mentioning {reason}, got {result:?}"
        );
    }

    #[tokio::test]
    async fn user_agent_spawn_sends_no_rpc_over_ssh_or_mesh() {
        use crate::{connect::DaemonEndpoints, transport::DaemonTransport};

        for (flags, env_node) in [
            (vec!["--ssh", "host"], None),
            (vec!["--node", "peer"], None),
            (vec![], Some("peer")),
        ] {
            let mut argv = vec!["epsilon"];
            argv.extend(flags);
            argv.extend(["agent", "spawn", "--kind", "user_agent", "--pin", "home"]);
            let cli = parse_cli_from(argv).expect("remote User Agent arguments");
            let endpoints = DaemonEndpoints {
                home_dir: "fixture".into(),
                socket_path: "fixture/daemon.sock".into(),
                explicit_home: true,
            };
            let transport = DaemonTransport::resolve_from(&cli, env_node, endpoints, false)
                .expect("resolve remote target");
            assert!(transport.is_remote_target());
            let Some(Commands::Agent(args)) = cli.command else {
                panic!("expected agent command");
            };
            assert_no_spawn_rpc(args, transport.is_remote_target(), "--local").await;
        }
    }

    #[tokio::test]
    async fn user_agent_spawn_sends_no_rpc_for_unused_or_duplicate_skills() {
        let default = "builtin:chief-of-staff";
        for skills in [
            vec!["builtin:self-reflect"],
            vec!["global:review"],
            vec!["repo:review"],
            vec![default, "global:review"],
            vec!["builtin:self-reflect", default],
            vec![default, default],
        ] {
            let flags: Vec<_> = skills.into_iter().flat_map(|s| ["--skill", s]).collect();
            let args = AgentArgs {
                json: true,
                command: AgentCommands::Spawn(pinned_user_agent(&flags)),
            };
            assert_no_spawn_rpc(args, false, "--skill").await;
        }
    }

    #[test]
    fn user_agent_dispatch_allows_local_default_or_single_chief_of_staff() {
        let mut expected = json!({
            "kind": "user_agent",
            "pinned_node": "home",
            "workspace_mode": "inherit"
        });
        let minimal = pinned_user_agent(&[]);
        let params = prepare_agent_spawn_dispatch(&minimal, false, |_| false).unwrap();
        assert_eq!(params, expected);

        let configured = pinned_user_agent(&[
            "--skill",
            "builtin:chief-of-staff",
            "--model",
            "gpt-5",
            "--no-start",
        ]);
        expected["model"] = json!("gpt-5");
        expected["skills"] = json!(["builtin:chief-of-staff"]);
        let params = prepare_agent_spawn_dispatch(&configured, false, |_| false).unwrap();
        assert_eq!(params, expected);
    }

    #[test]
    fn user_agent_dispatch_rejects_agent_context_even_without_a_remote_target() {
        let args = pinned_user_agent(&[]);
        for marker in [
            ENV_EPSILON_AGENT,
            ENV_EPSILON_SESSION,
            ENV_EPSILON_CALLER_TOKEN,
        ] {
            let result = prepare_agent_spawn_dispatch(&args, false, |key| key == marker);
            assert!(matches!(result, Err(CliError::Usage(msg)) if msg.contains("operator-only")));
        }
    }

    #[test]
    fn solo_and_swarm_dispatch_keep_remote_and_multiple_skill_support() {
        for kind in [vec!["--kind", "solo"], vec!["--swarm", "sw-1"]] {
            let mut argv = vec!["epsilon", "agent", "spawn", "--name", "worker"];
            argv.extend(kind);
            argv.extend([
                "--skill",
                "builtin:self-reflect",
                "--skill",
                "global:review",
            ]);
            let args = parse_spawn_args(argv);
            for remote in [false, true] {
                let expected = prepare_agent_spawn_rpc_params(&args, remote).unwrap();
                let params = prepare_agent_spawn_dispatch(&args, remote, |_| true).unwrap();
                assert_eq!(params, expected);
                assert_eq!(
                    params["skills"],
                    json!(["builtin:self-reflect", "global:review"])
                );
            }
        }
    }

    fn spawn_payloads(args: &AgentSpawnArgs) -> [CliResult<Value>; 3] {
        [
            build_agent_spawn_params(args),
            prepare_agent_spawn_rpc_params(args, false),
            prepare_agent_spawn_rpc_params(args, true),
        ]
    }

    fn assert_spawn_usage(args: &AgentSpawnArgs, flag: &str) {
        for result in spawn_payloads(args) {
            assert!(
                matches!(&result, Err(CliError::Usage(msg)) if msg.contains(flag)),
                "expected usage error naming {flag}, got {result:?}"
            );
        }
    }

    #[test]
    fn user_agent_spawn_omits_start_and_preserves_placement_model_and_skills() {
        let base = [
            "epsilon",
            "agent",
            "spawn",
            "--kind",
            "user_agent",
            "--pin",
            "home",
        ];
        for no_start in [false, true] {
            let mut argv = base.to_vec();
            if no_start {
                argv.push("--no-start");
            }
            let minimal = parse_spawn_args(argv.iter().copied());
            let mut expected = json!({
                "kind": "user_agent",
                "pinned_node": "home",
                "workspace_mode": "inherit"
            });
            for result in spawn_payloads(&minimal) {
                assert_eq!(result.expect("pinned User Agent"), expected);
            }

            argv.extend([
                "--workspace",
                "inherit",
                "--skill",
                "builtin:chief-of-staff",
                "--skill",
                "global:review",
                "--model",
                "gpt-5",
            ]);
            let configured = parse_spawn_args(argv);
            expected["skills"] = json!(["builtin:chief-of-staff", "global:review"]);
            expected["model"] = json!("gpt-5");
            for result in spawn_payloads(&configured) {
                assert_eq!(result.expect("configured User Agent"), expected);
            }
        }
    }

    #[test]
    fn user_agent_spawn_requires_a_nonempty_pin() {
        for extra in [vec![], vec!["--pin", "  "]] {
            let mut argv = vec!["epsilon", "agent", "spawn", "--kind", "user_agent"];
            argv.extend(extra);
            assert_spawn_usage(&parse_spawn_args(argv), "--pin");
        }
    }

    #[test]
    fn user_agent_spawn_rejects_unsupported_options_before_reading_briefs() {
        for extra in [
            vec!["--name", "worker"],
            vec!["--parent", "mesh"],
            vec!["--project", "sample"],
            vec!["--swarm", "sw-1"],
            vec!["--brief", "check status"],
            vec!["--brief-file", "Cargo.toml/brief"],
            vec!["--persistent"],
            vec!["--workspace", "none"],
            vec!["--workspace", "isolated"],
            vec!["--workspace", "worktree"],
            vec!["--workspace", "fork"],
        ] {
            let mut argv = vec![
                "epsilon",
                "agent",
                "spawn",
                "--kind",
                "user_agent",
                "--pin",
                "home",
            ];
            argv.extend_from_slice(&extra);
            assert_spawn_usage(&parse_spawn_args(argv), extra[0]);
        }
    }

    #[test]
    fn swarm_member_spawn_rejects_parent_and_project_before_reading_briefs() {
        for kind in [vec![], vec!["--kind", "swarm_member"]] {
            for (flag, value) in [("--parent", "coordinator"), ("--project", "sample")] {
                let mut argv = vec![
                    "epsilon", "agent", "spawn", "--swarm", "sw-1", "--name", "worker",
                ];
                argv.extend_from_slice(&kind);
                argv.extend([flag, value, "--brief-file", "Cargo.toml/brief"]);
                assert_spawn_usage(&parse_spawn_args(argv), flag);
            }
        }
    }

    #[test]
    fn swarm_member_spawn_preserves_supported_fields_and_start() {
        let args = parse_spawn_args([
            "epsilon",
            "agent",
            "spawn",
            "--kind",
            "swarm_member",
            "--swarm",
            "sw-1",
            "--name",
            "worker",
            "--workspace",
            "worktree",
            "--pin",
            "dev-box",
            "--skill",
            "global:review",
            "--model",
            "gpt-5",
            "--persistent",
            "--brief",
            "check status",
        ]);
        let requester = non_empty_env_string(ENV_EPSILON_AGENT)
            .unwrap_or_else(|| epsilon_core::COORDINATOR_NAME.to_owned());
        let expected = json!({
            "kind": "swarm_member",
            "swarm_id": "sw-1",
            "requester": requester,
            "name": "worker",
            "workspace_mode": "worktree",
            "pinned_node": "dev-box",
            "skills": ["global:review"],
            "model": "gpt-5",
            "persistent_mode": true,
            "brief": "check status",
            "start": true
        });
        for result in spawn_payloads(&args) {
            assert_eq!(result.expect("Swarm member"), expected);
        }
    }

    #[test]
    fn prepare_agent_spawn_rpc_params_solo_omits_start_and_resolves_workspace_path() {
        for extra in [vec![], vec!["--no-start"]] {
            let mut argv = vec![
                "epsilon",
                "agent",
                "spawn",
                "--name",
                "illustration",
                "--workspace",
                "isolated",
                "--skill",
                "builtin:self-reflect",
                "--pin",
                "dev-box",
                "--project",
                "epsilon",
                "--model",
                "gemini-4-neon",
                "--persistent",
            ];
            argv.extend(extra);
            let spawn = parse_spawn_args(argv);
            let payload = prepare_agent_spawn_rpc_params(&spawn, false).expect("solo isolated rpc");
            assert_eq!(payload["kind"], "solo");
            assert_eq!(payload["name"], "illustration");
            assert_eq!(payload["workspace_mode"], "isolated");
            assert_eq!(payload["skills"], json!(["builtin:self-reflect"]));
            assert_eq!(payload["pinned_node"], "dev-box");
            assert_eq!(payload["project"], "epsilon");
            assert_eq!(payload["model"], "gemini-4-neon");
            assert_eq!(payload["persistent_mode"], true);
            assert!(
                payload.get("start").is_none(),
                "solo RPC payload must omit swarm-only 'start': {payload}"
            );
            assert!(
                payload.get("workspace_path").is_none(),
                "isolated solo RPC payload must not inject local cwd: {payload}"
            );
        }

        let none_spawn = parse_spawn_args([
            "epsilon",
            "agent",
            "spawn",
            "--name",
            "scratch",
            "--workspace",
            "none",
            "--skill",
            "builtin:self-reflect",
        ]);
        let none_payload =
            prepare_agent_spawn_rpc_params(&none_spawn, false).expect("solo none rpc");
        assert!(none_payload.get("start").is_none());
        assert!(none_payload.get("workspace_path").is_none());

        for mode in ["inherit", "worktree", "fork"] {
            let spawn = parse_spawn_args([
                "epsilon",
                "agent",
                "spawn",
                "--name",
                "local-ws",
                "--workspace",
                mode,
                "--skill",
                "builtin:self-reflect",
            ]);
            let local_payload =
                prepare_agent_spawn_rpc_params(&spawn, false).expect("local solo ws rpc");
            assert!(local_payload.get("start").is_none());
            assert!(
                local_payload
                    .get("workspace_path")
                    .and_then(Value::as_str)
                    .is_some_and(|p| !p.is_empty()),
                "local solo --workspace {mode} must populate workspace_path: {local_payload}"
            );

            let remote_payload =
                prepare_agent_spawn_rpc_params(&spawn, true).expect("remote solo ws rpc");
            assert!(remote_payload.get("start").is_none());
            assert!(
                remote_payload.get("workspace_path").is_none(),
                "remote solo --workspace {mode} must not inject client cwd: {remote_payload}"
            );
        }
    }

    #[test]
    fn prepare_agent_spawn_rpc_params_rejects_incompatible_combinations_fail_closed() {
        for (label, argv) in [
            (
                "solo with --swarm",
                vec![
                    "epsilon", "agent", "spawn", "--kind", "solo", "--swarm", "sw-1",
                ],
            ),
            (
                "solo with --brief",
                vec![
                    "epsilon",
                    "agent",
                    "spawn",
                    "--name",
                    "solo-b",
                    "--workspace",
                    "isolated",
                    "--brief",
                    "do work",
                ],
            ),
            (
                "solo with --brief-file",
                vec![
                    "epsilon",
                    "agent",
                    "spawn",
                    "--name",
                    "solo-bf",
                    "--workspace",
                    "isolated",
                    "--brief-file",
                    "-",
                ],
            ),
            (
                "solo with --parent",
                vec![
                    "epsilon",
                    "agent",
                    "spawn",
                    "--name",
                    "solo-p",
                    "--workspace",
                    "isolated",
                    "--parent",
                    "mesh",
                ],
            ),
            (
                "user_agent with --swarm",
                vec![
                    "epsilon",
                    "agent",
                    "spawn",
                    "--kind",
                    "user_agent",
                    "--swarm",
                    "sw-1",
                ],
            ),
        ] {
            let spawn = parse_spawn_args(argv);
            let err = match prepare_agent_spawn_rpc_params(&spawn, false) {
                Err(err) => err,
                Ok(val) => panic!("{label} must fail closed, got {val}"),
            };
            assert!(
                matches!(err, CliError::Usage(_)),
                "{label} must return CliError::Usage, got {err:?}"
            );
        }
    }

    #[test]
    fn prepare_agent_spawn_rpc_params_preserves_swarm_member_and_user_agent_payloads() {
        let swarm_spawn = parse_spawn_args([
            "epsilon",
            "agent",
            "spawn",
            "--swarm",
            "sw-ctrl",
            "--name",
            "worker-1",
            "--workspace",
            "inherit",
            "--skill",
            "builtin:self-reflect",
            "--brief",
            "check status",
            "--no-start",
        ]);
        let swarm_payload =
            prepare_agent_spawn_rpc_params(&swarm_spawn, false).expect("swarm rpc payload");
        assert_eq!(swarm_payload["kind"], "swarm_member");
        assert_eq!(swarm_payload["swarm_id"], "sw-ctrl");
        assert_eq!(swarm_payload["name"], "worker-1");
        assert_eq!(swarm_payload["start"], false);
        assert_eq!(swarm_payload["brief"], "check status");
        assert_eq!(swarm_payload["skills"], json!(["builtin:self-reflect"]));
        assert!(
            swarm_payload
                .get("requester")
                .and_then(Value::as_str)
                .is_some_and(|r| !r.is_empty())
        );

        let ua_spawn = parse_spawn_args([
            "epsilon",
            "agent",
            "spawn",
            "--kind",
            "user_agent",
            "--pin",
            "home-box",
            "--skill",
            "builtin:chief-of-staff",
        ]);
        let ua_logical = build_agent_spawn_params(&ua_spawn).expect("ua logical");
        let ua_rpc = prepare_agent_spawn_rpc_params(&ua_spawn, false).expect("ua rpc");
        assert_eq!(ua_rpc, ua_logical);
    }
}
