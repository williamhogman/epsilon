//! Unified Agent Tree CLI commands (`epsilon send`, `epsilon tree`, `epsilon spawn`,
//! `epsilon digest`, and `epsilon agent ...`).

use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;
use std::str::FromStr;

use clap::{Args, Subcommand, ValueEnum};
use epsilon_daemon::{
    RpcClient, RpcClientError, RpcClientResult, error_codes, state::ENV_EPSILON_CALLER_TOKEN,
};
use epsilon_proto::{
    AgentDisposition, AgentId, AgentKind, AgentLifecycleState, AgentNode, AgentRecord,
    AgentTreeNode, DaemonRpcMethod, DirenvMode, MemberState, ModelConfig, PrivacyBoundary,
    ProjectSlug, RpcError, SessionId, SkillRef, SwarmId, SwarmMember, SwarmRoster, SwarmTreeNode,
    UserAgentPlacement, UserAgentRecord, WorkspaceMode,
};
use serde::Deserialize;
use serde_json::{Map, Value, json};

use crate::commands::board_v2::resolve_cli_board_sender;
use crate::commands::wait::WaitArgs;
use crate::commands::{
    CliAttachmentMode, CliError, CliResult, CliWorkspaceMode, ENV_EPSILON_AGENT,
    ENV_EPSILON_SESSION, ENV_EPSILON_SWARM, ServerToolFlags, ServerToolToggleFlags,
    bool_toggle_pair, non_empty_env_string, parse_direnv_mode_arg, print_json,
    read_optional_text_or_file, resolve_local_workspace, resolve_requester, resolve_session_id,
    resolve_swarm_id,
};

/// Default synchronous wait timeout for `epsilon send` (2 minutes).
pub const DEFAULT_SEND_TIMEOUT_MS: u64 = 120_000;
/// Minimum allowed `--timeout-ms` for `epsilon send`.
pub const MIN_SEND_TIMEOUT_MS: u64 = 1_000;
/// Maximum allowed `--timeout-ms` for `epsilon send`.
pub const MAX_SEND_TIMEOUT_MS: u64 = 600_000;

/// Privacy boundary selector for `epsilon spawn --parent ... --privacy <BOUNDARY>`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum CliPrivacyBoundary {
    Standard,
    #[value(name = "owner_private")]
    OwnerPrivate,
    Sealed,
}

impl From<CliPrivacyBoundary> for PrivacyBoundary {
    fn from(value: CliPrivacyBoundary) -> Self {
        match value {
            CliPrivacyBoundary::Standard => Self::Standard,
            CliPrivacyBoundary::OwnerPrivate => Self::OwnerPrivate,
            CliPrivacyBoundary::Sealed => Self::Sealed,
        }
    }
}

/// Arguments for `epsilon send <TARGET> [MESSAGE...]` and `epsilon agent send`.
#[derive(Debug, Args, Clone)]
pub struct SendArgs {
    /// Target agent path, relative address, or ID (`/`, `root`, `cos`, `/<project>`, `..`, `.`, `./<child>`, `@<sibling>`, `id:<id>`, or short name).
    #[arg(value_name = "TARGET")]
    pub target: String,
    /// Message prose words joined with spaces (use `--` before hyphenated prose).
    #[arg(num_args = 0.., value_name = "MESSAGE")]
    pub message: Vec<String>,
    /// Read the message body from a file path, or `-` for stdin.
    #[arg(long, value_name = "PATH|-")]
    pub file: Option<String>,
    /// Wait synchronously for the target agent's reply (default).
    #[arg(long, conflicts_with = "no_wait")]
    pub wait: bool,
    /// Queue the message asynchronously and return immediately without waiting for a reply.
    #[arg(long)]
    pub no_wait: bool,
    /// Timeout when waiting synchronously for a reply (`1s..=10m`; accepts humantime or ms).
    #[arg(
        long = "timeout",
        alias = "timeout-ms",
        value_name = "DURATION",
        default_value_t = DEFAULT_SEND_TIMEOUT_MS,
        value_parser = parse_send_timeout_ms_arg
    )]
    pub timeout_ms: u64,
    /// Deliver as a mid-turn steering message.
    #[arg(long, conflicts_with = "follow_up")]
    pub steer: bool,
    /// Deliver as a post-turn follow-up message.
    #[arg(long)]
    pub follow_up: bool,
    /// Mark the delivery as an urgent wake-up.
    #[arg(long)]
    pub urgent: bool,
    /// Enforce a monotonic lease epoch fence on the target agent.
    #[arg(long, value_name = "N")]
    pub expected_epoch: Option<u64>,
    /// Also append a durable Board entry if the target belongs to a Board-backed subtree.
    #[arg(long)]
    pub board: bool,
    /// Optional delegation attribution verified by the daemon.
    #[arg(long, value_name = "NAME")]
    pub delegated_by: Option<String>,
}

/// Arguments for `epsilon tree [TARGET]` and `epsilon agent tree`.
#[derive(Debug, Args, Clone, Default)]
pub struct TreeArgs {
    /// Optional subtree root target path or agent ID (for example `/` or `/epsilon`).
    #[arg(value_name = "TARGET")]
    pub target: Option<String>,
    /// Optional filter by project slug.
    #[arg(long, value_name = "SLUG")]
    pub project: Option<String>,
    /// Optional filter by swarm ID.
    #[arg(long, value_name = "ID")]
    pub swarm: Option<String>,
}

fn parse_send_timeout_ms_arg(raw: &str) -> Result<u64, String> {
    let ms = crate::commands::parse_duration_ms_arg(raw)?;
    if !(MIN_SEND_TIMEOUT_MS..=MAX_SEND_TIMEOUT_MS).contains(&ms) {
        return Err(format!(
            "`--timeout` ({ms}ms) must be in {MIN_SEND_TIMEOUT_MS}..={MAX_SEND_TIMEOUT_MS}"
        ));
    }
    Ok(ms)
}

/// Arguments for `epsilon digest [TARGET]` and `epsilon agent digest`.
#[derive(Debug, Args, Clone, Default)]
pub struct DigestArgs {
    /// Optional subtree root target path or agent ID (defaults to `/`).
    #[arg(value_name = "TARGET")]
    pub target: Option<String>,
    /// Optional filter by project slug.
    #[arg(long, value_name = "SLUG")]
    pub project: Option<String>,
    /// Omit agent `MEMORY.md` excerpts from the digest.
    #[arg(long)]
    pub no_memory: bool,
}

/// Arguments for `epsilon agent`.
#[derive(Debug, Args)]
pub struct AgentArgs {
    #[command(subcommand)]
    pub command: AgentCommands,
}

#[derive(Debug, Subcommand)]
pub enum AgentCommands {
    /// List unified agents across the tree.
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
        /// Include background reflection and system audit sessions.
        #[arg(long)]
        include_system: bool,
        /// Include disabled Project Chief of Staff instances.
        #[arg(long)]
        include_disabled: bool,
        /// Include archived board-backed swarms.
        #[arg(long)]
        include_archived: bool,
    },
    /// Inspect one agent by path, `agent_id`, or `session_id`.
    Get {
        /// Agent path or identifier (`/`, `/<project>/<child>`, `<session_id>`, `<swarm_id>/<name>`, or `user-agent`).
        agent_id: String,
    },
    /// Inspect one agent session transcript snapshot (paged or full JSON).
    Open {
        /// Target agent path or session ID (defaults to `$EPSILON_SESSION`).
        target: Option<String>,
        /// Page the active branch in chronological order. Use --json to see entry contents.
        #[arg(long, visible_alias = "tail", value_name = "COUNT")]
        tail_limit: Option<std::num::NonZeroUsize>,
        /// Pass next_before_id from the previous page to fetch older entries.
        #[arg(
            long,
            requires = "tail_limit",
            value_name = "ENTRY_ID",
            value_parser = clap::builder::NonEmptyStringValueParser::new()
        )]
        before_entry_id: Option<String>,
    },
    /// Inspect or toggle provider server-side tools and persistent mode on an agent session.
    Tools {
        /// Optional target agent path or session ID (defaults to `--session` or `$EPSILON_SESSION`).
        #[arg(value_name = "TARGET")]
        target: Option<String>,
        /// Explicit target session ID (defaults to `$EPSILON_SESSION`).
        #[arg(long, value_name = "ID")]
        session: Option<String>,
        #[command(flatten)]
        tools: ServerToolToggleFlags,
        /// Enable persistent mode on this session.
        #[arg(long, conflicts_with = "no_persistent")]
        persistent: bool,
        /// Disable persistent mode on this session.
        #[arg(long)]
        no_persistent: bool,
    },
    /// Initialize the Root Chief of Staff (`/`) or enable a Project Chief of Staff (`--project`).
    Init {
        /// Optional project slug to enable a dedicated Project Chief of Staff (`/<slug>`).
        #[arg(long, value_name = "SLUG")]
        project: Option<String>,
        /// Home server identifier to pin to (required for Root, optional for Project).
        #[arg(long, value_name = "ID")]
        server: Option<String>,
        /// Optional model identifier.
        #[arg(long, value_name = "MODEL")]
        model: Option<String>,
        /// Privacy boundary policy (`standard` or `sealed`).
        #[arg(long, value_name = "standard|sealed")]
        boundary: Option<String>,
        /// Replication scope (`mesh_wide` or `owner_devices_only`).
        #[arg(long, value_name = "mesh_wide|owner_devices_only")]
        replication: Option<String>,
    },
    /// Enable a dedicated Project Chief of Staff (`/<slug>`).
    Enable {
        /// Target project slug.
        #[arg(long, value_name = "SLUG")]
        project: String,
        /// Optional home server identifier.
        #[arg(long, value_name = "ID")]
        server: Option<String>,
        /// Optional model identifier.
        #[arg(long, value_name = "MODEL")]
        model: Option<String>,
        /// Privacy boundary policy (`standard` or `sealed`).
        #[arg(long, value_name = "standard|sealed")]
        boundary: Option<String>,
        /// Replication scope (`mesh_wide` or `owner_devices_only`).
        #[arg(long, value_name = "mesh_wide|owner_devices_only")]
        replication: Option<String>,
    },
    /// Disable a Project Chief of Staff (`/<slug>`).
    Disable {
        /// Target project slug.
        #[arg(long, value_name = "SLUG")]
        project: String,
    },
    /// Create a new Board-backed coordinator workspace for multi-agent work.
    Create {
        /// Human-readable title for the new coordinator and Board.
        title: String,
        /// Base repository path (defaults to current working directory).
        #[arg(long, value_name = "PATH")]
        repo: Option<PathBuf>,
        /// Optional owning Project slug.
        #[arg(long, value_name = "SLUG")]
        project: Option<String>,
        /// Optional explicit swarm/board scope ID slug.
        #[arg(long, value_name = "ID")]
        id: Option<String>,
        /// Optional coordinator model identifier (inherits Project default_model if omitted).
        #[arg(long, value_name = "MODEL")]
        model: Option<String>,
        #[command(flatten)]
        tools: ServerToolFlags,
        /// Enable persistent mode on the coordinator session.
        #[arg(long)]
        persistent: bool,
        /// Optional stall monitor timeout in milliseconds.
        #[arg(long, value_name = "MS")]
        stall_timeout_ms: Option<u64>,
        /// Automatic `direnv` environment loading mode (`auto`, `on`, or `off`).
        #[arg(long = "direnv", value_name = "auto|on|off", value_parser = parse_direnv_mode_arg)]
        direnv: Option<DirenvMode>,
        /// Initial task prompt posted immediately to `@coordinator` as board #1.
        #[arg(long, value_name = "TEXT", conflicts_with = "prompt_file")]
        prompt: Option<String>,
        /// Read the initial task prompt from a file path (or `-` for stdin) and post to `@coordinator`.
        #[arg(long = "prompt-file", value_name = "PATH|-", conflicts_with = "prompt")]
        prompt_file: Option<String>,
    },
    /// Show roster, placement, or node-local activity status for a swarm or Chief of Staff.
    Status {
        /// Target swarm or board scope ID (defaults to `$EPSILON_SWARM` when set).
        #[arg(long, value_name = "ID", conflicts_with = "project")]
        swarm: Option<String>,
        /// Optional project slug to inspect a Project Chief of Staff.
        #[arg(long, value_name = "SLUG", conflicts_with = "swarm")]
        project: Option<String>,
        /// Include separately sampled session state, background tasks, and cached health on this node.
        #[arg(long)]
        activity: bool,
    },
    /// Render the unified hierarchical agent tree.
    Tree(TreeArgs),
    /// Spawn a new agent under a parent node, swarm, or standalone workspace.
    Spawn(Box<AgentSpawnArgs>),
    /// Send a message to any agent in the tree.
    Send(SendArgs),
    /// Summarize status, attention items, and memory across the agent tree or a subtree.
    Digest(DigestArgs),
    /// Wait reactively via `events.subscribe` (zero busy-polling) for agents to settle.
    Wait(WaitArgs),
    /// Terminate an agent node (refuses dirty worktrees unless `--force` is passed).
    #[command(alias = "rm", alias = "remove", alias = "retire")]
    Kill {
        /// Target agent path, worker name, or ID.
        #[arg(value_name = "TARGET")]
        target: String,
        /// Optional swarm ID when targeting a named worker directly.
        #[arg(long, value_name = "ID")]
        swarm: Option<String>,
        /// Also terminate all descendant agents recursively.
        #[arg(long, short = 'r')]
        recursive: bool,
        /// Bypass dirty-worktree safety checks and force termination.
        #[arg(long)]
        force: bool,
        /// Salvage uncommitted worktree changes before removing.
        #[arg(long)]
        salvage: bool,
        /// Requester agent name (defaults to `$EPSILON_AGENT`, else `coordinator`).
        #[arg(long, value_name = "NAME")]
        requester: Option<String>,
        /// Optional termination reason recorded in audit logs.
        #[arg(long, value_name = "TEXT")]
        reason: Option<String>,
    },
    /// Archive or unarchive an agent node without deleting its history.
    Archive {
        /// Target agent path or ID.
        #[arg(value_name = "TARGET")]
        target: String,
        /// Restore a previously archived agent node.
        #[arg(long)]
        unarchive: bool,
        /// Archive even while a member is currently working or has active background tasks.
        #[arg(long)]
        force: bool,
    },
    /// Migrate an agent node's pinned host to another mesh node.
    Migrate {
        /// Target agent path or ID.
        #[arg(value_name = "TARGET")]
        target: String,
        /// Destination mesh node label or `PeerId`.
        #[arg(long, alias = "on", value_name = "NODE")]
        pin: String,
        /// Enforce a monotonic lease epoch fence during migration.
        #[arg(long, value_name = "N")]
        expected_epoch: Option<u64>,
    },
    /// Switch an agent's active model or server-side tool settings.
    Model {
        /// Target agent path, member name, or ID.
        #[arg(value_name = "TARGET")]
        target: String,
        /// Optional new model identifier (preserves current model if omitted when toggling tools).
        #[arg(value_name = "MODEL")]
        model: Option<String>,
        #[command(flatten)]
        tools: ServerToolToggleFlags,
        /// Enable persistent mode on this agent.
        #[arg(long, conflicts_with = "no_persistent")]
        persistent: bool,
        /// Disable persistent mode on this agent.
        #[arg(long)]
        no_persistent: bool,
        /// Optional swarm ID when targeting a named worker directly.
        #[arg(long, value_name = "ID")]
        swarm: Option<String>,
        /// Requester agent name (defaults to `$EPSILON_AGENT`, else `coordinator`).
        #[arg(long, value_name = "NAME")]
        requester: Option<String>,
    },
    /// Inspect the intra-session conversation branch tree for an agent.
    Branches {
        /// Target agent path or session ID (defaults to `$EPSILON_SESSION`).
        #[arg(value_name = "TARGET")]
        target: Option<String>,
    },
    /// Switch an agent's active conversation branch to a specific entry ID.
    SwitchBranch {
        /// Target agent path or ID.
        #[arg(value_name = "TARGET")]
        target: String,
        /// Target session entry ID to switch to.
        #[arg(value_name = "ENTRY_ID")]
        entry_id: String,
        /// Optional branch-switch summary note.
        #[arg(long, value_name = "TEXT")]
        summary: Option<String>,
    },
    /// Append a lossless compaction node to an agent's session.
    Compact {
        /// Target agent path or session ID (defaults to `--session` or `$EPSILON_SESSION`).
        #[arg(value_name = "TARGET")]
        target: Option<String>,
        /// Explicit target session ID (defaults to `$EPSILON_SESSION`).
        #[arg(long, value_name = "ID")]
        session: Option<String>,
        /// Number of most recent active-branch entries to keep verbatim after compaction.
        #[arg(long, value_name = "N")]
        keep_recent: Option<usize>,
        /// Explicit compaction summary text (synthesized deterministically if omitted).
        #[arg(long, value_name = "TEXT")]
        summary: Option<String>,
        /// Optional focus hint to highlight in the compaction summary.
        #[arg(long, value_name = "TEXT")]
        focus: Option<String>,
    },
}

/// Arguments for `epsilon spawn` and `epsilon agent spawn`.
#[derive(Debug, Args, Clone)]
pub struct AgentSpawnArgs {
    /// Name slug for the spawned agent.
    #[arg(long, value_name = "NAME")]
    pub name: Option<String>,
    /// Legacy kind (`solo`, `swarm_member`, or `user_agent`). Defaults to `swarm_member` with
    /// `--swarm`, otherwise `solo`. Only a local operator can initialize a User Agent.
    #[arg(long, value_name = "KIND")]
    pub kind: Option<String>,
    /// Parent agent path or ID under which to spawn this child (for example `/`, `/<project>`, or `.`).
    #[arg(long, value_name = "TARGET")]
    pub parent: Option<String>,
    /// Optional legacy swarm ID (implies `swarm_member` unless `--kind` is set).
    #[arg(long, value_name = "ID")]
    pub swarm: Option<String>,
    /// Owning Project slug.
    #[arg(long, value_name = "SLUG")]
    pub project: Option<String>,
    /// Boot the agent with a Skill (repeatable). Use `builtin:<name>` or `global:<name>`.
    /// Outside Mesh scope, `repo:<name>` also works if explicitly allowlisted.
    /// For a User Agent, omit this or specify `builtin:chief-of-staff` once.
    ///
    /// By default, a Skill starts a Swarm member's first turn even without `--brief` or
    /// `--brief-file`. Use `--no-start` to stage the member.
    #[arg(long = "skill", value_name = "NS:NAME")]
    pub skills: Vec<String>,
    /// Workspace isolation mode (defaults to `isolated` under an isolated `--parent`, otherwise `inherit`).
    /// A User Agent uses its own home even with `inherit`.
    #[arg(long, value_enum)]
    pub workspace: Option<CliWorkspaceMode>,
    /// Placement affinity node label or `PeerId` (aliases: `--on`, `--placement`). Required for `--kind user_agent`.
    /// This does not select a remote daemon.
    #[arg(long, aliases = ["on", "placement"], value_name = "NODE", conflicts_with = "node_selector")]
    pub pin: Option<String>,
    /// Override model identifier for the spawned agent.
    #[arg(long, value_name = "MODEL")]
    pub model: Option<String>,
    /// Inline assignment brief for the spawned agent.
    #[arg(long, value_name = "TEXT", conflicts_with = "brief_file")]
    pub brief: Option<String>,
    /// Read the assignment brief from a file path, or `-` for stdin.
    #[arg(long, value_name = "PATH|-")]
    pub brief_file: Option<String>,
    /// Explicit existing workspace directory (allowed only with `--workspace inherit`).
    #[arg(long, value_name = "PATH")]
    pub workspace_dir: Option<PathBuf>,
    /// Fork session tree (and workspace if `--workspace fork`) from an existing member.
    #[arg(long, value_name = "MEMBER")]
    pub fork: Option<String>,
    #[command(flatten)]
    pub tools: ServerToolFlags,
    /// Enable persistent mode on the spawned agent.
    #[arg(long, conflicts_with = "no_persistent")]
    pub persistent: bool,
    /// Disable persistent mode on the spawned agent, even when inherited.
    #[arg(long)]
    pub no_persistent: bool,
    /// Stage a Swarm member without starting a turn, even with a Skill or brief.
    /// Solo and User Agent spawns already start idle.
    #[arg(long)]
    pub no_start: bool,
    /// Enable durable `MEMORY.md` storage for a tree-spawned child (`--parent`).
    #[arg(long)]
    pub memory: bool,
    /// Privacy boundary for a tree-spawned child (`standard`, `owner_private`, or `sealed`).
    #[arg(long, value_enum, value_name = "BOUNDARY")]
    pub privacy: Option<CliPrivacyBoundary>,
    /// Auto-retire cleanly after finishing a turn (preserves dirty worktrees).
    #[arg(long, conflicts_with = "persistent")]
    pub ephemeral: bool,
    /// Attach a dedicated new Board scope instead of sharing the parent's Board (`--parent`).
    #[arg(long)]
    pub new_board: bool,
    /// Spawn `<name>-1` .. `<name>-<n>` sharded workers in a swarm.
    #[arg(long, value_name = "N")]
    pub shard: Option<u32>,
    /// Requester agent name for swarm worker spawns (defaults to `$EPSILON_AGENT`, else `coordinator`).
    #[arg(long, value_name = "NAME")]
    pub requester: Option<String>,
    /// Dispatch worker to a remote Personal Mesh peer matching a tag/capability/tier selector.
    #[arg(long, value_name = "TAG", conflicts_with = "pin")]
    pub node_selector: Option<String>,
    /// Provision and attach a sandbox from `~/.config/epsilon/compute.json`.
    #[arg(long, value_name = "PROVIDER", conflicts_with_all = ["pin", "node_selector"])]
    pub provider: Option<String>,
    /// Optional provider-defined profile/flavor name (used with `--provider`).
    #[arg(long, value_name = "PROFILE", requires = "provider")]
    pub profile: Option<String>,
    /// Sandbox execution attachment mode (`auto`, `remote-exec`, or `mesh-peer`).
    #[arg(long, value_enum, requires = "provider")]
    pub attachment: Option<CliAttachmentMode>,
    /// Explicitly approve external compute spend for this spawn.
    #[arg(long, requires = "provider")]
    pub approve_budget: bool,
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

fn swarm_add_only_flag(args: &AgentSpawnArgs) -> Option<&'static str> {
    [
        ("--workspace-dir", args.workspace_dir.is_some()),
        ("--fork", args.fork.is_some()),
        ("--tool / --no-tool", args.tools.has_any()),
        ("--no-persistent", args.no_persistent),
        ("--shard", args.shard.is_some()),
        ("--requester", args.requester.is_some()),
        ("--node-selector", args.node_selector.is_some()),
        ("--provider", args.provider.is_some()),
        ("--profile", args.profile.is_some()),
        ("--attachment", args.attachment.is_some()),
        ("--approve-budget", args.approve_budget),
    ]
    .into_iter()
    .find_map(|(flag, present)| present.then_some(flag))
}

fn reject_swarm_add_only_flags(args: &AgentSpawnArgs, context: &str) -> CliResult<()> {
    if let Some(flag) = swarm_add_only_flag(args) {
        return Err(CliError::Usage(format!(
            "`{flag}` cannot be combined with {context}"
        )));
    }
    Ok(())
}

fn reject_agent_spawn_only_flags_on_swarm_add(args: &AgentSpawnArgs) -> CliResult<()> {
    for (flag, present) in [
        ("--privacy", args.privacy.is_some()),
        ("--memory", args.memory),
        ("--new-board", args.new_board),
        ("--project", args.project.is_some()),
        ("--skill", !args.skills.is_empty()),
    ] {
        if present {
            return Err(CliError::Usage(format!(
                "`{flag}` is not supported on `swarm.add` worker spawns (use `--parent <TARGET>` or omit swarm-only flags)"
            )));
        }
    }
    Ok(())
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
        ("--memory", args.memory),
        ("--privacy", args.privacy.is_some()),
        ("--ephemeral", args.ephemeral),
        ("--new-board", args.new_board),
    ] {
        if present {
            return Err(CliError::Usage(format!(
                "`--kind user_agent` cannot be combined with `{flag}`"
            )));
        }
    }
    reject_swarm_add_only_flags(args, "`--kind user_agent`")?;
    if args.workspace.unwrap_or(CliWorkspaceMode::Inherit) != CliWorkspaceMode::Inherit {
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

/// Validate and build the canonical `agent.spawn` RPC payload deterministically.
pub fn build_agent_spawn_params(args: &AgentSpawnArgs) -> CliResult<Value> {
    if let Some(ref raw_parent) = args.parent {
        if raw_parent.trim().is_empty() {
            return Err(CliError::Usage("`--parent` must not be empty".to_owned()));
        }
        if args.swarm.is_some() {
            return Err(CliError::Usage(
                "`--parent` cannot be combined with `--swarm`".to_owned(),
            ));
        }
        if let Some(ref raw_kind) = args.kind {
            let parsed_kind = resolve_agent_spawn_kind(args)?;
            if parsed_kind == AgentKind::UserAgent {
                return Err(CliError::Usage(
                    "`--kind user_agent` cannot be combined with `--parent`".to_owned(),
                ));
            }
            let _ = raw_kind;
        }
        reject_swarm_add_only_flags(args, "`--parent`")?;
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
        if args.ephemeral && args.persistent {
            return Err(CliError::Usage(
                "`--ephemeral` and `--persistent` cannot be combined".to_owned(),
            ));
        }
        let brief_text =
            read_optional_text_or_file(args.brief.clone(), args.brief_file.as_deref())?;

        let mut params = Map::new();
        params.insert(
            "parent".to_owned(),
            Value::String(raw_parent.trim().to_owned()),
        );
        if let Some(ws) = args.workspace {
            let ws_mode: WorkspaceMode = ws.into();
            params.insert("workspace_mode".to_owned(), json!(ws_mode));
        }
        if let Some(ref name) = args.name {
            params.insert("name".to_owned(), Value::String(name.trim().to_owned()));
        }
        if let Some(ref project) = args.project {
            params.insert("project".to_owned(), Value::String(project.clone()));
        }
        if let Some(privacy) = args.privacy {
            let pb: PrivacyBoundary = privacy.into();
            params.insert("privacy".to_owned(), json!(pb));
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
        if args.memory {
            params.insert("has_memory".to_owned(), json!(true));
        }
        if args.new_board {
            params.insert("new_board".to_owned(), json!(true));
        }
        if args.ephemeral {
            params.insert("ephemeral".to_owned(), json!(true));
        }
        if args.persistent {
            params.insert("persistent".to_owned(), json!(true));
        }
        let kind = resolve_agent_spawn_kind(args)?;
        params.insert("kind".to_owned(), json!(kind));
        return Ok(Value::Object(params));
    }

    for (flag, present) in [
        ("--memory", args.memory),
        ("--privacy", args.privacy.is_some()),
        ("--new-board", args.new_board),
    ] {
        if present {
            return Err(CliError::Usage(format!(
                "`{flag}` requires `--parent <TARGET>`"
            )));
        }
    }

    let kind = resolve_agent_spawn_kind(args)?;
    // Reject unsupported options before reading any assignment from a file or stdin.
    match kind {
        AgentKind::Solo => {
            if args.ephemeral {
                return Err(CliError::Usage(
                    "`--ephemeral` requires `--parent <TARGET>` or `--swarm <ID>`".to_owned(),
                ));
            }
            reject_swarm_add_only_flags(args, "`agent.spawn`")?;
        }
        AgentKind::UserAgent => validate_user_agent_spawn(args)?,
        AgentKind::SwarmMember => {
            reject_swarm_add_only_flags(args, "`agent.spawn`")?;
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
    let ws_mode: WorkspaceMode = args.workspace.unwrap_or(CliWorkspaceMode::Inherit).into();

    let mut params = Map::new();
    params.insert("kind".to_owned(), json!(kind));
    params.insert("workspace_mode".to_owned(), json!(ws_mode));
    if kind != AgentKind::UserAgent {
        params.insert("start".to_owned(), json!(!args.no_start));
    }

    if let Some(ref name) = args.name {
        params.insert("name".to_owned(), Value::String(name.trim().to_owned()));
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
    if args.ephemeral && kind == AgentKind::SwarmMember {
        params.insert("ephemeral".to_owned(), json!(true));
    }
    if kind == AgentKind::SwarmMember {
        let requester = non_empty_env_string(ENV_EPSILON_AGENT)
            .unwrap_or_else(|| epsilon_core::COORDINATOR_NAME.to_owned());
        params.insert("requester".to_owned(), Value::String(requester));
    }
    Ok(Value::Object(params))
}

/// Prepare the wire-level `agent.spawn` RPC payload.
pub fn prepare_agent_spawn_rpc_params(args: &AgentSpawnArgs, is_remote: bool) -> CliResult<Value> {
    if args.parent.is_some() {
        return build_agent_spawn_params(args);
    }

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
        }
        AgentKind::SwarmMember | AgentKind::UserAgent => return build_agent_spawn_params(args),
    }

    let mut params = build_agent_spawn_params(args)?;
    if let Some(obj) = params.as_object_mut() {
        obj.remove("start");
        if !is_remote
            && matches!(
                args.workspace.unwrap_or(CliWorkspaceMode::Inherit),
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

/// Validate and build the canonical `agent.send` RPC payload deterministically.
pub fn build_agent_send_params(args: &SendArgs) -> CliResult<Value> {
    let target = args.target.trim();
    if target.is_empty() {
        return Err(CliError::Usage("target must not be empty".to_owned()));
    }
    if args.wait && args.no_wait {
        return Err(CliError::Usage(
            "`--wait` and `--no-wait` cannot be combined".to_owned(),
        ));
    }
    if args.steer && args.follow_up {
        return Err(CliError::Usage(
            "`--steer` and `--follow-up` cannot be combined".to_owned(),
        ));
    }
    if !(MIN_SEND_TIMEOUT_MS..=MAX_SEND_TIMEOUT_MS).contains(&args.timeout_ms) {
        return Err(CliError::Usage(format!(
            "`--timeout-ms` ({}) must be in {MIN_SEND_TIMEOUT_MS}..={MAX_SEND_TIMEOUT_MS}",
            args.timeout_ms
        )));
    }
    if args.file.is_some() && !args.message.is_empty() {
        return Err(CliError::Usage(
            "cannot combine positional MESSAGE with `--file`".to_owned(),
        ));
    }
    if let Some(ref delegated_by) = args.delegated_by
        && delegated_by.trim().is_empty()
    {
        return Err(CliError::Usage(
            "`--delegated-by` must not be empty".to_owned(),
        ));
    }

    let inline = if args.message.is_empty() {
        None
    } else {
        Some(args.message.join(" "))
    };
    let prompt = match read_optional_text_or_file(inline, args.file.as_deref())? {
        Some(text) if !text.trim().is_empty() => text,
        _ => {
            return Err(CliError::Usage(
                "`epsilon send` requires a non-empty message or `--file <PATH|->`".to_owned(),
            ));
        }
    };

    let mode = if args.steer {
        "steer"
    } else if args.follow_up {
        "follow_up"
    } else {
        "normal"
    };
    let wait = !args.no_wait;

    let mut params = Map::new();
    params.insert("target".to_owned(), Value::String(target.to_owned()));
    params.insert("prompt".to_owned(), Value::String(prompt));
    params.insert("wait".to_owned(), json!(wait));
    params.insert("timeout_ms".to_owned(), json!(args.timeout_ms));
    params.insert("mode".to_owned(), Value::String(mode.to_owned()));
    if args.urgent {
        params.insert("urgent".to_owned(), json!(true));
    }
    if let Some(epoch) = args.expected_epoch {
        params.insert("expected_epoch".to_owned(), json!(epoch));
    }
    if args.board {
        params.insert("board".to_owned(), json!(true));
    }
    if let Some(ref delegated_by) = args.delegated_by {
        params.insert(
            "delegated_by".to_owned(),
            Value::String(delegated_by.trim().to_owned()),
        );
    }
    Ok(Value::Object(params))
}

/// Format human-readable output for an `agent.send` RPC response.
pub fn format_agent_send_output(val: &Value) -> String {
    let route = val.get("route").and_then(Value::as_str).unwrap_or("");
    let status = val.get("status").and_then(Value::as_str).unwrap_or("");
    let path = val
        .get("path")
        .and_then(Value::as_str)
        .or_else(|| val.get("agent_id").and_then(Value::as_str))
        .unwrap_or("-");

    if route == "board" {
        let board_scope_id = val
            .get("board_scope_id")
            .and_then(Value::as_str)
            .unwrap_or("-");
        let handle = val.get("handle").and_then(Value::as_str).unwrap_or("-");
        return format!("sent {path} via board {board_scope_id} (@{handle})\n");
    }
    if status == "queued" {
        let session_id = val.get("session_id").and_then(Value::as_str).unwrap_or("-");
        return format!("queued {path} (session={session_id})\n");
    }
    if matches!(route, "direct" | "direct_downward")
        && let Some(reply) = val.get("reply").and_then(Value::as_str)
    {
        if reply.ends_with('\n') {
            return reply.to_owned();
        }
        return format!("{reply}\n");
    }
    format!("sent {path}\n")
}

/// Execute `epsilon send <TARGET> [MESSAGE...]` / `epsilon agent send`.
pub async fn run_send_command(client: &RpcClient, args: SendArgs, json_out: bool) -> CliResult<()> {
    let params = build_agent_send_params(&args)?;
    let val = client.call("agent.send", params).await?;
    if json_out {
        print_json(&val)?;
    } else {
        print!("{}", format_agent_send_output(&val));
    }
    Ok(())
}

/// Validate and build the canonical `agent.digest` RPC payload.
pub fn build_agent_digest_params(args: &DigestArgs) -> CliResult<Value> {
    let mut params = Map::new();
    if let Some(ref target) = args.target {
        let trimmed = target.trim();
        if trimmed.is_empty() {
            return Err(CliError::Usage("target must not be empty".to_owned()));
        }
        params.insert("target".to_owned(), Value::String(trimmed.to_owned()));
    }
    if let Some(ref project) = args.project {
        let slug = ProjectSlug::parse(project).map_err(CliError::Usage)?;
        params.insert(
            "project".to_owned(),
            Value::String(slug.as_str().to_owned()),
        );
    }
    params.insert("include_memory".to_owned(), json!(!args.no_memory));
    Ok(Value::Object(params))
}

/// Format human-readable output for an `agent.digest` RPC response.
pub fn format_agent_digest(val: &Value) -> String {
    let target = val.get("target").and_then(Value::as_str).unwrap_or("/");
    let total = val.get("total_nodes").and_then(Value::as_u64).unwrap_or(0);
    let working = val.get("working").and_then(Value::as_u64).unwrap_or(0);
    let waiting = val.get("waiting").and_then(Value::as_u64).unwrap_or(0);
    let blocked = val
        .get("blocked_or_faulted")
        .and_then(Value::as_u64)
        .unwrap_or(0);
    let approvals = val
        .get("open_approvals")
        .and_then(Value::as_u64)
        .unwrap_or(0);
    let questions = val
        .get("open_questions")
        .and_then(Value::as_u64)
        .unwrap_or(0);
    let alerts = val.get("open_alerts").and_then(Value::as_u64).unwrap_or(0);

    let mut out = String::new();
    if let Some(project) = val.get("project").and_then(Value::as_str) {
        out.push_str(&format!("digest {target} (project={project})\n"));
    } else {
        out.push_str(&format!("digest {target}\n"));
    }
    out.push_str(&format!(
        "nodes: {total} total ({working} working, {waiting} waiting, {blocked} blocked/faulted)\n"
    ));
    out.push_str(&format!(
        "attention: {approvals} approvals, {questions} questions, {alerts} alerts\n"
    ));
    if let Some(nodes) = val.get("nodes").and_then(Value::as_array) {
        for item in nodes {
            let path = item.get("path").and_then(Value::as_str).unwrap_or("-");
            let disp = item
                .get("disposition")
                .and_then(|d| {
                    d.get("disposition")
                        .and_then(Value::as_str)
                        .or_else(|| d.as_str())
                        .or_else(|| {
                            d.as_object()
                                .and_then(|m| m.keys().next().map(String::as_str))
                        })
                })
                .unwrap_or("idle");
            out.push_str(&format!("  {path} [{disp}]"));
            if let Some(model) = item
                .get("model")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                out.push_str(&format!(" model={model}"));
            }
            if let Some(project) = item
                .get("project")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                out.push_str(&format!(" project={project}"));
            }
            if let Some(handle) = item
                .get("board_handle")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                out.push_str(&format!(" board=@{handle}"));
            }
            out.push('\n');
            if let Some(mem) = item
                .get("memory_summary")
                .or_else(|| item.get("memory"))
                .and_then(Value::as_str)
                && !mem.trim().is_empty()
            {
                let first_line = mem.lines().next().unwrap_or("").trim();
                if !first_line.is_empty() {
                    out.push_str(&format!("    memory: {first_line}\n"));
                }
            }
        }
    }
    out
}

/// Execute `epsilon digest [TARGET]` / `epsilon agent digest`.
pub async fn run_digest_command(
    client: &RpcClient,
    args: DigestArgs,
    json_out: bool,
) -> CliResult<()> {
    let params = build_agent_digest_params(&args)?;
    let val = client.call("agent.digest", params).await?;
    if json_out {
        print_json(&val)?;
    } else {
        print!("{}", format_agent_digest(&val));
    }
    Ok(())
}

#[derive(Debug, Clone, Deserialize)]
struct AgentNodeView {
    path: String,
    node: AgentNode,
}

fn filter_agent_node_views(
    views: Vec<AgentNodeView>,
    target: Option<&str>,
    project: Option<&ProjectSlug>,
) -> CliResult<Vec<AgentNodeView>> {
    let mut filtered = views;
    if let Some(slug) = project {
        let matching_ids: BTreeSet<AgentId> = filtered
            .iter()
            .filter(|v| v.node.project.as_ref() == Some(slug))
            .map(|v| v.node.id.clone())
            .collect();
        filtered.retain(|v| {
            matching_ids.contains(&v.node.id)
                || v.node
                    .parent_id
                    .as_ref()
                    .is_some_and(|pid| matching_ids.contains(pid))
        });
    }
    if let Some(raw_target) = target {
        let needle = raw_target.trim();
        let stripped_id = needle.strip_prefix("id:");
        let root_view = filtered.iter().find(|v| {
            v.path == needle
                || (matches!(needle, "/" | "root" | "cos") && v.path == "/")
                || v.node.id.as_str() == needle
                || stripped_id.is_some_and(|id| v.node.id.as_str() == id)
                || v.node.session_id.as_str() == needle
                || v.node.slug == needle
        });
        let Some(root_view) = root_view else {
            return Err(CliError::Usage(format!(
                "agent not found in tree: '{needle}'"
            )));
        };
        let root_id = root_view.node.id.clone();
        let mut children_by_parent: BTreeMap<AgentId, Vec<AgentId>> = BTreeMap::new();
        for v in &filtered {
            if let Some(ref pid) = v.node.parent_id {
                children_by_parent
                    .entry(pid.clone())
                    .or_default()
                    .push(v.node.id.clone());
            }
        }
        let mut keep: BTreeSet<AgentId> = BTreeSet::new();
        let mut stack = vec![root_id];
        while let Some(curr) = stack.pop() {
            if keep.insert(curr.clone())
                && let Some(kids) = children_by_parent.get(&curr)
            {
                stack.extend(kids.iter().cloned());
            }
        }
        filtered.retain(|v| keep.contains(&v.node.id));
    }
    Ok(filtered)
}

/// Execute `epsilon tree [TARGET]` / `epsilon agent tree`.
pub async fn run_tree_command(client: &RpcClient, args: TreeArgs, json_out: bool) -> CliResult<()> {
    let mut params = Map::new();
    if let Some(ref swarm_id) = args.swarm {
        let trimmed = swarm_id.trim();
        if trimmed.is_empty() {
            return Err(CliError::Usage("`--swarm` must not be empty".to_owned()));
        }
        params.insert("swarm_id".to_owned(), Value::String(trimmed.to_owned()));
    }
    let project_filter = match args.project {
        Some(ref raw) => Some(ProjectSlug::parse(raw).map_err(CliError::Usage)?),
        None => None,
    };
    if let Some(ref target) = args.target
        && target.trim().is_empty()
    {
        return Err(CliError::Usage("target must not be empty".to_owned()));
    }

    let val = client.call("agent.tree", Value::Object(params)).await?;
    let has_client_filter = args.target.is_some() || project_filter.is_some();

    if let Some(raw_nodes) = val.get("nodes").and_then(Value::as_array)
        && let Ok(views) =
            serde_json::from_value::<Vec<AgentNodeView>>(Value::Array(raw_nodes.clone()))
        && (!views.is_empty() || has_client_filter)
    {
        let filtered =
            filter_agent_node_views(views, args.target.as_deref(), project_filter.as_ref())?;
        if json_out {
            if !has_client_filter {
                print_json(&val)?;
            } else {
                let total = filtered.len();
                let nodes_json: Vec<Value> = filtered
                    .into_iter()
                    .map(|v| json!({ "path": v.path, "node": v.node }))
                    .collect();
                print_json(&json!({
                    "total": total,
                    "nodes": nodes_json,
                }))?;
            }
        } else if filtered.is_empty() {
            println!("no agents");
        } else {
            let pairs: Vec<(String, AgentNode)> =
                filtered.into_iter().map(|v| (v.path, v.node)).collect();
            print!("{}", format_agent_nodes_tree(&pairs));
        }
        return Ok(());
    }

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
    Ok(())
}

#[derive(Debug, PartialEq)]
enum SpawnDispatch {
    SwarmAdd(Value),
    AgentSpawn(Value),
}

fn is_swarm_add_spawn_with_env(args: &AgentSpawnArgs, env_swarm: Option<&str>) -> bool {
    if args.parent.is_some() || args.kind.is_some() {
        return false;
    }
    if swarm_add_only_flag(args).is_some() {
        return true;
    }
    // `--swarm` + `--skill` (including with `--ephemeral`) routes to `agent.spawn`
    // (`SwarmMember`) so skills are never dropped; never infer `swarm.add` from
    // `$EPSILON_SWARM` when `--project` is explicitly passed without `--swarm`.
    if !args.skills.is_empty() {
        return false;
    }
    let has_swarm = args.swarm.is_some() || (args.project.is_none() && env_swarm.is_some());
    if args.ephemeral {
        return has_swarm;
    }
    args.name.is_some() && has_swarm
}

fn prepare_spawn_command_dispatch(
    spawn_args: AgentSpawnArgs,
    is_remote: bool,
    env_swarm: Option<String>,
    has_env_var: impl Fn(&str) -> bool,
) -> CliResult<SpawnDispatch> {
    if is_swarm_add_spawn_with_env(&spawn_args, env_swarm.as_deref()) {
        reject_agent_spawn_only_flags_on_swarm_add(&spawn_args)?;
        let swarm_id = resolve_swarm_id(spawn_args.swarm.or(env_swarm))?;
        let name = spawn_args
            .name
            .filter(|n| !n.trim().is_empty())
            .ok_or_else(|| {
                CliError::Usage("`--name <NAME>` is required for swarm worker spawn".to_owned())
            })?;
        let requester_name = resolve_requester(spawn_args.requester, &swarm_id);
        let brief_text =
            read_optional_text_or_file(spawn_args.brief, spawn_args.brief_file.as_deref())?;
        let workspace = spawn_args.workspace.unwrap_or(CliWorkspaceMode::Inherit);
        let ws_mode: WorkspaceMode = workspace.into();
        let resolved_workspace_dir = match spawn_args.workspace_dir {
            None => None,
            Some(dir) => {
                if workspace != CliWorkspaceMode::Inherit {
                    return Err(CliError::Usage(
                        "`--workspace-dir` is only allowed with `--workspace inherit`".to_owned(),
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
            "start": !spawn_args.no_start,
        });
        if let Some(obj) = params.as_object_mut() {
            if let Some(dir) = resolved_workspace_dir {
                obj.insert("workspace_dir".to_owned(), Value::String(dir));
            }
            if let Some(src) = spawn_args.fork {
                obj.insert("fork_from_member".to_owned(), Value::String(src));
            }
            if let Some(m) = spawn_args.model {
                obj.insert("model".to_owned(), Value::String(m));
            }
            spawn_args.tools.apply_to_params(obj);
            if let Some(enabled) = bool_toggle_pair(spawn_args.persistent, spawn_args.no_persistent)
            {
                obj.insert("persistent_mode".to_owned(), json!(enabled));
            }
            if spawn_args.ephemeral {
                obj.insert("ephemeral".to_owned(), json!(true));
            }
            if let Some(n) = spawn_args.shard {
                obj.insert("shards".to_owned(), json!(n));
            }
            if let Some(b) = brief_text {
                obj.insert("brief".to_owned(), Value::String(b));
            }
            if let Some(n) = spawn_args.pin {
                obj.insert("node".to_owned(), Value::String(n));
            }
            if let Some(sel) = spawn_args.node_selector {
                obj.insert("node_selector".to_owned(), Value::String(sel));
            }
            if let Some(prov) = spawn_args.provider {
                obj.insert("provider".to_owned(), Value::String(prov));
            }
            if let Some(prof) = spawn_args.profile {
                obj.insert("profile".to_owned(), Value::String(prof));
            }
            if let Some(att) =
                crate::commands::compute::cli_attachment_to_wire(spawn_args.attachment)?
            {
                obj.insert("attachment".to_owned(), json!(att));
            }
            if spawn_args.approve_budget {
                obj.insert("approve_budget".to_owned(), json!(true));
            }
        }
        return Ok(SpawnDispatch::SwarmAdd(params));
    }

    let params = prepare_agent_spawn_dispatch(&spawn_args, is_remote, has_env_var)?;
    Ok(SpawnDispatch::AgentSpawn(params))
}

/// Execute `epsilon spawn ...` / `epsilon agent spawn ...`.
pub async fn run_spawn_command(
    client: &RpcClient,
    is_remote: bool,
    spawn_args: AgentSpawnArgs,
    json_out: bool,
) -> CliResult<()> {
    let dispatch = prepare_spawn_command_dispatch(
        spawn_args,
        is_remote,
        non_empty_env_string(ENV_EPSILON_SWARM),
        |name| std::env::var_os(name).is_some(),
    )?;
    let params = match dispatch {
        SpawnDispatch::SwarmAdd(params) => {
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
            return Ok(());
        }
        SpawnDispatch::AgentSpawn(params) => params,
    };

    let val = client.call("agent.spawn", params).await?;
    if json_out {
        print_json(&val)?;
    } else if let Some(agent) = val
        .get("agent")
        .cloned()
        .and_then(|v| serde_json::from_value::<AgentRecord>(v).ok())
    {
        if let Some(path) = val.get("path").and_then(Value::as_str) {
            println!("path: {path}");
        }
        if let Some(board_scope) = val.get("board_scope_id").and_then(Value::as_str) {
            println!("board_scope_id: {board_scope}");
        }
        print!("{}", format_agent_detail(&agent));
    } else {
        print_json(&val)?;
    }
    Ok(())
}

async fn resolve_target_session_id(
    client: &RpcClient,
    target: Option<String>,
) -> CliResult<SessionId> {
    let Some(raw) = target else {
        return resolve_session_id(None);
    };
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(CliError::Usage("target must not be empty".to_owned()));
    }
    if trimmed.starts_with('/')
        || trimmed.contains('/')
        || matches!(trimmed, "root" | "cos" | "user-agent" | "." | "..")
        || trimmed.starts_with("id:")
        || trimmed.starts_with('@')
    {
        let val = client
            .call("agent.get", json!({ "target": trimmed }))
            .await?;
        if let Some(sid) = val
            .pointer("/agent/session_id")
            .or_else(|| val.pointer("/node/session_id"))
            .and_then(Value::as_str)
            .filter(|s| !s.trim().is_empty())
        {
            return Ok(SessionId::from(sid));
        }
    }
    Ok(SessionId::from(trimmed))
}

/// Execute `epsilon agent ...` against the connected daemon RPC client.
pub async fn run_agent_command(
    client: &RpcClient,
    is_remote: bool,
    args: AgentArgs,
    json_out: bool,
) -> CliResult<()> {
    match args.command {
        AgentCommands::List {
            kind,
            swarm,
            project,
            include_system,
            include_disabled,
            include_archived,
        } => {
            if include_disabled {
                let val = call_cos(
                    client,
                    DaemonRpcMethod::CosList,
                    json!({ "include_disabled": true }),
                )
                .await?;
                if json_out {
                    print_json(&val)?;
                } else if let Some(items) = val
                    .get("cos_agents")
                    .or_else(|| val.get("cos_instances"))
                    .and_then(Value::as_array)
                {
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
                return Ok(());
            }
            if include_system {
                let val = client
                    .call("session.list", json!({ "include_system": true }))
                    .await?;
                if json_out {
                    print_json(&val)?;
                } else {
                    let sessions = val
                        .get("sessions")
                        .and_then(Value::as_array)
                        .map(Vec::as_slice)
                        .unwrap_or(&[]);
                    if sessions.is_empty() {
                        println!("no agents");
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
                return Ok(());
            }
            if include_archived {
                let mut params = Map::new();
                if let Some(proj) = project {
                    params.insert("project".to_owned(), Value::String(proj));
                }
                params.insert("include_archived".to_owned(), json!(true));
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
                        println!("no agents");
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
                return Ok(());
            }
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
                .call("agent.get", json!({ "target": agent_id }))
                .await
            {
                Ok(val) => val,
                Err(RpcClientError::Rpc {
                    code: error_codes::NOT_FOUND | epsilon_proto::RpcError::INVALID_PARAMS,
                    ..
                }) => match client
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
                },
                Err(err) => return Err(err.into()),
            };
            if json_out {
                print_json(&val)?;
            } else {
                if let Some(path) = val.get("path").and_then(Value::as_str) {
                    println!("path: {path}");
                }
                let agent_val = val.get("agent").cloned().ok_or_else(|| {
                    CliError::Usage("daemon returned agent.get response without 'agent'".to_owned())
                })?;
                let agent: AgentRecord = serde_json::from_value(agent_val)?;
                print!("{}", format_agent_detail(&agent));
            }
        }
        AgentCommands::Open {
            target,
            tail_limit,
            before_entry_id,
        } => {
            let sid = resolve_target_session_id(client, target).await?;
            let limit = tail_limit.map(|n| n.get()).or((!json_out).then_some(0));
            let val =
                crate::commands::ops::open_snapshot(client, &sid, limit, before_entry_id).await?;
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
        AgentCommands::Tools {
            target,
            session,
            tools,
            persistent,
            no_persistent,
        } => {
            let session_id = match (target, session) {
                (Some(_), Some(_)) => {
                    return Err(CliError::Usage(
                        "cannot combine positional TARGET with `--session`".to_owned(),
                    ));
                }
                (Some(t), None) => resolve_target_session_id(client, Some(t)).await?,
                (None, explicit) => resolve_session_id(explicit)?,
            };
            let resolved_tools = tools.resolve().map_err(CliError::Usage)?;
            let pm = bool_toggle_pair(persistent, no_persistent);
            let has_mutation = resolved_tools.has_any() || pm.is_some();

            if !has_mutation {
                let opened =
                    crate::commands::ops::open_snapshot(client, &session_id, Some(0), None).await?;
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
        AgentCommands::Init {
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
                        "--server <ID> is required when initializing Root Chief of Staff (omit only with --project <slug>)"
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
                        "initialized / session={} server={} epoch={} model={}",
                        rec.session_id, server_id, rec.epoch, rec.model.model
                    );
                } else {
                    print_json(&val)?;
                }
            }
        }
        AgentCommands::Enable {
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
        AgentCommands::Disable { project } => {
            let val = call_cos(
                client,
                DaemonRpcMethod::CosDisable,
                json!({ "project": project }),
            )
            .await?;
            if json_out {
                print_json(&val)?;
            } else {
                println!("disabled /{project}");
            }
        }
        AgentCommands::Create {
            title,
            repo,
            project,
            id,
            model,
            tools,
            persistent,
            stall_timeout_ms,
            direnv,
            prompt,
            prompt_file,
        } => {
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
                    "remote `agent create` requires an explicit remote `--repo <path>` (or `--project <slug>`)"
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
                tools.apply_to_params(obj);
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
                    "created {} ({}) repo={}",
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
                println!("  epsilon agent status --swarm {}", roster.swarm_id);
                println!("  epsilon board tail --swarm {}", roster.swarm_id);
                println!("  epsilon --swarm {}", roster.swarm_id);
            } else {
                print_json(&val)?;
            }
        }
        AgentCommands::Status {
            swarm,
            project,
            activity,
        } => {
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
            } else if swarm.is_some()
                || activity
                || non_empty_env_string(ENV_EPSILON_SWARM).is_some()
            {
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
                    val["activity"] = crate::commands::activity::collect(client, &roster).await?;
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
                                crate::commands::activity::render(
                                    &val["activity"][&member.name],
                                    member.state
                                )
                            );
                        }
                    }
                } else {
                    print_json(&val)?;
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
        AgentCommands::Tree(tree_args) => {
            run_tree_command(client, tree_args, json_out).await?;
        }
        AgentCommands::Spawn(spawn_args) => {
            run_spawn_command(client, is_remote, *spawn_args, json_out).await?;
        }
        AgentCommands::Send(send_args) => {
            run_send_command(client, send_args, json_out).await?;
        }
        AgentCommands::Digest(digest_args) => {
            run_digest_command(client, digest_args, json_out).await?;
        }
        AgentCommands::Wait(wait_args) => {
            crate::commands::wait::run_wait_command(client, wait_args, json_out).await?;
        }
        AgentCommands::Kill {
            target,
            swarm,
            recursive,
            force,
            salvage,
            requester,
            reason,
        } => {
            let trimmed = target.trim();
            if trimmed.is_empty() {
                return Err(CliError::Usage("target must not be empty".to_owned()));
            }
            let use_swarm_kill = swarm.is_some()
                || salvage
                || requester.is_some()
                || (!trimmed.starts_with('/')
                    && !trimmed.contains('/')
                    && !trimmed.starts_with("id:")
                    && non_empty_env_string(ENV_EPSILON_SWARM).is_some());
            if use_swarm_kill {
                let swarm_id = resolve_swarm_id(swarm)?;
                let requester_name = resolve_requester(requester, &swarm_id);
                let mut params = json!({
                    "swarm_id": swarm_id,
                    "requester": requester_name,
                    "member": trimmed,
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
                return Ok(());
            }
            let mut params = Map::new();
            params.insert("target".to_owned(), Value::String(trimmed.to_owned()));
            if recursive {
                params.insert("recursive".to_owned(), json!(true));
            }
            if force {
                params.insert("force".to_owned(), json!(true));
            }
            if let Some(reason) = reason {
                params.insert("reason".to_owned(), Value::String(reason));
            }
            let val = client.call("agent.kill", Value::Object(params)).await?;
            if json_out {
                print_json(&val)?;
            } else {
                let path = val.get("path").and_then(Value::as_str).unwrap_or(trimmed);
                let killed_count = val
                    .get("killed")
                    .and_then(Value::as_array)
                    .map_or(1, Vec::len);
                println!("killed {path} ({killed_count} agent(s))");
            }
        }
        AgentCommands::Archive {
            target,
            unarchive,
            force,
        } => {
            let trimmed = target.trim();
            if trimmed.is_empty() {
                return Err(CliError::Usage("target must not be empty".to_owned()));
            }
            if force {
                let mut params = json!({
                    "swarm_id": trimmed,
                    "force": true,
                });
                if unarchive && let Some(obj) = params.as_object_mut() {
                    obj.insert("unarchive".to_owned(), json!(true));
                }
                let val = client.call("swarm.archive", params).await?;
                if json_out {
                    print_json(&val)?;
                } else {
                    let action = if unarchive { "unarchived" } else { "archived" };
                    println!("{action} {trimmed}");
                }
                return Ok(());
            }
            let val = client
                .call(
                    "agent.archive",
                    json!({ "target": trimmed, "archived": !unarchive }),
                )
                .await?;
            if json_out {
                print_json(&val)?;
            } else {
                let path = val.get("path").and_then(Value::as_str).unwrap_or(trimmed);
                let verb = if unarchive { "unarchived" } else { "archived" };
                println!("{verb} {path}");
            }
        }
        AgentCommands::Migrate {
            target,
            pin,
            expected_epoch,
        } => {
            let trimmed_target = target.trim();
            let trimmed_pin = pin.trim();
            if trimmed_target.is_empty() {
                return Err(CliError::Usage("target must not be empty".to_owned()));
            }
            if trimmed_pin.is_empty() {
                return Err(CliError::Usage("`--pin` must not be empty".to_owned()));
            }
            let mut params = Map::new();
            params.insert(
                "target".to_owned(),
                Value::String(trimmed_target.to_owned()),
            );
            params.insert(
                "target_node".to_owned(),
                Value::String(trimmed_pin.to_owned()),
            );
            if let Some(epoch) = expected_epoch {
                params.insert("expected_epoch".to_owned(), json!(epoch));
            }
            let val = client.call("agent.migrate", Value::Object(params)).await?;
            if json_out {
                print_json(&val)?;
            } else {
                let path = val
                    .get("path")
                    .and_then(Value::as_str)
                    .unwrap_or(trimmed_target);
                let pinned = val
                    .get("pinned_node")
                    .and_then(Value::as_str)
                    .unwrap_or(trimmed_pin);
                let epoch = val.get("lease_epoch").and_then(Value::as_u64).unwrap_or(0);
                println!("migrated {path} -> pin={pinned} epoch={epoch}");
            }
        }
        AgentCommands::Model {
            target,
            model,
            tools,
            persistent,
            no_persistent,
            swarm,
            requester,
        } => {
            let trimmed_target = target.trim();
            if trimmed_target.is_empty() {
                return Err(CliError::Usage("target must not be empty".to_owned()));
            }
            let resolved_tools = tools.resolve().map_err(CliError::Usage)?;
            let pm = bool_toggle_pair(persistent, no_persistent);
            let use_swarm_model = swarm.is_some()
                || requester.is_some()
                || resolved_tools.has_any()
                || pm.is_some()
                || (!trimmed_target.starts_with('/')
                    && !trimmed_target.contains('/')
                    && !trimmed_target.starts_with("id:")
                    && non_empty_env_string(ENV_EPSILON_SWARM).is_some());
            if use_swarm_model {
                let swarm_id = resolve_swarm_id(swarm)?;
                let requester_name = resolve_requester(requester, &swarm_id);
                if model.is_none() && !resolved_tools.has_any() && pm.is_none() {
                    return Err(CliError::Usage(
                        "`epsilon agent model` requires a model identifier or at least one tool/persistent flag"
                            .to_owned(),
                    ));
                }
                let mut params = json!({
                    "swarm_id": swarm_id,
                    "requester": requester_name,
                    "member": trimmed_target,
                });
                if let Some(obj) = params.as_object_mut() {
                    if let Some(m) = model {
                        obj.insert("model".to_owned(), Value::String(m));
                    }
                    resolved_tools.apply_to_params(obj);
                    if let Some(v) = pm {
                        obj.insert("persistent_mode".to_owned(), json!(v));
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
                        "updated {} model -> {} (search={} url_context={} code_exec={})",
                        member.name,
                        member.model.model,
                        member.model.google_search,
                        member.model.url_context,
                        member.model.code_execution,
                    );
                } else {
                    print_json(&val)?;
                }
                return Ok(());
            }
            let raw_model = model.ok_or_else(|| {
                CliError::Usage(
                    "`epsilon agent model` requires a model identifier or at least one tool/persistent flag"
                        .to_owned(),
                )
            })?;
            let trimmed_model = raw_model.trim();
            if trimmed_model.is_empty() {
                return Err(CliError::Usage("model must not be empty".to_owned()));
            }
            let val = client
                .call(
                    "agent.model",
                    json!({ "target": trimmed_target, "model": trimmed_model }),
                )
                .await?;
            if json_out {
                print_json(&val)?;
            } else {
                let path = val
                    .get("path")
                    .and_then(Value::as_str)
                    .unwrap_or(trimmed_target);
                let active_model = val
                    .pointer("/model/model")
                    .and_then(Value::as_str)
                    .unwrap_or(trimmed_model);
                println!("updated {path} model={active_model}");
            }
        }
        AgentCommands::Branches { target } => {
            let resolved_target = match target {
                Some(raw) => {
                    let trimmed = raw.trim().to_owned();
                    if trimmed.is_empty() {
                        return Err(CliError::Usage("target must not be empty".to_owned()));
                    }
                    trimmed
                }
                None => resolve_session_id(None)?.to_string(),
            };
            let val = client
                .call("agent.branches", json!({ "target": resolved_target }))
                .await?;
            if json_out {
                print_json(&val)?;
            } else {
                let path = val
                    .get("path")
                    .and_then(Value::as_str)
                    .unwrap_or(&resolved_target);
                let entries = val
                    .get("entries")
                    .and_then(Value::as_array)
                    .map(Vec::as_slice)
                    .unwrap_or(&[]);
                if entries.is_empty() {
                    println!("{path}: no branch entries");
                } else {
                    println!("{path}: {} branch entry/entries", entries.len());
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
        AgentCommands::SwitchBranch {
            target,
            entry_id,
            summary,
        } => {
            let trimmed_target = target.trim();
            let trimmed_entry = entry_id.trim();
            if trimmed_target.is_empty() {
                return Err(CliError::Usage("target must not be empty".to_owned()));
            }
            if trimmed_entry.is_empty() {
                return Err(CliError::Usage("entry_id must not be empty".to_owned()));
            }
            let mut params = Map::new();
            params.insert(
                "target".to_owned(),
                Value::String(trimmed_target.to_owned()),
            );
            params.insert(
                "target_id".to_owned(),
                Value::String(trimmed_entry.to_owned()),
            );
            if let Some(summary) = summary {
                params.insert("summary".to_owned(), Value::String(summary));
            }
            let val = client
                .call("agent.switch_branch", Value::Object(params))
                .await?;
            if json_out {
                print_json(&val)?;
            } else {
                let path = val
                    .get("path")
                    .and_then(Value::as_str)
                    .unwrap_or(trimmed_target);
                println!("switched {path} branch -> {trimmed_entry}");
            }
        }
        AgentCommands::Compact {
            target,
            session,
            keep_recent,
            summary,
            focus,
        } => {
            let resolved_target = match (target, session) {
                (Some(_), Some(_)) => {
                    return Err(CliError::Usage(
                        "cannot combine positional TARGET with `--session`".to_owned(),
                    ));
                }
                (Some(raw), None) => {
                    let trimmed = raw.trim().to_owned();
                    if trimmed.is_empty() {
                        return Err(CliError::Usage("target must not be empty".to_owned()));
                    }
                    trimmed
                }
                (None, explicit) => resolve_session_id(explicit)?.to_string(),
            };
            let mut params = Map::new();
            params.insert("target".to_owned(), Value::String(resolved_target.clone()));
            if let Some(keep_recent) = keep_recent {
                params.insert("keep_recent".to_owned(), json!(keep_recent));
            }
            if let Some(summary) = summary {
                params.insert("summary".to_owned(), Value::String(summary));
            }
            if let Some(focus) = focus {
                params.insert("focus".to_owned(), Value::String(focus));
            }
            let val = client.call("agent.compact", Value::Object(params)).await?;
            if json_out {
                print_json(&val)?;
            } else {
                let path = val
                    .get("path")
                    .and_then(Value::as_str)
                    .unwrap_or(&resolved_target);
                println!("compacted {path}");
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

struct UnifiedTreeEntry {
    line: String,
    children: Vec<UnifiedTreeEntry>,
}

/// Single shared deterministic ASCII tree renderer used by `epsilon tree`, `epsilon agent tree`,
/// and `epsilon tree`.
fn render_ascii_tree(roots: &[UnifiedTreeEntry]) -> String {
    fn render_entry(
        entry: &UnifiedTreeEntry,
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
        out.push_str(prefix);
        out.push_str(connector);
        out.push_str(&entry.line);
        out.push('\n');

        let child_prefix = if is_root {
            String::new()
        } else if is_last {
            format!("{prefix}    ")
        } else {
            format!("{prefix}|   ")
        };
        let len = entry.children.len();
        for (idx, child) in entry.children.iter().enumerate() {
            render_entry(child, &child_prefix, false, idx + 1 == len, out);
        }
    }

    let mut out = String::new();
    for root in roots {
        render_entry(root, "", true, true, &mut out);
    }
    out
}

fn disposition_badge(disposition: &AgentDisposition) -> &'static str {
    match disposition {
        AgentDisposition::Working => "working",
        AgentDisposition::Waiting { .. } => "waiting",
        AgentDisposition::Blocked { .. } => "blocked",
        AgentDisposition::Idle { .. } => "idle",
        AgentDisposition::Faulted { .. } => "faulted",
        AgentDisposition::Stopped { .. } => "stopped",
        AgentDisposition::Killed { .. } => "killed",
    }
}

/// Format unified `(path, AgentNode)` nodes as a deterministic ASCII hierarchy showing node
/// path/slug, disposition, model, workspace mode, and board handle.
pub fn format_agent_nodes_tree(nodes: &[(String, AgentNode)]) -> String {
    if nodes.is_empty() {
        return String::new();
    }
    let by_id: BTreeMap<AgentId, (&str, &AgentNode)> = nodes
        .iter()
        .map(|(path, node)| (node.id.clone(), (path.as_str(), node)))
        .collect();
    let mut children_by_parent: BTreeMap<Option<AgentId>, Vec<AgentId>> = BTreeMap::new();
    for (_, node) in nodes {
        let effective_parent = node
            .parent_id
            .as_ref()
            .filter(|pid| by_id.contains_key(*pid))
            .cloned();
        children_by_parent
            .entry(effective_parent)
            .or_default()
            .push(node.id.clone());
    }

    fn build_entry(
        id: &AgentId,
        by_id: &BTreeMap<AgentId, (&str, &AgentNode)>,
        children_by_parent: &BTreeMap<Option<AgentId>, Vec<AgentId>>,
    ) -> UnifiedTreeEntry {
        let (path, node) = by_id[id];
        let mut line = format!(
            "{path} [{}] model={} mode={}",
            disposition_badge(&node.disposition),
            node.model.model,
            workspace_mode_str(node.workspace_mode),
        );
        if let Some(ref board) = node.board {
            line.push_str(&format!(" board=@{}", board.handle));
        }
        if let Some(ref branch) = node.branch {
            line.push_str(&format!(" branch={branch}"));
        }
        if let Some(ref project) = node.project {
            line.push_str(&format!(" project={project}"));
        }
        if let Some(ref peer) = node.pinned_node {
            line.push_str(&format!(" peer={peer}"));
        }
        if node.archived {
            line.push_str(" archived");
        }
        line.push_str(&format!(" session={}", node.session_id));

        let mut child_ids = children_by_parent
            .get(&Some(id.clone()))
            .cloned()
            .unwrap_or_default();
        child_ids.sort_by(|a, b| by_id[a].0.cmp(by_id[b].0));
        let children = child_ids
            .iter()
            .map(|cid| build_entry(cid, by_id, children_by_parent))
            .collect();
        UnifiedTreeEntry { line, children }
    }

    let mut root_ids = children_by_parent.get(&None).cloned().unwrap_or_default();
    root_ids.sort_by(|a, b| by_id[a].0.cmp(by_id[b].0));
    let roots: Vec<UnifiedTreeEntry> = root_ids
        .iter()
        .map(|rid| build_entry(rid, &by_id, &children_by_parent))
        .collect();
    render_ascii_tree(&roots)
}

/// Format unified [`AgentTreeNode`] roots as a deterministic ASCII hierarchy via the shared tree
/// renderer.
pub fn format_agent_tree(roots: &[AgentTreeNode]) -> String {
    fn to_entry(node: &AgentTreeNode) -> UnifiedTreeEntry {
        let agent = &node.agent;
        let mut line = format!(
            "{} [{}/{}] depth={} model={} session={}",
            agent.agent_id,
            agent_kind_str(agent.kind),
            agent_state_str(agent.state),
            agent.depth,
            agent.model.model,
            agent.session_id
        );
        if let Some(mode) = agent.workspace_mode {
            line.push_str(&format!(" mode={}", workspace_mode_str(mode)));
        }
        if let Some(ref branch) = agent.branch {
            line.push_str(&format!(" branch={branch}"));
        }
        if let Some(ref project) = agent.project {
            line.push_str(&format!(" project={project}"));
        }
        if let Some(ref host_peer) = agent.host_peer {
            line.push_str(&format!(" peer={host_peer}"));
        }
        if let Some(epoch) = agent.epoch {
            line.push_str(&format!(" epoch={epoch}"));
        }
        UnifiedTreeEntry {
            line,
            children: node.children.iter().map(to_entry).collect(),
        }
    }

    let entries: Vec<UnifiedTreeEntry> = roots.iter().map(to_entry).collect();
    render_ascii_tree(&entries)
}

/// Format a [`SwarmTreeNode`] hierarchy via the shared unified ASCII tree renderer.
pub(crate) fn format_swarm_tree_via_unified(root: &SwarmTreeNode) -> String {
    fn swarm_member_state_str(state: MemberState) -> &'static str {
        match state {
            MemberState::Working => "working",
            MemberState::Waiting => "waiting",
            MemberState::Stopped => "stopped",
            MemberState::Killed => "killed",
        }
    }

    fn to_entry(node: &SwarmTreeNode) -> UnifiedTreeEntry {
        let branch = node.branch.as_deref().unwrap_or("-");
        let line = format!(
            "{} [{}] depth={} model={} mode={:?} branch={} session={}",
            node.name,
            swarm_member_state_str(node.state),
            node.depth,
            node.model,
            node.workspace_mode,
            branch,
            node.session_id
        );
        UnifiedTreeEntry {
            line,
            children: node.children.iter().map(to_entry).collect(),
        }
    }

    render_ascii_tree(&[to_entry(root)])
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

fn member_state_str(state: MemberState) -> &'static str {
    match state {
        MemberState::Working => "working",
        MemberState::Waiting => "waiting",
        MemberState::Stopped => "stopped",
        MemberState::Killed => "killed",
    }
}

/// Format a [`SwarmTreeNode`] deterministically via the unified agent tree formatter.
pub fn format_swarm_tree(root: &SwarmTreeNode) -> String {
    format_swarm_tree_via_unified(root)
}

pub(crate) fn resolve_initial_swarm_prompt(
    prompt: Option<String>,
    prompt_file: Option<&str>,
) -> CliResult<Option<String>> {
    if prompt.is_some() && prompt_file.is_some() {
        return Err(CliError::Usage(
            "cannot combine `--prompt` with `--prompt-file`".to_owned(),
        ));
    }
    let Some(text) = read_optional_text_or_file(prompt, prompt_file)? else {
        return Ok(None);
    };
    if text.trim().is_empty() {
        return Err(CliError::Usage(
            "`epsilon agent create` `--prompt` / `--prompt-file` must not be empty".to_owned(),
        ));
    }
    Ok(Some(text))
}

fn warn_if_inherit_git_tree_dirty(workspace_dir: Option<&str>) {
    let target_dir = match workspace_dir {
        Some(dir) => PathBuf::from(dir),
        None => match std::env::current_dir() {
            Ok(dir) => dir,
            Err(_) => return,
        },
    };
    if is_git_working_tree_dirty(&target_dir) {
        eprintln!(
            "warning: spawning with `--workspace inherit` on a dirty git working tree ({}); consider `--workspace worktree` for git isolation",
            target_dir.display()
        );
    }
}

pub(crate) fn is_git_working_tree_dirty(dir: &std::path::Path) -> bool {
    std::process::Command::new("git")
        .args(["status", "--porcelain"])
        .current_dir(dir)
        .output()
        .ok()
        .filter(|out| out.status.success())
        .is_some_and(|out| !String::from_utf8_lossy(&out.stdout).trim().is_empty())
}

fn build_cos_enable_params(
    project: String,
    server: Option<String>,
    model: Option<String>,
    boundary: Option<String>,
    replication: Option<String>,
) -> Value {
    let mut map = Map::new();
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

pub(crate) fn format_swarm_kill_output(val: &Value) -> Option<String> {
    let mut out = String::new();
    let killed_members: Vec<SwarmMember> = val
        .get("killed_members")
        .and_then(|v| serde_json::from_value(v.clone()).ok())
        .unwrap_or_default();
    let remote_kills: Vec<&Value> = val
        .get("remote_kills")
        .and_then(Value::as_array)
        .map(|arr| arr.iter().collect())
        .unwrap_or_default();
    let pending_members: BTreeSet<&str> = remote_kills
        .iter()
        .filter(|rk| rk.get("confirmed").and_then(Value::as_bool) == Some(false))
        .filter_map(|rk| rk.get("member").and_then(Value::as_str))
        .collect();
    let salvage_path = val
        .pointer("/salvage/salvage_path")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty());

    let mut rendered_any = false;
    if !killed_members.is_empty() {
        rendered_any = true;
        for m in &killed_members {
            if pending_members.contains(m.name.as_str()) {
                let reason = remote_kills
                    .iter()
                    .find(|rk| rk.get("member").and_then(Value::as_str) == Some(m.name.as_str()))
                    .and_then(|rk| rk.get("reason").and_then(Value::as_str))
                    .unwrap_or("remote kill pending confirmation");
                let status = remote_kills
                    .iter()
                    .find(|rk| rk.get("member").and_then(Value::as_str) == Some(m.name.as_str()))
                    .and_then(|rk| rk.get("status").and_then(Value::as_str))
                    .unwrap_or("pending");
                out.push_str(&format!(
                    "pending remote kill for worker {} (status={status}; remote teardown NOT confirmed: {reason})\n",
                    m.name
                ));
            } else {
                out.push_str(&format!(
                    "killed worker {} (state={})\n",
                    m.name,
                    member_state_str(m.state)
                ));
            }
        }
    } else if let Some(member) = val
        .get("member")
        .and_then(|v| serde_json::from_value::<SwarmMember>(v.clone()).ok())
    {
        rendered_any = true;
        if pending_members.contains(member.name.as_str()) {
            let reason = remote_kills
                .iter()
                .find(|rk| rk.get("member").and_then(Value::as_str) == Some(member.name.as_str()))
                .and_then(|rk| rk.get("reason").and_then(Value::as_str))
                .unwrap_or("remote kill pending confirmation");
            out.push_str(&format!(
                "pending remote kill for worker {} (remote teardown NOT confirmed: {reason})\n",
                member.name
            ));
        } else {
            out.push_str(&format!(
                "killed worker {} (state={})\n",
                member.name,
                member_state_str(member.state)
            ));
        }
    } else if !remote_kills.is_empty() {
        rendered_any = true;
        for rk in &remote_kills {
            let name = rk.get("member").and_then(Value::as_str).unwrap_or("worker");
            let status = rk
                .get("status")
                .and_then(Value::as_str)
                .unwrap_or("pending");
            let reason = rk
                .get("reason")
                .and_then(Value::as_str)
                .unwrap_or("remote kill pending confirmation");
            out.push_str(&format!(
                "pending remote kill for worker {name} (status={status}; remote teardown NOT confirmed: {reason})\n"
            ));
        }
    }

    if !rendered_any {
        return None;
    }
    if let Some(path) = salvage_path {
        out.push_str(&format!(
            "salvaged uncommitted worktree changes -> {path}\n"
        ));
    }
    Some(out)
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
        assert!(cli_list.json);
        match cli_list.command {
            Some(Commands::Agent(args)) => match args.command {
                AgentCommands::List {
                    kind,
                    swarm,
                    project,
                    ..
                } => {
                    assert_eq!(kind.as_deref(), Some("swarm_member"));
                    assert_eq!(swarm.as_deref(), Some("sw-1"));
                    assert_eq!(project.as_deref(), Some("epsilon"));
                }
                other => panic!("expected List, got {other:?}"),
            },
            other => panic!("expected Agent, got {other:?}"),
        }

        let cli_get = parse_cli_from(["epsilon", "agent", "get", "user-agent", "--json"])
            .expect("agent get parses");
        assert!(cli_get.json);
        match cli_get.command {
            Some(Commands::Agent(args)) => match args.command {
                AgentCommands::Get { agent_id } => assert_eq!(agent_id, "user-agent"),
                other => panic!("expected Get, got {other:?}"),
            },
            other => panic!("expected Agent, got {other:?}"),
        }

        let cli_tree = parse_cli_from(["epsilon", "agent", "tree", "--swarm", "sw-1"])
            .expect("agent tree parses");
        assert!(!cli_tree.json);
        match cli_tree.command {
            Some(Commands::Agent(args)) => match args.command {
                AgentCommands::Tree(tree) => assert_eq!(tree.swarm.as_deref(), Some("sw-1")),
                other => panic!("expected Tree, got {other:?}"),
            },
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
            Some(Commands::Spawn(spawn)) => spawn,
            Some(Commands::Agent(args)) => match args.command {
                AgentCommands::Spawn(spawn) => *spawn,
                other => panic!("expected Spawn, got {other:?}"),
            },
            other => panic!("expected Spawn or Agent, got {other:?}"),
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
            async move { run_agent_command(&rpc, is_remote, args, false).await },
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
                command: AgentCommands::Spawn(Box::new(pinned_user_agent(&flags))),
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
                "solo with --memory without --parent",
                vec![
                    "epsilon",
                    "agent",
                    "spawn",
                    "--name",
                    "solo-mem",
                    "--workspace",
                    "isolated",
                    "--memory",
                ],
            ),
            (
                "solo with --privacy without --parent",
                vec![
                    "epsilon",
                    "agent",
                    "spawn",
                    "--name",
                    "solo-priv",
                    "--workspace",
                    "isolated",
                    "--privacy",
                    "sealed",
                ],
            ),
            (
                "solo with --new-board without --parent",
                vec![
                    "epsilon",
                    "agent",
                    "spawn",
                    "--name",
                    "solo-nb",
                    "--workspace",
                    "isolated",
                    "--new-board",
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

    #[test]
    fn spawn_with_parent_builds_exact_agent_tree_rpc_payload() {
        // Explicit `--workspace worktree` + `--persistent`
        let spawn = parse_spawn_args([
            "epsilon",
            "agent",
            "spawn",
            "--parent",
            "/epsilon",
            "--name",
            "maker-pr3",
            "--project",
            "epsilon",
            "--workspace",
            "worktree",
            "--memory",
            "--privacy",
            "owner_private",
            "--new-board",
            "--persistent",
            "--brief",
            "ship PR 3",
            "--skill",
            "builtin:self-reflect",
        ]);
        let payload = prepare_agent_spawn_rpc_params(&spawn, false).expect("parent spawn payload");
        assert_eq!(payload["parent"], "/epsilon");
        assert_eq!(payload["name"], "maker-pr3");
        assert_eq!(payload["project"], "epsilon");
        assert_eq!(payload["workspace_mode"], "worktree");
        assert_eq!(payload["has_memory"], true);
        assert_eq!(payload["privacy"], "owner_private");
        assert_eq!(payload["new_board"], true);
        assert_eq!(payload["persistent"], true);
        assert_eq!(payload["brief"], "ship PR 3");
        assert_eq!(payload["skills"], json!(["builtin:self-reflect"]));
        // Must never leak legacy swarm/solo-only keys into `AgentSpawnParentParams`.
        assert!(payload.get("start").is_none());
        assert!(payload.get("requester").is_none());
        assert!(payload.get("swarm_id").is_none());
        assert!(payload.get("persistent_mode").is_none());
        assert!(payload.get("workspace_path").is_none());

        // Omitting `--workspace` with `--parent` MUST omit `workspace_mode` so the daemon
        // inherits `isolated` under an `Isolated` parent (Root `/` or Project CoS).
        let default_ws = parse_spawn_args([
            "epsilon",
            "agent",
            "spawn",
            "--parent",
            "/",
            "--name",
            "ephem-child",
            "--ephemeral",
        ]);
        let default_payload =
            prepare_agent_spawn_rpc_params(&default_ws, false).expect("default parent payload");
        assert_eq!(default_payload["parent"], "/");
        assert_eq!(default_payload["ephemeral"], true);
        assert!(
            default_payload.get("workspace_mode").is_none(),
            "omitting --workspace with --parent must omit workspace_mode: {default_payload}"
        );

        // `--ephemeral` and `--persistent` are mutually exclusive.
        assert!(
            parse_cli_from([
                "epsilon",
                "spawn",
                "--parent",
                "/",
                "--ephemeral",
                "--persistent",
            ])
            .is_err()
        );
    }

    #[test]
    fn format_agent_digest_renders_memory_summary_and_omits_absent_model() {
        let rendered = format_agent_digest(&json!({
            "target": "/",
            "total_nodes": 2,
            "working": 1,
            "waiting": 0,
            "blocked_or_faulted": 0,
            "open_approvals": 1,
            "open_questions": 2,
            "open_alerts": 0,
            "nodes": [
                {
                    "path": "/",
                    "project": null,
                    "disposition": { "disposition": "idle", "implicit": true },
                    "has_memory": true,
                    "memory_summary": "Keep releases deterministic.\nSecond line."
                },
                {
                    "path": "/epsilon/worker",
                    "project": "epsilon",
                    "disposition": { "disposition": "working" },
                    "has_memory": false,
                    "memory_summary": null
                }
            ]
        }));
        assert!(
            !rendered.contains("model=-"),
            "unexpected model=-:\n{rendered}"
        );
        assert!(
            rendered.contains("  / [idle]\n    memory: Keep releases deterministic.\n"),
            "missing memory_summary line:\n{rendered}"
        );
        assert!(
            rendered.contains("  /epsilon/worker [working] project=epsilon\n"),
            "missing project label:\n{rendered}"
        );
    }

    #[test]
    fn build_agent_send_params_and_output_formatting_cover_all_routes() {
        let cli = parse_cli_from([
            "epsilon",
            "send",
            "/proj/worker",
            "--no-wait",
            "--steer",
            "--urgent",
            "--board",
            "--expected-epoch",
            "4",
            "--delegated-by",
            "lead",
            "ship",
            "it",
        ])
        .expect("parse send");
        let args = match cli.command {
            Some(Commands::Send(a)) => a,
            other => panic!("expected Send, got {other:?}"),
        };
        let payload = build_agent_send_params(&args).expect("send payload");
        assert_eq!(payload["target"], "/proj/worker");
        assert_eq!(payload["prompt"], "ship it");
        assert_eq!(payload["wait"], false);
        assert_eq!(payload["mode"], "steer");
        assert_eq!(payload["urgent"], true);
        assert_eq!(payload["board"], true);
        assert_eq!(payload["expected_epoch"], 4);
        assert_eq!(payload["delegated_by"], "lead");

        // Fail closed when combining --file with positional message or when empty
        let both = SendArgs {
            target: "/".to_owned(),
            message: vec!["hi".to_owned()],
            file: Some("-".to_owned()),
            wait: false,
            no_wait: false,
            timeout_ms: DEFAULT_SEND_TIMEOUT_MS,
            steer: false,
            follow_up: false,
            urgent: false,
            expected_epoch: None,
            board: false,
            delegated_by: None,
        };
        assert!(build_agent_send_params(&both).is_err());

        let empty = SendArgs {
            file: None,
            message: Vec::new(),
            ..both
        };
        assert!(build_agent_send_params(&empty).is_err());

        // Output formatting for sync direct, queued, and board routes
        assert_eq!(
            format_agent_send_output(&json!({
                "path": "/",
                "route": "direct_downward",
                "status": "completed",
                "reply": "All green."
            })),
            "All green.\n"
        );
        assert_eq!(
            format_agent_send_output(&json!({
                "path": "/proj/worker",
                "session_id": "sess-99",
                "route": "direct_downward",
                "status": "queued",
                "reply": null
            })),
            "queued /proj/worker (session=sess-99)\n"
        );
        assert_eq!(
            format_agent_send_output(&json!({
                "path": "/proj/lead",
                "route": "board",
                "status": "board_posted",
                "board_scope_id": "scope-proj",
                "handle": "lead"
            })),
            "sent /proj/lead via board scope-proj (@lead)\n"
        );
    }

    #[test]
    fn format_agent_nodes_tree_shows_path_disposition_model_mode_and_board_handle() {
        let root: AgentNode = serde_json::from_value(json!({
            "id": "user-agent",
            "slug": "root",
            "session_id": "sess-root",
            "label": "Root",
            "model": { "model": "gemini-4-neon" },
            "workspace_mode": "isolated",
            "workspace_path": "/home/root",
            "board": { "board_scope_id": "scope-root", "handle": "root" },
            "created_at_ms": 1,
            "updated_at_ms": 1
        }))
        .expect("root node");

        let child: AgentNode = serde_json::from_value(json!({
            "id": "user-agent.worker",
            "slug": "worker",
            "parent_id": "user-agent",
            "session_id": "sess-worker",
            "label": "Worker",
            "model": { "model": "gemini-4-pro" },
            "workspace_mode": "worktree",
            "workspace_path": "/repo/.worktrees/worker",
            "disposition": AgentDisposition::Working,
            "board": { "board_scope_id": "scope-root", "handle": "worker" },
            "created_at_ms": 2,
            "updated_at_ms": 2
        }))
        .expect("child node");

        let rendered =
            format_agent_nodes_tree(&[("/".to_owned(), root), ("/worker".to_owned(), child)]);
        assert!(
            rendered.contains(
                "/ [idle] model=gemini-4-neon mode=isolated board=@root session=sess-root\n"
            ),
            "rendered:\n{rendered}"
        );
        assert!(
            rendered.contains("`-- /worker [working] model=gemini-4-pro mode=worktree board=@worker session=sess-worker\n"),
            "rendered:\n{rendered}"
        );
    }

    #[test]
    fn spawn_dispatch_fails_closed_bidirectionally_and_preserves_project_and_skills() {
        let dispatch_with_env = |argv: &[&str], env_swarm: Option<&str>| {
            let args = parse_spawn_args(argv.iter().copied());
            prepare_spawn_command_dispatch(args, false, env_swarm.map(str::to_owned), |_| false)
        };

        // MUST-FIX #1: `swarm.add` path MUST fail closed on any `agent.spawn`-only flag.
        for (argv, env_swarm, expected_flag) in [
            (
                &[
                    "epsilon",
                    "spawn",
                    "--swarm",
                    "sw-1",
                    "--name",
                    "sec",
                    "--privacy",
                    "sealed",
                ][..],
                None,
                "--privacy",
            ),
            (
                &[
                    "epsilon",
                    "spawn",
                    "--swarm",
                    "sw-1",
                    "--name",
                    "sec",
                    "--ephemeral",
                    "--privacy",
                    "sealed",
                ][..],
                None,
                "--privacy",
            ),
            (
                &[
                    "epsilon", "spawn", "--swarm", "sw-1", "--name", "m1", "--memory",
                ][..],
                None,
                "--memory",
            ),
            (
                &[
                    "epsilon",
                    "spawn",
                    "--swarm",
                    "sw-1",
                    "--name",
                    "b1",
                    "--new-board",
                ][..],
                None,
                "--new-board",
            ),
            (
                &[
                    "epsilon",
                    "spawn",
                    "--swarm",
                    "sw-1",
                    "--name",
                    "p1",
                    "--project",
                    "other-proj",
                ][..],
                None,
                "--project",
            ),
            (
                &[
                    "epsilon",
                    "spawn",
                    "--swarm",
                    "sw-1",
                    "--name",
                    "probe",
                    "--skill",
                    "builtin:contrastive-probe",
                    "--node-selector",
                    "gpu",
                ][..],
                None,
                "--skill",
            ),
            (
                &[
                    "epsilon",
                    "spawn",
                    "--swarm",
                    "sw-1",
                    "--name",
                    "probe",
                    "--skill",
                    "builtin:contrastive-probe",
                    "--provider",
                    "sandbox",
                ][..],
                None,
                "--skill",
            ),
            (
                &[
                    "epsilon",
                    "spawn",
                    "--swarm",
                    "sw-1",
                    "--name",
                    "probe",
                    "--skill",
                    "builtin:contrastive-probe",
                    "--tool",
                    "web-search",
                ][..],
                None,
                "--skill",
            ),
            (
                &["epsilon", "spawn", "--name", "sec", "--privacy", "sealed"][..],
                Some("sw-env"),
                "--privacy",
            ),
        ] {
            let err = dispatch_with_env(argv, env_swarm).expect_err(&format!(
                "expected Usage error for {argv:?} (env={env_swarm:?})"
            ));
            match err {
                CliError::Usage(msg) => assert!(
                    msg.contains(expected_flag),
                    "argv={argv:?} expected '{expected_flag}' in error, got: {msg}"
                ),
                other => panic!("argv={argv:?} expected CliError::Usage, got: {other:?}"),
            }
        }

        // MUST-FIX #1 positive routing: `--project` without `--swarm` inside `$EPSILON_SWARM`
        // MUST route to `agent.spawn` (`Solo`) and preserve `--project`, never hijacking into `$EPSILON_SWARM`.
        let proj_dispatch = dispatch_with_env(
            &[
                "epsilon",
                "spawn",
                "--name",
                "helper",
                "--project",
                "other-proj",
                "--workspace",
                "isolated",
            ],
            Some("sw-env"),
        )
        .expect("solo spawn with --project inside $EPSILON_SWARM");
        match proj_dispatch {
            SpawnDispatch::AgentSpawn(payload) => {
                assert_eq!(payload["kind"], json!("solo"));
                assert_eq!(payload["project"], json!("other-proj"));
                assert_eq!(payload["name"], json!("helper"));
                assert_eq!(payload["workspace_mode"], json!("isolated"));
                assert!(payload.get("swarm_id").is_none());
            }
            other => panic!("expected AgentSpawn, got {other:?}"),
        }

        // MUST-FIX #1 positive routing: `--swarm` + `--skill` + `--ephemeral` (no swarm.add-only flags)
        // routes cleanly to `agent.spawn` preserving BOTH `skills` and `ephemeral: true`.
        let skill_eph_dispatch = dispatch_with_env(
            &[
                "epsilon",
                "spawn",
                "--swarm",
                "sw-1",
                "--name",
                "probe",
                "--skill",
                "builtin:contrastive-probe",
                "--workspace",
                "inherit",
                "--ephemeral",
            ],
            None,
        )
        .expect("swarm + skill + ephemeral routes cleanly to agent.spawn");
        match skill_eph_dispatch {
            SpawnDispatch::AgentSpawn(payload) => {
                assert_eq!(payload["kind"], json!("swarm_member"));
                assert_eq!(payload["swarm_id"], json!("sw-1"));
                assert_eq!(payload["skills"], json!(["builtin:contrastive-probe"]));
                assert_eq!(payload["ephemeral"], json!(true));
            }
            other => panic!("expected AgentSpawn, got {other:?}"),
        }

        // Unified `--on`/`--pin` placement forwards `"node"` on `swarm.add` and `"pinned_node"`
        // on `agent.spawn` (`--parent` and `--swarm --skill`), never dropping placement.
        let swarm_on = dispatch_with_env(
            &[
                "epsilon", "spawn", "--swarm", "sw-1", "--name", "w1", "--on", "gpu-box",
            ],
            None,
        )
        .expect("swarm.add --on");
        match swarm_on {
            SpawnDispatch::SwarmAdd(payload) => {
                assert_eq!(payload["node"], json!("gpu-box"));
            }
            other => panic!("expected SwarmAdd, got {other:?}"),
        }
        let parent_on = dispatch_with_env(
            &[
                "epsilon", "spawn", "--parent", "/alpha", "--name", "w1", "--on", "gpu-box",
            ],
            None,
        )
        .expect("parent --on");
        match parent_on {
            SpawnDispatch::AgentSpawn(payload) => {
                assert_eq!(payload["parent"], json!("/alpha"));
                assert_eq!(payload["pinned_node"], json!("gpu-box"));
            }
            other => panic!("expected AgentSpawn, got {other:?}"),
        }

        // MUST-FIX #2: `agent.spawn` (`--parent`, `--kind solo`, `--kind swarm_member`,
        // `--kind user_agent`) MUST fail closed on every `swarm.add`-only flag.
        for (argv, expected_flag) in [
            (
                &[
                    "epsilon",
                    "spawn",
                    "--parent",
                    "/alpha",
                    "--name",
                    "untrusted",
                    "--provider",
                    "sandbox",
                ][..],
                "--provider",
            ),
            (
                &[
                    "epsilon",
                    "spawn",
                    "--parent",
                    "/alpha",
                    "--name",
                    "w1",
                    "--node-selector",
                    "gpu",
                ][..],
                "--node-selector",
            ),
            (
                &[
                    "epsilon", "spawn", "--parent", "/alpha", "--name", "w1", "--fork", "m1",
                ][..],
                "--fork",
            ),
            (
                &[
                    "epsilon", "spawn", "--parent", "/alpha", "--name", "w1", "--shard", "2",
                ][..],
                "--shard",
            ),
            (
                &[
                    "epsilon",
                    "spawn",
                    "--parent",
                    "/alpha",
                    "--name",
                    "w1",
                    "--tool",
                    "web-search",
                ][..],
                "--tool",
            ),
            (
                &[
                    "epsilon",
                    "spawn",
                    "--parent",
                    "/alpha",
                    "--name",
                    "w1",
                    "--no-persistent",
                ][..],
                "--no-persistent",
            ),
            (
                &[
                    "epsilon",
                    "spawn",
                    "--parent",
                    "/alpha",
                    "--name",
                    "w1",
                    "--workspace-dir",
                    "/tmp/ws",
                ][..],
                "--workspace-dir",
            ),
            (
                &[
                    "epsilon",
                    "spawn",
                    "--parent",
                    "/alpha",
                    "--name",
                    "w1",
                    "--requester",
                    "lead",
                ][..],
                "--requester",
            ),
            (
                &[
                    "epsilon",
                    "spawn",
                    "--kind",
                    "solo",
                    "--provider",
                    "sandbox",
                ][..],
                "--provider",
            ),
            (
                &["epsilon", "spawn", "--kind", "solo", "--tool", "web-search"][..],
                "--tool",
            ),
            (
                &[
                    "epsilon",
                    "spawn",
                    "--kind",
                    "swarm_member",
                    "--swarm",
                    "sw-1",
                    "--provider",
                    "sandbox",
                ][..],
                "--provider",
            ),
            (
                &[
                    "epsilon",
                    "spawn",
                    "--kind",
                    "user_agent",
                    "--pin",
                    "local",
                    "--tool",
                    "web-search",
                ][..],
                "--tool",
            ),
            (
                &[
                    "epsilon",
                    "spawn",
                    "--kind",
                    "user_agent",
                    "--provider",
                    "sandbox",
                    "--profile",
                    "small",
                    "--attachment",
                    "remote-exec",
                    "--approve-budget",
                ][..],
                "--provider",
            ),
        ] {
            let err = dispatch_with_env(argv, None)
                .expect_err(&format!("expected Usage error for {argv:?}"));
            match err {
                CliError::Usage(msg) => assert!(
                    msg.contains(expected_flag),
                    "argv={argv:?} expected '{expected_flag}' in error, got: {msg}"
                ),
                other => panic!("argv={argv:?} expected CliError::Usage, got: {other:?}"),
            }
        }
    }
}
