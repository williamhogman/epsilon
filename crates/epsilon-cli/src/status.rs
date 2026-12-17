//! Bird's-eye `epsilon status` command and global `--node` read-routing helpers (`[D83]`,
//! `OPP-07`, `OPP-12`, `PR-08`, ADR 0021).
//!
//! Composes strictly from read-only daemon RPCs (`mesh.gateway.snapshot`, `inbox.list`,
//! `daemon.info`, `telemetry.status`, and `mesh.gateway.proxy` gated by `ReadOnlyProxyMethod`).

use std::collections::BTreeMap;

use clap::Args;
use epsilon_daemon::{RpcClient, RpcClientError, error_codes};
use epsilon_proto::reflection::FlywheelHealthStatus;
use epsilon_proto::{
    CrossNodeBudgetSummary, GatewayNodeSnapshot, InboxProjectionSnapshot, MemberState,
    MeshGatewaySnapshot, NodeTrustTier, PeerId, ProjectRecord, ReadOnlyProxyMethod,
    ReflectionPolicy, SwarmRoster, SynthesisDigest,
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::agent::AgentCommands;
use crate::card::CardCommands;
use crate::commands::{
    BoardCommands, Cli, CliError, CliResult, Commands, DaemonAction, ProjectCommands,
    SessionCliCommands, SwarmCommands, TaskCommands, print_json,
};
use crate::policy_inbox::InboxCommands;
use crate::telemetry::TelemetryCommands;

/// Arguments for `epsilon status`.
#[derive(Debug, Args, Default)]
pub struct StatusArgs {
    /// Refresh remote paired nodes over the Personal Mesh before rendering status.
    #[arg(long)]
    pub all_nodes: bool,
    /// Emit machine-readable JSON output.
    #[arg(long)]
    pub json: bool,
}

/// Resolved execution target for a read-only RPC when global `--node` is supplied.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ResolvedNodeTarget {
    Local,
    Remote { peer_id: PeerId, label: String },
}

/// Result of looking up a swarm across remote mesh nodes when absent locally (`PR-08`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AutoSwarmNodeResolution {
    NotFound,
    UniqueRemote { peer_id: PeerId, label: String },
    Ambiguous(Vec<(String, PeerId)>),
}

/// Map a parsed CLI invocation to its canonical [`ReadOnlyProxyMethod`] when it is a single
/// read-only proxyable command (`OPP-12`, ADR 0021).
pub fn proxy_method_for_cli(cli: &Cli) -> Option<ReadOnlyProxyMethod> {
    match &cli.command {
        Some(Commands::Daemon(d)) if matches!(d.action, Some(DaemonAction::Status(_))) => {
            Some(ReadOnlyProxyMethod::DaemonInfo)
        }
        Some(Commands::Project(p)) => match p.command {
            ProjectCommands::List => Some(ReadOnlyProxyMethod::ProjectList),
            ProjectCommands::Show { .. } => Some(ReadOnlyProxyMethod::ProjectGet),
            _ => None,
        },
        Some(Commands::Swarm(sw)) => match sw.command {
            SwarmCommands::List { .. } => Some(ReadOnlyProxyMethod::SwarmList),
            SwarmCommands::Status { .. } => Some(ReadOnlyProxyMethod::SwarmStatus),
            SwarmCommands::Tree { .. } => Some(ReadOnlyProxyMethod::SwarmTree),
            _ => None,
        },
        Some(Commands::Agent(a)) => match a.command {
            AgentCommands::List { .. } => Some(ReadOnlyProxyMethod::AgentList),
            AgentCommands::Get { .. } => Some(ReadOnlyProxyMethod::AgentGet),
            AgentCommands::Tree { .. } => Some(ReadOnlyProxyMethod::AgentTree),
            AgentCommands::Spawn(_) => None,
        },
        Some(Commands::Board(b)) => match &b.command {
            BoardCommands::Tail {
                kind,
                thread,
                open_only,
                ..
            } => {
                if kind.is_some() || thread.is_some() || *open_only {
                    Some(ReadOnlyProxyMethod::BoardList)
                } else {
                    Some(ReadOnlyProxyMethod::BoardTail)
                }
            }
            BoardCommands::Threads { .. } => Some(ReadOnlyProxyMethod::BoardThreads),
            BoardCommands::Open { .. } => Some(ReadOnlyProxyMethod::BoardList),
            _ => None,
        },
        Some(Commands::Card(c)) => match c.command {
            CardCommands::List { .. } => Some(ReadOnlyProxyMethod::CardList),
            CardCommands::Show { .. } => Some(ReadOnlyProxyMethod::CardShow),
            _ => None,
        },
        Some(Commands::Session(s)) => match &s.command {
            SessionCliCommands::List => Some(ReadOnlyProxyMethod::SessionList),
            SessionCliCommands::Open { .. } => Some(ReadOnlyProxyMethod::SessionOpen),
            SessionCliCommands::Tree { .. } => Some(ReadOnlyProxyMethod::SessionTree),
            SessionCliCommands::Tools {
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
                ..
            } => {
                let has_mutation = *google_search
                    || *no_google_search
                    || *url_context
                    || *no_url_context
                    || *code_execution
                    || *no_code_execution
                    || cached_content.is_some()
                    || *clear_cached_content
                    || *persistent
                    || *no_persistent;
                (!has_mutation).then_some(ReadOnlyProxyMethod::SessionOpen)
            }
            _ => None,
        },
        Some(Commands::Task(t)) => match t.command {
            TaskCommands::List { .. } => Some(ReadOnlyProxyMethod::TaskList),
            TaskCommands::Status { .. } => Some(ReadOnlyProxyMethod::TaskStatus),
            _ => None,
        },
        Some(Commands::Inbox(i)) => match i.command {
            InboxCommands::List { .. } => Some(ReadOnlyProxyMethod::InboxList),
            _ => None,
        },
        Some(Commands::Telemetry(t)) => match t.command {
            TelemetryCommands::Status { .. } => Some(ReadOnlyProxyMethod::TelemetryStatus),
            _ => None,
        },
        _ => None,
    }
}

/// Validate global `--node <label|peer>` usage fail-closed before opening RPC connections
/// (`OPP-12`, `PR-08`, ADR 0021).
///
/// Global `--node` cannot be combined with `--ssh` and is strictly restricted to `status` and
/// the 21 exhaustive read-only methods in [`ReadOnlyProxyMethod`].
pub fn validate_global_node_usage(cli: &Cli) -> CliResult<()> {
    let Some(ref raw_node) = cli.node else {
        return Ok(());
    };
    if raw_node.trim().is_empty() {
        return Err(CliError::Usage("`--node` must not be empty".to_owned()));
    }
    if cli.ssh.is_some() {
        return Err(CliError::Usage(
            "`--node` cannot be combined with `--ssh`; select a single transport target".to_owned(),
        ));
    }
    let allowed =
        matches!(cli.command, Some(Commands::Status(_))) || proxy_method_for_cli(cli).is_some();
    if !allowed {
        return Err(CliError::Usage(format!(
            "global `--node` is blocked on mutating commands; allowed only for `status` and read-only proxy methods ({})",
            ReadOnlyProxyMethod::ALL_NAMES.join(", ")
        )));
    }
    if let Some(Commands::Task(t)) = &cli.command
        && let TaskCommands::Status { tail: Some(_), .. } = t.command
    {
        return Err(CliError::Usage(
            "`epsilon --node <node> task status --tail` is not supported for remote log paths"
                .to_owned(),
        ));
    }
    Ok(())
}

/// Resolve a `--node <label|peer>` selector against a [`MeshGatewaySnapshot`] fail-closed (`PR-08`).
///
/// Matching order:
/// 1. Exact `PeerId` match.
/// 2. Case-insensitive exact node `label` match.
///
/// Fails closed on unknown selectors (listing known nodes) and on ambiguous duplicate labels
/// (listing all `(label, peer_id)` candidates).
pub fn resolve_node_target(
    selector: &str,
    snapshot: &MeshGatewaySnapshot,
) -> CliResult<ResolvedNodeTarget> {
    let needle = selector.trim();
    if needle.is_empty() {
        return Err(CliError::Usage("`--node` must not be empty".to_owned()));
    }

    // 1. Exact PeerId match.
    if let Some(node) = snapshot.nodes.iter().find(|n| n.peer_id.as_str() == needle) {
        if node.is_local || node.peer_id == snapshot.local_peer_id {
            return Ok(ResolvedNodeTarget::Local);
        }
        return Ok(ResolvedNodeTarget::Remote {
            peer_id: node.peer_id.clone(),
            label: node.label.clone(),
        });
    }
    if snapshot.local_peer_id.as_str() == needle {
        return Ok(ResolvedNodeTarget::Local);
    }

    // 2. Case-insensitive exact label match.
    let mut matches: Vec<&GatewayNodeSnapshot> = snapshot
        .nodes
        .iter()
        .filter(|n| n.label.eq_ignore_ascii_case(needle))
        .collect();
    matches.sort_by(|a, b| {
        a.label
            .cmp(&b.label)
            .then_with(|| a.peer_id.cmp(&b.peer_id))
    });

    match matches.len() {
        0 => {
            let mut known: Vec<String> = snapshot
                .nodes
                .iter()
                .map(|n| format!("{} ({})", n.label, n.peer_id))
                .collect();
            known.sort();
            let known_str = if known.is_empty() {
                "none".to_owned()
            } else {
                known.join(", ")
            };
            Err(CliError::Usage(format!(
                "unknown node '{needle}' (known nodes: {known_str})"
            )))
        }
        1 => {
            let node = matches[0];
            if node.is_local || node.peer_id == snapshot.local_peer_id {
                Ok(ResolvedNodeTarget::Local)
            } else {
                Ok(ResolvedNodeTarget::Remote {
                    peer_id: node.peer_id.clone(),
                    label: node.label.clone(),
                })
            }
        }
        _ => {
            let candidates: Vec<String> = matches
                .iter()
                .map(|n| format!("{} ({})", n.label, n.peer_id))
                .collect();
            Err(CliError::Usage(format!(
                "ambiguous node label '{needle}' matches multiple nodes: {}; pass an exact PeerId",
                candidates.join(", ")
            )))
        }
    }
}

/// Find remote mesh nodes hosting `swarm_id` for unambiguous auto-resolution (`PR-08`).
pub fn resolve_remote_swarm_host(
    swarm_id: &str,
    snapshot: &MeshGatewaySnapshot,
) -> AutoSwarmNodeResolution {
    let mut hosts: BTreeMap<PeerId, String> = BTreeMap::new();
    for node in &snapshot.nodes {
        if node.is_local || node.peer_id == snapshot.local_peer_id {
            continue;
        }
        if node
            .swarms
            .iter()
            .any(|roster| roster.swarm_id.as_str() == swarm_id)
        {
            hosts.insert(node.peer_id.clone(), node.label.clone());
        }
    }
    let mut pairs: Vec<(String, PeerId)> = hosts
        .into_iter()
        .map(|(peer_id, label)| (label, peer_id))
        .collect();
    pairs.sort();
    match pairs.len() {
        0 => AutoSwarmNodeResolution::NotFound,
        1 => {
            let (label, peer_id) = pairs.remove(0);
            AutoSwarmNodeResolution::UniqueRemote { peer_id, label }
        }
        _ => AutoSwarmNodeResolution::Ambiguous(pairs),
    }
}

/// Fetch and deserialize `mesh.gateway.snapshot`.
pub async fn fetch_gateway_snapshot(
    client: &RpcClient,
    refresh_remote: bool,
) -> CliResult<MeshGatewaySnapshot> {
    let val = client
        .call(
            "mesh.gateway.snapshot",
            json!({ "refresh_remote": refresh_remote }),
        )
        .await?;
    serde_json::from_value(val).map_err(CliError::Json)
}

/// Invoke a strictly allowlisted [`ReadOnlyProxyMethod`] on `peer_id` via `mesh.gateway.proxy`
/// and unwrap `.result` (`OPP-12`, `PR-08`, ADR 0021).
pub async fn call_proxy_rpc(
    client: &RpcClient,
    peer_id: &PeerId,
    method: &str,
    params: Value,
) -> CliResult<Value> {
    let validated = ReadOnlyProxyMethod::from_method_name(method).ok_or_else(|| {
        CliError::Usage(format!(
            "rpc proxy method '{method}' is blocked (not in ReadOnlyProxyMethod allowlist)"
        ))
    })?;
    let wrapped = client
        .call(
            "mesh.gateway.proxy",
            json!({
                "peer_id": peer_id,
                "method": validated.as_method_name(),
                "params": params,
            }),
        )
        .await?;
    wrapped.get("result").cloned().ok_or_else(|| {
        CliError::Usage(format!(
            "mesh.gateway.proxy response for '{validated}' on peer '{peer_id}' missing 'result'"
        ))
    })
}

/// Execute a read-only RPC with explicit `--node <label|peer>` routing OR unambiguous
/// auto-resolution for swarm-scoped reads when local returns `NOT_FOUND` (`PR-08`).
pub async fn call_read_rpc_with_node(
    client: &RpcClient,
    node_selector: Option<&str>,
    auto_swarm_id: Option<&str>,
    method: &str,
    params: Value,
) -> CliResult<Value> {
    if let Some(selector) = node_selector {
        let snapshot = fetch_gateway_snapshot(client, false).await?;
        return match resolve_node_target(selector, &snapshot)? {
            ResolvedNodeTarget::Local => Ok(client.call(method, params).await?),
            ResolvedNodeTarget::Remote { peer_id, .. } => {
                call_proxy_rpc(client, &peer_id, method, params).await
            }
        };
    }

    match client.call(method, params.clone()).await {
        Ok(val) => Ok(val),
        Err(RpcClientError::Rpc {
            code: error_codes::NOT_FOUND,
            message,
            data,
        }) => {
            if let Some(swarm_id) = auto_swarm_id
                && let Ok(snapshot) = fetch_gateway_snapshot(client, true).await
            {
                match resolve_remote_swarm_host(swarm_id, &snapshot) {
                    AutoSwarmNodeResolution::UniqueRemote { peer_id, .. } => {
                        return call_proxy_rpc(client, &peer_id, method, params).await;
                    }
                    AutoSwarmNodeResolution::Ambiguous(nodes) => {
                        let rendered: Vec<String> = nodes
                            .into_iter()
                            .map(|(label, peer_id)| format!("{label} ({peer_id})"))
                            .collect();
                        return Err(CliError::Usage(format!(
                            "swarm '{swarm_id}' exists on multiple remote nodes: {}; pass `--node <label|peer>` to select one",
                            rendered.join(", ")
                        )));
                    }
                    AutoSwarmNodeResolution::NotFound => {}
                }
            }
            Err(RpcClientError::Rpc {
                code: error_codes::NOT_FOUND,
                message,
                data,
            }
            .into())
        }
        Err(err) => Err(err.into()),
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DaemonInfoSummary {
    pub pid: u64,
    pub default_model: String,
    pub model_configured: bool,
    pub draining: bool,
    pub active_turns: u64,
    pub running_tasks: u64,
    pub sessions_count: u64,
    pub swarms_count: u64,
    pub tasks_count: u64,
    pub schedules_count: u64,
    pub iroh_relay_mode: String,
}

impl DaemonInfoSummary {
    pub fn from_value(val: &Value) -> Self {
        Self {
            pid: val.get("pid").and_then(Value::as_u64).unwrap_or(0),
            default_model: val
                .get("default_model")
                .and_then(|v| {
                    v.as_str()
                        .or_else(|| v.get("model").and_then(Value::as_str))
                })
                .unwrap_or("unknown")
                .to_owned(),
            model_configured: val
                .get("model_configured")
                .and_then(Value::as_bool)
                .unwrap_or(false),
            draining: val
                .get("draining")
                .and_then(Value::as_bool)
                .unwrap_or(false),
            active_turns: val.get("active_turns").and_then(Value::as_u64).unwrap_or(0),
            running_tasks: val
                .get("running_tasks")
                .and_then(Value::as_u64)
                .unwrap_or(0),
            sessions_count: val
                .get("sessions_count")
                .and_then(Value::as_u64)
                .unwrap_or(0),
            swarms_count: val.get("swarms_count").and_then(Value::as_u64).unwrap_or(0),
            tasks_count: val.get("tasks_count").and_then(Value::as_u64).unwrap_or(0),
            schedules_count: val
                .get("schedules_count")
                .and_then(Value::as_u64)
                .unwrap_or(0),
            iroh_relay_mode: val
                .get("iroh_relay_mode")
                .and_then(Value::as_str)
                .unwrap_or("unknown")
                .to_owned(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AttentionSummary {
    pub pending_approvals: usize,
    pub open_cards: usize,
    pub open_decisions: usize,
    pub open_alerts: usize,
    pub total_pending: usize,
    #[serde(default)]
    pub needs_approval: usize,
    #[serde(default)]
    pub questions: usize,
    #[serde(default)]
    pub alerts_and_updates: usize,
    #[serde(default)]
    pub snoozed: usize,
    #[serde(default)]
    pub resolved: usize,
    #[serde(default)]
    pub has_projection: bool,
}

impl AttentionSummary {
    /// Parse canonical `inbox.list` `projection` (with `PR-02` fallback to legacy counts).
    pub fn from_inbox_value(val: &Value) -> Self {
        let pending_approvals = val
            .get("pending_count")
            .and_then(Value::as_u64)
            .unwrap_or(0) as usize;
        let open_cards = val
            .get("open_cards_count")
            .and_then(Value::as_u64)
            .unwrap_or(0) as usize;
        let open_decisions = val
            .get("open_decisions_count")
            .and_then(Value::as_u64)
            .unwrap_or(0) as usize;
        let open_alerts = val
            .get("open_alerts_count")
            .and_then(Value::as_u64)
            .unwrap_or(0) as usize;

        if let Some(proj) = val
            .get("projection")
            .cloned()
            .and_then(|v| serde_json::from_value::<InboxProjectionSnapshot>(v).ok())
        {
            let c = proj.counts;
            return Self {
                pending_approvals: if pending_approvals > 0 {
                    pending_approvals
                } else {
                    c.needs_approval
                },
                open_cards,
                open_decisions,
                open_alerts,
                total_pending: c.all_open(),
                needs_approval: c.needs_approval,
                questions: c.questions,
                alerts_and_updates: c.alerts_and_updates,
                snoozed: c.snoozed,
                resolved: c.resolved,
                has_projection: true,
            };
        }

        Self {
            pending_approvals,
            open_cards,
            open_decisions,
            open_alerts,
            total_pending: pending_approvals + open_cards + open_decisions + open_alerts,
            needs_approval: pending_approvals,
            questions: open_cards,
            alerts_and_updates: open_decisions + open_alerts,
            snoozed: 0,
            resolved: 0,
            has_projection: false,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StatusNodeSummary {
    pub peer_id: PeerId,
    pub label: String,
    pub trust_tier: NodeTrustTier,
    pub is_local: bool,
    pub online: bool,
    pub projects_count: usize,
    pub swarms_count: usize,
    pub active_agents: usize,
    pub retired_agents: usize,
    pub sessions_count: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StatusSwarmSummary {
    pub swarm_id: String,
    pub title: String,
    pub node_label: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub project: Option<String>,
    pub active_agents: usize,
    pub retired_agents: usize,
    pub total_members: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReflectionHealthSummary {
    pub available: bool,
    pub enabled_projects: usize,
    pub total_projects: usize,
    pub sessions_audited: u32,
    pub anomalous_sessions: u32,
    pub reflections_total: u32,
    pub nothing_notable: u32,
    pub defects_flagged: u32,
}

/// Per-remote-node flywheel health entry collected via `ReadOnlyProxyMethod::TelemetryStatus`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RemoteFlywheelSummary {
    pub peer_id: PeerId,
    pub label: String,
    pub reflection: ReflectionHealthSummary,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct StatusReport {
    pub local_peer_id: PeerId,
    pub local_label: String,
    pub refreshed_remote: bool,
    pub daemon: DaemonInfoSummary,
    pub attention: AttentionSummary,
    pub nodes_total: usize,
    pub nodes_online: usize,
    pub nodes_offline: usize,
    pub projects_total: usize,
    pub swarms_total: usize,
    pub active_agents_total: usize,
    pub retired_agents_total: usize,
    pub nodes: Vec<StatusNodeSummary>,
    pub swarms: Vec<StatusSwarmSummary>,
    pub budgets: Vec<CrossNodeBudgetSummary>,
    pub reflection: ReflectionHealthSummary,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub remote_flywheel: Vec<RemoteFlywheelSummary>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RemoteNodeStatusReport {
    pub peer_id: PeerId,
    pub label: String,
    pub daemon: DaemonInfoSummary,
    pub projects_total: usize,
    pub reflection_enabled_projects: usize,
    pub swarms_total: usize,
    pub active_agents_total: usize,
    pub retired_agents_total: usize,
    pub swarms: Vec<StatusSwarmSummary>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub attention: Option<AttentionSummary>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reflection: Option<ReflectionHealthSummary>,
}

fn count_swarm_agents(roster: &SwarmRoster) -> (usize, usize) {
    let mut active = 0;
    let mut retired = 0;
    for member in roster.members.values() {
        match member.state {
            MemberState::Working | MemberState::Waiting => active += 1,
            MemberState::Stopped | MemberState::Killed => retired += 1,
        }
    }
    (active, retired)
}

/// Pure deterministic constructor for the bird's-eye [`StatusReport`] (`PR-01`).
pub fn build_status_report(
    refreshed_remote: bool,
    daemon_info: &Value,
    snapshot: &MeshGatewaySnapshot,
    inbox_val: &Value,
    synthesis: Option<&SynthesisDigest>,
) -> StatusReport {
    let daemon = DaemonInfoSummary::from_value(daemon_info);
    let attention = AttentionSummary::from_inbox_value(inbox_val);

    let local_label = snapshot
        .nodes
        .iter()
        .find(|n| n.is_local || n.peer_id == snapshot.local_peer_id)
        .map(|n| n.label.clone())
        .unwrap_or_else(|| "local".to_owned());

    let mut nodes_online = 0;
    let mut nodes_offline = 0;
    let mut projects_total = 0;
    let mut reflection_enabled_projects = 0;
    let mut swarms_total = 0;
    let mut active_agents_total = 0;
    let mut retired_agents_total = 0;

    let mut nodes = Vec::with_capacity(snapshot.nodes.len());
    let mut swarms = Vec::new();

    for node in &snapshot.nodes {
        if node.online {
            nodes_online += 1;
        } else {
            nodes_offline += 1;
        }
        projects_total += node.projects.len();
        reflection_enabled_projects += node
            .projects
            .iter()
            .filter(|p| p.reflection_policy != ReflectionPolicy::Off)
            .count();

        let mut node_active = 0;
        let mut node_retired = 0;
        for roster in &node.swarms {
            let (active, retired) = count_swarm_agents(roster);
            node_active += active;
            node_retired += retired;
            swarms.push(StatusSwarmSummary {
                swarm_id: roster.swarm_id.0.clone(),
                title: roster.title.clone(),
                node_label: node.label.clone(),
                project: roster.project.as_ref().map(|p| p.as_str().to_owned()),
                active_agents: active,
                retired_agents: retired,
                total_members: roster.members.len(),
            });
        }
        swarms_total += node.swarms.len();
        active_agents_total += node_active;
        retired_agents_total += node_retired;

        nodes.push(StatusNodeSummary {
            peer_id: node.peer_id.clone(),
            label: node.label.clone(),
            trust_tier: node.trust_tier,
            is_local: node.is_local,
            online: node.online,
            projects_count: node.projects.len(),
            swarms_count: node.swarms.len(),
            active_agents: node_active,
            retired_agents: node_retired,
            sessions_count: node.sessions.len(),
        });
    }

    swarms.sort_by(|a, b| {
        a.node_label
            .cmp(&b.node_label)
            .then_with(|| a.swarm_id.cmp(&b.swarm_id))
    });

    let reflection = match synthesis {
        Some(digest) => ReflectionHealthSummary {
            available: true,
            enabled_projects: reflection_enabled_projects,
            total_projects: projects_total,
            sessions_audited: digest.total_sessions,
            anomalous_sessions: digest.anomalous_sessions,
            reflections_total: digest.total_reflections,
            nothing_notable: digest.nothing_notable_count,
            defects_flagged: digest.defects_found_count,
        },
        None => ReflectionHealthSummary {
            available: false,
            enabled_projects: reflection_enabled_projects,
            total_projects: projects_total,
            sessions_audited: 0,
            anomalous_sessions: 0,
            reflections_total: 0,
            nothing_notable: 0,
            defects_flagged: 0,
        },
    };

    StatusReport {
        local_peer_id: snapshot.local_peer_id.clone(),
        local_label,
        refreshed_remote,
        daemon,
        attention,
        nodes_total: snapshot.nodes.len(),
        nodes_online,
        nodes_offline,
        projects_total,
        swarms_total,
        active_agents_total,
        retired_agents_total,
        nodes,
        swarms,
        budgets: snapshot.budgets.clone(),
        reflection,
        remote_flywheel: Vec::new(),
    }
}

/// Build a [`ReflectionHealthSummary`] from read-only `telemetry.status` [`FlywheelHealthStatus`].
pub fn reflection_summary_from_flywheel(
    status: &FlywheelHealthStatus,
    enabled_projects: usize,
    total_projects: usize,
) -> ReflectionHealthSummary {
    ReflectionHealthSummary {
        available: true,
        enabled_projects,
        total_projects,
        sessions_audited: status.total_unique_sessions_audited,
        anomalous_sessions: status.anomalous_sessions,
        reflections_total: status.total_reflections,
        nothing_notable: status.nothing_notable_count,
        defects_flagged: status.defects_found_count,
    }
}

/// Pure deterministic constructor for [`StatusReport`] backed by read-only `telemetry.status`
/// (`ReadOnlyProxyMethod::TelemetryStatus`) for local and remote nodes (`OPP-12`, ADR 0021).
pub fn build_status_report_with_flywheel(
    refreshed_remote: bool,
    daemon_info: &Value,
    snapshot: &MeshGatewaySnapshot,
    inbox_val: &Value,
    local_flywheel: Option<&FlywheelHealthStatus>,
    remote_flywheel: Vec<RemoteFlywheelSummary>,
) -> StatusReport {
    let mut report = build_status_report(refreshed_remote, daemon_info, snapshot, inbox_val, None);
    if let Some(st) = local_flywheel {
        report.reflection = reflection_summary_from_flywheel(
            st,
            report.reflection.enabled_projects,
            report.reflection.total_projects,
        );
    }
    report.remote_flywheel = remote_flywheel;
    report
}

/// Pure deterministic constructor for single-node proxied `epsilon --node <label> status` (`PR-01`).
pub fn build_remote_status_report(
    peer_id: PeerId,
    label: String,
    daemon_info: &Value,
    projects: &[ProjectRecord],
    rosters: &[SwarmRoster],
) -> RemoteNodeStatusReport {
    let daemon = DaemonInfoSummary::from_value(daemon_info);
    let reflection_enabled_projects = projects
        .iter()
        .filter(|p| p.reflection_policy != ReflectionPolicy::Off)
        .count();
    let mut active_agents_total = 0;
    let mut retired_agents_total = 0;
    let mut swarms = Vec::with_capacity(rosters.len());
    for roster in rosters {
        let (active, retired) = count_swarm_agents(roster);
        active_agents_total += active;
        retired_agents_total += retired;
        swarms.push(StatusSwarmSummary {
            swarm_id: roster.swarm_id.0.clone(),
            title: roster.title.clone(),
            node_label: label.clone(),
            project: roster.project.as_ref().map(|p| p.as_str().to_owned()),
            active_agents: active,
            retired_agents: retired,
            total_members: roster.members.len(),
        });
    }
    swarms.sort_by(|a, b| a.swarm_id.cmp(&b.swarm_id));

    RemoteNodeStatusReport {
        peer_id,
        label,
        daemon,
        projects_total: projects.len(),
        reflection_enabled_projects,
        swarms_total: rosters.len(),
        active_agents_total,
        retired_agents_total,
        swarms,
        attention: None,
        reflection: None,
    }
}

/// Render a calm, scannable bird's-eye human summary for [`StatusReport`].
pub fn format_status_report(report: &StatusReport) -> String {
    let mut out = String::new();
    let drain_badge = if report.daemon.draining {
        " draining"
    } else {
        ""
    };
    out.push_str(&format!(
        "epsilon status (local: {} | pid={} model={} relay={} turns={} tasks={}{})\n",
        report.local_label,
        report.daemon.pid,
        report.daemon.default_model,
        report.daemon.iroh_relay_mode,
        report.daemon.active_turns,
        report.daemon.running_tasks,
        drain_badge
    ));
    if report.attention.has_projection {
        out.push_str(&format!(
            "Attention: {} open ({} needs_approval, {} questions, {} alerts_and_updates, {} snoozed)\n",
            report.attention.total_pending,
            report.attention.needs_approval,
            report.attention.questions,
            report.attention.alerts_and_updates,
            report.attention.snoozed
        ));
    } else {
        out.push_str(&format!(
            "Attention: {} open ({} approvals, {} cards, {} decisions, {} alerts)\n",
            report.attention.total_pending,
            report.attention.pending_approvals,
            report.attention.open_cards,
            report.attention.open_decisions,
            report.attention.open_alerts
        ));
    }
    out.push_str(&format!(
        "Mesh: {}/{} nodes online | {} projects | {} swarms | {} active / {} retired agents\n",
        report.nodes_online,
        report.nodes_total,
        report.projects_total,
        report.swarms_total,
        report.active_agents_total,
        report.retired_agents_total
    ));
    for node in &report.nodes {
        let state = if node.online { "online" } else { "offline" };
        let local_tag = if node.is_local { " (local)" } else { "" };
        out.push_str(&format!(
            "  - {} [{}] {}{}  projects={} swarms={} agents={}/{} sessions={}\n",
            node.label,
            node.trust_tier,
            state,
            local_tag,
            node.projects_count,
            node.swarms_count,
            node.active_agents,
            node.retired_agents,
            node.sessions_count
        ));
    }
    if !report.swarms.is_empty() {
        out.push_str("Swarms:\n");
        for sw in &report.swarms {
            let proj = sw.project.as_deref().unwrap_or("-");
            out.push_str(&format!(
                "  - {} ({}) [node={} project={}] agents={} active / {} retired\n",
                sw.swarm_id, sw.title, sw.node_label, proj, sw.active_agents, sw.retired_agents
            ));
        }
    }
    if report.reflection.available {
        out.push_str(&format!(
            "Reflection: {}/{} projects enabled | audited={} reflections={} (nothing_notable={}, defects={})\n",
            report.reflection.enabled_projects,
            report.reflection.total_projects,
            report.reflection.sessions_audited,
            report.reflection.reflections_total,
            report.reflection.nothing_notable,
            report.reflection.defects_flagged
        ));
    } else {
        out.push_str(&format!(
            "Reflection: {}/{} projects enabled | telemetry unavailable\n",
            report.reflection.enabled_projects, report.reflection.total_projects
        ));
    }
    if !report.remote_flywheel.is_empty() {
        out.push_str("Remote Flywheel:\n");
        for rf in &report.remote_flywheel {
            if rf.reflection.available {
                out.push_str(&format!(
                    "  - {}: audited={} reflections={} (nothing_notable={}, defects={})\n",
                    rf.label,
                    rf.reflection.sessions_audited,
                    rf.reflection.reflections_total,
                    rf.reflection.nothing_notable,
                    rf.reflection.defects_flagged
                ));
            } else {
                out.push_str(&format!("  - {}: telemetry unavailable\n", rf.label));
            }
        }
    }
    if !report.budgets.is_empty() {
        out.push_str("Budgets:\n");
        for b in &report.budgets {
            let cap = b
                .local_cap_total
                .map(|c| format!("/{c}"))
                .unwrap_or_default();
            out.push_str(&format!(
                "  - {}: {} tokens (local={}{})\n",
                b.project, b.aggregate_spent_total, b.local_spent_total, cap
            ));
        }
    }
    out
}

/// Render a concise human summary for a single proxied remote node status report.
pub fn format_remote_status_report(report: &RemoteNodeStatusReport) -> String {
    let mut out = String::new();
    let drain_badge = if report.daemon.draining {
        " draining"
    } else {
        ""
    };
    out.push_str(&format!(
        "epsilon status (node: {} [{}] | pid={} model={} relay={} turns={} tasks={}{})\n",
        report.label,
        report.peer_id,
        report.daemon.pid,
        report.daemon.default_model,
        report.daemon.iroh_relay_mode,
        report.daemon.active_turns,
        report.daemon.running_tasks,
        drain_badge
    ));
    out.push_str(&format!(
        "Summary: {} projects ({} reflection-enabled) | {} swarms | {} active / {} retired agents | {} sessions\n",
        report.projects_total,
        report.reflection_enabled_projects,
        report.swarms_total,
        report.active_agents_total,
        report.retired_agents_total,
        report.daemon.sessions_count
    ));
    if let Some(ref att) = report.attention {
        if att.has_projection {
            out.push_str(&format!(
                "Attention: {} open ({} needs_approval, {} questions, {} alerts_and_updates, {} snoozed)\n",
                att.total_pending,
                att.needs_approval,
                att.questions,
                att.alerts_and_updates,
                att.snoozed
            ));
        } else {
            out.push_str(&format!(
                "Attention: {} open ({} approvals, {} cards, {} decisions, {} alerts)\n",
                att.total_pending,
                att.pending_approvals,
                att.open_cards,
                att.open_decisions,
                att.open_alerts
            ));
        }
    }
    if !report.swarms.is_empty() {
        out.push_str("Swarms:\n");
        for sw in &report.swarms {
            let proj = sw.project.as_deref().unwrap_or("-");
            out.push_str(&format!(
                "  - {} ({}) [project={}] agents={} active / {} retired\n",
                sw.swarm_id, sw.title, proj, sw.active_agents, sw.retired_agents
            ));
        }
    }
    if let Some(ref refl) = report.reflection {
        if refl.available {
            out.push_str(&format!(
                "Reflection: {}/{} projects enabled | audited={} reflections={} (nothing_notable={}, defects={})\n",
                refl.enabled_projects,
                refl.total_projects,
                refl.sessions_audited,
                refl.reflections_total,
                refl.nothing_notable,
                refl.defects_flagged
            ));
        } else {
            out.push_str(&format!(
                "Reflection: {}/{} projects enabled | telemetry unavailable\n",
                refl.enabled_projects, refl.total_projects
            ));
        }
    }
    out
}

/// Execute `epsilon status [--all-nodes] [--json]` (with optional global `--node <label|peer>`).
pub async fn run_status_command(
    client: &RpcClient,
    node_selector: Option<&str>,
    args: StatusArgs,
) -> CliResult<()> {
    if let Some(selector) = node_selector {
        let snapshot = fetch_gateway_snapshot(client, false).await?;
        match resolve_node_target(selector, &snapshot)? {
            ResolvedNodeTarget::Local => {}
            ResolvedNodeTarget::Remote { peer_id, label } => {
                let daemon_info = call_proxy_rpc(
                    client,
                    &peer_id,
                    ReadOnlyProxyMethod::DaemonInfo.as_method_name(),
                    json!({}),
                )
                .await?;
                let projects_val = call_proxy_rpc(
                    client,
                    &peer_id,
                    ReadOnlyProxyMethod::ProjectList.as_method_name(),
                    json!({}),
                )
                .await?;
                let swarms_val = call_proxy_rpc(
                    client,
                    &peer_id,
                    ReadOnlyProxyMethod::SwarmList.as_method_name(),
                    json!({}),
                )
                .await?;

                let projects: Vec<ProjectRecord> = projects_val
                    .get("projects")
                    .cloned()
                    .and_then(|v| serde_json::from_value(v).ok())
                    .unwrap_or_default();
                let rosters: Vec<SwarmRoster> = swarms_val
                    .get("swarms")
                    .cloned()
                    .and_then(|v| serde_json::from_value(v).ok())
                    .unwrap_or_default();

                // Best-effort remote inbox.list & telemetry.status (gracefully falls back on older peers).
                let remote_attention = call_proxy_rpc(
                    client,
                    &peer_id,
                    ReadOnlyProxyMethod::InboxList.as_method_name(),
                    json!({ "pending_only": true, "include_snoozed": true }),
                )
                .await
                .ok()
                .map(|val| AttentionSummary::from_inbox_value(&val));

                let remote_flywheel = call_proxy_rpc(
                    client,
                    &peer_id,
                    ReadOnlyProxyMethod::TelemetryStatus.as_method_name(),
                    json!({}),
                )
                .await
                .ok()
                .and_then(|val| {
                    val.get("status")
                        .cloned()
                        .and_then(|s| serde_json::from_value::<FlywheelHealthStatus>(s).ok())
                });

                let mut report =
                    build_remote_status_report(peer_id, label, &daemon_info, &projects, &rosters);
                report.attention = remote_attention;
                if let Some(st) = remote_flywheel {
                    report.reflection = Some(reflection_summary_from_flywheel(
                        &st,
                        report.reflection_enabled_projects,
                        report.projects_total,
                    ));
                }
                if args.json {
                    print_json(&serde_json::to_value(&report)?)?;
                } else {
                    print!("{}", format_remote_status_report(&report));
                }
                return Ok(());
            }
        }
    }

    let snapshot = fetch_gateway_snapshot(client, args.all_nodes).await?;
    let inbox_val = client
        .call(
            ReadOnlyProxyMethod::InboxList.as_method_name(),
            json!({
                "pending_only": true,
                "include_remote": true,
                "include_snoozed": true,
            }),
        )
        .await?;
    let daemon_info = client
        .call(ReadOnlyProxyMethod::DaemonInfo.as_method_name(), json!({}))
        .await?;
    let local_flywheel: Option<FlywheelHealthStatus> = match client
        .call(
            ReadOnlyProxyMethod::TelemetryStatus.as_method_name(),
            json!({}),
        )
        .await
    {
        Ok(val) => val
            .get("status")
            .cloned()
            .and_then(|s| serde_json::from_value::<FlywheelHealthStatus>(s).ok()),
        Err(_) => None,
    };

    let mut remote_flywheel = Vec::new();
    if args.all_nodes {
        for node in &snapshot.nodes {
            if node.is_local || node.peer_id == snapshot.local_peer_id || !node.online {
                continue;
            }
            let enabled_projects = node
                .projects
                .iter()
                .filter(|p| p.reflection_policy != ReflectionPolicy::Off)
                .count();
            let total_projects = node.projects.len();
            if let Ok(val) = call_proxy_rpc(
                client,
                &node.peer_id,
                ReadOnlyProxyMethod::TelemetryStatus.as_method_name(),
                json!({}),
            )
            .await
                && let Some(st) = val
                    .get("status")
                    .cloned()
                    .and_then(|s| serde_json::from_value::<FlywheelHealthStatus>(s).ok())
            {
                remote_flywheel.push(RemoteFlywheelSummary {
                    peer_id: node.peer_id.clone(),
                    label: node.label.clone(),
                    reflection: reflection_summary_from_flywheel(
                        &st,
                        enabled_projects,
                        total_projects,
                    ),
                });
            }
        }
    }

    let report = build_status_report_with_flywheel(
        args.all_nodes,
        &daemon_info,
        &snapshot,
        &inbox_val,
        local_flywheel.as_ref(),
        remote_flywheel,
    );
    if args.json {
        print_json(&serde_json::to_value(&report)?)?;
    } else {
        print!("{}", format_status_report(&report));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use epsilon_proto::{
        ModelConfig, NodeCapabilities, ProjectSlug, SessionId, SwarmId, SwarmMember, WorkspaceMode,
    };

    use super::*;

    fn sample_roster(
        swarm_id: &str,
        title: &str,
        project: Option<&str>,
        states: &[(&str, MemberState)],
    ) -> SwarmRoster {
        let mut members = BTreeMap::new();
        for (idx, (name, state)) in states.iter().enumerate() {
            members.insert(
                (*name).to_owned(),
                SwarmMember {
                    name: (*name).to_owned(),
                    session_id: SessionId::from(format!("sess-{swarm_id}-{idx}")),
                    state: *state,
                    model: ModelConfig::new("gemini-3.1-pro-preview"),
                    workspace_mode: WorkspaceMode::Worktree,
                    workspace_path: format!("/tmp/{swarm_id}/{name}"),
                    branch: Some(format!("epsilon/{name}")),
                    spawned_by: None,
                    parent: None,
                    depth: 0,
                    last_board_seq: 0,
                    host_peer: None,
                },
            );
        }
        SwarmRoster {
            swarm_id: SwarmId::from(swarm_id),
            title: title.to_owned(),
            base_repo_path: format!("/tmp/{swarm_id}"),
            project: project.map(ProjectSlug::from),
            members,
            stall_timeout_ms: None,
            created_at_ms: 100,
        }
    }

    fn sample_project(slug: &str, policy: ReflectionPolicy) -> ProjectRecord {
        ProjectRecord {
            slug: ProjectSlug::from(slug),
            title: slug.to_owned(),
            repo_path: format!("/tmp/{slug}"),
            canonical_git_remote: None,
            default_model: None,
            token_budget: None,
            mcp_config_path: None,
            skills_paths: vec![],
            reflection_policy: policy,
            created_at_ms: 100,
            updated_at_ms: 100,
        }
    }

    fn sample_snapshot() -> MeshGatewaySnapshot {
        let local_peer = PeerId::from("a".repeat(64));
        let remote_gpu = PeerId::from("b".repeat(64));
        let remote_mac = PeerId::from("c".repeat(64));
        MeshGatewaySnapshot {
            local_peer_id: local_peer.clone(),
            nodes: vec![
                GatewayNodeSnapshot {
                    peer_id: local_peer,
                    label: "home-server".to_owned(),
                    trust_tier: NodeTrustTier::OwnerDevice,
                    is_local: true,
                    online: true,
                    capabilities: NodeCapabilities::default(),
                    projects: vec![
                        sample_project("epsilon", ReflectionPolicy::OnAnomaly),
                        sample_project("sandbox", ReflectionPolicy::Off),
                    ],
                    swarms: vec![sample_roster(
                        "self-host",
                        "Self Host",
                        Some("epsilon"),
                        &[
                            ("coordinator", MemberState::Waiting),
                            ("maker-1", MemberState::Working),
                            ("maker-old", MemberState::Killed),
                        ],
                    )],
                    sessions: vec![json!({"session_id": "s1"})],
                    last_refreshed_ms: Some(1_000),
                    health_state: None,
                    transport_path: Default::default(),
                    rtt_ms: None,
                    active_addr: None,
                    daemon_version: None,
                    protocol_version: None,
                    cert_expires_at_ms: None,
                    last_error_code: None,
                    last_error: None,
                },
                GatewayNodeSnapshot {
                    peer_id: remote_gpu,
                    label: "gpu-box".to_owned(),
                    trust_tier: NodeTrustTier::DevServer,
                    is_local: false,
                    online: true,
                    capabilities: NodeCapabilities::default(),
                    projects: vec![sample_project("ml-lab", ReflectionPolicy::Always)],
                    swarms: vec![sample_roster(
                        "sw-train",
                        "Training",
                        Some("ml-lab"),
                        &[
                            ("coordinator", MemberState::Working),
                            ("trainer", MemberState::Stopped),
                        ],
                    )],
                    sessions: vec![],
                    last_refreshed_ms: Some(1_000),
                    health_state: None,
                    transport_path: Default::default(),
                    rtt_ms: None,
                    active_addr: None,
                    daemon_version: None,
                    protocol_version: None,
                    cert_expires_at_ms: None,
                    last_error_code: None,
                    last_error: None,
                },
                GatewayNodeSnapshot {
                    peer_id: remote_mac,
                    label: "laptop".to_owned(),
                    trust_tier: NodeTrustTier::OwnerDevice,
                    is_local: false,
                    online: false,
                    capabilities: NodeCapabilities::default(),
                    projects: vec![],
                    swarms: vec![],
                    sessions: vec![],
                    last_refreshed_ms: None,
                    health_state: None,
                    transport_path: Default::default(),
                    rtt_ms: None,
                    active_addr: None,
                    daemon_version: None,
                    protocol_version: None,
                    cert_expires_at_ms: None,
                    last_error_code: None,
                    last_error: None,
                },
            ],
            budgets: vec![CrossNodeBudgetSummary {
                project: ProjectSlug::from("epsilon"),
                local_spent_total: 12_000,
                local_cap_total: Some(100_000),
                aggregate_spent_total: 15_000,
                per_node: vec![],
            }],
            pending_approvals_count: 1,
        }
    }

    #[test]
    fn resolve_node_target_handles_peer_id_label_local_unknown_and_ambiguous() {
        let mut snap = sample_snapshot();
        let gpu_peer = PeerId::from("b".repeat(64));

        // Exact PeerId match (remote and local).
        assert_eq!(
            resolve_node_target(gpu_peer.as_str(), &snap).unwrap(),
            ResolvedNodeTarget::Remote {
                peer_id: gpu_peer.clone(),
                label: "gpu-box".to_owned(),
            }
        );
        assert_eq!(
            resolve_node_target(&"a".repeat(64), &snap).unwrap(),
            ResolvedNodeTarget::Local
        );

        // Case-insensitive exact label match.
        assert_eq!(
            resolve_node_target("GPU-BOX", &snap).unwrap(),
            ResolvedNodeTarget::Remote {
                peer_id: gpu_peer,
                label: "gpu-box".to_owned(),
            }
        );
        assert_eq!(
            resolve_node_target("Home-Server", &snap).unwrap(),
            ResolvedNodeTarget::Local
        );

        // Unknown node fails closed listing known nodes.
        let unknown_err = resolve_node_target("missing-box", &snap)
            .expect_err("unknown node must fail closed")
            .to_string();
        assert!(unknown_err.contains("unknown node 'missing-box'"));
        assert!(unknown_err.contains("gpu-box"));
        assert!(unknown_err.contains("home-server"));

        // Duplicate label fails closed listing both (label, peer_id) pairs.
        snap.nodes.push(GatewayNodeSnapshot {
            peer_id: PeerId::from("d".repeat(64)),
            label: "gpu-box".to_owned(),
            trust_tier: NodeTrustTier::DevServer,
            is_local: false,
            online: true,
            capabilities: NodeCapabilities::default(),
            projects: vec![],
            swarms: vec![],
            sessions: vec![],
            last_refreshed_ms: None,
            health_state: None,
            transport_path: Default::default(),
            rtt_ms: None,
            active_addr: None,
            daemon_version: None,
            protocol_version: None,
            cert_expires_at_ms: None,
            last_error_code: None,
            last_error: None,
        });
        let ambig_err = resolve_node_target("gpu-box", &snap)
            .expect_err("duplicate label must fail closed")
            .to_string();
        assert!(ambig_err.contains("ambiguous node label 'gpu-box'"));
        assert!(ambig_err.contains(&"b".repeat(64)));
        assert!(ambig_err.contains(&"d".repeat(64)));
    }

    #[test]
    fn resolve_remote_swarm_host_handles_zero_unique_and_ambiguous() {
        let mut snap = sample_snapshot();

        assert_eq!(
            resolve_remote_swarm_host("sw-missing", &snap),
            AutoSwarmNodeResolution::NotFound
        );
        // Local-only swarm is ignored by remote auto-resolution.
        assert_eq!(
            resolve_remote_swarm_host("self-host", &snap),
            AutoSwarmNodeResolution::NotFound
        );
        // Exactly 1 remote host -> UniqueRemote.
        assert_eq!(
            resolve_remote_swarm_host("sw-train", &snap),
            AutoSwarmNodeResolution::UniqueRemote {
                peer_id: PeerId::from("b".repeat(64)),
                label: "gpu-box".to_owned(),
            }
        );

        // Duplicate swarm on a second remote node -> Ambiguous fail-closed.
        snap.nodes[2].swarms.push(sample_roster(
            "sw-train",
            "Training Copy",
            Some("ml-lab"),
            &[("coordinator", MemberState::Waiting)],
        ));
        match resolve_remote_swarm_host("sw-train", &snap) {
            AutoSwarmNodeResolution::Ambiguous(hosts) => {
                assert_eq!(hosts.len(), 2);
                assert_eq!(hosts[0].0, "gpu-box");
                assert_eq!(hosts[1].0, "laptop");
            }
            other => panic!("expected Ambiguous, got {other:?}"),
        }
    }

    #[test]
    fn status_report_formats_human_and_json_deterministically() {
        let snap = sample_snapshot();
        let daemon_info = json!({
            "pid": 4242,
            "default_model": "gemini-3.1-pro-preview",
            "model_configured": true,
            "draining": false,
            "active_turns": 2,
            "running_tasks": 1,
            "sessions_count": 4,
            "swarms_count": 1,
            "tasks_count": 2,
            "schedules_count": 1,
            "iroh_relay_mode": "default"
        });
        let inbox = json!({
            "pending_count": 1,
            "open_cards_count": 2,
            "open_decisions_count": 3,
            "open_alerts_count": 1
        });
        let digest = SynthesisDigest {
            total_sessions: 10,
            anomalous_sessions: 2,
            total_reflections: 4,
            nothing_notable_count: 3,
            defects_found_count: 1,
            total_tool_errors: 0,
            total_repeated_failed_cmds: 0,
            total_sleep_calls: 0,
            avg_cache_hit_ratio: 0.85,
            recurring_categories: vec![],
            suggested_focus: vec![],
        };

        let report = build_status_report(true, &daemon_info, &snap, &inbox, Some(&digest));
        assert_eq!(report.nodes_total, 3);
        assert_eq!(report.nodes_online, 2);
        assert_eq!(report.nodes_offline, 1);
        assert_eq!(report.projects_total, 3);
        assert_eq!(report.swarms_total, 2);
        assert_eq!(report.active_agents_total, 3);
        assert_eq!(report.retired_agents_total, 2);
        assert_eq!(report.attention.total_pending, 7);
        assert_eq!(report.reflection.enabled_projects, 2);
        assert_eq!(report.reflection.defects_flagged, 1);

        let rendered = format_status_report(&report);
        assert!(rendered.contains("epsilon status (local: home-server | pid=4242"));
        assert!(
            rendered.contains("Attention: 7 open (1 approvals, 2 cards, 3 decisions, 1 alerts)")
        );
        assert!(rendered.contains(
            "Mesh: 2/3 nodes online | 3 projects | 2 swarms | 3 active / 2 retired agents"
        ));
        assert!(rendered.contains("Reflection: 2/3 projects enabled | audited=10 reflections=4 (nothing_notable=3, defects=1)"));
        assert!(rendered.contains("epsilon: 15000 tokens (local=12000/100000)"));

        let json_val = serde_json::to_value(&report).expect("serialize status report");
        assert_eq!(json_val["daemon"]["pid"], 4242);
        assert_eq!(json_val["attention"]["total_pending"], 7);
        assert_eq!(json_val["reflection"]["nothing_notable"], 3);
    }

    #[test]
    fn daemon_info_summary_extracts_model_from_model_config_object_and_string() {
        let obj_info = json!({
            "pid": 9001,
            "default_model": ModelConfig::new("gemini-4-neon"),
            "model_configured": true,
            "iroh_relay_mode": "public",
        });
        let from_obj = DaemonInfoSummary::from_value(&obj_info);
        assert_eq!(from_obj.default_model, "gemini-4-neon");
        assert_eq!(from_obj.pid, 9001);
        assert!(from_obj.model_configured);

        let str_info = json!({
            "pid": 9002,
            "default_model": "gemini-3.1-pro-preview",
        });
        let from_str = DaemonInfoSummary::from_value(&str_info);
        assert_eq!(from_str.default_model, "gemini-3.1-pro-preview");
    }
}
