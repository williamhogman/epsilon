//! Bird's-eye `epsilon status` command, mesh transport telemetry formatting, and node selector
//! resolution helpers (`[D83]`, `OPP-07`, `PR-08`, ADR 0021, ADR 0024).

use std::collections::{BTreeMap, BTreeSet};

use clap::Args;
use epsilon_daemon::RpcClient;
use epsilon_proto::reflection::FlywheelHealthStatus;
use epsilon_proto::{
    AgentLifecycleState, AgentRecord, CrossNodeBudgetSummary, GatewayNodeSnapshot,
    InboxProjectionSnapshot, MemberState, MeshErrorKind, MeshGatewaySnapshot, MeshRelaySummary,
    NodeHealthState, NodeTrustTier, PeerId, ReflectionPolicy, SessionId, TransportPath,
};
use epsilon_tui::ConnectionTarget;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::commands::{CliError, CliResult, print_json};
use crate::transport::{ConnectedDaemon, TargetSource};

/// Arguments for `epsilon status`.
#[derive(Debug, Args, Default)]
pub struct StatusArgs {
    /// Refresh remote paired nodes over the Personal Mesh before rendering status.
    #[arg(long)]
    pub all_nodes: bool,
    /// Summarize status, attention items, and memory across the agent tree (alias: `epsilon digest`).
    #[arg(long, conflicts_with = "doctor")]
    pub digest: bool,
    /// Run read-only diagnostics across daemon, credentials, git worktrees, mesh, and WebUI (alias: `epsilon doctor`).
    #[arg(long, conflicts_with_all = ["digest", "all_nodes"])]
    pub doctor: bool,
}

/// Resolved execution target for a node selector against a [`MeshGatewaySnapshot`].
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

/// Format a transport path + optional RTT as a crisp table cell (`local socket`,
/// `direct QUIC 3ms`, `relay 38ms`, or `unreachable`, ADR 0024).
pub fn format_transport_cell(path: TransportPath, rtt_ms: Option<u32>, online: bool) -> String {
    match (path, rtt_ms) {
        (TransportPath::Local, _) => "local socket".to_owned(),
        (TransportPath::DirectQuic, Some(ms)) => format!("direct QUIC {ms}ms"),
        (TransportPath::DirectQuic, None) => "direct QUIC".to_owned(),
        (TransportPath::Relay, Some(ms)) => format!("relay {ms}ms"),
        (TransportPath::Relay, None) => "relay".to_owned(),
        (TransportPath::Unreachable, _) => "unreachable".to_owned(),
        (TransportPath::Unknown, Some(ms)) => format!("unknown {ms}ms"),
        (TransportPath::Unknown, None) => {
            if online {
                "unknown".to_owned()
            } else {
                "unreachable".to_owned()
            }
        }
    }
}

/// Format a concise target header banner for human output when connected to a remote node
/// (including the `$EPSILON_NODE` escape hint when targeted via env; never emitted in `--json`,
/// ADR 0024).
pub fn format_target_banner(target: &ConnectionTarget, source: TargetSource) -> Option<String> {
    match target {
        ConnectionTarget::Local => None,
        ConnectionTarget::Mesh {
            label,
            peer_id,
            transport_path,
            rtt_ms,
        } => {
            let name = if label.trim().is_empty() {
                peer_id.as_str()
            } else {
                label.trim()
            };
            let transport = format_transport_cell(*transport_path, *rtt_ms, true);
            let env_hint = if source == TargetSource::EnvVar {
                " (from EPSILON_NODE; pass --local for this machine)"
            } else {
                ""
            };
            Some(format!("Target: mesh:{name} ({transport}){env_hint}\n"))
        }
        ConnectionTarget::Ssh(host) => Some(format!("Target: ssh:{host}\n")),
    }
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

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DaemonInfoSummary {
    pub pid: u64,
    pub default_model: String,
    pub model_configured: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub model_auth_error: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub gemini_configured: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub openai_configured: Option<bool>,
    pub draining: bool,
    pub active_turns: u64,
    pub running_tasks: u64,
    pub sessions_count: u64,
    pub swarms_count: u64,
    pub tasks_count: u64,
    pub schedules_count: u64,
    pub iroh_relay_mode: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub version: Option<String>,
}

impl DaemonInfoSummary {
    pub fn from_value(val: &Value) -> Self {
        let providers = val.get("providers");
        Self {
            pid: val.get("pid").and_then(Value::as_u64).unwrap_or(0),
            default_model: val
                .get("default_model_name")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .or_else(|| {
                    val.get("default_model").and_then(|v| {
                        v.as_str()
                            .or_else(|| v.get("model").and_then(Value::as_str))
                            .map(str::trim)
                            .filter(|s| !s.is_empty())
                    })
                })
                .unwrap_or("unknown")
                .to_owned(),
            model_configured: val
                .get("model_configured")
                .and_then(Value::as_bool)
                .unwrap_or(false),
            model_auth_error: val
                .get("model_auth_error")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_owned),
            gemini_configured: providers
                .and_then(|p| p.get("gemini"))
                .and_then(|g| g.get("configured"))
                .and_then(Value::as_bool),
            openai_configured: providers
                .and_then(|p| p.get("openai"))
                .and_then(|o| o.get("configured"))
                .and_then(Value::as_bool),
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
            version: val
                .get("version")
                .and_then(Value::as_str)
                .map(str::to_owned),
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

/// Active members by roster state (ADR 0007), independent of daemon turn counts.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ActiveRosterCounts {
    pub working: usize,
    pub waiting: usize,
}

impl ActiveRosterCounts {
    fn total(self) -> usize {
        self.working + self.waiting
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StatusNodeSummary {
    pub peer_id: PeerId,
    pub label: String,
    pub trust_tier: NodeTrustTier,
    pub is_local: bool,
    pub online: bool,
    #[serde(default)]
    pub health_state: NodeHealthState,
    #[serde(default)]
    pub transport_path: TransportPath,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rtt_ms: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub active_addr: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub daemon_version: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub protocol_version: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cert_expires_at_ms: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_error_code: Option<MeshErrorKind>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_error: Option<String>,
    pub projects_count: usize,
    pub swarms_count: usize,
    pub active_agents: usize,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub active_roster: Option<ActiveRosterCounts>,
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
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub active_roster: Option<ActiveRosterCounts>,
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
    pub tool_errors: u32,
    pub in_flight_reflectors: u32,
}

/// Per-remote-node flywheel health entry collected via `/epsilon/rpc/1` (`telemetry.status`).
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
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub active_roster: Option<ActiveRosterCounts>,
    pub retired_agents_total: usize,
    pub nodes: Vec<StatusNodeSummary>,
    pub swarms: Vec<StatusSwarmSummary>,
    pub budgets: Vec<CrossNodeBudgetSummary>,
    pub reflection: ReflectionHealthSummary,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub remote_flywheel: Vec<RemoteFlywheelSummary>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub relay: Option<MeshRelaySummary>,
}

fn count_agents(states: impl Iterator<Item = MemberState>) -> (ActiveRosterCounts, usize) {
    let mut active = ActiveRosterCounts::default();
    let mut retired = 0;
    for state in states {
        match state {
            MemberState::Working => active.working += 1,
            MemberState::Waiting => active.waiting += 1,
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
    flywheel: Option<&FlywheelHealthStatus>,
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

    // Collect authoritative (locally hosted, `host_peer.is_none()`) sessions across all nodes and
    // deduplicate logical workers by `session_id` (preferring authoritative host state over proxies)
    // so a proxy and its remote Worker are never counted twice in aggregate totals (`MESH-03`).
    let mut authoritative_sessions: BTreeSet<SessionId> = BTreeSet::new();
    let mut dedup_agents: BTreeMap<SessionId, (bool, MemberState)> = BTreeMap::new();
    for node in &snapshot.nodes {
        for roster in &node.swarms {
            for member in roster.members.values() {
                let is_authoritative = member.host_peer.is_none();
                if is_authoritative {
                    authoritative_sessions.insert(member.session_id.clone());
                }
                match dedup_agents.get_mut(&member.session_id) {
                    Some((existing_auth, existing_state)) => {
                        if is_authoritative && !*existing_auth {
                            *existing_auth = true;
                            *existing_state = member.state;
                        }
                    }
                    None => {
                        dedup_agents
                            .insert(member.session_id.clone(), (is_authoritative, member.state));
                    }
                }
            }
        }
    }
    let (mesh_active, retired_agents_total) =
        count_agents(dedup_agents.into_values().map(|(_, state)| state));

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

        let mut node_active = ActiveRosterCounts::default();
        let mut node_retired = 0;
        for roster in &node.swarms {
            // Count a proxy only when the host record is absent from the snapshot (`MESH-03`).
            let states = roster
                .members
                .values()
                .filter(|member| {
                    member.host_peer.is_none()
                        || !authoritative_sessions.contains(&member.session_id)
                })
                .map(|member| member.state);
            let (active, retired) = count_agents(states);
            node_active.working += active.working;
            node_active.waiting += active.waiting;
            node_retired += retired;
            swarms.push(StatusSwarmSummary {
                swarm_id: roster.swarm_id.0.clone(),
                title: roster.title.clone(),
                node_label: node.label.clone(),
                project: roster.project.as_ref().map(|p| p.as_str().to_owned()),
                active_agents: active.total(),
                active_roster: Some(active),
                retired_agents: retired,
                total_members: roster.members.len(),
            });
        }
        swarms_total += node.swarms.len();

        let health_state = node.health_state.unwrap_or(if node.online {
            NodeHealthState::Online
        } else {
            NodeHealthState::Offline
        });
        let transport_path = if node.is_local && node.transport_path == TransportPath::Unknown {
            TransportPath::Local
        } else if !node.online && node.transport_path == TransportPath::Unknown {
            TransportPath::Unreachable
        } else {
            node.transport_path
        };
        let daemon_version = node
            .daemon_version
            .clone()
            .or_else(|| node.is_local.then(|| daemon.version.clone()).flatten());

        nodes.push(StatusNodeSummary {
            peer_id: node.peer_id.clone(),
            label: node.label.clone(),
            trust_tier: node.trust_tier,
            is_local: node.is_local,
            online: node.online,
            health_state,
            transport_path,
            rtt_ms: node.rtt_ms,
            active_addr: node.active_addr.clone(),
            daemon_version,
            protocol_version: node.protocol_version,
            cert_expires_at_ms: node.cert_expires_at_ms,
            last_error_code: node.last_error_code,
            last_error: node.last_error.clone(),
            projects_count: node.projects.len(),
            swarms_count: node.swarms.len(),
            active_agents: node_active.total(),
            // Legacy snapshots default a missing swarms list to empty.
            active_roster: (!node.swarms.is_empty()).then_some(node_active),
            retired_agents: node_retired,
            sessions_count: node.sessions.len(),
        });
    }

    swarms.sort_by(|a, b| {
        a.node_label
            .cmp(&b.node_label)
            .then_with(|| a.swarm_id.cmp(&b.swarm_id))
    });

    let reflection = match flywheel {
        Some(st) => {
            reflection_summary_from_flywheel(st, reflection_enabled_projects, projects_total)
        }
        None => ReflectionHealthSummary {
            available: false,
            enabled_projects: reflection_enabled_projects,
            total_projects: projects_total,
            sessions_audited: 0,
            anomalous_sessions: 0,
            tool_errors: 0,
            in_flight_reflectors: 0,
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
        active_agents_total: mesh_active.total(),
        active_roster: (swarms_total > 0).then_some(mesh_active),
        retired_agents_total,
        nodes,
        swarms,
        budgets: snapshot.budgets.clone(),
        reflection,
        remote_flywheel: Vec::new(),
        relay: snapshot.relay.clone(),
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
        tool_errors: status.total_tool_errors,
        in_flight_reflectors: status.in_flight_reflectors,
    }
}

/// Pure deterministic constructor for [`StatusReport`] backed by read-only `telemetry.status`
/// (`telemetry.status` over `/epsilon/rpc/1`) for local and remote nodes (`OPP-12`, ADR 0021).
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

/// Merge all live unified [`AgentRecord`]s (Root CoS, Project leads, Solo sessions, and
/// tree-spawned children not present in legacy `SwarmRoster` snapshots) into a [`StatusReport`]
/// without double-counting swarm members already tracked by `session_id`.
pub fn apply_live_agent_tree_counts(
    report: &mut StatusReport,
    snapshot: &MeshGatewaySnapshot,
    agents: &[AgentRecord],
) {
    if agents.is_empty() {
        return;
    }

    let mut seen_sessions: BTreeSet<SessionId> = BTreeSet::new();
    for node in &snapshot.nodes {
        for roster in &node.swarms {
            for member in roster.members.values() {
                seen_sessions.insert(member.session_id.clone());
            }
        }
    }

    let mut extra_active = ActiveRosterCounts::default();
    let mut extra_retired = 0usize;
    let mut per_node_active: BTreeMap<PeerId, ActiveRosterCounts> = BTreeMap::new();
    let mut per_node_retired: BTreeMap<PeerId, usize> = BTreeMap::new();

    for agent in agents {
        if !seen_sessions.insert(agent.session_id.clone()) {
            continue;
        }
        let owner_peer = agent
            .host_peer
            .as_ref()
            .filter(|peer| report.nodes.iter().any(|n| &n.peer_id == *peer))
            .cloned()
            .unwrap_or_else(|| report.local_peer_id.clone());

        match agent.state {
            AgentLifecycleState::Working
            | AgentLifecycleState::Streaming
            | AgentLifecycleState::RunningTool
            | AgentLifecycleState::Compacting => {
                extra_active.working += 1;
                per_node_active.entry(owner_peer).or_default().working += 1;
            }
            AgentLifecycleState::Idle | AgentLifecycleState::Waiting => {
                extra_active.waiting += 1;
                per_node_active.entry(owner_peer).or_default().waiting += 1;
            }
            AgentLifecycleState::Stopped | AgentLifecycleState::Killed => {
                extra_retired += 1;
                *per_node_retired.entry(owner_peer).or_insert(0) += 1;
            }
        }
    }

    if extra_active.total() == 0 && extra_retired == 0 {
        return;
    }

    report.active_agents_total += extra_active.total();
    report.retired_agents_total += extra_retired;
    if extra_active.total() > 0 {
        let mut total_roster = report.active_roster.unwrap_or_default();
        total_roster.working += extra_active.working;
        total_roster.waiting += extra_active.waiting;
        report.active_roster = Some(total_roster);
    }

    for node in &mut report.nodes {
        if let Some(delta) = per_node_active.get(&node.peer_id) {
            node.active_agents += delta.total();
            let mut node_roster = node.active_roster.unwrap_or_default();
            node_roster.working += delta.working;
            node_roster.waiting += delta.waiting;
            node.active_roster = Some(node_roster);
        }
        if let Some(&retired_delta) = per_node_retired.get(&node.peer_id) {
            node.retired_agents += retired_delta;
        }
    }
}

fn format_active_roster(counts: Option<ActiveRosterCounts>) -> String {
    match counts {
        Some(ActiveRosterCounts { working, waiting }) => {
            format!(" | roster working={working} waiting={waiting}")
        }
        None => String::new(),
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
    let provider_summary = match (
        report.daemon.gemini_configured,
        report.daemon.openai_configured,
    ) {
        (Some(g), Some(o)) => Some(format!(
            "gemini: {}, openai: {}",
            if g { "ok" } else { "missing" },
            if o { "ok" } else { "missing" },
        )),
        (Some(g), None) => Some(format!("gemini: {}", if g { "ok" } else { "missing" })),
        (None, Some(o)) => Some(format!("openai: {}", if o { "ok" } else { "missing" })),
        (None, None) => None,
    };
    if !report.daemon.model_configured {
        match provider_summary {
            Some(summary) => out.push_str(&format!(
                "Auth: NOT CONFIGURED - run 'epsilon setup' ({summary})\n"
            )),
            None => out.push_str("Auth: NOT CONFIGURED - run 'epsilon setup'\n"),
        }
    } else if let Some(summary) = provider_summary {
        out.push_str(&format!("Auth: configured ({summary})\n"));
    }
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
        "Mesh: {}/{} nodes online | {} projects | {} swarms | {} active / {} retired agents{}\n",
        report.nodes_online,
        report.nodes_total,
        report.projects_total,
        report.swarms_total,
        report.active_agents_total,
        report.retired_agents_total,
        format_active_roster(report.active_roster)
    ));
    if !report.nodes.is_empty() {
        let rows: Vec<[String; 6]> = report
            .nodes
            .iter()
            .map(|node| {
                let node_name = if node.is_local {
                    format!("{} (local)", node.label)
                } else {
                    node.label.clone()
                };
                let tier = node.trust_tier.to_string();
                let status = node.health_state.as_str().to_owned();
                let transport =
                    format_transport_cell(node.transport_path, node.rtt_ms, node.online);
                let version = node.daemon_version.as_deref().unwrap_or("-").to_owned();
                let workload = match node.health_state {
                    NodeHealthState::Revoked => node
                        .last_error
                        .clone()
                        .unwrap_or_else(|| "revoked (re-pair via --ssh if needed)".to_owned()),
                    NodeHealthState::VersionSkew => format!(
                        "version skew: {}",
                        node.last_error.as_deref().unwrap_or("upgrade daemon")
                    ),
                    NodeHealthState::AuthDenied => format!(
                        "auth denied: {}",
                        node.last_error
                            .as_deref()
                            .unwrap_or("check peer cert/policy")
                    ),
                    _ if !node.online && node.last_error.is_some() => {
                        node.last_error.clone().unwrap_or_default()
                    }
                    _ => format!(
                        "projects={} swarms={} agents={}/{} sessions={}{}",
                        node.projects_count,
                        node.swarms_count,
                        node.active_agents,
                        node.retired_agents,
                        node.sessions_count,
                        format_active_roster(node.active_roster)
                    ),
                };
                [node_name, tier, status, transport, version, workload]
            })
            .collect();

        let headers = ["NODE", "TIER", "STATUS", "TRANSPORT", "VERSION", "WORKLOAD"];
        let mut widths = [
            headers[0].len(),
            headers[1].len(),
            headers[2].len(),
            headers[3].len(),
            headers[4].len(),
        ];
        for row in &rows {
            for idx in 0..5 {
                widths[idx] = widths[idx].max(row[idx].len());
            }
        }
        out.push_str(&format!(
            "  {:<w0$}  {:<w1$}  {:<w2$}  {:<w3$}  {:<w4$}  {}\n",
            headers[0],
            headers[1],
            headers[2],
            headers[3],
            headers[4],
            headers[5],
            w0 = widths[0],
            w1 = widths[1],
            w2 = widths[2],
            w3 = widths[3],
            w4 = widths[4],
        ));
        for row in &rows {
            out.push_str(&format!(
                "  {:<w0$}  {:<w1$}  {:<w2$}  {:<w3$}  {:<w4$}  {}\n",
                row[0],
                row[1],
                row[2],
                row[3],
                row[4],
                row[5],
                w0 = widths[0],
                w1 = widths[1],
                w2 = widths[2],
                w3 = widths[3],
                w4 = widths[4],
            ));
        }
    }
    if !report.swarms.is_empty() {
        out.push_str("Swarms:\n");
        for sw in &report.swarms {
            let proj = sw.project.as_deref().unwrap_or("-");
            out.push_str(&format!(
                "  - {} ({}) [node={} project={}] agents={} active / {} retired{}\n",
                sw.swarm_id,
                sw.title,
                sw.node_label,
                proj,
                sw.active_agents,
                sw.retired_agents,
                format_active_roster(sw.active_roster)
            ));
        }
    }
    if report.reflection.available {
        out.push_str(&format!(
            "Reflection: {}/{} projects enabled | audited={} anomalous={} (tool_errors={}, in_flight={})\n",
            report.reflection.enabled_projects,
            report.reflection.total_projects,
            report.reflection.sessions_audited,
            report.reflection.anomalous_sessions,
            report.reflection.tool_errors,
            report.reflection.in_flight_reflectors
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
                    "  - {}: audited={} anomalous={} (tool_errors={}, in_flight={})\n",
                    rf.label,
                    rf.reflection.sessions_audited,
                    rf.reflection.anomalous_sessions,
                    rf.reflection.tool_errors,
                    rf.reflection.in_flight_reflectors
                ));
            } else {
                out.push_str(&format!("  - {}: telemetry unavailable\n", rf.label));
            }
        }
    }
    if let Some(ref relay) = report.relay {
        let domain = relay.domain.as_deref().unwrap_or("-");
        let coords = if relay.coords.is_empty() {
            "-".to_owned()
        } else {
            relay.coords.join(", ")
        };
        let tunnels = if relay.relay_tunnels.is_empty() {
            "none".to_owned()
        } else {
            relay
                .relay_tunnels
                .iter()
                .map(|t| {
                    format!(
                        "{} ({})",
                        t.coord,
                        if t.connected {
                            "connected"
                        } else {
                            "connecting"
                        }
                    )
                })
                .collect::<Vec<_>>()
                .join(", ")
        };
        let pwa = relay.pwa_url.as_deref().unwrap_or("none");
        out.push_str(&format!(
            "Relay: domain={domain} | coords=[{coords}] | tunnels=[{tunnels}] | pwa={pwa}\n"
        ));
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

/// Render [`StatusReport`] with an optional remote target banner (`Target: mesh:<label> (...)`,
/// including `$EPSILON_NODE` hint when targeted via env; never used for `--json`, ADR 0024).
pub fn format_status_report_with_target(
    report: &StatusReport,
    target: &ConnectionTarget,
    source: TargetSource,
) -> String {
    let mut out = String::new();
    if let Some(banner) = format_target_banner(target, source) {
        out.push_str(&banner);
    }
    out.push_str(&format_status_report(report));
    out
}

/// Execute `epsilon status [--all-nodes] [--json]` over the unified [`ConnectedDaemon`]
/// transport (local UDS, spliced `/epsilon/rpc/1` QUIC, or SSH fallback, ADR 0024).
pub async fn run_status_command(
    conn: &ConnectedDaemon,
    args: StatusArgs,
    json_out: bool,
) -> CliResult<()> {
    let client = conn.client();
    let refresh_remote = args.all_nodes && !conn.is_remote();
    let snapshot = fetch_gateway_snapshot(client, refresh_remote).await?;
    let inbox_val = client
        .call(
            "inbox.list",
            json!({
                "pending_only": true,
                "include_remote": !conn.is_remote(),
                "include_snoozed": true,
            }),
        )
        .await?;
    let daemon_info = client.call("daemon.info", json!({})).await?;
    let local_flywheel: Option<FlywheelHealthStatus> =
        match client.call("telemetry.status", json!({})).await {
            Ok(val) => val
                .get("status")
                .cloned()
                .and_then(|s| serde_json::from_value::<FlywheelHealthStatus>(s).ok()),
            Err(_) => None,
        };

    let mut remote_flywheel = Vec::new();
    if refresh_remote {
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
            if let Ok(wrapped) = client
                .call(
                    "mesh.gateway.proxy",
                    json!({
                        "peer_id": node.peer_id,
                        "method": "telemetry.status",
                        "params": {},
                    }),
                )
                .await
                && let Some(st) = wrapped
                    .get("result")
                    .and_then(|r| r.get("status"))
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

    let live_agents: Vec<AgentRecord> = match client.call("agent.list", json!({})).await {
        Ok(val) => val
            .get("agents")
            .cloned()
            .and_then(|v| serde_json::from_value::<Vec<AgentRecord>>(v).ok())
            .unwrap_or_default(),
        Err(_) => Vec::new(),
    };

    let mut report = build_status_report_with_flywheel(
        refresh_remote,
        &daemon_info,
        &snapshot,
        &inbox_val,
        local_flywheel.as_ref(),
        remote_flywheel,
    );
    apply_live_agent_tree_counts(&mut report, &snapshot, &live_agents);
    if json_out {
        print_json(&serde_json::to_value(&report)?)?;
    } else {
        print!(
            "{}",
            format_status_report_with_target(&report, conn.target(), conn.source())
        );
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use epsilon_proto::{
        ModelConfig, NodeCapabilities, ProjectRecord, ProjectSlug, SessionId, SwarmId, SwarmMember,
        SwarmRoster, WorkspaceMode,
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
                    ephemeral: false,
                    dispatch_epoch: 0,
                    fault_counters: Default::default(),
                    disposition: None,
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
            archived: false,
            archived_at_ms: None,
        }
    }

    fn sample_project(slug: &str, policy: ReflectionPolicy) -> ProjectRecord {
        ProjectRecord {
            slug: ProjectSlug::from(slug),
            title: slug.to_owned(),
            repo_path: format!("/tmp/{slug}"),
            kind: epsilon_proto::ProjectKind::Repo,
            area_uuid: None,
            canonical_git_remote: None,
            default_model: None,
            token_budget: None,
            mcp_config_path: None,
            inherit_global_mcp: None,
            skills_paths: vec![],
            reflection_policy: policy,
            direnv_mode: None,
            cos: None,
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
                    cos_agents: Vec::new(),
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
                    cos_agents: Vec::new(),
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
                    cos_agents: Vec::new(),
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
            relay: None,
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
            cos_agents: Vec::new(),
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
        let fw = FlywheelHealthStatus {
            total_unique_sessions_audited: 10,
            anomalous_sessions: 2,
            total_tool_errors: 4,
            total_repeated_failed_cmds: 1,
            total_sleep_calls: 0,
            avg_cache_hit_ratio: Some(0.85),
            project_policies: BTreeMap::new(),
            auto_reflection_enabled: true,
            in_flight_reflectors: 1,
        };

        let report = build_status_report(true, &daemon_info, &snap, &inbox, Some(&fw));
        assert_eq!(report.nodes_total, 3);
        assert_eq!(report.nodes_online, 2);
        assert_eq!(report.nodes_offline, 1);
        assert_eq!(report.projects_total, 3);
        assert_eq!(report.swarms_total, 2);
        assert_eq!(report.active_agents_total, 3);
        assert_eq!(report.retired_agents_total, 2);
        assert_eq!(report.attention.total_pending, 7);
        assert_eq!(report.reflection.enabled_projects, 2);
        assert_eq!(report.reflection.anomalous_sessions, 2);

        let rendered = format_status_report(&report);
        assert!(rendered.contains("epsilon status (local: home-server | pid=4242"));
        assert!(
            rendered.contains("Attention: 7 open (1 approvals, 2 cards, 3 decisions, 1 alerts)")
        );
        assert!(rendered.contains(
            "Mesh: 2/3 nodes online | 3 projects | 2 swarms | 3 active / 2 retired agents"
        ));
        assert!(rendered.contains(
            "Reflection: 2/3 projects enabled | audited=10 anomalous=2 (tool_errors=4, in_flight=1)"
        ));
        assert!(rendered.contains("epsilon: 15000 tokens (local=12000/100000)"));

        let json_val = serde_json::to_value(&report).expect("serialize status report");
        assert_eq!(json_val["daemon"]["pid"], 4242);
        assert_eq!(json_val["attention"]["total_pending"], 7);
        assert_eq!(json_val["reflection"]["anomalous_sessions"], 2);
    }

    #[test]
    fn status_shows_all_waiting_roster_separately_from_turns() {
        let mut snap = sample_snapshot();
        snap.nodes.truncate(1);
        snap.nodes[0].swarms = vec![sample_roster(
            "sw",
            "Swarm",
            None,
            &[
                ("coordinator", MemberState::Waiting),
                ("worker", MemberState::Waiting),
            ],
        )];
        let report =
            build_status_report(false, &json!({"active_turns": 1}), &snap, &json!({}), None);
        let rendered = format_status_report(&report);
        assert!(rendered.contains("turns=1"));
        assert!(rendered.contains("2 active / 0 retired agents | roster working=0 waiting=2"));
        assert!(rendered.contains("agents=2/0 sessions=1 | roster working=0 waiting=2"));
        assert!(rendered.contains("agents=2 active / 0 retired | roster working=0 waiting=2"));
    }

    #[test]
    fn status_splits_mixed_rosters_across_swarms_and_nodes() {
        let mut snap = sample_snapshot();
        snap.nodes[0].swarms.push(sample_roster(
            "extra",
            "Extra",
            None,
            &[("coordinator", MemberState::Working)],
        ));
        let report = build_status_report(true, &json!({}), &snap, &json!({}), None);
        let rendered = format_status_report(&report);
        assert!(rendered.contains("4 active / 2 retired agents | roster working=3 waiting=1"));
        assert!(rendered.contains("agents=3/1 sessions=1 | roster working=2 waiting=1"));
        assert!(rendered.contains("agents=2 active / 1 retired | roster working=1 waiting=1"));
        assert!(rendered.contains("agents=1 active / 1 retired | roster working=1 waiting=0"));

        let value = serde_json::to_value(&report).unwrap();
        assert_eq!(value["active_agents_total"], 4);
        assert_eq!(value["retired_agents_total"], 2);
        assert_eq!(value["active_roster"], json!({"working": 3, "waiting": 1}));
        assert_eq!(
            value["nodes"][0]["active_roster"],
            json!({"working": 2, "waiting": 1})
        );
        assert_eq!(
            serde_json::from_value::<StatusReport>(value).unwrap(),
            report
        );
    }

    #[test]
    fn status_prefers_host_roster_state_in_either_node_order() {
        let mut snap = sample_snapshot();
        snap.nodes.truncate(2);
        let host = sample_roster("sw", "Swarm", None, &[("worker", MemberState::Waiting)]);
        let mut proxy = host.clone();
        let worker = proxy.members.get_mut("worker").unwrap();
        worker.host_peer = Some(snap.nodes[1].peer_id.clone());
        worker.state = MemberState::Working;
        snap.nodes[0].swarms = vec![proxy];
        snap.nodes[1].swarms = vec![host];

        for (proxy_index, host_index) in [(0, 1), (1, 0)] {
            let report = build_status_report(true, &json!({}), &snap, &json!({}), None);
            let waiting = Some(ActiveRosterCounts {
                working: 0,
                waiting: 1,
            });
            assert_eq!(report.active_roster, waiting);
            assert_eq!(report.nodes[host_index].active_roster, waiting);
            assert_eq!(
                report.nodes[proxy_index].active_roster,
                Some(ActiveRosterCounts::default())
            );
            for swarm in &report.swarms {
                let expected = if swarm.node_label == report.local_label {
                    Some(ActiveRosterCounts::default())
                } else {
                    waiting
                };
                assert_eq!(swarm.active_roster, expected);
                assert_eq!(swarm.total_members, 1);
            }
            snap.nodes.reverse();
        }

        snap.nodes.truncate(1);
        let report = build_status_report(true, &json!({}), &snap, &json!({}), None);
        let working = Some(ActiveRosterCounts {
            working: 1,
            waiting: 0,
        });
        assert_eq!(report.active_roster, working);
        assert_eq!(report.nodes[0].active_roster, working);
        assert_eq!(report.swarms[0].active_roster, working);
    }

    #[test]
    fn status_omits_roster_counts_when_gateway_has_no_rosters() {
        let mut snap = sample_snapshot();
        snap.nodes.truncate(1);
        let mut value = serde_json::to_value(snap).unwrap();
        value["nodes"][0].as_object_mut().unwrap().remove("swarms");
        let legacy = serde_json::from_value(value).unwrap();
        let report = build_status_report(false, &json!({}), &legacy, &json!({}), None);
        assert_eq!(report.active_roster, None);
        assert_eq!(report.nodes[0].active_roster, None);
        assert!(!format_status_report(&report).contains("roster working="));
    }

    #[test]
    fn status_omits_unknown_roster_counts_on_legacy_reports() {
        let report = build_status_report(true, &json!({}), &sample_snapshot(), &json!({}), None);
        let mut legacy = serde_json::to_value(report).unwrap();
        legacy.as_object_mut().unwrap().remove("active_roster");
        for key in ["nodes", "swarms"] {
            for row in legacy[key].as_array_mut().unwrap() {
                row.as_object_mut().unwrap().remove("active_roster");
            }
        }
        let restored: StatusReport = serde_json::from_value(legacy.clone()).unwrap();
        let rendered = format_status_report(&restored);
        assert!(rendered.contains("3 active / 2 retired agents"));
        assert!(!rendered.contains("working="));
        assert!(!rendered.contains("waiting="));
        assert_eq!(serde_json::to_value(restored).unwrap(), legacy);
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

    #[test]
    fn mesh_03_all_node_status_deduplicates_remote_proxy_and_authoritative_worker() {
        let local_peer = PeerId::from("1".repeat(64));
        let remote_peer = PeerId::from("2".repeat(64));
        let shared_remote_sid = SessionId::from("sess-remote-worker-x");

        let mut initiator_roster = sample_roster(
            "sw-mesh",
            "Mesh Swarm",
            Some("epsilon"),
            &[("coordinator", MemberState::Working)],
        );
        initiator_roster.members.insert(
            "w-remote".to_owned(),
            SwarmMember {
                name: "w-remote".to_owned(),
                session_id: shared_remote_sid.clone(),
                state: MemberState::Working,
                model: ModelConfig::new("gemini-4-neon"),
                workspace_mode: WorkspaceMode::Worktree,
                workspace_path: format!("remote://{remote_peer}/epsilon/w-remote"),
                branch: None,
                spawned_by: Some("coordinator".to_owned()),
                parent: Some("coordinator".to_owned()),
                depth: 1,
                last_board_seq: 0,
                host_peer: Some(remote_peer.clone()),
                ephemeral: false,
                dispatch_epoch: 0,
                fault_counters: Default::default(),
                disposition: None,
            },
        );

        let mut host_roster = sample_roster(
            "sw-mesh",
            "Mesh Swarm",
            Some("epsilon"),
            &[("coordinator", MemberState::Waiting)],
        );
        host_roster
            .members
            .get_mut("coordinator")
            .unwrap()
            .session_id = SessionId::from("sess-host-coord");
        host_roster.members.insert(
            "w-remote".to_owned(),
            SwarmMember {
                name: "w-remote".to_owned(),
                session_id: shared_remote_sid.clone(),
                state: MemberState::Working,
                model: ModelConfig::new("gemini-4-neon"),
                workspace_mode: WorkspaceMode::Worktree,
                workspace_path: "/tmp/host/w-remote".to_owned(),
                branch: Some("epsilon/w-remote".to_owned()),
                spawned_by: Some("coordinator".to_owned()),
                parent: Some("coordinator".to_owned()),
                depth: 1,
                last_board_seq: 0,
                host_peer: None,
                ephemeral: false,
                dispatch_epoch: 0,
                fault_counters: Default::default(),
                disposition: None,
            },
        );

        let make_node = |peer_id: PeerId, label: &str, is_local: bool, online: bool, swarms| {
            GatewayNodeSnapshot {
                peer_id,
                label: label.to_owned(),
                trust_tier: NodeTrustTier::OwnerDevice,
                is_local,
                online,
                capabilities: NodeCapabilities::default(),
                projects: vec![],
                swarms,
                sessions: vec![],
                cos_agents: Vec::new(),
                last_refreshed_ms: online.then_some(1_000),
                health_state: None,
                transport_path: Default::default(),
                rtt_ms: None,
                active_addr: None,
                daemon_version: None,
                protocol_version: None,
                cert_expires_at_ms: None,
                last_error_code: None,
                last_error: None,
            }
        };

        // 1. Both nodes online: 3 distinct sessions (initiator coord, host coord, w-remote) -> 3 active, NOT 4!
        let snap_online = MeshGatewaySnapshot {
            local_peer_id: local_peer.clone(),
            nodes: vec![
                make_node(
                    local_peer.clone(),
                    "dev-box",
                    true,
                    true,
                    vec![initiator_roster.clone()],
                ),
                make_node(
                    remote_peer.clone(),
                    "laptop",
                    false,
                    true,
                    vec![host_roster],
                ),
            ],
            budgets: vec![],
            pending_approvals_count: 0,
            relay: None,
        };
        let report_online = build_status_report(true, &json!({}), &snap_online, &json!({}), None);
        assert_eq!(report_online.active_agents_total, 3);
        assert_eq!(report_online.retired_agents_total, 0);
        assert_eq!(report_online.nodes[0].active_agents, 1);
        assert_eq!(report_online.nodes[1].active_agents, 2);

        // 2. Host node offline/absent: proxy on initiator is still counted once (2 active total).
        let snap_offline = MeshGatewaySnapshot {
            local_peer_id: local_peer.clone(),
            nodes: vec![
                make_node(local_peer, "dev-box", true, true, vec![initiator_roster]),
                make_node(remote_peer, "laptop", false, false, vec![]),
            ],
            budgets: vec![],
            pending_approvals_count: 0,
            relay: None,
        };
        let report_offline = build_status_report(true, &json!({}), &snap_offline, &json!({}), None);
        assert_eq!(report_offline.active_agents_total, 2);
        assert_eq!(report_offline.nodes[0].active_agents, 2);
    }

    #[test]
    fn status_report_surfaces_unconfigured_auth_and_provider_summary() {
        let snap = sample_snapshot();
        let unconfigured_info = json!({
            "pid": 1001,
            "default_model_name": "gemini-4-neon",
            "model_configured": false,
            "model_auth_error": "no model providers configured",
            "providers": {
                "gemini": { "configured": false },
                "openai": { "configured": false }
            }
        });
        let report = build_status_report(true, &unconfigured_info, &snap, &json!({}), None);
        let rendered = format_status_report(&report);
        assert!(
            rendered.contains(
                "Auth: NOT CONFIGURED - run 'epsilon setup' (gemini: missing, openai: missing)"
            ),
            "rendered={rendered}"
        );

        let configured_info = json!({
            "pid": 1002,
            "default_model_name": "gpt-5",
            "model_configured": true,
            "providers": {
                "gemini": { "configured": false },
                "openai": { "configured": true }
            }
        });
        let report_ok = build_status_report(true, &configured_info, &snap, &json!({}), None);
        let rendered_ok = format_status_report(&report_ok);
        assert!(
            rendered_ok.contains("Auth: configured (gemini: missing, openai: ok)"),
            "rendered_ok={rendered_ok}"
        );
    }

    #[test]
    fn apply_live_agent_tree_counts_includes_root_project_and_solo_without_double_counting_swarm() {
        let mut snap = sample_snapshot();
        snap.nodes.truncate(1);
        snap.nodes[0].swarms = vec![sample_roster(
            "sw-1",
            "Swarm 1",
            None,
            &[("worker-1", MemberState::Working)],
        )];

        let daemon_info = json!({
            "pid": 2001,
            "default_model_name": "gemini-4-neon",
            "model_configured": true
        });
        let mut report = build_status_report(false, &daemon_info, &snap, &json!({}), None);
        assert_eq!(report.active_agents_total, 1);

        let live_agents = vec![
            // Duplicate of swarm member already in `snap` (`sess-sw-1-0`): must NOT double-count!
            AgentRecord {
                agent_id: "sw-1/worker-1".to_owned(),
                session_id: SessionId::from("sess-sw-1-0"),
                kind: epsilon_proto::AgentKind::SwarmMember,
                name: "worker-1".to_owned(),
                state: AgentLifecycleState::Working,
                model: epsilon_proto::ModelConfig::new("gemini-4-neon"),
                workspace_path: "/repo".to_owned(),
                workspace_mode: None,
                branch: None,
                project: None,
                swarm_id: None,
                host_peer: None,
                parent: None,
                depth: 0,
                epoch: None,
                created_at_ms: 1,
            },
            // Root CoS (idle -> active waiting)
            AgentRecord {
                agent_id: "user-agent".to_owned(),
                session_id: SessionId::from("sess-root"),
                kind: epsilon_proto::AgentKind::UserAgent,
                name: "root".to_owned(),
                state: AgentLifecycleState::Idle,
                model: epsilon_proto::ModelConfig::new("gemini-4-neon"),
                workspace_path: "/home".to_owned(),
                workspace_mode: None,
                branch: None,
                project: None,
                swarm_id: None,
                host_peer: None,
                parent: None,
                depth: 0,
                epoch: Some(1),
                created_at_ms: 1,
            },
            // Solo agent (working)
            AgentRecord {
                agent_id: "sess-solo".to_owned(),
                session_id: SessionId::from("sess-solo"),
                kind: epsilon_proto::AgentKind::Solo,
                name: "solo".to_owned(),
                state: AgentLifecycleState::Working,
                model: epsilon_proto::ModelConfig::new("gemini-4-neon"),
                workspace_path: "/repo".to_owned(),
                workspace_mode: None,
                branch: None,
                project: None,
                swarm_id: None,
                host_peer: None,
                parent: None,
                depth: 0,
                epoch: None,
                created_at_ms: 2,
            },
            // Stopped project lead (retired)
            AgentRecord {
                agent_id: "cos.alpha".to_owned(),
                session_id: SessionId::from("sess-alpha"),
                kind: epsilon_proto::AgentKind::UserAgent,
                name: "alpha".to_owned(),
                state: AgentLifecycleState::Stopped,
                model: epsilon_proto::ModelConfig::new("gemini-4-neon"),
                workspace_path: "/alpha".to_owned(),
                workspace_mode: None,
                branch: None,
                project: None,
                swarm_id: None,
                host_peer: None,
                parent: None,
                depth: 0,
                epoch: None,
                created_at_ms: 3,
            },
        ];

        apply_live_agent_tree_counts(&mut report, &snap, &live_agents);
        assert_eq!(report.active_agents_total, 3);
        assert_eq!(report.retired_agents_total, 1);
        assert_eq!(
            report.active_roster,
            Some(ActiveRosterCounts {
                working: 2,
                waiting: 1,
            })
        );
        assert_eq!(report.nodes[0].active_agents, 3);
        assert_eq!(report.nodes[0].retired_agents, 1);
    }
}
