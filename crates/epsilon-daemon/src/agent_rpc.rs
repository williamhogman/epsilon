//! Unified Layer-2 `Agent` RPC handlers (`[D73]`, ADR 0020).
//!
//! Projects Solo sessions, Swarm members (including remote proxy members), and the singleton
//! persistent User Agent into one orthogonal `AgentRecord` / `AgentTreeNode` model while
//! preserving 100% backwards-compatible `session.*`, `swarm.*`, and `user_agent.*` RPCs (`PR-02`).

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use epsilon_core::COORDINATOR_NAME;
use epsilon_proto::{
    AgentKind, AgentLifecycleState, AgentRecord, AgentTreeNode, PeerId, ProjectSlug, RpcError,
    SessionId, SwarmId, SwarmMember, UserAgentPlacement,
};
use serde::Deserialize;
use serde_json::{Value, json};

use crate::SessionSummary;
use crate::state::{
    DaemonState, error_codes, map_core_err, map_serde_err, parse_optional_params, validate_id_slug,
};

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct AgentListParams {
    #[serde(default)]
    kind: Option<AgentKind>,
    #[serde(default)]
    swarm_id: Option<SwarmId>,
    #[serde(default)]
    project: Option<String>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct AgentGetParams {
    #[serde(default)]
    agent_id: Option<String>,
    #[serde(default)]
    session_id: Option<SessionId>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct AgentTreeParams {
    #[serde(default)]
    swarm_id: Option<SwarmId>,
}

impl DaemonState {
    /// Collect a deterministic unified Layer-2 projection of every User Agent, Swarm member
    /// (local and remote proxy), and Solo session (`[D73]`, `PR-01`, ADR 0020).
    pub(crate) async fn collect_all_agents(&self) -> Result<Vec<AgentRecord>, RpcError> {
        let summaries_list = self
            .collect_session_summaries(None)
            .await
            .map_err(map_core_err)?;
        let summaries: BTreeMap<SessionId, SessionSummary> = summaries_list
            .into_iter()
            .map(|summary| (summary.session_id.clone(), summary))
            .collect();

        let mut owned_sessions: BTreeSet<SessionId> = BTreeSet::new();
        let mut agents: Vec<AgentRecord> = Vec::new();

        // 1. Persistent singleton User Agent (if initialized).
        let user_agent_opt = self
            .user_agent_store()
            .lock()
            .await
            .status()
            .await
            .map_err(map_core_err)?;
        if let Some(rec) = user_agent_opt {
            owned_sessions.insert(rec.session_id.clone());
            let live_state = summaries
                .get(&rec.session_id)
                .map(|summary| AgentLifecycleState::from(summary.state))
                .unwrap_or(AgentLifecycleState::Idle);
            let host_peer = match &rec.placement {
                UserAgentPlacement::Pinned { server_id } => Some(PeerId::from(server_id.clone())),
            };
            agents.push(AgentRecord {
                agent_id: "user-agent".to_owned(),
                session_id: rec.session_id,
                kind: AgentKind::UserAgent,
                name: "user-agent".to_owned(),
                state: live_state,
                model: rec.model,
                workspace_path: rec.home_dir,
                workspace_mode: None,
                branch: None,
                project: None,
                swarm_id: None,
                host_peer,
                parent: None,
                depth: 0,
                epoch: Some(rec.epoch),
                created_at_ms: rec.created_at_ms,
            });
        }

        // 2. Swarm members (including remote proxy members with `host_peer: Some(...)`).
        let swarm_arcs = {
            let map = self.swarms_map().lock().await;
            map.values().cloned().collect::<Vec<_>>()
        };
        for swarm_arc in swarm_arcs {
            let roster = swarm_arc.lock().await.roster().clone();
            for member in roster.members.values() {
                owned_sessions.insert(member.session_id.clone());
                let parent = member.parent.clone().or_else(|| member.spawned_by.clone());
                agents.push(AgentRecord {
                    agent_id: format!("{}/{}", roster.swarm_id, member.name),
                    session_id: member.session_id.clone(),
                    kind: AgentKind::SwarmMember,
                    name: member.name.clone(),
                    state: AgentLifecycleState::from(member.state),
                    model: member.model.clone(),
                    workspace_path: member.workspace_path.clone(),
                    workspace_mode: Some(member.workspace_mode),
                    branch: member.branch.clone(),
                    project: roster.project.clone(),
                    swarm_id: Some(roster.swarm_id.clone()),
                    host_peer: member.host_peer.clone(),
                    parent,
                    depth: member.depth,
                    epoch: None,
                    created_at_ms: roster.created_at_ms,
                });
            }
        }

        // 3. Solo sessions (any SessionSummary not owned by UserAgent or a SwarmMember).
        for summary in summaries.values() {
            if owned_sessions.contains(&summary.session_id) {
                continue;
            }
            let name = summary
                .title
                .clone()
                .filter(|title| !title.trim().is_empty())
                .unwrap_or_else(|| summary.session_id.as_str().to_owned());
            agents.push(AgentRecord {
                agent_id: summary.session_id.as_str().to_owned(),
                session_id: summary.session_id.clone(),
                kind: AgentKind::Solo,
                name,
                state: AgentLifecycleState::from(summary.state),
                model: summary.model.clone(),
                workspace_path: summary.workspace_path.clone(),
                workspace_mode: None,
                branch: None,
                project: None,
                swarm_id: None,
                host_peer: None,
                parent: None,
                depth: 0,
                epoch: None,
                created_at_ms: summary.created_at_ms,
            });
        }

        sort_agent_records(&mut agents);
        Ok(agents)
    }

    pub(crate) async fn rpc_agent_list(&self, params: Value) -> Result<Value, RpcError> {
        let params: AgentListParams = parse_optional_params(params)?;
        if let Some(ref swarm_id) = params.swarm_id {
            validate_id_slug("swarm_id", swarm_id.as_str())?;
        }
        let project_filter = match params.project {
            Some(ref raw) => Some(
                ProjectSlug::parse(raw)
                    .map_err(|msg| RpcError::new(RpcError::INVALID_PARAMS, msg))?,
            ),
            None => None,
        };

        let agents: Vec<AgentRecord> = self
            .collect_all_agents()
            .await?
            .into_iter()
            .filter(|agent| params.kind.is_none_or(|kind| agent.kind == kind))
            .filter(|agent| {
                params
                    .swarm_id
                    .as_ref()
                    .is_none_or(|swarm_id| agent.swarm_id.as_ref() == Some(swarm_id))
            })
            .filter(|agent| {
                project_filter
                    .as_ref()
                    .is_none_or(|project| agent.project.as_ref() == Some(project))
            })
            .collect();

        let count = agents.len();
        Ok(json!({
            "agents": agents,
            "count": count,
        }))
    }

    pub(crate) async fn rpc_agent_get(&self, params: Value) -> Result<Value, RpcError> {
        let params: AgentGetParams = parse_optional_params(params)?;
        if params.agent_id.is_none() && params.session_id.is_none() {
            return Err(RpcError::new(
                RpcError::INVALID_PARAMS,
                "agent.get requires 'agent_id' or 'session_id'",
            ));
        }
        if let Some(ref agent_id) = params.agent_id
            && agent_id.trim().is_empty()
        {
            return Err(RpcError::new(
                RpcError::INVALID_PARAMS,
                "agent_id must not be empty",
            ));
        }
        if let Some(ref session_id) = params.session_id
            && session_id.as_str().trim().is_empty()
        {
            return Err(RpcError::new(
                RpcError::INVALID_PARAMS,
                "session_id must not be empty",
            ));
        }

        let agents = self.collect_all_agents().await?;
        let found = agents.into_iter().find(|agent| {
            params
                .agent_id
                .as_deref()
                .is_none_or(|id| agent.agent_id == id)
                && params
                    .session_id
                    .as_ref()
                    .is_none_or(|sid| &agent.session_id == sid)
        });

        match found {
            Some(agent) => Ok(json!({ "agent": agent })),
            None => {
                let target = params
                    .agent_id
                    .as_deref()
                    .or_else(|| params.session_id.as_ref().map(SessionId::as_str))
                    .unwrap_or("unknown");
                Err(RpcError::new(
                    error_codes::NOT_FOUND,
                    format!("agent '{target}' not found"),
                ))
            }
        }
    }

    pub(crate) async fn rpc_agent_tree(&self, params: Value) -> Result<Value, RpcError> {
        let params: AgentTreeParams = parse_optional_params(params)?;
        if let Some(ref swarm_id) = params.swarm_id {
            validate_id_slug("swarm_id", swarm_id.as_str())?;
        }

        let agents = self.collect_all_agents().await?;
        let roots = build_agent_tree(agents, params.swarm_id.as_ref());
        let total = count_tree_nodes(&roots);

        Ok(json!({
            "roots": roots,
            "total": total,
        }))
    }

    pub(crate) async fn rpc_agent_spawn(
        self: &Arc<Self>,
        params: Value,
    ) -> Result<Value, RpcError> {
        let mut map = match params {
            Value::Object(map) => map,
            _ => {
                return Err(RpcError::new(
                    RpcError::INVALID_PARAMS,
                    "agent.spawn params must be a JSON object",
                ));
            }
        };

        let raw_kind = map.remove("kind").ok_or_else(|| {
            RpcError::new(
                RpcError::INVALID_PARAMS,
                "agent.spawn requires 'kind' ('solo', 'swarm_member', or 'user_agent')",
            )
        })?;
        let kind: AgentKind = serde_json::from_value(raw_kind).map_err(|err| {
            RpcError::new(
                RpcError::INVALID_PARAMS,
                format!("invalid agent kind: {err}"),
            )
        })?;

        let delegated_params = Value::Object(map);
        match kind {
            AgentKind::Solo => {
                let session_val = self.rpc_session_create(delegated_params).await?;
                let summary: SessionSummary =
                    serde_json::from_value(session_val.clone()).map_err(map_serde_err)?;
                let agent = self
                    .find_agent(None, Some(&summary.session_id))
                    .await?
                    .ok_or_else(|| {
                        RpcError::new(
                            RpcError::INTERNAL_ERROR,
                            format!(
                                "spawned solo agent '{}' missing from projection",
                                summary.session_id
                            ),
                        )
                    })?;
                Ok(json!({
                    "agent": agent,
                    "session": session_val,
                }))
            }
            AgentKind::SwarmMember => {
                let add_val = self.rpc_swarm_add(delegated_params).await?;
                let members_arr = add_val
                    .get("members")
                    .and_then(Value::as_array)
                    .ok_or_else(|| {
                        RpcError::new(
                            RpcError::INTERNAL_ERROR,
                            "swarm.add returned unexpected payload without 'members'",
                        )
                    })?;
                let first_member_val = members_arr.first().cloned().ok_or_else(|| {
                    RpcError::new(
                        RpcError::INTERNAL_ERROR,
                        "swarm.add returned empty 'members' list",
                    )
                })?;
                let first_member: SwarmMember =
                    serde_json::from_value(first_member_val.clone()).map_err(map_serde_err)?;
                let agent = self
                    .find_agent(None, Some(&first_member.session_id))
                    .await?
                    .ok_or_else(|| {
                        RpcError::new(
                            RpcError::INTERNAL_ERROR,
                            format!(
                                "spawned swarm member '{}' missing from projection",
                                first_member.name
                            ),
                        )
                    })?;
                Ok(json!({
                    "agent": agent,
                    "member": first_member_val,
                }))
            }
            AgentKind::UserAgent => {
                let ua_val = self.rpc_user_agent_init(delegated_params).await?;
                let user_agent_val = ua_val.get("user_agent").cloned().unwrap_or(ua_val);
                let agent = self
                    .find_agent(Some("user-agent"), None)
                    .await?
                    .ok_or_else(|| {
                        RpcError::new(
                            RpcError::INTERNAL_ERROR,
                            "initialized user-agent missing from projection",
                        )
                    })?;
                Ok(json!({
                    "agent": agent,
                    "user_agent": user_agent_val,
                }))
            }
        }
    }

    async fn find_agent(
        &self,
        agent_id: Option<&str>,
        session_id: Option<&SessionId>,
    ) -> Result<Option<AgentRecord>, RpcError> {
        let agents = self.collect_all_agents().await?;
        Ok(agents.into_iter().find(|agent| {
            agent_id.is_none_or(|id| agent.agent_id == id)
                && session_id.is_none_or(|sid| &agent.session_id == sid)
        }))
    }
}

fn sort_agent_records(agents: &mut [AgentRecord]) {
    agents.sort_by(|a, b| {
        (
            a.kind,
            a.swarm_id.as_ref().map_or("", SwarmId::as_str),
            a.depth,
            a.agent_id.as_str(),
        )
            .cmp(&(
                b.kind,
                b.swarm_id.as_ref().map_or("", SwarmId::as_str),
                b.depth,
                b.agent_id.as_str(),
            ))
    });
}

fn build_agent_tree(
    agents: Vec<AgentRecord>,
    swarm_filter: Option<&SwarmId>,
) -> Vec<AgentTreeNode> {
    let mut user_agent: Option<AgentRecord> = None;
    let mut swarms: BTreeMap<SwarmId, BTreeMap<String, AgentRecord>> = BTreeMap::new();
    let mut solos: BTreeMap<String, AgentRecord> = BTreeMap::new();

    for agent in agents {
        match agent.kind {
            AgentKind::UserAgent => {
                if swarm_filter.is_none() {
                    user_agent = Some(agent);
                }
            }
            AgentKind::SwarmMember => {
                if let Some(ref swarm_id) = agent.swarm_id
                    && swarm_filter.is_none_or(|filter| filter == swarm_id)
                {
                    swarms
                        .entry(swarm_id.clone())
                        .or_default()
                        .insert(agent.name.clone(), agent);
                }
            }
            AgentKind::Solo => {
                if swarm_filter.is_none() {
                    solos.insert(agent.agent_id.clone(), agent);
                }
            }
        }
    }

    let mut roots: Vec<AgentTreeNode> = Vec::new();

    if let Some(ua) = user_agent {
        roots.push(AgentTreeNode {
            agent: ua,
            children: Vec::new(),
        });
    }

    for (swarm_id, members) in swarms {
        roots.extend(build_swarm_tree_roots(&swarm_id, &members));
    }

    for solo in solos.into_values() {
        roots.push(AgentTreeNode {
            agent: solo,
            children: Vec::new(),
        });
    }

    roots
}

fn build_swarm_tree_roots(
    swarm_id: &SwarmId,
    members: &BTreeMap<String, AgentRecord>,
) -> Vec<AgentTreeNode> {
    let swarm_prefix = format!("{swarm_id}/");
    let mut children_by_parent: BTreeMap<String, Vec<String>> = BTreeMap::new();
    let mut root_names: Vec<String> = Vec::new();

    for (name, record) in members {
        let valid_parent = record.parent.as_deref().and_then(|raw_parent| {
            let normalized = raw_parent.strip_prefix(&swarm_prefix).unwrap_or(raw_parent);
            if normalized != name.as_str() && members.contains_key(normalized) {
                Some(normalized.to_owned())
            } else {
                None
            }
        });

        match valid_parent {
            Some(parent_name) => {
                children_by_parent
                    .entry(parent_name)
                    .or_default()
                    .push(name.clone());
            }
            None => {
                root_names.push(name.clone());
            }
        }
    }

    // Place `coordinator` first among roots when present for consistent visual hierarchy.
    root_names.sort_by(|a, b| {
        let a_is_coord = a != COORDINATOR_NAME;
        let b_is_coord = b != COORDINATOR_NAME;
        (a_is_coord, a.as_str()).cmp(&(b_is_coord, b.as_str()))
    });

    let mut visited: BTreeSet<String> = BTreeSet::new();
    let mut swarm_roots: Vec<AgentTreeNode> = Vec::new();

    for root_name in root_names {
        if let Some(node) =
            build_swarm_subtree(&root_name, members, &children_by_parent, &mut visited)
        {
            swarm_roots.push(node);
        }
    }

    // Cycle-safe fallback: attach any members stuck in a pure parent cycle so none are dropped.
    for name in members.keys() {
        if !visited.contains(name)
            && let Some(node) =
                build_swarm_subtree(name, members, &children_by_parent, &mut visited)
        {
            if let Some(coord_root) = swarm_roots
                .iter_mut()
                .find(|root| root.agent.name == COORDINATOR_NAME)
            {
                coord_root.children.push(node);
            } else {
                swarm_roots.push(node);
            }
        }
    }

    swarm_roots
}

fn build_swarm_subtree(
    name: &str,
    members: &BTreeMap<String, AgentRecord>,
    children_by_parent: &BTreeMap<String, Vec<String>>,
    visited: &mut BTreeSet<String>,
) -> Option<AgentTreeNode> {
    if !visited.insert(name.to_owned()) {
        return None;
    }
    let agent = members.get(name)?.clone();
    let mut children = Vec::new();
    if let Some(child_names) = children_by_parent.get(name) {
        for child_name in child_names {
            if let Some(child_node) =
                build_swarm_subtree(child_name, members, children_by_parent, visited)
            {
                children.push(child_node);
            }
        }
    }
    Some(AgentTreeNode { agent, children })
}

fn count_tree_nodes(nodes: &[AgentTreeNode]) -> usize {
    nodes
        .iter()
        .map(|node| 1 + count_tree_nodes(&node.children))
        .sum()
}

#[cfg(test)]
mod tests {
    use epsilon_proto::{ModelConfig, WorkspaceMode};

    use super::*;

    fn sample_swarm_member(
        swarm: &str,
        name: &str,
        parent: Option<&str>,
        depth: u32,
    ) -> AgentRecord {
        AgentRecord {
            agent_id: format!("{swarm}/{name}"),
            session_id: SessionId::from(format!("sess-{swarm}-{name}")),
            kind: AgentKind::SwarmMember,
            name: name.to_owned(),
            state: AgentLifecycleState::Working,
            model: ModelConfig::new("gemini-4-neon"),
            workspace_path: format!("/repo/{name}"),
            workspace_mode: Some(WorkspaceMode::Worktree),
            branch: Some(format!("epsilon/{name}")),
            project: Some(ProjectSlug::from("epsilon")),
            swarm_id: Some(SwarmId::from(swarm)),
            host_peer: None,
            parent: parent.map(ToOwned::to_owned),
            depth,
            epoch: None,
            created_at_ms: 100,
        }
    }

    #[test]
    fn build_agent_tree_preserves_nested_hierarchy_and_filters_swarm() {
        let ua = AgentRecord {
            agent_id: "user-agent".to_owned(),
            session_id: SessionId::from("ua-sess"),
            kind: AgentKind::UserAgent,
            name: "user-agent".to_owned(),
            state: AgentLifecycleState::Idle,
            model: ModelConfig::new("gemini-4-neon"),
            workspace_path: "/home/.epsilon/user-agent".to_owned(),
            workspace_mode: None,
            branch: None,
            project: None,
            swarm_id: None,
            host_peer: Some(PeerId::from("home-1")),
            parent: None,
            depth: 0,
            epoch: Some(1),
            created_at_ms: 50,
        };
        let solo = AgentRecord {
            agent_id: "sess-solo".to_owned(),
            session_id: SessionId::from("sess-solo"),
            kind: AgentKind::Solo,
            name: "Solo Task".to_owned(),
            state: AgentLifecycleState::Idle,
            model: ModelConfig::new("gemini-4-neon"),
            workspace_path: "/ws/solo".to_owned(),
            workspace_mode: None,
            branch: None,
            project: None,
            swarm_id: None,
            host_peer: None,
            parent: None,
            depth: 0,
            epoch: None,
            created_at_ms: 60,
        };
        let records = vec![
            solo.clone(),
            sample_swarm_member("sw-1", "worker", Some("director"), 2),
            sample_swarm_member("sw-1", "coordinator", None, 0),
            sample_swarm_member("sw-1", "director", Some("coordinator"), 1),
            ua.clone(),
        ];

        let all_roots = build_agent_tree(records.clone(), None);
        assert_eq!(count_tree_nodes(&all_roots), 5);
        assert_eq!(all_roots.len(), 3);
        assert_eq!(all_roots[0].agent.agent_id, "user-agent");
        assert_eq!(all_roots[1].agent.agent_id, "sw-1/coordinator");
        assert_eq!(all_roots[1].children.len(), 1);
        assert_eq!(all_roots[1].children[0].agent.agent_id, "sw-1/director");
        assert_eq!(all_roots[1].children[0].children.len(), 1);
        assert_eq!(
            all_roots[1].children[0].children[0].agent.agent_id,
            "sw-1/worker"
        );
        assert_eq!(all_roots[2].agent.agent_id, "sess-solo");

        let sw_filter = SwarmId::from("sw-1");
        let filtered = build_agent_tree(records, Some(&sw_filter));
        assert_eq!(filtered.len(), 1);
        assert_eq!(count_tree_nodes(&filtered), 3);
        assert_eq!(filtered[0].agent.agent_id, "sw-1/coordinator");
    }

    #[test]
    fn build_agent_tree_handles_parent_cycles_without_dropping_nodes() {
        let records = vec![
            sample_swarm_member("sw-cyc", "coordinator", None, 0),
            sample_swarm_member("sw-cyc", "alpha", Some("beta"), 1),
            sample_swarm_member("sw-cyc", "beta", Some("alpha"), 2),
            sample_swarm_member("sw-cyc", "self-loop", Some("self-loop"), 1),
        ];

        let roots = build_agent_tree(records, None);
        assert_eq!(count_tree_nodes(&roots), 4);
        assert_eq!(roots[0].agent.agent_id, "sw-cyc/coordinator");
        // Cycle members alpha <-> beta are deterministically attached without infinite recursion.
        let coord_child_ids: Vec<&str> = roots[0]
            .children
            .iter()
            .map(|c| c.agent.agent_id.as_str())
            .collect();
        assert!(coord_child_ids.contains(&"sw-cyc/alpha"));
        assert_eq!(
            roots[0].children[0].children[0].agent.agent_id,
            "sw-cyc/beta"
        );
        assert!(roots.iter().any(|r| r.agent.agent_id == "sw-cyc/self-loop"));
    }
}
