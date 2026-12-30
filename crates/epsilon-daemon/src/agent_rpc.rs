//! Unified Layer-2 `Agent` RPC handlers backed by `ScopeStore` (`[D73]`, `OPP-03`, `OPP-10`,
//! ADR 0020, ADR 0021).
//!
//! Unifies Mesh-scoped persistent agents (such as Chief of Staff booted with
//! `--skill builtin:chief-of-staff --workspace isolated`), Swarm members, and Solo/skill-booted
//! agents onto one `ScopeStore` + `AgentRecord` projection while preserving 100% backwards-
//! compatible `session.*`, `swarm.*`, and `user_agent.*` RPCs (`PR-02`).

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use epsilon_core::{
    BarrierEvaluation, BarrierStatus, BranchKey, BranchLatch, CausalSnapshot,
    DEFAULT_MAX_WAKE_DEPTH, DEFAULT_MESH_SCOPE_ID, DisarmReason, DiscoveryConfig, JoinPredicate,
    ScopeStore, USER_AGENT_AGENT_ID, VictimRank, WaitRequirement, WfgNode, cos_to_agent_record,
    detect_deadlocked_nodes, discover_context, format_boot_skills_prompt, project_cos_agent_id,
    resolve_boot_skills, validate_non_human_wait_timeout, validate_reactive_hop,
    validate_spawn_provenance,
};
use epsilon_proto::{
    AgentDisposition, AgentKind, AgentLifecycleState, AgentRecord, AgentTreeNode,
    BootSkillSnapshot, BranchOutcome, CausalProvenance, PeerId, ProjectSlug, RpcError, ScopeId,
    ScopeKind, SessionId, SkillNamespace, SkillRef, StructuralHopKey, SwarmId, SwarmMember,
    WaitReason,
};
use serde::Deserialize;
use serde_json::{Map, Value, json};

use crate::SessionSummary;
use crate::state::{
    ArmedBarrierRecord, CallerIdentity, CallerKind, DaemonState, current_verified_mesh_peer,
    error_codes, map_core_err, map_serde_err, parse_optional_params, validate_id_slug,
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
    #[serde(default)]
    include_disabled: bool,
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct AgentGetParams {
    #[serde(default)]
    agent_id: Option<String>,
    #[serde(default)]
    session_id: Option<SessionId>,
    #[serde(default)]
    target: Option<String>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct AgentTreeParams {
    #[serde(default)]
    swarm_id: Option<SwarmId>,
}

impl DaemonState {
    /// Reconcile live daemon runtime state into [`ScopeStore`] and return a deterministic unified
    /// projection of every registered [`AgentRecord`] (`OPP-03`, `[D73]`, `PR-01`, ADR 0021).
    pub(crate) async fn collect_all_agents(&self) -> Result<Vec<AgentRecord>, RpcError> {
        let summaries_list = self
            .collect_session_summaries(None)
            .await
            .map_err(map_core_err)?;
        let summaries: BTreeMap<SessionId, SessionSummary> = summaries_list
            .into_iter()
            .map(|summary| (summary.session_id.clone(), summary))
            .collect();

        let cos_records = self
            .cos_registry()
            .lock()
            .await
            .list()
            .await
            .map_err(map_core_err)?;

        let swarm_arcs = {
            let map = self.swarms_map().lock().await;
            map.values().cloned().collect::<Vec<_>>()
        };
        let mut rosters = Vec::with_capacity(swarm_arcs.len());
        for swarm_arc in swarm_arcs {
            rosters.push(swarm_arc.lock().await.roster().clone());
        }

        // Build a synchronized ScopeStore view combining persisted scope/agent metadata with live
        // session states, swarm rosters, and ALL persistent Chief of Staff instances (`user-agent`
        // + every opt-in `cos.<slug>`).
        let mut view: ScopeStore = self.scope_store().lock().await.clone();
        let mut owned_sessions: BTreeSet<SessionId> = BTreeSet::new();
        let mut active_agent_ids: BTreeSet<String> = BTreeSet::new();

        // 1. Persistent Chief of Staff instances (`user-agent` and `cos.<slug>`).
        for rec in cos_records {
            let agent_id = match &rec.project {
                Some(slug) => {
                    project_cos_agent_id(slug).unwrap_or_else(|_| format!("cos/{}", slug.as_str()))
                }
                None => USER_AGENT_AGENT_ID.to_owned(),
            };
            owned_sessions.insert(rec.session_id.clone());
            active_agent_ids.insert(agent_id);
            let live_state = summaries
                .get(&rec.session_id)
                .map(|summary| AgentLifecycleState::from(summary.state))
                .unwrap_or(AgentLifecycleState::Idle);
            let cos_agent = cos_to_agent_record(&rec, live_state);
            let _ = view.upsert_agent(cos_agent);
        }

        // 2. Swarm members (local and remote proxy members).
        for roster in rosters {
            for member in roster.members.values() {
                owned_sessions.insert(member.session_id.clone());
                let agent_id = format!("{}/{}", roster.swarm_id, member.name);
                active_agent_ids.insert(agent_id.clone());
                let parent = member.parent.clone().or_else(|| member.spawned_by.clone());
                let _ = view.upsert_agent(AgentRecord {
                    agent_id,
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

        // 3. Solo / unified skill-booted sessions (preserving ScopeStore metadata like
        //    `workspace_mode`, `project`, `host_peer`, `branch` when registered).
        for summary in summaries.values() {
            if owned_sessions.contains(&summary.session_id) {
                continue;
            }
            let agent_id = summary.session_id.as_str().to_owned();
            active_agent_ids.insert(agent_id.clone());
            let existing = view.get_agent(&agent_id).cloned();
            let name = summary
                .title
                .clone()
                .filter(|title| !title.trim().is_empty())
                .unwrap_or_else(|| summary.session_id.as_str().to_owned());
            let _ = view.upsert_agent(AgentRecord {
                agent_id,
                session_id: summary.session_id.clone(),
                kind: AgentKind::Solo,
                name,
                state: AgentLifecycleState::from(summary.state),
                model: summary.model.clone(),
                workspace_path: summary.workspace_path.clone(),
                workspace_mode: existing.as_ref().and_then(|e| e.workspace_mode),
                branch: existing.as_ref().and_then(|e| e.branch.clone()),
                project: existing.as_ref().and_then(|e| e.project.clone()),
                swarm_id: None,
                host_peer: existing.as_ref().and_then(|e| e.host_peer.clone()),
                parent: existing.as_ref().and_then(|e| e.parent.clone()),
                depth: existing.as_ref().map_or(0, |e| e.depth),
                epoch: existing.as_ref().and_then(|e| e.epoch),
                created_at_ms: summary.created_at_ms,
            });
        }

        // Drop any stale descriptors whose backing session/swarm no longer exists.
        let stale_ids: Vec<String> = view
            .list_agents()
            .into_iter()
            .map(|a| a.agent_id)
            .filter(|id| !active_agent_ids.contains(id))
            .collect();
        for stale in stale_ids {
            let _ = view.remove_agent(&stale);
        }

        Ok(view.list_agents())
    }

    pub(crate) async fn rpc_agent_list(&self, mut params: Value) -> Result<Value, RpcError> {
        let caller = self.extract_caller_kind_from_params(&mut params)?;
        let params: AgentListParams = parse_optional_params(params)?;
        if let Some(ref swarm_id) = params.swarm_id {
            validate_id_slug("swarm_id", swarm_id.as_str())?;
            let sw_proj = self.swarm_owning_project(swarm_id).await;
            let not_found_msg = format!("swarm '{swarm_id}' not found");
            self.enforce_single_voice_and_project_boundary(
                &caller,
                sw_proj.as_ref(),
                false,
                "agent.list",
                Some(&not_found_msg),
            )
            .await?;
        }
        let project_filter = match params.project {
            Some(ref raw) => {
                let slug = ProjectSlug::parse(raw)
                    .map_err(|msg| RpcError::new(RpcError::INVALID_PARAMS, msg))?;
                self.enforce_single_voice_and_project_boundary(
                    &caller,
                    Some(&slug),
                    false,
                    "agent.list",
                    None,
                )
                .await?;
                Some(slug)
            }
            None => None,
        };

        let _ = self.sync_agent_tree_snapshot().await;
        let peer_ctx = current_verified_mesh_peer();
        let swarm_ids: BTreeSet<SwarmId> = self.swarms_map().lock().await.keys().cloned().collect();
        let live_states: BTreeMap<SessionId, AgentLifecycleState> = self
            .collect_session_summaries(None)
            .await
            .unwrap_or_default()
            .into_iter()
            .map(|s| (s.session_id, AgentLifecycleState::from(s.state)))
            .collect();
        let live_dispositions = self.session_dispositions_snapshot();

        let (agents, nodes): (Vec<AgentRecord>, Vec<Value>) = {
            let tree = self.agent_tree.lock().await;
            let mut recs = Vec::new();
            let mut node_views = Vec::new();
            for (id, node) in tree.iter() {
                if !node.enabled && !params.include_disabled {
                    continue;
                }
                if !self.is_agent_node_visible(&caller, peer_ctx.as_ref(), node, &tree) {
                    continue;
                }
                let rec = Self::project_node_to_agent_record(
                    node,
                    &tree,
                    &swarm_ids,
                    &live_states,
                    &live_dispositions,
                );
                if params.kind.is_some_and(|kind| rec.kind != kind) {
                    continue;
                }
                if params
                    .swarm_id
                    .as_ref()
                    .is_some_and(|sw| rec.swarm_id.as_ref() != Some(sw))
                {
                    continue;
                }
                if project_filter
                    .as_ref()
                    .is_some_and(|proj| rec.project.as_ref() != Some(proj))
                {
                    continue;
                }
                let path = tree.canonical_path(id);
                node_views.push(json!({
                    "path": path,
                    "node": node,
                }));
                recs.push(rec);
            }
            recs.sort_by(|a, b| a.agent_id.cmp(&b.agent_id));
            (recs, node_views)
        };

        let count = agents.len();
        Ok(json!({
            "agents": agents,
            "count": count,
            "nodes": nodes,
        }))
    }

    pub(crate) async fn rpc_agent_get(&self, mut params: Value) -> Result<Value, RpcError> {
        let caller = self.extract_caller_kind_from_params(&mut params)?;
        let params: AgentGetParams = parse_optional_params(params)?;
        if params.agent_id.is_none() && params.session_id.is_none() && params.target.is_none() {
            return Err(RpcError::new(
                RpcError::INVALID_PARAMS,
                "agent.get requires 'agent_id', 'session_id', or 'target'",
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
        if let Some(ref target) = params.target
            && target.trim().is_empty()
        {
            return Err(RpcError::new(
                RpcError::INVALID_PARAMS,
                "target must not be empty",
            ));
        }

        let target_label = params
            .target
            .as_deref()
            .or(params.agent_id.as_deref())
            .or_else(|| params.session_id.as_ref().map(SessionId::as_str))
            .unwrap_or("unknown");
        let not_found_msg = format!("agent '{target_label}' not found");

        let _ = self.sync_agent_tree_snapshot().await;
        let peer_ctx = current_verified_mesh_peer();
        let swarm_ids: BTreeSet<SwarmId> = self.swarms_map().lock().await.keys().cloned().collect();
        let live_states: BTreeMap<SessionId, AgentLifecycleState> = self
            .collect_session_summaries(None)
            .await
            .unwrap_or_default()
            .into_iter()
            .map(|s| (s.session_id, AgentLifecycleState::from(s.state)))
            .collect();
        let live_dispositions = self.session_dispositions_snapshot();

        let resolved: Option<(AgentRecord, epsilon_proto::AgentNode, String)> = {
            let tree = self.agent_tree.lock().await;
            if let Some(ref raw_target) = params.target {
                match self.resolve_visible_agent_node(raw_target, &caller, peer_ctx.as_ref(), &tree)
                {
                    Ok(id) => tree.get(&id).map(|node| {
                        let rec = Self::project_node_to_agent_record(
                            node,
                            &tree,
                            &swarm_ids,
                            &live_states,
                            &live_dispositions,
                        );
                        (rec, node.clone(), tree.canonical_path(&id))
                    }),
                    Err(err) if err.code == error_codes::NOT_FOUND => None,
                    Err(err) => return Err(err),
                }
            } else {
                let mut found = None;
                for (id, node) in tree.iter() {
                    if !self.is_agent_node_visible(&caller, peer_ctx.as_ref(), node, &tree) {
                        continue;
                    }
                    let rec = Self::project_node_to_agent_record(
                        node,
                        &tree,
                        &swarm_ids,
                        &live_states,
                        &live_dispositions,
                    );
                    let id_matches = params
                        .agent_id
                        .as_deref()
                        .is_none_or(|req| rec.agent_id == req || node.id.as_str() == req);
                    let sid_matches = params
                        .session_id
                        .as_ref()
                        .is_none_or(|sid| &node.session_id == sid);
                    if id_matches && sid_matches {
                        found = Some((rec, node.clone(), tree.canonical_path(id)));
                        break;
                    }
                }
                found
            }
        };

        match resolved {
            Some((agent, node, path)) => {
                let (boot_skills, provenance, scope_id) = {
                    let scopes = self.scope_store().lock().await;
                    let bs = if !node.boot_skills.is_empty() {
                        node.boot_skills.clone()
                    } else {
                        scopes.agent_boot_skills(&agent.agent_id).to_vec()
                    };
                    let prov = node
                        .provenance
                        .clone()
                        .or_else(|| scopes.agent_provenance(&agent.agent_id).cloned());
                    let sid = scopes
                        .agent_scope(&agent.agent_id)
                        .cloned()
                        .or_else(|| Some(node.id.clone()));
                    (bs, prov, sid)
                };
                let mut payload = Map::new();
                payload.insert(
                    "agent".to_owned(),
                    serde_json::to_value(agent).map_err(map_serde_err)?,
                );
                payload.insert("path".to_owned(), json!(path));
                payload.insert(
                    "node".to_owned(),
                    serde_json::to_value(node).map_err(map_serde_err)?,
                );
                if !boot_skills.is_empty() {
                    payload.insert(
                        "boot_skills".to_owned(),
                        serde_json::to_value(boot_skills).map_err(map_serde_err)?,
                    );
                }
                if let Some(prov) = provenance {
                    payload.insert(
                        "provenance".to_owned(),
                        serde_json::to_value(prov).map_err(map_serde_err)?,
                    );
                }
                if let Some(sid) = scope_id {
                    payload.insert("scope_id".to_owned(), json!(sid));
                }
                Ok(Value::Object(payload))
            }
            None => Err(RpcError::new(error_codes::NOT_FOUND, not_found_msg)),
        }
    }

    pub(crate) async fn rpc_agent_tree(&self, mut params: Value) -> Result<Value, RpcError> {
        let caller = self.extract_caller_kind_from_params(&mut params)?;
        let params: AgentTreeParams = parse_optional_params(params)?;
        if let Some(ref swarm_id) = params.swarm_id {
            validate_id_slug("swarm_id", swarm_id.as_str())?;
            let sw_proj = self.swarm_owning_project(swarm_id).await;
            let not_found_msg = format!("swarm '{swarm_id}' not found");
            self.enforce_single_voice_and_project_boundary(
                &caller,
                sw_proj.as_ref(),
                false,
                "agent.tree",
                Some(&not_found_msg),
            )
            .await?;
        }

        let _ = self.sync_agent_tree_snapshot().await;
        let peer_ctx = current_verified_mesh_peer();
        let swarm_ids: BTreeSet<SwarmId> = self.swarms_map().lock().await.keys().cloned().collect();
        let live_states: BTreeMap<SessionId, AgentLifecycleState> = self
            .collect_session_summaries(None)
            .await
            .unwrap_or_default()
            .into_iter()
            .map(|s| (s.session_id, AgentLifecycleState::from(s.state)))
            .collect();
        let live_dispositions = self.session_dispositions_snapshot();

        let (roots, nodes_with_paths): (Vec<AgentTreeNode>, Vec<Value>) = {
            let tree = self.agent_tree.lock().await;
            let mut visible_by_id: BTreeMap<
                epsilon_proto::AgentId,
                (AgentRecord, epsilon_proto::AgentNode),
            > = BTreeMap::new();
            let mut node_views = Vec::new();

            for (id, node) in tree.iter() {
                if !self.is_agent_node_visible(&caller, peer_ctx.as_ref(), node, &tree) {
                    continue;
                }
                let rec = Self::project_node_to_agent_record(
                    node,
                    &tree,
                    &swarm_ids,
                    &live_states,
                    &live_dispositions,
                );
                if let Some(ref sw_filter) = params.swarm_id
                    && rec.swarm_id.as_ref() != Some(sw_filter)
                {
                    continue;
                }
                node_views.push(json!({
                    "path": tree.canonical_path(id),
                    "node": node,
                }));
                visible_by_id.insert(id.clone(), (rec, node.clone()));
            }

            let mut children_by_parent: BTreeMap<
                Option<epsilon_proto::AgentId>,
                Vec<epsilon_proto::AgentId>,
            > = BTreeMap::new();
            for (id, (_, node)) in &visible_by_id {
                let effective_parent = node
                    .parent_id
                    .as_ref()
                    .filter(|pid| visible_by_id.contains_key(*pid))
                    .cloned();
                children_by_parent
                    .entry(effective_parent)
                    .or_default()
                    .push(id.clone());
            }

            fn kind_rank(kind: AgentKind) -> u8 {
                match kind {
                    AgentKind::UserAgent => 0,
                    AgentKind::SwarmMember => 1,
                    AgentKind::Solo => 2,
                }
            }

            fn build_subtree(
                id: &epsilon_proto::AgentId,
                visible_by_id: &BTreeMap<
                    epsilon_proto::AgentId,
                    (AgentRecord, epsilon_proto::AgentNode),
                >,
                children_by_parent: &BTreeMap<
                    Option<epsilon_proto::AgentId>,
                    Vec<epsilon_proto::AgentId>,
                >,
            ) -> AgentTreeNode {
                let (rec, _) = &visible_by_id[id];
                let mut child_ids = children_by_parent
                    .get(&Some(id.clone()))
                    .cloned()
                    .unwrap_or_default();
                child_ids.sort_by(|a, b| {
                    let ra = &visible_by_id[a].0;
                    let rb = &visible_by_id[b].0;
                    kind_rank(ra.kind)
                        .cmp(&kind_rank(rb.kind))
                        .then_with(|| ra.agent_id.cmp(&rb.agent_id))
                });
                let children = child_ids
                    .iter()
                    .map(|cid| build_subtree(cid, visible_by_id, children_by_parent))
                    .collect();
                AgentTreeNode {
                    agent: rec.clone(),
                    children,
                }
            }

            let mut root_ids = children_by_parent.get(&None).cloned().unwrap_or_default();
            root_ids.sort_by(|a, b| {
                let ra = &visible_by_id[a].0;
                let rb = &visible_by_id[b].0;
                kind_rank(ra.kind)
                    .cmp(&kind_rank(rb.kind))
                    .then_with(|| ra.agent_id.cmp(&rb.agent_id))
            });
            let roots = root_ids
                .iter()
                .map(|rid| build_subtree(rid, &visible_by_id, &children_by_parent))
                .collect();
            (roots, node_views)
        };

        let total = count_tree_nodes(&roots);

        Ok(json!({
            "roots": roots,
            "total": total,
            "nodes": nodes_with_paths,
        }))
    }

    /// Unified `agent.spawn` handler (`OPP-03`, `OPP-10`, ADR 0021).
    ///
    /// Supports both the unified skill-boot syntax (`skills: ["builtin:..."]`, `workspace_mode`,
    /// `scope_id`, `pinned_node`, `provenance`) without requiring `kind`, AND backwards-compatible
    /// PR-02 `kind: "solo" | "swarm_member" | "user_agent"` parameters.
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

        // Server-side `EPSILON_CALLER_TOKEN` authentication (`#7 §3.2`, `F2-C4`):
        // When an agent subprocess authenticates via `caller_token`, daemon IGNORES any
        // client-supplied `raw_provenance` JSON parameter and enforces server-side provenance +
        // `ScopeRecoveryBudgetState`.
        let caller = self.resolve_caller_kind(&mut map)?;

        // ADR 0028: real `--parent` spawning under ANY existing node (with lazy Board attachment
        // and monotonic narrowing).
        if map.get("parent").is_some_and(|v| !v.is_null()) {
            return self.spawn_agent_with_parent(map, caller).await;
        }

        let explicit_kind: Option<AgentKind> = match map.remove("kind") {
            Some(raw_kind) => Some(serde_json::from_value(raw_kind).map_err(|err| {
                RpcError::new(
                    RpcError::INVALID_PARAMS,
                    format!("invalid agent kind: {err}"),
                )
            })?),
            None => None,
        };

        // Fail closed on empty `{}` when `kind` is omitted (`PR-02`, `PR-08`).
        if explicit_kind.is_none()
            && !map.contains_key("skills")
            && !map.contains_key("workspace_mode")
            && !map.contains_key("workspace_path")
            && !map.contains_key("scope_id")
            && !map.contains_key("swarm_id")
        {
            return Err(RpcError::new(
                RpcError::INVALID_PARAMS,
                "agent.spawn requires 'kind' or unified spawn parameters ('skills', 'workspace_mode', 'workspace_path', or 'scope_id')",
            ));
        }

        // Normalize `name` -> `agent_name`/`title` for unified non-swarm spawn calls.
        let resolved_kind = match explicit_kind {
            Some(k) => k,
            None if map.contains_key("swarm_id") && map.contains_key("name") => {
                AgentKind::SwarmMember
            }
            None => AgentKind::Solo,
        };

        match resolved_kind {
            AgentKind::Solo => {
                // Enforce Single-Voice Delegation Gate & `[D58]` project containment when spawning
                // a solo agent attached to a project `scope_id` or project workspace path.
                let mut solo_target_project = if let Some(raw_scope) =
                    map.get("scope_id").and_then(Value::as_str)
                    && let Ok(sc) = ScopeId::new(raw_scope)
                {
                    self.scope_owning_project_including_cos(&sc).await
                } else {
                    None
                };
                // Must-Fix #4 (`PR-08`): also resolve `workspace_path` against registered projects
                // so CoS callers cannot bypass Single-Voice / `[D58]` / `Sealed` containment by
                // spawning a solo agent with `workspace_path` and no `scope_id`.
                if solo_target_project.is_none()
                    && let Some(raw_ws) = map.get("workspace_path").and_then(Value::as_str)
                    && !raw_ws.trim().is_empty()
                    && let Ok((proj, _)) =
                        self.resolve_project_for_canonical_path(raw_ws, None).await
                {
                    solo_target_project = Some(proj);
                }
                self.enforce_single_voice_and_project_boundary(
                    &caller,
                    solo_target_project.as_ref(),
                    true,
                    "agent.spawn",
                    Some("target scope not found"),
                )
                .await?;
                let agent_authored_prov = match &caller {
                    CallerKind::Agent(id) => {
                        // F2-C4: strictly IGNORE any client-supplied provenance!
                        let _ = map.remove("provenance");
                        let trigger_op = extract_optional_string(&mut map, "trigger_op_id")?
                            .unwrap_or_else(|| format!("agent-spawn:{}", self.clock().now_ms()));
                        let req_no_recurse =
                            extract_optional_bool(&mut map, "no_recurse")?.unwrap_or(false);
                        let target_actor = map
                            .get("name")
                            .or_else(|| map.get("agent_name"))
                            .and_then(Value::as_str)
                            .map(|s| format!("solo:{s}"))
                            .unwrap_or_else(|| format!("solo:{}", trigger_op));
                        let prov = self
                            .enforce_agent_spawn_provenance_and_budget(
                                id,
                                &trigger_op,
                                &target_actor,
                                DEFAULT_MAX_WAKE_DEPTH,
                                req_no_recurse,
                            )
                            .await?;
                        Some(prov)
                    }
                    CallerKind::HumanOperator => None,
                };
                if let Some(name_val) = map.remove("name") {
                    if !map.contains_key("agent_name") {
                        map.insert("agent_name".to_owned(), name_val.clone());
                    }
                    if !map.contains_key("title") {
                        map.insert("title".to_owned(), name_val);
                    }
                }
                let session_val = self.rpc_session_create(Value::Object(map)).await?;
                let summary: SessionSummary =
                    serde_json::from_value(session_val.clone()).map_err(map_serde_err)?;
                if let Some(ref prov) = agent_authored_prov {
                    self.register_and_persist_session_provenance(
                        summary.session_id.clone(),
                        prov.clone(),
                    )
                    .await;
                    {
                        let mut scopes = self.scope_store().lock().await;
                        scopes.set_agent_provenance(summary.session_id.as_str(), prov.clone());
                    }
                    self.persist_scope_store().await.map_err(map_core_err)?;
                }
                let agent = self
                    .find_agent(None, Some(&summary.session_id))
                    .await?
                    .ok_or_else(|| {
                        RpcError::new(
                            RpcError::INTERNAL_ERROR,
                            format!(
                                "spawned agent '{}' missing from ScopeStore projection",
                                summary.session_id
                            ),
                        )
                    })?;
                let (boot_skills, provenance, scope_id) = {
                    let scopes = self.scope_store().lock().await;
                    (
                        scopes.agent_boot_skills(&agent.agent_id).to_vec(),
                        agent_authored_prov
                            .or_else(|| scopes.agent_provenance(&agent.agent_id).cloned()),
                        scopes.agent_scope(&agent.agent_id).cloned(),
                    )
                };
                let mut out = Map::new();
                out.insert(
                    "agent".to_owned(),
                    serde_json::to_value(agent).map_err(map_serde_err)?,
                );
                out.insert("session".to_owned(), session_val);
                if !boot_skills.is_empty() {
                    out.insert(
                        "boot_skills".to_owned(),
                        serde_json::to_value(boot_skills).map_err(map_serde_err)?,
                    );
                }
                if let Some(prov) = provenance {
                    out.insert(
                        "provenance".to_owned(),
                        serde_json::to_value(prov).map_err(map_serde_err)?,
                    );
                }
                if let Some(sid) = scope_id {
                    out.insert("scope_id".to_owned(), json!(sid));
                }
                Ok(Value::Object(out))
            }
            AgentKind::SwarmMember => self.spawn_swarm_member_with_skills(map, caller).await,
            AgentKind::UserAgent => {
                // MF-7a / F2-C4: Reject `AgentKind::UserAgent` from `CallerKind::Agent` fail-closed
                // so agent sessions can never bypass server-side provenance/budget gates via UserAgent!
                if matches!(caller, CallerKind::Agent(_)) {
                    return Err(RpcError::new(
                        RpcError::INVALID_PARAMS,
                        "AgentKind::UserAgent spawn is operator-only and forbidden for agent callers (F2-C4)",
                    ));
                }
                // Support optional `skills`/`pinned_node` overrides while keeping PR-02 `user_agent.init` shim.
                if let Some(pinned) = map.remove("pinned_node")
                    && !map.contains_key("server_id")
                {
                    map.insert("server_id".to_owned(), pinned);
                }
                let raw_skills = extract_optional_skills(&mut map)?;
                // Always ignore untrusted client-supplied `raw_provenance` (MF-7a).
                let _ignored_client_prov = extract_optional_provenance(&mut map)?;
                let raw_provenance: Option<CausalProvenance> = None;
                let raw_trigger_op = extract_optional_string(&mut map, "trigger_op_id")?;
                let raw_no_recurse = extract_optional_bool(&mut map, "no_recurse")?;
                let _ = map.remove("workspace_mode");
                let _ = map.remove("scope_id");

                // Validate any requested skills on Mesh scope (rejects `repo:` skills fail-closed!).
                let mut boot_snapshots = Vec::new();
                if !raw_skills.is_empty() {
                    let mesh_policy = {
                        let scopes = self.scope_store().lock().await;
                        scopes
                            .effective_policy(&ScopeId::from(DEFAULT_MESH_SCOPE_ID))
                            .unwrap_or_default()
                    };
                    let discovery_cfg = DiscoveryConfig::new(
                        self.config().global_config_dir.to_string_lossy().as_ref(),
                        self.config().home_dir.to_string_lossy().as_ref(),
                    );
                    let discovery = discover_context(self.fs().as_ref(), &discovery_cfg)
                        .await
                        .unwrap_or_default();
                    boot_snapshots =
                        resolve_boot_skills(&discovery, &raw_skills, &mesh_policy, ScopeKind::Mesh)
                            .map_err(map_core_err)?;
                }
                let validated_prov = if raw_provenance.is_some()
                    || raw_trigger_op.is_some()
                    || raw_no_recurse.unwrap_or(false)
                {
                    let trigger_id = raw_trigger_op.unwrap_or_else(|| "ua-init".to_owned());
                    Some(
                        validate_spawn_provenance(
                            raw_provenance.as_ref(),
                            &trigger_id,
                            DEFAULT_MAX_WAKE_DEPTH,
                            raw_no_recurse.unwrap_or(false),
                        )
                        .map_err(map_core_err)?,
                    )
                } else {
                    None
                };

                let ua_val = self.rpc_user_agent_init(Value::Object(map)).await?;
                let user_agent_val = ua_val.get("user_agent").cloned().unwrap_or(ua_val);

                if !boot_snapshots.is_empty() || validated_prov.is_some() {
                    {
                        let mut scopes = self.scope_store().lock().await;
                        if !boot_snapshots.is_empty() {
                            scopes
                                .set_agent_boot_skills(USER_AGENT_AGENT_ID, boot_snapshots.clone())
                                .map_err(map_core_err)?;
                        }
                        if let Some(ref prov) = validated_prov {
                            scopes.set_agent_provenance(USER_AGENT_AGENT_ID, prov.clone());
                        }
                    }
                    self.persist_scope_store().await.map_err(map_core_err)?;
                }

                let agent = self
                    .find_agent(Some(USER_AGENT_AGENT_ID), None)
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

    async fn spawn_swarm_member_with_skills(
        self: &Arc<Self>,
        mut map: Map<String, Value>,
        caller: CallerKind,
    ) -> Result<Value, RpcError> {
        let parsed_skills = extract_optional_skills(&mut map)?;
        let raw_provenance = match &caller {
            // F2-C4: authenticated agent callers CANNOT supply or forge provenance!
            CallerKind::Agent(_) => {
                let _ = map.remove("provenance");
                None
            }
            CallerKind::HumanOperator => extract_optional_provenance(&mut map)?,
        };
        let raw_trigger_op = extract_optional_string(&mut map, "trigger_op_id")?;
        let raw_no_recurse = extract_optional_bool(&mut map, "no_recurse")?;
        let explicit_scope_id = extract_optional_string(&mut map, "scope_id")?;
        if let Some(pinned) = map.remove("pinned_node")
            && !map.contains_key("node")
        {
            if let Some(s) = pinned.as_str() {
                PeerId::parse(s).map_err(|msg| RpcError::new(RpcError::INVALID_PARAMS, msg))?;
            }
            map.insert("node".to_owned(), pinned);
        }

        // Resolve swarm project scope policy + base repo path for skill authorization & provenance.
        let swarm_id_opt = map
            .get("swarm_id")
            .and_then(Value::as_str)
            .map(SwarmId::from);
        let (base_repo_path, effective_policy, auth_scope_kind) =
            if let Some(ref swid) = swarm_id_opt {
                let swarm_arc = self.swarms_map().lock().await.get(swid).cloned();
                let (repo_path, project_opt) = match swarm_arc {
                    Some(arc) => {
                        let guard = arc.lock().await;
                        (
                            guard.roster().base_repo_path.clone(),
                            guard.roster().project.clone(),
                        )
                    }
                    None => (self.config().home_dir.to_string_lossy().into_owned(), None),
                };
                let not_found_msg = format!("swarm '{swid}' not found");
                self.enforce_single_voice_and_project_boundary(
                    &caller,
                    project_opt.as_ref(),
                    true,
                    "agent.spawn",
                    Some(&not_found_msg),
                )
                .await?;
                let (policy, kind) = {
                    let scopes = self.scope_store().lock().await;
                    if let Some(ref proj) = project_opt
                        && scopes.get_scope(&ScopeId::from(proj.as_str())).is_some()
                    {
                        (
                            scopes
                                .effective_policy(&ScopeId::from(proj.as_str()))
                                .unwrap_or_default(),
                            ScopeKind::Agent,
                        )
                    } else {
                        (
                            scopes
                                .effective_policy(&ScopeId::from(DEFAULT_MESH_SCOPE_ID))
                                .unwrap_or_default(),
                            ScopeKind::Agent,
                        )
                    }
                };
                (repo_path, policy, kind)
            } else {
                (
                    self.config().home_dir.to_string_lossy().into_owned(),
                    Default::default(),
                    ScopeKind::Agent,
                )
            };

        let max_wake_depth = effective_policy
            .max_wake_depth
            .unwrap_or(DEFAULT_MAX_WAKE_DEPTH);
        let requested_no_recurse = raw_no_recurse.unwrap_or(false)
            || parsed_skills
                .iter()
                .any(|s| s.namespace == SkillNamespace::Builtin && s.name == "self-reflect");
        let validated_prov: Option<CausalProvenance> = match &caller {
            CallerKind::Agent(id) => {
                let member_name = map.get("name").and_then(Value::as_str).unwrap_or("worker");
                let trigger_id = raw_trigger_op.unwrap_or_else(|| {
                    format!("swarm-spawn:{}:{}", member_name, self.clock().now_ms())
                });
                let target_actor = format!("member:{member_name}");
                let spawn_count = map
                    .get("shards")
                    .and_then(Value::as_u64)
                    .unwrap_or(1)
                    .max(1) as usize;
                Some(
                    self.enforce_agent_spawn_provenance_and_budget_n(
                        id,
                        &trigger_id,
                        &target_actor,
                        max_wake_depth,
                        requested_no_recurse,
                        spawn_count,
                    )
                    .await?,
                )
            }
            CallerKind::HumanOperator => {
                if raw_provenance.is_some() || raw_trigger_op.is_some() || requested_no_recurse {
                    let trigger_id = raw_trigger_op.unwrap_or_else(|| "swarm-spawn".to_owned());
                    Some(
                        validate_spawn_provenance(
                            raw_provenance.as_ref(),
                            &trigger_id,
                            max_wake_depth,
                            requested_no_recurse,
                        )
                        .map_err(map_core_err)?,
                    )
                } else {
                    None
                }
            }
        };

        let boot_snapshots: Vec<BootSkillSnapshot> = if parsed_skills.is_empty() {
            Vec::new()
        } else {
            let discovery_cfg = DiscoveryConfig::new(
                self.config().global_config_dir.to_string_lossy().as_ref(),
                &base_repo_path,
            );
            let discovery = discover_context(self.fs().as_ref(), &discovery_cfg)
                .await
                .unwrap_or_default();
            resolve_boot_skills(
                &discovery,
                &parsed_skills,
                &effective_policy,
                auth_scope_kind,
            )
            .map_err(map_core_err)?
        };

        if !boot_snapshots.is_empty() {
            let boot_prompt = format_boot_skills_prompt(&boot_snapshots);
            let combined_brief = match map.get("brief").and_then(Value::as_str) {
                Some(existing) if !existing.trim().is_empty() => {
                    format!("{boot_prompt}\n{existing}")
                }
                _ => boot_prompt,
            };
            map.insert("brief".to_owned(), Value::String(combined_brief));
        }

        let add_val = self
            .rpc_swarm_add(
                &crate::mesh_authz::RpcCallerContext::LocalUnix,
                Value::Object(map),
            )
            .await?;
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

        if let Some(ref prov) = validated_prov {
            self.register_and_persist_session_provenance(
                first_member.session_id.clone(),
                prov.clone(),
            )
            .await;
        }
        if !boot_snapshots.is_empty() || validated_prov.is_some() || explicit_scope_id.is_some() {
            {
                let mut scopes = self.scope_store().lock().await;
                let _ = scopes.upsert_agent(agent.clone());
                if !boot_snapshots.is_empty() {
                    scopes
                        .set_agent_boot_skills(&agent.agent_id, boot_snapshots.clone())
                        .map_err(map_core_err)?;
                }
                if let Some(ref prov) = validated_prov {
                    scopes.set_agent_provenance(&agent.agent_id, prov.clone());
                }
            }
            self.persist_scope_store().await.map_err(map_core_err)?;
        }

        let mut out = Map::new();
        out.insert(
            "agent".to_owned(),
            serde_json::to_value(agent).map_err(map_serde_err)?,
        );
        out.insert("member".to_owned(), first_member_val);
        if !boot_snapshots.is_empty() {
            out.insert(
                "boot_skills".to_owned(),
                serde_json::to_value(boot_snapshots).map_err(map_serde_err)?,
            );
        }
        if let Some(prov) = validated_prov {
            out.insert(
                "provenance".to_owned(),
                serde_json::to_value(prov).map_err(map_serde_err)?,
            );
        }
        Ok(Value::Object(out))
    }

    /// Server-side agent spawn provenance & `ScopeRecoveryBudgetState` gate (`#7 §3.2`, `F2-C4`).
    pub(crate) async fn enforce_agent_spawn_provenance_and_budget(
        &self,
        caller: &CallerIdentity,
        trigger_id: &str,
        target_actor: &str,
        max_wake_depth: u32,
        requested_no_recurse: bool,
    ) -> Result<CausalProvenance, RpcError> {
        self.enforce_agent_spawn_provenance_and_budget_n(
            caller,
            trigger_id,
            target_actor,
            max_wake_depth,
            requested_no_recurse,
            1,
        )
        .await
    }

    pub(crate) async fn enforce_agent_spawn_provenance_and_budget_n(
        &self,
        caller: &CallerIdentity,
        trigger_id: &str,
        target_actor: &str,
        max_wake_depth: u32,
        requested_no_recurse: bool,
        spawn_count: usize,
    ) -> Result<CausalProvenance, RpcError> {
        let parent_prov = self
            .resolve_authoritative_provenance(&caller.session_id)
            .await
            .unwrap_or_else(|| CausalProvenance {
                root_trigger_id: format!("session:{}", caller.session_id.as_str()),
                causation_chain: vec![format!("session:{}", caller.session_id.as_str())],
                wake_depth: 0,
                no_recurse_inherited: false,
                structural_chain: vec![StructuralHopKey::new(
                    caller.scope_id.clone(),
                    caller
                        .member_name
                        .as_deref()
                        .map(|m| format!("member:{m}"))
                        .unwrap_or_else(|| format!("session:{}", caller.session_id.as_str())),
                )],
                bubble_hops: 0,
            });

        // Validate provenance hop FIRST so rejected calls never mutate/consume scope budget!
        let target_hop = StructuralHopKey::new(caller.scope_id.clone(), target_actor.to_owned());
        let child_prov = validate_reactive_hop(
            &parent_prov,
            trigger_id,
            target_hop,
            max_wake_depth,
            0,
            false,
            requested_no_recurse,
        )
        .map_err(map_core_err)?;

        if let Err(err) = self.check_and_record_scope_spawn_budget_n(
            &caller.scope_id,
            spawn_count,
            &parent_prov.root_trigger_id,
        ) {
            if err.to_string().contains("recovery_budget_exhausted") {
                let dedup_key =
                    epsilon_core::bubble::loop_guard_alert_dedup_key(&parent_prov.root_trigger_id);
                let mut details = BTreeMap::new();
                details.insert("scope_id".to_owned(), caller.scope_id.as_str().to_owned());
                details.insert(
                    "root_trigger_id".to_owned(),
                    parent_prov.root_trigger_id.clone(),
                );
                details.insert("spawn_count".to_owned(), spawn_count.to_string());
                let _ = self
                    .emit_deduplicated_escalation_card(
                        &caller.scope_id,
                        &dedup_key,
                        "recovery_budget_exhausted",
                        epsilon_proto::AlertSeverity::Critical,
                        Some(format!(
                            "Recovery/spawn budget exhausted in '{}'",
                            caller.scope_id
                        )),
                        err.to_string(),
                        details,
                        Some(epsilon_core::COORDINATOR_NAME.to_owned()),
                    )
                    .await;
            }
            return Err(map_core_err(err));
        }

        Ok(child_prov)
    }

    /// Arm a Wait/Block barrier subscription with server-side `EPSILON_CALLER_TOKEN` auth,
    /// mandatory finite `expires_at_ms` on non-human waits (`SiblingHandoff` / `ExternalEvent`),
    /// online Bracha-Toueg WFG admission check, and synchronous pre-latch check (`#7 §1.2`,
    /// `§2.2`, `F2-C2`, `F2-C5`, `F2-C6`, `INT-F2-04`).
    pub async fn rpc_wait_arm(self: &Arc<Self>, params: Value) -> Result<Value, RpcError> {
        let mut map = match params {
            Value::Object(map) => map,
            _ => {
                return Err(RpcError::new(
                    RpcError::INVALID_PARAMS,
                    "wait.arm params must be a JSON object",
                ));
            }
        };
        let caller = self.resolve_caller_kind(&mut map)?;
        // F2-C4: ignore any client-supplied provenance from authenticated agents.
        if matches!(caller, CallerKind::Agent(_)) {
            let _ = map.remove("provenance");
        }

        #[derive(Debug, Deserialize)]
        struct WaitArmParams {
            subscription_id: String,
            #[serde(default)]
            scope_id: Option<ScopeId>,
            #[serde(default)]
            owner_session_id: Option<SessionId>,
            #[serde(default)]
            owner_member: Option<String>,
            wait_reason: WaitReason,
            predicate: JoinPredicate,
            #[serde(default)]
            initial_latches: BTreeMap<BranchKey, BranchOutcome>,
            #[serde(default)]
            human_card_ids: BTreeSet<String>,
            #[serde(default)]
            expires_at_ms: Option<u64>,
            #[serde(default)]
            no_timeout: bool,
            #[serde(default)]
            once: Option<bool>,
            #[serde(default)]
            wait_rank: Option<VictimRank>,
        }

        let parsed: WaitArmParams = serde_json::from_value(Value::Object(map)).map_err(|err| {
            RpcError::new(
                RpcError::INVALID_PARAMS,
                format!("invalid wait.arm params: {err}"),
            )
        })?;
        validate_id_slug("subscription_id", &parsed.subscription_id)?;

        let (scope_id, owner_session_id, owner_member) = match caller {
            CallerKind::Agent(id) => {
                // MF-7b: Fail closed on any attempt to spoof scope_id, owner_session_id, or
                // owner_member against the server-authenticated CallerIdentity.
                if let Some(ref req_scope) = parsed.scope_id
                    && req_scope != &id.scope_id
                {
                    return Err(RpcError::new(
                        RpcError::INVALID_PARAMS,
                        format!(
                            "wait.arm scope_id '{req_scope}' does not match caller_token scope_id '{}' (F2-C4/MF-7b)",
                            id.scope_id
                        ),
                    ));
                }
                if let Some(ref req_sid) = parsed.owner_session_id
                    && req_sid != &id.session_id
                {
                    return Err(RpcError::new(
                        RpcError::INVALID_PARAMS,
                        format!(
                            "wait.arm owner_session_id '{req_sid}' does not match caller_token session_id '{}' (F2-C4/MF-7b)",
                            id.session_id
                        ),
                    ));
                }
                if let Some(ref req_member) = parsed.owner_member
                    && id.member_name.as_deref() != Some(req_member.as_str())
                {
                    return Err(RpcError::new(
                        RpcError::INVALID_PARAMS,
                        format!(
                            "wait.arm owner_member '{req_member}' does not match caller_token member_name '{:?}' (F2-C4/MF-7b)",
                            id.member_name
                        ),
                    ));
                }
                (id.scope_id, id.session_id, id.member_name)
            }
            CallerKind::HumanOperator => {
                let sid = parsed.owner_session_id.ok_or_else(|| {
                    RpcError::new(
                        RpcError::INVALID_PARAMS,
                        "wait.arm requires 'owner_session_id' when called without caller_token",
                    )
                })?;
                let scope = parsed
                    .scope_id
                    .unwrap_or_else(|| ScopeId::from(DEFAULT_MESH_SCOPE_ID));
                (scope, sid, parsed.owner_member)
            }
        };

        let now_ms = self.clock().now_ms();
        let timeout_policy = self.non_human_wait_timeout_policy();
        // MF-7b: Enforce finite expires_at_ms whenever wait_reason is SiblingHandoff/ExternalEvent
        // OR the predicate itself contains any SiblingHandoff/External branch (even under Compound).
        let effective_timeout_reason = if matches!(
            parsed.wait_reason,
            WaitReason::SiblingHandoff | WaitReason::ExternalEvent
        ) {
            parsed.wait_reason.clone()
        } else if parsed
            .predicate
            .branches()
            .iter()
            .any(|b| matches!(b, BranchKey::SiblingHandoff { .. }))
        {
            WaitReason::SiblingHandoff
        } else if parsed
            .predicate
            .branches()
            .iter()
            .any(|b| matches!(b, BranchKey::External { .. }))
        {
            WaitReason::ExternalEvent
        } else {
            parsed.wait_reason.clone()
        };
        let resolved_expires_at_ms = validate_non_human_wait_timeout(
            &effective_timeout_reason,
            parsed.expires_at_ms,
            now_ms,
            parsed.no_timeout,
            &timeout_policy,
        )
        .map_err(map_core_err)?;

        let mut latches = BTreeMap::new();
        for branch in parsed.predicate.branches() {
            if let Some(outcome) = parsed.initial_latches.get(branch) {
                latches.insert(
                    branch.clone(),
                    BranchLatch::Settled {
                        outcome: outcome.clone(),
                        settled_by_op_id: format!("prelatch:{}", parsed.subscription_id),
                        settled_lamport_ts: 0,
                        settled_author_peer: None,
                    },
                );
            } else {
                latches.insert(branch.clone(), BranchLatch::Pending);
            }
        }

        // Pre-latch rule (#7 §1.2A): if already satisfied, return synchronously without arming.
        if let BarrierEvaluation::Ready { outcome } =
            parsed.predicate.evaluate(&latches, &parsed.human_card_ids)
        {
            return Ok(json!({
                "armed": false,
                "ready": true,
                "subscription_id": parsed.subscription_id,
                "expires_at_ms": resolved_expires_at_ms,
                "outcome": outcome,
            }));
        }

        // Online Bracha-Toueg WFG admission check (`#7 §2.2 #1`, `F2-C5`, `F2-C6`).
        let wait_rank = parsed.wait_rank.unwrap_or(match parsed.wait_reason {
            WaitReason::SiblingHandoff => VictimRank::SiblingHandoff,
            WaitReason::Compound => VictimRank::Compound,
            _ => VictimRank::ExplicitChild,
        });
        let owner_node = WfgNode::agent(
            scope_id.clone(),
            owner_member
                .clone()
                .unwrap_or_else(|| owner_session_id.as_str().to_owned()),
        );
        let candidate_req = build_wait_requirement(
            &scope_id,
            &parsed.subscription_id,
            wait_rank,
            now_ms,
            &parsed.predicate,
            &latches,
            &parsed.human_card_ids,
        );

        let record = ArmedBarrierRecord {
            subscription_id: parsed.subscription_id.clone(),
            scope_id: scope_id.clone(),
            owner_session_id: owner_session_id.clone(),
            owner_member,
            wait_reason: parsed.wait_reason.clone(),
            wait_rank,
            predicate: parsed.predicate,
            latches,
            human_card_ids: parsed.human_card_ids,
            armed_snapshot: CausalSnapshot::default(),
            armed_lamport_ts: now_ms,
            armed_author_peer: PeerId::from("local"),
            expires_at_ms: resolved_expires_at_ms,
            once: parsed.once.unwrap_or(true),
            status: BarrierStatus::Armed,
        };

        // MF-7b: Hold `active_barriers` StdMutex atomically across WFG admission check + insert
        // (zero `.await` inside) so concurrent `wait.arm` calls cannot race a mutual cycle past WFG.
        {
            let mut guard = self
                .active_barriers_mutex()
                .lock()
                .unwrap_or_else(|p| p.into_inner());
            let mut all_nodes = BTreeSet::new();
            let mut wait_reqs = BTreeMap::new();
            for existing in guard.values() {
                if existing.scope_id != scope_id || !existing.status.is_armed() {
                    continue;
                }
                let node = WfgNode::agent(
                    existing.scope_id.clone(),
                    existing
                        .owner_member
                        .clone()
                        .unwrap_or_else(|| existing.owner_session_id.as_str().to_owned()),
                );
                let req = build_wait_requirement(
                    &existing.scope_id,
                    &existing.subscription_id,
                    existing.wait_rank,
                    existing.armed_lamport_ts,
                    &existing.predicate,
                    &existing.latches,
                    &existing.human_card_ids,
                );
                all_nodes.insert(node.clone());
                for t in &req.pending_targets {
                    all_nodes.insert(t.clone());
                }
                wait_reqs.insert(node, req);
            }
            all_nodes.insert(owner_node.clone());
            for t in &candidate_req.pending_targets {
                all_nodes.insert(t.clone());
            }
            wait_reqs.insert(owner_node, candidate_req);

            let deadlocked = detect_deadlocked_nodes(&all_nodes, &wait_reqs);
            if !deadlocked.is_empty() {
                let names: Vec<String> = deadlocked.iter().map(WfgNode::canonical_key).collect();
                return Err(RpcError::new(
                    RpcError::INVALID_PARAMS,
                    format!(
                        "deadlock detected on wait.arm across {} node(s): [{}] (F2-C5/F2-C6)",
                        names.len(),
                        names.join(", ")
                    ),
                ));
            }
            guard.insert(record.subscription_id.clone(), record);
        }
        self.set_session_disposition(
            &owner_session_id,
            AgentDisposition::Waiting {
                reason: parsed.wait_reason,
            },
        );

        Ok(json!({
            "armed": true,
            "ready": false,
            "subscription_id": parsed.subscription_id,
            "expires_at_ms": resolved_expires_at_ms,
        }))
    }

    /// JSON-RPC entry point for `wait.resume` enforcing `resolve_caller_kind` barrier ownership
    /// (`#7 §1.4` T12, `F2-H2`, MF-8).
    pub async fn rpc_wait_resume_rpc(self: &Arc<Self>, params: Value) -> Result<Value, RpcError> {
        let mut map = match params {
            Value::Object(m) => m,
            _ => {
                return Err(RpcError::new(
                    RpcError::INVALID_PARAMS,
                    "wait.resume params must be a JSON object",
                ));
            }
        };
        let caller = self.resolve_caller_kind(&mut map)?;
        let subscription_id =
            extract_optional_string(&mut map, "subscription_id")?.ok_or_else(|| {
                RpcError::new(
                    RpcError::INVALID_PARAMS,
                    "wait.resume requires 'subscription_id'",
                )
            })?;
        validate_id_slug("subscription_id", &subscription_id)?;

        let mut guard = self
            .active_barriers_mutex()
            .lock()
            .unwrap_or_else(|p| p.into_inner());
        let Some(record) = guard.get_mut(&subscription_id) else {
            return Err(RpcError::new(
                RpcError::INVALID_PARAMS,
                format!("barrier '{subscription_id}' not found"),
            ));
        };
        if let CallerKind::Agent(id) = &caller
            && (record.owner_session_id != id.session_id || record.scope_id != id.scope_id)
        {
            return Err(RpcError::new(
                RpcError::INVALID_PARAMS,
                format!(
                    "caller '{}' does not own barrier '{subscription_id}' (MF-8)",
                    id.session_id
                ),
            ));
        }
        if !matches!(record.status, BarrierStatus::SuspendedBySteer { .. }) {
            return Err(RpcError::new(
                RpcError::INVALID_PARAMS,
                format!("barrier '{subscription_id}' is not suspended by steer"),
            ));
        }
        record.status = BarrierStatus::Armed;
        Ok(json!({
            "subscription_id": subscription_id,
            "status": "armed",
        }))
    }

    /// Resume a `SuspendedBySteer` barrier back to `Armed` (`#7 §1.4` T12, `F2-H2`).
    pub async fn rpc_wait_resume(
        self: &Arc<Self>,
        subscription_id: &str,
    ) -> Result<Value, RpcError> {
        let resumed = self.resume_suspended_barrier(subscription_id);
        if !resumed {
            return Err(RpcError::new(
                RpcError::INVALID_PARAMS,
                format!("barrier '{subscription_id}' is not suspended by steer"),
            ));
        }
        Ok(json!({
            "subscription_id": subscription_id,
            "status": "armed",
        }))
    }

    /// JSON-RPC entry point for `wait.cancel` enforcing `resolve_caller_kind` barrier ownership
    /// (`#7 §1.4` T12, MF-8).
    pub async fn rpc_wait_cancel_rpc(self: &Arc<Self>, params: Value) -> Result<Value, RpcError> {
        let mut map = match params {
            Value::Object(m) => m,
            _ => {
                return Err(RpcError::new(
                    RpcError::INVALID_PARAMS,
                    "wait.cancel params must be a JSON object",
                ));
            }
        };
        let caller = self.resolve_caller_kind(&mut map)?;
        let subscription_id =
            extract_optional_string(&mut map, "subscription_id")?.ok_or_else(|| {
                RpcError::new(
                    RpcError::INVALID_PARAMS,
                    "wait.cancel requires 'subscription_id'",
                )
            })?;
        validate_id_slug("subscription_id", &subscription_id)?;

        let mut guard = self
            .active_barriers_mutex()
            .lock()
            .unwrap_or_else(|p| p.into_inner());
        let Some(record) = guard.get_mut(&subscription_id) else {
            return Err(RpcError::new(
                RpcError::INVALID_PARAMS,
                format!("barrier '{subscription_id}' not found"),
            ));
        };
        if let CallerKind::Agent(id) = &caller
            && (record.owner_session_id != id.session_id || record.scope_id != id.scope_id)
        {
            return Err(RpcError::new(
                RpcError::INVALID_PARAMS,
                format!(
                    "caller '{}' does not own barrier '{subscription_id}' (MF-8)",
                    id.session_id
                ),
            ));
        }
        record.status = BarrierStatus::Disarmed {
            reason: DisarmReason::Cancelled,
        };
        Ok(json!({
            "subscription_id": subscription_id,
            "status": "disarmed",
            "reason": "cancelled",
        }))
    }

    /// Cancel an armed or suspended barrier (`#7 §1.4` T12).
    pub async fn rpc_wait_cancel(
        self: &Arc<Self>,
        subscription_id: &str,
    ) -> Result<Value, RpcError> {
        let cancelled = self.disarm_barrier(subscription_id, DisarmReason::Cancelled);
        if !cancelled {
            return Err(RpcError::new(
                RpcError::INVALID_PARAMS,
                format!("barrier '{subscription_id}' not found"),
            ));
        }
        Ok(json!({
            "subscription_id": subscription_id,
            "status": "disarmed",
            "reason": "cancelled",
        }))
    }

    /// JSON-RPC entry point for `agent.set_disposition` enforcing `resolve_caller_kind` session
    /// ownership (`#7 §1.4`, `PR-08`, MF-8).
    pub async fn rpc_agent_set_disposition_rpc(
        self: &Arc<Self>,
        params: Value,
    ) -> Result<Value, RpcError> {
        let mut map = match params {
            Value::Object(m) => m,
            _ => {
                return Err(RpcError::new(
                    RpcError::INVALID_PARAMS,
                    "agent.set_disposition params must be a JSON object",
                ));
            }
        };
        let caller = self.resolve_caller_kind(&mut map)?;
        let req_session_id = extract_optional_string(&mut map, "session_id")?.map(SessionId::from);
        let disp_val = map.remove("disposition").ok_or_else(|| {
            RpcError::new(
                RpcError::INVALID_PARAMS,
                "agent.set_disposition requires 'disposition'",
            )
        })?;
        let disposition: AgentDisposition = serde_json::from_value(disp_val).map_err(|err| {
            RpcError::new(
                RpcError::INVALID_PARAMS,
                format!("invalid disposition: {err}"),
            )
        })?;

        let target_session_id = match caller {
            CallerKind::Agent(id) => {
                if let Some(ref req_sid) = req_session_id
                    && req_sid != &id.session_id
                {
                    return Err(RpcError::new(
                        RpcError::INVALID_PARAMS,
                        format!(
                            "caller '{}' cannot mutate disposition of session '{req_sid}' (MF-8)",
                            id.session_id
                        ),
                    ));
                }
                id.session_id
            }
            CallerKind::HumanOperator => req_session_id.ok_or_else(|| {
                RpcError::new(
                    RpcError::INVALID_PARAMS,
                    "agent.set_disposition requires 'session_id' when called without caller_token",
                )
            })?,
        };
        self.rpc_agent_set_disposition(&target_session_id, disposition)
            .await
    }

    /// Agent-callable disposition update failing closed on daemon-only `Faulted` (`#7 §1.4`,
    /// `PR-08`).
    pub async fn rpc_agent_set_disposition(
        self: &Arc<Self>,
        session_id: &SessionId,
        disposition: AgentDisposition,
    ) -> Result<Value, RpcError> {
        if disposition.is_faulted() {
            return Err(RpcError::new(
                RpcError::INVALID_PARAMS,
                "AgentDisposition::Faulted is daemon-only and forbidden from agent RPCs (PR-08)",
            ));
        }
        if self
            .session_disposition(session_id)
            .is_some_and(|cur| cur.is_terminal())
            && !disposition.is_terminal()
        {
            return Err(RpcError::new(
                RpcError::INVALID_PARAMS,
                format!("session '{session_id}' is in an absorbing terminal disposition (INV-W2)"),
            ));
        }
        self.set_session_disposition(session_id, disposition.clone());
        // Phase 1 hard-blocker surfacing: when a structured owner-requiring `AgentDisposition::Blocked`
        // (rewind budget exhausted, rewind recovery needs owner, or model loop/cap) is set on a
        // swarm coordinator or unparented session, emit 1 canonical deduplicated `@user` Alert Card
        // (zero prose inference, zero invented thresholds, zero automatic LLM wakes).
        if let AgentDisposition::Blocked { reason } = &disposition
            && matches!(
                reason,
                epsilon_proto::BlockReason::RewindBudgetExhausted
                    | epsilon_proto::BlockReason::RewindRecoveryNeedsOwner
                    | epsilon_proto::BlockReason::ModelLoopOrCap
            )
            && let Some((scope_id, reply_to)) =
                self.top_level_session_escalation_target(session_id).await
        {
            let reason_slug = match reason {
                epsilon_proto::BlockReason::RewindBudgetExhausted => "rewind_budget_exhausted",
                epsilon_proto::BlockReason::RewindRecoveryNeedsOwner => {
                    "rewind_recovery_needs_owner"
                }
                epsilon_proto::BlockReason::ModelLoopOrCap => "model_loop_or_cap",
                _ => "blocked",
            };
            let dedup_key = format!("blocker:{scope_id}:{session_id}:{reason_slug}");
            let mut details = BTreeMap::new();
            details.insert("scope_id".to_owned(), scope_id.as_str().to_owned());
            details.insert("session_id".to_owned(), session_id.as_str().to_owned());
            details.insert("block_reason".to_owned(), reason_slug.to_owned());
            let _ = self
                .emit_deduplicated_escalation_card(
                    &scope_id,
                    &dedup_key,
                    "hard_blocker_needs_owner",
                    epsilon_proto::AlertSeverity::Error,
                    Some(format!("Hard blocker in '{scope_id}' ({reason_slug})")),
                    format!(
                        "Session '{session_id}' in '{scope_id}' entered Blocked({reason_slug}) and requires owner intervention."
                    ),
                    details,
                    reply_to,
                )
                .await;
        }
        Ok(json!({
            "session_id": session_id,
            "disposition": disposition,
        }))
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

pub(crate) fn build_wait_requirement(
    scope_id: &ScopeId,
    subscription_id: &str,
    wait_rank: VictimRank,
    armed_lamport_ts: u64,
    predicate: &JoinPredicate,
    latches: &BTreeMap<BranchKey, BranchLatch>,
    human_card_ids: &BTreeSet<String>,
) -> WaitRequirement {
    let mut pending_targets = BTreeSet::new();
    for branch in predicate.branches() {
        if latches.get(branch).is_some_and(BranchLatch::is_settled) {
            continue;
        }
        let target_node = match branch {
            BranchKey::Child { member, .. } => WfgNode::agent(scope_id.clone(), member.clone()),
            BranchKey::SiblingHandoff { sibling, .. } => {
                WfgNode::agent(scope_id.clone(), sibling.clone())
            }
            BranchKey::Card { card_id } => {
                if human_card_ids.contains(card_id) {
                    WfgNode::Sink(epsilon_core::SinkKind::HumanCard {
                        card_id: card_id.as_str().into(),
                    })
                } else {
                    WfgNode::card(card_id.as_str())
                }
            }
            BranchKey::External { source, topic, .. } => {
                WfgNode::Sink(epsilon_core::SinkKind::ExternalEvent {
                    source: source.clone(),
                    topic: topic.clone(),
                })
            }
        };
        pending_targets.insert(target_node);
    }

    let remaining_needed = match predicate.evaluate(latches, human_card_ids) {
        BarrierEvaluation::Pending {
            remaining_needed, ..
        } => remaining_needed,
        BarrierEvaluation::Ready { .. } => 0,
    };

    WaitRequirement {
        subscription_id: subscription_id.to_owned(),
        wait_rank,
        armed_lamport_ts,
        armed_author_peer: PeerId::from("local"),
        remaining_needed,
        pending_targets,
    }
}

fn extract_optional_skills(map: &mut Map<String, Value>) -> Result<Vec<SkillRef>, RpcError> {
    let Some(val) = map.remove("skills") else {
        return Ok(Vec::new());
    };
    let raw_list: Vec<String> = serde_json::from_value(val).map_err(|err| {
        RpcError::new(
            RpcError::INVALID_PARAMS,
            format!("invalid 'skills' array: {err}"),
        )
    })?;
    let mut parsed = Vec::with_capacity(raw_list.len());
    for raw in raw_list {
        let skill: SkillRef = raw
            .parse()
            .map_err(|msg: String| RpcError::new(RpcError::INVALID_PARAMS, msg))?;
        parsed.push(skill);
    }
    Ok(parsed)
}

fn extract_optional_provenance(
    map: &mut Map<String, Value>,
) -> Result<Option<CausalProvenance>, RpcError> {
    let Some(val) = map.remove("provenance") else {
        return Ok(None);
    };
    if val.is_null() {
        return Ok(None);
    }
    let prov: CausalProvenance = serde_json::from_value(val).map_err(|err| {
        RpcError::new(
            RpcError::INVALID_PARAMS,
            format!("invalid 'provenance': {err}"),
        )
    })?;
    Ok(Some(prov))
}

fn extract_optional_string(
    map: &mut Map<String, Value>,
    key: &str,
) -> Result<Option<String>, RpcError> {
    let Some(val) = map.remove(key) else {
        return Ok(None);
    };
    if val.is_null() {
        return Ok(None);
    }
    let s: String = serde_json::from_value(val).map_err(|err| {
        RpcError::new(RpcError::INVALID_PARAMS, format!("invalid '{key}': {err}"))
    })?;
    Ok(Some(s))
}

fn extract_optional_bool(
    map: &mut Map<String, Value>,
    key: &str,
) -> Result<Option<bool>, RpcError> {
    let Some(val) = map.remove(key) else {
        return Ok(None);
    };
    if val.is_null() {
        return Ok(None);
    }
    let b: bool = serde_json::from_value(val).map_err(|err| {
        RpcError::new(RpcError::INVALID_PARAMS, format!("invalid '{key}': {err}"))
    })?;
    Ok(Some(b))
}

fn count_tree_nodes(nodes: &[AgentTreeNode]) -> usize {
    nodes
        .iter()
        .map(|node| 1 + count_tree_nodes(&node.children))
        .sum()
}

#[cfg(test)]
mod tests {
    use epsilon_core::build_agent_tree_from_records;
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
            workspace_mode: Some(WorkspaceMode::Isolated),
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

        let all_roots = build_agent_tree_from_records(records.clone(), None);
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
        let filtered = build_agent_tree_from_records(records, Some(&sw_filter));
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

        let roots = build_agent_tree_from_records(records, None);
        assert_eq!(count_tree_nodes(&roots), 4);
        assert_eq!(roots[0].agent.agent_id, "sw-cyc/coordinator");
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

    #[tokio::test]
    async fn unified_agent_spawn_wires_skills_isolated_workspace_memory_provenance_and_project_scopes()
     {
        use crate::state::DaemonConfig;
        use epsilon_core::{
            CoreResult, ModelClient, ModelEventStream, ModelRequest, ModelStreamEvent,
            ScopeCapability,
        };
        use epsilon_proto::{RpcRequest, ScopePolicy};
        use std::sync::Mutex as StdMutex;
        use std::sync::atomic::{AtomicU64, Ordering};

        #[derive(Default)]
        struct CapturingModel {
            last_system: StdMutex<Option<String>>,
        }
        #[async_trait::async_trait]
        impl ModelClient for CapturingModel {
            async fn stream_turn(&self, req: ModelRequest) -> CoreResult<ModelEventStream> {
                *self.last_system.lock().unwrap() = req.system_instruction;
                Ok(Box::pin(futures::stream::iter(vec![
                    Ok(ModelStreamEvent::TextDelta {
                        text: "ok".to_owned(),
                        thought_signature: None,
                    }),
                    Ok(ModelStreamEvent::Done {
                        usage: None,
                        finish_reason: Some("STOP".to_owned()),
                    }),
                ])))
            }
        }

        static TEST_SEQ: AtomicU64 = AtomicU64::new(1);
        let seq = TEST_SEQ.fetch_add(1, Ordering::Relaxed);
        let root = std::env::temp_dir().join(format!(
            "epsilon-agent-rpc-wave2-{}-{seq}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&root);
        let home = root.join("home");
        let global_cfg = root.join("global-cfg");
        let proj_repo = root.join("proj-alpha");
        std::fs::create_dir_all(global_cfg.join("skills/rust-check")).unwrap();
        std::fs::create_dir_all(proj_repo.join(".epsilon/skills/deploy")).unwrap();
        std::fs::write(
            global_cfg.join("skills/rust-check/SKILL.md"),
            "---\nname: rust-check\ndescription: Global rust verification\n---\nAlways run cargo clippy.",
        )
        .unwrap();
        std::fs::write(
            proj_repo.join(".epsilon/skills/deploy/SKILL.md"),
            "---\nname: deploy\ndescription: Repo deploy helper\n---\nRun ./scripts/deploy.sh carefully.",
        )
        .unwrap();
        // Pre-seed durable memory for an isolated Mesh agent.
        std::fs::create_dir_all(home.join("scopes/cos-mesh/workspace/memory")).unwrap();
        std::fs::write(
            home.join("scopes/cos-mesh/workspace/memory/MEMORY.md"),
            "# Durable Chief of Staff Memory\n- Release freeze starts Thursday.\n",
        )
        .unwrap();

        let model = Arc::new(CapturingModel::default());
        let cfg = DaemonConfig::for_home_dir(&home)
            .with_global_config_dir(&global_cfg)
            .with_model(Arc::clone(&model) as Arc<dyn ModelClient>);
        let (state, _rx) = DaemonState::initialize(cfg).await.expect("init daemon");

        // 1. Project create/update mirrors cleanly into ScopeStore.
        let proj_resp = state
            .handle_request(RpcRequest::new(
                1u64,
                "project.create",
                json!({
                    "slug": "alpha",
                    "title": "Project Alpha",
                    "repo_path": proj_repo.to_string_lossy(),
                    "reflection_policy": "on_anomaly",
                }),
            ))
            .await;
        assert!(proj_resp.error().is_none(), "project.create: {proj_resp:?}");
        {
            let scopes = state.scope_store().lock().await;
            let node = scopes
                .get_scope(&ScopeId::from("alpha"))
                .expect("project mirrored to ScopeStore");
            assert_eq!(node.kind, ScopeKind::Project);
            assert_eq!(node.label, "Project Alpha");
            assert!(
                scopes
                    .authorize_capability(&ScopeId::from("alpha"), ScopeCapability::ReflectionWrite)
                    .is_ok()
            );
            assert!(
                scopes
                    .authorize_capability(
                        &ScopeId::from("alpha"),
                        ScopeCapability::CrossProjectRead
                    )
                    .is_err()
            );
        }

        // 2. Unified skill-boot via `agent.spawn` WITHOUT `kind`: Mesh Chief of Staff with
        //    `--skill builtin:chief-of-staff --skill global:rust-check --workspace isolated`.
        let cos_resp = state
            .handle_request(RpcRequest::new(
                2u64,
                "agent.spawn",
                json!({
                    "name": "chief-of-staff",
                    "skills": ["builtin:chief-of-staff", "global:rust-check"],
                    "workspace_mode": "isolated",
                    "scope_id": "cos-mesh",
                    "pinned_node": "dev-box-1",
                    "persistent": true,
                }),
            ))
            .await;
        assert!(cos_resp.error().is_none(), "cos spawn: {cos_resp:?}");
        let cos_result = cos_resp.result().unwrap().clone();
        let cos_agent: AgentRecord = serde_json::from_value(cos_result["agent"].clone()).unwrap();
        assert_eq!(cos_agent.workspace_mode, Some(WorkspaceMode::Isolated));
        assert!(
            cos_agent
                .workspace_path
                .ends_with("/scopes/cos-mesh/workspace")
        );
        assert_eq!(cos_agent.host_peer, Some(PeerId::from("dev-box-1")));
        let boot_skills: Vec<BootSkillSnapshot> =
            serde_json::from_value(cos_result["boot_skills"].clone()).unwrap();
        assert_eq!(boot_skills.len(), 2);
        assert_eq!(
            boot_skills[0].skill_ref.to_string(),
            "builtin:chief-of-staff"
        );
        assert_eq!(boot_skills[1].skill_ref.to_string(), "global:rust-check");

        // Verify system prompt sent to ModelClient contains BOTH validated boot skills AND memory/MEMORY.md!
        let prompt_resp = state
            .handle_request(RpcRequest::new(
                20u64,
                "session.prompt",
                json!({
                    "session_id": cos_agent.session_id,
                    "text": "status?",
                    "wait": true,
                }),
            ))
            .await;
        assert!(
            prompt_resp.error().is_none(),
            "session.prompt: {prompt_resp:?}"
        );
        let captured_sys = model
            .last_system
            .lock()
            .unwrap()
            .clone()
            .unwrap_or_default();
        assert!(captured_sys.contains("### `builtin:chief-of-staff`"));
        assert!(captured_sys.contains("Always run cargo clippy."));
        assert!(captured_sys.contains("## Durable Memory (memory/MEMORY.md)"));
        assert!(captured_sys.contains("Release freeze starts Thursday."));

        // 3. WorkspaceMode::None provisions clean scratch dir without needing workspace_path.
        let scratch_resp = state
            .handle_request(RpcRequest::new(
                3u64,
                "agent.spawn",
                json!({
                    "name": "analyst",
                    "skills": ["builtin:self-reflect"],
                    "workspace_mode": "none",
                }),
            ))
            .await;
        assert!(
            scratch_resp.error().is_none(),
            "scratch spawn: {scratch_resp:?}"
        );
        let scratch_result = scratch_resp.result().unwrap().clone();
        let scratch_agent: AgentRecord =
            serde_json::from_value(scratch_result["agent"].clone()).unwrap();
        assert_eq!(scratch_agent.workspace_mode, Some(WorkspaceMode::None));
        assert!(std::path::Path::new(&scratch_agent.workspace_path).is_dir());
        let scratch_prov: CausalProvenance =
            serde_json::from_value(scratch_result["provenance"].clone()).unwrap();
        assert!(
            scratch_prov.no_recurse_inherited,
            "builtin:self-reflect must automatically enable sticky no_recurse_inherited"
        );
        let _ = std::fs::remove_dir_all(&scratch_agent.workspace_path);

        // 4. Reject unallowlisted `repo:` skill fail-closed; allow after updating local ScopePolicy.
        let unallowed_resp = state
            .handle_request(RpcRequest::new(
                4u64,
                "session.create",
                json!({
                    "workspace_path": proj_repo.to_string_lossy(),
                    "project": "alpha",
                    "skills": ["repo:deploy"],
                }),
            ))
            .await;
        assert!(
            unallowed_resp.error().is_some(),
            "unallowlisted repo: skill must fail closed"
        );

        // Allowlist `repo:deploy` on project scope `alpha` and re-spawn -> succeeds!
        {
            let mut scopes = state.scope_store().lock().await;
            let mut alpha = scopes.get_scope(&ScopeId::from("alpha")).unwrap().clone();
            alpha.policy = ScopePolicy {
                allow_repo_skills: Some(true),
                allowed_repo_skills: Some(BTreeSet::from(["deploy".to_owned()])),
                ..alpha.policy
            };
            scopes.upsert_scope(alpha).unwrap();
        }
        let allowed_resp = state
            .handle_request(RpcRequest::new(
                5u64,
                "session.create",
                json!({
                    "workspace_path": proj_repo.to_string_lossy(),
                    "project": "alpha",
                    "skills": ["repo:deploy"],
                }),
            ))
            .await;
        assert!(
            allowed_resp.error().is_none(),
            "allowlisted repo: skill: {allowed_resp:?}"
        );

        // 5. Reject causal provenance cycle (`A -> B -> A`) and depth overflow fail-closed (`PR-08`).
        let cyclic_prov = CausalProvenance {
            root_trigger_id: "op-a".to_owned(),
            causation_chain: vec!["op-b".to_owned()],
            wake_depth: 1,
            no_recurse_inherited: true,
            structural_chain: Vec::new(),
            bubble_hops: 0,
        };
        let cycle_resp = state
            .handle_request(RpcRequest::new(
                6u64,
                "agent.spawn",
                json!({
                    "workspace_mode": "none",
                    "provenance": cyclic_prov,
                    "trigger_op_id": "op-a",
                    "no_recurse": false,
                }),
            ))
            .await;
        assert!(
            cycle_resp.error().is_some(),
            "causal cycle must fail closed"
        );

        let deep_prov = CausalProvenance {
            root_trigger_id: "op-0".to_owned(),
            causation_chain: vec!["op-1".into(), "op-2".into(), "op-3".into(), "op-4".into()],
            wake_depth: DEFAULT_MAX_WAKE_DEPTH,
            no_recurse_inherited: false,
            structural_chain: Vec::new(),
            bubble_hops: 0,
        };
        let depth_resp = state
            .handle_request(RpcRequest::new(
                7u64,
                "agent.spawn",
                json!({
                    "workspace_mode": "none",
                    "provenance": deep_prov,
                    "trigger_op_id": "op-5",
                }),
            ))
            .await;
        assert!(
            depth_resp.error().is_some(),
            "wake_depth overflow must fail closed"
        );

        // 6. Reject bare unnamespaced skill ref fail-closed.
        let bare_resp = state
            .handle_request(RpcRequest::new(
                8u64,
                "agent.spawn",
                json!({
                    "workspace_mode": "none",
                    "skills": ["chief-of-staff"],
                }),
            ))
            .await;
        assert_eq!(
            bare_resp.error().map(|e| e.code),
            Some(RpcError::INVALID_PARAMS)
        );

        // 7. Unknown explicit `project` fails closed with NOT_FOUND (never falls back to Mesh).
        let unknown_proj_resp = state
            .handle_request(RpcRequest::new(
                9u64,
                "session.create",
                json!({
                    "workspace_path": proj_repo.to_string_lossy(),
                    "project": "no-such-project",
                    "skills": ["repo:deploy"],
                }),
            ))
            .await;
        assert_eq!(
            unknown_proj_resp.error().map(|e| e.code),
            Some(error_codes::NOT_FOUND),
            "unknown explicit project must fail closed with NOT_FOUND: {unknown_proj_resp:?}"
        );

        // 8. Mesh-parented session MUST bar `repo:` skills even with WorkspaceMode::Inherit and
        // even if Mesh policy attempts to allowlist repo skills (`PR-08`, ADR 0021).
        {
            let mut scopes = state.scope_store().lock().await;
            let mut mesh = scopes
                .get_scope(&ScopeId::from(epsilon_core::DEFAULT_MESH_SCOPE_ID))
                .unwrap()
                .clone();
            mesh.policy = ScopePolicy {
                allow_repo_skills: Some(true),
                allowed_repo_skills: Some(BTreeSet::from(["deploy".to_owned()])),
                ..mesh.policy
            };
            scopes.upsert_scope(mesh).unwrap();
        }
        let mesh_bypass_resp = state
            .handle_request(RpcRequest::new(
                10u64,
                "session.create",
                json!({
                    "workspace_path": proj_repo.to_string_lossy(),
                    "workspace_mode": "inherit",
                    "skills": ["repo:deploy"],
                }),
            ))
            .await;
        assert!(
            mesh_bypass_resp.error().is_some(),
            "Mesh-parented session must unconditionally bar repo: skills even under inherit mode: {mesh_bypass_resp:?}"
        );

        state.shutdown().await;
        let _ = std::fs::remove_dir_all(&root);
    }
}
