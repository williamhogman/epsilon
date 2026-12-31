//! Unified ADR 0028 `AgentTree` daemon engine, live synchronization, universal fail-closed
//! authorization (`authorize_agent_access`), lazy-Board `--parent` spawning, and canonical
//! `agent.{send, digest, kill, archive, migrate, model, branches, switch_branch, compact}` RPCs
//! (`[D86]`, `[D87]`, `PR-06`, `PR-08`, `PR-09`).

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use epsilon_core::{
    AgentAccessCaller, AgentLoop, AgentLoopConfig, AgentTree, COORDINATOR_NAME, CoreError,
    CoreResult, DEFAULT_MAX_WAKE_DEPTH, DEFAULT_MESH_SCOPE_ID, DiscoveryConfig,
    MAX_COS_DIGEST_SUMMARY_BYTES, MAX_COS_DIGEST_TOTAL_MEMORY_BYTES, ROOT_AGENT_ID,
    ROOT_AGENT_SLUG, SendRoute, USER_AGENT_AGENT_ID, USER_AGENT_SCOPE_ID, WorkspaceHandle,
    authorize_agent_access, chief_of_staff_boot_snapshot, discover_context,
    extract_cos_memory_digest, format_boot_skills_prompt, import_legacy_state_into_agent_tree,
    is_agent_visible_to, is_cos_scope_id, is_ed25519_peer_id_hex, normalize_posix_path,
    parse_project_cos_scope_id, project_cos_agent_id, project_cos_boot_snapshot,
    project_cos_scope_id, resolve_boot_skills, validate_member_slug,
};
use epsilon_proto::{
    AgentDisposition, AgentId, AgentKind, AgentLifecycleState, AgentNode, AgentRecord,
    BoardBinding, BoardEntry, BoardEntryKind, CausalProvenance, CosBoundaryPolicy, EntryId,
    MemberFaultCounters, MemberState, NodeTrustTier, PeerId, PrivacyBoundary, ProjectKind,
    ProjectRecord, ProjectSlug, PromptMode, ReplicationScope, RpcError, ScopeId, ScopeKind,
    ScopeNode, ScopePolicy, SessionId, SkillRef, SwarmId, UserAgentPlacement, WaitReason,
    WorkspaceMode, validate_agent_slug,
};
use serde::Deserialize;
use serde_json::{Map, Value, json};
use tokio::sync::oneshot;

use crate::mesh_authz::VerifiedMeshPeer;
use crate::private_io;
use crate::state::params::ModelInput;
use crate::state::{
    CallerIdentity, CallerKind, DaemonState, PendingSessionWork, current_verified_mesh_peer,
    error_codes, map_core_err, parse_optional_params, parse_params, project_key_for_workspace,
};

const MIN_SEND_TIMEOUT_MS: u64 = 1_000;
const MAX_SEND_TIMEOUT_MS: u64 = 600_000;
const DEFAULT_SEND_TIMEOUT_MS: u64 = 120_000;
const MAX_MEMORY_FILE_BYTES: u64 = 256 * 1024;

impl DaemonState {
    // -------------------------------------------------------------------------
    // 1. Boot Import, Persistence & Live Synchronization
    // -------------------------------------------------------------------------

    /// Run idempotent zero-loss legacy boot import (`import_legacy_state_into_agent_tree`),
    /// load `<home>/scopes/tree.json` into `self.agent_tree`, and reconcile live daemon state.
    pub(crate) async fn hydrate_agent_tree_on_boot(&self) -> CoreResult<()> {
        let home_str = self.config().home_dir.to_string_lossy().into_owned();
        let now_ms = self.clock().now_ms();
        let _ = import_legacy_state_into_agent_tree(self.fs().as_ref(), &home_str, now_ms).await?;
        let loaded = AgentTree::load_or_new(self.fs().as_ref(), &home_str).await?;
        *self.agent_tree.lock().await = loaded;
        self.sync_agent_tree_snapshot().await?;
        Ok(())
    }

    /// Deterministically persist `self.agent_tree` to `<home>/scopes/tree.json` via `WorkspaceFs`.
    pub(crate) async fn persist_agent_tree(&self) -> CoreResult<()> {
        let home_str = self.config().home_dir.to_string_lossy().into_owned();
        let snapshot = self.agent_tree.lock().await.clone();
        snapshot.save(self.fs().as_ref(), &home_str).await
    }

    /// Reconcile live CoS, Swarm, Project, Session, and `session_dispositions` state into
    /// `self.agent_tree` without clobbering `AgentTree`-native edges (`parent_id`, `board`,
    /// `privacy`, `policy`, `has_memory`), persisting `<home>/scopes/tree.json` when modified.
    pub(crate) async fn sync_agent_tree_snapshot(&self) -> CoreResult<()> {
        let now_ms = self.clock().now_ms();
        let projects = self
            .project_store()
            .lock()
            .await
            .list()
            .await
            .unwrap_or_default();
        let projects_by_slug: BTreeMap<ProjectSlug, ProjectRecord> =
            projects.into_iter().map(|p| (p.slug.clone(), p)).collect();
        let mut sealed_projects: BTreeSet<ProjectSlug> = projects_by_slug
            .values()
            .filter(|p| {
                p.is_sealed()
                    || p.cos
                        .as_ref()
                        .is_some_and(|c| c.boundary == CosBoundaryPolicy::Sealed)
            })
            .map(|p| p.slug.clone())
            .collect();

        let cos_records = self
            .cos_registry()
            .lock()
            .await
            .list()
            .await
            .unwrap_or_default();
        for rec in &cos_records {
            if rec.boundary == CosBoundaryPolicy::Sealed
                && let Some(ref slug) = rec.project
            {
                sealed_projects.insert(slug.clone());
            }
        }

        let swarm_arcs: Vec<_> = {
            let map = self.swarms_map().lock().await;
            map.values().cloned().collect()
        };
        let mut rosters = Vec::with_capacity(swarm_arcs.len());
        for arc in swarm_arcs {
            rosters.push(arc.lock().await.roster().clone());
        }

        let summaries = self
            .collect_session_summaries(None)
            .await
            .unwrap_or_default();
        let scope_view = self.scope_store().lock().await.clone();
        let live_dispositions = self.session_dispositions_snapshot();

        // Build normalized + canonicalized project path prefixes for fail-closed solo session
        // project attribution (longest prefix match; tie-break in favor of `Sealed` per PR-08).
        let home_norm = normalize_posix_path(self.config().home_dir.to_string_lossy().as_ref());
        let projects_root = format!("{home_norm}/projects");
        let mut project_prefixes: Vec<(String, ProjectSlug, bool)> = Vec::new();
        for (slug, proj) in &projects_by_slug {
            let sealed = sealed_projects.contains(slug);
            push_project_prefix(&mut project_prefixes, &proj.repo_path, slug, sealed);
            if let Ok(canon) = std::fs::canonicalize(&proj.repo_path) {
                push_project_prefix(
                    &mut project_prefixes,
                    canon.to_string_lossy().as_ref(),
                    slug,
                    sealed,
                );
            }
            push_project_prefix(
                &mut project_prefixes,
                &format!("{projects_root}/{}", slug.as_str()),
                slug,
                sealed,
            );
        }
        for rec in &cos_records {
            if let Some(ref slug) = rec.project {
                let sealed = sealed_projects.contains(slug);
                push_project_prefix(&mut project_prefixes, &rec.home_dir, slug, sealed);
            }
        }

        let mut tree = self.agent_tree.lock().await;
        let mut changed = false;

        // 1. Root Chief of Staff (`user-agent`)
        for rec in cos_records.iter().filter(|r| r.project.is_none()) {
            let id = AgentId::from(ROOT_AGENT_ID);
            let pinned = match &rec.placement {
                UserAgentPlacement::Pinned { server_id } => Some(PeerId::from(server_id.as_str())),
            };
            let live_disp = live_dispositions.get(&rec.session_id);
            if tree.get(&id).is_some() {
                changed |= tree.sync_existing_node_runtime(
                    &id,
                    Some(&rec.model),
                    live_disp,
                    Some(rec.enabled),
                    None,
                    Some(&pinned),
                    Some(rec.epoch),
                    None,
                    Some(&rec.home_dir),
                    now_ms,
                );
            } else if tree.get_by_session(&rec.session_id).is_none() {
                let repl = rec.replication_scope;
                let label = if rec.label.trim().is_empty() {
                    "Chief of Staff".to_owned()
                } else {
                    rec.label.clone()
                };
                let created = if rec.created_at_ms == 0 {
                    now_ms
                } else {
                    rec.created_at_ms
                };
                let node = AgentNode {
                    id,
                    slug: ROOT_AGENT_SLUG.to_owned(),
                    parent_id: None,
                    session_id: rec.session_id.clone(),
                    label,
                    project: None,
                    privacy: PrivacyBoundary::OwnerPrivate,
                    replication: repl,
                    single_voice: false,
                    policy: ScopePolicy {
                        default_model: Some(rec.model.clone()),
                        persistent: Some(true),
                        ..ScopePolicy::default()
                    },
                    model: rec.model.clone(),
                    workspace_mode: WorkspaceMode::Isolated,
                    workspace_path: rec.home_dir.clone(),
                    branch: None,
                    direnv_mode: None,
                    shared_cached_content: None,
                    has_memory: true,
                    boot_skills: vec![chief_of_staff_boot_snapshot()],
                    board: None,
                    disposition: live_disp.cloned().unwrap_or(AgentDisposition::Idle {
                        implicit: false,
                        summary: None,
                    }),
                    dispatch_epoch: 0,
                    fault_counters: MemberFaultCounters::default(),
                    ephemeral: false,
                    enabled: rec.enabled,
                    archived: false,
                    archived_at_ms: None,
                    provenance: None,
                    pinned_node: pinned,
                    lease_epoch: rec.epoch,
                    remote_dispatched: false,
                    created_at_ms: created,
                    updated_at_ms: rec.updated_at_ms.max(created),
                };
                if tree.insert_node(node).is_ok() {
                    changed = true;
                }
            }
        }

        // 2. Project Chiefs of Staff (`cos.<slug>`)
        for rec in cos_records.iter().filter(|r| r.project.is_some()) {
            let Some(ref slug) = rec.project else {
                continue;
            };
            let Ok(cos_id) = project_cos_scope_id(slug) else {
                continue;
            };
            let is_sealed = sealed_projects.contains(slug);
            let pinned = match &rec.placement {
                UserAgentPlacement::Pinned { server_id } => Some(PeerId::from(server_id.as_str())),
            };
            let live_disp = live_dispositions.get(&rec.session_id);
            if tree.get(&cos_id).is_some() {
                changed |= tree.sync_existing_node_runtime(
                    &cos_id,
                    Some(&rec.model),
                    live_disp,
                    Some(rec.enabled),
                    None,
                    Some(&pinned),
                    Some(rec.epoch),
                    None,
                    Some(&rec.home_dir),
                    now_ms,
                );
                if is_sealed {
                    changed |= tree.upgrade_subtree_to_sealed(&cos_id, now_ms);
                }
            } else if tree.get_by_session(&rec.session_id).is_none() {
                let root_exists = tree.get(&AgentId::from(ROOT_AGENT_ID)).is_some();
                let proj = projects_by_slug.get(slug);
                let (privacy, replication, parent_id) = if is_sealed {
                    (
                        PrivacyBoundary::Sealed,
                        ReplicationScope::OwnerDevicesOnly,
                        None,
                    )
                } else {
                    let parent = if root_exists {
                        Some(AgentId::from(ROOT_AGENT_ID))
                    } else {
                        None
                    };
                    let owner_only = rec.replication_scope == ReplicationScope::OwnerDevicesOnly
                        || parent
                            .as_ref()
                            .and_then(|pid| tree.get(pid))
                            .is_some_and(|p| p.replication == ReplicationScope::OwnerDevicesOnly);
                    let repl = if owner_only {
                        ReplicationScope::OwnerDevicesOnly
                    } else {
                        ReplicationScope::MeshWide
                    };
                    (PrivacyBoundary::OwnerPrivate, repl, parent)
                };
                let label = if rec.label.trim().is_empty() {
                    format!("{} CoS", slug.as_str())
                } else {
                    rec.label.clone()
                };
                let created = if rec.created_at_ms == 0 {
                    now_ms
                } else {
                    rec.created_at_ms
                };
                let node = AgentNode {
                    id: cos_id,
                    slug: tree
                        .allocate_unique_slug(parent_id.as_ref(), slug.as_str())
                        .unwrap_or_else(|_| slug.as_str().to_owned()),
                    parent_id,
                    session_id: rec.session_id.clone(),
                    label,
                    project: Some(slug.clone()),
                    privacy,
                    replication,
                    single_voice: true,
                    policy: ScopePolicy {
                        default_model: Some(rec.model.clone()),
                        token_budget: proj.and_then(|p| p.token_budget.clone()),
                        reflection_policy: proj.map(|p| p.reflection_policy),
                        mcp_config_path: proj.and_then(|p| p.mcp_config_path.clone()),
                        persistent: Some(true),
                        ..ScopePolicy::default()
                    },
                    model: rec.model.clone(),
                    workspace_mode: WorkspaceMode::Isolated,
                    workspace_path: rec.home_dir.clone(),
                    branch: None,
                    direnv_mode: proj.and_then(|p| p.direnv_mode),
                    shared_cached_content: None,
                    has_memory: true,
                    boot_skills: vec![project_cos_boot_snapshot()],
                    board: None,
                    disposition: live_disp.cloned().unwrap_or(AgentDisposition::Idle {
                        implicit: false,
                        summary: None,
                    }),
                    dispatch_epoch: 0,
                    fault_counters: MemberFaultCounters::default(),
                    ephemeral: false,
                    enabled: rec.enabled,
                    archived: false,
                    archived_at_ms: None,
                    provenance: None,
                    pinned_node: pinned,
                    lease_epoch: rec.epoch,
                    remote_dispatched: false,
                    created_at_ms: created,
                    updated_at_ms: rec.updated_at_ms.max(created),
                };
                if tree.insert_node(node).is_ok() {
                    changed = true;
                }
            }
        }

        // 3. Swarm members (topological by parent)
        for roster in &rosters {
            let Ok(board_scope_id) = ScopeId::new(roster.swarm_id.as_str()) else {
                continue;
            };
            let is_sealed_swarm = roster
                .project
                .as_ref()
                .is_some_and(|p| sealed_projects.contains(p));
            let coord_parent_id: Option<AgentId> = roster.project.as_ref().and_then(|slug| {
                project_cos_scope_id(slug)
                    .ok()
                    .filter(|cid| tree.get(cid).is_some())
            });

            let mut remaining: BTreeSet<String> = roster.members.keys().cloned().collect();
            let mut processed: BTreeSet<String> = BTreeSet::new();
            let mut resolved_ids: BTreeMap<String, AgentId> = BTreeMap::new();

            while !remaining.is_empty() {
                let mut ready: Vec<(u32, String)> = remaining
                    .iter()
                    .filter_map(|name| {
                        let m = &roster.members[name];
                        let pname = m
                            .parent
                            .as_deref()
                            .or(m.spawned_by.as_deref())
                            .filter(|p| *p != name.as_str() && roster.members.contains_key(*p));
                        let ok = pname.is_none_or(|p| processed.contains(p));
                        ok.then_some((m.depth, name.clone()))
                    })
                    .collect();
                if ready.is_empty() {
                    break;
                }
                ready.sort();
                for (_, member_name) in ready {
                    remaining.remove(&member_name);
                    let member = &roster.members[&member_name];
                    let disp = live_dispositions
                        .get(&member.session_id)
                        .cloned()
                        .unwrap_or_else(|| disposition_from_member_state(member.state));
                    if let Some(existing_id) = tree
                        .get_by_session(&member.session_id)
                        .map(|n| n.id.clone())
                    {
                        resolved_ids.insert(member_name.clone(), existing_id.clone());
                        changed |= tree.sync_existing_node_runtime(
                            &existing_id,
                            Some(&member.model),
                            Some(&disp),
                            None,
                            Some(roster.archived),
                            Some(&member.host_peer),
                            None,
                            Some(&member.branch),
                            Some(&member.workspace_path),
                            now_ms,
                        );
                        if is_sealed_swarm {
                            changed |= tree.upgrade_subtree_to_sealed(&existing_id, now_ms);
                        }
                        processed.insert(member_name);
                        continue;
                    }

                    let pname = member
                        .parent
                        .as_deref()
                        .or(member.spawned_by.as_deref())
                        .filter(|p| *p != member_name.as_str() && roster.members.contains_key(*p));
                    let parent_id = match pname {
                        Some(p) => resolved_ids.get(p).cloned(),
                        None => coord_parent_id.clone(),
                    };
                    let raw_id = if member_name == COORDINATOR_NAME {
                        board_scope_id.as_str().to_owned()
                    } else {
                        format!("{}.{}", board_scope_id.as_str(), member_name)
                    };
                    let Ok(agent_id) = tree.allocate_unique_id(&raw_id) else {
                        processed.insert(member_name);
                        continue;
                    };
                    let (privacy, replication) = if is_sealed_swarm {
                        (PrivacyBoundary::Sealed, ReplicationScope::OwnerDevicesOnly)
                    } else if let Some(ref pid) = parent_id
                        && let Some(pnode) = tree.get(pid)
                    {
                        (pnode.privacy, pnode.replication)
                    } else {
                        (PrivacyBoundary::Standard, ReplicationScope::MeshWide)
                    };
                    let raw_slug = if member_name == COORDINATOR_NAME {
                        roster.swarm_id.as_str()
                    } else {
                        member_name.as_str()
                    };
                    let slug = tree
                        .allocate_unique_slug(parent_id.as_ref(), raw_slug)
                        .unwrap_or_else(|_| agent_id.as_str().to_owned());
                    let created = if roster.created_at_ms == 0 {
                        now_ms
                    } else {
                        roster.created_at_ms
                    };
                    let node = AgentNode {
                        id: agent_id.clone(),
                        slug,
                        parent_id,
                        session_id: member.session_id.clone(),
                        label: member_name.clone(),
                        project: roster.project.clone(),
                        privacy,
                        replication,
                        single_voice: false,
                        policy: ScopePolicy::default(),
                        model: member.model.clone(),
                        workspace_mode: member.workspace_mode,
                        workspace_path: member.workspace_path.clone(),
                        branch: member.branch.clone(),
                        direnv_mode: None,
                        shared_cached_content: None,
                        has_memory: false,
                        boot_skills: Vec::new(),
                        board: Some(BoardBinding {
                            board_scope_id: board_scope_id.clone(),
                            handle: member_name.clone(),
                            last_board_seq: member.last_board_seq,
                        }),
                        disposition: disp,
                        dispatch_epoch: 0,
                        fault_counters: member.fault_counters,
                        ephemeral: member.ephemeral,
                        enabled: true,
                        archived: roster.archived,
                        archived_at_ms: roster.archived_at_ms,
                        provenance: None,
                        pinned_node: member.host_peer.clone(),
                        lease_epoch: 0,
                        remote_dispatched: member.host_peer.is_some(),
                        created_at_ms: created,
                        updated_at_ms: now_ms.max(created),
                    };
                    if tree.insert_node(node).is_ok() {
                        resolved_ids.insert(member_name.clone(), agent_id);
                        changed = true;
                    }
                    processed.insert(member_name);
                }
            }
        }

        // 4. Solo sessions (skip any session already tracked by an AgentNode)
        for summary in &summaries {
            if let Some(existing_id) = tree
                .get_by_session(&summary.session_id)
                .map(|n| n.id.clone())
            {
                let live_disp = live_dispositions.get(&summary.session_id);
                changed |= tree.sync_existing_node_runtime(
                    &existing_id,
                    Some(&summary.model),
                    live_disp,
                    None,
                    None,
                    None,
                    None,
                    None,
                    Some(&summary.workspace_path),
                    now_ms,
                );
                let existing_proj = tree.get(&existing_id).and_then(|n| n.project.clone());
                let inferred_proj = existing_proj
                    .or_else(|| match_project_prefix(&summary.workspace_path, &project_prefixes));
                if let Some(proj) = inferred_proj
                    && sealed_projects.contains(&proj)
                {
                    changed |= tree.upgrade_subtree_to_sealed(&existing_id, now_ms);
                }
                continue;
            }

            let legacy_rec = scope_view.get_agent(summary.session_id.as_str()).cloned();
            let matched_project = legacy_rec
                .as_ref()
                .and_then(|r| r.project.clone())
                .or_else(|| match_project_prefix(&summary.workspace_path, &project_prefixes));
            let is_sealed = matched_project
                .as_ref()
                .is_some_and(|p| sealed_projects.contains(p));
            let parent_id = matched_project.as_ref().and_then(|slug| {
                project_cos_scope_id(slug)
                    .ok()
                    .filter(|cid| tree.get(cid).is_some())
            });
            let (privacy, replication) = if is_sealed {
                (PrivacyBoundary::Sealed, ReplicationScope::OwnerDevicesOnly)
            } else if let Some(ref pid) = parent_id
                && let Some(pnode) = tree.get(pid)
            {
                (pnode.privacy, pnode.replication)
            } else {
                (PrivacyBoundary::Standard, ReplicationScope::MeshWide)
            };
            let Ok(agent_id) = tree.allocate_unique_id(summary.session_id.as_str()) else {
                continue;
            };
            let slug = tree
                .allocate_unique_slug(parent_id.as_ref(), summary.session_id.as_str())
                .unwrap_or_else(|_| agent_id.as_str().to_owned());
            let label = summary
                .title
                .clone()
                .filter(|t| !t.trim().is_empty())
                .unwrap_or_else(|| summary.session_id.as_str().to_owned());
            let created = if summary.created_at_ms == 0 {
                now_ms
            } else {
                summary.created_at_ms
            };
            let node = AgentNode {
                id: agent_id,
                slug,
                parent_id,
                session_id: summary.session_id.clone(),
                label,
                project: matched_project,
                privacy,
                replication,
                single_voice: false,
                policy: ScopePolicy::default(),
                model: summary.model.clone(),
                workspace_mode: legacy_rec
                    .as_ref()
                    .and_then(|r| r.workspace_mode)
                    .unwrap_or(WorkspaceMode::Inherit),
                workspace_path: summary.workspace_path.clone(),
                branch: legacy_rec.as_ref().and_then(|r| r.branch.clone()),
                direnv_mode: summary.direnv_mode,
                shared_cached_content: None,
                has_memory: false,
                boot_skills: scope_view
                    .agent_boot_skills(summary.session_id.as_str())
                    .to_vec(),
                board: None,
                disposition: live_dispositions
                    .get(&summary.session_id)
                    .cloned()
                    .unwrap_or(AgentDisposition::Idle {
                        implicit: false,
                        summary: None,
                    }),
                dispatch_epoch: 0,
                fault_counters: MemberFaultCounters::default(),
                ephemeral: false,
                enabled: true,
                archived: false,
                archived_at_ms: None,
                provenance: scope_view
                    .agent_provenance(summary.session_id.as_str())
                    .cloned(),
                pinned_node: legacy_rec.as_ref().and_then(|r| r.host_peer.clone()),
                lease_epoch: 0,
                remote_dispatched: false,
                created_at_ms: created,
                updated_at_ms: now_ms.max(created),
            };
            if tree.insert_node(node).is_ok() {
                changed = true;
            }
        }

        // 4b. Prune deleted Project CoS nodes whose backing CosRecord was removed (`project.delete`).
        let live_cos_ids: BTreeSet<AgentId> =
            cos_records.iter().map(|r| r.cos_id.clone()).collect();
        let stale_cos_ids: Vec<AgentId> = tree
            .iter()
            .filter(|(id, _)| {
                is_cos_scope_id(id) && id.as_str() != ROOT_AGENT_ID && !live_cos_ids.contains(*id)
            })
            .map(|(id, _)| id.clone())
            .collect();
        for stale_id in stale_cos_ids {
            if tree.remove_leaf_node(&stale_id).is_ok() {
                changed = true;
            }
        }

        // 5. Enforce logical-OR Sealed upgrade on any already-present project node.
        let sealed_node_ids: Vec<AgentId> = tree
            .iter()
            .filter(|(_, n)| {
                n.project
                    .as_ref()
                    .is_some_and(|p| sealed_projects.contains(p))
                    && n.privacy != PrivacyBoundary::Sealed
            })
            .map(|(id, _)| id.clone())
            .collect();
        for id in sealed_node_ids {
            changed |= tree.upgrade_subtree_to_sealed(&id, now_ms);
        }

        let snapshot_to_save = changed.then(|| tree.clone());
        drop(tree);

        if let Some(snap) = snapshot_to_save {
            let home_str = self.config().home_dir.to_string_lossy().into_owned();
            snap.save(self.fs().as_ref(), &home_str).await?;
        }
        Ok(())
    }

    // -------------------------------------------------------------------------
    // 2. Universal `AgentAccessCaller` & Authorization Helpers
    // -------------------------------------------------------------------------

    /// Resolve a caller's [`AgentId`] in `tree` when `caller` is `CallerKind::Agent`.
    pub(crate) fn caller_agent_id_in_tree(
        caller: &CallerKind,
        tree: &AgentTree,
    ) -> Option<AgentId> {
        let CallerKind::Agent(identity) = caller else {
            return None;
        };
        if let Some(node) = tree.get_by_session(&identity.session_id) {
            return Some(node.id.clone());
        }
        if tree.get(&identity.scope_id).is_some() {
            return Some(identity.scope_id.clone());
        }
        Some(identity.scope_id.clone())
    }

    /// Map local `HumanOperator`, local `Agent(identity)` (bound via `EPSILON_CALLER_TOKEN`),
    /// and remote `VerifiedMeshPeer` (+ `_mesh_cos_provenance` if present) into
    /// [`epsilon_core::AgentAccessCaller`] (`[D58]`, `[D86]`, `PR-08`, ADR 0028).
    pub(crate) fn build_agent_access_caller(
        &self,
        caller: &CallerKind,
        peer_ctx: Option<&VerifiedMeshPeer>,
        tree: &AgentTree,
    ) -> AgentAccessCaller {
        match (caller, peer_ctx) {
            (CallerKind::HumanOperator, None) => AgentAccessCaller::LocalOwner,
            (CallerKind::HumanOperator, Some(peer)) => AgentAccessCaller::MeshPeer {
                peer_id: peer.auth_node.peer_id.clone(),
                trust_tier: peer.auth_node.trust_tier,
                allowed_projects: peer.auth_node.allowed_projects.iter().cloned().collect(),
            },
            (CallerKind::Agent(identity), None) => {
                let agent_id = Self::caller_agent_id_in_tree(caller, tree)
                    .unwrap_or_else(|| identity.scope_id.clone());
                AgentAccessCaller::Agent { agent_id }
            }
            (CallerKind::Agent(identity), Some(peer)) => {
                if let Some(node) = tree.get_by_session(&identity.session_id) {
                    return AgentAccessCaller::Agent {
                        agent_id: node.id.clone(),
                    };
                }
                if tree.get(&identity.scope_id).is_some() {
                    return AgentAccessCaller::Agent {
                        agent_id: identity.scope_id.clone(),
                    };
                }
                if let Some(cos_slug) = parse_project_cos_scope_id(&identity.scope_id) {
                    if !peer.auth_node.allowed_projects.is_empty()
                        && !peer.auth_node.allowed_projects.contains(&cos_slug)
                    {
                        return AgentAccessCaller::Agent {
                            agent_id: identity.scope_id.clone(),
                        };
                    }
                    // NEVER escalate an absent remote CoS to `OwnerDevice`: clamp to `DevServer`
                    // and strictly scope to `{cos_slug}` (`PR-08`, `[D58]`).
                    let clamped_tier = if peer.auth_node.trust_tier == NodeTrustTier::OwnerDevice {
                        NodeTrustTier::DevServer
                    } else {
                        peer.auth_node.trust_tier
                    };
                    return AgentAccessCaller::MeshPeer {
                        peer_id: peer.auth_node.peer_id.clone(),
                        trust_tier: clamped_tier,
                        allowed_projects: BTreeSet::from([cos_slug]),
                    };
                }
                if identity.scope_id.as_str() == USER_AGENT_SCOPE_ID {
                    return AgentAccessCaller::MeshPeer {
                        peer_id: peer.auth_node.peer_id.clone(),
                        trust_tier: NodeTrustTier::DevServer,
                        allowed_projects: peer.auth_node.allowed_projects.iter().cloned().collect(),
                    };
                }
                AgentAccessCaller::Agent {
                    agent_id: identity.scope_id.clone(),
                }
            }
        }
    }

    pub(crate) fn is_agent_node_visible(
        &self,
        caller: &CallerKind,
        peer_ctx: Option<&VerifiedMeshPeer>,
        target: &AgentNode,
        tree: &AgentTree,
    ) -> bool {
        let primary = self.build_agent_access_caller(caller, peer_ctx, tree);
        if !is_agent_visible_to(&primary, target, tree) {
            return false;
        }
        if let (CallerKind::Agent(_), Some(peer)) = (caller, peer_ctx) {
            let transport = AgentAccessCaller::MeshPeer {
                peer_id: peer.auth_node.peer_id.clone(),
                trust_tier: peer.auth_node.trust_tier,
                allowed_projects: peer.auth_node.allowed_projects.iter().cloned().collect(),
            };
            if !is_agent_visible_to(&transport, target, tree) {
                return false;
            }
        }
        true
    }

    pub(crate) fn enforce_agent_access(
        &self,
        caller: &CallerKind,
        peer_ctx: Option<&VerifiedMeshPeer>,
        target: &AgentNode,
        is_mutating: bool,
        tree: &AgentTree,
    ) -> Result<(), RpcError> {
        let primary = self.build_agent_access_caller(caller, peer_ctx, tree);
        authorize_agent_access(&primary, target, is_mutating, tree).map_err(map_agent_authz_err)?;
        if let (CallerKind::Agent(identity), Some(peer)) = (caller, peer_ctx) {
            let transport = AgentAccessCaller::MeshPeer {
                peer_id: peer.auth_node.peer_id.clone(),
                trust_tier: peer.auth_node.trust_tier,
                allowed_projects: peer.auth_node.allowed_projects.iter().cloned().collect(),
            };
            authorize_agent_access(&transport, target, is_mutating, tree)
                .map_err(map_agent_authz_err)?;

            // Enforce single_voice for remote Global CoS even if `"user-agent"` is absent locally.
            if is_mutating
                && identity.scope_id.as_str() == USER_AGENT_SCOPE_ID
                && tree.get(&identity.scope_id).is_none()
                && let Some(ref proj) = target.project
            {
                let blocked_by_sv = tree.iter().any(|(sv_id, sv_node)| {
                    sv_node.single_voice
                        && sv_node.enabled
                        && sv_node.project.as_ref() == Some(proj)
                        && sv_id != &target.id
                });
                if blocked_by_sv {
                    return Err(RpcError::new(
                        error_codes::INVALID_STATE,
                        format!(
                            "unauthorized: remote global CoS cannot directly mutate descendant '{}' past single_voice boundary",
                            target.id
                        ),
                    ));
                }
            }
        }
        Ok(())
    }

    pub(crate) fn resolve_visible_agent_node(
        &self,
        raw_target: &str,
        caller: &CallerKind,
        peer_ctx: Option<&VerifiedMeshPeer>,
        tree: &AgentTree,
    ) -> Result<AgentId, RpcError> {
        let caller_id = Self::caller_agent_id_in_tree(caller, tree);
        tree.resolve_path(raw_target, caller_id.as_ref(), |node| {
            self.is_agent_node_visible(caller, peer_ctx, node, tree)
        })
        .map_err(map_agent_authz_err)
    }

    /// Project an [`AgentNode`] into a `PR-02`-compatible [`AgentRecord`] overlaying live
    /// session/disposition state.
    pub(crate) fn project_node_to_agent_record(
        node: &AgentNode,
        tree: &AgentTree,
        swarm_ids: &BTreeSet<SwarmId>,
        live_session_states: &BTreeMap<SessionId, AgentLifecycleState>,
        live_dispositions: &BTreeMap<SessionId, AgentDisposition>,
    ) -> AgentRecord {
        let is_cos = node.id.as_str() == ROOT_AGENT_ID || is_cos_scope_id(&node.id);
        let swarm_id = node
            .board
            .as_ref()
            .map(|b| SwarmId::from(b.board_scope_id.as_str()))
            .filter(|sid| swarm_ids.contains(sid));

        let (kind, agent_id, name, parent) = if is_cos {
            let aid = match &node.project {
                Some(slug) => {
                    project_cos_agent_id(slug).unwrap_or_else(|_| format!("cos/{}", slug.as_str()))
                }
                None => USER_AGENT_AGENT_ID.to_owned(),
            };
            (AgentKind::UserAgent, aid.clone(), aid, None)
        } else if let Some(ref sw_id) = swarm_id {
            let handle = node
                .board
                .as_ref()
                .map(|b| b.handle.clone())
                .unwrap_or_else(|| node.slug.clone());
            let aid = format!("{sw_id}/{handle}");
            let parent_handle = node.parent_id.as_ref().and_then(|pid| {
                tree.get(pid).and_then(|p| {
                    p.board
                        .as_ref()
                        .filter(|b| b.board_scope_id.as_str() == sw_id.as_str())
                        .map(|b| b.handle.clone())
                })
            });
            (AgentKind::SwarmMember, aid, handle, parent_handle)
        } else {
            let parent_id = node.parent_id.as_ref().map(|pid| pid.as_str().to_owned());
            (
                AgentKind::Solo,
                node.id.as_str().to_owned(),
                node.label.clone(),
                parent_id,
            )
        };

        let depth = if swarm_id.is_some() {
            // Depth within the swarm hierarchy for PR-02 compatibility.
            let mut d = 0u32;
            let mut cur = node.parent_id.as_ref();
            while let Some(pid) = cur {
                let Some(p) = tree.get(pid) else { break };
                let same_swarm = p.board.as_ref().is_some_and(|b| {
                    swarm_id
                        .as_ref()
                        .is_some_and(|sw| b.board_scope_id.as_str() == sw.as_str())
                });
                if !same_swarm {
                    break;
                }
                d = d.saturating_add(1);
                cur = p.parent_id.as_ref();
            }
            d
        } else {
            tree.ancestors(&node.id).len() as u32
        };

        let effective_disp = live_dispositions
            .get(&node.session_id)
            .unwrap_or(&node.disposition);
        let state = if kind == AgentKind::SwarmMember
            || effective_disp.is_terminal()
            || effective_disp.is_working()
        {
            AgentLifecycleState::from(effective_disp)
        } else if let Some(&live_state) = live_session_states.get(&node.session_id) {
            live_state
        } else {
            AgentLifecycleState::from(effective_disp)
        };

        AgentRecord {
            agent_id,
            session_id: node.session_id.clone(),
            kind,
            name,
            state,
            model: node.model.clone(),
            workspace_path: node.workspace_path.clone(),
            workspace_mode: Some(node.workspace_mode),
            branch: node.branch.clone(),
            project: node.project.clone(),
            swarm_id,
            host_peer: node.pinned_node.clone(),
            parent,
            depth,
            epoch: (node.lease_epoch > 0 || is_cos).then_some(node.lease_epoch),
            created_at_ms: node.created_at_ms,
        }
    }
}

fn disposition_from_member_state(state: MemberState) -> AgentDisposition {
    match state {
        MemberState::Working => AgentDisposition::Working,
        MemberState::Waiting => AgentDisposition::Waiting {
            reason: WaitReason::ExternalEvent,
        },
        MemberState::Stopped => AgentDisposition::Stopped {
            reason: "stopped".to_owned(),
        },
        MemberState::Killed => AgentDisposition::Killed {
            reason: "killed".to_owned(),
        },
    }
}

fn map_agent_authz_err(err: CoreError) -> RpcError {
    match err {
        CoreError::NotFound(msg) => RpcError::new(error_codes::NOT_FOUND, msg),
        CoreError::InvalidState(msg) => RpcError::new(error_codes::INVALID_STATE, msg),
        CoreError::InvalidEntry(msg) if msg.starts_with("unauthorized:") => {
            RpcError::new(error_codes::INVALID_STATE, msg)
        }
        other => map_core_err(other),
    }
}

// -----------------------------------------------------------------------------
// 3. Real `--parent` Spawning with Lazy Board Attachment & Monotonic Narrowing
// -----------------------------------------------------------------------------

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct AgentSpawnParentParams {
    parent: String,
    #[serde(default, alias = "slug", alias = "agent_name")]
    name: Option<String>,
    #[serde(default, alias = "title")]
    label: Option<String>,
    #[serde(default)]
    project: Option<ProjectSlug>,
    #[serde(default)]
    privacy: Option<PrivacyBoundary>,
    #[serde(default)]
    replication: Option<ReplicationScope>,
    #[serde(default)]
    single_voice: Option<bool>,
    #[serde(default)]
    policy: Option<ScopePolicy>,
    #[serde(default)]
    model: Option<ModelInput>,
    #[serde(default)]
    workspace_mode: Option<WorkspaceMode>,
    #[serde(default)]
    workspace_path: Option<String>,
    #[serde(default)]
    branch: Option<String>,
    #[serde(default)]
    skills: Option<Vec<String>>,
    #[serde(default)]
    has_memory: Option<bool>,
    #[serde(default)]
    new_board: Option<bool>,
    #[serde(default)]
    brief: Option<String>,
    #[serde(default)]
    system_prompt: Option<String>,
    #[serde(default, alias = "pin")]
    pinned_node: Option<PeerId>,
    #[serde(default)]
    ephemeral: Option<bool>,
    #[serde(default)]
    persistent: Option<bool>,
    #[serde(default)]
    trigger_op_id: Option<String>,
    #[serde(default)]
    no_recurse: Option<bool>,
    #[serde(default)]
    kind: Option<AgentKind>,
    #[allow(dead_code)]
    #[serde(default)]
    provenance: Option<Value>,
}

impl DaemonState {
    /// Spawn a child [`AgentNode`] under ANY existing `parent` node (`/` path or `AgentId`),
    /// enforcing `authorize_agent_access`, `workspace_path -> ProjectSlug` containment,
    /// monotonic narrowing, lazy Board attachment (`attach_board_on_child_spawn`), `Isolated`
    /// parent -> `Worktree` child repo resolution, and private outside-repo `MEMORY.md`
    /// (`[D58]`, `[D86]`, `PR-08`, ADR 0028).
    pub(crate) async fn spawn_agent_with_parent(
        self: &Arc<Self>,
        map: Map<String, Value>,
        caller: CallerKind,
    ) -> Result<Value, RpcError> {
        let params: AgentSpawnParentParams = parse_params(Value::Object(map))?;
        if matches!(params.kind, Some(AgentKind::UserAgent)) {
            return Err(RpcError::new(
                RpcError::INVALID_PARAMS,
                "cannot combine 'parent' with kind 'user_agent'",
            ));
        }

        let _ = self.sync_agent_tree_snapshot().await;
        let peer_ctx = current_verified_mesh_peer();
        let now_ms = self.clock().now_ms();

        // 1. Resolve & authorize parent fail-closed (Sealed anti-oracle NOT_FOUND, single_voice).
        let (parent_node, caller_agent_id) = {
            let tree = self.agent_tree.lock().await;
            let parent_id =
                self.resolve_visible_agent_node(&params.parent, &caller, peer_ctx.as_ref(), &tree)?;
            let parent = tree.get(&parent_id).cloned().ok_or_else(|| {
                RpcError::new(
                    error_codes::NOT_FOUND,
                    format!("agent not found: '{}'", params.parent),
                )
            })?;
            self.enforce_agent_access(&caller, peer_ctx.as_ref(), &parent, true, &tree)?;
            if !parent.enabled {
                return Err(RpcError::new(
                    error_codes::INVALID_STATE,
                    format!("parent agent '{}' is disabled", parent.id),
                ));
            }
            if parent.archived {
                return Err(RpcError::new(
                    error_codes::INVALID_STATE,
                    format!("parent agent '{}' is archived", parent.id),
                ));
            }
            if parent.disposition.is_terminal() {
                return Err(RpcError::new(
                    error_codes::INVALID_STATE,
                    format!("parent agent '{}' is in terminal disposition", parent.id),
                ));
            }
            (parent, Self::caller_agent_id_in_tree(&caller, &tree))
        };

        // 2. Bind `workspace_path` -> `ProjectSlug` fail-closed BEFORE boundary checks.
        let ws_bound_project: Option<ProjectSlug> = if let Some(ref raw_ws) = params.workspace_path
            && !raw_ws.trim().is_empty()
        {
            match self.resolve_project_for_canonical_path(raw_ws, None).await {
                Ok((proj, _)) => Some(proj),
                Err(err) => {
                    if peer_ctx.is_some()
                        || parent_node.project.is_some()
                        || params.project.is_some()
                    {
                        return Err(err);
                    }
                    None
                }
            }
        } else {
            None
        };

        if let (Some(req_p), Some(ws_p)) = (&params.project, &ws_bound_project)
            && req_p != ws_p
        {
            return Err(RpcError::new(
                RpcError::INVALID_PARAMS,
                format!(
                    "agent.spawn 'project' ('{req_p}') conflicts with workspace_path project ('{ws_p}')"
                ),
            ));
        }

        let child_project = ws_bound_project
            .or(params.project.clone())
            .or_else(|| parent_node.project.clone());

        // Enforce monotonic `parent_node.project` boundary BEFORE looking up project records
        // so cross-project probes cannot distinguish nonexistent vs `Sealed` projects (`PR-08`).
        if let Some(ref pp) = parent_node.project
            && child_project.as_ref() != Some(pp)
        {
            return Err(RpcError::new(
                error_codes::INVALID_STATE,
                format!(
                    "agent.spawn project {:?} violates monotonic parent project '{pp}' [D58]",
                    child_project
                ),
            ));
        }

        // Check project record (if any) for Sealed logical OR & Area kind checks.
        let project_record: Option<ProjectRecord> = if let Some(ref slug) = child_project {
            match self.project_store().lock().await.get(slug.as_str()).await {
                Ok(rec) => Some(rec),
                Err(CoreError::NotFound(_)) => None,
                Err(err) => return Err(map_core_err(err)),
            }
        } else {
            None
        };
        let project_is_sealed = project_record.as_ref().is_some_and(|p| {
            p.is_sealed()
                || p.cos
                    .as_ref()
                    .is_some_and(|c| c.boundary == CosBoundaryPolicy::Sealed)
        });
        // Anti-oracle `Sealed` check: return uniform `NOT_FOUND` for unauthorized callers targeting
        // a `Sealed` project OR a nonexistent project explicitly named by an agent/peer (`PR-08`).
        if let Some(ref slug) = child_project {
            let can_access_sealed = match (&caller, &peer_ctx) {
                (CallerKind::HumanOperator, None) => true,
                (CallerKind::HumanOperator, Some(peer)) => {
                    peer.auth_node.trust_tier == NodeTrustTier::OwnerDevice
                        && (peer.auth_node.allowed_projects.is_empty()
                            || peer.auth_node.allowed_projects.contains(slug))
                }
                (CallerKind::Agent(_), _) => {
                    parent_node.privacy == PrivacyBoundary::Sealed
                        && parent_node.project.as_ref() == Some(slug)
                }
            };
            if project_is_sealed && !can_access_sealed {
                return Err(RpcError::new(
                    error_codes::NOT_FOUND,
                    format!("project '{slug}' not found"),
                ));
            }
            if project_record.is_none() && params.project.is_some() && !can_access_sealed {
                return Err(RpcError::new(
                    error_codes::NOT_FOUND,
                    format!("project '{slug}' not found"),
                ));
            }

            // Enforce Single-Voice Delegation Gate & `[D58]` project containment for agent callers!
            if matches!(caller, CallerKind::Agent(_)) {
                let not_found_msg = format!("project '{slug}' not found");
                self.enforce_single_voice_and_project_boundary(
                    &caller,
                    Some(slug),
                    true,
                    "agent.spawn",
                    Some(&not_found_msg),
                )
                .await?;

                let tree = self.agent_tree.lock().await;
                let sv_blocked = tree.iter().any(|(sv_id, sv_node)| {
                    if !(sv_node.single_voice
                        && sv_node.enabled
                        && sv_node.project.as_ref() == Some(slug))
                    {
                        return false;
                    }
                    let is_self_or_ancestor = caller_agent_id
                        .as_ref()
                        .is_some_and(|cid| cid == sv_id || tree.is_ancestor(sv_id, cid));
                    !is_self_or_ancestor
                });
                if sv_blocked {
                    return Err(RpcError::new(
                        error_codes::INVALID_STATE,
                        format!(
                            "unauthorized: cannot spawn under project '{slug}' bypassing single_voice boundary [D58]"
                        ),
                    ));
                }
            }
        }

        let child_privacy = match params.privacy {
            Some(p) => {
                if project_is_sealed && p != PrivacyBoundary::Sealed {
                    return Err(RpcError::new(
                        error_codes::INVALID_STATE,
                        "child under a Sealed project must use PrivacyBoundary::Sealed",
                    ));
                }
                p
            }
            None => {
                if project_is_sealed {
                    PrivacyBoundary::Sealed
                } else {
                    parent_node.privacy
                }
            }
        };

        // PR-08: Root CoS (or any non-Sealed / unscoped parent) MUST NEVER parent or share a Board
        // with a `Sealed` child — Sealed project roots MUST have `parent_id = None`!
        if child_privacy == PrivacyBoundary::Sealed
            && (parent_node.id.as_str() == USER_AGENT_SCOPE_ID
                || parent_node.privacy != PrivacyBoundary::Sealed
                || parent_node.project.is_none())
        {
            return Err(RpcError::new(
                error_codes::INVALID_STATE,
                format!(
                    "Sealed child cannot be spawned under non-Sealed or unscoped parent '{}' (PR-08)",
                    parent_node.id
                ),
            ));
        }

        let child_replication = match params.replication {
            Some(r) => r,
            None => {
                if child_privacy == PrivacyBoundary::Sealed {
                    ReplicationScope::OwnerDevicesOnly
                } else {
                    parent_node.replication
                }
            }
        };

        let mut requested_policy = params.policy.unwrap_or_default();
        if let Some(persistent) = params.persistent {
            requested_policy.persistent = Some(persistent);
        }
        let child_policy = parent_node.policy.narrow_child(&requested_policy);

        // 3. Determine model & validate skills against narrowed ScopePolicy.
        let model = match params.model {
            Some(mi) => mi.into_config(),
            None => parent_node.model.clone(),
        };

        // 4. Compute child slug, AgentId, and SessionId.
        let raw_slug = params
            .name
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToOwned::to_owned)
            .unwrap_or_else(|| format!("agent-{}", self.next_short_hex()));
        validate_agent_slug(&raw_slug)
            .map_err(|msg| RpcError::new(RpcError::INVALID_PARAMS, msg))?;
        validate_member_slug(&raw_slug).map_err(map_core_err)?;

        let child_id = {
            let tree = self.agent_tree.lock().await;
            let preferred_id = format!("{}.{}", parent_node.id.as_str(), raw_slug);
            tree.allocate_unique_id(&preferred_id)
                .map_err(map_core_err)?
        };
        let session_id = SessionId::from(format!("sess-{}", self.next_short_hex()));

        // 5. Resolve workspace_mode & workspace_path / worktree base repo fail-closed.
        let requested_mode = params.workspace_mode.unwrap_or(
            if parent_node.workspace_mode == WorkspaceMode::Isolated {
                WorkspaceMode::Isolated
            } else {
                WorkspaceMode::Inherit
            },
        );
        let (planned_ws_path, worktree_base_repo): (String, Option<String>) = match requested_mode {
            WorkspaceMode::Isolated => {
                let iso_dir = self
                    .config()
                    .home_dir
                    .join("scopes")
                    .join(child_id.as_str())
                    .join("workspace");
                (iso_dir.to_string_lossy().into_owned(), None)
            }
            WorkspaceMode::Worktree | WorkspaceMode::Fork => {
                let base_repo = if parent_node.workspace_mode == WorkspaceMode::Isolated {
                    let Some(ref proj) = project_record else {
                        return Err(RpcError::new(
                            RpcError::INVALID_PARAMS,
                            "worktree/fork spawn under isolated parent requires a registered project with a git repository",
                        ));
                    };
                    if proj.kind == ProjectKind::Area {
                        return Err(RpcError::new(
                            RpcError::INVALID_PARAMS,
                            format!(
                                "cannot create git worktree/fork for non-git Area project '{}'",
                                proj.slug
                            ),
                        ));
                    }
                    proj.repo_path.clone()
                } else if let Some(ref proj) = project_record {
                    if proj.kind == ProjectKind::Area {
                        return Err(RpcError::new(
                            RpcError::INVALID_PARAMS,
                            format!(
                                "cannot create git worktree/fork for non-git Area project '{}'",
                                proj.slug
                            ),
                        ));
                    }
                    params
                        .workspace_path
                        .clone()
                        .unwrap_or_else(|| proj.repo_path.clone())
                } else {
                    params
                        .workspace_path
                        .clone()
                        .unwrap_or_else(|| parent_node.workspace_path.clone())
                };
                (base_repo.clone(), Some(base_repo))
            }
            WorkspaceMode::Inherit | WorkspaceMode::None => {
                let ws = params
                    .workspace_path
                    .clone()
                    .filter(|s| !s.trim().is_empty())
                    .unwrap_or_else(|| parent_node.workspace_path.clone());
                (ws, None)
            }
        };

        // Resolve optional boot skills against narrowed ScopePolicy.
        let mut boot_skills = Vec::new();
        if let Some(ref raw_skills) = params.skills
            && !raw_skills.is_empty()
        {
            let parsed_refs: Vec<SkillRef> = raw_skills
                .iter()
                .map(|raw| {
                    raw.parse::<SkillRef>()
                        .map_err(|msg| RpcError::new(RpcError::INVALID_PARAMS, msg))
                })
                .collect::<Result<_, _>>()?;
            let discovery_cfg = DiscoveryConfig::new(
                self.config().global_config_dir.to_string_lossy().as_ref(),
                self.config().home_dir.to_string_lossy().as_ref(),
            );
            let discovery = discover_context(self.fs().as_ref(), &discovery_cfg)
                .await
                .unwrap_or_default();
            let scope_kind = if child_project.is_some() {
                ScopeKind::Project
            } else {
                ScopeKind::Mesh
            };
            boot_skills = resolve_boot_skills(&discovery, &parsed_refs, &child_policy, scope_kind)
                .map_err(map_core_err)?;
        }

        // 6. Enforce agent provenance & spawn budget if caller is an Agent.
        let agent_authored_prov: Option<CausalProvenance> = match &caller {
            CallerKind::Agent(id) => {
                let trigger_op = params
                    .trigger_op_id
                    .clone()
                    .unwrap_or_else(|| format!("agent-spawn:{now_ms}"));
                let req_no_recurse = params.no_recurse.unwrap_or(false);
                let prov = self
                    .enforce_agent_spawn_provenance_and_budget(
                        id,
                        &trigger_op,
                        child_id.as_str(),
                        DEFAULT_MAX_WAKE_DEPTH,
                        req_no_recurse,
                    )
                    .await?;
                Some(prov)
            }
            CallerKind::HumanOperator => None,
        };

        let label = params
            .label
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or(raw_slug.as_str())
            .to_owned();
        let has_memory = params.has_memory.unwrap_or(false);
        let new_board = params.new_board.unwrap_or(false);

        let candidate_node = AgentNode {
            id: child_id.clone(),
            slug: raw_slug.clone(),
            parent_id: Some(parent_node.id.clone()),
            session_id: session_id.clone(),
            label: label.clone(),
            project: child_project.clone(),
            privacy: child_privacy,
            replication: child_replication,
            single_voice: params.single_voice.unwrap_or(false),
            policy: child_policy,
            model: model.clone(),
            workspace_mode: requested_mode,
            workspace_path: planned_ws_path.clone(),
            branch: params.branch.clone(),
            direnv_mode: parent_node.direnv_mode,
            shared_cached_content: None,
            has_memory,
            boot_skills: boot_skills.clone(),
            board: None,
            disposition: AgentDisposition::Idle {
                implicit: false,
                summary: None,
            },
            dispatch_epoch: 0,
            fault_counters: MemberFaultCounters::default(),
            ephemeral: params.ephemeral.unwrap_or(false),
            enabled: true,
            archived: false,
            archived_at_ms: None,
            provenance: agent_authored_prov.clone(),
            pinned_node: params.pinned_node.clone(),
            lease_epoch: 0,
            remote_dispatched: false,
            created_at_ms: now_ms,
            updated_at_ms: now_ms,
        };

        // 7. Transactional pre-validation on cloned tree BEFORE side effects on disk!
        {
            let mut candidate_tree = self.agent_tree.lock().await.clone();
            candidate_tree
                .insert_node(candidate_node.clone())
                .map_err(map_agent_authz_err)?;
            let _ = candidate_tree
                .attach_board_on_child_spawn(&parent_node.id, &child_id, &raw_slug, new_board)
                .map_err(map_agent_authz_err)?;
        }

        // 8. Execute filesystem / worktree / private memory side effects cleanly.
        let (final_ws_path, final_branch) = match (requested_mode, worktree_base_repo) {
            (WorkspaceMode::Isolated, _) => {
                let home = self.config().home_dir.clone();
                let cid = child_id.as_str().to_owned();
                tokio::task::spawn_blocking(move || {
                    ensure_private_scope_dirs(&home, &[&cid, "workspace"])
                })
                .await
                .map_err(|err| RpcError::new(RpcError::INTERNAL_ERROR, err.to_string()))?
                .map_err(map_core_err)?;
                (normalize_posix_path(&planned_ws_path), None)
            }
            (WorkspaceMode::Worktree, Some(base_repo)) => {
                let wt_name = params
                    .branch
                    .clone()
                    .unwrap_or_else(|| sanitize_worktree_worker_name(child_id.as_str()));
                let handle = self
                    .workspace_backend()
                    .create(&base_repo, &wt_name, WorkspaceMode::Worktree)
                    .await
                    .map_err(map_core_err)?;
                (normalize_posix_path(&handle.path), handle.branch)
            }
            (WorkspaceMode::Fork, Some(base_repo)) => {
                let wt_name = params
                    .branch
                    .clone()
                    .unwrap_or_else(|| sanitize_worktree_worker_name(child_id.as_str()));
                let handle = if matches!(
                    parent_node.workspace_mode,
                    WorkspaceMode::Worktree | WorkspaceMode::Fork
                ) {
                    let parent_handle = WorkspaceHandle {
                        name: parent_node.slug.clone(),
                        path: parent_node.workspace_path.clone(),
                        branch: parent_node.branch.clone(),
                        mode: parent_node.workspace_mode,
                        backend: resolve_worktree_backend_name(self.workspace_backend().name()),
                    };
                    self.workspace_backend()
                        .fork(&parent_handle, &wt_name)
                        .await
                        .map_err(map_core_err)?
                } else {
                    self.workspace_backend()
                        .create(&base_repo, &wt_name, WorkspaceMode::Fork)
                        .await
                        .map_err(map_core_err)?
                };
                (normalize_posix_path(&handle.path), handle.branch)
            }
            _ => (
                normalize_posix_path(&planned_ws_path),
                params.branch.clone(),
            ),
        };

        if has_memory {
            let home = self.config().home_dir.clone();
            let cid = child_id.as_str().to_owned();
            let mem_header = format!("# Memory ({cid})\n");
            tokio::task::spawn_blocking(move || -> CoreResult<()> {
                let mem_dir = ensure_private_scope_dirs(&home, &[&cid, "memory"])?;
                let mem_file = mem_dir.join("MEMORY.md");
                if !mem_file.exists() {
                    private_io::write_private_bytes_atomic(
                        &mem_dir,
                        &mem_file,
                        mem_header.as_bytes(),
                    )?;
                }
                Ok(())
            })
            .await
            .map_err(|err| RpcError::new(RpcError::INTERNAL_ERROR, err.to_string()))?
            .map_err(map_core_err)?;
        }

        // 9. Create backing AgentLoop + SessionRecord with server-minted EPSILON_CALLER_TOKEN.
        let project_key = project_key_for_workspace(&final_ws_path);
        let session_path = self.session_path_for_pub(&project_key, &session_id);
        let mut extra_parts: Vec<String> = Vec::new();
        if !boot_skills.is_empty() {
            extra_parts.push(format_boot_skills_prompt(&boot_skills));
        }
        if let Some(ref sys) = params.system_prompt
            && !sys.trim().is_empty()
        {
            extra_parts.push(sys.clone());
        }
        if let Some(ref brief) = params.brief
            && !brief.trim().is_empty()
        {
            extra_parts.push(brief.clone());
        }
        let extra_instructions = (!extra_parts.is_empty()).then(|| extra_parts.join("\n\n"));
        let system_instruction = self
            .build_session_system_prompt_pub(
                &final_ws_path,
                None,
                &raw_slug,
                extra_instructions.as_deref(),
            )
            .await;

        let caller_token = self.mint_session_caller_token(CallerIdentity {
            session_id: session_id.clone(),
            scope_id: child_id.clone(),
            swarm_id: None,
            member_name: Some(raw_slug.clone()),
            role_or_skill: raw_slug.clone(),
        });
        let mut loop_cfg = AgentLoopConfig::new(
            &session_path,
            &final_ws_path,
            self.config().logs_dir.to_string_lossy().as_ref(),
            self.config().socket_path.to_string_lossy().as_ref(),
        );
        loop_cfg.agent_name = raw_slug.clone();
        loop_cfg.scope_id = Some(child_id.clone());
        loop_cfg.caller_token = Some(caller_token);
        loop_cfg.system_instruction = Some(system_instruction);
        loop_cfg.is_reflector = agent_authored_prov
            .as_ref()
            .is_some_and(|p| p.no_recurse_inherited);
        loop_cfg.auto_compact_prompt_tokens = self.config().auto_compact_prompt_tokens;
        loop_cfg.auto_compact_keep_recent = self.config().auto_compact_keep_recent;

        let agent = AgentLoop::create(
            self.agent_deps_pub(),
            loop_cfg,
            Some(session_id.clone()),
            project_key,
            model.clone(),
            Some(label.clone()),
        )
        .await
        .map_err(map_core_err)?;
        let record = self.register_agent_loop_pub(agent).await;
        let summary = record.summary();

        // 10. Commit node + atomic lazy Board attachment into `self.agent_tree` and persist.
        let mut final_node = candidate_node;
        final_node.workspace_path = final_ws_path.clone();
        final_node.branch = final_branch.clone();

        let swarm_ids: BTreeSet<SwarmId> = self.swarms_map().lock().await.keys().cloned().collect();
        let (board_scope_id, committed_node, committed_parent_board, canonical_path, projected) = {
            let mut tree = self.agent_tree.lock().await;
            tree.insert_node(final_node).map_err(map_agent_authz_err)?;
            let board_scope_id = tree
                .attach_board_on_child_spawn(&parent_node.id, &child_id, &raw_slug, new_board)
                .map_err(map_agent_authz_err)?;
            let committed = tree.get(&child_id).cloned().expect("just inserted");
            let parent_board = tree.get(&parent_node.id).and_then(|p| p.board.clone());
            let path = tree.canonical_path(&child_id);
            let projected = Self::project_node_to_agent_record(
                &committed,
                &tree,
                &swarm_ids,
                &BTreeMap::new(),
                &self.session_dispositions_snapshot(),
            );
            (board_scope_id, committed, parent_board, path, projected)
        };

        // Ensure lazy scope board directory exists (0700) strictly outside git repos.
        let home = self.config().home_dir.clone();
        let bsid = board_scope_id.as_str().to_owned();
        tokio::task::spawn_blocking(move || ensure_private_scope_dirs(&home, &[&bsid]).map(|_| ()))
            .await
            .map_err(|err| RpcError::new(RpcError::INTERNAL_ERROR, err.to_string()))?
            .map_err(map_core_err)?;

        // Mirror into ScopeStore for legacy PR-02 visibility too.
        {
            let mut scopes = self.scope_store().lock().await;
            scopes.ensure_mesh_root(now_ms);
            let _ = scopes.upsert_scope(ScopeNode {
                scope_id: child_id.clone(),
                parent_id: Some(ScopeId::from(DEFAULT_MESH_SCOPE_ID)),
                kind: ScopeKind::Agent,
                label: label.clone(),
                policy: committed_node.policy.clone(),
                workspace_mode: requested_mode,
                pinned_node: committed_node.pinned_node.clone(),
                created_at_ms: now_ms,
            });
            let _ = scopes.upsert_agent(projected.clone());
            let _ = scopes.set_agent_scope(projected.agent_id.as_str(), child_id.clone());
            if !boot_skills.is_empty() {
                let _ =
                    scopes.set_agent_boot_skills(projected.agent_id.as_str(), boot_skills.clone());
            }
            if let Some(ref prov) = agent_authored_prov {
                scopes.set_agent_provenance(projected.agent_id.as_str(), prov.clone());
            }
        }
        if let Some(ref prov) = agent_authored_prov {
            self.register_and_persist_session_provenance(session_id.clone(), prov.clone())
                .await;
        }
        let _ = self.persist_scope_store().await;
        self.persist_agent_tree().await.map_err(map_core_err)?;

        let _ = caller_agent_id;
        Ok(json!({
            "agent": projected,
            "node": committed_node,
            "path": canonical_path,
            "board_scope_id": board_scope_id,
            "parent_board": committed_parent_board,
            "session": summary,
            "boot_skills": boot_skills,
            "provenance": agent_authored_prov,
            "scope_id": child_id,
        }))
    }

    fn next_short_hex(&self) -> String {
        format!("{:012x}", self.rng().next_u64() & 0xffff_ffff_ffff)
    }
}

// -----------------------------------------------------------------------------
// 4. Canonical `agent.send` and `agent.digest` RPCs (ADR 0028)
// -----------------------------------------------------------------------------

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct AgentSendParams {
    target: String,
    prompt: String,
    #[serde(default)]
    wait: Option<bool>,
    #[serde(default)]
    timeout_ms: Option<u64>,
    #[serde(default)]
    mode: Option<String>,
    #[serde(default)]
    urgent: Option<bool>,
    #[serde(default)]
    expected_epoch: Option<u64>,
    #[serde(default)]
    board: Option<bool>,
    #[serde(default)]
    delegated_by: Option<String>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct AgentDigestParams {
    #[serde(default)]
    target: Option<String>,
    #[serde(default)]
    project: Option<ProjectSlug>,
    #[serde(default)]
    include_memory: Option<bool>,
}

impl DaemonState {
    /// Canonical `agent.send` RPC (`[D86]`, `[D87]`, `PR-06`, `PR-08`, ADR 0028).
    pub(crate) async fn rpc_agent_send(
        self: &Arc<Self>,
        mut params: Value,
    ) -> Result<Value, RpcError> {
        let caller = self.extract_caller_kind_from_params(&mut params)?;
        let params: AgentSendParams = parse_params(params)?;
        let raw_target = params.target.trim();
        if raw_target.is_empty() {
            return Err(RpcError::new(
                RpcError::INVALID_PARAMS,
                "agent.send 'target' must not be empty",
            ));
        }
        if params.prompt.trim().is_empty() {
            return Err(RpcError::new(
                RpcError::INVALID_PARAMS,
                "agent.send 'prompt' must not be empty",
            ));
        }

        let timeout_ms = params.timeout_ms.unwrap_or(DEFAULT_SEND_TIMEOUT_MS);
        if !(MIN_SEND_TIMEOUT_MS..=MAX_SEND_TIMEOUT_MS).contains(&timeout_ms) {
            return Err(RpcError::new(
                RpcError::INVALID_PARAMS,
                format!(
                    "agent.send 'timeout_ms' ({timeout_ms}) must be in {MIN_SEND_TIMEOUT_MS}..={MAX_SEND_TIMEOUT_MS}"
                ),
            ));
        }
        let mode = match params.mode.as_deref().unwrap_or("normal") {
            "normal" => PromptMode::Normal,
            "steer" => PromptMode::Steer,
            "follow_up" => PromptMode::FollowUp,
            other => {
                return Err(RpcError::new(
                    RpcError::INVALID_PARAMS,
                    format!(
                        "invalid agent.send 'mode' '{other}': expected 'normal', 'steer', or 'follow_up'"
                    ),
                ));
            }
        };
        let wait = params.wait.unwrap_or(true);
        let urgent = params.urgent.unwrap_or(false);
        let peer_ctx = current_verified_mesh_peer();

        let _ = self.sync_agent_tree_snapshot().await;

        // Lazy cold-start Root CoS (`/`, `root`, `cos`) for local HumanOperator if absent.
        if matches!(raw_target, "/" | "root" | "cos")
            && matches!(caller, CallerKind::HumanOperator)
            && peer_ctx.is_none()
        {
            let root_missing = self
                .agent_tree
                .lock()
                .await
                .get(&AgentId::from(ROOT_AGENT_ID))
                .is_none();
            if root_missing {
                let server_id = self
                    .resolve_local_peer_id_if_available()
                    .await
                    .map(|p| p.as_str().to_owned())
                    .unwrap_or_else(|| "local".to_owned());
                let _ = self
                    .rpc_user_agent_init(json!({ "server_id": server_id }))
                    .await?;
                let _ = self.sync_agent_tree_snapshot().await;
            }
        }

        // Resolve target with Sealed anti-oracle visibility + authorize + plan causal send route.
        let (target_node, caller_node_opt, canonical_path, route) = {
            let tree = self.agent_tree.lock().await;
            let target_id =
                self.resolve_visible_agent_node(raw_target, &caller, peer_ctx.as_ref(), &tree)?;
            let target_node = tree.get(&target_id).cloned().ok_or_else(|| {
                RpcError::new(
                    error_codes::NOT_FOUND,
                    format!("agent not found: '{raw_target}'"),
                )
            })?;
            self.enforce_agent_access(&caller, peer_ctx.as_ref(), &target_node, true, &tree)?;

            let caller_is_human = matches!(caller, CallerKind::HumanOperator);
            let caller_id = Self::caller_agent_id_in_tree(&caller, &tree);
            let route = tree
                .plan_send_route(caller_is_human, caller_id.as_ref(), &target_id)
                .map_err(map_agent_authz_err)?;
            let caller_node = caller_id.as_ref().and_then(|cid| tree.get(cid).cloned());
            let canonical_path = tree.canonical_path(&target_id);
            (target_node, caller_node, canonical_path, route)
        };

        match route {
            SendRoute::DirectDownward => {
                if let Some(exp) = params.expected_epoch
                    && target_node.lease_epoch != exp
                {
                    return Err(RpcError::new(
                        error_codes::INVALID_STATE,
                        format!(
                            "stale lease_epoch for '{}': expected {exp}, actual {}",
                            target_node.id, target_node.lease_epoch
                        ),
                    ));
                }
                if self.is_session_killed_pub(&target_node.session_id) {
                    return Err(RpcError::new(
                        error_codes::INVALID_STATE,
                        format!(
                            "target agent '{}' session '{}' is killed",
                            target_node.id, target_node.session_id
                        ),
                    ));
                }

                // Load backing session (CoS-aware if Root or Project CoS).
                let is_cos_target =
                    target_node.id.as_str() == ROOT_AGENT_ID || is_cos_scope_id(&target_node.id);
                let record = if is_cos_target {
                    let cos_rec = self
                        .cos_registry()
                        .lock()
                        .await
                        .get(&target_node.id)
                        .await
                        .map_err(map_core_err)?
                        .ok_or_else(|| {
                            RpcError::new(
                                error_codes::NOT_FOUND,
                                format!("agent not found: '{raw_target}'"),
                            )
                        })?;
                    if !cos_rec.enabled {
                        return Err(RpcError::new(
                            error_codes::INVALID_STATE,
                            format!("target CoS '{}' is disabled", target_node.id),
                        ));
                    }
                    let pinned_server = match &cos_rec.placement {
                        UserAgentPlacement::Pinned { server_id } => server_id.as_str(),
                    };
                    if is_ed25519_peer_id_hex(pinned_server) {
                        let local_peer = self.load_or_generate_bus_identity_key().await?.peer_id();
                        self.cos_registry()
                            .lock()
                            .await
                            .instance(&target_node.id)
                            .map_err(map_core_err)?
                            .assert_active_home_writer(local_peer.as_str())
                            .await
                            .map_err(map_core_err)?;
                    }
                    let session_path = self
                        .cos_registry()
                        .lock()
                        .await
                        .instance(&target_node.id)
                        .map_err(map_core_err)?
                        .session_path();
                    self.ensure_cos_session_loaded(&cos_rec, &session_path)
                        .await
                        .map_err(map_core_err)?
                } else {
                    self.ensure_session_loaded(&target_node.session_id)
                        .await
                        .map_err(map_core_err)?
                };

                self.check_session_project_budget(&record)
                    .await
                    .map_err(map_core_err)?;

                let from_actor = caller_node_opt
                    .as_ref()
                    .and_then(|n| n.board.as_ref().map(|b| b.handle.clone()))
                    .or_else(|| caller_node_opt.as_ref().map(|n| n.slug.clone()))
                    .unwrap_or_else(|| "user".to_owned());
                let validated_delegated_by = epsilon_core::swarm::validate_delegated_by(
                    &from_actor,
                    params.delegated_by.as_deref(),
                )
                .map_err(map_core_err)?;

                // Optional durable Board mirror when `board == Some(true)` and target has a Board.
                let mut board_entry_id: Option<String> = None;
                if params.board == Some(true)
                    && let Some(ref binding) = target_node.board
                {
                    let body = format_mention_body(&binding.handle, &params.prompt);
                    let (entry_id, _seq) = self
                        .append_agent_board_message(
                            &binding.board_scope_id,
                            &from_actor,
                            &binding.handle,
                            &body,
                            validated_delegated_by.clone(),
                            urgent,
                        )
                        .await?;
                    board_entry_id = Some(entry_id);
                }

                let from_label = caller_node_opt
                    .as_ref()
                    .map(|n| n.slug.clone())
                    .or_else(|| Some("user".to_owned()));
                let (done_tx, done_rx) = if wait {
                    let (tx, rx) = oneshot::channel();
                    (Some(tx), Some(rx))
                } else {
                    (None, None)
                };

                // Only forward `expected_epoch` into `PendingSessionWork::Prompt` for CoS targets;
                // non-CoS `lease_epoch` was already checked fail-closed against `self.agent_tree`.
                let was_running = self.enqueue_session_work_pub(
                    Arc::clone(&record),
                    PendingSessionWork::Prompt {
                        text: params.prompt,
                        mode,
                        prompt_id: None,
                        expected_epoch: if is_cos_target {
                            params.expected_epoch
                        } else {
                            None
                        },
                        from: from_label,
                        delegated_by: validated_delegated_by,
                        done_tx,
                        idempotency_key: None,
                    },
                    mode == PromptMode::Steer || urgent,
                );

                if let Some(rx) = done_rx {
                    let outcome = tokio::time::timeout(Duration::from_millis(timeout_ms), rx)
                        .await
                        .map_err(|_| {
                            RpcError::new(
                                error_codes::INVALID_STATE,
                                format!(
                                    "agent.send timed out after {timeout_ms}ms waiting for '{canonical_path}'"
                                ),
                            )
                        })?
                        .map_err(|_| {
                            RpcError::new(
                                RpcError::INTERNAL_ERROR,
                                "target turn runner dropped before completing",
                            )
                        })?
                        .map_err(map_core_err)?;

                    return Ok(json!({
                        "agent_id": target_node.id,
                        "path": canonical_path,
                        "session_id": target_node.session_id,
                        "route": "direct_downward",
                        "status": "completed",
                        "mode": mode,
                        "was_running": was_running,
                        "reply": outcome.reply,
                        "end_entry_id": outcome.end_entry_id,
                        "board_entry_id": board_entry_id,
                        "summary": {
                            "model_turns": outcome.summary.model_turns,
                            "tool_calls_executed": outcome.summary.tool_calls_executed,
                            "tool_calls_skipped": outcome.summary.tool_calls_skipped,
                            "cancelled": outcome.summary.cancelled,
                            "total_usage": outcome.summary.total_usage,
                            "final_state": outcome.summary.final_state,
                        }
                    }));
                }

                Ok(json!({
                    "agent_id": target_node.id,
                    "path": canonical_path,
                    "session_id": target_node.session_id,
                    "route": "direct_downward",
                    "status": "queued",
                    "mode": mode,
                    "was_running": was_running,
                    "reply": Value::Null,
                    "board_entry_id": board_entry_id,
                }))
            }
            SendRoute::BoardUpwardOrPeer {
                board_scope_id,
                target_handle,
            } => {
                let caller_node = caller_node_opt.ok_or_else(|| {
                    RpcError::new(
                        error_codes::INVALID_STATE,
                        "board-routed send requires a registered caller agent",
                    )
                })?;
                let sender_handle = caller_node
                    .board
                    .as_ref()
                    .map(|b| b.handle.clone())
                    .unwrap_or_else(|| caller_node.slug.clone());

                // Enforce non-impersonating delegation validation (`PR-08`).
                let validated_delegated_by = epsilon_core::swarm::validate_delegated_by(
                    &sender_handle,
                    params.delegated_by.as_deref(),
                )
                .map_err(map_core_err)?;

                let body = format_mention_body(&target_handle, &params.prompt);
                let swarm_id = SwarmId::from(board_scope_id.as_str());
                let is_live_swarm = self.swarms_map().lock().await.contains_key(&swarm_id);

                let (entry_id, seq) = if is_live_swarm {
                    let post_res = self
                        .rpc_board_post(json!({
                            "swarm_id": swarm_id,
                            "from": sender_handle.clone(),
                            "delegated_by": validated_delegated_by.clone(),
                            "body": body.clone(),
                            "urgent": urgent,
                        }))
                        .await?;
                    let seq = post_res["message"]["seq"].as_u64().unwrap_or(0);
                    let eid = post_res["message"]["op_id"]
                        .as_str()
                        .map(ToOwned::to_owned)
                        .unwrap_or_else(|| format!("board:{board_scope_id}:{seq}"));
                    (eid, seq)
                } else {
                    self.append_agent_board_message(
                        &board_scope_id,
                        &sender_handle,
                        &target_handle,
                        &body,
                        validated_delegated_by,
                        urgent,
                    )
                    .await?
                };

                Ok(json!({
                    "agent_id": target_node.id,
                    "path": canonical_path,
                    "session_id": target_node.session_id,
                    "board_scope_id": board_scope_id,
                    "handle": target_handle,
                    "from": sender_handle,
                    "status": "board_posted",
                    "route": "board",
                    "entry_id": entry_id,
                    "seq": seq,
                }))
            }
        }
    }

    async fn append_agent_board_message(
        &self,
        board_scope_id: &ScopeId,
        from_handle: &str,
        target_handle: &str,
        body: &str,
        delegated_by: Option<String>,
        urgent: bool,
    ) -> Result<(String, u64), RpcError> {
        let now_ms = self.clock().now_ms();
        let _lock = self.scope_board_lock().lock().await;
        let mut log = self.load_scope_sync_log(board_scope_id).await?;
        let op_id = format!("op-{}-{}", self.next_short_hex(), log.next_lamport_ts());
        let kind = if urgent {
            epsilon_core::ScopeSyncOpKind::Card {
                from: from_handle.to_owned(),
                mentions: vec![target_handle.to_owned()],
                body: body.to_owned(),
                thread_id: None,
                reply_to: None,
                payload: epsilon_proto::CardPayload {
                    title: Some("Alert".to_owned()),
                    parent_card_id: None,
                    to: vec![target_handle.to_owned()],
                    expires_at_ms: None,
                    dedup_key: None,
                    reply_to_member: None,
                    kind: epsilon_proto::CardKind::Alert {
                        severity: epsilon_proto::AlertSeverity::Warning,
                        code: "URGENT_AGENT_SEND".to_owned(),
                        summary: body.to_owned(),
                        details: BTreeMap::new(),
                    },
                },
                delegated_by,
                local_approval_meta: None,
            }
        } else {
            epsilon_core::ScopeSyncOpKind::Message {
                from: from_handle.to_owned(),
                mentions: vec![target_handle.to_owned()],
                body: body.to_owned(),
                thread_id: None,
                reply_to: None,
                delegated_by,
            }
        };
        let (_env, entry) = self
            .append_scope_sync_op_unlocked(board_scope_id, &mut log, op_id.clone(), kind, now_ms)
            .await?;
        let seq = entry.map_or(1, |e| e.seq);
        Ok((op_id, seq))
    }

    /// Canonical `agent.digest` RPC (`[D86]`, `[D87]`, `PR-08`, ADR 0028).
    ///
    /// Aggregates deterministic counts and bounded private outside-repo `MEMORY.md` summaries
    /// strictly over nodes visible to the caller (omitting `Sealed` subtrees for agent callers
    /// and non-`OwnerDevice` peers!).
    pub(crate) async fn rpc_agent_digest(
        self: &Arc<Self>,
        mut params: Value,
    ) -> Result<Value, RpcError> {
        let caller = self.extract_caller_kind_from_params(&mut params)?;
        let params: AgentDigestParams = parse_optional_params(params)?;
        let include_memory = params.include_memory.unwrap_or(true);
        let peer_ctx = current_verified_mesh_peer();
        let now_ms = self.clock().now_ms();

        let _ = self.sync_agent_tree_snapshot().await;
        let live_dispositions = self.session_dispositions_snapshot();

        let (root_path, visible_nodes): (Option<String>, Vec<(AgentNode, String)>) = {
            let tree = self.agent_tree.lock().await;
            let (root_path, candidate_ids) = if let Some(ref raw_target) = params.target {
                let root_id =
                    self.resolve_visible_agent_node(raw_target, &caller, peer_ctx.as_ref(), &tree)?;
                let rp = tree.canonical_path(&root_id);
                (Some(rp), tree.subtree_ids(&root_id))
            } else {
                let all_ids: Vec<AgentId> = tree.iter().map(|(id, _)| id.clone()).collect();
                (None, all_ids)
            };

            let mut visible = Vec::new();
            for id in candidate_ids {
                let Some(node) = tree.get(&id) else {
                    continue;
                };
                if !self.is_agent_node_visible(&caller, peer_ctx.as_ref(), node, &tree) {
                    continue;
                }
                if let Some(ref proj) = params.project
                    && node.project.as_ref() != Some(proj)
                {
                    continue;
                }
                visible.push((node.clone(), tree.canonical_path(&id)));
            }
            (root_path, visible)
        };

        let mut total_nodes = 0usize;
        let mut working = 0usize;
        let mut waiting = 0usize;
        let mut blocked_or_faulted = 0usize;
        let mut latest_activity_ms = 0u64;
        let mut visible_projects: BTreeSet<ProjectSlug> = BTreeSet::new();
        let mut visible_boards: BTreeSet<ScopeId> = BTreeSet::new();
        let mut remaining_memory_budget = MAX_COS_DIGEST_TOTAL_MEMORY_BYTES;

        let mut node_entries: Vec<Value> = Vec::with_capacity(visible_nodes.len());
        for (node, path) in &visible_nodes {
            total_nodes += 1;
            let disp = live_dispositions
                .get(&node.session_id)
                .unwrap_or(&node.disposition);
            match disp {
                AgentDisposition::Working => working += 1,
                AgentDisposition::Waiting { .. } => waiting += 1,
                AgentDisposition::Blocked { .. } | AgentDisposition::Faulted { .. } => {
                    blocked_or_faulted += 1;
                }
                _ => {}
            }
            latest_activity_ms = latest_activity_ms.max(node.updated_at_ms);
            if let Some(ref p) = node.project {
                visible_projects.insert(p.clone());
            }
            if let Some(ref b) = node.board {
                visible_boards.insert(b.board_scope_id.clone());
            }

            let mut memory_summary: Option<String> = None;
            if include_memory && remaining_memory_budget > 0 && node.has_memory {
                let per_node_cap = MAX_COS_DIGEST_SUMMARY_BYTES.min(remaining_memory_budget);
                if let Some(raw_mem) = self.read_agent_node_memory_no_follow(node).await
                    && let Some(extracted) = extract_cos_memory_digest(&raw_mem, per_node_cap)
                {
                    remaining_memory_budget =
                        remaining_memory_budget.saturating_sub(extracted.len());
                    memory_summary = Some(extracted);
                }
            }

            node_entries.push(json!({
                "agent_id": node.id,
                "path": path,
                "slug": node.slug,
                "label": node.label,
                "project": node.project,
                "privacy": node.privacy,
                "disposition": disp,
                "has_memory": node.has_memory,
                "memory_summary": memory_summary,
                "updated_at_ms": node.updated_at_ms,
            }));
        }

        // Count open approvals/questions/alerts scoped strictly to visible projects/boards.
        let mut open_approvals = 0usize;
        if let Ok(store) = self.load_approval_store().await {
            for rec in store.list(false, now_ms) {
                if rec.status == epsilon_proto::ApprovalStatus::Pending
                    && visible_projects.contains(&rec.project)
                {
                    open_approvals += 1;
                }
            }
        }
        let mut open_questions = 0usize;
        let mut open_alerts = 0usize;
        for board_id in &visible_boards {
            let entries: Vec<BoardEntry> = self
                .project_scope_stream_for_id(board_id, now_ms)
                .await
                .map(|p| p.entries)
                .unwrap_or_default();
            let resolved_ops: BTreeSet<&str> = entries
                .iter()
                .filter_map(|e| e.resolves_op_id.as_deref())
                .collect();
            for entry in &entries {
                if entry
                    .op_id
                    .as_deref()
                    .is_some_and(|op| resolved_ops.contains(op))
                {
                    continue;
                }
                match entry.kind {
                    BoardEntryKind::DecisionRequest => open_questions += 1,
                    BoardEntryKind::SystemAlert => open_alerts += 1,
                    _ => {}
                }
            }
        }

        Ok(json!({
            "generated_at_ms": now_ms,
            "target": root_path,
            "project": params.project,
            "total_nodes": total_nodes,
            "working": working,
            "waiting": waiting,
            "blocked_or_faulted": blocked_or_faulted,
            "open_approvals": open_approvals,
            "open_questions": open_questions,
            "open_alerts": open_alerts,
            "latest_activity_ms": latest_activity_ms,
            "nodes": node_entries,
        }))
    }

    async fn read_agent_node_memory_no_follow(&self, node: &AgentNode) -> Option<String> {
        let mut candidates = Vec::new();
        if let Some(rel) = node.memory_rel_path() {
            candidates.push(self.config().home_dir.join(rel));
        }
        // Fallback for legacy CoS memory location before memory file migration.
        if (node.id.as_str() == ROOT_AGENT_ID || is_cos_scope_id(&node.id))
            && let Ok(store) = self.cos_registry().lock().await.instance(&node.id)
        {
            candidates.push(std::path::PathBuf::from(store.memory_path()));
        }
        for path in candidates {
            let res = tokio::task::spawn_blocking(move || {
                private_io::read_private_bytes_bounded(
                    path.parent(),
                    &path,
                    MAX_MEMORY_FILE_BYTES,
                    false,
                )
            })
            .await
            .ok()
            .and_then(Result::ok)
            .flatten();
            if let Some(bytes) = res
                && let Ok(text) = String::from_utf8(bytes)
            {
                return Some(text);
            }
        }
        None
    }
}

fn ensure_private_scope_dirs(home_dir: &Path, subdirs: &[&str]) -> CoreResult<std::path::PathBuf> {
    let mut current = home_dir.join("scopes");
    private_io::ensure_private_dir_0700(&current)?;
    for seg in subdirs {
        current.push(seg);
        private_io::ensure_private_dir_0700(&current)?;
    }
    Ok(current)
}

fn resolve_worktree_backend_name(raw: &str) -> String {
    if raw == "composite" {
        "git-worktree".to_owned()
    } else {
        raw.to_owned()
    }
}

fn sanitize_worktree_worker_name(raw: &str) -> String {
    let mut out = String::from("a-");
    for ch in raw.chars() {
        let mapped = match ch {
            'a'..='z' | '0'..='9' | '-' | '_' => ch,
            'A'..='Z' => ch.to_ascii_lowercase(),
            _ => '-',
        };
        out.push(mapped);
        if out.len() >= 64 {
            break;
        }
    }
    out
}

fn push_project_prefix(
    prefixes: &mut Vec<(String, ProjectSlug, bool)>,
    raw_path: &str,
    slug: &ProjectSlug,
    is_sealed: bool,
) {
    let norm = normalize_posix_path(raw_path);
    if !norm.is_empty() && norm != "/" {
        prefixes.push((norm, slug.clone(), is_sealed));
    }
}

fn match_project_prefix(
    raw_workspace: &str,
    prefixes: &[(String, ProjectSlug, bool)],
) -> Option<ProjectSlug> {
    let mut candidates = vec![normalize_posix_path(raw_workspace)];
    if let Ok(canon) = std::fs::canonicalize(raw_workspace) {
        let norm_canon = normalize_posix_path(canon.to_string_lossy().as_ref());
        if norm_canon != candidates[0] {
            candidates.push(norm_canon);
        }
    }
    let mut best: Option<(usize, bool, ProjectSlug)> = None;
    for ws in &candidates {
        for (prefix, slug, is_sealed) in prefixes {
            let matches = ws == prefix
                || (ws.starts_with(prefix.as_str())
                    && ws.as_bytes().get(prefix.len()) == Some(&b'/'));
            if !matches {
                continue;
            }
            let key = (prefix.len(), *is_sealed);
            let replace = match &best {
                None => true,
                Some((best_len, best_sealed, _)) => key > (*best_len, *best_sealed),
            };
            if replace {
                best = Some((prefix.len(), *is_sealed, slug.clone()));
            }
        }
    }
    best.map(|(_, _, slug)| slug)
}

fn format_mention_body(handle: &str, prompt: &str) -> String {
    let tag = format!("@{handle}");
    if prompt.contains(&tag) {
        prompt.to_owned()
    } else {
        format!("{tag} {prompt}")
    }
}

// -----------------------------------------------------------------------------
// 5. Canonical `agent.{kill, archive, migrate, model, branches, switch_branch, compact}` RPCs
// -----------------------------------------------------------------------------

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct AgentKillParams {
    target: String,
    #[serde(default)]
    recursive: Option<bool>,
    #[serde(default)]
    force: Option<bool>,
    #[serde(default)]
    reason: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct AgentArchiveParams {
    target: String,
    #[serde(default)]
    archived: Option<bool>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct AgentMigrateParams {
    target: String,
    #[serde(alias = "target_server_id", alias = "peer_id")]
    target_node: String,
    #[serde(default)]
    expected_epoch: Option<u64>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct AgentModelParams {
    target: String,
    model: ModelInput,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct AgentBranchesParams {
    target: String,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct AgentSwitchBranchParams {
    target: String,
    #[serde(alias = "entry_id", alias = "leaf_id")]
    target_id: EntryId,
    #[serde(default)]
    summary: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct AgentCompactParams {
    target: String,
    #[serde(default)]
    summary: Option<String>,
    #[serde(default)]
    keep_recent: Option<usize>,
    #[serde(default, alias = "instructions")]
    focus: Option<String>,
}

impl DaemonState {
    /// Canonical `agent.kill` RPC with `PR-09` dirty-worktree guard (`[D35]`, `[D86]`, ADR 0028).
    pub(crate) async fn rpc_agent_kill(
        self: &Arc<Self>,
        mut params: Value,
    ) -> Result<Value, RpcError> {
        let caller = self.extract_caller_kind_from_params(&mut params)?;
        let params: AgentKillParams = parse_params(params)?;
        let recursive = params.recursive.unwrap_or(false);
        let force = params.force.unwrap_or(false);
        let reason = params
            .reason
            .unwrap_or_else(|| "killed via agent.kill".to_owned());
        let peer_ctx = current_verified_mesh_peer();
        let now_ms = self.clock().now_ms();

        let _ = self.sync_agent_tree_snapshot().await;

        let (root_id, root_path, target_nodes): (AgentId, String, Vec<AgentNode>) = {
            let tree = self.agent_tree.lock().await;
            let root_id =
                self.resolve_visible_agent_node(&params.target, &caller, peer_ctx.as_ref(), &tree)?;
            let root_node = tree.get(&root_id).cloned().ok_or_else(|| {
                RpcError::new(
                    error_codes::NOT_FOUND,
                    format!("agent not found: '{}'", params.target),
                )
            })?;
            self.enforce_agent_access(&caller, peer_ctx.as_ref(), &root_node, true, &tree)?;

            let ids = if recursive {
                tree.subtree_ids(&root_id)
            } else {
                vec![root_id.clone()]
            };

            let mut nodes = Vec::with_capacity(ids.len());
            for id in &ids {
                if let Some(n) = tree.get(id) {
                    self.enforce_agent_access(&caller, peer_ctx.as_ref(), n, true, &tree)?;
                    nodes.push(n.clone());
                }
            }
            // Post-order teardown (children before parents).
            nodes.reverse();
            (root_id.clone(), tree.canonical_path(&root_id), nodes)
        };

        // PR-09 Dirty-Worktree Guard: check EVERY target worktree/fork BEFORE cancelling or tearing down!
        if !force {
            for node in &target_nodes {
                if matches!(
                    node.workspace_mode,
                    WorkspaceMode::Worktree | WorkspaceMode::Fork
                ) {
                    if node.disposition.is_terminal() && !Path::new(&node.workspace_path).exists() {
                        continue;
                    }
                    let handle = WorkspaceHandle {
                        name: node.slug.clone(),
                        path: node.workspace_path.clone(),
                        branch: node.branch.clone(),
                        mode: node.workspace_mode,
                        backend: resolve_worktree_backend_name(self.workspace_backend().name()),
                    };
                    let dirty = self
                        .workspace_backend()
                        .is_dirty(&handle)
                        .await
                        .map_err(map_core_err)?;
                    if dirty.has_uncommitted_work() {
                        return Err(RpcError::new(
                            error_codes::DIRTY_WORKSPACE,
                            format!(
                                "refusing to tear down dirty worktree for agent '{}' at '{}' (PR-09; pass force=true to override)",
                                node.id, node.workspace_path
                            ),
                        ));
                    }
                }
            }
        }

        let mut killed_ids = Vec::with_capacity(target_nodes.len());
        for node in &target_nodes {
            // Cancel any in-flight turn cleanly.
            let _ = self
                .rpc_session_cancel(json!({ "session_id": node.session_id }))
                .await;

            // If backed by a live swarm worker, delegate cleanly & propagate any failure/dirty error!
            if let Some(ref binding) = node.board {
                let sw_id = SwarmId::from(binding.board_scope_id.as_str());
                if binding.handle != COORDINATOR_NAME
                    && self.swarms_map().lock().await.contains_key(&sw_id)
                {
                    let _ = self
                        .rpc_swarm_kill(
                            &crate::mesh_authz::RpcCallerContext::LocalUnix,
                            json!({
                                "swarm_id": sw_id,
                                "member": binding.handle,
                                "force": force,
                            }),
                        )
                        .await?;
                }
            }

            if matches!(
                node.workspace_mode,
                WorkspaceMode::Worktree | WorkspaceMode::Fork
            ) {
                let handle = WorkspaceHandle {
                    name: node.slug.clone(),
                    path: node.workspace_path.clone(),
                    branch: node.branch.clone(),
                    mode: node.workspace_mode,
                    backend: resolve_worktree_backend_name(self.workspace_backend().name()),
                };
                // Remove worktree (if already removed by rpc_swarm_kill, ignore NotFound).
                if Path::new(&node.workspace_path).exists() {
                    self.workspace_backend()
                        .remove(&handle, force)
                        .await
                        .map_err(map_core_err)?;
                }
            }

            self.mark_session_killed(&node.session_id);
            let killed_disp = AgentDisposition::Killed {
                reason: reason.clone(),
            };
            self.set_session_disposition(&node.session_id, killed_disp.clone());
            {
                let mut tree = self.agent_tree.lock().await;
                let _ = tree.set_disposition(&node.id, killed_disp, now_ms);
            }
            killed_ids.push(node.id.clone());
        }

        self.persist_agent_tree().await.map_err(map_core_err)?;

        Ok(json!({
            "agent_id": root_id,
            "path": root_path,
            "killed": killed_ids,
            "recursive": recursive,
            "force": force,
        }))
    }

    /// Canonical `agent.archive` RPC (`[D86]`, ADR 0028).
    pub(crate) async fn rpc_agent_archive(
        self: &Arc<Self>,
        mut params: Value,
    ) -> Result<Value, RpcError> {
        let caller = self.extract_caller_kind_from_params(&mut params)?;
        let params: AgentArchiveParams = parse_params(params)?;
        let archived = params.archived.unwrap_or(true);
        let peer_ctx = current_verified_mesh_peer();
        let now_ms = self.clock().now_ms();

        let _ = self.sync_agent_tree_snapshot().await;

        let (target_node, canonical_path) = {
            let tree = self.agent_tree.lock().await;
            let target_id =
                self.resolve_visible_agent_node(&params.target, &caller, peer_ctx.as_ref(), &tree)?;
            let node = tree.get(&target_id).cloned().ok_or_else(|| {
                RpcError::new(
                    error_codes::NOT_FOUND,
                    format!("agent not found: '{}'", params.target),
                )
            })?;
            self.enforce_agent_access(&caller, peer_ctx.as_ref(), &node, true, &tree)?;
            (node, tree.canonical_path(&target_id))
        };

        // Delegate to swarm.archive when targeting a live swarm coordinator.
        if let Some(ref binding) = target_node.board
            && binding.handle == COORDINATOR_NAME
        {
            let sw_id = SwarmId::from(binding.board_scope_id.as_str());
            if self.swarms_map().lock().await.contains_key(&sw_id) {
                let _ = self
                    .rpc_swarm_archive(json!({
                        "swarm_id": sw_id,
                        "unarchive": !archived,
                    }))
                    .await?;
            }
        }

        let archived_at_ms = {
            let mut tree = self.agent_tree.lock().await;
            tree.set_archived(&target_node.id, archived, now_ms)
                .map_err(map_core_err)?;
            tree.get(&target_node.id).and_then(|n| n.archived_at_ms)
        };
        self.persist_agent_tree().await.map_err(map_core_err)?;

        Ok(json!({
            "agent_id": target_node.id,
            "path": canonical_path,
            "archived": archived,
            "archived_at_ms": archived_at_ms,
        }))
    }

    /// Canonical `agent.migrate` RPC (Owner-only / `OwnerAdmin`, `[D86]`, `PR-08`, ADR 0028).
    pub(crate) async fn rpc_agent_migrate(
        self: &Arc<Self>,
        mut params: Value,
    ) -> Result<Value, RpcError> {
        let caller = self.extract_caller_kind_from_params(&mut params)?;
        if !matches!(caller, CallerKind::HumanOperator) {
            return Err(RpcError::new(
                error_codes::INVALID_STATE,
                "agent.migrate is owner-only and forbidden for agent callers",
            ));
        }
        let peer_ctx = current_verified_mesh_peer();
        if let Some(ref peer) = peer_ctx
            && peer.auth_node.trust_tier != NodeTrustTier::OwnerDevice
        {
            return Err(RpcError::new(
                error_codes::MESH_AUTH_DENIED,
                "agent.migrate requires OwnerDevice trust tier",
            ));
        }

        let params: AgentMigrateParams = parse_params(params)?;
        let target_node_str = params.target_node.trim();
        if target_node_str.is_empty() {
            return Err(RpcError::new(
                RpcError::INVALID_PARAMS,
                "agent.migrate 'target_node' must not be empty",
            ));
        }
        let now_ms = self.clock().now_ms();
        let _ = self.sync_agent_tree_snapshot().await;

        let (node, canonical_path) = {
            let tree = self.agent_tree.lock().await;
            let target_id =
                self.resolve_visible_agent_node(&params.target, &caller, peer_ctx.as_ref(), &tree)?;
            let node = tree.get(&target_id).cloned().ok_or_else(|| {
                RpcError::new(
                    error_codes::NOT_FOUND,
                    format!("agent not found: '{}'", params.target),
                )
            })?;
            self.enforce_agent_access(&caller, peer_ctx.as_ref(), &node, true, &tree)?;
            (node, tree.canonical_path(&target_id))
        };

        // Enforce OwnerDevice-only destination for Sealed or OwnerDevicesOnly nodes (`PR-08`).
        if node.privacy == PrivacyBoundary::Sealed
            || node.replication == ReplicationScope::OwnerDevicesOnly
        {
            let local_peer = self.resolve_local_peer_id_if_available().await;
            let is_local = target_node_str == "local"
                || local_peer
                    .as_ref()
                    .is_some_and(|lp| lp.as_str() == target_node_str);
            if !is_local {
                let target_peer = PeerId::from(target_node_str);
                let peer_store = self.load_persisted_peer_store().await.ok().flatten();
                let is_owner_device = peer_store
                    .as_ref()
                    .and_then(|ps| ps.peers().get(&target_peer))
                    .is_some_and(|rec| {
                        !rec.revoked && rec.trust_tier == NodeTrustTier::OwnerDevice
                    });
                if !is_owner_device {
                    return Err(RpcError::new(
                        error_codes::INVALID_STATE,
                        format!(
                            "cannot migrate Sealed/OwnerDevicesOnly agent '{}' to non-OwnerDevice node '{}'",
                            node.id, target_node_str
                        ),
                    ));
                }
            }
        }

        // Delegate to CoS migrate when targeting Root or Project CoS.
        if node.id.as_str() == ROOT_AGENT_ID {
            let expected_epoch = params.expected_epoch.unwrap_or(node.lease_epoch);
            let mut mig = Map::new();
            mig.insert("server_id".to_owned(), json!(target_node_str));
            mig.insert("expected_epoch".to_owned(), json!(expected_epoch));
            let res = self.rpc_user_agent_migrate(Value::Object(mig)).await?;
            let new_epoch = self
                .agent_tree
                .lock()
                .await
                .get(&node.id)
                .map_or(node.lease_epoch + 1, |n| n.lease_epoch);
            return Ok(json!({
                "agent_id": node.id,
                "path": canonical_path,
                "pinned_node": target_node_str,
                "lease_epoch": new_epoch,
                "migration": res,
            }));
        } else if is_cos_scope_id(&node.id) {
            let expected_epoch = params.expected_epoch.unwrap_or(node.lease_epoch);
            let mut mig = Map::new();
            mig.insert("cos_id".to_owned(), json!(node.id));
            mig.insert("server_id".to_owned(), json!(target_node_str));
            mig.insert("expected_epoch".to_owned(), json!(expected_epoch));
            let res = self.rpc_cos_migrate(Value::Object(mig)).await?;
            let new_epoch = self
                .agent_tree
                .lock()
                .await
                .get(&node.id)
                .map_or(node.lease_epoch + 1, |n| n.lease_epoch);
            return Ok(json!({
                "agent_id": node.id,
                "path": canonical_path,
                "pinned_node": target_node_str,
                "lease_epoch": new_epoch,
                "migration": res,
            }));
        }

        if let Some(exp) = params.expected_epoch
            && node.lease_epoch != exp
        {
            return Err(RpcError::new(
                error_codes::INVALID_STATE,
                format!(
                    "stale lease_epoch for '{}': expected {exp}, actual {}",
                    node.id, node.lease_epoch
                ),
            ));
        }

        let new_epoch = node.lease_epoch.saturating_add(1);
        let new_pin = PeerId::from(target_node_str);
        {
            let mut tree = self.agent_tree.lock().await;
            tree.set_pinned_node(&node.id, Some(new_pin.clone()), new_epoch, now_ms)
                .map_err(map_core_err)?;
        }
        self.persist_agent_tree().await.map_err(map_core_err)?;

        Ok(json!({
            "agent_id": node.id,
            "path": canonical_path,
            "pinned_node": new_pin,
            "lease_epoch": new_epoch,
        }))
    }

    /// Canonical `agent.model` RPC (`[D86]`, ADR 0028).
    pub(crate) async fn rpc_agent_model(
        self: &Arc<Self>,
        mut params: Value,
    ) -> Result<Value, RpcError> {
        let caller = self.extract_caller_kind_from_params(&mut params)?;
        let params: AgentModelParams = parse_params(params)?;
        let peer_ctx = current_verified_mesh_peer();
        let now_ms = self.clock().now_ms();
        let _ = self.sync_agent_tree_snapshot().await;

        let (node, canonical_path) = {
            let tree = self.agent_tree.lock().await;
            let target_id =
                self.resolve_visible_agent_node(&params.target, &caller, peer_ctx.as_ref(), &tree)?;
            let node = tree.get(&target_id).cloned().ok_or_else(|| {
                RpcError::new(
                    error_codes::NOT_FOUND,
                    format!("agent not found: '{}'", params.target),
                )
            })?;
            self.enforce_agent_access(&caller, peer_ctx.as_ref(), &node, true, &tree)?;
            (node, tree.canonical_path(&target_id))
        };

        let new_model = params.model.into_config();

        // Update live swarm member or session model cleanly.
        let mut updated_via_swarm = false;
        if let Some(ref binding) = node.board {
            let sw_id = SwarmId::from(binding.board_scope_id.as_str());
            if self.swarms_map().lock().await.contains_key(&sw_id) {
                let _ = self
                    .rpc_swarm_model(json!({
                        "swarm_id": sw_id,
                        "member": binding.handle,
                        "model": new_model,
                    }))
                    .await?;
                updated_via_swarm = true;
            }
        }
        if !updated_via_swarm {
            let _ = self
                .rpc_session_set_model(json!({
                    "session_id": node.session_id,
                    "model": new_model,
                }))
                .await?;
        }

        {
            let mut tree = self.agent_tree.lock().await;
            tree.set_model(&node.id, new_model.clone(), now_ms)
                .map_err(map_core_err)?;
        }
        self.persist_agent_tree().await.map_err(map_core_err)?;

        Ok(json!({
            "agent_id": node.id,
            "path": canonical_path,
            "session_id": node.session_id,
            "model": new_model,
        }))
    }

    /// Canonical `agent.branches` RPC exposing the intra-session JSONL `SessionTree` (ADR 0004,
    /// ADR 0028).
    pub(crate) async fn rpc_agent_branches(
        self: &Arc<Self>,
        mut params: Value,
    ) -> Result<Value, RpcError> {
        let caller = self.extract_caller_kind_from_params(&mut params)?;
        let params: AgentBranchesParams = parse_params(params)?;
        let peer_ctx = current_verified_mesh_peer();
        let _ = self.sync_agent_tree_snapshot().await;

        let (node, canonical_path) = {
            let tree = self.agent_tree.lock().await;
            let target_id =
                self.resolve_visible_agent_node(&params.target, &caller, peer_ctx.as_ref(), &tree)?;
            let node = tree.get(&target_id).cloned().ok_or_else(|| {
                RpcError::new(
                    error_codes::NOT_FOUND,
                    format!("agent not found: '{}'", params.target),
                )
            })?;
            self.enforce_agent_access(&caller, peer_ctx.as_ref(), &node, false, &tree)?;
            (node, tree.canonical_path(&target_id))
        };

        let mut out = self
            .rpc_session_tree(json!({ "session_id": node.session_id }))
            .await?;
        if let Some(obj) = out.as_object_mut() {
            obj.insert("agent_id".to_owned(), json!(node.id));
            obj.insert("path".to_owned(), json!(canonical_path));
        }
        Ok(out)
    }

    /// Canonical `agent.switch_branch` RPC (`[D86]`, ADR 0004, ADR 0028).
    pub(crate) async fn rpc_agent_switch_branch(
        self: &Arc<Self>,
        mut params: Value,
    ) -> Result<Value, RpcError> {
        let caller = self.extract_caller_kind_from_params(&mut params)?;
        let params: AgentSwitchBranchParams = parse_params(params)?;
        let peer_ctx = current_verified_mesh_peer();
        let _ = self.sync_agent_tree_snapshot().await;

        let (node, canonical_path) = {
            let tree = self.agent_tree.lock().await;
            let target_id =
                self.resolve_visible_agent_node(&params.target, &caller, peer_ctx.as_ref(), &tree)?;
            let node = tree.get(&target_id).cloned().ok_or_else(|| {
                RpcError::new(
                    error_codes::NOT_FOUND,
                    format!("agent not found: '{}'", params.target),
                )
            })?;
            self.enforce_agent_access(&caller, peer_ctx.as_ref(), &node, true, &tree)?;
            (node, tree.canonical_path(&target_id))
        };

        let mut inner = Map::new();
        inner.insert("session_id".to_owned(), json!(node.session_id));
        inner.insert("target_id".to_owned(), json!(params.target_id));
        if let Some(summary) = params.summary {
            inner.insert("summary".to_owned(), json!(summary));
        }
        let mut out = self.rpc_session_switch_branch(Value::Object(inner)).await?;
        if let Some(obj) = out.as_object_mut() {
            obj.insert("agent_id".to_owned(), json!(node.id));
            obj.insert("path".to_owned(), json!(canonical_path));
        }
        Ok(out)
    }

    /// Canonical `agent.compact` RPC (`[D86]`, ADR 0004, ADR 0028).
    pub(crate) async fn rpc_agent_compact(
        self: &Arc<Self>,
        mut params: Value,
    ) -> Result<Value, RpcError> {
        let caller = self.extract_caller_kind_from_params(&mut params)?;
        let params: AgentCompactParams = parse_params(params)?;
        let peer_ctx = current_verified_mesh_peer();
        let _ = self.sync_agent_tree_snapshot().await;

        let (node, canonical_path) = {
            let tree = self.agent_tree.lock().await;
            let target_id =
                self.resolve_visible_agent_node(&params.target, &caller, peer_ctx.as_ref(), &tree)?;
            let node = tree.get(&target_id).cloned().ok_or_else(|| {
                RpcError::new(
                    error_codes::NOT_FOUND,
                    format!("agent not found: '{}'", params.target),
                )
            })?;
            self.enforce_agent_access(&caller, peer_ctx.as_ref(), &node, true, &tree)?;
            (node, tree.canonical_path(&target_id))
        };

        let mut inner = Map::new();
        inner.insert("session_id".to_owned(), json!(node.session_id));
        if let Some(summary) = params.summary {
            inner.insert("summary".to_owned(), json!(summary));
        }
        if let Some(keep_recent) = params.keep_recent {
            inner.insert("keep_recent".to_owned(), json!(keep_recent));
        }
        if let Some(focus) = params.focus {
            inner.insert("focus".to_owned(), json!(focus));
        }
        let mut out = self.rpc_session_compact(Value::Object(inner)).await?;
        if let Some(obj) = out.as_object_mut() {
            obj.insert("agent_id".to_owned(), json!(node.id));
            obj.insert("path".to_owned(), json!(canonical_path));
        }
        Ok(out)
    }
}
