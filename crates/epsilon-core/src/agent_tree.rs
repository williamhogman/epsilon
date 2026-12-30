//! Unified recursive `AgentTree` store, monotonic boundary/policy narrowing, path addressing,
//! routing, anti-oracle authorization, and zero-loss legacy boot importer (`[D86]`, `[D87]`,
//! `PR-01`, `PR-08`, `PR-09`, ADR 0028).
//!
//! Strictly deterministic (`BTreeMap`/`BTreeSet` only, zero ambient OS/wall-clock I/O per
//! ADR 0011).

use std::collections::{BTreeMap, BTreeSet};

use epsilon_proto::{
    AGENT_TREE_SCHEMA_VERSION, AgentDisposition, AgentId, AgentNode, AgentTreeSnapshot,
    BoardBinding, CosBoundaryPolicy, CosRecord, EntryKind, MESH_COS_SCOPE_ID, MemberFaultCounters,
    MemberState, NodeTrustTier, PeerId, PrivacyBoundary, ProjectRecord, ProjectSlug,
    ReplicationScope, ScopeId, ScopePolicy, SessionEntry, SessionId, SwarmRoster,
    UserAgentPlacement, UserAgentRecord, WaitReason, WorkspaceMode, validate_agent_slug,
};
use serde::{Deserialize, Serialize};

use crate::discovery::{join_posix_path, normalize_posix_path};
use crate::error::{CoreError, CoreResult};
use crate::scope::project_cos_scope_id;
use crate::seams::WorkspaceFs;
use crate::swarm::{COORDINATOR_NAME, is_reserved_system_slug, validate_member_slug};
use crate::user_agent::{chief_of_staff_boot_snapshot, project_cos_boot_snapshot};

/// Maximum permitted nesting depth for an [`AgentTree`] (`PR-08`, ADR 0028).
pub const MAX_AGENT_TREE_DEPTH: usize = 32;

/// Relative path under `<home>` where [`AgentTreeSnapshot`] is persisted (`ADR 0028`).
pub const AGENT_TREE_REL_PATH: &str = "scopes/tree.json";

/// Canonical `AgentId` of the singleton Root Chief of Staff (`"user-agent"`).
pub const ROOT_AGENT_ID: &str = MESH_COS_SCOPE_ID;

/// Canonical slug of the Root Chief of Staff (`"/"` maps here).
pub const ROOT_AGENT_SLUG: &str = "root";

/// Canonical Board handle of the Root Chief of Staff.
pub const ROOT_BOARD_HANDLE: &str = "chief-of-staff";

/// Routing decision for `epsilon send` / `agent.send` enforcing the anti-loop causal DAG
/// (`PR-06`, `[D86]`, `[D87]`, ADR 0028).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "route", rename_all = "snake_case")]
pub enum SendRoute {
    /// Human owner or strict ancestor sending directly downward to a descendant.
    DirectDownward,
    /// Agent sending upward to an ancestor or laterally to a peer sharing a Board.
    BoardUpwardOrPeer {
        board_scope_id: ScopeId,
        target_handle: String,
    },
}

/// Caller principal evaluated by [`authorize_agent_access`] and [`is_agent_visible_to`]
/// (`[D58]`, `[D86]`, `PR-08`, ADR 0028).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AgentAccessCaller {
    /// Local human owner (direct CLI / TUI / local socket).
    LocalOwner,
    /// Authenticated remote mesh peer with its certificate trust tier and optional project scope.
    MeshPeer {
        peer_id: PeerId,
        trust_tier: NodeTrustTier,
        /// Empty means unrestricted (for `OwnerDevice` / unscoped `DevServer`); non-empty
        /// restricts access strictly to the listed projects (`[D58]`).
        allowed_projects: BTreeSet<ProjectSlug>,
    },
    /// Another agent in the `AgentTree` acting on its own behalf.
    Agent { agent_id: AgentId },
}

/// Deterministic in-memory and [`WorkspaceFs`]-persisted `AgentTree` store (`ADR 0028`).
#[derive(Debug, Clone, Default, PartialEq)]
pub struct AgentTree {
    nodes: BTreeMap<AgentId, AgentNode>,
    children_by_parent: BTreeMap<Option<AgentId>, BTreeSet<AgentId>>,
    id_by_session_id: BTreeMap<SessionId, AgentId>,
}

impl AgentTree {
    /// Create an empty deterministic `AgentTree`.
    pub fn new() -> Self {
        Self::default()
    }

    /// Canonical path `<home>/scopes/tree.json`.
    pub fn tree_path(home_dir: &str) -> String {
        join_posix_path(&normalize_posix_path(home_dir), AGENT_TREE_REL_PATH)
    }

    pub fn len(&self) -> usize {
        self.nodes.len()
    }

    pub fn is_empty(&self) -> bool {
        self.nodes.is_empty()
    }

    pub fn iter(&self) -> impl Iterator<Item = (&AgentId, &AgentNode)> {
        self.nodes.iter()
    }

    pub fn get(&self, id: &AgentId) -> Option<&AgentNode> {
        self.nodes.get(id)
    }

    pub fn get_by_session(&self, session_id: &SessionId) -> Option<&AgentNode> {
        self.id_by_session_id
            .get(session_id)
            .and_then(|id| self.nodes.get(id))
    }

    /// Project this tree into a deterministic [`AgentTreeSnapshot`] for serialization (`PR-01`).
    pub fn snapshot(&self) -> AgentTreeSnapshot {
        AgentTreeSnapshot {
            schema_version: AGENT_TREE_SCHEMA_VERSION,
            nodes: self.nodes.clone(),
        }
    }

    /// Rebuild and validate an `AgentTree` from a persisted [`AgentTreeSnapshot`], failing closed
    /// on unsupported schema versions, mismatched keys, missing parents, cycles, duplicate slugs,
    /// duplicate `session_id`s, or monotonic narrowing violations (`PR-08`).
    pub fn from_snapshot(snapshot: AgentTreeSnapshot) -> CoreResult<Self> {
        if snapshot.schema_version != AGENT_TREE_SCHEMA_VERSION {
            return Err(CoreError::InvalidEntry(format!(
                "unsupported AgentTree schema_version {} (expected {AGENT_TREE_SCHEMA_VERSION})",
                snapshot.schema_version
            )));
        }

        for (key, node) in &snapshot.nodes {
            if key != &node.id {
                return Err(CoreError::InvalidEntry(format!(
                    "AgentTree snapshot key '{key}' does not match node.id '{}'",
                    node.id
                )));
            }
        }

        // Insert in deterministic topological order (parents before children) so every invariant
        // in `insert_node` is checked and any cycle or missing parent fails closed.
        let mut remaining: BTreeMap<AgentId, AgentNode> = snapshot.nodes;
        let mut tree = Self::new();

        while !remaining.is_empty() {
            let ready: Vec<AgentId> = remaining
                .iter()
                .filter_map(|(id, node)| match &node.parent_id {
                    None => Some(id.clone()),
                    Some(pid) if tree.nodes.contains_key(pid) => Some(id.clone()),
                    Some(_) => None,
                })
                .collect();

            if ready.is_empty() {
                let stuck: Vec<String> = remaining
                    .iter()
                    .map(|(id, n)| {
                        format!(
                            "{id}(parent={})",
                            n.parent_id.as_ref().map_or("<none>", AgentId::as_str)
                        )
                    })
                    .collect();
                return Err(CoreError::InvalidState(format!(
                    "corrupt AgentTree: missing parent or cycle involving [{}]",
                    stuck.join(", ")
                )));
            }

            for id in ready {
                let node = remaining.remove(&id).expect("ready key exists");
                if let Some(ref pid) = node.parent_id
                    && let Some(parent) = tree.nodes.get(pid)
                {
                    let expected_policy = parent.policy.narrow_child(&node.policy);
                    if node.policy != expected_policy {
                        return Err(CoreError::InvalidState(format!(
                            "corrupt AgentTree: node '{}' policy violates monotonic narrowing relative to parent '{pid}'",
                            node.id
                        )));
                    }
                }
                tree.insert_node(node)?;
            }
        }

        Ok(tree)
    }

    /// Load and strictly validate `<home>/scopes/tree.json` via [`WorkspaceFs`] (`PR-08`).
    pub async fn load<F: WorkspaceFs + ?Sized>(fs: &F, home_dir: &str) -> CoreResult<Self> {
        let path = Self::tree_path(home_dir);
        let raw = fs.read_to_string(&path).await?;
        let snapshot: AgentTreeSnapshot = serde_json::from_str(&raw)
            .map_err(|err| CoreError::InvalidEntry(format!("corrupt AgentTree '{path}': {err}")))?;
        Self::from_snapshot(snapshot)
    }

    /// Load `<home>/scopes/tree.json` if present, or return an empty `AgentTree` if absent.
    pub async fn load_or_new<F: WorkspaceFs + ?Sized>(fs: &F, home_dir: &str) -> CoreResult<Self> {
        let path = Self::tree_path(home_dir);
        if !fs.exists(&path).await? {
            return Ok(Self::new());
        }
        Self::load(fs, home_dir).await
    }

    /// Validate and persist `<home>/scopes/tree.json` deterministically via [`WorkspaceFs`] (`PR-01`).
    pub async fn save<F: WorkspaceFs + ?Sized>(&self, fs: &F, home_dir: &str) -> CoreResult<()> {
        let snapshot = self.snapshot();
        // Fail-closed round-trip invariant check before touching disk.
        let _ = Self::from_snapshot(snapshot.clone())?;
        let path = Self::tree_path(home_dir);
        if let Some((parent, _)) = path.rsplit_once('/')
            && !parent.is_empty()
        {
            fs.create_dir_all(parent).await?;
        }
        let json = serde_json::to_string_pretty(&snapshot)
            .map_err(|err| CoreError::InvalidEntry(format!("serialize AgentTree: {err}")))?;
        fs.write_bytes(&path, json.as_bytes()).await
    }

    /// Insert a new [`AgentNode`], enforcing all structural, uniqueness, depth, and monotonic
    /// narrowing invariants fail-closed (`[D58]`, `[D86]`, `PR-08`, ADR 0028).
    pub fn insert_node(&mut self, mut node: AgentNode) -> CoreResult<()> {
        if !ScopeId::is_valid(node.id.as_str()) {
            return Err(CoreError::InvalidEntry(format!(
                "invalid agent id '{}'",
                node.id
            )));
        }
        validate_agent_slug(&node.slug).map_err(CoreError::InvalidEntry)?;
        if node.session_id.as_str().trim().is_empty() {
            return Err(CoreError::InvalidEntry(format!(
                "agent '{}' session_id must not be empty",
                node.id
            )));
        }
        if node.label.trim().is_empty() {
            return Err(CoreError::InvalidEntry(format!(
                "agent '{}' label must not be empty",
                node.id
            )));
        }
        for snap in &node.boot_skills {
            snap.validate().map_err(|err| {
                CoreError::InvalidEntry(format!(
                    "invalid boot skill snapshot on agent '{}': {err}",
                    node.id
                ))
            })?;
        }
        if self.nodes.contains_key(&node.id) {
            return Err(CoreError::InvalidEntry(format!(
                "duplicate agent id '{}'",
                node.id
            )));
        }
        if let Some(existing_id) = self.id_by_session_id.get(&node.session_id) {
            return Err(CoreError::InvalidEntry(format!(
                "duplicate session_id '{}' (already owned by agent '{existing_id}')",
                node.session_id
            )));
        }
        if node.privacy == PrivacyBoundary::Sealed
            && node.replication != ReplicationScope::OwnerDevicesOnly
        {
            return Err(CoreError::InvalidState(format!(
                "sealed agent '{}' requires ReplicationScope::OwnerDevicesOnly",
                node.id
            )));
        }

        // Enforce sibling-unique slug under `parent_id`.
        if let Some(siblings) = self.children_by_parent.get(&node.parent_id) {
            for sib_id in siblings {
                if let Some(sib) = self.nodes.get(sib_id)
                    && sib.slug == node.slug
                {
                    return Err(CoreError::InvalidEntry(format!(
                        "duplicate sibling slug '{}' under parent '{}' (existing agent '{sib_id}')",
                        node.slug,
                        node.parent_id.as_ref().map_or("<root>", AgentId::as_str)
                    )));
                }
            }
        }

        if let Some(ref parent_id) = node.parent_id {
            if parent_id == &node.id {
                return Err(CoreError::InvalidState(format!(
                    "agent '{}' cannot be its own parent",
                    node.id
                )));
            }
            let parent = self.nodes.get(parent_id).ok_or_else(|| {
                CoreError::NotFound(format!(
                    "parent agent '{parent_id}' not found for child '{}'",
                    node.id
                ))
            })?;

            // Walk ancestors to verify acyclicity and bounded depth (`MAX_AGENT_TREE_DEPTH`).
            let mut visited = BTreeSet::new();
            visited.insert(node.id.clone());
            visited.insert(parent_id.clone());
            let mut depth: usize = 1;
            let mut cursor = parent.parent_id.as_ref();
            while let Some(curr) = cursor {
                if !visited.insert(curr.clone()) {
                    return Err(CoreError::InvalidState(format!(
                        "agent parent cycle detected involving '{}' and '{curr}'",
                        node.id
                    )));
                }
                depth += 1;
                if depth > MAX_AGENT_TREE_DEPTH {
                    return Err(CoreError::InvalidState(format!(
                        "agent '{}' exceeds maximum tree depth {MAX_AGENT_TREE_DEPTH}",
                        node.id
                    )));
                }
                cursor = self.nodes.get(curr).and_then(|n| n.parent_id.as_ref());
            }

            // Monotonic narrowing relative to `parent`:
            if let Some(ref parent_project) = parent.project
                && node.project.as_ref() != Some(parent_project)
            {
                return Err(CoreError::InvalidState(format!(
                    "agent '{}' project {:?} violates monotonic parent project '{}' [D58]",
                    node.id, node.project, parent_project
                )));
            }
            if node.privacy < parent.privacy {
                return Err(CoreError::InvalidState(format!(
                    "agent '{}' privacy '{}' cannot widen parent '{}' privacy '{}'",
                    node.id, node.privacy, parent_id, parent.privacy
                )));
            }
            if parent.replication == ReplicationScope::OwnerDevicesOnly
                && node.replication != ReplicationScope::OwnerDevicesOnly
            {
                return Err(CoreError::InvalidState(format!(
                    "agent '{}' replication '{}' cannot widen parent '{}' OwnerDevicesOnly",
                    node.id, node.replication, parent_id
                )));
            }

            node.policy = parent.policy.narrow_child(&node.policy);
        }

        if let Some(ref board) = node.board {
            if !ScopeId::is_valid(board.board_scope_id.as_str()) {
                return Err(CoreError::InvalidEntry(format!(
                    "invalid board_scope_id '{}' on agent '{}'",
                    board.board_scope_id, node.id
                )));
            }
            if board.handle.trim().is_empty() {
                return Err(CoreError::InvalidEntry(format!(
                    "board handle on agent '{}' must not be empty",
                    node.id
                )));
            }
            self.ensure_board_handle_unique(&board.board_scope_id, &board.handle, None)?;
        }

        let id = node.id.clone();
        let parent_id = node.parent_id.clone();
        let session_id = node.session_id.clone();
        self.nodes.insert(id.clone(), node);
        self.children_by_parent
            .entry(parent_id)
            .or_default()
            .insert(id.clone());
        self.id_by_session_id.insert(session_id, id);
        Ok(())
    }

    fn ensure_board_handle_unique(
        &self,
        board_scope_id: &ScopeId,
        handle: &str,
        exclude_agent_id: Option<&AgentId>,
    ) -> CoreResult<()> {
        for (other_id, other) in &self.nodes {
            if exclude_agent_id == Some(other_id) {
                continue;
            }
            if let Some(ref b) = other.board
                && &b.board_scope_id == board_scope_id
                && b.handle.eq_ignore_ascii_case(handle)
            {
                return Err(CoreError::InvalidEntry(format!(
                    "duplicate board handle '{handle}' on board '{board_scope_id}' (already used by agent '{other_id}')"
                )));
            }
        }
        Ok(())
    }

    /// Lazily attach a [`BoardBinding`] to `parent_id` (if absent) and bind direct child
    /// `child_id` with validated, board-unique `child_handle` (`[D86]`, `PR-08`, ADR 0028).
    ///
    /// Returns the `board_scope_id` bound to `child_id`. Fails atomically without mutating either
    /// node if validation fails.
    pub fn attach_board_on_child_spawn(
        &mut self,
        parent_id: &AgentId,
        child_id: &AgentId,
        child_handle: &str,
        new_board: bool,
    ) -> CoreResult<ScopeId> {
        let parent = self
            .nodes
            .get(parent_id)
            .ok_or_else(|| CoreError::NotFound(format!("parent agent '{parent_id}' not found")))?;
        let child = self
            .nodes
            .get(child_id)
            .ok_or_else(|| CoreError::NotFound(format!("child agent '{child_id}' not found")))?;
        if child.parent_id.as_ref() != Some(parent_id) {
            return Err(CoreError::InvalidState(format!(
                "agent '{child_id}' is not a direct child of '{parent_id}'"
            )));
        }

        // Validate child handle against member slug & reserved system actor rules (`PR-08`).
        validate_member_slug(child_handle)?;
        if child_handle.len() > epsilon_proto::MAX_AGENT_SLUG_LEN {
            return Err(CoreError::InvalidEntry(format!(
                "board handle '{child_handle}' exceeds max length {}",
                epsilon_proto::MAX_AGENT_SLUG_LEN
            )));
        }

        // Compute parent's lazy board binding without mutating yet.
        let lazy_parent_binding: Option<BoardBinding> = if parent.board.is_none() {
            let derived_handle = if !is_reserved_system_slug(&parent.slug)
                && validate_member_slug(&parent.slug).is_ok()
            {
                parent.slug.clone()
            } else {
                COORDINATOR_NAME.to_owned()
            };
            self.ensure_board_handle_unique(parent_id, &derived_handle, Some(parent_id))?;
            Some(BoardBinding {
                board_scope_id: parent_id.clone(),
                handle: derived_handle,
                last_board_seq: 0,
            })
        } else {
            None
        };

        let parent_board_scope_id = parent
            .board
            .as_ref()
            .map(|b| b.board_scope_id.clone())
            .unwrap_or_else(|| parent_id.clone());

        let target_board_scope_id = if new_board {
            child_id.clone()
        } else {
            parent_board_scope_id
        };

        // Check handle uniqueness against existing nodes AND any newly created lazy parent handle.
        self.ensure_board_handle_unique(&target_board_scope_id, child_handle, Some(child_id))?;
        if let Some(ref lp) = lazy_parent_binding
            && lp.board_scope_id == target_board_scope_id
            && lp.handle.eq_ignore_ascii_case(child_handle)
        {
            return Err(CoreError::InvalidEntry(format!(
                "duplicate board handle '{child_handle}' on board '{target_board_scope_id}' (conflicts with parent '{parent_id}')"
            )));
        }

        // Validation succeeded: commit atomically.
        if let Some(lp) = lazy_parent_binding {
            self.nodes.get_mut(parent_id).expect("parent exists").board = Some(lp);
        }
        self.nodes.get_mut(child_id).expect("child exists").board = Some(BoardBinding {
            board_scope_id: target_board_scope_id.clone(),
            handle: child_handle.to_owned(),
            last_board_seq: 0,
        });

        Ok(target_board_scope_id)
    }

    /// Allocate a collision-free [`AgentId`] derived from `base` (ADR 0028).
    pub fn allocate_unique_id(&self, base: &str) -> CoreResult<AgentId> {
        unique_agent_id(self, base)
    }

    /// Allocate a collision-free sibling slug under `parent_id` derived from `preferred` (ADR 0028).
    pub fn allocate_unique_slug(
        &self,
        parent_id: Option<&AgentId>,
        preferred: &str,
    ) -> CoreResult<String> {
        let owned = parent_id.cloned();
        unique_sibling_slug(self, &owned, preferred)
    }

    /// Update a node's durable [`AgentDisposition`], returning `true` if modified.
    pub fn set_disposition(
        &mut self,
        id: &AgentId,
        disposition: AgentDisposition,
        now_ms: u64,
    ) -> CoreResult<bool> {
        let node = self
            .nodes
            .get_mut(id)
            .ok_or_else(|| CoreError::NotFound(format!("agent not found: '{id}'")))?;
        if node.disposition == disposition {
            return Ok(false);
        }
        node.disposition = disposition;
        node.updated_at_ms = node.updated_at_ms.max(now_ms);
        Ok(true)
    }

    /// Update a node's `archived` status and timestamp, returning `true` if modified.
    pub fn set_archived(&mut self, id: &AgentId, archived: bool, now_ms: u64) -> CoreResult<bool> {
        let node = self
            .nodes
            .get_mut(id)
            .ok_or_else(|| CoreError::NotFound(format!("agent not found: '{id}'")))?;
        if node.archived == archived {
            return Ok(false);
        }
        node.archived = archived;
        node.archived_at_ms = if archived { Some(now_ms) } else { None };
        node.updated_at_ms = node.updated_at_ms.max(now_ms);
        Ok(true)
    }

    /// Update a node's `enabled` flag, returning `true` if modified.
    pub fn set_enabled(&mut self, id: &AgentId, enabled: bool, now_ms: u64) -> CoreResult<bool> {
        let node = self
            .nodes
            .get_mut(id)
            .ok_or_else(|| CoreError::NotFound(format!("agent not found: '{id}'")))?;
        if node.enabled == enabled {
            return Ok(false);
        }
        node.enabled = enabled;
        node.updated_at_ms = node.updated_at_ms.max(now_ms);
        Ok(true)
    }

    /// Update a node's [`epsilon_proto::ModelConfig`], returning `true` if modified.
    pub fn set_model(
        &mut self,
        id: &AgentId,
        model: epsilon_proto::ModelConfig,
        now_ms: u64,
    ) -> CoreResult<bool> {
        let node = self
            .nodes
            .get_mut(id)
            .ok_or_else(|| CoreError::NotFound(format!("agent not found: '{id}'")))?;
        if node.model == model {
            return Ok(false);
        }
        node.model = model;
        node.updated_at_ms = node.updated_at_ms.max(now_ms);
        Ok(true)
    }

    /// Remove `id` from the tree if it has no remaining children (fail-closed if non-leaf).
    pub fn remove_leaf_node(&mut self, id: &AgentId) -> CoreResult<AgentNode> {
        if self
            .children_by_parent
            .get(&Some(id.clone()))
            .is_some_and(|c| !c.is_empty())
        {
            return Err(CoreError::InvalidState(format!(
                "cannot remove non-leaf agent '{id}' with active children"
            )));
        }
        let node = self
            .nodes
            .remove(id)
            .ok_or_else(|| CoreError::NotFound(format!("agent not found: '{id}'")))?;
        if let Some(siblings) = self.children_by_parent.get_mut(&node.parent_id) {
            siblings.remove(id);
        }
        self.children_by_parent.remove(&Some(id.clone()));
        self.id_by_session_id.remove(&node.session_id);
        Ok(node)
    }

    /// Update a node's `pinned_node` and `lease_epoch`, returning `true` if modified.
    pub fn set_pinned_node(
        &mut self,
        id: &AgentId,
        pinned_node: Option<PeerId>,
        lease_epoch: u64,
        now_ms: u64,
    ) -> CoreResult<bool> {
        let node = self
            .nodes
            .get_mut(id)
            .ok_or_else(|| CoreError::NotFound(format!("agent not found: '{id}'")))?;
        if node.pinned_node == pinned_node && node.lease_epoch == lease_epoch {
            return Ok(false);
        }
        node.pinned_node = pinned_node;
        node.lease_epoch = lease_epoch;
        node.updated_at_ms = node.updated_at_ms.max(now_ms);
        Ok(true)
    }

    /// Monotonically upgrade `root_id` and its entire subtree to [`PrivacyBoundary::Sealed`] +
    /// [`ReplicationScope::OwnerDevicesOnly`], detaching `root_id` from any non-sealed parent so
    /// Root CoS never parents a `Sealed` subtree (`PR-08`). Returns `true` if modified.
    pub fn upgrade_subtree_to_sealed(&mut self, root_id: &AgentId, now_ms: u64) -> bool {
        let Some(old_parent_id) = self.nodes.get(root_id).and_then(|n| n.parent_id.clone()) else {
            return self.mark_subtree_sealed_flags(root_id, now_ms);
        };
        let mut changed = false;
        let parent_is_sealed = self
            .nodes
            .get(&old_parent_id)
            .is_some_and(|p| p.privacy == PrivacyBoundary::Sealed);
        if !parent_is_sealed {
            // Detach from non-sealed parent (such as Root CoS) while keeping root slugs unique.
            let current_slug = self
                .nodes
                .get(root_id)
                .map(|n| n.slug.clone())
                .unwrap_or_default();
            let slug_conflict = self
                .children_by_parent
                .get(&None)
                .into_iter()
                .flatten()
                .any(|other_id| {
                    other_id != root_id
                        && self
                            .nodes
                            .get(other_id)
                            .is_some_and(|n| n.slug == current_slug)
                });
            let new_slug = if slug_conflict {
                unique_sibling_slug(self, &None, &current_slug).ok()
            } else {
                None
            };
            if let Some(siblings) = self.children_by_parent.get_mut(&Some(old_parent_id)) {
                siblings.remove(root_id);
            }
            if let Some(node) = self.nodes.get_mut(root_id) {
                node.parent_id = None;
                if let Some(slug) = new_slug {
                    node.slug = slug;
                }
                node.updated_at_ms = node.updated_at_ms.max(now_ms);
            }
            self.children_by_parent
                .entry(None)
                .or_default()
                .insert(root_id.clone());
            changed = true;
        }
        changed |= self.mark_subtree_sealed_flags(root_id, now_ms);
        changed
    }

    fn mark_subtree_sealed_flags(&mut self, root_id: &AgentId, now_ms: u64) -> bool {
        let ids = self.subtree_ids(root_id);
        let mut changed = false;
        for id in ids {
            if let Some(node) = self.nodes.get_mut(&id)
                && (node.privacy != PrivacyBoundary::Sealed
                    || node.replication != ReplicationScope::OwnerDevicesOnly)
            {
                node.privacy = PrivacyBoundary::Sealed;
                node.replication = ReplicationScope::OwnerDevicesOnly;
                node.updated_at_ms = node.updated_at_ms.max(now_ms);
                changed = true;
            }
        }
        changed
    }

    /// Synchronize live mutable runtime fields onto an existing node without disturbing structural
    /// tree invariants (`id`, `slug`, `parent_id`, `session_id`, `board`, `privacy`, `policy`).
    #[allow(clippy::too_many_arguments)]
    pub fn sync_existing_node_runtime(
        &mut self,
        id: &AgentId,
        model: Option<&epsilon_proto::ModelConfig>,
        disposition: Option<&AgentDisposition>,
        enabled: Option<bool>,
        archived: Option<bool>,
        pinned_node: Option<&Option<PeerId>>,
        lease_epoch: Option<u64>,
        branch: Option<&Option<String>>,
        workspace_path: Option<&str>,
        now_ms: u64,
    ) -> bool {
        let Some(node) = self.nodes.get_mut(id) else {
            return false;
        };
        let mut changed = false;
        if let Some(m) = model
            && &node.model != m
        {
            node.model = m.clone();
            changed = true;
        }
        if let Some(d) = disposition
            && &node.disposition != d
        {
            node.disposition = d.clone();
            changed = true;
        }
        if let Some(en) = enabled
            && node.enabled != en
        {
            node.enabled = en;
            changed = true;
        }
        if let Some(arch) = archived
            && node.archived != arch
        {
            node.archived = arch;
            node.archived_at_ms = if arch { Some(now_ms) } else { None };
            changed = true;
        }
        if let Some(pin) = pinned_node
            && &node.pinned_node != pin
        {
            node.pinned_node = pin.clone();
            changed = true;
        }
        if let Some(ep) = lease_epoch
            && node.lease_epoch != ep
        {
            node.lease_epoch = ep;
            changed = true;
        }
        if let Some(br) = branch
            && &node.branch != br
        {
            node.branch = br.clone();
            changed = true;
        }
        if let Some(ws) = workspace_path
            && !ws.is_empty()
            && node.workspace_path != ws
        {
            node.workspace_path = ws.to_owned();
            changed = true;
        }
        if changed {
            node.updated_at_ms = node.updated_at_ms.max(now_ms);
        }
        changed
    }

    /// Return `true` iff `ancestor` is a **strict** ancestor of `descendant` (`ancestor != descendant`).
    pub fn is_ancestor(&self, ancestor: &AgentId, descendant: &AgentId) -> bool {
        if ancestor == descendant {
            return false;
        }
        let mut visited = BTreeSet::new();
        let mut cursor = self
            .nodes
            .get(descendant)
            .and_then(|n| n.parent_id.as_ref());
        while let Some(curr) = cursor {
            if curr == ancestor {
                return true;
            }
            if !visited.insert(curr) {
                return false;
            }
            cursor = self.nodes.get(curr).and_then(|n| n.parent_id.as_ref());
        }
        false
    }

    /// Return strict ancestors of `id` in deterministic root-to-parent order (`[root, ..., parent]`).
    pub fn ancestors(&self, id: &AgentId) -> Vec<&AgentNode> {
        let mut chain = Vec::new();
        let mut visited = BTreeSet::new();
        visited.insert(id);
        let mut cursor = self.nodes.get(id).and_then(|n| n.parent_id.as_ref());
        while let Some(curr) = cursor {
            if !visited.insert(curr) {
                break;
            }
            let Some(node) = self.nodes.get(curr) else {
                break;
            };
            chain.push(node);
            cursor = node.parent_id.as_ref();
        }
        chain.reverse();
        chain
    }

    /// Return direct children of `id` in deterministic `(slug, id)` order (`PR-01`).
    pub fn direct_children(&self, id: &AgentId) -> Vec<&AgentNode> {
        let Some(child_ids) = self.children_by_parent.get(&Some(id.clone())) else {
            return Vec::new();
        };
        let mut children: Vec<&AgentNode> = child_ids
            .iter()
            .filter_map(|cid| self.nodes.get(cid))
            .collect();
        children.sort_by(|a, b| a.slug.cmp(&b.slug).then_with(|| a.id.cmp(&b.id)));
        children
    }

    /// Return top-level root nodes (`parent_id == None`) in deterministic `(slug, id)` order.
    pub fn roots(&self) -> Vec<&AgentNode> {
        let Some(root_ids) = self.children_by_parent.get(&None) else {
            return Vec::new();
        };
        let mut roots: Vec<&AgentNode> = root_ids
            .iter()
            .filter_map(|rid| self.nodes.get(rid))
            .collect();
        roots.sort_by(|a, b| a.slug.cmp(&b.slug).then_with(|| a.id.cmp(&b.id)));
        roots
    }

    /// Return all `AgentId`s in the subtree rooted at `root_id` in deterministic pre-order (`PR-01`).
    pub fn subtree_ids(&self, root_id: &AgentId) -> Vec<AgentId> {
        if !self.nodes.contains_key(root_id) {
            return Vec::new();
        }
        let mut out = Vec::new();
        let mut stack = vec![root_id.clone()];
        let mut visited = BTreeSet::new();
        while let Some(curr) = stack.pop() {
            if !visited.insert(curr.clone()) {
                continue;
            }
            out.push(curr.clone());
            let children = self.direct_children(&curr);
            for child in children.into_iter().rev() {
                stack.push(child.id.clone());
            }
        }
        out
    }

    /// Return the canonical `/` tree path for `id` (`"/"` for `"user-agent"`, `"/<slug>/..."` for
    /// all other nodes, ADR 0028).
    pub fn canonical_path(&self, id: &AgentId) -> String {
        if id.as_str() == ROOT_AGENT_ID {
            return "/".to_owned();
        }
        let Some(node) = self.nodes.get(id) else {
            return format!("id:{}", id.as_str());
        };
        let mut segments = Vec::new();
        for anc in self.ancestors(id) {
            if anc.id.as_str() != ROOT_AGENT_ID {
                segments.push(anc.slug.as_str());
            }
        }
        segments.push(node.slug.as_str());
        format!("/{}", segments.join("/"))
    }

    /// Resolve a user or agent target path (`/` root, `/<seg1>/<seg2>`, `.`, `..`, `./<child>`,
    /// `@<sibling>`, `id:<agent_id>`, `sess-<id>`, or unambiguous short name) against nodes
    /// satisfying `is_visible` (`[D87]`, `PR-08`, ADR 0028).
    ///
    /// **Anti-oracle `Sealed` guarantee:** any node where `!is_visible(node)` is treated
    /// identically to non-existent (`CoreError::NotFound`) and is never mentioned in errors.
    pub fn resolve_path(
        &self,
        raw_target: &str,
        caller_id: Option<&AgentId>,
        is_visible: impl Fn(&AgentNode) -> bool,
    ) -> CoreResult<AgentId> {
        let target = raw_target.trim();
        if target.is_empty() {
            return Err(CoreError::InvalidEntry(
                "agent target path must not be empty".to_owned(),
            ));
        }

        let not_found = || CoreError::NotFound(format!("agent not found: '{target}'"));
        let visible_node =
            |id: &AgentId| -> Option<&AgentNode> { self.nodes.get(id).filter(|n| is_visible(n)) };

        // 1. Root aliases (`/` | `root` | `cos` -> `"user-agent"`).
        if matches!(target, "/" | "root" | "cos") {
            let root_id = AgentId::from(ROOT_AGENT_ID);
            return visible_node(&root_id)
                .map(|n| n.id.clone())
                .ok_or_else(not_found);
        }

        // 2. Explicit `id:<agent_id>` escape hatch.
        if let Some(raw_id) = target.strip_prefix("id:") {
            if raw_id.is_empty() {
                return Err(CoreError::InvalidEntry(
                    "empty agent id after 'id:' prefix".to_owned(),
                ));
            }
            let id = AgentId::from(raw_id);
            return visible_node(&id)
                .map(|n| n.id.clone())
                .ok_or_else(not_found);
        }

        // 3. Session escape hatch (`sess-...`).
        if target.starts_with("sess-") {
            if let Some(id) = self.id_by_session_id.get(&SessionId::from(target))
                && let Some(node) = visible_node(id)
            {
                return Ok(node.id.clone());
            }
            let direct_id = AgentId::from(target);
            if let Some(node) = visible_node(&direct_id) {
                return Ok(node.id.clone());
            }
            return Err(not_found());
        }

        // 4. Absolute tree path `/<seg1>/<seg2>...`.
        if let Some(rest) = target.strip_prefix('/') {
            if rest.contains("//") {
                return Err(CoreError::InvalidEntry(format!(
                    "invalid agent path '{target}'"
                )));
            }
            let trimmed_rest = rest.trim_end_matches('/');
            if trimmed_rest.is_empty() {
                return Err(CoreError::InvalidEntry(format!(
                    "invalid agent path '{target}'"
                )));
            }
            let segments: Vec<&str> = trimmed_rest.split('/').collect();
            if segments
                .iter()
                .any(|s| s.is_empty() || *s == "." || *s == "..")
            {
                return Err(CoreError::InvalidEntry(format!(
                    "invalid agent path '{target}'"
                )));
            }

            let root_id = AgentId::from(ROOT_AGENT_ID);
            let mut candidates: BTreeSet<AgentId> = BTreeSet::new();

            // Direct visible children of `"user-agent"` matching `segments[0]`.
            // Do not require `"user-agent"` itself to be visible so project-scoped agents can
            // still resolve canonical paths within their own visible subtree (e.g. `/<project>/...`)
            // while every matched child still passes `visible_node`.
            if let Some(root_children) = self.children_by_parent.get(&Some(root_id.clone())) {
                for cid in root_children {
                    if let Some(child) = visible_node(cid)
                        && child.slug == segments[0]
                    {
                        candidates.insert(child.id.clone());
                    }
                }
            }
            // Top-level visible roots (`parent_id == None`, excluding `"user-agent"`) matching `segments[0]`.
            if let Some(top_roots) = self.children_by_parent.get(&None) {
                for rid in top_roots {
                    if rid == &root_id {
                        continue;
                    }
                    if let Some(root_node) = visible_node(rid)
                        && root_node.slug == segments[0]
                    {
                        candidates.insert(root_node.id.clone());
                    }
                }
            }

            for seg in &segments[1..] {
                let mut next = BTreeSet::new();
                for cand in &candidates {
                    if let Some(child_ids) = self.children_by_parent.get(&Some(cand.clone())) {
                        for cid in child_ids {
                            if let Some(child) = visible_node(cid)
                                && child.slug == *seg
                            {
                                next.insert(child.id.clone());
                            }
                        }
                    }
                }
                candidates = next;
                if candidates.is_empty() {
                    break;
                }
            }

            return self.finish_unique_resolution(target, candidates, not_found);
        }

        // 5. Relative paths (`.`, `..`, `./<child>`, `../<...>`, `@<sibling>`).
        if target == "."
            || target == ".."
            || target.starts_with("./")
            || target.starts_with("../")
            || target.starts_with('@')
        {
            let Some(cid) = caller_id else {
                return Err(CoreError::InvalidEntry(format!(
                    "relative target '{target}' requires a caller agent context"
                )));
            };
            let caller = self.nodes.get(cid).ok_or_else(not_found)?;

            if target == "." {
                return visible_node(cid)
                    .map(|n| n.id.clone())
                    .ok_or_else(not_found);
            }
            if target == ".." {
                let pid = caller.parent_id.as_ref().ok_or_else(not_found)?;
                return visible_node(pid)
                    .map(|n| n.id.clone())
                    .ok_or_else(not_found);
            }
            if let Some(rest) = target.strip_prefix("./") {
                return self.walk_relative_down(cid, rest, target, &visible_node, not_found);
            }
            if target.starts_with("../") {
                let mut curr_id = cid.clone();
                let mut segments = target.split('/').peekable();
                while let Some(&seg) = segments.peek() {
                    if seg == ".." {
                        segments.next();
                        let pid = self
                            .nodes
                            .get(&curr_id)
                            .and_then(|n| n.parent_id.clone())
                            .ok_or_else(not_found)?;
                        if visible_node(&pid).is_none() {
                            return Err(not_found());
                        }
                        curr_id = pid;
                    } else {
                        break;
                    }
                }
                let rem: Vec<&str> = segments.collect();
                if rem.is_empty() {
                    return visible_node(&curr_id)
                        .map(|n| n.id.clone())
                        .ok_or_else(not_found);
                }
                return self.walk_relative_down(
                    &curr_id,
                    &rem.join("/"),
                    target,
                    &visible_node,
                    not_found,
                );
            }
            if let Some(raw_peer) = target.strip_prefix('@') {
                if raw_peer.is_empty()
                    || raw_peer.contains('/')
                    || raw_peer.contains('\\')
                    || raw_peer.bytes().any(|b| b == 0 || b.is_ascii_whitespace())
                {
                    return Err(CoreError::InvalidEntry(format!(
                        "invalid peer target '{target}'"
                    )));
                }
                let mut matches = BTreeSet::new();
                for (nid, node) in &self.nodes {
                    if nid == cid || !is_visible(node) {
                        continue;
                    }
                    let same_board = match (&caller.board, &node.board) {
                        (Some(cb), Some(nb)) => cb.board_scope_id == nb.board_scope_id,
                        _ => false,
                    };
                    let same_parent =
                        caller.parent_id.is_some() && caller.parent_id == node.parent_id;
                    if !same_board && !same_parent {
                        continue;
                    }
                    let handle_match = node
                        .board
                        .as_ref()
                        .is_some_and(|b| b.handle.eq_ignore_ascii_case(raw_peer));
                    let slug_match = node.slug.eq_ignore_ascii_case(raw_peer);
                    if handle_match || slug_match {
                        matches.insert(nid.clone());
                    }
                }
                return self.finish_unique_resolution(target, matches, not_found);
            }
        }

        // 6. Unambiguous short-name fallback across visible nodes.
        if target.contains('/')
            || target.contains('\\')
            || target.contains("..")
            || target.bytes().any(|b| b == 0 || b.is_ascii_whitespace())
        {
            return Err(CoreError::InvalidEntry(format!(
                "invalid agent target '{target}'"
            )));
        }

        let mut matches = BTreeSet::new();
        for (nid, node) in &self.nodes {
            if !is_visible(node) {
                continue;
            }
            let handle_match = node
                .board
                .as_ref()
                .is_some_and(|b| b.handle.eq_ignore_ascii_case(target));
            if node.slug == target || node.id.as_str() == target || handle_match {
                matches.insert(nid.clone());
            }
        }
        self.finish_unique_resolution(target, matches, not_found)
    }

    fn walk_relative_down<'a>(
        &'a self,
        start_id: &AgentId,
        rest: &str,
        raw_target: &str,
        visible_node: &impl Fn(&AgentId) -> Option<&'a AgentNode>,
        not_found: impl Fn() -> CoreError,
    ) -> CoreResult<AgentId> {
        if rest.is_empty() || rest.contains("//") {
            return Err(CoreError::InvalidEntry(format!(
                "invalid relative agent path '{raw_target}'"
            )));
        }
        let segments: Vec<&str> = rest.trim_end_matches('/').split('/').collect();
        if segments
            .iter()
            .any(|s| s.is_empty() || *s == "." || *s == "..")
        {
            return Err(CoreError::InvalidEntry(format!(
                "invalid relative agent path '{raw_target}'"
            )));
        }
        let mut curr = start_id.clone();
        for seg in segments {
            let mut next = None;
            if let Some(child_ids) = self.children_by_parent.get(&Some(curr.clone())) {
                for cid in child_ids {
                    if let Some(child) = visible_node(cid)
                        && child.slug == seg
                    {
                        next = Some(child.id.clone());
                        break;
                    }
                }
            }
            curr = next.ok_or_else(&not_found)?;
        }
        Ok(curr)
    }

    fn finish_unique_resolution(
        &self,
        raw_target: &str,
        matches: BTreeSet<AgentId>,
        not_found: impl Fn() -> CoreError,
    ) -> CoreResult<AgentId> {
        match matches.len() {
            0 => Err(not_found()),
            1 => Ok(matches.into_iter().next().expect("single match")),
            _ => {
                let mut paths: Vec<String> =
                    matches.iter().map(|id| self.canonical_path(id)).collect();
                paths.sort();
                Err(CoreError::InvalidEntry(format!(
                    "ambiguous agent target '{raw_target}': matches {}",
                    paths.join(", ")
                )))
            }
        }
    }

    /// Compute the canonical [`SendRoute`] for `agent.send` / `epsilon send` enforcing strictly
    /// downward direct sends and Board-routed upward/peer sends (`PR-06`, `PR-08`, `INV-W2`,
    /// `[D86]`, ADR 0028).
    ///
    /// For non-human callers, runs [`authorize_agent_access`] (`is_mutating = true`) **before**
    /// checking target lifecycle flags (`enabled` / `archived` / `disposition.is_terminal()`) so
    /// `Sealed` existence/state never leaks and `[D58]` + `single_voice` boundaries are enforced
    /// uniformly.
    pub fn plan_send_route(
        &self,
        caller_is_human: bool,
        caller_id: Option<&AgentId>,
        target_id: &AgentId,
    ) -> CoreResult<SendRoute> {
        let target = self
            .nodes
            .get(target_id)
            .ok_or_else(|| CoreError::NotFound(format!("agent not found: '{target_id}'")))?;

        if !caller_is_human {
            let Some(cid) = caller_id else {
                return Err(CoreError::InvalidEntry(
                    "non-human send requires caller_id".to_owned(),
                ));
            };
            if cid == target_id {
                let _ = self.nodes.get(cid).ok_or_else(|| {
                    CoreError::NotFound(format!("caller agent not found: '{cid}'"))
                })?;
                return Err(CoreError::InvalidEntry(format!(
                    "agent '{cid}' cannot send to itself"
                )));
            }
            authorize_agent_access(
                &AgentAccessCaller::Agent {
                    agent_id: cid.clone(),
                },
                target,
                true,
                self,
            )?;
        }

        if !target.enabled {
            return Err(CoreError::InvalidState(format!(
                "target agent '{}' is disabled",
                target.id
            )));
        }
        if target.archived {
            return Err(CoreError::InvalidState(format!(
                "target agent '{}' is archived",
                target.id
            )));
        }
        if target.disposition.is_terminal() {
            return Err(CoreError::InvalidState(format!(
                "target agent '{}' is in terminal disposition and cannot receive messages (INV-W2)",
                target.id
            )));
        }

        if caller_is_human {
            return Ok(SendRoute::DirectDownward);
        }

        let cid = caller_id.expect("validated non-human caller_id");
        let caller = self.nodes.get(cid).expect("validated caller exists");

        if self.is_ancestor(cid, target_id) {
            return Ok(SendRoute::DirectDownward);
        }

        if let (Some(cb), Some(tb)) = (&caller.board, &target.board)
            && cb.board_scope_id == tb.board_scope_id
        {
            return Ok(SendRoute::BoardUpwardOrPeer {
                board_scope_id: tb.board_scope_id.clone(),
                target_handle: tb.handle.clone(),
            });
        }

        Err(CoreError::InvalidEntry(format!(
            "unauthorized send from '{cid}' to '{target_id}': upward or cross-tree sends require a shared Board binding (PR-06)"
        )))
    }
}

fn uniform_not_found(target: &AgentNode) -> CoreError {
    CoreError::NotFound(format!("agent not found: '{}'", target.id))
}

fn shares_board(a: &AgentNode, b: &AgentNode) -> bool {
    matches!(
        (&a.board, &b.board),
        (Some(ab), Some(bb)) if ab.board_scope_id == bb.board_scope_id
    )
}

/// Return `true` iff `target` is visible to `caller` (never leaking existence of `Sealed` nodes
/// or disallowed `OwnerPrivate`/out-of-scope nodes, `[D58]`, `[D86]`, `PR-08`, ADR 0028).
pub fn is_agent_visible_to(
    caller: &AgentAccessCaller,
    target: &AgentNode,
    tree: &AgentTree,
) -> bool {
    authorize_agent_access(caller, target, false, tree).is_ok()
}

/// Universal fail-closed authorization check across `LocalOwner`, `MeshPeer`, and `Agent` callers
/// (`[D58]`, `[D86]`, `PR-08`, ADR 0028).
///
/// Enforces:
/// - Uniform anti-oracle [`CoreError::NotFound`] for `Sealed` nodes to non-`OwnerDevice` peers
///   and outside-project agents (including Root CoS!).
/// - `OwnerPrivate` denial to non-`OwnerDevice` peers (`SEC-11`).
/// - `[D58]` `allowed_projects` scoping for mesh peers and cross-project agent isolation.
/// - `single_voice` blocking direct descendant mutations by ancestors.
pub fn authorize_agent_access(
    caller: &AgentAccessCaller,
    target: &AgentNode,
    is_mutating: bool,
    tree: &AgentTree,
) -> CoreResult<()> {
    match caller {
        AgentAccessCaller::LocalOwner => Ok(()),
        AgentAccessCaller::MeshPeer {
            trust_tier,
            allowed_projects,
            ..
        } => {
            if target.privacy == PrivacyBoundary::Sealed {
                if *trust_tier != NodeTrustTier::OwnerDevice {
                    return Err(uniform_not_found(target));
                }
                if !allowed_projects.is_empty()
                    && !target
                        .project
                        .as_ref()
                        .is_some_and(|p| allowed_projects.contains(p))
                {
                    return Err(uniform_not_found(target));
                }
            }

            if target.privacy == PrivacyBoundary::OwnerPrivate
                && *trust_tier != NodeTrustTier::OwnerDevice
            {
                return Err(CoreError::InvalidEntry(format!(
                    "unauthorized: OwnerPrivate agent '{}' requires OwnerDevice peer",
                    target.id
                )));
            }

            if target.replication == ReplicationScope::OwnerDevicesOnly
                && *trust_tier != NodeTrustTier::OwnerDevice
            {
                return Err(CoreError::InvalidEntry(format!(
                    "unauthorized: OwnerDevicesOnly agent '{}' requires OwnerDevice peer",
                    target.id
                )));
            }

            if !allowed_projects.is_empty()
                && !target
                    .project
                    .as_ref()
                    .is_some_and(|p| allowed_projects.contains(p))
            {
                return Err(CoreError::InvalidEntry(format!(
                    "unauthorized: peer is not scoped to target agent '{}' project [D58]",
                    target.id
                )));
            }

            Ok(())
        }
        AgentAccessCaller::Agent {
            agent_id: caller_id,
        } => {
            let Some(caller_node) = tree.get(caller_id) else {
                return Err(uniform_not_found(target));
            };

            // 1. Sealed anti-oracle boundary: invisible even to Root CoS and outside-project agents.
            if target.privacy == PrivacyBoundary::Sealed {
                let same_sealed_project = caller_node.id == target.id
                    || (caller_node.privacy == PrivacyBoundary::Sealed
                        && caller_node.project.is_some()
                        && caller_node.project == target.project);
                if !same_sealed_project {
                    return Err(uniform_not_found(target));
                }
            }

            // 2. OwnerPrivate boundary: Standard agents cannot access OwnerPrivate nodes unless
            //    they explicitly share a Board.
            if target.privacy == PrivacyBoundary::OwnerPrivate
                && caller_node.privacy < PrivacyBoundary::OwnerPrivate
                && !shares_board(caller_node, target)
            {
                return Err(CoreError::InvalidEntry(format!(
                    "unauthorized: agent '{}' (privacy '{}') cannot access OwnerPrivate agent '{}' outside a shared board",
                    caller_id, caller_node.privacy, target.id
                )));
            }

            // 3. Cross-project and unscoped-agent isolation (`[D58]`):
            //    - Project-scoped agents stay within their own project (or may reach an unscoped
            //      ancestor strictly via a shared board).
            //    - Unscoped agents (`project: None`) may access ONLY self, strict descendants
            //      (preserving Root CoS `"user-agent"` visibility over non-sealed subtrees), or
            //      shared-board peers — never unrelated cross-project or CoS nodes.
            if let Some(ref caller_proj) = caller_node.project {
                match &target.project {
                    Some(target_proj) if target_proj == caller_proj => {}
                    Some(_) => {
                        return Err(CoreError::InvalidEntry(format!(
                            "unauthorized: cross-project access from '{}' to '{}' denied [D58]",
                            caller_id, target.id
                        )));
                    }
                    None => {
                        let allowed_upward = tree.is_ancestor(&target.id, caller_id)
                            && shares_board(caller_node, target);
                        if !allowed_upward {
                            return Err(CoreError::InvalidEntry(format!(
                                "unauthorized: project-scoped agent '{}' cannot access unscoped agent '{}' outside a shared board [D58]",
                                caller_id, target.id
                            )));
                        }
                    }
                }
            } else if caller_id != &target.id
                && !tree.is_ancestor(caller_id, &target.id)
                && !shares_board(caller_node, target)
            {
                return Err(CoreError::InvalidEntry(format!(
                    "unauthorized: unscoped agent '{}' cannot access unrelated agent '{}' [D58]",
                    caller_id, target.id
                )));
            }

            // 4. Mutation rules: strict downward (respecting `single_voice`), self, or shared board.
            if is_mutating && caller_id != &target.id {
                if tree.is_ancestor(caller_id, &target.id) {
                    for intermediate in tree.ancestors(&target.id) {
                        if tree.is_ancestor(caller_id, &intermediate.id)
                            && intermediate.single_voice
                        {
                            return Err(CoreError::InvalidEntry(format!(
                                "unauthorized: ancestor '{}' cannot directly mutate descendant '{}' past single_voice boundary '{}'",
                                caller_id, target.id, intermediate.id
                            )));
                        }
                    }
                } else if !shares_board(caller_node, target) {
                    return Err(CoreError::InvalidEntry(format!(
                        "unauthorized: agent '{}' cannot mutate non-descendant '{}' without a shared board",
                        caller_id, target.id
                    )));
                }
            }

            Ok(())
        }
    }
}

/// Structured summary returned by [`import_legacy_state_into_agent_tree`] (`PR-01`, ADR 0028).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct LegacyImportReport {
    pub imported_root_cos: bool,
    pub imported_project_cos: Vec<AgentId>,
    pub imported_swarm_members: Vec<AgentId>,
    pub imported_solo_sessions: Vec<AgentId>,
    pub skipped_existing: Vec<AgentId>,
    pub skipped_corrupt: Vec<String>,
    pub total_nodes: usize,
    pub wrote_tree: bool,
}

fn disposition_from_member_state(state: MemberState) -> AgentDisposition {
    match state {
        MemberState::Working => AgentDisposition::Working,
        MemberState::Waiting => AgentDisposition::Waiting {
            reason: WaitReason::ExternalEvent,
        },
        MemberState::Stopped => AgentDisposition::Stopped {
            reason: "imported legacy stopped member".to_owned(),
        },
        MemberState::Killed => AgentDisposition::Killed {
            reason: "imported legacy killed member".to_owned(),
        },
    }
}

fn sanitize_scope_component(raw: &str, max_len: usize, fallback: &str) -> String {
    let mut out = String::new();
    let mut prev_dot = false;
    for ch in raw.chars() {
        let lower = ch.to_ascii_lowercase();
        if lower.is_ascii_lowercase() || lower.is_ascii_digit() || matches!(lower, '_' | '-') {
            out.push(lower);
            prev_dot = false;
        } else if lower == '.' {
            if !out.is_empty() && !prev_dot {
                out.push('.');
                prev_dot = true;
            }
        } else if !out.is_empty() && !out.ends_with('-') {
            out.push('-');
            prev_dot = false;
        }
        if out.len() >= max_len {
            break;
        }
    }
    while out.starts_with(['.', '_', '-']) {
        out.remove(0);
    }
    if out.is_empty() {
        out.push_str(fallback);
    }
    if out.len() > max_len {
        out.truncate(max_len);
    }
    while out.ends_with("..") {
        out.pop();
    }
    out
}

fn unique_agent_id(tree: &AgentTree, base: &str) -> CoreResult<AgentId> {
    let clean = sanitize_scope_component(base, epsilon_proto::MAX_SCOPE_ID_LEN, "agent");
    let candidate = AgentId::new(&clean).map_err(CoreError::InvalidEntry)?;
    if tree.get(&candidate).is_none() {
        return Ok(candidate);
    }
    for suffix in 2u32..=10_000 {
        let suffix_str = format!("-{suffix}");
        let max_prefix = epsilon_proto::MAX_SCOPE_ID_LEN.saturating_sub(suffix_str.len());
        let mut prefix = clean.clone();
        if prefix.len() > max_prefix {
            prefix.truncate(max_prefix);
        }
        let next =
            AgentId::new(format!("{prefix}{suffix_str}")).map_err(CoreError::InvalidEntry)?;
        if tree.get(&next).is_none() {
            return Ok(next);
        }
    }
    Err(CoreError::InvalidState(format!(
        "exhausted unique AgentId suffixes for '{base}'"
    )))
}

fn unique_sibling_slug(
    tree: &AgentTree,
    parent_id: &Option<AgentId>,
    base: &str,
) -> CoreResult<String> {
    let clean = sanitize_scope_component(base, epsilon_proto::MAX_AGENT_SLUG_LEN, "agent");
    let sibling_slugs: BTreeSet<&str> = tree
        .children_by_parent
        .get(parent_id)
        .into_iter()
        .flatten()
        .filter_map(|id| tree.nodes.get(id).map(|n| n.slug.as_str()))
        .collect();
    if !sibling_slugs.contains(clean.as_str()) {
        validate_agent_slug(&clean).map_err(CoreError::InvalidEntry)?;
        return Ok(clean);
    }
    for suffix in 2u32..=10_000 {
        let suffix_str = format!("-{suffix}");
        let max_prefix = epsilon_proto::MAX_AGENT_SLUG_LEN.saturating_sub(suffix_str.len());
        let mut prefix = clean.clone();
        if prefix.len() > max_prefix {
            prefix.truncate(max_prefix);
        }
        let next = format!("{prefix}{suffix_str}");
        if !sibling_slugs.contains(next.as_str()) {
            validate_agent_slug(&next).map_err(CoreError::InvalidEntry)?;
            return Ok(next);
        }
    }
    Err(CoreError::InvalidState(format!(
        "exhausted unique sibling slug suffixes for '{base}'"
    )))
}

fn parse_mesh_cos_meta(raw: &str, path: &str) -> CoreResult<CosRecord> {
    let val: serde_json::Value = serde_json::from_str(raw).map_err(|err| {
        CoreError::InvalidEntry(format!("corrupt user-agent metadata '{path}': {err}"))
    })?;
    let has_cos_fields = val.as_object().is_some_and(|obj| {
        const COS_ONLY_KEYS: &[&str] = &[
            "cos_id",
            "project",
            "label",
            "boundary",
            "replication_scope",
            "enabled",
        ];
        COS_ONLY_KEYS.iter().any(|k| obj.contains_key(*k))
    });
    if has_cos_fields {
        serde_json::from_value::<CosRecord>(val)
            .map_err(|err| CoreError::InvalidEntry(format!("corrupt cos metadata '{path}': {err}")))
    } else {
        let legacy: UserAgentRecord = serde_json::from_value(val).map_err(|err| {
            CoreError::InvalidEntry(format!("corrupt user-agent metadata '{path}': {err}"))
        })?;
        Ok(CosRecord::from_mesh_user_agent(legacy))
    }
}

fn register_project_prefix(
    prefixes: &mut BTreeMap<ProjectSlug, BTreeSet<String>>,
    slug: &ProjectSlug,
    raw_path: &str,
) {
    let norm = normalize_posix_path(raw_path);
    if !norm.is_empty() {
        prefixes.entry(slug.clone()).or_default().insert(norm);
    }
}

fn match_project_for_solo_session(
    project_key: &str,
    workspace_path: &str,
    projects: &BTreeMap<ProjectSlug, ProjectRecord>,
    sealed_projects: &BTreeSet<ProjectSlug>,
    project_prefixes: &BTreeMap<ProjectSlug, BTreeSet<String>>,
) -> Option<ProjectSlug> {
    if let Ok(slug) = ProjectSlug::parse(project_key)
        && (projects.contains_key(&slug) || sealed_projects.contains(&slug))
    {
        return Some(slug);
    }
    let norm_ws = normalize_posix_path(workspace_path);
    if norm_ws.is_empty() {
        return None;
    }

    // Pick the longest matching normalized path prefix so nested Sealed repos (e.g.
    // `/work/finances` inside `/work`) never fail open as Standard. Break equal-length ties
    // fail-closed in favor of `Sealed`, then deterministically by `ProjectSlug`.
    let mut best: Option<(usize, bool, ProjectSlug)> = None;
    for (slug, paths) in project_prefixes {
        let is_sealed = sealed_projects.contains(slug);
        for prefix in paths {
            let matches = norm_ws == *prefix
                || (prefix == "/" && norm_ws.starts_with('/'))
                || norm_ws.starts_with(&format!("{prefix}/"));
            if !matches {
                continue;
            }
            let cand_len = prefix.len();
            let replace = match &best {
                None => true,
                Some((best_len, best_sealed, best_slug)) => {
                    cand_len > *best_len
                        || (cand_len == *best_len && is_sealed && !*best_sealed)
                        || (cand_len == *best_len && is_sealed == *best_sealed && slug < best_slug)
                }
            };
            if replace {
                best = Some((cand_len, is_sealed, slug.clone()));
            }
        }
    }
    best.map(|(_, _, slug)| slug)
}

/// Idempotent zero-loss boot importer converting legacy Root CoS, Project CoS, Swarm rosters,
/// and Solo JSONL sessions into `<home>/scopes/tree.json` (`PR-01`, `PR-08`, `PR-09`, ADR 0028).
///
/// Guarantees:
/// - **Read-only on legacy state:** never deletes or mutates legacy files or dirty worktrees
///   (`[D35]`, `PR-09`).
/// - **Fail-closed `Sealed` OR semantics:** a Project CoS is `Sealed` if EITHER `cos/meta.json`
///   OR `project.json` marks it `Sealed`, so interrupted dual-writes never fail open.
/// - **Strict idempotence:** never overwrites already-imported nodes in `tree.json`; running
///   twice yields byte-identical `tree.json` (`wrote_tree == false` on the second run).
/// - **Deterministic ordering:** imports in strict order Root CoS -> Project CoS -> Swarm
///   rosters (parents before children) -> Solo sessions.
/// - **Corrupt solo session handling:** corrupt `tree.json`, `user-agent/meta.json`,
///   `project.json`, `cos/meta.json`, and `roster.json` fail closed immediately; empty or
///   unparseable legacy solo `.jsonl` files are recorded in `LegacyImportReport::skipped_corrupt`
///   so valid sessions are never lost.
pub async fn import_legacy_state_into_agent_tree<F: WorkspaceFs + ?Sized>(
    fs: &F,
    home_dir: &str,
    now_ms: u64,
) -> CoreResult<LegacyImportReport> {
    let norm_home = normalize_posix_path(home_dir);
    let mut tree = AgentTree::load_or_new(fs, &norm_home).await?;
    let mut report = LegacyImportReport::default();
    let mut changed = false;
    let mut imported_sessions_this_run: BTreeSet<SessionId> = BTreeSet::new();

    // -------------------------------------------------------------------------
    // Step 1: `<home>/user-agent/meta.json` -> Root CoS node (`"user-agent"`).
    // -------------------------------------------------------------------------
    let root_meta_path = join_posix_path(&norm_home, "user-agent/meta.json");
    if fs.exists(&root_meta_path).await? {
        let raw = fs.read_to_string(&root_meta_path).await?;
        let cos = parse_mesh_cos_meta(&raw, &root_meta_path)?;
        let root_id = AgentId::from(ROOT_AGENT_ID);
        if tree.get(&root_id).is_some() || tree.get_by_session(&cos.session_id).is_some() {
            report.skipped_existing.push(root_id);
        } else {
            let pinned_node = match &cos.placement {
                UserAgentPlacement::Pinned { server_id } => Some(PeerId::from(server_id.as_str())),
            };
            let label = if cos.label.trim().is_empty() {
                "Chief of Staff".to_owned()
            } else {
                cos.label.clone()
            };
            let created_at_ms = if cos.created_at_ms == 0 {
                now_ms
            } else {
                cos.created_at_ms
            };
            let updated_at_ms = if cos.updated_at_ms == 0 {
                created_at_ms
            } else {
                cos.updated_at_ms
            };
            let node = AgentNode {
                id: root_id.clone(),
                slug: ROOT_AGENT_SLUG.to_owned(),
                parent_id: None,
                session_id: cos.session_id.clone(),
                label,
                project: None,
                privacy: PrivacyBoundary::OwnerPrivate,
                replication: cos.replication_scope,
                single_voice: false,
                policy: ScopePolicy {
                    default_model: Some(cos.model.clone()),
                    persistent: Some(true),
                    ..ScopePolicy::default()
                },
                model: cos.model,
                workspace_mode: WorkspaceMode::Isolated,
                workspace_path: cos.home_dir,
                branch: None,
                direnv_mode: None,
                shared_cached_content: None,
                has_memory: true,
                boot_skills: vec![chief_of_staff_boot_snapshot()],
                board: Some(BoardBinding {
                    board_scope_id: root_id,
                    handle: ROOT_BOARD_HANDLE.to_owned(),
                    last_board_seq: 0,
                }),
                disposition: AgentDisposition::Idle {
                    implicit: false,
                    summary: None,
                },
                dispatch_epoch: 0,
                fault_counters: MemberFaultCounters::default(),
                ephemeral: false,
                enabled: cos.enabled,
                archived: false,
                archived_at_ms: None,
                provenance: None,
                pinned_node,
                lease_epoch: cos.epoch,
                remote_dispatched: false,
                created_at_ms,
                updated_at_ms,
            };
            let sid = node.session_id.clone();
            tree.insert_node(node)?;
            imported_sessions_this_run.insert(sid);
            report.imported_root_cos = true;
            changed = true;
        }
    }

    // -------------------------------------------------------------------------
    // Step 2: `<home>/projects/<slug>/project.json` + `cos/meta.json` -> Project CoS.
    // -------------------------------------------------------------------------
    let mut projects_by_slug: BTreeMap<ProjectSlug, ProjectRecord> = BTreeMap::new();
    let mut sealed_projects: BTreeSet<ProjectSlug> = BTreeSet::new();
    let mut project_prefixes: BTreeMap<ProjectSlug, BTreeSet<String>> = BTreeMap::new();
    let projects_root = join_posix_path(&norm_home, "projects");
    if fs.exists(&projects_root).await? {
        let mut entries = fs.list_dir(&projects_root).await?;
        entries.sort();
        for entry in entries {
            let Ok(slug) = ProjectSlug::parse(&entry) else {
                continue;
            };
            let proj_dir = join_posix_path(&projects_root, &entry);
            let proj_json_path = join_posix_path(&proj_dir, "project.json");
            let cos_meta_path = join_posix_path(&proj_dir, "cos/meta.json");

            let project_opt = if fs.exists(&proj_json_path).await? {
                let raw = fs.read_to_string(&proj_json_path).await?;
                let rec: ProjectRecord = serde_json::from_str(&raw).map_err(|err| {
                    CoreError::InvalidEntry(format!(
                        "corrupt project metadata '{proj_json_path}': {err}"
                    ))
                })?;
                if rec.is_sealed() {
                    sealed_projects.insert(slug.clone());
                }
                register_project_prefix(&mut project_prefixes, &slug, &rec.repo_path);
                register_project_prefix(&mut project_prefixes, &slug, &proj_dir);
                projects_by_slug.insert(slug.clone(), rec.clone());
                Some(rec)
            } else {
                None
            };

            if !fs.exists(&cos_meta_path).await? {
                continue;
            }
            let raw_cos = fs.read_to_string(&cos_meta_path).await?;
            let cos_meta: CosRecord = serde_json::from_str(&raw_cos).map_err(|err| {
                CoreError::InvalidEntry(format!("corrupt cos metadata '{cos_meta_path}': {err}"))
            })?;
            register_project_prefix(&mut project_prefixes, &slug, &proj_dir);
            register_project_prefix(&mut project_prefixes, &slug, &cos_meta.home_dir);

            // CRITICAL SECURITY INVARIANT: logical OR so interrupted dual-writes NEVER fail open!
            let is_sealed = cos_meta.boundary == CosBoundaryPolicy::Sealed
                || project_opt.as_ref().is_some_and(|p| {
                    p.is_sealed()
                        || p.cos
                            .as_ref()
                            .is_some_and(|c| c.boundary == CosBoundaryPolicy::Sealed)
                });
            if is_sealed {
                sealed_projects.insert(slug.clone());
            }

            let cos_id = project_cos_scope_id(&slug)?;
            if tree.get(&cos_id).is_some() || tree.get_by_session(&cos_meta.session_id).is_some() {
                report.skipped_existing.push(cos_id);
                continue;
            }

            let root_exists = tree.get(&AgentId::from(ROOT_AGENT_ID)).is_some();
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
                let owner_only = cos_meta.replication_scope == ReplicationScope::OwnerDevicesOnly
                    || project_opt
                        .as_ref()
                        .and_then(|p| p.cos.as_ref())
                        .is_some_and(|c| c.replication_scope == ReplicationScope::OwnerDevicesOnly)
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

            let pinned_node = match &cos_meta.placement {
                UserAgentPlacement::Pinned { server_id } => Some(PeerId::from(server_id.as_str())),
            };
            let label = if cos_meta.label.trim().is_empty() {
                format!("{} CoS", slug.as_str())
            } else {
                cos_meta.label.clone()
            };
            let policy = ScopePolicy {
                default_model: Some(cos_meta.model.clone()),
                token_budget: project_opt.as_ref().and_then(|p| p.token_budget.clone()),
                reflection_policy: project_opt.as_ref().map(|p| p.reflection_policy),
                mcp_config_path: project_opt.as_ref().and_then(|p| p.mcp_config_path.clone()),
                persistent: Some(true),
                ..ScopePolicy::default()
            };
            let created_at_ms = if cos_meta.created_at_ms == 0 {
                now_ms
            } else {
                cos_meta.created_at_ms
            };
            let updated_at_ms = if cos_meta.updated_at_ms == 0 {
                created_at_ms
            } else {
                cos_meta.updated_at_ms
            };
            let node = AgentNode {
                id: cos_id.clone(),
                slug: slug.as_str().to_owned(),
                parent_id,
                session_id: cos_meta.session_id.clone(),
                label,
                project: Some(slug.clone()),
                privacy,
                replication,
                single_voice: true,
                policy,
                model: cos_meta.model,
                workspace_mode: WorkspaceMode::Isolated,
                workspace_path: cos_meta.home_dir,
                branch: None,
                direnv_mode: project_opt.as_ref().and_then(|p| p.direnv_mode),
                shared_cached_content: None,
                has_memory: true,
                boot_skills: vec![project_cos_boot_snapshot()],
                board: None,
                disposition: AgentDisposition::Idle {
                    implicit: false,
                    summary: None,
                },
                dispatch_epoch: 0,
                fault_counters: MemberFaultCounters::default(),
                ephemeral: false,
                enabled: cos_meta.enabled,
                archived: false,
                archived_at_ms: None,
                provenance: None,
                pinned_node,
                lease_epoch: cos_meta.epoch,
                remote_dispatched: false,
                created_at_ms,
                updated_at_ms,
            };
            let sid = node.session_id.clone();
            tree.insert_node(node)?;
            imported_sessions_this_run.insert(sid);
            report.imported_project_cos.push(cos_id);
            changed = true;
        }
    }

    // Also inspect any already-loaded project nodes from an earlier boot (preserving Sealed
    // classification and workspace path prefixes even if `project.json` is absent).
    for node in tree.nodes.values() {
        if let Some(ref proj) = node.project {
            if node.privacy == PrivacyBoundary::Sealed {
                sealed_projects.insert(proj.clone());
            }
            register_project_prefix(&mut project_prefixes, proj, &node.workspace_path);
            register_project_prefix(
                &mut project_prefixes,
                proj,
                &join_posix_path(&projects_root, proj.as_str()),
            );
        }
    }

    // -------------------------------------------------------------------------
    // Step 3: `<home>/swarms/<swarm_id>/roster.json` -> Coordinator + workers.
    // -------------------------------------------------------------------------
    let swarms_root = join_posix_path(&norm_home, "swarms");
    if fs.exists(&swarms_root).await? {
        let mut swarm_entries = fs.list_dir(&swarms_root).await?;
        swarm_entries.sort();
        for swarm_entry in swarm_entries {
            let roster_path =
                join_posix_path(&join_posix_path(&swarms_root, &swarm_entry), "roster.json");
            if !fs.exists(&roster_path).await? {
                continue;
            }
            let raw = fs.read_to_string(&roster_path).await?;
            let roster: SwarmRoster = serde_json::from_str(&raw).map_err(|err| {
                CoreError::InvalidEntry(format!("corrupt swarm roster '{roster_path}': {err}"))
            })?;

            let board_scope_id = ScopeId::new(sanitize_scope_component(
                roster.swarm_id.as_str(),
                epsilon_proto::MAX_SCOPE_ID_LEN,
                "swarm",
            ))
            .map_err(CoreError::InvalidEntry)?;

            let is_sealed_swarm = roster
                .project
                .as_ref()
                .is_some_and(|p| sealed_projects.contains(p));

            let coord_parent_id: Option<AgentId> = roster.project.as_ref().and_then(|slug| {
                project_cos_scope_id(slug)
                    .ok()
                    .filter(|cid| tree.get(cid).is_some())
            });

            // Deterministic topological sort of members so parents always resolve/insert before
            // children. Member AgentIds are resolved dynamically (`get_by_session` first, else
            // collision-free `unique_agent_id`) so 128-byte prefix collisions or existing-session
            // parent IDs never cause silent data loss or parent-not-found errors (`PR-09`).
            let mut remaining: BTreeSet<String> = roster.members.keys().cloned().collect();
            let mut processed: BTreeSet<String> = BTreeSet::new();
            let mut resolved_member_ids: BTreeMap<String, AgentId> = BTreeMap::new();

            while !remaining.is_empty() {
                let mut ready: Vec<(u32, String)> = remaining
                    .iter()
                    .filter_map(|name| {
                        let m = &roster.members[name];
                        let parent_member_name = resolve_legacy_member_parent_name(m, &roster);
                        let parent_ready = match parent_member_name {
                            None => true,
                            Some(pname) => processed.contains(pname),
                        };
                        if parent_ready {
                            Some((m.depth, name.clone()))
                        } else {
                            None
                        }
                    })
                    .collect();

                if ready.is_empty() {
                    return Err(CoreError::InvalidState(format!(
                        "corrupt swarm roster '{roster_path}': parent cycle among members [{}]",
                        remaining.iter().cloned().collect::<Vec<_>>().join(", ")
                    )));
                }
                ready.sort();

                for (_, member_name) in ready {
                    remaining.remove(&member_name);
                    let member = &roster.members[&member_name];

                    if let Some(existing) = tree.get_by_session(&member.session_id) {
                        let existing_id = existing.id.clone();
                        resolved_member_ids.insert(member_name.clone(), existing_id.clone());
                        if !imported_sessions_this_run.contains(&member.session_id) {
                            report.skipped_existing.push(existing_id);
                        }
                        processed.insert(member_name);
                        continue;
                    }

                    let raw_id = if member_name == COORDINATOR_NAME {
                        board_scope_id.as_str().to_owned()
                    } else {
                        format!("{}.{}", board_scope_id.as_str(), member_name)
                    };
                    let agent_id = unique_agent_id(&tree, &raw_id)?;

                    let parent_id = match resolve_legacy_member_parent_name(member, &roster) {
                        Some(pname) => Some(resolved_member_ids[pname].clone()),
                        None => coord_parent_id.clone(),
                    };

                    let (privacy, replication) = if is_sealed_swarm {
                        (PrivacyBoundary::Sealed, ReplicationScope::OwnerDevicesOnly)
                    } else if let Some(ref pid) = parent_id
                        && let Some(parent_node) = tree.get(pid)
                    {
                        (parent_node.privacy, parent_node.replication)
                    } else {
                        (PrivacyBoundary::Standard, ReplicationScope::MeshWide)
                    };

                    let raw_slug = if member_name == COORDINATOR_NAME {
                        roster.swarm_id.as_str()
                    } else {
                        member_name.as_str()
                    };
                    let slug = unique_sibling_slug(&tree, &parent_id, raw_slug)?;
                    let label =
                        if member_name == COORDINATOR_NAME && !roster.title.trim().is_empty() {
                            roster.title.clone()
                        } else {
                            member_name.clone()
                        };
                    let created_at_ms = if roster.created_at_ms == 0 {
                        now_ms
                    } else {
                        roster.created_at_ms
                    };
                    let updated_at_ms = roster.archived_at_ms.unwrap_or(created_at_ms);

                    let node = AgentNode {
                        id: agent_id.clone(),
                        slug,
                        parent_id,
                        session_id: member.session_id.clone(),
                        label,
                        project: roster.project.clone(),
                        privacy,
                        replication,
                        single_voice: false,
                        policy: ScopePolicy::default(),
                        model: member.model.clone(),
                        workspace_mode: member.workspace_mode,
                        workspace_path: member.workspace_path.clone(),
                        branch: member.branch.clone(),
                        direnv_mode: roster
                            .project
                            .as_ref()
                            .and_then(|s| projects_by_slug.get(s))
                            .and_then(|p| p.direnv_mode),
                        shared_cached_content: None,
                        has_memory: false,
                        boot_skills: Vec::new(),
                        board: Some(BoardBinding {
                            board_scope_id: board_scope_id.clone(),
                            handle: member.name.clone(),
                            last_board_seq: member.last_board_seq,
                        }),
                        disposition: member
                            .disposition
                            .clone()
                            .unwrap_or_else(|| disposition_from_member_state(member.state)),
                        dispatch_epoch: member.dispatch_epoch,
                        fault_counters: member.fault_counters,
                        ephemeral: member.ephemeral,
                        enabled: true,
                        archived: roster.archived,
                        archived_at_ms: roster.archived_at_ms,
                        provenance: None,
                        pinned_node: member.host_peer.clone(),
                        lease_epoch: 0,
                        remote_dispatched: member.host_peer.is_some(),
                        created_at_ms,
                        updated_at_ms,
                    };
                    let sid = node.session_id.clone();
                    tree.insert_node(node)?;
                    resolved_member_ids.insert(member_name.clone(), agent_id.clone());
                    imported_sessions_this_run.insert(sid);
                    report.imported_swarm_members.push(agent_id);
                    changed = true;
                    processed.insert(member_name);
                }
            }
        }
    }

    // -------------------------------------------------------------------------
    // Step 4: `<home>/sessions/<project_key>/<session_id>.jsonl` -> Solo sessions.
    // -------------------------------------------------------------------------
    let sessions_root = join_posix_path(&norm_home, "sessions");
    if fs.exists(&sessions_root).await? {
        let mut candidates: Vec<String> = Vec::new();
        let mut top_entries = fs.list_dir(&sessions_root).await?;
        top_entries.sort();
        for entry in top_entries {
            let entry_path = join_posix_path(&sessions_root, &entry);
            if entry.ends_with(".jsonl") {
                candidates.push(entry_path);
            } else if let Ok(mut files) = fs.list_dir(&entry_path).await {
                files.sort();
                for file in files {
                    if file.ends_with(".jsonl") {
                        candidates.push(join_posix_path(&entry_path, &file));
                    }
                }
            }
        }
        candidates.sort();

        for path in candidates {
            let raw = match fs.read_to_string(&path).await {
                Ok(content) => content,
                Err(_) => {
                    report.skipped_corrupt.push(path);
                    continue;
                }
            };
            let Some(first_line) = raw.lines().map(str::trim).find(|l| !l.is_empty()) else {
                report.skipped_corrupt.push(path);
                continue;
            };
            let meta = match serde_json::from_str::<SessionEntry>(first_line) {
                Ok(SessionEntry {
                    kind: EntryKind::SessionMeta(meta),
                    ..
                }) => meta,
                _ => {
                    report.skipped_corrupt.push(path);
                    continue;
                }
            };

            if let Some(existing) = tree.get_by_session(&meta.session_id) {
                if !imported_sessions_this_run.contains(&meta.session_id) {
                    report.skipped_existing.push(existing.id.clone());
                }
                continue;
            }

            let project = match_project_for_solo_session(
                &meta.project_key,
                &meta.workspace_path,
                &projects_by_slug,
                &sealed_projects,
                &project_prefixes,
            );
            let is_sealed_solo = project
                .as_ref()
                .is_some_and(|p| sealed_projects.contains(p));
            let (privacy, replication) = if is_sealed_solo {
                (PrivacyBoundary::Sealed, ReplicationScope::OwnerDevicesOnly)
            } else {
                (PrivacyBoundary::Standard, ReplicationScope::MeshWide)
            };

            let id = unique_agent_id(&tree, meta.session_id.as_str())?;
            let slug = unique_sibling_slug(&tree, &None, meta.session_id.as_str())?;
            let label = meta
                .title
                .as_deref()
                .map(str::trim)
                .filter(|t| !t.is_empty())
                .unwrap_or_else(|| meta.session_id.as_str())
                .to_owned();
            let created_at_ms = if meta.created_at_ms == 0 {
                now_ms
            } else {
                meta.created_at_ms
            };

            let node = AgentNode {
                id: id.clone(),
                slug,
                parent_id: None,
                session_id: meta.session_id.clone(),
                label,
                project,
                privacy,
                replication,
                single_voice: false,
                policy: ScopePolicy::default(),
                model: meta.model,
                workspace_mode: WorkspaceMode::Inherit,
                workspace_path: meta.workspace_path,
                branch: None,
                direnv_mode: meta.direnv_mode,
                shared_cached_content: None,
                has_memory: false,
                boot_skills: Vec::new(),
                board: None,
                disposition: AgentDisposition::Idle {
                    implicit: false,
                    summary: None,
                },
                dispatch_epoch: 0,
                fault_counters: MemberFaultCounters::default(),
                ephemeral: false,
                enabled: true,
                archived: false,
                archived_at_ms: None,
                provenance: None,
                pinned_node: None,
                lease_epoch: 0,
                remote_dispatched: false,
                created_at_ms,
                updated_at_ms: created_at_ms,
            };
            let sid = node.session_id.clone();
            tree.insert_node(node)?;
            imported_sessions_this_run.insert(sid);
            report.imported_solo_sessions.push(id);
            changed = true;
        }
    }

    report.total_nodes = tree.len();
    if changed {
        tree.save(fs, &norm_home).await?;
        report.wrote_tree = true;
    }
    Ok(report)
}

fn resolve_legacy_member_parent_name<'a>(
    member: &'a epsilon_proto::SwarmMember,
    roster: &'a SwarmRoster,
) -> Option<&'a str> {
    if member.name == COORDINATOR_NAME {
        return None;
    }
    if let Some(ref p) = member.parent
        && p != &member.name
        && roster.members.contains_key(p)
    {
        return Some(p.as_str());
    }
    if let Some(ref sb) = member.spawned_by
        && sb != &member.name
        && roster.members.contains_key(sb)
    {
        return Some(sb.as_str());
    }
    if roster.members.contains_key(COORDINATOR_NAME) {
        return Some(COORDINATOR_NAME);
    }
    None
}

#[cfg(test)]
mod tests {
    use std::sync::Mutex;

    use async_trait::async_trait;
    use epsilon_proto::{
        EntryId, ModelConfig, ProjectCosConfig, ProjectKind, ReflectionPolicy, SessionMeta,
        SwarmId, SwarmMember, TokenBudget,
    };

    use super::*;

    struct MemFs {
        files: Mutex<BTreeMap<String, Vec<u8>>>,
    }

    impl MemFs {
        fn new() -> Self {
            Self {
                files: Mutex::new(BTreeMap::new()),
            }
        }

        fn insert_str(&self, path: &str, content: &str) {
            self.files
                .lock()
                .expect("lock")
                .insert(normalize_posix_path(path), content.as_bytes().to_vec());
        }

        fn snapshot_files(&self) -> BTreeMap<String, Vec<u8>> {
            self.files.lock().expect("lock").clone()
        }
    }

    #[async_trait]
    impl WorkspaceFs for MemFs {
        async fn read_bytes(&self, path: &str) -> CoreResult<Vec<u8>> {
            let norm = normalize_posix_path(path);
            self.files
                .lock()
                .expect("lock")
                .get(&norm)
                .cloned()
                .ok_or(CoreError::NotFound(norm))
        }

        async fn read_to_string(&self, path: &str) -> CoreResult<String> {
            let bytes = self.read_bytes(path).await?;
            String::from_utf8(bytes)
                .map_err(|err| CoreError::InvalidState(format!("invalid utf-8: {err}")))
        }

        async fn write_bytes(&self, path: &str, data: &[u8]) -> CoreResult<()> {
            self.files
                .lock()
                .expect("lock")
                .insert(normalize_posix_path(path), data.to_vec());
            Ok(())
        }

        async fn append_line(&self, path: &str, line: &str) -> CoreResult<()> {
            let mut guard = self.files.lock().expect("lock");
            let buf = guard.entry(normalize_posix_path(path)).or_default();
            buf.extend_from_slice(line.as_bytes());
            buf.push(b'\n');
            Ok(())
        }

        async fn exists(&self, path: &str) -> CoreResult<bool> {
            let norm = normalize_posix_path(path);
            let guard = self.files.lock().expect("lock");
            if guard.contains_key(&norm) {
                return Ok(true);
            }
            let prefix = format!("{norm}/");
            Ok(guard.keys().any(|k| k.starts_with(&prefix)))
        }

        async fn list_dir(&self, path: &str) -> CoreResult<Vec<String>> {
            let norm = normalize_posix_path(path);
            let prefix = format!("{norm}/");
            let guard = self.files.lock().expect("lock");
            let mut entries = BTreeSet::new();
            for key in guard.keys() {
                if let Some(rest) = key.strip_prefix(&prefix)
                    && let Some(first) = rest.split('/').next()
                    && !first.is_empty()
                {
                    entries.insert(first.to_owned());
                }
            }
            Ok(entries.into_iter().collect())
        }

        async fn create_dir_all(&self, _path: &str) -> CoreResult<()> {
            Ok(())
        }

        async fn remove_file(&self, path: &str) -> CoreResult<()> {
            self.files
                .lock()
                .expect("lock")
                .remove(&normalize_posix_path(path));
            Ok(())
        }
    }

    fn make_node(id: &str, slug: &str, parent_id: Option<&str>, session_id: &str) -> AgentNode {
        AgentNode {
            id: AgentId::from(id),
            slug: slug.to_owned(),
            parent_id: parent_id.map(AgentId::from),
            session_id: SessionId::from(session_id),
            label: slug.to_owned(),
            project: None,
            privacy: PrivacyBoundary::Standard,
            replication: ReplicationScope::MeshWide,
            single_voice: false,
            policy: ScopePolicy::default(),
            model: ModelConfig::new("gemini-4-neon"),
            workspace_mode: WorkspaceMode::Inherit,
            workspace_path: "/repo".to_owned(),
            branch: None,
            direnv_mode: None,
            shared_cached_content: None,
            has_memory: false,
            boot_skills: Vec::new(),
            board: None,
            disposition: AgentDisposition::Idle {
                implicit: false,
                summary: None,
            },
            dispatch_epoch: 0,
            fault_counters: MemberFaultCounters::default(),
            ephemeral: false,
            enabled: true,
            archived: false,
            archived_at_ms: None,
            provenance: None,
            pinned_node: None,
            lease_epoch: 0,
            remote_dispatched: false,
            created_at_ms: 100,
            updated_at_ms: 100,
        }
    }

    #[test]
    fn insert_node_enforces_uniqueness_depth_and_monotonic_narrowing() {
        let mut tree = AgentTree::new();

        let mut root = make_node(ROOT_AGENT_ID, ROOT_AGENT_SLUG, None, "sess-root");
        root.privacy = PrivacyBoundary::OwnerPrivate;
        root.policy.allow_repo_skills = Some(false);
        root.policy.max_wake_depth = Some(4);
        tree.insert_node(root).expect("insert root");

        // Duplicate id rejected.
        let dup_id = make_node(ROOT_AGENT_ID, "other", None, "sess-other");
        assert!(tree.insert_node(dup_id).is_err());

        // Duplicate session_id rejected.
        let dup_sess = make_node("solo-1", "solo-1", None, "sess-root");
        assert!(tree.insert_node(dup_sess).is_err());

        // Sealed without OwnerDevicesOnly rejected.
        let mut bad_sealed = make_node("sec-1", "sec-1", None, "sess-sec-1");
        bad_sealed.privacy = PrivacyBoundary::Sealed;
        bad_sealed.replication = ReplicationScope::MeshWide;
        assert!(tree.insert_node(bad_sealed).is_err());

        // Child widening privacy (Standard under OwnerPrivate) rejected.
        let bad_priv = make_node("cos.alpha", "alpha", Some(ROOT_AGENT_ID), "sess-alpha");
        assert!(tree.insert_node(bad_priv).is_err());

        // Valid Project CoS under Root CoS narrows policy automatically.
        let mut cos_alpha = make_node("cos.alpha", "alpha", Some(ROOT_AGENT_ID), "sess-alpha");
        cos_alpha.project = Some(ProjectSlug::from("alpha"));
        cos_alpha.privacy = PrivacyBoundary::OwnerPrivate;
        cos_alpha.replication = ReplicationScope::OwnerDevicesOnly;
        cos_alpha.policy.allow_repo_skills = Some(true); // attempts to widen parent Some(false)
        cos_alpha.policy.max_wake_depth = Some(10); // attempts to widen parent 4
        tree.insert_node(cos_alpha).expect("insert cos.alpha");

        let stored_alpha = tree.get(&AgentId::from("cos.alpha")).unwrap();
        assert_eq!(stored_alpha.policy.allow_repo_skills, Some(false));
        assert_eq!(stored_alpha.policy.max_wake_depth, Some(4));

        // Duplicate sibling slug rejected.
        let mut dup_slug = make_node("cos.alpha2", "alpha", Some(ROOT_AGENT_ID), "sess-alpha2");
        dup_slug.privacy = PrivacyBoundary::OwnerPrivate;
        assert!(tree.insert_node(dup_slug).is_err());

        // Child violating parent project [D58] rejected.
        let mut wrong_proj = make_node("w1", "w1", Some("cos.alpha"), "sess-w1");
        wrong_proj.project = Some(ProjectSlug::from("beta"));
        wrong_proj.privacy = PrivacyBoundary::OwnerPrivate;
        wrong_proj.replication = ReplicationScope::OwnerDevicesOnly;
        assert!(tree.insert_node(wrong_proj).is_err());

        // Child widening replication (MeshWide under OwnerDevicesOnly) rejected.
        let mut wide_repl = make_node("w2", "w2", Some("cos.alpha"), "sess-w2");
        wide_repl.project = Some(ProjectSlug::from("alpha"));
        wide_repl.privacy = PrivacyBoundary::OwnerPrivate;
        wide_repl.replication = ReplicationScope::MeshWide;
        assert!(tree.insert_node(wide_repl).is_err());

        // Depth cap check: chain up to MAX_AGENT_TREE_DEPTH succeeds, depth+1 fails closed.
        let mut depth_tree = AgentTree::new();
        depth_tree
            .insert_node(make_node("n0", "n0", None, "s0"))
            .unwrap();
        for d in 1..=MAX_AGENT_TREE_DEPTH {
            let id = format!("n{d}");
            let parent = format!("n{}", d - 1);
            let sess = format!("s{d}");
            depth_tree
                .insert_node(make_node(&id, &id, Some(&parent), &sess))
                .expect("within MAX_AGENT_TREE_DEPTH");
        }
        let too_deep_parent = format!("n{MAX_AGENT_TREE_DEPTH}");
        assert!(
            depth_tree
                .insert_node(make_node(
                    "n-overflow",
                    "n-overflow",
                    Some(&too_deep_parent),
                    "s-overflow"
                ))
                .is_err()
        );
    }

    #[test]
    fn save_load_roundtrip_and_fail_closed_on_corrupt_tree_json() {
        futures::executor::block_on(async {
            let fs = MemFs::new();
            let home = "/home/u/.epsilon";

            // Absent file returns empty tree on load_or_new.
            let empty = AgentTree::load_or_new(&fs, home).await.unwrap();
            assert!(empty.is_empty());

            let mut tree = AgentTree::new();
            tree.insert_node(make_node(ROOT_AGENT_ID, ROOT_AGENT_SLUG, None, "sess-root"))
                .unwrap();
            tree.insert_node(make_node("cos.eps", "eps", Some(ROOT_AGENT_ID), "sess-eps"))
                .unwrap();
            tree.save(&fs, home).await.unwrap();

            let reloaded = AgentTree::load(&fs, home).await.unwrap();
            assert_eq!(reloaded, tree);
            assert_eq!(reloaded.canonical_path(&AgentId::from(ROOT_AGENT_ID)), "/");
            assert_eq!(reloaded.canonical_path(&AgentId::from("cos.eps")), "/eps");

            // Corrupt JSON fails closed.
            fs.insert_str(&AgentTree::tree_path(home), "{not json");
            assert!(AgentTree::load(&fs, home).await.is_err());

            // Cycle in persisted snapshot fails closed.
            let mut cyc = AgentTreeSnapshot::default();
            cyc.nodes
                .insert(AgentId::from("a"), make_node("a", "a", Some("b"), "sa"));
            cyc.nodes
                .insert(AgentId::from("b"), make_node("b", "b", Some("a"), "sb"));
            fs.insert_str(
                &AgentTree::tree_path(home),
                &serde_json::to_string(&cyc).unwrap(),
            );
            assert!(AgentTree::load(&fs, home).await.is_err());

            // Missing parent fails closed.
            let mut orphan = AgentTreeSnapshot::default();
            orphan.nodes.insert(
                AgentId::from("a"),
                make_node("a", "a", Some("missing"), "sa"),
            );
            fs.insert_str(
                &AgentTree::tree_path(home),
                &serde_json::to_string(&orphan).unwrap(),
            );
            assert!(AgentTree::load(&fs, home).await.is_err());

            // Duplicate sibling slug fails closed.
            let mut dup = AgentTreeSnapshot::default();
            dup.nodes
                .insert(AgentId::from("a"), make_node("a", "same", None, "sa"));
            dup.nodes
                .insert(AgentId::from("b"), make_node("b", "same", None, "sb"));
            fs.insert_str(
                &AgentTree::tree_path(home),
                &serde_json::to_string(&dup).unwrap(),
            );
            assert!(AgentTree::load(&fs, home).await.is_err());

            // Tampered child policy widening parent policy fails closed on load.
            let mut tampered = AgentTreeSnapshot::default();
            let mut parent_p = make_node("p", "p", None, "sp");
            parent_p.policy.allow_repo_skills = Some(false);
            parent_p.policy.max_wake_depth = Some(2);
            let mut child_p = make_node("c", "c", Some("p"), "sc");
            child_p.policy.allow_repo_skills = Some(true);
            child_p.policy.max_wake_depth = Some(10);
            tampered.nodes.insert(AgentId::from("p"), parent_p);
            tampered.nodes.insert(AgentId::from("c"), child_p);
            fs.insert_str(
                &AgentTree::tree_path(home),
                &serde_json::to_string(&tampered).unwrap(),
            );
            assert!(AgentTree::load(&fs, home).await.is_err());
        });
    }

    #[test]
    fn attach_board_on_child_spawn_is_lazy_validated_and_atomic() {
        let mut tree = AgentTree::new();
        tree.insert_node(make_node("lead", "lead.1", None, "s-lead"))
            .unwrap();
        tree.insert_node(make_node("w1", "w1", Some("lead"), "s-w1"))
            .unwrap();
        tree.insert_node(make_node("w2", "w2", Some("lead"), "s-w2"))
            .unwrap();

        // Reserved system actor handle fails atomically without mutating parent!
        for bad in [
            "user",
            "system",
            "all",
            "coordinator",
            "chief-of-staff",
            "Upper",
        ] {
            assert!(
                tree.attach_board_on_child_spawn(
                    &AgentId::from("lead"),
                    &AgentId::from("w1"),
                    bad,
                    false
                )
                .is_err(),
                "expected handle '{bad}' to be rejected"
            );
            assert!(tree.get(&AgentId::from("lead")).unwrap().board.is_none());
            assert!(tree.get(&AgentId::from("w1")).unwrap().board.is_none());
        }

        // Parent slug `"lead.1"` contains `.` (invalid member slug) -> falls back to `"coordinator"`.
        let board_id = tree
            .attach_board_on_child_spawn(
                &AgentId::from("lead"),
                &AgentId::from("w1"),
                "maker-1",
                false,
            )
            .unwrap();
        assert_eq!(board_id.as_str(), "lead");
        let parent_board = tree
            .get(&AgentId::from("lead"))
            .unwrap()
            .board
            .as_ref()
            .unwrap();
        assert_eq!(parent_board.board_scope_id.as_str(), "lead");
        assert_eq!(parent_board.handle, "coordinator");

        // Duplicate handle on same board rejected.
        assert!(
            tree.attach_board_on_child_spawn(
                &AgentId::from("lead"),
                &AgentId::from("w2"),
                "maker-1",
                false
            )
            .is_err()
        );

        // `new_board = true` creates child's own board scope and permits same handle on new board.
        let child_board = tree
            .attach_board_on_child_spawn(
                &AgentId::from("lead"),
                &AgentId::from("w2"),
                "maker-1",
                true,
            )
            .unwrap();
        assert_eq!(child_board.as_str(), "w2");
    }

    #[test]
    fn resolve_path_queries_and_sealed_anti_oracle_guarantee() {
        let mut tree = AgentTree::new();

        let mut root = make_node(ROOT_AGENT_ID, ROOT_AGENT_SLUG, None, "sess-root");
        root.privacy = PrivacyBoundary::OwnerPrivate;
        tree.insert_node(root).unwrap();

        let mut eps = make_node("cos.epsilon", "epsilon", Some(ROOT_AGENT_ID), "sess-eps");
        eps.project = Some(ProjectSlug::from("epsilon"));
        eps.privacy = PrivacyBoundary::OwnerPrivate;
        eps.single_voice = true;
        tree.insert_node(eps).unwrap();

        let mut coord = make_node("sw-1", "sw-1", Some("cos.epsilon"), "sess-sw1");
        coord.project = Some(ProjectSlug::from("epsilon"));
        coord.privacy = PrivacyBoundary::OwnerPrivate;
        coord.board = Some(BoardBinding {
            board_scope_id: ScopeId::from("sw-1"),
            handle: "coordinator".to_owned(),
            last_board_seq: 0,
        });
        tree.insert_node(coord).unwrap();

        let mut w1 = make_node("sw-1.w1", "maker", Some("sw-1"), "sess-w1");
        w1.project = Some(ProjectSlug::from("epsilon"));
        w1.privacy = PrivacyBoundary::OwnerPrivate;
        w1.board = Some(BoardBinding {
            board_scope_id: ScopeId::from("sw-1"),
            handle: "maker".to_owned(),
            last_board_seq: 0,
        });
        tree.insert_node(w1).unwrap();

        let mut w2 = make_node("sw-1.w2", "reviewer", Some("sw-1"), "sess-w2");
        w2.project = Some(ProjectSlug::from("epsilon"));
        w2.privacy = PrivacyBoundary::OwnerPrivate;
        w2.board = Some(BoardBinding {
            board_scope_id: ScopeId::from("sw-1"),
            handle: "reviewer".to_owned(),
            last_board_seq: 0,
        });
        tree.insert_node(w2).unwrap();

        // Sealed detached Project CoS.
        let mut fin = make_node("cos.finances", "finances", None, "sess-fin");
        fin.project = Some(ProjectSlug::from("finances"));
        fin.privacy = PrivacyBoundary::Sealed;
        fin.replication = ReplicationScope::OwnerDevicesOnly;
        fin.single_voice = true;
        tree.insert_node(fin).unwrap();

        // Tree queries.
        assert!(tree.is_ancestor(&AgentId::from(ROOT_AGENT_ID), &AgentId::from("sw-1.w1")));
        assert!(!tree.is_ancestor(&AgentId::from("sw-1.w1"), &AgentId::from("sw-1.w1")));
        assert_eq!(
            tree.ancestors(&AgentId::from("sw-1.w1"))
                .iter()
                .map(|n| n.id.as_str())
                .collect::<Vec<_>>(),
            vec!["user-agent", "cos.epsilon", "sw-1"]
        );
        assert_eq!(
            tree.subtree_ids(&AgentId::from("sw-1"))
                .iter()
                .map(AgentId::as_str)
                .collect::<Vec<_>>(),
            vec!["sw-1", "sw-1.w1", "sw-1.w2"]
        );
        assert_eq!(
            tree.canonical_path(&AgentId::from("sw-1.w1")),
            "/epsilon/sw-1/maker"
        );
        assert_eq!(
            tree.canonical_path(&AgentId::from("cos.finances")),
            "/finances"
        );

        let all_visible = |_: &AgentNode| true;
        assert_eq!(
            tree.resolve_path("/", None, all_visible).unwrap().as_str(),
            "user-agent"
        );
        assert_eq!(
            tree.resolve_path("root", None, all_visible)
                .unwrap()
                .as_str(),
            "user-agent"
        );
        assert_eq!(
            tree.resolve_path("cos", None, all_visible)
                .unwrap()
                .as_str(),
            "user-agent"
        );
        assert_eq!(
            tree.resolve_path("/epsilon/sw-1/maker", None, all_visible)
                .unwrap()
                .as_str(),
            "sw-1.w1"
        );
        assert_eq!(
            tree.resolve_path("/finances", None, all_visible)
                .unwrap()
                .as_str(),
            "cos.finances"
        );
        assert_eq!(
            tree.resolve_path("id:sw-1.w2", None, all_visible)
                .unwrap()
                .as_str(),
            "sw-1.w2"
        );
        assert_eq!(
            tree.resolve_path("sess-w1", None, all_visible)
                .unwrap()
                .as_str(),
            "sw-1.w1"
        );
        assert_eq!(
            tree.resolve_path("reviewer", None, all_visible)
                .unwrap()
                .as_str(),
            "sw-1.w2"
        );

        // Relative paths with caller `sw-1.w1`.
        let w1_id = AgentId::from("sw-1.w1");
        assert_eq!(
            tree.resolve_path(".", Some(&w1_id), all_visible)
                .unwrap()
                .as_str(),
            "sw-1.w1"
        );
        assert_eq!(
            tree.resolve_path("..", Some(&w1_id), all_visible)
                .unwrap()
                .as_str(),
            "sw-1"
        );
        assert_eq!(
            tree.resolve_path("./maker", Some(&AgentId::from("sw-1")), all_visible)
                .unwrap()
                .as_str(),
            "sw-1.w1"
        );
        assert_eq!(
            tree.resolve_path("@reviewer", Some(&w1_id), all_visible)
                .unwrap()
                .as_str(),
            "sw-1.w2"
        );
        assert_eq!(
            tree.resolve_path("@coordinator", Some(&w1_id), all_visible)
                .unwrap()
                .as_str(),
            "sw-1"
        );
        // Relative path without caller fails closed.
        assert!(tree.resolve_path("..", None, all_visible).is_err());

        // Anti-oracle Sealed guarantee for Root CoS caller!
        let root_caller = AgentAccessCaller::Agent {
            agent_id: AgentId::from(ROOT_AGENT_ID),
        };
        let root_vis = |n: &AgentNode| is_agent_visible_to(&root_caller, n, &tree);

        for sealed_probe in ["/finances", "id:cos.finances", "sess-fin", "finances"] {
            let err = tree
                .resolve_path(sealed_probe, Some(&AgentId::from(ROOT_AGENT_ID)), root_vis)
                .unwrap_err();
            assert!(
                matches!(err, CoreError::NotFound(_)),
                "probe '{sealed_probe}' must return uniform NotFound, got {err:?}"
            );
            assert!(
                !err.to_string().to_ascii_lowercase().contains("sealed"),
                "anti-oracle error leaked 'sealed': {err}"
            );
        }

        // Ambiguous short-name lists ONLY visible canonical paths (never leaks Sealed nodes!).
        let mut sw2_maker = make_node("sw-2.maker", "maker", Some(ROOT_AGENT_ID), "sess-sw2-maker");
        sw2_maker.privacy = PrivacyBoundary::OwnerPrivate;
        tree.insert_node(sw2_maker).unwrap();
        let mut fin_maker = make_node(
            "cos.finances.maker",
            "maker",
            Some("cos.finances"),
            "sess-fin-maker",
        );
        fin_maker.project = Some(ProjectSlug::from("finances"));
        fin_maker.privacy = PrivacyBoundary::Sealed;
        fin_maker.replication = ReplicationScope::OwnerDevicesOnly;
        tree.insert_node(fin_maker).unwrap();

        let root_vis2 = |n: &AgentNode| is_agent_visible_to(&root_caller, n, &tree);
        let ambig = tree
            .resolve_path("maker", Some(&AgentId::from(ROOT_AGENT_ID)), root_vis2)
            .unwrap_err();
        let ambig_msg = ambig.to_string();
        assert!(matches!(ambig, CoreError::InvalidEntry(_)));
        assert!(
            ambig_msg.contains("/epsilon/sw-1/maker"),
            "got: {ambig_msg}"
        );
        assert!(ambig_msg.contains("/maker"), "got: {ambig_msg}");
        assert!(
            !ambig_msg.contains("finances"),
            "ambiguity error leaked sealed node: {ambig_msg}"
        );

        // Project-scoped agent `sw-1.w1` cannot see Root CoS (`/`), yet CAN resolve canonical
        // absolute paths inside its own visible project subtree (`/epsilon/sw-1/reviewer`) and
        // still gets uniform anti-oracle `NotFound` for Sealed `/finances`.
        let w1_caller = AgentAccessCaller::Agent {
            agent_id: w1_id.clone(),
        };
        let w1_vis = |n: &AgentNode| is_agent_visible_to(&w1_caller, n, &tree);
        assert!(matches!(
            tree.resolve_path("/", Some(&w1_id), w1_vis),
            Err(CoreError::NotFound(_))
        ));
        assert_eq!(
            tree.resolve_path("/epsilon/sw-1/reviewer", Some(&w1_id), w1_vis)
                .unwrap()
                .as_str(),
            "sw-1.w2"
        );
        assert!(matches!(
            tree.resolve_path("/finances", Some(&w1_id), w1_vis),
            Err(CoreError::NotFound(_))
        ));
    }

    #[test]
    fn send_route_and_universal_authorization_matrix() {
        let mut tree = AgentTree::new();

        let mut root = make_node(ROOT_AGENT_ID, ROOT_AGENT_SLUG, None, "s-root");
        root.privacy = PrivacyBoundary::OwnerPrivate;
        tree.insert_node(root).unwrap();

        let mut eps = make_node("cos.epsilon", "epsilon", Some(ROOT_AGENT_ID), "s-eps");
        eps.project = Some(ProjectSlug::from("epsilon"));
        eps.privacy = PrivacyBoundary::OwnerPrivate;
        eps.single_voice = true;
        tree.insert_node(eps).unwrap();

        let mut coord = make_node("sw-1", "sw-1", Some("cos.epsilon"), "s-coord");
        coord.project = Some(ProjectSlug::from("epsilon"));
        coord.privacy = PrivacyBoundary::OwnerPrivate;
        coord.board = Some(BoardBinding {
            board_scope_id: ScopeId::from("sw-1"),
            handle: "coordinator".to_owned(),
            last_board_seq: 0,
        });
        tree.insert_node(coord).unwrap();

        let mut w1 = make_node("sw-1.w1", "w1", Some("sw-1"), "s-w1");
        w1.project = Some(ProjectSlug::from("epsilon"));
        w1.privacy = PrivacyBoundary::OwnerPrivate;
        w1.board = Some(BoardBinding {
            board_scope_id: ScopeId::from("sw-1"),
            handle: "w1".to_owned(),
            last_board_seq: 0,
        });
        tree.insert_node(w1).unwrap();

        let mut w2 = make_node("sw-1.w2", "w2", Some("sw-1"), "s-w2");
        w2.project = Some(ProjectSlug::from("epsilon"));
        w2.privacy = PrivacyBoundary::OwnerPrivate;
        w2.board = Some(BoardBinding {
            board_scope_id: ScopeId::from("sw-1"),
            handle: "w2".to_owned(),
            last_board_seq: 0,
        });
        tree.insert_node(w2).unwrap();

        let mut solo_std = make_node("solo-std", "solo-std", None, "s-solo-std");
        solo_std.project = Some(ProjectSlug::from("beta"));
        solo_std.privacy = PrivacyBoundary::Standard;
        tree.insert_node(solo_std).unwrap();

        let mut fin = make_node("cos.finances", "finances", None, "s-fin");
        fin.project = Some(ProjectSlug::from("finances"));
        fin.privacy = PrivacyBoundary::Sealed;
        fin.replication = ReplicationScope::OwnerDevicesOnly;
        tree.insert_node(fin).unwrap();

        // Send routes:
        assert_eq!(
            tree.plan_send_route(true, None, &AgentId::from("sw-1.w1"))
                .unwrap(),
            SendRoute::DirectDownward
        );
        assert_eq!(
            tree.plan_send_route(
                false,
                Some(&AgentId::from("sw-1")),
                &AgentId::from("sw-1.w1")
            )
            .unwrap(),
            SendRoute::DirectDownward
        );
        assert_eq!(
            tree.plan_send_route(
                false,
                Some(&AgentId::from("sw-1.w1")),
                &AgentId::from("sw-1")
            )
            .unwrap(),
            SendRoute::BoardUpwardOrPeer {
                board_scope_id: ScopeId::from("sw-1"),
                target_handle: "coordinator".to_owned(),
            }
        );
        assert_eq!(
            tree.plan_send_route(
                false,
                Some(&AgentId::from("sw-1.w1")),
                &AgentId::from("sw-1.w2")
            )
            .unwrap(),
            SendRoute::BoardUpwardOrPeer {
                board_scope_id: ScopeId::from("sw-1"),
                target_handle: "w2".to_owned(),
            }
        );
        // Self-send & unrelated cross-tree send fail closed.
        assert!(
            tree.plan_send_route(
                false,
                Some(&AgentId::from("sw-1.w1")),
                &AgentId::from("sw-1.w1")
            )
            .is_err()
        );
        assert!(
            tree.plan_send_route(
                false,
                Some(&AgentId::from("sw-1.w1")),
                &AgentId::from("solo-std")
            )
            .is_err()
        );

        // Authorization matrix:
        let target_fin = tree.get(&AgentId::from("cos.finances")).unwrap();
        let target_root = tree.get(&AgentId::from(ROOT_AGENT_ID)).unwrap();
        let target_eps = tree.get(&AgentId::from("cos.epsilon")).unwrap();
        let target_w1 = tree.get(&AgentId::from("sw-1.w1")).unwrap();
        let target_beta = tree.get(&AgentId::from("solo-std")).unwrap();

        // LocalOwner accesses everything.
        assert!(
            authorize_agent_access(&AgentAccessCaller::LocalOwner, target_fin, true, &tree).is_ok()
        );
        assert!(
            authorize_agent_access(&AgentAccessCaller::LocalOwner, target_w1, true, &tree).is_ok()
        );

        // DevServer gets uniform NotFound on Sealed, denied on OwnerPrivate, allowed on Standard in scope.
        let dev_peer = AgentAccessCaller::MeshPeer {
            peer_id: PeerId::from("dev-1"),
            trust_tier: NodeTrustTier::DevServer,
            allowed_projects: [ProjectSlug::from("beta")].into(),
        };
        assert!(matches!(
            authorize_agent_access(&dev_peer, target_fin, false, &tree),
            Err(CoreError::NotFound(_))
        ));
        assert!(authorize_agent_access(&dev_peer, target_root, false, &tree).is_err());
        assert!(authorize_agent_access(&dev_peer, target_beta, true, &tree).is_ok());

        // Scoped EphemeralVm blocked from non-allowed project [D58].
        let vm_peer = AgentAccessCaller::MeshPeer {
            peer_id: PeerId::from("vm-1"),
            trust_tier: NodeTrustTier::EphemeralVm,
            allowed_projects: [ProjectSlug::from("other")].into(),
        };
        assert!(authorize_agent_access(&vm_peer, target_beta, false, &tree).is_err());

        // Root CoS: uniform NotFound on Sealed, can read w1, can mutate cos.epsilon,
        // BLOCKED from directly mutating w1 past `cos.epsilon.single_voice == true`!
        let root_caller = AgentAccessCaller::Agent {
            agent_id: AgentId::from(ROOT_AGENT_ID),
        };
        assert!(matches!(
            authorize_agent_access(&root_caller, target_fin, false, &tree),
            Err(CoreError::NotFound(_))
        ));
        assert!(authorize_agent_access(&root_caller, target_w1, false, &tree).is_ok());
        assert!(authorize_agent_access(&root_caller, target_eps, true, &tree).is_ok());
        assert!(authorize_agent_access(&root_caller, target_w1, true, &tree).is_err());

        // Project CoS `cos.epsilon` CAN mutate its own descendant `w1`, blocked from `beta`.
        let eps_caller = AgentAccessCaller::Agent {
            agent_id: AgentId::from("cos.epsilon"),
        };
        assert!(authorize_agent_access(&eps_caller, target_w1, true, &tree).is_ok());
        assert!(authorize_agent_access(&eps_caller, target_beta, false, &tree).is_err());

        // MUST-FIX #2 regressions:
        // 1. Unscoped free solo session (`project: None, privacy: Standard`) MUST NOT read Root CoS,
        //    Project CoS, or cross-project workers; may only access itself / descendants / shared board.
        let free_solo = make_node("solo-free", "solo-free", None, "s-solo-free");
        tree.insert_node(free_solo).unwrap();
        let free_caller = AgentAccessCaller::Agent {
            agent_id: AgentId::from("solo-free"),
        };
        assert!(
            authorize_agent_access(
                &free_caller,
                tree.get(&AgentId::from("solo-free")).unwrap(),
                true,
                &tree
            )
            .is_ok()
        );
        assert!(
            authorize_agent_access(
                &free_caller,
                tree.get(&AgentId::from(ROOT_AGENT_ID)).unwrap(),
                false,
                &tree
            )
            .is_err()
        );
        assert!(
            authorize_agent_access(
                &free_caller,
                tree.get(&AgentId::from("cos.epsilon")).unwrap(),
                false,
                &tree
            )
            .is_err()
        );
        assert!(
            authorize_agent_access(
                &free_caller,
                tree.get(&AgentId::from("solo-std")).unwrap(),
                false,
                &tree
            )
            .is_err()
        );

        // 2. Same-project `Standard` solo session MUST NOT read `OwnerPrivate` Project CoS outside
        //    a shared board.
        let mut eps_std = make_node("solo-eps-std", "solo-eps-std", None, "s-solo-eps-std");
        eps_std.project = Some(ProjectSlug::from("epsilon"));
        eps_std.privacy = PrivacyBoundary::Standard;
        tree.insert_node(eps_std).unwrap();
        let eps_std_caller = AgentAccessCaller::Agent {
            agent_id: AgentId::from("solo-eps-std"),
        };
        assert!(
            authorize_agent_access(
                &eps_std_caller,
                tree.get(&AgentId::from("cos.epsilon")).unwrap(),
                false,
                &tree
            )
            .is_err()
        );

        // 3. `MeshPeer` non-OwnerDevice DENIED on `OwnerDevicesOnly` replication even if Standard.
        let mut owner_only_std = make_node("owner-only-std", "owner-only-std", None, "s-oo-std");
        owner_only_std.project = Some(ProjectSlug::from("beta"));
        owner_only_std.privacy = PrivacyBoundary::Standard;
        owner_only_std.replication = ReplicationScope::OwnerDevicesOnly;
        tree.insert_node(owner_only_std).unwrap();
        assert!(
            authorize_agent_access(
                &dev_peer,
                tree.get(&AgentId::from("owner-only-std")).unwrap(),
                false,
                &tree
            )
            .is_err()
        );

        // MUST-FIX #3 regressions for `plan_send_route`:
        // 1. Root CoS cannot bypass `cos.epsilon.single_voice == true` via `plan_send_route`.
        assert!(
            tree.plan_send_route(
                false,
                Some(&AgentId::from(ROOT_AGENT_ID)),
                &AgentId::from("sw-1.w1")
            )
            .is_err()
        );
        // 2. Archived, Stopped, and Killed targets fail closed (`InvalidState`) even for Human.
        let mut archived_node = make_node("arch-1", "arch-1", None, "s-arch-1");
        archived_node.archived = true;
        tree.insert_node(archived_node).unwrap();
        assert!(matches!(
            tree.plan_send_route(true, None, &AgentId::from("arch-1")),
            Err(CoreError::InvalidState(_))
        ));
        let mut stopped_node = make_node("stop-1", "stop-1", None, "s-stop-1");
        stopped_node.disposition = AgentDisposition::Stopped {
            reason: "done".to_owned(),
        };
        tree.insert_node(stopped_node).unwrap();
        assert!(matches!(
            tree.plan_send_route(true, None, &AgentId::from("stop-1")),
            Err(CoreError::InvalidState(_))
        ));
        let mut killed_node = make_node("kill-1", "kill-1", None, "s-kill-1");
        killed_node.disposition = AgentDisposition::Killed {
            reason: "aborted".to_owned(),
        };
        tree.insert_node(killed_node).unwrap();
        assert!(matches!(
            tree.plan_send_route(true, None, &AgentId::from("kill-1")),
            Err(CoreError::InvalidState(_))
        ));
        // 3. Disabled Sealed target probed by unauthorized agent MUST return uniform `NotFound`
        //    (never `InvalidState("target agent ... is disabled")` existence oracle!).
        let mut sealed_disabled = make_node("cos.disabled-sec", "disabled-sec", None, "s-dsec");
        sealed_disabled.project = Some(ProjectSlug::from("disabled-sec"));
        sealed_disabled.privacy = PrivacyBoundary::Sealed;
        sealed_disabled.replication = ReplicationScope::OwnerDevicesOnly;
        sealed_disabled.enabled = false;
        tree.insert_node(sealed_disabled).unwrap();
        assert!(matches!(
            tree.plan_send_route(
                false,
                Some(&AgentId::from(ROOT_AGENT_ID)),
                &AgentId::from("cos.disabled-sec")
            ),
            Err(CoreError::NotFound(_))
        ));
    }

    #[test]
    fn boot_importer_is_zero_loss_idempotent_preserves_sealed_or_and_dirty_worktrees() {
        futures::executor::block_on(async {
            let fs = MemFs::new();
            let home = "/home/u/.epsilon";

            // 1. Legacy Root CoS (`UserAgentRecord`).
            let root_ua = UserAgentRecord {
                session_id: SessionId::from("sess-root-cos"),
                placement: UserAgentPlacement::Pinned {
                    server_id: "mac-owner".to_owned(),
                },
                epoch: 4,
                home_dir: format!("{home}/user-agent"),
                model: ModelConfig::new("gemini-4-neon"),
                created_at_ms: 1_000,
                updated_at_ms: 1_500,
            };
            fs.insert_str(
                &format!("{home}/user-agent/meta.json"),
                &serde_json::to_string_pretty(&root_ua).unwrap(),
            );

            // 2a. Non-sealed Project CoS (`epsilon`).
            let proj_eps = ProjectRecord {
                slug: ProjectSlug::from("epsilon"),
                title: "Epsilon".to_owned(),
                repo_path: "/work/epsilon".to_owned(),
                kind: ProjectKind::Repo,
                area_uuid: None,
                canonical_git_remote: None,
                default_model: Some(ModelConfig::new("gemini-4-neon")),
                token_budget: Some(TokenBudget {
                    max_total_tokens: Some(50_000),
                    ..TokenBudget::default()
                }),
                mcp_config_path: None,
                inherit_global_mcp: None,
                skills_paths: Vec::new(),
                reflection_policy: ReflectionPolicy::OnAnomaly,
                direnv_mode: None,
                cos: Some(ProjectCosConfig {
                    enabled: true,
                    boundary: CosBoundaryPolicy::Standard,
                    replication_scope: ReplicationScope::MeshWide,
                    pinned_node: Some(PeerId::from("mac-owner")),
                    model: None,
                    schedule_model: None,
                }),
                created_at_ms: 2_000,
                updated_at_ms: 2_100,
            };
            let cos_eps = CosRecord {
                cos_id: ScopeId::from("cos.epsilon"),
                project: Some(ProjectSlug::from("epsilon")),
                label: "Epsilon CoS".to_owned(),
                boundary: CosBoundaryPolicy::Standard,
                replication_scope: ReplicationScope::MeshWide,
                enabled: true,
                session_id: SessionId::from("sess-cos-eps"),
                placement: UserAgentPlacement::Pinned {
                    server_id: "mac-owner".to_owned(),
                },
                epoch: 2,
                home_dir: format!("{home}/projects/epsilon/cos"),
                model: ModelConfig::new("gemini-4-neon"),
                created_at_ms: 2_000,
                updated_at_ms: 2_200,
            };
            fs.insert_str(
                &format!("{home}/projects/epsilon/project.json"),
                &serde_json::to_string_pretty(&proj_eps).unwrap(),
            );
            fs.insert_str(
                &format!("{home}/projects/epsilon/cos/meta.json"),
                &serde_json::to_string_pretty(&cos_eps).unwrap(),
            );

            // 2b. Interrupted dual-write A: `project.json` says Standard, `cos/meta.json` says Sealed!
            let mut proj_sec_a = proj_eps.clone();
            proj_sec_a.slug = ProjectSlug::from("secret-a");
            proj_sec_a.title = "Secret A".to_owned();
            proj_sec_a.repo_path = format!("{home}/projects/secret-a/workspace");
            let mut cos_sec_a = cos_eps.clone();
            cos_sec_a.cos_id = ScopeId::from("cos.secret-a");
            cos_sec_a.project = Some(ProjectSlug::from("secret-a"));
            cos_sec_a.session_id = SessionId::from("sess-cos-sec-a");
            cos_sec_a.boundary = CosBoundaryPolicy::Sealed;
            cos_sec_a.replication_scope = ReplicationScope::OwnerDevicesOnly;
            fs.insert_str(
                &format!("{home}/projects/secret-a/project.json"),
                &serde_json::to_string_pretty(&proj_sec_a).unwrap(),
            );
            fs.insert_str(
                &format!("{home}/projects/secret-a/cos/meta.json"),
                &serde_json::to_string_pretty(&cos_sec_a).unwrap(),
            );

            // 2c. Interrupted dual-write B: `project.json` says Sealed, `cos/meta.json` says Standard!
            let mut proj_sec_b = proj_eps.clone();
            proj_sec_b.slug = ProjectSlug::from("secret-b");
            proj_sec_b.title = "Secret B".to_owned();
            proj_sec_b.kind = ProjectKind::Area;
            proj_sec_b.repo_path = format!("{home}/projects/secret-b/workspace");
            proj_sec_b.cos = Some(ProjectCosConfig {
                enabled: true,
                boundary: CosBoundaryPolicy::Sealed,
                replication_scope: ReplicationScope::OwnerDevicesOnly,
                pinned_node: None,
                model: None,
                schedule_model: None,
            });
            let mut cos_sec_b = cos_eps.clone();
            cos_sec_b.cos_id = ScopeId::from("cos.secret-b");
            cos_sec_b.project = Some(ProjectSlug::from("secret-b"));
            cos_sec_b.session_id = SessionId::from("sess-cos-sec-b");
            cos_sec_b.boundary = CosBoundaryPolicy::Standard; // stale pre-crash write!
            fs.insert_str(
                &format!("{home}/projects/secret-b/project.json"),
                &serde_json::to_string_pretty(&proj_sec_b).unwrap(),
            );
            fs.insert_str(
                &format!("{home}/projects/secret-b/cos/meta.json"),
                &serde_json::to_string_pretty(&cos_sec_b).unwrap(),
            );

            // 3. Swarm roster with coordinator + worker (dirty worktree preserved!) + nested sub-worker.
            let mut members = BTreeMap::new();
            members.insert(
                "coordinator".to_owned(),
                SwarmMember {
                    name: "coordinator".to_owned(),
                    session_id: SessionId::from("sess-sw1-coord"),
                    state: MemberState::Waiting,
                    model: ModelConfig::new("gemini-4-neon"),
                    workspace_mode: WorkspaceMode::Inherit,
                    workspace_path: "/work/epsilon".to_owned(),
                    branch: Some("main".to_owned()),
                    spawned_by: None,
                    parent: None,
                    depth: 0,
                    last_board_seq: 12,
                    host_peer: None,
                    ephemeral: false,
                    dispatch_epoch: 3,
                    fault_counters: MemberFaultCounters::default(),
                    disposition: None,
                },
            );
            members.insert(
                "maker-1".to_owned(),
                SwarmMember {
                    name: "maker-1".to_owned(),
                    session_id: SessionId::from("sess-sw1-maker"),
                    state: MemberState::Working,
                    model: ModelConfig::new("gemini-4-neon"),
                    workspace_mode: WorkspaceMode::Worktree,
                    workspace_path: "/tmp/dirty-worktree-maker-1".to_owned(),
                    branch: Some("epsilon/dirty-wip".to_owned()),
                    spawned_by: Some("coordinator".to_owned()),
                    parent: Some("coordinator".to_owned()),
                    depth: 1,
                    last_board_seq: 11,
                    host_peer: None,
                    ephemeral: false,
                    dispatch_epoch: 2,
                    fault_counters: MemberFaultCounters::default(),
                    disposition: Some(AgentDisposition::Working),
                },
            );
            // Sub-worker intentionally named `"aaa-sub"` (sorts BEFORE `"maker-1"` alphabetically!)
            // to prove topological ordering inserts parent `"maker-1"` first.
            members.insert(
                "aaa-sub".to_owned(),
                SwarmMember {
                    name: "aaa-sub".to_owned(),
                    session_id: SessionId::from("sess-sw1-sub"),
                    state: MemberState::Stopped,
                    model: ModelConfig::new("gemini-4-neon"),
                    workspace_mode: WorkspaceMode::Worktree,
                    workspace_path: "/tmp/dirty-worktree-sub".to_owned(),
                    branch: Some("epsilon/sub-wip".to_owned()),
                    spawned_by: Some("maker-1".to_owned()),
                    parent: Some("maker-1".to_owned()),
                    depth: 2,
                    last_board_seq: 10,
                    host_peer: None,
                    ephemeral: true,
                    dispatch_epoch: 1,
                    fault_counters: MemberFaultCounters::default(),
                    disposition: None,
                },
            );
            let roster = SwarmRoster {
                swarm_id: SwarmId::from("sw-1"),
                title: "Unify Tree".to_owned(),
                base_repo_path: "/work/epsilon".to_owned(),
                project: Some(ProjectSlug::from("epsilon")),
                members,
                stall_timeout_ms: None,
                created_at_ms: 3_000,
                archived: false,
                archived_at_ms: None,
            };
            fs.insert_str(
                &format!("{home}/swarms/sw-1/roster.json"),
                &serde_json::to_string_pretty(&roster).unwrap(),
            );

            // 3b. Swarm inside a Sealed project (`secret-a`) MUST inherit Sealed + OwnerDevicesOnly.
            let mut sec_members = BTreeMap::new();
            sec_members.insert(
                "coordinator".to_owned(),
                SwarmMember {
                    name: "coordinator".to_owned(),
                    session_id: SessionId::from("sess-sw-sec-coord"),
                    state: MemberState::Waiting,
                    model: ModelConfig::new("gemini-4-neon"),
                    workspace_mode: WorkspaceMode::Isolated,
                    workspace_path: format!("{home}/projects/secret-a/workspace"),
                    branch: None,
                    spawned_by: None,
                    parent: None,
                    depth: 0,
                    last_board_seq: 1,
                    host_peer: None,
                    ephemeral: false,
                    dispatch_epoch: 0,
                    fault_counters: MemberFaultCounters::default(),
                    disposition: None,
                },
            );
            let sec_roster = SwarmRoster {
                swarm_id: SwarmId::from("sw-sec"),
                title: "Secret Audit".to_owned(),
                base_repo_path: format!("{home}/projects/secret-a/workspace"),
                project: Some(ProjectSlug::from("secret-a")),
                members: sec_members,
                stall_timeout_ms: None,
                created_at_ms: 3_500,
                archived: false,
                archived_at_ms: None,
            };
            fs.insert_str(
                &format!("{home}/swarms/sw-sec/roster.json"),
                &serde_json::to_string_pretty(&sec_roster).unwrap(),
            );

            // 4. Solo sessions: one valid solo, one duplicate of already-imported swarm session, one corrupt.
            let solo_entry = SessionEntry {
                id: EntryId::from("e-1"),
                parent_id: None,
                ts_ms: 4_000,
                idempotency_key: None,
                kind: EntryKind::SessionMeta(SessionMeta {
                    session_id: SessionId::from("sess-solo-1"),
                    project_key: "epsilon".to_owned(),
                    workspace_path: "/work/epsilon".to_owned(),
                    title: Some("Quick Scratch".to_owned()),
                    model: ModelConfig::new("gemini-4-neon"),
                    created_at_ms: 4_000,
                    head_id: None,
                    swarm_id: None,
                    agent_name: None,
                    is_reflector: false,
                    direnv_mode: None,
                }),
            };
            fs.insert_str(
                &format!("{home}/sessions/epsilon/sess-solo-1.jsonl"),
                &format!("{}\n", serde_json::to_string(&solo_entry).unwrap()),
            );
            let dup_entry = SessionEntry {
                id: EntryId::from("e-2"),
                parent_id: None,
                ts_ms: 4_100,
                idempotency_key: None,
                kind: EntryKind::SessionMeta(SessionMeta {
                    session_id: SessionId::from("sess-sw1-maker"),
                    project_key: "epsilon".to_owned(),
                    workspace_path: "/tmp/dirty-worktree-maker-1".to_owned(),
                    title: None,
                    model: ModelConfig::new("gemini-4-neon"),
                    created_at_ms: 4_100,
                    head_id: None,
                    swarm_id: Some(SwarmId::from("sw-1")),
                    agent_name: Some("maker-1".to_owned()),
                    is_reflector: false,
                    direnv_mode: None,
                }),
            };
            fs.insert_str(
                &format!("{home}/sessions/epsilon/sess-sw1-maker.jsonl"),
                &format!("{}\n", serde_json::to_string(&dup_entry).unwrap()),
            );
            fs.insert_str(
                &format!("{home}/sessions/epsilon/sess-corrupt.jsonl"),
                "{truncated-jsonl\n",
            );

            let before_legacy = fs.snapshot_files();

            // Run #1: full zero-loss import.
            let report1 = import_legacy_state_into_agent_tree(&fs, home, 9_000)
                .await
                .expect("first import");
            assert!(report1.imported_root_cos);
            assert_eq!(report1.imported_project_cos.len(), 3);
            assert_eq!(report1.imported_swarm_members.len(), 4);
            assert_eq!(report1.imported_solo_sessions.len(), 1);
            assert_eq!(report1.skipped_corrupt.len(), 1);
            assert_eq!(report1.total_nodes, 9);
            assert!(report1.wrote_tree);

            // Verify ZERO legacy files were deleted or mutated!
            let after_run1 = fs.snapshot_files();
            for (legacy_path, legacy_bytes) in &before_legacy {
                assert_eq!(
                    after_run1.get(legacy_path),
                    Some(legacy_bytes),
                    "legacy file '{legacy_path}' must never be mutated or deleted"
                );
            }

            let tree_bytes_run1 = fs
                .read_bytes(&AgentTree::tree_path(home))
                .await
                .expect("tree.json written");
            let tree = AgentTree::load(&fs, home).await.expect("reload tree");

            // Verify Root CoS.
            let root_node = tree.get(&AgentId::from(ROOT_AGENT_ID)).unwrap();
            assert_eq!(root_node.slug, "root");
            assert_eq!(root_node.privacy, PrivacyBoundary::OwnerPrivate);
            assert!(root_node.has_memory);
            assert_eq!(root_node.workspace_mode, WorkspaceMode::Isolated);
            assert_eq!(root_node.board.as_ref().unwrap().handle, "chief-of-staff");

            // Verify non-sealed Project CoS parented under Root CoS.
            let eps_node = tree.get(&AgentId::from("cos.epsilon")).unwrap();
            assert_eq!(
                eps_node.parent_id.as_ref().map(AgentId::as_str),
                Some("user-agent")
            );
            assert!(eps_node.single_voice);
            assert!(eps_node.has_memory);
            assert_eq!(eps_node.privacy, PrivacyBoundary::OwnerPrivate);

            // Verify BOTH interrupted dual-write projects failed closed to Sealed + OwnerDevicesOnly + parent_id=None!
            for sec_id in ["cos.secret-a", "cos.secret-b"] {
                let sec = tree.get(&AgentId::from(sec_id)).unwrap();
                assert_eq!(
                    sec.privacy,
                    PrivacyBoundary::Sealed,
                    "{sec_id} must be Sealed"
                );
                assert_eq!(
                    sec.replication,
                    ReplicationScope::OwnerDevicesOnly,
                    "{sec_id} must be OwnerDevicesOnly"
                );
                assert!(sec.parent_id.is_none(), "{sec_id} must be detached root");
                assert!(sec.single_voice);
                assert!(sec.has_memory);
            }

            // Verify dirty worktree paths and branches preserved verbatim (`[D35]`/`PR-09`).
            let maker = tree.get(&AgentId::from("sw-1.maker-1")).unwrap();
            assert_eq!(maker.workspace_path, "/tmp/dirty-worktree-maker-1");
            assert_eq!(maker.branch.as_deref(), Some("epsilon/dirty-wip"));
            assert_eq!(maker.workspace_mode, WorkspaceMode::Worktree);
            assert_eq!(maker.parent_id.as_ref().map(AgentId::as_str), Some("sw-1"));
            let sub = tree.get(&AgentId::from("sw-1.aaa-sub")).unwrap();
            assert_eq!(
                sub.parent_id.as_ref().map(AgentId::as_str),
                Some("sw-1.maker-1")
            );
            assert_eq!(sub.workspace_path, "/tmp/dirty-worktree-sub");

            // Verify Sealed project swarm inherits Sealed + OwnerDevicesOnly under `cos.secret-a`.
            let sec_sw = tree.get(&AgentId::from("sw-sec")).unwrap();
            assert_eq!(
                sec_sw.parent_id.as_ref().map(AgentId::as_str),
                Some("cos.secret-a")
            );
            assert_eq!(sec_sw.privacy, PrivacyBoundary::Sealed);
            assert_eq!(sec_sw.replication, ReplicationScope::OwnerDevicesOnly);

            // Run #2 (different `now_ms`): strictly idempotent, writes nothing, byte-identical `tree.json`!
            let report2 = import_legacy_state_into_agent_tree(&fs, home, 99_999)
                .await
                .expect("second import");
            assert!(!report2.imported_root_cos);
            assert!(report2.imported_project_cos.is_empty());
            assert!(report2.imported_swarm_members.is_empty());
            assert!(report2.imported_solo_sessions.is_empty());
            assert!(!report2.wrote_tree);
            assert_eq!(report2.total_nodes, 9);
            let tree_bytes_run2 = fs
                .read_bytes(&AgentTree::tree_path(home))
                .await
                .expect("tree.json");
            assert_eq!(tree_bytes_run1, tree_bytes_run2);

            // Verify Run #3 never overwrites manual edits persisted in `tree.json`.
            let mut edited_snap = AgentTree::load(&fs, home).await.unwrap().snapshot();
            edited_snap
                .nodes
                .get_mut(&AgentId::from("cos.epsilon"))
                .unwrap()
                .label = "Custom Edited CoS".to_owned();
            AgentTree::from_snapshot(edited_snap)
                .unwrap()
                .save(&fs, home)
                .await
                .unwrap();
            let report3 = import_legacy_state_into_agent_tree(&fs, home, 123_456)
                .await
                .expect("third import");
            assert!(!report3.wrote_tree);
            let reloaded_after_edit = AgentTree::load(&fs, home).await.unwrap();
            assert_eq!(
                reloaded_after_edit
                    .get(&AgentId::from("cos.epsilon"))
                    .unwrap()
                    .label,
                "Custom Edited CoS"
            );
        });
    }

    #[test]
    fn boot_importer_closes_sealed_solo_and_swarm_collision_edge_cases() {
        futures::executor::block_on(async {
            let fs = MemFs::new();
            let home = "/home/u/.epsilon";

            // 1. Nested Sealed repo (`/work/finances`) inside Standard repo (`/work`), where
            //    `"alpha"` sorts alphabetically BEFORE `"finances"`.
            let proj_alpha = ProjectRecord {
                slug: ProjectSlug::from("alpha"),
                title: "Alpha".to_owned(),
                repo_path: "/work".to_owned(),
                kind: ProjectKind::Repo,
                area_uuid: None,
                canonical_git_remote: None,
                default_model: None,
                token_budget: None,
                mcp_config_path: None,
                inherit_global_mcp: None,
                skills_paths: Vec::new(),
                reflection_policy: ReflectionPolicy::OnAnomaly,
                direnv_mode: None,
                cos: None,
                created_at_ms: 100,
                updated_at_ms: 100,
            };
            let proj_finances = ProjectRecord {
                slug: ProjectSlug::from("finances"),
                title: "Finances".to_owned(),
                repo_path: "/work/finances".to_owned(),
                kind: ProjectKind::Area,
                area_uuid: None,
                canonical_git_remote: None,
                default_model: None,
                token_budget: None,
                mcp_config_path: None,
                inherit_global_mcp: None,
                skills_paths: Vec::new(),
                reflection_policy: ReflectionPolicy::OnAnomaly,
                direnv_mode: None,
                cos: Some(ProjectCosConfig {
                    enabled: true,
                    boundary: CosBoundaryPolicy::Sealed,
                    replication_scope: ReplicationScope::OwnerDevicesOnly,
                    pinned_node: None,
                    model: None,
                    schedule_model: None,
                }),
                created_at_ms: 100,
                updated_at_ms: 100,
            };
            fs.insert_str(
                &format!("{home}/projects/alpha/project.json"),
                &serde_json::to_string_pretty(&proj_alpha).unwrap(),
            );
            fs.insert_str(
                &format!("{home}/projects/finances/project.json"),
                &serde_json::to_string_pretty(&proj_finances).unwrap(),
            );

            // 2. Sealed project with ONLY `cos/meta.json` (no `project.json`).
            let cos_noproj = CosRecord {
                cos_id: ScopeId::from("cos.vault"),
                project: Some(ProjectSlug::from("vault")),
                label: "Vault CoS".to_owned(),
                boundary: CosBoundaryPolicy::Sealed,
                replication_scope: ReplicationScope::OwnerDevicesOnly,
                enabled: true,
                session_id: SessionId::from("sess-cos-vault"),
                placement: UserAgentPlacement::Pinned {
                    server_id: "mac-owner".to_owned(),
                },
                epoch: 1,
                home_dir: format!("{home}/projects/vault/cos"),
                model: ModelConfig::new("gemini-4-neon"),
                created_at_ms: 200,
                updated_at_ms: 200,
            };
            fs.insert_str(
                &format!("{home}/projects/vault/cos/meta.json"),
                &serde_json::to_string_pretty(&cos_noproj).unwrap(),
            );

            // Solo session with hashed project_key inside nested `/work/finances/2026`.
            let nested_solo = SessionEntry {
                id: EntryId::from("e-nested"),
                parent_id: None,
                ts_ms: 300,
                idempotency_key: None,
                kind: EntryKind::SessionMeta(SessionMeta {
                    session_id: SessionId::from("sess-nested-fin"),
                    project_key: "deadbeef1234".to_owned(),
                    workspace_path: "/work/finances/2026".to_owned(),
                    title: Some("Tax Prep".to_owned()),
                    model: ModelConfig::new("gemini-4-neon"),
                    created_at_ms: 300,
                    head_id: None,
                    swarm_id: None,
                    agent_name: None,
                    is_reflector: false,
                    direnv_mode: None,
                }),
            };
            fs.insert_str(
                &format!("{home}/sessions/deadbeef1234/sess-nested-fin.jsonl"),
                &format!("{}\n", serde_json::to_string(&nested_solo).unwrap()),
            );

            // Solo sessions for `vault` (missing `project.json`): one by slug key, one by workspace path.
            let vault_by_key = SessionEntry {
                id: EntryId::from("e-v1"),
                parent_id: None,
                ts_ms: 310,
                idempotency_key: None,
                kind: EntryKind::SessionMeta(SessionMeta {
                    session_id: SessionId::from("sess-vault-key"),
                    project_key: "vault".to_owned(),
                    workspace_path: "/tmp/scratch".to_owned(),
                    title: None,
                    model: ModelConfig::new("gemini-4-neon"),
                    created_at_ms: 310,
                    head_id: None,
                    swarm_id: None,
                    agent_name: None,
                    is_reflector: false,
                    direnv_mode: None,
                }),
            };
            fs.insert_str(
                &format!("{home}/sessions/vault/sess-vault-key.jsonl"),
                &format!("{}\n", serde_json::to_string(&vault_by_key).unwrap()),
            );
            let vault_by_path = SessionEntry {
                id: EntryId::from("e-v2"),
                parent_id: None,
                ts_ms: 320,
                idempotency_key: None,
                kind: EntryKind::SessionMeta(SessionMeta {
                    session_id: SessionId::from("sess-vault-path"),
                    project_key: "cafebabe9999".to_owned(),
                    workspace_path: format!("{home}/projects/vault/workspace"),
                    title: None,
                    model: ModelConfig::new("gemini-4-neon"),
                    created_at_ms: 320,
                    head_id: None,
                    swarm_id: None,
                    agent_name: None,
                    is_reflector: false,
                    direnv_mode: None,
                }),
            };
            fs.insert_str(
                &format!("{home}/sessions/cafebabe9999/sess-vault-path.jsonl"),
                &format!("{}\n", serde_json::to_string(&vault_by_path).unwrap()),
            );

            // 3. Swarm with 128-byte truncated AgentId collision between two distinct workers!
            let long_swarm_id = format!("sw-{}", "a".repeat(120));
            let mut long_members = BTreeMap::new();
            long_members.insert(
                "coordinator".to_owned(),
                SwarmMember {
                    name: "coordinator".to_owned(),
                    session_id: SessionId::from("sess-long-coord"),
                    state: MemberState::Waiting,
                    model: ModelConfig::new("gemini-4-neon"),
                    workspace_mode: WorkspaceMode::Inherit,
                    workspace_path: "/work".to_owned(),
                    branch: None,
                    spawned_by: None,
                    parent: None,
                    depth: 0,
                    last_board_seq: 0,
                    host_peer: None,
                    ephemeral: false,
                    dispatch_epoch: 0,
                    fault_counters: MemberFaultCounters::default(),
                    disposition: None,
                },
            );
            long_members.insert(
                "worker-alpha".to_owned(),
                SwarmMember {
                    name: "worker-alpha".to_owned(),
                    session_id: SessionId::from("sess-long-w1"),
                    state: MemberState::Waiting,
                    model: ModelConfig::new("gemini-4-neon"),
                    workspace_mode: WorkspaceMode::Inherit,
                    workspace_path: "/work".to_owned(),
                    branch: None,
                    spawned_by: Some("coordinator".to_owned()),
                    parent: Some("coordinator".to_owned()),
                    depth: 1,
                    last_board_seq: 0,
                    host_peer: None,
                    ephemeral: false,
                    dispatch_epoch: 0,
                    fault_counters: MemberFaultCounters::default(),
                    disposition: None,
                },
            );
            long_members.insert(
                "worker-beta".to_owned(),
                SwarmMember {
                    name: "worker-beta".to_owned(),
                    session_id: SessionId::from("sess-long-w2"),
                    state: MemberState::Waiting,
                    model: ModelConfig::new("gemini-4-neon"),
                    workspace_mode: WorkspaceMode::Inherit,
                    workspace_path: "/work".to_owned(),
                    branch: None,
                    spawned_by: Some("coordinator".to_owned()),
                    parent: Some("coordinator".to_owned()),
                    depth: 1,
                    last_board_seq: 0,
                    host_peer: None,
                    ephemeral: false,
                    dispatch_epoch: 0,
                    fault_counters: MemberFaultCounters::default(),
                    disposition: None,
                },
            );
            let long_roster = SwarmRoster {
                swarm_id: SwarmId::from(long_swarm_id.as_str()),
                title: "Long Prefix Swarm".to_owned(),
                base_repo_path: "/work".to_owned(),
                project: Some(ProjectSlug::from("alpha")),
                members: long_members,
                stall_timeout_ms: None,
                created_at_ms: 400,
                archived: false,
                archived_at_ms: None,
            };
            fs.insert_str(
                &format!("{home}/swarms/{long_swarm_id}/roster.json"),
                &serde_json::to_string_pretty(&long_roster).unwrap(),
            );

            // 4. Existing coordinator in `tree.json` under a different AgentId (`custom-coord`)
            //    with a new child worker in `roster.json`.
            let mut pre_tree = AgentTree::new();
            let mut existing_coord = make_node("custom-coord", "custom-coord", None, "sess-pre-c");
            existing_coord.project = Some(ProjectSlug::from("alpha"));
            pre_tree.insert_node(existing_coord).unwrap();
            pre_tree.save(&fs, home).await.unwrap();

            let mut pre_members = BTreeMap::new();
            pre_members.insert(
                "coordinator".to_owned(),
                SwarmMember {
                    name: "coordinator".to_owned(),
                    session_id: SessionId::from("sess-pre-c"),
                    state: MemberState::Waiting,
                    model: ModelConfig::new("gemini-4-neon"),
                    workspace_mode: WorkspaceMode::Inherit,
                    workspace_path: "/work".to_owned(),
                    branch: None,
                    spawned_by: None,
                    parent: None,
                    depth: 0,
                    last_board_seq: 0,
                    host_peer: None,
                    ephemeral: false,
                    dispatch_epoch: 0,
                    fault_counters: MemberFaultCounters::default(),
                    disposition: None,
                },
            );
            pre_members.insert(
                "new-child".to_owned(),
                SwarmMember {
                    name: "new-child".to_owned(),
                    session_id: SessionId::from("sess-pre-child"),
                    state: MemberState::Working,
                    model: ModelConfig::new("gemini-4-neon"),
                    workspace_mode: WorkspaceMode::Worktree,
                    workspace_path: "/tmp/pre-child".to_owned(),
                    branch: Some("wip".to_owned()),
                    spawned_by: Some("coordinator".to_owned()),
                    parent: Some("coordinator".to_owned()),
                    depth: 1,
                    last_board_seq: 0,
                    host_peer: None,
                    ephemeral: false,
                    dispatch_epoch: 1,
                    fault_counters: MemberFaultCounters::default(),
                    disposition: Some(AgentDisposition::Working),
                },
            );
            let pre_roster = SwarmRoster {
                swarm_id: SwarmId::from("sw-pre"),
                title: "Pre-existing Coord".to_owned(),
                base_repo_path: "/work".to_owned(),
                project: Some(ProjectSlug::from("alpha")),
                members: pre_members,
                stall_timeout_ms: None,
                created_at_ms: 450,
                archived: false,
                archived_at_ms: None,
            };
            fs.insert_str(
                &format!("{home}/swarms/sw-pre/roster.json"),
                &serde_json::to_string_pretty(&pre_roster).unwrap(),
            );

            // Run import #1.
            let rep1 = import_legacy_state_into_agent_tree(&fs, home, 1_000)
                .await
                .expect("import succeeds with zero loss");
            assert!(rep1.wrote_tree);
            let tree = AgentTree::load(&fs, home).await.expect("reload");

            // All 3 Sealed solo sessions MUST be Sealed + OwnerDevicesOnly!
            for (sid, expected_proj) in [
                ("sess-nested-fin", "finances"),
                ("sess-vault-key", "vault"),
                ("sess-vault-path", "vault"),
            ] {
                let node = tree
                    .get_by_session(&SessionId::from(sid))
                    .unwrap_or_else(|| panic!("missing solo session '{sid}'"));
                assert_eq!(
                    node.project.as_ref().map(ProjectSlug::as_str),
                    Some(expected_proj),
                    "wrong project for '{sid}'"
                );
                assert_eq!(
                    node.privacy,
                    PrivacyBoundary::Sealed,
                    "solo '{sid}' MUST be Sealed"
                );
                assert_eq!(
                    node.replication,
                    ReplicationScope::OwnerDevicesOnly,
                    "solo '{sid}' MUST be OwnerDevicesOnly"
                );
            }

            // Both 128-byte-prefix-colliding workers MUST be imported with distinct AgentIds!
            let w1 = tree
                .get_by_session(&SessionId::from("sess-long-w1"))
                .expect("worker-alpha imported");
            let w2 = tree
                .get_by_session(&SessionId::from("sess-long-w2"))
                .expect("worker-beta imported");
            assert_ne!(w1.id, w2.id);

            // Child of pre-existing custom-id coordinator MUST parent under `custom-coord`!
            let pre_child = tree
                .get_by_session(&SessionId::from("sess-pre-child"))
                .expect("new-child imported");
            assert_eq!(
                pre_child.parent_id.as_ref().map(AgentId::as_str),
                Some("custom-coord")
            );

            // Run import #2: strictly idempotent even with collided AgentIds!
            let rep2 = import_legacy_state_into_agent_tree(&fs, home, 2_000)
                .await
                .expect("second import");
            assert!(!rep2.wrote_tree);
            assert!(rep2.imported_swarm_members.is_empty());
            assert!(rep2.imported_solo_sessions.is_empty());
        });
    }
}
