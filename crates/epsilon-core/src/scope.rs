//! Recursive unified Scope Tree store, inheritable policy resolution, capability authorization,
//! and daemon-enforced causal provenance validation (`OPP-03`, `OPP-09`, `OPP-10`, `[D80]`,
//! `[D85]`, `PR-01`, `PR-08`, ADR 0021).
//!
//! Models `Mesh -> Project -> Swarm -> Agent` (and nested sub-`Agent`s) in one deterministic
//! `BTreeMap`-backed store persisted via [`WorkspaceFs`], avoiding `HashMap`, `HashSet`, and
//! ambient OS/wall-clock access (`PR-01`, ADR 0011).

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::fmt;

use epsilon_proto::{
    AgentKind, AgentRecord, AgentTreeNode, BootSkillSnapshot, CausalProvenance, MESH_COS_SCOPE_ID,
    ProjectSlug, ReflectionPolicy, ScopeId, ScopeKind, ScopeNode, ScopePolicy, SessionId,
    SessionMeta, SkillNamespace, SkillRef, SwarmId, WorkspaceMode,
};
use serde::{Deserialize, Serialize};

use crate::discovery::{join_posix_path, normalize_posix_path};
use crate::error::{CoreError, CoreResult};
use crate::seams::WorkspaceFs;
use crate::swarm::COORDINATOR_NAME;

/// Canonical root `ScopeId` for the local Personal Mesh (`OPP-03`, ADR 0021).
pub const DEFAULT_MESH_SCOPE_ID: &str = "mesh";

/// Reserved `ScopeId` prefix for Project/Area Chief of Staff scopes (`cos.<slug>`).
pub const PROJECT_COS_SCOPE_PREFIX: &str = "cos.";

/// Reserved `agent_id` prefix for Project/Area Chief of Staff agents (`cos/<slug>`).
pub const PROJECT_COS_AGENT_PREFIX: &str = "cos/";

/// Default maximum causal wake-up depth before failing closed (`PR-08`, proposed / TBD, measure first).
pub const DEFAULT_MAX_WAKE_DEPTH: u32 = 4;

/// Construct the canonical `ScopeId("cos.<slug>")` for a Project/Area CoS, failing closed on
/// invalid [`ProjectSlug`] (`PR-08`).
pub fn project_cos_scope_id(slug: &ProjectSlug) -> CoreResult<ScopeId> {
    ProjectSlug::parse(slug.as_str()).map_err(CoreError::InvalidEntry)?;
    ScopeId::new(format!("{PROJECT_COS_SCOPE_PREFIX}{}", slug.as_str()))
        .map_err(CoreError::InvalidEntry)
}

/// Construct the canonical `agent_id` (`"cos/<slug>"`) for a Project/Area CoS, failing closed on
/// invalid [`ProjectSlug`] (`PR-08`).
pub fn project_cos_agent_id(slug: &ProjectSlug) -> CoreResult<String> {
    ProjectSlug::parse(slug.as_str()).map_err(CoreError::InvalidEntry)?;
    Ok(format!("{PROJECT_COS_AGENT_PREFIX}{}", slug.as_str()))
}

/// Parse a `cos.<slug>` [`ScopeId`] back into its validated [`ProjectSlug`], returning `None` if
/// `scope_id` is not a valid Project/Area CoS scope identifier.
pub fn parse_project_cos_scope_id(scope_id: &ScopeId) -> Option<ProjectSlug> {
    let rest = scope_id.as_str().strip_prefix(PROJECT_COS_SCOPE_PREFIX)?;
    ProjectSlug::parse(rest).ok()
}

/// Return `true` iff `scope_id` identifies a Chief of Staff scope (`"user-agent"` or a valid
/// `"cos.<slug>"`).
pub fn is_cos_scope_id(scope_id: &ScopeId) -> bool {
    scope_id.as_str() == MESH_COS_SCOPE_ID || parse_project_cos_scope_id(scope_id).is_some()
}

/// Parse a `"cos/<slug>"` agent identifier back into its validated [`ProjectSlug`], returning
/// `None` if `agent_id` is not a valid Project/Area CoS agent identifier.
pub fn parse_project_cos_agent_id(agent_id: &str) -> Option<ProjectSlug> {
    let rest = agent_id.strip_prefix(PROJECT_COS_AGENT_PREFIX)?;
    ProjectSlug::parse(rest).ok()
}

/// Return `true` iff `agent_id` identifies a Chief of Staff agent (`"user-agent"` or a valid
/// `"cos/<slug>"`).
pub fn is_cos_agent_id(agent_id: &str) -> bool {
    agent_id == MESH_COS_SCOPE_ID || parse_project_cos_agent_id(agent_id).is_some()
}

/// Scope-derived authorization capability replacing hardcoded agent-name whitelists (`OPP-03`,
/// `PR-08`, ADR 0021).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ScopeCapability {
    /// Inspect status, boards, and budgets across all Projects in the Mesh.
    CrossProjectRead,
    /// Delegate tasks/handoffs across Projects/Swarms from Mesh scope.
    MeshDelegate,
    /// Write reflection synthesis artifacts / audit notes under an enabled `ReflectionPolicy`.
    ReflectionWrite,
    /// Subscribe to reactive Board wake-ups on a Scope's `ScopeSyncLog`.
    BoardSubscribe,
    /// Execute allowlisted `repo:` skills inside a non-Mesh scope.
    RepoSkillExecute,
}

impl ScopeCapability {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::CrossProjectRead => "cross_project_read",
            Self::MeshDelegate => "mesh_delegate",
            Self::ReflectionWrite => "reflection_write",
            Self::BoardSubscribe => "board_subscribe",
            Self::RepoSkillExecute => "repo_skill_execute",
        }
    }
}

impl fmt::Display for ScopeCapability {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Fail-closed check determining whether a `repo:` [`SkillRef`] is explicitly allowlisted by a
/// local `0600` [`ScopePolicy`] for `scope_kind` (`OPP-10`, `[D68]`, `PR-08`, ADR 0021).
///
/// Invariants:
/// - Always fails closed (`Err`) on malformed `SkillRef`.
/// - Always returns `Ok(false)` for non-`repo:` namespaces (use [`authorize_skill_ref`] for
///   namespace-aware authorization across `builtin:`/`global:`/`repo:`).
/// - Always rejects (`Ok(false)`) `repo:` skills on [`ScopeKind::Mesh`].
/// - Requires BOTH `policy.allow_repo_skills == Some(true)` AND an explicit exact entry
///   (`<name>` or `repo:<name>`, never a wildcard `*`) in `policy.allowed_repo_skills`.
pub fn is_repo_skill_allowlisted(
    policy: &ScopePolicy,
    skill: &SkillRef,
    scope_kind: ScopeKind,
) -> CoreResult<bool> {
    skill.validate().map_err(CoreError::InvalidEntry)?;
    if skill.namespace != SkillNamespace::Repo {
        return Ok(false);
    }
    if scope_kind == ScopeKind::Mesh {
        return Ok(false);
    }
    if policy.allow_repo_skills != Some(true) {
        return Ok(false);
    }
    let Some(allowed) = policy.allowed_repo_skills.as_ref() else {
        return Ok(false);
    };
    let qualified = skill.to_string();
    Ok(allowed
        .iter()
        .any(|entry| entry != "*" && (entry == &skill.name || entry == &qualified)))
}

/// Fail-closed authorization of a [`SkillRef`] for a scope, enforcing that `repo:` skills are
/// barred from [`ScopeKind::Mesh`] and from Board wake-up subscriptions and otherwise require
/// explicit local `0600` [`ScopePolicy`] allowlisting (`OPP-10`, `PR-08`, ADR 0021).
pub fn authorize_skill_ref(
    policy: &ScopePolicy,
    skill: &SkillRef,
    scope_kind: ScopeKind,
    is_board_wakeup: bool,
) -> CoreResult<()> {
    skill.validate().map_err(CoreError::InvalidEntry)?;
    if skill.namespace != SkillNamespace::Repo {
        return Ok(());
    }
    if is_board_wakeup {
        return Err(CoreError::InvalidState(format!(
            "repo skill '{skill}' is forbidden for reactive Board wake-up subscriptions"
        )));
    }
    if scope_kind == ScopeKind::Mesh {
        return Err(CoreError::InvalidState(format!(
            "repo skill '{skill}' is forbidden on Mesh scope"
        )));
    }
    if !is_repo_skill_allowlisted(policy, skill, scope_kind)? {
        return Err(CoreError::InvalidState(format!(
            "repo skill '{skill}' is not explicitly allowlisted in local ScopePolicy"
        )));
    }
    Ok(())
}

fn validate_trigger_id(label: &str, raw: &str) -> CoreResult<()> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || raw.len() > 256 || raw.bytes().any(|b| b == 0 || b.is_ascii_control())
    {
        return Err(CoreError::InvalidEntry(format!(
            "invalid {label} '{raw}': must be non-empty without NUL or control characters"
        )));
    }
    Ok(())
}

/// Validate and derive daemon-enforced [`CausalProvenance`] for an agent spawn or reactive Board
/// wake-up (`OPP-09`, `PR-08`, ADR 0021).
///
/// Enforces:
/// 1. Non-empty, control-free trigger identifiers.
/// 2. Cycle detection (`A -> B -> A` via [`CausalProvenance::has_cycle`] and parent-chain
///    integrity checks).
/// 3. Fail-closed depth cap: `next_depth > max_wake_depth` is rejected.
/// 4. Sticky `no_recurse_inherited`: once `true` on any ancestor, a child can never strip it even
///    by passing `requested_no_recurse = false`.
pub fn validate_spawn_provenance(
    parent: Option<&CausalProvenance>,
    trigger_op_id: &str,
    max_wake_depth: u32,
    requested_no_recurse: bool,
) -> CoreResult<CausalProvenance> {
    validate_trigger_id("trigger_op_id", trigger_op_id)?;

    match parent {
        None => Ok(CausalProvenance {
            root_trigger_id: trigger_op_id.to_owned(),
            causation_chain: Vec::new(),
            wake_depth: 0,
            no_recurse_inherited: requested_no_recurse,
            structural_chain: Vec::new(),
            bubble_hops: 0,
        }),
        Some(parent_prov) => {
            validate_trigger_id("parent.root_trigger_id", &parent_prov.root_trigger_id)?;
            let mut seen = BTreeSet::new();
            seen.insert(parent_prov.root_trigger_id.as_str());
            for entry in &parent_prov.causation_chain {
                validate_trigger_id("parent.causation_chain entry", entry)?;
                if !seen.insert(entry.as_str()) {
                    return Err(CoreError::InvalidState(format!(
                        "corrupt parent causal provenance: duplicate trigger '{entry}' in causation chain"
                    )));
                }
            }

            if parent_prov.has_cycle(trigger_op_id) {
                return Err(CoreError::InvalidState(format!(
                    "causal provenance cycle detected for trigger '{trigger_op_id}' (root '{}')",
                    parent_prov.root_trigger_id
                )));
            }

            let next_depth = parent_prov.wake_depth.checked_add(1).ok_or_else(|| {
                CoreError::InvalidState("causal wake_depth arithmetic overflow".to_owned())
            })?;
            if next_depth > max_wake_depth {
                return Err(CoreError::InvalidState(format!(
                    "causal wake depth {next_depth} exceeds max_wake_depth {max_wake_depth}"
                )));
            }

            Ok(parent_prov.child(trigger_op_id, requested_no_recurse))
        }
    }
}

/// Deterministic recursive Scope Tree store holding [`ScopeNode`]s, unified [`AgentRecord`]
/// descriptors, pinned [`BootSkillSnapshot`]s, and [`CausalProvenance`] (`OPP-03`, `PR-01`,
/// `PR-08`, ADR 0021).
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct ScopeStore {
    #[serde(default)]
    scopes: BTreeMap<ScopeId, ScopeNode>,
    #[serde(default)]
    agents: BTreeMap<String, AgentRecord>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    agent_scopes: BTreeMap<String, ScopeId>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    agent_boot_skills: BTreeMap<String, Vec<BootSkillSnapshot>>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    agent_provenance: BTreeMap<String, CausalProvenance>,
}

impl ScopeStore {
    /// Create an empty deterministic `ScopeStore`.
    pub fn new() -> Self {
        Self::default()
    }

    /// Canonical path to the persisted `ScopeStore` snapshot under `<home>/scopes/store.json`.
    pub fn store_path(home_dir: &str) -> String {
        join_posix_path(&normalize_posix_path(home_dir), "scopes/store.json")
    }

    /// Canonical private isolated workspace path `<home>/scopes/<scope_id>/workspace` after
    /// fail-closed validation of `scope_id` (`PR-08`).
    pub fn scope_workspace_dir(home_dir: &str, scope_id: &ScopeId) -> CoreResult<String> {
        if !ScopeId::is_valid(scope_id.as_str()) {
            return Err(CoreError::InvalidEntry(format!(
                "invalid scope_id '{}'",
                scope_id
            )));
        }
        Ok(join_posix_path(
            &normalize_posix_path(home_dir),
            &format!("scopes/{}/workspace", scope_id.as_str()),
        ))
    }

    /// Ensure the canonical root `"mesh"` [`ScopeNode`] exists, inserting it if absent.
    pub fn ensure_mesh_root(&mut self, created_at_ms: u64) -> &ScopeNode {
        let mesh_id = ScopeId::from(DEFAULT_MESH_SCOPE_ID);
        self.scopes
            .entry(mesh_id.clone())
            .or_insert_with(|| ScopeNode {
                scope_id: mesh_id,
                parent_id: None,
                kind: ScopeKind::Mesh,
                label: "Personal Mesh".to_owned(),
                policy: ScopePolicy::default(),
                workspace_mode: WorkspaceMode::None,
                pinned_node: None,
                created_at_ms,
            })
    }

    /// Insert or update a [`ScopeNode`], enforcing valid `ScopeId`s, valid hierarchy nesting,
    /// parent existence, and cycle-free ancestry fail-closed (`PR-08`).
    pub fn upsert_scope(&mut self, node: ScopeNode) -> CoreResult<()> {
        if !ScopeId::is_valid(node.scope_id.as_str()) {
            return Err(CoreError::InvalidEntry(format!(
                "invalid scope_id '{}'",
                node.scope_id
            )));
        }
        if node.label.trim().is_empty() {
            return Err(CoreError::InvalidEntry(format!(
                "scope '{}' label must not be empty",
                node.scope_id
            )));
        }

        self.validate_reserved_cos_scope(&node)?;

        if let Some(ref parent_id) = node.parent_id {
            if !ScopeId::is_valid(parent_id.as_str()) {
                return Err(CoreError::InvalidEntry(format!(
                    "invalid parent scope_id '{parent_id}'"
                )));
            }
            if parent_id == &node.scope_id {
                return Err(CoreError::InvalidState(format!(
                    "scope '{}' cannot be its own parent",
                    node.scope_id
                )));
            }
            let parent = self.scopes.get(parent_id).ok_or_else(|| {
                CoreError::NotFound(format!(
                    "parent scope '{parent_id}' not found for scope '{}'",
                    node.scope_id
                ))
            })?;
            validate_parent_child_kinds(parent.kind, node.kind, &node.scope_id, parent_id)?;

            // Walk upward from `parent_id` to guarantee inserting/updating `node` creates no cycle.
            let mut cursor = Some(parent_id.clone());
            let mut visited = BTreeSet::new();
            visited.insert(node.scope_id.clone());
            while let Some(curr) = cursor {
                if !visited.insert(curr.clone()) {
                    return Err(CoreError::InvalidState(format!(
                        "scope parent cycle detected involving '{}' and '{curr}'",
                        node.scope_id
                    )));
                }
                cursor = self.scopes.get(&curr).and_then(|s| s.parent_id.clone());
            }
        } else if node.kind == ScopeKind::Mesh {
            // Root Mesh scope always has `parent_id == None`.
        }

        // If updating an existing node's kind, ensure all existing direct children remain compatible
        // (including reserved `cos.*` children that strictly require a `ScopeKind::Project` parent).
        if let Some(existing) = self.scopes.get(&node.scope_id)
            && existing.kind != node.kind
        {
            for child in self.scopes.values() {
                if child.parent_id.as_ref() == Some(&node.scope_id) {
                    if child
                        .scope_id
                        .as_str()
                        .starts_with(PROJECT_COS_SCOPE_PREFIX)
                        && node.kind != ScopeKind::Project
                    {
                        return Err(CoreError::InvalidState(format!(
                            "cannot change scope '{}' kind from '{}' to '{}': reserved CoS child '{}' requires a 'project' parent",
                            node.scope_id, existing.kind, node.kind, child.scope_id
                        )));
                    }
                    validate_parent_child_kinds(
                        node.kind,
                        child.kind,
                        &child.scope_id,
                        &node.scope_id,
                    )?;
                }
            }
        }

        self.scopes.insert(node.scope_id.clone(), node);
        Ok(())
    }

    /// Reserve the `cos.*` namespace strictly for persistent `ScopeKind::Agent` CoS nodes
    /// directly parented under their matching `ScopeKind::Project` (`PR-08`).
    fn validate_reserved_cos_scope(&self, node: &ScopeNode) -> CoreResult<()> {
        if !node.scope_id.as_str().starts_with(PROJECT_COS_SCOPE_PREFIX) {
            return Ok(());
        }
        let slug = parse_project_cos_scope_id(&node.scope_id).ok_or_else(|| {
            CoreError::InvalidEntry(format!(
                "reserved 'cos.*' scope_id '{}' must match 'cos.<valid-project-slug>'",
                node.scope_id
            ))
        })?;
        if node.kind != ScopeKind::Agent {
            return Err(CoreError::InvalidState(format!(
                "reserved 'cos.*' scope '{}' must have kind 'agent', found '{}'",
                node.scope_id, node.kind
            )));
        }
        if node.policy.persistent != Some(true) {
            return Err(CoreError::InvalidState(format!(
                "reserved 'cos.*' scope '{}' must have policy.persistent = true",
                node.scope_id
            )));
        }
        let Some(ref parent_id) = node.parent_id else {
            return Err(CoreError::InvalidState(format!(
                "reserved 'cos.*' scope '{}' must be parented under Project scope '{}'",
                node.scope_id, slug
            )));
        };
        if parent_id.as_str() != slug.as_str() {
            return Err(CoreError::InvalidState(format!(
                "reserved 'cos.*' scope '{}' must be parented under matching Project scope '{}', not '{}'",
                node.scope_id, slug, parent_id
            )));
        }
        let parent = self.scopes.get(parent_id).ok_or_else(|| {
            CoreError::NotFound(format!(
                "parent Project scope '{parent_id}' not found for reserved CoS scope '{}'",
                node.scope_id
            ))
        })?;
        if parent.kind != ScopeKind::Project {
            return Err(CoreError::InvalidState(format!(
                "reserved 'cos.*' scope '{}' parent '{}' must have kind 'project', found '{}'",
                node.scope_id, parent_id, parent.kind
            )));
        }
        Ok(())
    }

    /// Look up a [`ScopeNode`] by [`ScopeId`].
    pub fn get_scope(&self, scope_id: &ScopeId) -> Option<&ScopeNode> {
        self.scopes.get(scope_id)
    }

    /// Remove a leaf [`ScopeNode`], failing closed if not found or if child scopes still exist.
    pub fn remove_scope(&mut self, scope_id: &ScopeId) -> CoreResult<ScopeNode> {
        if !self.scopes.contains_key(scope_id) {
            return Err(CoreError::NotFound(format!("scope '{scope_id}' not found")));
        }
        let child_ids: Vec<String> = self
            .scopes
            .values()
            .filter(|node| node.parent_id.as_ref() == Some(scope_id))
            .map(|node| node.scope_id.as_str().to_owned())
            .collect();
        if !child_ids.is_empty() {
            return Err(CoreError::InvalidState(format!(
                "cannot remove scope '{scope_id}': child scopes still exist ({})",
                child_ids.join(", ")
            )));
        }
        let removed = self
            .scopes
            .remove(scope_id)
            .ok_or_else(|| CoreError::NotFound(format!("scope '{scope_id}' not found")))?;
        self.agent_scopes.retain(|_, sid| sid != scope_id);
        Ok(removed)
    }

    /// List all [`ScopeNode`]s in deterministic sorted `ScopeId` order, optionally filtered by kind.
    pub fn list_scopes(&self, kind: Option<ScopeKind>) -> Vec<ScopeNode> {
        self.scopes
            .values()
            .filter(|node| kind.is_none_or(|k| node.kind == k))
            .cloned()
            .collect()
    }

    /// List direct children of `parent_id` in deterministic sorted `ScopeId` order.
    pub fn children_of(&self, parent_id: &ScopeId) -> Vec<ScopeNode> {
        self.scopes
            .values()
            .filter(|node| node.parent_id.as_ref() == Some(parent_id))
            .cloned()
            .collect()
    }

    /// Return the root-to-leaf ancestor chain `[root, ..., parent, scope]` for `scope_id`,
    /// failing closed on missing nodes, dangling parents, or parent cycles (`PR-08`).
    pub fn ancestors_of(&self, scope_id: &ScopeId) -> CoreResult<Vec<ScopeNode>> {
        if !ScopeId::is_valid(scope_id.as_str()) {
            return Err(CoreError::InvalidEntry(format!(
                "invalid scope_id '{scope_id}'"
            )));
        }
        let mut chain = Vec::new();
        let mut visited = BTreeSet::new();
        let mut cursor = Some(scope_id.clone());

        while let Some(curr) = cursor {
            if !visited.insert(curr.clone()) {
                return Err(CoreError::InvalidState(format!(
                    "scope parent cycle detected at '{curr}'"
                )));
            }
            let node = self.scopes.get(&curr).ok_or_else(|| {
                CoreError::NotFound(format!("scope '{curr}' not found in ancestor chain"))
            })?;
            cursor = node.parent_id.clone();
            chain.push(node.clone());
        }

        chain.reverse();
        Ok(chain)
    }

    /// Resolve effective [`ScopePolicy`] for `scope_id` by merging root->leaf overrides via
    /// [`ScopePolicy::merge_child`] (`PR-01`).
    pub fn effective_policy(&self, scope_id: &ScopeId) -> CoreResult<ScopePolicy> {
        let ancestors = self.ancestors_of(scope_id)?;
        let mut effective = ScopePolicy::default();
        for node in ancestors {
            effective = effective.merge_child(&node.policy);
        }
        Ok(effective)
    }

    /// Returns `true` when `scope_id` is a `Mesh` root or an `Agent` rooted directly under `Mesh`
    /// without any `Project` or `Swarm` ancestor.
    pub fn is_mesh_level_scope(&self, scope_id: &ScopeId) -> CoreResult<bool> {
        let ancestors = self.ancestors_of(scope_id)?;
        let Some(leaf) = ancestors.last() else {
            return Ok(false);
        };
        let has_project_or_swarm_ancestor = ancestors
            .iter()
            .any(|node| matches!(node.kind, ScopeKind::Project | ScopeKind::Swarm));
        if has_project_or_swarm_ancestor {
            return Ok(false);
        }
        match leaf.kind {
            ScopeKind::Mesh => Ok(true),
            ScopeKind::Agent => Ok(ancestors
                .first()
                .is_some_and(|root| root.kind == ScopeKind::Mesh)),
            ScopeKind::Project | ScopeKind::Swarm => Ok(false),
        }
    }

    /// Fail-closed Scope-capability authorization (`OPP-03`, `PR-08`, ADR 0021).
    ///
    /// Replaces hardcoded agent-name whitelists (`'chief-of-staff'`, `'self-reflect'`) with
    /// structural Scope tree ancestry and inheritable [`ScopePolicy`] checks.
    pub fn authorize_capability(&self, scope_id: &ScopeId, cap: ScopeCapability) -> CoreResult<()> {
        let ancestors = self.ancestors_of(scope_id)?;
        let leaf = ancestors
            .last()
            .ok_or_else(|| CoreError::NotFound(format!("scope '{scope_id}' not found")))?;
        let effective = self.effective_policy(scope_id)?;
        let is_mesh_level = self.is_mesh_level_scope(scope_id)?;

        match cap {
            ScopeCapability::CrossProjectRead => {
                if is_mesh_level {
                    Ok(())
                } else {
                    Err(CoreError::InvalidState(format!(
                        "scope '{scope_id}' (kind '{}') is not authorized for capability '{cap}': requires Mesh-level scope",
                        leaf.kind
                    )))
                }
            }
            ScopeCapability::MeshDelegate => {
                if is_mesh_level {
                    Ok(())
                } else {
                    Err(CoreError::InvalidState(format!(
                        "scope '{scope_id}' (kind '{}') is not authorized for capability '{cap}': requires Mesh-level scope",
                        leaf.kind
                    )))
                }
            }
            ScopeCapability::ReflectionWrite => match effective.reflection_policy {
                Some(ReflectionPolicy::OnAnomaly | ReflectionPolicy::Always) => Ok(()),
                Some(ReflectionPolicy::Off) | None => Err(CoreError::InvalidState(format!(
                    "scope '{scope_id}' is not authorized for capability '{cap}': effective reflection_policy is disabled or unset"
                ))),
            },
            ScopeCapability::BoardSubscribe => {
                if effective.max_wake_depth == Some(0) {
                    return Err(CoreError::InvalidState(format!(
                        "scope '{scope_id}' is not authorized for capability '{cap}': max_wake_depth is 0"
                    )));
                }
                Ok(())
            }
            ScopeCapability::RepoSkillExecute => {
                if leaf.kind == ScopeKind::Mesh || is_mesh_level {
                    return Err(CoreError::InvalidState(format!(
                        "scope '{scope_id}' is not authorized for capability '{cap}': repo skills are forbidden on Mesh scope"
                    )));
                }
                let has_allowlist = effective
                    .allowed_repo_skills
                    .as_ref()
                    .is_some_and(|set| set.iter().any(|entry| !entry.is_empty() && entry != "*"));
                if effective.allow_repo_skills == Some(true) && has_allowlist {
                    Ok(())
                } else {
                    Err(CoreError::InvalidState(format!(
                        "scope '{scope_id}' is not authorized for capability '{cap}': allow_repo_skills must be true with explicit non-wildcard allowlist"
                    )))
                }
            }
        }
    }

    /// Upsert a unified [`AgentRecord`] descriptor, enforcing non-empty IDs and cycle-free
    /// parent links fail-closed (`PR-08`).
    pub fn upsert_agent(&mut self, record: AgentRecord) -> CoreResult<()> {
        if record.agent_id.trim().is_empty() {
            return Err(CoreError::InvalidEntry(
                "agent_id must not be empty".to_owned(),
            ));
        }
        if record.session_id.as_str().trim().is_empty() {
            return Err(CoreError::InvalidEntry(format!(
                "agent '{}' session_id must not be empty",
                record.agent_id
            )));
        }
        if let Some(ref parent_raw) = record.parent {
            let normalized_parent = normalize_agent_parent(&record, parent_raw);
            if normalized_parent == record.agent_id {
                return Err(CoreError::InvalidState(format!(
                    "agent '{}' cannot be its own parent",
                    record.agent_id
                )));
            }
            // Walk existing parent links to reject cycles.
            let mut visited = BTreeSet::new();
            visited.insert(record.agent_id.clone());
            let mut cursor = Some(normalized_parent);
            while let Some(curr) = cursor {
                if !visited.insert(curr.clone()) {
                    return Err(CoreError::InvalidState(format!(
                        "agent parent cycle detected involving '{}' and '{curr}'",
                        record.agent_id
                    )));
                }
                cursor = self.agents.get(&curr).and_then(|parent_rec| {
                    parent_rec
                        .parent
                        .as_deref()
                        .map(|p| normalize_agent_parent(parent_rec, p))
                });
            }
        }

        self.agents.insert(record.agent_id.clone(), record);
        Ok(())
    }

    /// Remove an [`AgentRecord`] and its associated scope/skill/provenance metadata.
    pub fn remove_agent(&mut self, agent_id: &str) -> Option<AgentRecord> {
        self.agent_scopes.remove(agent_id);
        self.agent_boot_skills.remove(agent_id);
        self.agent_provenance.remove(agent_id);
        self.agents.remove(agent_id)
    }

    /// Look up an [`AgentRecord`] by canonical `agent_id`.
    pub fn get_agent(&self, agent_id: &str) -> Option<&AgentRecord> {
        self.agents.get(agent_id)
    }

    /// Look up an [`AgentRecord`] by [`SessionId`].
    pub fn get_agent_by_session(&self, session_id: &SessionId) -> Option<&AgentRecord> {
        self.agents
            .values()
            .find(|agent| &agent.session_id == session_id)
    }

    /// List all [`AgentRecord`] descriptors in canonical deterministic order (`PR-01`).
    pub fn list_agents(&self) -> Vec<AgentRecord> {
        let mut records: Vec<AgentRecord> = self.agents.values().cloned().collect();
        sort_agent_records(&mut records);
        records
    }

    /// Associate `agent_id` with a registered [`ScopeId`].
    pub fn set_agent_scope(
        &mut self,
        agent_id: impl Into<String>,
        scope_id: ScopeId,
    ) -> CoreResult<()> {
        if !self.scopes.contains_key(&scope_id) {
            return Err(CoreError::NotFound(format!("scope '{scope_id}' not found")));
        }
        self.agent_scopes.insert(agent_id.into(), scope_id);
        Ok(())
    }

    /// Look up the [`ScopeId`] associated with `agent_id`.
    pub fn agent_scope(&self, agent_id: &str) -> Option<&ScopeId> {
        self.agent_scopes.get(agent_id)
    }

    /// Pin validated [`BootSkillSnapshot`]s for `agent_id`.
    pub fn set_agent_boot_skills(
        &mut self,
        agent_id: impl Into<String>,
        snapshots: Vec<BootSkillSnapshot>,
    ) -> CoreResult<()> {
        for snap in &snapshots {
            snap.validate().map_err(CoreError::InvalidEntry)?;
        }
        let key = agent_id.into();
        if snapshots.is_empty() {
            self.agent_boot_skills.remove(&key);
        } else {
            self.agent_boot_skills.insert(key, snapshots);
        }
        Ok(())
    }

    /// Return the pinned [`BootSkillSnapshot`]s for `agent_id`.
    pub fn agent_boot_skills(&self, agent_id: &str) -> &[BootSkillSnapshot] {
        self.agent_boot_skills
            .get(agent_id)
            .map(Vec::as_slice)
            .unwrap_or(&[])
    }

    /// Record daemon-enforced [`CausalProvenance`] for `agent_id`.
    pub fn set_agent_provenance(
        &mut self,
        agent_id: impl Into<String>,
        provenance: CausalProvenance,
    ) {
        self.agent_provenance.insert(agent_id.into(), provenance);
    }

    /// Look up the [`CausalProvenance`] recorded for `agent_id`.
    pub fn agent_provenance(&self, agent_id: &str) -> Option<&CausalProvenance> {
        self.agent_provenance.get(agent_id)
    }

    /// Build a deterministic hierarchical [`AgentTreeNode`] projection across all stored agents,
    /// optionally scoped to one `swarm_filter` (`PR-01`, ADR 0020, ADR 0021).
    pub fn build_agent_tree(&self, swarm_filter: Option<&SwarmId>) -> Vec<AgentTreeNode> {
        build_agent_tree_from_records(self.list_agents(), swarm_filter)
    }

    /// Validate full store integrity (valid IDs, cycle-free scope ancestry, valid boot skill
    /// snapshots) fail-closed (`PR-08`).
    pub fn validate(&self) -> CoreResult<()> {
        for (key, node) in &self.scopes {
            if key != &node.scope_id {
                return Err(CoreError::InvalidEntry(format!(
                    "scope map key '{key}' does not match node.scope_id '{}'",
                    node.scope_id
                )));
            }
            if !ScopeId::is_valid(node.scope_id.as_str()) {
                return Err(CoreError::InvalidEntry(format!(
                    "invalid scope_id '{}'",
                    node.scope_id
                )));
            }
            if node.label.trim().is_empty() {
                return Err(CoreError::InvalidEntry(format!(
                    "scope '{}' label must not be empty",
                    node.scope_id
                )));
            }
            self.validate_reserved_cos_scope(node)?;
            if let Some(ref parent_id) = node.parent_id {
                let parent = self.scopes.get(parent_id).ok_or_else(|| {
                    CoreError::InvalidState(format!(
                        "scope '{}' references missing parent '{parent_id}'",
                        node.scope_id
                    ))
                })?;
                validate_parent_child_kinds(parent.kind, node.kind, &node.scope_id, parent_id)?;
            }
            let _ = self.ancestors_of(&node.scope_id)?;
        }
        for (agent_id, snaps) in &self.agent_boot_skills {
            for snap in snaps {
                snap.validate().map_err(|err| {
                    CoreError::InvalidEntry(format!(
                        "invalid boot skill snapshot for agent '{agent_id}': {err}"
                    ))
                })?;
            }
        }
        for (agent_id, scope_id) in &self.agent_scopes {
            if !self.scopes.contains_key(scope_id) {
                return Err(CoreError::InvalidState(format!(
                    "agent '{agent_id}' references missing scope '{scope_id}'"
                )));
            }
        }
        Ok(())
    }

    /// Persist this `ScopeStore` deterministically through [`WorkspaceFs`] as sorted JSON (`PR-01`).
    pub async fn save<F: WorkspaceFs + ?Sized>(&self, fs: &F, path: &str) -> CoreResult<()> {
        self.validate()?;
        let norm_path = normalize_posix_path(path);
        if let Some((parent, _)) = norm_path.rsplit_once('/')
            && !parent.is_empty()
        {
            fs.create_dir_all(parent).await?;
        }
        let json = serde_json::to_string_pretty(self)
            .map_err(|err| CoreError::InvalidEntry(format!("serialize ScopeStore: {err}")))?;
        fs.write_bytes(&norm_path, json.as_bytes()).await
    }

    /// Load and validate a persisted `ScopeStore` through [`WorkspaceFs`], failing closed on
    /// corruption, invalid IDs, dangling parents, or cycles (`PR-08`).
    pub async fn load<F: WorkspaceFs + ?Sized>(fs: &F, path: &str) -> CoreResult<Self> {
        let norm_path = normalize_posix_path(path);
        let raw = fs.read_to_string(&norm_path).await?;
        let store: Self = serde_json::from_str(&raw).map_err(|err| {
            CoreError::InvalidEntry(format!("corrupt ScopeStore '{norm_path}': {err}"))
        })?;
        store.validate()?;
        Ok(store)
    }

    /// Load a persisted `ScopeStore` if present, or return a fresh empty `ScopeStore` if the file
    /// does not exist yet.
    pub async fn load_or_new<F: WorkspaceFs + ?Sized>(fs: &F, path: &str) -> CoreResult<Self> {
        let norm_path = normalize_posix_path(path);
        if !fs.exists(&norm_path).await? {
            return Ok(Self::new());
        }
        Self::load(fs, &norm_path).await
    }
}

fn validate_parent_child_kinds(
    parent_kind: ScopeKind,
    child_kind: ScopeKind,
    child_id: &ScopeId,
    parent_id: &ScopeId,
) -> CoreResult<()> {
    let allowed = match child_kind {
        ScopeKind::Mesh => false,
        ScopeKind::Project => matches!(parent_kind, ScopeKind::Mesh),
        ScopeKind::Swarm => matches!(parent_kind, ScopeKind::Mesh | ScopeKind::Project),
        ScopeKind::Agent => matches!(
            parent_kind,
            ScopeKind::Mesh | ScopeKind::Project | ScopeKind::Swarm | ScopeKind::Agent
        ),
    };
    if !allowed {
        return Err(CoreError::InvalidState(format!(
            "invalid scope hierarchy: '{child_id}' (kind '{child_kind}') cannot be parented under '{parent_id}' (kind '{parent_kind}')"
        )));
    }
    Ok(())
}

fn normalize_agent_parent(record: &AgentRecord, raw_parent: &str) -> String {
    if let Some(ref swarm_id) = record.swarm_id {
        let prefix = format!("{swarm_id}/");
        if raw_parent.starts_with(&prefix) {
            raw_parent.to_owned()
        } else {
            format!("{prefix}{raw_parent}")
        }
    } else {
        raw_parent.to_owned()
    }
}

/// Canonical deterministic sort for unified [`AgentRecord`] slices (`PR-01`).
pub fn sort_agent_records(agents: &mut [AgentRecord]) {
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

/// Build a deterministic [`AgentTreeNode`] forest from unified [`AgentRecord`] descriptors
/// (`PR-01`, ADR 0020, ADR 0021).
pub fn build_agent_tree_from_records(
    agents: Vec<AgentRecord>,
    swarm_filter: Option<&SwarmId>,
) -> Vec<AgentTreeNode> {
    let mut user_agents: BTreeMap<String, AgentRecord> = BTreeMap::new();
    let mut swarms: BTreeMap<SwarmId, BTreeMap<String, AgentRecord>> = BTreeMap::new();
    let mut solos: BTreeMap<String, AgentRecord> = BTreeMap::new();

    for agent in agents {
        match agent.kind {
            AgentKind::UserAgent => {
                if swarm_filter.is_none() {
                    user_agents.insert(agent.agent_id.clone(), agent);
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

    for ua in user_agents.into_values() {
        roots.push(AgentTreeNode {
            agent: ua,
            children: Vec::new(),
        });
    }

    for (swarm_id, members) in swarms {
        roots.extend(build_swarm_tree_roots(&swarm_id, &members));
    }

    roots.extend(build_nested_solo_roots(&solos));

    roots
}

fn build_nested_solo_roots(solos: &BTreeMap<String, AgentRecord>) -> Vec<AgentTreeNode> {
    let mut children_by_parent: BTreeMap<String, Vec<String>> = BTreeMap::new();
    let mut root_ids: Vec<String> = Vec::new();

    for (id, record) in solos {
        let valid_parent = record.parent.as_deref().and_then(|parent_id| {
            if parent_id != id.as_str() && solos.contains_key(parent_id) {
                Some(parent_id.to_owned())
            } else {
                None
            }
        });
        match valid_parent {
            Some(parent_id) => children_by_parent
                .entry(parent_id)
                .or_default()
                .push(id.clone()),
            None => root_ids.push(id.clone()),
        }
    }

    let mut visited = BTreeSet::new();
    let mut roots = Vec::new();
    for root_id in root_ids {
        if let Some(node) =
            build_generic_subtree(&root_id, solos, &children_by_parent, &mut visited)
        {
            roots.push(node);
        }
    }
    for id in solos.keys() {
        if !visited.contains(id)
            && let Some(node) = build_generic_subtree(id, solos, &children_by_parent, &mut visited)
        {
            roots.push(node);
        }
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
            build_generic_subtree(&root_name, members, &children_by_parent, &mut visited)
        {
            swarm_roots.push(node);
        }
    }

    // Cycle-safe fallback: attach any members stuck in a pure parent cycle so none are dropped.
    for name in members.keys() {
        if !visited.contains(name)
            && let Some(node) =
                build_generic_subtree(name, members, &children_by_parent, &mut visited)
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

fn build_generic_subtree(
    key: &str,
    records: &BTreeMap<String, AgentRecord>,
    children_by_parent: &BTreeMap<String, Vec<String>>,
    visited: &mut BTreeSet<String>,
) -> Option<AgentTreeNode> {
    if !visited.insert(key.to_owned()) {
        return None;
    }
    let agent = records.get(key)?.clone();
    let mut children = Vec::new();
    if let Some(child_keys) = children_by_parent.get(key) {
        for child_key in child_keys {
            if let Some(child_node) =
                build_generic_subtree(child_key, records, children_by_parent, visited)
            {
                children.push(child_node);
            }
        }
    }
    Some(AgentTreeNode { agent, children })
}

/// Hard cap on archived terminal sessions in [`CausalProvenanceRegistry`] (`PR-08`, `F2-C4`).
pub const MAX_TRACKED_PROVENANCE_SESSIONS: usize = 2048;

/// Returns `true` when `provenance` represents an active causal ancestor rather than an empty
/// default [`CausalProvenance`].
pub fn is_active_provenance(provenance: &CausalProvenance) -> bool {
    !provenance.root_trigger_id.is_empty()
        || !provenance.causation_chain.is_empty()
        || provenance.wake_depth > 0
        || provenance.no_recurse_inherited
}

/// Build a `PR-02` compatibility [`CausalProvenance`] for sessions persisted with
/// `SessionMeta.is_reflector == true` (`PR-02`, `PR-08`).
pub fn legacy_no_recurse_provenance(session_id: &SessionId) -> CausalProvenance {
    let root = format!("legacy_reflector_{}", session_id.as_str());
    CausalProvenance {
        root_trigger_id: root.clone(),
        causation_chain: vec![
            root,
            crate::reflection::BUILTIN_SELF_REFLECT_SKILL_REF.to_owned(),
        ],
        wake_depth: 1,
        no_recurse_inherited: true,
        structural_chain: Vec::new(),
        bubble_hops: 0,
    }
}

/// Derive server-side child [`CausalProvenance`] from an optional parent provenance without ever
/// weakening `no_recurse_inherited`, `causation_chain`, or `wake_depth` (`OPP-09`, `PR-08`).
pub fn inherit_child_session_provenance(
    parent: Option<&CausalProvenance>,
    child_trigger_id: &str,
    client_requested_no_recurse: bool,
) -> CausalProvenance {
    let trigger = if child_trigger_id.trim().is_empty() {
        "child_spawn"
    } else {
        child_trigger_id.trim()
    };
    match parent.filter(|p| is_active_provenance(p)) {
        None => CausalProvenance {
            root_trigger_id: trigger.to_owned(),
            causation_chain: vec![trigger.to_owned()],
            wake_depth: 0,
            no_recurse_inherited: client_requested_no_recurse,
            structural_chain: Vec::new(),
            bubble_hops: 0,
        },
        Some(p) => p.child(trigger, client_requested_no_recurse),
    }
}

/// Split deterministic daemon-side registry mapping `SessionId -> CausalProvenance`
/// (`OPP-09`, `PR-01`, `PR-08`, `F2-C4`):
/// - `active_sessions`: non-evicting while non-terminal.
/// - `archived_terminal_sessions`: FIFO-bounded at [`MAX_TRACKED_PROVENANCE_SESSIONS`].
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct CausalProvenanceRegistry {
    #[serde(default)]
    pub active_sessions: BTreeMap<SessionId, CausalProvenance>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub archived_terminal_sessions: BTreeMap<SessionId, CausalProvenance>,
    #[serde(default, skip_serializing_if = "VecDeque::is_empty")]
    pub archived_order: VecDeque<SessionId>,
}

impl CausalProvenanceRegistry {
    pub fn get(&self, session_id: &SessionId) -> Option<&CausalProvenance> {
        self.active_sessions
            .get(session_id)
            .or_else(|| self.archived_terminal_sessions.get(session_id))
    }

    pub fn register(&mut self, session_id: SessionId, mut provenance: CausalProvenance) {
        if let Some(existing) = self
            .active_sessions
            .get(&session_id)
            .or_else(|| self.archived_terminal_sessions.get(&session_id))
        {
            provenance.no_recurse_inherited =
                existing.no_recurse_inherited || provenance.no_recurse_inherited;
            provenance.wake_depth = existing.wake_depth.max(provenance.wake_depth);
            provenance.bubble_hops = existing.bubble_hops.max(provenance.bubble_hops);
            if provenance.structural_chain.len() < existing.structural_chain.len() {
                provenance.structural_chain = existing.structural_chain.clone();
            }
        }
        self.archived_terminal_sessions.remove(&session_id);
        self.active_sessions.insert(session_id, provenance);
    }

    pub fn mark_session_terminal(&mut self, session_id: &SessionId) {
        if let Some(prov) = self.active_sessions.remove(session_id) {
            if !self.archived_terminal_sessions.contains_key(session_id) {
                self.archived_order.push_back(session_id.clone());
            }
            self.archived_terminal_sessions
                .insert(session_id.clone(), prov);
            while self.archived_terminal_sessions.len() > MAX_TRACKED_PROVENANCE_SESSIONS {
                if let Some(oldest) = self.archived_order.pop_front() {
                    self.archived_terminal_sessions.remove(&oldest);
                } else {
                    break;
                }
            }
        }
    }

    pub fn register_child_from_parent(
        &mut self,
        parent_session_id: &SessionId,
        child_session_id: SessionId,
        child_trigger_id: &str,
        client_requested_no_recurse: bool,
    ) -> CausalProvenance {
        let parent_prov = self.get(parent_session_id).cloned();
        let child_prov = inherit_child_session_provenance(
            parent_prov.as_ref(),
            child_trigger_id,
            client_requested_no_recurse,
        );
        self.register(child_session_id, child_prov.clone());
        child_prov
    }

    pub fn resolve_for_session_meta(&self, meta: &SessionMeta) -> Option<CausalProvenance> {
        if let Some(prov) = self.get(&meta.session_id) {
            return Some(prov.clone());
        }
        if meta.is_reflector {
            return Some(legacy_no_recurse_provenance(&meta.session_id));
        }
        None
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Mutex;

    use async_trait::async_trait;
    use epsilon_proto::{AgentLifecycleState, ModelConfig, ProjectSlug};

    use super::*;

    #[derive(Default)]
    struct MemFs {
        files: Mutex<BTreeMap<String, Vec<u8>>>,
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
            Ok(self
                .files
                .lock()
                .expect("lock")
                .contains_key(&normalize_posix_path(path)))
        }

        async fn list_dir(&self, _path: &str) -> CoreResult<Vec<String>> {
            Ok(Vec::new())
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

    fn make_scope(
        id: &str,
        parent: Option<&str>,
        kind: ScopeKind,
        policy: ScopePolicy,
    ) -> ScopeNode {
        ScopeNode {
            scope_id: ScopeId::new(id).expect("valid scope id"),
            parent_id: parent.map(|p| ScopeId::new(p).expect("valid parent id")),
            kind,
            label: format!("Scope {id}"),
            policy,
            workspace_mode: WorkspaceMode::Inherit,
            pinned_node: None,
            created_at_ms: 100,
        }
    }

    #[test]
    fn scope_store_inherits_policy_root_to_leaf_and_rejects_cycles() {
        let mut store = ScopeStore::new();
        let mut mesh_allowed = BTreeSet::new();
        mesh_allowed.insert("lint".to_owned());

        store
            .upsert_scope(make_scope(
                "mesh",
                None,
                ScopeKind::Mesh,
                ScopePolicy {
                    default_model: Some(ModelConfig::new("gemini-4-neon")),
                    max_wake_depth: Some(4),
                    reflection_policy: Some(ReflectionPolicy::OnAnomaly),
                    allow_repo_skills: Some(false),
                    allowed_repo_skills: Some(mesh_allowed),
                    ..ScopePolicy::default()
                },
            ))
            .expect("insert mesh");

        store
            .upsert_scope(make_scope(
                "proj-a",
                Some("mesh"),
                ScopeKind::Project,
                ScopePolicy {
                    allow_repo_skills: Some(true),
                    max_wake_depth: Some(3),
                    ..ScopePolicy::default()
                },
            ))
            .expect("insert project");

        store
            .upsert_scope(make_scope(
                "sw-1",
                Some("proj-a"),
                ScopeKind::Swarm,
                ScopePolicy {
                    reflection_policy: Some(ReflectionPolicy::Always),
                    ..ScopePolicy::default()
                },
            ))
            .expect("insert swarm");

        store
            .upsert_scope(make_scope(
                "agent-1",
                Some("sw-1"),
                ScopeKind::Agent,
                ScopePolicy::default(),
            ))
            .expect("insert agent-1");

        store
            .upsert_scope(make_scope(
                "agent-2",
                Some("agent-1"),
                ScopeKind::Agent,
                ScopePolicy {
                    max_wake_depth: Some(2),
                    ..ScopePolicy::default()
                },
            ))
            .expect("insert nested sub-agent");

        let ancestors: Vec<String> = store
            .ancestors_of(&ScopeId::from("agent-2"))
            .expect("ancestors")
            .into_iter()
            .map(|n| n.scope_id.0)
            .collect();
        assert_eq!(
            ancestors,
            vec!["mesh", "proj-a", "sw-1", "agent-1", "agent-2"]
        );

        let eff = store
            .effective_policy(&ScopeId::from("agent-2"))
            .expect("effective policy");
        assert_eq!(eff.default_model, Some(ModelConfig::new("gemini-4-neon")));
        assert_eq!(eff.max_wake_depth, Some(2));
        assert_eq!(eff.reflection_policy, Some(ReflectionPolicy::Always));
        assert_eq!(eff.allow_repo_skills, Some(true));

        // Reject self-parent and indirect cycle (`agent-1 -> agent-2 -> agent-1`).
        assert!(
            store
                .upsert_scope(make_scope(
                    "agent-1",
                    Some("agent-1"),
                    ScopeKind::Agent,
                    ScopePolicy::default()
                ))
                .is_err()
        );
        assert!(
            store
                .upsert_scope(make_scope(
                    "agent-1",
                    Some("agent-2"),
                    ScopeKind::Agent,
                    ScopePolicy::default()
                ))
                .is_err()
        );

        // Reject removing non-leaf scope.
        assert!(store.remove_scope(&ScopeId::from("agent-1")).is_err());
        // Removing leaf works.
        assert_eq!(
            store
                .remove_scope(&ScopeId::from("agent-2"))
                .expect("remove leaf")
                .scope_id
                .as_str(),
            "agent-2"
        );
    }

    #[test]
    fn scope_capability_authorization_is_fail_closed_and_name_agnostic() {
        let mut store = ScopeStore::new();
        store.ensure_mesh_root(10);

        // Mesh-level agent with arbitrary name (NOT hardcoded 'chief-of-staff').
        store
            .upsert_scope(make_scope(
                "ops-coordinator",
                Some("mesh"),
                ScopeKind::Agent,
                ScopePolicy {
                    reflection_policy: Some(ReflectionPolicy::OnAnomaly),
                    allow_repo_skills: Some(true),
                    allowed_repo_skills: Some(BTreeSet::from(["lint".to_owned()])),
                    ..ScopePolicy::default()
                },
            ))
            .expect("insert mesh agent");

        // Project-scoped agent with repo skills allowlisted.
        store
            .upsert_scope(make_scope(
                "proj-epsilon",
                Some("mesh"),
                ScopeKind::Project,
                ScopePolicy {
                    allow_repo_skills: Some(true),
                    allowed_repo_skills: Some(BTreeSet::from(["lint".to_owned()])),
                    reflection_policy: Some(ReflectionPolicy::Off),
                    ..ScopePolicy::default()
                },
            ))
            .expect("insert project");
        store
            .upsert_scope(make_scope(
                "proj-worker",
                Some("proj-epsilon"),
                ScopeKind::Agent,
                ScopePolicy::default(),
            ))
            .expect("insert proj worker");

        let ops_id = ScopeId::from("ops-coordinator");
        let worker_id = ScopeId::from("proj-worker");

        // Mesh-level agent gets CrossProjectRead, MeshDelegate, ReflectionWrite, BoardSubscribe,
        // but NEVER RepoSkillExecute!
        assert!(
            store
                .authorize_capability(&ops_id, ScopeCapability::CrossProjectRead)
                .is_ok()
        );
        assert!(
            store
                .authorize_capability(&ops_id, ScopeCapability::MeshDelegate)
                .is_ok()
        );
        assert!(
            store
                .authorize_capability(&ops_id, ScopeCapability::ReflectionWrite)
                .is_ok()
        );
        assert!(
            store
                .authorize_capability(&ops_id, ScopeCapability::BoardSubscribe)
                .is_ok()
        );
        assert!(
            store
                .authorize_capability(&ops_id, ScopeCapability::RepoSkillExecute)
                .is_err()
        );

        // Project-scoped agent gets RepoSkillExecute + BoardSubscribe, but NEVER CrossProjectRead,
        // MeshDelegate, or ReflectionWrite (disabled by policy).
        assert!(
            store
                .authorize_capability(&worker_id, ScopeCapability::CrossProjectRead)
                .is_err()
        );
        assert!(
            store
                .authorize_capability(&worker_id, ScopeCapability::MeshDelegate)
                .is_err()
        );
        assert!(
            store
                .authorize_capability(&worker_id, ScopeCapability::ReflectionWrite)
                .is_err()
        );
        assert!(
            store
                .authorize_capability(&worker_id, ScopeCapability::BoardSubscribe)
                .is_ok()
        );
        assert!(
            store
                .authorize_capability(&worker_id, ScopeCapability::RepoSkillExecute)
                .is_ok()
        );
    }

    #[test]
    fn repo_skill_allowlist_and_board_wakeup_rejection_fail_closed() {
        let repo_lint: SkillRef = "repo:lint".parse().unwrap();
        let repo_evil: SkillRef = "repo:evil".parse().unwrap();
        let builtin_cos: SkillRef = "builtin:chief-of-staff".parse().unwrap();

        let policy = ScopePolicy {
            allow_repo_skills: Some(true),
            allowed_repo_skills: Some(BTreeSet::from(["lint".to_owned(), "*".to_owned()])),
            ..ScopePolicy::default()
        };

        // Mesh scope ALWAYS rejects repo: skills even if allowlisted.
        assert!(!is_repo_skill_allowlisted(&policy, &repo_lint, ScopeKind::Mesh).unwrap());
        assert!(authorize_skill_ref(&policy, &repo_lint, ScopeKind::Mesh, false).is_err());

        // Board wake-ups ALWAYS reject repo: skills.
        assert!(authorize_skill_ref(&policy, &repo_lint, ScopeKind::Agent, true).is_err());

        // Exact allowlisted repo skill succeeds on non-Mesh, non-board-wakeup; wildcard `*` never matches `evil`.
        assert!(is_repo_skill_allowlisted(&policy, &repo_lint, ScopeKind::Agent).unwrap());
        assert!(authorize_skill_ref(&policy, &repo_lint, ScopeKind::Agent, false).is_ok());
        assert!(!is_repo_skill_allowlisted(&policy, &repo_evil, ScopeKind::Agent).unwrap());
        assert!(authorize_skill_ref(&policy, &repo_evil, ScopeKind::Agent, false).is_err());

        // Builtin skills allowed everywhere including Mesh and Board wake-ups.
        assert!(authorize_skill_ref(&policy, &builtin_cos, ScopeKind::Mesh, true).is_ok());

        // Disabled `allow_repo_skills` fails closed even with populated allowlist.
        let disabled = ScopePolicy {
            allow_repo_skills: Some(false),
            allowed_repo_skills: Some(BTreeSet::from(["lint".to_owned()])),
            ..ScopePolicy::default()
        };
        assert!(!is_repo_skill_allowlisted(&disabled, &repo_lint, ScopeKind::Agent).unwrap());
    }

    #[test]
    fn validate_spawn_provenance_enforces_sticky_no_recurse_cycles_and_depth_cap() {
        let root = validate_spawn_provenance(None, "op-root", DEFAULT_MAX_WAKE_DEPTH, false)
            .expect("root provenance");
        assert_eq!(root.wake_depth, 0);
        assert!(!root.no_recurse_inherited);

        let child1 = validate_spawn_provenance(Some(&root), "op-a", 2, true).expect("depth 1");
        assert_eq!(child1.wake_depth, 1);
        assert!(child1.no_recurse_inherited);

        // Child attempts to strip `no_recurse` by passing `false` -> sticky bit stays `true`!
        let child2 = validate_spawn_provenance(Some(&child1), "op-b", 2, false).expect("depth 2");
        assert_eq!(child2.wake_depth, 2);
        assert!(child2.no_recurse_inherited);

        // Depth 3 > max_wake_depth 2 fails closed.
        let depth_err = validate_spawn_provenance(Some(&child2), "op-c", 2, false)
            .expect_err("depth overflow must fail closed");
        assert!(depth_err.to_string().contains("max_wake_depth"));

        // Cycle A -> B -> A fails closed even when depth cap permits.
        let cyc_err = validate_spawn_provenance(Some(&child2), "op-a", 10, false)
            .expect_err("cycle must fail closed");
        assert!(cyc_err.to_string().contains("cycle"));

        // Cycle back to root fails closed.
        assert!(validate_spawn_provenance(Some(&child1), "op-root", 10, false).is_err());
    }

    #[test]
    fn scope_store_persists_and_reloads_deterministically_via_workspace_fs() {
        futures::executor::block_on(async {
            let fs = MemFs::default();
            let mut store = ScopeStore::new();
            store.ensure_mesh_root(100);
            store
                .upsert_scope(make_scope(
                    "proj-1",
                    Some("mesh"),
                    ScopeKind::Project,
                    ScopePolicy::default(),
                ))
                .unwrap();
            store
                .upsert_agent(AgentRecord {
                    agent_id: "sess-1".to_owned(),
                    session_id: SessionId::from("sess-1"),
                    kind: AgentKind::Solo,
                    name: "worker".to_owned(),
                    state: AgentLifecycleState::Idle,
                    model: ModelConfig::new("gemini-4-neon"),
                    workspace_path: "/ws".to_owned(),
                    workspace_mode: Some(WorkspaceMode::Isolated),
                    branch: None,
                    project: Some(ProjectSlug::from("proj-1")),
                    swarm_id: None,
                    host_peer: None,
                    parent: None,
                    depth: 0,
                    epoch: None,
                    created_at_ms: 100,
                })
                .unwrap();
            store
                .set_agent_scope("sess-1", ScopeId::from("proj-1"))
                .unwrap();

            let path = ScopeStore::store_path("/home/test/.epsilon");
            store.save(&fs, &path).await.expect("save");
            let loaded = ScopeStore::load(&fs, &path).await.expect("load");
            assert_eq!(loaded, store);
            assert_eq!(loaded.build_agent_tree(None).len(), 1);
        });
    }

    #[test]
    fn reserved_project_cos_namespace_enforces_ancestry_kind_persistence_and_capabilities() {
        let slug = ProjectSlug::parse("lovable").unwrap();
        let cos_scope = project_cos_scope_id(&slug).expect("cos scope");
        assert_eq!(cos_scope.as_str(), "cos.lovable");
        assert_eq!(project_cos_agent_id(&slug).unwrap(), "cos/lovable");
        assert_eq!(parse_project_cos_scope_id(&cos_scope), Some(slug.clone()));
        assert!(is_cos_scope_id(&cos_scope));
        assert!(is_cos_scope_id(&ScopeId::from("user-agent")));
        assert!(!is_cos_scope_id(&ScopeId::from("lovable")));
        assert!(project_cos_scope_id(&ProjectSlug::from("../evil")).is_err());

        let mut store = ScopeStore::new();
        store.ensure_mesh_root(10);
        store
            .upsert_scope(ScopeNode {
                scope_id: ScopeId::from("lovable"),
                parent_id: Some(ScopeId::from(DEFAULT_MESH_SCOPE_ID)),
                kind: ScopeKind::Project,
                label: "Lovable".to_owned(),
                policy: ScopePolicy::default(),
                workspace_mode: WorkspaceMode::Inherit,
                pinned_node: None,
                created_at_ms: 20,
            })
            .unwrap();
        store
            .upsert_scope(ScopeNode {
                scope_id: ScopeId::from("other"),
                parent_id: Some(ScopeId::from(DEFAULT_MESH_SCOPE_ID)),
                kind: ScopeKind::Project,
                label: "Other".to_owned(),
                policy: ScopePolicy::default(),
                workspace_mode: WorkspaceMode::Inherit,
                pinned_node: None,
                created_at_ms: 20,
            })
            .unwrap();

        // Valid persistent Project CoS under matching Project succeeds.
        store
            .upsert_scope(ScopeNode {
                scope_id: cos_scope.clone(),
                parent_id: Some(ScopeId::from("lovable")),
                kind: ScopeKind::Agent,
                label: "Lovable CoS".to_owned(),
                policy: ScopePolicy {
                    persistent: Some(true),
                    allow_repo_skills: Some(false),
                    ..ScopePolicy::default()
                },
                workspace_mode: WorkspaceMode::Isolated,
                pinned_node: None,
                created_at_ms: 30,
            })
            .expect("valid project cos scope");

        // Project CoS MUST NOT possess Mesh-level cross-project capabilities.
        assert!(!store.is_mesh_level_scope(&cos_scope).unwrap());
        assert!(
            store
                .authorize_capability(&cos_scope, ScopeCapability::CrossProjectRead)
                .is_err()
        );
        assert!(
            store
                .authorize_capability(&cos_scope, ScopeCapability::MeshDelegate)
                .is_err()
        );

        // Malformed cos.* suffix rejected fail-closed.
        assert!(
            store
                .upsert_scope(ScopeNode {
                    scope_id: ScopeId::from("cos.bad.nested"),
                    parent_id: Some(ScopeId::from("lovable")),
                    kind: ScopeKind::Agent,
                    label: "Bad".to_owned(),
                    policy: ScopePolicy {
                        persistent: Some(true),
                        ..ScopePolicy::default()
                    },
                    workspace_mode: WorkspaceMode::Isolated,
                    pinned_node: None,
                    created_at_ms: 31,
                })
                .is_err()
        );

        // Non-Agent kind claiming cos.* rejected fail-closed.
        assert!(
            store
                .upsert_scope(ScopeNode {
                    scope_id: ScopeId::from("cos.other"),
                    parent_id: Some(ScopeId::from("other")),
                    kind: ScopeKind::Swarm,
                    label: "Hijack Swarm".to_owned(),
                    policy: ScopePolicy {
                        persistent: Some(true),
                        ..ScopePolicy::default()
                    },
                    workspace_mode: WorkspaceMode::Isolated,
                    pinned_node: None,
                    created_at_ms: 32,
                })
                .is_err()
        );

        // Non-persistent Agent claiming cos.* rejected fail-closed.
        assert!(
            store
                .upsert_scope(ScopeNode {
                    scope_id: ScopeId::from("cos.other"),
                    parent_id: Some(ScopeId::from("other")),
                    kind: ScopeKind::Agent,
                    label: "Ephemeral Hijack".to_owned(),
                    policy: ScopePolicy::default(),
                    workspace_mode: WorkspaceMode::Isolated,
                    pinned_node: None,
                    created_at_ms: 33,
                })
                .is_err()
        );

        // Parent mismatch (cos.other under mesh or under lovable) rejected fail-closed.
        assert!(
            store
                .upsert_scope(ScopeNode {
                    scope_id: ScopeId::from("cos.other"),
                    parent_id: Some(ScopeId::from("lovable")),
                    kind: ScopeKind::Agent,
                    label: "Wrong Parent".to_owned(),
                    policy: ScopePolicy {
                        persistent: Some(true),
                        ..ScopePolicy::default()
                    },
                    workspace_mode: WorkspaceMode::Isolated,
                    pinned_node: None,
                    created_at_ms: 34,
                })
                .is_err()
        );
        assert!(
            store
                .upsert_scope(ScopeNode {
                    scope_id: ScopeId::from("cos.other"),
                    parent_id: Some(ScopeId::from(DEFAULT_MESH_SCOPE_ID)),
                    kind: ScopeKind::Agent,
                    label: "Mesh Parent".to_owned(),
                    policy: ScopePolicy {
                        persistent: Some(true),
                        ..ScopePolicy::default()
                    },
                    workspace_mode: WorkspaceMode::Isolated,
                    pinned_node: None,
                    created_at_ms: 35,
                })
                .is_err()
        );

        // Persisted tampered store.json with `cos.lovable` parented under `mesh` MUST fail closed on load!
        futures::executor::block_on(async {
            let fs = MemFs::default();
            let path = ScopeStore::store_path("/home/tamper/.epsilon");
            let tampered = r#"{
                "scopes": {
                    "mesh": {
                        "scope_id": "mesh",
                        "parent_id": null,
                        "kind": "mesh",
                        "label": "Personal Mesh",
                        "policy": {},
                        "workspace_mode": "none",
                        "created_at_ms": 1
                    },
                    "cos.lovable": {
                        "scope_id": "cos.lovable",
                        "parent_id": "mesh",
                        "kind": "agent",
                        "label": "Escalated CoS",
                        "policy": { "persistent": true },
                        "workspace_mode": "isolated",
                        "created_at_ms": 2
                    }
                },
                "agents": {}
            }"#;
            fs.write_bytes(&path, tampered.as_bytes()).await.unwrap();
            assert!(
                ScopeStore::load(&fs, &path).await.is_err(),
                "tampered persisted cos.* parented under mesh must fail closed on load"
            );
        });

        // Mutating an existing Project parent's kind while it owns a `cos.<slug>` child MUST fail closed!
        assert!(
            store
                .upsert_scope(ScopeNode {
                    scope_id: ScopeId::from("lovable"),
                    parent_id: Some(ScopeId::from(DEFAULT_MESH_SCOPE_ID)),
                    kind: ScopeKind::Agent,
                    label: "Downgraded to Agent".to_owned(),
                    policy: ScopePolicy::default(),
                    workspace_mode: WorkspaceMode::Isolated,
                    pinned_node: None,
                    created_at_ms: 36,
                })
                .is_err(),
            "mutating Project parent kind with active cos.<slug> child must fail closed"
        );
        assert!(
            !store.is_mesh_level_scope(&cos_scope).unwrap(),
            "cos.lovable must remain non-mesh-level after rejected parent mutation"
        );
    }
}
