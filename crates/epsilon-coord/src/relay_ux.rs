//! Epsilon 1st-Party Zero-Trust Relay UX domain schemas, mandatory `SEC-11` `Sealed` project
//! exclusion filters for Tier A public relays, and deterministic `AgentTree` fleet auto-routing
//! (ADR 0028, ADR 0029).

use std::collections::{BTreeMap, BTreeSet};

use epsilon_crypto::authz::{MeshNodeAuthorizer, issue_root_node_cert};
use epsilon_crypto::encoding::{constant_time_eq, decode_base64, is_strict_64_lower_hex};
use epsilon_crypto::keys::{
    CHACHA20_POLY1305_KEY_LEN, CHACHA20_POLY1305_NONCE_LEN, Ed25519KeyPair, Ed25519Verifier,
};
pub use epsilon_crypto::push::{
    PUSH_ALERT_VERSION, PushAlertAction, PushAlertKind, PushAlertPlaintextV1, SEALED_PUSH_BODY,
    SEALED_PUSH_TITLE, SealedPushEnvelope,
};
use epsilon_crypto::spake2::{
    SealedSpake2Bundle, Spake2DerivedKeys, open_spake2_bundle, seal_spake2_bundle_with_nonce,
};
use epsilon_proto::{
    MAX_MOBILE_APPROVAL_TTL_MS, NodeCertClaims, NodeTrustTier, PeerId, ProjectRecord, ProjectSlug,
    SignedNodeCert,
};
use serde::{Deserialize, Serialize};
use trustless_coord::directory::NodeAnnouncement;
use trustless_coord::error::{CoordError, CoordResult};

/// Maximum serialized JSON byte size for [`ActiveFocusPointerV1`] (1 KiB, ADR 0029).
pub const MAX_ACTIVE_FOCUS_POINTER_BYTES: usize = 1024;

/// Relay trust tier governing `SEC-11` `Sealed` exclusion enforcement (ADR 0029).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RelayPrivacyTier {
    /// Blind Tier A public/shared coordinator: MUST fail-closed strip ALL `Sealed` projects
    /// from Sealed Directory v2 presence beacons, focus pointers, snapshots, and blobs.
    TierAPublic,
    /// Opt-in Tier B personal sidecar (outside `libs/trustless-coord`).
    TierBPersonalSidecar,
}

/// Hardware power profile used by the deterministic fleet auto-router (ADR 0029).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PowerClass {
    AlwaysOn,
    Portable,
    Mobile,
}

/// Live lifecycle state advertised inside E2EE [`PresenceBeaconV1`] records (ADR 0029).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "state", rename_all = "snake_case")]
pub enum NodeLifecycleState {
    Live,
    Draining,
    Sleeping { since_ms: u64 },
    Upgrading { target_version: String },
}

/// Placement role for an `AgentTree` subtree on a node.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SubtreeRole {
    Authoritative,
    Replica,
}

/// Placement hint advertising an `AgentTree` prefix hosted on a daemon (ADR 0028, ADR 0029).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SubtreePlacementHint {
    pub tree_prefix: String,
    pub project_slug: ProjectSlug,
    pub role: SubtreeRole,
    pub active_session_count: u32,
    #[serde(default)]
    pub active_swarms: Vec<String>,
}

/// Inclusive protocol version range supported by a daemon.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProtocolVersionRange {
    pub min_version: u32,
    pub max_version: u32,
}

/// E2EE presence beacon sealed into Sealed Directory v2 (`PUT /v1/dir/v2/{blinded_key}`) (ADR 0029).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PresenceBeaconV1 {
    pub announcement: NodeAnnouncement,
    pub relay_slot_id: String,
    pub daemon_static_x25519_pub: String,
    pub daemon_version: String,
    pub protocol_range: ProtocolVersionRange,
    pub power_class: PowerClass,
    pub lifecycle_state: NodeLifecycleState,
    #[serde(default)]
    pub placement_hints: Vec<SubtreePlacementHint>,
}

/// Compact (`<= 1 KiB`) E2EE cross-device live-turn focus handoff beacon (Mac -> iPhone) (ADR 0029).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ActiveFocusPointerV1 {
    pub source_peer_id: PeerId,
    pub host_peer_id: PeerId,
    pub project_slug: ProjectSlug,
    pub tree_path: String,
    pub session_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub active_turn_id: Option<String>,
    pub updated_at_ms: u64,
}

impl ActiveFocusPointerV1 {
    /// Enforce the `<= 1 KiB` serialized JSON size bound fail-closed.
    pub fn validate_size(&self) -> CoordResult<()> {
        let encoded =
            serde_json::to_vec(self).map_err(|e| CoordError::Serialization(e.to_string()))?;
        if encoded.len() > MAX_ACTIVE_FOCUS_POINTER_BYTES {
            return Err(CoordError::PayloadTooLarge);
        }
        Ok(())
    }
}

/// Compact `AgentTree` node included inside [`EncryptedUiSnapshotV1`] for instant cold open.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SnapshotAgentNode {
    pub path: String,
    pub agent_id: String,
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub project_slug: Option<ProjectSlug>,
    pub state: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub host_peer: Option<PeerId>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub active_turn_id: Option<String>,
    #[serde(default)]
    pub children: Vec<SnapshotAgentNode>,
}

/// Compact Attention Inbox item included inside [`EncryptedUiSnapshotV1`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SnapshotAttentionItem {
    pub item_id: String,
    pub kind: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub project_slug: Option<ProjectSlug>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tree_path: Option<String>,
    pub title: String,
    pub summary: String,
    pub created_at_ms: u64,
}

/// Compact `ScopeSyncLog` cursor watermark included inside [`EncryptedUiSnapshotV1`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ScopeSyncWatermark {
    pub scope_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub project_slug: Option<ProjectSlug>,
    pub latest_seq: u64,
    pub head_hash_hex: String,
}

/// Compact cold-open UI state projection sealed into `SnapshotSlot` (ADR 0029).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EncryptedUiSnapshotV1 {
    pub version: u8,
    pub source_peer_id: PeerId,
    #[serde(default)]
    pub agent_tree: Vec<SnapshotAgentNode>,
    #[serde(default)]
    pub attention_inbox: Vec<SnapshotAttentionItem>,
    #[serde(default)]
    pub scope_watermarks: Vec<ScopeSyncWatermark>,
    pub created_at_ms: u64,
}

// ============================================================================
// Mandatory `SEC-11` `Sealed` Exclusion Guards (Tier A Public Relays)
// ============================================================================

/// Collect all `ProjectSlug`s configured with `CosBoundaryPolicy::Sealed`.
pub fn sealed_project_slugs(records: &[ProjectRecord]) -> BTreeSet<ProjectSlug> {
    records
        .iter()
        .filter(|r| r.is_sealed())
        .map(|r| r.slug.clone())
        .collect()
}

fn slug_matches_sealed(slug: &ProjectSlug, sealed_projects: &BTreeSet<ProjectSlug>) -> bool {
    sealed_projects
        .iter()
        .any(|s| s.as_str().eq_ignore_ascii_case(slug.as_str()))
}

/// Normalize a tree path (`\` -> `/`, resolve `.` and empty segments), returning `None`
/// fail-closed whenever any `..` traversal segment is present.
fn normalize_tree_path_checked(path: &str) -> Option<String> {
    let replaced = path.trim().replace('\\', "/");
    let mut segs = Vec::new();
    for seg in replaced.split('/') {
        if seg.is_empty() || seg == "." {
            continue;
        }
        if seg == ".." {
            return None;
        }
        segs.push(seg);
    }
    if segs.is_empty() {
        Some("/".to_owned())
    } else {
        Some(format!("/{}", segs.join("/")))
    }
}

/// Return `true` iff `raw` (a scope ID or tree path) refers to `UserAgent` (`user-agent` /
/// `user_agent` or any sub-path/prefix thereof) or a Chief-of-Staff scope/path (`cos`,
/// `cos.<slug>`, `cos/<slug>`, `cos:<slug>`), after normalizing `\` -> `/` and stripping leading
/// `/` and `./` segments (fail-closed on `..` traversal, `SEC-11`).
fn is_user_agent_or_cos_identifier(raw: &str) -> bool {
    let Some(norm) = normalize_tree_path_checked(raw) else {
        // Any `..` traversal fails closed (`SEC-11`).
        return true;
    };
    let trimmed = norm.trim_start_matches('/');
    let lower = trimmed.to_ascii_lowercase();
    let first_seg = lower.split('/').next().unwrap_or("");
    if first_seg.is_empty() {
        return false;
    }
    if first_seg == "user-agent"
        || first_seg == "user_agent"
        || first_seg.starts_with("user-agent:")
        || first_seg.starts_with("user-agent.")
        || first_seg.starts_with("user_agent:")
        || first_seg.starts_with("user_agent.")
    {
        return true;
    }
    if first_seg == "cos" || first_seg.starts_with("cos.") || first_seg.starts_with("cos:") {
        return true;
    }
    false
}

/// Return `true` iff `tree_path` targets or descends from any project in `sealed_projects`,
/// or contains any `..` traversal segment (fail-closed `SEC-11`).
pub fn path_matches_sealed_project(
    tree_path: &str,
    sealed_projects: &BTreeSet<ProjectSlug>,
) -> bool {
    if sealed_projects.is_empty() {
        return false;
    }
    let Some(norm) = normalize_tree_path_checked(tree_path) else {
        // Any `..` path traversal fails closed so it can NEVER escape Tier A Sealed exclusion.
        return true;
    };
    let mut segs = norm
        .trim_start_matches('/')
        .split('/')
        .filter(|s| !s.is_empty());
    let Some(first_seg) = segs.next() else {
        return false;
    };
    if sealed_projects
        .iter()
        .any(|s| s.as_str().eq_ignore_ascii_case(first_seg))
    {
        return true;
    }
    // Check second segment for namespace-rooted paths like `/cos/<sealed>/...`,
    // `/project/<sealed>/...`, and `/projects/<sealed>/...`.
    if (first_seg.eq_ignore_ascii_case("cos")
        || first_seg.eq_ignore_ascii_case("project")
        || first_seg.eq_ignore_ascii_case("projects"))
        && let Some(second_seg) = segs.next()
        && sealed_projects
            .iter()
            .any(|s| s.as_str().eq_ignore_ascii_case(second_seg))
    {
        return true;
    }
    false
}

fn strip_known_scope_prefix(s: &str) -> Option<&str> {
    s.strip_prefix("project:")
        .or_else(|| s.strip_prefix("project/"))
        .or_else(|| s.strip_prefix("project."))
        .or_else(|| s.strip_prefix("project-"))
        .or_else(|| s.strip_prefix("projects/"))
        .or_else(|| s.strip_prefix("projects:"))
        .or_else(|| s.strip_prefix("swarm:"))
        .or_else(|| s.strip_prefix("swarm/"))
        .or_else(|| s.strip_prefix("swarm."))
        .or_else(|| s.strip_prefix("swarm-"))
        .or_else(|| s.strip_prefix("cos."))
        .or_else(|| s.strip_prefix("cos/"))
        .or_else(|| s.strip_prefix("cos:"))
        .or_else(|| s.strip_prefix("session:"))
        .or_else(|| s.strip_prefix("scope:"))
}

/// Return `true` iff a `ScopeSyncLog` `scope_id` (e.g. `project:<slug>`, `project-<slug>`,
/// `swarm:<slug>/...`, `swarm-<slug>`, `cos.<slug>`, `cos/<slug>`, `session:<slug>`,
/// `scope:<slug>`, or `/<slug>/...`) belongs to any project in `sealed_projects`
/// (case-insensitive, normalized across `:`, `/`, `.`, `-`, and fail-closed on `..` traversal).
pub fn scope_matches_sealed_project(
    scope_id: &str,
    sealed_projects: &BTreeSet<ProjectSlug>,
) -> bool {
    if sealed_projects.is_empty() {
        return false;
    }
    if path_matches_sealed_project(scope_id, sealed_projects) {
        return true;
    }
    let Some(norm_input) = normalize_tree_path_checked(scope_id) else {
        return true;
    };
    let lower = norm_input.trim_start_matches('/').to_ascii_lowercase();
    let mut stripped = lower.as_str();
    for _ in 0..2 {
        if let Some(next) = strip_known_scope_prefix(stripped) {
            stripped = next;
        } else {
            break;
        }
    }

    // Fail closed if the post-prefix remainder contains any `..` traversal segment.
    let Some(norm_rest) = normalize_tree_path_checked(stripped) else {
        return true;
    };
    let first_path_seg = norm_rest
        .trim_start_matches('/')
        .split('/')
        .next()
        .unwrap_or("");
    let candidate = first_path_seg.split([':', '.']).next().unwrap_or("");
    if candidate.is_empty() {
        return false;
    }
    sealed_projects
        .iter()
        .any(|s| s.as_str().eq_ignore_ascii_case(candidate))
}

/// Strip ALL `Sealed` project placement hints from a [`PresenceBeaconV1`] fail-closed before
/// sealing onto a Tier A public relay (`SEC-11`, ADR 0029).
pub fn filter_presence_for_tier_a(
    beacon: &PresenceBeaconV1,
    sealed_projects: &BTreeSet<ProjectSlug>,
) -> PresenceBeaconV1 {
    let mut out = beacon.clone();
    out.placement_hints.retain(|hint| {
        !slug_matches_sealed(&hint.project_slug, sealed_projects)
            && !path_matches_sealed_project(&hint.tree_prefix, sealed_projects)
    });
    out
}

/// Filter [`ActiveFocusPointerV1`] for a Tier A public relay (`SEC-11`, ADR 0029):
/// returns `None` fail-closed if the focus pointer targets a `Sealed` project!
pub fn filter_focus_for_tier_a(
    focus: &ActiveFocusPointerV1,
    sealed_projects: &BTreeSet<ProjectSlug>,
) -> Option<ActiveFocusPointerV1> {
    if slug_matches_sealed(&focus.project_slug, sealed_projects)
        || path_matches_sealed_project(&focus.tree_path, sealed_projects)
    {
        return None;
    }
    Some(focus.clone())
}

fn filter_agent_nodes_for_tier_a(
    nodes: &[SnapshotAgentNode],
    sealed_projects: &BTreeSet<ProjectSlug>,
) -> Vec<SnapshotAgentNode> {
    let mut out = Vec::new();
    for node in nodes {
        let is_sealed_slug = node
            .project_slug
            .as_ref()
            .is_some_and(|slug| slug_matches_sealed(slug, sealed_projects));
        if is_sealed_slug || path_matches_sealed_project(&node.path, sealed_projects) {
            continue;
        }
        let mut cloned = node.clone();
        cloned.children = filter_agent_nodes_for_tier_a(&node.children, sealed_projects);
        out.push(cloned);
    }
    out
}

/// Strip ALL `Sealed` project nodes, subtrees, Attention Inbox items, and `ScopeSyncLog`
/// watermarks from an [`EncryptedUiSnapshotV1`] fail-closed before sealing onto a Tier A public
/// relay (`SEC-11`, ADR 0029).
pub fn filter_ui_snapshot_for_tier_a(
    snapshot: &EncryptedUiSnapshotV1,
    sealed_projects: &BTreeSet<ProjectSlug>,
) -> EncryptedUiSnapshotV1 {
    let agent_tree = filter_agent_nodes_for_tier_a(&snapshot.agent_tree, sealed_projects);
    let attention_inbox = snapshot
        .attention_inbox
        .iter()
        .filter(|item| {
            let sealed_slug = item
                .project_slug
                .as_ref()
                .is_some_and(|s| slug_matches_sealed(s, sealed_projects));
            let sealed_path = item
                .tree_path
                .as_deref()
                .is_some_and(|p| path_matches_sealed_project(p, sealed_projects));
            !sealed_slug && !sealed_path
        })
        .cloned()
        .collect();
    let scope_watermarks = snapshot
        .scope_watermarks
        .iter()
        .filter(|wm| {
            let sealed_slug = wm
                .project_slug
                .as_ref()
                .is_some_and(|s| slug_matches_sealed(s, sealed_projects));
            !sealed_slug && !scope_matches_sealed_project(&wm.scope_id, sealed_projects)
        })
        .cloned()
        .collect();

    EncryptedUiSnapshotV1 {
        version: snapshot.version,
        source_peer_id: snapshot.source_peer_id.clone(),
        agent_tree,
        attention_inbox,
        scope_watermarks,
        created_at_ms: snapshot.created_at_ms,
    }
}

/// Tier-aware presence filter enforcing `SEC-11` on [`RelayPrivacyTier::TierAPublic`].
pub fn filter_presence_for_tier(
    tier: RelayPrivacyTier,
    beacon: &PresenceBeaconV1,
    sealed_projects: &BTreeSet<ProjectSlug>,
) -> PresenceBeaconV1 {
    match tier {
        RelayPrivacyTier::TierAPublic => filter_presence_for_tier_a(beacon, sealed_projects),
        RelayPrivacyTier::TierBPersonalSidecar => beacon.clone(),
    }
}

/// Tier-aware focus pointer filter enforcing `SEC-11` on [`RelayPrivacyTier::TierAPublic`].
pub fn filter_focus_for_tier(
    tier: RelayPrivacyTier,
    focus: &ActiveFocusPointerV1,
    sealed_projects: &BTreeSet<ProjectSlug>,
) -> Option<ActiveFocusPointerV1> {
    match tier {
        RelayPrivacyTier::TierAPublic => filter_focus_for_tier_a(focus, sealed_projects),
        RelayPrivacyTier::TierBPersonalSidecar => Some(focus.clone()),
    }
}

/// Tier-aware UI snapshot filter enforcing `SEC-11` on [`RelayPrivacyTier::TierAPublic`].
pub fn filter_ui_snapshot_for_tier(
    tier: RelayPrivacyTier,
    snapshot: &EncryptedUiSnapshotV1,
    sealed_projects: &BTreeSet<ProjectSlug>,
) -> EncryptedUiSnapshotV1 {
    match tier {
        RelayPrivacyTier::TierAPublic => filter_ui_snapshot_for_tier_a(snapshot, sealed_projects),
        RelayPrivacyTier::TierBPersonalSidecar => snapshot.clone(),
    }
}

// ============================================================================
// Deterministic `AgentTree` Fleet Auto-Router (ADR 0028, ADR 0029)
// ============================================================================

/// Local daemon placement state supplied to [`resolve_best_node_for_path`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LocalNodeRouteState {
    pub peer_id: PeerId,
    #[serde(default)]
    pub placement_hints: Vec<SubtreePlacementHint>,
}

/// Cached decrypted fleet peer beacon + optional measured RTT for auto-routing.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FleetPeerEntry {
    pub beacon: PresenceBeaconV1,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cached_rtt_ms: Option<u32>,
}

/// Local JSON cache structure persisted for deterministic CLI auto-routing when `--node` /
/// `$EPSILON_NODE` / `--local` / `--ssh` are not explicitly forced.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FleetRouteCache {
    pub local: LocalNodeRouteState,
    #[serde(default)]
    pub peers: BTreeMap<PeerId, FleetPeerEntry>,
}

/// Deterministic routing outcome returned by [`resolve_best_node_for_path`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RouteDecision {
    Local,
    RemoteLive {
        peer_id: PeerId,
        beacon: Box<PresenceBeaconV1>,
    },
    RemoteSleepingQueueOffline {
        peer_id: PeerId,
        since_ms: u64,
    },
    NotFound,
}

fn tree_prefix_matches(prefix: &str, target_path: &str) -> bool {
    let (Some(norm_prefix), Some(norm_target)) = (
        normalize_tree_path_checked(prefix),
        normalize_tree_path_checked(target_path),
    ) else {
        return false;
    };
    if norm_prefix == "/" {
        return true;
    }
    if norm_target == norm_prefix {
        return true;
    }
    norm_target
        .strip_prefix(&norm_prefix)
        .is_some_and(|rest| rest.starts_with('/'))
}

fn hints_match_path(hints: &[SubtreePlacementHint], target_path: &str) -> bool {
    hints
        .iter()
        .any(|h| tree_prefix_matches(&h.tree_prefix, target_path))
}

fn power_rank(power: PowerClass) -> u8 {
    match power {
        PowerClass::AlwaysOn => 0,
        PowerClass::Portable => 1,
        PowerClass::Mobile => 2,
    }
}

fn lifecycle_rank(state: &NodeLifecycleState) -> u8 {
    match state {
        NodeLifecycleState::Live => 0,
        NodeLifecycleState::Draining => 1,
        NodeLifecycleState::Upgrading { .. } => 2,
        NodeLifecycleState::Sleeping { .. } => 3,
    }
}

/// Deterministically resolve the best node hosting `target_path` (e.g. `/epsilon` or
/// `/epsilon/worker`), honoring any explicit `--node` override immediately and otherwise ranking
/// candidates by `(Local > Remote, Live > Sleeping, AlwaysOn > Portable > Mobile, lowest cached
/// RTT, lexicographical PeerId tie-break)` (ADR 0029).
pub fn resolve_best_node_for_path(
    target_path: &str,
    explicit_node_override: Option<&str>,
    local_state: &LocalNodeRouteState,
    fleet_beacons: &BTreeMap<PeerId, FleetPeerEntry>,
) -> RouteDecision {
    // 1. Explicit `--node` override always wins cleanly.
    if let Some(raw_override) = explicit_node_override {
        let sel = raw_override.trim();
        if !sel.is_empty() {
            if sel.eq_ignore_ascii_case("local")
                || sel.eq_ignore_ascii_case("self")
                || sel == local_state.peer_id.as_str()
            {
                return RouteDecision::Local;
            }
            if let Some((peer_id, entry)) = fleet_beacons
                .iter()
                .find(|(pid, entry)| pid.as_str() == sel || entry.beacon.relay_slot_id == sel)
            {
                return match entry.beacon.lifecycle_state {
                    NodeLifecycleState::Sleeping { since_ms } => {
                        RouteDecision::RemoteSleepingQueueOffline {
                            peer_id: peer_id.clone(),
                            since_ms,
                        }
                    }
                    _ => RouteDecision::RemoteLive {
                        peer_id: peer_id.clone(),
                        beacon: Box::new(entry.beacon.clone()),
                    },
                };
            }
            return RouteDecision::NotFound;
        }
    }

    // 2. Local node wins whenever it hosts `target_path`.
    if hints_match_path(&local_state.placement_hints, target_path) {
        return RouteDecision::Local;
    }

    // 3. Deterministically rank matching remote fleet beacons:
    //    (Live > Draining > Upgrading > Sleeping, AlwaysOn > Portable > Mobile, lowest cached RTT, lex PeerId).
    let best_remote = fleet_beacons
        .iter()
        .filter(|(pid, entry)| {
            *pid != &local_state.peer_id
                && hints_match_path(&entry.beacon.placement_hints, target_path)
        })
        .min_by(|(pid_a, a), (pid_b, b)| {
            let key_a = (
                lifecycle_rank(&a.beacon.lifecycle_state),
                power_rank(a.beacon.power_class),
                a.cached_rtt_ms.unwrap_or(u32::MAX),
                pid_a.as_str(),
            );
            let key_b = (
                lifecycle_rank(&b.beacon.lifecycle_state),
                power_rank(b.beacon.power_class),
                b.cached_rtt_ms.unwrap_or(u32::MAX),
                pid_b.as_str(),
            );
            key_a.cmp(&key_b)
        });

    match best_remote {
        None => RouteDecision::NotFound,
        Some((peer_id, entry)) => match entry.beacon.lifecycle_state {
            NodeLifecycleState::Sleeping { since_ms } => {
                RouteDecision::RemoteSleepingQueueOffline {
                    peer_id: peer_id.clone(),
                    since_ms,
                }
            }
            _ => RouteDecision::RemoteLive {
                peer_id: peer_id.clone(),
                beacon: Box::new(entry.beacon.clone()),
            },
        },
    }
}

// ============================================================================
// Epsilon E2EE Push Alert Sealing / Opening + `SEC-11` Defense-in-Depth
// ============================================================================

/// Check whether a [`PushAlertPlaintextV1`] references any `SEC-11` `Sealed` project using the
/// normalized `relay_ux` matcher (case, `\`, `.`, fail-closed `..`, and `:`, `/`, `.` scopes).
pub fn push_alert_matches_sealed_project(
    alert: &PushAlertPlaintextV1,
    sealed_projects: &BTreeSet<ProjectSlug>,
) -> bool {
    if alert.project_sealed {
        return true;
    }
    if let Some(ref slug) = alert.project_slug
        && slug_matches_sealed(slug, sealed_projects)
    {
        return true;
    }
    if let Some(ref path) = alert.tree_path
        && path_matches_sealed_project(path, sealed_projects)
    {
        return true;
    }
    if let Some(ref swarm) = alert.swarm_id
        && scope_matches_sealed_project(swarm, sealed_projects)
    {
        return true;
    }
    false
}

/// Daemon-side push alert sealer: checks `sealed_projects` with our normalized `SEC-11` matcher
/// BEFORE signing & sealing, replacing `title`/`subtitle`/`body` with generic non-sensitive
/// placeholders whenever the project is `Sealed`, then signs with `sender_keypair` and seals
/// into a fixed-bucket padded [`SealedPushEnvelope`].
#[allow(clippy::too_many_arguments)]
pub fn seal_epsilon_push_alert(
    alert: &PushAlertPlaintextV1,
    push_topic_id: &str,
    push_epoch: u64,
    collapse_tag_hex: &str,
    push_aead_key: &[u8; CHACHA20_POLY1305_KEY_LEN],
    sender_keypair: &Ed25519KeyPair,
    sealed_projects: &BTreeSet<ProjectSlug>,
) -> CoordResult<SealedPushEnvelope> {
    let mut prepared = alert.clone();
    if push_alert_matches_sealed_project(&prepared, sealed_projects) {
        prepared.apply_sealed_redaction();
    }
    epsilon_crypto::push::seal_push_alert(
        &prepared,
        push_topic_id,
        push_epoch,
        collapse_tag_hex,
        push_aead_key,
        sender_keypair,
        sealed_projects,
    )
    .map_err(CoordError::Crypto)
}

/// Deterministic explicit-nonce variant of [`seal_epsilon_push_alert`].
#[allow(clippy::too_many_arguments)]
pub fn seal_epsilon_push_alert_with_nonce(
    alert: &PushAlertPlaintextV1,
    push_topic_id: &str,
    push_epoch: u64,
    collapse_tag_hex: &str,
    push_aead_key: &[u8; CHACHA20_POLY1305_KEY_LEN],
    sender_keypair: &Ed25519KeyPair,
    sealed_projects: &BTreeSet<ProjectSlug>,
    nonce: &[u8; CHACHA20_POLY1305_NONCE_LEN],
) -> CoordResult<SealedPushEnvelope> {
    let mut prepared = alert.clone();
    if push_alert_matches_sealed_project(&prepared, sealed_projects) {
        prepared.apply_sealed_redaction();
    }
    epsilon_crypto::push::seal_push_alert_with_nonce(
        &prepared,
        push_topic_id,
        push_epoch,
        collapse_tag_hex,
        push_aead_key,
        sender_keypair,
        sealed_projects,
        nonce,
    )
    .map_err(CoordError::Crypto)
}

/// Client / iOS NSE push alert opener: decrypts AEAD, verifies Ed25519 signatures against
/// `known_peer_pubkeys_hex`, enforces `now_ms < expires_at_ms`, and re-enforces `SEC-11`
/// redaction fail-closed whenever `project_sealed == true` or `sealed_projects` matches.
pub fn open_epsilon_push_alert(
    envelope: &SealedPushEnvelope,
    push_aead_key: &[u8; CHACHA20_POLY1305_KEY_LEN],
    known_peer_pubkeys_hex: &[String],
    sealed_projects: Option<&BTreeSet<ProjectSlug>>,
    now_ms: u64,
) -> CoordResult<PushAlertPlaintextV1> {
    let mut opened = epsilon_crypto::push::open_push_alert(
        envelope,
        push_aead_key,
        known_peer_pubkeys_hex,
        sealed_projects,
        now_ms,
    )
    .map_err(CoordError::Crypto)?;

    if let Some(sealed) = sealed_projects
        && push_alert_matches_sealed_project(&opened, sealed)
    {
        opened.apply_sealed_redaction();
    }
    Ok(opened)
}

// ============================================================================
// Offline `epsilon send` Command Receipt (`CommandAckV1`, ADR 0029)
// ============================================================================

/// Delivery outcome for an offline-queued `PendingIntentKind::AgentSend` command.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case", deny_unknown_fields)]
pub enum CommandAckStatus {
    Delivered,
    Duplicate,
    Rejected { reason: String },
}

/// Signed/encrypted snapshot-delta receipt emitted when a daemon drains an offline command
/// (`PendingIntentKind::AgentSend`) on wake (ADR 0029).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CommandAckV1 {
    pub intent_id: String,
    pub idempotency_key: String,
    pub status: CommandAckStatus,
    pub acked_at_ms: u64,
}

// ============================================================================
// Universal 1-Step SPAKE2/Passkey Fleet Roster Pairing (`ADR 0029`)
// ============================================================================

/// Schema version for [`FleetRosterBundleV1`].
pub const FLEET_ROSTER_BUNDLE_VERSION: u8 = 1;

/// Domain tag for signed 1-tap `OwnerDevice` SAS confirmation decisions (`[D68]`/`[D70]`).
const SAS_CONFIRMATION_DECISION_DOMAIN: &[u8] = b"eps-sas-confirm-decision-v1";

/// Peer entry inside an AEAD-sealed [`FleetRosterBundleV1`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FleetPeerEntryV1 {
    pub peer_id: PeerId,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub label: Option<String>,
    pub trust_tier: NodeTrustTier,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub daemon_static_x25519_pub: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub relay_slot_id: Option<String>,
    #[serde(default)]
    pub direct_addrs: Vec<String>,
}

/// Complete 1-step Fleet Roster bundle delivered strictly inside a SPAKE2 session key with AEAD
/// AAD binding `(slot_id, sas_code, joiner_pubkey_hex)` so no coordinator ever observes any mesh
/// directory key, push secret, issued certificate, or peer roster (`ADR 0029`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FleetRosterBundleV1 {
    pub v: u8,
    pub mesh_ca_pubkey_hex: String,
    pub issued_node_cert: SignedNodeCert,
    pub mesh_directory_key_hex: String,
    pub mesh_push_secret_hex: String,
    #[serde(default)]
    pub peers: Vec<FleetPeerEntryV1>,
    #[serde(default)]
    pub coords: Vec<String>,
    pub issued_at_ms: u64,
    pub expires_at_ms: u64,
}

impl FleetRosterBundleV1 {
    /// Validate bundle schema, key encodings, and expiry bounds fail-closed.
    pub fn validate(&self, now_ms: u64) -> CoordResult<()> {
        if self.v != FLEET_ROSTER_BUNDLE_VERSION {
            return Err(CoordError::InvalidInput(format!(
                "unsupported FleetRosterBundleV1 version {} (expected {FLEET_ROSTER_BUNDLE_VERSION})",
                self.v
            )));
        }
        if !is_strict_64_lower_hex(&self.mesh_ca_pubkey_hex) {
            return Err(CoordError::InvalidInput(
                "mesh_ca_pubkey_hex must be 64 lowercase hex".to_owned(),
            ));
        }
        if !is_strict_64_lower_hex(&self.mesh_directory_key_hex) {
            return Err(CoordError::InvalidInput(
                "mesh_directory_key_hex must be 64 lowercase hex".to_owned(),
            ));
        }
        if !is_strict_64_lower_hex(&self.mesh_push_secret_hex) {
            return Err(CoordError::InvalidInput(
                "mesh_push_secret_hex must be 64 lowercase hex".to_owned(),
            ));
        }
        if self.expires_at_ms <= self.issued_at_ms {
            return Err(CoordError::InvalidInput(
                "FleetRosterBundleV1 expires_at_ms must be > issued_at_ms".to_owned(),
            ));
        }
        if now_ms >= self.expires_at_ms {
            return Err(CoordError::Expired {
                expires_at_ms: self.expires_at_ms,
                now_ms,
            });
        }
        for coord in &self.coords {
            if !(coord.starts_with("https://") || coord.starts_with("http://")) {
                return Err(CoordError::InvalidInput(format!(
                    "invalid coordinator URL '{coord}' in FleetRosterBundleV1"
                )));
            }
        }
        Ok(())
    }
}

/// Seal a [`FleetRosterBundleV1`] inside a SPAKE2 session key with AEAD AAD strictly binding
/// `(slot_id, sas_code, joiner_pubkey_hex)`.
pub fn seal_fleet_roster_bundle(
    bundle: &FleetRosterBundleV1,
    slot_id: &str,
    sas_code: &str,
    joiner_pubkey_hex: &str,
    spake2_keys: &Spake2DerivedKeys,
    nonce: [u8; CHACHA20_POLY1305_NONCE_LEN],
    now_ms: u64,
) -> CoordResult<SealedSpake2Bundle> {
    bundle.validate(now_ms)?;
    let encoded =
        serde_json::to_vec(bundle).map_err(|e| CoordError::Serialization(e.to_string()))?;
    seal_spake2_bundle_with_nonce(
        slot_id,
        sas_code,
        joiner_pubkey_hex,
        spake2_keys,
        &encoded,
        nonce,
    )
    .map_err(CoordError::Crypto)
}

/// Decrypt, authenticate AAD `(slot_id, sas_code, joiner_pubkey_hex)`, and validate a
/// [`FleetRosterBundleV1`] fail-closed.
pub fn open_fleet_roster_bundle(
    sealed: &SealedSpake2Bundle,
    slot_id: &str,
    sas_code: &str,
    joiner_pubkey_hex: &str,
    spake2_keys: &Spake2DerivedKeys,
    now_ms: u64,
) -> CoordResult<FleetRosterBundleV1> {
    let plaintext = open_spake2_bundle(slot_id, sas_code, joiner_pubkey_hex, spake2_keys, sealed)
        .map_err(CoordError::Crypto)?;
    let bundle: FleetRosterBundleV1 =
        serde_json::from_slice(&plaintext).map_err(|e| CoordError::Serialization(e.to_string()))?;
    bundle.validate(now_ms)?;
    Ok(bundle)
}

/// 1-tap `OwnerDevice` SAS confirmation card payload routed to an existing trusted owner device
/// (`[D68]`/`[D70]`, ADR 0029).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SasConfirmationCardPayloadV1 {
    pub pair_session_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub joiner_label: Option<String>,
    pub joiner_pubkey_hex: String,
    pub sas_code: String,
    pub requested_trust_tier: NodeTrustTier,
    #[serde(default)]
    pub requested_allowed_projects: Vec<ProjectSlug>,
    pub expires_at_ms: u64,
}

/// Explicit decision made by an existing hardware-key `OwnerDevice` on a pairing SAS card.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SasConfirmationDecisionKind {
    Approve,
    Deny,
}

/// Hardware-key Ed25519-signed decision returned by an existing unscoped `OwnerDevice` to the
/// local CA-holding daemon.
///
/// Strict Tier C invariant (`ADR 0029`): a relay NEVER mints `SignedNodeCert`s; ONLY a local
/// CA-holding daemon verifies this signed decision and mints the joiner's certificate!
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SasConfirmationDecisionV1 {
    pub pair_session_id: String,
    pub joiner_pubkey_hex: String,
    pub sas_code: String,
    pub decision: SasConfirmationDecisionKind,
    pub approver_peer_id: PeerId,
    pub approver_cert: SignedNodeCert,
    pub decided_at_ms: u64,
    pub expires_at_ms: u64,
    pub signature_hex: String,
}

/// Outcome of local CA-holding daemon verification of a [`SasConfirmationDecisionV1`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SasMintOutcome {
    Approved { issued_cert: Box<SignedNodeCert> },
    Denied,
}

fn canonicalize_sas_6_digits(raw: &str) -> CoordResult<String> {
    let digits: String = raw
        .trim()
        .chars()
        .filter(|c| *c != '-' && !c.is_whitespace())
        .collect();
    if digits.len() != 6 || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return Err(CoordError::InvalidInput(
            "sas_code must contain exactly 6 decimal digits".to_owned(),
        ));
    }
    Ok(digits)
}

fn canonical_sas_decision_bytes(
    card: &SasConfirmationCardPayloadV1,
    sas_6: &str,
    decision: SasConfirmationDecisionKind,
    approver_peer_id: &PeerId,
    decided_at_ms: u64,
    expires_at_ms: u64,
) -> Vec<u8> {
    let mut out = Vec::with_capacity(256);
    out.extend_from_slice(SAS_CONFIRMATION_DECISION_DOMAIN);
    out.push(0x00);
    let decision_str = match decision {
        SasConfirmationDecisionKind::Approve => "approve",
        SasConfirmationDecisionKind::Deny => "deny",
    };
    let tier_str = match card.requested_trust_tier {
        NodeTrustTier::OwnerDevice => "owner_device",
        NodeTrustTier::DevServer => "dev_server",
        NodeTrustTier::EphemeralVm => "ephemeral_vm",
    };
    for field in [
        card.pair_session_id.as_str(),
        card.joiner_pubkey_hex.as_str(),
        sas_6,
        decision_str,
        approver_peer_id.as_str(),
        tier_str,
    ] {
        out.extend_from_slice(&(field.len() as u32).to_be_bytes());
        out.extend_from_slice(field.as_bytes());
    }
    out.extend_from_slice(&(card.requested_allowed_projects.len() as u32).to_be_bytes());
    for proj in &card.requested_allowed_projects {
        let s = proj.as_str();
        out.extend_from_slice(&(s.len() as u32).to_be_bytes());
        out.extend_from_slice(s.as_bytes());
    }
    out.extend_from_slice(&decided_at_ms.to_be_bytes());
    out.extend_from_slice(&expires_at_ms.to_be_bytes());
    out
}

/// Sign a 1-tap [`SasConfirmationDecisionV1`] on an existing `OwnerDevice` using its Ed25519 key.
pub fn sign_sas_confirmation_decision(
    card: &SasConfirmationCardPayloadV1,
    decision: SasConfirmationDecisionKind,
    approver_keypair: &Ed25519KeyPair,
    approver_cert: SignedNodeCert,
    decided_at_ms: u64,
    expires_at_ms: u64,
) -> CoordResult<SasConfirmationDecisionV1> {
    if !is_strict_64_lower_hex(&card.joiner_pubkey_hex) {
        return Err(CoordError::InvalidInput(
            "joiner_pubkey_hex must be 64 lowercase hex".to_owned(),
        ));
    }
    let sas_6 = canonicalize_sas_6_digits(&card.sas_code)?;
    let approver_peer_id = approver_keypair.peer_id();
    let payload = canonical_sas_decision_bytes(
        card,
        &sas_6,
        decision,
        &approver_peer_id,
        decided_at_ms,
        expires_at_ms,
    );
    let signature_hex = approver_keypair.sign_bytes(&payload);
    Ok(SasConfirmationDecisionV1 {
        pair_session_id: card.pair_session_id.clone(),
        joiner_pubkey_hex: card.joiner_pubkey_hex.clone(),
        sas_code: sas_6,
        decision,
        approver_peer_id,
        approver_cert,
        decided_at_ms,
        expires_at_ms,
        signature_hex,
    })
}

/// Verify a signed [`SasConfirmationDecisionV1`] on the **local CA-holding daemon** and mint a
/// depth-0 [`SignedNodeCert`] strictly with the local Root CA private key (Tier C invariant:
/// relay coordinators NEVER possess `root_ca` and NEVER mint certs!).
///
/// Fails closed if:
/// - `authorizer.mesh_ca_public_key_hex()` does not match `root_ca.public_key_hex()`.
/// - `decision.decided_at_ms >= decision.expires_at_ms` or decision TTL exceeds
///   [`MAX_MOBILE_APPROVAL_TTL_MS`] (5 minutes, ADR 0029 `[D90]`).
/// - `approver_cert` is invalid, expired, **revoked** (by cert ID or peer ID in `authorizer`,
///   `SEC-07`), not signed by `root_ca`, NOT `NodeTrustTier::OwnerDevice`, or project-scoped
///   (`!allowed_projects.is_empty()`).
/// - `decision` does not bind `card.pair_session_id`, `card.joiner_pubkey_hex`, or `card.sas_code`
///   (constant-time SAS comparison).
/// - Ed25519 signature verification fails or card/decision is expired at `now_ms`.
#[allow(clippy::too_many_arguments)]
pub fn verify_sas_confirmation_decision_and_mint_cert(
    card: &SasConfirmationCardPayloadV1,
    decision: &SasConfirmationDecisionV1,
    authorizer: &MeshNodeAuthorizer,
    root_ca: &Ed25519KeyPair,
    cert_id: String,
    cert_ttl_ms: u64,
    now_ms: u64,
) -> CoordResult<SasMintOutcome> {
    let root_ca_pubkey_hex = root_ca.public_key_hex();
    if !constant_time_eq(
        authorizer.mesh_ca_public_key_hex().as_bytes(),
        root_ca_pubkey_hex.as_bytes(),
    ) {
        return Err(CoordError::Unauthorized(
            "authorizer CA public key does not match local root CA".to_owned(),
        ));
    }
    if decision.decided_at_ms >= decision.expires_at_ms {
        return Err(CoordError::InvalidInput(
            "SAS confirmation decision decided_at_ms must be < expires_at_ms".to_owned(),
        ));
    }
    if decision
        .expires_at_ms
        .saturating_sub(decision.decided_at_ms)
        > MAX_MOBILE_APPROVAL_TTL_MS
    {
        return Err(CoordError::InvalidInput(format!(
            "SAS confirmation decision TTL exceeds MAX_MOBILE_APPROVAL_TTL_MS ({MAX_MOBILE_APPROVAL_TTL_MS} ms)"
        )));
    }
    if now_ms >= card.expires_at_ms {
        return Err(CoordError::Expired {
            expires_at_ms: card.expires_at_ms,
            now_ms,
        });
    }
    if now_ms >= decision.expires_at_ms {
        return Err(CoordError::Expired {
            expires_at_ms: decision.expires_at_ms,
            now_ms,
        });
    }
    if decision.pair_session_id != card.pair_session_id {
        return Err(CoordError::IdentityMismatch {
            expected: card.pair_session_id.clone(),
            actual: decision.pair_session_id.clone(),
        });
    }
    if !is_strict_64_lower_hex(&card.joiner_pubkey_hex)
        || decision.joiner_pubkey_hex != card.joiner_pubkey_hex
    {
        return Err(CoordError::IdentityMismatch {
            expected: card.joiner_pubkey_hex.clone(),
            actual: decision.joiner_pubkey_hex.clone(),
        });
    }
    let expected_sas = canonicalize_sas_6_digits(&card.sas_code)?;
    let actual_sas = canonicalize_sas_6_digits(&decision.sas_code)?;
    if !constant_time_eq(expected_sas.as_bytes(), actual_sas.as_bytes()) {
        return Err(CoordError::Unauthorized(
            "SAS confirmation code mismatch".to_owned(),
        ));
    }

    // Verify approver's certificate against revocation-aware Personal Mesh authorizer (`SEC-07`).
    let authorized = authorizer
        .authorize(
            &decision.approver_cert,
            &decision.approver_peer_id,
            now_ms,
            &Ed25519Verifier,
        )
        .map_err(|e| CoordError::Unauthorized(format!("approver cert rejected: {e}")))?;

    // Strict `[D68]`/`[D70]` OwnerDevice check: ONLY unscoped OwnerDevice may approve pairing!
    if authorized.trust_tier != NodeTrustTier::OwnerDevice
        || !authorized.allowed_projects.is_empty()
    {
        return Err(CoordError::Unauthorized(
            "SAS pairing confirmation requires an unscoped OwnerDevice certificate".to_owned(),
        ));
    }

    // Verify Ed25519 signature bound to the approver's PeerId (64-hex Ed25519 pubkey).
    let payload = canonical_sas_decision_bytes(
        card,
        &expected_sas,
        decision.decision,
        &decision.approver_peer_id,
        decision.decided_at_ms,
        decision.expires_at_ms,
    );
    if !Ed25519Verifier::verify_strict_hex(
        decision.approver_peer_id.as_str(),
        &payload,
        &decision.signature_hex,
    ) {
        return Err(CoordError::InvalidSignature(
            "SAS confirmation decision Ed25519 signature invalid".to_owned(),
        ));
    }

    if decision.decision == SasConfirmationDecisionKind::Deny {
        return Ok(SasMintOutcome::Denied);
    }

    if cert_ttl_ms == 0 {
        return Err(CoordError::InvalidInput(
            "cert_ttl_ms must be >= 1".to_owned(),
        ));
    }
    let joiner_peer_id = PeerId::parse(&card.joiner_pubkey_hex)
        .map_err(|e| CoordError::InvalidInput(format!("invalid joiner peer_id: {e}")))?;
    let label = card
        .joiner_label
        .clone()
        .unwrap_or_else(|| format!("device-{}", &card.joiner_pubkey_hex[..8]));
    let claims = NodeCertClaims {
        cert_id,
        peer_id: joiner_peer_id,
        label,
        trust_tier: card.requested_trust_tier,
        can_enroll_ephemeral: false,
        allowed_projects: card.requested_allowed_projects.clone(),
        issued_at_ms: now_ms,
        expires_at_ms: now_ms.saturating_add(cert_ttl_ms),
        delegation_depth: 0,
        issuer_cert_id: None,
    };
    let issued_cert = issue_root_node_cert(claims, root_ca).map_err(CoordError::Crypto)?;
    Ok(SasMintOutcome::Approved {
        issued_cert: Box::new(issued_cert),
    })
}

// ============================================================================
// `STREAM`-Chunked E2EE `/v1/blobs/*` Capability & `SEC-11` Exclusion (`ADR 0029`)
// ============================================================================

/// Maximum plaintext byte size for eager thumbnail auto-staging to Tier A relays (`64 KiB`, ADR 0029).
pub const MAX_EAGER_THUMBNAIL_BYTES: usize = 64 * 1024;

/// Capability descriptor allowing an authorized peer to fetch, decrypt, and verify a staged
/// `STREAM`-chunked blob from Tier A blind relays (`ADR 0029`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StagedBlobCapV1 {
    pub coord_urls: Vec<String>,
    pub blob_slot_id: String,
    pub blob_key_b64: String,
    pub nonce_prefix_b64: String,
    pub plaintext_sha256: String,
    pub chunk_size: u32,
    pub total_chunks: u32,
    pub media_type: String,
    pub expires_at_ms: u64,
    pub is_thumbnail: bool,
}

impl StagedBlobCapV1 {
    /// Validate capability structural invariants fail-closed.
    pub fn validate(&self) -> CoordResult<()> {
        if self.coord_urls.is_empty() {
            return Err(CoordError::InvalidInput(
                "StagedBlobCapV1 coord_urls must not be empty".to_owned(),
            ));
        }
        for url in &self.coord_urls {
            if !(url.starts_with("https://") || url.starts_with("http://")) {
                return Err(CoordError::InvalidInput(format!(
                    "StagedBlobCapV1 invalid coord_url '{url}'"
                )));
            }
        }
        trustless_coord::blobs::validate_blob_slot_id(&self.blob_slot_id)?;
        let key_bytes = decode_base64(&self.blob_key_b64)
            .map_err(|e| CoordError::InvalidInput(format!("invalid blob_key_b64: {e}")))?;
        if key_bytes.len() != epsilon_crypto::blobs::BLOB_KEY_LEN {
            return Err(CoordError::InvalidInput(
                "blob_key_b64 must decode to 32 bytes".to_owned(),
            ));
        }
        let nonce_bytes = decode_base64(&self.nonce_prefix_b64)
            .map_err(|e| CoordError::InvalidInput(format!("invalid nonce_prefix_b64: {e}")))?;
        if nonce_bytes.len() != epsilon_crypto::blobs::BLOB_NONCE_PREFIX_LEN {
            return Err(CoordError::InvalidInput(
                "nonce_prefix_b64 must decode to 12 bytes".to_owned(),
            ));
        }
        if !is_strict_64_lower_hex(&self.plaintext_sha256) {
            return Err(CoordError::InvalidInput(
                "plaintext_sha256 must be 64 lowercase hex".to_owned(),
            ));
        }
        if self.chunk_size == 0
            || self.chunk_size as usize > epsilon_crypto::blobs::MAX_BLOB_CHUNK_PLAINTEXT_BYTES
        {
            return Err(CoordError::InvalidInput(format!(
                "StagedBlobCapV1 chunk_size {} out of bounds",
                self.chunk_size
            )));
        }
        if self.total_chunks == 0 {
            return Err(CoordError::InvalidInput(
                "StagedBlobCapV1 total_chunks must be >= 1".to_owned(),
            ));
        }
        if self.media_type.trim().is_empty() {
            return Err(CoordError::InvalidInput(
                "StagedBlobCapV1 media_type must not be empty".to_owned(),
            ));
        }
        Ok(())
    }
}

/// Fail-closed `SEC-11` guard verifying whether an artifact belonging to `(project_slug, scope_id,
/// tree_path, is_user_agent)` is permitted to stage onto a Tier A public relay (`ADR 0029`).
///
/// Rejects ANY artifact that:
/// - belongs to `UserAgent` (`is_user_agent == true` or `scope_id == "user_agent"`), OR
/// - targets or descends from any project in `sealed_projects` (case-insensitive, normalized
///   across `:`, `/`, `.`, and fail-closed on `..` traversal!).
pub fn ensure_blob_allowed_for_tier_a(
    project_slug: Option<&ProjectSlug>,
    scope_id: Option<&str>,
    tree_path: Option<&str>,
    is_user_agent: bool,
    sealed_projects: &BTreeSet<ProjectSlug>,
) -> CoordResult<()> {
    if is_user_agent {
        return Err(CoordError::PolicyDenied(
            "SEC-11: UserAgent artifacts MUST NEVER be staged onto Tier A public relays".to_owned(),
        ));
    }
    if let Some(scope) = scope_id {
        let trimmed = scope.trim();
        if is_user_agent_or_cos_identifier(trimmed) {
            return Err(CoordError::PolicyDenied(
                "SEC-11: UserAgent/CoS scope artifacts MUST NEVER be staged onto Tier A public relays"
                    .to_owned(),
            ));
        }
        if scope_matches_sealed_project(trimmed, sealed_projects) {
            return Err(CoordError::PolicyDenied(format!(
                "SEC-11: Sealed scope '{trimmed}' artifacts MUST NEVER be staged onto Tier A public relays"
            )));
        }
    }
    if let Some(slug) = project_slug
        && slug_matches_sealed(slug, sealed_projects)
    {
        return Err(CoordError::PolicyDenied(format!(
            "SEC-11: Sealed project '{}' artifacts MUST NEVER be staged onto Tier A public relays",
            slug.as_str()
        )));
    }
    if let Some(path) = tree_path {
        if is_user_agent_or_cos_identifier(path) {
            return Err(CoordError::PolicyDenied(format!(
                "SEC-11: UserAgent/CoS path '{path}' artifacts MUST NEVER be staged onto Tier A public relays"
            )));
        }
        if path_matches_sealed_project(path, sealed_projects) {
            return Err(CoordError::PolicyDenied(format!(
                "SEC-11: Sealed path '{path}' artifacts MUST NEVER be staged onto Tier A public relays"
            )));
        }
    }
    Ok(())
}
