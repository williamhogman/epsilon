//! Epsilon 1st-Party Zero-Trust Relay UX domain schemas, mandatory `SEC-11` `Sealed` project
//! exclusion filters for Tier A public relays, and deterministic `AgentTree` fleet auto-routing
//! (ADR 0028, ADR 0029).

use std::collections::{BTreeMap, BTreeSet};

use epsilon_crypto::keys::{
    CHACHA20_POLY1305_KEY_LEN, CHACHA20_POLY1305_NONCE_LEN, Ed25519KeyPair,
};
pub use epsilon_crypto::push::{
    PUSH_ALERT_VERSION, PushAlertAction, PushAlertKind, PushAlertPlaintextV1, SEALED_PUSH_BODY,
    SEALED_PUSH_TITLE, SealedPushEnvelope,
};
use epsilon_proto::{PeerId, ProjectRecord, ProjectSlug};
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
    let first_seg = norm.trim_start_matches('/').split('/').next().unwrap_or("");
    if first_seg.is_empty() {
        return false;
    }
    sealed_projects
        .iter()
        .any(|s| s.as_str().eq_ignore_ascii_case(first_seg))
}

/// Return `true` iff a `ScopeSyncLog` `scope_id` (e.g. `project:<slug>`, `swarm:<slug>/...`,
/// `project:<slug>.sub`, or `/<slug>/...`) belongs to any project in `sealed_projects`
/// (case-insensitive, normalized across `:`, `/`, `.`, and fail-closed on `..` traversal).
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
    let normalized = scope_id.trim().replace('\\', "/");
    let lower = normalized.to_ascii_lowercase();
    // Strip optional leading namespace prefix (`project:` / `swarm:` / `project/` / `swarm/` / `project.` / `swarm.`).
    let stripped = lower
        .strip_prefix("project:")
        .or_else(|| lower.strip_prefix("swarm:"))
        .or_else(|| lower.strip_prefix("project/"))
        .or_else(|| lower.strip_prefix("swarm/"))
        .or_else(|| lower.strip_prefix("project."))
        .or_else(|| lower.strip_prefix("swarm."))
        .unwrap_or(lower.as_str());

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
