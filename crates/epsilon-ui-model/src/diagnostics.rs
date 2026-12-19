//! Pure-Rust on-demand Diagnostics projections & mesh peer join helpers (`[D71]`, `[D72]`, ADR 0025).

use std::collections::{BTreeMap, BTreeSet};

use epsilon_proto::{
    GatewayNodeSnapshot, MeshErrorKind, NodeHealthState, NodeTrustTier, PeerId, PeerRecord,
    SignedNodeCert, TransportPath,
};
use serde::{Deserialize, Serialize};

use crate::state::WebUiState;

/// Borrowed joined view combining live `mesh.gateway.snapshot` node state with
/// persisted `mesh.list` peer directory metadata (`[D71]`, `[D72]`).
#[derive(Debug, Clone)]
pub struct JoinedPeer<'a> {
    pub peer_id: &'a PeerId,
    pub label: &'a str,
    pub trust_tier: NodeTrustTier,
    pub is_local: bool,
    pub online: Option<bool>,
    pub health_state: Option<NodeHealthState>,
    pub transport_path: TransportPath,
    pub rtt_ms: Option<u32>,
    pub active_addr: Option<&'a str>,
    pub daemon_version: Option<&'a str>,
    pub protocol_version: Option<u32>,
    pub last_error_code: Option<MeshErrorKind>,
    pub last_error: Option<&'a str>,
    pub can_enroll_ephemeral: bool,
    pub revoked: bool,
    pub direct_addrs: &'a [String],
    pub relay_url: Option<&'a str>,
    pub last_refreshed_ms: Option<u64>,
    pub last_seen_ms: Option<u64>,
}

/// Owned serializable peer summary used in cross-surface `DiagnosticsView` / FFI JSON projections.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct JoinedPeerSummary {
    pub peer_id: PeerId,
    pub label: String,
    pub trust_tier: NodeTrustTier,
    pub is_local: bool,
    pub online: Option<bool>,
    pub health_state: Option<NodeHealthState>,
    pub transport_path: TransportPath,
    pub rtt_ms: Option<u32>,
    pub active_addr: Option<String>,
    pub daemon_version: Option<String>,
    pub protocol_version: Option<u32>,
    pub last_error_code: Option<MeshErrorKind>,
    pub last_error: Option<String>,
    pub can_enroll_ephemeral: bool,
    pub revoked: bool,
    pub direct_addrs: Vec<String>,
    pub relay_url: Option<String>,
    pub last_refreshed_ms: Option<u64>,
    pub last_seen_ms: Option<u64>,
    pub writable: bool,
}

impl JoinedPeer<'_> {
    pub fn to_summary(&self, writable: bool) -> JoinedPeerSummary {
        JoinedPeerSummary {
            peer_id: self.peer_id.clone(),
            label: self.label.to_owned(),
            trust_tier: self.trust_tier,
            is_local: self.is_local,
            online: self.online,
            health_state: self.health_state,
            transport_path: self.transport_path,
            rtt_ms: self.rtt_ms,
            active_addr: self.active_addr.map(str::to_owned),
            daemon_version: self.daemon_version.map(str::to_owned),
            protocol_version: self.protocol_version,
            last_error_code: self.last_error_code,
            last_error: self.last_error.map(str::to_owned),
            can_enroll_ephemeral: self.can_enroll_ephemeral,
            revoked: self.revoked,
            direct_addrs: self.direct_addrs.to_vec(),
            relay_url: self.relay_url.map(str::to_owned),
            last_refreshed_ms: self.last_refreshed_ms,
            last_seen_ms: self.last_seen_ms,
            writable,
        }
    }
}

/// Resolve the human-readable label of the local mesh node with deterministic fallbacks.
pub fn resolve_local_node_label<'a>(
    state: &'a WebUiState,
    peer_id: &PeerId,
    node_cert: Option<&'a SignedNodeCert>,
) -> &'a str {
    state
        .mesh_nodes
        .iter()
        .find(|n| n.is_local || &n.peer_id == peer_id)
        .map(|n| n.label.as_str())
        .filter(|s| !s.trim().is_empty())
        .or_else(|| {
            state
                .peer_labels
                .get(peer_id)
                .map(|s| s.as_str())
                .filter(|s| !s.trim().is_empty())
        })
        .or_else(|| {
            node_cert
                .map(|c| c.claims.label.as_str())
                .filter(|s| !s.trim().is_empty())
        })
        .unwrap_or("local")
}

/// Deterministically join live `mesh_nodes` with persisted `mesh_peers` without duplicating peers.
pub fn collect_joined_peers<'a>(state: &'a WebUiState) -> Vec<JoinedPeer<'a>> {
    let mut seen: BTreeSet<&'a str> = BTreeSet::new();
    let mut joined: Vec<JoinedPeer<'a>> =
        Vec::with_capacity(state.mesh_nodes.len() + state.mesh_peers.len());

    for node in &state.mesh_nodes {
        seen.insert(node.peer_id.as_str());
        let peer_rec = find_peer_record(&state.mesh_peers, &node.peer_id);
        joined.push(join_node_and_peer(node, peer_rec));
    }

    for peer in &state.mesh_peers {
        if seen.insert(peer.peer_id.as_str()) {
            let is_local = state
                .local_peer_id
                .as_ref()
                .is_some_and(|id| id == &peer.peer_id);
            joined.push(JoinedPeer {
                peer_id: &peer.peer_id,
                label: peer.label.as_str(),
                trust_tier: peer.trust_tier,
                is_local,
                online: None,
                health_state: if peer.revoked {
                    Some(NodeHealthState::Revoked)
                } else {
                    None
                },
                transport_path: if is_local {
                    TransportPath::Local
                } else {
                    TransportPath::Unknown
                },
                rtt_ms: None,
                active_addr: None,
                daemon_version: None,
                protocol_version: None,
                last_error_code: None,
                last_error: None,
                can_enroll_ephemeral: peer.can_enroll_ephemeral,
                revoked: peer.revoked,
                direct_addrs: peer.direct_addrs.as_slice(),
                relay_url: peer.relay_url.as_deref(),
                last_refreshed_ms: None,
                last_seen_ms: peer.last_seen_ms,
            });
        }
    }

    joined
}

pub fn find_peer_record<'a>(peers: &'a [PeerRecord], peer_id: &PeerId) -> Option<&'a PeerRecord> {
    peers.iter().find(|p| &p.peer_id == peer_id)
}

pub fn join_node_and_peer<'a>(
    node: &'a GatewayNodeSnapshot,
    peer: Option<&'a PeerRecord>,
) -> JoinedPeer<'a> {
    let label = if !node.label.trim().is_empty() {
        node.label.as_str()
    } else if let Some(p) = peer {
        p.label.as_str()
    } else {
        ""
    };
    JoinedPeer {
        peer_id: &node.peer_id,
        label,
        trust_tier: node.trust_tier,
        is_local: node.is_local,
        online: Some(node.online),
        health_state: node.health_state,
        transport_path: node.transport_path,
        rtt_ms: node.rtt_ms,
        active_addr: node.active_addr.as_deref(),
        daemon_version: node.daemon_version.as_deref(),
        protocol_version: node.protocol_version,
        last_error_code: node.last_error_code,
        last_error: node.last_error.as_deref(),
        can_enroll_ephemeral: peer.is_some_and(|p| p.can_enroll_ephemeral),
        revoked: peer.is_some_and(|p| p.revoked)
            || node.health_state == Some(NodeHealthState::Revoked),
        direct_addrs: peer.map(|p| p.direct_addrs.as_slice()).unwrap_or(&[]),
        relay_url: peer.and_then(|p| p.relay_url.as_deref()),
        last_refreshed_ms: node.last_refreshed_ms,
        last_seen_ms: peer.and_then(|p| p.last_seen_ms),
    }
}

/// Quantize a `spent / cap` ratio into a discrete 5%-step bucket (`0..=100`).
pub fn budget_bar_bucket(spent: u64, cap: u64) -> u8 {
    if spent == 0 || cap == 0 {
        return 0;
    }
    let pct = ((spent as u128).saturating_mul(100) / (cap as u128)).min(100) as u8;
    let rounded = ((pct + 2) / 5).saturating_mul(5).min(100);
    rounded.max(5)
}

/// Extract structured `(id, label)` choices from an `InboxProjectionItem`'s metadata (`OPP-07`).
pub fn extract_projection_choices(metadata: &BTreeMap<String, String>) -> Vec<(String, String)> {
    if let Some(raw_json) = metadata.get("choices_json")
        && let Ok(serde_json::Value::Array(arr)) =
            serde_json::from_str::<serde_json::Value>(raw_json)
    {
        let mut out = Vec::with_capacity(arr.len());
        for entry in arr {
            match entry {
                serde_json::Value::Object(obj) => {
                    let id = obj
                        .get("id")
                        .and_then(serde_json::Value::as_str)
                        .map(str::trim)
                        .filter(|s| !s.is_empty());
                    let label = obj
                        .get("label")
                        .and_then(serde_json::Value::as_str)
                        .map(str::trim)
                        .filter(|s| !s.is_empty());
                    if let Some(id_val) = id.or(label) {
                        out.push((id_val.to_owned(), label.unwrap_or(id_val).to_owned()));
                    }
                }
                serde_json::Value::String(s) => {
                    let trimmed = s.trim();
                    if !trimmed.is_empty() {
                        out.push((trimmed.to_owned(), trimmed.to_owned()));
                    }
                }
                _ => {}
            }
        }
        if !out.is_empty() {
            return out;
        }
    }
    if let Some(choices_raw) = metadata.get("choices")
        && !choices_raw.trim().is_empty()
    {
        let sep = if choices_raw.contains('|') { '|' } else { ',' };
        return choices_raw
            .split(sep)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(|s| (s.to_owned(), s.to_owned()))
            .collect();
    }
    Vec::new()
}

/// Extract structured action names from an `InboxProjectionItem`'s metadata (`OPP-07`).
pub fn extract_projection_actions(metadata: &BTreeMap<String, String>) -> Vec<String> {
    if let Some(raw_json) = metadata.get("actions_json")
        && let Ok(serde_json::Value::Array(arr)) =
            serde_json::from_str::<serde_json::Value>(raw_json)
    {
        let mut out = Vec::with_capacity(arr.len());
        for entry in arr {
            match entry {
                serde_json::Value::String(s) => {
                    let trimmed = s.trim();
                    if !trimmed.is_empty() {
                        out.push(trimmed.to_owned());
                    }
                }
                serde_json::Value::Object(obj) => {
                    let name = obj
                        .get("id")
                        .or_else(|| obj.get("name"))
                        .or_else(|| obj.get("action"))
                        .and_then(serde_json::Value::as_str)
                        .map(str::trim)
                        .filter(|s| !s.is_empty());
                    if let Some(n) = name {
                        out.push(n.to_owned());
                    }
                }
                _ => {}
            }
        }
        if !out.is_empty() {
            return out;
        }
    }
    if let Some(actions_raw) = metadata.get("actions")
        && !actions_raw.trim().is_empty()
    {
        let sep = if actions_raw.contains('|') { '|' } else { ',' };
        return actions_raw
            .split(sep)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_owned)
            .collect();
    }
    Vec::new()
}
