//! Unified fail-closed target node routing & remote live streaming state machine
//! (ADR 0024 Proposed, ADR 0025).

use std::borrow::Cow;

use epsilon_proto::{EventScope, NodeHealthState, PeerId, TransportPath};
use serde::{Deserialize, Serialize};

/// Target execution node for any UI command or RPC effect (`ADR 0024`, `ADR 0025`).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Default, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum TargetNode {
    #[default]
    Local,
    Remote(PeerId),
}

impl TargetNode {
    pub fn peer_id(&self) -> Option<&PeerId> {
        match self {
            Self::Local => None,
            Self::Remote(peer) => Some(peer),
        }
    }

    pub fn is_remote(&self) -> bool {
        matches!(self, Self::Remote(_))
    }
}

/// Access classification of an RPC method under ADR 0024 fail-closed peer authorization.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RpcAccessClass {
    ReadOnly,
    LocalOrWritablePeer,
    LocalOnly,
}

/// Structured fail-closed reason why a mutation targeting a node is denied (`ADR 0024`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "reason", rename_all = "snake_case")]
pub enum ReadOnlyReason {
    PeerUnknown,
    PeerRevoked,
    PeerOffline,
    PeerUnhealthy { state: NodeHealthState },
    EphemeralVmReadOnly,
    MethodLocalOnly,
    PinnedNodeOffline { node_label: String },
}

impl ReadOnlyReason {
    pub fn user_message(&self) -> Cow<'static, str> {
        match self {
            Self::PeerUnknown => {
                Cow::Borrowed("Read-only remote peer (unknown node) — mutations are disabled")
            }
            Self::PeerRevoked => {
                Cow::Borrowed("Peer revoked — mutations are blocked (fail-closed)")
            }
            Self::PeerOffline => Cow::Borrowed("Remote peer is offline — mutations are disabled"),
            Self::PeerUnhealthy { .. } => {
                Cow::Borrowed("Remote peer is unhealthy — mutations are disabled")
            }
            Self::EphemeralVmReadOnly => {
                Cow::Borrowed("Ephemeral VM peer is fail-closed read-only — mutations are disabled")
            }
            Self::MethodLocalOnly => {
                Cow::Borrowed("This operation is restricted to the local daemon")
            }
            Self::PinnedNodeOffline { node_label } => Cow::Owned(format!(
                "Pinned node '{node_label}' is offline — read-only (prompts are paused until it reconnects)"
            )),
        }
    }
}

/// Result of checking whether a [`TargetNode`] permits a mutation of class [`RpcAccessClass`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum WritabilityCheck {
    Writable,
    ReadOnly { reason: ReadOnlyReason },
}

impl WritabilityCheck {
    pub fn is_writable(&self) -> bool {
        matches!(self, Self::Writable)
    }
}

/// Multi-node event stream key supporting lossless catch-up across local & remote peers (`PR-05`).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct PeerSubscriptionKey {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub peer_id: Option<PeerId>,
    pub scope: EventScope,
}

/// Lifecycle phase of a remote peer's live event stream (`ADR 0024`, `ADR 0025`).
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(tag = "phase", rename_all = "snake_case")]
pub enum PeerStreamPhase {
    #[default]
    Idle,
    Connecting {
        attempt: u32,
    },
    Live {
        transport_path: TransportPath,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        rtt_ms: Option<u32>,
        last_seen_seq: u64,
    },
    CatchingUp {
        target_seq: u64,
    },
    PollingFallback {
        reason: String,
        poll_interval_ms: u64,
        next_poll_at_ms: u64,
    },
    Revoked {
        message: String,
    },
}

/// Watermark + lifecycle record per `(Option<PeerId>, EventScope)` subscription.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct PeerSubscriptionRecord {
    pub last_seen_seq: u64,
    pub active: bool,
    pub phase: PeerStreamPhase,
}
