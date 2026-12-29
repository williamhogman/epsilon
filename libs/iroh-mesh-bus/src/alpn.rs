//! Configurable QUIC ALPN identifiers, default node capabilities, and cryptographic
//! [`ProtocolDomain`] configuration for [`crate::IrohBusTransport`] and
//! [`crate::MobileIrohPeer`].

use mesh_crypto::ProtocolDomain;

/// Default Epsilon QUIC ALPN for the multiplexed peer bus (`/epsilon/bus/1`).
pub const EPSILON_BUS_ALPN: &[u8] = b"/epsilon/bus/1";

/// Default Epsilon QUIC ALPN for full-duplex RPC streams (`/epsilon/rpc/1`).
pub const EPSILON_RPC_ALPN: &[u8] = b"/epsilon/rpc/1";

/// Default Epsilon QUIC ALPN for ephemeral v3 pairing (`/epsilon/pair/1`).
pub const EPSILON_PAIR_ALPN: &[u8] = b"/epsilon/pair/1";

/// Default mesh capabilities advertised during bus & RPC handshakes.
pub const DEFAULT_NODE_CAPABILITIES: &[&str] = &[
    "rpc_stream_v1",
    "addr_gossip_v1",
    "node_summary_v1",
    "mutating_rpc_v1",
    "compat_params_v1",
];

/// Identifies which QUIC ALPN an active connection serves.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ActiveAlpnKind {
    Bus,
    Rpc,
}

/// Configurable QUIC ALPN identifiers, default capabilities, and cryptographic protocol domain.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BusAlpnConfig {
    pub bus_alpn: Vec<u8>,
    pub rpc_alpn: Vec<u8>,
    pub pair_alpn: Vec<u8>,
    pub default_capabilities: Vec<String>,
    pub protocol_domain: ProtocolDomain,
}

impl BusAlpnConfig {
    /// Epsilon's default ALPNs (`b"/epsilon/bus/1"`, `b"/epsilon/rpc/1"`, `b"/epsilon/pair/1"`),
    /// capabilities (`DEFAULT_NODE_CAPABILITIES`), and `ProtocolDomain::EPSILON_DEFAULT` —
    /// byte-for-byte identical to historical `epsilon-bus` wire traffic.
    pub fn epsilon_default() -> Self {
        Self {
            bus_alpn: EPSILON_BUS_ALPN.to_vec(),
            rpc_alpn: EPSILON_RPC_ALPN.to_vec(),
            pair_alpn: EPSILON_PAIR_ALPN.to_vec(),
            default_capabilities: DEFAULT_NODE_CAPABILITIES
                .iter()
                .map(|cap| (*cap).to_owned())
                .collect(),
            protocol_domain: ProtocolDomain::EPSILON_DEFAULT,
        }
    }

    /// Return the wire ALPN bytes for `kind`.
    pub fn alpn_bytes(&self, kind: ActiveAlpnKind) -> &[u8] {
        match kind {
            ActiveAlpnKind::Bus => &self.bus_alpn,
            ActiveAlpnKind::Rpc => &self.rpc_alpn,
        }
    }
}

impl Default for BusAlpnConfig {
    fn default() -> Self {
        Self::epsilon_default()
    }
}
