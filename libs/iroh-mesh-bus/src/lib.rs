//! Layer-2 `iroh 1.7` QUIC mesh bus, mutual-TLS RPC stream transport, pluggable fail-closed
//! [`StreamAuthorizer`] seam, OS key-file persistence (`0600` + `O_NOFOLLOW` + `O_NONBLOCK`),
//! and generic peer/replay stores re-exported from [`mesh_crypto::peer_store`].

pub mod alpn;
pub mod authz;
pub mod crypto;
pub mod iroh_transport;
pub mod mobile_peer;

pub use alpn::{
    ActiveAlpnKind, BusAlpnConfig, DEFAULT_NODE_CAPABILITIES, EPSILON_BUS_ALPN, EPSILON_PAIR_ALPN,
    EPSILON_RPC_ALPN,
};
pub use authz::{
    ActiveConnAuthSnapshot, ConnAuthMeta, InboundBusAuth, MeshControlAuthorizer, StreamAuthorizer,
    extract_optional_auth_field,
};
pub use crypto::Ed25519KeyPairExt;
pub use iroh_transport::{
    AuthenticatedInboundFrame, AuthenticatedRpcStream, DEFAULT_FRAME_TIMEOUT,
    DEFAULT_HANDSHAKE_TIMEOUT, DEFAULT_MAX_CONCURRENT_STREAMS, DEFAULT_MAX_ENDPOINT_OBSERVATIONS,
    DEFAULT_MAX_INBOX_FRAMES, DEFAULT_MAX_RPC_STREAMS, DEFAULT_POOLED_LIVENESS_TIMEOUT,
    InboundPairStream, InboundRpcStream, IrohBusConfig, IrohBusTransport, KeySource,
    LocalEndpointSnapshot, MAX_ALPN_LEN, MAX_CAPABILITIES, MAX_CAPABILITY_LEN,
    MAX_CONCURRENT_PAIR_CONNECTIONS, MAX_DAEMON_VERSION_LEN, MAX_DIRECT_ADDRS, MAX_FRAME_BYTES,
    MAX_HANDSHAKE_BYTES, NegotiatedRpcStreamMeta, OutboundRpcStream, PairRecvStream,
    PairSendStream, PeerConnectionTelemetry, PeerEndpointObserved, PeerTransportTelemetry,
    RelayConfig, RpcStreamHello, RpcStreamWelcome, dial_pair_stream_ephemeral,
    dial_pair_stream_ephemeral_with_alpn, inspect_connection_telemetry,
    perform_rpc_stream_client_handshake, perform_rpc_stream_client_handshake_with_validator,
    perform_rpc_stream_server_handshake, perform_rpc_stream_server_handshake_with_validator,
    validate_http_relay_url,
};
pub use mesh_crypto::peer_store::*;
pub use mesh_crypto::{
    BusTransport, Clock, Clock as BusClock, CryptoError as BusError, CryptoResult as BusResult,
};
pub use mobile_peer::{
    ContactCardFuture, ContactCardResolver, DEFAULT_HANDSHAKE_TIMEOUT_MS,
    DEFAULT_STAGE1_TIMEOUT_MS, DEFAULT_STAGE2_TIMEOUT_MS, DEFAULT_STAGE3_TIMEOUT_MS,
    DEFAULT_SUSPEND_DRAIN_TIMEOUT_MS, MAX_DIAL_TIMEOUT_MS, MAX_DRAIN_TIMEOUT_MS,
    MIN_DIAL_TIMEOUT_MS, MIN_DRAIN_TIMEOUT_MS, MobileIrohPeer, MobilePeerConfig,
    MobilePeerConnectionInfo, MobilePeerConnectionStatus, MobilePeerCredentials, MobilePeerEntry,
    MobilePeerError, MobilePeerEvent, MobilePeerEventCallback, MobilePeerTelemetry,
    MobilePeerTimeouts, MobileScopeValidator, ResolvedContactCard, bind_client_endpoint,
};
