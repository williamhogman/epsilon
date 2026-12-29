//! Real `iroh 1.7.0` QUIC [`BusTransport`] and full-duplex RPC stream transport with pluggable
//! mutual zero-trust [`StreamAuthorizer`] handshakes, configurable [`BusAlpnConfig`], live
//! inbound+outbound cascading revocation kill-switch, 3-layer self-healing peer address refresh,
//! and native path/RTT telemetry.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::PathBuf;
use std::str::FromStr;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex as StdMutex, RwLock as StdRwLock};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use async_trait::async_trait;
use iroh::endpoint::{
    ApplicationClose, BindError, BindOpts, Connection, ConnectionError, NetReportConfig,
    PortmapperConfig, ReadError, ReadExactError, RecvStream, SendStream, VarInt,
    WeakConnectionHandle, WriteError, presets,
};
use iroh::protocol::{AcceptError, ProtocolHandler, Router};
use iroh::{
    Endpoint, EndpointAddr, EndpointId, RelayMode, RelayUrl, SecretKey, TransportAddr, Watcher,
};
use mesh_crypto::{
    AuthorizedNode, BusTransport, Clock, CryptoError as BusError, CryptoResult as BusResult,
    MeshNodeAuthorizer, default_validate_scope,
};
use mesh_wire::{
    PeerId, RPC_PROTOCOL_VERSION_CURRENT, RPC_PROTOCOL_VERSION_MIN, SignedNodeCert, TransportLayer,
    TransportPath,
};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use tokio::sync::{Mutex as AsyncMutex, Semaphore, mpsc, watch};
use url::Url;

pub use crate::alpn::{
    ActiveAlpnKind, BusAlpnConfig, DEFAULT_NODE_CAPABILITIES, EPSILON_BUS_ALPN, EPSILON_PAIR_ALPN,
    EPSILON_RPC_ALPN,
};
use crate::authz::{
    ActiveConnAuthSnapshot, ConnAuthMeta, InboundBusAuth, MeshControlAuthorizer, StreamAuthorizer,
};
use crate::crypto::{Ed25519KeyPair, Ed25519KeyPairExt, Ed25519Verifier};

/// Maximum application frame payload size in bytes (16 MiB).
pub const MAX_FRAME_BYTES: usize = 16 * 1024 * 1024;

/// Maximum serialized handshake message size in bytes (64 KiB).
pub const MAX_HANDSHAKE_BYTES: usize = 64 * 1024;

/// Maximum application-level sub-ALPN length in bytes.
pub const MAX_ALPN_LEN: usize = 256;

/// Maximum direct IP socket addresses accepted in an endpoint advertisement.
pub const MAX_DIRECT_ADDRS: usize = 32;

/// Maximum capability tokens accepted during handshake negotiation.
pub const MAX_CAPABILITIES: usize = 64;

/// Maximum length in bytes of a single capability token.
pub const MAX_CAPABILITY_LEN: usize = 64;

/// Maximum length in bytes of an advertised daemon version string.
pub const MAX_DAEMON_VERSION_LEN: usize = 128;

/// Default timeout for the mutual zero-trust stream handshake.
pub const DEFAULT_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);

/// Default timeout for reading or writing a single bounded application frame.
pub const DEFAULT_FRAME_TIMEOUT: Duration = Duration::from_secs(30);

/// Default fast liveness timeout when opening/handshaking on a reused pooled connection.
pub const DEFAULT_POOLED_LIVENESS_TIMEOUT: Duration = Duration::from_secs(2);

/// Default bounded inbox queue capacity for received bus application frames.
pub const DEFAULT_MAX_INBOX_FRAMES: usize = 256;

/// Default bounded queue capacity for accepted full-duplex RPC streams.
pub const DEFAULT_MAX_RPC_STREAMS: usize = 64;

/// Default bounded queue capacity for post-auth [`PeerEndpointObserved`] notifications.
pub const DEFAULT_MAX_ENDPOINT_OBSERVATIONS: usize = 256;

/// Default maximum concurrent incoming bidirectional stream handlers.
pub const DEFAULT_MAX_CONCURRENT_STREAMS: usize = 128;

const WIRE_VERSION: u8 = 1;
const FRAME_ACK_OK: u8 = 0x00;
const FRAME_ACK_ERR: u8 = 0x01;
const READ_CHUNK_CAP: usize = 64 * 1024;

pub(crate) const ERR_SHUTDOWN: VarInt = VarInt::from_u32(0);
pub(crate) const ERR_UNAUTHORIZED: VarInt = VarInt::from_u32(1);
pub(crate) const ERR_PROTOCOL: VarInt = VarInt::from_u32(2);
pub(crate) const ERR_STREAM_TIMEOUT: VarInt = VarInt::from_u32(3);

fn default_wire_version() -> u8 {
    WIRE_VERSION
}

fn default_protocol_version() -> u32 {
    RPC_PROTOCOL_VERSION_MIN
}

/// Authenticated inbound application frame received over the bus ALPN (`SEC-02`).
///
/// When authenticated with a [`SignedNodeCert`], `auth_node` carries the live mTLS-verified
/// [`AuthorizedNode`] extracted directly from the peer's presented certificate.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthenticatedInboundFrame<CertScope = String> {
    pub from: PeerId,
    pub alpn: String,
    pub payload: Vec<u8>,
    pub auth_node: Option<AuthorizedNode<CertScope>>,
}

/// Real-time `iroh 1.7.0` path, RTT, and negotiated protocol/capability telemetry for a peer
/// (ADR 0024).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PeerTransportTelemetry {
    pub peer_id: PeerId,
    pub transport_path: TransportPath,
    pub rtt_ms: Option<u32>,
    pub active_addr: Option<String>,
    pub connected: bool,
    pub negotiated_protocol: Option<u32>,
    pub remote_daemon_version: Option<String>,
    pub remote_capabilities: Vec<String>,
}

impl PeerTransportTelemetry {
    fn disconnected(peer_id: PeerId, meta: Option<&PeerNegotiatedMeta>) -> Self {
        Self {
            peer_id,
            transport_path: TransportPath::Unknown,
            rtt_ms: None,
            active_addr: None,
            connected: false,
            negotiated_protocol: meta.map(|m| m.negotiated_protocol),
            remote_daemon_version: meta.and_then(|m| m.remote_daemon_version.clone()),
            remote_capabilities: meta
                .map(|m| m.remote_capabilities.clone())
                .unwrap_or_default(),
        }
    }
}

/// Post-authentication peer endpoint observation captured from an in-handshake advertisement
/// (Layer A) or explicit update (Layer C), emitted so the daemon can debounce-persist updated
/// `direct_addrs` and `relay_url` to `peers.json` (ADR 0024).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PeerEndpointObserved {
    pub peer_id: PeerId,
    pub direct_addrs: Vec<String>,
    pub relay_url: Option<String>,
    pub endpoint_epoch_ms: Option<u64>,
    pub observed_at_ms: u64,
}

/// Snapshot of this transport's local direct socket addresses and relay URL (Layer C, ADR 0024).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LocalEndpointSnapshot {
    pub peer_id: PeerId,
    pub direct_addrs: Vec<String>,
    pub relay_url: Option<String>,
    pub observed_at_ms: u64,
}

/// Mutually authenticated full-duplex bidirectional QUIC stream over the RPC ALPN,
/// ready for direct NDJSON RPC + Event streaming.
pub struct AuthenticatedRpcStream<CertScope = String> {
    pub peer_id: PeerId,
    pub auth_node: AuthorizedNode<CertScope>,
    pub negotiated_protocol: u32,
    pub remote_daemon_version: Option<String>,
    pub remote_capabilities: Vec<String>,
    pub telemetry: PeerTransportTelemetry,
    pub recv: RecvStream,
    pub send: SendStream,
}

impl<CertScope: fmt::Debug> fmt::Debug for AuthenticatedRpcStream<CertScope> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AuthenticatedRpcStream")
            .field("peer_id", &self.peer_id)
            .field("auth_node", &self.auth_node)
            .field("negotiated_protocol", &self.negotiated_protocol)
            .field("remote_daemon_version", &self.remote_daemon_version)
            .field("remote_capabilities", &self.remote_capabilities)
            .field("telemetry", &self.telemetry)
            .finish()
    }
}

/// Client handshake message sent first on every RPC bidirectional stream.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RpcStreamHello<CertScope = String> {
    #[serde(default = "default_wire_version")]
    pub wire_version: u8,
    #[serde(default = "default_protocol_version")]
    pub protocol_min: u32,
    #[serde(default = "default_protocol_version")]
    pub protocol_max: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub daemon_version: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub capabilities: Vec<String>,
    pub node_cert: SignedNodeCert<CertScope>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub advertised_addrs: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub advertised_relay_url: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub endpoint_epoch_ms: Option<u64>,
}

/// Server handshake response returned on every RPC bidirectional stream.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum RpcStreamWelcome<CertScope = String> {
    Accepted {
        #[serde(default = "default_wire_version")]
        wire_version: u8,
        #[serde(default = "default_protocol_version")]
        protocol_min: u32,
        #[serde(default = "default_protocol_version")]
        protocol_max: u32,
        #[serde(default = "default_protocol_version")]
        negotiated_protocol: u32,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        daemon_version: Option<String>,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        capabilities: Vec<String>,
        node_cert: Box<SignedNodeCert<CertScope>>,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        advertised_addrs: Vec<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        advertised_relay_url: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        endpoint_epoch_ms: Option<u64>,
    },
    Rejected {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        code: Option<String>,
        reason: String,
    },
}

/// Live QUIC path telemetry observed on an `iroh` [`Connection`] (ADR 0024).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PeerConnectionTelemetry {
    pub transport_path: TransportPath,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rtt_ms: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub active_addr: Option<String>,
}

/// Inspect `iroh 1.7.0`'s live [`Connection::paths()`] to report direct vs. relay path,
/// round-trip latency in milliseconds, and selected remote address (ADR 0024).
pub fn inspect_connection_telemetry(conn: &Connection) -> PeerConnectionTelemetry {
    if conn.close_reason().is_some() {
        return PeerConnectionTelemetry {
            transport_path: TransportPath::Unreachable,
            rtt_ms: None,
            active_addr: None,
        };
    }

    let paths = conn.paths();
    let chosen = paths
        .iter()
        .find(|p| p.is_selected())
        .or_else(|| paths.iter().find(|p| p.is_ip()))
        .or_else(|| paths.iter().next());

    let Some(path) = chosen else {
        return PeerConnectionTelemetry {
            transport_path: TransportPath::Unknown,
            rtt_ms: None,
            active_addr: None,
        };
    };

    let transport_path = if path.is_ip() {
        TransportPath::DirectQuic
    } else if path.is_relay() {
        TransportPath::Relay
    } else {
        TransportPath::Unknown
    };

    let rtt_ms = Some(path.rtt().as_millis().min(u128::from(u64::MAX)) as u64);
    let active_addr = Some(match path.remote_addr() {
        TransportAddr::Ip(sock) => sock.to_string(),
        TransportAddr::Relay(url) => url.to_string(),
        other => other.to_string(),
    });

    PeerConnectionTelemetry {
        transport_path,
        rtt_ms,
        active_addr,
    }
}

/// Mutually authenticated metadata produced by a completed RPC stream handshake.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NegotiatedRpcStreamMeta<CertScope = String> {
    pub remote_peer_id: PeerId,
    pub authorized: AuthorizedNode<CertScope>,
    pub protocol_version: u32,
    pub daemon_version: String,
    pub capabilities: Vec<String>,
    pub advertised_addrs: Vec<String>,
    pub advertised_relay_url: Option<String>,
    pub telemetry: PeerConnectionTelemetry,
}

/// Canonical alias for an accepted inbound full-duplex RPC stream.
pub type InboundRpcStream<CertScope = String> = AuthenticatedRpcStream<CertScope>;

/// Canonical alias for a dialed outbound full-duplex RPC stream.
pub type OutboundRpcStream<CertScope = String> = AuthenticatedRpcStream<CertScope>;

fn classify_rpc_auth_rejection_code<CertScope>(
    authorizer: &MeshNodeAuthorizer<CertScope>,
    remote_peer_id: &PeerId,
    err: &BusError,
) -> &'static str {
    if authorizer.is_peer_revoked(remote_peer_id)
        || matches!(err, BusError::Unauthorized(msg) if msg.contains("revoked"))
    {
        "revoked"
    } else {
        "unauthorized"
    }
}

async fn send_rpc_welcome_rejection(send: &mut SendStream, code: Option<&str>, reason: String) {
    let rejection: RpcStreamWelcome<String> = RpcStreamWelcome::Rejected {
        code: code.map(ToOwned::to_owned),
        reason,
    };
    let _ = tokio::time::timeout(
        Duration::from_secs(1),
        write_handshake_msg(send, &rejection),
    )
    .await;
    let _ = send.finish();
    // Briefly wait for the peer's QUIC stack to ACK the rejection FIN before closing so
    // clients reliably receive the structured `RpcStreamWelcome::Rejected` payload.
    let _ = tokio::time::timeout(Duration::from_millis(100), send.stopped()).await;
}

/// Perform the client side of the canonical mutual zero-trust RPC QUIC stream handshake.
#[allow(clippy::too_many_arguments)]
pub async fn perform_rpc_stream_client_handshake<CertScope>(
    conn: &Connection,
    send: &mut SendStream,
    recv: &mut RecvStream,
    local_cert: &SignedNodeCert<CertScope>,
    authorizer: &MeshNodeAuthorizer<CertScope>,
    advertised_addrs: Vec<String>,
    advertised_relay_url: Option<String>,
    now_ms: u64,
    timeout: Duration,
) -> BusResult<NegotiatedRpcStreamMeta<CertScope>>
where
    CertScope: Clone + AsRef<str> + Serialize + DeserializeOwned,
{
    let default_caps: Vec<String> = DEFAULT_NODE_CAPABILITIES
        .iter()
        .map(|c| (*c).to_owned())
        .collect();
    perform_rpc_stream_client_handshake_with_validator(
        conn,
        send,
        recv,
        local_cert,
        authorizer,
        &default_caps,
        advertised_addrs,
        advertised_relay_url,
        now_ms,
        timeout,
        |scope| default_validate_scope(scope.as_ref()),
    )
    .await
}

/// Perform the client side of the mutual zero-trust RPC QUIC stream handshake with explicit
/// advertised capabilities and a custom certificate scope validator.
#[allow(clippy::too_many_arguments)]
pub async fn perform_rpc_stream_client_handshake_with_validator<CertScope, F>(
    conn: &Connection,
    send: &mut SendStream,
    recv: &mut RecvStream,
    local_cert: &SignedNodeCert<CertScope>,
    authorizer: &MeshNodeAuthorizer<CertScope>,
    capabilities: &[String],
    advertised_addrs: Vec<String>,
    advertised_relay_url: Option<String>,
    now_ms: u64,
    timeout: Duration,
    validate_scope: F,
) -> BusResult<NegotiatedRpcStreamMeta<CertScope>>
where
    CertScope: Clone + AsRef<str> + Serialize + DeserializeOwned,
    F: Fn(&CertScope) -> Result<(), String>,
{
    let remote_peer_id = PeerId::parse(conn.remote_id().to_string()).map_err(|err| {
        conn.close(ERR_UNAUTHORIZED, b"invalid remote peer id");
        BusError::Unauthorized(format!("invalid TLS remote peer id: {err}"))
    })?;

    let hello = RpcStreamHello {
        wire_version: WIRE_VERSION,
        protocol_min: RPC_PROTOCOL_VERSION_MIN,
        protocol_max: RPC_PROTOCOL_VERSION_CURRENT,
        daemon_version: Some(env!("CARGO_PKG_VERSION").to_owned()),
        capabilities: capabilities.to_vec(),
        node_cert: local_cert.clone(),
        advertised_addrs,
        advertised_relay_url,
        endpoint_epoch_ms: Some(now_ms),
    };

    match tokio::time::timeout(timeout, write_handshake_msg(send, &hello)).await {
        Ok(Ok(())) => {}
        Ok(Err(err)) => return Err(err.into_bus_error()),
        Err(_) => {
            let _ = send.reset(ERR_STREAM_TIMEOUT);
            let _ = recv.stop(ERR_STREAM_TIMEOUT);
            return Err(BusError::Io(format!(
                "rpc stream hello write timed out to '{remote_peer_id}'"
            )));
        }
    }

    let welcome: RpcStreamWelcome<CertScope> =
        match tokio::time::timeout(timeout, read_handshake_msg(recv)).await {
            Ok(Ok(msg)) => msg,
            Ok(Err(err)) => return Err(err.into_bus_error()),
            Err(_) => {
                let _ = send.reset(ERR_STREAM_TIMEOUT);
                let _ = recv.stop(ERR_STREAM_TIMEOUT);
                return Err(BusError::Io(format!(
                    "rpc stream welcome read timed out from '{remote_peer_id}'"
                )));
            }
        };

    match welcome {
        RpcStreamWelcome::Rejected { code, reason } => {
            let code_str = code.as_deref().unwrap_or("unauthorized");
            if code_str == "revoked" || code_str == "unauthorized" {
                Err(BusError::Unauthorized(format!(
                    "server '{remote_peer_id}' rejected rpc stream handshake ({code_str}): {reason}"
                )))
            } else {
                Err(BusError::InvalidState(format!(
                    "server '{remote_peer_id}' rejected rpc stream handshake ({code_str}): {reason}"
                )))
            }
        }
        RpcStreamWelcome::Accepted {
            wire_version,
            protocol_min,
            protocol_max,
            negotiated_protocol,
            daemon_version,
            capabilities,
            node_cert,
            advertised_addrs,
            advertised_relay_url,
            ..
        } => {
            if wire_version != WIRE_VERSION {
                conn.close(ERR_PROTOCOL, b"rpc wire_version mismatch");
                return Err(BusError::InvalidState(format!(
                    "server '{remote_peer_id}' returned unsupported RPC wire version {wire_version}"
                )));
            }
            validate_handshake_metadata(daemon_version.as_deref(), &capabilities)?;
            let expected_negotiated = negotiate_protocol_version(
                RPC_PROTOCOL_VERSION_MIN,
                RPC_PROTOCOL_VERSION_CURRENT,
                protocol_min,
                protocol_max,
            )?;
            if negotiated_protocol != expected_negotiated {
                conn.close(ERR_PROTOCOL, b"rpc version_skew");
                return Err(BusError::InvalidState(format!(
                    "server '{remote_peer_id}' negotiated protocol {negotiated_protocol} disagrees with expected {expected_negotiated}"
                )));
            }
            let authorized = authorizer
                .authorize_with_scope_validator(
                    &node_cert,
                    &remote_peer_id,
                    now_ms,
                    &Ed25519Verifier,
                    validate_scope,
                )
                .inspect_err(|_| {
                    conn.close(ERR_UNAUTHORIZED, b"server cert unauthorized");
                })?;

            Ok(NegotiatedRpcStreamMeta {
                remote_peer_id,
                authorized,
                protocol_version: negotiated_protocol,
                daemon_version: daemon_version.unwrap_or_default(),
                capabilities,
                advertised_addrs,
                advertised_relay_url,
                telemetry: inspect_connection_telemetry(conn),
            })
        }
    }
}

/// Perform the server side of the canonical mutual zero-trust RPC QUIC stream handshake.
#[allow(clippy::too_many_arguments)]
pub async fn perform_rpc_stream_server_handshake<CertScope>(
    conn: &Connection,
    send: &mut SendStream,
    recv: &mut RecvStream,
    local_cert: &SignedNodeCert<CertScope>,
    authorizer: &MeshNodeAuthorizer<CertScope>,
    advertised_addrs: Vec<String>,
    advertised_relay_url: Option<String>,
    now_ms: u64,
    timeout: Duration,
) -> BusResult<NegotiatedRpcStreamMeta<CertScope>>
where
    CertScope: Clone + AsRef<str> + Serialize + DeserializeOwned,
{
    let default_caps: Vec<String> = DEFAULT_NODE_CAPABILITIES
        .iter()
        .map(|c| (*c).to_owned())
        .collect();
    perform_rpc_stream_server_handshake_with_validator(
        conn,
        send,
        recv,
        local_cert,
        authorizer,
        &default_caps,
        advertised_addrs,
        advertised_relay_url,
        now_ms,
        timeout,
        |scope| default_validate_scope(scope.as_ref()),
    )
    .await
}

/// Perform the server side of the mutual zero-trust RPC QUIC stream handshake with explicit
/// advertised capabilities and a custom certificate scope validator.
#[allow(clippy::too_many_arguments)]
pub async fn perform_rpc_stream_server_handshake_with_validator<CertScope, F>(
    conn: &Connection,
    send: &mut SendStream,
    recv: &mut RecvStream,
    local_cert: &SignedNodeCert<CertScope>,
    authorizer: &MeshNodeAuthorizer<CertScope>,
    capabilities: &[String],
    advertised_addrs: Vec<String>,
    advertised_relay_url: Option<String>,
    now_ms: u64,
    timeout: Duration,
    validate_scope: F,
) -> BusResult<NegotiatedRpcStreamMeta<CertScope>>
where
    CertScope: Clone + AsRef<str> + Serialize + DeserializeOwned,
    F: Fn(&CertScope) -> Result<(), String>,
{
    let remote_peer_id = PeerId::parse(conn.remote_id().to_string()).map_err(|err| {
        conn.close(ERR_UNAUTHORIZED, b"invalid remote peer id");
        BusError::Unauthorized(format!("invalid TLS remote peer id: {err}"))
    })?;

    let hello: RpcStreamHello<CertScope> =
        match tokio::time::timeout(timeout, read_handshake_msg(recv)).await {
            Ok(Ok(msg)) => msg,
            Ok(Err(err)) => return Err(err.into_bus_error()),
            Err(_) => {
                let _ = send.reset(ERR_STREAM_TIMEOUT);
                let _ = recv.stop(ERR_STREAM_TIMEOUT);
                return Err(BusError::Io(format!(
                    "rpc stream hello read timed out from '{remote_peer_id}'"
                )));
            }
        };

    if hello.wire_version != WIRE_VERSION {
        let reason = format!("unsupported RPC hello wire version {}", hello.wire_version);
        send_rpc_welcome_rejection(send, Some("version_skew"), reason.clone()).await;
        let _ = recv.stop(ERR_PROTOCOL);
        return Err(BusError::InvalidState(format!(
            "rpc client '{remote_peer_id}' rejected (version_skew): {reason}"
        )));
    }

    if let Err(err) =
        validate_handshake_metadata(hello.daemon_version.as_deref(), &hello.capabilities)
    {
        let reason = err.to_string();
        send_rpc_welcome_rejection(send, Some("version_skew"), reason.clone()).await;
        let _ = recv.stop(ERR_PROTOCOL);
        return Err(err);
    }

    let authorized = match authorizer.authorize_with_scope_validator(
        &hello.node_cert,
        &remote_peer_id,
        now_ms,
        &Ed25519Verifier,
        validate_scope,
    ) {
        Ok(auth) => auth,
        Err(err) => {
            let code = classify_rpc_auth_rejection_code(authorizer, &remote_peer_id, &err);
            let reason = err.to_string();
            send_rpc_welcome_rejection(send, Some(code), reason.clone()).await;
            let _ = recv.stop(ERR_UNAUTHORIZED);
            conn.close(ERR_UNAUTHORIZED, code.as_bytes());
            return Err(BusError::Unauthorized(format!(
                "rpc client '{remote_peer_id}' rejected ({code}): {reason}"
            )));
        }
    };

    let negotiated_protocol = match negotiate_protocol_version(
        RPC_PROTOCOL_VERSION_MIN,
        RPC_PROTOCOL_VERSION_CURRENT,
        hello.protocol_min,
        hello.protocol_max,
    ) {
        Ok(v) => v,
        Err(err) => {
            let reason = err.to_string();
            send_rpc_welcome_rejection(send, Some("version_skew"), reason.clone()).await;
            let _ = recv.stop(ERR_PROTOCOL);
            return Err(BusError::InvalidState(format!(
                "rpc client '{remote_peer_id}' rejected (version_skew): {reason}"
            )));
        }
    };

    let welcome = RpcStreamWelcome::Accepted {
        wire_version: WIRE_VERSION,
        protocol_min: RPC_PROTOCOL_VERSION_MIN,
        protocol_max: RPC_PROTOCOL_VERSION_CURRENT,
        negotiated_protocol,
        daemon_version: Some(env!("CARGO_PKG_VERSION").to_owned()),
        capabilities: capabilities.to_vec(),
        node_cert: Box::new(local_cert.clone()),
        advertised_addrs,
        advertised_relay_url,
        endpoint_epoch_ms: Some(now_ms),
    };

    match tokio::time::timeout(timeout, write_handshake_msg(send, &welcome)).await {
        Ok(Ok(())) => {}
        Ok(Err(err)) => return Err(err.into_bus_error()),
        Err(_) => {
            let _ = send.reset(ERR_STREAM_TIMEOUT);
            let _ = recv.stop(ERR_STREAM_TIMEOUT);
            return Err(BusError::Io(format!(
                "rpc stream welcome write timed out to '{remote_peer_id}'"
            )));
        }
    }

    Ok(NegotiatedRpcStreamMeta {
        remote_peer_id,
        authorized,
        protocol_version: negotiated_protocol,
        daemon_version: hello.daemon_version.unwrap_or_default(),
        capabilities: hello.capabilities,
        advertised_addrs: hello.advertised_addrs,
        advertised_relay_url: hello.advertised_relay_url,
        telemetry: inspect_connection_telemetry(conn),
    })
}

/// Key provisioning strategy for an [`IrohBusTransport`] endpoint.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum KeySource {
    /// Load an existing `0600` Ed25519 key from disk or generate and atomically save one at `path`.
    /// Fails closed if the file exists with insecure Unix permissions.
    Persisted(PathBuf),
    /// Use an explicit in-memory Ed25519 keypair.
    InMemory(Ed25519KeyPair),
    /// Generate a fresh ephemeral Ed25519 keypair via the OS CSPRNG (useful for tests).
    Ephemeral,
}

/// Relay and network reachability configuration for [`IrohBusTransport`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RelayConfig {
    /// Use default public relays, strictly protected by TLS 1.3 mTLS and
    /// [`StreamAuthorizer`] fail-closed stream authorization.
    PublicDefault,
    /// Use a custom user-configured HTTP(S) relay URL.
    Custom(Url),
    /// Disable relays, public DNS lookups, and portmapping; bind strictly to `127.0.0.1:0`
    /// (or explicit `bind_port` on `127.0.0.1`) for offline deterministic tests (`[D8]`).
    DisabledLocalOnly,
}

impl RelayConfig {
    /// Parse a CLI or `$EPSILON_IROH_RELAY` relay mode (`"public"`, `"local"`, or an explicit
    /// `http(s)://` relay URL) fail-closed (`[D39]`, `[D8]`, `PR-08`).
    pub fn from_cli_str(raw: &str) -> BusResult<Self> {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return Err(BusError::InvalidEntry(
                "invalid --iroh-relay value '': expected 'public', 'local', or an http(s):// URL"
                    .to_owned(),
            ));
        }
        if trimmed.chars().any(|c| c.is_control() || c.is_whitespace()) {
            return Err(BusError::InvalidEntry(format!(
                "invalid --iroh-relay value '{raw}': must not contain whitespace or control characters"
            )));
        }
        match trimmed {
            "public" => Ok(Self::PublicDefault),
            "local" => Ok(Self::DisabledLocalOnly),
            other => {
                validate_http_relay_url(other).map_err(|_| {
                    BusError::InvalidEntry(format!(
                        "invalid --iroh-relay value '{other}': expected 'public', 'local', or a valid http(s):// URL with host"
                    ))
                })?;
                let parsed = Url::parse(other).map_err(|err| {
                    BusError::InvalidEntry(format!("invalid --iroh-relay URL '{other}': {err}"))
                })?;
                Ok(Self::Custom(parsed))
            }
        }
    }

    /// Format this relay configuration back into its canonical CLI/RPC mode string
    /// (`"public"`, `"local"`, or the custom HTTP(S) relay URL).
    pub fn mode_str(&self) -> String {
        match self {
            Self::PublicDefault => "public".to_owned(),
            Self::DisabledLocalOnly => "local".to_owned(),
            Self::Custom(url) => url.to_string(),
        }
    }
}

/// Validate that `raw` is a well-formed `http://` or `https://` relay URL with an explicit host.
pub fn validate_http_relay_url(raw: &str) -> BusResult<()> {
    if raw.is_empty() || raw.chars().any(|c| c.is_control() || c.is_whitespace()) {
        return Err(BusError::InvalidEntry(format!(
            "invalid relay_url '{raw}': must be non-empty without whitespace or control characters"
        )));
    }
    let url = Url::parse(raw)
        .map_err(|err| BusError::InvalidEntry(format!("invalid relay_url '{raw}': {err}")))?;
    if !matches!(url.scheme(), "https" | "http") || url.host().is_none() {
        return Err(BusError::InvalidEntry(format!(
            "invalid relay_url '{raw}': expected http(s) URL with host"
        )));
    }
    Ok(())
}

/// Configuration for [`IrohBusTransport`].
pub struct IrohBusConfig<A: StreamAuthorizer = MeshControlAuthorizer> {
    pub key_source: KeySource,
    pub relay: RelayConfig,
    pub alpn_config: BusAlpnConfig,
    pub authorizer: Arc<A>,
    pub clock: Option<Arc<dyn Clock>>,
    pub handshake_timeout: Duration,
    pub frame_timeout: Duration,
    pub pooled_liveness_timeout: Duration,
    pub max_inbox_frames: usize,
    pub max_rpc_streams: usize,
    pub max_endpoint_observations: usize,
    pub max_concurrent_streams: usize,
    /// Optional fixed UDP bind port (`1..=65535`). `Some(0)` fails closed.
    pub bind_port: Option<u16>,
    pub bind_port_strict: bool,
    pub daemon_version: Option<String>,
    pub capabilities: Vec<String>,
}

impl<A: StreamAuthorizer> Clone for IrohBusConfig<A> {
    fn clone(&self) -> Self {
        Self {
            key_source: self.key_source.clone(),
            relay: self.relay.clone(),
            alpn_config: self.alpn_config.clone(),
            authorizer: Arc::clone(&self.authorizer),
            clock: self.clock.clone(),
            handshake_timeout: self.handshake_timeout,
            frame_timeout: self.frame_timeout,
            pooled_liveness_timeout: self.pooled_liveness_timeout,
            max_inbox_frames: self.max_inbox_frames,
            max_rpc_streams: self.max_rpc_streams,
            max_endpoint_observations: self.max_endpoint_observations,
            max_concurrent_streams: self.max_concurrent_streams,
            bind_port: self.bind_port,
            bind_port_strict: self.bind_port_strict,
            daemon_version: self.daemon_version.clone(),
            capabilities: self.capabilities.clone(),
        }
    }
}

impl<A: StreamAuthorizer> fmt::Debug for IrohBusConfig<A> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("IrohBusConfig")
            .field("key_source", &self.key_source)
            .field("relay", &self.relay)
            .field("alpn_config", &self.alpn_config)
            .field("has_authorizer", &self.authorizer.has_authorizer())
            .field("has_custom_clock", &self.clock.is_some())
            .field("handshake_timeout", &self.handshake_timeout)
            .field("frame_timeout", &self.frame_timeout)
            .field("pooled_liveness_timeout", &self.pooled_liveness_timeout)
            .field("max_inbox_frames", &self.max_inbox_frames)
            .field("max_rpc_streams", &self.max_rpc_streams)
            .field("max_endpoint_observations", &self.max_endpoint_observations)
            .field("max_concurrent_streams", &self.max_concurrent_streams)
            .field("bind_port", &self.bind_port)
            .field("bind_port_strict", &self.bind_port_strict)
            .field("daemon_version", &self.daemon_version)
            .field("capabilities", &self.capabilities)
            .finish()
    }
}

impl IrohBusConfig<MeshControlAuthorizer> {
    /// Create an offline loopback-only configuration bound strictly to `127.0.0.1:0` using the
    /// built-in [`MeshControlAuthorizer`].
    pub fn local_only(key_source: KeySource) -> Self {
        Self::new(key_source, RelayConfig::DisabledLocalOnly)
    }

    /// Create a configuration with an explicit [`RelayConfig`] using [`MeshControlAuthorizer`].
    pub fn new(key_source: KeySource, relay: RelayConfig) -> Self {
        Self::with_stream_authorizer(
            key_source,
            relay,
            Arc::new(MeshControlAuthorizer::new_empty()),
        )
    }

    /// Configure the built-in [`MeshControlAuthorizer`] with `authorizer`.
    pub fn with_mesh_authorizer(self, authorizer: MeshNodeAuthorizer) -> Self {
        let _ = self.authorizer.set_mesh_authorizer(Some(authorizer));
        self
    }

    /// Attach the local peer's [`SignedNodeCert`] to the built-in [`MeshControlAuthorizer`].
    pub fn with_node_cert(self, cert: SignedNodeCert) -> Self {
        let _ = self.authorizer.update_local_node_cert(Some(cert));
        self
    }
}

impl<A: StreamAuthorizer> IrohBusConfig<A> {
    /// Create a configuration parameterized over any custom [`StreamAuthorizer`].
    pub fn with_stream_authorizer(
        key_source: KeySource,
        relay: RelayConfig,
        authorizer: Arc<A>,
    ) -> Self {
        let alpn_config = BusAlpnConfig::epsilon_default();
        let capabilities = alpn_config.default_capabilities.clone();
        Self {
            key_source,
            relay,
            alpn_config,
            authorizer,
            clock: None,
            handshake_timeout: DEFAULT_HANDSHAKE_TIMEOUT,
            frame_timeout: DEFAULT_FRAME_TIMEOUT,
            pooled_liveness_timeout: DEFAULT_POOLED_LIVENESS_TIMEOUT,
            max_inbox_frames: DEFAULT_MAX_INBOX_FRAMES,
            max_rpc_streams: DEFAULT_MAX_RPC_STREAMS,
            max_endpoint_observations: DEFAULT_MAX_ENDPOINT_OBSERVATIONS,
            max_concurrent_streams: DEFAULT_MAX_CONCURRENT_STREAMS,
            bind_port: None,
            bind_port_strict: false,
            daemon_version: Some(env!("CARGO_PKG_VERSION").to_owned()),
            capabilities,
        }
    }

    /// Override the QUIC ALPN identifiers, default capabilities, and protocol domain.
    pub fn with_alpn_config(mut self, alpn_config: BusAlpnConfig) -> Self {
        self.capabilities = alpn_config.default_capabilities.clone();
        self.alpn_config = alpn_config;
        self
    }

    /// Override the wall clock used for cert validity window checks (useful for deterministic tests).
    pub fn with_clock(mut self, clock: Arc<dyn Clock>) -> Self {
        self.clock = Some(clock);
        self
    }

    /// Override the mutual handshake timeout.
    pub fn with_handshake_timeout(mut self, timeout: Duration) -> Self {
        self.handshake_timeout = timeout;
        self
    }

    /// Override the bounded application frame I/O timeout.
    pub fn with_frame_timeout(mut self, timeout: Duration) -> Self {
        self.frame_timeout = timeout;
        self
    }

    /// Override the fast liveness timeout applied when reusing a cached pooled connection.
    pub fn with_pooled_liveness_timeout(mut self, timeout: Duration) -> Self {
        self.pooled_liveness_timeout = timeout;
        self
    }

    /// Configure an optional stable UDP bind port.
    ///
    /// When `strict == true`, `EADDRINUSE` fails closed. When `strict == false` (soft port hint),
    /// `EADDRINUSE` falls back cleanly to ephemeral port `0`.
    pub fn with_bind_port(mut self, port: Option<u16>, strict: bool) -> Self {
        self.bind_port = port;
        self.bind_port_strict = strict;
        self
    }

    /// Override the daemon version string advertised during handshakes.
    pub fn with_daemon_version(mut self, version: impl Into<String>) -> Self {
        self.daemon_version = Some(version.into());
        self
    }

    /// Override the capability tokens advertised during handshakes.
    pub fn with_capabilities(mut self, capabilities: Vec<String>) -> Self {
        self.capabilities = capabilities;
        self
    }
}

#[derive(Debug, Clone)]
struct PeerNegotiatedMeta {
    negotiated_protocol: u32,
    remote_daemon_version: Option<String>,
    remote_capabilities: Vec<String>,
}

#[derive(Debug, Serialize, Deserialize)]
struct ClientHello {
    #[serde(default, flatten)]
    auth_fields: Map<String, Value>,
    #[serde(default = "default_protocol_version")]
    protocol_min: u32,
    #[serde(default = "default_protocol_version")]
    protocol_max: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    daemon_version: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    capabilities: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    advertised_addrs: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    advertised_relay_url: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    endpoint_epoch_ms: Option<u64>,
}

#[derive(Debug, Serialize, Deserialize)]
enum ServerHello {
    Accepted {
        #[serde(default, flatten)]
        auth_fields: Map<String, Value>,
        #[serde(default = "default_protocol_version")]
        protocol_min: u32,
        #[serde(default = "default_protocol_version")]
        protocol_max: u32,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        daemon_version: Option<String>,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        capabilities: Vec<String>,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        advertised_addrs: Vec<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        advertised_relay_url: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        endpoint_epoch_ms: Option<u64>,
    },
    Rejected {
        reason: String,
    },
}

enum StreamFailure {
    Unauthorized,
    Protocol(String),
    StreamAborted(String),
    Shutdown,
}

enum WireReadError {
    Reset(VarInt),
    Protocol(BusError),
    Io(BusError),
}

impl WireReadError {
    fn into_bus_error(self) -> BusError {
        match self {
            Self::Reset(code) => BusError::Io(format!("stream reset by peer: error {code}")),
            Self::Protocol(err) | Self::Io(err) => err,
        }
    }
}

enum WireWriteError {
    Stopped(VarInt),
    Local(BusError),
    Io(BusError),
}

impl WireWriteError {
    fn into_bus_error(self) -> BusError {
        match self {
            Self::Stopped(code) => BusError::Io(format!("sending stopped by peer: error {code}")),
            Self::Local(err) | Self::Io(err) => err,
        }
    }
}

/// Guard ensuring that if an outbound stream future is dropped mid-flight (e.g. via an external
/// caller's `tokio::time::timeout`), the affected bidirectional stream is explicitly reset/stopped
/// with `ERR_STREAM_TIMEOUT` rather than emitting a misleading clean FIN mid-frame.
struct StreamCancelGuard {
    send: Option<SendStream>,
    recv: Option<RecvStream>,
    finished_send: bool,
}

impl StreamCancelGuard {
    fn new(send: SendStream, recv: RecvStream) -> Self {
        Self {
            send: Some(send),
            recv: Some(recv),
            finished_send: false,
        }
    }

    fn send_mut(&mut self) -> &mut SendStream {
        self.send.as_mut().expect("send stream present")
    }

    fn recv_mut(&mut self) -> &mut RecvStream {
        self.recv.as_mut().expect("recv stream present")
    }

    fn mark_send_finished(&mut self) {
        self.finished_send = true;
    }

    fn reset_and_disarm(&mut self, code: VarInt) {
        if let Some(mut send) = self.send.take()
            && !self.finished_send
        {
            let _ = send.reset(code);
        }
        if let Some(mut recv) = self.recv.take() {
            let _ = recv.stop(code);
        }
    }

    fn disarm(&mut self) {
        self.send.take();
        self.recv.take();
    }

    fn into_parts(mut self) -> (SendStream, RecvStream) {
        let send = self.send.take().expect("send stream present");
        let recv = self.recv.take().expect("recv stream present");
        (send, recv)
    }
}

impl Drop for StreamCancelGuard {
    fn drop(&mut self) {
        if let Some(mut send) = self.send.take()
            && !self.finished_send
        {
            let _ = send.reset(ERR_STREAM_TIMEOUT);
        }
        if let Some(mut recv) = self.recv.take() {
            let _ = recv.stop(ERR_STREAM_TIMEOUT);
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ConnDirection {
    Inbound,
    Outbound,
}

#[derive(Clone)]
struct ActiveConnEntry {
    stable_id: usize,
    conn: WeakConnectionHandle,
    peer_id: PeerId,
    direction: ConnDirection,
    alpn_kind: ActiveAlpnKind,
    primary_cert_id: Option<String>,
    enrolled_by_cert_id: Option<String>,
    enrolled_by_peer_id: Option<PeerId>,
    expires_at_ms: Option<u64>,
    scoped_certs: BTreeSet<(String, String)>,
}

impl ActiveConnEntry {
    fn snapshot(&self) -> ActiveConnAuthSnapshot {
        ActiveConnAuthSnapshot {
            peer_id: self.peer_id.clone(),
            alpn_kind: self.alpn_kind,
            primary_cert_id: self.primary_cert_id.clone(),
            enrolled_by_cert_id: self.enrolled_by_cert_id.clone(),
            enrolled_by_peer_id: self.enrolled_by_peer_id.clone(),
            expires_at_ms: self.expires_at_ms,
            scoped_certs: self.scoped_certs.clone(),
        }
    }

    fn apply_auth_meta(&mut self, meta: &ConnAuthMeta) {
        if let Some(ref primary) = meta.primary_cert_id {
            self.primary_cert_id = Some(primary.clone());
            self.enrolled_by_cert_id = meta.enrolled_by_cert_id.clone();
            self.enrolled_by_peer_id = meta.enrolled_by_peer_id.clone();
        }
        if let Some((ref scope_id, ref cert_id)) = meta.scoped_cert {
            self.scoped_certs
                .insert((scope_id.clone(), cert_id.clone()));
        }
        self.expires_at_ms = Some(match self.expires_at_ms {
            Some(prev) => prev.min(meta.expires_at_ms),
            None => meta.expires_at_ms,
        });
    }
}

/// Unified tracker for ALL active inbound and outbound QUIC connections across the Bus and RPC
/// ALPNs (`SEC-07`).
struct ActiveConnRegistry {
    next_id: AtomicU64,
    conns: StdRwLock<BTreeMap<u64, ActiveConnEntry>>,
}

impl ActiveConnRegistry {
    fn new() -> Self {
        Self {
            next_id: AtomicU64::new(1),
            conns: StdRwLock::new(BTreeMap::new()),
        }
    }

    fn register(
        &self,
        conn: &Connection,
        peer_id: PeerId,
        direction: ConnDirection,
        alpn_kind: ActiveAlpnKind,
    ) -> u64 {
        let conn_id = self.next_id.fetch_add(1, Ordering::Relaxed);
        let entry = ActiveConnEntry {
            stable_id: conn.stable_id(),
            conn: conn.weak_handle(),
            peer_id,
            direction,
            alpn_kind,
            primary_cert_id: None,
            enrolled_by_cert_id: None,
            enrolled_by_peer_id: None,
            expires_at_ms: None,
            scoped_certs: BTreeSet::new(),
        };
        if let Ok(mut guard) = self.conns.write() {
            guard.insert(conn_id, entry);
        }
        conn_id
    }

    fn remove(&self, conn_id: u64) {
        if let Ok(mut guard) = self.conns.write() {
            guard.remove(&conn_id);
        }
    }

    fn update_auth(&self, conn_id: u64, meta: &ConnAuthMeta) {
        if let Ok(mut guard) = self.conns.write()
            && let Some(entry) = guard.get_mut(&conn_id)
        {
            entry.apply_auth_meta(meta);
        }
    }

    fn update_auth_by_stable_id(&self, stable_id: usize, meta: &ConnAuthMeta) {
        if let Ok(mut guard) = self.conns.write() {
            for entry in guard.values_mut() {
                if entry.stable_id == stable_id {
                    entry.apply_auth_meta(meta);
                }
            }
        }
    }

    fn take_matching(
        &self,
        mut pred: impl FnMut(&ActiveConnEntry) -> bool,
    ) -> Vec<ActiveConnEntry> {
        let Ok(mut guard) = self.conns.write() else {
            return Vec::new();
        };
        let matching_ids: Vec<u64> = guard
            .iter()
            .filter_map(|(id, entry)| pred(entry).then_some(*id))
            .collect();
        let mut out = Vec::with_capacity(matching_ids.len());
        for id in matching_ids {
            if let Some(entry) = guard.remove(&id) {
                out.push(entry);
            }
        }
        out
    }

    fn take_all(&self) -> Vec<ActiveConnEntry> {
        let Ok(mut guard) = self.conns.write() else {
            return Vec::new();
        };
        std::mem::take(&mut *guard).into_values().collect()
    }

    fn best_live_conn_for_peer(&self, peer: &PeerId) -> Option<Connection> {
        let guard = self.conns.read().ok()?;
        let mut best: Option<(u8, Connection)> = None;
        for entry in guard.values() {
            if &entry.peer_id != peer {
                continue;
            }
            let Some(conn) = entry.conn.upgrade() else {
                continue;
            };
            if conn.close_reason().is_some() {
                continue;
            }
            let rank = match (entry.alpn_kind, entry.direction) {
                (ActiveAlpnKind::Rpc, ConnDirection::Outbound) => 0,
                (ActiveAlpnKind::Rpc, ConnDirection::Inbound) => 1,
                (ActiveAlpnKind::Bus, ConnDirection::Outbound) => 2,
                (ActiveAlpnKind::Bus, ConnDirection::Inbound) => 3,
            };
            if best.as_ref().is_none_or(|(best_rank, _)| rank < *best_rank) {
                best = Some((rank, conn));
            }
        }
        best.map(|(_, c)| c)
    }

    fn live_peers(&self) -> BTreeSet<PeerId> {
        let Ok(guard) = self.conns.read() else {
            return BTreeSet::new();
        };
        guard
            .values()
            .filter(|e| {
                e.conn
                    .upgrade()
                    .is_some_and(|conn| conn.close_reason().is_none())
            })
            .map(|e| e.peer_id.clone())
            .collect()
    }

    fn count(&self) -> usize {
        self.conns.read().map(|g| g.len()).unwrap_or(0)
    }
}

/// RAII guard removing an active inbound connection entry from [`ActiveConnRegistry`] on drop.
struct ActiveConnGuard {
    conn_id: u64,
    registry: Arc<ActiveConnRegistry>,
}

impl ActiveConnGuard {
    fn register(
        registry: Arc<ActiveConnRegistry>,
        conn: &Connection,
        peer_id: PeerId,
        direction: ConnDirection,
        alpn_kind: ActiveAlpnKind,
    ) -> Self {
        let conn_id = registry.register(conn, peer_id, direction, alpn_kind);
        Self { conn_id, registry }
    }

    fn conn_id(&self) -> u64 {
        self.conn_id
    }
}

impl Drop for ActiveConnGuard {
    fn drop(&mut self) {
        self.registry.remove(self.conn_id);
    }
}

/// Shared state across [`IrohBusTransport`], [`BusProtocolHandler`], and [`RpcProtocolHandler`].
struct TransportShared<A: StreamAuthorizer> {
    local_peer_id: PeerId,
    endpoint: StdRwLock<Option<Endpoint>>,
    alpn_config: BusAlpnConfig,
    relay_disabled_local_only: bool,
    configured_custom_relay: Option<String>,
    authorizer: Arc<A>,
    clock: Option<Arc<dyn Clock>>,
    peer_addrs: Arc<StdRwLock<BTreeMap<PeerId, EndpointAddr>>>,
    peer_addr_epochs: Arc<StdRwLock<BTreeMap<PeerId, u64>>>,
    peer_meta: Arc<StdRwLock<BTreeMap<PeerId, PeerNegotiatedMeta>>>,
    active_conns: Arc<ActiveConnRegistry>,
    outbound_bus_conns: Arc<StdRwLock<BTreeMap<PeerId, Connection>>>,
    outbound_rpc_conns: Arc<StdRwLock<BTreeMap<PeerId, Connection>>>,
    endpoint_obs_tx: Arc<StdMutex<Option<mpsc::Sender<PeerEndpointObserved>>>>,
    revocation_tx: watch::Sender<u64>,
    shutdown_tx: watch::Sender<bool>,
    daemon_version: Option<String>,
    capabilities: Vec<String>,
}

impl<A: StreamAuthorizer> TransportShared<A> {
    fn endpoint(&self) -> Option<Endpoint> {
        self.endpoint.read().ok().and_then(|guard| guard.clone())
    }

    fn local_advertised_endpoint(&self) -> (Vec<String>, Option<String>, u64) {
        let Some(endpoint) = self.endpoint() else {
            let now_ms = current_time_ms(self.clock.as_deref());
            return (Vec::new(), None, now_ms);
        };
        let mut unique_addrs = BTreeSet::new();
        for sock in endpoint.bound_sockets() {
            if !sock.ip().is_unspecified() && sock.port() != 0 {
                unique_addrs.insert(sock.to_string());
            }
        }
        let ep_addr = endpoint.addr();
        for sock in ep_addr.ip_addrs() {
            if !sock.ip().is_unspecified() && sock.port() != 0 {
                unique_addrs.insert(sock.to_string());
            }
        }
        let direct_addrs: Vec<String> = unique_addrs.into_iter().take(MAX_DIRECT_ADDRS).collect();
        let relay_url = if self.relay_disabled_local_only {
            None
        } else {
            ep_addr
                .relay_urls()
                .next()
                .map(ToString::to_string)
                .or_else(|| self.configured_custom_relay.clone())
        };
        let now_ms = current_time_ms(self.clock.as_deref());
        (direct_addrs, relay_url, now_ms)
    }

    fn local_endpoint_snapshot(&self) -> LocalEndpointSnapshot {
        let (direct_addrs, relay_url, observed_at_ms) = self.local_advertised_endpoint();
        LocalEndpointSnapshot {
            peer_id: self.local_peer_id.clone(),
            direct_addrs,
            relay_url,
            observed_at_ms,
        }
    }

    fn record_peer_meta(
        &self,
        peer_id: &PeerId,
        negotiated_protocol: u32,
        remote_daemon_version: Option<String>,
        remote_capabilities: Vec<String>,
    ) {
        if let Ok(mut guard) = self.peer_meta.write() {
            guard.insert(
                peer_id.clone(),
                PeerNegotiatedMeta {
                    negotiated_protocol,
                    remote_daemon_version,
                    remote_capabilities,
                },
            );
        }
    }

    fn is_conn_auth_still_valid(&self, remote_peer_id: &PeerId, meta: &ConnAuthMeta) -> bool {
        let now_ms = current_time_ms(self.clock.as_deref());
        self.authorizer
            .is_conn_auth_still_valid(remote_peer_id, meta, now_ms)
    }

    /// Apply a peer's endpoint advertisement (Layer A / Layer C).
    ///
    /// **SECURITY INVARIANT**: Callers MUST invoke this ONLY AFTER TLS `conn.remote_id()` and
    /// [`StreamAuthorizer`] verification (or signed `EndpointAnnounce` verification) have
    /// succeeded for `peer_id`.
    fn apply_peer_endpoint_update(
        &self,
        peer_id: &PeerId,
        direct_addrs: &[String],
        relay_url: Option<&str>,
        endpoint_epoch_ms: Option<u64>,
        strict_validate: bool,
    ) -> BusResult<bool> {
        if direct_addrs.is_empty() && relay_url.is_none() {
            return Ok(false);
        }

        let parsed_socks = match validate_direct_addrs(direct_addrs) {
            Ok(socks) => socks,
            Err(err) => {
                if strict_validate {
                    return Err(err);
                }
                tracing::warn!(
                    peer = %peer_id,
                    reason = %err,
                    "ignoring invalid post-auth advertised_addrs from peer"
                );
                return Ok(false);
            }
        };

        let parsed_relay: Option<RelayUrl> = if self.relay_disabled_local_only {
            if strict_validate && let Some(raw_relay) = relay_url {
                validate_http_relay_url(raw_relay)?;
            }
            None
        } else if let Some(raw_relay) = relay_url {
            match validate_http_relay_url(raw_relay).and_then(|()| {
                Url::parse(raw_relay)
                    .map(RelayUrl::from)
                    .map_err(|err| BusError::InvalidEntry(format!("invalid relay_url: {err}")))
            }) {
                Ok(url) => Some(url),
                Err(err) => {
                    if strict_validate {
                        return Err(err);
                    }
                    tracing::warn!(
                        peer = %peer_id,
                        reason = %err,
                        "ignoring invalid post-auth advertised_relay_url from peer"
                    );
                    return Ok(false);
                }
            }
        } else {
            None
        };

        let endpoint_id = EndpointId::from_str(peer_id.as_str()).map_err(|err| {
            BusError::InvalidEntry(format!("invalid iroh EndpointId peer '{peer_id}': {err}"))
        })?;

        if let Some(epoch) = endpoint_epoch_ms
            && let Ok(mut epochs) = self.peer_addr_epochs.write()
        {
            if epochs.get(peer_id).is_some_and(|prev| *prev > epoch) {
                return Ok(false);
            }
            epochs.insert(peer_id.clone(), epoch);
        }

        let (changed, effective_addrs, effective_relay) = {
            let mut guard = self
                .peer_addrs
                .write()
                .map_err(|_| BusError::InvalidState("peer_addrs lock poisoned".to_owned()))?;
            let prev = guard.get(peer_id);

            let prev_ips: BTreeSet<SocketAddr> = prev
                .map(|a| a.ip_addrs().copied().collect())
                .unwrap_or_default();
            let prev_relays: BTreeSet<String> = prev
                .map(|a| a.relay_urls().map(ToString::to_string).collect())
                .unwrap_or_default();

            let next_ips: BTreeSet<SocketAddr> = if !parsed_socks.is_empty() {
                parsed_socks.into_iter().collect()
            } else {
                prev_ips.clone()
            };

            let mut next_addr = EndpointAddr::new(endpoint_id);
            for sock in &next_ips {
                next_addr = next_addr.with_ip_addr(*sock);
            }

            let next_relay_str = if let Some(relay) = parsed_relay {
                let s = relay.to_string();
                next_addr = next_addr.with_relay_url(relay);
                Some(s)
            } else if !self.relay_disabled_local_only {
                let mut first_prev_relay = None;
                if let Some(prev_addr) = prev {
                    for relay in prev_addr.relay_urls() {
                        if first_prev_relay.is_none() {
                            first_prev_relay = Some(relay.to_string());
                        }
                        next_addr = next_addr.with_relay_url(relay.clone());
                    }
                }
                first_prev_relay
            } else {
                None
            };

            let next_relays: BTreeSet<String> =
                next_addr.relay_urls().map(ToString::to_string).collect();
            let changed = prev.is_none() || prev_ips != next_ips || prev_relays != next_relays;
            if changed {
                guard.insert(peer_id.clone(), next_addr);
            }
            let effective_addrs: Vec<String> = next_ips.iter().map(ToString::to_string).collect();
            (changed, effective_addrs, next_relay_str)
        };

        if changed {
            self.evict_closed_outbound_conns_for_peer(peer_id);
            let obs = PeerEndpointObserved {
                peer_id: peer_id.clone(),
                direct_addrs: effective_addrs,
                relay_url: effective_relay,
                endpoint_epoch_ms,
                observed_at_ms: current_time_ms(self.clock.as_deref()),
            };
            if let Ok(guard) = self.endpoint_obs_tx.lock()
                && let Some(ref tx) = *guard
            {
                let _ = tx.try_send(obs);
            }
        }

        Ok(changed)
    }

    fn evict_closed_outbound_conns_for_peer(&self, peer: &PeerId) {
        if let Ok(mut guard) = self.outbound_bus_conns.write()
            && guard
                .get(peer)
                .is_some_and(|conn| conn.close_reason().is_some())
        {
            guard.remove(peer);
        }
        if let Ok(mut guard) = self.outbound_rpc_conns.write()
            && guard
                .get(peer)
                .is_some_and(|conn| conn.close_reason().is_some())
        {
            guard.remove(peer);
        }
    }

    fn bump_revocation_watch(&self) {
        self.revocation_tx
            .send_modify(|rev| *rev = rev.saturating_add(1));
    }

    fn close_matching_conns(
        &self,
        pred: impl FnMut(&ActiveConnEntry) -> bool,
        code: VarInt,
        reason: &[u8],
    ) {
        let matched = self.active_conns.take_matching(pred);
        let matched_stable_ids: BTreeSet<usize> = matched.iter().map(|e| e.stable_id).collect();

        let mut to_close: Vec<Connection> = matched
            .into_iter()
            .filter_map(|e| e.conn.upgrade())
            .collect();
        if !matched_stable_ids.is_empty() {
            if let Ok(mut guard) = self.outbound_bus_conns.write() {
                guard.retain(|_, conn| !matched_stable_ids.contains(&conn.stable_id()));
            }
            if let Ok(mut guard) = self.outbound_rpc_conns.write() {
                guard.retain(|_, conn| !matched_stable_ids.contains(&conn.stable_id()));
            }
        }

        for conn in to_close.drain(..) {
            conn.close(code, reason);
        }
    }

    fn close_all_conns(&self, code: VarInt, reason: &[u8]) {
        let mut by_stable: BTreeMap<usize, Connection> = BTreeMap::new();
        for entry in self.active_conns.take_all() {
            if let Some(conn) = entry.conn.upgrade() {
                by_stable.insert(entry.stable_id, conn);
            }
        }
        if let Ok(mut guard) = self.outbound_bus_conns.write() {
            for (_, conn) in std::mem::take(&mut *guard) {
                by_stable.insert(conn.stable_id(), conn);
            }
        }
        if let Ok(mut guard) = self.outbound_rpc_conns.write() {
            for (_, conn) in std::mem::take(&mut *guard) {
                by_stable.insert(conn.stable_id(), conn);
            }
        }
        for (_, conn) in by_stable {
            conn.close(code, reason);
        }
    }

    fn extract_conn_telemetry(
        &self,
        peer_id: &PeerId,
        conn: &Connection,
    ) -> PeerTransportTelemetry {
        let meta = self
            .peer_meta
            .read()
            .ok()
            .and_then(|g| g.get(peer_id).cloned());
        if conn.close_reason().is_some() {
            return PeerTransportTelemetry::disconnected(peer_id.clone(), meta.as_ref());
        }
        let paths = conn.paths();
        let selected = paths
            .iter()
            .find(|p| p.is_selected())
            .or_else(|| paths.iter().next());
        let (transport_path, rtt_ms, active_addr) = match selected {
            Some(path) => {
                let kind = if path.is_ip() {
                    TransportPath::DirectQuic
                } else if path.is_relay() {
                    TransportPath::Relay
                } else {
                    TransportPath::Unknown
                };
                let rtt = path.rtt().as_millis().min(u128::from(u32::MAX)) as u32;
                let addr_str = format_transport_addr(path.remote_addr());
                (kind, Some(rtt), Some(addr_str))
            }
            None => (TransportPath::Unknown, None, None),
        };
        PeerTransportTelemetry {
            peer_id: peer_id.clone(),
            transport_path,
            rtt_ms,
            active_addr,
            connected: true,
            negotiated_protocol: meta.as_ref().map(|m| m.negotiated_protocol),
            remote_daemon_version: meta.as_ref().and_then(|m| m.remote_daemon_version.clone()),
            remote_capabilities: meta
                .as_ref()
                .map(|m| m.remote_capabilities.clone())
                .unwrap_or_default(),
        }
    }
}

type InboxTxSlot<CertScope> =
    Arc<StdMutex<Option<mpsc::Sender<AuthenticatedInboundFrame<CertScope>>>>>;
type RpcStreamTxSlot<CertScope> =
    Arc<StdMutex<Option<mpsc::Sender<AuthenticatedRpcStream<CertScope>>>>>;

struct BusProtocolHandler<A: StreamAuthorizer> {
    shared: Arc<TransportShared<A>>,
    inbox_tx: InboxTxSlot<A::CertScope>,
    conn_permits: Arc<Semaphore>,
    stream_permits: Arc<Semaphore>,
    handshake_timeout: Duration,
    frame_timeout: Duration,
}

impl<A: StreamAuthorizer> Clone for BusProtocolHandler<A> {
    fn clone(&self) -> Self {
        Self {
            shared: Arc::clone(&self.shared),
            inbox_tx: Arc::clone(&self.inbox_tx),
            conn_permits: Arc::clone(&self.conn_permits),
            stream_permits: Arc::clone(&self.stream_permits),
            handshake_timeout: self.handshake_timeout,
            frame_timeout: self.frame_timeout,
        }
    }
}

impl<A: StreamAuthorizer> fmt::Debug for BusProtocolHandler<A> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("BusProtocolHandler")
            .field("handshake_timeout", &self.handshake_timeout)
            .field("frame_timeout", &self.frame_timeout)
            .finish()
    }
}

impl<A: StreamAuthorizer> BusProtocolHandler<A> {
    async fn handle_incoming_stream(
        &self,
        connection: &Connection,
        conn_id: u64,
        remote_peer_id: &PeerId,
        authenticated_once: bool,
        mut send: SendStream,
        mut recv: RecvStream,
    ) -> Result<(), StreamFailure> {
        // Step 1: Read ClientHello with strict length and timeout bounds BEFORE any frame data.
        let client_hello: ClientHello =
            match tokio::time::timeout(self.handshake_timeout, read_handshake_msg(&mut recv)).await
            {
                Ok(Ok(hello)) => hello,
                Ok(Err(WireReadError::Reset(code)))
                    if authenticated_once && code == ERR_STREAM_TIMEOUT =>
                {
                    return Err(StreamFailure::StreamAborted(format!(
                        "client timed out stream before handshake from '{remote_peer_id}'"
                    )));
                }
                Ok(Err(err)) => {
                    return Err(StreamFailure::Protocol(format!(
                        "invalid client handshake from '{remote_peer_id}': {}",
                        err.into_bus_error()
                    )));
                }
                Err(_) => {
                    return Err(StreamFailure::Protocol(format!(
                        "client handshake timed out for '{remote_peer_id}'"
                    )));
                }
            };

        let negotiated_protocol = match negotiate_protocol_version(
            RPC_PROTOCOL_VERSION_MIN,
            RPC_PROTOCOL_VERSION_CURRENT,
            client_hello.protocol_min,
            client_hello.protocol_max,
        )
        .and_then(|proto| {
            validate_handshake_metadata(
                client_hello.daemon_version.as_deref(),
                &client_hello.capabilities,
            )?;
            Ok(proto)
        }) {
            Ok(proto) => proto,
            Err(err) => {
                let rejection = ServerHello::Rejected {
                    reason: err.to_string(),
                };
                let _ = tokio::time::timeout(
                    Duration::from_secs(1),
                    write_handshake_msg(&mut send, &rejection),
                )
                .await;
                let _ = send.finish();
                return Err(StreamFailure::Unauthorized);
            }
        };

        // Step 2: Fail-closed zero-trust authorization against TLS-authenticated conn.remote_id().
        let now_ms = current_time_ms(self.shared.clock.as_deref());
        let InboundBusAuth {
            scope: authorized_scope,
            auth_node,
            conn_auth,
            server_auth_fields,
        } = match self.shared.authorizer.authorize_inbound_bus(
            &client_hello.auth_fields,
            remote_peer_id,
            now_ms,
        ) {
            Ok(outcome) => outcome,
            Err(reason) => {
                tracing::warn!(
                    peer = %remote_peer_id,
                    %reason,
                    "rejecting unauthorized iroh bus stream"
                );
                let rejection = ServerHello::Rejected { reason };
                let _ = tokio::time::timeout(
                    Duration::from_secs(1),
                    write_handshake_msg(&mut send, &rejection),
                )
                .await;
                let _ = send.finish();
                return Err(StreamFailure::Unauthorized);
            }
        };

        self.shared.active_conns.update_auth(conn_id, &conn_auth);
        if !self
            .shared
            .is_conn_auth_still_valid(remote_peer_id, &conn_auth)
        {
            let rejection = ServerHello::Rejected {
                reason: "certificate or peer revoked or expired".to_owned(),
            };
            let _ = tokio::time::timeout(
                Duration::from_secs(1),
                write_handshake_msg(&mut send, &rejection),
            )
            .await;
            let _ = send.finish();
            return Err(StreamFailure::Unauthorized);
        }

        // Post-auth Layer A: apply peer's endpoint advertisement & record negotiated capabilities.
        self.shared.record_peer_meta(
            remote_peer_id,
            negotiated_protocol,
            client_hello.daemon_version.clone(),
            client_hello.capabilities.clone(),
        );
        let _ = self.shared.apply_peer_endpoint_update(
            remote_peer_id,
            &client_hello.advertised_addrs,
            client_hello.advertised_relay_url.as_deref(),
            client_hello.endpoint_epoch_ms,
            false,
        );

        // Step 3: Present matching local cert + Layer A endpoint advertisement for mutual auth.
        let (local_addrs, local_relay, epoch_ms) = self.shared.local_advertised_endpoint();
        let accepted = ServerHello::Accepted {
            auth_fields: server_auth_fields,
            protocol_min: RPC_PROTOCOL_VERSION_MIN,
            protocol_max: RPC_PROTOCOL_VERSION_CURRENT,
            daemon_version: self.shared.daemon_version.clone(),
            capabilities: self.shared.capabilities.clone(),
            advertised_addrs: local_addrs,
            advertised_relay_url: local_relay,
            endpoint_epoch_ms: Some(epoch_ms),
        };

        match tokio::time::timeout(
            self.handshake_timeout,
            write_handshake_msg(&mut send, &accepted),
        )
        .await
        {
            Ok(Ok(())) => {}
            Ok(Err(WireWriteError::Stopped(code))) if code == ERR_STREAM_TIMEOUT => {
                return Err(StreamFailure::StreamAborted(format!(
                    "client timed out waiting for server handshake from '{remote_peer_id}'"
                )));
            }
            Ok(Err(err)) => {
                return Err(StreamFailure::Protocol(format!(
                    "failed to write server handshake to '{remote_peer_id}': {}",
                    err.into_bus_error()
                )));
            }
            Err(_) => {
                return Err(StreamFailure::Protocol(format!(
                    "server handshake write timed out for '{remote_peer_id}'"
                )));
            }
        }

        // Step 4: Read strictly bounded application frame (MAX_FRAME_BYTES = 16 MiB, PR-08).
        let (alpn, payload) =
            match tokio::time::timeout(self.frame_timeout, read_application_frame(&mut recv)).await
            {
                Ok(Ok(frame)) => frame,
                Ok(Err(WireReadError::Reset(code))) if code == ERR_STREAM_TIMEOUT => {
                    return Err(StreamFailure::StreamAborted(format!(
                        "client reset timed-out frame stream from '{remote_peer_id}'"
                    )));
                }
                Ok(Err(err)) => {
                    let _ = send.write_all(&[FRAME_ACK_ERR]).await;
                    let _ = send.finish();
                    return Err(StreamFailure::Protocol(format!(
                        "invalid application frame from '{remote_peer_id}': {}",
                        err.into_bus_error()
                    )));
                }
                Err(_) => {
                    return Err(StreamFailure::Protocol(format!(
                        "application frame read timed out for '{remote_peer_id}'"
                    )));
                }
            };

        if let Err(err) = self
            .shared
            .authorizer
            .validate_scope_alpn(&authorized_scope, &alpn)
        {
            tracing::warn!(
                peer = %remote_peer_id,
                %alpn,
                reason = %err,
                "rejecting cross-scope application frame"
            );
            let _ = send.write_all(&[FRAME_ACK_ERR]).await;
            let _ = send.finish();
            return Err(StreamFailure::Unauthorized);
        }

        // Step 5: Deliver authenticated frame into bounded inbox (cancel-aware on shutdown).
        let tx = {
            let guard = self.inbox_tx.lock().map_err(|_| StreamFailure::Shutdown)?;
            guard.clone()
        };
        let Some(tx) = tx else {
            let _ = send.write_all(&[FRAME_ACK_ERR]).await;
            let _ = send.finish();
            return Err(StreamFailure::Shutdown);
        };

        let frame = AuthenticatedInboundFrame {
            from: remote_peer_id.clone(),
            alpn,
            payload,
            auth_node,
        };

        let mut shutdown_rx = self.shared.shutdown_tx.subscribe();
        enum DeliverOutcome {
            Delivered,
            Shutdown,
            ConnClosed,
        }
        let deliver_outcome = tokio::select! {
            biased;
            _ = shutdown_rx.changed() => DeliverOutcome::Shutdown,
            _ = connection.closed() => DeliverOutcome::ConnClosed,
            res = tx.send(frame) => {
                if res.is_ok() {
                    DeliverOutcome::Delivered
                } else {
                    DeliverOutcome::Shutdown
                }
            }
        };
        match deliver_outcome {
            DeliverOutcome::Delivered => {}
            DeliverOutcome::Shutdown => {
                let _ = send.write_all(&[FRAME_ACK_ERR]).await;
                let _ = send.finish();
                return Err(StreamFailure::Shutdown);
            }
            DeliverOutcome::ConnClosed => {
                return Err(StreamFailure::StreamAborted(format!(
                    "connection closed before frame delivery for '{remote_peer_id}'"
                )));
            }
        }

        // Step 6: Acknowledge frame receipt.
        match tokio::time::timeout(self.handshake_timeout, send.write_all(&[FRAME_ACK_OK])).await {
            Ok(Ok(())) => {
                let _ = send.finish();
                Ok(())
            }
            Ok(Err(WriteError::Stopped(_))) if connection.close_reason().is_none() => {
                Err(StreamFailure::StreamAborted(format!(
                    "peer '{remote_peer_id}' stopped reading frame ack"
                )))
            }
            Ok(Err(err)) => Err(StreamFailure::Protocol(format!(
                "failed to write frame ack to '{remote_peer_id}': {err}"
            ))),
            Err(_) => {
                let _ = send.reset(ERR_STREAM_TIMEOUT);
                if connection.close_reason().is_some() {
                    Err(StreamFailure::Protocol(format!(
                        "frame ack timed out on closed connection for '{remote_peer_id}'"
                    )))
                } else {
                    Err(StreamFailure::StreamAborted(format!(
                        "frame ack write timed out for '{remote_peer_id}'"
                    )))
                }
            }
        }
    }
}

impl<A: StreamAuthorizer> ProtocolHandler for BusProtocolHandler<A> {
    async fn accept(&self, connection: Connection) -> Result<(), AcceptError> {
        let Ok(_conn_permit) = self.conn_permits.try_acquire() else {
            connection.close(ERR_PROTOCOL, b"connection limit reached");
            return Ok(());
        };

        if connection.alpn() != self.shared.alpn_config.bus_alpn.as_slice() {
            connection.close(ERR_PROTOCOL, b"unexpected alpn");
            return Ok(());
        }

        let remote_id_str = connection.remote_id().to_string();
        let Ok(remote_peer_id) = PeerId::parse(remote_id_str) else {
            connection.close(ERR_UNAUTHORIZED, b"invalid remote peer id");
            return Ok(());
        };

        let mut shutdown_rx = self.shared.shutdown_tx.subscribe();
        if *shutdown_rx.borrow() {
            connection.close(ERR_SHUTDOWN, b"shutdown");
            return Ok(());
        }

        let conn_guard = ActiveConnGuard::register(
            Arc::clone(&self.shared.active_conns),
            &connection,
            remote_peer_id.clone(),
            ConnDirection::Inbound,
            ActiveAlpnKind::Bus,
        );
        let conn_id = conn_guard.conn_id();

        let mut authenticated_once = false;
        let mut in_flight: tokio::task::JoinSet<()> = tokio::task::JoinSet::new();
        loop {
            let bi = if authenticated_once {
                tokio::select! {
                    biased;
                    _ = shutdown_rx.changed() => {
                        connection.close(ERR_SHUTDOWN, b"shutdown");
                        break;
                    }
                    Some(_) = in_flight.join_next(), if !in_flight.is_empty() => {
                        continue;
                    }
                    res = connection.accept_bi() => Some(res),
                }
            } else {
                tokio::select! {
                    biased;
                    _ = shutdown_rx.changed() => {
                        connection.close(ERR_SHUTDOWN, b"shutdown");
                        break;
                    }
                    res = tokio::time::timeout(self.handshake_timeout, connection.accept_bi()) => {
                        match res {
                            Ok(inner) => Some(inner),
                            Err(_) => {
                                tracing::warn!(peer = %remote_peer_id, "closing idle unauthenticated iroh bus connection");
                                connection.close(ERR_UNAUTHORIZED, b"handshake timeout");
                                break;
                            }
                        }
                    }
                }
            };

            let (send, recv) = match bi {
                Some(Ok(pair)) => pair,
                _ => break,
            };

            let permit = tokio::select! {
                biased;
                _ = shutdown_rx.changed() => {
                    connection.close(ERR_SHUTDOWN, b"shutdown");
                    break;
                }
                _ = connection.closed() => break,
                res = self.stream_permits.clone().acquire_owned() => match res {
                    Ok(permit) => permit,
                    Err(_) => {
                        connection.close(ERR_SHUTDOWN, b"shutdown");
                        break;
                    }
                }
            };

            if !authenticated_once {
                let outcome = self
                    .handle_incoming_stream(
                        &connection,
                        conn_id,
                        &remote_peer_id,
                        false,
                        send,
                        recv,
                    )
                    .await;
                drop(permit);
                match outcome {
                    Ok(()) => {
                        authenticated_once = true;
                    }
                    Err(StreamFailure::StreamAborted(reason)) => {
                        tracing::debug!(
                            peer = %remote_peer_id,
                            %reason,
                            "first authenticated bus stream aborted on timeout; keeping connection open"
                        );
                        authenticated_once = true;
                    }
                    Err(StreamFailure::Unauthorized) => {
                        connection.close(ERR_UNAUTHORIZED, b"unauthorized");
                        break;
                    }
                    Err(StreamFailure::Protocol(reason)) => {
                        tracing::warn!(peer = %remote_peer_id, %reason, "closing iroh bus connection on protocol error");
                        connection.close(ERR_PROTOCOL, b"protocol error");
                        break;
                    }
                    Err(StreamFailure::Shutdown) => {
                        connection.close(ERR_SHUTDOWN, b"shutdown");
                        break;
                    }
                }
            } else {
                let handler = self.clone();
                let conn = connection.clone();
                let peer = remote_peer_id.clone();
                in_flight.spawn(async move {
                    let _permit = permit;
                    let outcome = handler
                        .handle_incoming_stream(&conn, conn_id, &peer, true, send, recv)
                        .await;
                    match outcome {
                        Ok(()) => {}
                        Err(StreamFailure::StreamAborted(reason)) => {
                            tracing::debug!(
                                peer = %peer,
                                %reason,
                                "per-stream timeout/cancellation; keeping shared connection open"
                            );
                        }
                        Err(StreamFailure::Unauthorized) => {
                            conn.close(ERR_UNAUTHORIZED, b"unauthorized");
                        }
                        Err(StreamFailure::Protocol(reason)) => {
                            tracing::warn!(peer = %peer, %reason, "closing iroh bus connection on protocol error");
                            conn.close(ERR_PROTOCOL, b"protocol error");
                        }
                        Err(StreamFailure::Shutdown) => {
                            conn.close(ERR_SHUTDOWN, b"shutdown");
                        }
                    }
                });
            }
        }

        while in_flight.join_next().await.is_some() {}
        drop(conn_guard);
        Ok(())
    }

    async fn shutdown(&self) {
        let _ = self.shared.shutdown_tx.send(true);
        if let Ok(mut guard) = self.inbox_tx.lock() {
            guard.take();
        }
    }
}

/// Server-side handler for dedicated full-duplex `/epsilon/rpc/1` QUIC streams (ADR 0024).
struct RpcProtocolHandler<A: StreamAuthorizer> {
    shared: Arc<TransportShared<A>>,
    rpc_stream_tx: RpcStreamTxSlot<A::CertScope>,
    conn_permits: Arc<Semaphore>,
    stream_permits: Arc<Semaphore>,
    handshake_timeout: Duration,
}

impl<A: StreamAuthorizer> Clone for RpcProtocolHandler<A> {
    fn clone(&self) -> Self {
        Self {
            shared: Arc::clone(&self.shared),
            rpc_stream_tx: Arc::clone(&self.rpc_stream_tx),
            conn_permits: Arc::clone(&self.conn_permits),
            stream_permits: Arc::clone(&self.stream_permits),
            handshake_timeout: self.handshake_timeout,
        }
    }
}

impl<A: StreamAuthorizer> fmt::Debug for RpcProtocolHandler<A> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RpcProtocolHandler")
            .field("handshake_timeout", &self.handshake_timeout)
            .finish()
    }
}

impl<A: StreamAuthorizer> RpcProtocolHandler<A> {
    async fn handle_incoming_rpc_stream(
        &self,
        connection: &Connection,
        conn_id: u64,
        remote_peer_id: &PeerId,
        authenticated_once: bool,
        mut send: SendStream,
        mut recv: RecvStream,
    ) -> Result<(), StreamFailure> {
        let hello: RpcStreamHello<A::CertScope> =
            match tokio::time::timeout(self.handshake_timeout, read_handshake_msg(&mut recv)).await
            {
                Ok(Ok(hello)) => hello,
                Ok(Err(WireReadError::Reset(code)))
                    if authenticated_once && code == ERR_STREAM_TIMEOUT =>
                {
                    return Err(StreamFailure::StreamAborted(format!(
                        "client timed out RPC stream before handshake from '{remote_peer_id}'"
                    )));
                }
                Ok(Err(err)) => {
                    return Err(StreamFailure::Protocol(format!(
                        "invalid RPC stream hello from '{remote_peer_id}': {}",
                        err.into_bus_error()
                    )));
                }
                Err(_) => {
                    return Err(StreamFailure::Protocol(format!(
                        "RPC stream handshake timed out for '{remote_peer_id}'"
                    )));
                }
            };

        let negotiated_protocol = match (|| -> BusResult<u32> {
            if hello.wire_version != WIRE_VERSION {
                return Err(BusError::InvalidEntry(format!(
                    "unsupported RPC hello wire version {}",
                    hello.wire_version
                )));
            }
            validate_handshake_metadata(hello.daemon_version.as_deref(), &hello.capabilities)?;
            negotiate_protocol_version(
                RPC_PROTOCOL_VERSION_MIN,
                RPC_PROTOCOL_VERSION_CURRENT,
                hello.protocol_min,
                hello.protocol_max,
            )
        })() {
            Ok(proto) => proto,
            Err(err) => {
                send_rpc_welcome_rejection(&mut send, Some("version_skew"), err.to_string()).await;
                return Err(StreamFailure::Protocol(err.to_string()));
            }
        };

        let maybe_local_cert = self
            .shared
            .authorizer
            .local_rpc_node_cert()
            .map_err(|_| StreamFailure::Unauthorized)?;
        let Some(local_node_cert) = maybe_local_cert else {
            send_rpc_welcome_rejection(
                &mut send,
                Some("unauthorized"),
                "server local node certificate is not configured (fail-closed)".to_owned(),
            )
            .await;
            return Err(StreamFailure::Unauthorized);
        };

        let now_ms = current_time_ms(self.shared.clock.as_deref());
        let auth_node = match self.shared.authorizer.authorize_rpc_peer(
            &hello.node_cert,
            remote_peer_id,
            now_ms,
        ) {
            Ok(node) => node,
            Err((code, reason)) => {
                tracing::warn!(
                    peer = %remote_peer_id,
                    %code,
                    %reason,
                    "rejecting unauthorized rpc stream"
                );
                send_rpc_welcome_rejection(&mut send, Some(code), reason).await;
                return Err(StreamFailure::Unauthorized);
            }
        };

        let conn_auth = ConnAuthMeta::from_authorized_node(&auth_node);
        self.shared.active_conns.update_auth(conn_id, &conn_auth);
        if !self
            .shared
            .is_conn_auth_still_valid(remote_peer_id, &conn_auth)
        {
            send_rpc_welcome_rejection(
                &mut send,
                Some("revoked"),
                "mesh certificate or peer revoked".to_owned(),
            )
            .await;
            return Err(StreamFailure::Unauthorized);
        }

        // Post-auth Layer A endpoint advertisement + negotiated peer metadata.
        self.shared.record_peer_meta(
            remote_peer_id,
            negotiated_protocol,
            hello.daemon_version.clone(),
            hello.capabilities.clone(),
        );
        let _ = self.shared.apply_peer_endpoint_update(
            remote_peer_id,
            &hello.advertised_addrs,
            hello.advertised_relay_url.as_deref(),
            hello.endpoint_epoch_ms,
            false,
        );

        let (local_addrs, local_relay, epoch_ms) = self.shared.local_advertised_endpoint();
        let welcome = RpcStreamWelcome::Accepted {
            wire_version: WIRE_VERSION,
            protocol_min: RPC_PROTOCOL_VERSION_MIN,
            protocol_max: RPC_PROTOCOL_VERSION_CURRENT,
            negotiated_protocol,
            daemon_version: self.shared.daemon_version.clone(),
            capabilities: self.shared.capabilities.clone(),
            node_cert: Box::new(local_node_cert),
            advertised_addrs: local_addrs,
            advertised_relay_url: local_relay,
            endpoint_epoch_ms: Some(epoch_ms),
        };
        match tokio::time::timeout(
            self.handshake_timeout,
            write_handshake_msg(&mut send, &welcome),
        )
        .await
        {
            Ok(Ok(())) => {}
            Ok(Err(WireWriteError::Stopped(code))) if code == ERR_STREAM_TIMEOUT => {
                return Err(StreamFailure::StreamAborted(format!(
                    "client timed out waiting for RPC welcome from '{remote_peer_id}'"
                )));
            }
            Ok(Err(err)) => {
                return Err(StreamFailure::Protocol(format!(
                    "failed to write RPC welcome to '{remote_peer_id}': {}",
                    err.into_bus_error()
                )));
            }
            Err(_) => {
                return Err(StreamFailure::Protocol(format!(
                    "RPC welcome write timed out for '{remote_peer_id}'"
                )));
            }
        }

        let tx = {
            let guard = self
                .rpc_stream_tx
                .lock()
                .map_err(|_| StreamFailure::Shutdown)?;
            guard.clone()
        };
        let Some(tx) = tx else {
            return Err(StreamFailure::Shutdown);
        };

        let telemetry = self
            .shared
            .extract_conn_telemetry(remote_peer_id, connection);
        let stream = AuthenticatedRpcStream {
            peer_id: remote_peer_id.clone(),
            auth_node,
            negotiated_protocol,
            remote_daemon_version: hello.daemon_version,
            remote_capabilities: hello.capabilities,
            telemetry,
            recv,
            send,
        };

        let mut shutdown_rx = self.shared.shutdown_tx.subscribe();
        tokio::select! {
            biased;
            _ = shutdown_rx.changed() => Err(StreamFailure::Shutdown),
            _ = connection.closed() => Err(StreamFailure::StreamAborted(format!(
                "connection closed before RPC stream handoff for '{remote_peer_id}'"
            ))),
            res = tx.send(stream) => {
                if res.is_ok() {
                    Ok(())
                } else {
                    Err(StreamFailure::Shutdown)
                }
            }
        }
    }
}

impl<A: StreamAuthorizer> ProtocolHandler for RpcProtocolHandler<A> {
    async fn accept(&self, connection: Connection) -> Result<(), AcceptError> {
        let Ok(_conn_permit) = self.conn_permits.try_acquire() else {
            connection.close(ERR_PROTOCOL, b"connection limit reached");
            return Ok(());
        };

        if connection.alpn() != self.shared.alpn_config.rpc_alpn.as_slice() {
            connection.close(ERR_PROTOCOL, b"unexpected alpn");
            return Ok(());
        }

        let remote_id_str = connection.remote_id().to_string();
        let Ok(remote_peer_id) = PeerId::parse(remote_id_str) else {
            connection.close(ERR_UNAUTHORIZED, b"invalid remote peer id");
            return Ok(());
        };

        let mut shutdown_rx = self.shared.shutdown_tx.subscribe();
        if *shutdown_rx.borrow() {
            connection.close(ERR_SHUTDOWN, b"shutdown");
            return Ok(());
        }

        let conn_guard = ActiveConnGuard::register(
            Arc::clone(&self.shared.active_conns),
            &connection,
            remote_peer_id.clone(),
            ConnDirection::Inbound,
            ActiveAlpnKind::Rpc,
        );
        let conn_id = conn_guard.conn_id();

        let mut authenticated_once = false;
        let mut in_flight: tokio::task::JoinSet<()> = tokio::task::JoinSet::new();
        loop {
            let bi = if authenticated_once {
                tokio::select! {
                    biased;
                    _ = shutdown_rx.changed() => {
                        connection.close(ERR_SHUTDOWN, b"shutdown");
                        break;
                    }
                    Some(_) = in_flight.join_next(), if !in_flight.is_empty() => {
                        continue;
                    }
                    res = connection.accept_bi() => Some(res),
                }
            } else {
                tokio::select! {
                    biased;
                    _ = shutdown_rx.changed() => {
                        connection.close(ERR_SHUTDOWN, b"shutdown");
                        break;
                    }
                    res = tokio::time::timeout(self.handshake_timeout, connection.accept_bi()) => {
                        match res {
                            Ok(inner) => Some(inner),
                            Err(_) => {
                                tracing::warn!(peer = %remote_peer_id, "closing idle unauthenticated /epsilon/rpc/1 connection");
                                connection.close(ERR_UNAUTHORIZED, b"handshake timeout");
                                break;
                            }
                        }
                    }
                }
            };

            let (send, recv) = match bi {
                Some(Ok(pair)) => pair,
                _ => break,
            };

            let permit = tokio::select! {
                biased;
                _ = shutdown_rx.changed() => {
                    connection.close(ERR_SHUTDOWN, b"shutdown");
                    break;
                }
                _ = connection.closed() => break,
                res = self.stream_permits.clone().acquire_owned() => match res {
                    Ok(permit) => permit,
                    Err(_) => {
                        connection.close(ERR_SHUTDOWN, b"shutdown");
                        break;
                    }
                }
            };

            if !authenticated_once {
                let outcome = self
                    .handle_incoming_rpc_stream(
                        &connection,
                        conn_id,
                        &remote_peer_id,
                        false,
                        send,
                        recv,
                    )
                    .await;
                drop(permit);
                match outcome {
                    Ok(()) => {
                        authenticated_once = true;
                    }
                    Err(StreamFailure::StreamAborted(reason)) => {
                        tracing::debug!(
                            peer = %remote_peer_id,
                            %reason,
                            "first authenticated RPC stream aborted; keeping connection open"
                        );
                        authenticated_once = true;
                    }
                    Err(StreamFailure::Unauthorized) => {
                        connection.close(ERR_UNAUTHORIZED, b"unauthorized");
                        break;
                    }
                    Err(StreamFailure::Protocol(reason)) => {
                        tracing::warn!(peer = %remote_peer_id, %reason, "closing /epsilon/rpc/1 connection on protocol error");
                        connection.close(ERR_PROTOCOL, b"protocol error");
                        break;
                    }
                    Err(StreamFailure::Shutdown) => {
                        connection.close(ERR_SHUTDOWN, b"shutdown");
                        break;
                    }
                }
            } else {
                let handler = self.clone();
                let conn = connection.clone();
                let peer = remote_peer_id.clone();
                in_flight.spawn(async move {
                    let _permit = permit;
                    let outcome = handler
                        .handle_incoming_rpc_stream(&conn, conn_id, &peer, true, send, recv)
                        .await;
                    match outcome {
                        Ok(()) => {}
                        Err(StreamFailure::StreamAborted(reason)) => {
                            tracing::debug!(
                                peer = %peer,
                                %reason,
                                "per-stream RPC handshake abort; keeping shared connection open"
                            );
                        }
                        Err(StreamFailure::Unauthorized) => {
                            conn.close(ERR_UNAUTHORIZED, b"unauthorized");
                        }
                        Err(StreamFailure::Protocol(reason)) => {
                            tracing::warn!(peer = %peer, %reason, "closing /epsilon/rpc/1 connection on protocol error");
                            conn.close(ERR_PROTOCOL, b"protocol error");
                        }
                        Err(StreamFailure::Shutdown) => {
                            conn.close(ERR_SHUTDOWN, b"shutdown");
                        }
                    }
                });
            }
        }

        while in_flight.join_next().await.is_some() {}
        drop(conn_guard);
        Ok(())
    }

    async fn shutdown(&self) {
        let _ = self.shared.shutdown_tx.send(true);
        if let Ok(mut guard) = self.rpc_stream_tx.lock() {
            guard.take();
        }
    }
}

/// Maximum concurrent inbound unenrolled `/epsilon/pair/1` QUIC connections accepted by a host.
pub const MAX_CONCURRENT_PAIR_CONNECTIONS: usize = 8;

/// Re-exported `iroh` QUIC send stream type for `/epsilon/pair/1` framing.
pub type PairSendStream = SendStream;

/// Re-exported `iroh` QUIC receive stream type for `/epsilon/pair/1` framing.
pub type PairRecvStream = RecvStream;

/// Inbound QUIC bi-stream on [`EPSILON_PAIR_ALPN`] (`/epsilon/pair/1`) from an unenrolled joiner
/// whose Ed25519 identity has been authenticated at the QUIC TLS layer (`peer_id`).
pub struct InboundPairStream {
    pub peer_id: PeerId,
    pub send: SendStream,
    pub recv: RecvStream,
    connection: Connection,
}

impl InboundPairStream {
    /// Close the underlying pairing QUIC connection with an application error code and reason.
    pub fn close(self, code: u32, reason: &[u8]) {
        self.connection.close(VarInt::from_u32(code), reason);
    }
}

impl fmt::Debug for InboundPairStream {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("InboundPairStream")
            .field("peer_id", &self.peer_id)
            .finish()
    }
}

#[derive(Clone)]
struct PairProtocolHandler {
    pair_alpn: Vec<u8>,
    pair_stream_tx: Arc<StdMutex<Option<mpsc::Sender<InboundPairStream>>>>,
    shutdown_tx: watch::Sender<bool>,
    conn_permits: Arc<Semaphore>,
    handshake_timeout: Duration,
}

impl fmt::Debug for PairProtocolHandler {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PairProtocolHandler")
            .field("handshake_timeout", &self.handshake_timeout)
            .finish()
    }
}

impl ProtocolHandler for PairProtocolHandler {
    async fn accept(&self, connection: Connection) -> Result<(), AcceptError> {
        let Ok(_permit) = self.conn_permits.try_acquire() else {
            connection.close(ERR_PROTOCOL, b"pair connection limit reached");
            return Ok(());
        };
        if connection.alpn() != self.pair_alpn.as_slice() {
            connection.close(ERR_PROTOCOL, b"unexpected alpn");
            return Ok(());
        }
        let Ok(remote_peer_id) = PeerId::parse(connection.remote_id().to_string()) else {
            connection.close(ERR_UNAUTHORIZED, b"invalid remote peer id");
            return Ok(());
        };
        let mut shutdown_rx = self.shutdown_tx.subscribe();
        if *shutdown_rx.borrow() {
            connection.close(ERR_SHUTDOWN, b"shutdown");
            return Ok(());
        }
        let tx = self
            .pair_stream_tx
            .lock()
            .ok()
            .and_then(|guard| guard.clone());
        let Some(tx) = tx else {
            connection.close(ERR_UNAUTHORIZED, b"pairing disabled");
            return Ok(());
        };

        let bi = tokio::select! {
            biased;
            _ = shutdown_rx.changed() => {
                connection.close(ERR_SHUTDOWN, b"shutdown");
                return Ok(());
            }
            res = tokio::time::timeout(self.handshake_timeout, connection.accept_bi()) => res,
        };
        let (send, recv) = match bi {
            Ok(Ok(pair)) => pair,
            Ok(Err(_)) => {
                connection.close(ERR_PROTOCOL, b"failed accepting pair stream");
                return Ok(());
            }
            Err(_) => {
                connection.close(ERR_PROTOCOL, b"pair stream open timeout");
                return Ok(());
            }
        };

        let stream = InboundPairStream {
            peer_id: remote_peer_id,
            send,
            recv,
            connection: connection.clone(),
        };
        let send_res = tokio::select! {
            biased;
            _ = shutdown_rx.changed() => {
                connection.close(ERR_SHUTDOWN, b"shutdown");
                return Ok(());
            }
            res = tokio::time::timeout(self.handshake_timeout, tx.send(stream)) => res,
        };
        if !matches!(send_res, Ok(Ok(()))) {
            connection.close(ERR_UNAUTHORIZED, b"pairing handler unavailable");
            return Ok(());
        }

        // Keep `accept` alive until the pairing stream handler finishes and closes the connection.
        tokio::select! {
            biased;
            _ = shutdown_rx.changed() => {
                connection.close(ERR_SHUTDOWN, b"shutdown");
            }
            _ = connection.closed() => {}
        }
        Ok(())
    }

    async fn shutdown(&self) {
        let _ = self.shutdown_tx.send(true);
        if let Ok(mut guard) = self.pair_stream_tx.lock() {
            guard.take();
        }
    }
}

/// Real `iroh 1.7.0` QUIC [`BusTransport`] and full-duplex `/epsilon/rpc/1` stream transport
/// supporting single-identity multi-scope multiplexing, live inbound+outbound cascading revocation,
/// 3-layer self-healing peer address discovery, and native path/RTT telemetry
/// (`[D39]` `[D42]` `[D43]` `[D50]` `[D66]` `[D67]`, ADR 0016, ADR 0019, ADR 0024).
type DialLockMap = BTreeMap<(PeerId, ActiveAlpnKind), Arc<AsyncMutex<()>>>;

pub struct IrohBusTransport<A: StreamAuthorizer = MeshControlAuthorizer> {
    local_endpoint_id: EndpointId,
    shared: Arc<TransportShared<A>>,
    router: StdMutex<Option<Router>>,
    dial_locks: StdMutex<DialLockMap>,
    inbox_tx: InboxTxSlot<A::CertScope>,
    inbox_rx: AsyncMutex<mpsc::Receiver<AuthenticatedInboundFrame<A::CertScope>>>,
    rpc_stream_tx: RpcStreamTxSlot<A::CertScope>,
    rpc_stream_rx: AsyncMutex<Option<mpsc::Receiver<AuthenticatedRpcStream<A::CertScope>>>>,
    pair_stream_tx: Arc<StdMutex<Option<mpsc::Sender<InboundPairStream>>>>,
    pair_stream_rx: AsyncMutex<Option<mpsc::Receiver<InboundPairStream>>>,
    endpoint_obs_rx: AsyncMutex<Option<mpsc::Receiver<PeerEndpointObserved>>>,
    local_addr_tx: watch::Sender<LocalEndpointSnapshot>,
    local_addr_watcher: StdMutex<Option<tokio::task::JoinHandle<()>>>,
    shutdown_lock: AsyncMutex<()>,
    is_shutdown: Arc<AtomicBool>,
    handshake_timeout: Duration,
    frame_timeout: Duration,
    pooled_liveness_timeout: Duration,
}

impl<A: StreamAuthorizer> fmt::Debug for IrohBusTransport<A> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("IrohBusTransport")
            .field("local_peer_id", &self.shared.local_peer_id)
            .field(
                "relay_disabled_local_only",
                &self.shared.relay_disabled_local_only,
            )
            .field("is_shutdown", &self.is_shutdown.load(Ordering::Relaxed))
            .finish()
    }
}

impl<A: StreamAuthorizer> IrohBusTransport<A> {
    /// Bind a real `iroh` QUIC endpoint and spawn the `Router` accept loop for the configured
    /// bus, RPC, and pairing ALPNs.
    pub async fn bind(config: IrohBusConfig<A>) -> BusResult<Self> {
        if config.max_inbox_frames == 0 {
            return Err(BusError::InvalidEntry(
                "max_inbox_frames must be greater than 0".to_owned(),
            ));
        }
        if config.max_rpc_streams == 0 {
            return Err(BusError::InvalidEntry(
                "max_rpc_streams must be greater than 0".to_owned(),
            ));
        }
        if config.max_endpoint_observations == 0 {
            return Err(BusError::InvalidEntry(
                "max_endpoint_observations must be greater than 0".to_owned(),
            ));
        }
        if config.max_concurrent_streams == 0 {
            return Err(BusError::InvalidEntry(
                "max_concurrent_streams must be greater than 0".to_owned(),
            ));
        }
        validate_handshake_metadata(config.daemon_version.as_deref(), &config.capabilities)?;
        if config.bind_port == Some(0) {
            return Err(BusError::InvalidEntry(
                "iroh bind_port must be in 1..=65535 (0 is not allowed)".to_owned(),
            ));
        }

        let relay_disabled_local_only = matches!(config.relay, RelayConfig::DisabledLocalOnly);
        let configured_custom_relay = match &config.relay {
            RelayConfig::Custom(url) => Some(url.to_string()),
            RelayConfig::PublicDefault | RelayConfig::DisabledLocalOnly => None,
        };
        if !relay_disabled_local_only && !config.authorizer.has_authorizer() {
            return Err(BusError::InvalidState(
                "StreamAuthorizer is required when relay networking is enabled (fail-closed)"
                    .to_owned(),
            ));
        }

        if let RelayConfig::Custom(ref url) = config.relay
            && (!matches!(url.scheme(), "https" | "http") || url.host().is_none())
        {
            return Err(BusError::InvalidEntry(format!(
                "invalid custom relay URL '{url}': expected http(s) URL with host"
            )));
        }

        let keypair = match config.key_source {
            KeySource::Persisted(path) => Ed25519KeyPair::load_or_generate(&path)?,
            KeySource::InMemory(kp) => kp,
            KeySource::Ephemeral => Ed25519KeyPair::try_generate()?,
        };
        let local_peer_id = keypair.peer_id();
        let iroh_secret = keypair.to_iroh_secret_key();
        if iroh_secret.public().to_string() != local_peer_id.as_str() {
            return Err(BusError::InvalidState(
                "Ed25519 public key mismatch with iroh EndpointId".to_owned(),
            ));
        }

        let alpn_config = config.alpn_config;
        let alpns = vec![
            alpn_config.bus_alpn.clone(),
            alpn_config.rpc_alpn.clone(),
            alpn_config.pair_alpn.clone(),
        ];
        let requested_port = config.bind_port.unwrap_or(0);
        let endpoint = match bind_iroh_endpoint(
            &config.relay,
            iroh_secret.clone(),
            alpns.clone(),
            requested_port,
        )
        .await
        {
            Ok(ep) => ep,
            Err(BindError::Sockets { ref source, .. })
                if source.kind() == std::io::ErrorKind::AddrInUse
                    && requested_port != 0
                    && !config.bind_port_strict =>
            {
                tracing::warn!(
                    port = requested_port,
                    "soft iroh UDP bind port in use; falling back to ephemeral port 0"
                );
                bind_iroh_endpoint(&config.relay, iroh_secret, alpns, 0)
                    .await
                    .map_err(|err| {
                        BusError::Io(format!(
                            "failed to bind fallback ephemeral iroh endpoint: {err}"
                        ))
                    })?
            }
            Err(err) => {
                return Err(BusError::Io(format!(
                    "failed to bind iroh endpoint (port={requested_port}, strict={}): {err}",
                    config.bind_port_strict
                )));
            }
        };

        let (inbox_tx_raw, inbox_rx_raw) = mpsc::channel(config.max_inbox_frames);
        let inbox_tx = Arc::new(StdMutex::new(Some(inbox_tx_raw)));
        let (rpc_tx_raw, rpc_rx_raw) = mpsc::channel(config.max_rpc_streams);
        let rpc_stream_tx = Arc::new(StdMutex::new(Some(rpc_tx_raw)));
        let (pair_tx_raw, pair_rx_raw) = mpsc::channel(MAX_CONCURRENT_PAIR_CONNECTIONS);
        let pair_stream_tx = Arc::new(StdMutex::new(Some(pair_tx_raw)));
        let (obs_tx_raw, obs_rx_raw) = mpsc::channel(config.max_endpoint_observations);
        let endpoint_obs_tx = Arc::new(StdMutex::new(Some(obs_tx_raw)));
        let (revocation_tx, _revocation_rx) = watch::channel(0u64);
        let (shutdown_tx, _shutdown_rx) = watch::channel(false);

        let local_endpoint_id = endpoint.id();
        let bus_alpn_accept = alpn_config.bus_alpn.clone();
        let rpc_alpn_accept = alpn_config.rpc_alpn.clone();
        let pair_alpn_accept = alpn_config.pair_alpn.clone();
        let shared = Arc::new(TransportShared {
            local_peer_id,
            endpoint: StdRwLock::new(Some(endpoint.clone())),
            alpn_config,
            relay_disabled_local_only,
            configured_custom_relay,
            authorizer: config.authorizer,
            clock: config.clock,
            peer_addrs: Arc::new(StdRwLock::new(BTreeMap::new())),
            peer_addr_epochs: Arc::new(StdRwLock::new(BTreeMap::new())),
            peer_meta: Arc::new(StdRwLock::new(BTreeMap::new())),
            active_conns: Arc::new(ActiveConnRegistry::new()),
            outbound_bus_conns: Arc::new(StdRwLock::new(BTreeMap::new())),
            outbound_rpc_conns: Arc::new(StdRwLock::new(BTreeMap::new())),
            endpoint_obs_tx,
            revocation_tx,
            shutdown_tx,
            daemon_version: config.daemon_version,
            capabilities: config.capabilities,
        });

        let initial_snapshot = shared.local_endpoint_snapshot();
        let (local_addr_tx, _local_addr_rx) = watch::channel(initial_snapshot);

        // Spawn shutdown-aware watcher forwarding `endpoint.watch_addr()` updates to
        // `local_addr_tx` so callers can proactively gossip signed `EndpointAnnounce` (Layer C).
        let local_addr_watcher = {
            let watch_shared = Arc::clone(&shared);
            let tx = local_addr_tx.clone();
            let mut shutdown_rx = shared.shutdown_tx.subscribe();
            tokio::spawn(async move {
                let Some(watch_endpoint) = watch_shared.endpoint() else {
                    return;
                };
                let mut watcher = watch_endpoint.watch_addr();
                drop(watch_endpoint);
                loop {
                    if *shutdown_rx.borrow() {
                        break;
                    }
                    tokio::select! {
                        biased;
                        _ = shutdown_rx.changed() => break,
                        res = watcher.updated() => {
                            if res.is_err() {
                                break;
                            }
                            let next = watch_shared.local_endpoint_snapshot();
                            let prev = tx.borrow().clone();
                            if prev.direct_addrs != next.direct_addrs || prev.relay_url != next.relay_url {
                                let _ = tx.send(next);
                            }
                        }
                    }
                }
            })
        };

        let bus_handler = BusProtocolHandler {
            shared: Arc::clone(&shared),
            inbox_tx: Arc::clone(&inbox_tx),
            conn_permits: Arc::new(Semaphore::new(config.max_concurrent_streams)),
            stream_permits: Arc::new(Semaphore::new(config.max_concurrent_streams)),
            handshake_timeout: config.handshake_timeout,
            frame_timeout: config.frame_timeout,
        };

        let rpc_handler = RpcProtocolHandler {
            shared: Arc::clone(&shared),
            rpc_stream_tx: Arc::clone(&rpc_stream_tx),
            conn_permits: Arc::new(Semaphore::new(config.max_concurrent_streams)),
            stream_permits: Arc::new(Semaphore::new(config.max_concurrent_streams)),
            handshake_timeout: config.handshake_timeout,
        };

        let pair_handler = PairProtocolHandler {
            pair_alpn: pair_alpn_accept.clone(),
            pair_stream_tx: Arc::clone(&pair_stream_tx),
            shutdown_tx: shared.shutdown_tx.clone(),
            conn_permits: Arc::new(Semaphore::new(MAX_CONCURRENT_PAIR_CONNECTIONS)),
            handshake_timeout: config.handshake_timeout,
        };

        let router = Router::builder(endpoint)
            .accept(bus_alpn_accept, bus_handler)
            .accept(rpc_alpn_accept, rpc_handler)
            .accept(pair_alpn_accept, pair_handler)
            .spawn();

        Ok(Self {
            local_endpoint_id,
            shared,
            router: StdMutex::new(Some(router)),
            dial_locks: StdMutex::new(BTreeMap::new()),
            inbox_tx,
            inbox_rx: AsyncMutex::new(inbox_rx_raw),
            rpc_stream_tx,
            rpc_stream_rx: AsyncMutex::new(Some(rpc_rx_raw)),
            pair_stream_tx,
            pair_stream_rx: AsyncMutex::new(Some(pair_rx_raw)),
            endpoint_obs_rx: AsyncMutex::new(Some(obs_rx_raw)),
            local_addr_tx,
            local_addr_watcher: StdMutex::new(Some(local_addr_watcher)),
            shutdown_lock: AsyncMutex::new(()),
            is_shutdown: Arc::new(AtomicBool::new(false)),
            handshake_timeout: config.handshake_timeout,
            frame_timeout: config.frame_timeout,
            pooled_liveness_timeout: config.pooled_liveness_timeout,
        })
    }

    fn live_endpoint(&self) -> Option<Endpoint> {
        if self.is_shutdown.load(Ordering::SeqCst) {
            return None;
        }
        self.shared.endpoint()
    }

    /// Return the local `iroh` [`EndpointId`].
    pub fn local_endpoint_id(&self) -> EndpointId {
        self.local_endpoint_id
    }

    /// Return the local [`EndpointAddr`], always including immediately bound non-unspecified sockets.
    pub fn local_endpoint_addr(&self) -> EndpointAddr {
        let Some(endpoint) = self.live_endpoint() else {
            return EndpointAddr::new(self.local_endpoint_id);
        };
        let mut addr = endpoint.addr();
        for sock in endpoint.bound_sockets() {
            if !sock.ip().is_unspecified() {
                addr = addr.with_ip_addr(sock);
            }
        }
        addr
    }

    /// Return the locally bound UDP socket addresses of the underlying `iroh` endpoint.
    pub fn bound_sockets(&self) -> Vec<SocketAddr> {
        self.live_endpoint()
            .map(|endpoint| endpoint.bound_sockets())
            .unwrap_or_default()
    }

    /// Return the active home relay URL advertised by this endpoint, if relays are enabled.
    ///
    /// Falls back to the configured `RelayConfig::Custom(url)` if the live endpoint has not yet
    /// reported a relay URL, and always returns `None` for `RelayConfig::DisabledLocalOnly`.
    pub fn local_relay_url(&self) -> Option<String> {
        if self.shared.relay_disabled_local_only {
            return None;
        }
        self.local_endpoint_addr()
            .relay_urls()
            .next()
            .map(ToString::to_string)
            .or_else(|| self.shared.configured_custom_relay.clone())
    }

    /// Return a snapshot of this endpoint's local direct addresses and relay URL (Layer C).
    pub fn local_endpoint_snapshot(&self) -> LocalEndpointSnapshot {
        self.shared.local_endpoint_snapshot()
    }

    /// Return the current direct IP:port socket addresses advertised by this endpoint.
    pub fn current_direct_addrs(&self) -> Vec<String> {
        self.local_endpoint_snapshot().direct_addrs
    }

    /// Return the current home relay URL advertised by this endpoint, if relays are enabled.
    pub fn current_relay_url(&self) -> Option<String> {
        self.local_relay_url()
    }

    /// Subscribe to live local endpoint address / relay changes backed by `endpoint.watch_addr()`.
    pub fn watch_local_addr(&self) -> watch::Receiver<LocalEndpointSnapshot> {
        self.local_addr_tx.subscribe()
    }

    /// Subscribe to the monotonic revocation generation watch (`SEC-07`).
    ///
    /// Every revocation or mesh authorizer change bumps this counter so active `/epsilon/rpc/1`
    /// streaming tasks can abort immediately.
    pub fn subscribe_revocations(&self) -> watch::Receiver<u64> {
        self.shared.revocation_tx.subscribe()
    }

    /// Return the currently registered [`EndpointAddr`] for `peer`, if any.
    pub fn peer_endpoint_addr(&self, peer: &PeerId) -> Option<EndpointAddr> {
        self.shared
            .peer_addrs
            .read()
            .ok()
            .and_then(|g| g.get(peer).cloned())
    }

    /// Return the count of currently tracked active inbound + outbound QUIC connections.
    pub fn active_connection_count(&self) -> usize {
        self.shared.active_conns.count()
    }

    /// Borrow the underlying [`StreamAuthorizer`].
    pub fn authorizer(&self) -> &Arc<A> {
        &self.shared.authorizer
    }

    /// Borrow the configured [`BusAlpnConfig`].
    pub fn alpn_config(&self) -> &BusAlpnConfig {
        &self.shared.alpn_config
    }

    /// Immediately close every active inbound and outbound QUIC connection matching `pred`
    /// with `ERR_UNAUTHORIZED` and bump the monotonic revocation watch (`SEC-07`).
    pub fn close_connections_matching(
        &self,
        mut pred: impl FnMut(&ActiveConnAuthSnapshot) -> bool,
        reason: &[u8],
    ) {
        self.shared
            .close_matching_conns(|entry| pred(&entry.snapshot()), ERR_UNAUTHORIZED, reason);
        self.shared.bump_revocation_watch();
    }

    /// Bump the monotonic revocation watch generation without closing additional connections.
    pub fn bump_revocation_watch(&self) {
        self.shared.bump_revocation_watch();
    }

    /// Receive the next authenticated inbound bus frame including its live verified
    /// [`AuthorizedNode`] (when authenticated with a node certificate, `SEC-02`).
    ///
    /// Shares the same underlying inbox queue as [`BusTransport::recv_frame`].
    pub async fn recv_authenticated_frame(
        &self,
    ) -> BusResult<Option<AuthenticatedInboundFrame<A::CertScope>>> {
        let mut rx = self.inbox_rx.lock().await;
        Ok(rx.recv().await)
    }

    /// Accept the next mutually authenticated full-duplex RPC stream.
    ///
    /// Returns `None` once the transport shuts down or if [`Self::take_rpc_stream_rx`] was called.
    pub async fn accept_rpc_stream(&self) -> Option<AuthenticatedRpcStream<A::CertScope>> {
        let mut guard = self.rpc_stream_rx.lock().await;
        match guard.as_mut() {
            Some(rx) => rx.recv().await,
            None => None,
        }
    }

    /// Take direct ownership of the bounded RPC accepted-stream receiver.
    pub async fn take_rpc_stream_rx(
        &self,
    ) -> Option<mpsc::Receiver<AuthenticatedRpcStream<A::CertScope>>> {
        let mut guard = self.rpc_stream_rx.lock().await;
        guard.take()
    }

    /// Take direct ownership of the bounded inbound pairing stream receiver.
    pub async fn take_pair_stream_rx(&self) -> Option<mpsc::Receiver<InboundPairStream>> {
        let mut guard = self.pair_stream_rx.lock().await;
        guard.take()
    }

    /// Open a dedicated outbound pairing bi-stream to a host peer for v3 pairing.
    pub async fn open_pair_stream(
        &self,
        target_peer_id: &PeerId,
        direct_addrs: &[SocketAddr],
        relay_url: Option<&str>,
    ) -> BusResult<(SendStream, RecvStream, Connection)> {
        let endpoint = self
            .live_endpoint()
            .ok_or_else(|| BusError::InvalidState("iroh bus transport is shut down".to_owned()))?;
        let addr = build_pair_endpoint_addr(target_peer_id, direct_addrs, relay_url)?;
        let conn = endpoint
            .connect(addr, self.shared.alpn_config.pair_alpn.as_slice())
            .await
            .map_err(|err| BusError::Transport(format!("failed dialing pair stream: {err}")))?;
        let (send, recv) = conn.open_bi().await.map_err(|err| {
            conn.close(ERR_PROTOCOL, b"open_bi failed");
            BusError::Transport(format!("failed opening pair bi-stream: {err}"))
        })?;
        Ok((send, recv, conn))
    }

    /// Take direct ownership of the bounded post-auth [`PeerEndpointObserved`] notification receiver.
    pub async fn take_endpoint_observed_rx(&self) -> Option<mpsc::Receiver<PeerEndpointObserved>> {
        let mut guard = self.endpoint_obs_rx.lock().await;
        guard.take()
    }

    /// Drain all currently buffered [`PeerEndpointObserved`] notifications without blocking.
    pub async fn poll_observed_endpoints(&self) -> Vec<PeerEndpointObserved> {
        let mut guard = self.endpoint_obs_rx.lock().await;
        let Some(rx) = guard.as_mut() else {
            return Vec::new();
        };
        let mut out = Vec::new();
        while let Ok(obs) = rx.try_recv() {
            out.push(obs);
        }
        out
    }

    /// Apply a verified peer endpoint update (Layer C, e.g. from signed `EndpointAnnounce`),
    /// updating `peer_addrs` and evicting any dead/closed cached connections for `peer_id`.
    ///
    /// Returns `Ok(true)` if the peer's registered endpoint changed.
    pub async fn apply_observed_peer_endpoint(
        &self,
        peer_id: PeerId,
        direct_addrs: Vec<String>,
        relay_url: Option<String>,
    ) -> BusResult<bool> {
        PeerId::parse(peer_id.as_str()).map_err(BusError::InvalidEntry)?;
        self.shared.apply_peer_endpoint_update(
            &peer_id,
            &direct_addrs,
            relay_url.as_deref(),
            None,
            true,
        )
    }

    /// Read real-time `iroh 1.7.0` path, RTT, and negotiated capability telemetry for `peer`.
    pub async fn peer_telemetry(&self, peer: &PeerId) -> PeerTransportTelemetry {
        let live_conn = self
            .cached_outbound_conn(peer, ActiveAlpnKind::Rpc)
            .or_else(|| self.cached_outbound_conn(peer, ActiveAlpnKind::Bus))
            .or_else(|| self.shared.active_conns.best_live_conn_for_peer(peer));
        match live_conn {
            Some(conn) => self.shared.extract_conn_telemetry(peer, &conn),
            None => {
                let meta = self
                    .shared
                    .peer_meta
                    .read()
                    .ok()
                    .and_then(|g| g.get(peer).cloned());
                PeerTransportTelemetry::disconnected(peer.clone(), meta.as_ref())
            }
        }
    }

    /// Read real-time `iroh 1.7.0` path, RTT, and negotiated capability telemetry for all known
    /// peers (registered, connected, or previously handshaked).
    pub async fn all_peer_telemetry(&self) -> BTreeMap<PeerId, PeerTransportTelemetry> {
        let mut peers = self.shared.active_conns.live_peers();
        if let Ok(guard) = self.shared.peer_addrs.read() {
            peers.extend(guard.keys().cloned());
        }
        if let Ok(guard) = self.shared.peer_meta.read() {
            peers.extend(guard.keys().cloned());
        }
        let mut out = BTreeMap::new();
        for peer in peers {
            let telem = self.peer_telemetry(&peer).await;
            out.insert(peer, telem);
        }
        out
    }

    /// Wait up to `timeout` for the `iroh` endpoint to complete home relay & address discovery
    /// (`Endpoint::online()`).
    ///
    /// Returns `true` immediately with zero network I/O when `RelayConfig::DisabledLocalOnly`
    /// is active (`[D8]`), or `true` if `online()` completes within `timeout` (`false` on timeout).
    pub async fn wait_online(&self, timeout: Duration) -> bool {
        if self.shared.relay_disabled_local_only {
            return true;
        }
        let Some(endpoint) = self.live_endpoint() else {
            return false;
        };
        tokio::time::timeout(timeout, endpoint.online())
            .await
            .is_ok()
    }

    /// Register or update a peer's [`EndpointAddr`] for direct/relay dialing.
    pub fn register_peer_addr(&self, addr: EndpointAddr) -> BusResult<PeerId> {
        let peer_id = PeerId::parse(addr.id.to_string()).map_err(BusError::InvalidEntry)?;
        let mut guard = self
            .shared
            .peer_addrs
            .write()
            .map_err(|_| BusError::InvalidState("peer_addrs lock poisoned".to_owned()))?;
        guard.insert(peer_id.clone(), addr);
        drop(guard);
        self.shared.evict_closed_outbound_conns_for_peer(&peer_id);
        Ok(peer_id)
    }

    /// Build and register a peer's [`EndpointAddr`] from string socket addresses and an optional
    /// HTTP(S) relay URL, failing closed on any invalid peer ID, socket address, or relay URL.
    pub fn register_peer_endpoints(
        &self,
        peer_id: &PeerId,
        direct_addrs: &[String],
        relay_url: Option<&str>,
    ) -> BusResult<()> {
        PeerId::parse(peer_id.as_str()).map_err(BusError::InvalidEntry)?;
        let endpoint_id = EndpointId::from_str(peer_id.as_str()).map_err(|err| {
            BusError::InvalidEntry(format!("invalid iroh EndpointId peer '{peer_id}': {err}"))
        })?;
        let mut addr = EndpointAddr::new(endpoint_id);
        for raw_sock in direct_addrs {
            let sock: SocketAddr = raw_sock.parse().map_err(|err| {
                BusError::InvalidEntry(format!("invalid direct_addr '{raw_sock}': {err}"))
            })?;
            addr = addr.with_ip_addr(sock);
        }
        if let Some(raw_relay) = relay_url {
            validate_http_relay_url(raw_relay)?;
            let parsed = Url::parse(raw_relay).map_err(|err| {
                BusError::InvalidEntry(format!("invalid relay_url '{raw_relay}': {err}"))
            })?;
            addr = addr.with_relay_url(RelayUrl::from(parsed));
        }
        self.register_peer_addr(addr)?;
        Ok(())
    }

    /// Remove a previously registered peer address and close any active or cached outbound connections.
    pub fn remove_peer_addr(&self, peer: &PeerId) {
        if let Ok(mut guard) = self.shared.peer_addrs.write() {
            guard.remove(peer);
        }
        if let Ok(mut guard) = self.shared.peer_addr_epochs.write() {
            guard.remove(peer);
        }
        self.shared.close_matching_conns(
            |entry| &entry.peer_id == peer && entry.direction == ConnDirection::Outbound,
            ERR_SHUTDOWN,
            b"peer removed",
        );
        self.evict_outbound_conn(peer, ActiveAlpnKind::Bus, ERR_SHUTDOWN, b"peer removed");
        self.evict_outbound_conn(peer, ActiveAlpnKind::Rpc, ERR_SHUTDOWN, b"peer removed");
        if let Ok(mut locks) = self.dial_locks.lock() {
            for kind in [ActiveAlpnKind::Bus, ActiveAlpnKind::Rpc] {
                let key = (peer.clone(), kind);
                if locks.get(&key).is_some_and(|l| Arc::strong_count(l) == 1) {
                    locks.remove(&key);
                }
            }
        }
    }

    /// Open a mutually authenticated full-duplex RPC QUIC stream to `peer`.
    ///
    /// Uses per-peer dial singleflight, pooled connection reuse with fast zombie eviction +
    /// 1 transparent fresh redial (with Layer B relay-discovery fallback), mutual `SignedNodeCert`
    /// verification, protocol/capability negotiation, and post-auth Layer A address refresh.
    pub async fn open_rpc_stream(
        &self,
        peer: &PeerId,
    ) -> BusResult<AuthenticatedRpcStream<A::CertScope>> {
        if self.is_shutdown.load(Ordering::SeqCst) {
            return Err(BusError::InvalidState(
                "iroh bus transport is shut down".to_owned(),
            ));
        }
        PeerId::parse(peer.as_str()).map_err(BusError::InvalidEntry)?;
        let expected_id = EndpointId::from_str(peer.as_str()).map_err(|err| {
            BusError::InvalidEntry(format!("invalid iroh EndpointId peer '{peer}': {err}"))
        })?;

        let local_node_cert = self
            .shared
            .authorizer
            .local_rpc_node_cert()?
            .ok_or_else(|| {
                BusError::InvalidState(
                    "local node certificate is required to open RPC stream".to_owned(),
                )
            })?;

        if let Some(cached) = self.cached_outbound_conn(peer, ActiveAlpnKind::Rpc) {
            let liveness = self.handshake_timeout.min(self.pooled_liveness_timeout);
            match self
                .open_and_handshake_rpc_stream(peer, &cached, &local_node_cert, liveness)
                .await
            {
                Ok(stream) => return Ok(stream),
                Err(RpcHandshakeError::AuthOrProtocol(err)) => {
                    self.evict_outbound_conn_if_same(
                        peer,
                        ActiveAlpnKind::Rpc,
                        &cached,
                        ERR_UNAUTHORIZED,
                        b"rpc handshake rejected",
                    );
                    return Err(err);
                }
                Err(RpcHandshakeError::Retryable(err)) => {
                    let peer_revoked_us = is_closed_unauthorized(&cached);
                    if cached.close_reason().is_some() {
                        self.evict_outbound_conn_if_same(
                            peer,
                            ActiveAlpnKind::Rpc,
                            &cached,
                            ERR_SHUTDOWN,
                            b"stale rpc connection evicted",
                        );
                    } else {
                        self.detach_outbound_conn_if_same(peer, ActiveAlpnKind::Rpc, &cached);
                    }
                    drop(cached);
                    if peer_revoked_us {
                        return Err(err);
                    }
                    tracing::debug!(
                        peer = %peer,
                        reason = %err,
                        "reused pooled /epsilon/rpc/1 connection failed liveness; redialing fresh connection"
                    );
                }
            }
        }

        let conn = self
            .dial_peer_for_alpn(peer, expected_id, ActiveAlpnKind::Rpc)
            .await?;
        match self
            .open_and_handshake_rpc_stream(peer, &conn, &local_node_cert, self.handshake_timeout)
            .await
        {
            Ok(stream) => Ok(stream),
            Err(RpcHandshakeError::AuthOrProtocol(err)) => {
                self.evict_outbound_conn_if_same(
                    peer,
                    ActiveAlpnKind::Rpc,
                    &conn,
                    ERR_UNAUTHORIZED,
                    b"rpc handshake rejected",
                );
                Err(err)
            }
            Err(RpcHandshakeError::Retryable(err)) => {
                if conn.close_reason().is_some() {
                    self.evict_outbound_conn_if_same(
                        peer,
                        ActiveAlpnKind::Rpc,
                        &conn,
                        ERR_PROTOCOL,
                        b"rpc handshake failed",
                    );
                } else {
                    self.detach_outbound_conn_if_same(peer, ActiveAlpnKind::Rpc, &conn);
                }
                Err(err)
            }
        }
    }

    async fn open_and_handshake_rpc_stream(
        &self,
        peer: &PeerId,
        conn: &Connection,
        local_node_cert: &SignedNodeCert<A::CertScope>,
        timeout: Duration,
    ) -> Result<AuthenticatedRpcStream<A::CertScope>, RpcHandshakeError> {
        let (send, recv) = tokio::time::timeout(timeout, conn.open_bi())
            .await
            .map_err(|_| {
                RpcHandshakeError::Retryable(BusError::Io(format!(
                    "timed out opening /epsilon/rpc/1 stream to '{peer}'"
                )))
            })?
            .map_err(|err| {
                RpcHandshakeError::Retryable(BusError::Io(format!(
                    "failed to open /epsilon/rpc/1 stream to '{peer}': {err}"
                )))
            })?;

        let mut stream = StreamCancelGuard::new(send, recv);
        let (local_addrs, local_relay, epoch_ms) = self.shared.local_advertised_endpoint();
        let hello = RpcStreamHello {
            wire_version: WIRE_VERSION,
            protocol_min: RPC_PROTOCOL_VERSION_MIN,
            protocol_max: RPC_PROTOCOL_VERSION_CURRENT,
            daemon_version: self.shared.daemon_version.clone(),
            capabilities: self.shared.capabilities.clone(),
            node_cert: local_node_cert.clone(),
            advertised_addrs: local_addrs,
            advertised_relay_url: local_relay,
            endpoint_epoch_ms: Some(epoch_ms),
        };

        match tokio::time::timeout(timeout, write_handshake_msg(stream.send_mut(), &hello)).await {
            Ok(Ok(())) => {}
            Err(_) => {
                stream.reset_and_disarm(ERR_STREAM_TIMEOUT);
                return Err(RpcHandshakeError::Retryable(BusError::Io(format!(
                    "RPC handshake write timed out to '{peer}'"
                ))));
            }
            Ok(Err(WireWriteError::Local(err))) => {
                stream.reset_and_disarm(ERR_STREAM_TIMEOUT);
                return Err(RpcHandshakeError::AuthOrProtocol(err));
            }
            Ok(Err(err)) => {
                stream.disarm();
                return Err(RpcHandshakeError::Retryable(err.into_bus_error()));
            }
        }

        let welcome: RpcStreamWelcome<A::CertScope> =
            match tokio::time::timeout(timeout, read_handshake_msg(stream.recv_mut())).await {
                Ok(Ok(w)) => w,
                Ok(Err(WireReadError::Protocol(err))) => {
                    stream.disarm();
                    return Err(RpcHandshakeError::AuthOrProtocol(err));
                }
                Ok(Err(err)) => {
                    stream.disarm();
                    return Err(RpcHandshakeError::Retryable(BusError::InvalidState(
                        format!(
                            "peer '{peer}' closed or failed /epsilon/rpc/1 handshake: {}",
                            err.into_bus_error()
                        ),
                    )));
                }
                Err(_) => {
                    stream.reset_and_disarm(ERR_STREAM_TIMEOUT);
                    return Err(RpcHandshakeError::Retryable(BusError::Io(format!(
                        "RPC handshake welcome timed out from '{peer}'"
                    ))));
                }
            };

        let RpcStreamWelcome::Accepted {
            wire_version,
            protocol_min,
            protocol_max,
            negotiated_protocol,
            daemon_version,
            capabilities,
            node_cert,
            advertised_addrs,
            advertised_relay_url,
            endpoint_epoch_ms,
        } = welcome
        else {
            let RpcStreamWelcome::Rejected { code, reason } = welcome else {
                unreachable!()
            };
            stream.disarm();
            let err = if matches!(code.as_deref(), Some("revoked" | "unauthorized")) {
                BusError::Unauthorized(format!(
                    "peer '{peer}' rejected /epsilon/rpc/1 stream ({}): {reason}",
                    code.as_deref().unwrap_or("unauthorized")
                ))
            } else {
                BusError::InvalidState(format!(
                    "peer '{peer}' rejected /epsilon/rpc/1 stream: {reason}"
                ))
            };
            return Err(RpcHandshakeError::AuthOrProtocol(err));
        };

        if wire_version != WIRE_VERSION {
            stream.disarm();
            return Err(RpcHandshakeError::AuthOrProtocol(BusError::InvalidState(
                format!("peer '{peer}' returned unsupported RPC wire version {wire_version}"),
            )));
        }
        if let Err(err) = validate_handshake_metadata(daemon_version.as_deref(), &capabilities) {
            stream.disarm();
            return Err(RpcHandshakeError::AuthOrProtocol(err));
        }
        let expected_negotiated = match negotiate_protocol_version(
            RPC_PROTOCOL_VERSION_MIN,
            RPC_PROTOCOL_VERSION_CURRENT,
            protocol_min,
            protocol_max,
        ) {
            Ok(proto) => proto,
            Err(err) => {
                stream.disarm();
                return Err(RpcHandshakeError::AuthOrProtocol(err));
            }
        };
        if negotiated_protocol != expected_negotiated {
            stream.disarm();
            return Err(RpcHandshakeError::AuthOrProtocol(BusError::InvalidState(
                format!(
                    "peer '{peer}' negotiated protocol {negotiated_protocol} disagrees with expected {expected_negotiated}"
                ),
            )));
        }

        let now_ms = current_time_ms(self.shared.clock.as_deref());
        let server_auth_node = match self
            .shared
            .authorizer
            .authorize_rpc_peer(&node_cert, peer, now_ms)
        {
            Ok(node) => node,
            Err((code, reason)) => {
                stream.disarm();
                let err = if code == "revoked" || code == "unauthorized" {
                    BusError::Unauthorized(reason)
                } else {
                    BusError::InvalidState(reason)
                };
                return Err(RpcHandshakeError::AuthOrProtocol(err));
            }
        };

        let conn_auth = ConnAuthMeta::from_authorized_node(&server_auth_node);
        self.shared
            .active_conns
            .update_auth_by_stable_id(conn.stable_id(), &conn_auth);
        if !self.shared.is_conn_auth_still_valid(peer, &conn_auth) {
            stream.disarm();
            return Err(RpcHandshakeError::AuthOrProtocol(BusError::Unauthorized(
                format!("peer '{peer}' was revoked during RPC stream handshake"),
            )));
        }

        self.shared.record_peer_meta(
            peer,
            negotiated_protocol,
            daemon_version.clone(),
            capabilities.clone(),
        );
        let _ = self.shared.apply_peer_endpoint_update(
            peer,
            &advertised_addrs,
            advertised_relay_url.as_deref(),
            endpoint_epoch_ms,
            false,
        );

        let telemetry = self.shared.extract_conn_telemetry(peer, conn);
        let (send, recv) = stream.into_parts();
        Ok(AuthenticatedRpcStream {
            peer_id: peer.clone(),
            auth_node: server_auth_node,
            negotiated_protocol,
            remote_daemon_version: daemon_version,
            remote_capabilities: capabilities,
            telemetry,
            recv,
            send,
        })
    }

    /// Send a bounded application frame authenticated under an explicit stream scope.
    pub async fn send_scoped_frame(
        &self,
        peer: &PeerId,
        alpn: &str,
        scope: A::Scope,
        payload: &[u8],
    ) -> BusResult<()> {
        self.shared.authorizer.validate_scope_alpn(&scope, alpn)?;
        self.send_frame_inner(peer, alpn, Some(scope), payload)
            .await
    }

    /// Gracefully shut down the `iroh` router, close all active inbound & outbound connections,
    /// and signal EOF to any pending receivers. Idempotent.
    pub async fn shutdown(&self) -> BusResult<()> {
        self.is_shutdown.store(true, Ordering::SeqCst);
        let _ = self.shared.shutdown_tx.send(true);
        let _shutdown_guard = self.shutdown_lock.lock().await;
        if let Ok(mut guard) = self.inbox_tx.lock() {
            guard.take();
        }
        if let Ok(mut guard) = self.rpc_stream_tx.lock() {
            guard.take();
        }
        if let Ok(mut guard) = self.pair_stream_tx.lock() {
            guard.take();
        }
        if let Ok(mut guard) = self.shared.endpoint_obs_tx.lock() {
            guard.take();
        }
        self.shared.close_all_conns(ERR_SHUTDOWN, b"shutdown");
        let watcher_handle = self
            .local_addr_watcher
            .lock()
            .ok()
            .and_then(|mut guard| guard.take());
        if let Some(handle) = watcher_handle {
            let _ = handle.await;
        }
        let router = self.router.lock().ok().and_then(|mut guard| guard.take());
        let shutdown_res = match router.as_ref() {
            Some(router) => router
                .shutdown()
                .await
                .map_err(|err| BusError::Io(format!("iroh router shutdown failed: {err}"))),
            None => Ok(()),
        };
        let shared_endpoint = self
            .shared
            .endpoint
            .write()
            .ok()
            .and_then(|mut guard| guard.take());
        // `iroh` closes kernel UDP sockets only when the last `Endpoint` clone drops, and
        // `netwatch::UdpSocket::drop` defers `libc::close` to an unjoined `spawn_blocking`
        // task whenever `tokio::runtime::Handle::try_current()` succeeds. Dropping the final
        // `Endpoint` clones on a plain OS thread (outside any Tokio runtime context) runs
        // `libc::close` synchronously before `shutdown()` returns, making immediate strict UDP
        // port reclaim deterministic with zero sleeps or retries.
        if router.is_some() || shared_endpoint.is_some() {
            let (done_tx, done_rx) = tokio::sync::oneshot::channel();
            if std::thread::Builder::new()
                .name("iroh-udp-close".to_owned())
                .spawn(move || {
                    drop(router);
                    drop(shared_endpoint);
                    let _ = done_tx.send(());
                })
                .is_ok()
            {
                let _ = done_rx.await;
            }
        }
        shutdown_res
    }

    async fn send_frame_inner(
        &self,
        peer: &PeerId,
        alpn: &str,
        scope: Option<A::Scope>,
        payload: &[u8],
    ) -> BusResult<()> {
        if self.is_shutdown.load(Ordering::SeqCst) {
            return Err(BusError::InvalidState(
                "iroh bus transport is shut down".to_owned(),
            ));
        }
        PeerId::parse(peer.as_str()).map_err(BusError::InvalidEntry)?;
        let expected_id = EndpointId::from_str(peer.as_str()).map_err(|err| {
            BusError::InvalidEntry(format!("invalid iroh EndpointId peer '{peer}': {err}"))
        })?;
        validate_app_alpn(alpn)?;
        if payload.len() > MAX_FRAME_BYTES {
            return Err(BusError::InvalidEntry(format!(
                "frame payload size {} exceeds MAX_FRAME_BYTES ({MAX_FRAME_BYTES})",
                payload.len()
            )));
        }

        let (conn, mut stream) = if let Some(cached) =
            self.cached_outbound_conn(peer, ActiveAlpnKind::Bus)
        {
            let liveness = self.handshake_timeout.min(self.pooled_liveness_timeout);
            match self
                .open_and_handshake_bus_stream(peer, &cached, scope.as_ref(), liveness)
                .await
            {
                Ok(stream) => (cached, stream),
                Err(BusHandshakeError::AuthOrProtocol(err)) => {
                    self.evict_outbound_conn_if_same(
                        peer,
                        ActiveAlpnKind::Bus,
                        &cached,
                        ERR_UNAUTHORIZED,
                        b"bus handshake rejected",
                    );
                    return Err(err);
                }
                Err(BusHandshakeError::Retryable(err)) => {
                    let peer_revoked_us = is_closed_unauthorized(&cached);
                    if cached.close_reason().is_some() {
                        self.evict_outbound_conn_if_same(
                            peer,
                            ActiveAlpnKind::Bus,
                            &cached,
                            ERR_SHUTDOWN,
                            b"stale bus connection evicted",
                        );
                    } else {
                        self.detach_outbound_conn_if_same(peer, ActiveAlpnKind::Bus, &cached);
                    }
                    drop(cached);
                    if peer_revoked_us {
                        return Err(err);
                    }
                    tracing::debug!(
                        peer = %peer,
                        reason = %err,
                        "reused pooled /epsilon/bus/1 connection failed liveness; redialing fresh connection"
                    );
                    let fresh = self
                        .dial_peer_for_alpn(peer, expected_id, ActiveAlpnKind::Bus)
                        .await?;
                    let stream = match self
                        .open_and_handshake_bus_stream(
                            peer,
                            &fresh,
                            scope.as_ref(),
                            self.handshake_timeout,
                        )
                        .await
                    {
                        Ok(s) => s,
                        Err(BusHandshakeError::AuthOrProtocol(e)) => {
                            self.evict_outbound_conn_if_same(
                                peer,
                                ActiveAlpnKind::Bus,
                                &fresh,
                                ERR_UNAUTHORIZED,
                                b"bus handshake rejected",
                            );
                            return Err(e);
                        }
                        Err(BusHandshakeError::Retryable(e)) => {
                            if fresh.close_reason().is_some() {
                                self.evict_outbound_conn_if_same(
                                    peer,
                                    ActiveAlpnKind::Bus,
                                    &fresh,
                                    ERR_PROTOCOL,
                                    b"bus handshake failed",
                                );
                            } else {
                                self.detach_outbound_conn_if_same(
                                    peer,
                                    ActiveAlpnKind::Bus,
                                    &fresh,
                                );
                            }
                            return Err(e);
                        }
                    };
                    (fresh, stream)
                }
            }
        } else {
            let fresh = self
                .dial_peer_for_alpn(peer, expected_id, ActiveAlpnKind::Bus)
                .await?;
            let stream = match self
                .open_and_handshake_bus_stream(peer, &fresh, scope.as_ref(), self.handshake_timeout)
                .await
            {
                Ok(s) => s,
                Err(BusHandshakeError::AuthOrProtocol(e)) => {
                    self.evict_outbound_conn_if_same(
                        peer,
                        ActiveAlpnKind::Bus,
                        &fresh,
                        ERR_UNAUTHORIZED,
                        b"bus handshake rejected",
                    );
                    return Err(e);
                }
                Err(BusHandshakeError::Retryable(e)) => {
                    if fresh.close_reason().is_some() {
                        self.evict_outbound_conn_if_same(
                            peer,
                            ActiveAlpnKind::Bus,
                            &fresh,
                            ERR_PROTOCOL,
                            b"bus handshake failed",
                        );
                    } else {
                        self.detach_outbound_conn_if_same(peer, ActiveAlpnKind::Bus, &fresh);
                    }
                    return Err(e);
                }
            };
            (fresh, stream)
        };

        // Step 3: Write bounded application frame and finish send side.
        match tokio::time::timeout(
            self.frame_timeout,
            write_application_frame(stream.send_mut(), alpn, payload),
        )
        .await
        {
            Ok(Ok(())) => {
                stream.mark_send_finished();
            }
            Err(_) => {
                stream.reset_and_disarm(ERR_STREAM_TIMEOUT);
                self.evict_outbound_conn_if_closed(peer, ActiveAlpnKind::Bus, &conn);
                return Err(BusError::Io(format!("frame write timed out to '{peer}'")));
            }
            Ok(Err(WireWriteError::Local(err))) => {
                stream.reset_and_disarm(ERR_STREAM_TIMEOUT);
                return Err(err);
            }
            Ok(Err(WireWriteError::Stopped(_))) if conn.close_reason().is_none() => {
                stream.reset_and_disarm(ERR_STREAM_TIMEOUT);
                return Err(BusError::Io(format!(
                    "frame write stream stopped by peer '{peer}'"
                )));
            }
            Ok(Err(err)) => {
                if conn.close_reason().is_some() {
                    stream.disarm();
                    self.evict_outbound_conn_if_same(
                        peer,
                        ActiveAlpnKind::Bus,
                        &conn,
                        ERR_PROTOCOL,
                        b"frame write failed",
                    );
                } else {
                    stream.reset_and_disarm(ERR_STREAM_TIMEOUT);
                    self.detach_outbound_conn_if_same(peer, ActiveAlpnKind::Bus, &conn);
                }
                return Err(err.into_bus_error());
            }
        }

        // Step 4: Wait for frame delivery ACK.
        let mut ack = [0u8; 1];
        let ack_res =
            tokio::time::timeout(self.frame_timeout, stream.recv_mut().read_exact(&mut ack)).await;
        match ack_res {
            Ok(Ok(())) if ack[0] == FRAME_ACK_OK => {
                stream.disarm();
                Ok(())
            }
            Ok(Ok(())) => {
                stream.disarm();
                self.evict_outbound_conn_if_same(
                    peer,
                    ActiveAlpnKind::Bus,
                    &conn,
                    ERR_PROTOCOL,
                    b"frame rejected",
                );
                Err(BusError::InvalidState(format!(
                    "peer '{peer}' rejected application frame"
                )))
            }
            Ok(Err(ReadExactError::ReadError(ReadError::Reset(_))))
                if conn.close_reason().is_none() =>
            {
                stream.reset_and_disarm(ERR_STREAM_TIMEOUT);
                Err(BusError::Io(format!(
                    "stream reset while waiting for frame ack from '{peer}'"
                )))
            }
            Ok(Err(err)) => {
                if conn.close_reason().is_some() {
                    stream.disarm();
                    self.evict_outbound_conn_if_same(
                        peer,
                        ActiveAlpnKind::Bus,
                        &conn,
                        ERR_PROTOCOL,
                        b"ack read failed",
                    );
                } else {
                    stream.reset_and_disarm(ERR_STREAM_TIMEOUT);
                    self.detach_outbound_conn_if_same(peer, ActiveAlpnKind::Bus, &conn);
                }
                Err(BusError::Io(format!(
                    "failed to read frame ack from '{peer}': {err}"
                )))
            }
            Err(_) => {
                stream.reset_and_disarm(ERR_STREAM_TIMEOUT);
                self.evict_outbound_conn_if_closed(peer, ActiveAlpnKind::Bus, &conn);
                Err(BusError::Io(format!(
                    "timed out waiting for frame ack from '{peer}'"
                )))
            }
        }
    }

    async fn open_and_handshake_bus_stream(
        &self,
        peer: &PeerId,
        conn: &Connection,
        scope: Option<&A::Scope>,
        timeout: Duration,
    ) -> Result<StreamCancelGuard, BusHandshakeError> {
        let (send, recv) = tokio::time::timeout(timeout, conn.open_bi())
            .await
            .map_err(|_| {
                BusHandshakeError::Retryable(BusError::Io(format!(
                    "timed out opening bidirectional stream to '{peer}'"
                )))
            })?
            .map_err(|err| {
                BusHandshakeError::Retryable(BusError::Io(format!(
                    "failed to open bidirectional stream to '{peer}': {err}"
                )))
            })?;

        let mut stream = StreamCancelGuard::new(send, recv);
        let (local_addrs, local_relay, epoch_ms) = self.shared.local_advertised_endpoint();

        let auth_fields = self
            .shared
            .authorizer
            .prepare_outbound_bus_hello(scope)
            .map_err(BusHandshakeError::AuthOrProtocol)?;
        let client_hello = ClientHello {
            auth_fields,
            protocol_min: RPC_PROTOCOL_VERSION_MIN,
            protocol_max: RPC_PROTOCOL_VERSION_CURRENT,
            daemon_version: self.shared.daemon_version.clone(),
            capabilities: self.shared.capabilities.clone(),
            advertised_addrs: local_addrs,
            advertised_relay_url: local_relay,
            endpoint_epoch_ms: Some(epoch_ms),
        };

        match tokio::time::timeout(
            timeout,
            write_handshake_msg(stream.send_mut(), &client_hello),
        )
        .await
        {
            Ok(Ok(())) => {}
            Err(_) => {
                stream.reset_and_disarm(ERR_STREAM_TIMEOUT);
                return Err(BusHandshakeError::Retryable(BusError::Io(format!(
                    "handshake write timed out to '{peer}'"
                ))));
            }
            Ok(Err(WireWriteError::Local(err))) => {
                stream.reset_and_disarm(ERR_STREAM_TIMEOUT);
                return Err(BusHandshakeError::AuthOrProtocol(err));
            }
            Ok(Err(err)) => {
                stream.disarm();
                return Err(BusHandshakeError::Retryable(err.into_bus_error()));
            }
        }

        let server_hello: ServerHello =
            match tokio::time::timeout(timeout, read_handshake_msg(stream.recv_mut())).await {
                Ok(Ok(hello)) => hello,
                Ok(Err(WireReadError::Protocol(err))) => {
                    stream.disarm();
                    return Err(BusHandshakeError::AuthOrProtocol(err));
                }
                Ok(Err(err)) => {
                    stream.disarm();
                    return Err(BusHandshakeError::Retryable(BusError::InvalidState(
                        format!(
                            "peer '{peer}' rejected or closed handshake: {}",
                            err.into_bus_error()
                        ),
                    )));
                }
                Err(_) => {
                    stream.reset_and_disarm(ERR_STREAM_TIMEOUT);
                    return Err(BusHandshakeError::Retryable(BusError::Io(format!(
                        "handshake response timed out from '{peer}'"
                    ))));
                }
            };

        match server_hello {
            ServerHello::Rejected { reason } => {
                stream.disarm();
                Err(BusHandshakeError::AuthOrProtocol(BusError::InvalidState(
                    format!("peer '{peer}' rejected certificate: {reason}"),
                )))
            }
            ServerHello::Accepted {
                auth_fields: server_auth_fields,
                protocol_min,
                protocol_max,
                daemon_version,
                capabilities,
                advertised_addrs,
                advertised_relay_url,
                endpoint_epoch_ms,
            } => {
                let negotiated_protocol = match negotiate_protocol_version(
                    RPC_PROTOCOL_VERSION_MIN,
                    RPC_PROTOCOL_VERSION_CURRENT,
                    protocol_min,
                    protocol_max,
                )
                .and_then(|proto| {
                    validate_handshake_metadata(daemon_version.as_deref(), &capabilities)?;
                    Ok(proto)
                }) {
                    Ok(proto) => proto,
                    Err(err) => {
                        stream.disarm();
                        return Err(BusHandshakeError::AuthOrProtocol(err));
                    }
                };

                let now_ms = current_time_ms(self.shared.clock.as_deref());
                let conn_auth = match self.shared.authorizer.verify_outbound_bus_server(
                    peer,
                    scope,
                    &server_auth_fields,
                    now_ms,
                ) {
                    Ok(meta) => meta,
                    Err(err) => {
                        stream.disarm();
                        return Err(BusHandshakeError::AuthOrProtocol(err));
                    }
                };
                self.shared
                    .active_conns
                    .update_auth_by_stable_id(conn.stable_id(), &conn_auth);
                if !self.shared.is_conn_auth_still_valid(peer, &conn_auth) {
                    stream.disarm();
                    return Err(BusHandshakeError::AuthOrProtocol(BusError::Unauthorized(
                        format!("peer '{peer}' was revoked during bus handshake"),
                    )));
                }

                self.shared.record_peer_meta(
                    peer,
                    negotiated_protocol,
                    daemon_version,
                    capabilities,
                );
                let _ = self.shared.apply_peer_endpoint_update(
                    peer,
                    &advertised_addrs,
                    advertised_relay_url.as_deref(),
                    endpoint_epoch_ms,
                    false,
                );

                Ok(stream)
            }
        }
    }

    fn resolve_peer_addr(&self, peer: &PeerId, expected_id: EndpointId) -> BusResult<EndpointAddr> {
        let guard = self
            .shared
            .peer_addrs
            .read()
            .map_err(|_| BusError::InvalidState("peer_addrs lock poisoned".to_owned()))?;
        if let Some(addr) = guard.get(peer) {
            if addr.id != expected_id {
                return Err(BusError::InvalidState(format!(
                    "registered EndpointAddr id '{}' does not match target peer '{peer}'",
                    addr.id
                )));
            }
            return Ok(addr.clone());
        }
        if self.shared.relay_disabled_local_only {
            return Err(BusError::NotFound(format!(
                "no registered EndpointAddr for local-only peer '{peer}'"
            )));
        }
        Ok(EndpointAddr::new(expected_id))
    }

    fn outbound_pool(&self, kind: ActiveAlpnKind) -> &Arc<StdRwLock<BTreeMap<PeerId, Connection>>> {
        match kind {
            ActiveAlpnKind::Bus => &self.shared.outbound_bus_conns,
            ActiveAlpnKind::Rpc => &self.shared.outbound_rpc_conns,
        }
    }

    fn cached_outbound_conn(&self, peer: &PeerId, kind: ActiveAlpnKind) -> Option<Connection> {
        let guard = self.outbound_pool(kind).read().ok()?;
        let conn = guard.get(peer)?;
        if conn.close_reason().is_none() {
            Some(conn.clone())
        } else {
            None
        }
    }

    fn cache_outbound_conn(&self, peer: PeerId, kind: ActiveAlpnKind, conn: Connection) {
        let displaced = self
            .outbound_pool(kind)
            .write()
            .ok()
            .and_then(|mut guard| guard.insert(peer, conn));
        // Never force-close a still-open displaced connection: dropping the pool's handle
        // lets any in-flight sibling streams drain cleanly and closes it automatically via
        // `ConnectionRef` drop once no streams remain.
        drop(displaced);
    }

    fn evict_outbound_conn(
        &self,
        peer: &PeerId,
        kind: ActiveAlpnKind,
        code: VarInt,
        reason: &[u8],
    ) {
        let removed = self
            .outbound_pool(kind)
            .write()
            .ok()
            .and_then(|mut guard| guard.remove(peer));
        if let Some(conn) = removed {
            conn.close(code, reason);
        }
    }

    fn evict_outbound_conn_if_closed(
        &self,
        peer: &PeerId,
        kind: ActiveAlpnKind,
        conn: &Connection,
    ) {
        if conn.close_reason().is_some() {
            let stable_id = conn.stable_id();
            if let Ok(mut guard) = self.outbound_pool(kind).write()
                && guard.get(peer).is_some_and(|c| c.stable_id() == stable_id)
            {
                guard.remove(peer);
            }
        }
    }

    fn detach_outbound_conn_if_same(&self, peer: &PeerId, kind: ActiveAlpnKind, conn: &Connection) {
        let stable_id = conn.stable_id();
        if let Ok(mut guard) = self.outbound_pool(kind).write()
            && guard.get(peer).is_some_and(|c| c.stable_id() == stable_id)
        {
            guard.remove(peer);
        }
    }

    fn evict_outbound_conn_if_same(
        &self,
        peer: &PeerId,
        kind: ActiveAlpnKind,
        conn: &Connection,
        code: VarInt,
        reason: &[u8],
    ) {
        let stable_id = conn.stable_id();
        let removed = self.outbound_pool(kind).write().ok().and_then(|mut guard| {
            if guard.get(peer).is_some_and(|c| c.stable_id() == stable_id) {
                guard.remove(peer)
            } else {
                None
            }
        });
        if let Some(removed_conn) = removed {
            removed_conn.close(code, reason);
        } else {
            conn.close(code, reason);
        }
    }

    fn dial_lock_for(&self, peer: &PeerId, kind: ActiveAlpnKind) -> Arc<AsyncMutex<()>> {
        let mut guard = self
            .dial_locks
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        guard
            .entry((peer.clone(), kind))
            .or_insert_with(|| Arc::new(AsyncMutex::new(())))
            .clone()
    }

    async fn connect_once(
        &self,
        peer: &PeerId,
        target_addr: EndpointAddr,
        alpn: &[u8],
    ) -> BusResult<Connection> {
        let endpoint = self
            .live_endpoint()
            .ok_or_else(|| BusError::InvalidState("iroh bus transport is shut down".to_owned()))?;
        tokio::time::timeout(self.handshake_timeout, endpoint.connect(target_addr, alpn))
            .await
            .map_err(|_| BusError::Io(format!("timed out connecting to iroh peer '{peer}'")))?
            .map_err(|err| BusError::Io(format!("failed to connect to iroh peer '{peer}': {err}")))
    }

    fn relay_fallback_addr(&self, expected_id: EndpointId) -> Option<EndpointAddr> {
        if self.shared.relay_disabled_local_only {
            return None;
        }
        if let Some(ref custom_relay) = self.shared.configured_custom_relay {
            let parsed = Url::parse(custom_relay).ok()?;
            Some(EndpointAddr::new(expected_id).with_relay_url(RelayUrl::from(parsed)))
        } else {
            Some(EndpointAddr::new(expected_id))
        }
    }

    async fn dial_peer_for_alpn(
        &self,
        peer: &PeerId,
        expected_id: EndpointId,
        alpn_kind: ActiveAlpnKind,
    ) -> BusResult<Connection> {
        let lock = self.dial_lock_for(peer, alpn_kind);
        let _dial_guard = lock.lock().await;

        if let Some(existing) = self.cached_outbound_conn(peer, alpn_kind) {
            return Ok(existing);
        }

        let primary_addr = self.resolve_peer_addr(peer, expected_id)?;
        let alpn = self.shared.alpn_config.alpn_bytes(alpn_kind);
        let conn = match self.connect_once(peer, primary_addr.clone(), alpn).await {
            Ok(c) => c,
            Err(primary_err) => {
                if let Some(fallback_addr) = self.relay_fallback_addr(expected_id)
                    && fallback_addr != primary_addr
                {
                    tracing::info!(
                        peer = %peer,
                        ?alpn_kind,
                        reason = %primary_err,
                        "cached/direct dial failed; retrying via Layer B relay-discovery fallback"
                    );
                    self.connect_once(peer, fallback_addr, alpn)
                        .await
                        .map_err(|fallback_err| {
                            BusError::Io(format!(
                                "dial failed (primary: {primary_err}; relay fallback: {fallback_err})"
                            ))
                        })?
                } else {
                    return Err(primary_err);
                }
            }
        };

        if conn.remote_id() != expected_id {
            conn.close(ERR_UNAUTHORIZED, b"peer id mismatch");
            return Err(BusError::InvalidState(format!(
                "TLS authenticated remote id '{}' does not match target peer '{peer}'",
                conn.remote_id()
            )));
        }

        let conn_id = self.shared.active_conns.register(
            &conn,
            peer.clone(),
            ConnDirection::Outbound,
            alpn_kind,
        );
        {
            let registry = Arc::clone(&self.shared.active_conns);
            let closed_fut = conn.weak_handle().closed();
            tokio::spawn(async move {
                let _ = closed_fut.await;
                registry.remove(conn_id);
            });
        }

        self.cache_outbound_conn(peer.clone(), alpn_kind, conn.clone());
        Ok(conn)
    }
}

impl<Scope> IrohBusTransport<MeshControlAuthorizer<Scope>>
where
    Scope: Clone
        + fmt::Debug
        + PartialEq
        + Eq
        + AsRef<str>
        + Serialize
        + DeserializeOwned
        + Send
        + Sync
        + 'static,
{
    /// Set or replace the live [`MeshNodeAuthorizer`] and immediately sever active mesh
    /// connections when changed (`SEC-07`).
    pub fn set_mesh_authorizer(&self, authz: Option<MeshNodeAuthorizer<Scope>>) -> BusResult<()> {
        if self.shared.authorizer.set_mesh_authorizer(authz)? {
            self.close_connections_matching(
                ActiveConnAuthSnapshot::matches_primary_scope,
                b"mesh revoked",
            );
        }
        Ok(())
    }

    /// Replace the local peer's presented [`SignedNodeCert`].
    pub fn update_local_node_cert(&self, cert: Option<SignedNodeCert<Scope>>) -> BusResult<()> {
        self.shared.authorizer.update_local_node_cert(cert)
    }

    /// Revoke a Personal Mesh certificate ID and immediately terminate all matching active
    /// inbound and outbound connections (including depth-1 delegated children, `SEC-07`).
    pub fn revoke_mesh_cert(&self, cert_id: impl Into<String>) -> BusResult<()> {
        let cert_id = cert_id.into();
        self.shared.authorizer.revoke_cert(cert_id.clone())?;
        self.close_connections_matching(
            |snapshot| snapshot.matches_primary_cert(&cert_id),
            b"mesh revoked",
        );
        Ok(())
    }

    /// Revoke a Personal Mesh peer ID, evict its peer address, and immediately terminate all
    /// matching active inbound and outbound connections (including delegated children, `SEC-07`).
    pub fn revoke_mesh_peer(&self, peer_id: PeerId) -> BusResult<()> {
        self.shared.authorizer.revoke_peer(peer_id.clone())?;
        self.close_connections_matching(
            |snapshot| snapshot.matches_primary_peer(&peer_id),
            b"mesh revoked",
        );
        self.remove_peer_addr(&peer_id);
        Ok(())
    }

    /// Sync sets of revoked certificate IDs and revoked peer IDs onto the live authorizer and
    /// immediately terminate all matching active connections (`SEC-07`).
    pub fn sync_mesh_revocations(
        &self,
        revoked_cert_ids: impl IntoIterator<Item = String>,
        revoked_peers: impl IntoIterator<Item = PeerId>,
    ) -> BusResult<()> {
        let certs_set: BTreeSet<String> = revoked_cert_ids.into_iter().collect();
        let peers_set: BTreeSet<PeerId> = revoked_peers.into_iter().collect();
        if self
            .shared
            .authorizer
            .sync_revocations(&certs_set, &peers_set)?
        {
            self.close_connections_matching(
                |snapshot| snapshot.matches_primary_revocations(&certs_set, &peers_set),
                b"mesh revoked",
            );
            for peer_id in &peers_set {
                self.remove_peer_addr(peer_id);
            }
        }
        Ok(())
    }
}

enum RpcHandshakeError {
    AuthOrProtocol(BusError),
    Retryable(BusError),
}

enum BusHandshakeError {
    AuthOrProtocol(BusError),
    Retryable(BusError),
}

impl<A: StreamAuthorizer> Drop for IrohBusTransport<A> {
    fn drop(&mut self) {
        self.is_shutdown.store(true, Ordering::SeqCst);
        let _ = self.shared.shutdown_tx.send(true);
        if let Ok(mut guard) = self.inbox_tx.lock() {
            guard.take();
        }
        if let Ok(mut guard) = self.rpc_stream_tx.lock() {
            guard.take();
        }
        if let Ok(mut guard) = self.pair_stream_tx.lock() {
            guard.take();
        }
        if let Ok(mut guard) = self.shared.endpoint_obs_tx.lock() {
            guard.take();
        }
        self.shared
            .close_all_conns(ERR_SHUTDOWN, b"transport dropped");
        if let Some(handle) = self
            .local_addr_watcher
            .lock()
            .ok()
            .and_then(|mut guard| guard.take())
        {
            handle.abort();
        }
    }
}

#[async_trait]
impl<A: StreamAuthorizer> BusTransport for IrohBusTransport<A> {
    fn layer(&self) -> TransportLayer {
        TransportLayer::IrohQuic
    }

    fn local_peer_id(&self) -> &PeerId {
        &self.shared.local_peer_id
    }

    async fn send_frame(&self, peer: &PeerId, alpn: &str, payload: Vec<u8>) -> BusResult<()> {
        let scope = self.shared.authorizer.default_scope_for_alpn(alpn)?;
        if let Some(ref s) = scope {
            self.shared.authorizer.validate_scope_alpn(s, alpn)?;
        }
        self.send_frame_inner(peer, alpn, scope, &payload).await
    }

    async fn recv_frame(&self) -> BusResult<Option<(PeerId, String, Vec<u8>)>> {
        let mut rx = self.inbox_rx.lock().await;
        Ok(rx
            .recv()
            .await
            .map(|frame| (frame.from, frame.alpn, frame.payload)))
    }
}

fn build_pair_endpoint_addr(
    target_peer_id: &PeerId,
    direct_addrs: &[SocketAddr],
    relay_url: Option<&str>,
) -> BusResult<EndpointAddr> {
    let endpoint_id = EndpointId::from_str(target_peer_id.as_str()).map_err(|err| {
        BusError::InvalidEntry(format!(
            "invalid target host_peer_id '{}': {err}",
            target_peer_id
        ))
    })?;
    let mut addr = EndpointAddr::new(endpoint_id);
    for sock in direct_addrs {
        if !sock.ip().is_unspecified() && sock.port() != 0 {
            addr = addr.with_ip_addr(*sock);
        }
    }
    if let Some(raw_relay) = relay_url {
        validate_http_relay_url(raw_relay)?;
        let parsed = Url::parse(raw_relay).map_err(|err| {
            BusError::InvalidEntry(format!("invalid relay_url '{raw_relay}': {err}"))
        })?;
        addr = addr.with_relay_url(RelayUrl::from(parsed));
    }
    Ok(addr)
}

/// Bind a short-lived client-only `iroh` endpoint under `local_keypair` and open a single
/// pairing QUIC bi-stream using the default pairing ALPN (`/epsilon/pair/1`).
pub async fn dial_pair_stream_ephemeral(
    local_keypair: &Ed25519KeyPair,
    target_peer_id: &PeerId,
    direct_addrs: &[SocketAddr],
    relay_url: Option<&str>,
    relay_config: &RelayConfig,
) -> BusResult<(Endpoint, Connection, SendStream, RecvStream)> {
    dial_pair_stream_ephemeral_with_alpn(
        local_keypair,
        target_peer_id,
        direct_addrs,
        relay_url,
        relay_config,
        EPSILON_PAIR_ALPN,
    )
    .await
}

/// Bind a short-lived client-only `iroh` endpoint under `local_keypair` and open a single
/// pairing QUIC bi-stream using an explicit `pair_alpn`.
pub async fn dial_pair_stream_ephemeral_with_alpn(
    local_keypair: &Ed25519KeyPair,
    target_peer_id: &PeerId,
    direct_addrs: &[SocketAddr],
    relay_url: Option<&str>,
    relay_config: &RelayConfig,
    pair_alpn: &[u8],
) -> BusResult<(Endpoint, Connection, SendStream, RecvStream)> {
    let addr = build_pair_endpoint_addr(target_peer_id, direct_addrs, relay_url)?;
    let iroh_secret = local_keypair.to_iroh_secret_key();
    let endpoint = bind_iroh_endpoint(relay_config, iroh_secret, Vec::new(), 0)
        .await
        .map_err(|err| {
            BusError::Io(format!(
                "failed binding ephemeral pairing client endpoint: {err}"
            ))
        })?;
    let conn = match endpoint.connect(addr, pair_alpn).await {
        Ok(c) => c,
        Err(err) => {
            endpoint.close().await;
            return Err(BusError::Transport(format!(
                "failed connecting pairing stream to '{}': {err}",
                target_peer_id
            )));
        }
    };
    let (send, recv) = match conn.open_bi().await {
        Ok(pair) => pair,
        Err(err) => {
            conn.close(ERR_PROTOCOL, b"open_bi failed");
            endpoint.close().await;
            return Err(BusError::Transport(format!(
                "failed opening pairing bi-stream: {err}"
            )));
        }
    };
    Ok((endpoint, conn, send, recv))
}

async fn bind_iroh_endpoint(
    relay: &RelayConfig,
    secret_key: SecretKey,
    alpns: Vec<Vec<u8>>,
    port: u16,
) -> Result<Endpoint, BindError> {
    match relay {
        RelayConfig::DisabledLocalOnly => {
            Endpoint::builder(presets::Minimal)
                .secret_key(secret_key)
                .alpns(alpns)
                .clear_ip_transports()
                .bind_addr((Ipv4Addr::LOCALHOST, port))
                .expect("valid loopback bind addr")
                .relay_mode(RelayMode::Disabled)
                .portmapper_config(PortmapperConfig::Disabled)
                .net_report_config(NetReportConfig::minimal())
                .bind()
                .await
        }
        RelayConfig::Custom(url) => {
            let relay_url = RelayUrl::from(url.clone());
            let mut builder = Endpoint::builder(presets::Minimal)
                .secret_key(secret_key)
                .alpns(alpns)
                .relay_mode(RelayMode::custom([relay_url]));
            if port != 0 {
                builder = builder
                    .bind_addr((Ipv4Addr::UNSPECIFIED, port))
                    .expect("valid unspecified IPv4 bind addr")
                    .bind_addr_with_opts(
                        (Ipv6Addr::UNSPECIFIED, port),
                        BindOpts::default().set_is_required(false),
                    )
                    .expect("valid unspecified IPv6 bind addr");
            }
            builder.bind().await
        }
        RelayConfig::PublicDefault => {
            let mut builder = Endpoint::builder(presets::N0)
                .secret_key(secret_key)
                .alpns(alpns)
                .relay_mode(RelayMode::Default);
            if port != 0 {
                builder = builder
                    .bind_addr((Ipv4Addr::UNSPECIFIED, port))
                    .expect("valid unspecified IPv4 bind addr")
                    .bind_addr_with_opts(
                        (Ipv6Addr::UNSPECIFIED, port),
                        BindOpts::default().set_is_required(false),
                    )
                    .expect("valid unspecified IPv6 bind addr");
            }
            builder.bind().await
        }
    }
}

fn is_closed_unauthorized(conn: &Connection) -> bool {
    matches!(
        conn.close_reason(),
        Some(ConnectionError::ApplicationClosed(ApplicationClose {
            error_code,
            ..
        })) if error_code == ERR_UNAUTHORIZED
    )
}

fn format_transport_addr(addr: &TransportAddr) -> String {
    match addr {
        TransportAddr::Ip(sock) => sock.to_string(),
        TransportAddr::Relay(url) => url.to_string(),
        other => other.to_string(),
    }
}

fn negotiate_protocol_version(
    local_min: u32,
    local_max: u32,
    remote_min: u32,
    remote_max: u32,
) -> BusResult<u32> {
    if remote_min == 0 || remote_max == 0 || remote_min > remote_max {
        return Err(BusError::InvalidEntry(format!(
            "invalid remote protocol range {remote_min}..={remote_max}"
        )));
    }
    let overlap_min = local_min.max(remote_min);
    let overlap_max = local_max.min(remote_max);
    if overlap_min > overlap_max {
        return Err(BusError::InvalidState(format!(
            "incompatible protocol versions: local {local_min}..={local_max}, remote {remote_min}..={remote_max}"
        )));
    }
    Ok(overlap_max)
}

fn validate_handshake_metadata(
    daemon_version: Option<&str>,
    capabilities: &[String],
) -> BusResult<()> {
    if let Some(ver) = daemon_version {
        if ver.len() > MAX_DAEMON_VERSION_LEN {
            return Err(BusError::InvalidEntry(format!(
                "daemon_version length {} exceeds limit {MAX_DAEMON_VERSION_LEN}",
                ver.len()
            )));
        }
        if ver.chars().any(|c| c == '\0' || c.is_control()) {
            return Err(BusError::InvalidEntry(
                "daemon_version must not contain control characters".to_owned(),
            ));
        }
    }
    if capabilities.len() > MAX_CAPABILITIES {
        return Err(BusError::InvalidEntry(format!(
            "capabilities count {} exceeds limit {MAX_CAPABILITIES}",
            capabilities.len()
        )));
    }
    for cap in capabilities {
        if cap.is_empty() || cap.len() > MAX_CAPABILITY_LEN {
            return Err(BusError::InvalidEntry(format!(
                "capability '{cap}' length must be 1..={MAX_CAPABILITY_LEN}"
            )));
        }
        if !cap.bytes().all(|b| b.is_ascii_graphic()) {
            return Err(BusError::InvalidEntry(format!(
                "capability '{cap}' contains invalid characters"
            )));
        }
    }
    Ok(())
}

fn validate_direct_addrs(addrs: &[String]) -> BusResult<Vec<SocketAddr>> {
    if addrs.len() > MAX_DIRECT_ADDRS {
        return Err(BusError::InvalidEntry(format!(
            "direct_addrs count {} exceeds limit {MAX_DIRECT_ADDRS}",
            addrs.len()
        )));
    }
    let mut parsed = Vec::with_capacity(addrs.len());
    for raw in addrs {
        let sock: SocketAddr = raw
            .parse()
            .map_err(|err| BusError::InvalidEntry(format!("invalid direct_addr '{raw}': {err}")))?;
        if sock.ip().is_unspecified() || sock.port() == 0 {
            return Err(BusError::InvalidEntry(format!(
                "invalid direct_addr '{raw}': must have non-unspecified IP and non-zero port"
            )));
        }
        parsed.push(sock);
    }
    Ok(parsed)
}

fn current_time_ms(clock: Option<&dyn Clock>) -> u64 {
    if let Some(clock) = clock {
        return clock.now_ms();
    }
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis().min(u128::from(u64::MAX)) as u64)
        .unwrap_or(0)
}

fn validate_app_alpn(alpn: &str) -> BusResult<()> {
    if alpn.is_empty() || alpn.len() > MAX_ALPN_LEN {
        return Err(BusError::InvalidEntry(format!(
            "invalid bus frame ALPN length {}: must be 1..={MAX_ALPN_LEN} bytes",
            alpn.len()
        )));
    }
    if alpn.chars().any(|c| c == '\0' || c.is_control()) {
        return Err(BusError::InvalidEntry(
            "invalid bus frame ALPN: contains NUL or control characters".to_owned(),
        ));
    }
    Ok(())
}

fn map_write_err(ctx: &str, err: WriteError) -> WireWriteError {
    match err {
        WriteError::Stopped(code) => WireWriteError::Stopped(code),
        other => WireWriteError::Io(BusError::Io(format!("{ctx}: {other}"))),
    }
}

fn map_read_exact_err(ctx: &str, err: ReadExactError) -> WireReadError {
    match err {
        ReadExactError::ReadError(ReadError::Reset(code)) => WireReadError::Reset(code),
        other => WireReadError::Io(BusError::Io(format!("{ctx}: {other}"))),
    }
}

async fn write_handshake_msg<T: Serialize>(
    send: &mut SendStream,
    msg: &T,
) -> Result<(), WireWriteError> {
    let body = serde_json::to_vec(msg).map_err(|err| {
        WireWriteError::Local(BusError::InvalidEntry(format!(
            "serialize handshake failed: {err}"
        )))
    })?;
    if body.is_empty() || body.len() > MAX_HANDSHAKE_BYTES {
        return Err(WireWriteError::Local(BusError::InvalidEntry(format!(
            "handshake size {} out of bounds (1..={MAX_HANDSHAKE_BYTES})",
            body.len()
        ))));
    }
    let mut header = [0u8; 5];
    header[0] = WIRE_VERSION;
    header[1..5].copy_from_slice(&(body.len() as u32).to_be_bytes());
    send.write_all(&header)
        .await
        .map_err(|err| map_write_err("write handshake header failed", err))?;
    send.write_all(&body)
        .await
        .map_err(|err| map_write_err("write handshake body failed", err))?;
    Ok(())
}

async fn read_handshake_msg<T: DeserializeOwned>(
    recv: &mut RecvStream,
) -> Result<T, WireReadError> {
    let mut header = [0u8; 5];
    recv.read_exact(&mut header)
        .await
        .map_err(|err| map_read_exact_err("read handshake header failed", err))?;
    if header[0] != WIRE_VERSION {
        return Err(WireReadError::Protocol(BusError::InvalidEntry(format!(
            "unsupported handshake wire version {}",
            header[0]
        ))));
    }
    let len = u32::from_be_bytes([header[1], header[2], header[3], header[4]]) as usize;
    if len == 0 || len > MAX_HANDSHAKE_BYTES {
        return Err(WireReadError::Protocol(BusError::InvalidEntry(format!(
            "handshake length {len} exceeds allowed bounds (1..={MAX_HANDSHAKE_BYTES})"
        ))));
    }
    let body = read_bounded_exact(recv, len).await?;
    serde_json::from_slice(&body).map_err(|err| {
        WireReadError::Protocol(BusError::InvalidEntry(format!(
            "invalid handshake JSON: {err}"
        )))
    })
}

async fn write_application_frame(
    send: &mut SendStream,
    alpn: &str,
    payload: &[u8],
) -> Result<(), WireWriteError> {
    validate_app_alpn(alpn).map_err(WireWriteError::Local)?;
    if payload.len() > MAX_FRAME_BYTES {
        return Err(WireWriteError::Local(BusError::InvalidEntry(format!(
            "frame payload size {} exceeds MAX_FRAME_BYTES ({MAX_FRAME_BYTES})",
            payload.len()
        ))));
    }
    let alpn_len = u16::try_from(alpn.len()).map_err(|_| {
        WireWriteError::Local(BusError::InvalidEntry("ALPN length overflow".to_owned()))
    })?;
    let payload_len = u32::try_from(payload.len()).map_err(|_| {
        WireWriteError::Local(BusError::InvalidEntry("payload length overflow".to_owned()))
    })?;

    send.write_all(&alpn_len.to_be_bytes())
        .await
        .map_err(|err| map_write_err("write frame alpn_len failed", err))?;
    send.write_all(alpn.as_bytes())
        .await
        .map_err(|err| map_write_err("write frame alpn failed", err))?;
    send.write_all(&payload_len.to_be_bytes())
        .await
        .map_err(|err| map_write_err("write frame payload_len failed", err))?;
    send.write_all(payload)
        .await
        .map_err(|err| map_write_err("write frame payload failed", err))?;
    send.finish().map_err(|err| {
        WireWriteError::Io(BusError::Io(format!(
            "finish frame send stream failed: {err}"
        )))
    })?;
    Ok(())
}

async fn read_application_frame(recv: &mut RecvStream) -> Result<(String, Vec<u8>), WireReadError> {
    let mut alpn_len_buf = [0u8; 2];
    recv.read_exact(&mut alpn_len_buf)
        .await
        .map_err(|err| map_read_exact_err("read frame alpn_len failed", err))?;
    let alpn_len = u16::from_be_bytes(alpn_len_buf) as usize;
    if alpn_len == 0 || alpn_len > MAX_ALPN_LEN {
        return Err(WireReadError::Protocol(BusError::InvalidEntry(format!(
            "frame ALPN length {alpn_len} out of bounds (1..={MAX_ALPN_LEN})"
        ))));
    }
    let alpn_bytes = read_bounded_exact(recv, alpn_len).await?;
    let alpn = String::from_utf8(alpn_bytes).map_err(|_| {
        WireReadError::Protocol(BusError::InvalidEntry(
            "frame ALPN is not valid UTF-8".to_owned(),
        ))
    })?;
    validate_app_alpn(&alpn).map_err(WireReadError::Protocol)?;

    let mut payload_len_buf = [0u8; 4];
    recv.read_exact(&mut payload_len_buf)
        .await
        .map_err(|err| map_read_exact_err("read frame payload_len failed", err))?;
    let payload_len = u32::from_be_bytes(payload_len_buf) as usize;
    if payload_len > MAX_FRAME_BYTES {
        return Err(WireReadError::Protocol(BusError::InvalidEntry(format!(
            "frame payload length {payload_len} exceeds MAX_FRAME_BYTES ({MAX_FRAME_BYTES})"
        ))));
    }
    let payload = read_bounded_exact(recv, payload_len).await?;

    let mut extra = [0u8; 1];
    match recv.read(&mut extra).await {
        Ok(None) | Ok(Some(0)) => Ok((alpn, payload)),
        Ok(Some(_)) => Err(WireReadError::Protocol(BusError::InvalidEntry(
            "unexpected trailing bytes after framed payload".to_owned(),
        ))),
        Err(ReadError::Reset(code)) => Err(WireReadError::Reset(code)),
        Err(err) => Err(WireReadError::Io(BusError::Io(format!(
            "error verifying stream EOF after frame: {err}"
        )))),
    }
}

/// Read exactly `len` bytes incrementally without allocating `len` bytes upfront (`PR-08` OOM defense).
async fn read_bounded_exact(recv: &mut RecvStream, len: usize) -> Result<Vec<u8>, WireReadError> {
    if len == 0 {
        return Ok(Vec::new());
    }
    let mut out = Vec::with_capacity(len.min(READ_CHUNK_CAP));
    let mut chunk = [0u8; 8192];
    while out.len() < len {
        let want = (len - out.len()).min(chunk.len());
        match recv.read(&mut chunk[..want]).await {
            Ok(Some(0)) | Ok(None) => {
                return Err(WireReadError::Io(BusError::Io(format!(
                    "unexpected EOF after {}/{len} bytes",
                    out.len()
                ))));
            }
            Ok(Some(n)) => out.extend_from_slice(&chunk[..n]),
            Err(ReadError::Reset(code)) => return Err(WireReadError::Reset(code)),
            Err(err) => {
                return Err(WireReadError::Io(BusError::Io(format!(
                    "stream read error after {}/{len} bytes: {err}",
                    out.len()
                ))));
            }
        }
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn relay_config_from_cli_str_parses_public_local_custom_and_rejects_invalid() {
        assert_eq!(
            RelayConfig::from_cli_str("public").unwrap(),
            RelayConfig::PublicDefault
        );
        assert_eq!(RelayConfig::PublicDefault.mode_str(), "public");

        assert_eq!(
            RelayConfig::from_cli_str("local").unwrap(),
            RelayConfig::DisabledLocalOnly
        );
        assert_eq!(RelayConfig::DisabledLocalOnly.mode_str(), "local");

        let custom = RelayConfig::from_cli_str("https://relay.example.com:8443/").unwrap();
        assert_eq!(
            custom,
            RelayConfig::Custom(Url::parse("https://relay.example.com:8443/").unwrap())
        );
        assert_eq!(custom.mode_str(), "https://relay.example.com:8443/");

        let custom_http = RelayConfig::from_cli_str("http://127.0.0.1:3340").unwrap();
        assert_eq!(custom_http.mode_str(), "http://127.0.0.1:3340/");

        for bad in [
            "",
            "   ",
            "PUBLIC",
            "LOCAL",
            "disabled",
            "ftp://relay.example.com",
            "ws://relay.example.com",
            "https://",
            "https://relay.example.com/with space",
            "https://relay.example.com/\nnewline",
            "garbage",
        ] {
            assert!(
                RelayConfig::from_cli_str(bad).is_err(),
                "expected '{bad}' to be rejected fail-closed"
            );
        }
    }

    #[test]
    fn protocol_version_negotiation_picks_highest_overlap_and_rejects_disjoint() {
        assert_eq!(negotiate_protocol_version(1, 2, 1, 2).unwrap(), 2);
        assert_eq!(negotiate_protocol_version(1, 2, 1, 1).unwrap(), 1);
        assert_eq!(negotiate_protocol_version(1, 2, 2, 5).unwrap(), 2);
        assert!(negotiate_protocol_version(1, 2, 3, 4).is_err());
        assert!(negotiate_protocol_version(1, 2, 0, 2).is_err());
        assert!(negotiate_protocol_version(1, 2, 3, 2).is_err());
    }

    #[test]
    fn handshake_metadata_and_direct_addr_validation_are_strict() {
        assert!(validate_handshake_metadata(Some("0.1.0"), &["rpc_stream_v1".to_owned()]).is_ok());
        assert!(validate_handshake_metadata(Some("bad\nver"), &[]).is_err());
        assert!(
            validate_handshake_metadata(Some(&"a".repeat(MAX_DAEMON_VERSION_LEN + 1)), &[])
                .is_err()
        );
        assert!(validate_handshake_metadata(None, &["".to_owned()]).is_err());
        assert!(validate_handshake_metadata(None, &["cap with space".to_owned()]).is_err());
        assert!(
            validate_handshake_metadata(None, &vec!["ok".to_owned(); MAX_CAPABILITIES + 1])
                .is_err()
        );

        assert_eq!(
            validate_direct_addrs(&["127.0.0.1:4242".to_owned()]).unwrap(),
            vec!["127.0.0.1:4242".parse::<SocketAddr>().unwrap()]
        );
        assert!(validate_direct_addrs(&["0.0.0.0:4242".to_owned()]).is_err());
        assert!(validate_direct_addrs(&["127.0.0.1:0".to_owned()]).is_err());
        assert!(validate_direct_addrs(&["not-a-sock".to_owned()]).is_err());
        assert!(
            validate_direct_addrs(&vec!["127.0.0.1:4242".to_owned(); MAX_DIRECT_ADDRS + 1])
                .is_err()
        );
    }

    #[test]
    fn legacy_v1_server_hello_without_new_fields_deserializes_cleanly() {
        let raw = r#"{"Accepted":{"join_cert":null,"node_cert":null}}"#;
        let parsed: ServerHello = serde_json::from_str(raw).expect("deserialize legacy v1");
        match parsed {
            ServerHello::Accepted {
                protocol_min,
                protocol_max,
                daemon_version,
                capabilities,
                advertised_addrs,
                advertised_relay_url,
                endpoint_epoch_ms,
                ..
            } => {
                assert_eq!(protocol_min, 1);
                assert_eq!(protocol_max, 1);
                assert!(daemon_version.is_none());
                assert!(capabilities.is_empty());
                assert!(advertised_addrs.is_empty());
                assert!(advertised_relay_url.is_none());
                assert!(endpoint_epoch_ms.is_none());
            }
            ServerHello::Rejected { .. } => panic!("expected Accepted"),
        }
    }

    #[tokio::test]
    async fn standalone_client_and_server_rpc_handshake_helpers_interoperate_with_iroh_bus_transport()
     {
        use iroh::endpoint::presets;
        use mesh_crypto::{MeshNodeAuthorizer, issue_root_node_cert};
        use mesh_wire::{NodeCertClaims, NodeTrustTier};
        use std::net::{Ipv4Addr, SocketAddrV4};

        let ca_key = Ed25519KeyPair::generate();
        let server_key = Ed25519KeyPair::generate();
        let client_key = Ed25519KeyPair::generate();
        let now_ms = current_time_ms(None);

        let make_cert = |id: &str, key: &Ed25519KeyPair, label: &str| {
            issue_root_node_cert(
                NodeCertClaims {
                    cert_id: id.to_owned(),
                    peer_id: key.peer_id(),
                    label: label.to_owned(),
                    trust_tier: NodeTrustTier::OwnerDevice,
                    can_enroll_ephemeral: false,
                    allowed_projects: vec![],
                    delegation_depth: 0,
                    issuer_cert_id: None,
                    issued_at_ms: now_ms.saturating_sub(1_000),
                    expires_at_ms: now_ms + 300_000,
                },
                &ca_key,
            )
            .expect("issue cert")
        };

        let server_cert = make_cert("nc-srv", &server_key, "orcrist");
        let client_cert = make_cert("nc-cli", &client_key, "iphone");
        let mesh_authz = MeshNodeAuthorizer::new(ca_key.public_key_hex());

        let server = IrohBusTransport::bind(
            IrohBusConfig::local_only(KeySource::InMemory(server_key.clone()))
                .with_mesh_authorizer(mesh_authz.clone())
                .with_node_cert(server_cert.clone()),
        )
        .await
        .expect("bind server");

        let raw_client = Endpoint::builder(presets::Minimal)
            .secret_key(client_key.to_iroh_secret_key())
            .clear_ip_transports()
            .bind_addr(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0))
            .expect("bind addr")
            .relay_mode(RelayMode::Disabled)
            .portmapper_config(PortmapperConfig::Disabled)
            .net_report_config(NetReportConfig::minimal())
            .bind()
            .await
            .expect("bind raw client");

        let conn = raw_client
            .connect(server.local_endpoint_addr(), EPSILON_RPC_ALPN)
            .await
            .expect("connect");
        let (mut c_send, mut c_recv) = conn.open_bi().await.expect("open_bi");

        let (c_meta_res, s_stream_opt) = tokio::join!(
            perform_rpc_stream_client_handshake(
                &conn,
                &mut c_send,
                &mut c_recv,
                &client_cert,
                &mesh_authz,
                vec![],
                None,
                now_ms,
                Duration::from_secs(5),
            ),
            tokio::time::timeout(Duration::from_secs(5), server.accept_rpc_stream()),
        );
        let c_meta = c_meta_res.expect("client handshake against IrohBusTransport");
        let mut s_stream = s_stream_opt
            .expect("accept timeout")
            .expect("accepted stream");
        assert_eq!(c_meta.remote_peer_id, *server.local_peer_id());
        assert_eq!(c_meta.protocol_version, RPC_PROTOCOL_VERSION_CURRENT);
        assert_eq!(c_meta.telemetry.transport_path, TransportPath::DirectQuic);
        assert_eq!(s_stream.peer_id, client_key.peer_id());

        // Full-duplex payload round-trip after unified handshake.
        c_send.write_all(b"ping\n").await.expect("write ping");
        let mut buf = [0u8; 5];
        s_stream.recv.read_exact(&mut buf).await.expect("read ping");
        assert_eq!(&buf, b"ping\n");
        s_stream
            .send
            .write_all(b"pong\n")
            .await
            .expect("write pong");
        c_recv.read_exact(&mut buf).await.expect("read pong");
        assert_eq!(&buf, b"pong\n");

        // Standalone server helper <-> standalone client helper.
        let raw_srv_key = Ed25519KeyPair::generate();
        let raw_srv_cert = make_cert("nc-raw-srv", &raw_srv_key, "raw-orcrist");
        let raw_srv = Endpoint::builder(presets::Minimal)
            .secret_key(raw_srv_key.to_iroh_secret_key())
            .alpns(vec![EPSILON_RPC_ALPN.to_vec()])
            .clear_ip_transports()
            .bind_addr(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0))
            .expect("bind addr")
            .relay_mode(RelayMode::Disabled)
            .portmapper_config(PortmapperConfig::Disabled)
            .net_report_config(NetReportConfig::minimal())
            .bind()
            .await
            .expect("bind raw srv");

        let raw_srv_addr = raw_srv.addr();
        let srv_authz = mesh_authz.clone();
        let srv_cert_clone = raw_srv_cert.clone();
        let srv_task = tokio::spawn(async move {
            let incoming = raw_srv.accept().await.expect("accept");
            let s_conn = incoming.await.expect("tls");
            let (mut s_send, mut s_recv) = s_conn.accept_bi().await.expect("accept_bi");
            let meta = perform_rpc_stream_server_handshake(
                &s_conn,
                &mut s_send,
                &mut s_recv,
                &srv_cert_clone,
                &srv_authz,
                vec![],
                None,
                now_ms,
                Duration::from_secs(5),
            )
            .await
            .expect("server handshake");
            (meta, s_conn, raw_srv)
        });

        let c2 = raw_client
            .connect(raw_srv_addr, EPSILON_RPC_ALPN)
            .await
            .expect("connect raw_srv");
        let (mut c2_send, mut c2_recv) = c2.open_bi().await.expect("open_bi");
        let c2_meta = perform_rpc_stream_client_handshake(
            &c2,
            &mut c2_send,
            &mut c2_recv,
            &client_cert,
            &mesh_authz,
            vec![],
            None,
            now_ms,
            Duration::from_secs(5),
        )
        .await
        .expect("client handshake against standalone server");
        let (s2_meta, s_conn, raw_srv) = srv_task.await.expect("join srv");
        assert_eq!(c2_meta.remote_peer_id, raw_srv_key.peer_id());
        assert_eq!(s2_meta.remote_peer_id, client_key.peer_id());

        c2.close(ERR_SHUTDOWN, b"done");
        s_conn.close(ERR_SHUTDOWN, b"done");
        conn.close(ERR_SHUTDOWN, b"done");
        drop(s_stream);
        raw_client.close().await;
        raw_srv.close().await;
        server.shutdown().await.expect("shutdown server");
    }

    #[tokio::test]
    async fn iroh_bind_port_zero_fails_closed_and_valid_port_binds_cleanly() {
        let zero_cfg =
            IrohBusConfig::local_only(KeySource::Ephemeral).with_bind_port(Some(0), true);
        let err = IrohBusTransport::bind(zero_cfg)
            .await
            .expect_err("bind_port Some(0) must fail closed");
        assert!(
            matches!(err, BusError::InvalidEntry(ref msg) if msg.contains("bind_port")),
            "unexpected error for bind_port Some(0): {err}"
        );

        // Probe an unused local UDP port and verify explicit bind_port configures and binds cleanly.
        let probe = std::net::UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).expect("probe free port");
        let port = probe.local_addr().expect("probe local addr").port();
        drop(probe);

        let cfg = IrohBusConfig::local_only(KeySource::Ephemeral).with_bind_port(Some(port), true);
        assert_eq!(cfg.bind_port, Some(port));
        let transport = IrohBusTransport::bind(cfg)
            .await
            .expect("bind with explicit valid port");
        let bound_addrs = transport.bound_sockets();
        assert!(
            !bound_addrs.is_empty() && bound_addrs.iter().all(|addr| addr.port() == port),
            "expected EVERY bound socket on local_only to use requested port {port}, got {bound_addrs:?}"
        );
        let _ = transport.shutdown().await;

        // Also verify `RelayConfig::Custom` binds BOTH IPv4 and optional IPv6 strictly on `port`
        // (never leaving a stray ephemeral `[::]:<random>` socket on dual-stack hosts).
        let probe_v4 =
            std::net::UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0)).expect("probe free port");
        let custom_port = probe_v4.local_addr().expect("probe v4 local addr").port();
        drop(probe_v4);

        let ca = Ed25519KeyPair::try_generate().expect("ca key");
        let custom_cfg = IrohBusConfig::new(
            KeySource::Ephemeral,
            RelayConfig::Custom(Url::parse("https://127.0.0.1:1/").expect("relay url")),
        )
        .with_mesh_authorizer(MeshNodeAuthorizer::new(ca.peer_id().as_str()))
        .with_bind_port(Some(custom_port), true);
        let custom_transport = IrohBusTransport::bind(custom_cfg)
            .await
            .expect("bind custom relay endpoint with explicit valid port");
        let custom_addrs = custom_transport.bound_sockets();
        assert!(
            !custom_addrs.is_empty() && custom_addrs.iter().all(|addr| addr.port() == custom_port),
            "expected EVERY bound socket (IPv4 + IPv6) on Custom relay to use requested port {custom_port}, got {custom_addrs:?}"
        );
        let _ = custom_transport.shutdown().await;
    }

    #[tokio::test]
    async fn shutdown_deterministically_drops_watcher_and_reclaims_strict_udp_port() {
        let probe = std::net::UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).expect("probe free port");
        let port = probe.local_addr().expect("probe local addr").port();
        drop(probe);

        for cycle in 0..25 {
            let transport = IrohBusTransport::bind(
                IrohBusConfig::local_only(KeySource::Ephemeral).with_bind_port(Some(port), true),
            )
            .await
            .unwrap_or_else(|err| {
                panic!("cycle {cycle}: strict bind on port {port} failed: {err}")
            });
            let bound = transport.bound_sockets();
            assert!(
                !bound.is_empty() && bound.iter().all(|addr| addr.port() == port),
                "cycle {cycle}: expected all bound sockets on port {port}, got {bound:?}"
            );

            transport
                .shutdown()
                .await
                .unwrap_or_else(|err| panic!("cycle {cycle}: shutdown failed: {err}"));

            assert_eq!(
                Arc::strong_count(&transport.shared),
                1,
                "cycle {cycle}: shutdown() must join all background tasks holding TransportShared/Endpoint"
            );

            drop(transport);
        }
    }
}
