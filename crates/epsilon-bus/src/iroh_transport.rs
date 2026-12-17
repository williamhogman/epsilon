//! Real `iroh 1.7.0` QUIC `BusTransport` with mutual zero-trust `MultiScopeAuthorizer`
//! (`MeshNodeAuthorizer` + per-swarm `JoinCertAuthorizer`) stream handshakes, dedicated
//! full-duplex `/epsilon/rpc/1` streams, live inbound/outbound revocation termination, and
//! QUIC path telemetry (`[D39]` `[D42]` `[D43]` `[D50]` `[D66]` `[D67]`, `PR-08`, ADR 0016,
//! ADR 0019, ADR 0024).

use std::collections::BTreeMap;
use std::fmt;
use std::net::{Ipv4Addr, SocketAddr};
use std::path::PathBuf;
use std::str::FromStr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex as StdMutex, RwLock as StdRwLock};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use crate::{
    AuthorizedNode, BusError, BusResult, BusTransport, Clock, JoinCertAuthorizer,
    MeshNodeAuthorizer, MultiScopeAuthorizer,
};
use async_trait::async_trait;
use epsilon_proto::{
    ALPN_DISPATCH, ALPN_FILE_TRANSFER, ALPN_MESH_CTRL, ALPN_RENDEZVOUS, ALPN_RPC_PROXY,
    ALPN_SWARM_SYNC, EPSILON_RPC_ALPN, PeerId, RPC_PROTOCOL_VERSION_CURRENT,
    RPC_PROTOCOL_VERSION_MIN, SignedJoinCert, SignedNodeCert, StreamScope, SwarmId, TransportLayer,
    TransportPath,
};
use iroh::endpoint::{
    Connection, NetReportConfig, PortmapperConfig, ReadError, ReadExactError, RecvStream,
    SendStream, VarInt, WriteError, presets,
};
use iroh::protocol::{AcceptError, ProtocolHandler, Router};
use iroh::{Endpoint, EndpointAddr, EndpointId, RelayMode, RelayUrl, TransportAddr};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use tokio::sync::{Mutex as AsyncMutex, Semaphore, mpsc, watch};
use url::Url;

use crate::crypto::{Ed25519KeyPair, Ed25519KeyPairExt, Ed25519Verifier};

/// Canonical QUIC ALPN for the epsilon peer bus (ADR 0016).
pub const EPSILON_BUS_ALPN: &[u8] = b"/epsilon/bus/1";

/// Maximum application frame payload size in bytes (16 MiB, `PR-08`).
pub const MAX_FRAME_BYTES: usize = 16 * 1024 * 1024;

/// Maximum serialized handshake message size in bytes (64 KiB, `PR-08`).
pub const MAX_HANDSHAKE_BYTES: usize = 64 * 1024;

/// Maximum application-level sub-ALPN length in bytes (`PR-08`).
pub const MAX_ALPN_LEN: usize = 256;

/// Default timeout for the mutual zero-trust stream handshake.
pub const DEFAULT_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);

/// Default timeout for reading or writing a single bounded application frame.
pub const DEFAULT_FRAME_TIMEOUT: Duration = Duration::from_secs(30);

/// Default bounded inbox queue capacity for received application frames.
pub const DEFAULT_MAX_INBOX_FRAMES: usize = 256;

/// Default bounded queue capacity for accepted inbound `/epsilon/rpc/1` streams (`PR-08`).
pub const DEFAULT_MAX_RPC_STREAMS: usize = 64;

/// Default maximum concurrent incoming bidirectional stream handlers.
pub const DEFAULT_MAX_CONCURRENT_STREAMS: usize = 128;

const WIRE_VERSION: u8 = 1;
const FRAME_ACK_OK: u8 = 0x00;
const FRAME_ACK_ERR: u8 = 0x01;
const READ_CHUNK_CAP: usize = 64 * 1024;
const MAX_REFRESHED_PEER_ADDRS: usize = 16;

const ERR_SHUTDOWN: VarInt = VarInt::from_u32(0);
const ERR_UNAUTHORIZED: VarInt = VarInt::from_u32(1);
const ERR_PROTOCOL: VarInt = VarInt::from_u32(2);
const ERR_STREAM_TIMEOUT: VarInt = VarInt::from_u32(3);

type InboundFrame = (PeerId, String, Vec<u8>);

fn default_rpc_wire_version() -> u8 {
    WIRE_VERSION
}

fn default_daemon_version() -> String {
    env!("CARGO_PKG_VERSION").to_owned()
}

fn default_rpc_capabilities() -> Vec<String> {
    vec!["ndjson-rpc".to_owned(), "event-stream".to_owned()]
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

/// Client hello frame for authenticated `/epsilon/rpc/1` QUIC streams (ADR 0024).
///
/// Tolerates unknown fields for forward compatibility across mixed-version peers.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RpcStreamHello {
    #[serde(default = "default_rpc_wire_version")]
    pub wire_version: u8,
    pub node_cert: SignedNodeCert,
    pub protocol_min: u32,
    pub protocol_max: u32,
    #[serde(default)]
    pub daemon_version: String,
    #[serde(default)]
    pub capabilities: Vec<String>,
    #[serde(default)]
    pub advertised_addrs: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub advertised_relay_url: Option<String>,
}

/// Server welcome frame for authenticated `/epsilon/rpc/1` QUIC streams (ADR 0024).
///
/// Tolerates unknown fields for forward compatibility across mixed-version peers.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
#[allow(clippy::large_enum_variant)]
pub enum RpcStreamWelcome {
    Accepted {
        node_cert: SignedNodeCert,
        protocol_version: u32,
        #[serde(default)]
        daemon_version: String,
        #[serde(default)]
        capabilities: Vec<String>,
        #[serde(default)]
        advertised_addrs: Vec<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        advertised_relay_url: Option<String>,
    },
    Rejected {
        code: String,
        reason: String,
    },
}

/// Mutually authenticated metadata produced by a completed `/epsilon/rpc/1` stream handshake.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NegotiatedRpcStreamMeta {
    pub remote_peer_id: PeerId,
    pub authorized: AuthorizedNode,
    pub protocol_version: u32,
    pub daemon_version: String,
    pub capabilities: Vec<String>,
    pub advertised_addrs: Vec<String>,
    pub advertised_relay_url: Option<String>,
    pub telemetry: PeerConnectionTelemetry,
}

/// Accepted inbound full-duplex `/epsilon/rpc/1` QUIC stream with verified peer identity.
pub struct InboundRpcStream {
    pub meta: NegotiatedRpcStreamMeta,
    pub send: SendStream,
    pub recv: RecvStream,
    pub connection: Connection,
}

impl fmt::Debug for InboundRpcStream {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("InboundRpcStream")
            .field("meta", &self.meta)
            .field("remote_id", &self.connection.remote_id())
            .finish()
    }
}

/// Dialed outbound full-duplex `/epsilon/rpc/1` QUIC stream with verified server identity.
pub struct OutboundRpcStream {
    pub meta: NegotiatedRpcStreamMeta,
    pub send: SendStream,
    pub recv: RecvStream,
    pub connection: Connection,
}

impl fmt::Debug for OutboundRpcStream {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OutboundRpcStream")
            .field("meta", &self.meta)
            .field("remote_id", &self.connection.remote_id())
            .finish()
    }
}

fn negotiate_rpc_protocol_version(
    local_min: u32,
    local_max: u32,
    remote_min: u32,
    remote_max: u32,
) -> Result<u32, String> {
    if local_min == 0 || local_min > local_max {
        return Err(format!(
            "invalid local protocol version range [{local_min}, {local_max}]"
        ));
    }
    if remote_min == 0 || remote_min > remote_max {
        return Err(format!(
            "invalid remote protocol version range [{remote_min}, {remote_max}]"
        ));
    }
    if local_max < remote_min || remote_max < local_min {
        return Err(format!(
            "incompatible RPC protocol versions: local [{local_min}, {local_max}] vs remote [{remote_min}, {remote_max}]"
        ));
    }
    Ok(local_max.min(remote_max))
}

fn classify_rpc_auth_rejection_code(
    authorizer: &MeshNodeAuthorizer,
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

async fn send_rpc_rejection(
    send: &mut SendStream,
    recv: &mut RecvStream,
    code: &str,
    reason: &str,
    stop_code: VarInt,
) {
    let rejection = RpcStreamWelcome::Rejected {
        code: code.to_owned(),
        reason: reason.to_owned(),
    };
    let _ = tokio::time::timeout(
        Duration::from_secs(1),
        write_handshake_msg(send, &rejection),
    )
    .await;
    let _ = send.finish();
    // Briefly wait for the peer's QUIC stack to ACK the rejection FIN before closing so
    // the client reliably receives the structured `RpcStreamWelcome::Rejected` payload.
    let _ = tokio::time::timeout(Duration::from_millis(200), send.stopped()).await;
    let _ = recv.stop(stop_code);
}

#[allow(clippy::too_many_arguments)]
async fn perform_rpc_stream_client_handshake_inner(
    conn: &Connection,
    send: &mut SendStream,
    recv: &mut RecvStream,
    local_cert: &SignedNodeCert,
    authorizer: &MeshNodeAuthorizer,
    protocol_min: u32,
    protocol_max: u32,
    daemon_version: String,
    capabilities: Vec<String>,
    advertised_addrs: Vec<String>,
    advertised_relay_url: Option<String>,
    now_ms: u64,
    timeout: Duration,
) -> BusResult<(NegotiatedRpcStreamMeta, SignedNodeCert)> {
    let remote_peer_id = PeerId::parse(conn.remote_id().to_string()).map_err(|err| {
        conn.close(ERR_UNAUTHORIZED, b"invalid remote peer id");
        BusError::Unauthorized(format!("invalid TLS remote peer id: {err}"))
    })?;

    if protocol_min == 0 || protocol_min > protocol_max {
        return Err(BusError::InvalidEntry(format!(
            "invalid local RPC protocol range [{protocol_min}, {protocol_max}]"
        )));
    }

    let hello = RpcStreamHello {
        wire_version: WIRE_VERSION,
        node_cert: local_cert.clone(),
        protocol_min,
        protocol_max,
        daemon_version,
        capabilities,
        advertised_addrs,
        advertised_relay_url,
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

    let welcome: RpcStreamWelcome =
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
            let _ = send.reset(if code == "version_skew" {
                ERR_PROTOCOL
            } else {
                ERR_UNAUTHORIZED
            });
            let _ = recv.stop(if code == "version_skew" {
                ERR_PROTOCOL
            } else {
                ERR_UNAUTHORIZED
            });
            if matches!(code.as_str(), "unauthorized" | "revoked") {
                Err(BusError::Unauthorized(format!(
                    "peer '{remote_peer_id}' rejected /epsilon/rpc/1 handshake ({code}): {reason}"
                )))
            } else {
                Err(BusError::InvalidState(format!(
                    "peer '{remote_peer_id}' rejected /epsilon/rpc/1 handshake ({code}): {reason}"
                )))
            }
        }
        RpcStreamWelcome::Accepted {
            node_cert,
            protocol_version,
            daemon_version,
            capabilities,
            advertised_addrs,
            advertised_relay_url,
        } => {
            // CRITICAL SECURITY: verify server cert strictly against TLS-authenticated conn.remote_id().
            let authorized =
                match authorizer.authorize(&node_cert, &remote_peer_id, now_ms, &Ed25519Verifier) {
                    Ok(auth) => auth,
                    Err(err) => {
                        let _ = send.reset(ERR_UNAUTHORIZED);
                        let _ = recv.stop(ERR_UNAUTHORIZED);
                        conn.close(ERR_UNAUTHORIZED, b"server unauthorized");
                        return Err(BusError::Unauthorized(format!(
                            "rpc server '{remote_peer_id}' failed mutual cert verification: {err}"
                        )));
                    }
                };

            if protocol_version < protocol_min || protocol_version > protocol_max {
                let _ = send.reset(ERR_PROTOCOL);
                let _ = recv.stop(ERR_PROTOCOL);
                return Err(BusError::InvalidState(format!(
                    "rpc server '{remote_peer_id}' negotiated unsupported protocol_version {protocol_version} (expected {protocol_min}..={protocol_max})"
                )));
            }

            let meta = NegotiatedRpcStreamMeta {
                remote_peer_id,
                authorized,
                protocol_version,
                daemon_version,
                capabilities,
                advertised_addrs,
                advertised_relay_url,
                telemetry: inspect_connection_telemetry(conn),
            };
            Ok((meta, node_cert))
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn perform_rpc_stream_server_handshake_inner(
    conn: &Connection,
    send: &mut SendStream,
    recv: &mut RecvStream,
    local_cert: &SignedNodeCert,
    authorizer: &MeshNodeAuthorizer,
    protocol_min: u32,
    protocol_max: u32,
    daemon_version: String,
    capabilities: Vec<String>,
    advertised_addrs: Vec<String>,
    advertised_relay_url: Option<String>,
    now_ms: u64,
    timeout: Duration,
) -> BusResult<(NegotiatedRpcStreamMeta, SignedNodeCert)> {
    let remote_peer_id = PeerId::parse(conn.remote_id().to_string()).map_err(|err| {
        conn.close(ERR_UNAUTHORIZED, b"invalid remote peer id");
        BusError::Unauthorized(format!("invalid TLS remote peer id: {err}"))
    })?;

    let hello: RpcStreamHello = match tokio::time::timeout(timeout, read_handshake_msg(recv)).await
    {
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
        let reason = format!(
            "unsupported rpc handshake wire_version {} (expected {WIRE_VERSION})",
            hello.wire_version
        );
        send_rpc_rejection(send, recv, "version_skew", &reason, ERR_PROTOCOL).await;
        return Err(BusError::InvalidState(format!(
            "rpc client '{remote_peer_id}' rejected (version_skew): {reason}"
        )));
    }

    // CRITICAL SECURITY: verify client cert strictly against TLS-authenticated conn.remote_id()
    // before negotiating protocol version or exposing local metadata.
    let authorized =
        match authorizer.authorize(&hello.node_cert, &remote_peer_id, now_ms, &Ed25519Verifier) {
            Ok(auth) => auth,
            Err(err) => {
                let code = classify_rpc_auth_rejection_code(authorizer, &remote_peer_id, &err);
                let reason = err.to_string();
                send_rpc_rejection(send, recv, code, &reason, ERR_UNAUTHORIZED).await;
                conn.close(ERR_UNAUTHORIZED, code.as_bytes());
                return Err(BusError::Unauthorized(format!(
                    "rpc client '{remote_peer_id}' rejected ({code}): {reason}"
                )));
            }
        };

    let protocol_version = match negotiate_rpc_protocol_version(
        protocol_min,
        protocol_max,
        hello.protocol_min,
        hello.protocol_max,
    ) {
        Ok(v) => v,
        Err(reason) => {
            send_rpc_rejection(send, recv, "version_skew", &reason, ERR_PROTOCOL).await;
            return Err(BusError::InvalidState(format!(
                "rpc client '{remote_peer_id}' rejected (version_skew): {reason}"
            )));
        }
    };

    let welcome = RpcStreamWelcome::Accepted {
        node_cert: local_cert.clone(),
        protocol_version,
        daemon_version,
        capabilities,
        advertised_addrs,
        advertised_relay_url,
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

    let meta = NegotiatedRpcStreamMeta {
        remote_peer_id,
        authorized,
        protocol_version,
        daemon_version: hello.daemon_version,
        capabilities: hello.capabilities,
        advertised_addrs: hello.advertised_addrs,
        advertised_relay_url: hello.advertised_relay_url,
        telemetry: inspect_connection_telemetry(conn),
    };
    Ok((meta, hello.node_cert))
}

/// Perform the client side of the mutual zero-trust `/epsilon/rpc/1` QUIC stream handshake
/// (reusable by both `epsilon-daemon` and `epsilon-mobile-ffi`, ADR 0024).
#[allow(clippy::too_many_arguments)]
pub async fn perform_rpc_stream_client_handshake(
    conn: &Connection,
    send: &mut SendStream,
    recv: &mut RecvStream,
    local_cert: &SignedNodeCert,
    authorizer: &MeshNodeAuthorizer,
    advertised_addrs: Vec<String>,
    advertised_relay_url: Option<String>,
    now_ms: u64,
    timeout: Duration,
) -> BusResult<NegotiatedRpcStreamMeta> {
    let (meta, _) = perform_rpc_stream_client_handshake_inner(
        conn,
        send,
        recv,
        local_cert,
        authorizer,
        RPC_PROTOCOL_VERSION_MIN,
        RPC_PROTOCOL_VERSION_CURRENT,
        default_daemon_version(),
        default_rpc_capabilities(),
        advertised_addrs,
        advertised_relay_url,
        now_ms,
        timeout,
    )
    .await?;
    Ok(meta)
}

/// Perform the server side of the mutual zero-trust `/epsilon/rpc/1` QUIC stream handshake
/// (ADR 0024).
#[allow(clippy::too_many_arguments)]
pub async fn perform_rpc_stream_server_handshake(
    conn: &Connection,
    send: &mut SendStream,
    recv: &mut RecvStream,
    local_cert: &SignedNodeCert,
    authorizer: &MeshNodeAuthorizer,
    advertised_addrs: Vec<String>,
    advertised_relay_url: Option<String>,
    now_ms: u64,
    timeout: Duration,
) -> BusResult<NegotiatedRpcStreamMeta> {
    let (meta, _) = perform_rpc_stream_server_handshake_inner(
        conn,
        send,
        recv,
        local_cert,
        authorizer,
        RPC_PROTOCOL_VERSION_MIN,
        RPC_PROTOCOL_VERSION_CURRENT,
        default_daemon_version(),
        default_rpc_capabilities(),
        advertised_addrs,
        advertised_relay_url,
        now_ms,
        timeout,
    )
    .await?;
    Ok(meta)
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
    /// Use default public relays (`[D39]`), strictly protected by TLS 1.3 mTLS and
    /// `MultiScopeAuthorizer` fail-closed stream authorization.
    PublicDefault,
    /// Use a custom user-configured HTTP(S) relay URL.
    Custom(Url),
    /// Disable relays, public DNS lookups, and portmapping; bind strictly to `127.0.0.1:0`
    /// for offline deterministic tests (`[D8]`).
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
#[derive(Clone)]
pub struct IrohBusConfig {
    pub key_source: KeySource,
    pub relay: RelayConfig,
    pub authorizer: Option<JoinCertAuthorizer>,
    pub multi_scope_authorizer: Option<MultiScopeAuthorizer>,
    pub local_join_cert: Option<SignedJoinCert>,
    pub local_node_cert: Option<SignedNodeCert>,
    pub local_swarm_certs: BTreeMap<SwarmId, SignedJoinCert>,
    pub clock: Option<Arc<dyn Clock>>,
    pub handshake_timeout: Duration,
    pub frame_timeout: Duration,
    pub max_inbox_frames: usize,
    pub max_concurrent_streams: usize,
}

impl fmt::Debug for IrohBusConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("IrohBusConfig")
            .field("key_source", &self.key_source)
            .field("relay", &self.relay)
            .field("authorizer", &self.authorizer)
            .field("multi_scope_authorizer", &self.multi_scope_authorizer)
            .field("local_join_cert", &self.local_join_cert)
            .field("local_node_cert", &self.local_node_cert)
            .field("local_swarm_certs_count", &self.local_swarm_certs.len())
            .field("has_custom_clock", &self.clock.is_some())
            .field("handshake_timeout", &self.handshake_timeout)
            .field("frame_timeout", &self.frame_timeout)
            .field("max_inbox_frames", &self.max_inbox_frames)
            .field("max_concurrent_streams", &self.max_concurrent_streams)
            .finish()
    }
}

impl IrohBusConfig {
    /// Create an offline loopback-only configuration bound strictly to `127.0.0.1:0` (`[D8]`).
    pub fn local_only(key_source: KeySource) -> Self {
        Self {
            key_source,
            relay: RelayConfig::DisabledLocalOnly,
            authorizer: None,
            multi_scope_authorizer: None,
            local_join_cert: None,
            local_node_cert: None,
            local_swarm_certs: BTreeMap::new(),
            clock: None,
            handshake_timeout: DEFAULT_HANDSHAKE_TIMEOUT,
            frame_timeout: DEFAULT_FRAME_TIMEOUT,
            max_inbox_frames: DEFAULT_MAX_INBOX_FRAMES,
            max_concurrent_streams: DEFAULT_MAX_CONCURRENT_STREAMS,
        }
    }

    /// Create a configuration with an explicit [`RelayConfig`].
    pub fn new(key_source: KeySource, relay: RelayConfig) -> Self {
        Self {
            key_source,
            relay,
            authorizer: None,
            multi_scope_authorizer: None,
            local_join_cert: None,
            local_node_cert: None,
            local_swarm_certs: BTreeMap::new(),
            clock: None,
            handshake_timeout: DEFAULT_HANDSHAKE_TIMEOUT,
            frame_timeout: DEFAULT_FRAME_TIMEOUT,
            max_inbox_frames: DEFAULT_MAX_INBOX_FRAMES,
            max_concurrent_streams: DEFAULT_MAX_CONCURRENT_STREAMS,
        }
    }

    /// Attach a fail-closed single-swarm [`JoinCertAuthorizer`] enforced on stream handshakes
    /// (backwards-compatible with ADR 0016 callers).
    pub fn with_authorizer(mut self, authorizer: JoinCertAuthorizer) -> Self {
        self.authorizer = Some(authorizer);
        self
    }

    /// Attach a multiplexed [`MultiScopeAuthorizer`] supporting both `StreamScope::MeshControl`
    /// and multiple `StreamScope::Swarm` scopes on one node identity (`[D66]`, ADR 0019).
    pub fn with_multi_scope_authorizer(mut self, authorizer: MultiScopeAuthorizer) -> Self {
        self.multi_scope_authorizer = Some(authorizer);
        self
    }

    /// Attach the local peer's CA-signed [`SignedJoinCert`] presented on swarm stream handshakes
    /// (backwards-compatible with ADR 0016 callers).
    pub fn with_join_cert(mut self, cert: SignedJoinCert) -> Self {
        self.local_join_cert = Some(cert);
        self
    }

    /// Attach the local peer's Personal Mesh [`SignedNodeCert`] presented on `MeshControl` streams
    /// (`[D66]`, `[D67]`, ADR 0019).
    pub fn with_node_cert(mut self, cert: SignedNodeCert) -> Self {
        self.local_node_cert = Some(cert);
        self
    }

    /// Register a local [`SignedJoinCert`] scoped to `swarm_id` (`[D66]`, ADR 0019).
    pub fn with_swarm_cert(mut self, swarm_id: SwarmId, cert: SignedJoinCert) -> Self {
        self.local_swarm_certs.insert(swarm_id, cert);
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
}

#[derive(Debug, Clone, Default)]
struct LocalCertStore {
    node_cert: Option<SignedNodeCert>,
    default_join_cert: Option<SignedJoinCert>,
    swarm_certs: BTreeMap<SwarmId, SignedJoinCert>,
}

impl LocalCertStore {
    fn join_cert_for_swarm(&self, swarm_id: &SwarmId) -> Option<SignedJoinCert> {
        self.swarm_certs
            .get(swarm_id)
            .cloned()
            .or_else(|| self.default_join_cert.clone())
    }
}

#[derive(Debug, Serialize, Deserialize)]
struct ClientHello {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    scope: Option<StreamScope>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    join_cert: Option<SignedJoinCert>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    node_cert: Option<SignedNodeCert>,
}

#[derive(Debug, Serialize, Deserialize)]
enum ServerHello {
    Accepted {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        join_cert: Option<Box<SignedJoinCert>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        node_cert: Option<Box<SignedNodeCert>>,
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

#[derive(Debug)]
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

#[derive(Debug)]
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

/// Guard ensuring that if an outbound `send_frame_inner` future is dropped mid-flight (e.g. via
/// an external caller's `tokio::time::timeout`), the affected bidirectional stream is explicitly
/// reset/stopped with `ERR_STREAM_TIMEOUT` rather than emitting a misleading clean FIN mid-frame.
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

#[derive(Clone)]
struct TrackedConnection {
    conn: Connection,
    alpn: &'static [u8],
    is_mesh: bool,
    mesh_cert: Option<SignedNodeCert>,
}

/// Tracks all active inbound AND outbound QUIC connections (both `/epsilon/bus/1` and
/// `/epsilon/rpc/1`) keyed by remote [`PeerId`] so revocations and authorizer updates close
/// matching connections immediately (`SEC-07`, ADR 0024).
#[derive(Default)]
struct ActiveConnectionRegistry {
    by_peer: BTreeMap<PeerId, Vec<TrackedConnection>>,
}

impl ActiveConnectionRegistry {
    fn register(
        &mut self,
        peer: PeerId,
        conn: Connection,
        alpn: &'static [u8],
        is_mesh: bool,
        mesh_cert: Option<SignedNodeCert>,
    ) {
        let stable_id = conn.stable_id();
        let entries = self.by_peer.entry(peer).or_default();
        entries.retain(|entry| entry.conn.close_reason().is_none());
        if let Some(existing) = entries.iter_mut().find(|e| e.conn.stable_id() == stable_id) {
            existing.is_mesh |= is_mesh;
            if mesh_cert.is_some() {
                existing.mesh_cert = mesh_cert;
            }
            return;
        }
        entries.push(TrackedConnection {
            conn,
            alpn,
            is_mesh,
            mesh_cert,
        });
    }

    fn unregister(&mut self, peer: &PeerId, stable_id: usize) {
        let remove_key = if let Some(entries) = self.by_peer.get_mut(peer) {
            entries.retain(|entry| {
                entry.conn.stable_id() != stable_id && entry.conn.close_reason().is_none()
            });
            entries.is_empty()
        } else {
            false
        };
        if remove_key {
            self.by_peer.remove(peer);
        }
    }

    fn active_conn_for_peer(&mut self, peer: &PeerId) -> Option<Connection> {
        let (found, remove_key) = if let Some(entries) = self.by_peer.get_mut(peer) {
            entries.retain(|entry| entry.conn.close_reason().is_none());
            let preferred = entries
                .iter()
                .rev()
                .find(|entry| entry.alpn == EPSILON_RPC_ALPN)
                .or_else(|| entries.last())
                .map(|entry| entry.conn.clone());
            (preferred, entries.is_empty())
        } else {
            (None, false)
        };
        if remove_key {
            self.by_peer.remove(peer);
        }
        found
    }

    fn enforce_mesh_revocation(
        &mut self,
        mesh_authz: Option<&MeshNodeAuthorizer>,
        now_ms: u64,
        revoked_peer_hint: Option<&PeerId>,
        code: VarInt,
        reason: &[u8],
    ) {
        let mut to_close = Vec::new();
        let mut empty_peers = Vec::new();

        for (peer_id, entries) in &mut self.by_peer {
            entries.retain(|entry| {
                if entry.conn.close_reason().is_some() {
                    return false;
                }
                let peer_directly_revoked = revoked_peer_hint == Some(peer_id)
                    || mesh_authz.is_some_and(|authz| authz.is_peer_revoked(peer_id));

                let should_close = if peer_directly_revoked {
                    true
                } else if entry.is_mesh || entry.alpn == EPSILON_RPC_ALPN {
                    match (mesh_authz, entry.mesh_cert.as_ref()) {
                        (Some(authz), Some(cert)) => authz
                            .authorize(cert, peer_id, now_ms, &Ed25519Verifier)
                            .is_err(),
                        // No authorizer configured or connection has not yet completed
                        // cert presentation: fail closed on revocation event.
                        _ => true,
                    }
                } else {
                    false
                };

                if should_close {
                    to_close.push(entry.conn.clone());
                    false
                } else {
                    true
                }
            });
            if entries.is_empty() {
                empty_peers.push(peer_id.clone());
            }
        }

        for peer_id in empty_peers {
            self.by_peer.remove(&peer_id);
        }
        for conn in to_close {
            conn.close(code, reason);
        }
    }

    fn close_all(&mut self, code: VarInt, reason: &[u8]) {
        let mut to_close = Vec::new();
        for (_, entries) in std::mem::take(&mut self.by_peer) {
            for entry in entries {
                to_close.push(entry.conn);
            }
        }
        for conn in to_close {
            conn.close(code, reason);
        }
    }
}

struct ActiveConnGuard {
    registry: Arc<StdRwLock<ActiveConnectionRegistry>>,
    peer_id: PeerId,
    stable_id: usize,
}

impl ActiveConnGuard {
    fn register(
        registry: Arc<StdRwLock<ActiveConnectionRegistry>>,
        peer_id: PeerId,
        conn: Connection,
        alpn: &'static [u8],
        is_mesh: bool,
    ) -> Self {
        let stable_id = conn.stable_id();
        if let Ok(mut guard) = registry.write() {
            guard.register(peer_id.clone(), conn, alpn, is_mesh, None);
        }
        Self {
            registry,
            peer_id,
            stable_id,
        }
    }
}

impl Drop for ActiveConnGuard {
    fn drop(&mut self) {
        if let Ok(mut guard) = self.registry.write() {
            guard.unregister(&self.peer_id, self.stable_id);
        }
    }
}

fn direct_addrs_from_endpoint(endpoint: &Endpoint) -> Vec<String> {
    let mut addr = endpoint.addr();
    for sock in endpoint.bound_sockets() {
        if !sock.ip().is_unspecified() {
            addr = addr.with_ip_addr(sock);
        }
    }
    let mut out = Vec::new();
    for sock in addr.ip_addrs() {
        if !sock.ip().is_unspecified() && sock.port() != 0 {
            let formatted = sock.to_string();
            if !out.contains(&formatted) {
                out.push(formatted);
            }
        }
    }
    out
}

fn relay_url_from_endpoint(
    endpoint: &Endpoint,
    relay_disabled_local_only: bool,
    configured_custom_relay: Option<&str>,
) -> Option<String> {
    if relay_disabled_local_only {
        return None;
    }
    endpoint
        .addr()
        .relay_urls()
        .next()
        .map(ToString::to_string)
        .or_else(|| configured_custom_relay.map(ToOwned::to_owned))
}

fn refresh_peer_addr_cache(
    peer_addrs: &StdRwLock<BTreeMap<PeerId, EndpointAddr>>,
    relay_disabled_local_only: bool,
    peer_id: &PeerId,
    advertised_addrs: &[String],
    advertised_relay_url: Option<&str>,
) {
    let Ok(endpoint_id) = EndpointId::from_str(peer_id.as_str()) else {
        return;
    };

    let mut valid_socks = Vec::new();
    for raw in advertised_addrs.iter().take(MAX_REFRESHED_PEER_ADDRS) {
        if let Ok(sock) = raw.parse::<SocketAddr>()
            && !sock.ip().is_unspecified()
            && sock.port() != 0
            && !valid_socks.contains(&sock)
        {
            valid_socks.push(sock);
        }
    }

    let valid_relay = if relay_disabled_local_only {
        None
    } else {
        advertised_relay_url.and_then(|raw| {
            validate_http_relay_url(raw).ok()?;
            Url::parse(raw).ok().map(RelayUrl::from)
        })
    };

    if valid_socks.is_empty() && valid_relay.is_none() {
        return;
    }

    let Ok(mut guard) = peer_addrs.write() else {
        return;
    };
    let existing = guard.get(peer_id).cloned();
    let mut next = EndpointAddr::new(endpoint_id);

    if !valid_socks.is_empty() {
        for sock in valid_socks {
            next = next.with_ip_addr(sock);
        }
    } else if let Some(ref prev) = existing {
        for sock in prev.ip_addrs() {
            next = next.with_ip_addr(*sock);
        }
    }

    if let Some(relay) = valid_relay {
        next = next.with_relay_url(relay);
    } else if !relay_disabled_local_only && let Some(ref prev) = existing {
        for relay in prev.relay_urls() {
            next = next.with_relay_url(relay.clone());
        }
    }

    guard.insert(peer_id.clone(), next);
}

#[derive(Clone)]
struct BusProtocolHandler {
    authorizer: Arc<StdRwLock<MultiScopeAuthorizer>>,
    local_certs: Arc<StdRwLock<LocalCertStore>>,
    clock: Option<Arc<dyn Clock>>,
    active_conns: Arc<StdRwLock<ActiveConnectionRegistry>>,
    inbox_tx: Arc<StdMutex<Option<mpsc::Sender<InboundFrame>>>>,
    shutdown_tx: watch::Sender<bool>,
    conn_permits: Arc<Semaphore>,
    stream_permits: Arc<Semaphore>,
    handshake_timeout: Duration,
    frame_timeout: Duration,
}

impl fmt::Debug for BusProtocolHandler {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("BusProtocolHandler")
            .field("handshake_timeout", &self.handshake_timeout)
            .field("frame_timeout", &self.frame_timeout)
            .finish()
    }
}

impl BusProtocolHandler {
    async fn handle_incoming_stream(
        &self,
        connection: &Connection,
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

        // Step 2: Fail-closed zero-trust authorization against TLS-authenticated conn.remote_id().
        let auth_result: Result<StreamScope, String> = {
            let guard = self
                .authorizer
                .read()
                .map_err(|_| StreamFailure::Unauthorized)?;
            if !guard.has_any_authorizer() {
                Err("peer authorizer is not configured (fail-closed)".to_owned())
            } else {
                let now_ms = current_time_ms(self.clock.as_deref());
                match (
                    &client_hello.scope,
                    &client_hello.node_cert,
                    &client_hello.join_cert,
                ) {
                    (Some(StreamScope::MeshControl), Some(node_cert), None) => guard
                        .authorize_mesh_control(node_cert, remote_peer_id, now_ms, &Ed25519Verifier)
                        .map(|_| StreamScope::MeshControl)
                        .map_err(|err| err.to_string()),
                    (Some(StreamScope::MeshControl), None, _) => {
                        Err("missing node certificate in mesh_control stream handshake".to_owned())
                    }
                    (Some(StreamScope::MeshControl), Some(_), Some(_)) => {
                        Err("mesh_control stream handshake must not include a join_cert".to_owned())
                    }
                    (Some(StreamScope::Swarm { swarm_id, project }), None, Some(join_cert)) => {
                        guard
                            .authorize_swarm(
                                swarm_id,
                                project.as_ref(),
                                join_cert,
                                remote_peer_id,
                                now_ms,
                                &Ed25519Verifier,
                            )
                            .map(|_| StreamScope::Swarm {
                                swarm_id: swarm_id.clone(),
                                project: project.clone(),
                            })
                            .map_err(|err| err.to_string())
                    }
                    (Some(StreamScope::Swarm { .. }), _, None) => {
                        Err("missing join certificate in swarm stream handshake".to_owned())
                    }
                    (Some(StreamScope::Swarm { .. }), Some(_), Some(_)) => {
                        Err("swarm stream handshake must not include a node_cert".to_owned())
                    }
                    // Backwards-compatible legacy v1 ClientHello without explicit `scope`.
                    (None, None, Some(join_cert)) => {
                        let inferred_scope = StreamScope::Swarm {
                            swarm_id: join_cert.claims.swarm_id.clone(),
                            project: join_cert.claims.project.clone(),
                        };
                        guard
                            .authorize_swarm(
                                &join_cert.claims.swarm_id,
                                join_cert.claims.project.as_ref(),
                                join_cert,
                                remote_peer_id,
                                now_ms,
                                &Ed25519Verifier,
                            )
                            .map(|_| inferred_scope)
                            .map_err(|err| err.to_string())
                    }
                    (None, Some(node_cert), None) => guard
                        .authorize_mesh_control(node_cert, remote_peer_id, now_ms, &Ed25519Verifier)
                        .map(|_| StreamScope::MeshControl)
                        .map_err(|err| err.to_string()),
                    (None, None, None) => Err("missing certificate in stream handshake".to_owned()),
                    (None, Some(_), Some(_)) => Err(
                        "ambiguous handshake containing both node_cert and join_cert".to_owned(),
                    ),
                }
            }
        };

        let authorized_scope = match auth_result {
            Ok(scope) => scope,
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

        if matches!(authorized_scope, StreamScope::MeshControl)
            && let Some(ref presented_cert) = client_hello.node_cert
        {
            if let Ok(mut reg) = self.active_conns.write() {
                reg.register(
                    remote_peer_id.clone(),
                    connection.clone(),
                    EPSILON_BUS_ALPN,
                    true,
                    Some(presented_cert.clone()),
                );
            }
            // Linearization re-check: fail closed if a revocation raced between auth and registration.
            let still_authorized = self.authorizer.read().ok().is_some_and(|guard| {
                let now_ms = current_time_ms(self.clock.as_deref());
                guard
                    .authorize_mesh_control(
                        presented_cert,
                        remote_peer_id,
                        now_ms,
                        &Ed25519Verifier,
                    )
                    .is_ok()
            });
            if !still_authorized {
                return Err(StreamFailure::Unauthorized);
            }
        }

        // Step 3: Present matching local cert so the client can mutually authenticate us.
        let accepted = {
            let guard = self.local_certs.read().map_err(|_| {
                StreamFailure::Protocol("local cert store lock poisoned".to_owned())
            })?;
            match &authorized_scope {
                StreamScope::MeshControl => ServerHello::Accepted {
                    join_cert: None,
                    node_cert: guard.node_cert.clone().map(Box::new),
                },
                StreamScope::Swarm { swarm_id, .. } => ServerHello::Accepted {
                    join_cert: guard.join_cert_for_swarm(swarm_id).map(Box::new),
                    node_cert: None,
                },
            }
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

        // Enforce strict StreamScope <-> sub-ALPN separation (blocks cross-scope escalation).
        if let Err(err) = validate_scope_alpn_binding(&authorized_scope, &alpn) {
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

        // Step 5: Deliver into bounded inbox (cancel-aware on transport shutdown).
        let tx = {
            let guard = self.inbox_tx.lock().map_err(|_| StreamFailure::Shutdown)?;
            guard.clone()
        };
        let Some(tx) = tx else {
            let _ = send.write_all(&[FRAME_ACK_ERR]).await;
            let _ = send.finish();
            return Err(StreamFailure::Shutdown);
        };

        let mut shutdown_rx = self.shutdown_tx.subscribe();
        enum DeliverOutcome {
            Delivered,
            Shutdown,
            ConnClosed,
        }
        let deliver_outcome = tokio::select! {
            biased;
            _ = shutdown_rx.changed() => DeliverOutcome::Shutdown,
            _ = connection.closed() => DeliverOutcome::ConnClosed,
            res = tx.send((remote_peer_id.clone(), alpn, payload)) => {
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
                // Peer already timed out or cancelled waiting for ACK on this single stream
                // after valid authentication and frame delivery; do NOT close the shared connection.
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

impl ProtocolHandler for BusProtocolHandler {
    async fn accept(&self, connection: Connection) -> Result<(), AcceptError> {
        let Ok(_conn_permit) = self.conn_permits.try_acquire() else {
            connection.close(ERR_PROTOCOL, b"connection limit reached");
            return Ok(());
        };

        if connection.alpn() != EPSILON_BUS_ALPN {
            connection.close(ERR_PROTOCOL, b"unexpected alpn");
            return Ok(());
        }

        let remote_id_str = connection.remote_id().to_string();
        let Ok(remote_peer_id) = PeerId::parse(remote_id_str) else {
            connection.close(ERR_UNAUTHORIZED, b"invalid remote peer id");
            return Ok(());
        };

        let mut shutdown_rx = self.shutdown_tx.subscribe();
        if *shutdown_rx.borrow() {
            connection.close(ERR_SHUTDOWN, b"shutdown");
            return Ok(());
        }

        let _active_guard = ActiveConnGuard::register(
            Arc::clone(&self.active_conns),
            remote_peer_id.clone(),
            connection.clone(),
            EPSILON_BUS_ALPN,
            false,
        );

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
                // Fail closed if an unauthenticated peer holds a connection open without
                // starting the zero-trust stream handshake within handshake_timeout (PR-08).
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
                                tracing::warn!(peer = %remote_peer_id, "closing idle unauthenticated iroh connection");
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
                // First stream on a new connection runs inline before enabling concurrent
                // multiplexed stream tasks, preserving fail-closed unauthenticated DoS bounds.
                let outcome = self
                    .handle_incoming_stream(&connection, &remote_peer_id, false, send, recv)
                    .await;
                drop(permit);
                match outcome {
                    Ok(()) => {
                        authenticated_once = true;
                    }
                    Err(StreamFailure::StreamAborted(reason)) => {
                        // Only reachable AFTER Step 2 zero-trust auth succeeded on this stream.
                        tracing::debug!(
                            peer = %remote_peer_id,
                            %reason,
                            "first authenticated stream aborted on timeout; keeping connection open"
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
                        .handle_incoming_stream(&conn, &peer, true, send, recv)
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
        Ok(())
    }

    async fn shutdown(&self) {
        let _ = self.shutdown_tx.send(true);
        if let Ok(mut guard) = self.inbox_tx.lock() {
            guard.take();
        }
    }
}

#[derive(Clone)]
struct RpcProtocolHandler {
    endpoint: Endpoint,
    relay_disabled_local_only: bool,
    configured_custom_relay: Option<String>,
    authorizer: Arc<StdRwLock<MultiScopeAuthorizer>>,
    local_certs: Arc<StdRwLock<LocalCertStore>>,
    peer_addrs: Arc<StdRwLock<BTreeMap<PeerId, EndpointAddr>>>,
    active_conns: Arc<StdRwLock<ActiveConnectionRegistry>>,
    clock: Option<Arc<dyn Clock>>,
    rpc_stream_tx: Arc<StdMutex<Option<mpsc::Sender<InboundRpcStream>>>>,
    shutdown_tx: watch::Sender<bool>,
    conn_permits: Arc<Semaphore>,
    stream_permits: Arc<Semaphore>,
    handshake_timeout: Duration,
}

impl fmt::Debug for RpcProtocolHandler {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RpcProtocolHandler")
            .field("handshake_timeout", &self.handshake_timeout)
            .finish()
    }
}

impl RpcProtocolHandler {
    async fn handle_incoming_rpc_stream(
        &self,
        connection: &Connection,
        remote_peer_id: &PeerId,
        mut send: SendStream,
        mut recv: RecvStream,
    ) -> Result<(), StreamFailure> {
        let mesh_authorizer = {
            let guard = self
                .authorizer
                .read()
                .map_err(|_| StreamFailure::Unauthorized)?;
            guard.mesh_authorizer().cloned()
        };
        let local_cert = {
            let guard = self
                .local_certs
                .read()
                .map_err(|_| StreamFailure::Unauthorized)?;
            guard.node_cert.clone()
        };

        let (Some(mesh_authorizer), Some(local_cert)) = (mesh_authorizer, local_cert) else {
            let reason = "mesh node authorizer or local node cert is not configured (fail-closed)";
            send_rpc_rejection(
                &mut send,
                &mut recv,
                "unauthorized",
                reason,
                ERR_UNAUTHORIZED,
            )
            .await;
            return Err(StreamFailure::Unauthorized);
        };

        let now_ms = current_time_ms(self.clock.as_deref());
        let advertised_addrs = direct_addrs_from_endpoint(&self.endpoint);
        let advertised_relay_url = relay_url_from_endpoint(
            &self.endpoint,
            self.relay_disabled_local_only,
            self.configured_custom_relay.as_deref(),
        );

        let (meta, remote_cert) = match perform_rpc_stream_server_handshake_inner(
            connection,
            &mut send,
            &mut recv,
            &local_cert,
            &mesh_authorizer,
            RPC_PROTOCOL_VERSION_MIN,
            RPC_PROTOCOL_VERSION_CURRENT,
            default_daemon_version(),
            default_rpc_capabilities(),
            advertised_addrs,
            advertised_relay_url,
            now_ms,
            self.handshake_timeout,
        )
        .await
        {
            Ok(pair) => pair,
            Err(BusError::Unauthorized(reason)) => {
                tracing::warn!(
                    peer = %remote_peer_id,
                    %reason,
                    "rejecting unauthorized /epsilon/rpc/1 stream"
                );
                return Err(StreamFailure::Unauthorized);
            }
            Err(err) => {
                return Err(StreamFailure::Protocol(format!(
                    "/epsilon/rpc/1 handshake failed for '{remote_peer_id}': {err}"
                )));
            }
        };

        // Record verified cert on active connection BEFORE linearization re-check against live
        // authorizer so a concurrent revocation cannot miss this stream (`SEC-07`).
        if let Ok(mut reg) = self.active_conns.write() {
            reg.register(
                remote_peer_id.clone(),
                connection.clone(),
                EPSILON_RPC_ALPN,
                true,
                Some(remote_cert.clone()),
            );
        }
        let still_authorized = self
            .authorizer
            .read()
            .ok()
            .and_then(|guard| {
                let live_now = current_time_ms(self.clock.as_deref());
                guard.mesh_authorizer().map(|authz| {
                    authz
                        .authorize(&remote_cert, remote_peer_id, live_now, &Ed25519Verifier)
                        .is_ok()
                })
            })
            .unwrap_or(false);
        if !still_authorized {
            let _ = send.reset(ERR_UNAUTHORIZED);
            let _ = recv.stop(ERR_UNAUTHORIZED);
            return Err(StreamFailure::Unauthorized);
        }

        // Refresh peer endpoint cache post-auth (ADR 0024 self-healing address refresh).
        refresh_peer_addr_cache(
            &self.peer_addrs,
            self.relay_disabled_local_only,
            &meta.remote_peer_id,
            &meta.advertised_addrs,
            meta.advertised_relay_url.as_deref(),
        );

        let tx = {
            let guard = self
                .rpc_stream_tx
                .lock()
                .map_err(|_| StreamFailure::Shutdown)?;
            guard.clone()
        };
        let Some(tx) = tx else {
            let _ = send.reset(ERR_SHUTDOWN);
            let _ = recv.stop(ERR_SHUTDOWN);
            return Err(StreamFailure::Shutdown);
        };

        let inbound = InboundRpcStream {
            meta,
            send,
            recv,
            connection: connection.clone(),
        };

        let mut shutdown_rx = self.shutdown_tx.subscribe();
        tokio::select! {
            biased;
            _ = shutdown_rx.changed() => Err(StreamFailure::Shutdown),
            _ = connection.closed() => Err(StreamFailure::StreamAborted(format!(
                "connection closed before /epsilon/rpc/1 stream handoff for '{remote_peer_id}'"
            ))),
            res = tx.send(inbound) => {
                if res.is_ok() {
                    Ok(())
                } else {
                    Err(StreamFailure::Shutdown)
                }
            }
        }
    }
}

impl ProtocolHandler for RpcProtocolHandler {
    async fn accept(&self, connection: Connection) -> Result<(), AcceptError> {
        let Ok(_conn_permit) = self.conn_permits.try_acquire() else {
            connection.close(ERR_PROTOCOL, b"connection limit reached");
            return Ok(());
        };

        if connection.alpn() != EPSILON_RPC_ALPN {
            connection.close(ERR_PROTOCOL, b"unexpected alpn");
            return Ok(());
        }

        let remote_id_str = connection.remote_id().to_string();
        let Ok(remote_peer_id) = PeerId::parse(remote_id_str) else {
            connection.close(ERR_UNAUTHORIZED, b"invalid remote peer id");
            return Ok(());
        };

        let mut shutdown_rx = self.shutdown_tx.subscribe();
        if *shutdown_rx.borrow() {
            connection.close(ERR_SHUTDOWN, b"shutdown");
            return Ok(());
        }

        let _active_guard = ActiveConnGuard::register(
            Arc::clone(&self.active_conns),
            remote_peer_id.clone(),
            connection.clone(),
            EPSILON_RPC_ALPN,
            true,
        );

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
                    .handle_incoming_rpc_stream(&connection, &remote_peer_id, send, recv)
                    .await;
                drop(permit);
                match outcome {
                    Ok(()) => {
                        authenticated_once = true;
                    }
                    Err(StreamFailure::StreamAborted(reason)) => {
                        tracing::debug!(peer = %remote_peer_id, %reason, "/epsilon/rpc/1 stream aborted");
                        break;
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
                        .handle_incoming_rpc_stream(&conn, &peer, send, recv)
                        .await;
                    match outcome {
                        Ok(()) => {}
                        Err(StreamFailure::StreamAborted(reason)) => {
                            tracing::debug!(peer = %peer, %reason, "/epsilon/rpc/1 stream aborted");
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
        Ok(())
    }

    async fn shutdown(&self) {
        let _ = self.shutdown_tx.send(true);
        if let Ok(mut guard) = self.rpc_stream_tx.lock() {
            guard.take();
        }
    }
}

/// Real `iroh 1.7.0` QUIC [`BusTransport`] implementation supporting single-identity
/// multi-scope multiplexing and full-duplex `/epsilon/rpc/1` QUIC streams
/// (`[D39]` `[D42]` `[D43]` `[D50]` `[D66]` `[D67]`, ADR 0016, ADR 0019, ADR 0024).
pub struct IrohBusTransport {
    local_peer_id: PeerId,
    relay_disabled_local_only: bool,
    configured_custom_relay: Option<String>,
    router: Router,
    authorizer: Arc<StdRwLock<MultiScopeAuthorizer>>,
    local_certs: Arc<StdRwLock<LocalCertStore>>,
    clock: Option<Arc<dyn Clock>>,
    peer_addrs: Arc<StdRwLock<BTreeMap<PeerId, EndpointAddr>>>,
    outbound_conns: Arc<StdRwLock<BTreeMap<PeerId, Connection>>>,
    outbound_rpc_conns: Arc<StdRwLock<BTreeMap<PeerId, Connection>>>,
    active_conns: Arc<StdRwLock<ActiveConnectionRegistry>>,
    inbox_tx: Arc<StdMutex<Option<mpsc::Sender<InboundFrame>>>>,
    inbox_rx: AsyncMutex<mpsc::Receiver<InboundFrame>>,
    rpc_stream_tx: Arc<StdMutex<Option<mpsc::Sender<InboundRpcStream>>>>,
    rpc_stream_rx: AsyncMutex<Option<mpsc::Receiver<InboundRpcStream>>>,
    revocation_tx: watch::Sender<u64>,
    shutdown_tx: watch::Sender<bool>,
    is_shutdown: Arc<AtomicBool>,
    handshake_timeout: Duration,
    frame_timeout: Duration,
}

impl fmt::Debug for IrohBusTransport {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("IrohBusTransport")
            .field("local_peer_id", &self.local_peer_id)
            .field("relay_disabled_local_only", &self.relay_disabled_local_only)
            .field("is_shutdown", &self.is_shutdown.load(Ordering::Relaxed))
            .finish()
    }
}

impl IrohBusTransport {
    /// Bind a real `iroh` QUIC endpoint and spawn the `Router` accept loop for [`EPSILON_BUS_ALPN`].
    pub async fn bind(config: IrohBusConfig) -> BusResult<Self> {
        if config.max_inbox_frames == 0 {
            return Err(BusError::InvalidEntry(
                "max_inbox_frames must be greater than 0".to_owned(),
            ));
        }
        if config.max_concurrent_streams == 0 {
            return Err(BusError::InvalidEntry(
                "max_concurrent_streams must be greater than 0".to_owned(),
            ));
        }

        let mut effective_authorizer = config.multi_scope_authorizer.unwrap_or_default();
        if let Some(swarm_authz) = config.authorizer {
            effective_authorizer.register_swarm_authorizer(swarm_authz);
        }

        let relay_disabled_local_only = matches!(config.relay, RelayConfig::DisabledLocalOnly);
        let configured_custom_relay = match &config.relay {
            RelayConfig::Custom(url) => Some(url.to_string()),
            RelayConfig::PublicDefault | RelayConfig::DisabledLocalOnly => None,
        };
        if !relay_disabled_local_only && !effective_authorizer.has_any_authorizer() {
            return Err(BusError::InvalidState(
                "MultiScopeAuthorizer (MeshNodeAuthorizer or JoinCertAuthorizer) is required when relay networking is enabled (ADR 0016/0019)"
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

        let alpns = vec![EPSILON_BUS_ALPN.to_vec(), EPSILON_RPC_ALPN.to_vec()];
        let endpoint = match config.relay {
            RelayConfig::DisabledLocalOnly => Endpoint::builder(presets::Minimal)
                .secret_key(iroh_secret)
                .alpns(alpns)
                .clear_ip_transports()
                .bind_addr((Ipv4Addr::LOCALHOST, 0))
                .map_err(|err| BusError::Io(format!("failed to configure local bind addr: {err}")))?
                .relay_mode(RelayMode::Disabled)
                .portmapper_config(PortmapperConfig::Disabled)
                .net_report_config(NetReportConfig::minimal())
                .bind()
                .await
                .map_err(|err| {
                    BusError::Io(format!("failed to bind local iroh endpoint: {err}"))
                })?,
            RelayConfig::Custom(url) => {
                let relay_url = RelayUrl::from(url);
                Endpoint::builder(presets::Minimal)
                    .secret_key(iroh_secret)
                    .alpns(alpns)
                    .relay_mode(RelayMode::custom([relay_url]))
                    .bind()
                    .await
                    .map_err(|err| {
                        BusError::Io(format!("failed to bind custom-relay iroh endpoint: {err}"))
                    })?
            }
            RelayConfig::PublicDefault => Endpoint::builder(presets::N0)
                .secret_key(iroh_secret)
                .alpns(alpns)
                .relay_mode(RelayMode::Default)
                .bind()
                .await
                .map_err(|err| {
                    BusError::Io(format!("failed to bind public-relay iroh endpoint: {err}"))
                })?,
        };

        let mut swarm_certs = config.local_swarm_certs;
        if let Some(ref cert) = config.local_join_cert {
            swarm_certs
                .entry(cert.claims.swarm_id.clone())
                .or_insert_with(|| cert.clone());
        }
        let local_certs = Arc::new(StdRwLock::new(LocalCertStore {
            node_cert: config.local_node_cert,
            default_join_cert: config.local_join_cert,
            swarm_certs,
        }));

        let authorizer = Arc::new(StdRwLock::new(effective_authorizer));
        let peer_addrs = Arc::new(StdRwLock::new(BTreeMap::new()));
        let active_conns = Arc::new(StdRwLock::new(ActiveConnectionRegistry::default()));
        let (inbox_tx_raw, inbox_rx_raw) = mpsc::channel(config.max_inbox_frames);
        let inbox_tx = Arc::new(StdMutex::new(Some(inbox_tx_raw)));
        let (rpc_stream_tx_raw, rpc_stream_rx_raw) = mpsc::channel(DEFAULT_MAX_RPC_STREAMS);
        let rpc_stream_tx = Arc::new(StdMutex::new(Some(rpc_stream_tx_raw)));
        let (revocation_tx, _revocation_rx) = watch::channel(0u64);
        let (shutdown_tx, _shutdown_rx) = watch::channel(false);

        let bus_handler = BusProtocolHandler {
            authorizer: Arc::clone(&authorizer),
            local_certs: Arc::clone(&local_certs),
            clock: config.clock.clone(),
            active_conns: Arc::clone(&active_conns),
            inbox_tx: Arc::clone(&inbox_tx),
            shutdown_tx: shutdown_tx.clone(),
            conn_permits: Arc::new(Semaphore::new(config.max_concurrent_streams)),
            stream_permits: Arc::new(Semaphore::new(config.max_concurrent_streams)),
            handshake_timeout: config.handshake_timeout,
            frame_timeout: config.frame_timeout,
        };

        let rpc_handler = RpcProtocolHandler {
            endpoint: endpoint.clone(),
            relay_disabled_local_only,
            configured_custom_relay: configured_custom_relay.clone(),
            authorizer: Arc::clone(&authorizer),
            local_certs: Arc::clone(&local_certs),
            peer_addrs: Arc::clone(&peer_addrs),
            active_conns: Arc::clone(&active_conns),
            clock: config.clock.clone(),
            rpc_stream_tx: Arc::clone(&rpc_stream_tx),
            shutdown_tx: shutdown_tx.clone(),
            conn_permits: Arc::new(Semaphore::new(config.max_concurrent_streams)),
            stream_permits: Arc::new(Semaphore::new(config.max_concurrent_streams)),
            handshake_timeout: config.handshake_timeout,
        };

        let router = Router::builder(endpoint)
            .accept(EPSILON_BUS_ALPN, bus_handler)
            .accept(EPSILON_RPC_ALPN, rpc_handler)
            .spawn();

        Ok(Self {
            local_peer_id,
            relay_disabled_local_only,
            configured_custom_relay,
            router,
            authorizer,
            local_certs,
            clock: config.clock,
            peer_addrs,
            outbound_conns: Arc::new(StdRwLock::new(BTreeMap::new())),
            outbound_rpc_conns: Arc::new(StdRwLock::new(BTreeMap::new())),
            active_conns,
            inbox_tx,
            inbox_rx: AsyncMutex::new(inbox_rx_raw),
            rpc_stream_tx,
            rpc_stream_rx: AsyncMutex::new(Some(rpc_stream_rx_raw)),
            revocation_tx,
            shutdown_tx,
            is_shutdown: Arc::new(AtomicBool::new(false)),
            handshake_timeout: config.handshake_timeout,
            frame_timeout: config.frame_timeout,
        })
    }

    /// Return the local `iroh` [`EndpointId`].
    pub fn local_endpoint_id(&self) -> EndpointId {
        self.router.endpoint().id()
    }

    /// Return the local [`EndpointAddr`], always including immediately bound non-unspecified sockets.
    pub fn local_endpoint_addr(&self) -> EndpointAddr {
        let mut addr = self.router.endpoint().addr();
        for sock in self.router.endpoint().bound_sockets() {
            if !sock.ip().is_unspecified() {
                addr = addr.with_ip_addr(sock);
            }
        }
        addr
    }

    /// Return the locally bound UDP socket addresses of the underlying `iroh` endpoint.
    pub fn bound_sockets(&self) -> Vec<SocketAddr> {
        self.router.endpoint().bound_sockets()
    }

    /// Return the active home relay URL advertised by this endpoint, if relays are enabled.
    ///
    /// Falls back to the configured `RelayConfig::Custom(url)` if the live endpoint has not yet
    /// reported a relay URL, and always returns `None` for `RelayConfig::DisabledLocalOnly`.
    pub fn local_relay_url(&self) -> Option<String> {
        if self.relay_disabled_local_only {
            return None;
        }
        self.local_endpoint_addr()
            .relay_urls()
            .next()
            .map(ToString::to_string)
            .or_else(|| self.configured_custom_relay.clone())
    }

    /// Wait up to `timeout` for the `iroh` endpoint to complete home relay & address discovery
    /// (`Endpoint::online()`).
    ///
    /// Returns `true` immediately with zero network I/O when `RelayConfig::DisabledLocalOnly`
    /// is active (`[D8]`), or `true` if `online()` completes within `timeout` (`false` on timeout).
    pub async fn wait_online(&self, timeout: Duration) -> bool {
        if self.relay_disabled_local_only {
            return true;
        }
        tokio::time::timeout(timeout, self.router.endpoint().online())
            .await
            .is_ok()
    }

    /// Register or update a peer's [`EndpointAddr`] for direct/relay dialing.
    pub fn register_peer_addr(&self, addr: EndpointAddr) -> BusResult<PeerId> {
        let peer_id = PeerId::parse(addr.id.to_string()).map_err(BusError::InvalidEntry)?;
        let mut guard = self
            .peer_addrs
            .write()
            .map_err(|_| BusError::InvalidState("peer_addrs lock poisoned".to_owned()))?;
        guard.insert(peer_id.clone(), addr);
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

    /// Return the currently advertised direct IP socket addresses for this local endpoint.
    pub fn current_direct_addrs(&self) -> Vec<String> {
        direct_addrs_from_endpoint(self.router.endpoint())
    }

    /// Return the currently advertised relay URL for this local endpoint, if relays are enabled.
    pub fn current_relay_url(&self) -> Option<String> {
        self.local_relay_url()
    }

    /// Return live QUIC path telemetry for `peer_id` if an active connection is open.
    pub fn peer_telemetry(&self, peer_id: &PeerId) -> Option<PeerConnectionTelemetry> {
        let conn = self
            .active_conns
            .write()
            .ok()?
            .active_conn_for_peer(peer_id)?;
        Some(inspect_connection_telemetry(&conn))
    }

    /// Subscribe to monotonic revocation epoch updates bumped whenever `revoke_mesh_peer`,
    /// `revoke_mesh_cert`, `sync_mesh_revocations`, or `set_mesh_authorizer` runs (`SEC-07`).
    pub fn subscribe_revocations(&self) -> watch::Receiver<u64> {
        self.revocation_tx.subscribe()
    }

    /// Take ownership of the bounded inbound `/epsilon/rpc/1` stream receiver channel.
    ///
    /// Returns `None` if the receiver was already taken or is currently locked by
    /// [`Self::accept_rpc_stream`].
    pub fn take_rpc_stream_rx(&self) -> Option<mpsc::Receiver<InboundRpcStream>> {
        self.rpc_stream_rx.try_lock().ok()?.take()
    }

    /// Accept the next mutually authenticated inbound `/epsilon/rpc/1` bidirectional stream.
    ///
    /// Returns `None` once the transport shuts down or if [`Self::take_rpc_stream_rx`] took
    /// ownership of the receiver.
    pub async fn accept_rpc_stream(&self) -> Option<InboundRpcStream> {
        let mut guard = self.rpc_stream_rx.lock().await;
        match guard.as_mut() {
            Some(rx) => rx.recv().await,
            None => None,
        }
    }

    /// Dial or reuse a warm `/epsilon/rpc/1` QUIC connection to `target_peer`, complete the
    /// mutual zero-trust stream handshake, refresh peer endpoint addresses post-auth, and
    /// evict zombie connections with a single automatic retry on transport failure (ADR 0024).
    pub async fn open_rpc_stream(&self, target_peer: &PeerId) -> BusResult<OutboundRpcStream> {
        if self.is_shutdown.load(Ordering::SeqCst) {
            return Err(BusError::InvalidState(
                "iroh bus transport is shut down".to_owned(),
            ));
        }
        PeerId::parse(target_peer.as_str()).map_err(BusError::InvalidEntry)?;
        let expected_id = EndpointId::from_str(target_peer.as_str()).map_err(|err| {
            BusError::InvalidEntry(format!(
                "invalid iroh EndpointId peer '{target_peer}': {err}"
            ))
        })?;

        let local_cert = {
            let guard = self
                .local_certs
                .read()
                .map_err(|_| BusError::InvalidState("local_certs lock poisoned".to_owned()))?;
            guard.node_cert.clone().ok_or_else(|| {
                BusError::InvalidState(
                    "local node certificate is not configured for /epsilon/rpc/1 stream".to_owned(),
                )
            })?
        };
        let mesh_authorizer = {
            let guard = self
                .authorizer
                .read()
                .map_err(|_| BusError::InvalidState("authorizer lock poisoned".to_owned()))?;
            guard.mesh_authorizer().cloned().ok_or_else(|| {
                BusError::InvalidState(
                    "MeshNodeAuthorizer is not configured for /epsilon/rpc/1 stream (fail-closed)"
                        .to_owned(),
                )
            })?
        };
        if mesh_authorizer.is_peer_revoked(target_peer) {
            return Err(BusError::Unauthorized(format!(
                "cannot open /epsilon/rpc/1 stream to revoked peer '{target_peer}'"
            )));
        }

        // First attempt: reuse warm cached `/epsilon/rpc/1` connection if one exists;
        // if that cached connection is a zombie and fails on transport I/O, evict and retry once.
        if let Some(cached) = self.cached_outbound_rpc_conn(target_peer) {
            match self
                .open_rpc_stream_on_conn(target_peer, cached.clone(), &local_cert, &mesh_authorizer)
                .await
            {
                Ok(stream) => return Ok(stream),
                Err(err @ (BusError::Io(_) | BusError::Transport(_))) => {
                    tracing::debug!(
                        peer = %target_peer,
                        error = %err,
                        "evicting stale cached /epsilon/rpc/1 connection and retrying once"
                    );
                    self.evict_outbound_rpc_conn_if_same(
                        target_peer,
                        &cached,
                        ERR_SHUTDOWN,
                        b"stale rpc connection",
                    );
                }
                Err(err) => {
                    let close_code = if matches!(err, BusError::Unauthorized(_)) {
                        ERR_UNAUTHORIZED
                    } else {
                        ERR_PROTOCOL
                    };
                    self.evict_outbound_rpc_conn_if_same(
                        target_peer,
                        &cached,
                        close_code,
                        b"rpc handshake failed",
                    );
                    return Err(err);
                }
            }
        }

        let target_addr = self.resolve_peer_addr(target_peer, expected_id)?;
        let conn = self
            .dial_rpc_peer(target_peer, expected_id, target_addr)
            .await?;
        match self
            .open_rpc_stream_on_conn(target_peer, conn.clone(), &local_cert, &mesh_authorizer)
            .await
        {
            Ok(stream) => Ok(stream),
            Err(err) => {
                let close_code = if matches!(err, BusError::Unauthorized(_)) {
                    ERR_UNAUTHORIZED
                } else {
                    ERR_PROTOCOL
                };
                self.evict_outbound_rpc_conn_if_same(
                    target_peer,
                    &conn,
                    close_code,
                    b"rpc handshake failed",
                );
                Err(err)
            }
        }
    }

    async fn open_rpc_stream_on_conn(
        &self,
        target_peer: &PeerId,
        conn: Connection,
        local_cert: &SignedNodeCert,
        mesh_authorizer: &MeshNodeAuthorizer,
    ) -> BusResult<OutboundRpcStream> {
        let (mut send, mut recv) = tokio::time::timeout(self.handshake_timeout, conn.open_bi())
            .await
            .map_err(|_| {
                BusError::Io(format!(
                    "timed out opening /epsilon/rpc/1 bidirectional stream to '{target_peer}'"
                ))
            })?
            .map_err(|err| {
                BusError::Io(format!(
                    "failed to open /epsilon/rpc/1 bidirectional stream to '{target_peer}': {err}"
                ))
            })?;

        let now_ms = current_time_ms(self.clock.as_deref());
        let advertised_addrs = self.current_direct_addrs();
        let advertised_relay_url = self.current_relay_url();

        let (meta, server_cert) = perform_rpc_stream_client_handshake_inner(
            &conn,
            &mut send,
            &mut recv,
            local_cert,
            mesh_authorizer,
            RPC_PROTOCOL_VERSION_MIN,
            RPC_PROTOCOL_VERSION_CURRENT,
            default_daemon_version(),
            default_rpc_capabilities(),
            advertised_addrs,
            advertised_relay_url,
            now_ms,
            self.handshake_timeout,
        )
        .await?;

        // Track verified server cert BEFORE linearization re-check against live authorizer.
        if let Ok(mut reg) = self.active_conns.write() {
            reg.register(
                target_peer.clone(),
                conn.clone(),
                EPSILON_RPC_ALPN,
                true,
                Some(server_cert.clone()),
            );
        }
        let still_authorized = self
            .authorizer
            .read()
            .ok()
            .and_then(|guard| {
                let live_now = current_time_ms(self.clock.as_deref());
                guard.mesh_authorizer().map(|authz| {
                    authz
                        .authorize(&server_cert, target_peer, live_now, &Ed25519Verifier)
                        .is_ok()
                })
            })
            .unwrap_or(false);
        if !still_authorized {
            let _ = send.reset(ERR_UNAUTHORIZED);
            let _ = recv.stop(ERR_UNAUTHORIZED);
            conn.close(ERR_UNAUTHORIZED, b"revoked");
            return Err(BusError::Unauthorized(format!(
                "peer '{target_peer}' was revoked during /epsilon/rpc/1 handshake"
            )));
        }

        // Refresh cached EndpointAddr from authenticated peer's advertised addrs (ADR 0024).
        refresh_peer_addr_cache(
            &self.peer_addrs,
            self.relay_disabled_local_only,
            &meta.remote_peer_id,
            &meta.advertised_addrs,
            meta.advertised_relay_url.as_deref(),
        );

        Ok(OutboundRpcStream {
            meta,
            send,
            recv,
            connection: conn,
        })
    }

    /// Remove a previously registered peer address and close any cached outbound connections.
    pub fn remove_peer_addr(&self, peer: &PeerId) {
        if let Ok(mut guard) = self.peer_addrs.write() {
            guard.remove(peer);
        }
        self.evict_outbound_conn(peer, ERR_SHUTDOWN, b"peer removed");
        self.evict_outbound_rpc_conn(peer, ERR_SHUTDOWN, b"peer removed");
    }

    /// Set or replace the live [`MeshNodeAuthorizer`] used for `StreamScope::MeshControl` and
    /// `/epsilon/rpc/1` streams, bumping the revocation epoch and closing any newly-unauthorized
    /// inbound and outbound QUIC connections immediately (`SEC-07`).
    pub fn set_mesh_authorizer(&self, authz: Option<MeshNodeAuthorizer>) -> BusResult<()> {
        let mut guard = self
            .authorizer
            .write()
            .map_err(|_| BusError::InvalidState("authorizer lock poisoned".to_owned()))?;
        guard.set_mesh_authorizer(authz);
        let mesh_snapshot = guard.mesh_authorizer().cloned();
        drop(guard);
        self.bump_revocation_epoch();
        self.enforce_mesh_revocation_kill_switch(mesh_snapshot.as_ref(), None);
        Ok(())
    }

    /// Register or replace a per-swarm [`JoinCertAuthorizer`] on this live transport.
    pub fn register_swarm_authorizer(&self, authz: JoinCertAuthorizer) -> BusResult<()> {
        let mut guard = self
            .authorizer
            .write()
            .map_err(|_| BusError::InvalidState("authorizer lock poisoned".to_owned()))?;
        guard.register_swarm_authorizer(authz);
        Ok(())
    }

    /// Remove a registered per-swarm [`JoinCertAuthorizer`] and close cached outbound connections.
    pub fn remove_swarm_authorizer(
        &self,
        swarm_id: &SwarmId,
    ) -> BusResult<Option<JoinCertAuthorizer>> {
        let mut guard = self
            .authorizer
            .write()
            .map_err(|_| BusError::InvalidState("authorizer lock poisoned".to_owned()))?;
        let removed = guard.remove_swarm_authorizer(swarm_id);
        drop(guard);
        if removed.is_some() {
            self.close_all_outbound_conns(ERR_UNAUTHORIZED, b"swarm authorizer removed");
        }
        Ok(removed)
    }

    /// Replace the local peer's presented Personal Mesh [`SignedNodeCert`].
    pub fn update_local_node_cert(&self, cert: Option<SignedNodeCert>) -> BusResult<()> {
        let mut guard = self
            .local_certs
            .write()
            .map_err(|_| BusError::InvalidState("local_certs lock poisoned".to_owned()))?;
        guard.node_cert = cert;
        Ok(())
    }

    /// Register or rotate a local [`SignedJoinCert`] for `swarm_id`.
    pub fn register_local_swarm_cert(
        &self,
        swarm_id: SwarmId,
        cert: SignedJoinCert,
    ) -> BusResult<()> {
        let mut guard = self
            .local_certs
            .write()
            .map_err(|_| BusError::InvalidState("local_certs lock poisoned".to_owned()))?;
        guard.swarm_certs.insert(swarm_id, cert);
        Ok(())
    }

    /// Replace the local peer's default [`SignedJoinCert`] (backwards-compatible ADR 0016 API).
    pub fn update_local_join_cert(&self, cert: Option<SignedJoinCert>) -> BusResult<()> {
        let mut guard = self
            .local_certs
            .write()
            .map_err(|_| BusError::InvalidState("local_certs lock poisoned".to_owned()))?;
        if let Some(prev_swarm_id) = guard
            .default_join_cert
            .as_ref()
            .map(|c| c.claims.swarm_id.clone())
        {
            guard.swarm_certs.remove(&prev_swarm_id);
        }
        if let Some(ref next) = cert {
            guard
                .swarm_certs
                .insert(next.claims.swarm_id.clone(), next.clone());
        }
        guard.default_join_cert = cert;
        Ok(())
    }

    /// Revoke a Personal Mesh certificate ID on this transport's live [`MeshNodeAuthorizer`],
    /// bump the revocation watch epoch, and immediately close all newly-unauthorized active
    /// inbound and outbound QUIC connections (including depth-1 delegated children, `SEC-07`).
    pub fn revoke_mesh_cert(&self, cert_id: impl Into<String>) -> BusResult<()> {
        let mut guard = self
            .authorizer
            .write()
            .map_err(|_| BusError::InvalidState("authorizer lock poisoned".to_owned()))?;
        guard.revoke_mesh_cert(cert_id)?;
        let mesh_snapshot = guard.mesh_authorizer().cloned();
        drop(guard);
        self.bump_revocation_epoch();
        self.enforce_mesh_revocation_kill_switch(mesh_snapshot.as_ref(), None);
        Ok(())
    }

    /// Revoke a Personal Mesh peer ID on this transport's live [`MeshNodeAuthorizer`], bump
    /// the revocation watch epoch, evict its peer address, and immediately close all matching
    /// and cascading depth-1 delegated inbound and outbound QUIC connections (`SEC-07`).
    pub fn revoke_mesh_peer(&self, peer_id: PeerId) -> BusResult<()> {
        let mut guard = self
            .authorizer
            .write()
            .map_err(|_| BusError::InvalidState("authorizer lock poisoned".to_owned()))?;
        guard.revoke_mesh_peer(peer_id.clone())?;
        let mesh_snapshot = guard.mesh_authorizer().cloned();
        drop(guard);
        self.bump_revocation_epoch();
        // Close with ERR_UNAUTHORIZED ("revoked") BEFORE removing peer_addr so outbound
        // connections get ERR_UNAUTHORIZED instead of ERR_SHUTDOWN.
        self.enforce_mesh_revocation_kill_switch(mesh_snapshot.as_ref(), Some(&peer_id));
        if let Ok(mut addr_guard) = self.peer_addrs.write() {
            addr_guard.remove(&peer_id);
        }
        Ok(())
    }

    /// Sync peer and certificate revocations onto this transport's live [`MeshNodeAuthorizer`],
    /// bump the revocation watch epoch, and immediately close all newly-unauthorized inbound
    /// and outbound QUIC connections (including depth-1 delegated children, `SEC-07`).
    pub fn sync_mesh_revocations(
        &self,
        revoked_cert_ids: impl IntoIterator<Item = String>,
        revoked_peers: impl IntoIterator<Item = PeerId>,
    ) -> BusResult<()> {
        let peers_vec: Vec<PeerId> = revoked_peers.into_iter().collect();
        let mut guard = self
            .authorizer
            .write()
            .map_err(|_| BusError::InvalidState("authorizer lock poisoned".to_owned()))?;
        let Some(mesh_authz) = guard.mesh_authorizer_mut() else {
            return Err(BusError::InvalidState(
                "cannot sync mesh revocations: no MeshNodeAuthorizer configured".to_owned(),
            ));
        };
        mesh_authz.revoke_certs(revoked_cert_ids);
        mesh_authz.revoke_peers(peers_vec.iter().cloned());
        let mesh_snapshot = guard.mesh_authorizer().cloned();
        drop(guard);
        self.bump_revocation_epoch();
        self.enforce_mesh_revocation_kill_switch(mesh_snapshot.as_ref(), None);
        if let Ok(mut addr_guard) = self.peer_addrs.write() {
            for peer_id in &peers_vec {
                addr_guard.remove(peer_id);
            }
        }
        Ok(())
    }

    fn bump_revocation_epoch(&self) {
        self.revocation_tx.send_modify(|epoch| {
            *epoch = epoch.saturating_add(1);
        });
    }

    fn enforce_mesh_revocation_kill_switch(
        &self,
        mesh_authz: Option<&MeshNodeAuthorizer>,
        revoked_peer_hint: Option<&PeerId>,
    ) {
        let now_ms = current_time_ms(self.clock.as_deref());
        if let Ok(mut reg) = self.active_conns.write() {
            reg.enforce_mesh_revocation(
                mesh_authz,
                now_ms,
                revoked_peer_hint,
                ERR_UNAUTHORIZED,
                b"revoked",
            );
        }
        self.prune_closed_outbound_conns();
    }

    /// Revoke a `cert_id` on this transport's registered swarm [`JoinCertAuthorizer`]s and close
    /// cached outbound connections so future streams re-authenticate immediately (ADR 0016 API).
    pub fn revoke_cert(&self, cert_id: impl Into<String>) -> BusResult<()> {
        let cert_id = cert_id.into();
        let mut guard = self
            .authorizer
            .write()
            .map_err(|_| BusError::InvalidState("authorizer lock poisoned".to_owned()))?;
        let swarm_ids: Vec<SwarmId> = guard.swarm_authorizers().keys().cloned().collect();
        if swarm_ids.is_empty() {
            return Err(BusError::InvalidState(
                "cannot revoke cert: no JoinCertAuthorizer configured".to_owned(),
            ));
        }
        for swarm_id in swarm_ids {
            guard.revoke_swarm_cert(&swarm_id, cert_id.clone())?;
        }
        drop(guard);
        self.close_all_outbound_conns(ERR_UNAUTHORIZED, b"cert revoked");
        Ok(())
    }

    /// Propagate certificate revocations for `swarm_id` into this transport's matching
    /// swarm authorizer.
    pub fn sync_swarm_revocations(
        &self,
        swarm_id: &SwarmId,
        revoked_cert_ids: impl IntoIterator<Item = String>,
    ) -> BusResult<()> {
        let mut guard = self
            .authorizer
            .write()
            .map_err(|_| BusError::InvalidState("authorizer lock poisoned".to_owned()))?;
        let Some(authz) = guard.swarm_authorizer_mut(swarm_id) else {
            return Err(BusError::InvalidState(format!(
                "cannot sync revocations: no JoinCertAuthorizer configured for swarm '{swarm_id}'"
            )));
        };
        let before = authz.revoked_cert_ids().len();
        authz.revoke_certs(revoked_cert_ids);
        let changed = authz.revoked_cert_ids().len() != before;
        drop(guard);
        if changed {
            self.close_all_outbound_conns(ERR_UNAUTHORIZED, b"cert revoked");
        }
        Ok(())
    }

    /// Send a bounded application frame authenticated under an explicit [`StreamScope`]
    /// (`MeshControl` or `Swarm { swarm_id, project }`) (`[D66]`, ADR 0019).
    pub async fn send_scoped_frame(
        &self,
        peer: &PeerId,
        alpn: &str,
        scope: StreamScope,
        payload: &[u8],
    ) -> BusResult<()> {
        validate_scope_alpn_binding(&scope, alpn)?;
        self.send_frame_inner(peer, alpn, Some(scope), payload)
            .await
    }

    /// Gracefully shut down the `iroh` router, close all active connections, and signal EOF to
    /// any pending [`BusTransport::recv_frame`] and [`Self::accept_rpc_stream`] callers. Idempotent.
    pub async fn shutdown(&self) -> BusResult<()> {
        self.is_shutdown.store(true, Ordering::SeqCst);
        let _ = self.shutdown_tx.send(true);
        if let Ok(mut guard) = self.inbox_tx.lock() {
            guard.take();
        }
        if let Ok(mut guard) = self.rpc_stream_tx.lock() {
            guard.take();
        }
        self.close_all_tracked_and_outbound_conns(ERR_SHUTDOWN, b"shutdown");
        self.router
            .shutdown()
            .await
            .map_err(|err| BusError::Io(format!("iroh router shutdown failed: {err}")))
    }

    async fn send_frame_inner(
        &self,
        peer: &PeerId,
        alpn: &str,
        scope: Option<StreamScope>,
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

        let target_addr = self.resolve_peer_addr(peer, expected_id)?;
        let (conn, send, recv) = self
            .open_stream_for_peer(peer, expected_id, target_addr)
            .await?;
        let mut stream = StreamCancelGuard::new(send, recv);

        // Step 1: Build ClientHello for the selected StreamScope.
        let client_hello = {
            let guard = self
                .local_certs
                .read()
                .map_err(|_| BusError::InvalidState("local_certs lock poisoned".to_owned()))?;
            match &scope {
                Some(StreamScope::MeshControl) => ClientHello {
                    scope: Some(StreamScope::MeshControl),
                    join_cert: None,
                    node_cert: guard.node_cert.clone(),
                },
                Some(StreamScope::Swarm { swarm_id, project }) => ClientHello {
                    scope: Some(StreamScope::Swarm {
                        swarm_id: swarm_id.clone(),
                        project: project.clone(),
                    }),
                    join_cert: guard.join_cert_for_swarm(swarm_id),
                    node_cert: None,
                },
                None => ClientHello {
                    scope: None,
                    join_cert: None,
                    node_cert: None,
                },
            }
        };

        match tokio::time::timeout(
            self.handshake_timeout,
            write_handshake_msg(stream.send_mut(), &client_hello),
        )
        .await
        {
            Ok(Ok(())) => {}
            Err(_) => {
                stream.reset_and_disarm(ERR_STREAM_TIMEOUT);
                self.evict_outbound_conn_if_closed(peer, &conn);
                return Err(BusError::Io(format!(
                    "handshake write timed out to '{peer}'"
                )));
            }
            Ok(Err(WireWriteError::Local(err))) => {
                stream.reset_and_disarm(ERR_STREAM_TIMEOUT);
                return Err(err);
            }
            Ok(Err(WireWriteError::Stopped(_))) if conn.close_reason().is_none() => {
                stream.reset_and_disarm(ERR_STREAM_TIMEOUT);
                return Err(BusError::Io(format!(
                    "handshake stream stopped by peer '{peer}'"
                )));
            }
            Ok(Err(err)) => {
                stream.disarm();
                self.evict_outbound_conn_if_same(
                    peer,
                    &conn,
                    ERR_PROTOCOL,
                    b"handshake write failed",
                );
                return Err(err.into_bus_error());
            }
        }

        // Step 2: Receive ServerHello and verify mutual authorization BEFORE sending any frame.
        let server_hello: ServerHello = match tokio::time::timeout(
            self.handshake_timeout,
            read_handshake_msg(stream.recv_mut()),
        )
        .await
        {
            Ok(Ok(hello)) => hello,
            Ok(Err(err)) => {
                stream.disarm();
                self.evict_outbound_conn_if_same(
                    peer,
                    &conn,
                    ERR_UNAUTHORIZED,
                    b"handshake failed",
                );
                return Err(BusError::InvalidState(format!(
                    "peer '{peer}' rejected or closed handshake: {}",
                    err.into_bus_error()
                )));
            }
            Err(_) => {
                // Per-stream handshake backpressure/timeout: reset only this stream unless the
                // shared pooled connection itself has already closed.
                stream.reset_and_disarm(ERR_STREAM_TIMEOUT);
                self.evict_outbound_conn_if_closed(peer, &conn);
                return Err(BusError::Io(format!(
                    "handshake response timed out from '{peer}'"
                )));
            }
        };

        match server_hello {
            ServerHello::Rejected { reason } => {
                stream.disarm();
                self.evict_outbound_conn_if_same(peer, &conn, ERR_UNAUTHORIZED, b"rejected");
                return Err(BusError::InvalidState(format!(
                    "peer '{peer}' rejected certificate: {reason}"
                )));
            }
            ServerHello::Accepted {
                join_cert,
                node_cert,
            } => {
                if let Err(err) = self.verify_server_certs(
                    peer,
                    scope.as_ref(),
                    join_cert.as_deref(),
                    node_cert.as_deref(),
                ) {
                    stream.disarm();
                    self.evict_outbound_conn_if_same(
                        peer,
                        &conn,
                        ERR_UNAUTHORIZED,
                        b"server unauthorized",
                    );
                    return Err(err);
                }
                if matches!(scope, Some(StreamScope::MeshControl))
                    && let Some(cert) = node_cert.as_deref()
                    && let Ok(mut reg) = self.active_conns.write()
                {
                    reg.register(
                        peer.clone(),
                        conn.clone(),
                        EPSILON_BUS_ALPN,
                        true,
                        Some(cert.clone()),
                    );
                }
            }
        }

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
                self.evict_outbound_conn_if_closed(peer, &conn);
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
                stream.disarm();
                self.evict_outbound_conn_if_same(peer, &conn, ERR_PROTOCOL, b"frame write failed");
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
                // Genuine peer rejection or ACK wire-protocol error: evict the pooled connection.
                stream.disarm();
                self.evict_outbound_conn_if_same(peer, &conn, ERR_PROTOCOL, b"frame rejected");
                Err(BusError::InvalidState(format!(
                    "peer '{peer}' rejected application frame"
                )))
            }
            Ok(Err(ReadExactError::ReadError(ReadError::Reset(_))))
                if conn.close_reason().is_none() =>
            {
                // Peer reset only this stream while the shared QUIC connection stays healthy.
                stream.reset_and_disarm(ERR_STREAM_TIMEOUT);
                Err(BusError::Io(format!(
                    "stream reset while waiting for frame ack from '{peer}'"
                )))
            }
            Ok(Err(err)) => {
                // Genuine connection loss (`ConnectionLost` / `conn.close_reason().is_some()`) or
                // wire protocol violation (`FinishedEarly` without an ACK byte).
                stream.disarm();
                self.evict_outbound_conn_if_same(peer, &conn, ERR_PROTOCOL, b"ack read failed");
                Err(BusError::Io(format!(
                    "failed to read frame ack from '{peer}': {err}"
                )))
            }
            Err(_) => {
                // Per-stream ACK timeout (e.g. inbound permit/inbox backpressure on remote peer):
                // reset ONLY this stream so healthy sibling multiplexed streams on the shared
                // pooled QUIC connection are not aborted. Evict only if the connection itself closed.
                stream.reset_and_disarm(ERR_STREAM_TIMEOUT);
                self.evict_outbound_conn_if_closed(peer, &conn);
                Err(BusError::Io(format!(
                    "timed out waiting for frame ack from '{peer}'"
                )))
            }
        }
    }

    fn infer_default_scope(&self, alpn: &str) -> BusResult<Option<StreamScope>> {
        if matches!(alpn, ALPN_MESH_CTRL | ALPN_DISPATCH | ALPN_RPC_PROXY) {
            return Ok(Some(StreamScope::MeshControl));
        }
        let certs = self
            .local_certs
            .read()
            .map_err(|_| BusError::InvalidState("local_certs lock poisoned".to_owned()))?;
        if let Some(ref cert) = certs.default_join_cert {
            return Ok(Some(StreamScope::Swarm {
                swarm_id: cert.claims.swarm_id.clone(),
                project: cert.claims.project.clone(),
            }));
        }
        if certs.swarm_certs.len() == 1
            && let Some(cert) = certs.swarm_certs.values().next()
        {
            return Ok(Some(StreamScope::Swarm {
                swarm_id: cert.claims.swarm_id.clone(),
                project: cert.claims.project.clone(),
            }));
        }
        if certs.node_cert.is_some()
            && !matches!(alpn, ALPN_SWARM_SYNC | ALPN_FILE_TRANSFER | ALPN_RENDEZVOUS)
        {
            return Ok(Some(StreamScope::MeshControl));
        }
        drop(certs);

        let authz = self
            .authorizer
            .read()
            .map_err(|_| BusError::InvalidState("authorizer lock poisoned".to_owned()))?;
        if authz.swarm_authorizers().len() == 1
            && let Some(swarm_authz) = authz.swarm_authorizers().values().next()
        {
            return Ok(Some(StreamScope::Swarm {
                swarm_id: swarm_authz.swarm_id().clone(),
                project: swarm_authz.project().cloned(),
            }));
        }
        if authz.mesh_authorizer().is_some()
            && !matches!(alpn, ALPN_SWARM_SYNC | ALPN_FILE_TRANSFER | ALPN_RENDEZVOUS)
        {
            return Ok(Some(StreamScope::MeshControl));
        }
        Ok(None)
    }

    fn resolve_peer_addr(&self, peer: &PeerId, expected_id: EndpointId) -> BusResult<EndpointAddr> {
        let guard = self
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
        if self.relay_disabled_local_only {
            return Err(BusError::NotFound(format!(
                "no registered EndpointAddr for local-only peer '{peer}'"
            )));
        }
        Ok(EndpointAddr::new(expected_id))
    }

    fn cached_outbound_conn(&self, peer: &PeerId) -> Option<Connection> {
        let guard = self.outbound_conns.read().ok()?;
        let conn = guard.get(peer)?;
        if conn.close_reason().is_none() {
            Some(conn.clone())
        } else {
            None
        }
    }

    fn cache_outbound_conn(&self, peer: PeerId, conn: Connection) {
        if let Ok(mut guard) = self.outbound_conns.write() {
            guard.insert(peer, conn);
        }
    }

    fn evict_outbound_conn(&self, peer: &PeerId, code: VarInt, reason: &[u8]) {
        let removed = self
            .outbound_conns
            .write()
            .ok()
            .and_then(|mut guard| guard.remove(peer));
        if let Some(conn) = removed {
            if let Ok(mut reg) = self.active_conns.write() {
                reg.unregister(peer, conn.stable_id());
            }
            conn.close(code, reason);
        }
    }

    fn evict_outbound_conn_if_closed(&self, peer: &PeerId, conn: &Connection) {
        if conn.close_reason().is_some() {
            let stable_id = conn.stable_id();
            if let Ok(mut guard) = self.outbound_conns.write()
                && guard.get(peer).is_some_and(|c| c.stable_id() == stable_id)
            {
                guard.remove(peer);
            }
            if let Ok(mut reg) = self.active_conns.write() {
                reg.unregister(peer, stable_id);
            }
        }
    }

    fn evict_outbound_conn_if_same(
        &self,
        peer: &PeerId,
        conn: &Connection,
        code: VarInt,
        reason: &[u8],
    ) {
        let stable_id = conn.stable_id();
        let removed = self.outbound_conns.write().ok().and_then(|mut guard| {
            if guard.get(peer).is_some_and(|c| c.stable_id() == stable_id) {
                guard.remove(peer)
            } else {
                None
            }
        });
        if let Ok(mut reg) = self.active_conns.write() {
            reg.unregister(peer, stable_id);
        }
        if let Some(removed_conn) = removed {
            removed_conn.close(code, reason);
        } else {
            conn.close(code, reason);
        }
    }

    fn cached_outbound_rpc_conn(&self, peer: &PeerId) -> Option<Connection> {
        let guard = self.outbound_rpc_conns.read().ok()?;
        let conn = guard.get(peer)?;
        if conn.close_reason().is_none() {
            Some(conn.clone())
        } else {
            None
        }
    }

    fn cache_outbound_rpc_conn(&self, peer: PeerId, conn: Connection) {
        if let Ok(mut guard) = self.outbound_rpc_conns.write() {
            guard.insert(peer, conn);
        }
    }

    fn evict_outbound_rpc_conn(&self, peer: &PeerId, code: VarInt, reason: &[u8]) {
        let removed = self
            .outbound_rpc_conns
            .write()
            .ok()
            .and_then(|mut guard| guard.remove(peer));
        if let Some(conn) = removed {
            if let Ok(mut reg) = self.active_conns.write() {
                reg.unregister(peer, conn.stable_id());
            }
            conn.close(code, reason);
        }
    }

    fn evict_outbound_rpc_conn_if_same(
        &self,
        peer: &PeerId,
        conn: &Connection,
        code: VarInt,
        reason: &[u8],
    ) {
        let stable_id = conn.stable_id();
        let removed = self.outbound_rpc_conns.write().ok().and_then(|mut guard| {
            if guard.get(peer).is_some_and(|c| c.stable_id() == stable_id) {
                guard.remove(peer)
            } else {
                None
            }
        });
        if let Ok(mut reg) = self.active_conns.write() {
            reg.unregister(peer, stable_id);
        }
        if let Some(removed_conn) = removed {
            removed_conn.close(code, reason);
        } else {
            conn.close(code, reason);
        }
    }

    fn prune_closed_outbound_conns(&self) {
        if let Ok(mut guard) = self.outbound_conns.write() {
            guard.retain(|_, conn| conn.close_reason().is_none());
        }
        if let Ok(mut guard) = self.outbound_rpc_conns.write() {
            guard.retain(|_, conn| conn.close_reason().is_none());
        }
    }

    fn close_all_outbound_conns(&self, code: VarInt, reason: &[u8]) {
        let conns: Vec<Connection> = self
            .outbound_conns
            .write()
            .ok()
            .map(|mut guard| std::mem::take(&mut *guard).into_values().collect())
            .unwrap_or_default();
        for conn in conns {
            conn.close(code, reason);
        }
    }

    fn close_all_tracked_and_outbound_conns(&self, code: VarInt, reason: &[u8]) {
        if let Ok(mut reg) = self.active_conns.write() {
            reg.close_all(code, reason);
        }
        self.close_all_outbound_conns(code, reason);
        let rpc_conns: Vec<Connection> = self
            .outbound_rpc_conns
            .write()
            .ok()
            .map(|mut guard| std::mem::take(&mut *guard).into_values().collect())
            .unwrap_or_default();
        for conn in rpc_conns {
            conn.close(code, reason);
        }
    }

    async fn dial_peer(
        &self,
        peer: &PeerId,
        expected_id: EndpointId,
        target_addr: EndpointAddr,
    ) -> BusResult<Connection> {
        let conn = tokio::time::timeout(
            self.handshake_timeout,
            self.router
                .endpoint()
                .connect(target_addr, EPSILON_BUS_ALPN),
        )
        .await
        .map_err(|_| BusError::Io(format!("timed out connecting to iroh peer '{peer}'")))?
        .map_err(|err| BusError::Io(format!("failed to connect to iroh peer '{peer}': {err}")))?;

        if conn.remote_id() != expected_id {
            conn.close(ERR_UNAUTHORIZED, b"peer id mismatch");
            return Err(BusError::InvalidState(format!(
                "TLS authenticated remote id '{}' does not match target peer '{peer}'",
                conn.remote_id()
            )));
        }

        if let Ok(mut reg) = self.active_conns.write() {
            reg.register(peer.clone(), conn.clone(), EPSILON_BUS_ALPN, false, None);
        }
        self.cache_outbound_conn(peer.clone(), conn.clone());
        Ok(conn)
    }

    async fn dial_rpc_peer(
        &self,
        peer: &PeerId,
        expected_id: EndpointId,
        target_addr: EndpointAddr,
    ) -> BusResult<Connection> {
        let conn = tokio::time::timeout(
            self.handshake_timeout,
            self.router
                .endpoint()
                .connect(target_addr, EPSILON_RPC_ALPN),
        )
        .await
        .map_err(|_| {
            BusError::Io(format!(
                "timed out connecting to /epsilon/rpc/1 peer '{peer}'"
            ))
        })?
        .map_err(|err| {
            BusError::Io(format!(
                "failed to connect to /epsilon/rpc/1 peer '{peer}': {err}"
            ))
        })?;

        if conn.remote_id() != expected_id {
            conn.close(ERR_UNAUTHORIZED, b"peer id mismatch");
            return Err(BusError::InvalidState(format!(
                "TLS authenticated remote id '{}' does not match target peer '{peer}'",
                conn.remote_id()
            )));
        }

        if let Ok(mut reg) = self.active_conns.write() {
            reg.register(peer.clone(), conn.clone(), EPSILON_RPC_ALPN, true, None);
        }
        self.cache_outbound_rpc_conn(peer.clone(), conn.clone());
        Ok(conn)
    }

    async fn open_stream_for_peer(
        &self,
        peer: &PeerId,
        expected_id: EndpointId,
        target_addr: EndpointAddr,
    ) -> BusResult<(Connection, SendStream, RecvStream)> {
        if let Some(cached) = self.cached_outbound_conn(peer) {
            match tokio::time::timeout(self.handshake_timeout, cached.open_bi()).await {
                Ok(Ok((send, recv))) => return Ok((cached, send, recv)),
                Ok(Err(_)) => {
                    self.evict_outbound_conn_if_same(
                        peer,
                        &cached,
                        ERR_SHUTDOWN,
                        b"stale connection",
                    );
                }
                Err(_) => {
                    if cached.close_reason().is_some() {
                        self.evict_outbound_conn_if_closed(peer, &cached);
                    } else {
                        return Err(BusError::Io(format!(
                            "timed out opening bidirectional stream to '{peer}'"
                        )));
                    }
                }
            }
        }

        let conn = self.dial_peer(peer, expected_id, target_addr).await?;
        let (send, recv) = tokio::time::timeout(self.handshake_timeout, conn.open_bi())
            .await
            .map_err(|_| {
                BusError::Io(format!(
                    "timed out opening bidirectional stream to '{peer}'"
                ))
            })?
            .map_err(|err| {
                self.evict_outbound_conn_if_same(peer, &conn, ERR_PROTOCOL, b"open_bi failed");
                BusError::Io(format!(
                    "failed to open bidirectional stream to '{peer}': {err}"
                ))
            })?;
        Ok((conn, send, recv))
    }

    fn verify_server_certs(
        &self,
        peer: &PeerId,
        scope: Option<&StreamScope>,
        server_join_cert: Option<&SignedJoinCert>,
        server_node_cert: Option<&SignedNodeCert>,
    ) -> BusResult<()> {
        let guard = self
            .authorizer
            .read()
            .map_err(|_| BusError::InvalidState("authorizer lock poisoned".to_owned()))?;
        if !guard.has_any_authorizer() {
            return Err(BusError::InvalidState(
                "peer authorizer is not configured (fail-closed)".to_owned(),
            ));
        }
        let now_ms = current_time_ms(self.clock.as_deref());
        match scope {
            Some(StreamScope::MeshControl) => {
                if server_join_cert.is_some() {
                    return Err(BusError::InvalidState(format!(
                        "peer '{peer}' sent unexpected join_cert during mesh_control mutual handshake"
                    )));
                }
                let Some(cert) = server_node_cert else {
                    return Err(BusError::InvalidState(format!(
                        "peer '{peer}' omitted node certificate during mesh_control mutual handshake"
                    )));
                };
                guard
                    .authorize_mesh_control(cert, peer, now_ms, &Ed25519Verifier)
                    .map(|_| ())
            }
            Some(StreamScope::Swarm { swarm_id, project }) => {
                if server_node_cert.is_some() {
                    return Err(BusError::InvalidState(format!(
                        "peer '{peer}' sent unexpected node_cert during swarm mutual handshake"
                    )));
                }
                let Some(cert) = server_join_cert else {
                    return Err(BusError::InvalidState(format!(
                        "peer '{peer}' omitted join certificate during swarm mutual handshake"
                    )));
                };
                guard
                    .authorize_swarm(
                        swarm_id,
                        project.as_ref(),
                        cert,
                        peer,
                        now_ms,
                        &Ed25519Verifier,
                    )
                    .map(|_| ())
            }
            None => Err(BusError::InvalidState(format!(
                "cannot mutually authenticate peer '{peer}' without an explicit stream scope"
            ))),
        }
    }
}

impl Drop for IrohBusTransport {
    fn drop(&mut self) {
        self.is_shutdown.store(true, Ordering::SeqCst);
        let _ = self.shutdown_tx.send(true);
        if let Ok(mut guard) = self.inbox_tx.lock() {
            guard.take();
        }
        if let Ok(mut guard) = self.rpc_stream_tx.lock() {
            guard.take();
        }
        self.close_all_tracked_and_outbound_conns(ERR_SHUTDOWN, b"transport dropped");
    }
}

#[async_trait]
impl BusTransport for IrohBusTransport {
    fn layer(&self) -> TransportLayer {
        TransportLayer::IrohQuic
    }

    fn local_peer_id(&self) -> &PeerId {
        &self.local_peer_id
    }

    async fn send_frame(&self, peer: &PeerId, alpn: &str, payload: Vec<u8>) -> BusResult<()> {
        let scope = self.infer_default_scope(alpn)?;
        if let Some(ref s) = scope {
            validate_scope_alpn_binding(s, alpn)?;
        }
        self.send_frame_inner(peer, alpn, scope, &payload).await
    }

    async fn recv_frame(&self) -> BusResult<Option<(PeerId, String, Vec<u8>)>> {
        let mut rx = self.inbox_rx.lock().await;
        Ok(rx.recv().await)
    }
}

fn validate_scope_alpn_binding(scope: &StreamScope, alpn: &str) -> BusResult<()> {
    let is_mesh_alpn = matches!(alpn, ALPN_MESH_CTRL | ALPN_DISPATCH | ALPN_RPC_PROXY);
    let is_swarm_alpn = matches!(alpn, ALPN_SWARM_SYNC | ALPN_FILE_TRANSFER | ALPN_RENDEZVOUS);
    match scope {
        StreamScope::MeshControl => {
            if is_swarm_alpn {
                return Err(BusError::InvalidState(format!(
                    "ALPN '{alpn}' requires a swarm stream scope, not mesh_control"
                )));
            }
        }
        StreamScope::Swarm { .. } => {
            if is_mesh_alpn {
                return Err(BusError::InvalidState(format!(
                    "ALPN '{alpn}' requires mesh_control stream scope, not swarm"
                )));
            }
        }
    }
    Ok(())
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

    // Reject trailing bytes after the declared frame payload (strict framing, PR-08).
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

    use std::sync::atomic::AtomicU64;

    use crate::{issue_delegated_ephemeral_cert, issue_root_node_cert};
    use epsilon_proto::{NodeCertClaims, NodeTrustTier, ProjectSlug};
    use iroh::endpoint::ConnectionError;

    #[derive(Debug)]
    struct TestFixedClock(AtomicU64);

    impl TestFixedClock {
        fn new(ms: u64) -> Self {
            Self(AtomicU64::new(ms))
        }
    }

    impl Clock for TestFixedClock {
        fn now_ms(&self) -> u64 {
            self.0.load(Ordering::SeqCst)
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn make_root_cert(
        ca: &Ed25519KeyPair,
        cert_id: &str,
        peer_id: PeerId,
        label: &str,
        trust_tier: NodeTrustTier,
        can_enroll_ephemeral: bool,
        allowed_projects: Vec<ProjectSlug>,
        issued_at_ms: u64,
        expires_at_ms: u64,
    ) -> SignedNodeCert {
        issue_root_node_cert(
            NodeCertClaims {
                cert_id: cert_id.to_owned(),
                peer_id,
                label: label.to_owned(),
                trust_tier,
                can_enroll_ephemeral,
                allowed_projects,
                issued_at_ms,
                expires_at_ms,
                delegation_depth: 0,
                issuer_cert_id: None,
            },
            ca,
        )
        .expect("issue root node cert")
    }

    async fn read_ndjson_line(recv: &mut RecvStream) -> Result<String, ReadError> {
        let mut buf = Vec::new();
        let mut byte = [0u8; 1];
        loop {
            match recv.read(&mut byte).await? {
                None | Some(0) => {
                    return Err(ReadError::ClosedStream);
                }
                Some(_) => {
                    if byte[0] == b'\n' {
                        return Ok(String::from_utf8(buf).expect("valid utf-8 ndjson"));
                    }
                    buf.push(byte[0]);
                }
            }
        }
    }

    #[test]
    fn rpc_handshake_wire_types_tolerate_unknown_fields_for_forward_compat() {
        let ca = Ed25519KeyPair::generate();
        let peer = Ed25519KeyPair::generate();
        let cert = make_root_cert(
            &ca,
            "mcert-compat",
            peer.peer_id(),
            "compat",
            NodeTrustTier::OwnerDevice,
            false,
            vec![],
            1_000,
            50_000,
        );

        let hello_json = serde_json::json!({
            "wire_version": 1,
            "node_cert": cert,
            "protocol_min": 1,
            "protocol_max": 3,
            "daemon_version": "0.9.0",
            "capabilities": ["ndjson-rpc", "future-cap"],
            "advertised_addrs": ["127.0.0.1:4242"],
            "advertised_relay_url": null,
            "future_unknown_field": {"nested": [1, 2, 3]}
        });
        let hello: RpcStreamHello = serde_json::from_value(hello_json)
            .expect("RpcStreamHello must tolerate unknown fields");
        assert_eq!(hello.wire_version, 1);
        assert_eq!(hello.protocol_min, 1);
        assert_eq!(hello.protocol_max, 3);
        assert_eq!(hello.daemon_version, "0.9.0");

        let welcome_json = serde_json::json!({
            "status": "accepted",
            "node_cert": cert,
            "protocol_version": 2,
            "daemon_version": "0.9.0",
            "capabilities": ["ndjson-rpc"],
            "advertised_addrs": ["127.0.0.1:4243"],
            "future_welcome_ext": true
        });
        let welcome: RpcStreamWelcome = serde_json::from_value(welcome_json)
            .expect("RpcStreamWelcome::Accepted must tolerate unknown fields");
        assert!(matches!(
            welcome,
            RpcStreamWelcome::Accepted {
                protocol_version: 2,
                ..
            }
        ));

        let rejected_json = serde_json::json!({
            "status": "rejected",
            "code": "version_skew",
            "reason": "too old",
            "future_hint": "upgrade"
        });
        let rejected: RpcStreamWelcome = serde_json::from_value(rejected_json)
            .expect("RpcStreamWelcome::Rejected must tolerate unknown fields");
        assert!(matches!(
            rejected,
            RpcStreamWelcome::Rejected { ref code, .. } if code == "version_skew"
        ));
    }

    #[tokio::test]
    async fn rpc_stream_two_peer_full_duplex_ndjson_mutual_auth_and_telemetry() {
        let clock = Arc::new(TestFixedClock::new(20_000));
        let mesh_ca = Ed25519KeyPair::generate();
        let client_key = Ed25519KeyPair::generate();
        let server_key = Ed25519KeyPair::generate();

        let client_cert = make_root_cert(
            &mesh_ca,
            "mcert-client",
            client_key.peer_id(),
            "ios-owner",
            NodeTrustTier::OwnerDevice,
            false,
            vec![],
            10_000,
            90_000,
        );
        let server_cert = make_root_cert(
            &mesh_ca,
            "mcert-server",
            server_key.peer_id(),
            "dev-box",
            NodeTrustTier::DevServer,
            true,
            vec![ProjectSlug::from("epsilon")],
            10_000,
            120_000,
        );

        let mk_authz = || {
            MultiScopeAuthorizer::new()
                .with_mesh_authorizer(MeshNodeAuthorizer::new(mesh_ca.public_key_hex()))
        };

        let server = IrohBusTransport::bind(
            IrohBusConfig::local_only(KeySource::InMemory(server_key.clone()))
                .with_clock(clock.clone())
                .with_multi_scope_authorizer(mk_authz())
                .with_node_cert(server_cert),
        )
        .await
        .expect("bind server");

        let client = IrohBusTransport::bind(
            IrohBusConfig::local_only(KeySource::InMemory(client_key.clone()))
                .with_clock(clock.clone())
                .with_multi_scope_authorizer(mk_authz())
                .with_node_cert(client_cert),
        )
        .await
        .expect("bind client");

        assert!(!server.current_direct_addrs().is_empty());
        assert!(server.current_relay_url().is_none());

        client
            .register_peer_addr(server.local_endpoint_addr())
            .expect("register server addr on client");

        let server_id = server.local_peer_id().clone();
        let client_id = client.local_peer_id().clone();

        let (outbound_res, inbound_opt) = tokio::join!(
            client.open_rpc_stream(&server_id),
            tokio::time::timeout(Duration::from_secs(5), server.accept_rpc_stream())
        );

        let mut outbound = outbound_res.expect("client open_rpc_stream");
        let mut inbound = inbound_opt
            .expect("accept timeout")
            .expect("server accepted inbound rpc stream");

        // Verify mutual AuthorizedNode claims on BOTH ends.
        assert_eq!(outbound.meta.remote_peer_id, server_id);
        assert_eq!(outbound.meta.authorized.peer_id, server_id);
        assert_eq!(
            outbound.meta.authorized.trust_tier,
            NodeTrustTier::DevServer
        );
        assert_eq!(outbound.meta.authorized.expires_at_ms, 120_000);
        assert_eq!(
            outbound.meta.authorized.allowed_projects,
            vec![ProjectSlug::from("epsilon")]
        );
        assert_eq!(outbound.meta.protocol_version, RPC_PROTOCOL_VERSION_CURRENT);
        assert!(!outbound.meta.advertised_addrs.is_empty());

        assert_eq!(inbound.meta.remote_peer_id, client_id);
        assert_eq!(inbound.meta.authorized.peer_id, client_id);
        assert_eq!(
            inbound.meta.authorized.trust_tier,
            NodeTrustTier::OwnerDevice
        );
        assert_eq!(inbound.meta.authorized.expires_at_ms, 90_000);
        assert_eq!(inbound.meta.protocol_version, RPC_PROTOCOL_VERSION_CURRENT);
        assert!(!inbound.meta.advertised_addrs.is_empty());

        // Verify live QUIC DirectQuic telemetry on BOTH handshake metadata and peer_telemetry().
        assert_eq!(
            outbound.meta.telemetry.transport_path,
            TransportPath::DirectQuic
        );
        assert!(outbound.meta.telemetry.rtt_ms.is_some());
        assert!(outbound.meta.telemetry.active_addr.is_some());

        let client_tele = client
            .peer_telemetry(&server_id)
            .expect("client peer_telemetry");
        assert_eq!(client_tele.transport_path, TransportPath::DirectQuic);
        assert!(client_tele.rtt_ms.is_some());
        assert!(client_tele.active_addr.is_some());

        let server_tele = server
            .peer_telemetry(&client_id)
            .expect("server peer_telemetry");
        assert_eq!(server_tele.transport_path, TransportPath::DirectQuic);
        assert!(server_tele.rtt_ms.is_some());

        // Full-duplex NDJSON exchange in BOTH directions!
        let req_line = r#"{"jsonrpc":"2.0","id":1,"method":"daemon.ping","params":{}}"#;
        outbound
            .send
            .write_all(format!("{req_line}\n").as_bytes())
            .await
            .expect("client write ndjson");
        let got_req = read_ndjson_line(&mut inbound.recv)
            .await
            .expect("server read ndjson");
        assert_eq!(got_req, req_line);

        let resp_line = r#"{"jsonrpc":"2.0","id":1,"result":{"pong":true}}"#;
        let event_line = r#"{"event":"agent.delta","seq":1,"text":"hello"}"#;
        inbound
            .send
            .write_all(format!("{resp_line}\n{event_line}\n").as_bytes())
            .await
            .expect("server write ndjson response + event");

        let got_resp = read_ndjson_line(&mut outbound.recv)
            .await
            .expect("client read ndjson resp");
        let got_event = read_ndjson_line(&mut outbound.recv)
            .await
            .expect("client read ndjson event");
        assert_eq!(got_resp, resp_line);
        assert_eq!(got_event, event_line);

        // Verify warm connection reuse AND take_rpc_stream_rx().
        let mut rx = server
            .take_rpc_stream_rx()
            .expect("take_rpc_stream_rx succeeds once");
        assert!(
            server.take_rpc_stream_rx().is_none(),
            "second take_rpc_stream_rx must return None"
        );

        let first_conn_id = outbound.connection.stable_id();
        let (outbound2_res, inbound2_opt) = tokio::join!(
            client.open_rpc_stream(&server_id),
            tokio::time::timeout(Duration::from_secs(5), rx.recv())
        );
        let outbound2 = outbound2_res.expect("second stream reuses warm rpc conn");
        let _inbound2 = inbound2_opt
            .expect("accept2 timeout")
            .expect("inbound2 via taken rx");
        assert_eq!(
            outbound2.connection.stable_id(),
            first_conn_id,
            "second open_rpc_stream should reuse warm /epsilon/rpc/1 connection"
        );

        // Verify zombie connection eviction + automatic single retry!
        outbound
            .connection
            .close(ERR_SHUTDOWN, b"simulated zombie drop");
        let (outbound3_res, inbound3_opt) = tokio::join!(
            client.open_rpc_stream(&server_id),
            tokio::time::timeout(Duration::from_secs(5), rx.recv())
        );
        let outbound3 = outbound3_res.expect("zombie connection evicted and retried cleanly");
        let _inbound3 = inbound3_opt
            .expect("accept3 timeout")
            .expect("inbound3 after retry");
        assert_ne!(outbound3.connection.stable_id(), first_conn_id);

        client.shutdown().await.expect("shutdown client");
        server.shutdown().await.expect("shutdown server");
    }

    #[tokio::test]
    async fn rpc_stream_handshake_rejects_untrusted_ca_forged_revoked_and_version_skew() {
        let clock = Arc::new(TestFixedClock::new(20_000));
        let trusted_ca = Ed25519KeyPair::generate();
        let rogue_ca = Ed25519KeyPair::generate();

        let server_key = Ed25519KeyPair::generate();
        let good_client_key = Ed25519KeyPair::generate();
        let rogue_client_key = Ed25519KeyPair::generate();
        let rogue_server_key = Ed25519KeyPair::generate();

        let server_cert = make_root_cert(
            &trusted_ca,
            "mcert-srv",
            server_key.peer_id(),
            "honest-server",
            NodeTrustTier::DevServer,
            false,
            vec![],
            10_000,
            90_000,
        );
        let good_client_cert = make_root_cert(
            &trusted_ca,
            "mcert-good-cli",
            good_client_key.peer_id(),
            "honest-client",
            NodeTrustTier::OwnerDevice,
            false,
            vec![],
            10_000,
            90_000,
        );
        let rogue_client_cert = make_root_cert(
            &rogue_ca,
            "mcert-rogue-cli",
            rogue_client_key.peer_id(),
            "rogue-client",
            NodeTrustTier::OwnerDevice,
            false,
            vec![],
            10_000,
            90_000,
        );
        let rogue_server_cert = make_root_cert(
            &rogue_ca,
            "mcert-rogue-srv",
            rogue_server_key.peer_id(),
            "rogue-server",
            NodeTrustTier::DevServer,
            false,
            vec![],
            10_000,
            90_000,
        );

        let trusted_authz = || {
            MultiScopeAuthorizer::new()
                .with_mesh_authorizer(MeshNodeAuthorizer::new(trusted_ca.public_key_hex()))
        };

        let server = IrohBusTransport::bind(
            IrohBusConfig::local_only(KeySource::InMemory(server_key.clone()))
                .with_clock(clock.clone())
                .with_multi_scope_authorizer(trusted_authz())
                .with_node_cert(server_cert),
        )
        .await
        .expect("bind honest server");

        let rogue_client = IrohBusTransport::bind(
            IrohBusConfig::local_only(KeySource::InMemory(rogue_client_key.clone()))
                .with_clock(clock.clone())
                .with_multi_scope_authorizer(trusted_authz())
                .with_node_cert(rogue_client_cert),
        )
        .await
        .expect("bind rogue client");

        let good_client = IrohBusTransport::bind(
            IrohBusConfig::local_only(KeySource::InMemory(good_client_key.clone()))
                .with_clock(clock.clone())
                .with_multi_scope_authorizer(trusted_authz())
                .with_node_cert(good_client_cert.clone()),
        )
        .await
        .expect("bind good client");

        // Rogue server accepts under trusted_ca (so it accepts good_client's cert!) but presents
        // a cert signed by rogue_ca — testing client-side mutual auth fail-closed rejection!
        let rogue_server = IrohBusTransport::bind(
            IrohBusConfig::local_only(KeySource::InMemory(rogue_server_key.clone()))
                .with_clock(clock.clone())
                .with_multi_scope_authorizer(trusted_authz())
                .with_node_cert(rogue_server_cert),
        )
        .await
        .expect("bind rogue server");

        // 1. Rogue client (untrusted CA) -> honest server: rejected fail-closed!
        rogue_client
            .register_peer_addr(server.local_endpoint_addr())
            .expect("reg server on rogue client");
        let err = rogue_client
            .open_rpc_stream(server.local_peer_id())
            .await
            .expect_err("untrusted CA client must be rejected");
        assert!(
            matches!(err, BusError::Unauthorized(_)),
            "expected Unauthorized, got {err:?}"
        );
        assert!(
            err.to_string().contains("unauthorized"),
            "expected rejection code 'unauthorized', got: {err}"
        );

        // 2. Honest client -> rogue server (untrusted CA): client rejects server cert fail-closed!
        good_client
            .register_peer_addr(rogue_server.local_endpoint_addr())
            .expect("reg rogue server on good client");
        let err = good_client
            .open_rpc_stream(rogue_server.local_peer_id())
            .await
            .expect_err("client must reject rogue server cert");
        assert!(
            matches!(err, BusError::Unauthorized(_)),
            "expected Unauthorized on rogue server cert, got {err:?}"
        );

        // 3. Forged cert (valid trusted CA cert for another peer_id presented over wrong TLS key):
        let forged_client_key = Ed25519KeyPair::generate();
        let forged_client = IrohBusTransport::bind(
            IrohBusConfig::local_only(KeySource::InMemory(forged_client_key))
                .with_clock(clock.clone())
                .with_multi_scope_authorizer(trusted_authz())
                .with_node_cert(good_client_cert.clone()), // claims belong to good_client_key, not forged_client_key!
        )
        .await
        .expect("bind forged client");
        forged_client
            .register_peer_addr(server.local_endpoint_addr())
            .expect("reg server on forged client");
        let err = forged_client
            .open_rpc_stream(server.local_peer_id())
            .await
            .expect_err("mismatched TLS peer_id cert must be rejected");
        assert!(
            matches!(err, BusError::Unauthorized(_)),
            "expected Unauthorized for forged peer_id cert, got {err:?}"
        );

        // 4. Protocol version skew: raw client sends incompatible protocol range [99, 100].
        {
            let raw_endpoint = Endpoint::builder(presets::Minimal)
                .secret_key(good_client_key.to_iroh_secret_key())
                .clear_ip_transports()
                .bind_addr((Ipv4Addr::LOCALHOST, 0))
                .expect("bind local raw")
                .relay_mode(RelayMode::Disabled)
                .portmapper_config(PortmapperConfig::Disabled)
                .net_report_config(NetReportConfig::minimal())
                .bind()
                .await
                .expect("raw endpoint");

            let conn = raw_endpoint
                .connect(server.local_endpoint_addr(), EPSILON_RPC_ALPN)
                .await
                .expect("raw connect");
            let (mut send, mut recv) = conn.open_bi().await.expect("open_bi");
            let skew_hello = RpcStreamHello {
                wire_version: WIRE_VERSION,
                node_cert: good_client_cert.clone(),
                protocol_min: 99,
                protocol_max: 100,
                daemon_version: "99.0.0".to_owned(),
                capabilities: vec![],
                advertised_addrs: vec![],
                advertised_relay_url: None,
            };
            write_handshake_msg(&mut send, &skew_hello)
                .await
                .expect("write skew hello");
            let welcome: RpcStreamWelcome = read_handshake_msg(&mut recv)
                .await
                .expect("read version_skew rejection");
            assert!(
                matches!(
                    welcome,
                    RpcStreamWelcome::Rejected { ref code, .. } if code == "version_skew"
                ),
                "expected version_skew rejection, got {welcome:?}"
            );
            raw_endpoint.close().await;
        }

        // 5. Revoked peer rejected with code == "revoked" AND ERR_UNAUTHORIZED!
        server
            .revoke_mesh_peer(good_client.local_peer_id().clone())
            .expect("revoke good_client on server");

        {
            let raw_endpoint = Endpoint::builder(presets::Minimal)
                .secret_key(good_client_key.to_iroh_secret_key())
                .clear_ip_transports()
                .bind_addr((Ipv4Addr::LOCALHOST, 0))
                .expect("bind local raw")
                .relay_mode(RelayMode::Disabled)
                .portmapper_config(PortmapperConfig::Disabled)
                .net_report_config(NetReportConfig::minimal())
                .bind()
                .await
                .expect("raw endpoint");

            let conn = raw_endpoint
                .connect(server.local_endpoint_addr(), EPSILON_RPC_ALPN)
                .await
                .expect("raw connect revoked");
            let (mut send, mut recv) = conn.open_bi().await.expect("open_bi revoked");
            let hello = RpcStreamHello {
                wire_version: WIRE_VERSION,
                node_cert: good_client_cert.clone(),
                protocol_min: RPC_PROTOCOL_VERSION_MIN,
                protocol_max: RPC_PROTOCOL_VERSION_CURRENT,
                daemon_version: "0.1.0".to_owned(),
                capabilities: vec![],
                advertised_addrs: vec![],
                advertised_relay_url: None,
            };
            write_handshake_msg(&mut send, &hello)
                .await
                .expect("write revoked hello");
            let welcome: RpcStreamWelcome = read_handshake_msg(&mut recv)
                .await
                .expect("read revoked welcome");
            assert!(
                matches!(
                    welcome,
                    RpcStreamWelcome::Rejected { ref code, .. } if code == "revoked"
                ),
                "expected code == 'revoked', got {welcome:?}"
            );
            let close_err = tokio::time::timeout(Duration::from_secs(3), conn.closed())
                .await
                .expect("server must close unauthorized connection promptly");
            assert!(
                matches!(
                    close_err,
                    ConnectionError::ApplicationClosed(ref close)
                        if close.error_code == ERR_UNAUTHORIZED
                ),
                "expected ApplicationClosed(ERR_UNAUTHORIZED), got {close_err:?}"
            );
            raw_endpoint.close().await;
        }

        // Honest server must not have admitted any stream from the rejected peers.
        assert!(
            tokio::time::timeout(Duration::from_millis(100), server.accept_rpc_stream())
                .await
                .is_err(),
            "no unauthorized/skewed/revoked stream may ever be admitted"
        );

        forged_client.shutdown().await.expect("shutdown forged");
        rogue_client
            .shutdown()
            .await
            .expect("shutdown rogue client");
        rogue_server
            .shutdown()
            .await
            .expect("shutdown rogue server");
        good_client.shutdown().await.expect("shutdown good client");
        server.shutdown().await.expect("shutdown server");
    }

    #[tokio::test]
    async fn live_revocation_kill_switch_terminates_active_rpc_stream_immediately() {
        let clock = Arc::new(TestFixedClock::new(20_000));
        let mesh_ca = Ed25519KeyPair::generate();
        let server_key = Ed25519KeyPair::generate();
        let peer_b_key = Ed25519KeyPair::generate();
        let peer_c_key = Ed25519KeyPair::generate();

        let server_cert = make_root_cert(
            &mesh_ca,
            "mcert-srv-ks",
            server_key.peer_id(),
            "server",
            NodeTrustTier::OwnerDevice,
            false,
            vec![],
            10_000,
            90_000,
        );
        let peer_b_cert = make_root_cert(
            &mesh_ca,
            "mcert-peer-b",
            peer_b_key.peer_id(),
            "peer-b",
            NodeTrustTier::DevServer,
            false,
            vec![],
            10_000,
            90_000,
        );
        let peer_c_cert = make_root_cert(
            &mesh_ca,
            "mcert-peer-c",
            peer_c_key.peer_id(),
            "peer-c",
            NodeTrustTier::DevServer,
            false,
            vec![],
            10_000,
            90_000,
        );

        let mk_authz = || {
            MultiScopeAuthorizer::new()
                .with_mesh_authorizer(MeshNodeAuthorizer::new(mesh_ca.public_key_hex()))
        };

        let server = IrohBusTransport::bind(
            IrohBusConfig::local_only(KeySource::InMemory(server_key.clone()))
                .with_clock(clock.clone())
                .with_multi_scope_authorizer(mk_authz())
                .with_node_cert(server_cert),
        )
        .await
        .expect("bind server");

        let peer_b = IrohBusTransport::bind(
            IrohBusConfig::local_only(KeySource::InMemory(peer_b_key.clone()))
                .with_clock(clock.clone())
                .with_multi_scope_authorizer(mk_authz())
                .with_node_cert(peer_b_cert),
        )
        .await
        .expect("bind peer_b");

        let peer_c = IrohBusTransport::bind(
            IrohBusConfig::local_only(KeySource::InMemory(peer_c_key.clone()))
                .with_clock(clock.clone())
                .with_multi_scope_authorizer(mk_authz())
                .with_node_cert(peer_c_cert),
        )
        .await
        .expect("bind peer_c");

        peer_b
            .register_peer_addr(server.local_endpoint_addr())
            .expect("reg server on peer_b");
        peer_c
            .register_peer_addr(server.local_endpoint_addr())
            .expect("reg server on peer_c");

        let server_id = server.local_peer_id().clone();
        let peer_b_id = peer_b.local_peer_id().clone();

        // Establish active streams from BOTH peer_b and healthy peer_c.
        let (b_out, b_in) = tokio::join!(
            peer_b.open_rpc_stream(&server_id),
            tokio::time::timeout(Duration::from_secs(5), server.accept_rpc_stream())
        );
        let mut b_out = b_out.expect("peer_b open rpc stream");
        let mut b_in = b_in.expect("b_in timeout").expect("b_in stream");

        let (c_out, c_in) = tokio::join!(
            peer_c.open_rpc_stream(&server_id),
            tokio::time::timeout(Duration::from_secs(5), server.accept_rpc_stream())
        );
        let mut c_out = c_out.expect("peer_c open rpc stream");
        let mut c_in = c_in.expect("c_in timeout").expect("c_in stream");

        // Exchange one message on peer_b's stream before revocation.
        b_out
            .send
            .write_all(b"{\"ping\":1}\n")
            .await
            .expect("b_out write before revoke");
        assert_eq!(
            read_ndjson_line(&mut b_in.recv).await.expect("b_in read"),
            r#"{"ping":1}"#
        );
        b_in.send
            .write_all(b"{\"pong\":1}\n")
            .await
            .expect("b_in write before revoke");
        assert_eq!(
            read_ndjson_line(&mut b_out.recv).await.expect("b_out read"),
            r#"{"pong":1}"#
        );

        let mut rev_rx = server.subscribe_revocations();
        assert_eq!(*rev_rx.borrow(), 0);

        // Trigger LIVE revocation kill-switch on server for peer_b!
        server
            .revoke_mesh_peer(peer_b_id.clone())
            .expect("revoke peer_b");

        // 1. Revocation watch fires immediately with bumped monotonic epoch.
        tokio::time::timeout(Duration::from_secs(1), rev_rx.changed())
            .await
            .expect("revocation watch timed out")
            .expect("revocation watch closed");
        assert_eq!(*rev_rx.borrow(), 1);

        // 2. Active peer_b connection closes immediately with ERR_UNAUTHORIZED ("revoked")!
        let peer_close_err =
            tokio::time::timeout(Duration::from_secs(3), b_out.connection.closed())
                .await
                .expect("peer_b connection must close immediately on revocation");
        assert!(
            matches!(
                peer_close_err,
                ConnectionError::ApplicationClosed(ref close)
                    if close.error_code == ERR_UNAUTHORIZED && close.reason.as_ref() == b"revoked"
            ),
            "expected ApplicationClosed(ERR_UNAUTHORIZED, b\"revoked\"), got {peer_close_err:?}"
        );

        // 3. Subsequent reads/writes on BOTH server inbound and client outbound fail immediately!
        let mut scratch = [0u8; 16];
        assert!(
            b_in.recv.read(&mut scratch).await.is_err(),
            "server inbound recv must fail after live revocation"
        );
        assert!(
            b_in.send.write_all(b"should-fail\n").await.is_err(),
            "server inbound send must fail after live revocation"
        );
        assert!(
            b_out.recv.read(&mut scratch).await.is_err(),
            "client outbound recv must fail after live revocation"
        );
        assert!(
            b_out.send.write_all(b"should-fail\n").await.is_err(),
            "client outbound send must fail after live revocation"
        );

        // 4. Unrelated healthy peer_c's active stream remains completely undisturbed!
        c_out
            .send
            .write_all(b"{\"healthy\":true}\n")
            .await
            .expect("healthy peer_c write after peer_b revoke");
        assert_eq!(
            read_ndjson_line(&mut c_in.recv)
                .await
                .expect("healthy peer_c read"),
            r#"{"healthy":true}"#
        );

        // 5. Outbound kill-switch: revoking server on peer_c immediately closes peer_c's outbound stream!
        let mut c_rev_rx = peer_c.subscribe_revocations();
        peer_c
            .revoke_mesh_peer(server_id.clone())
            .expect("revoke server on peer_c");
        tokio::time::timeout(Duration::from_secs(1), c_rev_rx.changed())
            .await
            .expect("c revocation watch")
            .expect("c revocation watch open");
        let server_side_close =
            tokio::time::timeout(Duration::from_secs(3), c_in.connection.closed())
                .await
                .expect("outbound revocation must close server-side peer connection immediately");
        assert!(
            matches!(
                server_side_close,
                ConnectionError::ApplicationClosed(ref close)
                    if close.error_code == ERR_UNAUTHORIZED && close.reason.as_ref() == b"revoked"
            ),
            "expected outbound kill-switch ERR_UNAUTHORIZED, got {server_side_close:?}"
        );

        peer_b.shutdown().await.expect("shutdown peer_b");
        peer_c.shutdown().await.expect("shutdown peer_c");
        server.shutdown().await.expect("shutdown server");
    }

    #[tokio::test]
    async fn live_cascading_delegate_revocation_closes_active_ephemeral_vm_rpc_stream() {
        let clock = Arc::new(TestFixedClock::new(20_000));
        let mesh_ca = Ed25519KeyPair::generate();
        let laptop_key = Ed25519KeyPair::generate();
        let dev_key = Ed25519KeyPair::generate();
        let vm_key = Ed25519KeyPair::generate();

        let laptop_cert = make_root_cert(
            &mesh_ca,
            "mcert-laptop-cascade",
            laptop_key.peer_id(),
            "laptop",
            NodeTrustTier::OwnerDevice,
            false,
            vec![],
            10_000,
            100_000,
        );
        let dev_cert = make_root_cert(
            &mesh_ca,
            "mcert-dev-cascade",
            dev_key.peer_id(),
            "dev-server",
            NodeTrustTier::DevServer,
            true,
            vec![ProjectSlug::from("epsilon")],
            10_000,
            100_000,
        );
        let vm_cert = issue_delegated_ephemeral_cert(
            NodeCertClaims {
                cert_id: "mcert-vm-cascade".to_owned(),
                peer_id: vm_key.peer_id(),
                label: "ephemeral-vm".to_owned(),
                trust_tier: NodeTrustTier::EphemeralVm,
                can_enroll_ephemeral: false,
                allowed_projects: vec![ProjectSlug::from("epsilon")],
                issued_at_ms: 15_000,
                expires_at_ms: 60_000,
                delegation_depth: 1,
                issuer_cert_id: Some("mcert-dev-cascade".to_owned()),
            },
            &dev_cert,
            &dev_key,
            &mesh_ca.public_key_hex(),
            20_000,
            &Ed25519Verifier,
        )
        .expect("issue delegated ephemeral vm cert");

        let mk_authz = || {
            MultiScopeAuthorizer::new()
                .with_mesh_authorizer(MeshNodeAuthorizer::new(mesh_ca.public_key_hex()))
        };

        let laptop = IrohBusTransport::bind(
            IrohBusConfig::local_only(KeySource::InMemory(laptop_key.clone()))
                .with_clock(clock.clone())
                .with_multi_scope_authorizer(mk_authz())
                .with_node_cert(laptop_cert),
        )
        .await
        .expect("bind laptop");

        let dev = IrohBusTransport::bind(
            IrohBusConfig::local_only(KeySource::InMemory(dev_key.clone()))
                .with_clock(clock.clone())
                .with_multi_scope_authorizer(mk_authz())
                .with_node_cert(dev_cert),
        )
        .await
        .expect("bind dev");

        let vm = IrohBusTransport::bind(
            IrohBusConfig::local_only(KeySource::InMemory(vm_key.clone()))
                .with_clock(clock.clone())
                .with_multi_scope_authorizer(mk_authz())
                .with_node_cert(vm_cert),
        )
        .await
        .expect("bind vm");

        dev.register_peer_addr(laptop.local_endpoint_addr())
            .expect("reg laptop on dev");
        vm.register_peer_addr(laptop.local_endpoint_addr())
            .expect("reg laptop on vm");

        let laptop_id = laptop.local_peer_id().clone();
        let dev_id = dev.local_peer_id().clone();

        // Establish active `/epsilon/rpc/1` streams from BOTH DevServer and its depth-1 EphemeralVm.
        let (dev_out, dev_in) = tokio::join!(
            dev.open_rpc_stream(&laptop_id),
            tokio::time::timeout(Duration::from_secs(5), laptop.accept_rpc_stream())
        );
        let mut dev_out = dev_out.expect("dev open rpc stream");
        let mut dev_in = dev_in.expect("dev_in timeout").expect("dev_in stream");

        let (vm_out, vm_in) = tokio::join!(
            vm.open_rpc_stream(&laptop_id),
            tokio::time::timeout(Duration::from_secs(5), laptop.accept_rpc_stream())
        );
        let mut vm_out = vm_out.expect("vm open rpc stream");
        let mut vm_in = vm_in.expect("vm_in timeout").expect("vm_in stream");

        assert_eq!(vm_in.meta.authorized.trust_tier, NodeTrustTier::EphemeralVm);
        assert_eq!(vm_in.meta.authorized.delegation_depth, 1);
        assert_eq!(
            vm_in.meta.authorized.enrolled_by_peer_id,
            Some(dev_id.clone())
        );

        // Exchange a live frame on EphemeralVm's stream before revoking its parent DevServer.
        vm_out
            .send
            .write_all(b"{\"from\":\"vm\",\"seq\":1}\n")
            .await
            .expect("vm write before cascade revoke");
        assert_eq!(
            read_ndjson_line(&mut vm_in.recv).await.expect("vm_in read"),
            r#"{"from":"vm","seq":1}"#
        );

        let mut rev_rx = laptop.subscribe_revocations();

        // Revoke ONLY the enrolling DevServer on laptop -> depth-1 EphemeralVm MUST die immediately!
        laptop
            .revoke_mesh_peer(dev_id)
            .expect("revoke enrolling DevServer");

        tokio::time::timeout(Duration::from_secs(1), rev_rx.changed())
            .await
            .expect("laptop revocation watch fires")
            .expect("revocation watch open");
        assert_eq!(*rev_rx.borrow(), 1);

        // BOTH DevServer AND depth-1 EphemeralVm active connections close immediately with ERR_UNAUTHORIZED!
        let dev_close = tokio::time::timeout(Duration::from_secs(3), dev_out.connection.closed())
            .await
            .expect("dev connection must close immediately");
        assert!(
            matches!(
                dev_close,
                ConnectionError::ApplicationClosed(ref close)
                    if close.error_code == ERR_UNAUTHORIZED && close.reason.as_ref() == b"revoked"
            ),
            "expected dev ApplicationClosed(ERR_UNAUTHORIZED), got {dev_close:?}"
        );

        let vm_close = tokio::time::timeout(Duration::from_secs(3), vm_out.connection.closed())
            .await
            .expect("depth-1 EphemeralVm connection must close immediately on parent revocation");
        assert!(
            matches!(
                vm_close,
                ConnectionError::ApplicationClosed(ref close)
                    if close.error_code == ERR_UNAUTHORIZED && close.reason.as_ref() == b"revoked"
            ),
            "expected EphemeralVm ApplicationClosed(ERR_UNAUTHORIZED), got {vm_close:?}"
        );

        let mut scratch = [0u8; 8];
        assert!(vm_in.recv.read(&mut scratch).await.is_err());
        assert!(vm_out.send.write_all(b"after-revoke\n").await.is_err());
        assert!(dev_in.recv.read(&mut scratch).await.is_err());
        assert!(dev_out.send.write_all(b"after-revoke\n").await.is_err());

        // Subsequent reconnection attempt by depth-1 EphemeralVm is rejected fail-closed with "revoked"!
        let reconnect_err = vm
            .open_rpc_stream(&laptop_id)
            .await
            .expect_err("revoked parent must block EphemeralVm reconnection");
        assert!(
            matches!(reconnect_err, BusError::Unauthorized(_))
                && reconnect_err.to_string().contains("revoked"),
            "expected Unauthorized(revoked), got {reconnect_err:?}"
        );

        vm.shutdown().await.expect("shutdown vm");
        dev.shutdown().await.expect("shutdown dev");
        laptop.shutdown().await.expect("shutdown laptop");
    }

    #[tokio::test]
    async fn standalone_rpc_handshake_helpers_and_cert_sync_authorizer_kill_switch() {
        let clock = Arc::new(TestFixedClock::new(20_000));
        let mesh_ca = Ed25519KeyPair::generate();
        let server_key = Ed25519KeyPair::generate();
        let mobile_key = Ed25519KeyPair::generate();

        let server_cert = make_root_cert(
            &mesh_ca,
            "mcert-srv-ffi",
            server_key.peer_id(),
            "desktop-daemon",
            NodeTrustTier::DevServer,
            false,
            vec![],
            10_000,
            100_000,
        );
        let mobile_cert = make_root_cert(
            &mesh_ca,
            "mcert-ios-ffi",
            mobile_key.peer_id(),
            "iphone",
            NodeTrustTier::OwnerDevice,
            false,
            vec![],
            10_000,
            100_000,
        );

        let mesh_authz = MeshNodeAuthorizer::new(mesh_ca.public_key_hex());
        let server = IrohBusTransport::bind(
            IrohBusConfig::local_only(KeySource::InMemory(server_key.clone()))
                .with_clock(clock.clone())
                .with_multi_scope_authorizer(
                    MultiScopeAuthorizer::new().with_mesh_authorizer(mesh_authz.clone()),
                )
                .with_node_cert(server_cert.clone()),
        )
        .await
        .expect("bind server");

        // Client-only iroh::Endpoint (exactly like epsilon-mobile-ffi) using the standalone
        // `perform_rpc_stream_client_handshake` helper!
        let mobile_ep = Endpoint::builder(presets::Minimal)
            .secret_key(mobile_key.to_iroh_secret_key())
            .clear_ip_transports()
            .bind_addr((Ipv4Addr::LOCALHOST, 0))
            .expect("mobile local bind")
            .relay_mode(RelayMode::Disabled)
            .portmapper_config(PortmapperConfig::Disabled)
            .net_report_config(NetReportConfig::minimal())
            .bind()
            .await
            .expect("bind mobile endpoint");

        let conn = mobile_ep
            .connect(server.local_endpoint_addr(), EPSILON_RPC_ALPN)
            .await
            .expect("mobile connect");
        let (mut send, mut recv) = conn.open_bi().await.expect("mobile open_bi");

        let (client_meta_res, inbound_opt) = tokio::join!(
            perform_rpc_stream_client_handshake(
                &conn,
                &mut send,
                &mut recv,
                &mobile_cert,
                &mesh_authz,
                vec![],
                None,
                20_000,
                Duration::from_secs(5),
            ),
            tokio::time::timeout(Duration::from_secs(5), server.accept_rpc_stream())
        );

        let client_meta = client_meta_res.expect("standalone client handshake");
        let _inbound = inbound_opt
            .expect("server accept timeout")
            .expect("server accepted mobile stream");
        assert_eq!(client_meta.remote_peer_id, *server.local_peer_id());
        assert_eq!(client_meta.protocol_version, RPC_PROTOCOL_VERSION_CURRENT);
        assert_eq!(
            client_meta.telemetry.transport_path,
            TransportPath::DirectQuic
        );

        // Verify `revoke_mesh_cert` bumps epoch and closes active mobile stream immediately!
        let mut rev_rx = server.subscribe_revocations();
        server
            .revoke_mesh_cert("mcert-ios-ffi")
            .expect("revoke mobile cert");
        tokio::time::timeout(Duration::from_secs(1), rev_rx.changed())
            .await
            .expect("rev_rx changed on revoke_mesh_cert")
            .expect("rev_rx open");
        assert_eq!(*rev_rx.borrow(), 1);

        let close_err = tokio::time::timeout(Duration::from_secs(3), conn.closed())
            .await
            .expect("mobile connection must close on cert revocation");
        assert!(matches!(
            close_err,
            ConnectionError::ApplicationClosed(ref close) if close.error_code == ERR_UNAUTHORIZED
        ));

        // Verify `sync_mesh_revocations` and `set_mesh_authorizer` also bump the monotonic epoch!
        server
            .sync_mesh_revocations(vec!["mcert-extra".to_owned()], vec![])
            .expect("sync_mesh_revocations");
        tokio::time::timeout(Duration::from_secs(1), rev_rx.changed())
            .await
            .expect("rev_rx changed on sync_mesh_revocations")
            .expect("rev_rx open");
        assert_eq!(*rev_rx.borrow(), 2);

        server
            .set_mesh_authorizer(Some(mesh_authz.clone()))
            .expect("set_mesh_authorizer");
        tokio::time::timeout(Duration::from_secs(1), rev_rx.changed())
            .await
            .expect("rev_rx changed on set_mesh_authorizer")
            .expect("rev_rx open");
        assert_eq!(*rev_rx.borrow(), 3);

        // Also test standalone `perform_rpc_stream_server_handshake` directly over a pair of endpoints.
        let srv2_key = Ed25519KeyPair::generate();
        let srv2_cert = make_root_cert(
            &mesh_ca,
            "mcert-srv2-ffi",
            srv2_key.peer_id(),
            "standalone-srv",
            NodeTrustTier::DevServer,
            false,
            vec![],
            10_000,
            100_000,
        );
        let srv_ep = Endpoint::builder(presets::Minimal)
            .secret_key(srv2_key.to_iroh_secret_key())
            .alpns(vec![EPSILON_RPC_ALPN.to_vec()])
            .clear_ip_transports()
            .bind_addr((Ipv4Addr::LOCALHOST, 0))
            .expect("srv_ep bind")
            .relay_mode(RelayMode::Disabled)
            .portmapper_config(PortmapperConfig::Disabled)
            .net_report_config(NetReportConfig::minimal())
            .bind()
            .await
            .expect("bind srv_ep");
        let mut srv_addr = srv_ep.addr();
        for sock in srv_ep.bound_sockets() {
            if !sock.ip().is_unspecified() {
                srv_addr = srv_addr.with_ip_addr(sock);
            }
        }

        let srv_authz = mesh_authz.clone();
        let srv_task = tokio::spawn(async move {
            let incoming = srv_ep.accept().await.expect("incoming");
            let conn = incoming.await.expect("accept conn");
            let (mut s, mut r) = conn.accept_bi().await.expect("accept_bi");
            let meta = perform_rpc_stream_server_handshake(
                &conn,
                &mut s,
                &mut r,
                &srv2_cert,
                &srv_authz,
                vec![],
                None,
                20_000,
                Duration::from_secs(5),
            )
            .await
            .expect("standalone server handshake");
            (meta, conn, s, r, srv_ep)
        });

        let c_conn = mobile_ep
            .connect(srv_addr, EPSILON_RPC_ALPN)
            .await
            .expect("connect standalone srv");
        let (mut c_send, mut c_recv) = c_conn.open_bi().await.expect("open_bi standalone");
        let c_meta = perform_rpc_stream_client_handshake(
            &c_conn,
            &mut c_send,
            &mut c_recv,
            &mobile_cert,
            &mesh_authz,
            vec![],
            None,
            20_000,
            Duration::from_secs(5),
        )
        .await
        .expect("standalone client handshake 2");
        let (s_meta, s_conn, _s_send, _s_recv, srv_ep) = srv_task.await.expect("srv_task join");
        assert_eq!(c_meta.remote_peer_id, srv2_key.peer_id());
        assert_eq!(s_meta.remote_peer_id, mobile_key.peer_id());
        assert_eq!(c_meta.protocol_version, RPC_PROTOCOL_VERSION_CURRENT);
        assert_eq!(s_meta.protocol_version, RPC_PROTOCOL_VERSION_CURRENT);

        c_conn.close(ERR_SHUTDOWN, b"done");
        s_conn.close(ERR_SHUTDOWN, b"done");
        mobile_ep.close().await;
        srv_ep.close().await;
        server.shutdown().await.expect("shutdown server");
    }
}
