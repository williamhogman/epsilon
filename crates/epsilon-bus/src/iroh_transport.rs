//! Real `iroh 1.7.0` QUIC `BusTransport` with mutual zero-trust `MultiScopeAuthorizer`
//! (`MeshNodeAuthorizer` + per-swarm `JoinCertAuthorizer`) stream handshakes
//! (`[D39]` `[D42]` `[D43]` `[D50]` `[D66]` `[D67]`, `PR-08`, ADR 0016, ADR 0019).

use std::collections::BTreeMap;
use std::fmt;
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::PathBuf;
use std::str::FromStr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex as StdMutex, RwLock as StdRwLock};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use crate::{
    BusError, BusResult, BusTransport, Clock, JoinCertAuthorizer, MeshNodeAuthorizer,
    MultiScopeAuthorizer,
};
use async_trait::async_trait;
use epsilon_proto::{
    ALPN_DISPATCH, ALPN_FILE_TRANSFER, ALPN_MESH_CTRL, ALPN_RENDEZVOUS, ALPN_RPC_PROXY,
    ALPN_SWARM_SYNC, PeerId, SignedJoinCert, SignedNodeCert, StreamScope, SwarmId, TransportLayer,
};
use iroh::endpoint::{
    BindOpts, Connection, NetReportConfig, PortmapperConfig, ReadError, ReadExactError, RecvStream,
    SendStream, VarInt, WriteError, presets,
};
use iroh::protocol::{AcceptError, ProtocolHandler, Router};
use iroh::{Endpoint, EndpointAddr, EndpointId, RelayMode, RelayUrl};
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

/// Default maximum concurrent incoming bidirectional stream handlers.
pub const DEFAULT_MAX_CONCURRENT_STREAMS: usize = 128;

const WIRE_VERSION: u8 = 1;
const FRAME_ACK_OK: u8 = 0x00;
const FRAME_ACK_ERR: u8 = 0x01;
const READ_CHUNK_CAP: usize = 64 * 1024;

const ERR_SHUTDOWN: VarInt = VarInt::from_u32(0);
const ERR_UNAUTHORIZED: VarInt = VarInt::from_u32(1);
const ERR_PROTOCOL: VarInt = VarInt::from_u32(2);
const ERR_STREAM_TIMEOUT: VarInt = VarInt::from_u32(3);

type InboundFrame = (PeerId, String, Vec<u8>);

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
    /// Optional fixed UDP bind port (`1..=65535`). `Some(0)` fails closed (`PR-08`).
    pub bind_port: Option<u16>,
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
            .field("bind_port", &self.bind_port)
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
            bind_port: None,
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
            bind_port: None,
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

    /// Configure an optional fixed UDP bind port (`1..=65535`). Passing `Some(0)` fails closed on bind.
    pub fn with_bind_port(mut self, port: Option<u16>) -> Self {
        self.bind_port = port;
        self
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
struct BusProtocolHandler {
    authorizer: Arc<StdRwLock<MultiScopeAuthorizer>>,
    local_certs: Arc<StdRwLock<LocalCertStore>>,
    clock: Option<Arc<dyn Clock>>,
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

/// Real `iroh 1.7.0` QUIC [`BusTransport`] implementation supporting single-identity
/// multi-scope multiplexing (`[D39]` `[D42]` `[D43]` `[D50]` `[D66]` `[D67]`, ADR 0016, ADR 0019).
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
    inbox_tx: Arc<StdMutex<Option<mpsc::Sender<InboundFrame>>>>,
    inbox_rx: AsyncMutex<mpsc::Receiver<InboundFrame>>,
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
        if config.bind_port == Some(0) {
            return Err(BusError::InvalidEntry(
                "iroh bind_port must be in 1..=65535 (0 is not allowed)".to_owned(),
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

        let endpoint = match config.relay {
            RelayConfig::DisabledLocalOnly => Endpoint::builder(presets::Minimal)
                .secret_key(iroh_secret)
                .alpns(vec![EPSILON_BUS_ALPN.to_vec()])
                .clear_ip_transports()
                .bind_addr((Ipv4Addr::LOCALHOST, config.bind_port.unwrap_or(0)))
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
                let mut builder = Endpoint::builder(presets::Minimal)
                    .secret_key(iroh_secret)
                    .alpns(vec![EPSILON_BUS_ALPN.to_vec()])
                    .relay_mode(RelayMode::custom([relay_url]));
                if let Some(port) = config.bind_port {
                    builder = builder
                        .bind_addr((Ipv4Addr::UNSPECIFIED, port))
                        .map_err(|err| {
                            BusError::Io(format!(
                                "failed to configure custom-relay IPv4 bind addr on port {port}: {err}"
                            ))
                        })?
                        .bind_addr_with_opts(
                            (Ipv6Addr::UNSPECIFIED, port),
                            BindOpts::default().set_is_required(false),
                        )
                        .map_err(|err| {
                            BusError::Io(format!(
                                "failed to configure custom-relay IPv6 bind addr on port {port}: {err}"
                            ))
                        })?;
                }
                builder.bind().await.map_err(|err| {
                    BusError::Io(format!("failed to bind custom-relay iroh endpoint: {err}"))
                })?
            }
            RelayConfig::PublicDefault => {
                let mut builder = Endpoint::builder(presets::N0)
                    .secret_key(iroh_secret)
                    .alpns(vec![EPSILON_BUS_ALPN.to_vec()])
                    .relay_mode(RelayMode::Default);
                if let Some(port) = config.bind_port {
                    builder = builder
                        .bind_addr((Ipv4Addr::UNSPECIFIED, port))
                        .map_err(|err| {
                            BusError::Io(format!(
                                "failed to configure public-relay IPv4 bind addr on port {port}: {err}"
                            ))
                        })?
                        .bind_addr_with_opts(
                            (Ipv6Addr::UNSPECIFIED, port),
                            BindOpts::default().set_is_required(false),
                        )
                        .map_err(|err| {
                            BusError::Io(format!(
                                "failed to configure public-relay IPv6 bind addr on port {port}: {err}"
                            ))
                        })?;
                }
                builder.bind().await.map_err(|err| {
                    BusError::Io(format!("failed to bind public-relay iroh endpoint: {err}"))
                })?
            }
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
        let (inbox_tx_raw, inbox_rx_raw) = mpsc::channel(config.max_inbox_frames);
        let inbox_tx = Arc::new(StdMutex::new(Some(inbox_tx_raw)));
        let (shutdown_tx, _shutdown_rx) = watch::channel(false);

        let handler = BusProtocolHandler {
            authorizer: Arc::clone(&authorizer),
            local_certs: Arc::clone(&local_certs),
            clock: config.clock.clone(),
            inbox_tx: Arc::clone(&inbox_tx),
            shutdown_tx: shutdown_tx.clone(),
            conn_permits: Arc::new(Semaphore::new(config.max_concurrent_streams)),
            stream_permits: Arc::new(Semaphore::new(config.max_concurrent_streams)),
            handshake_timeout: config.handshake_timeout,
            frame_timeout: config.frame_timeout,
        };

        let router = Router::builder(endpoint)
            .accept(EPSILON_BUS_ALPN, handler)
            .spawn();

        Ok(Self {
            local_peer_id,
            relay_disabled_local_only,
            configured_custom_relay,
            router,
            authorizer,
            local_certs,
            clock: config.clock,
            peer_addrs: Arc::new(StdRwLock::new(BTreeMap::new())),
            outbound_conns: Arc::new(StdRwLock::new(BTreeMap::new())),
            inbox_tx,
            inbox_rx: AsyncMutex::new(inbox_rx_raw),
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

    /// Remove a previously registered peer address and close any cached outbound connection.
    pub fn remove_peer_addr(&self, peer: &PeerId) {
        if let Ok(mut guard) = self.peer_addrs.write() {
            guard.remove(peer);
        }
        self.evict_outbound_conn(peer, ERR_SHUTDOWN, b"peer removed");
    }

    /// Set or replace the live [`MeshNodeAuthorizer`] used for `StreamScope::MeshControl` streams.
    pub fn set_mesh_authorizer(&self, authz: Option<MeshNodeAuthorizer>) -> BusResult<()> {
        let mut guard = self
            .authorizer
            .write()
            .map_err(|_| BusError::InvalidState("authorizer lock poisoned".to_owned()))?;
        let changed = guard.mesh_authorizer() != authz.as_ref();
        guard.set_mesh_authorizer(authz);
        drop(guard);
        if changed {
            self.close_all_outbound_conns(ERR_UNAUTHORIZED, b"mesh authorizer updated");
        }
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

    /// Revoke a Personal Mesh certificate ID on this transport's live [`MeshNodeAuthorizer`] and
    /// close cached outbound connections so future streams re-authenticate immediately.
    pub fn revoke_mesh_cert(&self, cert_id: impl Into<String>) -> BusResult<()> {
        let mut guard = self
            .authorizer
            .write()
            .map_err(|_| BusError::InvalidState("authorizer lock poisoned".to_owned()))?;
        guard.revoke_mesh_cert(cert_id)?;
        drop(guard);
        self.close_all_outbound_conns(ERR_UNAUTHORIZED, b"mesh cert revoked");
        Ok(())
    }

    /// Revoke a Personal Mesh peer ID on this transport's live [`MeshNodeAuthorizer`], evict its
    /// peer address, and close cached outbound connections (immediately cascading to delegated
    /// `EphemeralVm` children!).
    pub fn revoke_mesh_peer(&self, peer_id: PeerId) -> BusResult<()> {
        let mut guard = self
            .authorizer
            .write()
            .map_err(|_| BusError::InvalidState("authorizer lock poisoned".to_owned()))?;
        guard.revoke_mesh_peer(peer_id.clone())?;
        drop(guard);
        self.remove_peer_addr(&peer_id);
        self.close_all_outbound_conns(ERR_UNAUTHORIZED, b"mesh peer revoked");
        Ok(())
    }

    /// Sync peer and certificate revocations onto this transport's live [`MeshNodeAuthorizer`].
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
        let before_certs = mesh_authz.revoked_cert_ids().len();
        let before_peers = mesh_authz.revoked_peers().len();
        mesh_authz.revoke_certs(revoked_cert_ids);
        mesh_authz.revoke_peers(peers_vec.iter().cloned());
        let changed = mesh_authz.revoked_cert_ids().len() != before_certs
            || mesh_authz.revoked_peers().len() != before_peers;
        drop(guard);
        if changed {
            for peer_id in &peers_vec {
                self.remove_peer_addr(peer_id);
            }
            self.close_all_outbound_conns(ERR_UNAUTHORIZED, b"mesh revoked");
        }
        Ok(())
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
    /// any pending [`BusTransport::recv_frame`] callers. Idempotent.
    pub async fn shutdown(&self) -> BusResult<()> {
        self.is_shutdown.store(true, Ordering::SeqCst);
        let _ = self.shutdown_tx.send(true);
        if let Ok(mut guard) = self.inbox_tx.lock() {
            guard.take();
        }
        self.close_all_outbound_conns(ERR_SHUTDOWN, b"shutdown");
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
        if let Some(removed_conn) = removed {
            removed_conn.close(code, reason);
        } else {
            conn.close(code, reason);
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

        self.cache_outbound_conn(peer.clone(), conn.clone());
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
        self.close_all_outbound_conns(ERR_SHUTDOWN, b"transport dropped");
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

    #[tokio::test]
    async fn iroh_bind_port_zero_fails_closed_and_valid_port_binds_cleanly() {
        let zero_cfg = IrohBusConfig::local_only(KeySource::Ephemeral).with_bind_port(Some(0));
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

        let cfg = IrohBusConfig::local_only(KeySource::Ephemeral).with_bind_port(Some(port));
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
        let authz = MultiScopeAuthorizer::new()
            .with_mesh_authorizer(MeshNodeAuthorizer::new(ca.peer_id().as_str()));
        let custom_cfg = IrohBusConfig::new(
            KeySource::Ephemeral,
            RelayConfig::Custom(Url::parse("https://127.0.0.1:1/").expect("relay url")),
        )
        .with_multi_scope_authorizer(authz)
        .with_bind_port(Some(custom_port));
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
}
