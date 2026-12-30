//! Thin Epsilon adapter over [`iroh_mesh_bus`] (`[D39]` `[D42]` `[D43]` `[D50]` `[D66]` `[D67]`,
//! ADR 0016, ADR 0019, ADR 0024).
//!
//! Specializes the generic Layer-2 QUIC mesh bus to Epsilon's [`ProjectSlug`] certificate scopes,
//! [`StreamScope`] (`MeshControl` + per-swarm `Swarm`), [`SignedJoinCert`] / [`MultiScopeAuthorizer`],
//! and Epsilon's application ALPN scope bindings while preserving 100% of `epsilon-bus`'s public API.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::net::SocketAddr;
use std::sync::{Arc, RwLock as StdRwLock};
use std::time::Duration;

use async_trait::async_trait;
use epsilon_crypto::{
    AuthorizedNode, BusTransport, Clock, CryptoError as BusError, CryptoResult as BusResult,
    Ed25519Verifier, JoinCertAuthorizer, MeshNodeAuthorizer, MultiScopeAuthorizer,
};
use epsilon_proto::{
    ALPN_FILE_TRANSFER, ALPN_MESH_CTRL, ALPN_RENDEZVOUS, ALPN_SWARM_SYNC, PeerId, ProjectSlug,
    SignedJoinCert, SignedNodeCert, StreamScope, SwarmId, TransportLayer,
};
use iroh::endpoint::{Connection, RecvStream, SendStream};
use iroh::{EndpointAddr, EndpointId};
pub use iroh_mesh_bus::{
    ActiveAlpnKind, ActiveConnAuthSnapshot, BusAlpnConfig, ConnAuthMeta, DEFAULT_FRAME_TIMEOUT,
    DEFAULT_HANDSHAKE_TIMEOUT, DEFAULT_MAX_CONCURRENT_STREAMS, DEFAULT_MAX_ENDPOINT_OBSERVATIONS,
    DEFAULT_MAX_INBOX_FRAMES, DEFAULT_MAX_RPC_STREAMS, DEFAULT_NODE_CAPABILITIES,
    DEFAULT_POOLED_LIVENESS_TIMEOUT, EPSILON_BUS_ALPN, InboundBusAuth, InboundPairStream,
    KeySource, LocalEndpointSnapshot, MAX_ALPN_LEN, MAX_CAPABILITIES, MAX_CAPABILITY_LEN,
    MAX_CONCURRENT_PAIR_CONNECTIONS, MAX_DAEMON_VERSION_LEN, MAX_DIRECT_ADDRS, MAX_FRAME_BYTES,
    MAX_HANDSHAKE_BYTES, PairRecvStream, PairSendStream, PeerConnectionTelemetry,
    PeerEndpointObserved, PeerTransportTelemetry, RelayConfig, StreamAuthorizer,
    dial_pair_stream_ephemeral, extract_optional_auth_field, inspect_connection_telemetry,
    validate_http_relay_url,
};
use serde_json::{Map, Value};
use tokio::sync::{mpsc, watch};

/// Authenticated inbound frame specialized to Epsilon [`ProjectSlug`] certificate scopes.
pub type AuthenticatedInboundFrame = iroh_mesh_bus::AuthenticatedInboundFrame<ProjectSlug>;

/// Authenticated full-duplex `/epsilon/rpc/1` QUIC stream specialized to Epsilon [`ProjectSlug`].
pub type AuthenticatedRpcStream = iroh_mesh_bus::AuthenticatedRpcStream<ProjectSlug>;

/// Wire client hello on `/epsilon/rpc/1`, specialized to Epsilon [`ProjectSlug`].
pub type RpcStreamHello = iroh_mesh_bus::RpcStreamHello<ProjectSlug>;

/// Wire server welcome on `/epsilon/rpc/1`, specialized to Epsilon [`ProjectSlug`].
pub type RpcStreamWelcome = iroh_mesh_bus::RpcStreamWelcome<ProjectSlug>;

/// Negotiated `/epsilon/rpc/1` stream metadata specialized to Epsilon [`ProjectSlug`].
pub type NegotiatedRpcStreamMeta = iroh_mesh_bus::NegotiatedRpcStreamMeta<ProjectSlug>;

/// Inbound authenticated `/epsilon/rpc/1` QUIC stream.
pub type InboundRpcStream = AuthenticatedRpcStream;

/// Outbound authenticated `/epsilon/rpc/1` QUIC stream.
pub type OutboundRpcStream = AuthenticatedRpcStream;

fn validate_project_slug(slug: &ProjectSlug) -> Result<(), String> {
    ProjectSlug::parse(slug.as_str()).map(|_| ())
}

/// Perform the client side of the canonical mutual zero-trust `/epsilon/rpc/1` QUIC stream
/// handshake (reusable by both `epsilon-daemon` and `epsilon-mobile-ffi`, ADR 0024).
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
    let default_caps: Vec<String> = DEFAULT_NODE_CAPABILITIES
        .iter()
        .map(|cap| (*cap).to_owned())
        .collect();
    iroh_mesh_bus::perform_rpc_stream_client_handshake_with_validator(
        conn,
        send,
        recv,
        local_cert,
        authorizer.as_inner(),
        &default_caps,
        advertised_addrs,
        advertised_relay_url,
        now_ms,
        timeout,
        validate_project_slug,
    )
    .await
}

/// Perform the server side of the canonical mutual zero-trust `/epsilon/rpc/1` QUIC stream
/// handshake (ADR 0024).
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
    let default_caps: Vec<String> = DEFAULT_NODE_CAPABILITIES
        .iter()
        .map(|cap| (*cap).to_owned())
        .collect();
    iroh_mesh_bus::perform_rpc_stream_server_handshake_with_validator(
        conn,
        send,
        recv,
        local_cert,
        authorizer.as_inner(),
        &default_caps,
        advertised_addrs,
        advertised_relay_url,
        now_ms,
        timeout,
        validate_project_slug,
    )
    .await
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
    pub pooled_liveness_timeout: Duration,
    pub max_inbox_frames: usize,
    pub max_rpc_streams: usize,
    pub max_endpoint_observations: usize,
    pub max_concurrent_streams: usize,
    /// Optional fixed UDP bind port (`1..=65535`). `Some(0)` fails closed (`PR-08`, ADR 0024).
    pub bind_port: Option<u16>,
    pub bind_port_strict: bool,
    pub daemon_version: Option<String>,
    pub capabilities: Vec<String>,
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

impl IrohBusConfig {
    /// Create an offline loopback-only configuration bound strictly to `127.0.0.1:0` (`[D8]`).
    pub fn local_only(key_source: KeySource) -> Self {
        Self::new(key_source, RelayConfig::DisabledLocalOnly)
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
            pooled_liveness_timeout: DEFAULT_POOLED_LIVENESS_TIMEOUT,
            max_inbox_frames: DEFAULT_MAX_INBOX_FRAMES,
            max_rpc_streams: DEFAULT_MAX_RPC_STREAMS,
            max_endpoint_observations: DEFAULT_MAX_ENDPOINT_OBSERVATIONS,
            max_concurrent_streams: DEFAULT_MAX_CONCURRENT_STREAMS,
            bind_port: None,
            bind_port_strict: false,
            daemon_version: Some(env!("CARGO_PKG_VERSION").to_owned()),
            capabilities: DEFAULT_NODE_CAPABILITIES
                .iter()
                .map(|cap| (*cap).to_owned())
                .collect(),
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

    /// Attach the local peer's Personal Mesh [`SignedNodeCert`] presented on `MeshControl` and
    /// `/epsilon/rpc/1` streams (`[D66]`, `[D67]`, ADR 0019, ADR 0024).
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

    /// Override the fast liveness timeout applied when reusing a cached pooled connection.
    pub fn with_pooled_liveness_timeout(mut self, timeout: Duration) -> Self {
        self.pooled_liveness_timeout = timeout;
        self
    }

    /// Configure an optional stable UDP bind port (ADR 0024).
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

/// Epsilon multi-scope [`StreamAuthorizer`] implementing [`StreamScope::MeshControl`],
/// [`StreamScope::Swarm`], [`SignedJoinCert`], [`SignedNodeCert`], and Epsilon ALPN scope
/// inference & validation over [`MultiScopeAuthorizer`].
pub struct EpsilonStreamAuthorizer {
    authorizer: StdRwLock<MultiScopeAuthorizer>,
    local_certs: StdRwLock<LocalCertStore>,
}

impl fmt::Debug for EpsilonStreamAuthorizer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("EpsilonStreamAuthorizer")
            .field("has_authorizer", &self.has_authorizer())
            .finish()
    }
}

impl EpsilonStreamAuthorizer {
    /// Construct a new [`EpsilonStreamAuthorizer`] from a [`MultiScopeAuthorizer`] and local
    /// node/swarm certificates.
    pub fn new(
        authorizer: MultiScopeAuthorizer,
        node_cert: Option<SignedNodeCert>,
        default_join_cert: Option<SignedJoinCert>,
        mut swarm_certs: BTreeMap<SwarmId, SignedJoinCert>,
    ) -> Self {
        if let Some(ref cert) = default_join_cert {
            swarm_certs
                .entry(cert.claims.swarm_id.clone())
                .or_insert_with(|| cert.clone());
        }
        Self {
            authorizer: StdRwLock::new(authorizer),
            local_certs: StdRwLock::new(LocalCertStore {
                node_cert,
                default_join_cert,
                swarm_certs,
            }),
        }
    }

    fn set_mesh_authorizer(&self, authz: Option<MeshNodeAuthorizer>) -> BusResult<bool> {
        let mut guard = self
            .authorizer
            .write()
            .map_err(|_| BusError::InvalidState("authorizer lock poisoned".to_owned()))?;
        let changed = guard.mesh_authorizer() != authz.as_ref();
        guard.set_mesh_authorizer(authz);
        Ok(changed)
    }

    fn register_swarm_authorizer(&self, authz: JoinCertAuthorizer) -> BusResult<()> {
        let mut guard = self
            .authorizer
            .write()
            .map_err(|_| BusError::InvalidState("authorizer lock poisoned".to_owned()))?;
        guard.register_swarm_authorizer(authz);
        Ok(())
    }

    fn remove_swarm_authorizer(&self, swarm_id: &SwarmId) -> BusResult<Option<JoinCertAuthorizer>> {
        let mut guard = self
            .authorizer
            .write()
            .map_err(|_| BusError::InvalidState("authorizer lock poisoned".to_owned()))?;
        Ok(guard.remove_swarm_authorizer(swarm_id))
    }

    fn update_local_node_cert(&self, cert: Option<SignedNodeCert>) -> BusResult<()> {
        let mut guard = self
            .local_certs
            .write()
            .map_err(|_| BusError::InvalidState("local_certs lock poisoned".to_owned()))?;
        guard.node_cert = cert;
        Ok(())
    }

    fn register_local_swarm_cert(&self, swarm_id: SwarmId, cert: SignedJoinCert) -> BusResult<()> {
        let mut guard = self
            .local_certs
            .write()
            .map_err(|_| BusError::InvalidState("local_certs lock poisoned".to_owned()))?;
        guard.swarm_certs.insert(swarm_id, cert);
        Ok(())
    }

    fn update_local_join_cert(&self, cert: Option<SignedJoinCert>) -> BusResult<()> {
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

    fn revoke_mesh_cert(&self, cert_id: String) -> BusResult<()> {
        let mut guard = self
            .authorizer
            .write()
            .map_err(|_| BusError::InvalidState("authorizer lock poisoned".to_owned()))?;
        guard.revoke_mesh_cert(cert_id)
    }

    fn revoke_mesh_peer(&self, peer_id: PeerId) -> BusResult<()> {
        let mut guard = self
            .authorizer
            .write()
            .map_err(|_| BusError::InvalidState("authorizer lock poisoned".to_owned()))?;
        guard.revoke_mesh_peer(peer_id)
    }

    fn sync_mesh_revocations(
        &self,
        revoked_cert_ids: &BTreeSet<String>,
        revoked_peers: &BTreeSet<PeerId>,
    ) -> BusResult<bool> {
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
        mesh_authz.revoke_certs(revoked_cert_ids.iter().cloned());
        mesh_authz.revoke_peers(revoked_peers.iter().cloned());
        Ok(mesh_authz.revoked_cert_ids().len() != before_certs
            || mesh_authz.revoked_peers().len() != before_peers)
    }

    fn revoke_swarm_cert_all(&self, cert_id: &str) -> BusResult<()> {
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
            guard.revoke_swarm_cert(&swarm_id, cert_id.to_owned())?;
        }
        Ok(())
    }

    fn sync_swarm_revocations(
        &self,
        swarm_id: &SwarmId,
        revoked_cert_ids: &BTreeSet<String>,
    ) -> BusResult<bool> {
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
        authz.revoke_certs(revoked_cert_ids.iter().cloned());
        Ok(authz.revoked_cert_ids().len() != before)
    }

    fn infer_default_scope(&self, alpn: &str) -> BusResult<Option<StreamScope>> {
        if alpn == ALPN_MESH_CTRL {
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
}

fn validate_scope_alpn_binding(scope: &StreamScope, alpn: &str) -> BusResult<()> {
    if matches!(alpn, "epsilon/rpc-proxy/1" | "epsilon/dispatch/1") {
        return Err(BusError::InvalidState(format!(
            "legacy ALPN '{alpn}' is retired; use /epsilon/rpc/1"
        )));
    }
    let is_mesh_alpn = alpn == ALPN_MESH_CTRL;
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

impl StreamAuthorizer for EpsilonStreamAuthorizer {
    type Scope = StreamScope;
    type CertScope = ProjectSlug;

    fn has_authorizer(&self) -> bool {
        self.authorizer
            .read()
            .map(|g| g.has_any_authorizer())
            .unwrap_or(false)
    }

    fn is_peer_revoked(&self, peer_id: &PeerId) -> bool {
        self.authorizer
            .read()
            .ok()
            .and_then(|g| g.mesh_authorizer().map(|m| m.is_peer_revoked(peer_id)))
            .unwrap_or(false)
    }

    fn authorize_inbound_bus(
        &self,
        client_auth_fields: &Map<String, Value>,
        remote_peer_id: &PeerId,
        now_ms: u64,
    ) -> Result<InboundBusAuth<Self::Scope, Self::CertScope>, String> {
        let scope = extract_optional_auth_field::<StreamScope>(client_auth_fields, "scope")?;
        let node_cert =
            extract_optional_auth_field::<SignedNodeCert>(client_auth_fields, "node_cert")?;
        let join_cert =
            extract_optional_auth_field::<SignedJoinCert>(client_auth_fields, "join_cert")?;

        let (authorized_scope, auth_node, conn_auth) = {
            let guard = self
                .authorizer
                .read()
                .map_err(|_| "authorizer lock poisoned".to_owned())?;
            if !guard.has_any_authorizer() {
                return Err("peer authorizer is not configured (fail-closed)".to_owned());
            }
            match (&scope, &node_cert, &join_cert) {
                (Some(StreamScope::MeshControl), Some(node_cert), None) => {
                    let node = guard
                        .authorize_mesh_control(node_cert, remote_peer_id, now_ms, &Ed25519Verifier)
                        .map_err(|err| err.to_string())?;
                    let conn_auth = ConnAuthMeta::from_authorized_node(&node);
                    (StreamScope::MeshControl, Some(node), conn_auth)
                }
                (Some(StreamScope::MeshControl), None, _) => {
                    return Err(
                        "missing node certificate in mesh_control stream handshake".to_owned()
                    );
                }
                (Some(StreamScope::MeshControl), Some(_), Some(_)) => {
                    return Err(
                        "mesh_control stream handshake must not include a join_cert".to_owned()
                    );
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
                        .map_err(|err| err.to_string())?;
                    let conn_auth = ConnAuthMeta::from_scoped_cert(
                        swarm_id.as_str(),
                        join_cert.claims.cert_id.clone(),
                        join_cert.claims.expires_at_ms,
                    );
                    (
                        StreamScope::Swarm {
                            swarm_id: swarm_id.clone(),
                            project: project.clone(),
                        },
                        None,
                        conn_auth,
                    )
                }
                (Some(StreamScope::Swarm { .. }), _, None) => {
                    return Err("missing join certificate in swarm stream handshake".to_owned());
                }
                (Some(StreamScope::Swarm { .. }), Some(_), Some(_)) => {
                    return Err("swarm stream handshake must not include a node_cert".to_owned());
                }
                // Backwards-compatible legacy v1 ClientHello without explicit `scope`.
                (None, None, Some(join_cert)) => {
                    let swarm_id = join_cert.claims.swarm_id.clone();
                    let inferred_scope = StreamScope::Swarm {
                        swarm_id: swarm_id.clone(),
                        project: join_cert.claims.project.clone(),
                    };
                    guard
                        .authorize_swarm(
                            &swarm_id,
                            join_cert.claims.project.as_ref(),
                            join_cert,
                            remote_peer_id,
                            now_ms,
                            &Ed25519Verifier,
                        )
                        .map_err(|err| err.to_string())?;
                    let conn_auth = ConnAuthMeta::from_scoped_cert(
                        swarm_id.as_str(),
                        join_cert.claims.cert_id.clone(),
                        join_cert.claims.expires_at_ms,
                    );
                    (inferred_scope, None, conn_auth)
                }
                (None, Some(node_cert), None) => {
                    let node = guard
                        .authorize_mesh_control(node_cert, remote_peer_id, now_ms, &Ed25519Verifier)
                        .map_err(|err| err.to_string())?;
                    let conn_auth = ConnAuthMeta::from_authorized_node(&node);
                    (StreamScope::MeshControl, Some(node), conn_auth)
                }
                (None, None, None) => {
                    return Err("missing certificate in stream handshake".to_owned());
                }
                (None, Some(_), Some(_)) => {
                    return Err(
                        "ambiguous handshake containing both node_cert and join_cert".to_owned(),
                    );
                }
            }
        };

        let mut server_auth_fields = Map::new();
        {
            let guard = self
                .local_certs
                .read()
                .map_err(|_| "local cert store lock poisoned".to_owned())?;
            match &authorized_scope {
                StreamScope::MeshControl => {
                    if let Some(ref cert) = guard.node_cert {
                        let val = serde_json::to_value(cert)
                            .map_err(|err| format!("failed to serialize local node_cert: {err}"))?;
                        server_auth_fields.insert("node_cert".to_owned(), val);
                    }
                }
                StreamScope::Swarm { swarm_id, .. } => {
                    if let Some(cert) = guard.join_cert_for_swarm(swarm_id) {
                        let val = serde_json::to_value(&cert)
                            .map_err(|err| format!("failed to serialize local join_cert: {err}"))?;
                        server_auth_fields.insert("join_cert".to_owned(), val);
                    }
                }
            }
        }

        Ok(InboundBusAuth {
            scope: authorized_scope,
            auth_node,
            conn_auth,
            server_auth_fields,
        })
    }

    fn validate_scope_alpn(&self, scope: &Self::Scope, app_alpn: &str) -> BusResult<()> {
        validate_scope_alpn_binding(scope, app_alpn)
    }

    fn default_scope_for_alpn(&self, app_alpn: &str) -> BusResult<Option<Self::Scope>> {
        self.infer_default_scope(app_alpn)
    }

    fn prepare_outbound_bus_hello(
        &self,
        scope: Option<&Self::Scope>,
    ) -> BusResult<Map<String, Value>> {
        let guard = self
            .local_certs
            .read()
            .map_err(|_| BusError::InvalidState("local_certs lock poisoned".to_owned()))?;
        let mut fields = Map::new();
        match scope {
            Some(StreamScope::MeshControl) => {
                let scope_val = serde_json::to_value(StreamScope::MeshControl).map_err(|err| {
                    BusError::InvalidEntry(format!("failed to serialize stream scope: {err}"))
                })?;
                fields.insert("scope".to_owned(), scope_val);
                if let Some(ref cert) = guard.node_cert {
                    let cert_val = serde_json::to_value(cert).map_err(|err| {
                        BusError::InvalidEntry(format!(
                            "failed to serialize local node_cert: {err}"
                        ))
                    })?;
                    fields.insert("node_cert".to_owned(), cert_val);
                }
            }
            Some(StreamScope::Swarm { swarm_id, project }) => {
                let scope_val = serde_json::to_value(StreamScope::Swarm {
                    swarm_id: swarm_id.clone(),
                    project: project.clone(),
                })
                .map_err(|err| {
                    BusError::InvalidEntry(format!("failed to serialize stream scope: {err}"))
                })?;
                fields.insert("scope".to_owned(), scope_val);
                if let Some(cert) = guard.join_cert_for_swarm(swarm_id) {
                    let cert_val = serde_json::to_value(&cert).map_err(|err| {
                        BusError::InvalidEntry(format!(
                            "failed to serialize local join_cert: {err}"
                        ))
                    })?;
                    fields.insert("join_cert".to_owned(), cert_val);
                }
            }
            None => {}
        }
        Ok(fields)
    }

    fn verify_outbound_bus_server(
        &self,
        remote_peer_id: &PeerId,
        scope: Option<&Self::Scope>,
        server_auth_fields: &Map<String, Value>,
        now_ms: u64,
    ) -> BusResult<ConnAuthMeta> {
        let guard = self
            .authorizer
            .read()
            .map_err(|_| BusError::InvalidState("authorizer lock poisoned".to_owned()))?;
        if !guard.has_any_authorizer() {
            return Err(BusError::InvalidState(
                "peer authorizer is not configured (fail-closed)".to_owned(),
            ));
        }
        let server_join_cert =
            extract_optional_auth_field::<SignedJoinCert>(server_auth_fields, "join_cert")
                .map_err(BusError::InvalidEntry)?;
        let server_node_cert =
            extract_optional_auth_field::<SignedNodeCert>(server_auth_fields, "node_cert")
                .map_err(BusError::InvalidEntry)?;

        match scope {
            Some(StreamScope::MeshControl) => {
                if server_join_cert.is_some() {
                    return Err(BusError::InvalidState(format!(
                        "peer '{remote_peer_id}' sent unexpected join_cert during mesh_control mutual handshake"
                    )));
                }
                let Some(cert) = server_node_cert else {
                    return Err(BusError::InvalidState(format!(
                        "peer '{remote_peer_id}' omitted node certificate during mesh_control mutual handshake"
                    )));
                };
                let auth_node = guard.authorize_mesh_control(
                    &cert,
                    remote_peer_id,
                    now_ms,
                    &Ed25519Verifier,
                )?;
                Ok(ConnAuthMeta::from_authorized_node(&auth_node))
            }
            Some(StreamScope::Swarm { swarm_id, project }) => {
                if server_node_cert.is_some() {
                    return Err(BusError::InvalidState(format!(
                        "peer '{remote_peer_id}' sent unexpected node_cert during swarm mutual handshake"
                    )));
                }
                let Some(cert) = server_join_cert else {
                    return Err(BusError::InvalidState(format!(
                        "peer '{remote_peer_id}' omitted join certificate during swarm mutual handshake"
                    )));
                };
                guard.authorize_swarm(
                    swarm_id,
                    project.as_ref(),
                    &cert,
                    remote_peer_id,
                    now_ms,
                    &Ed25519Verifier,
                )?;
                Ok(ConnAuthMeta::from_scoped_cert(
                    swarm_id.as_str(),
                    cert.claims.cert_id,
                    cert.claims.expires_at_ms,
                ))
            }
            None => Err(BusError::InvalidState(format!(
                "cannot mutually authenticate peer '{remote_peer_id}' without an explicit stream scope"
            ))),
        }
    }

    fn local_rpc_node_cert(&self) -> BusResult<Option<SignedNodeCert>> {
        let guard = self
            .local_certs
            .read()
            .map_err(|_| BusError::InvalidState("local_certs lock poisoned".to_owned()))?;
        Ok(guard.node_cert.clone())
    }

    fn authorize_rpc_peer(
        &self,
        cert: &SignedNodeCert,
        remote_peer_id: &PeerId,
        now_ms: u64,
    ) -> Result<AuthorizedNode, (&'static str, String)> {
        let guard = self
            .authorizer
            .read()
            .map_err(|_| ("unauthorized", "authorizer lock poisoned".to_owned()))?;
        let Some(mesh_authz) = guard.mesh_authorizer() else {
            return Err((
                "unauthorized",
                "mesh authorizer is not configured (fail-closed)".to_owned(),
            ));
        };
        mesh_authz
            .authorize(cert, remote_peer_id, now_ms, &Ed25519Verifier)
            .map_err(|err| {
                let code = if mesh_authz.is_peer_revoked(remote_peer_id)
                    || matches!(&err, BusError::Unauthorized(msg) if msg.contains("revoked"))
                {
                    "revoked"
                } else {
                    "unauthorized"
                };
                (code, err.to_string())
            })
    }

    fn is_conn_auth_still_valid(
        &self,
        remote_peer_id: &PeerId,
        conn_auth: &ConnAuthMeta,
        now_ms: u64,
    ) -> bool {
        let Ok(guard) = self.authorizer.read() else {
            return false;
        };
        if let Some(ref primary_cert_id) = conn_auth.primary_cert_id {
            let Some(mesh_authz) = guard.mesh_authorizer() else {
                return false;
            };
            if mesh_authz.revoked_peers().contains(remote_peer_id) {
                return false;
            }
            if mesh_authz.revoked_cert_ids().contains(primary_cert_id) {
                return false;
            }
            if conn_auth
                .enrolled_by_peer_id
                .as_ref()
                .is_some_and(|p| mesh_authz.revoked_peers().contains(p))
            {
                return false;
            }
            if conn_auth
                .enrolled_by_cert_id
                .as_deref()
                .is_some_and(|c| mesh_authz.revoked_cert_ids().contains(c))
            {
                return false;
            }
            return now_ms < conn_auth.expires_at_ms;
        }
        if let Some((ref scope_id, ref cert_id)) = conn_auth.scoped_cert {
            let swarm_id = SwarmId::from(scope_id.as_str());
            let Some(swarm_authz) = guard.swarm_authorizers().get(&swarm_id) else {
                return false;
            };
            if swarm_authz.revoked_cert_ids().contains(cert_id) {
                return false;
            }
            return now_ms < conn_auth.expires_at_ms;
        }
        false
    }
}

/// Real `iroh 1.7.0` QUIC [`BusTransport`] with mutual zero-trust certificate authentication,
/// pooled per-peer QUIC connections, full-duplex `/epsilon/rpc/1` RPC streams, real-time path &
/// RTT telemetry, and live cascading revocation (`[D39]` `[D42]` `[D43]` `[D50]` `[D66]` `[D67]`,
/// ADR 0016, ADR 0019, ADR 0024).
pub struct IrohBusTransport {
    inner: iroh_mesh_bus::IrohBusTransport<EpsilonStreamAuthorizer>,
}

impl fmt::Debug for IrohBusTransport {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.inner.fmt(f)
    }
}

impl IrohBusTransport {
    /// Bind an `iroh 1.7.0` QUIC endpoint and accept router configured by `config`.
    pub async fn bind(config: IrohBusConfig) -> BusResult<Self> {
        let mut effective_authorizer = config.multi_scope_authorizer.unwrap_or_default();
        if let Some(swarm_authz) = config.authorizer {
            effective_authorizer.register_swarm_authorizer(swarm_authz);
        }

        let relay_disabled_local_only = matches!(config.relay, RelayConfig::DisabledLocalOnly);
        if !relay_disabled_local_only && !effective_authorizer.has_any_authorizer() {
            return Err(BusError::InvalidState(
                "MultiScopeAuthorizer (MeshNodeAuthorizer or JoinCertAuthorizer) is required when relay networking is enabled (ADR 0016/0019)"
                    .to_owned(),
            ));
        }

        let stream_authorizer = Arc::new(EpsilonStreamAuthorizer::new(
            effective_authorizer,
            config.local_node_cert,
            config.local_join_cert,
            config.local_swarm_certs,
        ));

        let inner_config = iroh_mesh_bus::IrohBusConfig {
            key_source: config.key_source,
            relay: config.relay,
            alpn_config: BusAlpnConfig::epsilon_default(),
            authorizer: stream_authorizer,
            clock: config.clock,
            handshake_timeout: config.handshake_timeout,
            frame_timeout: config.frame_timeout,
            pooled_liveness_timeout: config.pooled_liveness_timeout,
            max_inbox_frames: config.max_inbox_frames,
            max_rpc_streams: config.max_rpc_streams,
            max_endpoint_observations: config.max_endpoint_observations,
            max_concurrent_streams: config.max_concurrent_streams,
            bind_port: config.bind_port,
            bind_port_strict: config.bind_port_strict,
            daemon_version: config.daemon_version,
            capabilities: config.capabilities,
        };

        let inner = iroh_mesh_bus::IrohBusTransport::bind(inner_config).await?;
        Ok(Self { inner })
    }

    /// Return the local `iroh` [`EndpointId`] (matches `local_peer_id()`).
    pub fn local_endpoint_id(&self) -> EndpointId {
        self.inner.local_endpoint_id()
    }

    /// Return the current local [`EndpointAddr`] (direct IP sockets + active relay URL if any).
    pub fn local_endpoint_addr(&self) -> EndpointAddr {
        self.inner.local_endpoint_addr()
    }

    /// Return the currently bound local UDP socket addresses.
    pub fn bound_sockets(&self) -> Vec<SocketAddr> {
        self.inner.bound_sockets()
    }

    /// Return the active home relay URL string, if relay networking is enabled and connected.
    pub fn local_relay_url(&self) -> Option<String> {
        self.inner.local_relay_url()
    }

    /// Return the latest [`LocalEndpointSnapshot`] for Layer A/B/C announcements.
    pub fn local_endpoint_snapshot(&self) -> LocalEndpointSnapshot {
        self.inner.local_endpoint_snapshot()
    }

    /// Return current direct socket addresses formatted as strings.
    pub fn current_direct_addrs(&self) -> Vec<String> {
        self.inner.current_direct_addrs()
    }

    /// Return the current relay URL string (active home relay or configured custom relay).
    pub fn current_relay_url(&self) -> Option<String> {
        self.inner.current_relay_url()
    }

    /// Subscribe to reactive local address / home-relay changes (ADR 0024).
    pub fn watch_local_addr(&self) -> watch::Receiver<LocalEndpointSnapshot> {
        self.inner.watch_local_addr()
    }

    /// Subscribe to monotonic revocation generation updates (`SEC-07`) so active RPC handlers
    /// can drop in-flight streams immediately upon peer or certificate revocation.
    pub fn subscribe_revocations(&self) -> watch::Receiver<u64> {
        self.inner.subscribe_revocations()
    }

    /// Look up the currently registered [`EndpointAddr`] for `peer`, if any.
    pub fn peer_endpoint_addr(&self, peer: &PeerId) -> Option<EndpointAddr> {
        self.inner.peer_endpoint_addr(peer)
    }

    /// Return the current number of tracked active QUIC connections (inbound + outbound).
    pub fn active_connection_count(&self) -> usize {
        self.inner.active_connection_count()
    }

    /// Receive the next authenticated inbound bus frame including its live verified
    /// [`AuthorizedNode`] (when authenticated on `StreamScope::MeshControl`, `SEC-02`).
    ///
    /// Shares the same underlying inbox queue as [`BusTransport::recv_frame`].
    pub async fn recv_authenticated_frame(&self) -> BusResult<Option<AuthenticatedInboundFrame>> {
        self.inner.recv_authenticated_frame().await
    }

    /// Accept the next mutually authenticated full-duplex `/epsilon/rpc/1` stream.
    ///
    /// Returns `None` once the transport shuts down or if [`Self::take_rpc_stream_rx`] was called.
    pub async fn accept_rpc_stream(&self) -> Option<AuthenticatedRpcStream> {
        self.inner.accept_rpc_stream().await
    }

    /// Take direct ownership of the bounded inbound `/epsilon/rpc/1` stream receiver.
    pub async fn take_rpc_stream_rx(&self) -> Option<mpsc::Receiver<AuthenticatedRpcStream>> {
        self.inner.take_rpc_stream_rx().await
    }

    /// Take direct ownership of the bounded inbound `/epsilon/pair/1` stream receiver (ADR 0024).
    pub async fn take_pair_stream_rx(&self) -> Option<mpsc::Receiver<InboundPairStream>> {
        self.inner.take_pair_stream_rx().await
    }

    /// Dial a peer over `/epsilon/pair/1` using the live transport's `iroh` endpoint and open
    /// a single pairing bi-stream (`(SendStream, RecvStream, Connection)`).
    pub async fn open_pair_stream(
        &self,
        target_peer_id: &PeerId,
        direct_addrs: &[SocketAddr],
        relay_url: Option<&str>,
    ) -> BusResult<(SendStream, RecvStream, Connection)> {
        self.inner
            .open_pair_stream(target_peer_id, direct_addrs, relay_url)
            .await
    }

    /// Take direct ownership of the bounded post-auth [`PeerEndpointObserved`] notification receiver.
    pub async fn take_endpoint_observed_rx(&self) -> Option<mpsc::Receiver<PeerEndpointObserved>> {
        self.inner.take_endpoint_observed_rx().await
    }

    /// Drain all currently buffered [`PeerEndpointObserved`] notifications without blocking.
    pub async fn poll_observed_endpoints(&self) -> Vec<PeerEndpointObserved> {
        self.inner.poll_observed_endpoints().await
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
        self.inner
            .apply_observed_peer_endpoint(peer_id, direct_addrs, relay_url)
            .await
    }

    /// Read real-time `iroh 1.7.0` path, RTT, and negotiated capability telemetry for `peer`.
    pub async fn peer_telemetry(&self, peer: &PeerId) -> PeerTransportTelemetry {
        self.inner.peer_telemetry(peer).await
    }

    /// Read real-time `iroh 1.7.0` path, RTT, and negotiated capability telemetry for all known
    /// peers (registered, connected, or previously handshaked).
    pub async fn all_peer_telemetry(&self) -> BTreeMap<PeerId, PeerTransportTelemetry> {
        self.inner.all_peer_telemetry().await
    }

    /// Wait up to `timeout` for the `iroh` endpoint to complete home relay & address discovery
    /// (`Endpoint::online()`).
    pub async fn wait_online(&self, timeout: Duration) -> bool {
        self.inner.wait_online(timeout).await
    }

    /// Register or update a peer's [`EndpointAddr`] for direct/relay dialing.
    pub fn register_peer_addr(&self, addr: EndpointAddr) -> BusResult<PeerId> {
        self.inner.register_peer_addr(addr)
    }

    /// Build and register a peer's [`EndpointAddr`] from string socket addresses and an optional
    /// HTTP(S) relay URL, failing closed on any invalid peer ID, socket address, or relay URL.
    pub fn register_peer_endpoints(
        &self,
        peer_id: &PeerId,
        direct_addrs: &[String],
        relay_url: Option<&str>,
    ) -> BusResult<()> {
        self.inner
            .register_peer_endpoints(peer_id, direct_addrs, relay_url)
    }

    /// Remove a previously registered peer address and close any active or cached outbound connections.
    pub fn remove_peer_addr(&self, peer: &PeerId) {
        self.inner.remove_peer_addr(peer);
    }

    /// Set or replace the live [`MeshNodeAuthorizer`] used for `StreamScope::MeshControl` and
    /// `/epsilon/rpc/1` streams. Immediately terminates active inbound+outbound mesh connections
    /// and bumps `revocation_watch` when changed (`SEC-07`).
    pub fn set_mesh_authorizer(&self, authz: Option<MeshNodeAuthorizer>) -> BusResult<()> {
        if self.inner.authorizer().set_mesh_authorizer(authz)? {
            self.inner.close_connections_matching(
                ActiveConnAuthSnapshot::matches_primary_scope,
                b"mesh revoked",
            );
        }
        Ok(())
    }

    /// Register or replace a per-swarm [`JoinCertAuthorizer`] on this live transport.
    pub fn register_swarm_authorizer(&self, authz: JoinCertAuthorizer) -> BusResult<()> {
        self.inner.authorizer().register_swarm_authorizer(authz)
    }

    /// Remove a registered per-swarm [`JoinCertAuthorizer`] and close matching active connections.
    pub fn remove_swarm_authorizer(
        &self,
        swarm_id: &SwarmId,
    ) -> BusResult<Option<JoinCertAuthorizer>> {
        let removed = self.inner.authorizer().remove_swarm_authorizer(swarm_id)?;
        if removed.is_some() {
            self.inner.close_connections_matching(
                |snap| snap.matches_scope_id(swarm_id.as_str()),
                b"swarm authorizer removed",
            );
        }
        Ok(removed)
    }

    /// Replace the local peer's presented Personal Mesh [`SignedNodeCert`].
    pub fn update_local_node_cert(&self, cert: Option<SignedNodeCert>) -> BusResult<()> {
        self.inner.authorizer().update_local_node_cert(cert)
    }

    /// Register or rotate a local [`SignedJoinCert`] for `swarm_id`.
    pub fn register_local_swarm_cert(
        &self,
        swarm_id: SwarmId,
        cert: SignedJoinCert,
    ) -> BusResult<()> {
        self.inner
            .authorizer()
            .register_local_swarm_cert(swarm_id, cert)
    }

    /// Replace the local peer's default [`SignedJoinCert`] (backwards-compatible ADR 0016 API).
    pub fn update_local_join_cert(&self, cert: Option<SignedJoinCert>) -> BusResult<()> {
        self.inner.authorizer().update_local_join_cert(cert)
    }

    /// Revoke a Personal Mesh certificate ID on this transport's live [`MeshNodeAuthorizer`],
    /// immediately terminating EVERY matching active inbound AND outbound Bus & RPC connection
    /// (including depth-1 `EphemeralVm` children enrolled by that cert!) and bumping
    /// `revocation_watch` (`SEC-07`).
    pub fn revoke_mesh_cert(&self, cert_id: impl Into<String>) -> BusResult<()> {
        let cert_id = cert_id.into();
        self.inner.authorizer().revoke_mesh_cert(cert_id.clone())?;
        self.inner.close_connections_matching(
            |snap| snap.matches_primary_cert(&cert_id),
            b"mesh revoked",
        );
        Ok(())
    }

    /// Revoke a Personal Mesh peer ID on this transport's live [`MeshNodeAuthorizer`], evict its
    /// peer address, immediately terminate EVERY matching active inbound AND outbound Bus & RPC
    /// connection (including cascading depth-1 `EphemeralVm` children enrolled by that delegate!),
    /// and bump `revocation_watch` (`SEC-07`).
    pub fn revoke_mesh_peer(&self, peer_id: PeerId) -> BusResult<()> {
        self.inner.authorizer().revoke_mesh_peer(peer_id.clone())?;
        self.inner.close_connections_matching(
            |snap| snap.matches_primary_peer(&peer_id),
            b"mesh revoked",
        );
        self.remove_peer_addr(&peer_id);
        Ok(())
    }

    /// Sync peer and certificate revocations onto this transport's live [`MeshNodeAuthorizer`],
    /// immediately closing EVERY matching active inbound AND outbound connection (including
    /// depth-1 `EphemeralVm` children) and bumping `revocation_watch` (`SEC-07`).
    pub fn sync_mesh_revocations(
        &self,
        revoked_cert_ids: impl IntoIterator<Item = String>,
        revoked_peers: impl IntoIterator<Item = PeerId>,
    ) -> BusResult<()> {
        let certs_set: BTreeSet<String> = revoked_cert_ids.into_iter().collect();
        let peers_set: BTreeSet<PeerId> = revoked_peers.into_iter().collect();
        if self
            .inner
            .authorizer()
            .sync_mesh_revocations(&certs_set, &peers_set)?
        {
            self.inner.close_connections_matching(
                |snap| snap.matches_primary_revocations(&certs_set, &peers_set),
                b"mesh revoked",
            );
            for peer_id in &peers_set {
                self.remove_peer_addr(peer_id);
            }
        }
        Ok(())
    }

    /// Revoke a `cert_id` on this transport's registered swarm [`JoinCertAuthorizer`]s and
    /// immediately close matching active inbound AND outbound connections (ADR 0016 API).
    pub fn revoke_cert(&self, cert_id: impl Into<String>) -> BusResult<()> {
        let cert_id = cert_id.into();
        self.inner.authorizer().revoke_swarm_cert_all(&cert_id)?;
        self.inner
            .close_connections_matching(|snap| snap.matches_scoped_cert(&cert_id), b"cert revoked");
        Ok(())
    }

    /// Propagate certificate revocations for `swarm_id` into this transport's matching
    /// swarm authorizer and immediately close matching active inbound+outbound connections.
    pub fn sync_swarm_revocations(
        &self,
        swarm_id: &SwarmId,
        revoked_cert_ids: impl IntoIterator<Item = String>,
    ) -> BusResult<()> {
        let certs_set: BTreeSet<String> = revoked_cert_ids.into_iter().collect();
        if self
            .inner
            .authorizer()
            .sync_swarm_revocations(swarm_id, &certs_set)?
        {
            self.inner.close_connections_matching(
                |snap| snap.matches_scope_revocations(swarm_id.as_str(), &certs_set),
                b"cert revoked",
            );
        }
        Ok(())
    }

    /// Open a mutually authenticated full-duplex `/epsilon/rpc/1` QUIC stream to `peer` (ADR 0024).
    pub async fn open_rpc_stream(&self, peer: &PeerId) -> BusResult<AuthenticatedRpcStream> {
        self.inner.open_rpc_stream(peer).await
    }

    /// Send an application frame to `peer` under an explicit [`StreamScope`]
    /// (`MeshControl` or `Swarm { swarm_id, project }`) (`[D66]`, ADR 0019).
    pub async fn send_scoped_frame(
        &self,
        peer: &PeerId,
        alpn: &str,
        scope: StreamScope,
        payload: &[u8],
    ) -> BusResult<()> {
        self.inner
            .send_scoped_frame(peer, alpn, scope, payload)
            .await
    }

    /// Gracefully shut down the `iroh` router, close all active inbound & outbound connections,
    /// and signal EOF to any pending receivers. Idempotent.
    pub async fn shutdown(&self) -> BusResult<()> {
        self.inner.shutdown().await
    }
}

#[async_trait]
impl BusTransport for IrohBusTransport {
    fn layer(&self) -> TransportLayer {
        self.inner.layer()
    }

    fn local_peer_id(&self) -> &PeerId {
        self.inner.local_peer_id()
    }

    async fn send_frame(&self, peer: &PeerId, alpn: &str, payload: Vec<u8>) -> BusResult<()> {
        self.inner.send_frame(peer, alpn, payload).await
    }

    async fn recv_frame(&self) -> BusResult<Option<(PeerId, String, Vec<u8>)>> {
        self.inner.recv_frame().await
    }
}
