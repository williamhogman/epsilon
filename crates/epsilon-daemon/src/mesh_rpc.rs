//! Daemon JSON-RPC handlers and live `iroh` listener lifecycle for the Personal Mesh
//! (`[D66]`, `[D67]`, `PR-08`, ADR 0019):
//! - Durable `0600` atomic symlink-guarded state under `<home>/mesh/`:
//!   - `ca.key`: OwnerDevice Personal Mesh Root CA Ed25519 key (zeroized on drop, never exposed)
//!   - `node.cert.json`: local node's `SignedNodeCert`
//!   - `peers.json`: `PeerStore` JSON
//! - Fail-closed `#[serde(deny_unknown_fields)]` RPCs:
//!   - `mesh.init`, `mesh.status`, `mesh.invite`, `mesh.join`, `mesh.pair`, `mesh.list`,
//!     `mesh.revoke`, `mesh.ca.export`

use std::collections::VecDeque;
use std::fmt;
use std::fs::{self, OpenOptions};
use std::io::{ErrorKind, Read, Write};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering, compiler_fence};
use std::time::Duration;

use epsilon_bus::{
    AuthorizedNode, CHACHA20_POLY1305_KEY_LEN, ChaCha20Poly1305Cipher, Ed25519KeyPair,
    Ed25519KeyPairExt, Ed25519Verifier, IrohBusConfig, IrohBusTransport, KeySource,
    PeerTransportTelemetry, RelayConfig, RendezvousClient, SwarmKey, sign_contact_card_v1,
    validate_http_relay_url,
};
use epsilon_core::{
    CoreError, CoreResult, EnvelopeCipher, MeshNodeAuthorizer, MultiScopeAuthorizer, PeerStore,
    constant_time_eq, encode_base64, issue_delegated_ephemeral_cert, issue_root_node_cert,
    sign_peer_endpoint_record,
};
use epsilon_proto::{
    ALPN_DISPATCH, ALPN_MESH_CTRL, ALPN_RPC_PROXY, ALPN_SWARM_SYNC, DispatchAck, DispatchWireFrame,
    MAX_NODE_LABEL_LEN, MESH_INVITE_TOKEN_VERSION, MeshInviteToken, NodeCapabilities,
    NodeCertClaims, NodeHealthState, NodeTrustTier, PeerId, PeerRecord, ProjectSlug,
    RemoteDispatchRequest, RpcError, RpcProxyRequest, RpcProxyWireFrame, SignedNodeCert,
    SignedPeerEndpointRecord, StreamScope, TransportPath,
};
use rand::TryRngCore;
use rand::rngs::OsRng;
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use tokio::sync::{Notify, OwnedSemaphorePermit, Semaphore};
use tokio::task::JoinSet;
use tracing::warn;

use crate::mesh_authz::{RpcCallerContext, VerifiedMeshPeer};
use crate::mesh_sync::MeshControlFrame;
use crate::server::serve_stream_with_caller;
use crate::state::{DaemonState, map_core_err, map_serde_err, parse_optional_params, parse_params};

/// Default validity window for a root-issued node certificate when `ttl_ms` is omitted (365 days).
pub const DEFAULT_ROOT_NODE_CERT_TTL_MS: u64 = 365 * 24 * 60 * 60 * 1000;

/// Derive a blinded 64-hex relay slot identifier from a daemon's static X25519 tunnel public key.
/// Never exposes the raw `PeerId` or static key bytes to the blind relay coordinator.
pub fn derive_daemon_relay_slot_id(
    tunnel_x25519_pubkey: &[u8; epsilon_crypto::X25519_KEY_LEN],
) -> String {
    let mut preimage = Vec::with_capacity(18 + epsilon_crypto::X25519_KEY_LEN);
    preimage.extend_from_slice(b"eps-relay-slot-v1\0");
    preimage.extend_from_slice(tunnel_x25519_pubkey);
    epsilon_crypto::sha256_hex(&preimage)
}

/// Canonicalize a relay/coordinator URL into an origin string `<scheme>://<host>[:<port>]`
/// used for origin-binding daemon relay slot claim tokens (`PR-08`, ADR 0027).
///
/// - Permits schemes `https`, `wss`, `http`, `ws` ONLY, normalizing `wss` -> `https` and
///   `ws` -> `http` so `https://coord.example` and `wss://coord.example:443/v1/relay/daemon/<slot>/ws`
///   produce the exact same canonical origin `https://coord.example`.
/// - Rejects userinfo (`username`/`password`), missing host, or invalid/zero port.
/// - Lowercases ASCII hostnames, brackets IPv6 literals, omits default ports (`443` for `https`,
///   `80` for `http`), preserves explicit non-default ports, and strips path/query/fragment.
pub fn canonicalize_relay_claim_origin(raw_url: &str) -> CoreResult<String> {
    if raw_url.is_empty()
        || raw_url
            .bytes()
            .any(|b| b.is_ascii_control() || b.is_ascii_whitespace())
    {
        return Err(CoreError::InvalidState(format!(
            "relay origin URL '{raw_url}' is empty or contains whitespace/control characters"
        )));
    }
    let parsed = url::Url::parse(raw_url).map_err(|e| {
        CoreError::InvalidState(format!("invalid relay origin URL '{raw_url}': {e}"))
    })?;
    let scheme = match parsed.scheme() {
        "https" | "wss" => "https",
        "http" | "ws" => "http",
        other => {
            return Err(CoreError::InvalidState(format!(
                "relay origin URL '{raw_url}' uses disallowed scheme '{other}'"
            )));
        }
    };
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err(CoreError::InvalidState(format!(
            "relay origin URL '{raw_url}' must not include userinfo"
        )));
    }
    let host = match parsed.host() {
        Some(url::Host::Domain(domain)) => {
            if domain.is_empty()
                || domain.starts_with('.')
                || domain.contains("..")
                || domain.ends_with("..")
            {
                return Err(CoreError::InvalidState(format!(
                    "relay origin URL '{raw_url}' has invalid domain host '{domain}'"
                )));
            }
            let normalized = domain.strip_suffix('.').unwrap_or(domain);
            if normalized.is_empty() {
                return Err(CoreError::InvalidState(format!(
                    "relay origin URL '{raw_url}' has empty domain host"
                )));
            }
            normalized.to_ascii_lowercase()
        }
        Some(url::Host::Ipv4(v4)) => v4.to_string(),
        Some(url::Host::Ipv6(v6)) => format!("[{v6}]"),
        None => {
            return Err(CoreError::InvalidState(format!(
                "relay origin URL '{raw_url}' is missing host"
            )));
        }
    };
    let port = match parsed.port() {
        Some(0) => {
            return Err(CoreError::InvalidState(format!(
                "relay origin URL '{raw_url}' has invalid port 0"
            )));
        }
        Some(443) if scheme == "https" => None,
        Some(80) if scheme == "http" => None,
        other => other,
    };
    Ok(match port {
        Some(p) => format!("{scheme}://{host}:{p}"),
        None => format!("{scheme}://{host}"),
    })
}

/// Derive a daemon-only, origin-bound 64-hex blind-relay slot ownership proof (`slot_claim_token`)
/// via RFC 5869 `HKDF-SHA256`:
/// - `salt = slot_id.as_bytes()`
/// - `ikm  = tunnel_x25519_key.secret_bytes()`
/// - `info = b"eps-relay-slot-claim-v2\0" || canonical_origin.as_bytes()`
///
/// Origin-binding prevents a compromised or rogue coordinator from replaying a harvested claim
/// token to evict or hijack the daemon's slot on an honest coordinator.
pub fn derive_daemon_relay_claim_token(
    tunnel_x25519_key: &epsilon_crypto::X25519KeyPair,
    slot_id: &str,
    relay_origin: &str,
) -> CoreResult<epsilon_crypto::Zeroizing<String>> {
    if slot_id.is_empty() {
        return Err(CoreError::InvalidState(
            "relay slot_id must not be empty".to_owned(),
        ));
    }
    let canonical_origin = canonicalize_relay_claim_origin(relay_origin)?;
    let mut info = Vec::with_capacity(24 + canonical_origin.len());
    info.extend_from_slice(b"eps-relay-slot-claim-v2\0");
    info.extend_from_slice(canonical_origin.as_bytes());
    let raw = epsilon_crypto::Zeroizing::new(
        epsilon_crypto::hkdf_sha256(
            slot_id.as_bytes(),
            tunnel_x25519_key.secret_bytes(),
            &info,
            32,
        )
        .expect("32-byte HKDF-SHA256 output is always valid"),
    );
    Ok(epsilon_crypto::Zeroizing::new(hex::encode(&*raw)))
}

/// Maximum permitted validity window for any issued Personal Mesh node certificate (5 years).
pub const MAX_NODE_CERT_TTL_MS: u64 = 5 * 365 * 24 * 60 * 60 * 1000;

/// Maximum JSON file size loaded from `<home>/mesh/{node.cert.json,peers.json}` (4 MiB, `PR-08`).
pub(crate) const MAX_MESH_JSON_BYTES: u64 = 4 * 1024 * 1024;

/// Maximum direct socket addresses accepted per peer record (`PR-08`).
const MAX_DIRECT_ADDRS: usize = 32;

/// Encrypted CA recovery bundle schema version.
const CA_RECOVERY_VERSION: u32 = 1;

/// Bounded wait for `iroh` home relay and direct IP discovery before returning concrete
/// endpoint metadata from mesh RPCs (0ms no-op when `RelayConfig::DisabledLocalOnly`, `[D8]`).
pub(crate) const IROH_ONLINE_WAIT_TIMEOUT: Duration = Duration::from_secs(5);

/// Bounded maximum concurrent in-flight inbound `iroh` handler tasks (`PR-08`).
const MAX_INBOUND_IROH_CONCURRENCY: usize = 16;

/// Bounded FIFO buffer for inbound `iroh` request frames awaiting a concurrency permit so
/// `transport.recv_authenticated_frame()` NEVER blocks on `Semaphore::acquire_owned()` and
/// `RpcProxyResponse` / `DispatchAck` delivery can never be starved (`PR-08`).
const MAX_INBOUND_IROH_QUEUE: usize = 128;

/// Bounded maximum concurrent in-flight inbound `DispatchAck` handler tasks (`PR-08`).
/// Dedicated semaphore separate from `MAX_INBOUND_IROH_CONCURRENCY` so ACK handling is offloaded
/// off the inline supervisor loop (preventing `swarm_arc` contention from stalling other ALPNs)
/// while never being starved behind saturated inbound request permits.
const MAX_INBOUND_IROH_ACK_CONCURRENCY: usize = 16;

/// Bounded FIFO buffer for inbound `DispatchAck` frames awaiting an ACK concurrency permit.
const MAX_INBOUND_IROH_ACK_QUEUE: usize = 128;

/// Bounded maximum concurrent active `/epsilon/rpc/1` remote RPC streams per daemon (`SEC-12`).
const MAX_CONCURRENT_REMOTE_RPC_STREAMS: usize = 64;

/// Filename under `<home>/mesh/` storing the soft hint for the last bound UDP port (ADR 0024).
const LAST_UDP_PORT_FILENAME: &str = "last_udp_port";

/// Short coalescing window for Layer-A peer endpoint persistence to `<home>/mesh/peers.json`.
const ENDPOINT_PERSIST_DEBOUNCE: Duration = Duration::from_millis(25);

enum InboundRequestJob {
    RpcProxy {
        from_peer: PeerId,
        auth_node: Option<AuthorizedNode>,
        req: Box<RpcProxyRequest>,
    },
    Dispatch {
        from_peer: PeerId,
        req: Box<RemoteDispatchRequest>,
    },
    MeshCtrl {
        from_peer: PeerId,
        payload: Vec<u8>,
    },
    SwarmSync {
        from_peer: PeerId,
        payload: Vec<u8>,
    },
}

impl InboundRequestJob {
    fn alpn(&self) -> &'static str {
        match self {
            Self::RpcProxy { .. } => ALPN_RPC_PROXY,
            Self::Dispatch { .. } => ALPN_DISPATCH,
            Self::MeshCtrl { .. } => ALPN_MESH_CTRL,
            Self::SwarmSync { .. } => ALPN_SWARM_SYNC,
        }
    }

    fn sender(&self) -> &PeerId {
        match self {
            Self::RpcProxy { from_peer, .. }
            | Self::Dispatch { from_peer, .. }
            | Self::MeshCtrl { from_peer, .. }
            | Self::SwarmSync { from_peer, .. } => from_peer,
        }
    }
}

fn spawn_inbound_request_job(
    in_flight: &mut JoinSet<()>,
    state: Arc<DaemonState>,
    permit: OwnedSemaphorePermit,
    job: InboundRequestJob,
) {
    in_flight.spawn(async move {
        let _permit = permit;
        match job {
            InboundRequestJob::RpcProxy {
                from_peer,
                auth_node,
                req,
            } => {
                if let Err(err) = state
                    .handle_inbound_rpc_proxy_request_with_auth(&from_peer, auth_node, *req)
                    .await
                {
                    warn!("rejecting inbound ALPN_RPC_PROXY request from '{from_peer}': {err}");
                }
            }
            InboundRequestJob::Dispatch { from_peer, req } => {
                if let Err(err) = state
                    .handle_inbound_dispatch_request(&from_peer, *req)
                    .await
                {
                    warn!("rejecting inbound ALPN_DISPATCH request from '{from_peer}': {err}");
                }
            }
            InboundRequestJob::MeshCtrl { from_peer, payload } => {
                if let Err(err) = state.handle_mesh_control_frame(&from_peer, &payload).await {
                    warn!("rejecting inbound ALPN_MESH_CTRL frame from '{from_peer}': {err}");
                }
            }
            InboundRequestJob::SwarmSync { from_peer, payload } => {
                if let Err(err) = state
                    .ingest_direct_swarm_sync_frame(&from_peer, &payload)
                    .await
                {
                    warn!("rejecting inbound ALPN_SWARM_SYNC frame from '{from_peer}': {err}");
                }
            }
        }
    });
}

fn spawn_inbound_dispatch_ack_job(
    in_flight: &mut JoinSet<()>,
    state: Arc<DaemonState>,
    permit: OwnedSemaphorePermit,
    from_peer: PeerId,
    ack: DispatchAck,
) {
    in_flight.spawn(async move {
        let _permit = permit;
        if let Err(err) = state.handle_inbound_dispatch_ack(&from_peer, ack).await {
            warn!("rejecting inbound ALPN_DISPATCH ack from '{from_peer}': {err}");
        }
    });
}

/// RAII guard guaranteeing `iroh_inbound_supervisor_active_gen` is cleared strictly for this
/// spawn's generation and pending response/ack waiters are woken on exit, panic, or abort.
struct SupervisorActiveGuard {
    active_gen: Arc<AtomicU64>,
    generation: u64,
    proxy_notify: Arc<Notify>,
    dispatch_notify: Arc<Notify>,
}

impl Drop for SupervisorActiveGuard {
    fn drop(&mut self) {
        let _ = self.active_gen.compare_exchange(
            self.generation,
            0,
            Ordering::SeqCst,
            Ordering::SeqCst,
        );
        self.proxy_notify.notify_waiters();
        self.dispatch_notify.notify_waiters();
    }
}

// -----------------------------------------------------------------------------
// Typed fail-closed RPC parameter structs (`#[serde(deny_unknown_fields)]`)
// -----------------------------------------------------------------------------

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct MeshInitParams {
    label: String,
    #[serde(default)]
    ttl_ms: Option<u64>,
    #[serde(default)]
    capabilities: Option<NodeCapabilities>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct MeshStatusParams {
    #[serde(default)]
    ensure_listener: bool,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct MeshInviteParams {
    peer_id: PeerId,
    label: String,
    trust_tier: NodeTrustTier,
    #[serde(default)]
    can_enroll_ephemeral: bool,
    #[serde(default)]
    allowed_projects: Vec<ProjectSlug>,
    ttl_ms: u64,
    #[serde(default)]
    relay_url: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct MeshJoinParams {
    token: MeshInviteToken,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct MeshPairParams {
    cert: SignedNodeCert,
    #[serde(default)]
    direct_addrs: Vec<String>,
    #[serde(default)]
    relay_url: Option<String>,
    #[serde(default)]
    capabilities: Option<NodeCapabilities>,
}

#[derive(Debug, Deserialize)]
struct MeshListParams {}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct MeshRevokeParams {
    #[serde(default)]
    peer_id: Option<PeerId>,
    #[serde(default)]
    cert_id: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct MeshCaExportParams {
    recovery_key_hex: String,
}

impl fmt::Debug for MeshCaExportParams {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MeshCaExportParams")
            .field("recovery_key_hex", &"<redacted>")
            .finish()
    }
}

impl Drop for MeshCaExportParams {
    fn drop(&mut self) {
        zeroize_string(&mut self.recovery_key_hex);
    }
}

/// Encrypted Personal Mesh Root CA recovery bundle (ChaCha20-Poly1305 AEAD, ADR 0019).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EncryptedCaRecovery {
    pub version: u32,
    pub ca_public_key_hex: String,
    pub nonce_b64: String,
    pub ciphertext_b64: String,
}

// -----------------------------------------------------------------------------
// DaemonState Personal Mesh Lifecycle & RPC Handlers
// -----------------------------------------------------------------------------

impl DaemonState {
    /// Reload persisted Personal Mesh state (if present) and start the live `iroh` listener when
    /// mesh state exists or `DaemonConfig::enable_iroh_listener` is enabled.
    pub(crate) async fn reload_persisted_mesh(self: &Arc<Self>) -> CoreResult<()> {
        let _guard = self.mesh_lock().lock().await;
        let mesh_dir = self.mesh_dir();
        let node_cert_path = self.mesh_node_cert_path();
        let peers_path = self.mesh_peers_path();

        let (node_cert, peer_store): (Option<SignedNodeCert>, PeerStore) =
            tokio::task::spawn_blocking(move || -> CoreResult<_> {
                let cert = read_private_json::<SignedNodeCert>(
                    &mesh_dir,
                    &node_cert_path,
                    MAX_MESH_JSON_BYTES,
                )?;
                let store =
                    read_private_json::<PeerStore>(&mesh_dir, &peers_path, MAX_MESH_JSON_BYTES)?
                        .unwrap_or_default();
                Ok((cert, store))
            })
            .await
            .map_err(|err| CoreError::Io(format!("mesh reload worker panicked: {err}")))??;

        if let Some(cert) = node_cert {
            let ca_pub = cert
                .root_ca_public_key_hex()
                .ok_or_else(|| {
                    CoreError::InvalidState(
                        "persisted mesh node.cert.json has malformed delegation chain".to_owned(),
                    )
                })?
                .to_owned();
            let mut authz = MeshNodeAuthorizer::new(ca_pub);
            peer_store.sync_revocations_to(&mut authz);
            let transport = self
                .ensure_live_iroh_transport(Some(authz), Some(cert))
                .await?;
            register_active_peers_on_transport(&transport, &peer_store);
            if self.config().enable_iroh_inbound_supervisor && !peer_store.peers().is_empty() {
                let weak_state = Arc::downgrade(self);
                let transport_clone = Arc::clone(&transport);
                tokio::spawn(async move {
                    if let Some(state) = weak_state.upgrade() {
                        let _ = state
                            .broadcast_local_endpoint_announce(&transport_clone)
                            .await;
                    }
                });
            }
        } else if self.config().enable_iroh_listener
            && matches!(
                self.config().iroh_relay_config,
                RelayConfig::DisabledLocalOnly
            )
        {
            // Never open an unauthenticated public/custom relay listener before `mesh.init` or
            // `mesh.join` configures a fail-closed `MultiScopeAuthorizer` (`PR-08`, ADR 0016/0019).
            let _ = self.ensure_live_iroh_transport(None, None).await?;
        }

        Ok(())
    }

    pub(crate) async fn rpc_mesh_init(self: &Arc<Self>, params: Value) -> Result<Value, RpcError> {
        let params: MeshInitParams = parse_params(params)?;
        validate_label_rpc(&params.label)?;
        let ttl_ms = params.ttl_ms.unwrap_or(DEFAULT_ROOT_NODE_CERT_TTL_MS);
        validate_ttl_rpc(ttl_ms)?;

        let _mesh_guard = self.mesh_lock().lock().await;
        let mesh_dir = self.mesh_dir();
        let ca_key_path = self.mesh_ca_key_path();
        let node_cert_path = self.mesh_node_cert_path();
        let peers_path = self.mesh_peers_path();

        let bus_key = self.load_or_generate_bus_identity_key().await?;
        let local_peer_id = bus_key.peer_id();
        drop(bus_key);

        let now_ms = self.clock().now_ms();
        let expires_at_ms = now_ms.checked_add(ttl_ms).ok_or_else(|| {
            RpcError::new(
                RpcError::INVALID_PARAMS,
                "ttl_ms overflowed current timestamp",
            )
        })?;
        let cert_id = generate_mesh_cert_id()?;
        let label = params.label.clone();

        let (ca_pub_hex, self_cert, peer_store) = tokio::task::spawn_blocking(
            move || -> CoreResult<(String, SignedNodeCert, PeerStore)> {
                ensure_non_symlink_dir(&mesh_dir)?;
                if path_exists_no_symlink(&ca_key_path)? || path_exists_no_symlink(&node_cert_path)?
                {
                    return Err(CoreError::InvalidState(
                        "personal mesh is already initialized on this node".to_owned(),
                    ));
                }

                let ca_keypair = Ed25519KeyPair::try_generate()?;
                let ca_pub_hex = ca_keypair.public_key_hex();
                let claims = NodeCertClaims {
                    cert_id,
                    peer_id: local_peer_id,
                    label,
                    trust_tier: NodeTrustTier::OwnerDevice,
                    can_enroll_ephemeral: false,
                    allowed_projects: Vec::new(),
                    issued_at_ms: now_ms,
                    expires_at_ms,
                    delegation_depth: 0,
                    issuer_cert_id: None,
                };
                let self_cert = issue_root_node_cert(claims, &ca_keypair)?;

                ca_keypair.save_to_file(&ca_key_path)?;
                drop(ca_keypair);

                let peer_store = PeerStore::new();
                write_private_json_atomic(&mesh_dir, &node_cert_path, &self_cert)?;
                write_private_json_atomic(&mesh_dir, &peers_path, &peer_store)?;
                Ok((ca_pub_hex, self_cert, peer_store))
            },
        )
        .await
        .map_err(|err| {
            RpcError::new(
                RpcError::INTERNAL_ERROR,
                format!("mesh init worker panicked: {err}"),
            )
        })?
        .map_err(map_core_err)?;

        let mut authz = MeshNodeAuthorizer::new(ca_pub_hex.clone());
        peer_store.sync_revocations_to(&mut authz);
        let transport = self
            .ensure_live_iroh_transport(Some(authz), Some(self_cert.clone()))
            .await
            .map_err(map_core_err)?;
        let _ = transport.wait_online(IROH_ONLINE_WAIT_TIMEOUT).await;
        let bound_addrs = format_bound_addrs(&transport);
        let relay_url = transport.local_relay_url();

        let node_cert_json = serde_json::to_value(&self_cert).map_err(map_serde_err)?;
        let caps_json = params
            .capabilities
            .map(|c| serde_json::to_value(&c))
            .transpose()
            .map_err(map_serde_err)?;

        Ok(json!({
            "peer_id": self_cert.claims.peer_id,
            "mesh_ca_public_key_hex": ca_pub_hex,
            "node_cert": node_cert_json,
            "capabilities": caps_json,
            "iroh_listening": true,
            "iroh_relay_mode": self.config().iroh_relay_config.mode_str(),
            "relay_url": relay_url,
            "bound_addrs": bound_addrs,
        }))
    }

    pub(crate) async fn rpc_mesh_status(
        self: &Arc<Self>,
        params: Value,
    ) -> Result<Value, RpcError> {
        let params: MeshStatusParams = parse_optional_params(params)?;
        let _mesh_guard = self.mesh_lock().lock().await;

        let bus_key = self.load_or_generate_bus_identity_key().await?;
        let peer_id = bus_key.peer_id();
        drop(bus_key);
        let tunnel_key = self.load_or_generate_tunnel_x25519_key().await?;
        let tunnel_x25519_pubkey_hex = tunnel_key.public_key_hex();
        let relay_slot_id = derive_daemon_relay_slot_id(&tunnel_key.public_key_bytes());
        drop(tunnel_key);
        let loopback_ws_port = self.loopback_ws_port();

        let mesh_dir = self.mesh_dir();
        let ca_key_path = self.mesh_ca_key_path();
        let node_cert_path = self.mesh_node_cert_path();
        let peers_path = self.mesh_peers_path();

        let (has_root_ca, node_cert, peer_store) = tokio::task::spawn_blocking(
            move || -> CoreResult<(bool, Option<SignedNodeCert>, PeerStore)> {
                let has_ca = path_exists_no_symlink(&ca_key_path)?;
                let cert = read_private_json::<SignedNodeCert>(
                    &mesh_dir,
                    &node_cert_path,
                    MAX_MESH_JSON_BYTES,
                )?;
                let store =
                    read_private_json::<PeerStore>(&mesh_dir, &peers_path, MAX_MESH_JSON_BYTES)?
                        .unwrap_or_default();
                Ok((has_ca, cert, store))
            },
        )
        .await
        .map_err(|err| {
            RpcError::new(
                RpcError::INTERNAL_ERROR,
                format!("mesh status worker panicked: {err}"),
            )
        })?
        .map_err(map_core_err)?;

        let mut transport_opt = self.iroh_transport_slot().lock().await.clone();
        if transport_opt.is_none() && params.ensure_listener {
            if let Some(ref cert) = node_cert {
                let ca_pub = cert
                    .root_ca_public_key_hex()
                    .ok_or_else(|| {
                        map_core_err(CoreError::InvalidState(
                            "persisted mesh node.cert.json has malformed delegation chain"
                                .to_owned(),
                        ))
                    })?
                    .to_owned();
                let mut authz = MeshNodeAuthorizer::new(ca_pub);
                peer_store.sync_revocations_to(&mut authz);
                let transport = self
                    .ensure_live_iroh_transport(Some(authz), Some(cert.clone()))
                    .await
                    .map_err(map_core_err)?;
                register_active_peers_on_transport(&transport, &peer_store);
                transport_opt = Some(transport);
            } else if matches!(
                self.config().iroh_relay_config,
                RelayConfig::DisabledLocalOnly
            ) {
                let transport = self
                    .ensure_live_iroh_transport(None, None)
                    .await
                    .map_err(map_core_err)?;
                transport_opt = Some(transport);
            }
        }
        if let Some(ref transport) = transport_opt {
            let needs_relay_discovery = transport.local_relay_url().is_none()
                && !matches!(
                    self.config().iroh_relay_config,
                    RelayConfig::DisabledLocalOnly
                );
            if params.ensure_listener || needs_relay_discovery {
                let _ = transport.wait_online(IROH_ONLINE_WAIT_TIMEOUT).await;
            }
        }
        let (iroh_listening, bound_addrs, relay_url, telemetry_map) = match transport_opt {
            Some(ref transport) => (
                true,
                format_bound_addrs(transport),
                transport.local_relay_url(),
                transport.all_peer_telemetry().await,
            ),
            None => (false, Vec::new(), None, std::collections::BTreeMap::new()),
        };

        let peer_telemetry: Vec<Value> = peer_store
            .peers()
            .values()
            .filter(|rec| rec.peer_id != peer_id)
            .map(|rec| build_peer_telemetry_json(rec, &peer_store, telemetry_map.get(&rec.peer_id)))
            .collect();

        let initialized = node_cert.is_some();
        let mesh_ca_public_key_hex = node_cert
            .as_ref()
            .and_then(|c| c.root_ca_public_key_hex().map(str::to_owned));
        let peer_count = peer_store.peers().len();
        let revoked_count = peer_store
            .revoked_peers()
            .len()
            .max(peer_store.revoked_cert_ids().len());
        let node_cert_json = serde_json::to_value(&node_cert).map_err(map_serde_err)?;
        let relay_summary = self.relay_summary().await;
        let relay_summary_json = serde_json::to_value(&relay_summary).map_err(map_serde_err)?;

        Ok(json!({
            "peer_id": peer_id,
            "initialized": initialized,
            "has_root_ca": has_root_ca,
            "mesh_ca_public_key_hex": mesh_ca_public_key_hex,
            "node_cert": node_cert_json,
            "tunnel_x25519_pubkey_hex": tunnel_x25519_pubkey_hex,
            "relay_slot_id": relay_slot_id,
            "loopback_ws_port": loopback_ws_port,
            "iroh_listening": iroh_listening,
            "iroh_relay_mode": self.config().iroh_relay_config.mode_str(),
            "relay_url": relay_url,
            "relay": relay_summary_json,
            "bound_addrs": bound_addrs,
            "peer_count": peer_count,
            "revoked_count": revoked_count,
            "peer_telemetry": peer_telemetry,
        }))
    }

    pub(crate) async fn rpc_mesh_invite(
        self: &Arc<Self>,
        params: Value,
    ) -> Result<Value, RpcError> {
        let params: MeshInviteParams = parse_params(params)?;
        PeerId::parse(params.peer_id.as_str())
            .map_err(|msg| RpcError::new(RpcError::INVALID_PARAMS, msg))?;
        validate_label_rpc(&params.label)?;
        validate_ttl_rpc(params.ttl_ms)?;
        for slug in &params.allowed_projects {
            ProjectSlug::parse(slug.as_str())
                .map_err(|msg| RpcError::new(RpcError::INVALID_PARAMS, msg))?;
        }
        if let Some(ref relay_url) = params.relay_url {
            validate_http_relay_url(relay_url)
                .map_err(|err| RpcError::new(RpcError::INVALID_PARAMS, err.to_string()))?;
        }

        let _mesh_guard = self.mesh_lock().lock().await;
        let bus_key = self.load_or_generate_bus_identity_key().await?;
        let local_peer_id = bus_key.peer_id();

        let mesh_dir = self.mesh_dir();
        let ca_key_path = self.mesh_ca_key_path();
        let node_cert_path = self.mesh_node_cert_path();
        let peers_path = self.mesh_peers_path();

        let now_ms = self.clock().now_ms();
        let cert_id = generate_mesh_cert_id()?;

        let mesh_dir_read = mesh_dir.clone();
        let ca_key_path_read = ca_key_path.clone();
        let node_cert_path_read = node_cert_path.clone();
        let peers_path_read = peers_path.clone();

        let (has_ca, local_cert, mut peer_store) = tokio::task::spawn_blocking(
            move || -> CoreResult<(bool, SignedNodeCert, PeerStore)> {
                ensure_non_symlink_dir(&mesh_dir_read)?;
                let has_ca = path_exists_no_symlink(&ca_key_path_read)?;
                let local_cert = read_private_json::<SignedNodeCert>(
                    &mesh_dir_read,
                    &node_cert_path_read,
                    MAX_MESH_JSON_BYTES,
                )?
                .ok_or_else(|| {
                    CoreError::InvalidState(
                        "personal mesh is not initialized on this node (run mesh.init or mesh.join first)"
                            .to_owned(),
                    )
                })?;
                let store = read_private_json::<PeerStore>(
                    &mesh_dir_read,
                    &peers_path_read,
                    MAX_MESH_JSON_BYTES,
                )?
                .unwrap_or_default();
                Ok((has_ca, local_cert, store))
            },
        )
        .await
        .map_err(|err| {
            RpcError::new(
                RpcError::INTERNAL_ERROR,
                format!("mesh invite state worker panicked: {err}"),
            )
        })?
        .map_err(map_core_err)?;

        if peer_store.is_peer_revoked(&params.peer_id) {
            return Err(map_core_err(CoreError::InvalidState(format!(
                "cannot invite revoked peer '{}'",
                params.peer_id
            ))));
        }

        let mesh_ca_public_key_hex = local_cert
            .root_ca_public_key_hex()
            .ok_or_else(|| {
                map_core_err(CoreError::InvalidState(
                    "local node certificate has invalid delegation chain".to_owned(),
                ))
            })?
            .to_owned();

        let issued_cert = if has_ca {
            let expires_at_ms = now_ms.checked_add(params.ttl_ms).ok_or_else(|| {
                RpcError::new(
                    RpcError::INVALID_PARAMS,
                    "ttl_ms overflowed current timestamp",
                )
            })?;
            let expected_ca_pub = mesh_ca_public_key_hex.clone();
            let ca_path = ca_key_path.clone();
            let claims = NodeCertClaims {
                cert_id,
                peer_id: params.peer_id.clone(),
                label: params.label.clone(),
                trust_tier: params.trust_tier,
                can_enroll_ephemeral: params.can_enroll_ephemeral,
                allowed_projects: params.allowed_projects.clone(),
                issued_at_ms: now_ms,
                expires_at_ms,
                delegation_depth: 0,
                issuer_cert_id: None,
            };
            tokio::task::spawn_blocking(move || -> CoreResult<SignedNodeCert> {
                let ca_keypair = Ed25519KeyPair::load_from_file(&ca_path)?;
                let loaded_pub = ca_keypair.public_key_hex();
                if !constant_time_eq(loaded_pub.as_bytes(), expected_ca_pub.as_bytes()) {
                    return Err(CoreError::InvalidState(
                        "persisted ca.key public key does not match local node certificate Root CA"
                            .to_owned(),
                    ));
                }
                let cert = issue_root_node_cert(claims, &ca_keypair)?;
                drop(ca_keypair);
                Ok(cert)
            })
            .await
            .map_err(|err| {
                RpcError::new(
                    RpcError::INTERNAL_ERROR,
                    format!("mesh root CA signing worker panicked: {err}"),
                )
            })?
            .map_err(map_core_err)?
        } else {
            // Delegated enrollment via DevServer (`[D67]`).
            // Clamp TTL to remaining delegate lifetime while failing closed if delegate is expired
            // or lacks `--can-enroll-ephemeral` or violates any depth-2 invariant.
            let requested_expires = now_ms.saturating_add(params.ttl_ms);
            let clamped_expires = requested_expires.min(local_cert.claims.expires_at_ms);
            let claims = NodeCertClaims {
                cert_id,
                peer_id: params.peer_id.clone(),
                label: params.label.clone(),
                trust_tier: params.trust_tier,
                can_enroll_ephemeral: params.can_enroll_ephemeral,
                allowed_projects: params.allowed_projects.clone(),
                issued_at_ms: now_ms,
                expires_at_ms: clamped_expires,
                delegation_depth: 1,
                issuer_cert_id: Some(local_cert.claims.cert_id.clone()),
            };
            issue_delegated_ephemeral_cert(
                claims,
                &local_cert,
                &bus_key,
                &mesh_ca_public_key_hex,
                now_ms,
                &Ed25519Verifier,
            )
            .map_err(map_core_err)?
        };
        drop(bus_key);

        // Ensure live iroh transport is running so inviter_direct_addrs are concrete & reachable.
        let mut authz = MeshNodeAuthorizer::new(mesh_ca_public_key_hex.clone());
        peer_store.sync_revocations_to(&mut authz);
        let transport = self
            .ensure_live_iroh_transport(Some(authz), Some(local_cert.clone()))
            .await
            .map_err(map_core_err)?;
        let _ = transport.wait_online(IROH_ONLINE_WAIT_TIMEOUT).await;
        let inviter_direct_addrs = format_bound_addrs(&transport);
        let inviter_relay_url = params
            .relay_url
            .clone()
            .or_else(|| transport.local_relay_url());

        let token = MeshInviteToken {
            version: MESH_INVITE_TOKEN_VERSION,
            mesh_ca_public_key_hex: mesh_ca_public_key_hex.clone(),
            inviter_peer_id: local_peer_id.clone(),
            inviter_label: local_cert.claims.label.clone(),
            inviter_direct_addrs,
            inviter_relay_url,
            inviter_cert: local_cert,
            issued_cert: issued_cert.clone(),
            expires_at_ms: issued_cert.claims.expires_at_ms,
        };

        // Pre-register invited peer in PeerStore (skip self).
        if params.peer_id != local_peer_id {
            let record = PeerRecord {
                peer_id: issued_cert.claims.peer_id.clone(),
                label: issued_cert.claims.label.clone(),
                trust_tier: issued_cert.claims.trust_tier,
                can_enroll_ephemeral: issued_cert.claims.can_enroll_ephemeral,
                cert: issued_cert.clone(),
                direct_addrs: Vec::new(),
                relay_url: params.relay_url,
                capabilities: NodeCapabilities {
                    can_enroll_ephemeral: issued_cert.claims.can_enroll_ephemeral,
                    ..NodeCapabilities::default()
                },
                revoked: false,
                enrolled_by_cert_id: issued_cert.claims.issuer_cert_id.clone(),
                paired_at_ms: now_ms,
                last_seen_ms: None,
                bound_origin: None,
                tunnel_x25519_pubkey_hex: None,
                webauthn_credential: None,
            };
            peer_store.upsert_peer(record).map_err(map_core_err)?;
            let store_to_save = peer_store.clone();
            tokio::task::spawn_blocking(move || {
                write_private_json_atomic(&mesh_dir, &peers_path, &store_to_save)
            })
            .await
            .map_err(|err| {
                RpcError::new(
                    RpcError::INTERNAL_ERROR,
                    format!("mesh peers save worker panicked: {err}"),
                )
            })?
            .map_err(map_core_err)?;
        }

        let token_json = serde_json::to_value(&token).map_err(map_serde_err)?;
        let cert_json = serde_json::to_value(&issued_cert).map_err(map_serde_err)?;
        Ok(json!({
            "token": token_json,
            "cert": cert_json,
        }))
    }

    pub(crate) async fn rpc_mesh_join(self: &Arc<Self>, params: Value) -> Result<Value, RpcError> {
        let params: MeshJoinParams = parse_params(params)?;
        let token = params.token;
        if token.version != MESH_INVITE_TOKEN_VERSION {
            return Err(RpcError::new(
                RpcError::INVALID_PARAMS,
                format!(
                    "unsupported mesh invite token version {} (expected {MESH_INVITE_TOKEN_VERSION})",
                    token.version
                ),
            ));
        }
        validate_direct_addrs_rpc(&token.inviter_direct_addrs)?;
        if let Some(ref relay_url) = token.inviter_relay_url {
            validate_http_relay_url(relay_url)
                .map_err(|err| RpcError::new(RpcError::INVALID_PARAMS, err.to_string()))?;
        }

        let _mesh_guard = self.mesh_lock().lock().await;
        let bus_key = self.load_or_generate_bus_identity_key().await?;
        let local_peer_id = bus_key.peer_id();
        drop(bus_key);

        let now_ms = self.clock().now_ms();
        if now_ms >= token.expires_at_ms {
            return Err(map_core_err(CoreError::InvalidState(format!(
                "mesh invite token expired at {} (now_ms={now_ms})",
                token.expires_at_ms
            ))));
        }

        let mesh_dir = self.mesh_dir();
        let ca_key_path = self.mesh_ca_key_path();
        let node_cert_path = self.mesh_node_cert_path();
        let peers_path = self.mesh_peers_path();

        let mesh_dir_r = mesh_dir.clone();
        let ca_key_path_r = ca_key_path.clone();
        let node_cert_path_r = node_cert_path.clone();
        let peers_path_r = peers_path.clone();

        let (has_ca, existing_cert, mut peer_store) = tokio::task::spawn_blocking(
            move || -> CoreResult<(bool, Option<SignedNodeCert>, PeerStore)> {
                ensure_non_symlink_dir(&mesh_dir_r)?;
                let has_ca = path_exists_no_symlink(&ca_key_path_r)?;
                let cert = read_private_json::<SignedNodeCert>(
                    &mesh_dir_r,
                    &node_cert_path_r,
                    MAX_MESH_JSON_BYTES,
                )?;
                let store = read_private_json::<PeerStore>(
                    &mesh_dir_r,
                    &peers_path_r,
                    MAX_MESH_JSON_BYTES,
                )?
                .unwrap_or_default();
                Ok((has_ca, cert, store))
            },
        )
        .await
        .map_err(|err| {
            RpcError::new(
                RpcError::INTERNAL_ERROR,
                format!("mesh join load worker panicked: {err}"),
            )
        })?
        .map_err(map_core_err)?;

        if has_ca {
            return Err(map_core_err(CoreError::InvalidState(
                "cannot run mesh.join on a node that owns a Personal Mesh Root CA".to_owned(),
            )));
        }
        if let Some(ref prev_cert) = existing_cert {
            let prev_ca = prev_cert.root_ca_public_key_hex().unwrap_or("");
            if !constant_time_eq(prev_ca.as_bytes(), token.mesh_ca_public_key_hex.as_bytes()) {
                return Err(map_core_err(CoreError::InvalidState(
                    "node is already joined to a different Personal Mesh Root CA".to_owned(),
                )));
            }
        }

        // Verify BOTH issued_cert (bound to our local_peer_id!) and inviter_cert under token CA.
        let mut authz = MeshNodeAuthorizer::new(token.mesh_ca_public_key_hex.clone());
        peer_store.sync_revocations_to(&mut authz);

        authz
            .authorize(&token.issued_cert, &local_peer_id, now_ms, &Ed25519Verifier)
            .map_err(map_core_err)?;
        authz
            .authorize(
                &token.inviter_cert,
                &token.inviter_peer_id,
                now_ms,
                &Ed25519Verifier,
            )
            .map_err(map_core_err)?;

        if token.inviter_peer_id != local_peer_id {
            let inviter_record = PeerRecord {
                peer_id: token.inviter_peer_id.clone(),
                label: token.inviter_cert.claims.label.clone(),
                trust_tier: token.inviter_cert.claims.trust_tier,
                can_enroll_ephemeral: token.inviter_cert.claims.can_enroll_ephemeral,
                cert: token.inviter_cert.clone(),
                direct_addrs: token.inviter_direct_addrs.clone(),
                relay_url: token.inviter_relay_url.clone(),
                capabilities: NodeCapabilities {
                    can_enroll_ephemeral: token.inviter_cert.claims.can_enroll_ephemeral,
                    ..NodeCapabilities::default()
                },
                revoked: false,
                enrolled_by_cert_id: token.inviter_cert.claims.issuer_cert_id.clone(),
                paired_at_ms: now_ms,
                last_seen_ms: Some(now_ms),
                bound_origin: None,
                tunnel_x25519_pubkey_hex: None,
                webauthn_credential: None,
            };
            peer_store
                .upsert_peer(inviter_record)
                .map_err(map_core_err)?;
        }

        let issued_cert_to_save = token.issued_cert.clone();
        let store_to_save = peer_store.clone();
        tokio::task::spawn_blocking(move || -> CoreResult<()> {
            write_private_json_atomic(&mesh_dir, &node_cert_path, &issued_cert_to_save)?;
            write_private_json_atomic(&mesh_dir, &peers_path, &store_to_save)?;
            Ok(())
        })
        .await
        .map_err(|err| {
            RpcError::new(
                RpcError::INTERNAL_ERROR,
                format!("mesh join save worker panicked: {err}"),
            )
        })?
        .map_err(map_core_err)?;

        let transport = self
            .ensure_live_iroh_transport(Some(authz), Some(token.issued_cert.clone()))
            .await
            .map_err(map_core_err)?;
        register_active_peers_on_transport(&transport, &peer_store);
        let _ = transport.wait_online(IROH_ONLINE_WAIT_TIMEOUT).await;
        let bound_addrs = format_bound_addrs(&transport);
        let relay_url = transport.local_relay_url();

        let node_cert_json = serde_json::to_value(&token.issued_cert).map_err(map_serde_err)?;
        Ok(json!({
            "peer_id": local_peer_id,
            "mesh_ca_public_key_hex": token.mesh_ca_public_key_hex,
            "node_cert": node_cert_json,
            "inviter_peer_id": token.inviter_peer_id,
            "iroh_listening": true,
            "iroh_relay_mode": self.config().iroh_relay_config.mode_str(),
            "relay_url": relay_url,
            "bound_addrs": bound_addrs,
        }))
    }

    pub(crate) async fn rpc_mesh_pair(self: &Arc<Self>, params: Value) -> Result<Value, RpcError> {
        let params: MeshPairParams = parse_params(params)?;
        validate_direct_addrs_rpc(&params.direct_addrs)?;
        if let Some(ref relay_url) = params.relay_url {
            validate_http_relay_url(relay_url)
                .map_err(|err| RpcError::new(RpcError::INVALID_PARAMS, err.to_string()))?;
        }

        let _mesh_guard = self.mesh_lock().lock().await;
        let mesh_dir = self.mesh_dir();
        let node_cert_path = self.mesh_node_cert_path();
        let peers_path = self.mesh_peers_path();

        let mesh_dir_r = mesh_dir.clone();
        let node_cert_path_r = node_cert_path.clone();
        let peers_path_r = peers_path.clone();

        let (local_cert, mut peer_store) =
            tokio::task::spawn_blocking(move || -> CoreResult<(SignedNodeCert, PeerStore)> {
                ensure_non_symlink_dir(&mesh_dir_r)?;
                let local_cert = read_private_json::<SignedNodeCert>(
                    &mesh_dir_r,
                    &node_cert_path_r,
                    MAX_MESH_JSON_BYTES,
                )?
                .ok_or_else(|| {
                    CoreError::InvalidState(
                        "personal mesh is not initialized on this node (run mesh.init or mesh.join first)"
                            .to_owned(),
                    )
                })?;
                let store = read_private_json::<PeerStore>(
                    &mesh_dir_r,
                    &peers_path_r,
                    MAX_MESH_JSON_BYTES,
                )?
                .unwrap_or_default();
                Ok((local_cert, store))
            })
            .await
            .map_err(|err| {
                RpcError::new(
                    RpcError::INTERNAL_ERROR,
                    format!("mesh pair load worker panicked: {err}"),
                )
            })?
            .map_err(map_core_err)?;

        let mesh_ca_public_key_hex = local_cert
            .root_ca_public_key_hex()
            .ok_or_else(|| {
                map_core_err(CoreError::InvalidState(
                    "local node certificate has invalid delegation chain".to_owned(),
                ))
            })?
            .to_owned();

        let mut authz = MeshNodeAuthorizer::new(mesh_ca_public_key_hex);
        peer_store.sync_revocations_to(&mut authz);

        let now_ms = self.clock().now_ms();
        let peer_id = params.cert.claims.peer_id.clone();
        authz
            .authorize(&params.cert, &peer_id, now_ms, &Ed25519Verifier)
            .map_err(map_core_err)?;

        let prev_paired_at = peer_store
            .get_peer(&peer_id)
            .map(|existing| existing.paired_at_ms);
        let mut capabilities = params.capabilities.unwrap_or_default();
        capabilities.can_enroll_ephemeral = params.cert.claims.can_enroll_ephemeral;

        let enrolled_by_cert_id = params.cert.claims.issuer_cert_id.clone();
        let record = PeerRecord {
            peer_id: peer_id.clone(),
            label: params.cert.claims.label.clone(),
            trust_tier: params.cert.claims.trust_tier,
            can_enroll_ephemeral: params.cert.claims.can_enroll_ephemeral,
            cert: params.cert,
            direct_addrs: params.direct_addrs.clone(),
            relay_url: params.relay_url.clone(),
            capabilities,
            revoked: false,
            enrolled_by_cert_id,
            paired_at_ms: prev_paired_at.unwrap_or(now_ms),
            last_seen_ms: Some(now_ms),
            bound_origin: None,
            tunnel_x25519_pubkey_hex: None,
            webauthn_credential: None,
        };

        peer_store
            .upsert_peer(record.clone())
            .map_err(map_core_err)?;
        let store_to_save = peer_store.clone();
        tokio::task::spawn_blocking(move || {
            write_private_json_atomic(&mesh_dir, &peers_path, &store_to_save)
        })
        .await
        .map_err(|err| {
            RpcError::new(
                RpcError::INTERNAL_ERROR,
                format!("mesh pair save worker panicked: {err}"),
            )
        })?
        .map_err(map_core_err)?;

        let transport = self
            .ensure_live_iroh_transport(Some(authz), Some(local_cert))
            .await
            .map_err(map_core_err)?;
        if !record.direct_addrs.is_empty() || record.relay_url.is_some() {
            transport
                .register_peer_endpoints(
                    &record.peer_id,
                    &record.direct_addrs,
                    record.relay_url.as_deref(),
                )
                .map_err(map_core_err)?;
        }

        let peer_json = serde_json::to_value(&record).map_err(map_serde_err)?;
        Ok(json!({
            "peer": peer_json,
        }))
    }

    pub(crate) async fn rpc_mesh_list(&self, params: Value) -> Result<Value, RpcError> {
        let _: MeshListParams = parse_optional_params(params)?;
        let _mesh_guard = self.mesh_lock().lock().await;

        let mesh_dir = self.mesh_dir();
        let peers_path = self.mesh_peers_path();

        let peer_store = tokio::task::spawn_blocking(move || -> CoreResult<PeerStore> {
            Ok(
                read_private_json::<PeerStore>(&mesh_dir, &peers_path, MAX_MESH_JSON_BYTES)?
                    .unwrap_or_default(),
            )
        })
        .await
        .map_err(|err| {
            RpcError::new(
                RpcError::INTERNAL_ERROR,
                format!("mesh list worker panicked: {err}"),
            )
        })?
        .map_err(map_core_err)?;

        let telemetry_map = match self.iroh_transport_slot().lock().await.clone() {
            Some(transport) => transport.all_peer_telemetry().await,
            None => std::collections::BTreeMap::new(),
        };

        let mut enriched_peers: Vec<Value> = Vec::with_capacity(peer_store.peers().len());
        for rec in peer_store.peers().values() {
            let mut val = serde_json::to_value(rec).map_err(map_serde_err)?;
            if let Some(obj) = val.as_object_mut() {
                let tel =
                    build_peer_telemetry_json(rec, &peer_store, telemetry_map.get(&rec.peer_id));
                if let Some(tel_obj) = tel.as_object() {
                    for key in [
                        "transport_path",
                        "rtt_ms",
                        "active_addr",
                        "health_state",
                        "daemon_version",
                        "protocol_version",
                        "cert_expires_at_ms",
                    ] {
                        if let Some(v) = tel_obj.get(key) {
                            obj.insert(key.to_owned(), v.clone());
                        }
                    }
                }
            }
            enriched_peers.push(val);
        }

        let revoked_count = peer_store
            .revoked_peers()
            .len()
            .max(peer_store.revoked_cert_ids().len());

        Ok(json!({
            "peers": Value::Array(enriched_peers),
            "revoked_peers": serde_json::to_value(peer_store.revoked_peers()).map_err(map_serde_err)?,
            "revoked_cert_ids": serde_json::to_value(peer_store.revoked_cert_ids()).map_err(map_serde_err)?,
            "peer_count": peer_store.peers().len(),
            "revoked_count": revoked_count,
        }))
    }

    pub(crate) async fn rpc_mesh_revoke(&self, params: Value) -> Result<Value, RpcError> {
        let params: MeshRevokeParams = parse_params(params)?;
        if params.peer_id.is_none() && params.cert_id.is_none() {
            return Err(RpcError::new(
                RpcError::INVALID_PARAMS,
                "mesh.revoke requires at least one of 'peer_id' or 'cert_id'",
            ));
        }
        if let Some(ref peer_id) = params.peer_id {
            PeerId::parse(peer_id.as_str())
                .map_err(|msg| RpcError::new(RpcError::INVALID_PARAMS, msg))?;
        }
        if let Some(ref cert_id) = params.cert_id
            && (cert_id.is_empty()
                || cert_id.len() > 128
                || cert_id.chars().any(|c| c == '\0' || c.is_control()))
        {
            return Err(RpcError::new(
                RpcError::INVALID_PARAMS,
                "invalid cert_id: must be 1..=128 non-control bytes",
            ));
        }

        let _mesh_guard = self.mesh_lock().lock().await;
        let mesh_dir = self.mesh_dir();
        let node_cert_path = self.mesh_node_cert_path();
        let peers_path = self.mesh_peers_path();

        let mesh_dir_r = mesh_dir.clone();
        let node_cert_path_r = node_cert_path.clone();
        let peers_path_r = peers_path.clone();

        let mut peer_store = tokio::task::spawn_blocking(move || -> CoreResult<PeerStore> {
            ensure_non_symlink_dir(&mesh_dir_r)?;
            let local_cert = read_private_json::<SignedNodeCert>(
                &mesh_dir_r,
                &node_cert_path_r,
                MAX_MESH_JSON_BYTES,
            )?;
            if local_cert.is_none() {
                return Err(CoreError::InvalidState(
                    "personal mesh is not initialized on this node".to_owned(),
                ));
            }
            Ok(
                read_private_json::<PeerStore>(&mesh_dir_r, &peers_path_r, MAX_MESH_JSON_BYTES)?
                    .unwrap_or_default(),
            )
        })
        .await
        .map_err(|err| {
            RpcError::new(
                RpcError::INTERNAL_ERROR,
                format!("mesh revoke load worker panicked: {err}"),
            )
        })?
        .map_err(map_core_err)?;

        let mut affected_set = std::collections::BTreeSet::new();
        if let Some(ref peer_id) = params.peer_id {
            for p in peer_store.revoke_peer(peer_id) {
                affected_set.insert(p);
            }
        }
        if let Some(ref cert_id) = params.cert_id {
            for p in peer_store.revoke_cert_id(cert_id.clone()) {
                affected_set.insert(p);
            }
        }

        let store_to_save = peer_store.clone();
        tokio::task::spawn_blocking(move || {
            write_private_json_atomic(&mesh_dir, &peers_path, &store_to_save)
        })
        .await
        .map_err(|err| {
            RpcError::new(
                RpcError::INTERNAL_ERROR,
                format!("mesh revoke save worker panicked: {err}"),
            )
        })?
        .map_err(map_core_err)?;

        // Always bump the daemon-wide revocation epoch immediately after persisting, even when
        // no `IrohBusTransport` is active, so Noise_IK relay and in-process remote streams
        // terminate immediately.
        self.bump_mesh_revocation_epoch();

        // Also propagate cascading revocations to the live IrohBusTransport if running.
        let transport_opt = self.iroh_transport_slot().lock().await.clone();
        if let Some(transport) = transport_opt {
            transport
                .sync_mesh_revocations(
                    peer_store.revoked_cert_ids().iter().cloned(),
                    peer_store.revoked_peers().iter().cloned(),
                )
                .map_err(map_core_err)?;
        }

        let affected_peers: Vec<PeerId> = affected_set.into_iter().collect();
        let revoked_count = peer_store
            .revoked_peers()
            .len()
            .max(peer_store.revoked_cert_ids().len());

        Ok(json!({
            "affected_peers": serde_json::to_value(&affected_peers).map_err(map_serde_err)?,
            "revoked_peers": serde_json::to_value(peer_store.revoked_peers()).map_err(map_serde_err)?,
            "revoked_cert_ids": serde_json::to_value(peer_store.revoked_cert_ids()).map_err(map_serde_err)?,
            "revoked_count": revoked_count,
        }))
    }

    /// Export an AEAD-encrypted recovery bundle for `<home>/mesh/ca.key` using a caller-supplied
    /// 32-byte ChaCha20-Poly1305 recovery key (hex). Plaintext key bytes are zeroized on drop.
    pub async fn export_encrypted_ca_recovery(
        &self,
        recovery_key_hex: &str,
    ) -> Result<EncryptedCaRecovery, RpcError> {
        let key = parse_recovery_key_hex(recovery_key_hex)?;
        let _mesh_guard = self.mesh_lock().lock().await;
        let mesh_dir = self.mesh_dir();
        let ca_key_path = self.mesh_ca_key_path();

        tokio::task::spawn_blocking(move || -> CoreResult<EncryptedCaRecovery> {
            ensure_non_symlink_dir(&mesh_dir)?;
            let ca_keypair = Ed25519KeyPair::load_from_file(&ca_key_path)?;
            let ca_pub_hex = ca_keypair.public_key_hex();
            let mut secret = ca_keypair.secret_bytes();
            drop(ca_keypair);

            let nonce = ChaCha20Poly1305Cipher::try_generate_nonce()?;
            let mut aad = Vec::with_capacity(32 + ca_pub_hex.len());
            aad.extend_from_slice(b"epsilon.mesh.ca_recovery.v1\0");
            aad.extend_from_slice(ca_pub_hex.as_bytes());

            let cipher = ChaCha20Poly1305Cipher;
            let encrypt_res = cipher.encrypt(key.as_bytes(), &nonce, &aad, &secret);
            zeroize_bytes(&mut secret);
            let ciphertext = encrypt_res?;

            Ok(EncryptedCaRecovery {
                version: CA_RECOVERY_VERSION,
                ca_public_key_hex: ca_pub_hex,
                nonce_b64: encode_base64(&nonce),
                ciphertext_b64: encode_base64(&ciphertext),
            })
        })
        .await
        .map_err(|err| {
            RpcError::new(
                RpcError::INTERNAL_ERROR,
                format!("mesh CA recovery export worker panicked: {err}"),
            )
        })?
        .map_err(map_core_err)
    }

    pub(crate) async fn rpc_mesh_ca_export(&self, params: Value) -> Result<Value, RpcError> {
        let params: MeshCaExportParams = parse_params(params)?;
        let bundle = self
            .export_encrypted_ca_recovery(&params.recovery_key_hex)
            .await?;
        serde_json::to_value(&bundle).map_err(map_serde_err)
    }

    // -------------------------------------------------------------------------
    // Internal Helpers
    // -------------------------------------------------------------------------

    pub(crate) fn mesh_dir(&self) -> PathBuf {
        self.config().home_dir.join("mesh")
    }

    pub(crate) async fn load_local_node_cert(&self) -> CoreResult<Option<SignedNodeCert>> {
        let _guard = self.mesh_lock().lock().await;
        let mesh_dir = self.mesh_dir();
        let cert_path = self.mesh_node_cert_path();
        tokio::task::spawn_blocking(move || {
            read_private_json::<SignedNodeCert>(&mesh_dir, &cert_path, MAX_MESH_JSON_BYTES)
        })
        .await
        .map_err(|err| CoreError::Io(format!("mesh node cert worker panicked: {err}")))?
    }

    pub(crate) fn mesh_ca_key_path(&self) -> PathBuf {
        self.mesh_dir().join("ca.key")
    }

    pub(crate) fn mesh_node_cert_path(&self) -> PathBuf {
        self.mesh_dir().join("node.cert.json")
    }

    pub(crate) fn mesh_peers_path(&self) -> PathBuf {
        self.mesh_dir().join("peers.json")
    }

    pub(crate) async fn load_persisted_peer_store(&self) -> CoreResult<Option<PeerStore>> {
        let _guard = self.mesh_lock().lock().await;
        let mesh_dir = self.mesh_dir();
        let peers_path = self.mesh_peers_path();
        tokio::task::spawn_blocking(move || {
            read_private_json::<PeerStore>(&mesh_dir, &peers_path, MAX_MESH_JSON_BYTES)
        })
        .await
        .map_err(|err| CoreError::Io(format!("mesh peer store worker panicked: {err}")))?
    }

    pub(crate) async fn load_mesh_ca_public_key_hex(&self) -> CoreResult<Option<String>> {
        let _guard = self.mesh_lock().lock().await;
        let mesh_dir = self.mesh_dir();
        let node_cert_path = self.mesh_node_cert_path();
        let ca_key_path = self.mesh_ca_key_path();
        tokio::task::spawn_blocking(move || {
            if let Some(cert) = read_private_json::<SignedNodeCert>(
                &mesh_dir,
                &node_cert_path,
                MAX_MESH_JSON_BYTES,
            )? && let Some(root_ca) = cert.root_ca_public_key_hex()
            {
                return Ok(Some(root_ca.to_owned()));
            }
            if path_exists_no_symlink(&ca_key_path)? {
                let ca_kp = Ed25519KeyPair::load_from_file(&ca_key_path)?;
                return Ok(Some(ca_kp.public_key_hex()));
            }
            Ok(None)
        })
        .await
        .map_err(|err| CoreError::Io(format!("mesh CA lookup worker panicked: {err}")))?
    }

    pub(crate) async fn load_or_generate_bus_identity_key(
        &self,
    ) -> Result<Ed25519KeyPair, RpcError> {
        let key_path = self.config().home_dir.join("bus.key");
        let _guard = self.bus_key_lock().lock().await;
        tokio::task::spawn_blocking(move || Ed25519KeyPair::load_or_generate(&key_path))
            .await
            .map_err(|err| {
                RpcError::new(
                    RpcError::INTERNAL_ERROR,
                    format!("bus key worker panicked: {err}"),
                )
            })?
            .map_err(map_core_err)
    }

    pub(crate) fn mesh_tunnel_x25519_key_path(&self) -> PathBuf {
        self.mesh_dir().join("tunnel_x25519.key")
    }

    /// Load or atomically generate the daemon's persisted static X25519 `Noise_IK` tunnel key
    /// (`<home>/mesh/tunnel_x25519.key`, mode `0600`) using the injected `fs()` and `rng()` seams.
    pub async fn load_or_generate_tunnel_x25519_key(
        &self,
    ) -> Result<epsilon_crypto::X25519KeyPair, RpcError> {
        let _guard = self.tunnel_key_lock().lock().await;
        let mesh_dir = self.mesh_dir();
        let key_path = self.mesh_tunnel_x25519_key_path();
        let key_path_str = key_path.to_str().ok_or_else(|| {
            map_core_err(CoreError::InvalidState(
                "tunnel_x25519.key path is not valid UTF-8".to_owned(),
            ))
        })?;
        let mesh_dir_str = mesh_dir.to_str().ok_or_else(|| {
            map_core_err(CoreError::InvalidState(
                "mesh directory path is not valid UTF-8".to_owned(),
            ))
        })?;

        if self.fs().exists(key_path_str).await.map_err(map_core_err)? {
            let raw = epsilon_crypto::Zeroizing::new(
                self.fs()
                    .read_to_string(key_path_str)
                    .await
                    .map_err(map_core_err)?,
            );
            let trimmed = raw.trim();
            let decoded = epsilon_crypto::Zeroizing::new(hex::decode(trimmed).map_err(|err| {
                map_core_err(CoreError::InvalidState(format!(
                    "corrupt tunnel_x25519.key (invalid hex): {err}"
                )))
            })?);
            if decoded.len() != epsilon_crypto::X25519_KEY_LEN {
                return Err(map_core_err(CoreError::InvalidState(format!(
                    "corrupt tunnel_x25519.key (expected {} bytes, got {})",
                    epsilon_crypto::X25519_KEY_LEN,
                    decoded.len()
                ))));
            }
            let mut secret = epsilon_crypto::Zeroizing::new([0u8; epsilon_crypto::X25519_KEY_LEN]);
            secret.copy_from_slice(&decoded);
            return Ok(epsilon_crypto::X25519KeyPair::from_secret_bytes(*secret));
        }

        self.fs()
            .create_dir_all(mesh_dir_str)
            .await
            .map_err(map_core_err)?;
        let mut secret = epsilon_crypto::Zeroizing::new([0u8; epsilon_crypto::X25519_KEY_LEN]);
        for chunk in secret.as_chunks_mut::<8>().0 {
            *chunk = self.rng().next_u64().to_le_bytes();
        }
        let encoded = epsilon_crypto::Zeroizing::new(format!("{}\n", hex::encode(*secret)));
        self.fs()
            .write_bytes(key_path_str, encoded.as_bytes())
            .await
            .map_err(map_core_err)?;
        Ok(epsilon_crypto::X25519KeyPair::from_secret_bytes(*secret))
    }

    /// Strictly read-only loader for `<home>/mesh/tunnel_x25519.key`.
    ///
    /// Returns `Ok(None)` when the key file does not exist yet without creating directories or
    /// writing any files (preserving read-only purity for `mesh.relay.get` and `epsilon doctor`).
    pub async fn load_existing_tunnel_x25519_key(
        &self,
    ) -> Result<Option<epsilon_crypto::X25519KeyPair>, RpcError> {
        let key_path = self.mesh_tunnel_x25519_key_path();
        let key_path_str = key_path.to_str().ok_or_else(|| {
            map_core_err(CoreError::InvalidState(
                "tunnel_x25519.key path is not valid UTF-8".to_owned(),
            ))
        })?;
        if !self.fs().exists(key_path_str).await.map_err(map_core_err)? {
            return Ok(None);
        }
        let raw = epsilon_crypto::Zeroizing::new(
            self.fs()
                .read_to_string(key_path_str)
                .await
                .map_err(map_core_err)?,
        );
        let trimmed = raw.trim();
        let decoded = epsilon_crypto::Zeroizing::new(hex::decode(trimmed).map_err(|err| {
            map_core_err(CoreError::InvalidState(format!(
                "corrupt tunnel_x25519.key (invalid hex): {err}"
            )))
        })?);
        if decoded.len() != epsilon_crypto::X25519_KEY_LEN {
            return Err(map_core_err(CoreError::InvalidState(format!(
                "corrupt tunnel_x25519.key (expected {} bytes, got {})",
                epsilon_crypto::X25519_KEY_LEN,
                decoded.len()
            ))));
        }
        let mut secret = epsilon_crypto::Zeroizing::new([0u8; epsilon_crypto::X25519_KEY_LEN]);
        secret.copy_from_slice(&decoded);
        Ok(Some(epsilon_crypto::X25519KeyPair::from_secret_bytes(
            *secret,
        )))
    }

    pub(crate) async fn ensure_live_iroh_transport(
        self: &Arc<Self>,
        mesh_authz: Option<MeshNodeAuthorizer>,
        node_cert: Option<SignedNodeCert>,
    ) -> CoreResult<Arc<IrohBusTransport>> {
        let transport = {
            let mut slot = self.iroh_transport_slot().lock().await;
            if let Some(ref existing) = *slot {
                if let Some(authz) = mesh_authz {
                    existing.set_mesh_authorizer(Some(authz))?;
                }
                if let Some(cert) = node_cert {
                    existing.update_local_node_cert(Some(cert))?;
                }
                Arc::clone(existing)
            } else {
                let key_path = self.config().home_dir.join("bus.key");
                let keypair = {
                    let _key_guard = self.bus_key_lock().lock().await;
                    tokio::task::spawn_blocking(move || Ed25519KeyPair::load_or_generate(&key_path))
                        .await
                        .map_err(|err| CoreError::Io(format!("bus key worker panicked: {err}")))??
                };

                let mut cfg = IrohBusConfig::new(
                    KeySource::InMemory(keypair),
                    self.config().iroh_relay_config.clone(),
                )
                .with_clock(Arc::clone(self.clock()))
                .with_daemon_version(env!("CARGO_PKG_VERSION"));

                let is_local_only_relay = matches!(
                    self.config().iroh_relay_config,
                    RelayConfig::DisabledLocalOnly
                );
                if let Some(explicit_port) = self.config().iroh_bind_port {
                    cfg = cfg
                        .with_bind_port(Some(explicit_port), self.config().iroh_bind_port_strict);
                } else if !is_local_only_relay {
                    let hint_path = self.mesh_last_udp_port_path();
                    if let Ok(Some(port_hint)) =
                        tokio::task::spawn_blocking(move || read_last_udp_port_hint(&hint_path))
                            .await
                    {
                        cfg = cfg.with_bind_port(Some(port_hint), false);
                    }
                }

                if let Some(authz) = mesh_authz {
                    cfg = cfg.with_multi_scope_authorizer(
                        MultiScopeAuthorizer::new().with_mesh_authorizer(authz),
                    );
                }
                if let Some(cert) = node_cert {
                    cfg = cfg.with_node_cert(cert);
                }

                let bound = Arc::new(IrohBusTransport::bind(cfg).await?);
                if !is_local_only_relay
                    && let Some(port) = bound
                        .bound_sockets()
                        .into_iter()
                        .find(|sock| sock.port() > 0)
                        .map(|sock| sock.port())
                {
                    let mesh_dir = self.mesh_dir();
                    let hint_path = self.mesh_last_udp_port_path();
                    let _ = tokio::task::spawn_blocking(move || {
                        write_last_udp_port_hint(&mesh_dir, &hint_path, port)
                    })
                    .await;
                }
                *slot = Some(Arc::clone(&bound));
                bound
            }
        };

        self.ensure_iroh_supervisors_running().await;
        Ok(transport)
    }

    pub(crate) fn mesh_last_udp_port_path(&self) -> PathBuf {
        self.mesh_dir().join(LAST_UDP_PORT_FILENAME)
    }

    /// Spawn the dedicated `/epsilon/rpc/1` full-duplex QUIC stream acceptor draining
    /// [`IrohBusTransport::take_rpc_stream_rx`] and serving each authenticated stream through
    /// [`serve_stream_with_caller`] (`SEC-01..SEC-12`, ADR 0024).
    pub(crate) fn spawn_iroh_rpc_stream_acceptor(
        self: &Arc<Self>,
        transport: Arc<IrohBusTransport>,
    ) {
        if self.is_draining() {
            return;
        }
        let mut slot = self
            .iroh_rpc_stream_acceptor_slot()
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if slot.as_ref().is_some_and(|h| !h.is_finished()) {
            return;
        }
        *slot = None;

        let weak_state = Arc::downgrade(self);
        let handle = tokio::spawn(async move {
            let Some(mut rx) = transport.take_rpc_stream_rx().await else {
                return;
            };
            let permits = Arc::new(Semaphore::new(MAX_CONCURRENT_REMOTE_RPC_STREAMS));
            let mut active: JoinSet<()> = JoinSet::new();
            loop {
                tokio::select! {
                    maybe_stream = rx.recv() => {
                        let Some(stream) = maybe_stream else {
                            break;
                        };
                        let Some(state) = weak_state.upgrade() else {
                            break;
                        };
                        let Ok(permit) = permits.clone().try_acquire_owned() else {
                            warn!(
                                "dropping inbound /epsilon/rpc/1 stream from '{}': concurrency limit ({MAX_CONCURRENT_REMOTE_RPC_STREAMS}) reached",
                                stream.peer_id
                            );
                            continue;
                        };
                        let rev_rx = transport.subscribe_revocations();
                        let caller = RpcCallerContext::MeshPeer(VerifiedMeshPeer {
                            auth_node: stream.auth_node,
                            hop_count: 0,
                            negotiated_protocol: stream.negotiated_protocol,
                            remote_daemon_version: stream.remote_daemon_version,
                        });
                        active.spawn(async move {
                            let _permit = permit;
                            let _ = serve_stream_with_caller(
                                state,
                                caller,
                                stream.recv,
                                stream.send,
                                Some(rev_rx),
                            )
                            .await;
                        });
                    }
                    Some(_) = active.join_next(), if !active.is_empty() => {}
                }
            }
            active.abort_all();
        });
        *slot = Some(handle);
    }

    /// Spawn Layer-A peer endpoint persistence (`take_endpoint_observed_rx`) and Layer-C local
    /// address change watcher (`watch_local_addr` -> `EndpointAnnounce`) tasks (ADR 0024).
    pub(crate) fn spawn_iroh_endpoint_refresh_tasks(
        self: &Arc<Self>,
        transport: Arc<IrohBusTransport>,
    ) {
        if self.is_draining() {
            return;
        }
        let mut slot = self
            .iroh_endpoint_tasks_slot()
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        slot.retain(|h| !h.is_finished());
        if !slot.is_empty() {
            return;
        }

        // Layer A: persist post-auth peer endpoint observations to `<home>/mesh/peers.json`.
        {
            let weak_state = Arc::downgrade(self);
            let t_obs = Arc::clone(&transport);
            slot.push(tokio::spawn(async move {
                let Some(mut obs_rx) = t_obs.take_endpoint_observed_rx().await else {
                    return;
                };
                while let Some(first) = obs_rx.recv().await {
                    let mut batch = std::collections::BTreeMap::new();
                    batch.insert(first.peer_id.clone(), first);
                    // Short coalescing window to debounce bursts without delaying single updates.
                    let deadline = tokio::time::Instant::now() + ENDPOINT_PERSIST_DEBOUNCE;
                    loop {
                        match tokio::time::timeout_at(deadline, obs_rx.recv()).await {
                            Ok(Some(obs)) => {
                                batch.insert(obs.peer_id.clone(), obs);
                            }
                            Ok(None) => {
                                if let Some(state) = weak_state.upgrade() {
                                    for obs in batch.into_values() {
                                        state
                                            .persist_observed_peer_endpoint(
                                                &obs.peer_id,
                                                &obs.direct_addrs,
                                                obs.relay_url.as_deref(),
                                                obs.observed_at_ms,
                                            )
                                            .await;
                                    }
                                }
                                return;
                            }
                            Err(_) => break,
                        }
                    }
                    let Some(state) = weak_state.upgrade() else {
                        return;
                    };
                    for obs in batch.into_values() {
                        state
                            .persist_observed_peer_endpoint(
                                &obs.peer_id,
                                &obs.direct_addrs,
                                obs.relay_url.as_deref(),
                                obs.observed_at_ms,
                            )
                            .await;
                    }
                }
            }));
        }

        // Layer C: watch local endpoint address changes and broadcast signed `EndpointAnnounce`
        // to active paired peers whenever background inbound supervision is enabled.
        if self.config().enable_iroh_inbound_supervisor {
            let weak_state = Arc::downgrade(self);
            let t_watch = Arc::clone(&transport);
            slot.push(tokio::spawn(async move {
                let mut watch_rx = t_watch.watch_local_addr();
                while watch_rx.changed().await.is_ok() {
                    let Some(state) = weak_state.upgrade() else {
                        return;
                    };
                    let _ = state.broadcast_local_endpoint_announce(&t_watch).await;
                }
            }));
        }
    }

    /// Persist newly observed `direct_addrs`, `relay_url`, and `last_seen_ms` for an active
    /// non-revoked peer in `<home>/mesh/peers.json` (Layer A / Layer C, ADR 0024).
    pub(crate) async fn persist_observed_peer_endpoint(
        &self,
        peer_id: &PeerId,
        direct_addrs: &[String],
        relay_url: Option<&str>,
        observed_at_ms: u64,
    ) {
        if direct_addrs.is_empty() && relay_url.is_none() {
            return;
        }
        let _mesh_guard = self.mesh_lock().lock().await;
        let mesh_dir = self.mesh_dir();
        let peers_path = self.mesh_peers_path();
        let peer_id_owned = peer_id.clone();
        let addrs_owned: Vec<String> = direct_addrs
            .iter()
            .take(MAX_DIRECT_ADDRS)
            .cloned()
            .collect();
        let relay_owned = relay_url.map(str::to_owned);

        let _ = tokio::task::spawn_blocking(move || -> CoreResult<()> {
            let Some(mut store) =
                read_private_json::<PeerStore>(&mesh_dir, &peers_path, MAX_MESH_JSON_BYTES)?
            else {
                return Ok(());
            };
            if store.is_peer_revoked(&peer_id_owned) {
                return Ok(());
            }
            let Some(existing) = store.peers().get(&peer_id_owned).cloned() else {
                return Ok(());
            };
            if existing.revoked {
                return Ok(());
            }
            let mut updated = existing.clone();
            let mut changed = false;
            if !addrs_owned.is_empty() && updated.direct_addrs != addrs_owned {
                updated.direct_addrs = addrs_owned;
                changed = true;
            }
            if relay_owned.is_some() && updated.relay_url != relay_owned {
                updated.relay_url = relay_owned;
                changed = true;
            }
            if updated
                .last_seen_ms
                .is_none_or(|prev| observed_at_ms > prev)
            {
                updated.last_seen_ms = Some(observed_at_ms);
                changed = true;
            }
            if changed {
                let _ = store.upsert_peer(updated);
                write_private_json_atomic(&mesh_dir, &peers_path, &store)?;
            }
            Ok(())
        })
        .await;
    }

    /// Build a freshly signed [`SignedPeerEndpointRecord`] for this daemon's live endpoint and
    /// broadcast `MeshControlFrame::EndpointAnnounce` to all active non-revoked paired peers
    /// (Layer C, ADR 0024).
    pub async fn broadcast_local_endpoint_announce(
        &self,
        transport: &Arc<IrohBusTransport>,
    ) -> Vec<PeerId> {
        let Ok(local_key) = self.load_or_generate_bus_identity_key().await else {
            return Vec::new();
        };
        let local_peer = local_key.peer_id();
        let snap = transport.local_endpoint_snapshot();
        if snap.direct_addrs.is_empty() && snap.relay_url.is_none() {
            return Vec::new();
        }
        let record = match sign_peer_endpoint_record(
            SignedPeerEndpointRecord {
                peer_id: local_peer.clone(),
                endpoint_epoch_ms: self.next_local_endpoint_epoch(),
                direct_addrs: snap.direct_addrs,
                relay_url: snap.relay_url,
                signature_hex: String::new(),
            },
            &local_key,
        ) {
            Ok(rec) => rec,
            Err(_) => return Vec::new(),
        };

        let frame = MeshControlFrame::EndpointAnnounce {
            endpoint_record: record,
        };
        let Ok(wire) = serde_json::to_vec(&frame) else {
            return Vec::new();
        };

        let active_peers: Vec<PeerId> = match self.load_persisted_peer_store().await {
            Ok(Some(store)) => store
                .peers()
                .values()
                .filter(|r| {
                    r.peer_id != local_peer && !r.revoked && !store.is_peer_revoked(&r.peer_id)
                })
                .map(|r| r.peer_id.clone())
                .collect(),
            _ => Vec::new(),
        };

        let mut delivered = Vec::new();
        for peer_id in active_peers {
            if transport
                .send_scoped_frame(&peer_id, ALPN_MESH_CTRL, StreamScope::MeshControl, &wire)
                .await
                .is_ok()
            {
                delivered.push(peer_id);
            }
        }
        delivered
    }

    /// Optional Layer-1 zero-knowledge Rendezvous `ContactCard` beacon publish helper (`[D52]`,
    /// ADR 0024). Zero overhead unless explicitly invoked with a configured rendezvous URL.
    pub async fn publish_local_contact_card_to_rendezvous(
        &self,
        rendezvous_url: &str,
        contact_key: &SwarmKey,
    ) -> CoreResult<()> {
        let Some(transport) = self.iroh_transport().await else {
            return Err(CoreError::InvalidState(
                "live iroh transport is not active".to_owned(),
            ));
        };
        let ca_hex = self
            .load_mesh_ca_public_key_hex()
            .await?
            .ok_or_else(|| CoreError::InvalidState("mesh CA public key missing".to_owned()))?;
        let local_key = self
            .load_or_generate_bus_identity_key()
            .await
            .map_err(|e| CoreError::Io(e.message))?;
        let snap = transport.local_endpoint_snapshot();
        let card = sign_contact_card_v1(
            &local_key,
            self.next_local_endpoint_epoch(),
            snap.direct_addrs,
            snap.relay_url,
        )?;
        let mut nonce = [0u8; 12];
        OsRng
            .try_fill_bytes(&mut nonce)
            .map_err(|err| CoreError::Io(format!("OS CSPRNG failed: {err}")))?;
        let client = RendezvousClient::new(rendezvous_url)?;
        client
            .publish_contact_card_v1(&ca_hex, contact_key, &card, &nonce)
            .await?;
        Ok(())
    }

    /// Optional Layer-1 zero-knowledge Rendezvous `ContactCard` fallback fetch helper (`[D52]`,
    /// ADR 0024), applying freshly verified peer endpoints directly to `IrohBusTransport` and
    /// `<home>/mesh/peers.json`.
    pub async fn fetch_peer_contact_cards_from_rendezvous(
        &self,
        rendezvous_url: &str,
        contact_key: &SwarmKey,
    ) -> CoreResult<Vec<SignedPeerEndpointRecord>> {
        let ca_hex = self
            .load_mesh_ca_public_key_hex()
            .await?
            .ok_or_else(|| CoreError::InvalidState("mesh CA public key missing".to_owned()))?;
        let local_peer = self
            .load_or_generate_bus_identity_key()
            .await
            .map_err(|e| CoreError::Io(e.message))?
            .peer_id();
        let client = RendezvousClient::new(rendezvous_url)?;
        let cards = client
            .fetch_contact_cards_v1(&ca_hex, contact_key, 0)
            .await?;
        let transport_opt = self.iroh_transport().await;
        let peer_store_opt = self.load_persisted_peer_store().await?;
        let mut applied = Vec::new();
        for (_seq, card) in cards {
            if card.peer_id == local_peer {
                continue;
            }
            if let Some(ref store) = peer_store_opt {
                let Some(rec) = store.peers().get(&card.peer_id) else {
                    continue;
                };
                if rec.revoked || store.is_peer_revoked(&card.peer_id) {
                    continue;
                }
            }
            if let Some(ref transport) = transport_opt {
                let _ = transport
                    .apply_observed_peer_endpoint(
                        card.peer_id.clone(),
                        card.direct_addrs.clone(),
                        card.relay_url.clone(),
                    )
                    .await;
            }
            self.persist_observed_peer_endpoint(
                &card.peer_id,
                &card.direct_addrs,
                card.relay_url.as_deref(),
                self.clock().now_ms(),
            )
            .await;
            applied.push(card);
        }
        Ok(applied)
    }

    /// Spawn at most one cancellable background inbound `iroh` frame supervisor task for
    /// `transport` whenever `enable_iroh_inbound_supervisor` is enabled and the daemon is not
    /// draining (`[D66]`, `[D71]`, `PR-08`).
    ///
    /// Holds only `Weak<DaemonState>` across `.await` points so dropping `DaemonState` never
    /// leaks a reference cycle, and bounds in-flight handler concurrency via a `Semaphore` +
    /// `JoinSet` (aborting all sub-tasks automatically on shutdown/drop).
    pub(crate) fn spawn_iroh_inbound_supervisor(
        self: &Arc<Self>,
        transport: Arc<IrohBusTransport>,
    ) {
        if !self.config().enable_iroh_inbound_supervisor || self.is_draining() {
            return;
        }
        let mut slot = self
            .iroh_inbound_supervisor_slot()
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if slot.as_ref().is_some_and(|h| !h.is_finished()) {
            return;
        }
        *slot = None;

        let generation = self.next_iroh_inbound_supervisor_gen();
        let active_gen = Arc::clone(self.iroh_inbound_supervisor_active_gen());
        active_gen.store(generation, Ordering::SeqCst);

        let guard = SupervisorActiveGuard {
            active_gen,
            generation,
            proxy_notify: Arc::clone(self.proxy_response_notify()),
            dispatch_notify: Arc::clone(self.dispatch_ack_notify()),
        };
        let weak_state = Arc::downgrade(self);

        let handle = tokio::spawn(async move {
            let _guard = guard;
            let permits = Arc::new(Semaphore::new(MAX_INBOUND_IROH_CONCURRENCY));
            let ack_permits = Arc::new(Semaphore::new(MAX_INBOUND_IROH_ACK_CONCURRENCY));
            let mut in_flight: JoinSet<()> = JoinSet::new();
            let mut pending_requests: VecDeque<InboundRequestJob> = VecDeque::new();
            let mut pending_acks: VecDeque<(PeerId, DispatchAck)> = VecDeque::new();

            // Cancel-safe 4-branch select loop: `transport.recv_authenticated_frame()` is ALWAYS
            // polled so `RpcProxyResponse` and offloaded `DispatchAck` frames are NEVER starved
            // behind saturated inbound request permits AND slow `DispatchAck` (`swarm_arc`) waits
            // can never stall the supervisor loop (`PR-08`).
            loop {
                tokio::select! {
                    frame_res = transport.recv_authenticated_frame() => {
                        let auth_frame = match frame_res {
                            Ok(Some(frame)) => frame,
                            Ok(None) => break,
                            Err(err) => {
                                warn!("iroh inbound supervisor recv_authenticated_frame error; stopping: {err}");
                                break;
                            }
                        };
                        let from_peer = auth_frame.from;
                        let alpn = auth_frame.alpn;
                        let payload = auth_frame.payload;
                        let auth_node = auth_frame.auth_node;

                        if weak_state.strong_count() == 0 {
                            break;
                        }

                        let maybe_job = match alpn.as_str() {
                            ALPN_RPC_PROXY => {
                                if payload.len() > crate::mesh_gateway::MAX_RPC_PROXY_FRAME_BYTES {
                                    warn!(
                                        "dropping oversized ALPN_RPC_PROXY frame ({} bytes) from '{from_peer}'",
                                        payload.len()
                                    );
                                    None
                                } else {
                                    match serde_json::from_slice::<RpcProxyWireFrame>(&payload) {
                                        Ok(RpcProxyWireFrame::Response(resp)) => {
                                            let Some(state) = weak_state.upgrade() else {
                                                break;
                                            };
                                            if let Err(err) = state
                                                .handle_inbound_rpc_proxy_response(&from_peer, resp)
                                                .await
                                            {
                                                warn!(
                                                    "rejecting inbound ALPN_RPC_PROXY response from '{from_peer}': {err}"
                                                );
                                            }
                                            None
                                        }
                                        Ok(RpcProxyWireFrame::Request(req)) => {
                                            Some(InboundRequestJob::RpcProxy {
                                                from_peer,
                                                auth_node,
                                                req: Box::new(req),
                                            })
                                        }
                                        Err(err) => {
                                            warn!(
                                                "dropping malformed ALPN_RPC_PROXY frame from '{from_peer}': {err}"
                                            );
                                            None
                                        }
                                    }
                                }
                            }
                            ALPN_DISPATCH => {
                                if payload.len() > crate::mesh_dispatch::MAX_DISPATCH_FRAME_BYTES {
                                    warn!(
                                        "dropping oversized ALPN_DISPATCH frame ({} bytes) from '{from_peer}'",
                                        payload.len()
                                    );
                                    None
                                } else {
                                    match serde_json::from_slice::<DispatchWireFrame>(&payload) {
                                        Ok(DispatchWireFrame::Ack(ack)) => {
                                            if pending_acks.is_empty()
                                                && let Ok(permit) =
                                                    ack_permits.clone().try_acquire_owned()
                                            {
                                                let Some(state) = weak_state.upgrade() else {
                                                    break;
                                                };
                                                spawn_inbound_dispatch_ack_job(
                                                    &mut in_flight,
                                                    state,
                                                    permit,
                                                    from_peer,
                                                    ack,
                                                );
                                            } else if pending_acks.len()
                                                < MAX_INBOUND_IROH_ACK_QUEUE
                                            {
                                                pending_acks.push_back((from_peer, ack));
                                            } else {
                                                warn!(
                                                    "dropping inbound ALPN_DISPATCH ack from '{from_peer}': bounded ACK queue saturated ({MAX_INBOUND_IROH_ACK_QUEUE})"
                                                );
                                            }
                                            None
                                        }
                                        Ok(DispatchWireFrame::Request(req)) => {
                                            Some(InboundRequestJob::Dispatch {
                                                from_peer,
                                                req: Box::new(req),
                                            })
                                        }
                                        Err(err) => {
                                            warn!(
                                                "dropping malformed ALPN_DISPATCH frame from '{from_peer}': {err}"
                                            );
                                            None
                                        }
                                    }
                                }
                            }
                            ALPN_MESH_CTRL => {
                                if payload.len() > crate::mesh_sync::MAX_SYNC_FRAME_BYTES {
                                    warn!(
                                        "dropping oversized ALPN_MESH_CTRL frame ({} bytes) from '{from_peer}'",
                                        payload.len()
                                    );
                                    None
                                } else {
                                    Some(InboundRequestJob::MeshCtrl { from_peer, payload })
                                }
                            }
                            ALPN_SWARM_SYNC => {
                                if payload.len() > crate::mesh_sync::MAX_SYNC_FRAME_BYTES {
                                    warn!(
                                        "dropping oversized ALPN_SWARM_SYNC frame ({} bytes) from '{from_peer}'",
                                        payload.len()
                                    );
                                    None
                                } else {
                                    Some(InboundRequestJob::SwarmSync { from_peer, payload })
                                }
                            }
                            other => {
                                warn!(
                                    "dropping inbound iroh frame on unhandled ALPN '{other}' from '{from_peer}'"
                                );
                                None
                            }
                        };

                        if let Some(job) = maybe_job {
                            if pending_requests.is_empty()
                                && let Ok(permit) = permits.clone().try_acquire_owned()
                            {
                                let Some(state) = weak_state.upgrade() else {
                                    break;
                                };
                                spawn_inbound_request_job(&mut in_flight, state, permit, job);
                            } else if pending_requests.len() < MAX_INBOUND_IROH_QUEUE {
                                pending_requests.push_back(job);
                            } else {
                                warn!(
                                    "dropping inbound iroh {} request from '{}': bounded queue saturated ({MAX_INBOUND_IROH_QUEUE})",
                                    job.alpn(),
                                    job.sender()
                                );
                            }
                        }
                    }
                    permit_res = permits.clone().acquire_owned(), if !pending_requests.is_empty() => {
                        let Ok(permit) = permit_res else {
                            break;
                        };
                        let Some(state) = weak_state.upgrade() else {
                            break;
                        };
                        if let Some(job) = pending_requests.pop_front() {
                            spawn_inbound_request_job(&mut in_flight, state, permit, job);
                        }
                    }
                    ack_permit_res = ack_permits.clone().acquire_owned(), if !pending_acks.is_empty() => {
                        let Ok(permit) = ack_permit_res else {
                            break;
                        };
                        let Some(state) = weak_state.upgrade() else {
                            break;
                        };
                        if let Some((from_peer, ack)) = pending_acks.pop_front() {
                            spawn_inbound_dispatch_ack_job(
                                &mut in_flight,
                                state,
                                permit,
                                from_peer,
                                ack,
                            );
                        }
                    }
                    Some(_) = in_flight.join_next(), if !in_flight.is_empty() => {}
                }
            }
        });

        *slot = Some(handle);
        drop(slot);
        // Wake any waiters that started before the supervisor became active (e.g., before
        // `cancel_drain`) so they re-check `is_iroh_inbound_supervisor_active()` immediately.
        self.proxy_response_notify().notify_waiters();
        self.dispatch_ack_notify().notify_waiters();
    }
}

// -----------------------------------------------------------------------------
// Private File I/O & Validation Helpers (`0600`, Symlink-Guarded, Bounded)
// -----------------------------------------------------------------------------

fn build_peer_telemetry_json(
    rec: &PeerRecord,
    store: &PeerStore,
    tel: Option<&PeerTransportTelemetry>,
) -> Value {
    let is_revoked = rec.revoked || store.is_peer_revoked(&rec.peer_id);
    let (health_state, transport_path, rtt_ms, active_addr, daemon_version, protocol_version) =
        if is_revoked {
            (
                NodeHealthState::Revoked,
                TransportPath::Unreachable,
                None,
                None,
                None,
                None,
            )
        } else if let Some(t) = tel {
            let health = if t.connected {
                NodeHealthState::Online
            } else {
                NodeHealthState::Offline
            };
            let path = if t.connected {
                t.transport_path
            } else {
                TransportPath::Unreachable
            };
            (
                health,
                path,
                t.rtt_ms,
                t.active_addr.clone(),
                t.remote_daemon_version.clone(),
                t.negotiated_protocol,
            )
        } else {
            (
                NodeHealthState::Offline,
                TransportPath::Unknown,
                None,
                None,
                None,
                None,
            )
        };

    json!({
        "peer_id": rec.peer_id,
        "label": rec.label,
        "trust_tier": rec.trust_tier,
        "transport_path": transport_path,
        "rtt_ms": rtt_ms,
        "active_addr": active_addr,
        "health_state": health_state,
        "daemon_version": daemon_version,
        "protocol_version": protocol_version,
        "cert_expires_at_ms": rec.cert.claims.expires_at_ms,
    })
}

fn read_last_udp_port_hint(path: &Path) -> Option<u16> {
    if path_exists_no_symlink(path).ok() != Some(true) {
        return None;
    }
    let raw = fs::read_to_string(path).ok()?;
    let port = raw.trim().parse::<u16>().ok()?;
    (port > 0).then_some(port)
}

fn write_last_udp_port_hint(mesh_dir: &Path, path: &Path, port: u16) -> CoreResult<()> {
    ensure_private_dir_created(mesh_dir)?;
    let tmp = mesh_dir.join(format!(
        ".{LAST_UDP_PORT_FILENAME}.tmp.{}",
        std::process::id()
    ));
    let mut opts = OpenOptions::new();
    opts.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut file = opts
        .open(&tmp)
        .map_err(|err| CoreError::Io(format!("failed to create '{}': {err}", tmp.display())))?;
    file.write_all(format!("{port}\n").as_bytes())
        .map_err(|err| CoreError::Io(format!("failed to write '{}': {err}", tmp.display())))?;
    file.sync_all()
        .map_err(|err| CoreError::Io(format!("failed to sync '{}': {err}", tmp.display())))?;
    drop(file);
    fs::rename(&tmp, path)
        .map_err(|err| CoreError::Io(format!("failed to rename '{}': {err}", path.display())))?;
    Ok(())
}

fn collect_concrete_direct_addrs(addrs: impl IntoIterator<Item = SocketAddr>) -> Vec<String> {
    let mut unique = std::collections::BTreeSet::new();
    for sock in addrs {
        if !sock.ip().is_unspecified() {
            unique.insert(sock.to_string());
        }
    }
    unique.into_iter().take(MAX_DIRECT_ADDRS).collect()
}

pub(crate) fn format_bound_addrs(transport: &IrohBusTransport) -> Vec<String> {
    let endpoint_addr = transport.local_endpoint_addr();
    collect_concrete_direct_addrs(endpoint_addr.ip_addrs().copied())
}

pub(crate) fn register_active_peers_on_transport(transport: &IrohBusTransport, store: &PeerStore) {
    for record in store.peers().values() {
        if record.revoked || store.is_peer_revoked(&record.peer_id) {
            continue;
        }
        if record.direct_addrs.is_empty() && record.relay_url.is_none() {
            continue;
        }
        let _ = transport.register_peer_endpoints(
            &record.peer_id,
            &record.direct_addrs,
            record.relay_url.as_deref(),
        );
    }
}

fn validate_label_rpc(label: &str) -> Result<(), RpcError> {
    if label.trim().is_empty() || label.len() > MAX_NODE_LABEL_LEN {
        return Err(RpcError::new(
            RpcError::INVALID_PARAMS,
            format!("label must be non-empty and at most {MAX_NODE_LABEL_LEN} bytes"),
        ));
    }
    if label.chars().any(|c| c == '\0' || c.is_control()) {
        return Err(RpcError::new(
            RpcError::INVALID_PARAMS,
            "label must not contain NUL or control characters",
        ));
    }
    Ok(())
}

pub(crate) fn validate_ttl_rpc(ttl_ms: u64) -> Result<(), RpcError> {
    if ttl_ms == 0 || ttl_ms > MAX_NODE_CERT_TTL_MS {
        return Err(RpcError::new(
            RpcError::INVALID_PARAMS,
            format!("ttl_ms must be in 1..={MAX_NODE_CERT_TTL_MS} (got {ttl_ms})"),
        ));
    }
    Ok(())
}

fn validate_direct_addrs_rpc(addrs: &[String]) -> Result<(), RpcError> {
    if addrs.len() > MAX_DIRECT_ADDRS {
        return Err(RpcError::new(
            RpcError::INVALID_PARAMS,
            format!(
                "direct_addrs count {} exceeds limit {MAX_DIRECT_ADDRS}",
                addrs.len()
            ),
        ));
    }
    for addr in addrs {
        addr.parse::<SocketAddr>().map_err(|err| {
            RpcError::new(
                RpcError::INVALID_PARAMS,
                format!("invalid direct_addr '{addr}': {err}"),
            )
        })?;
    }
    Ok(())
}

pub(crate) fn ensure_non_symlink_dir(path: &Path) -> CoreResult<()> {
    match fs::symlink_metadata(path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                return Err(CoreError::InvalidState(format!(
                    "refusing to traverse symlink directory '{}'",
                    path.display()
                )));
            }
            if !meta.is_dir() {
                return Err(CoreError::InvalidState(format!(
                    "expected directory at '{}'",
                    path.display()
                )));
            }
            Ok(())
        }
        Err(err) if err.kind() == ErrorKind::NotFound => Ok(()),
        Err(err) => Err(CoreError::Io(format!(
            "failed to inspect directory '{}': {err}",
            path.display()
        ))),
    }
}

pub(crate) fn ensure_private_dir_created(dir: &Path) -> CoreResult<()> {
    ensure_non_symlink_dir(dir)?;
    if dir.exists() {
        return Ok(());
    }
    fs::create_dir_all(dir).map_err(|err| {
        CoreError::Io(format!(
            "failed to create mesh directory '{}': {err}",
            dir.display()
        ))
    })?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(dir, fs::Permissions::from_mode(0o700)).map_err(|err| {
            CoreError::Io(format!(
                "failed to set 0700 permissions on '{}': {err}",
                dir.display()
            ))
        })?;
    }
    Ok(())
}

pub(crate) fn path_exists_no_symlink(path: &Path) -> CoreResult<bool> {
    match fs::symlink_metadata(path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                return Err(CoreError::InvalidState(format!(
                    "refusing symlink at '{}'",
                    path.display()
                )));
            }
            if !meta.is_file() {
                return Err(CoreError::InvalidState(format!(
                    "refusing non-regular file at '{}'",
                    path.display()
                )));
            }
            Ok(true)
        }
        Err(err) if err.kind() == ErrorKind::NotFound => Ok(false),
        Err(err) => Err(CoreError::Io(format!(
            "failed to inspect '{}': {err}",
            path.display()
        ))),
    }
}

pub(crate) fn write_private_json_atomic<T: Serialize>(
    dir: &Path,
    path: &Path,
    value: &T,
) -> CoreResult<()> {
    ensure_private_dir_created(dir)?;
    let _ = path_exists_no_symlink(path)?;

    let body = serde_json::to_vec_pretty(value)
        .map_err(|err| CoreError::InvalidEntry(format!("serialize mesh JSON failed: {err}")))?;

    let mut rand_bytes = [0u8; 8];
    OsRng
        .try_fill_bytes(&mut rand_bytes)
        .map_err(|err| CoreError::Io(format!("OS CSPRNG failed: {err}")))?;
    let base = path
        .file_name()
        .and_then(|n| n.to_str())
        .filter(|n| !n.is_empty() && !n.contains('/') && !n.contains('\\'))
        .unwrap_or("mesh");
    let mut suffix = String::with_capacity(16);
    const HEX: &[u8; 16] = b"0123456789abcdef";
    for b in rand_bytes {
        suffix.push(HEX[(b >> 4) as usize] as char);
        suffix.push(HEX[(b & 0x0f) as usize] as char);
    }
    let tmp_path = dir.join(format!(".{base}.tmp.{}.{suffix}", std::process::id()));

    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }

    let mut file = opts.open(&tmp_path).map_err(|err| {
        CoreError::Io(format!(
            "failed to create temp mesh file '{}': {err}",
            tmp_path.display()
        ))
    })?;

    if let Err(err) = file
        .write_all(&body)
        .and_then(|()| file.write_all(b"\n"))
        .and_then(|()| file.sync_all())
    {
        drop(file);
        let _ = fs::remove_file(&tmp_path);
        return Err(CoreError::Io(format!(
            "failed to write temp mesh file '{}': {err}",
            tmp_path.display()
        )));
    }
    drop(file);

    if let Err(err) = fs::rename(&tmp_path, path) {
        let _ = fs::remove_file(&tmp_path);
        return Err(CoreError::Io(format!(
            "failed to commit mesh file '{}': {err}",
            path.display()
        )));
    }
    Ok(())
}

pub(crate) fn read_private_json<T: DeserializeOwned>(
    dir: &Path,
    path: &Path,
    max_bytes: u64,
) -> CoreResult<Option<T>> {
    ensure_non_symlink_dir(dir)?;
    let mut opts = OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }

    let file = match opts.open(path) {
        Ok(f) => f,
        Err(err) if err.kind() == ErrorKind::NotFound => return Ok(None),
        #[cfg(unix)]
        Err(err) if err.raw_os_error() == Some(libc::ELOOP) => {
            return Err(CoreError::InvalidState(format!(
                "refusing symlink mesh file '{}'",
                path.display()
            )));
        }
        Err(err) => {
            return Err(CoreError::Io(format!(
                "failed to open mesh file '{}': {err}",
                path.display()
            )));
        }
    };

    let meta = file.metadata().map_err(|err| {
        CoreError::Io(format!(
            "failed to stat mesh file '{}': {err}",
            path.display()
        ))
    })?;
    if !meta.is_file() {
        return Err(CoreError::InvalidState(format!(
            "refusing non-regular mesh file '{}'",
            path.display()
        )));
    }
    if meta.len() > max_bytes {
        return Err(CoreError::InvalidState(format!(
            "mesh file '{}' size {} exceeds limit {max_bytes}",
            path.display(),
            meta.len()
        )));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = meta.permissions().mode() & 0o777;
        if (mode & 0o077) != 0 {
            return Err(CoreError::InvalidState(format!(
                "refusing mesh file '{}' with insecure permissions {:04o} (expected 0600)",
                path.display(),
                mode
            )));
        }
    }

    let mut raw = Vec::new();
    file.take(max_bytes + 1)
        .read_to_end(&mut raw)
        .map_err(|err| {
            CoreError::Io(format!(
                "failed to read mesh file '{}': {err}",
                path.display()
            ))
        })?;
    if raw.len() as u64 > max_bytes {
        return Err(CoreError::InvalidState(format!(
            "mesh file '{}' exceeded {max_bytes} byte limit",
            path.display()
        )));
    }

    let parsed: T = serde_json::from_slice(&raw).map_err(|err| {
        CoreError::InvalidState(format!(
            "corrupt JSON in mesh file '{}': {err}",
            path.display()
        ))
    })?;
    Ok(Some(parsed))
}

pub(crate) fn generate_mesh_cert_id() -> Result<String, RpcError> {
    let mut raw = [0u8; 16];
    OsRng
        .try_fill_bytes(&mut raw)
        .map_err(|err| map_core_err(CoreError::Io(format!("OS CSPRNG failed: {err}"))))?;
    let mut out = String::with_capacity(6 + 32);
    out.push_str("mcert-");
    const HEX: &[u8; 16] = b"0123456789abcdef";
    for b in raw {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    Ok(out)
}

fn parse_recovery_key_hex(key_hex: &str) -> Result<SwarmKey, RpcError> {
    let bytes = key_hex.as_bytes();
    if bytes.len() != CHACHA20_POLY1305_KEY_LEN * 2 {
        return Err(RpcError::new(
            RpcError::INVALID_PARAMS,
            format!(
                "invalid recovery_key_hex: expected exactly {} hexadecimal characters",
                CHACHA20_POLY1305_KEY_LEN * 2
            ),
        ));
    }
    let mut raw = [0u8; CHACHA20_POLY1305_KEY_LEN];
    let (pairs, _) = bytes.as_chunks::<2>();
    for (i, pair) in pairs.iter().enumerate() {
        let Some(hi) = decode_hex_nibble(pair[0]) else {
            zeroize_bytes(&mut raw);
            return Err(RpcError::new(
                RpcError::INVALID_PARAMS,
                "invalid recovery_key_hex: non-hexadecimal character",
            ));
        };
        let Some(lo) = decode_hex_nibble(pair[1]) else {
            zeroize_bytes(&mut raw);
            return Err(RpcError::new(
                RpcError::INVALID_PARAMS,
                "invalid recovery_key_hex: non-hexadecimal character",
            ));
        };
        raw[i] = (hi << 4) | lo;
    }
    let key = SwarmKey::from_bytes(raw);
    zeroize_bytes(&mut raw);
    Ok(key)
}

fn decode_hex_nibble(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

fn zeroize_bytes(buf: &mut [u8]) {
    for byte in buf.iter_mut() {
        // SAFETY: `byte` is a valid, aligned mutable reference to a `u8` inside `buf`.
        unsafe { std::ptr::write_volatile(byte, 0) };
    }
    compiler_fence(Ordering::SeqCst);
}

fn zeroize_string(s: &mut String) {
    // SAFETY: zeroing every byte produces valid all-NUL UTF-8 before clearing.
    unsafe { zeroize_bytes(s.as_bytes_mut()) };
    s.clear();
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

    #[test]
    fn collect_concrete_direct_addrs_filters_unspecified_dedups_sorts_and_caps() {
        let mut inputs = vec![
            SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 4000),
            SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 4001),
            SocketAddr::new(IpAddr::V4(Ipv4Addr::new(192, 168, 1, 20)), 5000),
            SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 5001),
            SocketAddr::new(IpAddr::V4(Ipv4Addr::new(192, 168, 1, 20)), 5000),
            SocketAddr::new(IpAddr::V6(Ipv6Addr::LOCALHOST), 5002),
        ];
        let basic = collect_concrete_direct_addrs(inputs.clone());
        assert_eq!(
            basic,
            vec![
                "127.0.0.1:5001".to_owned(),
                "192.168.1.20:5000".to_owned(),
                "[::1]:5002".to_owned(),
            ]
        );

        // Verify strict cap at MAX_DIRECT_ADDRS (32) so validate_direct_addrs_rpc never fails.
        for port in 6000..(6000 + MAX_DIRECT_ADDRS as u16 + 10) {
            inputs.push(SocketAddr::new(
                IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)),
                port,
            ));
        }
        let capped = collect_concrete_direct_addrs(inputs);
        assert_eq!(capped.len(), MAX_DIRECT_ADDRS);
        assert!(validate_direct_addrs_rpc(&capped).is_ok());
    }
}
