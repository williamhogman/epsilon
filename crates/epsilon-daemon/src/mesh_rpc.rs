//! Daemon JSON-RPC handlers and live `iroh` listener lifecycle for the Personal Mesh
//! (`[D66]`, `[D67]`, `PR-08`, ADR 0019):
//! - Durable `0600` atomic symlink-guarded state under `<home>/mesh/`:
//!   - `ca.key`: OwnerDevice Personal Mesh Root CA Ed25519 key (zeroized on drop, never exposed)
//!   - `node.cert.json`: local node's `SignedNodeCert`
//!   - `peers.json`: `PeerStore` JSON
//! - Fail-closed `#[serde(deny_unknown_fields)]` RPCs:
//!   - `mesh.init`, `mesh.status`, `mesh.invite`, `mesh.join`, `mesh.pair`, `mesh.list`,
//!     `mesh.revoke`, `mesh.ca.export`

use std::collections::{BTreeMap, VecDeque};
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
    Ed25519KeyPairExt, Ed25519Verifier, IrohBusConfig, IrohBusTransport, KeySource, RelayConfig,
    SwarmKey, validate_http_relay_url,
};
use epsilon_core::{
    BusTransport, CoreError, CoreResult, EnvelopeCipher, MeshNodeAuthorizer, MultiScopeAuthorizer,
    PeerStore, USER_AGENT_AGENT_ID, constant_time_eq, encode_base64,
    issue_delegated_ephemeral_cert, issue_root_node_cert,
};
use epsilon_proto::{
    ALPN_DISPATCH, ALPN_MESH_CTRL, ALPN_RPC_PROXY, ALPN_SWARM_SYNC, DaemonEvent, DaemonRpcMethod,
    DispatchWireFrame, EventEnvelope, EventScope, InboundPolicyMode, MAX_NODE_LABEL_LEN,
    MESH_INVITE_TOKEN_VERSION, MeshErrorKind, MeshInviteToken, NodeCapabilities, NodeCertClaims,
    NodeTrustTier, PeerId, PeerRecord, ProjectSlug, RemoteDispatchRequest, RpcAccessClass,
    RpcError, RpcOutcome, RpcProxyRequest, RpcProxyWireFrame, RpcRequest, RpcResponse, SessionId,
    SignedNodeCert, SwarmId, TaskId,
};
use rand::TryRngCore;
use rand::rngs::OsRng;
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use tokio::sync::{Notify, OwnedSemaphorePermit, Semaphore};
use tokio::task::JoinSet;
use tracing::warn;

use crate::state::{DaemonState, map_core_err, map_serde_err, parse_optional_params, parse_params};

/// Default validity window for a root-issued node certificate when `ttl_ms` is omitted (365 days).
pub const DEFAULT_ROOT_NODE_CERT_TTL_MS: u64 = 365 * 24 * 60 * 60 * 1000;

/// Maximum permitted validity window for any issued Personal Mesh node certificate (5 years).
pub const MAX_NODE_CERT_TTL_MS: u64 = 5 * 365 * 24 * 60 * 60 * 1000;

/// Maximum JSON file size loaded from `<home>/mesh/{node.cert.json,peers.json}` (4 MiB, `PR-08`).
const MAX_MESH_JSON_BYTES: u64 = 4 * 1024 * 1024;

/// Maximum direct socket addresses accepted per peer record (`PR-08`).
const MAX_DIRECT_ADDRS: usize = 32;

/// Encrypted CA recovery bundle schema version.
const CA_RECOVERY_VERSION: u32 = 1;

/// Bounded wait for `iroh` home relay and direct IP discovery before returning concrete
/// endpoint metadata from mesh RPCs (0ms no-op when `RelayConfig::DisabledLocalOnly`, `[D8]`).
const IROH_ONLINE_WAIT_TIMEOUT: Duration = Duration::from_secs(5);

/// Bounded maximum concurrent in-flight inbound `iroh` handler tasks (`PR-08`).
const MAX_INBOUND_IROH_CONCURRENCY: usize = 16;

/// Bounded FIFO buffer for inbound `iroh` request frames awaiting a concurrency permit so
/// `transport.recv_frame()` NEVER blocks on `Semaphore::acquire_owned()` and inline
/// `RpcProxyResponse` / `DispatchAck` delivery can never be starved (`PR-08`).
const MAX_INBOUND_IROH_QUEUE: usize = 128;

enum InboundRequestJob {
    RpcProxy {
        from_peer: PeerId,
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
            InboundRequestJob::RpcProxy { from_peer, req } => {
                if let Err(err) = state
                    .handle_inbound_rpc_proxy_request(&from_peer, *req)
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
#[serde(deny_unknown_fields)]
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
        let (iroh_listening, bound_addrs, relay_url) = match transport_opt {
            Some(ref transport) => (
                true,
                format_bound_addrs(transport),
                transport.local_relay_url(),
            ),
            None => (false, Vec::new(), None),
        };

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

        Ok(json!({
            "peer_id": peer_id,
            "initialized": initialized,
            "has_root_ca": has_root_ca,
            "mesh_ca_public_key_hex": mesh_ca_public_key_hex,
            "node_cert": node_cert_json,
            "iroh_listening": iroh_listening,
            "iroh_relay_mode": self.config().iroh_relay_config.mode_str(),
            "relay_url": relay_url,
            "bound_addrs": bound_addrs,
            "peer_count": peer_count,
            "revoked_count": revoked_count,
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

        let peers: Vec<&PeerRecord> = peer_store.peers().values().collect();
        let revoked_count = peer_store
            .revoked_peers()
            .len()
            .max(peer_store.revoked_cert_ids().len());

        Ok(json!({
            "peers": serde_json::to_value(&peers).map_err(map_serde_err)?,
            "revoked_peers": serde_json::to_value(peer_store.revoked_peers()).map_err(map_serde_err)?,
            "revoked_cert_ids": serde_json::to_value(peer_store.revoked_cert_ids()).map_err(map_serde_err)?,
            "peer_count": peers.len(),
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

        // Mirror revocations onto live_mesh_authorizer and propagate to live IrohBusTransport!
        {
            let mut live_authz = self
                .live_mesh_authorizer_slot()
                .lock()
                .unwrap_or_else(|p| p.into_inner());
            if let Some(ref mut authz) = *live_authz {
                authz.revoke_certs(peer_store.revoked_cert_ids().iter().cloned());
                authz.revoke_peers(peer_store.revoked_peers().iter().cloned());
            }
        }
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

    fn mesh_ca_key_path(&self) -> PathBuf {
        self.mesh_dir().join("ca.key")
    }

    fn mesh_node_cert_path(&self) -> PathBuf {
        self.mesh_dir().join("node.cert.json")
    }

    fn mesh_peers_path(&self) -> PathBuf {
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

    async fn ensure_live_iroh_transport(
        self: &Arc<Self>,
        mesh_authz: Option<MeshNodeAuthorizer>,
        node_cert: Option<SignedNodeCert>,
    ) -> CoreResult<Arc<IrohBusTransport>> {
        if let Some(ref authz) = mesh_authz {
            *self
                .live_mesh_authorizer_slot()
                .lock()
                .unwrap_or_else(|p| p.into_inner()) = Some(authz.clone());
        }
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
                .with_clock(Arc::clone(self.clock()));

                if let Some(authz) = mesh_authz {
                    cfg = cfg.with_multi_scope_authorizer(
                        MultiScopeAuthorizer::new().with_mesh_authorizer(authz),
                    );
                }
                if let Some(cert) = node_cert {
                    cfg = cfg.with_node_cert(cert);
                }

                let bound = Arc::new(IrohBusTransport::bind(cfg).await?);
                *slot = Some(Arc::clone(&bound));
                bound
            }
        };

        self.spawn_iroh_inbound_supervisor(Arc::clone(&transport));
        self.spawn_iroh_rpc_supervisor(Arc::clone(&transport));
        Ok(transport)
    }

    /// Return active non-revoked mesh peer endpoints (`direct_addrs`, `relay_url`) from `PeerStore`.
    pub async fn mesh_peer_endpoints(
        &self,
    ) -> CoreResult<BTreeMap<PeerId, (Vec<String>, Option<String>)>> {
        let Some(store) = self.load_persisted_peer_store().await? else {
            return Ok(BTreeMap::new());
        };
        let mut out = BTreeMap::new();
        for (peer_id, rec) in store.peers() {
            if !store.is_peer_revoked(peer_id) && !store.is_cert_revoked(&rec.cert.claims.cert_id) {
                out.insert(
                    peer_id.clone(),
                    (rec.direct_addrs.clone(), rec.relay_url.clone()),
                );
            }
        }
        Ok(out)
    }

    /// Spawn the `/epsilon/rpc/1` QUIC stream accept loop from `IrohBusTransport::take_rpc_stream_rx()`
    /// (ADR 0024). Holds only `Weak<DaemonState>` and cancels all active stream tasks on shutdown.
    pub(crate) fn spawn_iroh_rpc_supervisor(self: &Arc<Self>, transport: Arc<IrohBusTransport>) {
        if !self.config().enable_iroh_inbound_supervisor {
            return;
        }
        let mut slot = self
            .iroh_rpc_supervisor_slot()
            .lock()
            .unwrap_or_else(|p| p.into_inner());
        if slot.as_ref().is_some_and(|h| !h.is_finished()) {
            return;
        }
        let Some(mut rpc_rx) = transport.take_rpc_stream_rx() else {
            return;
        };
        let weak_state = Arc::downgrade(self);
        let handle = tokio::spawn(async move {
            let mut active_streams: JoinSet<()> = JoinSet::new();
            loop {
                tokio::select! {
                    maybe_stream = rpc_rx.recv() => {
                        let Some(stream) = maybe_stream else {
                            break;
                        };
                        let Some(state) = weak_state.upgrade() else {
                            break;
                        };
                        if state.is_draining() {
                            drop(stream);
                            continue;
                        }
                        let rev_rx = transport.subscribe_revocations();
                        let authorized = stream.meta.authorized;
                        let recv = stream.recv;
                        let send = stream.send;
                        let _conn = stream.connection;
                        active_streams.spawn(async move {
                            let _keep_conn = _conn;
                            if let Err(err) = crate::server::serve_authorized_stream(
                                state,
                                authorized,
                                rev_rx,
                                recv,
                                send,
                            )
                            .await
                            {
                                warn!("inbound /epsilon/rpc/1 stream ended with I/O error: {err}");
                            }
                        });
                    }
                    Some(_) = active_streams.join_next(), if !active_streams.is_empty() => {}
                }
            }
            active_streams.abort_all();
        });
        *slot = Some(handle);
    }

    /// Gracefully abort the `/epsilon/rpc/1` QUIC stream accept loop and all active remote streams.
    pub(crate) async fn shutdown_iroh_rpc_supervisor(&self) {
        let handle = self
            .iroh_rpc_supervisor_slot()
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .take();
        if let Some(handle) = handle {
            handle.abort();
            let _ = handle.await;
        }
    }

    /// Re-check `authorized` against live revocation state (`live_mesh_authorizer` and persisted
    /// `PeerStore`) and clock expiry (`SEC-07`, ADR 0024). Fails closed if no authorizer exists.
    pub(crate) async fn is_authorized_node_revoked(&self, authorized: &AuthorizedNode) -> bool {
        if self.clock().now_ms() >= authorized.expires_at_ms {
            return true;
        }
        let live_authz = self
            .live_mesh_authorizer_slot()
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .clone();
        if let Some(ref authz) = live_authz
            && (authz.is_peer_revoked(&authorized.peer_id)
                || authz.is_cert_revoked(&authorized.cert_id)
                || authorized
                    .enrolled_by_peer_id
                    .as_ref()
                    .is_some_and(|p| authz.is_peer_revoked(p))
                || authorized
                    .enrolled_by_cert_id
                    .as_ref()
                    .is_some_and(|c| authz.is_cert_revoked(c)))
        {
            return true;
        }
        let store_opt = self.load_persisted_peer_store().await.ok().flatten();
        if let Some(ref store) = store_opt
            && (store.is_peer_revoked(&authorized.peer_id)
                || store.is_cert_revoked(&authorized.cert_id)
                || authorized
                    .enrolled_by_peer_id
                    .as_ref()
                    .is_some_and(|p| store.is_peer_revoked(p))
                || authorized
                    .enrolled_by_cert_id
                    .as_ref()
                    .is_some_and(|c| store.is_cert_revoked(c)))
        {
            return true;
        }
        // Fail closed if neither live authorizer nor persisted PeerStore exists.
        live_authz.is_none() && store_opt.is_none()
    }

    async fn canonical_project_slug_for_path(
        &self,
        raw_path: &str,
    ) -> Result<Option<ProjectSlug>, RpcError> {
        let canon_target = canonicalize_path_for_scope(raw_path)?;
        let projects = self
            .project_store()
            .lock()
            .await
            .list()
            .await
            .map_err(map_core_err)?;
        let mut best: Option<(usize, ProjectSlug)> = None;
        for proj in projects {
            let trimmed = proj.repo_path.trim();
            if trimmed.is_empty() {
                continue;
            }
            let proj_canon = fs::canonicalize(trimmed).unwrap_or_else(|_| PathBuf::from(trimmed));
            if canon_target.starts_with(&proj_canon) {
                let depth = proj_canon.as_os_str().len();
                if best.as_ref().is_none_or(|(b_len, _)| depth > *b_len) {
                    best = Some((depth, proj.slug));
                }
            }
        }
        Ok(best.map(|(_, slug)| slug))
    }

    async fn schedule_session_id(&self, raw_schedule_id: &str) -> Option<SessionId> {
        let schedules = self.scheduler_lock().lock().await.list(None);
        schedules
            .into_iter()
            .find(|s| s.id.as_str() == raw_schedule_id)
            .map(|s| s.session_id)
    }

    /// Exhaustively inspect **every** project-bearing field present in `params` (never
    /// short-circuiting on the first field) to prevent parameter-confusion bypasses (`SEC-04`,
    /// ADR 0024):
    /// - Checks `"project"`, `"slug"`, `"swarm_id"`, `"session_id"`, `"card_id"`, `"task_id"`,
    ///   `"agent_id"`, `"transfer_id"`, `"schedule_id"`, `"workspace_path"`, `"repo_path"`,
    ///   `"base_repo_path"`, and `"workspace"`.
    /// - Fails closed if any two present fields resolve to different projects.
    /// - When `strict_scope` is `true` (all `EphemeralVm`, all project-scoped certs, and all
    ///   `DevServer` `ProjectMutate` calls), fails closed on path traversal (`..`), symlink escape,
    ///   unregistered paths, or unresolvable existing-entity references.
    async fn resolve_rpc_target_project(
        &self,
        method: DaemonRpcMethod,
        params: &Value,
        strict_scope: bool,
    ) -> Result<Option<ProjectSlug>, RpcError> {
        let mut resolved: Option<ProjectSlug> = None;

        // 1. Explicit `"project"` and `"slug"` (inspected independently so conflicts fail closed).
        for key in ["project", "slug"] {
            if let Some(val) = params.get(key)
                && !val.is_null()
            {
                let Some(raw) = val.as_str() else {
                    return Err(RpcError::new(
                        MeshErrorKind::AuthDenied.rpc_error_code(),
                        format!("invalid non-string '{key}' parameter"),
                    ));
                };
                let slug = ProjectSlug::parse(raw).map_err(|msg| {
                    RpcError::new(
                        MeshErrorKind::AuthDenied.rpc_error_code(),
                        format!("invalid '{key}' parameter '{raw}': {msg}"),
                    )
                })?;
                record_target_project(&mut resolved, slug, key)?;
            }
        }

        // 2. `"swarm_id"` -> resolve swarm's project.
        if let Some(val) = params.get("swarm_id")
            && !val.is_null()
        {
            let Some(raw_sw) = val.as_str() else {
                return Err(RpcError::new(
                    MeshErrorKind::AuthDenied.rpc_error_code(),
                    "invalid non-string 'swarm_id' parameter",
                ));
            };
            if let Some(slug) = self.swarm_project_slug_pub(&SwarmId::from(raw_sw)).await {
                record_target_project(&mut resolved, slug, "swarm_id")?;
            } else if strict_scope
                && !matches!(
                    method,
                    DaemonRpcMethod::SwarmCreate | DaemonRpcMethod::SessionPromote
                )
            {
                return Err(RpcError::new(
                    MeshErrorKind::AuthDenied.rpc_error_code(),
                    format!("cannot verify project scope for swarm_id '{raw_sw}' (fail-closed)"),
                ));
            }
        }

        // 3. `"session_id"` -> resolve session's project.
        if let Some(val) = params.get("session_id")
            && !val.is_null()
        {
            let Some(raw_sid) = val.as_str() else {
                return Err(RpcError::new(
                    MeshErrorKind::AuthDenied.rpc_error_code(),
                    "invalid non-string 'session_id' parameter",
                ));
            };
            if let Some(slug) = self.session_project_slug(&SessionId::from(raw_sid)).await {
                record_target_project(&mut resolved, slug, "session_id")?;
            } else if strict_scope && method != DaemonRpcMethod::SessionCreate {
                return Err(RpcError::new(
                    MeshErrorKind::AuthDenied.rpc_error_code(),
                    format!("cannot verify project scope for session_id '{raw_sid}' (fail-closed)"),
                ));
            }
        }

        // 4. `"card_id"` -> resolve card's swarm -> project.
        if let Some(val) = params.get("card_id")
            && !val.is_null()
        {
            let Some(raw_cid) = val.as_str() else {
                return Err(RpcError::new(
                    MeshErrorKind::AuthDenied.rpc_error_code(),
                    "invalid non-string 'card_id' parameter",
                ));
            };
            let card_slug = match self.find_swarm_id_for_card_id(raw_cid).await {
                Some(sw_id) => self.swarm_project_slug_pub(&sw_id).await,
                None => None,
            };
            if let Some(slug) = card_slug {
                record_target_project(&mut resolved, slug, "card_id")?;
            } else if strict_scope {
                return Err(RpcError::new(
                    MeshErrorKind::AuthDenied.rpc_error_code(),
                    format!("cannot verify project scope for card_id '{raw_cid}' (fail-closed)"),
                ));
            }
        }

        // 5. `"task_id"` -> resolve task's session -> project.
        if let Some(val) = params.get("task_id")
            && !val.is_null()
        {
            let Some(raw_tid) = val.as_str() else {
                return Err(RpcError::new(
                    MeshErrorKind::AuthDenied.rpc_error_code(),
                    "invalid non-string 'task_id' parameter",
                ));
            };
            let task_slug = match self.task_session_id(&TaskId::from(raw_tid)).await {
                Ok(sid) => self.session_project_slug(&sid).await,
                Err(_) => None,
            };
            if let Some(slug) = task_slug {
                record_target_project(&mut resolved, slug, "task_id")?;
            } else if strict_scope {
                return Err(RpcError::new(
                    MeshErrorKind::AuthDenied.rpc_error_code(),
                    format!("cannot verify project scope for task_id '{raw_tid}' (fail-closed)"),
                ));
            }
        }

        // 6. `"agent_id"` -> resolve agent's project.
        if let Some(val) = params.get("agent_id")
            && !val.is_null()
        {
            let Some(raw_aid) = val.as_str() else {
                return Err(RpcError::new(
                    MeshErrorKind::AuthDenied.rpc_error_code(),
                    "invalid non-string 'agent_id' parameter",
                ));
            };
            if let Some(slug) = self.agent_project_slug(raw_aid).await {
                record_target_project(&mut resolved, slug, "agent_id")?;
            } else if strict_scope {
                return Err(RpcError::new(
                    MeshErrorKind::AuthDenied.rpc_error_code(),
                    format!("cannot verify project scope for agent_id '{raw_aid}' (fail-closed)"),
                ));
            }
        }

        // 7. `"transfer_id"` -> resolve active transfer's workspace project.
        if let Some(val) = params.get("transfer_id")
            && !val.is_null()
        {
            let Some(raw_tr) = val.as_str() else {
                return Err(RpcError::new(
                    MeshErrorKind::AuthDenied.rpc_error_code(),
                    "invalid non-string 'transfer_id' parameter",
                ));
            };
            if let Some(slug) = self.transfer_project_slug(raw_tr).await {
                record_target_project(&mut resolved, slug, "transfer_id")?;
            } else if strict_scope && method != DaemonRpcMethod::TransferGet {
                return Err(RpcError::new(
                    MeshErrorKind::AuthDenied.rpc_error_code(),
                    format!("cannot verify project scope for transfer_id '{raw_tr}' (fail-closed)"),
                ));
            }
        }

        // 8. `"schedule_id"` -> resolve schedule's session -> project.
        if let Some(val) = params.get("schedule_id")
            && !val.is_null()
        {
            let Some(raw_sched) = val.as_str() else {
                return Err(RpcError::new(
                    MeshErrorKind::AuthDenied.rpc_error_code(),
                    "invalid non-string 'schedule_id' parameter",
                ));
            };
            let sched_slug = match self.schedule_session_id(raw_sched).await {
                Some(sid) => self.session_project_slug(&sid).await,
                None => None,
            };
            if let Some(slug) = sched_slug {
                record_target_project(&mut resolved, slug, "schedule_id")?;
            } else if strict_scope {
                return Err(RpcError::new(
                    MeshErrorKind::AuthDenied.rpc_error_code(),
                    format!(
                        "cannot verify project scope for schedule_id '{raw_sched}' (fail-closed)"
                    ),
                ));
            }
        }

        // 9. Path fields (`workspace_path`, `repo_path`, `base_repo_path`, `workspace`):
        //    canonicalize (blocking `..` and symlink escape) and resolve to registered project!
        let allow_empty_workspace_path = method == DaemonRpcMethod::SessionCreate
            && matches!(
                params.get("workspace_mode").and_then(Value::as_str),
                Some("none" | "isolated")
            );
        if strict_scope
            && method == DaemonRpcMethod::SwarmCreate
            && !has_non_empty_str_param(params, "base_repo_path")
        {
            return Err(RpcError::new(
                MeshErrorKind::AuthDenied.rpc_error_code(),
                "swarm.create requires a valid 'base_repo_path' inside a registered project",
            ));
        }
        for key in ["workspace_path", "repo_path", "base_repo_path", "workspace"] {
            if let Some(val) = params.get(key)
                && !val.is_null()
            {
                let Some(raw_path) = val.as_str() else {
                    if strict_scope {
                        return Err(RpcError::new(
                            MeshErrorKind::AuthDenied.rpc_error_code(),
                            format!("invalid non-string '{key}' path parameter"),
                        ));
                    }
                    continue;
                };
                if raw_path.is_empty() && key == "workspace_path" && allow_empty_workspace_path {
                    continue;
                }
                match self.canonical_project_slug_for_path(raw_path).await {
                    Ok(Some(slug)) => {
                        record_target_project(&mut resolved, slug, key)?;
                    }
                    Ok(None) => {
                        if strict_scope {
                            return Err(RpcError::new(
                                MeshErrorKind::AuthDenied.rpc_error_code(),
                                format!(
                                    "path in '{key}' ('{raw_path}') does not resolve inside any registered project (fail-closed)"
                                ),
                            ));
                        }
                    }
                    Err(err) => {
                        if strict_scope {
                            return Err(err);
                        }
                    }
                }
            }
        }

        Ok(resolved)
    }

    async fn rpc_targets_user_agent(&self, method: DaemonRpcMethod, params: &Value) -> bool {
        if matches!(
            method,
            DaemonRpcMethod::UserAgentInit
                | DaemonRpcMethod::UserAgentStatus
                | DaemonRpcMethod::UserAgentMigrate
                | DaemonRpcMethod::UserAgentPrompt
                | DaemonRpcMethod::UserAgentFence
                | DaemonRpcMethod::UserAgentBackupExport
                | DaemonRpcMethod::UserAgentBackupApply
        ) {
            return true;
        }
        if method == DaemonRpcMethod::AgentSpawn
            && params.get("kind").and_then(Value::as_str) == Some("user_agent")
        {
            return true;
        }
        if params.get("agent_id").and_then(Value::as_str) == Some(USER_AGENT_AGENT_ID) {
            return true;
        }
        if let Some(raw_sid) = params.get("session_id").and_then(Value::as_str)
            && self.is_user_agent_session(&SessionId::from(raw_sid)).await
        {
            return true;
        }
        if let Some(raw_tid) = params.get("task_id").and_then(Value::as_str)
            && let Ok(sid) = self.task_session_id(&TaskId::from(raw_tid)).await
            && self.is_user_agent_session(&sid).await
        {
            return true;
        }
        if let Some(raw_sched) = params.get("schedule_id").and_then(Value::as_str)
            && let Some(sid) = self.schedule_session_id(raw_sched).await
            && self.is_user_agent_session(&sid).await
        {
            return true;
        }
        false
    }

    /// Authorize an inbound `/epsilon/rpc/1` `events.subscribe` scope and build the caller's
    /// event redaction filter (`SEC-05`, ADR 0024).
    pub(crate) async fn authorize_remote_event_subscription(
        &self,
        authorized: &AuthorizedNode,
        scope: &EventScope,
    ) -> Result<RemoteEventFilter, RpcError> {
        let is_owner = authorized.trust_tier == NodeTrustTier::OwnerDevice;
        let is_dev = authorized.trust_tier == NodeTrustTier::DevServer;
        let is_vm = authorized.trust_tier == NodeTrustTier::EphemeralVm;

        if is_dev {
            let policy = self
                .load_inbound_policy_config()
                .await
                .map_err(map_core_err)?;
            if policy.per_peer.get(&authorized.peer_id) == Some(&InboundPolicyMode::Off) {
                return Err(RpcError::new(
                    MeshErrorKind::PolicyDenied.rpc_error_code(),
                    format!(
                        "remote event subscription denied for dev_server '{}': per_peer policy is 'off'",
                        authorized.peer_id
                    ),
                ));
            }
        }

        let ua_sid = if is_owner {
            None
        } else {
            self.user_agent_session_id().await
        };

        match scope {
            EventScope::Global => {
                if is_vm || !authorized.allowed_projects.is_empty() {
                    return Err(RpcError::new(
                        MeshErrorKind::AuthDenied.rpc_error_code(),
                        "EventScope::Global is denied for scoped certificates and ephemeral_vm peers",
                    ));
                }
                Ok(RemoteEventFilter {
                    strip_user_agent_and_approvals: !is_owner,
                    user_agent_session_id: ua_sid,
                })
            }
            EventScope::Swarm(swarm_id) => {
                if is_vm || !authorized.allowed_projects.is_empty() {
                    let Some(proj) = self.swarm_project_slug_pub(swarm_id).await else {
                        return Err(RpcError::new(
                            MeshErrorKind::AuthDenied.rpc_error_code(),
                            format!(
                                "cannot verify project scope for swarm '{swarm_id}' (fail-closed)"
                            ),
                        ));
                    };
                    if !authorized.allowed_projects.contains(&proj) {
                        return Err(RpcError::new(
                            MeshErrorKind::AuthDenied.rpc_error_code(),
                            format!(
                                "peer '{}' is not authorized for project '{}' (swarm '{swarm_id}')",
                                authorized.peer_id, proj
                            ),
                        ));
                    }
                }
                Ok(RemoteEventFilter {
                    strip_user_agent_and_approvals: !is_owner,
                    user_agent_session_id: ua_sid,
                })
            }
            EventScope::Session(session_id) => {
                if !is_owner && ua_sid.as_ref() == Some(session_id) {
                    return Err(RpcError::new(
                        MeshErrorKind::AuthDenied.rpc_error_code(),
                        "UserAgent session event streams are isolated to OwnerDevice peers",
                    ));
                }
                if is_vm || !authorized.allowed_projects.is_empty() {
                    let Some(proj) = self.session_project_slug(session_id).await else {
                        return Err(RpcError::new(
                            MeshErrorKind::AuthDenied.rpc_error_code(),
                            format!(
                                "cannot verify project scope for session '{session_id}' (fail-closed)"
                            ),
                        ));
                    };
                    if !authorized.allowed_projects.contains(&proj) {
                        return Err(RpcError::new(
                            MeshErrorKind::AuthDenied.rpc_error_code(),
                            format!(
                                "peer '{}' is not authorized for project '{}' (session '{session_id}')",
                                authorized.peer_id, proj
                            ),
                        ));
                    }
                }
                Ok(RemoteEventFilter {
                    strip_user_agent_and_approvals: !is_owner,
                    user_agent_session_id: ua_sid,
                })
            }
        }
    }

    /// Exhaustive receiver-side 6-tier `DaemonRpcMethod` Policy Enforcement Point (`SEC-01..SEC-06`,
    /// `[D68]`, ADR 0024).
    pub(crate) async fn authorize_and_dispatch_remote_rpc(
        self: &Arc<Self>,
        authorized: &AuthorizedNode,
        method: DaemonRpcMethod,
        mut req: RpcRequest,
    ) -> RpcResponse {
        if self.clock().now_ms() >= authorized.expires_at_ms {
            return RpcResponse::err(
                req.id,
                RpcError::new(
                    MeshErrorKind::CertExpired.rpc_error_code(),
                    "remote node certificate expired",
                ),
            );
        }

        let auth_res: Result<(), RpcError> = match method.access_class() {
            RpcAccessClass::LocalOnly => Err(RpcError::new(
                MeshErrorKind::AuthDenied.rpc_error_code(),
                format!(
                    "RPC method '{}' is local-only and unconditionally denied over remote streams",
                    method.as_method_name()
                ),
            )),

            RpcAccessClass::OwnerAdmin => {
                if authorized.trust_tier != NodeTrustTier::OwnerDevice {
                    Err(RpcError::new(
                        MeshErrorKind::AuthDenied.rpc_error_code(),
                        format!(
                            "OwnerAdmin RPC '{}' requires OwnerDevice tier (got {})",
                            method.as_method_name(),
                            authorized.trust_tier
                        ),
                    ))
                } else {
                    if !authorized.allowed_projects.is_empty() {
                        match self
                            .resolve_rpc_target_project(method, &req.params, true)
                            .await
                        {
                            Ok(Some(proj)) if !authorized.allowed_projects.contains(&proj) => {
                                return RpcResponse::err(
                                    req.id,
                                    RpcError::new(
                                        MeshErrorKind::AuthDenied.rpc_error_code(),
                                        format!(
                                            "OwnerDevice cert '{}' is not scoped for project '{}'",
                                            authorized.cert_id, proj
                                        ),
                                    ),
                                );
                            }
                            Ok(_) => {}
                            Err(err) => return RpcResponse::err(req.id, err),
                        }
                    }
                    if method == DaemonRpcMethod::MeshGatewaySnapshot {
                        force_bool_param(&mut req.params, "refresh_remote", false);
                    }
                    Ok(())
                }
            }

            RpcAccessClass::ProjectMutate => match authorized.trust_tier {
                NodeTrustTier::EphemeralVm => Err(RpcError::new(
                    MeshErrorKind::AuthDenied.rpc_error_code(),
                    format!(
                        "ProjectMutate RPC '{}' is hard-denied for EphemeralVm peers",
                        method.as_method_name()
                    ),
                )),
                NodeTrustTier::OwnerDevice => {
                    if !authorized.allowed_projects.is_empty() {
                        match self
                            .resolve_rpc_target_project(method, &req.params, true)
                            .await
                        {
                            Ok(Some(proj)) if authorized.allowed_projects.contains(&proj) => Ok(()),
                            Ok(Some(proj)) => Err(RpcError::new(
                                MeshErrorKind::AuthDenied.rpc_error_code(),
                                format!(
                                    "OwnerDevice cert '{}' is not authorized for project '{}'",
                                    authorized.cert_id, proj
                                ),
                            )),
                            Ok(None) => Err(RpcError::new(
                                MeshErrorKind::AuthDenied.rpc_error_code(),
                                format!(
                                    "scoped cert '{}' requires a verifiable target project for '{}'",
                                    authorized.cert_id,
                                    method.as_method_name()
                                ),
                            )),
                            Err(err) => Err(err),
                        }
                    } else {
                        self.resolve_rpc_target_project(method, &req.params, false)
                            .await
                            .map(|_| ())
                    }
                }
                NodeTrustTier::DevServer => {
                    if self.rpc_targets_user_agent(method, &req.params).await {
                        Err(RpcError::new(
                            MeshErrorKind::AuthDenied.rpc_error_code(),
                            "DevServer peers are hard-denied from mutating UserAgent sessions",
                        ))
                    } else {
                        let target_project = match self
                            .resolve_rpc_target_project(method, &req.params, true)
                            .await
                        {
                            Ok(proj) => proj,
                            Err(err) => return RpcResponse::err(req.id, err),
                        };
                        if !authorized.allowed_projects.is_empty() {
                            match &target_project {
                                Some(proj) if authorized.allowed_projects.contains(proj) => {}
                                _ => {
                                    return RpcResponse::err(
                                        req.id,
                                        RpcError::new(
                                            MeshErrorKind::AuthDenied.rpc_error_code(),
                                            format!(
                                                "DevServer '{}' is not scoped for target project on '{}'",
                                                authorized.peer_id,
                                                method.as_method_name()
                                            ),
                                        ),
                                    );
                                }
                            }
                        }
                        match self.load_inbound_policy_config().await {
                            Err(err) => Err(map_core_err(err)),
                            Ok(policy) => {
                                let effective =
                                    if let Some(&mode) = policy.per_peer.get(&authorized.peer_id) {
                                        mode
                                    } else if let Some(ref proj) = target_project
                                        && let Some(proj_pol) = policy.per_project.get(proj)
                                    {
                                        if proj_pol.allowed_peers.is_empty()
                                            || proj_pol.allowed_peers.contains(&authorized.peer_id)
                                        {
                                            proj_pol.mode
                                        } else {
                                            InboundPolicyMode::Off
                                        }
                                    } else {
                                        policy.default_dev_server
                                    };
                                if effective == InboundPolicyMode::Auto {
                                    Ok(())
                                } else {
                                    Err(RpcError::new(
                                        MeshErrorKind::PolicyDenied.rpc_error_code(),
                                        format!(
                                            "ProjectMutate RPC '{}' denied for DevServer '{}': inbound-policy resolved to '{}' (explicit 'auto' required, [D68])",
                                            method.as_method_name(),
                                            authorized.peer_id,
                                            effective
                                        ),
                                    ))
                                }
                            }
                        }
                    }
                }
            },

            RpcAccessClass::ScopedRead => {
                let is_vm = authorized.trust_tier == NodeTrustTier::EphemeralVm;
                let is_scoped = !authorized.allowed_projects.is_empty();

                if method == DaemonRpcMethod::InboxList {
                    if is_vm || is_scoped {
                        return RpcResponse::err(
                            req.id,
                            RpcError::new(
                                MeshErrorKind::AuthDenied.rpc_error_code(),
                                format!(
                                    "RPC 'inbox.list' is denied for {} peers with project scoping (node-wide owner inbox is not project-partitioned)",
                                    authorized.trust_tier
                                ),
                            ),
                        );
                    }
                    force_bool_param(&mut req.params, "include_remote", false);
                }

                if method == DaemonRpcMethod::ProjectList && (is_vm || is_scoped) {
                    return RpcResponse::err(
                        req.id,
                        RpcError::new(
                            MeshErrorKind::AuthDenied.rpc_error_code(),
                            format!(
                                "unfiltered global list RPC 'project.list' is denied for {} peers with project scoping",
                                authorized.trust_tier
                            ),
                        ),
                    );
                }

                if matches!(
                    method,
                    DaemonRpcMethod::McpServers | DaemonRpcMethod::McpTools
                ) && is_vm
                {
                    return RpcResponse::err(
                        req.id,
                        RpcError::new(
                            MeshErrorKind::AuthDenied.rpc_error_code(),
                            format!(
                                "MCP introspection RPC '{}' is hard-denied for EphemeralVm peers",
                                method.as_method_name()
                            ),
                        ),
                    );
                }

                match authorized.trust_tier {
                    NodeTrustTier::OwnerDevice => {}
                    NodeTrustTier::DevServer => {
                        let policy = match self.load_inbound_policy_config().await {
                            Ok(p) => p,
                            Err(err) => return RpcResponse::err(req.id, map_core_err(err)),
                        };
                        if policy.per_peer.get(&authorized.peer_id) == Some(&InboundPolicyMode::Off)
                        {
                            return RpcResponse::err(
                                req.id,
                                RpcError::new(
                                    MeshErrorKind::PolicyDenied.rpc_error_code(),
                                    format!(
                                        "ScopedRead '{}' denied for DevServer '{}': per_peer policy is 'off'",
                                        method.as_method_name(),
                                        authorized.peer_id
                                    ),
                                ),
                            );
                        }
                        if self.rpc_targets_user_agent(method, &req.params).await {
                            return RpcResponse::err(
                                req.id,
                                RpcError::new(
                                    MeshErrorKind::AuthDenied.rpc_error_code(),
                                    "DevServer peers are hard-denied from reading UserAgent sessions",
                                ),
                            );
                        }
                    }
                    NodeTrustTier::EphemeralVm => {
                        if authorized.allowed_projects.is_empty() {
                            return RpcResponse::err(
                                req.id,
                                RpcError::new(
                                    MeshErrorKind::AuthDenied.rpc_error_code(),
                                    "EphemeralVm cert has no allowed_projects (fail-closed)",
                                ),
                            );
                        }
                        if self.rpc_targets_user_agent(method, &req.params).await {
                            return RpcResponse::err(
                                req.id,
                                RpcError::new(
                                    MeshErrorKind::AuthDenied.rpc_error_code(),
                                    "EphemeralVm peers are hard-denied from reading UserAgent sessions",
                                ),
                            );
                        }
                    }
                }

                if is_vm || is_scoped {
                    if let Err(err) = ensure_scoped_read_filter_present(method, &req.params) {
                        Err(err)
                    } else {
                        match self
                            .resolve_rpc_target_project(method, &req.params, true)
                            .await
                        {
                            Ok(Some(proj)) if authorized.allowed_projects.contains(&proj) => Ok(()),
                            Ok(Some(proj)) => Err(RpcError::new(
                                MeshErrorKind::AuthDenied.rpc_error_code(),
                                format!(
                                    "{} '{}' is not authorized for project '{}'",
                                    authorized.trust_tier, authorized.peer_id, proj
                                ),
                            )),
                            Ok(None) => Err(RpcError::new(
                                MeshErrorKind::AuthDenied.rpc_error_code(),
                                format!(
                                    "cannot verify in-scope target project for '{}' (fail-closed)",
                                    method.as_method_name()
                                ),
                            )),
                            Err(err) => Err(err),
                        }
                    }
                } else {
                    self.resolve_rpc_target_project(method, &req.params, false)
                        .await
                        .map(|_| ())
                }
            }

            RpcAccessClass::NodeRead => match authorized.trust_tier {
                NodeTrustTier::OwnerDevice => Ok(()),
                NodeTrustTier::DevServer => {
                    let policy = match self.load_inbound_policy_config().await {
                        Ok(p) => p,
                        Err(err) => return RpcResponse::err(req.id, map_core_err(err)),
                    };
                    if policy.per_peer.get(&authorized.peer_id) == Some(&InboundPolicyMode::Off) {
                        Err(RpcError::new(
                            MeshErrorKind::PolicyDenied.rpc_error_code(),
                            format!(
                                "NodeRead '{}' denied for DevServer '{}': per_peer policy is 'off'",
                                method.as_method_name(),
                                authorized.peer_id
                            ),
                        ))
                    } else {
                        Ok(())
                    }
                }
                NodeTrustTier::EphemeralVm => Err(RpcError::new(
                    MeshErrorKind::AuthDenied.rpc_error_code(),
                    format!(
                        "NodeRead RPC '{}' is hard-denied for EphemeralVm peers",
                        method.as_method_name()
                    ),
                )),
            },

            RpcAccessClass::EventStream => Err(RpcError::new(
                MeshErrorKind::AuthDenied.rpc_error_code(),
                "events.subscribe must be dispatched via stream subscription path",
            )),
        };

        if let Err(err) = auth_res {
            return RpcResponse::err(req.id, err);
        }

        let mut resp = self.handle_request(req).await;

        // Strip UserAgent sessions/agents from list responses for non-OwnerDevice callers.
        if authorized.trust_tier != NodeTrustTier::OwnerDevice
            && let RpcOutcome::Ok(ref mut result) = resp.outcome
        {
            match method {
                DaemonRpcMethod::SessionList => {
                    if let Some(ua_sid) = self.user_agent_session_id().await
                        && let Some(sessions) =
                            result.get_mut("sessions").and_then(Value::as_array_mut)
                    {
                        sessions.retain(|item| {
                            item.get("session_id").and_then(Value::as_str) != Some(ua_sid.as_str())
                        });
                    }
                }
                DaemonRpcMethod::AgentList => {
                    if let Some(agents) = result.get_mut("agents").and_then(Value::as_array_mut) {
                        agents.retain(|item| {
                            item.get("agent_id").and_then(Value::as_str)
                                != Some(USER_AGENT_AGENT_ID)
                        });
                        let new_len = agents.len();
                        if let Some(obj) = result.as_object_mut() {
                            obj.insert("count".to_owned(), json!(new_len));
                        }
                    }
                }
                DaemonRpcMethod::AgentTree => {
                    if let Some(roots) = result.get_mut("roots").and_then(Value::as_array_mut) {
                        roots.retain(|item| {
                            item.get("agent_id").and_then(Value::as_str)
                                != Some(USER_AGENT_AGENT_ID)
                        });
                    }
                }
                _ => {}
            }
        }

        resp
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
            let mut in_flight: JoinSet<()> = JoinSet::new();
            let mut pending_requests: VecDeque<InboundRequestJob> = VecDeque::new();

            // Cancel-safe 3-branch select loop: `transport.recv_frame()` is ALWAYS polled so
            // inline `RpcProxyResponse` and `DispatchAck` frames are NEVER starved behind
            // saturated inbound request permits (`PR-08`).
            loop {
                tokio::select! {
                    frame_res = transport.recv_frame() => {
                        let (from_peer, alpn, payload) = match frame_res {
                            Ok(Some(triple)) => triple,
                            Ok(None) => break,
                            Err(err) => {
                                warn!("iroh inbound supervisor recv_frame error; stopping: {err}");
                                break;
                            }
                        };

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
                                            let Some(state) = weak_state.upgrade() else {
                                                break;
                                            };
                                            if let Err(err) = state
                                                .handle_inbound_dispatch_ack(&from_peer, ack)
                                                .await
                                            {
                                                warn!(
                                                    "rejecting inbound ALPN_DISPATCH ack from '{from_peer}': {err}"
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

/// Per-subscription redaction filter enforced on remote `/epsilon/rpc/1` event streams.
#[derive(Debug, Clone)]
pub(crate) struct RemoteEventFilter {
    pub(crate) strip_user_agent_and_approvals: bool,
    pub(crate) user_agent_session_id: Option<SessionId>,
}

impl RemoteEventFilter {
    pub(crate) fn allows_envelope(&self, env: &EventEnvelope) -> bool {
        if !self.strip_user_agent_and_approvals {
            return true;
        }
        if let Some(ref ua_sid) = self.user_agent_session_id {
            if matches!(&env.scope, EventScope::Session(sid) if sid == ua_sid) {
                return false;
            }
            let event_sid = match &env.event {
                DaemonEvent::TurnStarted { session_id, .. }
                | DaemonEvent::TurnTextDelta { session_id, .. }
                | DaemonEvent::ThoughtDelta { session_id, .. }
                | DaemonEvent::TurnCompleted { session_id, .. }
                | DaemonEvent::TurnError { session_id, .. }
                | DaemonEvent::ToolStarted { session_id, .. }
                | DaemonEvent::BashOutputChunk { session_id, .. }
                | DaemonEvent::ToolCompleted { session_id, .. }
                | DaemonEvent::ScheduleFired { session_id, .. }
                | DaemonEvent::BranchSwitched { session_id, .. }
                | DaemonEvent::SessionStateChanged { session_id, .. }
                | DaemonEvent::SessionEntryAppended { session_id, .. } => Some(session_id),
                DaemonEvent::TaskExited { task } => Some(&task.session_id),
                DaemonEvent::BoardPosted { .. }
                | DaemonEvent::MemberStateChanged { .. }
                | DaemonEvent::SnapshotCatchUp { .. }
                | DaemonEvent::Unknown { .. } => None,
            };
            if event_sid == Some(ua_sid) {
                return false;
            }
        }
        true
    }

    pub(crate) fn redact_snapshot(&self, snapshot: &mut Value) {
        if !self.strip_user_agent_and_approvals {
            return;
        }
        if let Some(obj) = snapshot.as_object_mut() {
            obj.remove("user_agent");
            obj.remove("approvals");
            if let Some(ref ua_sid) = self.user_agent_session_id
                && let Some(sessions) = obj.get_mut("sessions").and_then(Value::as_array_mut)
            {
                sessions.retain(|s| {
                    s.get("session_id").and_then(Value::as_str) != Some(ua_sid.as_str())
                });
            }
        }
    }
}

fn force_bool_param(params: &mut Value, key: &str, value: bool) {
    if params.is_null() {
        *params = json!({});
    }
    if let Some(obj) = params.as_object_mut() {
        obj.insert(key.to_owned(), Value::Bool(value));
    }
}

fn record_target_project(
    resolved: &mut Option<ProjectSlug>,
    candidate: ProjectSlug,
    source: &str,
) -> Result<(), RpcError> {
    if let Some(existing) = resolved.as_ref() {
        if *existing != candidate {
            return Err(RpcError::new(
                MeshErrorKind::AuthDenied.rpc_error_code(),
                format!(
                    "conflicting target project parameters: '{existing}' vs '{candidate}' (from '{source}')"
                ),
            ));
        }
    } else {
        *resolved = Some(candidate);
    }
    Ok(())
}

fn has_non_empty_str_param(params: &Value, key: &str) -> bool {
    params
        .get(key)
        .and_then(Value::as_str)
        .is_some_and(|s| !s.trim().is_empty())
}

fn canonicalize_path_for_scope(raw_path: &str) -> Result<PathBuf, RpcError> {
    if raw_path.is_empty() || raw_path.contains('\0') {
        return Err(RpcError::new(
            MeshErrorKind::AuthDenied.rpc_error_code(),
            "empty or NUL-containing path parameter rejected",
        ));
    }
    let path = Path::new(raw_path);
    if !path.is_absolute() {
        return Err(RpcError::new(
            MeshErrorKind::AuthDenied.rpc_error_code(),
            format!("relative path '{raw_path}' is denied for project-scoped RPC"),
        ));
    }
    for comp in path.components() {
        if matches!(comp, std::path::Component::ParentDir) {
            return Err(RpcError::new(
                MeshErrorKind::AuthDenied.rpc_error_code(),
                format!("path traversal ('..') in '{raw_path}' is denied"),
            ));
        }
    }
    match fs::canonicalize(path) {
        Ok(canon) => Ok(canon),
        Err(err) if err.kind() == ErrorKind::NotFound => {
            let mut tail: Vec<std::ffi::OsString> = Vec::new();
            let mut cursor = path;
            loop {
                let Some(name) = cursor.file_name() else {
                    return Err(RpcError::new(
                        MeshErrorKind::AuthDenied.rpc_error_code(),
                        format!("cannot canonicalize path '{raw_path}'"),
                    ));
                };
                tail.push(name.to_os_string());
                let Some(parent) = cursor.parent() else {
                    return Err(RpcError::new(
                        MeshErrorKind::AuthDenied.rpc_error_code(),
                        format!("cannot canonicalize path '{raw_path}'"),
                    ));
                };
                match fs::canonicalize(parent) {
                    Ok(mut canon) => {
                        for seg in tail.into_iter().rev() {
                            canon.push(seg);
                        }
                        return Ok(canon);
                    }
                    Err(e) if e.kind() == ErrorKind::NotFound => {
                        cursor = parent;
                    }
                    Err(e) => {
                        return Err(RpcError::new(
                            MeshErrorKind::AuthDenied.rpc_error_code(),
                            format!("failed to canonicalize path '{raw_path}': {e}"),
                        ));
                    }
                }
            }
        }
        Err(err) => Err(RpcError::new(
            MeshErrorKind::AuthDenied.rpc_error_code(),
            format!("failed to canonicalize path '{raw_path}': {err}"),
        )),
    }
}

/// For `ScopedRead` list/introspection methods invoked by `EphemeralVm` or any project-scoped
/// cert, verify the exact filter parameter that the underlying handler enforces so spoofed or
/// ignored `"project"` parameters cannot bypass project scoping.
fn ensure_scoped_read_filter_present(
    method: DaemonRpcMethod,
    params: &Value,
) -> Result<(), RpcError> {
    let ok = match method {
        DaemonRpcMethod::CardList | DaemonRpcMethod::AgentTree => {
            has_non_empty_str_param(params, "swarm_id")
        }
        DaemonRpcMethod::SwarmList
        | DaemonRpcMethod::TelemetryStatus
        | DaemonRpcMethod::MeshBudgetSummary => has_non_empty_str_param(params, "project"),
        DaemonRpcMethod::AgentList => {
            has_non_empty_str_param(params, "project")
                || has_non_empty_str_param(params, "swarm_id")
        }
        DaemonRpcMethod::TelemetrySessions | DaemonRpcMethod::TelemetryReflections => {
            has_non_empty_str_param(params, "project")
                || has_non_empty_str_param(params, "session_id")
        }
        DaemonRpcMethod::McpServers | DaemonRpcMethod::McpTools => {
            has_non_empty_str_param(params, "workspace_path")
        }
        _ => true,
    };
    if ok {
        Ok(())
    } else {
        Err(RpcError::new(
            MeshErrorKind::AuthDenied.rpc_error_code(),
            format!(
                "scoped read '{}' requires an explicit in-scope filter parameter (fail-closed)",
                method.as_method_name()
            ),
        ))
    }
}

// -----------------------------------------------------------------------------
// Private File I/O & Validation Helpers (`0600`, Symlink-Guarded, Bounded)
// -----------------------------------------------------------------------------

fn collect_concrete_direct_addrs(addrs: impl IntoIterator<Item = SocketAddr>) -> Vec<String> {
    let mut unique = std::collections::BTreeSet::new();
    for sock in addrs {
        if !sock.ip().is_unspecified() {
            unique.insert(sock.to_string());
        }
    }
    unique.into_iter().take(MAX_DIRECT_ADDRS).collect()
}

fn format_bound_addrs(transport: &IrohBusTransport) -> Vec<String> {
    let endpoint_addr = transport.local_endpoint_addr();
    collect_concrete_direct_addrs(endpoint_addr.ip_addrs().copied())
}

fn register_active_peers_on_transport(transport: &IrohBusTransport, store: &PeerStore) {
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

fn validate_ttl_rpc(ttl_ms: u64) -> Result<(), RpcError> {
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

fn ensure_non_symlink_dir(path: &Path) -> CoreResult<()> {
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

fn generate_mesh_cert_id() -> Result<String, RpcError> {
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
