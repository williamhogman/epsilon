//! Fail-closed Mesh Gateway over unified `/epsilon/rpc/1` mTLS QUIC, cross-node
//! `mesh.gateway.snapshot` aggregation, and best-effort cross-node `TokenBudget` spend summary
//! (`[D68]`, `[D71]`, `PR-08`, ADR 0019, ADR 0024).

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;
use std::time::Duration;

use epsilon_bus::{
    AuthenticatedRpcStream, Ed25519Verifier, IrohBusTransport, PeerTransportTelemetry,
};
use epsilon_core::{
    AuthorizedNode, BusTransport, CoreError, CoreResult, MeshNodeAuthorizer,
    aggregate_cross_node_budgets, validate_project_slug,
};
use epsilon_proto::{
    ALPN_MESH_CTRL, DaemonRpcMethod, GatewayNodeSnapshot, MeshErrorKind, MeshGatewaySnapshot,
    NodeCapabilities, NodeHealthState, NodeTrustTier, PeerId, PeerRecord, ProjectRecord,
    ProjectSlug, ProjectSpendReport, RPC_PROTOCOL_VERSION_CURRENT, RpcAccessClass, RpcError,
    StreamScope, SwarmRoster, TransportPath, TunnelOpenResponse,
};
use futures::stream::{self, StreamExt};
use serde::Deserialize;
use serde_json::{Value, json};

use crate::mesh_authz::classify_bus_dial_error;
use crate::mesh_sync::MeshControlFrame;
use crate::state::{
    DaemonState, error_codes, map_core_err, mesh_rpc_error, parse_optional_params, parse_params,
};

/// Maximum concurrent remote peers refreshed during `mesh.gateway.snapshot` (ADR 0024).
const GATEWAY_SNAPSHOT_MAX_CONCURRENCY: usize = 8;

/// Resolved local or remote `/epsilon/rpc/1` tunnel target returned by
/// [`DaemonState::open_mesh_tunnel_target`] for `mesh.tunnel.open` (ADR 0024).
/// Default bounded timeout for a single one-shot native `/epsilon/rpc/1` mesh RPC call (ADR 0024).
pub(crate) const REMOTE_MESH_RPC_TIMEOUT: Duration = Duration::from_secs(15);

pub(crate) enum TunnelTarget {
    Local(TunnelOpenResponse),
    Remote {
        response: TunnelOpenResponse,
        rpc_stream: Box<AuthenticatedRpcStream>,
        transport: Arc<IrohBusTransport>,
        target_peer_id: PeerId,
    },
}

/// Default timeout for a single outbound `mesh.gateway.proxy` call over `/epsilon/rpc/1` (ms).
pub const DEFAULT_RPC_PROXY_TIMEOUT_MS: u64 = 5_000;

/// Default per-RPC timeout when `mesh.gateway.snapshot` refreshes a remote peer (ms).
pub const DEFAULT_GATEWAY_SNAPSHOT_TIMEOUT_MS: u64 = 2_000;

/// Maximum accepted timeout for outbound `mesh.gateway.proxy` / `mesh.gateway.snapshot` calls.
pub const MAX_RPC_PROXY_TIMEOUT_MS: u64 = 60_000;

/// Maximum cached remote `(PeerId, ProjectSlug) -> ProjectSpendReport` entries per peer (`PR-08`).
pub const MAX_REMOTE_BUDGET_REPORTS_PER_PEER: usize = 64;

/// Maximum total cached remote `(PeerId, ProjectSlug) -> ProjectSpendReport` entries (`PR-08`).
const MAX_REMOTE_BUDGET_REPORTS: usize = 4096;

/// Maximum cached remote `GatewayNodeSnapshot` entries (`PR-08`).
const MAX_REMOTE_GATEWAY_SNAPSHOTS: usize = 512;

// -----------------------------------------------------------------------------
// Typed Fail-Closed Local RPC Parameter Structs (`#[serde(deny_unknown_fields)]`)
// -----------------------------------------------------------------------------

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct MeshGatewayProxyParams {
    peer_id: PeerId,
    method: String,
    #[serde(default)]
    params: Value,
    #[serde(default)]
    timeout_ms: Option<u64>,
}

#[derive(Debug, Default, Deserialize)]
struct MeshGatewaySnapshotParams {
    #[serde(default)]
    refresh_remote: Option<bool>,
    #[serde(default)]
    timeout_ms: Option<u64>,
}

#[derive(Debug, Default, Deserialize)]
struct MeshBudgetSummaryParams {
    #[serde(default)]
    project: Option<ProjectSlug>,
}

#[derive(Debug, Default, Deserialize)]
struct MeshNodeSummaryParams {}

impl DaemonState {
    // -------------------------------------------------------------------------
    // Local RPCs: `mesh.gateway.proxy`, `mesh.gateway.snapshot`, `mesh.budget.summary`
    // (Inbound `/epsilon/rpc/1` streams are served automatically by the background RPC acceptor;
    // `mesh.gateway.poll` is retired per ADR 0021 OPP-08.)
    // -------------------------------------------------------------------------

    /// Resolve a `node` selector (`local`, `self`, local label/PeerId, or paired peer label/PeerId)
    /// and open a full-duplex `/epsilon/rpc/1` stream for local-only `mesh.tunnel.open` (ADR 0024).
    pub(crate) async fn open_mesh_tunnel_target(
        self: &Arc<Self>,
        selector: &str,
    ) -> Result<TunnelTarget, RpcError> {
        let trimmed = selector.trim();
        if trimmed.is_empty() || trimmed.chars().any(|c| c == '\0' || c.is_control()) {
            return Err(RpcError::new(
                RpcError::INVALID_PARAMS,
                "mesh.tunnel.open 'node' selector must be non-empty without control characters",
            ));
        }

        let local_key = self.load_or_generate_bus_identity_key().await?;
        let local_peer_id = local_key.peer_id();
        let local_cert = self.load_local_node_cert().await.map_err(map_core_err)?;
        let local_label = local_cert
            .as_ref()
            .map(|c| c.claims.label.clone())
            .unwrap_or_else(|| "local".to_owned());

        let is_local = trimmed.eq_ignore_ascii_case("local")
            || trimmed.eq_ignore_ascii_case("self")
            || trimmed == local_peer_id.as_str()
            || local_cert
                .as_ref()
                .is_some_and(|c| c.claims.label.eq_ignore_ascii_case(trimmed));
        if is_local {
            return Ok(TunnelTarget::Local(TunnelOpenResponse {
                attached: true,
                mode: "local".to_owned(),
                peer_id: Some(local_peer_id),
                label: Some(local_label),
                transport_path: TransportPath::Local,
                rtt_ms: Some(0),
                active_addr: None,
                daemon_version: Some(env!("CARGO_PKG_VERSION").to_owned()),
                protocol_version: Some(RPC_PROTOCOL_VERSION_CURRENT),
                writable: true,
            }));
        }

        let Some(peer_store) = self
            .load_persisted_peer_store()
            .await
            .map_err(map_core_err)?
        else {
            return Err(mesh_rpc_error(
                MeshErrorKind::LocalMeshDisabled,
                "personal mesh is not initialized on local daemon",
            ));
        };

        // Check revoked peers FIRST (both by PeerId and by label) so operators never mistake a
        // revoked peer for an unknown peer (ADR 0024).
        if let Ok(parsed_pid) = PeerId::parse(trimmed)
            && (peer_store.is_peer_revoked(&parsed_pid)
                || peer_store
                    .peers()
                    .get(&parsed_pid)
                    .is_some_and(|rec| rec.revoked))
        {
            return Err(mesh_rpc_error(
                MeshErrorKind::PeerRevoked,
                format!("peer '{trimmed}' has been revoked"),
            ));
        }

        let mut active_matches: Vec<&PeerRecord> = Vec::new();
        let mut revoked_label_matches: Vec<&PeerRecord> = Vec::new();
        for rec in peer_store.peers().values() {
            if rec.peer_id == local_peer_id {
                continue;
            }
            let matched =
                rec.peer_id.as_str() == trimmed || rec.label.eq_ignore_ascii_case(trimmed);
            if !matched {
                continue;
            }
            if rec.revoked || peer_store.is_peer_revoked(&rec.peer_id) {
                revoked_label_matches.push(rec);
            } else {
                active_matches.push(rec);
            }
        }

        if active_matches.is_empty() {
            if let Some(rev) = revoked_label_matches.first() {
                return Err(mesh_rpc_error(
                    MeshErrorKind::PeerRevoked,
                    format!("peer '{}' ({}) has been revoked", rev.label, rev.peer_id),
                ));
            }
            return Err(mesh_rpc_error(
                MeshErrorKind::PeerUnknown,
                format!("unknown mesh node '{trimmed}'"),
            ));
        }
        if active_matches.len() > 1 {
            let ids: Vec<String> = active_matches
                .iter()
                .map(|r| format!("{} ({})", r.label, r.peer_id))
                .collect();
            return Err(mesh_rpc_error(
                MeshErrorKind::PeerAmbiguous,
                format!(
                    "ambiguous mesh node selector '{trimmed}' matches multiple peers: {}",
                    ids.join(", ")
                ),
            ));
        }

        let target = active_matches[0].clone();
        let Some(transport) = self.iroh_transport().await else {
            return Err(mesh_rpc_error(
                MeshErrorKind::LocalMeshDisabled,
                "live iroh mesh transport is not active on local daemon",
            ));
        };

        let rpc_stream = transport
            .open_rpc_stream(&target.peer_id)
            .await
            .map_err(|err| {
                let core_err: CoreError = err.into();
                let kind = classify_bus_dial_error(&core_err);
                mesh_rpc_error(
                    kind,
                    format!(
                        "failed to open /epsilon/rpc/1 stream to '{}' ({}): {core_err}",
                        target.label, target.peer_id
                    ),
                )
            })?;

        let writable = !matches!(target.trust_tier, NodeTrustTier::EphemeralVm);
        let response = TunnelOpenResponse {
            attached: true,
            mode: "iroh_quic".to_owned(),
            peer_id: Some(rpc_stream.peer_id.clone()),
            label: Some(target.label.clone()),
            transport_path: rpc_stream.telemetry.transport_path,
            rtt_ms: rpc_stream.telemetry.rtt_ms,
            active_addr: rpc_stream.telemetry.active_addr.clone(),
            daemon_version: rpc_stream.remote_daemon_version.clone(),
            protocol_version: Some(rpc_stream.negotiated_protocol),
            writable,
        };

        Ok(TunnelTarget::Remote {
            response,
            rpc_stream: Box::new(rpc_stream),
            transport,
            target_peer_id: target.peer_id,
        })
    }

    /// Issue one bounded JSON-RPC 2.0 request directly to a paired peer over native iroh
    /// `/epsilon/rpc/1` (`ALPN_RPC_STREAM`), preserving structured [`RpcError`] responses from
    /// the remote receiver (ADR 0024).
    pub(crate) async fn call_remote_mesh_rpc(
        &self,
        peer_id: &PeerId,
        method: &str,
        params: Value,
    ) -> Result<Value, RpcError> {
        self.call_remote_mesh_rpc_with_timeout(peer_id, method, params, REMOTE_MESH_RPC_TIMEOUT)
            .await
    }

    /// Issue one JSON-RPC 2.0 request directly to a paired peer over native iroh `/epsilon/rpc/1`
    /// with an explicit bounded `timeout`, failing closed on unknown/revoked/expired peers BEFORE
    /// dialing (`SEC-02`, ADR 0024).
    pub(crate) async fn call_remote_mesh_rpc_with_timeout(
        &self,
        peer_id: &PeerId,
        method: &str,
        params: Value,
        timeout: Duration,
    ) -> Result<Value, RpcError> {
        let Some(transport) = self.iroh_transport().await else {
            return Err(mesh_rpc_error(
                MeshErrorKind::LocalMeshDisabled,
                "live iroh mesh transport is not active on local daemon",
            ));
        };

        let now_ms = self.clock().now_ms();
        self.authorize_mesh_peer(peer_id, now_ms)
            .await
            .map_err(|err| {
                let kind = match classify_bus_dial_error(&err) {
                    MeshErrorKind::PeerRevoked => MeshErrorKind::PeerRevoked,
                    MeshErrorKind::CertExpired => MeshErrorKind::CertExpired,
                    _ => MeshErrorKind::AuthDenied,
                };
                mesh_rpc_error(kind, err.to_string())
            })?;

        let deadline = tokio::time::Instant::now() + timeout;
        let rpc_stream = tokio::time::timeout_at(deadline, transport.open_rpc_stream(peer_id))
            .await
            .map_err(|_| {
                mesh_rpc_error(
                    MeshErrorKind::PeerOffline,
                    format!(
                        "timed out opening /epsilon/rpc/1 stream to peer '{peer_id}' for '{method}'"
                    ),
                )
            })?
            .map_err(|err| {
                let core_err: CoreError = err.into();
                let kind = classify_bus_dial_error(&core_err);
                mesh_rpc_error(
                    kind,
                    format!(
                        "failed to open /epsilon/rpc/1 stream to peer '{peer_id}' for '{method}': {core_err}"
                    ),
                )
            })?;

        let client = crate::RpcClient::connect_io(rpc_stream.recv, rpc_stream.send);
        let outcome = tokio::time::timeout_at(deadline, client.call(method, params))
            .await
            .map_err(|_| {
                mesh_rpc_error(
                    MeshErrorKind::PeerOffline,
                    format!("remote '{method}' on peer '{peer_id}' timed out over /epsilon/rpc/1"),
                )
            })?;

        match outcome {
            Ok(val) => Ok(val),
            Err(crate::RpcClientError::Rpc {
                code,
                message,
                data,
            }) => Err(RpcError {
                code,
                message,
                data,
            }),
            Err(other) => Err(mesh_rpc_error(
                MeshErrorKind::PeerOffline,
                format!(
                    "remote '{method}' on peer '{peer_id}' failed over /epsilon/rpc/1: {other}"
                ),
            )),
        }
    }

    /// Single-RTT node summary RPC (`mesh.node.summary`) returning `daemon_info + projects +
    /// swarms + sessions` for fast parallel `mesh.gateway.snapshot` refreshes (ADR 0024).
    pub(crate) async fn rpc_mesh_node_summary(
        self: &Arc<Self>,
        params: Value,
    ) -> Result<Value, RpcError> {
        let _: MeshNodeSummaryParams = parse_optional_params(params)?;
        let daemon_info = self.rpc_daemon_info_with_shims(json!({})).await?;
        let (projects, swarms, sessions) =
            self.local_gateway_node_data().await.map_err(map_core_err)?;
        let cos_agents = self
            .cos_registry()
            .lock()
            .await
            .list_summaries()
            .await
            .map_err(map_core_err)?;
        Ok(json!({
            "daemon_info": daemon_info,
            "projects": projects,
            "swarms": swarms,
            "sessions": sessions,
            "cos_agents": cos_agents,
        }))
    }

    pub(crate) async fn rpc_mesh_gateway_proxy(
        self: &Arc<Self>,
        mut params: Value,
    ) -> Result<Value, RpcError> {
        let caller = self.extract_caller_kind_from_params(&mut params)?;
        if let crate::state::CallerKind::Agent(id) = caller {
            return Err(RpcError::new(
                error_codes::INVALID_STATE,
                format!(
                    "agent '{}' cannot invoke 'mesh.gateway.proxy'; use daemon-mediated 'mesh.tunnel.open' (PR-08)",
                    id.scope_id
                ),
            ));
        }
        let params: MeshGatewayProxyParams = parse_params(params)?;
        PeerId::parse(params.peer_id.as_str())
            .map_err(|msg| RpcError::new(RpcError::INVALID_PARAMS, msg))?;

        let parsed_method = DaemonRpcMethod::from_method_name(&params.method).ok_or_else(|| {
            mesh_rpc_error(
                MeshErrorKind::AuthDenied,
                format!(
                    "rpc proxy method '{}' is unknown (fail closed)",
                    params.method
                ),
            )
        })?;
        if matches!(
            parsed_method.access_class(),
            RpcAccessClass::LocalOnly | RpcAccessClass::EventStream
        ) {
            return Err(mesh_rpc_error(
                MeshErrorKind::AuthDenied,
                format!(
                    "rpc proxy method '{}' ({}) cannot be invoked over mesh.gateway.proxy",
                    parsed_method.as_method_name(),
                    parsed_method.access_class()
                ),
            ));
        }

        let timeout_ms = params.timeout_ms.unwrap_or(DEFAULT_RPC_PROXY_TIMEOUT_MS);
        if timeout_ms == 0 || timeout_ms > MAX_RPC_PROXY_TIMEOUT_MS {
            return Err(RpcError::new(
                RpcError::INVALID_PARAMS,
                format!("timeout_ms must be in 1..={MAX_RPC_PROXY_TIMEOUT_MS} (got {timeout_ms})"),
            ));
        }

        let normalized_params = if params.params.is_null() {
            json!({})
        } else {
            params.params
        };
        if normalized_params
            .as_object()
            .is_some_and(|map| map.contains_key(epsilon_proto::MESH_COS_PROVENANCE_PARAM_KEY))
        {
            return Err(RpcError::new(
                error_codes::INVALID_STATE,
                format!(
                    "mesh.gateway.proxy nested params cannot supply '{}' (PR-08)",
                    epsilon_proto::MESH_COS_PROVENANCE_PARAM_KEY
                ),
            ));
        }

        let result = self
            .call_remote_mesh_rpc_with_timeout(
                &params.peer_id,
                parsed_method.as_method_name(),
                normalized_params,
                Duration::from_millis(timeout_ms),
            )
            .await?;

        Ok(json!({
            "peer_id": params.peer_id,
            "method": parsed_method.as_method_name(),
            "result": result,
        }))
    }

    pub(crate) async fn rpc_mesh_gateway_snapshot(
        self: &Arc<Self>,
        params: Value,
    ) -> Result<Value, RpcError> {
        let params: MeshGatewaySnapshotParams = parse_optional_params(params)?;
        let refresh_remote = params.refresh_remote.unwrap_or(false);
        let per_call_timeout_ms = params
            .timeout_ms
            .unwrap_or(DEFAULT_GATEWAY_SNAPSHOT_TIMEOUT_MS);
        if per_call_timeout_ms == 0 || per_call_timeout_ms > MAX_RPC_PROXY_TIMEOUT_MS {
            return Err(RpcError::new(
                RpcError::INVALID_PARAMS,
                format!(
                    "timeout_ms must be in 1..={MAX_RPC_PROXY_TIMEOUT_MS} (got {per_call_timeout_ms})"
                ),
            ));
        }

        // Absorb any already-arrived `BudgetSpendReport` frames without touching other ALPNs.
        self.drain_buffered_budget_reports().await;

        let now_ms = self.clock().now_ms();
        let local_key = self.load_or_generate_bus_identity_key().await?;
        let local_peer_id = local_key.peer_id();
        let local_cert = self.load_local_node_cert().await.map_err(map_core_err)?;
        let (local_label, local_tier, local_can_enroll) = match &local_cert {
            Some(cert) => (
                cert.claims.label.clone(),
                cert.claims.trust_tier,
                cert.claims.can_enroll_ephemeral,
            ),
            None => ("local".to_owned(), NodeTrustTier::OwnerDevice, false),
        };

        let (local_projects, local_swarms, local_sessions) =
            self.local_gateway_node_data().await.map_err(map_core_err)?;
        let local_cos_agents = self
            .cos_registry()
            .lock()
            .await
            .list_summaries()
            .await
            .map_err(map_core_err)?;

        let pending_approvals_count = self.local_pending_approvals_count().await;

        let local_snapshot = GatewayNodeSnapshot {
            peer_id: local_peer_id.clone(),
            label: local_label.clone(),
            trust_tier: local_tier,
            is_local: true,
            online: true,
            capabilities: NodeCapabilities {
                os: std::env::consts::OS.to_owned(),
                arch: std::env::consts::ARCH.to_owned(),
                tags: Vec::new(),
                has_gui: false,
                has_gpu: false,
                can_enroll_ephemeral: local_can_enroll,
            },
            projects: local_projects.clone(),
            swarms: local_swarms,
            sessions: local_sessions,
            cos_agents: local_cos_agents,
            last_refreshed_ms: Some(now_ms),
            health_state: Some(NodeHealthState::Online),
            transport_path: TransportPath::Local,
            rtt_ms: Some(0),
            active_addr: None,
            daemon_version: Some(env!("CARGO_PKG_VERSION").to_owned()),
            protocol_version: Some(RPC_PROTOCOL_VERSION_CURRENT),
            cert_expires_at_ms: local_cert.as_ref().map(|c| c.claims.expires_at_ms),
            last_error_code: None,
            last_error: None,
        };

        let mut nodes = vec![local_snapshot];
        let mut active_peer_ids = BTreeSet::new();

        if let Some(peer_store) = self
            .load_persisted_peer_store()
            .await
            .map_err(map_core_err)?
        {
            let mut active_peers: Vec<PeerRecord> = Vec::new();
            let mut revoked_peers: Vec<PeerRecord> = Vec::new();
            for rec in peer_store.peers().values() {
                if rec.peer_id == local_peer_id {
                    continue;
                }
                if rec.revoked || peer_store.is_peer_revoked(&rec.peer_id) {
                    revoked_peers.push(rec.clone());
                } else {
                    active_peer_ids.insert(rec.peer_id.clone());
                    active_peers.push(rec.clone());
                }
            }

            let transport_opt = self.iroh_transport().await;
            let telemetry_map: BTreeMap<PeerId, PeerTransportTelemetry> =
                if let Some(ref transport) = transport_opt {
                    transport.all_peer_telemetry().await
                } else {
                    BTreeMap::new()
                };

            let has_transport = transport_opt.is_some();
            if refresh_remote && has_transport {
                let state = Arc::clone(self);
                let refreshed: Vec<GatewayNodeSnapshot> = stream::iter(active_peers)
                    .map(|peer| {
                        let st = Arc::clone(&state);
                        let tel = telemetry_map.get(&peer.peer_id).cloned();
                        async move {
                            st.refresh_remote_gateway_node(&peer, per_call_timeout_ms, tel)
                                .await
                        }
                    })
                    .buffer_unordered(GATEWAY_SNAPSHOT_MAX_CONCURRENCY)
                    .collect()
                    .await;
                let mut by_peer: BTreeMap<PeerId, GatewayNodeSnapshot> = refreshed
                    .into_iter()
                    .map(|snap| (snap.peer_id.clone(), snap))
                    .collect();
                for pid in &active_peer_ids {
                    if let Some(snap) = by_peer.remove(pid) {
                        nodes.push(snap);
                    }
                }
            } else {
                for peer in active_peers {
                    let tel = telemetry_map.get(&peer.peer_id).cloned();
                    nodes.push(
                        self.cached_or_offline_node_snapshot(&peer, tel.as_ref())
                            .await,
                    );
                }
            }

            // Include revoked peers explicitly so operators and `--node <revoked>` never mistake a
            // revoked peer for an unknown node (ADR 0024).
            for peer in revoked_peers {
                nodes.push(GatewayNodeSnapshot {
                    peer_id: peer.peer_id.clone(),
                    label: peer.label.clone(),
                    trust_tier: peer.trust_tier,
                    is_local: false,
                    online: false,
                    capabilities: peer.capabilities.clone(),
                    projects: Vec::new(),
                    swarms: Vec::new(),
                    sessions: Vec::new(),
                    cos_agents: Vec::new(),
                    last_refreshed_ms: peer.last_seen_ms,
                    health_state: Some(NodeHealthState::Revoked),
                    transport_path: TransportPath::Unreachable,
                    rtt_ms: None,
                    active_addr: None,
                    daemon_version: None,
                    protocol_version: None,
                    cert_expires_at_ms: Some(peer.cert.claims.expires_at_ms),
                    last_error_code: Some(MeshErrorKind::PeerRevoked),
                    last_error: Some(format!("peer '{}' is revoked", peer.label)),
                });
            }
        }

        let remote_reports = self.active_remote_budget_reports(&active_peer_ids).await;
        let budgets = aggregate_cross_node_budgets(
            &local_peer_id,
            &local_label,
            &local_projects,
            &remote_reports,
        );

        let relay = self.relay_summary().await;
        let snapshot = MeshGatewaySnapshot {
            local_peer_id,
            nodes,
            budgets,
            pending_approvals_count,
            relay,
        };
        serde_json::to_value(snapshot)
            .map_err(|err| RpcError::new(RpcError::INTERNAL_ERROR, err.to_string()))
    }

    pub(crate) async fn rpc_mesh_budget_summary(
        self: &Arc<Self>,
        params: Value,
    ) -> Result<Value, RpcError> {
        let params: MeshBudgetSummaryParams = parse_optional_params(params)?;
        if let Some(ref slug) = params.project {
            validate_project_slug(slug.as_str()).map_err(map_core_err)?;
        }

        self.drain_buffered_budget_reports().await;

        let local_key = self.load_or_generate_bus_identity_key().await?;
        let local_peer_id = local_key.peer_id();
        let local_label = self
            .load_local_node_cert()
            .await
            .map_err(map_core_err)?
            .map(|c| c.claims.label)
            .unwrap_or_else(|| "local".to_owned());
        let local_projects = self
            .project_store()
            .lock()
            .await
            .list()
            .await
            .map_err(map_core_err)?;

        let active_peer_ids = self.active_non_revoked_peer_id_set(&local_peer_id).await;
        let remote_reports = self.active_remote_budget_reports(&active_peer_ids).await;

        let mut budgets = aggregate_cross_node_budgets(
            &local_peer_id,
            &local_label,
            &local_projects,
            &remote_reports,
        );
        if let Some(ref slug) = params.project {
            budgets.retain(|summary| &summary.project == slug);
        }

        Ok(json!({ "budgets": budgets }))
    }

    // -------------------------------------------------------------------------
    // Remote Node Summary Helper & Local Snapshot Projection
    // -------------------------------------------------------------------------

    /// Best-effort broadcast of local per-project token spend reports over `ALPN_MESH_CTRL`
    /// (`[D71]`, ADR 0019).
    pub async fn broadcast_budget_spend_report(&self) -> Vec<PeerId> {
        let Some(transport) = self.iroh_transport().await else {
            return Vec::new();
        };
        let Ok(reports) = self.local_project_spend_reports().await else {
            return Vec::new();
        };
        let local_peer = transport.local_peer_id().clone();
        let active_peers = self.active_non_revoked_peer_id_set(&local_peer).await;
        let frame = MeshControlFrame::BudgetSpendReport { reports };
        let Ok(wire) = serde_json::to_vec(&frame) else {
            return Vec::new();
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

    /// Build [`ProjectSpendReport`] entries for every locally registered project.
    pub(crate) async fn local_project_spend_reports(&self) -> CoreResult<Vec<ProjectSpendReport>> {
        let local_peer = self
            .load_or_generate_bus_identity_key()
            .await
            .map_err(|err| CoreError::InvalidState(err.message))?
            .peer_id();
        let local_label = self
            .load_local_node_cert()
            .await?
            .map(|c| c.claims.label)
            .unwrap_or_else(|| "local".to_owned());
        let now_ms = self.clock().now_ms();
        let projects = self.project_store().lock().await.list().await?;
        Ok(projects
            .into_iter()
            .map(|p| project_record_to_spend_report(&local_peer, &local_label, &p, now_ms))
            .collect())
    }

    /// Store verified remote spend reports strictly bound to the authenticated `from_peer`.
    ///
    /// Enforces a per-peer cap ([`MAX_REMOTE_BUDGET_REPORTS_PER_PEER`]) so a single peer flooding
    /// distinct project slugs can ONLY ever evict its own oldest entries, never another peer's!
    pub(crate) async fn ingest_remote_budget_reports(
        &self,
        from_peer: &PeerId,
        reports: &[ProjectSpendReport],
    ) {
        let mut cache = self.remote_budget_reports().lock().await;
        for report in reports {
            if report.peer_id != *from_peer || !ProjectSlug::is_valid(report.project.as_str()) {
                continue;
            }
            let key = (from_peer.clone(), report.project.clone());
            if let Some(existing) = cache.get(&key) {
                if report.reported_at_ms < existing.reported_at_ms {
                    continue;
                }
                cache.insert(key, report.clone());
                continue;
            }

            // Enforce per-peer quota BEFORE global cap so one peer never evicts another peer.
            let peer_entries: Vec<((PeerId, ProjectSlug), u64)> = cache
                .iter()
                .filter(|((p, _), _)| p == from_peer)
                .map(|(k, v)| (k.clone(), v.reported_at_ms))
                .collect();
            if peer_entries.len() >= MAX_REMOTE_BUDGET_REPORTS_PER_PEER {
                if let Some((evict_key, _)) = peer_entries
                    .iter()
                    .min_by(|(ka, tsa), (kb, tsb)| tsa.cmp(tsb).then_with(|| ka.1.cmp(&kb.1)))
                {
                    cache.remove(evict_key);
                }
            } else if cache.len() >= MAX_REMOTE_BUDGET_REPORTS
                && let Some((evict_key, _)) = cache
                    .iter()
                    .min_by(|(ka, va), (kb, vb)| {
                        va.reported_at_ms
                            .cmp(&vb.reported_at_ms)
                            .then_with(|| ka.cmp(kb))
                    })
                    .map(|(k, v)| (k.clone(), v.reported_at_ms))
            {
                cache.remove(&evict_key);
            }
            cache.insert(key, report.clone());
        }
    }

    // -------------------------------------------------------------------------
    // Internal Fail-Closed Authorization & Scoping Helpers
    // -------------------------------------------------------------------------

    pub(crate) async fn authorize_mesh_peer(
        &self,
        from_peer: &PeerId,
        now_ms: u64,
    ) -> CoreResult<AuthorizedNode> {
        let peer_store = self.load_persisted_peer_store().await?.ok_or_else(|| {
            CoreError::InvalidState(
                "mesh PeerStore not initialized; rejecting mesh peer".to_owned(),
            )
        })?;
        let Some(rec) = peer_store.peers().get(from_peer) else {
            return Err(CoreError::InvalidState(format!(
                "unknown peer '{from_peer}' in local PeerStore"
            )));
        };
        if rec.revoked || peer_store.is_peer_revoked(from_peer) {
            return Err(CoreError::InvalidState(format!(
                "revoked peer '{from_peer}' in local PeerStore"
            )));
        }
        let ca_hex = self.load_mesh_ca_public_key_hex().await?.ok_or_else(|| {
            CoreError::InvalidState(
                "mesh CA public key missing; refusing to authorize mesh peer".to_owned(),
            )
        })?;
        let mut authz = MeshNodeAuthorizer::new(ca_hex);
        peer_store.sync_revocations_to(&mut authz);
        Ok(authz.authorize(&rec.cert, from_peer, now_ms, &Ed25519Verifier)?)
    }

    async fn refresh_remote_gateway_node(
        self: &Arc<Self>,
        peer: &PeerRecord,
        timeout_ms: u64,
        initial_telemetry: Option<PeerTransportTelemetry>,
    ) -> GatewayNodeSnapshot {
        let now_ms = self.clock().now_ms();
        let peer_allowed_scope: Option<BTreeSet<ProjectSlug>> = if peer.trust_tier
            == NodeTrustTier::EphemeralVm
            || !peer.cert.claims.allowed_projects.is_empty()
        {
            Some(peer.cert.claims.allowed_projects.iter().cloned().collect())
        } else {
            None
        };

        // Fast 1-RTT path when the remote peer advertises `node_summary_v1` (or try it first and
        // fall back cleanly to legacy multi-call if unsupported by an older v1 daemon).
        let prefer_summary = initial_telemetry.as_ref().is_none_or(|t| {
            t.remote_capabilities.is_empty()
                || t.remote_capabilities.iter().any(|c| c == "node_summary_v1")
        });

        let mut remote_daemon_version: Option<String> = None;
        let mut remote_protocol_version: Option<u32> = None;
        let mut projects: Vec<ProjectRecord>;
        let mut swarms: Vec<SwarmRoster>;
        let sessions: Vec<Value>;
        let mut cos_agents: Vec<epsilon_proto::CosSummary> = Vec::new();

        type SummaryPayload = (
            Vec<ProjectRecord>,
            Vec<SwarmRoster>,
            Vec<Value>,
            Vec<epsilon_proto::CosSummary>,
            Option<String>,
            Option<u32>,
        );
        let mut summary_fallback = !prefer_summary;
        let mut summary_result: Option<SummaryPayload> = None;

        let per_call_timeout = Duration::from_millis(timeout_ms);
        if prefer_summary {
            match self
                .call_remote_mesh_rpc_with_timeout(
                    &peer.peer_id,
                    "mesh.node.summary",
                    json!({}),
                    per_call_timeout,
                )
                .await
            {
                Ok(val) => {
                    let parsed_projects = parse_gateway_vec::<ProjectRecord>(&val, "projects");
                    let parsed_swarms = parse_gateway_vec::<SwarmRoster>(&val, "swarms");
                    match (parsed_projects, parsed_swarms) {
                        (Ok(p), Ok(s)) => {
                            let sess = val
                                .get("sessions")
                                .and_then(Value::as_array)
                                .cloned()
                                .unwrap_or_default();
                            let remote_cos = val
                                .get("cos_agents")
                                .cloned()
                                .and_then(|v| {
                                    serde_json::from_value::<Vec<epsilon_proto::CosSummary>>(v).ok()
                                })
                                .unwrap_or_default();
                            let ver = val
                                .get("daemon_info")
                                .and_then(|di| di.get("daemon_version"))
                                .and_then(Value::as_str)
                                .map(str::to_owned);
                            let proto = val
                                .get("daemon_info")
                                .and_then(|di| di.get("rpc_protocol_version"))
                                .and_then(Value::as_u64)
                                .and_then(|v| u32::try_from(v).ok());
                            summary_result = Some((p, s, sess, remote_cos, ver, proto));
                        }
                        (Err(decode_err), _) | (_, Err(decode_err)) => {
                            let latest_tel = self.latest_peer_telemetry(&peer.peer_id).await;
                            return self
                                .degraded_node_snapshot(
                                    peer,
                                    latest_tel.as_ref().or(initial_telemetry.as_ref()),
                                    NodeHealthState::VersionSkew,
                                    MeshErrorKind::VersionSkew,
                                    format!("failed to decode mesh.node.summary: {decode_err}"),
                                )
                                .await;
                        }
                    }
                }
                Err(err) => {
                    let msg_lower = err.message.to_ascii_lowercase();
                    if msg_lower.contains("unknown rpc")
                        || msg_lower.contains("unknown method")
                        || msg_lower.contains("method_not_found")
                        || msg_lower.contains("not found")
                    {
                        summary_fallback = true;
                    } else if msg_lower.contains("unknown field")
                        || msg_lower.contains("_must_understand")
                        || msg_lower.contains("version")
                    {
                        let latest_tel = self.latest_peer_telemetry(&peer.peer_id).await;
                        return self
                            .degraded_node_snapshot(
                                peer,
                                latest_tel.as_ref().or(initial_telemetry.as_ref()),
                                NodeHealthState::VersionSkew,
                                MeshErrorKind::VersionSkew,
                                err.message,
                            )
                            .await;
                    } else if msg_lower.contains("not authorized")
                        || msg_lower.contains("denied")
                        || msg_lower.contains("policy")
                    {
                        // Scoped peers may be denied NodeRead `mesh.node.summary`; fall back to
                        // scoped `project.list` + `swarm.list` before reporting AuthDenied.
                        summary_fallback = true;
                    } else {
                        let latest_tel = self.latest_peer_telemetry(&peer.peer_id).await;
                        let (health, kind) = classify_gateway_rpc_error(&err);
                        return self
                            .degraded_node_snapshot(
                                peer,
                                latest_tel.as_ref().or(initial_telemetry.as_ref()),
                                health,
                                kind,
                                err.message,
                            )
                            .await;
                    }
                }
            }
        }

        if let Some((p, s, sess, remote_cos, ver, proto)) = summary_result {
            projects = p;
            swarms = s;
            sessions = sess;
            cos_agents = remote_cos;
            remote_daemon_version = ver;
            remote_protocol_version = proto;
        } else if summary_fallback {
            let projects_res = self
                .call_remote_mesh_rpc_with_timeout(
                    &peer.peer_id,
                    "project.list",
                    json!({}),
                    per_call_timeout,
                )
                .await;

            let projects_val = match projects_res {
                Ok(v) => v,
                Err(err) => {
                    let latest_tel = self.latest_peer_telemetry(&peer.peer_id).await;
                    let (health, kind) = classify_gateway_rpc_error(&err);
                    return self
                        .degraded_node_snapshot(
                            peer,
                            latest_tel.as_ref().or(initial_telemetry.as_ref()),
                            health,
                            kind,
                            err.message,
                        )
                        .await;
                }
            };

            projects = match parse_gateway_vec::<ProjectRecord>(&projects_val, "projects") {
                Ok(list) => list,
                Err(decode_err) => {
                    let latest_tel = self.latest_peer_telemetry(&peer.peer_id).await;
                    return self
                        .degraded_node_snapshot(
                            peer,
                            latest_tel.as_ref().or(initial_telemetry.as_ref()),
                            NodeHealthState::VersionSkew,
                            MeshErrorKind::VersionSkew,
                            format!("failed to decode project.list: {decode_err}"),
                        )
                        .await;
                }
            };

            swarms = match self
                .call_remote_mesh_rpc_with_timeout(
                    &peer.peer_id,
                    "swarm.list",
                    json!({}),
                    per_call_timeout,
                )
                .await
            {
                Ok(val) => match parse_gateway_vec::<SwarmRoster>(&val, "swarms") {
                    Ok(list) => list,
                    Err(decode_err) => {
                        let latest_tel = self.latest_peer_telemetry(&peer.peer_id).await;
                        return self
                            .degraded_node_snapshot(
                                peer,
                                latest_tel.as_ref().or(initial_telemetry.as_ref()),
                                NodeHealthState::VersionSkew,
                                MeshErrorKind::VersionSkew,
                                format!("failed to decode swarm.list: {decode_err}"),
                            )
                            .await;
                    }
                },
                Err(_) => Vec::new(),
            };

            if let Some(ref allowed) = peer_allowed_scope {
                swarms.retain(|r| {
                    r.project
                        .as_ref()
                        .is_some_and(|slug| allowed.contains(slug))
                });
            }

            for roster in &mut swarms {
                if let Ok(status_val) = self
                    .call_remote_mesh_rpc_with_timeout(
                        &peer.peer_id,
                        "swarm.status",
                        json!({ "swarm_id": roster.swarm_id }),
                        per_call_timeout,
                    )
                    .await
                    && let Some(fresh_roster) = status_val
                        .get("roster")
                        .cloned()
                        .and_then(|v| serde_json::from_value::<SwarmRoster>(v).ok())
                {
                    *roster = fresh_roster;
                }
            }

            sessions = match self
                .call_remote_mesh_rpc_with_timeout(
                    &peer.peer_id,
                    "session.list",
                    json!({}),
                    per_call_timeout,
                )
                .await
            {
                Ok(val) => val
                    .get("sessions")
                    .and_then(Value::as_array)
                    .cloned()
                    .unwrap_or_default(),
                Err(_) => Vec::new(),
            };
        } else {
            projects = Vec::new();
            swarms = Vec::new();
            sessions = Vec::new();
        }

        if let Some(ref allowed) = peer_allowed_scope {
            projects.retain(|p| allowed.contains(&p.slug));
            swarms.retain(|r| {
                r.project
                    .as_ref()
                    .is_some_and(|slug| allowed.contains(slug))
            });
        }

        let reports: Vec<ProjectSpendReport> = projects
            .iter()
            .take(MAX_REMOTE_BUDGET_REPORTS_PER_PEER)
            .map(|p| project_record_to_spend_report(&peer.peer_id, &peer.label, p, now_ms))
            .collect();
        self.ingest_remote_budget_reports(&peer.peer_id, &reports)
            .await;

        let latest_tel = self.latest_peer_telemetry(&peer.peer_id).await;
        let tel_ref = latest_tel.as_ref().or(initial_telemetry.as_ref());
        let transport_path = tel_ref
            .map(|t| t.transport_path)
            .unwrap_or(TransportPath::Unknown);
        let rtt_ms = tel_ref.and_then(|t| t.rtt_ms);
        let active_addr = tel_ref.and_then(|t| t.active_addr.clone());
        let daemon_version =
            remote_daemon_version.or_else(|| tel_ref.and_then(|t| t.remote_daemon_version.clone()));
        let protocol_version =
            remote_protocol_version.or_else(|| tel_ref.and_then(|t| t.negotiated_protocol));

        let snap = GatewayNodeSnapshot {
            peer_id: peer.peer_id.clone(),
            label: peer.label.clone(),
            trust_tier: peer.trust_tier,
            is_local: false,
            online: true,
            capabilities: peer.capabilities.clone(),
            projects,
            swarms,
            sessions,
            cos_agents,
            last_refreshed_ms: Some(now_ms),
            health_state: Some(NodeHealthState::Online),
            transport_path,
            rtt_ms,
            active_addr,
            daemon_version,
            protocol_version,
            cert_expires_at_ms: Some(peer.cert.claims.expires_at_ms),
            last_error_code: None,
            last_error: None,
        };

        let mut cache = self.remote_gateway_snapshots().lock().await;
        if cache.len() >= MAX_REMOTE_GATEWAY_SNAPSHOTS
            && !cache.contains_key(&peer.peer_id)
            && let Some(oldest_key) = cache.keys().next().cloned()
        {
            cache.remove(&oldest_key);
        }
        cache.insert(peer.peer_id.clone(), snap.clone());
        snap
    }

    async fn latest_peer_telemetry(&self, peer_id: &PeerId) -> Option<PeerTransportTelemetry> {
        let transport = self.iroh_transport().await?;
        Some(transport.peer_telemetry(peer_id).await)
    }

    async fn degraded_node_snapshot(
        &self,
        peer: &PeerRecord,
        tel: Option<&PeerTransportTelemetry>,
        health_state: NodeHealthState,
        error_kind: MeshErrorKind,
        error_msg: String,
    ) -> GatewayNodeSnapshot {
        let mut snap = self.cached_or_offline_node_snapshot(peer, tel).await;
        snap.online = false;
        snap.health_state = Some(health_state);
        snap.last_error_code = Some(error_kind);
        snap.last_error = Some(error_msg);
        if matches!(
            health_state,
            NodeHealthState::Offline | NodeHealthState::Revoked
        ) && snap.transport_path == TransportPath::Unknown
        {
            snap.transport_path = TransportPath::Unreachable;
        }
        snap
    }

    async fn cached_or_offline_node_snapshot(
        &self,
        peer: &PeerRecord,
        tel: Option<&PeerTransportTelemetry>,
    ) -> GatewayNodeSnapshot {
        let transport_path = tel
            .filter(|t| t.connected)
            .map(|t| t.transport_path)
            .unwrap_or(TransportPath::Unreachable);
        let rtt_ms = tel.filter(|t| t.connected).and_then(|t| t.rtt_ms);
        let active_addr = tel
            .filter(|t| t.connected)
            .and_then(|t| t.active_addr.clone());
        let daemon_version = tel.and_then(|t| t.remote_daemon_version.clone());
        let protocol_version = tel.and_then(|t| t.negotiated_protocol);

        if let Some(mut cached) = self
            .remote_gateway_snapshots()
            .lock()
            .await
            .get(&peer.peer_id)
            .cloned()
        {
            cached.label = peer.label.clone();
            cached.trust_tier = peer.trust_tier;
            cached.capabilities = peer.capabilities.clone();
            cached.online = false;
            cached.health_state = Some(NodeHealthState::Offline);
            cached.transport_path = transport_path;
            cached.rtt_ms = rtt_ms;
            cached.active_addr = active_addr;
            if daemon_version.is_some() {
                cached.daemon_version = daemon_version;
            }
            if protocol_version.is_some() {
                cached.protocol_version = protocol_version;
            }
            cached.cert_expires_at_ms = Some(peer.cert.claims.expires_at_ms);
            return cached;
        }
        GatewayNodeSnapshot {
            peer_id: peer.peer_id.clone(),
            label: peer.label.clone(),
            trust_tier: peer.trust_tier,
            is_local: false,
            online: false,
            capabilities: peer.capabilities.clone(),
            projects: Vec::new(),
            swarms: Vec::new(),
            sessions: Vec::new(),
            cos_agents: Vec::new(),
            last_refreshed_ms: peer.last_seen_ms,
            health_state: Some(NodeHealthState::Offline),
            transport_path,
            rtt_ms,
            active_addr,
            daemon_version,
            protocol_version,
            cert_expires_at_ms: Some(peer.cert.claims.expires_at_ms),
            last_error_code: None,
            last_error: None,
        }
    }

    async fn drain_buffered_budget_reports(self: &Arc<Self>) {
        let _ = self.drain_iroh_inbox_into_demux().await;
        let frames = self.take_buffered_budget_ctrl_frames().await;
        for (from_peer, payload) in frames {
            if let Err(err) = self.handle_mesh_control_frame(&from_peer, &payload).await {
                tracing::warn!("ignoring invalid BudgetSpendReport from '{from_peer}': {err}");
            }
        }
    }

    async fn active_non_revoked_peer_id_set(&self, local_peer_id: &PeerId) -> BTreeSet<PeerId> {
        let Ok(Some(store)) = self.load_persisted_peer_store().await else {
            return BTreeSet::new();
        };
        store
            .peers()
            .values()
            .filter(|rec| {
                rec.peer_id != *local_peer_id
                    && !rec.revoked
                    && !store.is_peer_revoked(&rec.peer_id)
            })
            .map(|rec| rec.peer_id.clone())
            .collect()
    }

    async fn active_remote_budget_reports(
        &self,
        active_peer_ids: &BTreeSet<PeerId>,
    ) -> Vec<ProjectSpendReport> {
        let cache = self.remote_budget_reports().lock().await;
        cache
            .iter()
            .filter(|((peer_id, _), _)| active_peer_ids.contains(peer_id))
            .map(|(_, report)| report.clone())
            .collect()
    }

    async fn local_pending_approvals_count(self: &Arc<Self>) -> usize {
        match self.rpc_inbox_list(json!({ "pending_only": true })).await {
            Ok(val) => val
                .get("pending_count")
                .and_then(Value::as_u64)
                .and_then(|n| usize::try_from(n).ok())
                .unwrap_or(0),
            Err(_) => 0,
        }
    }
}

fn parse_gateway_vec<T: serde::de::DeserializeOwned>(
    val: &Value,
    field: &str,
) -> Result<Vec<T>, String> {
    let raw = val
        .get(field)
        .cloned()
        .ok_or_else(|| format!("missing required '{field}' array in remote response"))?;
    serde_json::from_value(raw).map_err(|err| err.to_string())
}

fn classify_gateway_rpc_error(err: &RpcError) -> (NodeHealthState, MeshErrorKind) {
    if err.code == RpcError::METHOD_NOT_FOUND
        || err.code == MeshErrorKind::VersionSkew.rpc_error_code()
    {
        return (NodeHealthState::VersionSkew, MeshErrorKind::VersionSkew);
    }
    let msg = err.message.to_ascii_lowercase();
    if msg.contains("unknown field")
        || msg.contains("unknown method")
        || msg.contains("method_not_found")
        || msg.contains("_must_understand")
        || msg.contains("version skew")
        || msg.contains("protocol version")
    {
        (NodeHealthState::VersionSkew, MeshErrorKind::VersionSkew)
    } else if msg.contains("revoked") {
        (NodeHealthState::Revoked, MeshErrorKind::PeerRevoked)
    } else if msg.contains("expired") {
        (NodeHealthState::AuthDenied, MeshErrorKind::CertExpired)
    } else if msg.contains("policy") {
        (NodeHealthState::AuthDenied, MeshErrorKind::PolicyDenied)
    } else if msg.contains("not authorized")
        || msg.contains("denied")
        || msg.contains("unauthorized")
    {
        (NodeHealthState::AuthDenied, MeshErrorKind::AuthDenied)
    } else {
        (NodeHealthState::Offline, MeshErrorKind::PeerOffline)
    }
}

fn project_record_to_spend_report(
    peer_id: &PeerId,
    peer_label: &str,
    project: &ProjectRecord,
    reported_at_ms: u64,
) -> ProjectSpendReport {
    match &project.token_budget {
        Some(b) => ProjectSpendReport {
            peer_id: peer_id.clone(),
            peer_label: peer_label.to_owned(),
            project: project.slug.clone(),
            spent_prompt_tokens: b.spent_prompt_tokens,
            spent_output_tokens: b.spent_output_tokens,
            spent_total_tokens: b
                .spent_total_tokens
                .max(b.spent_prompt_tokens.saturating_add(b.spent_output_tokens)),
            local_cap_total_tokens: b.max_total_tokens,
            reported_at_ms: reported_at_ms.max(project.updated_at_ms),
        },
        None => ProjectSpendReport {
            peer_id: peer_id.clone(),
            peer_label: peer_label.to_owned(),
            project: project.slug.clone(),
            spent_prompt_tokens: 0,
            spent_output_tokens: 0,
            spent_total_tokens: 0,
            local_cap_total_tokens: None,
            reported_at_ms: reported_at_ms.max(project.updated_at_ms),
        },
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;
    use std::fs;
    use std::process::Command;

    use epsilon_proto::{DaemonRpcMethod, NodeTrustTier, ProjectSlug, RpcId, RpcRequest};
    use serde_json::{Value, json};
    use tempfile::TempDir;

    use crate::{DaemonConfig, DaemonState};

    async fn call_state(state: &std::sync::Arc<DaemonState>, method: &str, params: Value) -> Value {
        let resp = state
            .handle_request(RpcRequest {
                id: RpcId::Number(1),
                method: method.to_owned(),
                params,
            })
            .await;
        assert!(
            resp.error().is_none(),
            "rpc {method} failed: {:?}",
            resp.error()
        );
        resp.result().cloned().expect("rpc result")
    }

    fn init_git_repo(dir: &std::path::Path) {
        for args in [
            &["init", "-q"][..],
            &["config", "user.email", "test@example.com"][..],
            &["config", "user.name", "Test User"][..],
            &["commit", "--allow-empty", "-q", "-m", "init"][..],
        ] {
            let status = Command::new("git")
                .current_dir(dir)
                .args(args)
                .status()
                .expect("spawn git");
            assert!(status.success(), "git {args:?} failed");
        }
    }

    #[tokio::test]
    async fn ephemeral_vm_scoped_proxy_enforces_allowed_projects_for_board_card_and_agent_reads() {
        let tmp = TempDir::new().expect("tempdir");
        let home_dir = tmp.path().join("home");
        let repo_a = tmp.path().join("repo-a");
        let repo_b = tmp.path().join("repo-b");
        fs::create_dir_all(&repo_a).unwrap();
        fs::create_dir_all(&repo_b).unwrap();
        init_git_repo(&repo_a);
        init_git_repo(&repo_b);

        struct StubTestModel;

        #[async_trait::async_trait]
        impl epsilon_core::ModelClient for StubTestModel {
            async fn stream_turn(
                &self,
                _req: epsilon_core::ModelRequest,
            ) -> epsilon_core::CoreResult<epsilon_core::ModelEventStream> {
                Ok(Box::pin(futures::stream::iter(vec![Ok(
                    epsilon_core::ModelStreamEvent::Done {
                        usage: None,
                        finish_reason: Some("STOP".to_owned()),
                    },
                )])))
            }
        }

        let config = DaemonConfig::for_home_dir(&home_dir)
            .with_model(std::sync::Arc::new(StubTestModel))
            .with_enable_iroh_inbound_supervisor(false);
        fs::create_dir_all(&home_dir).unwrap();
        let (state, _rx) = DaemonState::initialize(config).await.expect("daemon state");

        call_state(
            &state,
            "project.create",
            json!({
                "slug": "proj-a",
                "title": "Project A",
                "repo_path": repo_a.to_str().unwrap(),
            }),
        )
        .await;
        call_state(
            &state,
            "project.create",
            json!({
                "slug": "proj-b",
                "title": "Project B",
                "repo_path": repo_b.to_str().unwrap(),
            }),
        )
        .await;

        call_state(
            &state,
            "swarm.create",
            json!({
                "swarm_id": "sw-a",
                "title": "Swarm A",
                "project": "proj-a",
                "base_repo_path": repo_a.to_str().unwrap(),
            }),
        )
        .await;
        call_state(
            &state,
            "swarm.create",
            json!({
                "swarm_id": "sw-b",
                "title": "Swarm B",
                "project": "proj-b",
                "base_repo_path": repo_b.to_str().unwrap(),
            }),
        )
        .await;

        let card_a = call_state(
            &state,
            "card.ask",
            json!({
                "swarm_id": "sw-a",
                "from": "coordinator",
                "prompt": "Question A?"
            }),
        )
        .await;
        let card_a_id = card_a["card_id"].as_str().unwrap().to_owned();

        let card_b = call_state(
            &state,
            "card.ask",
            json!({
                "swarm_id": "sw-b",
                "from": "coordinator",
                "prompt": "Question B?"
            }),
        )
        .await;
        let card_b_id = card_b["card_id"].as_str().unwrap().to_owned();

        let mut allowed = BTreeSet::new();
        allowed.insert(ProjectSlug::from("proj-a"));
        let tier = NodeTrustTier::EphemeralVm;

        // Allowed prechecks on proj-a / sw-a.
        assert!(
            state
                .enforce_scoped_read_precheck(
                    tier,
                    DaemonRpcMethod::BoardList,
                    &json!({ "swarm_id": "sw-a" }),
                    &allowed,
                )
                .await
                .is_ok()
        );
        assert!(
            state
                .enforce_scoped_read_precheck(
                    tier,
                    DaemonRpcMethod::BoardThreads,
                    &json!({ "swarm_id": "sw-a" }),
                    &allowed,
                )
                .await
                .is_ok()
        );
        assert!(
            state
                .enforce_scoped_read_precheck(
                    tier,
                    DaemonRpcMethod::CardShow,
                    &json!({ "swarm_id": "sw-a", "card_id": card_a_id }),
                    &allowed,
                )
                .await
                .is_ok()
        );
        assert!(
            state
                .enforce_scoped_read_precheck(
                    tier,
                    DaemonRpcMethod::AgentGet,
                    &json!({ "agent_id": "sw-a/coordinator" }),
                    &allowed,
                )
                .await
                .is_ok()
        );
        assert!(
            state
                .enforce_scoped_read_precheck(
                    tier,
                    DaemonRpcMethod::InboxList,
                    &json!({}),
                    &allowed,
                )
                .await
                .is_ok()
        );
        assert!(
            state
                .enforce_scoped_read_precheck(
                    tier,
                    DaemonRpcMethod::TelemetryStatus,
                    &json!({ "project": "proj-a" }),
                    &allowed,
                )
                .await
                .is_ok()
        );
        assert!(
            state
                .enforce_scoped_read_precheck(
                    tier,
                    DaemonRpcMethod::TelemetryStatus,
                    &json!({}),
                    &allowed,
                )
                .await
                .is_ok()
        );

        // Fail-closed rejections on proj-b / sw-b or unscoped card.show.
        for (method, params) in [
            (DaemonRpcMethod::BoardList, json!({ "swarm_id": "sw-b" })),
            (DaemonRpcMethod::BoardThreads, json!({ "swarm_id": "sw-b" })),
            (DaemonRpcMethod::CardShow, json!({ "card_id": card_a_id })),
            (
                DaemonRpcMethod::CardShow,
                json!({ "swarm_id": "sw-b", "card_id": card_b_id }),
            ),
            (DaemonRpcMethod::CardList, json!({ "swarm_id": "sw-b" })),
            (DaemonRpcMethod::AgentList, json!({ "project": "proj-b" })),
            (DaemonRpcMethod::AgentList, json!({ "swarm_id": "sw-b" })),
            (DaemonRpcMethod::AgentTree, json!({ "swarm_id": "sw-b" })),
            (
                DaemonRpcMethod::AgentGet,
                json!({ "agent_id": "sw-b/coordinator" }),
            ),
            (DaemonRpcMethod::InboxList, json!({ "project": "proj-b" })),
            (DaemonRpcMethod::InboxList, json!({ "swarm_id": "sw-b" })),
            (
                DaemonRpcMethod::TelemetryStatus,
                json!({ "project": "proj-b" }),
            ),
        ] {
            assert!(
                state
                    .enforce_scoped_read_precheck(tier, method, &params, &allowed)
                    .await
                    .is_err(),
                "expected EphemeralVm precheck to reject {method} {params}"
            );
        }

        // Result filtering strips proj-b entries from unscoped card.list, agent.list, agent.tree,
        // inbox.list, and telemetry.status!
        let mut cards_val = call_state(&state, "card.list", json!({})).await;
        assert_eq!(cards_val["cards"].as_array().unwrap().len(), 2);
        state
            .filter_scoped_read_result(DaemonRpcMethod::CardList, &mut cards_val, &allowed)
            .await;
        let filtered_cards = cards_val["cards"].as_array().unwrap();
        assert_eq!(filtered_cards.len(), 1);
        assert_eq!(filtered_cards[0]["swarm_id"].as_str(), Some("sw-a"));
        assert_eq!(cards_val["count"].as_u64(), Some(1));
        assert_eq!(cards_val["open_count"].as_u64(), Some(1));

        let mut agents_val = call_state(&state, "agent.list", json!({})).await;
        state
            .filter_scoped_read_result(DaemonRpcMethod::AgentList, &mut agents_val, &allowed)
            .await;
        let filtered_agents = agents_val["agents"].as_array().unwrap();
        assert!(!filtered_agents.is_empty());
        assert!(
            filtered_agents
                .iter()
                .all(|a| a["project"].as_str() == Some("proj-a"))
        );
        assert_eq!(
            agents_val["count"].as_u64(),
            Some(filtered_agents.len() as u64)
        );

        let mut tree_val = call_state(&state, "agent.tree", json!({})).await;
        state
            .filter_scoped_read_result(DaemonRpcMethod::AgentTree, &mut tree_val, &allowed)
            .await;
        let filtered_roots = tree_val["roots"].as_array().unwrap();
        assert!(!filtered_roots.is_empty());
        assert!(
            filtered_roots
                .iter()
                .all(|r| r["agent"]["project"].as_str() == Some("proj-a"))
        );
        assert_eq!(
            tree_val["total"].as_u64(),
            Some(filtered_roots.len() as u64)
        );

        // `inbox.list`: strips proj-b cards/items and recomputes counts + tier_counts cleanly!
        let mut inbox_val =
            call_state(&state, "inbox.list", json!({ "include_remote": false })).await;
        assert_eq!(inbox_val["open_cards"].as_array().unwrap().len(), 2);
        assert_eq!(inbox_val["items"].as_array().unwrap().len(), 2);
        // Attach synthetic tier tags & tier_counts to verify clean recomputation.
        if let Some(items) = inbox_val["items"].as_array_mut() {
            for item in items.iter_mut() {
                if let Some(obj) = item.as_object_mut() {
                    obj.insert("tier".to_owned(), json!("needs_answer"));
                }
            }
        }
        inbox_val.as_object_mut().unwrap().insert(
            "tier_counts".to_owned(),
            json!({ "needs_answer": 2, "urgent": 1 }),
        );
        state
            .filter_scoped_read_result(DaemonRpcMethod::InboxList, &mut inbox_val, &allowed)
            .await;
        let filtered_inbox_items = inbox_val["items"].as_array().unwrap();
        assert_eq!(filtered_inbox_items.len(), 1);
        assert_eq!(filtered_inbox_items[0]["project"].as_str(), Some("proj-a"));
        assert_eq!(inbox_val["open_cards"].as_array().unwrap().len(), 1);
        assert_eq!(inbox_val["open_cards_count"].as_u64(), Some(1));
        assert_eq!(inbox_val["tier_counts"]["needs_answer"].as_u64(), Some(1));
        assert_eq!(inbox_val["tier_counts"]["urgent"].as_u64(), Some(0));

        // `telemetry.status`: strips proj-b from project_policies & redacts cross-project synthesis!
        let mut telemetry_val = call_state(&state, "telemetry.status", json!({})).await;
        let raw_policies = telemetry_val["status"]["project_policies"]
            .as_object()
            .unwrap();
        assert!(raw_policies.contains_key("proj-a"));
        assert!(raw_policies.contains_key("proj-b"));
        state
            .filter_scoped_read_result(
                DaemonRpcMethod::TelemetryStatus,
                &mut telemetry_val,
                &allowed,
            )
            .await;
        let filtered_policies = telemetry_val["status"]["project_policies"]
            .as_object()
            .unwrap();
        assert!(filtered_policies.contains_key("proj-a"));
        assert!(
            !filtered_policies.contains_key("proj-b"),
            "out-of-scope proj-b policy MUST be stripped for EphemeralVm"
        );
        assert_eq!(
            telemetry_val["status"]["in_flight_reflectors"].as_u64(),
            Some(0)
        );
    }
}
