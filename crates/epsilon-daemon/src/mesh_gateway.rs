//! Fail-closed `epsilon/rpc-proxy/1` (`ALPN_RPC_PROXY`) read-only Mesh Gateway, cross-node
//! `mesh.gateway.snapshot` aggregation, and best-effort cross-node `TokenBudget` spend summary
//! (`[D68]`, `[D71]`, `PR-08`, ADR 0019).

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;
use std::time::Duration;

use epsilon_bus::{Ed25519KeyPair, Ed25519Verifier};
use epsilon_core::{
    AuthorizedNode, BusTransport, CoreError, CoreResult, DEFAULT_MAX_RPC_PROXY_TTL_MS,
    MeshNodeAuthorizer, aggregate_cross_node_budgets, sign_rpc_proxy_request,
    sign_rpc_proxy_response, validate_project_slug, verify_rpc_proxy_request_envelope,
    verify_rpc_proxy_response,
};
use epsilon_proto::{
    ALPN_MESH_CTRL, ALPN_RPC_PROXY, GatewayNodeSnapshot, MeshGatewaySnapshot, NodeCapabilities,
    NodeTrustTier, PeerId, PeerRecord, ProjectRecord, ProjectSlug, ProjectSpendReport,
    ReadOnlyProxyMethod, RpcError, RpcProxyRequest, RpcProxyResponse, RpcProxyWireFrame, SessionId,
    StreamScope, SwarmId, SwarmRoster, TaskId,
};
use serde::Deserialize;
use serde_json::{Value, json};
use tracing::warn;

use crate::mesh_sync::MeshControlFrame;
use crate::state::{
    DaemonState, error_codes, map_core_err, map_serde_err, parse_optional_params, parse_params,
    validate_id_slug,
};

/// Default timeout for a single outbound `mesh.gateway.proxy` call over `ALPN_RPC_PROXY` (ms).
pub const DEFAULT_RPC_PROXY_TIMEOUT_MS: u64 = 5_000;

/// Default per-RPC timeout when `mesh.gateway.snapshot` refreshes a remote peer (ms).
pub const DEFAULT_GATEWAY_SNAPSHOT_TIMEOUT_MS: u64 = 2_000;

/// Maximum accepted timeout for outbound `mesh.gateway.proxy` / `mesh.gateway.snapshot` calls.
pub const MAX_RPC_PROXY_TIMEOUT_MS: u64 = 60_000;

/// Maximum serialized `ALPN_RPC_PROXY` wire frame size (4 MiB, aligned with `InboundBusDemux`, `PR-08`).
pub(crate) const MAX_RPC_PROXY_FRAME_BYTES: usize = 4 * 1024 * 1024;

/// Maximum concurrent tracked outbound proxy requests (`PR-08`).
const MAX_OUTBOUND_PROXY_REQUESTS: usize = 1024;

/// Maximum cached verified inbound `RpcProxyResponse` entries (`PR-08`).
const MAX_CACHED_PROXY_RESPONSES: usize = 1024;

/// Maximum cached remote `(PeerId, ProjectSlug) -> ProjectSpendReport` entries per peer (`PR-08`).
pub const MAX_REMOTE_BUDGET_REPORTS_PER_PEER: usize = 64;

/// Maximum total cached remote `(PeerId, ProjectSlug) -> ProjectSpendReport` entries (`PR-08`).
const MAX_REMOTE_BUDGET_REPORTS: usize = 4096;

/// Maximum cached remote `GatewayNodeSnapshot` entries (`PR-08`).
const MAX_REMOTE_GATEWAY_SNAPSHOTS: usize = 512;

/// Panic- and cancellation-safe RAII guard ensuring an outbound `request_id` is ALWAYS removed
/// from `DaemonState::outbound_proxy_requests` on error, timeout, panic, or dropped future.
struct OutboundProxyRequestGuard<'a> {
    state: &'a DaemonState,
    request_id: String,
    active: bool,
}

impl<'a> OutboundProxyRequestGuard<'a> {
    fn new(state: &'a DaemonState, request_id: String) -> Self {
        Self {
            state,
            request_id,
            active: true,
        }
    }

    fn disarm(&mut self) {
        self.active = false;
    }
}

impl Drop for OutboundProxyRequestGuard<'_> {
    fn drop(&mut self) {
        if self.active {
            let mut map = self
                .state
                .outbound_proxy_requests()
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            map.remove(&self.request_id);
        }
    }
}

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
#[serde(deny_unknown_fields)]
struct MeshGatewaySnapshotParams {
    #[serde(default)]
    refresh_remote: Option<bool>,
    #[serde(default)]
    timeout_ms: Option<u64>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct MeshBudgetSummaryParams {
    #[serde(default)]
    project: Option<ProjectSlug>,
}

impl DaemonState {
    // -------------------------------------------------------------------------
    // Local RPCs: `mesh.gateway.proxy`, `mesh.gateway.snapshot`, `mesh.budget.summary`
    // (Inbound `ALPN_RPC_PROXY` framing is served automatically by the background supervisor;
    // `mesh.gateway.poll` is retired per ADR 0021 OPP-08.)
    // -------------------------------------------------------------------------

    pub(crate) async fn rpc_mesh_gateway_proxy(
        self: &Arc<Self>,
        params: Value,
    ) -> Result<Value, RpcError> {
        let params: MeshGatewayProxyParams = parse_params(params)?;
        PeerId::parse(params.peer_id.as_str())
            .map_err(|msg| RpcError::new(RpcError::INVALID_PARAMS, msg))?;

        let parsed_method =
            ReadOnlyProxyMethod::from_method_name(&params.method).ok_or_else(|| {
                RpcError::new(
                    error_codes::INVALID_STATE,
                    format!(
                        "rpc proxy method '{}' is blocked (strict read-only allowlist)",
                        params.method
                    ),
                )
            })?;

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

        let result = self
            .send_rpc_proxy_call(
                &params.peer_id,
                parsed_method.as_method_name(),
                normalized_params,
                timeout_ms,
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
            last_refreshed_ms: Some(now_ms),
            health_state: None,
            transport_path: Default::default(),
            rtt_ms: None,
            active_addr: None,
            daemon_version: None,
            protocol_version: None,
            cert_expires_at_ms: None,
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
            let active_peers: Vec<PeerRecord> = peer_store
                .peers()
                .values()
                .filter(|rec| {
                    rec.peer_id != local_peer_id
                        && !rec.revoked
                        && !peer_store.is_peer_revoked(&rec.peer_id)
                })
                .cloned()
                .collect();

            for rec in &active_peers {
                active_peer_ids.insert(rec.peer_id.clone());
            }

            let has_transport = self.iroh_transport().await.is_some();
            for peer in active_peers {
                let node_snap = if refresh_remote && has_transport {
                    self.refresh_remote_gateway_node(&peer, per_call_timeout_ms)
                        .await
                } else {
                    self.cached_or_offline_node_snapshot(&peer).await
                };
                nodes.push(node_snap);
            }
        }

        let remote_reports = self.active_remote_budget_reports(&active_peer_ids).await;
        let budgets = aggregate_cross_node_budgets(
            &local_peer_id,
            &local_label,
            &local_projects,
            &remote_reports,
        );

        let snapshot = MeshGatewaySnapshot {
            local_peer_id,
            nodes,
            budgets,
            pending_approvals_count,
        };
        serde_json::to_value(snapshot).map_err(map_serde_err)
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
    // `ALPN_RPC_PROXY` Inbound Handler, Polling & Event-Driven Waiter
    // -------------------------------------------------------------------------

    /// Drain all currently buffered `ALPN_RPC_PROXY` frames from `IrohBusTransport` /
    /// `InboundBusDemux` and process each through [`Self::handle_rpc_proxy_frame`].
    pub async fn poll_inbound_rpc_proxy_frames(
        self: &Arc<Self>,
    ) -> CoreResult<Vec<RpcProxyResponse>> {
        let _ = self.drain_iroh_inbox_into_demux().await?;
        let frames = self.take_buffered_alpn_frames(ALPN_RPC_PROXY).await;
        let mut responses = Vec::with_capacity(frames.len());
        for (from_peer, payload) in frames {
            match self.handle_rpc_proxy_frame(&from_peer, &payload).await {
                Ok(Some(resp)) => responses.push(resp),
                Ok(None) => {}
                Err(err) => {
                    warn!("rejecting inbound ALPN_RPC_PROXY frame from '{from_peer}': {err}");
                }
            }
        }
        Ok(responses)
    }

    /// Process one authenticated `ALPN_RPC_PROXY` wire frame (`Request` or `Response`) fail-closed
    /// (`[D68]`, `[D71]`, `PR-08`).
    pub async fn handle_rpc_proxy_frame(
        self: &Arc<Self>,
        from_peer: &PeerId,
        payload: &[u8],
    ) -> CoreResult<Option<RpcProxyResponse>> {
        if payload.len() > MAX_RPC_PROXY_FRAME_BYTES {
            return Err(CoreError::InvalidState(format!(
                "inbound ALPN_RPC_PROXY frame exceeded {MAX_RPC_PROXY_FRAME_BYTES} bytes"
            )));
        }
        let frame: RpcProxyWireFrame = serde_json::from_slice(payload).map_err(|err| {
            CoreError::InvalidEntry(format!("malformed ALPN_RPC_PROXY wire frame: {err}"))
        })?;

        match frame {
            RpcProxyWireFrame::Request(req) => {
                let resp = self
                    .handle_inbound_rpc_proxy_request(from_peer, req)
                    .await?;
                Ok(Some(resp))
            }
            RpcProxyWireFrame::Response(resp) => {
                self.handle_inbound_rpc_proxy_response(from_peer, resp)
                    .await?;
                Ok(None)
            }
        }
    }

    /// Event-driven wait (zero polling sleeps!) for a verified [`RpcProxyResponse`] matching
    /// `(expected_peer, request_id)`, preserving all unrelated ALPN frames in [`InboundBusDemux`].
    pub async fn wait_for_rpc_proxy_response(
        self: &Arc<Self>,
        expected_peer: &PeerId,
        request_id: &str,
        timeout_ms: u64,
    ) -> CoreResult<Option<RpcProxyResponse>> {
        let resp_key = (expected_peer.clone(), request_id.to_owned());
        let _ = self.poll_inbound_rpc_proxy_frames().await?;
        if let Some(resp) = self
            .received_proxy_responses()
            .lock()
            .await
            .remove(&resp_key)
        {
            return Ok(Some(resp));
        }
        if timeout_ms == 0 {
            return Ok(None);
        }
        let Some(transport) = self.iroh_transport().await else {
            return Ok(None);
        };
        let deadline = tokio::time::Instant::now() + Duration::from_millis(timeout_ms);
        loop {
            // Register notification waiter BEFORE checking `received_proxy_responses` so any
            // concurrent caller draining our response from `transport.recv_frame()` can NEVER
            // cause a lost wakeup!
            let notified = self.proxy_response_notify().notified();
            tokio::pin!(notified);
            notified.as_mut().enable();

            if let Some(resp) = self
                .received_proxy_responses()
                .lock()
                .await
                .remove(&resp_key)
            {
                return Ok(Some(resp));
            }

            // When the background `iroh` inbound supervisor owns `transport.recv_frame()`,
            // wait strictly on `proxy_response_notify` to avoid destructive recv races.
            if self.is_iroh_inbound_supervisor_active() {
                match tokio::time::timeout_at(deadline, notified.as_mut()).await {
                    Err(_) => return Ok(None),
                    Ok(()) => continue,
                }
            }

            let event = tokio::time::timeout_at(deadline, async {
                tokio::select! {
                    _ = notified.as_mut() => Ok(None),
                    frame_res = transport.recv_frame() => frame_res.map(Some),
                }
            })
            .await;

            match event {
                Err(_) => return Ok(None),
                Ok(Err(err)) => return Err(err.into()),
                Ok(Ok(None)) => continue,
                Ok(Ok(Some(None))) => return Ok(None),
                Ok(Ok(Some(Some((from_peer, alpn, payload))))) => {
                    if alpn == ALPN_RPC_PROXY {
                        let _ = self.handle_rpc_proxy_frame(&from_peer, &payload).await;
                    } else {
                        let mut demux = self.inbound_bus_demux().lock().await;
                        demux.push_raw_frame(from_peer, alpn, payload);
                    }
                }
            }
        }
    }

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

    pub(crate) async fn authorize_rpc_proxy_peer(
        &self,
        from_peer: &PeerId,
        now_ms: u64,
    ) -> CoreResult<AuthorizedNode> {
        let peer_store = self.load_persisted_peer_store().await?.ok_or_else(|| {
            CoreError::InvalidState(
                "mesh PeerStore not initialized; rejecting ALPN_RPC_PROXY frame".to_owned(),
            )
        })?;
        let Some(rec) = peer_store.peers().get(from_peer) else {
            return Err(CoreError::InvalidState(format!(
                "unknown peer '{from_peer}' on ALPN_RPC_PROXY"
            )));
        };
        if rec.revoked || peer_store.is_peer_revoked(from_peer) {
            return Err(CoreError::InvalidState(format!(
                "revoked peer '{from_peer}' on ALPN_RPC_PROXY"
            )));
        }
        let ca_hex = self.load_mesh_ca_public_key_hex().await?.ok_or_else(|| {
            CoreError::InvalidState(
                "mesh CA public key missing; refusing to authorize ALPN_RPC_PROXY peer".to_owned(),
            )
        })?;
        let mut authz = MeshNodeAuthorizer::new(ca_hex);
        peer_store.sync_revocations_to(&mut authz);
        Ok(authz.authorize(&rec.cert, from_peer, now_ms, &Ed25519Verifier)?)
    }

    pub(crate) async fn handle_inbound_rpc_proxy_request(
        self: &Arc<Self>,
        from_peer: &PeerId,
        req: RpcProxyRequest,
    ) -> CoreResult<RpcProxyResponse> {
        let now_ms = self.clock().now_ms();
        let auth_node = self.authorize_rpc_proxy_peer(from_peer, now_ms).await?;

        let local_key: Ed25519KeyPair = self
            .load_or_generate_bus_identity_key()
            .await
            .map_err(|err| CoreError::Io(err.message))?;
        let local_peer_id = local_key.peer_id();

        // Verify peer binding, TTL window, and Ed25519 signature BEFORE checking allowlist
        // so unauthenticated/expired/spoofed frames are dropped without signing any response.
        verify_rpc_proxy_request_envelope(
            &req,
            from_peer,
            &local_peer_id,
            now_ms,
            DEFAULT_MAX_RPC_PROXY_TTL_MS,
            &Ed25519Verifier,
        )?;

        let Some(parsed_method) = ReadOnlyProxyMethod::from_method_name(&req.method) else {
            let resp = self.build_signed_rpc_proxy_response(
                &local_key,
                &req.request_id,
                false,
                None,
                Some(format!(
                    "rpc proxy method '{}' is blocked (strict read-only allowlist)",
                    req.method
                )),
                now_ms,
            )?;
            self.send_rpc_proxy_response_best_effort(from_peer, &resp)
                .await;
            return Ok(resp);
        };

        // Enforce strict project scoping for `EphemeralVm` (and any cert carrying explicit
        // `allowed_projects` constraints) so no remote worker can snoop unrelated projects.
        let project_scope: Option<BTreeSet<ProjectSlug>> = if auth_node.trust_tier
            == NodeTrustTier::EphemeralVm
            || !auth_node.allowed_projects.is_empty()
        {
            let allowed: BTreeSet<ProjectSlug> =
                auth_node.allowed_projects.iter().cloned().collect();
            if allowed.is_empty() {
                let resp = self.build_signed_rpc_proxy_response(
                    &local_key,
                    &req.request_id,
                    false,
                    None,
                    Some(format!(
                        "peer '{from_peer}' ({}) has no allowed_projects for '{}'",
                        auth_node.trust_tier, parsed_method
                    )),
                    now_ms,
                )?;
                self.send_rpc_proxy_response_best_effort(from_peer, &resp)
                    .await;
                return Ok(resp);
            }
            Some(allowed)
        } else {
            None
        };

        if let Some(ref allowed) = project_scope
            && let Err(reason) = self
                .enforce_scoped_proxy_precheck(
                    auth_node.trust_tier,
                    parsed_method,
                    &req.params,
                    allowed,
                )
                .await
        {
            let resp = self.build_signed_rpc_proxy_response(
                &local_key,
                &req.request_id,
                false,
                None,
                Some(reason),
                now_ms,
            )?;
            self.send_rpc_proxy_response_best_effort(from_peer, &resp)
                .await;
            return Ok(resp);
        }

        let rpc_outcome = self
            .dispatch_read_only_rpc_proxy(parsed_method.as_method_name(), req.params)
            .await;

        let resp = match rpc_outcome {
            Ok(mut value) => {
                if let Some(ref allowed) = project_scope {
                    self.filter_scoped_proxy_result(parsed_method, &mut value, allowed)
                        .await;
                }
                self.build_signed_rpc_proxy_response(
                    &local_key,
                    &req.request_id,
                    true,
                    Some(value),
                    None,
                    now_ms,
                )?
            }
            Err(rpc_err) => self.build_signed_rpc_proxy_response(
                &local_key,
                &req.request_id,
                false,
                None,
                Some(rpc_err.message),
                now_ms,
            )?,
        };

        self.send_rpc_proxy_response_best_effort(from_peer, &resp)
            .await;
        Ok(resp)
    }

    pub(crate) async fn handle_inbound_rpc_proxy_response(
        &self,
        from_peer: &PeerId,
        resp: RpcProxyResponse,
    ) -> CoreResult<()> {
        let now_ms = self.clock().now_ms();
        self.authorize_rpc_proxy_peer(from_peer, now_ms).await?;

        // Bind strictly to `(expected_target_peer, request_id)` BEFORE verifying or removing
        // so a third peer can NEVER spoof or evict an in-flight request!
        {
            let outbound = self
                .outbound_proxy_requests()
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            let Some(expected_peer) = outbound.get(&resp.request_id) else {
                return Err(CoreError::InvalidState(format!(
                    "rejecting unsolicited rpc proxy response '{}' from '{from_peer}'",
                    resp.request_id
                )));
            };
            if expected_peer != from_peer {
                return Err(CoreError::InvalidState(format!(
                    "rejecting spoofed rpc proxy response '{}' from '{from_peer}' (expected '{expected_peer}')",
                    resp.request_id
                )));
            }
        }

        verify_rpc_proxy_response(&resp, from_peer, &resp.request_id, &Ed25519Verifier)?;

        {
            let mut outbound = self
                .outbound_proxy_requests()
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            if outbound.get(&resp.request_id) == Some(from_peer) {
                outbound.remove(&resp.request_id);
            }
        }

        let mut cache = self.received_proxy_responses().lock().await;
        let key = (from_peer.clone(), resp.request_id.clone());
        if cache.len() >= MAX_CACHED_PROXY_RESPONSES
            && !cache.contains_key(&key)
            && let Some(oldest_key) = cache.keys().next().cloned()
        {
            cache.remove(&oldest_key);
        }
        cache.insert(key, resp);
        drop(cache);
        self.proxy_response_notify().notify_waiters();
        Ok(())
    }

    async fn enforce_scoped_proxy_precheck(
        &self,
        tier: NodeTrustTier,
        method: ReadOnlyProxyMethod,
        params: &Value,
        allowed: &BTreeSet<ProjectSlug>,
    ) -> Result<(), String> {
        match method {
            ReadOnlyProxyMethod::DaemonInfo => Err(format!(
                "{tier} peer is not authorized to invoke unscoped 'daemon.info'"
            )),
            ReadOnlyProxyMethod::SessionList => Err(format!(
                "{tier} peer is not authorized to invoke unscoped 'session.list'"
            )),
            ReadOnlyProxyMethod::TaskList => Err(format!(
                "{tier} peer is not authorized to invoke unscoped 'task.list'"
            )),
            ReadOnlyProxyMethod::ProjectList => Ok(()),
            ReadOnlyProxyMethod::ProjectGet => {
                let slug_str = params
                    .get("slug")
                    .and_then(Value::as_str)
                    .ok_or_else(|| "project.get requires string 'slug'".to_owned())?;
                let slug = ProjectSlug::parse(slug_str)?;
                if !allowed.contains(&slug) {
                    return Err(format!(
                        "{tier} peer is not authorized for project '{slug}'"
                    ));
                }
                Ok(())
            }
            ReadOnlyProxyMethod::SwarmList => {
                if let Some(slug_val) = params.get("project")
                    && !slug_val.is_null()
                {
                    let slug_str = slug_val
                        .as_str()
                        .ok_or_else(|| "swarm.list 'project' must be a string".to_owned())?;
                    let slug = ProjectSlug::parse(slug_str)?;
                    if !allowed.contains(&slug) {
                        return Err(format!(
                            "{tier} peer is not authorized for project '{slug}'"
                        ));
                    }
                }
                Ok(())
            }
            ReadOnlyProxyMethod::SwarmStatus
            | ReadOnlyProxyMethod::SwarmTree
            | ReadOnlyProxyMethod::BoardTail
            | ReadOnlyProxyMethod::BoardList
            | ReadOnlyProxyMethod::BoardThreads
            | ReadOnlyProxyMethod::CardShow => {
                let swarm_id_str =
                    params
                        .get("swarm_id")
                        .and_then(Value::as_str)
                        .ok_or_else(|| {
                            format!("{method} requires string 'swarm_id' for scoped {tier} peer")
                        })?;
                validate_id_slug("swarm_id", swarm_id_str).map_err(|e| e.message)?;
                let swarm_id = SwarmId::from(swarm_id_str);
                match self.swarm_project_for(&swarm_id).await {
                    Some(slug) if allowed.contains(&slug) => Ok(()),
                    _ => Err(format!(
                        "{tier} peer is not authorized to read swarm '{swarm_id}'"
                    )),
                }
            }
            ReadOnlyProxyMethod::CardList => {
                if let Some(swarm_val) = params.get("swarm_id")
                    && !swarm_val.is_null()
                {
                    let swarm_id_str = swarm_val
                        .as_str()
                        .ok_or_else(|| "card.list 'swarm_id' must be a string".to_owned())?;
                    validate_id_slug("swarm_id", swarm_id_str).map_err(|e| e.message)?;
                    let swarm_id = SwarmId::from(swarm_id_str);
                    match self.swarm_project_for(&swarm_id).await {
                        Some(slug) if allowed.contains(&slug) => {}
                        _ => {
                            return Err(format!(
                                "{tier} peer is not authorized to read swarm '{swarm_id}'"
                            ));
                        }
                    }
                }
                Ok(())
            }
            ReadOnlyProxyMethod::AgentList => {
                if let Some(slug_val) = params.get("project")
                    && !slug_val.is_null()
                {
                    let slug_str = slug_val
                        .as_str()
                        .ok_or_else(|| "agent.list 'project' must be a string".to_owned())?;
                    let slug = ProjectSlug::parse(slug_str)?;
                    if !allowed.contains(&slug) {
                        return Err(format!(
                            "{tier} peer is not authorized for project '{slug}'"
                        ));
                    }
                }
                if let Some(swarm_val) = params.get("swarm_id")
                    && !swarm_val.is_null()
                {
                    let swarm_id_str = swarm_val
                        .as_str()
                        .ok_or_else(|| "agent.list 'swarm_id' must be a string".to_owned())?;
                    validate_id_slug("swarm_id", swarm_id_str).map_err(|e| e.message)?;
                    let swarm_id = SwarmId::from(swarm_id_str);
                    match self.swarm_project_for(&swarm_id).await {
                        Some(slug) if allowed.contains(&slug) => {}
                        _ => {
                            return Err(format!(
                                "{tier} peer is not authorized to read swarm '{swarm_id}'"
                            ));
                        }
                    }
                }
                Ok(())
            }
            ReadOnlyProxyMethod::AgentTree => {
                if let Some(swarm_val) = params.get("swarm_id")
                    && !swarm_val.is_null()
                {
                    let swarm_id_str = swarm_val
                        .as_str()
                        .ok_or_else(|| "agent.tree 'swarm_id' must be a string".to_owned())?;
                    validate_id_slug("swarm_id", swarm_id_str).map_err(|e| e.message)?;
                    let swarm_id = SwarmId::from(swarm_id_str);
                    match self.swarm_project_for(&swarm_id).await {
                        Some(slug) if allowed.contains(&slug) => {}
                        _ => {
                            return Err(format!(
                                "{tier} peer is not authorized to read swarm '{swarm_id}'"
                            ));
                        }
                    }
                }
                Ok(())
            }
            ReadOnlyProxyMethod::AgentGet => {
                let req_agent_id = params
                    .get("agent_id")
                    .and_then(Value::as_str)
                    .filter(|s| !s.trim().is_empty());
                let req_session_id = params
                    .get("session_id")
                    .and_then(Value::as_str)
                    .filter(|s| !s.trim().is_empty());
                if req_agent_id.is_none() && req_session_id.is_none() {
                    return Err("agent.get requires string 'agent_id' or 'session_id'".to_owned());
                }
                let agents = self.collect_all_agents().await.map_err(|e| e.message)?;
                let authorized = agents.into_iter().any(|agent| {
                    req_agent_id.is_none_or(|id| agent.agent_id == id)
                        && req_session_id.is_none_or(|sid| agent.session_id.as_str() == sid)
                        && agent
                            .project
                            .as_ref()
                            .is_some_and(|proj| allowed.contains(proj))
                });
                if !authorized {
                    return Err(format!(
                        "{tier} peer is not authorized to read requested agent"
                    ));
                }
                Ok(())
            }
            ReadOnlyProxyMethod::SessionOpen | ReadOnlyProxyMethod::SessionTree => {
                let session_id_str = params
                    .get("session_id")
                    .and_then(Value::as_str)
                    .ok_or_else(|| format!("{method} requires string 'session_id'"))?;
                validate_id_slug("session_id", session_id_str).map_err(|e| e.message)?;
                let session_id = SessionId::from(session_id_str);
                if !self
                    .is_session_in_allowed_projects(&session_id, allowed)
                    .await
                {
                    return Err(format!(
                        "{tier} peer is not authorized to read session '{session_id}'"
                    ));
                }
                Ok(())
            }
            ReadOnlyProxyMethod::TaskStatus => {
                let task_id_str = params
                    .get("task_id")
                    .and_then(Value::as_str)
                    .ok_or_else(|| "task.status requires string 'task_id'".to_owned())?;
                let task_id = TaskId::from(task_id_str);
                let session_id = self.task_session_id(&task_id).await.map_err(|_| {
                    format!("{tier} peer is not authorized to read task '{task_id}'")
                })?;
                if !self
                    .is_session_in_allowed_projects(&session_id, allowed)
                    .await
                {
                    return Err(format!(
                        "{tier} peer is not authorized to read task '{task_id}'"
                    ));
                }
                Ok(())
            }
            ReadOnlyProxyMethod::InboxList => {
                if let Some(slug_val) = params.get("project")
                    && !slug_val.is_null()
                {
                    let slug_str = slug_val
                        .as_str()
                        .ok_or_else(|| "inbox.list 'project' must be a string".to_owned())?;
                    let slug = ProjectSlug::parse(slug_str)?;
                    if !allowed.contains(&slug) {
                        return Err(format!(
                            "{tier} peer is not authorized for project '{slug}'"
                        ));
                    }
                }
                if let Some(swarm_val) = params.get("swarm_id")
                    && !swarm_val.is_null()
                {
                    let swarm_id_str = swarm_val
                        .as_str()
                        .ok_or_else(|| "inbox.list 'swarm_id' must be a string".to_owned())?;
                    validate_id_slug("swarm_id", swarm_id_str).map_err(|e| e.message)?;
                    let swarm_id = SwarmId::from(swarm_id_str);
                    match self.swarm_project_for(&swarm_id).await {
                        Some(slug) if allowed.contains(&slug) => {}
                        _ => {
                            return Err(format!(
                                "{tier} peer is not authorized to read swarm '{swarm_id}'"
                            ));
                        }
                    }
                }
                Ok(())
            }
            ReadOnlyProxyMethod::TelemetryStatus => {
                if let Some(slug_val) = params.get("project")
                    && !slug_val.is_null()
                {
                    let slug_str = slug_val
                        .as_str()
                        .ok_or_else(|| "telemetry.status 'project' must be a string".to_owned())?;
                    let slug = ProjectSlug::parse(slug_str)?;
                    if !allowed.contains(&slug) {
                        return Err(format!(
                            "{tier} peer is not authorized for project '{slug}'"
                        ));
                    }
                }
                Ok(())
            }
        }
    }

    async fn send_rpc_proxy_call(
        self: &Arc<Self>,
        target_peer: &PeerId,
        method: &str,
        params: Value,
        timeout_ms: u64,
    ) -> Result<Value, RpcError> {
        let parsed_method = ReadOnlyProxyMethod::from_method_name(method).ok_or_else(|| {
            RpcError::new(
                error_codes::INVALID_STATE,
                format!("rpc proxy method '{method}' is blocked (strict read-only allowlist)"),
            )
        })?;
        let method = parsed_method.as_method_name();

        let transport = self.iroh_transport().await.ok_or_else(|| {
            RpcError::new(
                error_codes::INVALID_STATE,
                "live iroh mesh transport is not active",
            )
        })?;

        let now_ms = self.clock().now_ms();
        self.authorize_rpc_proxy_peer(target_peer, now_ms)
            .await
            .map_err(map_core_err)?;

        let local_key = self.load_or_generate_bus_identity_key().await?;
        let local_peer_id = local_key.peer_id();
        let request_id = self.rng().next_id("rpcpx");

        let req = sign_rpc_proxy_request(
            RpcProxyRequest {
                request_id: request_id.clone(),
                requester_peer: local_peer_id,
                target_peer: target_peer.clone(),
                method: method.to_owned(),
                params,
                issued_at_ms: now_ms,
                expires_at_ms: now_ms.saturating_add(DEFAULT_MAX_RPC_PROXY_TTL_MS),
                hop_count: 0,
                signature_hex: String::new(),
            },
            &local_key,
        )
        .map_err(map_core_err)?;

        {
            let mut outbound = self
                .outbound_proxy_requests()
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            if outbound.len() >= MAX_OUTBOUND_PROXY_REQUESTS
                && let Some(oldest_key) = outbound.keys().next().cloned()
            {
                outbound.remove(&oldest_key);
            }
            outbound.insert(request_id.clone(), target_peer.clone());
        }
        let mut guard = OutboundProxyRequestGuard::new(self, request_id.clone());

        let deadline = tokio::time::Instant::now() + Duration::from_millis(timeout_ms);
        let wire = serde_json::to_vec(&RpcProxyWireFrame::Request(req)).map_err(map_serde_err)?;
        match tokio::time::timeout_at(
            deadline,
            transport.send_scoped_frame(
                target_peer,
                ALPN_RPC_PROXY,
                StreamScope::MeshControl,
                &wire,
            ),
        )
        .await
        {
            Ok(Ok(())) => {}
            Ok(Err(err)) => return Err(map_core_err(err)),
            Err(_) => {
                return Err(RpcError::new(
                    error_codes::INVALID_STATE,
                    format!(
                        "rpc proxy request '{request_id}' ({method}) to peer '{target_peer}' timed out connecting after {timeout_ms}ms"
                    ),
                ));
            }
        }

        let remaining_ms = deadline
            .saturating_duration_since(tokio::time::Instant::now())
            .as_millis()
            .min(u64::MAX as u128) as u64;
        let maybe_resp = self
            .wait_for_rpc_proxy_response(target_peer, &request_id, remaining_ms)
            .await
            .map_err(map_core_err)?;

        match maybe_resp {
            Some(resp) => {
                guard.disarm();
                if resp.ok {
                    Ok(resp.result.unwrap_or(Value::Null))
                } else {
                    Err(RpcError::new(
                        error_codes::INVALID_STATE,
                        resp.error
                            .unwrap_or_else(|| "remote rpc proxy denied request".to_owned()),
                    ))
                }
            }
            None => Err(RpcError::new(
                error_codes::INVALID_STATE,
                format!(
                    "rpc proxy request '{request_id}' ({method}) to peer '{target_peer}' timed out after {timeout_ms}ms"
                ),
            )),
        }
    }

    async fn refresh_remote_gateway_node(
        self: &Arc<Self>,
        peer: &PeerRecord,
        timeout_ms: u64,
    ) -> GatewayNodeSnapshot {
        let now_ms = self.clock().now_ms();
        let projects_res = self
            .send_rpc_proxy_call(&peer.peer_id, "project.list", json!({}), timeout_ms)
            .await;

        let Ok(projects_val) = projects_res else {
            return self.cached_or_offline_node_snapshot(peer).await;
        };

        let mut projects: Vec<ProjectRecord> = projects_val
            .get("projects")
            .cloned()
            .and_then(|v| serde_json::from_value(v).ok())
            .unwrap_or_default();

        // Apply the same `allowed_projects` scoping when ingesting polled project records/spend
        // reports from an `EphemeralVm` or project-restricted peer (`PR-08`).
        let peer_allowed_scope: Option<BTreeSet<ProjectSlug>> = if peer.trust_tier
            == NodeTrustTier::EphemeralVm
            || !peer.cert.claims.allowed_projects.is_empty()
        {
            Some(peer.cert.claims.allowed_projects.iter().cloned().collect())
        } else {
            None
        };
        if let Some(ref allowed) = peer_allowed_scope {
            projects.retain(|p| allowed.contains(&p.slug));
        }

        // Update best-effort remote spend reports from authenticated, scope-checked remote projects.
        let reports: Vec<ProjectSpendReport> = projects
            .iter()
            .take(MAX_REMOTE_BUDGET_REPORTS_PER_PEER)
            .map(|p| project_record_to_spend_report(&peer.peer_id, &peer.label, p, now_ms))
            .collect();
        self.ingest_remote_budget_reports(&peer.peer_id, &reports)
            .await;

        // Query `swarm.list` and refresh each swarm roster via `swarm.status`.
        let mut swarms: Vec<SwarmRoster> = match self
            .send_rpc_proxy_call(&peer.peer_id, "swarm.list", json!({}), timeout_ms)
            .await
        {
            Ok(val) => val
                .get("swarms")
                .cloned()
                .and_then(|v| serde_json::from_value(v).ok())
                .unwrap_or_default(),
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
                .send_rpc_proxy_call(
                    &peer.peer_id,
                    "swarm.status",
                    json!({ "swarm_id": roster.swarm_id }),
                    timeout_ms,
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

        // Query `session.list` (degrading cleanly to empty if scoped/denied).
        let sessions: Vec<Value> = match self
            .send_rpc_proxy_call(&peer.peer_id, "session.list", json!({}), timeout_ms)
            .await
        {
            Ok(val) => val
                .get("sessions")
                .and_then(Value::as_array)
                .cloned()
                .unwrap_or_default(),
            Err(_) => Vec::new(),
        };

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
            last_refreshed_ms: Some(now_ms),
            health_state: None,
            transport_path: Default::default(),
            rtt_ms: None,
            active_addr: None,
            daemon_version: None,
            protocol_version: None,
            cert_expires_at_ms: None,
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

    async fn cached_or_offline_node_snapshot(&self, peer: &PeerRecord) -> GatewayNodeSnapshot {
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
            last_refreshed_ms: peer.last_seen_ms,
            health_state: None,
            transport_path: Default::default(),
            rtt_ms: None,
            active_addr: None,
            daemon_version: None,
            protocol_version: None,
            cert_expires_at_ms: None,
            last_error_code: None,
            last_error: None,
        }
    }

    async fn drain_buffered_budget_reports(self: &Arc<Self>) {
        let _ = self.drain_iroh_inbox_into_demux().await;
        let frames = self.take_buffered_budget_ctrl_frames().await;
        for (from_peer, payload) in frames {
            if let Err(err) = self.handle_mesh_control_frame(&from_peer, &payload).await {
                warn!("ignoring invalid BudgetSpendReport from '{from_peer}': {err}");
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

    fn build_signed_rpc_proxy_response(
        &self,
        local_key: &Ed25519KeyPair,
        request_id: &str,
        ok: bool,
        result: Option<Value>,
        error: Option<String>,
        handled_at_ms: u64,
    ) -> CoreResult<RpcProxyResponse> {
        sign_rpc_proxy_response(
            RpcProxyResponse {
                request_id: request_id.to_owned(),
                responder_peer: local_key.peer_id(),
                ok,
                result,
                error,
                handled_at_ms,
                signature_hex: String::new(),
            },
            local_key,
        )
    }

    async fn send_rpc_proxy_response_best_effort(&self, to_peer: &PeerId, resp: &RpcProxyResponse) {
        let Some(transport) = self.iroh_transport().await else {
            return;
        };
        let Ok(wire) = serde_json::to_vec(&RpcProxyWireFrame::Response(resp.clone())) else {
            return;
        };
        let _ = transport
            .send_scoped_frame(to_peer, ALPN_RPC_PROXY, StreamScope::MeshControl, &wire)
            .await;
    }

    async fn allowed_swarm_ids(&self, allowed: &BTreeSet<ProjectSlug>) -> BTreeSet<String> {
        match self.local_gateway_node_data().await {
            Ok((_projects, swarms, _sessions)) => swarms
                .into_iter()
                .filter(|sw| {
                    sw.project
                        .as_ref()
                        .is_some_and(|proj| allowed.contains(proj))
                })
                .map(|sw| sw.swarm_id.0)
                .collect(),
            Err(_) => BTreeSet::new(),
        }
    }

    async fn filter_scoped_proxy_result(
        &self,
        method: ReadOnlyProxyMethod,
        value: &mut Value,
        allowed: &BTreeSet<ProjectSlug>,
    ) {
        match method {
            ReadOnlyProxyMethod::ProjectList => {
                if let Some(arr) = value.get_mut("projects").and_then(Value::as_array_mut) {
                    arr.retain(|item| {
                        item.get("slug")
                            .and_then(Value::as_str)
                            .is_some_and(|s| allowed.contains(&ProjectSlug::from(s)))
                    });
                }
            }
            ReadOnlyProxyMethod::SwarmList => {
                if let Some(arr) = value.get_mut("swarms").and_then(Value::as_array_mut) {
                    arr.retain(|item| {
                        item.get("project")
                            .and_then(Value::as_str)
                            .is_some_and(|s| allowed.contains(&ProjectSlug::from(s)))
                    });
                }
            }
            ReadOnlyProxyMethod::CardList => {
                let allowed_swarms = self.allowed_swarm_ids(allowed).await;
                if let Some(arr) = value.get_mut("cards").and_then(Value::as_array_mut) {
                    arr.retain(|item| {
                        item.get("swarm_id")
                            .and_then(Value::as_str)
                            .is_some_and(|sw| allowed_swarms.contains(sw))
                    });
                    let count = arr.len();
                    let open_count = arr
                        .iter()
                        .filter(|item| item.get("state").and_then(Value::as_str) == Some("open"))
                        .count();
                    if let Some(obj) = value.as_object_mut() {
                        obj.insert("count".to_owned(), json!(count));
                        obj.insert("open_count".to_owned(), json!(open_count));
                    }
                }
            }
            ReadOnlyProxyMethod::AgentList => {
                if let Some(arr) = value.get_mut("agents").and_then(Value::as_array_mut) {
                    arr.retain(|item| {
                        item.get("project")
                            .and_then(Value::as_str)
                            .is_some_and(|s| allowed.contains(&ProjectSlug::from(s)))
                    });
                    let count = arr.len();
                    if let Some(obj) = value.as_object_mut() {
                        obj.insert("count".to_owned(), json!(count));
                    }
                }
            }
            ReadOnlyProxyMethod::AgentTree => {
                if let Some(roots) = value.get_mut("roots").and_then(Value::as_array_mut) {
                    let total = filter_scoped_agent_tree_nodes(roots, allowed);
                    if let Some(obj) = value.as_object_mut() {
                        obj.insert("total".to_owned(), json!(total));
                    }
                }
            }
            ReadOnlyProxyMethod::InboxList => {
                let allowed_swarms = self.allowed_swarm_ids(allowed).await;
                let mut pending_count = 0usize;
                if let Some(arr) = value.get_mut("approvals").and_then(Value::as_array_mut) {
                    arr.retain(|item| {
                        item.get("project")
                            .and_then(Value::as_str)
                            .is_some_and(|s| allowed.contains(&ProjectSlug::from(s)))
                    });
                    pending_count = arr
                        .iter()
                        .filter(|item| {
                            item.get("status").and_then(Value::as_str) == Some("pending")
                        })
                        .count();
                }
                let mut open_cards_count = 0usize;
                if let Some(arr) = value.get_mut("open_cards").and_then(Value::as_array_mut) {
                    arr.retain(|item| {
                        item.get("project")
                            .and_then(Value::as_str)
                            .is_some_and(|s| allowed.contains(&ProjectSlug::from(s)))
                            || item
                                .get("swarm_id")
                                .and_then(Value::as_str)
                                .is_some_and(|sw| allowed_swarms.contains(sw))
                    });
                    open_cards_count = arr.len();
                }
                let mut open_decisions_count = 0usize;
                let mut open_alerts_count = 0usize;
                let mut items_count = 0usize;
                let mut recomputed_tiers: BTreeMap<String, usize> = BTreeMap::new();
                if let Some(arr) = value.get_mut("items").and_then(Value::as_array_mut) {
                    arr.retain(|item| match item.get("project").and_then(Value::as_str) {
                        Some(proj) => allowed.contains(&ProjectSlug::from(proj)),
                        None => item
                            .get("swarm_id")
                            .and_then(Value::as_str)
                            .is_some_and(|sw| allowed_swarms.contains(sw)),
                    });
                    items_count = arr.len();
                    for item in arr.iter() {
                        match item.get("kind").and_then(Value::as_str) {
                            Some("decision_request") => open_decisions_count += 1,
                            Some("alert") => open_alerts_count += 1,
                            _ => {}
                        }
                        if let Some(tier) = item.get("tier").and_then(Value::as_str) {
                            *recomputed_tiers.entry(tier.to_owned()).or_insert(0) += 1;
                        }
                    }
                }
                if let Some(obj) = value.as_object_mut() {
                    obj.insert("pending_count".to_owned(), json!(pending_count));
                    obj.insert(
                        "open_decisions_count".to_owned(),
                        json!(open_decisions_count),
                    );
                    obj.insert("open_alerts_count".to_owned(), json!(open_alerts_count));
                    obj.insert("open_cards_count".to_owned(), json!(open_cards_count));
                    if obj.contains_key("count") {
                        obj.insert("count".to_owned(), json!(items_count));
                    }
                    if obj.contains_key("total_count") {
                        obj.insert("total_count".to_owned(), json!(items_count));
                    }
                    if let Some(tier_obj) =
                        obj.get_mut("tier_counts").and_then(Value::as_object_mut)
                    {
                        for (tier_key, count_val) in tier_obj.iter_mut() {
                            let updated = recomputed_tiers.get(tier_key).copied().unwrap_or(0);
                            *count_val = json!(updated);
                        }
                        for (tier_key, count) in recomputed_tiers {
                            tier_obj.entry(tier_key).or_insert_with(|| json!(count));
                        }
                    }
                }
            }
            ReadOnlyProxyMethod::TelemetryStatus => {
                if let Some(status_obj) = value.get_mut("status").and_then(Value::as_object_mut) {
                    let mut scoped_projects: Vec<ProjectSlug> = Vec::new();
                    if let Some(policies) = status_obj
                        .get_mut("project_policies")
                        .and_then(Value::as_object_mut)
                    {
                        policies
                            .retain(|slug, _| allowed.contains(&ProjectSlug::from(slug.as_str())));
                        scoped_projects = policies
                            .keys()
                            .map(|k| ProjectSlug::from(k.as_str()))
                            .collect();
                    }

                    // Recompute aggregate counters strictly over the allowed projects in scope so
                    // out-of-scope or unscoped project sessions/reflections never leak to an
                    // `EphemeralVm` peer (`PR-08`).
                    let mut total_unique_sessions_audited = 0u32;
                    let mut anomalous_sessions = 0u32;
                    let mut total_reflections = 0u32;
                    let mut nothing_notable_count = 0u32;
                    let mut defects_found_count = 0u32;
                    let mut defects_emitted = 0u32;
                    let mut defects_suppressed_dedup = 0u32;
                    let mut defects_resolved = 0u32;
                    let mut defects_verified_non_recurring = 0u32;
                    let mut defects_recurred = 0u32;
                    let mut defects_awaiting_verification = 0u32;

                    for slug in &scoped_projects {
                        if let Ok(proj_val) = self
                            .rpc_telemetry_status(json!({ "project": slug.as_str() }))
                            .await
                            && let Some(ps) = proj_val.get("status").and_then(Value::as_object)
                        {
                            let add_u32 = |field: &str| -> u32 {
                                ps.get(field)
                                    .and_then(Value::as_u64)
                                    .and_then(|n| u32::try_from(n).ok())
                                    .unwrap_or(0)
                            };
                            total_unique_sessions_audited = total_unique_sessions_audited
                                .saturating_add(add_u32("total_unique_sessions_audited"));
                            anomalous_sessions =
                                anomalous_sessions.saturating_add(add_u32("anomalous_sessions"));
                            total_reflections =
                                total_reflections.saturating_add(add_u32("total_reflections"));
                            nothing_notable_count = nothing_notable_count
                                .saturating_add(add_u32("nothing_notable_count"));
                            defects_found_count =
                                defects_found_count.saturating_add(add_u32("defects_found_count"));
                            defects_emitted =
                                defects_emitted.saturating_add(add_u32("defects_emitted"));
                            defects_suppressed_dedup = defects_suppressed_dedup
                                .saturating_add(add_u32("defects_suppressed_dedup"));
                            defects_resolved =
                                defects_resolved.saturating_add(add_u32("defects_resolved"));
                            defects_verified_non_recurring = defects_verified_non_recurring
                                .saturating_add(add_u32("defects_verified_non_recurring"));
                            defects_recurred =
                                defects_recurred.saturating_add(add_u32("defects_recurred"));
                            defects_awaiting_verification = defects_awaiting_verification
                                .saturating_add(add_u32("defects_awaiting_verification"));
                        }
                    }

                    let nothing_notable_rate = if total_reflections > 0 {
                        (f64::from(nothing_notable_count) / f64::from(total_reflections))
                            .clamp(0.0, 1.0)
                    } else {
                        0.0
                    };

                    status_obj.insert(
                        "total_unique_sessions_audited".to_owned(),
                        json!(total_unique_sessions_audited),
                    );
                    status_obj.insert("anomalous_sessions".to_owned(), json!(anomalous_sessions));
                    status_obj.insert("total_reflections".to_owned(), json!(total_reflections));
                    status_obj.insert(
                        "nothing_notable_count".to_owned(),
                        json!(nothing_notable_count),
                    );
                    status_obj.insert(
                        "nothing_notable_rate".to_owned(),
                        json!(nothing_notable_rate),
                    );
                    status_obj.insert("defects_found_count".to_owned(), json!(defects_found_count));
                    status_obj.insert("defects_emitted".to_owned(), json!(defects_emitted));
                    status_obj.insert(
                        "defects_suppressed_dedup".to_owned(),
                        json!(defects_suppressed_dedup),
                    );
                    status_obj.insert("defects_resolved".to_owned(), json!(defects_resolved));
                    status_obj.insert(
                        "defects_verified_non_recurring".to_owned(),
                        json!(defects_verified_non_recurring),
                    );
                    status_obj.insert("defects_recurred".to_owned(), json!(defects_recurred));
                    status_obj.insert(
                        "defects_awaiting_verification".to_owned(),
                        json!(defects_awaiting_verification),
                    );
                    // Redact daemon-wide cross-project synthesis metadata for scoped peers.
                    status_obj.insert("in_flight_reflectors".to_owned(), json!(0));
                    status_obj.insert("last_synthesis_at_ms".to_owned(), Value::Null);
                    status_obj.insert("last_synthesis_watermark_ms".to_owned(), Value::Null);
                    status_obj.insert("last_synthesis_outcome".to_owned(), Value::Null);
                    status_obj.insert("next_synthesis_at_ms".to_owned(), Value::Null);
                    status_obj.insert("synthesis_cron_expression".to_owned(), Value::Null);
                }
            }
            // Already strictly prechecked or hard-denied by `enforce_scoped_proxy_precheck`.
            ReadOnlyProxyMethod::DaemonInfo
            | ReadOnlyProxyMethod::ProjectGet
            | ReadOnlyProxyMethod::SwarmStatus
            | ReadOnlyProxyMethod::SwarmTree
            | ReadOnlyProxyMethod::AgentGet
            | ReadOnlyProxyMethod::BoardTail
            | ReadOnlyProxyMethod::BoardList
            | ReadOnlyProxyMethod::BoardThreads
            | ReadOnlyProxyMethod::CardShow
            | ReadOnlyProxyMethod::SessionList
            | ReadOnlyProxyMethod::SessionOpen
            | ReadOnlyProxyMethod::SessionTree
            | ReadOnlyProxyMethod::TaskList
            | ReadOnlyProxyMethod::TaskStatus => {}
        }
    }
}

fn filter_scoped_agent_tree_nodes(
    nodes: &mut Vec<Value>,
    allowed: &BTreeSet<ProjectSlug>,
) -> usize {
    nodes.retain(|node| {
        node.get("agent")
            .and_then(|a| a.get("project"))
            .or_else(|| node.get("project"))
            .and_then(Value::as_str)
            .is_some_and(|s| allowed.contains(&ProjectSlug::from(s)))
    });
    let mut total = 0;
    for node in nodes.iter_mut() {
        total += 1;
        if let Some(children) = node.get_mut("children").and_then(Value::as_array_mut) {
            total += filter_scoped_agent_tree_nodes(children, allowed);
        }
    }
    total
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

    use epsilon_proto::{NodeTrustTier, ProjectSlug, ReadOnlyProxyMethod, RpcId, RpcRequest};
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

        let config =
            DaemonConfig::for_home_dir(&home_dir).with_enable_iroh_inbound_supervisor(false);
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
                .enforce_scoped_proxy_precheck(
                    tier,
                    ReadOnlyProxyMethod::BoardList,
                    &json!({ "swarm_id": "sw-a" }),
                    &allowed,
                )
                .await
                .is_ok()
        );
        assert!(
            state
                .enforce_scoped_proxy_precheck(
                    tier,
                    ReadOnlyProxyMethod::BoardThreads,
                    &json!({ "swarm_id": "sw-a" }),
                    &allowed,
                )
                .await
                .is_ok()
        );
        assert!(
            state
                .enforce_scoped_proxy_precheck(
                    tier,
                    ReadOnlyProxyMethod::CardShow,
                    &json!({ "swarm_id": "sw-a", "card_id": card_a_id }),
                    &allowed,
                )
                .await
                .is_ok()
        );
        assert!(
            state
                .enforce_scoped_proxy_precheck(
                    tier,
                    ReadOnlyProxyMethod::AgentGet,
                    &json!({ "agent_id": "sw-a/coordinator" }),
                    &allowed,
                )
                .await
                .is_ok()
        );
        assert!(
            state
                .enforce_scoped_proxy_precheck(
                    tier,
                    ReadOnlyProxyMethod::InboxList,
                    &json!({}),
                    &allowed,
                )
                .await
                .is_ok()
        );
        assert!(
            state
                .enforce_scoped_proxy_precheck(
                    tier,
                    ReadOnlyProxyMethod::TelemetryStatus,
                    &json!({ "project": "proj-a" }),
                    &allowed,
                )
                .await
                .is_ok()
        );
        assert!(
            state
                .enforce_scoped_proxy_precheck(
                    tier,
                    ReadOnlyProxyMethod::TelemetryStatus,
                    &json!({}),
                    &allowed,
                )
                .await
                .is_ok()
        );

        // Fail-closed rejections on proj-b / sw-b or unscoped card.show.
        for (method, params) in [
            (
                ReadOnlyProxyMethod::BoardList,
                json!({ "swarm_id": "sw-b" }),
            ),
            (
                ReadOnlyProxyMethod::BoardThreads,
                json!({ "swarm_id": "sw-b" }),
            ),
            (
                ReadOnlyProxyMethod::CardShow,
                json!({ "card_id": card_a_id }),
            ),
            (
                ReadOnlyProxyMethod::CardShow,
                json!({ "swarm_id": "sw-b", "card_id": card_b_id }),
            ),
            (ReadOnlyProxyMethod::CardList, json!({ "swarm_id": "sw-b" })),
            (
                ReadOnlyProxyMethod::AgentList,
                json!({ "project": "proj-b" }),
            ),
            (
                ReadOnlyProxyMethod::AgentList,
                json!({ "swarm_id": "sw-b" }),
            ),
            (
                ReadOnlyProxyMethod::AgentTree,
                json!({ "swarm_id": "sw-b" }),
            ),
            (
                ReadOnlyProxyMethod::AgentGet,
                json!({ "agent_id": "sw-b/coordinator" }),
            ),
            (
                ReadOnlyProxyMethod::InboxList,
                json!({ "project": "proj-b" }),
            ),
            (
                ReadOnlyProxyMethod::InboxList,
                json!({ "swarm_id": "sw-b" }),
            ),
            (
                ReadOnlyProxyMethod::TelemetryStatus,
                json!({ "project": "proj-b" }),
            ),
        ] {
            assert!(
                state
                    .enforce_scoped_proxy_precheck(tier, method, &params, &allowed)
                    .await
                    .is_err(),
                "expected EphemeralVm precheck to reject {method} {params}"
            );
        }

        // Result filtering strips proj-b entries from unscoped card.list, agent.list, agent.tree,
        // inbox.list, and telemetry.status!
        let mut cards_val = state
            .dispatch_read_only_rpc_proxy("card.list", json!({}))
            .await
            .expect("card.list");
        assert_eq!(cards_val["cards"].as_array().unwrap().len(), 2);
        state
            .filter_scoped_proxy_result(ReadOnlyProxyMethod::CardList, &mut cards_val, &allowed)
            .await;
        let filtered_cards = cards_val["cards"].as_array().unwrap();
        assert_eq!(filtered_cards.len(), 1);
        assert_eq!(filtered_cards[0]["swarm_id"].as_str(), Some("sw-a"));
        assert_eq!(cards_val["count"].as_u64(), Some(1));
        assert_eq!(cards_val["open_count"].as_u64(), Some(1));

        let mut agents_val = state
            .dispatch_read_only_rpc_proxy("agent.list", json!({}))
            .await
            .expect("agent.list");
        state
            .filter_scoped_proxy_result(ReadOnlyProxyMethod::AgentList, &mut agents_val, &allowed)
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

        let mut tree_val = state
            .dispatch_read_only_rpc_proxy("agent.tree", json!({}))
            .await
            .expect("agent.tree");
        state
            .filter_scoped_proxy_result(ReadOnlyProxyMethod::AgentTree, &mut tree_val, &allowed)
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
        let mut inbox_val = state
            .dispatch_read_only_rpc_proxy("inbox.list", json!({}))
            .await
            .expect("inbox.list");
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
            .filter_scoped_proxy_result(ReadOnlyProxyMethod::InboxList, &mut inbox_val, &allowed)
            .await;
        let filtered_inbox_items = inbox_val["items"].as_array().unwrap();
        assert_eq!(filtered_inbox_items.len(), 1);
        assert_eq!(filtered_inbox_items[0]["project"].as_str(), Some("proj-a"));
        assert_eq!(inbox_val["open_cards"].as_array().unwrap().len(), 1);
        assert_eq!(inbox_val["open_cards_count"].as_u64(), Some(1));
        assert_eq!(inbox_val["tier_counts"]["needs_answer"].as_u64(), Some(1));
        assert_eq!(inbox_val["tier_counts"]["urgent"].as_u64(), Some(0));

        // `telemetry.status`: strips proj-b from project_policies & redacts cross-project synthesis!
        let mut telemetry_val = state
            .dispatch_read_only_rpc_proxy("telemetry.status", json!({}))
            .await
            .expect("telemetry.status");
        let raw_policies = telemetry_val["status"]["project_policies"]
            .as_object()
            .unwrap();
        assert!(raw_policies.contains_key("proj-a"));
        assert!(raw_policies.contains_key("proj-b"));
        state
            .filter_scoped_proxy_result(
                ReadOnlyProxyMethod::TelemetryStatus,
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
        assert!(telemetry_val["status"]["last_synthesis_outcome"].is_null());
        assert_eq!(
            telemetry_val["status"]["in_flight_reflectors"].as_u64(),
            Some(0)
        );
    }
}
