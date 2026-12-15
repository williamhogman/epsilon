//! Fail-closed `epsilon/rpc-proxy/1` (`ALPN_RPC_PROXY`) read-only Mesh Gateway, cross-node
//! `mesh.gateway.snapshot` aggregation, and best-effort cross-node `TokenBudget` spend summary
//! (`[D68]`, `[D71]`, `PR-08`, ADR 0019).

use std::collections::BTreeSet;
use std::sync::Arc;
use std::time::Duration;

use epsilon_bus::{BusTransport, Ed25519KeyPair};
use epsilon_core::{
    AuthorizedNode, CoreError, CoreResult, DEFAULT_MAX_RPC_PROXY_TTL_MS, MeshNodeAuthorizer,
    aggregate_cross_node_budgets, is_rpc_proxy_method_allowed, sign_rpc_proxy_request,
    sign_rpc_proxy_response, validate_project_slug, verify_rpc_proxy_request_envelope,
    verify_rpc_proxy_response,
};
use epsilon_proto::{
    ALPN_MESH_CTRL, ALPN_RPC_PROXY, GatewayNodeSnapshot, MeshGatewaySnapshot, NodeCapabilities,
    NodeTrustTier, PeerId, PeerRecord, ProjectRecord, ProjectSlug, ProjectSpendReport, RpcError,
    RpcProxyRequest, RpcProxyResponse, RpcProxyWireFrame, SessionId, StreamScope, SwarmId,
    SwarmRoster, TaskId,
};
use serde::Deserialize;
use serde_json::{Value, json};
use tracing::warn;

use crate::bus_bridge::{CoreEd25519Signer, CoreEd25519Verifier, bus_err_to_core, map_bus_err};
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
struct MeshGatewayPollParams {}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct MeshBudgetSummaryParams {
    #[serde(default)]
    project: Option<ProjectSlug>,
}

impl DaemonState {
    // -------------------------------------------------------------------------
    // Local RPCs: `mesh.gateway.proxy`, `mesh.gateway.snapshot`, `mesh.gateway.poll`,
    // `mesh.budget.summary`
    // -------------------------------------------------------------------------

    pub(crate) async fn rpc_mesh_gateway_proxy(
        self: &Arc<Self>,
        params: Value,
    ) -> Result<Value, RpcError> {
        let params: MeshGatewayProxyParams = parse_params(params)?;
        PeerId::parse(params.peer_id.as_str())
            .map_err(|msg| RpcError::new(RpcError::INVALID_PARAMS, msg))?;

        if !is_rpc_proxy_method_allowed(&params.method) {
            return Err(RpcError::new(
                error_codes::INVALID_STATE,
                format!(
                    "rpc proxy method '{}' is blocked (strict read-only allowlist)",
                    params.method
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

        let result = self
            .send_rpc_proxy_call(
                &params.peer_id,
                &params.method,
                normalized_params,
                timeout_ms,
            )
            .await?;

        Ok(json!({
            "peer_id": params.peer_id,
            "method": params.method,
            "result": result,
        }))
    }

    pub(crate) async fn rpc_mesh_gateway_poll(
        self: &Arc<Self>,
        params: Value,
    ) -> Result<Value, RpcError> {
        let _params: MeshGatewayPollParams = parse_optional_params(params)?;
        let responses = self
            .poll_inbound_rpc_proxy_frames()
            .await
            .map_err(map_core_err)?;
        self.drain_buffered_budget_reports().await;
        Ok(json!({
            "processed": responses.len(),
            "responses": responses,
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
                    frame_res = transport.recv_frame() => frame_res.map(Some).map_err(bus_err_to_core),
                }
            })
            .await;

            match event {
                Err(_) => return Ok(None),
                Ok(Err(err)) => return Err(err),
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
        authz.authorize(&rec.cert, from_peer, now_ms, &CoreEd25519Verifier)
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
            &CoreEd25519Verifier,
        )?;

        if !is_rpc_proxy_method_allowed(&req.method) {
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
        }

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
                        auth_node.trust_tier, req.method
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
                    &req.method,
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
            .dispatch_read_only_rpc_proxy(&req.method, req.params)
            .await;

        let resp = match rpc_outcome {
            Ok(mut value) => {
                if let Some(ref allowed) = project_scope {
                    self.filter_scoped_proxy_result(&req.method, &mut value, allowed)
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

        verify_rpc_proxy_response(&resp, from_peer, &resp.request_id, &CoreEd25519Verifier)?;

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
        method: &str,
        params: &Value,
        allowed: &BTreeSet<ProjectSlug>,
    ) -> Result<(), String> {
        match method {
            "daemon.info" => Err(format!(
                "{tier} peer is not authorized to invoke unscoped 'daemon.info'"
            )),
            "session.list" => Err(format!(
                "{tier} peer is not authorized to invoke unscoped 'session.list'"
            )),
            "task.list" => Err(format!(
                "{tier} peer is not authorized to invoke unscoped 'task.list'"
            )),
            "project.list" => Ok(()),
            "project.get" => {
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
            "swarm.list" => {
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
            "swarm.status" | "swarm.tree" | "board.tail" | "board.list" | "board.threads"
            | "card.show" => {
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
            "card.list" => {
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
            "agent.list" => {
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
            "agent.tree" => {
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
            "agent.get" => {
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
            "session.open" | "session.tree" => {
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
            "task.status" => {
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
            other => Err(format!("method '{other}' is forbidden on ALPN_RPC_PROXY")),
        }
    }

    async fn send_rpc_proxy_call(
        self: &Arc<Self>,
        target_peer: &PeerId,
        method: &str,
        params: Value,
        timeout_ms: u64,
    ) -> Result<Value, RpcError> {
        if !is_rpc_proxy_method_allowed(method) {
            return Err(RpcError::new(
                error_codes::INVALID_STATE,
                format!("rpc proxy method '{method}' is blocked (strict read-only allowlist)"),
            ));
        }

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
                signature_hex: String::new(),
            },
            &CoreEd25519Signer(&local_key),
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
            Ok(Err(err)) => return Err(map_bus_err(err)),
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
            &CoreEd25519Signer(local_key),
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

    async fn filter_scoped_proxy_result(
        &self,
        method: &str,
        value: &mut Value,
        allowed: &BTreeSet<ProjectSlug>,
    ) {
        match method {
            "project.list" => {
                if let Some(arr) = value.get_mut("projects").and_then(Value::as_array_mut) {
                    arr.retain(|item| {
                        item.get("slug")
                            .and_then(Value::as_str)
                            .is_some_and(|s| allowed.contains(&ProjectSlug::from(s)))
                    });
                }
            }
            "swarm.list" => {
                if let Some(arr) = value.get_mut("swarms").and_then(Value::as_array_mut) {
                    arr.retain(|item| {
                        item.get("project")
                            .and_then(Value::as_str)
                            .is_some_and(|s| allowed.contains(&ProjectSlug::from(s)))
                    });
                }
            }
            "card.list" => {
                let allowed_swarms: BTreeSet<String> = match self.local_gateway_node_data().await {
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
                };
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
            "agent.list" => {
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
            "agent.tree" => {
                if let Some(roots) = value.get_mut("roots").and_then(Value::as_array_mut) {
                    let total = filter_scoped_agent_tree_nodes(roots, allowed);
                    if let Some(obj) = value.as_object_mut() {
                        obj.insert("total".to_owned(), json!(total));
                    }
                }
            }
            _ => {}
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

    use epsilon_proto::{NodeTrustTier, ProjectSlug, RpcId, RpcRequest};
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
                    "board.list",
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
                    "board.threads",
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
                    "card.show",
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
                    "agent.get",
                    &json!({ "agent_id": "sw-a/coordinator" }),
                    &allowed,
                )
                .await
                .is_ok()
        );

        // Fail-closed rejections on proj-b / sw-b or unscoped card.show.
        for (method, params) in [
            ("board.list", json!({ "swarm_id": "sw-b" })),
            ("board.threads", json!({ "swarm_id": "sw-b" })),
            ("card.show", json!({ "card_id": card_a_id })),
            (
                "card.show",
                json!({ "swarm_id": "sw-b", "card_id": card_b_id }),
            ),
            ("card.list", json!({ "swarm_id": "sw-b" })),
            ("agent.list", json!({ "project": "proj-b" })),
            ("agent.list", json!({ "swarm_id": "sw-b" })),
            ("agent.tree", json!({ "swarm_id": "sw-b" })),
            ("agent.get", json!({ "agent_id": "sw-b/coordinator" })),
        ] {
            assert!(
                state
                    .enforce_scoped_proxy_precheck(tier, method, &params, &allowed)
                    .await
                    .is_err(),
                "expected EphemeralVm precheck to reject {method} {params}"
            );
        }

        // Result filtering strips proj-b entries from unscoped card.list, agent.list, and agent.tree.
        let mut cards_val = state
            .dispatch_read_only_rpc_proxy("card.list", json!({}))
            .await
            .expect("card.list");
        assert_eq!(cards_val["cards"].as_array().unwrap().len(), 2);
        state
            .filter_scoped_proxy_result("card.list", &mut cards_val, &allowed)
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
            .filter_scoped_proxy_result("agent.list", &mut agents_val, &allowed)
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
            .filter_scoped_proxy_result("agent.tree", &mut tree_val, &allowed)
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
    }
}
