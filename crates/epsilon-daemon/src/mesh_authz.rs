//! Receiver-enforced Zero-Trust Authorization Policy Enforcement Point (PEP) for full-duplex
//! `/epsilon/rpc/1` mTLS QUIC streams (`SEC-01..SEC-12`, `[D68]`, ADR 0019, ADR 0024).

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex as StdMutex};

use epsilon_core::{
    AuthorizedNode, CoreError, DelegationChain, USER_AGENT_SCOPE_ID, is_cos_agent_id,
    is_cos_scope_id, parse_project_cos_scope_id,
};
use epsilon_proto::{
    CardKind, CosBoundaryPolicy, DaemonEvent, DaemonRpcMethod, EventEnvelope, EventScope,
    FileRootRef, InboundPolicyMode, InboxProjectionSnapshot, InboxTier, InboxTierCounts,
    MESH_COS_PROVENANCE_PARAM_KEY, MeshCosCallerProvenance, MeshErrorKind, NodeTrustTier, PeerId,
    ProjectSlug, ReplicationScope, RpcAccessClass, RpcError, RpcRequest, RpcResponse, ScheduleId,
    ScopeId, SessionId, Sha256Digest, SwarmId, TaskId, UserAgentPlacement,
};
use serde_json::{Value, json};
use tokio::sync::Mutex as AsyncMutex;

use crate::state::params::mesh_rpc_error;
use crate::state::{
    CallerIdentity, DaemonState, VERIFIED_MESH_COS_CALLER, VERIFIED_MESH_PEER_CALLER,
    VerifiedRemoteCosCaller, current_verified_mesh_cos_caller, current_verified_mesh_peer,
    error_codes, map_core_err, validate_id_slug,
};

/// Maximum concurrent remote `events.subscribe` streams allowed per remote peer (`SEC-12`).
pub const MAX_REMOTE_SUBS_PER_PEER: usize = 16;

/// Maximum concurrent remote `events.subscribe` streams allowed globally (`SEC-12`).
pub const MAX_REMOTE_SUBS_GLOBAL: usize = 64;

/// Live mTLS-verified remote mesh peer identity extracted strictly from the presented
/// `SignedNodeCert` handshake (`SEC-02`, never re-read from `peers.json`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedMeshPeer {
    pub auth_node: AuthorizedNode,
    pub hop_count: u8,
    pub negotiated_protocol: u32,
    pub remote_daemon_version: Option<String>,
}

/// Caller identity context attached to every RPC dispatch and `events.subscribe` call.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RpcCallerContext {
    /// Trusted local Unix domain socket (`daemon.sock`) or local stdio attach.
    LocalUnix,
    /// Authenticated remote Personal Mesh peer over `/epsilon/rpc/1`.
    MeshPeer(VerifiedMeshPeer),
}

impl RpcCallerContext {
    pub fn mesh_peer(&self) -> Option<&VerifiedMeshPeer> {
        match self {
            Self::LocalUnix => None,
            Self::MeshPeer(peer) => Some(peer),
        }
    }
}

/// Bounded per-peer and global tracker for active remote `events.subscribe` tasks (`SEC-12`).
#[derive(Debug, Default)]
pub struct RemoteSubscriptionTracker {
    per_peer: BTreeMap<PeerId, usize>,
    total: usize,
}

impl RemoteSubscriptionTracker {
    pub fn try_acquire(
        tracker: &Arc<StdMutex<Self>>,
        peer_id: PeerId,
    ) -> Result<RemoteSubscriptionGuard, RpcError> {
        let mut guard = tracker
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let peer_count = guard.per_peer.get(&peer_id).copied().unwrap_or(0);
        if peer_count >= MAX_REMOTE_SUBS_PER_PEER {
            return Err(mesh_rpc_error(
                MeshErrorKind::AuthDenied,
                format!(
                    "peer '{peer_id}' exceeded maximum concurrent remote event subscriptions ({MAX_REMOTE_SUBS_PER_PEER})"
                ),
            ));
        }
        if guard.total >= MAX_REMOTE_SUBS_GLOBAL {
            return Err(mesh_rpc_error(
                MeshErrorKind::AuthDenied,
                format!(
                    "daemon exceeded maximum global remote event subscriptions ({MAX_REMOTE_SUBS_GLOBAL})"
                ),
            ));
        }
        *guard.per_peer.entry(peer_id.clone()).or_insert(0) += 1;
        guard.total += 1;
        Ok(RemoteSubscriptionGuard {
            tracker: Arc::clone(tracker),
            peer_id,
        })
    }

    pub fn total_active(&self) -> usize {
        self.total
    }

    pub fn peer_active(&self, peer_id: &PeerId) -> usize {
        self.per_peer.get(peer_id).copied().unwrap_or(0)
    }
}

/// Panic- and cancellation-safe RAII guard releasing one remote subscription slot on drop.
pub struct RemoteSubscriptionGuard {
    tracker: Arc<StdMutex<RemoteSubscriptionTracker>>,
    peer_id: PeerId,
}

impl Drop for RemoteSubscriptionGuard {
    fn drop(&mut self) {
        let mut guard = self
            .tracker
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if let Some(count) = guard.per_peer.get_mut(&self.peer_id) {
            if *count <= 1 {
                guard.per_peer.remove(&self.peer_id);
            } else {
                *count -= 1;
            }
        }
        guard.total = guard.total.saturating_sub(1);
    }
}

/// Post-authorization event filtering policy enforced on replay, live events, and catch-up
/// snapshots for remote `events.subscribe` streams (`SEC-04`, `SEC-06`, `SEC-11`).
#[derive(Debug, Clone, Default)]
pub struct EventFilterPolicy {
    pub redact_user_agent_and_approvals: bool,
}

/// Validate `_must_understand` modifier keys on an incoming RPC params object (`SEC-01`, ADR 0024).
///
/// Fails closed with structured [`MeshErrorKind::VersionSkew`] (`-32044`) on malformed
/// `_must_understand` values or any unrecognized modifier key. Recognizes strictly
/// `"_mesh_cos_provenance"` as a known modifier (verifying the corresponding non-null param is
/// present). Removes `"_must_understand"` so strict `deny_unknown_fields` handlers succeed cleanly.
pub(crate) fn check_and_strip_must_understand(params: &mut Value) -> Result<(), RpcError> {
    let synthetic_req = RpcRequest::new(0u64, "", params.clone());
    let keys = synthetic_req.must_understand().map_err(|err| {
        mesh_rpc_error(
            MeshErrorKind::VersionSkew,
            format!("invalid _must_understand modifier: {err}"),
        )
    })?;
    let unknown: Vec<String> = keys
        .iter()
        .filter(|k| k.as_str() != MESH_COS_PROVENANCE_PARAM_KEY)
        .cloned()
        .collect();
    if !unknown.is_empty() {
        return Err(mesh_rpc_error(
            MeshErrorKind::VersionSkew,
            format!(
                "unsupported _must_understand modifier key(s): {}",
                unknown.join(", ")
            ),
        ));
    }
    if keys
        .iter()
        .any(|k| k.as_str() == MESH_COS_PROVENANCE_PARAM_KEY)
    {
        let present = params
            .as_object()
            .and_then(|map| map.get(MESH_COS_PROVENANCE_PARAM_KEY))
            .is_some_and(|v| !v.is_null());
        if !present {
            return Err(mesh_rpc_error(
                MeshErrorKind::VersionSkew,
                format!(
                    "_must_understand lists '{MESH_COS_PROVENANCE_PARAM_KEY}' but param is missing or null"
                ),
            ));
        }
    }
    if let Some(map) = params.as_object_mut() {
        map.remove("_must_understand");
    }
    Ok(())
}

impl DaemonState {
    /// Handle one JSON-RPC request under an explicit [`RpcCallerContext`].
    pub async fn handle_request_with_caller(
        self: &Arc<Self>,
        caller: &RpcCallerContext,
        req: RpcRequest,
    ) -> RpcResponse {
        let id = req.id;
        if matches!(caller, RpcCallerContext::LocalUnix)
            && let Some(res) = self
                .try_dispatch_local_s2b_rpc(&req.method, req.params.clone())
                .await
        {
            return match res {
                Ok(val) => RpcResponse::ok(id, val),
                Err(err) => RpcResponse::err(id, err),
            };
        }
        match self
            .authorize_and_dispatch_rpc(caller, &req.method, req.params)
            .await
        {
            Ok(val) => RpcResponse::ok(id, val),
            Err(err) => RpcResponse::err(id, err),
        }
    }

    /// Re-verify a remote [`VerifiedMeshPeer`]'s live hop limit, cert validity window, `EphemeralVm`
    /// invariants, and live revocation status (including depth-1 enrolling delegate cascading
    /// revocation) (`SEC-02`, `SEC-04`, `SEC-10`).
    pub async fn verify_mesh_peer_live(&self, peer: &VerifiedMeshPeer) -> Result<(), RpcError> {
        if peer.hop_count > 0 {
            return Err(mesh_rpc_error(
                MeshErrorKind::ProxyHopLimit,
                format!(
                    "remote RPC from '{}' rejected: hop_count {} exceeds limit 0",
                    peer.auth_node.peer_id, peer.hop_count
                ),
            ));
        }

        let auth = &peer.auth_node;
        let now_ms = self.clock().now_ms();
        if now_ms >= auth.expires_at_ms {
            return Err(mesh_rpc_error(
                MeshErrorKind::CertExpired,
                format!(
                    "node cert '{}' for peer '{}' expired at {}ms (now={}ms)",
                    auth.cert_id, auth.peer_id, auth.expires_at_ms, now_ms
                ),
            ));
        }
        if now_ms < auth.issued_at_ms {
            return Err(mesh_rpc_error(
                MeshErrorKind::AuthDenied,
                format!(
                    "node cert '{}' for peer '{}' is not yet valid at {}ms (issued_at_ms={})",
                    auth.cert_id, auth.peer_id, now_ms, auth.issued_at_ms
                ),
            ));
        }

        if auth.trust_tier == NodeTrustTier::EphemeralVm
            && (auth.allowed_projects.is_empty()
                || auth.can_enroll_ephemeral
                || auth.delegation_depth > 1)
        {
            return Err(mesh_rpc_error(
                MeshErrorKind::AuthDenied,
                format!(
                    "ephemeral_vm peer '{}' violated zero-escalation cert invariants",
                    auth.peer_id
                ),
            ));
        }

        let peer_store = self
            .load_persisted_peer_store()
            .await
            .map_err(map_core_err)?
            .ok_or_else(|| {
                mesh_rpc_error(
                    MeshErrorKind::AuthDenied,
                    "personal mesh is not initialized on receiver daemon",
                )
            })?;

        let leaf_revoked = peer_store.revoked_cert_ids().contains(&auth.cert_id)
            || peer_store.is_peer_revoked(&auth.peer_id)
            || peer_store
                .peers()
                .get(&auth.peer_id)
                .is_some_and(|rec| rec.revoked);
        if leaf_revoked {
            return Err(mesh_rpc_error(
                MeshErrorKind::PeerRevoked,
                format!(
                    "peer '{}' (cert '{}') has been revoked",
                    auth.peer_id, auth.cert_id
                ),
            ));
        }

        if let Some(ref delegate_cert_id) = auth.enrolled_by_cert_id
            && peer_store.revoked_cert_ids().contains(delegate_cert_id)
        {
            return Err(mesh_rpc_error(
                MeshErrorKind::PeerRevoked,
                format!(
                    "peer '{}' revoked via enrolling delegate cert '{delegate_cert_id}'",
                    auth.peer_id
                ),
            ));
        }

        if let Some(ref delegate_peer_id) = auth.enrolled_by_peer_id
            && (peer_store.is_peer_revoked(delegate_peer_id)
                || peer_store
                    .peers()
                    .get(delegate_peer_id)
                    .is_some_and(|rec| rec.revoked))
        {
            return Err(mesh_rpc_error(
                MeshErrorKind::PeerRevoked,
                format!(
                    "peer '{}' revoked via enrolling delegate peer '{delegate_peer_id}'",
                    auth.peer_id
                ),
            ));
        }

        Ok(())
    }

    /// Unified zero-trust authorization PEP invoked for every `/epsilon/rpc/1` remote RPC
    /// request (`SEC-01..SEC-11`, ADR 0024).
    pub async fn authorize_and_dispatch_rpc(
        self: &Arc<Self>,
        caller: &RpcCallerContext,
        method: &str,
        mut params: Value,
    ) -> Result<Value, RpcError> {
        // Record legacy shim usage uniformly on every incoming RPC.
        self.legacy_shim_counters().record(method);

        // Reject raw `_mesh_cos_provenance` over local Unix RPC BEFORE `_must_understand` check
        // so local Unix forgery always fails closed with `INVALID_STATE` (`-32010`, `PR-08`).
        if matches!(caller, RpcCallerContext::LocalUnix)
            && params
                .as_object()
                .is_some_and(|map| map.contains_key(MESH_COS_PROVENANCE_PARAM_KEY))
        {
            return Err(RpcError::new(
                error_codes::INVALID_STATE,
                format!(
                    "local Unix RPC cannot supply '{MESH_COS_PROVENANCE_PARAM_KEY}'; use daemon-minted 'caller_token' (PR-08)"
                ),
            ));
        }

        // Must-Fix #6 (`PR-08`, ADR 0024): on `MeshPeer`, any request carrying
        // `_mesh_cos_provenance` MUST pair it with `_must_understand` containing
        // `_mesh_cos_provenance` so downgrade/stripping by older receivers always fails closed.
        if matches!(caller, RpcCallerContext::MeshPeer(_))
            && params
                .as_object()
                .is_some_and(|map| map.contains_key(MESH_COS_PROVENANCE_PARAM_KEY))
        {
            let synthetic_req = RpcRequest::new(0u64, "", params.clone());
            let mu_keys = synthetic_req.must_understand().map_err(|err| {
                mesh_rpc_error(
                    MeshErrorKind::VersionSkew,
                    format!("invalid _must_understand modifier: {err}"),
                )
            })?;
            if !mu_keys
                .iter()
                .any(|k| k.as_str() == MESH_COS_PROVENANCE_PARAM_KEY)
            {
                return Err(mesh_rpc_error(
                    MeshErrorKind::VersionSkew,
                    format!(
                        "'{MESH_COS_PROVENANCE_PARAM_KEY}' must be listed in '_must_understand' (PR-08 fail-closed)"
                    ),
                ));
            }
        }

        // Enforce `_must_understand` fail-closed before method dispatch (`SEC-01`).
        check_and_strip_must_understand(&mut params)?;

        match caller {
            RpcCallerContext::LocalUnix => {
                let parsed = DaemonRpcMethod::from_method_name(method).ok_or_else(|| {
                    RpcError::new(
                        RpcError::METHOD_NOT_FOUND,
                        format!("unknown RPC method '{method}'"),
                    )
                })?;
                VERIFIED_MESH_PEER_CALLER
                    .scope(
                        None,
                        VERIFIED_MESH_COS_CALLER.scope(
                            None,
                            self.dispatch_parsed_rpc_method(caller, parsed, params, None, None),
                        ),
                    )
                    .await
            }
            RpcCallerContext::MeshPeer(peer) => {
                // SEC-02 / SEC-04 / SEC-10: live revocation, expiry, hop-limit, & tier invariants.
                self.verify_mesh_peer_live(peer).await?;

                // SEC-01: exhaustive compile-time lookup; fail closed on unknown methods.
                let parsed = DaemonRpcMethod::from_method_name(method).ok_or_else(|| {
                    RpcError::new(
                        RpcError::METHOD_NOT_FOUND,
                        format!("unknown RPC method '{method}'"),
                    )
                })?;

                // Zero-trust receiver-side verification of optional cross-node CoS provenance
                // BEFORE method PEP and dispatch (`PR-08`).
                let verified_remote_cos = self
                    .extract_and_verify_mesh_cos_provenance(peer, &mut params)
                    .await?;

                let remote_cos_project_slug: Option<ProjectSlug> = verified_remote_cos
                    .as_ref()
                    .and_then(|c| parse_project_cos_scope_id(&c.identity.scope_id));
                let remote_is_global_cos = verified_remote_cos
                    .as_ref()
                    .is_some_and(|c| c.identity.scope_id.as_str() == USER_AGENT_SCOPE_ID);

                // Must-Fix #1 (`PR-08`, `[D4]`, `[D58]`, `[D68]`): for verified remote CoS callers,
                // hard-deny ALL `OwnerAdmin` methods EXCEPT the explicit CoS-permitted subset.
                if verified_remote_cos.is_some()
                    && parsed.access_class() == RpcAccessClass::OwnerAdmin
                {
                    let cos_allowed_owner_admin = matches!(
                        parsed,
                        DaemonRpcMethod::InboxTriage
                            | DaemonRpcMethod::InboxRespond
                            | DaemonRpcMethod::CosList
                            | DaemonRpcMethod::CosStatus
                            | DaemonRpcMethod::CosDigest
                            | DaemonRpcMethod::CosPrompt
                            | DaemonRpcMethod::AgentNudge
                            | DaemonRpcMethod::AgentUnstick
                            | DaemonRpcMethod::AgentSalvage
                    ) || (remote_is_global_cos
                        && parsed == DaemonRpcMethod::UserAgentStatus);
                    if !cos_allowed_owner_admin {
                        return Err(RpcError::new(
                            error_codes::INVALID_STATE,
                            format!(
                                "remote CoS caller cannot invoke owner-only method '{}' ([D4], [D58], [D68])",
                                parsed.as_method_name()
                            ),
                        ));
                    }
                }

                let auth = &peer.auth_node;
                let tier = auth.trust_tier;
                let caller_peer = &auth.peer_id;
                let peer_allowed_scope: Option<BTreeSet<ProjectSlug>> =
                    if tier == NodeTrustTier::EphemeralVm || !auth.allowed_projects.is_empty() {
                        let set: BTreeSet<ProjectSlug> =
                            auth.allowed_projects.iter().cloned().collect();
                        if set.is_empty() {
                            return Err(mesh_rpc_error(
                                MeshErrorKind::AuthDenied,
                                format!("{tier} peer '{caller_peer}' has empty allowed_projects"),
                            ));
                        }
                        Some(set)
                    } else {
                        None
                    };
                // Must-Fix #1: clamp `allowed_scope` for remote Project CoS (`cos.<slug>`) strictly
                // to `{slug}` even when the transport peer is an unscoped `OwnerDevice`.
                let allowed_scope: Option<BTreeSet<ProjectSlug>> = if let Some(ref slug) =
                    remote_cos_project_slug
                {
                    if let Some(ref peer_set) = peer_allowed_scope
                        && !peer_set.contains(slug)
                    {
                        return Err(mesh_rpc_error(
                            MeshErrorKind::AuthDenied,
                            format!(
                                "scoped peer '{caller_peer}' is not authorized for project '{slug}'"
                            ),
                        ));
                    }
                    Some(BTreeSet::from([slug.clone()]))
                } else {
                    peer_allowed_scope
                };

                let verified_cos_for_policy = verified_remote_cos.clone();
                let peer_for_scope = peer.clone();
                VERIFIED_MESH_PEER_CALLER
                    .scope(
                        Some(peer_for_scope),
                        VERIFIED_MESH_COS_CALLER.scope(verified_remote_cos, async move {
                match parsed.access_class() {
                    // SEC-03: LocalOnly hard block for ALL remote tiers.
                    RpcAccessClass::LocalOnly => Err(mesh_rpc_error(
                        MeshErrorKind::AuthDenied,
                        format!(
                            "method '{}' is local_only and cannot be invoked remotely",
                            parsed.as_method_name()
                        ),
                    )),

                    RpcAccessClass::EventStream => Err(mesh_rpc_error(
                        MeshErrorKind::AuthDenied,
                        "events.subscribe requires a full-duplex RPC stream",
                    )),

                    // SEC-05: OwnerAdmin — OwnerDevice only (plus verified remote `cos.<slug>` on
                    // DevServer strictly for `inbox.triage` gated on `inbound-policy.json`).
                    RpcAccessClass::OwnerAdmin => {
                        if tier != NodeTrustTier::OwnerDevice {
                            let dev_cos_slug = if tier == NodeTrustTier::DevServer
                                && parsed == DaemonRpcMethod::InboxTriage
                            {
                                verified_cos_for_policy
                                    .as_ref()
                                    .and_then(|c| parse_project_cos_scope_id(&c.identity.scope_id))
                            } else {
                                None
                            };
                            let Some(cos_slug) = dev_cos_slug else {
                                return Err(mesh_rpc_error(
                                    MeshErrorKind::AuthDenied,
                                    format!(
                                        "{tier} peer '{caller_peer}' is not authorized for owner_admin method '{}'",
                                        parsed.as_method_name()
                                    ),
                                ));
                            };
                            reject_remote_forwarding_params(parsed, &params)?;
                            let policy =
                                self.load_inbound_policy_config().await.map_err(|err| {
                                    mesh_rpc_error(
                                        MeshErrorKind::PolicyDenied,
                                        format!("failed to load inbound policy: {err}"),
                                    )
                                })?;
                            if policy.per_peer.get(caller_peer) == Some(&InboundPolicyMode::Off) {
                                return Err(mesh_rpc_error(
                                    MeshErrorKind::PolicyDenied,
                                    format!(
                                        "dev_server peer '{caller_peer}' is set to 'off' in inbound-policy.json"
                                    ),
                                ));
                            }
                            evaluate_dev_server_inbound_policy(&policy, caller_peer, &cos_slug)?;
                            return self
                                .dispatch_parsed_rpc_method(caller, parsed, params, None, None)
                                .await;
                        }

                        // SEC-10: remote `mesh.gateway.snapshot` MUST NOT fan out remotely.
                        if parsed == DaemonRpcMethod::MeshGatewaySnapshot {
                            force_bool_param(&mut params, "refresh_remote", false)?;
                        }

                        // SEC-10: remote inbox/triage actions MUST execute strictly locally on the
                        // receiving node (zero multi-hop `A -> B -> C` bounce via peer_id/node/ssh_host).
                        if matches!(
                            parsed,
                            DaemonRpcMethod::InboxRespond
                                | DaemonRpcMethod::InboxTriage
                                | DaemonRpcMethod::InboxApprove
                                | DaemonRpcMethod::InboxDeny
                                | DaemonRpcMethod::CardTriage
                        ) {
                            reject_remote_forwarding_params(parsed, &params)?;
                        }

                        if let Some(ref allowed) = allowed_scope {
                            self.enforce_scoped_owner_admin(parsed, &params, allowed)
                                .await?;
                        }

                        self.dispatch_parsed_rpc_method(caller, parsed, params, None, None)
                            .await
                    }

                    // SEC-05 / SEC-10 / SEC-11: ProjectMutate
                    RpcAccessClass::ProjectMutate => {
                        if tier == NodeTrustTier::EphemeralVm {
                            return Err(mesh_rpc_error(
                                MeshErrorKind::AuthDenied,
                                format!(
                                    "ephemeral_vm peer '{caller_peer}' is denied project_mutate method '{}'",
                                    parsed.as_method_name()
                                ),
                            ));
                        }

                        // Special case: `agent.spawn` with `kind == "user_agent"` is OwnerAdmin!
                        if parsed == DaemonRpcMethod::AgentSpawn
                            && params.get("kind").and_then(Value::as_str) == Some("user_agent")
                        {
                            if verified_cos_for_policy.is_some()
                                || tier != NodeTrustTier::OwnerDevice
                                || allowed_scope.is_some()
                            {
                                return Err(mesh_rpc_error(
                                    MeshErrorKind::AuthDenied,
                                    format!(
                                        "{tier} peer '{caller_peer}' is not authorized to spawn user_agent"
                                    ),
                                ));
                            }
                            return self
                                .dispatch_parsed_rpc_method(caller, parsed, params, None, None)
                                .await;
                        }

                        // SEC-10: remote `card.triage` MUST NOT forward to another peer.
                        if parsed == DaemonRpcMethod::CardTriage {
                            reject_remote_forwarding_params(parsed, &params)?;
                        }

                        // Special case: `card.triage` without `swarm_id` or `scope_id` routes to inbox triage (OwnerAdmin)!
                        if parsed == DaemonRpcMethod::CardTriage
                            && params.get("swarm_id").and_then(Value::as_str).is_none()
                            && params.get("scope_id").and_then(Value::as_str).is_none()
                        {
                            if tier != NodeTrustTier::OwnerDevice {
                                let dev_cos_slug = if tier == NodeTrustTier::DevServer {
                                    verified_cos_for_policy.as_ref().and_then(|c| {
                                        parse_project_cos_scope_id(&c.identity.scope_id)
                                    })
                                } else {
                                    None
                                };
                                let Some(cos_slug) = dev_cos_slug else {
                                    return Err(mesh_rpc_error(
                                        MeshErrorKind::AuthDenied,
                                        format!(
                                            "{tier} peer '{caller_peer}' is not authorized for inbox triage"
                                        ),
                                    ));
                                };
                                let policy =
                                    self.load_inbound_policy_config().await.map_err(|err| {
                                        mesh_rpc_error(
                                            MeshErrorKind::PolicyDenied,
                                            format!("failed to load inbound policy: {err}"),
                                        )
                                    })?;
                                if policy.per_peer.get(caller_peer) == Some(&InboundPolicyMode::Off)
                                {
                                    return Err(mesh_rpc_error(
                                        MeshErrorKind::PolicyDenied,
                                        format!(
                                            "dev_server peer '{caller_peer}' is set to 'off' in inbound-policy.json"
                                        ),
                                    ));
                                }
                                evaluate_dev_server_inbound_policy(
                                    &policy,
                                    caller_peer,
                                    &cos_slug,
                                )?;
                                return self
                                    .dispatch_parsed_rpc_method(caller, parsed, params, None, None)
                                    .await;
                            }
                            if let Some(ref allowed) = allowed_scope {
                                self.enforce_scoped_owner_admin(
                                    DaemonRpcMethod::InboxTriage,
                                    &params,
                                    allowed,
                                )
                                .await?;
                            }
                            return self
                                .dispatch_parsed_rpc_method(caller, parsed, params, None, None)
                                .await;
                        }

                        let mut transfer_project: Option<ProjectSlug> = None;

                        match tier {
                            NodeTrustTier::OwnerDevice => {
                                // SEC-10: forbid `A -> B -> A` loop on remote `swarm.add`.
                                if matches!(
                                    parsed,
                                    DaemonRpcMethod::SwarmAdd | DaemonRpcMethod::AgentSpawn
                                ) {
                                    self.enforce_owner_swarm_add_anti_loop(caller_peer, &params)
                                        .await?;
                                }

                                if let Some(ref allowed) = allowed_scope {
                                    let proj = self
                                        .resolve_and_check_mutate_project(
                                            caller_peer,
                                            tier,
                                            parsed,
                                            &params,
                                            Some(allowed),
                                        )
                                        .await?;
                                    transfer_project = Some(proj);
                                } else {
                                    // Unscoped OwnerDevice: still enforce transfer ownership (SEC-11)
                                    // and record project when inferable.
                                    if matches!(
                                        parsed,
                                        DaemonRpcMethod::TransferChunk
                                            | DaemonRpcMethod::TransferAbort
                                    ) {
                                        self.check_transfer_owner(caller_peer, &params).await?;
                                    } else if parsed == DaemonRpcMethod::ArtifactPutChunk {
                                        let _ = self
                                            .check_artifact_upload_owner(
                                                caller_peer,
                                                tier,
                                                &params,
                                                false,
                                            )
                                            .await?;
                                    } else if parsed == DaemonRpcMethod::TransferBegin
                                        && let Some(ws) =
                                            params.get("workspace").and_then(Value::as_str)
                                    {
                                        transfer_project = self
                                            .resolve_project_for_canonical_path(ws, None)
                                            .await
                                            .ok()
                                            .map(|(slug, _)| slug);
                                    }
                                }
                            }
                            NodeTrustTier::DevServer => {
                                // Step 1: check `per_peer[caller] == Off` early.
                                let policy =
                                    self.load_inbound_policy_config().await.map_err(|err| {
                                        mesh_rpc_error(
                                            MeshErrorKind::PolicyDenied,
                                            format!("failed to load inbound policy: {err}"),
                                        )
                                    })?;
                                if policy.per_peer.get(caller_peer) == Some(&InboundPolicyMode::Off)
                                {
                                    return Err(mesh_rpc_error(
                                        MeshErrorKind::PolicyDenied,
                                        format!(
                                            "dev_server peer '{caller_peer}' is set to 'off' in inbound-policy.json"
                                        ),
                                    ));
                                }

                                // Step 2 (SEC-10): DevServer MUST NOT chain remote worker placement.
                                if matches!(
                                    parsed,
                                    DaemonRpcMethod::SwarmAdd | DaemonRpcMethod::AgentSpawn
                                ) && (params.get("node").is_some_and(|v| !v.is_null())
                                    || params.get("pinned_node").is_some_and(|v| !v.is_null())
                                    || params.get("node_selector").is_some_and(|v| !v.is_null()))
                                {
                                    return Err(mesh_rpc_error(
                                        MeshErrorKind::AuthDenied,
                                        "dev_server peers are forbidden from invoking remote swarm.add or agent.spawn with 'node', 'pinned_node', or 'node_selector'",
                                    ));
                                }

                                // Step 3: resolve target project (enforcing canonical path
                                // containment, UserAgent isolation, transfer peer ownership, and
                                // `allowed_projects` if set).
                                let target_project = self
                                    .resolve_and_check_mutate_project(
                                        caller_peer,
                                        tier,
                                        parsed,
                                        &params,
                                        allowed_scope.as_ref(),
                                    )
                                    .await?;

                                // Step 4 ([D68]): evaluate receiver-side `inbound-policy.json`.
                                // For `swarm.add` and `swarm.kill`, `Ask` is admitted into the
                                // handler so `InboundPolicyEngine` can enqueue a durable
                                // `ApprovalRecord` and return `{status: "pending_approval"}`
                                // fail-closed (`[D68]`, `[D70]`, `PR-08`).
                                let allow_ask_queue = matches!(
                                    parsed,
                                    DaemonRpcMethod::SwarmAdd | DaemonRpcMethod::SwarmKill
                                );
                                evaluate_dev_server_inbound_policy_for_rpc(
                                    &policy,
                                    caller_peer,
                                    &target_project,
                                    allow_ask_queue,
                                )?;

                                transfer_project = Some(target_project);
                            }
                            NodeTrustTier::EphemeralVm => unreachable!("checked above"),
                        }

                        // Must-Fix #1: enforce Single-Voice + Sealed containment for remote Global
                        // CoS (`user-agent`) across ALL `ProjectMutate` methods (including
                        // `session.*`, `task.*`, `schedule.*`, `artifact.*`, `transfer.*`).
                        if remote_is_global_cos
                            && let Some(ref cos) = verified_cos_for_policy
                        {
                            let target_proj = if let Some(ref p) = transfer_project {
                                Some(p.clone())
                            } else {
                                self.resolve_and_check_mutate_project(
                                    caller_peer,
                                    tier,
                                    parsed,
                                    &params,
                                    None,
                                )
                                .await
                                .ok()
                            };
                            self.enforce_single_voice_and_project_boundary(
                                &crate::state::CallerKind::Agent(cos.identity.clone()),
                                target_proj.as_ref(),
                                true,
                                parsed.as_method_name(),
                                Some("resource not found"),
                            )
                            .await?;
                        }

                        self.dispatch_parsed_rpc_method(
                            caller,
                            parsed,
                            params,
                            Some(caller_peer.clone()),
                            transfer_project,
                        )
                        .await
                    }

                    // SEC-06: NodeRead
                    RpcAccessClass::NodeRead => {
                        if tier == NodeTrustTier::EphemeralVm {
                            return Err(mesh_rpc_error(
                                MeshErrorKind::AuthDenied,
                                format!(
                                    "ephemeral_vm peer '{caller_peer}' is denied node_read method '{}'",
                                    parsed.as_method_name()
                                ),
                            ));
                        }
                        if tier == NodeTrustTier::DevServer {
                            self.enforce_dev_server_not_off(caller_peer).await?;
                        }
                        if remote_cos_project_slug.is_some()
                            && parsed != DaemonRpcMethod::DaemonPing
                        {
                            return Err(RpcError::new(
                                error_codes::INVALID_STATE,
                                format!(
                                    "remote project CoS cannot invoke unscoped node_read method '{}' ([D58])",
                                    parsed.as_method_name()
                                ),
                            ));
                        }
                        if remote_is_global_cos
                            && matches!(
                                parsed,
                                DaemonRpcMethod::SessionList
                                    | DaemonRpcMethod::TaskList
                                    | DaemonRpcMethod::ScheduleList
                                    | DaemonRpcMethod::MeshNodeSummary
                                    | DaemonRpcMethod::PolicyGet
                            )
                        {
                            return Err(RpcError::new(
                                error_codes::INVALID_STATE,
                                format!(
                                    "remote Global CoS cannot invoke node_read method '{}' (PR-08 Sealed isolation)",
                                    parsed.as_method_name()
                                ),
                            ));
                        }
                        if allowed_scope.is_some() && parsed != DaemonRpcMethod::DaemonPing {
                            return Err(mesh_rpc_error(
                                MeshErrorKind::AuthDenied,
                                format!(
                                    "scoped {tier} peer '{caller_peer}' is denied unscoped node_read method '{}'",
                                    parsed.as_method_name()
                                ),
                            ));
                        }

                        let mut value = self
                            .dispatch_parsed_rpc_method(caller, parsed, params, None, None)
                            .await?;

                        // SEC-11: Redact pinned UserAgent session from `session.list` &
                        // `mesh.node.summary` for non-OwnerDevice callers.
                        if tier != NodeTrustTier::OwnerDevice {
                            self.redact_user_agent_from_node_read(parsed, &mut value)
                                .await;
                        }
                        Ok(value)
                    }

                    // SEC-06 / SEC-10 / SEC-11: ScopedRead
                    RpcAccessClass::ScopedRead => {
                        if tier == NodeTrustTier::DevServer {
                            self.enforce_dev_server_not_off(caller_peer).await?;
                        }

                        // SEC-10: remote `inbox.list` MUST be strictly local-only (zero fan-out).
                        let effective_local_inbox = parsed == DaemonRpcMethod::InboxList;
                        if effective_local_inbox {
                            force_bool_param(&mut params, "include_remote", false)?;
                        }

                        // SEC-10: remote artifact reads MUST NOT bounce to a 3rd peer via `origin_peer`.
                        if matches!(
                            parsed,
                            DaemonRpcMethod::ArtifactStat
                                | DaemonRpcMethod::ArtifactGet
                                | DaemonRpcMethod::ArtifactRead
                        ) && params.get("origin_peer").is_some_and(|v| !v.is_null())
                        {
                            return Err(mesh_rpc_error(
                                MeshErrorKind::ProxyHopLimit,
                                format!(
                                    "remote '{}' cannot specify 'origin_peer' (SEC-10 hop_count == 0)",
                                    parsed.as_method_name()
                                ),
                            ));
                        }

                        // Spec §5.2: Per-peer-tier live workspace `file.{stat,read,diff}` policy.
                        if matches!(
                            parsed,
                            DaemonRpcMethod::FileStat
                                | DaemonRpcMethod::FileRead
                                | DaemonRpcMethod::FileDiff
                        ) {
                            match tier {
                                NodeTrustTier::EphemeralVm => {
                                    return Err(mesh_rpc_error(
                                        MeshErrorKind::AuthDenied,
                                        format!(
                                            "ephemeral_vm peer '{caller_peer}' is hard-denied live workspace method '{}'",
                                            parsed.as_method_name()
                                        ),
                                    ));
                                }
                                NodeTrustTier::DevServer => {
                                    let target_project = self
                                        .require_file_root_project_param(
                                            &params,
                                            tier,
                                            allowed_scope.as_ref(),
                                        )
                                        .await?;
                                    let policy =
                                        self.load_inbound_policy_config().await.map_err(|err| {
                                            mesh_rpc_error(
                                                MeshErrorKind::PolicyDenied,
                                                format!("failed to load inbound policy: {err}"),
                                            )
                                        })?;
                                    evaluate_dev_server_inbound_policy(
                                        &policy,
                                        caller_peer,
                                        &target_project,
                                    )?;
                                }
                                NodeTrustTier::OwnerDevice => {}
                            }
                        }

                        // SEC-04 / SEC-06: MCP read restrictions.
                        if matches!(
                            parsed,
                            DaemonRpcMethod::McpServers | DaemonRpcMethod::McpTools
                        ) {
                            if tier == NodeTrustTier::EphemeralVm {
                                return Err(mesh_rpc_error(
                                    MeshErrorKind::AuthDenied,
                                    format!(
                                        "ephemeral_vm peer '{caller_peer}' is denied '{}'",
                                        parsed.as_method_name()
                                    ),
                                ));
                            }
                            if let Some(ref allowed) = allowed_scope {
                                let ws = params
                                    .get("workspace_path")
                                    .and_then(Value::as_str)
                                    .ok_or_else(|| {
                                        mesh_rpc_error(
                                            MeshErrorKind::AuthDenied,
                                            format!(
                                                "{} requires canonical 'workspace_path' inside an allowed project for scoped {tier} peer",
                                                parsed.as_method_name()
                                            ),
                                        )
                                    })?;
                                let _ = self
                                    .resolve_project_for_canonical_path(ws, Some(allowed))
                                    .await?;
                            }
                        }

                        // SEC-06 / SEC-11: Deny DevServer, EphemeralVm, AND remote Project CoS
                        // (`cos.<slug>`) from reading pinned UserAgent sessions even on OwnerDevice.
                        let deny_user_agent_reads =
                            tier != NodeTrustTier::OwnerDevice || remote_cos_project_slug.is_some();
                        if deny_user_agent_reads {
                            self.enforce_non_user_agent_read(parsed, &params).await?;
                        }

                        // Must-Fix #1: enforce Sealed project boundary for remote Global CoS
                        // (`user-agent`) across ALL `ScopedRead` methods (`session.*`, `task.*`,
                        // `schedule.*`, `file.*`, `artifact.*`, `mcp.*`, `telemetry.*`, etc.).
                        if remote_is_global_cos
                            && let Some(ref cos) = verified_cos_for_policy
                        {
                            let target_proj = self
                                .infer_scoped_read_target_project(parsed, &params)
                                .await;
                            self.enforce_single_voice_and_project_boundary(
                                &crate::state::CallerKind::Agent(cos.identity.clone()),
                                target_proj.as_ref(),
                                false,
                                parsed.as_method_name(),
                                Some("resource not found"),
                            )
                            .await?;
                        }

                        if let Some(ref allowed) = allowed_scope {
                            self.enforce_scoped_read_precheck(tier, parsed, &params, allowed)
                                .await?;
                        }

                        let mut value = if effective_local_inbox {
                            Box::pin(self.rpc_inbox_list_local(params)).await?
                        } else {
                            self.dispatch_parsed_rpc_method(caller, parsed, params, None, None)
                                .await?
                        };

                        if deny_user_agent_reads {
                            self.enforce_non_user_agent_scoped_read_result(
                                parsed,
                                &value,
                                verified_cos_for_policy.as_ref(),
                            )
                            .await?;
                            self.redact_user_agent_from_scoped_read(parsed, &mut value)
                                .await;
                        }
                        if remote_is_global_cos {
                            self.redact_sealed_projects_from_scoped_read(parsed, &mut value)
                                .await;
                        }
                        if let Some(ref allowed) = allowed_scope {
                            self.filter_scoped_read_result(parsed, &mut value, allowed)
                                .await;
                        }
                        Ok(value)
                    }
                }
                    }),
                    )
                    .await
            }
        }
    }

    /// Resolve target project from `self.agent_tree` for canonical ADR 0028 `agent.*` RPCs,
    /// enforcing uniform anti-oracle `NOT_FOUND` on `Sealed` nodes and `authorize_agent_access`
    /// fail-closed (`[D58]`, `[D86]`, `PR-08`, ADR 0028).
    async fn resolve_agent_tree_target_project(
        &self,
        raw_target: &str,
        tier: NodeTrustTier,
        allowed: Option<&BTreeSet<ProjectSlug>>,
        is_mutating: bool,
    ) -> Result<ProjectSlug, RpcError> {
        let _ = self.sync_agent_tree_snapshot().await;
        let peer_id = current_verified_mesh_peer()
            .map(|p| p.auth_node.peer_id)
            .unwrap_or_else(|| PeerId::from("remote-peer"));
        let remote_cos = current_verified_mesh_cos_caller();

        // Clamp trust tier & allowed_projects when verified remote CoS provenance is present:
        // a remote CoS MUST NEVER escalate to `OwnerDevice` bypass over `Sealed` / `single_voice`!
        let mut effective_tier = tier;
        let mut allowed_projects = allowed.cloned().unwrap_or_default();
        if let Some(ref rcos) = remote_cos {
            if effective_tier == NodeTrustTier::OwnerDevice {
                effective_tier = NodeTrustTier::DevServer;
            }
            if let Some(cos_slug) = parse_project_cos_scope_id(&rcos.identity.scope_id) {
                if !allowed_projects.is_empty() && !allowed_projects.contains(&cos_slug) {
                    return Err(mesh_rpc_error(
                        MeshErrorKind::AuthDenied,
                        format!(
                            "remote project CoS '{cos_slug}' is outside peer allowed_projects [D58]"
                        ),
                    ));
                }
                allowed_projects = BTreeSet::from([cos_slug]);
            }
        }

        let mesh_caller = epsilon_core::AgentAccessCaller::MeshPeer {
            peer_id,
            trust_tier: effective_tier,
            allowed_projects,
        };
        let tree = self.agent_tree.lock().await;
        let remote_agent_caller = remote_cos.as_ref().and_then(|rcos| {
            tree.get(&rcos.identity.scope_id)
                .map(|n| epsilon_core::AgentAccessCaller::Agent {
                    agent_id: n.id.clone(),
                })
        });
        let target_id = tree
            .resolve_path(raw_target, None, |node| {
                epsilon_core::is_agent_visible_to(&mesh_caller, node, &tree)
                    && remote_agent_caller
                        .as_ref()
                        .is_none_or(|ac| epsilon_core::is_agent_visible_to(ac, node, &tree))
            })
            .map_err(|err| match err {
                CoreError::NotFound(msg) => RpcError::new(error_codes::NOT_FOUND, msg),
                other => map_core_err(other),
            })?;
        let node = tree.get(&target_id).ok_or_else(|| {
            RpcError::new(
                error_codes::NOT_FOUND,
                format!("agent not found: '{raw_target}'"),
            )
        })?;
        epsilon_core::authorize_agent_access(&mesh_caller, node, is_mutating, &tree).map_err(
            |err| match err {
                CoreError::NotFound(msg) => RpcError::new(error_codes::NOT_FOUND, msg),
                other => mesh_rpc_error(MeshErrorKind::AuthDenied, other.to_string()),
            },
        )?;
        if let Some(ref ac) = remote_agent_caller {
            epsilon_core::authorize_agent_access(ac, node, is_mutating, &tree).map_err(|err| {
                match err {
                    CoreError::NotFound(msg) => RpcError::new(error_codes::NOT_FOUND, msg),
                    other => mesh_rpc_error(MeshErrorKind::AuthDenied, other.to_string()),
                }
            })?;
        } else if is_mutating
            && remote_cos
                .as_ref()
                .is_some_and(|rcos| rcos.identity.scope_id.as_str() == USER_AGENT_SCOPE_ID)
            && let Some(ref proj) = node.project
        {
            // Enforce single_voice even when Root CoS is not materialized locally in `tree`.
            let blocked_by_sv = tree.iter().any(|(sv_id, sv_node)| {
                sv_node.single_voice
                    && sv_node.enabled
                    && sv_node.project.as_ref() == Some(proj)
                    && sv_id != &node.id
            });
            if blocked_by_sv {
                return Err(mesh_rpc_error(
                    MeshErrorKind::AuthDenied,
                    format!(
                        "remote global CoS cannot directly mutate project '{proj}' past single_voice boundary"
                    ),
                ));
            }
        }
        node.project.clone().ok_or_else(|| {
            mesh_rpc_error(
                MeshErrorKind::AuthDenied,
                format!("{tier} peer is not authorized for unscoped agent '{target_id}'"),
            )
        })
    }

    /// Zero-trust receiver-side verification of optional `"_mesh_cos_provenance"` on an
    /// authenticated mTLS `/epsilon/rpc/1` peer request (`PR-08`, `[D58]`, `[D68]`).
    async fn extract_and_verify_mesh_cos_provenance(
        &self,
        peer: &VerifiedMeshPeer,
        params: &mut Value,
    ) -> Result<Option<VerifiedRemoteCosCaller>, RpcError> {
        let Some(map) = params.as_object_mut() else {
            return Ok(None);
        };
        let Some(raw_prov) = map.remove(MESH_COS_PROVENANCE_PARAM_KEY) else {
            return Ok(None);
        };
        if raw_prov.is_null() {
            return Err(RpcError::new(
                error_codes::INVALID_STATE,
                format!("'{MESH_COS_PROVENANCE_PARAM_KEY}' must not be null (PR-08 fail-closed)"),
            ));
        }
        if map.get("caller_token").is_some_and(|v| !v.is_null()) {
            return Err(RpcError::new(
                error_codes::INVALID_STATE,
                format!(
                    "cannot supply both '{MESH_COS_PROVENANCE_PARAM_KEY}' and 'caller_token' (PR-08 fail-closed)"
                ),
            ));
        }

        let prov: MeshCosCallerProvenance = serde_json::from_value(raw_prov).map_err(|err| {
            RpcError::new(
                error_codes::INVALID_STATE,
                format!("invalid '{MESH_COS_PROVENANCE_PARAM_KEY}': {err}"),
            )
        })?;

        let auth = &peer.auth_node;
        if auth.trust_tier == NodeTrustTier::EphemeralVm {
            return Err(RpcError::new(
                error_codes::INVALID_STATE,
                format!(
                    "ephemeral_vm peer '{}' cannot present cross-node CoS provenance",
                    auth.peer_id
                ),
            ));
        }
        if prov.home_peer_id != auth.peer_id {
            return Err(RpcError::new(
                error_codes::INVALID_STATE,
                format!(
                    "mesh CoS provenance home_peer_id '{}' does not match verified mTLS peer '{}'",
                    prov.home_peer_id, auth.peer_id
                ),
            ));
        }

        let (project_slug, expected_member, expected_role) =
            if prov.cos_id.as_str() == USER_AGENT_SCOPE_ID {
                (
                    None,
                    "chief-of-staff".to_owned(),
                    "chief-of-staff".to_owned(),
                )
            } else if let Some(slug) = parse_project_cos_scope_id(&prov.cos_id) {
                let member = format!("cos/{slug}");
                (Some(slug), member, "project-cos".to_owned())
            } else {
                return Err(RpcError::new(
                    error_codes::INVALID_STATE,
                    format!(
                        "invalid cos_id '{}' in '{MESH_COS_PROVENANCE_PARAM_KEY}'",
                        prov.cos_id
                    ),
                ));
            };

        if prov.member_name != expected_member || prov.role_or_skill != expected_role {
            return Err(RpcError::new(
                error_codes::INVALID_STATE,
                format!(
                    "mesh CoS provenance for '{}' has non-canonical member/role ('{}'/'{}', expected '{expected_member}'/'{expected_role}')",
                    prov.cos_id, prov.member_name, prov.role_or_skill
                ),
            ));
        }

        // Peer `allowed_projects` scope check: scoped peers cannot assert unscoped Global CoS
        // provenance or out-of-scope Project CoS provenance.
        if !auth.allowed_projects.is_empty() {
            match project_slug.as_ref() {
                None => {
                    return Err(RpcError::new(
                        error_codes::INVALID_STATE,
                        format!(
                            "scoped peer '{}' cannot assert unscoped Global CoS provenance",
                            auth.peer_id
                        ),
                    ));
                }
                Some(slug) if !auth.allowed_projects.contains(slug) => {
                    return Err(RpcError::new(
                        error_codes::INVALID_STATE,
                        format!(
                            "scoped peer '{}' is not authorized for project CoS 'cos.{slug}'",
                            auth.peer_id
                        ),
                    ));
                }
                Some(_) => {}
            }
        }

        // Authoritative local `CosRecord` check on receiver.
        // Must-Fix #3.2 (anti-oracle): return a single opaque error message for unregistered,
        // disabled, wrong-home, wrong-epoch, wrong-session, or tier-ineligible CoS records so
        // remote peers cannot probe `cos.<slug>` existence or pinned `PeerId`s.
        let opaque_reject =
            || RpcError::new(error_codes::INVALID_STATE, "mesh CoS provenance rejected");

        let record = self
            .cos_registry()
            .lock()
            .await
            .get(&prov.cos_id)
            .await
            .map_err(map_core_err)?
            .ok_or_else(opaque_reject)?;

        if !record.enabled {
            return Err(opaque_reject());
        }

        let UserAgentPlacement::Pinned { ref server_id } = record.placement;
        if server_id != auth.peer_id.as_str() {
            return Err(opaque_reject());
        }

        if prov.epoch != record.epoch {
            return Err(opaque_reject());
        }

        if prov.session_id != record.session_id {
            return Err(opaque_reject());
        }

        // Sealed / OwnerDevicesOnly trust-tier requirement.
        let project_is_sealed = match project_slug.as_ref() {
            Some(slug) => self.is_project_sealed(slug).await,
            None => false,
        };
        if (record.boundary == CosBoundaryPolicy::Sealed
            || record.replication_scope == ReplicationScope::OwnerDevicesOnly
            || project_is_sealed)
            && auth.trust_tier != NodeTrustTier::OwnerDevice
        {
            return Err(opaque_reject());
        }

        // Delegation chain structural validation.
        if let Some(ref hops) = prov.delegation_chain {
            let chain = DelegationChain::from_hops(hops.clone()).map_err(|err| {
                RpcError::new(
                    error_codes::INVALID_STATE,
                    format!("invalid delegation_chain in '{MESH_COS_PROVENANCE_PARAM_KEY}': {err}"),
                )
            })?;
            DelegationChain::validate_for_sender(&prov.member_name, &chain.to_canonical_string())
                .map_err(|err| {
                RpcError::new(
                    error_codes::INVALID_STATE,
                    format!(
                        "invalid delegation_chain for '{}' in '{MESH_COS_PROVENANCE_PARAM_KEY}': {err}",
                        prov.member_name
                    ),
                )
            })?;
        }

        Ok(Some(VerifiedRemoteCosCaller {
            identity: CallerIdentity {
                session_id: prov.session_id,
                scope_id: prov.cos_id,
                swarm_id: None,
                member_name: Some(prov.member_name),
                role_or_skill: prov.role_or_skill,
            },
            delegation_chain: prov.delegation_chain,
        }))
    }

    /// Authorize an incoming `events.subscribe` scope for `caller` (`SEC-04`, `SEC-06`, `SEC-07`,
    /// `SEC-11`).
    pub async fn authorize_event_subscription(
        &self,
        caller: &RpcCallerContext,
        scope: &EventScope,
    ) -> Result<EventFilterPolicy, RpcError> {
        let RpcCallerContext::MeshPeer(peer) = caller else {
            return Ok(EventFilterPolicy {
                redact_user_agent_and_approvals: false,
            });
        };

        self.verify_mesh_peer_live(peer).await?;

        let auth = &peer.auth_node;
        let tier = auth.trust_tier;
        let caller_peer = &auth.peer_id;

        if tier == NodeTrustTier::DevServer {
            self.enforce_dev_server_not_off(caller_peer).await?;
        }

        let allowed_scope: Option<BTreeSet<ProjectSlug>> =
            if tier == NodeTrustTier::EphemeralVm || !auth.allowed_projects.is_empty() {
                Some(auth.allowed_projects.iter().cloned().collect())
            } else {
                None
            };

        match scope {
            EventScope::Global => {
                if tier == NodeTrustTier::EphemeralVm || allowed_scope.is_some() {
                    return Err(mesh_rpc_error(
                        MeshErrorKind::AuthDenied,
                        format!(
                            "{tier} peer '{caller_peer}' with scoped certificate is denied EventScope::Global"
                        ),
                    ));
                }
                Ok(EventFilterPolicy {
                    redact_user_agent_and_approvals: tier != NodeTrustTier::OwnerDevice,
                })
            }
            EventScope::Swarm(swarm_id) => {
                validate_id_slug("swarm_id", swarm_id.as_str())?;
                if let Some(ref allowed) = allowed_scope {
                    match self.swarm_project_for(swarm_id).await {
                        Some(slug) if allowed.contains(&slug) => {}
                        _ => {
                            return Err(mesh_rpc_error(
                                MeshErrorKind::AuthDenied,
                                format!(
                                    "{tier} peer '{caller_peer}' is not authorized to subscribe to swarm '{swarm_id}'"
                                ),
                            ));
                        }
                    }
                }
                Ok(EventFilterPolicy {
                    redact_user_agent_and_approvals: tier != NodeTrustTier::OwnerDevice,
                })
            }
            EventScope::Session(session_id) => {
                validate_id_slug("session_id", session_id.as_str())?;
                if tier != NodeTrustTier::OwnerDevice
                    && self.is_user_agent_session(session_id).await
                {
                    return Err(mesh_rpc_error(
                        MeshErrorKind::AuthDenied,
                        format!(
                            "{tier} peer '{caller_peer}' is not authorized to subscribe to UserAgent session '{session_id}'"
                        ),
                    ));
                }
                if let Some(ref allowed) = allowed_scope
                    && !self
                        .is_session_in_allowed_projects(session_id, allowed)
                        .await
                {
                    return Err(mesh_rpc_error(
                        MeshErrorKind::AuthDenied,
                        format!(
                            "{tier} peer '{caller_peer}' is not authorized to subscribe to session '{session_id}'"
                        ),
                    ));
                }
                Ok(EventFilterPolicy {
                    redact_user_agent_and_approvals: tier != NodeTrustTier::OwnerDevice,
                })
            }
            EventScope::Scope(scope_id) => {
                if tier != NodeTrustTier::OwnerDevice && self.is_user_agent_scope(scope_id).await {
                    return Err(mesh_rpc_error(
                        MeshErrorKind::AuthDenied,
                        format!(
                            "{tier} peer '{caller_peer}' is not authorized to subscribe to UserAgent scope '{scope_id}' (SEC-11)"
                        ),
                    ));
                }
                if let Some(ref allowed) = allowed_scope {
                    let authorized = self
                        .scope_project_for(scope_id)
                        .await
                        .is_some_and(|slug| allowed.contains(&slug));
                    if !authorized {
                        return Err(mesh_rpc_error(
                            MeshErrorKind::AuthDenied,
                            format!(
                                "{tier} peer '{caller_peer}' is not authorized to subscribe to scope '{scope_id}'"
                            ),
                        ));
                    }
                }
                Ok(EventFilterPolicy {
                    redact_user_agent_and_approvals: tier != NodeTrustTier::OwnerDevice,
                })
            }
        }
    }

    /// Return `true` iff `env` may be forwarded to a subscriber governed by `policy` (`SEC-11`).
    pub async fn should_forward_event(
        &self,
        policy: &EventFilterPolicy,
        env: &EventEnvelope,
    ) -> bool {
        if !policy.redact_user_agent_and_approvals {
            return true;
        }
        if let DaemonEvent::BoardPosted { message } = &env.event
            && (is_cos_agent_id(&message.from)
                || message.body.contains("\"approval_id\"")
                || message.body.contains("approval_request"))
        {
            return false;
        }
        if let EventScope::Scope(ref sc) = env.scope
            && self.is_user_agent_scope(sc).await
        {
            return false;
        }
        if let DaemonEvent::CardUpserted { scope_id, card, .. } = &env.event
            && (self.is_user_agent_scope(scope_id).await
                || is_cos_agent_id(&card.from)
                || matches!(card.kind, CardKind::Approval { .. }))
        {
            return false;
        }
        let cos_sids = self.all_cos_session_ids().await;
        if let EventScope::Session(ref sid) = env.scope
            && cos_sids.contains(sid)
        {
            return false;
        }
        if event_session_id(&env.event).is_some_and(|sid| cos_sids.contains(sid)) {
            return false;
        }
        true
    }

    /// Redact ALL Chief of Staff (`user-agent` + `cos.<slug>`) session/task/schedule entries from
    /// a `SnapshotCatchUp` payload for non-`OwnerDevice` subscribers (`SEC-11`).
    pub async fn filter_catch_up_snapshot(&self, policy: &EventFilterPolicy, snapshot: &mut Value) {
        if !policy.redact_user_agent_and_approvals {
            return;
        }
        let cos_sids = self.all_cos_session_ids().await;
        for key in ["sessions", "tasks", "schedules"] {
            if let Some(arr) = snapshot.get_mut(key).and_then(Value::as_array_mut) {
                arr.retain(|item| {
                    let is_cos_sid = item
                        .get("session_id")
                        .and_then(Value::as_str)
                        .is_some_and(|s| cos_sids.contains(&SessionId::from(s)));
                    let is_cos_agent = item
                        .get("agent_name")
                        .and_then(Value::as_str)
                        .is_some_and(is_cos_agent_id);
                    !is_cos_sid && !is_cos_agent
                });
            }
        }
    }

    // -------------------------------------------------------------------------
    // Internal Authz Helpers
    // -------------------------------------------------------------------------

    async fn enforce_dev_server_not_off(&self, caller_peer: &PeerId) -> Result<(), RpcError> {
        let policy = self.load_inbound_policy_config().await.map_err(|err| {
            mesh_rpc_error(
                MeshErrorKind::PolicyDenied,
                format!("failed to load inbound policy: {err}"),
            )
        })?;
        if policy.per_peer.get(caller_peer) == Some(&InboundPolicyMode::Off) {
            return Err(mesh_rpc_error(
                MeshErrorKind::PolicyDenied,
                format!("dev_server peer '{caller_peer}' is set to 'off' in inbound-policy.json"),
            ));
        }
        Ok(())
    }

    #[cfg(test)]
    pub(crate) async fn user_agent_session_id(&self) -> Option<SessionId> {
        self.cos_registry()
            .lock()
            .await
            .mesh_cos()
            .status()
            .await
            .ok()
            .flatten()
            .map(|ua| ua.session_id)
    }

    /// Return `true` iff `session_id` belongs to ANY Chief of Staff instance (`user-agent` or
    /// `cos.<slug>`, `SEC-11`).
    pub(crate) async fn is_user_agent_session(&self, session_id: &SessionId) -> bool {
        self.all_cos_session_ids().await.contains(session_id)
    }

    async fn enforce_owner_swarm_add_anti_loop(
        &self,
        caller_peer: &PeerId,
        params: &Value,
    ) -> Result<(), RpcError> {
        let node = match params.get("node") {
            None | Some(Value::Null) => None,
            Some(Value::String(s)) => Some(s.as_str()),
            Some(_) => {
                return Err(RpcError::new(
                    RpcError::INVALID_PARAMS,
                    "swarm.add 'node' must be a string",
                ));
            }
        };
        let pinned_node = match params.get("pinned_node") {
            None | Some(Value::Null) => None,
            Some(Value::String(s)) => Some(s.as_str()),
            Some(_) => {
                return Err(RpcError::new(
                    RpcError::INVALID_PARAMS,
                    "agent.spawn 'pinned_node' must be a string",
                ));
            }
        };
        let node_selector = match params.get("node_selector") {
            None | Some(Value::Null) => None,
            Some(Value::String(s)) => Some(s.as_str()),
            Some(_) => {
                return Err(RpcError::new(
                    RpcError::INVALID_PARAMS,
                    "swarm.add 'node_selector' must be a string",
                ));
            }
        };
        if node.is_none() && pinned_node.is_none() && node_selector.is_none() {
            return Ok(());
        }

        let peer_store = if node.is_some() || pinned_node.is_some() {
            self.load_persisted_peer_store().await.ok().flatten()
        } else {
            None
        };

        for (field, raw_target) in [("node", node), ("pinned_node", pinned_node)] {
            let Some(raw_node) = raw_target else {
                continue;
            };
            let trimmed = raw_node.trim();
            if trimmed == caller_peer.as_str() {
                return Err(mesh_rpc_error(
                    MeshErrorKind::ProxyHopLimit,
                    format!(
                        "remote placement {field} '{trimmed}' equals requester peer '{caller_peer}' (anti-loop)"
                    ),
                ));
            }
            if let Some(ref store) = peer_store
                && let Some(rec) = store.peers().get(caller_peer)
                && rec.label.eq_ignore_ascii_case(trimmed)
            {
                return Err(mesh_rpc_error(
                    MeshErrorKind::ProxyHopLimit,
                    format!(
                        "remote placement {field} '{trimmed}' resolves to requester peer '{caller_peer}' (anti-loop)"
                    ),
                ));
            }
            if let Ok(resolved) = self.resolve_remote_peer(Some(raw_node), None).await
                && resolved.peer_id == *caller_peer
            {
                return Err(mesh_rpc_error(
                    MeshErrorKind::ProxyHopLimit,
                    format!(
                        "remote placement {field} '{trimmed}' resolves to requester peer '{caller_peer}' (anti-loop)"
                    ),
                ));
            }
        }

        if let Some(raw_selector) = node_selector
            && let Ok(resolved) = self.resolve_remote_peer(None, Some(raw_selector)).await
            && resolved.peer_id == *caller_peer
        {
            return Err(mesh_rpc_error(
                MeshErrorKind::ProxyHopLimit,
                format!(
                    "remote placement node_selector '{}' resolves to requester peer '{caller_peer}' (anti-loop)",
                    raw_selector.trim()
                ),
            ));
        }
        Ok(())
    }

    async fn enforce_scoped_owner_admin(
        &self,
        method: DaemonRpcMethod,
        params: &Value,
        allowed: &BTreeSet<ProjectSlug>,
    ) -> Result<(), RpcError> {
        match method {
            DaemonRpcMethod::ProjectCreate | DaemonRpcMethod::ProjectDelete => Err(mesh_rpc_error(
                MeshErrorKind::AuthDenied,
                format!(
                    "scoped owner_device is denied node-wide project lifecycle method '{}'",
                    method.as_method_name()
                ),
            )),
            DaemonRpcMethod::ProjectUpdate => {
                let slug_str = params.get("slug").and_then(Value::as_str).ok_or_else(|| {
                    RpcError::new(
                        RpcError::INVALID_PARAMS,
                        "project.update requires string 'slug'",
                    )
                })?;
                let slug = ProjectSlug::parse(slug_str)
                    .map_err(|msg| RpcError::new(RpcError::INVALID_PARAMS, msg))?;
                if !allowed.contains(&slug) {
                    return Err(mesh_rpc_error(
                        MeshErrorKind::AuthDenied,
                        format!("scoped owner_device is not authorized for project '{slug}'"),
                    ));
                }
                if let Some(obj) = params.as_object() {
                    for forbidden in ["repo_path", "mcp_config_path", "skills_paths"] {
                        if obj.contains_key(forbidden) {
                            return Err(mesh_rpc_error(
                                MeshErrorKind::AuthDenied,
                                format!(
                                    "scoped owner_device cannot modify '{forbidden}' via project.update"
                                ),
                            ));
                        }
                    }
                }
                Ok(())
            }
            DaemonRpcMethod::ProjectResolveSlug => {
                if let Some(slug_str) = params.get("slug").and_then(Value::as_str) {
                    let slug = ProjectSlug::parse(slug_str)
                        .map_err(|msg| RpcError::new(RpcError::INVALID_PARAMS, msg))?;
                    if !allowed.contains(&slug) {
                        return Err(mesh_rpc_error(
                            MeshErrorKind::AuthDenied,
                            format!("scoped owner_device is not authorized for project '{slug}'"),
                        ));
                    }
                }
                if let Some(path) = params.get("repo_path").and_then(Value::as_str) {
                    let _ = self
                        .resolve_project_for_canonical_path(path, Some(allowed))
                        .await?;
                }
                Ok(())
            }

            DaemonRpcMethod::InboxApprove
            | DaemonRpcMethod::InboxDeny
            | DaemonRpcMethod::InboxRespond
            | DaemonRpcMethod::InboxTriage => {
                if let Some(approval_id) = params.get("approval_id").and_then(Value::as_str) {
                    let proj = self.approval_project_for(approval_id).await;
                    if !proj.as_ref().is_some_and(|p| allowed.contains(p)) {
                        return Err(mesh_rpc_error(
                            MeshErrorKind::AuthDenied,
                            format!(
                                "scoped owner_device is not authorized for approval '{approval_id}'"
                            ),
                        ));
                    }
                    return Ok(());
                }
                if let Some(swarm_id_str) = params.get("swarm_id").and_then(Value::as_str) {
                    validate_id_slug("swarm_id", swarm_id_str)?;
                    let swarm_id = SwarmId::from(swarm_id_str);
                    if !self
                        .swarm_project_for(&swarm_id)
                        .await
                        .is_some_and(|p| allowed.contains(&p))
                    {
                        return Err(mesh_rpc_error(
                            MeshErrorKind::AuthDenied,
                            format!("scoped owner_device is not authorized for swarm '{swarm_id}'"),
                        ));
                    }
                    return Ok(());
                }
                if let Some(raw_card_id) = params
                    .get("card_id")
                    .or_else(|| params.get("item_id"))
                    .and_then(Value::as_str)
                {
                    let (bare_card_id, inferred_scope) =
                        crate::card_rpc::parse_qualified_card_id(raw_card_id);
                    let scope_opt = match inferred_scope {
                        Some(sc) => Some(sc),
                        None => self.find_local_scope_for_card(&bare_card_id).await.ok(),
                    };
                    if let Some(scope_id) = scope_opt
                        && self
                            .scope_owning_project_including_cos(&scope_id)
                            .await
                            .is_some_and(|p| allowed.contains(&p))
                    {
                        return Ok(());
                    }
                    return Err(mesh_rpc_error(
                        MeshErrorKind::AuthDenied,
                        format!("scoped owner_device is not authorized for card '{raw_card_id}'"),
                    ));
                }
                Err(mesh_rpc_error(
                    MeshErrorKind::AuthDenied,
                    format!(
                        "scoped owner_device requires target approval_id, swarm_id, or card_id within allowed_projects for '{}'",
                        method.as_method_name()
                    ),
                ))
            }
            DaemonRpcMethod::CosList => Ok(()),
            DaemonRpcMethod::CosStatus
            | DaemonRpcMethod::CosDigest
            | DaemonRpcMethod::CosPrompt => {
                let target_slug = if let Some(p) = params.get("project").and_then(Value::as_str) {
                    ProjectSlug::parse(p).ok()
                } else if let Some(cid) = params.get("cos_id").and_then(Value::as_str) {
                    ScopeId::new(cid)
                        .ok()
                        .and_then(|sc| parse_project_cos_scope_id(&sc))
                } else {
                    None
                };
                if !target_slug.as_ref().is_some_and(|p| allowed.contains(p)) {
                    return Err(mesh_rpc_error(
                        MeshErrorKind::AuthDenied,
                        format!(
                            "scoped caller is not authorized for '{}'",
                            method.as_method_name()
                        ),
                    ));
                }
                Ok(())
            }
            DaemonRpcMethod::InboxApproveSigned => {
                let approval_id = params
                    .get("decision")
                    .and_then(|d| d.get("approval_id"))
                    .and_then(Value::as_str)
                    .ok_or_else(|| {
                        RpcError::new(
                            RpcError::INVALID_PARAMS,
                            "inbox.approve_signed requires decision.approval_id",
                        )
                    })?;
                let proj = self.approval_project_for(approval_id).await;
                if !proj.as_ref().is_some_and(|p| allowed.contains(p)) {
                    return Err(mesh_rpc_error(
                        MeshErrorKind::AuthDenied,
                        format!(
                            "scoped owner_device is not authorized for approval '{approval_id}'"
                        ),
                    ));
                }
                Ok(())
            }

            DaemonRpcMethod::AgentNudge
            | DaemonRpcMethod::AgentUnstick
            | DaemonRpcMethod::AgentSalvage => {
                reject_remote_forwarding_params(method, params)?;
                let sid_str = params
                    .get("session_id")
                    .and_then(Value::as_str)
                    .ok_or_else(|| {
                        RpcError::new(
                            RpcError::INVALID_PARAMS,
                            format!("{} requires string 'session_id'", method.as_method_name()),
                        )
                    })?;
                validate_id_slug("session_id", sid_str)?;
                let sid = SessionId::from(sid_str);
                if !self.is_session_in_allowed_projects(&sid, allowed).await {
                    return Err(mesh_rpc_error(
                        MeshErrorKind::AuthDenied,
                        format!("scoped owner_device is not authorized for session '{sid}'"),
                    ));
                }
                // MF-7: Never allow caller-supplied `worktree_path` to escape the session's
                // authorized workspace root.
                if method == DaemonRpcMethod::AgentSalvage
                    && let Some(wt_val) = params.get("worktree_path")
                    && !wt_val.is_null()
                {
                    let raw_wt = wt_val.as_str().ok_or_else(|| {
                        RpcError::new(
                            RpcError::INVALID_PARAMS,
                            "agent.salvage 'worktree_path' must be a string",
                        )
                    })?;
                    let session_ws = self.session_workspace_path(&sid).await.ok_or_else(|| {
                        mesh_rpc_error(
                            MeshErrorKind::AuthDenied,
                            format!(
                                "agent.salvage denied: session '{sid}' has no bound workspace root"
                            ),
                        )
                    })?;
                    let canon_ws = std::fs::canonicalize(&session_ws).map_err(|_| {
                        mesh_rpc_error(
                            MeshErrorKind::AuthDenied,
                            format!(
                                "agent.salvage denied: workspace root for session '{sid}' is invalid"
                            ),
                        )
                    })?;
                    let canon_req = std::fs::canonicalize(raw_wt).map_err(|_| {
                        mesh_rpc_error(
                            MeshErrorKind::AuthDenied,
                            format!(
                                "agent.salvage denied: worktree_path '{raw_wt}' cannot be resolved"
                            ),
                        )
                    })?;
                    if !canon_req.starts_with(&canon_ws) {
                        return Err(mesh_rpc_error(
                            MeshErrorKind::AuthDenied,
                            format!(
                                "agent.salvage denied: worktree_path '{raw_wt}' escapes session '{sid}' workspace"
                            ),
                        ));
                    }
                }
                Ok(())
            }
            DaemonRpcMethod::AgentMigrate => {
                let target = params
                    .get("target")
                    .and_then(Value::as_str)
                    .ok_or_else(|| {
                        RpcError::new(
                            RpcError::INVALID_PARAMS,
                            "agent.migrate requires string 'target'",
                        )
                    })?;
                let _ = self
                    .resolve_agent_tree_target_project(
                        target,
                        NodeTrustTier::OwnerDevice,
                        Some(allowed),
                        true,
                    )
                    .await?;
                Ok(())
            }
            // Browser peer WebAuthn enrollment is strictly self-scoped inside `rpc_mesh_webauthn_enroll`
            // (enforces `target_peer_id == caller.peer_id`, `bound_origin` match, and first-time only).
            DaemonRpcMethod::MeshWebauthnEnroll => Ok(()),
            _ => Err(mesh_rpc_error(
                MeshErrorKind::AuthDenied,
                format!(
                    "scoped owner_device is denied node-wide owner_admin method '{}'",
                    method.as_method_name()
                ),
            )),
        }
    }

    async fn approval_project_for(&self, approval_id: &str) -> Option<ProjectSlug> {
        let store = self.load_approval_store().await.ok()?;
        store.get(approval_id).map(|rec| rec.project.clone())
    }

    /// Resolve the target [`ProjectSlug`] for a `ProjectMutate` RPC, enforcing canonical workspace
    /// path containment, UserAgent isolation, transfer peer ownership, and optional `allowed`
    /// project scope (`SEC-05`, `SEC-11`).
    async fn resolve_and_check_mutate_project(
        &self,
        caller_peer: &PeerId,
        tier: NodeTrustTier,
        method: DaemonRpcMethod,
        params: &Value,
        allowed: Option<&BTreeSet<ProjectSlug>>,
    ) -> Result<ProjectSlug, RpcError> {
        let slug = match method {
            DaemonRpcMethod::SwarmCreate => {
                let base_repo = params
                    .get("base_repo_path")
                    .and_then(Value::as_str)
                    .ok_or_else(|| {
                        RpcError::new(
                            RpcError::INVALID_PARAMS,
                            "swarm.create requires string 'base_repo_path'",
                        )
                    })?;
                let (path_project, _canon) = self
                    .resolve_project_for_canonical_path(base_repo, allowed)
                    .await?;
                if let Some(explicit) = params.get("project").and_then(Value::as_str) {
                    let explicit_slug = ProjectSlug::parse(explicit)
                        .map_err(|msg| RpcError::new(RpcError::INVALID_PARAMS, msg))?;
                    if explicit_slug != path_project {
                        return Err(mesh_rpc_error(
                            MeshErrorKind::AuthDenied,
                            format!(
                                "swarm.create project '{explicit_slug}' does not match canonical base_repo_path project '{path_project}'"
                            ),
                        ));
                    }
                }
                path_project
            }
            DaemonRpcMethod::SwarmAdd => {
                let slug = self
                    .require_swarm_add_project_param(params, tier, allowed)
                    .await?;
                if let Some(ws_dir) = params.get("workspace_dir").and_then(Value::as_str) {
                    let (ws_proj, _) = self
                        .resolve_project_for_canonical_path(ws_dir, allowed)
                        .await?;
                    if ws_proj != slug {
                        return Err(mesh_rpc_error(
                            MeshErrorKind::AuthDenied,
                            format!(
                                "swarm.add workspace_dir belongs to project '{ws_proj}', not swarm project '{slug}'"
                            ),
                        ));
                    }
                }
                slug
            }
            DaemonRpcMethod::SwarmKill
            | DaemonRpcMethod::SwarmArchive
            | DaemonRpcMethod::SwarmModel
            | DaemonRpcMethod::SwarmSetModel
            | DaemonRpcMethod::BoardPost
            | DaemonRpcMethod::BoardResolve => {
                self.require_swarm_project_param(params, tier).await?
            }
            DaemonRpcMethod::CardAsk | DaemonRpcMethod::CardPost => {
                let scope_proj = self.require_card_scope_project_param(params, tier).await?;
                self.check_optional_attach_to_session(caller_peer, tier, params, allowed)
                    .await?;
                scope_proj
            }
            DaemonRpcMethod::CardRespond
            | DaemonRpcMethod::CardResolve
            | DaemonRpcMethod::CardCancel
            | DaemonRpcMethod::CardTriage => {
                self.require_card_scope_project_param(params, tier).await?
            }
            DaemonRpcMethod::ArtifactPublish => {
                let source = params.get("source").ok_or_else(|| {
                    RpcError::new(
                        RpcError::INVALID_PARAMS,
                        "artifact.publish requires 'source' object",
                    )
                })?;
                match source.get("source_kind").and_then(Value::as_str) {
                    Some("workspace_file") => {
                        let root_val =
                            source
                                .get("file")
                                .and_then(|f| f.get("root"))
                                .ok_or_else(|| {
                                    RpcError::new(
                                        RpcError::INVALID_PARAMS,
                                        "artifact.publish workspace_file requires 'file.root'",
                                    )
                                })?;
                        let root: FileRootRef =
                            serde_json::from_value(root_val.clone()).map_err(|err| {
                                RpcError::new(
                                    RpcError::INVALID_PARAMS,
                                    format!("invalid file.root: {err}"),
                                )
                            })?;
                        let resolved = self.resolve_file_root(&root).await?;
                        if resolved.is_user_agent && tier != NodeTrustTier::OwnerDevice {
                            return Err(mesh_rpc_error(
                                MeshErrorKind::AuthDenied,
                                format!(
                                    "{tier} peer is forbidden from publishing UserAgent files (SEC-11)"
                                ),
                            ));
                        }
                        let root_proj = resolved.project.ok_or_else(|| {
                            mesh_rpc_error(
                                MeshErrorKind::AuthDenied,
                                format!(
                                    "{tier} peer cannot publish artifact from root without a registered project"
                                ),
                            )
                        })?;
                        if let Some(prov_proj_str) = params
                            .get("provenance")
                            .and_then(|p| p.get("project"))
                            .and_then(Value::as_str)
                        {
                            let prov_proj = ProjectSlug::parse(prov_proj_str)
                                .map_err(|msg| RpcError::new(RpcError::INVALID_PARAMS, msg))?;
                            if prov_proj != root_proj {
                                return Err(mesh_rpc_error(
                                    MeshErrorKind::AuthDenied,
                                    format!(
                                        "artifact.publish provenance project '{prov_proj}' does not match file root project '{root_proj}'"
                                    ),
                                ));
                            }
                        }
                        root_proj
                    }
                    Some("inline_base64") => {
                        self.resolve_artifact_provenance_project(params, tier)
                            .await?
                    }
                    _ => {
                        return Err(RpcError::new(
                            RpcError::INVALID_PARAMS,
                            "artifact.publish 'source.source_kind' must be 'workspace_file' or 'inline_base64'",
                        ));
                    }
                }
            }
            DaemonRpcMethod::ArtifactPutBegin => {
                self.resolve_artifact_provenance_project(params, tier)
                    .await?
            }
            DaemonRpcMethod::ArtifactPutChunk => self
                .check_artifact_upload_owner(caller_peer, tier, params, true)
                .await?
                .ok_or_else(|| {
                    mesh_rpc_error(
                        MeshErrorKind::AuthDenied,
                        format!("{tier} peer upload has no bound registered project"),
                    )
                })?,
            DaemonRpcMethod::ArtifactPin | DaemonRpcMethod::ArtifactUnpin => {
                let sha_str = params
                    .get("sha256")
                    .and_then(Value::as_str)
                    .ok_or_else(|| {
                        RpcError::new(
                            RpcError::INVALID_PARAMS,
                            format!("{} requires string 'sha256'", method.as_method_name()),
                        )
                    })?;
                let sha = Sha256Digest::parse(sha_str)
                    .map_err(|msg| RpcError::new(RpcError::INVALID_PARAMS, msg))?;
                let uniform_deny = || {
                    mesh_rpc_error(
                        MeshErrorKind::AuthDenied,
                        format!("{tier} peer is not authorized for artifact '{sha}'"),
                    )
                };
                let meta = self
                    .blob_store()
                    .stat(&sha)
                    .await
                    .map_err(crate::artifact_rpc::map_blob_store_err)?
                    .ok_or_else(uniform_deny)?;
                if meta.provenance.is_user_agent && tier != NodeTrustTier::OwnerDevice {
                    return Err(uniform_deny());
                }
                let proj = meta.provenance.project.ok_or_else(uniform_deny)?;
                if let Some(allowed_set) = allowed
                    && !allowed_set.contains(&proj)
                {
                    return Err(uniform_deny());
                }
                proj
            }
            DaemonRpcMethod::CardPromote => {
                let src_str = params
                    .get("source_scope_id")
                    .and_then(Value::as_str)
                    .ok_or_else(|| {
                        RpcError::new(
                            RpcError::INVALID_PARAMS,
                            "card.promote requires string 'source_scope_id'",
                        )
                    })?;
                let dst_str = params
                    .get("target_scope_id")
                    .and_then(Value::as_str)
                    .ok_or_else(|| {
                        RpcError::new(
                            RpcError::INVALID_PARAMS,
                            "card.promote requires string 'target_scope_id'",
                        )
                    })?;
                let src_scope = ScopeId::new(src_str)
                    .map_err(|msg| RpcError::new(RpcError::INVALID_PARAMS, msg))?;
                let dst_scope = ScopeId::new(dst_str)
                    .map_err(|msg| RpcError::new(RpcError::INVALID_PARAMS, msg))?;
                if tier != NodeTrustTier::OwnerDevice
                    && (self.is_user_agent_scope(&src_scope).await
                        || self.is_user_agent_scope(&dst_scope).await)
                {
                    return Err(mesh_rpc_error(
                        MeshErrorKind::AuthDenied,
                        format!("{tier} peer is forbidden from UserAgent card.promote (SEC-11)"),
                    ));
                }
                let src_proj = self.scope_project_for(&src_scope).await.ok_or_else(|| {
                    mesh_rpc_error(
                        MeshErrorKind::AuthDenied,
                        format!("{tier} peer is not authorized for source scope '{src_scope}'"),
                    )
                })?;
                if let Some(allowed_set) = allowed
                    && !allowed_set.contains(&src_proj)
                {
                    return Err(mesh_rpc_error(
                        MeshErrorKind::AuthDenied,
                        format!(
                            "{tier} peer '{caller_peer}' is not authorized for source project '{src_proj}'"
                        ),
                    ));
                }
                let dst_proj = self.scope_project_for(&dst_scope).await.ok_or_else(|| {
                    mesh_rpc_error(
                        MeshErrorKind::AuthDenied,
                        format!("{tier} peer is not authorized for target scope '{dst_scope}'"),
                    )
                })?;
                self.check_optional_attach_to_session(caller_peer, tier, params, allowed)
                    .await?;
                dst_proj
            }
            DaemonRpcMethod::CardCite => {
                let sess_proj = self.require_session_project_param(params, tier).await?;
                let sc_str = params
                    .get("scope_id")
                    .and_then(Value::as_str)
                    .ok_or_else(|| {
                        RpcError::new(
                            RpcError::INVALID_PARAMS,
                            "card.cite requires string 'scope_id'",
                        )
                    })?;
                let scope_id = ScopeId::new(sc_str)
                    .map_err(|msg| RpcError::new(RpcError::INVALID_PARAMS, msg))?;
                if tier != NodeTrustTier::OwnerDevice && self.is_user_agent_scope(&scope_id).await {
                    return Err(mesh_rpc_error(
                        MeshErrorKind::AuthDenied,
                        format!("{tier} peer is forbidden from citing UserAgent cards (SEC-11)"),
                    ));
                }
                if let Some(allowed_set) = allowed {
                    let src_proj = self.scope_project_for(&scope_id).await.ok_or_else(|| {
                        mesh_rpc_error(
                            MeshErrorKind::AuthDenied,
                            format!("{tier} peer is not authorized for scope '{scope_id}'"),
                        )
                    })?;
                    if !allowed_set.contains(&src_proj) {
                        return Err(mesh_rpc_error(
                            MeshErrorKind::AuthDenied,
                            format!(
                                "{tier} peer '{caller_peer}' is not authorized for cited project '{src_proj}'"
                            ),
                        ));
                    }
                }
                sess_proj
            }
            DaemonRpcMethod::SessionCreate => {
                let ws = params
                    .get("workspace_path")
                    .and_then(Value::as_str)
                    .ok_or_else(|| {
                        mesh_rpc_error(
                            MeshErrorKind::AuthDenied,
                            format!(
                                "session.create requires explicit 'workspace_path' inside an authorized project for {tier} peer"
                            ),
                        )
                    })?;
                let (proj, _) = self.resolve_project_for_canonical_path(ws, allowed).await?;
                if let Some(proj_val) = params.get("project")
                    && !proj_val.is_null()
                {
                    let explicit = proj_val.as_str().ok_or_else(|| {
                        RpcError::new(
                            RpcError::INVALID_PARAMS,
                            "session.create 'project' must be a string",
                        )
                    })?;
                    let explicit_slug = ProjectSlug::parse(explicit)
                        .map_err(|msg| RpcError::new(RpcError::INVALID_PARAMS, msg))?;
                    if explicit_slug != proj {
                        return Err(mesh_rpc_error(
                            MeshErrorKind::AuthDenied,
                            format!(
                                "session.create project '{explicit_slug}' does not match canonical workspace_path project '{proj}'"
                            ),
                        ));
                    }
                }
                proj
            }
            DaemonRpcMethod::SessionPrompt
            | DaemonRpcMethod::SessionCancel
            | DaemonRpcMethod::SessionSwitchBranch
            | DaemonRpcMethod::SessionCompact
            | DaemonRpcMethod::SessionSetModel
            | DaemonRpcMethod::SessionSetTools
            | DaemonRpcMethod::ScheduleCreate
            | DaemonRpcMethod::AgentSnoozeGrace => {
                self.require_session_project_param(params, tier).await?
            }
            DaemonRpcMethod::SessionPromote => {
                let session_project = self.require_session_project_param(params, tier).await?;
                if let Some(proj_val) = params.get("project")
                    && !proj_val.is_null()
                {
                    let explicit = proj_val.as_str().ok_or_else(|| {
                        RpcError::new(
                            RpcError::INVALID_PARAMS,
                            "session.promote 'project' must be a string",
                        )
                    })?;
                    let explicit_slug = ProjectSlug::parse(explicit)
                        .map_err(|msg| RpcError::new(RpcError::INVALID_PARAMS, msg))?;
                    if explicit_slug != session_project {
                        return Err(mesh_rpc_error(
                            MeshErrorKind::AuthDenied,
                            format!(
                                "session.promote project '{explicit_slug}' does not match session project '{session_project}'"
                            ),
                        ));
                    }
                }
                session_project
            }
            DaemonRpcMethod::AgentSend
            | DaemonRpcMethod::AgentKill
            | DaemonRpcMethod::AgentArchive
            | DaemonRpcMethod::AgentModel
            | DaemonRpcMethod::AgentSwitchBranch
            | DaemonRpcMethod::AgentCompact => {
                let target = params
                    .get("target")
                    .and_then(Value::as_str)
                    .ok_or_else(|| {
                        RpcError::new(
                            RpcError::INVALID_PARAMS,
                            format!("{} requires string 'target'", method.as_method_name()),
                        )
                    })?;
                self.resolve_agent_tree_target_project(target, tier, allowed, true)
                    .await?
            }
            DaemonRpcMethod::AgentSpawn => {
                if let Some(parent_str) = params.get("parent").and_then(Value::as_str) {
                    let parent_proj = self
                        .resolve_agent_tree_target_project(parent_str, tier, allowed, true)
                        .await?;
                    if let Some(ws) = params.get("workspace_path").and_then(Value::as_str)
                        && !ws.trim().is_empty()
                    {
                        let (ws_proj, _) =
                            self.resolve_project_for_canonical_path(ws, allowed).await?;
                        if ws_proj != parent_proj {
                            return Err(mesh_rpc_error(
                                MeshErrorKind::AuthDenied,
                                format!(
                                    "agent.spawn workspace_path belongs to project '{ws_proj}', not parent project '{parent_proj}'"
                                ),
                            ));
                        }
                    }
                    return Ok(parent_proj);
                }
                let has_swarm_id = params.get("swarm_id").is_some_and(|v| !v.is_null());
                let has_workspace_path = params.get("workspace_path").is_some_and(|v| !v.is_null());
                let has_non_empty_swarm_id = params
                    .get("swarm_id")
                    .and_then(Value::as_str)
                    .is_some_and(|s| !s.trim().is_empty());
                let has_non_empty_name = params
                    .get("name")
                    .and_then(Value::as_str)
                    .is_some_and(|s| !s.trim().is_empty());
                let is_solo = match params.get("kind") {
                    Some(Value::String(k)) if k == "solo" => true,
                    Some(Value::String(k)) if k == "swarm_member" => false,
                    Some(_) => {
                        return Err(RpcError::new(
                            RpcError::INVALID_PARAMS,
                            "agent.spawn 'kind' must be 'solo' or 'swarm_member'",
                        ));
                    }
                    None => !(has_non_empty_swarm_id && has_non_empty_name),
                };

                let workspace_project = if has_workspace_path || is_solo {
                    let ws = params
                        .get("workspace_path")
                        .and_then(Value::as_str)
                        .ok_or_else(|| {
                            mesh_rpc_error(
                                MeshErrorKind::AuthDenied,
                                format!(
                                    "agent.spawn requires canonical 'workspace_path' inside an authorized project for {tier} peer"
                                ),
                            )
                        })?;
                    let (ws_proj, _) = self.resolve_project_for_canonical_path(ws, allowed).await?;
                    Some(ws_proj)
                } else {
                    None
                };

                if has_swarm_id {
                    let swarm_proj = self.require_swarm_project_param(params, tier).await?;
                    if let Some(ws_dir_val) = params.get("workspace_dir")
                        && !ws_dir_val.is_null()
                    {
                        let ws_dir = ws_dir_val.as_str().ok_or_else(|| {
                            RpcError::new(
                                RpcError::INVALID_PARAMS,
                                "agent.spawn 'workspace_dir' must be a string",
                            )
                        })?;
                        let (ws_dir_proj, _) = self
                            .resolve_project_for_canonical_path(ws_dir, allowed)
                            .await?;
                        if ws_dir_proj != swarm_proj {
                            return Err(mesh_rpc_error(
                                MeshErrorKind::AuthDenied,
                                format!(
                                    "agent.spawn workspace_dir belongs to project '{ws_dir_proj}', not swarm project '{swarm_proj}'"
                                ),
                            ));
                        }
                    }
                    if let Some(ref ws_proj) = workspace_project
                        && ws_proj != &swarm_proj
                    {
                        return Err(mesh_rpc_error(
                            MeshErrorKind::AuthDenied,
                            format!(
                                "agent.spawn workspace_path belongs to project '{ws_proj}', not swarm project '{swarm_proj}'"
                            ),
                        ));
                    }
                    swarm_proj
                } else {
                    workspace_project.ok_or_else(|| {
                        mesh_rpc_error(
                            MeshErrorKind::AuthDenied,
                            format!(
                                "agent.spawn requires 'swarm_id' or canonical 'workspace_path' for {tier} peer"
                            ),
                        )
                    })?
                }
            }
            DaemonRpcMethod::TaskInput | DaemonRpcMethod::TaskKill => {
                let task_id_str =
                    params
                        .get("task_id")
                        .and_then(Value::as_str)
                        .ok_or_else(|| {
                            RpcError::new(
                                RpcError::INVALID_PARAMS,
                                format!("{} requires string 'task_id'", method.as_method_name()),
                            )
                        })?;
                let task_id = TaskId::from(task_id_str);
                let sid = self.task_session_id(&task_id).await.map_err(|_| {
                    mesh_rpc_error(
                        MeshErrorKind::AuthDenied,
                        format!("{tier} peer is not authorized for task '{task_id}'"),
                    )
                })?;
                self.require_project_for_session_id(&sid, tier).await?
            }
            DaemonRpcMethod::ScheduleCancel => {
                let sched_id_str = params
                    .get("schedule_id")
                    .and_then(Value::as_str)
                    .ok_or_else(|| {
                        RpcError::new(
                            RpcError::INVALID_PARAMS,
                            "schedule.cancel requires string 'schedule_id'",
                        )
                    })?;
                let sched_id = ScheduleId::from(sched_id_str);
                let sid = self.schedule_session_id(&sched_id).await.ok_or_else(|| {
                    mesh_rpc_error(
                        MeshErrorKind::AuthDenied,
                        format!("{tier} peer is not authorized for schedule '{sched_id}'"),
                    )
                })?;
                self.require_project_for_session_id(&sid, tier).await?
            }
            DaemonRpcMethod::McpCall | DaemonRpcMethod::McpRestart => {
                let ws = params
                    .get("workspace_path")
                    .and_then(Value::as_str)
                    .ok_or_else(|| {
                        mesh_rpc_error(
                            MeshErrorKind::AuthDenied,
                            format!(
                                "{} requires explicit 'workspace_path' inside an authorized project for {tier} peer",
                                method.as_method_name()
                            ),
                        )
                    })?;
                let (proj, _) = self.resolve_project_for_canonical_path(ws, allowed).await?;
                proj
            }
            DaemonRpcMethod::TransferBegin
            | DaemonRpcMethod::TransferGet
            | DaemonRpcMethod::GitBundleApply
            | DaemonRpcMethod::GitBundleCreate
            | DaemonRpcMethod::GitBundleCleanup => {
                let ws = params
                    .get("workspace")
                    .and_then(Value::as_str)
                    .ok_or_else(|| {
                        RpcError::new(
                            RpcError::INVALID_PARAMS,
                            format!("{} requires string 'workspace'", method.as_method_name()),
                        )
                    })?;
                let (proj, _) = self.resolve_project_for_canonical_path(ws, allowed).await?;
                proj
            }
            DaemonRpcMethod::TransferChunk | DaemonRpcMethod::TransferAbort => {
                let (owner_project, canon_ws) =
                    self.check_transfer_owner(caller_peer, params).await?;
                if let Some(proj) = owner_project {
                    proj
                } else {
                    let ws_str = canon_ws.to_string_lossy().into_owned();
                    let (proj, _) = self
                        .resolve_project_for_canonical_path(&ws_str, allowed)
                        .await?;
                    proj
                }
            }
            other => {
                return Err(mesh_rpc_error(
                    MeshErrorKind::AuthDenied,
                    format!(
                        "unexpected non-project_mutate method '{}'",
                        other.as_method_name()
                    ),
                ));
            }
        };

        if let Some(allowed_set) = allowed
            && !allowed_set.contains(&slug)
        {
            return Err(mesh_rpc_error(
                MeshErrorKind::AuthDenied,
                format!("{tier} peer '{caller_peer}' is not authorized for project '{slug}'"),
            ));
        }
        Ok(slug)
    }

    async fn check_transfer_owner(
        &self,
        caller_peer: &PeerId,
        params: &Value,
    ) -> Result<(Option<ProjectSlug>, PathBuf), RpcError> {
        let transfer_id = params
            .get("transfer_id")
            .and_then(Value::as_str)
            .ok_or_else(|| {
                RpcError::new(
                    RpcError::INVALID_PARAMS,
                    "transfer call requires string 'transfer_id'",
                )
            })?;
        let transfers = self.active_transfers_map().lock().await;
        let Some(active) = transfers.get(transfer_id) else {
            return Err(mesh_rpc_error(
                MeshErrorKind::AuthDenied,
                format!(
                    "peer '{caller_peer}' is not authorized to access transfer '{transfer_id}'"
                ),
            ));
        };
        if active.owner_peer.as_ref() != Some(caller_peer) {
            return Err(mesh_rpc_error(
                MeshErrorKind::AuthDenied,
                format!("peer '{caller_peer}' is not the owner of transfer '{transfer_id}'"),
            ));
        }
        Ok((active.owner_project.clone(), active.canon_workspace.clone()))
    }

    async fn check_optional_attach_to_session(
        &self,
        caller_peer: &PeerId,
        tier: NodeTrustTier,
        params: &Value,
        allowed: Option<&BTreeSet<ProjectSlug>>,
    ) -> Result<(), RpcError> {
        let Some(raw) = params.get("attach_to_session") else {
            return Ok(());
        };
        if raw.is_null() {
            return Ok(());
        }
        let sid_str = raw.as_str().ok_or_else(|| {
            RpcError::new(
                RpcError::INVALID_PARAMS,
                "'attach_to_session' must be a string session_id",
            )
        })?;
        validate_id_slug("attach_to_session", sid_str)?;
        let sid = SessionId::from(sid_str);
        let sess_proj = self.require_project_for_session_id(&sid, tier).await?;
        if let Some(allowed_set) = allowed
            && !allowed_set.contains(&sess_proj)
        {
            return Err(mesh_rpc_error(
                MeshErrorKind::AuthDenied,
                format!(
                    "{tier} peer '{caller_peer}' is not authorized to attach to session '{sid}'"
                ),
            ));
        }
        if tier == NodeTrustTier::DevServer {
            let policy = self.load_inbound_policy_config().await.map_err(|err| {
                mesh_rpc_error(
                    MeshErrorKind::PolicyDenied,
                    format!("failed to load inbound policy: {err}"),
                )
            })?;
            evaluate_dev_server_inbound_policy(&policy, caller_peer, &sess_proj)?;
        }
        Ok(())
    }

    async fn check_artifact_upload_owner(
        &self,
        caller_peer: &PeerId,
        tier: NodeTrustTier,
        params: &Value,
        require_project: bool,
    ) -> Result<Option<ProjectSlug>, RpcError> {
        let upload_id = params
            .get("upload_id")
            .and_then(Value::as_str)
            .ok_or_else(|| {
                RpcError::new(
                    RpcError::INVALID_PARAMS,
                    "artifact.put_chunk requires string 'upload_id'",
                )
            })?;
        let uploads = self.active_artifact_uploads_map().lock().await;
        let Some(auth) = uploads.get(upload_id) else {
            return Err(mesh_rpc_error(
                MeshErrorKind::AuthDenied,
                format!("peer '{caller_peer}' is not authorized to access upload '{upload_id}'"),
            ));
        };
        if auth.owner_peer.as_ref() != Some(caller_peer) {
            return Err(mesh_rpc_error(
                MeshErrorKind::AuthDenied,
                format!("peer '{caller_peer}' is not the owner of upload '{upload_id}'"),
            ));
        }
        if auth.is_user_agent && tier != NodeTrustTier::OwnerDevice {
            return Err(mesh_rpc_error(
                MeshErrorKind::AuthDenied,
                format!("{tier} peer cannot upload UserAgent artifact (SEC-11)"),
            ));
        }
        if require_project && auth.owner_project.is_none() {
            return Err(mesh_rpc_error(
                MeshErrorKind::AuthDenied,
                format!("{tier} peer upload '{upload_id}' has no bound registered project"),
            ));
        }
        Ok(auth.owner_project.clone())
    }

    async fn require_card_scope_project_param(
        &self,
        params: &Value,
        tier: NodeTrustTier,
    ) -> Result<ProjectSlug, RpcError> {
        let swarm_opt = params
            .get("swarm_id")
            .and_then(Value::as_str)
            .filter(|s| !s.trim().is_empty())
            .map(SwarmId::from);
        let scope_opt = match params.get("scope_id") {
            None | Some(Value::Null) => None,
            Some(Value::String(s)) => {
                Some(ScopeId::new(s).map_err(|msg| RpcError::new(RpcError::INVALID_PARAMS, msg))?)
            }
            Some(_) => {
                return Err(RpcError::new(
                    RpcError::INVALID_PARAMS,
                    "card mutation 'scope_id' must be a string",
                ));
            }
        };
        let (scope_id, _) = crate::card_rpc::resolve_card_scope(swarm_opt, scope_opt)?;
        if tier != NodeTrustTier::OwnerDevice && self.is_user_agent_scope(&scope_id).await {
            return Err(mesh_rpc_error(
                MeshErrorKind::AuthDenied,
                format!("{tier} peer is forbidden from mutating UserAgent scope (SEC-11)"),
            ));
        }
        self.scope_project_for(&scope_id).await.ok_or_else(|| {
            mesh_rpc_error(
                MeshErrorKind::AuthDenied,
                format!(
                    "{tier} peer is not authorized for scope '{scope_id}' (unknown or unassociated with a registered project)"
                ),
            )
        })
    }

    async fn require_file_root_project_param(
        &self,
        params: &Value,
        tier: NodeTrustTier,
        allowed: Option<&BTreeSet<ProjectSlug>>,
    ) -> Result<ProjectSlug, RpcError> {
        let root_val = params
            .get("file")
            .and_then(|f| f.get("root"))
            .ok_or_else(|| {
                RpcError::new(
                    RpcError::INVALID_PARAMS,
                    "file RPC requires 'file.root' FileRootRef",
                )
            })?;
        let root: FileRootRef = serde_json::from_value(root_val.clone()).map_err(|err| {
            RpcError::new(
                RpcError::INVALID_PARAMS,
                format!("invalid file.root: {err}"),
            )
        })?;
        let resolved = self.resolve_file_root(&root).await?;
        if resolved.is_user_agent && tier != NodeTrustTier::OwnerDevice {
            return Err(mesh_rpc_error(
                MeshErrorKind::AuthDenied,
                format!("{tier} peer is forbidden from reading UserAgent files (SEC-11)"),
            ));
        }
        let proj = resolved.project.ok_or_else(|| {
            mesh_rpc_error(
                MeshErrorKind::AuthDenied,
                format!("{tier} peer is not authorized for file root without a registered project"),
            )
        })?;
        if let Some(allowed_set) = allowed
            && !allowed_set.contains(&proj)
        {
            return Err(mesh_rpc_error(
                MeshErrorKind::AuthDenied,
                format!("{tier} peer is not authorized for project '{proj}'"),
            ));
        }
        Ok(proj)
    }

    async fn resolve_artifact_provenance_project(
        &self,
        params: &Value,
        tier: NodeTrustTier,
    ) -> Result<ProjectSlug, RpcError> {
        let prov = params.get("provenance");
        let is_ua_flag = prov
            .and_then(|p| p.get("is_user_agent"))
            .and_then(Value::as_bool)
            .unwrap_or(false);
        if is_ua_flag && tier != NodeTrustTier::OwnerDevice {
            return Err(mesh_rpc_error(
                MeshErrorKind::AuthDenied,
                format!("{tier} peer cannot publish UserAgent artifacts (SEC-11)"),
            ));
        }
        if let Some(sc_str) = prov.and_then(|p| p.get("scope_id")).and_then(Value::as_str) {
            let sc =
                ScopeId::new(sc_str).map_err(|msg| RpcError::new(RpcError::INVALID_PARAMS, msg))?;
            if tier != NodeTrustTier::OwnerDevice && self.is_user_agent_scope(&sc).await {
                return Err(mesh_rpc_error(
                    MeshErrorKind::AuthDenied,
                    format!("{tier} peer cannot publish UserAgent artifacts (SEC-11)"),
                ));
            }
            if let Some(proj) = self.scope_project_for(&sc).await {
                if let Some(p_str) = prov.and_then(|p| p.get("project")).and_then(Value::as_str) {
                    let explicit = ProjectSlug::parse(p_str)
                        .map_err(|msg| RpcError::new(RpcError::INVALID_PARAMS, msg))?;
                    if explicit != proj {
                        return Err(mesh_rpc_error(
                            MeshErrorKind::AuthDenied,
                            format!(
                                "artifact provenance project '{explicit}' conflicts with scope project '{proj}'"
                            ),
                        ));
                    }
                }
                return Ok(proj);
            }
        }
        if let Some(sid_str) = prov
            .and_then(|p| p.get("session_id"))
            .and_then(Value::as_str)
        {
            let sid = SessionId::from(sid_str);
            return self.require_project_for_session_id(&sid, tier).await;
        }
        if let Some(sw_str) = prov.and_then(|p| p.get("swarm_id")).and_then(Value::as_str)
            && !sw_str.trim().is_empty()
        {
            let sw = SwarmId::from(sw_str);
            if let Some(proj) = self.swarm_project_for(&sw).await {
                return Ok(proj);
            }
        }
        if let Some(p_str) = prov.and_then(|p| p.get("project")).and_then(Value::as_str) {
            return ProjectSlug::parse(p_str)
                .map_err(|msg| RpcError::new(RpcError::INVALID_PARAMS, msg));
        }
        Err(mesh_rpc_error(
            MeshErrorKind::AuthDenied,
            format!("{tier} peer artifact mutation requires a registered project in provenance"),
        ))
    }

    async fn require_swarm_add_project_param(
        &self,
        params: &Value,
        tier: NodeTrustTier,
        allowed: Option<&BTreeSet<ProjectSlug>>,
    ) -> Result<ProjectSlug, RpcError> {
        let swarm_id_str = params
            .get("swarm_id")
            .and_then(Value::as_str)
            .ok_or_else(|| {
                RpcError::new(
                    RpcError::INVALID_PARAMS,
                    "swarm mutation requires string 'swarm_id'",
                )
            })?;
        validate_id_slug("swarm_id", swarm_id_str)?;
        let swarm_id = SwarmId::from(swarm_id_str);
        let explicit_proj = match params.get("project").and_then(Value::as_str) {
            Some(raw) => Some(
                ProjectSlug::parse(raw)
                    .map_err(|msg| RpcError::new(RpcError::INVALID_PARAMS, msg))?,
            ),
            None => None,
        };
        if let Some(existing_slug) = self.swarm_project_for(&swarm_id).await {
            // `[D58]` / `SEC-11` anti-oracle: non-`OwnerDevice` peers must NEVER learn whether a
            // swarm belongs to a `Sealed` project (identical error to unknown swarm).
            if tier != NodeTrustTier::OwnerDevice && self.is_project_sealed(&existing_slug).await {
                return Err(mesh_rpc_error(
                    MeshErrorKind::AuthDenied,
                    format!(
                        "{tier} peer is not authorized for swarm '{swarm_id}' (unknown or unassociated with a registered project)"
                    ),
                ));
            }
            if let Some(ref explicit) = explicit_proj
                && explicit != &existing_slug
            {
                return Err(mesh_rpc_error(
                    MeshErrorKind::AuthDenied,
                    format!(
                        "swarm '{swarm_id}' belongs to project '{existing_slug}', not '{explicit}'"
                    ),
                ));
            }
            return Ok(existing_slug);
        }
        // When the target swarm does not yet exist on the receiver, allow explicit registered
        // `project` (for first-time remote worker dispatch over `/epsilon/rpc/1`, `[D68]`).
        let Some(proj) = explicit_proj else {
            return Err(mesh_rpc_error(
                MeshErrorKind::AuthDenied,
                format!(
                    "{tier} peer is not authorized for swarm '{swarm_id}' (unknown or unassociated with a registered project)"
                ),
            ));
        };
        if let Some(allowed_set) = allowed
            && !allowed_set.contains(&proj)
        {
            return Err(mesh_rpc_error(
                MeshErrorKind::AuthDenied,
                format!("{tier} peer is not authorized for project '{proj}'"),
            ));
        }
        // `[D58]` / `SEC-11` anti-oracle: `Sealed` projects are invisible to non-`OwnerDevice`
        // peers and return the exact same error as an unregistered project.
        let is_unregistered_or_hidden = (tier != NodeTrustTier::OwnerDevice
            && self.is_project_sealed(&proj).await)
            || self
                .project_store()
                .lock()
                .await
                .get(proj.as_str())
                .await
                .is_err();
        if is_unregistered_or_hidden {
            return Err(mesh_rpc_error(
                MeshErrorKind::PolicyDenied,
                format!("project '{proj}' is not registered on this node"),
            ));
        }
        Ok(proj)
    }

    async fn require_swarm_project_param(
        &self,
        params: &Value,
        tier: NodeTrustTier,
    ) -> Result<ProjectSlug, RpcError> {
        let swarm_id_str = params
            .get("swarm_id")
            .and_then(Value::as_str)
            .ok_or_else(|| {
                RpcError::new(
                    RpcError::INVALID_PARAMS,
                    "swarm mutation requires string 'swarm_id'",
                )
            })?;
        validate_id_slug("swarm_id", swarm_id_str)?;
        let swarm_id = SwarmId::from(swarm_id_str);
        self.swarm_project_for(&swarm_id).await.ok_or_else(|| {
            mesh_rpc_error(
                MeshErrorKind::AuthDenied,
                format!(
                    "{tier} peer is not authorized for swarm '{swarm_id}' (unknown or unassociated with a registered project)"
                ),
            )
        })
    }

    async fn require_session_project_param(
        &self,
        params: &Value,
        tier: NodeTrustTier,
    ) -> Result<ProjectSlug, RpcError> {
        let session_id_str = params
            .get("session_id")
            .and_then(Value::as_str)
            .ok_or_else(|| {
                RpcError::new(
                    RpcError::INVALID_PARAMS,
                    "session mutation requires string 'session_id'",
                )
            })?;
        validate_id_slug("session_id", session_id_str)?;
        let session_id = SessionId::from(session_id_str);
        self.require_project_for_session_id(&session_id, tier).await
    }

    async fn require_project_for_session_id(
        &self,
        session_id: &SessionId,
        tier: NodeTrustTier,
    ) -> Result<ProjectSlug, RpcError> {
        if self.is_user_agent_session(session_id).await {
            return Err(mesh_rpc_error(
                MeshErrorKind::AuthDenied,
                format!(
                    "{tier} peer is forbidden from accessing pinned UserAgent session '{session_id}'"
                ),
            ));
        }
        self.session_project_for(session_id).await.ok_or_else(|| {
            mesh_rpc_error(
                MeshErrorKind::AuthDenied,
                format!(
                    "{tier} peer is not authorized for session '{session_id}' (not contained in a registered project)"
                ),
            )
        })
    }

    /// Resolve the owning registered [`ProjectSlug`] for a non-UserAgent session, checking swarm
    /// membership first and then canonical `workspace_path` containment inside a registered
    /// project's `repo_path`.
    pub(crate) async fn session_project_for(&self, session_id: &SessionId) -> Option<ProjectSlug> {
        if self.is_user_agent_session(session_id).await {
            return None;
        }
        let arcs: Vec<Arc<AsyncMutex<epsilon_core::SwarmManager>>> =
            self.swarms_map().lock().await.values().cloned().collect();
        for swarm_arc in arcs {
            let swarm = swarm_arc.lock().await;
            let roster = swarm.roster();
            if roster.members.values().any(|m| &m.session_id == session_id)
                && let Some(ref proj) = roster.project
            {
                return Some(proj.clone());
            }
        }

        // Fall back to checking the session's workspace_path against registered projects.
        if let Some(ws) = self.session_workspace_path_for(session_id).await
            && let Ok((slug, _)) = self.resolve_project_for_canonical_path(&ws, None).await
        {
            return Some(slug);
        }
        None
    }

    /// Canonicalize `raw_path` (resolving all symlinks) and verify it is contained within a
    /// registered project's canonical `repo_path` or a registered swarm worktree belonging to that
    /// project (`SEC-05`, `SEC-06`, `SEC-11`).
    pub(crate) async fn resolve_project_for_canonical_path(
        &self,
        raw_path: &str,
        allowed: Option<&BTreeSet<ProjectSlug>>,
    ) -> Result<(ProjectSlug, PathBuf), RpcError> {
        if raw_path.trim().is_empty() || raw_path.chars().any(|c| c == '\0' || c.is_control()) {
            return Err(RpcError::new(
                RpcError::INVALID_PARAMS,
                "path must be non-empty and must not contain NUL or control characters",
            ));
        }

        let canon_target = tokio::fs::canonicalize(Path::new(raw_path))
            .await
            .map_err(|err| {
                mesh_rpc_error(
                    MeshErrorKind::AuthDenied,
                    format!("failed to canonicalize path '{raw_path}': {err}"),
                )
            })?;

        let projects = self
            .project_store()
            .lock()
            .await
            .list()
            .await
            .map_err(map_core_err)?;

        let mut candidate_roots: Vec<(ProjectSlug, PathBuf)> = Vec::new();
        for proj in projects {
            if let Some(allowed_set) = allowed
                && !allowed_set.contains(&proj.slug)
            {
                continue;
            }
            if let Ok(canon_repo) = tokio::fs::canonicalize(Path::new(&proj.repo_path)).await {
                candidate_roots.push((proj.slug.clone(), canon_repo));
            }
        }

        // Also include canonicalized worktree directories belonging to swarms of allowed projects.
        let swarm_arcs: Vec<Arc<AsyncMutex<epsilon_core::SwarmManager>>> =
            self.swarms_map().lock().await.values().cloned().collect();
        for swarm_arc in swarm_arcs {
            let (proj_opt, member_paths) = {
                let swarm = swarm_arc.lock().await;
                let roster = swarm.roster();
                let paths: Vec<String> = roster
                    .members
                    .values()
                    .map(|m| m.workspace_path.clone())
                    .collect();
                (roster.project.clone(), paths)
            };
            let Some(proj_slug) = proj_opt else {
                continue;
            };
            if let Some(allowed_set) = allowed
                && !allowed_set.contains(&proj_slug)
            {
                continue;
            }
            for mp in member_paths {
                if let Ok(canon_ws) = tokio::fs::canonicalize(Path::new(&mp)).await {
                    candidate_roots.push((proj_slug.clone(), canon_ws));
                }
            }
        }

        // Pick the longest (most specific) canonical root containing `canon_target`.
        let best = candidate_roots
            .into_iter()
            .filter(|(_, root)| canon_target.starts_with(root))
            .max_by_key(|(_, root)| root.components().count());

        match best {
            Some((slug, _)) => Ok((slug, canon_target)),
            None => Err(mesh_rpc_error(
                MeshErrorKind::AuthDenied,
                format!(
                    "path '{}' (canonical '{}') is outside all authorized project roots",
                    raw_path,
                    canon_target.display()
                ),
            )),
        }
    }

    async fn enforce_non_user_agent_read(
        &self,
        method: DaemonRpcMethod,
        params: &Value,
    ) -> Result<(), RpcError> {
        let cos_sids = self.all_cos_session_ids().await;
        let is_cos_sid = |s: &str| cos_sids.contains(&SessionId::from(s));
        let is_cos_scope_str = |s: &str| {
            s == USER_AGENT_SCOPE_ID
                || ScopeId::new(s).is_ok_and(|sc| is_cos_scope_id(&sc))
                || is_cos_sid(s)
        };
        match method {
            DaemonRpcMethod::SessionOpen
            | DaemonRpcMethod::SessionTree
            | DaemonRpcMethod::AgentHealth
            | DaemonRpcMethod::AgentForensics => {
                if params
                    .get("session_id")
                    .and_then(Value::as_str)
                    .is_some_and(is_cos_sid)
                {
                    return Err(mesh_rpc_error(
                        MeshErrorKind::AuthDenied,
                        "non-owner peers are forbidden from reading pinned Chief of Staff session (SEC-11)",
                    ));
                }
            }
            DaemonRpcMethod::TaskStatus => {
                if let Some(task_id_str) = params.get("task_id").and_then(Value::as_str)
                    && let Ok(sid) = self.task_session_id(&TaskId::from(task_id_str)).await
                    && cos_sids.contains(&sid)
                {
                    return Err(mesh_rpc_error(
                        MeshErrorKind::AuthDenied,
                        "non-owner peers are forbidden from reading pinned Chief of Staff tasks (SEC-11)",
                    ));
                }
            }
            DaemonRpcMethod::AgentGet
                if params
                    .get("agent_id")
                    .and_then(Value::as_str)
                    .is_some_and(is_cos_agent_id)
                    || params
                        .get("session_id")
                        .and_then(Value::as_str)
                        .is_some_and(is_cos_sid) =>
            {
                return Err(mesh_rpc_error(
                    MeshErrorKind::AuthDenied,
                    "non-owner peers are forbidden from reading pinned Chief of Staff agent (SEC-11)",
                ));
            }
            DaemonRpcMethod::AgentBranches | DaemonRpcMethod::AgentDigest => {
                if let Some(target) = params.get("target").and_then(Value::as_str) {
                    let _ = self
                        .resolve_agent_tree_target_project(
                            target,
                            NodeTrustTier::DevServer,
                            None,
                            false,
                        )
                        .await?;
                }
            }
            DaemonRpcMethod::CardShow
            | DaemonRpcMethod::CardGet
            | DaemonRpcMethod::CardList
            | DaemonRpcMethod::ArtifactStat
            | DaemonRpcMethod::ArtifactGet
            | DaemonRpcMethod::ArtifactRead
            | DaemonRpcMethod::ArtifactList => {
                if let Some(sc) = params.get("scope_id").and_then(Value::as_str) {
                    if is_cos_scope_str(sc) {
                        return Err(mesh_rpc_error(
                            MeshErrorKind::AuthDenied,
                            "non-owner peers are forbidden from reading Chief of Staff scope (SEC-11)",
                        ));
                    }
                    if let Ok(parsed_sc) = ScopeId::new(sc)
                        && self.is_scope_in_sealed_project(&parsed_sc).await
                    {
                        return Err(mesh_rpc_error(
                            MeshErrorKind::AuthDenied,
                            "non-owner peers are forbidden from reading Sealed project scope (SEC-11)",
                        ));
                    }
                }
                if let Some(sw) = params.get("swarm_id").and_then(Value::as_str) {
                    if is_cos_scope_str(sw) {
                        return Err(mesh_rpc_error(
                            MeshErrorKind::AuthDenied,
                            "non-owner peers are forbidden from reading Chief of Staff scope (SEC-11)",
                        ));
                    }
                    if let Ok(parsed_sw) = ScopeId::new(sw)
                        && self.is_scope_in_sealed_project(&parsed_sw).await
                    {
                        return Err(mesh_rpc_error(
                            MeshErrorKind::AuthDenied,
                            "non-owner peers are forbidden from reading Sealed project scope (SEC-11)",
                        ));
                    }
                }
                if matches!(method, DaemonRpcMethod::CardShow | DaemonRpcMethod::CardGet)
                    && let Some(raw_cid) = params.get("card_id").and_then(Value::as_str)
                {
                    // Reject BOTH canonical `card:<scope>:<id>` AND colon-prefixed `<scope>:<id>`
                    // targeting any CoS scope (`user-agent`, `cos.<slug>`) or `Sealed` project.
                    let (_, inferred) = crate::card_rpc::parse_qualified_card_id(raw_cid);
                    let mut candidate_scopes: Vec<String> = Vec::new();
                    if let Some(sc) = inferred {
                        candidate_scopes.push(sc.as_str().to_owned());
                    }
                    if let Some((prefix, _)) = raw_cid.trim().split_once(':')
                        && !prefix.is_empty()
                        && prefix != "card"
                    {
                        candidate_scopes.push(prefix.trim().to_owned());
                    }
                    for cand in candidate_scopes {
                        if is_cos_scope_str(&cand) {
                            return Err(mesh_rpc_error(
                                MeshErrorKind::AuthDenied,
                                "non-owner peers are forbidden from reading Chief of Staff cards (SEC-11)",
                            ));
                        }
                        if let Ok(parsed_sc) = ScopeId::new(&cand)
                            && self.is_scope_in_sealed_project(&parsed_sc).await
                        {
                            return Err(mesh_rpc_error(
                                MeshErrorKind::AuthDenied,
                                "non-owner peers are forbidden from reading Sealed project cards (SEC-11)",
                            ));
                        }
                    }
                }
                if let Some(sid_str) = params.get("session_id").and_then(Value::as_str) {
                    if is_cos_sid(sid_str) {
                        return Err(mesh_rpc_error(
                            MeshErrorKind::AuthDenied,
                            "non-owner peers are forbidden from reading Chief of Staff artifacts (SEC-11)",
                        ));
                    }
                    if let Some(proj) = self.session_project_for(&SessionId::from(sid_str)).await
                        && self.is_project_sealed(&proj).await
                    {
                        return Err(mesh_rpc_error(
                            MeshErrorKind::AuthDenied,
                            "non-owner peers are forbidden from reading Sealed project artifacts (SEC-11)",
                        ));
                    }
                }
            }
            DaemonRpcMethod::FileStat | DaemonRpcMethod::FileRead | DaemonRpcMethod::FileDiff => {
                if let Some(root_sid) = params
                    .get("file")
                    .and_then(|f| f.get("root"))
                    .and_then(|r| r.get("session_id"))
                    .and_then(Value::as_str)
                    && is_cos_sid(root_sid)
                {
                    return Err(mesh_rpc_error(
                        MeshErrorKind::AuthDenied,
                        "non-owner peers are forbidden from reading Chief of Staff workspace files (SEC-11)",
                    ));
                }
            }
            _ => {}
        }
        Ok(())
    }

    async fn sealed_swarms_and_sessions(
        &self,
        sealed: &BTreeSet<ProjectSlug>,
    ) -> (BTreeSet<SwarmId>, BTreeSet<SessionId>) {
        let mut sealed_swarms = BTreeSet::new();
        let mut sealed_sessions = BTreeSet::new();
        if sealed.is_empty() {
            return (sealed_swarms, sealed_sessions);
        }
        let swarm_arcs: Vec<_> = self.swarms_map().lock().await.values().cloned().collect();
        for swarm_arc in swarm_arcs {
            let swarm = swarm_arc.lock().await;
            let roster = swarm.roster();
            if roster
                .project
                .as_ref()
                .is_some_and(|slug| sealed.contains(slug))
            {
                sealed_swarms.insert(roster.swarm_id.clone());
                for member in roster.members.values() {
                    sealed_sessions.insert(member.session_id.clone());
                }
            }
        }
        (sealed_swarms, sealed_sessions)
    }

    async fn is_sealed_session_value(
        &self,
        item: &Value,
        sealed: &BTreeSet<ProjectSlug>,
        sealed_swarms: &BTreeSet<SwarmId>,
        sealed_sessions: &BTreeSet<SessionId>,
    ) -> bool {
        if sealed.is_empty() {
            return false;
        }
        if item
            .get("project")
            .and_then(Value::as_str)
            .and_then(|s| ProjectSlug::parse(s).ok())
            .is_some_and(|slug| sealed.contains(&slug))
        {
            return true;
        }
        if item
            .get("swarm_id")
            .and_then(Value::as_str)
            .is_some_and(|sw| sealed_swarms.contains(&SwarmId::from(sw)))
        {
            return true;
        }
        if let Some(sid_str) = item.get("session_id").and_then(Value::as_str) {
            let sid = SessionId::from(sid_str);
            if sealed_sessions.contains(&sid) {
                return true;
            }
            if let Some(slug) = self.session_project_for(&sid).await
                && sealed.contains(&slug)
            {
                return true;
            }
        }
        false
    }

    async fn redact_user_agent_from_node_read(&self, method: DaemonRpcMethod, value: &mut Value) {
        let cos_sids = self.all_cos_session_ids().await;
        let is_cos_sid = |item: &Value| {
            item.get("session_id")
                .and_then(Value::as_str)
                .is_some_and(|s| cos_sids.contains(&SessionId::from(s)))
                || item
                    .get("agent_name")
                    .and_then(Value::as_str)
                    .is_some_and(is_cos_agent_id)
        };
        let sealed = self.sealed_project_slugs().await;
        let (sealed_swarms, sealed_sessions) = self.sealed_swarms_and_sessions(&sealed).await;
        match method {
            DaemonRpcMethod::SessionList | DaemonRpcMethod::AgentHealth => {
                if let Some(arr) = value.get_mut("sessions").and_then(Value::as_array_mut) {
                    let mut kept = Vec::with_capacity(arr.len());
                    for item in arr.drain(..) {
                        if !is_cos_sid(&item)
                            && !self
                                .is_sealed_session_value(
                                    &item,
                                    &sealed,
                                    &sealed_swarms,
                                    &sealed_sessions,
                                )
                                .await
                        {
                            kept.push(item);
                        }
                    }
                    *arr = kept;
                }
            }
            DaemonRpcMethod::MeshNodeSummary => {
                if let Some(arr) = value.get_mut("sessions").and_then(Value::as_array_mut) {
                    let mut kept = Vec::with_capacity(arr.len());
                    for item in arr.drain(..) {
                        if !is_cos_sid(&item)
                            && !self
                                .is_sealed_session_value(
                                    &item,
                                    &sealed,
                                    &sealed_swarms,
                                    &sealed_sessions,
                                )
                                .await
                        {
                            kept.push(item);
                        }
                    }
                    *arr = kept;
                }
                // SEC-11: Redact ALL `cos_agents`, `Sealed` projects, `Sealed` swarms, and
                // `Sealed` worker sessions from `MeshNodeSummary` for non-`OwnerDevice` peers.
                if let Some(obj) = value.as_object_mut() {
                    obj.insert("cos_agents".to_owned(), json!([]));
                }
                if !sealed.is_empty() {
                    if let Some(arr) = value.get_mut("projects").and_then(Value::as_array_mut) {
                        arr.retain(|item| {
                            item.get("slug")
                                .and_then(Value::as_str)
                                .and_then(|s| ProjectSlug::parse(s).ok())
                                .is_none_or(|slug| !sealed.contains(&slug))
                        });
                    }
                    if let Some(arr) = value.get_mut("swarms").and_then(Value::as_array_mut) {
                        arr.retain(|item| {
                            let proj_sealed = item
                                .get("project")
                                .and_then(Value::as_str)
                                .and_then(|s| ProjectSlug::parse(s).ok())
                                .is_some_and(|slug| sealed.contains(&slug));
                            let sw_sealed = item
                                .get("swarm_id")
                                .and_then(Value::as_str)
                                .is_some_and(|sw| sealed_swarms.contains(&SwarmId::from(sw)));
                            !proj_sealed && !sw_sealed
                        });
                    }
                }
            }
            DaemonRpcMethod::TaskList => {
                if let Some(arr) = value.get_mut("tasks").and_then(Value::as_array_mut) {
                    let mut kept = Vec::with_capacity(arr.len());
                    for item in arr.drain(..) {
                        if !is_cos_sid(&item)
                            && !self
                                .is_sealed_session_value(
                                    &item,
                                    &sealed,
                                    &sealed_swarms,
                                    &sealed_sessions,
                                )
                                .await
                        {
                            kept.push(item);
                        }
                    }
                    *arr = kept;
                }
            }
            DaemonRpcMethod::ScheduleList => {
                if let Some(arr) = value.get_mut("schedules").and_then(Value::as_array_mut) {
                    let mut kept = Vec::with_capacity(arr.len());
                    for item in arr.drain(..) {
                        if !is_cos_sid(&item)
                            && !self
                                .is_sealed_session_value(
                                    &item,
                                    &sealed,
                                    &sealed_swarms,
                                    &sealed_sessions,
                                )
                                .await
                        {
                            kept.push(item);
                        }
                    }
                    *arr = kept;
                }
            }
            _ => {}
        }
    }

    async fn enforce_non_user_agent_scoped_read_result(
        &self,
        method: DaemonRpcMethod,
        value: &Value,
        verified_remote_cos: Option<&VerifiedRemoteCosCaller>,
    ) -> Result<(), RpcError> {
        if !matches!(method, DaemonRpcMethod::CardShow | DaemonRpcMethod::CardGet) {
            return Ok(());
        }
        let cos_sids = self.all_cos_session_ids().await;
        let is_cos_sid = |s: &str| cos_sids.contains(&SessionId::from(s));
        let is_cos_scope_str = |s: &str| {
            s == USER_AGENT_SCOPE_ID
                || ScopeId::new(s).is_ok_and(|sc| is_cos_scope_id(&sc))
                || is_cos_sid(s)
        };
        let Some(card) = value.get("card") else {
            return Err(mesh_rpc_error(
                MeshErrorKind::AuthDenied,
                "non-owner card response missing 'card' metadata (fail closed, SEC-11)",
            ));
        };
        let Some(scope_str) = card.get("scope_id").and_then(Value::as_str) else {
            return Err(mesh_rpc_error(
                MeshErrorKind::AuthDenied,
                "non-owner card response missing 'scope_id' (fail closed, SEC-11)",
            ));
        };
        if is_cos_scope_str(scope_str) {
            return Err(mesh_rpc_error(
                MeshErrorKind::AuthDenied,
                "non-owner peers are forbidden from reading Chief of Staff cards (SEC-11)",
            ));
        }
        if let Some(from_str) = card.get("from").and_then(Value::as_str)
            && is_cos_agent_id(from_str)
        {
            let self_authored_project_cos = verified_remote_cos.is_some_and(|cos| {
                parse_project_cos_scope_id(&cos.identity.scope_id).is_some()
                    && cos.identity.member_name.as_deref() == Some(from_str)
            });
            if !self_authored_project_cos {
                return Err(mesh_rpc_error(
                    MeshErrorKind::AuthDenied,
                    "non-owner peers are forbidden from reading Chief of Staff cards (SEC-11)",
                ));
            }
        }
        if let Ok(sc) = ScopeId::new(scope_str)
            && self.is_scope_in_sealed_project(&sc).await
        {
            return Err(mesh_rpc_error(
                MeshErrorKind::AuthDenied,
                "non-owner peers are forbidden from reading Sealed project cards (SEC-11)",
            ));
        }
        Ok(())
    }

    /// Infer the target project for a `ScopedRead` RPC so remote Global CoS (`user-agent`)
    /// requests are uniformly checked against `Sealed` project boundaries (`PR-08`).
    async fn infer_scoped_read_target_project(
        &self,
        method: DaemonRpcMethod,
        params: &Value,
    ) -> Option<ProjectSlug> {
        if let Some(raw) = params
            .get("project")
            .or_else(|| params.get("slug"))
            .and_then(Value::as_str)
            && let Ok(slug) = ProjectSlug::parse(raw)
        {
            return Some(slug);
        }
        if let Some(sw) = params.get("swarm_id").and_then(Value::as_str) {
            let swarm_id = SwarmId::from(sw);
            if let Some(proj) = self.swarm_project_for(&swarm_id).await {
                return Some(proj);
            }
        }
        if let Some(sc_str) = params.get("scope_id").and_then(Value::as_str)
            && let Ok(sc) = ScopeId::new(sc_str)
            && let Some(proj) = self.scope_owning_project_including_cos(&sc).await
        {
            return Some(proj);
        }
        if let Some(sid_str) = params.get("session_id").and_then(Value::as_str) {
            let sid = SessionId::from(sid_str);
            if let Some(proj) = self
                .resolve_session_owning_project_including_cos(&sid)
                .await
            {
                return Some(proj);
            }
        }
        if let Some(tid_str) = params.get("task_id").and_then(Value::as_str) {
            let tid = TaskId::from(tid_str);
            if let Ok(info) = self.lookup_task_status(&tid).await
                && let Some(proj) = self
                    .resolve_session_owning_project_including_cos(&info.session_id)
                    .await
            {
                return Some(proj);
            }
        }
        if let Some(sched_id) = params.get("schedule_id").and_then(Value::as_str)
            && let Some(sid) = self.schedule_session_id(&ScheduleId::from(sched_id)).await
            && let Some(proj) = self
                .resolve_session_owning_project_including_cos(&sid)
                .await
        {
            return Some(proj);
        }
        if let Some(raw_card_id) = params
            .get("card_id")
            .or_else(|| params.get("item_id"))
            .and_then(Value::as_str)
        {
            let (bare_card_id, inferred_scope) =
                crate::card_rpc::parse_qualified_card_id(raw_card_id);
            let scope_opt = match inferred_scope {
                Some(sc) => Some(sc),
                None => self.find_local_scope_for_card(&bare_card_id).await.ok(),
            };
            if let Some(scope_id) = scope_opt
                && let Some(proj) = self.scope_owning_project_including_cos(&scope_id).await
            {
                return Some(proj);
            }
        }
        if let Some(ws) = params.get("workspace_path").and_then(Value::as_str)
            && let Ok((proj, _)) = self.resolve_project_for_canonical_path(ws, None).await
        {
            return Some(proj);
        }
        if matches!(
            method,
            DaemonRpcMethod::FileStat | DaemonRpcMethod::FileRead | DaemonRpcMethod::FileDiff
        ) && let Some(root) = params
            .get("file")
            .and_then(|f| f.get("root"))
            .or_else(|| params.get("root"))
            && let Ok(parsed_root) =
                serde_json::from_value::<epsilon_proto::FileRootRef>(root.clone())
            && let Ok(resolved) = self.resolve_file_root(&parsed_root).await
        {
            return resolved.project;
        }
        None
    }

    /// Filter out `Sealed` project entries from `ScopedRead` list responses returned to remote
    /// Global CoS (`user-agent`) callers (`PR-08`, `[D58]`).
    async fn redact_sealed_projects_from_scoped_read(
        &self,
        method: DaemonRpcMethod,
        value: &mut Value,
    ) {
        let sealed = self.sealed_project_slugs().await;
        if sealed.is_empty() {
            return;
        }
        let (sealed_swarms, sealed_sessions) = self.sealed_swarms_and_sessions(&sealed).await;
        match method {
            DaemonRpcMethod::ProjectList => {
                if let Some(arr) = value.get_mut("projects").and_then(Value::as_array_mut) {
                    arr.retain(|p| {
                        p.get("slug")
                            .and_then(Value::as_str)
                            .and_then(|s| ProjectSlug::parse(s).ok())
                            .is_none_or(|slug| !sealed.contains(&slug))
                    });
                }
            }
            DaemonRpcMethod::SwarmList => {
                if let Some(arr) = value.get_mut("swarms").and_then(Value::as_array_mut) {
                    arr.retain(|s| {
                        let proj_sealed = s
                            .get("project")
                            .and_then(Value::as_str)
                            .and_then(|p| ProjectSlug::parse(p).ok())
                            .is_some_and(|slug| sealed.contains(&slug));
                        let sw_sealed = s
                            .get("swarm_id")
                            .and_then(Value::as_str)
                            .is_some_and(|id| sealed_swarms.contains(&SwarmId::from(id)));
                        !proj_sealed && !sw_sealed
                    });
                }
            }
            DaemonRpcMethod::AgentList => {
                if let Some(arr) = value.get_mut("agents").and_then(Value::as_array_mut) {
                    let mut kept = Vec::with_capacity(arr.len());
                    for item in arr.drain(..) {
                        if !self
                            .is_sealed_session_value(
                                &item,
                                &sealed,
                                &sealed_swarms,
                                &sealed_sessions,
                            )
                            .await
                        {
                            kept.push(item);
                        }
                    }
                    *arr = kept;
                    let count = arr.len();
                    if let Some(obj) = value.as_object_mut() {
                        obj.insert("count".to_owned(), Value::from(count));
                    }
                }
                redact_sealed_agent_tree_nodes_array(value, &sealed, &sealed_sessions);
            }
            DaemonRpcMethod::AgentTree | DaemonRpcMethod::AgentDigest => {
                redact_sealed_agent_tree_nodes_array(value, &sealed, &sealed_sessions);
            }
            DaemonRpcMethod::AgentHealth => {
                if let Some(arr) = value.get_mut("sessions").and_then(Value::as_array_mut) {
                    let mut kept = Vec::with_capacity(arr.len());
                    for item in arr.drain(..) {
                        if !self
                            .is_sealed_session_value(
                                &item,
                                &sealed,
                                &sealed_swarms,
                                &sealed_sessions,
                            )
                            .await
                        {
                            kept.push(item);
                        }
                    }
                    *arr = kept;
                }
            }
            DaemonRpcMethod::InboxList => {
                if let Some(arr) = value
                    .get_mut("projection")
                    .and_then(|p| p.get_mut("items"))
                    .and_then(Value::as_array_mut)
                {
                    arr.retain(|item| {
                        let proj_sealed = item
                            .get("project")
                            .and_then(Value::as_str)
                            .and_then(|p| ProjectSlug::parse(p).ok())
                            .is_some_and(|slug| sealed.contains(&slug));
                        let sw_sealed = item
                            .get("swarm_id")
                            .and_then(Value::as_str)
                            .is_some_and(|id| sealed_swarms.contains(&SwarmId::from(id)));
                        !proj_sealed && !sw_sealed
                    });
                }
            }
            _ => {}
        }
    }

    async fn redact_user_agent_from_scoped_read(&self, method: DaemonRpcMethod, value: &mut Value) {
        let cos_sids = self.all_cos_session_ids().await;
        let is_cos_sid = |s: &str| cos_sids.contains(&SessionId::from(s));
        let is_cos_scope_str = |s: &str| {
            s == USER_AGENT_SCOPE_ID
                || ScopeId::new(s).is_ok_and(|sc| is_cos_scope_id(&sc))
                || is_cos_sid(s)
        };
        let sealed = self.sealed_project_slugs().await;
        let (sealed_swarms, sealed_sessions) = self.sealed_swarms_and_sessions(&sealed).await;
        match method {
            DaemonRpcMethod::AgentList => {
                if let Some(arr) = value.get_mut("agents").and_then(Value::as_array_mut) {
                    let mut kept = Vec::with_capacity(arr.len());
                    for item in arr.drain(..) {
                        let is_cos = item
                            .get("agent_id")
                            .and_then(Value::as_str)
                            .is_some_and(is_cos_agent_id)
                            || item
                                .get("session_id")
                                .and_then(Value::as_str)
                                .is_some_and(is_cos_sid);
                        if !is_cos
                            && !self
                                .is_sealed_session_value(
                                    &item,
                                    &sealed,
                                    &sealed_swarms,
                                    &sealed_sessions,
                                )
                                .await
                        {
                            kept.push(item);
                        }
                    }
                    *arr = kept;
                    let count = arr.len();
                    if let Some(obj) = value.as_object_mut() {
                        obj.insert("count".to_owned(), json!(count));
                    }
                }
                redact_cos_and_sealed_agent_tree_nodes_array(
                    value,
                    &cos_sids,
                    &sealed,
                    &sealed_sessions,
                );
            }
            DaemonRpcMethod::AgentTree => {
                if let Some(roots) = value.get_mut("roots").and_then(Value::as_array_mut) {
                    let total = redact_user_agent_tree_nodes(roots, &cos_sids);
                    if let Some(obj) = value.as_object_mut() {
                        obj.insert("total".to_owned(), json!(total));
                    }
                }
                redact_cos_and_sealed_agent_tree_nodes_array(
                    value,
                    &cos_sids,
                    &sealed,
                    &sealed_sessions,
                );
            }
            DaemonRpcMethod::AgentDigest => {
                redact_cos_and_sealed_agent_tree_nodes_array(
                    value,
                    &cos_sids,
                    &sealed,
                    &sealed_sessions,
                );
            }
            DaemonRpcMethod::AgentHealth => {
                if let Some(arr) = value.get_mut("sessions").and_then(Value::as_array_mut) {
                    let mut kept = Vec::with_capacity(arr.len());
                    for item in arr.drain(..) {
                        let is_cos = item
                            .get("session_id")
                            .and_then(Value::as_str)
                            .is_some_and(is_cos_sid);
                        if !is_cos
                            && !self
                                .is_sealed_session_value(
                                    &item,
                                    &sealed,
                                    &sealed_swarms,
                                    &sealed_sessions,
                                )
                                .await
                        {
                            kept.push(item);
                        }
                    }
                    *arr = kept;
                }
            }
            DaemonRpcMethod::CardList => {
                if let Some(arr) = value.get_mut("cards").and_then(Value::as_array_mut) {
                    let mut kept = Vec::with_capacity(arr.len());
                    for item in arr.drain(..) {
                        let sc = item.get("scope_id").and_then(Value::as_str);
                        let from = item.get("from").and_then(Value::as_str);
                        let is_cos =
                            sc.is_some_and(is_cos_scope_str) || from.is_some_and(is_cos_agent_id);
                        let is_sealed = if !sealed.is_empty() {
                            if let Some(sc_str) = sc
                                && let Ok(parsed_sc) = ScopeId::new(sc_str)
                            {
                                self.is_scope_in_sealed_project(&parsed_sc).await
                            } else {
                                false
                            }
                        } else {
                            false
                        };
                        if !is_cos && !is_sealed {
                            kept.push(item);
                        }
                    }
                    *arr = kept;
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
            _ => {}
        }
    }

    pub(crate) async fn enforce_scoped_read_precheck(
        &self,
        tier: NodeTrustTier,
        method: DaemonRpcMethod,
        params: &Value,
        allowed: &BTreeSet<ProjectSlug>,
    ) -> Result<(), RpcError> {
        let deny = |msg: String| mesh_rpc_error(MeshErrorKind::AuthDenied, msg);
        match method {
            DaemonRpcMethod::ProjectList => Ok(()),
            DaemonRpcMethod::ProjectGet => {
                let slug_str = params.get("slug").and_then(Value::as_str).ok_or_else(|| {
                    RpcError::new(
                        RpcError::INVALID_PARAMS,
                        "project.get requires string 'slug'",
                    )
                })?;
                let slug = ProjectSlug::parse(slug_str)
                    .map_err(|msg| RpcError::new(RpcError::INVALID_PARAMS, msg))?;
                if !allowed.contains(&slug) {
                    return Err(deny(format!(
                        "{tier} peer is not authorized for project '{slug}'"
                    )));
                }
                Ok(())
            }
            DaemonRpcMethod::SwarmList
            | DaemonRpcMethod::TelemetryStatus
            | DaemonRpcMethod::MeshBudgetSummary => {
                check_optional_project_param(params, method.as_method_name(), tier, allowed)
            }
            DaemonRpcMethod::SwarmStatus
            | DaemonRpcMethod::SwarmTree
            | DaemonRpcMethod::SwarmSyncStatus
            | DaemonRpcMethod::BoardTail
            | DaemonRpcMethod::BoardList
            | DaemonRpcMethod::BoardThreads => {
                let swarm_id_str =
                    params
                        .get("swarm_id")
                        .and_then(Value::as_str)
                        .ok_or_else(|| {
                            RpcError::new(
                                RpcError::INVALID_PARAMS,
                                format!(
                                    "{} requires string 'swarm_id' for scoped {tier} peer",
                                    method.as_method_name()
                                ),
                            )
                        })?;
                validate_id_slug("swarm_id", swarm_id_str)?;
                let swarm_id = SwarmId::from(swarm_id_str);
                match self.swarm_project_for(&swarm_id).await {
                    Some(slug) if allowed.contains(&slug) => Ok(()),
                    _ => Err(deny(format!(
                        "{tier} peer is not authorized to read swarm '{swarm_id}'"
                    ))),
                }
            }
            DaemonRpcMethod::CardShow | DaemonRpcMethod::CardGet => {
                let swarm_opt = params
                    .get("swarm_id")
                    .and_then(Value::as_str)
                    .filter(|s| !s.trim().is_empty())
                    .map(SwarmId::from);
                let scope_opt = params
                    .get("scope_id")
                    .and_then(Value::as_str)
                    .map(|s| {
                        ScopeId::new(s).map_err(|msg| RpcError::new(RpcError::INVALID_PARAMS, msg))
                    })
                    .transpose()?;
                let (scope_id, _) = crate::card_rpc::resolve_card_scope(swarm_opt, scope_opt)
                    .map_err(|_| {
                        deny(format!(
                            "{} requires explicit string 'swarm_id' or 'scope_id' for scoped {tier} peer",
                            method.as_method_name()
                        ))
                    })?;
                match self.scope_project_for(&scope_id).await {
                    Some(slug) if allowed.contains(&slug) => Ok(()),
                    _ => Err(deny(format!(
                        "{tier} peer is not authorized to read scope '{scope_id}'"
                    ))),
                }
            }
            DaemonRpcMethod::CardList => {
                check_optional_project_param(params, "card.list", tier, allowed)?;
                if let Some(swarm_val) = params.get("swarm_id")
                    && !swarm_val.is_null()
                {
                    let swarm_id_str = swarm_val.as_str().ok_or_else(|| {
                        RpcError::new(
                            RpcError::INVALID_PARAMS,
                            "card.list 'swarm_id' must be a string",
                        )
                    })?;
                    validate_id_slug("swarm_id", swarm_id_str)?;
                    let swarm_id = SwarmId::from(swarm_id_str);
                    match self.swarm_project_for(&swarm_id).await {
                        Some(slug) if allowed.contains(&slug) => {}
                        _ => {
                            return Err(deny(format!(
                                "{tier} peer is not authorized to read swarm '{swarm_id}'"
                            )));
                        }
                    }
                }
                if let Some(scope_val) = params.get("scope_id")
                    && !scope_val.is_null()
                {
                    let scope_str = scope_val.as_str().ok_or_else(|| {
                        RpcError::new(
                            RpcError::INVALID_PARAMS,
                            "card.list 'scope_id' must be a string",
                        )
                    })?;
                    let scope_id = ScopeId::new(scope_str)
                        .map_err(|msg| RpcError::new(RpcError::INVALID_PARAMS, msg))?;
                    match self.scope_project_for(&scope_id).await {
                        Some(slug) if allowed.contains(&slug) => {}
                        _ => {
                            return Err(deny(format!(
                                "{tier} peer is not authorized to read scope '{scope_id}'"
                            )));
                        }
                    }
                }
                Ok(())
            }
            DaemonRpcMethod::ArtifactStat
            | DaemonRpcMethod::ArtifactGet
            | DaemonRpcMethod::ArtifactRead
            | DaemonRpcMethod::ArtifactList => {
                check_optional_project_param(params, method.as_method_name(), tier, allowed)?;
                if let Some(scope_val) = params.get("scope_id")
                    && !scope_val.is_null()
                {
                    let scope_str = scope_val.as_str().ok_or_else(|| {
                        RpcError::new(
                            RpcError::INVALID_PARAMS,
                            format!("{} 'scope_id' must be a string", method.as_method_name()),
                        )
                    })?;
                    let scope_id = ScopeId::new(scope_str)
                        .map_err(|msg| RpcError::new(RpcError::INVALID_PARAMS, msg))?;
                    match self.scope_project_for(&scope_id).await {
                        Some(slug) if allowed.contains(&slug) => {}
                        _ => {
                            return Err(deny(format!(
                                "{tier} peer is not authorized to read artifacts in scope '{scope_id}'"
                            )));
                        }
                    }
                }
                if let Some(sid_val) = params.get("session_id")
                    && !sid_val.is_null()
                {
                    let sid_str = sid_val.as_str().ok_or_else(|| {
                        RpcError::new(
                            RpcError::INVALID_PARAMS,
                            format!("{} 'session_id' must be a string", method.as_method_name()),
                        )
                    })?;
                    validate_id_slug("session_id", sid_str)?;
                    let sid = SessionId::from(sid_str);
                    if !self.is_session_in_allowed_projects(&sid, allowed).await {
                        return Err(deny(format!(
                            "{tier} peer is not authorized for session '{sid}'"
                        )));
                    }
                }
                Ok(())
            }
            DaemonRpcMethod::FileStat | DaemonRpcMethod::FileRead | DaemonRpcMethod::FileDiff => {
                let _ = self
                    .require_file_root_project_param(params, tier, Some(allowed))
                    .await?;
                Ok(())
            }
            DaemonRpcMethod::AgentList
            | DaemonRpcMethod::AgentTree
            | DaemonRpcMethod::InboxList => {
                check_optional_project_param(params, method.as_method_name(), tier, allowed)?;
                if let Some(swarm_val) = params.get("swarm_id")
                    && !swarm_val.is_null()
                {
                    let swarm_id_str = swarm_val.as_str().ok_or_else(|| {
                        RpcError::new(
                            RpcError::INVALID_PARAMS,
                            format!("{} 'swarm_id' must be a string", method.as_method_name()),
                        )
                    })?;
                    validate_id_slug("swarm_id", swarm_id_str)?;
                    let swarm_id = SwarmId::from(swarm_id_str);
                    match self.swarm_project_for(&swarm_id).await {
                        Some(slug) if allowed.contains(&slug) => {}
                        _ => {
                            return Err(deny(format!(
                                "{tier} peer is not authorized to read swarm '{swarm_id}'"
                            )));
                        }
                    }
                }
                Ok(())
            }
            DaemonRpcMethod::AgentDigest => {
                check_optional_project_param(params, method.as_method_name(), tier, allowed)?;
                if let Some(target) = params.get("target").and_then(Value::as_str) {
                    let _ = self
                        .resolve_agent_tree_target_project(target, tier, Some(allowed), false)
                        .await?;
                }
                Ok(())
            }
            DaemonRpcMethod::AgentBranches => {
                let target = params
                    .get("target")
                    .and_then(Value::as_str)
                    .ok_or_else(|| {
                        RpcError::new(
                            RpcError::INVALID_PARAMS,
                            "agent.branches requires string 'target'",
                        )
                    })?;
                let _ = self
                    .resolve_agent_tree_target_project(target, tier, Some(allowed), false)
                    .await?;
                Ok(())
            }
            DaemonRpcMethod::AgentGet => {
                let req_agent_id = params.get("agent_id").and_then(Value::as_str);
                let req_session_id = params.get("session_id").and_then(Value::as_str);
                let req_target = params.get("target").and_then(Value::as_str);
                if req_agent_id.is_none() && req_session_id.is_none() && req_target.is_none() {
                    return Err(RpcError::new(
                        RpcError::INVALID_PARAMS,
                        "agent.get requires string 'agent_id', 'session_id', or 'target'",
                    ));
                }
                if let Some(target) = req_target {
                    let _ = self
                        .resolve_agent_tree_target_project(target, tier, Some(allowed), false)
                        .await?;
                    return Ok(());
                }
                let agents = self.collect_all_agents().await?;
                let authorized = agents.into_iter().any(|agent| {
                    req_agent_id.is_none_or(|id| agent.agent_id == id)
                        && req_session_id.is_none_or(|sid| agent.session_id.as_str() == sid)
                        && agent
                            .project
                            .as_ref()
                            .is_some_and(|proj| allowed.contains(proj))
                });
                if !authorized {
                    return Err(deny(format!(
                        "{tier} peer is not authorized to read requested agent"
                    )));
                }
                Ok(())
            }
            DaemonRpcMethod::SessionOpen
            | DaemonRpcMethod::SessionTree
            | DaemonRpcMethod::AgentForensics => {
                let session_id_str = params
                    .get("session_id")
                    .and_then(Value::as_str)
                    .ok_or_else(|| {
                        RpcError::new(
                            RpcError::INVALID_PARAMS,
                            format!("{} requires string 'session_id'", method.as_method_name()),
                        )
                    })?;
                validate_id_slug("session_id", session_id_str)?;
                let session_id = SessionId::from(session_id_str);
                if !self
                    .is_session_in_allowed_projects(&session_id, allowed)
                    .await
                {
                    return Err(deny(format!(
                        "{tier} peer is not authorized to read session '{session_id}'"
                    )));
                }
                Ok(())
            }
            DaemonRpcMethod::AgentHealth => {
                if let Some(session_id_str) = params.get("session_id").and_then(Value::as_str) {
                    validate_id_slug("session_id", session_id_str)?;
                    let session_id = SessionId::from(session_id_str);
                    if !self
                        .is_session_in_allowed_projects(&session_id, allowed)
                        .await
                    {
                        return Err(deny(format!(
                            "{tier} peer is not authorized to read health for session '{session_id}'"
                        )));
                    }
                }
                Ok(())
            }
            DaemonRpcMethod::TaskStatus => {
                let task_id_str =
                    params
                        .get("task_id")
                        .and_then(Value::as_str)
                        .ok_or_else(|| {
                            RpcError::new(
                                RpcError::INVALID_PARAMS,
                                "task.status requires string 'task_id'",
                            )
                        })?;
                let task_id = TaskId::from(task_id_str);
                let session_id = self.task_session_id(&task_id).await.map_err(|_| {
                    deny(format!(
                        "{tier} peer is not authorized to read task '{task_id}'"
                    ))
                })?;
                if !self
                    .is_session_in_allowed_projects(&session_id, allowed)
                    .await
                {
                    return Err(deny(format!(
                        "{tier} peer is not authorized to read task '{task_id}'"
                    )));
                }
                Ok(())
            }
            DaemonRpcMethod::TelemetrySessions => {
                check_optional_project_param(params, method.as_method_name(), tier, allowed)?;
                if let Some(sid_val) = params.get("session_id")
                    && !sid_val.is_null()
                {
                    let sid_str = sid_val.as_str().ok_or_else(|| {
                        RpcError::new(
                            RpcError::INVALID_PARAMS,
                            format!("{} 'session_id' must be a string", method.as_method_name()),
                        )
                    })?;
                    validate_id_slug("session_id", sid_str)?;
                    let sid = SessionId::from(sid_str);
                    if !self.is_session_in_allowed_projects(&sid, allowed).await {
                        return Err(deny(format!(
                            "{tier} peer is not authorized for session '{sid}'"
                        )));
                    }
                }
                Ok(())
            }
            DaemonRpcMethod::McpServers | DaemonRpcMethod::McpTools => {
                // Already prechecked for canonical workspace_path containment above.
                Ok(())
            }
            _ => Err(deny(format!(
                "{tier} peer is not authorized for '{}'",
                method.as_method_name()
            ))),
        }
    }

    pub(crate) async fn filter_scoped_read_result(
        &self,
        method: DaemonRpcMethod,
        value: &mut Value,
        allowed: &BTreeSet<ProjectSlug>,
    ) {
        match method {
            DaemonRpcMethod::ProjectList => {
                if let Some(arr) = value.get_mut("projects").and_then(Value::as_array_mut) {
                    arr.retain(|item| {
                        item.get("slug")
                            .and_then(Value::as_str)
                            .is_some_and(|s| allowed.contains(&ProjectSlug::from(s)))
                    });
                }
            }
            DaemonRpcMethod::SwarmList => {
                if let Some(arr) = value.get_mut("swarms").and_then(Value::as_array_mut) {
                    arr.retain(|item| {
                        item.get("project")
                            .and_then(Value::as_str)
                            .is_some_and(|s| allowed.contains(&ProjectSlug::from(s)))
                    });
                }
            }
            DaemonRpcMethod::CardList => {
                let allowed_swarms = self.allowed_swarm_id_strings(allowed).await;
                if let Some(arr) = value.get_mut("cards").and_then(Value::as_array_mut) {
                    let mut kept = Vec::with_capacity(arr.len());
                    for item in std::mem::take(arr) {
                        let by_swarm = item
                            .get("swarm_id")
                            .and_then(Value::as_str)
                            .is_some_and(|sw| allowed_swarms.contains(sw));
                        let by_scope = if by_swarm {
                            true
                        } else if let Some(sc_str) = item.get("scope_id").and_then(Value::as_str)
                            && let Ok(sc) = ScopeId::new(sc_str)
                        {
                            self.scope_project_for(&sc)
                                .await
                                .is_some_and(|slug| allowed.contains(&slug))
                        } else {
                            false
                        };
                        if by_scope {
                            kept.push(item);
                        }
                    }
                    *arr = kept;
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
            DaemonRpcMethod::AgentHealth => {
                if let Some(arr) = value.get_mut("sessions").and_then(Value::as_array_mut) {
                    let mut kept = Vec::with_capacity(arr.len());
                    for item in std::mem::take(arr) {
                        let ok = match item.get("session_id").and_then(Value::as_str) {
                            Some(sid) => {
                                self.is_session_in_allowed_projects(&SessionId::from(sid), allowed)
                                    .await
                            }
                            None => false,
                        };
                        if ok {
                            kept.push(item);
                        }
                    }
                    *arr = kept;
                }
            }
            DaemonRpcMethod::AgentList => {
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
                filter_scoped_agent_tree_nodes_array(value, allowed);
            }
            DaemonRpcMethod::AgentTree => {
                if let Some(roots) = value.get_mut("roots").and_then(Value::as_array_mut) {
                    let total = filter_scoped_tree_nodes(roots, allowed);
                    if let Some(obj) = value.as_object_mut() {
                        obj.insert("total".to_owned(), json!(total));
                    }
                }
                filter_scoped_agent_tree_nodes_array(value, allowed);
            }
            DaemonRpcMethod::AgentDigest => {
                filter_scoped_agent_tree_nodes_array(value, allowed);
            }
            DaemonRpcMethod::InboxList => {
                let allowed_swarms = self.allowed_swarm_id_strings(allowed).await;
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
                if let Some(proj_val) = value.get_mut("projection") {
                    if let Ok(mut snapshot) =
                        serde_json::from_value::<InboxProjectionSnapshot>(proj_val.clone())
                    {
                        snapshot
                            .items
                            .retain(|item| match item.project_slug.as_ref() {
                                Some(proj) => allowed.contains(proj),
                                None => item
                                    .swarm_id
                                    .as_ref()
                                    .is_some_and(|sw| allowed_swarms.contains(sw.as_str())),
                            });
                        snapshot.counts = InboxTierCounts::from_items(&snapshot.items);
                        *proj_val = serde_json::to_value(&snapshot).unwrap_or(Value::Null);
                    } else if let Some(proj_obj) = proj_val.as_object_mut() {
                        let mut counts = InboxTierCounts::default();
                        if let Some(items_arr) =
                            proj_obj.get_mut("items").and_then(Value::as_array_mut)
                        {
                            items_arr.retain(|item| {
                                match item.get("project_slug").and_then(Value::as_str) {
                                    Some(proj) => allowed.contains(&ProjectSlug::from(proj)),
                                    None => item
                                        .get("swarm_id")
                                        .and_then(Value::as_str)
                                        .is_some_and(|sw| allowed_swarms.contains(sw)),
                                }
                            });
                            for item in items_arr.iter() {
                                if let Some(tier_str) = item.get("tier").and_then(Value::as_str)
                                    && let Ok(tier) = tier_str.parse::<InboxTier>()
                                {
                                    counts.increment(tier);
                                }
                            }
                        }
                        proj_obj.insert(
                            "counts".to_owned(),
                            serde_json::to_value(counts).unwrap_or(Value::Null),
                        );
                    } else {
                        *proj_val = Value::Null;
                    }
                }
                if let Some(obj) = value.as_object_mut() {
                    obj.insert("pending_count".to_owned(), json!(pending_count));
                    obj.insert("open_cards_count".to_owned(), json!(open_cards_count));
                    obj.insert(
                        "open_decisions_count".to_owned(),
                        json!(open_decisions_count),
                    );
                    obj.insert("open_alerts_count".to_owned(), json!(open_alerts_count));
                    if obj.contains_key("count") {
                        obj.insert("count".to_owned(), json!(items_count));
                    }
                    if obj.contains_key("total_count") {
                        obj.insert("total_count".to_owned(), json!(items_count));
                    }
                    obj.insert("items_count".to_owned(), json!(items_count));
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
            DaemonRpcMethod::TelemetryStatus => {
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

                    let mut total_unique_sessions_audited = 0u32;
                    let mut anomalous_sessions = 0u32;
                    let mut total_tool_errors = 0u32;
                    let mut total_repeated_failed_cmds = 0u32;
                    let mut total_sleep_calls = 0u32;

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
                            total_tool_errors =
                                total_tool_errors.saturating_add(add_u32("total_tool_errors"));
                            total_repeated_failed_cmds = total_repeated_failed_cmds
                                .saturating_add(add_u32("total_repeated_failed_cmds"));
                            total_sleep_calls =
                                total_sleep_calls.saturating_add(add_u32("total_sleep_calls"));
                        }
                    }

                    status_obj.insert(
                        "total_unique_sessions_audited".to_owned(),
                        json!(total_unique_sessions_audited),
                    );
                    status_obj.insert("anomalous_sessions".to_owned(), json!(anomalous_sessions));
                    status_obj.insert("total_tool_errors".to_owned(), json!(total_tool_errors));
                    status_obj.insert(
                        "total_repeated_failed_cmds".to_owned(),
                        json!(total_repeated_failed_cmds),
                    );
                    status_obj.insert("total_sleep_calls".to_owned(), json!(total_sleep_calls));
                    status_obj.insert("avg_cache_hit_ratio".to_owned(), Value::Null);
                    status_obj.insert("in_flight_reflectors".to_owned(), json!(0));
                }
            }
            DaemonRpcMethod::TelemetrySessions => {
                if let Some(arr) = value.get_mut("sessions").and_then(Value::as_array_mut) {
                    arr.retain(|item| {
                        item.get("project")
                            .and_then(Value::as_str)
                            .is_some_and(|s| allowed.contains(&ProjectSlug::from(s)))
                    });
                }
            }

            DaemonRpcMethod::MeshBudgetSummary => {
                if let Some(arr) = value.get_mut("budgets").and_then(Value::as_array_mut) {
                    arr.retain(|item| {
                        item.get("project")
                            .and_then(Value::as_str)
                            .is_some_and(|s| allowed.contains(&ProjectSlug::from(s)))
                    });
                }
            }
            _ => {}
        }
    }

    async fn allowed_swarm_id_strings(&self, allowed: &BTreeSet<ProjectSlug>) -> BTreeSet<String> {
        let arcs: Vec<Arc<AsyncMutex<epsilon_core::SwarmManager>>> =
            self.swarms_map().lock().await.values().cloned().collect();
        let mut out = BTreeSet::new();
        for swarm_arc in arcs {
            let swarm = swarm_arc.lock().await;
            let roster = swarm.roster();
            if roster
                .project
                .as_ref()
                .is_some_and(|slug| allowed.contains(slug))
            {
                out.insert(roster.swarm_id.as_str().to_owned());
            }
        }
        out
    }
}

fn evaluate_dev_server_inbound_policy(
    policy: &epsilon_proto::InboundPolicyConfig,
    caller_peer: &PeerId,
    target_project: &ProjectSlug,
) -> Result<(), RpcError> {
    evaluate_dev_server_inbound_policy_for_rpc(policy, caller_peer, target_project, false)
}

fn evaluate_dev_server_inbound_policy_for_rpc(
    policy: &epsilon_proto::InboundPolicyConfig,
    caller_peer: &PeerId,
    target_project: &ProjectSlug,
    allow_ask_queue: bool,
) -> Result<(), RpcError> {
    let mode_allowed = |mode: InboundPolicyMode| {
        mode == InboundPolicyMode::Auto || (allow_ask_queue && mode == InboundPolicyMode::Ask)
    };
    if policy.per_peer.get(caller_peer) == Some(&InboundPolicyMode::Off) {
        return Err(mesh_rpc_error(
            MeshErrorKind::PolicyDenied,
            format!("dev_server peer '{caller_peer}' is set to 'off' in inbound-policy.json"),
        ));
    }

    if let Some(proj_policy) = policy.per_project.get(target_project) {
        let peer_allowed =
            proj_policy.allowed_peers.is_empty() || proj_policy.allowed_peers.contains(caller_peer);
        if mode_allowed(proj_policy.mode) && peer_allowed {
            return Ok(());
        }
        return Err(mesh_rpc_error(
            MeshErrorKind::PolicyDenied,
            format!(
                "inbound policy denies dev_server peer '{caller_peer}' mutating project '{target_project}' (mode={:?}, peer_allowed={peer_allowed})",
                proj_policy.mode
            ),
        ));
    }

    if let Some(peer_mode) = policy.per_peer.get(caller_peer) {
        if mode_allowed(*peer_mode) {
            return Ok(());
        }
        return Err(mesh_rpc_error(
            MeshErrorKind::PolicyDenied,
            format!(
                "inbound policy denies dev_server peer '{caller_peer}' mutating project '{target_project}' (per_peer={peer_mode:?})"
            ),
        ));
    }

    if mode_allowed(policy.default_dev_server) {
        return Ok(());
    }

    Err(mesh_rpc_error(
        MeshErrorKind::PolicyDenied,
        format!(
            "inbound policy denies dev_server peer '{caller_peer}' mutating project '{target_project}' (default_dev_server={:?}; set policy to 'auto' locally to allow)",
            policy.default_dev_server
        ),
    ))
}

/// Reject any remote inbox/triage forwarding parameters (`peer_id`, `node`, `ssh_host`) so a
/// receiving daemon never bounces an inbound mesh RPC to a third hop (`SEC-10`, ADR 0024).
fn reject_remote_forwarding_params(
    method: DaemonRpcMethod,
    params: &Value,
) -> Result<(), RpcError> {
    for key in ["peer_id", "node", "ssh_host"] {
        if let Some(val) = params.get(key)
            && !val.is_null()
        {
            return Err(mesh_rpc_error(
                MeshErrorKind::AuthDenied,
                format!(
                    "remote '{}' must execute locally on the receiving node; '{}' forwarding is forbidden (SEC-10 anti-hop)",
                    method.as_method_name(),
                    key
                ),
            ));
        }
    }
    Ok(())
}

fn force_bool_param(params: &mut Value, key: &str, value: bool) -> Result<(), RpcError> {
    match params {
        Value::Null => {
            *params = json!({ key: value });
            Ok(())
        }
        Value::Object(map) => {
            map.insert(key.to_owned(), Value::Bool(value));
            Ok(())
        }
        _ => Err(RpcError::new(
            RpcError::INVALID_PARAMS,
            "RPC params must be a JSON object or null",
        )),
    }
}

fn check_optional_project_param(
    params: &Value,
    method: &str,
    tier: NodeTrustTier,
    allowed: &BTreeSet<ProjectSlug>,
) -> Result<(), RpcError> {
    if let Some(slug_val) = params.get("project")
        && !slug_val.is_null()
    {
        let slug_str = slug_val.as_str().ok_or_else(|| {
            RpcError::new(
                RpcError::INVALID_PARAMS,
                format!("{method} 'project' must be a string"),
            )
        })?;
        let slug = ProjectSlug::parse(slug_str)
            .map_err(|msg| RpcError::new(RpcError::INVALID_PARAMS, msg))?;
        if !allowed.contains(&slug) {
            return Err(mesh_rpc_error(
                MeshErrorKind::AuthDenied,
                format!("{tier} peer is not authorized for project '{slug}'"),
            ));
        }
    }
    Ok(())
}

fn agent_tree_node_item_fields(
    item: &Value,
) -> (
    &Value,
    Option<&str>,
    Option<&str>,
    Option<&str>,
    Option<&str>,
) {
    let inner = item.get("node").unwrap_or(item);
    let id = inner
        .get("id")
        .or_else(|| inner.get("agent_id"))
        .and_then(Value::as_str);
    let sid = inner.get("session_id").and_then(Value::as_str);
    let proj = inner.get("project").and_then(Value::as_str);
    let privacy = inner.get("privacy").and_then(Value::as_str);
    (inner, id, sid, proj, privacy)
}

fn redact_sealed_agent_tree_nodes_array(
    value: &mut Value,
    sealed: &BTreeSet<ProjectSlug>,
    sealed_sessions: &BTreeSet<SessionId>,
) {
    let Some(arr) = value.get_mut("nodes").and_then(Value::as_array_mut) else {
        return;
    };
    arr.retain(|item| {
        let (_, _, sid, proj, privacy) = agent_tree_node_item_fields(item);
        let is_sealed_privacy = privacy == Some("sealed");
        let is_sealed_proj = proj
            .and_then(|p| ProjectSlug::parse(p).ok())
            .is_some_and(|slug| sealed.contains(&slug));
        let is_sealed_sid = sid.is_some_and(|s| sealed_sessions.contains(&SessionId::from(s)));
        !is_sealed_privacy && !is_sealed_proj && !is_sealed_sid
    });
    let total = arr.len();
    if value.get("total_nodes").is_some()
        && let Some(obj) = value.as_object_mut()
    {
        obj.insert("total_nodes".to_owned(), json!(total));
    }
}

fn redact_cos_and_sealed_agent_tree_nodes_array(
    value: &mut Value,
    cos_sids: &BTreeSet<SessionId>,
    sealed: &BTreeSet<ProjectSlug>,
    sealed_sessions: &BTreeSet<SessionId>,
) {
    let Some(arr) = value.get_mut("nodes").and_then(Value::as_array_mut) else {
        return;
    };
    arr.retain(|item| {
        let (_, id, sid, proj, privacy) = agent_tree_node_item_fields(item);
        let is_cos = id.is_some_and(|raw| {
            raw == USER_AGENT_SCOPE_ID
                || is_cos_agent_id(raw)
                || ScopeId::new(raw).is_ok_and(|sc| is_cos_scope_id(&sc))
        }) || sid.is_some_and(|s| cos_sids.contains(&SessionId::from(s)));
        let is_private_or_sealed = matches!(privacy, Some("sealed" | "owner_private"));
        let is_sealed_proj = proj
            .and_then(|p| ProjectSlug::parse(p).ok())
            .is_some_and(|slug| sealed.contains(&slug));
        let is_sealed_sid = sid.is_some_and(|s| sealed_sessions.contains(&SessionId::from(s)));
        !is_cos && !is_private_or_sealed && !is_sealed_proj && !is_sealed_sid
    });
    let total = arr.len();
    if value.get("total_nodes").is_some()
        && let Some(obj) = value.as_object_mut()
    {
        obj.insert("total_nodes".to_owned(), json!(total));
    }
}

fn filter_scoped_agent_tree_nodes_array(value: &mut Value, allowed: &BTreeSet<ProjectSlug>) {
    let Some(arr) = value.get_mut("nodes").and_then(Value::as_array_mut) else {
        return;
    };
    arr.retain(|item| {
        let (_, _, _, proj, _) = agent_tree_node_item_fields(item);
        proj.and_then(|p| ProjectSlug::parse(p).ok())
            .is_some_and(|slug| allowed.contains(&slug))
    });
    let total = arr.len();
    if value.get("total_nodes").is_some()
        && let Some(obj) = value.as_object_mut()
    {
        obj.insert("total_nodes".to_owned(), json!(total));
    }
}

fn filter_scoped_tree_nodes(nodes: &mut Vec<Value>, allowed: &BTreeSet<ProjectSlug>) -> usize {
    let mut kept = Vec::with_capacity(nodes.len());
    let mut total = 0usize;
    for mut node in std::mem::take(nodes) {
        let mut child_total = 0usize;
        if let Some(children) = node.get_mut("children").and_then(Value::as_array_mut) {
            child_total = filter_scoped_tree_nodes(children, allowed);
        }
        let self_allowed = node
            .get("agent")
            .and_then(|a| a.get("project"))
            .and_then(Value::as_str)
            .is_some_and(|slug| allowed.contains(&ProjectSlug::from(slug)));
        if self_allowed {
            total += 1 + child_total;
            kept.push(node);
        } else if let Some(children) = node.get_mut("children").and_then(Value::as_array_mut) {
            total += child_total;
            kept.extend(std::mem::take(children));
        }
    }
    *nodes = kept;
    total
}

fn redact_user_agent_tree_nodes(nodes: &mut Vec<Value>, cos_sids: &BTreeSet<SessionId>) -> usize {
    let mut kept = Vec::with_capacity(nodes.len());
    let mut total = 0usize;
    for mut node in std::mem::take(nodes) {
        let mut child_total = 0usize;
        if let Some(children) = node.get_mut("children").and_then(Value::as_array_mut) {
            child_total = redact_user_agent_tree_nodes(children, cos_sids);
        }
        let is_cos = node.get("agent").is_some_and(|a| {
            a.get("agent_id")
                .and_then(Value::as_str)
                .is_some_and(is_cos_agent_id)
                || a.get("session_id")
                    .and_then(Value::as_str)
                    .is_some_and(|s| cos_sids.contains(&SessionId::from(s)))
        });
        if !is_cos {
            total += 1 + child_total;
            kept.push(node);
        } else if let Some(children) = node.get_mut("children").and_then(Value::as_array_mut) {
            total += child_total;
            kept.extend(std::mem::take(children));
        }
    }
    *nodes = kept;
    total
}

fn event_session_id(event: &DaemonEvent) -> Option<&SessionId> {
    match event {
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
        | DaemonEvent::SessionEntryAppended { session_id, .. }
        | DaemonEvent::AgentHealthUpdated { session_id, .. }
        | DaemonEvent::ForensicCaptured { session_id, .. }
        | DaemonEvent::SubprocessStuckDetected { session_id, .. }
        | DaemonEvent::StuckRecoveryStageChanged { session_id, .. }
        | DaemonEvent::TurnRetryScheduled { session_id, .. } => Some(session_id),
        DaemonEvent::TaskExited { task } => Some(&task.session_id),
        DaemonEvent::CardUpserted { .. } => None,
        DaemonEvent::BoardPosted { .. }
        | DaemonEvent::MemberStateChanged { .. }
        | DaemonEvent::SnapshotCatchUp { .. }
        | DaemonEvent::Unknown { .. } => None,
    }
}

/// Map a `CoreError` / `BusError` from dialing `/epsilon/rpc/1` into a structured
/// [`MeshErrorKind`] (`ADR 0024`).
pub(crate) fn classify_bus_dial_error(err: &CoreError) -> MeshErrorKind {
    let msg = err.to_string().to_ascii_lowercase();
    if msg.contains("revoked") {
        MeshErrorKind::PeerRevoked
    } else if msg.contains("expired") {
        MeshErrorKind::CertExpired
    } else if msg.contains("version") || msg.contains("protocol") || msg.contains("skew") {
        MeshErrorKind::VersionSkew
    } else if msg.contains("unauthorized")
        || msg.contains("denied")
        || msg.contains("signature")
        || msg.contains("untrusted")
    {
        MeshErrorKind::AuthDenied
    } else {
        MeshErrorKind::PeerOffline
    }
}

#[cfg(test)]
mod mf7_authz_tests {
    use super::*;
    use crate::DaemonConfig;

    #[tokio::test]
    async fn mf7_agent_health_redacts_pinned_user_agent_and_salvage_rejects_escaped_worktree() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let proj_a = tmp.path().join("project-a");
        let proj_b = tmp.path().join("project-b");
        std::fs::create_dir_all(&proj_a).expect("mkdir proj_a");
        std::fs::create_dir_all(&proj_b).expect("mkdir proj_b");

        let cfg = DaemonConfig::for_home_dir(tmp.path());
        let (state, _rx) = DaemonState::initialize(cfg).await.expect("init daemon");

        // 1. SEC-11: `redact_user_agent_from_scoped_read` MUST drop pinned UserAgent from
        //    `agent.health` responses while keeping ordinary sessions.
        let _ = state
            .handle_request(epsilon_proto::RpcRequest {
                id: epsilon_proto::RpcId::Number(100),
                method: "user_agent.init".to_owned(),
                params: json!({
                    "server_id": "srv-a",
                    "model": "gemini-4-neon",
                }),
            })
            .await;
        let ua_sid = state
            .user_agent_session_id()
            .await
            .expect("pinned user agent session");
        let mut health_payload = json!({
            "watchdog_mode": "observe",
            "enforcement_mode": "observe",
            "sessions": [
                { "session_id": ua_sid.as_str(), "tier": "active" },
                { "session_id": "sess-normal-1", "tier": "active" }
            ]
        });
        state
            .redact_user_agent_from_scoped_read(DaemonRpcMethod::AgentHealth, &mut health_payload)
            .await;
        let sessions = health_payload["sessions"]
            .as_array()
            .expect("sessions array");
        assert_eq!(
            sessions.len(),
            1,
            "MF-7: pinned UserAgent must be redacted from agent.health"
        );
        assert_eq!(sessions[0]["session_id"], json!("sess-normal-1"));

        // 2. Cross-project `agent.salvage` scope escape: register project-a + session bound to
        //    project-a, then verify `enforce_owner_device_project_scope` allows `proj_a` and
        //    denies `proj_b`!
        let reg_resp = state
            .handle_request(epsilon_proto::RpcRequest {
                id: epsilon_proto::RpcId::Number(1),
                method: "project.create".to_owned(),
                params: json!({
                    "slug": "project-a",
                    "repo_path": proj_a.to_str().unwrap(),
                }),
            })
            .await;
        assert!(
            matches!(reg_resp.outcome, epsilon_proto::RpcOutcome::Ok(_)),
            "project.create failed: {:?}",
            reg_resp.outcome
        );
        let created = state
            .handle_request(epsilon_proto::RpcRequest {
                id: epsilon_proto::RpcId::Number(2),
                method: "session.create".to_owned(),
                params: json!({
                    "workspace_path": proj_a.to_str().unwrap(),
                    "title": "proj-a-sess",
                }),
            })
            .await;
        let sid_str = match created.outcome {
            epsilon_proto::RpcOutcome::Ok(v) => v["session_id"].as_str().unwrap().to_owned(),
            epsilon_proto::RpcOutcome::Err(e) => panic!("session.create failed: {e:?}"),
        };

        let mut allowed = BTreeSet::new();
        allowed.insert(ProjectSlug::parse("project-a").expect("slug"));

        let ok_params = json!({
            "session_id": sid_str,
            "worktree_path": proj_a.to_str().unwrap(),
        });
        assert!(
            state
                .enforce_scoped_owner_admin(DaemonRpcMethod::AgentSalvage, &ok_params, &allowed,)
                .await
                .is_ok(),
            "MF-7: worktree_path inside session workspace must be allowed"
        );

        let escape_params = json!({
            "session_id": sid_str,
            "worktree_path": proj_b.to_str().unwrap(),
        });
        assert!(
            state
                .enforce_scoped_owner_admin(
                    DaemonRpcMethod::AgentSalvage,
                    &escape_params,
                    &allowed,
                )
                .await
                .is_err(),
            "MF-7: cross-project worktree_path outside session workspace MUST be denied"
        );

        state.shutdown().await;
    }
}
