//! Pure receiver-side inbound execution policy engine, cryptographic dispatch signing/verification,
//! durable Attention Inbox approval queue, and idempotent dispatch deduplication log
//! (`[D68]`, `[D70]`, `PR-08`, `PR-09`, ADR 0019).
//!
//! Performs zero ambient OS or network I/O and strictly uses `BTreeMap`/`BTreeSet` (ADR 0011).

use std::collections::{BTreeMap, BTreeSet};

use epsilon_proto::{
    ApprovalDecisionKind, ApprovalRecord, ApprovalStatus, DispatchAck, InboundPolicyConfig,
    InboundPolicyMode, MAX_DISPATCH_ID_LEN, MAX_MOBILE_APPROVAL_TTL_MS, NodeTrustTier, PeerId,
    PeerRecord, ProjectSlug, RemoteDispatchOp, RemoteDispatchRequest, SignedMobileApprovalDecision,
    SwarmId, WorkspaceMode,
};
use serde::{Deserialize, Serialize};

use crate::bus::{SignatureSigner, SignatureVerifier, constant_time_eq, sha256_hex};
use crate::error::{CoreError, CoreResult};
use crate::seams::WorkspaceFs;
use crate::swarm::{COORDINATOR_NAME, validate_member_slug};

const MAX_SWARM_ID_LEN: usize = 128;

/// Verified requester identity passed into [`InboundPolicyEngine::evaluate`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InboundRequesterInfo {
    pub peer_id: PeerId,
    pub trust_tier: NodeTrustTier,
    pub allowed_projects: Vec<ProjectSlug>,
    pub revoked: bool,
}

impl InboundRequesterInfo {
    /// Construct requester info from a [`PeerRecord`] and revocation flag from `PeerStore`.
    pub fn from_peer_record(record: &PeerRecord, store_revoked: bool) -> Self {
        Self {
            peer_id: record.peer_id.clone(),
            trust_tier: record.cert.claims.trust_tier,
            allowed_projects: record.cert.claims.allowed_projects.clone(),
            revoked: record.revoked || store_revoked,
        }
    }
}

/// All deterministic inputs required to evaluate an inbound [`RemoteDispatchRequest`].
#[derive(Debug, Clone)]
pub struct InboundEvalContext<'a> {
    pub request: &'a RemoteDispatchRequest,
    pub now_ms: u64,
    pub local_tier: NodeTrustTier,
    pub requester: Option<&'a InboundRequesterInfo>,
    pub registered_projects: &'a BTreeSet<ProjectSlug>,
    pub active_remote_workers: usize,
    pub has_swarm_approval: bool,
}

/// Deterministic admission outcome returned by [`InboundPolicyEngine::evaluate`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum InboundDecision {
    Admit,
    Ask,
    Deny { reason: String },
    Expired { reason: String },
}

/// Fail-closed validation of `<home>/inbound-policy.json` (`[D68]`, `PR-08`, ADR 0019).
///
/// Rejects:
/// - `default_unknown != Off`
/// - `default_ephemeral_vm == Auto` on `NodeTrustTier::OwnerDevice`
/// - `max_dispatch_ttl_ms == 0`
/// - `max_concurrent_remote_workers == 0`
/// - invalid `ProjectSlug` keys or invalid `PeerId` entries
pub fn validate_policy_config(
    cfg: &InboundPolicyConfig,
    local_tier: NodeTrustTier,
) -> CoreResult<()> {
    if cfg.default_unknown != InboundPolicyMode::Off {
        return Err(CoreError::InvalidState(format!(
            "inbound policy must keep default_unknown='off' (got '{}')",
            cfg.default_unknown
        )));
    }
    if local_tier == NodeTrustTier::OwnerDevice
        && cfg.default_ephemeral_vm == InboundPolicyMode::Auto
    {
        return Err(CoreError::InvalidState(
            "owner_device inbound policy forbids default_ephemeral_vm='auto' ([D68])".to_owned(),
        ));
    }
    if cfg.max_dispatch_ttl_ms == 0 {
        return Err(CoreError::InvalidEntry(
            "inbound policy max_dispatch_ttl_ms must be > 0".to_owned(),
        ));
    }
    if cfg.max_concurrent_remote_workers == 0 {
        return Err(CoreError::InvalidEntry(
            "inbound policy max_concurrent_remote_workers must be > 0".to_owned(),
        ));
    }
    for (slug, proj_policy) in &cfg.per_project {
        ProjectSlug::parse(slug.as_str()).map_err(CoreError::InvalidEntry)?;
        for peer in &proj_policy.allowed_peers {
            PeerId::parse(peer.as_str()).map_err(CoreError::InvalidEntry)?;
        }
    }
    for peer in cfg.per_peer.keys() {
        PeerId::parse(peer.as_str()).map_err(CoreError::InvalidEntry)?;
    }
    Ok(())
}

/// Pure deterministic receiver-side inbound execution policy engine (`[D68]`, ADR 0019).
#[derive(Debug, Clone)]
pub struct InboundPolicyEngine {
    config: InboundPolicyConfig,
}

impl InboundPolicyEngine {
    /// Construct a validated policy engine for `local_tier`, failing closed on invalid config.
    pub fn new(config: InboundPolicyConfig, local_tier: NodeTrustTier) -> CoreResult<Self> {
        validate_policy_config(&config, local_tier)?;
        Ok(Self { config })
    }

    pub fn config(&self) -> &InboundPolicyConfig {
        &self.config
    }

    /// Evaluate an inbound [`RemoteDispatchRequest`] strictly fail-closed (`[D68]`, `PR-08`):
    /// 1. TTL and clock window check (prevents stale dispatches executing after laptop wake).
    /// 2. Peer trust & revocation check (`default_unknown = off`).
    /// 3. `EphemeralVm` certificate `allowed_projects` scope check.
    /// 4. Registered local project + isolated `Worktree`/`Fork` + concurrency cap check.
    /// 5. Tier/project/peer mode resolution with hard `OwnerDevice` `EphemeralVm` clamp away from
    ///    `Auto` and `ApproveForSwarm`.
    pub fn evaluate(&self, ctx: &InboundEvalContext<'_>) -> InboundDecision {
        if let Err(err) = validate_policy_config(&self.config, ctx.local_tier) {
            return InboundDecision::Deny {
                reason: format!("invalid local inbound policy configuration: {err}"),
            };
        }

        let req = ctx.request;

        // 1. TTL & clock window FIRST (waking a sleeping laptop never executes stale dispatches).
        if req.expires_at_ms <= req.issued_at_ms {
            return InboundDecision::Expired {
                reason: format!(
                    "dispatch '{}' has invalid validity window [{}, {})",
                    req.dispatch_id, req.issued_at_ms, req.expires_at_ms
                ),
            };
        }
        if ctx.now_ms < req.issued_at_ms {
            return InboundDecision::Expired {
                reason: format!(
                    "dispatch '{}' is not yet valid at {} (issued_at_ms={})",
                    req.dispatch_id, ctx.now_ms, req.issued_at_ms
                ),
            };
        }
        if ctx.now_ms >= req.expires_at_ms {
            return InboundDecision::Expired {
                reason: format!(
                    "dispatch '{}' expired at {} (now_ms={})",
                    req.dispatch_id, req.expires_at_ms, ctx.now_ms
                ),
            };
        }
        let ttl_ms = req.expires_at_ms.saturating_sub(req.issued_at_ms);
        if ttl_ms > self.config.max_dispatch_ttl_ms {
            return InboundDecision::Expired {
                reason: format!(
                    "dispatch '{}' TTL {}ms exceeds max_dispatch_ttl_ms {}ms",
                    req.dispatch_id, ttl_ms, self.config.max_dispatch_ttl_ms
                ),
            };
        }

        // 2. Peer trust (unknown, un-enrolled, or revoked -> fail closed `off`).
        let Some(requester) = ctx.requester else {
            return InboundDecision::Deny {
                reason: format!(
                    "requester peer '{}' is unknown or un-enrolled (default_unknown=off)",
                    req.requester_peer
                ),
            };
        };
        if requester.peer_id != req.requester_peer {
            return InboundDecision::Deny {
                reason: format!(
                    "requester identity mismatch: context '{}' != request '{}'",
                    requester.peer_id, req.requester_peer
                ),
            };
        }
        if requester.revoked {
            return InboundDecision::Deny {
                reason: format!("requester peer '{}' is revoked", req.requester_peer),
            };
        }

        // 3. EphemeralVm certificate project scope enforcement (`[D67]`, `PR-08`).
        if requester.trust_tier == NodeTrustTier::EphemeralVm
            && !requester.allowed_projects.iter().any(|p| p == &req.project)
        {
            return InboundDecision::Deny {
                reason: format!(
                    "ephemeral_vm peer '{}' is not authorized for project '{}'",
                    req.requester_peer, req.project
                ),
            };
        }

        // 4. Local registered project + isolated workspace + concurrency limit guards (`[D68]`).
        if !ctx.registered_projects.contains(&req.project) {
            return InboundDecision::Deny {
                reason: format!(
                    "project '{}' is not registered on this node (arbitrary remote paths forbidden)",
                    req.project
                ),
            };
        }
        if let RemoteDispatchOp::SpawnMember { workspace_mode, .. } = &req.op {
            if !matches!(
                workspace_mode,
                WorkspaceMode::Worktree | WorkspaceMode::Fork
            ) {
                return InboundDecision::Deny {
                    reason: format!(
                        "remote spawn_member forbids workspace_mode '{workspace_mode:?}'; only isolated 'worktree' or 'fork' is allowed"
                    ),
                };
            }
            if ctx.active_remote_workers >= self.config.max_concurrent_remote_workers {
                return InboundDecision::Deny {
                    reason: format!(
                        "max_concurrent_remote_workers limit reached ({} >= {})",
                        ctx.active_remote_workers, self.config.max_concurrent_remote_workers
                    ),
                };
            }
        }

        // 5. Tier & policy resolution with hard OwnerDevice EphemeralVm guard (`[D68]`).
        let is_ephemeral_to_owner = ctx.local_tier == NodeTrustTier::OwnerDevice
            && requester.trust_tier == NodeTrustTier::EphemeralVm;

        let effective_mode = if is_ephemeral_to_owner {
            // Hard-blocked from `Auto` on OwnerDevice regardless of per_project, per_peer, or
            // ApproveForSwarm: default is `Off`, or `Ask` ONLY when explicitly configured in
            // `per_peer` or `default_ephemeral_vm == Ask`.
            match self.config.per_peer.get(&req.requester_peer).copied() {
                Some(InboundPolicyMode::Ask) => InboundPolicyMode::Ask,
                Some(InboundPolicyMode::Off) => InboundPolicyMode::Off,
                Some(InboundPolicyMode::Auto) => {
                    return InboundDecision::Deny {
                        reason: format!(
                            "ephemeral_vm peer '{}' is hard-blocked from 'auto' on owner_device ([D68])",
                            req.requester_peer
                        ),
                    };
                }
                None => match self.config.default_ephemeral_vm {
                    InboundPolicyMode::Ask => InboundPolicyMode::Ask,
                    InboundPolicyMode::Off | InboundPolicyMode::Auto => InboundPolicyMode::Off,
                },
            }
        } else if let Some(&peer_mode) = self.config.per_peer.get(&req.requester_peer) {
            peer_mode
        } else if let Some(proj_policy) = self.config.per_project.get(&req.project) {
            if proj_policy.allowed_peers.is_empty()
                || proj_policy.allowed_peers.contains(&req.requester_peer)
            {
                proj_policy.mode
            } else {
                InboundPolicyMode::Off
            }
        } else {
            match requester.trust_tier {
                NodeTrustTier::OwnerDevice => InboundPolicyMode::Auto,
                NodeTrustTier::DevServer => self.config.default_dev_server,
                NodeTrustTier::EphemeralVm => self.config.default_ephemeral_vm,
            }
        };

        match effective_mode {
            InboundPolicyMode::Off => InboundDecision::Deny {
                reason: format!(
                    "inbound execution policy resolved to 'off' for peer '{}' (tier={}) on project '{}'",
                    req.requester_peer, requester.trust_tier, req.project
                ),
            },
            InboundPolicyMode::Auto => InboundDecision::Admit,
            InboundPolicyMode::Ask => {
                if !is_ephemeral_to_owner && ctx.has_swarm_approval {
                    InboundDecision::Admit
                } else {
                    InboundDecision::Ask
                }
            }
        }
    }
}

// -----------------------------------------------------------------------------
// Cryptographic Signing & Verification Helpers (`PR-08`)
// -----------------------------------------------------------------------------

/// Compute the canonical SHA-256 hex digest over `req.canonical_payload_bytes()`.
pub fn compute_dispatch_payload_sha256_hex(req: &RemoteDispatchRequest) -> String {
    sha256_hex(&req.canonical_payload_bytes())
}

/// Validate structural fields, compute `payload_sha256_hex`, and Ed25519-sign a
/// [`RemoteDispatchRequest`].
pub fn sign_dispatch_request(
    mut req: RemoteDispatchRequest,
    signer: &dyn SignatureSigner,
) -> CoreResult<RemoteDispatchRequest> {
    validate_dispatch_request_structure(&req)?;
    req.payload_sha256_hex = compute_dispatch_payload_sha256_hex(&req);
    let sig = signer.sign(&req.canonical_signing_bytes());
    if sig.is_empty() {
        return Err(CoreError::InvalidState(
            "dispatch request signer returned empty signature".to_owned(),
        ));
    }
    req.signature_hex = sig;
    Ok(req)
}

/// Strictly verify a received [`RemoteDispatchRequest`] fail-closed (`PR-08`):
/// - Structural bounds (`dispatch_id`, `PeerId`, `SwarmId`, `ProjectSlug`, member slug)
/// - `req.requester_peer == transport_peer_id`
/// - `req.target_peer == local_peer_id`
/// - `req.swarm_id` / `req.project` consistency with `req.op`
/// - `payload_sha256_hex` matches recomputed `compute_dispatch_payload_sha256_hex(req)`
/// - Ed25519 signature verifies over `req.canonical_signing_bytes()`
pub fn verify_dispatch_request(
    req: &RemoteDispatchRequest,
    transport_peer_id: &PeerId,
    local_peer_id: &PeerId,
    requester_public_key_hex: &str,
    verifier: &dyn SignatureVerifier,
) -> CoreResult<()> {
    validate_dispatch_request_structure(req)?;

    if req.requester_peer != *transport_peer_id {
        return Err(CoreError::InvalidState(format!(
            "dispatch '{}' requester_peer '{}' does not match authenticated transport peer '{}'",
            req.dispatch_id, req.requester_peer, transport_peer_id
        )));
    }
    if req.target_peer != *local_peer_id {
        return Err(CoreError::InvalidState(format!(
            "dispatch '{}' target_peer '{}' does not match local peer '{}'",
            req.dispatch_id, req.target_peer, local_peer_id
        )));
    }

    let expected_sha = compute_dispatch_payload_sha256_hex(req);
    if !constant_time_eq(expected_sha.as_bytes(), req.payload_sha256_hex.as_bytes()) {
        return Err(CoreError::InvalidState(format!(
            "dispatch '{}' payload_sha256_hex mismatch",
            req.dispatch_id
        )));
    }
    if req.signature_hex.is_empty()
        || !verifier.verify(
            requester_public_key_hex,
            &req.canonical_signing_bytes(),
            &req.signature_hex,
        )
    {
        return Err(CoreError::InvalidState(format!(
            "dispatch '{}' failed Ed25519 signature verification",
            req.dispatch_id
        )));
    }
    Ok(())
}

/// Sign a [`DispatchAck`] with the local node's Ed25519 identity key.
pub fn sign_dispatch_ack(
    mut ack: DispatchAck,
    signer: &dyn SignatureSigner,
) -> CoreResult<DispatchAck> {
    validate_dispatch_id("dispatch_id", &ack.dispatch_id)?;
    PeerId::parse(ack.responder_peer.as_str()).map_err(CoreError::InvalidEntry)?;
    let sig = signer.sign(&ack.canonical_bytes());
    if sig.is_empty() {
        return Err(CoreError::InvalidState(
            "dispatch ack signer returned empty signature".to_owned(),
        ));
    }
    ack.signature_hex = sig;
    Ok(ack)
}

/// Verify a received [`DispatchAck`] against the authenticated responder peer (`PR-08`).
pub fn verify_dispatch_ack(
    ack: &DispatchAck,
    expected_responder_peer: &PeerId,
    responder_public_key_hex: &str,
    verifier: &dyn SignatureVerifier,
) -> CoreResult<()> {
    validate_dispatch_id("dispatch_id", &ack.dispatch_id)?;
    PeerId::parse(ack.responder_peer.as_str()).map_err(CoreError::InvalidEntry)?;
    if ack.responder_peer != *expected_responder_peer {
        return Err(CoreError::InvalidState(format!(
            "dispatch ack '{}' responder_peer '{}' does not match authenticated peer '{}'",
            ack.dispatch_id, ack.responder_peer, expected_responder_peer
        )));
    }
    if ack.signature_hex.is_empty()
        || !verifier.verify(
            responder_public_key_hex,
            &ack.canonical_bytes(),
            &ack.signature_hex,
        )
    {
        return Err(CoreError::InvalidState(format!(
            "dispatch ack '{}' failed Ed25519 signature verification",
            ack.dispatch_id
        )));
    }
    Ok(())
}

/// Validate structural fields and sign an owner [`SignedMobileApprovalDecision`] (`[D70]`, `PR-08`).
pub fn sign_mobile_approval_decision(
    mut decision: SignedMobileApprovalDecision,
    owner_signer: &dyn SignatureSigner,
) -> CoreResult<SignedMobileApprovalDecision> {
    validate_mobile_approval_structure(&decision)?;
    let sig = owner_signer.sign(&decision.canonical_bytes());
    if sig.is_empty() {
        return Err(CoreError::InvalidState(
            "mobile approval signer returned empty signature".to_owned(),
        ));
    }
    decision.signature_hex = sig;
    Ok(decision)
}

/// Strictly verify an owner-signed mobile Attention Inbox approval decision fail-closed
/// (`[D49]`, `[D52]`, `[D70]`, `PR-08`, ADR 0019):
/// 1. `owner_public_key_hex` must be 64 lowercase hex AND in `authorized_owner_pubkeys`
///    (constant-time scan over Mesh Root CA pubkey and active non-revoked `OwnerDevice` peers).
/// 2. `decision.target_peer_id == *local_peer_id`.
/// 3. `decision.approval_id == expected_approval.approval_id` and
///    `decision.dispatch_id == expected_approval.dispatch_id`, and `expected_approval` is `Pending`.
/// 4. Constant-time `decision.payload_sha256_hex == expected_approval.payload_sha256_hex`.
/// 5. Strict clock window: `issued_at_ms < expires_at_ms`, `now_ms >= issued_at_ms`,
///    `now_ms < expires_at_ms`, `expires_at_ms - issued_at_ms <= MAX_MOBILE_APPROVAL_TTL_MS`,
///    and `now_ms < expected_approval.expires_at_ms`.
/// 6. Valid Ed25519 signature over `decision.canonical_bytes()` under `decision.owner_public_key_hex`.
pub fn verify_mobile_approval_decision(
    decision: &SignedMobileApprovalDecision,
    expected_approval: &ApprovalRecord,
    local_peer_id: &PeerId,
    authorized_owner_pubkeys: &BTreeSet<String>,
    now_ms: u64,
    verifier: &dyn SignatureVerifier,
) -> CoreResult<()> {
    validate_mobile_approval_structure(decision)?;

    if authorized_owner_pubkeys.is_empty() {
        return Err(CoreError::InvalidState(
            "no authorized owner public keys configured; rejecting mobile approval fail-closed"
                .to_owned(),
        ));
    }
    let mut authorized_match = false;
    for candidate in authorized_owner_pubkeys {
        if is_strict_64_lower_hex(candidate)
            && constant_time_eq(
                candidate.as_bytes(),
                decision.owner_public_key_hex.as_bytes(),
            )
        {
            authorized_match = true;
        }
    }
    if !authorized_match {
        return Err(CoreError::InvalidState(format!(
            "mobile approval '{}' signer '{}' is not an authorized Mesh Root CA or active OwnerDevice",
            decision.approval_id, decision.owner_public_key_hex
        )));
    }

    if decision.target_peer_id != *local_peer_id {
        return Err(CoreError::InvalidState(format!(
            "mobile approval '{}' target_peer_id '{}' does not match local peer '{}'",
            decision.approval_id, decision.target_peer_id, local_peer_id
        )));
    }
    if decision.approval_id != expected_approval.approval_id {
        return Err(CoreError::InvalidState(format!(
            "mobile approval id '{}' does not match expected approval '{}'",
            decision.approval_id, expected_approval.approval_id
        )));
    }
    if decision.dispatch_id != expected_approval.dispatch_id {
        return Err(CoreError::InvalidState(format!(
            "mobile approval '{}' dispatch_id '{}' does not match expected '{}'",
            decision.approval_id, decision.dispatch_id, expected_approval.dispatch_id
        )));
    }
    if expected_approval.status != ApprovalStatus::Pending {
        return Err(CoreError::InvalidState(format!(
            "mobile approval '{}' cannot be applied because approval is already {}",
            decision.approval_id, expected_approval.status
        )));
    }
    if !is_strict_64_lower_hex(&expected_approval.payload_sha256_hex)
        || !constant_time_eq(
            decision.payload_sha256_hex.as_bytes(),
            expected_approval.payload_sha256_hex.as_bytes(),
        )
    {
        return Err(CoreError::InvalidState(format!(
            "mobile approval '{}' payload_sha256_hex mismatch",
            decision.approval_id
        )));
    }

    if now_ms < decision.issued_at_ms {
        return Err(CoreError::InvalidState(format!(
            "mobile approval '{}' is not yet valid at {} (issued_at_ms={})",
            decision.approval_id, now_ms, decision.issued_at_ms
        )));
    }
    if now_ms >= decision.expires_at_ms {
        return Err(CoreError::InvalidState(format!(
            "mobile approval '{}' expired at {} (now_ms={now_ms})",
            decision.approval_id, decision.expires_at_ms
        )));
    }
    if now_ms >= expected_approval.expires_at_ms {
        return Err(CoreError::InvalidState(format!(
            "pending approval '{}' expired at {} (now_ms={now_ms})",
            expected_approval.approval_id, expected_approval.expires_at_ms
        )));
    }

    if decision.signature_hex.is_empty()
        || !verifier.verify(
            &decision.owner_public_key_hex,
            &decision.canonical_bytes(),
            &decision.signature_hex,
        )
    {
        return Err(CoreError::InvalidState(format!(
            "mobile approval '{}' failed Ed25519 signature verification",
            decision.approval_id
        )));
    }

    Ok(())
}

fn validate_mobile_approval_structure(decision: &SignedMobileApprovalDecision) -> CoreResult<()> {
    validate_dispatch_id("approval_id", &decision.approval_id)?;
    validate_dispatch_id("dispatch_id", &decision.dispatch_id)?;
    PeerId::parse(decision.target_peer_id.as_str()).map_err(CoreError::InvalidEntry)?;
    if !is_strict_64_lower_hex(&decision.payload_sha256_hex) {
        return Err(CoreError::InvalidEntry(
            "invalid payload_sha256_hex: must be 64 lowercase hex characters".to_owned(),
        ));
    }
    if !is_strict_64_lower_hex(&decision.owner_public_key_hex) {
        return Err(CoreError::InvalidEntry(
            "invalid owner_public_key_hex: must be 64 lowercase hex characters".to_owned(),
        ));
    }
    if let Some(reason) = &decision.reason {
        if reason.len() > 512 {
            return Err(CoreError::InvalidEntry(
                "mobile approval reason exceeds 512 bytes".to_owned(),
            ));
        }
        if reason.chars().any(|c| c == '\0' || c.is_control()) {
            return Err(CoreError::InvalidEntry(
                "mobile approval reason must not contain control characters".to_owned(),
            ));
        }
    }
    if decision.expires_at_ms <= decision.issued_at_ms {
        return Err(CoreError::InvalidEntry(format!(
            "mobile approval '{}' has invalid validity window [{}, {})",
            decision.approval_id, decision.issued_at_ms, decision.expires_at_ms
        )));
    }
    let ttl_ms = decision.expires_at_ms.saturating_sub(decision.issued_at_ms);
    if ttl_ms > MAX_MOBILE_APPROVAL_TTL_MS {
        return Err(CoreError::InvalidEntry(format!(
            "mobile approval '{}' TTL {ttl_ms}ms exceeds MAX_MOBILE_APPROVAL_TTL_MS {MAX_MOBILE_APPROVAL_TTL_MS}ms",
            decision.approval_id
        )));
    }
    Ok(())
}

fn is_strict_64_lower_hex(raw: &str) -> bool {
    raw.len() == 64 && raw.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

fn validate_dispatch_request_structure(req: &RemoteDispatchRequest) -> CoreResult<()> {
    validate_dispatch_id("dispatch_id", &req.dispatch_id)?;
    PeerId::parse(req.requester_peer.as_str()).map_err(CoreError::InvalidEntry)?;
    PeerId::parse(req.target_peer.as_str()).map_err(CoreError::InvalidEntry)?;
    validate_dispatch_swarm_id(req.swarm_id.as_str())?;
    ProjectSlug::parse(req.project.as_str()).map_err(CoreError::InvalidEntry)?;

    if req.op.swarm_id() != &req.swarm_id {
        return Err(CoreError::InvalidEntry(format!(
            "dispatch '{}' op swarm_id '{}' does not match envelope swarm_id '{}'",
            req.dispatch_id,
            req.op.swarm_id(),
            req.swarm_id
        )));
    }
    validate_member_slug(req.op.member_name())?;
    match &req.op {
        RemoteDispatchOp::SpawnMember {
            project,
            member_name,
            git_bundle_b64,
            git_ref,
            ..
        } => {
            if project != &req.project {
                return Err(CoreError::InvalidEntry(format!(
                    "dispatch '{}' op project '{}' does not match envelope project '{}'",
                    req.dispatch_id, project, req.project
                )));
            }
            if member_name == COORDINATOR_NAME {
                return Err(CoreError::InvalidEntry(
                    "remote spawn_member cannot use reserved member name 'coordinator'".to_owned(),
                ));
            }
            if git_bundle_b64.is_some() != git_ref.is_some() {
                return Err(CoreError::InvalidEntry(
                    "remote spawn_member must specify both git_bundle_b64 and git_ref together"
                        .to_owned(),
                ));
            }
        }
        RemoteDispatchOp::KillMember { member_name, .. } => {
            if member_name == COORDINATOR_NAME {
                return Err(CoreError::InvalidEntry(
                    "remote kill_member cannot kill reserved member 'coordinator'".to_owned(),
                ));
            }
        }
        RemoteDispatchOp::CancelTurn { .. } => {}
    }
    Ok(())
}

fn validate_dispatch_id(field: &str, raw: &str) -> CoreResult<()> {
    if raw.is_empty() || raw.len() > MAX_DISPATCH_ID_LEN {
        return Err(CoreError::InvalidEntry(format!(
            "invalid {field}: must be 1..={MAX_DISPATCH_ID_LEN} bytes"
        )));
    }
    if raw.chars().any(|c| c == '\0' || c.is_control()) {
        return Err(CoreError::InvalidEntry(format!(
            "invalid {field}: contains NUL or control characters"
        )));
    }
    Ok(())
}

fn validate_dispatch_swarm_id(raw: &str) -> CoreResult<()> {
    let bytes = raw.as_bytes();
    if bytes.is_empty() || bytes.len() > MAX_SWARM_ID_LEN {
        return Err(CoreError::InvalidEntry(format!(
            "invalid swarm_id '{raw}': must be 1..={MAX_SWARM_ID_LEN} bytes"
        )));
    }
    if !bytes[0].is_ascii_alphanumeric() {
        return Err(CoreError::InvalidEntry(format!(
            "invalid swarm_id '{raw}': must start with an ASCII alphanumeric character"
        )));
    }
    if raw.contains("..")
        || !bytes
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || *b == b'-' || *b == b'_' || *b == b'.')
    {
        return Err(CoreError::InvalidEntry(format!(
            "invalid swarm_id '{raw}': disallowed characters"
        )));
    }
    Ok(())
}

// -----------------------------------------------------------------------------
// Durable Append-Only ApprovalQueueStore (`<home>/mesh/approvals.jsonl`)
// -----------------------------------------------------------------------------

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
enum ApprovalLogEntry {
    Enqueued(Box<ApprovalRecord>),
    Decided {
        approval_id: String,
        status: ApprovalStatus,
        decided_at_ms: u64,
        decided_by: String,
    },
}

/// Pure deterministic Attention Inbox approval store backed by append-only JSONL via
/// [`WorkspaceFs`] (`[D70]`, ADR 0019).
#[derive(Debug, Clone)]
pub struct ApprovalQueueStore {
    path: String,
    records: BTreeMap<String, ApprovalRecord>,
    by_dispatch_key: BTreeMap<(PeerId, String), String>,
    swarm_grants: BTreeMap<(PeerId, SwarmId, ProjectSlug), u64>,
}

impl ApprovalQueueStore {
    pub fn new(path: impl Into<String>) -> Self {
        Self {
            path: path.into(),
            records: BTreeMap::new(),
            by_dispatch_key: BTreeMap::new(),
            swarm_grants: BTreeMap::new(),
        }
    }

    /// Load and replay all entries from an append-only `approvals.jsonl` file.
    pub async fn load(fs: &dyn WorkspaceFs, path: impl Into<String>) -> CoreResult<Self> {
        let path = path.into();
        let mut store = Self::new(path.clone());
        if !fs.exists(&path).await? {
            return Ok(store);
        }
        let raw = fs.read_to_string(&path).await?;
        for (line_idx, line) in raw.lines().enumerate() {
            let trimmed = line.trim();
            if trimmed.is_empty() {
                continue;
            }
            let entry: ApprovalLogEntry = serde_json::from_str(trimmed).map_err(|err| {
                CoreError::InvalidEntry(format!(
                    "corrupt approval log entry at line {} of '{path}': {err}",
                    line_idx + 1
                ))
            })?;
            match entry {
                ApprovalLogEntry::Enqueued(rec) => {
                    let rec = *rec;
                    let key = (rec.requester_peer.clone(), rec.dispatch_id.clone());
                    if !store.by_dispatch_key.contains_key(&key)
                        && !store.records.contains_key(&rec.approval_id)
                    {
                        store.by_dispatch_key.insert(key, rec.approval_id.clone());
                        if rec.status == ApprovalStatus::ApprovedForSwarm {
                            store.swarm_grants.insert(
                                (
                                    rec.requester_peer.clone(),
                                    rec.swarm_id.clone(),
                                    rec.project.clone(),
                                ),
                                rec.decided_at_ms.unwrap_or(rec.created_at_ms),
                            );
                        }
                        store.records.insert(rec.approval_id.clone(), rec);
                    }
                }
                ApprovalLogEntry::Decided {
                    approval_id,
                    status,
                    decided_at_ms,
                    decided_by,
                } => {
                    if let Some(rec) = store.records.get_mut(&approval_id) {
                        rec.status = status;
                        rec.decided_at_ms = Some(decided_at_ms);
                        rec.decided_by = Some(decided_by);
                        if status == ApprovalStatus::ApprovedForSwarm {
                            store.swarm_grants.insert(
                                (
                                    rec.requester_peer.clone(),
                                    rec.swarm_id.clone(),
                                    rec.project.clone(),
                                ),
                                decided_at_ms,
                            );
                        }
                    }
                }
            }
        }
        Ok(store)
    }

    pub fn path(&self) -> &str {
        &self.path
    }

    pub fn get(&self, approval_id: &str) -> Option<&ApprovalRecord> {
        self.records.get(approval_id)
    }

    pub fn get_by_dispatch_id(
        &self,
        requester_peer: &PeerId,
        dispatch_id: &str,
    ) -> Option<&ApprovalRecord> {
        self.by_dispatch_key
            .get(&(requester_peer.clone(), dispatch_id.to_owned()))
            .and_then(|id| self.records.get(id))
    }

    /// Look up an existing approval entry scoped strictly to `(requester_peer, dispatch_id)` and
    /// verify constant-time `payload_sha256_hex` equality (`PR-08`).
    ///
    /// Fails closed on payload digest mismatch so a requester cannot reuse a `dispatch_id` with a
    /// different payload.
    pub fn lookup_by_dispatch_verified(
        &self,
        requester_peer: &PeerId,
        dispatch_id: &str,
        payload_sha256_hex: &str,
    ) -> CoreResult<Option<&ApprovalRecord>> {
        let Some(existing) = self.get_by_dispatch_id(requester_peer, dispatch_id) else {
            return Ok(None);
        };
        if !constant_time_eq(
            existing.payload_sha256_hex.as_bytes(),
            payload_sha256_hex.as_bytes(),
        ) {
            return Err(CoreError::InvalidState(format!(
                "dispatch '{dispatch_id}' from '{requester_peer}' payload_sha256_hex does not match existing approval '{}'",
                existing.approval_id
            )));
        }
        Ok(Some(existing))
    }

    /// Enqueue a pending approval item idempotently by `(request.requester_peer, request.dispatch_id)`
    /// bound to `request.payload_sha256_hex`.
    ///
    /// Duplicate deliveries with identical `(requester_peer, dispatch_id, payload_sha256_hex)`
    /// return the existing [`ApprovalRecord`] without creating a second inbox entry; mismatched
    /// payload digests fail closed without mutating state.
    pub async fn enqueue_pending(
        &mut self,
        fs: &dyn WorkspaceFs,
        approval_id: impl Into<String>,
        requester_label: impl Into<String>,
        requester_tier: NodeTrustTier,
        request: RemoteDispatchRequest,
        now_ms: u64,
    ) -> CoreResult<ApprovalRecord> {
        let approval_id = approval_id.into();
        validate_dispatch_id("approval_id", &approval_id)?;
        validate_dispatch_id("dispatch_id", &request.dispatch_id)?;

        if let Some(existing) = self.lookup_by_dispatch_verified(
            &request.requester_peer,
            &request.dispatch_id,
            &request.payload_sha256_hex,
        )? {
            return Ok(existing.clone());
        }
        if self.records.contains_key(&approval_id) {
            return Err(CoreError::InvalidState(format!(
                "approval_id '{approval_id}' already exists"
            )));
        }

        let record = ApprovalRecord {
            approval_id: approval_id.clone(),
            dispatch_id: request.dispatch_id.clone(),
            requester_peer: request.requester_peer.clone(),
            requester_label: requester_label.into(),
            requester_tier,
            swarm_id: request.swarm_id.clone(),
            project: request.project.clone(),
            op_summary: request.op.op_summary(),
            payload_sha256_hex: request.payload_sha256_hex.clone(),
            expires_at_ms: request.expires_at_ms,
            request,
            status: ApprovalStatus::Pending,
            created_at_ms: now_ms,
            decided_at_ms: None,
            decided_by: None,
        };

        let entry = ApprovalLogEntry::Enqueued(Box::new(record.clone()));
        let line = serde_json::to_string(&entry)
            .map_err(|err| CoreError::InvalidEntry(err.to_string()))?;
        fs.append_line(&self.path, &line).await?;

        self.by_dispatch_key.insert(
            (record.requester_peer.clone(), record.dispatch_id.clone()),
            record.approval_id.clone(),
        );
        self.records
            .insert(record.approval_id.clone(), record.clone());
        Ok(record)
    }

    /// Apply an owner decision (`ApproveOnce`, `ApproveForSwarm`, or `Deny`) to a pending approval.
    ///
    /// Fails closed on unknown `approval_id`, already-decided items, or expired items
    /// (`now_ms >= expires_at_ms`).
    pub async fn decide(
        &mut self,
        fs: &dyn WorkspaceFs,
        approval_id: &str,
        decision: ApprovalDecisionKind,
        decided_by: impl Into<String>,
        now_ms: u64,
    ) -> CoreResult<ApprovalRecord> {
        let decided_by = decided_by.into();
        let current = self
            .records
            .get(approval_id)
            .ok_or_else(|| CoreError::NotFound(format!("approval '{approval_id}'")))?
            .clone();

        if current.status != ApprovalStatus::Pending {
            return Err(CoreError::InvalidState(format!(
                "approval '{approval_id}' is already {}",
                current.status
            )));
        }
        if now_ms >= current.expires_at_ms {
            let expire_entry = ApprovalLogEntry::Decided {
                approval_id: approval_id.to_owned(),
                status: ApprovalStatus::Expired,
                decided_at_ms: now_ms,
                decided_by: "system:expired".to_owned(),
            };
            let line = serde_json::to_string(&expire_entry)
                .map_err(|err| CoreError::InvalidEntry(err.to_string()))?;
            fs.append_line(&self.path, &line).await?;
            if let Some(rec) = self.records.get_mut(approval_id) {
                rec.status = ApprovalStatus::Expired;
                rec.decided_at_ms = Some(now_ms);
                rec.decided_by = Some("system:expired".to_owned());
            }
            return Err(CoreError::InvalidState(format!(
                "approval '{approval_id}' expired at {} (now_ms={now_ms})",
                current.expires_at_ms
            )));
        }

        let next_status = match decision {
            ApprovalDecisionKind::ApproveOnce => ApprovalStatus::ApprovedOnce,
            ApprovalDecisionKind::ApproveForSwarm => ApprovalStatus::ApprovedForSwarm,
            ApprovalDecisionKind::Deny => ApprovalStatus::Denied,
        };

        let entry = ApprovalLogEntry::Decided {
            approval_id: approval_id.to_owned(),
            status: next_status,
            decided_at_ms: now_ms,
            decided_by: decided_by.clone(),
        };
        let line = serde_json::to_string(&entry)
            .map_err(|err| CoreError::InvalidEntry(err.to_string()))?;
        fs.append_line(&self.path, &line).await?;

        let updated = {
            let rec = self
                .records
                .get_mut(approval_id)
                .ok_or_else(|| CoreError::NotFound(format!("approval '{approval_id}'")))?;
            rec.status = next_status;
            rec.decided_at_ms = Some(now_ms);
            rec.decided_by = Some(decided_by);
            rec.clone()
        };

        if next_status == ApprovalStatus::ApprovedForSwarm {
            self.swarm_grants.insert(
                (
                    updated.requester_peer.clone(),
                    updated.swarm_id.clone(),
                    updated.project.clone(),
                ),
                now_ms,
            );
        }

        Ok(updated)
    }

    /// Return `true` iff `(requester_peer, swarm_id, project)` holds a durable
    /// `ApprovedForSwarm` grant active at `now_ms`.
    pub fn has_swarm_approval(
        &self,
        requester_peer: &PeerId,
        swarm_id: &SwarmId,
        project: &ProjectSlug,
        now_ms: u64,
    ) -> bool {
        self.swarm_grants
            .get(&(requester_peer.clone(), swarm_id.clone(), project.clone()))
            .is_some_and(|&granted_at_ms| now_ms >= granted_at_ms)
    }

    /// List approval records deterministically sorted by `(created_at_ms, approval_id)`,
    /// projecting any timed-out pending items to [`ApprovalStatus::Expired`].
    pub fn list(&self, pending_only: bool, now_ms: u64) -> Vec<ApprovalRecord> {
        let mut out: Vec<ApprovalRecord> = self
            .records
            .values()
            .map(|rec| {
                let mut cloned = rec.clone();
                if cloned.status == ApprovalStatus::Pending && now_ms >= cloned.expires_at_ms {
                    cloned.status = ApprovalStatus::Expired;
                }
                cloned
            })
            .filter(|rec| !pending_only || rec.status == ApprovalStatus::Pending)
            .collect();
        out.sort_by(|a, b| {
            (a.created_at_ms, a.approval_id.as_str())
                .cmp(&(b.created_at_ms, b.approval_id.as_str()))
        });
        out
    }
}

// -----------------------------------------------------------------------------
// Durable Append-Only DispatchDedupLog (`<home>/mesh/dispatch_dedup.jsonl`)
// -----------------------------------------------------------------------------

/// Scoped final dispatch deduplication entry binding `(requester_peer, dispatch_id, payload_sha256_hex)`
/// to the first final [`DispatchAck`] (`[D68]`, `PR-08`, ADR 0019).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DispatchDedupEntry {
    pub requester_peer: PeerId,
    pub payload_sha256_hex: String,
    pub ack: DispatchAck,
}

/// Pure deterministic idempotent deduplication log for final [`DispatchAck`] outcomes backed by
/// append-only `<home>/mesh/dispatch_dedup.jsonl` (`[D68]`, `PR-08`, ADR 0019).
///
/// Keyed strictly by `(requester_peer, dispatch_id)` and verified against `payload_sha256_hex`
/// in constant time so no peer can read, collide with, or poison another peer's dispatch state.
#[derive(Debug, Clone)]
pub struct DispatchDedupLog {
    path: String,
    entries: BTreeMap<(PeerId, String), DispatchDedupEntry>,
}

impl DispatchDedupLog {
    pub fn new(path: impl Into<String>) -> Self {
        Self {
            path: path.into(),
            entries: BTreeMap::new(),
        }
    }

    /// Load persisted final acknowledgements from `dispatch_dedup.jsonl`.
    pub async fn load(fs: &dyn WorkspaceFs, path: impl Into<String>) -> CoreResult<Self> {
        let path = path.into();
        let mut log = Self::new(path.clone());
        if !fs.exists(&path).await? {
            return Ok(log);
        }
        let raw = fs.read_to_string(&path).await?;
        for (line_idx, line) in raw.lines().enumerate() {
            let trimmed = line.trim();
            if trimmed.is_empty() {
                continue;
            }
            let entry: DispatchDedupEntry = serde_json::from_str(trimmed).map_err(|err| {
                CoreError::InvalidEntry(format!(
                    "corrupt dispatch dedup entry at line {} of '{path}': {err}",
                    line_idx + 1
                ))
            })?;
            if entry.ack.status.is_final() {
                let key = (entry.requester_peer.clone(), entry.ack.dispatch_id.clone());
                log.entries.entry(key).or_insert(entry);
            }
        }
        Ok(log)
    }

    pub fn path(&self) -> &str {
        &self.path
    }

    pub fn get(&self, requester_peer: &PeerId, dispatch_id: &str) -> Option<&DispatchDedupEntry> {
        self.entries
            .get(&(requester_peer.clone(), dispatch_id.to_owned()))
    }

    /// Look up a cached final [`DispatchAck`] scoped strictly to `(requester_peer, dispatch_id)`
    /// and verify constant-time `payload_sha256_hex` equality (`PR-08`).
    ///
    /// Fails closed on payload digest mismatch without leaking or mutating the cached entry.
    pub fn lookup_verified(
        &self,
        requester_peer: &PeerId,
        dispatch_id: &str,
        payload_sha256_hex: &str,
    ) -> CoreResult<Option<&DispatchAck>> {
        let Some(entry) = self.get(requester_peer, dispatch_id) else {
            return Ok(None);
        };
        if !constant_time_eq(
            entry.payload_sha256_hex.as_bytes(),
            payload_sha256_hex.as_bytes(),
        ) {
            return Err(CoreError::InvalidState(format!(
                "dispatch '{dispatch_id}' from '{requester_peer}' payload_sha256_hex mismatch against cached dedup entry"
            )));
        }
        Ok(Some(&entry.ack))
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Record a final [`DispatchAck`] idempotently bound to `(requester_peer, dispatch_id, payload_sha256_hex)`.
    ///
    /// Preserves the first final outcome per `(requester_peer, dispatch_id)`, fails closed if an
    /// existing entry has a different `payload_sha256_hex`, and rejects non-final
    /// `PendingApproval` acknowledgements.
    pub async fn record(
        &mut self,
        fs: &dyn WorkspaceFs,
        requester_peer: PeerId,
        payload_sha256_hex: impl Into<String>,
        ack: DispatchAck,
    ) -> CoreResult<DispatchAck> {
        let payload_sha256_hex = payload_sha256_hex.into();
        validate_dispatch_id("dispatch_id", &ack.dispatch_id)?;
        PeerId::parse(requester_peer.as_str()).map_err(CoreError::InvalidEntry)?;
        if payload_sha256_hex.is_empty() {
            return Err(CoreError::InvalidEntry(
                "dispatch dedup payload_sha256_hex must not be empty".to_owned(),
            ));
        }
        if !ack.status.is_final() {
            return Err(CoreError::InvalidState(format!(
                "cannot record non-final PendingApproval ack for '{}' in DispatchDedupLog",
                ack.dispatch_id
            )));
        }
        if let Some(existing) =
            self.lookup_verified(&requester_peer, &ack.dispatch_id, &payload_sha256_hex)?
        {
            return Ok(existing.clone());
        }
        let entry = DispatchDedupEntry {
            requester_peer: requester_peer.clone(),
            payload_sha256_hex,
            ack: ack.clone(),
        };
        let line = serde_json::to_string(&entry)
            .map_err(|err| CoreError::InvalidEntry(err.to_string()))?;
        fs.append_line(&self.path, &line).await?;
        self.entries
            .insert((requester_peer, ack.dispatch_id.clone()), entry);
        Ok(ack)
    }
}
