//! Pure receiver-side inbound execution policy engine, cryptographic dispatch signing/verification,
//! durable Attention Inbox approval queue, and idempotent dispatch deduplication log
//! (`[D68]`, `[D70]`, `PR-08`, `PR-09`, ADR 0019).
//!
//! Performs zero ambient OS or network I/O and strictly uses `BTreeMap`/`BTreeSet` (ADR 0011).

use std::collections::{BTreeMap, BTreeSet};

use epsilon_proto::{
    ApprovalDecisionKind, ApprovalRecord, ApprovalStatus, Card, CardKind, CardLifecycleState,
    CardPayload, CardResponsePayload, CardTriageOp, DispatchAck, InboundPolicyConfig,
    InboundPolicyMode, MAX_DISPATCH_ID_LEN, NodeTrustTier, PeerId, PeerRecord, ProjectSlug,
    RemoteDispatchOp, RemoteDispatchRequest, ScopeId, SwarmId, WorkspaceMode,
};
use serde::{Deserialize, Serialize};

use crate::bus::{
    CardTriageState, ScopeSyncEnvelope, ScopeSyncLog, ScopeSyncOpKind, SignatureSigner,
    SignatureVerifier, constant_time_eq, sha256_hex,
};
use crate::error::{CoreError, CoreResult};
use crate::scope_stream::{ScopeStreamProjection, project_scope_stream};
use crate::seams::WorkspaceFs;
use crate::swarm::{COORDINATOR_NAME, OWNER_ACTOR_NAME, SYSTEM_ACTOR_NAME, validate_member_slug};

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
        if let Some(workspace_mode) = req.op.spawn_workspace_mode() {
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

pub use epsilon_crypto::{
    canonical_mobile_approval_payload, sign_mobile_approval_decision,
    verify_mobile_approval_decision,
};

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
        }
        | RemoteDispatchOp::SpawnMemberNoStart {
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
// Strictly-Local Non-Replicated Approval Scope (`scopes/__local_approvals/sync.jsonl`)
// (`[D68]`, `[D70]`, `PR-01`, `PR-02`, `PR-08`, ADR 0021)
// -----------------------------------------------------------------------------

/// Legacy `PR-02` read-only deserializer for pre-W1-3 `<home>/mesh/approvals.jsonl` lines.
#[derive(Debug, Clone, Deserialize)]
#[cfg_attr(test, derive(Serialize))]
#[serde(tag = "kind", rename_all = "snake_case")]
enum LegacyApprovalLogEntry {
    Enqueued(Box<ApprovalRecord>),
    Decided {
        approval_id: String,
        status: ApprovalStatus,
        decided_at_ms: u64,
        decided_by: String,
    },
}

/// Strictly-local, non-replicated receiver-attested approval scope backed by [`ScopeSyncLog`]
/// (`scopes/__local_approvals/sync.jsonl`, mode `0600`) (`[D68]`, `[D70]`, `PR-08`).
///
/// Every enqueued remote dispatch approval is persisted as a native `CardKind::Approval`
/// [`ScopeSyncOpKind::Card`] signed by the local daemon identity key, and every decision /
/// triage is persisted as a native [`ScopeSyncOpKind::CardResponse`] /
/// [`ScopeSyncOpKind::CardTriage`] using the exact same [`project_scope_stream`] engine as
/// ordinary Board Cards.
#[derive(Debug, Clone)]
pub struct LocalApprovalScope {
    path: String,
    log: ScopeSyncLog,
    records: BTreeMap<String, ApprovalRecord>,
    by_dispatch_key: BTreeMap<(PeerId, String), String>,
    swarm_grants: BTreeMap<(PeerId, SwarmId, ProjectSlug), u64>,
}

impl LocalApprovalScope {
    pub fn new(path: impl Into<String>) -> Self {
        Self {
            path: path.into(),
            log: ScopeSyncLog::new(ScopeId::local_approvals()),
            records: BTreeMap::new(),
            by_dispatch_key: BTreeMap::new(),
            swarm_grants: BTreeMap::new(),
        }
    }

    /// Load and replay all signed local approval envelopes from `sync_path`
    /// (`<home>/scopes/__local_approvals/sync.jsonl`).
    pub async fn load(fs: &dyn WorkspaceFs, sync_path: impl Into<String>) -> CoreResult<Self> {
        Self::load_with_legacy(fs, sync_path, None).await
    }

    /// Load `sync_path` with a lossless `PR-02` read-only fallback decoding legacy
    /// `<home>/mesh/approvals.jsonl` entries BEFORE canonical `sync.jsonl` so legacy
    /// `Enqueued` records always precede subsequent `sync.jsonl` decisions in causal order.
    pub async fn load_with_legacy(
        fs: &dyn WorkspaceFs,
        sync_path: impl Into<String>,
        legacy_approvals_path: Option<&str>,
    ) -> CoreResult<Self> {
        let sync_path = sync_path.into();
        let mut log = ScopeSyncLog::new(ScopeId::local_approvals());

        // 1. Read-only PR-02 import of legacy `<home>/mesh/approvals.jsonl` FIRST.
        if let Some(legacy_path) = legacy_approvals_path
            && fs.exists(legacy_path).await?
        {
            let raw = fs.read_to_string(legacy_path).await?;
            let legacy_peer = PeerId::from("legacy-local-approvals");
            let mut seq: u64 = log.clock().get(&legacy_peer);
            for (line_idx, line) in raw.lines().enumerate() {
                let trimmed = line.trim();
                if trimmed.is_empty() {
                    continue;
                }
                if let Ok(env) = serde_json::from_str::<ScopeSyncEnvelope>(trimmed) {
                    let _ = log.reload_persisted_envelope(env)?;
                    continue;
                }
                let entry: LegacyApprovalLogEntry =
                    serde_json::from_str(trimmed).map_err(|err| {
                        CoreError::InvalidEntry(format!(
                            "corrupt legacy approval log entry at line {} of '{legacy_path}': {err}",
                            line_idx + 1
                        ))
                    })?;
                match entry {
                    LegacyApprovalLogEntry::Enqueued(rec) => {
                        let rec = *rec;
                        if log.seen_op_ids().contains(&rec.approval_id) {
                            continue;
                        }
                        seq = seq.saturating_add(1);
                        let mut clock = log.clock().clone();
                        clock.entries.insert(legacy_peer.clone(), seq);
                        let env = ScopeSyncEnvelope {
                            op_id: rec.approval_id.clone(),
                            scope_id: ScopeId::local_approvals(),
                            swarm_id: None,
                            author_peer: legacy_peer.clone(),
                            lamport_ts: log.next_lamport_ts(),
                            clock,
                            created_at_ms: rec.created_at_ms,
                            kind: build_approval_card_op(&rec, None),
                            signature_hex: "legacy-approvals-jsonl".to_owned(),
                        };
                        log.reload_persisted_envelope(env)?;
                    }
                    LegacyApprovalLogEntry::Decided {
                        approval_id,
                        status,
                        decided_at_ms,
                        decided_by,
                    } => {
                        let op_id = format!("legacy-decide-{approval_id}-{}", line_idx + 1);
                        if log.seen_op_ids().contains(&op_id) {
                            continue;
                        }
                        seq = seq.saturating_add(1);
                        let mut clock = log.clock().clone();
                        clock.entries.insert(legacy_peer.clone(), seq);
                        let (action, next_state) = approval_status_to_card_action(status);
                        let env = ScopeSyncEnvelope {
                            op_id,
                            scope_id: ScopeId::local_approvals(),
                            swarm_id: None,
                            author_peer: legacy_peer.clone(),
                            lamport_ts: log.next_lamport_ts(),
                            clock,
                            created_at_ms: decided_at_ms,
                            kind: ScopeSyncOpKind::CardResponse {
                                from: decided_by,
                                mentions: Vec::new(),
                                body: format!("Approval decision: {action}"),
                                thread_id: Some(approval_id.clone()),
                                reply_to: Some(approval_id.clone()),
                                payload: CardResponsePayload {
                                    card_id: approval_id,
                                    selected_choices: Vec::new(),
                                    action: Some(action.to_owned()),
                                    text: None,
                                    data_json: None,
                                    next_state: Some(next_state),
                                    delivery_status: None,
                                    resumed_targets: Vec::new(),
                                },
                                delegated_by: None,
                            },
                            signature_hex: "legacy-approvals-jsonl".to_owned(),
                        };
                        log.reload_persisted_envelope(env)?;
                    }
                }
            }
        }

        // 2. Replay canonical `scopes/__local_approvals/sync.jsonl` on top.
        log.replay_jsonl_into(fs, &sync_path).await?;

        let mut scope = Self {
            path: sync_path,
            log,
            records: BTreeMap::new(),
            by_dispatch_key: BTreeMap::new(),
            swarm_grants: BTreeMap::new(),
        };
        scope.rebuild_index();
        Ok(scope)
    }

    fn rebuild_index(&mut self) {
        let proj = project_scope_stream(&self.log, 0);
        self.records = proj.approval_records;
        self.swarm_grants = proj.swarm_grants;
        self.by_dispatch_key.clear();
        for rec in self.records.values() {
            self.by_dispatch_key.insert(
                (rec.requester_peer.clone(), rec.dispatch_id.clone()),
                rec.approval_id.clone(),
            );
        }
    }

    pub fn path(&self) -> &str {
        &self.path
    }

    pub fn log(&self) -> &ScopeSyncLog {
        &self.log
    }

    /// Project the full unified [`ScopeStreamProjection`] (cards, triage, recommendations,
    /// approval records) for `__local_approvals` at `now_ms`.
    pub fn project(&self, now_ms: u64) -> ScopeStreamProjection {
        project_scope_stream(&self.log, now_ms)
    }

    /// Return all projected `CardKind::Approval` [`Card`]s in `__local_approvals`.
    pub fn project_cards(&self, now_ms: u64) -> Vec<Card> {
        project_scope_stream(&self.log, now_ms).cards
    }

    /// Return unified durable [`CardTriageState`] map for approval cards in `__local_approvals`.
    pub fn project_triage(&self, now_ms: u64) -> BTreeMap<String, CardTriageState> {
        project_scope_stream(&self.log, now_ms).triage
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

    /// Enqueue a pending receiver-attested `CardKind::Approval` idempotently by
    /// `(request.requester_peer, request.dispatch_id)` bound to `request.payload_sha256_hex`,
    /// signed by the local daemon Ed25519 identity key (`[D68]`, `[D70]`, `PR-08`).
    #[allow(clippy::too_many_arguments)]
    pub async fn enqueue_pending(
        &mut self,
        fs: &dyn WorkspaceFs,
        approval_id: impl Into<String>,
        requester_label: impl Into<String>,
        requester_tier: NodeTrustTier,
        request: RemoteDispatchRequest,
        now_ms: u64,
        local_peer: &PeerId,
        signer: &dyn SignatureSigner,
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

        let kind = build_approval_card_op(&record, Some(local_peer.clone()));
        let env =
            self.log
                .create_signed_envelope(approval_id, local_peer.clone(), now_ms, kind, signer);
        self.log.apply_verified_local_envelope(env.clone())?;
        ScopeSyncLog::append_jsonl(fs, &self.path, &env).await?;
        self.rebuild_index();
        Ok(record)
    }

    /// Apply an owner decision (`ApproveOnce`, `ApproveForSwarm`, or `Deny`) to a pending
    /// local approval card by appending a signed [`ScopeSyncOpKind::CardResponse`] to
    /// `scopes/__local_approvals/sync.jsonl` (`[D68]`, `[D70]`, `PR-08`).
    ///
    /// Fails closed on unknown `approval_id`, already-decided items, or expired items
    /// (`now_ms >= expires_at_ms`).
    #[allow(clippy::too_many_arguments)]
    pub async fn decide(
        &mut self,
        fs: &dyn WorkspaceFs,
        approval_id: &str,
        decision: ApprovalDecisionKind,
        decided_by: impl Into<String>,
        now_ms: u64,
        local_peer: &PeerId,
        signer: &dyn SignatureSigner,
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
            let expire_op = ScopeSyncOpKind::CardResponse {
                from: "system:expired".to_owned(),
                mentions: Vec::new(),
                body: format!("Approval '{approval_id}' expired"),
                thread_id: Some(approval_id.to_owned()),
                reply_to: Some(approval_id.to_owned()),
                payload: CardResponsePayload {
                    card_id: approval_id.to_owned(),
                    selected_choices: Vec::new(),
                    action: Some("expire".to_owned()),
                    text: None,
                    data_json: None,
                    next_state: Some(CardLifecycleState::Resolved),
                    delivery_status: None,
                    resumed_targets: Vec::new(),
                },
                delegated_by: None,
            };
            let env = self.log.create_signed_author_envelope(
                local_peer.clone(),
                now_ms,
                expire_op,
                signer,
            );
            self.log.apply_verified_local_envelope(env.clone())?;
            ScopeSyncLog::append_jsonl(fs, &self.path, &env).await?;
            self.rebuild_index();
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
        let (action, next_state) = approval_status_to_card_action(next_status);
        let resp_op = ScopeSyncOpKind::CardResponse {
            from: decided_by,
            mentions: Vec::new(),
            body: format!("Approval decision: {action}"),
            thread_id: Some(approval_id.to_owned()),
            reply_to: Some(approval_id.to_owned()),
            payload: CardResponsePayload {
                card_id: approval_id.to_owned(),
                selected_choices: Vec::new(),
                action: Some(action.to_owned()),
                text: None,
                data_json: None,
                next_state: Some(next_state),
                delivery_status: None,
                resumed_targets: Vec::new(),
            },
            delegated_by: None,
        };
        let env =
            self.log
                .create_signed_author_envelope(local_peer.clone(), now_ms, resp_op, signer);
        self.log.apply_verified_local_envelope(env.clone())?;
        ScopeSyncLog::append_jsonl(fs, &self.path, &env).await?;
        self.rebuild_index();

        self.records
            .get(approval_id)
            .cloned()
            .ok_or_else(|| CoreError::NotFound(format!("approval '{approval_id}'")))
    }

    /// Record a durable [`CardTriageOp`] (snooze, unsnooze, or CoS advisory recommendation)
    /// directly inside `scopes/__local_approvals/sync.jsonl`.
    pub async fn triage(
        &mut self,
        fs: &dyn WorkspaceFs,
        op: CardTriageOp,
        now_ms: u64,
        local_peer: &PeerId,
        signer: &dyn SignatureSigner,
    ) -> CoreResult<CardTriageOp> {
        op.validate().map_err(CoreError::InvalidEntry)?;
        let env = self.log.create_signed_author_envelope(
            local_peer.clone(),
            now_ms,
            ScopeSyncOpKind::CardTriage(op.clone()),
            signer,
        );
        self.log.apply_verified_local_envelope(env.clone())?;
        ScopeSyncLog::append_jsonl(fs, &self.path, &env).await?;
        Ok(op)
    }

    /// Return all latest [`CardTriageOp`]s from this local approvals `ScopeSyncLog` in canonical
    /// causal order.
    pub fn latest_triage_ops(&self) -> Vec<CardTriageOp> {
        let mut by_card: BTreeMap<String, CardTriageOp> = BTreeMap::new();
        for env in self.log.ops().values() {
            if let ScopeSyncOpKind::CardTriage(op) = &env.kind {
                by_card.insert(op.card_id.clone(), op.clone());
            }
        }
        by_card.into_values().collect()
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

fn build_approval_card_op(
    record: &ApprovalRecord,
    target_peer_id: Option<PeerId>,
) -> ScopeSyncOpKind {
    let summary = format!(
        "Remote dispatch from {} ({}) in project '{}' swarm '{}': {}",
        record.requester_label,
        record.requester_tier,
        record.project,
        record.swarm_id,
        record.op_summary
    );
    let payload = CardPayload {
        title: Some(format!(
            "Approve {} on {}",
            record.op_summary, record.project
        )),
        parent_card_id: None,
        to: vec![OWNER_ACTOR_NAME.to_owned()],
        expires_at_ms: Some(record.expires_at_ms),
        dedup_key: Some(format!(
            "approval:{}:{}",
            record.requester_peer, record.dispatch_id
        )),
        reply_to_member: None,
        kind: CardKind::Approval {
            approval_id: record.approval_id.clone(),
            dispatch_id: record.dispatch_id.clone(),
            payload_sha256: record.payload_sha256_hex.clone(),
            target_peer_id: target_peer_id.or_else(|| Some(record.request.target_peer.clone())),
            expires_at_ms: record.expires_at_ms,
            summary: summary.clone(),
        },
    };
    ScopeSyncOpKind::Card {
        from: SYSTEM_ACTOR_NAME.to_owned(),
        mentions: vec![OWNER_ACTOR_NAME.to_owned()],
        body: summary,
        thread_id: Some(record.approval_id.clone()),
        reply_to: None,
        payload,
        delegated_by: None,
        local_approval_meta: Some(Box::new(record.clone())),
    }
}

fn approval_status_to_card_action(status: ApprovalStatus) -> (&'static str, CardLifecycleState) {
    match status {
        ApprovalStatus::ApprovedOnce => ("approve_once", CardLifecycleState::Resolved),
        ApprovalStatus::ApprovedForSwarm => ("approve_for_swarm", CardLifecycleState::Resolved),
        ApprovalStatus::Denied => ("deny", CardLifecycleState::Cancelled),
        ApprovalStatus::Expired => ("expire", CardLifecycleState::Resolved),
        ApprovalStatus::Pending => ("pending", CardLifecycleState::Open),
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

#[cfg(test)]
mod w1_3_fix_round1_tests {
    use std::sync::Mutex;

    use async_trait::async_trait;

    use super::*;
    use crate::bus::SignatureSigner;
    use epsilon_proto::{
        ApprovalDecisionKind, ApprovalRecord, ApprovalStatus, CardLifecycleState, NodeTrustTier,
        PeerId, ProjectSlug, RemoteDispatchOp, RemoteDispatchRequest, SwarmId, WorkspaceMode,
    };

    #[derive(Default)]
    struct TestMemFs {
        files: Mutex<BTreeMap<String, Vec<u8>>>,
    }

    #[async_trait]
    impl WorkspaceFs for TestMemFs {
        async fn read_bytes(&self, path: &str) -> CoreResult<Vec<u8>> {
            self.files
                .lock()
                .unwrap()
                .get(path)
                .cloned()
                .ok_or_else(|| CoreError::Io(format!("not found: {path}")))
        }

        async fn write_bytes(&self, path: &str, bytes: &[u8]) -> CoreResult<()> {
            self.files
                .lock()
                .unwrap()
                .insert(path.to_owned(), bytes.to_vec());
            Ok(())
        }

        async fn append_line(&self, path: &str, line: &str) -> CoreResult<()> {
            let mut map = self.files.lock().unwrap();
            let entry = map.entry(path.to_owned()).or_default();
            entry.extend_from_slice(line.as_bytes());
            entry.push(b'\n');
            Ok(())
        }

        async fn read_to_string(&self, path: &str) -> CoreResult<String> {
            let bytes = self.read_bytes(path).await?;
            String::from_utf8(bytes).map_err(|e| CoreError::Io(e.to_string()))
        }

        async fn exists(&self, path: &str) -> CoreResult<bool> {
            Ok(self.files.lock().unwrap().contains_key(path))
        }

        async fn list_dir(&self, _path: &str) -> CoreResult<Vec<String>> {
            Ok(Vec::new())
        }

        async fn create_dir_all(&self, _path: &str) -> CoreResult<()> {
            Ok(())
        }

        async fn remove_file(&self, path: &str) -> CoreResult<()> {
            self.files.lock().unwrap().remove(path);
            Ok(())
        }
    }

    struct StubSigner(String);
    impl SignatureSigner for StubSigner {
        fn public_key_hex(&self) -> String {
            self.0.clone()
        }
        fn sign(&self, _payload: &[u8]) -> String {
            "stub-sig-local-owner".to_owned()
        }
    }

    fn make_pending_approval(id: &str, dispatch_id: &str, created_at_ms: u64) -> ApprovalRecord {
        let requester_peer = PeerId::from("peer-requester-1");
        let target_peer = PeerId::from("peer-local-owner");
        let swarm_id = SwarmId::from("sw-legacy");
        let project = ProjectSlug::parse("proj-a").unwrap();
        let req = RemoteDispatchRequest {
            dispatch_id: dispatch_id.to_owned(),
            requester_peer: requester_peer.clone(),
            target_peer,
            swarm_id: swarm_id.clone(),
            project: project.clone(),
            op: RemoteDispatchOp::SpawnMember {
                swarm_id: swarm_id.clone(),
                project: project.clone(),
                member_name: "worker-1".to_owned(),
                workspace_mode: WorkspaceMode::Worktree,
                brief: "legacy task".to_owned(),
                model: None,
                git_bundle_b64: None,
                git_ref: None,
            },
            issued_at_ms: created_at_ms,
            expires_at_ms: created_at_ms + 300_000,
            payload_sha256_hex: "aa".repeat(32),
            signature_hex: "sig-req".to_owned(),
        };
        ApprovalRecord {
            approval_id: id.to_owned(),
            dispatch_id: dispatch_id.to_owned(),
            requester_peer,
            requester_label: "laptop".to_owned(),
            requester_tier: NodeTrustTier::DevServer,
            swarm_id,
            project,
            op_summary: "spawn worker-1".to_owned(),
            payload_sha256_hex: "aa".repeat(32),
            request: req,
            status: ApprovalStatus::Pending,
            created_at_ms,
            expires_at_ms: created_at_ms + 300_000,
            decided_at_ms: None,
            decided_by: None,
        }
    }

    #[test]
    fn w1_3_fix_round1_must2_legacy_approvals_jsonl_decide_persists_across_restart_without_resurrection()
     {
        futures::executor::block_on(async {
            let fs = TestMemFs::default();
            let legacy_path = "/home/mesh/approvals.jsonl";
            let sync_path = "/home/scopes/__local_approvals/sync.jsonl";

            let rec_deny = make_pending_approval("appr-legacy-deny", "disp-1", 1_000);
            let rec_swarm = make_pending_approval("appr-legacy-swarm", "disp-2", 1_010);

            let line1 =
                serde_json::to_string(&LegacyApprovalLogEntry::Enqueued(Box::new(rec_deny)))
                    .unwrap();
            let line2 =
                serde_json::to_string(&LegacyApprovalLogEntry::Enqueued(Box::new(rec_swarm)))
                    .unwrap();
            fs.append_line(legacy_path, &line1).await.unwrap();
            fs.append_line(legacy_path, &line2).await.unwrap();

            // 1. Load with legacy fallback and persist owner decisions to `sync.jsonl`.
            let local_peer = PeerId::from("peer-local-owner");
            let signer = StubSigner("peer-local-owner".to_owned());
            let mut scope = LocalApprovalScope::load_with_legacy(&fs, sync_path, Some(legacy_path))
                .await
                .expect("initial load_with_legacy");
            assert_eq!(scope.list(true, 1_050).len(), 2);

            let denied = scope
                .decide(
                    &fs,
                    "appr-legacy-deny",
                    ApprovalDecisionKind::Deny,
                    "user",
                    2_000,
                    &local_peer,
                    &signer,
                )
                .await
                .expect("deny legacy approval");
            assert_eq!(denied.status, ApprovalStatus::Denied);

            let granted = scope
                .decide(
                    &fs,
                    "appr-legacy-swarm",
                    ApprovalDecisionKind::ApproveForSwarm,
                    "user",
                    2_010,
                    &local_peer,
                    &signer,
                )
                .await
                .expect("approve-for-swarm legacy approval");
            assert_eq!(granted.status, ApprovalStatus::ApprovedForSwarm);

            // 2. Simulate daemon restart: reload from disk with BOTH legacy `approvals.jsonl`
            //    and new `sync.jsonl` present. Decisions MUST persist and NEVER resurrect as Pending!
            let reloaded = LocalApprovalScope::load_with_legacy(&fs, sync_path, Some(legacy_path))
                .await
                .expect("restart load_with_legacy");
            assert!(
                reloaded.list(true, 2_100).is_empty(),
                "decided legacy approvals must NOT resurrect as Pending after restart"
            );
            assert_eq!(
                reloaded.get("appr-legacy-deny").unwrap().status,
                ApprovalStatus::Denied
            );
            assert_eq!(
                reloaded.get("appr-legacy-swarm").unwrap().status,
                ApprovalStatus::ApprovedForSwarm
            );
            assert!(
                reloaded.has_swarm_approval(
                    &PeerId::from("peer-requester-1"),
                    &SwarmId::from("sw-legacy"),
                    &ProjectSlug::parse("proj-a").unwrap(),
                    2_100,
                ),
                "ApprovedForSwarm grant on legacy approval must persist across restart"
            );

            // 3. Projected `Card`s in `proj.cards` MUST reflect the local owner `CardResponse`s!
            let proj = reloaded.project(2_100);
            let c_deny = proj
                .card("appr-legacy-deny")
                .expect("projected deny approval card");
            assert_eq!(c_deny.responses.len(), 1);
            assert_eq!(c_deny.responses[0].action.as_deref(), Some("deny"));
            assert_eq!(c_deny.state, CardLifecycleState::Cancelled);

            let c_swarm = proj
                .card("appr-legacy-swarm")
                .expect("projected swarm approval card");
            assert_eq!(c_swarm.responses.len(), 1);
            assert_eq!(
                c_swarm.responses[0].action.as_deref(),
                Some("approve_for_swarm")
            );
            assert_eq!(c_swarm.state, CardLifecycleState::Resolved);
        });
    }
}
