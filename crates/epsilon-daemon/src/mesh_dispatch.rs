//! Fail-closed receiver-side inbound execution policy (`<home>/inbound-policy.json`, mode `0600`),
//! durable Attention Inbox approvals (`<home>/mesh/approvals.jsonl`, mode `0600`), idempotent
//! dispatch deduplication (`<home>/mesh/dispatch_dedup.jsonl`, mode `0600`), `ALPN_DISPATCH`
//! (`epsilon/dispatch/1`) frame handler, and remote `swarm.add` / `swarm.kill` proxy routing
//! (`[D68]`, `[D70]`, `PR-08`, `PR-09`, ADR 0019).

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{Ordering, compiler_fence};
use std::time::Duration;

use epsilon_bus::{
    BusTransport, CHACHA20_POLY1305_KEY_LEN, Ed25519KeyPair, RendezvousClient, SwarmKey,
};
use epsilon_core::{
    ApprovalQueueStore, CoreError, CoreResult, DispatchDedupLog, InboundDecision,
    InboundEvalContext, InboundPolicyEngine, InboundRequesterInfo, MeshNodeAuthorizer, PeerStore,
    decode_base64, encode_base64, hash_swarm_id, open_rendezvous_envelope, sign_dispatch_ack,
    sign_dispatch_request, validate_policy_config, verify_dispatch_ack, verify_dispatch_request,
    verify_mobile_approval_decision,
};
use epsilon_proto::{
    ALPN_DISPATCH, AlertSeverity, ApprovalDecisionKind, ApprovalRecord, ApprovalStatus, BoardEntry,
    BoardPayload, Card, CardKind, DEFAULT_MAX_DISPATCH_TTL_MS, DispatchAck, DispatchAckStatus,
    DispatchWireFrame, InboundPolicyConfig, InboundPolicyMode, InboxItem, InboxItemKind,
    MOBILE_PAIRING_BUNDLE_VERSION, MemberState, MobilePairingBundle, MobileRendezvousMessage,
    ModelConfig, NodeTrustTier, PeerId, PeerRecord, ProjectInboundPolicy, ProjectSlug,
    RemoteDispatchOp, RemoteDispatchRequest, RpcError, SignedMobileApprovalDecision, StreamScope,
    SwarmId, SwarmMember, WorkspaceMode,
};
use serde::Deserialize;
use serde_json::{Value, json};
use tokio::io::AsyncWriteExt;
use tokio::sync::Mutex as AsyncMutex;

use crate::bus_bridge::{
    CoreChaCha20Cipher, CoreEd25519Signer, CoreEd25519Verifier, bus_err_to_core, map_bus_err,
};
use crate::mesh_rpc::{
    ensure_private_dir_created, path_exists_no_symlink, read_private_json,
    write_private_json_atomic,
};
use crate::state::{
    DaemonState, error_codes, map_core_err, parse_optional_params, parse_params, validate_id_slug,
};
use crate::transfer::{
    GIT_SYNC_STAGING_DIR, canonicalize_existing_workspace, cleanup_staging_bundle, ensure_git_repo,
    ensure_staging_dir, normalize_and_validate_git_branch, parse_single_bundle_head, run_git,
    validate_git_ref, validate_git_sync_staging_rel_path,
};

/// Maximum JSON size loaded from `<home>/inbound-policy.json` (1 MiB, `PR-08`).
const MAX_POLICY_JSON_BYTES: u64 = 1024 * 1024;

/// Maximum serialized `ALPN_DISPATCH` wire frame size (16 MiB, `PR-08`).
pub(crate) const MAX_DISPATCH_FRAME_BYTES: usize = 16 * 1024 * 1024;

/// Maximum cached inbound `DispatchAck` entries held in daemon memory (`PR-08`).
const MAX_CACHED_INBOUND_ACKS: usize = 1024;

/// Maximum outbound `dispatch_id -> (swarm_id, member_name)` tracking entries (`PR-08`).
const MAX_OUTBOUND_DISPATCH_TARGETS: usize = 1024;

/// Default wait timeout for synchronous remote `swarm.kill` acknowledgement (ms).
pub const DEFAULT_REMOTE_KILL_ACK_TIMEOUT_MS: u64 = 2_000;

/// Kind of outbound remote dispatch operation tracked for proxy-state reconciliation (`PR-08`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum OutboundDispatchKind {
    Spawn,
    Kill,
    #[allow(dead_code)]
    Cancel,
}

/// Bound outbound dispatch target ensuring only the expected `target_peer` can settle a given
/// `dispatch_id` and that proxy state transitions apply strictly to matching operation kinds.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct OutboundDispatchTarget {
    pub(crate) target_peer: PeerId,
    pub(crate) swarm_id: SwarmId,
    pub(crate) member_name: String,
    pub(crate) kind: OutboundDispatchKind,
}

// -----------------------------------------------------------------------------
// Typed Fail-Closed Local RPC Parameter Structs (`#[serde(deny_unknown_fields)]`)
// -----------------------------------------------------------------------------

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct PolicyGetParams {}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct ProjectPolicyPatch {
    slug: ProjectSlug,
    mode: InboundPolicyMode,
    #[serde(default)]
    allowed_peers: Vec<PeerId>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct PeerPolicyPatch {
    peer_id: PeerId,
    mode: InboundPolicyMode,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct PolicySetParams {
    #[serde(default)]
    default_unknown: Option<InboundPolicyMode>,
    #[serde(default)]
    default_dev_server: Option<InboundPolicyMode>,
    #[serde(default)]
    default_ephemeral_vm: Option<InboundPolicyMode>,
    #[serde(default)]
    project: Option<ProjectPolicyPatch>,
    #[serde(default)]
    remove_project: Option<ProjectSlug>,
    #[serde(default)]
    peer: Option<PeerPolicyPatch>,
    #[serde(default)]
    remove_peer: Option<PeerId>,
    #[serde(default)]
    max_dispatch_ttl_ms: Option<u64>,
    #[serde(default)]
    max_concurrent_remote_workers: Option<usize>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct InboxListParams {
    #[serde(default)]
    pending_only: Option<bool>,
    #[serde(default)]
    kind: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct InboxApproveParams {
    approval_id: String,
    #[serde(default)]
    mode: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct InboxDenyParams {
    approval_id: String,
    #[serde(default)]
    reason: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct InboxApproveSignedParams {
    decision: SignedMobileApprovalDecision,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct InboxPollRemoteParams {
    url: String,
    swarm_id: SwarmId,
    key_hex: String,
    #[serde(default)]
    after_seq: Option<u64>,
}

impl fmt::Debug for InboxPollRemoteParams {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("InboxPollRemoteParams")
            .field("url", &self.url)
            .field("swarm_id", &self.swarm_id)
            .field("key_hex", &"<redacted>")
            .field("after_seq", &self.after_seq)
            .finish()
    }
}

impl Drop for InboxPollRemoteParams {
    fn drop(&mut self) {
        zeroize_string_in_place(&mut self.key_hex);
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct InboxPairingUriParams {
    url: String,
    swarm_id: SwarmId,
    key_hex: String,
}

impl fmt::Debug for InboxPairingUriParams {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("InboxPairingUriParams")
            .field("url", &self.url)
            .field("swarm_id", &self.swarm_id)
            .field("key_hex", &"<redacted>")
            .finish()
    }
}

impl Drop for InboxPairingUriParams {
    fn drop(&mut self) {
        zeroize_string_in_place(&mut self.key_hex);
    }
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct DispatchPollParams {}

/// Request payload for dispatching a remote `SpawnMember` from `rpc_swarm_add`.
pub(crate) struct RemoteSpawnDispatchParams {
    pub(crate) swarm_id: SwarmId,
    pub(crate) requester: String,
    pub(crate) member_name: String,
    pub(crate) workspace_mode: WorkspaceMode,
    pub(crate) model: Option<ModelConfig>,
    pub(crate) brief: String,
    pub(crate) node: Option<String>,
    pub(crate) node_selector: Option<String>,
    pub(crate) sync_git_bundle: bool,
    pub(crate) git_ref: Option<String>,
    pub(crate) dispatch_ttl_ms: Option<u64>,
    pub(crate) await_ack_ms: Option<u64>,
}

/// Request payload for dispatching a remote `KillMember` from `rpc_swarm_kill`.
pub(crate) struct RemoteKillDispatchParams {
    pub(crate) swarm_id: SwarmId,
    pub(crate) requester: String,
    pub(crate) member_name: String,
    pub(crate) target_peer: PeerId,
    pub(crate) force: bool,
    pub(crate) recursive: bool,
    pub(crate) dispatch_ttl_ms: Option<u64>,
    pub(crate) await_ack_ms: Option<u64>,
}

impl DaemonState {
    fn inbound_policy_path(&self) -> PathBuf {
        self.config().home_dir.join("inbound-policy.json")
    }

    fn approvals_jsonl_path(&self) -> PathBuf {
        self.mesh_dir().join("approvals.jsonl")
    }

    fn dispatch_dedup_jsonl_path(&self) -> PathBuf {
        self.mesh_dir().join("dispatch_dedup.jsonl")
    }

    /// Resolve this node's local [`NodeTrustTier`] from `<home>/mesh/node.cert.json`,
    /// defaulting fail-closed to [`NodeTrustTier::OwnerDevice`] (strictest invariants) before mesh
    /// enrollment.
    pub(crate) async fn local_trust_tier(&self) -> CoreResult<NodeTrustTier> {
        Ok(self
            .load_local_node_cert()
            .await?
            .map_or(NodeTrustTier::OwnerDevice, |cert| cert.claims.trust_tier))
    }

    /// Load and validate local-only `<home>/inbound-policy.json` (`0600` symlink-guarded).
    pub(crate) async fn load_inbound_policy_config(&self) -> CoreResult<InboundPolicyConfig> {
        let local_tier = self.local_trust_tier().await?;
        let home_dir = self.config().home_dir.clone();
        let policy_path = self.inbound_policy_path();
        let maybe_cfg = tokio::task::spawn_blocking(move || {
            read_private_json::<InboundPolicyConfig>(&home_dir, &policy_path, MAX_POLICY_JSON_BYTES)
        })
        .await
        .map_err(|err| CoreError::Io(format!("inbound policy read worker panicked: {err}")))??;
        let cfg = maybe_cfg.unwrap_or_default();
        validate_policy_config(&cfg, local_tier)?;
        Ok(cfg)
    }

    async fn save_inbound_policy_config(
        &self,
        cfg: &InboundPolicyConfig,
        local_tier: NodeTrustTier,
    ) -> CoreResult<()> {
        validate_policy_config(cfg, local_tier)?;
        let home_dir = self.config().home_dir.clone();
        let policy_path = self.inbound_policy_path();
        let cfg_clone = cfg.clone();
        tokio::task::spawn_blocking(move || {
            write_private_json_atomic(&home_dir, &policy_path, &cfg_clone)
        })
        .await
        .map_err(|err| CoreError::Io(format!("inbound policy write worker panicked: {err}")))??;
        Ok(())
    }

    async fn ensure_private_jsonl_file(&self, path: &Path) -> CoreResult<()> {
        let mesh_dir = self.mesh_dir();
        let file_path = path.to_path_buf();
        tokio::task::spawn_blocking(move || {
            ensure_private_dir_created(&mesh_dir)?;
            if path_exists_no_symlink(&file_path)? {
                #[cfg(unix)]
                {
                    use std::os::unix::fs::PermissionsExt;
                    let meta = fs::symlink_metadata(&file_path).map_err(|err| {
                        CoreError::Io(format!("failed to stat '{}': {err}", file_path.display()))
                    })?;
                    let mode = meta.permissions().mode() & 0o777;
                    if (mode & 0o077) != 0 {
                        return Err(CoreError::InvalidState(format!(
                            "refusing mesh log '{}' with insecure permissions {:04o} (expected 0600)",
                            file_path.display(),
                            mode
                        )));
                    }
                }
            }
            Ok(())
        })
        .await
        .map_err(|err| CoreError::Io(format!("mesh jsonl guard panicked: {err}")))?
    }

    async fn tighten_private_jsonl_mode(&self, path: &Path) -> CoreResult<()> {
        let file_path = path.to_path_buf();
        tokio::task::spawn_blocking(move || {
            if path_exists_no_symlink(&file_path)? {
                #[cfg(unix)]
                {
                    use std::os::unix::fs::PermissionsExt;
                    fs::set_permissions(&file_path, fs::Permissions::from_mode(0o600)).map_err(
                        |err| {
                            CoreError::Io(format!(
                                "failed to set 0600 permissions on '{}': {err}",
                                file_path.display()
                            ))
                        },
                    )?;
                }
            }
            Ok(())
        })
        .await
        .map_err(|err| CoreError::Io(format!("mesh jsonl chmod panicked: {err}")))?
    }

    pub(crate) async fn load_approval_store(&self) -> CoreResult<ApprovalQueueStore> {
        let path = self.approvals_jsonl_path();
        self.ensure_private_jsonl_file(&path).await?;
        let path_str = path.to_string_lossy().into_owned();
        ApprovalQueueStore::load(self.fs().as_ref(), path_str).await
    }

    async fn load_dispatch_dedup_log(&self) -> CoreResult<DispatchDedupLog> {
        let path = self.dispatch_dedup_jsonl_path();
        self.ensure_private_jsonl_file(&path).await?;
        let path_str = path.to_string_lossy().into_owned();
        DispatchDedupLog::load(self.fs().as_ref(), path_str).await
    }

    // -------------------------------------------------------------------------
    // Local-Only Policy RPCs (`policy.get`, `policy.set`, `[D68]`)
    // -------------------------------------------------------------------------

    pub(crate) async fn rpc_policy_get(&self, params: Value) -> Result<Value, RpcError> {
        let _params: PolicyGetParams = parse_optional_params(params)?;
        let _guard = self.dispatch_lock().lock().await;
        let local_tier = self.local_trust_tier().await.map_err(map_core_err)?;
        let policy = self
            .load_inbound_policy_config()
            .await
            .map_err(map_core_err)?;
        Ok(json!({
            "policy": policy,
            "local_tier": local_tier,
            "path": self.inbound_policy_path().to_string_lossy(),
        }))
    }

    pub(crate) async fn rpc_policy_set(&self, params: Value) -> Result<Value, RpcError> {
        let params: PolicySetParams = parse_params(params)?;
        if params.default_unknown.is_none()
            && params.default_dev_server.is_none()
            && params.default_ephemeral_vm.is_none()
            && params.project.is_none()
            && params.remove_project.is_none()
            && params.peer.is_none()
            && params.remove_peer.is_none()
            && params.max_dispatch_ttl_ms.is_none()
            && params.max_concurrent_remote_workers.is_none()
        {
            return Err(RpcError::new(
                RpcError::INVALID_PARAMS,
                "policy.set requires at least one policy field to update",
            ));
        }

        let _guard = self.dispatch_lock().lock().await;
        let local_tier = self.local_trust_tier().await.map_err(map_core_err)?;
        let mut policy = self
            .load_inbound_policy_config()
            .await
            .map_err(map_core_err)?;

        if let Some(mode) = params.default_unknown {
            policy.default_unknown = mode;
        }
        if let Some(mode) = params.default_dev_server {
            policy.default_dev_server = mode;
        }
        if let Some(mode) = params.default_ephemeral_vm {
            policy.default_ephemeral_vm = mode;
        }
        if let Some(slug) = params.remove_project {
            ProjectSlug::parse(slug.as_str())
                .map_err(|msg| RpcError::new(RpcError::INVALID_PARAMS, msg))?;
            policy.per_project.remove(&slug);
        }
        if let Some(proj) = params.project {
            ProjectSlug::parse(proj.slug.as_str())
                .map_err(|msg| RpcError::new(RpcError::INVALID_PARAMS, msg))?;
            for peer in &proj.allowed_peers {
                PeerId::parse(peer.as_str())
                    .map_err(|msg| RpcError::new(RpcError::INVALID_PARAMS, msg))?;
            }
            policy.per_project.insert(
                proj.slug,
                ProjectInboundPolicy {
                    mode: proj.mode,
                    allowed_peers: proj.allowed_peers,
                },
            );
        }
        if let Some(peer_id) = params.remove_peer {
            PeerId::parse(peer_id.as_str())
                .map_err(|msg| RpcError::new(RpcError::INVALID_PARAMS, msg))?;
            policy.per_peer.remove(&peer_id);
        }
        if let Some(peer_patch) = params.peer {
            PeerId::parse(peer_patch.peer_id.as_str())
                .map_err(|msg| RpcError::new(RpcError::INVALID_PARAMS, msg))?;
            if local_tier == NodeTrustTier::OwnerDevice
                && peer_patch.mode == InboundPolicyMode::Auto
                && let Some(store) = self
                    .load_persisted_peer_store()
                    .await
                    .map_err(map_core_err)?
                && let Some(rec) = store.peers().get(&peer_patch.peer_id)
                && rec.cert.claims.trust_tier == NodeTrustTier::EphemeralVm
            {
                return Err(RpcError::new(
                    error_codes::INVALID_STATE,
                    format!(
                        "owner_device inbound policy forbids setting per_peer='auto' for ephemeral_vm peer '{}' ([D68])",
                        peer_patch.peer_id
                    ),
                ));
            }
            policy.per_peer.insert(peer_patch.peer_id, peer_patch.mode);
        }
        if let Some(ttl_ms) = params.max_dispatch_ttl_ms {
            policy.max_dispatch_ttl_ms = ttl_ms;
        }
        if let Some(max_workers) = params.max_concurrent_remote_workers {
            policy.max_concurrent_remote_workers = max_workers;
        }

        self.save_inbound_policy_config(&policy, local_tier)
            .await
            .map_err(map_core_err)?;

        Ok(json!({
            "policy": policy,
            "local_tier": local_tier,
        }))
    }

    // -------------------------------------------------------------------------
    // Local Attention Inbox RPCs (`inbox.list`, `inbox.approve`, `inbox.deny`, `[D70]`)
    // -------------------------------------------------------------------------

    /// **Layer 5 (Stateless Views)** — Unified Attention Inbox projection combining Layer-4
    /// Governance Approvals, open Layer-3 Board v2 `DecisionRequest`s, and `SystemAlert`s
    /// (`[D70]`, `[D74]`, `[D75]`, `PR-01`, `PR-02`, `PR-08`, ADR 0020).
    pub(crate) async fn rpc_inbox_list(self: &Arc<Self>, params: Value) -> Result<Value, RpcError> {
        let params: InboxListParams = parse_optional_params(params)?;
        let pending_only = params.pending_only.unwrap_or(true);
        let kind_filter = params
            .kind
            .as_deref()
            .map(parse_inbox_item_kind_filter)
            .transpose()?;

        // Drain any newly arrived `ALPN_DISPATCH` frames so the inbox reflects live dispatches.
        let _ = self.poll_inbound_dispatch_frames().await;

        // Acquire `dispatch_lock` in a tight scope and release it BEFORE acquiring `swarms_map`
        // locks to guarantee a strict lock order with zero inversion risk.
        let (approvals, pending_count) = {
            let _guard = self.dispatch_lock().lock().await;
            let store = self.load_approval_store().await.map_err(map_core_err)?;
            let now_ms = self.clock().now_ms();
            let approvals = store.list(pending_only, now_ms);
            let pending_count = store
                .list(true, now_ms)
                .into_iter()
                .filter(|r| r.status == ApprovalStatus::Pending)
                .count();
            (approvals, pending_count)
        };

        // Clone swarm handles before releasing `swarms_map` so each `SwarmManager` is locked
        // independently.
        let now_ms = self.clock().now_ms();
        let swarm_arcs: Vec<Arc<AsyncMutex<epsilon_core::SwarmManager>>> =
            self.swarms_map().lock().await.values().cloned().collect();
        let mut open_decisions = Vec::new();
        let mut open_alerts = Vec::new();
        let mut open_cards = Vec::new();
        let mut swarm_projects = BTreeMap::new();
        for swarm_arc in swarm_arcs {
            let swarm = swarm_arc.lock().await;
            let roster = swarm.roster();
            if let Some(project) = roster.project.clone() {
                swarm_projects.insert(roster.swarm_id.clone(), project);
            }
            open_decisions.extend(swarm.open_decisions());
            open_alerts.extend(swarm.open_system_alerts());
            open_cards.extend(swarm.open_cards_for("user", now_ms));
        }

        let open_decisions_count = open_decisions.len();
        let open_alerts_count = open_alerts.len();
        // Layer-4 receiver-side `ApprovalStore` is strictly authoritative for approvals ([D68],
        // [D70]). Exclude all `CardKind::Approval` board entries from `open_cards` and `items` so
        // already-decided records cannot re-appear and remotely synced forged Approval cards
        // cannot spoof the Attention Inbox.
        open_cards.retain(|card| !matches!(card.kind, CardKind::Approval { .. }));
        let open_cards_count = open_cards.len();
        let mut items = build_unified_inbox_items(&approvals, &open_decisions, &open_alerts);
        for card in &open_cards {
            items.push(project_open_card_inbox_item(card));
        }

        items.sort_by(|a, b| {
            a.created_at_ms
                .cmp(&b.created_at_ms)
                .then_with(|| a.kind.cmp(&b.kind))
                .then_with(|| a.item_id.cmp(&b.item_id))
        });
        for item in &mut items {
            if item.project.is_none()
                && let Some(ref swarm_id) = item.swarm_id
                && let Some(project) = swarm_projects.get(swarm_id)
            {
                item.project = Some(project.clone());
            }
        }
        if let Some(filter_kind) = kind_filter {
            items.retain(|item| item.kind == filter_kind);
        }

        Ok(json!({
            "approvals": approvals,
            "pending_count": pending_count,
            "open_decisions_count": open_decisions_count,
            "open_alerts_count": open_alerts_count,
            "open_cards_count": open_cards_count,
            "open_cards": open_cards,
            "items": items,
        }))
    }

    pub(crate) async fn rpc_inbox_approve(
        self: &Arc<Self>,
        params: Value,
    ) -> Result<Value, RpcError> {
        let params: InboxApproveParams = parse_params(params)?;
        let mode_str = params.mode.as_deref().unwrap_or("once");
        let decision = match mode_str {
            "once" => ApprovalDecisionKind::ApproveOnce,
            "swarm" => ApprovalDecisionKind::ApproveForSwarm,
            other => {
                return Err(RpcError::new(
                    RpcError::INVALID_PARAMS,
                    format!("invalid approval mode '{other}' (expected 'once' or 'swarm')"),
                ));
            }
        };

        let (decided, ack) = {
            let _guard = self.dispatch_lock().lock().await;
            let now_ms = self.clock().now_ms();
            let local_tier = self.local_trust_tier().await.map_err(map_core_err)?;
            let mut approvals = self.load_approval_store().await.map_err(map_core_err)?;
            let mut dedup = self.load_dispatch_dedup_log().await.map_err(map_core_err)?;

            let existing = approvals
                .get(&params.approval_id)
                .ok_or_else(|| {
                    map_core_err(CoreError::NotFound(format!(
                        "approval '{}'",
                        params.approval_id
                    )))
                })?
                .clone();

            if decision == ApprovalDecisionKind::ApproveForSwarm
                && local_tier == NodeTrustTier::OwnerDevice
                && existing.requester_tier == NodeTrustTier::EphemeralVm
            {
                return Err(RpcError::new(
                    error_codes::INVALID_STATE,
                    format!(
                        "ephemeral_vm peer '{}' cannot be granted ApproveForSwarm on owner_device ([D68])",
                        existing.requester_peer
                    ),
                ));
            }

            // MUST #2: Re-verify full MeshNodeAuthorizer cert validity (including expiry and
            // delegated revocations), full policy TTL/clock window, project scope, isolated
            // workspace guard, and `max_concurrent_remote_workers` BEFORE deciding or executing!
            let peer_store = self
                .load_persisted_peer_store()
                .await
                .map_err(map_core_err)?
                .ok_or_else(|| {
                    RpcError::new(
                        error_codes::INVALID_STATE,
                        "mesh PeerStore not initialized; cannot approve remote dispatch",
                    )
                })?;
            let ca_hex = self
                .load_mesh_ca_public_key_hex()
                .await
                .map_err(map_core_err)?
                .ok_or_else(|| {
                    RpcError::new(
                        error_codes::INVALID_STATE,
                        "mesh CA public key missing; cannot verify requester certificate",
                    )
                })?;
            let peer_rec = peer_store
                .peers()
                .get(&existing.requester_peer)
                .ok_or_else(|| {
                    RpcError::new(
                        error_codes::INVALID_STATE,
                        format!(
                            "requester peer '{}' is no longer enrolled in PeerStore",
                            existing.requester_peer
                        ),
                    )
                })?;
            if peer_rec.revoked || peer_store.is_peer_revoked(&existing.requester_peer) {
                return Err(RpcError::new(
                    error_codes::INVALID_STATE,
                    format!(
                        "requester peer '{}' has been revoked",
                        existing.requester_peer
                    ),
                ));
            }
            let mut authz = MeshNodeAuthorizer::new(ca_hex);
            peer_store.sync_revocations_to(&mut authz);
            let authorized = authz
                .authorize(
                    &peer_rec.cert,
                    &existing.requester_peer,
                    now_ms,
                    &CoreEd25519Verifier,
                )
                .map_err(|err| {
                    RpcError::new(
                        error_codes::INVALID_STATE,
                        format!(
                            "requester peer '{}' certificate failed re-authorization at approval time: {err}",
                            existing.requester_peer
                        ),
                    )
                })?;

            let policy_cfg = self
                .load_inbound_policy_config()
                .await
                .map_err(map_core_err)?;
            let req = &existing.request;
            if req.expires_at_ms <= req.issued_at_ms
                || now_ms < req.issued_at_ms
                || req.expires_at_ms.saturating_sub(req.issued_at_ms)
                    > policy_cfg.max_dispatch_ttl_ms
            {
                return Err(RpcError::new(
                    error_codes::INVALID_STATE,
                    format!(
                        "approval '{}' dispatch window [{}, {}) violates local policy max_dispatch_ttl_ms={} at now_ms={now_ms}",
                        params.approval_id,
                        req.issued_at_ms,
                        req.expires_at_ms,
                        policy_cfg.max_dispatch_ttl_ms
                    ),
                ));
            }
            if authorized.trust_tier == NodeTrustTier::EphemeralVm
                && !authorized
                    .allowed_projects
                    .iter()
                    .any(|p| p == &req.project)
            {
                return Err(RpcError::new(
                    error_codes::INVALID_STATE,
                    format!(
                        "ephemeral_vm peer '{}' is not authorized for project '{}'",
                        existing.requester_peer, req.project
                    ),
                ));
            }
            let registered_projects = self
                .registered_project_slugs()
                .await
                .map_err(map_core_err)?;
            if !registered_projects.contains(&req.project) {
                return Err(RpcError::new(
                    error_codes::INVALID_STATE,
                    format!("project '{}' is not registered locally", req.project),
                ));
            }
            if let RemoteDispatchOp::SpawnMember { workspace_mode, .. } = &req.op {
                if !matches!(
                    workspace_mode,
                    WorkspaceMode::Worktree | WorkspaceMode::Fork
                ) {
                    return Err(RpcError::new(
                        error_codes::INVALID_STATE,
                        "remote spawn_member forbids workspace_mode 'inherit' ([D68])",
                    ));
                }
                let active_remote_workers = self.count_active_remote_workers().await;
                if active_remote_workers >= policy_cfg.max_concurrent_remote_workers {
                    return Err(RpcError::new(
                        error_codes::INVALID_STATE,
                        format!(
                            "max_concurrent_remote_workers limit reached ({active_remote_workers} >= {})",
                            policy_cfg.max_concurrent_remote_workers
                        ),
                    ));
                }
            }

            let decided = approvals
                .decide(
                    self.fs().as_ref(),
                    &params.approval_id,
                    decision,
                    "local-owner",
                    now_ms,
                )
                .await
                .map_err(map_core_err)?;
            self.tighten_private_jsonl_mode(&self.approvals_jsonl_path())
                .await
                .map_err(map_core_err)?;

            let ack = if let Some(cached) = dedup
                .lookup_verified(
                    &decided.requester_peer,
                    &decided.dispatch_id,
                    &decided.payload_sha256_hex,
                )
                .map_err(map_core_err)?
            {
                cached.clone()
            } else {
                let status = self.execute_admitted_dispatch(&decided.request).await;
                let signed = self
                    .build_signed_dispatch_ack(&decided.dispatch_id, status, now_ms)
                    .await
                    .map_err(map_core_err)?;
                let recorded = dedup
                    .record(
                        self.fs().as_ref(),
                        decided.requester_peer.clone(),
                        decided.payload_sha256_hex.clone(),
                        signed,
                    )
                    .await
                    .map_err(map_core_err)?;
                self.tighten_private_jsonl_mode(&self.dispatch_dedup_jsonl_path())
                    .await
                    .map_err(map_core_err)?;
                recorded
            };

            (decided, ack)
        };

        self.send_dispatch_ack_best_effort(&decided.requester_peer, &ack)
            .await;

        Ok(json!({
            "approval": decided,
            "ack": ack,
        }))
    }

    pub(crate) async fn rpc_inbox_deny(self: &Arc<Self>, params: Value) -> Result<Value, RpcError> {
        let params: InboxDenyParams = parse_params(params)?;
        let reason = params
            .reason
            .map(|s| s.trim().to_owned())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| "denied by local owner".to_owned());

        let (decided, ack) = {
            let _guard = self.dispatch_lock().lock().await;
            let now_ms = self.clock().now_ms();
            let mut approvals = self.load_approval_store().await.map_err(map_core_err)?;
            let mut dedup = self.load_dispatch_dedup_log().await.map_err(map_core_err)?;

            let decided = approvals
                .decide(
                    self.fs().as_ref(),
                    &params.approval_id,
                    ApprovalDecisionKind::Deny,
                    "local-owner",
                    now_ms,
                )
                .await
                .map_err(map_core_err)?;
            self.tighten_private_jsonl_mode(&self.approvals_jsonl_path())
                .await
                .map_err(map_core_err)?;

            let ack = if let Some(cached) = dedup
                .lookup_verified(
                    &decided.requester_peer,
                    &decided.dispatch_id,
                    &decided.payload_sha256_hex,
                )
                .map_err(map_core_err)?
            {
                cached.clone()
            } else {
                let signed = self
                    .build_signed_dispatch_ack(
                        &decided.dispatch_id,
                        DispatchAckStatus::Denied { reason },
                        now_ms,
                    )
                    .await
                    .map_err(map_core_err)?;
                let recorded = dedup
                    .record(
                        self.fs().as_ref(),
                        decided.requester_peer.clone(),
                        decided.payload_sha256_hex.clone(),
                        signed,
                    )
                    .await
                    .map_err(map_core_err)?;
                self.tighten_private_jsonl_mode(&self.dispatch_dedup_jsonl_path())
                    .await
                    .map_err(map_core_err)?;
                recorded
            };
            (decided, ack)
        };

        self.send_dispatch_ack_best_effort(&decided.requester_peer, &ack)
            .await;

        Ok(json!({
            "approval": decided,
            "ack": ack,
        }))
    }

    pub(crate) async fn rpc_inbox_approve_signed(
        self: &Arc<Self>,
        params: Value,
    ) -> Result<Value, RpcError> {
        let params: InboxApproveSignedParams = parse_params(params)?;
        let (decided, ack) = self.apply_signed_mobile_approval(&params.decision).await?;
        Ok(json!({
            "approval": decided,
            "ack": ack,
        }))
    }

    pub(crate) async fn rpc_inbox_poll_remote(
        self: &Arc<Self>,
        params: Value,
    ) -> Result<Value, RpcError> {
        let params: InboxPollRemoteParams = parse_params(params)?;
        let swarm_key = parse_strict_swarm_key_hex(&params.key_hex)?;
        let client = RendezvousClient::new(&params.url).map_err(map_bus_err)?;
        let start_seq = params.after_seq.unwrap_or(0);

        // Drain live ALPN_DISPATCH frames first so pending approvals are current.
        let _ = self.poll_inbound_dispatch_frames().await;

        let envelopes = client
            .poll_envelopes(&params.swarm_id, start_seq)
            .await
            .map_err(map_bus_err)?;

        let mut last_seq = start_seq;
        let mut applied = Vec::new();
        let mut rejected = Vec::new();

        for item in envelopes {
            let seq = item.seq;
            last_seq = last_seq.max(seq);
            let plaintext = match open_rendezvous_envelope(
                &item.envelope,
                &params.swarm_id,
                swarm_key.as_bytes(),
                &CoreChaCha20Cipher,
            ) {
                Ok(bytes) => ZeroizingBytes(bytes),
                Err(_) => {
                    rejected.push(json!({
                        "seq": seq,
                        "error": "rendezvous envelope AEAD authentication failed",
                    }));
                    continue;
                }
            };
            let parsed = serde_json::from_slice::<MobileRendezvousMessage>(&plaintext.0);
            drop(plaintext);
            match parsed {
                Ok(MobileRendezvousMessage::ApprovalDecision(decision)) => {
                    match self.apply_signed_mobile_approval(&decision).await {
                        Ok((approval, ack)) => {
                            applied.push(json!({
                                "seq": seq,
                                "approval_id": approval.approval_id,
                                "dispatch_id": approval.dispatch_id,
                                "status": approval.status,
                                "decided_by": approval.decided_by,
                                "ack": ack,
                            }));
                        }
                        Err(err) => {
                            rejected.push(json!({
                                "seq": seq,
                                "approval_id": decision.approval_id,
                                "error": err.message,
                            }));
                        }
                    }
                }
                Ok(_) => {
                    // Non-approval rendezvous messages (RPC/events/notices) are skipped cleanly.
                }
                Err(_) => {
                    rejected.push(json!({
                        "seq": seq,
                        "error": "invalid MobileRendezvousMessage JSON payload",
                    }));
                }
            }
        }

        Ok(json!({
            "applied": applied,
            "rejected": rejected,
            "last_seq": last_seq,
        }))
    }

    pub(crate) async fn rpc_inbox_pairing_uri(
        self: &Arc<Self>,
        params: Value,
    ) -> Result<Value, RpcError> {
        let params: InboxPairingUriParams = parse_params(params)?;
        let _ = RendezvousClient::new(&params.url).map_err(map_bus_err)?;
        let _ = parse_strict_swarm_key_hex(&params.key_hex)?;

        let local_key = self.load_or_generate_bus_identity_key().await?;
        let local_peer_id = PeerId::from(local_key.public_key_hex());
        drop(local_key);

        let bundle = MobilePairingBundle {
            version: MOBILE_PAIRING_BUNDLE_VERSION,
            rendezvous_url: params.url.clone(),
            swarm_id: params.swarm_id.clone(),
            target_peer_id: local_peer_id.clone(),
            swarm_key_hex: params.key_hex.clone(),
        };
        let pairing_uri = bundle
            .to_pairing_uri()
            .map_err(|err| RpcError::new(RpcError::INVALID_PARAMS, err))?;
        let swarm_id_hash = hash_swarm_id(&params.swarm_id);

        Ok(json!({
            "pairing_uri": pairing_uri,
            "rendezvous_url": params.url,
            "swarm_id": params.swarm_id,
            "swarm_id_hash": swarm_id_hash,
            "target_peer_id": local_peer_id,
        }))
    }

    /// Compute the fail-closed set of authorized owner Ed25519 public keys (`PR-08`):
    /// `{ Mesh Root CA pubkey } ∪ { active non-revoked enrolled OwnerDevice peers }`.
    /// Strictly excludes `DevServer` and `EphemeralVm` peers.
    async fn compute_authorized_owner_pubkeys(
        &self,
        peer_store: &PeerStore,
        ca_hex: &str,
        local_peer_id: &PeerId,
        now_ms: u64,
    ) -> Result<BTreeSet<String>, RpcError> {
        if !is_strict_64_lower_hex(ca_hex) {
            return Err(RpcError::new(
                error_codes::INVALID_STATE,
                "mesh CA public key is malformed; cannot authorize mobile approvals",
            ));
        }

        let mut authorized_pubkeys = BTreeSet::new();
        authorized_pubkeys.insert(ca_hex.to_owned());

        let mut authz = MeshNodeAuthorizer::new(ca_hex.to_owned());
        peer_store.sync_revocations_to(&mut authz);

        for rec in peer_store.peers().values() {
            if rec.revoked || peer_store.is_peer_revoked(&rec.peer_id) {
                continue;
            }
            if let Ok(authorized) =
                authz.authorize(&rec.cert, &rec.peer_id, now_ms, &CoreEd25519Verifier)
                && authorized.trust_tier == NodeTrustTier::OwnerDevice
                && is_strict_64_lower_hex(rec.peer_id.as_str())
            {
                authorized_pubkeys.insert(rec.peer_id.as_str().to_owned());
            }
        }

        if let Some(local_cert) = self.load_local_node_cert().await.map_err(map_core_err)?
            && !peer_store.is_peer_revoked(local_peer_id)
            && let Ok(authorized) =
                authz.authorize(&local_cert, local_peer_id, now_ms, &CoreEd25519Verifier)
            && authorized.trust_tier == NodeTrustTier::OwnerDevice
            && is_strict_64_lower_hex(local_peer_id.as_str())
        {
            authorized_pubkeys.insert(local_peer_id.as_str().to_owned());
        }

        if authorized_pubkeys.is_empty() {
            return Err(RpcError::new(
                error_codes::INVALID_STATE,
                "no authorized owner public keys available",
            ));
        }
        Ok(authorized_pubkeys)
    }

    async fn apply_signed_mobile_approval(
        self: &Arc<Self>,
        decision: &SignedMobileApprovalDecision,
    ) -> Result<(ApprovalRecord, DispatchAck), RpcError> {
        let (decided, ack) = {
            let _guard = self.dispatch_lock().lock().await;
            let now_ms = self.clock().now_ms();
            let local_tier = self.local_trust_tier().await.map_err(map_core_err)?;
            let local_key = self.load_or_generate_bus_identity_key().await?;
            let local_peer_id = PeerId::from(local_key.public_key_hex());
            drop(local_key);

            let peer_store = self
                .load_persisted_peer_store()
                .await
                .map_err(map_core_err)?
                .ok_or_else(|| {
                    RpcError::new(
                        error_codes::INVALID_STATE,
                        "mesh PeerStore not initialized; cannot verify mobile approval",
                    )
                })?;
            let ca_hex = self
                .load_mesh_ca_public_key_hex()
                .await
                .map_err(map_core_err)?
                .ok_or_else(|| {
                    RpcError::new(
                        error_codes::INVALID_STATE,
                        "mesh CA public key missing; cannot verify mobile approval",
                    )
                })?;

            let authorized_owner_pubkeys = self
                .compute_authorized_owner_pubkeys(&peer_store, &ca_hex, &local_peer_id, now_ms)
                .await?;

            let mut approvals = self.load_approval_store().await.map_err(map_core_err)?;
            let mut dedup = self.load_dispatch_dedup_log().await.map_err(map_core_err)?;

            let existing = approvals
                .get(&decision.approval_id)
                .ok_or_else(|| {
                    map_core_err(CoreError::NotFound(format!(
                        "approval '{}'",
                        decision.approval_id
                    )))
                })?
                .clone();

            verify_mobile_approval_decision(
                decision,
                &existing,
                &local_peer_id,
                &authorized_owner_pubkeys,
                now_ms,
                &CoreEd25519Verifier,
            )
            .map_err(map_core_err)?;

            // When approving (ApproveOnce or ApproveForSwarm), enforce the EXACT same fail-closed
            // requester authorization, TTL/clock window, EphemeralVm allowed_projects, registered
            // local project, isolated Worktree/Fork, and max_concurrent_remote_workers guards as
            // local `rpc_inbox_approve`!
            if decision.decision != ApprovalDecisionKind::Deny {
                if decision.decision == ApprovalDecisionKind::ApproveForSwarm
                    && local_tier == NodeTrustTier::OwnerDevice
                    && existing.requester_tier == NodeTrustTier::EphemeralVm
                {
                    return Err(RpcError::new(
                        error_codes::INVALID_STATE,
                        format!(
                            "ephemeral_vm peer '{}' cannot be granted ApproveForSwarm on owner_device ([D68])",
                            existing.requester_peer
                        ),
                    ));
                }

                let peer_rec = peer_store
                    .peers()
                    .get(&existing.requester_peer)
                    .ok_or_else(|| {
                        RpcError::new(
                            error_codes::INVALID_STATE,
                            format!(
                                "requester peer '{}' is no longer enrolled in PeerStore",
                                existing.requester_peer
                            ),
                        )
                    })?;
                if peer_rec.revoked || peer_store.is_peer_revoked(&existing.requester_peer) {
                    return Err(RpcError::new(
                        error_codes::INVALID_STATE,
                        format!(
                            "requester peer '{}' has been revoked",
                            existing.requester_peer
                        ),
                    ));
                }
                let mut authz = MeshNodeAuthorizer::new(ca_hex);
                peer_store.sync_revocations_to(&mut authz);
                let authorized = authz
                    .authorize(
                        &peer_rec.cert,
                        &existing.requester_peer,
                        now_ms,
                        &CoreEd25519Verifier,
                    )
                    .map_err(|err| {
                        RpcError::new(
                            error_codes::INVALID_STATE,
                            format!(
                                "requester peer '{}' certificate failed re-authorization at mobile approval time: {err}",
                                existing.requester_peer
                            ),
                        )
                    })?;
                if decision.decision == ApprovalDecisionKind::ApproveForSwarm
                    && local_tier == NodeTrustTier::OwnerDevice
                    && authorized.trust_tier == NodeTrustTier::EphemeralVm
                {
                    return Err(RpcError::new(
                        error_codes::INVALID_STATE,
                        format!(
                            "ephemeral_vm peer '{}' cannot be granted ApproveForSwarm on owner_device ([D68])",
                            existing.requester_peer
                        ),
                    ));
                }

                let policy_cfg = self
                    .load_inbound_policy_config()
                    .await
                    .map_err(map_core_err)?;
                let req = &existing.request;
                if req.expires_at_ms <= req.issued_at_ms
                    || now_ms < req.issued_at_ms
                    || req.expires_at_ms.saturating_sub(req.issued_at_ms)
                        > policy_cfg.max_dispatch_ttl_ms
                {
                    return Err(RpcError::new(
                        error_codes::INVALID_STATE,
                        format!(
                            "approval '{}' dispatch window [{}, {}) violates local policy max_dispatch_ttl_ms={} at now_ms={now_ms}",
                            decision.approval_id,
                            req.issued_at_ms,
                            req.expires_at_ms,
                            policy_cfg.max_dispatch_ttl_ms
                        ),
                    ));
                }
                if authorized.trust_tier == NodeTrustTier::EphemeralVm
                    && !authorized
                        .allowed_projects
                        .iter()
                        .any(|p| p == &req.project)
                {
                    return Err(RpcError::new(
                        error_codes::INVALID_STATE,
                        format!(
                            "ephemeral_vm peer '{}' is not authorized for project '{}'",
                            existing.requester_peer, req.project
                        ),
                    ));
                }
                let registered_projects = self
                    .registered_project_slugs()
                    .await
                    .map_err(map_core_err)?;
                if !registered_projects.contains(&req.project) {
                    return Err(RpcError::new(
                        error_codes::INVALID_STATE,
                        format!("project '{}' is not registered locally", req.project),
                    ));
                }
                if let RemoteDispatchOp::SpawnMember { workspace_mode, .. } = &req.op {
                    if !matches!(
                        workspace_mode,
                        WorkspaceMode::Worktree | WorkspaceMode::Fork
                    ) {
                        return Err(RpcError::new(
                            error_codes::INVALID_STATE,
                            "remote spawn_member forbids workspace_mode 'inherit' ([D68])",
                        ));
                    }
                    let active_remote_workers = self.count_active_remote_workers().await;
                    if active_remote_workers >= policy_cfg.max_concurrent_remote_workers {
                        return Err(RpcError::new(
                            error_codes::INVALID_STATE,
                            format!(
                                "max_concurrent_remote_workers limit reached ({active_remote_workers} >= {})",
                                policy_cfg.max_concurrent_remote_workers
                            ),
                        ));
                    }
                }
            }

            let decided_by = format!("mobile-owner:{}", &decision.owner_public_key_hex[..12]);
            let decided = approvals
                .decide(
                    self.fs().as_ref(),
                    &decision.approval_id,
                    decision.decision,
                    decided_by,
                    now_ms,
                )
                .await
                .map_err(map_core_err)?;
            self.tighten_private_jsonl_mode(&self.approvals_jsonl_path())
                .await
                .map_err(map_core_err)?;

            let ack = if let Some(cached) = dedup
                .lookup_verified(
                    &decided.requester_peer,
                    &decided.dispatch_id,
                    &decided.payload_sha256_hex,
                )
                .map_err(map_core_err)?
            {
                cached.clone()
            } else {
                let status = if decision.decision == ApprovalDecisionKind::Deny {
                    let reason = decision
                        .reason
                        .as_deref()
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .unwrap_or("denied by mobile owner")
                        .to_owned();
                    DispatchAckStatus::Denied { reason }
                } else {
                    self.execute_admitted_dispatch(&decided.request).await
                };
                let signed = self
                    .build_signed_dispatch_ack(&decided.dispatch_id, status, now_ms)
                    .await
                    .map_err(map_core_err)?;
                let recorded = dedup
                    .record(
                        self.fs().as_ref(),
                        decided.requester_peer.clone(),
                        decided.payload_sha256_hex.clone(),
                        signed,
                    )
                    .await
                    .map_err(map_core_err)?;
                self.tighten_private_jsonl_mode(&self.dispatch_dedup_jsonl_path())
                    .await
                    .map_err(map_core_err)?;
                recorded
            };

            (decided, ack)
        };

        self.send_dispatch_ack_best_effort(&decided.requester_peer, &ack)
            .await;

        Ok((decided, ack))
    }

    // -------------------------------------------------------------------------
    // `ALPN_DISPATCH` Inbound Handler & Polling
    // -------------------------------------------------------------------------

    pub(crate) async fn rpc_dispatch_poll(
        self: &Arc<Self>,
        params: Value,
    ) -> Result<Value, RpcError> {
        let _params: DispatchPollParams = parse_optional_params(params)?;
        let acks = self
            .poll_inbound_dispatch_frames()
            .await
            .map_err(map_core_err)?;
        Ok(json!({
            "processed": acks.len(),
            "acks": acks,
        }))
    }

    /// Drain all currently buffered `ALPN_DISPATCH` frames from the live `IrohBusTransport` /
    /// `InboundBusDemux` and process each through [`Self::handle_dispatch_frame`].
    pub async fn poll_inbound_dispatch_frames(self: &Arc<Self>) -> CoreResult<Vec<DispatchAck>> {
        let _ = self.drain_iroh_inbox_into_demux().await?;
        let frames = self.take_buffered_alpn_frames(ALPN_DISPATCH).await;
        let mut acks = Vec::with_capacity(frames.len());
        for (from_peer, payload) in frames {
            match self.handle_dispatch_frame(&from_peer, &payload).await {
                Ok(Some(ack)) => acks.push(ack),
                Ok(None) => {}
                Err(err) => {
                    tracing::warn!(
                        "rejecting inbound ALPN_DISPATCH frame from '{from_peer}': {err}"
                    );
                }
            }
        }
        Ok(acks)
    }

    /// Process one authenticated `ALPN_DISPATCH` wire frame (`Request` or `Ack`) fail-closed
    /// (`[D68]`, `[D70]`, `PR-08`, `PR-09`).
    pub async fn handle_dispatch_frame(
        self: &Arc<Self>,
        from_peer: &PeerId,
        payload: &[u8],
    ) -> CoreResult<Option<DispatchAck>> {
        if payload.len() > MAX_DISPATCH_FRAME_BYTES {
            return Err(CoreError::InvalidState(format!(
                "inbound ALPN_DISPATCH frame exceeded {MAX_DISPATCH_FRAME_BYTES} bytes"
            )));
        }
        let frame: DispatchWireFrame = serde_json::from_slice(payload).map_err(|err| {
            CoreError::InvalidEntry(format!("malformed ALPN_DISPATCH wire frame: {err}"))
        })?;

        match frame {
            DispatchWireFrame::Ack(ack) => {
                self.handle_inbound_dispatch_ack(from_peer, ack).await?;
                Ok(None)
            }
            DispatchWireFrame::Request(req) => {
                let ack = self.handle_inbound_dispatch_request(from_peer, req).await?;
                Ok(Some(ack))
            }
        }
    }

    pub(crate) async fn handle_inbound_dispatch_ack(
        self: &Arc<Self>,
        from_peer: &PeerId,
        ack: DispatchAck,
    ) -> CoreResult<()> {
        let now_ms = self.clock().now_ms();
        let peer_store = self.load_persisted_peer_store().await?.ok_or_else(|| {
            CoreError::InvalidState(
                "mesh PeerStore not initialized; rejecting dispatch ack".to_owned(),
            )
        })?;
        let Some(rec) = peer_store.peers().get(from_peer) else {
            return Err(CoreError::InvalidState(format!(
                "unknown responder peer '{from_peer}' in dispatch ack"
            )));
        };
        if rec.revoked || peer_store.is_peer_revoked(from_peer) {
            return Err(CoreError::InvalidState(format!(
                "revoked responder peer '{from_peer}' in dispatch ack"
            )));
        }
        let ca_hex = self.load_mesh_ca_public_key_hex().await?.ok_or_else(|| {
            CoreError::InvalidState(
                "mesh CA public key missing; refusing to trust inbound dispatch ack".to_owned(),
            )
        })?;
        let mut authz = MeshNodeAuthorizer::new(ca_hex);
        peer_store.sync_revocations_to(&mut authz);
        authz.authorize(&rec.cert, from_peer, now_ms, &CoreEd25519Verifier)?;
        verify_dispatch_ack(&ack, from_peer, from_peer.as_str(), &CoreEd25519Verifier)?;

        // MUST #3: Verify `from_peer == expected_target_peer` BEFORE inserting into
        // `received_dispatch_acks` or evicting/mutating `outbound_dispatch_targets`!
        let target = {
            let mut map = self.outbound_dispatch_targets().lock().await;
            if let Some(expected) = map.get(&ack.dispatch_id)
                && expected.target_peer != *from_peer
            {
                return Err(CoreError::InvalidState(format!(
                    "rejecting dispatch ack '{}' from unexpected peer '{from_peer}' (expected '{}')",
                    ack.dispatch_id, expected.target_peer
                )));
            }
            if ack.status.is_final() {
                map.remove(&ack.dispatch_id)
            } else {
                map.get(&ack.dispatch_id).cloned()
            }
        };

        // Reconcile local proxy member state BEFORE caching the ack and waking waiters so
        // callers returning from `wait_for_dispatch_ack` immediately observe the updated proxy
        // member state (strictly matched by `OutboundDispatchKind`).
        if let Some(target) = target
            && let Ok(swarm_arc) = self.get_swarm(&target.swarm_id).await
        {
            let mut swarm = swarm_arc.lock().await;
            let is_proxy = swarm
                .member(&target.member_name)
                .is_some_and(|m| m.host_peer.as_ref() == Some(from_peer));
            if is_proxy {
                match (target.kind, &ack.status) {
                    (
                        OutboundDispatchKind::Spawn,
                        DispatchAckStatus::Admitted { session_id, .. },
                    ) => {
                        let _ = swarm
                            .update_remote_proxy_member(
                                &target.member_name,
                                session_id.clone(),
                                MemberState::Working,
                            )
                            .await;
                    }
                    (OutboundDispatchKind::Spawn, DispatchAckStatus::PendingApproval { .. }) => {
                        let _ = swarm
                            .update_remote_proxy_member(
                                &target.member_name,
                                None,
                                MemberState::Waiting,
                            )
                            .await;
                    }
                    (
                        OutboundDispatchKind::Spawn,
                        DispatchAckStatus::Denied { .. } | DispatchAckStatus::Expired { .. },
                    ) => {
                        let _ = swarm
                            .update_remote_proxy_member(
                                &target.member_name,
                                None,
                                MemberState::Stopped,
                            )
                            .await;
                    }
                    (OutboundDispatchKind::Kill, DispatchAckStatus::Killed { .. }) => {
                        let _ = swarm
                            .mark_remote_member_killed(
                                epsilon_core::COORDINATOR_NAME,
                                &target.member_name,
                            )
                            .await;
                    }
                    _ => {}
                }
            }
        }

        {
            let mut cache = self.received_dispatch_acks().lock().await;
            let ack_key = (from_peer.clone(), ack.dispatch_id.clone());
            if cache.len() >= MAX_CACHED_INBOUND_ACKS
                && !cache.contains_key(&ack_key)
                && let Some(oldest_key) = cache.keys().next().cloned()
            {
                cache.remove(&oldest_key);
            }
            cache.insert(ack_key, ack);
        }
        self.dispatch_ack_notify().notify_waiters();
        Ok(())
    }

    pub(crate) async fn handle_inbound_dispatch_request(
        self: &Arc<Self>,
        from_peer: &PeerId,
        req: RemoteDispatchRequest,
    ) -> CoreResult<DispatchAck> {
        let now_ms = self.clock().now_ms();
        let local_key = self
            .load_or_generate_bus_identity_key()
            .await
            .map_err(|err| CoreError::Io(err.message))?;
        let local_peer_id = PeerId::from(local_key.public_key_hex());

        // 1. Cryptographically verify request BEFORE touching dedup or approval queues so spoofed
        //    or tampered frames cannot poison state (`PR-08`).
        verify_dispatch_request(
            &req,
            from_peer,
            &local_peer_id,
            from_peer.as_str(),
            &CoreEd25519Verifier,
        )?;

        // 2. Authenticate peer against PeerStore + MeshNodeAuthorizer (`[D67]`, `PR-08`).
        let peer_store = self.load_persisted_peer_store().await?;
        let ca_hex = self.load_mesh_ca_public_key_hex().await?;
        let (peer_record, requester_info) = match peer_store.as_ref() {
            None => (None, None),
            Some(store) => match store.peers().get(from_peer) {
                None => (None, None),
                Some(rec) => {
                    let store_revoked = rec.revoked || store.is_peer_revoked(from_peer);
                    let cert_valid = if store_revoked {
                        false
                    } else if let Some(ref ca) = ca_hex {
                        let mut authz = MeshNodeAuthorizer::new(ca.clone());
                        store.sync_revocations_to(&mut authz);
                        authz
                            .authorize(&rec.cert, from_peer, now_ms, &CoreEd25519Verifier)
                            .is_ok()
                    } else {
                        false
                    };
                    let mut info = InboundRequesterInfo::from_peer_record(rec, store_revoked);
                    if !cert_valid {
                        info.revoked = true;
                    }
                    (Some(rec.clone()), Some(info))
                }
            },
        };

        // MUST #1: Unknown, revoked, or cert-expired/unauthorized peers (including missing CA key)
        // MUST fail closed immediately BEFORE reading or writing `dispatch_dedup.jsonl` or
        // `approvals.jsonl` so revoked/expired peers cannot query cached acks or poison state!
        if peer_record.is_none() || requester_info.as_ref().is_none_or(|info| info.revoked) {
            let reason = if peer_record.is_none() {
                format!(
                    "requester peer '{}' is unknown or un-enrolled (default_unknown=off)",
                    req.requester_peer
                )
            } else {
                format!(
                    "requester peer '{}' is revoked or its node certificate is expired/unauthorized",
                    req.requester_peer
                )
            };
            let ack = sign_dispatch_ack(
                DispatchAck {
                    dispatch_id: req.dispatch_id.clone(),
                    status: DispatchAckStatus::Denied { reason },
                    responder_peer: local_peer_id,
                    handled_at_ms: now_ms,
                    signature_hex: String::new(),
                },
                &CoreEd25519Signer(&local_key),
            )?;
            self.send_dispatch_ack_best_effort(from_peer, &ack).await;
            return Ok(ack);
        }
        let peer_rec = peer_record.expect("checked Some");

        if self.is_draining() {
            let ack = sign_dispatch_ack(
                DispatchAck {
                    dispatch_id: req.dispatch_id.clone(),
                    status: DispatchAckStatus::Denied {
                        reason: "daemon is draining; refusing new inbound remote dispatch"
                            .to_owned(),
                    },
                    responder_peer: local_peer_id,
                    handled_at_ms: now_ms,
                    signature_hex: String::new(),
                },
                &CoreEd25519Signer(&local_key),
            )?;
            self.send_dispatch_ack_best_effort(from_peer, &ack).await;
            return Ok(ack);
        }

        let ack = {
            let _guard = self.dispatch_lock().lock().await;
            let local_tier = self.local_trust_tier().await?;
            let policy_cfg = self.load_inbound_policy_config().await?;
            let engine = InboundPolicyEngine::new(policy_cfg, local_tier)?;

            // 3. Idempotent deduplication FIRST, scoped strictly to
            //    `(requester_peer, dispatch_id, payload_sha256_hex)`.
            let mut dedup = self.load_dispatch_dedup_log().await?;
            match dedup.lookup_verified(
                &req.requester_peer,
                &req.dispatch_id,
                &req.payload_sha256_hex,
            ) {
                Ok(Some(cached)) => {
                    let cached = cached.clone();
                    drop(_guard);
                    self.send_dispatch_ack_best_effort(from_peer, &cached).await;
                    return Ok(cached);
                }
                Ok(None) => {}
                Err(err) => {
                    let denied = sign_dispatch_ack(
                        DispatchAck {
                            dispatch_id: req.dispatch_id.clone(),
                            status: DispatchAckStatus::Denied {
                                reason: err.to_string(),
                            },
                            responder_peer: local_peer_id,
                            handled_at_ms: now_ms,
                            signature_hex: String::new(),
                        },
                        &CoreEd25519Signer(&local_key),
                    )?;
                    drop(_guard);
                    self.send_dispatch_ack_best_effort(from_peer, &denied).await;
                    return Ok(denied);
                }
            }

            // 4. Duplicate pending approval check scoped strictly to
            //    `(requester_peer, dispatch_id, payload_sha256_hex)`.
            let mut approvals = self.load_approval_store().await?;
            match approvals.lookup_by_dispatch_verified(
                &req.requester_peer,
                &req.dispatch_id,
                &req.payload_sha256_hex,
            ) {
                Ok(Some(existing))
                    if existing.status == ApprovalStatus::Pending
                        && now_ms < existing.expires_at_ms =>
                {
                    let pending_ack = sign_dispatch_ack(
                        DispatchAck {
                            dispatch_id: req.dispatch_id.clone(),
                            status: DispatchAckStatus::PendingApproval {
                                approval_id: existing.approval_id.clone(),
                                expires_at_ms: existing.expires_at_ms,
                            },
                            responder_peer: local_peer_id,
                            handled_at_ms: now_ms,
                            signature_hex: String::new(),
                        },
                        &CoreEd25519Signer(&local_key),
                    )?;
                    drop(_guard);
                    self.send_dispatch_ack_best_effort(from_peer, &pending_ack)
                        .await;
                    return Ok(pending_ack);
                }
                Ok(_) => {}
                Err(err) => {
                    let denied = sign_dispatch_ack(
                        DispatchAck {
                            dispatch_id: req.dispatch_id.clone(),
                            status: DispatchAckStatus::Denied {
                                reason: err.to_string(),
                            },
                            responder_peer: local_peer_id,
                            handled_at_ms: now_ms,
                            signature_hex: String::new(),
                        },
                        &CoreEd25519Signer(&local_key),
                    )?;
                    drop(_guard);
                    self.send_dispatch_ack_best_effort(from_peer, &denied).await;
                    return Ok(denied);
                }
            }

            // 5. Evaluate receiver-side fail-closed policy engine (`[D68]`).
            let registered_projects = self.registered_project_slugs().await?;
            let active_remote_workers = self.count_active_remote_workers().await;
            let has_swarm_approval = approvals.has_swarm_approval(
                &req.requester_peer,
                &req.swarm_id,
                &req.project,
                now_ms,
            );
            let ctx = InboundEvalContext {
                request: &req,
                now_ms,
                local_tier,
                requester: requester_info.as_ref(),
                registered_projects: &registered_projects,
                active_remote_workers,
                has_swarm_approval,
            };

            match engine.evaluate(&ctx) {
                InboundDecision::Expired { reason } => {
                    let signed = sign_dispatch_ack(
                        DispatchAck {
                            dispatch_id: req.dispatch_id.clone(),
                            status: DispatchAckStatus::Expired { reason },
                            responder_peer: local_peer_id,
                            handled_at_ms: now_ms,
                            signature_hex: String::new(),
                        },
                        &CoreEd25519Signer(&local_key),
                    )?;
                    let recorded = dedup
                        .record(
                            self.fs().as_ref(),
                            req.requester_peer.clone(),
                            req.payload_sha256_hex.clone(),
                            signed,
                        )
                        .await?;
                    self.tighten_private_jsonl_mode(&self.dispatch_dedup_jsonl_path())
                        .await?;
                    recorded
                }
                InboundDecision::Deny { reason } => {
                    let signed = sign_dispatch_ack(
                        DispatchAck {
                            dispatch_id: req.dispatch_id.clone(),
                            status: DispatchAckStatus::Denied { reason },
                            responder_peer: local_peer_id,
                            handled_at_ms: now_ms,
                            signature_hex: String::new(),
                        },
                        &CoreEd25519Signer(&local_key),
                    )?;
                    let recorded = dedup
                        .record(
                            self.fs().as_ref(),
                            req.requester_peer.clone(),
                            req.payload_sha256_hex.clone(),
                            signed,
                        )
                        .await?;
                    self.tighten_private_jsonl_mode(&self.dispatch_dedup_jsonl_path())
                        .await?;
                    recorded
                }
                InboundDecision::Ask => {
                    let approval_id = self.rng().next_id("appr");
                    let rec: ApprovalRecord = approvals
                        .enqueue_pending(
                            self.fs().as_ref(),
                            approval_id,
                            peer_rec.label.clone(),
                            peer_rec.cert.claims.trust_tier,
                            req.clone(),
                            now_ms,
                        )
                        .await?;
                    self.tighten_private_jsonl_mode(&self.approvals_jsonl_path())
                        .await?;
                    sign_dispatch_ack(
                        DispatchAck {
                            dispatch_id: req.dispatch_id.clone(),
                            status: DispatchAckStatus::PendingApproval {
                                approval_id: rec.approval_id,
                                expires_at_ms: rec.expires_at_ms,
                            },
                            responder_peer: local_peer_id,
                            handled_at_ms: now_ms,
                            signature_hex: String::new(),
                        },
                        &CoreEd25519Signer(&local_key),
                    )?
                }
                InboundDecision::Admit => {
                    let status = self.execute_admitted_dispatch(&req).await;
                    let signed = sign_dispatch_ack(
                        DispatchAck {
                            dispatch_id: req.dispatch_id.clone(),
                            status,
                            responder_peer: local_peer_id,
                            handled_at_ms: now_ms,
                            signature_hex: String::new(),
                        },
                        &CoreEd25519Signer(&local_key),
                    )?;
                    let recorded = dedup
                        .record(
                            self.fs().as_ref(),
                            req.requester_peer.clone(),
                            req.payload_sha256_hex.clone(),
                            signed,
                        )
                        .await?;
                    self.tighten_private_jsonl_mode(&self.dispatch_dedup_jsonl_path())
                        .await?;
                    recorded
                }
            }
        };

        self.send_dispatch_ack_best_effort(from_peer, &ack).await;
        Ok(ack)
    }

    async fn execute_admitted_dispatch(
        self: &Arc<Self>,
        req: &RemoteDispatchRequest,
    ) -> DispatchAckStatus {
        match &req.op {
            RemoteDispatchOp::SpawnMember {
                swarm_id,
                project,
                member_name,
                brief,
                model,
                workspace_mode,
                git_bundle_b64,
                git_ref,
            } => {
                if !matches!(
                    workspace_mode,
                    WorkspaceMode::Worktree | WorkspaceMode::Fork
                ) {
                    return DispatchAckStatus::Denied {
                        reason: "remote spawn_member forbids workspace_mode 'inherit'".to_owned(),
                    };
                }
                let project_record = match self
                    .project_store()
                    .lock()
                    .await
                    .get(project.as_str())
                    .await
                {
                    Ok(rec) => rec,
                    Err(err) => {
                        return DispatchAckStatus::Denied {
                            reason: format!("project '{project}' lookup failed: {err}"),
                        };
                    }
                };

                // Ensure receiver swarm exists and belongs to `project` (never hijack another
                // project's swarm!).
                match self.get_swarm(swarm_id).await {
                    Ok(existing_arc) => {
                        let existing_project = existing_arc.lock().await.roster().project.clone();
                        if existing_project.as_ref() != Some(project) {
                            return DispatchAckStatus::Denied {
                                reason: format!(
                                    "swarm '{swarm_id}' is bound to project '{existing_project:?}', not '{project}'"
                                ),
                            };
                        }
                    }
                    Err(_) => {
                        let create_res = Box::pin(self.rpc_swarm_create(json!({
                            "swarm_id": swarm_id,
                            "title": format!("Remote swarm {swarm_id}"),
                            "base_repo_path": project_record.repo_path,
                            "project": project,
                        })))
                        .await;
                        if let Err(err) = create_res {
                            return DispatchAckStatus::Denied {
                                reason: format!(
                                    "failed to attach local swarm '{swarm_id}': {}",
                                    err.message
                                ),
                            };
                        }
                    }
                }

                // Optional PeerGitSync bundle staging + verified fetch into the registered repo.
                if let (Some(bundle_b64), Some(ref_name)) = (git_bundle_b64, git_ref)
                    && let Err(err) = self
                        .apply_remote_dispatch_git_bundle(
                            &project_record.repo_path,
                            bundle_b64,
                            ref_name,
                        )
                        .await
                {
                    return DispatchAckStatus::Denied {
                        reason: format!("failed to apply remote git bundle: {}", err.message),
                    };
                }

                let mut add_params = json!({
                    "swarm_id": swarm_id,
                    "requester": epsilon_core::COORDINATOR_NAME,
                    "name": member_name,
                    "workspace_mode": workspace_mode,
                    "brief": brief,
                    "start": !brief.trim().is_empty(),
                });
                if let Some(cfg) = model
                    && let Some(obj) = add_params.as_object_mut()
                    && let Ok(val) = serde_json::to_value(cfg)
                {
                    obj.insert("model".to_owned(), val);
                }

                match Box::pin(self.rpc_swarm_add(add_params)).await {
                    Ok(val) => {
                        let spawned_member: Option<SwarmMember> = val
                            .get("members")
                            .and_then(|v| v.as_array())
                            .and_then(|arr| arr.first())
                            .and_then(|m| serde_json::from_value(m.clone()).ok());
                        if let Ok(swarm_arc) = self.get_swarm(swarm_id).await {
                            let _ = swarm_arc
                                .lock()
                                .await
                                .mark_member_remote_dispatched(member_name)
                                .await;
                        }
                        self.remote_dispatched_workers()
                            .lock()
                            .await
                            .insert((swarm_id.clone(), member_name.clone()));
                        DispatchAckStatus::Admitted {
                            session_id: spawned_member.map(|m| m.session_id),
                            member_name: member_name.clone(),
                        }
                    }
                    Err(err) => DispatchAckStatus::Denied {
                        reason: format!("spawn_member failed: {}", err.message),
                    },
                }
            }
            RemoteDispatchOp::KillMember {
                swarm_id,
                member_name,
                force,
                recursive,
            } => {
                let swarm_arc = match self.get_swarm(swarm_id).await {
                    Ok(arc) => arc,
                    Err(err) => {
                        return DispatchAckStatus::Denied {
                            reason: format!("swarm '{swarm_id}' not found: {}", err.message),
                        };
                    }
                };
                {
                    let swarm = swarm_arc.lock().await;
                    if swarm.roster().project.as_ref() != Some(&req.project) {
                        return DispatchAckStatus::Denied {
                            reason: format!(
                                "swarm '{swarm_id}' does not belong to project '{}'",
                                req.project
                            ),
                        };
                    }
                    if swarm
                        .member(member_name)
                        .is_some_and(|m| m.host_peer.is_some())
                    {
                        return DispatchAckStatus::Denied {
                            reason: format!(
                                "refusing recursive remote kill of proxy member '{member_name}'"
                            ),
                        };
                    }
                }
                match Box::pin(self.rpc_swarm_kill(json!({
                    "swarm_id": swarm_id,
                    "requester": epsilon_core::COORDINATOR_NAME,
                    "member": member_name,
                    "force": force,
                    "recursive": recursive,
                })))
                .await
                {
                    Ok(_) => {
                        self.remote_dispatched_workers()
                            .lock()
                            .await
                            .remove(&(swarm_id.clone(), member_name.clone()));
                        DispatchAckStatus::Killed {
                            member_name: member_name.clone(),
                        }
                    }
                    Err(err) if err.code == error_codes::DIRTY_WORKSPACE => {
                        DispatchAckStatus::DirtyWorktreeBlocked {
                            member_name: member_name.clone(),
                            dirty_summary: err.message,
                        }
                    }
                    Err(err) => DispatchAckStatus::Denied {
                        reason: format!("kill_member failed: {}", err.message),
                    },
                }
            }
            RemoteDispatchOp::CancelTurn {
                swarm_id,
                member_name,
            } => {
                let swarm_arc = match self.get_swarm(swarm_id).await {
                    Ok(arc) => arc,
                    Err(err) => {
                        return DispatchAckStatus::Denied {
                            reason: format!("swarm '{swarm_id}' not found: {}", err.message),
                        };
                    }
                };
                let sid = {
                    let swarm = swarm_arc.lock().await;
                    if swarm.roster().project.as_ref() != Some(&req.project) {
                        return DispatchAckStatus::Denied {
                            reason: format!(
                                "swarm '{swarm_id}' does not belong to project '{}'",
                                req.project
                            ),
                        };
                    }
                    let Some(m) = swarm.member(member_name) else {
                        return DispatchAckStatus::Denied {
                            reason: format!("swarm member '{member_name}' not found"),
                        };
                    };
                    m.session_id.clone()
                };
                let _ = self
                    .cancel_session_for_dispatch(&sid, "remote dispatch cancel_turn")
                    .await;
                DispatchAckStatus::Admitted {
                    session_id: Some(sid),
                    member_name: member_name.clone(),
                }
            }
        }
    }

    async fn apply_remote_dispatch_git_bundle(
        &self,
        repo_path: &str,
        git_bundle_b64: &str,
        git_ref: &str,
    ) -> Result<(), RpcError> {
        let target_branch = normalize_and_validate_git_branch(git_ref)?;
        let canon_workspace = canonicalize_existing_workspace(repo_path).await?;
        ensure_git_repo(&canon_workspace).await?;

        let raw_bytes = decode_base64(git_bundle_b64).map_err(map_core_err)?;
        if raw_bytes.len() as u64 > self.config().max_transfer_bytes {
            return Err(RpcError::new(
                RpcError::INVALID_PARAMS,
                format!(
                    "git bundle size {} exceeds max_transfer_bytes {}",
                    raw_bytes.len(),
                    self.config().max_transfer_bytes
                ),
            ));
        }

        let canon_staging = ensure_staging_dir(&canon_workspace).await?;
        let seq = self.transfer_temp_seq().fetch_add(1, Ordering::Relaxed);
        let file_name = format!("dispatch-{}-{seq}.bundle", std::process::id());
        let bundle_rel_path = format!("{GIT_SYNC_STAGING_DIR}/{file_name}");
        validate_git_sync_staging_rel_path(&bundle_rel_path)?;
        let bundle_abs = canon_staging.join(&file_name);
        let bundle_str = bundle_abs.to_str().ok_or_else(|| {
            RpcError::new(
                RpcError::INVALID_PARAMS,
                "staging bundle path is not valid UTF-8",
            )
        })?;

        let res: Result<(), RpcError> = async {
            let mut file = tokio::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&bundle_abs)
                .await
                .map_err(|err| {
                    RpcError::new(
                        error_codes::IO_ERROR,
                        format!("failed to create staging bundle: {err}"),
                    )
                })?;
            file.write_all(&raw_bytes).await.map_err(|err| {
                RpcError::new(
                    error_codes::IO_ERROR,
                    format!("failed to write staging bundle: {err}"),
                )
            })?;
            file.flush().await.map_err(|err| {
                RpcError::new(
                    error_codes::IO_ERROR,
                    format!("failed to flush staging bundle: {err}"),
                )
            })?;
            drop(file);

            let verify_out = run_git(&canon_workspace, &["bundle", "verify", bundle_str]).await?;
            if !verify_out.status.success() {
                let stderr = String::from_utf8_lossy(&verify_out.stderr)
                    .trim()
                    .to_owned();
                return Err(RpcError::new(
                    RpcError::INVALID_PARAMS,
                    format!("git bundle verify failed: {stderr}"),
                ));
            }
            let heads_out =
                run_git(&canon_workspace, &["bundle", "list-heads", bundle_str]).await?;
            if !heads_out.status.success() {
                let stderr = String::from_utf8_lossy(&heads_out.stderr).trim().to_owned();
                return Err(RpcError::new(
                    error_codes::PROCESS_ERROR,
                    format!("git bundle list-heads failed: {stderr}"),
                ));
            }
            let (_oid, bundled_ref) = parse_single_bundle_head(&heads_out.stdout)?;
            let refspec = format!("{bundled_ref}:refs/heads/{target_branch}");
            let fetch_out = run_git(
                &canon_workspace,
                &["fetch", "--no-tags", "--", bundle_str, &refspec],
            )
            .await?;
            if !fetch_out.status.success() {
                let stderr = String::from_utf8_lossy(&fetch_out.stderr).trim().to_owned();
                return Err(RpcError::new(
                    error_codes::PROCESS_ERROR,
                    format!("git fetch from dispatch bundle failed: {stderr}"),
                ));
            }
            Ok(())
        }
        .await;

        cleanup_staging_bundle(&canon_workspace, &bundle_rel_path).await;
        res
    }

    async fn create_outbound_git_bundle_b64(
        &self,
        repo_path: &str,
        git_ref: &str,
    ) -> Result<(String, String), RpcError> {
        validate_git_ref(git_ref)?;
        let canon_workspace = canonicalize_existing_workspace(repo_path).await?;
        ensure_git_repo(&canon_workspace).await?;

        let canon_staging = ensure_staging_dir(&canon_workspace).await?;
        let seq = self.transfer_temp_seq().fetch_add(1, Ordering::Relaxed);
        let file_name = format!("dispatch-out-{}-{seq}.bundle", std::process::id());
        let bundle_rel_path = format!("{GIT_SYNC_STAGING_DIR}/{file_name}");
        validate_git_sync_staging_rel_path(&bundle_rel_path)?;
        let bundle_abs = canon_staging.join(&file_name);
        let bundle_str = bundle_abs.to_str().ok_or_else(|| {
            RpcError::new(
                RpcError::INVALID_PARAMS,
                "staging bundle path is not valid UTF-8",
            )
        })?;

        let res: Result<(String, String), RpcError> = async {
            let create_out =
                run_git(&canon_workspace, &["bundle", "create", bundle_str, git_ref]).await?;
            if !create_out.status.success() {
                let stderr = String::from_utf8_lossy(&create_out.stderr)
                    .trim()
                    .to_owned();
                return Err(RpcError::new(
                    error_codes::PROCESS_ERROR,
                    format!("git bundle create failed for '{git_ref}': {stderr}"),
                ));
            }
            let bytes = tokio::fs::read(&bundle_abs).await.map_err(|err| {
                RpcError::new(
                    error_codes::IO_ERROR,
                    format!("failed to read outbound git bundle: {err}"),
                )
            })?;
            if bytes.len() as u64 > self.config().max_transfer_bytes {
                return Err(RpcError::new(
                    RpcError::INVALID_PARAMS,
                    format!(
                        "outbound git bundle size {} exceeds max_transfer_bytes {}",
                        bytes.len(),
                        self.config().max_transfer_bytes
                    ),
                ));
            }
            let target_branch = if git_ref == "HEAD" {
                let sym = run_git(&canon_workspace, &["symbolic-ref", "--short", "HEAD"]).await?;
                if sym.status.success() {
                    let branch = String::from_utf8_lossy(&sym.stdout).trim().to_owned();
                    normalize_and_validate_git_branch(&branch)
                        .unwrap_or_else(|_| "dispatch-sync".to_owned())
                } else {
                    "dispatch-sync".to_owned()
                }
            } else {
                normalize_and_validate_git_branch(git_ref)?
            };
            Ok((encode_base64(&bytes), target_branch))
        }
        .await;

        cleanup_staging_bundle(&canon_workspace, &bundle_rel_path).await;
        res
    }

    // -------------------------------------------------------------------------
    // Outbound Remote Dispatch Routing (`swarm.add --node` & `swarm.kill`)
    // -------------------------------------------------------------------------

    /// Resolve a target peer from `<home>/mesh/peers.json` by exact `PeerId`/label (`--node`) or
    /// capability/tag/tier selector (`--node-selector`), failing closed on 0 or >1 matches.
    pub(crate) async fn resolve_remote_peer(
        &self,
        node: Option<&str>,
        node_selector: Option<&str>,
    ) -> Result<PeerRecord, RpcError> {
        if node.is_some() && node_selector.is_some() {
            return Err(RpcError::new(
                RpcError::INVALID_PARAMS,
                "specify either 'node' or 'node_selector', not both",
            ));
        }
        let store = self
            .load_persisted_peer_store()
            .await
            .map_err(map_core_err)?
            .ok_or_else(|| {
                RpcError::new(
                    error_codes::INVALID_STATE,
                    "Personal Mesh is not initialized; run `epsilon mesh init` / `join` first",
                )
            })?;
        let local_key = self.load_or_generate_bus_identity_key().await?;
        let local_peer_id = PeerId::from(local_key.public_key_hex());

        let active_peers: Vec<PeerRecord> = store
            .peers()
            .values()
            .filter(|rec| {
                !rec.revoked && !store.is_peer_revoked(&rec.peer_id) && rec.peer_id != local_peer_id
            })
            .cloned()
            .collect();

        let matches: Vec<PeerRecord> = if let Some(raw_node) = node {
            let trimmed = raw_node.trim();
            if trimmed.is_empty() {
                return Err(RpcError::new(
                    RpcError::INVALID_PARAMS,
                    "node must not be empty",
                ));
            }
            active_peers
                .into_iter()
                .filter(|rec| rec.peer_id.as_str() == trimmed || rec.label == trimmed)
                .collect()
        } else if let Some(raw_sel) = node_selector {
            let trimmed = raw_sel.trim();
            if trimmed.is_empty() {
                return Err(RpcError::new(
                    RpcError::INVALID_PARAMS,
                    "node_selector must not be empty",
                ));
            }
            active_peers
                .into_iter()
                .filter(|rec| peer_matches_selector(rec, trimmed))
                .collect()
        } else {
            return Err(RpcError::new(
                RpcError::INVALID_PARAMS,
                "remote dispatch requires 'node' or 'node_selector'",
            ));
        };

        match matches.len() {
            0 => Err(RpcError::new(
                error_codes::NOT_FOUND,
                format!(
                    "no active mesh peer matched {}",
                    node.map(|n| format!("node '{n}'"))
                        .or_else(|| node_selector.map(|s| format!("node_selector '{s}'")))
                        .unwrap_or_default()
                ),
            )),
            1 => Ok(matches.into_iter().next().expect("single match")),
            n => {
                let labels: Vec<String> = matches
                    .iter()
                    .map(|p| format!("{} ({})", p.label, p.peer_id))
                    .collect();
                Err(RpcError::new(
                    RpcError::INVALID_PARAMS,
                    format!(
                        "ambiguous remote target matched {n} active peers: {}",
                        labels.join(", ")
                    ),
                ))
            }
        }
    }

    pub(crate) async fn dispatch_remote_spawn(
        self: &Arc<Self>,
        swarm_arc: &Arc<AsyncMutex<epsilon_core::SwarmManager>>,
        req_params: RemoteSpawnDispatchParams,
    ) -> Result<Value, RpcError> {
        validate_id_slug("swarm_id", req_params.swarm_id.as_str())?;
        if !matches!(
            req_params.workspace_mode,
            WorkspaceMode::Worktree | WorkspaceMode::Fork
        ) {
            return Err(RpcError::new(
                RpcError::INVALID_PARAMS,
                "remote swarm.add requires isolated workspace_mode ('worktree' or 'fork'); 'inherit' is forbidden ([D68])",
            ));
        }

        let target_record = self
            .resolve_remote_peer(
                req_params.node.as_deref(),
                req_params.node_selector.as_deref(),
            )
            .await?;
        let target_peer = target_record.peer_id.clone();

        let (project_slug, base_repo_path, resolved_model) = {
            let swarm = swarm_arc.lock().await;
            let project = swarm.roster().project.clone().ok_or_else(|| {
                RpcError::new(
                    error_codes::INVALID_STATE,
                    format!(
                        "remote dispatch requires swarm '{}' to belong to a registered Project (set --project on swarm create)",
                        req_params.swarm_id
                    ),
                )
            })?;
            let model = req_params
                .model
                .clone()
                .or_else(|| swarm.member(&req_params.requester).map(|m| m.model.clone()));
            (project, swarm.roster().base_repo_path.clone(), model)
        };

        let (git_bundle_b64, git_ref) = if req_params.sync_git_bundle {
            let src_ref = req_params.git_ref.as_deref().unwrap_or("HEAD");
            let (b64, branch) = self
                .create_outbound_git_bundle_b64(&base_repo_path, src_ref)
                .await?;
            (Some(b64), Some(branch))
        } else {
            (None, None)
        };

        let local_key = self.load_or_generate_bus_identity_key().await?;
        let local_peer_id = PeerId::from(local_key.public_key_hex());
        let now_ms = self.clock().now_ms();
        let ttl_ms = req_params
            .dispatch_ttl_ms
            .unwrap_or(DEFAULT_MAX_DISPATCH_TTL_MS);
        if ttl_ms == 0 {
            return Err(RpcError::new(
                RpcError::INVALID_PARAMS,
                "dispatch_ttl_ms must be > 0",
            ));
        }
        let dispatch_id = self.rng().next_id("disp");
        let signed_req = sign_dispatch_request(
            RemoteDispatchRequest {
                dispatch_id: dispatch_id.clone(),
                requester_peer: local_peer_id,
                target_peer: target_peer.clone(),
                swarm_id: req_params.swarm_id.clone(),
                project: project_slug.clone(),
                op: RemoteDispatchOp::SpawnMember {
                    swarm_id: req_params.swarm_id.clone(),
                    project: project_slug,
                    member_name: req_params.member_name.clone(),
                    brief: req_params.brief,
                    model: resolved_model.clone(),
                    workspace_mode: req_params.workspace_mode,
                    git_bundle_b64,
                    git_ref,
                },
                issued_at_ms: now_ms,
                expires_at_ms: now_ms.saturating_add(ttl_ms),
                payload_sha256_hex: String::new(),
                signature_hex: String::new(),
            },
            &CoreEd25519Signer(&local_key),
        )
        .map_err(map_core_err)?;

        let transport = self.iroh_transport().await.ok_or_else(|| {
            RpcError::new(
                error_codes::INVALID_STATE,
                "live Personal Mesh IrohBusTransport is not active",
            )
        })?;

        let proxy_member = {
            let mut swarm = swarm_arc.lock().await;
            swarm
                .register_remote_proxy_member(
                    &req_params.requester,
                    req_params.member_name.clone(),
                    target_peer.clone(),
                    req_params.workspace_mode,
                    resolved_model,
                    MemberState::Waiting,
                    None,
                )
                .await
                .map_err(map_core_err)?
        };
        self.record_outbound_dispatch_target(
            dispatch_id.clone(),
            OutboundDispatchTarget {
                target_peer: target_peer.clone(),
                swarm_id: req_params.swarm_id.clone(),
                member_name: req_params.member_name.clone(),
                kind: OutboundDispatchKind::Spawn,
            },
        )
        .await;

        let wire =
            serde_json::to_vec(&DispatchWireFrame::Request(signed_req.clone())).map_err(|err| {
                RpcError::new(
                    RpcError::INTERNAL_ERROR,
                    format!("serialize dispatch: {err}"),
                )
            })?;
        transport
            .send_scoped_frame(&target_peer, ALPN_DISPATCH, StreamScope::MeshControl, &wire)
            .await
            .map_err(map_bus_err)?;

        let ack = match req_params.await_ack_ms {
            Some(ms) => self
                .wait_for_dispatch_ack(&target_peer, &dispatch_id, ms)
                .await
                .map_err(map_core_err)?,
            None => self
                .wait_for_dispatch_ack(&target_peer, &dispatch_id, 0)
                .await
                .map_err(map_core_err)?,
        };

        let final_member = {
            let swarm = swarm_arc.lock().await;
            swarm
                .member(&req_params.member_name)
                .cloned()
                .unwrap_or(proxy_member)
        };
        self.flush_swarm_events(&req_params.swarm_id).await;

        Ok(json!({
            "members": [final_member],
            "dispatch_id": dispatch_id,
            "target_peer": target_peer,
            "target_label": target_record.label,
            "ack": ack,
        }))
    }

    pub(crate) async fn dispatch_remote_kill(
        self: &Arc<Self>,
        swarm_arc: &Arc<AsyncMutex<epsilon_core::SwarmManager>>,
        req_params: RemoteKillDispatchParams,
    ) -> Result<Value, RpcError> {
        let (project_slug, target_member) = {
            let swarm = swarm_arc.lock().await;
            let project = swarm.roster().project.clone().ok_or_else(|| {
                RpcError::new(
                    error_codes::INVALID_STATE,
                    format!(
                        "remote kill requires swarm '{}' to belong to a registered Project",
                        req_params.swarm_id
                    ),
                )
            })?;
            let member = swarm
                .member(&req_params.member_name)
                .ok_or_else(|| {
                    map_core_err(CoreError::NotFound(format!(
                        "swarm member '{}'",
                        req_params.member_name
                    )))
                })?
                .clone();
            (project, member)
        };

        let local_key = self.load_or_generate_bus_identity_key().await?;
        let local_peer_id = PeerId::from(local_key.public_key_hex());
        let now_ms = self.clock().now_ms();
        let ttl_ms = req_params
            .dispatch_ttl_ms
            .unwrap_or(DEFAULT_MAX_DISPATCH_TTL_MS);
        if ttl_ms == 0 {
            return Err(RpcError::new(
                RpcError::INVALID_PARAMS,
                "dispatch_ttl_ms must be > 0",
            ));
        }
        let dispatch_id = self.rng().next_id("disp");
        let signed_req = sign_dispatch_request(
            RemoteDispatchRequest {
                dispatch_id: dispatch_id.clone(),
                requester_peer: local_peer_id,
                target_peer: req_params.target_peer.clone(),
                swarm_id: req_params.swarm_id.clone(),
                project: project_slug,
                op: RemoteDispatchOp::KillMember {
                    swarm_id: req_params.swarm_id.clone(),
                    member_name: req_params.member_name.clone(),
                    force: req_params.force,
                    recursive: req_params.recursive,
                },
                issued_at_ms: now_ms,
                expires_at_ms: now_ms.saturating_add(ttl_ms),
                payload_sha256_hex: String::new(),
                signature_hex: String::new(),
            },
            &CoreEd25519Signer(&local_key),
        )
        .map_err(map_core_err)?;

        let transport = self.iroh_transport().await.ok_or_else(|| {
            RpcError::new(
                error_codes::INVALID_STATE,
                "live Personal Mesh IrohBusTransport is not active",
            )
        })?;

        self.record_outbound_dispatch_target(
            dispatch_id.clone(),
            OutboundDispatchTarget {
                target_peer: req_params.target_peer.clone(),
                swarm_id: req_params.swarm_id.clone(),
                member_name: req_params.member_name.clone(),
                kind: OutboundDispatchKind::Kill,
            },
        )
        .await;

        let wire = serde_json::to_vec(&DispatchWireFrame::Request(signed_req)).map_err(|err| {
            RpcError::new(
                RpcError::INTERNAL_ERROR,
                format!("serialize kill dispatch: {err}"),
            )
        })?;
        transport
            .send_scoped_frame(
                &req_params.target_peer,
                ALPN_DISPATCH,
                StreamScope::MeshControl,
                &wire,
            )
            .await
            .map_err(map_bus_err)?;

        let wait_ms = req_params
            .await_ack_ms
            .unwrap_or(DEFAULT_REMOTE_KILL_ACK_TIMEOUT_MS);
        let ack = self
            .wait_for_dispatch_ack(&req_params.target_peer, &dispatch_id, wait_ms)
            .await
            .map_err(map_core_err)?;

        match ack {
            Some(ack) => match &ack.status {
                DispatchAckStatus::Killed { .. } => {
                    let killed = {
                        let mut swarm = swarm_arc.lock().await;
                        if swarm
                            .member(&req_params.member_name)
                            .is_some_and(|m| m.state == MemberState::Killed)
                        {
                            swarm
                                .member(&req_params.member_name)
                                .cloned()
                                .unwrap_or(target_member)
                        } else {
                            swarm
                                .mark_remote_member_killed(
                                    &req_params.requester,
                                    &req_params.member_name,
                                )
                                .await
                                .map_err(map_core_err)?
                        }
                    };
                    self.flush_swarm_events(&req_params.swarm_id).await;
                    Ok(json!({
                        "member": killed,
                        "dispatch_id": dispatch_id,
                        "target_peer": req_params.target_peer,
                        "ack": ack,
                    }))
                }
                DispatchAckStatus::DirtyWorktreeBlocked {
                    member_name,
                    dirty_summary,
                } => Err(RpcError::new(
                    error_codes::DIRTY_WORKSPACE,
                    format!(
                        "remote dirty worktree blocked kill of '{member_name}' on '{}': {dirty_summary}",
                        req_params.target_peer
                    ),
                )
                .with_data(json!({
                    "dispatch_id": dispatch_id,
                    "target_peer": req_params.target_peer,
                    "ack": ack,
                }))),
                DispatchAckStatus::PendingApproval { .. } => Ok(json!({
                    "member": target_member,
                    "dispatch_id": dispatch_id,
                    "target_peer": req_params.target_peer,
                    "ack": ack,
                    "pending": true,
                })),
                DispatchAckStatus::Denied { reason } | DispatchAckStatus::Expired { reason } => {
                    Err(RpcError::new(
                        error_codes::INVALID_STATE,
                        format!(
                            "remote kill of '{}' rejected by '{}': {reason}",
                            req_params.member_name, req_params.target_peer
                        ),
                    )
                    .with_data(json!({
                        "dispatch_id": dispatch_id,
                        "target_peer": req_params.target_peer,
                        "ack": ack,
                    })))
                }
                DispatchAckStatus::Admitted { .. } => Ok(json!({
                    "member": target_member,
                    "dispatch_id": dispatch_id,
                    "target_peer": req_params.target_peer,
                    "ack": ack,
                })),
            },
            None => Ok(json!({
                "member": target_member,
                "dispatch_id": dispatch_id,
                "target_peer": req_params.target_peer,
                "ack": Value::Null,
                "pending": true,
            })),
        }
    }

    /// Event-driven wait (zero polling sleeps!) for a verified [`DispatchAck`] matching
    /// `(expected_peer, dispatch_id)`, buffering any unrelated ALPN frames into [`InboundBusDemux`].
    pub async fn wait_for_dispatch_ack(
        self: &Arc<Self>,
        expected_peer: &PeerId,
        dispatch_id: &str,
        timeout_ms: u64,
    ) -> CoreResult<Option<DispatchAck>> {
        let ack_key = (expected_peer.clone(), dispatch_id.to_owned());
        let _ = self.poll_inbound_dispatch_frames().await?;
        if let Some(ack) = self
            .received_dispatch_acks()
            .lock()
            .await
            .get(&ack_key)
            .cloned()
        {
            return Ok(Some(ack));
        }
        if timeout_ms == 0 {
            return Ok(None);
        }
        let Some(transport) = self.iroh_transport().await else {
            return Ok(None);
        };
        let deadline = tokio::time::Instant::now() + Duration::from_millis(timeout_ms);
        loop {
            // Register notification waiter BEFORE checking `received_dispatch_acks` so the
            // background `iroh` inbound supervisor (or another concurrent waiter) can NEVER
            // cause a lost wakeup!
            let notified = self.dispatch_ack_notify().notified();
            tokio::pin!(notified);
            notified.as_mut().enable();

            if let Some(ack) = self
                .received_dispatch_acks()
                .lock()
                .await
                .get(&ack_key)
                .cloned()
            {
                return Ok(Some(ack));
            }

            // When the background `iroh` inbound supervisor owns `transport.recv_frame()`,
            // wait strictly on `dispatch_ack_notify` to avoid destructive recv races.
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
                    if alpn == ALPN_DISPATCH {
                        let _ = self.handle_dispatch_frame(&from_peer, &payload).await;
                    } else {
                        let mut demux = self.inbound_bus_demux().lock().await;
                        demux.push_raw_frame(from_peer, alpn, payload);
                    }
                }
            }
        }
    }

    // -------------------------------------------------------------------------
    // Internal Helpers
    // -------------------------------------------------------------------------

    async fn build_signed_dispatch_ack(
        &self,
        dispatch_id: &str,
        status: DispatchAckStatus,
        handled_at_ms: u64,
    ) -> CoreResult<DispatchAck> {
        let local_key: Ed25519KeyPair = self
            .load_or_generate_bus_identity_key()
            .await
            .map_err(|err| CoreError::Io(err.message))?;
        let local_peer_id = PeerId::from(local_key.public_key_hex());
        sign_dispatch_ack(
            DispatchAck {
                dispatch_id: dispatch_id.to_owned(),
                status,
                responder_peer: local_peer_id,
                handled_at_ms,
                signature_hex: String::new(),
            },
            &CoreEd25519Signer(&local_key),
        )
    }

    async fn send_dispatch_ack_best_effort(&self, to_peer: &PeerId, ack: &DispatchAck) {
        let Some(transport) = self.iroh_transport().await else {
            return;
        };
        let Ok(wire) = serde_json::to_vec(&DispatchWireFrame::Ack(ack.clone())) else {
            return;
        };
        let _ = transport
            .send_scoped_frame(to_peer, ALPN_DISPATCH, StreamScope::MeshControl, &wire)
            .await;
    }

    async fn registered_project_slugs(&self) -> CoreResult<BTreeSet<ProjectSlug>> {
        let list = self.project_store().lock().await.list().await?;
        Ok(list.into_iter().map(|p| p.slug).collect())
    }

    /// Count active non-killed local workers originally spawned via inbound remote dispatch.
    pub async fn count_active_remote_workers(&self) -> usize {
        let tracked: Vec<(SwarmId, String)> = self
            .remote_dispatched_workers()
            .lock()
            .await
            .iter()
            .cloned()
            .collect();
        let mut active = 0usize;
        let mut stale = Vec::new();
        for (swarm_id, member_name) in tracked {
            if let Ok(swarm_arc) = self.get_swarm(&swarm_id).await {
                let is_active = swarm_arc
                    .lock()
                    .await
                    .member(&member_name)
                    .is_some_and(|m| m.state != MemberState::Killed);
                if is_active {
                    active += 1;
                } else {
                    stale.push((swarm_id, member_name));
                }
            } else {
                stale.push((swarm_id, member_name));
            }
        }
        if !stale.is_empty() {
            let mut set = self.remote_dispatched_workers().lock().await;
            for item in stale {
                set.remove(&item);
            }
        }
        active
    }

    async fn record_outbound_dispatch_target(
        &self,
        dispatch_id: String,
        target: OutboundDispatchTarget,
    ) {
        let mut map = self.outbound_dispatch_targets().lock().await;
        if map.len() >= MAX_OUTBOUND_DISPATCH_TARGETS
            && !map.contains_key(&dispatch_id)
            && let Some(oldest) = map.keys().next().cloned()
        {
            map.remove(&oldest);
        }
        map.insert(dispatch_id, target);
    }
}

fn peer_matches_selector(rec: &PeerRecord, selector: &str) -> bool {
    if let Some((key, val)) = selector.split_once('=') {
        let key = key.trim();
        let val = val.trim();
        return match key {
            "tag" => rec.capabilities.tags.iter().any(|t| t == val),
            "os" => rec.capabilities.os == val,
            "arch" => rec.capabilities.arch == val,
            "tier" | "trust_tier" => rec.cert.claims.trust_tier.as_str() == val,
            "gpu" | "has_gpu" => {
                (val == "true" && rec.capabilities.has_gpu)
                    || (val == "false" && !rec.capabilities.has_gpu)
            }
            "gui" | "has_gui" => {
                (val == "true" && rec.capabilities.has_gui)
                    || (val == "false" && !rec.capabilities.has_gui)
            }
            _ => false,
        };
    }

    rec.capabilities.tags.iter().any(|t| t == selector)
        || (!rec.capabilities.os.is_empty() && rec.capabilities.os == selector)
        || (!rec.capabilities.arch.is_empty() && rec.capabilities.arch == selector)
        || rec.cert.claims.trust_tier.as_str() == selector
        || (selector == "gpu" && rec.capabilities.has_gpu)
        || (selector == "gui" && rec.capabilities.has_gui)
}

fn is_strict_64_lower_hex(raw: &str) -> bool {
    raw.len() == 64 && raw.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

struct ZeroizingBytes(Vec<u8>);

impl Drop for ZeroizingBytes {
    fn drop(&mut self) {
        zeroize_bytes_in_place(&mut self.0);
        self.0.clear();
    }
}

fn zeroize_bytes_in_place(buf: &mut [u8]) {
    for b in buf.iter_mut() {
        // SAFETY: `b` is a valid, aligned, writable byte inside `buf`.
        unsafe { std::ptr::write_volatile(b, 0) };
    }
    compiler_fence(Ordering::SeqCst);
}

fn zeroize_string_in_place(s: &mut String) {
    // SAFETY: writing `0u8` to every initialized byte preserves valid UTF-8.
    let bytes = unsafe { s.as_bytes_mut() };
    zeroize_bytes_in_place(bytes);
    s.clear();
}

fn decode_lower_hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        _ => None,
    }
}

fn parse_strict_swarm_key_hex(key_hex: &str) -> Result<SwarmKey, RpcError> {
    let bytes = key_hex.as_bytes();
    if bytes.len() != CHACHA20_POLY1305_KEY_LEN * 2 {
        return Err(RpcError::new(
            RpcError::INVALID_PARAMS,
            "invalid key_hex: expected exactly 64 lowercase hexadecimal characters",
        ));
    }
    let mut raw = [0u8; CHACHA20_POLY1305_KEY_LEN];
    let (pairs, _) = bytes.as_chunks::<2>();
    for (i, pair) in pairs.iter().enumerate() {
        let Some(hi) = decode_lower_hex_nibble(pair[0]) else {
            zeroize_bytes_in_place(&mut raw);
            return Err(RpcError::new(
                RpcError::INVALID_PARAMS,
                "invalid key_hex: expected 64 lowercase hexadecimal characters",
            ));
        };
        let Some(lo) = decode_lower_hex_nibble(pair[1]) else {
            zeroize_bytes_in_place(&mut raw);
            return Err(RpcError::new(
                RpcError::INVALID_PARAMS,
                "invalid key_hex: expected 64 lowercase hexadecimal characters",
            ));
        };
        raw[i] = (hi << 4) | lo;
    }
    let key = SwarmKey::from_bytes(raw);
    zeroize_bytes_in_place(&mut raw);
    Ok(key)
}

// -----------------------------------------------------------------------------
// Layer-5 Unified Inbox Projection Helper (`[D74]`, `[D75]`, `PR-01`, ADR 0020)
// -----------------------------------------------------------------------------

fn parse_inbox_item_kind_filter(raw: &str) -> Result<InboxItemKind, RpcError> {
    match raw {
        "approval" => Ok(InboxItemKind::Approval),
        "decision_request" => Ok(InboxItemKind::DecisionRequest),
        "alert" => Ok(InboxItemKind::Alert),
        "card" => Ok(InboxItemKind::Card),
        other => Err(RpcError::new(
            RpcError::INVALID_PARAMS,
            format!(
                "invalid inbox kind filter '{other}' (expected 'approval', 'decision_request', 'alert', or 'card')"
            ),
        )),
    }
}

/// Project one open Board [`Card`] addressed to `@user` into a Layer-5 [`InboxItem`] (`[D78]`).
pub fn project_open_card_inbox_item(card: &Card) -> InboxItem {
    let mut metadata = BTreeMap::new();
    metadata.insert("card_id".to_owned(), card.card_id.clone());
    metadata.insert("card_kind".to_owned(), card.kind.kind_name().to_owned());
    metadata.insert("seq".to_owned(), card.seq.to_string());
    if let Some(ref parent) = card.parent_card_id {
        metadata.insert("parent_card_id".to_owned(), parent.clone());
    }
    let approval_id = match &card.kind {
        CardKind::Question {
            choices,
            multi_select,
            allow_freeform,
            ..
        } => {
            metadata.insert("multi_select".to_owned(), multi_select.to_string());
            metadata.insert("allow_freeform".to_owned(), allow_freeform.to_string());
            if !choices.is_empty() {
                let ids: Vec<&str> = choices.iter().map(|c| c.id.as_str()).collect();
                metadata.insert("choices".to_owned(), ids.join(", "));
            }
            None
        }
        CardKind::Approval {
            approval_id,
            dispatch_id,
            payload_sha256,
            ..
        } => {
            metadata.insert("dispatch_id".to_owned(), dispatch_id.clone());
            metadata.insert("payload_sha256".to_owned(), payload_sha256.clone());
            Some(approval_id.clone())
        }
        CardKind::Custom {
            type_tag,
            schema_version,
            ..
        } => {
            metadata.insert("type_tag".to_owned(), type_tag.clone());
            metadata.insert("schema_version".to_owned(), schema_version.to_string());
            None
        }
        _ => None,
    };

    let title = card
        .title
        .clone()
        .filter(|t| !t.trim().is_empty())
        .unwrap_or_else(|| first_non_empty_line(card.kind.summary_text(), "Open card"));
    let summary = card.kind.summary_text().to_owned();

    InboxItem {
        item_id: format!("card:{}:{}", card.swarm_id, card.card_id),
        kind: InboxItemKind::Card,
        title,
        summary,
        swarm_id: Some(card.swarm_id.clone()),
        project: None,
        from: Some(card.from.clone()),
        source_peer: None,
        thread_id: card.thread_id.clone(),
        target_op_id: Some(card.card_id.clone()),
        approval_id,
        status: card.state.as_str().to_owned(),
        created_at_ms: card.created_at_ms,
        expires_at_ms: card.expires_at_ms,
        metadata,
    }
}

fn entry_op_id_or_seq(entry: &BoardEntry) -> String {
    entry
        .op_id
        .as_deref()
        .filter(|s| !s.is_empty())
        .map(ToOwned::to_owned)
        .unwrap_or_else(|| format!("seq-{}", entry.seq))
}

fn first_non_empty_line<'a>(body: &'a str, fallback: &'a str) -> String {
    body.lines()
        .map(str::trim)
        .find(|line| !line.is_empty())
        .unwrap_or(fallback)
        .to_owned()
}

fn alert_severity_str(severity: AlertSeverity) -> &'static str {
    match severity {
        AlertSeverity::Info => "info",
        AlertSeverity::Warning => "warning",
        AlertSeverity::Error => "error",
        AlertSeverity::Critical => "critical",
    }
}

/// Build the deterministic Layer-5 unified `InboxItem` projection combining Governance
/// [`ApprovalRecord`]s, open Board v2 `DecisionRequest` entries, and open `SystemAlert` entries
/// (`[D74]`, `[D75]`, `PR-01`, ADR 0020).
///
/// Output is strictly sorted by `(created_at_ms, kind, item_id)` so callers observe an identical
/// projection regardless of input slice order.
pub fn build_unified_inbox_items(
    approvals: &[ApprovalRecord],
    open_decisions: &[BoardEntry],
    open_alerts: &[BoardEntry],
) -> Vec<InboxItem> {
    let mut items = Vec::with_capacity(approvals.len() + open_decisions.len() + open_alerts.len());

    for record in approvals {
        let title = if record.op_summary.trim().is_empty() {
            format!("Approval {}", record.approval_id)
        } else {
            record.op_summary.clone()
        };
        let summary = format!(
            "{} ({}) requested {} in swarm '{}' (project '{}')",
            record.requester_label,
            record.requester_tier,
            record.op_summary,
            record.swarm_id,
            record.project
        );
        let mut metadata = BTreeMap::new();
        metadata.insert("dispatch_id".to_owned(), record.dispatch_id.clone());
        metadata.insert(
            "requester_tier".to_owned(),
            record.requester_tier.as_str().to_owned(),
        );
        metadata.insert(
            "payload_sha256_hex".to_owned(),
            record.payload_sha256_hex.clone(),
        );
        if let Some(ref decided_by) = record.decided_by {
            metadata.insert("decided_by".to_owned(), decided_by.clone());
        }
        if let Some(decided_at_ms) = record.decided_at_ms {
            metadata.insert("decided_at_ms".to_owned(), decided_at_ms.to_string());
        }

        items.push(InboxItem {
            item_id: format!("approval:{}", record.approval_id),
            kind: InboxItemKind::Approval,
            title,
            summary,
            swarm_id: Some(record.swarm_id.clone()),
            project: Some(record.project.clone()),
            from: Some(record.requester_label.clone()),
            source_peer: Some(record.requester_peer.clone()),
            thread_id: None,
            target_op_id: None,
            approval_id: Some(record.approval_id.clone()),
            status: record.status.as_str().to_owned(),
            created_at_ms: record.created_at_ms,
            expires_at_ms: Some(record.expires_at_ms),
            metadata,
        });
    }

    for entry in open_decisions {
        let id_suffix = entry_op_id_or_seq(entry);
        let mut metadata = BTreeMap::new();
        metadata.insert("seq".to_owned(), entry.seq.to_string());

        let (title, summary) = match entry.payload {
            Some(BoardPayload::DecisionRequest {
                ref question,
                ref options,
                ref recommended,
                blocking,
            }) => {
                metadata.insert("blocking".to_owned(), blocking.to_string());
                if !options.is_empty() {
                    metadata.insert("options".to_owned(), options.join(", "));
                    metadata.insert("options_count".to_owned(), options.len().to_string());
                }
                if let Some(rec) = recommended {
                    metadata.insert("recommended".to_owned(), rec.clone());
                }
                let title = if question.trim().is_empty() {
                    first_non_empty_line(&entry.body, "Decision request")
                } else {
                    question.clone()
                };
                let summary = if entry.body.trim().is_empty() {
                    question.clone()
                } else {
                    entry.body.clone()
                };
                (title, summary)
            }
            _ => (
                first_non_empty_line(&entry.body, "Decision request"),
                entry.body.clone(),
            ),
        };

        items.push(InboxItem {
            item_id: format!("decision:{}:{}", entry.swarm_id, id_suffix),
            kind: InboxItemKind::DecisionRequest,
            title,
            summary,
            swarm_id: Some(entry.swarm_id.clone()),
            project: None,
            from: Some(entry.from.clone()),
            source_peer: entry.origin_peer.clone(),
            thread_id: entry.effective_thread_id().map(ToOwned::to_owned),
            target_op_id: entry.op_id.clone(),
            approval_id: None,
            status: "open".to_owned(),
            created_at_ms: entry.ts_ms,
            expires_at_ms: None,
            metadata,
        });
    }

    for entry in open_alerts {
        let id_suffix = entry_op_id_or_seq(entry);
        let mut metadata = BTreeMap::new();
        metadata.insert("seq".to_owned(), entry.seq.to_string());

        let (title, summary) = match entry.payload {
            Some(BoardPayload::SystemAlert {
                severity,
                ref code,
                ref details,
            }) => {
                let sev = alert_severity_str(severity);
                metadata.insert("severity".to_owned(), sev.to_owned());
                metadata.insert("code".to_owned(), code.clone());
                for (k, v) in details {
                    metadata.insert(format!("detail.{k}"), v.clone());
                }
                let title = if code.trim().is_empty() {
                    format!("[{sev}] system_alert")
                } else {
                    format!("[{sev}] {code}")
                };
                let summary = if entry.body.trim().is_empty() {
                    title.clone()
                } else {
                    entry.body.clone()
                };
                (title, summary)
            }
            _ => (
                first_non_empty_line(&entry.body, "System alert"),
                entry.body.clone(),
            ),
        };

        items.push(InboxItem {
            item_id: format!("alert:{}:{}", entry.swarm_id, id_suffix),
            kind: InboxItemKind::Alert,
            title,
            summary,
            swarm_id: Some(entry.swarm_id.clone()),
            project: None,
            from: Some(entry.from.clone()),
            source_peer: entry.origin_peer.clone(),
            thread_id: entry.effective_thread_id().map(ToOwned::to_owned),
            target_op_id: entry.op_id.clone(),
            approval_id: None,
            status: "open".to_owned(),
            created_at_ms: entry.ts_ms,
            expires_at_ms: None,
            metadata,
        });
    }

    items.sort_by(|a, b| {
        (a.created_at_ms, a.kind, a.item_id.as_str()).cmp(&(
            b.created_at_ms,
            b.kind,
            b.item_id.as_str(),
        ))
    });
    items
}

#[cfg(test)]
mod tests {
    use super::*;
    use epsilon_proto::BoardEntryKind;

    fn sample_approval(id: &str, created_at_ms: u64, status: ApprovalStatus) -> ApprovalRecord {
        let requester_peer = PeerId::from("a".repeat(64));
        let target_peer = PeerId::from("b".repeat(64));
        let swarm_id = SwarmId::from("sw-alpha");
        let project = ProjectSlug::from("epsilon");
        let op = RemoteDispatchOp::SpawnMember {
            swarm_id: swarm_id.clone(),
            project: project.clone(),
            member_name: "worker-1".to_owned(),
            brief: "run checks".to_owned(),
            model: None,
            workspace_mode: WorkspaceMode::Worktree,
            git_bundle_b64: None,
            git_ref: None,
        };
        let request = RemoteDispatchRequest {
            dispatch_id: format!("disp-{id}"),
            requester_peer: requester_peer.clone(),
            target_peer,
            swarm_id: swarm_id.clone(),
            project: project.clone(),
            op,
            issued_at_ms: created_at_ms,
            expires_at_ms: created_at_ms + 60_000,
            payload_sha256_hex: "0".repeat(64),
            signature_hex: "1".repeat(128),
        };
        ApprovalRecord {
            approval_id: id.to_owned(),
            dispatch_id: format!("disp-{id}"),
            requester_peer,
            requester_label: "dev-server".to_owned(),
            requester_tier: NodeTrustTier::DevServer,
            swarm_id,
            project,
            op_summary: "spawn worker-1".to_owned(),
            payload_sha256_hex: "0".repeat(64),
            request,
            status,
            created_at_ms,
            expires_at_ms: created_at_ms + 60_000,
            decided_at_ms: None,
            decided_by: None,
        }
    }

    fn sample_decision(
        seq: u64,
        op_id: Option<&str>,
        ts_ms: u64,
        thread_id: Option<&str>,
        with_payload: bool,
    ) -> BoardEntry {
        BoardEntry {
            seq,
            swarm_id: SwarmId::from("sw-alpha"),
            from: "coordinator".to_owned(),
            delegated_by: None,
            mentions: vec!["owner".to_owned()],
            body: "Need architectural choice before merging.".to_owned(),
            ts_ms,
            op_id: op_id.map(ToOwned::to_owned),
            origin_peer: Some(PeerId::from("c".repeat(64))),
            lamport_ts: Some(seq),
            kind: BoardEntryKind::DecisionRequest,
            thread_id: thread_id.map(ToOwned::to_owned),
            reply_to: None,
            payload: if with_payload {
                Some(BoardPayload::DecisionRequest {
                    question: "Enable hyperrepo backend by default?".to_owned(),
                    options: vec!["yes".to_owned(), "no".to_owned()],
                    recommended: Some("yes".to_owned()),
                    blocking: true,
                })
            } else {
                None
            },
            resolves_op_id: None,
            resolution: None,
        }
    }

    fn sample_alert(
        seq: u64,
        op_id: Option<&str>,
        ts_ms: u64,
        severity: AlertSeverity,
        with_payload: bool,
    ) -> BoardEntry {
        let mut details = BTreeMap::new();
        details.insert("member".to_owned(), "worker-2".to_owned());
        details.insert("waiting_ms".to_owned(), "120000".to_owned());
        BoardEntry {
            seq,
            swarm_id: SwarmId::from("sw-beta"),
            from: "daemon".to_owned(),
            delegated_by: None,
            mentions: Vec::new(),
            body: "Swarm stalled with open tasks.".to_owned(),
            ts_ms,
            op_id: op_id.map(ToOwned::to_owned),
            origin_peer: None,
            lamport_ts: Some(seq),
            kind: BoardEntryKind::SystemAlert,
            thread_id: None,
            reply_to: Some("thr-alert-1".to_owned()),
            payload: if with_payload {
                Some(BoardPayload::SystemAlert {
                    severity,
                    code: "swarm_stalled".to_owned(),
                    details,
                })
            } else {
                None
            },
            resolves_op_id: None,
            resolution: None,
        }
    }

    #[test]
    fn build_unified_inbox_items_maps_all_three_kinds_and_sorts_deterministically() {
        // Tie at timestamp 200 across all three kinds + extra items at 100 and 300 in scrambled order.
        let approvals = vec![
            sample_approval("appr-late", 300, ApprovalStatus::Pending),
            sample_approval("appr-tie-b", 200, ApprovalStatus::Pending),
            sample_approval("appr-tie-a", 200, ApprovalStatus::ApprovedOnce),
        ];
        let decisions = vec![
            sample_decision(9, Some("op-dec-200"), 200, Some("thr-200"), true),
            sample_decision(4, None, 100, None, false),
        ];
        let alerts = vec![
            sample_alert(12, Some("op-alert-200"), 200, AlertSeverity::Critical, true),
            sample_alert(3, None, 100, AlertSeverity::Warning, false),
        ];

        let items = build_unified_inbox_items(&approvals, &decisions, &alerts);
        let ids: Vec<&str> = items.iter().map(|i| i.item_id.as_str()).collect();
        assert_eq!(
            ids,
            vec![
                // ts = 100: DecisionRequest < Alert
                "decision:sw-alpha:seq-4",
                "alert:sw-beta:seq-3",
                // ts = 200: Approval (a < b) < DecisionRequest < Alert
                "approval:appr-tie-a",
                "approval:appr-tie-b",
                "decision:sw-alpha:op-dec-200",
                "alert:sw-beta:op-alert-200",
                // ts = 300
                "approval:appr-late",
            ]
        );

        // Reversed inputs must produce byte-for-byte identical output (`PR-01`).
        let approvals_rev: Vec<_> = approvals.into_iter().rev().collect();
        let decisions_rev: Vec<_> = decisions.into_iter().rev().collect();
        let alerts_rev: Vec<_> = alerts.into_iter().rev().collect();
        let items_rev = build_unified_inbox_items(&approvals_rev, &decisions_rev, &alerts_rev);
        assert_eq!(items, items_rev);

        // Verify structured DecisionRequest projection fields.
        let dec = items
            .iter()
            .find(|i| i.item_id == "decision:sw-alpha:op-dec-200")
            .expect("structured decision item");
        assert_eq!(dec.kind, InboxItemKind::DecisionRequest);
        assert_eq!(dec.title, "Enable hyperrepo backend by default?");
        assert_eq!(dec.summary, "Need architectural choice before merging.");
        assert_eq!(dec.thread_id.as_deref(), Some("thr-200"));
        assert_eq!(dec.target_op_id.as_deref(), Some("op-dec-200"));
        assert_eq!(dec.approval_id, None);
        assert_eq!(dec.status, "open");
        assert_eq!(
            dec.metadata.get("blocking").map(String::as_str),
            Some("true")
        );
        assert_eq!(
            dec.metadata.get("recommended").map(String::as_str),
            Some("yes")
        );
        assert_eq!(
            dec.metadata.get("options").map(String::as_str),
            Some("yes, no")
        );

        // Verify structured SystemAlert projection fields.
        let alert = items
            .iter()
            .find(|i| i.item_id == "alert:sw-beta:op-alert-200")
            .expect("structured alert item");
        assert_eq!(alert.kind, InboxItemKind::Alert);
        assert_eq!(alert.title, "[critical] swarm_stalled");
        assert_eq!(alert.summary, "Swarm stalled with open tasks.");
        assert_eq!(alert.thread_id.as_deref(), Some("thr-alert-1"));
        assert_eq!(alert.target_op_id.as_deref(), Some("op-alert-200"));
        assert_eq!(
            alert.metadata.get("severity").map(String::as_str),
            Some("critical")
        );
        assert_eq!(
            alert.metadata.get("code").map(String::as_str),
            Some("swarm_stalled")
        );
        assert_eq!(
            alert.metadata.get("detail.member").map(String::as_str),
            Some("worker-2")
        );

        // Verify Approval projection fields.
        let appr = items
            .iter()
            .find(|i| i.item_id == "approval:appr-tie-b")
            .expect("approval item");
        assert_eq!(appr.kind, InboxItemKind::Approval);
        assert_eq!(appr.approval_id.as_deref(), Some("appr-tie-b"));
        assert_eq!(appr.status, "pending");
        assert_eq!(appr.project, Some(ProjectSlug::from("epsilon")));
        assert_eq!(appr.expires_at_ms, Some(60_200));
        assert_eq!(
            appr.metadata.get("dispatch_id").map(String::as_str),
            Some("disp-appr-tie-b")
        );
    }

    #[test]
    fn inbox_kind_filter_parses_strictly_and_fails_closed() {
        assert_eq!(
            parse_inbox_item_kind_filter("approval").unwrap(),
            InboxItemKind::Approval
        );
        assert_eq!(
            parse_inbox_item_kind_filter("decision_request").unwrap(),
            InboxItemKind::DecisionRequest
        );
        assert_eq!(
            parse_inbox_item_kind_filter("alert").unwrap(),
            InboxItemKind::Alert
        );

        for invalid in ["", "APPROVAL", "decision", "system_alert", "unknown"] {
            let err = parse_inbox_item_kind_filter(invalid)
                .expect_err("unknown kind filter must fail closed");
            assert_eq!(err.code, RpcError::INVALID_PARAMS);
        }
    }
}
