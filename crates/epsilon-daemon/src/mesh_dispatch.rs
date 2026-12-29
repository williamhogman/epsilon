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
    CHACHA20_POLY1305_KEY_LEN, ChaCha20Poly1305Cipher, Ed25519KeyPair, Ed25519Verifier,
    RendezvousClient, SwarmKey,
};
use epsilon_core::{
    ApprovalQueueStore, BusTransport, CardTriageStore, CoreError, CoreResult, DispatchDedupLog,
    InboundDecision, InboundEvalContext, InboundPolicyEngine, InboundRequesterInfo,
    InboxProjectionInput, MeshNodeAuthorizer, PeerStore, decode_base64, encode_base64,
    hash_swarm_id, merge_inbox_snapshots, open_rendezvous_envelope, project_inbox,
    sign_dispatch_ack, sign_dispatch_request, validate_policy_config, verify_dispatch_ack,
    verify_dispatch_request, verify_mobile_approval_decision,
};
use epsilon_proto::{
    ALPN_DISPATCH, AlertSeverity, ApprovalDecisionKind, ApprovalRecord, ApprovalStatus, BoardEntry,
    BoardPayload, Card, CardKind, CardLifecycleState, CardTriageOp, DEFAULT_MAX_DISPATCH_TTL_MS,
    DispatchAck, DispatchAckStatus, DispatchWireFrame, InboundPolicyConfig, InboundPolicyMode,
    InboxItem, InboxItemKind, InboxProjectionSnapshot, MOBILE_PAIRING_BUNDLE_VERSION, MemberState,
    MobilePairingBundle, MobileRendezvousMessage, ModelConfig, NodeTrustTier, PeerId, PeerRecord,
    ProjectInboundPolicy, ProjectSlug, RemoteDispatchOp, RemoteDispatchRequest, RpcError,
    SignedMobileApprovalDecision, StreamScope, SwarmId, SwarmMember, WorkspaceMode,
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use tokio::io::AsyncWriteExt;
use tokio::sync::Mutex as AsyncMutex;
use tokio::task::JoinSet;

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

/// Default per-peer timeout for cross-node `inbox.list` aggregation (ms, `#235`).
const DEFAULT_REMOTE_INBOX_TIMEOUT_MS: u64 = 2_500;

/// Minimum clamped per-peer timeout for cross-node `inbox.list` aggregation (ms).
const MIN_REMOTE_INBOX_TIMEOUT_MS: u64 = 200;

/// Maximum clamped per-peer timeout for cross-node `inbox.list` aggregation (ms).
const MAX_REMOTE_INBOX_TIMEOUT_MS: u64 = 15_000;

/// Bounded timeout for remote SSH card/approval response invocations (ms).
const REMOTE_SSH_COMMAND_TIMEOUT_MS: u64 = 15_000;

/// Kind of outbound remote dispatch operation tracked for proxy-state reconciliation (`PR-08`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum OutboundDispatchKind {
    Spawn {
        expected_initial_state: MemberState,
    },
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
#[serde(default, deny_unknown_fields)]
struct InboxListParams {
    #[serde(default)]
    pending_only: Option<bool>,
    #[serde(default)]
    kind: Option<String>,
    #[serde(default)]
    include_remote: Option<bool>,
    #[serde(default)]
    include_snoozed: Option<bool>,
    #[serde(default)]
    include_resolved: Option<bool>,
    #[serde(default)]
    remote_timeout_ms: Option<u64>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
struct InboxTriageParams {
    #[serde(default, alias = "item_id")]
    card_id: String,
    #[serde(default)]
    snoozed_until_ms: Option<u64>,
    #[serde(default)]
    wake_on_activity: Option<bool>,
    #[serde(default)]
    recommendation: Option<String>,
    #[serde(default, alias = "from")]
    actor: Option<String>,
    #[serde(default)]
    delegated_by: Option<String>,
    #[serde(default)]
    peer_id: Option<String>,
    #[serde(default)]
    node: Option<String>,
    #[serde(default)]
    ssh_host: Option<String>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
struct InboxRespondParams {
    #[serde(default, alias = "item_id")]
    card_id: String,
    #[serde(default)]
    swarm_id: Option<SwarmId>,
    #[serde(default)]
    peer_id: Option<String>,
    #[serde(default)]
    node: Option<String>,
    #[serde(default)]
    ssh_host: Option<String>,
    #[serde(default)]
    selected_choice: Option<String>,
    #[serde(default)]
    selected_choices: Vec<String>,
    #[serde(default)]
    answer: Option<String>,
    #[serde(default)]
    action: Option<String>,
    #[serde(default)]
    body: Option<String>,
    #[serde(default)]
    text: Option<String>,
    #[serde(default)]
    data_json: Option<Value>,
    #[serde(default)]
    next_state: Option<CardLifecycleState>,
    #[serde(default)]
    from: Option<String>,
    #[serde(default)]
    delegated_by: Option<String>,
    #[serde(default)]
    urgent: Option<bool>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
struct InboxApproveParams {
    approval_id: String,
    #[serde(default)]
    mode: Option<String>,
    #[serde(default)]
    peer_id: Option<String>,
    #[serde(default)]
    node: Option<String>,
    #[serde(default)]
    ssh_host: Option<String>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
struct InboxDenyParams {
    approval_id: String,
    #[serde(default)]
    reason: Option<String>,
    #[serde(default)]
    peer_id: Option<String>,
    #[serde(default)]
    node: Option<String>,
    #[serde(default)]
    ssh_host: Option<String>,
}

/// Per-peer outcome recorded in `inbox.list` `"remote_nodes"` (`#235`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct RemoteInboxNodeStatus {
    peer_id: PeerId,
    node_label: String,
    ok: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    error: Option<String>,
    item_count: usize,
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
    pub(crate) start: bool,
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

    fn card_triage_jsonl_path(&self) -> PathBuf {
        self.mesh_dir().join("card_triage.jsonl")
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

    pub(crate) async fn load_card_triage_store(&self) -> CoreResult<CardTriageStore> {
        let path = self.card_triage_jsonl_path();
        self.ensure_private_jsonl_file(&path).await?;
        let path_str = path.to_string_lossy().into_owned();
        CardTriageStore::load(self.fs().as_ref(), path_str).await
    }

    async fn local_inbox_identity(&self) -> (Option<PeerId>, String) {
        if let Ok(Some(cert)) = self.load_local_node_cert().await {
            let label = if cert.claims.label.trim().is_empty() {
                fallback_local_node_label()
            } else {
                cert.claims.label
            };
            return (Some(cert.claims.peer_id), label);
        }
        let peer_id = self
            .load_or_generate_bus_identity_key()
            .await
            .ok()
            .map(|k| k.peer_id());
        (peer_id, fallback_local_node_label())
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

    /// Local-only Attention Inbox projection (`include_remote` strictly disabled by construction).
    ///
    /// Exclusively backs `dispatch_read_only_rpc_proxy("inbox.list", ...)` so remote proxy calls
    /// can NEVER recursively fan out to paired peers (`#235`, `PR-08`).
    pub(crate) async fn rpc_inbox_list_local(
        self: &Arc<Self>,
        mut params: Value,
    ) -> Result<Value, RpcError> {
        let caller = self.extract_caller_kind_from_params(&mut params)?;
        let params: InboxListParams = parse_optional_params(params)?;
        let pending_only = params.pending_only.unwrap_or(true);
        let include_snoozed = params.include_snoozed.unwrap_or(true);
        let include_resolved = params.include_resolved.unwrap_or(false);
        let kind_filter = params
            .kind
            .as_deref()
            .map(parse_inbox_item_kind_filter)
            .transpose()?;

        let collected = self
            .collect_local_inbox_state(pending_only, include_snoozed, include_resolved, &caller)
            .await?;
        let mut items = collected.items;
        let mut projection = collected.local_snapshot;

        items.sort_by(|a, b| {
            a.created_at_ms
                .cmp(&b.created_at_ms)
                .then_with(|| a.kind.cmp(&b.kind))
                .then_with(|| a.item_id.cmp(&b.item_id))
                .then_with(|| a.source_peer.cmp(&b.source_peer))
        });

        if let Some(filter_kind) = kind_filter {
            items.retain(|item| item.kind == filter_kind);
            let filtered_items = projection
                .items
                .into_iter()
                .filter(|item| item.item_kind == Some(filter_kind))
                .collect();
            projection = InboxProjectionSnapshot::from_items(
                filtered_items,
                projection.generated_at_ms,
                projection.revision,
                projection.cursor,
            );
        }

        let visible_non_sealed_slugs: BTreeSet<ProjectSlug> = projection
            .items
            .iter()
            .filter(|item| {
                item.metadata
                    .get(epsilon_core::META_PROJECT_SEALED)
                    .is_none_or(|v| v != "true")
            })
            .filter_map(|item| item.project_slug.clone())
            .collect();
        let verified_standard_projects: Vec<ProjectSlug> = collected
            .verified_standard_projects
            .into_iter()
            .filter(|slug| visible_non_sealed_slugs.contains(slug))
            .collect();

        let open_cards_count = collected.open_cards.len();
        Ok(json!({
            "approvals": collected.approvals,
            "pending_count": collected.pending_count,
            "open_decisions_count": collected.open_decisions_count,
            "open_alerts_count": collected.open_alerts_count,
            "open_cards_count": open_cards_count,
            "open_cards": collected.open_cards,
            "items": items,
            "projection": projection,
            "remote_nodes": Vec::<RemoteInboxNodeStatus>::new(),
            "local_peer_id": collected.local_peer_id,
            "local_node_label": collected.local_node_label,
            "boundary_classified": true,
            "verified_standard_projects": verified_standard_projects,
        }))
    }

    async fn collect_local_inbox_state(
        self: &Arc<Self>,
        pending_only: bool,
        include_snoozed: bool,
        include_resolved: bool,
        caller: &crate::state::CallerKind,
    ) -> Result<LocalInboxState, RpcError> {
        // Drain any newly arrived `ALPN_DISPATCH` frames so the inbox reflects live dispatches.
        let _ = self.poll_inbound_dispatch_frames().await;

        let sealed_slugs = self.sealed_project_slugs().await;
        let caller_is_agent = matches!(caller, crate::state::CallerKind::Agent(_));
        let project_filter = Self::caller_project_cos_slug(caller);
        let caller_owner = if caller_is_agent {
            self.caller_owning_project(caller).await
        } else {
            None
        };
        let can_see_project = |slug: &ProjectSlug| -> bool {
            if let Some(ref only_proj) = project_filter {
                return slug == only_proj;
            }
            if caller_is_agent && sealed_slugs.contains(slug) {
                return caller_owner.as_ref() == Some(slug);
            }
            true
        };

        let (local_peer_id, local_node_label) = self.local_inbox_identity().await;

        // Acquire `dispatch_lock` in a tight scope and release it BEFORE acquiring `swarms_map`
        // locks to guarantee a strict lock order with zero inversion risk.
        let (approvals, all_approvals, pending_count, mut triage_ops) = {
            let _guard = self.dispatch_lock().lock().await;
            let store = self.load_approval_store().await.map_err(map_core_err)?;
            let triage_store = self.load_card_triage_store().await.map_err(map_core_err)?;
            let now_ms = self.clock().now_ms();
            let mut approvals = store.list(pending_only, now_ms);
            let mut all_approvals = store.list(false, now_ms);
            if caller_is_agent {
                approvals.retain(|r| can_see_project(&r.project));
                all_approvals.retain(|r| can_see_project(&r.project));
            }
            let pending_count = all_approvals
                .iter()
                .filter(|r| r.status == ApprovalStatus::Pending)
                .count();
            (
                approvals,
                all_approvals,
                pending_count,
                triage_store.latest_ops(),
            )
        };

        let backed_approval_ids: BTreeSet<String> = all_approvals
            .iter()
            .map(|r| r.approval_id.clone())
            .collect();
        let backed_dispatch_ids: BTreeSet<String> = all_approvals
            .iter()
            .map(|r| r.dispatch_id.clone())
            .collect();

        // Clone swarm handles before releasing `swarms_map` so each `SwarmManager` is locked
        // independently.
        let now_ms = self.clock().now_ms();
        let swarm_arcs: Vec<Arc<AsyncMutex<epsilon_core::SwarmManager>>> =
            self.swarms_map().lock().await.values().cloned().collect();
        let mut open_decisions = Vec::new();
        let mut open_alerts = Vec::new();
        let mut open_cards = Vec::new();
        let mut user_cards = Vec::new();
        let mut swarm_projects = BTreeMap::new();
        let mut scope_projects = BTreeMap::new();
        let mut activity_timestamps: BTreeMap<String, u64> = BTreeMap::new();
        for swarm_arc in swarm_arcs {
            let swarm = swarm_arc.lock().await;
            let roster = swarm.roster();
            if let Some(ref only_proj) = project_filter
                && roster.project.as_ref() != Some(only_proj)
            {
                continue;
            }
            if caller_is_agent
                && roster
                    .project
                    .as_ref()
                    .is_some_and(|slug| !can_see_project(slug))
            {
                continue;
            }
            if let Some(project) = roster.project.clone() {
                swarm_projects.insert(roster.swarm_id.clone(), project);
            }
            open_decisions.extend(swarm.open_decisions());
            open_alerts.extend(swarm.open_system_alerts());

            let swarm_cards = swarm.project_cards(now_ms);
            // Record causal activity timestamps for wake-on-activity from child cards,
            // direct board replies (`reply_to`), and thread activity (`thread_id`), while
            // replaying durable `CARD_TRIAGE_TYPE_TAG` ops (snooze + CoS recommendations)
            // without counting triage ops as causal wake activity.
            let mut thread_latest_ts: BTreeMap<String, u64> = BTreeMap::new();
            for entry in swarm.board_entries(0) {
                if let Some(op) = epsilon_core::extract_card_triage(&entry) {
                    triage_ops.push(op);
                    continue;
                }
                if let Some(ref reply_to) = entry.reply_to {
                    activity_timestamps
                        .entry(reply_to.clone())
                        .and_modify(|ts| *ts = (*ts).max(entry.ts_ms))
                        .or_insert(entry.ts_ms);
                }
                if let Some(tid) = entry.effective_thread_id() {
                    thread_latest_ts
                        .entry(tid.to_owned())
                        .and_modify(|ts| *ts = (*ts).max(entry.ts_ms))
                        .or_insert(entry.ts_ms);
                }
            }
            for card in &swarm_cards {
                if let Some(ref parent_id) = card.parent_card_id {
                    activity_timestamps
                        .entry(parent_id.clone())
                        .and_modify(|ts| *ts = (*ts).max(card.created_at_ms))
                        .or_insert(card.created_at_ms);
                }
                if let Some(ref tid) = card.thread_id
                    && let Some(&latest) = thread_latest_ts.get(tid)
                {
                    activity_timestamps
                        .entry(card.card_id.clone())
                        .and_modify(|ts| *ts = (*ts).max(latest))
                        .or_insert(latest);
                }
            }

            for card in swarm_cards {
                if !card_targets_user(&card) {
                    continue;
                }
                if card.state == CardLifecycleState::Open
                    && !matches!(card.kind, CardKind::Approval { .. })
                {
                    open_cards.push(card.clone());
                }
                // Receiver-side `ApprovalStore` is strictly authoritative for approvals ([D68],
                // [D70]): drop unbacked/forged `CardKind::Approval` board entries so remotely
                // synced forged Approval cards can never spoof the Attention Inbox.
                if let CardKind::Approval {
                    ref approval_id,
                    ref dispatch_id,
                    ..
                } = card.kind
                    && !backed_approval_ids.contains(approval_id)
                    && !backed_dispatch_ids.contains(dispatch_id)
                    && !backed_approval_ids.contains(&card.card_id)
                {
                    continue;
                }
                user_cards.push(card);
            }
        }

        // Also include standalone non-Swarm scoped Cards (`CARD-01`) so Questions and Cards posted
        // via `--scope <id>` appear in the Attention Inbox alongside Swarm-scoped Cards.
        for sc in self.list_all_non_swarm_scope_ids().await? {
            let scope_proj = self.scope_owning_project_including_cos(&sc).await;
            if let Some(ref only_proj) = project_filter
                && scope_proj.as_ref() != Some(only_proj)
            {
                continue;
            }
            if caller_is_agent
                && scope_proj
                    .as_ref()
                    .is_some_and(|slug| !can_see_project(slug))
            {
                continue;
            }
            if let Some(slug) = scope_proj {
                scope_projects.insert(sc.clone(), slug);
            }
            let Ok(entries) = self.load_scope_board_entries(&sc).await else {
                continue;
            };
            let (sc_cards, _) = crate::card_rpc::project_scope_cards(&sc, &entries, now_ms);
            let mut thread_latest_ts: BTreeMap<String, u64> = BTreeMap::new();
            for entry in &entries {
                if let Some(op) = epsilon_core::extract_card_triage(entry) {
                    triage_ops.push(op);
                    continue;
                }
                if let Some(ref reply_to) = entry.reply_to {
                    activity_timestamps
                        .entry(reply_to.clone())
                        .and_modify(|ts| *ts = (*ts).max(entry.ts_ms))
                        .or_insert(entry.ts_ms);
                }
                if let Some(tid) = entry.effective_thread_id() {
                    thread_latest_ts
                        .entry(tid.to_owned())
                        .and_modify(|ts| *ts = (*ts).max(entry.ts_ms))
                        .or_insert(entry.ts_ms);
                }
            }
            for card in &sc_cards {
                if let Some(ref parent_id) = card.parent_card_id {
                    activity_timestamps
                        .entry(parent_id.clone())
                        .and_modify(|ts| *ts = (*ts).max(card.created_at_ms))
                        .or_insert(card.created_at_ms);
                }
                if let Some(ref tid) = card.thread_id
                    && let Some(&latest) = thread_latest_ts.get(tid)
                {
                    activity_timestamps
                        .entry(card.card_id.clone())
                        .and_modify(|ts| *ts = (*ts).max(latest))
                        .or_insert(latest);
                }
            }
            for card in sc_cards {
                if !card_targets_user(&card) {
                    continue;
                }
                if card.state == CardLifecycleState::Open
                    && !matches!(card.kind, CardKind::Approval { .. })
                {
                    open_cards.push(card.clone());
                }
                if let CardKind::Approval {
                    ref approval_id,
                    ref dispatch_id,
                    ..
                } = card.kind
                    && !backed_approval_ids.contains(approval_id)
                    && !backed_dispatch_ids.contains(dispatch_id)
                    && !backed_approval_ids.contains(&card.card_id)
                {
                    continue;
                }
                user_cards.push(card);
            }
        }

        let open_decisions_count = open_decisions.len();
        let open_alerts_count = open_alerts.len();

        let known_standard_slugs = self.standard_project_slugs().await;
        let local_snapshot = project_inbox(InboxProjectionInput {
            approvals: all_approvals,
            cards: user_cards,
            open_decisions: open_decisions.clone(),
            open_alerts: open_alerts.clone(),
            triage_ops: triage_ops.clone(),
            swarm_projects: swarm_projects.clone(),
            scope_projects,
            sealed_projects: sealed_slugs,
            swarm_scopes: BTreeMap::new(),
            activity_timestamps,
            peer_id: local_peer_id.clone(),
            node_label: Some(local_node_label.clone()),
            now_ms,
            include_snoozed,
            include_resolved,
            revision: 0,
            cursor: None,
        });

        // Positive authoritative `Standard` attestation ONLY for projects already appearing as
        // non-sealed items in `local_snapshot` AND affirmatively verified as `Standard` in
        // `project_store`. Mixed-version older peers omit this field, so remote agent callers fail
        // closed instead of inferring `Standard` from absent `project_sealed`.
        let verified_standard_projects: BTreeSet<ProjectSlug> = local_snapshot
            .items
            .iter()
            .filter(|item| {
                item.metadata
                    .get(epsilon_core::META_PROJECT_SEALED)
                    .is_none_or(|v| v != "true")
            })
            .filter_map(|item| item.project_slug.as_ref())
            .filter(|slug| known_standard_slugs.contains(*slug))
            .cloned()
            .collect();

        let mut items = build_unified_inbox_items(&approvals, &open_decisions, &open_alerts);
        for card in &open_cards {
            items.push(project_open_card_inbox_item(card));
        }
        for item in &mut items {
            if item.project.is_none()
                && let Some(ref swarm_id) = item.swarm_id
                && let Some(project) = swarm_projects.get(swarm_id)
            {
                item.project = Some(project.clone());
            }
        }

        Ok(LocalInboxState {
            now_ms,
            local_peer_id,
            local_node_label,
            approvals,
            pending_count,
            open_decisions_count,
            open_alerts_count,
            open_cards,
            items,
            triage_ops,
            local_snapshot,
            verified_standard_projects,
        })
    }

    /// **Layer 5 (Stateless Views)** — Canonical Attention Inbox projection combining Layer-4
    /// Governance Approvals, first-class Board Cards, open legacy `DecisionRequest`s /
    /// `SystemAlert`s, durable `CardTriageOp` snooze state, and concurrent cross-node Personal
    /// Mesh aggregation (`#235`, `OPP-06`, `OPP-07`, `[D70]`, `[D74]`, `[D75]`, `[D83]`, `PR-01`,
    /// `PR-02`, `PR-08`, ADR 0021).
    /// Local RPC handler for `"inbox.list"` defaulting `include_remote = true` so paired mesh
    /// peers aggregate automatically (`#235`).
    pub(crate) async fn rpc_inbox_list_rpc(
        self: &Arc<Self>,
        params: Value,
    ) -> Result<Value, RpcError> {
        self.rpc_inbox_list_with_default(params, true).await
    }

    /// Internal/direct helper for `inbox.list` defaulting `include_remote = false` so internal
    /// callers like `mesh_gateway::local_pending_approvals_count` never trigger unintended
    /// remote fan-out while still honoring an explicit `include_remote: true` parameter.
    pub(crate) async fn rpc_inbox_list(self: &Arc<Self>, params: Value) -> Result<Value, RpcError> {
        self.rpc_inbox_list_with_default(params, false).await
    }

    async fn rpc_inbox_list_with_default(
        self: &Arc<Self>,
        mut params: Value,
        default_include_remote: bool,
    ) -> Result<Value, RpcError> {
        let caller = self.extract_caller_kind_from_params(&mut params)?;
        let caller_is_agent = matches!(caller, crate::state::CallerKind::Agent(_));
        let project_filter = Self::caller_project_cos_slug(&caller);
        let params: InboxListParams = parse_optional_params(params)?;
        let pending_only = params.pending_only.unwrap_or(true);
        let include_remote =
            params.include_remote.unwrap_or(default_include_remote) && project_filter.is_none();
        let include_snoozed = params.include_snoozed.unwrap_or(true);
        let include_resolved = params.include_resolved.unwrap_or(false);
        let remote_timeout_ms = params
            .remote_timeout_ms
            .unwrap_or(DEFAULT_REMOTE_INBOX_TIMEOUT_MS)
            .clamp(MIN_REMOTE_INBOX_TIMEOUT_MS, MAX_REMOTE_INBOX_TIMEOUT_MS);
        let kind_filter = params
            .kind
            .as_deref()
            .map(parse_inbox_item_kind_filter)
            .transpose()?;

        let LocalInboxState {
            now_ms,
            local_peer_id,
            local_node_label,
            mut approvals,
            mut pending_count,
            open_decisions_count,
            open_alerts_count,
            mut open_cards,
            mut items,
            triage_ops,
            local_snapshot,
            mut verified_standard_projects,
        } = self
            .collect_local_inbox_state(pending_only, include_snoozed, include_resolved, &caller)
            .await?;

        // Cross-node Personal Mesh inbox aggregation (#235): fan out read-only queries
        // concurrently across paired peers with strict anti-recursion (`include_remote: false`)
        // and PR-02 fallback to `card.list`, failing soft per unreachable peer.
        let mut remote_nodes: Vec<RemoteInboxNodeStatus> = Vec::new();
        let mut snapshots_to_merge: Vec<InboxProjectionSnapshot> = vec![local_snapshot];

        if include_remote
            && let Some(peer_store) = self
                .load_persisted_peer_store()
                .await
                .map_err(map_core_err)?
        {
            let active_peers: Vec<PeerRecord> = peer_store
                .peers()
                .values()
                .filter(|rec| {
                    !rec.revoked
                        && !peer_store.is_peer_revoked(&rec.peer_id)
                        && local_peer_id.as_ref() != Some(&rec.peer_id)
                })
                .cloned()
                .collect();

            if !active_peers.is_empty() {
                let mut join_set: JoinSet<RemotePeerInboxFetch> = JoinSet::new();
                for peer in active_peers {
                    let state = Arc::clone(self);
                    join_set.spawn(async move {
                        state
                            .fetch_remote_peer_inbox(
                                peer,
                                pending_only,
                                include_snoozed,
                                include_resolved,
                                remote_timeout_ms,
                                now_ms,
                            )
                            .await
                    });
                }

                let mut fetched: Vec<RemotePeerInboxFetch> = Vec::new();
                while let Some(joined) = join_set.join_next().await {
                    if let Ok(outcome) = joined {
                        fetched.push(outcome);
                    }
                }
                fetched.sort_by(|a, b| {
                    (a.status.peer_id.as_str(), a.status.node_label.as_str())
                        .cmp(&(b.status.peer_id.as_str(), b.status.node_label.as_str()))
                });

                let agent_filter_ctx = if let crate::state::CallerKind::Agent(ref id) = caller {
                    let sealed_slugs = self.sealed_project_slugs().await;
                    let caller_owner = self.caller_owning_project(&caller).await;
                    let is_global_cos = id.scope_id.as_str() == epsilon_core::USER_AGENT_SCOPE_ID
                        && caller_owner.is_none();
                    Some((sealed_slugs, caller_owner, is_global_cos))
                } else {
                    None
                };

                for mut outcome in fetched {
                    // Fail-closed pre-count containment for ALL Agent callers BEFORE recording
                    // `remote_nodes[].item_count`, `pending_count`, approvals, cards, or items:
                    // - Drop all items from non-authoritative PR-02/card.list fallbacks;
                    // - Require affirmative `project_slug = Some(slug)` classification;
                    // - Never allow `None == None` match on `project_sealed = "true"`;
                    // - Recompute `outcome.status.item_count` and `remote_pending_approvals`
                    //   strictly AFTER containment filtering.
                    if let Some((ref sealed_slugs, ref caller_owner, is_global_cos)) =
                        agent_filter_ctx
                    {
                        filter_remote_inbox_fetch_for_agent(
                            &mut outcome,
                            sealed_slugs,
                            caller_owner.as_ref(),
                            is_global_cos,
                        );
                    }
                    verified_standard_projects
                        .extend(outcome.verified_standard_projects.iter().cloned());
                    remote_nodes.push(outcome.status);
                    if let Some(snap) = outcome.snapshot {
                        snapshots_to_merge.push(snap);
                    }
                    pending_count += outcome.remote_pending_approvals;
                    approvals.extend(outcome.approvals);
                    open_cards.extend(outcome.open_cards);
                    items.extend(outcome.legacy_items);
                }
            }
        }

        let mut projection = merge_inbox_snapshots(
            snapshots_to_merge,
            &triage_ops,
            now_ms,
            include_snoozed,
            include_resolved,
        );

        items.sort_by(|a, b| {
            a.created_at_ms
                .cmp(&b.created_at_ms)
                .then_with(|| a.kind.cmp(&b.kind))
                .then_with(|| a.item_id.cmp(&b.item_id))
                .then_with(|| a.source_peer.cmp(&b.source_peer))
        });

        if caller_is_agent {
            let sealed_slugs = self.sealed_project_slugs().await;
            let caller_owner = self.caller_owning_project(&caller).await;
            let excluded_sealed: BTreeSet<ProjectSlug> = sealed_slugs
                .into_iter()
                .filter(|slug| caller_owner.as_ref() != Some(slug))
                .collect();

            approvals.retain(|r| !excluded_sealed.contains(&r.project));
            pending_count = approvals
                .iter()
                .filter(|r| r.status == ApprovalStatus::Pending)
                .count();

            let mut dropped_card_ids: BTreeSet<String> = BTreeSet::new();
            let mut dropped_scope_ids: BTreeSet<String> = BTreeSet::new();

            let mut kept_items = Vec::with_capacity(items.len());
            for item in items {
                let matches_caller_owner = matches!(
                    (item.project.as_ref(), caller_owner.as_ref()),
                    (Some(p), Some(owner)) if p == owner
                );
                let is_remote_sealed = item
                    .metadata
                    .get(epsilon_core::META_PROJECT_SEALED)
                    .is_some_and(|v| v == "true")
                    && !matches_caller_owner;
                if is_remote_sealed
                    || item
                        .project
                        .as_ref()
                        .is_some_and(|slug| excluded_sealed.contains(slug))
                {
                    dropped_card_ids.insert(item.item_id.clone());
                    let (bare, _) = crate::card_rpc::parse_qualified_card_id(&item.item_id);
                    if !bare.is_empty() {
                        dropped_card_ids.insert(bare);
                    }
                    if let Some(ref sw) = item.swarm_id {
                        dropped_scope_ids.insert(sw.as_str().to_owned());
                    }
                } else {
                    kept_items.push(item);
                }
            }
            items = kept_items;

            let mut filtered_proj = Vec::with_capacity(projection.items.len());
            for item in projection.items {
                let matches_caller_owner = matches!(
                    (item.project_slug.as_ref(), caller_owner.as_ref()),
                    (Some(p), Some(owner)) if p == owner
                );
                let is_remote_sealed = item
                    .metadata
                    .get(epsilon_core::META_PROJECT_SEALED)
                    .is_some_and(|v| v == "true")
                    && !matches_caller_owner;
                if is_remote_sealed
                    || item
                        .project_slug
                        .as_ref()
                        .is_some_and(|slug| excluded_sealed.contains(slug))
                {
                    dropped_card_ids.insert(item.id.clone());
                    let (bare, _) = crate::card_rpc::parse_qualified_card_id(&item.id);
                    if !bare.is_empty() {
                        dropped_card_ids.insert(bare);
                    }
                    if let Some(ref cid) = item.card_id {
                        dropped_card_ids.insert(cid.clone());
                    }
                    if let Some(ref sc) = item.scope_id {
                        dropped_scope_ids.insert(sc.as_str().to_owned());
                    }
                    if let Some(ref sw) = item.swarm_id {
                        dropped_scope_ids.insert(sw.as_str().to_owned());
                    }
                } else {
                    filtered_proj.push(item);
                }
            }
            projection = InboxProjectionSnapshot::from_items(
                filtered_proj,
                projection.generated_at_ms,
                projection.revision,
                projection.cursor,
            );

            let mut kept_cards = Vec::with_capacity(open_cards.len());
            for card in open_cards {
                let scope_str = card.effective_scope_id();
                let mut is_sealed_card = dropped_card_ids.contains(&card.card_id)
                    || dropped_scope_ids.contains(scope_str);
                if !is_sealed_card
                    && !excluded_sealed.is_empty()
                    && let Ok(sc) = epsilon_proto::ScopeId::new(scope_str)
                {
                    is_sealed_card = epsilon_core::parse_project_cos_scope_id(&sc)
                        .is_some_and(|s| excluded_sealed.contains(&s))
                        || ProjectSlug::parse(sc.as_str())
                            .ok()
                            .is_some_and(|s| excluded_sealed.contains(&s))
                        || sc
                            .as_str()
                            .strip_prefix("project-")
                            .and_then(|s| ProjectSlug::parse(s).ok())
                            .is_some_and(|s| excluded_sealed.contains(&s))
                        || self
                            .scope_owning_project_including_cos(&sc)
                            .await
                            .is_some_and(|s| excluded_sealed.contains(&s));
                }
                if !is_sealed_card {
                    kept_cards.push(card);
                }
            }
            open_cards = kept_cards;
        }

        if let Some(filter_kind) = kind_filter {
            items.retain(|item| item.kind == filter_kind);
            let filtered_items = projection
                .items
                .into_iter()
                .filter(|item| item.item_kind == Some(filter_kind))
                .collect();
            projection = InboxProjectionSnapshot::from_items(
                filtered_items,
                projection.generated_at_ms,
                projection.revision,
                projection.cursor,
            );
        }

        // Intersect `verified_standard_projects` with surviving non-sealed projection items so
        // this additive attestation never mentions any filtered-out or unrelated project slug.
        let visible_non_sealed_slugs: BTreeSet<ProjectSlug> = projection
            .items
            .iter()
            .filter(|item| {
                item.metadata
                    .get(epsilon_core::META_PROJECT_SEALED)
                    .is_none_or(|v| v != "true")
            })
            .filter_map(|item| item.project_slug.clone())
            .collect();
        let verified_standard_projects: Vec<ProjectSlug> = verified_standard_projects
            .into_iter()
            .filter(|slug| visible_non_sealed_slugs.contains(slug))
            .collect();

        let open_cards_count = open_cards.len();

        Ok(json!({
            "approvals": approvals,
            "pending_count": pending_count,
            "open_decisions_count": open_decisions_count,
            "open_alerts_count": open_alerts_count,
            "open_cards_count": open_cards_count,
            "open_cards": open_cards,
            "items": items,
            "projection": projection,
            "remote_nodes": remote_nodes,
            "local_peer_id": local_peer_id,
            "local_node_label": local_node_label,
            "boundary_classified": true,
            "verified_standard_projects": verified_standard_projects,
        }))
    }

    /// Durable Card / Inbox triage (`inbox.triage` & `card.triage`, `OPP-06`, `[D83]`, ADR 0021).
    ///
    /// Persists a [`CardTriageOp`] to `<home>/mesh/card_triage.jsonl` (`0600` + `O_NOFOLLOW` +
    /// `sync_data()` + parent-dir `fsync`) and best-effort forwards over SSH if targeting a remote
    /// paired peer with a configured SSH host.
    pub(crate) async fn rpc_inbox_triage(
        self: &Arc<Self>,
        mut params: Value,
    ) -> Result<Value, RpcError> {
        let caller = self.extract_caller_kind_from_params(&mut params)?;
        let params: InboxTriageParams = parse_params(params)?;
        let card_id = params.card_id.trim().to_owned();
        if card_id.is_empty() {
            return Err(RpcError::new(
                RpcError::INVALID_PARAMS,
                "inbox.triage requires non-empty 'card_id' (or 'item_id')",
            ));
        }
        let default_actor = match &caller {
            crate::state::CallerKind::Agent(id) => id
                .member_name
                .clone()
                .unwrap_or_else(|| id.scope_id.as_str().to_owned()),
            crate::state::CallerKind::HumanOperator => "user".to_owned(),
        };
        let raw_actor = params
            .actor
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or(&default_actor)
            .to_owned();
        let updated_at_ms = self.clock().now_ms();
        let target_node = self
            .resolve_inbox_target_node(params.peer_id.as_deref(), params.node.as_deref())
            .await?;

        if matches!(target_node, InboxTargetNode::Remote(_))
            && matches!(caller, crate::state::CallerKind::Agent(_))
        {
            return Err(RpcError::new(
                error_codes::INVALID_STATE,
                "agent callers cannot triage remote mesh inbox items ([D58])",
            ));
        }

        // Fail closed when triaging a missing local Card / Inbox item (`CARD-05`) and enforce
        // Single-Voice / project boundary / Sealed containment.
        let not_found_msg = format!("card or inbox item '{card_id}' not found");
        let target_project = if matches!(target_node, InboxTargetNode::Local) {
            let Some(proj) = self
                .local_inbox_triage_target_project(&card_id, updated_at_ms)
                .await?
            else {
                return Err(RpcError::new(error_codes::NOT_FOUND, not_found_msg));
            };
            self.enforce_single_voice_and_project_boundary(
                &caller,
                proj.as_ref(),
                true,
                "card.triage",
                Some(&not_found_msg),
            )
            .await?;
            proj
        } else {
            None
        };

        // Phase 1 anti-suppression & authentic CoS-only advisory triage enforcement (`[D68]`, `[D70]`).
        self.enforce_card_triage_policy(
            &caller,
            target_project.as_ref(),
            params.recommendation.is_some(),
            params.snoozed_until_ms.is_some(),
            &not_found_msg,
        )
        .await?;

        let (mut actor, _delegated_by) = self.authorize_and_bind_actor_and_delegation(
            &caller,
            &raw_actor,
            params.delegated_by.as_deref(),
            target_project.as_ref(),
            true,
        )?;
        if let Some(slug) = epsilon_proto::ScopeId::new(&actor)
            .ok()
            .and_then(|sc| epsilon_core::parse_project_cos_scope_id(&sc))
        {
            actor = format!("cos/{slug}");
        }

        let op = if let Some(ref rec) = params.recommendation {
            if params.snoozed_until_ms.is_some() {
                return Err(RpcError::new(
                    RpcError::INVALID_PARAMS,
                    "card.triage 'recommendation' cannot be combined with 'snoozed_until_ms'",
                ));
            }
            CardTriageOp::recommend(card_id, actor, rec.clone(), updated_at_ms)
        } else {
            let wake_on_activity = params.wake_on_activity.unwrap_or(true);
            // A past (or `<= now_ms`) deadline does not actively snooze the card (`CARD-05`).
            let effective_snoozed_until_ms = params
                .snoozed_until_ms
                .filter(|&until| until > updated_at_ms);
            CardTriageOp {
                card_id,
                actor,
                snoozed_until_ms: effective_snoozed_until_ms,
                wake_on_activity,
                updated_at_ms,
                recommendation: None,
            }
        };
        op.validate()
            .map_err(|msg| RpcError::new(RpcError::INVALID_PARAMS, msg))?;

        let recorded = {
            let _guard = self.dispatch_lock().lock().await;
            let path = self.card_triage_jsonl_path();
            self.ensure_private_jsonl_file(&path)
                .await
                .map_err(map_core_err)?;
            let mut store =
                CardTriageStore::load(self.fs().as_ref(), path.to_string_lossy().into_owned())
                    .await
                    .map_err(map_core_err)?;
            let recorded = store
                .record(self.fs().as_ref(), op)
                .await
                .map_err(map_core_err)?;
            self.tighten_private_jsonl_mode(&path)
                .await
                .map_err(map_core_err)?;
            recorded
        };

        let mut remote_forwarded = false;
        let mut remote_forward_error: Option<String> = None;
        if let InboxTargetNode::Remote(peer) = target_node {
            // Native mesh-first iroh `/epsilon/rpc/1` forwarding (ADR 0024): omit `peer_id`/`node`
            // so the remote daemon executes strictly locally (`SEC-10` anti-hop).
            let mut remote_triage_params = json!({
                "card_id": recorded.card_id,
                "actor": recorded.actor,
                "wake_on_activity": recorded.wake_on_activity,
            });
            if let Some(until) = recorded.snoozed_until_ms
                && let Some(obj) = remote_triage_params.as_object_mut()
            {
                obj.insert("snoozed_until_ms".to_owned(), json!(until));
            }
            if let Err(err) = self
                .attach_mesh_cos_provenance(&mut remote_triage_params, &caller)
                .await
            {
                remote_forward_error = Some(err.message);
            } else {
                match self
                    .call_remote_mesh_rpc(&peer.peer_id, "inbox.triage", remote_triage_params)
                    .await
                {
                    Ok(_) => remote_forwarded = true,
                    Err(iroh_err) => {
                        // Never fall back to unauthenticated SSH when forwarding on behalf of an
                        // agent/CoS caller (PR-08 fail-closed).
                        if matches!(caller, crate::state::CallerKind::HumanOperator)
                            && crate::mesh_gateway::is_mesh_transport_fallback_error(&iroh_err)
                            && let Some(ssh_host) =
                                resolve_peer_ssh_host(&peer, params.ssh_host.as_deref())
                        {
                            match build_remote_card_triage_ssh_cmd(&recorded) {
                                Ok(remote_cmd) => {
                                    match run_remote_ssh_json_command(&ssh_host, &remote_cmd).await
                                    {
                                        Ok(_) => remote_forwarded = true,
                                        Err(err) => remote_forward_error = Some(err.message),
                                    }
                                }
                                Err(err) => remote_forward_error = Some(err.message),
                            }
                        } else {
                            remote_forward_error = Some(iroh_err.message);
                        }
                    }
                }
            }
        }

        let is_snoozed = recorded
            .snoozed_until_ms
            .is_some_and(|until| until > updated_at_ms);
        let mut resp = json!({
            "triage": recorded,
            "snoozed": is_snoozed,
            "remote_forwarded": remote_forwarded,
        });
        if let Some(err_msg) = remote_forward_error
            && let Some(obj) = resp.as_object_mut()
        {
            obj.insert("remote_forward_error".to_owned(), Value::String(err_msg));
        }
        Ok(resp)
    }

    /// Unified Attention Inbox card response (`inbox.respond`, `#235`, `[D78]`, `[D83]`).
    ///
    /// Routes directly to local `rpc_card_respond` when targeting the local node, or safely
    /// forwards via validated SSH (`--` separated, POSIX single-quoted, zero shell interpolation)
    /// when targeting a remote paired peer with a configured SSH host, failing closed with an
    /// actionable error otherwise.
    pub(crate) async fn rpc_inbox_respond(
        self: &Arc<Self>,
        caller: &crate::mesh_authz::RpcCallerContext,
        mut params: Value,
    ) -> Result<Value, RpcError> {
        let raw_caller_token = params
            .get("caller_token")
            .and_then(Value::as_str)
            .map(str::to_owned);
        let caller_kind = self.extract_caller_kind_from_params(&mut params)?;
        let params: InboxRespondParams = parse_params(params)?;
        let raw_card_id = params.card_id.trim().to_owned();
        if raw_card_id.is_empty() {
            return Err(RpcError::new(
                RpcError::INVALID_PARAMS,
                "inbox.respond requires non-empty 'card_id' (or 'item_id')",
            ));
        }

        // Accept either raw `card_id` or canonical `card:<scope_or_swarm>:<card_id>` projection ID.
        let (card_id, inferred_scope) = crate::card_rpc::parse_qualified_card_id(&raw_card_id);
        let explicit_swarm_id = params.swarm_id;
        let swarm_id = explicit_swarm_id
            .clone()
            .or_else(|| inferred_scope.as_ref().map(|sc| SwarmId::from(sc.as_str())));

        // Deduplicate `selected_choices` preserving first-seen order (`CARD-06`).
        let mut selected_choices: Vec<String> = Vec::with_capacity(params.selected_choices.len());
        for choice in params.selected_choices {
            if !selected_choices.iter().any(|c| c == &choice) {
                selected_choices.push(choice);
            }
        }
        if let Some(choice) = params
            .selected_choice
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            && !selected_choices.iter().any(|c| c == choice)
        {
            selected_choices.push(choice.to_owned());
        }
        let text = params
            .text
            .or(params.answer)
            .or(params.body)
            .map(|s| s.trim().to_owned())
            .filter(|s| !s.is_empty());
        let action = params
            .action
            .map(|s| s.trim().to_owned())
            .filter(|s| !s.is_empty());
        let from = params
            .from
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or("user")
            .to_owned();
        // Enforce non-impersonating delegation provenance locally BEFORE routing either locally
        // or to a remote peer (`[D83]`, `PR-08`).
        let delegated_by =
            epsilon_core::swarm::validate_delegated_by(&from, params.delegated_by.as_deref())
                .map_err(map_core_err)?;

        match self
            .resolve_inbox_target_node(params.peer_id.as_deref(), params.node.as_deref())
            .await?
        {
            InboxTargetNode::Local => {
                let mut card_params = json!({
                    "card_id": card_id,
                    "from": from,
                    "selected_choices": selected_choices,
                });
                if let Some(obj) = card_params.as_object_mut() {
                    if let Some(ref sw) = explicit_swarm_id {
                        obj.insert("swarm_id".to_owned(), json!(sw));
                    } else if let Some(ref sc) = inferred_scope {
                        obj.insert("scope_id".to_owned(), json!(sc));
                    } else {
                        let resolved_scope = self.find_local_scope_for_card(&card_id).await?;
                        obj.insert("scope_id".to_owned(), json!(resolved_scope));
                    }
                }
                if let Some(obj) = card_params.as_object_mut() {
                    if let Some(act) = action {
                        obj.insert("action".to_owned(), Value::String(act));
                    }
                    if let Some(txt) = text {
                        obj.insert("text".to_owned(), Value::String(txt));
                    }
                    if let Some(dj) = params.data_json {
                        obj.insert("data_json".to_owned(), dj);
                    }
                    if let Some(ns) = params.next_state {
                        obj.insert("next_state".to_owned(), json!(ns));
                    }
                    if let Some(u) = params.urgent {
                        obj.insert("urgent".to_owned(), Value::Bool(u));
                    }
                    if let Some(db) = delegated_by {
                        obj.insert("delegated_by".to_owned(), Value::String(db));
                    }
                    if let Some(tok) = raw_caller_token {
                        obj.insert("caller_token".to_owned(), Value::String(tok));
                    }
                }
                self.rpc_card_respond(caller, card_params).await
            }
            InboxTargetNode::Remote(peer) => {
                if matches!(caller_kind, crate::state::CallerKind::Agent(_)) {
                    return Err(RpcError::new(
                        error_codes::INVALID_STATE,
                        "agent callers cannot route inbox.respond to remote mesh peers ([D58])",
                    ));
                }
                // Native mesh-first iroh `/epsilon/rpc/1` routing (ADR 0024): call `card.respond`
                // directly when `swarm_id` is known, or local `inbox.respond` (with `peer_id`/`node`
                // omitted — `SEC-10` anti-hop) when the remote node must resolve `swarm_id`.
                let (remote_method, mut remote_params) = if let Some(ref sw) = swarm_id {
                    (
                        "card.respond",
                        json!({
                            "swarm_id": sw,
                            "card_id": card_id,
                            "from": from,
                            "selected_choices": selected_choices,
                        }),
                    )
                } else {
                    (
                        "inbox.respond",
                        json!({
                            "card_id": card_id,
                            "from": from,
                            "selected_choices": selected_choices,
                        }),
                    )
                };
                if let Some(obj) = remote_params.as_object_mut() {
                    if let Some(ref act) = action {
                        obj.insert("action".to_owned(), Value::String(act.clone()));
                    }
                    if let Some(ref txt) = text {
                        obj.insert("text".to_owned(), Value::String(txt.clone()));
                    }
                    if let Some(ref dj) = params.data_json {
                        obj.insert("data_json".to_owned(), dj.clone());
                    }
                    if let Some(ns) = params.next_state {
                        obj.insert("next_state".to_owned(), json!(ns));
                    }
                    if let Some(u) = params.urgent {
                        obj.insert("urgent".to_owned(), Value::Bool(u));
                    }
                    if let Some(ref db) = delegated_by {
                        obj.insert("delegated_by".to_owned(), Value::String(db.clone()));
                    }
                }

                self.attach_mesh_cos_provenance(&mut remote_params, &caller_kind)
                    .await?;

                match self
                    .call_remote_mesh_rpc(&peer.peer_id, remote_method, remote_params)
                    .await
                {
                    Ok(remote_val) => Ok(json!({
                        "routed_peer_id": peer.peer_id,
                        "routed_node_label": peer.label,
                        "transport": "iroh",
                        "remote_result": remote_val,
                    })),
                    Err(iroh_err) => {
                        // Never fall back to unauthenticated SSH when forwarding on behalf of an
                        // agent/CoS caller (PR-08 fail-closed).
                        if matches!(caller_kind, crate::state::CallerKind::HumanOperator)
                            && crate::mesh_gateway::is_mesh_transport_fallback_error(&iroh_err)
                            && let Some(ssh_host) =
                                resolve_peer_ssh_host(&peer, params.ssh_host.as_deref())
                        {
                            let remote_cmd = build_remote_card_respond_ssh_cmd(
                                &card_id,
                                swarm_id.as_ref().map(SwarmId::as_str),
                                &from,
                                delegated_by.as_deref(),
                                &selected_choices,
                                action.as_deref(),
                                text.as_deref(),
                                params.next_state,
                                params.data_json.as_ref(),
                            )?;
                            let remote_val =
                                run_remote_ssh_json_command(&ssh_host, &remote_cmd).await?;
                            Ok(json!({
                                "routed_peer_id": peer.peer_id,
                                "routed_node_label": peer.label,
                                "transport": "ssh",
                                "remote_result": remote_val,
                            }))
                        } else {
                            Err(iroh_err)
                        }
                    }
                }
            }
        }
    }

    pub(crate) async fn rpc_inbox_approve(
        self: &Arc<Self>,
        caller: &crate::mesh_authz::RpcCallerContext,
        mut params: Value,
    ) -> Result<Value, RpcError> {
        let caller_kind = self.extract_caller_kind_from_params(&mut params)?;
        if matches!(caller_kind, crate::state::CallerKind::Agent(_)) {
            return Err(RpcError::new(
                error_codes::INVALID_STATE,
                "inbox.approve is strictly owner-only and cannot be invoked by agent callers ([D68]/[D70])",
            ));
        }
        if let crate::mesh_authz::RpcCallerContext::MeshPeer(peer) = caller {
            return Err(crate::state::mesh_rpc_error(
                epsilon_proto::MeshErrorKind::AuthDenied,
                format!(
                    "remote mesh peer '{}' cannot invoke unsigned 'inbox.approve'; use 'inbox.approve_signed' or Ed25519-signed 'card.respond' ([D68]/[D70])",
                    peer.auth_node.peer_id
                ),
            ));
        }
        let params: InboxApproveParams = parse_params(params)?;
        if params.approval_id.trim().is_empty() {
            return Err(RpcError::new(
                RpcError::INVALID_PARAMS,
                "inbox.approve requires non-empty 'approval_id'",
            ));
        }
        let mode_str = params.mode.as_deref().unwrap_or("once");
        if !matches!(mode_str, "once" | "swarm") {
            return Err(RpcError::new(
                RpcError::INVALID_PARAMS,
                format!("invalid approval mode '{mode_str}' (expected 'once' or 'swarm')"),
            ));
        }
        if let InboxTargetNode::Remote(peer) = self
            .resolve_inbox_target_node(params.peer_id.as_deref(), params.node.as_deref())
            .await?
        {
            // Native mesh-first iroh `/epsilon/rpc/1` routing (ADR 0024): omit `peer_id`/`node`
            // so the remote daemon executes strictly locally (`SEC-10` anti-hop).
            let remote_params = json!({
                "approval_id": params.approval_id,
                "mode": mode_str,
            });
            return match self
                .call_remote_mesh_rpc(&peer.peer_id, "inbox.approve", remote_params)
                .await
            {
                Ok(remote_val) => Ok(json!({
                    "routed_peer_id": peer.peer_id,
                    "routed_node_label": peer.label,
                    "transport": "iroh",
                    "remote_result": remote_val,
                })),
                Err(iroh_err) => {
                    if crate::mesh_gateway::is_mesh_transport_fallback_error(&iroh_err)
                        && let Some(ssh_host) =
                            resolve_peer_ssh_host(&peer, params.ssh_host.as_deref())
                    {
                        let remote_cmd = build_remote_inbox_approve_ssh_cmd(
                            &params.approval_id,
                            mode_str == "swarm",
                        )?;
                        let remote_val =
                            run_remote_ssh_json_command(&ssh_host, &remote_cmd).await?;
                        Ok(json!({
                            "routed_peer_id": peer.peer_id,
                            "routed_node_label": peer.label,
                            "transport": "ssh",
                            "remote_result": remote_val,
                        }))
                    } else {
                        Err(iroh_err)
                    }
                }
            };
        }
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
                    &Ed25519Verifier,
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
            if (authorized.trust_tier == NodeTrustTier::EphemeralVm
                || !authorized.allowed_projects.is_empty())
                && !authorized
                    .allowed_projects
                    .iter()
                    .any(|p| p == &req.project)
            {
                return Err(RpcError::new(
                    error_codes::INVALID_STATE,
                    format!(
                        "{} peer '{}' is not authorized for project '{}'",
                        authorized.trust_tier, existing.requester_peer, req.project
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
            if let Some(workspace_mode) = req.op.spawn_workspace_mode() {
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

    pub(crate) async fn rpc_inbox_deny(
        self: &Arc<Self>,
        caller: &crate::mesh_authz::RpcCallerContext,
        mut params: Value,
    ) -> Result<Value, RpcError> {
        let caller_kind = self.extract_caller_kind_from_params(&mut params)?;
        if matches!(caller_kind, crate::state::CallerKind::Agent(_)) {
            return Err(RpcError::new(
                error_codes::INVALID_STATE,
                "inbox.deny is strictly owner-only and cannot be invoked by agent callers ([D68]/[D70])",
            ));
        }
        if let crate::mesh_authz::RpcCallerContext::MeshPeer(peer) = caller {
            return Err(crate::state::mesh_rpc_error(
                epsilon_proto::MeshErrorKind::AuthDenied,
                format!(
                    "remote mesh peer '{}' cannot invoke unsigned 'inbox.deny'; use 'inbox.approve_signed' or Ed25519-signed 'card.respond' ([D68]/[D70])",
                    peer.auth_node.peer_id
                ),
            ));
        }
        let params: InboxDenyParams = parse_params(params)?;
        if params.approval_id.trim().is_empty() {
            return Err(RpcError::new(
                RpcError::INVALID_PARAMS,
                "inbox.deny requires non-empty 'approval_id'",
            ));
        }
        let reason = params
            .reason
            .map(|s| s.trim().to_owned())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| "denied by local owner".to_owned());

        if let InboxTargetNode::Remote(peer) = self
            .resolve_inbox_target_node(params.peer_id.as_deref(), params.node.as_deref())
            .await?
        {
            // Native mesh-first iroh `/epsilon/rpc/1` routing (ADR 0024): omit `peer_id`/`node`
            // so the remote daemon executes strictly locally (`SEC-10` anti-hop).
            let remote_params = json!({
                "approval_id": params.approval_id,
                "reason": reason,
            });
            return match self
                .call_remote_mesh_rpc(&peer.peer_id, "inbox.deny", remote_params)
                .await
            {
                Ok(remote_val) => Ok(json!({
                    "routed_peer_id": peer.peer_id,
                    "routed_node_label": peer.label,
                    "transport": "iroh",
                    "remote_result": remote_val,
                })),
                Err(iroh_err) => {
                    if crate::mesh_gateway::is_mesh_transport_fallback_error(&iroh_err)
                        && let Some(ssh_host) =
                            resolve_peer_ssh_host(&peer, params.ssh_host.as_deref())
                    {
                        let remote_cmd =
                            build_remote_inbox_deny_ssh_cmd(&params.approval_id, Some(&reason))?;
                        let remote_val =
                            run_remote_ssh_json_command(&ssh_host, &remote_cmd).await?;
                        Ok(json!({
                            "routed_peer_id": peer.peer_id,
                            "routed_node_label": peer.label,
                            "transport": "ssh",
                            "remote_result": remote_val,
                        }))
                    } else {
                        Err(iroh_err)
                    }
                }
            };
        }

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
        mut params: Value,
    ) -> Result<Value, RpcError> {
        let caller_kind = self.extract_caller_kind_from_params(&mut params)?;
        if matches!(caller_kind, crate::state::CallerKind::Agent(_)) {
            return Err(RpcError::new(
                error_codes::INVALID_STATE,
                "inbox.approve_signed is strictly owner-only and cannot be invoked by agent callers ([D68]/[D70])",
            ));
        }
        let params: InboxApproveSignedParams = parse_params(params)?;
        let (decided, ack) = self
            .apply_signed_mobile_approval(&params.decision, None)
            .await?;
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
        let client = RendezvousClient::new(&params.url).map_err(map_core_err)?;
        let start_seq = params.after_seq.unwrap_or(0);

        // Drain live ALPN_DISPATCH frames first so pending approvals are current.
        let _ = self.poll_inbound_dispatch_frames().await;

        let envelopes = client
            .poll_envelopes(&params.swarm_id, start_seq)
            .await
            .map_err(map_core_err)?;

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
                &ChaCha20Poly1305Cipher,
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
                    match self.apply_signed_mobile_approval(&decision, None).await {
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
        let _ = RendezvousClient::new(&params.url).map_err(map_core_err)?;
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
    /// `{ Mesh Root CA pubkey } ∪ { active non-revoked enrolled OwnerDevice peers authorized for
    /// target_project }`.
    /// Strictly excludes `DevServer` and `EphemeralVm` peers, enforces `allowed_projects`
    /// fail-closed for project-scoped `OwnerDevice` certificates (both peer certs and local cert),
    /// and excludes browser peers (`bound_origin.is_some()`) unless explicitly authorized via
    /// `allow_browser_peer == Some(&rec.peer_id)` after WebAuthn `UV=1` verification.
    async fn compute_authorized_owner_pubkeys(
        &self,
        peer_store: &PeerStore,
        ca_hex: &str,
        local_peer_id: &PeerId,
        target_project: Option<&str>,
        now_ms: u64,
        allow_browser_peer: Option<&PeerId>,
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
            if rec.bound_origin.is_some() && allow_browser_peer != Some(&rec.peer_id) {
                continue;
            }
            if let Ok(authorized) =
                authz.authorize(&rec.cert, &rec.peer_id, now_ms, &Ed25519Verifier)
                && authorized.trust_tier == NodeTrustTier::OwnerDevice
                && owner_cert_allows_project(&authorized.allowed_projects, target_project)
                && is_strict_64_lower_hex(rec.peer_id.as_str())
            {
                authorized_pubkeys.insert(rec.peer_id.as_str().to_owned());
            }
        }

        if let Some(local_cert) = self.load_local_node_cert().await.map_err(map_core_err)?
            && !peer_store.is_peer_revoked(local_peer_id)
            && let Ok(authorized) =
                authz.authorize(&local_cert, local_peer_id, now_ms, &Ed25519Verifier)
            && authorized.trust_tier == NodeTrustTier::OwnerDevice
            && owner_cert_allows_project(&authorized.allowed_projects, target_project)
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

    pub(crate) async fn apply_signed_mobile_approval(
        self: &Arc<Self>,
        decision: &SignedMobileApprovalDecision,
        allow_browser_peer: Option<&PeerId>,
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

            if existing.project != existing.request.project {
                return Err(RpcError::new(
                    error_codes::INVALID_STATE,
                    format!(
                        "approval '{}' has inconsistent project '{}' vs request project '{}'",
                        existing.approval_id, existing.project, existing.request.project
                    ),
                ));
            }
            let target_project = ProjectSlug::is_valid(existing.project.as_str())
                .then_some(existing.project.as_str());

            let authorized_owner_pubkeys = self
                .compute_authorized_owner_pubkeys(
                    &peer_store,
                    &ca_hex,
                    &local_peer_id,
                    target_project,
                    now_ms,
                    allow_browser_peer,
                )
                .await?;

            verify_mobile_approval_decision(
                decision,
                &existing,
                &local_peer_id,
                &authorized_owner_pubkeys,
                now_ms,
                &Ed25519Verifier,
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
                        &Ed25519Verifier,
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
                if (authorized.trust_tier == NodeTrustTier::EphemeralVm
                    || !authorized.allowed_projects.is_empty())
                    && !authorized
                        .allowed_projects
                        .iter()
                        .any(|p| p == &req.project)
                {
                    return Err(RpcError::new(
                        error_codes::INVALID_STATE,
                        format!(
                            "{} peer '{}' is not authorized for project '{}'",
                            authorized.trust_tier, existing.requester_peer, req.project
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
                if let Some(workspace_mode) = req.op.spawn_workspace_mode() {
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
        authz.authorize(&rec.cert, from_peer, now_ms, &Ed25519Verifier)?;
        verify_dispatch_ack(&ack, from_peer, from_peer.as_str(), &Ed25519Verifier)?;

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
            let current_state = swarm
                .member(&target.member_name)
                .filter(|m| m.host_peer.as_ref() == Some(from_peer))
                .map(|m| m.state);
            if let Some(current_state) = current_state {
                match (target.kind, &ack.status) {
                    (
                        OutboundDispatchKind::Spawn {
                            expected_initial_state,
                        },
                        DispatchAckStatus::Admitted {
                            session_id,
                            initial_state,
                            ..
                        },
                    ) => {
                        // Never resurrect an already-killed remote proxy member if an offloaded
                        // `Kill -> Killed` ACK acquired `swarm_arc` before an earlier `Spawn` ACK.
                        if current_state != MemberState::Killed {
                            let resolved_state = initial_state.unwrap_or(expected_initial_state);
                            let _ = swarm
                                .update_remote_proxy_member(
                                    &target.member_name,
                                    session_id.clone(),
                                    resolved_state,
                                )
                                .await;
                        }
                    }
                    (
                        OutboundDispatchKind::Spawn { .. },
                        DispatchAckStatus::PendingApproval { .. },
                    ) => {
                        // Do not regress an already-finalized proxy member state if an offloaded
                        // non-final `PendingApproval` ACK finishes after a final ACK.
                        if !matches!(
                            current_state,
                            MemberState::Working | MemberState::Stopped | MemberState::Killed
                        ) {
                            let _ = swarm
                                .update_remote_proxy_member(
                                    &target.member_name,
                                    None,
                                    MemberState::Waiting,
                                )
                                .await;
                        }
                    }
                    (
                        OutboundDispatchKind::Spawn { .. },
                        DispatchAckStatus::Denied { .. } | DispatchAckStatus::Expired { .. },
                    ) => {
                        if current_state != MemberState::Killed {
                            let _ = swarm
                                .update_remote_proxy_member(
                                    &target.member_name,
                                    None,
                                    MemberState::Stopped,
                                )
                                .await;
                        }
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
            // Never let any late offloaded ACK (non-final or duplicate/conflicting final)
            // overwrite an already-finalized cached ACK.
            let already_final = cache
                .get(&ack_key)
                .is_some_and(|existing| existing.status.is_final());
            if !already_final {
                if cache.len() >= MAX_CACHED_INBOUND_ACKS
                    && !cache.contains_key(&ack_key)
                    && let Some(oldest_key) = cache.keys().next().cloned()
                {
                    cache.remove(&oldest_key);
                }
                cache.insert(ack_key, ack);
            }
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
            &Ed25519Verifier,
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
                            .authorize(&rec.cert, from_peer, now_ms, &Ed25519Verifier)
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
                &local_key,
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
                &local_key,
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
                        &local_key,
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
                        &local_key,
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
                        &local_key,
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

            let decision = match engine.evaluate(&ctx) {
                InboundDecision::Admit | InboundDecision::Ask
                    if requester_info.as_ref().is_some_and(|info| {
                        !info.allowed_projects.is_empty()
                            && !info.allowed_projects.iter().any(|p| p == &req.project)
                    }) =>
                {
                    let info = requester_info.as_ref().expect("checked Some");
                    InboundDecision::Deny {
                        reason: format!(
                            "{} peer '{}' is not authorized for project '{}'",
                            info.trust_tier, req.requester_peer, req.project
                        ),
                    }
                }
                other => other,
            };

            match decision {
                InboundDecision::Expired { reason } => {
                    let signed = sign_dispatch_ack(
                        DispatchAck {
                            dispatch_id: req.dispatch_id.clone(),
                            status: DispatchAckStatus::Expired { reason },
                            responder_peer: local_peer_id,
                            handled_at_ms: now_ms,
                            signature_hex: String::new(),
                        },
                        &local_key,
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
                        &local_key,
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
                    self.notify_rendezvous_pending_approval(rec.clone());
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
                        &local_key,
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
                        &local_key,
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
            }
            | RemoteDispatchOp::SpawnMemberNoStart {
                swarm_id,
                project,
                member_name,
                brief,
                model,
                workspace_mode,
                git_bundle_b64,
                git_ref,
            } => {
                let allow_start = matches!(&req.op, RemoteDispatchOp::SpawnMember { .. });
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
                    "start": allow_start && !brief.trim().is_empty(),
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
                        let initial_state = spawned_member.as_ref().map(|m| m.state);
                        DispatchAckStatus::Admitted {
                            session_id: spawned_member.map(|m| m.session_id),
                            member_name: member_name.clone(),
                            initial_state,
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
                    initial_state: None,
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
        let expected_initial_state = if req_params.start && !req_params.brief.trim().is_empty() {
            MemberState::Working
        } else {
            MemberState::Waiting
        };
        let op = if req_params.start {
            RemoteDispatchOp::SpawnMember {
                swarm_id: req_params.swarm_id.clone(),
                project: project_slug.clone(),
                member_name: req_params.member_name.clone(),
                brief: req_params.brief,
                model: resolved_model.clone(),
                workspace_mode: req_params.workspace_mode,
                git_bundle_b64,
                git_ref,
            }
        } else {
            RemoteDispatchOp::SpawnMemberNoStart {
                swarm_id: req_params.swarm_id.clone(),
                project: project_slug.clone(),
                member_name: req_params.member_name.clone(),
                brief: req_params.brief,
                model: resolved_model.clone(),
                workspace_mode: req_params.workspace_mode,
                git_bundle_b64,
                git_ref,
            }
        };
        let signed_req = sign_dispatch_request(
            RemoteDispatchRequest {
                dispatch_id: dispatch_id.clone(),
                requester_peer: local_peer_id,
                target_peer: target_peer.clone(),
                swarm_id: req_params.swarm_id.clone(),
                project: project_slug,
                op,
                issued_at_ms: now_ms,
                expires_at_ms: now_ms.saturating_add(ttl_ms),
                payload_sha256_hex: String::new(),
                signature_hex: String::new(),
            },
            &local_key,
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
                kind: OutboundDispatchKind::Spawn {
                    expected_initial_state,
                },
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
            .map_err(map_core_err)?;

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
            &local_key,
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
            .map_err(map_core_err)?;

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
            &local_key,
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

    async fn resolve_inbox_target_node(
        &self,
        peer_id: Option<&str>,
        node: Option<&str>,
    ) -> Result<InboxTargetNode, RpcError> {
        let norm_peer = peer_id.map(str::trim).filter(|s| !s.is_empty());
        let norm_node = node.map(str::trim).filter(|s| !s.is_empty());
        let selector = match (norm_peer, norm_node) {
            (None, None) => return Ok(InboxTargetNode::Local),
            (Some(p), Some(n)) if p != n => {
                return Err(RpcError::new(
                    RpcError::INVALID_PARAMS,
                    "specify either 'peer_id' or 'node' (or matching values), not conflicting targets",
                ));
            }
            (Some(p), _) => p,
            (None, Some(n)) => n,
        };

        let (local_peer_id, local_label) = self.local_inbox_identity().await;
        if selector.eq_ignore_ascii_case("local")
            || local_peer_id
                .as_ref()
                .is_some_and(|lp| lp.as_str() == selector)
            || selector == local_label
        {
            return Ok(InboxTargetNode::Local);
        }

        let peer = self.resolve_remote_peer(Some(selector), None).await?;
        Ok(InboxTargetNode::Remote(Box::new(peer)))
    }

    async fn local_inbox_triage_target_project(
        &self,
        raw_id: &str,
        now_ms: u64,
    ) -> Result<Option<Option<ProjectSlug>>, RpcError> {
        let trimmed = raw_id.trim();
        let (bare_card_id, inferred_scope) = crate::card_rpc::parse_qualified_card_id(trimmed);

        // 1. Check loaded Swarms for matching Cards, legacy Decisions, or SystemAlerts.
        let swarm_arcs: Vec<Arc<AsyncMutex<epsilon_core::SwarmManager>>> =
            self.swarms_map().lock().await.values().cloned().collect();
        for swarm_arc in swarm_arcs {
            let swarm = swarm_arc.lock().await;
            let sw_id = swarm.roster().swarm_id.as_str();
            let sw_proj = swarm.roster().project.clone();
            let scope_matches = inferred_scope
                .as_ref()
                .is_none_or(|sc| sc.as_str() == sw_id);
            if scope_matches && swarm.project_card(&bare_card_id, now_ms).is_some() {
                return Ok(Some(sw_proj));
            }
            if inferred_scope.is_none() {
                for dec in swarm.open_decisions() {
                    let op_key = dec.op_id.as_deref().unwrap_or("");
                    let item_key = format!("decision:{sw_id}:{op_key}");
                    if trimmed == op_key || trimmed == item_key {
                        return Ok(Some(sw_proj));
                    }
                }
                for alert in swarm.open_system_alerts() {
                    let op_key = alert.op_id.as_deref().unwrap_or("");
                    let item_key = format!("alert:{sw_id}:{op_key}");
                    if trimmed == op_key || trimmed == item_key {
                        return Ok(Some(sw_proj));
                    }
                }
            }
        }

        // 2. Check standalone non-Swarm Scopes for matching Cards.
        for sc in self.list_all_non_swarm_scope_ids().await? {
            if inferred_scope
                .as_ref()
                .is_some_and(|expected| expected.as_str() != sc.as_str())
            {
                continue;
            }
            if let Ok(entries) = self.load_scope_board_entries(&sc).await {
                let (cards, _) = crate::card_rpc::project_scope_cards(&sc, &entries, now_ms);
                if cards.iter().any(|c| c.card_id == bare_card_id) {
                    let proj = self.scope_owning_project_including_cos(&sc).await;
                    return Ok(Some(proj));
                }
            }
        }

        // 3. Check receiver ApprovalStore for matching Approval records.
        if inferred_scope.is_none() {
            let approval_key = trimmed.strip_prefix("approval:").unwrap_or(trimmed);
            let _guard = self.dispatch_lock().lock().await;
            let store = self.load_approval_store().await.map_err(map_core_err)?;
            if let Some(rec) = store.get(approval_key) {
                return Ok(Some(Some(rec.project.clone())));
            }
        }

        Ok(None)
    }

    async fn fetch_remote_peer_inbox(
        self: &Arc<Self>,
        peer: PeerRecord,
        pending_only: bool,
        include_snoozed: bool,
        include_resolved: bool,
        remote_timeout_ms: u64,
        now_ms: u64,
    ) -> RemotePeerInboxFetch {
        let outer_timeout = Duration::from_millis(remote_timeout_ms.saturating_add(500));
        let inbox_proxy_params = json!({
            "peer_id": peer.peer_id,
            "method": "inbox.list",
            "params": {
                "pending_only": pending_only,
                "include_remote": false,
                "include_snoozed": include_snoozed,
                "include_resolved": include_resolved,
            },
            "timeout_ms": remote_timeout_ms,
        });

        let primary = tokio::time::timeout(
            outer_timeout,
            self.rpc_mesh_gateway_proxy(inbox_proxy_params),
        )
        .await;

        match primary {
            Ok(Ok(proxy_resp)) => {
                let remote_val = proxy_resp.get("result").cloned().unwrap_or(Value::Null);
                parse_remote_inbox_response(
                    &peer,
                    &remote_val,
                    now_ms,
                    include_snoozed,
                    include_resolved,
                )
            }
            Ok(Err(rpc_err)) if is_unsupported_proxy_method_error(&rpc_err) => {
                // PR-02 fallback for older peers (or local allowlist before Wave 2B merge):
                // proxy `card.list` so open `@user` cards from the remote peer still aggregate!
                let card_proxy_params = json!({
                    "peer_id": peer.peer_id,
                    "method": "card.list",
                    "params": {
                        "to": "user",
                        "open_only": !include_resolved,
                    },
                    "timeout_ms": remote_timeout_ms,
                });
                match tokio::time::timeout(
                    outer_timeout,
                    self.rpc_mesh_gateway_proxy(card_proxy_params),
                )
                .await
                {
                    Ok(Ok(proxy_resp)) => {
                        let remote_val = proxy_resp.get("result").cloned().unwrap_or(Value::Null);
                        parse_remote_card_list_fallback(
                            &peer,
                            &remote_val,
                            now_ms,
                            include_snoozed,
                            include_resolved,
                        )
                    }
                    Ok(Err(fallback_err)) => {
                        RemotePeerInboxFetch::failed(&peer, fallback_err.message)
                    }
                    Err(_) => RemotePeerInboxFetch::failed(
                        &peer,
                        format!("remote card.list fallback timed out after {remote_timeout_ms}ms"),
                    ),
                }
            }
            Ok(Err(rpc_err)) => RemotePeerInboxFetch::failed(&peer, rpc_err.message),
            Err(_) => RemotePeerInboxFetch::failed(
                &peer,
                format!("remote inbox.list timed out after {remote_timeout_ms}ms"),
            ),
        }
    }
}

struct LocalInboxState {
    now_ms: u64,
    local_peer_id: Option<PeerId>,
    local_node_label: String,
    approvals: Vec<ApprovalRecord>,
    pending_count: usize,
    open_decisions_count: usize,
    open_alerts_count: usize,
    open_cards: Vec<Card>,
    items: Vec<InboxItem>,
    triage_ops: Vec<CardTriageOp>,
    local_snapshot: InboxProjectionSnapshot,
    verified_standard_projects: BTreeSet<ProjectSlug>,
}

enum InboxTargetNode {
    Local,
    Remote(Box<PeerRecord>),
}

struct RemotePeerInboxFetch {
    status: RemoteInboxNodeStatus,
    snapshot: Option<InboxProjectionSnapshot>,
    approvals: Vec<ApprovalRecord>,
    remote_pending_approvals: usize,
    open_cards: Vec<Card>,
    legacy_items: Vec<InboxItem>,
    /// True ONLY when `snapshot` was decoded from a remote `InboxProjectionSnapshot` AND the peer
    /// positively attested boundary classification via `verified_standard_projects` (false on
    /// mixed-version older peers and PR-02/card.list fallbacks, which MUST fail closed for Agent
    /// callers so remote-only `Sealed` projects on older peers are never inferred as `Standard`).
    has_boundary_attestation: bool,
    /// Projects positively attested as `Standard` by the remote peer's `project_store`.
    verified_standard_projects: BTreeSet<ProjectSlug>,
}

impl RemotePeerInboxFetch {
    fn failed(peer: &PeerRecord, err: String) -> Self {
        Self {
            status: RemoteInboxNodeStatus {
                peer_id: peer.peer_id.clone(),
                node_label: peer.label.clone(),
                ok: false,
                error: Some(err),
                item_count: 0,
            },
            snapshot: None,
            approvals: Vec::new(),
            remote_pending_approvals: 0,
            open_cards: Vec::new(),
            legacy_items: Vec::new(),
            has_boundary_attestation: false,
            verified_standard_projects: BTreeSet::new(),
        }
    }
}

/// Fail-closed pre-count containment filter applied per remote peer fetch for ALL `CallerKind::Agent`
/// callers BEFORE `remote_nodes[].item_count`, `pending_count`, approvals, cards, legacy items, or
/// merged projections are exposed.
///
/// Enforces:
/// 1. Unclassified / PR-02 fallback responses (`!is_authoritative_projection`) are dropped completely.
/// 2. Remote items missing `project_slug` are fail-closed dropped.
/// 3. Items tagged `project_sealed = "true"` are permitted ONLY when `caller_owner == Some(slug)`
///    (strictly `Some == Some`, never `None == None`, so Global CoS NEVER sees remote Sealed items).
/// 4. Global CoS (`is_global_cos`) may view only affirmatively classified non-Sealed (`Standard`)
///    project items; project-scoped Agents may view only their own project's items; unscoped
///    non-Global-CoS Agents see zero remote items.
/// 5. Remote raw `approvals`, `open_cards`, and `legacy_items` are retained ONLY when backed by an
///    affirmatively authorized item in the filtered remote `InboxProjectionSnapshot`.
fn filter_remote_inbox_fetch_for_agent(
    outcome: &mut RemotePeerInboxFetch,
    local_sealed_slugs: &BTreeSet<ProjectSlug>,
    caller_owner: Option<&ProjectSlug>,
    is_global_cos: bool,
) {
    if !outcome.has_boundary_attestation {
        outcome.snapshot = None;
        outcome.approvals.clear();
        outcome.remote_pending_approvals = 0;
        outcome.open_cards.clear();
        outcome.legacy_items.clear();
        outcome.verified_standard_projects.clear();
        outcome.status.item_count = 0;
        return;
    }

    let mut allowed_approval_ids: BTreeSet<String> = BTreeSet::new();
    let mut allowed_card_ids: BTreeSet<String> = BTreeSet::new();
    let mut allowed_item_ids: BTreeSet<String> = BTreeSet::new();

    if let Some(snap) = outcome.snapshot.take() {
        let mut kept_items = Vec::with_capacity(snap.items.len());
        for item in snap.items {
            let Some(ref item_proj) = item.project_slug else {
                continue;
            };
            let is_sealed_hint = item
                .metadata
                .get(epsilon_core::META_PROJECT_SEALED)
                .is_some_and(|v| v == "true");
            let matches_owner = caller_owner.is_some_and(|owner| owner == item_proj);
            let positively_standard = !is_sealed_hint
                && !local_sealed_slugs.contains(item_proj)
                && outcome.verified_standard_projects.contains(item_proj);
            let allowed = if matches_owner {
                true
            } else {
                is_global_cos && positively_standard
            };
            if !allowed {
                continue;
            }
            allowed_item_ids.insert(item.id.clone());
            let (bare_id, _) = crate::card_rpc::parse_qualified_card_id(&item.id);
            if !bare_id.is_empty() {
                allowed_item_ids.insert(bare_id);
            }
            if let Some(ref aid) = item.approval_id {
                allowed_approval_ids.insert(aid.clone());
            }
            if let Some(ref cid) = item.card_id {
                allowed_card_ids.insert(cid.clone());
                let (bare_cid, _) = crate::card_rpc::parse_qualified_card_id(cid);
                if !bare_cid.is_empty() {
                    allowed_card_ids.insert(bare_cid);
                }
            }
            kept_items.push(item);
        }
        let filtered_snap = InboxProjectionSnapshot::from_items(
            kept_items,
            snap.generated_at_ms,
            snap.revision,
            snap.cursor,
        );
        outcome.status.item_count = filtered_snap.items.len();
        outcome.snapshot = Some(filtered_snap);
    } else {
        outcome.status.item_count = 0;
    }

    outcome
        .approvals
        .retain(|rec| allowed_approval_ids.contains(&rec.approval_id));
    outcome.remote_pending_approvals = outcome
        .approvals
        .iter()
        .filter(|r| r.status == ApprovalStatus::Pending)
        .count();
    outcome.open_cards.retain(|card| {
        let (bare, _) = crate::card_rpc::parse_qualified_card_id(&card.card_id);
        allowed_card_ids.contains(&card.card_id)
            || (!bare.is_empty() && allowed_card_ids.contains(&bare))
    });
    outcome.legacy_items.retain(|item| {
        let (bare, _) = crate::card_rpc::parse_qualified_card_id(&item.item_id);
        let backed = allowed_item_ids.contains(&item.item_id)
            || allowed_card_ids.contains(&item.item_id)
            || allowed_approval_ids.contains(&item.item_id)
            || (!bare.is_empty()
                && (allowed_item_ids.contains(&bare)
                    || allowed_card_ids.contains(&bare)
                    || allowed_approval_ids.contains(&bare)));
        if !backed {
            return false;
        }
        let is_sealed_hint = item
            .metadata
            .get(epsilon_core::META_PROJECT_SEALED)
            .is_some_and(|v| v == "true");
        let matches_owner = matches!(
            (item.project.as_ref(), caller_owner),
            (Some(p), Some(owner)) if p == owner
        );
        !is_sealed_hint || matches_owner
    });
}

fn fallback_local_node_label() -> String {
    if let Ok(host) = std::env::var("HOSTNAME")
        && !host.trim().is_empty()
    {
        return host.trim().to_owned();
    }
    if let Ok(host) = fs::read_to_string("/etc/hostname")
        && !host.trim().is_empty()
    {
        return host.trim().to_owned();
    }
    "local".to_owned()
}

fn card_targets_user(card: &Card) -> bool {
    card.to.iter().any(|t| {
        let norm = t.trim().trim_start_matches('@');
        norm.eq_ignore_ascii_case("user") || norm.eq_ignore_ascii_case("all")
    })
}

fn is_unsupported_proxy_method_error(err: &RpcError) -> bool {
    if err.code == RpcError::METHOD_NOT_FOUND {
        return true;
    }
    let lower = err.message.to_ascii_lowercase();
    lower.contains("inbox.list")
        && (lower.contains("blocked")
            || lower.contains("allowlist")
            || lower.contains("unknown")
            || lower.contains("method not found"))
}

fn parse_remote_inbox_response(
    peer: &PeerRecord,
    remote_val: &Value,
    now_ms: u64,
    include_snoozed: bool,
    include_resolved: bool,
) -> RemotePeerInboxFetch {
    let approvals: Vec<ApprovalRecord> = remote_val
        .get("approvals")
        .and_then(|v| serde_json::from_value(v.clone()).ok())
        .unwrap_or_default();
    let remote_pending_approvals = approvals
        .iter()
        .filter(|r| r.status == ApprovalStatus::Pending && now_ms < r.expires_at_ms)
        .count();

    let mut open_cards: Vec<Card> = remote_val
        .get("open_cards")
        .and_then(|v| serde_json::from_value(v.clone()).ok())
        .unwrap_or_default();
    open_cards.retain(|c| !matches!(c.kind, CardKind::Approval { .. }));

    let mut legacy_items: Vec<InboxItem> = remote_val
        .get("items")
        .and_then(|v| serde_json::from_value(v.clone()).ok())
        .unwrap_or_default();
    for item in &mut legacy_items {
        if item.source_peer.is_none() {
            item.source_peer = Some(peer.peer_id.clone());
        }
        item.metadata
            .entry("node_label".to_owned())
            .or_insert_with(|| peer.label.clone());
    }

    let boundary_classified = remote_val
        .get("boundary_classified")
        .and_then(Value::as_bool)
        == Some(true);
    let (has_verified_standard_array, verified_standard_projects) =
        match remote_val.get("verified_standard_projects") {
            Some(Value::Array(arr)) => {
                let slugs = arr
                    .iter()
                    .filter_map(Value::as_str)
                    .filter_map(|s| ProjectSlug::parse(s).ok())
                    .collect::<BTreeSet<_>>();
                (true, slugs)
            }
            _ => (false, BTreeSet::new()),
        };

    let (snapshot, has_boundary_attestation) = if let Some(proj_val) = remote_val.get("projection")
        && let Ok(mut snap) = serde_json::from_value::<InboxProjectionSnapshot>(proj_val.clone())
    {
        for item in &mut snap.items {
            item.peer_id = Some(peer.peer_id.clone());
            item.node_label = Some(peer.label.clone());
        }
        (snap, boundary_classified && has_verified_standard_array)
    } else {
        (
            project_inbox(InboxProjectionInput {
                approvals: approvals.clone(),
                cards: open_cards.clone(),
                open_decisions: Vec::new(),
                open_alerts: Vec::new(),
                triage_ops: Vec::new(),
                swarm_projects: BTreeMap::new(),
                scope_projects: BTreeMap::new(),
                sealed_projects: BTreeSet::new(),
                swarm_scopes: BTreeMap::new(),
                activity_timestamps: BTreeMap::new(),
                peer_id: Some(peer.peer_id.clone()),
                node_label: Some(peer.label.clone()),
                now_ms,
                include_snoozed,
                include_resolved,
                revision: 0,
                cursor: None,
            }),
            false,
        )
    };

    let item_count = snapshot.items.len();
    RemotePeerInboxFetch {
        status: RemoteInboxNodeStatus {
            peer_id: peer.peer_id.clone(),
            node_label: peer.label.clone(),
            ok: true,
            error: None,
            item_count,
        },
        snapshot: Some(snapshot),
        approvals,
        remote_pending_approvals,
        open_cards,
        legacy_items,
        has_boundary_attestation,
        verified_standard_projects,
    }
}

fn parse_remote_card_list_fallback(
    peer: &PeerRecord,
    remote_val: &Value,
    now_ms: u64,
    include_snoozed: bool,
    include_resolved: bool,
) -> RemotePeerInboxFetch {
    let mut cards: Vec<Card> = remote_val
        .get("cards")
        .and_then(|v| serde_json::from_value(v.clone()).ok())
        .unwrap_or_default();
    // Anti-spoofing ([D68], [D70]): exclude unbacked CardKind::Approval on card.list fallback.
    cards.retain(|c| !matches!(c.kind, CardKind::Approval { .. }) && card_targets_user(c));

    let open_cards: Vec<Card> = cards
        .iter()
        .filter(|c| c.state == CardLifecycleState::Open)
        .cloned()
        .collect();

    let mut legacy_items: Vec<InboxItem> = open_cards
        .iter()
        .map(|card| {
            let mut item = project_open_card_inbox_item(card);
            item.source_peer = Some(peer.peer_id.clone());
            item.metadata
                .insert("node_label".to_owned(), peer.label.clone());
            item
        })
        .collect();
    legacy_items.sort_by(|a, b| a.item_id.cmp(&b.item_id));

    let snapshot = project_inbox(InboxProjectionInput {
        approvals: Vec::new(),
        cards,
        open_decisions: Vec::new(),
        open_alerts: Vec::new(),
        triage_ops: Vec::new(),
        swarm_projects: BTreeMap::new(),
        scope_projects: BTreeMap::new(),
        sealed_projects: BTreeSet::new(),
        swarm_scopes: BTreeMap::new(),
        activity_timestamps: BTreeMap::new(),
        peer_id: Some(peer.peer_id.clone()),
        node_label: Some(peer.label.clone()),
        now_ms,
        include_snoozed,
        include_resolved,
        revision: 0,
        cursor: None,
    });

    let item_count = snapshot.items.len();
    RemotePeerInboxFetch {
        status: RemoteInboxNodeStatus {
            peer_id: peer.peer_id.clone(),
            node_label: peer.label.clone(),
            ok: true,
            error: None,
            item_count,
        },
        snapshot: Some(snapshot),
        approvals: Vec::new(),
        remote_pending_approvals: 0,
        open_cards,
        legacy_items,
        has_boundary_attestation: false,
        verified_standard_projects: BTreeSet::new(),
    }
}

fn resolve_peer_ssh_host(peer: &PeerRecord, explicit: Option<&str>) -> Option<String> {
    if let Some(raw) = explicit.map(str::trim).filter(|s| !s.is_empty()) {
        return Some(raw.to_owned());
    }
    for tag in &peer.capabilities.tags {
        for prefix in ["ssh_host=", "ssh=", "ssh:"] {
            if let Some(host) = tag.strip_prefix(prefix) {
                let trimmed = host.trim();
                if !trimmed.is_empty() {
                    return Some(trimmed.to_owned());
                }
            }
        }
    }
    None
}

fn validate_remote_ssh_host(raw: &str) -> Result<String, RpcError> {
    let host = raw.trim();
    if host.is_empty() || host.len() > 255 {
        return Err(RpcError::new(
            RpcError::INVALID_PARAMS,
            "ssh_host must be 1..=255 bytes",
        ));
    }
    if host.starts_with('-') {
        return Err(RpcError::new(
            RpcError::INVALID_PARAMS,
            format!("ssh_host '{host}' must not start with '-'"),
        ));
    }
    if !host.bytes().all(|b| {
        b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-' | b'@' | b':' | b'[' | b']')
    }) {
        return Err(RpcError::new(
            RpcError::INVALID_PARAMS,
            format!("ssh_host '{host}' contains disallowed characters"),
        ));
    }
    Ok(host.to_owned())
}

fn posix_single_quote(arg: &str) -> String {
    let mut out = String::with_capacity(arg.len() + 2);
    out.push('\'');
    for ch in arg.chars() {
        if ch == '\'' {
            out.push_str("'\\''");
        } else {
            out.push(ch);
        }
    }
    out.push('\'');
    out
}

fn quote_remote_ssh_argv(argv: &[String]) -> Result<String, RpcError> {
    for arg in argv {
        if arg.contains('\0') {
            return Err(RpcError::new(
                RpcError::INVALID_PARAMS,
                "remote SSH argument must not contain NUL bytes",
            ));
        }
    }
    Ok(argv
        .iter()
        .map(|a| posix_single_quote(a))
        .collect::<Vec<_>>()
        .join(" "))
}

#[allow(clippy::too_many_arguments)]
fn build_remote_card_respond_ssh_cmd(
    card_id: &str,
    swarm_id: Option<&str>,
    from: &str,
    delegated_by: Option<&str>,
    selected_choices: &[String],
    action: Option<&str>,
    text: Option<&str>,
    next_state: Option<CardLifecycleState>,
    data_json: Option<&Value>,
) -> Result<String, RpcError> {
    // `--json` belongs to the `card` subcommand (never top-level `RawCli`); inline `--opt=VALUE`
    // form prevents hyphen-prefixed values from injecting Clap flags (`PR-08`).
    let mut argv: Vec<String> = vec![
        "epsilon".to_owned(),
        "card".to_owned(),
        "respond".to_owned(),
        "--json".to_owned(),
    ];
    if let Some(sw) = swarm_id.map(str::trim).filter(|s| !s.is_empty()) {
        argv.push(format!("--swarm={sw}"));
    }
    argv.push(format!("--from={from}"));
    if let Some(db) = delegated_by.map(str::trim).filter(|s| !s.is_empty()) {
        argv.push(format!("--delegated-by={db}"));
    }
    for choice in selected_choices {
        argv.push(format!("--choice={choice}"));
    }
    if let Some(act) = action {
        argv.push(format!("--action={act}"));
    }
    if let Some(st) = next_state {
        argv.push(format!("--state={}", st.as_str()));
    }
    if let Some(dj) = data_json {
        let encoded = serde_json::to_string(dj).map_err(|err| {
            RpcError::new(
                RpcError::INVALID_PARAMS,
                format!("failed to serialize data_json: {err}"),
            )
        })?;
        argv.push(format!("--data-json={encoded}"));
    }
    argv.push("--".to_owned());
    argv.push(card_id.to_owned());
    if let Some(txt) = text {
        argv.push(txt.to_owned());
    }
    quote_remote_ssh_argv(&argv)
}

fn build_remote_card_triage_ssh_cmd(op: &CardTriageOp) -> Result<String, RpcError> {
    // Invoke the real `epsilon card snooze` CLI subcommand (`--json` after subcommand, inline
    // `--until=<MS>` so hyphen-prefixed args cannot inject Clap flags, `PR-08`).
    let mut argv: Vec<String> = vec![
        "epsilon".to_owned(),
        "card".to_owned(),
        "snooze".to_owned(),
        "--json".to_owned(),
    ];
    if let Some(until) = op.snoozed_until_ms {
        argv.push(format!("--until={until}"));
    } else {
        argv.push("--unsnooze".to_owned());
    }
    if !op.wake_on_activity {
        argv.push("--no-wake-on-activity".to_owned());
    }
    argv.push("--".to_owned());
    argv.push(op.card_id.clone());
    quote_remote_ssh_argv(&argv)
}

fn build_remote_inbox_approve_ssh_cmd(
    approval_id: &str,
    for_swarm: bool,
) -> Result<String, RpcError> {
    let mut argv: Vec<String> = vec![
        "epsilon".to_owned(),
        "inbox".to_owned(),
        "approve".to_owned(),
        "--json".to_owned(),
    ];
    if for_swarm {
        argv.push("--for-swarm".to_owned());
    }
    argv.push("--".to_owned());
    argv.push(approval_id.to_owned());
    quote_remote_ssh_argv(&argv)
}

fn build_remote_inbox_deny_ssh_cmd(
    approval_id: &str,
    reason: Option<&str>,
) -> Result<String, RpcError> {
    let mut argv: Vec<String> = vec![
        "epsilon".to_owned(),
        "inbox".to_owned(),
        "deny".to_owned(),
        "--json".to_owned(),
    ];
    if let Some(r) = reason.map(str::trim).filter(|s| !s.is_empty()) {
        argv.push(format!("--reason={r}"));
    }
    argv.push("--".to_owned());
    argv.push(approval_id.to_owned());
    quote_remote_ssh_argv(&argv)
}

async fn run_remote_ssh_json_command(ssh_host: &str, remote_cmd: &str) -> Result<Value, RpcError> {
    let host = validate_remote_ssh_host(ssh_host)?;
    let mut cmd = tokio::process::Command::new("ssh");
    cmd.kill_on_drop(true)
        .arg("-o")
        .arg("BatchMode=yes")
        .arg("-o")
        .arg("ConnectTimeout=5")
        .arg("-o")
        .arg("StrictHostKeyChecking=accept-new")
        .arg("--")
        .arg(&host)
        .arg(remote_cmd);

    let output = tokio::time::timeout(
        Duration::from_millis(REMOTE_SSH_COMMAND_TIMEOUT_MS),
        cmd.output(),
    )
    .await
    .map_err(|_| {
        RpcError::new(
            error_codes::INVALID_STATE,
            format!(
                "remote ssh command to '{host}' timed out after {REMOTE_SSH_COMMAND_TIMEOUT_MS}ms"
            ),
        )
    })?
    .map_err(|err| {
        RpcError::new(
            error_codes::INVALID_STATE,
            format!("failed to spawn ssh to '{host}': {err}"),
        )
    })?;

    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr).trim().to_owned();
        let stdout = String::from_utf8_lossy(&output.stdout).trim().to_owned();
        let detail = if !stderr.is_empty() { stderr } else { stdout };
        return Err(RpcError::new(
            error_codes::INVALID_STATE,
            format!(
                "remote ssh command to '{host}' exited with {}: {detail}",
                output.status
            ),
        ));
    }

    let stdout = String::from_utf8_lossy(&output.stdout);
    let trimmed = stdout.trim();
    if trimmed.is_empty() {
        return Ok(json!({ "ok": true }));
    }
    serde_json::from_str::<Value>(trimmed).map_err(|err| {
        RpcError::new(
            error_codes::INVALID_STATE,
            format!("remote ssh command to '{host}' returned non-JSON output: {err}"),
        )
    })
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

/// Return `true` iff an `OwnerDevice` certificate's `allowed_projects` permits `target_project`
/// fail-closed (`[D67]`, `PR-08`).
///
/// - Empty `allowed_projects` denotes an unrestricted `OwnerDevice` -> accepted for any target.
/// - Non-empty `allowed_projects` denotes a project-scoped `OwnerDevice` -> accepted ONLY when
///   `target_project` is `Some(project)` with a valid `ProjectSlug` matching an entry in
///   `allowed_projects` exactly. Absent (`None`) or invalid target project fails closed (`false`).
pub(crate) fn owner_cert_allows_project(
    allowed_projects: &[ProjectSlug],
    target_project: Option<&str>,
) -> bool {
    if allowed_projects.is_empty() {
        return true;
    }
    target_project
        .filter(|project| ProjectSlug::is_valid(project))
        .is_some_and(|project| {
            allowed_projects
                .iter()
                .any(|allowed| allowed.as_str() == project)
        })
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

pub(crate) fn parse_strict_swarm_key_hex(key_hex: &str) -> Result<SwarmKey, RpcError> {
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
        item_id: format!("card:{}:{}", card.effective_scope_id(), card.card_id),
        kind: InboxItemKind::Card,
        title,
        summary,
        swarm_id: (!card.swarm_id.as_str().is_empty()).then(|| card.swarm_id.clone()),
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
    use epsilon_bus::Ed25519KeyPairExt;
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

    struct AtomicTestClock(std::sync::atomic::AtomicU64);

    impl AtomicTestClock {
        fn new(initial_ms: u64) -> Self {
            Self(std::sync::atomic::AtomicU64::new(initial_ms))
        }

        fn set(&self, ms: u64) {
            self.0.store(ms, Ordering::SeqCst);
        }
    }

    impl epsilon_core::Clock for AtomicTestClock {
        fn now_ms(&self) -> u64 {
            self.0.load(Ordering::SeqCst)
        }
    }

    fn init_test_git_repo(repo_dir: &Path) {
        fs::create_dir_all(repo_dir).expect("create repo dir");
        for args in [
            vec!["init", "-q"],
            vec!["config", "user.email", "test@epsilon.local"],
            vec!["config", "user.name", "Epsilon Test"],
        ] {
            let st = std::process::Command::new("git")
                .args(&args)
                .current_dir(repo_dir)
                .status()
                .expect("git init");
            assert!(st.success());
        }
        fs::write(repo_dir.join("README.md"), "# test\n").expect("write readme");
        for args in [vec!["add", "README.md"], vec!["commit", "-q", "-m", "init"]] {
            let st = std::process::Command::new("git")
                .args(&args)
                .current_dir(repo_dir)
                .status()
                .expect("git commit");
            assert!(st.success());
        }
    }

    async fn call_daemon_rpc(state: &Arc<DaemonState>, method: &str, params: Value) -> Value {
        let resp = state
            .handle_request(epsilon_proto::RpcRequest {
                id: epsilon_proto::RpcId::Number(1),
                method: method.to_owned(),
                params,
            })
            .await;
        resp.result()
            .cloned()
            .unwrap_or_else(|| panic!("RPC '{method}' failed: {:?}", resp.error()))
    }

    async fn call_daemon_rpc_result(
        state: &Arc<DaemonState>,
        method: &str,
        params: Value,
    ) -> Result<Value, RpcError> {
        let resp = state
            .handle_request(epsilon_proto::RpcRequest {
                id: epsilon_proto::RpcId::Number(1),
                method: method.to_owned(),
                params,
            })
            .await;
        match (resp.result(), resp.error()) {
            (Some(val), None) => Ok(val.clone()),
            (None, Some(err)) => Err(err.clone()),
            other => panic!("unexpected RPC response shape for '{method}': {other:?}"),
        }
    }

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

    #[tokio::test]
    async fn inbox_list_projection_triage_durability_wake_on_activity_and_respond() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let home_dir = tmp.path().join("home");
        let repo_dir = tmp.path().join("repo");
        fs::create_dir_all(&home_dir).expect("home_dir");
        init_test_git_repo(&repo_dir);

        let clock = Arc::new(AtomicTestClock::new(10_000));
        let cfg = crate::DaemonConfig::for_home_dir(&home_dir)
            .with_clock(Arc::clone(&clock) as Arc<dyn epsilon_core::Clock>)
            .with_model(Arc::new(StubTestModel))
            .with_enable_iroh_inbound_supervisor(false);
        let (state, _rx) = DaemonState::initialize(cfg).await.expect("init daemon");

        call_daemon_rpc(
            &state,
            "swarm.create",
            json!({
                "swarm_id": "sw-inbox",
                "title": "Inbox Test Swarm",
                "base_repo_path": repo_dir.to_str().unwrap(),
            }),
        )
        .await;

        // Post an Alert card at t=10_000 and a Question card at t=11_000 with delegated_by provenance.
        let alert_posted = call_daemon_rpc(
            &state,
            "card.post",
            json!({
                "swarm_id": "sw-inbox",
                "from": "coordinator",
                "to": ["user"],
                "title": "Disk pressure",
                "kind": {
                    "card_kind": "alert",
                    "severity": "warning",
                    "code": "disk_low",
                    "summary": "Disk at 85%"
                }
            }),
        )
        .await;
        let alert_card_id = alert_posted["card_id"].as_str().unwrap().to_owned();

        clock.set(11_000);
        let q_posted = call_daemon_rpc(
            &state,
            "card.ask",
            json!({
                "swarm_id": "sw-inbox",
                "from": "chief-of-staff",
                "delegated_by": "user",
                "to": ["user"],
                "title": "Ship Wave 2C?",
                "prompt": "Proceed with Wave 2C release?",
                "choices": [
                    { "id": "yes", "label": "Yes" },
                    { "id": "no", "label": "No" }
                ]
            }),
        )
        .await;
        let q_card_id = q_posted["card_id"].as_str().unwrap().to_owned();

        // 1. `inbox.list` returns canonical `projection` alongside legacy fields.
        clock.set(12_000);
        let listed = call_daemon_rpc(&state, "inbox.list", json!({})).await;
        assert_eq!(listed["open_cards_count"].as_u64(), Some(2));
        assert!(listed["local_node_label"].as_str().is_some());
        let proj: InboxProjectionSnapshot =
            serde_json::from_value(listed["projection"].clone()).expect("parse projection");
        assert_eq!(proj.counts.questions, 1);
        assert_eq!(proj.counts.alerts_and_updates, 1);
        // Tier 1 Question MUST rank ahead of Tier 2 Alert despite newer created_at_ms!
        assert_eq!(proj.items[0].card_id.as_deref(), Some(q_card_id.as_str()));
        assert_eq!(proj.items[0].tier, epsilon_proto::InboxTier::Questions);
        assert_eq!(proj.items[0].from.as_deref(), Some("chief-of-staff"));
        assert_eq!(proj.items[0].delegated_by.as_deref(), Some("user"));
        assert!(proj.items[0].metadata.contains_key("choices_json"));
        assert_eq!(
            proj.items[1].card_id.as_deref(),
            Some(alert_card_id.as_str())
        );
        assert_eq!(
            proj.items[1].tier,
            epsilon_proto::InboxTier::AlertsAndUpdates
        );

        // 2. Snooze the Question card via `card.triage` alias -> persists durably at 0600!
        clock.set(13_000);
        let triaged = call_daemon_rpc(
            &state,
            "card.triage",
            json!({
                "card_id": q_card_id,
                "snoozed_until_ms": 90_000,
                "wake_on_activity": true,
            }),
        )
        .await;
        assert_eq!(triaged["snoozed"], json!(true));

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let triage_path = home_dir.join("mesh/card_triage.jsonl");
            let mode = fs::metadata(&triage_path)
                .expect("card_triage.jsonl exists")
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(mode, 0o600, "card_triage.jsonl must be mode 0600");
        }

        // Verify empty card_id fails closed on `inbox.triage`.
        assert!(
            call_daemon_rpc_result(&state, "inbox.triage", json!({ "card_id": "   " }))
                .await
                .is_err()
        );

        // 3. Reload a fresh DaemonState from disk -> durable snooze survives restart!
        drop(state);
        let cfg2 = crate::DaemonConfig::for_home_dir(&home_dir)
            .with_clock(Arc::clone(&clock) as Arc<dyn epsilon_core::Clock>)
            .with_model(Arc::new(StubTestModel))
            .with_enable_iroh_inbound_supervisor(false);
        let (state2, _rx2) = DaemonState::initialize(cfg2).await.expect("re-init daemon");

        clock.set(14_000);
        let listed_reloaded = call_daemon_rpc(&state2, "inbox.list", json!({})).await;
        let proj_reloaded: InboxProjectionSnapshot =
            serde_json::from_value(listed_reloaded["projection"].clone())
                .expect("parse reloaded projection");
        assert_eq!(proj_reloaded.counts.questions, 0);
        assert_eq!(proj_reloaded.counts.alerts_and_updates, 1);
        assert_eq!(proj_reloaded.counts.snoozed, 1);
        assert_eq!(
            proj_reloaded.items[0].card_id.as_deref(),
            Some(alert_card_id.as_str())
        );
        assert_eq!(
            proj_reloaded.items[1].card_id.as_deref(),
            Some(q_card_id.as_str())
        );
        assert_eq!(
            proj_reloaded.items[1].tier,
            epsilon_proto::InboxTier::Snoozed
        );

        // 4. Live wake-on-activity: a board reply at t=15_000 (> triage.updated_at_ms=13_000)
        // automatically wakes the snoozed Question card back to Tier 1 without explicit unsnooze!
        clock.set(15_000);
        call_daemon_rpc(
            &state2,
            "board.post",
            json!({
                "swarm_id": "sw-inbox",
                "from": "chief-of-staff",
                "reply_to": q_card_id,
                "body": "Follow-up context arrived on snoozed question"
            }),
        )
        .await;
        let listed_woken = call_daemon_rpc(&state2, "inbox.list", json!({})).await;
        let proj_woken: InboxProjectionSnapshot =
            serde_json::from_value(listed_woken["projection"].clone()).expect("woken");
        assert_eq!(proj_woken.counts.questions, 1);
        assert_eq!(proj_woken.counts.snoozed, 0);
        assert_eq!(
            proj_woken.items[0].card_id.as_deref(),
            Some(q_card_id.as_str())
        );

        // 5. Respond via `inbox.respond` using canonical `card:<swarm>:<card_id>` projection ID!
        clock.set(16_000);
        let responded = call_daemon_rpc(
            &state2,
            "inbox.respond",
            json!({
                "card_id": format!("card:sw-inbox:{q_card_id}"),
                "selected_choice": "yes",
                "answer": "Ship it!",
                "from": "user",
            }),
        )
        .await;
        assert_eq!(responded["card"]["state"], json!("responded"));

        // Verify responded card exits active tiers and appears in Tier 4 when include_resolved=true.
        let listed_resolved =
            call_daemon_rpc(&state2, "inbox.list", json!({ "include_resolved": true })).await;
        let proj_res: InboxProjectionSnapshot =
            serde_json::from_value(listed_resolved["projection"].clone()).expect("resolved proj");
        assert_eq!(proj_res.counts.questions, 0);
        assert_eq!(proj_res.counts.resolved, 1);
        assert_eq!(
            proj_res.items.last().and_then(|i| i.card_id.as_deref()),
            Some(q_card_id.as_str())
        );
    }

    #[tokio::test]
    async fn dispatch_read_only_rpc_proxy_allows_inbox_list_without_recursion_and_telemetry_status()
    {
        let tmp = tempfile::tempdir().expect("tempdir");
        let home_a = tmp.path().join("home-a");
        let home_b = tmp.path().join("home-b");
        fs::create_dir_all(&home_a).unwrap();
        fs::create_dir_all(&home_b).unwrap();

        let clock = Arc::new(AtomicTestClock::new(1_700_000_000_000));
        let cfg_a = crate::DaemonConfig::for_home_dir(&home_a)
            .with_clock(Arc::clone(&clock) as Arc<dyn epsilon_core::Clock>)
            .with_enable_iroh_inbound_supervisor(false);
        let cfg_b = crate::DaemonConfig::for_home_dir(&home_b)
            .with_clock(Arc::clone(&clock) as Arc<dyn epsilon_core::Clock>)
            .with_enable_iroh_inbound_supervisor(false);
        let (state_a, _rx_a) = DaemonState::initialize(cfg_a).await.expect("init A");
        let (state_b, _rx_b) = DaemonState::initialize(cfg_b).await.expect("init B");

        // Pair B into A so A has an active peer in PeerStore.
        call_daemon_rpc(&state_a, "mesh.init", json!({ "label": "node-a" })).await;
        let peer_b = call_daemon_rpc(&state_b, "bus.id", json!({})).await["peer_id"]
            .as_str()
            .unwrap()
            .to_owned();
        let inv_b = call_daemon_rpc(
            &state_a,
            "mesh.invite",
            json!({
                "peer_id": peer_b,
                "label": "node-b",
                "trust_tier": "dev_server",
                "ttl_ms": 3_600_000,
            }),
        )
        .await;
        call_daemon_rpc(
            &state_a,
            "mesh.pair",
            json!({
                "cert": inv_b["token"]["issued_cert"],
                "direct_addrs": [],
            }),
        )
        .await;

        // CRITICAL ANTI-LOOP INVARIANT: `dispatch_read_only_rpc_proxy("inbox.list", ...)` MUST
        // force `include_remote = false` even when caller passes `include_remote = true`!
        let proxied_inbox = state_a
            .dispatch_read_only_rpc_proxy("inbox.list", json!({ "include_remote": true }))
            .await
            .expect("proxy inbox.list allowed");
        assert_eq!(
            proxied_inbox["remote_nodes"].as_array().unwrap().len(),
            0,
            "proxied inbox.list MUST force include_remote=false (zero recursive fan-out)"
        );

        // `telemetry.status` is allowed on the read-only proxy.
        let proxied_telemetry = state_a
            .dispatch_read_only_rpc_proxy("telemetry.status", json!({}))
            .await
            .expect("proxy telemetry.status allowed");
        assert!(proxied_telemetry.is_object());

        // Mutating inbox RPCs MUST remain blocked on the read-only proxy.
        assert!(
            state_a
                .dispatch_read_only_rpc_proxy("inbox.triage", json!({ "card_id": "c1" }))
                .await
                .is_err()
        );
        assert!(
            state_a
                .dispatch_read_only_rpc_proxy("inbox.respond", json!({ "card_id": "c1" }))
                .await
                .is_err()
        );
    }

    #[tokio::test]
    async fn cross_node_multi_peer_inbox_aggregation_fail_soft_and_remote_respond_guard() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let home_a = tmp.path().join("home-a");
        let home_b = tmp.path().join("home-b");
        let home_c = tmp.path().join("home-c");
        let repo_a = tmp.path().join("repo-a");
        let repo_b = tmp.path().join("repo-b");
        fs::create_dir_all(&home_a).unwrap();
        fs::create_dir_all(&home_b).unwrap();
        fs::create_dir_all(&home_c).unwrap();
        init_test_git_repo(&repo_a);
        init_test_git_repo(&repo_b);

        let clock = Arc::new(AtomicTestClock::new(1_700_000_000_000));
        // Enable inbound iroh supervisors on A and B so live RPC proxy calls succeed over loopback!
        let cfg_a = crate::DaemonConfig::for_home_dir(&home_a)
            .with_clock(Arc::clone(&clock) as Arc<dyn epsilon_core::Clock>)
            .with_model(Arc::new(StubTestModel))
            .with_enable_iroh_inbound_supervisor(true);
        let cfg_b = crate::DaemonConfig::for_home_dir(&home_b)
            .with_clock(Arc::clone(&clock) as Arc<dyn epsilon_core::Clock>)
            .with_model(Arc::new(StubTestModel))
            .with_enable_iroh_inbound_supervisor(true);
        let cfg_c = crate::DaemonConfig::for_home_dir(&home_c)
            .with_clock(Arc::clone(&clock) as Arc<dyn epsilon_core::Clock>)
            .with_model(Arc::new(StubTestModel))
            .with_enable_iroh_inbound_supervisor(false);

        let (state_a, _rx_a) = DaemonState::initialize(cfg_a).await.expect("init A");
        let (state_b, _rx_b) = DaemonState::initialize(cfg_b).await.expect("init B");
        let (state_c, _rx_c) = DaemonState::initialize(cfg_c).await.expect("init C");

        // Pair B (online) and C (offline) into A's Personal Mesh.
        let init_a = call_daemon_rpc(&state_a, "mesh.init", json!({ "label": "laptop" })).await;
        let peer_a = init_a["peer_id"].as_str().unwrap().to_owned();
        let peer_b = call_daemon_rpc(&state_b, "bus.id", json!({})).await["peer_id"]
            .as_str()
            .unwrap()
            .to_owned();
        let peer_c = call_daemon_rpc(&state_c, "bus.id", json!({})).await["peer_id"]
            .as_str()
            .unwrap()
            .to_owned();

        let inv_b = call_daemon_rpc(
            &state_a,
            "mesh.invite",
            json!({
                "peer_id": peer_b,
                "label": "dev-server",
                "trust_tier": "dev_server",
                "ttl_ms": 3_600_000,
            }),
        )
        .await;
        let joined_b =
            call_daemon_rpc(&state_b, "mesh.join", json!({ "token": inv_b["token"] })).await;
        call_daemon_rpc(
            &state_a,
            "mesh.pair",
            json!({
                "cert": inv_b["token"]["issued_cert"],
                "direct_addrs": joined_b["bound_addrs"],
            }),
        )
        .await;

        let inv_c = call_daemon_rpc(
            &state_a,
            "mesh.invite",
            json!({
                "peer_id": peer_c,
                "label": "offline-vm",
                "trust_tier": "dev_server",
                "ttl_ms": 3_600_000,
            }),
        )
        .await;
        call_daemon_rpc(
            &state_a,
            "mesh.pair",
            json!({
                "cert": inv_c["token"]["issued_cert"],
                "direct_addrs": [],
            }),
        )
        .await;
        // Shut down C so it is genuinely offline.
        drop(state_c);

        // Post local Alert card on A ("laptop") and remote Question card on B ("dev-server").
        call_daemon_rpc(
            &state_a,
            "swarm.create",
            json!({
                "swarm_id": "sw-a",
                "title": "Swarm A",
                "base_repo_path": repo_a.to_str().unwrap(),
            }),
        )
        .await;
        let card_a = call_daemon_rpc(
            &state_a,
            "card.post",
            json!({
                "swarm_id": "sw-a",
                "from": "coordinator",
                "to": ["user"],
                "title": "Local laptop alert",
                "kind": {
                    "card_kind": "alert",
                    "severity": "info",
                    "code": "local_note",
                    "summary": "Local alert on laptop"
                }
            }),
        )
        .await;
        let card_a_id = card_a["card_id"].as_str().unwrap().to_owned();

        call_daemon_rpc(
            &state_b,
            "swarm.create",
            json!({
                "swarm_id": "sw-b",
                "title": "Swarm B",
                "base_repo_path": repo_b.to_str().unwrap(),
            }),
        )
        .await;
        let card_b = call_daemon_rpc(
            &state_b,
            "card.ask",
            json!({
                "swarm_id": "sw-b",
                "from": "chief-of-staff",
                "delegated_by": "user",
                "to": ["user"],
                "title": "Remote dev-server question",
                "prompt": "Deploy build on dev-server?",
                "choices": [{ "id": "go", "label": "Deploy" }]
            }),
        )
        .await;
        let card_b_id = card_b["card_id"].as_str().unwrap().to_owned();

        // Call `inbox.list` on A with cross-node aggregation enabled!
        let agg = call_daemon_rpc(
            &state_a,
            "inbox.list",
            json!({
                "include_remote": true,
                "remote_timeout_ms": 5000,
            }),
        )
        .await;

        let remote_nodes: Vec<RemoteInboxNodeStatus> =
            serde_json::from_value(agg["remote_nodes"].clone()).expect("remote_nodes");
        assert_eq!(remote_nodes.len(), 2);

        let dev_node = remote_nodes
            .iter()
            .find(|n| n.node_label == "dev-server")
            .expect("dev-server in remote_nodes");
        assert!(
            dev_node.ok,
            "online peer dev-server must succeed: {:?}",
            dev_node.error
        );
        assert_eq!(dev_node.item_count, 1);

        let offline_node = remote_nodes
            .iter()
            .find(|n| n.node_label == "offline-vm")
            .expect("offline-vm in remote_nodes");
        assert!(
            !offline_node.ok,
            "offline peer must fail soft with ok=false"
        );
        assert!(offline_node.error.is_some());

        // Projection merges both nodes in strict 5-tier order:
        // Tier 1 Question from `dev-server` BEFORE Tier 2 Alert from `laptop`!
        let proj: InboxProjectionSnapshot =
            serde_json::from_value(agg["projection"].clone()).expect("projection");
        assert_eq!(proj.items.len(), 2);
        assert_eq!(proj.items[0].card_id.as_deref(), Some(card_b_id.as_str()));
        assert_eq!(
            proj.items[0].peer_id.as_ref().map(PeerId::as_str),
            Some(peer_b.as_str())
        );
        assert_eq!(proj.items[0].node_label.as_deref(), Some("dev-server"));
        assert_eq!(proj.items[0].delegated_by.as_deref(), Some("user"));

        assert_eq!(proj.items[1].card_id.as_deref(), Some(card_a_id.as_str()));
        assert_eq!(
            proj.items[1].peer_id.as_ref().map(PeerId::as_str),
            Some(peer_a.as_str())
        );
        assert_eq!(proj.items[1].node_label.as_deref(), Some("laptop"));

        // `inbox.respond` targeting online remote peer without ssh_host succeeds natively over
        // iroh `/epsilon/rpc/1` (ADR 0024)!
        let remote_ok = call_daemon_rpc_result(
            &state_a,
            "inbox.respond",
            json!({
                "card_id": card_b_id,
                "swarm_id": "sw-b",
                "peer_id": peer_b,
                "selected_choice": "go",
            }),
        )
        .await
        .expect("remote respond over live iroh peer without ssh_host must succeed");
        assert_eq!(remote_ok["routed_peer_id"], json!(peer_b));
        assert_eq!(remote_ok["transport"], json!("iroh"));

        // `inbox.respond` targeting offline remote peer without ssh_host surfaces the real iroh
        // error (never masking it as a missing ssh_host error).
        let offline_err = call_daemon_rpc_result(
            &state_a,
            "inbox.respond",
            json!({
                "card_id": card_b_id,
                "swarm_id": "sw-b",
                "peer_id": peer_c,
                "selected_choice": "go",
            }),
        )
        .await
        .expect_err("offline remote respond without ssh_host must fail with iroh error");
        assert_eq!(
            offline_err.code,
            epsilon_proto::MeshErrorKind::PeerOffline.rpc_error_code(),
            "expected PeerOffline, got: {offline_err:?}"
        );
        assert!(
            !offline_err.message.contains("no ssh_host configured"),
            "must not mask iroh error as missing ssh_host: {}",
            offline_err.message
        );
    }

    #[test]
    fn remote_inbox_response_parser_and_ssh_command_quoting_security() {
        let kp = Ed25519KeyPair::generate();
        let peer_id = kp.peer_id();
        let claims = epsilon_proto::NodeCertClaims {
            cert_id: "c1".to_owned(),
            peer_id: peer_id.clone(),
            label: "gpu-box".to_owned(),
            trust_tier: NodeTrustTier::DevServer,
            can_enroll_ephemeral: false,
            allowed_projects: Vec::new(),
            issued_at_ms: 100,
            expires_at_ms: 999_999,
            delegation_depth: 0,
            issuer_cert_id: None,
        };
        let cert = epsilon_core::issue_root_node_cert(claims, &kp).expect("cert");
        let peer = PeerRecord {
            peer_id: peer_id.clone(),
            label: "gpu-box".to_owned(),
            trust_tier: NodeTrustTier::DevServer,
            can_enroll_ephemeral: false,
            cert,
            direct_addrs: Vec::new(),
            relay_url: None,
            capabilities: epsilon_proto::NodeCapabilities {
                tags: vec!["ssh_host=ops@gpu-box.local".to_owned()],
                ..Default::default()
            },
            revoked: false,
            enrolled_by_cert_id: None,
            paired_at_ms: 100,
            last_seen_ms: None,
            bound_origin: None,
            tunnel_x25519_pubkey_hex: None,
            webauthn_credential: None,
        };

        assert_eq!(
            resolve_peer_ssh_host(&peer, None).as_deref(),
            Some("ops@gpu-box.local")
        );

        let appr = sample_approval("appr-rem-1", 1_000, ApprovalStatus::Pending);
        let remote_proj = project_inbox(InboxProjectionInput {
            approvals: vec![appr.clone()],
            now_ms: 2_000,
            include_snoozed: true,
            include_resolved: false,
            ..InboxProjectionInput::default()
        });
        let fetched = parse_remote_inbox_response(
            &peer,
            &json!({
                "approvals": [appr],
                "open_cards": [],
                "items": [],
                "projection": remote_proj,
            }),
            2_000,
            true,
            false,
        );
        assert!(fetched.status.ok);
        assert_eq!(fetched.remote_pending_approvals, 1);
        let snap = fetched.snapshot.expect("snapshot");
        assert_eq!(snap.items.len(), 1);
        assert_eq!(snap.items[0].peer_id.as_ref(), Some(&peer_id));
        assert_eq!(snap.items[0].node_label.as_deref(), Some("gpu-box"));

        // Validate SSH host strictness.
        assert!(validate_remote_ssh_host("ops@gpu-box.local").is_ok());
        for bad in [
            "",
            "-oProxyCommand=sh",
            "host;rm -rf /",
            "host $(whoami)",
            "host`id`",
            "host name",
        ] {
            assert!(
                validate_remote_ssh_host(bad).is_err(),
                "expected '{bad}' to be rejected"
            );
        }

        // Verify POSIX single-quoting + inline `--flag=VALUE` + post-subcommand `--json` prevent
        // shell and Clap flag injection across all four remote SSH command builders.
        let cmd = build_remote_card_respond_ssh_cmd(
            "card-$(rm -rf /)",
            Some("sw-1"),
            "chief-of-staff",
            Some("user"),
            &["-opt'a".to_owned()],
            Some("-approve"),
            Some("hello; echo $(id)"),
            None,
            None,
        )
        .expect("build ssh cmd");
        assert!(cmd.starts_with("'epsilon' 'card' 'respond' '--json' "));
        assert!(cmd.contains("'--swarm=sw-1'"));
        assert!(cmd.contains("'--from=chief-of-staff'"));
        assert!(cmd.contains("'--delegated-by=user'"));
        assert!(cmd.contains("'--choice=-opt'\\''a'"));
        assert!(cmd.contains("'--action=-approve'"));
        assert!(cmd.contains("'--' 'card-$(rm -rf /)'"));
        assert!(cmd.contains("'hello; echo $(id)'"));

        // Triage SSH builder invokes real `epsilon card snooze --json --until=<MS> -- <card_id>`.
        let snooze_cmd = build_remote_card_triage_ssh_cmd(&CardTriageOp {
            card_id: "card-9".to_owned(),
            actor: "user".to_owned(),
            snoozed_until_ms: Some(1_700_000_060_000),
            wake_on_activity: false,
            updated_at_ms: 1_700_000_000_000,
            recommendation: None,
        })
        .expect("build snooze cmd");
        assert_eq!(
            snooze_cmd,
            "'epsilon' 'card' 'snooze' '--json' '--until=1700000060000' '--no-wake-on-activity' '--' 'card-9'"
        );
        let unsnooze_cmd = build_remote_card_triage_ssh_cmd(&CardTriageOp {
            card_id: "card-9".to_owned(),
            actor: "user".to_owned(),
            snoozed_until_ms: None,
            wake_on_activity: true,
            updated_at_ms: 1_700_000_000_000,
            recommendation: None,
        })
        .expect("build unsnooze cmd");
        assert_eq!(
            unsnooze_cmd,
            "'epsilon' 'card' 'snooze' '--json' '--unsnooze' '--' 'card-9'"
        );

        // Approve and deny builders place `--json` after subcommand and inline `--reason=...`.
        let approve_cmd =
            build_remote_inbox_approve_ssh_cmd("appr-1", true).expect("build approve cmd");
        assert_eq!(
            approve_cmd,
            "'epsilon' 'inbox' 'approve' '--json' '--for-swarm' '--' 'appr-1'"
        );
        let deny_cmd = build_remote_inbox_deny_ssh_cmd("appr-1", Some("--injected-flag"))
            .expect("build deny cmd");
        assert_eq!(
            deny_cmd,
            "'epsilon' 'inbox' 'deny' '--json' '--reason=--injected-flag' '--' 'appr-1'"
        );

        // NUL bytes must fail closed with INVALID_PARAMS across all builders.
        let nul_err = build_remote_inbox_deny_ssh_cmd("appr-1", Some("bad\0reason"))
            .expect_err("NUL byte must fail closed");
        assert_eq!(nul_err.code, RpcError::INVALID_PARAMS);
        let nul_card_err = build_remote_card_respond_ssh_cmd(
            "card\0bad",
            Some("sw-1"),
            "user",
            None,
            &[],
            None,
            None,
            None,
            None,
        )
        .expect_err("NUL byte in card_id must fail closed");
        assert_eq!(nul_card_err.code, RpcError::INVALID_PARAMS);
    }

    #[tokio::test]
    async fn rpc_inbox_respond_validates_delegated_by_before_remote_routing() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let home_dir = tmp.path().join("home");
        fs::create_dir_all(&home_dir).expect("home_dir");
        let cfg =
            crate::DaemonConfig::for_home_dir(&home_dir).with_enable_iroh_inbound_supervisor(false);
        let (state, _rx) = DaemonState::initialize(cfg).await.expect("init daemon");
        // Forging `from: "user"` with `delegated_by: "chief-of-staff"` must fail closed
        // BEFORE attempting to resolve or connect to a remote peer.
        let err = state
            .rpc_inbox_respond(
                &crate::mesh_authz::RpcCallerContext::LocalUnix,
                json!({
                    "card_id": "card-remote-1",
                    "peer_id": "peer-remote-unconfigured",
                    "from": "user",
                    "delegated_by": "chief-of-staff",
                    "text": "forged",
                }),
            )
            .await
            .expect_err("forged delegated_by must fail closed locally");
        assert!(
            err.message.to_ascii_lowercase().contains("delegat")
                || err.message.to_ascii_lowercase().contains("impersonat")
                || err.message.to_ascii_lowercase().contains("user"),
            "unexpected error message: {}",
            err.message
        );
    }

    #[test]
    fn owner_cert_allows_project_enforces_exact_match_and_fail_closed_none() {
        // Unrestricted cert (`allowed_projects = []`) permits any project and absent project.
        assert!(owner_cert_allows_project(&[], Some("proj-x")));
        assert!(owner_cert_allows_project(&[], Some("proj-y")));
        assert!(owner_cert_allows_project(&[], None));

        // Project-scoped cert (`allowed_projects = ["proj-x"]`) requires exact match.
        let scoped = vec![ProjectSlug::from("proj-x")];
        assert!(owner_cert_allows_project(&scoped, Some("proj-x")));
        assert!(!owner_cert_allows_project(&scoped, Some("proj-y")));
        assert!(!owner_cert_allows_project(&scoped, Some("proj-x-2")));
        assert!(!owner_cert_allows_project(&scoped, Some("proj")));
        assert!(!owner_cert_allows_project(&scoped, None));
        assert!(!owner_cert_allows_project(&scoped, Some("")));
        assert!(!owner_cert_allows_project(&scoped, Some("PROJ-X")));
    }

    #[tokio::test]
    async fn compute_authorized_owner_pubkeys_enforces_allowed_projects_for_peers_and_local_cert() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let home_dir = tmp.path().join("home");
        fs::create_dir_all(&home_dir).expect("home_dir");

        let now_ms = 1_700_000_000_000;
        let clock = Arc::new(AtomicTestClock::new(now_ms));
        let cfg = crate::DaemonConfig::for_home_dir(&home_dir)
            .with_clock(Arc::clone(&clock) as Arc<dyn epsilon_core::Clock>)
            .with_enable_iroh_inbound_supervisor(false);
        let (state, _rx) = DaemonState::initialize(cfg).await.expect("init daemon");

        call_daemon_rpc(&state, "mesh.init", json!({ "label": "laptop-local" })).await;
        let local_key = state
            .load_or_generate_bus_identity_key()
            .await
            .expect("local bus key");
        let local_peer_id = PeerId::from(local_key.public_key_hex());
        let ca_key = Ed25519KeyPair::load_from_file(&home_dir.join("mesh").join("ca.key"))
            .expect("load ca.key");
        let ca_hex = ca_key.public_key_hex();

        // Re-issue local node.cert.json as a project-scoped OwnerDevice (`["proj-x"]`) so we
        // explicitly test the `local_cert` branch in `compute_authorized_owner_pubkeys()`.
        let scoped_local_cert = epsilon_core::issue_root_node_cert(
            epsilon_proto::NodeCertClaims {
                cert_id: "local-scoped-owner-cert".to_owned(),
                peer_id: local_peer_id.clone(),
                label: "laptop-local-scoped".to_owned(),
                trust_tier: NodeTrustTier::OwnerDevice,
                can_enroll_ephemeral: false,
                allowed_projects: vec![ProjectSlug::from("proj-x")],
                issued_at_ms: now_ms,
                expires_at_ms: now_ms + 3_600_000,
                delegation_depth: 0,
                issuer_cert_id: None,
            },
            &ca_key,
        )
        .expect("issue scoped local cert");
        let local_cert_path = home_dir.join("mesh").join("node.cert.json");
        fs::write(
            &local_cert_path,
            serde_json::to_vec_pretty(&scoped_local_cert).expect("serialize local cert"),
        )
        .expect("write scoped local cert");

        // Pair 4 distinct peers:
        // 1. scoped OwnerDevice (`allowed_projects = ["proj-x"]`)
        // 2. unrestricted OwnerDevice (`allowed_projects = []`)
        // 3. DevServer (`allowed_projects = ["proj-x"]`)
        // 4. EphemeralVm (`allowed_projects = ["proj-x"]`)
        let scoped_owner_kp = Ed25519KeyPair::generate();
        let unrestricted_owner_kp = Ed25519KeyPair::generate();
        let dev_server_kp = Ed25519KeyPair::generate();
        let ephemeral_vm_kp = Ed25519KeyPair::generate();

        for (kp, label, tier, projects) in [
            (
                &scoped_owner_kp,
                "phone-proj-x",
                "owner_device",
                json!(["proj-x"]),
            ),
            (
                &unrestricted_owner_kp,
                "tablet-all",
                "owner_device",
                json!([]),
            ),
            (
                &dev_server_kp,
                "dev-proj-x",
                "dev_server",
                json!(["proj-x"]),
            ),
            (
                &ephemeral_vm_kp,
                "vm-proj-x",
                "ephemeral_vm",
                json!(["proj-x"]),
            ),
        ] {
            let inv = call_daemon_rpc(
                &state,
                "mesh.invite",
                json!({
                    "peer_id": kp.public_key_hex(),
                    "label": label,
                    "trust_tier": tier,
                    "allowed_projects": projects,
                    "ttl_ms": 3_600_000,
                }),
            )
            .await;
            call_daemon_rpc(
                &state,
                "mesh.pair",
                json!({
                    "cert": inv["token"]["issued_cert"],
                    "direct_addrs": [],
                }),
            )
            .await;
        }

        let peer_store = state
            .load_persisted_peer_store()
            .await
            .expect("load peer store")
            .expect("peer store initialized");

        // For target project `Some("proj-x")`: CA, unrestricted OwnerDevice, scoped peer
        // OwnerDevice, AND scoped local OwnerDevice are all authorized; non-OwnerDevice peers
        // remain strictly excluded.
        let for_x = state
            .compute_authorized_owner_pubkeys(
                &peer_store,
                &ca_hex,
                &local_peer_id,
                Some("proj-x"),
                now_ms,
                None,
            )
            .await
            .expect("pubkeys for proj-x");
        assert!(for_x.contains(&ca_hex));
        assert!(for_x.contains(&unrestricted_owner_kp.public_key_hex()));
        assert!(for_x.contains(&scoped_owner_kp.public_key_hex()));
        assert!(for_x.contains(local_peer_id.as_str()));
        assert!(!for_x.contains(&dev_server_kp.public_key_hex()));
        assert!(!for_x.contains(&ephemeral_vm_kp.public_key_hex()));

        // For target project `Some("proj-y")`: ONLY CA and unrestricted OwnerDevice are
        // authorized; BOTH scoped peer OwnerDevice AND scoped local OwnerDevice are REJECTED.
        let for_y = state
            .compute_authorized_owner_pubkeys(
                &peer_store,
                &ca_hex,
                &local_peer_id,
                Some("proj-y"),
                now_ms,
                None,
            )
            .await
            .expect("pubkeys for proj-y");
        assert!(for_y.contains(&ca_hex));
        assert!(for_y.contains(&unrestricted_owner_kp.public_key_hex()));
        assert!(!for_y.contains(&scoped_owner_kp.public_key_hex()));
        assert!(!for_y.contains(local_peer_id.as_str()));
        assert!(!for_y.contains(&dev_server_kp.public_key_hex()));
        assert!(!for_y.contains(&ephemeral_vm_kp.public_key_hex()));

        // For target project `None`: BOTH scoped peer OwnerDevice AND scoped local OwnerDevice
        // MUST be rejected fail-closed; CA and unrestricted OwnerDevice remain authorized.
        let for_none = state
            .compute_authorized_owner_pubkeys(
                &peer_store,
                &ca_hex,
                &local_peer_id,
                None,
                now_ms,
                None,
            )
            .await
            .expect("pubkeys for None");
        assert!(for_none.contains(&ca_hex));
        assert!(for_none.contains(&unrestricted_owner_kp.public_key_hex()));
        assert!(!for_none.contains(&scoped_owner_kp.public_key_hex()));
        assert!(!for_none.contains(local_peer_id.as_str()));
        assert!(!for_none.contains(&dev_server_kp.public_key_hex()));
        assert!(!for_none.contains(&ephemeral_vm_kp.public_key_hex()));
    }

    #[tokio::test]
    async fn signed_mobile_approval_enforces_owner_device_allowed_projects_fail_closed() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let home_dir = tmp.path().join("home");
        let repo_x = tmp.path().join("repo-x");
        let repo_y = tmp.path().join("repo-y");
        fs::create_dir_all(&home_dir).expect("home_dir");
        init_test_git_repo(&repo_x);
        init_test_git_repo(&repo_y);

        let now_ms = 1_700_000_000_000;
        let clock = Arc::new(AtomicTestClock::new(now_ms));
        let cfg = crate::DaemonConfig::for_home_dir(&home_dir)
            .with_clock(Arc::clone(&clock) as Arc<dyn epsilon_core::Clock>)
            .with_enable_iroh_inbound_supervisor(false);
        let (state, _rx) = DaemonState::initialize(cfg).await.expect("init daemon");

        call_daemon_rpc(&state, "mesh.init", json!({ "label": "laptop" })).await;
        call_daemon_rpc(
            &state,
            "project.create",
            json!({
                "slug": "proj-x",
                "title": "Project X",
                "repo_path": repo_x.to_str().unwrap(),
            }),
        )
        .await;
        call_daemon_rpc(
            &state,
            "project.create",
            json!({
                "slug": "proj-y",
                "title": "Project Y",
                "repo_path": repo_y.to_str().unwrap(),
            }),
        )
        .await;

        let local_key = state
            .load_or_generate_bus_identity_key()
            .await
            .expect("local key");
        let local_peer_id = PeerId::from(local_key.public_key_hex());
        let ca_key = Ed25519KeyPair::load_from_file(&home_dir.join("mesh").join("ca.key"))
            .expect("load ca.key");

        let dev_requester_kp = Ed25519KeyPair::generate();
        let scoped_owner_kp = Ed25519KeyPair::generate();
        let unrestricted_owner_kp = Ed25519KeyPair::generate();

        for (kp, label, tier, projects) in [
            (&dev_requester_kp, "dev-requester", "dev_server", json!([])),
            (
                &scoped_owner_kp,
                "phone-proj-x",
                "owner_device",
                json!(["proj-x"]),
            ),
            (
                &unrestricted_owner_kp,
                "tablet-all",
                "owner_device",
                json!([]),
            ),
        ] {
            let inv = call_daemon_rpc(
                &state,
                "mesh.invite",
                json!({
                    "peer_id": kp.public_key_hex(),
                    "label": label,
                    "trust_tier": tier,
                    "allowed_projects": projects,
                    "ttl_ms": 3_600_000,
                }),
            )
            .await;
            call_daemon_rpc(
                &state,
                "mesh.pair",
                json!({
                    "cert": inv["token"]["issued_cert"],
                    "direct_addrs": [],
                }),
            )
            .await;
        }

        let enqueue_pending = |approval_id: &str, dispatch_id: &str, project: &str| {
            let state = Arc::clone(&state);
            let local_peer_id = local_peer_id.clone();
            let requester_peer = PeerId::from(dev_requester_kp.public_key_hex());
            let req = sign_dispatch_request(
                RemoteDispatchRequest {
                    dispatch_id: dispatch_id.to_owned(),
                    requester_peer,
                    target_peer: local_peer_id,
                    swarm_id: SwarmId::from(format!("sw-{project}")),
                    project: ProjectSlug::from(project),
                    op: RemoteDispatchOp::KillMember {
                        swarm_id: SwarmId::from(format!("sw-{project}")),
                        member_name: "ghost-worker".to_owned(),
                        force: false,
                        recursive: false,
                    },
                    issued_at_ms: now_ms,
                    expires_at_ms: now_ms + 300_000,
                    payload_sha256_hex: String::new(),
                    signature_hex: String::new(),
                },
                &dev_requester_kp,
            )
            .expect("sign dispatch request");
            let approval_id = approval_id.to_owned();
            async move {
                let mut store = state.load_approval_store().await.expect("load approvals");
                store
                    .enqueue_pending(
                        state.fs().as_ref(),
                        approval_id,
                        "dev-requester",
                        NodeTrustTier::DevServer,
                        req,
                        now_ms,
                    )
                    .await
                    .expect("enqueue pending approval")
            }
        };

        let sign_decision =
            |rec: &ApprovalRecord, kind: ApprovalDecisionKind, signer: &Ed25519KeyPair| {
                epsilon_core::sign_mobile_approval_decision(
                    SignedMobileApprovalDecision {
                        approval_id: rec.approval_id.clone(),
                        dispatch_id: rec.dispatch_id.clone(),
                        payload_sha256_hex: rec.payload_sha256_hex.clone(),
                        target_peer_id: local_peer_id.clone(),
                        decision: kind,
                        reason: Some("test-decision".to_owned()),
                        issued_at_ms: now_ms,
                        expires_at_ms: now_ms + 60_000,
                        owner_public_key_hex: signer.public_key_hex(),
                        signature_hex: String::new(),
                    },
                    signer,
                )
                .expect("sign mobile approval decision")
            };

        // 1. Project-scoped OwnerDevice (`["proj-x"]`) MUST be REJECTED when signing ApproveOnce
        //    OR Deny for an approval targeting `"proj-y"`.
        let appr_y_1 = enqueue_pending("appr-y-1", "disp-y-1", "proj-y").await;
        for kind in [
            ApprovalDecisionKind::ApproveOnce,
            ApprovalDecisionKind::Deny,
        ] {
            let forged = sign_decision(&appr_y_1, kind, &scoped_owner_kp);
            let err = state
                .apply_signed_mobile_approval(&forged, None)
                .await
                .expect_err("proj-x scoped OwnerDevice must be rejected for proj-y");
            assert!(
                err.message.contains("not an authorized"),
                "expected unauthorized error, got: {}",
                err.message
            );
        }
        // Pending approval for `"proj-y"` MUST remain untouched (`Pending`).
        let still_pending = state
            .load_approval_store()
            .await
            .expect("reload approvals")
            .get("appr-y-1")
            .expect("appr-y-1 exists")
            .status;
        assert_eq!(still_pending, ApprovalStatus::Pending);

        // 2. Same project-scoped OwnerDevice (`["proj-x"]`) SUCCEEDS for `"proj-x"`.
        let appr_x_1 = enqueue_pending("appr-x-1", "disp-x-1", "proj-x").await;
        let valid_x = sign_decision(
            &appr_x_1,
            ApprovalDecisionKind::ApproveOnce,
            &scoped_owner_kp,
        );
        let (decided_x, _ack_x) = state
            .apply_signed_mobile_approval(&valid_x, None)
            .await
            .expect("proj-x scoped OwnerDevice must succeed for proj-x");
        assert_eq!(decided_x.status, ApprovalStatus::ApprovedOnce);

        // 3. Unrestricted OwnerDevice (`allowed_projects = []`) SUCCEEDS for `"proj-y"`.
        let valid_y_unrestricted = sign_decision(
            &appr_y_1,
            ApprovalDecisionKind::ApproveOnce,
            &unrestricted_owner_kp,
        );
        let (decided_y_1, _ack_y_1) = state
            .apply_signed_mobile_approval(&valid_y_unrestricted, None)
            .await
            .expect("unrestricted OwnerDevice must succeed for proj-y");
        assert_eq!(decided_y_1.status, ApprovalStatus::ApprovedOnce);

        // 4. Mesh Root CA key SUCCEEDS for `"proj-y"`.
        let appr_y_2 = enqueue_pending("appr-y-2", "disp-y-2", "proj-y").await;
        let valid_y_ca = sign_decision(&appr_y_2, ApprovalDecisionKind::ApproveOnce, &ca_key);
        let (decided_y_2, _ack_y_2) = state
            .apply_signed_mobile_approval(&valid_y_ca, None)
            .await
            .expect("Mesh Root CA must succeed for proj-y");
        assert_eq!(decided_y_2.status, ApprovalStatus::ApprovedOnce);

        // 5. Re-issue local node cert as project-scoped (`["proj-x"]`): local bus key MUST be
        //    REJECTED for `"proj-y"` and SUCCEED for `"proj-x"`.
        let scoped_local_cert = epsilon_core::issue_root_node_cert(
            epsilon_proto::NodeCertClaims {
                cert_id: "local-scoped-cert".to_owned(),
                peer_id: local_peer_id.clone(),
                label: "laptop-scoped".to_owned(),
                trust_tier: NodeTrustTier::OwnerDevice,
                can_enroll_ephemeral: false,
                allowed_projects: vec![ProjectSlug::from("proj-x")],
                issued_at_ms: now_ms,
                expires_at_ms: now_ms + 3_600_000,
                delegation_depth: 0,
                issuer_cert_id: None,
            },
            &ca_key,
        )
        .expect("issue scoped local cert");
        fs::write(
            home_dir.join("mesh").join("node.cert.json"),
            serde_json::to_vec_pretty(&scoped_local_cert).expect("serialize local cert"),
        )
        .expect("write local cert");

        let appr_y_3 = enqueue_pending("appr-y-3", "disp-y-3", "proj-y").await;
        let local_for_y = sign_decision(&appr_y_3, ApprovalDecisionKind::Deny, &local_key);
        assert!(
            state
                .apply_signed_mobile_approval(&local_for_y, None)
                .await
                .is_err(),
            "scoped local OwnerDevice cert must be rejected for proj-y"
        );

        let appr_x_2 = enqueue_pending("appr-x-2", "disp-x-2", "proj-x").await;
        let local_for_x = sign_decision(&appr_x_2, ApprovalDecisionKind::Deny, &local_key);
        let (decided_x_2, _) = state
            .apply_signed_mobile_approval(&local_for_x, None)
            .await
            .expect("scoped local OwnerDevice cert must succeed for proj-x");
        assert_eq!(decided_x_2.status, ApprovalStatus::Denied);

        // 6. Corrupted approval records:
        //    (a) Inconsistent `record.project != record.request.project` -> fail closed for ALL
        //        signers (including scoped OwnerDevice and Root CA).
        //    (b) Absent/empty project (`""`) -> scoped OwnerDevice MUST be rejected fail-closed,
        //        while Root CA can still deny it.
        let mut mismatch_rec = appr_y_3.clone();
        mismatch_rec.approval_id = "appr-mismatch".to_owned();
        mismatch_rec.dispatch_id = "disp-mismatch".to_owned();
        mismatch_rec.request.dispatch_id = "disp-mismatch".to_owned();
        mismatch_rec.project = ProjectSlug::from("proj-x");
        mismatch_rec.request.project = ProjectSlug::from("proj-y");

        let mut unscoped_rec = appr_y_3.clone();
        unscoped_rec.approval_id = "appr-unscoped".to_owned();
        unscoped_rec.dispatch_id = "disp-unscoped".to_owned();
        unscoped_rec.request.dispatch_id = "disp-unscoped".to_owned();
        unscoped_rec.project = ProjectSlug::from("");
        unscoped_rec.request.project = ProjectSlug::from("");

        let approvals_path = home_dir.join("mesh").join("approvals.jsonl");
        let mut raw = fs::read_to_string(&approvals_path).expect("read approvals.jsonl");
        for corrupt in [&mismatch_rec, &unscoped_rec] {
            let mut val = serde_json::to_value(corrupt).expect("corrupt approval to value");
            val.as_object_mut()
                .expect("approval JSON object")
                .insert("kind".to_owned(), json!("enqueued"));
            let line = serde_json::to_string(&val).expect("serialize corrupt entry");
            raw.push_str(&line);
            raw.push('\n');
        }
        fs::write(&approvals_path, raw).expect("write corrupt entries");

        let mismatch_err = state
            .apply_signed_mobile_approval(
                &sign_decision(&mismatch_rec, ApprovalDecisionKind::Deny, &scoped_owner_kp),
                None,
            )
            .await
            .expect_err("inconsistent approval project must fail closed");
        assert!(
            mismatch_err.message.contains("inconsistent project"),
            "unexpected error: {}",
            mismatch_err.message
        );

        let unscoped_scoped_err = state
            .apply_signed_mobile_approval(
                &sign_decision(&unscoped_rec, ApprovalDecisionKind::Deny, &scoped_owner_kp),
                None,
            )
            .await
            .expect_err(
                "scoped OwnerDevice must fail closed when target project is absent/invalid",
            );
        assert!(
            unscoped_scoped_err.message.contains("not an authorized"),
            "unexpected error: {}",
            unscoped_scoped_err.message
        );

        // Root CA remains authorized to deny the unscoped record.
        let (denied_unscoped, _) = state
            .apply_signed_mobile_approval(
                &sign_decision(&unscoped_rec, ApprovalDecisionKind::Deny, &ca_key),
                None,
            )
            .await
            .expect("Root CA must remain authorized even when target project is absent");
        assert_eq!(denied_unscoped.status, ApprovalStatus::Denied);

        // 7. MUST-1: Browser-bound OwnerDevice peer (`bound_origin.is_some()`) MUST be excluded
        //    from `compute_authorized_owner_pubkeys(..., None)` and rejected by
        //    `apply_signed_mobile_approval(..., None)` (rendezvous / offline-note path), while
        //    explicitly allowed ONLY when `allow_browser_peer == Some(&browser_peer_id)`.
        let ca_hex = ca_key.public_key_hex();
        let mut peer_store = state
            .load_persisted_peer_store()
            .await
            .expect("load peer store")
            .expect("peer store present");
        let browser_kp = Ed25519KeyPair::from_secret_bytes(&[0xB7; 32]);
        let browser_cert = epsilon_core::issue_root_node_cert(
            epsilon_proto::NodeCertClaims {
                cert_id: "cert-browser-must1".to_owned(),
                peer_id: browser_kp.peer_id(),
                label: "browser-origin".to_owned(),
                trust_tier: NodeTrustTier::OwnerDevice,
                allowed_projects: Vec::new(),
                issued_at_ms: now_ms - 1_000,
                expires_at_ms: now_ms + 3_600_000,
                can_enroll_ephemeral: false,
                issuer_cert_id: None,
                delegation_depth: 0,
            },
            &ca_key,
        )
        .expect("browser cert");
        peer_store
            .upsert_peer(PeerRecord {
                peer_id: browser_kp.peer_id(),
                label: "browser-origin".to_owned(),
                trust_tier: NodeTrustTier::OwnerDevice,
                can_enroll_ephemeral: false,
                cert: browser_cert,
                direct_addrs: Vec::new(),
                relay_url: None,
                capabilities: epsilon_proto::NodeCapabilities::default(),
                revoked: false,
                enrolled_by_cert_id: None,
                paired_at_ms: now_ms,
                last_seen_ms: Some(now_ms),
                bound_origin: Some("https://app.epsilon.example".to_owned()),
                tunnel_x25519_pubkey_hex: None,
                webauthn_credential: None,
            })
            .expect("upsert browser peer");
        fs::write(
            home_dir.join("mesh").join("peers.json"),
            serde_json::to_vec_pretty(&peer_store).expect("ser peer store"),
        )
        .expect("write peers.json");

        let without_browser = state
            .compute_authorized_owner_pubkeys(
                &peer_store,
                &ca_hex,
                &local_peer_id,
                Some("proj-x"),
                now_ms,
                None,
            )
            .await
            .expect("pubkeys without browser");
        assert!(
            !without_browser.contains(&browser_kp.public_key_hex()),
            "browser peer MUST be excluded when allow_browser_peer is None"
        );
        let with_browser = state
            .compute_authorized_owner_pubkeys(
                &peer_store,
                &ca_hex,
                &local_peer_id,
                Some("proj-x"),
                now_ms,
                Some(&browser_kp.peer_id()),
            )
            .await
            .expect("pubkeys with explicit browser peer");
        assert!(
            with_browser.contains(&browser_kp.public_key_hex()),
            "browser peer MUST be included when explicitly authorized after WebAuthn UV=1"
        );

        let appr_browser = enqueue_pending("appr-browser-rv", "disp-browser-rv", "proj-x").await;
        let browser_dec = sign_decision(&appr_browser, ApprovalDecisionKind::Deny, &browser_kp);
        let err_rv = state
            .apply_signed_mobile_approval(&browser_dec, None)
            .await
            .expect_err("apply_signed_mobile_approval(..., None) MUST reject browser peer key");
        assert!(err_rv.message.contains("not an authorized"));
    }

    #[tokio::test]
    async fn scoped_owner_device_requester_blocked_from_cross_project_dispatch() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let home_dir = tmp.path().join("home");
        let repo_x = tmp.path().join("repo-x");
        let repo_y = tmp.path().join("repo-y");
        fs::create_dir_all(&home_dir).expect("home_dir");
        init_test_git_repo(&repo_x);
        init_test_git_repo(&repo_y);

        let now_ms = 1_700_000_000_000;
        let clock = Arc::new(AtomicTestClock::new(now_ms));
        let cfg = crate::DaemonConfig::for_home_dir(&home_dir)
            .with_clock(Arc::clone(&clock) as Arc<dyn epsilon_core::Clock>)
            .with_enable_iroh_inbound_supervisor(false);
        let (state, _rx) = DaemonState::initialize(cfg).await.expect("init daemon");

        call_daemon_rpc(&state, "mesh.init", json!({ "label": "dev-box" })).await;
        call_daemon_rpc(
            &state,
            "project.create",
            json!({
                "slug": "proj-x",
                "title": "Project X",
                "repo_path": repo_x.to_str().unwrap(),
            }),
        )
        .await;
        call_daemon_rpc(
            &state,
            "project.create",
            json!({
                "slug": "proj-y",
                "title": "Project Y",
                "repo_path": repo_y.to_str().unwrap(),
            }),
        )
        .await;

        let local_key = state
            .load_or_generate_bus_identity_key()
            .await
            .expect("local key");
        let local_peer_id = PeerId::from(local_key.public_key_hex());

        let scoped_owner_kp = Ed25519KeyPair::generate();
        // Explicitly allow this peer with `auto` policy — proving `allowed_projects`
        // still blocks cross-project dispatch fail-closed!
        call_daemon_rpc(
            &state,
            "policy.set",
            json!({
                "peer": {
                    "peer_id": scoped_owner_kp.public_key_hex(),
                    "mode": "auto",
                }
            }),
        )
        .await;
        let inv = call_daemon_rpc(
            &state,
            "mesh.invite",
            json!({
                "peer_id": scoped_owner_kp.public_key_hex(),
                "label": "scoped-owner",
                "trust_tier": "owner_device",
                "allowed_projects": ["proj-x"],
                "ttl_ms": 3_600_000,
            }),
        )
        .await;
        call_daemon_rpc(
            &state,
            "mesh.pair",
            json!({
                "cert": inv["token"]["issued_cert"],
                "direct_addrs": [],
            }),
        )
        .await;

        let requester_peer = PeerId::from(scoped_owner_kp.public_key_hex());
        let cross_project_req = sign_dispatch_request(
            RemoteDispatchRequest {
                dispatch_id: "disp-cross-proj".to_owned(),
                requester_peer: requester_peer.clone(),
                target_peer: local_peer_id,
                swarm_id: SwarmId::from("sw-y"),
                project: ProjectSlug::from("proj-y"),
                op: RemoteDispatchOp::KillMember {
                    swarm_id: SwarmId::from("sw-y"),
                    member_name: "worker-1".to_owned(),
                    force: false,
                    recursive: false,
                },
                issued_at_ms: now_ms,
                expires_at_ms: now_ms + 300_000,
                payload_sha256_hex: String::new(),
                signature_hex: String::new(),
            },
            &scoped_owner_kp,
        )
        .expect("sign cross-project request");

        let ack = state
            .handle_inbound_dispatch_request(&requester_peer, cross_project_req)
            .await
            .expect("handle_inbound_dispatch_request");
        match ack.status {
            DispatchAckStatus::Denied { reason } => {
                assert!(
                    reason.contains("not authorized for project 'proj-y'"),
                    "unexpected deny reason: {reason}"
                );
            }
            other => panic!("expected Denied for cross-project scoped OwnerDevice, got {other:?}"),
        }
    }

    #[test]
    fn filter_remote_inbox_fetch_fails_closed_on_pr02_fallback_and_none_eq_none_sealed() {
        let peer_id = PeerId::parse("11".repeat(32)).unwrap();
        let make_item = |id: &str, slug: Option<&str>, sealed: bool| {
            let mut metadata = BTreeMap::new();
            if sealed {
                metadata.insert(
                    epsilon_core::META_PROJECT_SEALED.to_owned(),
                    "true".to_owned(),
                );
            }
            epsilon_proto::InboxProjectionItem {
                id: id.to_owned(),
                card_id: Some(id.to_owned()),
                approval_id: None,
                tier: epsilon_proto::InboxTier::Questions,
                item_kind: Some(epsilon_proto::InboxItemKind::Card),
                card_kind: Some("question".to_owned()),
                scope_id: None,
                swarm_id: None,
                project_slug: slug.map(|s| ProjectSlug::parse(s).unwrap()),
                peer_id: Some(peer_id.clone()),
                node_label: Some("peer-b".to_owned()),
                title: format!("title-{id}"),
                summary: String::new(),
                from: Some("coordinator".to_owned()),
                delegated_by: None,
                thread_id: None,
                target_op_id: None,
                status: "open".to_owned(),
                snoozed_until_ms: None,
                wake_on_activity: false,
                created_at_ms: 1000,
                updated_at_ms: 1000,
                expires_at_ms: None,
                metadata,
            }
        };

        // 1. Mixed-version older (e.g. 1e87907c) peer returning `"projection"` with `project_slug`
        //    on a remote-only `Sealed` project, WITHOUT `project_sealed` and WITHOUT
        //    `verified_standard_projects`: MUST fail closed for Global CoS & ordinary agents while
        //    HumanOperator retains full visibility!
        let kp = Ed25519KeyPair::generate();
        let old_peer_id = kp.peer_id();
        let cert = epsilon_core::issue_root_node_cert(
            epsilon_proto::NodeCertClaims {
                cert_id: "c-old".to_owned(),
                peer_id: old_peer_id.clone(),
                label: "old-peer".to_owned(),
                trust_tier: NodeTrustTier::DevServer,
                can_enroll_ephemeral: false,
                allowed_projects: Vec::new(),
                issued_at_ms: 100,
                expires_at_ms: 999_999,
                delegation_depth: 0,
                issuer_cert_id: None,
            },
            &kp,
        )
        .expect("cert");
        let old_peer = PeerRecord {
            peer_id: old_peer_id,
            label: "old-peer".to_owned(),
            trust_tier: NodeTrustTier::DevServer,
            can_enroll_ephemeral: false,
            cert,
            direct_addrs: Vec::new(),
            relay_url: None,
            capabilities: epsilon_proto::NodeCapabilities::default(),
            revoked: false,
            enrolled_by_cert_id: None,
            paired_at_ms: 1000,
            last_seen_ms: None,
            bound_origin: None,
            tunnel_x25519_pubkey_hex: None,
            webauthn_credential: None,
        };
        let old_peer_remote_val = json!({
            "projection": InboxProjectionSnapshot::from_items(
                vec![make_item("card-old-remote-sealed", Some("remote-only-vault"), false)],
                1000,
                1,
                None,
            ),
            "open_cards": [],
            "approvals": [],
            "items": [],
        });
        let human_old =
            parse_remote_inbox_response(&old_peer, &old_peer_remote_val, 1000, true, false);
        assert_eq!(
            human_old.status.item_count, 1,
            "HumanOperator still sees old peer items"
        );
        assert!(!human_old.has_boundary_attestation);

        let mut agent_old = human_old;
        filter_remote_inbox_fetch_for_agent(&mut agent_old, &BTreeSet::new(), None, true);
        assert_eq!(
            agent_old.status.item_count, 0,
            "Global CoS MUST fail closed on mixed-version peer lacking positive Standard attestation"
        );
        assert!(agent_old.snapshot.is_none());

        // 2. Authoritative Phase-1+ snapshot containing:
        //    - positive `project_sealed = "true"` with `project_slug = None` (None == None trap!)
        //    - positive `project_sealed = "true"` with `project_slug = Some("vault")`
        //    - unclassified `project_slug = None`
        //    - unattested `project_slug = Some("ghost-proj")` (not in verified_standard_projects)
        //    - positively attested `Standard` `project_slug = Some("open-proj")` (project_sealed absent!)
        //    Global CoS (`caller_owner = None, is_global_cos = true`) MUST see ONLY `open-proj`
        //    and `item_count == 1`!
        let mut verified_std = BTreeSet::new();
        verified_std.insert(ProjectSlug::parse("open-proj").unwrap());
        let mut auth_fetch = RemotePeerInboxFetch {
            status: RemoteInboxNodeStatus {
                peer_id: peer_id.clone(),
                node_label: "peer-b".to_owned(),
                ok: true,
                error: None,
                item_count: 5,
            },
            snapshot: Some(InboxProjectionSnapshot::from_items(
                vec![
                    make_item("card-sealed-none", None, true),
                    make_item("card-sealed-vault", Some("vault"), true),
                    make_item("card-unclassified", None, false),
                    make_item("card-ghost-unattested", Some("ghost-proj"), false),
                    make_item("card-standard-open", Some("open-proj"), false),
                ],
                1000,
                1,
                None,
            )),
            approvals: Vec::new(),
            remote_pending_approvals: 0,
            open_cards: Vec::new(),
            legacy_items: Vec::new(),
            has_boundary_attestation: true,
            verified_standard_projects: verified_std,
        };
        filter_remote_inbox_fetch_for_agent(&mut auth_fetch, &BTreeSet::new(), None, true);
        assert_eq!(auth_fetch.status.item_count, 1);
        let kept_ids: Vec<&str> = auth_fetch
            .snapshot
            .as_ref()
            .unwrap()
            .items
            .iter()
            .map(|i| i.id.as_str())
            .collect();
        assert_eq!(kept_ids, vec!["card-standard-open"]);
    }
}
