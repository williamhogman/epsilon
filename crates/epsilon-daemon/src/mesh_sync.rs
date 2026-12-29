//! Live multi-master swarm board synchronization (`RendezvousSyncSupervisor`, `swarm.sync.*` RPCs)
//! and Personal Mesh `ALPN_MESH_CTRL` frame helpers (`[D40]`, `[D52]`, `[D69]`, `[D71]`, `PR-06`,
//! `PR-08`, ADR 0016, ADR 0019).

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::fmt;
use std::sync::Arc;
use std::sync::atomic::{Ordering, compiler_fence};
use std::time::Duration;

use epsilon_bus::{
    AuthorizedNode, CHACHA20_POLY1305_KEY_LEN, ChaCha20Poly1305Cipher, Ed25519Verifier,
    RendezvousClient, SwarmKey,
};
use epsilon_core::{
    AppliedSyncOutcome, BusTransport, CoreError, CoreResult, WakeUpDelivery, join_posix_path,
    validate_project_slug, verify_signed_peer_endpoint_record,
};
use epsilon_proto::{
    ALPN_MESH_CTRL, ALPN_RPC_PROXY, ALPN_SWARM_SYNC, BoardEntry, BoardMessage, CosBoundaryPolicy,
    EpochFenceNotice, NodeTrustTier, PeerId, ProjectSpendReport, RemoteProjectSummary,
    ReplicationScope, RpcError, ScopeId, SignedPeerEndpointRecord, StreamScope, SwarmId,
    SyncEnvelope, UserAgentBackupSnapshot,
};
use futures::FutureExt;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use tokio::sync::{Mutex as AsyncMutex, watch};
use tokio::task::JoinHandle;
use tracing::warn;

use crate::state::{DaemonState, map_core_err, parse_params, validate_id_slug};

/// Proposed default polling interval for an opt-in [`RendezvousSyncSupervisor`] (5 seconds).
pub const DEFAULT_SYNC_POLL_INTERVAL_MS: u64 = 5_000;

/// Minimum permitted polling interval for [`RendezvousSyncSupervisor`] (`PR-08`).
pub const MIN_SYNC_POLL_INTERVAL_MS: u64 = 10;

/// Maximum permitted polling interval for [`RendezvousSyncSupervisor`] (1 hour, `PR-08`).
pub const MAX_SYNC_POLL_INTERVAL_MS: u64 = 3_600_000;

/// Maximum accepted inbound `ALPN_MESH_CTRL` or `ALPN_SWARM_SYNC` JSON frame size (4 MiB, `PR-08`).
pub(crate) const MAX_SYNC_FRAME_BYTES: usize = 4 * 1024 * 1024;

/// Maximum number of buffered `iroh` frames drained in one non-blocking `swarm.sync.pull` pass.
const MAX_DIRECT_DRAIN_FRAMES: usize = 256;

/// Bounded per-swarm / per-ALPN demux queue capacity (`PR-08`).
const MAX_DEMUX_QUEUE_PER_KEY: usize = 256;

/// Bounded distinct swarm / ALPN key count in [`InboundBusDemux`] (`PR-08`).
const MAX_DEMUX_KEYS: usize = 256;

/// Daemon-owned inbound `IrohBusTransport` frame demultiplexer (`[D66]`, `[D71]`, `PR-08`).
///
/// Ensures draining the singleton `IrohBusTransport::recv_frame` inbox for one swarm never drops
/// frames destined for another `SwarmId`, `ALPN_MESH_CTRL` (`ProjectCatalogResponse`, `EpochFence`),
/// `ALPN_FILE_TRANSFER`, `ALPN_DISPATCH`, or `ALPN_RPC_PROXY`.
#[derive(Debug, Default)]
pub(crate) struct InboundBusDemux {
    swarm_sync: BTreeMap<SwarmId, VecDeque<(PeerId, SyncEnvelope)>>,
    mesh_ctrl: VecDeque<(PeerId, Vec<u8>)>,
    rpc_proxy: VecDeque<(PeerId, Vec<u8>, Option<AuthorizedNode>)>,
    other_alpn: BTreeMap<String, VecDeque<(PeerId, Vec<u8>)>>,
}

impl InboundBusDemux {
    fn push_swarm_sync(&mut self, from: PeerId, env: SyncEnvelope) {
        if !self.swarm_sync.contains_key(&env.swarm_id) && self.swarm_sync.len() >= MAX_DEMUX_KEYS {
            return;
        }
        let q = self.swarm_sync.entry(env.swarm_id.clone()).or_default();
        if q.len() >= MAX_DEMUX_QUEUE_PER_KEY {
            q.pop_front();
        }
        q.push_back((from, env));
    }

    fn push_mesh_ctrl(&mut self, from: PeerId, payload: Vec<u8>) {
        if self.mesh_ctrl.len() >= MAX_DEMUX_QUEUE_PER_KEY {
            self.mesh_ctrl.pop_front();
        }
        self.mesh_ctrl.push_back((from, payload));
    }

    fn push_rpc_proxy(
        &mut self,
        from: PeerId,
        payload: Vec<u8>,
        auth_node: Option<AuthorizedNode>,
    ) {
        if self.rpc_proxy.len() >= MAX_DEMUX_QUEUE_PER_KEY {
            self.rpc_proxy.pop_front();
        }
        self.rpc_proxy.push_back((from, payload, auth_node));
    }

    fn push_other_alpn(&mut self, alpn: String, from: PeerId, payload: Vec<u8>) {
        if !self.other_alpn.contains_key(&alpn) && self.other_alpn.len() >= MAX_DEMUX_KEYS {
            return;
        }
        let q = self.other_alpn.entry(alpn).or_default();
        if q.len() >= MAX_DEMUX_QUEUE_PER_KEY {
            q.pop_front();
        }
        q.push_back((from, payload));
    }

    pub(crate) fn push_raw_frame(&mut self, from_peer: PeerId, alpn: String, payload: Vec<u8>) {
        self.push_authenticated_frame(from_peer, alpn, payload, None);
    }

    pub(crate) fn push_authenticated_frame(
        &mut self,
        from_peer: PeerId,
        alpn: String,
        payload: Vec<u8>,
        auth_node: Option<AuthorizedNode>,
    ) {
        if alpn == ALPN_SWARM_SYNC {
            match serde_json::from_slice::<SyncEnvelope>(&payload) {
                Ok(env) => self.push_swarm_sync(from_peer, env),
                Err(err) => {
                    warn!(
                        "discarding malformed direct ALPN_SWARM_SYNC frame from '{from_peer}': {err}"
                    );
                }
            }
        } else if alpn == ALPN_MESH_CTRL {
            self.push_mesh_ctrl(from_peer, payload);
        } else if alpn == ALPN_RPC_PROXY {
            self.push_rpc_proxy(from_peer, payload, auth_node);
        } else {
            self.push_other_alpn(alpn, from_peer, payload);
        }
    }
}

/// Wire control-plane messages exchanged over `ALPN_MESH_CTRL` (`[D66]`, `[D69]`, `[D71]`, ADR 0019,
/// ADR 0024).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum MeshControlFrame {
    /// Request a paired peer's registered project summaries for cross-node `ProjectSlug` resolution.
    ProjectCatalogRequest { request_id: String },
    /// Response advertising a peer's registered projects and normalized git remotes.
    ProjectCatalogResponse {
        request_id: String,
        projects: Vec<RemoteProjectSummary>,
    },
    /// Broadcast of a signed monotonic [`EpochFenceNotice`] after persistent CoS / User Agent migration.
    EpochFence { notice: EpochFenceNotice },
    /// Signed CoS backup snapshot (`session.jsonl` + `memory/MEMORY.md`) pushed during handover.
    CosBackup { snapshot: UserAgentBackupSnapshot },
    /// Best-effort cross-node project token spend report (`[D71]`, ADR 0019).
    BudgetSpendReport { reports: Vec<ProjectSpendReport> },
    /// Layer-C signed peer endpoint gossip announcing updated direct addresses / relay URL
    /// across restarts and network changes (ADR 0024).
    EndpointAnnounce {
        endpoint_record: SignedPeerEndpointRecord,
    },
    /// Forward-compatible fallback for unrecognized future `ALPN_MESH_CTRL` frame kinds (ADR 0024).
    #[serde(other)]
    Unknown,
}

/// Durable non-secret per-swarm rendezvous cursor and push-deduplication state stored in
/// `<swarm_dir>/sync_state.json`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
struct PersistedSwarmSyncState {
    #[serde(default)]
    last_poll_seq: u64,
    #[serde(default)]
    last_push_seq: u64,
    #[serde(default)]
    pushed_op_ids: BTreeSet<String>,
}

/// Cleanly cancellable opt-in background supervisor pushing un-pushed local `sync_log.jsonl`
/// envelopes and polling/decrypting/applying remote envelopes from a user-configured zero-knowledge
/// rendezvous server (`[D8]`, `[D40]`, `[D52]`, `[D71]`).
pub struct RendezvousSyncSupervisor {
    shutdown_tx: watch::Sender<bool>,
    handle: JoinHandle<()>,
}

impl fmt::Debug for RendezvousSyncSupervisor {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RendezvousSyncSupervisor")
            .field("finished", &self.handle.is_finished())
            .finish()
    }
}

impl RendezvousSyncSupervisor {
    /// Spawn a background sync loop for `swarm_id` running every `poll_interval_ms` until stopped.
    pub fn spawn(state: Arc<DaemonState>, swarm_id: SwarmId, poll_interval_ms: u64) -> Self {
        let (shutdown_tx, mut shutdown_rx) = watch::channel(false);
        let interval_ms =
            poll_interval_ms.clamp(MIN_SYNC_POLL_INTERVAL_MS, MAX_SYNC_POLL_INTERVAL_MS);
        let handle = tokio::spawn(async move {
            let mut ticker = tokio::time::interval(Duration::from_millis(interval_ms));
            ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
            loop {
                if *shutdown_rx.borrow() {
                    break;
                }
                tokio::select! {
                    _ = ticker.tick() => {
                        if *shutdown_rx.borrow() || state.is_draining() {
                            break;
                        }
                        if let Err(err) = state.run_swarm_sync_cycle(&swarm_id).await {
                            warn!("rendezvous sync supervisor cycle for swarm '{swarm_id}' failed: {err}");
                        }
                    }
                    changed = shutdown_rx.changed() => {
                        if changed.is_err() || *shutdown_rx.borrow() {
                            break;
                        }
                    }
                }
            }
        });
        Self {
            shutdown_tx,
            handle,
        }
    }

    pub fn is_running(&self) -> bool {
        !self.handle.is_finished() && !*self.shutdown_tx.borrow()
    }

    /// Signal shutdown and await clean task termination.
    pub async fn stop(self) {
        let _ = self.shutdown_tx.send(true);
        let _ = self.handle.await;
    }
}

/// Per-swarm in-memory sync runtime held by [`DaemonState`].
pub(crate) struct SwarmSyncRuntime {
    rendezvous_url: String,
    client: RendezvousClient,
    swarm_key: Arc<SwarmKey>,
    poll_interval_ms: u64,
    op_lock: Arc<AsyncMutex<()>>,
    supervisor: Option<RendezvousSyncSupervisor>,
}

impl SwarmSyncRuntime {
    pub(crate) async fn stop_supervisor(&mut self) {
        if let Some(sup) = self.supervisor.take() {
            sup.stop().await;
        }
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SwarmSyncConfigureParams {
    swarm_id: SwarmId,
    rendezvous_url: String,
    key_hex: String,
    #[serde(default)]
    poll_interval_ms: Option<u64>,
    #[serde(default)]
    start_supervisor: Option<bool>,
}

impl fmt::Debug for SwarmSyncConfigureParams {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SwarmSyncConfigureParams")
            .field("swarm_id", &self.swarm_id)
            .field("rendezvous_url", &self.rendezvous_url)
            .field("key_hex", &"<redacted>")
            .field("poll_interval_ms", &self.poll_interval_ms)
            .field("start_supervisor", &self.start_supervisor)
            .finish()
    }
}

impl Drop for SwarmSyncConfigureParams {
    fn drop(&mut self) {
        zeroize_string(&mut self.key_hex);
    }
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct SwarmSyncIdParams {
    swarm_id: SwarmId,
}

#[derive(Debug, Clone)]
struct PushSummary {
    pushed_count: usize,
    last_seq: u64,
    pushed_op_ids: Vec<String>,
    direct_sent_count: usize,
}

struct PendingWakeupBatch {
    from: String,
    msg_seq: u64,
    wake_ups: Vec<WakeUpDelivery>,
    member_meta: BTreeMap<String, (String, String)>,
    guards: Vec<crate::state::WakeupGuard>,
}

#[derive(Debug, Clone)]
struct PullSummary {
    applied_count: usize,
    duplicate_count: usize,
    last_poll_seq: u64,
    new_messages: Vec<BoardMessage>,
    new_entries: Vec<BoardEntry>,
    wake_ups: Vec<WakeUpDelivery>,
}

impl DaemonState {
    // -------------------------------------------------------------------------
    // `swarm.sync.*` JSON-RPC handlers (`PR-08`, `[D40]`, `[D52]`, `[D71]`)
    // -------------------------------------------------------------------------

    pub(crate) async fn rpc_swarm_sync_configure(
        self: &Arc<Self>,
        params: Value,
    ) -> Result<Value, RpcError> {
        let params: SwarmSyncConfigureParams = parse_params(params)?;
        validate_id_slug("swarm_id", params.swarm_id.as_str())?;
        let _swarm_arc = self.get_swarm(&params.swarm_id).await?;

        let poll_interval_ms = params
            .poll_interval_ms
            .unwrap_or(DEFAULT_SYNC_POLL_INTERVAL_MS);
        if !(MIN_SYNC_POLL_INTERVAL_MS..=MAX_SYNC_POLL_INTERVAL_MS).contains(&poll_interval_ms) {
            return Err(RpcError::new(
                RpcError::INVALID_PARAMS,
                format!(
                    "poll_interval_ms must be in {MIN_SYNC_POLL_INTERVAL_MS}..={MAX_SYNC_POLL_INTERVAL_MS} (got {poll_interval_ms})"
                ),
            ));
        }

        let swarm_key = Arc::new(parse_swarm_key_hex(&params.key_hex)?);
        let client = RendezvousClient::new(&params.rendezvous_url).map_err(map_core_err)?;
        let canonical_url = client.base_url().to_owned();
        let start_supervisor = params.start_supervisor.unwrap_or(false);

        // Stop any existing supervisor outside the map lock so we never hold `swarm_syncs` across await.
        let prev_runtime = {
            let mut syncs = self.swarm_syncs_map().lock().await;
            syncs.remove(&params.swarm_id)
        };
        if let Some(mut prev) = prev_runtime {
            prev.stop_supervisor().await;
        }

        let supervisor_running = {
            let mut syncs = self.swarm_syncs_map().lock().await;
            syncs.insert(
                params.swarm_id.clone(),
                SwarmSyncRuntime {
                    rendezvous_url: canonical_url.clone(),
                    client,
                    swarm_key,
                    poll_interval_ms,
                    op_lock: Arc::new(AsyncMutex::new(())),
                    supervisor: None,
                },
            );
            if start_supervisor {
                let sup = RendezvousSyncSupervisor::spawn(
                    Arc::clone(self),
                    params.swarm_id.clone(),
                    poll_interval_ms,
                );
                let running = sup.is_running();
                if let Some(rt) = syncs.get_mut(&params.swarm_id) {
                    rt.supervisor = Some(sup);
                }
                running
            } else {
                false
            }
        };

        Ok(json!({
            "swarm_id": params.swarm_id,
            "configured": true,
            "rendezvous_url": canonical_url,
            "poll_interval_ms": poll_interval_ms,
            "supervisor_running": supervisor_running,
        }))
    }

    pub(crate) async fn rpc_swarm_sync_push(
        self: &Arc<Self>,
        params: Value,
    ) -> Result<Value, RpcError> {
        let params: SwarmSyncIdParams = parse_params(params)?;
        validate_id_slug("swarm_id", params.swarm_id.as_str())?;
        let summary = self
            .push_swarm_sync(&params.swarm_id)
            .await
            .map_err(map_core_err)?;
        Ok(json!({
            "swarm_id": params.swarm_id,
            "pushed_count": summary.pushed_count,
            "last_seq": summary.last_seq,
            "pushed_op_ids": summary.pushed_op_ids,
            "direct_sent_count": summary.direct_sent_count,
        }))
    }

    pub(crate) async fn rpc_swarm_sync_pull(
        self: &Arc<Self>,
        params: Value,
    ) -> Result<Value, RpcError> {
        let params: SwarmSyncIdParams = parse_params(params)?;
        validate_id_slug("swarm_id", params.swarm_id.as_str())?;
        let summary = self
            .pull_swarm_sync(&params.swarm_id)
            .await
            .map_err(map_core_err)?;
        Ok(json!({
            "swarm_id": params.swarm_id,
            "applied_count": summary.applied_count,
            "duplicate_count": summary.duplicate_count,
            "last_poll_seq": summary.last_poll_seq,
            "new_messages": summary.new_messages,
            "new_entries": summary.new_entries,
            "wake_ups": summary.wake_ups,
        }))
    }

    pub(crate) async fn rpc_swarm_sync_status(
        self: &Arc<Self>,
        params: Value,
    ) -> Result<Value, RpcError> {
        let params: SwarmSyncIdParams = parse_params(params)?;
        validate_id_slug("swarm_id", params.swarm_id.as_str())?;
        let swarm_arc = self.get_swarm(&params.swarm_id).await?;

        let (
            swarm_dir,
            sync_log_len,
            seen_op_count,
            canonical_board_count,
            local_board_count,
            revoked_cert_count,
            open_decisions_count,
        ) = {
            let swarm = swarm_arc.lock().await;
            (
                swarm.swarm_dir().to_owned(),
                swarm.sync_state().ops().len(),
                swarm.sync_state().seen_op_ids().len(),
                swarm.canonical_board_messages().len(),
                swarm.board_tail(0).len(),
                swarm.sync_state().revoked_certs().len(),
                swarm.open_decisions().len(),
            )
        };

        let persisted = self
            .load_swarm_sync_state(&swarm_dir)
            .await
            .map_err(map_core_err)?;

        let (configured, rendezvous_url, poll_interval_ms, supervisor_running) = {
            let syncs = self.swarm_syncs_map().lock().await;
            if let Some(rt) = syncs.get(&params.swarm_id) {
                (
                    true,
                    Some(rt.rendezvous_url.clone()),
                    Some(rt.poll_interval_ms),
                    rt.supervisor
                        .as_ref()
                        .is_some_and(RendezvousSyncSupervisor::is_running),
                )
            } else {
                (false, None, None, false)
            }
        };

        Ok(json!({
            "swarm_id": params.swarm_id,
            "configured": configured,
            "rendezvous_url": rendezvous_url,
            "poll_interval_ms": poll_interval_ms,
            "sync_log_len": sync_log_len,
            "seen_op_count": seen_op_count,
            "pushed_op_count": persisted.pushed_op_ids.len(),
            "last_poll_seq": persisted.last_poll_seq,
            "last_push_seq": persisted.last_push_seq,
            "supervisor_running": supervisor_running,
            "canonical_board_count": canonical_board_count,
            "local_board_count": local_board_count,
            "revoked_cert_count": revoked_cert_count,
            "open_decisions_count": open_decisions_count,
        }))
    }

    // -------------------------------------------------------------------------
    // Core Push / Pull / Supervisor Cycle Helpers
    // -------------------------------------------------------------------------

    async fn run_swarm_sync_cycle(self: &Arc<Self>, swarm_id: &SwarmId) -> CoreResult<()> {
        let _ = self.push_swarm_sync(swarm_id).await?;
        let _ = self.pull_swarm_sync(swarm_id).await?;
        Ok(())
    }

    async fn push_swarm_sync(self: &Arc<Self>, swarm_id: &SwarmId) -> CoreResult<PushSummary> {
        let swarm_arc = self
            .get_swarm(swarm_id)
            .await
            .map_err(|err| CoreError::NotFound(err.message))?;

        let (client, swarm_key, op_lock) = {
            let syncs = self.swarm_syncs_map().lock().await;
            let rt = syncs.get(swarm_id).ok_or_else(|| {
                CoreError::InvalidState(format!(
                    "swarm '{swarm_id}' sync is not configured (call `swarm.sync.configure` first)"
                ))
            })?;
            (
                rt.client.clone(),
                Arc::clone(&rt.swarm_key),
                Arc::clone(&rt.op_lock),
            )
        };

        let _op_guard = op_lock.lock().await;

        let (swarm_dir, project_slug, pending_envelopes) = {
            let swarm = swarm_arc.lock().await;
            let dir = swarm.swarm_dir().to_owned();
            let project = swarm.roster().project.clone();
            let persisted = self.load_swarm_sync_state(&dir).await?;
            let missing = swarm.sync_diff_missing(&persisted.pushed_op_ids);
            (dir, project, missing)
        };

        let mut persisted = self.load_swarm_sync_state(&swarm_dir).await?;
        let local_kp = self
            .load_or_generate_bus_identity_key()
            .await
            .map_err(|err| CoreError::InvalidState(err.message))?;
        let local_peer = local_kp.peer_id();

        let mut pushed_op_ids = Vec::new();
        let mut last_seq = persisted.last_push_seq;
        let mut direct_sent_count = 0usize;

        let transport_opt = self.iroh_transport().await;
        let active_peers: Vec<PeerId> = if transport_opt.is_some() {
            self.active_paired_peer_ids().await?
        } else {
            Vec::new()
        };

        for env in pending_envelopes {
            if persisted.pushed_op_ids.contains(&env.op_id) {
                continue;
            }
            let plaintext = serde_json::to_vec(&env).map_err(|err| {
                CoreError::InvalidEntry(format!("serialize SyncEnvelope failed: {err}"))
            })?;
            let nonce = ChaCha20Poly1305Cipher::try_generate_nonce()?;
            let now_ms = self.clock().now_ms();
            let seq = client
                .post_encrypted(
                    swarm_id,
                    &local_peer,
                    &swarm_key,
                    &nonce,
                    &plaintext,
                    now_ms,
                )
                .await?;

            // Best-effort direct `ALPN_SWARM_SYNC` push to paired peers when a live iroh
            // transport is running and authorized for this swarm.
            if let Some(ref transport) = transport_opt {
                for peer_id in &active_peers {
                    if *peer_id == local_peer {
                        continue;
                    }
                    if transport
                        .send_scoped_frame(
                            peer_id,
                            ALPN_SWARM_SYNC,
                            StreamScope::Swarm {
                                swarm_id: swarm_id.clone(),
                                project: project_slug.clone(),
                            },
                            &plaintext,
                        )
                        .await
                        .is_ok()
                    {
                        direct_sent_count += 1;
                    }
                }
            }

            last_seq = last_seq.max(seq);
            persisted.last_push_seq = last_seq;
            persisted.pushed_op_ids.insert(env.op_id.clone());
            pushed_op_ids.push(env.op_id);
        }

        if !pushed_op_ids.is_empty() {
            self.save_swarm_sync_state(&swarm_dir, &persisted).await?;
        }

        Ok(PushSummary {
            pushed_count: pushed_op_ids.len(),
            last_seq,
            pushed_op_ids,
            direct_sent_count,
        })
    }

    /// Drain all currently buffered frames from the singleton `IrohBusTransport` inbox into the
    /// daemon-owned [`InboundBusDemux`] without dropping frames belonging to other swarms or ALPNs.
    pub async fn drain_iroh_inbox_into_demux(&self) -> CoreResult<usize> {
        if self.is_iroh_inbound_supervisor_active() {
            return Ok(0);
        }
        let Some(transport) = self.iroh_transport().await else {
            return Ok(0);
        };
        let mut drained = 0usize;
        for _ in 0..MAX_DIRECT_DRAIN_FRAMES {
            let maybe_ready = transport.recv_authenticated_frame().now_or_never();
            let Some(frame_res) = maybe_ready else {
                break;
            };
            let Some(auth_frame) = frame_res? else {
                break;
            };
            if auth_frame.payload.len() > MAX_SYNC_FRAME_BYTES {
                return Err(CoreError::InvalidState(format!(
                    "inbound frame on '{}' exceeded {MAX_SYNC_FRAME_BYTES} bytes",
                    auth_frame.alpn
                )));
            }
            let mut demux = self.inbound_bus_demux().lock().await;
            demux.push_authenticated_frame(
                auth_frame.from,
                auth_frame.alpn,
                auth_frame.payload,
                auth_frame.auth_node,
            );
            drained += 1;
        }
        Ok(drained)
    }

    /// Take all demux-buffered direct `ALPN_SWARM_SYNC` envelopes destined for `swarm_id`.
    pub async fn take_buffered_swarm_sync_frames(
        &self,
        swarm_id: &SwarmId,
    ) -> Vec<(PeerId, SyncEnvelope)> {
        let mut demux = self.inbound_bus_demux().lock().await;
        demux
            .swarm_sync
            .remove(swarm_id)
            .map(|q| q.into_iter().collect())
            .unwrap_or_default()
    }

    /// Take all demux-buffered `ALPN_MESH_CTRL` frames without dropping any other ALPNs or swarms.
    pub async fn take_buffered_mesh_ctrl_frames(&self) -> Vec<(PeerId, Vec<u8>)> {
        let mut demux = self.inbound_bus_demux().lock().await;
        std::mem::take(&mut demux.mesh_ctrl).into_iter().collect()
    }

    /// Take all demux-buffered frames for a non-sync ALPN (e.g. `ALPN_FILE_TRANSFER`,
    /// `ALPN_DISPATCH`, `ALPN_RPC_PROXY`).
    pub async fn take_buffered_alpn_frames(&self, alpn: &str) -> Vec<(PeerId, Vec<u8>)> {
        let mut demux = self.inbound_bus_demux().lock().await;
        if alpn == ALPN_RPC_PROXY {
            return std::mem::take(&mut demux.rpc_proxy)
                .into_iter()
                .map(|(from, payload, _)| (from, payload))
                .collect();
        }
        demux
            .other_alpn
            .remove(alpn)
            .map(|q| q.into_iter().collect())
            .unwrap_or_default()
    }

    /// Take all demux-buffered `ALPN_RPC_PROXY` frames preserving their handshake-verified
    /// [`AuthorizedNode`] claims (`SEC-02`, ADR 0024).
    pub(crate) async fn take_buffered_rpc_proxy_frames(
        &self,
    ) -> Vec<(PeerId, Vec<u8>, Option<AuthorizedNode>)> {
        let mut demux = self.inbound_bus_demux().lock().await;
        std::mem::take(&mut demux.rpc_proxy).into_iter().collect()
    }

    /// Take ONLY demux-buffered `MeshControlFrame::BudgetSpendReport` frames from `ALPN_MESH_CTRL`,
    /// preserving all `ProjectCatalog*` and `EpochFence` frames in their exact FIFO order.
    pub(crate) async fn take_buffered_budget_ctrl_frames(&self) -> Vec<(PeerId, Vec<u8>)> {
        let mut demux = self.inbound_bus_demux().lock().await;
        let existing = std::mem::take(&mut demux.mesh_ctrl);
        let mut matched = Vec::new();
        for (from_peer, payload) in existing {
            if matches!(
                serde_json::from_slice::<MeshControlFrame>(&payload),
                Ok(MeshControlFrame::BudgetSpendReport { .. })
            ) {
                matched.push((from_peer, payload));
            } else {
                demux.mesh_ctrl.push_back((from_peer, payload));
            }
        }
        matched
    }

    /// Verify that `author_peer` is permitted to contribute swarm sync operations when a Personal
    /// Mesh `PeerStore` is configured (fail-closed allowlist: local daemon key OR active
    /// non-revoked enrolled peer, `PR-08`, `[D67]`).
    fn check_sync_author_allowed(
        author_peer: &PeerId,
        local_peer: &PeerId,
        peer_store: Option<&epsilon_core::PeerStore>,
    ) -> CoreResult<()> {
        let Some(ps) = peer_store else {
            return Ok(());
        };
        if author_peer == local_peer {
            return Ok(());
        }
        let Some(rec) = ps.peers().get(author_peer) else {
            return Err(CoreError::InvalidState(format!(
                "sync envelope author '{author_peer}' is not an enrolled mesh peer"
            )));
        };
        if rec.revoked || ps.is_peer_revoked(author_peer) {
            return Err(CoreError::InvalidState(format!(
                "sync envelope author '{author_peer}' is revoked in mesh peer store"
            )));
        }
        Ok(())
    }

    async fn pull_swarm_sync(self: &Arc<Self>, swarm_id: &SwarmId) -> CoreResult<PullSummary> {
        let swarm_arc = self
            .get_swarm(swarm_id)
            .await
            .map_err(|err| CoreError::NotFound(err.message))?;

        let (client, swarm_key, op_lock) = {
            let syncs = self.swarm_syncs_map().lock().await;
            let rt = syncs.get(swarm_id).ok_or_else(|| {
                CoreError::InvalidState(format!(
                    "swarm '{swarm_id}' sync is not configured (call `swarm.sync.configure` first)"
                ))
            })?;
            (
                rt.client.clone(),
                Arc::clone(&rt.swarm_key),
                Arc::clone(&rt.op_lock),
            )
        };

        let _op_guard = op_lock.lock().await;

        let swarm_dir = {
            let swarm = swarm_arc.lock().await;
            swarm.swarm_dir().to_owned()
        };
        let mut persisted = self.load_swarm_sync_state(&swarm_dir).await?;
        let local_peer = self
            .load_or_generate_bus_identity_key()
            .await
            .map_err(|err| CoreError::InvalidState(err.message))?
            .peer_id();
        let peer_store_opt = self.load_persisted_peer_store().await?;

        // 1. Poll & decrypt envelopes from rendezvous server (outside `swarm_arc` lock!).
        let polled = client
            .poll_decrypted(swarm_id, &swarm_key, persisted.last_poll_seq)
            .await?;

        // 2. Non-blocking demux drain of any buffered incoming `iroh` frames (preserving frames
        //    for all other swarms and ALPNs in `InboundBusDemux`!).
        let _ = self.drain_iroh_inbox_into_demux().await?;
        let direct_envelopes = self.take_buffered_swarm_sync_frames(swarm_id).await;

        // 3. Apply polled + direct envelopes, collecting any per-envelope rejection WITHOUT
        //    aborting before flushing `sync_state.json` and `deliver_board_wakeups` for all
        //    already-committed envelopes (`PR-06`, `PR-08`).
        let mut applied_count = 0usize;
        let mut duplicate_count = 0usize;
        let mut new_messages: Vec<BoardMessage> = Vec::new();
        let mut new_entries: Vec<BoardEntry> = Vec::new();
        let mut all_wake_ups: Vec<WakeUpDelivery> = Vec::new();
        let mut pending_deliveries: Vec<PendingWakeupBatch> = Vec::new();
        let mut first_error: Option<CoreError> = None;

        let now_ms = self.clock().now_ms();
        let verifier = Ed25519Verifier;

        {
            let mut swarm = swarm_arc.lock().await;

            for (seq, _sender_peer, plaintext) in polled {
                if plaintext.len() > MAX_SYNC_FRAME_BYTES {
                    first_error.get_or_insert_with(|| {
                        CoreError::InvalidState(format!(
                            "decrypted rendezvous envelope seq {seq} exceeded {MAX_SYNC_FRAME_BYTES} bytes"
                        ))
                    });
                    break;
                }
                let env: SyncEnvelope = match serde_json::from_slice(&plaintext) {
                    Ok(env) => env,
                    Err(err) => {
                        first_error.get_or_insert_with(|| {
                            CoreError::InvalidEntry(format!(
                                "corrupt decrypted SyncEnvelope at rendezvous seq {seq}: {err}"
                            ))
                        });
                        break;
                    }
                };
                if let Err(err) = Self::check_sync_author_allowed(
                    &env.author_peer,
                    &local_peer,
                    peer_store_opt.as_ref(),
                ) {
                    first_error.get_or_insert(err);
                    break;
                }
                match swarm
                    .apply_remote_sync_envelope(env, now_ms, None, &verifier)
                    .await
                {
                    Ok(outcome) => {
                        persisted.last_poll_seq = persisted.last_poll_seq.max(seq);
                        persisted.pushed_op_ids.insert(outcome.op_id.clone());
                        self.collect_applied_outcome(
                            &swarm,
                            outcome,
                            &mut applied_count,
                            &mut duplicate_count,
                            &mut new_messages,
                            &mut new_entries,
                            &mut all_wake_ups,
                            &mut pending_deliveries,
                        );
                    }
                    Err(err) => {
                        first_error.get_or_insert(err);
                        break;
                    }
                }
            }

            for (_from_peer, env) in direct_envelopes {
                if let Err(err) = Self::check_sync_author_allowed(
                    &env.author_peer,
                    &local_peer,
                    peer_store_opt.as_ref(),
                ) {
                    first_error.get_or_insert(err);
                    continue;
                }
                match swarm
                    .apply_remote_sync_envelope(env, now_ms, None, &verifier)
                    .await
                {
                    Ok(outcome) => {
                        self.collect_applied_outcome(
                            &swarm,
                            outcome,
                            &mut applied_count,
                            &mut duplicate_count,
                            &mut new_messages,
                            &mut new_entries,
                            &mut all_wake_ups,
                            &mut pending_deliveries,
                        );
                    }
                    Err(err) => {
                        first_error.get_or_insert(err);
                    }
                }
            }
        }

        // Always flush committed sync state, wake-ups, and events BEFORE returning any error
        // from a later rejected envelope so committed agents are never stranded in `Working`.
        if applied_count > 0 || duplicate_count > 0 {
            self.save_swarm_sync_state(&swarm_dir, &persisted).await?;
        }

        for batch in pending_deliveries {
            self.deliver_board_wakeups(
                swarm_id,
                &batch.from,
                batch.msg_seq,
                &batch.wake_ups,
                &batch.member_meta,
                batch.guards,
            )
            .await?;
        }

        if applied_count > 0 {
            self.flush_swarm_events(swarm_id).await;
            self.notify_swarm_activity(swarm_id).await;
            self.sync_swarm_stall_status(swarm_id).await;
        }

        if let Some(err) = first_error {
            return Err(err);
        }

        Ok(PullSummary {
            applied_count,
            duplicate_count,
            last_poll_seq: persisted.last_poll_seq,
            new_messages,
            new_entries,
            wake_ups: all_wake_ups,
        })
    }

    #[allow(clippy::too_many_arguments)]
    fn collect_applied_outcome(
        self: &Arc<Self>,
        swarm: &epsilon_core::SwarmManager,
        outcome: AppliedSyncOutcome,
        applied_count: &mut usize,
        duplicate_count: &mut usize,
        new_messages: &mut Vec<BoardMessage>,
        new_entries: &mut Vec<BoardEntry>,
        all_wake_ups: &mut Vec<WakeUpDelivery>,
        pending_deliveries: &mut Vec<PendingWakeupBatch>,
    ) {
        if !outcome.applied {
            *duplicate_count += 1;
            return;
        }
        *applied_count += 1;
        if let Some(entry) = outcome.board_entry {
            new_entries.push(entry);
        }
        if let Some(msg) = outcome.board_message {
            if !outcome.wake_ups.is_empty() {
                let mut meta = BTreeMap::new();
                let mut guards = Vec::with_capacity(outcome.wake_ups.len());
                for w in &outcome.wake_ups {
                    guards.push(self.begin_session_wakeup(&w.session_id));
                    if let Some(m) = swarm.member(&w.member) {
                        meta.insert(
                            w.member.clone(),
                            (
                                m.workspace_path.clone(),
                                swarm.member_session_path(&w.member),
                            ),
                        );
                    }
                }
                all_wake_ups.extend(outcome.wake_ups.clone());
                pending_deliveries.push(PendingWakeupBatch {
                    from: msg.from.clone(),
                    msg_seq: msg.seq,
                    wake_ups: outcome.wake_ups,
                    member_meta: meta,
                    guards,
                });
            }
            new_messages.push(msg);
        }
    }

    /// Ingest one direct inbound `ALPN_SWARM_SYNC` frame fail-closed (`[D40]`, `[D71]`, `PR-08`).
    ///
    /// If the target `SwarmId` is currently loaded on this daemon, applies the signed causal
    /// [`SyncEnvelope`] immediately and delivers reactive `@mention` wake-ups in real time;
    /// otherwise buffers the verified envelope safely in [`InboundBusDemux`] for later pull.
    pub(crate) async fn ingest_direct_swarm_sync_frame(
        self: &Arc<Self>,
        from_peer: &PeerId,
        payload: &[u8],
    ) -> CoreResult<bool> {
        if payload.len() > MAX_SYNC_FRAME_BYTES {
            return Err(CoreError::InvalidState(format!(
                "inbound ALPN_SWARM_SYNC frame from '{from_peer}' exceeded {MAX_SYNC_FRAME_BYTES} bytes"
            )));
        }
        let env: SyncEnvelope = serde_json::from_slice(payload).map_err(|err| {
            CoreError::InvalidEntry(format!(
                "malformed direct ALPN_SWARM_SYNC frame from '{from_peer}': {err}"
            ))
        })?;
        validate_id_slug("swarm_id", env.swarm_id.as_str())
            .map_err(|err| CoreError::InvalidEntry(err.message))?;

        let local_peer = self
            .load_or_generate_bus_identity_key()
            .await
            .map_err(|err| CoreError::InvalidState(err.message))?
            .peer_id();
        let peer_store_opt = self.load_persisted_peer_store().await?;

        Self::check_sync_author_allowed(from_peer, &local_peer, peer_store_opt.as_ref())?;
        Self::check_sync_author_allowed(&env.author_peer, &local_peer, peer_store_opt.as_ref())?;

        let swarm_id = env.swarm_id.clone();
        let Some(swarm_arc) = self.get_swarm(&swarm_id).await.ok() else {
            let mut demux = self.inbound_bus_demux().lock().await;
            demux.push_swarm_sync(from_peer.clone(), env);
            return Ok(false);
        };

        let op_lock = {
            let syncs = self.swarm_syncs_map().lock().await;
            syncs.get(&swarm_id).map(|rt| Arc::clone(&rt.op_lock))
        };
        let _op_guard = match op_lock {
            Some(ref lock) => Some(lock.lock().await),
            None => None,
        };

        let now_ms = self.clock().now_ms();
        let verifier = Ed25519Verifier;
        let mut applied_count = 0usize;
        let mut duplicate_count = 0usize;
        let mut new_messages: Vec<BoardMessage> = Vec::new();
        let mut new_entries: Vec<BoardEntry> = Vec::new();
        let mut all_wake_ups: Vec<WakeUpDelivery> = Vec::new();
        let mut pending_deliveries: Vec<PendingWakeupBatch> = Vec::new();

        let (swarm_dir, applied_op_id) = {
            let mut swarm = swarm_arc.lock().await;
            if let Some(ref ps) = peer_store_opt
                && *from_peer != local_peer
                && let Some(rec) = ps.peers().get(from_peer)
                && (rec.trust_tier == NodeTrustTier::EphemeralVm
                    || !rec.cert.claims.allowed_projects.is_empty())
            {
                let allowed = swarm
                    .roster()
                    .project
                    .as_ref()
                    .is_some_and(|slug| rec.cert.claims.allowed_projects.contains(slug));
                if !allowed {
                    return Err(CoreError::InvalidState(format!(
                        "peer '{from_peer}' ({}) is not authorized to sync swarm '{swarm_id}'",
                        rec.trust_tier
                    )));
                }
            }

            let dir = swarm.swarm_dir().to_owned();
            let outcome = swarm
                .apply_remote_sync_envelope(env, now_ms, None, &verifier)
                .await?;
            let op_id = outcome.op_id.clone();
            self.collect_applied_outcome(
                &swarm,
                outcome,
                &mut applied_count,
                &mut duplicate_count,
                &mut new_messages,
                &mut new_entries,
                &mut all_wake_ups,
                &mut pending_deliveries,
            );
            (dir, op_id)
        };

        if applied_count > 0 {
            let sync_state_path = join_posix_path(&swarm_dir, "sync_state.json");
            if self.fs().exists(&sync_state_path).await.unwrap_or(false)
                && let Ok(mut persisted) = self.load_swarm_sync_state(&swarm_dir).await
                && persisted.pushed_op_ids.insert(applied_op_id)
            {
                let _ = self.save_swarm_sync_state(&swarm_dir, &persisted).await;
            }
        }

        for batch in pending_deliveries {
            self.deliver_board_wakeups(
                &swarm_id,
                &batch.from,
                batch.msg_seq,
                &batch.wake_ups,
                &batch.member_meta,
                batch.guards,
            )
            .await?;
        }

        if applied_count > 0 {
            self.flush_swarm_events(&swarm_id).await;
            self.notify_swarm_activity(&swarm_id).await;
            self.sync_swarm_stall_status(&swarm_id).await;
        }

        Ok(applied_count > 0)
    }

    /// Stop all running [`RendezvousSyncSupervisor`] tasks cleanly during daemon shutdown.
    pub(crate) async fn shutdown_sync_supervisors(&self) {
        let runtimes: Vec<SwarmSyncRuntime> = {
            let mut syncs = self.swarm_syncs_map().lock().await;
            std::mem::take(&mut *syncs).into_values().collect()
        };
        for mut rt in runtimes {
            rt.stop_supervisor().await;
        }
    }

    // -------------------------------------------------------------------------
    // `ALPN_MESH_CTRL` Control Frame Helpers (`[D69]`, `[D71]`)
    // -------------------------------------------------------------------------

    /// Handle one inbound `ALPN_MESH_CTRL` JSON frame fail-closed (`[D69]`, `[D71]`, `PR-08`).
    ///
    /// - `ProjectCatalogRequest`: builds local `ProjectCatalogResponse` (and sends it back over
    ///   `IrohBusTransport` if active).
    /// - `EpochFence`: verifies & applies signed `EpochFenceNotice` locally.
    /// - `ProjectCatalogResponse`: returns the parsed frame for caller aggregation.
    pub async fn handle_mesh_control_frame(
        self: &Arc<Self>,
        from_peer: &PeerId,
        raw: &[u8],
    ) -> CoreResult<Option<MeshControlFrame>> {
        if raw.len() > MAX_SYNC_FRAME_BYTES {
            return Err(CoreError::InvalidState(format!(
                "ALPN_MESH_CTRL frame from '{from_peer}' exceeded {MAX_SYNC_FRAME_BYTES} bytes"
            )));
        }

        // Fail-closed sender allowlist check when a Personal Mesh `PeerStore` exists (`PR-08`).
        let local_peer = self
            .load_or_generate_bus_identity_key()
            .await
            .map_err(|err| CoreError::InvalidState(err.message))?
            .peer_id();
        let peer_store_opt = self.load_persisted_peer_store().await?;
        let sender_trust_tier = if let Some(ref ps) = peer_store_opt {
            if *from_peer == local_peer {
                Some(NodeTrustTier::OwnerDevice)
            } else {
                let rec = ps.peers().get(from_peer).ok_or_else(|| {
                    CoreError::InvalidState(format!(
                        "ALPN_MESH_CTRL sender '{from_peer}' is not an enrolled mesh peer"
                    ))
                })?;
                if rec.revoked || ps.is_peer_revoked(from_peer) {
                    return Err(CoreError::InvalidState(format!(
                        "ALPN_MESH_CTRL sender '{from_peer}' is revoked in mesh peer store"
                    )));
                }
                Some(rec.trust_tier)
            }
        } else {
            None
        };

        let frame: MeshControlFrame = serde_json::from_slice(raw).map_err(|err| {
            CoreError::InvalidEntry(format!(
                "corrupt ALPN_MESH_CTRL frame from '{from_peer}': {err}"
            ))
        })?;

        match frame {
            MeshControlFrame::ProjectCatalogRequest { request_id } => {
                let projects = self.local_project_summaries().await?;
                let response = MeshControlFrame::ProjectCatalogResponse {
                    request_id,
                    projects,
                };
                if let Some(transport) = self.iroh_transport().await {
                    let wire = serde_json::to_vec(&response)
                        .map_err(|err| CoreError::InvalidEntry(err.to_string()))?;
                    let _ = transport
                        .send_scoped_frame(
                            from_peer,
                            ALPN_MESH_CTRL,
                            StreamScope::MeshControl,
                            &wire,
                        )
                        .await;
                }
                Ok(Some(response))
            }
            MeshControlFrame::ProjectCatalogResponse { ref projects, .. } => {
                for summary in projects {
                    if summary.peer_id != *from_peer {
                        return Err(CoreError::InvalidState(format!(
                            "ProjectCatalogResponse from '{from_peer}' contains spoofed peer_id '{}'",
                            summary.peer_id
                        )));
                    }
                }
                Ok(Some(frame))
            }
            MeshControlFrame::EpochFence { notice } => {
                if sender_trust_tier == Some(NodeTrustTier::EphemeralVm) {
                    return Err(CoreError::InvalidState(format!(
                        "ephemeral_vm peer '{from_peer}' is not authorized to send EpochFence frames"
                    )));
                }
                match self.apply_epoch_fence_notice(notice.clone()).await {
                    Ok(_) => Ok(None),
                    Err(err) => {
                        if epsilon_core::verify_epoch_fence(&notice, &Ed25519Verifier).is_ok()
                            && let Ok(target_cos_id) = ScopeId::new(notice.effective_cos_id())
                            && let Ok(store) =
                                self.cos_registry().lock().await.instance(&target_cos_id)
                            && let Ok(raw_fence) =
                                self.fs().read_to_string(&store.fence_path()).await
                            && let Ok(persisted) =
                                serde_json::from_str::<EpochFenceNotice>(&raw_fence)
                            && persisted == notice
                        {
                            return Ok(None);
                        }
                        Err(CoreError::InvalidState(err.message))
                    }
                }
            }
            MeshControlFrame::CosBackup { snapshot } => {
                let _ = sender_trust_tier;
                let auth_node = self
                    .authorize_rpc_proxy_peer(from_peer, self.clock().now_ms())
                    .await?;
                if auth_node.trust_tier == NodeTrustTier::EphemeralVm {
                    return Err(CoreError::InvalidState(format!(
                        "ephemeral_vm peer '{from_peer}' is not authorized to send CosBackup frames"
                    )));
                }
                if snapshot.home_peer != *from_peer {
                    return Err(CoreError::InvalidState(format!(
                        "CosBackup frame from '{from_peer}' has mismatched home_peer '{}'",
                        snapshot.home_peer
                    )));
                }
                let target_cos_id =
                    ScopeId::new(snapshot.effective_cos_id()).map_err(CoreError::InvalidEntry)?;
                if !epsilon_core::is_cos_scope_id(&target_cos_id) {
                    return Err(CoreError::InvalidState(format!(
                        "invalid CosBackup cos_id '{target_cos_id}'"
                    )));
                }
                if !auth_node.allowed_projects.is_empty() {
                    let allowed_slug = epsilon_core::parse_project_cos_scope_id(&target_cos_id);
                    match allowed_slug {
                        None => {
                            return Err(CoreError::InvalidState(format!(
                                "scoped peer '{from_peer}' is not authorized to send Global CoS backup frames"
                            )));
                        }
                        Some(slug) if !auth_node.allowed_projects.contains(&slug) => {
                            return Err(CoreError::InvalidState(format!(
                                "scoped peer '{from_peer}' is not authorized to send CosBackup for project '{slug}'"
                            )));
                        }
                        Some(_) => {}
                    }
                }
                // Cold-start hijack prevention (`PR-08`): non-OwnerDevice peers MUST NOT
                // bootstrap uninitialized `user-agent` or `cos.<slug>` records over `ALPN_MESH_CTRL`.
                let existing_status = self
                    .cos_registry()
                    .lock()
                    .await
                    .instance(&target_cos_id)?
                    .status()
                    .await?;
                if existing_status.is_none() && auth_node.trust_tier != NodeTrustTier::OwnerDevice {
                    return Err(CoreError::InvalidState(format!(
                        "{} peer '{from_peer}' cannot cold-start uninitialized CoS '{target_cos_id}' over ALPN_MESH_CTRL",
                        auth_node.trust_tier
                    )));
                }
                self.apply_cos_backup_snapshot(snapshot, false)
                    .await
                    .map_err(|err| CoreError::InvalidState(err.message))?;
                Ok(None)
            }
            MeshControlFrame::BudgetSpendReport { ref reports } => {
                let auth_node = self
                    .authorize_rpc_proxy_peer(from_peer, self.clock().now_ms())
                    .await?;
                if reports.len() > crate::mesh_gateway::MAX_REMOTE_BUDGET_REPORTS_PER_PEER {
                    return Err(CoreError::InvalidState(format!(
                        "BudgetSpendReport from '{from_peer}' exceeded max {} reports per peer (got {})",
                        crate::mesh_gateway::MAX_REMOTE_BUDGET_REPORTS_PER_PEER,
                        reports.len()
                    )));
                }
                let allowed_scope: Option<BTreeSet<epsilon_proto::ProjectSlug>> = if auth_node
                    .trust_tier
                    == NodeTrustTier::EphemeralVm
                    || !auth_node.allowed_projects.is_empty()
                {
                    let allowed: BTreeSet<epsilon_proto::ProjectSlug> =
                        auth_node.allowed_projects.iter().cloned().collect();
                    if allowed.is_empty() {
                        return Err(CoreError::InvalidState(format!(
                            "peer '{from_peer}' ({}) has no allowed_projects for BudgetSpendReport",
                            auth_node.trust_tier
                        )));
                    }
                    Some(allowed)
                } else {
                    None
                };
                for report in reports {
                    if report.peer_id != *from_peer {
                        return Err(CoreError::InvalidState(format!(
                            "BudgetSpendReport from '{from_peer}' contains spoofed peer_id '{}'",
                            report.peer_id
                        )));
                    }
                    validate_project_slug(report.project.as_str())?;
                    if let Some(ref allowed) = allowed_scope
                        && !allowed.contains(&report.project)
                    {
                        return Err(CoreError::InvalidState(format!(
                            "peer '{from_peer}' ({}) is not authorized to report budget spend for project '{}'",
                            auth_node.trust_tier, report.project
                        )));
                    }
                }
                self.ingest_remote_budget_reports(from_peer, reports).await;
                Ok(Some(frame))
            }
            MeshControlFrame::EndpointAnnounce {
                ref endpoint_record,
            } => {
                if endpoint_record.peer_id != *from_peer {
                    return Err(CoreError::InvalidState(format!(
                        "EndpointAnnounce from '{from_peer}' contains mismatched peer_id '{}'",
                        endpoint_record.peer_id
                    )));
                }
                verify_signed_peer_endpoint_record(
                    endpoint_record,
                    Some(from_peer),
                    &Ed25519Verifier,
                )?;

                // Enforce monotonic endpoint_epoch_ms per peer so replayed stale records are ignored.
                {
                    let mut epochs = self.peer_endpoint_epochs().lock().await;
                    if let Some(&last_epoch) = epochs.get(from_peer)
                        && endpoint_record.endpoint_epoch_ms <= last_epoch
                    {
                        return Ok(None);
                    }
                    epochs.insert(from_peer.clone(), endpoint_record.endpoint_epoch_ms);
                }

                if let Some(transport) = self.iroh_transport().await {
                    transport
                        .apply_observed_peer_endpoint(
                            endpoint_record.peer_id.clone(),
                            endpoint_record.direct_addrs.clone(),
                            endpoint_record.relay_url.clone(),
                        )
                        .await?;
                }
                self.persist_observed_peer_endpoint(
                    &endpoint_record.peer_id,
                    &endpoint_record.direct_addrs,
                    endpoint_record.relay_url.as_deref(),
                    self.clock().now_ms(),
                )
                .await;
                Ok(Some(frame))
            }
            MeshControlFrame::Unknown => {
                warn!("ignoring unrecognized future ALPN_MESH_CTRL frame from '{from_peer}'");
                Ok(None)
            }
        }
    }

    /// Build [`RemoteProjectSummary`] entries for all locally registered projects tagged with this
    /// daemon's persistent Ed25519 `PeerId`.
    /// Return non-`Sealed` local project summaries for `ProjectCatalogResponse` (`[D69]`, `PR-08`).
    ///
    /// `Sealed` projects (their slugs, titles, and `area_uuid`s) are NEVER advertised to paired
    /// mesh peers.
    pub(crate) async fn local_project_summaries(&self) -> CoreResult<Vec<RemoteProjectSummary>> {
        let local_peer = self
            .load_or_generate_bus_identity_key()
            .await
            .map_err(|err| CoreError::InvalidState(err.message))?
            .peer_id();
        let sealed = self.sealed_project_slugs().await;
        let projects = self.project_store().lock().await.list().await?;
        Ok(projects
            .into_iter()
            .filter(|p| !p.is_sealed() && !sealed.contains(&p.slug))
            .map(|p| RemoteProjectSummary {
                peer_id: local_peer.clone(),
                slug: p.slug,
                title: p.title,
                canonical_git_remote: p.canonical_git_remote,
                area_uuid: p.area_uuid,
            })
            .collect())
    }

    /// Broadcast a signed [`EpochFenceNotice`] to active paired mesh peers over `ALPN_MESH_CTRL`
    /// when the live `IrohBusTransport` listener is active (`[D56]`, `[D71]`, `PR-08`).
    ///
    /// Whenever the target CoS has `replication_scope == ReplicationScope::OwnerDevicesOnly` (or
    /// `CosBoundaryPolicy::Sealed`), delivery is restricted strictly to active non-revoked
    /// `NodeTrustTier::OwnerDevice` peers (never `DevServer` or `EphemeralVm`).
    pub(crate) async fn broadcast_epoch_fence(&self, notice: &EpochFenceNotice) -> Vec<PeerId> {
        let Some(transport) = self.iroh_transport().await else {
            return Vec::new();
        };
        let target_cos_id = ScopeId::from(notice.effective_cos_id());
        let is_project_cos = epsilon_core::parse_project_cos_scope_id(&target_cos_id).is_some();
        let mut owner_devices_only =
            match self.cos_registry().lock().await.get(&target_cos_id).await {
                Ok(Some(cos_rec)) => {
                    cos_rec.replication_scope == ReplicationScope::OwnerDevicesOnly
                        || cos_rec.boundary == CosBoundaryPolicy::Sealed
                }
                // Fail closed on read error OR when a `cos.<slug>` record is absent locally so an
                // unreadable/unknown Project CoS boundary can never leak to `DevServer`/`EphemeralVm`.
                Ok(None) => is_project_cos,
                Err(_) => true,
            };
        if !owner_devices_only
            && let Some(slug) = epsilon_core::parse_project_cos_scope_id(&target_cos_id)
            && self.is_project_sealed(&slug).await
        {
            owner_devices_only = true;
        }

        let peers: Vec<PeerId> = if owner_devices_only {
            match self.load_persisted_peer_store().await {
                Ok(Some(ps)) => ps
                    .peers()
                    .values()
                    .filter(|rec| {
                        !rec.revoked
                            && !ps.is_peer_revoked(&rec.peer_id)
                            && rec.trust_tier == NodeTrustTier::OwnerDevice
                    })
                    .map(|rec| rec.peer_id.clone())
                    .collect(),
                _ => return Vec::new(),
            }
        } else {
            match self.active_paired_peer_ids().await {
                Ok(peers) => peers,
                Err(_) => return Vec::new(),
            }
        };

        let local_peer = transport.local_peer_id().clone();
        let frame = MeshControlFrame::EpochFence {
            notice: notice.clone(),
        };
        let Ok(wire) = serde_json::to_vec(&frame) else {
            return Vec::new();
        };

        let mut delivered = Vec::new();
        for peer_id in peers {
            if peer_id == local_peer {
                continue;
            }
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

    /// Send `ProjectCatalogRequest` to active paired peers over `ALPN_MESH_CTRL` (best-effort when
    /// live `IrohBusTransport` is active). Never blocks on unresponsive peers.
    pub(crate) async fn broadcast_project_catalog_request(&self, request_id: &str) -> Vec<PeerId> {
        let Some(transport) = self.iroh_transport().await else {
            return Vec::new();
        };
        let Ok(peers) = self.active_paired_peer_ids().await else {
            return Vec::new();
        };
        let local_peer = transport.local_peer_id().clone();
        let frame = MeshControlFrame::ProjectCatalogRequest {
            request_id: request_id.to_owned(),
        };
        let Ok(wire) = serde_json::to_vec(&frame) else {
            return Vec::new();
        };

        let mut sent = Vec::new();
        for peer_id in peers {
            if peer_id == local_peer {
                continue;
            }
            if transport
                .send_scoped_frame(&peer_id, ALPN_MESH_CTRL, StreamScope::MeshControl, &wire)
                .await
                .is_ok()
            {
                sent.push(peer_id);
            }
        }
        sent
    }

    async fn active_paired_peer_ids(&self) -> CoreResult<Vec<PeerId>> {
        let Some(store) = self.load_persisted_peer_store().await? else {
            return Ok(Vec::new());
        };
        Ok(store
            .peers()
            .values()
            .filter(|rec| !rec.revoked && !store.is_peer_revoked(&rec.peer_id))
            .map(|rec| rec.peer_id.clone())
            .collect())
    }

    async fn load_swarm_sync_state(&self, swarm_dir: &str) -> CoreResult<PersistedSwarmSyncState> {
        let path = join_posix_path(swarm_dir, "sync_state.json");
        if !self.fs().exists(&path).await? {
            return Ok(PersistedSwarmSyncState::default());
        }
        let raw = self.fs().read_to_string(&path).await?;
        serde_json::from_str(&raw).map_err(|err| {
            CoreError::InvalidEntry(format!("corrupt sync_state.json '{path}': {err}"))
        })
    }

    async fn save_swarm_sync_state(
        &self,
        swarm_dir: &str,
        state: &PersistedSwarmSyncState,
    ) -> CoreResult<()> {
        let path = join_posix_path(swarm_dir, "sync_state.json");
        let json = serde_json::to_string_pretty(state)
            .map_err(|err| CoreError::InvalidEntry(err.to_string()))?;
        self.fs().write_bytes(&path, json.as_bytes()).await
    }
}

// -----------------------------------------------------------------------------
// Zeroized Key Parsing Helpers
// -----------------------------------------------------------------------------

fn parse_swarm_key_hex(key_hex: &str) -> Result<SwarmKey, RpcError> {
    let bytes = key_hex.as_bytes();
    if bytes.len() != CHACHA20_POLY1305_KEY_LEN * 2 {
        return Err(RpcError::new(
            RpcError::INVALID_PARAMS,
            format!(
                "invalid key_hex: expected exactly {} hexadecimal characters",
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
                "invalid key_hex: non-hexadecimal character",
            ));
        };
        let Some(lo) = decode_hex_nibble(pair[1]) else {
            zeroize_bytes(&mut raw);
            return Err(RpcError::new(
                RpcError::INVALID_PARAMS,
                "invalid key_hex: non-hexadecimal character",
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
mod sealed_containment_tests {
    use super::*;
    use crate::state::DaemonConfig;
    use epsilon_core::{sign_cos_epoch_fence, sign_epoch_fence};
    use epsilon_proto::{SessionId, SignedNodeCert};
    use tempfile::TempDir;

    async fn call_local(state: &Arc<DaemonState>, method: &str, params: Value) -> Value {
        state
            .authorize_and_dispatch_rpc(
                &crate::mesh_authz::RpcCallerContext::LocalUnix,
                method,
                params,
            )
            .await
            .unwrap_or_else(|e| panic!("{method} failed: {e:?}"))
    }

    #[tokio::test]
    async fn local_project_summaries_excludes_sealed_and_epoch_fence_restricts_owner_devices_only()
    {
        let tmp = TempDir::new().expect("tempdir");
        let home_a = tmp.path().join("node-a");
        let home_owner = tmp.path().join("node-owner");
        let home_dev = tmp.path().join("node-dev");
        let repo_std = tmp.path().join("repo-std");
        std::fs::create_dir_all(&repo_std).unwrap();

        let (state_a, _) = DaemonState::initialize(DaemonConfig::for_home_dir(&home_a))
            .await
            .expect("state_a");
        let (state_owner, _) = DaemonState::initialize(DaemonConfig::for_home_dir(&home_owner))
            .await
            .expect("state_owner");
        let (state_dev, _) = DaemonState::initialize(DaemonConfig::for_home_dir(&home_dev))
            .await
            .expect("state_dev");

        // Pair OwnerDevice (`state_owner`) and DevServer (`state_dev`) with `state_a`.
        call_local(&state_a, "mesh.init", json!({ "label": "node-a" })).await;

        let owner_peer_id = PeerId::from(
            call_local(&state_owner, "mesh.bus.id", json!({})).await["peer_id"]
                .as_str()
                .unwrap(),
        );
        let dev_peer_id = PeerId::from(
            call_local(&state_dev, "mesh.bus.id", json!({})).await["peer_id"]
                .as_str()
                .unwrap(),
        );

        let inv_owner = call_local(
            &state_a,
            "mesh.invite",
            json!({
                "peer_id": owner_peer_id,
                "label": "owner-mac",
                "trust_tier": "owner_device",
                "ttl_ms": 3_600_000,
            }),
        )
        .await;
        let joined_owner = call_local(
            &state_owner,
            "mesh.join",
            json!({ "token": inv_owner["token"] }),
        )
        .await;
        let cert_owner: SignedNodeCert =
            serde_json::from_value(inv_owner["token"]["issued_cert"].clone()).unwrap();
        call_local(
            &state_a,
            "mesh.pair",
            json!({
                "cert": cert_owner,
                "direct_addrs": joined_owner["bound_addrs"],
            }),
        )
        .await;

        let inv_dev = call_local(
            &state_a,
            "mesh.invite",
            json!({
                "peer_id": dev_peer_id,
                "label": "dev-box",
                "trust_tier": "dev_server",
                "ttl_ms": 3_600_000,
            }),
        )
        .await;
        let joined_dev = call_local(
            &state_dev,
            "mesh.join",
            json!({ "token": inv_dev["token"] }),
        )
        .await;
        let cert_dev: SignedNodeCert =
            serde_json::from_value(inv_dev["token"]["issued_cert"].clone()).unwrap();
        call_local(
            &state_a,
            "mesh.pair",
            json!({
                "cert": cert_dev,
                "direct_addrs": joined_dev["bound_addrs"],
            }),
        )
        .await;

        // Create Standard project + Sealed Area project + enable CoS for Sealed project.
        call_local(
            &state_a,
            "project.create",
            json!({
                "slug": "std-app",
                "title": "Standard App",
                "repo_path": repo_std.to_string_lossy(),
            }),
        )
        .await;
        call_local(
            &state_a,
            "project.create",
            json!({
                "slug": "sealed-vault",
                "title": "Sealed Vault",
                "kind": "area",
                "cos": {
                    "enabled": false,
                    "boundary": "sealed",
                    "replication_scope": "owner_devices_only",
                }
            }),
        )
        .await;
        let sealed_cos = call_local(
            &state_a,
            "cos.enable",
            json!({ "project": "sealed-vault", "server": "local" }),
        )
        .await;
        let sealed_sid = SessionId::from(sealed_cos["cos"]["session_id"].as_str().unwrap());

        // 1. local_project_summaries() MUST filter out Sealed projects!
        let summaries = state_a.local_project_summaries().await.expect("summaries");
        let slugs: Vec<&str> = summaries.iter().map(|p| p.slug.as_str()).collect();
        assert_eq!(
            slugs,
            vec!["std-app"],
            "ProjectCatalogResponse must never advertise Sealed projects"
        );

        // 2. broadcast_epoch_fence() for OwnerDevicesOnly / Sealed CoS MUST deliver ONLY to
        //    OwnerDevice peer and NEVER to DevServer peer!
        let kp_a = state_a.load_or_generate_bus_identity_key().await.unwrap();
        let sealed_notice = sign_cos_epoch_fence(
            ScopeId::from("cos.sealed-vault"),
            sealed_sid,
            owner_peer_id.clone(),
            2,
            1,
            state_a.clock().now_ms(),
            &kp_a,
        )
        .expect("sign sealed notice");

        let delivered = state_a.broadcast_epoch_fence(&sealed_notice).await;
        assert_eq!(
            delivered,
            vec![owner_peer_id.clone()],
            "OwnerDevicesOnly EpochFenceNotice must be sent strictly to OwnerDevice peers (never DevServer)"
        );

        // 3. Contrast: MeshWide user-agent notice delivers to BOTH OwnerDevice and DevServer peers!
        let ua_init =
            call_local(&state_a, "user_agent.init", json!({ "server_id": "local" })).await;
        let ua_sid = SessionId::from(ua_init["user_agent"]["session_id"].as_str().unwrap());
        let mesh_notice = sign_epoch_fence(
            ua_sid,
            owner_peer_id.clone(),
            2,
            1,
            state_a.clock().now_ms(),
            &kp_a,
        )
        .expect("sign mesh notice");
        let mesh_delivered: BTreeSet<PeerId> = state_a
            .broadcast_epoch_fence(&mesh_notice)
            .await
            .into_iter()
            .collect();
        assert!(mesh_delivered.contains(&owner_peer_id));
        assert!(mesh_delivered.contains(&dev_peer_id));

        // 4. Regression (Finding #4): broadcast_epoch_fence MUST fail closed to OwnerDevicesOnly
        //    when the target `cos.<slug>` record is absent locally (never broadcast to DevServer).
        let ghost_notice = sign_cos_epoch_fence(
            ScopeId::from("cos.ghost-project"),
            SessionId::from("sess-ghost-cos"),
            owner_peer_id.clone(),
            3,
            2,
            state_a.clock().now_ms(),
            &kp_a,
        )
        .expect("sign ghost notice");
        let ghost_delivered = state_a.broadcast_epoch_fence(&ghost_notice).await;
        assert_eq!(
            ghost_delivered,
            vec![owner_peer_id.clone()],
            "missing cos.<slug> record must fail closed to OwnerDevicesOnly (never DevServer)"
        );
    }
}
