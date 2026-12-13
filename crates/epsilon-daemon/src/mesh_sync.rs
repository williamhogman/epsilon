//! Live multi-master swarm board synchronization (`RendezvousSyncSupervisor`, `swarm.sync.*` RPCs)
//! and Personal Mesh `ALPN_MESH_CTRL` frame helpers (`[D40]`, `[D52]`, `[D69]`, `[D71]`, `PR-06`,
//! `PR-08`, ADR 0016, ADR 0019).

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::sync::Arc;
use std::sync::atomic::{Ordering, compiler_fence};
use std::time::Duration;

use epsilon_bus::{
    CHACHA20_POLY1305_KEY_LEN, ChaCha20Poly1305Cipher, Ed25519Verifier, RendezvousClient, SwarmKey,
};
use epsilon_core::{
    AppliedSyncOutcome, BusTransport, CoreError, CoreResult, WakeUpDelivery, join_posix_path,
};
use epsilon_proto::{
    ALPN_MESH_CTRL, ALPN_SWARM_SYNC, BoardMessage, EpochFenceNotice, PeerId, RemoteProjectSummary,
    RpcError, StreamScope, SwarmId, SyncEnvelope,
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
const MAX_SYNC_FRAME_BYTES: usize = 4 * 1024 * 1024;

/// Maximum number of buffered `iroh` frames drained in one non-blocking `swarm.sync.pull` pass.
const MAX_DIRECT_DRAIN_FRAMES: usize = 256;

/// Wire control-plane messages exchanged over `ALPN_MESH_CTRL` (`[D66]`, `[D69]`, `[D71]`, ADR 0019).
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
    /// Broadcast of a signed monotonic [`EpochFenceNotice`] after persistent User Agent migration.
    EpochFence { notice: EpochFenceNotice },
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
        ) = {
            let swarm = swarm_arc.lock().await;
            (
                swarm.swarm_dir().to_owned(),
                swarm.sync_state().ops().len(),
                swarm.sync_state().seen_op_ids().len(),
                swarm.canonical_board_messages().len(),
                swarm.board_tail(0).len(),
                swarm.sync_state().revoked_certs().len(),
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

        // 1. Poll & decrypt envelopes from rendezvous server (outside `swarm_arc` lock!).
        let polled = client
            .poll_decrypted(swarm_id, &swarm_key, persisted.last_poll_seq)
            .await?;

        // 2. Non-blocking drain of any buffered incoming direct `ALPN_SWARM_SYNC` frames when a
        //    live iroh transport is running (never sleeps or blocks!).
        let mut direct_envelopes: Vec<SyncEnvelope> = Vec::new();
        if let Some(transport) = self.iroh_transport().await {
            for _ in 0..MAX_DIRECT_DRAIN_FRAMES {
                let maybe_ready = transport.recv_frame().now_or_never();
                let Some(frame_res) = maybe_ready else {
                    break;
                };
                let Some((from_peer, alpn, payload)) = frame_res? else {
                    break;
                };
                if payload.len() > MAX_SYNC_FRAME_BYTES {
                    return Err(CoreError::InvalidState(format!(
                        "inbound frame on '{alpn}' exceeded {MAX_SYNC_FRAME_BYTES} bytes"
                    )));
                }
                if alpn == ALPN_SWARM_SYNC {
                    let env: SyncEnvelope = serde_json::from_slice(&payload).map_err(|err| {
                        CoreError::InvalidEntry(format!(
                            "corrupt direct ALPN_SWARM_SYNC envelope from '{from_peer}': {err}"
                        ))
                    })?;
                    if env.swarm_id == *swarm_id {
                        direct_envelopes.push(env);
                    }
                } else if alpn == ALPN_MESH_CTRL {
                    let _ = self.handle_mesh_control_frame(&from_peer, &payload).await;
                }
            }
        }

        // 3. Apply all polled + direct envelopes through `SwarmManager::apply_remote_sync_envelope`
        //    (fail-closed on tampered signature, wrong swarm, forged op_id digest, or revoked cert!).
        let mut applied_count = 0usize;
        let mut duplicate_count = 0usize;
        let mut new_messages: Vec<BoardMessage> = Vec::new();
        let mut all_wake_ups: Vec<WakeUpDelivery> = Vec::new();
        let mut pending_deliveries: Vec<PendingWakeupBatch> = Vec::new();

        let now_ms = self.clock().now_ms();
        let verifier = Ed25519Verifier;

        // Parse all rendezvous envelopes before mutating state so corrupt JSON fails closed cleanly.
        let mut parsed_polled: Vec<(u64, SyncEnvelope)> = Vec::with_capacity(polled.len());
        for (seq, _sender_peer, plaintext) in polled {
            if plaintext.len() > MAX_SYNC_FRAME_BYTES {
                return Err(CoreError::InvalidState(format!(
                    "decrypted rendezvous envelope seq {seq} exceeded {MAX_SYNC_FRAME_BYTES} bytes"
                )));
            }
            let env: SyncEnvelope = serde_json::from_slice(&plaintext).map_err(|err| {
                CoreError::InvalidEntry(format!(
                    "corrupt decrypted SyncEnvelope at rendezvous seq {seq}: {err}"
                ))
            })?;
            parsed_polled.push((seq, env));
        }

        {
            let mut swarm = swarm_arc.lock().await;
            for (seq, env) in parsed_polled {
                let outcome = swarm
                    .apply_remote_sync_envelope(env, now_ms, None, &verifier)
                    .await?;
                persisted.last_poll_seq = persisted.last_poll_seq.max(seq);
                persisted.pushed_op_ids.insert(outcome.op_id.clone());
                self.collect_applied_outcome(
                    &swarm,
                    outcome,
                    &mut applied_count,
                    &mut duplicate_count,
                    &mut new_messages,
                    &mut all_wake_ups,
                    &mut pending_deliveries,
                );
            }
            for env in direct_envelopes {
                let outcome = swarm
                    .apply_remote_sync_envelope(env, now_ms, None, &verifier)
                    .await?;
                self.collect_applied_outcome(
                    &swarm,
                    outcome,
                    &mut applied_count,
                    &mut duplicate_count,
                    &mut new_messages,
                    &mut all_wake_ups,
                    &mut pending_deliveries,
                );
            }
        }

        self.save_swarm_sync_state(&swarm_dir, &persisted).await?;

        for batch in pending_deliveries {
            self.deliver_board_wakeups(
                swarm_id,
                &batch.from,
                batch.msg_seq,
                &batch.wake_ups,
                &batch.member_meta,
            )
            .await?;
            drop(batch.guards);
        }

        if applied_count > 0 {
            self.flush_swarm_events(swarm_id).await;
            self.notify_swarm_activity(swarm_id).await;
            self.sync_swarm_stall_status(swarm_id).await;
        }

        Ok(PullSummary {
            applied_count,
            duplicate_count,
            last_poll_seq: persisted.last_poll_seq,
            new_messages,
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
        all_wake_ups: &mut Vec<WakeUpDelivery>,
        pending_deliveries: &mut Vec<PendingWakeupBatch>,
    ) {
        if !outcome.applied {
            *duplicate_count += 1;
            return;
        }
        *applied_count += 1;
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
            MeshControlFrame::ProjectCatalogResponse { .. } => Ok(Some(frame)),
            MeshControlFrame::EpochFence { notice } => {
                self.apply_epoch_fence_notice(notice)
                    .await
                    .map_err(|err| CoreError::InvalidState(err.message))?;
                Ok(None)
            }
        }
    }

    /// Build [`RemoteProjectSummary`] entries for all locally registered projects tagged with this
    /// daemon's persistent Ed25519 `PeerId`.
    pub(crate) async fn local_project_summaries(&self) -> CoreResult<Vec<RemoteProjectSummary>> {
        let local_peer = self
            .load_or_generate_bus_identity_key()
            .await
            .map_err(|err| CoreError::InvalidState(err.message))?
            .peer_id();
        let projects = self.project_store().lock().await.list().await?;
        Ok(projects
            .into_iter()
            .map(|p| RemoteProjectSummary {
                peer_id: local_peer.clone(),
                slug: p.slug,
                title: p.title,
                canonical_git_remote: p.canonical_git_remote,
            })
            .collect())
    }

    /// Broadcast a signed [`EpochFenceNotice`] to all active paired mesh peers over
    /// `ALPN_MESH_CTRL` when the live `IrohBusTransport` listener is active (`[D56]`, `[D71]`).
    pub(crate) async fn broadcast_epoch_fence(&self, notice: &EpochFenceNotice) -> Vec<PeerId> {
        let Some(transport) = self.iroh_transport().await else {
            return Vec::new();
        };
        let Ok(peers) = self.active_paired_peer_ids().await else {
            return Vec::new();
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
