//! Thin `epsilon-daemon` adapter over `noise_ws_tunnel::relay` (`PR-08`, ADR 0027).

use std::collections::BTreeSet;
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use epsilon_coord::{
    EncryptedUiSnapshotV1, RelayGoodbyeReason, ScopeSyncWatermark, SnapshotAgentNode,
    SnapshotAttentionItem, filter_ui_snapshot_for_tier_a,
};
use epsilon_core::{CoreError, CoreResult};
use epsilon_proto::{PeerId, ProjectSlug};
pub use noise_ws_tunnel::relay::{
    RelayClient, RelayHost, RelayTunnelConfig, RelayVirtualStream, connect_ws_with_rustls,
    connect_ws_with_rustls_with_policy, connect_ws_with_rustls_with_policy_and_timeout,
};

use crate::noise_tunnel::DaemonTunnelAdapter;
use crate::state::DaemonState;

/// Build a production `rustls::ClientConfig` with `webpki-roots` and an explicit `ring`
/// `CryptoProvider`.
pub fn build_rustls_client_config() -> CoreResult<Arc<rustls::ClientConfig>> {
    noise_ws_tunnel::relay::build_rustls_client_config()
        .map_err(|err| CoreError::InvalidState(err.to_string()))
}

#[async_trait]
impl RelayHost<ProjectSlug> for DaemonTunnelAdapter {
    fn canonicalize_relay_origin(&self, raw_url: &str) -> Result<String, String> {
        crate::mesh_rpc::canonicalize_relay_claim_origin(raw_url).map_err(|e| e.to_string())
    }

    async fn derive_slot_claim_token(
        &self,
        slot_id: &str,
        relay_origin: &str,
    ) -> Result<String, String> {
        let tunnel_key = self
            .0
            .load_or_generate_tunnel_x25519_key()
            .await
            .map_err(|err| format!("failed to load tunnel X25519 key: {err:?}"))?;
        crate::mesh_rpc::derive_daemon_relay_claim_token(&tunnel_key, slot_id, relay_origin)
            .map(|claim| (*claim).clone())
            .map_err(|err| format!("failed to derive origin-bound claim token: {err}"))
    }
}

/// Handle to a running outbound daemon blind-relay supervisor task.
pub struct RelayTunnelHandle(noise_ws_tunnel::relay::RelayTunnelHandle);

impl RelayTunnelHandle {
    /// Spawn the outbound blind-relay WSS supervisor bound to `state`.
    pub fn spawn(state: Arc<DaemonState>, config: RelayTunnelConfig) -> Self {
        let adapter = DaemonTunnelAdapter::new(state);
        Self(noise_ws_tunnel::relay::RelayTunnelHandle::spawn(
            adapter, config,
        ))
    }

    /// Return `true` iff the outbound daemon blind-relay WSS tunnel is currently connected.
    pub fn is_connected(&self) -> bool {
        self.0.is_connected()
    }

    /// Wait until the outbound daemon socket has connected and sent auth (bounded by `timeout`).
    pub async fn wait_connected(&mut self, timeout: Duration) -> bool {
        self.0.wait_connected(timeout).await
    }

    /// Shut down the outbound relay tunnel cleanly, emitting `RelayOp::Goodbye(reason)` before
    /// closing the WebSocket so watching clients immediately see `GracefulSleep` / `Upgrading` /
    /// `Offline` (ADR 0029).
    pub async fn shutdown_with_reason(self, reason: RelayGoodbyeReason) {
        self.0.shutdown_with_reason(reason).await;
    }

    /// Shut down the outbound relay tunnel cleanly and await task exit.
    pub async fn shutdown(self) {
        self.0.shutdown().await;
    }
}

/// Build a `SEC-11`-filtered [`EncryptedUiSnapshotV1`] projection safe to seal onto a Tier A
/// public relay (ADR 0029): all `Sealed` projects are stripped fail-closed before serialization.
pub fn build_tier_a_ui_snapshot_projection(
    source_peer_id: PeerId,
    agent_tree: Vec<SnapshotAgentNode>,
    attention_inbox: Vec<SnapshotAttentionItem>,
    scope_watermarks: Vec<ScopeSyncWatermark>,
    sealed_projects: &BTreeSet<ProjectSlug>,
    now_ms: u64,
) -> EncryptedUiSnapshotV1 {
    let raw = EncryptedUiSnapshotV1 {
        version: 1,
        source_peer_id,
        agent_tree,
        attention_inbox,
        scope_watermarks,
        created_at_ms: now_ms,
    };
    filter_ui_snapshot_for_tier_a(&raw, sealed_projects)
}
