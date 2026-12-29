//! Thin `epsilon-daemon` adapter over `noise_ws_tunnel::relay` (`PR-08`, ADR 0027).

use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use epsilon_core::{CoreError, CoreResult};
use epsilon_proto::ProjectSlug;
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

    /// Shut down the outbound relay tunnel cleanly and await task exit.
    pub async fn shutdown(self) {
        self.0.shutdown().await;
    }
}
