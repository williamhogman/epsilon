//! Thin `epsilon-daemon` adapter over `noise_ws_tunnel::loopback` (`PR-08`, ADR 0024, ADR 0027).

use std::io;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use epsilon_core::{CoreResult, PeerStore};
use epsilon_proto::ProjectSlug;
pub use noise_ws_tunnel::loopback::{
    LoopbackHost, MAX_LOOPBACK_ACTIVE_SESSIONS, MAX_LOOPBACK_GENERAL_PREAUTH,
    MAX_LOOPBACK_PAIRED_PREAUTH, MAX_LOOPBACK_PRE_HTTP_CONNS, MAX_PREAUTH_PER_ORIGIN,
    MAX_TRACKED_PREAUTH_ORIGINS, WsClientBinaryTransport, validate_loopback_host_header,
    validate_loopback_origin_header,
};
use tokio::sync::watch;
use tokio::task::JoinHandle;

use crate::mesh_rpc::{MAX_MESH_JSON_BYTES, ensure_non_symlink_dir, read_private_json};
use crate::noise_tunnel::DaemonTunnelAdapter;
use crate::state::{DEFAULT_LOOPBACK_WS_PORTS, DaemonState};

#[async_trait]
impl LoopbackHost<ProjectSlug> for DaemonTunnelAdapter {
    async fn is_paired_bound_origin(&self, origin: &str) -> bool {
        let mesh_dir = self.0.mesh_dir();
        let peers_path = self.0.mesh_peers_path();
        let origin_owned = origin.to_owned();
        tokio::task::spawn_blocking(move || -> CoreResult<bool> {
            ensure_non_symlink_dir(&mesh_dir)?;
            let Some(store) =
                read_private_json::<PeerStore>(&mesh_dir, &peers_path, MAX_MESH_JSON_BYTES)?
            else {
                return Ok(false);
            };
            Ok(store.peers().values().any(|rec| {
                !rec.revoked
                    && !store.is_peer_revoked(&rec.peer_id)
                    && !store.is_cert_revoked(&rec.cert.claims.cert_id)
                    && rec.bound_origin.as_deref() == Some(origin_owned.as_str())
            }))
        })
        .await
        .ok()
        .and_then(Result::ok)
        .unwrap_or(false)
    }

    async fn has_active_web_pairing(&self) -> bool {
        self.0.has_active_web_pairing().await
    }

    fn on_bound_port_changed(&self, port: Option<u16>) {
        self.0.set_loopback_ws_port(port);
    }
}

/// Running loopback WebSocket listener handle.
pub struct LoopbackWsHandle(noise_ws_tunnel::loopback::LoopbackWsHandle);

impl LoopbackWsHandle {
    pub fn local_addr(&self) -> SocketAddr {
        self.0.local_addr()
    }

    pub fn port(&self) -> u16 {
        self.0.port()
    }

    pub fn ws_url(&self) -> String {
        self.0.ws_url()
    }

    pub fn into_task(self) -> JoinHandle<()> {
        self.0.into_task()
    }

    /// Bind according to `DaemonConfig` (`loopback_ws_port`, `loopback_ws_strict`,
    /// `loopback_ws_handshake_timeout_ms`).
    pub async fn bind_from_config(
        daemon: Arc<DaemonState>,
        shutdown_rx: watch::Receiver<bool>,
    ) -> io::Result<Option<Self>> {
        let (enable, port, strict, timeout_ms) = {
            let cfg = daemon.config();
            (
                cfg.enable_loopback_ws,
                cfg.loopback_ws_port,
                cfg.loopback_ws_strict,
                cfg.loopback_ws_handshake_timeout_ms,
            )
        };
        if !enable {
            return Ok(None);
        }
        let candidates: Vec<u16> = match port {
            Some(p) => vec![p],
            None => DEFAULT_LOOPBACK_WS_PORTS.to_vec(),
        };
        let timeout = Duration::from_millis(timeout_ms);
        Self::bind_candidates(daemon, &candidates, strict, timeout, shutdown_rx).await
    }

    /// Bind the first available port from `candidates` strictly on `127.0.0.1`.
    pub async fn bind_candidates(
        daemon: Arc<DaemonState>,
        candidates: &[u16],
        strict: bool,
        handshake_timeout: Duration,
        shutdown_rx: watch::Receiver<bool>,
    ) -> io::Result<Option<Self>> {
        let adapter = DaemonTunnelAdapter::new(daemon);
        noise_ws_tunnel::loopback::LoopbackWsHandle::bind_candidates(
            adapter,
            candidates,
            strict,
            handshake_timeout,
            shutdown_rx,
        )
        .await
        .map(|opt| opt.map(Self))
    }
}
