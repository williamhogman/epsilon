//! Durable coordinator & blind-relay infrastructure config (`<home>/mesh/infra.json`),
//! `RelayTunnelHandle` lifecycle management, and `mesh.relay.{get,set,clear}` RPC handlers
//! (`PR-08`, ADR 0027).
//!
//! Security invariants:
//! - Stores strictly unprivileged infrastructure pointers (`domain`, `coords`, `pwa_url`,
//!   `relay_ws_path`, `hosting_mode`, `updated_at_ms`) with `#[serde(deny_unknown_fields)]`.
//! - NEVER stores `mesh_ca_public_key_hex`, `release_pubkey_hex`, `slot_claim_token`, or secrets.
//! - `mesh.relay.set` and `mesh.relay.clear` are strictly `RpcAccessClass::LocalOnly`.
//! - Atomic temp+rename writes (`0600`) and symlink-guarded bounded reads (`<= 64 KiB`).

use std::fs;
use std::io::ErrorKind;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use epsilon_coord::{
    MAX_DISCOVERED_COORDS, RELAY_CLIENT_WS_PATH, validate_bare_domain,
    validate_discovered_coord_origin,
};
use epsilon_core::{CoreError, CoreResult};
use epsilon_proto::{MeshRelaySummary, RelayTunnelStatusSummary, RpcError};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use tracing::warn;

use crate::mesh_rpc::{
    derive_daemon_relay_slot_id, ensure_non_symlink_dir, read_private_json,
    write_private_json_atomic,
};
use crate::relay_tunnel::{RelayTunnelConfig, RelayTunnelHandle};
use crate::state::{DaemonState, map_core_err, map_serde_err, parse_optional_params, parse_params};

/// Filename under `<home>/mesh/` storing coordinator / blind-relay infra configuration.
pub const MESH_INFRA_FILENAME: &str = "infra.json";

/// Schema version for `<home>/mesh/infra.json`.
pub const MESH_INFRA_VERSION: u32 = 1;

/// Strict upper bound when reading `<home>/mesh/infra.json` (64 KiB).
pub const MAX_MESH_INFRA_JSON_BYTES: u64 = 64 * 1024;

fn default_relay_ws_path() -> String {
    RELAY_CLIENT_WS_PATH.to_owned()
}

/// Durable infrastructure config persisted at `<home>/mesh/infra.json`.
///
/// Strictly forbids unknown fields so cryptographic trust material can never be injected here.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MeshInfraConfig {
    pub version: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub domain: Option<String>,
    pub coords: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pwa_url: Option<String>,
    #[serde(default = "default_relay_ws_path")]
    pub relay_ws_path: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hosting_mode: Option<String>,
    pub updated_at_ms: u64,
}

impl MeshInfraConfig {
    /// Validate and canonicalize every field fail-closed.
    pub fn validate(&self, allow_loopback_http: bool) -> CoreResult<Self> {
        if self.version != MESH_INFRA_VERSION {
            return Err(CoreError::InvalidState(format!(
                "unsupported mesh infra config version {} (expected {MESH_INFRA_VERSION})",
                self.version
            )));
        }
        let domain = match self.domain.as_deref() {
            Some(raw) => {
                if allow_loopback_http && (raw.starts_with("127.") || raw.starts_with("[::1]")) {
                    Some(raw.to_owned())
                } else {
                    let norm = validate_bare_domain(raw).map_err(|e| {
                        CoreError::InvalidState(format!("invalid mesh infra domain: {e}"))
                    })?;
                    Some(norm)
                }
            }
            None => None,
        };

        if self.coords.is_empty() || self.coords.len() > MAX_DISCOVERED_COORDS {
            return Err(CoreError::InvalidState(format!(
                "mesh infra coords must contain 1..={MAX_DISCOVERED_COORDS} coordinator origins (got {})",
                self.coords.len()
            )));
        }
        let mut coords = Vec::with_capacity(self.coords.len());
        for raw in &self.coords {
            let canonical = validate_discovered_coord_origin(raw, allow_loopback_http)
                .map_err(|e| CoreError::InvalidState(format!("invalid coordinator origin: {e}")))?;
            if !coords.contains(&canonical) {
                coords.push(canonical);
            }
        }
        if coords.is_empty() || coords.len() > MAX_DISCOVERED_COORDS {
            return Err(CoreError::InvalidState(format!(
                "mesh infra coords must contain 1..={MAX_DISCOVERED_COORDS} unique origins"
            )));
        }

        let pwa_url = match self.pwa_url.as_deref() {
            Some(raw) => {
                let canonical = validate_discovered_coord_origin(raw, allow_loopback_http)
                    .map_err(|e| CoreError::InvalidState(format!("invalid pwa_url origin: {e}")))?;
                Some(canonical)
            }
            None => None,
        };

        if !self.relay_ws_path.starts_with('/')
            || self.relay_ws_path.len() > 256
            || self
                .relay_ws_path
                .bytes()
                .any(|b| b.is_ascii_control() || b.is_ascii_whitespace())
        {
            return Err(CoreError::InvalidState(format!(
                "invalid relay_ws_path '{}'",
                self.relay_ws_path
            )));
        }

        let hosting_mode = match self.hosting_mode.as_deref() {
            None => None,
            Some("open") => Some("open".to_owned()),
            Some("private") => Some("private".to_owned()),
            Some(other) => {
                return Err(CoreError::InvalidState(format!(
                    "invalid hosting_mode '{other}' (expected 'open' or 'private')"
                )));
            }
        };

        Ok(Self {
            version: MESH_INFRA_VERSION,
            domain,
            coords,
            pwa_url,
            relay_ws_path: self.relay_ws_path.clone(),
            hosting_mode,
            updated_at_ms: self.updated_at_ms,
        })
    }
}

/// Convert a validated coordinator HTTP(S) origin (`https://coord.example[:port]` or loopback
/// `http://127.0.0.1:<port>`) into the daemon blind-relay registration WebSocket URL
/// (`wss://<host[:port]>/v1/relay/daemon/<slot_id>/ws`).
pub fn coord_origin_to_daemon_ws_url(coord_origin: &str, slot_id: &str) -> CoreResult<String> {
    if slot_id.is_empty()
        || slot_id.contains('/')
        || !slot_id.bytes().all(|b| b.is_ascii_hexdigit())
    {
        return Err(CoreError::InvalidState(format!(
            "invalid daemon relay slot_id '{slot_id}'"
        )));
    }
    let parsed = url::Url::parse(coord_origin).map_err(|e| {
        CoreError::InvalidState(format!("invalid coord origin '{coord_origin}': {e}"))
    })?;
    let ws_scheme = match parsed.scheme() {
        "https" => "wss",
        "http" => "ws",
        other => {
            return Err(CoreError::InvalidState(format!(
                "unsupported coord origin scheme '{other}'"
            )));
        }
    };
    let host = parsed
        .host_str()
        .ok_or_else(|| CoreError::InvalidState("coord origin missing host".to_owned()))?;
    let authority = match parsed.port() {
        Some(port) => format!("{host}:{port}"),
        None => host.to_owned(),
    };
    Ok(format!(
        "{ws_scheme}://{authority}/v1/relay/daemon/{slot_id}/ws"
    ))
}

/// Path to `<home>/mesh/infra.json`.
pub fn mesh_infra_path(mesh_dir: &Path) -> PathBuf {
    mesh_dir.join(MESH_INFRA_FILENAME)
}

/// Read and strictly validate `<home>/mesh/infra.json` (symlink-guarded, bounded `<= 64 KiB`).
pub fn load_mesh_infra_config(
    mesh_dir: &Path,
    allow_loopback_http: bool,
) -> CoreResult<Option<MeshInfraConfig>> {
    let path = mesh_infra_path(mesh_dir);
    if !mesh_dir.exists() {
        return Ok(None);
    }
    ensure_non_symlink_dir(mesh_dir)?;
    let Some(cfg) =
        read_private_json::<MeshInfraConfig>(mesh_dir, &path, MAX_MESH_INFRA_JSON_BYTES)?
    else {
        return Ok(None);
    };
    let validated = cfg.validate(allow_loopback_http)?;
    Ok(Some(validated))
}

/// Atomically persist `<home>/mesh/infra.json` (`0600`, symlink-guarded).
pub fn save_mesh_infra_config(
    mesh_dir: &Path,
    cfg: &MeshInfraConfig,
    allow_loopback_http: bool,
) -> CoreResult<MeshInfraConfig> {
    let validated = cfg.validate(allow_loopback_http)?;
    ensure_non_symlink_dir(mesh_dir)?;
    let path = mesh_infra_path(mesh_dir);
    write_private_json_atomic(mesh_dir, &path, &validated)?;
    Ok(validated)
}

/// Remove `<home>/mesh/infra.json` safely without following symlinks.
pub fn remove_mesh_infra_config(mesh_dir: &Path) -> CoreResult<bool> {
    let path = mesh_infra_path(mesh_dir);
    if !mesh_dir.exists() {
        return Ok(false);
    }
    ensure_non_symlink_dir(mesh_dir)?;
    match fs::symlink_metadata(&path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                return Err(CoreError::InvalidState(format!(
                    "refusing to remove symlinked mesh infra config '{}'",
                    path.display()
                )));
            }
            fs::remove_file(&path).map_err(|e| {
                CoreError::InvalidState(format!("failed to remove '{}': {e}", path.display()))
            })?;
            Ok(true)
        }
        Err(err) if err.kind() == ErrorKind::NotFound => Ok(false),
        Err(err) => Err(CoreError::InvalidState(format!(
            "failed to stat '{}': {err}",
            path.display()
        ))),
    }
}

/// One live outbound `RelayTunnelHandle` managed by [`DaemonState`].
pub(crate) struct ManagedRelayTunnel {
    pub(crate) coord: String,
    pub(crate) daemon_ws_url: String,
    pub(crate) handle: RelayTunnelHandle,
}

/// Serialized lifecycle state for daemon-managed outbound blind-relay WSS tunnels.
///
/// Guarantees that concurrent `start_configured_relay_tunnels`, `reload_relay_tunnels`, and
/// `shutdown_relay_tunnels` never race and can NEVER install new tunnels after shutdown begins.
#[derive(Default)]
pub(crate) struct RelayTunnelLifecycle {
    pub(crate) shutting_down: bool,
    pub(crate) tunnels: Vec<ManagedRelayTunnel>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct EmptyRelayParams {}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct MeshRelaySetParams {
    #[serde(default)]
    domain: Option<String>,
    coords: Vec<String>,
    #[serde(default)]
    pwa_url: Option<String>,
    #[serde(default)]
    relay_ws_path: Option<String>,
    #[serde(default)]
    hosting_mode: Option<String>,
}

impl DaemonState {
    pub(crate) fn allow_loopback_relay_http(&self) -> bool {
        self.config().allow_loopback_relay_http
    }

    pub(crate) async fn load_mesh_infra_config_async(&self) -> CoreResult<Option<MeshInfraConfig>> {
        let mesh_dir = self.mesh_dir();
        let allow_loopback = self.allow_loopback_relay_http();
        tokio::task::spawn_blocking(move || load_mesh_infra_config(&mesh_dir, allow_loopback))
            .await
            .map_err(|e| CoreError::InvalidState(format!("mesh infra load panicked: {e}")))?
    }

    /// Load `<home>/mesh/infra.json` on daemon startup and spawn `RelayTunnelHandle`s for each
    /// configured coordinator (no-op if unconfigured; logs warning on invalid config without
    /// crashing local-only startup).
    pub async fn start_configured_relay_tunnels(self: &Arc<Self>) {
        match self.load_mesh_infra_config_async().await {
            Ok(Some(cfg)) => {
                if let Err(err) = self.reload_relay_tunnels(&cfg.coords).await {
                    warn!(error = ?err, "failed to start configured blind-relay tunnels");
                }
            }
            Ok(None) => {}
            Err(err) => {
                warn!(error = %err, "ignoring invalid mesh infra.json on startup (fail-closed)");
            }
        }
    }

    /// Shut down existing `RelayTunnelHandle`s cleanly and spawn fresh handles for `coords`.
    ///
    /// Pre-validates and converts ALL `coords` BEFORE stopping old tunnels or spawning any new
    /// handle, and serializes behind `relay_tunnel_lifecycle` so tunnels can NEVER be installed
    /// after daemon shutdown begins.
    pub(crate) async fn reload_relay_tunnels(
        self: &Arc<Self>,
        coords: &[String],
    ) -> Result<(), RpcError> {
        // Pre-validate and prepare all daemon WS URLs BEFORE modifying active tunnels (no partial spawn).
        let prepared: Vec<(String, String)> = if coords.is_empty() {
            Vec::new()
        } else {
            let tunnel_key = self.load_or_generate_tunnel_x25519_key().await?;
            let slot_id = derive_daemon_relay_slot_id(&tunnel_key.public_key_bytes());
            drop(tunnel_key);

            let mut list = Vec::with_capacity(coords.len());
            for coord in coords {
                let daemon_ws_url =
                    coord_origin_to_daemon_ws_url(coord, &slot_id).map_err(map_core_err)?;
                list.push((coord.clone(), daemon_ws_url));
            }
            list
        };

        let mut guard = self.relay_tunnels_slot().lock().await;
        if guard.shutting_down {
            return Ok(());
        }

        let old_handles = std::mem::take(&mut guard.tunnels);
        for managed in old_handles {
            managed.handle.shutdown().await;
        }

        let allow_loopback = self.allow_loopback_relay_http();
        let mut spawned = Vec::with_capacity(prepared.len());
        for (coord, daemon_ws_url) in prepared {
            let cfg =
                RelayTunnelConfig::new(daemon_ws_url.clone()).with_allow_loopback(allow_loopback);
            let handle = RelayTunnelHandle::spawn(Arc::clone(self), cfg);
            spawned.push(ManagedRelayTunnel {
                coord,
                daemon_ws_url,
                handle,
            });
        }
        guard.tunnels = spawned;
        Ok(())
    }

    /// Gracefully shut down all active outbound blind-relay WSS tunnels and mark lifecycle as
    /// shutting down so no concurrent reload can spawn tunnels after shutdown begins.
    pub async fn shutdown_relay_tunnels(&self) {
        let mut guard = self.relay_tunnels_slot().lock().await;
        guard.shutting_down = true;
        let handles = std::mem::take(&mut guard.tunnels);
        for managed in handles {
            managed.handle.shutdown().await;
        }
    }

    /// Clear active outbound tunnels without marking the daemon as permanently shutting down
    /// (used by `mesh.relay.clear` so a subsequent `mesh.relay.set` still works).
    async fn stop_active_relay_tunnels(&self) {
        let mut guard = self.relay_tunnels_slot().lock().await;
        let handles = std::mem::take(&mut guard.tunnels);
        for managed in handles {
            managed.handle.shutdown().await;
        }
    }

    /// Snapshot active relay infrastructure + live tunnel status for `mesh.status` and
    /// `mesh.gateway.snapshot` (returns `None` when unconfigured and no tunnels are active).
    pub(crate) async fn relay_summary(&self) -> Option<MeshRelaySummary> {
        let infra = self.load_mesh_infra_config_async().await.ok().flatten();
        let tunnels: Vec<RelayTunnelStatusSummary> = {
            let guard = self.relay_tunnels_slot().lock().await;
            guard
                .tunnels
                .iter()
                .map(|t| RelayTunnelStatusSummary {
                    coord: t.coord.clone(),
                    connected: t.handle.is_connected(),
                })
                .collect()
        };

        if infra.is_none() && tunnels.is_empty() {
            return None;
        }
        Some(MeshRelaySummary {
            domain: infra.as_ref().and_then(|c| c.domain.clone()),
            coords: infra.as_ref().map(|c| c.coords.clone()).unwrap_or_default(),
            pwa_url: infra.as_ref().and_then(|c| c.pwa_url.clone()),
            relay_tunnels: tunnels,
        })
    }

    async fn build_relay_get_response(self: &Arc<Self>) -> Result<Value, RpcError> {
        let infra = self
            .load_mesh_infra_config_async()
            .await
            .map_err(map_core_err)?;
        // Strictly read-only: NEVER generate `tunnel_x25519.key` on `mesh.relay.get` or `epsilon doctor`.
        let relay_slot_id = self
            .load_existing_tunnel_x25519_key()
            .await?
            .map(|tunnel_key| derive_daemon_relay_slot_id(&tunnel_key.public_key_bytes()));

        let tunnels_json: Vec<Value> = {
            let guard = self.relay_tunnels_slot().lock().await;
            guard
                .tunnels
                .iter()
                .map(|t| {
                    json!({
                        "coord": t.coord,
                        "connected": t.handle.is_connected(),
                        "daemon_ws_url": t.daemon_ws_url,
                    })
                })
                .collect()
        };

        let configured = infra.is_some();
        let domain = infra.as_ref().and_then(|c| c.domain.clone());
        let coords = infra.as_ref().map(|c| c.coords.clone()).unwrap_or_default();
        let pwa_url = infra.as_ref().and_then(|c| c.pwa_url.clone());
        let infra_val = serde_json::to_value(&infra).map_err(map_serde_err)?;

        Ok(json!({
            "configured": configured,
            "infra": infra_val,
            "domain": domain,
            "coords": coords,
            "pwa_url": pwa_url,
            "relay_slot_id": relay_slot_id,
            "relay_tunnels": tunnels_json,
        }))
    }

    pub(crate) async fn rpc_mesh_relay_get(
        self: &Arc<Self>,
        params: Value,
    ) -> Result<Value, RpcError> {
        let _params: EmptyRelayParams = parse_optional_params(params)?;
        self.build_relay_get_response().await
    }

    pub(crate) async fn rpc_mesh_relay_set(
        self: &Arc<Self>,
        params: Value,
    ) -> Result<Value, RpcError> {
        let params: MeshRelaySetParams = parse_params(params)?;
        let candidate = MeshInfraConfig {
            version: MESH_INFRA_VERSION,
            domain: params.domain,
            coords: params.coords,
            pwa_url: params.pwa_url,
            relay_ws_path: params.relay_ws_path.unwrap_or_else(default_relay_ws_path),
            hosting_mode: params.hosting_mode,
            updated_at_ms: self.clock().now_ms(),
        };

        let mesh_dir = self.mesh_dir();
        let allow_loopback = self.allow_loopback_relay_http();
        let _mesh_guard = self.mesh_lock().lock().await;
        let saved = tokio::task::spawn_blocking(move || {
            save_mesh_infra_config(&mesh_dir, &candidate, allow_loopback)
        })
        .await
        .map_err(|e| {
            RpcError::new(
                RpcError::INTERNAL_ERROR,
                format!("mesh infra save panicked: {e}"),
            )
        })?
        .map_err(|e| RpcError::new(RpcError::INVALID_PARAMS, e.to_string()))?;

        self.reload_relay_tunnels(&saved.coords).await?;
        drop(_mesh_guard);

        self.build_relay_get_response().await
    }

    pub(crate) async fn rpc_mesh_relay_clear(
        self: &Arc<Self>,
        params: Value,
    ) -> Result<Value, RpcError> {
        let _params: EmptyRelayParams = parse_optional_params(params)?;
        let mesh_dir = self.mesh_dir();
        let _mesh_guard = self.mesh_lock().lock().await;
        let previously_configured =
            tokio::task::spawn_blocking(move || remove_mesh_infra_config(&mesh_dir))
                .await
                .map_err(|e| {
                    RpcError::new(
                        RpcError::INTERNAL_ERROR,
                        format!("mesh infra clear panicked: {e}"),
                    )
                })?
                .map_err(map_core_err)?;
        self.stop_active_relay_tunnels().await;
        drop(_mesh_guard);

        Ok(json!({
            "cleared": true,
            "previously_configured": previously_configured,
        }))
    }
}
