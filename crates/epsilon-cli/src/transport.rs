//! Unified mesh-first `DaemonTransport` abstraction across `LocalSocket`, `IrohMesh` (Primary,
//! `/epsilon/rpc/1` QUIC via local `mesh.tunnel.open` splice), and `SshFallback` (bootstrap
//! pairing & emergency access) (ADR 0024).

use std::future::Future;
use std::io;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::time::Duration;

use epsilon_coord::{FleetRouteCache, RouteDecision, resolve_best_node_for_path};
pub use epsilon_core::ENV_EPSILON_NODE;
use epsilon_daemon::{RpcClient, RpcClientError};
use epsilon_proto::{
    MeshErrorKind, PeerId, RpcRequest, RpcResponse, ServerFrame, TransportPath, TunnelOpenResponse,
};
use epsilon_tui::ConnectionTarget;
use epsilon_web::{BoxedDaemonStream, DaemonStreamConnector};
use serde_json::json;
use tokio::io::{AsyncBufReadExt, AsyncRead, AsyncWrite, AsyncWriteExt, BufReader};

use crate::commands::{Cli, CliError, CliResult, Commands, DaemonAction};
use crate::connect::{DaemonEndpoints, connect_local_daemon, connect_local_unix_stream};
use crate::mesh::MeshCommands;
use crate::ssh::{
    ConnectFuture, ConnectedClient, SshError, TransportConnector, connect_ssh_client_with_key,
    open_ssh_stdio_stream,
};

/// Maximum NDJSON response line size accepted during `mesh.tunnel.open` upgrade handshake.
const MAX_TUNNEL_HANDSHAKE_LINE_BYTES: usize = 1024 * 1024;

/// Bounded timeout waiting for the local daemon's `mesh.tunnel.open` upgrade response.
const TUNNEL_OPEN_TIMEOUT: Duration = Duration::from_secs(20);

/// Local fleet routing cache filename stored under `<home_dir>/fleet-route-cache.json` (ADR 0029).
pub const FLEET_ROUTE_CACHE_FILENAME: &str = "fleet-route-cache.json";

/// Maximum accepted byte size for the local fleet routing cache file (512 KiB).
const MAX_FLEET_ROUTE_CACHE_BYTES: u64 = 512 * 1024;

/// Origin of the active daemon transport target selection (ADR 0024, ADR 0029).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TargetSource {
    CliFlag,
    EnvVar,
    AutoRoute,
    Default,
}

/// Safely load an optional local [`FleetRouteCache`] from `<home_dir>/fleet-route-cache.json`
/// without following symlinks or reading unbounded files. Returns `None` if absent or invalid.
pub fn load_fleet_route_cache(home_dir: &Path) -> Option<FleetRouteCache> {
    let path = home_dir.join(FLEET_ROUTE_CACHE_FILENAME);
    let meta = std::fs::symlink_metadata(&path).ok()?;
    if meta.file_type().is_symlink() || !meta.is_file() || meta.len() > MAX_FLEET_ROUTE_CACHE_BYTES
    {
        return None;
    }
    let bytes = std::fs::read(&path).ok()?;
    serde_json::from_slice(&bytes).ok()
}

fn infer_cli_target_tree_path(cli: &Cli) -> Option<String> {
    if let Some(ref swarm) = cli.swarm {
        let trimmed = swarm.trim();
        if !trimmed.is_empty() {
            return Some(if trimmed.starts_with('/') {
                trimmed.to_owned()
            } else {
                format!("/{trimmed}")
            });
        }
    }
    None
}

/// Transport-agnostic daemon endpoint selector resolved once at top-level CLI dispatch (ADR 0024).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DaemonTransport {
    LocalSocket {
        endpoints: DaemonEndpoints,
        autostart: bool,
    },
    IrohMesh {
        endpoints: DaemonEndpoints,
        autostart: bool,
        node_selector: String,
        source: TargetSource,
    },
    SshFallback {
        host: String,
        identity_key: Option<PathBuf>,
    },
}

/// Raw full-duplex NDJSON byte stream connected to a local, iroh QUIC mesh, or SSH daemon.
pub struct DaemonByteStream {
    pub reader: Box<dyn AsyncRead + Unpin + Send>,
    pub writer: Box<dyn AsyncWrite + Unpin + Send>,
    pub target: ConnectionTarget,
    pub is_remote: bool,
    pub source: TargetSource,
    pub tunnel_info: Option<TunnelOpenResponse>,
    pub guard: Option<Box<dyn Send + Sync>>,
}

/// Live multiplexed [`RpcClient`] paired with resolved transport metadata and lifecycle guard.
pub struct ConnectedDaemon {
    connected: ConnectedClient,
    target: ConnectionTarget,
    is_remote: bool,
    source: TargetSource,
    tunnel_info: Option<TunnelOpenResponse>,
}

impl ConnectedDaemon {
    /// Borrow the underlying multiplexed [`RpcClient`].
    pub fn client(&self) -> &RpcClient {
        self.connected.client()
    }

    /// Return the resolved [`ConnectionTarget`] (including live mesh path and RTT when applicable).
    pub fn target(&self) -> &ConnectionTarget {
        &self.target
    }

    /// Returns `true` when connected to a remote daemon (iroh QUIC mesh peer or SSH host).
    pub fn is_remote(&self) -> bool {
        self.is_remote
    }

    /// Return how this target was selected (`CliFlag`, `EnvVar`, or `Default`).
    pub fn source(&self) -> TargetSource {
        self.source
    }

    /// Return the `mesh.tunnel.open` response metadata when connected via `IrohMesh`.
    pub fn tunnel_info(&self) -> Option<&TunnelOpenResponse> {
        self.tunnel_info.as_ref()
    }

    /// Return a concise human node label when targeting a remote node, or `None` when local.
    pub fn remote_label(&self) -> Option<&str> {
        match &self.target {
            ConnectionTarget::Local => None,
            ConnectionTarget::Mesh { label, peer_id, .. } => {
                let trimmed = label.trim();
                if trimmed.is_empty() {
                    Some(peer_id.as_str())
                } else {
                    Some(trimmed)
                }
            }
            ConnectionTarget::Ssh(host) => Some(host.as_str()),
        }
    }

    /// Consume this handle into a [`ConnectedClient`] carrying the resolved [`ConnectionTarget`].
    pub fn into_connected_client(self) -> ConnectedClient {
        self.connected.with_target(self.target)
    }
}

/// Returns `true` for strictly local OS/filesystem lifecycle commands that ignore ambient
/// `$EPSILON_NODE` (while still failing closed on explicit CLI `--node`, ADR 0024).
pub fn is_strictly_local_command(command: Option<&Commands>) -> bool {
    match command {
        Some(Commands::Patch(_))
        | Some(Commands::Read(_))
        | Some(Commands::Attach(_))
        | Some(Commands::Ssh(_))
        | Some(Commands::Bootstrap(_)) => true,
        Some(Commands::Daemon(args)) => matches!(
            args.action,
            None | Some(DaemonAction::Upgrade(_))
                | Some(DaemonAction::UpgradeWorker(_))
                | Some(DaemonAction::Install(_))
                | Some(DaemonAction::Uninstall(_))
                | Some(DaemonAction::Attach(_))
        ),

        Some(Commands::Node(args)) => match &args.command {
            crate::commands::NodeCommands::Bootstrap(_) => true,
            crate::commands::NodeCommands::Pair(pair) => {
                pair.cert.is_none() && pair.cert_file.is_none()
            }
            _ => false,
        },

        Some(Commands::Mesh(args)) => match &args.command {
            MeshCommands::Bootstrap(_) => true,
            MeshCommands::Pair(pair) => pair.cert.is_none() && pair.cert_file.is_none(),
            _ => false,
        },
        _ => false,
    }
}

fn validate_node_selector(raw: &str, flag_name: &str) -> CliResult<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(CliError::Usage(format!("`{flag_name}` must not be empty")));
    }
    if trimmed.chars().any(|c| c == '\0' || c.is_control()) {
        return Err(CliError::Usage(format!(
            "`{flag_name}` must not contain control characters"
        )));
    }
    Ok(trimmed.to_owned())
}

fn is_local_selector_alias(sel: &str) -> bool {
    sel.eq_ignore_ascii_case("local") || sel.eq_ignore_ascii_case("self")
}

impl DaemonTransport {
    /// Resolve the single canonical [`DaemonTransport`] once at top-level CLI dispatch,
    /// reading `$EPSILON_NODE` from the process environment and consulting the optional local
    /// fleet routing cache when no explicit transport override is supplied (ADR 0024, ADR 0029).
    pub fn resolve(cli: &Cli, endpoints: DaemonEndpoints, autostart: bool) -> CliResult<Self> {
        let env_node = std::env::var(ENV_EPSILON_NODE).ok();
        let fleet_cache = load_fleet_route_cache(&endpoints.home_dir);
        let inferred_path = infer_cli_target_tree_path(cli);
        Self::resolve_with_fleet_route(
            cli,
            env_node.as_deref(),
            inferred_path.as_deref(),
            fleet_cache.as_ref(),
            endpoints,
            autostart,
        )
    }

    /// Pure deterministic transport resolver suitable for unit tests without mutating process env.
    pub fn resolve_from(
        cli: &Cli,
        env_node: Option<&str>,
        endpoints: DaemonEndpoints,
        autostart: bool,
    ) -> CliResult<Self> {
        Self::resolve_with_fleet_route(cli, env_node, None, None, endpoints, autostart)
    }

    /// Pure deterministic transport resolver incorporating ADR 0029 `AgentTree` fleet auto-routing
    /// whenever `--node`, `$EPSILON_NODE`, `--local`, and `--ssh` are not explicitly forced.
    pub fn resolve_with_fleet_route(
        cli: &Cli,
        env_node: Option<&str>,
        target_tree_path: Option<&str>,
        fleet_cache: Option<&FleetRouteCache>,
        endpoints: DaemonEndpoints,
        autostart: bool,
    ) -> CliResult<Self> {
        let allows_global_ssh_key = cli.ssh.is_some()
            || matches!(
                cli.command,
                Some(Commands::Ssh(_))
                    | Some(Commands::Bootstrap(_))
                    | Some(Commands::Pair(crate::commands::pair::PairArgs {
                        action: crate::commands::pair::PairAction::Ssh(_)
                    }))
            )
            || matches!(
                cli.command,
                Some(Commands::Mesh(ref m))
                    if matches!(m.command, MeshCommands::Bootstrap(ref b) if b.host.is_some())
            );
        if cli.ssh_key.is_some() && !allows_global_ssh_key {
            return Err(CliError::Usage(
                "`--ssh-key` requires `--ssh <host>`, `epsilon ssh <host>`, `epsilon pair ssh <host>`, or `epsilon bootstrap <host>`"
                    .to_owned(),
            ));
        }

        if cli.local && cli.node.is_some() {
            return Err(CliError::Usage(
                "`--local` cannot be combined with `--node`; select a single transport target"
                    .to_owned(),
            ));
        }
        if cli.local && cli.ssh.is_some() {
            return Err(CliError::Usage(
                "`--local` cannot be combined with `--ssh`; select a single transport target"
                    .to_owned(),
            ));
        }
        if cli.node.is_some() && cli.ssh.is_some() {
            return Err(CliError::Usage(
                "`--node` cannot be combined with `--ssh`; select a single transport target"
                    .to_owned(),
            ));
        }

        if cli.local {
            return Ok(Self::LocalSocket {
                endpoints,
                autostart,
            });
        }

        if let Some(ref host) = cli.ssh {
            return Ok(Self::SshFallback {
                host: host.clone(),
                identity_key: cli.ssh_key.clone(),
            });
        }

        if let Some(ref raw_node) = cli.node {
            let sel = validate_node_selector(raw_node, "--node")?;
            if is_local_selector_alias(&sel) {
                return Ok(Self::LocalSocket {
                    endpoints,
                    autostart,
                });
            }
            return Ok(Self::IrohMesh {
                endpoints,
                autostart,
                node_selector: sel,
                source: TargetSource::CliFlag,
            });
        }

        if let Some(raw_env) = env_node
            && !raw_env.trim().is_empty()
        {
            if is_strictly_local_command(cli.command.as_ref()) {
                return Ok(Self::LocalSocket {
                    endpoints,
                    autostart,
                });
            }
            let sel = validate_node_selector(raw_env, ENV_EPSILON_NODE)?;
            if is_local_selector_alias(&sel) {
                return Ok(Self::LocalSocket {
                    endpoints,
                    autostart,
                });
            }
            return Ok(Self::IrohMesh {
                endpoints,
                autostart,
                node_selector: sel,
                source: TargetSource::EnvVar,
            });
        }

        if !is_strictly_local_command(cli.command.as_ref())
            && let (Some(tree_path), Some(cache)) = (target_tree_path, fleet_cache)
            && let RouteDecision::RemoteLive { peer_id, .. } =
                resolve_best_node_for_path(tree_path, None, &cache.local, &cache.peers)
        {
            return Ok(Self::IrohMesh {
                endpoints,
                autostart,
                node_selector: peer_id.as_str().to_owned(),
                source: TargetSource::AutoRoute,
            });
        }

        Ok(Self::LocalSocket {
            endpoints,
            autostart,
        })
    }

    /// Returns `true` when this transport targets a remote daemon (either iroh mesh or SSH).
    pub fn is_remote_target(&self) -> bool {
        !matches!(self, Self::LocalSocket { .. })
    }

    /// Return the local Unix socket path when backed by local daemon endpoints.
    pub fn local_socket_path(&self) -> Option<&Path> {
        match self {
            Self::LocalSocket { endpoints, .. } | Self::IrohMesh { endpoints, .. } => {
                Some(&endpoints.socket_path)
            }
            Self::SshFallback { .. } => None,
        }
    }

    /// Return the configured mesh node selector when targeting `IrohMesh`.
    pub fn mesh_node_selector(&self) -> Option<&str> {
        match self {
            Self::IrohMesh { node_selector, .. } => Some(node_selector.as_str()),
            Self::LocalSocket { .. } | Self::SshFallback { .. } => None,
        }
    }

    /// Return how this transport was selected (`CliFlag`, `EnvVar`, or `Default`).
    pub fn source(&self) -> TargetSource {
        match self {
            Self::LocalSocket { .. } => TargetSource::Default,
            Self::IrohMesh { source, .. } => *source,
            Self::SshFallback { .. } => TargetSource::CliFlag,
        }
    }

    /// Return a best-effort [`ConnectionTarget`] prior to opening a live stream.
    pub fn preliminary_target(&self) -> ConnectionTarget {
        match self {
            Self::LocalSocket { .. } => ConnectionTarget::Local,
            Self::IrohMesh { node_selector, .. } => ConnectionTarget::Mesh {
                label: node_selector.clone(),
                peer_id: PeerId::from(node_selector.clone()),
                transport_path: TransportPath::Unknown,
                rtt_ms: None,
            },
            Self::SshFallback { host, .. } => ConnectionTarget::Ssh(host.clone()),
        }
    }

    /// Fail closed when a strictly local OS/lifecycle subcommand is invoked with a remote target.
    pub fn require_local(&self, subcommand: &str) -> CliResult<()> {
        match self {
            Self::LocalSocket { .. } => Ok(()),
            Self::SshFallback { .. } => Err(CliError::Usage(format!(
                "`--ssh` cannot be combined with local-only subcommand `{subcommand}`"
            ))),
            Self::IrohMesh {
                node_selector,
                source,
                ..
            } => {
                let origin = match source {
                    TargetSource::EnvVar => format!("`{ENV_EPSILON_NODE}={node_selector}`"),
                    TargetSource::CliFlag | TargetSource::Default | TargetSource::AutoRoute => {
                        format!("`--node {node_selector}`")
                    }
                };
                let hint = if *source == TargetSource::EnvVar {
                    "; pass `--local` to run on this machine"
                } else {
                    ""
                };
                Err(CliError::Usage(format!(
                    "{origin} cannot be combined with local-only subcommand `{subcommand}`{hint}"
                )))
            }
        }
    }

    /// Enforce `[D68]` mesh-immutable inbound execution policy on `epsilon policy set` fail-closed.
    pub fn reject_mesh_for_policy_set(&self) -> CliResult<()> {
        if let Self::IrohMesh {
            node_selector,
            source,
            ..
        } = self
        {
            let env_hint = if *source == TargetSource::EnvVar {
                " (or pass `--local` to update this machine's local policy)"
            } else {
                ""
            };
            return Err(CliError::Usage(format!(
                "inbound execution policy is local-only and mesh-immutable ([D68]); run directly on '{node_selector}' or via 'epsilon --ssh <host> policy set'{env_hint}"
            )));
        }
        Ok(())
    }

    /// Open a raw full-duplex NDJSON daemon byte stream over local UDS, spliced `/epsilon/rpc/1`
    /// QUIC tunnel, or SSH stdio bridge (ADR 0024).
    pub async fn open_stream(&self) -> CliResult<DaemonByteStream> {
        match self {
            Self::LocalSocket {
                endpoints,
                autostart,
            } => {
                let stream = connect_local_unix_stream(endpoints, *autostart).await?;
                let (read_half, write_half) = stream.into_split();
                Ok(DaemonByteStream {
                    reader: Box::new(read_half),
                    writer: Box::new(write_half),
                    target: ConnectionTarget::Local,
                    is_remote: false,
                    source: TargetSource::Default,
                    tunnel_info: None,
                    guard: None,
                })
            }
            Self::IrohMesh {
                endpoints,
                autostart,
                node_selector,
                source,
            } => open_iroh_mesh_tunnel_stream(endpoints, *autostart, node_selector, *source).await,
            Self::SshFallback { host, identity_key } => {
                let (stdout, stdin, ssh_handle) =
                    open_ssh_stdio_stream(host, identity_key.as_deref(), None, None).await?;
                Ok(DaemonByteStream {
                    reader: Box::new(stdout),
                    writer: Box::new(stdin),
                    target: ConnectionTarget::Ssh(host.clone()),
                    is_remote: true,
                    source: TargetSource::CliFlag,
                    tunnel_info: None,
                    guard: Some(Box::new(ssh_handle)),
                })
            }
        }
    }

    /// Open a verified multiplexed [`ConnectedDaemon`] ready for RPC calls and event streaming.
    pub async fn connect(&self) -> CliResult<ConnectedDaemon> {
        match self {
            Self::LocalSocket {
                endpoints,
                autostart,
            } => {
                let client = connect_local_daemon(endpoints, *autostart).await?;
                Ok(ConnectedDaemon {
                    connected: ConnectedClient::new(client),
                    target: ConnectionTarget::Local,
                    is_remote: false,
                    source: TargetSource::Default,
                    tunnel_info: None,
                })
            }
            Self::IrohMesh {
                endpoints,
                autostart,
                node_selector,
                source,
            } => {
                let stream =
                    open_iroh_mesh_tunnel_stream(endpoints, *autostart, node_selector, *source)
                        .await?;
                let caller_token =
                    std::env::var(epsilon_daemon::state::ENV_EPSILON_CALLER_TOKEN).ok();
                let client = RpcClient::connect_io(stream.reader, stream.writer)
                    .with_default_caller_token(caller_token);
                let connected = match stream.guard {
                    Some(g) => ConnectedClient::with_guard(client, g),
                    None => ConnectedClient::new(client),
                };
                Ok(ConnectedDaemon {
                    connected,
                    target: stream.target,
                    is_remote: stream.is_remote,
                    source: stream.source,
                    tunnel_info: stream.tunnel_info,
                })
            }
            Self::SshFallback { host, identity_key } => {
                let connected = connect_ssh_client_with_key(host, identity_key.as_deref()).await?;
                Ok(ConnectedDaemon {
                    connected,
                    target: ConnectionTarget::Ssh(host.clone()),
                    is_remote: true,
                    source: TargetSource::CliFlag,
                    tunnel_info: None,
                })
            }
        }
    }
}

async fn open_iroh_mesh_tunnel_stream(
    endpoints: &DaemonEndpoints,
    autostart: bool,
    node_selector: &str,
    source: TargetSource,
) -> CliResult<DaemonByteStream> {
    let stream = connect_local_unix_stream(endpoints, autostart).await?;
    let (read_half, mut write_half) = stream.into_split();

    let mut params = json!({ "node": node_selector });
    if let Ok(token) = std::env::var(epsilon_daemon::state::ENV_EPSILON_CALLER_TOKEN)
        && !token.trim().is_empty()
        && let Some(obj) = params.as_object_mut()
    {
        obj.insert("caller_token".to_owned(), serde_json::Value::String(token));
    }
    let req = RpcRequest::new(1u64, "mesh.tunnel.open", params);
    let mut line = serde_json::to_string(&req)?;
    line.push('\n');
    write_half.write_all(line.as_bytes()).await?;
    write_half.flush().await?;

    // Keep `BufReader` as the returned reader so any bytes prefetched past the handshake `\n`
    // are seamlessly preserved for the spliced RPC stream.
    let mut buf_reader = BufReader::new(read_half);
    let mut resp_bytes = Vec::with_capacity(256);
    let read_res = tokio::time::timeout(
        TUNNEL_OPEN_TIMEOUT,
        read_bounded_ndjson_line(&mut buf_reader, &mut resp_bytes, MAX_TUNNEL_HANDSHAKE_LINE_BYTES),
    )
    .await
    .map_err(|_| {
        CliError::Mesh(format!(
            "timed out after {}s opening mesh tunnel to '{node_selector}'\n  hint: check 'epsilon mesh status' and verify the remote daemon is running; for emergency access use 'epsilon --ssh <host> ...'",
            TUNNEL_OPEN_TIMEOUT.as_secs()
        ))
    })??;

    if read_res == 0 {
        return Err(CliError::Mesh(format!(
            "local daemon closed socket during mesh.tunnel.open for '{node_selector}'"
        )));
    }

    let resp_line = std::str::from_utf8(&resp_bytes).map_err(|err| {
        CliError::Mesh(format!(
            "invalid UTF-8 in mesh.tunnel.open response for '{node_selector}': {err}"
        ))
    })?;

    let rpc_resp: RpcResponse = match serde_json::from_str::<ServerFrame>(resp_line.trim()) {
        Ok(ServerFrame::Response(resp)) => resp,
        Ok(ServerFrame::Event(_)) => {
            return Err(CliError::Mesh(format!(
                "unexpected event frame during mesh.tunnel.open handshake for '{node_selector}'"
            )));
        }
        Err(frame_err) => serde_json::from_str::<RpcResponse>(resp_line.trim()).map_err(|_| {
            CliError::Mesh(format!(
                "malformed mesh.tunnel.open response from local daemon: {frame_err}"
            ))
        })?,
    };

    if let Some(err) = rpc_resp.error() {
        return Err(CliError::Mesh(format_mesh_error(
            err.code,
            &err.message,
            Some(node_selector),
        )));
    }

    let result_val = rpc_resp.result().ok_or_else(|| {
        CliError::Mesh(format!(
            "mesh.tunnel.open response for '{node_selector}' missing 'result'"
        ))
    })?;
    let tunnel: TunnelOpenResponse = serde_json::from_value(result_val.clone()).map_err(|err| {
        CliError::Mesh(format!(
            "invalid TunnelOpenResponse from local daemon for '{node_selector}': {err}"
        ))
    })?;

    if !tunnel.attached {
        return Err(CliError::Mesh(format!(
            "local daemon did not attach mesh tunnel for '{node_selector}'"
        )));
    }

    match tunnel.mode.as_str() {
        "local" => Ok(DaemonByteStream {
            reader: Box::new(buf_reader),
            writer: Box::new(write_half),
            target: ConnectionTarget::Local,
            is_remote: false,
            source,
            tunnel_info: Some(tunnel),
            guard: None,
        }),
        "iroh_quic" => {
            let label = tunnel
                .label
                .clone()
                .filter(|s| !s.trim().is_empty())
                .unwrap_or_else(|| node_selector.to_owned());
            let peer_id = tunnel
                .peer_id
                .clone()
                .unwrap_or_else(|| PeerId::from(node_selector.to_owned()));
            let target = ConnectionTarget::Mesh {
                label,
                peer_id,
                transport_path: tunnel.transport_path,
                rtt_ms: tunnel.rtt_ms,
            };
            Ok(DaemonByteStream {
                reader: Box::new(buf_reader),
                writer: Box::new(write_half),
                target,
                is_remote: true,
                source,
                tunnel_info: Some(tunnel),
                guard: None,
            })
        }
        other => Err(CliError::Mesh(format!(
            "unsupported mesh.tunnel.open mode '{other}' for '{node_selector}'"
        ))),
    }
}

async fn read_bounded_ndjson_line<R: AsyncRead + Unpin>(
    reader: &mut BufReader<R>,
    out: &mut Vec<u8>,
    max_bytes: usize,
) -> io::Result<usize> {
    out.clear();
    let mut total = 0usize;
    loop {
        let buf = reader.fill_buf().await?;
        if buf.is_empty() {
            return Ok(total);
        }
        if let Some(nl_pos) = buf.iter().position(|&b| b == b'\n') {
            let take = nl_pos + 1;
            if total.saturating_add(take) > max_bytes {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("mesh.tunnel.open response exceeded {max_bytes} bytes"),
                ));
            }
            out.extend_from_slice(&buf[..take]);
            reader.consume(take);
            return Ok(total + take);
        }
        let len = buf.len();
        if total.saturating_add(len) > max_bytes {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("mesh.tunnel.open response exceeded {max_bytes} bytes"),
            ));
        }
        out.extend_from_slice(buf);
        reader.consume(len);
        total += len;
    }
}

/// Map a structured JSON-RPC error code (`-32040..-32049`) back to [`MeshErrorKind`] (ADR 0024).
pub const fn mesh_error_kind_from_code(code: i32) -> Option<MeshErrorKind> {
    match code {
        -32040 => Some(MeshErrorKind::PeerUnknown),
        -32041 => Some(MeshErrorKind::PeerAmbiguous),
        -32042 => Some(MeshErrorKind::PeerOffline),
        -32043 => Some(MeshErrorKind::PeerRevoked),
        -32044 => Some(MeshErrorKind::VersionSkew),
        -32045 => Some(MeshErrorKind::AuthDenied),
        -32046 => Some(MeshErrorKind::PolicyDenied),
        -32047 => Some(MeshErrorKind::LocalMeshDisabled),
        -32048 => Some(MeshErrorKind::ProxyHopLimit),
        -32049 => Some(MeshErrorKind::CertExpired),
        _ => None,
    }
}

/// Format a structured mesh JSON-RPC error (`-32040..-32049`) with a crisp, actionable
/// remediation hint (including `--ssh` escape hatches where appropriate, ADR 0024).
pub fn format_mesh_error(code: i32, raw_message: &str, selector: Option<&str>) -> String {
    let target_note = selector
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|s| format!(" [node: {s}]"))
        .unwrap_or_default();

    let Some(kind) = mesh_error_kind_from_code(code) else {
        return format!("rpc error ({code}){target_note}: {raw_message}");
    };

    let hint = match kind {
        MeshErrorKind::PeerUnknown => {
            "run 'epsilon mesh list' to inspect paired nodes, or pair a new node with 'epsilon --ssh <host> mesh pair'"
        }
        MeshErrorKind::PeerAmbiguous => {
            "pass the exact 64-hex PeerId from 'epsilon mesh list' (for example 'epsilon --node <peer_id> ...')"
        }
        MeshErrorKind::PeerOffline => {
            "check 'epsilon mesh status' and verify the remote daemon is running; for emergency access use 'epsilon --ssh <host> ...'"
        }
        MeshErrorKind::PeerRevoked => {
            "this peer certificate has been revoked; re-pair via 'epsilon --ssh <host> mesh pair' if intended"
        }
        MeshErrorKind::VersionSkew => {
            "upgrade the older daemon with 'epsilon daemon upgrade' (or 'epsilon --ssh <host> daemon upgrade')"
        }
        MeshErrorKind::AuthDenied => {
            "inspect peer trust tier and allowed_projects with 'epsilon mesh list', or use 'epsilon --ssh <host> ...' for local-only operations"
        }
        MeshErrorKind::PolicyDenied => {
            "inbound execution policy is local-only ([D68]); update it directly on the target node or via 'epsilon --ssh <host> policy set ...'"
        }
        MeshErrorKind::LocalMeshDisabled => {
            "initialize the Personal Mesh with 'epsilon mesh init' and ensure the daemon is not restricted to '--iroh-relay=local' for WAN peers"
        }
        MeshErrorKind::ProxyHopLimit => {
            "multi-hop mesh proxying is forbidden; target the destination node directly from your local daemon"
        }
        MeshErrorKind::CertExpired => {
            "re-issue or re-pair the expired node certificate via 'epsilon --ssh <host> mesh pair'"
        }
    };

    format!("mesh error ({kind}, {code}){target_note}: {raw_message}\n  hint: {hint}")
}

/// Strip redundant JSON-RPC / `CoreError` plumbing prefixes from human-facing CLI error messages
/// while preserving the underlying actionable detail.
fn clean_rpc_error_message(message: &str) -> String {
    let trimmed = message.trim();
    for prefix in [
        "invalid state transition: ",
        "invalid params: ",
        "model client error: ",
        "authentication required: ",
    ] {
        if let Some(rest) = trimmed.strip_prefix(prefix) {
            let rest = rest.trim();
            if !rest.is_empty() {
                return rest.to_owned();
            }
        }
    }
    for prefix in ["resource not found: ", "not found: "] {
        if let Some(rest) = trimmed.strip_prefix(prefix) {
            let rest = rest.trim();
            if !rest.is_empty() {
                if rest.to_ascii_lowercase().contains("not found") {
                    return rest.to_owned();
                }
                return format!("{rest} not found");
            }
        }
    }
    trimmed.to_owned()
}

/// Format an [`RpcClientError`], upgrading structured mesh error codes `-32040..-32049` with
/// actionable remediation hints and stripping raw JSON-RPC plumbing prefixes in human-facing CLI
/// errors while preserving the underlying actionable message.
pub fn format_rpc_client_error(err: &RpcClientError) -> String {
    match err {
        RpcClientError::Rpc { code, message, .. } if mesh_error_kind_from_code(*code).is_some() => {
            format_mesh_error(*code, message, None)
        }
        RpcClientError::Rpc { message, .. } => {
            let cleaned = clean_rpc_error_message(message);
            if cleaned.is_empty() {
                err.to_string()
            } else {
                cleaned
            }
        }
        other => other.to_string(),
    }
}

/// Unified [`TransportConnector`] bridging [`DaemonTransport`] (`LocalSocket`, `IrohMesh`, or
/// `SshFallback`) into the auto-reconnecting TUI transport (ADR 0024).
#[derive(Debug, Clone)]
pub struct DaemonTransportConnector {
    transport: DaemonTransport,
}

impl DaemonTransportConnector {
    pub fn new(transport: DaemonTransport) -> Self {
        Self { transport }
    }
}

impl TransportConnector for DaemonTransportConnector {
    fn target(&self) -> ConnectionTarget {
        self.transport.preliminary_target()
    }

    fn connect(&self) -> ConnectFuture<'_> {
        Box::pin(async move {
            let conn = self.transport.connect().await.map_err(|err| match err {
                CliError::Connect(c) => SshError::Local(c),
                CliError::Ssh(s) => s,
                CliError::Rpc(r) => SshError::Rpc(r),
                other => SshError::Mesh(other.to_string()),
            })?;
            Ok(conn.into_connected_client())
        })
    }
}

/// Unified [`DaemonStreamConnector`] bridging [`DaemonTransport`] into `epsilon-web` so
/// `epsilon --node <label> web` and `epsilon --ssh <host> web` stream live over `/epsilon/rpc/1`
/// QUIC or SSH stdio fallback (ADR 0024).
#[derive(Debug, Clone)]
pub struct CliStreamConnector {
    transport: DaemonTransport,
}

impl CliStreamConnector {
    pub fn new(transport: DaemonTransport) -> Self {
        Self { transport }
    }
}

impl DaemonStreamConnector for CliStreamConnector {
    fn open_stream(
        &self,
    ) -> Pin<Box<dyn Future<Output = io::Result<BoxedDaemonStream>> + Send + '_>> {
        Box::pin(async move {
            let stream = self
                .transport
                .open_stream()
                .await
                .map_err(|err| io::Error::other(err.to_string()))?;
            Ok(BoxedDaemonStream {
                reader: stream.reader,
                writer: stream.writer,
                _guard: stream.guard,
            })
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::commands::parse_cli_from;

    fn test_endpoints() -> DaemonEndpoints {
        DaemonEndpoints::resolve_from(
            Some(Path::new("/tmp/eps-test")),
            None,
            Some(Path::new("/tmp/eps-test/daemon.sock")),
            None,
        )
    }

    #[test]
    fn resolve_enforces_precedence_conflicts_and_local_escape() {
        let ep = test_endpoints();

        // Default -> LocalSocket
        let cli = parse_cli_from(["epsilon", "swarm", "list"]).unwrap();
        let tr = DaemonTransport::resolve_from(&cli, None, ep.clone(), true).unwrap();
        assert_eq!(
            tr,
            DaemonTransport::LocalSocket {
                endpoints: ep.clone(),
                autostart: true,
            }
        );

        // $EPSILON_NODE -> IrohMesh { source: EnvVar }
        let tr_env =
            DaemonTransport::resolve_from(&cli, Some("orcrist"), ep.clone(), true).unwrap();
        assert_eq!(
            tr_env,
            DaemonTransport::IrohMesh {
                endpoints: ep.clone(),
                autostart: true,
                node_selector: "orcrist".to_owned(),
                source: TargetSource::EnvVar,
            }
        );

        // Explicit --local overrides $EPSILON_NODE
        let cli_local = parse_cli_from(["epsilon", "--local", "swarm", "list"]).unwrap();
        let tr_local =
            DaemonTransport::resolve_from(&cli_local, Some("orcrist"), ep.clone(), true).unwrap();
        assert_eq!(
            tr_local,
            DaemonTransport::LocalSocket {
                endpoints: ep.clone(),
                autostart: true,
            }
        );

        // Explicit --ssh overrides $EPSILON_NODE
        let cli_ssh = parse_cli_from(["epsilon", "--ssh", "dev-vm", "swarm", "list"]).unwrap();
        let tr_ssh =
            DaemonTransport::resolve_from(&cli_ssh, Some("orcrist"), ep.clone(), true).unwrap();
        assert_eq!(
            tr_ssh,
            DaemonTransport::SshFallback {
                host: "dev-vm".to_owned(),
                identity_key: None,
            }
        );

        // Explicit --node overrides $EPSILON_NODE with source: CliFlag
        let cli_node = parse_cli_from(["epsilon", "--node", "gpu-box", "swarm", "list"]).unwrap();
        let tr_node =
            DaemonTransport::resolve_from(&cli_node, Some("orcrist"), ep.clone(), true).unwrap();
        assert_eq!(
            tr_node,
            DaemonTransport::IrohMesh {
                endpoints: ep.clone(),
                autostart: true,
                node_selector: "gpu-box".to_owned(),
                source: TargetSource::CliFlag,
            }
        );

        // --node local / --node self -> LocalSocket
        for alias in ["local", "LOCAL", "self", "SELF"] {
            let cli_alias = parse_cli_from(["epsilon", "--node", alias, "status"]).unwrap();
            let tr_alias =
                DaemonTransport::resolve_from(&cli_alias, Some("orcrist"), ep.clone(), true)
                    .unwrap();
            assert!(matches!(tr_alias, DaemonTransport::LocalSocket { .. }));
        }

        // Conflicts fail closed
        for bad in [
            &["epsilon", "--node", "orcrist", "--ssh", "vm1", "status"][..],
            &["epsilon", "--local", "--node", "orcrist", "status"][..],
            &["epsilon", "--local", "--ssh", "vm1", "status"][..],
            &["epsilon", "--node", "   ", "status"][..],
        ] {
            let cli_bad = parse_cli_from(bad.iter().copied()).unwrap();
            assert!(
                DaemonTransport::resolve_from(&cli_bad, None, ep.clone(), true).is_err(),
                "expected conflict/invalid usage for {bad:?}"
            );
        }
    }

    #[test]
    fn strictly_local_commands_ignore_env_node_but_reject_explicit_cli_node() {
        let ep = test_endpoints();
        let local_only_cases: &[&[&str]] = &[
            &[
                "epsilon", "patch", "--file", "a.rs", "--old", "x", "--new", "y",
            ],
            &["epsilon", "attach", "--stdio"],
            &["epsilon", "daemon"],
            &["epsilon", "daemon", "upgrade"],
            &["epsilon", "ssh", "dev-vm"],
            &["epsilon", "mesh", "pair"],
        ];
        for argv in local_only_cases {
            let cli = parse_cli_from(argv.iter().copied()).unwrap();
            let tr = DaemonTransport::resolve_from(&cli, Some("orcrist"), ep.clone(), true)
                .unwrap_or_else(|e| panic!("env should be ignored for {argv:?}: {e}"));
            assert!(
                matches!(tr, DaemonTransport::LocalSocket { .. }),
                "expected LocalSocket when $EPSILON_NODE set on {argv:?}, got {tr:?}"
            );

            // Explicit CLI `--node` still resolves to IrohMesh so `require_local` fails closed.
            let mut with_flag = vec!["epsilon", "--node", "orcrist"];
            with_flag.extend_from_slice(&argv[1..]);
            let cli_flag = parse_cli_from(with_flag.iter().copied()).unwrap();
            let tr_flag = DaemonTransport::resolve_from(&cli_flag, None, ep.clone(), true).unwrap();
            assert!(
                matches!(
                    tr_flag,
                    DaemonTransport::IrohMesh {
                        source: TargetSource::CliFlag,
                        ..
                    }
                ),
                "expected IrohMesh for explicit --node on {argv:?}"
            );
            assert!(tr_flag.require_local("subcmd").is_err());
        }
    }

    #[test]
    fn policy_set_rejects_mesh_with_d68_hint_and_allows_local_and_ssh() {
        let ep = test_endpoints();
        let local = DaemonTransport::LocalSocket {
            endpoints: ep.clone(),
            autostart: true,
        };
        assert!(local.reject_mesh_for_policy_set().is_ok());

        let ssh = DaemonTransport::SshFallback {
            host: "orcrist".to_owned(),
            identity_key: None,
        };
        assert!(ssh.reject_mesh_for_policy_set().is_ok());

        let mesh = DaemonTransport::IrohMesh {
            endpoints: ep,
            autostart: true,
            node_selector: "orcrist".to_owned(),
            source: TargetSource::CliFlag,
        };
        let err = mesh
            .reject_mesh_for_policy_set()
            .expect_err("policy set over mesh must fail closed")
            .to_string();
        assert!(err.contains("[D68]"));
        assert!(err.contains("orcrist"));
        assert!(err.contains("epsilon --ssh <host> policy set"));
    }

    #[test]
    fn all_ten_mesh_error_kinds_map_and_format_with_hints() {
        let kinds = [
            MeshErrorKind::PeerUnknown,
            MeshErrorKind::PeerAmbiguous,
            MeshErrorKind::PeerOffline,
            MeshErrorKind::PeerRevoked,
            MeshErrorKind::VersionSkew,
            MeshErrorKind::AuthDenied,
            MeshErrorKind::PolicyDenied,
            MeshErrorKind::LocalMeshDisabled,
            MeshErrorKind::ProxyHopLimit,
            MeshErrorKind::CertExpired,
        ];
        for kind in kinds {
            let code = kind.rpc_error_code();
            assert_eq!(mesh_error_kind_from_code(code), Some(kind));
            let rendered = format_mesh_error(code, "boom", Some("orcrist"));
            assert!(
                rendered.contains(kind.as_str()),
                "missing kind in {rendered}"
            );
            assert!(rendered.contains("hint:"), "missing hint in {rendered}");
            assert!(rendered.contains("[node: orcrist]"));
        }
    }

    #[test]
    fn format_rpc_client_error_strips_json_rpc_plumbing_and_preserves_actionable_text() {
        let invalid_state = RpcClientError::Rpc {
            code: -32010,
            message: "invalid state transition: model 'gpt-6.3-astra' requires OpenAI credentials; run 'epsilon setup --provider openai'".to_owned(),
            data: None,
        };
        assert_eq!(
            format_rpc_client_error(&invalid_state),
            "model 'gpt-6.3-astra' requires OpenAI credentials; run 'epsilon setup --provider openai'"
        );

        let not_found_resource = RpcClientError::Rpc {
            code: -32004,
            message: "resource not found: swarm member 'cos/epsilon'".to_owned(),
            data: None,
        };
        assert_eq!(
            format_rpc_client_error(&not_found_resource),
            "swarm member 'cos/epsilon' not found"
        );

        let not_found_already_phrased = RpcClientError::Rpc {
            code: -32004,
            message: "not found: swarm 'demo' not found".to_owned(),
            data: None,
        };
        assert_eq!(
            format_rpc_client_error(&not_found_already_phrased),
            "swarm 'demo' not found"
        );

        let model_err = RpcClientError::Rpc {
            code: -32015,
            message:
                "model client error: Gemini model client is not configured; run 'epsilon setup'"
                    .to_owned(),
            data: None,
        };
        assert_eq!(
            format_rpc_client_error(&model_err),
            "Gemini model client is not configured; run 'epsilon setup'"
        );

        // Structured mesh errors retain their mesh error code and hint.
        let mesh_err = RpcClientError::Rpc {
            code: -32043,
            message: "revoked".to_owned(),
            data: None,
        };
        let rendered_mesh = format_rpc_client_error(&mesh_err);
        assert!(rendered_mesh.contains("-32043") && rendered_mesh.contains("hint:"));
    }

    #[test]
    fn resolve_with_fleet_route_auto_routes_and_respects_explicit_overrides() {
        use std::collections::BTreeMap;

        use epsilon_coord::{
            FleetPeerEntry, FleetRouteCache, LocalNodeRouteState, NodeAnnouncement,
            NodeLifecycleState, PowerClass, PresenceBeaconV1, ProtocolVersionRange,
            SubtreePlacementHint, SubtreeRole,
        };
        use epsilon_crypto::Ed25519KeyPair;
        use epsilon_proto::ProjectSlug;

        let ep = test_endpoints();
        let local_kp = Ed25519KeyPair::from_secret_bytes(&[0x11; 32]);
        let remote_kp = Ed25519KeyPair::from_secret_bytes(&[0x22; 32]);
        let ann = NodeAnnouncement::sign(
            remote_kp.peer_id(),
            &remote_kp,
            None,
            vec![],
            1,
            1_800_000_000_000,
        )
        .unwrap();
        let beacon = PresenceBeaconV1 {
            announcement: ann,
            relay_slot_id: "0123456789abcdef0123456789abcdef".to_owned(),
            daemon_static_x25519_pub: "bb".repeat(32),
            daemon_version: "0.9.0".to_owned(),
            protocol_range: ProtocolVersionRange {
                min_version: 1,
                max_version: 2,
            },
            power_class: PowerClass::AlwaysOn,
            lifecycle_state: NodeLifecycleState::Live,
            placement_hints: vec![SubtreePlacementHint {
                tree_prefix: "/alpha".to_owned(),
                project_slug: ProjectSlug::from("alpha"),
                role: SubtreeRole::Authoritative,
                active_session_count: 1,
                active_swarms: vec![],
            }],
        };
        let mut peers = BTreeMap::new();
        peers.insert(
            remote_kp.peer_id(),
            FleetPeerEntry {
                beacon,
                cached_rtt_ms: Some(20),
            },
        );
        let cache = FleetRouteCache {
            local: LocalNodeRouteState {
                peer_id: local_kp.peer_id(),
                placement_hints: vec![],
            },
            peers,
        };

        let cli = parse_cli_from(["epsilon", "swarm", "list"]).unwrap();
        let auto = DaemonTransport::resolve_with_fleet_route(
            &cli,
            None,
            Some("/alpha/worker"),
            Some(&cache),
            ep.clone(),
            true,
        )
        .unwrap();
        assert_eq!(
            auto,
            DaemonTransport::IrohMesh {
                endpoints: ep.clone(),
                autostart: true,
                node_selector: remote_kp.peer_id().as_str().to_owned(),
                source: TargetSource::AutoRoute,
            }
        );

        // Explicit --node overrides auto-route!
        let cli_node =
            parse_cli_from(["epsilon", "--node", "custom-box", "swarm", "list"]).unwrap();
        let forced = DaemonTransport::resolve_with_fleet_route(
            &cli_node,
            None,
            Some("/alpha/worker"),
            Some(&cache),
            ep.clone(),
            true,
        )
        .unwrap();
        assert_eq!(
            forced,
            DaemonTransport::IrohMesh {
                endpoints: ep.clone(),
                autostart: true,
                node_selector: "custom-box".to_owned(),
                source: TargetSource::CliFlag,
            }
        );

        // Explicit --local overrides auto-route!
        let cli_local = parse_cli_from(["epsilon", "--local", "swarm", "list"]).unwrap();
        let local = DaemonTransport::resolve_with_fleet_route(
            &cli_local,
            None,
            Some("/alpha/worker"),
            Some(&cache),
            ep,
            true,
        )
        .unwrap();
        assert!(matches!(local, DaemonTransport::LocalSocket { .. }));
    }
}
