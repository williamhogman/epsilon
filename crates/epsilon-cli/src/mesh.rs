//! Fail-closed `epsilon mesh` CLI subcommands (`[D66]`, `[D67]`, `PR-08`, ADR 0019):
//! - `epsilon mesh init`
//! - `epsilon mesh status`
//! - `epsilon mesh invite`
//! - `epsilon mesh join`
//! - `epsilon mesh pair`
//! - `epsilon mesh list`
//! - `epsilon mesh revoke`

use clap::{ArgGroup, Args, Subcommand, ValueEnum};
use epsilon_bus::validate_http_relay_url;
use epsilon_daemon::{DEFAULT_ROOT_NODE_CERT_TTL_MS, MAX_NODE_CERT_TTL_MS};
use epsilon_proto::{
    DirenvMode, MAX_NODE_LABEL_LEN, MeshInviteToken, NodeHealthState, NodeTrustTier, PeerId,
    ProjectSlug, SignedNodeCert, TransportPath,
};
use rand::TryRngCore;
use rand::rngs::OsRng;
use serde_json::{Map, Value, json};
use std::ffi::OsString;
use std::fs::{self, OpenOptions};
use std::io::{self, ErrorKind, Read, Write};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use crate::commands::service::{
    install_daemon_service, read_validated_secret_env_file, validate_unit_model,
};
use crate::commands::{
    CliError, CliResult, DaemonInstallArgs, DaemonServiceScope, parse_direnv_mode_arg,
    parse_duration_ms, parse_iroh_relay_arg, parse_nonzero_port_arg, print_json,
};
use crate::connect::{DaemonEndpoints, connect_local_daemon};
use crate::ssh::{
    connect_ssh_client_with_options, resolve_ssh_key, run_ssh_command_with_stdin,
    validate_ssh_host, validate_ssh_key_path, validate_ssh_port, validate_ssh_user,
};
use crate::status::format_transport_cell;
use crate::transport::DaemonTransport;

/// Default TTL for non-ephemeral node invite certificates when `--ttl` is omitted (30 days).
const DEFAULT_NODE_INVITE_TTL_MS: u64 = 30 * 24 * 60 * 60 * 1000;

/// Default TTL for delegated `ephemeral-vm` certificates when `--ttl` is omitted (24 hours).
const DEFAULT_EPHEMERAL_INVITE_TTL_MS: u64 = 24 * 60 * 60 * 1000;

/// Strict upper bound when reading an invite token or node certificate JSON input (`PR-08`).
const MAX_MESH_INPUT_BYTES: usize = 256 * 1024;

/// Bounded timeout for post-pairing live mutual mTLS QUIC verification via `mesh.gateway.proxy`.
const DEFAULT_PAIR_VERIFY_TIMEOUT_MS: u64 = 5_000;

/// Environment variable supplying a default Nix flake ref for `epsilon --ssh <host> mesh bootstrap`
/// (`[D59]`: never hardcode any personal repository URL).
pub const ENV_EPSILON_BOOTSTRAP_FLAKE: &str = "EPSILON_BOOTSTRAP_FLAKE";

/// Timeout for Step 1 remote Nix profile installation (allows cold flake builds on fresh VMs).
const REMOTE_NIX_INSTALL_TIMEOUT: Duration = Duration::from_secs(600);

/// Timeout for Step 2 remote `epsilon daemon install` execution.
const REMOTE_DAEMON_INSTALL_TIMEOUT: Duration = Duration::from_secs(120);

/// Constant POSIX shell script executed on the remote VM in Step 1 (`sh -s -- <flake_ref>`).
///
/// The validated flake reference is passed strictly as positional parameter `$1` and is never
/// interpolated into the script text (`PR-08`).
const REMOTE_NIX_INSTALL_SCRIPT: &str = r#"set -eu
FLAKE_REF="$1"
PATH="$HOME/.nix-profile/bin:/nix/var/nix/profiles/default/bin:/run/current-system/sw/bin:$PATH"
export PATH
NIX_BIN="$(command -v nix 2>/dev/null || true)"
if [ -z "$NIX_BIN" ]; then
  echo "error: nix is not installed on remote host (checked PATH, \$HOME/.nix-profile/bin, /nix/var/nix/profiles/default/bin, /run/current-system/sw/bin)" >&2
  exit 127
fi
"$NIX_BIN" --extra-experimental-features 'nix-command flakes' profile remove epsilon >/dev/null 2>&1 \
  || "$NIX_BIN" --extra-experimental-features 'nix-command flakes' profile remove --regex '.*epsilon.*' >/dev/null 2>&1 \
  || "$NIX_BIN" --extra-experimental-features 'nix-command flakes' profile remove '.*epsilon.*' >/dev/null 2>&1 \
  || true
if "$NIX_BIN" --extra-experimental-features 'nix-command flakes' profile add --help >/dev/null 2>&1; then
  "$NIX_BIN" --extra-experimental-features 'nix-command flakes' profile add "$FLAKE_REF"
else
  "$NIX_BIN" --extra-experimental-features 'nix-command flakes' profile install "$FLAKE_REF"
fi
"#;

// -----------------------------------------------------------------------------
// CLI Argument Types
// -----------------------------------------------------------------------------

#[derive(Debug, Args)]
pub struct MeshArgs {
    #[command(subcommand)]
    pub command: MeshCommands,
}

#[derive(Debug, Subcommand)]
pub enum MeshCommands {
    /// Initialize a Personal Mesh Root CA on this OwnerDevice node (`mesh.init`).
    Init(MeshInitArgs),
    /// Show this node's Personal Mesh identity, Root CA status, and live iroh listener (`mesh.status`).
    Status(MeshStatusArgs),
    /// Mint a Personal Mesh invite token (Root CA or delegated DevServer) (`mesh.invite`).
    Invite(MeshInviteArgs),
    /// Join a Personal Mesh using an out-of-band invite token (`mesh.join`).
    Join(MeshJoinArgs),
    /// Pair and register a verified mesh peer certificate (`mesh.pair`).
    Pair(MeshPairArgs),
    /// List paired peers and active revocations (`mesh.list`).
    List(MeshListArgs),
    /// Revoke a peer or certificate ID with cascading delegated revocation (`mesh.revoke`).
    Revoke(MeshRevokeArgs),
    /// Bootstrap a Linux VM with Nix, a persistent systemd epsilon daemon, and Personal Mesh pairing.
    Bootstrap(MeshBootstrapArgs),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum BootstrapTrustTierArg {
    DevServer,
    EphemeralVm,
}

impl From<BootstrapTrustTierArg> for NodeTrustTier {
    fn from(tier: BootstrapTrustTierArg) -> Self {
        match tier {
            BootstrapTrustTierArg::DevServer => Self::DevServer,
            BootstrapTrustTierArg::EphemeralVm => Self::EphemeralVm,
        }
    }
}

#[derive(Debug, Args)]
pub struct MeshBootstrapArgs {
    /// Run on-VM local bootstrap (installs systemd service, verifies iroh listener, optionally joins mesh).
    #[arg(long)]
    pub local: bool,

    /// Nix flake reference installed on the remote VM via `--ssh` (also accepts `$EPSILON_BOOTSTRAP_FLAKE`).
    #[arg(long, value_name = "REF")]
    pub flake: Option<String>,

    /// Explicit path to the `epsilon` executable (`--local` mode only; defaults to current executable).
    #[arg(long, value_name = "PATH")]
    pub binary: Option<PathBuf>,

    /// Systemd service scope (`user` or `system`, default: `user`).
    #[arg(long, value_enum, default_value_t = DaemonServiceScope::User)]
    pub service: DaemonServiceScope,

    /// Default Gemini model identifier configured for the bootstrapped daemon.
    #[arg(long, value_name = "MODEL")]
    pub model: Option<String>,

    /// `iroh` relay mode configured for the bootstrapped daemon (`public`, `local`, or `http(s)://...`).
    #[arg(long, value_name = "public|local|URL")]
    pub iroh_relay: Option<String>,

    /// Fixed UDP port (`1..=65535`) for the live `iroh` peer bus configured for the bootstrapped daemon.
    #[arg(long = "iroh-port", value_name = "PORT", value_parser = parse_nonzero_port_arg)]
    pub iroh_port: Option<u16>,

    /// Daemon-wide `direnv` mode (`auto`, `on`, or `off`) configured for the bootstrapped daemon.
    #[arg(long = "direnv", value_name = "auto|on|off", value_parser = parse_direnv_mode_arg)]
    pub direnv: Option<DirenvMode>,

    /// Local mode-`0600`/`0400` runtime environment file (outside `/nix/store`) installed onto the target daemon.
    #[arg(long, value_name = "PATH", conflicts_with = "env_stdin")]
    pub env_file: Option<PathBuf>,

    /// Read runtime environment file bytes strictly from stdin (`--local` mode only; mutually exclusive with `--env-file`).
    #[arg(long, conflicts_with = "env_file")]
    pub env_stdin: bool,

    /// Allow overwriting an existing managed `daemon.env` when `--env-file` or `--env-stdin` is supplied.
    #[arg(long)]
    pub force_env: bool,

    /// Enable `systemd-logind` lingering for user mode (default: enabled).
    #[arg(long, conflicts_with = "no_linger")]
    pub linger: bool,

    /// Disable automatic `loginctl enable-linger` in user mode.
    #[arg(long, conflicts_with = "linger", conflicts_with = "strict_linger")]
    pub no_linger: bool,

    /// Fail closed if `loginctl enable-linger` cannot be enabled in user mode.
    #[arg(long, conflicts_with = "no_linger")]
    pub strict_linger: bool,

    /// Inline JSON string of a `MeshInviteToken` (`--local` mode only).
    #[arg(long, value_name = "JSON", conflicts_with = "token_file")]
    pub token: Option<String>,

    /// Path to a `MeshInviteToken` JSON file or `-` for stdin (`--local` mode only).
    #[arg(long, value_name = "PATH", conflicts_with = "token")]
    pub token_file: Option<String>,

    /// Path to the owner's `SignedNodeCert` JSON file to pair after joining (`--local` mode only).
    #[arg(long, value_name = "PATH")]
    pub owner_cert_file: Option<String>,

    /// Human-friendly label for the remote peer during `--ssh` bootstrap (defaults to sanitized host).
    #[arg(long, alias = "alias", value_name = "NAME")]
    pub label: Option<String>,

    /// Trust tier assigned to the remote peer during `--ssh` bootstrap (`dev-server` or `ephemeral-vm`, default: `dev-server`).
    #[arg(long, value_enum, value_name = "TIER")]
    pub tier: Option<BootstrapTrustTierArg>,

    /// Opt-in flag allowing a bootstrapped `dev-server` to mint depth-2 `ephemeral-vm` certs offline (`[D67]`).
    #[arg(long)]
    pub can_enroll_ephemeral: bool,

    /// Project slug(s) permitted for the remote peer (repeatable; required when `--tier ephemeral-vm`).
    #[arg(long = "project", value_name = "SLUG")]
    pub projects: Vec<String>,

    /// Validity window for the issued certificate during `--ssh` bootstrap (default: `30d`, or `24h` for `ephemeral-vm`).
    #[arg(long, value_name = "DURATION")]
    pub ttl: Option<String>,

    /// Explicit SSH TCP port (`-p <PORT>`) for `--ssh` bootstrap (`1..=65535`).
    #[arg(long = "ssh-port", value_name = "PORT")]
    pub ssh_port: Option<u16>,

    /// Explicit SSH username (`-l <USER>`) for `--ssh` bootstrap.
    #[arg(long = "ssh-user", value_name = "USER")]
    pub ssh_user: Option<String>,

    /// Skip live mutual mTLS QUIC connectivity verification after pairing.
    #[arg(long)]
    pub no_verify: bool,

    /// Render planned systemd unit without modifying disk or invoking `systemctl` (`--local` mode only).
    #[arg(long)]
    pub dry_run: bool,

    /// Emit machine-readable JSON output.
    #[arg(long)]
    pub json: bool,
}

#[derive(Debug, Clone, Copy, ValueEnum)]
pub enum MeshTrustTierArg {
    OwnerDevice,
    DevServer,
    EphemeralVm,
}

impl From<MeshTrustTierArg> for NodeTrustTier {
    fn from(tier: MeshTrustTierArg) -> Self {
        match tier {
            MeshTrustTierArg::OwnerDevice => Self::OwnerDevice,
            MeshTrustTierArg::DevServer => Self::DevServer,
            MeshTrustTierArg::EphemeralVm => Self::EphemeralVm,
        }
    }
}

#[derive(Debug, Args)]
pub struct MeshInitArgs {
    /// Human-friendly label for this OwnerDevice node (defaults to local hostname or `owner-node`).
    #[arg(long, value_name = "NAME")]
    pub label: Option<String>,

    /// Validity window for this node's self-certificate (default: `365d`).
    #[arg(long, value_name = "DURATION")]
    pub ttl: Option<String>,

    /// Emit machine-readable JSON output.
    #[arg(long)]
    pub json: bool,
}

#[derive(Debug, Args)]
pub struct MeshStatusArgs {
    /// Emit machine-readable JSON output.
    #[arg(long)]
    pub json: bool,
}

#[derive(Debug, Args)]
pub struct MeshInviteArgs {
    /// Target node's persistent `PeerId` (`epsilon mesh status` on the invitee).
    #[arg(long = "peer", value_name = "PEER_ID")]
    pub peer: String,

    /// Human-friendly label for the invited node.
    #[arg(long, value_name = "NAME")]
    pub label: String,

    /// Trust tier assigned to the invited node (`owner-device`, `dev-server`, or `ephemeral-vm`).
    #[arg(long, value_enum, default_value_t = MeshTrustTierArg::DevServer)]
    pub tier: MeshTrustTierArg,

    /// Opt-in flag allowing a `dev-server` to mint depth-2 `ephemeral-vm` certs offline (`[D67]`).
    #[arg(long)]
    pub can_enroll_ephemeral: bool,

    /// Project slug(s) permitted for this node (repeatable; required for `ephemeral-vm`).
    #[arg(long = "project", value_name = "SLUG")]
    pub projects: Vec<String>,

    /// Validity window for the issued certificate (e.g. `1h`, `24h`, `30d`).
    #[arg(long, value_name = "DURATION")]
    pub ttl: Option<String>,

    /// Optional HTTP(S) relay URL advertised inside the invite token.
    #[arg(long, value_name = "URL")]
    pub relay_url: Option<String>,

    /// Atomically write the serialized `MeshInviteToken` JSON (`0600`) to this file path.
    #[arg(long, value_name = "PATH")]
    pub out: Option<PathBuf>,

    /// Emit machine-readable JSON output.
    #[arg(long)]
    pub json: bool,
}

#[derive(Debug, Args)]
#[command(group(
    ArgGroup::new("token_input")
        .required(true)
        .args(["token", "token_file"])
))]
pub struct MeshJoinArgs {
    /// Inline JSON string of a `MeshInviteToken`.
    #[arg(long, value_name = "JSON")]
    pub token: Option<String>,

    /// Path to a `MeshInviteToken` JSON file (or `-` to read from stdin).
    #[arg(long, value_name = "PATH")]
    pub token_file: Option<String>,

    /// Emit machine-readable JSON output.
    #[arg(long)]
    pub json: bool,
}

#[derive(Debug, Args)]
pub struct MeshPairArgs {
    /// Inline JSON string of a `SignedNodeCert` (single-sided certificate pairing).
    #[arg(long, value_name = "JSON", conflicts_with = "cert_file")]
    pub cert: Option<String>,

    /// Path to a `SignedNodeCert` JSON file, or `-` for stdin (single-sided certificate pairing).
    #[arg(long, value_name = "PATH", conflicts_with = "cert")]
    pub cert_file: Option<String>,

    /// Direct UDP socket address(es) for reaching this peer (`IP:PORT`, repeatable).
    #[arg(long = "direct-addr", value_name = "ADDR")]
    pub direct_addrs: Vec<String>,

    /// Optional HTTP(S) relay URL for reaching this peer.
    #[arg(long, value_name = "URL")]
    pub relay_url: Option<String>,

    /// Human-friendly label for the remote peer during `--ssh <host>` mutual pairing (defaults to sanitized host).
    #[arg(long, alias = "alias", value_name = "NAME")]
    pub label: Option<String>,

    /// Trust tier assigned to the remote peer during `--ssh <host>` mutual pairing (default: `dev-server`).
    #[arg(long, value_enum, value_name = "TIER")]
    pub tier: Option<MeshTrustTierArg>,

    /// Opt-in flag allowing a paired `dev-server` to mint depth-2 `ephemeral-vm` certs offline (`[D67]`).
    #[arg(long)]
    pub can_enroll_ephemeral: bool,

    /// Project slug(s) permitted for the paired peer (repeatable; required when `--tier ephemeral-vm`).
    #[arg(long = "project", value_name = "SLUG")]
    pub projects: Vec<String>,

    /// Validity window for the issued certificate during `--ssh <host>` mutual pairing (default: `30d`, or `24h` for `ephemeral-vm`).
    #[arg(long, value_name = "DURATION")]
    pub ttl: Option<String>,

    /// Explicit SSH TCP port (`-p <PORT>`) for `--ssh <host>` mutual pairing (`1..=65535`).
    #[arg(long = "ssh-port", value_name = "PORT")]
    pub ssh_port: Option<u16>,

    /// Explicit SSH username (`-l <USER>`) for `--ssh <host>` mutual pairing.
    #[arg(long = "ssh-user", value_name = "USER")]
    pub ssh_user: Option<String>,

    /// Skip live mutual mTLS QUIC connectivity verification (`mesh.gateway.proxy` `daemon.info`) after pairing.
    #[arg(long)]
    pub no_verify: bool,

    /// Emit machine-readable JSON output.
    #[arg(long)]
    pub json: bool,
}

#[derive(Debug, Args)]
pub struct MeshListArgs {
    /// Emit machine-readable JSON output.
    #[arg(long)]
    pub json: bool,
}

#[derive(Debug, Args)]
#[command(group(
    ArgGroup::new("revoke_target")
        .required(true)
        .multiple(true)
        .args(["peer", "cert_id"])
))]
pub struct MeshRevokeArgs {
    /// PeerId to revoke (cascades to all delegated `ephemeral-vm` peers enrolled by it).
    #[arg(long = "peer", value_name = "PEER_ID")]
    pub peer: Option<String>,

    /// Certificate ID to revoke (cascades to all delegated `ephemeral-vm` certs enrolled by it).
    #[arg(long = "cert-id", value_name = "ID")]
    pub cert_id: Option<String>,

    /// Emit machine-readable JSON output.
    #[arg(long)]
    pub json: bool,
}

// -----------------------------------------------------------------------------
// Top-Level Dispatcher
// -----------------------------------------------------------------------------

pub async fn run_mesh(
    transport: &DaemonTransport,
    endpoints: &DaemonEndpoints,
    autostart: bool,
    args: MeshArgs,
) -> CliResult<()> {
    if let MeshCommands::Pair(cmd) = args.command {
        return route_mesh_pair(transport, endpoints, autostart, cmd).await;
    }
    if let MeshCommands::Bootstrap(cmd) = args.command {
        return route_mesh_bootstrap(transport, endpoints, autostart, cmd).await;
    }

    let conn = transport.connect().await?;
    let client = conn.client();

    match args.command {
        MeshCommands::Init(cmd) => run_mesh_init(client, cmd).await,
        MeshCommands::Status(cmd) => run_mesh_status(client, cmd).await,
        MeshCommands::Invite(cmd) => run_mesh_invite(client, cmd).await,
        MeshCommands::Join(cmd) => run_mesh_join(client, cmd).await,
        MeshCommands::Pair(_) => unreachable!("handled above"),
        MeshCommands::List(cmd) => run_mesh_list(client, cmd).await,
        MeshCommands::Revoke(cmd) => run_mesh_revoke(client, cmd).await,
        MeshCommands::Bootstrap(_) => unreachable!("handled above"),
    }
}

async fn route_mesh_pair(
    transport: &DaemonTransport,
    endpoints: &DaemonEndpoints,
    autostart: bool,
    cmd: MeshPairArgs,
) -> CliResult<()> {
    if cmd.cert.is_some() || cmd.cert_file.is_some() {
        reject_ssh_pairing_only_flags(&cmd)?;
        let conn = transport.connect().await?;
        return run_mesh_pair(conn.client(), cmd).await;
    }

    match transport {
        DaemonTransport::SshFallback { host, identity_key } => {
            return run_mesh_pair_ssh(host, identity_key.as_deref(), endpoints, autostart, cmd)
                .await;
        }
        DaemonTransport::IrohMesh { .. } => {
            transport.require_local("mesh pair")?;
        }
        DaemonTransport::LocalSocket { .. } => {}
    }

    Err(CliError::Usage(
        "`epsilon mesh pair` requires either `--ssh <host>` for 1-command mutual pairing or `--cert <JSON>` / `--cert-file <PATH|->` for single-sided certificate pairing"
            .to_owned(),
    ))
}

fn reject_ssh_pairing_only_flags(cmd: &MeshPairArgs) -> CliResult<()> {
    let mut bad = Vec::new();
    if cmd.label.is_some() {
        bad.push("--label");
    }
    if cmd.tier.is_some() {
        bad.push("--tier");
    }
    if cmd.can_enroll_ephemeral {
        bad.push("--can-enroll-ephemeral");
    }
    if !cmd.projects.is_empty() {
        bad.push("--project");
    }
    if cmd.ttl.is_some() {
        bad.push("--ttl");
    }
    if cmd.ssh_port.is_some() {
        bad.push("--ssh-port");
    }
    if cmd.ssh_user.is_some() {
        bad.push("--ssh-user");
    }
    if cmd.no_verify {
        bad.push("--no-verify");
    }
    if !bad.is_empty() {
        return Err(CliError::Usage(format!(
            "flag(s) {} can only be used with 1-command `--ssh <host>` mutual pairing, not `--cert`/`--cert-file`",
            bad.join(", ")
        )));
    }
    Ok(())
}

async fn run_mesh_init(client: &epsilon_daemon::RpcClient, args: MeshInitArgs) -> CliResult<()> {
    let label = match args.label {
        Some(raw) => raw,
        None => default_node_label(),
    };
    let ttl_ms = match args.ttl {
        Some(ref raw) => parse_node_ttl_ms(raw)?,
        None => DEFAULT_ROOT_NODE_CERT_TTL_MS,
    };

    let result = client
        .call(
            "mesh.init",
            json!({
                "label": label,
                "ttl_ms": ttl_ms,
            }),
        )
        .await?;

    if args.json {
        return print_json(&result);
    }

    println!(
        "Initialized Personal Mesh Root CA\n  peer_id: {}\n  ca_public_key_hex: {}\n  bound_addrs: {}",
        result["peer_id"].as_str().unwrap_or(""),
        result["mesh_ca_public_key_hex"].as_str().unwrap_or(""),
        format_str_array(&result["bound_addrs"]),
    );
    Ok(())
}

async fn run_mesh_status(
    client: &epsilon_daemon::RpcClient,
    args: MeshStatusArgs,
) -> CliResult<()> {
    let result = client.call("mesh.status", json!({})).await?;
    if args.json {
        return print_json(&result);
    }

    println!("peer_id: {}", result["peer_id"].as_str().unwrap_or(""));
    println!(
        "initialized: {}",
        result["initialized"].as_bool().unwrap_or(false)
    );
    println!(
        "has_root_ca: {}",
        result["has_root_ca"].as_bool().unwrap_or(false)
    );
    if let Some(ca) = result["mesh_ca_public_key_hex"].as_str() {
        println!("ca_public_key_hex: {ca}");
    }
    let iroh_listening = result["iroh_listening"].as_bool().unwrap_or(false);
    println!("iroh_listening: {iroh_listening}");
    let relay_mode = result["iroh_relay_mode"].as_str();
    if let Some(mode) = relay_mode {
        println!("iroh_relay_mode: {mode}");
    }
    println!(
        "relay_url: {}",
        result["relay_url"].as_str().unwrap_or("none")
    );
    println!("bound_addrs: {}", format_str_array(&result["bound_addrs"]));
    println!(
        "peers: {} (revoked: {})",
        result["peer_count"].as_u64().unwrap_or(0),
        result["revoked_count"].as_u64().unwrap_or(0)
    );
    if relay_mode == Some("local") {
        println!(
            "WARNING: local relay mode ('local') disables inbound QUIC relay discovery; restart daemon with '--iroh-relay=public' (or custom relay URL) for remote WAN mesh access."
        );
    }
    if let Some(entries) = result["peer_telemetry"].as_array()
        && !entries.is_empty()
    {
        let now_ms = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_millis() as u64)
            .unwrap_or(0);
        println!("peer_health:");
        let rows: Vec<[String; 6]> = entries
            .iter()
            .map(|item| {
                let label = item["label"].as_str().unwrap_or("-").to_owned();
                let tier = item["trust_tier"].as_str().unwrap_or("-").to_owned();
                let health: NodeHealthState = serde_json::from_value(item["health_state"].clone())
                    .unwrap_or(NodeHealthState::Offline);
                let path: TransportPath = serde_json::from_value(item["transport_path"].clone())
                    .unwrap_or(TransportPath::Unknown);
                let rtt_ms = item["rtt_ms"].as_u64().map(|v| v as u32);
                let transport = format_transport_cell(
                    path,
                    rtt_ms,
                    matches!(health, NodeHealthState::Online | NodeHealthState::Degraded),
                );
                let cert_expiry = format_cert_expiry(item["cert_expires_at_ms"].as_u64(), now_ms);
                let version = item["daemon_version"].as_str().unwrap_or("-").to_owned();
                [
                    label,
                    tier,
                    health.as_str().to_owned(),
                    transport,
                    cert_expiry,
                    version,
                ]
            })
            .collect();
        let headers = [
            "NODE",
            "TIER",
            "STATUS",
            "TRANSPORT",
            "CERT_EXPIRY",
            "VERSION",
        ];
        let mut widths = [
            headers[0].len(),
            headers[1].len(),
            headers[2].len(),
            headers[3].len(),
            headers[4].len(),
        ];
        for row in &rows {
            for idx in 0..5 {
                widths[idx] = widths[idx].max(row[idx].len());
            }
        }
        println!(
            "  {:<w0$}  {:<w1$}  {:<w2$}  {:<w3$}  {:<w4$}  {}",
            headers[0],
            headers[1],
            headers[2],
            headers[3],
            headers[4],
            headers[5],
            w0 = widths[0],
            w1 = widths[1],
            w2 = widths[2],
            w3 = widths[3],
            w4 = widths[4],
        );
        for row in &rows {
            println!(
                "  {:<w0$}  {:<w1$}  {:<w2$}  {:<w3$}  {:<w4$}  {}",
                row[0],
                row[1],
                row[2],
                row[3],
                row[4],
                row[5],
                w0 = widths[0],
                w1 = widths[1],
                w2 = widths[2],
                w3 = widths[3],
                w4 = widths[4],
            );
        }
    }
    Ok(())
}

fn format_cert_expiry(expires_at_ms: Option<u64>, now_ms: u64) -> String {
    let Some(exp) = expires_at_ms else {
        return "-".to_owned();
    };
    if exp <= now_ms {
        return "expired".to_owned();
    }
    let rem_secs = (exp - now_ms) / 1_000;
    if rem_secs >= 86_400 {
        format!("in {}d", rem_secs / 86_400)
    } else if rem_secs >= 3_600 {
        format!("in {}h", rem_secs / 3_600)
    } else if rem_secs >= 60 {
        format!("in {}m", rem_secs / 60)
    } else {
        format!("in {rem_secs}s")
    }
}

async fn run_mesh_invite(
    client: &epsilon_daemon::RpcClient,
    args: MeshInviteArgs,
) -> CliResult<()> {
    PeerId::parse(&args.peer).map_err(CliError::Usage)?;
    for slug in &args.projects {
        ProjectSlug::parse(slug).map_err(CliError::Usage)?;
    }

    let tier: NodeTrustTier = args.tier.into();
    let ttl_ms = match args.ttl {
        Some(ref raw) => parse_node_ttl_ms(raw)?,
        None => match tier {
            NodeTrustTier::EphemeralVm => DEFAULT_EPHEMERAL_INVITE_TTL_MS,
            NodeTrustTier::OwnerDevice | NodeTrustTier::DevServer => DEFAULT_NODE_INVITE_TTL_MS,
        },
    };

    let mut payload = Map::new();
    payload.insert("peer_id".to_owned(), json!(args.peer));
    payload.insert("label".to_owned(), json!(args.label));
    payload.insert("trust_tier".to_owned(), json!(tier));
    payload.insert(
        "can_enroll_ephemeral".to_owned(),
        json!(args.can_enroll_ephemeral),
    );
    payload.insert("allowed_projects".to_owned(), json!(args.projects));
    payload.insert("ttl_ms".to_owned(), json!(ttl_ms));
    if let Some(ref relay_url) = args.relay_url {
        payload.insert("relay_url".to_owned(), json!(relay_url));
    }

    let result = client.call("mesh.invite", Value::Object(payload)).await?;

    if let Some(ref out_path) = args.out {
        let token_pretty = serde_json::to_string_pretty(&result["token"])?;
        write_private_file_atomic(out_path, format!("{token_pretty}\n").as_bytes())?;
    }

    if args.json {
        return print_json(&result);
    }

    if let Some(ref out_path) = args.out {
        println!("Wrote invite token to {}", out_path.display());
    } else {
        println!("{}", serde_json::to_string_pretty(&result["token"])?);
    }
    Ok(())
}

async fn run_mesh_join(client: &epsilon_daemon::RpcClient, args: MeshJoinArgs) -> CliResult<()> {
    let raw = read_bounded_inline_or_file(
        args.token,
        args.token_file.as_deref(),
        MAX_MESH_INPUT_BYTES,
        "invite token",
    )?;
    let token: MeshInviteToken = serde_json::from_str(&raw)
        .map_err(|err| CliError::Usage(format!("invalid MeshInviteToken JSON: {err}")))?;

    let result = client
        .call(
            "mesh.join",
            json!({
                "token": token,
            }),
        )
        .await?;

    if args.json {
        return print_json(&result);
    }

    println!(
        "Joined Personal Mesh\n  peer_id: {}\n  inviter_peer_id: {}\n  bound_addrs: {}",
        result["peer_id"].as_str().unwrap_or(""),
        result["inviter_peer_id"].as_str().unwrap_or(""),
        format_str_array(&result["bound_addrs"]),
    );
    Ok(())
}

async fn run_mesh_pair(client: &epsilon_daemon::RpcClient, args: MeshPairArgs) -> CliResult<()> {
    let raw = read_bounded_inline_or_file(
        args.cert,
        args.cert_file.as_deref(),
        MAX_MESH_INPUT_BYTES,
        "node certificate",
    )?;
    let cert: SignedNodeCert = serde_json::from_str(&raw)
        .map_err(|err| CliError::Usage(format!("invalid SignedNodeCert JSON: {err}")))?;

    let mut payload = Map::new();
    payload.insert("cert".to_owned(), serde_json::to_value(&cert)?);
    payload.insert("direct_addrs".to_owned(), json!(args.direct_addrs));
    if let Some(ref relay_url) = args.relay_url {
        payload.insert("relay_url".to_owned(), json!(relay_url));
    }

    let result = client.call("mesh.pair", Value::Object(payload)).await?;
    if args.json {
        return print_json(&result);
    }

    let peer = &result["peer"];
    let peer_label = peer["label"].as_str().unwrap_or("");
    println!(
        "Paired peer {} ({}, tier={})",
        peer_label,
        peer["peer_id"].as_str().unwrap_or(""),
        peer["trust_tier"].as_str().unwrap_or(""),
    );
    if !peer_label.is_empty() {
        println!(
            "Next steps:\n  epsilon --node {peer_label} status\n  export EPSILON_NODE={peer_label}"
        );
    }
    Ok(())
}

struct LocalMeshAuthority {
    local_peer_id: String,
    local_node_cert: SignedNodeCert,
    local_ca_pub: Option<String>,
    local_bound_addrs: Vec<String>,
    local_relay_url: Option<String>,
}

async fn verify_local_mesh_enrollment_authority(
    local_client: &epsilon_daemon::RpcClient,
    tier: NodeTrustTier,
) -> CliResult<LocalMeshAuthority> {
    let local_status = local_client
        .call("mesh.status", json!({ "ensure_listener": true }))
        .await?;
    let local_initialized = local_status["initialized"].as_bool().unwrap_or(false);
    let local_has_root_ca = local_status["has_root_ca"].as_bool().unwrap_or(false);
    let local_peer_id = local_status["peer_id"]
        .as_str()
        .filter(|s| !s.is_empty())
        .ok_or_else(|| {
            CliError::Usage("local mesh.status response missing valid 'peer_id'".to_owned())
        })?
        .to_owned();
    let local_node_cert: SignedNodeCert =
        if local_initialized && !local_status["node_cert"].is_null() {
            serde_json::from_value(local_status["node_cert"].clone()).map_err(|err| {
                CliError::Usage(format!(
                    "local mesh.status returned invalid node_cert: {err}"
                ))
            })?
        } else {
            return Err(CliError::Usage(
                "local Personal Mesh is not initialized; run `epsilon mesh init` first".to_owned(),
            ));
        };
    if !local_has_root_ca && !local_node_cert.claims.can_enroll_ephemeral {
        return Err(CliError::Usage(
            "local node is neither a Personal Mesh Root CA nor an authorized `--can-enroll-ephemeral` delegate"
                .to_owned(),
        ));
    }
    if !local_has_root_ca && tier != NodeTrustTier::EphemeralVm {
        return Err(CliError::Usage(
            "delegated node without Personal Mesh Root CA can only pair `--tier ephemeral-vm` peers"
                .to_owned(),
        ));
    }
    let local_ca_pub = local_node_cert
        .root_ca_public_key_hex()
        .map(str::to_owned)
        .or_else(|| {
            local_status["mesh_ca_public_key_hex"]
                .as_str()
                .map(str::to_owned)
        });
    let local_bound_addrs = extract_str_array(&local_status["bound_addrs"]);
    let local_relay_url = local_status["relay_url"].as_str().map(str::to_owned);

    Ok(LocalMeshAuthority {
        local_peer_id,
        local_node_cert,
        local_ca_pub,
        local_bound_addrs,
        local_relay_url,
    })
}

struct MeshPairSshRequest<'a> {
    host: &'a str,
    ssh_key: Option<&'a Path>,
    ssh_port: Option<u16>,
    ssh_user: Option<&'a str>,
    label: String,
    tier: NodeTrustTier,
    can_enroll_ephemeral: bool,
    projects: Vec<String>,
    ttl_ms: u64,
    direct_addrs: Vec<String>,
    relay_url: Option<String>,
    no_verify: bool,
    expected_remote_peer_id: Option<&'a str>,
}

/// Reusable audited mutual Personal Mesh pairing over SSH shared by `epsilon --ssh <host> mesh pair`
/// and `epsilon --ssh <host> mesh bootstrap` (`[D66]`, `[D67]`, `PR-08`).
async fn perform_mesh_pair_ssh(
    local_client: &epsilon_daemon::RpcClient,
    local_auth: LocalMeshAuthority,
    req: &MeshPairSshRequest<'_>,
) -> CliResult<Value> {
    let remote_conn =
        connect_ssh_client_with_options(req.host, req.ssh_key, req.ssh_port, req.ssh_user).await?;
    let remote_client = remote_conn.client();

    // Query remote `mesh.status` (`ensure_listener: true`) and fail closed on self-pairing,
    // remote Root CA ownership, or mismatched Root CA BEFORE calling `local.mesh.invite`.
    let remote_status = remote_client
        .call("mesh.status", json!({ "ensure_listener": true }))
        .await?;
    let remote_peer_id = remote_status["peer_id"]
        .as_str()
        .filter(|s| !s.is_empty())
        .ok_or_else(|| {
            CliError::Usage("remote mesh.status response missing valid 'peer_id'".to_owned())
        })?
        .to_owned();
    if let Some(expected) = req.expected_remote_peer_id
        && remote_peer_id != expected
    {
        return Err(CliError::Usage(format!(
            "remote SSH attach connected to peer_id '{remote_peer_id}', which does not match the bootstrapped systemd daemon peer_id '{expected}' (refusing to pair wrong daemon)"
        )));
    }
    if remote_peer_id == local_auth.local_peer_id {
        return Err(CliError::Usage(format!(
            "refusing to pair node with itself (local and remote both reported peer_id '{}')",
            local_auth.local_peer_id
        )));
    }
    if remote_status["has_root_ca"].as_bool().unwrap_or(false) {
        return Err(CliError::Usage(
            "cannot pair: remote node already owns a Personal Mesh Root CA (refusing to overwrite via mesh.join)"
                .to_owned(),
        ));
    }
    if let (Some(local_ca), Some(remote_ca)) = (
        local_auth.local_ca_pub.as_deref(),
        remote_status["mesh_ca_public_key_hex"].as_str(),
    ) && remote_ca != local_ca
    {
        return Err(CliError::Usage(
            "cannot pair: remote node is already joined to a different Personal Mesh Root CA"
                .to_owned(),
        ));
    }
    let initial_remote_addrs = extract_str_array(&remote_status["bound_addrs"]);
    let initial_remote_relay = remote_status["relay_url"].as_str().map(str::to_owned);

    // Mint a signed `MeshInviteToken` strictly on the local daemon (`ca.key` never leaves local!).
    let mut invite_payload = Map::new();
    invite_payload.insert("peer_id".to_owned(), json!(remote_peer_id));
    invite_payload.insert("label".to_owned(), json!(req.label));
    invite_payload.insert("trust_tier".to_owned(), json!(req.tier));
    invite_payload.insert(
        "can_enroll_ephemeral".to_owned(),
        json!(req.can_enroll_ephemeral),
    );
    invite_payload.insert("allowed_projects".to_owned(), json!(req.projects));
    invite_payload.insert("ttl_ms".to_owned(), json!(req.ttl_ms));
    if let Some(ref relay_url) = local_auth.local_relay_url {
        invite_payload.insert("relay_url".to_owned(), json!(relay_url));
    }
    let invite_res = local_client
        .call("mesh.invite", Value::Object(invite_payload))
        .await?;
    let token = invite_res["token"].clone();
    let issued_cert = invite_res["cert"].clone();
    let effective_local_addrs = {
        let from_token = extract_str_array(&token["inviter_direct_addrs"]);
        if from_token.is_empty() {
            local_auth.local_bound_addrs
        } else {
            from_token
        }
    };
    let effective_local_relay = token["inviter_relay_url"]
        .as_str()
        .map(str::to_owned)
        .or(local_auth.local_relay_url);

    // Join remote daemon using the signed token (verifies chain, persists cert, binds live iroh).
    let join_res = remote_client
        .call("mesh.join", json!({ "token": token }))
        .await?;
    let mut remote_direct_addrs = {
        let from_join = extract_str_array(&join_res["bound_addrs"]);
        if from_join.is_empty() {
            initial_remote_addrs
        } else {
            from_join
        }
    };
    for extra in &req.direct_addrs {
        if !remote_direct_addrs.contains(extra) {
            remote_direct_addrs.push(extra.clone());
        }
    }
    let remote_relay_url = req
        .relay_url
        .clone()
        .or_else(|| join_res["relay_url"].as_str().map(str::to_owned))
        .or(initial_remote_relay);

    // Register remote peer's concrete `bound_addrs` + `relay_url` on local daemon.
    let mut local_pair_payload = Map::new();
    local_pair_payload.insert("cert".to_owned(), issued_cert);
    local_pair_payload.insert("direct_addrs".to_owned(), json!(remote_direct_addrs));
    if let Some(ref relay) = remote_relay_url {
        local_pair_payload.insert("relay_url".to_owned(), json!(relay));
    }
    let _ = local_client
        .call("mesh.pair", Value::Object(local_pair_payload))
        .await?;

    // Register local peer's concrete `bound_addrs` + `relay_url` on remote daemon.
    let mut remote_pair_payload = Map::new();
    remote_pair_payload.insert(
        "cert".to_owned(),
        serde_json::to_value(&local_auth.local_node_cert)?,
    );
    remote_pair_payload.insert("direct_addrs".to_owned(), json!(effective_local_addrs));
    if let Some(ref relay) = effective_local_relay {
        remote_pair_payload.insert("relay_url".to_owned(), json!(relay));
    }
    let _ = remote_client
        .call("mesh.pair", Value::Object(remote_pair_payload))
        .await?;

    // Optionally verify live mutual mTLS connectivity over `iroh` QUIC.
    let (verified, verify_error) = if req.no_verify {
        (false, None)
    } else {
        verify_mutual_mtls_connectivity(
            local_client,
            &remote_peer_id,
            DEFAULT_PAIR_VERIFY_TIMEOUT_MS,
        )
        .await
    };

    let mut summary = Map::new();
    summary.insert("local_peer_id".to_owned(), json!(local_auth.local_peer_id));
    summary.insert("remote_peer_id".to_owned(), json!(remote_peer_id));
    summary.insert("remote_label".to_owned(), json!(req.label));
    summary.insert("trust_tier".to_owned(), json!(req.tier));
    summary.insert(
        "can_enroll_ephemeral".to_owned(),
        json!(req.can_enroll_ephemeral),
    );
    summary.insert(
        "local_direct_addrs".to_owned(),
        json!(effective_local_addrs),
    );
    summary.insert("remote_direct_addrs".to_owned(), json!(remote_direct_addrs));
    summary.insert("local_relay_url".to_owned(), json!(effective_local_relay));
    summary.insert("remote_relay_url".to_owned(), json!(remote_relay_url));
    summary.insert("verified".to_owned(), json!(verified));
    if let Some(ref err) = verify_error {
        summary.insert("verify_error".to_owned(), json!(err));
    }
    Ok(Value::Object(summary))
}

async fn run_mesh_pair_ssh(
    host: &str,
    ssh_key: Option<&Path>,
    endpoints: &DaemonEndpoints,
    autostart: bool,
    args: MeshPairArgs,
) -> CliResult<()> {
    // 0. Fail-closed preflight validation before opening any daemon or SSH connection.
    validate_ssh_host(host)?;
    if let Some(port) = args.ssh_port {
        validate_ssh_port(port)?;
    }
    if let Some(ref user) = args.ssh_user {
        validate_ssh_user(user)?;
        if host.contains('@') {
            return Err(CliError::Usage(
                "cannot specify both 'user@host' in `--ssh` and explicit `--ssh-user`".to_owned(),
            ));
        }
    }

    let label = match args.label {
        Some(raw) => {
            validate_mesh_label(&raw)?;
            raw
        }
        None => default_label_from_ssh_host(host),
    };
    let tier: NodeTrustTier = args.tier.unwrap_or(MeshTrustTierArg::DevServer).into();
    for slug in &args.projects {
        ProjectSlug::parse(slug).map_err(CliError::Usage)?;
    }
    if tier == NodeTrustTier::EphemeralVm && args.projects.is_empty() {
        return Err(CliError::Usage(
            "`--tier ephemeral-vm` requires at least one `--project <SLUG>`".to_owned(),
        ));
    }
    if args.can_enroll_ephemeral && tier != NodeTrustTier::DevServer {
        return Err(CliError::Usage(
            "`--can-enroll-ephemeral` is only valid with `--tier dev-server`".to_owned(),
        ));
    }
    let ttl_ms = match args.ttl {
        Some(ref raw) => parse_node_ttl_ms(raw)?,
        None => match tier {
            NodeTrustTier::EphemeralVm => DEFAULT_EPHEMERAL_INVITE_TTL_MS,
            NodeTrustTier::OwnerDevice | NodeTrustTier::DevServer => DEFAULT_NODE_INVITE_TTL_MS,
        },
    };
    for addr in &args.direct_addrs {
        addr.parse::<SocketAddr>()
            .map_err(|err| CliError::Usage(format!("invalid `--direct-addr` '{addr}': {err}")))?;
    }
    if let Some(ref relay_url) = args.relay_url {
        validate_http_relay_url(relay_url).map_err(|err| CliError::Usage(err.to_string()))?;
    }

    let local_client = connect_local_daemon(endpoints, autostart).await?;
    let local_auth = verify_local_mesh_enrollment_authority(&local_client, tier).await?;
    let req = MeshPairSshRequest {
        host,
        ssh_key,
        ssh_port: args.ssh_port,
        ssh_user: args.ssh_user.as_deref(),
        label,
        tier,
        can_enroll_ephemeral: args.can_enroll_ephemeral,
        projects: args.projects,
        ttl_ms,
        direct_addrs: args.direct_addrs,
        relay_url: args.relay_url,
        no_verify: args.no_verify,
        expected_remote_peer_id: None,
    };
    let summary_val = perform_mesh_pair_ssh(&local_client, local_auth, &req).await?;

    if args.json {
        return print_json(&summary_val);
    }

    println!(
        "Mutually paired Personal Mesh peers\n  local_peer_id: {}\n  remote_peer_id: {}\n  remote_label: {}\n  trust_tier: {}\n  can_enroll_ephemeral: {}\n  local_relay_url: {}\n  remote_relay_url: {}\n  verified: {}",
        summary_val["local_peer_id"].as_str().unwrap_or(""),
        summary_val["remote_peer_id"].as_str().unwrap_or(""),
        summary_val["remote_label"].as_str().unwrap_or(""),
        summary_val["trust_tier"].as_str().unwrap_or(""),
        summary_val["can_enroll_ephemeral"]
            .as_bool()
            .unwrap_or(false),
        summary_val["local_relay_url"].as_str().unwrap_or("none"),
        summary_val["remote_relay_url"].as_str().unwrap_or("none"),
        summary_val["verified"].as_bool().unwrap_or(false),
    );
    if let Some(err) = summary_val["verify_error"].as_str() {
        println!("  verify_warning: {err}");
    }
    println!(
        "Next steps:\n  epsilon --node {} status\n  export EPSILON_NODE={}",
        req.label, req.label
    );
    Ok(())
}

// -----------------------------------------------------------------------------
// 1-Command Nix-Only VM Bootstrap (`epsilon mesh bootstrap`)
// -----------------------------------------------------------------------------

/// Strictly validate a Nix flake reference fail-closed (`PR-08`).
///
/// Rejects empty refs, leading `'-'`/`'#'`/`'~'`, excessive length, whitespace, NUL/control
/// characters, shell metacharacters, and anything outside a strict flake-ref allowlist.
pub fn validate_flake_ref(raw: &str) -> CliResult<()> {
    if raw.is_empty() || raw.trim().is_empty() {
        return Err(CliError::Usage("`--flake` must not be empty".to_owned()));
    }
    if raw.len() > 512 {
        return Err(CliError::Usage(
            "`--flake` exceeds maximum length of 512 bytes".to_owned(),
        ));
    }
    if raw.starts_with('-') || raw.starts_with('#') || raw.starts_with('~') {
        return Err(CliError::Usage(
            "`--flake` must not start with '-', '#', or '~'".to_owned(),
        ));
    }
    for ch in raw.chars() {
        if ch == '\0' || ch.is_control() || ch.is_whitespace() {
            return Err(CliError::Usage(
                "`--flake` must not contain whitespace or control characters".to_owned(),
            ));
        }
        let allowed = ch.is_ascii_alphanumeric()
            || matches!(
                ch,
                '.' | '-' | '_' | '/' | ':' | '#' | '?' | '=' | '+' | '@'
            );
        if !allowed {
            return Err(CliError::Usage(format!(
                "`--flake` contains disallowed character '{ch}'"
            )));
        }
    }
    Ok(())
}

/// Build the single shell-quoted remote Step 1 command (`sh -s -- '<flake_ref>'`) so characters
/// like `?` (in `?ref=main`) never trigger glob expansion in remote login shells (`sh`/`zsh`).
pub fn build_remote_nix_install_command(flake_ref: &str) -> CliResult<String> {
    validate_flake_ref(flake_ref)?;
    Ok(format!("sh -s -- {}", posix_single_quote(flake_ref)))
}

/// Fail closed when more than one local bootstrap input would consume stdin (`PR-08`).
pub fn validate_local_bootstrap_stdin_sources(
    env_stdin: bool,
    token_file: Option<&str>,
    owner_cert_file: Option<&str>,
) -> CliResult<()> {
    let mut consumers = Vec::new();
    if env_stdin {
        consumers.push("--env-stdin");
    }
    if token_file == Some("-") {
        consumers.push("--token-file -");
    }
    if owner_cert_file == Some("-") {
        consumers.push("--owner-cert-file -");
    }
    if consumers.len() > 1 {
        return Err(CliError::Usage(format!(
            "conflicting stdin inputs ({}): at most one flag may read from stdin",
            consumers.join(", ")
        )));
    }
    Ok(())
}

/// Resolve and validate the flake reference from explicit `--flake` or `$EPSILON_BOOTSTRAP_FLAKE`
/// without ever falling back to a hardcoded personal repository URL (`[D59]`, `PR-08`).
pub fn resolve_bootstrap_flake_ref(
    cli_flake: Option<&str>,
    env_flake: Option<&str>,
) -> CliResult<String> {
    let raw = cli_flake
        .map(str::to_owned)
        .or_else(|| {
            env_flake
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_owned)
        })
        .ok_or_else(|| {
            CliError::Usage(format!(
                "`epsilon --ssh <host> mesh bootstrap` requires `--flake <REF>` or `${ENV_EPSILON_BOOTSTRAP_FLAKE}`"
            ))
        })?;
    validate_flake_ref(&raw)?;
    Ok(raw)
}

fn posix_single_quote(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len() + 2);
    out.push('\'');
    for ch in raw.chars() {
        if ch == '\'' {
            out.push_str("'\\''");
        } else {
            out.push(ch);
        }
    }
    out.push('\'');
    out
}

/// Build the remote `epsilon daemon install` shell command for Step 2 of remote SSH push bootstrap.
///
/// Never places secret environment file contents in argv; secret bytes are streamed strictly via
/// SSH stdin when `has_env_stdin` is `true` (`PR-08`).
#[allow(clippy::too_many_arguments)]
pub fn build_remote_daemon_install_command(
    service: DaemonServiceScope,
    no_linger: bool,
    strict_linger: bool,
    model: Option<&str>,
    iroh_relay: Option<&str>,
    iroh_port: Option<u16>,
    direnv_mode: Option<DirenvMode>,
    has_env_stdin: bool,
    force_env: bool,
) -> CliResult<String> {
    if iroh_port == Some(0) {
        return Err(CliError::Usage(
            "iroh port must be in 1..=65535 (0 is not allowed)".to_owned(),
        ));
    }
    let mut cmd = String::from(
        r#"PATH="$HOME/.nix-profile/bin:/nix/var/nix/profiles/default/bin:$HOME/.local/bin:$PATH" exec epsilon daemon install --service "#,
    );
    cmd.push_str(service.as_str());
    if service == DaemonServiceScope::User {
        if no_linger {
            cmd.push_str(" --no-linger");
        } else {
            cmd.push_str(" --linger");
            if strict_linger {
                cmd.push_str(" --strict-linger");
            }
        }
    }
    if let Some(m) = model {
        validate_unit_model(m)?;
        cmd.push_str(" --model ");
        cmd.push_str(&posix_single_quote(m));
    }
    if let Some(r) = iroh_relay {
        parse_iroh_relay_arg(r)?;
        cmd.push_str(" --iroh-relay ");
        cmd.push_str(&posix_single_quote(r));
    }
    if let Some(port) = iroh_port {
        cmd.push_str(" --iroh-port ");
        cmd.push_str(&port.to_string());
    }
    if let Some(mode) = direnv_mode {
        cmd.push_str(" --direnv ");
        cmd.push_str(mode.as_str());
    }
    if has_env_stdin {
        cmd.push_str(" --env-stdin");
    }
    if force_env {
        cmd.push_str(" --force-env");
    }
    cmd.push_str(" --json");
    Ok(cmd)
}

async fn route_mesh_bootstrap(
    transport: &DaemonTransport,
    endpoints: &DaemonEndpoints,
    autostart: bool,
    cmd: MeshBootstrapArgs,
) -> CliResult<()> {
    match transport {
        DaemonTransport::SshFallback { host, identity_key } => {
            if cmd.local {
                return Err(CliError::Usage(
                    "`epsilon mesh bootstrap` cannot combine `--local` with `--ssh <host>`"
                        .to_owned(),
                ));
            }
            return run_mesh_bootstrap_remote(
                host,
                identity_key.as_deref(),
                endpoints,
                autostart,
                cmd,
            )
            .await;
        }
        DaemonTransport::IrohMesh { .. } => {
            transport.require_local("mesh bootstrap")?;
        }
        DaemonTransport::LocalSocket { .. } => {}
    }
    if cmd.local {
        return run_mesh_bootstrap_local(endpoints, cmd).await;
    }
    Err(CliError::Usage(
        "`epsilon mesh bootstrap` requires either `--local` (on-VM bootstrap) or `--ssh <host>` (remote push bootstrap)"
            .to_owned(),
    ))
}

fn reject_remote_only_bootstrap_flags(cmd: &MeshBootstrapArgs) -> CliResult<()> {
    let mut bad = Vec::new();
    if cmd.flake.is_some() {
        bad.push("--flake");
    }
    if cmd.label.is_some() {
        bad.push("--label");
    }
    if cmd.tier.is_some() {
        bad.push("--tier");
    }
    if cmd.can_enroll_ephemeral {
        bad.push("--can-enroll-ephemeral");
    }
    if !cmd.projects.is_empty() {
        bad.push("--project");
    }
    if cmd.ttl.is_some() {
        bad.push("--ttl");
    }
    if cmd.ssh_port.is_some() {
        bad.push("--ssh-port");
    }
    if cmd.ssh_user.is_some() {
        bad.push("--ssh-user");
    }
    if !bad.is_empty() {
        return Err(CliError::Usage(format!(
            "flag(s) {} can only be used with `--ssh <host> mesh bootstrap`, not `--local`",
            bad.join(", ")
        )));
    }
    Ok(())
}

fn reject_local_only_bootstrap_flags(cmd: &MeshBootstrapArgs) -> CliResult<()> {
    let mut bad = Vec::new();
    if cmd.binary.is_some() {
        bad.push("--binary");
    }
    if cmd.env_stdin {
        bad.push("--env-stdin");
    }
    if cmd.token.is_some() {
        bad.push("--token");
    }
    if cmd.token_file.is_some() {
        bad.push("--token-file");
    }
    if cmd.owner_cert_file.is_some() {
        bad.push("--owner-cert-file");
    }
    if cmd.dry_run {
        bad.push("--dry-run");
    }
    if !bad.is_empty() {
        return Err(CliError::Usage(format!(
            "flag(s) {} can only be used with `mesh bootstrap --local`, not `--ssh <host>`",
            bad.join(", ")
        )));
    }
    Ok(())
}

async fn run_mesh_bootstrap_local(
    endpoints: &DaemonEndpoints,
    cmd: MeshBootstrapArgs,
) -> CliResult<()> {
    reject_remote_only_bootstrap_flags(&cmd)?;
    validate_local_bootstrap_stdin_sources(
        cmd.env_stdin,
        cmd.token_file.as_deref(),
        cmd.owner_cert_file.as_deref(),
    )?;
    if cmd.owner_cert_file.is_some() && cmd.token.is_none() && cmd.token_file.is_none() {
        return Err(CliError::Usage(
            "`--owner-cert-file` requires `--token` or `--token-file`".to_owned(),
        ));
    }

    // Parse & validate optional token / owner cert up front before touching systemd or disk.
    let parsed_token: Option<MeshInviteToken> = if cmd.token.is_some() || cmd.token_file.is_some() {
        let raw = read_bounded_inline_or_file(
            cmd.token.clone(),
            cmd.token_file.as_deref(),
            MAX_MESH_INPUT_BYTES,
            "invite token",
        )?;
        let token: MeshInviteToken = serde_json::from_str(&raw)
            .map_err(|err| CliError::Usage(format!("invalid MeshInviteToken JSON: {err}")))?;
        Some(token)
    } else {
        None
    };

    let parsed_owner_cert: Option<SignedNodeCert> = if let Some(ref cert_path) = cmd.owner_cert_file
    {
        let raw = read_bounded_inline_or_file(
            None,
            Some(cert_path.as_str()),
            MAX_MESH_INPUT_BYTES,
            "owner node cert",
        )?;
        let cert: SignedNodeCert = serde_json::from_str(&raw)
            .map_err(|err| CliError::Usage(format!("invalid owner SignedNodeCert JSON: {err}")))?;
        Some(cert)
    } else {
        None
    };

    let explicit_sock = if endpoints.socket_path != endpoints.home_dir.join("daemon.sock") {
        Some(endpoints.socket_path.as_path())
    } else {
        None
    };

    let install_args = DaemonInstallArgs {
        service: cmd.service,
        binary: cmd.binary,
        model: cmd.model,
        iroh_relay: cmd.iroh_relay,
        iroh_port: cmd.iroh_port,
        direnv: cmd.direnv,
        env_file: cmd.env_file,
        env_stdin: cmd.env_stdin,
        force_env: cmd.force_env,
        linger: cmd.linger,
        no_linger: cmd.no_linger,
        strict_linger: cmd.strict_linger,
        user: None,
        group: None,
        dry_run: cmd.dry_run,
        json: cmd.json,
    };

    let report = install_daemon_service(endpoints, explicit_sock, install_args).await?;

    let pair_command =
        "epsilon --ssh <user>@<host> mesh pair --label <host> --tier dev-server".to_owned();
    let inbound_policy_note = "inbound-policy.json remains fail-closed by default (use `epsilon policy set` to allow inbound remote dispatch)";

    if report.dry_run {
        let val = json!({
            "mode": "local",
            "dry_run": true,
            "install": report,
            "pair_command": pair_command,
            "inbound_policy_note": inbound_policy_note,
        });
        if cmd.json {
            return print_json(&val);
        }
        println!(
            "Dry run: planned local VM bootstrap\n  service_scope: {}\n  unit_path: {}\n  home_dir: {}\n  env_file: {}\n\n{}",
            report.service_scope,
            report.unit_path,
            report.home_dir,
            report.env_file,
            report.unit_content.as_deref().unwrap_or(""),
        );
        return Ok(());
    }

    let mut joined = false;
    let mut paired = false;
    let mut verified = false;
    let mut verify_error: Option<String> = None;

    if let Some(token) = parsed_token {
        let client = epsilon_daemon::RpcClient::connect_unix(&report.socket_path).await?;
        let inviter_addrs = token.inviter_direct_addrs.clone();
        let inviter_relay = token.inviter_relay_url.clone();
        let _ = client.call("mesh.join", json!({ "token": token })).await?;
        joined = true;

        if let Some(owner_cert) = parsed_owner_cert {
            let owner_peer_id = owner_cert.claims.peer_id.to_string();
            let mut pair_payload = Map::new();
            pair_payload.insert("cert".to_owned(), serde_json::to_value(&owner_cert)?);
            pair_payload.insert("direct_addrs".to_owned(), json!(inviter_addrs));
            if let Some(relay) = inviter_relay {
                pair_payload.insert("relay_url".to_owned(), json!(relay));
            }
            let _ = client
                .call("mesh.pair", Value::Object(pair_payload))
                .await?;
            paired = true;

            if !cmd.no_verify {
                let (ok, err) = verify_mutual_mtls_connectivity(
                    &client,
                    &owner_peer_id,
                    DEFAULT_PAIR_VERIFY_TIMEOUT_MS,
                )
                .await;
                verified = ok;
                verify_error = err;
            }
        }
    }

    let mut out = Map::new();
    out.insert("mode".to_owned(), json!("local"));
    out.insert("service_scope".to_owned(), json!(report.service_scope));
    out.insert("unit_path".to_owned(), json!(report.unit_path));
    out.insert("home_dir".to_owned(), json!(report.home_dir));
    out.insert("socket_path".to_owned(), json!(report.socket_path));
    out.insert("env_file".to_owned(), json!(report.env_file));
    out.insert("service_active".to_owned(), json!(report.service_active));
    out.insert("linger_enabled".to_owned(), json!(report.linger_enabled));
    out.insert("iroh_listening".to_owned(), json!(report.iroh_listening));
    out.insert("peer_id".to_owned(), json!(report.peer_id));
    out.insert("relay_url".to_owned(), json!(report.relay_url));
    out.insert("bound_addrs".to_owned(), json!(report.bound_addrs));
    out.insert("joined".to_owned(), json!(joined));
    out.insert("paired".to_owned(), json!(paired));
    out.insert("verified".to_owned(), json!(verified));
    if let Some(ref err) = verify_error {
        out.insert("verify_error".to_owned(), json!(err));
    }
    out.insert("pair_command".to_owned(), json!(pair_command));
    out.insert("inbound_policy_note".to_owned(), json!(inbound_policy_note));

    if cmd.json {
        return print_json(&Value::Object(out));
    }

    println!(
        "Bootstrapped local epsilon daemon\n  peer_id: {}\n  relay_url: {}\n  bound_addrs: {}\n  service_active: {}\n  linger_enabled: {}\n  env_file: {}",
        report.peer_id.as_deref().unwrap_or("none"),
        report.relay_url.as_deref().unwrap_or("none"),
        if report.bound_addrs.is_empty() {
            "none".to_owned()
        } else {
            report.bound_addrs.join(", ")
        },
        report.service_active,
        report.linger_enabled,
        report.env_file,
    );
    if joined {
        println!("  joined: true (paired: {paired}, verified: {verified})");
        if let Some(ref err) = verify_error {
            println!("  verify_warning: {err}");
        }
    } else {
        println!("\nPair from your OwnerDevice:\n  {pair_command}");
    }
    println!("Note: {inbound_policy_note}");
    Ok(())
}

async fn run_mesh_bootstrap_remote(
    host: &str,
    ssh_key: Option<&Path>,
    endpoints: &DaemonEndpoints,
    autostart: bool,
    cmd: MeshBootstrapArgs,
) -> CliResult<()> {
    // 0. Strict local fail-closed preflight BEFORE any remote SSH invocation (`PR-08`).
    reject_local_only_bootstrap_flags(&cmd)?;
    validate_ssh_host(host)?;
    if let Some(port) = cmd.ssh_port {
        validate_ssh_port(port)?;
    }
    if let Some(ref user) = cmd.ssh_user {
        validate_ssh_user(user)?;
        if host.contains('@') {
            return Err(CliError::Usage(
                "cannot specify both 'user@host' in `--ssh` and explicit `--ssh-user`".to_owned(),
            ));
        }
    }
    if let Some(resolved_key) = resolve_ssh_key(ssh_key) {
        validate_ssh_key_path(&resolved_key)?;
    }

    let env_flake = std::env::var(ENV_EPSILON_BOOTSTRAP_FLAKE).ok();
    let flake_ref = resolve_bootstrap_flake_ref(cmd.flake.as_deref(), env_flake.as_deref())?;

    let env_bytes: Option<Vec<u8>> = match &cmd.env_file {
        Some(path) => Some(read_validated_secret_env_file(path)?),
        None => None,
    };

    if cmd.service == DaemonServiceScope::System {
        return Err(CliError::Usage(
            "`epsilon --ssh <host> mesh bootstrap` supports `--service user` only (SSH attach targets the per-user daemon socket); for a system-wide service run `epsilon mesh bootstrap --local --service system` on the target host"
                .to_owned(),
        ));
    }
    let step1_cmd = build_remote_nix_install_command(&flake_ref)?;
    let remote_install_cmd = build_remote_daemon_install_command(
        cmd.service,
        cmd.no_linger,
        cmd.strict_linger,
        cmd.model.as_deref(),
        cmd.iroh_relay.as_deref(),
        cmd.iroh_port,
        cmd.direnv,
        env_bytes.is_some(),
        cmd.force_env,
    )?;

    let label = match cmd.label {
        Some(raw) => {
            validate_mesh_label(&raw)?;
            raw
        }
        None => default_label_from_ssh_host(host),
    };
    let tier: NodeTrustTier = cmd.tier.unwrap_or(BootstrapTrustTierArg::DevServer).into();
    for slug in &cmd.projects {
        ProjectSlug::parse(slug).map_err(CliError::Usage)?;
    }
    if tier == NodeTrustTier::EphemeralVm && cmd.projects.is_empty() {
        return Err(CliError::Usage(
            "`--tier ephemeral-vm` requires at least one `--project <SLUG>`".to_owned(),
        ));
    }
    if cmd.can_enroll_ephemeral && tier != NodeTrustTier::DevServer {
        return Err(CliError::Usage(
            "`--can-enroll-ephemeral` is only valid with `--tier dev-server`".to_owned(),
        ));
    }
    let ttl_ms = match cmd.ttl {
        Some(ref raw) => parse_node_ttl_ms(raw)?,
        None => match tier {
            NodeTrustTier::EphemeralVm => DEFAULT_EPHEMERAL_INVITE_TTL_MS,
            NodeTrustTier::OwnerDevice | NodeTrustTier::DevServer => DEFAULT_NODE_INVITE_TTL_MS,
        },
    };

    // Verify local daemon & Root CA (or delegate cert) authority BEFORE touching the remote VM.
    let local_client = connect_local_daemon(endpoints, autostart).await?;
    let local_auth = verify_local_mesh_enrollment_authority(&local_client, tier).await?;

    // Step 1: Remote Nix install (`sh -s -- '<flake_ref>'`, constant POSIX script over stdin).
    let step1_args = vec![OsString::from(step1_cmd)];
    let step1_out = run_ssh_command_with_stdin(
        host,
        ssh_key,
        cmd.ssh_port,
        cmd.ssh_user.as_deref(),
        &step1_args,
        Some(REMOTE_NIX_INSTALL_SCRIPT.as_bytes()),
        REMOTE_NIX_INSTALL_TIMEOUT,
    )
    .await?;
    if !step1_out.success {
        return Err(CliError::Usage(format!(
            "remote Nix installation failed on '{host}' (exit {:?}): {}",
            step1_out.status_code,
            step1_out.stderr.trim()
        )));
    }

    // Step 2: Remote systemd install + 0600 env streaming strictly over SSH stdin.
    let step2_args = vec![OsString::from(remote_install_cmd)];
    let step2_out = run_ssh_command_with_stdin(
        host,
        ssh_key,
        cmd.ssh_port,
        cmd.ssh_user.as_deref(),
        &step2_args,
        env_bytes.as_deref(),
        REMOTE_DAEMON_INSTALL_TIMEOUT,
    )
    .await?;
    if !step2_out.success {
        return Err(CliError::Usage(format!(
            "remote `epsilon daemon install` failed on '{host}' (exit {:?}): {}",
            step2_out.status_code,
            step2_out.stderr.trim()
        )));
    }
    let remote_install_json: Value =
        serde_json::from_str(step2_out.stdout.trim()).map_err(|err| {
            CliError::Usage(format!(
                "remote `epsilon daemon install --json` returned invalid JSON ({err}): {}",
                step2_out.stdout.trim()
            ))
        })?;
    if remote_install_json["service_active"].as_bool() != Some(true) {
        return Err(CliError::Usage(format!(
            "remote daemon service is not active on '{host}': {remote_install_json}"
        )));
    }
    if remote_install_json["iroh_listening"].as_bool() != Some(true) {
        return Err(CliError::Usage(format!(
            "remote daemon iroh listener is not active on '{host}': {remote_install_json}"
        )));
    }
    let expected_remote_peer_id = remote_install_json["peer_id"]
        .as_str()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| {
            CliError::Usage(format!(
                "remote `epsilon daemon install --json` on '{host}' missing non-empty 'peer_id': {remote_install_json}"
            ))
        })?
        .to_owned();
    PeerId::parse(&expected_remote_peer_id).map_err(|err| {
        CliError::Usage(format!(
            "remote `epsilon daemon install --json` returned invalid 'peer_id' '{expected_remote_peer_id}': {err}"
        ))
    })?;

    // Step 3: Mutual Personal Mesh enrollment + live mTLS verification (`ca.key` stays local!).
    let pair_req = MeshPairSshRequest {
        host,
        ssh_key,
        ssh_port: cmd.ssh_port,
        ssh_user: cmd.ssh_user.as_deref(),
        label,
        tier,
        can_enroll_ephemeral: cmd.can_enroll_ephemeral,
        projects: cmd.projects,
        ttl_ms,
        direct_addrs: Vec::new(),
        relay_url: None,
        no_verify: cmd.no_verify,
        expected_remote_peer_id: Some(expected_remote_peer_id.as_str()),
    };
    let pair_summary = perform_mesh_pair_ssh(&local_client, local_auth, &pair_req).await?;
    if pair_summary["remote_peer_id"].as_str() != Some(expected_remote_peer_id.as_str()) {
        return Err(CliError::Usage(format!(
            "paired remote_peer_id '{}' did not match installed daemon peer_id '{expected_remote_peer_id}'",
            pair_summary["remote_peer_id"].as_str().unwrap_or("")
        )));
    }

    let policy_hint = format!(
        "inbound-policy.json remains fail-closed by default; to allow inbound remote dispatch run: epsilon --ssh {host} policy set --default ask"
    );

    let mut summary = Map::new();
    summary.insert("mode".to_owned(), json!("remote"));
    summary.insert("host".to_owned(), json!(host));
    summary.insert("flake".to_owned(), json!(flake_ref));
    summary.insert("service_scope".to_owned(), json!(cmd.service.as_str()));
    summary.insert("env_streamed".to_owned(), json!(env_bytes.is_some()));
    summary.insert("remote_install".to_owned(), remote_install_json);
    summary.insert("pair".to_owned(), pair_summary.clone());
    summary.insert(
        "verified".to_owned(),
        json!(pair_summary["verified"].as_bool().unwrap_or(false)),
    );
    summary.insert("inbound_policy_hint".to_owned(), json!(policy_hint));
    let summary_val = Value::Object(summary);

    if cmd.json {
        return print_json(&summary_val);
    }

    println!(
        "Bootstrapped and paired remote VM '{host}'\n  flake: {}\n  local_peer_id: {}\n  remote_peer_id: {}\n  remote_label: {}\n  trust_tier: {}\n  service_active: true\n  iroh_listening: true\n  verified: {}\n  note: {}",
        flake_ref,
        pair_summary["local_peer_id"].as_str().unwrap_or(""),
        pair_summary["remote_peer_id"].as_str().unwrap_or(""),
        pair_summary["remote_label"].as_str().unwrap_or(""),
        pair_summary["trust_tier"].as_str().unwrap_or(""),
        pair_summary["verified"].as_bool().unwrap_or(false),
        policy_hint,
    );
    if let Some(err) = pair_summary["verify_error"].as_str() {
        println!("  verify_warning: {err}");
    }
    println!(
        "Next steps:\n  epsilon --node {} status\n  export EPSILON_NODE={}",
        pair_req.label, pair_req.label
    );
    Ok(())
}

async fn verify_mutual_mtls_connectivity(
    local_client: &epsilon_daemon::RpcClient,
    remote_peer_id: &str,
    timeout_ms: u64,
) -> (bool, Option<String>) {
    // Daemons serve `ALPN_RPC_PROXY` via the push-based background `iroh` inbound supervisor;
    // retired `mesh.gateway.poll` loops are not invoked (`OPP-08`, `OPP-12`, ADR 0021).
    let proxy_res = local_client
        .call(
            "mesh.gateway.proxy",
            json!({
                "peer_id": remote_peer_id,
                "method": "daemon.info",
                "params": {},
                "timeout_ms": timeout_ms,
            }),
        )
        .await;

    match proxy_res {
        Ok(_) => (true, None),
        Err(err) => (false, Some(err.to_string())),
    }
}

async fn run_mesh_list(client: &epsilon_daemon::RpcClient, args: MeshListArgs) -> CliResult<()> {
    let result = client.call("mesh.list", json!({})).await?;
    if args.json {
        return print_json(&result);
    }

    let peers = result["peers"].as_array().map(Vec::as_slice).unwrap_or(&[]);
    if peers.is_empty() {
        println!(
            "No paired mesh peers (revoked: {}).",
            result["revoked_count"].as_u64().unwrap_or(0)
        );
        return Ok(());
    }
    for peer in peers {
        let status = if peer["revoked"].as_bool().unwrap_or(false) {
            "revoked"
        } else {
            "active"
        };
        let enroll = if peer["can_enroll_ephemeral"].as_bool().unwrap_or(false) {
            " [can-enroll-ephemeral]"
        } else {
            ""
        };
        println!(
            "{}  {}  tier={}  status={}{}",
            peer["peer_id"].as_str().unwrap_or(""),
            peer["label"].as_str().unwrap_or(""),
            peer["trust_tier"].as_str().unwrap_or(""),
            status,
            enroll,
        );
    }
    Ok(())
}

async fn run_mesh_revoke(
    client: &epsilon_daemon::RpcClient,
    args: MeshRevokeArgs,
) -> CliResult<()> {
    let mut payload = Map::new();
    if let Some(ref peer) = args.peer {
        PeerId::parse(peer).map_err(CliError::Usage)?;
        payload.insert("peer_id".to_owned(), json!(peer));
    }
    if let Some(ref cert_id) = args.cert_id {
        if cert_id.trim().is_empty() {
            return Err(CliError::Usage("`--cert-id` must not be empty".to_owned()));
        }
        payload.insert("cert_id".to_owned(), json!(cert_id));
    }

    let result = client.call("mesh.revoke", Value::Object(payload)).await?;
    if args.json {
        return print_json(&result);
    }

    println!(
        "Revoked mesh peer/cert (affected_peers: {}, total_revoked: {})",
        format_str_array(&result["affected_peers"]),
        result["revoked_count"].as_u64().unwrap_or(0),
    );
    Ok(())
}

// -----------------------------------------------------------------------------
// Bounded Input & Atomic Private File Helpers
// -----------------------------------------------------------------------------

fn parse_node_ttl_ms(raw: &str) -> CliResult<u64> {
    let ms = parse_duration_ms(raw)?;
    if ms > MAX_NODE_CERT_TTL_MS {
        return Err(CliError::Usage(format!(
            "`--ttl` ({ms}ms) exceeds maximum allowed node cert TTL ({MAX_NODE_CERT_TTL_MS}ms)"
        )));
    }
    Ok(ms)
}

fn default_node_label() -> String {
    std::env::var("HOSTNAME")
        .ok()
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty() && s.len() <= 128 && !s.chars().any(char::is_control))
        .unwrap_or_else(|| "owner-node".to_owned())
}

fn validate_mesh_label(label: &str) -> CliResult<()> {
    if label.trim().is_empty() || label.len() > MAX_NODE_LABEL_LEN {
        return Err(CliError::Usage(format!(
            "`--label` must be non-empty and at most {MAX_NODE_LABEL_LEN} bytes"
        )));
    }
    if label.chars().any(|c| c == '\0' || c.is_control()) {
        return Err(CliError::Usage(
            "`--label` must not contain NUL or control characters".to_owned(),
        ));
    }
    Ok(())
}

fn default_label_from_ssh_host(host: &str) -> String {
    let after_user = host.rsplit_once('@').map_or(host, |(_, h)| h);
    let bare = if let Some(bracketed) = after_user.strip_prefix('[') {
        bracketed.split(']').next().unwrap_or(bracketed)
    } else if after_user.bytes().filter(|&b| b == b':').count() == 1 {
        after_user.split_once(':').map_or(after_user, |(h, _)| h)
    } else {
        after_user
    };
    let mut slug: String = bare
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_') {
                c
            } else {
                '-'
            }
        })
        .collect();
    while slug.starts_with('-') {
        slug.remove(0);
    }
    while slug.ends_with('-') {
        slug.pop();
    }
    if slug.len() > 64 {
        slug.truncate(64);
    }
    if slug.is_empty() {
        "remote-node".to_owned()
    } else {
        slug
    }
}

fn extract_str_array(val: &Value) -> Vec<String> {
    val.as_array()
        .map(|items| {
            items
                .iter()
                .filter_map(Value::as_str)
                .map(str::to_owned)
                .collect()
        })
        .unwrap_or_default()
}

fn format_str_array(val: &Value) -> String {
    let Some(items) = val.as_array() else {
        return "none".to_owned();
    };
    let strs: Vec<&str> = items.iter().filter_map(Value::as_str).collect();
    if strs.is_empty() {
        "none".to_owned()
    } else {
        strs.join(", ")
    }
}

fn read_bounded_inline_or_file(
    inline: Option<String>,
    file: Option<&str>,
    max_bytes: usize,
    label: &str,
) -> CliResult<String> {
    if let Some(text) = inline {
        if text.len() > max_bytes {
            return Err(CliError::Usage(format!(
                "{label} exceeds maximum size of {max_bytes} bytes"
            )));
        }
        return Ok(text);
    }
    let Some(path) = file else {
        return Err(CliError::Usage(format!("missing {label} input")));
    };
    if path == "-" {
        let mut buf = Vec::new();
        io::stdin()
            .take((max_bytes + 1) as u64)
            .read_to_end(&mut buf)?;
        if buf.len() > max_bytes {
            return Err(CliError::Usage(format!(
                "{label} from stdin exceeds maximum size of {max_bytes} bytes"
            )));
        }
        return String::from_utf8(buf)
            .map_err(|_| CliError::Usage(format!("{label} from stdin is not valid UTF-8")));
    }

    let mut opts = OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(libc::O_NONBLOCK);
    }
    let file = opts.open(path)?;
    let meta = file.metadata()?;
    if !meta.is_file() {
        return Err(CliError::Usage(format!(
            "refusing non-regular file '{path}' for {label}"
        )));
    }
    if meta.len() > max_bytes as u64 {
        return Err(CliError::Usage(format!(
            "{label} file '{path}' exceeds maximum size of {max_bytes} bytes"
        )));
    }
    let mut buf = Vec::new();
    file.take((max_bytes + 1) as u64).read_to_end(&mut buf)?;
    if buf.len() > max_bytes {
        return Err(CliError::Usage(format!(
            "{label} file '{path}' exceeds maximum size of {max_bytes} bytes"
        )));
    }
    String::from_utf8(buf)
        .map_err(|_| CliError::Usage(format!("{label} file '{path}' is not valid UTF-8")))
}

fn write_private_file_atomic(target: &Path, content: &[u8]) -> CliResult<()> {
    match fs::symlink_metadata(target) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                return Err(CliError::Usage(format!(
                    "refusing to write through symlink '{}'",
                    target.display()
                )));
            }
            if !meta.is_file() {
                return Err(CliError::Usage(format!(
                    "refusing to overwrite non-regular file '{}'",
                    target.display()
                )));
            }
        }
        Err(err) if err.kind() == ErrorKind::NotFound => {}
        Err(err) => return Err(CliError::Io(err)),
    }

    let parent = target
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    if !parent.exists() {
        fs::create_dir_all(parent)?;
    }

    let mut rand_bytes = [0u8; 8];
    OsRng
        .try_fill_bytes(&mut rand_bytes)
        .map_err(|err| CliError::Io(io::Error::other(format!("OS CSPRNG failed: {err}"))))?;
    let mut suffix = String::with_capacity(16);
    const HEX: &[u8; 16] = b"0123456789abcdef";
    for b in rand_bytes {
        suffix.push(HEX[(b >> 4) as usize] as char);
        suffix.push(HEX[(b & 0x0f) as usize] as char);
    }
    let base = target
        .file_name()
        .and_then(|n| n.to_str())
        .filter(|n| !n.is_empty() && !n.contains('/') && !n.contains('\\'))
        .unwrap_or("mesh-out");
    let tmp_path = parent.join(format!(".{base}.tmp.{}.{suffix}", std::process::id()));

    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut file = opts.open(&tmp_path)?;
    if let Err(err) = file.write_all(content).and_then(|()| file.sync_all()) {
        drop(file);
        let _ = fs::remove_file(&tmp_path);
        return Err(CliError::Io(err));
    }
    drop(file);

    if let Err(err) = fs::rename(&tmp_path, target) {
        let _ = fs::remove_file(&tmp_path);
        return Err(CliError::Io(err));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validate_flake_ref_accepts_valid_refs_and_rejects_injection() {
        for good in [
            "github:example/epsilon",
            "github:example/epsilon/main",
            "github:example/epsilon#epsilon",
            "github:example/epsilon?ref=main#default",
            "git+https://example.com/org/epsilon.git",
            "path:/srv/epsilon",
        ] {
            assert!(
                validate_flake_ref(good).is_ok(),
                "expected flake ref '{good}' to be accepted"
            );
        }

        for bad in [
            "",
            "   ",
            "-oProxyCommand=id",
            "--help",
            "#attr",
            "~user/repo",
            "github:example/{a,b}",
            "github:example/[a-z]",
            "github:example/epsilon;id",
            "github:example/epsilon|cat",
            "github:example/epsilon&id",
            "github:example/$(id)",
            "github:example/`id`",
            "github:example/epsilon<in",
            "github:example/epsilon>out",
            "github:example/epsilon'quote",
            "github:example/epsilon\"quote",
            "github:example/epsilon with space",
            "github:example/epsilon\nid",
            "github:example/epsilon\0nul",
        ] {
            assert!(
                validate_flake_ref(bad).is_err(),
                "expected flake ref '{bad}' to be rejected fail-closed"
            );
        }
    }

    #[test]
    fn resolve_bootstrap_flake_ref_requires_explicit_or_env_and_never_hardcodes() {
        assert!(resolve_bootstrap_flake_ref(None, None).is_err());
        assert!(resolve_bootstrap_flake_ref(None, Some("   ")).is_err());
        assert_eq!(
            resolve_bootstrap_flake_ref(None, Some("github:example/epsilon")).unwrap(),
            "github:example/epsilon"
        );
        assert_eq!(
            resolve_bootstrap_flake_ref(
                Some("github:example/override"),
                Some("github:example/env")
            )
            .unwrap(),
            "github:example/override"
        );
        assert!(resolve_bootstrap_flake_ref(Some("github:example/bad;id"), None).is_err());
    }

    #[test]
    fn build_remote_daemon_install_command_uses_nix_path_and_env_stdin_without_secrets() {
        let cmd = build_remote_daemon_install_command(
            DaemonServiceScope::User,
            false,
            true,
            Some("gemini-4-neon"),
            Some("public"),
            Some(11204),
            Some(DirenvMode::On),
            true,
            true,
        )
        .expect("build remote install cmd");
        assert!(cmd.contains("$HOME/.nix-profile/bin:/nix/var/nix/profiles/default/bin"));
        assert!(
            cmd.contains("exec epsilon daemon install --service user --linger --strict-linger")
        );
        assert!(cmd.contains("--model 'gemini-4-neon'"));
        assert!(cmd.contains("--iroh-relay 'public'"));
        assert!(cmd.contains("--iroh-port 11204"));
        assert!(cmd.contains("--direnv on"));
        assert!(cmd.contains("--env-stdin"));
        assert!(cmd.contains("--force-env"));
        assert!(cmd.ends_with("--json"));

        assert!(
            build_remote_daemon_install_command(
                DaemonServiceScope::User,
                false,
                false,
                None,
                Some("ftp://bad.example"),
                None,
                None,
                false,
                false,
            )
            .is_err()
        );

        assert!(
            build_remote_daemon_install_command(
                DaemonServiceScope::User,
                false,
                false,
                None,
                None,
                Some(0),
                None,
                false,
                false,
            )
            .is_err(),
            "iroh_port=0 must fail closed"
        );

        // Reject leading '-' and whitespace in `--model`.
        assert!(
            build_remote_daemon_install_command(
                DaemonServiceScope::User,
                false,
                false,
                Some("--force-env"),
                None,
                None,
                None,
                false,
                false,
            )
            .is_err()
        );
        assert!(
            build_remote_daemon_install_command(
                DaemonServiceScope::User,
                false,
                false,
                Some("gemini 4"),
                None,
                None,
                None,
                false,
                false,
            )
            .is_err()
        );
    }

    #[test]
    fn build_remote_nix_install_command_single_quotes_flake_ref() {
        let cmd = build_remote_nix_install_command("github:example/epsilon?ref=main#default")
            .expect("quote valid flake ref");
        assert_eq!(cmd, "sh -s -- 'github:example/epsilon?ref=main#default'");
        assert!(build_remote_nix_install_command("#bad").is_err());
        assert!(build_remote_nix_install_command("github:example/{a,b}").is_err());
    }

    #[test]
    fn validate_local_bootstrap_stdin_sources_rejects_conflicts() {
        assert!(validate_local_bootstrap_stdin_sources(false, None, None).is_ok());
        assert!(validate_local_bootstrap_stdin_sources(true, Some("/tmp/t.json"), None).is_ok());
        assert!(validate_local_bootstrap_stdin_sources(false, Some("-"), None).is_ok());
        assert!(validate_local_bootstrap_stdin_sources(false, Some("/tmp/t"), Some("-")).is_ok());

        assert!(validate_local_bootstrap_stdin_sources(true, Some("-"), None).is_err());
        assert!(validate_local_bootstrap_stdin_sources(true, None, Some("-")).is_err());
        assert!(validate_local_bootstrap_stdin_sources(false, Some("-"), Some("-")).is_err());
        assert!(validate_local_bootstrap_stdin_sources(true, Some("-"), Some("-")).is_err());
    }
}
