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
    MAX_NODE_LABEL_LEN, MeshInviteToken, NodeHealthState, NodeTrustTier, PeerId, ProjectSlug,
    SignedNodeCert, TransportPath,
};
use rand::TryRngCore;
use rand::rngs::OsRng;
use serde_json::{Map, Value, json};
use std::fs::{self, OpenOptions};
use std::io::{self, ErrorKind, Read, Write};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use crate::commands::{CliError, CliResult, parse_duration_ms, print_json};
use crate::connect::{DaemonEndpoints, connect_local_daemon};
use crate::ssh::{
    connect_ssh_client_with_options, validate_ssh_host, validate_ssh_port, validate_ssh_user,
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

    // 1. Connect to local daemon AND remote daemon over SSH.
    let local_client = connect_local_daemon(endpoints, autostart).await?;
    let remote_conn =
        connect_ssh_client_with_options(host, ssh_key, args.ssh_port, args.ssh_user.as_deref())
            .await?;
    let remote_client = remote_conn.client();

    // 2. Query local `mesh.status` (`ensure_listener: true`) and verify enrollment authority.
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

    // 3. Query remote `mesh.status` (`ensure_listener: true`) and fail closed on self-pairing,
    //    remote Root CA ownership, or mismatched Root CA BEFORE calling `local.mesh.invite`.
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
    if remote_peer_id == local_peer_id {
        return Err(CliError::Usage(format!(
            "refusing to pair node with itself (local and remote both reported peer_id '{local_peer_id}')"
        )));
    }
    if remote_status["has_root_ca"].as_bool().unwrap_or(false) {
        return Err(CliError::Usage(
            "cannot pair: remote node already owns a Personal Mesh Root CA (refusing to overwrite via mesh.join)"
                .to_owned(),
        ));
    }
    if let (Some(local_ca), Some(remote_ca)) = (
        local_ca_pub.as_deref(),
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

    // 4. Mint a signed `MeshInviteToken` strictly on the local daemon (`ca.key` never leaves local!).
    let mut invite_payload = Map::new();
    invite_payload.insert("peer_id".to_owned(), json!(remote_peer_id));
    invite_payload.insert("label".to_owned(), json!(label));
    invite_payload.insert("trust_tier".to_owned(), json!(tier));
    invite_payload.insert(
        "can_enroll_ephemeral".to_owned(),
        json!(args.can_enroll_ephemeral),
    );
    invite_payload.insert("allowed_projects".to_owned(), json!(args.projects));
    invite_payload.insert("ttl_ms".to_owned(), json!(ttl_ms));
    if let Some(ref relay_url) = local_relay_url {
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
            local_bound_addrs
        } else {
            from_token
        }
    };
    let effective_local_relay = token["inviter_relay_url"]
        .as_str()
        .map(str::to_owned)
        .or(local_relay_url);

    // 5. Join remote daemon using the signed token (verifies chain, persists cert, binds live iroh).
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
    for extra in &args.direct_addrs {
        if !remote_direct_addrs.contains(extra) {
            remote_direct_addrs.push(extra.clone());
        }
    }
    let remote_relay_url = args
        .relay_url
        .clone()
        .or_else(|| join_res["relay_url"].as_str().map(str::to_owned))
        .or(initial_remote_relay);

    // 6. Register remote peer's concrete `bound_addrs` + `relay_url` on local daemon.
    let mut local_pair_payload = Map::new();
    local_pair_payload.insert("cert".to_owned(), issued_cert);
    local_pair_payload.insert("direct_addrs".to_owned(), json!(remote_direct_addrs));
    if let Some(ref relay) = remote_relay_url {
        local_pair_payload.insert("relay_url".to_owned(), json!(relay));
    }
    let _ = local_client
        .call("mesh.pair", Value::Object(local_pair_payload))
        .await?;

    // 7. Register local peer's concrete `bound_addrs` + `relay_url` on remote daemon.
    let mut remote_pair_payload = Map::new();
    remote_pair_payload.insert("cert".to_owned(), serde_json::to_value(&local_node_cert)?);
    remote_pair_payload.insert("direct_addrs".to_owned(), json!(effective_local_addrs));
    if let Some(ref relay) = effective_local_relay {
        remote_pair_payload.insert("relay_url".to_owned(), json!(relay));
    }
    let _ = remote_client
        .call("mesh.pair", Value::Object(remote_pair_payload))
        .await?;

    // 8. Optionally verify live mutual mTLS connectivity over `iroh` QUIC.
    let (verified, verify_error) = if args.no_verify {
        (false, None)
    } else {
        verify_mutual_mtls_connectivity(
            &local_client,
            &remote_peer_id,
            DEFAULT_PAIR_VERIFY_TIMEOUT_MS,
        )
        .await
    };

    // 9. Print clean JSON or human summary.
    let mut summary = Map::new();
    summary.insert("local_peer_id".to_owned(), json!(local_peer_id));
    summary.insert("remote_peer_id".to_owned(), json!(remote_peer_id));
    summary.insert("remote_label".to_owned(), json!(label));
    summary.insert("trust_tier".to_owned(), json!(tier));
    summary.insert(
        "can_enroll_ephemeral".to_owned(),
        json!(args.can_enroll_ephemeral),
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
    let summary_val = Value::Object(summary);

    if args.json {
        return print_json(&summary_val);
    }

    println!(
        "Mutually paired Personal Mesh peers
  local_peer_id: {}
  remote_peer_id: {}
  remote_label: {}
  trust_tier: {}
  can_enroll_ephemeral: {}
  local_relay_url: {}
  remote_relay_url: {}
  verified: {}",
        local_peer_id,
        remote_peer_id,
        label,
        summary_val["trust_tier"].as_str().unwrap_or(""),
        args.can_enroll_ephemeral,
        effective_local_relay.as_deref().unwrap_or("none"),
        remote_relay_url.as_deref().unwrap_or("none"),
        verified,
    );
    if let Some(ref err) = verify_error {
        println!("  verify_warning: {err}");
    }
    println!("Next steps:\n  epsilon --node {label} status\n  export EPSILON_NODE={label}");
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
