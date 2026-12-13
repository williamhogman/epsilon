//! Fail-closed `epsilon mesh` CLI subcommands (`[D66]`, `[D67]`, `PR-08`, ADR 0019):
//! - `epsilon mesh init`
//! - `epsilon mesh status`
//! - `epsilon mesh invite`
//! - `epsilon mesh join`
//! - `epsilon mesh pair`
//! - `epsilon mesh list`
//! - `epsilon mesh revoke`

use std::fs::{self, OpenOptions};
use std::io::{self, ErrorKind, Read, Write};
use std::path::{Path, PathBuf};

use clap::{ArgGroup, Args, Subcommand, ValueEnum};
use epsilon_daemon::{DEFAULT_ROOT_NODE_CERT_TTL_MS, MAX_NODE_CERT_TTL_MS};
use epsilon_proto::{MeshInviteToken, NodeTrustTier, PeerId, ProjectSlug, SignedNodeCert};
use rand::TryRngCore;
use rand::rngs::OsRng;
use serde_json::{Map, Value, json};

use crate::commands::{CliError, CliResult, connect_rpc, parse_duration_ms, print_json};
use crate::connect::DaemonEndpoints;

/// Default TTL for non-ephemeral node invite certificates when `--ttl` is omitted (30 days).
const DEFAULT_NODE_INVITE_TTL_MS: u64 = 30 * 24 * 60 * 60 * 1000;

/// Default TTL for delegated `ephemeral-vm` certificates when `--ttl` is omitted (24 hours).
const DEFAULT_EPHEMERAL_INVITE_TTL_MS: u64 = 24 * 60 * 60 * 1000;

/// Strict upper bound when reading an invite token or node certificate JSON input (`PR-08`).
const MAX_MESH_INPUT_BYTES: usize = 256 * 1024;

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
#[command(group(
    ArgGroup::new("cert_input")
        .required(true)
        .args(["cert", "cert_file"])
))]
pub struct MeshPairArgs {
    /// Inline JSON string of a `SignedNodeCert`.
    #[arg(long, value_name = "JSON")]
    pub cert: Option<String>,

    /// Path to a `SignedNodeCert` JSON file (or `-` to read from stdin).
    #[arg(long, value_name = "PATH")]
    pub cert_file: Option<String>,

    /// Direct UDP socket address(es) for reaching this peer (`IP:PORT`, repeatable).
    #[arg(long = "direct-addr", value_name = "ADDR")]
    pub direct_addrs: Vec<String>,

    /// Optional HTTP(S) relay URL for reaching this peer.
    #[arg(long, value_name = "URL")]
    pub relay_url: Option<String>,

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
    ssh_host: Option<&str>,
    ssh_key: Option<&Path>,
    endpoints: &DaemonEndpoints,
    autostart: bool,
    args: MeshArgs,
) -> CliResult<()> {
    let conn = connect_rpc(ssh_host, ssh_key, endpoints, autostart).await?;
    let client = conn.client();

    match args.command {
        MeshCommands::Init(cmd) => run_mesh_init(client, cmd).await,
        MeshCommands::Status(cmd) => run_mesh_status(client, cmd).await,
        MeshCommands::Invite(cmd) => run_mesh_invite(client, cmd).await,
        MeshCommands::Join(cmd) => run_mesh_join(client, cmd).await,
        MeshCommands::Pair(cmd) => run_mesh_pair(client, cmd).await,
        MeshCommands::List(cmd) => run_mesh_list(client, cmd).await,
        MeshCommands::Revoke(cmd) => run_mesh_revoke(client, cmd).await,
    }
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
    println!(
        "iroh_listening: {}",
        result["iroh_listening"].as_bool().unwrap_or(false)
    );
    println!("bound_addrs: {}", format_str_array(&result["bound_addrs"]));
    println!(
        "peers: {} (revoked: {})",
        result["peer_count"].as_u64().unwrap_or(0),
        result["revoked_count"].as_u64().unwrap_or(0)
    );
    Ok(())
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
    println!(
        "Paired peer {} ({}, tier={})",
        peer["label"].as_str().unwrap_or(""),
        peer["peer_id"].as_str().unwrap_or(""),
        peer["trust_tier"].as_str().unwrap_or(""),
    );
    Ok(())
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
