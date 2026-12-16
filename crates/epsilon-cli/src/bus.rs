//! Fail-closed `epsilon bus` CLI subcommands (`[D39]` `[D40]` `[D49]` `[D50]` `[D52]` `[D59]`
//! `[D74]`, `PR-02`, `PR-08`, ADR 0016, ADR 0020):
//! - `epsilon bus id` -> canonical Layer-1 RPC `mesh.bus.id`
//! - `epsilon bus keygen` (local CSPRNG symmetric swarm key)
//! - `epsilon bus cert {issue,verify}` -> canonical Layer-1 RPCs `mesh.cert.{issue,verify}`
//! - `epsilon bus rendezvous {announce,discover,post,poll}` -> canonical Layer-1 RPCs
//!   `mesh.rendezvous.{announce,discover,post,poll}`
//! - `epsilon bus serve-rendezvous` (local self-hosted ZK rendezvous server)

use std::fmt;
use std::fs::{self, OpenOptions};
use std::io::{self, ErrorKind, Read, Write};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::atomic::{Ordering, compiler_fence};

use clap::{ArgGroup, Args, Subcommand, ValueEnum};
use epsilon_bus::{
    CHACHA20_POLY1305_KEY_LEN, CHACHA20_POLY1305_TAG_LEN, MAX_ENVELOPE_CIPHERTEXT_BYTES,
    MAX_PEER_ANNOUNCEMENT_TTL_MS, MAX_RENDEZVOUS_BODY_BYTES, PeerAnnouncement, RendezvousServer,
    RendezvousServerConfig, SwarmKey,
};
use epsilon_core::{decode_base64, encode_base64};
use epsilon_daemon::MAX_JOIN_CERT_TTL_MS;
use epsilon_proto::{PeerId, PeerRole, ProjectSlug, SignedJoinCert};
use rand::TryRngCore;
use rand::rngs::OsRng;
use serde::Deserialize;
use serde_json::{Map, Value, json};

use crate::commands::{
    CliError, CliResult, connect_rpc, parse_duration_ms, print_json, reject_ssh_for_local_command,
    resolve_swarm_id,
};
use crate::connect::DaemonEndpoints;

/// Default join certificate validity window when `--ttl` is omitted (`1h`).
const DEFAULT_JOIN_CERT_TTL_MS: u64 = 60 * 60 * 1000;

/// Strict upper bound when reading a symmetric swarm key from file or stdin (`PR-08`).
const MAX_KEY_FILE_BYTES: usize = 256;

/// Strict upper bound when reading a signed join certificate JSON document (`PR-08`).
const MAX_CERT_INPUT_BYTES: usize = 64 * 1024;

/// Maximum plaintext bytes accepted for an encrypted rendezvous envelope before Poly1305 tag overhead.
const MAX_ENVELOPE_PLAINTEXT_BYTES: usize =
    MAX_ENVELOPE_CIPHERTEXT_BYTES - CHACHA20_POLY1305_TAG_LEN;

// -----------------------------------------------------------------------------
// CLI Argument Types
// -----------------------------------------------------------------------------

#[derive(Debug, Args)]
pub struct BusArgs {
    #[command(subcommand)]
    pub command: BusCommands,
}

#[derive(Debug, Subcommand)]
pub enum BusCommands {
    /// Show this daemon's persistent Ed25519 Layer-1 mesh peer identity (`mesh.bus.id`).
    Id(BusIdArgs),
    /// Locally generate a fresh 32-byte OS CSPRNG symmetric swarm key.
    Keygen(BusKeygenArgs),
    /// Issue or verify zero-trust Ed25519 swarm CA join certificates.
    Cert(BusCertArgs),
    /// Interact with a zero-knowledge hosted rendezvous server.
    Rendezvous(BusRendezvousArgs),
    /// Run a local self-hosted zero-knowledge HTTP rendezvous server until SIGINT/SIGTERM.
    ServeRendezvous(BusServeRendezvousArgs),
}

#[derive(Debug, Args)]
pub struct BusIdArgs {
    /// Emit exact JSON response from `mesh.bus.id`.
    #[arg(long)]
    pub json: bool,
}

#[derive(Debug, Args)]
pub struct BusKeygenArgs {
    /// Write the generated 64-character hex swarm key atomically (`0600`) to this path instead of stdout.
    #[arg(long, value_name = "PATH")]
    pub out: Option<PathBuf>,

    /// Emit machine-readable JSON output.
    #[arg(long)]
    pub json: bool,
}

#[derive(Debug, Args)]
pub struct BusCertArgs {
    #[command(subcommand)]
    pub command: BusCertCommands,
}

#[derive(Debug, Subcommand)]
pub enum BusCertCommands {
    /// Issue a signed swarm join certificate (`mesh.cert.issue`).
    Issue(BusCertIssueArgs),
    /// Verify a signed swarm join certificate fail-closed (`mesh.cert.verify`).
    Verify(BusCertVerifyArgs),
}

#[derive(Debug, Clone, Copy, ValueEnum)]
pub enum BusPeerRole {
    Owner,
    Coordinator,
    Worker,
    Observer,
}

impl From<BusPeerRole> for PeerRole {
    fn from(role: BusPeerRole) -> Self {
        match role {
            BusPeerRole::Owner => Self::Owner,
            BusPeerRole::Coordinator => Self::Coordinator,
            BusPeerRole::Worker => Self::Worker,
            BusPeerRole::Observer => Self::Observer,
        }
    }
}

#[derive(Debug, Args)]
pub struct BusCertIssueArgs {
    /// Target swarm ID (defaults to `$EPSILON_SWARM`).
    #[arg(long, value_name = "ID")]
    pub swarm: Option<String>,

    /// Peer identity receiving the join certificate.
    #[arg(long, value_name = "PEER_ID")]
    pub peer: String,

    /// Capability-scoped peer role attested by the join certificate.
    #[arg(long, value_enum, value_name = "ROLE")]
    pub role: BusPeerRole,

    /// Optional project slug claim (`project:<slug>`).
    #[arg(long, value_name = "SLUG")]
    pub project: Option<String>,

    /// Validity window (default `1h`; integer ms or humantime like `30s`, `15m`, `1h`, `24h`, `7d`).
    #[arg(long, value_name = "DURATION")]
    pub ttl: Option<String>,

    /// Write the signed join certificate JSON atomically (`0600`) to this path.
    #[arg(long, value_name = "PATH")]
    pub out: Option<PathBuf>,

    /// Emit exact JSON response from `mesh.cert.issue`.
    #[arg(long)]
    pub json: bool,
}

#[derive(Debug, Args)]
#[command(group(
    ArgGroup::new("cert_input")
        .required(true)
        .multiple(false)
        .args(["cert", "cert_file"])
))]
pub struct BusCertVerifyArgs {
    /// Inline signed join certificate JSON.
    #[arg(long, value_name = "JSON")]
    pub cert: Option<String>,

    /// Read signed join certificate JSON from a file path (or `-` for stdin).
    #[arg(long, value_name = "PATH")]
    pub cert_file: Option<String>,

    /// Authenticated transport peer ID that presented this certificate.
    #[arg(long, value_name = "PEER_ID")]
    pub transport_peer: String,

    /// Expected swarm ID (defaults to `$EPSILON_SWARM`).
    #[arg(long, value_name = "ID")]
    pub swarm: Option<String>,

    /// Optional expected project slug claim.
    #[arg(long, value_name = "SLUG")]
    pub project: Option<String>,

    /// Explicit 64-character lowercase hex swarm CA public key (defaults to local swarm CA).
    #[arg(long, value_name = "HEX")]
    pub ca_pubkey: Option<String>,

    /// Emit exact JSON response from `mesh.cert.verify`.
    #[arg(long)]
    pub json: bool,
}

#[derive(Debug, Args)]
pub struct BusRendezvousArgs {
    #[command(subcommand)]
    pub command: BusRendezvousCommands,
}

#[derive(Debug, Subcommand)]
pub enum BusRendezvousCommands {
    /// Sign and publish this daemon's peer discovery announcement (`mesh.rendezvous.announce`).
    Announce(BusRendezvousAnnounceArgs),
    /// Discover active verified peers for a swarm (`mesh.rendezvous.discover`).
    Discover(BusRendezvousDiscoverArgs),
    /// Encrypt and post a zero-knowledge envelope (`mesh.rendezvous.post`).
    Post(BusRendezvousPostArgs),
    /// Fetch and decrypt zero-knowledge envelopes (PR-02 diagnostic subcommand; daemon sync uses
    /// push/inbound supervisors, `OPP-08`, ADR 0021).
    #[command(alias = "fetch")]
    Poll(BusRendezvousPollArgs),
}

#[derive(Debug, Args)]
pub struct BusRendezvousAnnounceArgs {
    /// Rendezvous server base URL (e.g. `http://127.0.0.1:8080` or `https://...`).
    #[arg(long, value_name = "URL")]
    pub url: String,

    /// Target swarm ID (defaults to `$EPSILON_SWARM`).
    #[arg(long, value_name = "ID")]
    pub swarm: Option<String>,

    /// Optional public relay URL hint for peer connectivity.
    #[arg(long, value_name = "URL")]
    pub relay_url: Option<String>,

    /// Direct socket address hint (repeatable).
    #[arg(long = "direct-addr", value_name = "ADDR")]
    pub direct_addrs: Vec<String>,

    /// Announcement TTL (optional; integer ms or humantime, defaults to daemon 15m).
    #[arg(long, value_name = "DURATION")]
    pub ttl: Option<String>,

    /// Emit exact JSON response from `mesh.rendezvous.announce`.
    #[arg(long)]
    pub json: bool,
}

#[derive(Debug, Args)]
pub struct BusRendezvousDiscoverArgs {
    /// Rendezvous server base URL.
    #[arg(long, value_name = "URL")]
    pub url: String,

    /// Target swarm ID (defaults to `$EPSILON_SWARM`).
    #[arg(long, value_name = "ID")]
    pub swarm: Option<String>,

    /// Emit exact JSON response from `mesh.rendezvous.discover`.
    #[arg(long)]
    pub json: bool,
}

#[derive(Args)]
#[command(
    group(
        ArgGroup::new("key_input")
            .required(true)
            .multiple(false)
            .args(["key_hex", "key_file", "key_env"])
    ),
    group(
        ArgGroup::new("payload_input")
            .required(true)
            .multiple(false)
            .args(["text", "payload_b64", "file"])
    )
)]
pub struct BusRendezvousPostArgs {
    /// Rendezvous server base URL.
    #[arg(long, value_name = "URL")]
    pub url: String,

    /// Target swarm ID (defaults to `$EPSILON_SWARM`).
    #[arg(long, value_name = "ID")]
    pub swarm: Option<String>,

    /// Symmetric 32-byte swarm key as 64 lowercase hex characters.
    #[arg(long, value_name = "HEX")]
    pub key_hex: Option<String>,

    /// Read symmetric swarm key from file path (or `-` for stdin).
    #[arg(long, value_name = "PATH")]
    pub key_file: Option<String>,

    /// Read symmetric swarm key from the named environment variable.
    #[arg(long, value_name = "VAR")]
    pub key_env: Option<String>,

    /// UTF-8 plaintext message to encrypt and post.
    #[arg(long, value_name = "TEXT")]
    pub text: Option<String>,

    /// Base64-encoded plaintext payload to encrypt and post.
    #[arg(long, value_name = "B64")]
    pub payload_b64: Option<String>,

    /// Read raw plaintext payload bytes from file path (or `-` for stdin).
    #[arg(long, value_name = "PATH")]
    pub file: Option<String>,

    /// Emit exact JSON response from `mesh.rendezvous.post`.
    #[arg(long)]
    pub json: bool,
}

impl fmt::Debug for BusRendezvousPostArgs {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("BusRendezvousPostArgs")
            .field("url", &self.url)
            .field("swarm", &self.swarm)
            .field("key_hex", &self.key_hex.as_ref().map(|_| "<redacted>"))
            .field("key_file", &self.key_file)
            .field("key_env", &self.key_env)
            .field("text", &self.text.as_ref().map(|_| "<redacted>"))
            .field(
                "payload_b64",
                &self.payload_b64.as_ref().map(|_| "<redacted>"),
            )
            .field("file", &self.file)
            .field("json", &self.json)
            .finish()
    }
}

impl Drop for BusRendezvousPostArgs {
    fn drop(&mut self) {
        if let Some(ref mut s) = self.key_hex {
            zeroize_string(s);
        }
        if let Some(ref mut s) = self.text {
            zeroize_string(s);
        }
        if let Some(ref mut s) = self.payload_b64 {
            zeroize_string(s);
        }
    }
}

#[derive(Args)]
#[command(group(
    ArgGroup::new("key_input")
        .required(true)
        .multiple(false)
        .args(["key_hex", "key_file", "key_env"])
))]
pub struct BusRendezvousPollArgs {
    /// Rendezvous server base URL.
    #[arg(long, value_name = "URL")]
    pub url: String,

    /// Target swarm ID (defaults to `$EPSILON_SWARM`).
    #[arg(long, value_name = "ID")]
    pub swarm: Option<String>,

    /// Symmetric 32-byte swarm key as 64 lowercase hex characters.
    #[arg(long, value_name = "HEX")]
    pub key_hex: Option<String>,

    /// Read symmetric swarm key from file path (or `-` for stdin).
    #[arg(long, value_name = "PATH")]
    pub key_file: Option<String>,

    /// Read symmetric swarm key from the named environment variable.
    #[arg(long, value_name = "VAR")]
    pub key_env: Option<String>,

    /// Only return envelopes with sequence number strictly greater than this value.
    #[arg(long, value_name = "N")]
    pub after_seq: Option<u64>,

    /// Print base64 payloads instead of decoded UTF-8 text in human output mode.
    #[arg(long)]
    pub raw: bool,

    /// Emit exact JSON response from `mesh.rendezvous.poll`.
    #[arg(long)]
    pub json: bool,
}

impl fmt::Debug for BusRendezvousPollArgs {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("BusRendezvousPollArgs")
            .field("url", &self.url)
            .field("swarm", &self.swarm)
            .field("key_hex", &self.key_hex.as_ref().map(|_| "<redacted>"))
            .field("key_file", &self.key_file)
            .field("key_env", &self.key_env)
            .field("after_seq", &self.after_seq)
            .field("raw", &self.raw)
            .field("json", &self.json)
            .finish()
    }
}

impl Drop for BusRendezvousPollArgs {
    fn drop(&mut self) {
        if let Some(ref mut s) = self.key_hex {
            zeroize_string(s);
        }
    }
}

#[derive(Debug, Args)]
pub struct BusServeRendezvousArgs {
    /// Socket address to bind (defaults to safe loopback ephemeral `127.0.0.1:0`).
    #[arg(long, value_name = "SOCKET_ADDR")]
    pub bind: Option<SocketAddr>,

    /// Maximum number of distinct swarm buckets tracked simultaneously.
    #[arg(long, value_name = "N")]
    pub max_swarms: Option<usize>,

    /// Maximum active peer announcements retained per swarm.
    #[arg(long, value_name = "N")]
    pub max_peers_per_swarm: Option<usize>,

    /// Maximum sequenced encrypted envelopes retained per swarm FIFO ring.
    #[arg(long, value_name = "N")]
    pub max_envelopes_per_swarm: Option<usize>,

    /// Maximum concurrent TCP connections served simultaneously.
    #[arg(long, value_name = "N")]
    pub max_concurrent_connections: Option<usize>,

    /// Emit single-line JSON readiness metadata (`{"addr": "...", "base_url": "..."}`).
    #[arg(long)]
    pub json: bool,
}

// -----------------------------------------------------------------------------
// Typed RPC Response Decoding Structs
// -----------------------------------------------------------------------------

#[derive(Debug, Deserialize)]
struct BusIdResponse {
    peer_id: String,
    public_key_hex: String,
    key_path: String,
}

#[derive(Debug, Deserialize)]
struct BusCertIssueResponse {
    cert: SignedJoinCert,
    ca_public_key_hex: String,
}

#[derive(Debug, Deserialize)]
struct BusCertVerifyResponse {
    valid: bool,
    role: PeerRole,
    expires_at_ms: u64,
}

#[derive(Debug, Deserialize)]
struct BusRendezvousAnnounceResponse {
    ok: bool,
    swarm_id_hash: String,
    announcement: PeerAnnouncement,
}

#[derive(Debug, Deserialize)]
struct BusRendezvousDiscoverResponse {
    peers: Vec<PeerAnnouncement>,
}

#[derive(Debug, Deserialize)]
struct BusRendezvousPostResponse {
    seq: u64,
}

#[derive(Deserialize)]
struct BusRendezvousPollEnvelope {
    seq: u64,
    sender_peer: String,
    payload_b64: String,
}

impl Drop for BusRendezvousPollEnvelope {
    fn drop(&mut self) {
        zeroize_string(&mut self.payload_b64);
    }
}

#[derive(Deserialize)]
struct BusRendezvousPollResponse {
    envelopes: Vec<BusRendezvousPollEnvelope>,
}

// -----------------------------------------------------------------------------
// Top-Level Dispatcher
// -----------------------------------------------------------------------------

pub async fn run_bus(
    ssh_host: Option<&str>,
    ssh_key: Option<&Path>,
    endpoints: &DaemonEndpoints,
    autostart: bool,
    args: BusArgs,
) -> CliResult<()> {
    match args.command {
        BusCommands::Id(sub) => run_bus_id(ssh_host, ssh_key, endpoints, autostart, sub).await,
        BusCommands::Keygen(sub) => {
            reject_ssh_for_local_command(ssh_host, "bus keygen")?;
            run_bus_keygen(sub)
        }
        BusCommands::Cert(cert) => match cert.command {
            BusCertCommands::Issue(sub) => {
                run_bus_cert_issue(ssh_host, ssh_key, endpoints, autostart, sub).await
            }
            BusCertCommands::Verify(sub) => {
                run_bus_cert_verify(ssh_host, ssh_key, endpoints, autostart, sub).await
            }
        },
        BusCommands::Rendezvous(rv) => match rv.command {
            BusRendezvousCommands::Announce(sub) => {
                run_bus_rendezvous_announce(ssh_host, ssh_key, endpoints, autostart, sub).await
            }
            BusRendezvousCommands::Discover(sub) => {
                run_bus_rendezvous_discover(ssh_host, ssh_key, endpoints, autostart, sub).await
            }
            BusRendezvousCommands::Post(sub) => {
                run_bus_rendezvous_post(ssh_host, ssh_key, endpoints, autostart, sub).await
            }
            BusRendezvousCommands::Poll(sub) => {
                run_bus_rendezvous_poll(ssh_host, ssh_key, endpoints, autostart, sub).await
            }
        },
        BusCommands::ServeRendezvous(sub) => {
            reject_ssh_for_local_command(ssh_host, "bus serve-rendezvous")?;
            run_bus_serve_rendezvous(sub).await
        }
    }
}

// -----------------------------------------------------------------------------
// Subcommand Implementations
// -----------------------------------------------------------------------------

async fn run_bus_id(
    ssh_host: Option<&str>,
    ssh_key: Option<&Path>,
    endpoints: &DaemonEndpoints,
    autostart: bool,
    args: BusIdArgs,
) -> CliResult<()> {
    let conn = connect_rpc(ssh_host, ssh_key, endpoints, autostart).await?;
    let val = conn.client().call("mesh.bus.id", json!({})).await?;
    if args.json {
        return print_json(&val);
    }
    let resp: BusIdResponse = serde_json::from_value(val)?;
    let mut out = io::stdout().lock();
    writeln!(out, "peer_id: {}", resp.peer_id)?;
    writeln!(out, "public_key_hex: {}", resp.public_key_hex)?;
    writeln!(out, "key_path: {}", resp.key_path)?;
    Ok(())
}

fn run_bus_keygen(args: BusKeygenArgs) -> CliResult<()> {
    let key = SwarmKey::try_generate()?;
    let key_hex = encode_lower_hex(key.as_bytes());
    drop(key);

    if let Some(out_path) = args.out {
        let mut file_buf = ZeroizingString(String::with_capacity(key_hex.0.len() + 1));
        file_buf.0.push_str(&key_hex.0);
        file_buf.0.push('\n');
        write_private_file_atomic(&out_path, file_buf.0.as_bytes(), "swarm key")?;
        drop(file_buf);
        drop(key_hex);

        if args.json {
            let payload = json!({
                "key_path": out_path.to_string_lossy(),
            });
            print_json(&payload)?;
        } else {
            let mut out = io::stdout().lock();
            writeln!(out, "wrote key to {}", out_path.display())?;
        }
        return Ok(());
    }

    let mut out = io::stdout().lock();
    if args.json {
        let mut line = ZeroizingString(String::with_capacity(key_hex.0.len() + 16));
        line.0.push_str("{\"key_hex\":\"");
        line.0.push_str(&key_hex.0);
        line.0.push_str("\"}\n");
        out.write_all(line.0.as_bytes())?;
        out.flush()?;
    } else {
        let mut line = ZeroizingString(String::with_capacity(key_hex.0.len() + 1));
        line.0.push_str(&key_hex.0);
        line.0.push('\n');
        out.write_all(line.0.as_bytes())?;
        out.flush()?;
    }
    Ok(())
}

async fn run_bus_cert_issue(
    ssh_host: Option<&str>,
    ssh_key: Option<&Path>,
    endpoints: &DaemonEndpoints,
    autostart: bool,
    args: BusCertIssueArgs,
) -> CliResult<()> {
    let swarm_id = resolve_swarm_id(args.swarm)?;
    let peer_id = PeerId::parse(args.peer).map_err(CliError::Usage)?;
    let project = match args.project {
        Some(raw) => Some(ProjectSlug::parse(raw).map_err(CliError::Usage)?),
        None => None,
    };
    let ttl_ms = match args.ttl {
        Some(ref raw) => parse_duration_ms(raw)?,
        None => DEFAULT_JOIN_CERT_TTL_MS,
    };
    if ttl_ms == 0 || ttl_ms > MAX_JOIN_CERT_TTL_MS {
        return Err(CliError::Usage(format!(
            "`--ttl` must be in 1ms..={MAX_JOIN_CERT_TTL_MS}ms (7d), got {ttl_ms}ms"
        )));
    }
    if let Some(ref out_path) = args.out {
        validate_private_output_target(out_path, "join cert")?;
    }

    let role: PeerRole = args.role.into();
    let mut params = Map::new();
    params.insert("swarm_id".to_owned(), json!(swarm_id));
    params.insert("peer_id".to_owned(), json!(peer_id));
    params.insert("role".to_owned(), json!(role));
    params.insert("ttl_ms".to_owned(), json!(ttl_ms));
    if let Some(proj) = project {
        params.insert("project".to_owned(), json!(proj));
    }

    let conn = connect_rpc(ssh_host, ssh_key, endpoints, autostart).await?;
    let val = conn
        .client()
        .call("mesh.cert.issue", Value::Object(params))
        .await?;
    let resp: BusCertIssueResponse = serde_json::from_value(val.clone())?;

    if let Some(ref out_path) = args.out {
        let mut cert_json = serde_json::to_string_pretty(&resp.cert)?;
        cert_json.push('\n');
        write_private_file_atomic(out_path, cert_json.as_bytes(), "join cert")?;
    }

    if args.json {
        return print_json(&val);
    }

    let mut out = io::stdout().lock();
    writeln!(out, "cert_id: {}", resp.cert.claims.cert_id)?;
    writeln!(out, "swarm_id: {}", resp.cert.claims.swarm_id)?;
    if let Some(ref proj) = resp.cert.claims.project {
        writeln!(out, "project: {proj}")?;
    }
    writeln!(out, "peer_id: {}", resp.cert.claims.peer_id)?;
    writeln!(out, "role: {}", role_str(resp.cert.claims.role))?;
    writeln!(out, "expires_at_ms: {}", resp.cert.claims.expires_at_ms)?;
    writeln!(out, "ca_public_key_hex: {}", resp.ca_public_key_hex)?;
    if let Some(ref out_path) = args.out {
        writeln!(out, "wrote cert to {}", out_path.display())?;
    } else {
        writeln!(out, "{}", serde_json::to_string_pretty(&resp.cert)?)?;
    }
    Ok(())
}

async fn run_bus_cert_verify(
    ssh_host: Option<&str>,
    ssh_key: Option<&Path>,
    endpoints: &DaemonEndpoints,
    autostart: bool,
    args: BusCertVerifyArgs,
) -> CliResult<()> {
    let swarm_id = resolve_swarm_id(args.swarm)?;
    let transport_peer = PeerId::parse(args.transport_peer).map_err(CliError::Usage)?;
    let project = match args.project {
        Some(raw) => Some(ProjectSlug::parse(raw).map_err(CliError::Usage)?),
        None => None,
    };
    if let Some(ref ca_pk) = args.ca_pubkey
        && !is_strict_64_lower_hex(ca_pk)
    {
        return Err(CliError::Usage(
            "invalid `--ca-pubkey`: expected exactly 64 lowercase hex characters".to_owned(),
        ));
    }

    let cert_bytes = match (args.cert, args.cert_file) {
        (Some(inline), None) => {
            if inline.len() > MAX_CERT_INPUT_BYTES {
                return Err(CliError::Usage(format!(
                    "`--cert` exceeds maximum allowed size of {MAX_CERT_INPUT_BYTES} bytes"
                )));
            }
            ZeroizingBytes(inline.into_bytes())
        }
        (None, Some(path)) => {
            if path == "-" {
                read_stdin_bounded(MAX_CERT_INPUT_BYTES, "join cert")?
            } else {
                read_regular_file_bounded(Path::new(&path), MAX_CERT_INPUT_BYTES, "join cert")?
            }
        }
        _ => {
            return Err(CliError::Usage(
                "specify exactly one of `--cert <JSON>` or `--cert-file <PATH|->`".to_owned(),
            ));
        }
    };

    let cert_str = std::str::from_utf8(&cert_bytes.0)
        .map_err(|_| CliError::Usage("join cert input is not valid UTF-8".to_owned()))?;
    let cert: SignedJoinCert = serde_json::from_str(cert_str)
        .map_err(|err| CliError::Usage(format!("invalid SignedJoinCert JSON: {err}")))?;
    drop(cert_bytes);

    let mut params = Map::new();
    params.insert("cert".to_owned(), serde_json::to_value(&cert)?);
    params.insert("transport_peer_id".to_owned(), json!(transport_peer));
    params.insert("swarm_id".to_owned(), json!(swarm_id));
    if let Some(proj) = project {
        params.insert("project".to_owned(), json!(proj));
    }
    if let Some(ca_pk) = args.ca_pubkey {
        params.insert("ca_public_key_hex".to_owned(), json!(ca_pk));
    }

    let conn = connect_rpc(ssh_host, ssh_key, endpoints, autostart).await?;
    let val = conn
        .client()
        .call("mesh.cert.verify", Value::Object(params))
        .await?;
    let resp: BusCertVerifyResponse = serde_json::from_value(val.clone())?;
    if !resp.valid {
        return Err(CliError::Usage(
            "join certificate verification returned valid=false".to_owned(),
        ));
    }

    if args.json {
        return print_json(&val);
    }

    let mut out = io::stdout().lock();
    writeln!(
        out,
        "valid={} role={} expires_at_ms={}",
        resp.valid,
        role_str(resp.role),
        resp.expires_at_ms
    )?;
    Ok(())
}

async fn run_bus_rendezvous_announce(
    ssh_host: Option<&str>,
    ssh_key: Option<&Path>,
    endpoints: &DaemonEndpoints,
    autostart: bool,
    args: BusRendezvousAnnounceArgs,
) -> CliResult<()> {
    let swarm_id = resolve_swarm_id(args.swarm)?;
    let ttl_ms = match args.ttl {
        Some(ref raw) => {
            let ms = parse_duration_ms(raw)?;
            if ms == 0 || ms > MAX_PEER_ANNOUNCEMENT_TTL_MS {
                return Err(CliError::Usage(format!(
                    "`--ttl` must be in 1ms..={MAX_PEER_ANNOUNCEMENT_TTL_MS}ms (24h), got {ms}ms"
                )));
            }
            Some(ms)
        }
        None => None,
    };

    let mut params = Map::new();
    params.insert("url".to_owned(), json!(args.url));
    params.insert("swarm_id".to_owned(), json!(swarm_id));
    if let Some(relay) = args.relay_url {
        params.insert("relay_url".to_owned(), json!(relay));
    }
    if !args.direct_addrs.is_empty() {
        params.insert("direct_addrs".to_owned(), json!(args.direct_addrs));
    }
    if let Some(ms) = ttl_ms {
        params.insert("ttl_ms".to_owned(), json!(ms));
    }

    let conn = connect_rpc(ssh_host, ssh_key, endpoints, autostart).await?;
    let val = conn
        .client()
        .call("mesh.rendezvous.announce", Value::Object(params))
        .await?;
    if args.json {
        return print_json(&val);
    }

    let resp: BusRendezvousAnnounceResponse = serde_json::from_value(val)?;
    if !resp.ok {
        return Err(CliError::Usage(
            "rendezvous announce returned ok=false".to_owned(),
        ));
    }
    let mut out = io::stdout().lock();
    writeln!(
        out,
        "announced peer_id={} swarm_id_hash={} expires_at_ms={}",
        resp.announcement.peer_id, resp.swarm_id_hash, resp.announcement.expires_at_ms
    )?;
    Ok(())
}

async fn run_bus_rendezvous_discover(
    ssh_host: Option<&str>,
    ssh_key: Option<&Path>,
    endpoints: &DaemonEndpoints,
    autostart: bool,
    args: BusRendezvousDiscoverArgs,
) -> CliResult<()> {
    let swarm_id = resolve_swarm_id(args.swarm)?;
    let conn = connect_rpc(ssh_host, ssh_key, endpoints, autostart).await?;
    let val = conn
        .client()
        .call(
            "mesh.rendezvous.discover",
            json!({
                "url": args.url,
                "swarm_id": swarm_id,
            }),
        )
        .await?;
    if args.json {
        return print_json(&val);
    }

    let resp: BusRendezvousDiscoverResponse = serde_json::from_value(val)?;
    let mut out = io::stdout().lock();
    if resp.peers.is_empty() {
        writeln!(out, "(no active peers)")?;
        return Ok(());
    }
    for peer in resp.peers {
        let relay = peer.relay_url.as_deref().unwrap_or("-");
        let direct = if peer.direct_addrs.is_empty() {
            "-".to_owned()
        } else {
            peer.direct_addrs.join(",")
        };
        writeln!(
            out,
            "peer_id={} relay_url={} direct_addrs={} expires_at_ms={}",
            peer.peer_id, relay, direct, peer.expires_at_ms
        )?;
    }
    Ok(())
}

async fn run_bus_rendezvous_post(
    ssh_host: Option<&str>,
    ssh_key: Option<&Path>,
    endpoints: &DaemonEndpoints,
    autostart: bool,
    mut args: BusRendezvousPostArgs,
) -> CliResult<()> {
    let swarm_id = resolve_swarm_id(args.swarm.take())?;
    let url = std::mem::take(&mut args.url);
    let json_mode = args.json;

    // Fail closed if both `--key-file -` and `--file -` attempt to consume stdin.
    if args.key_file.as_deref() == Some("-") && args.file.as_deref() == Some("-") {
        return Err(CliError::Usage(
            "cannot read both `--key-file -` and `--file -` from stdin".to_owned(),
        ));
    }

    let key_hex = load_swarm_key_hex(
        args.key_hex.take(),
        args.key_file.take(),
        args.key_env.take(),
    )?;
    let payload_b64 =
        load_post_payload_b64(args.text.take(), args.payload_b64.take(), args.file.take())?;

    let conn = connect_rpc(ssh_host, ssh_key, endpoints, autostart).await?;
    let mut params = Map::new();
    params.insert("url".to_owned(), Value::String(url));
    params.insert("swarm_id".to_owned(), json!(swarm_id));
    params.insert("key_hex".to_owned(), Value::String(key_hex.0.clone()));
    params.insert(
        "payload_b64".to_owned(),
        Value::String(payload_b64.0.clone()),
    );
    drop(key_hex);
    drop(payload_b64);

    let val = conn
        .client()
        .call("mesh.rendezvous.post", Value::Object(params))
        .await?;
    if json_mode {
        return print_json(&val);
    }

    let resp: BusRendezvousPostResponse = serde_json::from_value(val)?;
    let mut out = io::stdout().lock();
    writeln!(out, "posted envelope seq={}", resp.seq)?;
    Ok(())
}

async fn run_bus_rendezvous_poll(
    ssh_host: Option<&str>,
    ssh_key: Option<&Path>,
    endpoints: &DaemonEndpoints,
    autostart: bool,
    mut args: BusRendezvousPollArgs,
) -> CliResult<()> {
    let swarm_id = resolve_swarm_id(args.swarm.take())?;
    let url = std::mem::take(&mut args.url);
    let after_seq = args.after_seq;
    let raw_mode = args.raw;
    let json_mode = args.json;

    let key_hex = load_swarm_key_hex(
        args.key_hex.take(),
        args.key_file.take(),
        args.key_env.take(),
    )?;

    let conn = connect_rpc(ssh_host, ssh_key, endpoints, autostart).await?;
    let mut params = Map::new();
    params.insert("url".to_owned(), Value::String(url));
    params.insert("swarm_id".to_owned(), json!(swarm_id));
    params.insert("key_hex".to_owned(), Value::String(key_hex.0.clone()));
    if let Some(seq) = after_seq {
        params.insert("after_seq".to_owned(), json!(seq));
    }
    drop(key_hex);

    let val = ZeroizingPollValue(
        conn.client()
            .call("mesh.rendezvous.poll", Value::Object(params))
            .await?,
    );

    if json_mode {
        let mut serialized = ZeroizingString(serde_json::to_string_pretty(&val.0)?);
        serialized.0.push('\n');
        drop(val);
        let mut out = io::stdout().lock();
        out.write_all(serialized.0.as_bytes())?;
        out.flush()?;
        return Ok(());
    }

    let resp = BusRendezvousPollResponse::deserialize(&val.0)?;
    drop(val);
    let mut out = io::stdout().lock();
    if resp.envelopes.is_empty() {
        writeln!(out, "(no envelopes)")?;
        return Ok(());
    }

    for env in &resp.envelopes {
        if raw_mode {
            writeln!(out, "#{} {}: {}", env.seq, env.sender_peer, env.payload_b64)?;
            continue;
        }
        let decoded = ZeroizingBytes(decode_base64(&env.payload_b64).map_err(|_| {
            CliError::Usage("daemon returned invalid base64 in polled envelope".to_owned())
        })?);
        match std::str::from_utf8(&decoded.0) {
            Ok(text) => {
                writeln!(out, "#{} {}: {text}", env.seq, env.sender_peer)?;
            }
            Err(_) => {
                writeln!(
                    out,
                    "#{} {}: base64:{}",
                    env.seq, env.sender_peer, env.payload_b64
                )?;
            }
        }
    }
    out.flush()?;
    Ok(())
}

async fn run_bus_serve_rendezvous(args: BusServeRendezvousArgs) -> CliResult<()> {
    let mut config = RendezvousServerConfig::default();
    if let Some(addr) = args.bind {
        config.bind_addr = addr;
    }
    if let Some(max_swarms) = args.max_swarms {
        config.max_swarms = max_swarms;
    }
    if let Some(max_peers) = args.max_peers_per_swarm {
        config.max_peers_per_swarm = max_peers;
    }
    if let Some(max_envelopes) = args.max_envelopes_per_swarm {
        config.max_envelopes_per_swarm = max_envelopes;
    }
    if let Some(max_conns) = args.max_concurrent_connections {
        config.max_concurrent_connections = max_conns;
    }
    config.validate()?;

    // Install SIGTERM handler BEFORE binding and announcing readiness so a rapid SIGTERM
    // immediately after reading stdout never races with default signal termination.
    #[cfg(unix)]
    let mut sigterm =
        tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()).ok();

    let server = RendezvousServer::bind(config).await?;
    let addr = server.addr();
    let base_url = server.base_url();

    {
        let mut out = io::stdout().lock();
        if args.json {
            let payload = json!({
                "addr": addr.to_string(),
                "base_url": base_url,
            });
            writeln!(out, "{payload}")?;
        } else {
            writeln!(out, "{base_url}")?;
        }
        out.flush()?;
    }

    #[cfg(unix)]
    {
        let ctrl_c = tokio::signal::ctrl_c();
        match sigterm.as_mut() {
            Some(term) => {
                tokio::select! {
                    _ = ctrl_c => {}
                    _ = term.recv() => {}
                }
            }
            None => {
                let _ = ctrl_c.await;
            }
        }
    }
    #[cfg(not(unix))]
    {
        let _ = tokio::signal::ctrl_c().await;
    }

    server.shutdown().await;
    Ok(())
}

// -----------------------------------------------------------------------------
// Secret Hygiene, Input Loading & Atomic File Helpers
// -----------------------------------------------------------------------------

struct ZeroizingBytes(Vec<u8>);

impl fmt::Debug for ZeroizingBytes {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ZeroizingBytes(<redacted>)")
    }
}

impl Drop for ZeroizingBytes {
    fn drop(&mut self) {
        zeroize_bytes(&mut self.0);
        self.0.clear();
    }
}

struct ZeroizingString(String);

impl fmt::Debug for ZeroizingString {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ZeroizingString(<redacted>)")
    }
}

impl Drop for ZeroizingString {
    fn drop(&mut self) {
        zeroize_string(&mut self.0);
    }
}

fn zeroize_bytes(bytes: &mut [u8]) {
    for slot in bytes.iter_mut() {
        // SAFETY: `slot` is a valid, aligned, uniquely borrowed mutable reference to a `u8`.
        unsafe {
            std::ptr::write_volatile(slot, 0u8);
        }
    }
    compiler_fence(Ordering::SeqCst);
}

fn zeroize_string(secret: &mut String) {
    // SAFETY: Writing 0x00 bytes preserves valid UTF-8 across the buffer,
    // and the string is cleared immediately afterwards.
    unsafe {
        zeroize_bytes(secret.as_bytes_mut());
    }
    secret.clear();
}

struct ZeroizingPollValue(Value);

impl Drop for ZeroizingPollValue {
    fn drop(&mut self) {
        zeroize_poll_response_value(&mut self.0);
    }
}

fn zeroize_poll_response_value(val: &mut Value) {
    if let Some(envelopes) = val.get_mut("envelopes").and_then(Value::as_array_mut) {
        for item in envelopes {
            if let Some(Value::String(payload)) = item.get_mut("payload_b64") {
                zeroize_string(payload);
            }
        }
    }
}

fn encode_lower_hex(bytes: &[u8]) -> ZeroizingString {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    ZeroizingString(out)
}

fn is_strict_64_lower_hex(value: &str) -> bool {
    value.len() == CHACHA20_POLY1305_KEY_LEN * 2
        && value
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

fn strip_trailing_crlf_in_place(s: &mut String) {
    if s.ends_with('\n') {
        s.pop();
    }
    if s.ends_with('\r') {
        s.pop();
    }
}

fn load_swarm_key_hex(
    key_hex: Option<String>,
    key_file: Option<String>,
    key_env: Option<String>,
) -> CliResult<ZeroizingString> {
    let mut secret = match (key_hex, key_file, key_env) {
        (Some(raw), None, None) => ZeroizingString(raw),
        (None, Some(path), None) => {
            let bytes = if path == "-" {
                read_stdin_bounded(MAX_KEY_FILE_BYTES, "swarm key")?
            } else {
                read_regular_file_bounded(Path::new(&path), MAX_KEY_FILE_BYTES, "swarm key")?
            };
            let text = std::str::from_utf8(&bytes.0)
                .map_err(|_| CliError::Usage("swarm key file contains non-UTF-8 bytes".to_owned()))?
                .to_owned();
            let mut s = ZeroizingString(text);
            strip_trailing_crlf_in_place(&mut s.0);
            s
        }
        (None, None, Some(var)) => {
            if var.trim().is_empty() {
                return Err(CliError::Usage(
                    "`--key-env` variable name must not be empty".to_owned(),
                ));
            }
            let raw = std::env::var(&var).map_err(|_| {
                CliError::Usage(format!(
                    "environment variable `{var}` referenced by `--key-env` is unset or not valid UTF-8"
                ))
            })?;
            let mut s = ZeroizingString(raw);
            strip_trailing_crlf_in_place(&mut s.0);
            s
        }
        _ => {
            return Err(CliError::Usage(
                "specify exactly one of `--key-hex <HEX>`, `--key-file <PATH|->`, or `--key-env <VAR>`"
                    .to_owned(),
            ));
        }
    };

    if !is_strict_64_lower_hex(&secret.0) {
        zeroize_string(&mut secret.0);
        return Err(CliError::Usage(
            "invalid swarm key: expected exactly 64 lowercase hexadecimal characters (32-byte key)"
                .to_owned(),
        ));
    }
    Ok(secret)
}

fn load_post_payload_b64(
    text: Option<String>,
    payload_b64: Option<String>,
    file: Option<String>,
) -> CliResult<ZeroizingString> {
    match (text, payload_b64, file) {
        (Some(msg), None, None) => {
            let plain = ZeroizingBytes(msg.into_bytes());
            if plain.0.len() > MAX_ENVELOPE_PLAINTEXT_BYTES {
                return Err(CliError::Usage(format!(
                    "payload ({} bytes) exceeds maximum allowed plaintext size ({MAX_ENVELOPE_PLAINTEXT_BYTES} bytes)",
                    plain.0.len()
                )));
            }
            Ok(ZeroizingString(encode_base64(&plain.0)))
        }
        (None, Some(b64), None) => {
            let b64 = ZeroizingString(b64);
            if b64.0.len() > MAX_RENDEZVOUS_BODY_BYTES {
                return Err(CliError::Usage(format!(
                    "`--payload-b64` ({} bytes) exceeds maximum allowed envelope budget ({MAX_RENDEZVOUS_BODY_BYTES} bytes)",
                    b64.0.len()
                )));
            }
            let decoded = ZeroizingBytes(decode_base64(&b64.0).map_err(|_| {
                CliError::Usage("invalid `--payload-b64`: malformed base64 data".to_owned())
            })?);
            if decoded.0.len() > MAX_ENVELOPE_PLAINTEXT_BYTES {
                return Err(CliError::Usage(format!(
                    "decoded `--payload-b64` ({} bytes) exceeds maximum allowed plaintext size ({MAX_ENVELOPE_PLAINTEXT_BYTES} bytes)",
                    decoded.0.len()
                )));
            }
            Ok(b64)
        }
        (None, None, Some(path)) => {
            let plain = if path == "-" {
                read_stdin_bounded(MAX_ENVELOPE_PLAINTEXT_BYTES, "payload")?
            } else {
                read_regular_file_bounded(
                    Path::new(&path),
                    MAX_ENVELOPE_PLAINTEXT_BYTES,
                    "payload",
                )?
            };
            Ok(ZeroizingString(encode_base64(&plain.0)))
        }
        _ => Err(CliError::Usage(
            "specify exactly one of `--text <TEXT>`, `--payload-b64 <B64>`, or `--file <PATH|->`"
                .to_owned(),
        )),
    }
}

fn read_regular_file_bounded(
    path: &Path,
    max_bytes: usize,
    label: &str,
) -> CliResult<ZeroizingBytes> {
    #[cfg(unix)]
    let file = {
        use std::os::unix::fs::OpenOptionsExt;
        OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
            .open(path)
    };
    #[cfg(not(unix))]
    let file = OpenOptions::new().read(true).open(path);

    let file = match file {
        Ok(f) => f,
        Err(err) => {
            #[cfg(unix)]
            if err.raw_os_error() == Some(libc::ELOOP) {
                return Err(CliError::Usage(format!(
                    "refusing to read {label} through symlink '{}'",
                    path.display()
                )));
            }
            return Err(CliError::Io(io::Error::new(
                err.kind(),
                format!("failed to open {label} file '{}': {err}", path.display()),
            )));
        }
    };

    let meta = file.metadata()?;
    if !meta.is_file() {
        return Err(CliError::Usage(format!(
            "refusing to read {label} from non-regular file '{}'",
            path.display()
        )));
    }
    if meta.len() > max_bytes as u64 {
        return Err(CliError::Usage(format!(
            "{label} file '{}' ({} bytes) exceeds maximum allowed size ({max_bytes} bytes)",
            path.display(),
            meta.len()
        )));
    }

    let mut buf = ZeroizingBytes(Vec::with_capacity((meta.len() as usize).min(max_bytes)));
    let mut limited = file.take((max_bytes as u64).saturating_add(1));
    limited.read_to_end(&mut buf.0)?;
    if buf.0.len() > max_bytes {
        return Err(CliError::Usage(format!(
            "{label} file '{}' exceeds maximum allowed size ({max_bytes} bytes)",
            path.display()
        )));
    }
    Ok(buf)
}

fn read_stdin_bounded(max_bytes: usize, label: &str) -> CliResult<ZeroizingBytes> {
    let stdin = io::stdin();
    let mut limited = stdin.lock().take((max_bytes as u64).saturating_add(1));
    let mut buf = ZeroizingBytes(Vec::new());
    limited.read_to_end(&mut buf.0)?;
    if buf.0.len() > max_bytes {
        return Err(CliError::Usage(format!(
            "{label} from stdin exceeds maximum allowed size ({max_bytes} bytes)"
        )));
    }
    Ok(buf)
}

fn validate_private_output_target(path: &Path, label: &str) -> CliResult<PathBuf> {
    if path.as_os_str().is_empty() {
        return Err(CliError::Usage(format!(
            "{label} output path must not be empty"
        )));
    }
    let Some(file_name) = path.file_name() else {
        return Err(CliError::Usage(format!(
            "{label} output path '{}' has no valid file name",
            path.display()
        )));
    };
    if file_name == "." || file_name == ".." {
        return Err(CliError::Usage(format!(
            "{label} output path '{}' is not a valid file path",
            path.display()
        )));
    }

    let parent = path.parent().unwrap_or_else(|| Path::new(""));
    let dir = if parent.as_os_str().is_empty() {
        Path::new(".")
    } else {
        parent
    };

    // Inspect nearest existing ancestor so creating nested subdirectories never traverses a symlink.
    let mut probe = dir;
    loop {
        match fs::symlink_metadata(probe) {
            Ok(meta) => {
                if meta.file_type().is_symlink() {
                    return Err(CliError::Usage(format!(
                        "refusing to write {label} inside symlink directory '{}'",
                        probe.display()
                    )));
                }
                if !meta.is_dir() {
                    return Err(CliError::Usage(format!(
                        "{label} parent path '{}' is not a directory",
                        probe.display()
                    )));
                }
                break;
            }
            Err(err) if err.kind() == ErrorKind::NotFound => match probe.parent() {
                Some(p) if !p.as_os_str().is_empty() => probe = p,
                _ => break,
            },
            Err(err) => return Err(CliError::Io(err)),
        }
    }

    match fs::symlink_metadata(path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                return Err(CliError::Usage(format!(
                    "refusing to write {label} through symlink '{}'",
                    path.display()
                )));
            }
            if meta.is_dir() {
                return Err(CliError::Usage(format!(
                    "refusing to write {label} to directory '{}'",
                    path.display()
                )));
            }
            if !meta.is_file() {
                return Err(CliError::Usage(format!(
                    "refusing to write {label} to non-regular file '{}'",
                    path.display()
                )));
            }
        }
        Err(err) if err.kind() == ErrorKind::NotFound => {}
        Err(err) => return Err(CliError::Io(err)),
    }

    Ok(dir.to_path_buf())
}

fn ensure_private_parent_dir(dir: &Path, label: &str) -> CliResult<()> {
    let mut to_create = Vec::new();
    let mut cur = dir;
    loop {
        match fs::symlink_metadata(cur) {
            Ok(meta) => {
                if meta.file_type().is_symlink() {
                    return Err(CliError::Usage(format!(
                        "refusing to write {label} inside symlink directory '{}'",
                        cur.display()
                    )));
                }
                if !meta.is_dir() {
                    return Err(CliError::Usage(format!(
                        "{label} parent path '{}' is not a directory",
                        cur.display()
                    )));
                }
                break;
            }
            Err(err) if err.kind() == ErrorKind::NotFound => {
                to_create.push(cur.to_path_buf());
                match cur.parent() {
                    Some(p) if !p.as_os_str().is_empty() => cur = p,
                    _ => break,
                }
            }
            Err(err) => return Err(CliError::Io(err)),
        }
    }

    for missing in to_create.into_iter().rev() {
        match fs::create_dir(&missing) {
            Ok(()) => {
                #[cfg(unix)]
                {
                    use std::os::unix::fs::PermissionsExt;
                    fs::set_permissions(&missing, fs::Permissions::from_mode(0o700))?;
                }
            }
            Err(err) if err.kind() == ErrorKind::AlreadyExists => {
                let meta = fs::symlink_metadata(&missing)?;
                if meta.file_type().is_symlink() || !meta.is_dir() {
                    return Err(CliError::Usage(format!(
                        "refusing to write {label} inside non-directory or symlink '{}'",
                        missing.display()
                    )));
                }
            }
            Err(err) => return Err(CliError::Io(err)),
        }
    }
    Ok(())
}

fn unique_temp_path(dir: &Path, target: &Path) -> CliResult<PathBuf> {
    let mut rand_bytes = [0u8; 8];
    OsRng
        .try_fill_bytes(&mut rand_bytes)
        .map_err(|err| CliError::Io(io::Error::other(format!("OS CSPRNG failed: {err}"))))?;
    let base = target
        .file_name()
        .and_then(|n| n.to_str())
        .filter(|n| !n.is_empty() && !n.contains('/') && !n.contains('\\'))
        .unwrap_or("bus");
    let suffix = encode_lower_hex(&rand_bytes);
    Ok(dir.join(format!(".{base}.tmp.{}.{}", std::process::id(), suffix.0)))
}

fn write_private_file_atomic(path: &Path, data: &[u8], label: &str) -> CliResult<()> {
    let dir = validate_private_output_target(path, label)?;
    ensure_private_parent_dir(&dir, label)?;

    let tmp_path = unique_temp_path(&dir, path)?;
    let write_res = (|| -> CliResult<()> {
        #[cfg(unix)]
        let mut file = {
            use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
            let f = OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .custom_flags(libc::O_NOFOLLOW)
                .open(&tmp_path)?;
            f.set_permissions(fs::Permissions::from_mode(0o600))?;
            f
        };
        #[cfg(not(unix))]
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&tmp_path)?;

        file.write_all(data)?;
        file.sync_all()?;
        drop(file);

        fs::rename(&tmp_path, path)?;
        Ok(())
    })();

    if write_res.is_err() {
        let _ = fs::remove_file(&tmp_path);
    }
    write_res
}

fn role_str(role: PeerRole) -> &'static str {
    match role {
        PeerRole::Owner => "owner",
        PeerRole::Coordinator => "coordinator",
        PeerRole::Worker => "worker",
        PeerRole::Observer => "observer",
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn strict_64_lower_hex_rejects_uppercase_short_and_non_hex() {
        let valid = "0123456789abcdef".repeat(4);
        assert!(is_strict_64_lower_hex(&valid));
        assert!(!is_strict_64_lower_hex(&valid.to_uppercase()));
        assert!(!is_strict_64_lower_hex(&valid[..63]));
        assert!(!is_strict_64_lower_hex(&format!("{valid}0")));
        assert!(!is_strict_64_lower_hex(&"z".repeat(64)));
    }

    #[test]
    fn load_swarm_key_hex_never_echoes_secret_in_errors() {
        let upper = "AA".repeat(32);
        let err = load_swarm_key_hex(Some(upper.clone()), None, None)
            .expect_err("uppercase key must fail closed");
        let msg = err.to_string();
        assert!(!msg.contains(&upper));
        assert!(!msg.contains("AAAA"));

        let short = "deadbeef1234".to_owned();
        let err2 = load_swarm_key_hex(Some(short.clone()), None, None)
            .expect_err("short key must fail closed");
        assert!(!err2.to_string().contains(&short));
    }

    #[test]
    fn strip_trailing_crlf_handles_lf_crlf_and_rejects_extra_whitespace() {
        let tmp = tempfile::TempDir::new().expect("tempdir");
        let valid = "ab".repeat(32);

        let lf_path = tmp.path().join("lf.key");
        fs::write(&lf_path, format!("{valid}\n")).expect("write lf");
        let loaded = load_swarm_key_hex(None, Some(lf_path.display().to_string()), None)
            .expect("LF key must succeed");
        assert_eq!(loaded.0, valid);

        let crlf_path = tmp.path().join("crlf.key");
        fs::write(&crlf_path, format!("{valid}\r\n")).expect("write crlf");
        let loaded2 = load_swarm_key_hex(None, Some(crlf_path.display().to_string()), None)
            .expect("CRLF key must succeed");
        assert_eq!(loaded2.0, valid);

        let extra_path = tmp.path().join("extra.key");
        fs::write(&extra_path, format!("{valid}\n\n")).expect("write double lf");
        assert!(load_swarm_key_hex(None, Some(extra_path.display().to_string()), None).is_err());
    }

    #[test]
    fn debug_redacts_secrets_in_args_and_buffers() {
        let post = BusRendezvousPostArgs {
            url: "http://127.0.0.1:8080".to_owned(),
            swarm: Some("alpha".to_owned()),
            key_hex: Some("cc".repeat(32)),
            key_file: None,
            key_env: None,
            text: Some("super-secret-plaintext".to_owned()),
            payload_b64: Some("c2VjcmV0".to_owned()),
            file: None,
            json: false,
        };
        let post_dbg = format!("{post:?}");
        assert!(post_dbg.contains("<redacted>"));
        assert!(!post_dbg.contains(&"cc".repeat(8)));
        assert!(!post_dbg.contains("super-secret-plaintext"));
        assert!(!post_dbg.contains("c2VjcmV0"));

        let poll = BusRendezvousPollArgs {
            url: "http://127.0.0.1:8080".to_owned(),
            swarm: Some("alpha".to_owned()),
            key_hex: Some("dd".repeat(32)),
            key_file: None,
            key_env: None,
            after_seq: Some(7),
            raw: false,
            json: true,
        };
        let poll_dbg = format!("{poll:?}");
        assert!(poll_dbg.contains("<redacted>"));
        assert!(!poll_dbg.contains(&"dd".repeat(8)));

        let zs = ZeroizingString("secret-token".to_owned());
        assert!(!format!("{zs:?}").contains("secret-token"));
        let zb = ZeroizingBytes(b"secret-bytes".to_vec());
        assert!(!format!("{zb:?}").contains("secret-bytes"));
    }

    #[cfg(unix)]
    #[test]
    fn private_file_write_sets_0600_and_rejects_symlinks() {
        use std::os::unix::fs::{PermissionsExt, symlink};

        let tmp = tempfile::TempDir::new().expect("tempdir");
        let target = tmp.path().join("swarm.key");
        write_private_file_atomic(&target, b"0123456789abcdef\n", "swarm key")
            .expect("write atomic key");
        let mode = fs::metadata(&target).expect("meta").permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);

        let real_dst = tmp.path().join("real.txt");
        fs::write(&real_dst, b"untouched").expect("write real");
        let link = tmp.path().join("link.key");
        symlink(&real_dst, &link).expect("create symlink");

        let err = write_private_file_atomic(&link, b"overwrite", "swarm key")
            .expect_err("symlink write must fail closed");
        assert!(err.to_string().contains("symlink"));
        assert_eq!(fs::read(&real_dst).expect("read real"), b"untouched");

        // Nested subdir under a symlinked ancestor directory must also fail closed.
        let outside_dir = tmp.path().join("outside");
        fs::create_dir(&outside_dir).expect("create outside");
        let sym_dir = tmp.path().join("sym_dir");
        symlink(&outside_dir, &sym_dir).expect("create symlink dir");
        let nested_under_sym = sym_dir.join("sub").join("nested.key");
        let sym_dir_err = write_private_file_atomic(&nested_under_sym, b"secret", "swarm key")
            .expect_err("nested write through symlink ancestor must fail closed");
        assert!(sym_dir_err.to_string().contains("symlink"));
        assert!(!outside_dir.join("sub").exists());

        // Real nested directories created with 0700 permissions.
        let nested_ok = tmp.path().join("priv_a").join("priv_b").join("ok.key");
        write_private_file_atomic(&nested_ok, b"ok\n", "swarm key").expect("write nested ok");
        assert_eq!(
            fs::metadata(tmp.path().join("priv_a"))
                .expect("meta a")
                .permissions()
                .mode()
                & 0o777,
            0o700
        );
        assert_eq!(
            fs::metadata(tmp.path().join("priv_a").join("priv_b"))
                .expect("meta b")
                .permissions()
                .mode()
                & 0o777,
            0o700
        );
    }

    #[cfg(unix)]
    #[test]
    fn bounded_regular_file_read_rejects_symlink_fifo_and_oversized() {
        use std::ffi::CString;
        use std::os::unix::ffi::OsStrExt;
        use std::os::unix::fs::symlink;
        use std::sync::mpsc;
        use std::time::Duration;

        let tmp = tempfile::TempDir::new().expect("tempdir");

        // Oversized
        let big = tmp.path().join("big.key");
        fs::write(&big, vec![b'a'; MAX_KEY_FILE_BYTES + 1]).expect("write big");
        assert!(read_regular_file_bounded(&big, MAX_KEY_FILE_BYTES, "swarm key").is_err());

        // Symlink
        let ok_file = tmp.path().join("ok.key");
        fs::write(&ok_file, b"abcd").expect("write ok");
        let link = tmp.path().join("link.key");
        symlink(&ok_file, &link).expect("create symlink");
        let link_err = read_regular_file_bounded(&link, MAX_KEY_FILE_BYTES, "swarm key")
            .expect_err("symlink read must fail closed");
        assert!(link_err.to_string().contains("symlink"));

        // FIFO must fail closed immediately without blocking
        let fifo = tmp.path().join("key.fifo");
        let c_fifo = CString::new(fifo.as_os_str().as_bytes()).expect("cstring");
        // SAFETY: `c_fifo` is a valid NUL-terminated path.
        assert_eq!(unsafe { libc::mkfifo(c_fifo.as_ptr(), 0o600) }, 0);

        let fifo_clone = fifo.clone();
        let (tx, rx) = mpsc::channel();
        let handle = std::thread::spawn(move || {
            let res = read_regular_file_bounded(&fifo_clone, MAX_KEY_FILE_BYTES, "swarm key");
            let _ = tx.send(res);
        });
        let fifo_res = rx
            .recv_timeout(Duration::from_secs(2))
            .expect("FIFO read hung instead of failing closed via O_NONBLOCK");
        handle.join().expect("thread join");
        let fifo_err = fifo_res.expect_err("FIFO must fail closed");
        assert!(fifo_err.to_string().contains("non-regular"));
    }
}
