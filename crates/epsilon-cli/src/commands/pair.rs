//! Top-level `epsilon pair` umbrella for Personal Mesh pairing (`PR-08`, ADR 0019, ADR 0027).
//!
//! Subcommands:
//! - `epsilon pair web`: un-hijackable local/relay SPAKE2 browser pairing
//! - `epsilon pair ssh <HOST>`: 1-command mutual SSH pairing into your Personal Mesh
//! - `epsilon pair device`: ephemeral v3 QR/URI pairing (or `--offline` v2 credentials fallback)
//! - `epsilon pair join <URI>`: join an existing Personal Mesh via v3 URI (never auto-inits a CA)
//! - `epsilon pair confirm <SESSION_ID>`: confirm a pending web or v3 pairing session with SAS
//! - `epsilon pair cancel <SESSION_ID>`: cancel and burn a pending pairing session
//!
//! Security invariants:
//! - Connects strictly via local `LocalUnix` `daemon.sock` (never over remote `--node`).
//! - Host/initiator flows (`web`, `ssh`, `device`) auto-initialize a Personal Mesh Root CA ONLY
//!   when the local node is completely uninitialized — never overwriting an existing CA or joined
//!   peer. Joiner flows (`join`) NEVER auto-initialize a Root CA.
//! - `epsilon pair web` prints SPAKE2 PIN, `slot_id`, daemon `tunnel_x25519_pubkey_hex`,
//!   `loopback_ws_port`, reachability status, and `#fragment`-only invite URI, and requires
//!   explicit owner confirmation (`[y/N]` or BOTH `--confirm-origin <ORIGIN> --confirm-sas <SAS>`
//!   — NEVER blind `--yes`).
//! - `epsilon pair confirm` NEVER allows blind confirmation without `--sas`.

use std::future::Future;
use std::io::{self, BufRead, IsTerminal, Write};
use std::path::{Path, PathBuf};
use std::time::Duration;

use clap::{Args, Subcommand};
use epsilon_bus::parse_pairing_uri_v3;
use epsilon_daemon::RpcClient;
use epsilon_proto::{DEFAULT_QR_QUIET_ZONE, NodeTrustTier, QrCode, reject_if_pairing_uri_v1};
use serde_json::{Value, json};

use super::{CliError, CliResult, parse_duration_ms, print_json};
use crate::connect::{DaemonEndpoints, connect_local_daemon};
use crate::mesh::{
    MeshPairArgs, MeshTrustTierArg, emit_auto_ca_notice, ensure_local_mesh_ca_initialized,
    run_mesh_pair_offline_v2, run_mesh_pair_ssh, run_mesh_pair_v3_host, run_mesh_pair_v3_join,
};

/// Top-level `epsilon pair` arguments.
#[derive(Debug, Args)]
pub struct PairArgs {
    #[command(subcommand)]
    pub action: PairAction,
}

#[derive(Debug, Subcommand)]
pub enum PairAction {
    /// Start an un-hijackable SPAKE2 web browser pairing session on the local daemon.
    Web(PairWebArgs),
    /// Mutually pair an SSH-reachable remote node into your Personal Mesh in one command.
    Ssh(PairSshArgs),
    /// Start an ephemeral v3 QR/URI pairing session on this host (or `--offline` v2 fallback).
    Device(PairDeviceArgs),
    /// Join an existing Personal Mesh using an `epsilon-pair://v3#...` pairing URI.
    Join(PairJoinArgs),
    /// Confirm a pending web or device pairing session using its 6-digit SAS code.
    Confirm(PairConfirmArgs),
    /// Cancel and burn a pending web or device pairing session.
    Cancel(PairCancelArgs),
}

/// Arguments for `epsilon pair ssh <HOST>`.
#[derive(Debug, Args)]
pub struct PairSshArgs {
    /// Remote SSH host (`host` or `user@host`).
    #[arg(value_name = "HOST")]
    pub host: String,

    /// Explicit SSH username (`-l <USER>`).
    #[arg(long, value_name = "USER")]
    pub user: Option<String>,

    /// Explicit SSH TCP port (`-p <PORT>`, `1..=65535`).
    #[arg(long, value_name = "PORT")]
    pub port: Option<u16>,

    /// Explicit SSH private identity key path (`0600`/`0400`, overrides global `--ssh-key`).
    #[arg(long, value_name = "PATH")]
    pub key: Option<PathBuf>,

    /// Trust tier assigned to the remote peer (default: `dev-server`).
    #[arg(long, value_enum, value_name = "TIER")]
    pub tier: Option<MeshTrustTierArg>,

    /// Human-friendly label for the remote peer (defaults to sanitized host).
    #[arg(long, alias = "alias", value_name = "NAME")]
    pub label: Option<String>,

    /// Opt-in flag allowing a paired `dev-server` to mint depth-2 `ephemeral-vm` certs offline.
    #[arg(long)]
    pub can_enroll_ephemeral: bool,

    /// Project slug(s) permitted for the paired peer (repeatable; required when `--tier ephemeral-vm`).
    #[arg(long = "project", value_name = "SLUG")]
    pub projects: Vec<String>,

    /// Validity window for the issued certificate (default: `30d`, or `24h` for `ephemeral-vm`).
    #[arg(long, value_name = "DURATION")]
    pub ttl: Option<String>,

    /// Skip live mutual mTLS QUIC connectivity verification (`mesh.gateway.proxy`) after pairing.
    #[arg(long)]
    pub no_verify: bool,
}

/// Arguments for `epsilon pair device`.
#[derive(Debug, Args)]
pub struct PairDeviceArgs {
    /// Human-friendly label for the paired device.
    #[arg(long, alias = "alias", value_name = "NAME")]
    pub label: Option<String>,

    /// Trust tier assigned to the paired device (default: `owner-device`).
    #[arg(long, value_enum, value_name = "TIER")]
    pub tier: Option<MeshTrustTierArg>,

    /// Pairing session TTL for online v3 pairing (default: `120s`, max: `300s`), or certificate
    /// TTL when `--offline` is set (default: `30d`).
    #[arg(long, value_name = "DURATION")]
    pub ttl: Option<String>,

    /// Validity window for the issued device certificate in online v3 mode (e.g. `30d`).
    #[arg(long = "cert-ttl", value_name = "DURATION")]
    pub cert_ttl: Option<String>,

    /// Optional HTTP(S) relay URL advertised for online v3 or offline v2 pairing.
    #[arg(long = "relay-url", value_name = "URL")]
    pub relay_url: Option<String>,

    /// Optional Rendezvous `/v2` base URL (used with `--offline` v2 credentials).
    #[arg(long = "rendezvous-url", value_name = "URL")]
    pub rendezvous_url: Option<String>,

    /// Optional 64-lowercase-hex Rendezvous `/v2` key (used with `--offline` v2 credentials).
    #[arg(long = "rendezvous-key", value_name = "HEX")]
    pub rendezvous_key: Option<String>,

    /// Target node's `PeerId` (required when `--offline` is set).
    #[arg(long, value_name = "PEER_ID")]
    pub peer: Option<String>,

    /// Atomically write (`0600`) the `--offline` v2 pairing URI to this path without echoing it.
    #[arg(long, value_name = "PATH")]
    pub out: Option<PathBuf>,

    /// Write a scannable CSP-safe SVG QR code (`0600`) for the pairing URI to this path.
    #[arg(long = "qr-svg", value_name = "PATH")]
    pub qr_svg: Option<PathBuf>,

    /// Project slug(s) permitted for the paired device (repeatable; required for `ephemeral-vm`).
    #[arg(long = "project", value_name = "SLUG")]
    pub projects: Vec<String>,

    /// Opt-in flag allowing a paired `dev-server` to mint depth-2 `ephemeral-vm` certs offline.
    #[arg(long)]
    pub can_enroll_ephemeral: bool,

    /// Suppress terminal UTF-8 QR code output in human mode.
    #[arg(long = "no-qr")]
    pub no_qr: bool,

    /// Offline fallback mode: emit a `#fragment`-only `epsilon-pair://v2#` credentials URI.
    #[arg(long)]
    pub offline: bool,
}

/// Arguments for `epsilon pair join <URI>`.
#[derive(Debug, Args)]
pub struct PairJoinArgs {
    /// Ephemeral v3 pairing URI (`epsilon-pair://v3#...`) emitted by the host node.
    #[arg(value_name = "URI")]
    pub uri: String,

    /// Optional human-readable label for this joining device.
    #[arg(long, alias = "alias", value_name = "NAME")]
    pub label: Option<String>,
}

/// Arguments for `epsilon pair confirm <SESSION_ID>`.
#[derive(Debug, Args)]
pub struct PairConfirmArgs {
    /// Active web or device pairing session ID (`slot_id` / `session_id`).
    #[arg(value_name = "SESSION_ID")]
    pub session_id: String,

    /// Required 6-digit SAS verification code (e.g. `123-456` or `123456`; never blind confirm).
    #[arg(long, value_name = "SAS")]
    pub sas: String,

    /// Optional exact expected browser `Origin` (enforced for web pairing sessions).
    #[arg(long = "expected-origin", value_name = "ORIGIN")]
    pub expected_origin: Option<String>,

    /// Optional human-readable label override for the paired peer.
    #[arg(long, value_name = "LABEL")]
    pub label: Option<String>,
}

/// Arguments for `epsilon pair cancel <SESSION_ID>`.
#[derive(Debug, Args)]
pub struct PairCancelArgs {
    /// Active web or device pairing session ID to cancel and burn.
    #[arg(value_name = "SESSION_ID")]
    pub session_id: String,
}

/// Arguments for `epsilon pair web`.
#[derive(Debug, Args)]
pub struct PairWebArgs {
    /// Optional human-readable label for the paired browser device.
    #[arg(long, value_name = "LABEL")]
    pub label: Option<String>,

    /// Trust tier for the issued certificate (`owner_device`, `dev_server`, `ephemeral_vm`).
    #[arg(long = "trust-tier", value_name = "TIER")]
    pub trust_tier: Option<String>,

    /// Pairing session TTL (e.g. `5m`, `60s`, `300000ms`; default daemon 5m).
    #[arg(long, value_name = "DURATION")]
    pub ttl: Option<String>,

    /// Optional coordinator relay URL embedded in the `#fragment` invite URI.
    #[arg(long = "relay-url", value_name = "URL")]
    pub relay_url: Option<String>,

    /// Optional bare domain (resolved via `/.well-known/epsilon.json`) or explicit `https://`
    /// coordinator URL for universal `/v1/pair` SPAKE2 pairing (ADR 0029).
    #[arg(long = "coord", value_name = "DOMAIN_OR_URL")]
    pub coord: Option<String>,

    /// Also emit a human-typable universal `/v1/pair` SPAKE2 short pair code (`XXX-XXX`) and
    /// prefix-derived `slot_id` alongside the existing QR/URI output (ADR 0029).
    #[arg(long = "short-code")]
    pub short_code: bool,

    /// Optional Hosted PWA origin (`https://...`) for emitting a stock-camera universal
    /// `https://<origin>/#pair=<base64url>` invite QR/URL.
    #[arg(long = "pwa-url", value_name = "ORIGIN")]
    pub pwa_url: Option<String>,

    /// Suppress terminal UTF-8 QR code output in human mode.
    #[arg(long = "no-qr")]
    pub no_qr: bool,

    /// Non-interactive verification: exact expected browser `Origin` (MUST be paired with `--confirm-sas`).
    #[arg(long = "confirm-origin", value_name = "ORIGIN")]
    pub confirm_origin: Option<String>,

    /// Non-interactive verification: exact expected 6-digit SAS (MUST be paired with `--confirm-origin`).
    #[arg(long = "confirm-sas", value_name = "SAS")]
    pub confirm_sas: Option<String>,

    /// Status polling interval in milliseconds (default 250ms).
    #[arg(long = "poll-interval-ms", default_value_t = 250, hide = true)]
    pub poll_interval_ms: u64,
}

fn parse_trust_tier(raw: &str) -> CliResult<NodeTrustTier> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "owner_device" | "owner" => Ok(NodeTrustTier::OwnerDevice),
        "dev_server" | "dev" => Ok(NodeTrustTier::DevServer),
        "ephemeral_vm" | "ephemeral" => Ok(NodeTrustTier::EphemeralVm),
        other => Err(CliError::Usage(format!(
            "invalid --trust-tier '{other}' (expected owner_device, dev_server, or ephemeral_vm)"
        ))),
    }
}

fn validate_sas_arg(raw: &str, flag_name: &str) -> CliResult<String> {
    let mut digits = String::with_capacity(6);
    for ch in raw.chars() {
        if ch.is_ascii_digit() {
            digits.push(ch);
        } else if !matches!(ch, '-' | ' ' | '\t') {
            return Err(CliError::Usage(format!(
                "`{flag_name}` must be a 6-digit verification code (e.g. `123-456` or `123456`)"
            )));
        }
    }
    if digits.len() != 6 {
        return Err(CliError::Usage(format!(
            "`{flag_name}` must contain exactly 6 digits (e.g. `123-456` or `123456`)"
        )));
    }
    Ok(digits)
}

fn canonicalize_sas_digits(raw: &str) -> String {
    raw.chars().filter(|c| c.is_ascii_digit()).collect()
}

pub(super) async fn run_pair_command(
    endpoints: &DaemonEndpoints,
    autostart: bool,
    global_ssh_key: Option<&Path>,
    args: PairArgs,
    json_out: bool,
) -> CliResult<()> {
    match args.action {
        PairAction::Web(web_args) => {
            let stdin = io::stdin();
            let is_tty = stdin.is_terminal();
            // Fail closed BEFORE connecting/autostarting daemon on invalid CLI combinations!
            validate_pair_web_preflight(&web_args, json_out, is_tty)?;
            let client = connect_local_daemon(endpoints, autostart).await?;
            let mut input = stdin.lock();
            let mut stdout = io::stdout();
            let ctrl_c = async {
                let _ = tokio::signal::ctrl_c().await;
            };
            run_pair_web_with_io_and_cancel(
                &client,
                web_args,
                json_out,
                is_tty,
                &mut input,
                &mut stdout,
                ctrl_c,
            )
            .await
        }
        PairAction::Ssh(ssh_args) => {
            run_pair_ssh(endpoints, autostart, global_ssh_key, ssh_args, json_out).await
        }
        PairAction::Device(dev_args) => {
            run_pair_device(endpoints, autostart, dev_args, json_out).await
        }
        PairAction::Join(join_args) => {
            run_pair_join(endpoints, autostart, join_args, json_out).await
        }
        PairAction::Confirm(confirm_args) => {
            run_pair_confirm(endpoints, autostart, confirm_args, json_out).await
        }
        PairAction::Cancel(cancel_args) => {
            run_pair_cancel(endpoints, autostart, cancel_args, json_out).await
        }
    }
}

async fn run_pair_ssh(
    endpoints: &DaemonEndpoints,
    autostart: bool,
    global_ssh_key: Option<&Path>,
    args: PairSshArgs,
    json_out: bool,
) -> CliResult<()> {
    let effective_key = args.key.as_deref().or(global_ssh_key);
    let mesh_args = MeshPairArgs {
        ssh_user: args.user,
        ssh_port: args.port,
        tier: args.tier,
        label: args.label,
        can_enroll_ephemeral: args.can_enroll_ephemeral,
        projects: args.projects,
        ttl: args.ttl,
        no_verify: args.no_verify,
        ..MeshPairArgs::default()
    };
    run_mesh_pair_ssh(
        &args.host,
        effective_key,
        endpoints,
        autostart,
        mesh_args,
        json_out,
    )
    .await
}

async fn run_pair_device(
    endpoints: &DaemonEndpoints,
    autostart: bool,
    args: PairDeviceArgs,
    json_out: bool,
) -> CliResult<()> {
    if !args.offline {
        if args.rendezvous_url.is_some() || args.rendezvous_key.is_some() {
            return Err(CliError::Usage(
                "`--rendezvous-url` and `--rendezvous-key` are only used with `--offline` v2 credentials (for online v3 pairing, pass `--relay-url`)"
                    .to_owned(),
            ));
        }
        if args.peer.is_some() || args.out.is_some() {
            return Err(CliError::Usage(
                "`--peer` and `--out` are only used with `--offline` v2 credentials".to_owned(),
            ));
        }
    } else if args.cert_ttl.is_some() {
        return Err(CliError::Usage(
            "`--cert-ttl` is only used with online v3 pairing (pass `--ttl` with `--offline`)"
                .to_owned(),
        ));
    }

    let mesh_args = if args.offline {
        MeshPairArgs {
            offline: true,
            peer: args.peer,
            label: args.label,
            tier: args.tier,
            ttl: args.ttl,
            relay_url: args.relay_url,
            rendezvous_url: args.rendezvous_url,
            rendezvous_key: args.rendezvous_key,
            out: args.out,
            qr_svg: args.qr_svg,
            projects: args.projects,
            can_enroll_ephemeral: args.can_enroll_ephemeral,
            no_qr: args.no_qr,
            ..MeshPairArgs::default()
        }
    } else {
        MeshPairArgs {
            qr: !args.no_qr,
            no_qr: args.no_qr,
            label: args.label,
            tier: args.tier,
            pair_ttl: args.ttl,
            ttl: args.cert_ttl,
            relay_url: args.relay_url,
            qr_svg: args.qr_svg,
            projects: args.projects,
            can_enroll_ephemeral: args.can_enroll_ephemeral,
            ..MeshPairArgs::default()
        }
    };

    let client = connect_local_daemon(endpoints, autostart).await?;
    if mesh_args.offline {
        run_mesh_pair_offline_v2(&client, &mesh_args, json_out).await
    } else {
        run_mesh_pair_v3_host(&client, &mesh_args, json_out).await
    }
}

async fn run_pair_join(
    endpoints: &DaemonEndpoints,
    autostart: bool,
    args: PairJoinArgs,
    json_out: bool,
) -> CliResult<()> {
    // Validate v3 URI fail-closed BEFORE connecting to the local daemon; NEVER auto-init a CA!
    reject_if_pairing_uri_v1(&args.uri).map_err(CliError::Usage)?;
    parse_pairing_uri_v3(&args.uri).map_err(|err| CliError::Usage(err.to_string()))?;

    let client = connect_local_daemon(endpoints, autostart).await?;
    let mesh_args = MeshPairArgs {
        uri: Some(args.uri),
        label: args.label,
        ..MeshPairArgs::default()
    };
    run_mesh_pair_v3_join(&client, &mesh_args, json_out).await
}

fn validate_pair_confirm_status(
    session_id: &str,
    status: &Value,
    expected_origin: Option<&str>,
) -> CliResult<()> {
    if let Some(origin) = expected_origin
        && origin.trim().is_empty()
    {
        return Err(CliError::Usage(
            "`--expected-origin` must not be empty".to_owned(),
        ));
    }

    if status["mode"].as_str() == Some("web") {
        let state = status["state"].as_str().unwrap_or("<unknown>");
        if state != "awaiting_owner_confirm" {
            return Err(CliError::Mesh(format!(
                "web pairing session '{session_id}' is in state '{state}', expected 'awaiting_owner_confirm'"
            )));
        }
        if let Some(origin) = status["browser_origin"].as_str()
            && expected_origin.is_none()
        {
            return Err(CliError::Usage(format!(
                "web pairing session '{session_id}' is bound to browser Origin '{origin}'; pass `--expected-origin <ORIGIN>` to confirm"
            )));
        }
    } else if expected_origin.is_some() {
        return Err(CliError::Usage(format!(
            "`--expected-origin` is only valid for web pairing sessions (session '{session_id}' is not a web pairing session)"
        )));
    }

    Ok(())
}

async fn run_pair_confirm(
    endpoints: &DaemonEndpoints,
    autostart: bool,
    args: PairConfirmArgs,
    json_out: bool,
) -> CliResult<()> {
    let session_id = args.session_id.trim();
    if session_id.is_empty() {
        return Err(CliError::Usage("`SESSION_ID` must not be empty".to_owned()));
    }
    let canonical_sas = validate_sas_arg(&args.sas, "--sas")?;
    if let Some(ref origin) = args.expected_origin
        && origin.trim().is_empty()
    {
        return Err(CliError::Usage(
            "`--expected-origin` must not be empty".to_owned(),
        ));
    }

    let client = connect_local_daemon(endpoints, autostart).await?;
    let status = client
        .call("mesh.pair.status", json!({ "session_id": session_id }))
        .await
        .map_err(|e| CliError::Mesh(e.to_string()))?;
    validate_pair_confirm_status(session_id, &status, args.expected_origin.as_deref())?;

    let mut payload = serde_json::Map::new();
    payload.insert(
        "session_id".to_owned(),
        Value::String(session_id.to_owned()),
    );
    payload.insert("confirm".to_owned(), Value::Bool(true));
    payload.insert("sas_code".to_owned(), Value::String(canonical_sas));
    if let Some(ref origin) = args.expected_origin {
        payload.insert("expected_origin".to_owned(), Value::String(origin.clone()));
    }
    if let Some(ref label) = args.label {
        payload.insert("label".to_owned(), Value::String(label.clone()));
    }

    let result = client
        .call("mesh.pair.confirm", Value::Object(payload))
        .await
        .map_err(|e| CliError::Mesh(e.to_string()))?;

    if result["confirmed"].as_bool() == Some(false) {
        if json_out {
            print_json(&result)?;
        }
        return Err(CliError::Mesh(format!(
            "pairing confirmation rejected for session '{session_id}'"
        )));
    }

    if json_out {
        return print_json(&result);
    }

    let peer_id = result["peer_id"]
        .as_str()
        .or_else(|| result["peer"]["peer_id"].as_str())
        .unwrap_or("");
    if let Some(origin) = result["bound_origin"].as_str() {
        println!("Confirmed pairing session {session_id} (peer={peer_id}, origin={origin})");
    } else {
        println!("Confirmed pairing session {session_id} (peer={peer_id})");
    }
    Ok(())
}

async fn run_pair_cancel(
    endpoints: &DaemonEndpoints,
    autostart: bool,
    args: PairCancelArgs,
    json_out: bool,
) -> CliResult<()> {
    let session_id = args.session_id.trim();
    if session_id.is_empty() {
        return Err(CliError::Usage("`SESSION_ID` must not be empty".to_owned()));
    }

    let client = connect_local_daemon(endpoints, autostart).await?;
    let result = client
        .call("mesh.pair.cancel", json!({ "session_id": session_id }))
        .await
        .map_err(|e| CliError::Mesh(e.to_string()))?;

    if json_out {
        return print_json(&result);
    }
    println!("Cancelled pairing session {session_id}.");
    Ok(())
}

fn validate_pair_web_preflight(
    args: &PairWebArgs,
    json_out: bool,
    stdin_is_tty: bool,
) -> CliResult<()> {
    // Reject half-specified non-interactive confirmation flags fail-closed (NEVER blind `--yes`).
    if args.confirm_origin.is_some() != args.confirm_sas.is_some() {
        return Err(CliError::Usage(
            "`--confirm-origin` and `--confirm-sas` MUST be provided together (never blind confirm)"
                .to_owned(),
        ));
    }
    if let Some(ref raw_sas) = args.confirm_sas {
        validate_sas_arg(raw_sas, "--confirm-sas")?;
    }
    if !stdin_is_tty && !json_out && args.confirm_origin.is_none() {
        return Err(CliError::Usage(
            "non-interactive stdin requires BOTH '--confirm-origin <ORIGIN>' and '--confirm-sas <SAS>' (or pass '--json' to start the session and confirm asynchronously)"
                .to_owned(),
        ));
    }
    if let Some(ref tier_str) = args.trust_tier {
        parse_trust_tier(tier_str)?;
    }
    if let Some(ref ttl_str) = args.ttl {
        parse_duration_ms(ttl_str)?;
    }
    Ok(())
}

/// Core `epsilon pair web` workflow parameterized over `RpcClient` + I/O streams for deterministic
/// testing of both interactive `[y/N]` and `--confirm-origin`/`--confirm-sas` paths.
pub async fn run_pair_web_with_io<R: BufRead, W: Write>(
    client: &RpcClient,
    args: PairWebArgs,
    json_out: bool,
    stdin_is_tty: bool,
    input: &mut R,
    out: &mut W,
) -> CliResult<()> {
    run_pair_web_with_io_and_cancel(
        client,
        args,
        json_out,
        stdin_is_tty,
        input,
        out,
        std::future::pending::<()>(),
    )
    .await
}

/// Core `epsilon pair web` workflow parameterized over `RpcClient`, I/O streams, and a
/// cancellation future (wired to `Ctrl+C` in production CLI, and deterministic channels in tests).
pub async fn run_pair_web_with_io_and_cancel<R, W, F>(
    client: &RpcClient,
    args: PairWebArgs,
    json_out: bool,
    stdin_is_tty: bool,
    input: &mut R,
    out: &mut W,
    cancel_fut: F,
) -> CliResult<()>
where
    R: BufRead,
    W: Write,
    F: Future<Output = ()>,
{
    validate_pair_web_preflight(&args, json_out, stdin_is_tty)?;

    let mut start_params = serde_json::Map::new();
    start_params.insert("mode".to_owned(), Value::String("web".to_owned()));
    if let Some(ref label) = args.label {
        start_params.insert("label".to_owned(), Value::String(label.clone()));
    }
    if let Some(ref tier_str) = args.trust_tier {
        let tier = parse_trust_tier(tier_str)?;
        start_params.insert(
            "trust_tier".to_owned(),
            serde_json::to_value(tier).expect("NodeTrustTier serializes"),
        );
    }
    if let Some(ref ttl_str) = args.ttl {
        let ttl_ms = parse_duration_ms(ttl_str)?;
        start_params.insert("ttl_ms".to_owned(), Value::Number(ttl_ms.into()));
    }
    let resolved_coord_url = if let Some(ref raw_coord) = args.coord {
        let discovered = resolve_pair_coord_origin(
            raw_coord,
            &epsilon_coord::discovery::DiscoveryConfig::default(),
        )
        .await?;
        Some(discovered)
    } else {
        None
    };

    let effective_relay_url = args.relay_url.as_deref().or(resolved_coord_url.as_deref());
    if let Some(relay_url) = effective_relay_url {
        start_params.insert("relay_url".to_owned(), Value::String(relay_url.to_owned()));
    }
    if let Some(ref pwa_url) = args.pwa_url {
        start_params.insert("pwa_url".to_owned(), Value::String(pwa_url.clone()));
    }

    let auto_ca_label = ensure_local_mesh_ca_initialized(client).await?;
    if let Some(ref label) = auto_ca_label {
        emit_auto_ca_notice(label, json_out, out)?;
    }

    let started = client
        .call("mesh.pair.start", Value::Object(start_params))
        .await
        .map_err(|e| CliError::Mesh(e.to_string()))?;

    let session_id = started["session_id"]
        .as_str()
        .ok_or_else(|| CliError::Mesh("mesh.pair.start response missing session_id".to_owned()))?
        .to_owned();
    let slot_id = started["slot_id"].as_str().unwrap_or(&session_id);
    let pin = started["pin"].as_str().unwrap_or("");
    let pin_display = started["pin_display"]
        .as_str()
        .or_else(|| started["pin"].as_str())
        .unwrap_or("");
    let tunnel_pub = started["tunnel_x25519_pubkey_hex"].as_str().unwrap_or("");
    let loopback_port = started["loopback_ws_port"].as_u64();
    let invite_uri = started["invite_uri"].as_str().unwrap_or("");
    let pwa_url_active = started["pwa_url"].as_str();
    let relay_url_active = started["relay_url"].as_str().filter(|s| !s.is_empty());
    let universal_short_code = if args.short_code {
        let mut rng = rand::rng();
        Some(generate_universal_short_code_output(
            relay_url_active.map(ToOwned::to_owned),
            &mut rng,
        )?)
    } else {
        None
    };

    // Async `--json` start-only mode (matches `mesh pair --qr --json`): return immediately without
    // deadlocking on stdin/browser join so scripts can poll status and confirm/cancel separately.
    if json_out && args.confirm_origin.is_none() && args.confirm_sas.is_none() {
        let mut payload = json!({
            "session_id": session_id,
            "slot_id": slot_id,
            "pin": pin,
            "pin_display": pin_display,
            "tunnel_x25519_pubkey_hex": tunnel_pub,
            "loopback_ws_port": loopback_port,
            "invite_uri": invite_uri,
            "pwa_url": pwa_url_active,
            "relay_url": relay_url_active,
            "auto_initialized_ca": auto_ca_label.is_some(),
            "next_steps": [
                format!("epsilon pair confirm {session_id} --sas <SAS> --expected-origin <ORIGIN>"),
                format!("epsilon pair cancel {session_id}"),
            ],
        });
        if let Some(ref sc) = universal_short_code
            && let Some(obj) = payload.as_object_mut()
        {
            obj.insert(
                "short_code".to_owned(),
                Value::String(sc.short_code.clone()),
            );
            obj.insert(
                "short_code_slot_id".to_owned(),
                Value::String(sc.slot_id.clone()),
            );
            if let Some(ref endpoint) = sc.pair_endpoint {
                obj.insert(
                    "universal_pair_endpoint".to_owned(),
                    Value::String(endpoint.clone()),
                );
            }
        }
        writeln!(out, "{}", serde_json::to_string_pretty(&payload).unwrap())?;
        out.flush()?;
        return Ok(());
    }

    if !json_out {
        let has_relay = relay_url_active.is_some()
            || started["coords"]
                .as_array()
                .is_some_and(|coords| !coords.is_empty());
        writeln!(out, "Web pairing session started:")?;
        writeln!(out, "  PIN:         {pin_display}")?;
        writeln!(out, "  Slot ID:     {slot_id}")?;
        writeln!(out, "  Tunnel Key:  {tunnel_pub}")?;
        if let Some(port) = loopback_port {
            writeln!(out, "  Loopback WS: ws://127.0.0.1:{port}/ws")?;
        } else {
            writeln!(out, "  Loopback WS: (not bound; relay-only)")?;
        }
        if let Some(relay) = relay_url_active {
            writeln!(out, "  Relay URL:   {relay}")?;
        }
        if let Some(pwa) = pwa_url_active {
            writeln!(out, "  Hosted PWA:  {pwa}")?;
        }
        match (has_relay, loopback_port.is_some()) {
            (true, true) => writeln!(out, "  Reachability: relay + loopback")?,
            (true, false) => writeln!(out, "  Reachability: relay-only")?,
            (false, true) => writeln!(
                out,
                "  Reachability: same-machine loopback only (for phones or remote browsers, pass --relay-url <URL> or run 'epsilon mesh relay set <domain>')"
            )?,
            (false, false) => writeln!(
                out,
                "  Reachability: none (no loopback WS or relay configured; pass --relay-url <URL> or run 'epsilon mesh relay set <domain>')"
            )?,
        }
        if let Some(ref sc) = universal_short_code {
            writeln!(out, "  Short Code:  {}", sc.short_code)?;
            writeln!(out, "  Short Slot:  {}", sc.slot_id)?;
            if let Some(ref endpoint) = sc.pair_endpoint {
                writeln!(out, "  Pair Broker: {endpoint}")?;
            }
        }
        writeln!(out, "  Invite URI:  {invite_uri}")?;
        if !args.no_qr
            && !invite_uri.is_empty()
            && let Ok(qr) = QrCode::encode_auto(invite_uri.as_bytes())
        {
            if invite_uri.starts_with("https://") || invite_uri.starts_with("http://") {
                writeln!(out, "\nScan with phone camera (or open link):")?;
            } else {
                writeln!(out, "\nScan QR code:")?;
            }
            write!(out, "{}", qr.to_terminal_utf8(DEFAULT_QR_QUIET_ZONE))?;
        }
        writeln!(out, "Waiting for browser to join...")?;
        out.flush()?;
    }

    let poll_interval = Duration::from_millis(args.poll_interval_ms.clamp(10, 5_000));
    tokio::pin!(cancel_fut);
    let joined_status = loop {
        let status = tokio::select! {
            biased;
            () = &mut cancel_fut => {
                let _ = client
                    .call("mesh.pair.cancel", json!({ "session_id": session_id }))
                    .await;
                if !json_out {
                    let _ = writeln!(out, "Pairing cancelled.");
                    let _ = out.flush();
                }
                return Err(CliError::Cancelled(
                    "web pairing cancelled by user".to_owned(),
                ));
            }
            res = client.call("mesh.pair.status", json!({ "session_id": session_id })) => {
                res.map_err(|e| CliError::Mesh(e.to_string()))?
            }
        };
        let state = status["state"].as_str().unwrap_or("");
        match state {
            "waiting_for_joiner" => {
                tokio::select! {
                    biased;
                    () = &mut cancel_fut => {
                        let _ = client
                            .call("mesh.pair.cancel", json!({ "session_id": session_id }))
                            .await;
                        if !json_out {
                            let _ = writeln!(out, "Pairing cancelled.");
                            let _ = out.flush();
                        }
                        return Err(CliError::Cancelled(
                            "web pairing cancelled by user".to_owned(),
                        ));
                    }
                    () = tokio::time::sleep(poll_interval) => {}
                }
            }
            "awaiting_owner_confirm" => break status,
            "expired" => {
                return Err(CliError::Mesh(
                    "web pairing session expired before browser joined".to_owned(),
                ));
            }
            "burned" => {
                return Err(CliError::Mesh(
                    "web pairing session burned after too many failed PIN attempts".to_owned(),
                ));
            }
            "cancelled" => {
                return Err(CliError::Cancelled(
                    "web pairing session was cancelled".to_owned(),
                ));
            }
            other => {
                return Err(CliError::Mesh(format!(
                    "unexpected web pairing state '{other}'"
                )));
            }
        }
    };

    let browser_origin = joined_status["browser_origin"].as_str();
    let sas_code = joined_status["sas_code"].as_str().unwrap_or("");
    let sas_display = joined_status["sas_display"].as_str().unwrap_or(sas_code);
    let joiner_peer_id = joined_status["joiner_peer_id"].as_str().unwrap_or("");

    if !json_out {
        writeln!(out, "\nBrowser joined pairing session:")?;
        writeln!(
            out,
            "  Origin:  {}",
            browser_origin.unwrap_or("<relay / no localhost origin>")
        )?;
        writeln!(out, "  SAS:     {sas_display}")?;
        writeln!(out, "  Peer ID: {joiner_peer_id}")?;
        out.flush()?;
    }

    // Explicit owner verification: either BOTH `--confirm-origin` & `--confirm-sas` match, OR
    // interactive `[y/N]` prompt on TTY!
    let approved = if let (Some(exp_origin), Some(exp_sas)) =
        (args.confirm_origin.as_deref(), args.confirm_sas.as_deref())
    {
        let origin_ok = browser_origin == Some(exp_origin);
        let sas_ok = canonicalize_sas_digits(exp_sas) == canonicalize_sas_digits(sas_code);
        if !origin_ok || !sas_ok {
            let _ = client
                .call("mesh.pair.cancel", json!({ "session_id": session_id }))
                .await;
            return Err(CliError::Mesh(format!(
                "confirmation mismatch (expected origin={exp_origin:?} sas={exp_sas:?}, got origin={browser_origin:?} sas={sas_code:?}); session cancelled"
            )));
        }
        true
    } else if stdin_is_tty {
        write!(
            out,
            "Confirm Origin '{}' and SAS '{}' match your browser? [y/N]: ",
            browser_origin.unwrap_or("<relay>"),
            sas_display
        )?;
        out.flush()?;
        let mut line = String::new();
        let n = input.read_line(&mut line)?;
        if n == 0 {
            false
        } else {
            matches!(line.trim().to_ascii_lowercase().as_str(), "y" | "yes")
        }
    } else {
        let _ = client
            .call("mesh.pair.cancel", json!({ "session_id": session_id }))
            .await;
        return Err(CliError::Usage(
            "non-interactive stdin requires BOTH '--confirm-origin <ORIGIN>' and '--confirm-sas <SAS>' (or pass '--json' to start the session and confirm asynchronously)"
                .to_owned(),
        ));
    };

    if !approved {
        let _ = client
            .call("mesh.pair.cancel", json!({ "session_id": session_id }))
            .await;
        if json_out {
            let out_json = json!({
                "confirmed": false,
                "cancelled": true,
                "session_id": session_id,
                "browser_origin": browser_origin,
                "sas_code": sas_code,
            });
            writeln!(out, "{}", serde_json::to_string_pretty(&out_json).unwrap())?;
        } else {
            writeln!(out, "Pairing declined and cancelled.")?;
        }
        return Err(CliError::Cancelled(
            "web pairing declined by owner".to_owned(),
        ));
    }

    let mut confirm_params = serde_json::Map::new();
    confirm_params.insert("session_id".to_owned(), Value::String(session_id.clone()));
    confirm_params.insert("confirm".to_owned(), Value::Bool(true));
    confirm_params.insert(
        "sas_code".to_owned(),
        Value::String(canonicalize_sas_digits(sas_code)),
    );
    if let Some(origin) = browser_origin {
        confirm_params.insert(
            "expected_origin".to_owned(),
            Value::String(origin.to_owned()),
        );
    }
    if let Some(ref lbl) = args.label {
        confirm_params.insert("label".to_owned(), Value::String(lbl.clone()));
    }

    let confirmed = client
        .call("mesh.pair.confirm", Value::Object(confirm_params))
        .await
        .map_err(|e| CliError::Mesh(e.to_string()))?;

    if json_out {
        let summary = json!({
            "started": {
                "session_id": session_id,
                "slot_id": slot_id,
                "tunnel_x25519_pubkey_hex": tunnel_pub,
                "loopback_ws_port": loopback_port,
                "invite_uri": invite_uri,
                "relay_url": relay_url_active,
                "auto_initialized_ca": auto_ca_label.is_some(),
            },
            "joined": {
                "browser_origin": browser_origin,
                "sas_code": sas_code,
                "sas_display": sas_display,
                "joiner_peer_id": joiner_peer_id,
            },
            "confirmed": confirmed,
        });
        writeln!(out, "{}", serde_json::to_string_pretty(&summary).unwrap())?;
    } else {
        writeln!(
            out,
            "Browser paired! Peer ID: {}, Origin: {}",
            confirmed["peer_id"].as_str().unwrap_or(joiner_peer_id),
            confirmed["bound_origin"]
                .as_str()
                .or(browser_origin)
                .unwrap_or("<relay>")
        )?;
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validate_sas_arg_accepts_formatted_6_digits_and_rejects_malformed() {
        assert_eq!(validate_sas_arg("123-456", "--sas").unwrap(), "123456");
        assert_eq!(validate_sas_arg(" 123 456 ", "--sas").unwrap(), "123456");
        assert_eq!(validate_sas_arg("000000", "--sas").unwrap(), "000000");
        assert!(validate_sas_arg("12345", "--sas").is_err());
        assert!(validate_sas_arg("1234567", "--sas").is_err());
        assert!(validate_sas_arg("abc123456", "--sas").is_err());
        assert!(validate_sas_arg("", "--sas").is_err());
    }

    #[test]
    fn validate_pair_web_preflight_rejects_non_tty_without_json_or_confirm_flags() {
        let args = PairWebArgs {
            label: None,
            trust_tier: None,
            ttl: None,
            relay_url: None,
            coord: None,
            short_code: false,
            pwa_url: None,
            no_qr: false,
            confirm_origin: None,
            confirm_sas: None,
            poll_interval_ms: 250,
        };
        let err = validate_pair_web_preflight(&args, false, false)
            .expect_err("non-TTY without --json or confirm flags must fail closed");
        let msg = err.to_string();
        assert!(msg.contains("--confirm-origin"), "got: {msg}");
        assert!(msg.contains("--confirm-sas"), "got: {msg}");
        assert!(msg.contains("--json"), "got: {msg}");

        // `--json` on non-TTY is allowed (async start-only mode).
        assert!(validate_pair_web_preflight(&args, true, false).is_ok());
    }

    #[test]
    fn validate_pair_confirm_status_enforces_origin_and_state_fail_closed() {
        // 1. Web session not yet in `awaiting_owner_confirm` fails closed (blocks TOCTOU).
        let waiting = json!({
            "mode": "web",
            "state": "waiting_for_joiner",
            "browser_origin": null,
        });
        let err = validate_pair_confirm_status("sess-1", &waiting, None)
            .expect_err("waiting web session must fail closed");
        assert!(matches!(err, CliError::Mesh(_)), "got {err:?}");

        // 2. Origin-bound web session without `--expected-origin` fails closed.
        let origin_bound = json!({
            "mode": "web",
            "state": "awaiting_owner_confirm",
            "browser_origin": "https://app.epsilon.example",
        });
        let err = validate_pair_confirm_status("sess-1", &origin_bound, None)
            .expect_err("origin-bound web session without --expected-origin must fail closed");
        assert!(matches!(err, CliError::Usage(_)), "got {err:?}");
        assert!(err.to_string().contains("--expected-origin"));

        // 3. Origin-bound web session WITH `--expected-origin` passes pre-check.
        assert!(
            validate_pair_confirm_status(
                "sess-1",
                &origin_bound,
                Some("https://app.epsilon.example")
            )
            .is_ok()
        );

        // 4. Relay-only web session (`browser_origin: null`) without `--expected-origin` passes.
        let relay_only = json!({
            "mode": "web",
            "state": "awaiting_owner_confirm",
            "browser_origin": null,
        });
        assert!(validate_pair_confirm_status("sess-1", &relay_only, None).is_ok());

        // 5. Non-web v3 device session rejects `--expected-origin` fail-closed.
        let v3_device = json!({
            "session_id": "v3-1",
            "state": "awaiting_sas_confirm",
        });
        let err = validate_pair_confirm_status("v3-1", &v3_device, Some("https://app.example"))
            .expect_err("v3 device session with --expected-origin must fail closed");
        assert!(matches!(err, CliError::Usage(_)), "got {err:?}");
        assert!(validate_pair_confirm_status("v3-1", &v3_device, None).is_ok());

        // 6. Whitespace-only `--expected-origin` fails closed.
        let err = validate_pair_confirm_status("sess-1", &origin_bound, Some("   "))
            .expect_err("whitespace --expected-origin must fail closed");
        assert!(matches!(err, CliError::Usage(_)), "got {err:?}");
    }

    #[test]
    fn universal_short_code_output_binds_slot_and_endpoint() {
        let mut rng = rand::rng();
        let out = generate_universal_short_code_output(
            Some("https://coord.example.com/".to_owned()),
            &mut rng,
        )
        .expect("generate universal short code");
        assert_eq!(out.short_code.len(), 7); // XXX-XXX
        assert_eq!(out.slot_id.len(), 32);
        assert_eq!(
            out.pair_endpoint.as_deref(),
            Some("https://coord.example.com/v1/pair/slots")
        );
        // Re-deriving binding from emitted short code produces identical slot_id.
        let binding = epsilon_coord::pairing::derive_short_pair_code_binding(&out.short_code)
            .expect("derive binding");
        assert_eq!(binding.slot_id, out.slot_id);
    }

    #[tokio::test]
    async fn resolve_pair_coord_origin_accepts_explicit_https_and_rejects_invalid() {
        let cfg = epsilon_coord::discovery::DiscoveryConfig::default();
        let explicit = resolve_pair_coord_origin("https://relay.example.com/", &cfg)
            .await
            .expect("explicit https origin");
        assert_eq!(explicit, "https://relay.example.com");

        assert!(resolve_pair_coord_origin("   ", &cfg).await.is_err());
        assert!(
            resolve_pair_coord_origin("ftp://bad.example.com", &cfg)
                .await
                .is_err()
        );
    }
}

/// Human-typable universal `/v1/pair` SPAKE2 short-code descriptor emitted by `epsilon pair`
/// alongside QR/URI output (ADR 0029).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UniversalShortCodeOutput {
    pub short_code: String,
    pub slot_id: String,
    pub pair_endpoint: Option<String>,
}

/// Resolve a `--coord <DOMAIN_OR_URL>` argument:
/// - Explicit `https://...` (or loopback `http://127.0.0.1...`) URL is validated and normalized.
/// - Bare domain (e.g. `example.com`) is resolved via `/.well-known/epsilon.json` (and DNS TXT
///   fallback) using `epsilon_coord::discovery::discover_domain` (ADR 0027, ADR 0029).
pub async fn resolve_pair_coord_origin(
    raw: &str,
    cfg: &epsilon_coord::discovery::DiscoveryConfig,
) -> CliResult<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(CliError::Usage("`--coord` must not be empty".to_owned()));
    }
    if trimmed.contains("://") {
        let normalized = trimmed.trim_end_matches('/');
        let allow_http = normalized.starts_with("http://127.0.0.1")
            || normalized.starts_with("http://[::1]")
            || normalized.starts_with("http://localhost");
        return epsilon_coord::discovery::validate_discovered_coord_origin(normalized, allow_http)
            .map_err(|e| CliError::Usage(format!("invalid --coord URL '{trimmed}': {e}")));
    }
    let domain = epsilon_coord::discovery::validate_bare_domain(trimmed)
        .map_err(|e| CliError::Usage(format!("invalid --coord domain '{trimmed}': {e}")))?;
    let discovered = epsilon_coord::discovery::discover_domain(&domain, cfg)
        .await
        .map_err(|e| {
            CliError::Mesh(format!(
                "failed to discover coordinator for domain '{domain}' via /.well-known/epsilon.json: {e}"
            ))
        })?;
    discovered.coords.into_iter().next().ok_or_else(|| {
        CliError::Mesh(format!(
            "no coordinator origins found for domain '{domain}'"
        ))
    })
}

/// Generate a human-typable `XXX-XXX` universal `/v1/pair` SPAKE2 short pair code and derive its
/// zero-knowledge prefix-only `slot_id` (coordinator NEVER sees the PIN half, ADR 0029).
pub fn generate_universal_short_code_output(
    coord_url: Option<String>,
    rng: &mut impl rand::RngCore,
) -> CliResult<UniversalShortCodeOutput> {
    let code = epsilon_coord::pairing::generate_mobile_pin(
        epsilon_coord::pairing::PinFormat::ShortCode6,
        rng,
    );
    let binding = epsilon_coord::pairing::derive_short_pair_code_binding(&code)
        .map_err(|e| CliError::Mesh(format!("failed to derive short pair code binding: {e}")))?;
    let pair_endpoint = coord_url.map(|u| format!("{}/v1/pair/slots", u.trim_end_matches('/')));
    Ok(UniversalShortCodeOutput {
        short_code: binding.canonical_code.as_str().to_owned(),
        slot_id: binding.slot_id,
        pair_endpoint,
    })
}
