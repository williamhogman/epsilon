//! Top-level `epsilon pair web` command for un-hijackable local/relay SPAKE2 browser pairing
//! (`PR-08`, ADR 0027).
//!
//! Security invariants:
//! - Connects strictly via local `LocalUnix` `daemon.sock` (never over remote `--node`).
//! - Prints SPAKE2 PIN, `slot_id`, daemon `tunnel_x25519_pubkey_hex`, `loopback_ws_port`, and
//!   `#fragment`-only invite URI.
//! - Polls `mesh.pair.status` until a browser joins, explicitly prints BOTH the verified browser
//!   **Origin** AND **6-digit SAS**, and requires explicit owner confirmation (`[y/N]` or BOTH
//!   `--confirm-origin <ORIGIN> --confirm-sas <SAS>` — NEVER blind `--yes`).

use std::io::{self, BufRead, IsTerminal, Write};
use std::time::Duration;

use clap::{Args, Subcommand};
use epsilon_daemon::RpcClient;
use epsilon_proto::{DEFAULT_QR_QUIET_ZONE, NodeTrustTier, QrCode};
use serde_json::{Value, json};

use super::{CliError, CliResult, parse_duration_ms};
use crate::connect::{DaemonEndpoints, connect_local_daemon};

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

    /// Emit machine-readable JSON output.
    #[arg(long)]
    pub json: bool,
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

fn canonicalize_sas_digits(raw: &str) -> String {
    raw.chars().filter(|c| c.is_ascii_digit()).collect()
}

pub(super) async fn run_pair_command(
    endpoints: &DaemonEndpoints,
    autostart: bool,
    args: PairArgs,
) -> CliResult<()> {
    match args.action {
        PairAction::Web(web_args) => {
            let client = connect_local_daemon(endpoints, autostart).await?;
            let stdin = io::stdin();
            let is_tty = stdin.is_terminal();
            let mut input = stdin.lock();
            let mut stdout = io::stdout();
            run_pair_web_with_io(&client, web_args, is_tty, &mut input, &mut stdout).await
        }
    }
}

/// Core `epsilon pair web` workflow parameterized over `RpcClient` + I/O streams for deterministic
/// testing of both interactive `[y/N]` and `--confirm-origin`/`--confirm-sas` paths.
pub async fn run_pair_web_with_io<R: BufRead, W: Write>(
    client: &RpcClient,
    args: PairWebArgs,
    stdin_is_tty: bool,
    input: &mut R,
    out: &mut W,
) -> CliResult<()> {
    // Reject half-specified non-interactive confirmation flags fail-closed (NEVER blind `--yes`).
    if args.confirm_origin.is_some() != args.confirm_sas.is_some() {
        return Err(CliError::Usage(
            "`--confirm-origin` and `--confirm-sas` MUST be provided together (never blind confirm)"
                .to_owned(),
        ));
    }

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
    if let Some(ref relay_url) = args.relay_url {
        start_params.insert("relay_url".to_owned(), Value::String(relay_url.clone()));
    }
    if let Some(ref pwa_url) = args.pwa_url {
        start_params.insert("pwa_url".to_owned(), Value::String(pwa_url.clone()));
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
    let pin_display = started["pin_display"]
        .as_str()
        .or_else(|| started["pin"].as_str())
        .unwrap_or("");
    let tunnel_pub = started["tunnel_x25519_pubkey_hex"].as_str().unwrap_or("");
    let loopback_port = started["loopback_ws_port"].as_u64();
    let invite_uri = started["invite_uri"].as_str().unwrap_or("");
    let pwa_url_active = started["pwa_url"].as_str();

    if !args.json {
        writeln!(out, "Web pairing session started:")?;
        writeln!(out, "  PIN:         {pin_display}")?;
        writeln!(out, "  Slot ID:     {slot_id}")?;
        writeln!(out, "  Tunnel Key:  {tunnel_pub}")?;
        if let Some(port) = loopback_port {
            writeln!(out, "  Loopback WS: ws://127.0.0.1:{port}/ws")?;
        } else {
            writeln!(out, "  Loopback WS: (not bound; relay-only)")?;
        }
        if let Some(pwa) = pwa_url_active {
            writeln!(out, "  Hosted PWA:  {pwa}")?;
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
    let joined_status = loop {
        let status = client
            .call("mesh.pair.status", json!({ "session_id": session_id }))
            .await
            .map_err(|e| CliError::Mesh(e.to_string()))?;
        let state = status["state"].as_str().unwrap_or("");
        match state {
            "waiting_for_joiner" => {
                tokio::time::sleep(poll_interval).await;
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

    if !args.json {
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
            "non-interactive stdin requires BOTH `--confirm-origin <ORIGIN>` and `--confirm-sas <SAS>`"
                .to_owned(),
        ));
    };

    if !approved {
        let _ = client
            .call("mesh.pair.cancel", json!({ "session_id": session_id }))
            .await;
        if args.json {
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
    confirm_params.insert("sas_code".to_owned(), Value::String(sas_code.to_owned()));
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

    if args.json {
        let summary = json!({
            "started": {
                "session_id": session_id,
                "slot_id": slot_id,
                "tunnel_x25519_pubkey_hex": tunnel_pub,
                "loopback_ws_port": loopback_port,
                "invite_uri": invite_uri,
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
