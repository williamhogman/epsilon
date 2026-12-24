//! Standalone `epsilon-coord` trustless global coordinator binary (ADR 0027).

#![forbid(unsafe_code)]

use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;

use clap::{Args as ClapArgs, Parser, Subcommand, ValueEnum};
use epsilon_coord::{
    CoordServerConfig, CoordServerHandle, DEFAULT_MAX_CONNECTIONS, DEFAULT_UI_LOOPBACK_PORT,
    HostingMode, MAX_PAIR_ATTEMPTS, MailboxLimits, OpenModeConfig, PairingLimits,
    PrivateModeConfig, RelayConfig, SystemClock, UiServeConfig, WELL_KNOWN_EPSILON_VERSION,
    WellKnownEpsilonDoc, resolve_access_token, resolve_storage_path, validate_bare_domain,
    validate_discovered_coord_origin,
};
use epsilon_proto::PeerId;
use serde_json::json;
use tracing::info;

#[derive(Debug, Clone, Copy, ValueEnum)]
enum ModeArg {
    Private,
    Open,
}

#[derive(Debug, Parser)]
#[command(
    name = "epsilon-coord",
    version,
    about = "Trustless global coordinator for epsilon Personal Mesh and cross-CA multiplayer swarms"
)]
struct Args {
    #[command(subcommand)]
    command: Option<Command>,

    /// Socket address to bind HTTP/WebSocket listener on (supports IPv4 or `[IPv6]:port`).
    #[arg(long, default_value = "127.0.0.1:7777")]
    bind: SocketAddr,

    /// Operator hosting mode: `private` (token/node/CA gated) or `open` (Kind-Soul PoW + rate limits).
    #[arg(long, value_enum, default_value = "open")]
    mode: ModeArg,

    /// Private mode inline bearer access token (mutually exclusive with `--access-token-file`).
    #[arg(long)]
    access_token: Option<String>,

    /// Private mode runtime file containing the bearer access token (mutually exclusive with `--access-token`).
    #[arg(long)]
    access_token_file: Option<PathBuf>,

    /// Private mode allowed node in `<peer_id>:<pubkey_hex>` format (or `<64-hex-pubkey>`). Repeatable.
    #[arg(long = "allow-node")]
    allow_nodes: Vec<String>,

    /// Private mode allowed Personal Mesh root CA 64-hex public key. Repeatable.
    #[arg(long = "allow-ca")]
    allow_cas: Vec<String>,

    /// Open mode stateless Proof-of-Work leading zero bits (`0..=32`).
    #[arg(long, default_value_t = 12)]
    pow_bits: u8,

    /// Trust the rightmost valid IP in `X-Forwarded-For` when running behind a trusted reverse proxy.
    #[arg(long, default_value_t = false)]
    trust_forwarded_for: bool,

    /// Optional co-hosted or referenced `iroh-relay` URL advertised via `/v1/info`.
    #[arg(long)]
    relay_url: Option<String>,

    /// Optional STUN URL hint advertised via `/v1/info`. Repeatable.
    #[arg(long = "stun-url")]
    stun_urls: Vec<String>,

    /// Optional pure-Rust atomic snapshot file path for durable encrypted mailbox persistence
    /// (mutually exclusive with `--state-dir`).
    #[arg(long)]
    storage_path: Option<PathBuf>,

    /// Optional runtime state directory; persists encrypted mailbox snapshot at `<DIR>/mailbox.snapshot.json`
    /// (mutually exclusive with `--storage-path`).
    #[arg(long)]
    state_dir: Option<PathBuf>,

    /// Maximum global bytes retained across all encrypted mailboxes.
    #[arg(
        long = "max-mailbox-bytes",
        alias = "max-total-bytes",
        default_value_t = 32 * 1024 * 1024
    )]
    max_mailbox_bytes: usize,

    /// Maximum failed pairing PIN attempts before a slot is permanently burned (`1..=10`).
    #[arg(long, default_value_t = MAX_PAIR_ATTEMPTS)]
    max_pin_attempts: u8,

    /// Default pairing slot TTL in seconds (`1..=900`).
    #[arg(long, default_value_t = 300)]
    pin_ttl_seconds: u64,

    /// Maximum concurrent TCP/WebSocket connections enforced on the accept loop (`>= 1`).
    #[arg(long, default_value_t = DEFAULT_MAX_CONNECTIONS)]
    max_connections: usize,

    /// Optional directory containing pre-built static PWA WebUI assets (`index.html`, `app.js`,
    /// `style.css`, `epsilon_web_ui.wasm`, etc.). Default: disabled (`404` outside `/v1/*`).
    #[arg(long = "serve-ui", value_name = "DIR")]
    serve_ui: Option<PathBuf>,

    /// Base loopback WebSocket port allowed in hosted UI CSP `connect-src` (`P`, `P+1`, `P+2`;
    /// `0` omits loopback WebSocket origins).
    #[arg(long = "ui-loopback-port", default_value_t = DEFAULT_UI_LOOPBACK_PORT, value_name = "PORT")]
    ui_loopback_port: u16,

    /// Additional explicitly allowed `https://` or `wss://` relay origin emitted in hosted UI
    /// CSP `connect-src`. Repeatable.
    #[arg(long = "ui-allow-relay", value_name = "ORIGIN")]
    ui_allow_relays: Vec<String>,

    /// Opt-in flag emitting `wss:` in hosted UI CSP `connect-src` for universal launchers /
    /// Blind-Relay-Only hosts.
    #[arg(long = "ui-allow-any-wss", default_value_t = false)]
    ui_allow_any_wss: bool,

    /// Optional public DNS hostname advertised via static `GET /.well-known/epsilon.json`.
    #[arg(long = "public-domain", value_name = "DOMAIN")]
    public_domain: Option<String>,

    /// Explicit `https://` coordinator origin served by `GET /.well-known/epsilon.json`
    /// (repeatable, max 2; overrides `--public-domain` when specified).
    #[arg(long = "well-known-coord", value_name = "ORIGIN")]
    well_known_coords: Vec<String>,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Offline helper printing static DNS TXT, `/.well-known/epsilon.json`, and NixOS snippets.
    PrintDns(PrintDnsArgs),
}

#[derive(Debug, ClapArgs)]
struct PrintDnsArgs {
    /// Coordinator public DNS hostname (e.g. `coord.example.com`).
    #[arg(long, value_name = "DOMAIN")]
    domain: String,

    /// Optional apex/delegating domain for `_epsilon.<apex>` TXT record (defaults to `--domain`).
    #[arg(long, value_name = "APEX_DOMAIN")]
    apex: Option<String>,

    /// Optional secondary failover coordinator `https://` origin.
    #[arg(long, value_name = "ORIGIN")]
    failover: Option<String>,

    /// Emit machine-readable JSON output.
    #[arg(long)]
    json: bool,
}

fn render_print_dns(args: &PrintDnsArgs) -> Result<String, Box<dyn std::error::Error>> {
    let domain = validate_bare_domain(&args.domain)?;
    let apex = match args.apex.as_deref() {
        Some(raw) => validate_bare_domain(raw)?,
        None => domain.clone(),
    };
    let primary_origin = format!("https://{domain}");
    let mut coords = vec![primary_origin];
    if let Some(ref raw_failover) = args.failover {
        let failover = validate_discovered_coord_origin(raw_failover, false)?;
        if !coords.contains(&failover) {
            coords.push(failover);
        }
    }

    let txt_tokens: Vec<String> = coords.iter().map(|c| format!("coord={c}")).collect();
    let txt_value = format!("v=eps1 {}", txt_tokens.join(" "));
    let dns_record = format!("_epsilon.{apex}. IN TXT \"{txt_value}\"");

    let doc = WellKnownEpsilonDoc {
        v: WELL_KNOWN_EPSILON_VERSION,
        coords: coords.clone(),
    };
    let well_known_json = serde_json::to_string_pretty(&doc)?;

    let nix_snippet = format!(
        "services.epsilon-coord = {{\n  enable = true;\n  publicDomain = \"{domain}\";\n}};"
    );

    let privacy_note = "Privacy note: publishing _epsilon.<domain> TXT or /.well-known/epsilon.json makes your coordinator hostname publicly discoverable in DNS/CT logs. For personal home servers, skip public apex discovery or run Private mode (--mode private) with bearer token / CA allowlists.";

    if args.json {
        let out = json!({
            "domain": domain,
            "apex": apex,
            "coords": coords,
            "dns_txt_fqdn": format!("_epsilon.{apex}"),
            "dns_txt_value": txt_value,
            "dns_record": dns_record,
            "well_known_path": "/.well-known/epsilon.json",
            "well_known_json": doc,
            "nixos_snippet": nix_snippet,
            "privacy_note": privacy_note,
        });
        return Ok(serde_json::to_string_pretty(&out)?);
    }

    Ok(format!(
        "# 1. Static DNS TXT record (add to your DNS zone for {apex})\n\
         {dns_record}\n\n\
         # 2. Static /.well-known/epsilon.json (serve at https://{apex}/.well-known/epsilon.json)\n\
         {well_known_json}\n\n\
         # 3. NixOS services.epsilon-coord snippet\n\
         {nix_snippet}\n\n\
         # {privacy_note}"
    ))
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args = Args::parse();
    if let Some(Command::PrintDns(print_args)) = args.command {
        println!("{}", render_print_dns(&print_args)?);
        return Ok(());
    }

    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info")),
        )
        .init();

    let access_token = resolve_access_token(args.access_token, args.access_token_file.as_deref())?;
    let storage_path = resolve_storage_path(args.storage_path, args.state_dir)?;
    let pin_ttl_ms = args.pin_ttl_seconds.saturating_mul(1_000);

    let hosting_mode = match args.mode {
        ModeArg::Private => {
            let mut cfg = PrivateModeConfig {
                access_token,
                ..PrivateModeConfig::default()
            };
            for raw in args.allow_nodes {
                if let Some((id, pk)) = raw.split_once(':') {
                    cfg.allow_node_id(PeerId::parse(id)?, pk);
                } else {
                    let peer = PeerId::parse(&raw)?;
                    cfg.allow_node_id(peer, raw);
                }
            }
            for ca in args.allow_cas {
                cfg.allow_ca_pubkey(ca);
            }
            HostingMode::Private(cfg)
        }
        ModeArg::Open => HostingMode::Open(OpenModeConfig {
            pow_difficulty_bits: args.pow_bits,
            ..OpenModeConfig::default()
        }),
    };

    let config = CoordServerConfig {
        bind_addr: args.bind,
        hosting_mode,
        relay: RelayConfig {
            iroh_relay_url: args.relay_url,
            stun_urls: args.stun_urls,
        },
        pairing_limits: PairingLimits {
            default_ttl_ms: pin_ttl_ms,
            max_pin_attempts: args.max_pin_attempts,
            ..PairingLimits::default()
        },
        mailbox_limits: MailboxLimits {
            max_total_bytes: args.max_mailbox_bytes,
            ..MailboxLimits::default()
        },
        storage_path,
        trust_forwarded_for: args.trust_forwarded_for,
        max_connections: args.max_connections,
        ui_serve: UiServeConfig {
            dir: args.serve_ui,
            loopback_port: args.ui_loopback_port,
            allow_relays: args.ui_allow_relays,
            allow_any_wss: args.ui_allow_any_wss,
        },
        public_domain: args.public_domain,
        well_known_coords: args.well_known_coords,
        ..CoordServerConfig::default()
    };

    let handle = CoordServerHandle::bind(config, Arc::new(SystemClock)).await?;
    info!(addr = %handle.local_addr(), "epsilon-coord listening");
    tokio::signal::ctrl_c().await?;
    info!("shutting down epsilon-coord");
    handle.shutdown().await;
    Ok(())
}
