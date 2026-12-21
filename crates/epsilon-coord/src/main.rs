//! Standalone `epsilon-coord` trustless global coordinator binary (ADR 0027).

#![forbid(unsafe_code)]

use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;

use clap::{Parser, ValueEnum};
use epsilon_coord::{
    CoordServerConfig, CoordServerHandle, HostingMode, MailboxLimits, OpenModeConfig,
    PrivateModeConfig, RelayConfig, SystemClock,
};
use epsilon_proto::PeerId;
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
    /// Socket address to bind HTTP/WebSocket listener on.
    #[arg(long, default_value = "127.0.0.1:7777")]
    bind: SocketAddr,

    /// Operator hosting mode: `private` (token/node/CA gated) or `open` (Kind-Soul PoW + rate limits).
    #[arg(long, value_enum, default_value = "open")]
    mode: ModeArg,

    /// Private mode bearer access token.
    #[arg(long)]
    access_token: Option<String>,

    /// Private mode allowed node in `<peer_id>:<pubkey_hex>` format (or `<64-hex-pubkey>`). Repeatable.
    #[arg(long = "allow-node")]
    allow_nodes: Vec<String>,

    /// Private mode allowed Personal Mesh root CA 64-hex public key. Repeatable.
    #[arg(long = "allow-ca")]
    allow_cas: Vec<String>,

    /// Open mode stateless Proof-of-Work leading zero bits (`0..=32`).
    #[arg(long, default_value_t = 12)]
    pow_bits: u8,

    /// Optional co-hosted or referenced `iroh-relay` URL advertised via `/v1/info`.
    #[arg(long)]
    relay_url: Option<String>,

    /// Optional STUN URL hint advertised via `/v1/info`. Repeatable.
    #[arg(long = "stun-url")]
    stun_urls: Vec<String>,

    /// Optional pure-Rust atomic snapshot file path for durable encrypted mailbox persistence.
    #[arg(long)]
    storage_path: Option<PathBuf>,

    /// Maximum global bytes retained across all encrypted mailboxes.
    #[arg(long, default_value_t = 32 * 1024 * 1024)]
    max_total_bytes: usize,
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info")),
        )
        .init();

    let args = Args::parse();
    let hosting_mode = match args.mode {
        ModeArg::Private => {
            let mut cfg = PrivateModeConfig {
                access_token: args.access_token,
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
        mailbox_limits: MailboxLimits {
            max_total_bytes: args.max_total_bytes,
            ..MailboxLimits::default()
        },
        storage_path: args.storage_path,
        ..CoordServerConfig::default()
    };

    let handle = CoordServerHandle::bind(config, Arc::new(SystemClock)).await?;
    info!(addr = %handle.local_addr(), "epsilon-coord listening");
    tokio::signal::ctrl_c().await?;
    info!("shutting down epsilon-coord");
    handle.shutdown().await;
    Ok(())
}
