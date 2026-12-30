//! `epsilon node coord` (alias: `epsilon coord`) subcommands for running and inspecting trustless
//! global `epsilon-coord` coordinators (ADR 0027).

use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;

use clap::{Args, Subcommand, ValueEnum};
use epsilon_coord::{
    CoordAuth, CoordClient, CoordServerConfig, CoordServerHandle, DEFAULT_MAX_CONNECTIONS,
    HostingMode, MAX_PAIR_ATTEMPTS, MailboxLimits, OpenModeConfig, PairingLimits,
    PrivateModeConfig, RelayConfig, SystemClock, resolve_access_token, resolve_storage_path,
};
use epsilon_crypto::Clock;
use epsilon_proto::PeerId;

use super::{CliError, CliResult, parse_duration_secs_arg};

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum CoordModeArg {
    Private,
    Open,
}

/// Top-level `epsilon node coord` arguments.
#[derive(Debug, Clone, Args)]
pub struct CoordArgs {
    #[command(subcommand)]
    pub command: CoordCommands,
}

/// Arguments for `epsilon node coord serve`.
#[derive(Debug, Clone, Args)]
pub struct CoordServeArgs {
    #[arg(long, default_value = "127.0.0.1:7777")]
    pub bind: SocketAddr,
    #[arg(long, value_enum, default_value = "open")]
    pub mode: CoordModeArg,
    #[arg(long)]
    pub access_token: Option<String>,
    #[arg(long)]
    pub access_token_file: Option<PathBuf>,
    #[arg(long = "allow-node")]
    pub allow_nodes: Vec<String>,
    #[arg(long = "allow-ca")]
    pub allow_cas: Vec<String>,
    #[arg(long, default_value_t = 12)]
    pub pow_bits: u8,
    #[arg(long, default_value_t = false)]
    pub trust_forwarded_for: bool,
    #[arg(long)]
    pub relay_url: Option<String>,
    #[arg(long = "stun-url")]
    pub stun_urls: Vec<String>,
    #[arg(long)]
    pub storage_path: Option<PathBuf>,
    #[arg(long)]
    pub state_dir: Option<PathBuf>,
    #[arg(
        long = "max-mailbox-bytes",
        alias = "max-total-bytes",
        default_value_t = 32 * 1024 * 1024
    )]
    pub max_mailbox_bytes: usize,
    #[arg(long, default_value_t = MAX_PAIR_ATTEMPTS)]
    pub max_pin_attempts: u8,
    #[arg(
        long = "pin-ttl",
        alias = "pin-ttl-seconds",
        value_name = "DURATION",
        default_value_t = 300,
        value_parser = parse_duration_secs_arg
    )]
    pub pin_ttl_seconds: u64,
    #[arg(long, default_value_t = DEFAULT_MAX_CONNECTIONS)]
    pub max_connections: usize,
}

/// Subcommands under `epsilon node coord`.
#[derive(Debug, Clone, Subcommand)]
pub enum CoordCommands {
    /// Run a local or self-hosted `epsilon-coord` HTTP/WebSocket coordinator server.
    Serve(Box<CoordServeArgs>),
    /// Inspect public coordinator capability advertisement (`GET /v1/info`).
    Info {
        #[arg(long)]
        url: String,
    },
}

fn map_coord_err(err: epsilon_coord::CoordError) -> CliError {
    CliError::Mesh(err.to_string())
}

/// Execute `epsilon node coord ...` (and deprecated alias `epsilon coord ...`).
pub async fn run_coord_command(args: CoordArgs) -> CliResult<()> {
    let clock: Arc<dyn Clock> = Arc::new(SystemClock);
    match args.command {
        CoordCommands::Serve(serve) => {
            let CoordServeArgs {
                bind,
                mode,
                access_token,
                access_token_file,
                allow_nodes,
                allow_cas,
                pow_bits,
                trust_forwarded_for,
                relay_url,
                stun_urls,
                storage_path,
                state_dir,
                max_mailbox_bytes,
                max_pin_attempts,
                pin_ttl_seconds,
                max_connections,
            } = *serve;
            let resolved_token = resolve_access_token(access_token, access_token_file.as_deref())
                .map_err(map_coord_err)?;
            let resolved_storage =
                resolve_storage_path(storage_path, state_dir).map_err(map_coord_err)?;
            let pin_ttl_ms = pin_ttl_seconds.saturating_mul(1_000);
            let hosting_mode = match mode {
                CoordModeArg::Private => {
                    let mut cfg = PrivateModeConfig {
                        access_token: resolved_token,
                        ..PrivateModeConfig::default()
                    };
                    for raw in allow_nodes {
                        if let Some((id, pk)) = raw.split_once(':') {
                            let peer = PeerId::parse(id).map_err(CliError::Usage)?;
                            cfg.allow_node_id(peer, pk);
                        } else {
                            let peer = PeerId::parse(&raw).map_err(CliError::Usage)?;
                            cfg.allow_node_id(peer, raw);
                        }
                    }
                    for ca in allow_cas {
                        cfg.allow_ca_pubkey(ca);
                    }
                    HostingMode::Private(cfg)
                }
                CoordModeArg::Open => HostingMode::Open(OpenModeConfig {
                    pow_difficulty_bits: pow_bits,
                    ..OpenModeConfig::default()
                }),
            };
            let config = CoordServerConfig {
                bind_addr: bind,
                hosting_mode,
                relay: RelayConfig {
                    iroh_relay_url: relay_url,
                    stun_urls,
                },
                pairing_limits: PairingLimits {
                    default_ttl_ms: pin_ttl_ms,
                    max_pin_attempts,
                    ..PairingLimits::default()
                },
                mailbox_limits: MailboxLimits {
                    max_total_bytes: max_mailbox_bytes,
                    ..MailboxLimits::default()
                },
                storage_path: resolved_storage,
                trust_forwarded_for,
                max_connections,
                ..CoordServerConfig::default()
            };
            let handle = CoordServerHandle::bind(config, clock)
                .await
                .map_err(map_coord_err)?;
            println!("epsilon-coord listening on {}", handle.base_url());
            tokio::signal::ctrl_c().await?;
            handle.shutdown().await;
            Ok(())
        }
        CoordCommands::Info { url } => {
            let client = CoordClient::new(url, CoordAuth::None, clock);
            let info = client.info().await.map_err(map_coord_err)?;
            println!("{}", serde_json::to_string_pretty(&info)?);
            Ok(())
        }
    }
}
