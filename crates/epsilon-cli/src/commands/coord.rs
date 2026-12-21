//! `epsilon coord` subcommands for running and interacting with trustless global
//! `epsilon-coord` coordinators (ADR 0027).

use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;

use clap::{Args, Subcommand, ValueEnum};
use epsilon_coord::{
    CoordAuth, CoordClient, CoordServerConfig, CoordServerHandle, CreatePairSlotRequest,
    DEFAULT_MAX_CONNECTIONS, DirectoryEpochTracker, HostingMode, MAX_PAIR_ATTEMPTS, MailboxLimits,
    MailboxPayloadKind, NodeAnnouncement, OpenModeConfig, PairInviteUri, PairingLimits, PinFormat,
    PrivateModeConfig, RelayConfig, Spake2Host, SystemClock, X25519KeyPair, generate_mobile_pin,
    open_mailbox_envelope, resolve_access_token, resolve_storage_path, seal_mailbox_envelope,
};
use epsilon_crypto::{Clock, Ed25519KeyPair, SwarmKey, encode_base64};
use epsilon_proto::PeerId;
use rand::TryRngCore;
use rand::rngs::OsRng;

use super::{CliError, CliResult};

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum CoordModeArg {
    Private,
    Open,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum CoordPinFormatArg {
    Digits6,
    Digits8,
    Words,
}

impl From<CoordPinFormatArg> for PinFormat {
    fn from(value: CoordPinFormatArg) -> Self {
        match value {
            CoordPinFormatArg::Digits6 => PinFormat::Digits6,
            CoordPinFormatArg::Digits8 => PinFormat::Digits8,
            CoordPinFormatArg::Words => PinFormat::WordWordDigits,
        }
    }
}

/// Top-level `epsilon coord` arguments.
#[derive(Debug, Clone, Args)]
pub struct CoordArgs {
    #[command(subcommand)]
    pub command: CoordCommands,
}

/// Subcommands under `epsilon coord`.
#[derive(Debug, Clone, Subcommand)]
pub enum CoordCommands {
    /// Run a local or self-hosted `epsilon-coord` HTTP/WebSocket coordinator server.
    Serve {
        #[arg(long, default_value = "127.0.0.1:7777")]
        bind: SocketAddr,
        #[arg(long, value_enum, default_value = "open")]
        mode: CoordModeArg,
        #[arg(long)]
        access_token: Option<String>,
        #[arg(long)]
        access_token_file: Option<PathBuf>,
        #[arg(long = "allow-node")]
        allow_nodes: Vec<String>,
        #[arg(long = "allow-ca")]
        allow_cas: Vec<String>,
        #[arg(long, default_value_t = 12)]
        pow_bits: u8,
        #[arg(long, default_value_t = false)]
        trust_forwarded_for: bool,
        #[arg(long)]
        relay_url: Option<String>,
        #[arg(long = "stun-url")]
        stun_urls: Vec<String>,
        #[arg(long)]
        storage_path: Option<PathBuf>,
        #[arg(long)]
        state_dir: Option<PathBuf>,
        #[arg(
            long = "max-mailbox-bytes",
            alias = "max-total-bytes",
            default_value_t = 32 * 1024 * 1024
        )]
        max_mailbox_bytes: usize,
        #[arg(long, default_value_t = MAX_PAIR_ATTEMPTS)]
        max_pin_attempts: u8,
        #[arg(long, default_value_t = 300)]
        pin_ttl_seconds: u64,
        #[arg(long, default_value_t = DEFAULT_MAX_CONNECTIONS)]
        max_connections: usize,
    },
    /// Inspect public coordinator capability advertisement (`GET /v1/info`).
    Info {
        #[arg(long)]
        url: String,
    },
    /// Sign and publish a blinded `NodeAnnouncement` (`PUT /v1/dir/{blinded_key}`).
    Announce {
        #[arg(long)]
        url: String,
        #[arg(long)]
        node_id: String,
        #[arg(long)]
        key_hex: String,
        #[arg(long)]
        epoch_salt: String,
        #[arg(long, default_value_t = 1)]
        epoch: u64,
        #[arg(long, default_value_t = 3_600_000)]
        ttl_ms: u64,
        #[arg(long)]
        relay_url: Option<String>,
        #[arg(long = "direct-addr")]
        direct_addrs: Vec<String>,
        #[arg(long)]
        token: Option<String>,
        #[arg(long)]
        pow_bits: Option<u8>,
    },
    /// Discover and verify a peer's blinded `NodeAnnouncement` (`GET /v1/dir/{blinded_key}`).
    Discover {
        #[arg(long)]
        url: String,
        #[arg(long)]
        node_id: String,
        #[arg(long)]
        epoch_salt: String,
        #[arg(long)]
        pubkey_hex: Option<String>,
        #[arg(long)]
        token: Option<String>,
        #[arg(long)]
        pow_bits: Option<u8>,
    },
    /// Open a SPAKE2/PIN pairing slot on a coordinator and print the invite URI and PIN.
    PairHost {
        #[arg(long)]
        url: String,
        #[arg(long)]
        pin: Option<String>,
        #[arg(long, value_enum, default_value = "digits6")]
        pin_format: CoordPinFormatArg,
        #[arg(long, default_value_t = 300_000)]
        ttl_ms: u64,
        #[arg(long)]
        token: Option<String>,
        #[arg(long)]
        pow_bits: Option<u8>,
    },
    /// Join a SPAKE2/PIN pairing slot using either an invite URI (`--uri`) or `--url --slot --pin`.
    PairJoin {
        #[arg(long)]
        uri: Option<String>,
        #[arg(long)]
        url: Option<String>,
        #[arg(long)]
        slot: Option<String>,
        #[arg(long)]
        pin: Option<String>,
        #[arg(long)]
        node_id: String,
        #[arg(long)]
        key_hex: Option<String>,
        #[arg(long, default_value_t = 15_000)]
        wait_ms: u64,
        #[arg(long)]
        token: Option<String>,
        #[arg(long)]
        pow_bits: Option<u8>,
    },
    /// Seal and push an encrypted envelope to a blinded coordinator mailbox.
    MailboxPush {
        #[arg(long)]
        url: String,
        #[arg(long)]
        mailbox: String,
        #[arg(long)]
        swarm_key_hex: String,
        #[arg(long)]
        node_id: String,
        #[arg(long)]
        signer_key_hex: String,
        #[arg(long, default_value_t = 1)]
        seq: u64,
        #[arg(long)]
        prev_head: Option<String>,
        #[arg(long)]
        payload: String,
        #[arg(long, default_value_t = 3_600_000)]
        ttl_ms: u64,
        #[arg(long)]
        token: Option<String>,
        #[arg(long)]
        pow_bits: Option<u8>,
    },
    /// Poll and decrypt envelopes from a blinded coordinator mailbox.
    MailboxPoll {
        #[arg(long)]
        url: String,
        #[arg(long)]
        mailbox: String,
        #[arg(long)]
        swarm_key_hex: String,
        #[arg(long, default_value_t = 0)]
        after_seq: u64,
        #[arg(long, default_value_t = 0)]
        wait_ms: u64,
        #[arg(long)]
        token: Option<String>,
        #[arg(long)]
        pow_bits: Option<u8>,
    },
}

fn build_client_auth(token: Option<String>, pow_bits: Option<u8>) -> CoordAuth {
    if let Some(t) = token {
        CoordAuth::BearerToken(t)
    } else if let Some(bits) = pow_bits {
        CoordAuth::Pow {
            difficulty_bits: bits,
        }
    } else {
        CoordAuth::None
    }
}

fn map_coord_err(err: epsilon_coord::CoordError) -> CliError {
    CliError::Mesh(err.to_string())
}

/// Execute `epsilon coord ...`.
pub async fn run_coord_command(args: CoordArgs) -> CliResult<()> {
    let clock: Arc<dyn Clock> = Arc::new(SystemClock);
    match args.command {
        CoordCommands::Serve {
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
        } => {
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
        CoordCommands::Announce {
            url,
            node_id,
            key_hex,
            epoch_salt,
            epoch,
            ttl_ms,
            relay_url,
            direct_addrs,
            token,
            pow_bits,
        } => {
            let peer = PeerId::parse(node_id).map_err(CliError::Usage)?;
            let kp = Ed25519KeyPair::from_secret_hex(&key_hex)
                .map_err(|e| CliError::Usage(e.to_string()))?;
            let now_ms = clock.now_ms();
            let ann = NodeAnnouncement::sign(
                peer,
                &kp,
                relay_url,
                direct_addrs,
                epoch,
                now_ms.saturating_add(ttl_ms),
            )
            .map_err(map_coord_err)?;
            let client = CoordClient::new(url, build_client_auth(token, pow_bits), clock);
            client
                .publish_announcement(&epoch_salt, &ann)
                .await
                .map_err(map_coord_err)?;
            println!("{}", serde_json::to_string_pretty(&ann)?);
            Ok(())
        }
        CoordCommands::Discover {
            url,
            node_id,
            epoch_salt,
            pubkey_hex,
            token,
            pow_bits,
        } => {
            let peer = PeerId::parse(node_id).map_err(CliError::Usage)?;
            let client = CoordClient::new(url, build_client_auth(token, pow_bits), clock);
            let mut tracker = DirectoryEpochTracker::new();
            let ann = client
                .discover_announcement(&peer, pubkey_hex.as_deref(), &epoch_salt, &mut tracker)
                .await
                .map_err(map_coord_err)?;
            println!("{}", serde_json::to_string_pretty(&ann)?);
            Ok(())
        }
        CoordCommands::PairHost {
            url,
            pin,
            pin_format,
            ttl_ms,
            token,
            pow_bits,
        } => {
            let mut rng = OsRng.unwrap_err();
            let pin_val = match pin {
                Some(p) => epsilon_crypto::Zeroizing::new(p),
                None => generate_mobile_pin(pin_format.into(), &mut rng),
            };
            let mut slot_bytes = [0u8; 16];
            rand::RngCore::fill_bytes(&mut rng, &mut slot_bytes);
            let slot_id = hex::encode(slot_bytes);
            let (_host_pake, p_a) =
                Spake2Host::start(&slot_id, pin_val.as_str(), &mut rng).map_err(map_coord_err)?;
            let client = CoordClient::new(&url, build_client_auth(token, pow_bits), clock);
            let created = client
                .create_pair_slot(&CreatePairSlotRequest {
                    slot_id: Some(slot_id.clone()),
                    host_p_a_b64: encode_base64(&p_a),
                    ttl_ms: Some(ttl_ms),
                })
                .await
                .map_err(map_coord_err)?;
            let invite = PairInviteUri::new(&url, &created.slot_id, pin_val.as_str())
                .map_err(map_coord_err)?;
            let formatted = invite.format_uri().map_err(map_coord_err)?;
            println!(
                "{}",
                serde_json::to_string_pretty(&serde_json::json!({
                    "slot_id": created.slot_id,
                    "expires_at_ms": created.expires_at_ms,
                    "max_attempts": created.max_attempts,
                    "pin": pin_val.as_str(),
                    "invite_uri": formatted,
                }))?
            );
            Ok(())
        }
        CoordCommands::PairJoin {
            uri,
            url,
            slot,
            pin,
            node_id,
            key_hex,
            wait_ms,
            token,
            pow_bits,
        } => {
            let (coord_url, slot_id, pin_str) = if let Some(raw_uri) = uri {
                let parsed = PairInviteUri::parse_uri(&raw_uri).map_err(map_coord_err)?;
                (parsed.coord_url, parsed.slot_id, parsed.pin.to_string())
            } else {
                let u = url.ok_or_else(|| CliError::Usage("missing --url or --uri".to_owned()))?;
                let s =
                    slot.ok_or_else(|| CliError::Usage("missing --slot or --uri".to_owned()))?;
                let p = pin.ok_or_else(|| CliError::Usage("missing --pin or --uri".to_owned()))?;
                (u, s, p)
            };
            let peer = PeerId::parse(node_id).map_err(CliError::Usage)?;
            let kp = match key_hex {
                Some(h) => Ed25519KeyPair::from_secret_hex(&h)
                    .map_err(|e| CliError::Usage(e.to_string()))?,
                None => Ed25519KeyPair::generate(),
            };
            let mut rng = OsRng.unwrap_err();
            let x25519 = X25519KeyPair::generate(&mut rng);
            let client = CoordClient::new(coord_url, build_client_auth(token, pow_bits), clock);
            let (_, _, completed) = client
                .join_pair_attempt(
                    &slot_id,
                    &pin_str,
                    peer,
                    &kp,
                    &x25519.public_key_hex(),
                    wait_ms,
                    &mut rng,
                )
                .await
                .map_err(map_coord_err)?;
            println!(
                "{}",
                serde_json::to_string_pretty(&serde_json::json!({
                    "slot_id": completed.slot_id,
                    "peer_node_id": completed.peer_proof.node_id,
                    "peer_pubkey_hex": completed.peer_proof.node_pubkey_hex,
                    "peer_x25519_pubkey_hex": completed.peer_proof.x25519_pubkey_hex,
                }))?
            );
            Ok(())
        }
        CoordCommands::MailboxPush {
            url,
            mailbox,
            swarm_key_hex,
            node_id,
            signer_key_hex,
            seq,
            prev_head,
            payload,
            ttl_ms,
            token,
            pow_bits,
        } => {
            let swarm_key =
                SwarmKey::from_hex(&swarm_key_hex).map_err(|e| CliError::Usage(e.to_string()))?;
            let peer = PeerId::parse(node_id).map_err(CliError::Usage)?;
            let signer = Ed25519KeyPair::from_secret_hex(&signer_key_hex)
                .map_err(|e| CliError::Usage(e.to_string()))?;
            let now_ms = clock.now_ms();
            let mut rng = OsRng.unwrap_err();
            let env = seal_mailbox_envelope(
                &mailbox,
                peer,
                &signer,
                swarm_key.as_bytes(),
                seq,
                prev_head,
                MailboxPayloadKind::SyncWakeup,
                payload.as_bytes(),
                now_ms,
                now_ms.saturating_add(ttl_ms),
                &mut rng,
            )
            .map_err(map_coord_err)?;
            let client = CoordClient::new(url, build_client_auth(token, pow_bits), clock);
            let pushed = client
                .push_mailbox(&mailbox, &env)
                .await
                .map_err(map_coord_err)?;
            println!(
                "{}",
                serde_json::to_string_pretty(&serde_json::json!({
                    "mailbox_id": pushed.mailbox_id,
                    "server_seq": pushed.server_seq,
                    "head_hash_hex": env.signed_head.head_hash_hex,
                    "expires_at_ms": pushed.expires_at_ms,
                }))?
            );
            Ok(())
        }
        CoordCommands::MailboxPoll {
            url,
            mailbox,
            swarm_key_hex,
            after_seq,
            wait_ms,
            token,
            pow_bits,
        } => {
            let swarm_key =
                SwarmKey::from_hex(&swarm_key_hex).map_err(|e| CliError::Usage(e.to_string()))?;
            let now_ms = clock.now_ms();
            let client = CoordClient::new(url, build_client_auth(token, pow_bits), clock);
            let polled = client
                .poll_mailbox(&mailbox, after_seq, wait_ms)
                .await
                .map_err(map_coord_err)?;
            let mut decoded = Vec::new();
            for stored in &polled.envelopes {
                let inner = open_mailbox_envelope(
                    &stored.envelope,
                    swarm_key.as_bytes(),
                    &mailbox,
                    None,
                    now_ms,
                )
                .map_err(map_coord_err)?;
                decoded.push(serde_json::json!({
                    "server_seq": stored.server_seq,
                    "causal_seq": inner.causal_seq,
                    "sender_node_id": inner.sender_node_id,
                    "head_hash_hex": stored.envelope.signed_head.head_hash_hex,
                    "body_b64": inner.body_b64,
                }));
            }
            println!(
                "{}",
                serde_json::to_string_pretty(&serde_json::json!({
                    "mailbox_id": polled.mailbox_id,
                    "latest_server_seq": polled.latest_server_seq,
                    "messages": decoded,
                }))?
            );
            Ok(())
        }
    }
}
