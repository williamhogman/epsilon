//! Fail-closed `epsilon mesh` CLI subcommands (`[D66]`, `[D67]`, `PR-08`, ADR 0019):
//! - `epsilon mesh init`
//! - `epsilon mesh status`
//! - `epsilon mesh invite`
//! - `epsilon mesh join`
//! - `epsilon mesh pair`
//! - `epsilon mesh list`
//! - `epsilon mesh revoke`

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use clap::{ArgGroup, Args, Subcommand, ValueEnum};
use epsilon_bus::{
    Ed25519Verifier, MeshNodeAuthorizer, normalize_rendezvous_v2_url, parse_pairing_uri_v3,
    validate_http_relay_url,
};
use epsilon_daemon::{DEFAULT_ROOT_NODE_CERT_TTL_MS, MAX_NODE_CERT_TTL_MS};
use epsilon_proto::{
    DEFAULT_PAIR_V3_TTL_MS, DEFAULT_QR_QUIET_ZONE, DirenvMode, MAX_CONTACT_DIRECT_ADDRS,
    MAX_NODE_LABEL_LEN, MAX_PAIR_V3_TTL_MS, MeshInviteToken, NodeHealthState, NodeTrustTier,
    PAIRING_URI_V2_PREFIX, PairV3SessionState, PairV3SessionStatus, PeerId, PeerRecord,
    ProjectSlug, QrCode, SignedNodeCert, TransportPath, reject_if_pairing_uri_v1,
};
use rand::TryRngCore;
use rand::rngs::OsRng;
use serde::Serialize;
use serde_json::{Map, Value, json};
use std::collections::BTreeSet;
use std::ffi::OsString;
use std::fmt;
use std::fs::{self, OpenOptions};
use std::io::IsTerminal;
use std::io::{self, ErrorKind, Read, Write};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::atomic::{Ordering, compiler_fence};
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
    connect_ssh_client_with_policy, format_ssh_host_key_hint, is_ssh_host_key_verification_failure,
    resolve_ssh_key, run_ssh_command_with_policy, validate_ssh_host, validate_ssh_key_path,
    validate_ssh_port, validate_ssh_user,
};
use crate::status::format_transport_cell;
use crate::transport::DaemonTransport;

/// Default TTL for non-ephemeral node invite certificates when `--ttl` is omitted (30 days).
const DEFAULT_NODE_INVITE_TTL_MS: u64 = 30 * 24 * 60 * 60 * 1000;

/// Default TTL for delegated `ephemeral-vm` certificates when `--ttl` is omitted (24 hours).
const DEFAULT_EPHEMERAL_INVITE_TTL_MS: u64 = 24 * 60 * 60 * 1000;

/// Strict upper bound when reading an invite token or node certificate JSON input (`PR-08`).
const MAX_MESH_INPUT_BYTES: usize = 256 * 1024;

/// Schema version for `MeshOwnerCredentialsV2` payloads embedded in `#fragment`.
const PAIRING_CREDENTIALS_V2_VERSION: u32 = 2;

/// Maximum `known_peers` entries accepted by `epsilon_mobile_ffi::parse_mesh_pairing_uri_v2`.
const MAX_PAIRING_KNOWN_PEERS: usize = 64;

/// Maximum UTF-8 byte length accepted by `epsilon_mobile_mesh_parse_pairing_uri_v2` C-ABI (`PR-08`).
const MAX_PAIRING_URI_V2_BYTES: usize = 64 * 1024;

/// Bounded tolerance for positive remote-daemon clock skew when validating a freshly minted
/// `issued_cert` during `--ssh` / `--node` remote `mesh.invite` (`PR-08`).
const MAX_PAIRING_CLOCK_SKEW_MS: u64 = 5_000;

/// Bounded timeout for post-pairing live mutual mTLS QUIC verification via `mesh.gateway.proxy`.
const DEFAULT_PAIR_VERIFY_TIMEOUT_MS: u64 = 5_000;

/// Environment variable supplying a default Nix flake ref for `epsilon --ssh <host> mesh bootstrap`
/// (`[D59]`: never hardcode any personal repository URL).
pub const ENV_EPSILON_BOOTSTRAP_FLAKE: &str = "EPSILON_BOOTSTRAP_FLAKE";

/// Timeout for Step 1 remote host environment probe.
const REMOTE_PROBE_TIMEOUT: Duration = Duration::from_secs(30);

/// Timeout for Step 2 remote Nix profile installation (allows cold flake builds on fresh VMs).
const REMOTE_NIX_INSTALL_TIMEOUT: Duration = Duration::from_secs(600);

/// Timeout for Step 2 direct local binary upload over SSH stdin.
const REMOTE_BINARY_INSTALL_TIMEOUT: Duration = Duration::from_secs(300);

/// Timeout for Step 3 remote `epsilon daemon install` execution.
const REMOTE_DAEMON_INSTALL_TIMEOUT: Duration = Duration::from_secs(120);

/// Maximum local binary size accepted by `epsilon bootstrap <host> --binary <PATH>` (`PR-08`).
pub const MAX_REMOTE_BOOTSTRAP_BINARY_BYTES: u64 = 256 * 1024 * 1024;

/// Constant POSIX shell script executed on the remote host in Step 1 (`sh -s`) to detect existing
/// `epsilon`, Nix availability, OS/arch, and existing `$HOME/.epsilon/daemon.env` (zero secrets,
/// zero shell interpolation, `PR-08`).
pub const REMOTE_BOOTSTRAP_PROBE_SCRIPT: &str = r#"set -eu
PATH="$HOME/.local/bin:$HOME/.nix-profile/bin:/nix/var/nix/profiles/default/bin:/run/current-system/sw/bin:/usr/local/bin:$PATH"
export PATH
EPSILON_BIN="$(command -v epsilon 2>/dev/null || true)"
if [ -n "$(command -v nix 2>/dev/null || true)" ]; then
  HAS_NIX=1
else
  HAS_NIX=0
fi
REMOTE_OS="$(uname -s 2>/dev/null || printf unknown)"
REMOTE_ARCH="$(uname -m 2>/dev/null || printf unknown)"
if [ -f "$HOME/.epsilon/daemon.env" ]; then
  HAS_REMOTE_ENV=1
else
  HAS_REMOTE_ENV=0
fi
printf 'EPSILON_BIN=%s\n' "$EPSILON_BIN"
printf 'HAS_NIX=%s\n' "$HAS_NIX"
printf 'REMOTE_OS=%s\n' "$REMOTE_OS"
printf 'REMOTE_ARCH=%s\n' "$REMOTE_ARCH"
printf 'HAS_REMOTE_ENV=%s\n' "$HAS_REMOTE_ENV"
"#;

/// Constant POSIX shell script executed on the remote host for `--binary <PATH>` upload.
///
/// Reads raw binary bytes strictly from stdin into a private temp file under `$HOME/.local/bin`,
/// verifies `sha256sum` / `shasum -a 256` against positional `$1` fail-closed, then atomically
/// installs mode-`0755` `$HOME/.local/bin/epsilon` (`PR-08`, zero Nix required).
pub const REMOTE_BINARY_INSTALL_SCRIPT: &str = r#"set -eu
EXPECTED_SHA="$1"
umask 077
BIN_DIR="$HOME/.local/bin"
mkdir -p "$BIN_DIR"
if command -v mktemp >/dev/null 2>&1; then
  TMP_BIN="$(mktemp "$BIN_DIR/.epsilon.tmp.XXXXXX")"
else
  TMP_BIN="$BIN_DIR/.epsilon.tmp.$$"
fi
cleanup() { rm -f "$TMP_BIN"; }
trap cleanup EXIT INT TERM HUP
cat > "$TMP_BIN"
if command -v sha256sum >/dev/null 2>&1; then
  ACTUAL_SHA="$(sha256sum "$TMP_BIN")"
  ACTUAL_SHA="${ACTUAL_SHA%% *}"
elif command -v shasum >/dev/null 2>&1; then
  ACTUAL_SHA="$(shasum -a 256 "$TMP_BIN")"
  ACTUAL_SHA="${ACTUAL_SHA%% *}"
else
  echo "error: neither sha256sum nor shasum found on remote host" >&2
  exit 127
fi
if [ "$ACTUAL_SHA" != "$EXPECTED_SHA" ]; then
  echo "error: uploaded epsilon binary sha256 mismatch (expected $EXPECTED_SHA, got $ACTUAL_SHA)" >&2
  exit 1
fi
chmod 0755 "$TMP_BIN"
mv -f "$TMP_BIN" "$BIN_DIR/epsilon"
trap - EXIT INT TERM HUP
"#;

/// Constant POSIX shell script executed on the remote VM in Step 2 (`sh -s -- <flake_ref>`).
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
    /// Discover, configure, inspect, or clear blind-relay coordinators (`mesh.relay.{get,set,clear}`).
    Relay(MeshRelayArgs),
}

#[derive(Debug, Args)]
pub struct MeshRelayArgs {
    #[command(subcommand)]
    pub action: MeshRelayAction,
}

#[derive(Debug, Subcommand)]
pub enum MeshRelayAction {
    /// Discover coordinator endpoints for `<DOMAIN>` and configure the local daemon relay tunnels.
    Set(MeshRelaySetArgs),
    /// Show active coordinator domain, blind-relay WSS tunnel status, and Hosted PWA URL.
    #[command(alias = "status")]
    Show(MeshRelayShowArgs),
    /// Clear configured blind-relay coordinators and shut down outbound relay tunnels.
    Clear(MeshRelayClearArgs),
}

#[derive(Debug, Args)]
pub struct MeshRelaySetArgs {
    /// Bare coordinator DNS domain (e.g. `coord.example.com`).
    pub domain: String,
    /// Skip interactive confirmation prompt (required when stdin is not a TTY).
    #[arg(long)]
    pub yes: bool,
}

#[derive(Debug, Args)]
pub struct MeshRelayShowArgs {}

#[derive(Debug, Args)]
pub struct MeshRelayClearArgs {
    /// Skip interactive confirmation prompt (required when stdin is not a TTY).
    #[arg(long)]
    pub yes: bool,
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
    /// Target SSH host (`[user@]host`) for remote push bootstrap (mutually exclusive with `--local` and global `--ssh`).
    #[arg(value_name = "HOST", conflicts_with = "local")]
    pub host: Option<String>,

    /// Run on-host local bootstrap (installs daemon service, verifies iroh listener, optionally joins mesh).
    #[arg(long, conflicts_with = "host")]
    pub local: bool,

    /// Nix flake reference installed on the remote host (also accepts `$EPSILON_BOOTSTRAP_FLAKE`; mutually exclusive with `--binary`).
    #[arg(long, value_name = "REF", conflicts_with = "binary")]
    pub flake: Option<String>,

    /// Path to a local `epsilon` executable (uploads over SSH stdin with SHA-256 verification in remote mode, or selects binary in `--local` mode; mutually exclusive with `--flake`).
    #[arg(long, value_name = "PATH", conflicts_with = "flake")]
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
    #[arg(
        long,
        value_name = "PATH",
        conflicts_with = "env_stdin",
        conflicts_with = "no_env"
    )]
    pub env_file: Option<PathBuf>,

    /// Read runtime environment file bytes strictly from stdin (`--local` mode only; mutually exclusive with `--env-file`).
    #[arg(long, conflicts_with = "env_file", conflicts_with = "no_env")]
    pub env_stdin: bool,

    /// Skip syncing local `<home>/daemon.env` to the remote host (mutually exclusive with `--env-file`).
    #[arg(long, conflicts_with = "env_file", conflicts_with = "env_stdin")]
    pub no_env: bool,

    /// Allow overwriting an existing managed `daemon.env` when syncing credentials.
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

    /// Human-friendly label for the remote peer during remote bootstrap (defaults to sanitized host).
    #[arg(long, alias = "alias", value_name = "NAME")]
    pub label: Option<String>,

    /// Trust tier assigned to the remote peer during remote bootstrap (`dev-server` or `ephemeral-vm`, default: `dev-server`).
    #[arg(long, value_enum, value_name = "TIER")]
    pub tier: Option<BootstrapTrustTierArg>,

    /// Opt-in flag allowing a bootstrapped `dev-server` to mint depth-2 `ephemeral-vm` certs offline.
    #[arg(long)]
    pub can_enroll_ephemeral: bool,

    /// Project slug(s) permitted for the remote peer (repeatable; required when `--tier ephemeral-vm`).
    #[arg(long = "project", value_name = "SLUG")]
    pub projects: Vec<String>,

    /// Validity window for the issued certificate during remote bootstrap (default: `30d`, or `24h` for `ephemeral-vm`).
    #[arg(long, value_name = "DURATION")]
    pub ttl: Option<String>,

    /// Explicit SSH TCP port (`-p <PORT>`) for remote bootstrap (`1..=65535`).
    #[arg(long = "port", alias = "ssh-port", value_name = "PORT")]
    pub ssh_port: Option<u16>,

    /// Explicit SSH username (`-l <USER>`) for remote bootstrap.
    #[arg(long = "user", alias = "ssh-user", value_name = "USER")]
    pub ssh_user: Option<String>,

    /// Explicit SSH private identity key path (mode `0600`/`0400`; overrides global `--ssh-key`).
    #[arg(long = "key", value_name = "PATH")]
    pub key: Option<PathBuf>,

    /// Opt-in first-contact SSH host key acceptance (`-o StrictHostKeyChecking=accept-new`; changed keys always fail closed).
    #[arg(long)]
    pub accept_host_key: bool,

    /// Skip live mutual mTLS QUIC connectivity verification after pairing.
    #[arg(long)]
    pub no_verify: bool,

    /// Render planned systemd unit without modifying disk or invoking `systemctl` (`--local` mode only).
    #[arg(long)]
    pub dry_run: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum MeshTrustTierArg {
    #[value(alias = "owner_device")]
    OwnerDevice,
    #[value(alias = "dev_server")]
    DevServer,
    #[value(alias = "ephemeral_vm")]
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
}

#[derive(Debug, Args)]
pub struct MeshStatusArgs {}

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

    /// Opt-in flag allowing a `dev-server` to mint depth-2 `ephemeral-vm` certs offline.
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

    /// Emit a `#fragment`-only `epsilon-pair://v2#<base64url>` credentials URI for the iOS Companion (`owner-device` tier only).
    #[arg(long = "pairing-uri-v2")]
    pub pairing_uri_v2: bool,

    /// Optional Rendezvous `/v2` base URL to embed in `--pairing-uri-v2` credentials.
    #[arg(long = "rendezvous-url", value_name = "URL")]
    pub rendezvous_url: Option<String>,

    /// Optional 64-lowercase-hex Rendezvous `/v2` shared key to embed in `--pairing-uri-v2` credentials.
    #[arg(long = "rendezvous-key", value_name = "HEX")]
    pub rendezvous_key: Option<String>,

    /// Print a scannable UTF-8 QR code alongside `--pairing-uri-v2` output (when `--out` is omitted).
    #[arg(long)]
    pub qr: bool,

    /// Write a scannable CSP-safe SVG QR code (`0600`) for `--pairing-uri-v2` output.
    #[arg(long = "qr-svg", value_name = "PATH")]
    pub qr_svg: Option<PathBuf>,

    /// Atomically write the serialized invite token JSON (or `--pairing-uri-v2` URI) (`0600`) to this file path.
    #[arg(long, value_name = "PATH")]
    pub out: Option<PathBuf>,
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
}

#[derive(Debug, Default, Args)]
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

    /// Opt-in flag allowing a paired `dev-server` to mint depth-2 `ephemeral-vm` certs offline.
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

    /// Start an ephemeral v3 pairing session and display a scannable UTF-8 QR code.
    #[arg(long)]
    pub qr: bool,

    /// Suppress terminal UTF-8 QR code output in human mode.
    #[arg(long = "no-qr")]
    pub no_qr: bool,

    /// Write a scannable CSP-safe SVG QR code (`0600`) for the pairing URI to this path.
    #[arg(long = "qr-svg", value_name = "PATH")]
    pub qr_svg: Option<PathBuf>,

    /// Join a host node over `/epsilon/pair/1` using an `epsilon-pair://v3#...` URI.
    #[arg(long, value_name = "URI")]
    pub uri: Option<String>,

    /// Ephemeral v3 pairing session TTL (default: `120s`, max: `300s`).
    #[arg(long = "pair-ttl", value_name = "DURATION")]
    pub pair_ttl: Option<String>,

    /// Target an existing ephemeral v3 pairing session ID (for `--confirm-sas` or `--cancel`).
    #[arg(long = "session-id", value_name = "ID")]
    pub session_id: Option<String>,

    /// Confirm the 6-digit SAS code non-interactively (optionally paired with `--sas <CODE>`).
    #[arg(long = "confirm-sas")]
    pub confirm_sas: bool,

    /// Explicit 6-digit SAS code to verify when confirming an ephemeral v3 pairing session.
    #[arg(long, value_name = "CODE")]
    pub sas: Option<String>,

    /// Cancel and burn a pending ephemeral v3 pairing session (`--session-id <ID>`).
    #[arg(long)]
    pub cancel: bool,

    /// Offline fallback mode: emit a `#fragment`-only `epsilon-pair://v2#` credentials URI + QR code.
    #[arg(long)]
    pub offline: bool,

    /// Target node's `PeerId` (required for `--offline` v2 fallback mode).
    #[arg(long, value_name = "PEER_ID")]
    pub peer: Option<String>,

    /// Optional Rendezvous `/v2` base URL to embed in `--offline` v2 credentials.
    #[arg(long = "rendezvous-url", value_name = "URL")]
    pub rendezvous_url: Option<String>,

    /// Optional 64-lowercase-hex Rendezvous `/v2` key to embed in `--offline` v2 credentials.
    #[arg(long = "rendezvous-key", value_name = "HEX")]
    pub rendezvous_key: Option<String>,

    /// Atomically write (`0600`) the `--offline` v2 pairing URI to this path without echoing it.
    #[arg(long, value_name = "PATH")]
    pub out: Option<PathBuf>,
}

#[derive(Debug, Args)]
pub struct MeshListArgs {}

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
}

// -----------------------------------------------------------------------------
// Top-Level Dispatcher
// -----------------------------------------------------------------------------

/// Top-level `epsilon bootstrap [HOST]` entrypoint enforcing local daemon control on the local side.
pub async fn run_bootstrap(
    transport: &DaemonTransport,
    endpoints: &DaemonEndpoints,
    autostart: bool,
    global_ssh_key: Option<&Path>,
    cmd: MeshBootstrapArgs,
    json_out: bool,
) -> CliResult<()> {
    if cmd.host.is_some() && matches!(transport, DaemonTransport::SshFallback { .. }) {
        return Err(CliError::Usage(
            "`epsilon bootstrap` cannot combine positional `<HOST>` with global `--ssh <host>`"
                .to_owned(),
        ));
    }
    transport.require_local("bootstrap")?;
    if cmd.local {
        if global_ssh_key.is_some() {
            return Err(CliError::Usage(
                "`--ssh-key` cannot be used with `epsilon bootstrap --local`".to_owned(),
            ));
        }
        return run_mesh_bootstrap_local(endpoints, cmd, json_out).await;
    }
    if let Some(host) = cmd.host.clone() {
        let effective_key = cmd.key.as_deref().or(global_ssh_key).map(Path::to_path_buf);
        return run_mesh_bootstrap_remote(
            &host,
            effective_key.as_deref(),
            endpoints,
            autostart,
            cmd,
            json_out,
        )
        .await;
    }
    Err(CliError::Usage(
        "`epsilon bootstrap` requires either `<HOST>` (remote push bootstrap) or `--local` (on-host bootstrap)"
            .to_owned(),
    ))
}

pub async fn run_mesh(
    transport: &DaemonTransport,
    endpoints: &DaemonEndpoints,
    autostart: bool,
    global_ssh_key: Option<&Path>,
    args: MeshArgs,
    json_out: bool,
) -> CliResult<()> {
    if let MeshCommands::Pair(cmd) = args.command {
        return route_mesh_pair(transport, endpoints, autostart, cmd, json_out).await;
    }
    if let MeshCommands::Bootstrap(cmd) = args.command {
        return route_mesh_bootstrap(
            transport,
            endpoints,
            autostart,
            global_ssh_key,
            cmd,
            json_out,
        )
        .await;
    }
    if let MeshCommands::Relay(cmd) = args.command {
        return route_mesh_relay(transport, endpoints, autostart, cmd, json_out).await;
    }

    let conn = transport.connect().await?;
    let client = conn.client();

    match args.command {
        MeshCommands::Init(cmd) => run_mesh_init(client, cmd, json_out).await,
        MeshCommands::Status(cmd) => run_mesh_status(client, cmd, json_out).await,
        MeshCommands::Invite(cmd) => run_mesh_invite(client, cmd, json_out).await,
        MeshCommands::Join(cmd) => run_mesh_join(client, cmd, json_out).await,
        MeshCommands::Pair(_) => unreachable!("handled above"),
        MeshCommands::List(cmd) => run_mesh_list(client, cmd, json_out).await,
        MeshCommands::Revoke(cmd) => run_mesh_revoke(client, cmd, json_out).await,
        MeshCommands::Bootstrap(_) => unreachable!("handled above"),
        MeshCommands::Relay(_) => unreachable!("handled above"),
    }
}

async fn route_mesh_relay(
    transport: &DaemonTransport,
    endpoints: &DaemonEndpoints,
    autostart: bool,
    cmd: MeshRelayArgs,
    json_out: bool,
) -> CliResult<()> {
    match cmd.action {
        MeshRelayAction::Show(show_args) => {
            let conn = transport.connect().await?;
            let mut stdout = io::stdout();
            run_mesh_relay_show_with_io(conn.client(), show_args, json_out, &mut stdout).await
        }
        MeshRelayAction::Set(set_args) => {
            transport.require_local("mesh relay set")?;
            let client = connect_local_daemon(endpoints, autostart).await?;
            let stdin = io::stdin();
            let is_tty = stdin.is_terminal();
            let mut input = stdin.lock();
            let mut stdout = io::stdout();
            let discovery_cfg = epsilon_coord::DiscoveryConfig::default();
            run_mesh_relay_set_with_io(
                &client,
                &discovery_cfg,
                set_args,
                json_out,
                is_tty,
                &mut input,
                &mut stdout,
            )
            .await
        }
        MeshRelayAction::Clear(clear_args) => {
            transport.require_local("mesh relay clear")?;
            let client = connect_local_daemon(endpoints, autostart).await?;
            let stdin = io::stdin();
            let is_tty = stdin.is_terminal();
            let mut input = stdin.lock();
            let mut stdout = io::stdout();
            run_mesh_relay_clear_with_io(
                &client,
                clear_args,
                json_out,
                is_tty,
                &mut input,
                &mut stdout,
            )
            .await
        }
    }
}

fn format_discovery_source(src: epsilon_coord::DiscoverySource) -> &'static str {
    match src {
        epsilon_coord::DiscoverySource::DirectV1Info => "direct /v1/info",
        epsilon_coord::DiscoverySource::WellKnownJson => "/.well-known/epsilon.json",
        epsilon_coord::DiscoverySource::DnsTxt => "_epsilon DNS TXT",
    }
}

pub async fn run_mesh_relay_set_with_io<R: io::BufRead, W: Write>(
    client: &epsilon_daemon::RpcClient,
    discovery_cfg: &epsilon_coord::DiscoveryConfig,
    args: MeshRelaySetArgs,
    json_out: bool,
    stdin_is_tty: bool,
    input: &mut R,
    out: &mut W,
) -> CliResult<()> {
    let discovered = epsilon_coord::discover_domain(&args.domain, discovery_cfg)
        .await
        .map_err(|e| CliError::Mesh(format!("coordinator discovery failed: {e}")))?;

    if !json_out {
        writeln!(out, "Discovered coordinator infrastructure:")?;
        writeln!(out, "  Domain:         {}", discovered.domain)?;
        writeln!(
            out,
            "  Source:         {}",
            format_discovery_source(discovered.source)
        )?;
        writeln!(out, "  Coordinators:   {}", discovered.coords.join(", "))?;
        writeln!(
            out,
            "  Hosting mode:   {}",
            discovered.primary_info.hosting_mode
        )?;
        if let Some(pow_bits) = discovered.primary_info.pow_difficulty_bits {
            writeln!(out, "  PoW difficulty: {pow_bits} bits")?;
        }
        match discovered.pwa_url.as_deref() {
            Some(url) => writeln!(out, "  Hosted PWA URL: {url} (ui_hosted=true)")?,
            None => writeln!(out, "  Hosted PWA URL: none (ui_hosted=false)")?,
        }
        out.flush()?;
    }

    let confirmed = if args.yes {
        true
    } else if stdin_is_tty {
        write!(
            out,
            "Configure local daemon to connect blind-relay tunnel(s) to {}? [y/N]: ",
            discovered.coords.join(", ")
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
        return Err(CliError::Usage(
            "non-interactive `epsilon mesh relay set` requires explicit `--yes` to confirm discovered coordinator(s)"
                .to_owned(),
        ));
    };

    if !confirmed {
        if json_out {
            let payload = json!({
                "configured": false,
                "cancelled": true,
                "discovered": discovered,
            });
            writeln!(out, "{}", serde_json::to_string_pretty(&payload)?)?;
        } else {
            writeln!(
                out,
                "Cancelled without modifying daemon relay configuration."
            )?;
        }
        return Err(CliError::Cancelled(
            "mesh relay configuration declined by user".to_owned(),
        ));
    }

    let set_params = json!({
        "domain": discovered.domain,
        "coords": discovered.coords,
        "pwa_url": discovered.pwa_url,
        "relay_ws_path": discovered.primary_info.relay_ws_path,
        "hosting_mode": discovered.primary_info.hosting_mode,
    });
    let updated = client
        .call("mesh.relay.set", set_params)
        .await
        .map_err(|e| CliError::Mesh(e.to_string()))?;

    if json_out {
        let payload = json!({
            "discovered": discovered,
            "relay": updated,
        });
        writeln!(out, "{}", serde_json::to_string_pretty(&payload)?)?;
    } else {
        writeln!(
            out,
            "Configured blind-relay coordinator(s): {}",
            format_str_array(&updated["coords"])
        )?;
        if let Some(slot_id) = updated["relay_slot_id"].as_str() {
            writeln!(out, "  Relay Slot ID:  {slot_id}")?;
        }
        if let Some(pwa) = updated["pwa_url"].as_str() {
            writeln!(out, "  Hosted PWA URL: {pwa}")?;
        }
    }
    Ok(())
}

pub async fn run_mesh_relay_show_with_io<W: Write>(
    client: &epsilon_daemon::RpcClient,
    _args: MeshRelayShowArgs,
    json_out: bool,
    out: &mut W,
) -> CliResult<()> {
    let status = client
        .call("mesh.relay.get", json!({}))
        .await
        .map_err(|e| CliError::Mesh(e.to_string()))?;

    if json_out {
        writeln!(out, "{}", serde_json::to_string_pretty(&status)?)?;
        return Ok(());
    }

    let configured = status["configured"].as_bool().unwrap_or(false);
    if !configured {
        writeln!(
            out,
            "Relay: not configured (run `epsilon mesh relay set <domain>` to configure)"
        )?;
        if let Some(slot_id) = status["relay_slot_id"].as_str() {
            writeln!(out, "  Relay Slot ID:  {slot_id}")?;
        }
        return Ok(());
    }

    writeln!(out, "Blind-Relay Infrastructure:")?;
    if let Some(domain) = status["domain"].as_str() {
        writeln!(out, "  Domain:         {domain}")?;
    }
    writeln!(
        out,
        "  Coordinators:   {}",
        format_str_array(&status["coords"])
    )?;
    if let Some(slot_id) = status["relay_slot_id"].as_str() {
        writeln!(out, "  Relay Slot ID:  {slot_id}")?;
    }
    match status["pwa_url"].as_str() {
        Some(url) => writeln!(out, "  Hosted PWA URL: {url}")?,
        None => writeln!(out, "  Hosted PWA URL: none")?,
    }
    if let Some(tunnels) = status["relay_tunnels"].as_array() {
        writeln!(out, "  Tunnels:")?;
        for t in tunnels {
            let coord = t["coord"].as_str().unwrap_or("?");
            let state = if t["connected"].as_bool().unwrap_or(false) {
                "connected"
            } else {
                "connecting"
            };
            writeln!(out, "    - {coord} [{state}]")?;
        }
    }
    Ok(())
}

pub async fn run_mesh_relay_clear_with_io<R: io::BufRead, W: Write>(
    client: &epsilon_daemon::RpcClient,
    args: MeshRelayClearArgs,
    json_out: bool,
    stdin_is_tty: bool,
    input: &mut R,
    out: &mut W,
) -> CliResult<()> {
    let confirmed = if args.yes {
        true
    } else if stdin_is_tty {
        write!(
            out,
            "Clear configured blind-relay coordinator(s) and disconnect active relay tunnels? [y/N]: "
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
        return Err(CliError::Usage(
            "non-interactive `epsilon mesh relay clear` requires explicit `--yes`".to_owned(),
        ));
    };

    if !confirmed {
        if json_out {
            writeln!(
                out,
                "{}",
                serde_json::to_string_pretty(&json!({ "cleared": false, "cancelled": true }))?
            )?;
        } else {
            writeln!(
                out,
                "Cancelled without clearing daemon relay configuration."
            )?;
        }
        return Err(CliError::Cancelled(
            "mesh relay clear declined by user".to_owned(),
        ));
    }

    let result = client
        .call("mesh.relay.clear", json!({}))
        .await
        .map_err(|e| CliError::Mesh(e.to_string()))?;
    if json_out {
        writeln!(out, "{}", serde_json::to_string_pretty(&result)?)?;
    } else {
        writeln!(out, "Cleared daemon blind-relay configuration.")?;
    }
    Ok(())
}

async fn route_mesh_pair(
    transport: &DaemonTransport,
    endpoints: &DaemonEndpoints,
    autostart: bool,
    cmd: MeshPairArgs,
    json_out: bool,
) -> CliResult<()> {
    if cmd.cert.is_some() || cmd.cert_file.is_some() {
        reject_ssh_pairing_only_flags(&cmd)?;
        let conn = transport.connect().await?;
        return run_mesh_pair(conn.client(), cmd, json_out).await;
    }

    match transport {
        DaemonTransport::SshFallback { host, identity_key } => {
            return run_mesh_pair_ssh(
                host,
                identity_key.as_deref(),
                endpoints,
                autostart,
                cmd,
                json_out,
            )
            .await;
        }
        DaemonTransport::IrohMesh { .. } => {
            transport.require_local("mesh pair")?;
        }
        DaemonTransport::LocalSocket { .. } => {}
    }

    if let Some(ref raw_uri) = cmd.uri {
        reject_if_pairing_uri_v1(raw_uri).map_err(CliError::Usage)?;
        let conn = transport.connect().await?;
        return run_mesh_pair_v3_join(conn.client(), &cmd, json_out).await;
    }

    if cmd.cancel {
        let conn = transport.connect().await?;
        return run_mesh_pair_v3_cancel(conn.client(), &cmd, json_out).await;
    }

    if cmd.session_id.is_some() && (cmd.confirm_sas || cmd.sas.is_some()) {
        let conn = transport.connect().await?;
        return run_mesh_pair_v3_confirm(conn.client(), &cmd, json_out).await;
    }

    if cmd.offline {
        let conn = transport.connect().await?;
        return run_mesh_pair_offline_v2(conn.client(), &cmd, json_out).await;
    }

    let wants_v3_host = cmd.qr
        || cmd.no_qr
        || cmd.qr_svg.is_some()
        || cmd.pair_ttl.is_some()
        || cmd.confirm_sas
        || json_out
        || (io::stdin().is_terminal() && io::stdout().is_terminal());

    if wants_v3_host {
        let conn = transport.connect().await?;
        return run_mesh_pair_v3_host(conn.client(), &cmd, json_out).await;
    }

    Err(CliError::Usage(
        "`epsilon mesh pair` requires an interactive terminal (or `--qr` / `--json` for ephemeral v3 pairing, `--uri <URI>` to join, `--offline` for v2 fallback, `--ssh <host>` for SSH mutual pairing, or `--cert <JSON>` / `--cert-file <PATH|->`)"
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

async fn run_mesh_init(
    client: &epsilon_daemon::RpcClient,
    args: MeshInitArgs,
    json_out: bool,
) -> CliResult<()> {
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

    if json_out {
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
    _args: MeshStatusArgs,
    json_out: bool,
) -> CliResult<()> {
    let result = client.call("mesh.status", json!({})).await?;
    if json_out {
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
    json_out: bool,
) -> CliResult<()> {
    PeerId::parse(&args.peer).map_err(CliError::Usage)?;
    for slug in &args.projects {
        ProjectSlug::parse(slug).map_err(CliError::Usage)?;
    }

    let tier: NodeTrustTier = args.tier.into();
    if args.pairing_uri_v2 {
        validate_pairing_uri_v2_invite_args(tier, args.can_enroll_ephemeral)?;
    }
    let rendezvous_pair = validate_optional_rendezvous_pair(
        args.rendezvous_url.as_deref(),
        args.rendezvous_key.as_deref(),
    )?;
    if let Some(ref relay_url) = args.relay_url {
        validate_http_relay_url(relay_url)
            .map_err(|err| CliError::Usage(format!("invalid `--relay-url`: {err}")))?;
    }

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

    if args.pairing_uri_v2 {
        let token: MeshInviteToken =
            serde_json::from_value(result["token"].clone()).map_err(|err| {
                CliError::Usage(format!(
                    "daemon `mesh.invite` returned invalid MeshInviteToken: {err}"
                ))
            })?;
        let list_result = client.call("mesh.list", json!({})).await?;
        let list_snapshot = parse_mesh_list_for_pairing(&list_result)?;
        let now_ms = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_millis() as u64)
            .unwrap_or(0);
        let (uri, meta) = build_pairing_uri_v2_with_rendezvous(
            &token,
            &list_snapshot,
            now_ms,
            rendezvous_pair
                .as_ref()
                .map(|(u, k)| (u.as_str(), k.as_str())),
        )?;
        if let Some(ref svg_path) = args.qr_svg {
            let qr = QrCode::encode_auto(uri.as_str().as_bytes())
                .map_err(|err| CliError::Usage(format!("failed encoding v2 QR code: {err}")))?;
            let mut svg = qr.to_svg(DEFAULT_QR_QUIET_ZONE);
            let res = write_private_file_atomic(svg_path, svg.as_bytes());
            zeroize_string(&mut svg);
            res?;
        }
        let mut rendered =
            write_and_render_pairing_uri_v2(&uri, &meta, args.out.as_deref(), json_out)?;
        if args.qr && args.out.is_none() && !json_out {
            let qr = QrCode::encode_auto(uri.as_str().as_bytes())
                .map_err(|err| CliError::Usage(format!("failed encoding v2 QR code: {err}")))?;
            println!("{}", qr.to_terminal_utf8(DEFAULT_QR_QUIET_ZONE));
        }
        println!("{rendered}");
        zeroize_string(&mut rendered);
        drop(uri);
        return Ok(());
    }

    if let Some(ref out_path) = args.out {
        let token_pretty = serde_json::to_string_pretty(&result["token"])?;
        write_private_file_atomic(out_path, format!("{token_pretty}\n").as_bytes())?;
    }

    if json_out {
        return print_json(&result);
    }

    if let Some(ref out_path) = args.out {
        println!("Wrote invite token to {}", out_path.display());
    } else {
        println!("{}", serde_json::to_string_pretty(&result["token"])?);
    }
    Ok(())
}

/// Wire-compatible serializer for `epsilon_mobile_ffi::PairedPeerEntry`.
#[derive(Clone, Serialize)]
struct PairingKnownPeerV2 {
    peer_id: PeerId,
    label: String,
    trust_tier: NodeTrustTier,
    direct_addrs: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    relay_url: Option<String>,
    cert: SignedNodeCert,
    endpoint_epoch_ms: u64,
}

/// Wire-compatible serializer for `epsilon_mobile_ffi::MeshOwnerCredentialsV2`.
#[derive(Clone, Serialize)]
struct PairingCredentialsV2 {
    version: u32,
    mesh_ca_public_key_hex: String,
    owner_node_cert: SignedNodeCert,
    #[serde(skip_serializing_if = "Option::is_none")]
    rendezvous_url: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    rendezvous_key_hex: Option<String>,
    known_peers: Vec<PairingKnownPeerV2>,
}

impl fmt::Debug for PairingCredentialsV2 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PairingCredentialsV2")
            .field("version", &self.version)
            .field("mesh_ca_public_key_hex", &self.mesh_ca_public_key_hex)
            .field("owner_node_cert", &self.owner_node_cert.claims.cert_id)
            .field("rendezvous_configured", &self.rendezvous_url.is_some())
            .field("known_peers_len", &self.known_peers.len())
            .finish()
    }
}

/// Zeroizing, redacted wrapper around an `epsilon-pair://v2#<base64url>` URI.
struct RedactedPairingUriV2(String);

impl RedactedPairingUriV2 {
    fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Debug for RedactedPairingUriV2 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("RedactedPairingUriV2(<redacted>)")
    }
}

impl Drop for RedactedPairingUriV2 {
    fn drop(&mut self) {
        zeroize_string(&mut self.0);
    }
}

/// Non-secret metadata describing a generated v2 pairing URI.
#[derive(Debug, Clone, PartialEq, Eq)]
struct PairingUriV2Metadata {
    peer_id: String,
    label: String,
    trust_tier: NodeTrustTier,
    cert_expires_at_ms: u64,
    known_peer_count: usize,
}

#[derive(Debug, Default)]
struct MeshListSnapshot {
    peers: Vec<PeerRecord>,
    revoked_peers: BTreeSet<PeerId>,
    revoked_cert_ids: BTreeSet<String>,
}

fn validate_pairing_uri_v2_invite_args(
    tier: NodeTrustTier,
    can_enroll_ephemeral: bool,
) -> CliResult<()> {
    if tier != NodeTrustTier::OwnerDevice {
        return Err(CliError::Usage(format!(
            "`--pairing-uri-v2` requires `--tier owner-device` (got `{tier}`)"
        )));
    }
    if can_enroll_ephemeral {
        return Err(CliError::Usage(
            "`--can-enroll-ephemeral` cannot be combined with `--pairing-uri-v2` (`owner-device` tier)"
                .to_owned(),
        ));
    }
    Ok(())
}

fn parse_mesh_list_for_pairing(list_result: &Value) -> CliResult<MeshListSnapshot> {
    let raw_peers = list_result["peers"].as_array().ok_or_else(|| {
        CliError::Usage("daemon `mesh.list` response missing 'peers' array".to_owned())
    })?;
    let mut peers = Vec::with_capacity(raw_peers.len());
    for item in raw_peers {
        let rec: PeerRecord = serde_json::from_value(item.clone()).map_err(|err| {
            CliError::Usage(format!(
                "daemon `mesh.list` returned invalid PeerRecord: {err}"
            ))
        })?;
        peers.push(rec);
    }

    let mut revoked_peers = BTreeSet::new();
    if let Some(raw_revoked_peers) = list_result.get("revoked_peers")
        && !raw_revoked_peers.is_null()
    {
        let items = raw_revoked_peers.as_array().ok_or_else(|| {
            CliError::Usage("daemon `mesh.list` response has non-array 'revoked_peers'".to_owned())
        })?;
        for item in items {
            let s = item.as_str().ok_or_else(|| {
                CliError::Usage(
                    "daemon `mesh.list` response has non-string entry in 'revoked_peers'"
                        .to_owned(),
                )
            })?;
            let peer_id = PeerId::parse(s).map_err(|err| {
                CliError::Usage(format!(
                    "daemon `mesh.list` returned invalid revoked peer_id: {err}"
                ))
            })?;
            revoked_peers.insert(peer_id);
        }
    }

    let mut revoked_cert_ids = BTreeSet::new();
    if let Some(raw_revoked_cert_ids) = list_result.get("revoked_cert_ids")
        && !raw_revoked_cert_ids.is_null()
    {
        let items = raw_revoked_cert_ids.as_array().ok_or_else(|| {
            CliError::Usage(
                "daemon `mesh.list` response has non-array 'revoked_cert_ids'".to_owned(),
            )
        })?;
        for item in items {
            let s = item.as_str().ok_or_else(|| {
                CliError::Usage(
                    "daemon `mesh.list` response has non-string entry in 'revoked_cert_ids'"
                        .to_owned(),
                )
            })?;
            if s.is_empty() {
                return Err(CliError::Usage(
                    "daemon `mesh.list` response has empty entry in 'revoked_cert_ids'".to_owned(),
                ));
            }
            revoked_cert_ids.insert(s.to_owned());
        }
    }

    Ok(MeshListSnapshot {
        peers,
        revoked_peers,
        revoked_cert_ids,
    })
}

fn is_strict_64_lower_hex(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

fn sanitize_pairing_direct_addrs(raw: &[String]) -> Vec<String> {
    let mut seen = BTreeSet::new();
    let mut clean = Vec::new();
    for addr in raw {
        if clean.len() >= MAX_CONTACT_DIRECT_ADDRS {
            break;
        }
        let Ok(parsed) = addr.parse::<SocketAddr>() else {
            continue;
        };
        if parsed.ip().is_unspecified() {
            continue;
        }
        let canonical = parsed.to_string();
        if seen.insert(canonical.clone()) {
            clean.push(canonical);
        }
    }
    clean
}

/// Resolve the verification timestamp for a freshly minted `owner_node_cert`, tolerating up to
/// [`MAX_PAIRING_CLOCK_SKEW_MS`] of positive remote-daemon NTP skew while failing closed on
/// expired certs, inverted windows, or excessive forward skew (`PR-08`).
fn resolve_pairing_verify_now_ms(
    local_now_ms: u64,
    issued_at_ms: u64,
    expires_at_ms: u64,
) -> CliResult<u64> {
    if issued_at_ms >= expires_at_ms {
        return Err(CliError::Usage(format!(
            "issued owner_node_cert has invalid validity window [{issued_at_ms}, {expires_at_ms})"
        )));
    }
    if local_now_ms >= expires_at_ms {
        return Err(CliError::Usage(
            "issued owner_node_cert is already expired".to_owned(),
        ));
    }
    if issued_at_ms > local_now_ms {
        let skew_ms = issued_at_ms - local_now_ms;
        if skew_ms > MAX_PAIRING_CLOCK_SKEW_MS {
            return Err(CliError::Usage(format!(
                "issued owner_node_cert issued_at_ms is {skew_ms}ms ahead of local clock (max allowed skew {MAX_PAIRING_CLOCK_SKEW_MS}ms); synchronize host clocks via NTP and retry"
            )));
        }
        return Ok(issued_at_ms);
    }
    Ok(local_now_ms)
}

/// Compute the exact encoded byte length of `epsilon-pair://v2#<URL_SAFE_NO_PAD(json)>` while
/// volatile-zeroizing the temporary serialized JSON buffer.
fn encoded_pairing_uri_v2_len(creds: &PairingCredentialsV2) -> CliResult<usize> {
    let mut json_bytes = serde_json::to_vec(creds)?;
    let n = json_bytes.len();
    zeroize_bytes(&mut json_bytes);
    let rem = match n % 3 {
        0 => 0,
        1 => 2,
        _ => 3,
    };
    Ok(PAIRING_URI_V2_PREFIX.len() + (n / 3) * 4 + rem)
}

fn validate_optional_rendezvous_pair(
    url: Option<&str>,
    key_hex: Option<&str>,
) -> CliResult<Option<(String, String)>> {
    match (url, key_hex) {
        (None, None) => Ok(None),
        (Some(raw_url), Some(raw_key)) => {
            let clean_url = normalize_rendezvous_v2_url(raw_url)
                .map_err(|err| CliError::Usage(format!("invalid `--rendezvous-url`: {err}")))?;
            let clean_key = raw_key.trim();
            if !is_strict_64_lower_hex(clean_key) {
                return Err(CliError::Usage(
                    "invalid `--rendezvous-key`: expected exactly 64 lowercase hex characters"
                        .to_owned(),
                ));
            }
            Ok(Some((clean_url, clean_key.to_owned())))
        }
        _ => Err(CliError::Usage(
            "`--rendezvous-url` and `--rendezvous-key` must either both be provided or both omitted"
                .to_owned(),
        )),
    }
}

#[cfg(test)]
fn build_pairing_uri_v2(
    token: &MeshInviteToken,
    list: &MeshListSnapshot,
    now_ms: u64,
) -> CliResult<(RedactedPairingUriV2, PairingUriV2Metadata)> {
    build_pairing_uri_v2_with_rendezvous(token, list, now_ms, None)
}

fn build_pairing_uri_v2_with_rendezvous(
    token: &MeshInviteToken,
    list: &MeshListSnapshot,
    now_ms: u64,
    rendezvous: Option<(&str, &str)>,
) -> CliResult<(RedactedPairingUriV2, PairingUriV2Metadata)> {
    if !is_strict_64_lower_hex(&token.mesh_ca_public_key_hex) {
        return Err(CliError::Usage(
            "invalid mesh_ca_public_key_hex in invite token: expected 64 lowercase hex characters"
                .to_owned(),
        ));
    }

    let verify_now_ms = resolve_pairing_verify_now_ms(
        now_ms,
        token.issued_cert.claims.issued_at_ms,
        token.issued_cert.claims.expires_at_ms,
    )?;

    let mut authorizer = MeshNodeAuthorizer::new(token.mesh_ca_public_key_hex.clone());
    for peer_id in &list.revoked_peers {
        authorizer.revoke_peer(peer_id.clone());
    }
    for cert_id in &list.revoked_cert_ids {
        authorizer.revoke_cert(cert_id.clone());
    }

    let owner_peer_id = token.issued_cert.claims.peer_id.clone();
    let owner_auth = authorizer
        .authorize(
            &token.issued_cert,
            &owner_peer_id,
            verify_now_ms,
            &Ed25519Verifier,
        )
        .map_err(|err| {
            CliError::Usage(format!(
                "issued owner_node_cert failed authorization for v2 pairing URI: {err}"
            ))
        })?;
    if owner_auth.trust_tier != NodeTrustTier::OwnerDevice {
        return Err(CliError::Usage(format!(
            "`--pairing-uri-v2` requires an `owner_device` certificate (got `{}`)",
            owner_auth.trust_tier
        )));
    }
    if owner_auth.delegation_depth != 0 {
        return Err(CliError::Usage(format!(
            "`--pairing-uri-v2` requires a Root CA depth-0 certificate (got depth {})",
            owner_auth.delegation_depth
        )));
    }
    if verify_now_ms >= owner_auth.expires_at_ms {
        return Err(CliError::Usage(
            "issued owner_node_cert is already expired".to_owned(),
        ));
    }

    let mut seen_peers = BTreeSet::new();
    // Never include the newly invited owner device peer itself in its own `known_peers`.
    seen_peers.insert(owner_peer_id.clone());

    let (rendezvous_url, rendezvous_key_hex) = match rendezvous {
        Some((raw_url, raw_key)) => {
            let clean_url = normalize_rendezvous_v2_url(raw_url)
                .map_err(|err| CliError::Usage(format!("invalid rendezvous_url: {err}")))?;
            if !is_strict_64_lower_hex(raw_key) {
                return Err(CliError::Usage(
                    "invalid rendezvous_key_hex: expected 64 lowercase hex characters".to_owned(),
                ));
            }
            (Some(clean_url), Some(raw_key.to_owned()))
        }
        None => (None, None),
    };

    let mut creds = PairingCredentialsV2 {
        version: PAIRING_CREDENTIALS_V2_VERSION,
        mesh_ca_public_key_hex: token.mesh_ca_public_key_hex.clone(),
        owner_node_cert: token.issued_cert.clone(),
        rendezvous_url,
        rendezvous_key_hex,
        known_peers: Vec::new(),
    };

    // 1. Always add the local (inviter) node first with live direct_addrs and relay_url from the
    //    invite token, failing closed if even the minimal owner + inviter URI exceeds the C-ABI cap.
    if !seen_peers.contains(&token.inviter_peer_id) {
        if token.inviter_cert.claims.peer_id != token.inviter_peer_id {
            return Err(CliError::Usage(
                "local inviter node certificate peer_id mismatch".to_owned(),
            ));
        }
        let inviter_auth = authorizer
            .authorize(
                &token.inviter_cert,
                &token.inviter_peer_id,
                verify_now_ms,
                &Ed25519Verifier,
            )
            .map_err(|err| {
                CliError::Usage(format!(
                    "local inviter node certificate failed authorization: {err}"
                ))
            })?;
        if verify_now_ms >= inviter_auth.expires_at_ms {
            return Err(CliError::Usage(
                "local inviter node certificate is expired".to_owned(),
            ));
        }
        let inviter_relay_url = match token.inviter_relay_url.as_deref() {
            Some(url) => {
                validate_http_relay_url(url)
                    .map_err(|err| CliError::Usage(format!("invalid local relay URL: {err}")))?;
                Some(url.to_owned())
            }
            None => None,
        };
        creds.known_peers.push(PairingKnownPeerV2 {
            peer_id: token.inviter_peer_id.clone(),
            label: token.inviter_label.clone(),
            trust_tier: inviter_auth.trust_tier,
            direct_addrs: sanitize_pairing_direct_addrs(&token.inviter_direct_addrs),
            relay_url: inviter_relay_url,
            cert: token.inviter_cert.clone(),
            endpoint_epoch_ms: 0,
        });
        seen_peers.insert(token.inviter_peer_id.clone());
    }

    let base_len = encoded_pairing_uri_v2_len(&creds)?;
    if base_len > MAX_PAIRING_URI_V2_BYTES {
        return Err(CliError::Usage(format!(
            "minimal v2 pairing URI ({base_len} bytes) exceeds C-ABI limit ({MAX_PAIRING_URI_V2_BYTES} bytes)"
        )));
    }

    // 2. Deterministically append active, non-revoked, cryptographically valid paired peers by
    //    PeerId ONLY while staying within both `MAX_PAIRING_KNOWN_PEERS` and `MAX_PAIRING_URI_V2_BYTES`.
    let mut sorted_peers: Vec<&PeerRecord> = list.peers.iter().collect();
    sorted_peers.sort_by(|a, b| a.peer_id.cmp(&b.peer_id));

    for rec in sorted_peers {
        if creds.known_peers.len() >= MAX_PAIRING_KNOWN_PEERS {
            break;
        }
        if rec.revoked
            || seen_peers.contains(&rec.peer_id)
            || list.revoked_peers.contains(&rec.peer_id)
            || list.revoked_cert_ids.contains(&rec.cert.claims.cert_id)
            || rec.cert.claims.peer_id != rec.peer_id
        {
            continue;
        }
        let Ok(peer_auth) =
            authorizer.authorize(&rec.cert, &rec.peer_id, verify_now_ms, &Ed25519Verifier)
        else {
            continue;
        };
        if peer_auth.trust_tier != rec.trust_tier || verify_now_ms >= peer_auth.expires_at_ms {
            continue;
        }
        let relay_url = rec
            .relay_url
            .as_deref()
            .filter(|url| validate_http_relay_url(url).is_ok())
            .map(str::to_owned);
        creds.known_peers.push(PairingKnownPeerV2 {
            peer_id: rec.peer_id.clone(),
            label: rec.label.clone(),
            trust_tier: rec.trust_tier,
            direct_addrs: sanitize_pairing_direct_addrs(&rec.direct_addrs),
            relay_url,
            cert: rec.cert.clone(),
            endpoint_epoch_ms: 0,
        });
        if encoded_pairing_uri_v2_len(&creds)? > MAX_PAIRING_URI_V2_BYTES {
            creds.known_peers.pop();
            continue;
        }
        seen_peers.insert(rec.peer_id.clone());
    }

    let known_peer_count = creds.known_peers.len();

    let mut json_bytes = serde_json::to_vec(&creds)?;
    let mut encoded = URL_SAFE_NO_PAD.encode(&json_bytes);
    zeroize_bytes(&mut json_bytes);

    let mut raw_uri = String::with_capacity(PAIRING_URI_V2_PREFIX.len() + encoded.len());
    raw_uri.push_str(PAIRING_URI_V2_PREFIX);
    raw_uri.push_str(&encoded);
    zeroize_string(&mut encoded);

    let uri = RedactedPairingUriV2(raw_uri);
    if uri.as_str().len() > MAX_PAIRING_URI_V2_BYTES {
        return Err(CliError::Usage(format!(
            "encoded v2 pairing URI ({} bytes) exceeds C-ABI limit ({MAX_PAIRING_URI_V2_BYTES} bytes)",
            uri.as_str().len()
        )));
    }
    let fragment = uri
        .as_str()
        .strip_prefix(PAIRING_URI_V2_PREFIX)
        .unwrap_or("");
    if fragment.is_empty()
        || uri.as_str().contains('?')
        || fragment.contains('#')
        || uri.as_str().bytes().any(|b| b < 0x20 || b == 0x7f)
    {
        return Err(CliError::Usage(
            "failed to encode valid '#fragment'-only v2 pairing URI".to_owned(),
        ));
    }

    let meta = PairingUriV2Metadata {
        peer_id: owner_peer_id.as_str().to_owned(),
        label: token.issued_cert.claims.label.clone(),
        trust_tier: owner_auth.trust_tier,
        cert_expires_at_ms: owner_auth.expires_at_ms,
        known_peer_count,
    };
    Ok((uri, meta))
}

fn write_and_render_pairing_uri_v2(
    uri: &RedactedPairingUriV2,
    meta: &PairingUriV2Metadata,
    out_path: Option<&Path>,
    as_json: bool,
) -> CliResult<String> {
    if let Some(path) = out_path {
        let mut file_buf = String::with_capacity(uri.as_str().len() + 1);
        file_buf.push_str(uri.as_str());
        file_buf.push('\n');
        let write_res = write_private_file_atomic(path, file_buf.as_bytes());
        zeroize_string(&mut file_buf);
        write_res?;

        if as_json {
            let summary = json!({
                "format": "pairing_uri_v2",
                "version": PAIRING_CREDENTIALS_V2_VERSION,
                "peer_id": meta.peer_id,
                "label": meta.label,
                "trust_tier": meta.trust_tier,
                "cert_expires_at_ms": meta.cert_expires_at_ms,
                "known_peer_count": meta.known_peer_count,
                "out_path": path.display().to_string(),
            });
            return Ok(serde_json::to_string_pretty(&summary)?);
        }

        return Ok(format!(
            "Wrote v2 pairing URI to {} (peer_id={}, label={}, known_peers={})",
            path.display(),
            meta.peer_id,
            meta.label,
            meta.known_peer_count
        ));
    }

    if as_json {
        let payload = json!({
            "format": "pairing_uri_v2",
            "version": PAIRING_CREDENTIALS_V2_VERSION,
            "peer_id": meta.peer_id,
            "label": meta.label,
            "trust_tier": meta.trust_tier,
            "cert_expires_at_ms": meta.cert_expires_at_ms,
            "known_peer_count": meta.known_peer_count,
            "pairing_uri_v2": uri.as_str(),
        });
        return Ok(serde_json::to_string_pretty(&payload)?);
    }

    Ok(uri.as_str().to_owned())
}

fn zeroize_bytes(buf: &mut [u8]) {
    for byte in buf.iter_mut() {
        // SAFETY: `byte` is a valid, aligned mutable reference to a `u8` inside `buf`.
        unsafe { std::ptr::write_volatile(byte, 0) };
    }
    compiler_fence(Ordering::SeqCst);
}

fn zeroize_string(s: &mut String) {
    // SAFETY: zeroing every byte produces valid all-NUL UTF-8 before clearing.
    unsafe { zeroize_bytes(s.as_bytes_mut()) };
    s.clear();
}

async fn run_mesh_join(
    client: &epsilon_daemon::RpcClient,
    args: MeshJoinArgs,
    json_out: bool,
) -> CliResult<()> {
    let raw = read_bounded_inline_or_file(
        args.token,
        args.token_file.as_deref(),
        MAX_MESH_INPUT_BYTES,
        "invite token",
    )?;
    reject_if_pairing_uri_v1(&raw).map_err(CliError::Usage)?;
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

    if json_out {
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

async fn run_mesh_pair(
    client: &epsilon_daemon::RpcClient,
    args: MeshPairArgs,
    json_out: bool,
) -> CliResult<()> {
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
    if json_out {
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

fn parse_pair_v3_ttl_ms(raw: &str) -> CliResult<u64> {
    let ttl_ms = parse_duration_ms(raw)?;
    if ttl_ms == 0 || ttl_ms > MAX_PAIR_V3_TTL_MS {
        return Err(CliError::Usage(format!(
            "`--pair-ttl` must be between 1s and {}s (got `{raw}`)",
            MAX_PAIR_V3_TTL_MS / 1000
        )));
    }
    Ok(ttl_ms)
}

/// Ensure the local daemon has an initialized Personal Mesh identity, automatically initializing
/// a Personal Mesh Root CA on fresh (uninitialized) nodes during host/initiator pairing flows.
///
/// Security invariants:
/// - NEVER overwrites or mutates an already-initialized node (whether Root CA or joined peer).
/// - MUST NOT be called from joiner flows (`epsilon pair join`, `epsilon mesh pair --uri`,
///   `epsilon mesh join`).
pub async fn ensure_local_mesh_ca_initialized(
    client: &epsilon_daemon::RpcClient,
) -> CliResult<Option<String>> {
    let status = client.call("mesh.status", json!({})).await?;
    let initialized = status["initialized"].as_bool().unwrap_or(false);
    let has_root_ca = status["has_root_ca"].as_bool().unwrap_or(false);
    if initialized || has_root_ca {
        return Ok(None);
    }

    let label = detect_default_auto_ca_label();
    match client
        .call(
            "mesh.init",
            json!({
                "label": label,
                "ttl_ms": DEFAULT_ROOT_NODE_CERT_TTL_MS,
            }),
        )
        .await
    {
        Ok(_) => Ok(Some(label)),
        Err(err)
            if err
                .to_string()
                .to_ascii_lowercase()
                .contains("already initialized") =>
        {
            // Concurrent initializer won the race; re-check status fail-closed.
            let refreshed = client.call("mesh.status", json!({})).await?;
            if refreshed["initialized"].as_bool().unwrap_or(false)
                || refreshed["has_root_ca"].as_bool().unwrap_or(false)
            {
                Ok(None)
            } else {
                Err(err.into())
            }
        }
        Err(err) => Err(err.into()),
    }
}

/// Emit the single-line auto-CA notice to human stdout, or to stderr in `--json` mode so stdout
/// stays 100% pure parseable JSON.
pub(crate) fn emit_auto_ca_notice<W: Write>(
    label: &str,
    json_mode: bool,
    out: &mut W,
) -> io::Result<()> {
    if json_mode {
        eprintln!("Initialized Personal Mesh Root CA (label: {label})");
        Ok(())
    } else {
        writeln!(out, "Initialized Personal Mesh Root CA (label: {label})")
    }
}

pub(crate) async fn run_mesh_pair_v3_host(
    client: &epsilon_daemon::RpcClient,
    cmd: &MeshPairArgs,
    json_out: bool,
) -> CliResult<()> {
    let ttl_ms = match cmd.pair_ttl.as_deref() {
        Some(raw) => parse_pair_v3_ttl_ms(raw)?,
        None => DEFAULT_PAIR_V3_TTL_MS,
    };
    let tier = cmd
        .tier
        .map(NodeTrustTier::from)
        .unwrap_or(NodeTrustTier::OwnerDevice);
    for slug in &cmd.projects {
        ProjectSlug::parse(slug).map_err(CliError::Usage)?;
    }
    if let Some(ref relay_url) = cmd.relay_url {
        validate_http_relay_url(relay_url)
            .map_err(|err| CliError::Usage(format!("invalid `--relay-url`: {err}")))?;
    }
    let cert_ttl_ms = match cmd.ttl.as_deref() {
        Some(raw) => Some(parse_node_ttl_ms(raw)?),
        None => None,
    };

    let auto_ca_label = ensure_local_mesh_ca_initialized(client).await?;
    if let Some(ref label) = auto_ca_label {
        let mut stdout = io::stdout();
        emit_auto_ca_notice(label, json_out, &mut stdout)?;
    }

    let mut payload = Map::new();
    payload.insert("ttl_ms".to_owned(), json!(ttl_ms));
    payload.insert("trust_tier".to_owned(), json!(tier));
    payload.insert(
        "can_enroll_ephemeral".to_owned(),
        json!(cmd.can_enroll_ephemeral),
    );
    payload.insert("allowed_projects".to_owned(), json!(cmd.projects));
    if let Some(ref label) = cmd.label {
        payload.insert("label".to_owned(), json!(label));
    }
    if let Some(ref relay_url) = cmd.relay_url {
        payload.insert("relay_url".to_owned(), json!(relay_url));
    }
    if let Some(cert_ttl) = cert_ttl_ms {
        payload.insert("cert_ttl_ms".to_owned(), json!(cert_ttl));
    }

    let started = client
        .call("mesh.pair.start", Value::Object(payload))
        .await?;
    let session_id = started["session_id"]
        .as_str()
        .ok_or_else(|| CliError::Usage("mesh.pair.start response missing session_id".to_owned()))?
        .to_owned();
    let pairing_uri = started["pairing_uri"]
        .as_str()
        .ok_or_else(|| CliError::Usage("mesh.pair.start response missing pairing_uri".to_owned()))?
        .to_owned();
    let expires_at_ms = started["expires_at_ms"].as_u64().unwrap_or(0);

    if let Some(ref svg_path) = cmd.qr_svg {
        let qr = QrCode::encode_auto(pairing_uri.as_bytes())
            .map_err(|err| CliError::Usage(format!("failed encoding v3 QR code: {err}")))?;
        let mut svg = qr.to_svg(DEFAULT_QR_QUIET_ZONE);
        let res = write_private_file_atomic(svg_path, svg.as_bytes());
        zeroize_string(&mut svg);
        res?;
    }

    // Non-interactive JSON mode returns the session immediately so scripts/tests can drive
    // `mesh.pair.status` + `mesh.pair.confirm` asynchronously.
    if json_out && !cmd.confirm_sas {
        let mut out = started.clone();
        out["auto_initialized_ca"] = json!(auto_ca_label.is_some());
        if let Some(ref svg_path) = cmd.qr_svg {
            out["qr_svg_path"] = json!(svg_path.display().to_string());
        }
        return print_json(&out);
    }

    if !cmd.no_qr {
        let qr = QrCode::encode_auto(pairing_uri.as_bytes())
            .map_err(|err| CliError::Usage(format!("failed encoding v3 QR code: {err}")))?;
        println!(
            "Scan this QR code on the joining device (expires in {}s):",
            ttl_ms / 1000
        );
        println!("{}", qr.to_terminal_utf8(DEFAULT_QR_QUIET_ZONE));
    } else {
        println!(
            "Device pairing session started (expires in {}s):",
            ttl_ms / 1000
        );
    }
    println!("session_id: {session_id}");
    println!("pairing_uri: {pairing_uri}");
    if let Some(ref svg_path) = cmd.qr_svg {
        println!("qr_svg: {}", svg_path.display());
    }
    println!("Waiting for joiner connection...");

    // Poll `mesh.pair.status` until a joiner connects or session expires/cancels.
    let ctrl_c = async {
        let _ = tokio::signal::ctrl_c().await;
    };
    tokio::pin!(ctrl_c);
    let awaiting: PairV3SessionStatus = loop {
        let raw_status = tokio::select! {
            biased;
            () = &mut ctrl_c => {
                let _ = client
                    .call("mesh.pair.cancel", json!({ "session_id": session_id }))
                    .await;
                println!("Pairing cancelled.");
                return Err(CliError::Cancelled(
                    "device pairing cancelled by user".to_owned(),
                ));
            }
            res = client.call("mesh.pair.status", json!({ "session_id": session_id })) => {
                res?
            }
        };
        let status: PairV3SessionStatus = serde_json::from_value(raw_status)
            .map_err(|err| CliError::Usage(format!("invalid mesh.pair.status response: {err}")))?;
        match status.state {
            PairV3SessionState::Pending => {
                let now_ms = SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .map(|d| d.as_millis() as u64)
                    .unwrap_or(0);
                if expires_at_ms > 0 && now_ms >= expires_at_ms {
                    return Err(CliError::Usage(
                        "pairing session expired before any device connected".to_owned(),
                    ));
                }
                tokio::select! {
                    biased;
                    () = &mut ctrl_c => {
                        let _ = client
                            .call("mesh.pair.cancel", json!({ "session_id": session_id }))
                            .await;
                        println!("Pairing cancelled.");
                        return Err(CliError::Cancelled(
                            "device pairing cancelled by user".to_owned(),
                        ));
                    }
                    () = tokio::time::sleep(Duration::from_millis(250)) => {}
                }
            }
            PairV3SessionState::AwaitingSasConfirm => break status,
            PairV3SessionState::Expired => {
                return Err(CliError::Usage(
                    "pairing session expired before any device connected".to_owned(),
                ));
            }
            PairV3SessionState::Cancelled => {
                return Err(CliError::Usage("pairing session was cancelled".to_owned()));
            }
            PairV3SessionState::Rejected => {
                return Err(CliError::Usage(format!(
                    "pairing session rejected: {}",
                    status.failure_reason.as_deref().unwrap_or("unknown reason")
                )));
            }
            PairV3SessionState::Confirmed | PairV3SessionState::Completed => {
                if json_out {
                    return print_json(&json!({ "status": status }));
                }
                println!("Pairing session {session_id} already completed.");
                return Ok(());
            }
        }
    };

    let sas_display = awaiting
        .sas_display
        .as_deref()
        .or(awaiting.sas_code.as_deref())
        .unwrap_or("<unavailable>");
    let joiner_peer = awaiting
        .joiner_peer_id
        .as_ref()
        .map(|p| p.as_str())
        .unwrap_or("<unknown>");
    println!("Joiner connected: {joiner_peer}");
    println!("6-digit SAS verification code: {sas_display}");

    let confirmed = if cmd.confirm_sas {
        true
    } else {
        print!("Confirm this 6-digit code matches the joining device? [y/N]: ");
        let _ = io::stdout().flush();
        let mut answer = String::new();
        io::stdin().read_line(&mut answer)?;
        matches!(answer.trim().to_ascii_lowercase().as_str(), "y" | "yes")
    };

    let mut confirm_payload = Map::new();
    confirm_payload.insert("session_id".to_owned(), json!(session_id));
    confirm_payload.insert("confirm".to_owned(), json!(confirmed));
    if let Some(ref sas_code) = cmd.sas {
        confirm_payload.insert("sas_code".to_owned(), json!(sas_code));
    } else if confirmed && let Some(ref code) = awaiting.sas_code {
        confirm_payload.insert("sas_code".to_owned(), json!(code));
    }
    if let Some(ref label) = cmd.label {
        confirm_payload.insert("label".to_owned(), json!(label));
    }

    let result = client
        .call("mesh.pair.confirm", Value::Object(confirm_payload))
        .await?;
    if json_out {
        return print_json(&result);
    }
    if confirmed {
        let peer_label = result["peer"]["label"].as_str().unwrap_or("");
        println!(
            "Paired device '{peer_label}' ({joiner_peer}, tier={tier}) via ephemeral v3 pairing."
        );
    } else {
        println!("Rejected pairing session {session_id}.");
    }
    Ok(())
}

async fn run_mesh_pair_v3_confirm(
    client: &epsilon_daemon::RpcClient,
    cmd: &MeshPairArgs,
    json_out: bool,
) -> CliResult<()> {
    let session_id = cmd.session_id.as_deref().ok_or_else(|| {
        CliError::Usage(
            "`--confirm-sas` with an existing session requires `--session-id <ID>`".to_owned(),
        )
    })?;
    let mut payload = Map::new();
    payload.insert("session_id".to_owned(), json!(session_id));
    payload.insert("confirm".to_owned(), json!(true));
    if let Some(ref sas) = cmd.sas {
        payload.insert("sas_code".to_owned(), json!(sas));
    }
    if let Some(ref label) = cmd.label {
        payload.insert("label".to_owned(), json!(label));
    }
    let result = client
        .call("mesh.pair.confirm", Value::Object(payload))
        .await?;
    if json_out {
        return print_json(&result);
    }
    println!(
        "Confirmed pairing session {session_id} (peer={})",
        result["peer"]["peer_id"].as_str().unwrap_or("")
    );
    Ok(())
}

async fn run_mesh_pair_v3_cancel(
    client: &epsilon_daemon::RpcClient,
    cmd: &MeshPairArgs,
    json_out: bool,
) -> CliResult<()> {
    let session_id = cmd
        .session_id
        .as_deref()
        .ok_or_else(|| CliError::Usage("`--cancel` requires `--session-id <ID>`".to_owned()))?;
    let result = client
        .call("mesh.pair.cancel", json!({ "session_id": session_id }))
        .await?;
    if json_out {
        return print_json(&result);
    }
    println!("Cancelled pairing session {session_id}.");
    Ok(())
}

pub(crate) async fn run_mesh_pair_v3_join(
    client: &epsilon_daemon::RpcClient,
    cmd: &MeshPairArgs,
    json_out: bool,
) -> CliResult<()> {
    let uri = cmd
        .uri
        .as_deref()
        .ok_or_else(|| CliError::Usage("missing `--uri <URI>`".to_owned()))?;
    reject_if_pairing_uri_v1(uri).map_err(CliError::Usage)?;
    parse_pairing_uri_v3(uri).map_err(|err| CliError::Usage(err.to_string()))?;

    let mut payload = Map::new();
    payload.insert("uri".to_owned(), json!(uri));
    if let Some(ref label) = cmd.label {
        payload.insert("label".to_owned(), json!(label));
    }
    let result = client
        .call("mesh.pair.join", Value::Object(payload))
        .await?;
    if json_out {
        return print_json(&result);
    }
    println!(
        "Paired with host '{}' ({}) [SAS {}]",
        result["host_label"].as_str().unwrap_or(""),
        result["host_peer_id"].as_str().unwrap_or(""),
        result["sas_display"].as_str().unwrap_or(""),
    );
    Ok(())
}

pub(crate) async fn run_mesh_pair_offline_v2(
    client: &epsilon_daemon::RpcClient,
    cmd: &MeshPairArgs,
    json_out: bool,
) -> CliResult<()> {
    let peer = cmd.peer.as_deref().ok_or_else(|| {
        CliError::Usage("`--offline` v2 fallback requires `--peer <PEER_ID>`".to_owned())
    })?;
    let label = cmd.label.as_deref().ok_or_else(|| {
        CliError::Usage("`--offline` v2 fallback requires `--label <NAME>`".to_owned())
    })?;
    let tier = cmd
        .tier
        .map(NodeTrustTier::from)
        .unwrap_or(NodeTrustTier::OwnerDevice);
    validate_pairing_uri_v2_invite_args(tier, cmd.can_enroll_ephemeral)?;
    let rendezvous_pair = validate_optional_rendezvous_pair(
        cmd.rendezvous_url.as_deref(),
        cmd.rendezvous_key.as_deref(),
    )?;
    if let Some(ref relay_url) = cmd.relay_url {
        validate_http_relay_url(relay_url)
            .map_err(|err| CliError::Usage(format!("invalid `--relay-url`: {err}")))?;
    }
    let ttl_ms = match cmd.ttl.as_deref() {
        Some(raw) => parse_node_ttl_ms(raw)?,
        None => DEFAULT_NODE_INVITE_TTL_MS,
    };

    if let Some(auto_label) = ensure_local_mesh_ca_initialized(client).await? {
        let mut stdout = io::stdout();
        emit_auto_ca_notice(&auto_label, json_out, &mut stdout)?;
    }

    let mut payload = Map::new();
    payload.insert("peer_id".to_owned(), json!(peer));
    payload.insert("label".to_owned(), json!(label));
    payload.insert("trust_tier".to_owned(), json!(tier));
    payload.insert("can_enroll_ephemeral".to_owned(), json!(false));
    payload.insert("allowed_projects".to_owned(), json!(cmd.projects));
    payload.insert("ttl_ms".to_owned(), json!(ttl_ms));
    if let Some(ref relay_url) = cmd.relay_url {
        payload.insert("relay_url".to_owned(), json!(relay_url));
    }

    let result = client.call("mesh.invite", Value::Object(payload)).await?;
    let token: MeshInviteToken =
        serde_json::from_value(result["token"].clone()).map_err(|err| {
            CliError::Usage(format!(
                "daemon `mesh.invite` returned invalid MeshInviteToken: {err}"
            ))
        })?;
    let list_result = client.call("mesh.list", json!({})).await?;
    let list_snapshot = parse_mesh_list_for_pairing(&list_result)?;
    let now_ms = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0);

    let (uri, meta) = build_pairing_uri_v2_with_rendezvous(
        &token,
        &list_snapshot,
        now_ms,
        rendezvous_pair
            .as_ref()
            .map(|(u, k)| (u.as_str(), k.as_str())),
    )?;

    if let Some(ref svg_path) = cmd.qr_svg {
        let qr = QrCode::encode_auto(uri.as_str().as_bytes())
            .map_err(|err| CliError::Usage(format!("failed encoding v2 QR code: {err}")))?;
        let mut svg = qr.to_svg(DEFAULT_QR_QUIET_ZONE);
        let res = write_private_file_atomic(svg_path, svg.as_bytes());
        zeroize_string(&mut svg);
        res?;
    }

    let mut rendered = write_and_render_pairing_uri_v2(&uri, &meta, cmd.out.as_deref(), json_out)?;
    if cmd.out.is_none() && !json_out && !cmd.no_qr {
        let qr = QrCode::encode_auto(uri.as_str().as_bytes())
            .map_err(|err| CliError::Usage(format!("failed encoding v2 QR code: {err}")))?;
        println!("{}", qr.to_terminal_utf8(DEFAULT_QR_QUIET_ZONE));
    }
    println!("{rendered}");
    zeroize_string(&mut rendered);
    drop(uri);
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
    accept_host_key: bool,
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
/// and `epsilon bootstrap <host>` / `epsilon --ssh <host> mesh bootstrap` (`[D66]`, `[D67]`, `PR-08`).
async fn perform_mesh_pair_ssh(
    local_client: &epsilon_daemon::RpcClient,
    local_auth: LocalMeshAuthority,
    req: &MeshPairSshRequest<'_>,
) -> CliResult<Value> {
    let remote_conn = connect_ssh_client_with_policy(
        req.host,
        req.ssh_key,
        req.ssh_port,
        req.ssh_user,
        req.accept_host_key,
    )
    .await
    .map_err(|err| {
        let msg = err.to_string();
        if !req.accept_host_key && is_ssh_host_key_verification_failure(&msg) {
            CliError::Usage(format!("{msg}\n{}", format_ssh_host_key_hint(req.host)))
        } else {
            CliError::Ssh(err)
        }
    })?;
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

pub(crate) async fn run_mesh_pair_ssh(
    host: &str,
    ssh_key: Option<&Path>,
    endpoints: &DaemonEndpoints,
    autostart: bool,
    args: MeshPairArgs,
    json_out: bool,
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
                "cannot specify both 'user@host' and explicit `--user` / `--ssh-user`".to_owned(),
            ));
        }
    }
    if let Some(resolved_key) = resolve_ssh_key(ssh_key) {
        validate_ssh_key_path(&resolved_key)?;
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
    if let Some(auto_label) = ensure_local_mesh_ca_initialized(&local_client).await? {
        let mut stdout = io::stdout();
        emit_auto_ca_notice(&auto_label, json_out, &mut stdout)?;
    }
    let local_auth = verify_local_mesh_enrollment_authority(&local_client, tier).await?;
    let req = MeshPairSshRequest {
        host,
        ssh_key,
        ssh_port: args.ssh_port,
        ssh_user: args.ssh_user.as_deref(),
        accept_host_key: false,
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

    if json_out {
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

/// Structured output parsed from [`REMOTE_BOOTSTRAP_PROBE_SCRIPT`] (Step 1).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct RemoteBootstrapProbe {
    pub epsilon_bin: Option<String>,
    pub has_nix: bool,
    pub remote_os: String,
    pub remote_arch: String,
    pub has_remote_env: bool,
}

/// Parse structured `KEY=VALUE` output produced by [`REMOTE_BOOTSTRAP_PROBE_SCRIPT`] fail-closed.
pub fn parse_remote_bootstrap_probe(stdout: &str) -> CliResult<RemoteBootstrapProbe> {
    let mut epsilon_bin: Option<Option<String>> = None;
    let mut has_nix: Option<bool> = None;
    let mut remote_os: Option<String> = None;
    let mut remote_arch: Option<String> = None;
    let mut has_remote_env: Option<bool> = None;

    for raw_line in stdout.lines() {
        let line = raw_line.trim_end_matches('\r');
        let Some((key, val)) = line.split_once('=') else {
            continue;
        };
        if val.chars().any(|c| c == '\0' || c.is_control()) {
            return Err(CliError::Usage(format!(
                "remote bootstrap probe returned control characters for '{key}'"
            )));
        }
        match key {
            "EPSILON_BIN" => {
                let trimmed = val.trim();
                epsilon_bin = Some(if trimmed.is_empty() {
                    None
                } else {
                    Some(trimmed.to_owned())
                });
            }
            "HAS_NIX" => match val.trim() {
                "0" => has_nix = Some(false),
                "1" => has_nix = Some(true),
                other => {
                    return Err(CliError::Usage(format!(
                        "remote bootstrap probe returned invalid HAS_NIX='{other}'"
                    )));
                }
            },
            "REMOTE_OS" => {
                let trimmed = val.trim();
                if !trimmed.is_empty() {
                    remote_os = Some(trimmed.to_owned());
                }
            }
            "REMOTE_ARCH" => {
                let trimmed = val.trim();
                if !trimmed.is_empty() {
                    remote_arch = Some(trimmed.to_owned());
                }
            }
            "HAS_REMOTE_ENV" => match val.trim() {
                "0" => has_remote_env = Some(false),
                "1" => has_remote_env = Some(true),
                other => {
                    return Err(CliError::Usage(format!(
                        "remote bootstrap probe returned invalid HAS_REMOTE_ENV='{other}'"
                    )));
                }
            },
            _ => {}
        }
    }

    let epsilon_bin = epsilon_bin.ok_or_else(|| {
        CliError::Usage("remote bootstrap probe output missing EPSILON_BIN".to_owned())
    })?;
    let has_nix = has_nix.ok_or_else(|| {
        CliError::Usage("remote bootstrap probe output missing HAS_NIX".to_owned())
    })?;
    let remote_os = remote_os.ok_or_else(|| {
        CliError::Usage("remote bootstrap probe output missing REMOTE_OS".to_owned())
    })?;
    let remote_arch = remote_arch.ok_or_else(|| {
        CliError::Usage("remote bootstrap probe output missing REMOTE_ARCH".to_owned())
    })?;
    let has_remote_env = has_remote_env.ok_or_else(|| {
        CliError::Usage("remote bootstrap probe output missing HAS_REMOTE_ENV".to_owned())
    })?;

    Ok(RemoteBootstrapProbe {
        epsilon_bin,
        has_nix,
        remote_os,
        remote_arch,
        has_remote_env,
    })
}

/// Validate a local binary for `epsilon bootstrap <host> --binary <PATH>` fail-closed (regular
/// non-symlink file, non-empty, within [`MAX_REMOTE_BOOTSTRAP_BINARY_BYTES`]) and return its
/// raw bytes paired with its lowercase hex SHA-256 digest (`PR-08`).
pub fn read_validated_bootstrap_binary(path: &Path) -> CliResult<(Vec<u8>, String)> {
    let meta = fs::symlink_metadata(path).map_err(|err| {
        CliError::Usage(format!(
            "cannot inspect `--binary` '{}': {err}",
            path.display()
        ))
    })?;
    if meta.file_type().is_symlink() {
        return Err(CliError::Usage(format!(
            "`--binary` '{}' must be a regular file, not a symlink",
            path.display()
        )));
    }
    if !meta.file_type().is_file() {
        return Err(CliError::Usage(format!(
            "`--binary` '{}' must be a regular file",
            path.display()
        )));
    }
    if meta.len() == 0 {
        return Err(CliError::Usage(format!(
            "`--binary` '{}' must not be empty",
            path.display()
        )));
    }
    if meta.len() > MAX_REMOTE_BOOTSTRAP_BINARY_BYTES {
        return Err(CliError::Usage(format!(
            "`--binary` '{}' ({} bytes) exceeds maximum allowed size ({MAX_REMOTE_BOOTSTRAP_BINARY_BYTES} bytes)",
            path.display(),
            meta.len()
        )));
    }
    let file = fs::File::open(path).map_err(|err| {
        CliError::Usage(format!(
            "cannot open `--binary` '{}': {err}",
            path.display()
        ))
    })?;
    let mut bytes = Vec::with_capacity(meta.len() as usize);
    let mut limited = file.take(MAX_REMOTE_BOOTSTRAP_BINARY_BYTES + 1);
    limited.read_to_end(&mut bytes).map_err(|err| {
        CliError::Usage(format!(
            "cannot read `--binary` '{}': {err}",
            path.display()
        ))
    })?;
    if bytes.is_empty() {
        return Err(CliError::Usage(format!(
            "`--binary` '{}' must not be empty",
            path.display()
        )));
    }
    if (bytes.len() as u64) > MAX_REMOTE_BOOTSTRAP_BINARY_BYTES {
        return Err(CliError::Usage(format!(
            "`--binary` '{}' exceeds maximum allowed size ({MAX_REMOTE_BOOTSTRAP_BINARY_BYTES} bytes)",
            path.display()
        )));
    }
    let sha256 = epsilon_crypto::sha256_hex(&bytes);
    Ok((bytes, sha256))
}

/// Build the constant POSIX remote shell command for `--binary <PATH>` upload, passing the
/// validated 64-hex-char SHA-256 digest strictly as positional parameter `$1` while binary bytes
/// stream over SSH stdin (`PR-08`).
pub fn build_remote_binary_install_command(expected_sha256: &str) -> CliResult<String> {
    if expected_sha256.len() != 64
        || !expected_sha256
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
    {
        return Err(CliError::Usage(format!(
            "invalid SHA-256 digest '{expected_sha256}': expected 64 lowercase hex characters"
        )));
    }
    Ok(format!(
        "sh -c {} epsilon-install {}",
        posix_single_quote(REMOTE_BINARY_INSTALL_SCRIPT),
        posix_single_quote(expected_sha256)
    ))
}

/// Selected Step 2 remote install strategy for `epsilon bootstrap <host>`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BootstrapInstallPlan {
    /// Path A: Install via Nix flake (`--flake <REF>` or `$EPSILON_BOOTSTRAP_FLAKE`).
    Flake(String),
    /// Path B: Direct SHA-256 verified binary upload over SSH stdin (`--binary <PATH>`).
    Binary { sha256: String },
    /// Path C fast path: Reuse `epsilon` already installed on the remote host (zero Nix!).
    ReuseExisting(String),
}

/// Format an actionable error when default zero-flag `epsilon bootstrap <host>` finds no
/// preinstalled `epsilon` binary on the remote host.
pub fn build_missing_remote_epsilon_error(host: &str, probe: &RemoteBootstrapProbe) -> String {
    let nix_note = if probe.has_nix {
        "nix was detected on the remote host"
    } else {
        "nix was not detected on the remote host"
    };
    let mut msg = format!(
        "`epsilon` is not yet installed on '{host}' (detected {}/{}; {nix_note}).\nChoose one install method and re-run:\n  1. Direct binary upload (no Nix required): epsilon bootstrap {host} --binary <path-to-epsilon>",
        probe.remote_os, probe.remote_arch
    );
    if probe.has_nix {
        msg.push_str(&format!(
            "\n  2. Nix flake install:                      epsilon bootstrap {host} --flake <flake-ref>\n     (or export {ENV_EPSILON_BOOTSTRAP_FLAKE}=<flake-ref>)"
        ));
    } else {
        msg.push_str(&format!(
            "\n  2. Or install Nix on '{host}' and run:      epsilon bootstrap {host} --flake <flake-ref>\n     (or export {ENV_EPSILON_BOOTSTRAP_FLAKE}=<flake-ref>)"
        ));
    }
    msg
}

/// Resolve Step 2 remote install strategy from explicit CLI flags, ambient
/// `$EPSILON_BOOTSTRAP_FLAKE`, and the Step 1 [`RemoteBootstrapProbe`] (`[D59]`, `PR-08`).
pub fn plan_bootstrap_install(
    host: &str,
    cli_flake: Option<&str>,
    binary_sha256: Option<&str>,
    env_flake: Option<&str>,
    probe: &RemoteBootstrapProbe,
) -> CliResult<BootstrapInstallPlan> {
    if cli_flake.is_some() && binary_sha256.is_some() {
        return Err(CliError::Usage(
            "`--flake` and `--binary` are mutually exclusive".to_owned(),
        ));
    }
    if let Some(flake) = cli_flake {
        validate_flake_ref(flake)?;
        return Ok(BootstrapInstallPlan::Flake(flake.to_owned()));
    }
    if let Some(sha) = binary_sha256 {
        return Ok(BootstrapInstallPlan::Binary {
            sha256: sha.to_owned(),
        });
    }
    if let Some(flake) = env_flake.map(str::trim).filter(|s| !s.is_empty()) {
        validate_flake_ref(flake)?;
        return Ok(BootstrapInstallPlan::Flake(flake.to_owned()));
    }
    if let Some(ref existing_bin) = probe.epsilon_bin {
        return Ok(BootstrapInstallPlan::ReuseExisting(existing_bin.clone()));
    }
    Err(CliError::Usage(build_missing_remote_epsilon_error(
        host, probe,
    )))
}

/// Decision for syncing `daemon.env` to the remote host in Step 3 (`PR-08` no-clobber default).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BootstrapEnvSyncPlan {
    StreamExplicit(PathBuf),
    StreamLocalDefault(PathBuf),
    SkipDisabled,
    PreserveExistingRemote,
    SkipNoLocalEnv,
}

/// Pure decision function for Step 3 `daemon.env` streaming with safe no-clobber default.
pub fn plan_bootstrap_env_sync(
    explicit_env_file: Option<&Path>,
    no_env: bool,
    force_env: bool,
    has_remote_env: bool,
    local_default_env_path: &Path,
    local_default_env_exists: bool,
) -> BootstrapEnvSyncPlan {
    if let Some(path) = explicit_env_file {
        return BootstrapEnvSyncPlan::StreamExplicit(path.to_path_buf());
    }
    if no_env {
        return BootstrapEnvSyncPlan::SkipDisabled;
    }
    if has_remote_env && !force_env {
        return BootstrapEnvSyncPlan::PreserveExistingRemote;
    }
    if local_default_env_exists {
        return BootstrapEnvSyncPlan::StreamLocalDefault(local_default_env_path.to_path_buf());
    }
    BootstrapEnvSyncPlan::SkipNoLocalEnv
}

/// Sanitize a local hostname candidate for automatic Root CA initialization, falling back to
/// `"owner-device"`.
pub fn sanitize_owner_device_label(raw: Option<&str>) -> String {
    let Some(candidate) = raw.map(str::trim).filter(|s| !s.is_empty()) else {
        return "owner-device".to_owned();
    };
    let mut slug: String = candidate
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
        "owner-device".to_owned()
    } else {
        slug
    }
}

fn default_bootstrap_owner_label() -> String {
    let raw = std::env::var("HOSTNAME")
        .ok()
        .or_else(|| fs::read_to_string("/etc/hostname").ok());
    sanitize_owner_device_label(raw.as_deref())
}

/// Build the valid inbound execution policy hint emitted after remote bootstrap (`[D68]`).
pub fn build_bootstrap_inbound_policy_hint(host: &str, local_peer_id: &str) -> String {
    format!(
        "inbound-policy.json remains fail-closed by default; to allow inbound remote dispatch run: epsilon --ssh {host} policy set --peer {local_peer_id} ask"
    )
}

/// Build concrete NAT/UDP/relay remediation guidance when post-bootstrap QUIC verification fails.
pub fn build_quic_verify_remediation(
    host: &str,
    label: &str,
    iroh_port: Option<u16>,
    verify_error: Option<&str>,
) -> String {
    let udp_line = match iroh_port {
        Some(port) => format!(
            "  1. Firewall / NAT: allow UDP port {port} inbound/outbound on '{host}' (configured via --iroh-port {port})."
        ),
        None => format!(
            "  1. Firewall / NAT: allow UDP traffic for iroh QUIC on '{host}' (or re-run with `--iroh-port <PORT>` and open that UDP port)."
        ),
    };
    let mut out = String::new();
    if let Some(err) = verify_error.map(str::trim).filter(|s| !s.is_empty()) {
        out.push_str(&format!(
            "QUIC mTLS verification failed for '{label}': {err}\n"
        ));
    } else {
        out.push_str(&format!("QUIC mTLS verification failed for '{label}'.\n"));
    }
    out.push_str("Remediation:\n");
    out.push_str(&udp_line);
    out.push('\n');
    out.push_str(
        "  2. Relay: if direct UDP is blocked by NAT/firewall, configure a relay with `epsilon mesh relay set <domain>` (and ensure `--iroh-relay` is not `local`).\n",
    );
    out.push_str(&format!(
        "  3. Remote daemon: inspect health over SSH with `epsilon --ssh {host} daemon status`.\n"
    ));
    out.push_str(&format!(
        "  4. Offline / restricted network: re-run with `--no-verify` to skip live QUIC verification (`epsilon bootstrap {host} --no-verify`)."
    ));
    out
}

fn emit_stderr_line(line: &str) {
    let mut stderr = io::stderr();
    let _ = writeln!(stderr, "{line}");
    let _ = stderr.flush();
}

fn enrich_bootstrap_ssh_error(
    host: &str,
    accept_host_key: bool,
    base_msg: String,
    raw_stderr_or_err: &str,
) -> CliError {
    if !accept_host_key && is_ssh_host_key_verification_failure(raw_stderr_or_err) {
        CliError::Usage(format!("{base_msg}\n{}", format_ssh_host_key_hint(host)))
    } else {
        CliError::Usage(base_msg)
    }
}

/// Ensure the local daemon has Personal Mesh enrollment authority for remote bootstrap.
///
/// If the local daemon is completely uninitialized (`!initialized && !has_root_ca`), automatically
/// initializes a Personal Mesh Root CA (`mesh.init`) with a sanitized hostname label (fallback
/// `"owner-device"`) BEFORE touching the remote host, emitting a 1-line notice on stderr.
/// Never overwrites an existing Root CA or delegated DevServer certificate (`PR-08`).
async fn ensure_local_mesh_enrollment_authority_for_bootstrap(
    local_client: &epsilon_daemon::RpcClient,
    tier: NodeTrustTier,
) -> CliResult<(LocalMeshAuthority, bool)> {
    let local_status = local_client
        .call("mesh.status", json!({ "ensure_listener": true }))
        .await?;
    let local_initialized = local_status["initialized"].as_bool().unwrap_or(false);
    let local_has_root_ca = local_status["has_root_ca"].as_bool().unwrap_or(false);

    let mut auto_initialized = false;
    if !local_initialized && !local_has_root_ca {
        let owner_label = default_bootstrap_owner_label();
        let _ = local_client
            .call(
                "mesh.init",
                json!({
                    "label": owner_label,
                    "ttl_ms": DEFAULT_ROOT_NODE_CERT_TTL_MS,
                }),
            )
            .await?;
        emit_stderr_line(&format!(
            "Initialized local Personal Mesh Root CA (label: {owner_label})"
        ));
        auto_initialized = true;
    }

    let auth = verify_local_mesh_enrollment_authority(local_client, tier).await?;
    Ok((auth, auto_initialized))
}

/// Build the remote `epsilon daemon install` shell command for Step 3 of remote SSH push bootstrap.
///
/// Searches `$HOME/.local/bin` alongside Nix/system paths so `--binary`, `--flake`, and
/// preinstalled paths all work seamlessly. Never places secret environment file contents in argv;
/// secret bytes are streamed strictly via SSH stdin when `has_env_stdin` is `true` (`PR-08`).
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
        r#"PATH="$HOME/.local/bin:$HOME/.nix-profile/bin:/nix/var/nix/profiles/default/bin:/run/current-system/sw/bin:/usr/local/bin:$PATH" exec epsilon daemon install --service "#,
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
    global_ssh_key: Option<&Path>,
    cmd: MeshBootstrapArgs,
    json_out: bool,
) -> CliResult<()> {
    match transport {
        DaemonTransport::SshFallback { host, identity_key } => {
            if cmd.local {
                return Err(CliError::Usage(
                    "`epsilon mesh bootstrap` cannot combine `--local` with `--ssh <host>`"
                        .to_owned(),
                ));
            }
            if cmd.host.is_some() {
                return Err(CliError::Usage(
                    "`epsilon mesh bootstrap` cannot combine positional `<HOST>` with global `--ssh <host>`"
                        .to_owned(),
                ));
            }
            let effective_key = cmd
                .key
                .as_deref()
                .or(identity_key.as_deref())
                .map(Path::to_path_buf);
            return run_mesh_bootstrap_remote(
                host,
                effective_key.as_deref(),
                endpoints,
                autostart,
                cmd,
                json_out,
            )
            .await;
        }
        DaemonTransport::IrohMesh { .. } => {
            transport.require_local("mesh bootstrap")?;
        }
        DaemonTransport::LocalSocket { .. } => {}
    }
    if cmd.local {
        if global_ssh_key.is_some() {
            return Err(CliError::Usage(
                "`--ssh-key` cannot be used with `mesh bootstrap --local`".to_owned(),
            ));
        }
        return run_mesh_bootstrap_local(endpoints, cmd, json_out).await;
    }
    if let Some(host) = cmd.host.clone() {
        let effective_key = cmd.key.as_deref().or(global_ssh_key).map(Path::to_path_buf);
        return run_mesh_bootstrap_remote(
            &host,
            effective_key.as_deref(),
            endpoints,
            autostart,
            cmd,
            json_out,
        )
        .await;
    }
    Err(CliError::Usage(
        "`epsilon mesh bootstrap` requires `<HOST>`, `--ssh <host>`, or `--local` (on-host bootstrap)"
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
        bad.push("--port/--ssh-port");
    }
    if cmd.ssh_user.is_some() {
        bad.push("--user/--ssh-user");
    }
    if cmd.key.is_some() {
        bad.push("--key");
    }
    if cmd.accept_host_key {
        bad.push("--accept-host-key");
    }
    if cmd.no_env {
        bad.push("--no-env");
    }
    if !bad.is_empty() {
        return Err(CliError::Usage(format!(
            "flag(s) {} can only be used with remote bootstrap (`epsilon bootstrap <host>` or `--ssh <host> mesh bootstrap`), not `--local`",
            bad.join(", ")
        )));
    }
    Ok(())
}

fn reject_local_only_bootstrap_flags(cmd: &MeshBootstrapArgs) -> CliResult<()> {
    let mut bad = Vec::new();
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
            "flag(s) {} can only be used with `--local` bootstrap, not remote bootstrap",
            bad.join(", ")
        )));
    }
    Ok(())
}

async fn run_mesh_bootstrap_local(
    endpoints: &DaemonEndpoints,
    cmd: MeshBootstrapArgs,
    json_out: bool,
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
        if json_out {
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

    if json_out {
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
    json_out: bool,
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
                "cannot specify both 'user@host' and explicit `--user`/`--ssh-user`".to_owned(),
            ));
        }
    }
    if let Some(resolved_key) = resolve_ssh_key(ssh_key) {
        validate_ssh_key_path(&resolved_key)?;
    }

    if cmd.flake.is_some() && cmd.binary.is_some() {
        return Err(CliError::Usage(
            "`--flake` and `--binary` are mutually exclusive".to_owned(),
        ));
    }
    if cmd.env_file.is_some() && cmd.no_env {
        return Err(CliError::Usage(
            "`--env-file` and `--no-env` are mutually exclusive".to_owned(),
        ));
    }

    let env_flake = std::env::var(ENV_EPSILON_BOOTSTRAP_FLAKE).ok();
    if let Some(ref flake) = cmd.flake {
        validate_flake_ref(flake)?;
    } else if cmd.binary.is_none()
        && let Some(flake) = env_flake
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
    {
        validate_flake_ref(flake)?;
    }

    let binary_payload: Option<(Vec<u8>, String)> = match &cmd.binary {
        Some(path) => Some(read_validated_bootstrap_binary(path)?),
        None => None,
    };

    let explicit_env_bytes: Option<Vec<u8>> = match &cmd.env_file {
        Some(path) => Some(read_validated_secret_env_file(path)?),
        None => None,
    };

    if cmd.service == DaemonServiceScope::System {
        return Err(CliError::Usage(
            "remote bootstrap supports `--service user` only (SSH attach targets the per-user daemon socket); for a system-wide service run `epsilon bootstrap --local --service system` on the target host"
                .to_owned(),
        ));
    }

    // Validate remote daemon install arguments fail-closed before touching the remote host.
    let _ = build_remote_daemon_install_command(
        cmd.service,
        cmd.no_linger,
        cmd.strict_linger,
        cmd.model.as_deref(),
        cmd.iroh_relay.as_deref(),
        cmd.iroh_port,
        cmd.direnv,
        explicit_env_bytes.is_some(),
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

    // Ensure local daemon & Root CA (auto-initializing only when completely uninitialized)
    // BEFORE touching the remote host.
    let local_client = connect_local_daemon(endpoints, autostart).await?;
    let (local_auth, auto_initialized_local_ca) =
        ensure_local_mesh_enrollment_authority_for_bootstrap(&local_client, tier).await?;
    let local_peer_id = local_auth.local_peer_id.clone();

    // Step 1: Fast constant POSIX remote probe (zero shell interpolation, zero secrets).
    if !json_out {
        emit_stderr_line(&format!("[1/4] Checking remote host '{host}'..."));
    }
    let probe_args = vec![OsString::from("sh -s")];
    let probe_out = run_ssh_command_with_policy(
        host,
        ssh_key,
        cmd.ssh_port,
        cmd.ssh_user.as_deref(),
        cmd.accept_host_key,
        &probe_args,
        Some(REMOTE_BOOTSTRAP_PROBE_SCRIPT.as_bytes()),
        REMOTE_PROBE_TIMEOUT,
    )
    .await
    .map_err(|err| {
        let raw = err.to_string();
        enrich_bootstrap_ssh_error(
            host,
            cmd.accept_host_key,
            format!("remote probe failed on '{host}': {raw}"),
            &raw,
        )
    })?;
    if !probe_out.success {
        let stderr_trimmed = probe_out.stderr.trim();
        return Err(enrich_bootstrap_ssh_error(
            host,
            cmd.accept_host_key,
            format!(
                "remote host probe failed on '{host}' (exit {:?}): {stderr_trimmed}",
                probe_out.status_code
            ),
            stderr_trimmed,
        ));
    }
    let probe = parse_remote_bootstrap_probe(&probe_out.stdout)?;

    // Step 2: Smart remote install strategy (Path A: flake, Path B: direct binary upload, Path C: fast-path reuse).
    let install_plan = plan_bootstrap_install(
        host,
        cmd.flake.as_deref(),
        binary_payload.as_ref().map(|(_, sha)| sha.as_str()),
        env_flake.as_deref(),
        &probe,
    )?;
    match &install_plan {
        BootstrapInstallPlan::Flake(flake_ref) => {
            if !json_out {
                emit_stderr_line(&format!(
                    "[2/4] Installing epsilon on '{host}' from Nix flake '{flake_ref}'..."
                ));
            }
            let step2_cmd = build_remote_nix_install_command(flake_ref)?;
            let step2_args = vec![OsString::from(step2_cmd)];
            let step2_out = run_ssh_command_with_policy(
                host,
                ssh_key,
                cmd.ssh_port,
                cmd.ssh_user.as_deref(),
                cmd.accept_host_key,
                &step2_args,
                Some(REMOTE_NIX_INSTALL_SCRIPT.as_bytes()),
                REMOTE_NIX_INSTALL_TIMEOUT,
            )
            .await?;
            if !step2_out.success {
                let stderr_trimmed = step2_out.stderr.trim();
                return Err(enrich_bootstrap_ssh_error(
                    host,
                    cmd.accept_host_key,
                    format!(
                        "remote Nix installation failed on '{host}' (exit {:?}): {stderr_trimmed}",
                        step2_out.status_code
                    ),
                    stderr_trimmed,
                ));
            }
        }
        BootstrapInstallPlan::Binary { sha256 } => {
            let (bytes, _) = binary_payload.as_ref().expect("validated binary payload");
            if !json_out {
                let short_sha = &sha256[..12];
                emit_stderr_line(&format!(
                    "[2/4] Installing epsilon on '{host}' via binary upload (sha256: {short_sha}...)..."
                ));
            }
            let step2_cmd = build_remote_binary_install_command(sha256)?;
            let step2_args = vec![OsString::from(step2_cmd)];
            let step2_out = run_ssh_command_with_policy(
                host,
                ssh_key,
                cmd.ssh_port,
                cmd.ssh_user.as_deref(),
                cmd.accept_host_key,
                &step2_args,
                Some(bytes.as_slice()),
                REMOTE_BINARY_INSTALL_TIMEOUT,
            )
            .await?;
            if !step2_out.success {
                let stderr_trimmed = step2_out.stderr.trim();
                return Err(enrich_bootstrap_ssh_error(
                    host,
                    cmd.accept_host_key,
                    format!(
                        "remote binary installation failed on '{host}' (exit {:?}): {stderr_trimmed}",
                        step2_out.status_code
                    ),
                    stderr_trimmed,
                ));
            }
        }
        BootstrapInstallPlan::ReuseExisting(existing_bin) => {
            if !json_out {
                emit_stderr_line(&format!(
                    "[2/4] Installing epsilon on '{host}' (reusing existing {existing_bin})..."
                ));
            }
        }
    }

    // Step 3: Safe no-clobber daemon.env sync + remote `epsilon daemon install` (secrets strictly on stdin).
    let local_default_env_path = endpoints.home_dir.join("daemon.env");
    let local_default_env_exists = fs::symlink_metadata(&local_default_env_path).is_ok();
    let env_plan = plan_bootstrap_env_sync(
        cmd.env_file.as_deref(),
        cmd.no_env,
        cmd.force_env,
        probe.has_remote_env,
        &local_default_env_path,
        local_default_env_exists,
    );
    let env_bytes: Option<Vec<u8>> = match &env_plan {
        BootstrapEnvSyncPlan::StreamExplicit(_) => explicit_env_bytes,
        BootstrapEnvSyncPlan::StreamLocalDefault(path) => {
            Some(read_validated_secret_env_file(path)?)
        }
        BootstrapEnvSyncPlan::PreserveExistingRemote => {
            emit_stderr_line(
                "Preserving existing remote daemon.env (pass --force-env to overwrite)",
            );
            None
        }
        BootstrapEnvSyncPlan::SkipDisabled | BootstrapEnvSyncPlan::SkipNoLocalEnv => None,
    };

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

    if !json_out {
        emit_stderr_line(&format!(
            "[3/4] Installing and starting daemon service on '{host}'..."
        ));
    }
    let step3_args = vec![OsString::from(remote_install_cmd)];
    let step3_out = run_ssh_command_with_policy(
        host,
        ssh_key,
        cmd.ssh_port,
        cmd.ssh_user.as_deref(),
        cmd.accept_host_key,
        &step3_args,
        env_bytes.as_deref(),
        REMOTE_DAEMON_INSTALL_TIMEOUT,
    )
    .await?;
    if !step3_out.success {
        let stderr_trimmed = step3_out.stderr.trim();
        return Err(enrich_bootstrap_ssh_error(
            host,
            cmd.accept_host_key,
            format!(
                "remote `epsilon daemon install` failed on '{host}' (exit {:?}): {stderr_trimmed}",
                step3_out.status_code
            ),
            stderr_trimmed,
        ));
    }
    let remote_install_json: Value =
        serde_json::from_str(step3_out.stdout.trim()).map_err(|err| {
            CliError::Usage(format!(
                "remote `epsilon daemon install --json` returned invalid JSON ({err}): {}",
                step3_out.stdout.trim()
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

    // Step 4: Mutual Personal Mesh enrollment + live mTLS QUIC verification (`ca.key` stays local!).
    if !json_out {
        if cmd.no_verify {
            emit_stderr_line(&format!(
                "[4/4] Pairing and verifying QUIC mTLS with '{host}' (skipping live verify: --no-verify)..."
            ));
        } else {
            emit_stderr_line(&format!(
                "[4/4] Pairing and verifying QUIC mTLS with '{host}'..."
            ));
        }
    }
    let pair_req = MeshPairSshRequest {
        host,
        ssh_key,
        ssh_port: cmd.ssh_port,
        ssh_user: cmd.ssh_user.as_deref(),
        accept_host_key: cmd.accept_host_key,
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

    let policy_hint = build_bootstrap_inbound_policy_hint(host, &local_peer_id);
    let verified = pair_summary["verified"].as_bool().unwrap_or(false);
    let verify_error = pair_summary["verify_error"].as_str().map(str::to_owned);
    let remediation = if !cmd.no_verify && !verified {
        Some(build_quic_verify_remediation(
            host,
            &pair_req.label,
            cmd.iroh_port,
            verify_error.as_deref(),
        ))
    } else {
        None
    };

    let mut summary = Map::new();
    summary.insert("mode".to_owned(), json!("remote"));
    summary.insert("host".to_owned(), json!(host));
    match &install_plan {
        BootstrapInstallPlan::Flake(flake_ref) => {
            summary.insert("install_strategy".to_owned(), json!("flake"));
            summary.insert("flake".to_owned(), json!(flake_ref));
        }
        BootstrapInstallPlan::Binary { sha256 } => {
            summary.insert("install_strategy".to_owned(), json!("binary"));
            summary.insert("binary_sha256".to_owned(), json!(sha256));
        }
        BootstrapInstallPlan::ReuseExisting(existing_bin) => {
            summary.insert("install_strategy".to_owned(), json!("preinstalled"));
            summary.insert("remote_epsilon_bin".to_owned(), json!(existing_bin));
        }
    }
    summary.insert("probe".to_owned(), serde_json::to_value(&probe)?);
    summary.insert(
        "auto_initialized_local_ca".to_owned(),
        json!(auto_initialized_local_ca),
    );
    summary.insert("service_scope".to_owned(), json!(cmd.service.as_str()));
    summary.insert("env_streamed".to_owned(), json!(env_bytes.is_some()));
    summary.insert(
        "env_preserved".to_owned(),
        json!(matches!(
            env_plan,
            BootstrapEnvSyncPlan::PreserveExistingRemote
        )),
    );
    summary.insert("remote_install".to_owned(), remote_install_json);
    summary.insert("pair".to_owned(), pair_summary.clone());
    summary.insert("verified".to_owned(), json!(verified));
    summary.insert("inbound_policy_hint".to_owned(), json!(policy_hint));
    if let Some(ref rem) = remediation {
        summary.insert("remediation".to_owned(), json!(rem));
    }
    let summary_val = Value::Object(summary);

    if json_out {
        print_json(&summary_val)?;
    } else {
        let install_detail = match &install_plan {
            BootstrapInstallPlan::Flake(flake_ref) => format!("flake ({flake_ref})"),
            BootstrapInstallPlan::Binary { sha256 } => {
                format!("binary (sha256: {})", &sha256[..12])
            }
            BootstrapInstallPlan::ReuseExisting(existing_bin) => {
                format!("preinstalled ({existing_bin})")
            }
        };
        println!(
            "Bootstrapped and paired remote host '{host}'\n  install: {install_detail}\n  local_peer_id: {}\n  remote_peer_id: {}\n  remote_label: {}\n  trust_tier: {}\n  service_active: true\n  iroh_listening: true\n  verified: {verified}\n  note: {policy_hint}",
            pair_summary["local_peer_id"].as_str().unwrap_or(""),
            pair_summary["remote_peer_id"].as_str().unwrap_or(""),
            pair_summary["remote_label"].as_str().unwrap_or(""),
            pair_summary["trust_tier"].as_str().unwrap_or(""),
        );
        if let Some(ref err) = verify_error {
            println!("  verify_warning: {err}");
        }
        if let Some(ref rem) = remediation {
            println!("\n{rem}");
        }
        println!(
            "Next steps:\n  epsilon --node {} status\n  export EPSILON_NODE={}",
            pair_req.label, pair_req.label
        );
    }

    if !cmd.no_verify && !verified {
        let detail = verify_error
            .as_deref()
            .unwrap_or("live mutual mTLS QUIC verification did not succeed");
        return Err(CliError::ExitCode {
            code: 1,
            message: format!(
                "remote host '{host}' was bootstrapped and paired, but QUIC mTLS verification failed: {detail}"
            ),
        });
    }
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

async fn run_mesh_list(
    client: &epsilon_daemon::RpcClient,
    _args: MeshListArgs,
    json_out: bool,
) -> CliResult<()> {
    let result = client.call("mesh.list", json!({})).await?;
    if json_out {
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
    json_out: bool,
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
    if json_out {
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

fn sanitize_default_mesh_label(raw: &str) -> Option<String> {
    let first_line = raw.lines().next().unwrap_or("").trim();
    if first_line.is_empty() {
        return None;
    }
    let mut slug: String = first_line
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
        while slug.ends_with('-') {
            slug.pop();
        }
    }
    if slug.is_empty() || validate_mesh_label(&slug).is_err() {
        None
    } else {
        Some(slug)
    }
}

fn detect_system_hostname() -> Option<String> {
    if let Ok(host) = std::env::var("HOSTNAME")
        && let Some(clean) = sanitize_default_mesh_label(&host)
    {
        return Some(clean);
    }
    if let Ok(host) = fs::read_to_string("/etc/hostname")
        && let Some(clean) = sanitize_default_mesh_label(&host)
    {
        return Some(clean);
    }
    #[cfg(unix)]
    {
        let mut buf = [0u8; 256];
        let rc = unsafe { libc::gethostname(buf.as_mut_ptr().cast::<libc::c_char>(), buf.len()) };
        if rc == 0 {
            buf[255] = 0;
            if let Ok(cstr) = std::ffi::CStr::from_bytes_until_nul(&buf)
                && let Ok(raw) = cstr.to_str()
                && let Some(clean) = sanitize_default_mesh_label(raw)
            {
                return Some(clean);
            }
        }
    }
    None
}

fn detect_default_auto_ca_label() -> String {
    detect_system_hostname().unwrap_or_else(|| "owner-device".to_owned())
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

    fn test_now_ms() -> u64 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("system clock after epoch")
            .as_millis() as u64
    }

    fn mint_test_cert(
        ca: &epsilon_bus::Ed25519KeyPair,
        cert_id: &str,
        peer_id: PeerId,
        label: &str,
        trust_tier: NodeTrustTier,
        can_enroll_ephemeral: bool,
        validity_ms: (u64, u64),
    ) -> SignedNodeCert {
        epsilon_core::issue_root_node_cert(
            epsilon_proto::NodeCertClaims {
                cert_id: cert_id.to_owned(),
                peer_id,
                label: label.to_owned(),
                trust_tier,
                can_enroll_ephemeral,
                allowed_projects: Vec::new(),
                issued_at_ms: validity_ms.0,
                expires_at_ms: validity_ms.1,
                delegation_depth: 0,
                issuer_cert_id: None,
            },
            ca,
        )
        .expect("mint root node cert")
    }

    #[test]
    fn pairing_uri_v2_round_trips_through_mobile_ffi_parser() {
        let now_ms = test_now_ms();
        let ttl_ms = 24 * 60 * 60 * 1000;

        let ca = epsilon_bus::Ed25519KeyPair::generate();
        let host_key = epsilon_bus::Ed25519KeyPair::generate();
        let iphone_key = epsilon_bus::Ed25519KeyPair::generate();
        let active_dev_key = epsilon_bus::Ed25519KeyPair::generate();
        let revoked_flag_key = epsilon_bus::Ed25519KeyPair::generate();
        let revoked_set_key = epsilon_bus::Ed25519KeyPair::generate();
        let revoked_cert_key = epsilon_bus::Ed25519KeyPair::generate();
        let revoked_delegate_key = epsilon_bus::Ed25519KeyPair::generate();
        let ephemeral_child_key = epsilon_bus::Ed25519KeyPair::generate();
        let expired_dev_key = epsilon_bus::Ed25519KeyPair::generate();

        let host_cert = mint_test_cert(
            &ca,
            "cert-host",
            host_key.peer_id(),
            "workstation",
            NodeTrustTier::OwnerDevice,
            false,
            (now_ms - 1_000, now_ms + ttl_ms),
        );
        let iphone_cert = mint_test_cert(
            &ca,
            "cert-iphone",
            iphone_key.peer_id(),
            "iphone",
            NodeTrustTier::OwnerDevice,
            false,
            (now_ms - 1_000, now_ms + ttl_ms),
        );
        let active_dev_cert = mint_test_cert(
            &ca,
            "cert-dev-active",
            active_dev_key.peer_id(),
            "orcrist",
            NodeTrustTier::DevServer,
            false,
            (now_ms - 1_000, now_ms + ttl_ms),
        );
        let revoked_flag_cert = mint_test_cert(
            &ca,
            "cert-dev-revoked-flag",
            revoked_flag_key.peer_id(),
            "revoked-flag",
            NodeTrustTier::DevServer,
            false,
            (now_ms - 1_000, now_ms + ttl_ms),
        );
        let revoked_set_cert = mint_test_cert(
            &ca,
            "cert-dev-revoked-set",
            revoked_set_key.peer_id(),
            "revoked-set",
            NodeTrustTier::DevServer,
            false,
            (now_ms - 1_000, now_ms + ttl_ms),
        );
        let revoked_cert_cert = mint_test_cert(
            &ca,
            "cert-dev-revoked-id",
            revoked_cert_key.peer_id(),
            "revoked-cert-id",
            NodeTrustTier::DevServer,
            false,
            (now_ms - 1_000, now_ms + ttl_ms),
        );
        let revoked_delegate_cert = mint_test_cert(
            &ca,
            "cert-delegate-revoked",
            revoked_delegate_key.peer_id(),
            "delegate-revoked",
            NodeTrustTier::DevServer,
            true,
            (now_ms - 1_000, now_ms + ttl_ms),
        );
        let ephemeral_child_cert = epsilon_core::issue_delegated_ephemeral_cert(
            epsilon_proto::NodeCertClaims {
                cert_id: "cert-ephemeral-child".to_owned(),
                peer_id: ephemeral_child_key.peer_id(),
                label: "ephemeral-child".to_owned(),
                trust_tier: NodeTrustTier::EphemeralVm,
                can_enroll_ephemeral: false,
                allowed_projects: vec![ProjectSlug::parse("epsilon").unwrap()],
                issued_at_ms: now_ms - 500,
                expires_at_ms: now_ms + ttl_ms,
                delegation_depth: 1,
                issuer_cert_id: Some("cert-delegate-revoked".to_owned()),
            },
            &revoked_delegate_cert,
            &revoked_delegate_key,
            &ca.public_key_hex(),
            now_ms,
            &Ed25519Verifier,
        )
        .expect("mint delegated ephemeral cert");
        let expired_dev_cert = mint_test_cert(
            &ca,
            "cert-dev-expired",
            expired_dev_key.peer_id(),
            "expired-dev",
            NodeTrustTier::DevServer,
            false,
            (now_ms.saturating_sub(10_000), now_ms.saturating_sub(1_000)),
        );

        let token = MeshInviteToken {
            version: epsilon_proto::MESH_INVITE_TOKEN_VERSION,
            mesh_ca_public_key_hex: ca.public_key_hex(),
            inviter_peer_id: host_key.peer_id(),
            inviter_label: "workstation".to_owned(),
            inviter_direct_addrs: vec![
                "0.0.0.0:11204".to_owned(),
                "192.168.1.10:11204".to_owned(),
                "192.168.1.10:11204".to_owned(),
                "not-an-addr".to_owned(),
            ],
            inviter_relay_url: Some("https://relay.example.invalid".to_owned()),
            inviter_cert: host_cert.clone(),
            issued_cert: iphone_cert.clone(),
            expires_at_ms: iphone_cert.claims.expires_at_ms,
        };

        let make_peer_json = |rec: PeerRecord| {
            let mut val = serde_json::to_value(rec).unwrap();
            let obj = val.as_object_mut().unwrap();
            // Simulate extra telemetry fields merged by `rpc_mesh_list`.
            obj.insert("transport_path".to_owned(), json!("direct"));
            obj.insert("rtt_ms".to_owned(), json!(12));
            obj.insert("health_state".to_owned(), json!("online"));
            obj.insert("daemon_version".to_owned(), json!("0.1.0"));
            obj.insert("cert_expires_at_ms".to_owned(), json!(now_ms + ttl_ms));
            val
        };

        let peer_record = |cert: SignedNodeCert,
                           direct_addrs: Vec<String>,
                           relay_url: Option<String>,
                           revoked: bool| PeerRecord {
            peer_id: cert.claims.peer_id.clone(),
            label: cert.claims.label.clone(),
            trust_tier: cert.claims.trust_tier,
            can_enroll_ephemeral: cert.claims.can_enroll_ephemeral,
            enrolled_by_cert_id: cert.claims.issuer_cert_id.clone(),
            cert,
            direct_addrs,
            relay_url,
            capabilities: epsilon_proto::NodeCapabilities::default(),
            revoked,
            paired_at_ms: now_ms - 1_000,
            last_seen_ms: Some(now_ms),
            bound_origin: None,
            tunnel_x25519_pubkey_hex: None,
            webauthn_credential: None,
        };

        let list_json = json!({
            "peers": [
                // Pre-registered newly invited owner device (must be excluded!)
                make_peer_json(peer_record(iphone_cert.clone(), vec![], None, false)),
                // Duplicate local host (must be deduplicated, keeping live inviter addrs!)
                make_peer_json(peer_record(host_cert.clone(), vec!["10.0.0.1:9999".to_owned()], None, false)),
                // Active non-revoked DevServer (must be included!)
                make_peer_json(peer_record(
                    active_dev_cert.clone(),
                    vec!["192.168.1.25:11204".to_owned()],
                    Some("https://dev-relay.example.invalid".to_owned()),
                    false,
                )),
                // Revoked via record.revoked == true (must be excluded!)
                make_peer_json(peer_record(revoked_flag_cert, vec!["192.168.1.26:11204".to_owned()], None, true)),
                // Revoked via revoked_peers set (must be excluded!)
                make_peer_json(peer_record(revoked_set_cert, vec!["192.168.1.27:11204".to_owned()], None, false)),
                // Revoked via revoked_cert_ids set (must be excluded!)
                make_peer_json(peer_record(revoked_cert_cert, vec!["192.168.1.28:11204".to_owned()], None, false)),
                // Delegated child whose enrolling delegate cert is revoked (must be excluded!)
                make_peer_json(peer_record(ephemeral_child_cert, vec!["192.168.1.29:11204".to_owned()], None, false)),
                // Expired peer (must be excluded so it cannot invalidate the v2 URI!)
                make_peer_json(peer_record(expired_dev_cert, vec!["192.168.1.30:11204".to_owned()], None, false)),
            ],
            "revoked_peers": [revoked_set_key.peer_id().as_str()],
            "revoked_cert_ids": ["cert-dev-revoked-id", "cert-delegate-revoked"],
        });

        let snapshot = parse_mesh_list_for_pairing(&list_json).expect("parse mesh.list");
        let (uri, meta) =
            build_pairing_uri_v2(&token, &snapshot, now_ms).expect("build v2 pairing URI");

        assert!(uri.as_str().starts_with("epsilon-pair://v2#"));
        assert!(!uri.as_str().contains('?'));
        assert!(!uri.as_str().contains('='));
        assert_eq!(meta.peer_id, iphone_key.peer_id().as_str());
        assert_eq!(meta.label, "iphone");
        assert_eq!(meta.trust_tier, NodeTrustTier::OwnerDevice);
        assert_eq!(meta.known_peer_count, 2);

        // Round-trip through the real `epsilon-mobile-ffi` parser!
        let preview = epsilon_mobile_ffi::parse_mesh_pairing_uri_v2(uri.as_str())
            .expect("epsilon-mobile-ffi must accept generated v2 pairing URI");
        assert_eq!(preview.version, 2);
        assert_eq!(preview.mesh_ca_public_key_hex, ca.public_key_hex());
        assert_eq!(preview.owner_peer_id, iphone_key.peer_id().as_str());
        assert_eq!(preview.owner_label, "iphone");
        assert!(!preview.rendezvous_configured);
        assert_eq!(preview.peer_count, 2);
        assert_eq!(preview.known_peers.len(), 2);

        assert_eq!(preview.known_peers[0].peer_id, host_key.peer_id().as_str());
        assert_eq!(preview.known_peers[0].label, "workstation");
        assert_eq!(
            preview.known_peers[0].trust_tier,
            NodeTrustTier::OwnerDevice
        );
        assert_eq!(
            preview.known_peers[0].direct_addrs,
            vec!["192.168.1.10:11204".to_owned()]
        );
        assert_eq!(
            preview.known_peers[0].relay_url.as_deref(),
            Some("https://relay.example.invalid")
        );

        assert_eq!(
            preview.known_peers[1].peer_id,
            active_dev_key.peer_id().as_str()
        );
        assert_eq!(preview.known_peers[1].label, "orcrist");
        assert_eq!(preview.known_peers[1].trust_tier, NodeTrustTier::DevServer);
        assert_eq!(
            preview.known_peers[1].direct_addrs,
            vec!["192.168.1.25:11204".to_owned()]
        );
        assert_eq!(
            preview.known_peers[1].relay_url.as_deref(),
            Some("https://dev-relay.example.invalid")
        );

        // Also deserialize raw fragment directly into `epsilon_mobile_ffi::MeshOwnerCredentialsV2`.
        let fragment = uri.as_str().strip_prefix("epsilon-pair://v2#").unwrap();
        let decoded = URL_SAFE_NO_PAD.decode(fragment).expect("decode base64url");
        let creds: epsilon_mobile_ffi::MeshOwnerCredentialsV2 =
            serde_json::from_slice(&decoded).expect("deserialize MeshOwnerCredentialsV2");
        assert_eq!(creds.version, 2);
        assert_eq!(creds.mesh_ca_public_key_hex, ca.public_key_hex());
        assert_eq!(creds.owner_node_cert.claims.peer_id, iphone_key.peer_id());
        assert!(creds.rendezvous_url.is_none());
        assert!(creds.rendezvous_key_hex.is_none());
        assert_eq!(creds.known_peers.len(), 2);
        assert_eq!(creds.known_peers[0].cert.claims.cert_id, "cert-host");
        assert_eq!(creds.known_peers[1].cert.claims.cert_id, "cert-dev-active");
    }

    #[test]
    fn pairing_uri_v2_rejects_non_owner_device_tier_fail_closed() {
        assert!(validate_pairing_uri_v2_invite_args(NodeTrustTier::OwnerDevice, false).is_ok());
        assert!(validate_pairing_uri_v2_invite_args(NodeTrustTier::DevServer, false).is_err());
        assert!(validate_pairing_uri_v2_invite_args(NodeTrustTier::EphemeralVm, false).is_err());
        assert!(validate_pairing_uri_v2_invite_args(NodeTrustTier::OwnerDevice, true).is_err());

        // Even if `build_pairing_uri_v2` receives a DevServer issued cert directly, it fails closed.
        let now_ms = test_now_ms();
        let ttl_ms = 60 * 60 * 1000;
        let ca = epsilon_bus::Ed25519KeyPair::generate();
        let host_key = epsilon_bus::Ed25519KeyPair::generate();
        let dev_key = epsilon_bus::Ed25519KeyPair::generate();
        let host_cert = mint_test_cert(
            &ca,
            "cert-host",
            host_key.peer_id(),
            "host",
            NodeTrustTier::OwnerDevice,
            false,
            (now_ms - 1_000, now_ms + ttl_ms),
        );
        let dev_cert = mint_test_cert(
            &ca,
            "cert-dev",
            dev_key.peer_id(),
            "dev",
            NodeTrustTier::DevServer,
            false,
            (now_ms - 1_000, now_ms + ttl_ms),
        );
        let token = MeshInviteToken {
            version: epsilon_proto::MESH_INVITE_TOKEN_VERSION,
            mesh_ca_public_key_hex: ca.public_key_hex(),
            inviter_peer_id: host_key.peer_id(),
            inviter_label: "host".to_owned(),
            inviter_direct_addrs: vec!["127.0.0.1:11204".to_owned()],
            inviter_relay_url: None,
            inviter_cert: host_cert,
            issued_cert: dev_cert.clone(),
            expires_at_ms: dev_cert.claims.expires_at_ms,
        };
        let err = build_pairing_uri_v2(&token, &MeshListSnapshot::default(), now_ms)
            .expect_err("non-owner-device issued cert MUST fail closed");
        assert!(err.to_string().contains("owner_device"));
    }

    #[test]
    fn pairing_uri_v2_out_file_writes_0600_and_never_echoes_uri() {
        let now_ms = test_now_ms();
        let ttl_ms = 60 * 60 * 1000;
        let ca = epsilon_bus::Ed25519KeyPair::generate();
        let host_key = epsilon_bus::Ed25519KeyPair::generate();
        let iphone_key = epsilon_bus::Ed25519KeyPair::generate();
        let host_cert = mint_test_cert(
            &ca,
            "cert-host",
            host_key.peer_id(),
            "host",
            NodeTrustTier::OwnerDevice,
            false,
            (now_ms - 1_000, now_ms + ttl_ms),
        );
        let iphone_cert = mint_test_cert(
            &ca,
            "cert-iphone",
            iphone_key.peer_id(),
            "iphone",
            NodeTrustTier::OwnerDevice,
            false,
            (now_ms - 1_000, now_ms + ttl_ms),
        );
        let token = MeshInviteToken {
            version: epsilon_proto::MESH_INVITE_TOKEN_VERSION,
            mesh_ca_public_key_hex: ca.public_key_hex(),
            inviter_peer_id: host_key.peer_id(),
            inviter_label: "host".to_owned(),
            inviter_direct_addrs: vec!["127.0.0.1:11204".to_owned()],
            inviter_relay_url: None,
            inviter_cert: host_cert,
            issued_cert: iphone_cert.clone(),
            expires_at_ms: iphone_cert.claims.expires_at_ms,
        };
        let (uri, meta) =
            build_pairing_uri_v2(&token, &MeshListSnapshot::default(), now_ms).expect("build URI");
        let fragment = uri.as_str().strip_prefix("epsilon-pair://v2#").unwrap();

        // Debug representation MUST NEVER leak the URI or fragment.
        let dbg = format!("{uri:?}");
        assert!(!dbg.contains("epsilon-pair://v2#"));
        assert!(!dbg.contains(fragment));

        let tmp_dir = tempfile::tempdir().expect("tempdir");

        // 1. `--out <path>` text mode: 0600 file, zero URI echo in stdout summary.
        let text_out_path = tmp_dir.path().join("pairing-text.uri");
        let rendered_text =
            write_and_render_pairing_uri_v2(&uri, &meta, Some(&text_out_path), false)
                .expect("write text out");
        assert!(!rendered_text.contains("epsilon-pair://v2#"));
        assert!(!rendered_text.contains(fragment));
        assert!(rendered_text.contains(&text_out_path.display().to_string()));
        let file_text = fs::read_to_string(&text_out_path).expect("read out file");
        assert_eq!(file_text.trim(), uri.as_str());
        assert!(epsilon_mobile_ffi::parse_mesh_pairing_uri_v2(file_text.trim()).is_ok());
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(&text_out_path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600, "pairing URI file must have 0600 permissions");
        }

        // 2. `--out <path> --json`: 0600 file, safe redacted JSON metadata with zero URI echo.
        let json_out_path = tmp_dir.path().join("pairing-json.uri");
        let rendered_json_out =
            write_and_render_pairing_uri_v2(&uri, &meta, Some(&json_out_path), true)
                .expect("write json out");
        assert!(!rendered_json_out.contains("epsilon-pair://v2#"));
        assert!(!rendered_json_out.contains(fragment));
        let parsed_out: Value =
            serde_json::from_str(&rendered_json_out).expect("parse redacted JSON");
        assert_eq!(parsed_out["format"], "pairing_uri_v2");
        assert_eq!(parsed_out["out_path"], json_out_path.display().to_string());
        assert_eq!(parsed_out["peer_id"], iphone_key.peer_id().as_str());
        assert_eq!(parsed_out["label"], "iphone");
        assert!(parsed_out.get("pairing_uri_v2").is_none());
        let file_json_uri = fs::read_to_string(&json_out_path).expect("read json out file");
        assert_eq!(file_json_uri.trim(), uri.as_str());
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(&json_out_path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600, "pairing URI file must have 0600 permissions");
        }

        // 3. No `--out`, text mode: prints exact URI cleanly.
        let rendered_stdout =
            write_and_render_pairing_uri_v2(&uri, &meta, None, false).expect("render stdout");
        assert_eq!(rendered_stdout, uri.as_str());

        // 4. No `--out`, `--json` mode: prints JSON with `pairing_uri_v2`.
        let rendered_json =
            write_and_render_pairing_uri_v2(&uri, &meta, None, true).expect("render json");
        let parsed: Value = serde_json::from_str(&rendered_json).expect("parse json");
        assert_eq!(parsed["format"], "pairing_uri_v2");
        assert_eq!(parsed["pairing_uri_v2"], uri.as_str());
        assert!(
            epsilon_mobile_ffi::parse_mesh_pairing_uri_v2(
                parsed["pairing_uri_v2"].as_str().unwrap()
            )
            .is_ok()
        );
    }

    #[test]
    fn pairing_uri_v2_sanitizes_and_caps_direct_addrs() {
        let mut raw = vec![
            "0.0.0.0:11204".to_owned(),
            "[::]:11204".to_owned(),
            "not-a-socket".to_owned(),
            "192.168.1.1:11204".to_owned(),
            "192.168.1.1:11204".to_owned(),
        ];
        for i in 2..=30u16 {
            raw.push(format!("192.168.1.{i}:11204"));
        }
        let cleaned = sanitize_pairing_direct_addrs(&raw);
        assert_eq!(cleaned.len(), MAX_CONTACT_DIRECT_ADDRS);
        assert_eq!(cleaned[0], "192.168.1.1:11204");
        assert_eq!(cleaned[1], "192.168.1.2:11204");
        assert!(!cleaned.iter().any(|a| a.starts_with("0.0.0.0")));
        assert!(!cleaned.iter().any(|a| a.starts_with("[::]")));
    }

    #[test]
    fn clap_parses_mesh_invite_pairing_uri_v2_flag() {
        use clap::Parser;
        let peer_id = epsilon_bus::Ed25519KeyPair::generate().peer_id();
        let cli = crate::commands::Cli::try_parse_from([
            "epsilon",
            "mesh",
            "invite",
            "--peer",
            peer_id.as_str(),
            "--label",
            "iphone",
            "--tier",
            "owner-device",
            "--pairing-uri-v2",
            "--out",
            "/tmp/iphone.uri",
            "--json",
        ])
        .expect("clap parses --pairing-uri-v2");
        match cli.command {
            Some(crate::commands::Commands::Mesh(MeshArgs {
                command: MeshCommands::Invite(invite),
            })) => {
                assert!(cli.json);
                assert!(invite.pairing_uri_v2);
                assert_eq!(invite.peer, peer_id.as_str());
                assert_eq!(invite.label, "iphone");
                assert_eq!(NodeTrustTier::from(invite.tier), NodeTrustTier::OwnerDevice);
                assert_eq!(invite.out.as_deref(), Some(Path::new("/tmp/iphone.uri")));
            }
            other => panic!("unexpected parsed command: {other:?}"),
        }
    }

    #[test]
    fn pairing_uri_v2_enforces_64kib_c_abi_cap_with_64_heavy_peers() {
        let now_ms = test_now_ms();
        let ttl_ms = 24 * 60 * 60 * 1000;

        let ca = epsilon_bus::Ed25519KeyPair::generate();
        let host_key = epsilon_bus::Ed25519KeyPair::generate();
        let iphone_key = epsilon_bus::Ed25519KeyPair::generate();
        let delegate_key = epsilon_bus::Ed25519KeyPair::generate();

        let host_cert = mint_test_cert(
            &ca,
            "cert-host",
            host_key.peer_id(),
            "workstation-primary",
            NodeTrustTier::OwnerDevice,
            false,
            (now_ms - 1_000, now_ms + ttl_ms),
        );
        let iphone_cert = mint_test_cert(
            &ca,
            "cert-iphone",
            iphone_key.peer_id(),
            "iphone",
            NodeTrustTier::OwnerDevice,
            false,
            (now_ms - 1_000, now_ms + ttl_ms),
        );
        let delegate_cert = mint_test_cert(
            &ca,
            "cert-delegate-heavy",
            delegate_key.peer_id(),
            "delegate-heavy-dev-server",
            NodeTrustTier::DevServer,
            true,
            (now_ms - 1_000, now_ms + ttl_ms),
        );

        let token = MeshInviteToken {
            version: epsilon_proto::MESH_INVITE_TOKEN_VERSION,
            mesh_ca_public_key_hex: ca.public_key_hex(),
            inviter_peer_id: host_key.peer_id(),
            inviter_label: "workstation-primary".to_owned(),
            inviter_direct_addrs: vec!["192.168.1.10:11204".to_owned()],
            inviter_relay_url: Some("https://relay.example.invalid".to_owned()),
            inviter_cert: host_cert,
            issued_cert: iphone_cert.clone(),
            expires_at_ms: iphone_cert.claims.expires_at_ms,
        };

        // Build 64 heavy peers (multi-addr delegated EphemeralVms + DevServers) whose naive
        // combined URI easily exceeds 64 KiB (`MAX_PAIRING_URI_V2_BYTES`).
        let mut peers = Vec::with_capacity(64);
        for idx in 0..64usize {
            let key = epsilon_bus::Ed25519KeyPair::generate();
            let direct_addrs: Vec<String> = (0..MAX_CONTACT_DIRECT_ADDRS)
                .map(|a| format!("[2001:db8:{idx:x}::{a:x}]:{}", 11200 + a))
                .collect();
            let relay_url = Some(format!("https://relay-{idx:02}.mesh.example.invalid"));
            let cert = if idx % 2 == 0 {
                epsilon_core::issue_delegated_ephemeral_cert(
                    epsilon_proto::NodeCertClaims {
                        cert_id: format!("cert-eph-heavy-{idx:02}"),
                        peer_id: key.peer_id(),
                        label: format!("ephemeral-heavy-worker-node-{idx:02}"),
                        trust_tier: NodeTrustTier::EphemeralVm,
                        can_enroll_ephemeral: false,
                        allowed_projects: vec![
                            ProjectSlug::parse("epsilon").unwrap(),
                            ProjectSlug::parse("hyperrepo").unwrap(),
                        ],
                        issued_at_ms: now_ms - 500,
                        expires_at_ms: now_ms + ttl_ms,
                        delegation_depth: 1,
                        issuer_cert_id: Some("cert-delegate-heavy".to_owned()),
                    },
                    &delegate_cert,
                    &delegate_key,
                    &ca.public_key_hex(),
                    now_ms,
                    &Ed25519Verifier,
                )
                .expect("mint delegated ephemeral cert")
            } else {
                mint_test_cert(
                    &ca,
                    &format!("cert-dev-heavy-{idx:02}"),
                    key.peer_id(),
                    &format!("dev-server-heavy-node-{idx:02}"),
                    NodeTrustTier::DevServer,
                    false,
                    (now_ms - 1_000, now_ms + ttl_ms),
                )
            };
            peers.push(PeerRecord {
                peer_id: cert.claims.peer_id.clone(),
                label: cert.claims.label.clone(),
                trust_tier: cert.claims.trust_tier,
                can_enroll_ephemeral: cert.claims.can_enroll_ephemeral,
                enrolled_by_cert_id: cert.claims.issuer_cert_id.clone(),
                cert,
                direct_addrs,
                relay_url,
                capabilities: epsilon_proto::NodeCapabilities::default(),
                revoked: false,
                paired_at_ms: now_ms - 1_000,
                last_seen_ms: Some(now_ms),
                bound_origin: None,
                tunnel_x25519_pubkey_hex: None,
                webauthn_credential: None,
            });
        }

        let snapshot = MeshListSnapshot {
            peers,
            revoked_peers: BTreeSet::new(),
            revoked_cert_ids: BTreeSet::new(),
        };

        let (uri, meta) =
            build_pairing_uri_v2(&token, &snapshot, now_ms).expect("build bounded v2 URI");

        assert!(
            uri.as_str().len() <= MAX_PAIRING_URI_V2_BYTES,
            "URI length {} must not exceed C-ABI limit {MAX_PAIRING_URI_V2_BYTES}",
            uri.as_str().len()
        );
        assert!(
            meta.known_peer_count >= 1 && meta.known_peer_count < 64,
            "expected byte-budget truncation below 64 heavy peers (got {})",
            meta.known_peer_count
        );

        // 1. Validate via Rust API.
        let preview = epsilon_mobile_ffi::parse_mesh_pairing_uri_v2(uri.as_str())
            .expect("Rust parse_mesh_pairing_uri_v2 must accept bounded URI");
        assert_eq!(preview.peer_count, meta.known_peer_count);
        assert_eq!(
            preview.known_peers[0].peer_id,
            host_key.peer_id().as_str(),
            "local inviter node must always be preserved first"
        );

        // 2. Validate directly across the real C-ABI boundary (`MAX_PAIRING_URI_V2_BYTES` enforced).
        let c_uri = std::ffi::CString::new(uri.as_str()).expect("NUL-free URI");
        // SAFETY: `c_uri` is a valid NUL-terminated C string; returned pointer is freed below.
        let raw_resp =
            unsafe { epsilon_mobile_ffi::epsilon_mobile_mesh_parse_pairing_uri_v2(c_uri.as_ptr()) };
        assert!(!raw_resp.is_null());
        // SAFETY: `raw_resp` is a non-NULL NUL-terminated JSON string allocated by `epsilon-mobile-ffi`.
        let resp_str = unsafe { std::ffi::CStr::from_ptr(raw_resp) }
            .to_str()
            .expect("valid UTF-8 C-ABI JSON")
            .to_owned();
        // SAFETY: `raw_resp` was returned by `epsilon_mobile_mesh_parse_pairing_uri_v2`.
        unsafe { epsilon_mobile_ffi::epsilon_mobile_string_free(raw_resp) };

        let resp_json: Value = serde_json::from_str(&resp_str).expect("parse C-ABI envelope");
        assert_eq!(resp_json["ok"], true, "C-ABI rejected URI: {resp_json}");
        assert_eq!(resp_json["data"]["version"], 2);
        assert_eq!(resp_json["data"]["peer_count"], meta.known_peer_count);
    }

    #[test]
    fn pairing_uri_v2_tolerates_bounded_positive_daemon_clock_skew_and_rejects_excess() {
        let now_ms = test_now_ms();
        let ttl_ms = 24 * 60 * 60 * 1000;
        let ca = epsilon_bus::Ed25519KeyPair::generate();
        let host_key = epsilon_bus::Ed25519KeyPair::generate();
        let iphone_key = epsilon_bus::Ed25519KeyPair::generate();

        let host_cert = mint_test_cert(
            &ca,
            "cert-host",
            host_key.peer_id(),
            "host",
            NodeTrustTier::OwnerDevice,
            false,
            (now_ms - 10_000, now_ms + ttl_ms),
        );

        let make_token = |issued_at_ms: u64, expires_at_ms: u64| {
            let iphone_cert = mint_test_cert(
                &ca,
                "cert-iphone-skew",
                iphone_key.peer_id(),
                "iphone",
                NodeTrustTier::OwnerDevice,
                false,
                (issued_at_ms, expires_at_ms),
            );
            MeshInviteToken {
                version: epsilon_proto::MESH_INVITE_TOKEN_VERSION,
                mesh_ca_public_key_hex: ca.public_key_hex(),
                inviter_peer_id: host_key.peer_id(),
                inviter_label: "host".to_owned(),
                inviter_direct_addrs: vec!["127.0.0.1:11204".to_owned()],
                inviter_relay_url: None,
                inviter_cert: host_cert.clone(),
                issued_cert: iphone_cert,
                expires_at_ms,
            }
        };

        // +500ms positive remote-daemon clock skew succeeds.
        let tok_500ms = make_token(now_ms + 500, now_ms + 500 + ttl_ms);
        let (uri_500ms, _) = build_pairing_uri_v2(&tok_500ms, &MeshListSnapshot::default(), now_ms)
            .expect("+500ms daemon clock skew must be tolerated");
        assert!(uri_500ms.as_str().starts_with("epsilon-pair://v2#"));

        // Exact +MAX_PAIRING_CLOCK_SKEW_MS boundary succeeds.
        let tok_boundary = make_token(
            now_ms + MAX_PAIRING_CLOCK_SKEW_MS,
            now_ms + MAX_PAIRING_CLOCK_SKEW_MS + ttl_ms,
        );
        assert!(build_pairing_uri_v2(&tok_boundary, &MeshListSnapshot::default(), now_ms).is_ok());

        // +5001ms exceeds tolerance -> fails closed.
        let tok_over = make_token(
            now_ms + MAX_PAIRING_CLOCK_SKEW_MS + 1,
            now_ms + MAX_PAIRING_CLOCK_SKEW_MS + 1 + ttl_ms,
        );
        let err_over = build_pairing_uri_v2(&tok_over, &MeshListSnapshot::default(), now_ms)
            .expect_err("skew > MAX_PAIRING_CLOCK_SKEW_MS must fail closed");
        assert!(err_over.to_string().contains("ahead of local clock"));

        // +60_000ms exceeds tolerance -> fails closed.
        let tok_60s = make_token(now_ms + 60_000, now_ms + 60_000 + ttl_ms);
        let err_60s = build_pairing_uri_v2(&tok_60s, &MeshListSnapshot::default(), now_ms)
            .expect_err("+60s daemon clock skew must fail closed");
        assert!(err_60s.to_string().contains("ahead of local clock"));

        // Invalid window (issued_at_ms >= expires_at_ms) fails closed even within skew window.
        assert!(resolve_pairing_verify_now_ms(now_ms, now_ms + 500, now_ms + 500).is_err());
        // Already expired fails closed.
        assert!(resolve_pairing_verify_now_ms(now_ms, now_ms - 5_000, now_ms - 1).is_err());
    }

    #[test]
    fn parse_mesh_list_for_pairing_fails_closed_on_malformed_revocation_fields() {
        for bad in [
            json!({ "peers": [], "revoked_peers": "not-an-array" }),
            json!({ "peers": [], "revoked_peers": [123] }),
            json!({ "peers": [], "revoked_peers": ["bad peer id"] }),
            json!({ "peers": [], "revoked_peers": [""] }),
            json!({ "peers": [], "revoked_cert_ids": { "bad": true } }),
            json!({ "peers": [], "revoked_cert_ids": [42] }),
            json!({ "peers": [], "revoked_cert_ids": [""] }),
        ] {
            assert!(
                parse_mesh_list_for_pairing(&bad).is_err(),
                "malformed mesh.list response must fail closed: {bad}"
            );
        }

        // Absent or null revocation fields remain valid empty sets.
        assert!(parse_mesh_list_for_pairing(&json!({ "peers": [] })).is_ok());
        assert!(
            parse_mesh_list_for_pairing(&json!({
                "peers": [],
                "revoked_peers": null,
                "revoked_cert_ids": null
            }))
            .is_ok()
        );
    }

    #[test]
    fn pairing_uri_v2_with_rendezvous_normalizes_trailing_v2_and_round_trips_mobile_ffi() {
        let now_ms = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_millis() as u64;
        let ca = epsilon_bus::Ed25519KeyPair::try_generate().unwrap();
        let inviter = epsilon_bus::Ed25519KeyPair::try_generate().unwrap();
        let mobile = epsilon_bus::Ed25519KeyPair::try_generate().unwrap();

        let inviter_cert = epsilon_bus::issue_root_node_cert(
            epsilon_proto::NodeCertClaims {
                cert_id: "inv-cert".to_owned(),
                peer_id: inviter.peer_id(),
                label: "laptop".to_owned(),
                trust_tier: NodeTrustTier::OwnerDevice,
                can_enroll_ephemeral: false,
                allowed_projects: Vec::new(),
                issued_at_ms: now_ms - 1_000,
                expires_at_ms: now_ms + 3_600_000,
                delegation_depth: 0,
                issuer_cert_id: None,
            },
            &ca,
        )
        .unwrap();
        let mobile_cert = epsilon_bus::issue_root_node_cert(
            epsilon_proto::NodeCertClaims {
                cert_id: "mob-cert".to_owned(),
                peer_id: mobile.peer_id(),
                label: "iphone".to_owned(),
                trust_tier: NodeTrustTier::OwnerDevice,
                can_enroll_ephemeral: false,
                allowed_projects: Vec::new(),
                issued_at_ms: now_ms - 1_000,
                expires_at_ms: now_ms + 3_600_000,
                delegation_depth: 0,
                issuer_cert_id: None,
            },
            &ca,
        )
        .unwrap();

        let token = MeshInviteToken {
            version: epsilon_proto::MESH_INVITE_TOKEN_VERSION,
            mesh_ca_public_key_hex: ca.public_key_hex(),
            inviter_peer_id: inviter.peer_id(),
            inviter_label: "laptop".to_owned(),
            inviter_direct_addrs: vec!["127.0.0.1:41234".to_owned()],
            inviter_relay_url: Some("https://relay.example.com".to_owned()),
            inviter_cert,
            issued_cert: mobile_cert,
            expires_at_ms: now_ms + 3_600_000,
        };

        let rdv_key = "ab".repeat(32);
        let (uri, _meta) = build_pairing_uri_v2_with_rendezvous(
            &token,
            &MeshListSnapshot::default(),
            now_ms,
            Some(("https://rv.example.com/v2/", &rdv_key)),
        )
        .expect("build v2 URI with rendezvous");

        let preview = epsilon_mobile_ffi::parse_mesh_pairing_uri_v2(uri.as_str())
            .expect("mobile FFI parser must accept v2 URI with normalized rendezvous URL");
        assert!(preview.rendezvous_configured);
        assert_eq!(
            preview.rendezvous_url.as_deref(),
            Some("https://rv.example.com")
        );

        // Real ISO/IEC 18004 QR encoder handles the full v2 URI cleanly!
        let qr = QrCode::encode_auto(uri.as_str().as_bytes()).expect("encode v2 URI as real QR");
        assert!(
            qr.to_svg(DEFAULT_QR_QUIET_ZONE)
                .starts_with("<svg class=\"eps-pair-qr\"")
        );
        assert!(qr.to_terminal_utf8(DEFAULT_QR_QUIET_ZONE).contains('█'));
    }

    #[test]
    fn cli_rejects_v1_uri_and_parses_v3_and_offline_pair_flags() {
        let v1_err =
            reject_if_pairing_uri_v1("epsilon-pair://v1#url=https://x&swarm=a&target=b&key=00")
                .expect_err("v1 must fail closed");
        assert!(v1_err.contains("retired"));

        use clap::Parser;
        #[derive(Parser)]
        struct Wrapper {
            #[command(flatten)]
            mesh: MeshArgs,
        }

        let parsed_qr = Wrapper::try_parse_from([
            "epsilon",
            "pair",
            "--qr",
            "--pair-ttl",
            "90s",
            "--qr-svg",
            "/tmp/pair.svg",
        ])
        .expect("parse v3 pair flags");
        match parsed_qr.mesh.command {
            MeshCommands::Pair(p) => {
                assert!(p.qr);
                assert_eq!(p.pair_ttl.as_deref(), Some("90s"));
                assert_eq!(p.qr_svg.as_deref(), Some(Path::new("/tmp/pair.svg")));
            }
            _ => panic!("expected Pair"),
        }

        let parsed_offline = Wrapper::try_parse_from([
            "epsilon",
            "pair",
            "--offline",
            "--peer",
            "peer123",
            "--label",
            "iphone",
            "--rendezvous-url",
            "https://rv.example.com/v2",
            "--rendezvous-key",
            &"00".repeat(32),
        ])
        .expect("parse offline v2 pair flags");
        match parsed_offline.mesh.command {
            MeshCommands::Pair(p) => {
                assert!(p.offline);
                assert_eq!(p.peer.as_deref(), Some("peer123"));
                assert_eq!(
                    p.rendezvous_url.as_deref(),
                    Some("https://rv.example.com/v2")
                );
            }
            _ => panic!("expected Pair"),
        }
    }

    #[test]
    fn sanitize_default_mesh_label_handles_valid_dirty_long_and_empty_inputs() {
        assert_eq!(
            sanitize_default_mesh_label("orcrist\n"),
            Some("orcrist".to_owned())
        );
        assert_eq!(
            sanitize_default_mesh_label("  my-macbook.local  "),
            Some("my-macbook.local".to_owned())
        );
        assert_eq!(
            sanitize_default_mesh_label("bad host/name!@#"),
            Some("bad-host-name".to_owned())
        );
        assert_eq!(sanitize_default_mesh_label("   \n\t  "), None);
        assert_eq!(sanitize_default_mesh_label("---!!!---"), None);

        let long_host = "a".repeat(100);
        let sanitized = sanitize_default_mesh_label(&long_host).expect("truncated label");
        assert_eq!(sanitized.len(), 64);
        assert!(validate_mesh_label(&sanitized).is_ok());
    }

    #[test]
    fn parse_remote_bootstrap_probe_parses_valid_and_rejects_malformed() {
        let probe = parse_remote_bootstrap_probe(
            "Welcome banner\nEPSILON_BIN=/home/ops/.local/bin/epsilon\nHAS_NIX=0\nREMOTE_OS=Linux\nREMOTE_ARCH=x86_64\nHAS_REMOTE_ENV=1\n",
        )
        .expect("parse valid probe");
        assert_eq!(
            probe,
            RemoteBootstrapProbe {
                epsilon_bin: Some("/home/ops/.local/bin/epsilon".to_owned()),
                has_nix: false,
                remote_os: "Linux".to_owned(),
                remote_arch: "x86_64".to_owned(),
                has_remote_env: true,
            }
        );

        let empty_bin = parse_remote_bootstrap_probe(
            "EPSILON_BIN=\nHAS_NIX=1\nREMOTE_OS=Darwin\nREMOTE_ARCH=arm64\nHAS_REMOTE_ENV=0\n",
        )
        .expect("parse probe with empty EPSILON_BIN");
        assert_eq!(empty_bin.epsilon_bin, None);
        assert!(empty_bin.has_nix);
        assert!(!empty_bin.has_remote_env);

        // Missing required keys or invalid booleans fail closed.
        assert!(
            parse_remote_bootstrap_probe("EPSILON_BIN=\nHAS_NIX=1\nREMOTE_OS=Linux\n").is_err()
        );
        assert!(
            parse_remote_bootstrap_probe(
                "EPSILON_BIN=\nHAS_NIX=maybe\nREMOTE_OS=Linux\nREMOTE_ARCH=x86_64\nHAS_REMOTE_ENV=0\n"
            )
            .is_err()
        );
        assert!(
            parse_remote_bootstrap_probe(
                "EPSILON_BIN=/bin/eps\x07\nHAS_NIX=0\nREMOTE_OS=Linux\nREMOTE_ARCH=x86_64\nHAS_REMOTE_ENV=0\n"
            )
            .is_err()
        );
    }

    #[cfg(unix)]
    #[test]
    fn remote_bootstrap_probe_script_executes_cleanly_under_posix_sh() {
        use std::os::unix::fs::PermissionsExt;
        use std::process::{Command as StdCommand, Stdio};

        let tmp = tempfile::tempdir().expect("tempdir");
        let fake_home = tmp.path().join("home");
        fs::create_dir_all(fake_home.join(".local/bin")).expect("mkdir .local/bin");
        fs::create_dir_all(fake_home.join(".epsilon")).expect("mkdir .epsilon");

        // Fresh home without epsilon or daemon.env.
        let mut child = StdCommand::new("sh")
            .arg("-s")
            .env("HOME", &fake_home)
            .env("PATH", "/usr/bin:/bin")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn sh for probe");
        child
            .stdin
            .take()
            .unwrap()
            .write_all(REMOTE_BOOTSTRAP_PROBE_SCRIPT.as_bytes())
            .expect("write probe script");
        let out = child.wait_with_output().expect("wait probe");
        assert!(
            out.status.success(),
            "stderr: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        let parsed = parse_remote_bootstrap_probe(&String::from_utf8_lossy(&out.stdout))
            .expect("parse fresh probe");
        assert!(!parsed.has_remote_env);
        assert!(!parsed.remote_os.is_empty());
        assert!(!parsed.remote_arch.is_empty());

        // Now add $HOME/.local/bin/epsilon and $HOME/.epsilon/daemon.env.
        let fake_eps = fake_home.join(".local/bin/epsilon");
        fs::write(&fake_eps, "#!/bin/sh\nexit 0\n").expect("write fake eps");
        fs::set_permissions(&fake_eps, fs::Permissions::from_mode(0o755)).expect("chmod");
        fs::write(fake_home.join(".epsilon/daemon.env"), "FOO=bar\n").expect("write env");

        let mut child2 = StdCommand::new("sh")
            .arg("-s")
            .env("HOME", &fake_home)
            .env("PATH", "/usr/bin:/bin")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn sh for second probe");
        child2
            .stdin
            .take()
            .unwrap()
            .write_all(REMOTE_BOOTSTRAP_PROBE_SCRIPT.as_bytes())
            .expect("write probe script");
        let out2 = child2.wait_with_output().expect("wait second probe");
        assert!(out2.status.success());
        let parsed2 = parse_remote_bootstrap_probe(&String::from_utf8_lossy(&out2.stdout))
            .expect("parse populated probe");
        assert_eq!(
            parsed2.epsilon_bin.as_deref(),
            Some(fake_eps.to_str().unwrap())
        );
        assert!(parsed2.has_remote_env);
    }

    #[cfg(unix)]
    #[test]
    fn remote_binary_install_script_verifies_sha256_atomically_and_rejects_mismatch() {
        use std::os::unix::fs::PermissionsExt;
        use std::process::{Command as StdCommand, Stdio};

        let tmp = tempfile::tempdir().expect("tempdir");
        let bin_src = tmp.path().join("epsilon-local");
        let payload = b"#!/bin/sh\necho uploaded-epsilon-ok\n";
        fs::write(&bin_src, payload).expect("write local binary");

        // Validate local binary helper + symlink/empty rejection.
        let (bytes, sha256) = read_validated_bootstrap_binary(&bin_src).expect("read binary");
        assert_eq!(bytes, payload);
        assert_eq!(sha256.len(), 64);

        let sym = tmp.path().join("epsilon-symlink");
        std::os::unix::fs::symlink(&bin_src, &sym).expect("symlink");
        assert!(read_validated_bootstrap_binary(&sym).is_err());

        let empty = tmp.path().join("empty-bin");
        fs::write(&empty, b"").expect("write empty");
        assert!(read_validated_bootstrap_binary(&empty).is_err());
        assert!(read_validated_bootstrap_binary(tmp.path()).is_err());

        // Validate command builder rejects malformed digests.
        assert!(build_remote_binary_install_command("deadbeef").is_err());
        assert!(build_remote_binary_install_command(&"A".repeat(64)).is_err());
        let cmd_ok = build_remote_binary_install_command(&sha256).expect("build cmd");
        assert!(cmd_ok.starts_with("sh -c '"));
        assert!(cmd_ok.ends_with(&format!("' epsilon-install '{sha256}'")));

        // 1. Mismatched SHA-256 fails closed without leaving target or temp files.
        let fake_home = tmp.path().join("remote-home");
        fs::create_dir_all(&fake_home).expect("mkdir home");
        let wrong_sha = "0".repeat(64);
        let cmd_bad = build_remote_binary_install_command(&wrong_sha).expect("build bad cmd");
        let mut child_bad = StdCommand::new("sh")
            .args(["-c", &cmd_bad])
            .env("HOME", &fake_home)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn bad upload");
        child_bad
            .stdin
            .take()
            .unwrap()
            .write_all(payload)
            .expect("write payload");
        let out_bad = child_bad.wait_with_output().expect("wait bad upload");
        assert!(
            !out_bad.status.success(),
            "SHA-256 mismatch must fail closed"
        );
        assert!(
            String::from_utf8_lossy(&out_bad.stderr).contains("sha256 mismatch"),
            "stderr: {}",
            String::from_utf8_lossy(&out_bad.stderr)
        );
        assert!(!fake_home.join(".local/bin/epsilon").exists());
        let leftovers: Vec<_> = fs::read_dir(fake_home.join(".local/bin"))
            .expect("read bin dir")
            .collect();
        assert!(
            leftovers.is_empty(),
            "temp file must be cleaned up on mismatch: {leftovers:?}"
        );

        // 2. Matching SHA-256 installs mode-0755 `$HOME/.local/bin/epsilon` atomically.
        let mut child_ok = StdCommand::new("sh")
            .args(["-c", &cmd_ok])
            .env("HOME", &fake_home)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn ok upload");
        child_ok
            .stdin
            .take()
            .unwrap()
            .write_all(payload)
            .expect("write payload");
        let out_ok = child_ok.wait_with_output().expect("wait ok upload");
        assert!(
            out_ok.status.success(),
            "expected success, stderr: {}",
            String::from_utf8_lossy(&out_ok.stderr)
        );
        let installed = fake_home.join(".local/bin/epsilon");
        assert_eq!(fs::read(&installed).expect("read installed"), payload);
        let mode = fs::metadata(&installed).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o755);
    }

    #[test]
    fn plan_bootstrap_install_selects_flake_binary_preinstalled_or_actionable_error() {
        let probe_with_bin = RemoteBootstrapProbe {
            epsilon_bin: Some("/home/ops/.local/bin/epsilon".to_owned()),
            has_nix: false,
            remote_os: "Linux".to_owned(),
            remote_arch: "x86_64".to_owned(),
            has_remote_env: false,
        };
        let probe_empty_no_nix = RemoteBootstrapProbe {
            epsilon_bin: None,
            has_nix: false,
            remote_os: "Linux".to_owned(),
            remote_arch: "aarch64".to_owned(),
            has_remote_env: false,
        };

        // Path A: explicit `--flake` and `$EPSILON_BOOTSTRAP_FLAKE`.
        assert_eq!(
            plan_bootstrap_install(
                "vm.example.com",
                Some("github:example/epsilon"),
                None,
                None,
                &probe_with_bin
            )
            .unwrap(),
            BootstrapInstallPlan::Flake("github:example/epsilon".to_owned())
        );
        assert_eq!(
            plan_bootstrap_install(
                "vm.example.com",
                None,
                None,
                Some("github:example/env-flake"),
                &probe_with_bin
            )
            .unwrap(),
            BootstrapInstallPlan::Flake("github:example/env-flake".to_owned())
        );

        // Path B: explicit `--binary` wins even if ambient `$EPSILON_BOOTSTRAP_FLAKE` is set.
        let sha = "a".repeat(64);
        assert_eq!(
            plan_bootstrap_install(
                "vm.example.com",
                None,
                Some(&sha),
                Some("github:example/env-flake"),
                &probe_empty_no_nix
            )
            .unwrap(),
            BootstrapInstallPlan::Binary {
                sha256: sha.clone()
            }
        );
        // Mutual exclusion between `--flake` and `--binary`.
        assert!(
            plan_bootstrap_install(
                "vm.example.com",
                Some("github:example/epsilon"),
                Some(&sha),
                None,
                &probe_empty_no_nix
            )
            .is_err()
        );

        // Path C fast path: preinstalled remote binary reused without Nix.
        assert_eq!(
            plan_bootstrap_install("vm.example.com", None, None, None, &probe_with_bin).unwrap(),
            BootstrapInstallPlan::ReuseExisting("/home/ops/.local/bin/epsilon".to_owned())
        );

        // Path C missing binary: actionable fail-closed error naming OS/arch, Nix status, and next steps.
        let err = plan_bootstrap_install("vm.example.com", None, None, None, &probe_empty_no_nix)
            .expect_err("missing remote binary without flags must fail closed")
            .to_string();
        assert!(err.contains("Linux/aarch64"), "err: {err}");
        assert!(err.contains("nix was not detected"), "err: {err}");
        assert!(err.contains("--binary <path-to-epsilon>"), "err: {err}");
        assert!(err.contains("--flake <flake-ref>"), "err: {err}");
        assert!(err.contains(ENV_EPSILON_BOOTSTRAP_FLAKE), "err: {err}");
    }

    #[test]
    fn plan_bootstrap_env_sync_covers_no_clobber_matrix() {
        let local_default = Path::new("/tmp/home/daemon.env");
        let explicit = Path::new("/tmp/custom.env");

        // Explicit `--env-file` always streams explicit file (no-clobber enforced by remote daemon install unless `--force-env`).
        assert_eq!(
            plan_bootstrap_env_sync(Some(explicit), false, false, true, local_default, true),
            BootstrapEnvSyncPlan::StreamExplicit(explicit.to_path_buf())
        );
        // `--no-env` always skips.
        assert_eq!(
            plan_bootstrap_env_sync(None, true, true, false, local_default, true),
            BootstrapEnvSyncPlan::SkipDisabled
        );
        // Remote already has daemon.env + `!force_env` -> preserve existing remote!
        assert_eq!(
            plan_bootstrap_env_sync(None, false, false, true, local_default, true),
            BootstrapEnvSyncPlan::PreserveExistingRemote
        );
        assert_eq!(
            plan_bootstrap_env_sync(None, false, false, true, local_default, false),
            BootstrapEnvSyncPlan::PreserveExistingRemote
        );
        // Remote has daemon.env + `force_env` + local exists -> stream local default.
        assert_eq!(
            plan_bootstrap_env_sync(None, false, true, true, local_default, true),
            BootstrapEnvSyncPlan::StreamLocalDefault(local_default.to_path_buf())
        );
        // Remote lacks daemon.env + local exists -> stream local default.
        assert_eq!(
            plan_bootstrap_env_sync(None, false, false, false, local_default, true),
            BootstrapEnvSyncPlan::StreamLocalDefault(local_default.to_path_buf())
        );
        // Remote lacks daemon.env + no local daemon.env -> skip cleanly.
        assert_eq!(
            plan_bootstrap_env_sync(None, false, false, false, local_default, false),
            BootstrapEnvSyncPlan::SkipNoLocalEnv
        );
    }

    #[test]
    fn policy_hint_and_quic_remediation_and_owner_label_are_valid_and_actionable() {
        let hint = build_bootstrap_inbound_policy_hint("ops@vm.example.com", "peer-local-123");
        assert!(
            hint.contains("epsilon --ssh ops@vm.example.com policy set --peer peer-local-123 ask"),
            "hint: {hint}"
        );
        assert!(
            !hint.contains("--default"),
            "invalid --default flag in hint: {hint}"
        );
        assert!(
            !hint.contains("--mode"),
            "invalid --mode flag in hint: {hint}"
        );

        let rem_port = build_quic_verify_remediation(
            "ops@vm.example.com",
            "vm-01",
            Some(11204),
            Some("timed out after 5000ms"),
        );
        assert!(rem_port.contains("UDP port 11204"));
        assert!(rem_port.contains("epsilon mesh relay set <domain>"));
        assert!(rem_port.contains("epsilon --ssh ops@vm.example.com daemon status"));
        assert!(rem_port.contains("--no-verify"));

        let rem_default = build_quic_verify_remediation("vm.example.com", "vm", None, None);
        assert!(rem_default.contains("--iroh-port <PORT>"));
        assert!(rem_default.contains("epsilon mesh relay set <domain>"));
        assert!(rem_default.contains("epsilon --ssh vm.example.com daemon status"));
        assert!(rem_default.contains("--no-verify"));

        assert_eq!(sanitize_owner_device_label(None), "owner-device");
        assert_eq!(sanitize_owner_device_label(Some("   ")), "owner-device");
        assert_eq!(sanitize_owner_device_label(Some("---")), "owner-device");
        assert_eq!(
            sanitize_owner_device_label(Some("workstation.local")),
            "workstation.local"
        );
        assert_eq!(
            sanitize_owner_device_label(Some("my laptop!#1")),
            "my-laptop--1"
        );
    }
}
