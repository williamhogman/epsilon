//! Daemon-side encrypted Mobile-RPC Rendezvous Bridge (`#267`, `[D49]`, `[D52]`, `[D59]`,
//! `[D70]`, `[D81]`, `[D83]`, `PR-08`, ADR 0016, ADR 0019, ADR 0021).
//!
//! Bridges an end-to-end encrypted zero-knowledge `RendezvousServer` (`MobileRendezvousMessage`
//! sealed with ChaCha20-Poly1305 under `SwarmKey`) to a strict compile-time exhaustive allowlist
//! of local daemon RPCs (`MobileBridgeMethod`) and Ed25519-signed mobile approvals (`[D70]`).
//!
//! Security & fail-closed invariants (`PR-08`):
//! - Unsigned `inbox.approve` / `inbox.deny` are strictly excluded from [`MobileBridgeMethod`];
//!   mobile approvals must arrive as Ed25519-signed `MobileRendezvousMessage::ApprovalDecision`
//!   verified via `DaemonState::apply_signed_mobile_approval`.
//! - Self-echo (`env.sender_peer == local_peer_id`) and inbound `ServerFrame` /
//!   `PendingApprovalNotice` messages are strictly ignored to prevent reflection loops.
//! - Config (`<home>/mesh/mobile_bridge.json`) and durable cursor
//!   (`<home>/mesh/mobile_bridge_cursor.json`) are written atomically with `0600` permissions and
//!   read with `O_NOFOLLOW` + regular-file + private-mode checks.
//! - `url_file` and `key_file` reject symlinks (`O_NOFOLLOW` / `symlink_metadata`) and `key_file`
//!   strictly enforces `0600`/`0400` permissions on Unix.
//! - Status RPCs, logs, and error strings never emit `swarm_key_hex`, key file contents, or
//!   capability URL paths/queries/fragments.

use std::collections::{BTreeMap, VecDeque};
use std::fmt;
use std::fs::{self, OpenOptions};
use std::io::{ErrorKind, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering, compiler_fence};
use std::sync::{Arc, Mutex as StdMutex};
use std::time::Duration;

use epsilon_bus::{
    CHACHA20_POLY1305_NONCE_LEN, ChaCha20Poly1305Cipher, RendezvousClient, SwarmKey,
    constant_time_eq, hash_swarm_id, open_rendezvous_envelope, sha256_hex,
};
use epsilon_core::{CoreError, CoreResult};
use epsilon_proto::{
    ApprovalRecord, CardKind, MobileRendezvousMessage, PeerId, RpcError, RpcId, RpcResponse,
    ServerFrame, SwarmId,
};
use rand::TryRngCore;
use rand::rngs::OsRng;
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use tokio::sync::{mpsc, watch};
use tokio::task::JoinHandle;
use tracing::{debug, warn};

use crate::mesh_dispatch::parse_strict_swarm_key_hex;
use crate::mesh_rpc::{ensure_private_dir_created, path_exists_no_symlink};
use crate::state::{
    DaemonState, error_codes, map_core_err, parse_optional_params, parse_params, validate_id_slug,
};

/// Persisted mobile bridge config filename inside `<home>/mesh/`.
pub const MOBILE_BRIDGE_CONFIG_FILENAME: &str = "mobile_bridge.json";

/// Persisted mobile bridge cursor & dedup filename inside `<home>/mesh/`.
pub const MOBILE_BRIDGE_CURSOR_FILENAME: &str = "mobile_bridge_cursor.json";

/// Auto-discovered relay URL filename inside `<home>/`.
pub const DEFAULT_MOBILE_RELAY_URL_FILENAME: &str = "mobile-relay.url";

/// Auto-discovered relay key filename inside `<home>/`.
pub const DEFAULT_MOBILE_RELAY_KEY_FILENAME: &str = "mobile-relay.key";

/// Maximum accepted persisted config file size (64 KiB, `PR-08`).
const MAX_BRIDGE_CONFIG_BYTES: u64 = 64 * 1024;

/// Maximum accepted persisted cursor file size (256 KiB, `PR-08`).
const MAX_BRIDGE_CURSOR_BYTES: u64 = 256 * 1024;

/// Maximum accepted `url_file` size (2 KiB, `PR-08`).
const MAX_URL_FILE_BYTES: u64 = 2 * 1024;

/// Maximum accepted `key_file` size (256 bytes, `PR-08`).
const MAX_KEY_FILE_BYTES: u64 = 256;

/// Bounded per-swarm processed mutating request-ID ring size (`PR-08`).
pub const MAX_RECENT_REQUEST_IDS: usize = 512;

/// Bounded number of swarm cursor entries retained in `mobile_bridge_cursor.json` (`PR-08`).
const MAX_TRACKED_SWARM_CURSORS: usize = 32;

/// Maximum plaintext JSON payload sealed into a single outbound `RendezvousEnvelope`
/// (leaves room for AEAD tag + base64 + JSON envelope overhead under `MAX_RENDEZVOUS_BODY_BYTES`).
const MAX_OUTBOUND_PLAINTEXT_BYTES: usize = 180 * 1024;

/// Bounded best-effort channel capacity for proactive `PendingApprovalNotice` pushes (`PR-08`).
const PENDING_APPROVAL_CHANNEL_CAPACITY: usize = 128;

/// Maximum redacted error string length retained in status (`PR-08`).
const MAX_REDACTED_ERROR_LEN: usize = 256;

/// Proposed active polling interval when traffic is flowing ("TBD, measure first").
pub const ACTIVE_POLL_INTERVAL_MS: u64 = 500;

/// Proposed idle polling interval after consecutive empty polls ("TBD, measure first").
pub const IDLE_POLL_INTERVAL_MS: u64 = 2_000;

/// Proposed number of consecutive idle polls before relaxing to `IDLE_POLL_INTERVAL_MS`
/// ("TBD, measure first").
const IDLE_STREAK_THRESHOLD: u32 = 4;

/// Proposed initial error backoff on transient relay failures ("TBD, measure first").
pub const ERROR_BACKOFF_INITIAL_MS: u64 = 1_000;

/// Proposed maximum error backoff cap on transient relay failures ("TBD, measure first").
pub const ERROR_BACKOFF_MAX_MS: u64 = 30_000;

/// Bounded shutdown wait before aborting a wedged supervisor task ("TBD, measure first").
const BRIDGE_STOP_GRACE: Duration = Duration::from_secs(2);

// -----------------------------------------------------------------------------
// Compile-Time Exhaustive Mobile RPC Allowlist (ZERO catch-all arms!)
// -----------------------------------------------------------------------------

/// Strict compile-time exhaustive allowlist of daemon RPC methods callable over the encrypted
/// Mobile-RPC Rendezvous Bridge (`#267`, `[D70]`, `PR-08`).
///
/// SECURITY INVARIANT: Unsigned `inbox.approve` and `inbox.deny`, destructive `swarm.kill`,
/// `policy.set`, `session.prompt`, `daemon.drain`, and `inbox.mobile_bridge.*` MUST NEVER be
/// variants of this enum.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum MobileBridgeMethod {
    // Read / UI methods
    InboxList,
    MeshGatewaySnapshot,
    UserAgentStatus,
    SessionOpen,
    CardList,
    CardShow,
    BoardTail,
    SwarmList,
    SwarmStatus,
    SwarmTree,
    AgentList,
    AgentGet,
    AgentTree,
    ProjectList,
    ProjectGet,
    DaemonInfo,
    // Owner action methods (mutating; deduplicated by request ID)
    InboxRespond,
    InboxTriage,
    CardRespond,
    CardTriage,
    UserAgentPrompt,
}

impl MobileBridgeMethod {
    /// Strictly parse a wire JSON-RPC method name into an allowlisted [`MobileBridgeMethod`].
    /// Returns `None` (fail-closed) for every non-allowlisted method.
    pub fn from_method_name(method: &str) -> Option<Self> {
        match method {
            "inbox.list" => Some(Self::InboxList),
            "mesh.gateway.snapshot" => Some(Self::MeshGatewaySnapshot),
            "user_agent.status" => Some(Self::UserAgentStatus),
            "session.open" => Some(Self::SessionOpen),
            "card.list" => Some(Self::CardList),
            "card.show" | "card.get" => Some(Self::CardShow),
            "board.tail" => Some(Self::BoardTail),
            "swarm.list" => Some(Self::SwarmList),
            "swarm.status" => Some(Self::SwarmStatus),
            "swarm.tree" => Some(Self::SwarmTree),
            "agent.list" => Some(Self::AgentList),
            "agent.get" => Some(Self::AgentGet),
            "agent.tree" => Some(Self::AgentTree),
            "project.list" => Some(Self::ProjectList),
            "project.get" => Some(Self::ProjectGet),
            "daemon.info" => Some(Self::DaemonInfo),
            "inbox.respond" => Some(Self::InboxRespond),
            "inbox.triage" => Some(Self::InboxTriage),
            "card.respond" => Some(Self::CardRespond),
            "card.triage" => Some(Self::CardTriage),
            "user_agent.prompt" => Some(Self::UserAgentPrompt),
            _ => None,
        }
    }

    /// Canonical RPC method name (exhaustive; zero catch-all arms).
    pub fn as_method_name(self) -> &'static str {
        match self {
            Self::InboxList => "inbox.list",
            Self::MeshGatewaySnapshot => "mesh.gateway.snapshot",
            Self::UserAgentStatus => "user_agent.status",
            Self::SessionOpen => "session.open",
            Self::CardList => "card.list",
            Self::CardShow => "card.show",
            Self::BoardTail => "board.tail",
            Self::SwarmList => "swarm.list",
            Self::SwarmStatus => "swarm.status",
            Self::SwarmTree => "swarm.tree",
            Self::AgentList => "agent.list",
            Self::AgentGet => "agent.get",
            Self::AgentTree => "agent.tree",
            Self::ProjectList => "project.list",
            Self::ProjectGet => "project.get",
            Self::DaemonInfo => "daemon.info",
            Self::InboxRespond => "inbox.respond",
            Self::InboxTriage => "inbox.triage",
            Self::CardRespond => "card.respond",
            Self::CardTriage => "card.triage",
            Self::UserAgentPrompt => "user_agent.prompt",
        }
    }

    /// Whether this method mutates daemon state and therefore MUST be deduplicated by
    /// durable request ID across replays and daemon restarts (exhaustive; zero catch-all arms).
    pub fn is_mutating(self) -> bool {
        match self {
            Self::InboxList
            | Self::MeshGatewaySnapshot
            | Self::UserAgentStatus
            | Self::SessionOpen
            | Self::CardList
            | Self::CardShow
            | Self::BoardTail
            | Self::SwarmList
            | Self::SwarmStatus
            | Self::SwarmTree
            | Self::AgentList
            | Self::AgentGet
            | Self::AgentTree
            | Self::ProjectList
            | Self::ProjectGet
            | Self::DaemonInfo => false,
            Self::InboxRespond
            | Self::InboxTriage
            | Self::CardRespond
            | Self::CardTriage
            | Self::UserAgentPrompt => true,
        }
    }
}

// -----------------------------------------------------------------------------
// Zeroizing Secret Wrappers & Redaction Helpers
// -----------------------------------------------------------------------------

struct ZeroizingBytes(Vec<u8>);

impl Drop for ZeroizingBytes {
    fn drop(&mut self) {
        zeroize_bytes_in_place(&mut self.0);
    }
}

struct ZeroizingString(String);

impl Drop for ZeroizingString {
    fn drop(&mut self) {
        zeroize_string_in_place(&mut self.0);
    }
}

fn zeroize_bytes_in_place(buf: &mut [u8]) {
    for b in buf.iter_mut() {
        // SAFETY: `b` is a valid, aligned, writable byte inside `buf`.
        unsafe { std::ptr::write_volatile(b, 0) };
    }
    compiler_fence(Ordering::SeqCst);
}

fn zeroize_string_in_place(s: &mut String) {
    // SAFETY: writing `0u8` to every initialized byte preserves valid UTF-8.
    let bytes = unsafe { s.as_bytes_mut() };
    zeroize_bytes_in_place(bytes);
    s.clear();
}

fn strip_trailing_crlf(s: &mut String) {
    while s.ends_with('\n') || s.ends_with('\r') {
        s.pop();
    }
}

/// Extract ONLY `scheme://host[:port]` from a rendezvous URL, stripping any capability path,
/// query string, fragment, or userinfo so secrets never leak into logs, errors, or RPC status.
pub fn redact_rendezvous_url_origin(raw: &str) -> String {
    let trimmed = raw.trim();
    let Some((scheme, rest)) = trimmed.split_once("://") else {
        return "<redacted>".to_owned();
    };
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    let host_port = authority.rsplit('@').next().unwrap_or("");
    if host_port.is_empty() {
        return "<redacted>".to_owned();
    }
    format!("{scheme}://{host_port}")
}

/// Sanitize an error message before storing in `last_error_redacted` or logging: strips the raw
/// configured URL (including any capability path) and enforces a strict byte length bound.
fn redact_error_message(err_msg: &str, raw_url: &str, url_origin_redacted: &str) -> String {
    let mut sanitized = if !raw_url.is_empty() {
        let trimmed = raw_url.trim().trim_end_matches('/');
        let mut s = err_msg.replace(trimmed, url_origin_redacted);
        // Also strip any non-trivial capability path segment from `raw_url`.
        if let Some((_, rest)) = trimmed.split_once("://")
            && let Some(slash_idx) = rest.find('/')
        {
            let path = &rest[slash_idx..];
            if path.len() > 1 {
                s = s.replace(path, "/<redacted>");
            }
        }
        s
    } else {
        err_msg.to_owned()
    };

    if sanitized.len() > MAX_REDACTED_ERROR_LEN {
        let mut cut = MAX_REDACTED_ERROR_LEN;
        while cut > 0 && !sanitized.is_char_boundary(cut) {
            cut -= 1;
        }
        sanitized.truncate(cut);
        sanitized.push_str("...");
    }
    sanitized
}

// -----------------------------------------------------------------------------
// Persisted Config, Cursor & Redacted Status Types
// -----------------------------------------------------------------------------

/// Persisted `0600` mobile bridge configuration stored at `<home>/mesh/mobile_bridge.json`.
///
/// Prefers `url_file` / `key_file` references when supplied so secrets remain in dedicated `0600`
/// files (`<home>/mobile-relay.{url,key}`). Any inline secret material is scrubbed on `Drop`.
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MobileBridgeConfig {
    pub enabled: bool,
    pub swarm_id: SwarmId,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rendezvous_url: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub url_file: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub key_file: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub inline_key_hex: Option<String>,
}

impl fmt::Debug for MobileBridgeConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MobileBridgeConfig")
            .field("enabled", &self.enabled)
            .field("swarm_id", &self.swarm_id)
            .field(
                "rendezvous_url",
                &self
                    .rendezvous_url
                    .as_deref()
                    .map(redact_rendezvous_url_origin),
            )
            .field("url_file", &self.url_file)
            .field("key_file", &self.key_file)
            .field(
                "inline_key_hex",
                &self.inline_key_hex.as_ref().map(|_| "<redacted>"),
            )
            .finish()
    }
}

impl Drop for MobileBridgeConfig {
    fn drop(&mut self) {
        if let Some(ref mut hex) = self.inline_key_hex {
            zeroize_string_in_place(hex);
        }
        if let Some(ref mut url) = self.rendezvous_url {
            zeroize_string_in_place(url);
        }
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct MobileBridgeCursorFile {
    #[serde(default)]
    swarms: BTreeMap<String, SwarmBridgeCursor>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct SwarmBridgeCursor {
    #[serde(default)]
    last_seq: u64,
    #[serde(default)]
    recent_request_ids: VecDeque<String>,
}

impl MobileBridgeCursorFile {
    fn cursor_for(&self, swarm_id_hash: &str) -> SwarmBridgeCursor {
        self.swarms.get(swarm_id_hash).cloned().unwrap_or_default()
    }

    fn entry_mut(&mut self, swarm_id_hash: &str) -> &mut SwarmBridgeCursor {
        if !self.swarms.contains_key(swarm_id_hash)
            && self.swarms.len() >= MAX_TRACKED_SWARM_CURSORS
            && let Some(oldest_key) = self.swarms.keys().next().cloned()
        {
            self.swarms.remove(&oldest_key);
        }
        self.swarms.entry(swarm_id_hash.to_owned()).or_default()
    }

    fn advance_seq(&mut self, swarm_id_hash: &str, seq: u64) {
        let entry = self.entry_mut(swarm_id_hash);
        if seq > entry.last_seq {
            entry.last_seq = seq;
        }
    }

    fn has_recent_request_id(&self, swarm_id_hash: &str, dedup_key: &str) -> bool {
        self.swarms
            .get(swarm_id_hash)
            .is_some_and(|c| c.recent_request_ids.iter().any(|k| k == dedup_key))
    }

    fn record_request_id(&mut self, swarm_id_hash: &str, dedup_key: String) {
        let entry = self.entry_mut(swarm_id_hash);
        if entry.recent_request_ids.iter().any(|k| k == &dedup_key) {
            return;
        }
        while entry.recent_request_ids.len() >= MAX_RECENT_REQUEST_IDS {
            entry.recent_request_ids.pop_front();
        }
        entry.recent_request_ids.push_back(dedup_key);
    }

    fn normalize_bounds(&mut self) {
        while self.swarms.len() > MAX_TRACKED_SWARM_CURSORS {
            if let Some(first) = self.swarms.keys().next().cloned() {
                self.swarms.remove(&first);
            } else {
                break;
            }
        }
        for cursor in self.swarms.values_mut() {
            while cursor.recent_request_ids.len() > MAX_RECENT_REQUEST_IDS {
                cursor.recent_request_ids.pop_front();
            }
        }
    }
}

/// Strictly redacted status returned by `inbox.mobile_bridge.{start,status,stop}`.
/// Contains ZERO secret key material, key file contents, or capability URL paths/queries/fragments.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct MobileBridgeStatus {
    pub enabled: bool,
    pub running: bool,
    pub swarm_id: Option<SwarmId>,
    pub swarm_id_hash: Option<String>,
    pub url_origin_redacted: Option<String>,
    pub last_seq: u64,
    pub requests_handled: u64,
    pub approvals_applied: u64,
    pub notices_pushed: u64,
    pub rejected: u64,
    pub duplicates_skipped: u64,
    pub errors: u64,
    pub last_error_redacted: Option<String>,
}

// -----------------------------------------------------------------------------
// RPC Parameter Types
// -----------------------------------------------------------------------------

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct MobileBridgeStartParams {
    swarm_id: SwarmId,
    #[serde(default)]
    url: Option<String>,
    #[serde(default)]
    url_file: Option<String>,
    #[serde(default)]
    key_hex: Option<String>,
    #[serde(default)]
    key_file: Option<String>,
}

impl Drop for MobileBridgeStartParams {
    fn drop(&mut self) {
        if let Some(ref mut k) = self.key_hex {
            zeroize_string_in_place(k);
        }
        if let Some(ref mut u) = self.url {
            zeroize_string_in_place(u);
        }
    }
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct MobileBridgeStatusParams {}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct MobileBridgeStopParams {
    #[serde(default = "default_true")]
    persist: bool,
}

impl Default for MobileBridgeStopParams {
    fn default() -> Self {
        Self { persist: true }
    }
}

fn default_true() -> bool {
    true
}

// -----------------------------------------------------------------------------
// Runtime Metrics & Controller Stored on DaemonState
// -----------------------------------------------------------------------------

#[derive(Debug, Default)]
struct MobileBridgeMetrics {
    last_seq: AtomicU64,
    requests_handled: AtomicU64,
    approvals_applied: AtomicU64,
    notices_pushed: AtomicU64,
    rejected: AtomicU64,
    duplicates_skipped: AtomicU64,
    errors: AtomicU64,
    last_error_redacted: StdMutex<Option<String>>,
}

impl MobileBridgeMetrics {
    fn with_initial_seq(last_seq: u64) -> Self {
        Self {
            last_seq: AtomicU64::new(last_seq),
            ..Self::default()
        }
    }

    fn set_last_seq(&self, seq: u64) {
        self.last_seq.fetch_max(seq, Ordering::SeqCst);
    }

    fn inc_requests_handled(&self) {
        self.requests_handled.fetch_add(1, Ordering::SeqCst);
    }

    fn inc_approvals_applied(&self) {
        self.approvals_applied.fetch_add(1, Ordering::SeqCst);
    }

    fn inc_notices_pushed(&self) {
        self.notices_pushed.fetch_add(1, Ordering::SeqCst);
    }

    fn inc_rejected(&self) {
        self.rejected.fetch_add(1, Ordering::SeqCst);
    }

    fn inc_duplicates_skipped(&self) {
        self.duplicates_skipped.fetch_add(1, Ordering::SeqCst);
    }

    fn inc_errors(&self, redacted_msg: String) {
        self.errors.fetch_add(1, Ordering::SeqCst);
        *self
            .last_error_redacted
            .lock()
            .unwrap_or_else(|p| p.into_inner()) = Some(redacted_msg);
    }

    fn clear_last_error(&self) {
        *self
            .last_error_redacted
            .lock()
            .unwrap_or_else(|p| p.into_inner()) = None;
    }
}

struct ActiveMobileBridge {
    swarm_id: SwarmId,
    swarm_id_hash: String,
    url_origin_redacted: String,
    shutdown_tx: watch::Sender<bool>,
    pending_approval_tx: mpsc::Sender<ApprovalRecord>,
    metrics: Arc<MobileBridgeMetrics>,
    handle: JoinHandle<()>,
}

impl ActiveMobileBridge {
    fn snapshot_status(&self, enabled: bool) -> MobileBridgeStatus {
        let last_error = self
            .metrics
            .last_error_redacted
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .clone();
        MobileBridgeStatus {
            enabled,
            running: !self.handle.is_finished(),
            swarm_id: Some(self.swarm_id.clone()),
            swarm_id_hash: Some(self.swarm_id_hash.clone()),
            url_origin_redacted: Some(self.url_origin_redacted.clone()),
            last_seq: self.metrics.last_seq.load(Ordering::SeqCst),
            requests_handled: self.metrics.requests_handled.load(Ordering::SeqCst),
            approvals_applied: self.metrics.approvals_applied.load(Ordering::SeqCst),
            notices_pushed: self.metrics.notices_pushed.load(Ordering::SeqCst),
            rejected: self.metrics.rejected.load(Ordering::SeqCst),
            duplicates_skipped: self.metrics.duplicates_skipped.load(Ordering::SeqCst),
            errors: self.metrics.errors.load(Ordering::SeqCst),
            last_error_redacted: last_error,
        }
    }
}

/// Daemon-owned controller for the single active encrypted mobile-RPC rendezvous bridge.
#[derive(Default)]
pub(crate) struct MobileBridgeController {
    active: Option<ActiveMobileBridge>,
    last_status: MobileBridgeStatus,
}

impl MobileBridgeController {
    pub(crate) fn notify_pending_approval(&self, record: ApprovalRecord) {
        if let Some(active) = &self.active {
            // Bounded best-effort send: never blocks RPCs or dispatch handling.
            if let Err(err) = active.pending_approval_tx.try_send(record) {
                debug!("mobile bridge pending approval channel full or closed: {err}");
            }
        }
    }

    pub(crate) fn status(&self) -> MobileBridgeStatus {
        if let Some(active) = &self.active {
            active.snapshot_status(true)
        } else {
            self.last_status.clone()
        }
    }
}

// -----------------------------------------------------------------------------
// Validated Runtime Bundle
// -----------------------------------------------------------------------------

struct ResolvedBridgeCredentials {
    swarm_id: SwarmId,
    swarm_id_hash: String,
    client: RendezvousClient,
    swarm_key: SwarmKey,
    raw_url_for_redaction: ZeroizingString,
    url_origin_redacted: String,
}

// -----------------------------------------------------------------------------
// Fail-Closed Private File Helpers (`O_NOFOLLOW`, `0600`, atomic write)
// -----------------------------------------------------------------------------

fn ensure_non_symlink_dir(path: &Path) -> CoreResult<()> {
    match fs::symlink_metadata(path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                return Err(CoreError::InvalidState(format!(
                    "refusing symlink directory '{}'",
                    path.display()
                )));
            }
            if !meta.is_dir() {
                return Err(CoreError::InvalidState(format!(
                    "expected directory at '{}'",
                    path.display()
                )));
            }
            Ok(())
        }
        Err(err) if err.kind() == ErrorKind::NotFound => Ok(()),
        Err(err) => Err(CoreError::Io(format!(
            "failed to inspect directory '{}': {err}",
            path.display()
        ))),
    }
}

fn read_secret_file_no_symlink(
    path: &Path,
    max_bytes: u64,
    require_private_mode: bool,
    label: &str,
) -> CoreResult<ZeroizingString> {
    let meta = fs::symlink_metadata(path).map_err(|err| {
        if err.kind() == ErrorKind::NotFound {
            CoreError::NotFound(format!("{label} '{}'", path.display()))
        } else {
            CoreError::Io(format!(
                "failed to inspect {label} '{}': {err}",
                path.display()
            ))
        }
    })?;
    if meta.file_type().is_symlink() {
        return Err(CoreError::InvalidState(format!(
            "refusing symlink {label} '{}'",
            path.display()
        )));
    }
    if !meta.is_file() {
        return Err(CoreError::InvalidState(format!(
            "refusing non-regular {label} '{}'",
            path.display()
        )));
    }

    let mut opts = OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }

    let file = match opts.open(path) {
        Ok(f) => f,
        #[cfg(unix)]
        Err(err) if err.raw_os_error() == Some(libc::ELOOP) => {
            return Err(CoreError::InvalidState(format!(
                "refusing symlink {label} '{}'",
                path.display()
            )));
        }
        Err(err) => {
            return Err(CoreError::Io(format!(
                "failed to open {label} '{}': {err}",
                path.display()
            )));
        }
    };

    let fmeta = file.metadata().map_err(|err| {
        CoreError::Io(format!(
            "failed to stat {label} '{}': {err}",
            path.display()
        ))
    })?;
    if !fmeta.is_file() {
        return Err(CoreError::InvalidState(format!(
            "refusing non-regular {label} '{}'",
            path.display()
        )));
    }
    if fmeta.len() > max_bytes {
        return Err(CoreError::InvalidState(format!(
            "{label} '{}' size {} exceeds limit {max_bytes}",
            path.display(),
            fmeta.len()
        )));
    }

    #[cfg(unix)]
    if require_private_mode {
        use std::os::unix::fs::PermissionsExt;
        let mode = fmeta.permissions().mode() & 0o777;
        if mode != 0o600 && mode != 0o400 {
            return Err(CoreError::InvalidState(format!(
                "refusing {label} '{}' with insecure permissions {:04o} (expected 0600 or 0400)",
                path.display(),
                mode
            )));
        }
    }
    #[cfg(not(unix))]
    let _ = require_private_mode;

    let mut raw = ZeroizingBytes(Vec::new());
    file.take(max_bytes.saturating_add(1))
        .read_to_end(&mut raw.0)
        .map_err(|err| {
            CoreError::Io(format!(
                "failed to read {label} '{}': {err}",
                path.display()
            ))
        })?;
    if raw.0.len() as u64 > max_bytes {
        return Err(CoreError::InvalidState(format!(
            "{label} '{}' exceeded {max_bytes} byte limit",
            path.display()
        )));
    }

    let text = std::str::from_utf8(&raw.0)
        .map_err(|_| CoreError::InvalidEntry(format!("{label} contains non-UTF-8 bytes")))?
        .to_owned();
    drop(raw);

    let mut out = ZeroizingString(text);
    strip_trailing_crlf(&mut out.0);
    Ok(out)
}

fn write_private_json_atomic_zeroized<T: Serialize>(
    dir: &Path,
    path: &Path,
    value: &T,
) -> CoreResult<()> {
    ensure_private_dir_created(dir)?;
    let _ = path_exists_no_symlink(path)?;

    let body = ZeroizingBytes(serde_json::to_vec_pretty(value).map_err(|err| {
        CoreError::InvalidEntry(format!("serialize mobile bridge JSON failed: {err}"))
    })?);

    let mut rand_bytes = [0u8; 8];
    OsRng
        .try_fill_bytes(&mut rand_bytes)
        .map_err(|err| CoreError::Io(format!("OS CSPRNG failed: {err}")))?;
    let base = path
        .file_name()
        .and_then(|n| n.to_str())
        .filter(|n| !n.is_empty() && !n.contains('/') && !n.contains('\\'))
        .unwrap_or("mobile_bridge");
    let mut suffix = String::with_capacity(16);
    const HEX: &[u8; 16] = b"0123456789abcdef";
    for b in rand_bytes {
        suffix.push(HEX[(b >> 4) as usize] as char);
        suffix.push(HEX[(b & 0x0f) as usize] as char);
    }
    let tmp_path = dir.join(format!(".{base}.tmp.{}.{suffix}", std::process::id()));

    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }

    let mut file = opts.open(&tmp_path).map_err(|err| {
        CoreError::Io(format!(
            "failed to create temp mobile bridge file '{}': {err}",
            tmp_path.display()
        ))
    })?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if let Err(err) = file.set_permissions(fs::Permissions::from_mode(0o600)) {
            drop(file);
            let _ = fs::remove_file(&tmp_path);
            return Err(CoreError::Io(format!(
                "failed to set 0600 permissions on '{}': {err}",
                tmp_path.display()
            )));
        }
    }

    if let Err(err) = file
        .write_all(&body.0)
        .and_then(|()| file.write_all(b"\n"))
        .and_then(|()| file.sync_all())
    {
        drop(file);
        let _ = fs::remove_file(&tmp_path);
        return Err(CoreError::Io(format!(
            "failed to write temp mobile bridge file '{}': {err}",
            tmp_path.display()
        )));
    }
    drop(file);
    drop(body);

    if let Err(err) = fs::rename(&tmp_path, path) {
        let _ = fs::remove_file(&tmp_path);
        return Err(CoreError::Io(format!(
            "failed to commit mobile bridge file '{}': {err}",
            path.display()
        )));
    }
    Ok(())
}

fn read_private_json_zeroized<T: DeserializeOwned>(
    dir: &Path,
    path: &Path,
    max_bytes: u64,
) -> CoreResult<Option<T>> {
    ensure_non_symlink_dir(dir)?;
    let mut opts = OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }

    let file = match opts.open(path) {
        Ok(f) => f,
        Err(err) if err.kind() == ErrorKind::NotFound => return Ok(None),
        #[cfg(unix)]
        Err(err) if err.raw_os_error() == Some(libc::ELOOP) => {
            return Err(CoreError::InvalidState(format!(
                "refusing symlink mobile bridge file '{}'",
                path.display()
            )));
        }
        Err(err) => {
            return Err(CoreError::Io(format!(
                "failed to open mobile bridge file '{}': {err}",
                path.display()
            )));
        }
    };

    let meta = file.metadata().map_err(|err| {
        CoreError::Io(format!(
            "failed to stat mobile bridge file '{}': {err}",
            path.display()
        ))
    })?;
    if !meta.is_file() {
        return Err(CoreError::InvalidState(format!(
            "refusing non-regular mobile bridge file '{}'",
            path.display()
        )));
    }
    if meta.len() > max_bytes {
        return Err(CoreError::InvalidState(format!(
            "mobile bridge file '{}' size {} exceeds limit {max_bytes}",
            path.display(),
            meta.len()
        )));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = meta.permissions().mode() & 0o777;
        if (mode & 0o077) != 0 {
            return Err(CoreError::InvalidState(format!(
                "refusing mobile bridge file '{}' with insecure permissions {:04o} (expected 0600)",
                path.display(),
                mode
            )));
        }
    }

    let mut raw = ZeroizingBytes(Vec::new());
    file.take(max_bytes.saturating_add(1))
        .read_to_end(&mut raw.0)
        .map_err(|err| {
            CoreError::Io(format!(
                "failed to read mobile bridge file '{}': {err}",
                path.display()
            ))
        })?;
    if raw.0.len() as u64 > max_bytes {
        return Err(CoreError::InvalidState(format!(
            "mobile bridge file '{}' exceeded {max_bytes} byte limit",
            path.display()
        )));
    }

    let parsed: T = serde_json::from_slice(&raw.0).map_err(|err| {
        CoreError::InvalidState(format!(
            "corrupt JSON in mobile bridge file '{}': {err}",
            path.display()
        ))
    })?;
    drop(raw);
    Ok(Some(parsed))
}

fn canonicalize_json_value(val: &Value) -> Value {
    match val {
        Value::Object(map) => {
            let mut entries: Vec<(&String, Value)> = map
                .iter()
                .map(|(k, v)| (k, canonicalize_json_value(v)))
                .collect();
            entries.sort_by_key(|(k, _)| *k);
            let mut out = serde_json::Map::with_capacity(entries.len());
            for (k, v) in entries {
                out.insert(k.clone(), v);
            }
            Value::Object(out)
        }
        Value::Array(items) => Value::Array(items.iter().map(canonicalize_json_value).collect()),
        other => other.clone(),
    }
}

fn canonical_params_sha256_hex(params: &Value) -> String {
    let canonical = canonicalize_json_value(params);
    let bytes = serde_json::to_vec(&canonical).unwrap_or_default();
    sha256_hex(&bytes)
}

/// Compute an injective, fixed-size deduplication key scoped to
/// `(sender_peer, method, req.id, sha256(canonical_params_json))`.
///
/// Scoping prevents iOS app relaunches (which reset `requestCounter` to 0) and secondary paired
/// devices from having distinct actions silently dropped while still guaranteeing at-most-once
/// execution for true replays across sequence numbers and daemon restarts.
fn mutating_request_dedup_key(
    sender_peer: &PeerId,
    method: MobileBridgeMethod,
    id: &RpcId,
    params: &Value,
) -> String {
    let id_tag = match id {
        RpcId::Number(n) => format!("n:{n}"),
        RpcId::String(s) => format!("s:{s}"),
    };
    let params_hash = canonical_params_sha256_hex(params);
    let tuple_json = serde_json::to_vec(&(
        sender_peer.as_str(),
        method.as_method_name(),
        &id_tag,
        &params_hash,
    ))
    .unwrap_or_default();
    sha256_hex(&tuple_json)
}

fn parse_bridge_card_or_projection_id(raw: &str) -> (String, Option<SwarmId>) {
    if let Some(rest) = raw.strip_prefix("card:")
        && let Some((swarm_part, card_part)) = rest.split_once(':')
        && !swarm_part.trim().is_empty()
        && !card_part.trim().is_empty()
    {
        return (
            card_part.trim().to_owned(),
            Some(SwarmId::from(swarm_part.trim())),
        );
    }
    (raw.trim().to_owned(), None)
}

fn resolve_bridge_credentials(
    cfg: &MobileBridgeConfig,
) -> Result<ResolvedBridgeCredentials, RpcError> {
    validate_id_slug("swarm_id", cfg.swarm_id.as_str())?;

    if cfg.rendezvous_url.is_some() && cfg.url_file.is_some() {
        return Err(RpcError::new(
            RpcError::INVALID_PARAMS,
            "mobile bridge config cannot set both rendezvous_url and url_file",
        ));
    }
    if cfg.inline_key_hex.is_some() && cfg.key_file.is_some() {
        return Err(RpcError::new(
            RpcError::INVALID_PARAMS,
            "mobile bridge config cannot set both inline_key_hex and key_file",
        ));
    }

    let resolved_url = if let Some(ref url_file) = cfg.url_file {
        if url_file.trim().is_empty() {
            return Err(RpcError::new(
                RpcError::INVALID_PARAMS,
                "url_file path must not be empty",
            ));
        }
        read_secret_file_no_symlink(Path::new(url_file), MAX_URL_FILE_BYTES, false, "url_file")
            .map_err(map_core_err)?
    } else if let Some(ref url) = cfg.rendezvous_url {
        ZeroizingString(url.trim().to_owned())
    } else {
        return Err(RpcError::new(
            RpcError::INVALID_PARAMS,
            "mobile bridge config missing rendezvous_url or url_file",
        ));
    };

    let origin = redact_rendezvous_url_origin(&resolved_url.0);
    let client = RendezvousClient::new(&resolved_url.0).map_err(|err| {
        let safe_err = redact_error_message(&err.to_string(), &resolved_url.0, &origin);
        RpcError::new(
            RpcError::INVALID_PARAMS,
            format!("invalid rendezvous URL ({origin}): {safe_err}"),
        )
    })?;

    let swarm_key = if let Some(ref key_file) = cfg.key_file {
        if key_file.trim().is_empty() {
            return Err(RpcError::new(
                RpcError::INVALID_PARAMS,
                "key_file path must not be empty",
            ));
        }
        let secret =
            read_secret_file_no_symlink(Path::new(key_file), MAX_KEY_FILE_BYTES, true, "key_file")
                .map_err(map_core_err)?;
        parse_strict_swarm_key_hex(&secret.0)?
    } else if let Some(ref key_hex) = cfg.inline_key_hex {
        parse_strict_swarm_key_hex(key_hex)?
    } else {
        return Err(RpcError::new(
            RpcError::INVALID_PARAMS,
            "mobile bridge config missing key_file or inline_key_hex",
        ));
    };

    let url_origin_redacted = redact_rendezvous_url_origin(client.base_url());
    let swarm_id_hash = hash_swarm_id(&cfg.swarm_id);

    Ok(ResolvedBridgeCredentials {
        swarm_id: cfg.swarm_id.clone(),
        swarm_id_hash,
        client,
        swarm_key,
        raw_url_for_redaction: resolved_url,
        url_origin_redacted,
    })
}

// -----------------------------------------------------------------------------
// DaemonState Integration & RPC Handlers
// -----------------------------------------------------------------------------

impl DaemonState {
    fn mobile_bridge_mesh_dir(&self) -> PathBuf {
        self.config().home_dir.join("mesh")
    }

    fn mobile_bridge_config_path(&self) -> PathBuf {
        self.mobile_bridge_mesh_dir()
            .join(MOBILE_BRIDGE_CONFIG_FILENAME)
    }

    fn mobile_bridge_cursor_path(&self) -> PathBuf {
        self.mobile_bridge_mesh_dir()
            .join(MOBILE_BRIDGE_CURSOR_FILENAME)
    }

    fn default_mobile_relay_url_path(&self) -> PathBuf {
        self.config()
            .home_dir
            .join(DEFAULT_MOBILE_RELAY_URL_FILENAME)
    }

    fn default_mobile_relay_key_path(&self) -> PathBuf {
        self.config()
            .home_dir
            .join(DEFAULT_MOBILE_RELAY_KEY_FILENAME)
    }

    async fn load_mobile_bridge_config(&self) -> CoreResult<Option<MobileBridgeConfig>> {
        let dir = self.mobile_bridge_mesh_dir();
        let path = self.mobile_bridge_config_path();
        tokio::task::spawn_blocking(move || {
            read_private_json_zeroized::<MobileBridgeConfig>(&dir, &path, MAX_BRIDGE_CONFIG_BYTES)
        })
        .await
        .map_err(|err| CoreError::Io(format!("load mobile bridge config task failed: {err}")))?
    }

    async fn persist_mobile_bridge_config(&self, cfg: MobileBridgeConfig) -> CoreResult<()> {
        let dir = self.mobile_bridge_mesh_dir();
        let path = self.mobile_bridge_config_path();
        tokio::task::spawn_blocking(move || write_private_json_atomic_zeroized(&dir, &path, &cfg))
            .await
            .map_err(|err| {
                CoreError::Io(format!("persist mobile bridge config task failed: {err}"))
            })?
    }

    async fn load_mobile_bridge_cursor(&self) -> CoreResult<MobileBridgeCursorFile> {
        let dir = self.mobile_bridge_mesh_dir();
        let path = self.mobile_bridge_cursor_path();
        let loaded = tokio::task::spawn_blocking(move || {
            read_private_json_zeroized::<MobileBridgeCursorFile>(
                &dir,
                &path,
                MAX_BRIDGE_CURSOR_BYTES,
            )
        })
        .await
        .map_err(|err| CoreError::Io(format!("load mobile bridge cursor task failed: {err}")))??;
        let mut cursor = loaded.unwrap_or_default();
        cursor.normalize_bounds();
        Ok(cursor)
    }

    async fn persist_mobile_bridge_cursor(&self, cursor: MobileBridgeCursorFile) -> CoreResult<()> {
        let dir = self.mobile_bridge_mesh_dir();
        let path = self.mobile_bridge_cursor_path();
        tokio::task::spawn_blocking(move || {
            write_private_json_atomic_zeroized(&dir, &path, &cursor)
        })
        .await
        .map_err(|err| CoreError::Io(format!("persist mobile bridge cursor task failed: {err}")))?
    }

    /// Best-effort non-blocking notification when a new `ApprovalRecord` is enqueued in
    /// `ApprovalStore`; wakes the active bridge supervisor immediately to push a
    /// `MobileRendezvousMessage::PendingApprovalNotice`.
    pub(crate) fn notify_mobile_bridge_pending_approval(&self, record: ApprovalRecord) {
        self.mobile_bridge_controller()
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .notify_pending_approval(record);
    }

    /// Auto-start the mobile bridge on daemon startup if `<home>/mesh/mobile_bridge.json` exists
    /// with `enabled: true`. Never bricks daemon startup if config or key files are temporarily
    /// unreadable or invalid; instead logs a redacted warning and records `last_error_redacted`.
    pub(crate) async fn autostart_mobile_bridge_if_configured(self: &Arc<Self>) {
        let _guard = self.mobile_bridge_lock().lock().await;
        let cfg = match self.load_mobile_bridge_config().await {
            Ok(Some(cfg)) => cfg,
            Ok(None) => return,
            Err(err) => {
                let redacted = redact_error_message(&err.to_string(), "", "");
                warn!("mobile bridge auto-start skipped (config unreadable): {redacted}");
                let mut ctrl = self
                    .mobile_bridge_controller()
                    .lock()
                    .unwrap_or_else(|p| p.into_inner());
                ctrl.last_status.enabled = false;
                ctrl.last_status.running = false;
                ctrl.last_status.errors = ctrl.last_status.errors.saturating_add(1);
                ctrl.last_status.last_error_redacted = Some(redacted);
                return;
            }
        };

        if !cfg.enabled {
            let mut ctrl = self
                .mobile_bridge_controller()
                .lock()
                .unwrap_or_else(|p| p.into_inner());
            ctrl.last_status.enabled = false;
            ctrl.last_status.running = false;
            ctrl.last_status.swarm_id = Some(cfg.swarm_id.clone());
            ctrl.last_status.swarm_id_hash = Some(hash_swarm_id(&cfg.swarm_id));
            ctrl.last_status.url_origin_redacted = cfg
                .rendezvous_url
                .as_deref()
                .map(redact_rendezvous_url_origin);
            return;
        }

        let cfg_clone = cfg.clone();
        let creds =
            match tokio::task::spawn_blocking(move || resolve_bridge_credentials(&cfg_clone)).await
            {
                Ok(Ok(creds)) => creds,
                Ok(Err(err)) => {
                    let redacted = redact_error_message(
                        &err.message,
                        cfg.rendezvous_url.as_deref().unwrap_or(""),
                        &cfg.rendezvous_url
                            .as_deref()
                            .map(redact_rendezvous_url_origin)
                            .unwrap_or_default(),
                    );
                    warn!("mobile bridge auto-start failed closed on invalid config: {redacted}");
                    let mut ctrl = self
                        .mobile_bridge_controller()
                        .lock()
                        .unwrap_or_else(|p| p.into_inner());
                    ctrl.last_status.enabled = true;
                    ctrl.last_status.running = false;
                    ctrl.last_status.swarm_id = Some(cfg.swarm_id.clone());
                    ctrl.last_status.swarm_id_hash = Some(hash_swarm_id(&cfg.swarm_id));
                    ctrl.last_status.errors = ctrl.last_status.errors.saturating_add(1);
                    ctrl.last_status.last_error_redacted = Some(redacted);
                    return;
                }
                Err(err) => {
                    warn!("mobile bridge auto-start worker panicked: {err}");
                    return;
                }
            };

        if let Err(err) = self.start_mobile_bridge_locked(creds).await {
            let redacted = redact_error_message(&err.message, "", "");
            warn!("mobile bridge auto-start failed to spawn supervisor: {redacted}");
            let mut ctrl = self
                .mobile_bridge_controller()
                .lock()
                .unwrap_or_else(|p| p.into_inner());
            ctrl.last_status.enabled = true;
            ctrl.last_status.running = false;
            ctrl.last_status.errors = ctrl.last_status.errors.saturating_add(1);
            ctrl.last_status.last_error_redacted = Some(redacted);
        }
    }

    /// Cleanly stop the mobile bridge supervisor (called during `DaemonState::shutdown` and
    /// `DaemonServer` shutdown). Idempotent and never blocks on sleep.
    pub(crate) async fn shutdown_mobile_bridge(&self) {
        let _guard = self.mobile_bridge_lock().lock().await;
        self.stop_active_mobile_bridge_locked(false).await;
    }

    /// Local-only RPC `inbox.mobile_bridge.start`: validate config, persist `0600` config,
    /// start (or restart) the encrypted mobile-RPC bridge supervisor, and return redacted status.
    pub(crate) async fn rpc_inbox_mobile_bridge_start(
        self: &Arc<Self>,
        params: Value,
    ) -> Result<Value, RpcError> {
        let params: MobileBridgeStartParams = parse_params(params)?;
        validate_id_slug("swarm_id", params.swarm_id.as_str())?;

        if params.url.is_some() && params.url_file.is_some() {
            return Err(RpcError::new(
                RpcError::INVALID_PARAMS,
                "specify at most one of 'url' or 'url_file'",
            ));
        }
        if params.key_hex.is_some() && params.key_file.is_some() {
            return Err(RpcError::new(
                RpcError::INVALID_PARAMS,
                "specify at most one of 'key_hex' or 'key_file'",
            ));
        }

        let default_url_path = self.default_mobile_relay_url_path();
        let default_key_path = self.default_mobile_relay_key_path();

        // Auto-discover `<home>/mobile-relay.{url,key}` if caller omitted explicit url/key.
        let (rendezvous_url, url_file) = if let Some(ref url_file) = params.url_file {
            (None, Some(url_file.clone()))
        } else if let Some(ref url) = params.url {
            (Some(url.trim().to_owned()), None)
        } else {
            let candidate = default_url_path.clone();
            let exists = tokio::task::spawn_blocking(move || path_exists_no_symlink(&candidate))
                .await
                .map_err(|err| map_core_err(CoreError::Io(err.to_string())))?
                .map_err(map_core_err)?;
            if exists {
                (None, Some(default_url_path.to_string_lossy().into_owned()))
            } else {
                return Err(RpcError::new(
                    RpcError::INVALID_PARAMS,
                    format!(
                        "missing rendezvous URL: pass 'url' or 'url_file', or place it at '{}'",
                        default_url_path.display()
                    ),
                ));
            }
        };

        let (key_file, inline_key_hex) = if let Some(ref key_file) = params.key_file {
            (Some(key_file.clone()), None)
        } else if let Some(ref key_hex) = params.key_hex {
            (None, Some(key_hex.clone()))
        } else {
            let candidate = default_key_path.clone();
            let exists = tokio::task::spawn_blocking(move || path_exists_no_symlink(&candidate))
                .await
                .map_err(|err| map_core_err(CoreError::Io(err.to_string())))?
                .map_err(map_core_err)?;
            if exists {
                (Some(default_key_path.to_string_lossy().into_owned()), None)
            } else {
                return Err(RpcError::new(
                    RpcError::INVALID_PARAMS,
                    format!(
                        "missing SwarmKey: pass 'key_file' or 'key_hex', or place a 0600 key file at '{}'",
                        default_key_path.display()
                    ),
                ));
            }
        };

        let cfg = MobileBridgeConfig {
            enabled: true,
            swarm_id: params.swarm_id.clone(),
            rendezvous_url,
            url_file,
            key_file,
            inline_key_hex,
        };
        drop(params);

        // Validate URL (`RendezvousClient::new`), strict 64-lower-hex `SwarmKey`, `O_NOFOLLOW`,
        // and `0600`/`0400` permissions BEFORE persisting or disrupting any running bridge!
        let cfg_for_validation = cfg.clone();
        let creds =
            tokio::task::spawn_blocking(move || resolve_bridge_credentials(&cfg_for_validation))
                .await
                .map_err(|err| map_core_err(CoreError::Io(err.to_string())))??;

        let _guard = self.mobile_bridge_lock().lock().await;
        // Verify cursor file is readable/valid BEFORE committing config & replacing running bridge.
        let _ = self
            .load_mobile_bridge_cursor()
            .await
            .map_err(map_core_err)?;

        self.persist_mobile_bridge_config(cfg)
            .await
            .map_err(map_core_err)?;

        let status = self.start_mobile_bridge_locked(creds).await?;
        serde_json::to_value(status)
            .map_err(|err| RpcError::new(RpcError::INTERNAL_ERROR, err.to_string()))
    }

    /// Local-only RPC `inbox.mobile_bridge.status`: return strictly redacted status + counters.
    pub(crate) async fn rpc_inbox_mobile_bridge_status(
        &self,
        params: Value,
    ) -> Result<Value, RpcError> {
        let _: MobileBridgeStatusParams = parse_optional_params(params)?;
        let status = self
            .mobile_bridge_controller()
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .status();
        serde_json::to_value(status)
            .map_err(|err| RpcError::new(RpcError::INTERNAL_ERROR, err.to_string()))
    }

    /// Local-only RPC `inbox.mobile_bridge.stop`: immediately stop the bridge supervisor and
    /// persist `enabled: false` (unless `persist: false` was requested).
    pub(crate) async fn rpc_inbox_mobile_bridge_stop(
        &self,
        params: Value,
    ) -> Result<Value, RpcError> {
        let params: MobileBridgeStopParams = parse_optional_params(params)?;
        let _guard = self.mobile_bridge_lock().lock().await;

        self.stop_active_mobile_bridge_locked(!params.persist).await;

        if params.persist
            && let Some(mut cfg) = self
                .load_mobile_bridge_config()
                .await
                .map_err(map_core_err)?
        {
            cfg.enabled = false;
            self.persist_mobile_bridge_config(cfg)
                .await
                .map_err(map_core_err)?;
        }

        let status = {
            let mut ctrl = self
                .mobile_bridge_controller()
                .lock()
                .unwrap_or_else(|p| p.into_inner());
            if params.persist {
                ctrl.last_status.enabled = false;
            }
            ctrl.last_status.running = false;
            ctrl.last_status.clone()
        };
        serde_json::to_value(status)
            .map_err(|err| RpcError::new(RpcError::INTERNAL_ERROR, err.to_string()))
    }

    async fn stop_active_mobile_bridge_locked(&self, preserve_enabled_flag: bool) {
        let active = self
            .mobile_bridge_controller()
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .active
            .take();

        if let Some(mut active) = active {
            let _ = active.shutdown_tx.send(true);
            drop(active.pending_approval_tx);
            if tokio::time::timeout(BRIDGE_STOP_GRACE, &mut active.handle)
                .await
                .is_err()
            {
                warn!("mobile bridge supervisor did not stop within grace window; aborting");
                active.handle.abort();
                let _ = active.handle.await;
            }
            let last_error = active
                .metrics
                .last_error_redacted
                .lock()
                .unwrap_or_else(|p| p.into_inner())
                .clone();
            let mut ctrl = self
                .mobile_bridge_controller()
                .lock()
                .unwrap_or_else(|p| p.into_inner());
            ctrl.last_status = MobileBridgeStatus {
                enabled: preserve_enabled_flag,
                running: false,
                swarm_id: Some(active.swarm_id),
                swarm_id_hash: Some(active.swarm_id_hash),
                url_origin_redacted: Some(active.url_origin_redacted),
                last_seq: active.metrics.last_seq.load(Ordering::SeqCst),
                requests_handled: active.metrics.requests_handled.load(Ordering::SeqCst),
                approvals_applied: active.metrics.approvals_applied.load(Ordering::SeqCst),
                notices_pushed: active.metrics.notices_pushed.load(Ordering::SeqCst),
                rejected: active.metrics.rejected.load(Ordering::SeqCst),
                duplicates_skipped: active.metrics.duplicates_skipped.load(Ordering::SeqCst),
                errors: active.metrics.errors.load(Ordering::SeqCst),
                last_error_redacted: last_error,
            };
        }
    }

    /// Fail-closed action guards enforced BEFORE executing mutating card/inbox RPCs over the
    /// encrypted mobile bridge (`#267`, `[D70]`, `PR-08`):
    /// - Rejects any caller-supplied `ssh_host` on `inbox.respond`, `inbox.triage`, `card.triage`,
    ///   and `card.respond` so a mobile envelope cannot direct the daemon to SSH to arbitrary hosts.
    /// - Rejects unsigned approval actions (`approve_once`, `approve_swarm`, `deny`) and ANY
    ///   `card.respond` / `inbox.respond` targeting a `CardKind::Approval` card so approvals over
    ///   the mobile bridge MUST flow exclusively through Ed25519-signed
    ///   `MobileRendezvousMessage::ApprovalDecision` -> `apply_signed_mobile_approval`.
    pub(crate) async fn enforce_mobile_bridge_action_guards(
        &self,
        method: MobileBridgeMethod,
        params: &Value,
    ) -> Result<(), RpcError> {
        match method {
            MobileBridgeMethod::InboxRespond
            | MobileBridgeMethod::CardRespond
            | MobileBridgeMethod::InboxTriage
            | MobileBridgeMethod::CardTriage => {
                if let Some(ssh_val) = params.get("ssh_host")
                    && !ssh_val.is_null()
                {
                    return Err(RpcError::new(
                        error_codes::INVALID_STATE,
                        "caller-supplied 'ssh_host' is not permitted over the mobile bridge",
                    ));
                }
            }
            _ => {}
        }

        if matches!(
            method,
            MobileBridgeMethod::CardRespond | MobileBridgeMethod::InboxRespond
        ) {
            if let Some(action) = params.get("action").and_then(Value::as_str) {
                let normalized = action.trim().to_ascii_lowercase();
                if matches!(
                    normalized.as_str(),
                    "approve_once" | "approve_swarm" | "deny"
                ) {
                    return Err(RpcError::new(
                        error_codes::INVALID_STATE,
                        "approval actions are not permitted via card.respond/inbox.respond over the mobile bridge; send a signed MobileRendezvousMessage::ApprovalDecision",
                    ));
                }
            }
            if params.get("signed_decision").is_some_and(|v| !v.is_null())
                || params
                    .get("owner_signature_hex")
                    .is_some_and(|v| !v.is_null())
            {
                return Err(RpcError::new(
                    error_codes::INVALID_STATE,
                    "approval decisions over the mobile bridge must use MobileRendezvousMessage::ApprovalDecision",
                ));
            }

            if let Some(raw_card_id) = params
                .get("card_id")
                .or_else(|| params.get("item_id"))
                .and_then(Value::as_str)
            {
                let trimmed = raw_card_id.trim();
                if trimmed.starts_with("approval:") {
                    return Err(RpcError::new(
                        error_codes::INVALID_STATE,
                        "approval items cannot be responded to via card.respond/inbox.respond over the mobile bridge; send a signed MobileRendezvousMessage::ApprovalDecision",
                    ));
                }

                let (card_id, inferred_swarm) = parse_bridge_card_or_projection_id(trimmed);
                let target_swarm = params
                    .get("swarm_id")
                    .and_then(Value::as_str)
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(SwarmId::from)
                    .or(inferred_swarm);

                let now_ms = self.clock().now_ms();
                let swarms_to_check: Vec<Arc<tokio::sync::Mutex<epsilon_core::SwarmManager>>> = {
                    let map = self.swarms_map().lock().await;
                    if let Some(ref sw_id) = target_swarm {
                        map.get(sw_id).cloned().into_iter().collect()
                    } else {
                        map.values().cloned().collect()
                    }
                };

                for swarm_arc in swarms_to_check {
                    let swarm = swarm_arc.lock().await;
                    if let Some(card) = swarm.project_card(&card_id, now_ms)
                        && matches!(card.kind, CardKind::Approval { .. })
                    {
                        return Err(RpcError::new(
                            error_codes::INVALID_STATE,
                            format!(
                                "approval card '{}' cannot be decided via card.respond/inbox.respond over the mobile bridge; send a signed MobileRendezvousMessage::ApprovalDecision",
                                card.card_id
                            ),
                        ));
                    }
                }
            }
        }

        Ok(())
    }

    async fn start_mobile_bridge_locked(
        self: &Arc<Self>,
        creds: ResolvedBridgeCredentials,
    ) -> Result<MobileBridgeStatus, RpcError> {
        let local_key = self.load_or_generate_bus_identity_key().await?;
        let local_peer_id = PeerId::from(local_key.public_key_hex());
        drop(local_key);

        // Stop any prior supervisor FIRST so its final cursor + dedup state is flushed to disk
        // before the replacement supervisor loads `mobile_bridge_cursor.json`.
        self.stop_active_mobile_bridge_locked(false).await;

        let cursor_file = self
            .load_mobile_bridge_cursor()
            .await
            .map_err(map_core_err)?;
        let initial_seq = cursor_file.cursor_for(&creds.swarm_id_hash).last_seq;

        let metrics = Arc::new(MobileBridgeMetrics::with_initial_seq(initial_seq));
        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let (pending_approval_tx, pending_approval_rx) =
            mpsc::channel(PENDING_APPROVAL_CHANNEL_CAPACITY);

        let swarm_id_for_handle = creds.swarm_id.clone();
        let swarm_hash_for_handle = creds.swarm_id_hash.clone();
        let origin_for_handle = creds.url_origin_redacted.clone();

        let worker = MobileBridgeWorker {
            state: Arc::clone(self),
            creds,
            local_peer_id,
            cursor_file,
            metrics: Arc::clone(&metrics),
            shutdown_rx,
            pending_approval_rx,
        };

        let handle = tokio::spawn(async move {
            worker.run().await;
        });

        let active = ActiveMobileBridge {
            swarm_id: swarm_id_for_handle,
            swarm_id_hash: swarm_hash_for_handle,
            url_origin_redacted: origin_for_handle,
            shutdown_tx,
            pending_approval_tx,
            metrics,
            handle,
        };
        let status = active.snapshot_status(true);

        let mut ctrl = self
            .mobile_bridge_controller()
            .lock()
            .unwrap_or_else(|p| p.into_inner());
        ctrl.active = Some(active);
        ctrl.last_status = status.clone();
        Ok(status)
    }
}

// -----------------------------------------------------------------------------
// Background Supervisor Worker
// -----------------------------------------------------------------------------

struct MobileBridgeWorker {
    state: Arc<DaemonState>,
    creds: ResolvedBridgeCredentials,
    local_peer_id: PeerId,
    cursor_file: MobileBridgeCursorFile,
    metrics: Arc<MobileBridgeMetrics>,
    shutdown_rx: watch::Receiver<bool>,
    pending_approval_rx: mpsc::Receiver<ApprovalRecord>,
}

impl MobileBridgeWorker {
    async fn run(mut self) {
        let mut idle_streak: u32 = 0;
        let mut error_backoff_ms: u64 = ERROR_BACKOFF_INITIAL_MS;
        let mut in_poll_error_state = false;
        let mut pending_rx_open = true;

        loop {
            if *self.shutdown_rx.borrow() {
                break;
            }

            // Drain any pending proactive approval notices before polling.
            if pending_rx_open {
                loop {
                    match self.pending_approval_rx.try_recv() {
                        Ok(record) => {
                            self.push_pending_approval_notice(&record).await;
                            if *self.shutdown_rx.borrow() {
                                return;
                            }
                        }
                        Err(mpsc::error::TryRecvError::Empty) => break,
                        Err(mpsc::error::TryRecvError::Disconnected) => {
                            pending_rx_open = false;
                            break;
                        }
                    }
                }
            }

            let delay_ms = match self.poll_once().await {
                PollOutcome::Shutdown => return,
                PollOutcome::ProcessedEnvelopes => {
                    idle_streak = 0;
                    error_backoff_ms = ERROR_BACKOFF_INITIAL_MS;
                    if in_poll_error_state {
                        self.metrics.clear_last_error();
                        in_poll_error_state = false;
                    }
                    ACTIVE_POLL_INTERVAL_MS
                }
                PollOutcome::Idle => {
                    idle_streak = idle_streak.saturating_add(1);
                    error_backoff_ms = ERROR_BACKOFF_INITIAL_MS;
                    if in_poll_error_state {
                        self.metrics.clear_last_error();
                        in_poll_error_state = false;
                    }
                    if idle_streak >= IDLE_STREAK_THRESHOLD {
                        IDLE_POLL_INTERVAL_MS
                    } else {
                        ACTIVE_POLL_INTERVAL_MS
                    }
                }
                PollOutcome::TransientError(redacted) => {
                    in_poll_error_state = true;
                    self.metrics.inc_errors(redacted);
                    let wait = error_backoff_ms;
                    error_backoff_ms = error_backoff_ms.saturating_mul(2).min(ERROR_BACKOFF_MAX_MS);
                    wait
                }
            };

            let sleep = tokio::time::sleep(Duration::from_millis(delay_ms));
            tokio::pin!(sleep);
            loop {
                tokio::select! {
                    biased;
                    changed = self.shutdown_rx.changed() => {
                        if changed.is_err() || *self.shutdown_rx.borrow() {
                            return;
                        }
                    }
                    maybe_record = self.pending_approval_rx.recv(), if pending_rx_open => {
                        match maybe_record {
                            Some(record) => {
                                self.push_pending_approval_notice(&record).await;
                            }
                            None => {
                                pending_rx_open = false;
                                if *self.shutdown_rx.borrow() {
                                    return;
                                }
                            }
                        }
                    }
                    _ = &mut sleep => {
                        break;
                    }
                }
            }
        }
    }

    async fn poll_once(&mut self) -> PollOutcome {
        let after_seq = self
            .cursor_file
            .cursor_for(&self.creds.swarm_id_hash)
            .last_seq;

        let poll_res = tokio::select! {
            biased;
            changed = self.shutdown_rx.changed() => {
                if changed.is_err() || *self.shutdown_rx.borrow() {
                    return PollOutcome::Shutdown;
                }
                return PollOutcome::Idle;
            }
            res = self.creds.client.poll_envelopes(&self.creds.swarm_id, after_seq) => res,
        };

        let envelopes = match poll_res {
            Ok(list) => list,
            Err(err) => {
                let redacted = redact_error_message(
                    &err.to_string(),
                    &self.creds.raw_url_for_redaction.0,
                    &self.creds.url_origin_redacted,
                );
                debug!("mobile bridge poll failed: {redacted}");
                return PollOutcome::TransientError(redacted);
            }
        };

        if envelopes.is_empty() {
            return PollOutcome::Idle;
        }

        let mut cursor_dirty = false;
        let mut processed_any = false;

        for item in envelopes {
            let seq = item.seq;
            let current_seq = self
                .cursor_file
                .cursor_for(&self.creds.swarm_id_hash)
                .last_seq;
            if seq <= current_seq {
                self.metrics.inc_duplicates_skipped();
                continue;
            }

            // 1. Self-echo prevention: strictly ignore envelopes sent by this daemon peer.
            if item.envelope.sender_peer == self.local_peer_id {
                self.advance_seq(seq);
                cursor_dirty = true;
                continue;
            }

            // 2. Constant-time swarm_id_hash verification.
            if !constant_time_eq(
                item.envelope.swarm_id_hash.as_bytes(),
                self.creds.swarm_id_hash.as_bytes(),
            ) {
                self.metrics.inc_rejected();
                self.advance_seq(seq);
                cursor_dirty = true;
                continue;
            }

            // 3. AEAD open via epsilon-crypto (`ChaCha20Poly1305Cipher`).
            let plaintext = match open_rendezvous_envelope(
                &item.envelope,
                &self.creds.swarm_id,
                self.creds.swarm_key.as_bytes(),
                &ChaCha20Poly1305Cipher,
            ) {
                Ok(bytes) => ZeroizingBytes(bytes),
                Err(_) => {
                    self.metrics.inc_rejected();
                    self.advance_seq(seq);
                    cursor_dirty = true;
                    continue;
                }
            };

            let parsed = serde_json::from_slice::<MobileRendezvousMessage>(&plaintext.0);
            drop(plaintext);

            let msg = match parsed {
                Ok(m) => m,
                Err(_) => {
                    self.metrics.inc_rejected();
                    self.advance_seq(seq);
                    cursor_dirty = true;
                    continue;
                }
            };

            processed_any = true;
            match msg {
                // Loop prevention: strictly ignore inbound server frames & notices.
                MobileRendezvousMessage::ServerFrame(_)
                | MobileRendezvousMessage::PendingApprovalNotice(_) => {
                    self.advance_seq(seq);
                    cursor_dirty = true;
                }
                MobileRendezvousMessage::RpcRequest(req) => {
                    self.handle_rpc_request(seq, &item.envelope.sender_peer, req)
                        .await;
                    cursor_dirty = false; // persisted inside handle_rpc_request
                }
                MobileRendezvousMessage::ApprovalDecision(signed) => {
                    self.handle_approval_decision(seq, signed).await;
                    cursor_dirty = false; // persisted inside handle_approval_decision
                }
            }

            if *self.shutdown_rx.borrow() {
                if cursor_dirty {
                    self.persist_cursor_best_effort().await;
                }
                return PollOutcome::Shutdown;
            }
        }

        if cursor_dirty {
            self.persist_cursor_best_effort().await;
        }

        if processed_any {
            PollOutcome::ProcessedEnvelopes
        } else {
            PollOutcome::Idle
        }
    }

    async fn handle_rpc_request(
        &mut self,
        seq: u64,
        sender_peer: &PeerId,
        req: epsilon_proto::RpcRequest,
    ) {
        let Some(allowed_method) = MobileBridgeMethod::from_method_name(&req.method) else {
            self.metrics.inc_rejected();
            let err_resp = RpcResponse::err(
                req.id,
                RpcError::new(
                    error_codes::INVALID_STATE,
                    format!(
                        "method '{}' is not permitted over the mobile bridge",
                        req.method
                    ),
                ),
            );
            let _ = self
                .post_message(&MobileRendezvousMessage::ServerFrame(
                    ServerFrame::Response(err_resp),
                ))
                .await;
            self.advance_seq(seq);
            self.persist_cursor_best_effort().await;
            return;
        };

        // Crash-safe at-most-once deduplication for mutating owner RPCs.
        if allowed_method.is_mutating() {
            let dedup_key =
                mutating_request_dedup_key(sender_peer, allowed_method, &req.id, &req.params);
            if self
                .cursor_file
                .has_recent_request_id(&self.creds.swarm_id_hash, &dedup_key)
            {
                self.metrics.inc_duplicates_skipped();
                self.advance_seq(seq);
                self.persist_cursor_best_effort().await;
                return;
            }
            self.cursor_file
                .record_request_id(&self.creds.swarm_id_hash, dedup_key);
            self.advance_seq(seq);
            if let Err(err) = self
                .state
                .persist_mobile_bridge_cursor(self.cursor_file.clone())
                .await
            {
                let redacted = redact_error_message(
                    &err.to_string(),
                    &self.creds.raw_url_for_redaction.0,
                    &self.creds.url_origin_redacted,
                );
                self.metrics.inc_errors(redacted);
                // Fail closed: do NOT execute a mutating RPC if cursor dedup could not be persisted.
                let err_resp = RpcResponse::err(
                    req.id,
                    RpcError::new(
                        error_codes::INVALID_STATE,
                        "mobile bridge cursor persistence failed; mutating RPC aborted",
                    ),
                );
                let _ = self
                    .post_message(&MobileRendezvousMessage::ServerFrame(
                        ServerFrame::Response(err_resp),
                    ))
                    .await;
                return;
            }
        }

        let outcome = self
            .state
            .dispatch_mobile_bridge_rpc(allowed_method, req.params)
            .await;

        let resp = match outcome {
            Ok(val) => RpcResponse::ok(req.id.clone(), val),
            Err(err) => RpcResponse::err(req.id.clone(), err),
        };
        self.metrics.inc_requests_handled();

        let msg = MobileRendezvousMessage::ServerFrame(ServerFrame::Response(resp));
        if let Err(PostError::Oversized) = self.post_message(&msg).await {
            let err_resp = RpcResponse::err(
                req.id,
                RpcError::new(
                    error_codes::INVALID_STATE,
                    "mobile bridge response exceeded maximum rendezvous envelope size",
                ),
            );
            let _ = self
                .post_message(&MobileRendezvousMessage::ServerFrame(
                    ServerFrame::Response(err_resp),
                ))
                .await;
        }

        self.advance_seq(seq);
        self.persist_cursor_best_effort().await;
    }

    async fn handle_approval_decision(
        &mut self,
        seq: u64,
        signed: epsilon_proto::SignedMobileApprovalDecision,
    ) {
        let resp_id = RpcId::String(format!("mobile-approval-{}", signed.approval_id));
        match self.state.apply_signed_mobile_approval(&signed).await {
            Ok((approval, ack)) => {
                self.metrics.inc_approvals_applied();
                // Seal & post a fresh `inbox.list` snapshot (augmented with approval confirmation)
                // so CompanionStore.swift re-projects immediately with zero local ranking drift.
                let payload = match self.state.rpc_inbox_list_rpc(json!({})).await {
                    Ok(mut inbox_val) => {
                        if let Some(obj) = inbox_val.as_object_mut() {
                            obj.insert(
                                "applied_approval".to_owned(),
                                json!({
                                    "approval": approval,
                                    "ack": ack,
                                }),
                            );
                        }
                        inbox_val
                    }
                    Err(_) => json!({
                        "applied_approval": {
                            "approval": approval,
                            "ack": ack,
                        }
                    }),
                };
                let frame = MobileRendezvousMessage::ServerFrame(ServerFrame::Response(
                    RpcResponse::ok(resp_id, payload),
                ));
                let _ = self.post_message(&frame).await;
            }
            Err(err) => {
                self.metrics.inc_rejected();
                let frame = MobileRendezvousMessage::ServerFrame(ServerFrame::Response(
                    RpcResponse::err(resp_id, err),
                ));
                let _ = self.post_message(&frame).await;
            }
        }
        self.advance_seq(seq);
        self.persist_cursor_best_effort().await;
    }

    async fn push_pending_approval_notice(&self, record: &ApprovalRecord) {
        let msg = MobileRendezvousMessage::PendingApprovalNotice(record.clone());
        if self.post_message(&msg).await.is_ok() {
            self.metrics.inc_notices_pushed();
        }
    }

    async fn post_message(&self, msg: &MobileRendezvousMessage) -> Result<u64, PostError> {
        let plaintext = ZeroizingBytes(serde_json::to_vec(msg).map_err(|err| {
            let redacted = redact_error_message(
                &err.to_string(),
                &self.creds.raw_url_for_redaction.0,
                &self.creds.url_origin_redacted,
            );
            self.metrics.inc_errors(redacted);
            PostError::Failed
        })?);

        if plaintext.0.len() > MAX_OUTBOUND_PLAINTEXT_BYTES {
            self.metrics
                .inc_errors("mobile bridge outbound message exceeded envelope size limit".into());
            return Err(PostError::Oversized);
        }

        let mut nonce = [0u8; CHACHA20_POLY1305_NONCE_LEN];
        if let Err(err) = OsRng.try_fill_bytes(&mut nonce) {
            self.metrics
                .inc_errors(format!("OS CSPRNG failed generating envelope nonce: {err}"));
            return Err(PostError::Failed);
        }

        let now_ms = self.state.clock().now_ms();
        let res = self
            .creds
            .client
            .post_encrypted(
                &self.creds.swarm_id,
                &self.local_peer_id,
                &self.creds.swarm_key,
                &nonce,
                &plaintext.0,
                now_ms,
            )
            .await;
        drop(plaintext);

        match res {
            Ok(seq) => Ok(seq),
            Err(err) => {
                let redacted = redact_error_message(
                    &err.to_string(),
                    &self.creds.raw_url_for_redaction.0,
                    &self.creds.url_origin_redacted,
                );
                self.metrics.inc_errors(redacted);
                Err(PostError::Failed)
            }
        }
    }

    fn advance_seq(&mut self, seq: u64) {
        self.cursor_file.advance_seq(&self.creds.swarm_id_hash, seq);
        self.metrics.set_last_seq(seq);
    }

    async fn persist_cursor_best_effort(&self) {
        if let Err(err) = self
            .state
            .persist_mobile_bridge_cursor(self.cursor_file.clone())
            .await
        {
            let redacted = redact_error_message(
                &err.to_string(),
                &self.creds.raw_url_for_redaction.0,
                &self.creds.url_origin_redacted,
            );
            self.metrics.inc_errors(redacted);
        }
    }
}

enum PollOutcome {
    ProcessedEnvelopes,
    Idle,
    TransientError(String),
    Shutdown,
}

enum PostError {
    Oversized,
    Failed,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn allowlist_excludes_unsigned_approvals_and_destructive_methods() {
        for allowed in [
            "inbox.list",
            "mesh.gateway.snapshot",
            "user_agent.status",
            "session.open",
            "card.list",
            "card.show",
            "card.get",
            "board.tail",
            "swarm.list",
            "swarm.status",
            "swarm.tree",
            "agent.list",
            "agent.get",
            "agent.tree",
            "project.list",
            "project.get",
            "daemon.info",
            "inbox.respond",
            "inbox.triage",
            "card.respond",
            "card.triage",
            "user_agent.prompt",
        ] {
            assert!(
                MobileBridgeMethod::from_method_name(allowed).is_some(),
                "expected '{allowed}' to be allowlisted"
            );
        }

        for denied in [
            "inbox.approve",
            "inbox.deny",
            "inbox.approve_signed",
            "inbox.pairing_uri",
            "inbox.mobile_bridge.start",
            "inbox.mobile_bridge.status",
            "inbox.mobile_bridge.stop",
            "swarm.kill",
            "swarm.create",
            "swarm.add",
            "policy.set",
            "policy.get",
            "session.prompt",
            "session.create",
            "daemon.drain",
            "mesh.revoke",
            "mesh.ca.export",
            "task.kill",
            "unknown.method",
        ] {
            assert!(
                MobileBridgeMethod::from_method_name(denied).is_none(),
                "expected '{denied}' to be strictly denied"
            );
        }
    }

    #[test]
    fn url_origin_and_error_redaction_strip_capability_paths_queries_and_credentials() {
        assert_eq!(
            redact_rendezvous_url_origin("https://relay.example.invalid/cap-secret-token"),
            "https://relay.example.invalid"
        );
        assert_eq!(
            redact_rendezvous_url_origin(
                "https://user:pass@relay.example.invalid:8443/secret?k=1#f"
            ),
            "https://relay.example.invalid:8443"
        );
        assert_eq!(
            redact_rendezvous_url_origin("http://127.0.0.1:41234/cap"),
            "http://127.0.0.1:41234"
        );
        assert_eq!(
            redact_rendezvous_url_origin("http://[::1]:41234/cap"),
            "http://[::1]:41234"
        );

        let raw_url = "https://relay.example.invalid/cap-secret-token";
        let origin = redact_rendezvous_url_origin(raw_url);
        let err = format!(
            "error sending request for url ({raw_url}/v1/envelopes/abc): connection refused"
        );
        let redacted = redact_error_message(&err, raw_url, &origin);
        assert!(!redacted.contains("cap-secret-token"));
        assert!(redacted.contains("https://relay.example.invalid"));
    }

    #[test]
    fn cursor_ring_bounds_recent_request_ids_to_512() {
        let mut cursor = MobileBridgeCursorFile::default();
        let hash = "a".repeat(64);
        for i in 0..600u64 {
            cursor.record_request_id(&hash, format!("s:req-{i}"));
        }
        let entry = cursor.cursor_for(&hash);
        assert_eq!(entry.recent_request_ids.len(), MAX_RECENT_REQUEST_IDS);
        assert!(!cursor.has_recent_request_id(&hash, "s:req-0"));
        assert!(!cursor.has_recent_request_id(&hash, "s:req-87"));
        assert!(cursor.has_recent_request_id(&hash, "s:req-88"));
        assert!(cursor.has_recent_request_id(&hash, "s:req-599"));
    }

    #[test]
    fn scoped_mutating_dedup_key_is_canonical_and_distinguishes_sender_method_and_params() {
        let p1 = PeerId::from("mobile-device-1");
        let p2 = PeerId::from("mobile-device-2");
        let id = RpcId::String("mobile-cos-1".to_owned());

        let k_a = mutating_request_dedup_key(
            &p1,
            MobileBridgeMethod::UserAgentPrompt,
            &id,
            &json!({ "prompt": "hello", "wait": false }),
        );
        // Same params with different JSON object key order MUST produce the identical dedup key.
        let k_a_reordered = mutating_request_dedup_key(
            &p1,
            MobileBridgeMethod::UserAgentPrompt,
            &id,
            &json!({ "wait": false, "prompt": "hello" }),
        );
        assert_eq!(k_a, k_a_reordered);

        // Different params with same request_id (e.g. after iOS relaunch) MUST NOT collide.
        let k_diff_params = mutating_request_dedup_key(
            &p1,
            MobileBridgeMethod::UserAgentPrompt,
            &id,
            &json!({ "prompt": "second prompt after relaunch", "wait": false }),
        );
        assert_ne!(k_a, k_diff_params);

        // Different sender_peer (second paired device) MUST NOT collide.
        let k_diff_sender = mutating_request_dedup_key(
            &p2,
            MobileBridgeMethod::UserAgentPrompt,
            &id,
            &json!({ "prompt": "hello", "wait": false }),
        );
        assert_ne!(k_a, k_diff_sender);

        // Different method with same id & params MUST NOT collide.
        let k_diff_method = mutating_request_dedup_key(
            &p1,
            MobileBridgeMethod::InboxTriage,
            &id,
            &json!({ "prompt": "hello", "wait": false }),
        );
        assert_ne!(k_a, k_diff_method);
    }
}
