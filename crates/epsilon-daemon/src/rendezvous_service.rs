//! Lean Layer-1 Rendezvous `/v2` service: zero-knowledge `ContactCard` beacons and
//! `OfflineNote` store-and-forward draining (`[D70]`, `PR-08`, ADR 0024).
//!
//! Strictly ZERO live RPC proxying or chat relay over HTTP. All live RPC and streaming
//! runs directly over mutually authenticated `/epsilon/rpc/1` `iroh` QUIC streams.

use std::collections::{BTreeMap, VecDeque};
use std::fmt;
use std::fs::{self, OpenOptions};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex as StdMutex};
use std::time::Duration;

use epsilon_bus::{
    ChaCha20Poly1305Cipher, ED25519_KEY_LEN, Ed25519KeyPair, Ed25519Verifier, MeshNodeAuthorizer,
    MeshRendezvousKey, RendezvousClient, SignatureVerifier, derive_contact_slot_id,
    derive_contact_slot_writer_seed, derive_note_mailbox_id, open_and_verify_contact_card,
    open_and_verify_offline_note, seal_contact_card, seal_offline_note, sign_contact_card,
    sign_offline_note, validate_http_relay_url,
};
use epsilon_coord::{
    BlindedHeadChainVerifier, CommandAckStatus, CommandAckV1, CoordClient, StoredMailboxEnvelopeV2,
    open_mailbox_envelope_v2,
};
use epsilon_core::{CoreError, CoreResult, PeerStore};
use epsilon_crypto::{ProtocolDomain, constant_time_eq, decode_base64};
use epsilon_proto::{
    ApprovalDecisionKind, ApprovalRecord, ApprovalWakeupHint, CardKind, ContactCard,
    MAX_CONTACT_CARD_TTL_MS, MAX_CONTACT_CLOCK_SKEW_MS, MAX_OFFLINE_NOTE_TTL_MS, NodeTrustTier,
    OfflineNote, OfflineNotePayload, PeerId, PendingIntentKind, PendingIntentNote, ProjectSlug,
    RENDEZVOUS_V2_VERSION, RpcError, RpcId, RpcOutcome, RpcRequest, SwarmId, SyncWakeupNote,
    SyncWakeupReason,
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use tokio::sync::watch;
use tokio::task::JoinHandle;
use tracing::{debug, warn};

use crate::mesh_dispatch::owner_cert_allows_project;
use crate::mesh_rpc::{ensure_private_dir_created, read_private_json, write_private_json_atomic};
use crate::state::params::{parse_optional_params, parse_params};
use crate::state::{DaemonState, error_codes, map_core_err};

pub const RENDEZVOUS_CONFIG_FILENAME: &str = "rendezvous.json";
pub const RENDEZVOUS_CURSOR_FILENAME: &str = "rendezvous_cursor.json";
pub const RENDEZVOUS_KEY_FILENAME: &str = "rendezvous.key";
pub const DEFAULT_CONTACT_KEEPALIVE_INTERVAL_MS: u64 = 15 * 60 * 1000;
pub const DEFAULT_CONTACT_CARD_TTL_MS: u64 = 60 * 60 * 1000;
pub const DEFAULT_OFFLINE_NOTE_POLL_INTERVAL_MS: u64 = 30 * 1000;
pub const DEFAULT_WAKEUP_NOTE_TTL_MS: u64 = 24 * 60 * 60 * 1000;
/// Hard memory-safety cap on simultaneously active (unexpired) processed `/v2` `OfflineNote` IDs.
///
/// Entries are pruned strictly by expiry (`retain_until_ms <= now_ms`) and are NEVER FIFO-evicted
/// while unexpired. If this cap is reached after pruning expired entries, new notes fail closed
/// so an attacker cannot flood the cursor to evict unexpired note IDs and trigger replays (`PR-08`).
pub const MAX_PROCESSED_NOTE_IDS: usize = 16_384;
const MAX_RENDEZVOUS_JSON_BYTES: u64 = 256 * 1024;
/// Maximum persisted cursor JSON size (8 MiB), sized safely above the worst-case pretty JSON
/// encoding of `MAX_PROCESSED_NOTE_IDS` (16,384) 128-byte `"`/`\`-escaped `note_id`s (~4.5 MiB)
/// plus `contact_epochs`, and enforced on both write and read so `save_rendezvous_cursor` can
/// never commit a cursor that `load_rendezvous_cursor` would refuse to load (`PR-08`).
const MAX_RENDEZVOUS_CURSOR_JSON_BYTES: u64 = 8 * 1024 * 1024;
const MAX_KEY_FILE_BYTES: usize = 256;
const MAX_REDACTED_ERROR_LEN: usize = 256;

// -----------------------------------------------------------------------------
// Zeroizing Secret Wrappers & Redaction Helpers
// -----------------------------------------------------------------------------

use crate::mesh_rpc::{ZeroizingBytes, ZeroizingString, zeroize_bytes as zeroize_slice};

struct ZeroizingKey([u8; ED25519_KEY_LEN]);
impl Drop for ZeroizingKey {
    fn drop(&mut self) {
        zeroize_slice(&mut self.0);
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

fn redact_error_message(err_msg: &str, raw_url: &str, origin: &str) -> String {
    let trimmed = raw_url.trim().trim_end_matches('/');
    let mut s = if !trimmed.is_empty() {
        let mut replaced = err_msg.replace(trimmed, origin);
        if let Some((_, rest)) = trimmed.split_once("://")
            && let Some(slash) = rest.find('/')
            && rest[slash..].len() > 1
        {
            replaced = replaced.replace(&rest[slash..], "/<redacted>");
        }
        replaced
    } else {
        err_msg.to_owned()
    };
    if s.len() > MAX_REDACTED_ERROR_LEN {
        let mut cut = MAX_REDACTED_ERROR_LEN;
        while cut > 0 && !s.is_char_boundary(cut) {
            cut -= 1;
        }
        s.truncate(cut);
        s.push_str("...");
    }
    s
}

// -----------------------------------------------------------------------------
// Persisted Config, Cursor & Redacted Status Types
// -----------------------------------------------------------------------------

fn default_keepalive_ms() -> u64 {
    DEFAULT_CONTACT_KEEPALIVE_INTERVAL_MS
}
fn default_poll_ms() -> u64 {
    DEFAULT_OFFLINE_NOTE_POLL_INTERVAL_MS
}
fn default_contact_ttl_ms() -> u64 {
    DEFAULT_CONTACT_CARD_TTL_MS
}

/// Persisted `0600` Rendezvous `/v2` configuration stored at `<home>/mesh/rendezvous.json`.
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RendezvousServiceConfig {
    pub enabled: bool,
    pub url: String,
    pub key_file: String,
    #[serde(default = "default_keepalive_ms")]
    pub keepalive_interval_ms: u64,
    #[serde(default = "default_poll_ms")]
    pub poll_interval_ms: u64,
    #[serde(default = "default_contact_ttl_ms")]
    pub contact_ttl_ms: u64,
}

impl fmt::Debug for RendezvousServiceConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RendezvousServiceConfig")
            .field("enabled", &self.enabled)
            .field("url_origin", &redact_rendezvous_url_origin(&self.url))
            .field("key_file", &self.key_file)
            .field("keepalive_interval_ms", &self.keepalive_interval_ms)
            .field("poll_interval_ms", &self.poll_interval_ms)
            .field("contact_ttl_ms", &self.contact_ttl_ms)
            .finish()
    }
}

impl Drop for RendezvousServiceConfig {
    fn drop(&mut self) {
        // SAFETY: overwriting bytes with 0 leaves valid UTF-8.
        zeroize_slice(unsafe { self.url.as_bytes_mut() });
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct RendezvousCursorFile {
    #[serde(default)]
    last_seq: u64,
    /// Legacy FIFO queue retained strictly for backward-compatible deserialization of cursor
    /// files written before expiry-based replay tracking. Migrated into `processed_notes` on
    /// load/use with a conservative full-TTL + clock-skew retention deadline and omitted once empty.
    #[serde(default, skip_serializing_if = "VecDeque::is_empty")]
    processed_note_ids: VecDeque<String>,
    /// Active processed `note_id -> retain_until_ms` replay-protection map.
    ///
    /// Entries are pruned ONLY when `retain_until_ms <= now_ms` (strictly past the note's
    /// effective expiry plus [`MAX_CONTACT_CLOCK_SKEW_MS`]). Unexpired entries are NEVER
    /// FIFO-evicted (`PR-08`).
    #[serde(default)]
    processed_notes: BTreeMap<String, u64>,
    /// Active processed `AgentSend` `idempotency_key -> retain_until_ms` deduplication map.
    ///
    /// Follows the exact same non-FIFO expiry-only pruning and `MAX_PROCESSED_NOTE_IDS` safety
    /// cap as `processed_notes` so retried offline `epsilon send` commands never run twice on wake.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    processed_idempotency_keys: BTreeMap<String, u64>,
    #[serde(default)]
    contact_epochs: BTreeMap<PeerId, u64>,
}

/// Fail-closed freshness/TTL validation for a verified `/v2` [`OfflineNote`].
///
/// Rejects notes that are already expired (`now_ms >= effective_expiry`), exceed
/// [`MAX_OFFLINE_NOTE_TTL_MS`], or carry `created_at_ms` / `expires_at_ms` beyond
/// [`MAX_CONTACT_CLOCK_SKEW_MS`] in the future (preventing far-future timestamps from pinning
/// replay-table memory indefinitely). Returns the `retain_until_ms` deadline
/// (`effective_expiry + MAX_CONTACT_CLOCK_SKEW_MS`) until which `note.note_id` must remain
/// tracked.
fn validate_offline_note_freshness(note: &OfflineNote, now_ms: u64) -> Result<u64, String> {
    if note.created_at_ms == 0 || note.created_at_ms >= note.expires_at_ms {
        return Err(format!(
            "invalid OfflineNote '{}' validity window: created_at_ms={} expires_at_ms={}",
            note.note_id, note.created_at_ms, note.expires_at_ms
        ));
    }
    let ttl_ms = note.expires_at_ms - note.created_at_ms;
    if ttl_ms > MAX_OFFLINE_NOTE_TTL_MS {
        return Err(format!(
            "OfflineNote '{}' TTL {}ms exceeds maximum {MAX_OFFLINE_NOTE_TTL_MS}ms",
            note.note_id, ttl_ms
        ));
    }
    let max_allowed_created_ms = now_ms.saturating_add(MAX_CONTACT_CLOCK_SKEW_MS);
    if note.created_at_ms > max_allowed_created_ms {
        return Err(format!(
            "OfflineNote '{}' created_at_ms ({}) exceeds clock skew limit ({max_allowed_created_ms})",
            note.note_id, note.created_at_ms
        ));
    }
    let effective_expiry = note
        .expires_at_ms
        .min(note.created_at_ms.saturating_add(MAX_OFFLINE_NOTE_TTL_MS));
    let max_allowed_expiry_ms = now_ms
        .saturating_add(MAX_OFFLINE_NOTE_TTL_MS)
        .saturating_add(MAX_CONTACT_CLOCK_SKEW_MS);
    if effective_expiry > max_allowed_expiry_ms {
        return Err(format!(
            "OfflineNote '{}' effective expiry ({effective_expiry}) exceeds max replay TTL window ({max_allowed_expiry_ms})",
            note.note_id
        ));
    }
    if now_ms >= effective_expiry {
        return Err(format!(
            "OfflineNote '{}' expired at {effective_expiry}ms (now={now_ms}ms)",
            note.note_id
        ));
    }
    Ok(effective_expiry.saturating_add(MAX_CONTACT_CLOCK_SKEW_MS))
}

impl RendezvousCursorFile {
    /// Migrate any legacy `processed_note_ids` entries into `processed_notes` with a conservative
    /// full-TTL + clock-skew retention deadline so upgrades preserve fail-closed replay protection.
    fn migrate_legacy_note_ids(&mut self, now_ms: u64) -> bool {
        if self.processed_note_ids.is_empty() {
            return false;
        }
        let legacy_retain_until_ms = now_ms
            .saturating_add(MAX_OFFLINE_NOTE_TTL_MS)
            .saturating_add(MAX_CONTACT_CLOCK_SKEW_MS);
        for note_id in self.processed_note_ids.drain(..) {
            self.processed_notes
                .entry(note_id)
                .and_modify(|ts| *ts = (*ts).max(legacy_retain_until_ms))
                .or_insert(legacy_retain_until_ms);
        }
        true
    }

    /// Prune entries ONLY once `retain_until_ms <= now_ms`. Never evicts an unexpired note ID
    /// or unexpired `idempotency_key`.
    fn prune_expired_note_ids(&mut self, now_ms: u64) -> usize {
        let before = self.processed_notes.len();
        self.processed_notes
            .retain(|_, retain_until_ms| *retain_until_ms > now_ms);
        self.processed_idempotency_keys
            .retain(|_, retain_until_ms| *retain_until_ms > now_ms);
        before - self.processed_notes.len()
    }

    fn contains_idempotency_key(&self, key: &str) -> bool {
        self.processed_idempotency_keys.contains_key(key)
    }

    /// Record a verified, unexpired `AgentSend` `idempotency_key`.
    ///
    /// Returns `Ok(false)` if already processed (duplicate), `Ok(true)` if newly recorded, or
    /// `Err` fail-closed if `MAX_PROCESSED_NOTE_IDS` active unexpired keys are already present.
    fn try_record_idempotency_key(
        &mut self,
        key: String,
        retain_until_ms: u64,
        now_ms: u64,
    ) -> Result<bool, String> {
        self.prune_expired_note_ids(now_ms);
        if retain_until_ms <= now_ms {
            return Err(format!(
                "refusing to record already-expired idempotency_key '{key}'"
            ));
        }
        if self.processed_idempotency_keys.contains_key(&key) {
            return Ok(false);
        }
        if self.processed_idempotency_keys.len() >= MAX_PROCESSED_NOTE_IDS {
            return Err(format!(
                "AgentSend idempotency-key table reached hard safety cap ({MAX_PROCESSED_NOTE_IDS} active unexpired entries); failing closed"
            ));
        }
        self.processed_idempotency_keys.insert(key, retain_until_ms);
        Ok(true)
    }

    fn contains_note_id(&self, note_id: &str) -> bool {
        self.processed_notes.contains_key(note_id)
            || self.processed_note_ids.iter().any(|id| id == note_id)
    }

    /// Record a verified, unexpired `note_id` with its `retain_until_ms` expiry deadline.
    ///
    /// First migrates legacy IDs and prunes strictly expired entries (`retain_until_ms <= now_ms`).
    /// Never FIFO-evicts an unexpired entry: if [`MAX_PROCESSED_NOTE_IDS`] active unexpired entries
    /// are still present after pruning, fails closed with `Err(...)` (`PR-08`).
    fn try_record_note_id(
        &mut self,
        note_id: String,
        retain_until_ms: u64,
        now_ms: u64,
    ) -> Result<bool, String> {
        self.migrate_legacy_note_ids(now_ms);
        self.prune_expired_note_ids(now_ms);
        if retain_until_ms <= now_ms {
            return Err(format!(
                "refusing to record already-expired OfflineNote '{}' (retain_until_ms={} <= now_ms={})",
                note_id, retain_until_ms, now_ms
            ));
        }
        if self.processed_notes.contains_key(&note_id) {
            return Ok(false);
        }
        if self.processed_notes.len() >= MAX_PROCESSED_NOTE_IDS {
            return Err(format!(
                "OfflineNote replay-protection table reached hard safety cap ({MAX_PROCESSED_NOTE_IDS} active unexpired entries); failing closed without evicting unexpired note IDs"
            ));
        }
        self.processed_notes.insert(note_id, retain_until_ms);
        Ok(true)
    }
}

/// Strictly redacted status returned by `mesh.rendezvous.{configure,status}`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RendezvousServiceStatus {
    pub configured: bool,
    pub enabled: bool,
    pub running: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub url_origin_redacted: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_contact_publish_ms: Option<u64>,
    pub last_note_seq: u64,
    pub contacts_published: u64,
    pub contacts_resolved: u64,
    pub notes_applied: u64,
    pub notes_rejected: u64,
    pub wakeups_sent: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_error_redacted: Option<String>,
}

/// Summary returned by [`DaemonState::drain_offline_notes`] and `mesh.rendezvous.drain_notes`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DrainNotesReport {
    pub polled: usize,
    pub applied: usize,
    pub duplicates: usize,
    pub rejected: usize,
    pub last_seq: u64,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub command_acks: Vec<CommandAckV1>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RendezvousConfigureParams {
    #[serde(default = "default_true")]
    enabled: bool,
    #[serde(default)]
    url: Option<String>,
    #[serde(default)]
    key_hex: Option<String>,
    #[serde(default)]
    key_file: Option<String>,
    #[serde(default)]
    keepalive_interval_ms: Option<u64>,
    #[serde(default)]
    poll_interval_ms: Option<u64>,
    #[serde(default)]
    contact_ttl_ms: Option<u64>,
}

fn default_true() -> bool {
    true
}

impl Drop for RendezvousConfigureParams {
    fn drop(&mut self) {
        if let Some(ref mut k) = self.key_hex {
            zeroize_slice(unsafe { k.as_bytes_mut() });
        }
        if let Some(ref mut u) = self.url {
            zeroize_slice(unsafe { u.as_bytes_mut() });
        }
    }
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct EmptyRendezvousParams {}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct ResolveContactParams {
    peer_id: PeerId,
}

// -----------------------------------------------------------------------------
// Runtime Controller & Metrics
// -----------------------------------------------------------------------------

#[derive(Default)]
struct RendezvousMetrics {
    contact_publish_lock: tokio::sync::Mutex<()>,
    last_contact_publish_ms: AtomicU64,
    last_note_seq: AtomicU64,
    contacts_published: AtomicU64,
    contacts_resolved: AtomicU64,
    notes_applied: AtomicU64,
    notes_rejected: AtomicU64,
    wakeups_sent: AtomicU64,
    last_error_redacted: StdMutex<Option<String>>,
}

impl RendezvousMetrics {
    fn set_error(&self, err: Option<String>) {
        *self
            .last_error_redacted
            .lock()
            .unwrap_or_else(|p| p.into_inner()) = err;
    }

    fn last_error(&self) -> Option<String> {
        self.last_error_redacted
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .clone()
    }
}

#[derive(Default)]
pub(crate) struct RendezvousServiceController {
    config: Option<RendezvousServiceConfig>,
    shutdown_tx: Option<watch::Sender<bool>>,
    task: Option<JoinHandle<()>>,
    metrics: Arc<RendezvousMetrics>,
}

// -----------------------------------------------------------------------------
// Symlink-Guarded `0600` Key File I/O (`O_NOFOLLOW`)
// -----------------------------------------------------------------------------

fn read_private_key_file(path: &Path) -> CoreResult<MeshRendezvousKey> {
    let mut opts = OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(libc::O_NOFOLLOW);
    }
    let mut file = opts.open(path).map_err(|err| {
        CoreError::Io(format!(
            "failed to open rendezvous key file '{}': {err}",
            path.display()
        ))
    })?;
    let meta = file
        .metadata()
        .map_err(|err| CoreError::Io(format!("stat '{}': {err}", path.display())))?;
    if !meta.is_file() {
        return Err(CoreError::InvalidState(format!(
            "rendezvous key path '{}' is not a regular file",
            path.display()
        )));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = meta.permissions().mode() & 0o777;
        if mode & 0o077 != 0 {
            return Err(CoreError::InvalidState(format!(
                "rendezvous key file '{}' has insecure mode {:04o}; expected 0600/0400",
                path.display(),
                mode
            )));
        }
    }
    let mut buf = ZeroizingBytes(Vec::new());
    Read::by_ref(&mut file)
        .take((MAX_KEY_FILE_BYTES + 1) as u64)
        .read_to_end(&mut buf.0)
        .map_err(|err| CoreError::Io(format!("read '{}': {err}", path.display())))?;
    if buf.0.len() > MAX_KEY_FILE_BYTES {
        return Err(CoreError::InvalidEntry(format!(
            "rendezvous key file '{}' exceeds maximum size",
            path.display()
        )));
    }
    let text = ZeroizingString(
        String::from_utf8(std::mem::take(&mut buf.0))
            .map_err(|err| CoreError::InvalidEntry(format!("invalid UTF-8 in key file: {err}")))?,
    );
    MeshRendezvousKey::from_hex(text.0.trim()).map_err(CoreError::from)
}

fn write_private_key_atomic(dir: &Path, path: &Path, key_hex: &str) -> CoreResult<()> {
    ensure_private_dir_created(dir)?;
    let tmp = path.with_extension(format!("key.tmp.{}", std::process::id()));
    let _ = fs::remove_file(&tmp);
    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600).custom_flags(libc::O_NOFOLLOW);
    }
    let mut file = opts
        .open(&tmp)
        .map_err(|err| CoreError::Io(format!("create temp key '{}': {err}", tmp.display())))?;
    let mut bytes = ZeroizingBytes(format!("{}\n", key_hex.trim()).into_bytes());
    let write_res = file.write_all(&bytes.0).and_then(|()| file.sync_all());
    zeroize_slice(&mut bytes.0);
    if let Err(err) = write_res {
        let _ = fs::remove_file(&tmp);
        return Err(CoreError::Io(format!(
            "write temp key '{}': {err}",
            tmp.display()
        )));
    }
    fs::rename(&tmp, path).map_err(|err| {
        let _ = fs::remove_file(&tmp);
        CoreError::Io(format!("rename key to '{}': {err}", path.display()))
    })?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(0o600))
            .map_err(|err| CoreError::Io(format!("chmod '{}': {err}", path.display())))?;
    }
    Ok(())
}

/// Atomically persist [`RendezvousCursorFile`] while enforcing that the serialized JSON never
/// exceeds [`MAX_RENDEZVOUS_CURSOR_JSON_BYTES`] (preventing write-succeed / reload-fail lockouts).
fn write_rendezvous_cursor_atomic(
    dir: &Path,
    path: &Path,
    cursor: &RendezvousCursorFile,
) -> CoreResult<()> {
    let serialized = serde_json::to_vec_pretty(cursor).map_err(|err| {
        CoreError::InvalidEntry(format!("serialize rendezvous cursor JSON failed: {err}"))
    })?;
    if serialized.len() as u64 > MAX_RENDEZVOUS_CURSOR_JSON_BYTES {
        return Err(CoreError::InvalidState(format!(
            "refusing to write oversized rendezvous cursor '{}' ({} bytes > max {MAX_RENDEZVOUS_CURSOR_JSON_BYTES} bytes)",
            path.display(),
            serialized.len()
        )));
    }
    write_private_json_atomic(dir, path, cursor)
}

// -----------------------------------------------------------------------------
// DaemonState Rendezvous `/v2` Service Implementation
// -----------------------------------------------------------------------------

impl DaemonState {
    fn rendezvous_config_path(&self) -> PathBuf {
        self.mesh_dir().join(RENDEZVOUS_CONFIG_FILENAME)
    }

    fn rendezvous_cursor_path(&self) -> PathBuf {
        self.mesh_dir().join(RENDEZVOUS_CURSOR_FILENAME)
    }

    fn rendezvous_default_key_path(&self) -> PathBuf {
        self.mesh_dir().join(RENDEZVOUS_KEY_FILENAME)
    }

    /// Load normalized `(rendezvous_url, rendezvous_key_hex)` if Rendezvous `/v2` is configured
    /// and enabled on this daemon (used when issuing v3 pairing bundles).
    pub(crate) async fn load_rendezvous_v2_credentials(
        &self,
    ) -> CoreResult<Option<(String, epsilon_bus::Zeroizing<String>)>> {
        let Some(cfg) = self.load_rendezvous_config().await? else {
            return Ok(None);
        };
        if !cfg.enabled {
            return Ok(None);
        }
        let normalized_url = epsilon_bus::normalize_rendezvous_v2_url(&cfg.url).map_err(|e| {
            CoreError::InvalidState(format!("invalid persisted rendezvous url: {e}"))
        })?;
        let key_path = PathBuf::from(&cfg.key_file);
        let mesh_key = tokio::task::spawn_blocking(move || read_private_key_file(&key_path))
            .await
            .map_err(|e| CoreError::Io(format!("rendezvous key read panicked: {e}")))??;
        let hex_key = epsilon_bus::Zeroizing::new({
            const HEX: &[u8; 16] = b"0123456789abcdef";
            let mut out = String::with_capacity(64);
            for &b in mesh_key.as_bytes() {
                out.push(HEX[(b >> 4) as usize] as char);
                out.push(HEX[(b & 0x0f) as usize] as char);
            }
            out
        });
        Ok(Some((normalized_url, hex_key)))
    }

    async fn load_rendezvous_config(&self) -> CoreResult<Option<RendezvousServiceConfig>> {
        let dir = self.mesh_dir();
        let path = self.rendezvous_config_path();
        tokio::task::spawn_blocking(move || {
            read_private_json::<RendezvousServiceConfig>(&dir, &path, MAX_RENDEZVOUS_JSON_BYTES)
        })
        .await
        .map_err(|err| CoreError::Io(format!("rendezvous config read panicked: {err}")))?
    }

    async fn save_rendezvous_config(&self, cfg: &RendezvousServiceConfig) -> CoreResult<()> {
        let dir = self.mesh_dir();
        let path = self.rendezvous_config_path();
        let cfg = cfg.clone();
        tokio::task::spawn_blocking(move || write_private_json_atomic(&dir, &path, &cfg))
            .await
            .map_err(|err| CoreError::Io(format!("rendezvous config write panicked: {err}")))?
    }

    async fn load_rendezvous_cursor(&self) -> CoreResult<RendezvousCursorFile> {
        let dir = self.mesh_dir();
        let path = self.rendezvous_cursor_path();
        let mut cursor = tokio::task::spawn_blocking(move || {
            read_private_json::<RendezvousCursorFile>(&dir, &path, MAX_RENDEZVOUS_CURSOR_JSON_BYTES)
        })
        .await
        .map_err(|err| CoreError::Io(format!("rendezvous cursor read panicked: {err}")))??
        .unwrap_or_default();
        cursor.migrate_legacy_note_ids(self.clock().now_ms());
        Ok(cursor)
    }

    async fn save_rendezvous_cursor(&self, cursor: &RendezvousCursorFile) -> CoreResult<()> {
        let dir = self.mesh_dir();
        let path = self.rendezvous_cursor_path();
        let cursor = cursor.clone();
        tokio::task::spawn_blocking(move || write_rendezvous_cursor_atomic(&dir, &path, &cursor))
            .await
            .map_err(|err| CoreError::Io(format!("rendezvous cursor write panicked: {err}")))?
    }

    async fn active_rendezvous_runtime(
        &self,
    ) -> Result<
        (
            RendezvousServiceConfig,
            MeshRendezvousKey,
            RendezvousClient,
            String,
        ),
        String,
    > {
        let cfg = {
            let guard = self
                .rendezvous_controller()
                .lock()
                .unwrap_or_else(|p| p.into_inner());
            guard.config.clone()
        };
        let cfg = match cfg {
            Some(c) => c,
            None => self
                .load_rendezvous_config()
                .await
                .map_err(|e| e.to_string())?
                .ok_or_else(|| "rendezvous /v2 service is not configured".to_owned())?,
        };
        if !cfg.enabled {
            return Err("rendezvous /v2 service is disabled".to_owned());
        }
        let key_path = PathBuf::from(&cfg.key_file);
        let mesh_key = tokio::task::spawn_blocking(move || read_private_key_file(&key_path))
            .await
            .map_err(|e| format!("rendezvous key read panicked: {e}"))?
            .map_err(|e| e.to_string())?;
        let client = RendezvousClient::new(&cfg.url).map_err(|e| e.to_string())?;
        let ca_pubkey = self
            .load_mesh_ca_public_key_hex()
            .await
            .map_err(|e| e.to_string())?
            .ok_or_else(|| "personal mesh is not initialized (missing CA public key)".to_owned())?;
        Ok((cfg, mesh_key, client, ca_pubkey))
    }

    /// Auto-start the background Rendezvous `/v2` supervisor if persisted as `enabled: true`.
    pub(crate) async fn autostart_rendezvous_service_if_configured(self: &Arc<Self>) {
        match self.load_rendezvous_config().await {
            Ok(Some(cfg)) => {
                let enabled = cfg.enabled;
                let cursor_seq = self
                    .load_rendezvous_cursor()
                    .await
                    .map(|c| c.last_seq)
                    .unwrap_or(0);
                {
                    let mut guard = self
                        .rendezvous_controller()
                        .lock()
                        .unwrap_or_else(|p| p.into_inner());
                    guard
                        .metrics
                        .last_note_seq
                        .store(cursor_seq, Ordering::SeqCst);
                    guard.config = Some(cfg);
                }
                if enabled {
                    self.spawn_rendezvous_supervisor();
                }
            }
            Ok(None) => {}
            Err(err) => warn!("failed to load persisted rendezvous /v2 config: {err}"),
        }
    }

    fn spawn_rendezvous_supervisor(self: &Arc<Self>) {
        let mut guard = self
            .rendezvous_controller()
            .lock()
            .unwrap_or_else(|p| p.into_inner());
        if let Some(tx) = guard.shutdown_tx.take() {
            let _ = tx.send(true);
        }
        if let Some(handle) = guard.task.take() {
            handle.abort();
        }
        let Some(cfg) = guard.config.clone().filter(|c| c.enabled) else {
            return;
        };
        let (shutdown_tx, mut shutdown_rx) = watch::channel(false);
        let weak = Arc::downgrade(self);
        let keepalive_ms = cfg.keepalive_interval_ms.max(500);
        let poll_ms = cfg.poll_interval_ms.max(250);
        let addr_check_ms = keepalive_ms.min(5_000);

        let handle = tokio::spawn(async move {
            let mut last_addrs: Option<(Vec<String>, Option<String>)> = None;
            let mut last_publish = tokio::time::Instant::now()
                .checked_sub(Duration::from_millis(keepalive_ms))
                .unwrap_or_else(tokio::time::Instant::now);
            let mut last_poll = tokio::time::Instant::now()
                .checked_sub(Duration::from_millis(poll_ms))
                .unwrap_or_else(tokio::time::Instant::now);

            loop {
                if *shutdown_rx.borrow() {
                    break;
                }
                let Some(state) = weak.upgrade() else {
                    break;
                };
                if !state.is_draining() {
                    let current_addrs = state.iroh_transport().await.map(|t| {
                        let mut addrs = t.current_direct_addrs();
                        addrs.sort();
                        (addrs, t.current_relay_url())
                    });
                    let addr_changed = current_addrs.is_some() && current_addrs != last_addrs;
                    let keepalive_due =
                        last_publish.elapsed() >= Duration::from_millis(keepalive_ms);
                    if (addr_changed || keepalive_due) && current_addrs.is_some() {
                        match state.publish_local_contact_card().await {
                            Ok(_) => {
                                last_addrs = current_addrs;
                                last_publish = tokio::time::Instant::now();
                            }
                            Err(err) => debug!("rendezvous /v2 contact publish deferred: {err}"),
                        }
                    }
                    if last_poll.elapsed() >= Duration::from_millis(poll_ms) {
                        if let Err(err) = state.drain_offline_notes().await {
                            debug!("rendezvous /v2 note drain deferred: {err}");
                        }
                        last_poll = tokio::time::Instant::now();
                    }
                }
                drop(state);

                let sleep_ms = poll_ms.min(addr_check_ms);
                tokio::select! {
                    res = shutdown_rx.changed() => {
                        if res.is_err() || *shutdown_rx.borrow() {
                            break;
                        }
                    }
                    () = tokio::time::sleep(Duration::from_millis(sleep_ms)) => {}
                }
            }
        });

        guard.shutdown_tx = Some(shutdown_tx);
        guard.task = Some(handle);
    }

    /// Gracefully stop the background Rendezvous `/v2` supervisor task.
    pub(crate) async fn shutdown_rendezvous_service(&self) {
        let handle = {
            let mut guard = self
                .rendezvous_controller()
                .lock()
                .unwrap_or_else(|p| p.into_inner());
            if let Some(tx) = guard.shutdown_tx.take() {
                let _ = tx.send(true);
            }
            guard.task.take()
        };
        if let Some(handle) = handle {
            handle.abort();
            let _ = handle.await;
        }
    }

    /// Job 1: Publish a signed, AEAD-sealed `/v2` [`ContactCard`] for this node.
    pub async fn publish_local_contact_card(self: &Arc<Self>) -> Result<ContactCard, String> {
        let (cfg, mesh_key, client, ca_pubkey) = self.active_rendezvous_runtime().await?;
        let origin = redact_rendezvous_url_origin(&cfg.url);
        let metrics = self.rendezvous_metrics();
        let _publish_guard = metrics.contact_publish_lock.lock().await;

        let transport = self
            .iroh_transport()
            .await
            .ok_or_else(|| "live iroh transport is not started".to_owned())?;
        let local_key = self
            .load_or_generate_bus_identity_key()
            .await
            .map_err(|e| e.message)?;
        let prev_ts = metrics.last_contact_publish_ms.load(Ordering::SeqCst);
        let ts_ms = self.clock().now_ms().max(prev_ts.saturating_add(1)).max(1);
        let ttl_ms = cfg.contact_ttl_ms.clamp(1_000, MAX_CONTACT_CARD_TTL_MS);

        let card = ContactCard {
            version: RENDEZVOUS_V2_VERSION,
            peer_id: local_key.peer_id(),
            direct_addrs: transport.current_direct_addrs(),
            relay_url: transport.current_relay_url(),
            ts_ms,
            expires_at_ms: ts_ms.saturating_add(ttl_ms),
            signature_hex: String::new(),
        };
        let signed = sign_contact_card(card, &local_key).map_err(|e| e.to_string())?;
        let local_secret = ZeroizingKey(local_key.secret_bytes());
        let writer_seed = ZeroizingKey(derive_contact_slot_writer_seed(&local_secret.0));
        let writer_key = Ed25519KeyPair::from_secret_bytes(&writer_seed.0);
        let nonce = ChaCha20Poly1305Cipher::try_generate_nonce().map_err(|e| e.to_string())?;

        let sealed = seal_contact_card(
            &mesh_key,
            &ca_pubkey,
            &signed,
            &writer_key.public_key_hex(),
            &writer_key,
            ts_ms,
            ttl_ms,
            nonce,
        )
        .map_err(|e| e.to_string())?;

        if let Err(err) = client.publish_contact_card(&sealed).await {
            let redacted = redact_error_message(&err.to_string(), &cfg.url, &origin);
            metrics.set_error(Some(redacted.clone()));
            return Err(redacted);
        }

        metrics
            .last_contact_publish_ms
            .store(ts_ms, Ordering::SeqCst);
        metrics.contacts_published.fetch_add(1, Ordering::SeqCst);
        metrics.set_error(None);
        Ok(signed)
    }

    /// Job 1: Fetch, open, verify, check monotonic epoch, and register a peer's `/v2` [`ContactCard`].
    pub async fn resolve_peer_contact_card(
        self: &Arc<Self>,
        peer_id: &PeerId,
    ) -> Result<Option<ContactCard>, String> {
        PeerId::parse(peer_id.as_str())?;
        let (cfg, mesh_key, client, ca_pubkey) = self.active_rendezvous_runtime().await?;
        let origin = redact_rendezvous_url_origin(&cfg.url);
        let metrics = self.rendezvous_metrics();
        let now_ms = self.clock().now_ms();

        // Fail-closed: peer must exist and be active + non-revoked in PeerStore.
        let peer_store = self
            .load_persisted_peer_store()
            .await
            .map_err(|e| e.to_string())?
            .ok_or_else(|| "mesh PeerStore is not initialized".to_owned())?;
        let peer_rec = peer_store
            .get_peer(peer_id)
            .ok_or_else(|| format!("peer '{peer_id}' is not enrolled in PeerStore"))?;
        if peer_store.is_peer_revoked(peer_id)
            || peer_store.is_cert_revoked(&peer_rec.cert.claims.cert_id)
        {
            return Err(format!("peer '{peer_id}' is revoked"));
        }
        let mut authz = MeshNodeAuthorizer::new(ca_pubkey.clone());
        authz.revoke_certs(peer_store.revoked_cert_ids().iter().cloned());
        authz.revoke_peers(peer_store.revoked_peers().iter().cloned());
        authz
            .authorize(&peer_rec.cert, peer_id, now_ms, &Ed25519Verifier)
            .map_err(|e| format!("peer '{peer_id}' certificate is not active: {e}"))?;

        let slot_id =
            derive_contact_slot_id(&mesh_key, &ca_pubkey, peer_id).map_err(|e| e.to_string())?;
        let sealed_opt = client.fetch_contact_card(&slot_id).await.map_err(|err| {
            let redacted = redact_error_message(&err.to_string(), &cfg.url, &origin);
            metrics.set_error(Some(redacted.clone()));
            redacted
        })?;
        let Some(sealed) = sealed_opt else {
            return Ok(None);
        };

        let card = open_and_verify_contact_card(
            &mesh_key,
            &ca_pubkey,
            peer_id,
            &sealed,
            now_ms,
            &Ed25519Verifier,
        )
        .map_err(|e| e.to_string())?;

        // Enforce strictly monotonic ts_ms > cached_epoch and persist durably.
        {
            let _guard = self.rendezvous_lock().lock().await;
            let mut cursor = self
                .load_rendezvous_cursor()
                .await
                .map_err(|e| e.to_string())?;
            let cached_epoch = cursor.contact_epochs.get(peer_id).copied().unwrap_or(0);
            if card.ts_ms <= cached_epoch {
                return Err(format!(
                    "stale or rolled-back ContactCard for '{peer_id}': ts_ms {} <= cached {}",
                    card.ts_ms, cached_epoch
                ));
            }
            cursor.prune_expired_note_ids(now_ms);
            cursor.contact_epochs.insert(peer_id.clone(), card.ts_ms);
            self.save_rendezvous_cursor(&cursor)
                .await
                .map_err(|e| e.to_string())?;
        }

        // Refresh live IrohBusTransport endpoints for this verified peer.
        if let Some(transport) = self.iroh_transport().await {
            let relay_for_transport = if matches!(
                self.config().iroh_relay_config,
                epsilon_bus::RelayConfig::DisabledLocalOnly
            ) {
                None
            } else {
                card.relay_url.as_deref()
            };
            transport
                .register_peer_endpoints(peer_id, &card.direct_addrs, relay_for_transport)
                .map_err(|e| e.to_string())?;
        }

        metrics.contacts_resolved.fetch_add(1, Ordering::SeqCst);
        metrics.set_error(None);
        Ok(Some(card))
    }

    /// Job 2: Poll local peer's `/v2` mailbox, verify each note independently (per-note fail-closed
    /// isolation), persist crash-safe at-most-once cursor BEFORE executing intents, and dispatch
    /// strictly the 3 `OfflineNotePayload` variants.
    pub async fn drain_offline_notes(self: &Arc<Self>) -> Result<DrainNotesReport, String> {
        let _drain_guard = self.rendezvous_lock().lock().await;
        let (cfg, mesh_key, client, ca_pubkey) = self.active_rendezvous_runtime().await?;
        let origin = redact_rendezvous_url_origin(&cfg.url);
        let metrics = self.rendezvous_metrics();

        let local_key = self
            .load_or_generate_bus_identity_key()
            .await
            .map_err(|e| e.message)?;
        let local_peer_id = local_key.peer_id();
        let peer_store = self
            .load_persisted_peer_store()
            .await
            .map_err(|e| e.to_string())?
            .ok_or_else(|| "mesh PeerStore is not initialized".to_owned())?;
        let mut cursor = self
            .load_rendezvous_cursor()
            .await
            .map_err(|e| e.to_string())?;

        let mailbox_id = derive_note_mailbox_id(&mesh_key, &ca_pubkey, &local_peer_id)
            .map_err(|e| e.to_string())?;
        let notes = client
            .drain_offline_notes(&mailbox_id, cursor.last_seq)
            .await
            .map_err(|err| {
                let redacted = redact_error_message(&err.to_string(), &cfg.url, &origin);
                metrics.set_error(Some(redacted.clone()));
                redacted
            })?;

        let mut report = DrainNotesReport {
            polled: notes.len(),
            last_seq: cursor.last_seq,
            ..DrainNotesReport::default()
        };

        let initial_now_ms = self.clock().now_ms();
        let mut pruned_on_open = cursor.migrate_legacy_note_ids(initial_now_ms);
        if cursor.prune_expired_note_ids(initial_now_ms) > 0 {
            pruned_on_open = true;
        }
        if notes.is_empty() && pruned_on_open {
            self.save_rendezvous_cursor(&cursor)
                .await
                .map_err(|e| e.to_string())?;
        }

        let mut authz = MeshNodeAuthorizer::new(ca_pubkey.clone());
        authz.revoke_certs(peer_store.revoked_cert_ids().iter().cloned());
        authz.revoke_peers(peer_store.revoked_peers().iter().cloned());

        for item in notes {
            let now_ms = self.clock().now_ms();
            cursor.migrate_legacy_note_ids(now_ms);
            cursor.prune_expired_note_ids(now_ms);

            let note = match open_and_verify_offline_note(
                &mesh_key,
                &ca_pubkey,
                &local_peer_id,
                &item.envelope,
                now_ms,
                &Ed25519Verifier,
            ) {
                Ok(n) => n,
                Err(err) => {
                    warn!(
                        "rejecting poisoned/unverified offline note seq={}: {err}",
                        item.seq
                    );
                    cursor.last_seq = cursor.last_seq.max(item.seq);
                    report.last_seq = cursor.last_seq;
                    report.rejected += 1;
                    metrics.notes_rejected.fetch_add(1, Ordering::SeqCst);
                    self.save_rendezvous_cursor(&cursor)
                        .await
                        .map_err(|e| e.to_string())?;
                    continue;
                }
            };

            let should_continue = self
                .process_verified_offline_note(
                    note,
                    item.seq,
                    &peer_store,
                    &authz,
                    &mut cursor,
                    now_ms,
                    &mut report,
                )
                .await?;
            if !should_continue {
                break;
            }
        }

        metrics
            .last_note_seq
            .store(cursor.last_seq, Ordering::SeqCst);
        metrics.set_error(None);
        Ok(report)
    }

    /// Shared fail-closed offline note processor used by BOTH legacy Rendezvous `/v2` drain
    /// and `epsilon-coord` `MailboxEnvelopeV2` `/v1/mailbox/{id}/ws` wake-drain (ADR 0029 `[D90]`).
    ///
    /// Returns `Ok(false)` when the local `MAX_PROCESSED_NOTE_IDS` hard cap is saturated (caller
    /// halts without advancing `last_seq`), or `Ok(true)` to continue processing subsequent items.
    #[allow(clippy::too_many_arguments)]
    async fn process_verified_offline_note(
        self: &Arc<Self>,
        note: OfflineNote,
        item_seq: u64,
        peer_store: &PeerStore,
        authz: &MeshNodeAuthorizer,
        cursor: &mut RendezvousCursorFile,
        now_ms: u64,
        report: &mut DrainNotesReport,
    ) -> Result<bool, String> {
        let metrics = self.rendezvous_metrics();
        cursor.migrate_legacy_note_ids(now_ms);
        cursor.prune_expired_note_ids(now_ms);

        let retain_until_ms = match validate_offline_note_freshness(&note, now_ms) {
            Ok(deadline) => deadline,
            Err(reason) => {
                warn!(
                    "rejecting offline note seq={item_seq} failing freshness/TTL checks: {reason}"
                );
                cursor.last_seq = cursor.last_seq.max(item_seq);
                report.last_seq = cursor.last_seq;
                report.rejected += 1;
                metrics.notes_rejected.fetch_add(1, Ordering::SeqCst);
                self.save_rendezvous_cursor(cursor)
                    .await
                    .map_err(|e| e.to_string())?;
                return Ok(true);
            }
        };

        // Fail-closed sender authz BEFORE consuming replay-table capacity: every OfflineNote
        // sender must be an active, non-revoked enrolled mesh peer in PeerStore (`SEC-07`, `PR-08`).
        let sender_auth = peer_store
            .get_peer(&note.sender_peer)
            .filter(|peer_rec| {
                !peer_store.is_peer_revoked(&note.sender_peer)
                    && !peer_store.is_cert_revoked(&peer_rec.cert.claims.cert_id)
            })
            .and_then(|peer_rec| {
                authz
                    .authorize(&peer_rec.cert, &note.sender_peer, now_ms, &Ed25519Verifier)
                    .ok()
                    .map(|auth| {
                        (
                            auth.trust_tier,
                            peer_rec.bound_origin.is_some(),
                            auth.allowed_projects,
                        )
                    })
            });
        let Some((sender_tier, sender_is_browser, sender_allowed_projects)) = sender_auth else {
            warn!(
                "rejecting OfflineNote '{}' seq={item_seq} from unenrolled/revoked/expired peer '{}'",
                note.note_id, note.sender_peer
            );
            cursor.last_seq = cursor.last_seq.max(item_seq);
            report.last_seq = cursor.last_seq;
            report.rejected += 1;
            metrics.notes_rejected.fetch_add(1, Ordering::SeqCst);
            self.save_rendezvous_cursor(cursor)
                .await
                .map_err(|e| e.to_string())?;
            return Ok(true);
        };

        if cursor.contains_note_id(&note.note_id) {
            cursor.last_seq = cursor.last_seq.max(item_seq);
            report.last_seq = cursor.last_seq;
            report.duplicates += 1;
            self.save_rendezvous_cursor(cursor)
                .await
                .map_err(|e| e.to_string())?;
            return Ok(true);
        }

        match note.payload {
            OfflineNotePayload::SyncWakeup(wakeup) => {
                if let Err(err) = cursor.try_record_note_id(note.note_id, retain_until_ms, now_ms) {
                    warn!(
                        "halting drain before SyncWakeup note seq={item_seq} on local hard cap: {err}"
                    );
                    report.rejected += 1;
                    metrics.notes_rejected.fetch_add(1, Ordering::SeqCst);
                    return Ok(false);
                }
                cursor.last_seq = cursor.last_seq.max(item_seq);
                report.last_seq = cursor.last_seq;
                self.save_rendezvous_cursor(cursor)
                    .await
                    .map_err(|e| e.to_string())?;
                debug!(
                    "received offline SyncWakeup {:?} from '{}'",
                    wakeup.reason, note.sender_peer
                );
                report.applied += 1;
                metrics.notes_applied.fetch_add(1, Ordering::SeqCst);
            }
            OfflineNotePayload::SignedApprovalDecision(decision) => {
                if let Err(err) = cursor.try_record_note_id(note.note_id, retain_until_ms, now_ms) {
                    warn!(
                        "halting drain before SignedApprovalDecision note seq={item_seq} on local hard cap: {err}"
                    );
                    report.rejected += 1;
                    metrics.notes_rejected.fetch_add(1, Ordering::SeqCst);
                    return Ok(false);
                }
                cursor.last_seq = cursor.last_seq.max(item_seq);
                report.last_seq = cursor.last_seq;
                self.save_rendezvous_cursor(cursor)
                    .await
                    .map_err(|e| e.to_string())?;

                // HARD `[D90]` / `[D68]` / `[D70]` INVARIANT:
                // 1. Offline-queued browser (`bound_origin.is_some()`) `Approve*` actions are
                //    HARD-BLOCKED fail-closed — browser approvals require a live `Noise_IK`
                //    tunnel plus a fresh `UV=1` WebAuthn tap!
                // 2. Fail-safe offline `Deny` IS permitted for authenticated non-revoked
                //    `OwnerDevice` peers (including browser-bound peers signing their own `Deny`).
                // 3. Native hardware-key `OwnerDevice` (`bound_origin.is_none()`) offline
                //    `Approve*` remains strictly bounded to `<= MAX_MOBILE_APPROVAL_TTL_MS` (5m)
                //    and `now_ms < expires_at_ms` inside `apply_signed_mobile_approval`.
                if sender_is_browser && decision.decision != ApprovalDecisionKind::Deny {
                    warn!(
                        "[D90] hard-blocking offline browser Approve* decision '{}' from bound_origin peer '{}'",
                        decision.approval_id, note.sender_peer
                    );
                    report.rejected += 1;
                    metrics.notes_rejected.fetch_add(1, Ordering::SeqCst);
                    return Ok(true);
                }

                let allow_browser_peer = if decision.decision == ApprovalDecisionKind::Deny
                    && sender_is_browser
                    && sender_tier == NodeTrustTier::OwnerDevice
                    && decision.owner_public_key_hex == note.sender_peer.as_str()
                {
                    Some(&note.sender_peer)
                } else {
                    None
                };

                // Strictly NEVER post an RPC response or inbox dump back to Rendezvous/coord.
                match self
                    .apply_signed_mobile_approval(&decision, allow_browser_peer)
                    .await
                {
                    Ok(_) => {
                        report.applied += 1;
                        metrics.notes_applied.fetch_add(1, Ordering::SeqCst);
                    }
                    Err(err) => {
                        warn!("rejecting offline SignedApprovalDecision: {}", err.message);
                        report.rejected += 1;
                        metrics.notes_rejected.fetch_add(1, Ordering::SeqCst);
                    }
                }
            }
            OfflineNotePayload::PendingIntent(intent) => {
                // Fail-closed authz: sender MUST hold an active non-revoked OwnerDevice cert!
                if sender_tier != NodeTrustTier::OwnerDevice {
                    warn!(
                        "rejecting PendingIntent '{}' from non-OwnerDevice peer '{}'",
                        intent.intent_id, note.sender_peer
                    );
                    if let PendingIntentKind::AgentSend {
                        ref idempotency_key,
                        ..
                    } = intent.action
                    {
                        report.command_acks.push(CommandAckV1 {
                            intent_id: intent.intent_id.clone(),
                            idempotency_key: idempotency_key.clone(),
                            status: CommandAckStatus::Rejected {
                                reason: "sender does not hold an active OwnerDevice certificate"
                                    .to_owned(),
                            },
                            acked_at_ms: now_ms,
                        });
                    }
                    cursor.last_seq = cursor.last_seq.max(item_seq);
                    report.last_seq = cursor.last_seq;
                    report.rejected += 1;
                    metrics.notes_rejected.fetch_add(1, Ordering::SeqCst);
                    self.save_rendezvous_cursor(cursor)
                        .await
                        .map_err(|e| e.to_string())?;
                    return Ok(true);
                }

                if let Err(reason) = self.validate_pending_intent_guards(&intent).await {
                    warn!(
                        "rejecting PendingIntent '{}' by action guard: {reason}",
                        intent.intent_id
                    );
                    cursor.last_seq = cursor.last_seq.max(item_seq);
                    report.last_seq = cursor.last_seq;
                    report.rejected += 1;
                    metrics.notes_rejected.fetch_add(1, Ordering::SeqCst);
                    self.save_rendezvous_cursor(cursor)
                        .await
                        .map_err(|e| e.to_string())?;
                    return Ok(true);
                }

                // For `AgentSend`, check idempotency_key deduplication BEFORE recording or running
                // so retried offline `epsilon send` commands produce `CommandAckStatus::Duplicate`
                // and NEVER run twice on wake!
                let agent_send_meta = match &intent.action {
                    PendingIntentKind::AgentSend {
                        idempotency_key, ..
                    } => Some((intent.intent_id.clone(), idempotency_key.clone())),
                    _ => None,
                };

                if let Some((ref intent_id, ref idem_key)) = agent_send_meta
                    && cursor.contains_idempotency_key(idem_key)
                {
                    if let Err(err) =
                        cursor.try_record_note_id(note.note_id, retain_until_ms, now_ms)
                    {
                        warn!(
                            "halting drain before duplicate AgentSend '{}' seq={item_seq} on hard cap: {err}",
                            intent_id
                        );
                        report.rejected += 1;
                        metrics.notes_rejected.fetch_add(1, Ordering::SeqCst);
                        return Ok(false);
                    }
                    cursor.last_seq = cursor.last_seq.max(item_seq);
                    report.last_seq = cursor.last_seq;
                    report.duplicates += 1;
                    report.command_acks.push(CommandAckV1 {
                        intent_id: intent_id.clone(),
                        idempotency_key: idem_key.clone(),
                        status: CommandAckStatus::Duplicate,
                        acked_at_ms: now_ms,
                    });
                    self.save_rendezvous_cursor(cursor)
                        .await
                        .map_err(|e| e.to_string())?;
                    return Ok(true);
                }

                // Crash-safe at-most-once: persist note_id (+ idempotency_key) + seq BEFORE running!
                if let Err(err) = cursor.try_record_note_id(note.note_id, retain_until_ms, now_ms) {
                    warn!(
                        "halting drain before PendingIntent '{}' seq={item_seq} on local hard cap: {err}",
                        intent.intent_id
                    );
                    report.rejected += 1;
                    metrics.notes_rejected.fetch_add(1, Ordering::SeqCst);
                    return Ok(false);
                }
                if let Some((_, ref idem_key)) = agent_send_meta
                    && let Err(err) =
                        cursor.try_record_idempotency_key(idem_key.clone(), retain_until_ms, now_ms)
                {
                    warn!(
                        "halting drain before AgentSend '{}' seq={item_seq} on idempotency hard cap: {err}",
                        intent.intent_id
                    );
                    report.rejected += 1;
                    metrics.notes_rejected.fetch_add(1, Ordering::SeqCst);
                    return Ok(false);
                }
                cursor.last_seq = cursor.last_seq.max(item_seq);
                report.last_seq = cursor.last_seq;
                self.save_rendezvous_cursor(cursor)
                    .await
                    .map_err(|e| e.to_string())?;

                match self
                    .execute_pending_intent(intent, &sender_allowed_projects)
                    .await
                {
                    Ok(()) => {
                        report.applied += 1;
                        metrics.notes_applied.fetch_add(1, Ordering::SeqCst);
                        if let Some((intent_id, idem_key)) = agent_send_meta {
                            report.command_acks.push(CommandAckV1 {
                                intent_id,
                                idempotency_key: idem_key,
                                status: CommandAckStatus::Delivered,
                                acked_at_ms: now_ms,
                            });
                        }
                    }
                    Err(err) => {
                        warn!("PendingIntent execution failed: {}", err.message);
                        report.rejected += 1;
                        metrics.notes_rejected.fetch_add(1, Ordering::SeqCst);
                        if let Some((intent_id, idem_key)) = agent_send_meta {
                            report.command_acks.push(CommandAckV1 {
                                intent_id,
                                idempotency_key: idem_key,
                                status: CommandAckStatus::Rejected {
                                    reason: err.message,
                                },
                                acked_at_ms: now_ms,
                            });
                        }
                    }
                }
            }
        }
        Ok(true)
    }

    /// Decrypt, anti-equivocation-verify, signature-verify, and drain one `epsilon-coord`
    /// [`StoredMailboxEnvelopeV2`] carrying an [`OfflineNote`] (ADR 0029).
    pub async fn drain_coord_mailbox_v2_envelope(
        self: &Arc<Self>,
        stored: &StoredMailboxEnvelopeV2,
        expected_mailbox_id: &str,
        mailbox_aead_key: &[u8; 32],
        head_verifier: &mut BlindedHeadChainVerifier,
    ) -> Result<DrainNotesReport, String> {
        let _drain_guard = self.rendezvous_lock().lock().await;
        let peer_store = self
            .load_persisted_peer_store()
            .await
            .map_err(|e| e.to_string())?
            .ok_or_else(|| "mesh PeerStore is not initialized".to_owned())?;
        let ca_pubkey = self
            .load_mesh_ca_public_key_hex()
            .await
            .map_err(|e| e.to_string())?
            .ok_or_else(|| "mesh CA public key is not initialized".to_owned())?;
        let local_peer_id = self
            .load_or_generate_bus_identity_key()
            .await
            .map_err(|e| e.message)?
            .peer_id();
        let mut cursor = self
            .load_rendezvous_cursor()
            .await
            .map_err(|e| e.to_string())?;
        let now_ms = self.clock().now_ms();
        let metrics = self.rendezvous_metrics();

        let mut report = DrainNotesReport {
            polled: 1,
            last_seq: cursor.last_seq,
            ..DrainNotesReport::default()
        };

        // Fail closed on AEAD decryption, envelope signature, recipient identity, inner OfflineNote
        // signature, and active PeerStore enrollment BEFORE mutating `head_verifier` (`PR-08`):
        // otherwise an unauthenticated or revoked sender could poison `causal_seq = N` or grow
        // `head_verifier` memory unboundedly with garbage ciphertext.
        let payload = match open_mailbox_envelope_v2(
            &stored.envelope_v2,
            mailbox_aead_key,
            expected_mailbox_id,
            None,
            now_ms,
        ) {
            Ok(p) => p,
            Err(err) => {
                warn!(
                    "rejecting coord MailboxEnvelopeV2 seq={} on AEAD/sig error: {err}",
                    stored.server_seq
                );
                report.rejected += 1;
                metrics.notes_rejected.fetch_add(1, Ordering::SeqCst);
                return Ok(report);
            }
        };

        let raw_body = match decode_base64(&payload.body_b64) {
            Ok(b) => b,
            Err(err) => {
                warn!(
                    "rejecting coord MailboxEnvelopeV2 seq={} invalid base64 body: {err}",
                    stored.server_seq
                );
                report.rejected += 1;
                metrics.notes_rejected.fetch_add(1, Ordering::SeqCst);
                return Ok(report);
            }
        };

        let note: OfflineNote = match serde_json::from_slice(&raw_body) {
            Ok(n) => n,
            Err(err) => {
                warn!(
                    "rejecting coord MailboxEnvelopeV2 seq={} invalid OfflineNote JSON: {err}",
                    stored.server_seq
                );
                report.rejected += 1;
                metrics.notes_rejected.fetch_add(1, Ordering::SeqCst);
                return Ok(report);
            }
        };

        if let Err(err) = note.validate_structure() {
            warn!(
                "rejecting coord MailboxEnvelopeV2 seq={} invalid OfflineNote structure: {err}",
                stored.server_seq
            );
            report.rejected += 1;
            metrics.notes_rejected.fetch_add(1, Ordering::SeqCst);
            return Ok(report);
        }

        if !constant_time_eq(
            note.sender_peer.as_str().as_bytes(),
            payload.sender_node_id.as_str().as_bytes(),
        ) {
            warn!(
                "rejecting coord MailboxEnvelopeV2 seq={}: OfflineNote sender '{}' != envelope sender '{}'",
                stored.server_seq, note.sender_peer, payload.sender_node_id
            );
            report.rejected += 1;
            metrics.notes_rejected.fetch_add(1, Ordering::SeqCst);
            return Ok(report);
        }

        if !constant_time_eq(
            note.recipient_peer.as_str().as_bytes(),
            local_peer_id.as_str().as_bytes(),
        ) {
            warn!(
                "rejecting coord MailboxEnvelopeV2 seq={}: OfflineNote recipient '{}' != local peer '{}'",
                stored.server_seq, note.recipient_peer, local_peer_id
            );
            report.rejected += 1;
            metrics.notes_rejected.fetch_add(1, Ordering::SeqCst);
            return Ok(report);
        }

        let canonical =
            note.canonical_bytes_with_domain(ProtocolDomain::EPSILON_DEFAULT.offline_note_domain);
        if !Ed25519Verifier.verify(note.sender_peer.as_str(), &canonical, &note.signature_hex) {
            warn!(
                "rejecting coord MailboxEnvelopeV2 seq={} invalid OfflineNote signature",
                stored.server_seq
            );
            report.rejected += 1;
            metrics.notes_rejected.fetch_add(1, Ordering::SeqCst);
            return Ok(report);
        }

        let mut authz = MeshNodeAuthorizer::new(ca_pubkey);
        authz.revoke_certs(peer_store.revoked_cert_ids().iter().cloned());
        authz.revoke_peers(peer_store.revoked_peers().iter().cloned());

        let sender_enrolled_and_active = peer_store
            .get_peer(&note.sender_peer)
            .filter(|peer_rec| {
                !peer_store.is_peer_revoked(&note.sender_peer)
                    && !peer_store.is_cert_revoked(&peer_rec.cert.claims.cert_id)
            })
            .is_some_and(|peer_rec| {
                authz
                    .authorize(&peer_rec.cert, &note.sender_peer, now_ms, &Ed25519Verifier)
                    .is_ok()
            });
        if !sender_enrolled_and_active {
            warn!(
                "rejecting coord MailboxEnvelopeV2 seq={} from unenrolled/revoked/expired peer '{}'",
                stored.server_seq, note.sender_peer
            );
            report.rejected += 1;
            metrics.notes_rejected.fetch_add(1, Ordering::SeqCst);
            return Ok(report);
        }

        if let Err(err) = head_verifier.verify_and_record(&stored.envelope_v2.blinded_head) {
            warn!(
                "rejecting coord MailboxEnvelopeV2 seq={} on blinded head chain error: {err}",
                stored.server_seq
            );
            report.rejected += 1;
            metrics.notes_rejected.fetch_add(1, Ordering::SeqCst);
            return Ok(report);
        }

        self.process_verified_offline_note(
            note,
            stored.server_seq,
            &peer_store,
            &authz,
            &mut cursor,
            now_ms,
            &mut report,
        )
        .await?;

        metrics
            .last_note_seq
            .store(cursor.last_seq, Ordering::SeqCst);
        Ok(report)
    }

    /// Connect to `epsilon-coord` `GET /v1/mailbox/{mailbox_id}/ws?after_seq=<N>` and immediately
    /// wake-drain up to `max_envelopes` [`StoredMailboxEnvelopeV2`] offline commands (`<100ms`
    /// delivery latency on reconnect instead of 30s legacy polling) (ADR 0029).
    #[allow(clippy::too_many_arguments)]
    pub async fn drain_coord_mailbox_ws_once(
        self: &Arc<Self>,
        client: &CoordClient,
        mailbox_id: &str,
        after_seq: u64,
        mailbox_aead_key: &[u8; 32],
        head_verifier: &mut BlindedHeadChainVerifier,
        max_envelopes: usize,
        idle_timeout: Duration,
    ) -> Result<DrainNotesReport, String> {
        let mut ws = client
            .subscribe_mailbox_ws(mailbox_id, after_seq)
            .await
            .map_err(|e| format!("coord mailbox WS subscribe failed: {e}"))?;

        let mut aggregate = DrainNotesReport {
            last_seq: after_seq,
            ..DrainNotesReport::default()
        };

        for _ in 0..max_envelopes {
            match tokio::time::timeout(idle_timeout, CoordClient::next_ws_envelope_v2(&mut ws))
                .await
            {
                Ok(Ok(Some(stored))) => {
                    let one = self
                        .drain_coord_mailbox_v2_envelope(
                            &stored,
                            mailbox_id,
                            mailbox_aead_key,
                            head_verifier,
                        )
                        .await?;
                    aggregate.polled += one.polled;
                    aggregate.applied += one.applied;
                    aggregate.duplicates += one.duplicates;
                    aggregate.rejected += one.rejected;
                    aggregate.last_seq = aggregate.last_seq.max(one.last_seq);
                    aggregate.command_acks.extend(one.command_acks);
                }
                Ok(Ok(None)) => break,
                Ok(Err(err)) => {
                    return Err(format!("coord mailbox WS frame error: {err}"));
                }
                Err(_) => break,
            }
        }

        let _ = ws.close(None).await;
        Ok(aggregate)
    }

    /// Spawn a background `epsilon-coord` `/v1/mailbox/{id}/ws` offline-command wake-drain task
    /// that streams and applies incoming [`StoredMailboxEnvelopeV2`] commands immediately on arrival
    /// until `shutdown_rx` signals `true` (ADR 0029).
    #[allow(clippy::too_many_arguments)]
    pub fn spawn_coord_mailbox_wake_drain(
        self: &Arc<Self>,
        client: CoordClient,
        mailbox_id: String,
        after_seq: u64,
        mailbox_aead_key: [u8; 32],
        mut shutdown_rx: watch::Receiver<bool>,
    ) -> JoinHandle<()> {
        let state = Arc::clone(self);
        tokio::spawn(async move {
            let mut verifier = BlindedHeadChainVerifier::new();
            let mut ws = match client.subscribe_mailbox_ws(&mailbox_id, after_seq).await {
                Ok(ws) => ws,
                Err(err) => {
                    warn!("coord mailbox WS wake-drain subscribe failed: {err}");
                    return;
                }
            };
            loop {
                tokio::select! {
                    changed = shutdown_rx.changed() => {
                        if changed.is_err() || *shutdown_rx.borrow() {
                            let _ = ws.close(None).await;
                            break;
                        }
                    }
                    next = CoordClient::next_ws_envelope_v2(&mut ws) => {
                        match next {
                            Ok(Some(stored)) => {
                                if let Err(err) = state
                                    .drain_coord_mailbox_v2_envelope(
                                        &stored,
                                        &mailbox_id,
                                        &mailbox_aead_key,
                                        &mut verifier,
                                    )
                                    .await
                                {
                                    warn!("coord mailbox WS wake-drain failed: {err}");
                                }
                            }
                            Ok(None) => break,
                            Err(err) => {
                                warn!("coord mailbox WS wake-drain error: {err}");
                                break;
                            }
                        }
                    }
                }
            }
        })
    }

    async fn validate_pending_intent_guards(
        &self,
        intent: &PendingIntentNote,
    ) -> Result<(), String> {
        if let PendingIntentKind::CardRespond {
            card_id,
            swarm_id,
            action,
            ..
        } = &intent.action
        {
            let lower = action.trim().to_ascii_lowercase();
            if lower.starts_with("approve")
                || lower == "deny"
                || lower.starts_with("deny_")
                || lower.starts_with("deny-")
                || lower.starts_with("reject_approval")
            {
                return Err(
                    "approval actions are forbidden in PendingIntent::CardRespond; use SignedApprovalDecision"
                        .to_owned(),
                );
            }
            let trimmed = card_id.trim();
            if trimmed.starts_with("approval:") {
                return Err(
                    "approval items cannot be responded to via PendingIntent::CardRespond"
                        .to_owned(),
                );
            }
            let now_ms = self.clock().now_ms();
            let swarms: Vec<_> = {
                let map = self.swarms_map().lock().await;
                if let Some(sw) = swarm_id {
                    map.get(sw).cloned().into_iter().collect()
                } else {
                    map.values().cloned().collect()
                }
            };
            for swarm_arc in swarms {
                let swarm = swarm_arc.lock().await;
                if let Some(card) = swarm.project_card(trimmed, now_ms)
                    && matches!(card.kind, CardKind::Approval { .. })
                {
                    return Err(format!(
                        "approval card '{}' cannot be decided via PendingIntent::CardRespond",
                        card.card_id
                    ));
                }
            }
        }
        Ok(())
    }

    async fn execute_pending_intent(
        self: &Arc<Self>,
        intent: PendingIntentNote,
        sender_allowed_projects: &[ProjectSlug],
    ) -> Result<(), RpcError> {
        if let Some(ref declared_project) = intent.project
            && !owner_cert_allows_project(sender_allowed_projects, Some(declared_project.as_str()))
        {
            return Err(RpcError::new(
                error_codes::SECURITY_DENIED,
                format!(
                    "project-scoped owner_device certificate is not authorized for project '{}'",
                    declared_project
                ),
            ));
        }

        let (method, params) = match intent.action {
            PendingIntentKind::UserAgentPrompt { prompt } => {
                if !owner_cert_allows_project(sender_allowed_projects, None) {
                    return Err(RpcError::new(
                        error_codes::SECURITY_DENIED,
                        "project-scoped owner_device certificate cannot prompt global user-agent",
                    ));
                }
                (
                    "user_agent.prompt",
                    json!({ "prompt": prompt, "wait": false }),
                )
            }
            PendingIntentKind::AgentPrompt {
                swarm_id,
                member_name,
                session_id,
                prompt,
            } => {
                let resolved_sid = if let Some(sid) = session_id {
                    sid
                } else {
                    let swarm_arc = self
                        .swarms_map()
                        .lock()
                        .await
                        .get(&swarm_id)
                        .cloned()
                        .ok_or_else(|| {
                            RpcError::new(
                                error_codes::NOT_FOUND,
                                format!("swarm '{swarm_id}' not found"),
                            )
                        })?;
                    let swarm = swarm_arc.lock().await;
                    let target_name = member_name.as_deref().unwrap_or("coordinator");
                    swarm
                        .roster()
                        .members
                        .get(target_name)
                        .map(|m| m.session_id.clone())
                        .ok_or_else(|| {
                            RpcError::new(
                                error_codes::NOT_FOUND,
                                format!("member '{target_name}' not found in swarm '{swarm_id}'"),
                            )
                        })?
                };
                if !sender_allowed_projects.is_empty() {
                    let target_project = self.session_project_for(&resolved_sid).await;
                    if !owner_cert_allows_project(
                        sender_allowed_projects,
                        target_project.as_ref().map(ProjectSlug::as_str),
                    ) {
                        return Err(RpcError::new(
                            error_codes::SECURITY_DENIED,
                            format!(
                                "project-scoped owner_device certificate is not authorized for session '{}'",
                                resolved_sid
                            ),
                        ));
                    }
                }
                (
                    "session.prompt",
                    json!({ "session_id": resolved_sid, "text": prompt, "wait": false }),
                )
            }
            PendingIntentKind::CardRespond {
                card_id,
                swarm_id,
                action,
                body,
                selected_choices,
            } => {
                let resolved_swarm = match swarm_id {
                    Some(sw) => sw,
                    None => self.find_swarm_for_card(&card_id).await.ok_or_else(|| {
                        RpcError::new(
                            error_codes::NOT_FOUND,
                            format!("card '{card_id}' not found in any local swarm"),
                        )
                    })?,
                };
                if !sender_allowed_projects.is_empty() {
                    let swarm_proj = self.swarm_project_for(&resolved_swarm).await;
                    if !owner_cert_allows_project(
                        sender_allowed_projects,
                        swarm_proj.as_ref().map(ProjectSlug::as_str),
                    ) {
                        return Err(RpcError::new(
                            error_codes::SECURITY_DENIED,
                            format!(
                                "project-scoped owner_device certificate is not authorized for swarm '{}'",
                                resolved_swarm
                            ),
                        ));
                    }
                }
                (
                    "card.respond",
                    build_card_respond_intent_params(
                        &resolved_swarm,
                        &card_id,
                        &action,
                        body.as_deref(),
                        &selected_choices,
                    ),
                )
            }
            PendingIntentKind::BoardPost {
                swarm_id,
                mentions,
                body,
                urgent,
            } => {
                if !sender_allowed_projects.is_empty() {
                    let swarm_proj = self.swarm_project_for(&swarm_id).await;
                    if !owner_cert_allows_project(
                        sender_allowed_projects,
                        swarm_proj.as_ref().map(ProjectSlug::as_str),
                    ) {
                        return Err(RpcError::new(
                            error_codes::SECURITY_DENIED,
                            format!(
                                "project-scoped owner_device certificate is not authorized for swarm '{}'",
                                swarm_id
                            ),
                        ));
                    }
                }
                (
                    "board.post",
                    build_board_post_intent_params(&swarm_id, &mentions, &body, urgent),
                )
            }
            PendingIntentKind::AgentSend {
                target_agent_path,
                idempotency_key: _,
                body,
                attachment_caps,
            } => {
                self.resolve_agent_send_rpc(
                    &target_agent_path,
                    intent.project.as_ref(),
                    sender_allowed_projects,
                    &body,
                    &attachment_caps,
                )
                .await?
            }
        };

        let resp = self
            .handle_request(RpcRequest::new(
                RpcId::String(format!("offline-intent:{}", intent.intent_id)),
                method,
                params,
            ))
            .await;
        match resp.outcome {
            RpcOutcome::Ok(_) => Ok(()),
            RpcOutcome::Err(err) => Err(err),
        }
    }

    /// Resolve a `PendingIntentKind::AgentSend` `target_agent_path` against the local daemon's
    /// unified `ScopeStore` / `AgentTree` projection (`collect_all_agents`), returning the target
    /// local RPC `(method, params)` fail-closed if the agent path is not hosted locally or falls
    /// outside a project-scoped `OwnerDevice` certificate's `allowed_projects` (`SEC-07`, `SEC-11`).
    async fn resolve_agent_send_rpc(
        &self,
        target_agent_path: &str,
        project_hint: Option<&ProjectSlug>,
        sender_allowed_projects: &[ProjectSlug],
        body: &str,
        attachment_caps: &[String],
    ) -> Result<(&'static str, Value), RpcError> {
        let normalized = target_agent_path
            .trim()
            .replace('\\', "/")
            .trim_matches('/')
            .to_owned();
        if normalized.is_empty() || normalized.split('/').any(|s| s == "..") {
            return Err(RpcError::new(
                RpcError::INVALID_PARAMS,
                format!("invalid target_agent_path '{target_agent_path}'"),
            ));
        }

        let effective_body = if attachment_caps.is_empty() {
            body.to_owned()
        } else {
            format!("{body}\n\n[attachments: {}]", attachment_caps.join(", "))
        };

        if normalized.eq_ignore_ascii_case("user-agent") || normalized.eq_ignore_ascii_case("cos") {
            if !owner_cert_allows_project(sender_allowed_projects, None) {
                return Err(RpcError::new(
                    error_codes::SECURITY_DENIED,
                    "project-scoped owner_device certificate cannot send to global user-agent",
                ));
            }
            return Ok((
                "user_agent.prompt",
                json!({ "prompt": effective_body, "wait": false }),
            ));
        }

        let agents = self.collect_all_agents().await?;

        // 1. Exact `agent_id` or `session_id` match (covers `cos/<slug>`, `<swarm>/<member>`, solo).
        let mut matched = agents
            .iter()
            .find(|a| a.agent_id == normalized || a.session_id.as_str() == normalized);

        // 2. Two-segment `<project_or_swarm>/<member_name>` match.
        let segments: Vec<&str> = normalized.split('/').filter(|s| !s.is_empty()).collect();
        if matched.is_none() && segments.len() == 2 {
            let (scope_seg, name_seg) = (segments[0], segments[1]);
            matched = agents.iter().find(|a| {
                a.name == name_seg
                    && (a.project.as_ref().map(ProjectSlug::as_str) == Some(scope_seg)
                        || a.swarm_id.as_ref().map(SwarmId::as_str) == Some(scope_seg))
            });
        }

        // 3. Single-segment `<project_slug>` or `<member_name>` match (project CoS -> coordinator -> unique project agent).
        if matched.is_none() && segments.len() == 1 {
            let seg = segments[0];
            let cos_id = format!("cos/{seg}");
            matched = agents
                .iter()
                .find(|a| a.agent_id == cos_id)
                .or_else(|| {
                    agents.iter().find(|a| {
                        a.project.as_ref().map(ProjectSlug::as_str) == Some(seg)
                            && a.name == "coordinator"
                    })
                })
                .or_else(|| {
                    project_hint.and_then(|proj| {
                        agents
                            .iter()
                            .find(|a| a.project.as_ref() == Some(proj) && a.name == seg)
                    })
                });
        }

        let Some(agent) = matched else {
            return Err(RpcError::new(
                error_codes::NOT_FOUND,
                format!("target agent path '{target_agent_path}' not found in local AgentTree"),
            ));
        };

        // Fail-closed project scope enforcement against ground-truth daemon project ownership
        // (`SEC-07`, `SEC-11`, `PR-08`): never allow a project-scoped `OwnerDevice` to escape
        // `allowed_projects` to another project, a `Sealed` project, or Global CoS.
        if !sender_allowed_projects.is_empty() {
            if self.is_user_agent_session(&agent.session_id).await {
                return Err(RpcError::new(
                    error_codes::SECURITY_DENIED,
                    format!(
                        "project-scoped owner_device certificate cannot send to global agent '{target_agent_path}'"
                    ),
                ));
            }
            let target_project = agent.project.as_ref().map(ProjectSlug::as_str);
            if !owner_cert_allows_project(sender_allowed_projects, target_project) {
                return Err(RpcError::new(
                    error_codes::SECURITY_DENIED,
                    format!(
                        "project-scoped owner_device certificate is not authorized for target agent '{target_agent_path}'"
                    ),
                ));
            }
        }

        Ok((
            "session.prompt",
            json!({ "session_id": agent.session_id, "text": effective_body, "wait": false }),
        ))
    }

    async fn find_swarm_for_card(&self, card_id: &str) -> Option<SwarmId> {
        let now_ms = self.clock().now_ms();
        let entries: Vec<_> = self
            .swarms_map()
            .lock()
            .await
            .iter()
            .map(|(k, v)| (k.clone(), Arc::clone(v)))
            .collect();
        for (sw_id, swarm_arc) in entries {
            let swarm = swarm_arc.lock().await;
            if swarm.project_card(card_id, now_ms).is_some() {
                return Some(sw_id);
            }
        }
        None
    }

    /// Best-effort hook called when a pending `Ask` approval is enqueued: posts a compact
    /// `SyncWakeup { reason: ApprovalPending, approval_hint: Some(...) }` note to every paired
    /// `OwnerDevice` peer's `/v2` mailbox if Rendezvous service is configured and enabled.
    pub(crate) fn notify_rendezvous_pending_approval(self: &Arc<Self>, rec: ApprovalRecord) {
        let enabled = {
            let guard = self
                .rendezvous_controller()
                .lock()
                .unwrap_or_else(|p| p.into_inner());
            guard.config.as_ref().is_some_and(|c| c.enabled)
        };
        if !enabled {
            return;
        }
        let state = Arc::clone(self);
        tokio::spawn(async move {
            if let Err(err) = state.send_pending_approval_wakeups(&rec).await {
                debug!("rendezvous /v2 approval wakeup deferred: {err}");
            }
        });
    }

    async fn send_pending_approval_wakeups(&self, rec: &ApprovalRecord) -> Result<(), String> {
        let (_cfg, mesh_key, client, ca_pubkey) = self.active_rendezvous_runtime().await?;
        let local_key = self
            .load_or_generate_bus_identity_key()
            .await
            .map_err(|e| e.message)?;
        let local_peer_id = local_key.peer_id();
        let peer_store = self
            .load_persisted_peer_store()
            .await
            .map_err(|e| e.to_string())?
            .ok_or_else(|| "mesh PeerStore is not initialized".to_owned())?;

        let now_ms = self.clock().now_ms().max(1);
        let ttl_ms = DEFAULT_WAKEUP_NOTE_TTL_MS.min(MAX_OFFLINE_NOTE_TTL_MS);
        let metrics = self.rendezvous_metrics();

        for (peer_id, peer_rec) in peer_store.peers() {
            if *peer_id == local_peer_id
                || peer_rec.trust_tier != NodeTrustTier::OwnerDevice
                || peer_store.is_peer_revoked(peer_id)
                || peer_store.is_cert_revoked(&peer_rec.cert.claims.cert_id)
            {
                continue;
            }
            let note = OfflineNote {
                version: RENDEZVOUS_V2_VERSION,
                note_id: self.rng().next_id("wakeup"),
                sender_peer: local_peer_id.clone(),
                recipient_peer: peer_id.clone(),
                created_at_ms: now_ms,
                expires_at_ms: now_ms.saturating_add(ttl_ms),
                payload: OfflineNotePayload::SyncWakeup(SyncWakeupNote {
                    reason: SyncWakeupReason::ApprovalPending,
                    swarm_id: Some(rec.request.swarm_id.clone()),
                    project: Some(rec.request.project.clone()),
                    cursor_hint: None,
                    approval_hint: Some(ApprovalWakeupHint {
                        approval_id: rec.approval_id.clone(),
                        dispatch_id: rec.request.dispatch_id.clone(),
                        payload_sha256_hex: rec.payload_sha256_hex.clone(),
                        target_peer_id: local_peer_id.clone(),
                        requester_label: rec.requester_label.clone(),
                        op_summary: rec.op_summary.clone(),
                        expires_at_ms: rec.expires_at_ms,
                    }),
                }),
                signature_hex: String::new(),
            };
            let signed = sign_offline_note(note, &local_key).map_err(|e| e.to_string())?;
            let nonce = ChaCha20Poly1305Cipher::try_generate_nonce().map_err(|e| e.to_string())?;
            let sealed = seal_offline_note(&mesh_key, &ca_pubkey, &signed, ttl_ms, nonce)
                .map_err(|e| e.to_string())?;
            if let Err(err) = client.leave_offline_note(&sealed).await {
                warn!("failed posting approval wakeup to '{}': {err}", peer_id);
            } else {
                metrics.wakeups_sent.fetch_add(1, Ordering::SeqCst);
            }
        }
        Ok(())
    }

    fn rendezvous_metrics(&self) -> Arc<RendezvousMetrics> {
        Arc::clone(
            &self
                .rendezvous_controller()
                .lock()
                .unwrap_or_else(|p| p.into_inner())
                .metrics,
        )
    }

    fn snapshot_rendezvous_status(&self) -> RendezvousServiceStatus {
        let guard = self
            .rendezvous_controller()
            .lock()
            .unwrap_or_else(|p| p.into_inner());
        let running = guard.task.as_ref().is_some_and(|h| !h.is_finished());
        let last_pub = guard.metrics.last_contact_publish_ms.load(Ordering::SeqCst);
        RendezvousServiceStatus {
            configured: guard.config.is_some(),
            enabled: guard.config.as_ref().is_some_and(|c| c.enabled),
            running,
            url_origin_redacted: guard
                .config
                .as_ref()
                .map(|c| redact_rendezvous_url_origin(&c.url)),
            last_contact_publish_ms: (last_pub > 0).then_some(last_pub),
            last_note_seq: guard.metrics.last_note_seq.load(Ordering::SeqCst),
            contacts_published: guard.metrics.contacts_published.load(Ordering::SeqCst),
            contacts_resolved: guard.metrics.contacts_resolved.load(Ordering::SeqCst),
            notes_applied: guard.metrics.notes_applied.load(Ordering::SeqCst),
            notes_rejected: guard.metrics.notes_rejected.load(Ordering::SeqCst),
            wakeups_sent: guard.metrics.wakeups_sent.load(Ordering::SeqCst),
            last_error_redacted: guard.metrics.last_error(),
        }
    }

    // -------------------------------------------------------------------------
    // LocalOnly RPC Handlers (`mesh.rendezvous.{configure,status,resolve_contact,drain_notes}`)
    // -------------------------------------------------------------------------

    pub(crate) async fn rpc_mesh_rendezvous_configure(
        self: &Arc<Self>,
        params: Value,
    ) -> Result<Value, RpcError> {
        let params: RendezvousConfigureParams = parse_params(params)?;
        let existing = self.load_rendezvous_config().await.map_err(map_core_err)?;

        let raw_url = params
            .url
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToOwned::to_owned)
            .or_else(|| existing.as_ref().map(|c| c.url.clone()))
            .ok_or_else(|| {
                RpcError::new(
                    RpcError::INVALID_PARAMS,
                    "mesh.rendezvous.configure requires 'url'",
                )
            })?;
        validate_http_relay_url(&raw_url).map_err(|e| {
            RpcError::new(
                RpcError::INVALID_PARAMS,
                format!("invalid rendezvous url: {e}"),
            )
        })?;
        let url = epsilon_bus::normalize_rendezvous_v2_url(&raw_url).map_err(|e| {
            RpcError::new(
                RpcError::INVALID_PARAMS,
                format!("invalid rendezvous url: {e}"),
            )
        })?;

        let key_file = if let Some(ref key_hex) = params.key_hex {
            let trimmed = key_hex.trim();
            MeshRendezvousKey::from_hex(trimmed).map_err(|e| {
                RpcError::new(
                    RpcError::INVALID_PARAMS,
                    format!("invalid rendezvous key_hex: {e}"),
                )
            })?;
            let target_path = params
                .key_file
                .as_deref()
                .map(PathBuf::from)
                .unwrap_or_else(|| self.rendezvous_default_key_path());
            let dir = target_path
                .parent()
                .map(Path::to_path_buf)
                .unwrap_or_else(|| self.mesh_dir());
            let target_write = target_path.clone();
            let key_copy = ZeroizingString(trimmed.to_owned());
            tokio::task::spawn_blocking(move || {
                write_private_key_atomic(&dir, &target_write, &key_copy.0)
            })
            .await
            .map_err(|e| {
                RpcError::new(RpcError::INTERNAL_ERROR, format!("key write panicked: {e}"))
            })?
            .map_err(map_core_err)?;
            target_path.to_string_lossy().into_owned()
        } else if let Some(ref kf) = params.key_file {
            let p = PathBuf::from(kf);
            let p_check = p.clone();
            tokio::task::spawn_blocking(move || read_private_key_file(&p_check))
                .await
                .map_err(|e| {
                    RpcError::new(RpcError::INTERNAL_ERROR, format!("key read panicked: {e}"))
                })?
                .map_err(map_core_err)?;
            kf.clone()
        } else if let Some(ref prev) = existing {
            prev.key_file.clone()
        } else {
            return Err(RpcError::new(
                RpcError::INVALID_PARAMS,
                "mesh.rendezvous.configure requires 'key_hex' or 'key_file'",
            ));
        };

        let contact_ttl_ms = params
            .contact_ttl_ms
            .or_else(|| existing.as_ref().map(|c| c.contact_ttl_ms))
            .unwrap_or(DEFAULT_CONTACT_CARD_TTL_MS);
        if contact_ttl_ms == 0 || contact_ttl_ms > MAX_CONTACT_CARD_TTL_MS {
            return Err(RpcError::new(
                RpcError::INVALID_PARAMS,
                format!("contact_ttl_ms must be 1..={MAX_CONTACT_CARD_TTL_MS}"),
            ));
        }

        let cfg = RendezvousServiceConfig {
            enabled: params.enabled,
            url,
            key_file,
            keepalive_interval_ms: params
                .keepalive_interval_ms
                .or_else(|| existing.as_ref().map(|c| c.keepalive_interval_ms))
                .unwrap_or(DEFAULT_CONTACT_KEEPALIVE_INTERVAL_MS),
            poll_interval_ms: params
                .poll_interval_ms
                .or_else(|| existing.as_ref().map(|c| c.poll_interval_ms))
                .unwrap_or(DEFAULT_OFFLINE_NOTE_POLL_INTERVAL_MS),
            contact_ttl_ms,
        };
        self.save_rendezvous_config(&cfg)
            .await
            .map_err(map_core_err)?;

        {
            let mut guard = self
                .rendezvous_controller()
                .lock()
                .unwrap_or_else(|p| p.into_inner());
            guard.config = Some(cfg.clone());
        }

        if cfg.enabled {
            self.spawn_rendezvous_supervisor();
            if self.iroh_transport().await.is_some()
                && let Err(err) = self.publish_local_contact_card().await
            {
                debug!("initial contact card publish after configure deferred: {err}");
            }
        } else {
            self.shutdown_rendezvous_service().await;
        }

        serde_json::to_value(self.snapshot_rendezvous_status())
            .map_err(|e| RpcError::new(RpcError::INTERNAL_ERROR, e.to_string()))
    }

    pub(crate) async fn rpc_mesh_rendezvous_status(
        &self,
        params: Value,
    ) -> Result<Value, RpcError> {
        let _: EmptyRendezvousParams = parse_optional_params(params)?;
        serde_json::to_value(self.snapshot_rendezvous_status())
            .map_err(|e| RpcError::new(RpcError::INTERNAL_ERROR, e.to_string()))
    }

    pub(crate) async fn rpc_mesh_rendezvous_resolve_contact(
        self: &Arc<Self>,
        params: Value,
    ) -> Result<Value, RpcError> {
        let params: ResolveContactParams = parse_params(params)?;
        let card = self
            .resolve_peer_contact_card(&params.peer_id)
            .await
            .map_err(|msg| RpcError::new(error_codes::INVALID_STATE, msg))?;
        Ok(json!({
            "found": card.is_some(),
            "contact_card": card,
        }))
    }

    pub(crate) async fn rpc_mesh_rendezvous_drain_notes(
        self: &Arc<Self>,
        params: Value,
    ) -> Result<Value, RpcError> {
        let _: EmptyRendezvousParams = parse_optional_params(params)?;
        let report = self
            .drain_offline_notes()
            .await
            .map_err(|msg| RpcError::new(error_codes::INVALID_STATE, msg))?;
        serde_json::to_value(report)
            .map_err(|e| RpcError::new(RpcError::INTERNAL_ERROR, e.to_string()))
    }
}

fn build_card_respond_intent_params(
    swarm_id: &SwarmId,
    card_id: &str,
    action: &str,
    body: Option<&str>,
    selected_choices: &[String],
) -> Value {
    json!({
        "swarm_id": swarm_id,
        "card_id": card_id,
        "from": "user",
        "action": action,
        "text": body,
        "selected_choices": selected_choices,
    })
}

fn build_board_post_intent_params(
    swarm_id: &SwarmId,
    mentions: &[String],
    body: &str,
    urgent: bool,
) -> Value {
    let to = if mentions.is_empty() {
        Value::Null
    } else {
        json!(mentions)
    };
    json!({
        "swarm_id": swarm_id,
        "from": "user",
        "body": body,
        "to": to,
        "urgent": urgent,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_note(note_id: &str, created_at_ms: u64, expires_at_ms: u64) -> OfflineNote {
        let sender = PeerId::from("a".repeat(64));
        let recipient = PeerId::from("b".repeat(64));
        OfflineNote {
            version: RENDEZVOUS_V2_VERSION,
            note_id: note_id.to_owned(),
            sender_peer: sender,
            recipient_peer: recipient,
            created_at_ms,
            expires_at_ms,
            payload: OfflineNotePayload::SyncWakeup(SyncWakeupNote {
                reason: SyncWakeupReason::BoardSync,
                swarm_id: None,
                project: None,
                cursor_hint: None,
                approval_hint: None,
            }),
            signature_hex: "0".repeat(128),
        }
    }

    #[test]
    fn rendezvous_cursor_never_fifo_evicts_unexpired_note_after_1200_notes() {
        let now_ms = 1_700_000_000_000u64;
        let ttl_ms = MAX_OFFLINE_NOTE_TTL_MS;
        let mut cursor = RendezvousCursorFile::default();

        // Record note #1 with full 7-day TTL, followed by 1,200 more unexpired notes (> old 1024 FIFO cap).
        let note_1 = sample_note("note-0001", now_ms, now_ms + ttl_ms);
        let retain_1 = validate_offline_note_freshness(&note_1, now_ms).expect("note 1 valid");
        assert!(
            cursor
                .try_record_note_id(note_1.note_id.clone(), retain_1, now_ms)
                .expect("record note 1")
        );

        for i in 2..=1_201 {
            let t = now_ms + i;
            let note = sample_note(&format!("note-{i:04}"), t, t + ttl_ms);
            let retain = validate_offline_note_freshness(&note, t).expect("note valid");
            assert!(
                cursor
                    .try_record_note_id(note.note_id, retain, t)
                    .expect("record unexpired note")
            );
        }

        // Note #1 MUST still be tracked and replaying it MUST be rejected as duplicate!
        assert_eq!(cursor.processed_notes.len(), 1_201);
        assert!(
            cursor.contains_note_id("note-0001"),
            "note #1 must never be FIFO-evicted while unexpired"
        );
        let replay_now = now_ms + 4 * 60 * 1000; // 4 minutes later, well inside 7-day TTL
        let replay_retain =
            validate_offline_note_freshness(&note_1, replay_now).expect("note 1 still unexpired");
        assert!(
            !cursor
                .try_record_note_id(note_1.note_id.clone(), replay_retain, replay_now)
                .expect("duplicate check"),
            "replaying unexpired note #1 must return duplicate (false)"
        );
    }

    #[test]
    fn rendezvous_cursor_prunes_only_after_expiry_plus_skew_and_rejects_expired_replay() {
        let base_ms = 1_700_000_000_000u64;
        let short_ttl = 60_000u64;
        let long_ttl = MAX_OFFLINE_NOTE_TTL_MS;
        let mut cursor = RendezvousCursorFile::default();

        let note_short = sample_note("note-short", base_ms, base_ms + short_ttl);
        let note_long = sample_note("note-long", base_ms, base_ms + long_ttl);

        let retain_short =
            validate_offline_note_freshness(&note_short, base_ms).expect("short note valid");
        let retain_long =
            validate_offline_note_freshness(&note_long, base_ms).expect("long note valid");

        assert!(
            cursor
                .try_record_note_id(note_short.note_id.clone(), retain_short, base_ms)
                .expect("record short")
        );
        assert!(
            cursor
                .try_record_note_id(note_long.note_id.clone(), retain_long, base_ms)
                .expect("record long")
        );

        // At exact expiry (`base_ms + short_ttl`), replay is already rejected fail-closed by
        // freshness check, while the retention entry remains until expiry + clock-skew bound.
        let at_expiry = base_ms + short_ttl;
        assert!(
            validate_offline_note_freshness(&note_short, at_expiry).is_err(),
            "expired note must be rejected fail-closed at exact expiry"
        );
        assert_eq!(cursor.prune_expired_note_ids(at_expiry), 0);
        assert!(cursor.contains_note_id("note-short"));

        // Once clock advances past `expires_at_ms + MAX_CONTACT_CLOCK_SKEW_MS`, expired entry
        // IS pruned while unexpired `note-long` remains protected.
        let past_skew = at_expiry + MAX_CONTACT_CLOCK_SKEW_MS;
        assert_eq!(cursor.prune_expired_note_ids(past_skew), 1);
        assert!(!cursor.contains_note_id("note-short"));
        assert!(cursor.contains_note_id("note-long"));

        // Replaying expired `note-short` after pruning is STILL rejected fail-closed by expiry check.
        assert!(
            validate_offline_note_freshness(&note_short, past_skew).is_err(),
            "replaying pruned expired note must still fail closed on expiry check"
        );
    }

    #[test]
    fn rendezvous_cursor_freshness_rejects_future_clock_skew_and_oversized_ttl() {
        let now_ms = 1_700_000_000_000u64;

        // Forward clock skew beyond MAX_CONTACT_CLOCK_SKEW_MS must fail closed (prevents pinning memory).
        let far_future = sample_note(
            "note-future",
            now_ms + MAX_CONTACT_CLOCK_SKEW_MS + 1,
            now_ms + MAX_CONTACT_CLOCK_SKEW_MS + 60_001,
        );
        assert!(validate_offline_note_freshness(&far_future, now_ms).is_err());

        // TTL exceeding MAX_OFFLINE_NOTE_TTL_MS must fail closed.
        let oversized_ttl = sample_note(
            "note-huge-ttl",
            now_ms,
            now_ms + MAX_OFFLINE_NOTE_TTL_MS + 1,
        );
        assert!(validate_offline_note_freshness(&oversized_ttl, now_ms).is_err());

        // Exact boundary within clock skew succeeds.
        let within_skew = sample_note(
            "note-within-skew",
            now_ms + MAX_CONTACT_CLOCK_SKEW_MS,
            now_ms + MAX_CONTACT_CLOCK_SKEW_MS + 10_000,
        );
        assert!(validate_offline_note_freshness(&within_skew, now_ms).is_ok());
    }

    #[test]
    fn rendezvous_cursor_persists_across_restart_and_migrates_legacy_format() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let dir = tmp.path().join("mesh");
        let path = dir.join(RENDEZVOUS_CURSOR_FILENAME);
        let now_ms = 1_700_000_000_000u64;
        let ttl_ms = MAX_OFFLINE_NOTE_TTL_MS;

        // 1. Persist 1,200 unexpired notes atomically and reload across simulated restart.
        let mut cursor = RendezvousCursorFile {
            last_seq: 1_200,
            ..RendezvousCursorFile::default()
        };
        for i in 1..=1_200 {
            let note = sample_note(&format!("persisted-{i:04}"), now_ms, now_ms + ttl_ms);
            let retain = validate_offline_note_freshness(&note, now_ms).expect("valid");
            cursor
                .try_record_note_id(note.note_id, retain, now_ms)
                .expect("record");
        }
        write_private_json_atomic(&dir, &path, &cursor).expect("write cursor");
        let reloaded: RendezvousCursorFile =
            read_private_json(&dir, &path, MAX_RENDEZVOUS_CURSOR_JSON_BYTES)
                .expect("read cursor")
                .expect("cursor exists");
        assert_eq!(reloaded.last_seq, 1_200);
        assert_eq!(reloaded.processed_notes.len(), 1_200);
        assert!(reloaded.contains_note_id("persisted-0001"));
        assert!(reloaded.contains_note_id("persisted-1200"));

        // 2. Verify backward-compatible migration of legacy `processed_note_ids` JSON on disk.
        let legacy_json = serde_json::json!({
            "last_seq": 42,
            "processed_note_ids": ["legacy-note-1", "legacy-note-2"],
            "contact_epochs": {}
        });
        write_private_json_atomic(&dir, &path, &legacy_json).expect("write legacy cursor");
        let mut migrated: RendezvousCursorFile =
            read_private_json(&dir, &path, MAX_RENDEZVOUS_CURSOR_JSON_BYTES)
                .expect("read legacy cursor")
                .expect("legacy cursor exists");
        assert!(migrated.contains_note_id("legacy-note-1"));
        assert!(migrated.migrate_legacy_note_ids(now_ms));
        assert!(migrated.processed_note_ids.is_empty());
        assert!(migrated.contains_note_id("legacy-note-1"));
        assert!(migrated.contains_note_id("legacy-note-2"));

        // Re-serializing migrated cursor omits empty `processed_note_ids`.
        let serialized = serde_json::to_string(&migrated).expect("serialize migrated");
        assert!(!serialized.contains("processed_note_ids"));
    }

    #[test]
    fn rendezvous_cursor_hard_cap_fails_closed_without_evicting_unexpired_entries() {
        let now_ms = 1_700_000_000_000u64;
        let ttl_ms = 300_000u64;
        let retain_ms = now_ms + ttl_ms + MAX_CONTACT_CLOCK_SKEW_MS;
        let mut cursor = RendezvousCursorFile::default();

        // Fill table exactly to MAX_PROCESSED_NOTE_IDS active unexpired entries.
        for i in 0..MAX_PROCESSED_NOTE_IDS {
            assert!(
                cursor
                    .try_record_note_id(format!("cap-note-{i:05}"), retain_ms, now_ms)
                    .expect("within cap")
            );
        }
        assert_eq!(cursor.processed_notes.len(), MAX_PROCESSED_NOTE_IDS);

        // One more distinct unexpired note MUST fail closed (Err) and MUST NOT evict cap-note-00000!
        let overflow = cursor.try_record_note_id("cap-overflow-note".to_owned(), retain_ms, now_ms);
        assert!(
            overflow.is_err(),
            "reaching hard safety cap of unexpired notes must fail closed"
        );
        assert_eq!(cursor.processed_notes.len(), MAX_PROCESSED_NOTE_IDS);
        assert!(
            cursor.contains_note_id("cap-note-00000"),
            "note #0 must NOT be evicted when hard cap is hit"
        );
        assert!(!cursor.contains_note_id("cap-overflow-note"));

        // Replaying an already-recorded note at cap still returns Ok(false) (duplicate).
        assert!(
            !cursor
                .try_record_note_id("cap-note-00000".to_owned(), retain_ms, now_ms)
                .expect("existing duplicate check")
        );

        // Once time advances past `retain_ms`, pruning frees space and new notes succeed again.
        let after_expiry = retain_ms;
        let next_retain = after_expiry + ttl_ms + MAX_CONTACT_CLOCK_SKEW_MS;
        assert!(
            cursor
                .try_record_note_id("post-expiry-note".to_owned(), next_retain, after_expiry)
                .expect("succeeds after pruning expired entries")
        );
        assert_eq!(cursor.processed_notes.len(), 1);
        assert!(cursor.contains_note_id("post-expiry-note"));
    }

    #[test]
    fn pending_intent_rpc_builders_forward_selected_choices_and_urgent() {
        let swarm_id = SwarmId::from("swarm-1");
        let card_params = build_card_respond_intent_params(
            &swarm_id,
            "card-q1",
            "reply",
            Some("comment"),
            &["opt_a".to_owned(), "opt_b".to_owned()],
        );
        assert_eq!(card_params["swarm_id"], json!("swarm-1"));
        assert_eq!(card_params["card_id"], json!("card-q1"));
        assert_eq!(card_params["from"], json!("user"));
        assert_eq!(card_params["action"], json!("reply"));
        assert_eq!(card_params["text"], json!("comment"));
        assert_eq!(card_params["selected_choices"], json!(["opt_a", "opt_b"]));

        let choice_only = build_card_respond_intent_params(
            &swarm_id,
            "card-q2",
            "reply",
            None,
            &["opt_a".to_owned()],
        );
        assert!(choice_only["text"].is_null());
        assert_eq!(choice_only["selected_choices"], json!(["opt_a"]));

        let urgent_board = build_board_post_intent_params(
            &swarm_id,
            &["coordinator".to_owned()],
            "urgent update",
            true,
        );
        assert_eq!(urgent_board["swarm_id"], json!("swarm-1"));
        assert_eq!(urgent_board["from"], json!("user"));
        assert_eq!(urgent_board["body"], json!("urgent update"));
        assert_eq!(urgent_board["to"], json!(["coordinator"]));
        assert_eq!(urgent_board["urgent"], json!(true));

        let normal_board = build_board_post_intent_params(&swarm_id, &[], "regular update", false);
        assert!(normal_board["to"].is_null());
        assert_eq!(normal_board["urgent"], json!(false));
    }

    #[test]
    fn rendezvous_cursor_worst_case_escaped_128_byte_note_ids_round_trip_within_read_cap() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let dir = tmp.path().join("mesh");
        let path = dir.join(RENDEZVOUS_CURSOR_FILENAME);
        let now_ms = 1_700_000_000_000u64;
        let retain_ms = now_ms + MAX_OFFLINE_NOTE_TTL_MS + MAX_CONTACT_CLOCK_SKEW_MS;

        let mut cursor = RendezvousCursorFile {
            last_seq: MAX_PROCESSED_NOTE_IDS as u64,
            ..RendezvousCursorFile::default()
        };
        // Fill to 100% hard cap with worst-case 128-byte `"`-filled note_ids (each `"` escapes to `\"` in JSON).
        let quote_pad = "\"".repeat(123);
        for i in 0..MAX_PROCESSED_NOTE_IDS {
            let note_id = format!("{i:05}{quote_pad}");
            assert_eq!(note_id.len(), 128);
            assert!(
                cursor
                    .try_record_note_id(note_id, retain_ms, now_ms)
                    .expect("record worst-case 128-byte note_id")
            );
        }
        assert_eq!(cursor.processed_notes.len(), MAX_PROCESSED_NOTE_IDS);

        write_rendezvous_cursor_atomic(&dir, &path, &cursor)
            .expect("write full worst-case cursor within byte cap");
        let file_len = fs::metadata(&path).expect("stat cursor file").len();
        assert!(
            file_len <= MAX_RENDEZVOUS_CURSOR_JSON_BYTES,
            "worst-case full cursor ({file_len} bytes) must fit inside MAX_RENDEZVOUS_CURSOR_JSON_BYTES ({MAX_RENDEZVOUS_CURSOR_JSON_BYTES})"
        );

        let reloaded: RendezvousCursorFile =
            read_private_json(&dir, &path, MAX_RENDEZVOUS_CURSOR_JSON_BYTES)
                .expect("reload full worst-case cursor")
                .expect("cursor file exists");
        assert_eq!(reloaded.processed_notes.len(), MAX_PROCESSED_NOTE_IDS);
        assert!(reloaded.contains_note_id(&format!("00000{quote_pad}")));
        assert!(
            reloaded.contains_note_id(&format!("{:05}{quote_pad}", MAX_PROCESSED_NOTE_IDS - 1))
        );
    }
}
