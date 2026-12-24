//! Un-hijackable SPAKE2 Web Pairing (`WIRE_TAG_PAIR_SPAKE2 = 0x02`) over Loopback WS and Blind
//! WSS Relay (`PR-08`, ADR 0027).
//!
//! Security invariants:
//! 1. Closed by default (`CloseCode::Policy (1008)`, zero bytes emitted) whenever no owner-initiated
//!    web pairing session is active.
//! 2. Incoming `0x02` frames whose `slot_id` does NOT match an active session are dropped with
//!    `1008` (zero bytes) WITHOUT incrementing the active session's 3-attempt PAKE counter.
//! 3. Uses pure Ristretto255 `epsilon_crypto::Spake2Host` / `Spake2Joiner`, verifies browser's
//!    `PairIdentityProof`, binds BOTH verified HTTP `Origin` (`browser_origin`) AND 6-digit SAS,
//!    and mints `SignedNodeCert` + persists `PeerRecord.bound_origin` ONLY after explicit local
//!    owner confirmation via `mesh.pair.confirm`.

use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::Duration;

use epsilon_crypto::{
    CHACHA20_POLY1305_NONCE_LEN, ChaCha20Poly1305Cipher, Ed25519KeyPair, EnvelopeCipher,
    PairConfirmFrame, PairIdentityProof, PairRole, Spake2Host, Spake2Joiner, WIRE_TAG_PAIR_SPAKE2,
    X25519KeyPair, Zeroizing, decode_base64, derive_pair_sas, encode_base64, format_sas_display,
    open_pair_confirm_frame, seal_pair_confirm_frame_with_nonce, validate_slot_id,
    verify_sas_code_ct,
};
use epsilon_proto::{
    NodeTrustTier, PeerId, ProjectSlug, RpcError, SignedNodeCert, is_strict_lower_hex,
    validate_pair_node_label,
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use tokio::sync::oneshot;
use tracing::debug;

use crate::mesh_rpc::derive_daemon_relay_slot_id;
use crate::noise_tunnel::{BinaryFrameTransport, TunnelTransportError};
use crate::state::DaemonState;

/// Maximum failed SPAKE2 attempts before an active web pairing session is permanently burned.
pub const MAX_WEB_PAIR_ATTEMPTS: u8 = 3;

/// Hard read deadline for Frame 3 (`WebPairClientConfirm`) after sending `WebPairHostHello`.
const WEB_PAIR_CONFIRM_READ_TIMEOUT: Duration = Duration::from_secs(10);

/// Maximum byte size of a single `0x02` SPAKE2 pairing frame.
pub const MAX_WEB_PAIR_FRAME_BYTES: usize = 8192;

const WEB_PAIR_BUNDLE_AAD_DOMAIN: &[u8] = b"eps-web-pair-bundle-v1\0";

/// Public status lifecycle for a web pairing session.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WebPairState {
    WaitingForJoiner,
    AwaitingOwnerConfirm,
    Completed,
    Burned,
    Cancelled,
    Expired,
}

/// Redacted status view surfaced on `mesh.pair.status`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WebPairStatus {
    pub mode: String,
    pub session_id: String,
    pub slot_id: String,
    pub state: WebPairState,
    pub trust_tier: NodeTrustTier,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub browser_origin: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sas_code: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sas_display: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub joiner_peer_id: Option<PeerId>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub joiner_label: Option<String>,
    pub failed_attempts: u8,
    pub remaining_attempts: u8,
    pub created_at_ms: u64,
    pub expires_at_ms: u64,
}

/// Frame 1 (Browser -> Daemon): `[0x02 || JSON(WebPairClientHello)]`.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WebPairClientHello {
    pub slot_id: String,
    pub p_b_b64: String,
}

/// Frame 2 (Daemon -> Browser): `[0x02 || JSON(WebPairHostHello)]`.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WebPairHostHello {
    pub p_a_b64: String,
    pub host_confirm: PairConfirmFrame,
}

/// Frame 3 (Browser -> Daemon): `[0x02 || JSON(WebPairClientConfirm)]`.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WebPairClientConfirm {
    pub joiner_confirm: PairConfirmFrame,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub label: Option<String>,
}

/// Plaintext certificate bundle encrypted under the SPAKE2 `session_key` and delivered to the
/// browser ONLY after local owner confirmation (`mesh.pair.confirm`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WebPairIssuedBundle {
    pub issued_cert: SignedNodeCert,
    pub host_peer_id: PeerId,
    pub host_label: String,
    pub host_cert: SignedNodeCert,
    pub mesh_ca_public_key_hex: String,
    pub tunnel_x25519_pubkey_hex: String,
    pub relay_slot_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub loopback_ws_port: Option<u16>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bound_origin: Option<String>,
}

/// Frame 4 (Daemon -> Browser): `[0x02 || JSON(WebPairCompletion)]`.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum WebPairCompletion {
    Approved {
        nonce_b64: String,
        ciphertext_b64: String,
    },
    Rejected {
        reason: String,
    },
}

struct PendingWebJoiner {
    joiner_peer_id: PeerId,
    joiner_x25519_pubkey_hex: String,
    joiner_label: Option<String>,
    browser_origin: Option<String>,
    sas_code: String,
    session_key: Zeroizing<[u8; 32]>,
    transcript_hash: [u8; 32],
    completion_tx: Option<oneshot::Sender<WebPairCompletion>>,
}

struct WebPairingSession {
    slot_id: String,
    host_peer_id: PeerId,
    spake2_host: Spake2Host,
    trust_tier: NodeTrustTier,
    can_enroll_ephemeral: bool,
    allowed_projects: Vec<ProjectSlug>,
    cert_ttl_ms: u64,
    label_override: Option<String>,
    created_at_ms: u64,
    expires_at_ms: u64,
    attempts_used: u8,
    failed_attempts: u8,
    attempt_in_flight: bool,
    state: WebPairState,
    pending: Option<PendingWebJoiner>,
}

impl WebPairingSession {
    fn status(&self) -> WebPairStatus {
        let remaining_attempts = MAX_WEB_PAIR_ATTEMPTS.saturating_sub(self.attempts_used);
        WebPairStatus {
            mode: "web".to_owned(),
            session_id: self.slot_id.clone(),
            slot_id: self.slot_id.clone(),
            state: self.state,
            trust_tier: self.trust_tier,
            browser_origin: self.pending.as_ref().and_then(|p| p.browser_origin.clone()),
            sas_code: self.pending.as_ref().map(|p| p.sas_code.clone()),
            sas_display: self
                .pending
                .as_ref()
                .map(|p| format_sas_display(&p.sas_code)),
            joiner_peer_id: self.pending.as_ref().map(|p| p.joiner_peer_id.clone()),
            joiner_label: self
                .label_override
                .clone()
                .or_else(|| self.pending.as_ref().and_then(|p| p.joiner_label.clone())),
            failed_attempts: self.failed_attempts,
            remaining_attempts,
            created_at_ms: self.created_at_ms,
            expires_at_ms: self.expires_at_ms,
        }
    }

    fn is_accepting_joiner(&self, now_ms: u64) -> bool {
        self.state == WebPairState::WaitingForJoiner && now_ms < self.expires_at_ms
    }

    fn is_active_for_upgrade(&self, now_ms: u64) -> bool {
        matches!(
            self.state,
            WebPairState::WaitingForJoiner | WebPairState::AwaitingOwnerConfirm
        ) && now_ms < self.expires_at_ms
    }
}

pub(crate) struct WebPairConfirmApproved {
    pub(crate) session_id: String,
    pub(crate) joiner_peer_id: PeerId,
    pub(crate) joiner_x25519_pubkey_hex: String,
    pub(crate) label: String,
    pub(crate) trust_tier: NodeTrustTier,
    pub(crate) can_enroll_ephemeral: bool,
    pub(crate) allowed_projects: Vec<ProjectSlug>,
    pub(crate) cert_ttl_ms: u64,
    pub(crate) browser_origin: Option<String>,
    pub(crate) session_key: Zeroizing<[u8; 32]>,
    pub(crate) transcript_hash: [u8; 32],
    pub(crate) completion_tx: Option<oneshot::Sender<WebPairCompletion>>,
}

pub(crate) enum WebPairConfirmOutcome {
    Approved(Box<WebPairConfirmApproved>),
    Rejected {
        status: Box<WebPairStatus>,
        completion_tx: Option<oneshot::Sender<WebPairCompletion>>,
        reason: String,
    },
}

/// Configuration for creating a new web SPAKE2 pairing session.
pub(crate) struct WebPairSessionConfig {
    pub(crate) slot_id: String,
    pub(crate) pin: Zeroizing<String>,
    pub(crate) scalar_entropy: [u8; 64],
    pub(crate) host_peer_id: PeerId,
    pub(crate) trust_tier: NodeTrustTier,
    pub(crate) can_enroll_ephemeral: bool,
    pub(crate) allowed_projects: Vec<ProjectSlug>,
    pub(crate) cert_ttl_ms: u64,
    pub(crate) label_override: Option<String>,
    pub(crate) ttl_ms: u64,
}

type BeginAttemptOutput = ([u8; 32], epsilon_crypto::Spake2DerivedKeys, PeerId, u64);

/// In-memory fail-closed manager for active web SPAKE2 pairing sessions.
#[derive(Default)]
pub(crate) struct WebPairingManager {
    sessions: BTreeMap<String, WebPairingSession>,
}

impl WebPairingManager {
    pub(crate) fn prune_expired(&mut self, now_ms: u64) {
        for session in self.sessions.values_mut() {
            if matches!(
                session.state,
                WebPairState::WaitingForJoiner | WebPairState::AwaitingOwnerConfirm
            ) && now_ms >= session.expires_at_ms
            {
                session.state = WebPairState::Expired;
                if let Some(pending) = session.pending.as_mut()
                    && let Some(tx) = pending.completion_tx.take()
                {
                    let _ = tx.send(WebPairCompletion::Rejected {
                        reason: "web pairing session expired".to_owned(),
                    });
                }
            }
        }
    }

    pub(crate) fn has_active_session(&mut self, now_ms: u64) -> bool {
        self.prune_expired(now_ms);
        self.sessions
            .values()
            .any(|s| s.is_active_for_upgrade(now_ms))
    }

    pub(crate) fn contains_session(&self, session_id: &str) -> bool {
        self.sessions.contains_key(session_id)
    }

    pub(crate) fn create_session(
        &mut self,
        cfg: WebPairSessionConfig,
        now_ms: u64,
    ) -> Result<WebPairStatus, String> {
        self.prune_expired(now_ms);
        validate_slot_id(&cfg.slot_id).map_err(|e| e.to_string())?;
        let (spake2_host, _p_a) =
            Spake2Host::start_with_entropy(&cfg.slot_id, cfg.pin.as_str(), cfg.scalar_entropy)
                .map_err(|e| e.to_string())?;
        let expires_at_ms = now_ms.saturating_add(cfg.ttl_ms);
        let session = WebPairingSession {
            slot_id: cfg.slot_id.clone(),
            host_peer_id: cfg.host_peer_id,
            spake2_host,
            trust_tier: cfg.trust_tier,
            can_enroll_ephemeral: cfg.can_enroll_ephemeral,
            allowed_projects: cfg.allowed_projects,
            cert_ttl_ms: cfg.cert_ttl_ms,
            label_override: cfg.label_override,
            created_at_ms: now_ms,
            expires_at_ms,
            attempts_used: 0,
            failed_attempts: 0,
            attempt_in_flight: false,
            state: WebPairState::WaitingForJoiner,
            pending: None,
        };
        let status = session.status();
        self.sessions.insert(cfg.slot_id, session);
        Ok(status)
    }

    pub(crate) fn status(&mut self, session_id: &str, now_ms: u64) -> Option<WebPairStatus> {
        self.prune_expired(now_ms);
        self.sessions.get(session_id).map(WebPairingSession::status)
    }

    pub(crate) fn list_statuses(&mut self, now_ms: u64) -> Vec<WebPairStatus> {
        self.prune_expired(now_ms);
        self.sessions
            .values()
            .map(WebPairingSession::status)
            .collect()
    }

    /// Atomically reserve a SPAKE2 attempt slot and derive host SPAKE2 keys for a matching active
    /// `slot_id`.
    ///
    /// CRITICAL SECURITY INVARIANTS:
    /// 1. If `slot_id` does NOT match an active session, returns `Ok(None)` WITHOUT mutating ANY
    ///    session's attempt counters.
    /// 2. Enforces at most ONE in-flight attempt per `slot_id` (`attempt_in_flight == false`),
    ///    rejecting concurrent connections before emitting `WebPairHostHello`.
    /// 3. Atomically reserves `attempts_used += 1` BEFORE returning `WebPairHostHello` so at most
    ///    `MAX_WEB_PAIR_ATTEMPTS` (3) `WebPairHostHello` frames can EVER be emitted across all
    ///    sequential or concurrent connections.
    fn begin_attempt(
        &mut self,
        slot_id: &str,
        p_b_bytes: &[u8; 32],
        now_ms: u64,
    ) -> Result<Option<BeginAttemptOutput>, String> {
        self.prune_expired(now_ms);
        let Some(session) = self.sessions.get_mut(slot_id) else {
            return Ok(None);
        };
        if !session.is_accepting_joiner(now_ms) {
            return Ok(None);
        }
        if session.attempt_in_flight {
            return Ok(None);
        }
        if session.attempts_used >= MAX_WEB_PAIR_ATTEMPTS {
            session.state = WebPairState::Burned;
            return Ok(None);
        }
        session.attempts_used = session.attempts_used.saturating_add(1);
        session.attempt_in_flight = true;

        match session.spake2_host.derive_keys(p_b_bytes) {
            Ok(keys) => Ok(Some((
                session.spake2_host.p_a_bytes(),
                keys,
                session.host_peer_id.clone(),
                session.expires_at_ms,
            ))),
            Err(err) => {
                session.attempt_in_flight = false;
                session.failed_attempts = session.failed_attempts.saturating_add(1);
                if session.attempts_used >= MAX_WEB_PAIR_ATTEMPTS {
                    session.state = WebPairState::Burned;
                }
                Err(err.to_string())
            }
        }
    }

    fn record_invalid_frame1_attempt(&mut self, slot_id: &str, now_ms: u64) {
        self.prune_expired(now_ms);
        if let Some(session) = self.sessions.get_mut(slot_id)
            && session.is_accepting_joiner(now_ms)
            && !session.attempt_in_flight
        {
            session.attempts_used = session.attempts_used.saturating_add(1);
            session.failed_attempts = session.failed_attempts.saturating_add(1);
            if session.attempts_used >= MAX_WEB_PAIR_ATTEMPTS {
                session.state = WebPairState::Burned;
            }
        }
    }

    fn finish_failed_in_flight_attempt(&mut self, slot_id: &str) {
        if let Some(session) = self.sessions.get_mut(slot_id) {
            session.attempt_in_flight = false;
            if session.state == WebPairState::WaitingForJoiner {
                session.failed_attempts = session.failed_attempts.saturating_add(1);
                if session.attempts_used >= MAX_WEB_PAIR_ATTEMPTS {
                    session.state = WebPairState::Burned;
                }
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn transition_to_awaiting_confirm(
        &mut self,
        slot_id: &str,
        joiner_peer_id: PeerId,
        joiner_x25519_pubkey_hex: String,
        joiner_label: Option<String>,
        browser_origin: Option<String>,
        sas_code: String,
        session_key: Zeroizing<[u8; 32]>,
        transcript_hash: [u8; 32],
        now_ms: u64,
    ) -> Result<(oneshot::Receiver<WebPairCompletion>, u64), String> {
        self.prune_expired(now_ms);
        let Some(session) = self.sessions.get_mut(slot_id) else {
            return Err("web pairing session disappeared".to_owned());
        };
        if !session.is_accepting_joiner(now_ms) {
            return Err("web pairing session no longer accepting joiner".to_owned());
        }
        let (tx, rx) = oneshot::channel();
        session.attempt_in_flight = false;
        session.pending = Some(PendingWebJoiner {
            joiner_peer_id,
            joiner_x25519_pubkey_hex,
            joiner_label,
            browser_origin,
            sas_code,
            session_key,
            transcript_hash,
            completion_tx: Some(tx),
        });
        session.state = WebPairState::AwaitingOwnerConfirm;
        Ok((rx, session.expires_at_ms))
    }

    pub(crate) fn confirm_session(
        &mut self,
        session_id: &str,
        confirm: bool,
        sas_code: Option<&str>,
        expected_origin: Option<&str>,
        label_override: Option<&str>,
        now_ms: u64,
    ) -> Result<WebPairConfirmOutcome, String> {
        self.prune_expired(now_ms);
        let Some(session) = self.sessions.get_mut(session_id) else {
            return Err(format!("unknown web pairing session '{session_id}'"));
        };
        if session.state != WebPairState::AwaitingOwnerConfirm {
            return Err(format!(
                "web pairing session '{session_id}' is in state {:?}, expected awaiting_owner_confirm",
                session.state
            ));
        }

        if !confirm {
            session.state = WebPairState::Cancelled;
            let completion_tx = session
                .pending
                .as_mut()
                .and_then(|p| p.completion_tx.take());
            return Ok(WebPairConfirmOutcome::Rejected {
                status: Box::new(session.status()),
                completion_tx,
                reason: "rejected by owner".to_owned(),
            });
        }

        let Some(ref pending) = session.pending else {
            return Err("missing pending joiner state".to_owned());
        };

        if let Some(provided_sas) = sas_code
            && !verify_sas_code_ct(provided_sas, &pending.sas_code)
        {
            session.state = WebPairState::Burned;
            let completion_tx = session
                .pending
                .as_mut()
                .and_then(|p| p.completion_tx.take());
            return Ok(WebPairConfirmOutcome::Rejected {
                status: Box::new(session.status()),
                completion_tx,
                reason: "SAS code mismatch; session burned".to_owned(),
            });
        }

        if let Some(exp_origin) = expected_origin
            && pending.browser_origin.as_deref() != Some(exp_origin)
        {
            session.state = WebPairState::Burned;
            let completion_tx = session
                .pending
                .as_mut()
                .and_then(|p| p.completion_tx.take());
            return Ok(WebPairConfirmOutcome::Rejected {
                status: Box::new(session.status()),
                completion_tx,
                reason: "browser Origin mismatch; session burned".to_owned(),
            });
        }

        let pending = session.pending.take().expect("pending checked above");
        let label = label_override
            .map(str::to_owned)
            .or_else(|| session.label_override.clone())
            .or_else(|| pending.joiner_label.clone())
            .unwrap_or_else(|| "web-browser".to_owned());
        session.state = WebPairState::Completed;

        Ok(WebPairConfirmOutcome::Approved(Box::new(
            WebPairConfirmApproved {
                session_id: session.slot_id.clone(),
                joiner_peer_id: pending.joiner_peer_id,
                joiner_x25519_pubkey_hex: pending.joiner_x25519_pubkey_hex,
                label,
                trust_tier: session.trust_tier,
                can_enroll_ephemeral: session.can_enroll_ephemeral,
                allowed_projects: session.allowed_projects.clone(),
                cert_ttl_ms: session.cert_ttl_ms,
                browser_origin: pending.browser_origin,
                session_key: pending.session_key,
                transcript_hash: pending.transcript_hash,
                completion_tx: pending.completion_tx,
            },
        )))
    }

    pub(crate) fn cancel_session(
        &mut self,
        session_id: &str,
        now_ms: u64,
    ) -> Result<(WebPairStatus, Option<oneshot::Sender<WebPairCompletion>>), String> {
        self.prune_expired(now_ms);
        let Some(session) = self.sessions.get_mut(session_id) else {
            return Err(format!("unknown web pairing session '{session_id}'"));
        };
        if matches!(
            session.state,
            WebPairState::WaitingForJoiner | WebPairState::AwaitingOwnerConfirm
        ) {
            session.state = WebPairState::Cancelled;
        }
        let tx = session
            .pending
            .as_mut()
            .and_then(|p| p.completion_tx.take());
        Ok((session.status(), tx))
    }
}

fn web_pair_bundle_aad(transcript_hash: &[u8; 32]) -> Vec<u8> {
    let mut aad = Vec::with_capacity(WEB_PAIR_BUNDLE_AAD_DOMAIN.len() + 32);
    aad.extend_from_slice(WEB_PAIR_BUNDLE_AAD_DOMAIN);
    aad.extend_from_slice(transcript_hash);
    aad
}

/// Seal a [`WebPairIssuedBundle`] under the derived SPAKE2 `session_key`.
pub fn seal_web_pair_bundle(
    bundle: &WebPairIssuedBundle,
    session_key: &[u8; 32],
    transcript_hash: &[u8; 32],
    nonce: [u8; CHACHA20_POLY1305_NONCE_LEN],
) -> Result<WebPairCompletion, String> {
    let plaintext = serde_json::to_vec(bundle).map_err(|e| format!("serialize bundle: {e}"))?;
    let aad = web_pair_bundle_aad(transcript_hash);
    let ct = ChaCha20Poly1305Cipher
        .encrypt(session_key, &nonce, &aad, &plaintext)
        .map_err(|e| format!("encrypt web pair bundle: {e}"))?;
    Ok(WebPairCompletion::Approved {
        nonce_b64: encode_base64(&nonce),
        ciphertext_b64: encode_base64(&ct),
    })
}

/// Open and decrypt an approved [`WebPairCompletion`] into [`WebPairIssuedBundle`].
pub fn open_web_pair_bundle(
    completion: &WebPairCompletion,
    session_key: &[u8; 32],
    transcript_hash: &[u8; 32],
) -> Result<WebPairIssuedBundle, String> {
    let WebPairCompletion::Approved {
        nonce_b64,
        ciphertext_b64,
    } = completion
    else {
        return Err("web pairing was rejected by daemon".to_owned());
    };
    let nonce_vec = decode_base64(nonce_b64).map_err(|e| format!("nonce b64: {e}"))?;
    let nonce: [u8; CHACHA20_POLY1305_NONCE_LEN] = nonce_vec
        .try_into()
        .map_err(|_| "invalid web pair bundle nonce length".to_owned())?;
    let ct = decode_base64(ciphertext_b64).map_err(|e| format!("ciphertext b64: {e}"))?;
    let aad = web_pair_bundle_aad(transcript_hash);
    let pt = ChaCha20Poly1305Cipher
        .decrypt(session_key, &nonce, &aad, &ct)
        .map_err(|e| format!("decrypt web pair bundle: {e}"))?;
    serde_json::from_slice(&pt).map_err(|e| format!("decode web pair bundle JSON: {e}"))
}

fn fill_nonce_12(state: &DaemonState) -> [u8; CHACHA20_POLY1305_NONCE_LEN] {
    let mut nonce = [0u8; CHACHA20_POLY1305_NONCE_LEN];
    let a = state.rng().next_u64().to_le_bytes();
    let b = state.rng().next_u64().to_le_bytes();
    nonce[..8].copy_from_slice(&a);
    nonce[8..12].copy_from_slice(&b[..4]);
    nonce
}

/// Format an `#fragment`-only web pairing invite URI so the SPAKE2 PIN and `slot_id` never hit
/// HTTP servers, reverse-proxy logs, or Referer headers.
///
/// - When `pwa_url` is `Some(origin)`, emits universal stock-camera URL
///   `<origin>/#pair=<base64url_no_pad>` (STRICT `#fragment`, NEVER `?query`).
/// - When `pwa_url` is `None`, emits `epsilon-pair://web#<base64url_no_pad>`.
#[allow(clippy::too_many_arguments)]
pub fn format_web_pairing_uri(
    slot_id: &str,
    pin: &str,
    tunnel_x25519_pubkey_hex: &str,
    relay_slot_id: &str,
    loopback_ws_port: Option<u16>,
    relay_url: Option<&str>,
    failover_relay_url: Option<&str>,
    pwa_url: Option<&str>,
) -> String {
    use base64::Engine as _;
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;

    let mut map = serde_json::Map::new();
    map.insert("v".to_owned(), json!(1));
    map.insert("mode".to_owned(), json!("web"));
    map.insert("slot_id".to_owned(), json!(slot_id));
    map.insert("pin".to_owned(), json!(pin));
    map.insert(
        "tunnel_x25519_pubkey_hex".to_owned(),
        json!(tunnel_x25519_pubkey_hex),
    );
    map.insert("relay_slot_id".to_owned(), json!(relay_slot_id));
    map.insert("loopback_ws_port".to_owned(), json!(loopback_ws_port));
    map.insert("relay_url".to_owned(), json!(relay_url));
    if let Some(failover) = failover_relay_url {
        map.insert("failover_relay_url".to_owned(), json!(failover));
    }
    let payload = Value::Object(map);
    let encoded = URL_SAFE_NO_PAD.encode(payload.to_string().as_bytes());
    match pwa_url {
        Some(origin) => format!("{}/#pair={encoded}", origin.trim_end_matches('/')),
        None => format!("epsilon-pair://web#{encoded}"),
    }
}

/// Generate a 6-digit numeric SPAKE2 PIN using the daemon's injected `rng()` seam.
pub(crate) fn generate_web_pin(state: &DaemonState) -> Zeroizing<String> {
    let num = state.rng().next_u64() % 1_000_000;
    Zeroizing::new(format!("{num:06}"))
}

pub(crate) fn format_pin_display(pin: &str) -> String {
    if pin.len() == 6 && pin.bytes().all(|b| b.is_ascii_digit()) {
        format!("{}-{}", &pin[..3], &pin[3..])
    } else {
        pin.to_owned()
    }
}

pub(crate) fn fill_rng_64(state: &DaemonState) -> [u8; 64] {
    let mut buf = [0u8; 64];
    for chunk in buf.as_chunks_mut::<8>().0 {
        *chunk = state.rng().next_u64().to_le_bytes();
    }
    buf
}

pub(crate) fn generate_web_slot_id(state: &DaemonState) -> String {
    let mut buf = [0u8; 16];
    for chunk in buf.as_chunks_mut::<8>().0 {
        *chunk = state.rng().next_u64().to_le_bytes();
    }
    hex::encode(buf)
}

/// Serve one incoming `WIRE_TAG_PAIR_SPAKE2 (0x02)` stream over loopback WS or blind WSS relay.
///
/// Always emits ZERO bytes and closes with `1008` when:
/// - No active web pairing session exists,
/// - `slot_id` does not match an active session (and does NOT burn any active session's attempts!),
/// - Frame 1 or Frame 3 is malformed or fails SPAKE2 MAC / Ed25519 identity proof verification.
pub async fn serve_web_pairing_stream<T: BinaryFrameTransport>(
    state: Arc<DaemonState>,
    transport: &mut T,
    first_frame: Vec<u8>,
    browser_origin: Option<String>,
) -> Result<(), TunnelTransportError> {
    if first_frame.len() < 2
        || first_frame.len() > MAX_WEB_PAIR_FRAME_BYTES
        || first_frame[0] != WIRE_TAG_PAIR_SPAKE2
    {
        transport.close_policy().await;
        return Err(TunnelTransportError::AuthFailed(
            "invalid SPAKE2 pairing Frame 1 framing".to_owned(),
        ));
    }

    let hello: WebPairClientHello = match serde_json::from_slice(&first_frame[1..]) {
        Ok(h) => h,
        Err(_) => {
            transport.close_policy().await;
            return Err(TunnelTransportError::AuthFailed(
                "invalid WebPairClientHello JSON".to_owned(),
            ));
        }
    };

    if validate_slot_id(&hello.slot_id).is_err() {
        transport.close_policy().await;
        return Err(TunnelTransportError::AuthFailed(
            "invalid pairing slot_id".to_owned(),
        ));
    }

    let now_ms = state.clock().now_ms();
    let p_b_vec = match decode_base64(&hello.p_b_b64) {
        Ok(v) if v.len() == 32 => v,
        _ => {
            {
                let mut mgr = state
                    .pairing_controller()
                    .web_sessions
                    .lock()
                    .expect("web_sessions lock poisoned");
                mgr.record_invalid_frame1_attempt(&hello.slot_id, now_ms);
            }
            transport.close_policy().await;
            return Err(TunnelTransportError::AuthFailed(
                "invalid p_b_b64 encoding".to_owned(),
            ));
        }
    };
    let mut p_b = [0u8; 32];
    p_b.copy_from_slice(&p_b_vec);

    let attempt_opt = {
        let mut mgr = state
            .pairing_controller()
            .web_sessions
            .lock()
            .expect("web_sessions lock poisoned");
        mgr.begin_attempt(&hello.slot_id, &p_b, now_ms)
    };
    let (p_a_bytes, keys, host_peer_id, expires_at_ms) = match attempt_opt {
        Ok(Some(tuple)) => tuple,
        Ok(None) => {
            // Unknown/inactive/burned slot_id OR concurrent in-flight attempt already running:
            // emit ZERO bytes and DO NOT touch any active session's attempt budget!
            transport.close_policy().await;
            return Err(TunnelTransportError::AuthFailed(
                "no active available web pairing session for slot_id".to_owned(),
            ));
        }
        Err(err) => {
            transport.close_policy().await;
            return Err(TunnelTransportError::AuthFailed(err));
        }
    };

    // RAII guard guarantees `attempt_in_flight` is cleared AND failure/burn is recorded on ANY
    // early return, timeout, transport error, or task abort!
    struct WebAttemptGuard {
        state: Arc<DaemonState>,
        slot_id: String,
        disarmed: bool,
    }
    impl Drop for WebAttemptGuard {
        fn drop(&mut self) {
            if !self.disarmed {
                let mut mgr = self
                    .state
                    .pairing_controller()
                    .web_sessions
                    .lock()
                    .expect("web_sessions lock poisoned");
                mgr.finish_failed_in_flight_attempt(&self.slot_id);
            }
        }
    }
    let mut attempt_guard = WebAttemptGuard {
        state: Arc::clone(&state),
        slot_id: hello.slot_id.clone(),
        disarmed: false,
    };

    let bus_key = match state.load_or_generate_bus_identity_key().await {
        Ok(k) => k,
        Err(err) => {
            transport.close_policy().await;
            return Err(TunnelTransportError::AuthFailed(err.message));
        }
    };
    let tunnel_key = match state.load_or_generate_tunnel_x25519_key().await {
        Ok(k) => k,
        Err(err) => {
            transport.close_policy().await;
            return Err(TunnelTransportError::AuthFailed(err.message));
        }
    };

    // Frame 2: Daemon -> Browser (`WebPairHostHello`).
    let host_proof = PairIdentityProof::sign(
        PairRole::Host,
        host_peer_id,
        &bus_key,
        tunnel_key.public_key_hex(),
        &keys.transcript_hash,
    );
    let host_nonce = fill_nonce_12(&state);
    let host_confirm = match seal_pair_confirm_frame_with_nonce(
        &hello.slot_id,
        PairRole::Host,
        &keys,
        &host_proof,
        host_nonce,
    ) {
        Ok(frame) => frame,
        Err(err) => {
            transport.close_policy().await;
            return Err(TunnelTransportError::AuthFailed(err.to_string()));
        }
    };

    let host_hello = WebPairHostHello {
        p_a_b64: encode_base64(&p_a_bytes),
        host_confirm,
    };
    let mut frame2 = vec![WIRE_TAG_PAIR_SPAKE2];
    match serde_json::to_vec(&host_hello) {
        Ok(json_bytes) => frame2.extend_from_slice(&json_bytes),
        Err(err) => {
            transport.close_policy().await;
            return Err(TunnelTransportError::Protocol(err.to_string()));
        }
    }
    transport.send_binary(frame2).await?;

    // Frame 3: Browser -> Daemon (`WebPairClientConfirm`).
    let frame3 =
        match tokio::time::timeout(WEB_PAIR_CONFIRM_READ_TIMEOUT, transport.recv_binary()).await {
            Ok(Ok(Some(bytes))) => bytes,
            _ => {
                transport.close_policy().await;
                return Err(TunnelTransportError::AuthFailed(
                    "timed out or disconnected waiting for WebPairClientConfirm".to_owned(),
                ));
            }
        };

    if frame3.len() < 2
        || frame3.len() > MAX_WEB_PAIR_FRAME_BYTES
        || frame3[0] != WIRE_TAG_PAIR_SPAKE2
    {
        transport.close_policy().await;
        return Err(TunnelTransportError::AuthFailed(
            "invalid WebPairClientConfirm framing".to_owned(),
        ));
    }

    let client_confirm: WebPairClientConfirm = match serde_json::from_slice(&frame3[1..]) {
        Ok(c) => c,
        Err(_) => {
            transport.close_policy().await;
            return Err(TunnelTransportError::AuthFailed(
                "invalid WebPairClientConfirm JSON".to_owned(),
            ));
        }
    };

    if let Some(ref lbl) = client_confirm.label
        && validate_pair_node_label(lbl).is_err()
    {
        transport.close_policy().await;
        return Err(TunnelTransportError::AuthFailed(
            "invalid joiner label".to_owned(),
        ));
    }

    // Verify SPAKE2 key confirmation MAC + AEAD + Ed25519 PairIdentityProof!
    let joiner_proof = match open_pair_confirm_frame(
        &hello.slot_id,
        PairRole::Joiner,
        &keys,
        &client_confirm.joiner_confirm,
    ) {
        Ok(proof) => proof,
        Err(err) => {
            debug!(slot = %hello.slot_id, error = %err, "web pairing SPAKE2 confirm failed");
            transport.close_policy().await;
            return Err(TunnelTransportError::AuthFailed(
                "SPAKE2 PIN or identity proof verification failed".to_owned(),
            ));
        }
    };

    // Enforce node_id == Ed25519 pubkey hex (prevents identity confusion) and valid 64-hex X25519 pubkey.
    if joiner_proof.node_id.as_str() != joiner_proof.node_pubkey_hex
        || !is_strict_lower_hex(&joiner_proof.x25519_pubkey_hex, 64)
    {
        transport.close_policy().await;
        return Err(TunnelTransportError::AuthFailed(
            "joiner identity proof has invalid key format".to_owned(),
        ));
    }

    let sas_code = derive_pair_sas(&keys.transcript_hash);
    let now_ms = state.clock().now_ms();
    let transition_res = {
        let mut mgr = state
            .pairing_controller()
            .web_sessions
            .lock()
            .expect("web_sessions lock poisoned");
        mgr.transition_to_awaiting_confirm(
            &hello.slot_id,
            joiner_proof.node_id,
            joiner_proof.x25519_pubkey_hex,
            client_confirm.label,
            browser_origin,
            sas_code,
            keys.session_key.clone(),
            keys.transcript_hash,
            now_ms,
        )
    };
    let (completion_rx, session_expires_at_ms) = match transition_res {
        Ok(pair) => {
            attempt_guard.disarmed = true;
            pair
        }
        Err(err) => {
            transport.close_policy().await;
            return Err(TunnelTransportError::AuthFailed(err));
        }
    };

    let wait_ms = session_expires_at_ms
        .min(expires_at_ms)
        .saturating_sub(state.clock().now_ms());
    let completion = match tokio::time::timeout(Duration::from_millis(wait_ms), completion_rx).await
    {
        Ok(Ok(comp)) => comp,
        Ok(Err(_)) => WebPairCompletion::Rejected {
            reason: "web pairing session closed".to_owned(),
        },
        Err(_) => {
            let mut mgr = state
                .pairing_controller()
                .web_sessions
                .lock()
                .expect("web_sessions lock poisoned");
            mgr.prune_expired(state.clock().now_ms());
            WebPairCompletion::Rejected {
                reason: "web pairing session expired".to_owned(),
            }
        }
    };

    let mut frame4 = vec![WIRE_TAG_PAIR_SPAKE2];
    if let Ok(json_bytes) = serde_json::to_vec(&completion) {
        frame4.extend_from_slice(&json_bytes);
        let _ = transport.send_binary(frame4).await;
    }
    transport.close_normal().await;
    Ok(())
}

/// Complete the owner-side confirmation for an approved web pairing session by minting the
/// `SignedNodeCert`, saving `PeerRecord` with `bound_origin` + `tunnel_x25519_pubkey_hex`, and
/// encrypting & delivering [`WebPairIssuedBundle`] over the SPAKE2 channel.
pub(crate) async fn finalize_approved_web_pairing(
    state: &Arc<DaemonState>,
    approved: WebPairConfirmApproved,
) -> Result<Value, RpcError> {
    let tunnel_key = state.load_or_generate_tunnel_x25519_key().await?;
    let tunnel_pub_hex = tunnel_key.public_key_hex();
    let relay_slot_id = derive_daemon_relay_slot_id(&tunnel_key.public_key_bytes());
    let loopback_ws_port = state.loopback_ws_port();

    let mint_res = state
        .mint_and_enroll_pair_peer_with_metadata(
            &approved.joiner_peer_id,
            &approved.label,
            approved.trust_tier,
            approved.can_enroll_ephemeral,
            approved.allowed_projects,
            approved.cert_ttl_ms,
            approved.browser_origin.clone(),
            Some(approved.joiner_x25519_pubkey_hex.clone()),
        )
        .await;

    match mint_res {
        Ok((v3_bundle, peer_record)) => {
            let web_bundle = WebPairIssuedBundle {
                issued_cert: v3_bundle.issued_cert.clone(),
                host_peer_id: v3_bundle.host_peer_id.clone(),
                host_label: v3_bundle.host_label.clone(),
                host_cert: v3_bundle.host_cert.clone(),
                mesh_ca_public_key_hex: v3_bundle.mesh_ca_public_key_hex.clone(),
                tunnel_x25519_pubkey_hex: tunnel_pub_hex,
                relay_slot_id,
                loopback_ws_port,
                bound_origin: approved.browser_origin.clone(),
            };
            let nonce = fill_nonce_12(state);
            let completion = seal_web_pair_bundle(
                &web_bundle,
                &approved.session_key,
                &approved.transcript_hash,
                nonce,
            )
            .map_err(|e| RpcError::new(RpcError::INTERNAL_ERROR, e))?;

            if let Some(tx) = approved.completion_tx {
                let _ = tx.send(completion);
            }

            let status = state
                .pairing_controller()
                .web_sessions
                .lock()
                .expect("web_sessions lock poisoned")
                .status(&approved.session_id, state.clock().now_ms());

            Ok(json!({
                "confirmed": true,
                "mode": "web",
                "peer_id": peer_record.peer_id,
                "label": peer_record.label,
                "trust_tier": peer_record.trust_tier,
                "bound_origin": peer_record.bound_origin,
                "tunnel_x25519_pubkey_hex": peer_record.tunnel_x25519_pubkey_hex,
                "cert_id": peer_record.cert.claims.cert_id,
                "cert_expires_at_ms": peer_record.cert.claims.expires_at_ms,
                "status": status,
            }))
        }
        Err(err) => {
            if let Some(tx) = approved.completion_tx {
                let _ = tx.send(WebPairCompletion::Rejected {
                    reason: err.message.clone(),
                });
            }
            Err(err)
        }
    }
}

/// Reusable client-side SPAKE2 web pairing driver (for tests and CLI/browser parity).
#[allow(clippy::too_many_arguments)]
pub async fn execute_web_pairing_client<T: BinaryFrameTransport>(
    transport: &mut T,
    slot_id: &str,
    pin: &str,
    client_ed25519: &Ed25519KeyPair,
    client_x25519: &X25519KeyPair,
    label: Option<String>,
    scalar_entropy: [u8; 64],
    confirm_nonce: [u8; CHACHA20_POLY1305_NONCE_LEN],
    on_sas: impl FnOnce(&str, &PairIdentityProof),
) -> Result<(WebPairIssuedBundle, String), TunnelTransportError> {
    let (joiner, p_b) = Spake2Joiner::start_with_entropy(slot_id, pin, scalar_entropy)
        .map_err(|e| TunnelTransportError::AuthFailed(e.to_string()))?;

    // Frame 1 -> Daemon
    let hello = WebPairClientHello {
        slot_id: slot_id.to_owned(),
        p_b_b64: encode_base64(&p_b),
    };
    let mut frame1 = vec![WIRE_TAG_PAIR_SPAKE2];
    frame1.extend_from_slice(
        &serde_json::to_vec(&hello).map_err(|e| TunnelTransportError::Protocol(e.to_string()))?,
    );
    transport.send_binary(frame1).await?;

    // Frame 2 <- Daemon
    let frame2 = transport
        .recv_binary()
        .await?
        .ok_or(TunnelTransportError::Closed)?;
    if frame2.first() != Some(&WIRE_TAG_PAIR_SPAKE2) {
        return Err(TunnelTransportError::AuthFailed(
            "invalid WebPairHostHello wire tag".to_owned(),
        ));
    }
    let host_hello: WebPairHostHello = serde_json::from_slice(&frame2[1..])
        .map_err(|e| TunnelTransportError::AuthFailed(format!("WebPairHostHello JSON: {e}")))?;
    let p_a_vec = decode_base64(&host_hello.p_a_b64)
        .map_err(|e| TunnelTransportError::AuthFailed(format!("p_a_b64: {e}")))?;
    let p_a: [u8; 32] = p_a_vec
        .try_into()
        .map_err(|_| TunnelTransportError::AuthFailed("invalid p_a length".to_owned()))?;

    let keys = joiner
        .finish(&p_a)
        .map_err(|e| TunnelTransportError::AuthFailed(format!("SPAKE2 finish: {e}")))?;
    let host_proof =
        open_pair_confirm_frame(slot_id, PairRole::Host, &keys, &host_hello.host_confirm)
            .map_err(|e| TunnelTransportError::AuthFailed(format!("host confirm invalid: {e}")))?;

    let sas = derive_pair_sas(&keys.transcript_hash);
    on_sas(&sas, &host_proof);

    // Frame 3 -> Daemon
    let joiner_proof = PairIdentityProof::sign(
        PairRole::Joiner,
        client_ed25519.peer_id(),
        client_ed25519,
        client_x25519.public_key_hex(),
        &keys.transcript_hash,
    );
    let joiner_confirm = seal_pair_confirm_frame_with_nonce(
        slot_id,
        PairRole::Joiner,
        &keys,
        &joiner_proof,
        confirm_nonce,
    )
    .map_err(|e| TunnelTransportError::AuthFailed(e.to_string()))?;

    let client_confirm = WebPairClientConfirm {
        joiner_confirm,
        label,
    };
    let mut frame3 = vec![WIRE_TAG_PAIR_SPAKE2];
    frame3.extend_from_slice(
        &serde_json::to_vec(&client_confirm)
            .map_err(|e| TunnelTransportError::Protocol(e.to_string()))?,
    );
    transport.send_binary(frame3).await?;

    // Frame 4 <- Daemon
    let frame4 = transport
        .recv_binary()
        .await?
        .ok_or(TunnelTransportError::Closed)?;
    if frame4.first() != Some(&WIRE_TAG_PAIR_SPAKE2) {
        return Err(TunnelTransportError::AuthFailed(
            "invalid WebPairCompletion wire tag".to_owned(),
        ));
    }
    let completion: WebPairCompletion = serde_json::from_slice(&frame4[1..])
        .map_err(|e| TunnelTransportError::AuthFailed(format!("WebPairCompletion JSON: {e}")))?;
    let bundle = open_web_pair_bundle(&completion, &keys.session_key, &keys.transcript_hash)
        .map_err(TunnelTransportError::AuthFailed)?;

    Ok((bundle, sas))
}
