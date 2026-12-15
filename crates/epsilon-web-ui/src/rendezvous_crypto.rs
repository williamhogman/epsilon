//! Thin WASM WebUI adapter over [`epsilon_crypto`] for zero-knowledge ChaCha20-Poly1305 AEAD
//! [`EnvelopeCodec`], Ed25519 owner mobile approval signing, `#fragment` QR pairing, and offline
//! SVG pairing card rendering (`[D49]`, `[D52]`, `[D70]`, `PR-08`, ADR 0016, ADR 0017, ADR 0021).
//!
//! 100% `wasm32-unknown-unknown` and ADR 0011 clean: zero direct crypto crates, zero
//! `HashMap`/`HashSet`, zero ambient wall-clock or OS RNG calls; all entropy is injected
//! explicitly via [`NonceProvider`] / [`QueuedNonceProvider`].

use std::collections::{BTreeSet, VecDeque};
use std::fmt::{self, Write as _};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

pub use epsilon_crypto::{
    CHACHA20_POLY1305_KEY_LEN as SWARM_KEY_LEN, CHACHA20_POLY1305_NONCE_LEN as AEAD_NONCE_LEN,
    CHACHA20_POLY1305_TAG_LEN as AEAD_TAG_LEN, ED25519_KEY_LEN, ED25519_SIGNATURE_LEN,
    hash_swarm_id, rendezvous_aad,
};
use epsilon_crypto::{
    ChaCha20Poly1305Cipher, Ed25519KeyPair, Ed25519Verifier, SwarmKey, Zeroize, constant_time_eq,
    open_rendezvous_envelope, seal_rendezvous_envelope, sha256, sign_mobile_approval_decision,
};
use epsilon_proto::{
    ApprovalDecisionKind, MAX_DISPATCH_ID_LEN, MobilePairingBundle, MobileRendezvousMessage,
    PeerId, RendezvousEnvelope, RpcRequest, ServerFrame, SignedMobileApprovalDecision, SwarmId,
};

use crate::transport::{EnvelopeCodec, QueueTransport, TransportError, TransportKind};

/// Maximum buffered CSPRNG nonces held in [`QueuedNonceProvider`] (`PR-08`).
pub const MAX_NONCE_QUEUE_LEN: usize = 256;

/// Maximum recently-consumed nonces tracked to guarantee zero accidental reuse (`PR-08`).
const MAX_USED_NONCE_HISTORY: usize = 1024;

/// 32-byte symmetric `SwarmKey` wrapper for client-side WASM ChaCha20-Poly1305 AEAD (`[D52]`).
///
/// Delegates storage, constant-time equality, redaction, and `ZeroizeOnDrop` to
/// [`epsilon_crypto::SwarmKey`].
#[derive(Clone, PartialEq, Eq)]
pub struct WasmSwarmKey(SwarmKey);

impl fmt::Debug for WasmSwarmKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("WasmSwarmKey(<redacted>)")
    }
}

impl WasmSwarmKey {
    /// Construct a [`WasmSwarmKey`] from a raw 32-byte array.
    pub fn from_bytes(bytes: [u8; SWARM_KEY_LEN]) -> Self {
        Self(SwarmKey::from_bytes(bytes))
    }

    /// Parse a strict 64-character lowercase hexadecimal `SwarmKey`, failing closed otherwise.
    pub fn from_hex(raw: &str) -> Result<Self, TransportError> {
        SwarmKey::from_hex(raw)
            .map(Self)
            .map_err(|err| TransportError::EncodeFailed(err.to_string()))
    }

    /// Borrow the raw 32-byte symmetric key.
    pub fn as_bytes(&self) -> &[u8; SWARM_KEY_LEN] {
        self.0.as_bytes()
    }
}

/// Client-side WASM Ed25519 owner keypair wrapper over [`epsilon_crypto::Ed25519KeyPair`]
/// (`[D70]`, `PR-08`, ADR 0019, ADR 0021).
#[derive(Clone, PartialEq, Eq)]
pub struct WasmOwnerKeyPair(Ed25519KeyPair);

impl fmt::Debug for WasmOwnerKeyPair {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("WasmOwnerKeyPair")
            .field("public_key_hex", &self.public_key_hex())
            .field("secret", &"<redacted>")
            .finish()
    }
}

impl WasmOwnerKeyPair {
    /// Construct from a raw 32-byte Ed25519 secret seed.
    pub fn from_secret_bytes(seed: &[u8; ED25519_KEY_LEN]) -> Self {
        Self(Ed25519KeyPair::from_secret_bytes(seed))
    }

    /// Parse from a strict 64-character lowercase hex Ed25519 secret seed.
    pub fn from_secret_hex(raw: &str) -> Result<Self, TransportError> {
        Ed25519KeyPair::from_secret_hex(raw)
            .map(Self)
            .map_err(|err| TransportError::EncodeFailed(err.to_string()))
    }

    /// Return the 64-character lowercase hex compressed Ed25519 public key.
    pub fn public_key_hex(&self) -> String {
        self.0.public_key_hex()
    }

    /// Sign arbitrary bytes and return the 128-character lowercase hex Ed25519 signature.
    pub fn sign_bytes(&self, payload: &[u8]) -> String {
        self.0.sign_bytes(payload)
    }

    /// Validate structural invariants and Ed25519-sign a [`SignedMobileApprovalDecision`].
    #[allow(clippy::too_many_arguments)]
    pub fn sign_mobile_approval_decision(
        &self,
        approval_id: impl Into<String>,
        dispatch_id: impl Into<String>,
        payload_sha256_hex: impl Into<String>,
        target_peer_id: PeerId,
        decision: ApprovalDecisionKind,
        reason: Option<String>,
        issued_at_ms: u64,
        expires_at_ms: u64,
    ) -> Result<SignedMobileApprovalDecision, TransportError> {
        let unsigned = SignedMobileApprovalDecision {
            approval_id: approval_id.into(),
            dispatch_id: dispatch_id.into(),
            payload_sha256_hex: payload_sha256_hex.into(),
            target_peer_id,
            decision,
            reason,
            issued_at_ms,
            expires_at_ms,
            owner_public_key_hex: self.public_key_hex(),
            signature_hex: String::new(),
        };
        sign_mobile_approval_decision(unsigned, &self.0)
            .map_err(|err| TransportError::EncodeFailed(err.to_string()))
    }

    /// Strict Ed25519 signature verification helper (rejects malleable signatures).
    pub fn verify_signature(public_key_hex: &str, payload: &[u8], signature_hex: &str) -> bool {
        Ed25519Verifier::verify_strict_hex(public_key_hex, payload, signature_hex)
    }
}

/// Deterministic caller-injected fresh 12-byte CSPRNG nonce source (`PR-08`, ADR 0011).
pub trait NonceProvider {
    fn next_nonce(&self) -> Result<[u8; AEAD_NONCE_LEN], TransportError>;
}

impl<P: NonceProvider> NonceProvider for Arc<P> {
    fn next_nonce(&self) -> Result<[u8; AEAD_NONCE_LEN], TransportError> {
        (**self).next_nonce()
    }
}

#[derive(Default)]
struct NonceQueueInner {
    queue: VecDeque<[u8; AEAD_NONCE_LEN]>,
    used_history: BTreeSet<[u8; AEAD_NONCE_LEN]>,
    used_order: VecDeque<[u8; AEAD_NONCE_LEN]>,
}

/// Bounded FIFO queue of caller-supplied 12-byte CSPRNG nonces with zero-reuse defense (`PR-08`).
#[derive(Default)]
pub struct QueuedNonceProvider {
    inner: Mutex<NonceQueueInner>,
}

impl fmt::Debug for QueuedNonceProvider {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let len = self
            .inner
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .queue
            .len();
        f.debug_struct("QueuedNonceProvider")
            .field("queued", &len)
            .finish()
    }
}

impl Drop for QueuedNonceProvider {
    fn drop(&mut self) {
        let inner = self.inner.get_mut().unwrap_or_else(|p| p.into_inner());
        for nonce in inner.queue.iter_mut() {
            nonce.zeroize();
        }
        inner.queue.clear();
        for nonce in inner.used_order.iter_mut() {
            nonce.zeroize();
        }
        inner.used_order.clear();
        inner.used_history.clear();
    }
}

impl QueuedNonceProvider {
    pub fn new() -> Self {
        Self::default()
    }

    /// Queue one fresh 12-byte CSPRNG nonce supplied by the host.
    ///
    /// Fails closed on all-zero nonce, duplicate nonce already queued or recently used,
    /// or full queue (`MAX_NONCE_QUEUE_LEN`).
    pub fn push_nonce(&self, nonce: [u8; AEAD_NONCE_LEN]) -> Result<(), TransportError> {
        if nonce == [0u8; AEAD_NONCE_LEN] {
            return Err(TransportError::EncodeFailed(
                "refusing all-zero AEAD nonce".to_owned(),
            ));
        }
        let mut inner = self.inner.lock().unwrap_or_else(|p| p.into_inner());
        if inner.queue.len() >= MAX_NONCE_QUEUE_LEN {
            return Err(TransportError::QueueFull);
        }
        if inner
            .queue
            .iter()
            .any(|existing| constant_time_eq(existing, &nonce))
            || inner.used_history.contains(&nonce)
        {
            return Err(TransportError::EncodeFailed(
                "refusing duplicate AEAD nonce (nonce reuse forbidden)".to_owned(),
            ));
        }
        inner.queue.push_back(nonce);
        Ok(())
    }

    /// Number of unused fresh nonces currently queued.
    pub fn len(&self) -> usize {
        self.inner
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .queue
            .len()
    }

    /// Returns `true` iff no fresh nonces are queued.
    pub fn is_empty(&self) -> bool {
        self.inner
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .queue
            .is_empty()
    }
}

impl NonceProvider for QueuedNonceProvider {
    fn next_nonce(&self) -> Result<[u8; AEAD_NONCE_LEN], TransportError> {
        let mut inner = self.inner.lock().unwrap_or_else(|p| p.into_inner());
        let Some(nonce) = inner.queue.pop_front() else {
            return Err(TransportError::EncodeFailed(
                "no fresh CSPRNG AEAD nonce available; push entropy before sealing".to_owned(),
            ));
        };
        if inner.used_history.len() >= MAX_USED_NONCE_HISTORY
            && let Some(oldest) = inner.used_order.pop_front()
        {
            inner.used_history.remove(&oldest);
        }
        inner.used_history.insert(nonce);
        inner.used_order.push_back(nonce);
        Ok(nonce)
    }
}

/// Real ChaCha20-Poly1305 AEAD [`EnvelopeCodec`] over zero-knowledge [`RendezvousEnvelope`]
/// JSON frames delegating all AEAD cryptography to [`epsilon_crypto`] (`[D49]`, `[D52]`, `PR-08`).
pub struct AeadRendezvousCodec<P: NonceProvider = Arc<QueuedNonceProvider>> {
    swarm_id: SwarmId,
    swarm_id_hash: String,
    sender_peer: PeerId,
    swarm_key: WasmSwarmKey,
    nonces: P,
    now_ms: AtomicU64,
}

impl<P: NonceProvider> fmt::Debug for AeadRendezvousCodec<P> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AeadRendezvousCodec")
            .field("swarm_id", &self.swarm_id)
            .field("swarm_id_hash", &self.swarm_id_hash)
            .field("sender_peer", &self.sender_peer)
            .field("swarm_key", &self.swarm_key)
            .field("now_ms", &self.now_ms.load(Ordering::Relaxed))
            .finish()
    }
}

impl<P: NonceProvider> AeadRendezvousCodec<P> {
    /// Construct a validated AEAD rendezvous codec, failing closed on invalid `SwarmId` or `PeerId`.
    pub fn new(
        swarm_id: SwarmId,
        sender_peer: PeerId,
        swarm_key: WasmSwarmKey,
        nonces: P,
        initial_now_ms: u64,
    ) -> Result<Self, TransportError> {
        if swarm_id.as_str().is_empty()
            || swarm_id.as_str().len() > MAX_DISPATCH_ID_LEN
            || swarm_id
                .as_str()
                .chars()
                .any(|c| c == '\0' || c.is_control())
        {
            return Err(TransportError::EncodeFailed(
                "invalid swarm_id for AeadRendezvousCodec".to_owned(),
            ));
        }
        PeerId::parse(sender_peer.as_str()).map_err(TransportError::EncodeFailed)?;
        let swarm_id_hash = hash_swarm_id(&swarm_id);
        Ok(Self {
            swarm_id,
            swarm_id_hash,
            sender_peer,
            swarm_key,
            nonces,
            now_ms: AtomicU64::new(initial_now_ms),
        })
    }

    /// Construct directly from a validated [`MobilePairingBundle`] and a local `sender_peer`.
    pub fn from_pairing_bundle(
        bundle: &MobilePairingBundle,
        sender_peer: PeerId,
        nonces: P,
        initial_now_ms: u64,
    ) -> Result<Self, TransportError> {
        bundle.validate().map_err(TransportError::EncodeFailed)?;
        let swarm_key = WasmSwarmKey::from_hex(&bundle.swarm_key_hex)?;
        Self::new(
            bundle.swarm_id.clone(),
            sender_peer,
            swarm_key,
            nonces,
            initial_now_ms,
        )
    }

    pub fn swarm_id(&self) -> &SwarmId {
        &self.swarm_id
    }

    pub fn swarm_id_hash(&self) -> &str {
        &self.swarm_id_hash
    }

    pub fn sender_peer(&self) -> &PeerId {
        &self.sender_peer
    }

    /// Update the caller-injected timestamp used by `EnvelopeCodec::encode_request`.
    pub fn set_now_ms(&self, now_ms: u64) {
        self.now_ms.store(now_ms, Ordering::Relaxed);
    }

    /// Encrypt arbitrary plaintext bytes into a zero-knowledge [`RendezvousEnvelope`]
    /// using a fresh 12-byte nonce from `self.nonces` and authenticated metadata AAD.
    pub fn seal_bytes(
        &self,
        plaintext: &[u8],
        created_at_ms: u64,
    ) -> Result<RendezvousEnvelope, TransportError> {
        let mut nonce_bytes = self.nonces.next_nonce()?;
        let res = seal_rendezvous_envelope(
            &self.swarm_id,
            self.sender_peer.clone(),
            &nonce_bytes,
            created_at_ms,
            plaintext,
            self.swarm_key.as_bytes(),
            &ChaCha20Poly1305Cipher,
        )
        .map_err(|err| TransportError::EncodeFailed(err.to_string()));
        nonce_bytes.zeroize();
        res
    }

    /// Verify `swarm_id_hash`, AAD, nonce length, and Poly1305 tag, and decrypt a
    /// [`RendezvousEnvelope`] into plaintext bytes fail-closed.
    pub fn open_bytes(&self, env: &RendezvousEnvelope) -> Result<Vec<u8>, TransportError> {
        open_rendezvous_envelope(
            env,
            &self.swarm_id,
            self.swarm_key.as_bytes(),
            &ChaCha20Poly1305Cipher,
        )
        .map_err(|err| TransportError::DecodeFailed(err.to_string()))
    }

    /// Encrypt a typed [`MobileRendezvousMessage`] into a [`RendezvousEnvelope`].
    pub fn seal_message(
        &self,
        msg: &MobileRendezvousMessage,
        created_at_ms: u64,
    ) -> Result<RendezvousEnvelope, TransportError> {
        let mut plaintext =
            serde_json::to_vec(msg).map_err(|err| TransportError::EncodeFailed(err.to_string()))?;
        let res = self.seal_bytes(&plaintext, created_at_ms);
        plaintext.zeroize();
        res
    }

    /// Decrypt and parse a typed [`MobileRendezvousMessage`] from a [`RendezvousEnvelope`].
    pub fn open_message(
        &self,
        env: &RendezvousEnvelope,
    ) -> Result<MobileRendezvousMessage, TransportError> {
        let mut plaintext = self.open_bytes(env)?;
        let res = serde_json::from_slice::<MobileRendezvousMessage>(&plaintext)
            .map_err(|err| TransportError::DecodeFailed(err.to_string()));
        plaintext.zeroize();
        res
    }

    /// Encrypt a [`MobileRendezvousMessage`] and serialize the [`RendezvousEnvelope`] as JSON.
    pub fn seal_message_json(
        &self,
        msg: &MobileRendezvousMessage,
        created_at_ms: u64,
    ) -> Result<String, TransportError> {
        let env = self.seal_message(msg, created_at_ms)?;
        serde_json::to_string(&env).map_err(|err| TransportError::EncodeFailed(err.to_string()))
    }

    /// Parse a JSON [`RendezvousEnvelope`], verify AEAD, and decode the inner [`MobileRendezvousMessage`].
    pub fn open_message_json(&self, wire: &str) -> Result<MobileRendezvousMessage, TransportError> {
        let env: RendezvousEnvelope = serde_json::from_str(wire)
            .map_err(|err| TransportError::DecodeFailed(err.to_string()))?;
        self.open_message(&env)
    }
}

impl<P: NonceProvider> EnvelopeCodec for AeadRendezvousCodec<P> {
    fn encode_request(&self, request: &RpcRequest) -> Result<String, TransportError> {
        let msg = MobileRendezvousMessage::RpcRequest(request.clone());
        self.seal_message_json(&msg, self.now_ms.load(Ordering::Relaxed))
    }

    fn decode_server_frame(&self, wire: &str) -> Result<ServerFrame, TransportError> {
        match self.open_message_json(wire)? {
            MobileRendezvousMessage::ServerFrame(frame) => Ok(frame),
            _ => Err(TransportError::DecodeFailed(
                "decrypted rendezvous message is not a ServerFrame".to_owned(),
            )),
        }
    }
}

/// Encrypted zero-knowledge rendezvous transport built over [`QueueTransport`] and
/// [`AeadRendezvousCodec`] with [`TransportKind::EncryptedRendezvous`] (`[D49]`, `[D52]`).
pub type RendezvousWebTransport<P = Arc<QueuedNonceProvider>> =
    QueueTransport<AeadRendezvousCodec<P>>;

/// Construct a [`RendezvousWebTransport`] configured with [`TransportKind::EncryptedRendezvous`].
pub fn new_rendezvous_web_transport<P: NonceProvider>(
    codec: AeadRendezvousCodec<P>,
) -> RendezvousWebTransport<P> {
    QueueTransport::new(TransportKind::EncryptedRendezvous, codec)
}

/// Parse a strict `#fragment`-only `epsilon-pair://v1#...` pairing URI in pure Rust.
pub fn parse_pairing_uri(raw: &str) -> Result<MobilePairingBundle, TransportError> {
    epsilon_crypto::parse_pairing_uri(raw)
        .map_err(|err| TransportError::DecodeFailed(err.to_string()))
}

/// Render a deterministic, 100% offline SVG pairing visual matrix card (`21x21`)
/// with three QR-style finder squares and SHA-256-derived data modules (`[D52]`).
///
/// Emits ZERO inline `style=` attributes, ZERO external scripts/CDNs, and ZERO raw
/// secret text in the SVG markup.
pub fn render_pairing_qr_svg(swarm_id_hash: &str, target_peer_id: &str) -> String {
    const N: usize = 21;
    let mut grid = [[false; N]; N];

    // Place 7x7 finder patterns at top-left, top-right, and bottom-left corners.
    for (ox, oy) in [(0usize, 0usize), (N - 7, 0), (0, N - 7)] {
        for dy in 0..7 {
            for dx in 0..7 {
                let border = dx == 0 || dx == 6 || dy == 0 || dy == 6;
                let center = (2..=4).contains(&dx) && (2..=4).contains(&dy);
                grid[oy + dy][ox + dx] = border || center;
            }
        }
    }

    // Timing strips at row 6 and column 6.
    for (i, row) in grid.iter_mut().enumerate().take(N - 8).skip(8) {
        row[6] = i % 2 == 0;
    }
    for (i, cell) in grid[6].iter_mut().enumerate().take(N - 8).skip(8) {
        *cell = i % 2 == 0;
    }

    // Derive deterministic visual fingerprint bits from non-secret pairing identifiers.
    let mut digest_pool = Vec::with_capacity(64);
    for round in 0u8..2 {
        let mut input = Vec::with_capacity(64 + swarm_id_hash.len() + target_peer_id.len());
        input.extend_from_slice(b"epsilon.mobile.pairing_matrix.v1\0");
        input.push(round);
        input.extend_from_slice(swarm_id_hash.as_bytes());
        input.push(0);
        input.extend_from_slice(target_peer_id.as_bytes());
        digest_pool.extend_from_slice(&sha256(&input));
    }

    let mut bit_idx = 0usize;
    for (y, row) in grid.iter_mut().enumerate() {
        for (x, cell) in row.iter_mut().enumerate() {
            let in_tl = x < 8 && y < 8;
            let in_tr = x >= N - 8 && y < 8;
            let in_bl = x < 8 && y >= N - 8;
            let on_timing = x == 6 || y == 6;
            if in_tl || in_tr || in_bl || on_timing {
                continue;
            }
            let byte = digest_pool[(bit_idx / 8) % digest_pool.len()];
            let bit = (byte >> (bit_idx % 8)) & 1;
            *cell = bit == 1;
            bit_idx += 1;
        }
    }

    let mut svg = String::with_capacity(4096);
    svg.push_str(
        r#"<svg class="eps-pair-qr" viewBox="0 0 21 21" role="img" aria-label="Zero-Knowledge Pairing Matrix" xmlns="http://www.w3.org/2000/svg">"#,
    );
    svg.push_str(r#"<rect class="eps-pair-qr-bg" x="0" y="0" width="21" height="21"/>"#);
    for (y, row) in grid.iter().enumerate() {
        for (x, &on) in row.iter().enumerate() {
            if on {
                let _ = write!(
                    svg,
                    r#"<rect class="eps-pair-qr-cell" x="{x}" y="{y}" width="1" height="1"/>"#
                );
            }
        }
    }
    svg.push_str("</svg>");
    svg
}

#[cfg(all(test, not(target_arch = "wasm32")))]
mod tests {
    use std::collections::BTreeSet;

    use epsilon_bus::{ChaCha20Poly1305Cipher as BusCipher, Ed25519Verifier as BusEd25519Verifier};
    use epsilon_core::{
        open_rendezvous_envelope as core_open_rendezvous_envelope,
        seal_rendezvous_envelope as core_seal_rendezvous_envelope,
        verify_mobile_approval_decision as core_verify_mobile_approval_decision,
    };
    use epsilon_crypto::{decode_base64, encode_base64};
    use epsilon_proto::{
        ApprovalRecord, ApprovalStatus, NodeTrustTier, ProjectSlug, RemoteDispatchOp,
        RemoteDispatchRequest, RpcResponse, WorkspaceMode,
    };
    use serde_json::json;

    use super::*;
    use crate::transport::WebTransport;

    fn sample_key_hex() -> String {
        "0123456789abcdef".repeat(4)
    }

    #[test]
    fn wasm_aead_codec_is_byte_for_byte_compatible_with_epsilon_core_and_bus() {
        let swarm_id = SwarmId::from("sw-interop-01");
        let sender = PeerId::from("mobile_owner_01");
        let key_hex = sample_key_hex();
        let wasm_key = WasmSwarmKey::from_hex(&key_hex).expect("valid swarm key");
        let key_bytes = *wasm_key.as_bytes();

        // hash_swarm_id matches epsilon_core byte-for-byte
        assert_eq!(
            hash_swarm_id(&swarm_id),
            epsilon_core::hash_swarm_id(&swarm_id)
        );

        let nonces = Arc::new(QueuedNonceProvider::new());
        let nonce_1 = [7u8; AEAD_NONCE_LEN];
        nonces.push_nonce(nonce_1).expect("push nonce");

        let codec = AeadRendezvousCodec::new(
            swarm_id.clone(),
            sender.clone(),
            wasm_key,
            Arc::clone(&nonces),
            12_345,
        )
        .expect("build codec");

        // WASM seals -> epsilon_core + epsilon_bus opens!
        let req = RpcRequest::new(9u64, "inbox.list", json!({ "pending_only": true }));
        let wire = codec.encode_request(&req).expect("encode_request");
        assert!(!wire.contains("inbox.list"));
        assert!(!wire.contains("pending_only"));
        assert!(!wire.contains(swarm_id.as_str()));

        let env: RendezvousEnvelope = serde_json::from_str(&wire).expect("parse envelope");
        let opened_by_core = core_open_rendezvous_envelope(&env, &swarm_id, &key_bytes, &BusCipher)
            .expect("epsilon_core must decrypt WASM-sealed envelope");
        let decoded_msg: MobileRendezvousMessage =
            serde_json::from_slice(&opened_by_core).expect("parse decrypted message");
        assert_eq!(decoded_msg, MobileRendezvousMessage::RpcRequest(req));

        // epsilon_core + epsilon_bus seals -> WASM opens!
        let frame = ServerFrame::Response(RpcResponse::ok(9u64, json!({ "pending_count": 1 })));
        let server_msg = MobileRendezvousMessage::ServerFrame(frame.clone());
        let server_plain = serde_json::to_vec(&server_msg).expect("serialize server msg");
        let core_env = core_seal_rendezvous_envelope(
            &swarm_id,
            PeerId::from("peer_laptop"),
            &[9u8; AEAD_NONCE_LEN],
            55_000,
            &server_plain,
            &key_bytes,
            &BusCipher,
        )
        .expect("core seal");
        let core_wire = serde_json::to_string(&core_env).expect("serialize core envelope");
        let decoded_frame = codec
            .decode_server_frame(&core_wire)
            .expect("WASM codec must decrypt core-sealed envelope");
        assert_eq!(decoded_frame, frame);
    }

    #[test]
    fn aead_codec_enforces_fresh_nonces_and_fails_closed_on_tampering() {
        let swarm_id = SwarmId::from("sw-sec");
        let sender = PeerId::from("mobile_01");
        let key = WasmSwarmKey::from_hex(&sample_key_hex()).expect("key");
        let nonces = Arc::new(QueuedNonceProvider::new());

        // All-zero nonce rejected.
        assert!(nonces.push_nonce([0u8; AEAD_NONCE_LEN]).is_err());

        let codec = AeadRendezvousCodec::new(
            swarm_id.clone(),
            sender.clone(),
            key,
            Arc::clone(&nonces),
            1_000,
        )
        .expect("codec");

        // Empty nonce queue fails closed!
        let req = RpcRequest::new(1u64, "daemon.ping", json!({}));
        assert!(codec.encode_request(&req).is_err());

        // Duplicate nonce rejected!
        let n1 = [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12];
        nonces.push_nonce(n1).expect("push n1");
        assert!(nonces.push_nonce(n1).is_err());

        let wire = codec.encode_request(&req).expect("encode with n1");
        // Re-pushing already-consumed nonce also fails closed!
        assert!(nonces.push_nonce(n1).is_err());
        // Queue is now empty again -> fails closed!
        assert!(codec.encode_request(&req).is_err());

        let env: RendezvousEnvelope = serde_json::from_str(&wire).expect("env");

        // Wrong key fails closed
        let wrong_key = WasmSwarmKey::from_bytes([0xff; SWARM_KEY_LEN]);
        let wrong_codec = AeadRendezvousCodec::new(
            swarm_id.clone(),
            sender.clone(),
            wrong_key,
            Arc::new(QueuedNonceProvider::new()),
            1_000,
        )
        .expect("wrong codec");
        assert!(wrong_codec.open_message(&env).is_err());

        // Tampered ciphertext fails closed
        let mut tampered_ct = env.clone();
        let mut raw_ct = decode_base64(&tampered_ct.ciphertext_b64).expect("ct");
        raw_ct[0] ^= 0x01;
        tampered_ct.ciphertext_b64 = encode_base64(&raw_ct);
        assert!(codec.open_message(&tampered_ct).is_err());

        // Tampered AAD (created_at_ms or sender_peer) fails closed
        let mut tampered_ts = env.clone();
        tampered_ts.created_at_ms += 1;
        assert!(codec.open_message(&tampered_ts).is_err());

        let mut tampered_sender = env.clone();
        tampered_sender.sender_peer = PeerId::from("evil_peer");
        assert!(codec.open_message(&tampered_sender).is_err());

        // Wrong swarm_id_hash fails closed
        let mut wrong_swarm = env;
        wrong_swarm.swarm_id_hash = hash_swarm_id(&SwarmId::from("sw-other"));
        assert!(codec.open_message(&wrong_swarm).is_err());
    }

    #[test]
    fn rendezvous_web_transport_wraps_aead_codec_with_encrypted_kind() {
        let nonces = Arc::new(QueuedNonceProvider::new());
        nonces
            .push_nonce([42, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11])
            .expect("push nonce");
        let codec = AeadRendezvousCodec::new(
            SwarmId::from("sw-tr"),
            PeerId::from("mobile_1"),
            WasmSwarmKey::from_hex(&sample_key_hex()).expect("key"),
            nonces,
            5_000,
        )
        .expect("codec");

        let mut transport = new_rendezvous_web_transport(codec);
        assert_eq!(transport.kind(), TransportKind::EncryptedRendezvous);
        transport
            .enqueue_request(RpcRequest::new(1u64, "inbox.list", json!({})))
            .expect("enqueue");
        let wires = transport.drain_outgoing_wire().expect("drain wire");
        assert_eq!(wires.len(), 1);
        assert!(!wires[0].contains("inbox.list"));
    }

    #[test]
    fn wasm_owner_keypair_signs_mobile_approval_verified_by_epsilon_core() {
        let seed_hex = "ab".repeat(32);
        let owner = WasmOwnerKeyPair::from_secret_hex(&seed_hex).expect("owner kp");
        assert!(!format!("{owner:?}").contains(&seed_hex));

        let target = PeerId::from("peer_laptop_01");
        let payload_sha = "cc".repeat(32);
        let signed = owner
            .sign_mobile_approval_decision(
                "appr-42",
                "disp-42",
                payload_sha.clone(),
                target.clone(),
                ApprovalDecisionKind::ApproveOnce,
                None,
                10_000,
                70_000,
            )
            .expect("sign approval");

        assert!(WasmOwnerKeyPair::verify_signature(
            &signed.owner_public_key_hex,
            &signed.canonical_bytes(),
            &signed.signature_hex
        ));

        let pending = ApprovalRecord {
            approval_id: "appr-42".to_owned(),
            dispatch_id: "disp-42".to_owned(),
            requester_peer: PeerId::from("peer_dev_01"),
            requester_label: "dev-server".to_owned(),
            requester_tier: NodeTrustTier::DevServer,
            swarm_id: SwarmId::from("sw-1"),
            project: ProjectSlug::from("epsilon"),
            op_summary: "spawn_member worker-1".to_owned(),
            payload_sha256_hex: payload_sha.clone(),
            request: RemoteDispatchRequest {
                dispatch_id: "disp-42".to_owned(),
                requester_peer: PeerId::from("peer_dev_01"),
                target_peer: target.clone(),
                swarm_id: SwarmId::from("sw-1"),
                project: ProjectSlug::from("epsilon"),
                op: RemoteDispatchOp::SpawnMember {
                    swarm_id: SwarmId::from("sw-1"),
                    project: ProjectSlug::from("epsilon"),
                    member_name: "worker-1".to_owned(),
                    brief: "run checks".to_owned(),
                    model: None,
                    workspace_mode: WorkspaceMode::Worktree,
                    git_bundle_b64: None,
                    git_ref: None,
                },
                issued_at_ms: 9_000,
                expires_at_ms: 90_000,
                payload_sha256_hex: payload_sha,
                signature_hex: "00".repeat(64),
            },
            status: ApprovalStatus::Pending,
            created_at_ms: 9_500,
            expires_at_ms: 90_000,
            decided_at_ms: None,
            decided_by: None,
        };

        let mut authorized = BTreeSet::new();
        authorized.insert(owner.public_key_hex());

        core_verify_mobile_approval_decision(
            &signed,
            &pending,
            &target,
            &authorized,
            15_000,
            &BusEd25519Verifier,
        )
        .expect("epsilon_core + Ed25519Verifier must verify WASM owner signature");
    }

    #[test]
    fn offline_pairing_qr_svg_has_no_inline_styles_or_scripts() {
        let hash = hash_swarm_id(&SwarmId::from("sw-qr"));
        let svg = render_pairing_qr_svg(&hash, "peer_laptop_01");
        assert!(svg.starts_with("<svg class=\"eps-pair-qr\""));
        assert!(svg.ends_with("</svg>"));
        assert!(!svg.contains("style="));
        assert!(!svg.contains("<script"));
        assert!(svg.contains("<rect class=\"eps-pair-qr-cell\""));
    }
}
