//! Minimal zero-framework WASM linear-memory ABI (`[D55]`, `[D49]`, `[D52]`, `[D70]`).
//!
//! Avoids `wasm-bindgen-cli`, npm, and Node completely: the host JS loader
//! allocates UTF-8 input buffers with `wasm_alloc` / `wasm_free`, invokes
//! `init_state`, `handle_server_frame`, `handle_ui_event`, `render_html`,
//! `take_outgoing_json`, and the zero-knowledge rendezvous helpers
//! (`push_entropy_nonce`, `configure_rendezvous_pairing`,
//! `seal_mobile_approval_decision`, `last_sealed_ptr`), reading output buffers
//! directly from WASM linear memory.

use std::sync::Arc;

use epsilon_crypto::Zeroize;
use epsilon_proto::{
    ApprovalDecisionKind, MOBILE_PAIRING_BUNDLE_VERSION, MobilePairingBundle,
    MobileRendezvousMessage, PeerId, SwarmId,
};
use serde::Deserialize;

use crate::rendezvous_crypto::{
    AEAD_NONCE_LEN, AeadRendezvousCodec, QueuedNonceProvider, WasmOwnerKeyPair, hash_swarm_id,
};
use crate::state::{RendezvousPairingView, WebUiRenderExt, WebUiState};
use crate::transport::{ActiveModal, PlaintextJsonCodec, QueueTransport, UiEvent, WebTransport};

/// Error codes returned by ABI entry points.
pub const ABI_OK: i32 = 0;
pub const ABI_ERR_UTF8: i32 = -1;
pub const ABI_ERR_JSON: i32 = -2;
pub const ABI_ERR_UNINITIALIZED: i32 = -3;
pub const ABI_ERR_CRYPTO: i32 = -4;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ConfigureRendezvousInput {
    #[serde(default)]
    pairing_uri: Option<String>,
    #[serde(default)]
    rendezvous_url: Option<String>,
    #[serde(default)]
    swarm_id: Option<String>,
    #[serde(default)]
    target_peer_id: Option<String>,
    #[serde(default)]
    swarm_key_hex: Option<String>,
    #[serde(default)]
    sender_peer: Option<String>,
    #[serde(default)]
    now_ms: Option<u64>,
}

impl Drop for ConfigureRendezvousInput {
    fn drop(&mut self) {
        if let Some(ref mut uri) = self.pairing_uri {
            uri.zeroize();
        }
        if let Some(ref mut key) = self.swarm_key_hex {
            key.zeroize();
        }
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SealMobileApprovalInput {
    owner_secret_key_hex: String,
    approval_id: String,
    dispatch_id: String,
    payload_sha256_hex: String,
    target_peer_id: PeerId,
    decision: ApprovalDecisionKind,
    #[serde(default)]
    reason: Option<String>,
    issued_at_ms: u64,
    expires_at_ms: u64,
    #[serde(default)]
    now_ms: Option<u64>,
}

impl Drop for SealMobileApprovalInput {
    fn drop(&mut self) {
        self.owner_secret_key_hex.zeroize();
    }
}

/// Pure-Rust host bridge behind the WASM `extern "C"` ABI (directly testable on native!).
#[derive(Debug)]
pub struct WasmHostBridge {
    pub state: WebUiState,
    pub transport: QueueTransport<PlaintextJsonCodec>,
    nonces: Arc<QueuedNonceProvider>,
    rendezvous_codec: Option<AeadRendezvousCodec<Arc<QueuedNonceProvider>>>,
    last_html: String,
    last_outgoing: String,
    last_sealed: String,
}

impl Default for WasmHostBridge {
    fn default() -> Self {
        Self {
            state: WebUiState::default(),
            transport: QueueTransport::default(),
            nonces: Arc::new(QueuedNonceProvider::new()),
            rendezvous_codec: None,
            last_html: String::new(),
            last_outgoing: String::new(),
            last_sealed: String::new(),
        }
    }
}

impl WasmHostBridge {
    /// Reset state and queue initial bootstrap RPC requests.
    pub fn init(&mut self) {
        self.state = WebUiState::new();
        self.transport = QueueTransport::default();
        self.nonces = Arc::new(QueuedNonceProvider::new());
        self.rendezvous_codec = None;
        self.state.bootstrap(&mut self.transport);
        self.last_html.clear();
        self.last_outgoing.clear();
        self.last_sealed.clear();
    }

    /// Feed a raw UTF-8 JSON `ServerFrame` into the state machine.
    pub fn handle_server_frame_str(&mut self, json_str: &str) -> Result<(), i32> {
        self.transport
            .push_incoming_wire(json_str)
            .map_err(|_| ABI_ERR_JSON)?;
        while let Some(frame) = self.transport.pop_incoming_frame() {
            self.state.apply_server_frame(frame);
            self.state.flush_followups(&mut self.transport);
        }
        Ok(())
    }

    /// Feed a raw UTF-8 JSON `UiEvent` into the state machine.
    pub fn handle_ui_event_str(&mut self, json_str: &str) -> Result<(), i32> {
        let event: UiEvent = serde_json::from_str(json_str).map_err(|_| ABI_ERR_JSON)?;
        if matches!(event, UiEvent::DisconnectRendezvous) {
            self.rendezvous_codec = None;
            self.last_sealed.clear();
        }
        self.state.handle_ui_event(event, &mut self.transport);
        Ok(())
    }

    /// Push one fresh 12-byte CSPRNG AEAD nonce from the host into the WASM nonce queue.
    pub fn push_entropy_nonce(&mut self, nonce_bytes: &[u8]) -> Result<(), i32> {
        let Ok(nonce): Result<[u8; AEAD_NONCE_LEN], _> = nonce_bytes.try_into() else {
            return Err(ABI_ERR_CRYPTO);
        };
        self.nonces.push_nonce(nonce).map_err(|_| ABI_ERR_CRYPTO)
    }

    /// Configure client-side zero-knowledge AEAD rendezvous pairing from either a strict
    /// `#fragment` `epsilon-pair://v1#...` URI or a JSON object.
    ///
    /// Strictly keeps `SwarmKey` inside WASM linear memory (`self.rendezvous_codec`) and
    /// stores only non-secret metadata in `self.state.rendezvous_pairing` so zero secret
    /// material can ever appear in rendered DOM.
    pub fn configure_rendezvous_pairing_str(&mut self, input: &str) -> Result<(), i32> {
        const REJECTED_BANNER: &str =
            "Pairing rejected: invalid zero-knowledge pairing URI or fields.";
        let trimmed = input.trim();
        let (bundle, sender_peer, now_ms) = if trimmed.starts_with("epsilon-pair://") {
            let bundle = MobilePairingBundle::from_pairing_uri(trimmed).map_err(|_| {
                self.state.set_error_banner(REJECTED_BANNER);
                ABI_ERR_CRYPTO
            })?;
            (bundle, PeerId::from("mobile_owner_browser"), 0u64)
        } else {
            let parsed: ConfigureRendezvousInput = serde_json::from_str(trimmed).map_err(|_| {
                self.state.set_error_banner(REJECTED_BANNER);
                ABI_ERR_JSON
            })?;
            let sender = parsed
                .sender_peer
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .unwrap_or("mobile_owner_browser");
            let sender_peer = PeerId::parse(sender).map_err(|_| {
                self.state.set_error_banner(REJECTED_BANNER);
                ABI_ERR_CRYPTO
            })?;
            let now_ms = parsed.now_ms.unwrap_or(0);

            let bundle = if let Some(uri) = parsed
                .pairing_uri
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                MobilePairingBundle::from_pairing_uri(uri).map_err(|_| {
                    self.state.set_error_banner(REJECTED_BANNER);
                    ABI_ERR_CRYPTO
                })?
            } else {
                let b = MobilePairingBundle {
                    version: MOBILE_PAIRING_BUNDLE_VERSION,
                    rendezvous_url: parsed
                        .rendezvous_url
                        .as_deref()
                        .unwrap_or("")
                        .trim()
                        .to_owned(),
                    swarm_id: SwarmId::from(parsed.swarm_id.as_deref().unwrap_or("").trim()),
                    target_peer_id: PeerId::from(
                        parsed.target_peer_id.as_deref().unwrap_or("").trim(),
                    ),
                    swarm_key_hex: parsed
                        .swarm_key_hex
                        .as_deref()
                        .unwrap_or("")
                        .trim()
                        .to_owned(),
                };
                b.validate().map_err(|_| {
                    self.state.set_error_banner(REJECTED_BANNER);
                    ABI_ERR_CRYPTO
                })?;
                b
            };
            (bundle, sender_peer, now_ms)
        };

        let codec = AeadRendezvousCodec::from_pairing_bundle(
            &bundle,
            sender_peer,
            Arc::clone(&self.nonces),
            now_ms,
        )
        .map_err(|_| ABI_ERR_CRYPTO)?;

        let view = RendezvousPairingView {
            rendezvous_url: bundle.rendezvous_url.clone(),
            swarm_id: bundle.swarm_id.clone(),
            target_peer_id: bundle.target_peer_id.clone(),
            swarm_id_hash: hash_swarm_id(&bundle.swarm_id),
        };
        self.rendezvous_codec = Some(codec);
        self.state.rendezvous_pairing = Some(view);
        self.state.active_modal = ActiveModal::None;
        self.state.set_info_banner(
            "Zero-Knowledge Rendezvous paired (SwarmKey held strictly in WASM memory).",
        );
        self.state.dirty_mask |= crate::state::DIRTY_MODAL
            | crate::state::DIRTY_SHELL
            | crate::state::DIRTY_HEADER
            | crate::state::DIRTY_SIDEBAR;
        Ok(())
    }

    /// Sign a [`SignedMobileApprovalDecision`] with the provided Ed25519 owner seed and seal it
    /// into an encrypted zero-knowledge `RendezvousEnvelope` JSON string using one fresh nonce.
    ///
    /// Fails closed if rendezvous pairing is not configured, key material is invalid, or no
    /// fresh CSPRNG nonce has been pushed via `push_entropy_nonce`.
    pub fn seal_mobile_approval_decision_str(&mut self, json_str: &str) -> Result<&str, i32> {
        self.last_sealed.clear();
        let Some(codec) = self.rendezvous_codec.as_ref() else {
            return Err(ABI_ERR_UNINITIALIZED);
        };
        let input: SealMobileApprovalInput =
            serde_json::from_str(json_str).map_err(|_| ABI_ERR_JSON)?;
        let owner = WasmOwnerKeyPair::from_secret_hex(&input.owner_secret_key_hex)
            .map_err(|_| ABI_ERR_CRYPTO)?;
        let decision = owner
            .sign_mobile_approval_decision(
                input.approval_id.clone(),
                input.dispatch_id.clone(),
                input.payload_sha256_hex.clone(),
                input.target_peer_id.clone(),
                input.decision,
                input.reason.clone(),
                input.issued_at_ms,
                input.expires_at_ms,
            )
            .map_err(|_| ABI_ERR_CRYPTO)?;
        let created_at_ms = input.now_ms.unwrap_or(input.issued_at_ms);
        let msg = MobileRendezvousMessage::ApprovalDecision(decision);
        let sealed = codec
            .seal_message_json(&msg, created_at_ms)
            .map_err(|_| ABI_ERR_CRYPTO)?;
        self.last_sealed = sealed;
        Ok(&self.last_sealed)
    }

    /// Render the current HTML into the internal output buffer and return a slice.
    pub fn render_html_buf(&mut self) -> &str {
        self.state.take_dirty_mask();
        self.last_html = self.state.render_app_html();
        &self.last_html
    }

    /// Render a single targeted region into the internal HTML buffer (`DOM-1`/`DOM-5`).
    pub fn render_region_buf(&mut self, region: u32) -> &str {
        self.last_html = crate::html::render_region_html(&self.state, region);
        &self.last_html
    }

    /// Consume and return the accumulated dirty-region bitmask.
    pub fn take_dirty_mask(&mut self) -> u32 {
        self.state.take_dirty_mask()
    }

    /// True if any outgoing RPC requests are waiting to be flushed.
    pub fn has_outgoing(&self) -> bool {
        self.transport.outgoing_len() > 0
    }

    /// Drain all queued outgoing JSON-RPC requests as a JSON array of objects
    /// into the internal output buffer and return a slice.
    pub fn take_outgoing_json_buf(&mut self) -> &str {
        let requests = self.transport.drain_outgoing_requests();
        self.last_outgoing = serde_json::to_string(&requests).unwrap_or_else(|_| "[]".to_owned());
        &self.last_outgoing
    }

    /// Pointer/length accessors for linear-memory readers.
    pub fn last_html_bytes(&self) -> &[u8] {
        self.last_html.as_bytes()
    }

    pub fn last_outgoing_bytes(&self) -> &[u8] {
        self.last_outgoing.as_bytes()
    }

    pub fn last_sealed_bytes(&self) -> &[u8] {
        self.last_sealed.as_bytes()
    }

    /// Borrow the active client-side AEAD codec if paired (useful for tests).
    pub fn rendezvous_codec(&self) -> Option<&AeadRendezvousCodec<Arc<QueuedNonceProvider>>> {
        self.rendezvous_codec.as_ref()
    }
}

#[cfg(target_arch = "wasm32")]
mod exports {
    use std::alloc::{Layout, alloc, dealloc};
    use std::sync::{Mutex, OnceLock};

    use super::{ABI_ERR_UNINITIALIZED, ABI_ERR_UTF8, ABI_OK, WasmHostBridge};

    static BRIDGE: OnceLock<Mutex<WasmHostBridge>> = OnceLock::new();

    fn with_bridge<R>(f: impl FnOnce(&mut WasmHostBridge) -> R) -> R {
        let lock = BRIDGE.get_or_init(|| Mutex::new(WasmHostBridge::default()));
        let mut guard = lock.lock().unwrap_or_else(|p| p.into_inner());
        f(&mut guard)
    }

    /// Allocate `len` bytes in WASM linear memory (1-byte aligned).
    #[unsafe(no_mangle)]
    pub extern "C" fn wasm_alloc(len: usize) -> *mut u8 {
        if len == 0 {
            return std::ptr::dangling_mut();
        }
        let Ok(layout) = Layout::from_size_align(len, 1) else {
            return std::ptr::null_mut();
        };
        // SAFETY: `len > 0` and alignment is 1 (power of two).
        unsafe { alloc(layout) }
    }

    /// Free a buffer previously returned by `wasm_alloc`.
    #[unsafe(no_mangle)]
    pub extern "C" fn wasm_free(ptr: *mut u8, len: usize) {
        if ptr.is_null() || len == 0 {
            return;
        }
        if let Ok(layout) = Layout::from_size_align(len, 1) {
            // SAFETY: caller passes `(ptr, len)` obtained from `wasm_alloc`.
            unsafe { dealloc(ptr, layout) };
        }
    }

    /// Initialize (or reset) global WebUI state and queue bootstrap RPC requests.
    #[unsafe(no_mangle)]
    pub extern "C" fn init_state() -> i32 {
        with_bridge(|b| b.init());
        ABI_OK
    }

    /// Feed a UTF-8 JSON `ServerFrame` from WASM linear memory into `WebUiState`.
    #[unsafe(no_mangle)]
    pub extern "C" fn handle_server_frame(ptr: *const u8, len: usize) -> i32 {
        if ptr.is_null() && len > 0 {
            return ABI_ERR_UNINITIALIZED;
        }
        // SAFETY: host guarantees `(ptr, len)` points to valid initialized WASM memory.
        let slice = if len == 0 {
            &[]
        } else {
            unsafe { std::slice::from_raw_parts(ptr, len) }
        };
        let Ok(text) = std::str::from_utf8(slice) else {
            return ABI_ERR_UTF8;
        };
        with_bridge(|b| match b.handle_server_frame_str(text) {
            Ok(()) => ABI_OK,
            Err(code) => code,
        })
    }

    /// Feed a UTF-8 JSON `UiEvent` from WASM linear memory into `WebUiState`.
    #[unsafe(no_mangle)]
    pub extern "C" fn handle_ui_event(ptr: *const u8, len: usize) -> i32 {
        if ptr.is_null() && len > 0 {
            return ABI_ERR_UNINITIALIZED;
        }
        // SAFETY: host guarantees `(ptr, len)` points to valid initialized WASM memory.
        let slice = if len == 0 {
            &[]
        } else {
            unsafe { std::slice::from_raw_parts(ptr, len) }
        };
        let Ok(text) = std::str::from_utf8(slice) else {
            return ABI_ERR_UTF8;
        };
        with_bridge(|b| match b.handle_ui_event_str(text) {
            Ok(()) => ABI_OK,
            Err(code) => code,
        })
    }

    /// Render the current UI HTML into the internal output buffer and return byte length.
    #[unsafe(no_mangle)]
    pub extern "C" fn render_html() -> usize {
        with_bridge(|b| b.render_html_buf().len())
    }

    /// Render one targeted region (`REGION_*`) into the internal buffer and return byte length.
    #[unsafe(no_mangle)]
    pub extern "C" fn render_region_html(region: u32) -> usize {
        with_bridge(|b| b.render_region_buf(region).len())
    }

    /// Consume and return the accumulated dirty-region bitmask (`DIRTY_*`).
    #[unsafe(no_mangle)]
    pub extern "C" fn take_dirty_mask() -> u32 {
        with_bridge(|b| b.take_dirty_mask())
    }

    /// Return `1` when outgoing RPC requests are queued, `0` otherwise.
    #[unsafe(no_mangle)]
    pub extern "C" fn has_outgoing() -> i32 {
        with_bridge(|b| i32::from(b.has_outgoing()))
    }

    /// Pointer to the UTF-8 HTML bytes produced by the most recent `render_html` call.
    #[unsafe(no_mangle)]
    pub extern "C" fn last_html_ptr() -> *const u8 {
        with_bridge(|b| b.last_html_bytes().as_ptr())
    }

    /// Drain outgoing JSON-RPC requests into the internal buffer as a JSON array and return byte length.
    #[unsafe(no_mangle)]
    pub extern "C" fn take_outgoing_json() -> usize {
        with_bridge(|b| b.take_outgoing_json_buf().len())
    }

    /// Pointer to the UTF-8 JSON bytes produced by the most recent `take_outgoing_json` call.
    #[unsafe(no_mangle)]
    pub extern "C" fn last_outgoing_ptr() -> *const u8 {
        with_bridge(|b| b.last_outgoing_bytes().as_ptr())
    }

    /// Push one fresh 12-byte CSPRNG nonce (`crypto.getRandomValues(new Uint8Array(12))`)
    /// into WASM linear memory for zero-knowledge ChaCha20-Poly1305 AEAD sealing.
    #[unsafe(no_mangle)]
    pub extern "C" fn push_entropy_nonce(ptr: *const u8, len: usize) -> i32 {
        if ptr.is_null() && len > 0 {
            return ABI_ERR_UNINITIALIZED;
        }
        // SAFETY: host guarantees `(ptr, len)` points to valid initialized WASM memory.
        let slice = if len == 0 {
            &[]
        } else {
            unsafe { std::slice::from_raw_parts(ptr, len) }
        };
        with_bridge(|b| match b.push_entropy_nonce(slice) {
            Ok(()) => ABI_OK,
            Err(code) => code,
        })
    }

    /// Configure zero-knowledge rendezvous pairing from a `#fragment` URI or JSON payload.
    #[unsafe(no_mangle)]
    pub extern "C" fn configure_rendezvous_pairing(ptr: *const u8, len: usize) -> i32 {
        if ptr.is_null() && len > 0 {
            return ABI_ERR_UNINITIALIZED;
        }
        // SAFETY: host guarantees `(ptr, len)` points to valid initialized WASM memory.
        let slice = if len == 0 {
            &[]
        } else {
            unsafe { std::slice::from_raw_parts(ptr, len) }
        };
        let Ok(text) = std::str::from_utf8(slice) else {
            return ABI_ERR_UTF8;
        };
        with_bridge(|b| match b.configure_rendezvous_pairing_str(text) {
            Ok(()) => ABI_OK,
            Err(code) => code,
        })
    }

    /// Sign and AEAD-seal a `SignedMobileApprovalDecision` into a `RendezvousEnvelope` JSON
    /// payload stored in the internal sealed buffer, returning its byte length (`0` on error).
    #[unsafe(no_mangle)]
    pub extern "C" fn seal_mobile_approval_decision(ptr: *const u8, len: usize) -> usize {
        if ptr.is_null() && len > 0 {
            return 0;
        }
        // SAFETY: host guarantees `(ptr, len)` points to valid initialized WASM memory.
        let slice = if len == 0 {
            &[]
        } else {
            unsafe { std::slice::from_raw_parts(ptr, len) }
        };
        let Ok(text) = std::str::from_utf8(slice) else {
            return 0;
        };
        with_bridge(|b| match b.seal_mobile_approval_decision_str(text) {
            Ok(sealed) => sealed.len(),
            Err(_) => 0,
        })
    }

    /// Pointer to the UTF-8 JSON bytes produced by the most recent `seal_mobile_approval_decision`.
    #[unsafe(no_mangle)]
    pub extern "C" fn last_sealed_ptr() -> *const u8 {
        with_bridge(|b| b.last_sealed_bytes().as_ptr())
    }
}
