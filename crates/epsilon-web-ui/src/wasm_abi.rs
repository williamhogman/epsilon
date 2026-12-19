//! Minimal zero-framework WASM linear-memory ABI (`[D55]`, `[D49]`, `[D52]`, `[D70]`, `ADR 0025`, `ADR 0026`).
//!
//! Wraps the canonical Layer-5 [`UiModel`] directly so the Web WASM client is a strict
//! thin renderer over `IuiView`, `OnboardingView`, and `WebUiState`, dispatching typed
//! [`UiIntent`] and [`UiEvent`] payloads with zero duplicated reactive or onboarding logic.

use std::sync::Arc;

use epsilon_crypto::Zeroize;
use epsilon_proto::{
    ApprovalDecisionKind, EventScope, MOBILE_PAIRING_BUNDLE_VERSION, MobilePairingBundle,
    MobileRendezvousMessage, PeerId, RpcId, RpcRequest, ServerFrame, SwarmId,
};
use epsilon_ui_model::{
    ArtifactSource, SurfaceCapabilities, UiEffect, UiIntent, UiModel, UiUpdate, UiWireInput,
};
use serde::Deserialize;
use serde_json::json;

use crate::rendezvous_crypto::{
    AEAD_NONCE_LEN, AeadRendezvousCodec, QueuedNonceProvider, WasmOwnerKeyPair, hash_swarm_id,
};
use crate::state::RendezvousPairingView;
use crate::transport::{ActiveModal, PlaintextJsonCodec, QueueTransport, UiEvent};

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
    pub model: UiModel,
    outgoing_requests: Vec<RpcRequest>,
    host_effects: Vec<serde_json::Value>,
    dirty_mask: u32,
    next_sub_rpc_id: u64,
    nonces: Arc<QueuedNonceProvider>,
    rendezvous_codec: Option<AeadRendezvousCodec<Arc<QueuedNonceProvider>>>,
    last_html: String,
    last_outgoing: String,
    last_host_effects: String,
    last_sealed: String,
}

impl Default for WasmHostBridge {
    fn default() -> Self {
        Self {
            model: UiModel::new(SurfaceCapabilities::web(), 0),
            outgoing_requests: Vec::new(),
            host_effects: Vec::new(),
            dirty_mask: crate::state::DIRTY_ALL_SECTIONS,
            next_sub_rpc_id: 1,
            nonces: Arc::new(QueuedNonceProvider::new()),
            rendezvous_codec: None,
            last_html: String::new(),
            last_outgoing: String::new(),
            last_host_effects: String::new(),
            last_sealed: String::new(),
        }
    }
}

impl WasmHostBridge {
    /// Borrow the underlying canonical [`crate::state::WebUiState`].
    pub fn state(&self) -> &crate::state::WebUiState {
        self.model.state()
    }

    /// Mutably borrow the underlying canonical [`crate::state::WebUiState`].
    pub fn state_mut(&mut self) -> &mut crate::state::WebUiState {
        self.model.state_mut()
    }

    /// Reset state and queue initial bootstrap RPC requests via [`UiModel::bootstrap`].
    pub fn init(&mut self) {
        self.model = UiModel::new(SurfaceCapabilities::web(), 0);
        self.outgoing_requests.clear();
        self.host_effects.clear();
        self.dirty_mask = 0;
        self.next_sub_rpc_id = 1;
        self.nonces = Arc::new(QueuedNonceProvider::new());
        self.rendezvous_codec = None;
        let update = self.model.bootstrap();
        self.absorb_update(update);
        self.last_html.clear();
        self.last_outgoing.zeroize();
        self.last_host_effects.clear();
        self.last_sealed.clear();
    }

    /// Absorb a [`UiUpdate`] emitted by [`UiModel`]: accumulate dirty section bits and
    /// translate [`UiEffect`] commands into WebSocket JSON-RPC requests or host effects.
    fn absorb_update(&mut self, update: UiUpdate) {
        self.dirty_mask |= update.dirty.bits();
        for effect in update.effects {
            match effect {
                UiEffect::RpcCall {
                    id, method, params, ..
                } => {
                    self.outgoing_requests
                        .push(RpcRequest::new(RpcId::Number(id), method, params));
                }
                UiEffect::SubscribeEvents {
                    scope, after_seq, ..
                } => {
                    let sub_id = format!("sub-{}", self.next_sub_rpc_id);
                    self.next_sub_rpc_id = self.next_sub_rpc_id.saturating_add(1);
                    let params = if matches!(scope, EventScope::Session(_)) {
                        json!({
                            "scope": scope,
                            "after_seq": after_seq,
                            "replace_session": true,
                        })
                    } else {
                        json!({
                            "scope": scope,
                            "after_seq": after_seq,
                        })
                    };
                    self.outgoing_requests.push(RpcRequest::new(
                        RpcId::String(sub_id),
                        "events.subscribe",
                        params,
                    ));
                }
                UiEffect::UnsubscribeEvents { scope, .. } => {
                    let sub_id = format!("unsub-{}", self.next_sub_rpc_id);
                    self.next_sub_rpc_id = self.next_sub_rpc_id.saturating_add(1);
                    self.outgoing_requests.push(RpcRequest::new(
                        RpcId::String(sub_id),
                        "events.unsubscribe",
                        json!({ "scope": scope }),
                    ));
                }
                UiEffect::CopyToClipboard { text } => {
                    self.host_effects.push(json!({
                        "effect": "copy_to_clipboard",
                        "text": text,
                    }));
                }
                UiEffect::RequestFilePreview { source } => {
                    let (uri, title) = match source {
                        ArtifactSource::WorkspaceFile {
                            path, line_anchor, ..
                        } => {
                            let u = match line_anchor {
                                Some(line) => format!("epsilon://ws/{path}#L{line}"),
                                None => format!("epsilon://ws/{path}"),
                            };
                            (Some(u), Some(path))
                        }
                        ArtifactSource::BoardArtifactCard { uri, title, .. } => {
                            (Some(uri), Some(title))
                        }
                        ArtifactSource::SpilledLog { .. } | ArtifactSource::GitDiff { .. } => {
                            (None, None)
                        }
                    };
                    if let Some(u) = uri {
                        let mut transport = QueueTransport::<PlaintextJsonCodec>::default();
                        self.model.state_mut().handle_ui_event(
                            UiEvent::OpenFileRef { uri: u, title },
                            &mut transport,
                        );
                        self.outgoing_requests
                            .extend(transport.drain_outgoing_requests());
                        self.dirty_mask |= self.model.state_mut().take_dirty_mask();
                    }
                }
                UiEffect::SignApprovalDecision { .. }
                | UiEffect::PersistPref { .. }
                | UiEffect::NotifyUser { .. }
                | UiEffect::HapticFeedback { .. }
                | UiEffect::Voice { .. } => {}
            }
        }
    }

    /// Feed a raw UTF-8 JSON `ServerFrame` into [`UiModel::apply_wire`].
    pub fn handle_server_frame_str(&mut self, json_str: &str) -> Result<(), i32> {
        let frame: ServerFrame = serde_json::from_str(json_str).map_err(|_| ABI_ERR_JSON)?;
        let update = self.model.apply_wire(UiWireInput::ServerFrame {
            peer_id: None,
            frame,
        });
        self.absorb_update(update);
        Ok(())
    }

    /// Feed a raw UTF-8 JSON [`UiEvent`] into [`UiModel`].
    pub fn handle_ui_event_str(&mut self, json_str: &str) -> Result<(), i32> {
        let event: UiEvent = serde_json::from_str(json_str).map_err(|_| ABI_ERR_JSON)?;
        if matches!(event, UiEvent::DisconnectRendezvous) {
            self.rendezvous_codec = None;
            self.last_sealed.clear();
        }
        match event {
            UiEvent::ConnectionChanged { status } => {
                let u1 = self
                    .model
                    .dispatch(UiIntent::Ui(UiEvent::ConnectionChanged {
                        status: status.clone(),
                    }));
                self.absorb_update(u1);
                let u2 = self.model.apply_wire(UiWireInput::ConnectionChanged {
                    peer_id: None,
                    status,
                });
                self.absorb_update(u2);
            }
            other => {
                let update = self.model.dispatch(UiIntent::Ui(other));
                self.absorb_update(update);
            }
        }
        Ok(())
    }

    /// Feed a raw UTF-8 JSON [`UiIntent`] directly into [`UiModel::dispatch`]
    /// (IUI reactive intents, Onboarding Stage 0–3 intents, v3 mobile pairing intents).
    pub fn handle_ui_intent_str(&mut self, json_str: &str) -> Result<(), i32> {
        let intent: UiIntent = serde_json::from_str(json_str).map_err(|_| ABI_ERR_JSON)?;
        let update = self.model.dispatch(intent);
        self.absorb_update(update);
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
    /// stores only non-secret metadata in `self.model.state().rendezvous_pairing` so zero
    /// secret material can ever appear in rendered DOM.
    pub fn configure_rendezvous_pairing_str(&mut self, input: &str) -> Result<(), i32> {
        const REJECTED_BANNER: &str =
            "Pairing rejected: invalid zero-knowledge pairing URI or fields.";
        let trimmed = input.trim();
        let (bundle, sender_peer, now_ms) = if trimmed.starts_with("epsilon-pair://") {
            let bundle = MobilePairingBundle::from_pairing_uri(trimmed).map_err(|_| {
                self.model.state_mut().set_error_banner(REJECTED_BANNER);
                self.dirty_mask |= crate::state::DIRTY_HEADER;
                ABI_ERR_CRYPTO
            })?;
            (bundle, PeerId::from("mobile_owner_browser"), 0u64)
        } else {
            let parsed: ConfigureRendezvousInput = serde_json::from_str(trimmed).map_err(|_| {
                self.model.state_mut().set_error_banner(REJECTED_BANNER);
                self.dirty_mask |= crate::state::DIRTY_HEADER;
                ABI_ERR_JSON
            })?;
            let sender = parsed
                .sender_peer
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .unwrap_or("mobile_owner_browser");
            let sender_peer = PeerId::parse(sender).map_err(|_| {
                self.model.state_mut().set_error_banner(REJECTED_BANNER);
                self.dirty_mask |= crate::state::DIRTY_HEADER;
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
                    self.model.state_mut().set_error_banner(REJECTED_BANNER);
                    self.dirty_mask |= crate::state::DIRTY_HEADER;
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
                    self.model.state_mut().set_error_banner(REJECTED_BANNER);
                    self.dirty_mask |= crate::state::DIRTY_HEADER;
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
        let st = self.model.state_mut();
        st.rendezvous_pairing = Some(view);
        st.active_modal = ActiveModal::None;
        st.set_info_banner(
            "Zero-Knowledge Rendezvous paired (SwarmKey held strictly in WASM memory).",
        );
        self.dirty_mask |= crate::state::DIRTY_MODAL
            | crate::state::DIRTY_SHELL
            | crate::state::DIRTY_HEADER
            | crate::state::DIRTY_SIDEBAR
            | crate::state::DIRTY_ONBOARDING;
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

    /// Render the current HTML directly from [`UiModel`] into the internal output buffer.
    pub fn render_html_buf(&mut self) -> &str {
        self.dirty_mask = 0;
        let _ = self.model.state_mut().take_dirty_mask();
        self.last_html = crate::html::render_model_app_html(&self.model);
        &self.last_html
    }

    /// Render a single targeted region directly from [`UiModel`] (`DOM-1`/`DOM-5`).
    pub fn render_region_buf(&mut self, region: u32) -> &str {
        self.last_html = crate::html::render_model_region_html(&self.model, region);
        &self.last_html
    }

    /// Consume and return the accumulated dirty-region bitmask.
    pub fn take_dirty_mask(&mut self) -> u32 {
        let state_mask = self.model.state_mut().take_dirty_mask();
        let out = self.dirty_mask | state_mask;
        self.dirty_mask = 0;
        out
    }

    /// True if any outgoing RPC requests are waiting to be flushed.
    pub fn has_outgoing(&self) -> bool {
        !self.outgoing_requests.is_empty()
    }

    /// Drain all queued outgoing JSON-RPC requests as a JSON array into the internal buffer.
    pub fn take_outgoing_json_buf(&mut self) -> &str {
        self.last_outgoing.zeroize();
        let requests = std::mem::take(&mut self.outgoing_requests);
        self.last_outgoing = serde_json::to_string(&requests).unwrap_or_else(|_| "[]".to_owned());
        &self.last_outgoing
    }

    /// Zeroize and clear the buffered outgoing JSON-RPC payload immediately after the host
    /// copies it out (so sensitive RPC payloads like `daemon.configure_provider` API keys do
    /// not linger in WASM linear memory).
    pub fn clear_last_outgoing(&mut self) {
        self.last_outgoing.zeroize();
    }

    /// Drain queued non-RPC host effects (e.g. clipboard copies from IUI handlers).
    pub fn take_host_effects_json_buf(&mut self) -> &str {
        let effects = std::mem::take(&mut self.host_effects);
        self.last_host_effects =
            serde_json::to_string(&effects).unwrap_or_else(|_| "[]".to_owned());
        &self.last_host_effects
    }

    /// Pointer/length accessors for linear-memory readers.
    pub fn last_html_bytes(&self) -> &[u8] {
        self.last_html.as_bytes()
    }

    pub fn last_outgoing_bytes(&self) -> &[u8] {
        self.last_outgoing.as_bytes()
    }

    pub fn last_host_effects_bytes(&self) -> &[u8] {
        self.last_host_effects.as_bytes()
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

    /// Feed a UTF-8 JSON `ServerFrame` from WASM linear memory into `UiModel`.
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

    /// Feed a UTF-8 JSON `UiEvent` from WASM linear memory into `UiModel`.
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

    /// Feed a UTF-8 JSON `UiIntent` from WASM linear memory into `UiModel`.
    #[unsafe(no_mangle)]
    pub extern "C" fn handle_ui_intent(ptr: *const u8, len: usize) -> i32 {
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
        with_bridge(|b| match b.handle_ui_intent_str(text) {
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

    /// Zeroize and clear the buffered outgoing JSON-RPC bytes immediately after host copy-out.
    #[unsafe(no_mangle)]
    pub extern "C" fn clear_last_outgoing() {
        with_bridge(|b| b.clear_last_outgoing());
    }

    /// Drain host side effects (such as clipboard copies from IUI handlers) as a JSON array.
    #[unsafe(no_mangle)]
    pub extern "C" fn take_host_effects_json() -> usize {
        with_bridge(|b| b.take_host_effects_json_buf().len())
    }

    /// Pointer to the UTF-8 JSON bytes produced by the most recent `take_host_effects_json` call.
    #[unsafe(no_mangle)]
    pub extern "C" fn last_host_effects_ptr() -> *const u8 {
        with_bridge(|b| b.last_host_effects_bytes().as_ptr())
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

impl Drop for WasmHostBridge {
    fn drop(&mut self) {
        self.last_outgoing.zeroize();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use epsilon_proto::SessionId;

    #[test]
    fn subscribe_session_events_includes_replace_session_true() {
        let mut bridge = WasmHostBridge::default();
        bridge.init();
        let _ = bridge.take_outgoing_json_buf();

        let update = UiUpdate {
            dirty: epsilon_ui_model::DirtySections::default(),
            patches: Vec::new(),
            effects: vec![
                UiEffect::SubscribeEvents {
                    target_peer: None,
                    scope: EventScope::Session(SessionId::from("sess-42")),
                    after_seq: 7,
                },
                UiEffect::SubscribeEvents {
                    target_peer: None,
                    scope: EventScope::Global,
                    after_seq: 0,
                },
            ],
        };
        bridge.absorb_update(update);

        let reqs: Vec<RpcRequest> =
            serde_json::from_str(bridge.take_outgoing_json_buf()).expect("valid json");
        assert_eq!(reqs.len(), 2);
        assert_eq!(reqs[0].method, "events.subscribe");
        assert_eq!(reqs[0].params["replace_session"], json!(true));
        assert_eq!(reqs[0].params["after_seq"], json!(7));

        assert_eq!(reqs[1].method, "events.subscribe");
        assert!(reqs[1].params.get("replace_session").is_none());
    }

    #[test]
    fn configure_rendezvous_pairing_rejects_invalid_sender_peer_fail_closed() {
        let mut bridge = WasmHostBridge::default();
        bridge.init();
        let _ = bridge.take_dirty_mask();

        let bad_json = json!({
            "sender_peer": "invalid peer with spaces/../../",
            "rendezvous_url": "https://relay.example.com",
            "swarm_id": "swarm-1",
            "target_peer_id": "peer-host-1",
            "swarm_key_hex": "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
        })
        .to_string();

        let err = bridge
            .configure_rendezvous_pairing_str(&bad_json)
            .expect_err("invalid sender PeerId MUST be rejected");
        assert_eq!(err, ABI_ERR_CRYPTO);
        assert_ne!(bridge.take_dirty_mask() & crate::state::DIRTY_HEADER, 0);
        assert!(bridge.rendezvous_codec().is_none());
    }

    #[test]
    fn request_file_preview_uses_canonical_epsilon_ws_authority() {
        let mut bridge = WasmHostBridge::default();
        bridge.init();
        let _ = bridge.take_outgoing_json_buf();
        bridge.model.state_mut().active_session_id = Some(SessionId::from("sess-42"));

        bridge.absorb_update(UiUpdate {
            dirty: epsilon_ui_model::DirtySections::default(),
            patches: Vec::new(),
            effects: vec![UiEffect::RequestFilePreview {
                source: ArtifactSource::WorkspaceFile {
                    project: None,
                    path: "crates/epsilon-web-ui/src/lib.rs".to_owned(),
                    line_anchor: Some(42),
                },
            }],
        });

        let reqs: Vec<RpcRequest> =
            serde_json::from_str(bridge.take_outgoing_json_buf()).expect("valid json");
        assert_eq!(reqs.len(), 1);
        assert_eq!(reqs[0].method, "file.read");
        assert_eq!(bridge.model.state().artifact_drawer.error, None);
        assert_eq!(
            bridge.model.state().artifact_drawer.tabs[0].line_start,
            Some(42)
        );
        let serialized = serde_json::to_string(&reqs).unwrap();
        assert!(!serialized.contains("epsilon://workspace/"));
        assert!(serialized.contains("crates/epsilon-web-ui/src/lib.rs"));
    }

    #[test]
    fn clear_last_outgoing_scrubs_provider_secret_buffer() {
        let mut bridge = WasmHostBridge::default();
        bridge.init();
        let _ = bridge.take_outgoing_json_buf();

        let secret = "AIzaSySecretKeyShouldNotLinger999";
        bridge
            .handle_ui_intent_str(
                &json!({
                    "intent": "configure_provider_keys",
                    "gemini_api_key": secret,
                    "default_model": "gemini-2.5-pro"
                })
                .to_string(),
            )
            .expect("intent ok");

        let outgoing = bridge.take_outgoing_json_buf().to_owned();
        assert!(outgoing.contains("daemon.configure_provider"));
        assert!(outgoing.contains(secret));

        bridge.clear_last_outgoing();
        assert!(bridge.last_outgoing_bytes().is_empty());
    }
}
