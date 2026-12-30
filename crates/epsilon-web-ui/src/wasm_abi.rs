//! Minimal zero-framework WASM linear-memory ABI (`[D55]`, `[D49]`, `[D52]`, `[D70]`, `ADR 0025`, `ADR 0026`).
//!
//! Wraps the canonical Layer-5 [`UiModel`] directly so the Web WASM client is a strict
//! thin renderer over `IuiView`, `OnboardingView`, and `WebUiState`, dispatching typed
//! [`UiIntent`] and [`UiEvent`] payloads with zero duplicated reactive or onboarding logic.

use std::sync::Arc;

use epsilon_crypto::{
    Ed25519Verifier, PwaReleaseManifest, PwaReleaseSignature, Zeroize,
    canonical_webauthn_approval_digest, compute_webauthn_approval_challenge_b64url, decode_base64,
    verify_asset_digest, verify_pwa_release_manifest,
};
use epsilon_proto::{
    ApprovalDecisionKind, EventScope, MOBILE_PAIRING_BUNDLE_VERSION, MobilePairingBundle,
    MobileRendezvousMessage, PeerId, RpcId, RpcRequest, ServerFrame, SwarmId, TransportPath,
};
use epsilon_ui_model::{
    ArtifactSource, PwaPendingUpdate, PwaReleaseVerification, RelayFailoverState,
    SurfaceCapabilities, UiEffect, UiIntent, UiModel, UiTrustMode, UiUpdate, UiWireInput,
};
use serde::{Deserialize, Serialize};
use serde_json::json;

use crate::noise_client::{
    NoiseBeginHandshakeRequest, NoiseClientManager, NoiseDecryptFrameRequest,
    NoiseEncryptRpcRequest, NoiseFinishHandshakeRequest, Spake2BeginWebPairRequest,
    Spake2FinishWebPairRequest,
};
use crate::rendezvous_crypto::{
    AEAD_NONCE_LEN, AeadRendezvousCodec, QueuedNonceProvider, WasmOwnerKeyPair, hash_swarm_id,
};
use crate::state::RendezvousPairingView;
use crate::transport::{
    ActiveModal, ConnectionStatus, PlaintextJsonCodec, QueueTransport, UiEvent,
};

/// Outgoing JSON-RPC request emitted from WASM ABI with optional explicit multi-peer target.
///
/// When `target_peer` is `None` (legacy local `epsilon web` daemon bridge), `target_peer` is
/// omitted via `skip_serializing_if` so the serialized JSON matches bare [`RpcRequest`] 100%.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RoutedOutgoingRpc {
    #[serde(flatten)]
    pub request: RpcRequest,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_peer: Option<PeerId>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PeerConnectionStateInput {
    status: ConnectionStatus,
    #[serde(default)]
    transport_path: Option<TransportPath>,
}

#[derive(Deserialize)]
#[serde(untagged)]
enum SetTrustModeInput {
    Wrapped {
        trust_mode: UiTrustMode,
        #[serde(default)]
        direct_multi_peer_mode: Option<bool>,
    },
    Direct(UiTrustMode),
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct VerifyPwaReleaseManifestInput {
    manifest_json: String,
    signature_json: String,
    expected_pubkey_hex: String,
    #[serde(default = "default_min_epoch")]
    min_epoch: u64,
    #[serde(default)]
    apply_to_state: bool,
}

fn default_min_epoch() -> u64 {
    1
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct VerifyPwaAssetDigestInput {
    manifest_json: String,
    asset_path: String,
    asset_b64: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SetPwaReleaseStatusInput {
    release: PwaReleaseVerification,
    #[serde(default)]
    pending_update: Option<PwaPendingUpdate>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ComputeWebAuthnChallengeInput {
    swarm_id: SwarmId,
    card_id: String,
    approval_id: String,
    dispatch_id: String,
    payload_sha256: String,
    action: String,
    #[serde(default)]
    target_peer_id: Option<PeerId>,
}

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
    outgoing_requests: Vec<RoutedOutgoingRpc>,
    host_effects: Vec<serde_json::Value>,
    dirty_mask: u32,
    next_sub_rpc_id: u64,
    nonces: Arc<QueuedNonceProvider>,
    rendezvous_codec: Option<AeadRendezvousCodec<Arc<QueuedNonceProvider>>>,
    noise: NoiseClientManager,
    last_html: String,
    last_outgoing: String,
    last_host_effects: String,
    last_sealed: String,
    last_crypto_result: String,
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
            noise: NoiseClientManager::new(),
            last_html: String::new(),
            last_outgoing: String::new(),
            last_host_effects: String::new(),
            last_sealed: String::new(),
            last_crypto_result: String::new(),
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
        self.noise = NoiseClientManager::new();
        let update = self.model.bootstrap();
        self.absorb_update(update);
        self.last_html.clear();
        self.last_outgoing.zeroize();
        self.last_host_effects.clear();
        self.last_sealed.clear();
        self.last_crypto_result.zeroize();
    }

    /// Absorb a [`UiUpdate`] emitted by [`UiModel`]: accumulate dirty section bits and
    /// translate [`UiEffect`] commands into WebSocket JSON-RPC requests or host effects.
    pub fn absorb_update(&mut self, update: UiUpdate) {
        self.dirty_mask |= update.dirty.bits();
        for effect in update.effects {
            match effect {
                UiEffect::RpcCall {
                    id,
                    target_peer,
                    method,
                    params,
                    ..
                } => {
                    self.outgoing_requests.push(RoutedOutgoingRpc {
                        request: RpcRequest::new(RpcId::Number(id), method, params),
                        target_peer,
                    });
                }
                UiEffect::SubscribeEvents {
                    target_peer,
                    scope,
                    after_seq,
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
                    self.outgoing_requests.push(RoutedOutgoingRpc {
                        request: RpcRequest::new(RpcId::String(sub_id), "events.subscribe", params),
                        target_peer,
                    });
                }
                UiEffect::UnsubscribeEvents { target_peer, scope } => {
                    let sub_id = format!("unsub-{}", self.next_sub_rpc_id);
                    self.next_sub_rpc_id = self.next_sub_rpc_id.saturating_add(1);
                    self.outgoing_requests.push(RoutedOutgoingRpc {
                        request: RpcRequest::new(
                            RpcId::String(sub_id),
                            "events.unsubscribe",
                            json!({ "scope": scope }),
                        ),
                        target_peer,
                    });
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
                        self.outgoing_requests.extend(
                            transport
                                .drain_outgoing_requests()
                                .into_iter()
                                .map(|request| RoutedOutgoingRpc {
                                    request,
                                    target_peer: None,
                                }),
                        );
                        self.dirty_mask |= self.model.state_mut().take_dirty_mask();
                    }
                }
                UiEffect::SignApprovalDecision {
                    approval_id,
                    dispatch_id,
                    payload_sha256_hex,
                    target_peer,
                    decision,
                    reason,
                } => {
                    self.host_effects.push(json!({
                        "effect": "sign_approval_decision",
                        "approval_id": approval_id,
                        "dispatch_id": dispatch_id,
                        "payload_sha256_hex": payload_sha256_hex,
                        "target_peer": target_peer,
                        "decision": decision,
                        "reason": reason,
                    }));
                }
                UiEffect::NotifyUser {
                    id,
                    title,
                    body,
                    urgent,
                } => {
                    self.host_effects.push(json!({
                        "effect": "notify_user",
                        "id": id,
                        "title": title,
                        "body": body,
                        "urgent": urgent,
                    }));
                }
                UiEffect::PersistPref { .. }
                | UiEffect::HapticFeedback { .. }
                | UiEffect::Voice { .. } => {}
            }
        }
    }

    /// Feed a raw UTF-8 JSON `ServerFrame` into [`UiModel::apply_wire`] for the local daemon (`peer_id: None`).
    pub fn handle_server_frame_str(&mut self, json_str: &str) -> Result<(), i32> {
        self.handle_server_frame_for_peer_str(None, json_str)
    }

    /// Feed a raw UTF-8 JSON `ServerFrame` into [`UiModel::apply_wire`] tagged with an optional `PeerId`.
    pub fn handle_server_frame_for_peer_str(
        &mut self,
        peer_id: Option<&str>,
        json_str: &str,
    ) -> Result<(), i32> {
        let parsed_peer = match peer_id.map(str::trim).filter(|s| !s.is_empty()) {
            Some(raw) => Some(PeerId::parse(raw).map_err(|_| ABI_ERR_JSON)?),
            None => None,
        };
        let frame: ServerFrame = serde_json::from_str(json_str).map_err(|_| ABI_ERR_JSON)?;
        let update = self.model.apply_wire(UiWireInput::ServerFrame {
            peer_id: parsed_peer,
            frame,
        });
        self.absorb_update(update);
        Ok(())
    }

    /// Update per-peer (or local) connection lifecycle and live [`TransportPath`] inside [`UiModel`].
    pub fn set_peer_connection_state_str(
        &mut self,
        peer_id: Option<&str>,
        state_json: &str,
    ) -> Result<(), i32> {
        let parsed_peer = match peer_id.map(str::trim).filter(|s| !s.is_empty()) {
            Some(raw) => Some(PeerId::parse(raw).map_err(|_| ABI_ERR_JSON)?),
            None => None,
        };
        let parsed: PeerConnectionStateInput =
            serde_json::from_str(state_json).map_err(|_| ABI_ERR_JSON)?;
        if matches!(
            parsed.status,
            ConnectionStatus::Disconnected { .. } | ConnectionStatus::Reconnecting { .. }
        ) && let Some(ref pid) = parsed_peer
        {
            let route = match parsed.transport_path {
                Some(TransportPath::Local) => Some(crate::noise_client::PeerRouteKind::LoopbackWs),
                Some(TransportPath::Relay) => Some(crate::noise_client::PeerRouteKind::RelayWss),
                _ => None,
            };
            self.noise.drop_route(pid, route);
        }
        let update = self.model.apply_wire(UiWireInput::ConnectionChanged {
            peer_id: parsed_peer,
            status: parsed.status,
            transport_path: parsed.transport_path,
        });
        self.absorb_update(update);
        Ok(())
    }

    /// Set the honest active [`UiTrustMode`] (and optional `direct_multi_peer_mode`) from JSON.
    pub fn set_trust_mode_str(&mut self, json_str: &str) -> Result<(), i32> {
        let parsed: SetTrustModeInput = serde_json::from_str(json_str).map_err(|_| ABI_ERR_JSON)?;
        let (trust_mode, direct_multi_peer_mode) = match parsed {
            SetTrustModeInput::Wrapped {
                trust_mode,
                direct_multi_peer_mode,
            } => (trust_mode, direct_multi_peer_mode),
            SetTrustModeInput::Direct(trust_mode) => (trust_mode, None),
        };
        let update = self.model.dispatch(UiIntent::SetTrustMode {
            trust_mode,
            direct_multi_peer_mode,
        });
        self.absorb_update(update);
        Ok(())
    }

    /// Update TOFU-pinned PWA release verification status and optional staged upgrade banner.
    pub fn set_pwa_release_status_str(&mut self, json_str: &str) -> Result<(), i32> {
        let parsed: SetPwaReleaseStatusInput =
            serde_json::from_str(json_str).map_err(|_| ABI_ERR_JSON)?;
        let update = self.model.dispatch(UiIntent::SetPwaReleaseStatus {
            release: parsed.release,
            pending_update: parsed.pending_update,
        });
        self.absorb_update(update);
        Ok(())
    }

    /// Update ordered `[coordA, coordB]` blind relay failover telemetry and active relay label.
    pub fn set_relay_failover_status_str(&mut self, json_str: &str) -> Result<(), i32> {
        let parsed: RelayFailoverState =
            serde_json::from_str(json_str).map_err(|_| ABI_ERR_JSON)?;
        let update = self.model.dispatch(UiIntent::SetRelayFailoverStatus {
            relay_failover: parsed,
        });
        self.absorb_update(update);
        Ok(())
    }

    /// Deterministically verify a signed `release-manifest.json` + `.sig` against a TOFU-pinned
    /// Ed25519 pubkey and monotonic `min_epoch`, storing JSON output in `last_crypto_result`.
    pub fn verify_pwa_release_manifest_str(&mut self, json_str: &str) -> Result<&str, i32> {
        self.last_crypto_result.zeroize();
        let req: VerifyPwaReleaseManifestInput =
            serde_json::from_str(json_str).map_err(|_| ABI_ERR_JSON)?;
        let manifest: PwaReleaseManifest = match serde_json::from_str(&req.manifest_json) {
            Ok(m) => m,
            Err(err) => {
                if req.apply_to_state {
                    let update = self.model.dispatch(UiIntent::SetPwaReleaseStatus {
                        release: PwaReleaseVerification::Unverified,
                        pending_update: None,
                    });
                    self.absorb_update(update);
                }
                self.last_crypto_result = json!({
                    "ok": false,
                    "error": format!("invalid manifest JSON: {err}"),
                    "status_label": "Unverified",
                })
                .to_string();
                return Ok(&self.last_crypto_result);
            }
        };
        let signature: PwaReleaseSignature = match serde_json::from_str(&req.signature_json) {
            Ok(s) => s,
            Err(err) => {
                if req.apply_to_state {
                    let update = self.model.dispatch(UiIntent::SetPwaReleaseStatus {
                        release: PwaReleaseVerification::Unverified,
                        pending_update: None,
                    });
                    self.absorb_update(update);
                }
                self.last_crypto_result = json!({
                    "ok": false,
                    "error": format!("invalid signature JSON: {err}"),
                    "status_label": "Unverified",
                })
                .to_string();
                return Ok(&self.last_crypto_result);
            }
        };

        // Ensure raw manifest JSON matches exact canonical serialization bytes.
        let canonical_ok = manifest
            .canonical_bytes()
            .is_ok_and(|c| c == req.manifest_json.as_bytes());
        if !canonical_ok {
            if req.apply_to_state {
                let update = self.model.dispatch(UiIntent::SetPwaReleaseStatus {
                    release: PwaReleaseVerification::Unverified,
                    pending_update: None,
                });
                self.absorb_update(update);
            }
            self.last_crypto_result = json!({
                "ok": false,
                "error": "manifest JSON is not in canonical byte form",
                "status_label": "Unverified",
            })
            .to_string();
            return Ok(&self.last_crypto_result);
        }

        match verify_pwa_release_manifest(
            &manifest,
            &signature,
            &req.expected_pubkey_hex,
            req.min_epoch,
            &Ed25519Verifier,
        ) {
            Ok(()) => {
                let status = PwaReleaseVerification::Verified {
                    version: manifest.version.clone(),
                    epoch: manifest.epoch,
                    release_pubkey_hex: manifest.release_pubkey_hex.clone(),
                };
                let label = status.diagnostic_label();
                if req.apply_to_state {
                    let update = self.model.dispatch(UiIntent::SetPwaReleaseStatus {
                        release: status,
                        pending_update: None,
                    });
                    self.absorb_update(update);
                }
                self.last_crypto_result = json!({
                    "ok": true,
                    "version": manifest.version,
                    "epoch": manifest.epoch,
                    "release_pubkey_hex": manifest.release_pubkey_hex,
                    "status_label": label,
                })
                .to_string();
                Ok(&self.last_crypto_result)
            }
            Err(err) => {
                if req.apply_to_state {
                    let update = self.model.dispatch(UiIntent::SetPwaReleaseStatus {
                        release: PwaReleaseVerification::Unverified,
                        pending_update: None,
                    });
                    self.absorb_update(update);
                }
                self.last_crypto_result = json!({
                    "ok": false,
                    "error": err.to_string(),
                    "status_label": "Unverified",
                })
                .to_string();
                Ok(&self.last_crypto_result)
            }
        }
    }

    /// Deterministically verify one PWA asset's SHA-256 digest against a signed manifest.
    pub fn verify_pwa_asset_digest_str(&mut self, json_str: &str) -> Result<&str, i32> {
        self.last_crypto_result.zeroize();
        let req: VerifyPwaAssetDigestInput =
            serde_json::from_str(json_str).map_err(|_| ABI_ERR_JSON)?;
        let manifest: PwaReleaseManifest =
            serde_json::from_str(&req.manifest_json).map_err(|_| ABI_ERR_JSON)?;
        let bytes = decode_base64(&req.asset_b64).map_err(|_| ABI_ERR_CRYPTO)?;
        match verify_asset_digest(&manifest, &req.asset_path, &bytes) {
            Ok(()) => {
                self.last_crypto_result = json!({ "ok": true }).to_string();
                Ok(&self.last_crypto_result)
            }
            Err(err) => {
                self.last_crypto_result = json!({
                    "ok": false,
                    "error": err.to_string(),
                })
                .to_string();
                Ok(&self.last_crypto_result)
            }
        }
    }

    /// Compute the exact canonical WebAuthn `UV=1` approval challenge (`base64url` unpadded)
    /// binding all 7 approval governance fields for `navigator.credentials.get`.
    pub fn compute_webauthn_approval_challenge_str(&mut self, json_str: &str) -> Result<&str, i32> {
        self.last_crypto_result.zeroize();
        let req: ComputeWebAuthnChallengeInput =
            serde_json::from_str(json_str).map_err(|_| ABI_ERR_JSON)?;
        let digest = canonical_webauthn_approval_digest(
            &req.swarm_id,
            &req.card_id,
            &req.approval_id,
            &req.dispatch_id,
            &req.payload_sha256,
            &req.action,
            req.target_peer_id.as_ref(),
        );
        let challenge_b64url = compute_webauthn_approval_challenge_b64url(&digest);
        self.last_crypto_result = json!({
            "challenge_b64url": challenge_b64url,
        })
        .to_string();
        Ok(&self.last_crypto_result)
    }

    /// Push one fresh 32-byte CSPRNG seed (from `window.crypto.getRandomValues`) into WASM memory
    /// for `Noise_IK` or SPAKE2 ephemeral key generation.
    pub fn push_ephemeral_seed(&mut self, seed_bytes: &[u8]) -> Result<(), i32> {
        self.noise
            .push_ephemeral_seed(seed_bytes)
            .map_err(|_| ABI_ERR_CRYPTO)
    }

    /// Begin a `Noise_IK` handshake for a paired peer and store JSON output in `last_crypto_result`.
    pub fn noise_begin_handshake_str(&mut self, json_str: &str) -> Result<&str, i32> {
        self.last_crypto_result.zeroize();
        let req: NoiseBeginHandshakeRequest =
            serde_json::from_str(json_str).map_err(|_| ABI_ERR_JSON)?;
        let resp = self
            .noise
            .begin_handshake(req)
            .map_err(|_| ABI_ERR_CRYPTO)?;
        self.last_crypto_result = serde_json::to_string(&resp).map_err(|_| ABI_ERR_JSON)?;
        Ok(&self.last_crypto_result)
    }

    /// Complete a `Noise_IK` handshake, verifying daemon cert & Ed25519 signature, updating
    /// `UiModel`'s per-peer `TransportPath`, and storing JSON output in `last_crypto_result`.
    pub fn noise_finish_handshake_str(&mut self, json_str: &str) -> Result<&str, i32> {
        self.last_crypto_result.zeroize();
        let req: NoiseFinishHandshakeRequest =
            serde_json::from_str(json_str).map_err(|_| ABI_ERR_JSON)?;
        let resp = self
            .noise
            .finish_handshake(req)
            .map_err(|_| ABI_ERR_CRYPTO)?;
        // Only emit ConnectionChanged when this completion actually installs/promotes a route;
        // a late RelayWss superseded by an active LoopbackWs never downgrades UiModel.
        if !(resp.relay_stream_can_close && !resp.promoted_from_relay) {
            let update = self.model.apply_wire(UiWireInput::ConnectionChanged {
                peer_id: Some(resp.peer_id.clone()),
                status: ConnectionStatus::Connected,
                transport_path: Some(resp.transport_path),
            });
            self.absorb_update(update);
        }
        self.last_crypto_result = serde_json::to_string(&resp).map_err(|_| ABI_ERR_JSON)?;
        Ok(&self.last_crypto_result)
    }

    /// Encrypt one outbound JSON-RPC line into 3-lane `NoiseLane::RpcNdjson` ciphertext frame(s).
    pub fn noise_encrypt_rpc_str(&mut self, json_str: &str) -> Result<&str, i32> {
        self.last_crypto_result.zeroize();
        let req: NoiseEncryptRpcRequest =
            serde_json::from_str(json_str).map_err(|_| ABI_ERR_JSON)?;
        let resp = self.noise.encrypt_rpc(req).map_err(|_| ABI_ERR_CRYPTO)?;
        self.last_crypto_result = serde_json::to_string(&resp).map_err(|_| ABI_ERR_JSON)?;
        Ok(&self.last_crypto_result)
    }

    /// Decrypt an inbound `NoiseTransport` frame, automatically feeding decoded `ServerFrame`s
    /// into [`UiModel::apply_wire`] tagged with `Some(peer_id)`.
    pub fn noise_decrypt_frame_str(&mut self, json_str: &str) -> Result<&str, i32> {
        self.last_crypto_result.zeroize();
        let req: NoiseDecryptFrameRequest =
            serde_json::from_str(json_str).map_err(|_| ABI_ERR_JSON)?;
        let resp = self.noise.decrypt_frame(req).map_err(|_| ABI_ERR_CRYPTO)?;
        for frame_json in &resp.rpc_frames {
            let _ = self.handle_server_frame_for_peer_str(Some(resp.peer_id.as_str()), frame_json);
        }
        self.last_crypto_result = serde_json::to_string(&resp).map_err(|_| ABI_ERR_JSON)?;
        Ok(&self.last_crypto_result)
    }

    /// Begin SPAKE2 web browser pairing (`0x02` Frame 1).
    pub fn spake2_begin_web_pair_str(&mut self, json_str: &str) -> Result<&str, i32> {
        self.last_crypto_result.zeroize();
        let req: Spake2BeginWebPairRequest =
            serde_json::from_str(json_str).map_err(|_| ABI_ERR_JSON)?;
        let resp = self
            .noise
            .spake2_begin_web_pair(req)
            .map_err(|_| ABI_ERR_CRYPTO)?;
        self.last_crypto_result = serde_json::to_string(&resp).map_err(|_| ABI_ERR_JSON)?;
        Ok(&self.last_crypto_result)
    }

    /// Advance or complete SPAKE2 web browser pairing (Frame 2 -> Frame 3 + SAS, or Frame 4 -> bundle).
    pub fn spake2_finish_web_pair_str(&mut self, json_str: &str) -> Result<&str, i32> {
        self.last_crypto_result.zeroize();
        let req: Spake2FinishWebPairRequest =
            serde_json::from_str(json_str).map_err(|_| ABI_ERR_JSON)?;
        let resp = self
            .noise
            .spake2_finish_web_pair(req, &self.nonces)
            .map_err(|_| ABI_ERR_CRYPTO)?;
        self.last_crypto_result = serde_json::to_string(&resp).map_err(|_| ABI_ERR_JSON)?;
        Ok(&self.last_crypto_result)
    }

    /// Read bytes of the most recent Noise_IK / SPAKE2 crypto result buffer.
    pub fn last_crypto_result_bytes(&self) -> &[u8] {
        self.last_crypto_result.as_bytes()
    }

    /// Zeroize and clear the buffered crypto result immediately after host copy-out.
    pub fn clear_last_crypto_result(&mut self) {
        self.last_crypto_result.zeroize();
    }

    /// Borrow the underlying [`NoiseClientManager`] (useful for deterministic unit tests).
    pub fn noise_manager(&self) -> &NoiseClientManager {
        &self.noise
    }

    /// Feed a raw UTF-8 JSON [`UiEvent`] (or declarative `{"action": "..."}` DOM action payload)
    /// into [`UiModel`].
    pub fn handle_ui_event_str(&mut self, json_str: &str) -> Result<(), i32> {
        let event: UiEvent = match serde_json::from_str(json_str) {
            Ok(ev) => ev,
            Err(_) => {
                let raw: serde_json::Value =
                    serde_json::from_str(json_str).map_err(|_| ABI_ERR_JSON)?;
                let action = raw
                    .get("action")
                    .and_then(serde_json::Value::as_str)
                    .ok_or(ABI_ERR_JSON)?;
                crate::state::parse_dom_action(action, &raw).map_err(|_| ABI_ERR_JSON)?
            }
        };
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
                    transport_path: None,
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

    /// Feed a UTF-8 JSON `ServerFrame` tagged with an explicit `PeerId` into `UiModel`.
    #[unsafe(no_mangle)]
    pub extern "C" fn handle_server_frame_for_peer(
        peer_ptr: *const u8,
        peer_len: usize,
        frame_ptr: *const u8,
        frame_len: usize,
    ) -> i32 {
        if (peer_ptr.is_null() && peer_len > 0) || (frame_ptr.is_null() && frame_len > 0) {
            return ABI_ERR_UNINITIALIZED;
        }
        // SAFETY: host guarantees slices point to valid initialized WASM memory.
        let peer_slice = if peer_len == 0 {
            &[]
        } else {
            unsafe { std::slice::from_raw_parts(peer_ptr, peer_len) }
        };
        let frame_slice = if frame_len == 0 {
            &[]
        } else {
            unsafe { std::slice::from_raw_parts(frame_ptr, frame_len) }
        };
        let Ok(peer_str) = std::str::from_utf8(peer_slice) else {
            return ABI_ERR_UTF8;
        };
        let Ok(frame_str) = std::str::from_utf8(frame_slice) else {
            return ABI_ERR_UTF8;
        };
        let peer_opt = if peer_str.is_empty() {
            None
        } else {
            Some(peer_str)
        };
        with_bridge(
            |b| match b.handle_server_frame_for_peer_str(peer_opt, frame_str) {
                Ok(()) => ABI_OK,
                Err(code) => code,
            },
        )
    }

    /// Update per-peer (or local) connection state and live `TransportPath` inside `UiModel`.
    #[unsafe(no_mangle)]
    pub extern "C" fn set_peer_connection_state(
        peer_ptr: *const u8,
        peer_len: usize,
        state_ptr: *const u8,
        state_len: usize,
    ) -> i32 {
        if (peer_ptr.is_null() && peer_len > 0) || (state_ptr.is_null() && state_len > 0) {
            return ABI_ERR_UNINITIALIZED;
        }
        // SAFETY: host guarantees slices point to valid initialized WASM memory.
        let peer_slice = if peer_len == 0 {
            &[]
        } else {
            unsafe { std::slice::from_raw_parts(peer_ptr, peer_len) }
        };
        let state_slice = if state_len == 0 {
            &[]
        } else {
            unsafe { std::slice::from_raw_parts(state_ptr, state_len) }
        };
        let Ok(peer_str) = std::str::from_utf8(peer_slice) else {
            return ABI_ERR_UTF8;
        };
        let Ok(state_str) = std::str::from_utf8(state_slice) else {
            return ABI_ERR_UTF8;
        };
        let peer_opt = if peer_str.is_empty() {
            None
        } else {
            Some(peer_str)
        };
        with_bridge(
            |b| match b.set_peer_connection_state_str(peer_opt, state_str) {
                Ok(()) => ABI_OK,
                Err(code) => code,
            },
        )
    }

    /// Set the honest active `UiTrustMode` (and optional `direct_multi_peer_mode`) from JSON.
    #[unsafe(no_mangle)]
    pub extern "C" fn set_trust_mode(ptr: *const u8, len: usize) -> i32 {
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
        with_bridge(|b| match b.set_trust_mode_str(text) {
            Ok(()) => ABI_OK,
            Err(code) => code,
        })
    }

    /// Update PWA release manifest verification state and optional staged upgrade banner.
    #[unsafe(no_mangle)]
    pub extern "C" fn set_pwa_release_status(ptr: *const u8, len: usize) -> i32 {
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
        with_bridge(|b| match b.set_pwa_release_status_str(text) {
            Ok(()) => ABI_OK,
            Err(code) => code,
        })
    }

    /// Update ordered `[coordA, coordB]` blind relay failover status in WASM state.
    #[unsafe(no_mangle)]
    pub extern "C" fn set_relay_failover_status(ptr: *const u8, len: usize) -> i32 {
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
        with_bridge(|b| match b.set_relay_failover_status_str(text) {
            Ok(()) => ABI_OK,
            Err(code) => code,
        })
    }

    /// Verify a signed PWA release manifest + `.sig` against pinned pubkey & `min_epoch`.
    #[unsafe(no_mangle)]
    pub extern "C" fn verify_pwa_release_manifest(ptr: *const u8, len: usize) -> usize {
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
        with_bridge(|b| match b.verify_pwa_release_manifest_str(text) {
            Ok(out) => out.len(),
            Err(_) => 0,
        })
    }

    /// Verify one PWA asset SHA-256 digest against a signed manifest.
    #[unsafe(no_mangle)]
    pub extern "C" fn verify_pwa_asset_digest(ptr: *const u8, len: usize) -> usize {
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
        with_bridge(|b| match b.verify_pwa_asset_digest_str(text) {
            Ok(out) => out.len(),
            Err(_) => 0,
        })
    }

    /// Compute canonical WebAuthn `UV=1` approval challenge (`base64url`).
    #[unsafe(no_mangle)]
    pub extern "C" fn compute_webauthn_approval_challenge(ptr: *const u8, len: usize) -> usize {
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
        with_bridge(|b| match b.compute_webauthn_approval_challenge_str(text) {
            Ok(out) => out.len(),
            Err(_) => 0,
        })
    }

    /// Push one fresh 32-byte CSPRNG ephemeral seed (`crypto.getRandomValues(new Uint8Array(32))`)
    /// into WASM linear memory for `Noise_IK` or SPAKE2 handshakes.
    #[unsafe(no_mangle)]
    pub extern "C" fn push_ephemeral_seed(ptr: *const u8, len: usize) -> i32 {
        if ptr.is_null() && len > 0 {
            return ABI_ERR_UNINITIALIZED;
        }
        // SAFETY: host guarantees `(ptr, len)` points to valid initialized WASM memory.
        let slice = if len == 0 {
            &[]
        } else {
            unsafe { std::slice::from_raw_parts(ptr, len) }
        };
        with_bridge(|b| match b.push_ephemeral_seed(slice) {
            Ok(()) => ABI_OK,
            Err(code) => code,
        })
    }

    /// Begin a `Noise_IK` initiator handshake; returns UTF-8 JSON byte length (`0` on error).
    #[unsafe(no_mangle)]
    pub extern "C" fn noise_begin_handshake(ptr: *const u8, len: usize) -> usize {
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
        with_bridge(|b| match b.noise_begin_handshake_str(text) {
            Ok(out) => out.len(),
            Err(_) => 0,
        })
    }

    /// Finish a `Noise_IK` handshake; returns UTF-8 JSON byte length (`0` on error).
    #[unsafe(no_mangle)]
    pub extern "C" fn noise_finish_handshake(ptr: *const u8, len: usize) -> usize {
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
        with_bridge(|b| match b.noise_finish_handshake_str(text) {
            Ok(out) => out.len(),
            Err(_) => 0,
        })
    }

    /// Encrypt an outbound JSON-RPC line into 3-lane `Noise_IK` frame(s); returns JSON byte length.
    #[unsafe(no_mangle)]
    pub extern "C" fn noise_encrypt_rpc(ptr: *const u8, len: usize) -> usize {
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
        with_bridge(|b| match b.noise_encrypt_rpc_str(text) {
            Ok(out) => out.len(),
            Err(_) => 0,
        })
    }

    /// Decrypt an inbound `Noise_IK` frame and feed decoded RPC frames into `UiModel`.
    #[unsafe(no_mangle)]
    pub extern "C" fn noise_decrypt_frame(ptr: *const u8, len: usize) -> usize {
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
        with_bridge(|b| match b.noise_decrypt_frame_str(text) {
            Ok(out) => out.len(),
            Err(_) => 0,
        })
    }

    /// Begin SPAKE2 web browser pairing; returns UTF-8 JSON byte length (`0` on error).
    #[unsafe(no_mangle)]
    pub extern "C" fn spake2_begin_web_pair(ptr: *const u8, len: usize) -> usize {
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
        with_bridge(|b| match b.spake2_begin_web_pair_str(text) {
            Ok(out) => out.len(),
            Err(_) => 0,
        })
    }

    /// Advance or complete SPAKE2 web browser pairing; returns UTF-8 JSON byte length (`0` on error).
    #[unsafe(no_mangle)]
    pub extern "C" fn spake2_finish_web_pair(ptr: *const u8, len: usize) -> usize {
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
        with_bridge(|b| match b.spake2_finish_web_pair_str(text) {
            Ok(out) => out.len(),
            Err(_) => 0,
        })
    }

    /// Pointer to the UTF-8 JSON bytes produced by the most recent Noise_IK / SPAKE2 ABI call.
    #[unsafe(no_mangle)]
    pub extern "C" fn last_crypto_result_ptr() -> *const u8 {
        with_bridge(|b| b.last_crypto_result_bytes().as_ptr())
    }

    /// Zeroize and clear the buffered Noise_IK / SPAKE2 result immediately after host copy-out.
    #[unsafe(no_mangle)]
    pub extern "C" fn clear_last_crypto_result() {
        with_bridge(|b| b.clear_last_crypto_result());
    }
}

impl Drop for WasmHostBridge {
    fn drop(&mut self) {
        self.last_outgoing.zeroize();
        self.last_crypto_result.zeroize();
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

    #[test]
    fn wasm_abi_preserves_target_peer_roundtrip_and_peer_connection_paths() {
        let mut bridge = WasmHostBridge::default();
        bridge.init();
        let _ = bridge.take_outgoing_json_buf();

        let peer_a = PeerId::from("peer_alpha");
        let peer_b = PeerId::from("peer_beta");

        bridge
            .set_trust_mode_str(
                &json!({
                    "trust_mode": {
                        "mode": "hosted_origin_trusted",
                        "origin": "https://coord.example.com"
                    },
                    "direct_multi_peer_mode": true
                })
                .to_string(),
            )
            .expect("set trust mode");
        bridge
            .set_peer_connection_state_str(
                Some(peer_a.as_str()),
                r#"{"status":{"state":"connected"},"transport_path":"local"}"#,
            )
            .expect("connect peer_a");
        bridge
            .set_peer_connection_state_str(
                Some(peer_b.as_str()),
                r#"{"status":{"state":"connected"},"transport_path":"relay"}"#,
            )
            .expect("connect peer_b");

        assert_eq!(
            bridge.state().peer_transport_telemetry(&peer_a).0,
            TransportPath::Local
        );
        assert_eq!(
            bridge.state().peer_transport_telemetry(&peer_b).0,
            TransportPath::Relay
        );

        // Emit explicit RpcCall, SubscribeEvents, and UnsubscribeEvents with target_peer.
        bridge.absorb_update(UiUpdate {
            dirty: epsilon_ui_model::DirtySections::default(),
            patches: Vec::new(),
            effects: vec![
                UiEffect::RpcCall {
                    id: 77,
                    target_peer: Some(peer_a.clone()),
                    method: "daemon.info".to_owned(),
                    params: json!({}),
                    timeout_ms: None,
                },
                UiEffect::SubscribeEvents {
                    target_peer: Some(peer_b.clone()),
                    scope: EventScope::Global,
                    after_seq: 9,
                },
                UiEffect::UnsubscribeEvents {
                    target_peer: Some(peer_b.clone()),
                    scope: EventScope::Session(SessionId::from("sess-9")),
                },
            ],
        });

        let routed: Vec<RoutedOutgoingRpc> =
            serde_json::from_str(bridge.take_outgoing_json_buf()).expect("parse routed");
        assert_eq!(routed.len(), 3);
        assert_eq!(routed[0].target_peer, Some(peer_a));
        assert_eq!(routed[0].request.method, "daemon.info");
        assert_eq!(routed[1].target_peer, Some(peer_b.clone()));
        assert_eq!(routed[1].request.method, "events.subscribe");
        assert_eq!(routed[2].target_peer, Some(peer_b.clone()));
        assert_eq!(routed[2].request.method, "events.unsubscribe");

        // Feed a peer-tagged ServerFrame via handle_server_frame_for_peer_str.
        let frame_json = serde_json::to_string(&ServerFrame::event(epsilon_proto::EventEnvelope {
            seq: 11,
            scope: EventScope::Global,
            event: epsilon_proto::DaemonEvent::SnapshotCatchUp {
                scope: EventScope::Global,
                latest_seq: 11,
                snapshot: json!({}),
            },
        }))
        .unwrap();
        bridge
            .handle_server_frame_for_peer_str(Some(peer_b.as_str()), &frame_json)
            .expect("peer frame ok");
    }

    #[test]
    fn honest_trust_mode_badge_renders_all_three_modes_with_zero_inline_style() {
        let mut bridge = WasmHostBridge::default();
        bridge.init();
        bridge.state_mut().diagnostics_open = true;

        let cases = [
            (
                UiTrustMode::LocalDirectLoopback,
                "Local UI · Direct Loopback",
                "is-local-direct",
                false,
            ),
            (
                UiTrustMode::BlindRelayOnly {
                    relay_label: "relay.example.com".to_owned(),
                },
                "Local / Self-Hosted UI · Blind Relay Only (relay.example.com)",
                "is-blind-relay",
                false,
            ),
            (
                UiTrustMode::HostedOriginTrusted {
                    origin: "https://app.example.com".to_owned(),
                },
                "Hosted UI · Origin-Trusted (https://app.example.com)",
                "is-hosted-origin",
                true,
            ),
        ];

        for (mode, expected_label, expected_cls, expect_pairing_disclosure) in cases {
            bridge
                .set_trust_mode_str(&serde_json::to_string(&mode).unwrap())
                .expect("set trust mode");
            bridge.state_mut().active_modal = ActiveModal::PairMobile;
            let html = bridge.render_html_buf().to_owned();
            assert!(
                html.contains(expected_label),
                "HTML missing trust badge label '{expected_label}'"
            );
            assert!(
                html.contains(expected_cls),
                "HTML missing trust badge CSS class '{expected_cls}'"
            );
            assert!(
                !html.contains("style=\""),
                "CSP style-src 'self' violation: inline style attribute found in rendered HTML!"
            );
            if expect_pairing_disclosure {
                assert!(
                    html.contains("Origin code trust:"),
                    "HostedOriginTrusted pairing modal MUST explicitly disclose origin code trust"
                );
            }
        }
    }

    #[test]
    fn wasm_bridge_late_relay_never_downgrades_local_and_disconnect_enables_relay_fallback() {
        use crate::noise_client::NOISE_TUNNEL_PROTOCOL_VERSION;
        use epsilon_crypto::{
            DEFAULT_FLIGHT1_SKEW_MS, Ed25519KeyPair, NoiseFlight1Payload, NoiseFlight2Payload,
            NoiseIkResponder, X25519KeyPair, issue_root_node_cert,
        };
        use epsilon_proto::{NodeCertClaims, NodeTrustTier};

        let now_ms = 70_000u64;
        let ca = Ed25519KeyPair::from_secret_bytes(&[91u8; 32]);
        let client_ed = Ed25519KeyPair::from_secret_bytes(&[92u8; 32]);
        let daemon_ed = Ed25519KeyPair::from_secret_bytes(&[93u8; 32]);
        let client_x_secret = [94u8; 32];
        let daemon_x = X25519KeyPair::from_secret_bytes([95u8; 32]);
        let daemon_peer = daemon_ed.peer_id();

        let make_cert = |ed: &Ed25519KeyPair, id: &str| {
            issue_root_node_cert(
                NodeCertClaims {
                    cert_id: id.to_owned(),
                    peer_id: ed.peer_id(),
                    label: id.to_owned(),
                    trust_tier: NodeTrustTier::OwnerDevice,
                    can_enroll_ephemeral: false,
                    allowed_projects: Vec::new(),
                    delegation_depth: 0,
                    issuer_cert_id: None,
                    issued_at_ms: 1_000,
                    expires_at_ms: 1_000_000_000,
                },
                &ca,
            )
            .unwrap()
        };
        let client_cert = make_cert(&client_ed, "abi-client");
        let daemon_cert = make_cert(&daemon_ed, "abi-daemon");

        let respond = |f1_b64: &str, seed: [u8; 32], ts: u64| -> String {
            let f1 = epsilon_crypto::decode_base64(f1_b64).unwrap();
            let mut resp = NoiseIkResponder::new(daemon_x.clone(), &[]);
            let recv = resp.read_message_1(&f1[1..]).unwrap();
            let p1: NoiseFlight1Payload = serde_json::from_slice(&recv.payload).unwrap();
            p1.verify_signature(
                &recv.h_before_payload1,
                &daemon_x.public_key_bytes(),
                ts,
                DEFAULT_FLIGHT1_SKEW_MS,
            )
            .unwrap();
            let (f2_raw, _, _) = resp
                .write_message_2_with(seed, |h2| {
                    let p2 = NoiseFlight2Payload::sign(
                        daemon_cert.clone(),
                        &daemon_ed,
                        h2,
                        &recv.remote_static_pub,
                        ts,
                        NOISE_TUNNEL_PROTOCOL_VERSION,
                        Some("0.1.0-test".to_owned()),
                    );
                    serde_json::to_vec(&p2)
                        .map_err(|e| epsilon_crypto::CryptoError::InvalidEntry(e.to_string()))
                })
                .unwrap();
            let mut wire = vec![0x01u8];
            wire.extend_from_slice(&f2_raw);
            epsilon_crypto::encode_base64(&wire)
        };

        let hex32 = |b: &[u8; 32]| -> String {
            let mut s = String::with_capacity(64);
            for byte in b {
                use std::fmt::Write as _;
                let _ = write!(&mut s, "{byte:02x}");
            }
            s
        };

        let mut bridge = WasmHostBridge::default();
        bridge.init();
        bridge
            .set_trust_mode_str(
                &serde_json::to_string(&json!({
                    "trust_mode": UiTrustMode::HostedOriginTrusted {
                        origin: "https://coord.test".to_owned(),
                    },
                    "direct_multi_peer_mode": true,
                }))
                .unwrap(),
            )
            .unwrap();

        let begin_req = |route: &str, ts: u64| {
            serde_json::to_string(&json!({
                "peer_id": daemon_peer.as_str(),
                "client_static_secret_hex": hex32(&client_x_secret),
                "client_ed25519_secret_hex": hex32(&[92u8; 32]),
                "client_cert": client_cert,
                "root_ca_pubkey_hex": ca.public_key_hex(),
                "daemon_static_pub_hex": daemon_x.public_key_hex(),
                "relay_slot_id": "0123456789abcdef0123456789abcdef",
                "route": route,
                "now_ms": ts,
                "client_version": "web-test"
            }))
            .unwrap()
        };

        // Concurrent LoopbackWs + RelayWss: LoopbackWs wins first, late RelayWss finishes second.
        bridge.push_ephemeral_seed(&[101u8; 32]).unwrap();
        let b_lb: serde_json::Value = serde_json::from_str(
            bridge
                .noise_begin_handshake_str(&begin_req("loopback_ws", now_ms))
                .unwrap(),
        )
        .unwrap();
        bridge.push_ephemeral_seed(&[102u8; 32]).unwrap();
        let b_relay: serde_json::Value = serde_json::from_str(
            bridge
                .noise_begin_handshake_str(&begin_req("relay_wss", now_ms + 1))
                .unwrap(),
        )
        .unwrap();

        let f2_lb = respond(
            b_lb["flight1_b64"].as_str().unwrap(),
            [103u8; 32],
            now_ms + 2,
        );
        let f2_relay = respond(
            b_relay["flight1_b64"].as_str().unwrap(),
            [104u8; 32],
            now_ms + 3,
        );

        let fin_lb_json = bridge
            .noise_finish_handshake_str(
                &serde_json::to_string(&json!({
                    "peer_id": daemon_peer.as_str(),
                    "flight2_b64": f2_lb,
                    "now_ms": now_ms + 4,
                    "route": "loopback_ws"
                }))
                .unwrap(),
            )
            .unwrap()
            .to_owned();
        let fin_lb: serde_json::Value = serde_json::from_str(&fin_lb_json).unwrap();
        assert_eq!(fin_lb["transport_path"], "local");
        assert_eq!(
            bridge.state().connected_direct_peers.get(&daemon_peer),
            Some(&TransportPath::Local)
        );

        let fin_late_relay_json = bridge
            .noise_finish_handshake_str(
                &serde_json::to_string(&json!({
                    "peer_id": daemon_peer.as_str(),
                    "flight2_b64": f2_relay,
                    "now_ms": now_ms + 5,
                    "route": "relay_wss"
                }))
                .unwrap(),
            )
            .unwrap()
            .to_owned();
        let fin_late_relay: serde_json::Value = serde_json::from_str(&fin_late_relay_json).unwrap();
        assert_eq!(fin_late_relay["relay_stream_can_close"], true);
        assert_eq!(fin_late_relay["transport_path"], "local");
        assert_eq!(
            bridge.state().connected_direct_peers.get(&daemon_peer),
            Some(&TransportPath::Local),
            "UiModel connected_direct_peers MUST stay Local when late RelayWss finishes"
        );

        // Now drop Local via set_peer_connection_state_str(Reconnecting) and verify fallback RelayWss succeeds!
        bridge
            .set_peer_connection_state_str(
                Some(daemon_peer.as_str()),
                r#"{"status":{"state":"reconnecting","attempt":1},"transport_path":"local"}"#,
            )
            .unwrap();
        bridge.push_ephemeral_seed(&[105u8; 32]).unwrap();
        let b_fallback: serde_json::Value = serde_json::from_str(
            bridge
                .noise_begin_handshake_str(&begin_req("relay_wss", now_ms + 10))
                .unwrap(),
        )
        .unwrap();
        let f2_fallback = respond(
            b_fallback["flight1_b64"].as_str().unwrap(),
            [106u8; 32],
            now_ms + 11,
        );
        let fin_fallback_json = bridge
            .noise_finish_handshake_str(
                &serde_json::to_string(&json!({
                    "peer_id": daemon_peer.as_str(),
                    "flight2_b64": f2_fallback,
                    "now_ms": now_ms + 12,
                    "route": "relay_wss"
                }))
                .unwrap(),
            )
            .unwrap()
            .to_owned();
        let fin_fallback: serde_json::Value = serde_json::from_str(&fin_fallback_json).unwrap();
        assert_eq!(fin_fallback["relay_stream_can_close"], false);
        assert_eq!(fin_fallback["transport_path"], "relay");
        assert_eq!(
            bridge.state().connected_direct_peers.get(&daemon_peer),
            Some(&TransportPath::Relay)
        );
    }

    #[test]
    fn phase3_trust_badge_never_hides_origin_trusted_verifies_manifest_and_renders_upgrade_and_blind_relay()
     {
        use std::collections::BTreeMap;

        use epsilon_crypto::{
            Ed25519KeyPair, PwaReleaseManifest, encode_base64, sha256_hex,
            sign_pwa_release_manifest,
        };

        let mut bridge = WasmHostBridge::default();
        bridge.init();
        bridge.state_mut().diagnostics_open = true;

        // 1. HostedOriginTrusted starts honestly as `· Unverified` WITHOUT hiding `Origin-Trusted`.
        bridge
            .set_trust_mode_str(
                &serde_json::to_string(&UiTrustMode::HostedOriginTrusted {
                    origin: "https://app.epsilon.example".to_owned(),
                })
                .unwrap(),
            )
            .expect("set hosted mode");
        let html_unverified = bridge.render_html_buf().to_owned();
        assert!(
            html_unverified
                .contains("Hosted UI · Origin-Trusted (https://app.epsilon.example) · Unverified"),
            "hosted badge must include Origin-Trusted AND Unverified before verification"
        );
        assert!(!html_unverified.contains("style=\""));

        // 2. Verify signed PWA release manifest via WASM ABI -> badge updates to `· Signed v0.3.0`
        //    while STILL preserving `Hosted UI · Origin-Trusted`!
        let kp = Ed25519KeyPair::from_secret_bytes(&[0x66; 32]);
        let app_bytes = b"\"use strict\"; console.log('v0.3.0');";
        let files = BTreeMap::from([
            ("index.html".to_owned(), sha256_hex(b"<html></html>")),
            ("app.js".to_owned(), sha256_hex(app_bytes)),
            ("style.css".to_owned(), sha256_hex(b"body{}")),
            (
                "epsilon_web_ui.wasm".to_owned(),
                sha256_hex(b"\0asm\x01\x00\x00\x00"),
            ),
            ("manifest.webmanifest".to_owned(), sha256_hex(b"{}")),
            ("sw.js".to_owned(), sha256_hex(b"//sw")),
        ]);
        let manifest = PwaReleaseManifest {
            version: "0.3.0".to_owned(),
            epoch: 4,
            built_at_ms: 1_735_000_000_000,
            release_pubkey_hex: kp.public_key_hex(),
            files,
        };
        let manifest_json = String::from_utf8(manifest.canonical_bytes().unwrap()).unwrap();
        let sig = sign_pwa_release_manifest(&manifest, &kp).unwrap();
        let sig_json = serde_json::to_string(&sig).unwrap();

        let verified_res: serde_json::Value = serde_json::from_str(
            bridge
                .verify_pwa_release_manifest_str(
                    &serde_json::to_string(&json!({
                        "manifest_json": manifest_json,
                        "signature_json": sig_json,
                        "expected_pubkey_hex": kp.public_key_hex(),
                        "min_epoch": 1,
                        "apply_to_state": true,
                    }))
                    .unwrap(),
                )
                .unwrap(),
        )
        .unwrap();
        assert_eq!(verified_res["ok"], true);
        assert_eq!(
            verified_res["status_label"],
            "Verified Release v0.3.0 (epoch 4)"
        );

        let html_verified = bridge.render_html_buf().to_owned();
        assert!(
            html_verified.contains(
                "Hosted UI · Origin-Trusted (https://app.epsilon.example) · Signed v0.3.0"
            ),
            "signed hosted badge MUST NEVER hide Origin-Trusted!"
        );
        assert!(html_verified.contains("Verified Release v0.3.0 (epoch 4)"));
        assert!(!html_verified.contains("style=\""));

        // 3. Anti-downgrade rollback (`epoch 4 < min_epoch 5`) fails closed in WASM!
        let downgrade_res: serde_json::Value = serde_json::from_str(
            bridge
                .verify_pwa_release_manifest_str(
                    &serde_json::to_string(&json!({
                        "manifest_json": manifest_json,
                        "signature_json": sig_json,
                        "expected_pubkey_hex": kp.public_key_hex(),
                        "min_epoch": 5,
                        "apply_to_state": false,
                    }))
                    .unwrap(),
                )
                .unwrap(),
        )
        .unwrap();
        assert_eq!(downgrade_res["ok"], false);
        assert_eq!(downgrade_res["status_label"], "Unverified");

        // 4. Asset digest verification via WASM ABI: authentic passes, tampered fails closed!
        let ok_asset: serde_json::Value = serde_json::from_str(
            bridge
                .verify_pwa_asset_digest_str(
                    &serde_json::to_string(&json!({
                        "manifest_json": manifest_json,
                        "asset_path": "/app.js",
                        "asset_b64": encode_base64(app_bytes),
                    }))
                    .unwrap(),
                )
                .unwrap(),
        )
        .unwrap();
        assert_eq!(ok_asset["ok"], true);

        let bad_asset: serde_json::Value = serde_json::from_str(
            bridge
                .verify_pwa_asset_digest_str(
                    &serde_json::to_string(&json!({
                        "manifest_json": manifest_json,
                        "asset_path": "/app.js",
                        "asset_b64": encode_base64(b"alert(1)"),
                    }))
                    .unwrap(),
                )
                .unwrap(),
        )
        .unwrap();
        assert_eq!(bad_asset["ok"], false);

        // 5. Explicit user-confirmed upgrade banner renders cleanly with zero inline style=!
        bridge
            .set_pwa_release_status_str(
                &serde_json::to_string(&json!({
                    "release": {
                        "status": "verified",
                        "version": "0.3.0",
                        "epoch": 4,
                        "release_pubkey_hex": kp.public_key_hex(),
                    },
                    "pending_update": {
                        "version": "0.4.0",
                        "epoch": 5,
                        "release_pubkey_hex": kp.public_key_hex(),
                    }
                }))
                .unwrap(),
            )
            .expect("set staged update");
        let html_banner = bridge.render_html_buf().to_owned();
        assert!(
            html_banner.contains("Verified update v0.4.0 (epoch 5) ready — Reload to activate")
        );
        assert!(html_banner.contains(r#"data-action="activate-pwa-update""#));
        assert!(!html_banner.contains("style=\""));

        // 6. Blind-Relay-Only onboarding & [coordA, coordB] failover UX renders cleanly with zero style=!
        bridge.state_mut().active_modal = ActiveModal::PairMobile;
        bridge
            .set_relay_failover_status_str(
                &serde_json::to_string(&RelayFailoverState {
                    relays: vec![
                        "wss://coord-a.example.com/v1/relay/client/ws".to_owned(),
                        "wss://coord-b.example.com/v1/relay/client/ws".to_owned(),
                    ],
                    active_relay: Some("coord-b.example.com".to_owned()),
                    active_relay_index: Some(1),
                    failover_count: 1,
                    last_failover_reason: Some("coord-a timeout".to_owned()),
                    status: "connected".to_owned(),
                })
                .unwrap(),
            )
            .expect("set relay failover");
        let html_relay = bridge.render_html_buf().to_owned();
        assert!(html_relay.contains("Blind-Relay-Only &amp; Failover Setup"));
        assert!(html_relay.contains(r#"data-form="blind-relay-config""#));
        assert!(html_relay.contains("coord-a.example.com"));
        assert!(html_relay.contains("coord-b.example.com"));
        assert!(html_relay.contains("Failovers: 1"));
        assert!(html_relay.contains("Enroll Hardware Passkey (UV=1)"));
        assert!(!html_relay.contains("style=\""));

        // 7. WebAuthn challenge helper matches epsilon-crypto byte-for-byte!
        let challenge_out: serde_json::Value = serde_json::from_str(
            bridge
                .compute_webauthn_approval_challenge_str(
                    &serde_json::to_string(&json!({
                        "swarm_id": "sw-1",
                        "card_id": "card-1",
                        "approval_id": "appr-1",
                        "dispatch_id": "disp-1",
                        "payload_sha256": "ab".repeat(32),
                        "action": "approve_once",
                        "target_peer_id": "peer-daemon",
                    }))
                    .unwrap(),
                )
                .unwrap(),
        )
        .unwrap();
        let expected_digest = canonical_webauthn_approval_digest(
            &SwarmId::from("sw-1"),
            "card-1",
            "appr-1",
            "disp-1",
            &"ab".repeat(32),
            "approve_once",
            Some(&PeerId::from("peer-daemon")),
        );
        assert_eq!(
            challenge_out["challenge_b64url"],
            compute_webauthn_approval_challenge_b64url(&expected_digest)
        );
    }

    #[test]
    fn wasm_abi_forwards_notify_user_host_effect_with_redaction_and_dedup() {
        use epsilon_proto::{
            Card, CardKind, CardLifecycleState, DaemonEvent, EventEnvelope, EventScope, ScopeId,
            ServerFrame, SwarmId,
        };

        let mut bridge = WasmHostBridge::default();
        // Live CardUpserted for an unknown/unloaded project must emit redacted notify_user host effect.
        let frame = ServerFrame::Event(Box::new(EventEnvelope {
            scope: EventScope::Global,
            seq: 10,
            event: DaemonEvent::CardUpserted {
                scope_id: ScopeId::from("project:unloaded-secret"),
                card: Box::new(Card {
                    card_id: "c-live-1".to_owned(),
                    swarm_id: SwarmId::from(""),
                    scope_id: Some(ScopeId::from("project:unloaded-secret")),
                    seq: 1,
                    from: "worker".to_owned(),
                    delegated_by: None,
                    to: vec!["@user".to_owned()],
                    parent_card_id: None,
                    thread_id: None,
                    title: Some("Top Secret Question".to_owned()),
                    kind: CardKind::Question {
                        prompt: "Sensitive body".to_owned(),
                        choices: vec![],
                        multi_select: false,
                        allow_freeform: true,
                    },
                    state: CardLifecycleState::Open,
                    created_at_ms: 1_700_000_000_010,
                    expires_at_ms: None,
                    dedup_key: None,
                    reply_to_member: None,
                    responses: vec![],
                }),
            },
        }));
        let frame_json = serde_json::to_string(&frame).expect("serialize ServerFrame::Event");
        bridge
            .handle_server_frame_str(&frame_json)
            .expect("live frame accepted");
        let effects: Vec<serde_json::Value> =
            serde_json::from_str(bridge.take_host_effects_json_buf()).expect("valid json");
        let notify = effects
            .iter()
            .find(|e| e.get("effect").and_then(|v| v.as_str()) == Some("notify_user"))
            .expect("notify_user host effect emitted");
        let expected_id = epsilon_ui_model::opaque_redacted_notification_id("c-live-1");
        assert_eq!(notify["id"], expected_id);
        assert!(
            !notify["id"]
                .as_str()
                .unwrap_or_default()
                .contains("c-live-1"),
            "redacted notify_user id must be opaque: {notify}"
        );
        assert_eq!(
            notify["title"],
            epsilon_ui_model::REDACTED_NOTIFICATION_TITLE
        );
        assert_eq!(notify["body"], epsilon_ui_model::REDACTED_NOTIFICATION_BODY);
        assert_eq!(notify["urgent"], true);

        // Replaying the same frame emits ZERO duplicate notify_user effects!
        bridge
            .handle_server_frame_str(&frame_json)
            .expect("replay accepted");
        let replay_effects: Vec<serde_json::Value> =
            serde_json::from_str(bridge.take_host_effects_json_buf()).expect("valid json");
        assert!(
            !replay_effects
                .iter()
                .any(|e| e.get("effect").and_then(|v| v.as_str()) == Some("notify_user"))
        );
    }
}
