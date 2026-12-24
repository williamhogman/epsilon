//! Daemon WebAuthn `ES256` (`P-256`) `UV=1` Passkey enrollment (`mesh.webauthn.enroll`)
//! and mandatory hardware approval verification gate for browser peers (`[D68]`, `[D70]`,
//! `PR-08`, ADR 0027).

use std::sync::Arc;

use epsilon_core::{CoreResult, PeerStore};
use epsilon_crypto::{
    canonical_webauthn_approval_digest, compute_webauthn_approval_challenge_b64url,
    parse_and_validate_webauthn_enrollment, verify_webauthn_approval_assertion,
};
use epsilon_proto::{
    MeshErrorKind, NodeTrustTier, PeerId, RpcError, SwarmId, WebAuthnApprovalAssertion,
    WebAuthnCredentialRecord,
};
use serde::Deserialize;
use serde_json::{Value, json};

use crate::mesh_authz::RpcCallerContext;
use crate::mesh_rpc::{
    MAX_MESH_JSON_BYTES, ensure_non_symlink_dir, read_private_json, write_private_json_atomic,
};
use crate::state::params::mesh_rpc_error;
use crate::state::{DaemonState, map_core_err, parse_params};

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct MeshWebauthnEnrollParams {
    /// Target browser peer ID (required for `LocalUnix`; for remote `MeshPeer`, defaults to
    /// the authenticated caller peer and MUST equal the caller's own `peer_id` if provided).
    #[serde(default)]
    peer_id: Option<PeerId>,
    /// Unpadded base64url-encoded WebAuthn credential ID.
    credential_id_b64url: String,
    /// Expected Relying Party ID (must match `peer.bound_origin` host).
    rp_id: String,
    /// Bound browser origin (must exactly equal `peer.bound_origin`).
    origin: String,
    /// 64-char lowercase hex P-256 affine X coordinate.
    cose_x_hex: String,
    /// 64-char lowercase hex P-256 affine Y coordinate.
    cose_y_hex: String,
    /// Initial authenticator signCount (defaults to `0`).
    #[serde(default)]
    sign_count: u32,
}

impl DaemonState {
    /// Return `true` iff `peer_id` is a registered peer with `bound_origin.is_some()` (browser peer).
    pub(crate) async fn is_browser_bound_peer(&self, peer_id: &PeerId) -> Result<bool, RpcError> {
        let _mesh_guard = self.mesh_lock().lock().await;
        let mesh_dir = self.mesh_dir();
        let peers_path = self.mesh_peers_path();
        let store = tokio::task::spawn_blocking(move || -> CoreResult<PeerStore> {
            Ok(
                read_private_json::<PeerStore>(&mesh_dir, &peers_path, MAX_MESH_JSON_BYTES)?
                    .unwrap_or_default(),
            )
        })
        .await
        .map_err(|e| {
            RpcError::new(
                RpcError::INTERNAL_ERROR,
                format!("blocking task error: {e}"),
            )
        })?
        .map_err(map_core_err)?;
        Ok(store
            .peers
            .get(peer_id)
            .is_some_and(|rec| rec.bound_origin.is_some()))
    }

    /// Enroll (or via `LocalUnix`, update) a browser peer's `ES256` (`P-256`) WebAuthn passkey
    /// credential (`mesh.webauthn.enroll`).
    ///
    /// Security invariants:
    /// - Target peer MUST exist, be non-revoked, have `trust_tier == OwnerDevice`, and have
    ///   `bound_origin == Some(origin)`.
    /// - Remote `MeshPeer` callers MUST be `OwnerDevice`, MUST enroll strictly for their OWN
    ///   `peer_id`, and CANNOT overwrite an already-enrolled `webauthn_credential` remotely
    ///   (rotation/replacement requires explicit `LocalUnix` owner confirmation).
    /// - Public key `(cose_x_hex, cose_y_hex)` is mathematically validated on NIST P-256, and
    ///   `origin` + `rp_id` are validated against `peer.bound_origin` fail-closed.
    pub(crate) async fn rpc_mesh_webauthn_enroll(
        self: &Arc<Self>,
        caller: &RpcCallerContext,
        params: Value,
    ) -> Result<Value, RpcError> {
        let params: MeshWebauthnEnrollParams = parse_params(params)?;
        let now_ms = self.clock().now_ms();

        let target_peer_id = match caller {
            RpcCallerContext::LocalUnix => params.peer_id.ok_or_else(|| {
                RpcError::new(
                    RpcError::INVALID_PARAMS,
                    "mesh.webauthn.enroll requires 'peer_id' when invoked locally",
                )
            })?,
            RpcCallerContext::MeshPeer(peer) => {
                if peer.auth_node.trust_tier != NodeTrustTier::OwnerDevice {
                    return Err(mesh_rpc_error(
                        MeshErrorKind::AuthDenied,
                        format!(
                            "{} peer '{}' is not authorized to enroll WebAuthn credentials",
                            peer.auth_node.trust_tier, peer.auth_node.peer_id
                        ),
                    ));
                }
                if let Some(ref explicit) = params.peer_id
                    && explicit != &peer.auth_node.peer_id
                {
                    return Err(mesh_rpc_error(
                        MeshErrorKind::AuthDenied,
                        format!(
                            "remote browser peer '{}' cannot enroll WebAuthn credential for different peer '{}'",
                            peer.auth_node.peer_id, explicit
                        ),
                    ));
                }
                peer.auth_node.peer_id.clone()
            }
        };

        let _mesh_guard = self.mesh_lock().lock().await;
        let mesh_dir = self.mesh_dir();
        let peers_path = self.mesh_peers_path();

        let mesh_dir_r = mesh_dir.clone();
        let peers_path_r = peers_path.clone();
        let mut peer_store = tokio::task::spawn_blocking(move || -> CoreResult<PeerStore> {
            ensure_non_symlink_dir(&mesh_dir_r)?;
            Ok(
                read_private_json::<PeerStore>(&mesh_dir_r, &peers_path_r, MAX_MESH_JSON_BYTES)?
                    .unwrap_or_default(),
            )
        })
        .await
        .map_err(|e| {
            RpcError::new(
                RpcError::INTERNAL_ERROR,
                format!("blocking task error: {e}"),
            )
        })?
        .map_err(map_core_err)?;

        let existing = peer_store
            .peers
            .get(&target_peer_id)
            .cloned()
            .ok_or_else(|| {
                mesh_rpc_error(
                    MeshErrorKind::AuthDenied,
                    format!(
                        "peer '{}' is not registered in Personal Mesh peers.json",
                        target_peer_id
                    ),
                )
            })?;
        if existing.revoked {
            return Err(mesh_rpc_error(
                MeshErrorKind::AuthDenied,
                format!(
                    "revoked peer '{}' cannot enroll a WebAuthn passkey",
                    target_peer_id
                ),
            ));
        }
        if existing.trust_tier != NodeTrustTier::OwnerDevice {
            return Err(mesh_rpc_error(
                MeshErrorKind::AuthDenied,
                format!(
                    "peer '{}' has trust_tier '{}' (only owner_device browser peers may enroll WebAuthn passkeys)",
                    target_peer_id, existing.trust_tier
                ),
            ));
        }
        let bound_origin = existing.bound_origin.as_deref().ok_or_else(|| {
            mesh_rpc_error(
                MeshErrorKind::AuthDenied,
                format!(
                    "peer '{}' has no bound_origin (only paired browser peers may enroll WebAuthn passkeys)",
                    target_peer_id
                ),
            )
        })?;

        if matches!(caller, RpcCallerContext::MeshPeer(_)) && existing.webauthn_credential.is_some()
        {
            return Err(mesh_rpc_error(
                MeshErrorKind::AuthDenied,
                format!(
                    "browser peer '{}' already has an enrolled WebAuthn passkey; re-enrollment requires local owner confirmation",
                    target_peer_id
                ),
            ));
        }

        let record = WebAuthnCredentialRecord {
            credential_id_b64url: params.credential_id_b64url,
            rp_id: params.rp_id.trim().to_ascii_lowercase(),
            origin: params.origin.trim().to_owned(),
            cose_x_hex: params.cose_x_hex.trim().to_ascii_lowercase(),
            cose_y_hex: params.cose_y_hex.trim().to_ascii_lowercase(),
            sign_count: params.sign_count,
            enrolled_at_ms: now_ms,
        };

        parse_and_validate_webauthn_enrollment(&record, bound_origin).map_err(|err| {
            mesh_rpc_error(
                MeshErrorKind::AuthDenied,
                format!("WebAuthn passkey enrollment rejected: {err}"),
            )
        })?;

        let mut updated = existing;
        updated.webauthn_credential = Some(record.clone());
        peer_store.upsert_peer(updated).map_err(map_core_err)?;

        let store_to_save = peer_store;
        tokio::task::spawn_blocking(move || {
            write_private_json_atomic(&mesh_dir, &peers_path, &store_to_save)
        })
        .await
        .map_err(|e| {
            RpcError::new(
                RpcError::INTERNAL_ERROR,
                format!("blocking task error: {e}"),
            )
        })?
        .map_err(map_core_err)?;

        Ok(json!({
            "ok": true,
            "peer_id": target_peer_id,
            "credential_id_b64url": record.credential_id_b64url,
            "rp_id": record.rp_id,
            "origin": record.origin,
            "sign_count": record.sign_count,
            "enrolled_at_ms": record.enrolled_at_ms,
        }))
    }

    /// Read-only preflight check for browser peer (`bound_origin.is_some()`) WebAuthn `UV=1`
    /// hardware approval enforcement.
    ///
    /// Returns:
    /// - `Ok(false)` for `LocalUnix` and native non-browser `OwnerDevice` peers (`bound_origin.is_none()`).
    /// - `Ok(true)` when the browser peer's `webauthn_assertion` passes full `ES256` + `UV=1` +
    ///   `rpIdHash` + `origin` + approval-digest challenge + monotonic `sign_count` verification.
    /// - `Err(MESH_AUTH_DENIED)` fail-closed if the browser peer lacks an enrolled credential,
    ///   omits `webauthn_assertion`, or presents any invalid/replayed/UV=0 assertion.
    #[allow(clippy::too_many_arguments)]
    pub(crate) async fn preflight_browser_webauthn_approval(
        &self,
        caller: &RpcCallerContext,
        swarm_id: &SwarmId,
        card_id: &str,
        approval_id: &str,
        dispatch_id: &str,
        payload_sha256: &str,
        action: &str,
        target_peer_id: Option<&PeerId>,
        assertion: Option<&WebAuthnApprovalAssertion>,
    ) -> Result<bool, RpcError> {
        let RpcCallerContext::MeshPeer(peer) = caller else {
            return Ok(false);
        };
        let caller_peer_id = peer.auth_node.peer_id.clone();

        let peer_record = {
            let _mesh_guard = self.mesh_lock().lock().await;
            let mesh_dir = self.mesh_dir();
            let peers_path = self.mesh_peers_path();
            let store = tokio::task::spawn_blocking(move || -> CoreResult<PeerStore> {
                Ok(
                    read_private_json::<PeerStore>(&mesh_dir, &peers_path, MAX_MESH_JSON_BYTES)?
                        .unwrap_or_default(),
                )
            })
            .await
            .map_err(|e| {
                RpcError::new(
                    RpcError::INTERNAL_ERROR,
                    format!("blocking task error: {e}"),
                )
            })?
            .map_err(map_core_err)?;
            store.peers.get(&caller_peer_id).cloned()
        };

        let Some(rec) = peer_record else {
            return Ok(false);
        };
        let Some(bound_origin) = rec.bound_origin.as_deref() else {
            // Native non-browser OwnerDevice peer (e.g. CLI / iOS / laptop): uses Ed25519 owner signature flow.
            return Ok(false);
        };

        let cred = rec.webauthn_credential.as_ref().ok_or_else(|| {
            mesh_rpc_error(
                MeshErrorKind::AuthDenied,
                format!(
                    "browser peer '{}' (origin '{}') must enroll a WebAuthn UV=1 hardware passkey via mesh.webauthn.enroll before deciding approval card '{}'",
                    caller_peer_id, bound_origin, card_id
                ),
            )
        })?;

        let assertion = assertion.ok_or_else(|| {
            mesh_rpc_error(
                MeshErrorKind::AuthDenied,
                format!(
                    "browser peer '{}' must supply a WebAuthn UV=1 hardware assertion ('webauthn_assertion') to decide approval card '{}'",
                    caller_peer_id, card_id
                ),
            )
        })?;

        let approval_digest = canonical_webauthn_approval_digest(
            swarm_id,
            card_id,
            approval_id,
            dispatch_id,
            payload_sha256,
            action,
            target_peer_id,
        );
        let expected_challenge_b64url =
            compute_webauthn_approval_challenge_b64url(&approval_digest);

        verify_webauthn_approval_assertion(
            cred,
            assertion,
            bound_origin,
            &cred.rp_id,
            &expected_challenge_b64url,
        )
        .map_err(|err| {
            mesh_rpc_error(
                MeshErrorKind::AuthDenied,
                format!(
                    "browser peer '{}' WebAuthn UV=1 approval verification failed for card '{}': {err}",
                    caller_peer_id, card_id
                ),
            )
        })?;

        Ok(true)
    }

    /// Re-verify under `mesh_lock` against the fresh persisted `PeerRecord` and atomically commit
    /// the updated monotonic `sign_count` to `peers.json`.
    ///
    /// Called strictly AFTER Ed25519 owner signature verification succeeds and strictly BEFORE
    /// mutating `ApprovalStore`, preventing concurrent `sign_count` replay races with zero nested
    /// locking (`mesh_lock` is never held alongside `dispatch_lock`).
    #[allow(clippy::too_many_arguments)]
    pub(crate) async fn commit_browser_webauthn_approval_sign_count(
        &self,
        caller_peer_id: &PeerId,
        swarm_id: &SwarmId,
        card_id: &str,
        approval_id: &str,
        dispatch_id: &str,
        payload_sha256: &str,
        action: &str,
        target_peer_id: Option<&PeerId>,
        assertion: &WebAuthnApprovalAssertion,
    ) -> Result<u32, RpcError> {
        let approval_digest = canonical_webauthn_approval_digest(
            swarm_id,
            card_id,
            approval_id,
            dispatch_id,
            payload_sha256,
            action,
            target_peer_id,
        );
        let expected_challenge_b64url =
            compute_webauthn_approval_challenge_b64url(&approval_digest);

        let _mesh_guard = self.mesh_lock().lock().await;
        let mesh_dir = self.mesh_dir();
        let peers_path = self.mesh_peers_path();
        let mesh_dir_r = mesh_dir.clone();
        let peers_path_r = peers_path.clone();

        let mut peer_store = tokio::task::spawn_blocking(move || -> CoreResult<PeerStore> {
            ensure_non_symlink_dir(&mesh_dir_r)?;
            Ok(
                read_private_json::<PeerStore>(&mesh_dir_r, &peers_path_r, MAX_MESH_JSON_BYTES)?
                    .unwrap_or_default(),
            )
        })
        .await
        .map_err(|e| {
            RpcError::new(
                RpcError::INTERNAL_ERROR,
                format!("blocking task error: {e}"),
            )
        })?
        .map_err(map_core_err)?;

        let mut rec = peer_store
            .peers
            .get(caller_peer_id)
            .cloned()
            .ok_or_else(|| {
                mesh_rpc_error(
                    MeshErrorKind::AuthDenied,
                    format!("browser peer '{}' is no longer registered", caller_peer_id),
                )
            })?;
        if rec.revoked {
            return Err(mesh_rpc_error(
                MeshErrorKind::AuthDenied,
                format!("browser peer '{}' has been revoked", caller_peer_id),
            ));
        }
        let bound_origin = rec.bound_origin.clone().ok_or_else(|| {
            mesh_rpc_error(
                MeshErrorKind::AuthDenied,
                format!("browser peer '{}' lost bound_origin", caller_peer_id),
            )
        })?;
        let cred = rec.webauthn_credential.as_mut().ok_or_else(|| {
            mesh_rpc_error(
                MeshErrorKind::AuthDenied,
                format!(
                    "browser peer '{}' has no enrolled WebAuthn credential",
                    caller_peer_id
                ),
            )
        })?;

        let new_sign_count = verify_webauthn_approval_assertion(
            cred,
            assertion,
            &bound_origin,
            &cred.rp_id,
            &expected_challenge_b64url,
        )
        .map_err(|err| {
            mesh_rpc_error(
                MeshErrorKind::AuthDenied,
                format!(
                    "browser peer '{}' WebAuthn UV=1 sign_count commit failed for card '{}': {err}",
                    caller_peer_id, card_id
                ),
            )
        })?;

        if new_sign_count > cred.sign_count {
            cred.sign_count = new_sign_count;
            peer_store.upsert_peer(rec).map_err(map_core_err)?;
            let store_to_save = peer_store;
            tokio::task::spawn_blocking(move || {
                write_private_json_atomic(&mesh_dir, &peers_path, &store_to_save)
            })
            .await
            .map_err(|e| {
                RpcError::new(
                    RpcError::INTERNAL_ERROR,
                    format!("blocking task error: {e}"),
                )
            })?
            .map_err(map_core_err)?;
        }

        Ok(new_sign_count)
    }
}
