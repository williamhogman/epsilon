//! First-class extensible Board `Card` and `CardResponse` RPC handlers (`[D78]`, ADR 0020).
//!
//! Every `Card` and `CardResponse` is persisted directly as a structured `BoardEntry` on the
//! swarm's append-only causal `board.jsonl` and replicated via `OfflineSwarmSync` (`PR-06`),
//! preserving reactive wake-ups and strict receiver-side `Approval` governance (`[D68]`, `[D70]`).

use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;
use std::str::FromStr;
use std::sync::Arc;

use epsilon_bus::Ed25519Verifier;
use epsilon_core::{
    CardTriageState, MeshNodeAuthorizer, is_internal_board_meta_card,
    verify_approval_card_response_signature,
};
use epsilon_proto::reflection::is_valid_commit_ref;
use epsilon_proto::{
    ApprovalDecisionKind, ApprovalStatus, ArtifactProvenance, ArtifactRetention, BoardEntry,
    BoardEntryKind, BoardPayload, BoardResolution, BoardResolutionStatus, Card,
    CardAnswerDeliveryStatus, CardChoice, CardKind, CardLifecycleState, CardPayload, CardRefRole,
    CardResponse, CardResponsePayload, CardTransitionParams, CardTriageOp, DaemonEvent, EventScope,
    FilePresentationRef, MemberState, MeshErrorKind, NodeTrustTier, PeerId, ProjectSlug, RpcError,
    ScopeId, SessionId, SignedMobileApprovalDecision, SwarmId, WebAuthnApprovalAssertion,
};
use serde::Deserialize;
use serde_json::{Value, json};
use tokio::sync::Mutex as AsyncMutex;

use crate::artifact_rpc::map_blob_store_err;
use crate::mesh_authz::RpcCallerContext;
use crate::mesh_dispatch::owner_cert_allows_project;
use crate::state::params::{CardTriageParams, mesh_rpc_error};
use crate::state::{
    DaemonState, error_codes, map_core_err, parse_optional_params, parse_params, validate_id_slug,
};

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct CardPostParams {
    #[serde(default)]
    swarm_id: Option<SwarmId>,
    #[serde(default)]
    scope_id: Option<ScopeId>,
    from: String,
    kind: CardKind,
    #[serde(default)]
    to: Option<Vec<String>>,
    #[serde(default)]
    title: Option<String>,
    #[serde(default)]
    parent_card_id: Option<String>,
    #[serde(default)]
    thread_id: Option<String>,
    #[serde(default)]
    expires_at_ms: Option<u64>,
    #[serde(default)]
    body: Option<String>,
    #[serde(default)]
    urgent: Option<bool>,
    #[serde(default)]
    delegated_by: Option<String>,
    #[serde(default)]
    attach_to_session: Option<SessionId>,
    #[serde(default)]
    tool_call_id: Option<String>,
    #[serde(default)]
    dedup_key: Option<String>,
    #[serde(default)]
    reply_to_member: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct CardAskParams {
    #[serde(default)]
    swarm_id: Option<SwarmId>,
    #[serde(default)]
    scope_id: Option<ScopeId>,
    from: String,
    prompt: String,
    #[serde(default)]
    to: Option<Vec<String>>,
    #[serde(default)]
    choices: Vec<CardChoice>,
    #[serde(default)]
    multi_select: Option<bool>,
    #[serde(default)]
    allow_freeform: Option<bool>,
    #[serde(default)]
    title: Option<String>,
    #[serde(default)]
    parent_card_id: Option<String>,
    #[serde(default)]
    thread_id: Option<String>,
    #[serde(default)]
    expires_at_ms: Option<u64>,
    #[serde(default)]
    urgent: Option<bool>,
    #[serde(default)]
    delegated_by: Option<String>,
    #[serde(default)]
    attach_to_session: Option<SessionId>,
    #[serde(default)]
    tool_call_id: Option<String>,
    #[serde(default)]
    dedup_key: Option<String>,
    #[serde(default)]
    reply_to_member: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct CardRespondParams {
    #[serde(default)]
    swarm_id: Option<SwarmId>,
    #[serde(default)]
    scope_id: Option<ScopeId>,
    card_id: String,
    from: String,
    #[serde(default)]
    selected_choices: Vec<String>,
    #[serde(default)]
    action: Option<String>,
    #[serde(default)]
    text: Option<String>,
    #[serde(default)]
    data_json: Option<Value>,
    #[serde(default)]
    next_state: Option<CardLifecycleState>,
    #[serde(default)]
    urgent: Option<bool>,
    #[serde(default)]
    delegated_by: Option<String>,
    /// Optional Ed25519 owner-signed approval decision (`OPP-04`, `[D68]`, `[D70]`, ADR 0021).
    #[serde(default)]
    signed_decision: Option<SignedMobileApprovalDecision>,
    /// Optional detached Ed25519 owner signature (hex) over the canonical approval `CardResponse`
    /// signing payload (`OPP-04`, `[D68]`, `[D70]`, ADR 0021).
    #[serde(default)]
    owner_signature_hex: Option<String>,
    /// Optional Ed25519 owner public key (64-char lowercase hex) paired with `owner_signature_hex`.
    #[serde(default)]
    owner_pubkey_hex: Option<String>,
    /// Mandatory WebAuthn `ES256` `UV=1` hardware assertion for browser peers (`bound_origin.is_some()`).
    #[serde(default)]
    webauthn_assertion: Option<WebAuthnApprovalAssertion>,
    /// Optional git commit SHA/ref that fixed a self-reflection finding (`[D82]`).
    #[serde(default)]
    commit_sha: Option<String>,
    /// Alias for `commit_sha` when closing a self-reflection finding Card (`[D82]`).
    #[serde(default)]
    fix_commit: Option<String>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct CardListParams {
    #[serde(default)]
    swarm_id: Option<SwarmId>,
    #[serde(default)]
    scope_id: Option<ScopeId>,
    #[serde(default)]
    state: Option<String>,
    #[serde(default)]
    kind: Option<String>,
    #[serde(default)]
    to: Option<String>,
    #[serde(default)]
    parent_card_id: Option<String>,
    #[serde(default)]
    thread_id: Option<String>,
    #[serde(default)]
    open_only: Option<bool>,
    #[serde(default)]
    snoozed_only: Option<bool>,
    #[serde(default)]
    exclude_snoozed: Option<bool>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct CardShowParams {
    card_id: String,
    #[serde(default)]
    swarm_id: Option<SwarmId>,
    #[serde(default)]
    scope_id: Option<ScopeId>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct CardPromoteParams {
    source_scope_id: ScopeId,
    card_id: String,
    target_scope_id: ScopeId,
    from: String,
    #[serde(default)]
    to: Option<Vec<String>>,
    #[serde(default)]
    title: Option<String>,
    #[serde(default)]
    pin: Option<bool>,
    #[serde(default)]
    thread_id: Option<String>,
    #[serde(default)]
    attach_to_session: Option<SessionId>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct CardCiteParams {
    session_id: SessionId,
    scope_id: ScopeId,
    card_id: String,
    #[serde(default)]
    role: Option<CardRefRole>,
}

/// Fail-closed scope resolver for generalized card RPCs (Spec §3.3).
///
/// Fails closed if both `swarm_id` and `scope_id` are `None` OR if both are `Some` and unequal.
pub(crate) fn resolve_card_scope(
    swarm_id: Option<SwarmId>,
    scope_id: Option<ScopeId>,
) -> Result<(ScopeId, Option<SwarmId>), RpcError> {
    let swarm_id = swarm_id.filter(|sw| !sw.as_str().trim().is_empty());
    match (swarm_id, scope_id) {
        (Some(sw), Some(sc)) => {
            validate_id_slug("swarm_id", sw.as_str())?;
            let sc = ScopeId::new(sc.as_str())
                .map_err(|msg| RpcError::new(RpcError::INVALID_PARAMS, msg))?;
            if sw.as_str() != sc.as_str() {
                return Err(RpcError::new(
                    RpcError::INVALID_PARAMS,
                    format!(
                        "conflicting 'swarm_id' ('{sw}') and 'scope_id' ('{sc}'): must be equal when both are provided"
                    ),
                ));
            }
            Ok((sc, Some(sw)))
        }
        (Some(sw), None) => {
            validate_id_slug("swarm_id", sw.as_str())?;
            let sc = ScopeId::new(sw.as_str())
                .map_err(|msg| RpcError::new(RpcError::INVALID_PARAMS, msg))?;
            Ok((sc, Some(sw)))
        }
        (None, Some(sc)) => {
            let sc = ScopeId::new(sc.as_str())
                .map_err(|msg| RpcError::new(RpcError::INVALID_PARAMS, msg))?;
            Ok((sc, None))
        }
        (None, None) => Err(RpcError::new(
            RpcError::INVALID_PARAMS,
            "card RPC requires either 'swarm_id' or 'scope_id'",
        )),
    }
}

/// Fail-closed optional scope resolver for `card.list` / `card.show`.
pub(crate) fn resolve_optional_card_scope(
    swarm_id: Option<SwarmId>,
    scope_id: Option<ScopeId>,
) -> Result<Option<(ScopeId, Option<SwarmId>)>, RpcError> {
    let swarm_id = swarm_id.filter(|sw| !sw.as_str().trim().is_empty());
    if swarm_id.is_none() && scope_id.is_none() {
        return Ok(None);
    }
    resolve_card_scope(swarm_id, scope_id).map(Some)
}

/// Normalize either a bare `card_id` or a qualified `card:<scope_or_swarm>:<card_id>` projection
/// ID emitted by `inbox.list` (`CARD-03`).
pub(crate) fn parse_qualified_card_id(raw: &str) -> (String, Option<ScopeId>) {
    let trimmed = raw.trim();
    if let Some(rest) = trimmed.strip_prefix("card:")
        && let Some((scope_part, card_part)) = rest.rsplit_once(':')
    {
        let scope_trimmed = scope_part.trim();
        let card_trimmed = card_part.trim();
        if !scope_trimmed.is_empty() && !card_trimmed.is_empty() {
            return (card_trimmed.to_owned(), Some(ScopeId::from(scope_trimmed)));
        }
    }
    (trimmed.to_owned(), None)
}

fn merge_qualified_scope(
    swarm_id: Option<SwarmId>,
    scope_id: Option<ScopeId>,
    inferred_scope: Option<ScopeId>,
) -> Result<Option<(ScopeId, Option<SwarmId>)>, RpcError> {
    let swarm_id = swarm_id.filter(|sw| !sw.as_str().trim().is_empty());
    let scope_id = scope_id.filter(|sc| !sc.as_str().trim().is_empty());
    if let Some(ref inferred) = inferred_scope {
        if let Some(ref explicit_sc) = scope_id
            && explicit_sc.as_str() != inferred.as_str()
        {
            return Err(RpcError::new(
                RpcError::INVALID_PARAMS,
                format!(
                    "conflicting 'scope_id' ('{explicit_sc}') and qualified card scope ('{inferred}')"
                ),
            ));
        }
        if let Some(ref explicit_sw) = swarm_id
            && explicit_sw.as_str() != inferred.as_str()
        {
            return Err(RpcError::new(
                RpcError::INVALID_PARAMS,
                format!(
                    "conflicting 'swarm_id' ('{explicit_sw}') and qualified card scope ('{inferred}')"
                ),
            ));
        }
    }
    resolve_optional_card_scope(swarm_id, scope_id.or(inferred_scope))
}

impl DaemonState {
    /// Locate the unique local owning [`ScopeId`] (Swarm or standalone non-Swarm Scope) for a
    /// `card_id` (`CARD-01`, `CARD-03`).
    pub(crate) async fn find_local_scope_for_card(
        &self,
        card_id: &str,
    ) -> Result<ScopeId, RpcError> {
        let now_ms = self.clock().now_ms();
        let mut matches: std::collections::BTreeSet<ScopeId> = std::collections::BTreeSet::new();

        let swarm_arcs: Vec<Arc<AsyncMutex<epsilon_core::SwarmManager>>> =
            self.swarms_map().lock().await.values().cloned().collect();
        for swarm_arc in swarm_arcs {
            let swarm = swarm_arc.lock().await;
            if swarm.project_card(card_id, now_ms).is_some() {
                matches.insert(ScopeId::from(swarm.roster().swarm_id.as_str()));
            }
        }
        for sc in self.list_all_non_swarm_scope_ids().await? {
            if let Ok(entries) = self.load_scope_board_entries(&sc).await {
                let (cards, _) = project_scope_cards(&sc, &entries, now_ms);
                if cards.iter().any(|c| c.card_id == card_id) {
                    matches.insert(sc);
                }
            }
        }

        match matches.len() {
            0 => Err(RpcError::new(
                error_codes::NOT_FOUND,
                format!("card '{card_id}' not found in any local swarm or scope"),
            )),
            1 => Ok(matches.into_iter().next().expect("single match")),
            n => Err(RpcError::new(
                RpcError::INVALID_PARAMS,
                format!(
                    "card '{card_id}' matched {n} local scopes ({}); specify 'scope_id' or 'swarm_id' explicitly",
                    matches
                        .iter()
                        .map(ScopeId::as_str)
                        .collect::<Vec<_>>()
                        .join(", ")
                ),
            )),
        }
    }
    /// Shared fail-closed validator for `CardKind::Approval` invoked by BOTH `card.post` and
    /// `board.post` (`OPP-04`, `[D68]`, `[D70]`, `PR-08`).
    pub(crate) async fn validate_approval_card_against_store(
        &self,
        payload: &CardPayload,
        now_ms: u64,
    ) -> Result<(), RpcError> {
        let CardKind::Approval {
            ref approval_id,
            ref dispatch_id,
            ref payload_sha256,
            ref target_peer_id,
            expires_at_ms,
            ..
        } = payload.kind
        else {
            return Ok(());
        };

        if expires_at_ms <= now_ms {
            return Err(RpcError::new(
                RpcError::INVALID_PARAMS,
                "approval card 'expires_at_ms' must be in the future",
            ));
        }
        if let Some(outer) = payload.expires_at_ms
            && outer > expires_at_ms
        {
            return Err(RpcError::new(
                RpcError::INVALID_PARAMS,
                "approval card outer 'expires_at_ms' must not exceed approval 'expires_at_ms'",
            ));
        }
        if let Some(tp) = target_peer_id {
            let local_peer = self.load_or_generate_bus_identity_key().await?.peer_id();
            if tp != &local_peer {
                return Err(RpcError::new(
                    RpcError::INVALID_PARAMS,
                    format!(
                        "approval card target_peer_id '{}' does not match local receiving daemon peer '{}'",
                        tp, local_peer
                    ),
                ));
            }
        }

        let _guard = self.dispatch_lock().lock().await;
        let store = self.load_approval_store().await.map_err(map_core_err)?;
        let existing = store.get(approval_id).ok_or_else(|| {
            RpcError::new(
                error_codes::NOT_FOUND,
                format!(
                    "approval card '{}' must reference an existing pending receiver ApprovalStore record",
                    approval_id
                ),
            )
        })?;
        if existing.status != ApprovalStatus::Pending {
            return Err(RpcError::new(
                RpcError::INVALID_PARAMS,
                format!(
                    "approval record '{}' is not pending (status='{}')",
                    approval_id, existing.status
                ),
            ));
        }
        if now_ms >= existing.expires_at_ms {
            return Err(RpcError::new(
                RpcError::INVALID_PARAMS,
                format!("approval record '{}' has expired", approval_id),
            ));
        }
        if existing.dispatch_id != *dispatch_id
            || !existing
                .payload_sha256_hex
                .eq_ignore_ascii_case(payload_sha256)
        {
            return Err(RpcError::new(
                RpcError::INVALID_PARAMS,
                format!(
                    "approval card '{}' does not match receiver ApprovalStore dispatch_id/payload_sha256",
                    approval_id
                ),
            ));
        }
        if expires_at_ms > existing.expires_at_ms {
            return Err(RpcError::new(
                RpcError::INVALID_PARAMS,
                format!(
                    "approval card '{}' extends receiver ApprovalStore TTL",
                    approval_id
                ),
            ));
        }
        Ok(())
    }

    /// Authoritative local receiver-side admission path for posting a locally signed
    /// `CardKind::Approval` onto a Swarm Board (`OPP-04`, `[D68]`, `[D70]`, `PR-08`).
    ///
    /// Binds `target_peer_id` to this daemon's local Ed25519 `PeerId`, validates against the
    /// authoritative receiver `ApprovalStore`, and signs the Board entry with the local daemon key.
    #[allow(dead_code, clippy::too_many_arguments)]
    pub(crate) async fn admit_receiver_approval_card(
        self: &Arc<Self>,
        swarm_id: &SwarmId,
        approval_id: String,
        dispatch_id: String,
        payload_sha256: String,
        expires_at_ms: u64,
        summary: String,
        title: Option<String>,
    ) -> Result<Card, RpcError> {
        let local_peer = self.load_or_generate_bus_identity_key().await?.peer_id();
        let params = CardPostParams {
            swarm_id: Some(swarm_id.clone()),
            scope_id: None,
            from: epsilon_core::SYSTEM_ACTOR_NAME.to_owned(),
            kind: CardKind::Approval {
                approval_id,
                dispatch_id,
                payload_sha256,
                target_peer_id: Some(local_peer),
                expires_at_ms,
                summary,
            },
            to: Some(vec![epsilon_core::OWNER_ACTOR_NAME.to_owned()]),
            title,
            parent_card_id: None,
            thread_id: None,
            expires_at_ms: Some(expires_at_ms),
            body: None,
            urgent: Some(false),
            delegated_by: None,
            attach_to_session: None,
            tool_call_id: None,
            dedup_key: None,
            reply_to_member: None,
        };
        let res = self
            .post_card_inner(&crate::state::CallerKind::HumanOperator, params)
            .await?;
        serde_json::from_value(res["card"].clone()).map_err(|err| {
            RpcError::new(
                RpcError::INTERNAL_ERROR,
                format!("failed to decode admitted approval card: {err}"),
            )
        })
    }

    /// Compute the fail-closed set of trusted Personal Mesh owner Ed25519 public keys
    /// (`{ Mesh Root CA pubkey } U { active non-revoked enrolled OwnerDevice peers authorized for
    /// target_project }`), strictly excluding `DevServer` and `EphemeralVm` peers and enforcing
    /// project-scoped `OwnerDevice` `allowed_projects` fail-closed (`OPP-04`, `[D68]`, `[D70]`,
    /// `PR-08`).
    async fn load_trusted_owner_ed25519_pubkeys(
        &self,
        local_peer_id: &PeerId,
        target_project: Option<&str>,
        now_ms: u64,
        allow_browser_peer: Option<&PeerId>,
    ) -> Result<BTreeSet<String>, RpcError> {
        let ca_hex = self
            .load_mesh_ca_public_key_hex()
            .await
            .map_err(map_core_err)?
            .ok_or_else(|| {
                RpcError::new(
                    error_codes::INVALID_STATE,
                    "Personal Mesh CA public key missing; cannot verify owner-signed CardResponse",
                )
            })?;
        let ca_norm = ca_hex.trim().to_ascii_lowercase();
        if !is_strict_64_lower_hex(&ca_norm) {
            return Err(RpcError::new(
                error_codes::INVALID_STATE,
                "Personal Mesh CA public key is malformed",
            ));
        }

        let mut authorized_pubkeys = BTreeSet::new();
        authorized_pubkeys.insert(ca_norm.clone());

        if let Some(peer_store) = self
            .load_persisted_peer_store()
            .await
            .map_err(map_core_err)?
        {
            let mut authz = MeshNodeAuthorizer::new(ca_norm);
            peer_store.sync_revocations_to(&mut authz);

            for rec in peer_store.peers().values() {
                if rec.revoked || peer_store.is_peer_revoked(&rec.peer_id) {
                    continue;
                }
                if rec.bound_origin.is_some() && allow_browser_peer != Some(&rec.peer_id) {
                    continue;
                }
                if let Ok(authorized) =
                    authz.authorize(&rec.cert, &rec.peer_id, now_ms, &Ed25519Verifier)
                    && authorized.trust_tier == NodeTrustTier::OwnerDevice
                    && owner_cert_allows_project(&authorized.allowed_projects, target_project)
                    && is_strict_64_lower_hex(rec.peer_id.as_str())
                {
                    authorized_pubkeys.insert(rec.peer_id.as_str().to_owned());
                }
            }

            if let Some(local_cert) = self.load_local_node_cert().await.map_err(map_core_err)?
                && !peer_store.is_peer_revoked(local_peer_id)
                && let Ok(authorized) =
                    authz.authorize(&local_cert, local_peer_id, now_ms, &Ed25519Verifier)
                && authorized.trust_tier == NodeTrustTier::OwnerDevice
                && owner_cert_allows_project(&authorized.allowed_projects, target_project)
                && is_strict_64_lower_hex(local_peer_id.as_str())
            {
                authorized_pubkeys.insert(local_peer_id.as_str().to_owned());
            }
        }

        Ok(authorized_pubkeys)
    }

    pub(crate) async fn rpc_card_ask(
        self: &Arc<Self>,
        mut params: Value,
    ) -> Result<Value, RpcError> {
        let caller = self.extract_caller_kind_from_params(&mut params)?;
        let params: CardAskParams = parse_params(params)?;
        let post = CardPostParams {
            swarm_id: params.swarm_id,
            scope_id: params.scope_id,
            from: params.from,
            kind: CardKind::Question {
                prompt: params.prompt,
                choices: params.choices,
                multi_select: params.multi_select.unwrap_or(false),
                allow_freeform: params.allow_freeform.unwrap_or(true),
            },
            to: Some(
                params
                    .to
                    .filter(|v| !v.is_empty())
                    .unwrap_or_else(|| vec!["user".to_owned()]),
            ),
            title: params.title,
            parent_card_id: params.parent_card_id,
            thread_id: params.thread_id,
            expires_at_ms: params.expires_at_ms,
            body: None,
            urgent: params.urgent,
            delegated_by: params.delegated_by,
            attach_to_session: params.attach_to_session,
            tool_call_id: params.tool_call_id,
            dedup_key: params.dedup_key,
            reply_to_member: params.reply_to_member,
        };
        self.post_card_inner(&caller, post).await
    }

    pub(crate) async fn rpc_card_post(
        self: &Arc<Self>,
        mut params: Value,
    ) -> Result<Value, RpcError> {
        let caller = self.extract_caller_kind_from_params(&mut params)?;
        let params: CardPostParams = parse_params(params)?;
        self.post_card_inner(&caller, params).await
    }

    async fn post_card_inner(
        self: &Arc<Self>,
        caller: &crate::state::CallerKind,
        mut params: CardPostParams,
    ) -> Result<Value, RpcError> {
        let (scope_id, explicit_swarm_id) = resolve_card_scope(params.swarm_id, params.scope_id)?;
        if params.from.trim().is_empty() {
            return Err(RpcError::new(
                RpcError::INVALID_PARAMS,
                "card.post 'from' must not be empty",
            ));
        }
        let not_found_msg = if let Some(ref sw) = explicit_swarm_id {
            if !self.swarms_map().lock().await.contains_key(sw) {
                return Err(RpcError::new(
                    error_codes::NOT_FOUND,
                    format!("swarm '{sw}' not found"),
                ));
            }
            format!("swarm '{sw}' not found")
        } else {
            format!("scope '{scope_id}' not found")
        };
        let target_project = self.scope_owning_project_including_cos(&scope_id).await;
        if Self::caller_project_cos_slug(caller).is_some()
            && target_project.is_none()
            && !self.is_known_scope(&scope_id).await
        {
            return Err(RpcError::new(error_codes::NOT_FOUND, not_found_msg));
        }
        self.enforce_single_voice_and_project_boundary(
            caller,
            target_project.as_ref(),
            true,
            "card.post",
            Some(&not_found_msg),
        )
        .await?;
        let (bound_from, delegated_by) = self.authorize_and_bind_actor_and_delegation(
            caller,
            &params.from,
            params.delegated_by.as_deref(),
            target_project.as_ref(),
            false,
        )?;
        params.from = bound_from;

        let mut to: Vec<String> = params
            .to
            .unwrap_or_default()
            .into_iter()
            .map(|s| s.trim().trim_start_matches('@').to_owned())
            .filter(|s| !s.is_empty())
            .collect();
        if to.is_empty()
            && matches!(
                params.kind,
                CardKind::Question { .. } | CardKind::Approval { .. }
            )
        {
            to.push("user".to_owned());
        }

        let now_ms = self.clock().now_ms();

        let payload = CardPayload {
            title: params.title,
            parent_card_id: params.parent_card_id.clone(),
            to: to.clone(),
            expires_at_ms: params.expires_at_ms,
            dedup_key: params.dedup_key.clone(),
            reply_to_member: params.reply_to_member.clone(),
            kind: params.kind,
        };
        if is_internal_board_meta_card(&payload) {
            return Err(RpcError::new(
                RpcError::INVALID_PARAMS,
                "card.post cannot forge internal system event/triage meta-cards",
            ));
        }
        payload
            .validate()
            .map_err(|msg| RpcError::new(RpcError::INVALID_PARAMS, msg))?;
        if matches!(payload.kind, CardKind::Approval { .. })
            && (delegated_by.is_some() || matches!(caller, crate::state::CallerKind::Agent(_)))
        {
            return Err(RpcError::new(
                RpcError::INVALID_PARAMS,
                "CardKind::Approval cannot be posted by delegated or agent callers ([D68]/[D70])",
            ));
        }

        // Enforce receiver-side Approval card invariants fail-closed ([D68], [D70], PR-08).
        self.validate_approval_card_against_store(&payload, now_ms)
            .await?;

        let summary_body = params.body.unwrap_or_else(|| {
            if let Some(ref t) = payload.title
                && !t.trim().is_empty()
            {
                format!(
                    "[card:{}] {} - {}",
                    payload.kind.kind_name(),
                    t,
                    payload.kind.summary_text()
                )
            } else {
                format!(
                    "[card:{}] {}",
                    payload.kind.kind_name(),
                    payload.kind.summary_text()
                )
            }
        });

        let candidate_swarm_id = SwarmId::from(scope_id.as_str());
        let existing_swarm = self
            .swarms_map()
            .lock()
            .await
            .get(&candidate_swarm_id)
            .cloned();

        // If caller explicitly passed `swarm_id` (and not `scope_id`), fail closed with NOT_FOUND
        // when that swarm does not exist (preserves existing swarm-board semantics).
        if existing_swarm.is_none() && explicit_swarm_id.is_some() {
            return Err(RpcError::new(
                error_codes::NOT_FOUND,
                format!("swarm '{}' not found", candidate_swarm_id),
            ));
        }

        let is_non_progress_meta = epsilon_core::is_internal_board_meta_card(&payload)
            || payload
                .dedup_key
                .as_deref()
                .is_some_and(|k| k.starts_with("stall:"));
        let (entry, card, wake_ups, emitted_swarm_id) = if let Some(swarm_arc) = existing_swarm {
            let bus_kp = self.load_or_generate_bus_identity_key().await?;
            let author_peer = bus_kp.peer_id();
            let urgent = params.urgent.unwrap_or(false);

            let (entry, card, wake_ups, member_meta, wakeup_guards) = {
                let mut swarm = swarm_arc.lock().await;
                if let Some(ref dkey) = payload.dedup_key
                    && let Some(existing) = swarm.find_open_card_by_dedup_key(
                        dkey,
                        &params.from,
                        &payload.kind,
                        &payload.to,
                        now_ms,
                    )
                {
                    return Ok(json!({
                        "card_id": existing.card_id,
                        "scope_id": scope_id,
                        "card": existing,
                        "wake_ups": [],
                        "deduplicated": true,
                    }));
                }
                let resolved_thread_id = if let Some(tid) = params.thread_id {
                    Some(tid)
                } else if let Some(ref parent_id) = params.parent_card_id {
                    let parent_thread = swarm
                        .project_card(parent_id, now_ms)
                        .and_then(|p| p.thread_id);
                    Some(parent_thread.unwrap_or_else(|| parent_id.clone()))
                } else {
                    None
                };

                let wakeup_to: Vec<String> = to
                    .iter()
                    .filter(|recipient| {
                        recipient.as_str() == "all" || swarm.member(recipient.as_str()).is_some()
                    })
                    .cloned()
                    .collect();

                let (entry, _env, wakes) = swarm
                    .post_board_v2_delegated_signed(
                        &params.from,
                        summary_body,
                        &wakeup_to,
                        urgent,
                        BoardEntryKind::Card,
                        resolved_thread_id,
                        params.parent_card_id,
                        Some(BoardPayload::Card(Box::new(payload))),
                        delegated_by,
                        author_peer,
                        &bus_kp,
                        &Ed25519Verifier,
                    )
                    .await
                    .map_err(map_core_err)?;

                let card_id = entry
                    .op_id
                    .clone()
                    .unwrap_or_else(|| format!("seq-{}", entry.seq));
                let card = swarm.project_card(&card_id, now_ms).ok_or_else(|| {
                    RpcError::new(
                        RpcError::INTERNAL_ERROR,
                        "posted card missing from projection",
                    )
                })?;

                let mut meta = BTreeMap::new();
                let mut guards = Vec::with_capacity(wakes.len());
                for w in &wakes {
                    guards.push(self.begin_session_wakeup(&w.session_id));
                    if let Some(m) = swarm.member(&w.member) {
                        meta.insert(
                            w.member.clone(),
                            (
                                m.workspace_path.clone(),
                                swarm.member_session_path(&w.member),
                            ),
                        );
                    }
                }
                (entry, card, wakes, meta, guards)
            };

            self.deliver_board_wakeups(
                &candidate_swarm_id,
                &params.from,
                entry.seq,
                &wake_ups,
                &member_meta,
                wakeup_guards,
            )
            .await
            .map_err(map_core_err)?;

            self.flush_swarm_events(&candidate_swarm_id).await;
            if !is_non_progress_meta {
                self.notify_swarm_activity(&candidate_swarm_id).await;
            }
            self.sync_swarm_stall_status(&candidate_swarm_id).await;
            (entry, card, wake_ups, Some(candidate_swarm_id))
        } else {
            // Generalized non-swarm scope persistence: append-only `<home>/scopes/<scope_id>/board.jsonl` (0600).
            let author_peer = self
                .load_or_generate_bus_identity_key()
                .await
                .ok()
                .map(|kp| kp.peer_id());
            let (entry, card) = {
                let _lock = self.scope_board_lock().lock().await;
                let mut existing_entries = self.load_scope_board_entries(&scope_id).await?;
                if let Some(ref dkey) = payload.dedup_key {
                    let (existing_cards, _) =
                        project_scope_cards(&scope_id, &existing_entries, now_ms);
                    if let Some(existing) = existing_cards.into_iter().find(|c| {
                        epsilon_core::card_matches_scoped_dedup(
                            c,
                            dkey.as_str(),
                            &params.from,
                            &payload.kind,
                            &payload.to,
                        )
                    }) {
                        return Ok(json!({
                            "card_id": existing.card_id,
                            "scope_id": scope_id,
                            "card": existing,
                            "wake_ups": [],
                            "deduplicated": true,
                        }));
                    }
                }
                let next_seq = existing_entries
                    .iter()
                    .map(|e| e.seq)
                    .max()
                    .unwrap_or(0)
                    .saturating_add(1);
                let op_id = self.rng().next_id("art");
                let resolved_thread_id = if let Some(tid) = params.thread_id {
                    Some(tid)
                } else if let Some(ref parent_id) = params.parent_card_id {
                    let (cards, _) = project_scope_cards(&scope_id, &existing_entries, now_ms);
                    let parent_thread = cards
                        .iter()
                        .find(|c| c.card_id == *parent_id)
                        .and_then(|c| c.thread_id.clone());
                    Some(parent_thread.unwrap_or_else(|| parent_id.clone()))
                } else {
                    None
                };

                let entry = BoardEntry {
                    seq: next_seq,
                    swarm_id: SwarmId::default(),
                    from: params.from.clone(),
                    delegated_by,
                    mentions: to,
                    body: summary_body,
                    ts_ms: now_ms,
                    op_id: Some(op_id.clone()),
                    origin_peer: author_peer,
                    lamport_ts: Some(next_seq),
                    kind: BoardEntryKind::Card,
                    thread_id: resolved_thread_id,
                    reply_to: params.parent_card_id,
                    payload: Some(BoardPayload::Card(Box::new(payload))),
                    resolves_op_id: None,
                    resolution: None,
                };
                self.append_scope_board_entry_unlocked(&scope_id, &entry)
                    .await?;
                existing_entries.push(entry.clone());
                let (cards, _) = project_scope_cards(&scope_id, &existing_entries, now_ms);
                let card = cards
                    .into_iter()
                    .find(|c| c.card_id == op_id)
                    .ok_or_else(|| {
                        RpcError::new(
                            RpcError::INTERNAL_ERROR,
                            "posted scope card missing from projection",
                        )
                    })?;
                (entry, card)
            };
            (entry, card, Vec::new(), None)
        };

        let _ = emitted_swarm_id;
        // Emit `DaemonEvent::CardUpserted` for both swarm and non-swarm scopes (Spec §3.5).
        self.events().publish(
            EventScope::Scope(scope_id.clone()),
            DaemonEvent::CardUpserted {
                scope_id: scope_id.clone(),
                card: Box::new(card.clone()),
            },
        );

        // Optionally bind a pointer-only `EntryKind::CardRef` to the originating session turn.
        let card_ref_entry_id = if let Some(ref attach_sid) = params.attach_to_session {
            let (title, media_type, file_count) = card_ref_hints(&card);
            let eid = self
                .append_card_ref_to_session(
                    attach_sid,
                    scope_id.clone(),
                    card.card_id.clone(),
                    CardRefRole::Produced,
                    params.tool_call_id,
                    title,
                    media_type,
                    file_count,
                )
                .await?;
            Some(eid)
        } else {
            None
        };

        let mut resp = json!({
            "card_id": card.card_id,
            "scope_id": scope_id,
            "card": card,
            "entry": entry,
            "wake_ups": wake_ups,
        });
        if let Some(eid) = card_ref_entry_id
            && let Some(obj) = resp.as_object_mut()
        {
            obj.insert("card_ref_entry_id".to_owned(), json!(eid));
        }
        Ok(resp)
    }

    pub(crate) async fn rpc_card_respond(
        self: &Arc<Self>,
        caller: &RpcCallerContext,
        mut params: Value,
    ) -> Result<Value, RpcError> {
        let caller_kind = self.extract_caller_kind_from_params(&mut params)?;
        let mut params: CardRespondParams = parse_params(params)?;
        let (bare_card_id, inferred_scope) = parse_qualified_card_id(&params.card_id);
        if params.from.trim().is_empty() {
            return Err(RpcError::new(
                RpcError::INVALID_PARAMS,
                "card.respond 'from' must not be empty",
            ));
        }
        if bare_card_id.is_empty() {
            return Err(RpcError::new(
                RpcError::INVALID_PARAMS,
                "card.respond 'card_id' must not be empty",
            ));
        }
        params.card_id = bare_card_id;
        let (scope_id, explicit_swarm_id, explicit_scope) =
            match merge_qualified_scope(params.swarm_id, params.scope_id, inferred_scope)? {
                Some((sc, sw)) => (sc, sw, true),
                None => (
                    self.find_local_scope_for_card(&params.card_id).await?,
                    None,
                    false,
                ),
            };
        let not_found_msg = if let Some(ref sw) = explicit_swarm_id {
            if !self.swarms_map().lock().await.contains_key(sw) {
                return Err(RpcError::new(
                    error_codes::NOT_FOUND,
                    format!("swarm '{sw}' not found"),
                ));
            }
            format!("swarm '{sw}' not found")
        } else if explicit_scope {
            format!(
                "card '{}' not found in scope '{}'",
                params.card_id, scope_id
            )
        } else {
            format!(
                "card '{}' not found in any local swarm or scope",
                params.card_id
            )
        };
        let target_project = self.scope_owning_project_including_cos(&scope_id).await;
        if self
            .is_unknown_scope_for_agent(&caller_kind, &scope_id, target_project.as_ref(), true)
            .await
        {
            return Err(RpcError::new(error_codes::NOT_FOUND, not_found_msg));
        }
        self.enforce_single_voice_and_project_boundary(
            &caller_kind,
            target_project.as_ref(),
            true,
            "card.respond",
            Some(&not_found_msg),
        )
        .await?;
        let (bound_from, delegated_by) = self.authorize_and_bind_actor_and_delegation(
            &caller_kind,
            &params.from,
            params.delegated_by.as_deref(),
            target_project.as_ref(),
            false,
        )?;
        params.from = bound_from;
        let data_json_commit = params.data_json.as_ref().and_then(|v| {
            v.get("commit_sha")
                .or_else(|| v.get("fix_commit"))
                .and_then(|c| c.as_str())
                .map(str::trim)
                .filter(|c| is_valid_commit_ref(c))
                .map(str::to_owned)
        });
        let resolved_commit = resolve_optional_commit_param(
            params.commit_sha.as_deref(),
            params.fix_commit.as_deref(),
            data_json_commit.as_deref(),
            params.text.as_deref(),
        )?;

        let candidate_swarm_id = SwarmId::from(scope_id.as_str());
        let existing_swarm = self
            .swarms_map()
            .lock()
            .await
            .get(&candidate_swarm_id)
            .cloned();
        if existing_swarm.is_none() && explicit_swarm_id.is_some() {
            return Err(RpcError::new(
                error_codes::NOT_FOUND,
                format!("swarm '{}' not found", candidate_swarm_id),
            ));
        }
        let now_ms = self.clock().now_ms();

        // Snapshot target card and its originating peer for strict fail-closed validation BEFORE
        // any side effects (`OPP-04`, `[D68]`, `[D70]`, `PR-08`).
        let (target_card, target_origin_peer) = if let Some(ref swarm_arc) = existing_swarm {
            let swarm = swarm_arc.lock().await;
            let card = swarm.project_card(&params.card_id, now_ms).ok_or_else(|| {
                RpcError::new(
                    error_codes::NOT_FOUND,
                    format!(
                        "card '{}' not found in swarm '{}'",
                        params.card_id, candidate_swarm_id
                    ),
                )
            })?;
            let origin_peer = swarm
                .board_entry_by_op_id(&card.card_id)
                .and_then(|e| e.origin_peer.clone());
            (card, origin_peer)
        } else {
            let entries = self.load_scope_board_entries(&scope_id).await?;
            let (cards, _) = project_scope_cards(&scope_id, &entries, now_ms);
            let card = cards
                .into_iter()
                .find(|c| c.card_id == params.card_id)
                .ok_or_else(|| {
                    RpcError::new(
                        error_codes::NOT_FOUND,
                        format!(
                            "card '{}' not found in scope '{}'",
                            params.card_id, scope_id
                        ),
                    )
                })?;
            let origin_peer = entries
                .iter()
                .find(|e| e.op_id.as_deref() == Some(card.card_id.as_str()))
                .and_then(|e| e.origin_peer.clone());
            (card, origin_peer)
        };

        if target_card.state.is_terminal() {
            return Err(RpcError::new(
                RpcError::INVALID_PARAMS,
                format!(
                    "card '{}' is already in terminal state '{}'",
                    target_card.card_id, target_card.state
                ),
            ));
        }

        // Deduplicate `selected_choices` preserving first-seen order (`CARD-06`).
        let mut selected_choices: Vec<String> = Vec::with_capacity(params.selected_choices.len());
        for chosen in &params.selected_choices {
            if !selected_choices.iter().any(|existing| existing == chosen) {
                selected_choices.push(chosen.clone());
            }
        }

        match &target_card.kind {
            CardKind::Question {
                choices,
                multi_select,
                allow_freeform,
                ..
            } => {
                if !*multi_select && selected_choices.len() > 1 {
                    return Err(RpcError::new(
                        RpcError::INVALID_PARAMS,
                        "single-select question card accepts at most one selected choice",
                    ));
                }
                for chosen in &selected_choices {
                    if !choices.iter().any(|c| c.id == *chosen) {
                        return Err(RpcError::new(
                            RpcError::INVALID_PARAMS,
                            format!(
                                "selected choice '{}' is not a valid option on card '{}'",
                                chosen, target_card.card_id
                            ),
                        ));
                    }
                }
                let has_text = params.text.as_deref().is_some_and(|t| !t.trim().is_empty());
                if has_text && !*allow_freeform {
                    return Err(RpcError::new(
                        RpcError::INVALID_PARAMS,
                        format!(
                            "card '{}' does not allow freeform text responses",
                            target_card.card_id
                        ),
                    ));
                }
                if selected_choices.is_empty() && !has_text {
                    return Err(RpcError::new(
                        RpcError::INVALID_PARAMS,
                        "question card response must select a choice or provide non-empty text",
                    ));
                }
            }
            CardKind::Custom { actions, .. } => {
                if let Some(ref action) = params.action
                    && !actions.is_empty()
                    && !actions.iter().any(|a| a == action)
                {
                    return Err(RpcError::new(
                        RpcError::INVALID_PARAMS,
                        format!(
                            "custom card action '{}' is not in allowed actions {:?}",
                            action, actions
                        ),
                    ));
                }
            }
            _ => {}
        }

        // Validate the exact payload we will post before committing a WebAuthn sign_count
        // or deciding a receiver-backed approval.
        let validated_response = |action, next_state| -> Result<CardResponsePayload, RpcError> {
            let payload = CardResponsePayload {
                card_id: params.card_id,
                selected_choices,
                action,
                text: params.text,
                data_json: params.data_json,
                next_state,
                delivery_status: Some(CardAnswerDeliveryStatus::Recorded),
                resumed_targets: Vec::new(),
            };
            payload
                .validate()
                .map_err(|msg| RpcError::new(RpcError::INVALID_PARAMS, msg))?;
            Ok(payload)
        };

        let resp_payload = match &target_card.kind {
            CardKind::Approval {
                approval_id,
                dispatch_id,
                payload_sha256,
                target_peer_id,
                expires_at_ms,
                ..
            } => {
                // Remote MeshPeer governance gate (`[D68]`/`[D70]`/`PR-08`):
                // 1. ONLY `OwnerDevice` mesh peers may decide `CardKind::Approval` remotely;
                //    `DevServer` and `EphemeralVm` MUST fail closed unconditionally.
                // 2. Remote `MeshPeer` callers MUST supply a cryptographic Ed25519 owner
                //    signature (`signed_decision` OR `owner_signature_hex` + `owner_pubkey_hex`)
                //    for EVERY action (`approve_once`, `approve_swarm`, AND `deny`) and MUST
                //    NEVER fall through to unsigned `rpc_inbox_approve` / `rpc_inbox_deny`.
                if let RpcCallerContext::MeshPeer(peer) = caller {
                    if peer.auth_node.trust_tier != NodeTrustTier::OwnerDevice {
                        return Err(mesh_rpc_error(
                            MeshErrorKind::AuthDenied,
                            format!(
                                "{} peer '{}' is not authorized to decide approval card '{}' ([D68]/[D70])",
                                peer.auth_node.trust_tier,
                                peer.auth_node.peer_id,
                                target_card.card_id
                            ),
                        ));
                    }
                    let has_signed_decision = params.signed_decision.is_some();
                    let has_owner_sig_pair =
                        params.owner_signature_hex.is_some() && params.owner_pubkey_hex.is_some();
                    if !has_signed_decision && !has_owner_sig_pair {
                        return Err(mesh_rpc_error(
                            MeshErrorKind::AuthDenied,
                            format!(
                                "remote owner_device peer '{}' must supply an Ed25519 owner signature ('signed_decision' or 'owner_signature_hex' + 'owner_pubkey_hex') to decide approval card '{}' ([D68]/[D70])",
                                peer.auth_node.peer_id, target_card.card_id
                            ),
                        ));
                    }
                }

                // Only the owner ("user") may decide receiver-side Approval cards ([D68]/[D70]).
                if delegated_by.is_some()
                    || matches!(caller_kind, crate::state::CallerKind::Agent(_))
                {
                    return Err(RpcError::new(
                        error_codes::INVALID_STATE,
                        format!(
                            "approval card '{}' is strictly owner-only and cannot be decided by delegated or agent callers ([D68]/[D70])",
                            target_card.card_id
                        ),
                    ));
                }
                if params.from != "user" {
                    return Err(RpcError::new(
                        RpcError::INVALID_PARAMS,
                        format!(
                            "approval card '{}' can only be decided by 'user', not '{}'",
                            target_card.card_id, params.from
                        ),
                    ));
                }
                // Verify the Approval card was admitted/signed locally by this receiving daemon
                // so a remotely spoofed entry can never be executed ([D68], [D70], PR-08).
                let local_peer = self.load_or_generate_bus_identity_key().await?.peer_id();
                if target_origin_peer.as_ref() != Some(&local_peer) {
                    return Err(RpcError::new(
                        RpcError::INVALID_PARAMS,
                        format!(
                            "approval card '{}' was not admitted by the local receiving daemon peer '{}'",
                            target_card.card_id, local_peer
                        ),
                    ));
                }
                if let Some(tp) = target_peer_id
                    && tp != &local_peer
                {
                    return Err(RpcError::new(
                        RpcError::INVALID_PARAMS,
                        format!(
                            "approval card '{}' target_peer_id '{}' does not match local daemon peer '{}'",
                            target_card.card_id, tp, local_peer
                        ),
                    ));
                }
                if now_ms >= *expires_at_ms {
                    return Err(RpcError::new(
                        RpcError::INVALID_PARAMS,
                        format!("approval card '{}' has expired", target_card.card_id),
                    ));
                }

                let action_str: String = if let Some(ref signed) = params.signed_decision {
                    let derived = match signed.decision {
                        ApprovalDecisionKind::ApproveOnce => "approve_once",
                        ApprovalDecisionKind::ApproveForSwarm => "approve_swarm",
                        ApprovalDecisionKind::Deny => "deny",
                    };
                    if let Some(ref explicit) = params.action
                        && explicit != derived
                    {
                        return Err(RpcError::new(
                            RpcError::INVALID_PARAMS,
                            format!(
                                "card.respond action '{explicit}' does not match signed_decision '{derived}'"
                            ),
                        ));
                    }
                    if signed.approval_id != *approval_id
                        || signed.dispatch_id != *dispatch_id
                        || !signed
                            .payload_sha256_hex
                            .eq_ignore_ascii_case(payload_sha256)
                    {
                        return Err(RpcError::new(
                            RpcError::INVALID_PARAMS,
                            format!(
                                "signed_decision does not match approval card '{}' (approval_id/dispatch_id/payload_sha256)",
                                target_card.card_id
                            ),
                        ));
                    }
                    derived.to_owned()
                } else {
                    let action = params.action.as_deref().ok_or_else(|| {
                        RpcError::new(
                            RpcError::INVALID_PARAMS,
                            "approval card response requires 'action' ('approve_once', 'approve_swarm', or 'deny')",
                        )
                    })?;
                    if !matches!(action, "approve_once" | "approve_swarm" | "deny") {
                        return Err(RpcError::new(
                            RpcError::INVALID_PARAMS,
                            format!(
                                "invalid approval card action '{action}' (expected 'approve_once', 'approve_swarm', or 'deny')"
                            ),
                        ));
                    }
                    action.to_owned()
                };

                // Strictly verify against authoritative Layer-4 ApprovalStore fail-closed:
                // unbacked, already-decided, expired, mismatched, or TTL-extended Approval cards
                // MUST NEVER succeed ([D68], [D70], PR-08).
                let (expected_approval, target_project) = {
                    let _guard = self.dispatch_lock().lock().await;
                    let store = self.load_approval_store().await.map_err(map_core_err)?;
                    let existing = store.get(approval_id).ok_or_else(|| {
                        RpcError::new(
                            error_codes::NOT_FOUND,
                            format!(
                                "approval card '{}' is not backed by any receiver ApprovalStore record '{}'",
                                target_card.card_id, approval_id
                            ),
                        )
                    })?;
                    if existing.status != ApprovalStatus::Pending {
                        return Err(RpcError::new(
                            RpcError::INVALID_PARAMS,
                            format!(
                                "approval record '{}' is no longer pending (status='{}')",
                                approval_id, existing.status
                            ),
                        ));
                    }
                    if now_ms >= existing.expires_at_ms {
                        return Err(RpcError::new(
                            RpcError::INVALID_PARAMS,
                            format!("approval record '{}' has expired", approval_id),
                        ));
                    }
                    if existing.dispatch_id != *dispatch_id
                        || !existing
                            .payload_sha256_hex
                            .eq_ignore_ascii_case(payload_sha256)
                    {
                        return Err(RpcError::new(
                            RpcError::INVALID_PARAMS,
                            format!(
                                "approval card '{}' does not match receiver ApprovalStore dispatch_id/payload_sha256",
                                approval_id
                            ),
                        ));
                    }
                    if *expires_at_ms > existing.expires_at_ms
                        || target_card
                            .expires_at_ms
                            .is_some_and(|eff| eff > existing.expires_at_ms)
                    {
                        return Err(RpcError::new(
                            RpcError::INVALID_PARAMS,
                            format!(
                                "approval card '{}' extends receiver ApprovalStore TTL",
                                approval_id
                            ),
                        ));
                    }
                    if existing.project != existing.request.project {
                        return Err(RpcError::new(
                            error_codes::INVALID_STATE,
                            format!(
                                "approval '{}' has inconsistent project '{}' vs request project '{}'",
                                existing.approval_id, existing.project, existing.request.project
                            ),
                        ));
                    }
                    let proj = ProjectSlug::is_valid(existing.project.as_str())
                        .then_some(existing.project.as_str().to_owned());
                    (existing.clone(), proj)
                };

                if let RpcCallerContext::MeshPeer(peer) = caller
                    && !owner_cert_allows_project(
                        &peer.auth_node.allowed_projects,
                        target_project.as_deref(),
                    )
                {
                    return Err(mesh_rpc_error(
                        MeshErrorKind::AuthDenied,
                        format!(
                            "project-scoped owner_device peer '{}' is not authorized to decide approval card '{}' for project {:?}",
                            peer.auth_node.peer_id, target_card.card_id, target_project
                        ),
                    ));
                }

                // Mandatory WebAuthn ES256 UV=1 hardware gate for browser peers
                // (`bound_origin.is_some()`, Phase 3, ADR 0027):
                // Runs read-only preflight BEFORE any ApprovalStore or sign_count mutation.
                let requires_webauthn_commit = self
                    .preflight_browser_webauthn_approval(
                        caller,
                        &candidate_swarm_id,
                        &target_card.card_id,
                        approval_id,
                        dispatch_id,
                        payload_sha256,
                        &action_str,
                        target_peer_id.as_ref(),
                        params.webauthn_assertion.as_ref(),
                    )
                    .await?;

                let response = validated_response(
                    Some(action_str.clone()),
                    Some(CardLifecycleState::Resolved),
                )?;

                // Route through Ed25519 owner-signature verification (`OPP-04`, `[D68]`, `[D70]`):
                // - Mandatory for all `RpcCallerContext::MeshPeer` callers (enforced above and below).
                // - Optional for `RpcCallerContext::LocalUnix` (preserves backwards-compatible
                //   unsigned local `daemon.sock` responses, while still verifying any signature
                //   when supplied).
                let allow_browser_peer = if requires_webauthn_commit {
                    caller.mesh_peer().map(|p| &p.auth_node.peer_id)
                } else {
                    None
                };

                if let Some(ref signed) = params.signed_decision {
                    if requires_webauthn_commit {
                        let authorized_pubkeys = self
                            .load_trusted_owner_ed25519_pubkeys(
                                &local_peer,
                                target_project.as_deref(),
                                now_ms,
                                allow_browser_peer,
                            )
                            .await?;
                        epsilon_crypto::verify_mobile_approval_decision(
                            signed,
                            &expected_approval,
                            &local_peer,
                            &authorized_pubkeys,
                            now_ms,
                            &Ed25519Verifier,
                        )
                        .map_err(|err| {
                            mesh_rpc_error(
                                MeshErrorKind::AuthDenied,
                                format!("signed approval decision verification failed: {err}"),
                            )
                        })?;
                        if let (RpcCallerContext::MeshPeer(peer), Some(assertion)) =
                            (caller, params.webauthn_assertion.as_ref())
                        {
                            self.commit_browser_webauthn_approval_sign_count(
                                &peer.auth_node.peer_id,
                                &candidate_swarm_id,
                                &target_card.card_id,
                                approval_id,
                                dispatch_id,
                                payload_sha256,
                                &action_str,
                                target_peer_id.as_ref(),
                                assertion,
                            )
                            .await?;
                        }
                    }
                    self.apply_signed_mobile_approval(signed, allow_browser_peer)
                        .await?;
                } else {
                    let require_signature = matches!(caller, RpcCallerContext::MeshPeer(_))
                        || params.owner_signature_hex.is_some()
                        || params.owner_pubkey_hex.is_some();
                    if require_signature {
                        let sig = params.owner_signature_hex.as_deref().ok_or_else(|| {
                            RpcError::new(
                                RpcError::INVALID_PARAMS,
                                "owner_pubkey_hex requires matching owner_signature_hex",
                            )
                        })?;
                        let pubkey = params.owner_pubkey_hex.as_deref().ok_or_else(|| {
                            RpcError::new(
                                RpcError::INVALID_PARAMS,
                                "owner_signature_hex requires matching owner_pubkey_hex",
                            )
                        })?;
                        let authorized_pubkeys = self
                            .load_trusted_owner_ed25519_pubkeys(
                                &local_peer,
                                target_project.as_deref(),
                                now_ms,
                                allow_browser_peer,
                            )
                            .await?;
                        verify_approval_card_response_signature(
                            &candidate_swarm_id,
                            &target_card.card_id,
                            approval_id,
                            dispatch_id,
                            payload_sha256,
                            &action_str,
                            target_peer_id.as_ref(),
                            pubkey,
                            sig,
                            &authorized_pubkeys,
                            &Ed25519Verifier,
                        )
                        .map_err(map_core_err)?;
                    }

                    if requires_webauthn_commit
                        && let (RpcCallerContext::MeshPeer(peer), Some(assertion)) =
                            (caller, params.webauthn_assertion.as_ref())
                    {
                        self.commit_browser_webauthn_approval_sign_count(
                            &peer.auth_node.peer_id,
                            &candidate_swarm_id,
                            &target_card.card_id,
                            approval_id,
                            dispatch_id,
                            payload_sha256,
                            &action_str,
                            target_peer_id.as_ref(),
                            assertion,
                        )
                        .await?;
                    }

                    // Ed25519 owner-signature (and browser WebAuthn UV=1) verification above has
                    // already passed for remote `MeshPeer(OwnerDevice)` callers (or caller is
                    // trusted `LocalUnix`), so apply the verified local approval transition.
                    match action_str.as_str() {
                        "approve_once" => {
                            self.rpc_inbox_approve(
                                &RpcCallerContext::LocalUnix,
                                json!({
                                    "approval_id": approval_id,
                                    "mode": "once",
                                }),
                            )
                            .await?;
                        }
                        "approve_swarm" => {
                            self.rpc_inbox_approve(
                                &RpcCallerContext::LocalUnix,
                                json!({
                                    "approval_id": approval_id,
                                    "mode": "swarm",
                                }),
                            )
                            .await?;
                        }
                        "deny" => {
                            self.rpc_inbox_deny(
                                &RpcCallerContext::LocalUnix,
                                json!({
                                    "approval_id": approval_id,
                                    "reason": response.text.as_deref().unwrap_or("denied via card"),
                                }),
                            )
                            .await?;
                        }
                        _ => unreachable!(),
                    }
                }
                response
            }
            _ => validated_response(params.action, params.next_state)?,
        };

        // Phase 1 Deliverable 6 (Delivery Honesty): NEVER persist `Resumed` optimistically prior
        // to confirmed actual wake delivery! Always persist the owner's `CardResponse` entry
        // honestly with `delivery_status = Recorded` and `resumed_targets = []` first, and ONLY
        // after actual wake enqueue confirms `!actually_delivered.is_empty()` append a separate
        // lightweight `epsilon.card_delivery_confirm` meta-card (never mutating or re-signing the
        // owner's `CardResponse` entry and never resending).
        let body = format_card_response_body(&resp_payload.card_id, &resp_payload);

        let (entry, mut updated_card, mut response, wake_ups, mut actually_delivered) =
            if let Some(ref swarm_arc) = existing_swarm {
                let bus_kp = self.load_or_generate_bus_identity_key().await?;
                let author_peer = bus_kp.peer_id();
                let urgent = params.urgent.unwrap_or(false);

                let (entry, updated_card, response, wake_ups, member_meta, wakeup_guards) = {
                    let mut swarm = swarm_arc.lock().await;
                    // Exclude remote proxies (`host_peer.is_some()`), killed roster members, and
                    // killed sessions inside the same swarm lock!
                    let is_locally_deliverable = |name: &str| -> bool {
                        swarm.member(name).is_some_and(|m| {
                            m.host_peer.is_none()
                                && m.state != MemberState::Killed
                                && !self.is_session_killed_pub(&m.session_id)
                        })
                    };
                    let swarm_live_target: Option<String> = if let Some(ref reply_to) =
                        target_card.reply_to_member
                        && reply_to != &params.from
                        && reply_to != "user"
                        && is_locally_deliverable(reply_to)
                    {
                        Some(reply_to.clone())
                    } else if target_card.from != params.from
                        && target_card.from != "user"
                        && is_locally_deliverable(&target_card.from)
                    {
                        Some(target_card.from.clone())
                    } else if params.from != epsilon_core::COORDINATOR_NAME
                        && is_locally_deliverable(epsilon_core::COORDINATOR_NAME)
                    {
                        Some(epsilon_core::COORDINATOR_NAME.to_owned())
                    } else {
                        None
                    };
                    let explicit_to: Vec<String> = swarm_live_target.into_iter().collect();

                    let thread_id = target_card
                        .thread_id
                        .clone()
                        .or_else(|| Some(target_card.card_id.clone()));

                    let (entry, _env, wakes) = swarm
                        .post_board_v2_delegated_signed(
                            &params.from,
                            body.clone(),
                            &explicit_to,
                            urgent,
                            BoardEntryKind::CardResponse,
                            thread_id,
                            Some(target_card.card_id.clone()),
                            Some(BoardPayload::CardResponse(Box::new(resp_payload))),
                            delegated_by,
                            author_peer,
                            &bus_kp,
                            &Ed25519Verifier,
                        )
                        .await
                        .map_err(map_core_err)?;

                    let updated_card = swarm
                        .project_card(&target_card.card_id, now_ms)
                        .ok_or_else(|| {
                            RpcError::new(
                                RpcError::INTERNAL_ERROR,
                                "card missing from projection after response",
                            )
                        })?;
                    let response: CardResponse =
                        updated_card.responses.last().cloned().ok_or_else(|| {
                            RpcError::new(
                                RpcError::INTERNAL_ERROR,
                                "card response missing from projection",
                            )
                        })?;

                    let mut meta = BTreeMap::new();
                    let mut guards = Vec::with_capacity(wakes.len());
                    for w in &wakes {
                        guards.push(self.begin_session_wakeup(&w.session_id));
                        if let Some(m) = swarm.member(&w.member) {
                            meta.insert(
                                w.member.clone(),
                                (
                                    m.workspace_path.clone(),
                                    swarm.member_session_path(&w.member),
                                ),
                            );
                        }
                    }
                    (entry, updated_card, response, wakes, meta, guards)
                };

                let delivered = match self
                    .deliver_board_wakeups_reporting(
                        &candidate_swarm_id,
                        &params.from,
                        entry.seq,
                        &wake_ups,
                        &member_meta,
                        wakeup_guards,
                    )
                    .await
                {
                    Ok(targets) => targets,
                    Err(err) => {
                        tracing::warn!(
                            swarm_id = %candidate_swarm_id,
                            card_id = %updated_card.card_id,
                            "card.respond wake delivery failed; keeping honest Recorded status: {err}"
                        );
                        Vec::new()
                    }
                };

                self.flush_swarm_events(&candidate_swarm_id).await;
                self.notify_swarm_activity(&candidate_swarm_id).await;
                self.sync_swarm_stall_status(&candidate_swarm_id).await;
                (entry, updated_card, response, wake_ups, delivered)
            } else {
                let author_peer = self
                    .load_or_generate_bus_identity_key()
                    .await
                    .ok()
                    .map(|kp| kp.peer_id());
                let (entry, updated_card, response) = {
                    let _lock = self.scope_board_lock().lock().await;
                    let mut entries = self.load_scope_board_entries(&scope_id).await?;
                    let next_seq = entries
                        .iter()
                        .map(|e| e.seq)
                        .max()
                        .unwrap_or(0)
                        .saturating_add(1);
                    let op_id = self.rng().next_id("resp");
                    let thread_id = target_card
                        .thread_id
                        .clone()
                        .or_else(|| Some(target_card.card_id.clone()));
                    let entry = BoardEntry {
                        seq: next_seq,
                        swarm_id: SwarmId::default(),
                        from: params.from.clone(),
                        delegated_by,
                        mentions: Vec::new(),
                        body: body.clone(),
                        ts_ms: now_ms,
                        op_id: Some(op_id),
                        origin_peer: author_peer,
                        lamport_ts: Some(next_seq),
                        kind: BoardEntryKind::CardResponse,
                        thread_id,
                        reply_to: Some(target_card.card_id.clone()),
                        payload: Some(BoardPayload::CardResponse(Box::new(resp_payload))),
                        resolves_op_id: None,
                        resolution: None,
                    };
                    self.append_scope_board_entry_unlocked(&scope_id, &entry)
                        .await?;
                    entries.push(entry.clone());
                    let (cards, _) = project_scope_cards(&scope_id, &entries, now_ms);
                    let updated_card = cards
                        .into_iter()
                        .find(|c| c.card_id == target_card.card_id)
                        .ok_or_else(|| {
                            RpcError::new(
                                RpcError::INTERNAL_ERROR,
                                "card missing from scope projection after response",
                            )
                        })?;
                    let response = updated_card.responses.last().cloned().ok_or_else(|| {
                        RpcError::new(
                            RpcError::INTERNAL_ERROR,
                            "card response missing from scope projection",
                        )
                    })?;
                    (entry, updated_card, response)
                };
                (entry, updated_card, response, Vec::new(), Vec::new())
            };

        // If no local swarm member was resumed, attempt local enabled `cos.<slug>` / `user-agent`
        // delivery ONLY on owner-initiated replies, confirming actual enqueue before marking Resumed.
        if actually_delivered.is_empty()
            && let Some((cos_label, cos_record)) = self
                .resolve_live_local_cos_card_target(&caller_kind, &scope_id, &target_card.from)
                .await
            && self.deliver_card_response_to_cos_session(
                cos_record,
                &scope_id,
                &updated_card.card_id,
                &params.from,
                body,
            )
        {
            actually_delivered.push(cos_label);
        }

        // ONLY AFTER actual delivery succeeded, append a separate lightweight system delivery
        // confirmation record (never mutating or re-signing the owner's CardResponse entry).
        let delivery_status = if !actually_delivered.is_empty() {
            let confirm_op = epsilon_core::CardDeliveryConfirmOp {
                card_id: updated_card.card_id.clone(),
                response_id: response.response_id.clone(),
                delivery_status: CardAnswerDeliveryStatus::Resumed,
                resumed_targets: actually_delivered.clone(),
                confirmed_at_ms: self.clock().now_ms(),
            };
            let confirm_payload = CardPayload {
                title: None,
                parent_card_id: Some(updated_card.card_id.clone()),
                to: Vec::new(),
                expires_at_ms: None,
                dedup_key: None,
                reply_to_member: None,
                kind: CardKind::Custom {
                    type_tag: epsilon_core::CARD_DELIVERY_CONFIRM_TYPE_TAG.to_owned(),
                    schema_version: 1,
                    body_md: format!(
                        "delivery confirmed for response '{}' -> {:?}",
                        confirm_op.response_id, confirm_op.resumed_targets
                    ),
                    data_json: serde_json::to_value(&confirm_op).ok(),
                    actions: Vec::new(),
                },
            };
            let confirm_ok = if let Some(ref swarm_arc) = existing_swarm {
                match self.load_or_generate_bus_identity_key().await {
                    Ok(bus_kp) => {
                        let author_peer = bus_kp.peer_id();
                        let mut swarm = swarm_arc.lock().await;
                        match swarm
                            .post_board_v2_signed(
                                epsilon_core::SYSTEM_ACTOR_NAME,
                                "[card:delivery_confirm]",
                                &[],
                                false,
                                BoardEntryKind::Card,
                                updated_card.thread_id.clone(),
                                Some(response.response_id.clone()),
                                Some(BoardPayload::Card(Box::new(confirm_payload))),
                                author_peer,
                                &bus_kp,
                                &Ed25519Verifier,
                            )
                            .await
                        {
                            Ok(_) => {
                                if let Some(proj) =
                                    swarm.project_card(&updated_card.card_id, self.clock().now_ms())
                                {
                                    if let Some(proj_resp) = proj
                                        .responses
                                        .iter()
                                        .find(|r| r.response_id == response.response_id)
                                        .cloned()
                                    {
                                        response = proj_resp;
                                    }
                                    updated_card = proj;
                                }
                                true
                            }
                            Err(err) => {
                                tracing::warn!(
                                    card_id = %updated_card.card_id,
                                    "failed to persist card delivery confirmation on swarm board: {err}"
                                );
                                false
                            }
                        }
                    }
                    Err(err) => {
                        tracing::warn!(
                            card_id = %updated_card.card_id,
                            "failed to load bus identity key for delivery confirmation: {}",
                            err.message
                        );
                        false
                    }
                }
            } else {
                let author_peer = self
                    .load_or_generate_bus_identity_key()
                    .await
                    .ok()
                    .map(|kp| kp.peer_id());
                let _lock = self.scope_board_lock().lock().await;
                match self.load_scope_board_entries(&scope_id).await {
                    Ok(mut entries) => {
                        let next_seq = entries
                            .iter()
                            .map(|e| e.seq)
                            .max()
                            .unwrap_or(0)
                            .saturating_add(1);
                        let confirm_id = self.rng().next_id("confirm");
                        let confirm_entry = BoardEntry {
                            seq: next_seq,
                            swarm_id: SwarmId::default(),
                            from: epsilon_core::SYSTEM_ACTOR_NAME.to_owned(),
                            delegated_by: None,
                            mentions: Vec::new(),
                            body: "[card:delivery_confirm]".to_owned(),
                            ts_ms: confirm_op.confirmed_at_ms,
                            op_id: Some(confirm_id),
                            origin_peer: author_peer,
                            lamport_ts: Some(next_seq),
                            kind: BoardEntryKind::Card,
                            thread_id: updated_card.thread_id.clone(),
                            reply_to: Some(response.response_id.clone()),
                            payload: Some(BoardPayload::Card(Box::new(confirm_payload))),
                            resolves_op_id: None,
                            resolution: None,
                        };
                        match self
                            .append_scope_board_entry_unlocked(&scope_id, &confirm_entry)
                            .await
                        {
                            Ok(()) => {
                                entries.push(confirm_entry);
                                let (cards, _) =
                                    project_scope_cards(&scope_id, &entries, self.clock().now_ms());
                                if let Some(proj) = cards
                                    .into_iter()
                                    .find(|c| c.card_id == updated_card.card_id)
                                {
                                    if let Some(proj_resp) = proj
                                        .responses
                                        .iter()
                                        .find(|r| r.response_id == response.response_id)
                                        .cloned()
                                    {
                                        response = proj_resp;
                                    }
                                    updated_card = proj;
                                }
                                true
                            }
                            Err(err) => {
                                tracing::warn!(
                                    card_id = %updated_card.card_id,
                                    "failed to append card delivery confirmation on scope board: {}",
                                    err.message
                                );
                                false
                            }
                        }
                    }
                    Err(err) => {
                        tracing::warn!(
                            card_id = %updated_card.card_id,
                            "failed to reload scope board for delivery confirmation: {}",
                            err.message
                        );
                        false
                    }
                }
            };
            if confirm_ok {
                CardAnswerDeliveryStatus::Resumed
            } else {
                actually_delivered.clear();
                CardAnswerDeliveryStatus::Recorded
            }
        } else {
            CardAnswerDeliveryStatus::Recorded
        };
        let resumed_targets = actually_delivered;

        if updated_card.state == CardLifecycleState::Resolved
            && let Err(err) = self
                .auto_mark_reflection_resolved_for_card(
                    &updated_card.card_id,
                    resolved_commit,
                    now_ms,
                )
                .await
        {
            tracing::warn!(
                "card.respond failed to sync telemetry resolution for card '{}': {err}",
                updated_card.card_id
            );
        }

        self.events().publish(
            EventScope::Scope(scope_id.clone()),
            DaemonEvent::CardUpserted {
                scope_id: scope_id.clone(),
                card: Box::new(updated_card.clone()),
            },
        );

        Ok(json!({
            "card_id": updated_card.card_id,
            "scope_id": scope_id,
            "response": response,
            "card": updated_card,
            "entry": entry,
            "wake_ups": wake_ups,
            "delivery_status": delivery_status,
            "resumed_targets": resumed_targets,
        }))
    }

    pub(crate) async fn rpc_card_resolve(
        self: &Arc<Self>,
        params: Value,
    ) -> Result<Value, RpcError> {
        self.transition_card_state(params, BoardResolutionStatus::Resolved)
            .await
    }

    pub(crate) async fn rpc_card_cancel(
        self: &Arc<Self>,
        params: Value,
    ) -> Result<Value, RpcError> {
        self.transition_card_state(params, BoardResolutionStatus::Dismissed)
            .await
    }

    /// Durable `card.triage` RPC for snooze / unsnooze with automatic wake-on-activity
    /// (`OPP-06`, `[D83]`, `[D85]`, `PR-06`, `PR-08`, ADR 0021).
    pub(crate) async fn rpc_card_triage(
        self: &Arc<Self>,
        mut params: Value,
    ) -> Result<Value, RpcError> {
        let caller_kind = self.extract_caller_kind_from_params(&mut params)?;
        let mut params: CardTriageParams = parse_params(params)?;
        let (bare_card_id, inferred_scope) = parse_qualified_card_id(&params.card_id);
        if params.actor.trim().is_empty() {
            return Err(RpcError::new(
                RpcError::INVALID_PARAMS,
                "card.triage 'actor' must not be empty",
            ));
        }
        if bare_card_id.is_empty() {
            return Err(RpcError::new(
                RpcError::INVALID_PARAMS,
                "card.triage 'card_id' must not be empty",
            ));
        }
        params.card_id = bare_card_id;
        let (scope_id, explicit_swarm_id, explicit_scope) =
            match merge_qualified_scope(params.swarm_id, params.scope_id, inferred_scope)? {
                Some((sc, sw)) => (sc, sw, true),
                None => (
                    self.find_local_scope_for_card(&params.card_id).await?,
                    None,
                    false,
                ),
            };
        let not_found_msg = if let Some(ref sw) = explicit_swarm_id {
            if !self.swarms_map().lock().await.contains_key(sw) {
                return Err(RpcError::new(
                    error_codes::NOT_FOUND,
                    format!("swarm '{sw}' not found"),
                ));
            }
            format!("swarm '{sw}' not found")
        } else if explicit_scope {
            format!(
                "card '{}' not found in scope '{}'",
                params.card_id, scope_id
            )
        } else {
            format!(
                "card '{}' not found in any local swarm or scope",
                params.card_id
            )
        };
        let target_project = self.scope_owning_project_including_cos(&scope_id).await;
        if self
            .is_unknown_scope_for_agent(&caller_kind, &scope_id, target_project.as_ref(), true)
            .await
        {
            return Err(RpcError::new(error_codes::NOT_FOUND, not_found_msg));
        }
        self.enforce_single_voice_and_project_boundary(
            &caller_kind,
            target_project.as_ref(),
            true,
            "card.triage",
            Some(&not_found_msg),
        )
        .await?;
        self.enforce_card_triage_policy(
            &caller_kind,
            target_project.as_ref(),
            params.recommendation.is_some(),
            params.snoozed_until_ms.is_some(),
            &not_found_msg,
        )
        .await?;
        let (mut bound_actor, delegated_by) = self.authorize_and_bind_actor_and_delegation(
            &caller_kind,
            &params.actor,
            params.delegated_by.as_deref(),
            target_project.as_ref(),
            true,
        )?;
        // Normalize `"cos.<slug>"` to canonical board actor `"cos/<slug>"` so SwarmManager
        // validates project-scoped actor membership while inbox projects `"cos.<slug>"`.
        if let Some(slug) = ScopeId::new(&bound_actor)
            .ok()
            .and_then(|sc| epsilon_core::parse_project_cos_scope_id(&sc))
        {
            bound_actor = format!("cos/{slug}");
        }
        params.actor = bound_actor;

        if params.snoozed_until_ms == Some(0) {
            return Err(RpcError::new(
                RpcError::INVALID_PARAMS,
                "card.triage 'snoozed_until_ms' must be > 0 when set",
            ));
        }

        let candidate_swarm_id = SwarmId::from(scope_id.as_str());
        let existing_swarm = self
            .swarms_map()
            .lock()
            .await
            .get(&candidate_swarm_id)
            .cloned();
        if existing_swarm.is_none() && explicit_swarm_id.is_some() {
            return Err(RpcError::new(
                error_codes::NOT_FOUND,
                format!("swarm '{}' not found", candidate_swarm_id),
            ));
        }

        let now_ms = self.clock().now_ms();
        let op = if let Some(ref rec) = params.recommendation {
            if params.snoozed_until_ms.is_some() {
                return Err(RpcError::new(
                    RpcError::INVALID_PARAMS,
                    "card.triage 'recommendation' cannot be combined with 'snoozed_until_ms'",
                ));
            }
            CardTriageOp::recommend(
                params.card_id.clone(),
                params.actor.clone(),
                rec.clone(),
                now_ms,
            )
        } else {
            let wake_on_activity = params
                .wake_on_activity
                .unwrap_or(params.snoozed_until_ms.is_some());
            CardTriageOp {
                card_id: params.card_id.clone(),
                actor: params.actor.clone(),
                snoozed_until_ms: params.snoozed_until_ms,
                wake_on_activity,
                updated_at_ms: now_ms,
                recommendation: None,
            }
        };
        op.validate()
            .map_err(|msg| RpcError::new(RpcError::INVALID_PARAMS, msg))?;

        let (entry, triage, card) = if let Some(swarm_arc) = existing_swarm {
            let bus_kp = self.load_or_generate_bus_identity_key().await?;
            let author_peer = bus_kp.peer_id();
            let res = {
                let mut swarm = swarm_arc.lock().await;
                let (entry, _env, triage) = swarm
                    .triage_card_signed(
                        op.clone(),
                        delegated_by,
                        author_peer,
                        &bus_kp,
                        &Ed25519Verifier,
                    )
                    .await
                    .map_err(map_core_err)?;
                let card = swarm.project_card(&params.card_id, now_ms).ok_or_else(|| {
                    RpcError::new(
                        RpcError::INTERNAL_ERROR,
                        "card missing from projection after triage",
                    )
                })?;
                (entry, triage, card)
            };
            self.flush_swarm_events(&candidate_swarm_id).await;
            res
        } else {
            let author_peer = self
                .load_or_generate_bus_identity_key()
                .await
                .ok()
                .map(|kp| kp.peer_id());
            let _lock = self.scope_board_lock().lock().await;
            let mut entries = self.load_scope_board_entries(&scope_id).await?;
            let (cards, _) = project_scope_cards(&scope_id, &entries, now_ms);
            if !cards.iter().any(|c| c.card_id == params.card_id) {
                return Err(RpcError::new(
                    error_codes::NOT_FOUND,
                    format!(
                        "card '{}' not found in scope '{}'",
                        params.card_id, scope_id
                    ),
                ));
            }
            let next_seq = entries
                .iter()
                .map(|e| e.seq)
                .max()
                .unwrap_or(0)
                .saturating_add(1);
            let op_id = self.rng().next_id("tri");
            let meta_payload = CardPayload {
                title: None,
                parent_card_id: Some(params.card_id.clone()),
                to: Vec::new(),
                expires_at_ms: None,
                dedup_key: None,
                reply_to_member: None,
                kind: CardKind::Custom {
                    type_tag: epsilon_core::CARD_TRIAGE_TYPE_TAG.to_owned(),
                    schema_version: 1,
                    body_md: format!("card triage {}", params.card_id),
                    actions: Vec::new(),
                    data_json: serde_json::to_value(&op).ok(),
                },
            };
            let entry = BoardEntry {
                seq: next_seq,
                swarm_id: SwarmId::default(),
                from: params.actor.clone(),
                delegated_by,
                mentions: Vec::new(),
                body: format!("[card_triage:{}]", params.card_id),
                ts_ms: now_ms,
                op_id: Some(op_id),
                origin_peer: author_peer,
                lamport_ts: Some(next_seq),
                kind: BoardEntryKind::Card,
                thread_id: None,
                reply_to: Some(params.card_id.clone()),
                payload: Some(BoardPayload::Card(Box::new(meta_payload))),
                resolves_op_id: None,
                resolution: None,
            };
            self.append_scope_board_entry_unlocked(&scope_id, &entry)
                .await?;
            entries.push(entry.clone());
            let (cards, triage_map) = project_scope_cards(&scope_id, &entries, now_ms);
            let card = cards
                .into_iter()
                .find(|c| c.card_id == params.card_id)
                .ok_or_else(|| {
                    RpcError::new(
                        RpcError::INTERNAL_ERROR,
                        "card missing from scope projection after triage",
                    )
                })?;
            let triage =
                triage_map
                    .get(&params.card_id)
                    .cloned()
                    .unwrap_or_else(|| CardTriageState {
                        card_id: params.card_id.clone(),
                        actor: op.actor.clone(),
                        snoozed_until_ms: op.snoozed_until_ms,
                        wake_on_activity: op.wake_on_activity,
                        updated_at_ms: op.updated_at_ms,
                        is_snoozed: op.snoozed_until_ms.is_some_and(|u| u > now_ms),
                        woken_by_activity: false,
                        woken_at_ms: None,
                    });
            (entry, triage, card)
        };

        Ok(json!({
            "card_id": card.card_id,
            "scope_id": scope_id,
            "op": op,
            "triage": triage,
            "card": card,
            "entry": entry,
        }))
    }

    async fn transition_card_state(
        self: &Arc<Self>,
        mut params: Value,
        status: BoardResolutionStatus,
    ) -> Result<Value, RpcError> {
        let caller_kind = self.extract_caller_kind_from_params(&mut params)?;
        let explicit_commit_sha = extract_optional_string_field(&params, "commit_sha")?;
        let explicit_fix_commit = extract_optional_string_field(&params, "fix_commit")?;
        let mut params: CardTransitionParams = parse_params(params)?;
        let (bare_card_id, inferred_scope) = parse_qualified_card_id(&params.card_id);
        if params.from.trim().is_empty() {
            return Err(RpcError::new(
                RpcError::INVALID_PARAMS,
                "card transition 'from' must not be empty",
            ));
        }
        if bare_card_id.is_empty() {
            return Err(RpcError::new(
                RpcError::INVALID_PARAMS,
                "card transition 'card_id' must not be empty",
            ));
        }
        params.card_id = bare_card_id;
        let opt_swarm = (!params.swarm_id.as_str().trim().is_empty()).then_some(params.swarm_id);
        let (scope_id, explicit_swarm_id, explicit_scope) =
            match merge_qualified_scope(opt_swarm, params.scope_id, inferred_scope)? {
                Some((sc, sw)) => (sc, sw, true),
                None => (
                    self.find_local_scope_for_card(&params.card_id).await?,
                    None,
                    false,
                ),
            };
        let not_found_msg = if let Some(ref sw) = explicit_swarm_id {
            if !self.swarms_map().lock().await.contains_key(sw) {
                return Err(RpcError::new(
                    error_codes::NOT_FOUND,
                    format!("swarm '{sw}' not found"),
                ));
            }
            format!("swarm '{sw}' not found")
        } else if explicit_scope {
            format!(
                "card '{}' not found in scope '{}'",
                params.card_id, scope_id
            )
        } else {
            format!(
                "card '{}' not found in any local swarm or scope",
                params.card_id
            )
        };
        let target_project = self.scope_owning_project_including_cos(&scope_id).await;
        if self
            .is_unknown_scope_for_agent(&caller_kind, &scope_id, target_project.as_ref(), true)
            .await
        {
            return Err(RpcError::new(error_codes::NOT_FOUND, not_found_msg));
        }
        self.enforce_single_voice_and_project_boundary(
            &caller_kind,
            target_project.as_ref(),
            true,
            if status == BoardResolutionStatus::Dismissed {
                "card.cancel"
            } else {
                "card.resolve"
            },
            Some(&not_found_msg),
        )
        .await?;
        let (bound_from, delegated_by) = self.authorize_and_bind_actor_and_delegation(
            &caller_kind,
            &params.from,
            params.delegated_by.as_deref(),
            target_project.as_ref(),
            false,
        )?;
        params.from = bound_from;
        let resolved_commit = resolve_optional_commit_param(
            explicit_commit_sha.as_deref(),
            explicit_fix_commit.as_deref(),
            None,
            params.rationale.as_deref(),
        )?;

        let candidate_swarm_id = SwarmId::from(scope_id.as_str());
        let existing_swarm = self
            .swarms_map()
            .lock()
            .await
            .get(&candidate_swarm_id)
            .cloned();
        if existing_swarm.is_none() && explicit_swarm_id.is_some() {
            return Err(RpcError::new(
                error_codes::NOT_FOUND,
                format!("swarm '{}' not found", candidate_swarm_id),
            ));
        }

        let now_ms = self.clock().now_ms();

        let (entry, card, emitted_swarm_id) = if let Some(swarm_arc) = existing_swarm {
            let bus_kp = self.load_or_generate_bus_identity_key().await?;
            let author_peer = bus_kp.peer_id();
            let (entry, card, wake_ups, member_meta, wakeup_guards) = {
                let mut swarm = swarm_arc.lock().await;
                let Some(existing_card) = swarm.project_card(&params.card_id, now_ms) else {
                    return Err(RpcError::new(
                        error_codes::NOT_FOUND,
                        format!(
                            "card '{}' not found in swarm '{}'",
                            params.card_id, candidate_swarm_id
                        ),
                    ));
                };
                if matches!(existing_card.kind, CardKind::Approval { .. })
                    && (delegated_by.is_some()
                        || matches!(caller_kind, crate::state::CallerKind::Agent(_)))
                {
                    return Err(RpcError::new(
                        error_codes::INVALID_STATE,
                        format!(
                            "approval card '{}' is strictly owner-only and cannot be resolved or cancelled by delegated or agent callers ([D68]/[D70])",
                            existing_card.card_id
                        ),
                    ));
                }
                let resolution = BoardResolution {
                    status,
                    chosen_option: params.chosen_option,
                    rationale: params.rationale.clone(),
                    resolved_by: Some(params.from.clone()),
                    resolved_at_ms: Some(now_ms),
                    resolver_op_id: None,
                };
                let body = params.rationale.unwrap_or_else(|| {
                    if status == BoardResolutionStatus::Dismissed {
                        format!("cancelled card {}", params.card_id)
                    } else {
                        format!("resolved card {}", params.card_id)
                    }
                });
                let (entry, _env, wakes) = swarm
                    .resolve_board_entry_delegated_signed(
                        &params.from,
                        &params.card_id,
                        resolution,
                        body,
                        delegated_by,
                        author_peer,
                        &bus_kp,
                        &Ed25519Verifier,
                    )
                    .await
                    .map_err(map_core_err)?;
                let card = swarm.project_card(&params.card_id, now_ms).ok_or_else(|| {
                    RpcError::new(
                        RpcError::INTERNAL_ERROR,
                        "card missing from projection after transition",
                    )
                })?;

                let mut meta = BTreeMap::new();
                let mut guards = Vec::with_capacity(wakes.len());
                for w in &wakes {
                    guards.push(self.begin_session_wakeup(&w.session_id));
                    if let Some(m) = swarm.member(&w.member) {
                        meta.insert(
                            w.member.clone(),
                            (
                                m.workspace_path.clone(),
                                swarm.member_session_path(&w.member),
                            ),
                        );
                    }
                }
                (entry, card, wakes, meta, guards)
            };

            self.deliver_board_wakeups(
                &candidate_swarm_id,
                &params.from,
                entry.seq,
                &wake_ups,
                &member_meta,
                wakeup_guards,
            )
            .await
            .map_err(map_core_err)?;

            // CardTriageOp (snooze/unsnooze) is NOT worker/board progress and MUST NOT clear
            // or re-arm swarm stall monitors (`OPP-06`, `OPP-13`).
            self.flush_swarm_events(&candidate_swarm_id).await;
            self.sync_swarm_stall_status(&candidate_swarm_id).await;
            (entry, card, Some(candidate_swarm_id))
        } else {
            let author_peer = self
                .load_or_generate_bus_identity_key()
                .await
                .ok()
                .map(|kp| kp.peer_id());
            let _lock = self.scope_board_lock().lock().await;
            let mut entries = self.load_scope_board_entries(&scope_id).await?;
            let (cards, _) = project_scope_cards(&scope_id, &entries, now_ms);
            let Some(existing_card) = cards.iter().find(|c| c.card_id == params.card_id) else {
                return Err(RpcError::new(
                    error_codes::NOT_FOUND,
                    format!(
                        "card '{}' not found in scope '{}'",
                        params.card_id, scope_id
                    ),
                ));
            };
            if matches!(existing_card.kind, CardKind::Approval { .. })
                && (delegated_by.is_some()
                    || matches!(caller_kind, crate::state::CallerKind::Agent(_)))
            {
                return Err(RpcError::new(
                    error_codes::INVALID_STATE,
                    format!(
                        "approval card '{}' is strictly owner-only and cannot be resolved or cancelled by delegated or agent callers ([D68]/[D70])",
                        existing_card.card_id
                    ),
                ));
            }
            let next_seq = entries
                .iter()
                .map(|e| e.seq)
                .max()
                .unwrap_or(0)
                .saturating_add(1);
            let op_id = self.rng().next_id("res");
            let resolution = BoardResolution {
                status,
                chosen_option: params.chosen_option,
                rationale: params.rationale.clone(),
                resolved_by: Some(params.from.clone()),
                resolved_at_ms: Some(now_ms),
                resolver_op_id: Some(op_id.clone()),
            };
            let body = params.rationale.unwrap_or_else(|| {
                if status == BoardResolutionStatus::Dismissed {
                    format!("cancelled card {}", params.card_id)
                } else {
                    format!("resolved card {}", params.card_id)
                }
            });
            let entry = BoardEntry {
                seq: next_seq,
                swarm_id: SwarmId::default(),
                from: params.from.clone(),
                delegated_by,
                mentions: Vec::new(),
                body,
                ts_ms: now_ms,
                op_id: Some(op_id),
                origin_peer: author_peer,
                lamport_ts: Some(next_seq),
                kind: BoardEntryKind::Message,
                thread_id: None,
                reply_to: Some(params.card_id.clone()),
                payload: None,
                resolves_op_id: Some(params.card_id.clone()),
                resolution: Some(resolution),
            };
            self.append_scope_board_entry_unlocked(&scope_id, &entry)
                .await?;
            entries.push(entry.clone());
            let (cards, _) = project_scope_cards(&scope_id, &entries, now_ms);
            let card = cards
                .into_iter()
                .find(|c| c.card_id == params.card_id)
                .ok_or_else(|| {
                    RpcError::new(
                        RpcError::INTERNAL_ERROR,
                        "card missing from scope projection after transition",
                    )
                })?;
            (entry, card, None)
        };

        if status == BoardResolutionStatus::Resolved
            && card.state == CardLifecycleState::Resolved
            && let Err(err) = self
                .auto_mark_reflection_resolved_for_card(&card.card_id, resolved_commit, now_ms)
                .await
        {
            tracing::warn!(
                "card.resolve failed to sync telemetry resolution for card '{}': {err}",
                card.card_id
            );
        }

        let _ = emitted_swarm_id;
        self.events().publish(
            EventScope::Scope(scope_id.clone()),
            DaemonEvent::CardUpserted {
                scope_id: scope_id.clone(),
                card: Box::new(card.clone()),
            },
        );

        Ok(json!({
            "card_id": card.card_id,
            "scope_id": scope_id,
            "card": card,
            "entry": entry,
        }))
    }

    pub(crate) async fn rpc_card_list(&self, mut params: Value) -> Result<Value, RpcError> {
        let caller = self.extract_caller_kind_from_params(&mut params)?;
        let caller_is_agent = matches!(caller, crate::state::CallerKind::Agent(_));
        let params: CardListParams = parse_optional_params(params)?;
        let state_filter = match params.state.as_deref() {
            Some(s) => Some(
                CardLifecycleState::from_str(s)
                    .map_err(|msg| RpcError::new(RpcError::INVALID_PARAMS, msg))?,
            ),
            None => None,
        };
        let kind_filter = match params.kind.as_deref() {
            Some(k) => {
                let norm = k.trim().to_ascii_lowercase();
                if !matches!(
                    norm.as_str(),
                    "question"
                        | "approval"
                        | "handoff"
                        | "review"
                        | "artifact"
                        | "alert"
                        | "custom"
                ) {
                    return Err(RpcError::new(
                        RpcError::INVALID_PARAMS,
                        format!(
                            "unknown card kind '{k}' (expected question, approval, handoff, review, artifact, alert, or custom)"
                        ),
                    ));
                }
                Some(norm)
            }
            None => None,
        };
        let to_filter = params
            .to
            .as_deref()
            .map(|t| t.trim().trim_start_matches('@').to_ascii_lowercase())
            .filter(|t| !t.is_empty());

        let resolved_scope = resolve_optional_card_scope(params.swarm_id, params.scope_id)?;
        let now_ms = self.clock().now_ms();
        let mut cards: Vec<Card> = Vec::new();
        let mut triage_map: BTreeMap<String, CardTriageState> = BTreeMap::new();

        let caller_project_cos = Self::caller_project_cos_slug(&caller);
        let sealed_slugs = if caller_is_agent {
            self.sealed_project_slugs().await
        } else {
            BTreeSet::new()
        };

        if let Some((ref scope_id, ref explicit_swarm_id)) = resolved_scope {
            let candidate_swarm_id = SwarmId::from(scope_id.as_str());
            if let Some(sw) = explicit_swarm_id
                && !self.swarms_map().lock().await.contains_key(sw)
            {
                return Err(RpcError::new(
                    error_codes::NOT_FOUND,
                    format!("swarm '{sw}' not found"),
                ));
            }
            let target_project = if caller_is_agent {
                self.scope_owning_project_including_cos(scope_id).await
            } else {
                None
            };
            if caller_project_cos.is_some() {
                let not_found_msg = if explicit_swarm_id.is_some() {
                    format!("swarm '{candidate_swarm_id}' not found")
                } else {
                    format!("scope '{scope_id}' not found")
                };
                if target_project.is_none() && !self.is_known_scope(scope_id).await {
                    return Err(RpcError::new(error_codes::NOT_FOUND, not_found_msg));
                }
                self.enforce_single_voice_and_project_boundary(
                    &caller,
                    target_project.as_ref(),
                    false,
                    "card.list",
                    Some(&not_found_msg),
                )
                .await?;
            }
            let denied_sealed = if caller_is_agent {
                if let Some(ref slug) = target_project {
                    !self
                        .caller_can_access_project(&caller, slug, &sealed_slugs)
                        .await
                } else {
                    false
                }
            } else {
                false
            };
            if denied_sealed {
                if explicit_swarm_id.is_some() {
                    return Err(RpcError::new(
                        error_codes::NOT_FOUND,
                        format!("swarm '{}' not found", candidate_swarm_id),
                    ));
                }
                // Return empty card list identically to an unknown/empty scope (zero oracle).
            } else {
                let existing_swarm = self
                    .swarms_map()
                    .lock()
                    .await
                    .get(&candidate_swarm_id)
                    .cloned();
                if let Some(swarm_arc) = existing_swarm {
                    let swarm = swarm_arc.lock().await;
                    cards.extend(swarm.project_cards(now_ms));
                    triage_map.extend(swarm.project_card_triage_map(now_ms));
                } else if explicit_swarm_id.is_some() {
                    return Err(RpcError::new(
                        error_codes::NOT_FOUND,
                        format!("swarm '{}' not found", candidate_swarm_id),
                    ));
                } else {
                    let entries = self.load_scope_board_entries(scope_id).await?;
                    let (sc_cards, sc_triage) = project_scope_cards(scope_id, &entries, now_ms);
                    cards.extend(sc_cards);
                    triage_map.extend(sc_triage);
                }
            }
        } else {
            let swarm_arcs: Vec<Arc<AsyncMutex<epsilon_core::SwarmManager>>> =
                self.swarms_map().lock().await.values().cloned().collect();
            for swarm_arc in swarm_arcs {
                let (proj, sw_cards, sw_triage) = {
                    let swarm = swarm_arc.lock().await;
                    let proj = swarm.roster().project.clone();
                    if let Some(ref owner_slug) = caller_project_cos
                        && proj.as_ref() != Some(owner_slug)
                    {
                        continue;
                    }
                    (
                        proj,
                        swarm.project_cards(now_ms),
                        swarm.project_card_triage_map(now_ms),
                    )
                };
                if caller_is_agent
                    && let Some(ref slug) = proj
                    && !self
                        .caller_can_access_project(&caller, slug, &sealed_slugs)
                        .await
                {
                    continue;
                }
                cards.extend(sw_cards);
                triage_map.extend(sw_triage);
            }
            for sc in self.list_all_non_swarm_scope_ids().await? {
                let sc_proj = if caller_is_agent {
                    self.scope_owning_project_including_cos(&sc).await
                } else {
                    None
                };
                if let Some(ref owner_slug) = caller_project_cos
                    && sc_proj.as_ref() != Some(owner_slug)
                {
                    continue;
                }
                if caller_is_agent
                    && let Some(ref slug) = sc_proj
                    && !self
                        .caller_can_access_project(&caller, slug, &sealed_slugs)
                        .await
                {
                    continue;
                }
                if let Ok(entries) = self.load_scope_board_entries(&sc).await {
                    let (sc_cards, sc_triage) = project_scope_cards(&sc, &entries, now_ms);
                    cards.extend(sc_cards);
                    triage_map.extend(sc_triage);
                }
            }
        }

        let snoozed_only = params.snoozed_only.unwrap_or(false);
        let exclude_snoozed = params.exclude_snoozed.unwrap_or(false);

        cards.retain(|c| {
            let is_snoozed = triage_map.get(&c.card_id).is_some_and(|t| t.is_snoozed);
            if snoozed_only && !is_snoozed {
                return false;
            }
            if exclude_snoozed && is_snoozed {
                return false;
            }
            if params.open_only.unwrap_or(false) && c.state != CardLifecycleState::Open {
                return false;
            }
            if let Some(st) = state_filter
                && c.state != st
            {
                return false;
            }
            if let Some(ref kf) = kind_filter
                && c.kind.kind_name() != kf.as_str()
            {
                return false;
            }
            if let Some(tf) = to_filter.as_deref()
                && !c.to.iter().any(|r| {
                    let norm = r.trim().trim_start_matches('@');
                    norm.eq_ignore_ascii_case(tf) || norm.eq_ignore_ascii_case("all")
                })
            {
                return false;
            }
            if let Some(ref pid) = params.parent_card_id
                && c.parent_card_id.as_deref() != Some(pid.as_str())
            {
                return false;
            }
            if let Some(ref tid) = params.thread_id
                && c.thread_id.as_deref() != Some(tid.as_str())
            {
                return false;
            }
            true
        });

        cards.sort_by(|a, b| {
            a.created_at_ms
                .cmp(&b.created_at_ms)
                .then_with(|| a.effective_scope_id().cmp(b.effective_scope_id()))
                .then_with(|| a.seq.cmp(&b.seq))
                .then_with(|| a.card_id.cmp(&b.card_id))
        });

        let open_count = cards
            .iter()
            .filter(|c| c.state == CardLifecycleState::Open)
            .count();
        let filtered_triage: BTreeMap<String, CardTriageState> = cards
            .iter()
            .filter_map(|c| {
                triage_map
                    .get(&c.card_id)
                    .map(|t| (c.card_id.clone(), t.clone()))
            })
            .collect();

        Ok(json!({
            "cards": cards,
            "count": cards.len(),
            "open_count": open_count,
            "triage": filtered_triage,
        }))
    }

    pub(crate) async fn rpc_card_show(&self, mut params: Value) -> Result<Value, RpcError> {
        let caller = self.extract_caller_kind_from_params(&mut params)?;
        let caller_is_agent = matches!(caller, crate::state::CallerKind::Agent(_));
        let mut params: CardShowParams = parse_params(params)?;
        let (bare_card_id, inferred_scope) = parse_qualified_card_id(&params.card_id);
        if bare_card_id.is_empty() {
            return Err(RpcError::new(
                RpcError::INVALID_PARAMS,
                "card.show 'card_id' must not be empty",
            ));
        }
        params.card_id = bare_card_id;

        let resolved_scope =
            merge_qualified_scope(params.swarm_id, params.scope_id, inferred_scope)?;
        let now_ms = self.clock().now_ms();

        let caller_project_cos = Self::caller_project_cos_slug(&caller);
        let sealed_slugs = if caller_is_agent {
            self.sealed_project_slugs().await
        } else {
            BTreeSet::new()
        };

        if let Some((ref scope_id, ref explicit_swarm_id)) = resolved_scope {
            let candidate_swarm_id = SwarmId::from(scope_id.as_str());
            if let Some(sw) = explicit_swarm_id
                && !self.swarms_map().lock().await.contains_key(sw)
            {
                return Err(RpcError::new(
                    error_codes::NOT_FOUND,
                    format!("swarm '{sw}' not found"),
                ));
            }
            if caller_is_agent {
                let target_project = self.scope_owning_project_including_cos(scope_id).await;
                let not_found_msg = if explicit_swarm_id.is_some() {
                    format!("swarm '{candidate_swarm_id}' not found")
                } else {
                    format!("card '{}' not found", params.card_id)
                };
                if caller_project_cos.is_some()
                    && target_project.is_none()
                    && !self.is_known_scope(scope_id).await
                {
                    return Err(RpcError::new(error_codes::NOT_FOUND, not_found_msg));
                }
                self.enforce_single_voice_and_project_boundary(
                    &caller,
                    target_project.as_ref(),
                    false,
                    "card.show",
                    Some(&not_found_msg),
                )
                .await?;
            }
            let existing_swarm = self
                .swarms_map()
                .lock()
                .await
                .get(&candidate_swarm_id)
                .cloned();
            if let Some(swarm_arc) = existing_swarm {
                let swarm = swarm_arc.lock().await;
                if let Some(card) = swarm.project_card(&params.card_id, now_ms) {
                    let children = swarm.child_cards(&card.card_id, now_ms);
                    let triage = swarm.project_card_triage(&card.card_id, now_ms);
                    return Ok(json!({
                        "card": card,
                        "children": children,
                        "triage": triage,
                    }));
                }
            } else if explicit_swarm_id.is_some() {
                return Err(RpcError::new(
                    error_codes::NOT_FOUND,
                    format!("swarm '{}' not found", candidate_swarm_id),
                ));
            } else {
                let entries = self.load_scope_board_entries(scope_id).await?;
                let (cards, triage_map) = project_scope_cards(scope_id, &entries, now_ms);
                if let Some(card) = cards.iter().find(|c| c.card_id == params.card_id).cloned() {
                    let children: Vec<Card> = cards
                        .into_iter()
                        .filter(|c| c.parent_card_id.as_deref() == Some(card.card_id.as_str()))
                        .collect();
                    let triage = triage_map.get(&card.card_id).cloned();
                    return Ok(json!({
                        "card": card,
                        "children": children,
                        "triage": triage,
                    }));
                }
            }
            return Err(RpcError::new(
                error_codes::NOT_FOUND,
                format!("card '{}' not found", params.card_id),
            ));
        }

        let swarm_arcs: Vec<Arc<AsyncMutex<epsilon_core::SwarmManager>>> =
            self.swarms_map().lock().await.values().cloned().collect();
        for swarm_arc in swarm_arcs {
            let proj = {
                let swarm = swarm_arc.lock().await;
                swarm.roster().project.clone()
            };
            if let Some(ref owner_slug) = caller_project_cos
                && proj.as_ref() != Some(owner_slug)
            {
                continue;
            }
            if caller_is_agent
                && let Some(ref slug) = proj
                && !self
                    .caller_can_access_project(&caller, slug, &sealed_slugs)
                    .await
            {
                continue;
            }
            let swarm = swarm_arc.lock().await;
            if let Some(card) = swarm.project_card(&params.card_id, now_ms) {
                let children = swarm.child_cards(&card.card_id, now_ms);
                let triage = swarm.project_card_triage(&card.card_id, now_ms);
                return Ok(json!({
                    "card": card,
                    "children": children,
                    "triage": triage,
                }));
            }
        }

        for sc in self.list_all_non_swarm_scope_ids().await? {
            let sc_proj = if caller_is_agent {
                self.scope_owning_project_including_cos(&sc).await
            } else {
                None
            };
            if let Some(ref owner_slug) = caller_project_cos
                && sc_proj.as_ref() != Some(owner_slug)
            {
                continue;
            }
            if caller_is_agent
                && let Some(ref slug) = sc_proj
                && !self
                    .caller_can_access_project(&caller, slug, &sealed_slugs)
                    .await
            {
                continue;
            }
            if let Ok(entries) = self.load_scope_board_entries(&sc).await {
                let (cards, triage_map) = project_scope_cards(&sc, &entries, now_ms);
                if let Some(card) = cards.iter().find(|c| c.card_id == params.card_id).cloned() {
                    let children: Vec<Card> = cards
                        .into_iter()
                        .filter(|c| c.parent_card_id.as_deref() == Some(card.card_id.as_str()))
                        .collect();
                    let triage = triage_map.get(&card.card_id).cloned();
                    return Ok(json!({
                        "card": card,
                        "children": children,
                        "triage": triage,
                    }));
                }
            }
        }

        Err(RpcError::new(
            error_codes::NOT_FOUND,
            format!("card '{}' not found", params.card_id),
        ))
    }

    /// Promote a card from `source_scope_id` to `target_scope_id`, auto-snapshotting any
    /// live-only `FilePresentationRef::Live` entries into L1 CAS (and zero-copy reusing existing
    /// CAS `sha256` digests; Spec §5.1).
    pub(crate) async fn rpc_card_promote(
        self: &Arc<Self>,
        caller: &RpcCallerContext,
        mut params: Value,
    ) -> Result<Value, RpcError> {
        let caller_kind = self.extract_caller_kind_from_params(&mut params)?;
        let params: CardPromoteParams = parse_params(params)?;
        let _ = ScopeId::new(params.source_scope_id.as_str())
            .map_err(|msg| RpcError::new(RpcError::INVALID_PARAMS, msg))?;
        let _ = ScopeId::new(params.target_scope_id.as_str())
            .map_err(|msg| RpcError::new(RpcError::INVALID_PARAMS, msg))?;
        if params.card_id.trim().is_empty() {
            return Err(RpcError::new(
                RpcError::INVALID_PARAMS,
                "card.promote 'card_id' must not be empty",
            ));
        }
        if params.from.trim().is_empty() {
            return Err(RpcError::new(
                RpcError::INVALID_PARAMS,
                "card.promote 'from' must not be empty",
            ));
        }

        // Enforce Single-Voice Delegation Gate, `[D58]` project containment, and `Sealed`
        // anti-oracle BEFORE loading `source_card` or snapshotting `FilePresentationRef::Live`
        // into CAS (`PR-08`).
        let source_project = self
            .scope_owning_project_including_cos(&params.source_scope_id)
            .await;
        let target_project = self
            .scope_owning_project_including_cos(&params.target_scope_id)
            .await;
        let source_not_found = format!(
            "card '{}' not found in source scope '{}'",
            params.card_id, params.source_scope_id
        );
        if self
            .is_unknown_scope_for_agent(
                &caller_kind,
                &params.source_scope_id,
                source_project.as_ref(),
                true,
            )
            .await
        {
            return Err(RpcError::new(error_codes::NOT_FOUND, source_not_found));
        }
        self.enforce_single_voice_and_project_boundary(
            &caller_kind,
            source_project.as_ref(),
            false,
            "card.promote",
            Some(&source_not_found),
        )
        .await?;
        let target_not_found = format!("scope '{}' not found", params.target_scope_id);
        if self
            .is_unknown_scope_for_agent(
                &caller_kind,
                &params.target_scope_id,
                target_project.as_ref(),
                false,
            )
            .await
        {
            return Err(RpcError::new(error_codes::NOT_FOUND, target_not_found));
        }
        self.enforce_single_voice_and_project_boundary(
            &caller_kind,
            target_project.as_ref(),
            true,
            "card.promote",
            Some(&target_not_found),
        )
        .await?;
        if let Some(ref src_slug) = source_project
            && self.is_project_sealed(src_slug).await
            && target_project.as_ref() != Some(src_slug)
        {
            return Err(RpcError::new(
                error_codes::INVALID_STATE,
                format!(
                    "cannot promote card '{}' out of Sealed project '{}' scope '{}' into '{}'",
                    params.card_id, src_slug, params.source_scope_id, params.target_scope_id
                ),
            ));
        }
        if let Some(ref dst_slug) = target_project
            && self.is_project_sealed(dst_slug).await
            && source_project.as_ref() != Some(dst_slug)
        {
            return Err(RpcError::new(
                error_codes::INVALID_STATE,
                format!(
                    "cannot promote card '{}' from '{}' into Sealed project '{}' scope '{}'",
                    params.card_id, params.source_scope_id, dst_slug, params.target_scope_id
                ),
            ));
        }

        let source_card = self
            .find_card_in_scopes(&params.card_id, Some(&params.source_scope_id))
            .await?
            .ok_or_else(|| {
                RpcError::new(
                    error_codes::NOT_FOUND,
                    format!(
                        "card '{}' not found in source scope '{}'",
                        params.card_id, params.source_scope_id
                    ),
                )
            })?;

        // Defense-in-depth: also check the card's own `effective_scope_id` before any CAS snapshot.
        if let Ok(card_scope) = ScopeId::new(source_card.effective_scope_id())
            && let Some(ref card_slug) = self.scope_owning_project_including_cos(&card_scope).await
            && self.is_project_sealed(card_slug).await
            && target_project.as_ref() != Some(card_slug)
        {
            return Err(RpcError::new(
                error_codes::INVALID_STATE,
                format!(
                    "cannot promote card '{}' out of Sealed project '{}' scope '{}' into '{}'",
                    params.card_id, card_slug, card_scope, params.target_scope_id
                ),
            ));
        }

        let should_pin = params.pin.unwrap_or(false);
        let retention = if should_pin {
            ArtifactRetention::Pinned {
                expires_at_ms: None,
            }
        } else {
            ArtifactRetention::Reachable
        };

        let mut promoted_kind = source_card.kind.clone();
        if let CardKind::Artifact {
            ref mut reference,
            ref mut files,
            ref mut pinned,
            ..
        } = promoted_kind
        {
            if let Some(ref_val) = reference.as_mut() {
                self.promote_presentation_ref(
                    caller,
                    ref_val,
                    &params.target_scope_id,
                    &params.from,
                    retention.clone(),
                    should_pin,
                )
                .await?;
            }
            for item in files.iter_mut() {
                self.promote_presentation_ref(
                    caller,
                    &mut item.reference,
                    &params.target_scope_id,
                    &params.from,
                    retention.clone(),
                    should_pin,
                )
                .await?;
            }
            if should_pin {
                *pinned = true;
            }
        }

        let target_scope = params.target_scope_id.clone();
        let post = CardPostParams {
            swarm_id: None,
            scope_id: Some(target_scope.clone()),
            from: params.from,
            kind: promoted_kind,
            to: params.to.or_else(|| Some(source_card.to.clone())),
            title: params.title.or_else(|| source_card.title.clone()),
            parent_card_id: Some(source_card.card_id.clone()),
            thread_id: params.thread_id,
            expires_at_ms: source_card.expires_at_ms,
            body: None,
            urgent: None,
            delegated_by: None,
            attach_to_session: params.attach_to_session,
            tool_call_id: None,
            dedup_key: None,
            reply_to_member: None,
        };
        let mut val = self.post_card_inner(&caller_kind, post).await?;
        if let Some(obj) = val.as_object_mut() {
            obj.insert("scope_id".to_owned(), json!(target_scope));
        }
        Ok(val)
    }

    async fn promote_presentation_ref(
        &self,
        caller: &RpcCallerContext,
        pres_ref: &mut FilePresentationRef,
        target_scope_id: &ScopeId,
        creator: &str,
        retention: ArtifactRetention,
        should_pin: bool,
    ) -> Result<(), RpcError> {
        match pres_ref {
            FilePresentationRef::Live(live_ref) => {
                let prov = ArtifactProvenance {
                    creator_agent: Some(creator.to_owned()),
                    scope_id: Some(target_scope_id.clone()),
                    ..Default::default()
                };
                let snap = self
                    .snapshot_live_file_to_cas(
                        caller,
                        live_ref,
                        None,
                        None,
                        None,
                        retention,
                        prov,
                        None,
                        None,
                        BTreeMap::new(),
                    )
                    .await?;
                if should_pin {
                    let _ = self
                        .blob_store()
                        .pin(&snap.artifact.sha256, None)
                        .await
                        .map_err(map_blob_store_err)?;
                }
                let live_cloned = live_ref.as_ref().clone();
                *pres_ref = FilePresentationRef::hybrid(live_cloned, snap.artifact);
                Ok(())
            }
            FilePresentationRef::Artifact(art)
            | FilePresentationRef::Hybrid { snapshot: art, .. } => {
                // Zero-copy reuse existing CAS digest; optionally pin it.
                if let Some(meta) = self
                    .blob_store()
                    .stat(&art.sha256)
                    .await
                    .map_err(map_blob_store_err)?
                {
                    self.check_blob_acl(caller, &meta, false, "card.show")
                        .await?;
                    if should_pin {
                        let _ = self
                            .blob_store()
                            .pin(&art.sha256, None)
                            .await
                            .map_err(map_blob_store_err)?;
                    }
                }
                Ok(())
            }
        }
    }

    /// Cite an existing card from `scope_id` inside `session_id` by appending a pointer-only
    /// `EntryKind::CardRef` (default role `CardRefRole::Cited`; Spec §5.1).
    pub(crate) async fn rpc_card_cite(
        self: &Arc<Self>,
        _caller: &RpcCallerContext,
        mut params: Value,
    ) -> Result<Value, RpcError> {
        let caller_kind = self.extract_caller_kind_from_params(&mut params)?;
        let params: CardCiteParams = parse_params(params)?;
        validate_id_slug("session_id", params.session_id.as_str())?;
        let _ = ScopeId::new(params.scope_id.as_str())
            .map_err(|msg| RpcError::new(RpcError::INVALID_PARAMS, msg))?;
        if params.card_id.trim().is_empty() {
            return Err(RpcError::new(
                RpcError::INVALID_PARAMS,
                "card.cite 'card_id' must not be empty",
            ));
        }
        let target_project = self
            .scope_owning_project_including_cos(&params.scope_id)
            .await;
        let not_found_msg = format!(
            "card '{}' not found in scope '{}'",
            params.card_id, params.scope_id
        );
        if Self::caller_project_cos_slug(&caller_kind).is_some()
            && target_project.is_none()
            && !self.is_known_scope(&params.scope_id).await
        {
            return Err(RpcError::new(error_codes::NOT_FOUND, not_found_msg));
        }
        self.enforce_single_voice_and_project_boundary(
            &caller_kind,
            target_project.as_ref(),
            true,
            "card.cite",
            Some(&not_found_msg),
        )
        .await?;

        let card = self
            .find_card_in_scopes(&params.card_id, Some(&params.scope_id))
            .await?
            .ok_or_else(|| {
                RpcError::new(
                    error_codes::NOT_FOUND,
                    format!(
                        "card '{}' not found in scope '{}'",
                        params.card_id, params.scope_id
                    ),
                )
            })?;

        let (title, media_type, file_count) = card_ref_hints(&card);
        let role = params.role.unwrap_or(CardRefRole::Cited);
        let entry_id = self
            .append_card_ref_to_session(
                &params.session_id,
                params.scope_id.clone(),
                card.card_id.clone(),
                role,
                None,
                title,
                media_type,
                file_count,
            )
            .await?;

        Ok(json!({
            "session_id": params.session_id,
            "scope_id": params.scope_id,
            "card_id": card.card_id,
            "role": role,
            "entry_id": entry_id,
        }))
    }

    /// Return `true` iff `scope_id` refers to a known non-project scope (mesh root, `user-agent`,
    /// loaded swarm, or registered `ScopeStore` node). Used by Project-CoS anti-oracle guards so
    /// nonexistent `scope_id`s return the exact same `NOT_FOUND` (`-32004`) as `Sealed` scopes
    /// instead of leaking `INVALID_STATE` (`-32010`).
    async fn is_known_scope(&self, scope_id: &ScopeId) -> bool {
        if scope_id.as_str() == epsilon_core::DEFAULT_MESH_SCOPE_ID
            || scope_id.as_str() == epsilon_core::USER_AGENT_SCOPE_ID
        {
            return true;
        }
        let candidate_swarm_id = SwarmId::from(scope_id.as_str());
        if self
            .swarms_map()
            .lock()
            .await
            .contains_key(&candidate_swarm_id)
        {
            return true;
        }
        self.scope_store()
            .lock()
            .await
            .get_scope(scope_id)
            .is_some()
    }

    /// Return `true` iff `scope_id` should fail closed with `NOT_FOUND` (`-32004`) BEFORE
    /// boundary, actor, and parameter checks for an agent caller so nonexistent scopes and
    /// nonexistent `cos.<slug>` projects are indistinguishable from `Sealed` scopes (`PR-08`).
    ///
    /// - `HumanOperator`: always `false` (unrestricted; may create/mutate ad-hoc scopes).
    /// - `Project CoS` (`cos.<slug>`): rejects nonexistent `Some(slug)` projects and unknown
    ///   `None` scopes (`!is_known_scope`).
    /// - Non-Project-CoS `CallerKind::Agent(_)` (`user-agent`, workers): rejects nonexistent
    ///   `Some(slug)` projects unconditionally; for `None`, rejects `!is_known_scope` unless
    ///   `allow_existing_adhoc_board` is true and the ad-hoc `board.jsonl` already exists on disk.
    async fn is_unknown_scope_for_agent(
        &self,
        caller: &crate::state::CallerKind,
        scope_id: &ScopeId,
        target_project: Option<&ProjectSlug>,
        allow_existing_adhoc_board: bool,
    ) -> bool {
        if !matches!(caller, crate::state::CallerKind::Agent(_)) {
            return false;
        }
        match target_project {
            Some(slug) => !self.project_exists(slug).await,
            None => {
                if self.is_known_scope(scope_id).await {
                    return false;
                }
                if Self::caller_project_cos_slug(caller).is_some() {
                    return true;
                }
                !allow_existing_adhoc_board || !self.scope_board_path(scope_id).exists()
            }
        }
    }

    // -------------------------------------------------------------------------
    // Generalized Non-Swarm Scope Board Storage (`<home>/scopes/<scope_id>/board.jsonl`)
    // -------------------------------------------------------------------------

    pub(crate) fn scope_board_path(&self, scope_id: &ScopeId) -> PathBuf {
        self.config()
            .home_dir
            .join("scopes")
            .join(scope_id.as_str())
            .join("board.jsonl")
    }

    pub(crate) async fn load_scope_board_entries(
        &self,
        scope_id: &ScopeId,
    ) -> Result<Vec<BoardEntry>, RpcError> {
        if !ScopeId::is_valid(scope_id.as_str()) {
            return Err(RpcError::new(
                RpcError::INVALID_PARAMS,
                format!("invalid scope_id '{}'", scope_id.as_str()),
            ));
        }
        let path = self.scope_board_path(scope_id);
        let raw = match tokio::fs::read_to_string(&path).await {
            Ok(s) => s,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
            Err(err) => {
                return Err(RpcError::new(
                    error_codes::IO_ERROR,
                    format!("failed to read scope board '{}': {err}", path.display()),
                ));
            }
        };
        let mut entries = Vec::new();
        for (idx, line) in raw.lines().enumerate() {
            let trimmed = line.trim();
            if trimmed.is_empty() {
                continue;
            }
            let entry: BoardEntry = serde_json::from_str(trimmed).map_err(|err| {
                RpcError::new(
                    error_codes::CORRUPT_LOG,
                    format!(
                        "corrupt scope board '{}' line {}: {err}",
                        path.display(),
                        idx + 1
                    ),
                )
            })?;
            entries.push(entry);
        }
        Ok(entries)
    }

    pub(crate) async fn append_scope_board_entry_unlocked(
        &self,
        scope_id: &ScopeId,
        entry: &BoardEntry,
    ) -> Result<(), RpcError> {
        if !ScopeId::is_valid(scope_id.as_str()) {
            return Err(RpcError::new(
                RpcError::INVALID_PARAMS,
                format!("invalid scope_id '{}'", scope_id.as_str()),
            ));
        }
        let path = self.scope_board_path(scope_id);
        let line = serde_json::to_string(entry)
            .map_err(|err| RpcError::new(RpcError::INTERNAL_ERROR, err.to_string()))?;

        tokio::task::spawn_blocking(move || -> std::io::Result<()> {
            use std::io::Write as _;
            if let Some(parent) = path.parent() {
                std::fs::create_dir_all(parent)?;
                #[cfg(unix)]
                {
                    use std::os::unix::fs::PermissionsExt as _;
                    let _ =
                        std::fs::set_permissions(parent, std::fs::Permissions::from_mode(0o700));
                }
            }
            let mut opts = std::fs::OpenOptions::new();
            opts.create(true).append(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt as _;
                opts.mode(0o600);
            }
            let mut file = opts.open(&path)?;
            file.write_all(line.as_bytes())?;
            file.write_all(b"\n")?;
            file.sync_all()?;
            Ok(())
        })
        .await
        .map_err(|err| RpcError::new(error_codes::IO_ERROR, err.to_string()))?
        .map_err(|err| {
            RpcError::new(
                error_codes::IO_ERROR,
                format!("failed to append scope board entry: {err}"),
            )
        })
    }

    pub(crate) async fn list_all_non_swarm_scope_ids(&self) -> Result<Vec<ScopeId>, RpcError> {
        let scopes_dir = self.config().home_dir.join("scopes");
        let mut dir = match tokio::fs::read_dir(&scopes_dir).await {
            Ok(d) => d,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
            Err(err) => {
                return Err(RpcError::new(
                    error_codes::IO_ERROR,
                    format!("failed to list scopes dir: {err}"),
                ));
            }
        };
        let active_swarms: BTreeSet<String> = self
            .swarms_map()
            .lock()
            .await
            .keys()
            .map(|id| id.as_str().to_owned())
            .collect();
        let mut out = Vec::new();
        while let Ok(Some(entry)) = dir.next_entry().await {
            let Some(name) = entry.file_name().to_str().map(str::to_owned) else {
                continue;
            };
            if active_swarms.contains(&name) {
                continue;
            }
            if let Ok(sc) = ScopeId::new(&name)
                && entry.path().join("board.jsonl").exists()
            {
                out.push(sc);
            }
        }
        out.sort();
        Ok(out)
    }

    /// Look up a [`Card`] by `card_id` in an optional `scope_hint` or across all swarms and
    /// non-swarm scopes.
    pub(crate) async fn find_card_in_scopes(
        &self,
        card_id: &str,
        scope_hint: Option<&ScopeId>,
    ) -> Result<Option<Card>, RpcError> {
        let now_ms = self.clock().now_ms();
        if let Some(scope_id) = scope_hint {
            let candidate_swarm_id = SwarmId::from(scope_id.as_str());
            if let Some(swarm_arc) = self
                .swarms_map()
                .lock()
                .await
                .get(&candidate_swarm_id)
                .cloned()
            {
                let swarm = swarm_arc.lock().await;
                return Ok(swarm.project_card(card_id, now_ms));
            }
            let entries = self.load_scope_board_entries(scope_id).await?;
            let (cards, _) = project_scope_cards(scope_id, &entries, now_ms);
            return Ok(cards.into_iter().find(|c| c.card_id == card_id));
        }

        let swarm_arcs: Vec<Arc<AsyncMutex<epsilon_core::SwarmManager>>> =
            self.swarms_map().lock().await.values().cloned().collect();
        for swarm_arc in swarm_arcs {
            let swarm = swarm_arc.lock().await;
            if let Some(card) = swarm.project_card(card_id, now_ms) {
                return Ok(Some(card));
            }
        }
        for sc in self.list_all_non_swarm_scope_ids().await? {
            if let Ok(entries) = self.load_scope_board_entries(&sc).await {
                let (cards, _) = project_scope_cards(&sc, &entries, now_ms);
                if let Some(card) = cards.into_iter().find(|c| c.card_id == card_id) {
                    return Ok(Some(card));
                }
            }
        }
        Ok(None)
    }
}

fn card_ref_hints(card: &Card) -> (Option<String>, Option<String>, Option<u32>) {
    match &card.kind {
        CardKind::Artifact {
            title,
            media_type,
            files,
            ..
        } => {
            let effective_title = card
                .title
                .clone()
                .filter(|t| !t.trim().is_empty())
                .or_else(|| (!title.trim().is_empty()).then(|| title.clone()));
            let count = if files.is_empty() {
                1u32
            } else {
                u32::try_from(files.len()).unwrap_or(u32::MAX)
            };
            (effective_title, Some(media_type.clone()), Some(count))
        }
        _ => (card.title.clone(), None, None),
    }
}

pub(crate) fn project_scope_cards(
    scope_id: &ScopeId,
    entries: &[BoardEntry],
    now_ms: u64,
) -> (Vec<Card>, BTreeMap<String, CardTriageState>) {
    let mut cards_by_id: BTreeMap<String, Card> = BTreeMap::new();
    let mut order: Vec<String> = Vec::new();
    let mut resolutions: BTreeMap<String, BoardResolution> = BTreeMap::new();
    let mut responses: BTreeMap<String, Vec<CardResponse>> = BTreeMap::new();
    let mut triage_ops: BTreeMap<String, CardTriageOp> = BTreeMap::new();
    let mut delivery_confirms: BTreeMap<(String, String), epsilon_core::CardDeliveryConfirmOp> =
        BTreeMap::new();

    for entry in entries {
        let entry_id = entry
            .op_id
            .clone()
            .unwrap_or_else(|| format!("seq-{}", entry.seq));
        if let (Some(target), Some(res)) = (&entry.resolves_op_id, &entry.resolution) {
            resolutions.insert(target.clone(), res.clone());
        }
        if let Some(confirm) = epsilon_core::extract_card_delivery_confirm(entry) {
            delivery_confirms.insert(
                (confirm.card_id.clone(), confirm.response_id.clone()),
                confirm,
            );
            continue;
        }
        match &entry.payload {
            Some(BoardPayload::Card(payload)) => {
                if let CardKind::Custom {
                    type_tag,
                    data_json,
                    ..
                } = &payload.kind
                    && type_tag == epsilon_core::CARD_TRIAGE_TYPE_TAG
                {
                    if let Some(dj) = data_json
                        && let Ok(op) = serde_json::from_value::<CardTriageOp>(dj.clone())
                        && !op.is_recommend()
                    {
                        triage_ops.insert(op.card_id.clone(), op);
                    }
                    continue;
                }
                if is_internal_board_meta_card(payload) {
                    continue;
                }
                let card = Card {
                    card_id: entry_id.clone(),
                    swarm_id: SwarmId::default(),
                    scope_id: Some(scope_id.clone()),
                    seq: entry.seq,
                    from: entry.from.clone(),
                    delegated_by: entry.delegated_by.clone(),
                    to: payload.to.clone(),
                    parent_card_id: payload.parent_card_id.clone(),
                    thread_id: entry.thread_id.clone(),
                    title: payload.title.clone(),
                    kind: payload.kind.clone(),
                    state: CardLifecycleState::Open,
                    created_at_ms: entry.ts_ms,
                    expires_at_ms: payload.expires_at_ms,
                    dedup_key: payload.dedup_key.clone(),
                    reply_to_member: payload.reply_to_member.clone(),
                    responses: Vec::new(),
                };
                if !cards_by_id.contains_key(&entry_id) {
                    order.push(entry_id.clone());
                }
                cards_by_id.insert(entry_id, card);
            }
            Some(BoardPayload::CardResponse(resp)) => {
                responses
                    .entry(resp.card_id.clone())
                    .or_default()
                    .push(CardResponse {
                        response_id: entry_id,
                        card_id: resp.card_id.clone(),
                        from: entry.from.clone(),
                        delegated_by: entry.delegated_by.clone(),
                        selected_choices: resp.selected_choices.clone(),
                        action: resp.action.clone(),
                        text: resp.text.clone(),
                        data_json: resp.data_json.clone(),
                        next_state: resp.next_state,
                        delivery_status: resp.delivery_status,
                        resumed_targets: resp.resumed_targets.clone(),
                        created_at_ms: entry.ts_ms,
                    });
            }
            _ => {}
        }
    }

    let mut out = Vec::with_capacity(order.len());
    let mut triage_map = BTreeMap::new();
    for id in order {
        let Some(mut card) = cards_by_id.remove(&id) else {
            continue;
        };
        if let Some(mut resps) = responses.remove(&id) {
            for r in &mut resps {
                if let Some(confirm) =
                    delivery_confirms.get(&(card.card_id.clone(), r.response_id.clone()))
                {
                    r.delivery_status = Some(confirm.delivery_status);
                    r.resumed_targets = confirm.resumed_targets.clone();
                }
                if let Some(next) = r.next_state {
                    card.state = next;
                } else if card.state == CardLifecycleState::Open {
                    card.state = CardLifecycleState::Responded;
                }
            }
            card.responses = resps;
        }
        if let Some(res) = resolutions.get(&id) {
            card.state = match res.status {
                BoardResolutionStatus::Resolved
                | BoardResolutionStatus::Approved
                | BoardResolutionStatus::Rejected
                | BoardResolutionStatus::Superseded => CardLifecycleState::Resolved,
                BoardResolutionStatus::Dismissed => CardLifecycleState::Cancelled,
            };
        }
        if card.state == CardLifecycleState::Open
            && card.expires_at_ms.is_some_and(|exp| now_ms >= exp)
        {
            card.state = CardLifecycleState::Expired;
        }
        if let Some(op) = triage_ops.get(&id) {
            let latest_activity_ms = card
                .responses
                .iter()
                .map(|r| r.created_at_ms)
                .max()
                .filter(|&ts| op.wake_on_activity && ts > op.updated_at_ms);
            let woken = latest_activity_ms.is_some();
            let is_snoozed = !woken && op.snoozed_until_ms.is_some_and(|u| u > now_ms);
            triage_map.insert(
                id,
                CardTriageState {
                    card_id: card.card_id.clone(),
                    actor: op.actor.clone(),
                    snoozed_until_ms: if woken { None } else { op.snoozed_until_ms },
                    wake_on_activity: op.wake_on_activity,
                    updated_at_ms: op.updated_at_ms,
                    is_snoozed,
                    woken_by_activity: woken,
                    woken_at_ms: latest_activity_ms,
                },
            );
        }
        out.push(card);
    }
    (out, triage_map)
}

fn is_strict_64_lower_hex(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

fn format_card_response_body(card_id: &str, resp: &CardResponsePayload) -> String {
    let mut parts = Vec::new();
    if let Some(ref action) = resp.action {
        parts.push(format!("action={action}"));
    }
    if !resp.selected_choices.is_empty() {
        parts.push(format!("choices=[{}]", resp.selected_choices.join(", ")));
    }
    if let Some(ref text) = resp.text
        && !text.trim().is_empty()
    {
        parts.push(text.trim().to_owned());
    }
    if parts.is_empty() {
        format!("[card_response:{card_id}]")
    } else {
        format!("[card_response:{card_id}] {}", parts.join(" | "))
    }
}

fn extract_optional_string_field(params: &Value, key: &str) -> Result<Option<String>, RpcError> {
    match params.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(s)) => Ok(Some(s.clone())),
        Some(_) => Err(RpcError::new(
            RpcError::INVALID_PARAMS,
            format!("'{key}' must be a string"),
        )),
    }
}

fn resolve_optional_commit_param(
    commit_sha: Option<&str>,
    fix_commit: Option<&str>,
    data_json_commit: Option<&str>,
    note: Option<&str>,
) -> Result<Option<String>, RpcError> {
    let explicit_sha = match commit_sha {
        Some(raw) => {
            let trimmed = raw.trim();
            if !is_valid_commit_ref(trimmed) {
                return Err(RpcError::new(
                    RpcError::INVALID_PARAMS,
                    format!(
                        "invalid 'commit_sha' '{raw}': must be 1..=64 non-whitespace printable ASCII chars"
                    ),
                ));
            }
            Some(trimmed.to_owned())
        }
        None => None,
    };
    let explicit_fix = match fix_commit {
        Some(raw) => {
            let trimmed = raw.trim();
            if !is_valid_commit_ref(trimmed) {
                return Err(RpcError::new(
                    RpcError::INVALID_PARAMS,
                    format!(
                        "invalid 'fix_commit' '{raw}': must be 1..=64 non-whitespace printable ASCII chars"
                    ),
                ));
            }
            Some(trimmed.to_owned())
        }
        None => None,
    };
    if let (Some(a), Some(b)) = (&explicit_sha, &explicit_fix)
        && a != b
    {
        return Err(RpcError::new(
            RpcError::INVALID_PARAMS,
            format!("conflicting 'commit_sha' ('{a}') and 'fix_commit' ('{b}')"),
        ));
    }
    if let Some(explicit) = explicit_sha.or(explicit_fix) {
        return Ok(Some(explicit));
    }
    if let Some(data_commit) = data_json_commit {
        return Ok(Some(data_commit.to_owned()));
    }
    Ok(note.and_then(extract_commit_sha_from_note))
}

/// Extract a standalone 7..=40 hex git commit SHA from a card resolution note (`[D82]`).
///
/// Ignores hyphen/underscore-attached IDs (`op-...`, `sess-...`, `refl-...`, `ent-...`) and
/// pure decimal numbers (timestamps/counts) so only genuine hex commit SHAs match.
fn extract_commit_sha_from_note(note: &str) -> Option<String> {
    const TRIM_CHARS: &[char] = &[
        '(', ')', '[', ']', '{', '}', ',', '.', ';', ':', '\'', '"', '`', '#', '!', '?',
    ];
    for raw_token in note.split_whitespace() {
        let trimmed = raw_token.trim_matches(TRIM_CHARS);
        if trimmed.is_empty() {
            continue;
        }
        let candidate = if let Some((_, after)) = trimmed.rsplit_once(':') {
            after.trim_matches(TRIM_CHARS)
        } else if let Some((_, after)) = trimmed.rsplit_once('@') {
            after.trim_matches(TRIM_CHARS)
        } else {
            trimmed
        };
        if (7..=40).contains(&candidate.len())
            && candidate.bytes().all(|b| b.is_ascii_hexdigit())
            && candidate
                .bytes()
                .any(|b| matches!(b, b'a'..=b'f' | b'A'..=b'F'))
        {
            return Some(candidate.to_ascii_lowercase());
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn extract_commit_sha_from_note_handles_real_notes_and_ignores_ids_and_timestamps() {
        assert_eq!(
            extract_commit_sha_from_note(
                "Fixed and merged on main (5e5ac9c): BoardEntryKind::CardResponse fix"
            ),
            Some("5e5ac9c".to_owned())
        );
        assert_eq!(
            extract_commit_sha_from_note(
                "Resolved op-930ea2d023c75b4c and sess-0c803a6a2627b550 at 1797367677462 in `c611ed9`."
            ),
            Some("c611ed9".to_owned())
        );
        assert_eq!(
            extract_commit_sha_from_note(
                "Landed via commit:2E44604A1B2C3D4E5F6A7B8C9D0E1F2A3B4C5D6E"
            ),
            Some("2e44604a1b2c3d4e5f6a7b8c9d0e1f2a3b4c5d6e".to_owned())
        );
        assert_eq!(
            extract_commit_sha_from_note("Merged main@deadbeef!"),
            Some("deadbeef".to_owned())
        );
        assert_eq!(
            extract_commit_sha_from_note("Closed op-54b411c6d92d83fc at 1797367677462 without sha"),
            None
        );
    }

    #[test]
    fn resolve_card_scope_fails_closed_on_missing_or_mismatched_scope_and_swarm() {
        // Both missing -> error.
        assert!(resolve_card_scope(None, None).is_err());
        // Both provided and unequal -> error.
        assert!(
            resolve_card_scope(
                Some(SwarmId::from("sw-a")),
                Some(ScopeId::new("sw-b").unwrap()),
            )
            .is_err()
        );
        // Both provided and equal -> ok.
        let (sc, sw) = resolve_card_scope(
            Some(SwarmId::from("sw-a")),
            Some(ScopeId::new("sw-a").unwrap()),
        )
        .expect("equal scope/swarm");
        assert_eq!(sc.as_str(), "sw-a");
        assert_eq!(sw.unwrap().as_str(), "sw-a");
        // Scope only -> ok with None swarm.
        let (sc, sw) =
            resolve_card_scope(None, Some(ScopeId::new("sess-123").unwrap())).expect("scope only");
        assert_eq!(sc.as_str(), "sess-123");
        assert!(sw.is_none());
        // Swarm only -> derives ScopeId.
        let (sc, sw) = resolve_card_scope(Some(SwarmId::from("sw-1")), None).expect("swarm only");
        assert_eq!(sc.as_str(), "sw-1");
        assert_eq!(sw.unwrap().as_str(), "sw-1");
    }

    async fn test_rpc_ok(state: &Arc<DaemonState>, method: &str, params: Value) -> Value {
        let resp = state
            .handle_request(epsilon_proto::RpcRequest::new(
                epsilon_proto::RpcId::from(1u64),
                method,
                params,
            ))
            .await;
        match resp.outcome {
            epsilon_proto::RpcOutcome::Ok(result) => result,
            epsilon_proto::RpcOutcome::Err(error) => {
                panic!(
                    "RPC '{method}' unexpectedly failed: {} ({})",
                    error.message, error.code
                );
            }
        }
    }

    async fn test_rpc_err(state: &Arc<DaemonState>, method: &str, params: Value) -> RpcError {
        let resp = state
            .handle_request(epsilon_proto::RpcRequest::new(
                epsilon_proto::RpcId::from(1u64),
                method,
                params,
            ))
            .await;
        match resp.outcome {
            epsilon_proto::RpcOutcome::Err(error) => error,
            epsilon_proto::RpcOutcome::Ok(result) => {
                panic!("RPC '{method}' unexpectedly succeeded: {result}");
            }
        }
    }

    struct FixedTestClock(u64);

    impl epsilon_core::Clock for FixedTestClock {
        fn now_ms(&self) -> u64 {
            self.0
        }
    }

    #[tokio::test]
    async fn card_mutation_handlers_is_known_scope_anti_oracle_parity_and_valid_scope_regression() {
        use crate::state::{CallerIdentity, DaemonConfig};
        use epsilon_core::USER_AGENT_SCOPE_ID;

        let tmp = tempfile::TempDir::new().expect("tempdir");
        let home = tmp.path().join("home");
        let ws = tmp.path().join("ws");
        std::fs::create_dir_all(&home).expect("mkdir home");
        std::fs::create_dir_all(&ws).expect("mkdir ws");

        struct StubTestModel;

        #[async_trait::async_trait]
        impl epsilon_core::ModelClient for StubTestModel {
            async fn stream_turn(
                &self,
                _req: epsilon_core::ModelRequest,
            ) -> epsilon_core::CoreResult<epsilon_core::ModelEventStream> {
                Ok(Box::pin(futures::stream::iter(vec![Ok(
                    epsilon_core::ModelStreamEvent::Done {
                        usage: None,
                        finish_reason: Some("STOP".to_owned()),
                    },
                )])))
            }
        }

        let (state, _rx) = DaemonState::initialize(
            DaemonConfig::for_home_dir(&home)
                .with_clock(Arc::new(FixedTestClock(6_000_000)))
                .with_model(Arc::new(StubTestModel)),
        )
        .await
        .expect("DaemonState::initialize");

        // Create Standard projects `alpha` and `beta`, plus Sealed project `sealed-x`.
        for (slug, boundary, repl) in [
            ("alpha", "standard", "mesh_wide"),
            ("beta", "standard", "mesh_wide"),
            ("sealed-x", "sealed", "owner_devices_only"),
        ] {
            test_rpc_ok(
                &state,
                "project.create",
                json!({
                    "slug": slug,
                    "title": format!("Project {slug}"),
                    "repo_path": ws.to_string_lossy(),
                    "inherit_global_mcp": false,
                    "cos": {
                        "enabled": false,
                        "boundary": boundary,
                        "replication_scope": repl,
                    },
                }),
            )
            .await;
        }

        let cos_alpha_res = test_rpc_ok(&state, "cos.enable", json!({ "project": "alpha" })).await;
        let cos_alpha_sid = cos_alpha_res["cos"]["session_id"]
            .as_str()
            .expect("cos_alpha sid")
            .to_owned();
        test_rpc_ok(&state, "cos.enable", json!({ "project": "beta" })).await;
        test_rpc_ok(&state, "cos.enable", json!({ "project": "sealed-x" })).await;
        let ua_res = test_rpc_ok(
            &state,
            "user_agent.init",
            json!({ "server_id": "srv-card-scope-parity" }),
        )
        .await;
        let ua_sid = ua_res["user_agent"]["session_id"]
            .as_str()
            .expect("ua sid")
            .to_owned();

        for (sw, proj) in [
            ("sw-alpha", "alpha"),
            ("sw-beta", "beta"),
            ("sw-sealed", "sealed-x"),
        ] {
            test_rpc_ok(
                &state,
                "swarm.create",
                json!({
                    "swarm_id": sw,
                    "title": format!("Swarm {sw}"),
                    "project": proj,
                    "base_repo_path": ws.to_string_lossy(),
                }),
            )
            .await;
        }

        let handoff = |summary: &str| CardKind::Handoff {
            summary: summary.to_owned(),
            branch: None,
            commit: None,
            tree: None,
            checks: Vec::new(),
        };

        // Seed cards in `sw-alpha`, `sw-sealed`, and `cos.sealed-x`.
        let alpha_card_1 = test_rpc_ok(
            &state,
            "card.post",
            json!({
                "swarm_id": "sw-alpha",
                "from": "coordinator",
                "to": ["user"],
                "title": "Alpha card 1",
                "kind": handoff("Alpha 1"),
            }),
        )
        .await["card"]["card_id"]
            .as_str()
            .expect("alpha card 1 id")
            .to_owned();

        let alpha_card_2 = test_rpc_ok(
            &state,
            "card.post",
            json!({
                "swarm_id": "sw-alpha",
                "from": "coordinator",
                "to": ["user"],
                "title": "Alpha card 2",
                "kind": handoff("Alpha 2"),
            }),
        )
        .await["card"]["card_id"]
            .as_str()
            .expect("alpha card 2 id")
            .to_owned();

        let sealed_sw_card_id = test_rpc_ok(
            &state,
            "card.post",
            json!({
                "swarm_id": "sw-sealed",
                "from": "coordinator",
                "to": ["user"],
                "title": "Secret swarm card",
                "kind": handoff("Secret"),
            }),
        )
        .await["card"]["card_id"]
            .as_str()
            .expect("sealed sw card id")
            .to_owned();

        let sealed_scope_card_id = test_rpc_ok(
            &state,
            "card.post",
            json!({
                "scope_id": "cos.sealed-x",
                "from": "user",
                "to": ["user"],
                "title": "Secret CoS card",
                "kind": handoff("Secret CoS"),
            }),
        )
        .await["card"]["card_id"]
            .as_str()
            .expect("sealed scope card id")
            .to_owned();

        let cos_alpha_tok = state.mint_caller_token(CallerIdentity {
            session_id: SessionId::from(cos_alpha_sid.as_str()),
            scope_id: ScopeId::from("cos.alpha"),
            swarm_id: None,
            member_name: Some("cos/alpha".to_owned()),
            role_or_skill: "project-cos".to_owned(),
        });
        let global_cos_tok = state.mint_caller_token(CallerIdentity {
            session_id: SessionId::from(ua_sid.as_str()),
            scope_id: ScopeId::from(USER_AGENT_SCOPE_ID),
            swarm_id: None,
            member_name: Some("chief-of-staff".to_owned()),
            role_or_skill: "chief-of-staff".to_owned(),
        });
        let worker_alpha_tok = state.mint_caller_token(CallerIdentity {
            session_id: SessionId::from("sess-alpha-worker"),
            scope_id: ScopeId::from("sw-alpha"),
            swarm_id: Some(SwarmId::from("sw-alpha")),
            member_name: Some("worker-1".to_owned()),
            role_or_skill: "worker".to_owned(),
        });

        // 1. Project CoS (`cos.alpha`) anti-oracle across `scope_id`: nonexistent `scope-ghost`
        //    vs Sealed `cos.sealed-x` (and Sealed swarm `sw-sealed` passed as `scope_id`) MUST
        //    return exact `NOT_FOUND` (`-32004`) with byte-identical message template across ALL
        //    sibling mutation handlers (`card.respond`, `card.triage`, `card.resolve`,
        //    `card.cancel`, `card.promote` source & target).
        for (sealed_scope, target_card) in [
            ("cos.sealed-x", sealed_scope_card_id.as_str()),
            ("sw-sealed", sealed_sw_card_id.as_str()),
        ] {
            for (label, ghost_err, sealed_err) in [
                (
                    "card.respond(scope_id)",
                    test_rpc_err(
                        &state,
                        "card.respond",
                        json!({
                            "scope_id": "scope-ghost",
                            "card_id": target_card,
                            "from": "cos/alpha",
                            "text": "probe",
                            "caller_token": cos_alpha_tok,
                        }),
                    )
                    .await,
                    test_rpc_err(
                        &state,
                        "card.respond",
                        json!({
                            "scope_id": sealed_scope,
                            "card_id": target_card,
                            "from": "cos/alpha",
                            "text": "probe",
                            "caller_token": cos_alpha_tok,
                        }),
                    )
                    .await,
                ),
                (
                    "card.respond(qualified card_id)",
                    test_rpc_err(
                        &state,
                        "card.respond",
                        json!({
                            "card_id": format!("card:scope-ghost:{target_card}"),
                            "from": "cos/alpha",
                            "text": "probe",
                            "caller_token": cos_alpha_tok,
                        }),
                    )
                    .await,
                    test_rpc_err(
                        &state,
                        "card.respond",
                        json!({
                            "card_id": format!("card:{sealed_scope}:{target_card}"),
                            "from": "cos/alpha",
                            "text": "probe",
                            "caller_token": cos_alpha_tok,
                        }),
                    )
                    .await,
                ),
                (
                    "card.triage(scope_id, recommendation)",
                    test_rpc_err(
                        &state,
                        "card.triage",
                        json!({
                            "scope_id": "scope-ghost",
                            "card_id": target_card,
                            "actor": "cos/alpha",
                            "recommendation": "probe",
                            "caller_token": cos_alpha_tok,
                        }),
                    )
                    .await,
                    test_rpc_err(
                        &state,
                        "card.triage",
                        json!({
                            "scope_id": sealed_scope,
                            "card_id": target_card,
                            "actor": "cos/alpha",
                            "recommendation": "probe",
                            "caller_token": cos_alpha_tok,
                        }),
                    )
                    .await,
                ),
                (
                    "card.triage(scope_id, snooze)",
                    test_rpc_err(
                        &state,
                        "card.triage",
                        json!({
                            "scope_id": "scope-ghost",
                            "card_id": target_card,
                            "actor": "cos/alpha",
                            "snoozed_until_ms": 9_999_999_999u64,
                            "caller_token": cos_alpha_tok,
                        }),
                    )
                    .await,
                    test_rpc_err(
                        &state,
                        "card.triage",
                        json!({
                            "scope_id": sealed_scope,
                            "card_id": target_card,
                            "actor": "cos/alpha",
                            "snoozed_until_ms": 9_999_999_999u64,
                            "caller_token": cos_alpha_tok,
                        }),
                    )
                    .await,
                ),
                (
                    "card.resolve(scope_id)",
                    test_rpc_err(
                        &state,
                        "card.resolve",
                        json!({
                            "scope_id": "scope-ghost",
                            "card_id": target_card,
                            "from": "cos/alpha",
                            "rationale": "probe",
                            "caller_token": cos_alpha_tok,
                        }),
                    )
                    .await,
                    test_rpc_err(
                        &state,
                        "card.resolve",
                        json!({
                            "scope_id": sealed_scope,
                            "card_id": target_card,
                            "from": "cos/alpha",
                            "rationale": "probe",
                            "caller_token": cos_alpha_tok,
                        }),
                    )
                    .await,
                ),
                (
                    "card.cancel(scope_id)",
                    test_rpc_err(
                        &state,
                        "card.cancel",
                        json!({
                            "scope_id": "scope-ghost",
                            "card_id": target_card,
                            "from": "cos/alpha",
                            "rationale": "probe",
                            "caller_token": cos_alpha_tok,
                        }),
                    )
                    .await,
                    test_rpc_err(
                        &state,
                        "card.cancel",
                        json!({
                            "scope_id": sealed_scope,
                            "card_id": target_card,
                            "from": "cos/alpha",
                            "rationale": "probe",
                            "caller_token": cos_alpha_tok,
                        }),
                    )
                    .await,
                ),
                (
                    "card.promote(source_scope_id)",
                    test_rpc_err(
                        &state,
                        "card.promote",
                        json!({
                            "card_id": target_card,
                            "source_scope_id": "scope-ghost",
                            "target_scope_id": "sw-alpha",
                            "from": "cos/alpha",
                            "caller_token": cos_alpha_tok,
                        }),
                    )
                    .await,
                    test_rpc_err(
                        &state,
                        "card.promote",
                        json!({
                            "card_id": target_card,
                            "source_scope_id": sealed_scope,
                            "target_scope_id": "sw-alpha",
                            "from": "cos/alpha",
                            "caller_token": cos_alpha_tok,
                        }),
                    )
                    .await,
                ),
                (
                    "card.promote(target_scope_id)",
                    test_rpc_err(
                        &state,
                        "card.promote",
                        json!({
                            "card_id": alpha_card_1,
                            "source_scope_id": "sw-alpha",
                            "target_scope_id": "scope-ghost",
                            "from": "cos/alpha",
                            "caller_token": cos_alpha_tok,
                        }),
                    )
                    .await,
                    test_rpc_err(
                        &state,
                        "card.promote",
                        json!({
                            "card_id": alpha_card_1,
                            "source_scope_id": "sw-alpha",
                            "target_scope_id": sealed_scope,
                            "from": "cos/alpha",
                            "caller_token": cos_alpha_tok,
                        }),
                    )
                    .await,
                ),
            ] {
                assert_eq!(
                    ghost_err.code,
                    error_codes::NOT_FOUND,
                    "{label} ({sealed_scope}) nonexistent scope must return NOT_FOUND: {ghost_err:?}"
                );
                assert_eq!(
                    sealed_err.code,
                    error_codes::NOT_FOUND,
                    "{label} ({sealed_scope}) sealed scope must return NOT_FOUND: {sealed_err:?}"
                );
                assert_eq!(
                    ghost_err.message.replace("scope-ghost", "<SC>"),
                    sealed_err.message.replace(sealed_scope, "<SC>"),
                    "{label} ({sealed_scope}) nonexistent vs sealed scope messages must match byte-for-byte"
                );
            }
        }
        assert!(
            !state
                .scope_board_path(&ScopeId::from("scope-ghost"))
                .exists(),
            "rejected card.promote to unknown target_scope_id must create zero board state"
        );

        // 2. Project CoS (`cos.alpha`) anti-oracle across `swarm_id`: nonexistent `sw-ghost`
        //    vs Sealed `sw-sealed`.
        for (label, ghost_err, sealed_err) in [
            (
                "card.respond(swarm_id)",
                test_rpc_err(
                    &state,
                    "card.respond",
                    json!({
                        "swarm_id": "sw-ghost",
                        "card_id": sealed_sw_card_id,
                        "from": "cos/alpha",
                        "text": "probe",
                        "caller_token": cos_alpha_tok,
                    }),
                )
                .await,
                test_rpc_err(
                    &state,
                    "card.respond",
                    json!({
                        "swarm_id": "sw-sealed",
                        "card_id": sealed_sw_card_id,
                        "from": "cos/alpha",
                        "text": "probe",
                        "caller_token": cos_alpha_tok,
                    }),
                )
                .await,
            ),
            (
                "card.triage(swarm_id)",
                test_rpc_err(
                    &state,
                    "card.triage",
                    json!({
                        "swarm_id": "sw-ghost",
                        "card_id": sealed_sw_card_id,
                        "actor": "cos/alpha",
                        "recommendation": "probe",
                        "caller_token": cos_alpha_tok,
                    }),
                )
                .await,
                test_rpc_err(
                    &state,
                    "card.triage",
                    json!({
                        "swarm_id": "sw-sealed",
                        "card_id": sealed_sw_card_id,
                        "actor": "cos/alpha",
                        "recommendation": "probe",
                        "caller_token": cos_alpha_tok,
                    }),
                )
                .await,
            ),
            (
                "card.resolve(swarm_id)",
                test_rpc_err(
                    &state,
                    "card.resolve",
                    json!({
                        "swarm_id": "sw-ghost",
                        "card_id": sealed_sw_card_id,
                        "from": "cos/alpha",
                        "rationale": "probe",
                        "caller_token": cos_alpha_tok,
                    }),
                )
                .await,
                test_rpc_err(
                    &state,
                    "card.resolve",
                    json!({
                        "swarm_id": "sw-sealed",
                        "card_id": sealed_sw_card_id,
                        "from": "cos/alpha",
                        "rationale": "probe",
                        "caller_token": cos_alpha_tok,
                    }),
                )
                .await,
            ),
            (
                "card.cancel(swarm_id)",
                test_rpc_err(
                    &state,
                    "card.cancel",
                    json!({
                        "swarm_id": "sw-ghost",
                        "card_id": sealed_sw_card_id,
                        "from": "cos/alpha",
                        "rationale": "probe",
                        "caller_token": cos_alpha_tok,
                    }),
                )
                .await,
                test_rpc_err(
                    &state,
                    "card.cancel",
                    json!({
                        "swarm_id": "sw-sealed",
                        "card_id": sealed_sw_card_id,
                        "from": "cos/alpha",
                        "rationale": "probe",
                        "caller_token": cos_alpha_tok,
                    }),
                )
                .await,
            ),
        ] {
            assert_eq!(ghost_err.code, error_codes::NOT_FOUND, "{label} ghost");
            assert_eq!(sealed_err.code, error_codes::NOT_FOUND, "{label} sealed");
            assert_eq!(
                ghost_err.message.replace("sw-ghost", "<SW>"),
                sealed_err.message.replace("sw-sealed", "<SW>"),
                "{label} nonexistent vs sealed swarm messages must match byte-for-byte"
            );
        }

        // 3. Existing non-Sealed cross-project/global scopes MUST still return `INVALID_STATE`
        //    (`-32010`) for `cos.alpha` across all sibling mutation handlers.
        for known_scope in ["mesh", USER_AGENT_SCOPE_ID, "sw-beta", "cos.beta"] {
            for (label, err) in [
                (
                    "card.respond",
                    test_rpc_err(
                        &state,
                        "card.respond",
                        json!({
                            "scope_id": known_scope,
                            "card_id": "crd-any",
                            "from": "cos/alpha",
                            "text": "cross",
                            "caller_token": cos_alpha_tok,
                        }),
                    )
                    .await,
                ),
                (
                    "card.triage",
                    test_rpc_err(
                        &state,
                        "card.triage",
                        json!({
                            "scope_id": known_scope,
                            "card_id": "crd-any",
                            "actor": "cos/alpha",
                            "recommendation": "cross",
                            "caller_token": cos_alpha_tok,
                        }),
                    )
                    .await,
                ),
                (
                    "card.resolve",
                    test_rpc_err(
                        &state,
                        "card.resolve",
                        json!({
                            "scope_id": known_scope,
                            "card_id": "crd-any",
                            "from": "cos/alpha",
                            "rationale": "cross",
                            "caller_token": cos_alpha_tok,
                        }),
                    )
                    .await,
                ),
                (
                    "card.cancel",
                    test_rpc_err(
                        &state,
                        "card.cancel",
                        json!({
                            "scope_id": known_scope,
                            "card_id": "crd-any",
                            "from": "cos/alpha",
                            "rationale": "cross",
                            "caller_token": cos_alpha_tok,
                        }),
                    )
                    .await,
                ),
                (
                    "card.promote(source)",
                    test_rpc_err(
                        &state,
                        "card.promote",
                        json!({
                            "card_id": "crd-any",
                            "source_scope_id": known_scope,
                            "target_scope_id": "sw-alpha",
                            "from": "cos/alpha",
                            "caller_token": cos_alpha_tok,
                        }),
                    )
                    .await,
                ),
                (
                    "card.promote(target)",
                    test_rpc_err(
                        &state,
                        "card.promote",
                        json!({
                            "card_id": alpha_card_1,
                            "source_scope_id": "sw-alpha",
                            "target_scope_id": known_scope,
                            "from": "cos/alpha",
                            "caller_token": cos_alpha_tok,
                        }),
                    )
                    .await,
                ),
            ] {
                assert_eq!(
                    err.code,
                    error_codes::INVALID_STATE,
                    "{label}({known_scope}) by cos.alpha must return INVALID_STATE: {err:?}"
                );
            }
        }

        // 4. Non-Project-CoS agents (`user-agent` and `worker-1`) MUST also get byte-identical
        //    `NOT_FOUND` across nonexistent (`scope-ghost`, `cos.nonexistent`) and Sealed
        //    (`cos.sealed-x`) scopes on `card.respond`, `card.triage` (recommend + snooze),
        //    `card.resolve`, `card.cancel`, and `card.promote(source_scope_id)`.
        for (actor, tok) in [
            ("chief-of-staff", &global_cos_tok),
            ("worker-1", &worker_alpha_tok),
        ] {
            for missing_scope in ["scope-ghost", "cos.nonexistent"] {
                for (label, ghost_err, sealed_err) in [
                    (
                        "card.respond",
                        test_rpc_err(
                            &state,
                            "card.respond",
                            json!({
                                "scope_id": missing_scope,
                                "card_id": sealed_scope_card_id,
                                "from": actor,
                                "text": "probe",
                                "caller_token": tok,
                            }),
                        )
                        .await,
                        test_rpc_err(
                            &state,
                            "card.respond",
                            json!({
                                "scope_id": "cos.sealed-x",
                                "card_id": sealed_scope_card_id,
                                "from": actor,
                                "text": "probe",
                                "caller_token": tok,
                            }),
                        )
                        .await,
                    ),
                    (
                        "card.triage(recommend)",
                        test_rpc_err(
                            &state,
                            "card.triage",
                            json!({
                                "scope_id": missing_scope,
                                "card_id": sealed_scope_card_id,
                                "actor": actor,
                                "recommendation": "probe",
                                "caller_token": tok,
                            }),
                        )
                        .await,
                        test_rpc_err(
                            &state,
                            "card.triage",
                            json!({
                                "scope_id": "cos.sealed-x",
                                "card_id": sealed_scope_card_id,
                                "actor": actor,
                                "recommendation": "probe",
                                "caller_token": tok,
                            }),
                        )
                        .await,
                    ),
                    (
                        "card.triage(snooze)",
                        test_rpc_err(
                            &state,
                            "card.triage",
                            json!({
                                "scope_id": missing_scope,
                                "card_id": sealed_scope_card_id,
                                "actor": actor,
                                "snoozed_until_ms": 9_999_999_999u64,
                                "caller_token": tok,
                            }),
                        )
                        .await,
                        test_rpc_err(
                            &state,
                            "card.triage",
                            json!({
                                "scope_id": "cos.sealed-x",
                                "card_id": sealed_scope_card_id,
                                "actor": actor,
                                "snoozed_until_ms": 9_999_999_999u64,
                                "caller_token": tok,
                            }),
                        )
                        .await,
                    ),
                    (
                        "card.resolve",
                        test_rpc_err(
                            &state,
                            "card.resolve",
                            json!({
                                "scope_id": missing_scope,
                                "card_id": sealed_scope_card_id,
                                "from": actor,
                                "rationale": "probe",
                                "caller_token": tok,
                            }),
                        )
                        .await,
                        test_rpc_err(
                            &state,
                            "card.resolve",
                            json!({
                                "scope_id": "cos.sealed-x",
                                "card_id": sealed_scope_card_id,
                                "from": actor,
                                "rationale": "probe",
                                "caller_token": tok,
                            }),
                        )
                        .await,
                    ),
                    (
                        "card.cancel",
                        test_rpc_err(
                            &state,
                            "card.cancel",
                            json!({
                                "scope_id": missing_scope,
                                "card_id": sealed_scope_card_id,
                                "from": actor,
                                "rationale": "probe",
                                "caller_token": tok,
                            }),
                        )
                        .await,
                        test_rpc_err(
                            &state,
                            "card.cancel",
                            json!({
                                "scope_id": "cos.sealed-x",
                                "card_id": sealed_scope_card_id,
                                "from": actor,
                                "rationale": "probe",
                                "caller_token": tok,
                            }),
                        )
                        .await,
                    ),
                    (
                        "card.promote(source)",
                        test_rpc_err(
                            &state,
                            "card.promote",
                            json!({
                                "card_id": sealed_scope_card_id,
                                "source_scope_id": missing_scope,
                                "target_scope_id": USER_AGENT_SCOPE_ID,
                                "from": actor,
                                "caller_token": tok,
                            }),
                        )
                        .await,
                        test_rpc_err(
                            &state,
                            "card.promote",
                            json!({
                                "card_id": sealed_scope_card_id,
                                "source_scope_id": "cos.sealed-x",
                                "target_scope_id": USER_AGENT_SCOPE_ID,
                                "from": actor,
                                "caller_token": tok,
                            }),
                        )
                        .await,
                    ),
                ] {
                    assert_eq!(
                        ghost_err.code,
                        error_codes::NOT_FOUND,
                        "{actor} {label}({missing_scope}) must return NOT_FOUND: {ghost_err:?}"
                    );
                    assert_eq!(
                        sealed_err.code,
                        error_codes::NOT_FOUND,
                        "{actor} {label}(cos.sealed-x) must return NOT_FOUND: {sealed_err:?}"
                    );
                    assert_eq!(
                        ghost_err.message.replace(missing_scope, "<SC>"),
                        sealed_err.message.replace("cos.sealed-x", "<SC>"),
                        "{actor} {label}({missing_scope}) vs cos.sealed-x messages must match byte-for-byte"
                    );
                }
            }
        }

        // 4b. `#85` regression coverage for `Global CoS` (`user-agent`) and `Worker` (`worker-1`):
        //     - `card.promote(target_scope_id)` must reject nonexistent `"scope-ghost"` and
        //       `"cos.nonexistent"` identically to Sealed scopes (`NOT_FOUND`) with ZERO board
        //       file creation on disk.
        //     - `card.promote(source_scope_id)` with `target_scope_id = "sw-beta"` (enabled
        //       Project CoS) for `Global CoS` must return uniform `NOT_FOUND` (never leaking
        //       `INVALID_STATE` on nonexistent vs `NOT_FOUND` on Sealed).
        //     - Mismatched-actor (`from`/`actor: "probe"`) and malformed-param (`commit_sha:
        //       "bad!"`, blank `recommendation: "   "`) probes on `card.respond`, `card.triage`,
        //       `card.resolve`, and `card.cancel` must return uniform `NOT_FOUND` across
        //       nonexistent and Sealed scopes.
        let ua_card_id = test_rpc_ok(
            &state,
            "card.post",
            json!({
                "scope_id": USER_AGENT_SCOPE_ID,
                "from": "user",
                "to": ["user"],
                "title": "UA seed card",
                "kind": handoff("UA seed"),
            }),
        )
        .await["card"]["card_id"]
            .as_str()
            .expect("ua card id")
            .to_owned();

        for (actor, tok, valid_src, src_card) in [
            (
                "chief-of-staff",
                &global_cos_tok,
                USER_AGENT_SCOPE_ID,
                ua_card_id.as_str(),
            ),
            (
                "worker-1",
                &worker_alpha_tok,
                "sw-alpha",
                alpha_card_1.as_str(),
            ),
        ] {
            for sealed_scope in ["cos.sealed-x", "sw-sealed", "sealed-x"] {
                for missing_scope in ["scope-ghost", "cos.nonexistent"] {
                    let ghost_promote_tgt = test_rpc_err(
                        &state,
                        "card.promote",
                        json!({
                            "card_id": src_card,
                            "source_scope_id": valid_src,
                            "target_scope_id": missing_scope,
                            "from": actor,
                            "caller_token": tok,
                        }),
                    )
                    .await;
                    let sealed_promote_tgt = test_rpc_err(
                        &state,
                        "card.promote",
                        json!({
                            "card_id": src_card,
                            "source_scope_id": valid_src,
                            "target_scope_id": sealed_scope,
                            "from": actor,
                            "caller_token": tok,
                        }),
                    )
                    .await;
                    assert_eq!(
                        ghost_promote_tgt.code,
                        error_codes::NOT_FOUND,
                        "{actor} card.promote(target={missing_scope}) must return NOT_FOUND: {ghost_promote_tgt:?}"
                    );
                    assert_eq!(
                        sealed_promote_tgt.code,
                        error_codes::NOT_FOUND,
                        "{actor} card.promote(target={sealed_scope}) must return NOT_FOUND: {sealed_promote_tgt:?}"
                    );
                    assert_eq!(
                        ghost_promote_tgt.message.replace(missing_scope, "<SC>"),
                        sealed_promote_tgt.message.replace(sealed_scope, "<SC>"),
                        "{actor} card.promote(target={missing_scope}) vs {sealed_scope} must match byte-for-byte"
                    );

                    for (label, ghost_err, sealed_err) in [
                        (
                            "card.respond(mismatched actor)",
                            test_rpc_err(
                                &state,
                                "card.respond",
                                json!({
                                    "scope_id": missing_scope,
                                    "card_id": sealed_scope_card_id,
                                    "from": "probe",
                                    "text": "probe",
                                    "caller_token": tok,
                                }),
                            )
                            .await,
                            test_rpc_err(
                                &state,
                                "card.respond",
                                json!({
                                    "scope_id": sealed_scope,
                                    "card_id": sealed_scope_card_id,
                                    "from": "probe",
                                    "text": "probe",
                                    "caller_token": tok,
                                }),
                            )
                            .await,
                        ),
                        (
                            "card.respond(malformed commit_sha)",
                            test_rpc_err(
                                &state,
                                "card.respond",
                                json!({
                                    "scope_id": missing_scope,
                                    "card_id": sealed_scope_card_id,
                                    "from": actor,
                                    "text": "probe",
                                    "commit_sha": "bad commit!",
                                    "caller_token": tok,
                                }),
                            )
                            .await,
                            test_rpc_err(
                                &state,
                                "card.respond",
                                json!({
                                    "scope_id": sealed_scope,
                                    "card_id": sealed_scope_card_id,
                                    "from": actor,
                                    "text": "probe",
                                    "commit_sha": "bad commit!",
                                    "caller_token": tok,
                                }),
                            )
                            .await,
                        ),
                        (
                            "card.triage(mismatched actor)",
                            test_rpc_err(
                                &state,
                                "card.triage",
                                json!({
                                    "scope_id": missing_scope,
                                    "card_id": sealed_scope_card_id,
                                    "actor": "probe",
                                    "recommendation": "probe",
                                    "caller_token": tok,
                                }),
                            )
                            .await,
                            test_rpc_err(
                                &state,
                                "card.triage",
                                json!({
                                    "scope_id": sealed_scope,
                                    "card_id": sealed_scope_card_id,
                                    "actor": "probe",
                                    "recommendation": "probe",
                                    "caller_token": tok,
                                }),
                            )
                            .await,
                        ),
                        (
                            "card.triage(blank recommendation)",
                            test_rpc_err(
                                &state,
                                "card.triage",
                                json!({
                                    "scope_id": missing_scope,
                                    "card_id": sealed_scope_card_id,
                                    "actor": actor,
                                    "recommendation": "   ",
                                    "caller_token": tok,
                                }),
                            )
                            .await,
                            test_rpc_err(
                                &state,
                                "card.triage",
                                json!({
                                    "scope_id": sealed_scope,
                                    "card_id": sealed_scope_card_id,
                                    "actor": actor,
                                    "recommendation": "   ",
                                    "caller_token": tok,
                                }),
                            )
                            .await,
                        ),
                        (
                            "card.resolve(mismatched actor)",
                            test_rpc_err(
                                &state,
                                "card.resolve",
                                json!({
                                    "scope_id": missing_scope,
                                    "card_id": sealed_scope_card_id,
                                    "from": "probe",
                                    "rationale": "probe",
                                    "caller_token": tok,
                                }),
                            )
                            .await,
                            test_rpc_err(
                                &state,
                                "card.resolve",
                                json!({
                                    "scope_id": sealed_scope,
                                    "card_id": sealed_scope_card_id,
                                    "from": "probe",
                                    "rationale": "probe",
                                    "caller_token": tok,
                                }),
                            )
                            .await,
                        ),
                        (
                            "card.resolve(malformed commit_sha)",
                            test_rpc_err(
                                &state,
                                "card.resolve",
                                json!({
                                    "scope_id": missing_scope,
                                    "card_id": sealed_scope_card_id,
                                    "from": actor,
                                    "rationale": "probe",
                                    "commit_sha": "bad commit!",
                                    "caller_token": tok,
                                }),
                            )
                            .await,
                            test_rpc_err(
                                &state,
                                "card.resolve",
                                json!({
                                    "scope_id": sealed_scope,
                                    "card_id": sealed_scope_card_id,
                                    "from": actor,
                                    "rationale": "probe",
                                    "commit_sha": "bad commit!",
                                    "caller_token": tok,
                                }),
                            )
                            .await,
                        ),
                        (
                            "card.cancel(mismatched actor)",
                            test_rpc_err(
                                &state,
                                "card.cancel",
                                json!({
                                    "scope_id": missing_scope,
                                    "card_id": sealed_scope_card_id,
                                    "from": "probe",
                                    "rationale": "probe",
                                    "caller_token": tok,
                                }),
                            )
                            .await,
                            test_rpc_err(
                                &state,
                                "card.cancel",
                                json!({
                                    "scope_id": sealed_scope,
                                    "card_id": sealed_scope_card_id,
                                    "from": "probe",
                                    "rationale": "probe",
                                    "caller_token": tok,
                                }),
                            )
                            .await,
                        ),
                        (
                            "card.cancel(malformed commit_sha)",
                            test_rpc_err(
                                &state,
                                "card.cancel",
                                json!({
                                    "scope_id": missing_scope,
                                    "card_id": sealed_scope_card_id,
                                    "from": actor,
                                    "rationale": "probe",
                                    "commit_sha": "bad commit!",
                                    "caller_token": tok,
                                }),
                            )
                            .await,
                            test_rpc_err(
                                &state,
                                "card.cancel",
                                json!({
                                    "scope_id": sealed_scope,
                                    "card_id": sealed_scope_card_id,
                                    "from": actor,
                                    "rationale": "probe",
                                    "commit_sha": "bad commit!",
                                    "caller_token": tok,
                                }),
                            )
                            .await,
                        ),
                    ] {
                        assert_eq!(
                            ghost_err.code,
                            error_codes::NOT_FOUND,
                            "{actor} {label}({missing_scope}) must return NOT_FOUND: {ghost_err:?}"
                        );
                        assert_eq!(
                            sealed_err.code,
                            error_codes::NOT_FOUND,
                            "{actor} {label}({sealed_scope}) must return NOT_FOUND: {sealed_err:?}"
                        );
                        assert_eq!(
                            ghost_err.message.replace(missing_scope, "<SC>"),
                            sealed_err.message.replace(sealed_scope, "<SC>"),
                            "{actor} {label}({missing_scope}) vs {sealed_scope} must match byte-for-byte"
                        );
                    }
                }
            }
        }
        assert!(
            !state
                .scope_board_path(&ScopeId::from("scope-ghost"))
                .exists(),
            "rejected non-Project-CoS card.promote to scope-ghost must create zero board state"
        );
        assert!(
            !state
                .scope_board_path(&ScopeId::from("cos.nonexistent"))
                .exists(),
            "rejected non-Project-CoS card.promote to cos.nonexistent must create zero board state"
        );

        // Global CoS `card.promote(source_scope_id)` into cos-enabled `"sw-beta"` must still
        // fail closed on unknown source scopes with `NOT_FOUND` (matching Sealed source scopes)
        // instead of leaking `INVALID_STATE` from `sw-beta`.
        for sealed_scope in ["cos.sealed-x", "sw-sealed", "sealed-x"] {
            for missing_scope in ["scope-ghost", "cos.nonexistent"] {
                let ghost_err = test_rpc_err(
                    &state,
                    "card.promote",
                    json!({
                        "card_id": "crd-any",
                        "source_scope_id": missing_scope,
                        "target_scope_id": "sw-beta",
                        "from": "chief-of-staff",
                        "caller_token": global_cos_tok,
                    }),
                )
                .await;
                let sealed_err = test_rpc_err(
                    &state,
                    "card.promote",
                    json!({
                        "card_id": "crd-any",
                        "source_scope_id": sealed_scope,
                        "target_scope_id": "sw-beta",
                        "from": "chief-of-staff",
                        "caller_token": global_cos_tok,
                    }),
                )
                .await;
                assert_eq!(
                    ghost_err.code,
                    error_codes::NOT_FOUND,
                    "Global CoS card.promote({missing_scope} -> sw-beta) must return NOT_FOUND: {ghost_err:?}"
                );
                assert_eq!(
                    sealed_err.code,
                    error_codes::NOT_FOUND,
                    "Global CoS card.promote({sealed_scope} -> sw-beta) must return NOT_FOUND: {sealed_err:?}"
                );
                assert_eq!(
                    ghost_err.message.replace(missing_scope, "<SC>"),
                    sealed_err.message.replace(sealed_scope, "<SC>"),
                    "Global CoS card.promote({missing_scope} -> sw-beta) vs {sealed_scope} must match byte-for-byte"
                );
            }
        }

        // 5. Valid-scope operations MUST continue working identically for `cos.alpha` (own
        //    project), `Global CoS` (including existing ad-hoc boards), and `HumanOperator`
        //    (including creating/promoting ad-hoc non-swarm scopes).
        let triaged = test_rpc_ok(
            &state,
            "card.triage",
            json!({
                "scope_id": "sw-alpha",
                "card_id": alpha_card_1,
                "actor": "cos/alpha",
                "recommendation": "Looks ready",
                "caller_token": cos_alpha_tok,
            }),
        )
        .await;
        assert_eq!(triaged["op"]["recommendation"], json!("Looks ready"));

        let promoted = test_rpc_ok(
            &state,
            "card.promote",
            json!({
                "card_id": alpha_card_1,
                "source_scope_id": "sw-alpha",
                "target_scope_id": "cos.alpha",
                "from": "cos/alpha",
                "caller_token": cos_alpha_tok,
            }),
        )
        .await;
        let promoted_id = promoted["card_id"]
            .as_str()
            .expect("promoted card_id")
            .to_owned();
        assert_eq!(promoted["scope_id"], json!("cos.alpha"));

        let responded = test_rpc_ok(
            &state,
            "card.respond",
            json!({
                "scope_id": "cos.alpha",
                "card_id": promoted_id,
                "from": "cos/alpha",
                "text": "Acknowledged inside alpha",
                "caller_token": cos_alpha_tok,
            }),
        )
        .await;
        assert!(responded["card"]["card_id"].is_string());

        let resolved = test_rpc_ok(
            &state,
            "card.resolve",
            json!({
                "scope_id": "sw-alpha",
                "card_id": alpha_card_1,
                "from": "cos/alpha",
                "rationale": "Done",
                "caller_token": cos_alpha_tok,
            }),
        )
        .await;
        assert_eq!(
            resolved["card"]["state"],
            json!(CardLifecycleState::Resolved)
        );

        let cancelled = test_rpc_ok(
            &state,
            "card.cancel",
            json!({
                "scope_id": "sw-alpha",
                "card_id": alpha_card_2,
                "from": "cos/alpha",
                "rationale": "No longer needed",
                "caller_token": cos_alpha_tok,
            }),
        )
        .await;
        assert_eq!(
            cancelled["card"]["state"],
            json!(CardLifecycleState::Cancelled)
        );

        // HumanOperator ad-hoc scope operations remain 100% intact.
        let adhoc_card = test_rpc_ok(
            &state,
            "card.post",
            json!({
                "scope_id": "adhoc-notes",
                "from": "user",
                "to": ["user"],
                "title": "Ad-hoc note",
                "kind": handoff("Note"),
            }),
        )
        .await["card"]["card_id"]
            .as_str()
            .expect("adhoc card id")
            .to_owned();

        let adhoc_snooze = test_rpc_ok(
            &state,
            "card.triage",
            json!({
                "scope_id": "adhoc-notes",
                "card_id": adhoc_card,
                "actor": "user",
                "snoozed_until_ms": 9_999_999_999u64,
            }),
        )
        .await;
        assert_eq!(adhoc_snooze["triage"]["is_snoozed"], json!(true));

        // Global CoS can triage, respond, and promote from an existing HumanOperator ad-hoc board.
        let global_adhoc_triage = test_rpc_ok(
            &state,
            "card.triage",
            json!({
                "scope_id": "adhoc-notes",
                "card_id": adhoc_card,
                "actor": "chief-of-staff",
                "recommendation": "Global CoS advisory on existing ad-hoc board",
                "caller_token": global_cos_tok,
            }),
        )
        .await;
        assert_eq!(
            global_adhoc_triage["op"]["recommendation"],
            json!("Global CoS advisory on existing ad-hoc board")
        );

        let global_adhoc_respond = test_rpc_ok(
            &state,
            "card.respond",
            json!({
                "scope_id": "adhoc-notes",
                "card_id": adhoc_card,
                "from": "chief-of-staff",
                "text": "Global CoS response on existing ad-hoc board",
                "caller_token": global_cos_tok,
            }),
        )
        .await;
        assert!(global_adhoc_respond["card"]["card_id"].is_string());

        let global_adhoc_promote = test_rpc_ok(
            &state,
            "card.promote",
            json!({
                "card_id": adhoc_card,
                "source_scope_id": "adhoc-notes",
                "target_scope_id": USER_AGENT_SCOPE_ID,
                "from": "chief-of-staff",
                "caller_token": global_cos_tok,
            }),
        )
        .await;
        assert_eq!(global_adhoc_promote["scope_id"], json!(USER_AGENT_SCOPE_ID));

        // HumanOperator can still promote into a new ad-hoc target scope and resolve ad-hoc cards.
        let owner_adhoc_promote = test_rpc_ok(
            &state,
            "card.promote",
            json!({
                "card_id": adhoc_card,
                "source_scope_id": "adhoc-notes",
                "target_scope_id": "adhoc-promoted",
                "from": "user",
            }),
        )
        .await;
        assert_eq!(owner_adhoc_promote["scope_id"], json!("adhoc-promoted"));

        let adhoc_resolved = test_rpc_ok(
            &state,
            "card.resolve",
            json!({
                "scope_id": "adhoc-notes",
                "card_id": adhoc_card,
                "from": "user",
                "rationale": "Closed by owner",
            }),
        )
        .await;
        assert_eq!(
            adhoc_resolved["card"]["state"],
            json!(CardLifecycleState::Resolved)
        );
    }
}
