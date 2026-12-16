//! First-class extensible Board `Card` and `CardResponse` RPC handlers (`[D78]`, ADR 0020).
//!
//! Every `Card` and `CardResponse` is persisted directly as a structured `BoardEntry` on the
//! swarm's append-only causal `board.jsonl` and replicated via `OfflineSwarmSync` (`PR-06`),
//! preserving reactive wake-ups and strict receiver-side `Approval` governance (`[D68]`, `[D70]`).

use std::collections::{BTreeMap, BTreeSet};
use std::str::FromStr;
use std::sync::Arc;

use epsilon_bus::Ed25519Verifier;
use epsilon_core::{
    CardTriageState, MeshNodeAuthorizer, is_internal_board_meta_card,
    verify_approval_card_response_signature,
};
use epsilon_proto::reflection::is_valid_commit_ref;
use epsilon_proto::{
    ApprovalDecisionKind, ApprovalStatus, BoardEntryKind, BoardPayload, BoardResolution,
    BoardResolutionStatus, Card, CardChoice, CardKind, CardLifecycleState, CardPayload,
    CardResponse, CardResponsePayload, CardTransitionParams, CardTriageOp, NodeTrustTier, PeerId,
    RpcError, SignedMobileApprovalDecision, SwarmId,
};
use serde::Deserialize;
use serde_json::{Value, json};
use tokio::sync::Mutex as AsyncMutex;

use crate::state::params::CardTriageParams;
use crate::state::{
    DaemonState, error_codes, map_core_err, parse_optional_params, parse_params, validate_id_slug,
};

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct CardPostParams {
    swarm_id: SwarmId,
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
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct CardAskParams {
    swarm_id: SwarmId,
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
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct CardRespondParams {
    swarm_id: SwarmId,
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
}

impl DaemonState {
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
            swarm_id: swarm_id.clone(),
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
        };
        let res = self.post_card_inner(params).await?;
        serde_json::from_value(res["card"].clone()).map_err(|err| {
            RpcError::new(
                RpcError::INTERNAL_ERROR,
                format!("failed to decode admitted approval card: {err}"),
            )
        })
    }

    /// Compute the fail-closed set of trusted Personal Mesh owner Ed25519 public keys
    /// (`{ Mesh Root CA pubkey } U { active non-revoked enrolled OwnerDevice peers }`), strictly
    /// excluding `DevServer` and `EphemeralVm` peers (`OPP-04`, `[D68]`, `[D70]`, `PR-08`).
    async fn load_trusted_owner_ed25519_pubkeys(
        &self,
        local_peer_id: &PeerId,
        now_ms: u64,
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
                if let Ok(authorized) =
                    authz.authorize(&rec.cert, &rec.peer_id, now_ms, &Ed25519Verifier)
                    && authorized.trust_tier == NodeTrustTier::OwnerDevice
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
                && is_strict_64_lower_hex(local_peer_id.as_str())
            {
                authorized_pubkeys.insert(local_peer_id.as_str().to_owned());
            }
        }

        Ok(authorized_pubkeys)
    }

    pub(crate) async fn rpc_card_ask(self: &Arc<Self>, params: Value) -> Result<Value, RpcError> {
        let params: CardAskParams = parse_params(params)?;
        let post = CardPostParams {
            swarm_id: params.swarm_id,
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
        };
        self.post_card_inner(post).await
    }

    pub(crate) async fn rpc_card_post(self: &Arc<Self>, params: Value) -> Result<Value, RpcError> {
        let params: CardPostParams = parse_params(params)?;
        self.post_card_inner(params).await
    }

    async fn post_card_inner(self: &Arc<Self>, params: CardPostParams) -> Result<Value, RpcError> {
        validate_id_slug("swarm_id", params.swarm_id.as_str())?;
        if params.from.trim().is_empty() {
            return Err(RpcError::new(
                RpcError::INVALID_PARAMS,
                "card.post 'from' must not be empty",
            ));
        }
        let delegated_by = epsilon_core::swarm::validate_delegated_by(
            &params.from,
            params.delegated_by.as_deref(),
        )
        .map_err(map_core_err)?;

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
        if matches!(payload.kind, CardKind::Approval { .. }) && delegated_by.is_some() {
            return Err(RpcError::new(
                RpcError::INVALID_PARAMS,
                "CardKind::Approval cannot be posted with 'delegated_by' ([D68]/[D70])",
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

        let swarm_arc = self.get_swarm(&params.swarm_id).await?;
        let bus_kp = self.load_or_generate_bus_identity_key().await?;
        let author_peer = bus_kp.peer_id();
        let urgent = params.urgent.unwrap_or(false);

        let (entry, card, wake_ups, member_meta, wakeup_guards) = {
            let mut swarm = swarm_arc.lock().await;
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

            // Only pass registered swarm member names (or "all") as explicit wake-up targets;
            // human recipient "user" is surfaced in the Layer-5 Attention Inbox without waking a
            // worker session.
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
            &params.swarm_id,
            &params.from,
            entry.seq,
            &wake_ups,
            &member_meta,
        )
        .await
        .map_err(map_core_err)?;
        drop(wakeup_guards);

        self.flush_swarm_events(&params.swarm_id).await;
        self.notify_swarm_activity(&params.swarm_id).await;
        self.sync_swarm_stall_status(&params.swarm_id).await;

        Ok(json!({
            "card_id": card.card_id,
            "card": card,
            "entry": entry,
            "wake_ups": wake_ups,
        }))
    }

    pub(crate) async fn rpc_card_respond(
        self: &Arc<Self>,
        params: Value,
    ) -> Result<Value, RpcError> {
        let params: CardRespondParams = parse_params(params)?;
        validate_id_slug("swarm_id", params.swarm_id.as_str())?;
        if params.from.trim().is_empty() {
            return Err(RpcError::new(
                RpcError::INVALID_PARAMS,
                "card.respond 'from' must not be empty",
            ));
        }
        if params.card_id.trim().is_empty() {
            return Err(RpcError::new(
                RpcError::INVALID_PARAMS,
                "card.respond 'card_id' must not be empty",
            ));
        }
        let delegated_by = epsilon_core::swarm::validate_delegated_by(
            &params.from,
            params.delegated_by.as_deref(),
        )
        .map_err(map_core_err)?;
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

        let swarm_arc = self.get_swarm(&params.swarm_id).await?;
        let now_ms = self.clock().now_ms();

        // Snapshot target card and its originating peer for strict fail-closed validation BEFORE
        // any side effects (`OPP-04`, `[D68]`, `[D70]`, `PR-08`).
        let (target_card, target_origin_peer) = {
            let swarm = swarm_arc.lock().await;
            let card = swarm.project_card(&params.card_id, now_ms).ok_or_else(|| {
                RpcError::new(
                    error_codes::NOT_FOUND,
                    format!(
                        "card '{}' not found in swarm '{}'",
                        params.card_id, params.swarm_id
                    ),
                )
            })?;
            let origin_peer = swarm
                .board_entry_by_op_id(&card.card_id)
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

        let mut effective_next_state = params.next_state;
        let mut effective_action = params.action.clone();

        match &target_card.kind {
            CardKind::Question {
                choices,
                multi_select,
                allow_freeform,
                ..
            } => {
                if !*multi_select && params.selected_choices.len() > 1 {
                    return Err(RpcError::new(
                        RpcError::INVALID_PARAMS,
                        "single-select question card accepts at most one selected choice",
                    ));
                }
                for chosen in &params.selected_choices {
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
                if params.selected_choices.is_empty() && !has_text {
                    return Err(RpcError::new(
                        RpcError::INVALID_PARAMS,
                        "question card response must select a choice or provide non-empty text",
                    ));
                }
            }
            CardKind::Approval {
                approval_id,
                dispatch_id,
                payload_sha256,
                target_peer_id,
                expires_at_ms,
                ..
            } => {
                // Only the owner ("user") may decide receiver-side Approval cards ([D68]/[D70]).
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
                effective_action = Some(action_str.clone());

                // Strictly verify against authoritative Layer-4 ApprovalStore fail-closed:
                // unbacked, already-decided, expired, mismatched, or TTL-extended Approval cards
                // MUST NEVER succeed ([D68], [D70], PR-08).
                {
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
                }

                // Route through Ed25519 owner-signature verification when supplied (`OPP-04`,
                // `[D68]`, `[D70]`), preserving backwards-compatible local `inbox.approve` /
                // `inbox.deny` behavior.
                if let Some(ref signed) = params.signed_decision {
                    self.rpc_inbox_approve_signed(json!({ "decision": signed }))
                        .await?;
                } else {
                    if params.owner_signature_hex.is_some() || params.owner_pubkey_hex.is_some() {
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
                            .load_trusted_owner_ed25519_pubkeys(&local_peer, now_ms)
                            .await?;
                        verify_approval_card_response_signature(
                            &params.swarm_id,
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

                    match action_str.as_str() {
                        "approve_once" => {
                            self.rpc_inbox_approve(json!({
                                "approval_id": approval_id,
                                "mode": "once",
                            }))
                            .await?;
                        }
                        "approve_swarm" => {
                            self.rpc_inbox_approve(json!({
                                "approval_id": approval_id,
                                "mode": "swarm",
                            }))
                            .await?;
                        }
                        "deny" => {
                            self.rpc_inbox_deny(json!({
                                "approval_id": approval_id,
                                "reason": params.text.clone().unwrap_or_else(|| "denied via card".to_owned()),
                            }))
                            .await?;
                        }
                        _ => unreachable!(),
                    }
                }
                effective_next_state = Some(CardLifecycleState::Resolved);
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

        let resp_payload = CardResponsePayload {
            card_id: params.card_id.clone(),
            selected_choices: params.selected_choices.clone(),
            action: effective_action,
            text: params.text.clone(),
            data_json: params.data_json.clone(),
            next_state: effective_next_state,
        };
        resp_payload
            .validate()
            .map_err(|msg| RpcError::new(RpcError::INVALID_PARAMS, msg))?;

        let body = format_card_response_body(&params.card_id, &resp_payload);

        let bus_kp = self.load_or_generate_bus_identity_key().await?;
        let author_peer = bus_kp.peer_id();
        let urgent = params.urgent.unwrap_or(false);

        let (entry, updated_card, response, wake_ups, member_meta, wakeup_guards) = {
            let mut swarm = swarm_arc.lock().await;
            let mut explicit_to = Vec::new();
            if target_card.from != params.from
                && target_card.from != "user"
                && swarm.member(&target_card.from).is_some()
            {
                explicit_to.push(target_card.from.clone());
            }

            let thread_id = target_card
                .thread_id
                .clone()
                .or_else(|| Some(target_card.card_id.clone()));

            let (entry, _env, wakes) = swarm
                .post_board_v2_delegated_signed(
                    &params.from,
                    body,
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

        self.deliver_board_wakeups(
            &params.swarm_id,
            &params.from,
            entry.seq,
            &wake_ups,
            &member_meta,
        )
        .await
        .map_err(map_core_err)?;
        drop(wakeup_guards);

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

        self.flush_swarm_events(&params.swarm_id).await;
        self.notify_swarm_activity(&params.swarm_id).await;
        self.sync_swarm_stall_status(&params.swarm_id).await;

        Ok(json!({
            "card_id": updated_card.card_id,
            "response": response,
            "card": updated_card,
            "entry": entry,
            "wake_ups": wake_ups,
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
        params: Value,
    ) -> Result<Value, RpcError> {
        let params: CardTriageParams = parse_params(params)?;
        validate_id_slug("swarm_id", params.swarm_id.as_str())?;
        if params.actor.trim().is_empty() {
            return Err(RpcError::new(
                RpcError::INVALID_PARAMS,
                "card.triage 'actor' must not be empty",
            ));
        }
        if params.card_id.trim().is_empty() {
            return Err(RpcError::new(
                RpcError::INVALID_PARAMS,
                "card.triage 'card_id' must not be empty",
            ));
        }
        if params.snoozed_until_ms == Some(0) {
            return Err(RpcError::new(
                RpcError::INVALID_PARAMS,
                "card.triage 'snoozed_until_ms' must be > 0 when set",
            ));
        }
        let delegated_by = epsilon_core::swarm::validate_delegated_by(
            &params.actor,
            params.delegated_by.as_deref(),
        )
        .map_err(map_core_err)?;

        let swarm_arc = self.get_swarm(&params.swarm_id).await?;
        let bus_kp = self.load_or_generate_bus_identity_key().await?;
        let author_peer = bus_kp.peer_id();
        let now_ms = self.clock().now_ms();
        let wake_on_activity = params
            .wake_on_activity
            .unwrap_or(params.snoozed_until_ms.is_some());

        let op = CardTriageOp {
            card_id: params.card_id.clone(),
            actor: params.actor.clone(),
            snoozed_until_ms: params.snoozed_until_ms,
            wake_on_activity,
            updated_at_ms: now_ms,
        };
        op.validate()
            .map_err(|msg| RpcError::new(RpcError::INVALID_PARAMS, msg))?;

        let (entry, triage, card) = {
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

        self.flush_swarm_events(&params.swarm_id).await;
        Ok(json!({
            "card_id": card.card_id,
            "op": op,
            "triage": triage,
            "card": card,
            "entry": entry,
        }))
    }

    async fn transition_card_state(
        self: &Arc<Self>,
        params: Value,
        status: BoardResolutionStatus,
    ) -> Result<Value, RpcError> {
        let explicit_commit_sha = extract_optional_string_field(&params, "commit_sha")?;
        let explicit_fix_commit = extract_optional_string_field(&params, "fix_commit")?;
        let params: CardTransitionParams = parse_params(params)?;
        validate_id_slug("swarm_id", params.swarm_id.as_str())?;
        if params.from.trim().is_empty() {
            return Err(RpcError::new(
                RpcError::INVALID_PARAMS,
                "card transition 'from' must not be empty",
            ));
        }
        if params.card_id.trim().is_empty() {
            return Err(RpcError::new(
                RpcError::INVALID_PARAMS,
                "card transition 'card_id' must not be empty",
            ));
        }
        let delegated_by = epsilon_core::swarm::validate_delegated_by(
            &params.from,
            params.delegated_by.as_deref(),
        )
        .map_err(map_core_err)?;
        let resolved_commit = resolve_optional_commit_param(
            explicit_commit_sha.as_deref(),
            explicit_fix_commit.as_deref(),
            None,
            params.rationale.as_deref(),
        )?;

        let swarm_arc = self.get_swarm(&params.swarm_id).await?;
        let bus_kp = self.load_or_generate_bus_identity_key().await?;
        let author_peer = bus_kp.peer_id();
        let now_ms = self.clock().now_ms();

        let (entry, card, wake_ups, member_meta, wakeup_guards) = {
            let mut swarm = swarm_arc.lock().await;
            if swarm.project_card(&params.card_id, now_ms).is_none() {
                return Err(RpcError::new(
                    error_codes::NOT_FOUND,
                    format!(
                        "card '{}' not found in swarm '{}'",
                        params.card_id, params.swarm_id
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
            &params.swarm_id,
            &params.from,
            entry.seq,
            &wake_ups,
            &member_meta,
        )
        .await
        .map_err(map_core_err)?;
        drop(wakeup_guards);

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

        self.flush_swarm_events(&params.swarm_id).await;
        self.notify_swarm_activity(&params.swarm_id).await;
        self.sync_swarm_stall_status(&params.swarm_id).await;

        Ok(json!({
            "card_id": card.card_id,
            "card": card,
            "entry": entry,
        }))
    }

    pub(crate) async fn rpc_card_list(&self, params: Value) -> Result<Value, RpcError> {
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

        let swarm_arcs: Vec<Arc<AsyncMutex<epsilon_core::SwarmManager>>> =
            if let Some(ref swarm_id) = params.swarm_id {
                validate_id_slug("swarm_id", swarm_id.as_str())?;
                vec![self.get_swarm(swarm_id).await?]
            } else {
                self.swarms_map().lock().await.values().cloned().collect()
            };

        let now_ms = self.clock().now_ms();
        let mut cards: Vec<Card> = Vec::new();
        let mut triage_map: BTreeMap<String, CardTriageState> = BTreeMap::new();
        for swarm_arc in swarm_arcs {
            let swarm = swarm_arc.lock().await;
            cards.extend(swarm.project_cards(now_ms));
            triage_map.extend(swarm.project_card_triage_map(now_ms));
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
                .then_with(|| a.swarm_id.cmp(&b.swarm_id))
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

    pub(crate) async fn rpc_card_show(&self, params: Value) -> Result<Value, RpcError> {
        let params: CardShowParams = parse_params(params)?;
        if params.card_id.trim().is_empty() {
            return Err(RpcError::new(
                RpcError::INVALID_PARAMS,
                "card.show 'card_id' must not be empty",
            ));
        }

        let swarm_arcs: Vec<Arc<AsyncMutex<epsilon_core::SwarmManager>>> =
            if let Some(ref swarm_id) = params.swarm_id {
                validate_id_slug("swarm_id", swarm_id.as_str())?;
                vec![self.get_swarm(swarm_id).await?]
            } else {
                self.swarms_map().lock().await.values().cloned().collect()
            };

        let now_ms = self.clock().now_ms();
        for swarm_arc in swarm_arcs {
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

        Err(RpcError::new(
            error_codes::NOT_FOUND,
            format!("card '{}' not found", params.card_id),
        ))
    }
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
}
