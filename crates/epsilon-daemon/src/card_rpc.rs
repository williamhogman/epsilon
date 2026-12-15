//! First-class extensible Board `Card` and `CardResponse` RPC handlers (`[D78]`, ADR 0020).
//!
//! Every `Card` and `CardResponse` is persisted directly as a structured `BoardEntry` on the
//! swarm's append-only causal `board.jsonl` and replicated via `OfflineSwarmSync` (`PR-06`),
//! preserving reactive wake-ups and strict receiver-side `Approval` governance (`[D68]`, `[D70]`).

use std::collections::BTreeMap;
use std::str::FromStr;
use std::sync::Arc;

use crate::bus_bridge::{CoreEd25519Signer, CoreEd25519Verifier};
use epsilon_proto::{
    ApprovalStatus, BoardEntryKind, BoardPayload, BoardResolution, BoardResolutionStatus, Card,
    CardChoice, CardKind, CardLifecycleState, CardPayload, CardResponse, CardResponsePayload,
    RpcError, SwarmId,
};
use serde::Deserialize;
use serde_json::{Value, json};
use tokio::sync::Mutex as AsyncMutex;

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
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct CardTransitionParams {
    swarm_id: SwarmId,
    card_id: String,
    from: String,
    #[serde(default)]
    rationale: Option<String>,
    #[serde(default)]
    chosen_option: Option<String>,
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
    /// `board.post` (`[D68]`, `[D70]`, `PR-08`).
    pub(crate) async fn validate_approval_card_against_store(
        &self,
        payload: &CardPayload,
        now_ms: u64,
    ) -> Result<(), RpcError> {
        let CardKind::Approval {
            ref approval_id,
            ref dispatch_id,
            ref payload_sha256,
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
        payload
            .validate()
            .map_err(|msg| RpcError::new(RpcError::INVALID_PARAMS, msg))?;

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
                    &CoreEd25519Signer(&bus_kp),
                    &CoreEd25519Verifier,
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

        let swarm_arc = self.get_swarm(&params.swarm_id).await?;
        let now_ms = self.clock().now_ms();

        // Snapshot target card for strict fail-closed validation BEFORE any side effects (`PR-08`).
        let target_card = {
            let swarm = swarm_arc.lock().await;
            swarm.project_card(&params.card_id, now_ms).ok_or_else(|| {
                RpcError::new(
                    error_codes::NOT_FOUND,
                    format!(
                        "card '{}' not found in swarm '{}'",
                        params.card_id, params.swarm_id
                    ),
                )
            })?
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
                expires_at_ms,
                ..
            } => {
                // Only the local owner ("user") may decide receiver-side Approval cards ([D68]/[D70]).
                if params.from != "user" {
                    return Err(RpcError::new(
                        RpcError::INVALID_PARAMS,
                        format!(
                            "approval card '{}' can only be decided by 'user', not '{}'",
                            target_card.card_id, params.from
                        ),
                    ));
                }
                if now_ms >= *expires_at_ms {
                    return Err(RpcError::new(
                        RpcError::INVALID_PARAMS,
                        format!("approval card '{}' has expired", target_card.card_id),
                    ));
                }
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

                match action {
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
            action: params.action.clone(),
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
                    &CoreEd25519Signer(&bus_kp),
                    &CoreEd25519Verifier,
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

    async fn transition_card_state(
        self: &Arc<Self>,
        params: Value,
        status: BoardResolutionStatus,
    ) -> Result<Value, RpcError> {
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
                .resolve_board_entry_signed(
                    &params.from,
                    &params.card_id,
                    resolution,
                    body,
                    author_peer,
                    &CoreEd25519Signer(&bus_kp),
                    &CoreEd25519Verifier,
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
        for swarm_arc in swarm_arcs {
            let swarm = swarm_arc.lock().await;
            cards.extend(swarm.project_cards(now_ms));
        }

        cards.retain(|c| {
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

        Ok(json!({
            "cards": cards,
            "count": cards.len(),
            "open_count": open_count,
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
                return Ok(json!({
                    "card": card,
                    "children": children,
                }));
            }
        }

        Err(RpcError::new(
            error_codes::NOT_FOUND,
            format!("card '{}' not found", params.card_id),
        ))
    }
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
