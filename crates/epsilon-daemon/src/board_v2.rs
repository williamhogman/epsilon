//! Structured threaded Board v2 RPC handlers (`[D75]`, ADR 0020).
//!
//! Owned by `prim-board-v2` during Phase 2.

use std::collections::BTreeMap;
use std::str::FromStr;
use std::sync::Arc;

use epsilon_bus::Ed25519Verifier;
use epsilon_core::{
    CanonicalBoardKind, canonical_board_kind, is_internal_board_meta_card, upcast_board_entry,
};
use epsilon_proto::{
    BoardEntry, BoardEntryKind, BoardEventKind, BoardPayload, BoardResolution,
    BoardResolutionStatus, CardKind, ResolvedBoardEntry, RpcError, SwarmId,
};
use serde::Deserialize;
use serde_json::{Value, json};

use crate::state::{DaemonState, error_codes, map_core_err, parse_params, validate_id_slug};

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct BoardPostV2Params {
    swarm_id: SwarmId,
    from: String,
    /// Optional originating swarm ID for cross-swarm board dispatch (`PR-08`).
    #[serde(default)]
    from_swarm: Option<SwarmId>,
    body: String,
    #[serde(default)]
    to: Option<Vec<String>>,
    #[serde(default)]
    urgent: Option<bool>,
    #[serde(default)]
    kind: Option<BoardEntryKind>,
    #[serde(default)]
    thread_id: Option<String>,
    #[serde(default)]
    reply_to: Option<String>,
    #[serde(default)]
    payload: Option<BoardPayload>,
    #[serde(default)]
    delegated_by: Option<String>,
    /// Optional canonical typed Board Event kind (`OPP-05`, `OPP-13`, ADR 0021).
    #[serde(default)]
    event_kind: Option<BoardEventKind>,
    #[serde(default)]
    event_details: Option<BTreeMap<String, String>>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct BoardListParams {
    swarm_id: SwarmId,
    #[serde(default)]
    since_seq: Option<u64>,
    #[serde(default)]
    canonical: Option<bool>,
    #[serde(default)]
    kind: Option<BoardEntryKind>,
    /// Optional canonical 5-kind filter (`message | card | card_response | event | resolve`, `OPP-05`).
    #[serde(default)]
    canonical_kind: Option<String>,
    /// When `true`, returns `PR-02` read-side upcasted entries (`OPP-05`).
    #[serde(default)]
    upcast: Option<bool>,
    #[serde(default)]
    thread_id: Option<String>,
    #[serde(default)]
    open_only: Option<bool>,
    #[serde(default)]
    include_resolutions: Option<bool>,
    #[serde(default)]
    limit: Option<usize>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct BoardResolveParams {
    swarm_id: SwarmId,
    from: String,
    /// Optional originating swarm ID for cross-swarm board dispatch (`PR-08`).
    #[serde(default)]
    from_swarm: Option<SwarmId>,
    target_op_id: String,
    #[serde(default)]
    status: Option<BoardResolutionStatus>,
    #[serde(default)]
    chosen_option: Option<String>,
    #[serde(default)]
    rationale: Option<String>,
    #[serde(default)]
    body: Option<String>,
    /// Non-impersonating delegation principal (`--from <acting_agent> --delegated-by <principal>`,
    /// `OPP-06`, `[D83]`, `PR-08`).
    #[serde(default)]
    delegated_by: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct BoardThreadsParams {
    swarm_id: SwarmId,
    #[serde(default)]
    open_only: Option<bool>,
}

fn validate_board_ref_id(label: &str, raw: &str) -> Result<String, RpcError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(RpcError::new(
            RpcError::INVALID_PARAMS,
            format!("{label} must not be empty"),
        ));
    }
    if trimmed.len() > 256 || trimmed.chars().any(char::is_control) {
        return Err(RpcError::new(
            RpcError::INVALID_PARAMS,
            format!("{label} must be <= 256 chars and contain no control characters"),
        ));
    }
    Ok(trimmed.to_owned())
}

fn validate_optional_board_ref_id(
    label: &str,
    raw: Option<String>,
) -> Result<Option<String>, RpcError> {
    match raw {
        None => Ok(None),
        Some(value) => Ok(Some(validate_board_ref_id(label, &value)?)),
    }
}

fn build_default_resolve_body(
    target_op_id: &str,
    status: BoardResolutionStatus,
    chosen_option: Option<&str>,
    rationale: Option<&str>,
) -> String {
    let mut parts = vec![format!("[{status}] {target_op_id}")];
    if let Some(choice) = chosen_option.map(str::trim).filter(|s| !s.is_empty()) {
        parts.push(format!("choice={choice}"));
    }
    if let Some(note) = rationale.map(str::trim).filter(|s| !s.is_empty()) {
        parts.push(note.to_owned());
    }
    parts.join(" — ")
}

impl DaemonState {
    pub(crate) async fn rpc_board_post_v2(
        self: &Arc<Self>,
        mut params: Value,
    ) -> Result<Value, RpcError> {
        let caller = self.extract_caller_kind_from_params(&mut params)?;
        let params: BoardPostV2Params = parse_params(params)?;
        validate_id_slug("swarm_id", params.swarm_id.as_str())?;
        let _ = self.get_swarm(&params.swarm_id).await?;
        let target_project = self.swarm_owning_project(&params.swarm_id).await;
        let not_found_msg = format!("swarm '{}' not found", params.swarm_id);
        self.enforce_single_voice_and_project_boundary(
            &caller,
            target_project.as_ref(),
            true,
            "board.post",
            Some(&not_found_msg),
        )
        .await?;
        let (bound_from, bound_delegated_by) = self.authorize_and_bind_actor_and_delegation(
            &caller,
            &params.from,
            params.delegated_by.as_deref(),
            target_project.as_ref(),
            false,
        )?;
        let resolved_sender = self
            .resolve_and_authorize_board_sender(
                &params.swarm_id,
                &bound_from,
                params.from_swarm.as_ref(),
            )
            .await?;

        let delegated_by = epsilon_core::swarm::validate_delegated_by(
            &resolved_sender.effective_from,
            bound_delegated_by.as_deref(),
        )
        .map_err(map_core_err)?;
        let kind = params.kind.unwrap_or_default();
        let thread_id = validate_optional_board_ref_id("thread_id", params.thread_id)?;
        let reply_to = validate_optional_board_ref_id("reply_to", params.reply_to)?;

        if let Some(event_kind) = params.event_kind {
            if params.payload.is_some() || params.kind.is_some() {
                return Err(RpcError::new(
                    RpcError::INVALID_PARAMS,
                    "board.post with 'event_kind' must not also specify legacy 'kind' or 'payload'",
                ));
            }
            if delegated_by.is_some() {
                return Err(RpcError::new(
                    RpcError::INVALID_PARAMS,
                    "board.post typed events do not accept 'delegated_by'",
                ));
            }
            let swarm_arc = self.get_swarm(&params.swarm_id).await?;
            let bus_kp = self.load_or_generate_bus_identity_key().await?;
            let author_peer = bus_kp.peer_id();
            let entry = {
                let mut swarm = swarm_arc.lock().await;
                let guard =
                    DaemonState::enter_cross_swarm_actor_guard(&mut swarm, &resolved_sender)?;
                let (entry, _env) = guard
                    .swarm
                    .post_board_event_signed(
                        &resolved_sender.effective_from,
                        event_kind,
                        params.body,
                        params.event_details.unwrap_or_default(),
                        thread_id,
                        reply_to,
                        author_peer,
                        &bus_kp,
                        &Ed25519Verifier,
                    )
                    .await
                    .map_err(|err| {
                        DaemonState::map_board_sender_core_err(
                            err,
                            &params.swarm_id,
                            &resolved_sender.effective_from,
                        )
                    })?;
                entry
            };
            self.flush_swarm_events(&params.swarm_id).await;
            if event_kind != BoardEventKind::StallDetected {
                self.notify_swarm_activity(&params.swarm_id).await;
            }
            self.sync_swarm_stall_status(&params.swarm_id).await;
            return Ok(json!({
                "message": entry,
                "entry": entry,
                "canonical_kind": CanonicalBoardKind::Event,
                "wake_ups": [],
            }));
        }

        if let Some(ref payload) = params.payload {
            if payload.kind() != kind {
                return Err(RpcError::new(
                    RpcError::INVALID_PARAMS,
                    format!(
                        "board.post payload kind '{}' does not match entry kind '{}'",
                        payload.kind(),
                        kind
                    ),
                ));
            }
            match payload {
                BoardPayload::Card(card_payload) => {
                    if is_internal_board_meta_card(card_payload) {
                        return Err(RpcError::new(
                            RpcError::INVALID_PARAMS,
                            "board.post cannot forge internal system event/triage meta-cards",
                        ));
                    }
                    card_payload
                        .validate()
                        .map_err(|msg| RpcError::new(RpcError::INVALID_PARAMS, msg))?;
                    if matches!(card_payload.kind, CardKind::Approval { .. })
                        && (delegated_by.is_some()
                            || matches!(caller, crate::state::CallerKind::Agent(_)))
                    {
                        return Err(RpcError::new(
                            RpcError::INVALID_PARAMS,
                            "CardKind::Approval cannot be posted by delegated or agent callers ([D68]/[D70])",
                        ));
                    }
                    let now_ms = self.clock().now_ms();
                    self.validate_approval_card_against_store(card_payload, now_ms)
                        .await?;
                }
                BoardPayload::CardResponse(resp_payload) => {
                    resp_payload
                        .validate()
                        .map_err(|msg| RpcError::new(RpcError::INVALID_PARAMS, msg))?;
                    let now_ms = self.clock().now_ms();
                    let swarm_arc = self.get_swarm(&params.swarm_id).await?;
                    let target_is_approval = {
                        let swarm = swarm_arc.lock().await;
                        swarm
                            .project_card(&resp_payload.card_id, now_ms)
                            .is_some_and(|card| matches!(card.kind, CardKind::Approval { .. }))
                    };
                    if target_is_approval {
                        return Err(RpcError::new(
                            error_codes::INVALID_STATE,
                            "CardKind::Approval responses cannot be posted via board.post; use owner-only card.respond ([D4], [D68]/[D70])",
                        ));
                    }
                }
                _ => {}
            }
        }

        // Preserve exact v1 wire/sync behavior for plain untyped messages without v2 fields.
        if kind == BoardEntryKind::Message
            && thread_id.is_none()
            && reply_to.is_none()
            && params.payload.is_none()
            && delegated_by.is_none()
        {
            let mut response = self
                .rpc_board_post_resolved(
                    params.swarm_id,
                    resolved_sender,
                    params.body,
                    params.to.unwrap_or_default(),
                    params.urgent.unwrap_or(false),
                )
                .await?;
            if let Some(obj) = response.as_object_mut()
                && let Some(msg) = obj.get("message").cloned()
            {
                obj.insert("entry".to_owned(), msg);
            }
            return Ok(response);
        }

        let swarm_arc = self.get_swarm(&params.swarm_id).await?;
        let explicit_to = params.to.unwrap_or_default();
        let urgent = params.urgent.unwrap_or(false);

        let bus_kp = self.load_or_generate_bus_identity_key().await?;
        let author_peer = bus_kp.peer_id();
        let (entry, wake_ups, member_meta, wakeup_guards) = {
            let mut swarm = swarm_arc.lock().await;
            let guard = DaemonState::enter_cross_swarm_actor_guard(&mut swarm, &resolved_sender)?;
            let (entry, _env, wakes) = guard
                .swarm
                .post_board_v2_delegated_signed(
                    &resolved_sender.effective_from,
                    params.body,
                    &explicit_to,
                    urgent,
                    kind,
                    thread_id,
                    reply_to,
                    params.payload,
                    delegated_by,
                    author_peer,
                    &bus_kp,
                    &Ed25519Verifier,
                )
                .await
                .map_err(|err| {
                    DaemonState::map_board_sender_core_err(
                        err,
                        &params.swarm_id,
                        &resolved_sender.effective_from,
                    )
                })?;
            let mut meta = BTreeMap::new();
            let mut guards = Vec::with_capacity(wakes.len());
            for w in &wakes {
                guards.push(self.begin_session_wakeup(&w.session_id));
                if let Some(m) = guard.swarm.member(&w.member) {
                    meta.insert(
                        w.member.clone(),
                        (
                            m.workspace_path.clone(),
                            guard.swarm.member_session_path(&w.member),
                        ),
                    );
                }
            }
            (entry, wakes, meta, guards)
        };

        self.deliver_board_wakeups(
            &params.swarm_id,
            &resolved_sender.effective_from,
            entry.seq,
            &wake_ups,
            &member_meta,
            wakeup_guards,
        )
        .await
        .map_err(map_core_err)?;

        self.flush_swarm_events(&params.swarm_id).await;
        self.notify_swarm_activity(&params.swarm_id).await;
        self.sync_swarm_stall_status(&params.swarm_id).await;
        Ok(json!({
            "message": entry,
            "entry": entry,
            "wake_ups": wake_ups,
        }))
    }

    /// Unified `board.read` returning a SINGLE `"entries"` array with full causal fields
    /// (`reply_to`, `thread_id`, `resolves_op_id`, `payload`, `is_resolved`, `resolution`) and
    /// enforcing the bounded `<= 4 MiB` (`MAX_BOARD_READ_FRAME_BYTES`) response frame guard
    /// BEFORE committing any member cursor mutation (`[Q-BOARD-TAIL-CAUSAL-FRAME]`).
    pub(crate) async fn rpc_board_read(&self, params: Value) -> Result<Value, RpcError> {
        self.read_board_inner(params, false).await
    }

    pub(crate) async fn rpc_board_list(&self, params: Value) -> Result<Value, RpcError> {
        self.read_board_inner(params, true).await
    }

    async fn read_board_inner(
        &self,
        mut params: Value,
        include_legacy_messages_array: bool,
    ) -> Result<Value, RpcError> {
        let caller = self.extract_caller_kind_from_params(&mut params)?;
        let params: BoardListParams = parse_params(params)?;
        let limit = params.limit;
        validate_id_slug("swarm_id", params.swarm_id.as_str())?;
        let swarm_arc = self.get_swarm(&params.swarm_id).await?;
        let target_project = self.swarm_owning_project(&params.swarm_id).await;
        let not_found_msg = format!("swarm '{}' not found", params.swarm_id);
        self.enforce_single_voice_and_project_boundary(
            &caller,
            target_project.as_ref(),
            false,
            if include_legacy_messages_array {
                "board.list"
            } else {
                "board.read"
            },
            Some(&not_found_msg),
        )
        .await?;
        let filter_thread = validate_optional_board_ref_id("thread_id", params.thread_id)?;
        let canonical_kind_filter = match params.canonical_kind.as_deref() {
            Some(raw) => Some(
                CanonicalBoardKind::from_str(raw)
                    .map_err(|msg| RpcError::new(RpcError::INVALID_PARAMS, msg))?,
            ),
            None => None,
        };

        let since_seq = params.since_seq.unwrap_or(0);
        let canonical = params.canonical.unwrap_or(false);
        let open_only = params.open_only.unwrap_or(false);
        let upcast = params.upcast.unwrap_or(false);
        let include_resolutions = params
            .include_resolutions
            .unwrap_or(!open_only || canonical_kind_filter == Some(CanonicalBoardKind::Resolve));

        let (payload, caller_cursor_update) = {
            let mut swarm = swarm_arc.lock().await;
            let last_seq = swarm.last_board_seq();
            let mut filtered_resolved: Vec<ResolvedBoardEntry> = swarm
                .resolved_board_entries(canonical)
                .into_iter()
                .filter(|resolved| {
                    let entry = &resolved.entry;
                    if entry.seq <= since_seq {
                        return false;
                    }
                    if !include_resolutions && entry.is_resolution_op() {
                        return false;
                    }
                    if open_only && (resolved.is_resolved || entry.is_resolution_op()) {
                        return false;
                    }
                    if let Some(ck_filter) = canonical_kind_filter
                        && canonical_board_kind(entry) != ck_filter
                    {
                        return false;
                    }
                    if let Some(kind_filter) = params.kind {
                        if entry.kind != kind_filter {
                            return false;
                        }
                        if entry.is_resolution_op() && params.include_resolutions != Some(true) {
                            return false;
                        }
                    }
                    if let Some(ref tid) = filter_thread {
                        let assigned = swarm.entry_thread_id(entry);
                        if assigned.as_deref() != Some(tid.as_str()) {
                            return false;
                        }
                    }
                    true
                })
                .map(|mut resolved| {
                    if upcast {
                        resolved.entry = upcast_board_entry(&resolved.entry);
                    }
                    resolved
                })
                .collect();

            let (truncated, dropped_last_seq) = if let Some(lim) = limit {
                if filtered_resolved.len() > lim {
                    let drop_count = filtered_resolved.len() - lim;
                    let last_dropped = filtered_resolved[drop_count - 1].entry.seq;
                    filtered_resolved.drain(..drop_count);
                    (true, Some(last_dropped))
                } else {
                    (false, None)
                }
            } else {
                (false, None)
            };

            let open_decisions_count = swarm.open_decisions().len();
            let payload = if include_legacy_messages_array {
                let filtered_entries: Vec<BoardEntry> =
                    filtered_resolved.iter().map(|r| r.entry.clone()).collect();
                json!({
                    "swarm_id": params.swarm_id,
                    "last_seq": last_seq,
                    "messages": filtered_entries,
                    "entries": filtered_resolved,
                    "open_decisions_count": open_decisions_count,
                })
            } else {
                json!({
                    "swarm_id": params.swarm_id,
                    "last_seq": last_seq,
                    "entries": filtered_resolved,
                    "open_decisions_count": open_decisions_count,
                })
            };

            // Enforce bounded `<= 4 MiB` response frame guard BEFORE mutating any member cursor
            // (`[Q-BOARD-TAIL-CAUSAL-FRAME]`, `PR-08`).
            let encoded_len = serde_json::to_vec(&payload)
                .map(|b| b.len())
                .unwrap_or(usize::MAX);
            if encoded_len > epsilon_proto::MAX_BOARD_READ_FRAME_BYTES {
                return Err(RpcError::new(
                    RpcError::INVALID_PARAMS,
                    format!(
                        "board.read response ({encoded_len} bytes) exceeded maximum frame budget ({} bytes); narrow query with 'since_seq', 'limit', or 'thread_id'",
                        epsilon_proto::MAX_BOARD_READ_FRAME_BYTES
                    ),
                ));
            }

            let is_unfiltered_tail = !include_legacy_messages_array
                && !open_only
                && canonical_kind_filter.is_none()
                && params.kind.is_none()
                && filter_thread.is_none();
            let caller_cursor_update = if is_unfiltered_tail {
                let caller_member = match &caller {
                    crate::state::CallerKind::Agent(identity)
                        if identity.swarm_id.as_ref() == Some(&params.swarm_id) =>
                    {
                        identity.member_name.as_deref().and_then(|member_name| {
                            swarm
                                .member(member_name)
                                .filter(|m| {
                                    m.session_id == identity.session_id
                                        && m.state != epsilon_proto::MemberState::Killed
                                        && m.host_peer.is_none()
                                })
                                .map(|_| (member_name.to_owned(), identity.session_id.clone()))
                        })
                    }
                    _ => None,
                };
                let contiguous_read_since = if limit == Some(0) || (canonical && truncated) {
                    None
                } else {
                    Some(dropped_last_seq.unwrap_or(since_seq))
                };
                if let Some((member_name, session_id)) = caller_member {
                    if let Some(effective_since_seq) = contiguous_read_since {
                        swarm
                            .advance_member_board_cursor(
                                &member_name,
                                &session_id,
                                effective_since_seq,
                                last_seq,
                            )
                            .await
                            .map_err(map_core_err)?;
                    }
                    let returned_seqs: std::collections::BTreeSet<u64> =
                        filtered_resolved.iter().map(|r| r.entry.seq).collect();
                    Some((session_id, contiguous_read_since, last_seq, returned_seqs))
                } else {
                    None
                }
            } else {
                None
            };
            (payload, caller_cursor_update)
        };

        if let Some((session_id, contiguous_read_since, last_seq, returned_seqs)) =
            caller_cursor_update
        {
            self.record_board_tail_read(
                &session_id,
                &params.swarm_id,
                contiguous_read_since,
                last_seq,
                &returned_seqs,
            )
            .await;
        }

        Ok(payload)
    }

    pub(crate) async fn rpc_board_resolve(
        self: &Arc<Self>,
        mut params: Value,
    ) -> Result<Value, RpcError> {
        let caller = self.extract_caller_kind_from_params(&mut params)?;
        let params: BoardResolveParams = parse_params(params)?;
        validate_id_slug("swarm_id", params.swarm_id.as_str())?;
        let _ = self.get_swarm(&params.swarm_id).await?;
        let target_project = self.swarm_owning_project(&params.swarm_id).await;
        let not_found_msg = format!("swarm '{}' not found", params.swarm_id);
        self.enforce_single_voice_and_project_boundary(
            &caller,
            target_project.as_ref(),
            true,
            "board.resolve",
            Some(&not_found_msg),
        )
        .await?;
        let (bound_from, bound_delegated_by) = self.authorize_and_bind_actor_and_delegation(
            &caller,
            &params.from,
            params.delegated_by.as_deref(),
            target_project.as_ref(),
            false,
        )?;
        let resolved_sender = self
            .resolve_and_authorize_board_sender(
                &params.swarm_id,
                &bound_from,
                params.from_swarm.as_ref(),
            )
            .await?;
        let delegated_by = epsilon_core::swarm::validate_delegated_by(
            &resolved_sender.effective_from,
            bound_delegated_by.as_deref(),
        )
        .map_err(map_core_err)?;
        let target_op_id = validate_board_ref_id("target_op_id", &params.target_op_id)?;
        let status = params.status.unwrap_or(BoardResolutionStatus::Resolved);

        let chosen_option = params
            .chosen_option
            .map(|s| s.trim().to_owned())
            .filter(|s| !s.is_empty());
        let rationale = params
            .rationale
            .map(|s| s.trim().to_owned())
            .filter(|s| !s.is_empty());
        let body = params
            .body
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| {
                build_default_resolve_body(
                    &target_op_id,
                    status,
                    chosen_option.as_deref(),
                    rationale.as_deref(),
                )
            });

        let swarm_arc = self.get_swarm(&params.swarm_id).await?;
        let bus_kp = self.load_or_generate_bus_identity_key().await?;
        let author_peer = bus_kp.peer_id();

        let (resolve_entry, wake_ups, member_meta, wakeup_guards) = {
            let mut swarm = swarm_arc.lock().await;
            let Some(target) = swarm.board_entry_by_op_id(&target_op_id) else {
                return Err(RpcError::new(
                    error_codes::NOT_FOUND,
                    format!(
                        "board entry with op_id '{target_op_id}' not found on swarm '{}'",
                        params.swarm_id
                    ),
                ));
            };
            if target.is_resolution_op() {
                return Err(RpcError::new(
                    RpcError::INVALID_PARAMS,
                    format!("cannot resolve causal resolution op '{target_op_id}'"),
                ));
            }
            let now_ms = self.clock().now_ms();
            let target_is_approval = matches!(
                target.payload.as_ref(),
                Some(BoardPayload::Card(c)) if matches!(c.kind, CardKind::Approval { .. })
            ) || swarm
                .project_card(&target_op_id, now_ms)
                .is_some_and(|c| matches!(c.kind, CardKind::Approval { .. }));
            if target_is_approval
                && (delegated_by.is_some() || matches!(caller, crate::state::CallerKind::Agent(_)))
            {
                return Err(RpcError::new(
                    error_codes::INVALID_STATE,
                    "CardKind::Approval cannot be resolved by an agent or delegated caller ([D4], [D68]/[D70])",
                ));
            }

            let guard = DaemonState::enter_cross_swarm_actor_guard(&mut swarm, &resolved_sender)?;
            let resolution = BoardResolution {
                status,
                chosen_option,
                rationale,
                resolved_by: Some(resolved_sender.effective_from.clone()),
                resolved_at_ms: None,
                resolver_op_id: None,
            };
            let (entry, _env, wakes) = guard
                .swarm
                .resolve_board_entry_delegated_signed(
                    &resolved_sender.effective_from,
                    &target_op_id,
                    resolution,
                    body,
                    delegated_by,
                    author_peer,
                    &bus_kp,
                    &Ed25519Verifier,
                )
                .await
                .map_err(|err| {
                    DaemonState::map_board_sender_core_err(
                        err,
                        &params.swarm_id,
                        &resolved_sender.effective_from,
                    )
                })?;

            let mut meta = BTreeMap::new();
            let mut guards = Vec::with_capacity(wakes.len());
            for w in &wakes {
                guards.push(self.begin_session_wakeup(&w.session_id));
                if let Some(m) = guard.swarm.member(&w.member) {
                    meta.insert(
                        w.member.clone(),
                        (
                            m.workspace_path.clone(),
                            guard.swarm.member_session_path(&w.member),
                        ),
                    );
                }
            }
            (entry, wakes, meta, guards)
        };

        self.deliver_board_wakeups(
            &params.swarm_id,
            &resolved_sender.effective_from,
            resolve_entry.seq,
            &wake_ups,
            &member_meta,
            wakeup_guards,
        )
        .await
        .map_err(map_core_err)?;

        self.flush_swarm_events(&params.swarm_id).await;
        self.notify_swarm_activity(&params.swarm_id).await;
        self.sync_swarm_stall_status(&params.swarm_id).await;

        let resolution = resolve_entry.resolution.clone();
        Ok(json!({
            "entry": resolve_entry,
            "target_op_id": target_op_id,
            "resolution": resolution,
            "wake_ups": wake_ups,
        }))
    }

    pub(crate) async fn rpc_board_threads(&self, mut params: Value) -> Result<Value, RpcError> {
        let caller = self.extract_caller_kind_from_params(&mut params)?;
        let params: BoardThreadsParams = parse_params(params)?;
        validate_id_slug("swarm_id", params.swarm_id.as_str())?;
        let swarm_arc = self.get_swarm(&params.swarm_id).await?;
        let target_project = self.swarm_owning_project(&params.swarm_id).await;
        let not_found_msg = format!("swarm '{}' not found", params.swarm_id);
        self.enforce_single_voice_and_project_boundary(
            &caller,
            target_project.as_ref(),
            false,
            "board.threads",
            Some(&not_found_msg),
        )
        .await?;
        let swarm = swarm_arc.lock().await;
        let threads = swarm.list_threads(params.open_only.unwrap_or(false));
        Ok(json!({
            "swarm_id": params.swarm_id,
            "threads": threads,
        }))
    }
}
