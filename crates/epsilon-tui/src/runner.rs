//! Interactive `crossterm` + `ratatui` terminal runner with panic-safe RAII
//! terminal cleanup and async `tokio::select!` RPC event loop (ADR 0005, ADR 0010).

use std::io::{self, Stdout};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread::JoinHandle;
use std::time::Duration;

use crossterm::event::{self, Event};
use crossterm::execute;
use crossterm::terminal::{
    EnterAlternateScreen, LeaveAlternateScreen, disable_raw_mode, enable_raw_mode,
};
use epsilon_proto::{
    AgentRecord, AgentTreeNode, ApprovalRecord, ApprovalStatus, BoardMessage, BoardThreadSummary,
    Card, EventScope, InboxItem, InboxProjectionSnapshot, MeshGatewaySnapshot, ModelConfig,
    ProjectRecord, ProjectSlug, ResolvedBoardEntry, ServerFrame, SessionEntry, SessionId,
    SwarmRoster, UserAgentRecord,
};
use ratatui::Terminal;
use ratatui::backend::{Backend, CrosstermBackend};
use serde_json::{Value, json};
use thiserror::Error;
use tokio::sync::mpsc;
use tracing::{debug, warn};

use crate::render::render;
use crate::state::{
    AppState, DiscoveredModel, RemoteInboxNodeStatus, SessionSnapshot, SessionSummary,
    SwarmSnapshot, TuiAction, project_legacy_inbox_snapshot,
};
use crate::transport::{ConnectionStatus, TransportError, TransportEvent, TuiTransport};

/// Errors produced while setting up or rendering the terminal.
#[derive(Debug, Error)]
pub enum RunnerError {
    #[error("terminal I/O error: {0}")]
    Io(#[from] io::Error),
}

/// Panic-safe RAII guard that enters raw mode + alternate screen and restores the
/// terminal unconditionally on normal exit, error return, or stack unwind.
pub struct TerminalGuard {
    terminal: Terminal<CrosstermBackend<Stdout>>,
    restored: bool,
}

impl TerminalGuard {
    /// Enter raw mode and the alternate screen buffer.
    pub fn enter() -> Result<Self, RunnerError> {
        enable_raw_mode()?;
        let mut stdout = io::stdout();
        if let Err(err) = execute!(stdout, EnterAlternateScreen) {
            let _ = disable_raw_mode();
            return Err(RunnerError::Io(err));
        }
        let backend = CrosstermBackend::new(stdout);
        let terminal = match Terminal::new(backend) {
            Ok(term) => term,
            Err(err) => {
                let mut out = io::stdout();
                let _ = execute!(out, LeaveAlternateScreen);
                let _ = disable_raw_mode();
                return Err(RunnerError::Io(err));
            }
        };
        Ok(Self {
            terminal,
            restored: false,
        })
    }

    pub fn terminal_mut(&mut self) -> &mut Terminal<CrosstermBackend<Stdout>> {
        &mut self.terminal
    }

    /// Explicitly restore the terminal to normal mode. Safe to call multiple times.
    pub fn restore(&mut self) {
        if self.restored {
            return;
        }
        self.restored = true;
        let _ = disable_raw_mode();
        let _ = execute!(self.terminal.backend_mut(), LeaveAlternateScreen);
        let _ = self.terminal.show_cursor();
    }
}

impl Drop for TerminalGuard {
    fn drop(&mut self) {
        self.restore();
    }
}

/// RAII guard that signals the blocking `crossterm` stdin reader thread to exit and joins it
/// unconditionally on normal exit, error return, future cancellation, or stack unwind.
///
/// Declare after [`TerminalGuard`] so reverse-declaration drop order terminates the reader thread
/// before raw mode and the alternate screen are restored.
pub struct InputThreadGuard {
    shutdown: Arc<AtomicBool>,
    handle: Option<JoinHandle<()>>,
}

impl InputThreadGuard {
    /// Wrap an already-spawned input thread and its shared shutdown flag.
    pub fn new(shutdown: Arc<AtomicBool>, handle: JoinHandle<()>) -> Self {
        Self {
            shutdown,
            handle: Some(handle),
        }
    }

    /// Spawn the blocking `crossterm` stdin reader thread, propagating spawn failures via [`RunnerError::Io`].
    pub fn spawn(input_tx: mpsc::UnboundedSender<Event>) -> Result<Self, RunnerError> {
        let shutdown = Arc::new(AtomicBool::new(false));
        let reader_shutdown = Arc::clone(&shutdown);
        let handle = std::thread::Builder::new()
            .name("epsilon-tui-input".to_owned())
            .spawn(move || {
                while !reader_shutdown.load(Ordering::Acquire) {
                    match event::poll(Duration::from_millis(25)) {
                        Ok(true) => match event::read() {
                            Ok(ev) => {
                                if input_tx.send(ev).is_err() {
                                    break;
                                }
                            }
                            Err(err) => {
                                warn!(error = %err, "crossterm read error");
                                break;
                            }
                        },
                        Ok(false) => {}
                        Err(err) => {
                            warn!(error = %err, "crossterm poll error");
                            break;
                        }
                    }
                }
            })?;
        Ok(Self::new(shutdown, handle))
    }

    /// Explicitly signal shutdown and join the input thread. Safe to call multiple times.
    pub fn stop(&mut self) {
        self.shutdown.store(true, Ordering::Release);
        if let Some(handle) = self.handle.take() {
            let _ = handle.join();
        }
    }
}

impl Drop for InputThreadGuard {
    fn drop(&mut self) {
        self.stop();
    }
}

/// Launch the interactive TUI on the real terminal, driving `initial_state` over `transport`.
///
/// Restores raw mode and leaves the alternate screen cleanly on normal exit, error, cancellation,
/// or panic, always joining the stdin reader thread before restoring terminal state.
pub async fn run_tui<T: TuiTransport>(
    transport: T,
    initial_state: AppState,
) -> Result<AppState, RunnerError> {
    let mut terminal_guard = TerminalGuard::enter()?;
    let (input_tx, input_rx) = mpsc::unbounded_channel();
    let mut input_guard = InputThreadGuard::spawn(input_tx)?;

    let result = run_tui_loop(
        terminal_guard.terminal_mut(),
        transport,
        initial_state,
        input_rx,
    )
    .await;

    input_guard.stop();
    terminal_guard.restore();

    result
}

/// Backend-agnostic async event loop testable deterministically with `TestBackend`
/// and [`crate::transport::ChannelTransport`].
pub async fn run_tui_loop<B, T>(
    terminal: &mut Terminal<B>,
    mut transport: T,
    mut state: AppState,
    mut input_rx: mpsc::UnboundedReceiver<Event>,
) -> Result<AppState, RunnerError>
where
    B: Backend,
    T: TuiTransport,
{
    state.set_connection_status(transport.status());
    terminal.draw(|frame| render(frame, &state))?;

    let mut transport_closed = false;
    let (detached_tx, mut detached_rx) = mpsc::unbounded_channel::<DetachedRpcResult>();
    let mut detached_gens = DetachedRequestGens::default();

    loop {
        if transport_closed {
            let Some(ev) = input_rx.recv().await else {
                break;
            };
            if handle_terminal_event(&transport, &mut state, ev, &detached_tx, &mut detached_gens)
                .await
            {
                break;
            }
            terminal.draw(|frame| render(frame, &state))?;
            continue;
        }

        tokio::select! {
            maybe_input = input_rx.recv() => {
                let Some(ev) = maybe_input else {
                    break;
                };
                if handle_terminal_event(
                    &transport,
                    &mut state,
                    ev,
                    &detached_tx,
                    &mut detached_gens,
                )
                .await
                {
                    break;
                }
            }
            Some(detached) = detached_rx.recv() => {
                apply_detached_rpc_result(&transport, &mut state, &detached_gens, detached).await;
            }
            maybe_transport = transport.next_event() => {
                match maybe_transport {
                    Some(TransportEvent::Frame(ServerFrame::Event(env))) => {
                        state.apply_event(*env);
                    }
                    Some(TransportEvent::Frame(ServerFrame::Response(_))) => {
                        // RPC responses are correlated inside `transport.call(...)`.
                    }
                    Some(TransportEvent::Status(next_status)) => {
                        let was_disconnected = !state.connection_status.is_connected();
                        let now_connected = next_status.is_connected();
                        state.set_connection_status(next_status);
                        if was_disconnected && now_connected {
                            resubscribe_after_reconnect(&transport, &mut state).await;
                        }
                    }
                    None => {
                        transport_closed = true;
                        if state.connection_status.is_connected() {
                            let target = state.target().clone();
                            state.set_connection_status(ConnectionStatus::disconnected(
                                target,
                                Some("transport closed".to_owned()),
                            ));
                        }
                    }
                }
            }
        }

        terminal.draw(|frame| render(frame, &state))?;
    }

    Ok(state)
}

enum DetachedRpcResult {
    ModelsList {
        req_gen: u64,
        res: Result<Value, TransportError>,
    },
    ProjectsList {
        req_gen: u64,
        res: Result<Value, TransportError>,
    },
    ProjectGet {
        req_gen: u64,
        slug: ProjectSlug,
        res: Result<Value, TransportError>,
    },
    UserAgentStatus {
        req_gen: u64,
        open: bool,
        res: Result<Value, TransportError>,
    },
}

#[derive(Default)]
struct DetachedRequestGens {
    models: u64,
    projects_list: u64,
    project_get: u64,
    user_agent: u64,
}

async fn apply_detached_rpc_result<T: TuiTransport>(
    transport: &T,
    state: &mut AppState,
    gens: &DetachedRequestGens,
    detached: DetachedRpcResult,
) {
    match detached {
        DetachedRpcResult::ModelsList { req_gen, res } => {
            if req_gen == gens.models {
                apply_models_list_result(state, res);
            }
        }
        DetachedRpcResult::ProjectsList { req_gen, res } => {
            if req_gen == gens.projects_list {
                apply_projects_list_result(state, res);
            }
        }
        DetachedRpcResult::ProjectGet { req_gen, slug, res } => {
            if req_gen == gens.project_get {
                apply_project_get_result(state, slug.as_str(), res);
            }
        }
        DetachedRpcResult::UserAgentStatus { req_gen, open, res } => {
            if req_gen == gens.user_agent
                && let Some(session_id) = apply_user_agent_status_result(state, res, open)
            {
                let _ = dispatch_action(transport, state, TuiAction::SwitchSession { session_id })
                    .await;
            }
        }
    }
}

async fn handle_terminal_event<T: TuiTransport>(
    transport: &T,
    state: &mut AppState,
    ev: Event,
    detached_tx: &mpsc::UnboundedSender<DetachedRpcResult>,
    detached_gens: &mut DetachedRequestGens,
) -> bool {
    match ev {
        Event::Key(key) => {
            let actions = state.handle_key(key);
            for action in actions {
                match action {
                    TuiAction::ListModels => {
                        if let Some(fut) = transport.call_detached("models.list", json!({})) {
                            detached_gens.models = detached_gens.models.saturating_add(1);
                            let req_gen = detached_gens.models;
                            let tx = detached_tx.clone();
                            tokio::spawn(async move {
                                let res = fut.await;
                                let _ = tx.send(DetachedRpcResult::ModelsList { req_gen, res });
                            });
                            continue;
                        }
                    }
                    TuiAction::ListProjects => {
                        if let Some(fut) = transport.call_detached("project.list", json!({})) {
                            detached_gens.projects_list =
                                detached_gens.projects_list.saturating_add(1);
                            let req_gen = detached_gens.projects_list;
                            let tx = detached_tx.clone();
                            tokio::spawn(async move {
                                let res = fut.await;
                                let _ = tx.send(DetachedRpcResult::ProjectsList { req_gen, res });
                            });
                            continue;
                        }
                    }
                    TuiAction::GetProject { ref slug } => {
                        if let Some(fut) =
                            transport.call_detached("project.get", json!({ "slug": slug }))
                        {
                            detached_gens.project_get = detached_gens.project_get.saturating_add(1);
                            let req_gen = detached_gens.project_get;
                            let slug = slug.clone();
                            let tx = detached_tx.clone();
                            tokio::spawn(async move {
                                let res = fut.await;
                                let _ =
                                    tx.send(DetachedRpcResult::ProjectGet { req_gen, slug, res });
                            });
                            continue;
                        }
                    }
                    TuiAction::UserAgentStatus { open } => {
                        if let Some(fut) = transport.call_detached("user_agent.status", json!({})) {
                            detached_gens.user_agent = detached_gens.user_agent.saturating_add(1);
                            let req_gen = detached_gens.user_agent;
                            let tx = detached_tx.clone();
                            tokio::spawn(async move {
                                let res = fut.await;
                                let _ = tx.send(DetachedRpcResult::UserAgentStatus {
                                    req_gen,
                                    open,
                                    res,
                                });
                            });
                            continue;
                        }
                    }
                    _ => {}
                }
                if dispatch_action(transport, state, action).await {
                    return true;
                }
            }
            false
        }
        Event::Resize(_, _) => false,
        _ => false,
    }
}

/// Dispatch one typed [`TuiAction`] over [`TuiTransport`] using the proposed JSON-RPC methods
/// (ADR 0005, ADR 0010). Returns `true` if the TUI should quit.
pub async fn dispatch_action<T: TuiTransport>(
    transport: &T,
    state: &mut AppState,
    action: TuiAction,
) -> bool {
    match action {
        TuiAction::Quit => return true,
        TuiAction::SendPrompt {
            session_id,
            mode,
            text,
        } => {
            let params = json!({
                "session_id": session_id,
                "mode": mode,
                "text": text,
            });
            if let Err(err) = transport.call("session.prompt", params).await {
                state.set_status_message(format!("session.prompt failed: {err}"));
            }
        }
        TuiAction::Cancel { session_id } => {
            let params = json!({ "session_id": session_id });
            if let Err(err) = transport.call("session.cancel", params).await {
                state.set_status_message(format!("session.cancel failed: {err}"));
            }
        }
        TuiAction::SwitchBranch {
            session_id,
            target_entry_id,
        } => {
            let params = json!({
                "session_id": session_id,
                "target_entry_id": target_entry_id,
            });
            match transport.call("session.switch_branch", params).await {
                Ok(val) => {
                    if let Ok(snap) = serde_json::from_value::<SessionSnapshot>(val) {
                        state.apply_session_snapshot(snap);
                    }
                }
                Err(err) => {
                    state.set_status_message(format!("session.switch_branch failed: {err}"));
                }
            }
        }
        TuiAction::Compact { session_id, focus } => {
            let params = json!({
                "session_id": session_id,
                "focus": focus,
            });
            if let Err(err) = transport.call("session.compact", params).await {
                state.set_status_message(format!("session.compact failed: {err}"));
            }
        }
        TuiAction::SetModel { session_id, model } => {
            let params = json!({
                "session_id": session_id,
                "model": model,
            });
            match transport.call("session.set_model", params).await {
                Ok(val) => {
                    if let Ok(snap) = serde_json::from_value::<SessionSnapshot>(val.clone()) {
                        state.apply_session_snapshot(snap);
                    } else if let Some(model_val) = val.get("model").cloned()
                        && let Ok(updated) = serde_json::from_value::<ModelConfig>(model_val)
                    {
                        state.model_config = updated;
                    }
                }
                Err(err) => {
                    state.set_status_message(format!("session.set_model failed: {err}"));
                }
            }
        }
        TuiAction::ListModels => {
            let res = transport.call("models.list", json!({})).await;
            apply_models_list_result(state, res);
        }
        TuiAction::ListProjects => {
            let res = transport.call("project.list", json!({})).await;
            apply_projects_list_result(state, res);
        }
        TuiAction::GetProject { slug } => {
            let res = transport.call("project.get", json!({ "slug": slug })).await;
            apply_project_get_result(state, slug.as_str(), res);
        }
        TuiAction::UserAgentStatus { open } => {
            let res = transport.call("user_agent.status", json!({})).await;
            if let Some(session_id) = apply_user_agent_status_result(state, res, open) {
                switch_to_session(transport, state, session_id).await;
            }
        }
        TuiAction::SwitchSession { session_id } => {
            switch_to_session(transport, state, session_id).await;
        }
        TuiAction::OpenTree { session_id } => {
            let params = json!({ "session_id": session_id });
            match transport.call("session.tree", params).await {
                Ok(val) => apply_tree_response(state, val),
                Err(err) => {
                    debug!(error = %err, "session.tree RPC failed; displaying cached tree");
                    state.set_status_message(format!("session.tree failed: {err}"));
                }
            }
        }
        TuiAction::OpenSwarm { swarm_id } => {
            let params = json!({ "swarm_id": swarm_id });
            match transport.call("swarm.status", params).await {
                Ok(val) => apply_swarm_status_response(state, val),
                Err(err) => {
                    debug!(error = %err, "swarm.status RPC failed; displaying cached swarm");
                    state.set_status_message(format!("swarm.status failed: {err}"));
                }
            }
            if let Some(active_swarm_id) = state.active_swarm_id() {
                let tail_params = json!({ "swarm_id": active_swarm_id });
                if let Ok(val) = transport.call("board.tail", tail_params).await {
                    apply_board_tail_response(state, val);
                }
                if let Ok(val) = transport.board_threads(&active_swarm_id, false).await
                    && let Some(threads) = val
                        .get("threads")
                        .cloned()
                        .and_then(|v| serde_json::from_value::<Vec<BoardThreadSummary>>(v).ok())
                {
                    state.swarm_overlay.set_threads(threads);
                }
                if let Ok(val) = transport
                    .card_list(json!({ "swarm_id": active_swarm_id }))
                    .await
                    && let Some(cards) = val
                        .get("cards")
                        .cloned()
                        .and_then(|v| serde_json::from_value::<Vec<Card>>(v).ok())
                {
                    state.swarm_overlay.cards = cards.clone();
                    state.cards = cards;
                }
                let scope = EventScope::Swarm(active_swarm_id);
                let after_seq = state.last_seq(&scope);
                let _ = transport
                    .call(
                        "events.subscribe",
                        json!({ "scope": scope, "after_seq": after_seq }),
                    )
                    .await;
            }
        }
        TuiAction::OpenSessions => match transport.call("session.list", json!({})).await {
            Ok(val) => apply_sessions_list_response(state, val),
            Err(err) => {
                state.set_status_message(format!("session.list failed: {err}"));
            }
        },
        TuiAction::PostBoard { swarm_id, body } => {
            let params = json!({
                "swarm_id": swarm_id,
                "body": body,
            });
            if let Err(err) = transport.call("board.post", params).await {
                state.set_status_message(format!("board.post failed: {err}"));
            }
        }
        TuiAction::RefreshGateway { refresh_remote } => {
            match transport.mesh_gateway_snapshot(refresh_remote).await {
                Ok(val) => match serde_json::from_value::<MeshGatewaySnapshot>(val) {
                    Ok(snap) => {
                        let node_count = snap.nodes.len();
                        let pending = snap.pending_approvals_count;
                        state.apply_gateway_snapshot(snap);
                        state.set_status_message(format!(
                            "Mesh synced: {node_count} node(s), {pending} pending approval(s)"
                        ));
                    }
                    Err(err) => {
                        state.set_status_message(format!(
                            "mesh.gateway.snapshot returned malformed payload: {err}"
                        ));
                    }
                },
                Err(err) => {
                    state.set_status_message(format!("mesh.gateway.snapshot failed: {err}"));
                }
            }
        }
        TuiAction::ListInbox => match transport.inbox_list(false).await {
            Ok(val) => apply_inbox_list_response(state, val),
            Err(err) => {
                state.set_status_message(format!("inbox.list failed: {err}"));
            }
        },
        TuiAction::ApproveInbox {
            approval_id,
            for_swarm,
            peer_id,
        } => match transport
            .inbox_approve(&approval_id, for_swarm, peer_id.as_ref())
            .await
        {
            Ok(val) => {
                if let Some(rec) = val
                    .get("approval")
                    .and_then(|v| serde_json::from_value::<ApprovalRecord>(v.clone()).ok())
                {
                    let status = rec.status;
                    state.apply_inbox_decision(rec);
                    state.set_status_message(format!("Approval '{approval_id}' -> {status}"));
                } else {
                    state.set_status_message(format!("Approved '{approval_id}'"));
                }
            }
            Err(err) => {
                state.set_status_message(format!("inbox.approve failed: {err}"));
            }
        },
        TuiAction::DenyInbox {
            approval_id,
            reason,
            peer_id,
        } => match transport
            .inbox_deny(&approval_id, reason.as_deref(), peer_id.as_ref())
            .await
        {
            Ok(val) => {
                if let Some(rec) = val
                    .get("approval")
                    .and_then(|v| serde_json::from_value::<ApprovalRecord>(v.clone()).ok())
                {
                    let status = rec.status;
                    state.apply_inbox_decision(rec);
                    state.set_status_message(format!("Approval '{approval_id}' -> {status}"));
                } else {
                    state.set_status_message(format!("Denied '{approval_id}'"));
                }
            }
            Err(err) => {
                state.set_status_message(format!("inbox.deny failed: {err}"));
            }
        },
        TuiAction::PromoteSession {
            session_id,
            swarm_id,
            project,
        } => {
            let Some(sid) = session_id else {
                state.set_status_message("No active solo session to promote.");
                return false;
            };
            match transport
                .session_promote(&sid, &swarm_id, None, project.as_ref())
                .await
            {
                Ok(val) => {
                    if let Some(roster) = val
                        .get("roster")
                        .and_then(|v| serde_json::from_value::<SwarmRoster>(v.clone()).ok())
                    {
                        state.set_swarm_roster(roster);
                    }
                    let coord_sid = val
                        .get("coordinator_session_id")
                        .and_then(Value::as_str)
                        .map(SessionId::from);
                    if let Some(coord) = coord_sid {
                        switch_to_session(transport, state, coord).await;
                    }
                    state.set_status_message(format!(
                        "Promoted session '{sid}' into swarm '{swarm_id}'"
                    ));
                }
                Err(err) => {
                    state.set_status_message(format!("session.promote failed: {err}"));
                }
            }
        }
        TuiAction::ListAgents {
            kind,
            swarm_id,
            project,
        } => {
            let mut params = serde_json::Map::new();
            if let Some(k) = kind {
                params.insert("kind".to_owned(), Value::String(k));
            }
            if let Some(sw) = swarm_id {
                params.insert("swarm_id".to_owned(), json!(sw));
            }
            if let Some(p) = project {
                params.insert("project".to_owned(), Value::String(p.as_str().to_owned()));
            }
            match transport.agent_list(Value::Object(params)).await {
                Ok(val) => {
                    let agents: Vec<AgentRecord> = val
                        .get("agents")
                        .cloned()
                        .and_then(|v| serde_json::from_value(v).ok())
                        .unwrap_or_default();
                    state.apply_agents_list(agents);
                }
                Err(err) => {
                    state.set_status_message(format!("agent.list failed: {err}"));
                }
            }
        }
        TuiAction::GetAgent { agent_id } => match transport.agent_get(&agent_id).await {
            Ok(val) => {
                if let Some(agent) = val
                    .get("agent")
                    .cloned()
                    .and_then(|v| serde_json::from_value::<AgentRecord>(v).ok())
                    .or_else(|| serde_json::from_value::<AgentRecord>(val).ok())
                {
                    state.apply_agent_record(agent, "Agent");
                } else {
                    state.set_status_message("agent.get returned malformed payload");
                }
            }
            Err(err) => {
                state.set_status_message(format!("agent.get failed: {err}"));
            }
        },
        TuiAction::AgentTree { swarm_id } => match transport.agent_tree(swarm_id.as_ref()).await {
            Ok(val) => {
                let roots: Vec<AgentTreeNode> = val
                    .get("roots")
                    .cloned()
                    .and_then(|v| serde_json::from_value(v).ok())
                    .unwrap_or_default();
                state.apply_agent_tree(roots);
            }
            Err(err) => {
                state.set_status_message(format!("agent.tree failed: {err}"));
            }
        },
        TuiAction::SpawnAgent {
            name,
            kind,
            swarm_id,
            project,
            workspace_mode,
            skills,
            model,
            pin,
            brief,
            persistent,
        } => {
            let mut params = json!({
                "kind": kind,
                "workspace_mode": workspace_mode,
            });
            if let Some(obj) = params.as_object_mut() {
                if let Some(n) = name {
                    obj.insert("name".to_owned(), Value::String(n));
                }
                if let Some(sw) = swarm_id {
                    obj.insert("swarm_id".to_owned(), json!(sw));
                }
                if let Some(p) = project {
                    obj.insert("project".to_owned(), Value::String(p.as_str().to_owned()));
                }
                if !skills.is_empty() {
                    obj.insert("skills".to_owned(), json!(skills));
                }
                if let Some(m) = model {
                    obj.insert("model".to_owned(), Value::String(m));
                }
                if let Some(node) = pin {
                    obj.insert("pinned_node".to_owned(), Value::String(node));
                }
                if let Some(b) = brief {
                    obj.insert("brief".to_owned(), Value::String(b));
                }
                if persistent {
                    obj.insert("persistent_mode".to_owned(), json!(true));
                }
            }
            match transport.agent_spawn(params).await {
                Ok(val) => {
                    if let Some(agent) = val
                        .get("agent")
                        .cloned()
                        .and_then(|v| serde_json::from_value::<AgentRecord>(v).ok())
                    {
                        state.apply_agent_record(agent, "Spawned agent");
                    } else {
                        state.set_status_message("Spawned agent");
                    }
                }
                Err(err) => {
                    state.set_status_message(format!("agent.spawn failed: {err}"));
                }
            }
        }
        TuiAction::ListCards {
            swarm_id,
            open_only,
        } => {
            let mut params = serde_json::Map::new();
            if let Some(sw) = swarm_id {
                params.insert("swarm_id".to_owned(), json!(sw));
            }
            if open_only {
                params.insert("open_only".to_owned(), json!(true));
            }
            match transport.card_list(Value::Object(params)).await {
                Ok(val) => {
                    let cards: Vec<Card> = val
                        .get("cards")
                        .cloned()
                        .and_then(|v| serde_json::from_value(v).ok())
                        .unwrap_or_default();
                    state.apply_cards_list(cards);
                }
                Err(err) => {
                    state.set_status_message(format!("card.list failed: {err}"));
                }
            }
        }
        TuiAction::ShowCard { card_id, swarm_id } => {
            match transport.card_show(&card_id, swarm_id.as_ref()).await {
                Ok(val) => {
                    if let Some(card) = val
                        .get("card")
                        .cloned()
                        .and_then(|v| serde_json::from_value::<Card>(v).ok())
                    {
                        state.apply_card_detail(card);
                    } else {
                        state.set_status_message("card.show returned malformed payload");
                    }
                }
                Err(err) => {
                    state.set_status_message(format!("card.show failed: {err}"));
                }
            }
        }
        TuiAction::AskCard {
            swarm_id,
            prompt,
            choices,
            to,
        } => {
            let mut params = json!({
                "swarm_id": swarm_id,
                "from": "user",
                "prompt": prompt,
                "choices": choices,
            });
            if !to.is_empty()
                && let Some(obj) = params.as_object_mut()
            {
                obj.insert("to".to_owned(), json!(to));
            }
            match transport.card_ask(params).await {
                Ok(val) => {
                    let cid = val.get("card_id").and_then(Value::as_str).unwrap_or("");
                    state.set_status_message(format!("Card '{cid}' posted"));
                }
                Err(err) => {
                    state.set_status_message(format!("card.ask failed: {err}"));
                }
            }
        }
        TuiAction::RespondCard {
            card_id,
            swarm_id,
            text,
            selected_choices,
            action,
        } => {
            let mut params = json!({
                "swarm_id": swarm_id,
                "card_id": card_id,
                "from": "user",
                "selected_choices": selected_choices,
            });
            if let Some(obj) = params.as_object_mut() {
                if let Some(t) = text {
                    obj.insert("text".to_owned(), Value::String(t));
                }
                if let Some(act) = action {
                    obj.insert("action".to_owned(), Value::String(act));
                }
            }
            match transport.card_respond(params).await {
                Ok(_) => {
                    state.set_status_message(format!("Responded to card '{card_id}'"));
                }
                Err(err) => {
                    state.set_status_message(format!("card.respond failed: {err}"));
                }
            }
        }
        TuiAction::RespondInbox {
            card_id,
            swarm_id,
            peer_id,
            selected_choice,
            answer,
            action,
            body,
            from,
            delegated_by,
        } => {
            let mut params = json!({ "card_id": card_id });
            if let Some(obj) = params.as_object_mut() {
                if let Some(sw) = swarm_id {
                    obj.insert("swarm_id".to_owned(), json!(sw));
                }
                if let Some(peer) = peer_id {
                    obj.insert(
                        "peer_id".to_owned(),
                        Value::String(peer.as_str().to_owned()),
                    );
                }
                if let Some(choice) = selected_choice {
                    obj.insert("selected_choice".to_owned(), Value::String(choice));
                }
                if let Some(ans) = answer {
                    obj.insert("answer".to_owned(), Value::String(ans));
                }
                if let Some(act) = action {
                    obj.insert("action".to_owned(), Value::String(act));
                }
                if let Some(b) = body {
                    obj.insert("body".to_owned(), Value::String(b));
                }
                if let Some(f) = from {
                    obj.insert("from".to_owned(), Value::String(f));
                }
                if let Some(d) = delegated_by {
                    obj.insert("delegated_by".to_owned(), Value::String(d));
                }
            }
            match transport.inbox_respond(params).await {
                Ok(_) => {
                    state.set_status_message(format!("Responded to inbox card '{card_id}'"));
                }
                Err(err) => {
                    state.set_status_message(format!("inbox.respond failed: {err}"));
                }
            }
        }
        TuiAction::TriageInbox {
            card_id,
            snoozed_until_ms,
            wake_on_activity,
            peer_id,
        } => {
            match transport
                .inbox_triage(
                    &card_id,
                    snoozed_until_ms,
                    wake_on_activity,
                    peer_id.as_ref(),
                )
                .await
            {
                Ok(_) => {
                    if let Some(ts) = snoozed_until_ms {
                        state.set_status_message(format!("Snoozed card '{card_id}' until {ts}"));
                    } else {
                        state.set_status_message(format!("Unsnoozed card '{card_id}'"));
                    }
                }
                Err(err) => {
                    state.set_status_message(format!("inbox.triage failed: {err}"));
                }
            }
        }
        TuiAction::ListBoardThreads {
            swarm_id,
            open_only,
        } => match transport.board_threads(&swarm_id, open_only).await {
            Ok(val) => {
                let threads: Vec<BoardThreadSummary> = val
                    .get("threads")
                    .cloned()
                    .and_then(|v| serde_json::from_value(v).ok())
                    .unwrap_or_default();
                state.apply_board_threads(threads);
            }
            Err(err) => {
                state.set_status_message(format!("board.threads failed: {err}"));
            }
        },
        TuiAction::ListBoardEntries {
            swarm_id,
            thread_id,
            open_only,
        } => match transport
            .board_list(&swarm_id, thread_id.as_deref(), open_only)
            .await
        {
            Ok(val) => {
                let entries: Vec<ResolvedBoardEntry> = val
                    .get("entries")
                    .cloned()
                    .and_then(|v| serde_json::from_value(v).ok())
                    .unwrap_or_default();
                state.apply_board_entries(entries, thread_id);
            }
            Err(err) => {
                state.set_status_message(format!("board.list failed: {err}"));
            }
        },
    }
    false
}

async fn resubscribe_after_reconnect<T: TuiTransport>(transport: &T, state: &mut AppState) {
    if let Some(session_id) = state.active_session_id.clone() {
        let scope = EventScope::Session(session_id);
        let after_seq = state.last_seq(&scope);
        if let Err(err) = transport
            .call(
                "events.subscribe",
                json!({ "scope": scope, "after_seq": after_seq }),
            )
            .await
        {
            state.set_status_message(format!("reconnect subscribe failed: {err}"));
        }
    }
    if let Some(swarm_id) = state.active_swarm_id() {
        let scope = EventScope::Swarm(swarm_id);
        let after_seq = state.last_seq(&scope);
        let _ = transport
            .call(
                "events.subscribe",
                json!({ "scope": scope, "after_seq": after_seq }),
            )
            .await;
    }
}

fn apply_tree_response(state: &mut AppState, val: Value) {
    let entries: Option<Vec<SessionEntry>> =
        serde_json::from_value(val.clone()).ok().or_else(|| {
            val.get("entries")
                .cloned()
                .and_then(|v| serde_json::from_value(v).ok())
        });
    if let Some(entries) = entries {
        state.tree_entries = entries;
        let head = state.session_meta.as_ref().and_then(|m| m.head_id.as_ref());
        state.tree_overlay.rebuild(&state.tree_entries, head);
    }
}

fn apply_swarm_status_response(state: &mut AppState, val: Value) {
    if let Ok(snap) = serde_json::from_value::<SwarmSnapshot>(val.clone()) {
        state.apply_swarm_snapshot(snap);
        return;
    }
    if let Ok(roster) = serde_json::from_value::<SwarmRoster>(val.clone()) {
        state.set_swarm_roster(roster);
        return;
    }
    if let Some(roster_val) = val.get("roster").cloned()
        && let Ok(roster) = serde_json::from_value::<SwarmRoster>(roster_val)
    {
        state.set_swarm_roster(roster);
    }
}

fn apply_board_tail_response(state: &mut AppState, val: Value) {
    let messages: Option<Vec<BoardMessage>> =
        serde_json::from_value(val.clone()).ok().or_else(|| {
            val.get("messages")
                .cloned()
                .and_then(|v| serde_json::from_value(v).ok())
        });
    if let Some(messages) = messages {
        for msg in messages {
            state.swarm_overlay.push_board_message(msg);
        }
    }
}

fn apply_inbox_list_response(state: &mut AppState, val: Value) {
    let canonical_projection: Option<InboxProjectionSnapshot> = val
        .get("projection")
        .cloned()
        .and_then(|v| serde_json::from_value(v).ok());
    let remote_nodes: Vec<RemoteInboxNodeStatus> = val
        .get("remote_nodes")
        .cloned()
        .and_then(|v| serde_json::from_value(v).ok())
        .unwrap_or_default();
    let approvals_opt: Option<Vec<ApprovalRecord>> = val
        .get("approvals")
        .cloned()
        .and_then(|v| serde_json::from_value(v).ok())
        .or_else(|| serde_json::from_value(val.clone()).ok());

    if canonical_projection.is_none() && approvals_opt.is_none() {
        state.set_status_message("inbox.list returned malformed payload");
        return;
    }

    let approvals = approvals_opt.unwrap_or_default();
    let open_cards: Vec<Card> = val
        .get("open_cards")
        .cloned()
        .and_then(|v| serde_json::from_value(v).ok())
        .unwrap_or_default();
    let legacy_items: Vec<InboxItem> = val
        .get("items")
        .cloned()
        .and_then(|v| serde_json::from_value(v).ok())
        .unwrap_or_default();

    let projection = canonical_projection
        .unwrap_or_else(|| project_legacy_inbox_snapshot(&approvals, &open_cards, &legacy_items));

    let derived_pending = approvals
        .iter()
        .filter(|a| a.status == ApprovalStatus::Pending)
        .count();
    let pending_count = val
        .get("pending_count")
        .and_then(Value::as_u64)
        .map_or(derived_pending, |n| n as usize);

    let approval_summary: Vec<String> = approvals
        .iter()
        .filter(|a| a.status == ApprovalStatus::Pending)
        .take(4)
        .map(|a| {
            format!(
                "{} ({}: {})",
                a.approval_id, a.requester_label, a.op_summary
            )
        })
        .collect();
    let counts = projection.counts;
    state.apply_inbox_projection(projection, remote_nodes, approvals, pending_count);

    if !approval_summary.is_empty() {
        state.set_status_message(format!(
            "Inbox ({pending_count} pending): {}",
            approval_summary.join("; ")
        ));
    } else if counts.all_open() > 0 || counts.snoozed > 0 {
        state.set_status_message(format!(
            "Inbox: {} open ({} approvals, {} questions, {} alerts, {} snoozed)",
            counts.all_open(),
            counts.needs_approval,
            counts.questions,
            counts.alerts_and_updates,
            counts.snoozed,
        ));
    } else {
        state.set_status_message(format!(
            "All clear — {} agents active",
            state.active_agents_count()
        ));
    }
}

fn apply_sessions_list_response(state: &mut AppState, val: Value) {
    let sessions: Option<Vec<SessionSummary>> =
        serde_json::from_value(val.clone()).ok().or_else(|| {
            val.get("sessions")
                .cloned()
                .and_then(|v| serde_json::from_value(v).ok())
        });
    if let Some(sessions) = sessions {
        state.apply_sessions_list(sessions);
    }
}

fn apply_models_list_result(state: &mut AppState, res: Result<Value, TransportError>) {
    match res {
        Ok(val) => {
            let models: Option<Vec<DiscoveredModel>> =
                serde_json::from_value(val.clone()).ok().or_else(|| {
                    val.get("models")
                        .cloned()
                        .and_then(|v| serde_json::from_value(v).ok())
                });
            match models {
                Some(list) => state.apply_models_list(list),
                None => state.apply_models_list_error("malformed models.list payload"),
            }
        }
        Err(err) => {
            state.apply_models_list_error(err.to_string());
        }
    }
}

async fn switch_to_session<T: TuiTransport>(
    transport: &T,
    state: &mut AppState,
    session_id: SessionId,
) {
    let open_params = json!({ "session_id": session_id });
    match transport.call("session.open", open_params).await {
        Ok(val) => match serde_json::from_value::<SessionSnapshot>(val) {
            Ok(snap) if snap.meta.session_id == session_id => {
                state.apply_session_snapshot(snap);
            }
            Ok(snap) => {
                state.set_status_message(format!(
                    "session.open returned mismatched session {} (expected {session_id})",
                    snap.meta.session_id
                ));
                return;
            }
            Err(err) => {
                state
                    .set_status_message(format!("session.open returned malformed snapshot: {err}"));
                return;
            }
        },
        Err(err) => {
            state.set_status_message(format!("session.open failed: {err}"));
            return;
        }
    }
    let scope = EventScope::Session(session_id);
    let after_seq = state.last_seq(&scope);
    let sub_params = json!({
        "scope": scope,
        "after_seq": after_seq,
    });
    if let Err(err) = transport.call("events.subscribe", sub_params).await {
        state.set_status_message(format!("events.subscribe failed: {err}"));
    }
}

fn apply_projects_list_result(state: &mut AppState, res: Result<Value, TransportError>) {
    match res {
        Ok(val) => {
            let projects: Option<Vec<ProjectRecord>> =
                serde_json::from_value(val.clone()).ok().or_else(|| {
                    val.get("projects")
                        .cloned()
                        .and_then(|v| serde_json::from_value(v).ok())
                });
            match projects {
                Some(list) => state.apply_projects_list(list),
                None => state.apply_projects_list_error("malformed project.list payload"),
            }
        }
        Err(err) => {
            state.apply_projects_list_error(err.to_string());
        }
    }
}

fn apply_project_get_result(state: &mut AppState, slug: &str, res: Result<Value, TransportError>) {
    match res {
        Ok(val) => {
            let project: Option<ProjectRecord> =
                serde_json::from_value(val.clone()).ok().or_else(|| {
                    val.get("project")
                        .cloned()
                        .and_then(|v| serde_json::from_value(v).ok())
                });
            match project {
                Some(record) => state.apply_project_record(record),
                None => state.apply_project_get_error(slug, "malformed project.get payload"),
            }
        }
        Err(err) => {
            state.apply_project_get_error(slug, err.to_string());
        }
    }
}

fn parse_user_agent_status_value(val: Value) -> Result<Option<UserAgentRecord>, String> {
    if val.is_null() {
        return Ok(None);
    }
    if let Some(obj) = val.as_object()
        && (obj.contains_key("user_agent") || obj.contains_key("initialized"))
    {
        let initialized = obj.get("initialized").and_then(Value::as_bool);
        match obj.get("user_agent") {
            None | Some(Value::Null) => {
                if initialized == Some(true) {
                    return Err(
                        "malformed user_agent.status payload: initialized=true without user_agent"
                            .to_owned(),
                    );
                }
                return Ok(None);
            }
            Some(ua_val) => {
                let rec = serde_json::from_value::<UserAgentRecord>(ua_val.clone())
                    .map_err(|err| format!("malformed user_agent.status payload: {err}"))?;
                return Ok(Some(rec));
            }
        }
    }
    serde_json::from_value::<UserAgentRecord>(val)
        .map(Some)
        .map_err(|err| format!("malformed user_agent.status payload: {err}"))
}

fn apply_user_agent_status_result(
    state: &mut AppState,
    res: Result<Value, TransportError>,
    open: bool,
) -> Option<SessionId> {
    match res {
        Ok(val) => match parse_user_agent_status_value(val) {
            Ok(record) => state.apply_user_agent_status(record, open),
            Err(err) => {
                state.apply_user_agent_status_error(err);
                None
            }
        },
        Err(err) => {
            state.apply_user_agent_status_error(err.to_string());
            None
        }
    }
}
