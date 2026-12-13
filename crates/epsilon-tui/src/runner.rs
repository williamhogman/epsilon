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
    BoardMessage, EventScope, ModelConfig, ServerFrame, SessionEntry, SwarmRoster,
};
use ratatui::Terminal;
use ratatui::backend::{Backend, CrosstermBackend};
use serde_json::{Value, json};
use thiserror::Error;
use tokio::sync::mpsc;
use tracing::{debug, warn};

use crate::render::render;
use crate::state::{
    AppState, DiscoveredModel, SessionSnapshot, SessionSummary, SwarmSnapshot, TuiAction,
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
    let (models_tx, mut models_rx) =
        mpsc::unbounded_channel::<(u64, Result<Value, TransportError>)>();
    let mut models_req_gen: u64 = 0;

    loop {
        if transport_closed {
            let Some(ev) = input_rx.recv().await else {
                break;
            };
            if handle_terminal_event(&transport, &mut state, ev, &models_tx, &mut models_req_gen)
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
                    &models_tx,
                    &mut models_req_gen,
                )
                .await
                {
                    break;
                }
            }
            Some((req_gen, models_res)) = models_rx.recv() => {
                if req_gen == models_req_gen {
                    apply_models_list_result(&mut state, models_res);
                }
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

async fn handle_terminal_event<T: TuiTransport>(
    transport: &T,
    state: &mut AppState,
    ev: Event,
    models_tx: &mpsc::UnboundedSender<(u64, Result<Value, TransportError>)>,
    models_req_gen: &mut u64,
) -> bool {
    match ev {
        Event::Key(key) => {
            let actions = state.handle_key(key);
            for action in actions {
                if matches!(action, TuiAction::ListModels)
                    && let Some(fut) = transport.call_detached("models.list", json!({}))
                {
                    *models_req_gen = models_req_gen.saturating_add(1);
                    let req_gen = *models_req_gen;
                    let tx = models_tx.clone();
                    tokio::spawn(async move {
                        let res = fut.await;
                        let _ = tx.send((req_gen, res));
                    });
                    continue;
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
        TuiAction::SwitchSession { session_id } => {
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
                        return false;
                    }
                    Err(err) => {
                        state.set_status_message(format!(
                            "session.open returned malformed snapshot: {err}"
                        ));
                        return false;
                    }
                },
                Err(err) => {
                    state.set_status_message(format!("session.open failed: {err}"));
                    return false;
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
        state.swarm_overlay.roster = Some(roster);
        state.swarm_overlay.clamp_selection();
        return;
    }
    if let Some(roster_val) = val.get("roster").cloned()
        && let Ok(roster) = serde_json::from_value::<SwarmRoster>(roster_val)
    {
        state.swarm_overlay.roster = Some(roster);
        state.swarm_overlay.clamp_selection();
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
