//! Transport seam decoupling the thin `ratatui` client from local Unix sockets,
//! auto-reconnecting SSH stdio bridges, and deterministic test harnesses (ADR 0005, ADR 0010).

use std::fmt;
use std::future::Future;
use std::pin::Pin;

use epsilon_proto::{
    EventEnvelope, PeerId, ProjectSlug, RpcError, ServerFrame, SessionId, SwarmId, TransportPath,
};
use serde_json::{Value, json};
use thiserror::Error;
use tokio::sync::{mpsc, oneshot};

/// Boxed `Send` future returned by [`TuiTransport`] methods.
pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// Connection target displayed in the TUI status bar (ADR 0005, ADR 0010, ADR 0024).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ConnectionTarget {
    Local,
    Mesh {
        label: String,
        peer_id: PeerId,
        transport_path: TransportPath,
        rtt_ms: Option<u32>,
    },
    Ssh(String),
}

impl ConnectionTarget {
    /// Compact target identifier without live transport telemetry (`local`, `mesh:<label>`, `ssh:<host>`).
    pub fn short_label(&self) -> String {
        match self {
            Self::Local => "local".to_owned(),
            Self::Mesh { label, peer_id, .. } => {
                let name = if label.trim().is_empty() {
                    peer_id.as_str()
                } else {
                    label.trim()
                };
                format!("mesh:{name}")
            }
            Self::Ssh(host) => format!("ssh:{host}"),
        }
    }

    /// Concise live path + RTT telemetry badge for mesh targets (e.g. `direct 3ms`, `relay 35ms`).
    pub fn transport_badge(&self) -> Option<String> {
        let Self::Mesh {
            transport_path,
            rtt_ms,
            ..
        } = self
        else {
            return None;
        };
        match (transport_path, rtt_ms) {
            (TransportPath::DirectQuic, Some(ms)) => Some(format!("direct {ms}ms")),
            (TransportPath::DirectQuic, None) => Some("direct".to_owned()),
            (TransportPath::Relay, Some(ms)) => Some(format!("relay {ms}ms")),
            (TransportPath::Relay, None) => Some("relay".to_owned()),
            (TransportPath::Local, Some(ms)) => Some(format!("local {ms}ms")),
            (TransportPath::Local, None) => Some("local".to_owned()),
            (TransportPath::Unreachable, _) => Some("unreachable".to_owned()),
            (TransportPath::Unknown, Some(ms)) => Some(format!("{ms}ms")),
            (TransportPath::Unknown, None) => None,
        }
    }

    /// Compact label for the status bar (`local`, `mesh:<label> · direct 3ms`, or `ssh:<host>`).
    pub fn label(&self) -> String {
        match self {
            Self::Local => "local".to_owned(),
            Self::Mesh { .. } => match self.transport_badge() {
                Some(badge) => format!("{} · {badge}", self.short_label()),
                None => self.short_label(),
            },
            Self::Ssh(host) => format!("ssh:{host}"),
        }
    }
}

impl fmt::Display for ConnectionTarget {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.label())
    }
}

/// Live connection lifecycle status surfaced to the TUI (ADR 0005, PR-05).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ConnectionStatus {
    Connected {
        target: ConnectionTarget,
    },
    Reconnecting {
        target: ConnectionTarget,
        attempt: u32,
        last_error: Option<String>,
    },
    Disconnected {
        target: ConnectionTarget,
        reason: Option<String>,
    },
}

impl ConnectionStatus {
    pub fn connected(target: ConnectionTarget) -> Self {
        Self::Connected { target }
    }

    pub fn reconnecting(
        target: ConnectionTarget,
        attempt: u32,
        last_error: Option<String>,
    ) -> Self {
        Self::Reconnecting {
            target,
            attempt,
            last_error,
        }
    }

    pub fn disconnected(target: ConnectionTarget, reason: Option<String>) -> Self {
        Self::Disconnected { target, reason }
    }

    pub fn target(&self) -> &ConnectionTarget {
        match self {
            Self::Connected { target }
            | Self::Reconnecting { target, .. }
            | Self::Disconnected { target, .. } => target,
        }
    }

    pub fn is_connected(&self) -> bool {
        matches!(self, Self::Connected { .. })
    }

    pub fn is_reconnecting(&self) -> bool {
        matches!(self, Self::Reconnecting { .. })
    }
}

/// Errors returned by [`TuiTransport::call`].
#[derive(Debug, Clone, PartialEq, Error)]
pub enum TransportError {
    #[error("rpc error ({code}): {message}")]
    Rpc {
        code: i32,
        message: String,
        data: Option<Value>,
    },
    #[error("transport disconnected: {0}")]
    Disconnected(String),
    #[error("invalid response payload: {0}")]
    InvalidPayload(String),
    #[error("transport I/O error: {0}")]
    Io(String),
}

impl From<RpcError> for TransportError {
    fn from(err: RpcError) -> Self {
        Self::Rpc {
            code: err.code,
            message: err.message,
            data: err.data,
        }
    }
}

/// Multiplexed stream item delivered from a [`TuiTransport`] into the TUI loop.
#[derive(Debug, Clone, PartialEq)]
pub enum TransportEvent {
    Frame(ServerFrame),
    Status(ConnectionStatus),
}

/// Thin async RPC + sequenced event transport seam for the TUI client (ADR 0005, ADR 0010).
///
/// `epsilon-cli` can plug in either a local Unix socket `RpcClient` or an auto-reconnecting
/// `epsilon ssh <host>` stdio bridge, while tests can drive [`ChannelTransport`] without a
/// real socket or terminal.
pub trait TuiTransport: Send {
    /// Invoke a JSON-RPC method and await its decoded JSON result value.
    fn call(&self, method: &str, params: Value) -> BoxFuture<'_, Result<Value, TransportError>>;

    /// Optional detached `'static` JSON-RPC call allowing the TUI event loop to execute
    /// background requests (such as `/models` discovery) without blocking UI input or rendering.
    fn call_detached(
        &self,
        _method: &str,
        _params: Value,
    ) -> Option<BoxFuture<'static, Result<Value, TransportError>>> {
        None
    }

    /// Receive the next incoming [`ServerFrame`] or [`ConnectionStatus`] transition.
    /// Returns `None` once the transport is permanently closed.
    fn next_event(&mut self) -> BoxFuture<'_, Option<TransportEvent>>;

    /// Snapshot of the current connection status.
    fn status(&self) -> ConnectionStatus;

    /// Query `mesh.gateway.snapshot` (`[D71]`, ADR 0019).
    fn mesh_gateway_snapshot(
        &self,
        refresh_remote: bool,
    ) -> BoxFuture<'_, Result<Value, TransportError>> {
        self.call(
            "mesh.gateway.snapshot",
            json!({ "refresh_remote": refresh_remote }),
        )
    }

    /// Query canonical cross-node `inbox.list` (`OPP-07`, `[D70]`, `[D83]`, ADR 0019, ADR 0021).
    fn inbox_list(&self, pending_only: bool) -> BoxFuture<'_, Result<Value, TransportError>> {
        self.call(
            "inbox.list",
            json!({
                "pending_only": pending_only,
                "include_remote": true,
                "include_snoozed": true,
                "include_resolved": !pending_only,
            }),
        )
    }

    /// Durable Card snooze/unsnooze triage via `inbox.triage` (`OPP-06`, ADR 0021).
    fn inbox_triage(
        &self,
        card_id: &str,
        snoozed_until_ms: Option<u64>,
        wake_on_activity: bool,
        peer_id: Option<&PeerId>,
    ) -> BoxFuture<'_, Result<Value, TransportError>> {
        let mut params = json!({
            "card_id": card_id,
            "snoozed_until_ms": snoozed_until_ms,
            "wake_on_activity": wake_on_activity,
            "actor": "user",
        });
        if let Some(peer) = peer_id
            && let Some(obj) = params.as_object_mut()
        {
            obj.insert(
                "peer_id".to_owned(),
                Value::String(peer.as_str().to_owned()),
            );
        }
        self.call("inbox.triage", params)
    }

    /// Respond to a local or cross-node Attention Inbox Card via `inbox.respond` (ADR 0021).
    fn inbox_respond(&self, params: Value) -> BoxFuture<'_, Result<Value, TransportError>> {
        self.call("inbox.respond", params)
    }

    /// List unified Layer-2 agents via `agent.list` (`[D73]`, ADR 0020).
    fn agent_list(&self, params: Value) -> BoxFuture<'_, Result<Value, TransportError>> {
        self.call("agent.list", params)
    }

    /// Inspect one Layer-2 agent via `agent.get` (`[D73]`, ADR 0020).
    fn agent_get(&self, agent_id: &str) -> BoxFuture<'_, Result<Value, TransportError>> {
        self.call("agent.get", json!({ "agent_id": agent_id }))
    }

    /// Query hierarchical Layer-2 agent tree via `agent.tree` (`[D73]`, ADR 0020).
    fn agent_tree(
        &self,
        swarm_id: Option<&SwarmId>,
    ) -> BoxFuture<'_, Result<Value, TransportError>> {
        let params = match swarm_id {
            Some(id) => json!({ "swarm_id": id }),
            None => json!({}),
        };
        self.call("agent.tree", params)
    }

    /// Spawn a unified Layer-2 `AgentNode` (optionally under `parent`) via `agent.spawn`
    /// (`OPP-03`, ADR 0021, ADR 0028).
    fn agent_spawn(&self, params: Value) -> BoxFuture<'_, Result<Value, TransportError>> {
        self.call("agent.spawn", params)
    }

    /// Send a prompt to any agent target (`/`, `/<project>`, `@sibling`, `id:<id>`) via
    /// canonical `agent.send` (ADR 0028).
    fn agent_send(&self, params: Value) -> BoxFuture<'_, Result<Value, TransportError>> {
        self.call("agent.send", params)
    }

    /// Request a structured status digest for an agent subtree via canonical `agent.digest`
    /// (ADR 0028).
    fn agent_digest(&self, params: Value) -> BoxFuture<'_, Result<Value, TransportError>> {
        self.call("agent.digest", params)
    }

    /// Query intra-session JSONL branches for any agent target via canonical `agent.branches`
    /// (ADR 0004, ADR 0028).
    fn agent_branches(&self, target: &str) -> BoxFuture<'_, Result<Value, TransportError>> {
        self.call("agent.branches", json!({ "target": target }))
    }

    /// List causal Board Cards via `card.list` (`[D78]`, ADR 0020).
    fn card_list(&self, params: Value) -> BoxFuture<'_, Result<Value, TransportError>> {
        self.call("card.list", params)
    }

    /// Show one causal Board Card via `card.show` (`[D78]`, ADR 0020).
    fn card_show(
        &self,
        card_id: &str,
        swarm_id: Option<&SwarmId>,
    ) -> BoxFuture<'_, Result<Value, TransportError>> {
        let mut params = json!({ "card_id": card_id });
        if let Some(id) = swarm_id
            && let Some(obj) = params.as_object_mut()
        {
            obj.insert("swarm_id".to_owned(), json!(id));
        }
        self.call("card.show", params)
    }

    /// Ask a structured question Card via `card.ask` (`[D78]`, ADR 0020).
    fn card_ask(&self, params: Value) -> BoxFuture<'_, Result<Value, TransportError>> {
        self.call("card.ask", params)
    }

    /// Respond to a local causal Board Card via `card.respond` (`[D78]`, ADR 0020).
    fn card_respond(&self, params: Value) -> BoxFuture<'_, Result<Value, TransportError>> {
        self.call("card.respond", params)
    }

    /// List Board v2 threads via `board.threads` (`[D75]`, ADR 0020).
    fn board_threads(
        &self,
        swarm_id: &SwarmId,
        open_only: bool,
    ) -> BoxFuture<'_, Result<Value, TransportError>> {
        self.call(
            "board.threads",
            json!({ "swarm_id": swarm_id, "open_only": open_only }),
        )
    }

    /// List canonical Board v2 entries via `board.list` (`[D75]`, ADR 0020).
    fn board_list(
        &self,
        swarm_id: &SwarmId,
        thread_id: Option<&str>,
        open_only: bool,
    ) -> BoxFuture<'_, Result<Value, TransportError>> {
        let mut params = json!({
            "swarm_id": swarm_id,
            "canonical": true,
            "open_only": open_only,
        });
        if let Some(tid) = thread_id
            && let Some(obj) = params.as_object_mut()
        {
            obj.insert("thread_id".to_owned(), Value::String(tid.to_owned()));
        }
        self.call("board.list", params)
    }

    /// Approve a pending local Attention Inbox item via `inbox.approve` (`[D70]`, ADR 0019).
    fn inbox_approve(
        &self,
        approval_id: &str,
        for_swarm: bool,
        peer_id: Option<&PeerId>,
    ) -> BoxFuture<'_, Result<Value, TransportError>> {
        let mode = if for_swarm { "swarm" } else { "once" };
        let mut params = json!({ "approval_id": approval_id, "mode": mode });
        if let Some(peer) = peer_id
            && let Some(obj) = params.as_object_mut()
        {
            obj.insert(
                "peer_id".to_owned(),
                Value::String(peer.as_str().to_owned()),
            );
        }
        self.call("inbox.approve", params)
    }

    /// Deny a pending Attention Inbox item (local or remote peer) via `inbox.deny` (`[D70]`, ADR 0019).
    fn inbox_deny(
        &self,
        approval_id: &str,
        reason: Option<&str>,
        peer_id: Option<&PeerId>,
    ) -> BoxFuture<'_, Result<Value, TransportError>> {
        let mut params = json!({ "approval_id": approval_id });
        if let Some(obj) = params.as_object_mut() {
            if let Some(r) = reason
                && !r.trim().is_empty()
            {
                obj.insert("reason".to_owned(), Value::String(r.trim().to_owned()));
            }
            if let Some(peer) = peer_id {
                obj.insert(
                    "peer_id".to_owned(),
                    Value::String(peer.as_str().to_owned()),
                );
            }
        }
        self.call("inbox.deny", params)
    }

    /// Promote a solo session into a coordinated Swarm via `session.promote` (`[D71]`, ADR 0019).
    fn session_promote(
        &self,
        session_id: &SessionId,
        swarm_id: &SwarmId,
        title: Option<&str>,
        project: Option<&ProjectSlug>,
    ) -> BoxFuture<'_, Result<Value, TransportError>> {
        let mut params = json!({
            "session_id": session_id,
            "swarm_id": swarm_id,
        });
        if let Some(obj) = params.as_object_mut() {
            if let Some(t) = title
                && !t.trim().is_empty()
            {
                obj.insert("title".to_owned(), Value::String(t.trim().to_owned()));
            }
            if let Some(p) = project {
                obj.insert("project".to_owned(), Value::String(p.as_str().to_owned()));
            }
        }
        self.call("session.promote", params)
    }
}

/// One outgoing JSON-RPC request bridged over an in-process channel.
#[derive(Debug)]
pub struct PendingRpcCall {
    pub method: String,
    pub params: Value,
    pub reply: oneshot::Sender<Result<Value, TransportError>>,
}

pub type RpcCallTx = mpsc::UnboundedSender<PendingRpcCall>;
pub type RpcCallRx = mpsc::UnboundedReceiver<PendingRpcCall>;
pub type TransportEventTx = mpsc::UnboundedSender<TransportEvent>;
pub type TransportEventRx = mpsc::UnboundedReceiver<TransportEvent>;

/// Channel-backed [`TuiTransport`] suitable for both CLI bridge tasks and deterministic tests.
///
/// Multiplexes [`ServerFrame`]s and [`ConnectionStatus`] updates on one ordered FIFO stream
/// so causal order between received events and reconnect transitions is preserved (`PR-05`).
pub struct ChannelTransport {
    rpc_tx: RpcCallTx,
    event_rx: TransportEventRx,
    current_status: ConnectionStatus,
}

/// Peer handle paired with [`ChannelTransport`].
pub struct ChannelTransportHandle {
    pub rpc_rx: RpcCallRx,
    pub event_tx: TransportEventTx,
}

impl ChannelTransport {
    /// Construct a connected channel transport pair with an explicit initial [`ConnectionStatus`].
    pub fn pair(initial_status: ConnectionStatus) -> (Self, ChannelTransportHandle) {
        let (rpc_tx, rpc_rx) = mpsc::unbounded_channel();
        let (event_tx, event_rx) = mpsc::unbounded_channel();
        (
            Self {
                rpc_tx,
                event_rx,
                current_status: initial_status,
            },
            ChannelTransportHandle { rpc_rx, event_tx },
        )
    }

    /// Construct a [`ChannelTransport`] from externally managed channel halves.
    pub fn from_parts(
        rpc_tx: RpcCallTx,
        event_rx: TransportEventRx,
        initial_status: ConnectionStatus,
    ) -> Self {
        Self {
            rpc_tx,
            event_rx,
            current_status: initial_status,
        }
    }
}

impl ChannelTransportHandle {
    /// Push a sequenced [`EventEnvelope`] to the TUI as a [`ServerFrame::Event`].
    pub fn send_event(&self, envelope: EventEnvelope) -> Result<(), TransportEvent> {
        self.event_tx
            .send(TransportEvent::Frame(ServerFrame::event(envelope)))
            .map_err(|err| err.0)
    }

    /// Push a raw [`ServerFrame`] to the TUI.
    pub fn send_frame(&self, frame: ServerFrame) -> Result<(), TransportEvent> {
        self.event_tx
            .send(TransportEvent::Frame(frame))
            .map_err(|err| err.0)
    }

    /// Publish an ordered [`ConnectionStatus`] update (e.g. SSH disconnect -> `Reconnecting`).
    pub fn set_status(&self, status: ConnectionStatus) {
        let _ = self.event_tx.send(TransportEvent::Status(status));
    }
}

impl TuiTransport for ChannelTransport {
    fn call(&self, method: &str, params: Value) -> BoxFuture<'_, Result<Value, TransportError>> {
        let method = method.to_owned();
        let rpc_tx = self.rpc_tx.clone();
        Box::pin(async move {
            let (reply_tx, reply_rx) = oneshot::channel();
            rpc_tx
                .send(PendingRpcCall {
                    method,
                    params,
                    reply: reply_tx,
                })
                .map_err(|_| TransportError::Disconnected("rpc channel closed".to_owned()))?;
            reply_rx
                .await
                .map_err(|_| TransportError::Disconnected("rpc reply channel dropped".to_owned()))?
        })
    }

    fn call_detached(
        &self,
        method: &str,
        params: Value,
    ) -> Option<BoxFuture<'static, Result<Value, TransportError>>> {
        let method = method.to_owned();
        let rpc_tx = self.rpc_tx.clone();
        Some(Box::pin(async move {
            let (reply_tx, reply_rx) = oneshot::channel();
            rpc_tx
                .send(PendingRpcCall {
                    method,
                    params,
                    reply: reply_tx,
                })
                .map_err(|_| TransportError::Disconnected("rpc channel closed".to_owned()))?;
            reply_rx
                .await
                .map_err(|_| TransportError::Disconnected("rpc reply channel dropped".to_owned()))?
        }))
    }

    fn next_event(&mut self) -> BoxFuture<'_, Option<TransportEvent>> {
        Box::pin(async move {
            let next = self.event_rx.recv().await?;
            if let TransportEvent::Status(status) = &next {
                self.current_status = status.clone();
            }
            Some(next)
        })
    }

    fn status(&self) -> ConnectionStatus {
        self.current_status.clone()
    }
}
