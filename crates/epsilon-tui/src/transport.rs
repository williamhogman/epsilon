//! Transport seam decoupling the thin `ratatui` client from local Unix sockets,
//! auto-reconnecting SSH stdio bridges, and deterministic test harnesses (ADR 0005, ADR 0010).

use std::fmt;
use std::future::Future;
use std::pin::Pin;

use epsilon_proto::{EventEnvelope, RpcError, ServerFrame};
use serde_json::Value;
use thiserror::Error;
use tokio::sync::{mpsc, oneshot};

/// Boxed `Send` future returned by [`TuiTransport`] methods.
pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// Connection target displayed in the TUI status bar (ADR 0005, ADR 0010).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ConnectionTarget {
    Local,
    Ssh(String),
}

impl ConnectionTarget {
    /// Compact label for the status bar (`local` or `ssh:<host>`).
    pub fn label(&self) -> String {
        match self {
            Self::Local => "local".to_owned(),
            Self::Ssh(host) => format!("ssh:{host}"),
        }
    }
}

impl fmt::Display for ConnectionTarget {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Local => f.write_str("local"),
            Self::Ssh(host) => write!(f, "ssh:{host}"),
        }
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
