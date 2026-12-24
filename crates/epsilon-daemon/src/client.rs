//! Reusable multiplexed async JSON-RPC client supporting both local Unix sockets and arbitrary
//! `AsyncRead + AsyncWrite` stdio bridges (`epsilon ssh`, ADR 0005, PR-05).

use std::collections::BTreeMap;
use std::io;
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use epsilon_proto::{
    EventEnvelope, EventScope, RpcError, RpcId, RpcOutcome, RpcRequest, RpcResponse, ServerFrame,
};
use serde_json::{Value, json};
use thiserror::Error;
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt, BufReader};
use tokio::net::UnixStream;
use tokio::sync::{mpsc, oneshot, watch};
use tokio::task::JoinHandle;

use crate::server::{MAX_FRAME_BYTES, read_bounded_line};

/// Errors returned by [`RpcClient`].
#[derive(Debug, Error)]
pub enum RpcClientError {
    #[error("RPC I/O error: {0}")]
    Io(#[from] io::Error),

    #[error("RPC server returned error {code}: {message}")]
    Rpc {
        code: i32,
        message: String,
        data: Option<Value>,
    },

    #[error("RPC protocol error: {0}")]
    Protocol(String),

    #[error("RPC connection closed: {0}")]
    Disconnected(String),
}

impl From<RpcError> for RpcClientError {
    fn from(err: RpcError) -> Self {
        Self::Rpc {
            code: err.code,
            message: err.message,
            data: err.data,
        }
    }
}

/// Convenience result alias for [`RpcClient`] operations.
pub type RpcClientResult<T> = Result<T, RpcClientError>;

#[derive(Default)]
struct PendingState {
    waiters: BTreeMap<RpcId, oneshot::Sender<RpcClientResult<RpcResponse>>>,
    closed_reason: Option<String>,
}

struct RpcClientInner {
    next_id: AtomicU64,
    outbound_tx: mpsc::UnboundedSender<String>,
    pending: Arc<Mutex<PendingState>>,
    event_senders: Arc<Mutex<Vec<mpsc::UnboundedSender<EventEnvelope>>>>,
    close_tx: watch::Sender<bool>,
    reader_task: JoinHandle<()>,
    writer_task: JoinHandle<()>,
}

impl Drop for RpcClientInner {
    fn drop(&mut self) {
        let _ = self.close_tx.send(true);
        self.reader_task.abort();
        self.writer_task.abort();
    }
}

/// Multiplexed async JSON-RPC client for `epsilon` daemons over Unix sockets or stdio streams.
///
/// Cloning an `RpcClient` shares the same underlying multiplexed connection.
fn method_supports_caller_token(method: &str) -> bool {
    method.starts_with("cos.")
        || method.starts_with("user_agent.")
        || method.starts_with("board.")
        || method.starts_with("card.")
        || method.starts_with("swarm.")
        || method.starts_with("project.")
        || method.starts_with("inbox.")
        || method.starts_with("agent.")
        || method.starts_with("wait.")
        || method == "mesh.tunnel.open"
        || method == "mesh.gateway.proxy"
}

#[derive(Clone)]
pub struct RpcClient {
    inner: Arc<RpcClientInner>,
    default_caller_token: Option<String>,
}

impl RpcClient {
    /// Attach a default daemon-minted `$EPSILON_CALLER_TOKEN` that will be automatically injected
    /// into eligible JSON-RPC calls (`cos.*`, `user_agent.*`, `board.*`, `card.*`, `swarm.*`,
    /// `project.*`, `inbox.*`) unless the caller explicitly set `"caller_token"`.
    pub fn with_default_caller_token(mut self, token: Option<String>) -> Self {
        self.default_caller_token = token.filter(|t| !t.trim().is_empty());
        self
    }

    /// Connect to a local per-user daemon over its Unix domain socket (`~/.epsilon/daemon.sock`).
    pub async fn connect_unix(socket_path: impl AsRef<Path>) -> RpcClientResult<Self> {
        let stream = UnixStream::connect(socket_path.as_ref()).await?;
        let (reader, writer) = stream.into_split();
        Ok(Self::connect_io(reader, writer))
    }

    /// Connect over any `AsyncRead + AsyncWrite` transport (for example `ssh -T <host> epsilon attach --stdio`
    /// or `tokio::io::duplex` in tests; `PR-05`).
    pub fn connect_io<R, W>(reader: R, mut writer: W) -> Self
    where
        R: AsyncRead + Unpin + Send + 'static,
        W: AsyncWrite + Unpin + Send + 'static,
    {
        let (outbound_tx, mut outbound_rx) = mpsc::unbounded_channel::<String>();
        let pending: Arc<Mutex<PendingState>> = Arc::new(Mutex::new(PendingState::default()));
        let event_senders: Arc<Mutex<Vec<mpsc::UnboundedSender<EventEnvelope>>>> =
            Arc::new(Mutex::new(Vec::new()));
        let (close_tx, close_rx) = watch::channel(false);

        let pending_writer = Arc::clone(&pending);
        let events_writer = Arc::clone(&event_senders);
        let close_tx_writer = close_tx.clone();
        let mut close_rx_writer = close_rx.clone();
        let writer_task = tokio::spawn(async move {
            loop {
                tokio::select! {
                    biased;
                    changed = close_rx_writer.changed() => {
                        if changed.is_err() || *close_rx_writer.borrow() {
                            break;
                        }
                    }
                    maybe_line = outbound_rx.recv() => {
                        let Some(mut line) = maybe_line else {
                            close_connection(
                                &pending_writer,
                                &events_writer,
                                &close_tx_writer,
                                "client outbound channel closed".to_owned(),
                            );
                            break;
                        };
                        if !line.ends_with('\n') {
                            line.push('\n');
                        }
                        if let Err(err) = writer.write_all(line.as_bytes()).await {
                            close_connection(
                                &pending_writer,
                                &events_writer,
                                &close_tx_writer,
                                format!("write failed: {err}"),
                            );
                            break;
                        }
                        if let Err(err) = writer.flush().await {
                            close_connection(
                                &pending_writer,
                                &events_writer,
                                &close_tx_writer,
                                format!("flush failed: {err}"),
                            );
                            break;
                        }
                    }
                }
            }
        });

        let pending_reader = Arc::clone(&pending);
        let events_reader = Arc::clone(&event_senders);
        let close_tx_reader = close_tx.clone();
        let mut close_rx_reader = close_rx;
        let reader_task = tokio::spawn(async move {
            let mut buf_reader = BufReader::new(reader);
            let mut line_buf = Vec::new();
            loop {
                line_buf.clear();
                let read_outcome = tokio::select! {
                    biased;
                    changed = close_rx_reader.changed() => {
                        if changed.is_err() || *close_rx_reader.borrow() {
                            break;
                        }
                        continue;
                    }
                    res = read_bounded_line(&mut buf_reader, &mut line_buf, MAX_FRAME_BYTES) => res,
                };
                match read_outcome {
                    Ok(0) => {
                        close_connection(
                            &pending_reader,
                            &events_reader,
                            &close_tx_reader,
                            "server closed connection".to_owned(),
                        );
                        break;
                    }
                    Ok(n) if n > MAX_FRAME_BYTES => {
                        close_connection(
                            &pending_reader,
                            &events_reader,
                            &close_tx_reader,
                            format!("server frame exceeded maximum size ({MAX_FRAME_BYTES} bytes)"),
                        );
                        break;
                    }
                    Ok(_) => {
                        let trimmed = match std::str::from_utf8(&line_buf) {
                            Ok(s) => s.trim(),
                            Err(err) => {
                                close_connection(
                                    &pending_reader,
                                    &events_reader,
                                    &close_tx_reader,
                                    format!("invalid UTF-8 server frame: {err}"),
                                );
                                break;
                            }
                        };
                        if trimmed.is_empty() {
                            continue;
                        }
                        match serde_json::from_str::<ServerFrame>(trimmed) {
                            Ok(ServerFrame::Response(resp)) => {
                                let waiter = {
                                    let mut state = pending_reader
                                        .lock()
                                        .unwrap_or_else(|poisoned| poisoned.into_inner());
                                    state.waiters.remove(&resp.id)
                                };
                                if let Some(tx) = waiter {
                                    let _ = tx.send(Ok(resp));
                                }
                            }
                            Ok(ServerFrame::Event(env)) => {
                                let env = *env;
                                let mut senders = events_reader
                                    .lock()
                                    .unwrap_or_else(|poisoned| poisoned.into_inner());
                                senders.retain(|tx| tx.send(env.clone()).is_ok());
                            }
                            Err(err) => {
                                close_connection(
                                    &pending_reader,
                                    &events_reader,
                                    &close_tx_reader,
                                    format!("malformed server frame: {err}"),
                                );
                                break;
                            }
                        }
                    }
                    Err(err) => {
                        close_connection(
                            &pending_reader,
                            &events_reader,
                            &close_tx_reader,
                            format!("read failed: {err}"),
                        );
                        break;
                    }
                }
            }
        });

        Self {
            inner: Arc::new(RpcClientInner {
                next_id: AtomicU64::new(1),
                outbound_tx,
                pending,
                event_senders,
                close_tx,
                reader_task,
                writer_task,
            }),
            default_caller_token: None,
        }
    }

    /// Invoke a JSON-RPC method and unwrap the `result` payload (failing closed on `RpcError`).
    pub async fn call(&self, method: impl Into<String>, params: Value) -> RpcClientResult<Value> {
        let resp = self.call_raw(method, params).await?;
        match resp.outcome {
            RpcOutcome::Ok(val) => Ok(val),
            RpcOutcome::Err(err) => Err(err.into()),
        }
    }

    /// Invoke a JSON-RPC method and return the raw [`RpcResponse`].
    pub async fn call_raw(
        &self,
        method: impl Into<String>,
        mut params: Value,
    ) -> RpcClientResult<RpcResponse> {
        let method = method.into();
        if let Some(ref token) = self.default_caller_token
            && method_supports_caller_token(&method)
        {
            match &mut params {
                Value::Null => {
                    let mut map = serde_json::Map::new();
                    map.insert("caller_token".to_owned(), Value::String(token.clone()));
                    params = Value::Object(map);
                }
                Value::Object(map) => {
                    map.entry("caller_token".to_owned())
                        .or_insert_with(|| Value::String(token.clone()));
                }
                _ => {}
            }
        }
        let id = RpcId::Number(self.inner.next_id.fetch_add(1, Ordering::Relaxed));
        let req = RpcRequest::new(id.clone(), method, params);
        let serialized = serde_json::to_string(&req)
            .map_err(|err| RpcClientError::Protocol(format!("serialize request: {err}")))?;

        let (tx, rx) = oneshot::channel();
        {
            let mut state = self
                .inner
                .pending
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            if let Some(reason) = &state.closed_reason {
                return Err(RpcClientError::Disconnected(reason.clone()));
            }
            state.waiters.insert(id.clone(), tx);
        }

        if self.inner.outbound_tx.send(serialized).is_err() {
            let reason = {
                let mut state = self
                    .inner
                    .pending
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner());
                state.waiters.remove(&id);
                state
                    .closed_reason
                    .clone()
                    .unwrap_or_else(|| "client outbound writer channel closed".to_owned())
            };
            return Err(RpcClientError::Disconnected(reason));
        }

        rx.await.map_err(|_| {
            let reason = self
                .inner
                .pending
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .closed_reason
                .clone()
                .unwrap_or_else(|| "response channel dropped before reply".to_owned());
            RpcClientError::Disconnected(reason)
        })?
    }

    /// Register a local unbounded receiver for all [`EventEnvelope`] frames streamed on this
    /// connection.
    pub fn subscribe_events(&self) -> mpsc::UnboundedReceiver<EventEnvelope> {
        let (tx, rx) = mpsc::unbounded_channel();
        let is_closed = self
            .inner
            .pending
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .closed_reason
            .is_some();
        if !is_closed {
            let mut senders = self
                .inner
                .event_senders
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            senders.push(tx);
        }
        rx
    }

    /// Atomically register a local event receiver BEFORE issuing `events.subscribe` so zero
    /// replayed or live events can race past the caller (`PR-05`).
    pub async fn subscribe(
        &self,
        scope: EventScope,
        after_seq: Option<u64>,
    ) -> RpcClientResult<(Value, mpsc::UnboundedReceiver<EventEnvelope>)> {
        let rx = self.subscribe_events();
        let params = match after_seq {
            Some(seq) => json!({ "scope": scope, "after_seq": seq }),
            None => json!({ "scope": scope }),
        };
        let ack = self.call("events.subscribe", params).await?;
        Ok((ack, rx))
    }
}

fn close_connection(
    pending: &Arc<Mutex<PendingState>>,
    senders: &Arc<Mutex<Vec<mpsc::UnboundedSender<EventEnvelope>>>>,
    close_tx: &watch::Sender<bool>,
    reason: String,
) {
    let (final_reason, waiters): (String, Vec<_>) = {
        let mut state = pending
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if state.closed_reason.is_none() {
            state.closed_reason = Some(reason.clone());
        }
        let final_reason = state.closed_reason.clone().unwrap_or(reason);
        let waiters = std::mem::take(&mut state.waiters).into_values().collect();
        (final_reason, waiters)
    };
    for tx in waiters {
        let _ = tx.send(Err(RpcClientError::Disconnected(final_reason.clone())));
    }
    let mut guard = senders
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    guard.clear();
    let _ = close_tx.send(true);
}
