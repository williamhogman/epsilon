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
use tokio::io::{AsyncBufReadExt, AsyncRead, AsyncWrite, AsyncWriteExt, BufReader};
use tokio::net::UnixStream;
use tokio::sync::{mpsc, oneshot};
use tokio::task::JoinHandle;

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

type PendingMap = BTreeMap<RpcId, oneshot::Sender<RpcClientResult<RpcResponse>>>;

struct RpcClientInner {
    next_id: AtomicU64,
    outbound_tx: mpsc::UnboundedSender<String>,
    pending: Arc<Mutex<PendingMap>>,
    event_senders: Arc<Mutex<Vec<mpsc::UnboundedSender<EventEnvelope>>>>,
    reader_task: JoinHandle<()>,
    writer_task: JoinHandle<()>,
}

impl Drop for RpcClientInner {
    fn drop(&mut self) {
        self.reader_task.abort();
        self.writer_task.abort();
    }
}

/// Multiplexed async JSON-RPC client for `epsilon` daemons over Unix sockets or stdio streams.
///
/// Cloning an `RpcClient` shares the same underlying multiplexed connection.
#[derive(Clone)]
pub struct RpcClient {
    inner: Arc<RpcClientInner>,
}

impl RpcClient {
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
        let pending: Arc<Mutex<PendingMap>> = Arc::new(Mutex::new(BTreeMap::new()));
        let event_senders: Arc<Mutex<Vec<mpsc::UnboundedSender<EventEnvelope>>>> =
            Arc::new(Mutex::new(Vec::new()));

        let pending_writer = Arc::clone(&pending);
        let writer_task = tokio::spawn(async move {
            while let Some(mut line) = outbound_rx.recv().await {
                if !line.ends_with('\n') {
                    line.push('\n');
                }
                if let Err(err) = writer.write_all(line.as_bytes()).await {
                    fail_all_pending(&pending_writer, format!("write failed: {err}"));
                    break;
                }
                if let Err(err) = writer.flush().await {
                    fail_all_pending(&pending_writer, format!("flush failed: {err}"));
                    break;
                }
            }
        });

        let pending_reader = Arc::clone(&pending);
        let events_reader = Arc::clone(&event_senders);
        let reader_task = tokio::spawn(async move {
            let mut buf_reader = BufReader::new(reader);
            let mut line = String::new();
            loop {
                line.clear();
                match buf_reader.read_line(&mut line).await {
                    Ok(0) => {
                        fail_all_pending(&pending_reader, "server closed connection".to_owned());
                        clear_event_senders(&events_reader);
                        break;
                    }
                    Ok(_) => {
                        let trimmed = line.trim();
                        if trimmed.is_empty() {
                            continue;
                        }
                        match serde_json::from_str::<ServerFrame>(trimmed) {
                            Ok(ServerFrame::Response(resp)) => {
                                let waiter = {
                                    let mut map = pending_reader
                                        .lock()
                                        .unwrap_or_else(|poisoned| poisoned.into_inner());
                                    map.remove(&resp.id)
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
                                fail_all_pending(
                                    &pending_reader,
                                    format!("malformed server frame: {err}"),
                                );
                                clear_event_senders(&events_reader);
                                break;
                            }
                        }
                    }
                    Err(err) => {
                        fail_all_pending(&pending_reader, format!("read failed: {err}"));
                        clear_event_senders(&events_reader);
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
                reader_task,
                writer_task,
            }),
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
        params: Value,
    ) -> RpcClientResult<RpcResponse> {
        let id = RpcId::Number(self.inner.next_id.fetch_add(1, Ordering::Relaxed));
        let req = RpcRequest::new(id.clone(), method, params);
        let serialized = serde_json::to_string(&req)
            .map_err(|err| RpcClientError::Protocol(format!("serialize request: {err}")))?;

        let (tx, rx) = oneshot::channel();
        {
            let mut map = self
                .inner
                .pending
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            map.insert(id.clone(), tx);
        }

        if self.inner.outbound_tx.send(serialized).is_err() {
            let mut map = self
                .inner
                .pending
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            map.remove(&id);
            return Err(RpcClientError::Disconnected(
                "client outbound writer channel closed".to_owned(),
            ));
        }

        rx.await.map_err(|_| {
            RpcClientError::Disconnected("response channel dropped before reply".to_owned())
        })?
    }

    /// Register a local unbounded receiver for all [`EventEnvelope`] frames streamed on this
    /// connection.
    pub fn subscribe_events(&self) -> mpsc::UnboundedReceiver<EventEnvelope> {
        let (tx, rx) = mpsc::unbounded_channel();
        let mut senders = self
            .inner
            .event_senders
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        senders.push(tx);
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

fn fail_all_pending(pending: &Arc<Mutex<PendingMap>>, reason: String) {
    let waiters: Vec<_> = {
        let mut map = pending
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        std::mem::take(&mut *map).into_values().collect()
    };
    for tx in waiters {
        let _ = tx.send(Err(RpcClientError::Disconnected(reason.clone())));
    }
}

fn clear_event_senders(senders: &Arc<Mutex<Vec<mpsc::UnboundedSender<EventEnvelope>>>>) {
    let mut guard = senders
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    guard.clear();
}
