//! Persistent stdio MCP transport with JSON-RPC 2.0 multiplexing and fault detection (`PR-04`, `PR-08`).

use std::collections::{BTreeMap, HashMap};
use std::process::Stdio;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use async_trait::async_trait;
use serde_json::Value;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::process::{Child, ChildStderr, ChildStdin, ChildStdout, Command};
use tokio::sync::{Mutex, oneshot};
use tokio::task::JoinHandle;
use tokio::time::Instant;

use crate::protocol::{
    IncomingFrame, JsonRpcNotification, JsonRpcRequest, TransportError, parse_incoming_frame,
};
use crate::transport::McpTransport;

const MAX_STDERR_BYTES: usize = 4096;

type WaiterTx = oneshot::Sender<Result<Value, TransportError>>;

#[derive(Default)]
struct PendingState {
    waiters: HashMap<u64, WaiterTx>,
    closed_reason: Option<String>,
}

/// Persistent child-process MCP transport over newline-delimited JSON-RPC 2.0 stdio.
pub(crate) struct StdioTransport {
    next_id: AtomicU64,
    stdin: Mutex<ChildStdin>,
    pending: Arc<Mutex<PendingState>>,
    stderr_buf: Arc<Mutex<String>>,
    child: Mutex<Option<Child>>,
    reader_task: JoinHandle<()>,
    stderr_task: JoinHandle<()>,
}

impl StdioTransport {
    /// Spawn the configured MCP stdio subprocess (`kill_on_drop(true)`).
    pub(crate) fn spawn(
        command: &str,
        args: &[String],
        env: &BTreeMap<String, String>,
    ) -> Result<Self, TransportError> {
        let mut cmd = Command::new(command);
        cmd.args(args)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true);
        for (k, v) in env {
            cmd.env(k, v);
        }

        let mut child = cmd.spawn().map_err(|err| {
            TransportError::Fault(format!("failed to spawn stdio command '{command}': {err}"))
        })?;

        let stdin = child.stdin.take().ok_or_else(|| {
            TransportError::Fault(format!("stdio command '{command}' missing stdin pipe"))
        })?;
        let stdout = child.stdout.take().ok_or_else(|| {
            TransportError::Fault(format!("stdio command '{command}' missing stdout pipe"))
        })?;
        let stderr = child.stderr.take().ok_or_else(|| {
            TransportError::Fault(format!("stdio command '{command}' missing stderr pipe"))
        })?;

        let pending = Arc::new(Mutex::new(PendingState::default()));
        let stderr_buf = Arc::new(Mutex::new(String::new()));

        let stderr_task = tokio::spawn(drain_stderr(stderr, Arc::clone(&stderr_buf)));
        let reader_task = tokio::spawn(read_stdout_loop(
            stdout,
            Arc::clone(&pending),
            Arc::clone(&stderr_buf),
        ));

        Ok(Self {
            next_id: AtomicU64::new(1),
            stdin: Mutex::new(stdin),
            pending,
            stderr_buf,
            child: Mutex::new(Some(child)),
            reader_task,
            stderr_task,
        })
    }

    async fn write_frame(&self, payload: &str, deadline: Instant) -> Result<(), TransportError> {
        let remaining = deadline
            .checked_duration_since(Instant::now())
            .ok_or_else(|| {
                TransportError::Fault(
                    "MCP stdio request timed out before writing frame".to_string(),
                )
            })?;

        let mut line = String::with_capacity(payload.len() + 1);
        line.push_str(payload);
        line.push('\n');

        let write_result = tokio::time::timeout(remaining, async {
            let mut stdin = self.stdin.lock().await;
            stdin.write_all(line.as_bytes()).await?;
            stdin.flush().await
        })
        .await;

        match write_result {
            Ok(Ok(())) => Ok(()),
            Ok(Err(err)) => {
                let reason = self
                    .format_fault(format!("failed writing to MCP stdio stdin: {err}"))
                    .await;
                fail_all_pending(&self.pending, &reason).await;
                Err(TransportError::Fault(reason))
            }
            Err(_) => {
                let reason = "timed out writing to MCP stdio stdin".to_string();
                fail_all_pending(&self.pending, &reason).await;
                Err(TransportError::Fault(reason))
            }
        }
    }

    async fn format_fault(&self, base: String) -> String {
        let stderr = self.stderr_buf.lock().await;
        let trimmed = stderr.trim();
        if trimmed.is_empty() {
            base
        } else {
            format!("{base} (stderr: {trimmed})")
        }
    }
}

impl Drop for StdioTransport {
    fn drop(&mut self) {
        self.reader_task.abort();
        self.stderr_task.abort();
    }
}

#[async_trait]
impl McpTransport for StdioTransport {
    async fn request(
        &self,
        method: &str,
        params: Option<Value>,
        timeout: Duration,
    ) -> Result<Value, TransportError> {
        let id = self.next_id.fetch_add(1, Ordering::Relaxed);
        let frame = JsonRpcRequest::new(id, method, params);
        let payload = serde_json::to_string(&frame).map_err(|err| {
            TransportError::Fault(format!("failed to serialize JSON-RPC request: {err}"))
        })?;

        let (tx, rx) = oneshot::channel();
        {
            let mut pending = self.pending.lock().await;
            if let Some(reason) = &pending.closed_reason {
                return Err(TransportError::Fault(reason.clone()));
            }
            pending.waiters.insert(id, tx);
        }

        let deadline = Instant::now() + timeout;
        if let Err(err) = self.write_frame(&payload, deadline).await {
            let mut pending = self.pending.lock().await;
            pending.waiters.remove(&id);
            return Err(err);
        }

        let remaining = deadline
            .checked_duration_since(Instant::now())
            .unwrap_or(Duration::ZERO);

        match tokio::time::timeout(remaining, rx).await {
            Ok(Ok(outcome)) => outcome,
            Ok(Err(_)) => {
                let reason = {
                    let pending = self.pending.lock().await;
                    pending
                        .closed_reason
                        .clone()
                        .unwrap_or_else(|| "MCP stdio reader terminated unexpectedly".to_string())
                };
                Err(TransportError::Fault(reason))
            }
            Err(_) => {
                let reason = format!(
                    "MCP stdio request '{method}' timed out after {}ms",
                    timeout.as_millis()
                );
                {
                    let mut pending = self.pending.lock().await;
                    pending.waiters.remove(&id);
                }
                fail_all_pending(&self.pending, &reason).await;
                Err(TransportError::Fault(reason))
            }
        }
    }

    async fn notify(
        &self,
        method: &str,
        params: Option<Value>,
        timeout: Duration,
    ) -> Result<(), TransportError> {
        {
            let pending = self.pending.lock().await;
            if let Some(reason) = &pending.closed_reason {
                return Err(TransportError::Fault(reason.clone()));
            }
        }

        let frame = JsonRpcNotification::new(method, params);
        let payload = serde_json::to_string(&frame).map_err(|err| {
            TransportError::Fault(format!("failed to serialize JSON-RPC notification: {err}"))
        })?;
        self.write_frame(&payload, Instant::now() + timeout).await
    }

    async fn close(&self) {
        fail_all_pending(&self.pending, "MCP stdio transport closed").await;
        self.reader_task.abort();
        self.stderr_task.abort();

        let child = { self.child.lock().await.take() };
        if let Some(mut child) = child {
            let _ = child.kill().await;
            let _ = child.wait().await;
        }
    }
}

async fn fail_all_pending(pending: &Arc<Mutex<PendingState>>, reason: &str) {
    let waiters = {
        let mut guard = pending.lock().await;
        if guard.closed_reason.is_none() {
            guard.closed_reason = Some(reason.to_string());
        }
        let reason_for_waiters = guard
            .closed_reason
            .clone()
            .unwrap_or_else(|| reason.to_string());
        let drained: Vec<WaiterTx> = guard.waiters.drain().map(|(_, tx)| tx).collect();
        (drained, reason_for_waiters)
    };
    for tx in waiters.0 {
        let _ = tx.send(Err(TransportError::Fault(waiters.1.clone())));
    }
}

async fn drain_stderr(mut stderr: ChildStderr, stderr_buf: Arc<Mutex<String>>) {
    let mut chunk = [0u8; 1024];
    loop {
        match stderr.read(&mut chunk).await {
            Ok(0) | Err(_) => break,
            Ok(n) => {
                let text = String::from_utf8_lossy(&chunk[..n]);
                let mut buf = stderr_buf.lock().await;
                buf.push_str(&text);
                if buf.len() > MAX_STDERR_BYTES {
                    let excess = buf.len() - MAX_STDERR_BYTES;
                    let mut trim_idx = excess;
                    while trim_idx < buf.len() && !buf.is_char_boundary(trim_idx) {
                        trim_idx += 1;
                    }
                    buf.drain(..trim_idx);
                }
            }
        }
    }
}

async fn read_stdout_loop(
    stdout: ChildStdout,
    pending: Arc<Mutex<PendingState>>,
    stderr_buf: Arc<Mutex<String>>,
) {
    let mut reader = BufReader::new(stdout);
    let mut line = String::new();

    loop {
        line.clear();
        match reader.read_line(&mut line).await {
            Ok(0) => {
                let stderr_snippet = stderr_buf.lock().await.trim().to_string();
                let reason = if stderr_snippet.is_empty() {
                    "MCP stdio process exited unexpectedly (EOF on stdout)".to_string()
                } else {
                    format!(
                        "MCP stdio process exited unexpectedly (EOF on stdout; stderr: {stderr_snippet})"
                    )
                };
                fail_all_pending(&pending, &reason).await;
                break;
            }
            Ok(_) => {
                let trimmed = line.trim();
                if trimmed.is_empty() {
                    continue;
                }
                match parse_incoming_frame(trimmed) {
                    Ok(IncomingFrame::Response { id, outcome }) => {
                        let tx = { pending.lock().await.waiters.remove(&id) };
                        if let Some(tx) = tx {
                            let _ = tx.send(outcome);
                        } else {
                            tracing::debug!(id, "ignoring MCP stdio response for unknown id");
                        }
                    }
                    Ok(IncomingFrame::Notification { method }) => {
                        tracing::debug!(method, "ignoring MCP stdio server notification");
                    }
                    Ok(IncomingFrame::ServerRequest { id, method }) => {
                        tracing::debug!(
                            ?id,
                            method,
                            "ignoring unsupported MCP stdio server-initiated request"
                        );
                    }
                    Ok(IncomingFrame::NullIdError { code, message }) => {
                        let reason = format!(
                            "MCP stdio server returned null-id JSON-RPC error {code}: {message}"
                        );
                        fail_all_pending(&pending, &reason).await;
                        break;
                    }
                    Err(err) => {
                        fail_all_pending(&pending, &err).await;
                        break;
                    }
                }
            }
            Err(err) => {
                let reason = format!("error reading MCP stdio stdout: {err}");
                fail_all_pending(&pending, &reason).await;
                break;
            }
        }
    }
}
