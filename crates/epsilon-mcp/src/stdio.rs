//! Persistent stdio MCP transport with JSON-RPC 2.0 multiplexing and fault detection (`PR-04`, `PR-08`).

use std::collections::{BTreeMap, HashMap};
use std::path::{Path, PathBuf};
use std::process::{ExitStatus, Stdio};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex as StdMutex, MutexGuard as StdMutexGuard};
use std::time::Duration;

use async_trait::async_trait;
use serde_json::Value;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::process::{Child, ChildStderr, ChildStdin, ChildStdout, Command};
use tokio::sync::{Mutex, mpsc, oneshot, watch};
use tokio::task::JoinHandle;
use tokio::time::Instant;

use crate::protocol::{
    IncomingFrame, JsonRpcNotification, JsonRpcRequest, TransportError, parse_incoming_frame,
};
use crate::transport::McpTransport;

const MAX_STDERR_BYTES: usize = 4096;
const EOF_REAP_GRACE: Duration = Duration::from_millis(50);
const PGID_TERM_GRACE: Duration = Duration::from_millis(200);
#[cfg(unix)]
const PGID_KILL_POLL_GRACE: Duration = Duration::from_millis(200);
#[cfg(unix)]
const PGID_POLL_INTERVAL: Duration = Duration::from_millis(10);

type WaiterTx = oneshot::Sender<Result<Value, TransportError>>;

#[derive(Debug, Clone, Copy)]
enum ChildControl {
    Terminate,
    StdoutEof,
}

enum ChildWaitEvent {
    Exited(std::io::Result<ExitStatus>),
    Control(ChildControl),
}

#[derive(Default)]
struct PendingState {
    waiters: HashMap<u64, WaiterTx>,
    closed_reason: Option<String>,
}

fn lock_pending(pending: &Arc<StdMutex<PendingState>>) -> StdMutexGuard<'_, PendingState> {
    pending
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

fn resolve_stdio_program(command: &str, working_dir: Option<&Path>) -> PathBuf {
    let cmd_path = Path::new(command);
    let has_separator = command.contains('/')
        || (std::path::MAIN_SEPARATOR != '/' && command.contains(std::path::MAIN_SEPARATOR));
    if let Some(dir) = working_dir
        && cmd_path.is_relative()
        && has_separator
    {
        dir.join(cmd_path)
    } else {
        PathBuf::from(command)
    }
}

/// Persistent child-process MCP transport over newline-delimited JSON-RPC 2.0 stdio.
pub(crate) struct StdioTransport {
    next_id: AtomicU64,
    stdin: Mutex<ChildStdin>,
    pending: Arc<StdMutex<PendingState>>,
    stderr_buf: Arc<Mutex<String>>,
    #[cfg(unix)]
    pgid: Option<i32>,
    pgid_cleaned: Arc<AtomicBool>,
    ctrl_tx: mpsc::UnboundedSender<ChildControl>,
    exited_rx: watch::Receiver<bool>,
    reader_task: JoinHandle<()>,
    stderr_task: JoinHandle<()>,
    child_task: JoinHandle<()>,
}

impl StdioTransport {
    /// Spawn the configured MCP stdio subprocess (`kill_on_drop(true)` and dedicated process group on Unix).
    pub(crate) fn spawn(
        command: &str,
        args: &[String],
        env: &BTreeMap<String, String>,
        working_dir: Option<&Path>,
    ) -> Result<Self, TransportError> {
        let program = resolve_stdio_program(command, working_dir);
        let mut cmd = Command::new(&program);
        cmd.args(args)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true);
        if let Some(dir) = working_dir {
            cmd.current_dir(dir);
        }
        #[cfg(unix)]
        cmd.process_group(0);
        for (k, v) in env {
            cmd.env(k, v);
        }

        let mut child = cmd.spawn().map_err(|err| {
            TransportError::Fault(format!("failed to spawn stdio command '{command}': {err}"))
        })?;

        #[cfg(unix)]
        let pgid = child
            .id()
            .and_then(|id| i32::try_from(id).ok())
            .filter(|&p| p > 1);

        let stdin = child.stdin.take().ok_or_else(|| {
            TransportError::Fault(format!("stdio command '{command}' missing stdin pipe"))
        })?;
        let stdout = child.stdout.take().ok_or_else(|| {
            TransportError::Fault(format!("stdio command '{command}' missing stdout pipe"))
        })?;
        let stderr = child.stderr.take().ok_or_else(|| {
            TransportError::Fault(format!("stdio command '{command}' missing stderr pipe"))
        })?;

        let pending = Arc::new(StdMutex::new(PendingState::default()));
        let stderr_buf = Arc::new(Mutex::new(String::new()));
        let pgid_cleaned = Arc::new(AtomicBool::new(false));
        let (ctrl_tx, ctrl_rx) = mpsc::unbounded_channel();
        let (exited_tx, exited_rx) = watch::channel(false);

        let stderr_task = tokio::spawn(drain_stderr(stderr, Arc::clone(&stderr_buf)));
        let child_task = tokio::spawn(supervise_child(
            child,
            #[cfg(unix)]
            pgid,
            Arc::clone(&pgid_cleaned),
            Arc::clone(&pending),
            Arc::clone(&stderr_buf),
            ctrl_rx,
            exited_tx,
        ));
        let reader_task = tokio::spawn(read_stdout_loop(
            stdout,
            Arc::clone(&pending),
            ctrl_tx.clone(),
            exited_rx.clone(),
        ));

        Ok(Self {
            next_id: AtomicU64::new(1),
            stdin: Mutex::new(stdin),
            pending,
            stderr_buf,
            #[cfg(unix)]
            pgid,
            pgid_cleaned,
            ctrl_tx,
            exited_rx,
            reader_task,
            stderr_task,
            child_task,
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
                fail_all_pending(&self.pending, &reason);
                Err(TransportError::Fault(reason))
            }
            Err(_) => {
                let reason = "timed out writing to MCP stdio stdin".to_string();
                fail_all_pending(&self.pending, &reason);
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
        #[cfg(unix)]
        if !self.pgid_cleaned.load(Ordering::Acquire)
            && let Some(pgid) = self.pgid
        {
            signal_process_group(pgid, libc::SIGKILL);
        }
        self.reader_task.abort();
        self.stderr_task.abort();
        self.child_task.abort();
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
            let mut pending = lock_pending(&self.pending);
            if let Some(reason) = &pending.closed_reason {
                return Err(TransportError::Fault(reason.clone()));
            }
            pending.waiters.insert(id, tx);
        }

        let deadline = Instant::now() + timeout;
        if let Err(err) = self.write_frame(&payload, deadline).await {
            lock_pending(&self.pending).waiters.remove(&id);
            return Err(err);
        }

        let remaining = deadline
            .checked_duration_since(Instant::now())
            .unwrap_or(Duration::ZERO);

        match tokio::time::timeout(remaining, rx).await {
            Ok(Ok(outcome)) => outcome,
            Ok(Err(_)) => {
                let reason = lock_pending(&self.pending)
                    .closed_reason
                    .clone()
                    .unwrap_or_else(|| "MCP stdio reader terminated unexpectedly".to_string());
                Err(TransportError::Fault(reason))
            }
            Err(_) => {
                let reason = format!(
                    "MCP stdio request '{method}' timed out after {}ms",
                    timeout.as_millis()
                );
                lock_pending(&self.pending).waiters.remove(&id);
                fail_all_pending(&self.pending, &reason);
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
            let pending = lock_pending(&self.pending);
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

    fn fault(&self) -> Option<String> {
        lock_pending(&self.pending).closed_reason.clone()
    }

    async fn close(&self) {
        fail_all_pending(&self.pending, "MCP stdio transport closed");
        self.reader_task.abort();
        self.stderr_task.abort();
        let _ = self.ctrl_tx.send(ChildControl::Terminate);
        let mut rx = self.exited_rx.clone();
        let _ = rx.wait_for(|&done| done).await;
    }
}

fn fail_all_pending(pending: &Arc<StdMutex<PendingState>>, reason: &str) {
    let (waiters, reason_for_waiters) = {
        let mut guard = lock_pending(pending);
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
    for tx in waiters {
        let _ = tx.send(Err(TransportError::Fault(reason_for_waiters.clone())));
    }
}

async fn append_stderr_snapshot(base: String, stderr_buf: &Arc<Mutex<String>>) -> String {
    let stderr = stderr_buf.lock().await;
    let trimmed = stderr.trim();
    if trimmed.is_empty() {
        base
    } else {
        format!("{base} (stderr: {trimmed})")
    }
}

#[cfg(unix)]
fn signal_process_group(pgid: i32, sig: i32) {
    if pgid <= 1 {
        return;
    }
    // SAFETY: `pgid > 1` targets only the dedicated child process group created via
    // `Command::process_group(0)`, never PID 0 (our own process group) or -1 (all processes).
    unsafe {
        let _ = libc::kill(-pgid, sig);
    }
}

#[cfg(unix)]
fn process_group_has_members(pgid: i32) -> bool {
    if pgid <= 1 {
        return false;
    }
    // SAFETY: Sending signal 0 to `-pgid` (`pgid > 1`) probes process-group liveness without
    // delivering a signal.
    let rc = unsafe { libc::kill(-pgid, 0) };
    if rc == 0 {
        return true;
    }
    std::io::Error::last_os_error().raw_os_error() != Some(libc::ESRCH)
}

#[cfg(unix)]
async fn cleanup_process_group(pgid: Option<i32>, term_grace: Duration, send_initial_term: bool) {
    let Some(pgid) = pgid.filter(|&p| p > 1) else {
        return;
    };
    if !process_group_has_members(pgid) {
        return;
    }
    if send_initial_term {
        signal_process_group(pgid, libc::SIGTERM);
    }
    let term_deadline = Instant::now() + term_grace;
    while process_group_has_members(pgid) && Instant::now() < term_deadline {
        tokio::time::sleep(PGID_POLL_INTERVAL).await;
    }
    if process_group_has_members(pgid) {
        signal_process_group(pgid, libc::SIGKILL);
        let kill_deadline = Instant::now() + PGID_KILL_POLL_GRACE;
        while process_group_has_members(pgid) && Instant::now() < kill_deadline {
            tokio::time::sleep(PGID_POLL_INTERVAL).await;
        }
    }
}

async fn terminate_child_and_group(child: &mut Child, #[cfg(unix)] pgid: Option<i32>) {
    let started = Instant::now();
    #[cfg(unix)]
    if let Some(pgid) = pgid {
        signal_process_group(pgid, libc::SIGTERM);
    } else {
        let _ = child.start_kill();
    }
    #[cfg(not(unix))]
    {
        let _ = child.start_kill();
    }

    let exited_in_grace = tokio::time::timeout(PGID_TERM_GRACE, child.wait())
        .await
        .is_ok();
    if !exited_in_grace {
        #[cfg(unix)]
        if let Some(pgid) = pgid {
            signal_process_group(pgid, libc::SIGKILL);
        }
        let _ = child.kill().await;
    }

    // `child` is now reaped, so probing `-pgid` only sees surviving helper processes.
    #[cfg(unix)]
    {
        let remaining = PGID_TERM_GRACE.saturating_sub(started.elapsed());
        cleanup_process_group(pgid, remaining, false).await;
    }
    #[cfg(not(unix))]
    let _ = started;
}

async fn supervise_child(
    mut child: Child,
    #[cfg(unix)] pgid: Option<i32>,
    pgid_cleaned: Arc<AtomicBool>,
    pending: Arc<StdMutex<PendingState>>,
    stderr_buf: Arc<Mutex<String>>,
    mut ctrl_rx: mpsc::UnboundedReceiver<ChildControl>,
    exited_tx: watch::Sender<bool>,
) {
    let event = tokio::select! {
        wait_res = child.wait() => ChildWaitEvent::Exited(wait_res),
        ctrl = ctrl_rx.recv() => ChildWaitEvent::Control(ctrl.unwrap_or(ChildControl::Terminate)),
    };

    match event {
        ChildWaitEvent::Exited(wait_res) => {
            // `child.wait()` has already reaped the server process; mark fault immediately
            // without waiting for stdout/stderr EOF (a lingering helper may still hold pipes).
            let base = match wait_res {
                Ok(status) => format!("MCP stdio process exited unexpectedly ({status})"),
                Err(err) => format!("MCP stdio process exited unexpectedly (wait error: {err})"),
            };
            let reason = append_stderr_snapshot(base, &stderr_buf).await;
            fail_all_pending(&pending, &reason);
            #[cfg(unix)]
            cleanup_process_group(pgid, PGID_TERM_GRACE, true).await;
        }
        ChildWaitEvent::Control(ChildControl::StdoutEof) => {
            match tokio::time::timeout(EOF_REAP_GRACE, child.wait()).await {
                Ok(Ok(status)) => {
                    let base =
                        format!("MCP stdio process exited unexpectedly ({status}; EOF on stdout)");
                    let reason = append_stderr_snapshot(base, &stderr_buf).await;
                    fail_all_pending(&pending, &reason);
                    #[cfg(unix)]
                    cleanup_process_group(pgid, PGID_TERM_GRACE, true).await;
                }
                Ok(Err(err)) => {
                    let base = format!(
                        "MCP stdio process exited unexpectedly (EOF on stdout; wait error: {err})"
                    );
                    let reason = append_stderr_snapshot(base, &stderr_buf).await;
                    fail_all_pending(&pending, &reason);
                    #[cfg(unix)]
                    cleanup_process_group(pgid, PGID_TERM_GRACE, true).await;
                }
                Err(_) => {
                    let base =
                        "MCP stdio process closed stdout unexpectedly (EOF on stdout)".to_string();
                    let reason = append_stderr_snapshot(base, &stderr_buf).await;
                    fail_all_pending(&pending, &reason);
                    terminate_child_and_group(
                        &mut child,
                        #[cfg(unix)]
                        pgid,
                    )
                    .await;
                }
            }
        }
        ChildWaitEvent::Control(ChildControl::Terminate) => {
            terminate_child_and_group(
                &mut child,
                #[cfg(unix)]
                pgid,
            )
            .await;
        }
    }

    pgid_cleaned.store(true, Ordering::Release);
    let _ = exited_tx.send(true);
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
    pending: Arc<StdMutex<PendingState>>,
    ctrl_tx: mpsc::UnboundedSender<ChildControl>,
    mut exited_rx: watch::Receiver<bool>,
) {
    let mut reader = BufReader::new(stdout);
    let mut line = String::new();

    loop {
        line.clear();
        match reader.read_line(&mut line).await {
            Ok(0) => {
                let _ = ctrl_tx.send(ChildControl::StdoutEof);
                let _ = exited_rx.wait_for(|&done| done).await;
                fail_all_pending(
                    &pending,
                    "MCP stdio process exited unexpectedly (EOF on stdout)",
                );
                break;
            }
            Ok(_) => {
                let trimmed = line.trim();
                if trimmed.is_empty() {
                    continue;
                }
                match parse_incoming_frame(trimmed) {
                    Ok(IncomingFrame::Response { id, outcome }) => {
                        let tx = lock_pending(&pending).waiters.remove(&id);
                        if let Some(tx) = tx {
                            let _ = tx.send(outcome);
                        } else {
                            let reason = format!("MCP stdio JSON-RPC response for unknown id {id}");
                            fail_all_pending(&pending, &reason);
                            let _ = ctrl_tx.send(ChildControl::Terminate);
                            let _ = exited_rx.wait_for(|&done| done).await;
                            break;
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
                        fail_all_pending(&pending, &reason);
                        let _ = ctrl_tx.send(ChildControl::Terminate);
                        let _ = exited_rx.wait_for(|&done| done).await;
                        break;
                    }
                    Err(err) => {
                        fail_all_pending(&pending, &err);
                        let _ = ctrl_tx.send(ChildControl::Terminate);
                        let _ = exited_rx.wait_for(|&done| done).await;
                        break;
                    }
                }
            }
            Err(err) => {
                let reason = format!("error reading MCP stdio stdout: {err}");
                fail_all_pending(&pending, &reason);
                let _ = ctrl_tx.send(ChildControl::Terminate);
                let _ = exited_rx.wait_for(|&done| done).await;
                break;
            }
        }
    }
}
