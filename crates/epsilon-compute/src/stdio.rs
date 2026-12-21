//! Persistent NDJSON JSON-RPC 2.0 stdio adapter (`epsilon-compute-v1`, `PR-04`, `PR-08`).

use std::collections::BTreeMap;
use std::process::Stdio;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex as StdMutex, MutexGuard as StdMutexGuard};
use std::time::Duration;

use async_trait::async_trait;
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use epsilon_core::{
    CoreError, CoreResult, SandboxExecTransport, SandboxProvider, validate_sandbox_handle,
    validate_sandbox_id, validate_sandbox_inventory,
};
use epsilon_proto::{
    COMPUTE_PROTOCOL_VERSION_V1, ProviderCapabilities, SandboxExecChunk, SandboxExecRequest,
    SandboxExecResult, SandboxHandle, SandboxSalvageFormat, SandboxSalvageResult, SandboxSignal,
    SandboxSpec,
};
use futures::channel::mpsc::UnboundedSender;
use serde::Deserialize;
use serde_json::{Value, json};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::process::{Child, ChildStderr, ChildStdin, ChildStdout, Command};
use tokio::sync::{Mutex as AsyncMutex, oneshot};
use tokio::task::JoinHandle;
use tokio::time::Instant;
use tracing::warn;

use crate::config::{DEFAULT_HELLO_TIMEOUT_MS, DEFAULT_STATUS_TIMEOUT_MS, ProviderEntry};
use crate::protocol::{
    IncomingProviderFrame, MAX_FRAME_LINE_BYTES, ProviderRpcError, ProviderRpcRequest,
    map_provider_rpc_error, parse_incoming_frame,
};

const MAX_STDERR_BYTES: usize = 4096;
const EOF_REAP_GRACE: Duration = Duration::from_millis(50);

type WaiterTx = oneshot::Sender<Result<Value, ProviderCallFailure>>;

#[derive(Debug)]
enum ProviderCallFailure {
    Rpc(ProviderRpcError),
    Unavailable(String),
}

#[derive(Default)]
struct PendingState {
    waiters: BTreeMap<u64, WaiterTx>,
    exec_streams: BTreeMap<String, UnboundedSender<SandboxExecChunk>>,
    closed_reason: Option<String>,
}

fn lock_pending(pending: &Arc<StdMutex<PendingState>>) -> StdMutexGuard<'_, PendingState> {
    pending
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

struct LiveStdioProcess {
    next_id: AtomicU64,
    stdin: AsyncMutex<ChildStdin>,
    pending: Arc<StdMutex<PendingState>>,
    stderr_buf: Arc<AsyncMutex<String>>,
    _child: Arc<AsyncMutex<Option<Child>>>,
    reader_task: JoinHandle<()>,
    stderr_task: JoinHandle<()>,
    capabilities: ProviderCapabilities,
}

impl Drop for LiveStdioProcess {
    fn drop(&mut self) {
        self.reader_task.abort();
        self.stderr_task.abort();
    }
}

impl LiveStdioProcess {
    async fn spawn_and_handshake(
        provider_name: &str,
        command: &str,
        args: &[String],
        env: &BTreeMap<String, String>,
    ) -> CoreResult<Self> {
        let mut cmd = Command::new(command);
        cmd.env_clear()
            .args(args)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true);
        // Minimal explicit ambient environment (RFC §4.3 / §6.3): retain only safe execution
        // basics (`PATH`, locale, `TMPDIR`, `TZ`) so host secrets never leak into provider processes.
        let safe_path = std::env::var("PATH")
            .ok()
            .filter(|p| !p.is_empty())
            .unwrap_or_else(|| "/usr/local/bin:/usr/bin:/bin".to_owned());
        cmd.env("PATH", safe_path);
        for key in ["LANG", "LC_ALL", "TMPDIR", "TZ"] {
            if let Ok(val) = std::env::var(key)
                && !val.is_empty()
            {
                cmd.env(key, val);
            }
        }
        // Explicit provider `env` entries from mode-0600 `compute.json` override the minimal base.
        for (k, v) in env {
            cmd.env(k, v);
        }

        let mut child = cmd.spawn().map_err(|err| {
            CoreError::ComputeProviderUnavailable(format!(
                "failed to spawn compute provider '{provider_name}' ('{command}'): {err}"
            ))
        })?;

        let stdin = child.stdin.take().ok_or_else(|| {
            CoreError::ComputeProviderUnavailable(format!(
                "compute provider '{provider_name}' missing stdin pipe"
            ))
        })?;
        let stdout = child.stdout.take().ok_or_else(|| {
            CoreError::ComputeProviderUnavailable(format!(
                "compute provider '{provider_name}' missing stdout pipe"
            ))
        })?;
        let stderr = child.stderr.take().ok_or_else(|| {
            CoreError::ComputeProviderUnavailable(format!(
                "compute provider '{provider_name}' missing stderr pipe"
            ))
        })?;

        let pending = Arc::new(StdMutex::new(PendingState::default()));
        let stderr_buf = Arc::new(AsyncMutex::new(String::new()));
        let child = Arc::new(AsyncMutex::new(Some(child)));

        let stderr_task = tokio::spawn(drain_stderr(stderr, Arc::clone(&stderr_buf)));
        let reader_task = tokio::spawn(read_stdout_loop(
            stdout,
            Arc::clone(&pending),
            Arc::clone(&stderr_buf),
            Arc::clone(&child),
        ));

        let mut live = Self {
            next_id: AtomicU64::new(1),
            stdin: AsyncMutex::new(stdin),
            pending,
            stderr_buf,
            _child: child,
            reader_task,
            stderr_task,
            capabilities: ProviderCapabilities::default(),
        };

        #[derive(Deserialize)]
        struct HelloResult {
            protocol_version: u32,
            #[serde(default)]
            #[allow(dead_code)]
            provider_name: Option<String>,
            capabilities: ProviderCapabilities,
        }

        let hello_val = live
            .call(
                provider_name,
                "provider.hello",
                json!({
                    "client_version": env!("CARGO_PKG_VERSION"),
                    "protocol_versions": [COMPUTE_PROTOCOL_VERSION_V1],
                }),
                Duration::from_millis(DEFAULT_HELLO_TIMEOUT_MS),
                None,
            )
            .await?;

        let hello: HelloResult = serde_json::from_value(hello_val).map_err(|err| {
            CoreError::ComputeProviderUnavailable(format!(
                "compute provider '{provider_name}' returned invalid provider.hello result: {err}"
            ))
        })?;

        if hello.protocol_version != COMPUTE_PROTOCOL_VERSION_V1 {
            return Err(CoreError::ComputeProviderUnavailable(format!(
                "compute provider '{provider_name}' negotiated unsupported protocol_version {} (expected {COMPUTE_PROTOCOL_VERSION_V1})",
                hello.protocol_version
            )));
        }

        let mut caps = hello.capabilities;
        if caps.protocol_version == 0 {
            caps.protocol_version = hello.protocol_version;
        }
        live.capabilities = caps;
        Ok(live)
    }

    fn is_closed(&self) -> bool {
        lock_pending(&self.pending).closed_reason.is_some()
    }

    fn register_exec_stream(&self, exec_id: String, tx: UnboundedSender<SandboxExecChunk>) {
        lock_pending(&self.pending).exec_streams.insert(exec_id, tx);
    }

    fn unregister_exec_stream(&self, exec_id: &str) {
        lock_pending(&self.pending).exec_streams.remove(exec_id);
    }

    async fn call(
        &self,
        provider_name: &str,
        method: &str,
        params: Value,
        timeout: Duration,
        path_hint: Option<&str>,
    ) -> CoreResult<Value> {
        let id = self.next_id.fetch_add(1, Ordering::Relaxed);
        let (tx, rx) = oneshot::channel();
        {
            let mut guard = lock_pending(&self.pending);
            if let Some(reason) = &guard.closed_reason {
                return Err(CoreError::ComputeProviderUnavailable(format!(
                    "compute provider '{provider_name}' unavailable: {reason}"
                )));
            }
            guard.waiters.insert(id, tx);
        }

        let frame = ProviderRpcRequest::new(id, method, params);
        let serialized = serde_json::to_string(&frame).map_err(|err| {
            lock_pending(&self.pending).waiters.remove(&id);
            CoreError::InvalidEntry(format!("failed serializing provider request: {err}"))
        })?;

        let deadline = Instant::now() + timeout;
        if let Err(reason) = self.write_frame(&serialized, deadline).await {
            lock_pending(&self.pending).waiters.remove(&id);
            return Err(CoreError::ComputeProviderUnavailable(format!(
                "compute provider '{provider_name}' write failed: {reason}"
            )));
        }

        let remaining = deadline
            .checked_duration_since(Instant::now())
            .unwrap_or(Duration::ZERO);
        match tokio::time::timeout(remaining, rx).await {
            Ok(Ok(Ok(val))) => Ok(val),
            Ok(Ok(Err(ProviderCallFailure::Rpc(rpc_err)))) => {
                Err(map_provider_rpc_error(provider_name, &rpc_err, path_hint))
            }
            Ok(Ok(Err(ProviderCallFailure::Unavailable(reason)))) => {
                Err(CoreError::ComputeProviderUnavailable(format!(
                    "compute provider '{provider_name}' crashed or closed: {reason}"
                )))
            }
            Ok(Err(_closed)) => {
                let reason = self
                    .format_fault("compute provider closed response channel unexpectedly".into())
                    .await;
                Err(CoreError::ComputeProviderUnavailable(format!(
                    "compute provider '{provider_name}': {reason}"
                )))
            }
            Err(_elapsed) => {
                lock_pending(&self.pending).waiters.remove(&id);
                Err(CoreError::Process(format!(
                    "compute provider '{provider_name}' timed out calling '{method}' after {}ms",
                    timeout.as_millis()
                )))
            }
        }
    }

    async fn write_frame(&self, payload: &str, deadline: Instant) -> Result<(), String> {
        let remaining = deadline
            .checked_duration_since(Instant::now())
            .ok_or_else(|| "request timed out before writing frame".to_owned())?;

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
                    .format_fault(format!("failed writing to provider stdin: {err}"))
                    .await;
                fail_all_pending(&self.pending, &reason);
                Err(reason)
            }
            Err(_) => {
                let reason = "timed out writing to provider stdin".to_owned();
                fail_all_pending(&self.pending, &reason);
                Err(reason)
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

fn fail_all_pending(pending: &Arc<StdMutex<PendingState>>, reason: &str) {
    let mut guard = lock_pending(pending);
    if guard.closed_reason.is_none() {
        guard.closed_reason = Some(reason.to_owned());
    }
    let waiters = std::mem::take(&mut guard.waiters);
    guard.exec_streams.clear();
    drop(guard);
    for (_, tx) in waiters {
        let _ = tx.send(Err(ProviderCallFailure::Unavailable(reason.to_owned())));
    }
}

async fn drain_stderr(mut stderr: ChildStderr, buf: Arc<AsyncMutex<String>>) {
    let mut chunk = [0u8; 1024];
    loop {
        match stderr.read(&mut chunk).await {
            Ok(0) | Err(_) => break,
            Ok(n) => {
                let text = String::from_utf8_lossy(&chunk[..n]);
                let mut guard = buf.lock().await;
                guard.push_str(&text);
                if guard.len() > MAX_STDERR_BYTES {
                    let mut cut = guard.len() - MAX_STDERR_BYTES;
                    while cut < guard.len() && !guard.is_char_boundary(cut) {
                        cut += 1;
                    }
                    guard.drain(..cut);
                }
            }
        }
    }
}

async fn read_bounded_line<R: tokio::io::AsyncBufRead + Unpin>(
    reader: &mut R,
    max_bytes: usize,
) -> Result<Option<String>, String> {
    let mut buf = Vec::new();
    loop {
        let available = reader
            .fill_buf()
            .await
            .map_err(|err| format!("provider stdout read error: {err}"))?;
        if available.is_empty() {
            if buf.is_empty() {
                return Ok(None);
            }
            break;
        }
        if let Some(pos) = available.iter().position(|&b| b == b'\n') {
            let take = pos + 1;
            if buf.len().saturating_add(take) > max_bytes {
                return Err(format!(
                    "provider emitted line exceeding {max_bytes} byte framing limit"
                ));
            }
            buf.extend_from_slice(&available[..pos]);
            reader.consume(take);
            break;
        } else {
            let take = available.len();
            if buf.len().saturating_add(take) > max_bytes {
                return Err(format!(
                    "provider emitted line exceeding {max_bytes} byte framing limit"
                ));
            }
            buf.extend_from_slice(available);
            reader.consume(take);
        }
    }
    if buf.last() == Some(&b'\r') {
        buf.pop();
    }
    String::from_utf8(buf)
        .map(Some)
        .map_err(|err| format!("non-UTF8 provider stdout frame: {err}"))
}

async fn read_stdout_loop(
    stdout: ChildStdout,
    pending: Arc<StdMutex<PendingState>>,
    stderr_buf: Arc<AsyncMutex<String>>,
    child: Arc<AsyncMutex<Option<Child>>>,
) {
    let mut reader = BufReader::new(stdout);
    loop {
        match read_bounded_line(&mut reader, MAX_FRAME_LINE_BYTES).await {
            Ok(None) => {
                let status_note = reap_exit_note(&child).await;
                let reason = format_stderr_note(
                    format!("provider stdout closed ({status_note})"),
                    &stderr_buf,
                )
                .await;
                fail_all_pending(&pending, &reason);
                return;
            }
            Ok(Some(line)) => {
                let trimmed = line.trim();
                if trimmed.is_empty() {
                    continue;
                }
                match parse_incoming_frame(trimmed) {
                    Ok(IncomingProviderFrame::Response { id, result }) => {
                        let waiter = lock_pending(&pending).waiters.remove(&id);
                        if let Some(tx) = waiter {
                            let _ = tx.send(Ok(result));
                        }
                    }
                    Ok(IncomingProviderFrame::Error {
                        id: Some(id),
                        error,
                    }) => {
                        let waiter = lock_pending(&pending).waiters.remove(&id);
                        if let Some(tx) = waiter {
                            let _ = tx.send(Err(ProviderCallFailure::Rpc(error)));
                        }
                    }
                    Ok(IncomingProviderFrame::Error { id: None, error }) => {
                        warn!(
                            code = error.code,
                            message = %error.message,
                            "received unassociated compute provider JSON-RPC error"
                        );
                    }
                    Ok(IncomingProviderFrame::Notification { method, params }) => {
                        if method == "sandbox.exec.output"
                            && let Ok(chunk) = serde_json::from_value::<SandboxExecChunk>(params)
                        {
                            let stream = lock_pending(&pending)
                                .exec_streams
                                .get(&chunk.exec_id)
                                .cloned();
                            if let Some(tx) = stream {
                                let _ = tx.unbounded_send(chunk);
                            }
                        }
                    }
                    Err(err) => {
                        let reason = format_stderr_note(
                            format!("protocol framing error: {err}"),
                            &stderr_buf,
                        )
                        .await;
                        fail_all_pending(&pending, &reason);
                        return;
                    }
                }
            }
            Err(err) => {
                let reason = format_stderr_note(err, &stderr_buf).await;
                fail_all_pending(&pending, &reason);
                return;
            }
        }
    }
}

async fn reap_exit_note(child: &Arc<AsyncMutex<Option<Child>>>) -> String {
    let mut guard = child.lock().await;
    if let Some(proc) = guard.as_mut() {
        match tokio::time::timeout(EOF_REAP_GRACE, proc.wait()).await {
            Ok(Ok(status)) => format!("exit status: {status}"),
            Ok(Err(err)) => format!("wait failed: {err}"),
            Err(_) => "process still exiting".to_owned(),
        }
    } else {
        "process handle dropped".to_owned()
    }
}

async fn format_stderr_note(base: String, stderr_buf: &Arc<AsyncMutex<String>>) -> String {
    let stderr = stderr_buf.lock().await;
    let trimmed = stderr.trim();
    if trimmed.is_empty() {
        base
    } else {
        format!("{base} (stderr: {trimmed})")
    }
}

/// Persistent NDJSON JSON-RPC 2.0 compute provider adapter (`epsilon-compute-v1`, `PR-04`, `PR-08`).
///
/// Spawns one subprocess lazily per configured provider, multiplexes concurrent sandbox operations,
/// isolates unexpected provider exits with structured [`CoreError::ComputeProviderUnavailable`],
/// and transparently re-spawns on the next call after a crash.
pub struct ExternalComputeProvider {
    name: String,
    command: String,
    args: Vec<String>,
    env: BTreeMap<String, String>,
    provision_timeout: Duration,
    exec_timeout: Duration,
    live: AsyncMutex<Option<Arc<LiveStdioProcess>>>,
}

impl ExternalComputeProvider {
    /// Construct an external stdio provider from a validated [`ProviderEntry`].
    pub fn from_entry(name: impl Into<String>, entry: &ProviderEntry) -> CoreResult<Self> {
        let name = name.into();
        let command = entry
            .command
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| {
                CoreError::InvalidEntry(format!("external provider '{name}' missing 'command'"))
            })?
            .to_owned();
        Ok(Self {
            name,
            command,
            args: entry.args.clone(),
            env: entry.env.clone(),
            provision_timeout: Duration::from_millis(entry.provision_timeout_ms),
            exec_timeout: Duration::from_millis(entry.exec_timeout_ms),
            live: AsyncMutex::new(None),
        })
    }

    async fn ensure_process(&self) -> CoreResult<Arc<LiveStdioProcess>> {
        let mut guard = self.live.lock().await;
        if let Some(proc) = guard.as_ref() {
            if !proc.is_closed() {
                return Ok(Arc::clone(proc));
            }
            // Previous child died; drop handle and re-spawn cleanly (PR-04).
            *guard = None;
        }
        let fresh = Arc::new(
            LiveStdioProcess::spawn_and_handshake(&self.name, &self.command, &self.args, &self.env)
                .await?,
        );
        *guard = Some(Arc::clone(&fresh));
        Ok(fresh)
    }

    async fn invalidate_if_same(&self, failed: &Arc<LiveStdioProcess>) {
        let mut guard = self.live.lock().await;
        if guard.as_ref().is_some_and(|p| Arc::ptr_eq(p, failed)) {
            *guard = None;
        }
    }

    async fn call_checked(
        &self,
        method: &str,
        params: Value,
        timeout: Duration,
        path_hint: Option<&str>,
    ) -> CoreResult<Value> {
        let proc = self.ensure_process().await?;
        let res = proc
            .call(&self.name, method, params, timeout, path_hint)
            .await;
        if matches!(res, Err(CoreError::ComputeProviderUnavailable(_))) {
            self.invalidate_if_same(&proc).await;
        }
        res
    }
}

#[async_trait]
impl SandboxProvider for ExternalComputeProvider {
    fn provider_name(&self) -> &str {
        &self.name
    }

    async fn capabilities(&self) -> CoreResult<ProviderCapabilities> {
        let proc = self.ensure_process().await?;
        Ok(proc.capabilities.clone())
    }

    async fn provision(&self, spec: &SandboxSpec) -> CoreResult<SandboxHandle> {
        let val = self
            .call_checked(
                "sandbox.provision",
                json!({ "spec": spec }),
                self.provision_timeout,
                spec.workdir.as_deref(),
            )
            .await?;
        let handle: SandboxHandle = serde_json::from_value(val).map_err(|err| {
            // `sandbox.provision` returned an accepted JSON-RPC result that cannot be parsed as a
            // valid SandboxHandle: classify as an uncertain allocation (`Process`) so budget
            // reservation is retained fail-closed (`[D8]`).
            CoreError::Process(format!(
                "provider '{}' accepted sandbox.provision with malformed SandboxHandle: {err}",
                self.name
            ))
        })?;
        validate_sandbox_handle(&handle, &self.name, None, Some(&spec.name)).map_err(|err| {
            CoreError::Process(format!(
                "provider '{}' accepted sandbox.provision with invalid/mismatched SandboxHandle: {err}",
                self.name
            ))
        })?;
        Ok(handle)
    }

    async fn status(&self, id: &str) -> CoreResult<SandboxHandle> {
        validate_sandbox_id(id)?;
        let val = self
            .call_checked(
                "sandbox.status",
                json!({ "id": id }),
                Duration::from_millis(DEFAULT_STATUS_TIMEOUT_MS),
                None,
            )
            .await?;
        let handle: SandboxHandle = serde_json::from_value(val).map_err(|err| {
            CoreError::InvalidEntry(format!(
                "provider '{}' returned invalid SandboxHandle for status('{id}'): {err}",
                self.name
            ))
        })?;
        validate_sandbox_handle(&handle, &self.name, Some(id), None)?;
        Ok(handle)
    }

    async fn destroy(&self, id: &str, force: bool) -> CoreResult<()> {
        validate_sandbox_id(id)?;
        #[derive(Deserialize)]
        struct DestroyResp {
            destroyed: bool,
        }
        let val = self
            .call_checked(
                "sandbox.destroy",
                json!({ "id": id, "force": force }),
                self.provision_timeout,
                None,
            )
            .await?;
        let resp: DestroyResp = serde_json::from_value(val).map_err(|err| {
            CoreError::InvalidEntry(format!(
                "provider '{}' returned invalid sandbox.destroy response (expected boolean 'destroyed'): {err}",
                self.name
            ))
        })?;
        if !resp.destroyed {
            return Err(CoreError::InvalidState(format!(
                "provider '{}' did not destroy sandbox '{id}' (destroyed=false)",
                self.name
            )));
        }
        Ok(())
    }

    async fn list(&self) -> CoreResult<Vec<SandboxHandle>> {
        #[derive(Deserialize)]
        struct ListResp {
            sandboxes: Vec<SandboxHandle>,
        }
        let val = self
            .call_checked(
                "sandbox.list",
                json!({}),
                Duration::from_millis(DEFAULT_STATUS_TIMEOUT_MS),
                None,
            )
            .await?;
        let resp: ListResp = serde_json::from_value(val).map_err(|err| {
            CoreError::InvalidEntry(format!(
                "provider '{}' returned invalid sandbox.list response: {err}",
                self.name
            ))
        })?;
        validate_sandbox_inventory(&resp.sandboxes, &self.name)?;
        Ok(resp.sandboxes)
    }

    async fn pause(&self, id: &str) -> CoreResult<SandboxHandle> {
        validate_sandbox_id(id)?;
        let val = self
            .call_checked(
                "sandbox.pause",
                json!({ "id": id }),
                self.provision_timeout,
                None,
            )
            .await?;
        let handle: SandboxHandle = serde_json::from_value(val).map_err(|err| {
            CoreError::InvalidEntry(format!(
                "provider '{}' returned invalid sandbox.pause response: {err}",
                self.name
            ))
        })?;
        validate_sandbox_handle(&handle, &self.name, Some(id), None)?;
        Ok(handle)
    }

    async fn resume(&self, id: &str) -> CoreResult<SandboxHandle> {
        validate_sandbox_id(id)?;
        let val = self
            .call_checked(
                "sandbox.resume",
                json!({ "id": id }),
                self.provision_timeout,
                None,
            )
            .await?;
        let handle: SandboxHandle = serde_json::from_value(val).map_err(|err| {
            CoreError::InvalidEntry(format!(
                "provider '{}' returned invalid sandbox.resume response: {err}",
                self.name
            ))
        })?;
        validate_sandbox_handle(&handle, &self.name, Some(id), None)?;
        Ok(handle)
    }

    async fn salvage(
        &self,
        id: &str,
        workspace_path: &str,
        format: SandboxSalvageFormat,
    ) -> CoreResult<SandboxSalvageResult> {
        validate_sandbox_id(id)?;
        let val = self
            .call_checked(
                "sandbox.salvage",
                json!({
                    "id": id,
                    "workspace_path": workspace_path,
                    "format": format,
                }),
                self.provision_timeout,
                Some(workspace_path),
            )
            .await?;
        serde_json::from_value(val).map_err(|err| {
            CoreError::InvalidEntry(format!(
                "provider '{}' returned invalid sandbox.salvage response: {err}",
                self.name
            ))
        })
    }
}

#[async_trait]
impl SandboxExecTransport for ExternalComputeProvider {
    async fn exec(
        &self,
        req: SandboxExecRequest,
        output_tx: Option<UnboundedSender<SandboxExecChunk>>,
    ) -> CoreResult<SandboxExecResult> {
        validate_sandbox_id(&req.id)?;
        let proc = self.ensure_process().await?;
        let exec_id = req.exec_id.clone();
        if let Some(tx) = output_tx {
            proc.register_exec_stream(exec_id.clone(), tx);
        }

        let timeout = req
            .timeout_ms
            .map(Duration::from_millis)
            .unwrap_or(self.exec_timeout);
        let params = serde_json::to_value(&req).map_err(|err| {
            CoreError::InvalidEntry(format!("serialize SandboxExecRequest: {err}"))
        })?;
        let res = proc
            .call(&self.name, "sandbox.exec", params, timeout, Some(&req.cwd))
            .await;
        proc.unregister_exec_stream(&exec_id);

        if matches!(res, Err(CoreError::ComputeProviderUnavailable(_))) {
            self.invalidate_if_same(&proc).await;
        }
        let val = res?;
        serde_json::from_value(val).map_err(|err| {
            CoreError::InvalidEntry(format!(
                "provider '{}' returned invalid sandbox.exec result: {err}",
                self.name
            ))
        })
    }

    async fn exec_stdin(
        &self,
        sandbox_id: &str,
        exec_id: &str,
        data: &[u8],
        eof: bool,
    ) -> CoreResult<()> {
        validate_sandbox_id(sandbox_id)?;
        let _ = self
            .call_checked(
                "sandbox.exec.stdin",
                json!({
                    "id": sandbox_id,
                    "exec_id": exec_id,
                    "data_b64": BASE64_STANDARD.encode(data),
                    "eof": eof,
                }),
                Duration::from_millis(DEFAULT_STATUS_TIMEOUT_MS),
                None,
            )
            .await?;
        Ok(())
    }

    async fn exec_cancel(
        &self,
        sandbox_id: &str,
        exec_id: &str,
        signal: SandboxSignal,
    ) -> CoreResult<bool> {
        validate_sandbox_id(sandbox_id)?;
        #[derive(Deserialize)]
        struct CancelResp {
            #[serde(default)]
            signaled: bool,
        }
        let val = self
            .call_checked(
                "sandbox.exec.cancel",
                json!({
                    "id": sandbox_id,
                    "exec_id": exec_id,
                    "signal": signal,
                }),
                Duration::from_millis(DEFAULT_STATUS_TIMEOUT_MS),
                None,
            )
            .await?;
        let resp: CancelResp = serde_json::from_value(val).map_err(|err| {
            CoreError::InvalidEntry(format!(
                "provider '{}' returned invalid sandbox.exec.cancel response: {err}",
                self.name
            ))
        })?;
        Ok(resp.signaled)
    }

    async fn read_file(&self, sandbox_id: &str, path: &str, max_bytes: u64) -> CoreResult<Vec<u8>> {
        validate_sandbox_id(sandbox_id)?;
        #[derive(Deserialize)]
        struct ReadResp {
            data_b64: String,
        }
        let val = self
            .call_checked(
                "sandbox.read_file",
                json!({
                    "id": sandbox_id,
                    "path": path,
                    "max_bytes": max_bytes,
                }),
                Duration::from_millis(DEFAULT_STATUS_TIMEOUT_MS),
                Some(path),
            )
            .await?;
        let resp: ReadResp = serde_json::from_value(val).map_err(|err| {
            CoreError::InvalidEntry(format!(
                "provider '{}' returned invalid sandbox.read_file response: {err}",
                self.name
            ))
        })?;
        let bytes = BASE64_STANDARD
            .decode(resp.data_b64.as_bytes())
            .map_err(|err| {
                CoreError::InvalidEntry(format!(
                    "provider '{}' returned invalid base64 in sandbox.read_file: {err}",
                    self.name
                ))
            })?;
        if bytes.len() as u64 > max_bytes {
            return Err(CoreError::InvalidEntry(format!(
                "provider '{}' returned {} bytes exceeding max_bytes ({max_bytes})",
                self.name,
                bytes.len()
            )));
        }
        Ok(bytes)
    }

    async fn write_file(
        &self,
        sandbox_id: &str,
        path: &str,
        data: &[u8],
        mode: u32,
    ) -> CoreResult<u64> {
        validate_sandbox_id(sandbox_id)?;
        #[derive(Deserialize)]
        struct WriteResp {
            written: u64,
        }
        let val = self
            .call_checked(
                "sandbox.write_file",
                json!({
                    "id": sandbox_id,
                    "path": path,
                    "data_b64": BASE64_STANDARD.encode(data),
                    "mode": mode,
                }),
                Duration::from_millis(DEFAULT_STATUS_TIMEOUT_MS),
                Some(path),
            )
            .await?;
        let resp: WriteResp = serde_json::from_value(val).map_err(|err| {
            CoreError::InvalidEntry(format!(
                "provider '{}' returned invalid sandbox.write_file response: {err}",
                self.name
            ))
        })?;
        Ok(resp.written)
    }
}
