//! Fast, panic-safe, tokio-backed local Unix domain socket JSON-RPC + live `EventEnvelope`
//! streaming client for `~/.epsilon/daemon.sock` (`[Q-MACOS-TRANSPORT-CONVERGENCE]`, `PR-08`).
//!
//! Wire format matches `crates/epsilon-daemon/src/{server,client}.rs`:
//! - Newline-delimited JSON (`\n`-terminated, bounded to `MAX_FRAME_BYTES = 16 MiB`).
//! - Outbound: `epsilon_proto::RpcRequest`
//! - Inbound: `epsilon_proto::ServerFrame` (`Response(RpcResponse)` or `Event(Box<EventEnvelope>)`).
//!
//! Concurrency & Teardown Guarantees (`PR-08`):
//! - `epsilon_local_daemon_free` signals task cancellation, shuts down the owned Tokio runtime,
//!   and joins the serial `CoalescingUiNotifier` callback thread BEFORE returning — guaranteeing
//!   zero callbacks can ever fire on `user_ctx` after free completes.
//! - Uses `Arc<Mutex<UiModelHolder>>` via [`UiModelAttachment`], so freeing `EpsilonUiModel` and
//!   `EpsilonLocalDaemonClient` in either order is 100% free of use-after-free.

use std::ffi::{c_char, c_void};
use std::panic::{self, AssertUnwindSafe};
use std::ptr;

use crate::ffi_util::{
    FfiError, MAX_JSON_INPUT_BYTES, MAX_SHORT_TOKEN_BYTES, catch_ffi, read_c_str_bounded,
};
use crate::ui_model_ffi::{EpsilonUiModel, EpsilonUiUpdateCallback};

/// Maximum UTF-8 byte length accepted for a Unix socket path (`PR-08`).
const MAX_SOCKET_PATH_BYTES: usize = 1024;

#[cfg(unix)]
mod unix_impl {
    use std::collections::BTreeMap;
    use std::ffi::c_void;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::sync::{Arc, Mutex as StdMutex};
    use std::time::Duration;

    use epsilon_proto::{RpcId, RpcOutcome, RpcRequest, RpcResponse, ServerFrame};
    use epsilon_ui_model::{ConnectionStatus, UiWireInput};
    use serde_json::Value;
    use tokio::io::{AsyncBufRead, AsyncBufReadExt, AsyncWriteExt, BufReader};
    use tokio::net::UnixStream;
    use tokio::sync::{mpsc, oneshot, watch};
    use tokio::task::JoinHandle;

    use crate::ffi_util::FfiError;
    use crate::ui_model_ffi::{EpsilonUiModel, EpsilonUiUpdateCallback, UiModelAttachment};

    /// Maximum NDJSON frame size matching `crates/epsilon-daemon/src/server.rs` (`16 MiB`).
    const MAX_FRAME_BYTES: usize = 16 * 1024 * 1024;

    /// Bounded capacity for outbound RPC request frames queued to the writer task.
    const OUTBOUND_QUEUE_CAPACITY: usize = 128;

    /// Bounded connect timeout for local Unix domain socket dial.
    const DEFAULT_CONNECT_TIMEOUT_MS: u64 = 5_000;

    /// Default & maximum RPC call timeouts matching `mesh_client.rs`.
    const DEFAULT_RPC_TIMEOUT_MS: u64 = 30_000;
    const MAX_RPC_TIMEOUT_MS: u64 = 300_000;

    #[derive(Default)]
    struct PendingState {
        waiters: BTreeMap<u64, oneshot::Sender<Result<RpcResponse, FfiError>>>,
        closed_reason: Option<String>,
    }

    struct LocalDaemonInner {
        next_id: AtomicU64,
        outbound_tx: mpsc::Sender<String>,
        pending: StdMutex<PendingState>,
        attachment: StdMutex<Option<Arc<UiModelAttachment>>>,
        close_tx: watch::Sender<bool>,
    }

    impl LocalDaemonInner {
        fn current_attachment(&self) -> Option<Arc<UiModelAttachment>> {
            self.attachment
                .lock()
                .ok()
                .and_then(|guard| guard.as_ref().map(Arc::clone))
        }

        fn current_connection_status(&self) -> ConnectionStatus {
            let guard = self
                .pending
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            match &guard.closed_reason {
                None => ConnectionStatus::Connected,
                Some(reason) => ConnectionStatus::Disconnected {
                    reason: reason.clone(),
                },
            }
        }

        fn mark_closed(&self, reason: String) {
            let (already_closed, waiters) = {
                let mut guard = self
                    .pending
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner());
                let already = guard.closed_reason.is_some();
                if !already {
                    guard.closed_reason = Some(reason.clone());
                }
                let drained = std::mem::take(&mut guard.waiters);
                (already, drained)
            };

            let _ = self.close_tx.send(true);

            for (_, tx) in waiters {
                let _ = tx.send(Err(FfiError::TransportError(reason.clone())));
            }

            if !already_closed && let Some(att) = self.current_attachment() {
                att.apply_wire(UiWireInput::ConnectionChanged {
                    peer_id: None,
                    status: ConnectionStatus::Disconnected { reason },
                    transport_path: None,
                });
            }
        }
    }

    /// Read one `\n`-delimited line into `out` strictly bounded to `max_bytes` so an oversized
    /// frame cannot trigger unbounded memory growth (`PR-08`).
    async fn read_bounded_line<R: AsyncBufRead + Unpin>(
        reader: &mut R,
        out: &mut Vec<u8>,
        max_bytes: usize,
    ) -> std::io::Result<usize> {
        out.clear();
        let mut total = 0usize;
        loop {
            let buf = reader.fill_buf().await?;
            if buf.is_empty() {
                return Ok(total);
            }
            if let Some(nl_idx) = buf.iter().position(|&b| b == b'\n') {
                let take = nl_idx + 1;
                if total.saturating_add(take) > max_bytes {
                    reader.consume(take);
                    return Ok(max_bytes + 1);
                }
                out.extend_from_slice(&buf[..take]);
                reader.consume(take);
                total += take;
                return Ok(total);
            }
            let available = buf.len();
            if total.saturating_add(available) > max_bytes {
                reader.consume(available);
                return Ok(max_bytes + 1);
            }
            out.extend_from_slice(buf);
            reader.consume(available);
            total += available;
        }
    }

    /// Fast, multiplexed local Unix domain socket JSON-RPC & event streaming client for
    /// `~/.epsilon/daemon.sock`.
    pub struct EpsilonLocalDaemonClient {
        inner: Arc<LocalDaemonInner>,
        runtime: Option<tokio::runtime::Runtime>,
        reader_task: Option<JoinHandle<()>>,
        writer_task: Option<JoinHandle<()>>,
    }

    impl EpsilonLocalDaemonClient {
        pub fn connect(socket_path: &str) -> Result<Self, FfiError> {
            let trimmed = socket_path.trim();
            if trimmed.is_empty() {
                return Err(FfiError::InvalidInput(
                    "socket_path must not be empty".to_owned(),
                ));
            }
            if trimmed.bytes().any(|b| b < 0x20 || b == 0x7f) {
                return Err(FfiError::InvalidInput(
                    "socket_path must not contain control characters".to_owned(),
                ));
            }
            let path = PathBuf::from(trimmed);

            let runtime = tokio::runtime::Builder::new_multi_thread()
                .worker_threads(2)
                .enable_all()
                .thread_name("epsilon-local-daemon")
                .build()
                .map_err(|err| {
                    FfiError::InternalState(format!("failed to build tokio runtime: {err}"))
                })?;

            let stream = runtime
                .block_on(async {
                    tokio::time::timeout(
                        Duration::from_millis(DEFAULT_CONNECT_TIMEOUT_MS),
                        UnixStream::connect(&path),
                    )
                    .await
                })
                .map_err(|_| {
                    FfiError::Timeout(format!(
                        "timed out connecting to local daemon socket after {DEFAULT_CONNECT_TIMEOUT_MS}ms"
                    ))
                })?
                .map_err(|err| {
                    FfiError::TransportError(format!(
                        "failed to connect to local daemon socket: {err}"
                    ))
                })?;

            let (read_half, mut write_half) = stream.into_split();
            let (outbound_tx, mut outbound_rx) = mpsc::channel::<String>(OUTBOUND_QUEUE_CAPACITY);
            let (close_tx, close_rx) = watch::channel(false);

            let inner = Arc::new(LocalDaemonInner {
                next_id: AtomicU64::new(1),
                outbound_tx,
                pending: StdMutex::new(PendingState::default()),
                attachment: StdMutex::new(None),
                close_tx,
            });

            let inner_writer = Arc::clone(&inner);
            let mut close_rx_writer = close_rx.clone();
            let writer_task = runtime.spawn(async move {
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
                                inner_writer.mark_closed("local daemon outbound channel closed".to_owned());
                                break;
                            };
                            if !line.ends_with('\n') {
                                line.push('\n');
                            }
                            if let Err(err) = write_half.write_all(line.as_bytes()).await {
                                inner_writer.mark_closed(format!("local daemon write failed: {err}"));
                                break;
                            }
                            if let Err(err) = write_half.flush().await {
                                inner_writer.mark_closed(format!("local daemon flush failed: {err}"));
                                break;
                            }
                        }
                    }
                }
            });

            let inner_reader = Arc::clone(&inner);
            let mut close_rx_reader = close_rx;
            let reader_task = runtime.spawn(async move {
                let mut buf_reader = BufReader::new(read_half);
                let mut line_buf = Vec::with_capacity(4096);
                loop {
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
                            inner_reader.mark_closed("local daemon closed connection".to_owned());
                            break;
                        }
                        Ok(n) if n > MAX_FRAME_BYTES => {
                            inner_reader.mark_closed(format!(
                                "local daemon frame exceeded maximum size ({MAX_FRAME_BYTES} bytes)"
                            ));
                            break;
                        }
                        Ok(_) => {
                            let trimmed = match std::str::from_utf8(&line_buf) {
                                Ok(s) => s.trim(),
                                Err(err) => {
                                    inner_reader.mark_closed(format!(
                                        "invalid UTF-8 local daemon frame: {err}"
                                    ));
                                    break;
                                }
                            };
                            if trimmed.is_empty() {
                                continue;
                            }
                            match serde_json::from_str::<ServerFrame>(trimmed) {
                                Ok(ServerFrame::Response(resp)) => {
                                    let waiter = match &resp.id {
                                        RpcId::Number(num) => inner_reader
                                            .pending
                                            .lock()
                                            .ok()
                                            .and_then(|mut st| st.waiters.remove(num)),
                                        RpcId::String(_) => None,
                                    };
                                    if let Some(tx) = waiter {
                                        let _ = tx.send(Ok(resp));
                                    } else if let Some(att) = inner_reader.current_attachment() {
                                        att.apply_wire(UiWireInput::ServerFrame {
                                            peer_id: None,
                                            frame: ServerFrame::Response(resp),
                                        });
                                    }
                                }
                                Ok(ServerFrame::Event(env)) => {
                                    if let Some(att) = inner_reader.current_attachment() {
                                        att.apply_wire(UiWireInput::ServerFrame {
                                            peer_id: None,
                                            frame: ServerFrame::Event(env),
                                        });
                                    }
                                }
                                Err(err) => {
                                    inner_reader.mark_closed(format!(
                                        "malformed ServerFrame from local daemon: {err}"
                                    ));
                                    break;
                                }
                            }
                        }
                        Err(err) => {
                            inner_reader.mark_closed(format!("local daemon read failed: {err}"));
                            break;
                        }
                    }
                }
            });

            Ok(Self {
                inner,
                runtime: Some(runtime),
                reader_task: Some(reader_task),
                writer_task: Some(writer_task),
            })
        }

        pub fn rpc_call(
            &self,
            method: &str,
            params_json: &str,
            timeout_ms: u64,
        ) -> Result<Value, FfiError> {
            let method = method.trim();
            if method.is_empty() {
                return Err(FfiError::InvalidInput(
                    "RPC method must not be empty".to_owned(),
                ));
            }
            let params: Value = if params_json.trim().is_empty() {
                serde_json::json!({})
            } else {
                serde_json::from_str(params_json).map_err(|err| {
                    FfiError::InvalidJson(format!("invalid RPC params JSON: {err}"))
                })?
            };

            let effective_timeout_ms = if timeout_ms == 0 {
                DEFAULT_RPC_TIMEOUT_MS
            } else {
                timeout_ms.min(MAX_RPC_TIMEOUT_MS)
            };

            let rt = self.runtime.as_ref().ok_or_else(|| {
                FfiError::InternalState("local daemon runtime shut down".to_owned())
            })?;

            let req_id = self.inner.next_id.fetch_add(1, Ordering::Relaxed);
            let req = RpcRequest {
                id: RpcId::Number(req_id),
                method: method.to_owned(),
                params,
            };
            let serialized = serde_json::to_string(&req).map_err(|err| {
                FfiError::InvalidJson(format!("failed to serialize RpcRequest: {err}"))
            })?;

            let (tx, rx) = oneshot::channel();
            {
                let mut guard = self
                    .inner
                    .pending
                    .lock()
                    .map_err(|_| FfiError::InternalState("pending lock poisoned".to_owned()))?;
                if let Some(reason) = &guard.closed_reason {
                    return Err(FfiError::NotConnected(reason.clone()));
                }
                guard.waiters.insert(req_id, tx);
            }

            let inner_for_call = Arc::clone(&self.inner);
            let response = rt.block_on(async move {
                let send_res = tokio::time::timeout(
                    Duration::from_millis(effective_timeout_ms),
                    inner_for_call.outbound_tx.send(serialized),
                )
                .await;

                match send_res {
                    Ok(Ok(())) => {}
                    Ok(Err(_)) => {
                        if let Ok(mut guard) = inner_for_call.pending.lock() {
                            guard.waiters.remove(&req_id);
                        }
                        return Err(FfiError::NotConnected(
                            "local daemon connection closed".to_owned(),
                        ));
                    }
                    Err(_) => {
                        if let Ok(mut guard) = inner_for_call.pending.lock() {
                            guard.waiters.remove(&req_id);
                        }
                        return Err(FfiError::Timeout(format!(
                            "timed out queueing RPC '{method}' after {effective_timeout_ms}ms"
                        )));
                    }
                }

                match tokio::time::timeout(Duration::from_millis(effective_timeout_ms), rx).await {
                    Ok(Ok(Ok(resp))) => Ok(resp),
                    Ok(Ok(Err(err))) => Err(err),
                    Ok(Err(_)) => Err(FfiError::TransportError(
                        "local daemon connection closed while awaiting response".to_owned(),
                    )),
                    Err(_) => {
                        if let Ok(mut guard) = inner_for_call.pending.lock() {
                            guard.waiters.remove(&req_id);
                        }
                        Err(FfiError::Timeout(format!(
                            "local daemon RPC '{method}' timed out after {effective_timeout_ms}ms"
                        )))
                    }
                }
            })?;

            match response.outcome {
                RpcOutcome::Ok(val) => Ok(val),
                RpcOutcome::Err(err) => Err(FfiError::RpcError {
                    rpc_code: err.code,
                    message: err.message,
                    data: err.data,
                }),
            }
        }

        pub fn attach_ui_model(
            &self,
            ui_model: Option<&EpsilonUiModel>,
            callback: EpsilonUiUpdateCallback,
            user_ctx: *mut c_void,
        ) -> Result<(), FfiError> {
            let new_att = match ui_model {
                Some(model) => Some(Arc::new(UiModelAttachment::new(
                    model,
                    "epsilon-local-ui-cb",
                    callback,
                    user_ctx,
                )?)),
                None => None,
            };

            let old_att = {
                let mut guard = self.inner.attachment.lock().map_err(|_| {
                    FfiError::InternalState("local daemon attachment lock poisoned".to_owned())
                })?;
                std::mem::replace(&mut *guard, new_att.clone())
            };

            // Shut down previous attachment AFTER releasing the lock so its callback thread joins
            // cleanly before returning (zero callbacks on old `user_ctx` after re-attach/detach).
            if let Some(old) = old_att {
                old.shutdown();
            }

            if let Some(att) = new_att {
                let status = self.inner.current_connection_status();
                att.apply_wire(UiWireInput::ConnectionChanged {
                    peer_id: None,
                    status,
                    transport_path: None,
                });
            }

            Ok(())
        }
    }

    impl Drop for EpsilonLocalDaemonClient {
        fn drop(&mut self) {
            // 1. Signal cancellation and abort reader/writer tasks.
            let _ = self.inner.close_tx.send(true);
            if let Some(task) = self.reader_task.take() {
                task.abort();
            }
            if let Some(task) = self.writer_task.take() {
                task.abort();
            }

            // 2. Shut down Tokio runtime so ZERO tasks can touch `attachment` after this line.
            if let Some(rt) = self.runtime.take() {
                rt.shutdown_timeout(Duration::from_secs(2));
            }

            // 3. Detach and join the serial UI callback thread BEFORE returning so zero callbacks
            //    can ever fire on `user_ctx` after `epsilon_local_daemon_free` completes.
            let old_att = self
                .inner
                .attachment
                .lock()
                .ok()
                .and_then(|mut slot| slot.take());
            if let Some(att) = old_att {
                att.shutdown();
            }
        }
    }
}

#[cfg(not(unix))]
mod non_unix_impl {
    use std::ffi::c_void;

    use serde_json::Value;

    use crate::ffi_util::FfiError;
    use crate::ui_model_ffi::{EpsilonUiModel, EpsilonUiUpdateCallback};

    pub struct EpsilonLocalDaemonClient;

    impl EpsilonLocalDaemonClient {
        pub fn connect(_socket_path: &str) -> Result<Self, FfiError> {
            Err(FfiError::TransportError(
                "local Unix domain socket transport is only supported on Unix platforms".to_owned(),
            ))
        }

        pub fn rpc_call(
            &self,
            _method: &str,
            _params_json: &str,
            _timeout_ms: u64,
        ) -> Result<Value, FfiError> {
            Err(FfiError::TransportError(
                "local Unix domain socket transport is only supported on Unix platforms".to_owned(),
            ))
        }

        pub fn attach_ui_model(
            &self,
            _ui_model: Option<&EpsilonUiModel>,
            _callback: EpsilonUiUpdateCallback,
            _user_ctx: *mut c_void,
        ) -> Result<(), FfiError> {
            Err(FfiError::TransportError(
                "local Unix domain socket transport is only supported on Unix platforms".to_owned(),
            ))
        }
    }
}

#[cfg(unix)]
pub use unix_impl::EpsilonLocalDaemonClient;

#[cfg(not(unix))]
pub use non_unix_impl::EpsilonLocalDaemonClient;

// ---------------------------------------------------------------------------
// C-ABI Entrypoints for `EpsilonLocalDaemonClient`
// ---------------------------------------------------------------------------

unsafe fn local_daemon_ref<'a>(
    handle: *const EpsilonLocalDaemonClient,
) -> Result<&'a EpsilonLocalDaemonClient, FfiError> {
    if handle.is_null() {
        return Err(FfiError::NullPointer(
            "local daemon handle pointer must not be null".to_owned(),
        ));
    }
    // SAFETY: Caller guarantees `handle` is a valid, aligned, live `EpsilonLocalDaemonClient`.
    Ok(unsafe { &*handle })
}

/// Connect to a local per-user `epsilon-daemon` Unix domain socket (`~/.epsilon/daemon.sock`).
///
/// Returns NULL on NULL pointer, invalid UTF-8, invalid/oversized path, connection failure,
/// timeout, or caught panic. Destroy the returned handle exactly once with
/// [`epsilon_local_daemon_free`].
///
/// # Safety
/// If `socket_path` is non-NULL, it must point to readable NUL-terminated UTF-8 bytes
/// (scanned at most `MAX_SOCKET_PATH_BYTES + 1` bytes).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn epsilon_local_daemon_connect(
    socket_path: *const c_char,
) -> *mut EpsilonLocalDaemonClient {
    let result = panic::catch_unwind(AssertUnwindSafe(|| {
        // SAFETY: `read_c_str_bounded` checks NULL and bounds scanning.
        let path_str =
            unsafe { read_c_str_bounded(socket_path, MAX_SOCKET_PATH_BYTES, "socket_path") }
                .ok()?;
        let client = EpsilonLocalDaemonClient::connect(path_str).ok()?;
        Some(Box::into_raw(Box::new(client)))
    }));
    match result {
        Ok(Some(ptr)) => ptr,
        _ => ptr::null_mut(),
    }
}

/// Safely tear down and destroy an [`EpsilonLocalDaemonClient`] handle, cancelling background
/// tasks, shutting down the owned Tokio runtime, and joining the serial UI callback thread BEFORE
/// returning. NULL-safe no-op.
///
/// # Safety
/// If `handle` is non-NULL, it must have been returned by [`epsilon_local_daemon_connect`], must
/// not have been freed previously, and must not race with concurrent calls on the same handle.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn epsilon_local_daemon_free(handle: *mut EpsilonLocalDaemonClient) {
    if handle.is_null() {
        return;
    }
    let _ = panic::catch_unwind(AssertUnwindSafe(|| {
        // SAFETY: Caller transfers exclusive ownership of the Box created in connect.
        drop(unsafe { Box::from_raw(handle) });
    }));
}

/// Execute a correlated JSON-RPC call over the local daemon Unix domain socket
/// (`timeout_ms == 0` uses default 30000ms).
///
/// Returns `{"ok":true,"data":<result>}` or structured error envelope
/// `{"ok":false,"error":{"code":"...","message":"...","rpc_code":...,"data":...}}`.
/// Free return value with `epsilon_mobile_string_free`.
///
/// # Safety
/// - `handle` must be NULL or a live pointer returned by [`epsilon_local_daemon_connect`].
/// - `method` and `params_json` must be NULL or readable NUL-terminated UTF-8 bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn epsilon_local_daemon_rpc_call(
    handle: *mut EpsilonLocalDaemonClient,
    method: *const c_char,
    params_json: *const c_char,
    timeout_ms: u64,
) -> *mut c_char {
    catch_ffi(|| {
        // SAFETY: `local_daemon_ref` checks NULL; caller guarantees liveness during call.
        let client = unsafe { local_daemon_ref(handle) }?;
        // SAFETY: bounded C-string reads check NULL.
        let method_str = unsafe { read_c_str_bounded(method, MAX_SHORT_TOKEN_BYTES, "method") }?;
        let params_str =
            unsafe { read_c_str_bounded(params_json, MAX_JSON_INPUT_BYTES, "params_json") }?;
        client.rpc_call(method_str, params_str, timeout_ms)
    })
}

/// Attach (or detach when `ui_model == NULL`) an [`EpsilonUiModel`] to this local daemon client so
/// inbound `ServerFrame`s and `ConnectionChanged` lifecycle transitions stream directly into
/// `ui_model` with serial coalesced callback notifications on `callback(dirty_mask, effects_json, user_ctx)`.
///
/// Returns `0` on success, `-1` if `handle` is NULL, or `-2` on internal error/panic.
///
/// # Safety
/// - `handle` must be NULL or a live pointer returned by [`epsilon_local_daemon_connect`].
/// - `ui_model` must be NULL (to detach) or a live pointer returned by `epsilon_ui_create`.
/// - If `callback` is non-NULL, `user_ctx` must remain valid and safe for serial background
///   callback invocations until detached or `epsilon_local_daemon_free(handle)` completes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn epsilon_local_daemon_attach_ui_model(
    handle: *mut EpsilonLocalDaemonClient,
    ui_model: *mut EpsilonUiModel,
    callback: EpsilonUiUpdateCallback,
    user_ctx: *mut c_void,
) -> i32 {
    if handle.is_null() {
        return -1;
    }
    let result = panic::catch_unwind(AssertUnwindSafe(|| {
        // SAFETY: `handle` checked non-NULL; caller guarantees liveness during call.
        let client = unsafe { &*handle };
        let model_opt = if ui_model.is_null() {
            None
        } else {
            // SAFETY: `ui_model` checked non-NULL; caller guarantees liveness during call.
            Some(unsafe { &*ui_model })
        };
        client.attach_ui_model(model_opt, callback, user_ctx)
    }));
    match result {
        Ok(Ok(())) => 0,
        _ => -2,
    }
}
