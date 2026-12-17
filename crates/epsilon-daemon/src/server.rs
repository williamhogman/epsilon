//! Per-user Unix domain socket server (`0600`) and generic async stream RPC server
//! (`serve_stream` for Unix sockets, `epsilon attach --stdio`, and tests; ADR 0005, PR-05, PR-08).

use std::collections::HashMap;
use std::io::{self, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use epsilon_core::CoreError;
use epsilon_proto::{
    DaemonEvent, EventEnvelope, EventScope, RpcError, RpcId, RpcRequest, RpcResponse, ServerFrame,
};
use serde::Deserialize;
use serde_json::{Value, json};
use thiserror::Error;
use tokio::io::{AsyncBufReadExt, AsyncRead, AsyncWrite, AsyncWriteExt, BufReader, BufWriter};
use tokio::net::UnixListener;
use tokio::sync::{broadcast, mpsc, watch};
use tokio::task::JoinHandle;
use tracing::{debug, warn};

use crate::events::scope_matches;
use crate::state::{DaemonConfig, DaemonState};

/// Proposed maximum single JSON-RPC frame size (16 MiB) to fail closed against unbounded lines.
pub(crate) const MAX_FRAME_BYTES: usize = 16 * 1024 * 1024;

/// Bounded grace window for background supervisors (including the task-exit router draining
/// already-buffered exit notifications) to exit cleanly on shutdown before aborting.
const SUPERVISOR_SHUTDOWN_GRACE: std::time::Duration = std::time::Duration::from_secs(2);

/// Errors returned while binding, validating, or running the daemon server.
#[derive(Debug, Error)]
pub enum DaemonError {
    #[error("daemon already running on socket '{}' (pid: {pid:?})", socket_path.display())]
    AlreadyRunning {
        socket_path: PathBuf,
        pid: Option<u32>,
    },

    #[error("daemon core error: {0}")]
    Core(#[from] CoreError),

    #[error("daemon I/O error: {0}")]
    Io(#[from] io::Error),
}

/// Convenience result alias for daemon server operations.
pub type DaemonResult<T> = Result<T, DaemonError>;

/// Handle allowing external callers or signal handlers to stop a running [`DaemonServer`].
#[derive(Clone)]
pub struct ShutdownHandle {
    tx: watch::Sender<bool>,
}

impl ShutdownHandle {
    /// Request graceful daemon shutdown.
    pub fn shutdown(&self) {
        let _ = self.tx.send(true);
    }
}

/// Handle to a background-spawned [`DaemonServer`].
pub struct RunningDaemon {
    socket_path: PathBuf,
    state: Arc<DaemonState>,
    shutdown: ShutdownHandle,
    join: JoinHandle<DaemonResult<()>>,
}

impl RunningDaemon {
    pub fn socket_path(&self) -> &Path {
        &self.socket_path
    }

    pub fn state(&self) -> Arc<DaemonState> {
        Arc::clone(&self.state)
    }

    pub fn shutdown_handle(&self) -> ShutdownHandle {
        self.shutdown.clone()
    }

    /// Gracefully shut down the daemon server and await cleanup of socket/lock files.
    pub async fn shutdown(self) -> DaemonResult<()> {
        self.shutdown.shutdown();
        match self.join.await {
            Ok(res) => res,
            Err(err) => Err(DaemonError::Io(io::Error::other(format!(
                "daemon server task panicked: {err}"
            )))),
        }
    }
}

/// Exclusive advisory lockfile guard held for the entire lifetime of a [`DaemonServer`].
struct DaemonLockGuard {
    socket_path: PathBuf,
    lock_path: PathBuf,
    owner_pid: u32,
    socket_bound: bool,
    cleaned: bool,
    #[cfg(unix)]
    _lock_file: std::fs::File,
}

impl DaemonLockGuard {
    fn mark_socket_bound(&mut self) {
        self.socket_bound = true;
    }

    fn cleanup(&mut self) {
        if self.cleaned {
            return;
        }
        self.cleaned = true;
        let pid_matches = read_pid_lockfile(&self.lock_path) == Some(self.owner_pid);
        if self.socket_bound && pid_matches {
            let _ = std::fs::remove_file(&self.socket_path);
        }
        if pid_matches {
            let _ = std::fs::remove_file(&self.lock_path);
        }
    }
}

impl Drop for DaemonLockGuard {
    fn drop(&mut self) {
        self.cleanup();
    }
}

/// Per-user persistent Unix-socket RPC daemon (`~/.epsilon/daemon.sock`, ADR 0005).
pub struct DaemonServer {
    config: DaemonConfig,
    listener: UnixListener,
    lock_guard: DaemonLockGuard,
    state: Arc<DaemonState>,
    shutdown_tx: watch::Sender<bool>,
    shutdown_rx: watch::Receiver<bool>,
    supervisors: Vec<JoinHandle<()>>,
}

impl DaemonServer {
    /// Prepare `~/.epsilon` (`0700`), acquire the exclusive lockfile (`flock`), verify/clean any
    /// stale socket, bind the Unix domain socket (`0600`), initialize [`DaemonState`], and start
    /// reactive supervisors.
    pub async fn bind(config: DaemonConfig) -> DaemonResult<Self> {
        config.validate()?;

        prepare_daemon_dirs(&config)?;
        let mut lock_guard = acquire_lock_and_clean_stale_socket(&config)?;

        let listener = UnixListener::bind(&config.socket_path)?;
        lock_guard.mark_socket_bound();
        set_owner_only_file_mode(&config.socket_path)?;

        let (state, task_exit_rx) = match DaemonState::initialize(config.clone()).await {
            Ok(pair) => pair,
            Err(err) => {
                lock_guard.cleanup();
                return Err(DaemonError::Core(err));
            }
        };

        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let supervisors = state.start_background_supervisors(task_exit_rx, shutdown_rx.clone());

        Ok(Self {
            config,
            listener,
            lock_guard,
            state,
            shutdown_tx,
            shutdown_rx,
            supervisors,
        })
    }

    pub fn state(&self) -> Arc<DaemonState> {
        Arc::clone(&self.state)
    }

    pub fn socket_path(&self) -> &Path {
        &self.config.socket_path
    }

    pub fn shutdown_handle(&self) -> ShutdownHandle {
        ShutdownHandle {
            tx: self.shutdown_tx.clone(),
        }
    }

    /// Spawn the server accept loop onto the current Tokio runtime and return a [`RunningDaemon`]
    /// control handle.
    pub fn spawn(self) -> RunningDaemon {
        let socket_path = self.config.socket_path.clone();
        let state = Arc::clone(&self.state);
        let shutdown = self.shutdown_handle();
        let join = tokio::spawn(async move { self.serve().await });
        RunningDaemon {
            socket_path,
            state,
            shutdown,
            join,
        }
    }

    /// Run the multi-client Unix socket accept loop until shutdown is requested.
    pub async fn serve(self) -> DaemonResult<()> {
        let Self {
            config: _,
            listener,
            mut lock_guard,
            state,
            shutdown_tx,
            mut shutdown_rx,
            supervisors,
        } = self;

        let mut client_tasks: Vec<JoinHandle<()>> = Vec::new();

        loop {
            tokio::select! {
                accepted = listener.accept() => {
                    match accepted {
                        Ok((stream, _addr)) => {
                            let state = Arc::clone(&state);
                            let handle = tokio::spawn(async move {
                                let (reader, writer) = stream.into_split();
                                if let Err(err) = serve_stream(state, reader, writer).await {
                                    debug!("RPC client stream ended with I/O error: {err}");
                                }
                            });
                            client_tasks.retain(|h| !h.is_finished());
                            client_tasks.push(handle);
                        }
                        Err(err) => {
                            warn!("UnixListener accept error: {err}");
                        }
                    }
                }
                changed = shutdown_rx.changed() => {
                    if changed.is_err() || *shutdown_rx.borrow() {
                        break;
                    }
                }
            }
        }

        // Strict clean shutdown ordering ([D63]):
        // 1. Close listener immediately so no new RPC connections are accepted.
        drop(listener);
        // 2. Signal supervisors to exit cleanly (draining any already-buffered task exits)
        //    within a bounded grace window before stopping active RPC client tasks and flushing.
        let _ = shutdown_tx.send(true);
        let supervisor_deadline = tokio::time::Instant::now() + SUPERVISOR_SHUTDOWN_GRACE;
        for mut handle in supervisors {
            let remaining =
                supervisor_deadline.saturating_duration_since(tokio::time::Instant::now());
            if remaining.is_zero() {
                handle.abort();
                let _ = handle.await;
                continue;
            }
            if tokio::time::timeout(remaining, &mut handle).await.is_err() {
                warn!("daemon supervisor did not exit within shutdown grace window; aborting");
                handle.abort();
                let _ = handle.await;
            }
        }
        for handle in client_tasks {
            handle.abort();
            let _ = handle.await;
        }
        // 3. Flush drain revive manifest (if draining) and shut down all MCP pools.
        state.shutdown().await;
        // 4. Remove socket & lockfile while still holding the flock, then explicitly drop the
        //    lock guard so the flock FD is released BEFORE `serve()` returns / process exits.
        lock_guard.cleanup();
        drop(lock_guard);
        Ok(())
    }
}

fn prepare_daemon_dirs(config: &DaemonConfig) -> io::Result<()> {
    std::fs::create_dir_all(&config.home_dir)?;
    set_owner_only_dir_mode(&config.home_dir)?;

    std::fs::create_dir_all(&config.sessions_dir)?;
    std::fs::create_dir_all(&config.swarms_dir)?;
    std::fs::create_dir_all(&config.logs_dir)?;

    if let Some(parent) = config.socket_path.parent()
        && !parent.as_os_str().is_empty()
    {
        std::fs::create_dir_all(parent)?;
        set_owner_only_dir_mode(parent)?;
    }
    if let Some(parent) = config.lock_path.parent()
        && !parent.as_os_str().is_empty()
    {
        std::fs::create_dir_all(parent)?;
        set_owner_only_dir_mode(parent)?;
    }
    Ok(())
}

#[cfg(unix)]
fn acquire_lock_and_clean_stale_socket(config: &DaemonConfig) -> DaemonResult<DaemonLockGuard> {
    use std::os::unix::fs::OpenOptionsExt;
    use std::os::unix::io::AsRawFd;

    let mut lock_file = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .mode(0o600)
        .open(&config.lock_path)?;
    set_owner_only_file_mode(&config.lock_path)?;

    // SAFETY: `lock_file.as_raw_fd()` is a valid open file descriptor owned by `lock_file`.
    let rc = unsafe { libc::flock(lock_file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) };
    if rc != 0 {
        let err = io::Error::last_os_error();
        if err.kind() == io::ErrorKind::WouldBlock
            || err.raw_os_error() == Some(libc::EWOULDBLOCK)
            || err.raw_os_error() == Some(libc::EAGAIN)
        {
            return Err(DaemonError::AlreadyRunning {
                socket_path: config.socket_path.clone(),
                pid: read_pid_lockfile(&config.lock_path),
            });
        }
        return Err(DaemonError::Io(err));
    }

    // Only probe/remove stale socket AFTER holding the exclusive flock!
    if std::fs::symlink_metadata(&config.socket_path).is_ok() {
        match std::os::unix::net::UnixStream::connect(&config.socket_path) {
            Ok(_stream) => {
                return Err(DaemonError::AlreadyRunning {
                    socket_path: config.socket_path.clone(),
                    pid: read_pid_lockfile(&config.lock_path),
                });
            }
            Err(err) if err.kind() == io::ErrorKind::NotFound => {}
            Err(err) if err.kind() == io::ErrorKind::ConnectionRefused => {
                // Confirmed stale socket from a prior crash -> safe to unlink under flock.
                std::fs::remove_file(&config.socket_path)?;
            }
            Err(err) => {
                // Fail closed on unexpected errors (for example PermissionDenied).
                return Err(DaemonError::Io(err));
            }
        }
    }

    let owner_pid = std::process::id();
    lock_file.set_len(0)?;
    lock_file.seek(SeekFrom::Start(0))?;
    writeln!(lock_file, "{owner_pid}")?;
    lock_file.flush()?;

    Ok(DaemonLockGuard {
        socket_path: config.socket_path.clone(),
        lock_path: config.lock_path.clone(),
        owner_pid,
        socket_bound: false,
        cleaned: false,
        _lock_file: lock_file,
    })
}

#[cfg(not(unix))]
fn acquire_lock_and_clean_stale_socket(config: &DaemonConfig) -> DaemonResult<DaemonLockGuard> {
    let owner_pid = std::process::id();
    std::fs::write(&config.lock_path, format!("{owner_pid}\n"))?;
    if config.socket_path.exists() {
        let _ = std::fs::remove_file(&config.socket_path);
    }
    Ok(DaemonLockGuard {
        socket_path: config.socket_path.clone(),
        lock_path: config.lock_path.clone(),
        owner_pid,
        socket_bound: false,
        cleaned: false,
    })
}

fn read_pid_lockfile(path: &Path) -> Option<u32> {
    std::fs::read_to_string(path)
        .ok()
        .and_then(|s| s.trim().parse::<u32>().ok())
}

#[cfg(unix)]
fn set_owner_only_dir_mode(path: &Path) -> io::Result<()> {
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o700))
}

#[cfg(not(unix))]
fn set_owner_only_dir_mode(_path: &Path) -> io::Result<()> {
    Ok(())
}

#[cfg(unix)]
fn set_owner_only_file_mode(path: &Path) -> io::Result<()> {
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))
}

#[cfg(not(unix))]
fn set_owner_only_file_mode(_path: &Path) -> io::Result<()> {
    Ok(())
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct SubscribeParams {
    #[serde(default = "default_event_scope")]
    scope: EventScope,
    #[serde(default)]
    after_seq: Option<u64>,
    /// When `true` and subscribing to `EventScope::Session(_)`, abort any prior `Session(_)`
    /// subscription on this connection so background chats don't leak forwarders (`BE-7`/`NET-4`).
    #[serde(default)]
    replace_session: bool,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct UnsubscribeParams {
    scope: EventScope,
}

fn default_event_scope() -> EventScope {
    EventScope::Global
}

/// Serve multiplexed newline-delimited JSON-RPC (`RpcRequest` -> `ServerFrame::{Response, Event}`)
/// over any async stream (`UnixStream`, `epsilon attach --stdio`, or in-memory `tokio::io::duplex`
/// in tests; ADR 0005, PR-05, PR-08).
pub async fn serve_stream<R, W>(state: Arc<DaemonState>, reader: R, writer: W) -> io::Result<()>
where
    R: AsyncRead + Unpin + Send + 'static,
    W: AsyncWrite + Unpin + Send + 'static,
{
    let (frame_tx, mut frame_rx) = mpsc::unbounded_channel::<ServerFrame>();

    let writer_task = tokio::spawn(async move {
        let mut writer = BufWriter::with_capacity(64 * 1024, writer);
        let mut buf = Vec::with_capacity(4096);
        while let Some(first_frame) = frame_rx.recv().await {
            let mut next = Some(first_frame);
            let mut write_failed = false;
            while let Some(frame) = next {
                buf.clear();
                if let Err(err) = serde_json::to_writer(&mut buf, &frame) {
                    warn!("failed to serialize ServerFrame: {err}");
                } else {
                    buf.push(b'\n');
                    if writer.write_all(&buf).await.is_err() {
                        write_failed = true;
                        break;
                    }
                }
                next = frame_rx.try_recv().ok();
            }
            if write_failed || writer.flush().await.is_err() {
                break;
            }
        }
    });

    let mut buf_reader = BufReader::with_capacity(64 * 1024, reader);
    let mut line_buf = Vec::with_capacity(4096);
    let mut sub_tasks: HashMap<EventScope, JoinHandle<()>> = HashMap::new();
    let mut rpc_tasks: Vec<JoinHandle<()>> = Vec::new();

    loop {
        line_buf.clear();
        let bytes_read = read_bounded_line(&mut buf_reader, &mut line_buf, MAX_FRAME_BYTES).await?;
        if bytes_read == 0 {
            break;
        }
        if bytes_read > MAX_FRAME_BYTES {
            let err_frame = ServerFrame::Response(RpcResponse::err(
                RpcId::Number(0),
                RpcError::new(
                    RpcError::INVALID_REQUEST,
                    format!("RPC frame exceeded maximum size ({MAX_FRAME_BYTES} bytes)"),
                ),
            ));
            let _ = frame_tx.send(err_frame);
            continue;
        }

        let raw = match std::str::from_utf8(&line_buf) {
            Ok(s) => s.trim(),
            Err(err) => {
                let _ = frame_tx.send(ServerFrame::Response(RpcResponse::err(
                    RpcId::Number(0),
                    RpcError::new(RpcError::PARSE_ERROR, format!("invalid UTF-8 frame: {err}")),
                )));
                continue;
            }
        };

        if raw.is_empty() {
            continue;
        }

        let req = match parse_rpc_request_frame(raw) {
            Ok(req) => req,
            Err(err_resp) => {
                if frame_tx.send(ServerFrame::Response(err_resp)).is_err() {
                    break;
                }
                continue;
            }
        };

        if req.method == "events.unsubscribe" {
            let parsed: Result<UnsubscribeParams, _> = serde_json::from_value(req.params);
            let resp = match parsed {
                Ok(unsub) => {
                    let removed = if let Some(handle) = sub_tasks.remove(&unsub.scope) {
                        handle.abort();
                        true
                    } else {
                        false
                    };
                    RpcResponse::ok(
                        req.id,
                        json!({ "unsubscribed": removed, "scope": unsub.scope }),
                    )
                }
                Err(err) => RpcResponse::err(
                    req.id,
                    RpcError::new(
                        RpcError::INVALID_PARAMS,
                        format!("invalid events.unsubscribe params: {err}"),
                    ),
                ),
            };
            if frame_tx.send(ServerFrame::Response(resp)).is_err() {
                break;
            }
            continue;
        }

        if req.method == "events.subscribe" {
            let params_val = if req.params.is_null() {
                json!({})
            } else {
                req.params
            };
            let parsed: Result<SubscribeParams, _> = serde_json::from_value(params_val);
            match parsed {
                Ok(sub_params) => {
                    let replace_session = sub_params.replace_session;
                    let prepared = state
                        .subscribe_with_snapshot(sub_params.scope, sub_params.after_seq)
                        .await;
                    let ack = json!({
                        "subscribed": true,
                        "scope": prepared.scope,
                        "latest_seq": prepared.latest_seq,
                        "replayed": prepared.replay_events.len(),
                        "snapshot_required": prepared.snapshot.is_some(),
                    });

                    // 1. Send subscribe acknowledgement response first.
                    if frame_tx
                        .send(ServerFrame::Response(RpcResponse::ok(req.id, ack)))
                        .is_err()
                    {
                        break;
                    }

                    // 2. Synchronously enqueue either SnapshotCatchUp or every replayed event
                    //    onto the single FIFO writer channel BEFORE spawning the live forwarder.
                    if let Some(snapshot) = prepared.snapshot {
                        let catch_up = EventEnvelope {
                            seq: prepared.latest_seq,
                            scope: prepared.scope.clone(),
                            event: DaemonEvent::SnapshotCatchUp {
                                scope: prepared.scope.clone(),
                                latest_seq: prepared.latest_seq,
                                snapshot,
                            },
                        };
                        if frame_tx.send(ServerFrame::event(catch_up)).is_err() {
                            break;
                        }
                    } else {
                        let mut failed = false;
                        for env in prepared.replay_events {
                            if frame_tx.send(ServerFrame::event(env)).is_err() {
                                failed = true;
                                break;
                            }
                        }
                        if failed {
                            break;
                        }
                    }

                    // 3. Stream live events with `seq > last_sent_seq` concurrently, deduplicating
                    //    any entries already reflected in the catch-up snapshot.
                    let tx_live = frame_tx.clone();
                    let state_live = Arc::clone(&state);
                    let scope = prepared.scope.clone();
                    let sub_scope_key = prepared.scope;
                    let mut rx = prepared.rx;
                    let mut last_sent_seq = prepared.latest_seq;
                    let mut dedup = prepared.dedup;
                    let handle = tokio::spawn(async move {
                        loop {
                            match rx.recv().await {
                                Ok(env) => {
                                    if env.seq <= last_sent_seq
                                        || !scope_matches(&scope, &env.scope)
                                    {
                                        continue;
                                    }
                                    last_sent_seq = env.seq;
                                    if dedup.is_duplicate(&env.event) {
                                        continue;
                                    }
                                    if tx_live.send(ServerFrame::event(env)).is_err() {
                                        break;
                                    }
                                }
                                Err(broadcast::error::RecvError::Lagged(_)) => {
                                    let catch_up_state = state_live.catch_up_snapshot(&scope).await;
                                    rx = catch_up_state.rx;
                                    last_sent_seq = catch_up_state.latest_seq;
                                    dedup = catch_up_state.dedup;
                                    let catch_up = EventEnvelope {
                                        seq: catch_up_state.latest_seq,
                                        scope: scope.clone(),
                                        event: DaemonEvent::SnapshotCatchUp {
                                            scope: scope.clone(),
                                            latest_seq: catch_up_state.latest_seq,
                                            snapshot: catch_up_state.snapshot,
                                        },
                                    };
                                    if tx_live.send(ServerFrame::event(catch_up)).is_err() {
                                        break;
                                    }
                                }
                                Err(broadcast::error::RecvError::Closed) => break,
                            }
                        }
                    });
                    sub_tasks.retain(|_, h| !h.is_finished());
                    if replace_session && matches!(sub_scope_key, EventScope::Session(_)) {
                        sub_tasks.retain(|k, h| {
                            if matches!(k, EventScope::Session(_)) {
                                h.abort();
                                false
                            } else {
                                true
                            }
                        });
                    }
                    if let Some(prev) = sub_tasks.insert(sub_scope_key, handle) {
                        prev.abort();
                    }
                }
                Err(err) => {
                    let resp = RpcResponse::err(
                        req.id,
                        RpcError::new(
                            RpcError::INVALID_PARAMS,
                            format!("invalid events.subscribe params: {err}"),
                        ),
                    );
                    if frame_tx.send(ServerFrame::Response(resp)).is_err() {
                        break;
                    }
                }
            }
            continue;
        }

        // Dispatch all other RPC requests concurrently so slow calls never block cancel/steer/ping.
        let state_req = Arc::clone(&state);
        let tx_req = frame_tx.clone();
        let handle = tokio::spawn(async move {
            let resp = state_req.handle_request(req).await;
            let _ = tx_req.send(ServerFrame::Response(resp));
        });
        rpc_tasks.retain(|h| !h.is_finished());
        rpc_tasks.push(handle);
    }

    // Client disconnected (or closed write half): stop streaming subscriptions immediately
    // WITHOUT stopping any remote turns, then drain any in-flight RPC responses cleanly.
    for (_, handle) in sub_tasks {
        handle.abort();
    }
    for handle in rpc_tasks {
        let _ = handle.await;
    }

    drop(frame_tx);
    let _ = writer_task.await;
    Ok(())
}

/// Strictly parse an incoming NDJSON frame as `RpcRequest` (`PR-08`).
fn parse_rpc_request_frame(raw: &str) -> Result<RpcRequest, RpcResponse> {
    // Fast path: deserialize `RpcRequest` in a single pass; fall back to `Value` only on error
    // to distinguish PARSE_ERROR vs INVALID_REQUEST and preserve request `id` (`BE-8`).
    if let Ok(req) = serde_json::from_str::<RpcRequest>(raw) {
        return Ok(req);
    }

    let value: Value = match serde_json::from_str(raw) {
        Ok(v) => v,
        Err(err) => {
            return Err(RpcResponse::err(
                RpcId::Number(0),
                RpcError::new(
                    RpcError::PARSE_ERROR,
                    format!("malformed JSON frame: {err}"),
                ),
            ));
        }
    };

    let extracted_id = value
        .get("id")
        .and_then(|v| serde_json::from_value::<RpcId>(v.clone()).ok())
        .unwrap_or(RpcId::Number(0));

    match serde_json::from_value::<RpcRequest>(value) {
        Ok(req) => Ok(req),
        Err(err) => Err(RpcResponse::err(
            extracted_id,
            RpcError::new(
                RpcError::INVALID_REQUEST,
                format!("invalid JSON-RPC request frame: {err}"),
            ),
        )),
    }
}

/// Read one `\n`-terminated line up to `max_bytes`; if a single line exceeds `max_bytes`, drain
/// through the next `\n` (or EOF) and return `max_bytes + 1` so the caller fails closed cleanly.
pub(crate) async fn read_bounded_line<R: AsyncRead + Unpin>(
    reader: &mut BufReader<R>,
    out: &mut Vec<u8>,
    max_bytes: usize,
) -> io::Result<usize> {
    let mut total = 0usize;
    let mut overflowed = false;

    loop {
        let available = reader.fill_buf().await?;
        if available.is_empty() {
            return Ok(if overflowed { max_bytes + 1 } else { total });
        }

        if let Some(pos) = available.iter().position(|&b| b == b'\n') {
            let chunk = &available[..=pos];
            if !overflowed && total + chunk.len() <= max_bytes {
                out.extend_from_slice(chunk);
            } else {
                overflowed = true;
            }
            total += chunk.len();
            reader.consume(pos + 1);
            return Ok(if overflowed { max_bytes + 1 } else { total });
        }

        let len = available.len();
        if !overflowed && total + len <= max_bytes {
            out.extend_from_slice(available);
        } else {
            overflowed = true;
        }
        total += len;
        reader.consume(len);
    }
}
