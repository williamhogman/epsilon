//! Per-user Unix domain socket server (`0600`) and generic async stream RPC server
//! (`serve_stream` for Unix sockets, `epsilon attach --stdio`, and tests; ADR 0005, PR-05, PR-08).

use std::collections::HashMap;
use std::io::{self, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;

use epsilon_core::CoreError;
use epsilon_proto::{
    DaemonEvent, EventEnvelope, EventScope, MESH_COS_PROVENANCE_PARAM_KEY, PeerId, RpcError, RpcId,
    RpcRequest, RpcResponse, ServerFrame,
};
use serde::Deserialize;
use serde_json::{Value, json};
use thiserror::Error;
use tokio::io::{
    AsyncBufReadExt, AsyncRead, AsyncWrite, AsyncWriteExt, BufReader, BufWriter, ReadBuf,
};
use tokio::net::UnixListener;
use tokio::sync::{broadcast, mpsc, watch};
use tokio::task::JoinHandle;
use tracing::{debug, warn};

use crate::events::scope_matches;
use crate::mesh_authz::{
    RemoteSubscriptionGuard, RemoteSubscriptionTracker, RpcCallerContext, VerifiedMeshPeer,
    check_and_strip_must_understand,
};
use crate::mesh_gateway::TunnelTarget;
use crate::state::{
    CallerIdentity, CallerKind, DEFAULT_SHUTDOWN_DRAIN_BUDGET_MS, DaemonConfig, DaemonState,
    error_codes, inject_mesh_cos_provenance_into_params,
};

/// Proposed maximum single JSON-RPC frame size (16 MiB) to fail closed against unbounded lines.
pub(crate) const MAX_FRAME_BYTES: usize = 16 * 1024 * 1024;

/// Bounded outbound frame queue capacity for remote `/epsilon/rpc/1` streams (`SEC-12`).
const REMOTE_STREAM_OUTBOUND_CAPACITY: usize = 512;

/// Maximum poll slice for remote certificate expiry checks so both real short-TTL certificates
/// and injected `ManualClock` advances tear down idle streams promptly (`SEC-08`).
const REMOTE_EXPIRY_CHECK_SLICE_MS: u64 = 50;

/// Bounded grace window for background supervisors (including the task-exit router draining
/// already-buffered exit notifications) to exit cleanly on shutdown before aborting.
const SUPERVISOR_SHUTDOWN_GRACE: std::time::Duration = std::time::Duration::from_secs(2);

/// Initial exponential backoff on transient `UnixListener::accept` errors (`EMFILE`, `ENFILE`,
/// `ECONNABORTED`, `ENOBUFS`) so FD exhaustion never pegs a Tokio worker in a 100% CPU tight loop
/// (initial provisional bound; `"TBD, measure first"`).
const ACCEPT_ERROR_BACKOFF_INITIAL: Duration = Duration::from_millis(10);

/// Maximum exponential backoff cap on repeated `UnixListener::accept` errors
/// (initial provisional bound; `"TBD, measure first"`).
const ACCEPT_ERROR_BACKOFF_MAX: Duration = Duration::from_millis(500);

pub(crate) fn next_accept_error_backoff(prev: Duration) -> Duration {
    if prev.is_zero() {
        ACCEPT_ERROR_BACKOFF_INITIAL
    } else {
        prev.saturating_mul(2).min(ACCEPT_ERROR_BACKOFF_MAX)
    }
}

/// Sleep for `backoff` after a transient accept error while remaining immediately responsive to
/// daemon shutdown. Returns `true` when shutdown was signaled.
pub(crate) async fn wait_accept_error_backoff(
    backoff: Duration,
    shutdown_rx: &mut watch::Receiver<bool>,
) -> bool {
    if *shutdown_rx.borrow() {
        return true;
    }
    tokio::select! {
        () = tokio::time::sleep(backoff) => false,
        changed = shutdown_rx.changed() => changed.is_err() || *shutdown_rx.borrow(),
    }
}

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
        let mut supervisors = state.start_background_supervisors(task_exit_rx, shutdown_rx.clone());

        match crate::loopback_ws::LoopbackWsHandle::bind_from_config(
            Arc::clone(&state),
            shutdown_rx.clone(),
        )
        .await
        {
            Ok(Some(ws_handle)) => {
                supervisors.push(ws_handle.into_task());
            }
            Ok(None) => {}
            Err(err) => {
                let _ = shutdown_tx.send(true);
                for h in supervisors {
                    h.abort();
                }
                lock_guard.cleanup();
                return Err(DaemonError::Io(err));
            }
        }

        state.start_configured_relay_tunnels().await;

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
        let mut accept_backoff = Duration::ZERO;

        loop {
            tokio::select! {
                accepted = listener.accept() => {
                    match accepted {
                        Ok((stream, _addr)) => {
                            accept_backoff = Duration::ZERO;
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
                            accept_backoff = next_accept_error_backoff(accept_backoff);
                            warn!(
                                "UnixListener accept error: {err}; backing off {}ms",
                                accept_backoff.as_millis()
                            );
                            if wait_accept_error_backoff(accept_backoff, &mut shutdown_rx).await {
                                break;
                            }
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

        // Strict clean shutdown ordering ([D63], `#7 §4.1 #3`, `F2-C7`, `INT-F2-06`):
        // 1. Close listener immediately so no new RPC connections are accepted.
        drop(listener);
        // 2. Await any in-flight `DrainController` (or initiate bounded shutdown drain) through
        //    Phase 3 (manifest fsync + process-group reap) BEFORE aborting `client_tasks` or
        //    calling `state.shutdown()`!
        let _ = state
            .drain
            .begin_or_await_for_shutdown(
                Arc::clone(&state),
                epsilon_proto::DrainPolicy::EvictStuckThenInterruptActive,
                DEFAULT_SHUTDOWN_DRAIN_BUDGET_MS,
            )
            .await;
        // 3. Signal supervisors to exit cleanly (draining any already-buffered task exits)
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

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct TunnelOpenParams {
    node: String,
}

fn default_event_scope() -> EventScope {
    EventScope::Global
}

#[derive(Clone)]
enum OutboundFrameSender {
    Unbounded(mpsc::UnboundedSender<ServerFrame>),
    Bounded(mpsc::Sender<ServerFrame>),
}

impl OutboundFrameSender {
    async fn send(&self, frame: ServerFrame) -> Result<(), ()> {
        match self {
            Self::Unbounded(tx) => tx.send(frame).map_err(|_| ()),
            Self::Bounded(tx) => tx.send(frame).await.map_err(|_| ()),
        }
    }
}

enum OutboundFrameReceiver {
    Unbounded(mpsc::UnboundedReceiver<ServerFrame>),
    Bounded(mpsc::Receiver<ServerFrame>),
}

impl OutboundFrameReceiver {
    async fn recv(&mut self) -> Option<ServerFrame> {
        match self {
            Self::Unbounded(rx) => rx.recv().await,
            Self::Bounded(rx) => rx.recv().await,
        }
    }

    fn try_recv(&mut self) -> Result<ServerFrame, mpsc::error::TryRecvError> {
        match self {
            Self::Unbounded(rx) => rx.try_recv(),
            Self::Bounded(rx) => rx.try_recv(),
        }
    }
}

/// Wrapper combining independent `AsyncRead` and `AsyncWrite` halves into a single bidirectional
/// stream for `tokio::io::copy_bidirectional`.
struct SplitIo<R, W> {
    reader: R,
    writer: W,
}

impl<R: AsyncRead + Unpin, W: Unpin> AsyncRead for SplitIo<R, W> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.reader).poll_read(cx, buf)
    }
}

impl<R: Unpin, W: AsyncWrite + Unpin> AsyncWrite for SplitIo<R, W> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.writer).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.writer).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.writer).poll_shutdown(cx)
    }
}

async fn wait_until_peer_revoked(
    state: &DaemonState,
    peer_id: &PeerId,
    rev_rx: &mut watch::Receiver<u64>,
) {
    loop {
        if rev_rx.changed().await.is_err() {
            // Transport shut down.
            return;
        }
        if let Ok(Some(store)) = state.load_persisted_peer_store().await
            && (store.is_peer_revoked(peer_id)
                || store.peers().get(peer_id).is_some_and(|r| r.revoked))
        {
            return;
        }
    }
}

/// Daemon-mediated JSON-RPC frame proxy for an authenticated active pinned Chief of Staff
/// opening a remote `/epsilon/rpc/1` mesh tunnel (`PR-08`, `[D58]`, ADR 0024).
///
/// Unlike raw `copy_bidirectional` for `HumanOperator`, every outbound NDJSON frame is parsed,
/// re-verified live against `caller_tokens` and `cos_registry`, stripped of any local
/// `caller_token`, checked against client `_mesh_cos_provenance` forgery, and stamped with
/// authoritative `_mesh_cos_provenance` + `_must_understand` before forwarding.
#[allow(clippy::too_many_arguments)]
async fn proxy_cos_mesh_tunnel<R, W>(
    state: Arc<DaemonState>,
    cos_identity: CallerIdentity,
    raw_caller_token: String,
    mut line_reader: BoundedLineReader<R>,
    raw_writer: W,
    mut rpc_stream: Box<epsilon_bus::AuthenticatedRpcStream>,
    target_peer_id: PeerId,
    mut local_rev_rx: watch::Receiver<u64>,
) -> io::Result<()>
where
    R: AsyncRead + Unpin + Send + 'static,
    W: AsyncWrite + Unpin + Send + 'static,
{
    let (local_out_tx, mut local_out_rx) =
        mpsc::channel::<Vec<u8>>(REMOTE_STREAM_OUTBOUND_CAPACITY);
    let local_writer_task: JoinHandle<io::Result<()>> = tokio::spawn(async move {
        let mut writer = BufWriter::with_capacity(64 * 1024, raw_writer);
        while let Some(frame_bytes) = local_out_rx.recv().await {
            writer.write_all(&frame_bytes).await?;
            while let Ok(more) = local_out_rx.try_recv() {
                writer.write_all(&more).await?;
            }
            writer.flush().await?;
        }
        Ok(())
    });

    let (remote_closed_tx, mut remote_closed_rx) = watch::channel(false);
    let inbound_tx = local_out_tx.clone();
    let mut remote_recv = BoundedLineReader::new(rpc_stream.recv, MAX_FRAME_BYTES);
    let inbound_task: JoinHandle<()> = tokio::spawn(async move {
        while let Ok(BoundedLine::Line(mut line)) = remote_recv.next_line().await {
            line.push(b'\n');
            if inbound_tx.send(line).await.is_err() {
                break;
            }
        }
        let _ = remote_closed_tx.send(true);
    });

    let send_local_err = |tx: &mpsc::Sender<Vec<u8>>, id: RpcId, err: RpcError| {
        let frame = ServerFrame::Response(RpcResponse::err(id, err));
        let mut bytes = serde_json::to_vec(&frame).unwrap_or_default();
        bytes.push(b'\n');
        let tx = tx.clone();
        async move { tx.send(bytes).await.is_ok() }
    };

    loop {
        enum ProxyEvent {
            LocalLine(io::Result<BoundedLine>),
            PeerRevoked,
            RemoteClosed,
        }

        let ev = tokio::select! {
            biased;
            _ = wait_until_peer_revoked(&state, &target_peer_id, &mut local_rev_rx) => ProxyEvent::PeerRevoked,
            changed = remote_closed_rx.changed() => {
                if changed.is_err() || *remote_closed_rx.borrow() {
                    ProxyEvent::RemoteClosed
                } else {
                    continue;
                }
            }
            res = line_reader.next_line() => ProxyEvent::LocalLine(res),
        };

        let line_buf = match ev {
            ProxyEvent::PeerRevoked | ProxyEvent::RemoteClosed => break,
            ProxyEvent::LocalLine(Ok(BoundedLine::Eof)) | ProxyEvent::LocalLine(Err(_)) => break,
            ProxyEvent::LocalLine(Ok(BoundedLine::TooLarge)) => {
                if !send_local_err(
                    &local_out_tx,
                    RpcId::Number(0),
                    RpcError::new(
                        RpcError::INVALID_REQUEST,
                        format!("RPC frame exceeded maximum size ({MAX_FRAME_BYTES} bytes)"),
                    ),
                )
                .await
                {
                    break;
                }
                continue;
            }
            ProxyEvent::LocalLine(Ok(BoundedLine::Line(buf))) => buf,
        };

        let raw = match std::str::from_utf8(&line_buf) {
            Ok(s) => s.trim(),
            Err(err) => {
                if !send_local_err(
                    &local_out_tx,
                    RpcId::Number(0),
                    RpcError::new(RpcError::PARSE_ERROR, format!("invalid UTF-8 frame: {err}")),
                )
                .await
                {
                    break;
                }
                continue;
            }
        };
        if raw.is_empty() {
            continue;
        }

        let mut req = match parse_rpc_request_frame(raw) {
            Ok(req) => req,
            Err(err_resp) => {
                let mut bytes =
                    serde_json::to_vec(&ServerFrame::Response(err_resp)).unwrap_or_default();
                bytes.push(b'\n');
                if local_out_tx.send(bytes).await.is_err() {
                    break;
                }
                continue;
            }
        };

        if matches!(
            req.method.as_str(),
            "events.subscribe" | "events.unsubscribe" | "mesh.tunnel.open"
        ) {
            if !send_local_err(
                &local_out_tx,
                req.id,
                RpcError::new(
                    error_codes::INVALID_STATE,
                    format!(
                        "method '{}' is forbidden over a CoS-mediated mesh tunnel (PR-08)",
                        req.method
                    ),
                ),
            )
            .await
            {
                break;
            }
            continue;
        }

        // Re-verify live that `raw_caller_token` is still active AND `CosRecord` is still enabled
        // and pinned to this local peer (catches mid-tunnel `cos.disable` / `cos.migrate` / `cos.fence`).
        let Some(live_id) = state
            .authenticate_caller_token(&raw_caller_token)
            .filter(|id| {
                id.session_id == cos_identity.session_id && id.scope_id == cos_identity.scope_id
            })
        else {
            let _ = send_local_err(
                &local_out_tx,
                req.id,
                RpcError::new(
                    error_codes::INVALID_STATE,
                    "CoS caller_token revoked mid-tunnel; closing remote mesh tunnel (PR-08)",
                ),
            )
            .await;
            break;
        };

        let live_prov = match state.build_local_cos_mesh_provenance(&live_id).await {
            Ok(p) => p,
            Err(err) => {
                let _ = send_local_err(&local_out_tx, req.id, err).await;
                break;
            }
        };

        if req.params.is_null() {
            req.params = json!({});
        }
        let Some(map) = req.params.as_object_mut() else {
            if !send_local_err(
                &local_out_tx,
                req.id,
                RpcError::new(
                    error_codes::INVALID_STATE,
                    "CoS mesh tunnel RPC params must be a JSON object",
                ),
            )
            .await
            {
                break;
            }
            continue;
        };

        if let Some(tok_val) = map.remove("caller_token")
            && !tok_val.is_null()
            && tok_val.as_str().map(str::trim) != Some(raw_caller_token.trim())
        {
            if !send_local_err(
                &local_out_tx,
                req.id,
                RpcError::new(
                    error_codes::INVALID_STATE,
                    "mismatched 'caller_token' supplied inside CoS-mediated mesh tunnel (PR-08)",
                ),
            )
            .await
            {
                break;
            }
            continue;
        }

        if map.contains_key(MESH_COS_PROVENANCE_PARAM_KEY) {
            if !send_local_err(
                &local_out_tx,
                req.id,
                RpcError::new(
                    error_codes::INVALID_STATE,
                    format!(
                        "client cannot forge '{MESH_COS_PROVENANCE_PARAM_KEY}' inside CoS-mediated mesh tunnel (PR-08)"
                    ),
                ),
            )
            .await
            {
                break;
            }
            continue;
        }

        if let Err(err) = inject_mesh_cos_provenance_into_params(&mut req.params, &live_prov) {
            if !send_local_err(&local_out_tx, req.id, err).await {
                break;
            }
            continue;
        }

        let mut stamped = match serde_json::to_vec(&req) {
            Ok(b) => b,
            Err(err) => {
                if !send_local_err(
                    &local_out_tx,
                    req.id,
                    RpcError::new(RpcError::INTERNAL_ERROR, err.to_string()),
                )
                .await
                {
                    break;
                }
                continue;
            }
        };
        stamped.push(b'\n');
        if rpc_stream.send.write_all(&stamped).await.is_err()
            || rpc_stream.send.flush().await.is_err()
        {
            break;
        }
    }

    inbound_task.abort();
    let _ = inbound_task.await;
    drop(local_out_tx);
    let _ = local_writer_task.await;
    Ok(())
}

/// Serve multiplexed newline-delimited JSON-RPC (`RpcRequest` -> `ServerFrame::{Response, Event}`)
/// over any trusted local async stream (`UnixStream`, `epsilon attach --stdio`, or in-memory
/// `tokio::io::duplex` in tests; ADR 0005, PR-05, PR-08).
pub async fn serve_stream<R, W>(state: Arc<DaemonState>, reader: R, writer: W) -> io::Result<()>
where
    R: AsyncRead + Unpin + Send + 'static,
    W: AsyncWrite + Unpin + Send + 'static,
{
    serve_stream_with_caller(state, RpcCallerContext::LocalUnix, reader, writer, None).await
}

/// Serve multiplexed newline-delimited JSON-RPC + streaming `events.subscribe` under an explicit
/// [`RpcCallerContext`], supporting local `mesh.tunnel.open` upgrade onto `/epsilon/rpc/1`,
/// receiver-enforced zero-trust PEP authorization, bounded remote outbound queues, and immediate
/// mid-stream revocation and certificate-expiry termination (`SEC-01..SEC-12`, ADR 0024).
pub async fn serve_stream_with_caller<R, W>(
    state: Arc<DaemonState>,
    caller: RpcCallerContext,
    reader: R,
    writer: W,
    mut revocation_rx: Option<watch::Receiver<u64>>,
) -> io::Result<()>
where
    R: AsyncRead + Unpin + Send + 'static,
    W: AsyncWrite + Unpin + Send + 'static,
{
    // Initial live verification for remote mesh peers before serving any frame (`SEC-02`).
    if let RpcCallerContext::MeshPeer(ref peer) = caller {
        // Subscribe strictly BEFORE verifying live peer status so any revocation racing
        // between `verify_mesh_peer_live` and the select loop cannot be missed (`SEC-02`).
        if revocation_rx.is_none() {
            revocation_rx = Some(state.subscribe_mesh_revocations());
        }
        if state.verify_mesh_peer_live(peer).await.is_err() {
            return Ok(());
        }
    }

    let (frame_tx, mut frame_rx) = match caller {
        RpcCallerContext::LocalUnix => {
            let (tx, rx) = mpsc::unbounded_channel::<ServerFrame>();
            (
                OutboundFrameSender::Unbounded(tx),
                OutboundFrameReceiver::Unbounded(rx),
            )
        }
        RpcCallerContext::MeshPeer(_) => {
            let (tx, rx) = mpsc::channel::<ServerFrame>(REMOTE_STREAM_OUTBOUND_CAPACITY);
            (
                OutboundFrameSender::Bounded(tx),
                OutboundFrameReceiver::Bounded(rx),
            )
        }
    };

    let (cancel_tx, mut cancel_rx) = watch::channel(false);

    let writer_task: JoinHandle<W> = tokio::spawn(async move {
        let mut writer = BufWriter::with_capacity(64 * 1024, writer);
        let mut buf = Vec::with_capacity(4096);
        loop {
            if *cancel_rx.borrow() {
                break;
            }
            let first_frame = tokio::select! {
                biased;
                changed = cancel_rx.changed() => {
                    if changed.is_err() || *cancel_rx.borrow() {
                        break;
                    }
                    continue;
                }
                maybe_frame = frame_rx.recv() => {
                    match maybe_frame {
                        Some(f) => f,
                        None => break,
                    }
                }
            };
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
        writer.into_inner()
    });

    let mut line_reader = BoundedLineReader::new(reader, MAX_FRAME_BYTES);
    let mut sub_tasks: HashMap<EventScope, JoinHandle<()>> = HashMap::new();
    let mut rpc_tasks: Vec<JoinHandle<()>> = Vec::new();
    let mut terminated_for_security = false;

    loop {
        let line_event = if let RpcCallerContext::MeshPeer(ref peer) = caller {
            let remaining_ms = peer
                .auth_node
                .expires_at_ms
                .saturating_sub(state.clock().now_ms());
            if remaining_ms == 0 {
                terminated_for_security = true;
                break;
            }
            let slice_ms = remaining_ms.clamp(1, REMOTE_EXPIRY_CHECK_SLICE_MS);
            let expiry_sleep = tokio::time::sleep(Duration::from_millis(slice_ms));
            tokio::pin!(expiry_sleep);

            enum LoopEvent {
                Line(io::Result<BoundedLine>),
                RevocationChanged(bool),
                ExpiryTick,
            }

            let ev = if let Some(ref mut rev_rx) = revocation_rx {
                tokio::select! {
                    biased;
                    changed = rev_rx.changed() => LoopEvent::RevocationChanged(changed.is_ok()),
                    _ = &mut expiry_sleep => LoopEvent::ExpiryTick,
                    res = line_reader.next_line() => LoopEvent::Line(res),
                }
            } else {
                tokio::select! {
                    biased;
                    _ = &mut expiry_sleep => LoopEvent::ExpiryTick,
                    res = line_reader.next_line() => LoopEvent::Line(res),
                }
            };

            match ev {
                LoopEvent::RevocationChanged(ok) => {
                    if !ok || state.verify_mesh_peer_live(peer).await.is_err() {
                        terminated_for_security = true;
                        break;
                    }
                    continue;
                }
                LoopEvent::ExpiryTick => {
                    if state.clock().now_ms() >= peer.auth_node.expires_at_ms {
                        terminated_for_security = true;
                        break;
                    }
                    continue;
                }
                LoopEvent::Line(res) => match res {
                    Ok(line) => line,
                    Err(_) => break,
                },
            }
        } else {
            line_reader.next_line().await?
        };

        let line_buf = match line_event {
            BoundedLine::Eof => break,
            BoundedLine::TooLarge => {
                let err_frame = ServerFrame::Response(RpcResponse::err(
                    RpcId::Number(0),
                    RpcError::new(
                        RpcError::INVALID_REQUEST,
                        format!("RPC frame exceeded maximum size ({MAX_FRAME_BYTES} bytes)"),
                    ),
                ));
                let _ = frame_tx.send(err_frame).await;
                continue;
            }
            BoundedLine::Line(buf) => buf,
        };

        let raw = match std::str::from_utf8(&line_buf) {
            Ok(s) => s.trim(),
            Err(err) => {
                let _ = frame_tx
                    .send(ServerFrame::Response(RpcResponse::err(
                        RpcId::Number(0),
                        RpcError::new(RpcError::PARSE_ERROR, format!("invalid UTF-8 frame: {err}")),
                    )))
                    .await;
                continue;
            }
        };

        if raw.is_empty() {
            continue;
        }

        let req = match parse_rpc_request_frame(raw) {
            Ok(req) => req,
            Err(err_resp) => {
                if frame_tx
                    .send(ServerFrame::Response(err_resp))
                    .await
                    .is_err()
                {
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
            if frame_tx.send(ServerFrame::Response(resp)).await.is_err() {
                break;
            }
            continue;
        }

        // Local-only `mesh.tunnel.open` upgrade onto `/epsilon/rpc/1` (ADR 0024).
        if req.method == "mesh.tunnel.open" && matches!(caller, RpcCallerContext::LocalUnix) {
            let mut params_val = if req.params.is_null() {
                json!({})
            } else {
                req.params
            };
            if let Err(err) = check_and_strip_must_understand(&mut params_val) {
                if frame_tx
                    .send(ServerFrame::Response(RpcResponse::err(req.id, err)))
                    .await
                    .is_err()
                {
                    break;
                }
                continue;
            }
            if params_val
                .as_object()
                .is_some_and(|m| m.contains_key(MESH_COS_PROVENANCE_PARAM_KEY))
            {
                let err = RpcError::new(
                    error_codes::INVALID_STATE,
                    format!(
                        "local mesh.tunnel.open cannot supply '{MESH_COS_PROVENANCE_PARAM_KEY}'; pass 'caller_token'"
                    ),
                );
                if frame_tx
                    .send(ServerFrame::Response(RpcResponse::err(req.id, err)))
                    .await
                    .is_err()
                {
                    break;
                }
                continue;
            }
            let raw_caller_token = params_val
                .as_object()
                .and_then(|m| m.get("caller_token"))
                .and_then(Value::as_str)
                .map(str::to_owned);
            let tunnel_caller = match state.extract_caller_kind_from_params(&mut params_val) {
                Ok(c) => c,
                Err(err) => {
                    if frame_tx
                        .send(ServerFrame::Response(RpcResponse::err(req.id, err)))
                        .await
                        .is_err()
                    {
                        break;
                    }
                    continue;
                }
            };
            if let CallerKind::Agent(ref identity) = tunnel_caller
                && let Err(err) = state.build_local_cos_mesh_provenance(identity).await
            {
                if frame_tx
                    .send(ServerFrame::Response(RpcResponse::err(req.id, err)))
                    .await
                    .is_err()
                {
                    break;
                }
                continue;
            }
            sub_tasks.retain(|_, h| !h.is_finished());
            if !sub_tasks.is_empty() {
                let err = RpcError::new(
                    error_codes::INVALID_STATE,
                    "cannot invoke mesh.tunnel.open on a socket with active event subscriptions",
                );
                if frame_tx
                    .send(ServerFrame::Response(RpcResponse::err(req.id, err)))
                    .await
                    .is_err()
                {
                    break;
                }
                continue;
            }
            let tunnel_params: TunnelOpenParams = match serde_json::from_value(params_val) {
                Ok(p) => p,
                Err(err) => {
                    let resp = RpcResponse::err(
                        req.id,
                        RpcError::new(
                            RpcError::INVALID_PARAMS,
                            format!("invalid mesh.tunnel.open params: {err}"),
                        ),
                    );
                    if frame_tx.send(ServerFrame::Response(resp)).await.is_err() {
                        break;
                    }
                    continue;
                }
            };

            match state.open_mesh_tunnel_target(&tunnel_params.node).await {
                Ok(TunnelTarget::Local(resp_payload)) => {
                    let val = serde_json::to_value(resp_payload).unwrap_or(Value::Null);
                    if frame_tx
                        .send(ServerFrame::Response(RpcResponse::ok(req.id, val)))
                        .await
                        .is_err()
                    {
                        break;
                    }
                    continue;
                }
                Ok(TunnelTarget::Remote {
                    response,
                    mut rpc_stream,
                    transport,
                    target_peer_id,
                }) => {
                    // Drain any prior in-flight local RPCs and cleanly recover raw `writer`.
                    for handle in rpc_tasks {
                        let _ = handle.await;
                    }
                    drop(frame_tx);
                    let mut raw_writer = match writer_task.await {
                        Ok(w) => w,
                        Err(_) => return Ok(()),
                    };

                    let ok_val = serde_json::to_value(&response).unwrap_or(Value::Null);
                    let ok_frame = ServerFrame::Response(RpcResponse::ok(req.id, ok_val));
                    let mut line = serde_json::to_string(&ok_frame).map_err(io::Error::other)?;
                    line.push('\n');
                    raw_writer.write_all(line.as_bytes()).await?;
                    raw_writer.flush().await?;

                    let mut local_rev_rx = transport.subscribe_revocations();
                    match tunnel_caller {
                        CallerKind::HumanOperator => {
                            // Forward any client bytes already buffered in `line_reader` before splicing.
                            let (buffered, raw_reader) = line_reader.into_buffered_and_inner();
                            if !buffered.is_empty() {
                                rpc_stream
                                    .send
                                    .write_all(&buffered)
                                    .await
                                    .map_err(io::Error::other)?;
                                rpc_stream.send.flush().await.map_err(io::Error::other)?;
                            }

                            let mut local_io = SplitIo {
                                reader: raw_reader,
                                writer: raw_writer,
                            };
                            let mut remote_io = SplitIo {
                                reader: rpc_stream.recv,
                                writer: rpc_stream.send,
                            };
                            tokio::select! {
                                res = tokio::io::copy_bidirectional(&mut local_io, &mut remote_io) => {
                                    let _ = res;
                                }
                                _ = wait_until_peer_revoked(&state, &target_peer_id, &mut local_rev_rx) => {}
                            }
                            return Ok(());
                        }
                        CallerKind::Agent(cos_identity) => {
                            let Some(raw_token) = raw_caller_token else {
                                return Ok(());
                            };
                            return proxy_cos_mesh_tunnel(
                                state,
                                cos_identity,
                                raw_token,
                                line_reader,
                                raw_writer,
                                rpc_stream,
                                target_peer_id,
                                local_rev_rx,
                            )
                            .await;
                        }
                    }
                }
                Err(rpc_err) => {
                    if frame_tx
                        .send(ServerFrame::Response(RpcResponse::err(req.id, rpc_err)))
                        .await
                        .is_err()
                    {
                        break;
                    }
                    continue;
                }
            }
        }

        if req.method == "events.subscribe" {
            let mut params_val = if req.params.is_null() {
                json!({})
            } else {
                req.params
            };
            if let Err(err) = check_and_strip_must_understand(&mut params_val) {
                if frame_tx
                    .send(ServerFrame::Response(RpcResponse::err(req.id, err)))
                    .await
                    .is_err()
                {
                    break;
                }
                continue;
            }
            if params_val
                .as_object()
                .is_some_and(|m| m.contains_key(MESH_COS_PROVENANCE_PARAM_KEY))
            {
                let err = RpcError::new(
                    error_codes::INVALID_STATE,
                    format!(
                        "events.subscribe does not permit '{MESH_COS_PROVENANCE_PARAM_KEY}' (PR-08)"
                    ),
                );
                if frame_tx
                    .send(ServerFrame::Response(RpcResponse::err(req.id, err)))
                    .await
                    .is_err()
                {
                    break;
                }
                continue;
            }
            let parsed: Result<SubscribeParams, _> = serde_json::from_value(params_val);
            match parsed {
                Ok(sub_params) => {
                    let replace_session = sub_params.replace_session;
                    let filter_policy = match state
                        .authorize_event_subscription(&caller, &sub_params.scope)
                        .await
                    {
                        Ok(p) => p,
                        Err(err) => {
                            if frame_tx
                                .send(ServerFrame::Response(RpcResponse::err(req.id, err)))
                                .await
                                .is_err()
                            {
                                break;
                            }
                            continue;
                        }
                    };

                    let sub_guard: Option<RemoteSubscriptionGuard> =
                        if let RpcCallerContext::MeshPeer(ref peer) = caller {
                            match RemoteSubscriptionTracker::try_acquire(
                                state.remote_sub_tracker(),
                                peer.auth_node.peer_id.clone(),
                            ) {
                                Ok(g) => Some(g),
                                Err(err) => {
                                    if frame_tx
                                        .send(ServerFrame::Response(RpcResponse::err(req.id, err)))
                                        .await
                                        .is_err()
                                    {
                                        break;
                                    }
                                    continue;
                                }
                            }
                        } else {
                            None
                        };

                    let prepared = state
                        .subscribe_with_snapshot(sub_params.scope, sub_params.after_seq)
                        .await;

                    let mut filtered_replay = Vec::with_capacity(prepared.replay_events.len());
                    for env in prepared.replay_events {
                        if state.should_forward_event(&filter_policy, &env).await {
                            filtered_replay.push(env);
                        }
                    }

                    let ack = json!({
                        "subscribed": true,
                        "scope": prepared.scope,
                        "latest_seq": prepared.latest_seq,
                        "replayed": filtered_replay.len(),
                        "snapshot_required": prepared.snapshot.is_some(),
                    });

                    // 1. Send subscribe acknowledgement response first.
                    if frame_tx
                        .send(ServerFrame::Response(RpcResponse::ok(req.id, ack)))
                        .await
                        .is_err()
                    {
                        break;
                    }

                    // 2. Synchronously enqueue either SnapshotCatchUp or every replayed event
                    //    onto the single FIFO writer channel BEFORE spawning the live forwarder.
                    if let Some(mut snapshot) = prepared.snapshot {
                        state
                            .filter_catch_up_snapshot(&filter_policy, &mut snapshot)
                            .await;
                        let catch_up = EventEnvelope {
                            seq: prepared.latest_seq,
                            scope: prepared.scope.clone(),
                            event: DaemonEvent::SnapshotCatchUp {
                                scope: prepared.scope.clone(),
                                latest_seq: prepared.latest_seq,
                                snapshot,
                            },
                        };
                        if frame_tx.send(ServerFrame::event(catch_up)).await.is_err() {
                            break;
                        }
                    } else {
                        let mut failed = false;
                        for env in filtered_replay {
                            if frame_tx.send(ServerFrame::event(env)).await.is_err() {
                                failed = true;
                                break;
                            }
                        }
                        if failed {
                            break;
                        }
                    }

                    // 3. Stream live events with `seq > last_sent_seq` concurrently, deduplicating
                    //    any entries already reflected in the catch-up snapshot and enforcing
                    //    live revocation/expiry & UserAgent redaction (`SEC-07`, `SEC-08`).
                    let tx_live = frame_tx.clone();
                    let state_live = Arc::clone(&state);
                    let scope = prepared.scope.clone();
                    let sub_scope_key = prepared.scope;
                    let mut rx = prepared.rx;
                    let mut last_sent_seq = prepared.latest_seq;
                    let mut dedup = prepared.dedup;
                    let mut sub_cancel_rx = cancel_tx.subscribe();
                    let mut sub_rev_rx = revocation_rx.clone();
                    let peer_for_live: Option<VerifiedMeshPeer> = caller.mesh_peer().cloned();
                    let handle = tokio::spawn(async move {
                        let _guard = sub_guard;
                        loop {
                            if *sub_cancel_rx.borrow() {
                                break;
                            }
                            if let Some(ref peer) = peer_for_live
                                && state_live.clock().now_ms() >= peer.auth_node.expires_at_ms
                            {
                                break;
                            }

                            enum SubEvent {
                                Cancelled,
                                RevocationChanged(bool),
                                Recv(Box<Result<EventEnvelope, broadcast::error::RecvError>>),
                            }

                            let ev = if let Some(ref mut rrx) = sub_rev_rx {
                                tokio::select! {
                                    biased;
                                    _ = sub_cancel_rx.changed() => SubEvent::Cancelled,
                                    changed = rrx.changed() => SubEvent::RevocationChanged(changed.is_ok()),
                                    res = rx.recv() => SubEvent::Recv(Box::new(res)),
                                }
                            } else {
                                tokio::select! {
                                    biased;
                                    _ = sub_cancel_rx.changed() => SubEvent::Cancelled,
                                    res = rx.recv() => SubEvent::Recv(Box::new(res)),
                                }
                            };

                            match ev {
                                SubEvent::Cancelled => break,
                                SubEvent::RevocationChanged(ok) => {
                                    if !ok {
                                        break;
                                    }
                                    if let Some(ref peer) = peer_for_live
                                        && state_live.verify_mesh_peer_live(peer).await.is_err()
                                    {
                                        break;
                                    }
                                }
                                SubEvent::Recv(boxed) => match *boxed {
                                    Ok(env) => {
                                        if let Some(ref peer) = peer_for_live
                                            && state_live.verify_mesh_peer_live(peer).await.is_err()
                                        {
                                            break;
                                        }
                                        if env.seq <= last_sent_seq
                                            || !scope_matches(&scope, &env.scope)
                                        {
                                            continue;
                                        }
                                        last_sent_seq = env.seq;
                                        if dedup.is_duplicate(&env.event) {
                                            continue;
                                        }
                                        if !state_live
                                            .should_forward_event(&filter_policy, &env)
                                            .await
                                        {
                                            continue;
                                        }
                                        if tx_live.send(ServerFrame::event(env)).await.is_err() {
                                            break;
                                        }
                                    }
                                    Err(broadcast::error::RecvError::Lagged(_)) => {
                                        if let Some(ref peer) = peer_for_live
                                            && state_live.verify_mesh_peer_live(peer).await.is_err()
                                        {
                                            break;
                                        }
                                        let mut catch_up_state =
                                            state_live.catch_up_snapshot(&scope).await;
                                        state_live
                                            .filter_catch_up_snapshot(
                                                &filter_policy,
                                                &mut catch_up_state.snapshot,
                                            )
                                            .await;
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
                                        if tx_live.send(ServerFrame::event(catch_up)).await.is_err()
                                        {
                                            break;
                                        }
                                    }
                                    Err(broadcast::error::RecvError::Closed) => break,
                                },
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
                    if frame_tx.send(ServerFrame::Response(resp)).await.is_err() {
                        break;
                    }
                }
            }
            continue;
        }

        // Dispatch all other RPC requests concurrently so slow calls never block cancel/steer/ping.
        let state_req = Arc::clone(&state);
        let caller_req = caller.clone();
        let tx_req = frame_tx.clone();
        let handle = tokio::spawn(async move {
            let resp = state_req.handle_request_with_caller(&caller_req, req).await;
            let _ = tx_req.send(ServerFrame::Response(resp)).await;
        });
        rpc_tasks.retain(|h| !h.is_finished());
        rpc_tasks.push(handle);
    }

    if terminated_for_security {
        // Immediate kill-switch on revocation or cert expiry: cancel writer, abort all
        // subscription and in-flight RPC tasks so ZERO further frames are emitted (`SEC-07`, `SEC-08`).
        let _ = cancel_tx.send(true);
        for (_, handle) in sub_tasks {
            handle.abort();
        }
        for handle in rpc_tasks {
            handle.abort();
        }
        drop(frame_tx);
        writer_task.abort();
        let _ = writer_task.await;
        return Ok(());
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

/// Outcome of reading one newline-delimited frame from [`BoundedLineReader`].
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum BoundedLine {
    /// Clean EOF with no buffered partial bytes.
    Eof,
    /// Complete `\n`-terminated line (or final trailing line before EOF) within `max_bytes`.
    Line(Vec<u8>),
    /// Line exceeded `max_bytes`; all bytes through `\n` (or EOF) have been drained fail-closed.
    TooLarge,
}

/// Stateful, cancellation-safe bounded newline-delimited line reader.
///
/// Retains partial `buf`, cumulative `total` bytes, and `overflowed` state across `tokio::select!`
/// cancellations (such as 50ms expiry ticks and revocation watch updates) until `\n` or EOF so
/// multi-chunk frames are never corrupted and `max_bytes` is never reset.
pub(crate) struct BoundedLineReader<R> {
    reader: BufReader<R>,
    buf: Vec<u8>,
    total: usize,
    overflowed: bool,
    max_bytes: usize,
}

impl<R: AsyncRead + Unpin> BoundedLineReader<R> {
    pub(crate) fn new(reader: R, max_bytes: usize) -> Self {
        Self {
            reader: BufReader::new(reader),
            buf: Vec::new(),
            total: 0,
            overflowed: false,
            max_bytes,
        }
    }

    /// Consume any bytes already buffered inside the underlying `BufReader` and return
    /// `(buffered, inner)` for zero-byte-loss stream upgrades (e.g. `mesh.tunnel.open`).
    pub(crate) fn into_buffered_and_inner(mut self) -> (Vec<u8>, R) {
        let buffered = self.reader.buffer().to_vec();
        if !buffered.is_empty() {
            self.reader.consume(buffered.len());
        }
        (buffered, self.reader.into_inner())
    }

    /// Read the next `\n`-terminated line (or final trailing line before EOF) up to `max_bytes`.
    ///
    /// Cancellation safety:
    /// - `self.buf`, `self.total`, and `self.overflowed` are NEVER cleared until a complete line,
    ///   drained oversized line, or EOF is returned.
    pub(crate) async fn next_line(&mut self) -> io::Result<BoundedLine> {
        loop {
            let available = self.reader.fill_buf().await?;
            if available.is_empty() {
                if self.overflowed {
                    self.buf.clear();
                    self.total = 0;
                    self.overflowed = false;
                    return Ok(BoundedLine::TooLarge);
                }
                if self.total == 0 {
                    return Ok(BoundedLine::Eof);
                }
                self.total = 0;
                return Ok(BoundedLine::Line(std::mem::take(&mut self.buf)));
            }

            if let Some(pos) = available.iter().position(|&b| b == b'\n') {
                let chunk_len = pos + 1;
                let new_total = self.total.saturating_add(chunk_len);
                let is_overflow = self.overflowed || new_total > self.max_bytes;
                if !is_overflow {
                    self.buf.extend_from_slice(&available[..chunk_len]);
                }
                self.reader.consume(chunk_len);
                let line = std::mem::take(&mut self.buf);
                self.total = 0;
                self.overflowed = false;
                return Ok(if is_overflow {
                    BoundedLine::TooLarge
                } else {
                    BoundedLine::Line(line)
                });
            }

            let chunk_len = available.len();
            let new_total = self.total.saturating_add(chunk_len);
            if !self.overflowed && new_total <= self.max_bytes {
                self.buf.extend_from_slice(available);
            } else {
                self.overflowed = true;
                self.buf.clear();
            }
            self.total = new_total;
            self.reader.consume(chunk_len);
        }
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

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn bounded_line_reader_preserves_partial_frame_and_overflow_across_select_cancellations()
    {
        let (mut writer, reader) = tokio::io::duplex(4096);
        let mut line_reader = BoundedLineReader::new(reader, 64);

        // Writer sends a valid JSON-RPC line split across >50ms ticks, then an oversized
        // multi-chunk line split across >50ms ticks, then a trailing valid line.
        let writer_task = tokio::spawn(async move {
            writer.write_all(b"{\"jsonrpc\":\"2.0\",").await.unwrap();
            writer.flush().await.unwrap();
            tokio::time::sleep(Duration::from_millis(80)).await;
            writer
                .write_all(b"\"id\":1,\"method\":\"ping\"}\n")
                .await
                .unwrap();
            writer.flush().await.unwrap();

            // Oversized line (40 + 40 = 80 > 64) split across >50ms ticks.
            writer.write_all(&[b'a'; 40]).await.unwrap();
            writer.flush().await.unwrap();
            tokio::time::sleep(Duration::from_millis(80)).await;
            writer.write_all(&[b'b'; 39]).await.unwrap();
            writer.write_all(b"\n").await.unwrap();
            writer.flush().await.unwrap();

            // Follow-up valid frame after oversized frame was drained.
            writer.write_all(b"{\"ok\":true}\n").await.unwrap();
            writer.flush().await.unwrap();
        });

        let mut results = Vec::new();
        let mut ticks = 0usize;
        loop {
            let tick = tokio::time::sleep(Duration::from_millis(20));
            tokio::pin!(tick);
            tokio::select! {
                biased;
                _ = &mut tick => {
                    ticks += 1;
                    continue;
                }
                res = line_reader.next_line() => {
                    let line = res.expect("next_line io ok");
                    if line == BoundedLine::Eof {
                        break;
                    }
                    results.push(line);
                }
            }
        }
        writer_task.await.unwrap();

        assert!(
            ticks >= 2,
            "expected multiple select cancellations, got {ticks}"
        );
        assert_eq!(
            results,
            vec![
                BoundedLine::Line(b"{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"ping\"}\n".to_vec()),
                BoundedLine::TooLarge,
                BoundedLine::Line(b"{\"ok\":true}\n".to_vec()),
            ]
        );
    }

    #[test]
    fn accept_error_backoff_scales_exponentially_and_caps() {
        let mut backoff = Duration::ZERO;
        let mut sequence = Vec::new();
        for _ in 0..9 {
            backoff = next_accept_error_backoff(backoff);
            sequence.push(backoff.as_millis());
        }
        assert_eq!(sequence, vec![10, 20, 40, 80, 160, 320, 500, 500, 500]);
    }

    #[tokio::test(start_paused = true)]
    async fn accept_error_backoff_throttles_transient_errors_and_wakes_on_shutdown() {
        let (shutdown_tx, mut shutdown_rx) = watch::channel(false);

        // Simulate repeated transient accept errors (e.g., EMFILE) over 100ms of virtual time.
        // Without backoff this would spin unthrottled; with exponential backoff (10+20+40+80ms),
        // strictly 4 attempts execute within 100ms.
        let mut backoff = Duration::ZERO;
        let mut attempts = 0usize;
        let start = tokio::time::Instant::now();
        while start.elapsed() < Duration::from_millis(100) {
            attempts += 1;
            backoff = next_accept_error_backoff(backoff);
            let stopped = wait_accept_error_backoff(backoff, &mut shutdown_rx).await;
            assert!(!stopped, "shutdown has not been signaled yet");
        }
        assert_eq!(
            attempts, 4,
            "exponential backoff (10+20+40+80ms) must throttle repeated accept errors"
        );

        // Resetting backoff on successful accept restarts from the initial delay.
        backoff = Duration::ZERO;
        assert_eq!(
            next_accept_error_backoff(backoff),
            ACCEPT_ERROR_BACKOFF_INITIAL
        );

        // Signaling shutdown during a max-duration backoff sleep must wake immediately.
        let mut shutdown_rx_clone = shutdown_rx.clone();
        let wait_start = tokio::time::Instant::now();
        let waiter = tokio::spawn(async move {
            wait_accept_error_backoff(ACCEPT_ERROR_BACKOFF_MAX, &mut shutdown_rx_clone).await
        });
        tokio::task::yield_now().await;
        shutdown_tx.send(true).expect("signal shutdown");
        let exited = waiter.await.expect("join waiter");
        assert!(
            exited,
            "wait_accept_error_backoff must return true on shutdown"
        );
        assert!(
            wait_start.elapsed() < Duration::from_millis(1),
            "shutdown must wake immediately instead of sleeping full backoff ({:?})",
            wait_start.elapsed()
        );
    }
}
