//! Per-user Unix domain socket server (`0600`) and generic async stream RPC server
//! (`serve_stream` for Unix sockets, `epsilon attach --stdio`, and tests; ADR 0005, PR-05, PR-08).

use std::io;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use epsilon_core::CoreError;
use epsilon_proto::{
    DaemonEvent, EventEnvelope, EventScope, RpcError, RpcId, RpcRequest, RpcResponse, ServerFrame,
};
use serde::Deserialize;
use serde_json::{Value, json};
use thiserror::Error;
use tokio::io::{AsyncBufReadExt, AsyncRead, AsyncWrite, AsyncWriteExt, BufReader};
use tokio::net::UnixListener;
use tokio::sync::{broadcast, mpsc, watch};
use tokio::task::JoinHandle;
use tracing::{debug, warn};

use crate::events::scope_matches;
use crate::state::{DaemonConfig, DaemonState};

/// Proposed maximum single JSON-RPC frame size (16 MiB) to fail closed against unbounded lines.
const MAX_FRAME_BYTES: usize = 16 * 1024 * 1024;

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

/// Per-user persistent Unix-socket RPC daemon (`~/.epsilon/daemon.sock`, ADR 0005).
pub struct DaemonServer {
    config: DaemonConfig,
    listener: UnixListener,
    state: Arc<DaemonState>,
    shutdown_tx: watch::Sender<bool>,
    shutdown_rx: watch::Receiver<bool>,
    supervisors: Vec<JoinHandle<()>>,
}

impl DaemonServer {
    /// Prepare `~/.epsilon` (`0700`), verify/clean stale socket and PID lockfile, bind the Unix
    /// domain socket (`0600`), initialize [`DaemonState`], and start reactive supervisors.
    pub async fn bind(config: DaemonConfig) -> DaemonResult<Self> {
        config.validate()?;

        prepare_daemon_dirs(&config)?;
        check_and_clean_stale_socket(&config)?;

        let listener = UnixListener::bind(&config.socket_path)?;
        set_owner_only_file_mode(&config.socket_path)?;
        write_pid_lockfile(&config.lock_path)?;

        let (state, task_exit_rx) = match DaemonState::initialize(config.clone()).await {
            Ok(pair) => pair,
            Err(err) => {
                let _ = std::fs::remove_file(&config.socket_path);
                let _ = std::fs::remove_file(&config.lock_path);
                return Err(DaemonError::Core(err));
            }
        };

        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let supervisors = state.start_background_supervisors(task_exit_rx, shutdown_rx.clone());

        Ok(Self {
            config,
            listener,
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
    pub async fn serve(mut self) -> DaemonResult<()> {
        let mut client_tasks: Vec<JoinHandle<()>> = Vec::new();

        loop {
            tokio::select! {
                accepted = self.listener.accept() => {
                    match accepted {
                        Ok((stream, _addr)) => {
                            let state = Arc::clone(&self.state);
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
                changed = self.shutdown_rx.changed() => {
                    if changed.is_err() || *self.shutdown_rx.borrow() {
                        break;
                    }
                }
            }
        }

        let _ = self.shutdown_tx.send(true);
        for handle in self.supervisors {
            handle.abort();
        }
        for handle in client_tasks {
            handle.abort();
        }

        self.state.shutdown().await;
        cleanup_socket_and_lock(&self.config);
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
    }
    if let Some(parent) = config.lock_path.parent()
        && !parent.as_os_str().is_empty()
    {
        std::fs::create_dir_all(parent)?;
    }
    Ok(())
}

fn check_and_clean_stale_socket(config: &DaemonConfig) -> DaemonResult<()> {
    let lock_pid = read_pid_lockfile(&config.lock_path);

    if config.socket_path.exists() {
        #[cfg(unix)]
        {
            match std::os::unix::net::UnixStream::connect(&config.socket_path) {
                Ok(_stream) => {
                    return Err(DaemonError::AlreadyRunning {
                        socket_path: config.socket_path.clone(),
                        pid: lock_pid,
                    });
                }
                Err(_) => {
                    // Socket exists on disk but refuses connection -> stale from prior crash.
                    let _ = std::fs::remove_file(&config.socket_path);
                }
            }
        }
        #[cfg(not(unix))]
        {
            let _ = std::fs::remove_file(&config.socket_path);
        }
    }
    Ok(())
}

fn read_pid_lockfile(path: &Path) -> Option<u32> {
    std::fs::read_to_string(path)
        .ok()
        .and_then(|s| s.trim().parse::<u32>().ok())
}

fn write_pid_lockfile(path: &Path) -> io::Result<()> {
    std::fs::write(path, format!("{}\n", std::process::id()))?;
    set_owner_only_file_mode(path)?;
    Ok(())
}

fn cleanup_socket_and_lock(config: &DaemonConfig) {
    let _ = std::fs::remove_file(&config.socket_path);
    if read_pid_lockfile(&config.lock_path) == Some(std::process::id()) {
        let _ = std::fs::remove_file(&config.lock_path);
    }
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
}

fn default_event_scope() -> EventScope {
    EventScope::Global
}

/// Serve multiplexed newline-delimited JSON-RPC (`RpcRequest` -> `ServerFrame::{Response, Event}`)
/// over any async stream (`UnixStream`, `epsilon attach --stdio`, or in-memory `tokio::io::duplex`
/// in tests; ADR 0005, PR-05, PR-08).
pub async fn serve_stream<R, W>(state: Arc<DaemonState>, reader: R, mut writer: W) -> io::Result<()>
where
    R: AsyncRead + Unpin + Send + 'static,
    W: AsyncWrite + Unpin + Send + 'static,
{
    let (frame_tx, mut frame_rx) = mpsc::unbounded_channel::<ServerFrame>();

    let writer_task = tokio::spawn(async move {
        while let Some(frame) = frame_rx.recv().await {
            let mut line = match serde_json::to_string(&frame) {
                Ok(s) => s,
                Err(err) => {
                    warn!("failed to serialize ServerFrame: {err}");
                    continue;
                }
            };
            line.push('\n');
            if writer.write_all(line.as_bytes()).await.is_err() {
                break;
            }
            if writer.flush().await.is_err() {
                break;
            }
        }
    });

    let mut buf_reader = BufReader::new(reader);
    let mut line_buf = Vec::new();
    let mut sub_tasks: Vec<JoinHandle<()>> = Vec::new();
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

        if req.method == "events.subscribe" {
            let params_val = if req.params.is_null() {
                json!({})
            } else {
                req.params
            };
            let parsed: Result<SubscribeParams, _> = serde_json::from_value(params_val);
            match parsed {
                Ok(sub_params) => {
                    let sub = state.subscribe_events(sub_params.scope, sub_params.after_seq);
                    let ack = json!({
                        "subscribed": true,
                        "scope": sub.scope,
                        "latest_seq": sub.latest_seq,
                        "replayed": sub.replay_events.len(),
                        "snapshot_required": sub.snapshot_required,
                    });

                    let snapshot_payload = if sub.snapshot_required {
                        Some(state.build_snapshot(&sub.scope).await)
                    } else {
                        None
                    };

                    // 1. Send subscribe acknowledgement response first.
                    if frame_tx
                        .send(ServerFrame::Response(RpcResponse::ok(req.id, ack)))
                        .is_err()
                    {
                        break;
                    }

                    // 2. Synchronously enqueue either SnapshotCatchUp or every replayed event
                    //    onto the single FIFO writer channel BEFORE spawning the live forwarder.
                    if let Some(snapshot) = snapshot_payload {
                        let catch_up = EventEnvelope {
                            seq: sub.latest_seq,
                            scope: sub.scope.clone(),
                            event: DaemonEvent::SnapshotCatchUp {
                                scope: sub.scope.clone(),
                                latest_seq: sub.latest_seq,
                                snapshot,
                            },
                        };
                        if frame_tx.send(ServerFrame::event(catch_up)).is_err() {
                            break;
                        }
                    } else {
                        let mut failed = false;
                        for env in sub.replay_events {
                            if frame_tx.send(ServerFrame::event(env)).is_err() {
                                failed = true;
                                break;
                            }
                        }
                        if failed {
                            break;
                        }
                    }

                    // 3. Stream live events with `seq > last_sent_seq` concurrently.
                    let tx_live = frame_tx.clone();
                    let state_live = Arc::clone(&state);
                    let scope = sub.scope;
                    let mut rx = sub.rx;
                    let mut last_sent_seq = sub.latest_seq;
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
                                    if tx_live.send(ServerFrame::event(env)).is_err() {
                                        break;
                                    }
                                }
                                Err(broadcast::error::RecvError::Lagged(_)) => {
                                    let latest_seq = state_live.events().latest_seq();
                                    let snapshot = state_live.build_snapshot(&scope).await;
                                    last_sent_seq = latest_seq;
                                    let catch_up = EventEnvelope {
                                        seq: latest_seq,
                                        scope: scope.clone(),
                                        event: DaemonEvent::SnapshotCatchUp {
                                            scope: scope.clone(),
                                            latest_seq,
                                            snapshot,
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
                    sub_tasks.retain(|h| !h.is_finished());
                    sub_tasks.push(handle);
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
    for handle in sub_tasks {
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
async fn read_bounded_line<R: AsyncRead + Unpin>(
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
