//! Fail-closed bidirectional WebSocket <-> daemon Unix socket JSON-RPC bridge (`[D55]`, `PR-08`).

use epsilon_proto::{RpcId, RpcRequest};
use serde::Deserialize;
use serde_json::Value;

/// Strict browser -> daemon WebSocket request envelope (`[D55]`, `PR-08`).
///
/// While cross-node `epsilon_proto::RpcRequest` allows forward-compatible extra fields
/// between peers (ADR 0024), the browser-facing WebSocket bridge ships in lockstep with
/// `epsilon-web-ui` and fails closed on unexpected top-level keys.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct BrowserRpcRequest {
    id: RpcId,
    method: String,
    #[serde(default)]
    params: Value,
}
use std::time::Duration;

use futures::{SinkExt, StreamExt};
use tokio::io::{AsyncBufRead, AsyncBufReadExt, AsyncRead, AsyncWrite, AsyncWriteExt, BufReader};
use tokio::net::UnixStream;
use tokio::sync::watch;
use tokio::time::{Instant, MissedTickBehavior};
use tokio_tungstenite::WebSocketStream;
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::tungstenite::protocol::frame::coding::CloseCode;
use tokio_tungstenite::tungstenite::protocol::{CloseFrame, Role, WebSocketConfig};
use tracing::{debug, warn};

/// Server-initiated WebSocket `Ping` heartbeat interval for detecting half-open browser sockets.
pub const WS_PING_INTERVAL: Duration = Duration::from_secs(20);

/// Maximum silence allowed from a browser WebSocket client before tearing down the bridge.
pub const WS_PONG_TIMEOUT: Duration = Duration::from_secs(45);

/// Upper bound on writing a single frame (or close handshake) to a browser WebSocket sink.
pub const WS_WRITE_TIMEOUT: Duration = Duration::from_secs(15);

/// Heartbeat and write-bound settings for [`bridge_ws_to_daemon_io_with_heartbeat`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WsHeartbeatConfig {
    pub ping_interval: Duration,
    pub pong_timeout: Duration,
    pub write_timeout: Duration,
}

impl Default for WsHeartbeatConfig {
    fn default() -> Self {
        Self {
            ping_interval: WS_PING_INTERVAL,
            pong_timeout: WS_PONG_TIMEOUT,
            write_timeout: WS_WRITE_TIMEOUT,
        }
    }
}

/// Fail-closed error returned by [`BoundedLineReader`].
#[derive(Debug, thiserror::Error)]
pub enum BridgeError {
    /// A newline-delimited daemon frame exceeded `max_frame_bytes` (`PR-08`).
    #[error("daemon frame exceeded maximum size ({bytes} > {limit} bytes)")]
    FrameTooLarge { bytes: usize, limit: usize },
    /// Underlying Unix socket I/O error.
    #[error("daemon socket read failed: {0}")]
    Io(#[from] std::io::Error),
}

/// Stateful, cancellation-safe bounded newline-delimited line reader (`PR-08`).
///
/// Owns its partial line buffer across `tokio::select!` polls so cancelling
/// [`Self::next_line`] between chunks never drops already-consumed bytes and
/// never resets the cumulative `max_frame_bytes` bound.
#[derive(Debug)]
pub struct BoundedLineReader {
    buf: Vec<u8>,
    max_frame_bytes: usize,
}

impl BoundedLineReader {
    /// Create a new reader enforcing an upper bound of `max_frame_bytes` per line.
    pub fn new(max_frame_bytes: usize) -> Self {
        Self {
            buf: Vec::with_capacity(4096.min(max_frame_bytes)),
            max_frame_bytes,
        }
    }

    /// Read the next complete `\n`-terminated line (or final trailing line before EOF).
    ///
    /// Cancellation safety:
    /// - `self.buf` is NEVER cleared until a complete line, EOF, or `FrameTooLarge`
    ///   error is returned.
    /// - Checks `self.buf.len() + chunk_len > self.max_frame_bytes` fail-closed
    ///   BEFORE copying into `self.buf`.
    /// - Returns `Ok(None)` on clean EOF when no partial bytes remain.
    pub async fn next_line<R: AsyncBufRead + Unpin>(
        &mut self,
        reader: &mut R,
    ) -> Result<Option<Vec<u8>>, BridgeError> {
        loop {
            let available = reader.fill_buf().await?;
            if available.is_empty() {
                if self.buf.is_empty() {
                    return Ok(None);
                }
                return Ok(Some(std::mem::take(&mut self.buf)));
            }

            if let Some(nl_pos) = available.iter().position(|&b| b == b'\n') {
                let chunk_len = nl_pos + 1;
                let total = self.buf.len().saturating_add(chunk_len);
                if total > self.max_frame_bytes {
                    reader.consume(chunk_len);
                    self.buf.clear();
                    return Err(BridgeError::FrameTooLarge {
                        bytes: total,
                        limit: self.max_frame_bytes,
                    });
                }
                self.buf.extend_from_slice(&available[..chunk_len]);
                reader.consume(chunk_len);
                let out = std::mem::replace(
                    &mut self.buf,
                    Vec::with_capacity(8192.min(self.max_frame_bytes)),
                );
                return Ok(Some(out));
            }

            let chunk_len = available.len();
            let total = self.buf.len().saturating_add(chunk_len);
            if total > self.max_frame_bytes {
                reader.consume(chunk_len);
                self.buf.clear();
                return Err(BridgeError::FrameTooLarge {
                    bytes: total,
                    limit: self.max_frame_bytes,
                });
            }
            self.buf.extend_from_slice(available);
            reader.consume(chunk_len);
        }
    }
}

/// Bridge an already-upgraded authenticated WebSocket stream bidirectionally to
/// the daemon Unix domain socket.
///
/// Guarantees:
/// - Strict `max_frame_bytes` enforcement in BOTH directions (`PR-08`).
/// - Cancellation-safe daemon framing across concurrent `tokio::select!` polls.
/// - Rejects non-text (binary) messages, newline framing injection, and malformed
///   JSON-RPC requests fail-closed.
/// - Single `select!` loop with zero spawned child tasks: when either side closes
///   or `shutdown_rx` fires, both the WebSocket and `UnixStream` close immediately.
pub async fn bridge_ws_to_daemon<S>(
    upgraded: S,
    daemon_stream: UnixStream,
    max_frame_bytes: usize,
    shutdown_rx: watch::Receiver<bool>,
) where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let (daemon_read, daemon_write) = daemon_stream.into_split();
    bridge_ws_to_daemon_io(
        upgraded,
        daemon_read,
        daemon_write,
        max_frame_bytes,
        shutdown_rx,
    )
    .await;
}

/// Transport-agnostic bidirectional WebSocket <-> daemon NDJSON RPC/event bridge
/// supporting local Unix sockets, iroh QUIC `/epsilon/rpc/1` tunnels, SSH stdio bridges,
/// and in-memory test streams (ADR 0024, `[D55]`, `PR-08`).
pub async fn bridge_ws_to_daemon_io<S, R, W>(
    upgraded: S,
    daemon_read: R,
    daemon_write: W,
    max_frame_bytes: usize,
    shutdown_rx: watch::Receiver<bool>,
) where
    S: AsyncRead + AsyncWrite + Unpin,
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    bridge_ws_to_daemon_io_with_heartbeat(
        upgraded,
        daemon_read,
        daemon_write,
        max_frame_bytes,
        shutdown_rx,
        WsHeartbeatConfig::default(),
    )
    .await;
}

/// Transport-agnostic bidirectional WebSocket <-> daemon bridge with explicit heartbeat and
/// bounded write timeouts so half-open/stalled browser WebSockets tear down cleanly.
pub async fn bridge_ws_to_daemon_io_with_heartbeat<S, R, W>(
    upgraded: S,
    daemon_read: R,
    mut daemon_write: W,
    max_frame_bytes: usize,
    mut shutdown_rx: watch::Receiver<bool>,
    heartbeat: WsHeartbeatConfig,
) where
    S: AsyncRead + AsyncWrite + Unpin,
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    let ws_cfg = WebSocketConfig::default()
        .max_message_size(Some(max_frame_bytes))
        .max_frame_size(Some(max_frame_bytes));
    let ws = WebSocketStream::from_raw_socket(upgraded, Role::Server, Some(ws_cfg)).await;

    let (mut ws_tx, mut ws_rx) = ws.split();
    let mut daemon_reader = BufReader::with_capacity(64 * 1024, daemon_read);
    let mut daemon_lines = BoundedLineReader::new(max_frame_bytes);

    let now = Instant::now();
    let ping_period = heartbeat.ping_interval.max(Duration::from_millis(1));
    let mut ping_interval = tokio::time::interval_at(now + ping_period, ping_period);
    ping_interval.set_missed_tick_behavior(MissedTickBehavior::Delay);
    let pong_deadline = tokio::time::sleep_until(now + heartbeat.pong_timeout);
    tokio::pin!(pong_deadline);

    let close_frame: Option<CloseFrame> = loop {
        tokio::select! {
            biased;
            changed = shutdown_rx.changed() => {
                if changed.is_err() || *shutdown_rx.borrow() {
                    break Some(CloseFrame {
                        code: CloseCode::Away,
                        reason: "server shutting down".into(),
                    });
                }
            }
            ws_item = ws_rx.next() => {
                match ws_item {
                    None => break None,
                    Some(Ok(Message::Text(text))) => {
                        pong_deadline.as_mut().reset(Instant::now() + heartbeat.pong_timeout);
                        let raw = text.as_str();
                        if raw.len() > max_frame_bytes {
                            warn!(bytes = raw.len(), limit = max_frame_bytes, "client WS frame exceeded MAX_FRAME_BYTES");
                            break Some(CloseFrame {
                                code: CloseCode::Size,
                                reason: "frame exceeds maximum allowed size".into(),
                            });
                        }
                        if raw.contains('\n') || raw.contains('\r') {
                            warn!("client WS frame contained embedded newline; failing closed");
                            break Some(CloseFrame {
                                code: CloseCode::Protocol,
                                reason: "embedded newline forbidden in JSON-RPC frame".into(),
                            });
                        }
                        // Fail-closed schema validation against strict browser JSON-RPC envelope.
                        let parsed: RpcRequest = match serde_json::from_str::<BrowserRpcRequest>(raw)
                        {
                            Ok(req) => RpcRequest {
                                id: req.id,
                                method: req.method,
                                params: req.params,
                            },
                            Err(err) => {
                                warn!(error = %err, "rejecting malformed JSON-RPC request frame");
                                break Some(CloseFrame {
                                    code: CloseCode::Policy,
                                    reason: "malformed JSON-RPC request".into(),
                                });
                            }
                        };
                        let Ok(mut encoded) = serde_json::to_vec(&parsed) else {
                            break Some(CloseFrame {
                                code: CloseCode::Policy,
                                reason: "malformed JSON-RPC request".into(),
                            });
                        };
                        encoded.push(b'\n');
                        if let Err(err) = daemon_write.write_all(&encoded).await {
                            debug!(error = %err, "daemon stream write failed");
                            break Some(CloseFrame {
                                code: CloseCode::Error,
                                reason: "daemon write failed".into(),
                            });
                        }
                        if let Err(err) = daemon_write.flush().await {
                            debug!(error = %err, "daemon stream flush failed");
                            break Some(CloseFrame {
                                code: CloseCode::Error,
                                reason: "daemon flush failed".into(),
                            });
                        }
                    }
                    Some(Ok(Message::Ping(payload))) => {
                        pong_deadline.as_mut().reset(Instant::now() + heartbeat.pong_timeout);
                        match tokio::time::timeout(
                            heartbeat.write_timeout,
                            ws_tx.send(Message::Pong(payload)),
                        )
                        .await
                        {
                            Ok(Ok(())) => {}
                            _ => break None,
                        }
                    }
                    Some(Ok(Message::Pong(_))) => {
                        pong_deadline.as_mut().reset(Instant::now() + heartbeat.pong_timeout);
                    }
                    Some(Ok(Message::Close(_))) => break None,
                    Some(Ok(Message::Binary(_))) => {
                        warn!("rejecting binary WebSocket frame fail-closed");
                        break Some(CloseFrame {
                            code: CloseCode::Unsupported,
                            reason: "binary frames not supported".into(),
                        });
                    }
                    Some(Ok(Message::Frame(_))) => {
                        pong_deadline.as_mut().reset(Instant::now() + heartbeat.pong_timeout);
                    }
                    Some(Err(err)) => {
                        debug!(error = %err, "WebSocket read error");
                        let code = match err {
                            tokio_tungstenite::tungstenite::Error::Capacity(_) => CloseCode::Size,
                            _ => CloseCode::Protocol,
                        };
                        break Some(CloseFrame {
                            code,
                            reason: "websocket protocol or capacity violation".into(),
                        });
                    }
                }
            }
            // Let ready browser input refresh the deadline, but never let a steady
            // stream of outbound frames starve an expired deadline.
            () = &mut pong_deadline => {
                warn!("WebSocket client heartbeat pong timeout elapsed; tearing down stale bridge");
                break Some(CloseFrame {
                    code: CloseCode::Away,
                    reason: "websocket heartbeat timeout".into(),
                });
            }
            _ = ping_interval.tick() => {
                match tokio::time::timeout(
                    heartbeat.write_timeout,
                    ws_tx.send(Message::Ping(Default::default())),
                )
                .await
                {
                    Ok(Ok(())) => {}
                    Ok(Err(_)) => break None,
                    Err(_) => {
                        warn!("timed out writing WebSocket heartbeat Ping; tearing down");
                        break None;
                    }
                }
            }
            daemon_res = daemon_lines.next_line(&mut daemon_reader) => {
                match daemon_res {
                    Ok(None) => {
                        break Some(CloseFrame {
                            code: CloseCode::Normal,
                            reason: "daemon closed stream".into(),
                        });
                    }
                    Ok(Some(mut line)) => {
                        while matches!(line.last(), Some(b'\n' | b'\r')) {
                            line.pop();
                        }
                        if line.is_empty() {
                            continue;
                        }
                        let Ok(text) = String::from_utf8(line) else {
                            warn!("daemon emitted non-UTF-8 frame; failing closed");
                            break Some(CloseFrame {
                                code: CloseCode::Invalid,
                                reason: "non-UTF-8 daemon frame".into(),
                            });
                        };
                        match tokio::time::timeout(
                            heartbeat.write_timeout,
                            ws_tx.send(Message::Text(text.into())),
                        )
                        .await
                        {
                            Ok(Ok(())) => {}
                            Ok(Err(_)) => break None,
                            Err(_) => {
                                warn!("timed out writing daemon frame to browser WebSocket; tearing down");
                                break None;
                            }
                        }
                    }
                    Err(BridgeError::FrameTooLarge { bytes, limit }) => {
                        warn!(bytes, limit, "daemon frame exceeded MAX_FRAME_BYTES");
                        break Some(CloseFrame {
                            code: CloseCode::Size,
                            reason: "daemon frame exceeded maximum size".into(),
                        });
                    }
                    Err(BridgeError::Io(err)) => {
                        debug!(error = %err, "daemon socket read failed");
                        break Some(CloseFrame {
                            code: CloseCode::Error,
                            reason: "daemon read failed".into(),
                        });
                    }
                }
            }
        }
    };

    if let Some(frame) = close_frame {
        let _ = tokio::time::timeout(
            heartbeat.write_timeout,
            ws_tx.send(Message::Close(Some(frame))),
        )
        .await;
    }
    let _ = tokio::time::timeout(heartbeat.write_timeout, ws_tx.close()).await;
    let _ = daemon_write.shutdown().await;
}

#[cfg(test)]
mod tests {
    use tokio::io::{AsyncWriteExt, BufReader};
    use tokio::sync::mpsc;

    use super::{BoundedLineReader, BridgeError};

    #[tokio::test]
    async fn bounded_line_reader_preserves_partial_bytes_across_select_cancellation() {
        let (mut writer, reader_half) = tokio::io::duplex(64 * 1024);
        let mut reader = BufReader::new(reader_half);
        let mut lines = BoundedLineReader::new(32 * 1024);
        let (cancel_tx, mut cancel_rx) = mpsc::channel::<()>(8);

        let part1 = "a".repeat(9_000);
        let part2 = "b".repeat(9_000);
        let part3 = "c".repeat(2_000);
        let expected = format!("{part1}{part2}{part3}\n");

        // Write chunk 1 (no newline), poll `next_line` first (`biased;`) so it consumes
        // chunk 1 into `lines.buf` and yields Pending, then cancel via `tokio::select!`.
        writer.write_all(part1.as_bytes()).await.unwrap();
        writer.flush().await.unwrap();
        cancel_tx.send(()).await.unwrap();
        tokio::select! {
            biased;
            _ = lines.next_line(&mut reader) => panic!("chunk 1 has no newline"),
            _ = cancel_rx.recv() => {}
        }
        assert_eq!(lines.buf.len(), part1.len());

        // Write chunk 2 and cancel again mid-line.
        writer.write_all(part2.as_bytes()).await.unwrap();
        writer.flush().await.unwrap();
        cancel_tx.send(()).await.unwrap();
        tokio::select! {
            biased;
            _ = lines.next_line(&mut reader) => panic!("chunk 2 has no newline"),
            _ = cancel_rx.recv() => {}
        }
        assert_eq!(lines.buf.len(), part1.len() + part2.len());

        // Write chunk 3 with newline; full >20 KiB line MUST be returned intact.
        writer.write_all(part3.as_bytes()).await.unwrap();
        writer.write_all(b"\n").await.unwrap();
        writer.flush().await.unwrap();

        let got = lines
            .next_line(&mut reader)
            .await
            .expect("valid line")
            .expect("some line");
        assert_eq!(got, expected.as_bytes());
    }

    #[tokio::test]
    async fn bounded_line_reader_fails_closed_on_multi_chunk_overflow_across_cancellations() {
        let (mut writer, reader_half) = tokio::io::duplex(64 * 1024);
        let mut reader = BufReader::new(reader_half);
        let mut lines = BoundedLineReader::new(1024);
        let (cancel_tx, mut cancel_rx) = mpsc::channel::<()>(8);

        // Two 400-byte chunks (total 800 <= 1024), each cancelled in `select!`.
        for i in 1..=2 {
            writer.write_all(&vec![b'x'; 400]).await.unwrap();
            writer.flush().await.unwrap();
            cancel_tx.send(()).await.unwrap();
            tokio::select! {
                biased;
                _ = lines.next_line(&mut reader) => panic!("incomplete line"),
                _ = cancel_rx.recv() => {}
            }
            assert_eq!(lines.buf.len(), i * 400);
        }

        // Third 400-byte chunk pushes cumulative total to 1200 > 1024 -> MUST fail closed!
        writer.write_all(&vec![b'y'; 400]).await.unwrap();
        writer.flush().await.unwrap();
        let err = lines
            .next_line(&mut reader)
            .await
            .expect_err("multi-chunk overflow must fail closed");
        assert!(matches!(
            err,
            BridgeError::FrameTooLarge {
                bytes: 1200,
                limit: 1024
            }
        ));
    }

    #[tokio::test]
    async fn ws_bridge_tears_down_silent_non_ponging_client_on_pong_timeout() {
        use std::time::Duration;
        use tokio::io::AsyncReadExt;
        use tokio::sync::watch;

        use super::{WsHeartbeatConfig, bridge_ws_to_daemon_io_with_heartbeat};

        let (mut client_ws_io, server_ws_io) = tokio::io::duplex(64 * 1024);
        let (_daemon_tx, daemon_read) = tokio::io::duplex(64 * 1024);
        let (daemon_write, mut daemon_rx) = tokio::io::duplex(64 * 1024);
        let (_shutdown_tx, shutdown_rx) = watch::channel(false);

        let heartbeat = WsHeartbeatConfig {
            ping_interval: Duration::from_millis(25),
            pong_timeout: Duration::from_millis(60),
            write_timeout: Duration::from_millis(100),
        };

        let bridge = tokio::spawn(bridge_ws_to_daemon_io_with_heartbeat(
            server_ws_io,
            daemon_read,
            daemon_write,
            64 * 1024,
            shutdown_rx,
            heartbeat,
        ));

        // Client socket stays completely silent (never replies to Ping frames with Pong).
        tokio::time::timeout(Duration::from_secs(2), bridge)
            .await
            .expect("silent client bridge must tear down when pong_timeout elapses")
            .expect("bridge task must not panic");

        // Verify the bridge wrote the heartbeat timeout close frame to the client socket and
        // shut down the daemon write half cleanly.
        let mut wire_bytes = Vec::new();
        let _ = client_ws_io.read_to_end(&mut wire_bytes).await;
        assert!(
            wire_bytes
                .windows(b"websocket heartbeat timeout".len())
                .any(|w| w == b"websocket heartbeat timeout"),
            "expected heartbeat timeout CloseFrame on client wire, got {} bytes",
            wire_bytes.len()
        );

        let mut daemon_buf = Vec::new();
        let _ = daemon_rx.read_to_end(&mut daemon_buf).await;
        assert!(daemon_buf.is_empty());
    }

    #[tokio::test(start_paused = true)]
    async fn ws_bridge_times_out_silent_client_with_daemon_backlog() {
        use futures::StreamExt;
        use tokio::sync::watch;
        use tokio::time::{Instant, interval_at};
        use tokio_tungstenite::WebSocketStream;
        use tokio_tungstenite::tungstenite::Message;
        use tokio_tungstenite::tungstenite::protocol::Role;
        use tokio_tungstenite::tungstenite::protocol::frame::coding::CloseCode;

        use super::{WS_PONG_TIMEOUT, WsHeartbeatConfig, bridge_ws_to_daemon_io_with_heartbeat};

        // Test a ready daemon line both alone and alongside a due Ping. No earlier
        // Ping can trigger an automatic Pong from the client.
        for ping_interval in [WS_PONG_TIMEOUT * 2, WS_PONG_TIMEOUT] {
            let heartbeat = WsHeartbeatConfig {
                ping_interval,
                write_timeout: WS_PONG_TIMEOUT * 2,
                ..WsHeartbeatConfig::default()
            };
            let (client_io, server_io) = tokio::io::duplex(1);
            let mut client = WebSocketStream::from_raw_socket(client_io, Role::Client, None).await;
            let (_shutdown_tx, shutdown_rx) = watch::channel(false);
            let start = Instant::now();
            let bridge = tokio::spawn(bridge_ws_to_daemon_io_with_heartbeat(
                server_io,
                b"{\"seq\":1}\n{\"seq\":2}\n{\"seq\":3}\n".as_slice(),
                tokio::io::sink(),
                64 * 1024,
                shutdown_rx,
                heartbeat,
            ));

            // Once the first frame arrives, stop reading. The one-byte socket holds
            // the second write in flight with the third line already buffered.
            assert_eq!(
                client.next().await.unwrap().unwrap(),
                Message::text(r#"{"seq":1}"#)
            );
            assert_eq!(Instant::now(), start);
            let deadline = start + heartbeat.pong_timeout;
            interval_at(deadline, heartbeat.pong_timeout).tick().await;

            assert_eq!(
                client.next().await.unwrap().unwrap(),
                Message::text(r#"{"seq":2}"#)
            );
            let close = match client.next().await {
                Some(Ok(Message::Close(Some(close)))) => close,
                other => panic!("expected heartbeat timeout before new writes, got {other:?}"),
            };
            assert_eq!(close.code, CloseCode::Away);
            assert_eq!(close.reason.as_str(), "websocket heartbeat timeout");
            bridge.await.expect("bridge join");
            assert_eq!(Instant::now(), deadline);
        }
    }

    #[tokio::test(start_paused = true)]
    async fn ws_bridge_sustained_daemon_streaming_does_not_starve_ping_heartbeat() {
        use futures::{SinkExt, StreamExt};
        use std::time::Duration;
        use tokio::sync::watch;
        use tokio::time::{Instant, interval_at};
        use tokio_tungstenite::WebSocketStream;
        use tokio_tungstenite::tungstenite::Message;
        use tokio_tungstenite::tungstenite::protocol::Role;
        use tokio_tungstenite::tungstenite::protocol::frame::coding::CloseCode;

        use super::{WsHeartbeatConfig, bridge_ws_to_daemon_io_with_heartbeat};

        const FRAMES: usize = 100;
        const BATCH: usize = 8;
        fn frame(seq: usize) -> String {
            format!(r#"{{"seq":{seq},"delta":"token-{seq}"}}"#)
        }

        // Even the shortest text frame cannot fit on the wire in one write. When the client
        // stops reading, the bridge blocks on output with complete daemon lines still ready.
        let (client_ws_io, server_ws_io) = tokio::io::duplex(frame(0).len());
        let (mut daemon_tx, daemon_read) = tokio::io::duplex(256 * 1024);
        let (daemon_write, _daemon_rx) = tokio::io::duplex(64 * 1024);
        let (_shutdown_tx, shutdown_rx) = watch::channel(false);

        let heartbeat = WsHeartbeatConfig {
            ping_interval: Duration::from_millis(15),
            pong_timeout: Duration::from_millis(55),
            write_timeout: Duration::from_millis(500),
        };

        let bridge = tokio::spawn(bridge_ws_to_daemon_io_with_heartbeat(
            server_ws_io,
            daemon_read,
            daemon_write,
            64 * 1024,
            shutdown_rx,
            heartbeat,
        ));

        let mut client_ws =
            WebSocketStream::from_raw_socket(client_ws_io, Role::Client, None).await;
        tokio::time::timeout(Duration::from_secs(5), async {
            let start = Instant::now();
            let mut ticks = interval_at(start + heartbeat.ping_interval, heartbeat.ping_interval);
            let mut deadline = start;
            let mut ping_due = false;
            let mut total_sent = 0usize;
            let mut received_texts = 0usize;
            let mut received_pings = 0usize;

            while received_texts < FRAMES {
                // Keep a batch queued even while sending Pongs. A gap here would let a
                // regressed lower-priority Ping arm win just because the input ran dry.
                while total_sent < FRAMES && total_sent < received_texts + BATCH {
                    let line = format!("{}\n", frame(total_sent));
                    daemon_tx
                        .write_all(line.as_bytes())
                        .await
                        .expect("bridge must remain open during sustained streaming");
                    total_sent += 1;
                    if total_sent.is_multiple_of(BATCH) || total_sent == FRAMES {
                        daemon_tx.flush().await.expect("flush daemon frames");
                    }
                }

                let item = client_ws
                    .next()
                    .await
                    .expect("bridge closed early")
                    .expect("valid ws frame");
                assert_eq!(Instant::now(), deadline, "stream stalled between barriers");
                match item {
                    Message::Text(text) => {
                        assert_eq!(text.as_str(), frame(received_texts));
                        received_texts += 1;
                        if received_texts.is_multiple_of(BATCH) {
                            assert!(!ping_due, "daemon traffic starved Ping at {deadline:?}");
                            // The client and wire buffer less than two texts combined.
                            // Even counting a pending write, input must still be queued.
                            assert!(total_sent - received_texts > 2, "daemon backlog drained");
                            // Paused time advances to the next tick only once both sides
                            // are blocked. Resume reads with Ping and daemon input due.
                            deadline = ticks.tick().await;
                            ping_due = true;
                        }
                    }
                    Message::Ping(payload) => {
                        assert!(ping_due, "unexpected Ping");
                        client_ws
                            .send(Message::Pong(payload))
                            .await
                            .expect("send Pong");
                        ping_due = false;
                        received_pings += 1;
                    }
                    other => panic!("unexpected frame during sustained streaming: {other:?}"),
                }
            }

            assert_eq!(received_texts, total_sent);
            assert_eq!(received_pings, FRAMES / BATCH);
            assert_eq!(start.elapsed(), Duration::from_millis(180));
            assert!(start.elapsed() > heartbeat.pong_timeout * 3);

            // With the backlog drained, an expired Pong deadline can no longer hide behind
            // ready daemon reads. Require a live heartbeat before allowing daemon EOF.
            let deadline = ticks.tick().await;
            let payload = match client_ws.next().await {
                Some(Ok(Message::Ping(payload))) => payload,
                other => panic!("expected live heartbeat after streaming, got {other:?}"),
            };
            assert_eq!(Instant::now(), deadline);
            client_ws
                .send(Message::Pong(payload))
                .await
                .expect("send final Pong");
            daemon_tx.shutdown().await.expect("daemon EOF");

            let close = match client_ws.next().await {
                Some(Ok(Message::Close(Some(close)))) => close,
                other => panic!("expected normal close frame on daemon EOF, got {other:?}"),
            };
            assert_eq!(close.code, CloseCode::Normal);
            assert_eq!(close.reason.as_str(), "daemon closed stream");
            bridge.await.expect("bridge join");
        })
        .await
        .expect("client stream must complete cleanly when daemon finishes");
    }

    #[tokio::test]
    async fn ws_bridge_clamps_zero_ping_interval_without_panicking() {
        use std::time::Duration;
        use tokio::sync::watch;

        use super::{WsHeartbeatConfig, bridge_ws_to_daemon_io_with_heartbeat};

        let (_client_ws_io, server_ws_io) = tokio::io::duplex(16 * 1024);
        let (_daemon_tx, daemon_read) = tokio::io::duplex(16 * 1024);
        let (daemon_write, _daemon_rx) = tokio::io::duplex(16 * 1024);
        let (shutdown_tx, shutdown_rx) = watch::channel(false);

        let heartbeat = WsHeartbeatConfig {
            ping_interval: Duration::ZERO,
            pong_timeout: Duration::from_millis(40),
            write_timeout: Duration::from_millis(100),
        };

        let bridge = tokio::spawn(bridge_ws_to_daemon_io_with_heartbeat(
            server_ws_io,
            daemon_read,
            daemon_write,
            16 * 1024,
            shutdown_rx,
            heartbeat,
        ));
        let _ = shutdown_tx.send(true);
        tokio::time::timeout(Duration::from_secs(2), bridge)
            .await
            .expect("bridge exits cleanly")
            .expect("Duration::ZERO ping_interval must not panic");
    }
}
