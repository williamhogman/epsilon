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
use futures::{SinkExt, StreamExt};
use tokio::io::{AsyncBufRead, AsyncBufReadExt, AsyncRead, AsyncWrite, AsyncWriteExt, BufReader};
use tokio::net::UnixStream;
use tokio::sync::watch;
use tokio_tungstenite::WebSocketStream;
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::tungstenite::protocol::frame::coding::CloseCode;
use tokio_tungstenite::tungstenite::protocol::{CloseFrame, Role, WebSocketConfig};
use tracing::{debug, warn};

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
                return Ok(Some(std::mem::take(&mut self.buf)));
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
    mut daemon_write: W,
    max_frame_bytes: usize,
    mut shutdown_rx: watch::Receiver<bool>,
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
    let mut daemon_reader = BufReader::new(daemon_read);
    let mut daemon_lines = BoundedLineReader::new(max_frame_bytes);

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
                                code: CloseCode::Error,
                                reason: "failed to encode JSON-RPC request".into(),
                            });
                        };
                        if encoded.len() > max_frame_bytes {
                            break Some(CloseFrame {
                                code: CloseCode::Size,
                                reason: "frame exceeds maximum allowed size".into(),
                            });
                        }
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
                        if ws_tx.send(Message::Pong(payload)).await.is_err() {
                            break None;
                        }
                    }
                    Some(Ok(Message::Pong(_))) => {}
                    Some(Ok(Message::Close(_))) => break None,
                    Some(Ok(Message::Binary(_))) => {
                        warn!("rejecting binary WebSocket frame fail-closed");
                        break Some(CloseFrame {
                            code: CloseCode::Unsupported,
                            reason: "binary frames not supported".into(),
                        });
                    }
                    Some(Ok(Message::Frame(_))) => {}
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
                        if ws_tx.send(Message::Text(text.into())).await.is_err() {
                            break None;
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
        let _ = ws_tx.send(Message::Close(Some(frame))).await;
    }
    let _ = ws_tx.close().await;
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
}
