//! Fail-closed bidirectional WebSocket <-> daemon Unix socket JSON-RPC bridge (`[D55]`, `PR-08`).

use epsilon_proto::RpcRequest;
use futures::{SinkExt, StreamExt};
use tokio::io::{AsyncBufRead, AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::UnixStream;
use tokio::sync::watch;
use tokio_tungstenite::WebSocketStream;
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::tungstenite::protocol::frame::coding::CloseCode;
use tokio_tungstenite::tungstenite::protocol::{CloseFrame, Role, WebSocketConfig};
use tracing::{debug, warn};

/// Read a single newline-delimited frame from `reader` without allocating past
/// `max_bytes + 1` (`PR-08`).
///
/// Returns:
/// - `Ok(0)` on clean EOF.
/// - `Ok(n)` where `n <= max_bytes` on a complete bounded line.
/// - `Ok(n)` where `n > max_bytes` if the line exceeded `max_bytes` (the caller
///   must fail closed and tear down the stream).
pub async fn read_bounded_line<R: AsyncBufRead + Unpin>(
    reader: &mut R,
    buf: &mut Vec<u8>,
    max_bytes: usize,
) -> std::io::Result<usize> {
    buf.clear();
    let mut total = 0usize;
    loop {
        let available = reader.fill_buf().await?;
        if available.is_empty() {
            return Ok(total);
        }
        if let Some(nl_pos) = available.iter().position(|&b| b == b'\n') {
            let take = nl_pos + 1;
            let allowed = max_bytes.saturating_add(1).saturating_sub(buf.len());
            let copy_len = take.min(allowed);
            buf.extend_from_slice(&available[..copy_len]);
            total = total.saturating_add(take);
            reader.consume(take);
            return Ok(total);
        }
        let len = available.len();
        let allowed = max_bytes.saturating_add(1).saturating_sub(buf.len());
        let copy_len = len.min(allowed);
        buf.extend_from_slice(&available[..copy_len]);
        total = total.saturating_add(len);
        reader.consume(len);
        if total > max_bytes {
            return Ok(total);
        }
    }
}

/// Bridge an already-upgraded authenticated WebSocket stream bidirectionally to
/// the daemon Unix domain socket.
///
/// Guarantees:
/// - Strict `max_frame_bytes` enforcement in BOTH directions (`PR-08`).
/// - Rejects non-text (binary) messages, newline framing injection, and malformed
///   JSON-RPC requests fail-closed.
/// - Single `select!` loop with zero spawned child tasks: when either side closes
///   or `shutdown_rx` fires, both the WebSocket and `UnixStream` close immediately.
pub async fn bridge_ws_to_daemon<S>(
    upgraded: S,
    daemon_stream: UnixStream,
    max_frame_bytes: usize,
    mut shutdown_rx: watch::Receiver<bool>,
) where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    let ws_cfg = WebSocketConfig::default()
        .max_message_size(Some(max_frame_bytes))
        .max_frame_size(Some(max_frame_bytes));
    let ws = WebSocketStream::from_raw_socket(upgraded, Role::Server, Some(ws_cfg)).await;

    let (mut ws_tx, mut ws_rx) = ws.split();
    let (unix_read, mut unix_write) = daemon_stream.into_split();
    let mut daemon_reader = BufReader::new(unix_read);
    let mut line_buf: Vec<u8> = Vec::with_capacity(4096);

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
                        // Fail-closed schema validation against epsilon-proto RpcRequest.
                        let parsed: RpcRequest = match serde_json::from_str(raw) {
                            Ok(req) => req,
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
                        if let Err(err) = unix_write.write_all(&encoded).await {
                            debug!(error = %err, "daemon socket write failed");
                            break Some(CloseFrame {
                                code: CloseCode::Error,
                                reason: "daemon write failed".into(),
                            });
                        }
                        if let Err(err) = unix_write.flush().await {
                            debug!(error = %err, "daemon socket flush failed");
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
            daemon_res = read_bounded_line(&mut daemon_reader, &mut line_buf, max_frame_bytes) => {
                match daemon_res {
                    Ok(0) => {
                        break Some(CloseFrame {
                            code: CloseCode::Normal,
                            reason: "daemon closed stream".into(),
                        });
                    }
                    Ok(n) if n > max_frame_bytes => {
                        warn!(bytes = n, limit = max_frame_bytes, "daemon frame exceeded MAX_FRAME_BYTES");
                        break Some(CloseFrame {
                            code: CloseCode::Size,
                            reason: "daemon frame exceeded maximum size".into(),
                        });
                    }
                    Ok(_) => {
                        while matches!(line_buf.last(), Some(b'\n' | b'\r')) {
                            line_buf.pop();
                        }
                        if line_buf.is_empty() {
                            continue;
                        }
                        let Ok(text) = std::str::from_utf8(&line_buf) else {
                            warn!("daemon emitted non-UTF-8 frame; failing closed");
                            break Some(CloseFrame {
                                code: CloseCode::Invalid,
                                reason: "non-UTF-8 daemon frame".into(),
                            });
                        };
                        if ws_tx.send(Message::Text(text.to_owned().into())).await.is_err() {
                            break None;
                        }
                    }
                    Err(err) => {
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
    let _ = unix_write.shutdown().await;
}
