//! Integration tests for `epsilon-coord` Blind E2EE WSS Stream Relay (`/v1/relay/daemon/{slot}/ws`
//! and `/v1/relay/client/ws`):
//! 1. First-frame auth enforcement in `HostingMode::Private` (missing/bad/timed-out -> 1008; valid -> ok).
//! 2. Invalid `{slot}` validation (raw PeerId / non-hex rejected with 400).
//! 3. Blind relay slot ownership proof (`slot_claim_token` prevents unauthorized takeover/eviction
//!    while allowing legitimate daemon reconnect with matching token).
//! 4. Per-stream directional `Credit` flow control, clamped credit forwarding (no credit desync),
//!    bounded queue overflow fail-closed teardown (zero silent frame loss / zero leaked streams).
//! 5. `max_streams_per_client`, offline slot `RelayOp::Error`, and bidirectional disconnect propagation.

use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use epsilon_coord::{
    CoordServerConfig, CoordServerHandle, HostingMode, OpenModeConfig, PrivateModeConfig,
    RelayAuthFrame, RelayErrorCode, RelayFrame, RelayOp, RelayStreamLimits,
};
use epsilon_crypto::Clock;
use futures::{SinkExt, StreamExt};
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::tungstenite::error::Error as WsError;
use tokio_tungstenite::tungstenite::protocol::frame::coding::CloseCode;

struct FixedClock(AtomicU64);

impl FixedClock {
    fn new(ms: u64) -> Self {
        Self(AtomicU64::new(ms))
    }
}

impl Clock for FixedClock {
    fn now_ms(&self) -> u64 {
        self.0.load(Ordering::SeqCst)
    }
}

async fn recv_relay_frame(
    ws: &mut tokio_tungstenite::WebSocketStream<
        tokio_tungstenite::MaybeTlsStream<tokio::net::TcpStream>,
    >,
) -> RelayFrame {
    let msg = tokio::time::timeout(Duration::from_secs(2), ws.next())
        .await
        .expect("recv timeout")
        .expect("stream open")
        .expect("ws ok");
    match msg {
        Message::Binary(b) => RelayFrame::decode(&b, 256 * 1024).expect("decode relay frame"),
        other => panic!("expected binary RelayFrame, got {other:?}"),
    }
}

async fn expect_policy_close(
    ws: &mut tokio_tungstenite::WebSocketStream<
        tokio_tungstenite::MaybeTlsStream<tokio::net::TcpStream>,
    >,
    label: &str,
) {
    let mut got_policy = false;
    while let Some(item) = tokio::time::timeout(Duration::from_secs(2), ws.next())
        .await
        .unwrap_or_else(|_| panic!("{label}: timeout waiting for 1008"))
    {
        match item {
            Ok(Message::Close(Some(cf))) => {
                assert_eq!(cf.code, CloseCode::Policy, "{label}: expected 1008");
                got_policy = true;
                break;
            }
            Ok(Message::Binary(b)) => {
                panic!(
                    "{label}: unexpected binary frame ({} bytes) before 1008",
                    b.len()
                );
            }
            Ok(_) => {}
            Err(_) => break,
        }
    }
    assert!(got_policy, "{label}: expected CloseCode::Policy (1008)");
}

#[tokio::test]
async fn private_mode_first_frame_auth_enforced_and_invalid_slot_rejected() {
    let clock = Arc::new(FixedClock::new(10_000));
    let cfg = CoordServerConfig {
        hosting_mode: HostingMode::Private(PrivateModeConfig::with_token("top-secret-token")),
        relay_limits: RelayStreamLimits {
            auth_timeout_ms: 200,
            ..RelayStreamLimits::default()
        },
        ..CoordServerConfig::default()
    };

    let server = CoordServerHandle::bind(cfg, clock)
        .await
        .expect("bind coord");
    let slot = "0123456789abcdef0123456789abcdef";
    let daemon_claim = "daemon-claim-secret-0123456789abcdef";

    // 1. Invalid slot (raw label / non-hex) rejected with 400 Bad Request at upgrade.
    let err = tokio_tungstenite::connect_async(server.ws_url("/v1/relay/daemon/not-hex-slot/ws"))
        .await
        .expect_err("invalid slot must be rejected");
    assert!(matches!(err, WsError::Http(resp) if resp.status() == http::StatusCode::BAD_REQUEST));

    // 2. Missing auth (sending Open directly) -> 1008 Policy close!
    {
        let (mut ws, _) = tokio_tungstenite::connect_async(server.ws_url("/v1/relay/client/ws"))
            .await
            .expect("upgrade client ws");
        let open = RelayFrame::open_client(1, slot, b"hi")
            .unwrap()
            .encode(4096)
            .unwrap();
        ws.send(Message::Binary(open.into())).await.unwrap();
        expect_policy_close(&mut ws, "missing-auth").await;
    }

    // 3. Bad token in first-frame Auth -> 1008 Policy close!
    {
        let (mut ws, _) = tokio_tungstenite::connect_async(server.ws_url("/v1/relay/client/ws"))
            .await
            .expect("upgrade client ws");
        let bad = RelayFrame::auth(&RelayAuthFrame::with_token("wrong-token"))
            .unwrap()
            .encode(4096)
            .unwrap();
        ws.send(Message::Binary(bad.into())).await.unwrap();
        expect_policy_close(&mut ws, "bad-token").await;
    }

    // 4. Auth timeout (sending nothing for > 200ms) -> 1008 Policy close!
    {
        let (mut ws, _) = tokio_tungstenite::connect_async(server.ws_url("/v1/relay/client/ws"))
            .await
            .expect("upgrade client ws");
        expect_policy_close(&mut ws, "auth-timeout").await;
    }

    // 5. Daemon with valid bearer token but MISSING `slot_claim_token` -> 1008 Policy close!
    {
        let (mut ws, _) =
            tokio_tungstenite::connect_async(server.ws_url(&format!("/v1/relay/daemon/{slot}/ws")))
                .await
                .expect("daemon ws");
        let no_claim = RelayFrame::auth(&RelayAuthFrame::with_token("top-secret-token"))
            .unwrap()
            .encode(4096)
            .unwrap();
        ws.send(Message::Binary(no_claim.into())).await.unwrap();
        expect_policy_close(&mut ws, "daemon-missing-claim").await;
    }

    // 6. Valid first-frame Auth + `slot_claim_token` on daemon and Auth on client -> relays ciphertext!
    let (mut daemon_ws, _) =
        tokio_tungstenite::connect_async(server.ws_url(&format!("/v1/relay/daemon/{slot}/ws")))
            .await
            .expect("daemon ws");
    let daemon_auth_wire = RelayFrame::auth(
        &RelayAuthFrame::with_token("top-secret-token").with_slot_claim_token(daemon_claim),
    )
    .unwrap()
    .encode(4096)
    .unwrap();
    daemon_ws
        .send(Message::Binary(daemon_auth_wire.into()))
        .await
        .unwrap();

    let (mut client_ws, _) = tokio_tungstenite::connect_async(server.ws_url("/v1/relay/client/ws"))
        .await
        .expect("client ws");
    let client_auth_wire = RelayFrame::auth(&RelayAuthFrame::with_token("top-secret-token"))
        .unwrap()
        .encode(4096)
        .unwrap();
    client_ws
        .send(Message::Binary(client_auth_wire.into()))
        .await
        .unwrap();

    tokio::time::sleep(Duration::from_millis(30)).await;

    let open = RelayFrame::open_client(42, slot, b"\x01opaque-init")
        .unwrap()
        .encode(4096)
        .unwrap();
    client_ws.send(Message::Binary(open.into())).await.unwrap();

    let daemon_open = recv_relay_frame(&mut daemon_ws).await;
    assert_eq!(daemon_open.op, RelayOp::Open);
    assert_eq!(daemon_open.payload, b"\x01opaque-init");
    let dsid = daemon_open.stream_id;

    let reply = RelayFrame::data(dsid, b"opaque-reply".to_vec())
        .encode(4096)
        .unwrap();
    daemon_ws.send(Message::Binary(reply.into())).await.unwrap();

    let client_reply = recv_relay_frame(&mut client_ws).await;
    assert_eq!(client_reply.stream_id, 42);
    assert_eq!(client_reply.op, RelayOp::Data);
    assert_eq!(client_reply.payload, b"opaque-reply");

    server.shutdown().await;
}

#[tokio::test]
async fn relay_slot_ownership_prevents_hijack_and_allows_legitimate_reconnect() {
    let clock = Arc::new(FixedClock::new(15_000));
    let cfg = CoordServerConfig {
        hosting_mode: HostingMode::Open(OpenModeConfig {
            pow_difficulty_bits: 0,
            ..OpenModeConfig::default()
        }),
        relay_limits: RelayStreamLimits {
            auth_timeout_ms: 250,
            ..RelayStreamLimits::default()
        },
        ..CoordServerConfig::default()
    };

    let server = CoordServerHandle::bind(cfg, clock)
        .await
        .expect("bind coord");
    let slot = "fedcba9876543210fedcba9876543210";
    let owner_claim = "owner-secret-claim-token-000000000001";
    let attacker_claim = "attacker-forged-claim-token-999999999";

    // 1. Legitimate daemon registers `{slot}` with `owner_claim`.
    let (mut daemon_ws, _) =
        tokio_tungstenite::connect_async(server.ws_url(&format!("/v1/relay/daemon/{slot}/ws")))
            .await
            .expect("owner daemon ws");
    daemon_ws
        .send(Message::Binary(
            RelayFrame::auth(&RelayAuthFrame::with_slot_claim(owner_claim))
                .unwrap()
                .encode(4096)
                .unwrap()
                .into(),
        ))
        .await
        .unwrap();
    tokio::time::sleep(Duration::from_millis(30)).await;

    // Client opens an active stream to `{slot}`.
    let (mut client_ws, _) = tokio_tungstenite::connect_async(server.ws_url("/v1/relay/client/ws"))
        .await
        .expect("client ws");
    client_ws
        .send(Message::Binary(
            RelayFrame::open_client(7, slot, b"stream-open")
                .unwrap()
                .encode(4096)
                .unwrap()
                .into(),
        ))
        .await
        .unwrap();
    let d_open = recv_relay_frame(&mut daemon_ws).await;
    assert_eq!(d_open.op, RelayOp::Open);
    let dsid = d_open.stream_id;

    // 2. Attacker knowing `{slot}` attempts takeover with wrong `claim_token` -> closed 1008!
    {
        let (mut evil_ws, _) =
            tokio_tungstenite::connect_async(server.ws_url(&format!("/v1/relay/daemon/{slot}/ws")))
                .await
                .expect("evil ws");
        evil_ws
            .send(Message::Binary(
                RelayFrame::auth(&RelayAuthFrame::with_slot_claim(attacker_claim))
                    .unwrap()
                    .encode(4096)
                    .unwrap()
                    .into(),
            ))
            .await
            .unwrap();
        expect_policy_close(&mut evil_ws, "slot-hijack-attempt").await;
    }

    // 3. Active daemon and client stream MUST remain 100% undisturbed!
    client_ws
        .send(Message::Binary(
            RelayFrame::data(7, b"still-alive".to_vec())
                .encode(4096)
                .unwrap()
                .into(),
        ))
        .await
        .unwrap();
    let d_data = recv_relay_frame(&mut daemon_ws).await;
    assert_eq!(d_data.stream_id, dsid);
    assert_eq!(d_data.op, RelayOp::Data);
    assert_eq!(d_data.payload, b"still-alive");

    // 4. Legitimate daemon reconnects with MATCHING `owner_claim` -> cleanly replaces its own slot!
    let (mut daemon_ws2, _) =
        tokio_tungstenite::connect_async(server.ws_url(&format!("/v1/relay/daemon/{slot}/ws")))
            .await
            .expect("owner reconnect ws");
    daemon_ws2
        .send(Message::Binary(
            RelayFrame::auth(&RelayAuthFrame::with_slot_claim(owner_claim))
                .unwrap()
                .encode(4096)
                .unwrap()
                .into(),
        ))
        .await
        .unwrap();

    // Old stream 7 receives Close from displacement.
    let displaced_close = recv_relay_frame(&mut client_ws).await;
    assert_eq!(displaced_close.stream_id, 7);
    assert_eq!(displaced_close.op, RelayOp::Close);

    // Client opens a new stream 8 which routes cleanly to the reconnected daemon!
    client_ws
        .send(Message::Binary(
            RelayFrame::open_client(8, slot, b"after-reconnect")
                .unwrap()
                .encode(4096)
                .unwrap()
                .into(),
        ))
        .await
        .unwrap();
    let d_open2 = recv_relay_frame(&mut daemon_ws2).await;
    assert_eq!(d_open2.op, RelayOp::Open);
    assert_eq!(d_open2.payload, b"after-reconnect");

    server.shutdown().await;
}

#[tokio::test]
async fn relay_credit_flow_control_clamping_stream_limits_and_disconnect_propagation() {
    let clock = Arc::new(FixedClock::new(20_000));
    let cfg = CoordServerConfig {
        hosting_mode: HostingMode::Open(OpenModeConfig {
            pow_difficulty_bits: 0,
            ..OpenModeConfig::default()
        }),
        relay_limits: RelayStreamLimits {
            max_streams_per_client: 2,
            initial_stream_credits: 2,
            max_stream_credits: 4,
            ..RelayStreamLimits::default()
        },
        ..CoordServerConfig::default()
    };

    let server = CoordServerHandle::bind(cfg, clock)
        .await
        .expect("bind coord");
    let slot = "abcdef0123456789abcdef0123456789";
    let claim = "credit-test-claim-0123456789abcdef";

    let (mut client_ws, _) = tokio_tungstenite::connect_async(server.ws_url("/v1/relay/client/ws"))
        .await
        .expect("client ws");

    // 1. Opening to an offline slot returns Error(SlotOffline).
    let open_offline = RelayFrame::open_client(1, slot, b"init")
        .unwrap()
        .encode(4096)
        .unwrap();
    client_ws
        .send(Message::Binary(open_offline.into()))
        .await
        .unwrap();
    let err_frame = recv_relay_frame(&mut client_ws).await;
    assert_eq!(err_frame.stream_id, 1);
    assert_eq!(err_frame.op, RelayOp::Error);
    let (code, _) = RelayFrame::parse_error(&err_frame.payload).unwrap();
    assert_eq!(code, RelayErrorCode::SlotOffline);

    // 2. Register daemon on slot with valid claim token.
    let (mut daemon_ws, _) =
        tokio_tungstenite::connect_async(server.ws_url(&format!("/v1/relay/daemon/{slot}/ws")))
            .await
            .expect("daemon ws");
    daemon_ws
        .send(Message::Binary(
            RelayFrame::auth(&RelayAuthFrame::with_slot_claim(claim))
                .unwrap()
                .encode(4096)
                .unwrap()
                .into(),
        ))
        .await
        .unwrap();
    tokio::time::sleep(Duration::from_millis(30)).await;

    // 3. Clamped Credit forwarding test:
    //    `initial_stream_credits = 2`, `max_stream_credits = 4`.
    //    Daemon grants `Credit(100)` -> relay clamps to 4, MUST forward ONLY effective delta `2`!
    //    Daemon grants another `Credit(100)` while already at 4 -> effective delta `0`, MUST NOT forward!
    client_ws
        .send(Message::Binary(
            RelayFrame::open_client(10, slot, b"s10")
                .unwrap()
                .encode(4096)
                .unwrap()
                .into(),
        ))
        .await
        .unwrap();
    let d_open10 = recv_relay_frame(&mut daemon_ws).await;
    let dsid10 = d_open10.stream_id;

    daemon_ws
        .send(Message::Binary(
            RelayFrame::credit(dsid10, 100).encode(4096).unwrap().into(),
        ))
        .await
        .unwrap();
    let c_credit = recv_relay_frame(&mut client_ws).await;
    assert_eq!(c_credit.stream_id, 10);
    assert_eq!(c_credit.op, RelayOp::Credit);
    assert_eq!(
        RelayFrame::parse_credit(&c_credit.payload).unwrap(),
        2,
        "clamped credit MUST forward effective delta (4 - 2 = 2), NOT raw 100"
    );

    // Second redundant grant while window already at max_stream_credits (4) forwards nothing,
    // followed by a Data frame from daemon so we confirm no extra Credit preceded it!
    daemon_ws
        .send(Message::Binary(
            RelayFrame::credit(dsid10, 50).encode(4096).unwrap().into(),
        ))
        .await
        .unwrap();
    daemon_ws
        .send(Message::Binary(
            RelayFrame::data(dsid10, b"marker".to_vec())
                .encode(4096)
                .unwrap()
                .into(),
        ))
        .await
        .unwrap();
    let marker = recv_relay_frame(&mut client_ws).await;
    assert_eq!(
        marker.op,
        RelayOp::Data,
        "zero-effective clamped Credit MUST NOT be forwarded"
    );
    assert_eq!(marker.payload, b"marker");

    // Client can now send exactly 4 Data frames (2 initial + 2 clamped effective); 5th fails closed!
    for i in 0..4u8 {
        client_ws
            .send(Message::Binary(
                RelayFrame::data(10, vec![i]).encode(4096).unwrap().into(),
            ))
            .await
            .unwrap();
        let df = recv_relay_frame(&mut daemon_ws).await;
        assert_eq!(df.op, RelayOp::Data);
        assert_eq!(df.payload, vec![i]);
    }
    client_ws
        .send(Message::Binary(
            RelayFrame::data(10, vec![99]).encode(4096).unwrap().into(),
        ))
        .await
        .unwrap();
    let fc_err = recv_relay_frame(&mut client_ws).await;
    assert_eq!(fc_err.stream_id, 10);
    assert_eq!(fc_err.op, RelayOp::Error);
    assert_eq!(
        RelayFrame::parse_error(&fc_err.payload).unwrap().0,
        RelayErrorCode::FlowControlExceeded
    );
    let d_close = recv_relay_frame(&mut daemon_ws).await;
    assert_eq!(d_close.stream_id, dsid10);
    assert_eq!(d_close.op, RelayOp::Close);

    // 4. Open 2 streams (at max_streams_per_client=2), then 3rd fails with StreamLimitExceeded.
    client_ws
        .send(Message::Binary(
            RelayFrame::open_client(20, slot, b"a")
                .unwrap()
                .encode(4096)
                .unwrap()
                .into(),
        ))
        .await
        .unwrap();
    let d_open20 = recv_relay_frame(&mut daemon_ws).await;
    assert_eq!(d_open20.op, RelayOp::Open);

    client_ws
        .send(Message::Binary(
            RelayFrame::open_client(21, slot, b"b")
                .unwrap()
                .encode(4096)
                .unwrap()
                .into(),
        ))
        .await
        .unwrap();
    let d_open21 = recv_relay_frame(&mut daemon_ws).await;
    assert_eq!(d_open21.op, RelayOp::Open);

    client_ws
        .send(Message::Binary(
            RelayFrame::open_client(22, slot, b"c")
                .unwrap()
                .encode(4096)
                .unwrap()
                .into(),
        ))
        .await
        .unwrap();
    let lim_err = recv_relay_frame(&mut client_ws).await;
    assert_eq!(lim_err.stream_id, 22);
    assert_eq!(lim_err.op, RelayOp::Error);
    assert_eq!(
        RelayFrame::parse_error(&lim_err.payload).unwrap().0,
        RelayErrorCode::StreamLimitExceeded
    );

    // 5. Daemon disconnects -> client receives Close for BOTH open streams (20 and 21)!
    let _ = daemon_ws.close(None).await;
    drop(daemon_ws);
    let mut closed_ids = vec![
        recv_relay_frame(&mut client_ws).await,
        recv_relay_frame(&mut client_ws).await,
    ];
    for f in &closed_ids {
        assert_eq!(f.op, RelayOp::Close);
    }
    closed_ids.sort_by_key(|f| f.stream_id);
    assert_eq!(closed_ids[0].stream_id, 20);
    assert_eq!(closed_ids[1].stream_id, 21);

    // 6. Client disconnect propagation: reconnect daemon + new client, open stream, drop client -> daemon gets Close!
    let (mut daemon_ws2, _) =
        tokio_tungstenite::connect_async(server.ws_url(&format!("/v1/relay/daemon/{slot}/ws")))
            .await
            .expect("daemon ws2");
    daemon_ws2
        .send(Message::Binary(
            RelayFrame::auth(&RelayAuthFrame::with_slot_claim(claim))
                .unwrap()
                .encode(4096)
                .unwrap()
                .into(),
        ))
        .await
        .unwrap();
    let (mut client_ws2, _) =
        tokio_tungstenite::connect_async(server.ws_url("/v1/relay/client/ws"))
            .await
            .expect("client ws2");
    tokio::time::sleep(Duration::from_millis(30)).await;
    client_ws2
        .send(Message::Binary(
            RelayFrame::open_client(30, slot, b"z")
                .unwrap()
                .encode(4096)
                .unwrap()
                .into(),
        ))
        .await
        .unwrap();
    let d_open30 = recv_relay_frame(&mut daemon_ws2).await;
    let dsid30 = d_open30.stream_id;

    let _ = client_ws2.close(None).await;
    drop(client_ws2);
    let d_close30 = recv_relay_frame(&mut daemon_ws2).await;
    assert_eq!(d_close30.stream_id, dsid30);
    assert_eq!(d_close30.op, RelayOp::Close);
    assert_eq!(server.active_relay_streams(), 0);

    server.shutdown().await;
}

#[tokio::test]
async fn relay_bounded_queue_overflow_tears_down_slow_peer_with_zero_leaked_streams() {
    let clock = Arc::new(FixedClock::new(30_000));
    let cfg = CoordServerConfig {
        hosting_mode: HostingMode::Open(OpenModeConfig {
            pow_difficulty_bits: 0,
            ..OpenModeConfig::default()
        }),
        relay_limits: RelayStreamLimits {
            per_stream_queue_frames: 1,
            initial_stream_credits: 64,
            max_stream_credits: 64,
            max_relay_frame_bytes: 64 * 1024,
            ..RelayStreamLimits::default()
        },
        ..CoordServerConfig::default()
    };

    let server = CoordServerHandle::bind(cfg, clock)
        .await
        .expect("bind coord");
    let slot = "11223344556677881122334455667788";
    let claim = "overflow-test-claim-0123456789abcd";

    // Register a daemon that stops reading from its WebSocket (simulating a stalled peer).
    let (mut stalled_daemon_ws, _) =
        tokio_tungstenite::connect_async(server.ws_url(&format!("/v1/relay/daemon/{slot}/ws")))
            .await
            .expect("daemon ws");
    stalled_daemon_ws
        .send(Message::Binary(
            RelayFrame::auth(&RelayAuthFrame::with_slot_claim(claim))
                .unwrap()
                .encode(4096)
                .unwrap()
                .into(),
        ))
        .await
        .unwrap();
    tokio::time::sleep(Duration::from_millis(30)).await;

    let (mut client_ws, _) = tokio_tungstenite::connect_async(server.ws_url("/v1/relay/client/ws"))
        .await
        .expect("client ws");

    // Open stream and flood large frames while stalled_daemon_ws NEVER calls `.next()`.
    // Eventually the TCP send buffer + 1-slot mpsc queue fill, triggering fail-closed teardown
    // of the stalled daemon AND delivery of `RelayOp::Close` back to the client!
    let big_payload = vec![0xAAu8; 60 * 1024];
    client_ws
        .send(Message::Binary(
            RelayFrame::open_client(1, slot, &big_payload)
                .unwrap()
                .encode(64 * 1024)
                .unwrap()
                .into(),
        ))
        .await
        .unwrap();

    let mut saw_close = false;
    for _ in 0..64 {
        if client_ws
            .send(Message::Binary(
                RelayFrame::data(1, big_payload.clone())
                    .encode(64 * 1024)
                    .unwrap()
                    .into(),
            ))
            .await
            .is_err()
        {
            break;
        }
        if let Ok(Some(Ok(Message::Binary(bytes)))) =
            tokio::time::timeout(Duration::from_millis(5), client_ws.next()).await
            && let Ok(frame) = RelayFrame::decode(&bytes, 64 * 1024)
            && frame.op == RelayOp::Close
            && frame.stream_id == 1
        {
            saw_close = true;
            break;
        }
    }
    if !saw_close {
        // Wait for the fail-closed Close frame if the burst filled the buffer on the last frames.
        while let Ok(Some(Ok(Message::Binary(bytes)))) =
            tokio::time::timeout(Duration::from_secs(2), client_ws.next()).await
        {
            if let Ok(frame) = RelayFrame::decode(&bytes, 64 * 1024)
                && frame.op == RelayOp::Close
                && frame.stream_id == 1
            {
                saw_close = true;
                break;
            }
        }
    }

    assert!(
        saw_close,
        "overflowing a stalled peer's bounded queue MUST tear down the peer and send Close (never silently drop frames)"
    );
    assert_eq!(
        server.active_relay_streams(),
        0,
        "all stream map entries MUST be cleaned up on overflow teardown"
    );

    drop(stalled_daemon_ws);
    server.shutdown().await;
}
