//! Deterministic tests for reverse-proxy & NixOS deployment hardening:
//! `--access-token-file` loading and fail-closed checks, `trust_forwarded_for` rightmost-IP
//! extraction (anti-spoofing), `max_connections` semaphore enforcement without permit leaks,
//! and configurable `max_pin_attempts` & `pin_ttl_ms` (ADR 0027).

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use epsilon_coord::{
    CoordAuth, CoordClient, CoordError, CoordServerConfig, CoordServerHandle,
    CreatePairSlotRequest, HostingMode, ManualClock, OpenModeConfig, PairConfirmAction, PairRole,
    PairingLimits, Spake2Host, Spake2Joiner, SubmitPairAttemptRequest, SubmitPairConfirmRequest,
    extract_client_ip, read_access_token_file, resolve_access_token, resolve_storage_path,
};
use epsilon_crypto::encode_base64;
use http::{HeaderMap, HeaderValue};
use rand::SeedableRng;
use rand_chacha::ChaCha20Rng;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

#[test]
fn access_token_file_and_state_dir_resolution_fail_closed() {
    let tmp = tempfile::tempdir().expect("tempdir");

    // 1. Valid token file trims trailing CRLF / LF cleanly without touching interior bytes.
    let tok_path = tmp.path().join("access-token");
    std::fs::write(&tok_path, "super-secret-token-42\r\n").expect("write token");
    let loaded = read_access_token_file(&tok_path).expect("read token");
    assert_eq!(loaded.as_str(), "super-secret-token-42");

    // 2. Empty or whitespace-only token file fails closed.
    let empty_path = tmp.path().join("empty-token");
    std::fs::write(&empty_path, "   \r\n").expect("write empty");
    assert!(matches!(
        read_access_token_file(&empty_path),
        Err(CoordError::InvalidInput(_))
    ));

    // 3. Missing token file fails closed.
    let missing = tmp.path().join("does-not-exist");
    assert!(matches!(
        read_access_token_file(&missing),
        Err(CoordError::InvalidInput(_))
    ));

    // 4. Simultaneous inline token and token file fails closed.
    assert!(matches!(
        resolve_access_token(Some("inline".to_owned()), Some(&tok_path)),
        Err(CoordError::InvalidInput(_))
    ));
    assert_eq!(
        resolve_access_token(None, Some(&tok_path))
            .unwrap()
            .as_deref(),
        Some("super-secret-token-42")
    );

    // 5. `--state-dir` maps to `<DIR>/mailbox.snapshot.json` and conflicts with `--storage-path`.
    assert_eq!(
        resolve_storage_path(None, Some(PathBuf::from("/var/lib/epsilon-coord"))).unwrap(),
        Some(PathBuf::from(
            "/var/lib/epsilon-coord/mailbox.snapshot.json"
        ))
    );
    assert!(matches!(
        resolve_storage_path(
            Some(PathBuf::from("/tmp/a.json")),
            Some(PathBuf::from("/var/lib/epsilon-coord")),
        ),
        Err(CoordError::InvalidInput(_))
    ));
}

#[test]
fn extract_client_ip_ignores_xff_by_default_and_uses_rightmost_valid_ip_when_trusted() {
    let peer = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 54321);
    let mut headers = HeaderMap::new();
    headers.insert(
        "x-forwarded-for",
        HeaderValue::from_static("198.51.100.1, 203.0.113.50"),
    );

    // Default (`trust_forwarded_for = false`): ALWAYS ignores XFF.
    assert_eq!(
        extract_client_ip(peer, &headers, false),
        IpAddr::V4(Ipv4Addr::LOCALHOST)
    );

    // Trusted proxy (`trust_forwarded_for = true`): uses RIGHTMOST valid IP (resists leftmost spoofing).
    assert_eq!(
        extract_client_ip(peer, &headers, true),
        IpAddr::V4(Ipv4Addr::new(203, 0, 113, 50))
    );

    // Garbage trailing entry skipped cleanly -> falls back to rightmost valid IP, or peer IP if none valid.
    let mut mixed = HeaderMap::new();
    mixed.insert(
        "x-forwarded-for",
        HeaderValue::from_static("198.51.100.9, [2001:db8::7], not-an-ip"),
    );
    assert_eq!(
        extract_client_ip(peer, &mixed, true),
        IpAddr::V6("2001:db8::7".parse::<Ipv6Addr>().unwrap())
    );

    let mut invalid = HeaderMap::new();
    invalid.insert("x-forwarded-for", HeaderValue::from_static("garbage, ???"));
    assert_eq!(
        extract_client_ip(peer, &invalid, true),
        IpAddr::V4(Ipv4Addr::LOCALHOST)
    );
}

#[tokio::test]
async fn xff_rate_limit_isolation_honors_trust_forwarded_for_flag() {
    let clock = Arc::new(ManualClock::new(1_700_000_000_000));
    let mbox = "cccccccccccccccccccccccccccccccc";
    let http = reqwest::Client::new();

    // 1. `trust_forwarded_for = false`: spoofing different XFF IPs still hits the 1-request bucket of 127.0.0.1!
    let srv_untrusted = CoordServerHandle::bind(
        CoordServerConfig {
            hosting_mode: HostingMode::Open(OpenModeConfig {
                pow_difficulty_bits: 0,
                rate_limit_capacity: 1,
                rate_limit_refill_per_sec: 0.0,
                ..OpenModeConfig::default()
            }),
            trust_forwarded_for: false,
            ..CoordServerConfig::default()
        },
        Arc::clone(&clock) as _,
    )
    .await
    .expect("bind untrusted");

    let url_u = format!(
        "{}/v1/mailbox/{mbox}/poll?after_seq=0",
        srv_untrusted.base_url()
    );
    let r1 = http
        .get(&url_u)
        .header("x-forwarded-for", "198.51.100.1")
        .send()
        .await
        .expect("r1");
    assert_eq!(r1.status(), reqwest::StatusCode::OK);
    let r2 = http
        .get(&url_u)
        .header("x-forwarded-for", "198.51.100.2")
        .send()
        .await
        .expect("r2");
    assert_eq!(r2.status(), reqwest::StatusCode::TOO_MANY_REQUESTS);
    srv_untrusted.shutdown().await;

    // 2. `trust_forwarded_for = true`: rightmost IP defines the bucket; spoofing leftmost IP cannot evade 429!
    let srv_trusted = CoordServerHandle::bind(
        CoordServerConfig {
            hosting_mode: HostingMode::Open(OpenModeConfig {
                pow_difficulty_bits: 0,
                rate_limit_capacity: 1,
                rate_limit_refill_per_sec: 0.0,
                ..OpenModeConfig::default()
            }),
            trust_forwarded_for: true,
            ..CoordServerConfig::default()
        },
        Arc::clone(&clock) as _,
    )
    .await
    .expect("bind trusted");

    let url_t = format!(
        "{}/v1/mailbox/{mbox}/poll?after_seq=0",
        srv_trusted.base_url()
    );
    // Client A (`203.0.113.10`) consumes its 1 token.
    let a1 = http
        .get(&url_t)
        .header("x-forwarded-for", "10.0.0.1, 203.0.113.10")
        .send()
        .await
        .expect("a1");
    assert_eq!(a1.status(), reqwest::StatusCode::OK);
    // Client A spoofs leftmost IP (`10.0.0.99`) while nginx appends real rightmost `203.0.113.10` -> STILL 429!
    let a2_spoofed = http
        .get(&url_t)
        .header("x-forwarded-for", "10.0.0.99, 203.0.113.10")
        .send()
        .await
        .expect("a2");
    assert_eq!(a2_spoofed.status(), reqwest::StatusCode::TOO_MANY_REQUESTS);
    // Distinct real Client B (`203.0.113.20`) has its own bucket -> 200 OK!
    let b1 = http
        .get(&url_t)
        .header("x-forwarded-for", "203.0.113.20")
        .send()
        .await
        .expect("b1");
    assert_eq!(b1.status(), reqwest::StatusCode::OK);

    srv_trusted.shutdown().await;
}

#[tokio::test]
async fn max_connections_enforced_fail_closed_and_releases_permits_cleanly() {
    let clock = Arc::new(ManualClock::new(1_700_000_000_000));

    // `max_connections = 0` fails closed before bind.
    let zero_cfg = CoordServerConfig {
        max_connections: 0,
        ..CoordServerConfig::default()
    };
    assert!(matches!(
        CoordServerHandle::bind(zero_cfg, Arc::clone(&clock) as _).await,
        Err(CoordError::InvalidInput(_))
    ));

    // `max_connections = 2`: hold 2 open TCP connections; a 3rd connection is closed immediately;
    // once 1 connection drops, a fresh request succeeds cleanly (zero permit leak).
    let srv = CoordServerHandle::bind(
        CoordServerConfig {
            hosting_mode: HostingMode::Open(OpenModeConfig {
                pow_difficulty_bits: 0,
                ..OpenModeConfig::default()
            }),
            max_connections: 2,
            ..CoordServerConfig::default()
        },
        Arc::clone(&clock) as _,
    )
    .await
    .expect("bind max_connections=2");
    let addr = srv.local_addr();

    let mut c1 = TcpStream::connect(addr).await.expect("c1");
    let mut c2 = TcpStream::connect(addr).await.expect("c2");
    // Send partial HTTP headers on c1 & c2 so the accept loop has definitely admitted both.
    c1.write_all(b"GET /v1/info HTTP/1.1\r\nHost: localhost\r\n")
        .await
        .expect("write c1");
    c2.write_all(b"GET /v1/info HTTP/1.1\r\nHost: localhost\r\n")
        .await
        .expect("write c2");
    tokio::time::sleep(Duration::from_millis(40)).await;

    // 3rd connection must be rejected (EOF / reset when attempting HTTP request).
    let mut c3 = TcpStream::connect(addr).await.expect("c3 tcp");
    let _ = c3
        .write_all(b"GET /v1/info HTTP/1.1\r\nHost: localhost\r\n\r\n")
        .await;
    let mut buf = [0u8; 64];
    let n = tokio::time::timeout(Duration::from_secs(2), c3.read(&mut buf))
        .await
        .expect("c3 should not hang");
    assert!(
        matches!(n, Ok(0) | Err(_)),
        "3rd connection should be rejected cleanly when max_connections=2, got {n:?}"
    );

    // Drop c1 -> permit released -> a fresh CoordClient `/v1/info` call succeeds cleanly!
    drop(c1);
    tokio::time::sleep(Duration::from_millis(40)).await;
    let client = CoordClient::new(srv.base_url(), CoordAuth::None, Arc::clone(&clock) as _);
    let info = client.info().await.expect("info after permit release");
    assert_eq!(info.protocol_version, "epsilon-coord/v1");

    drop(c2);
    srv.shutdown().await;
}

#[tokio::test]
async fn configurable_max_pin_attempts_and_pin_ttl_enforced_and_advertised() {
    let now = 1_700_000_000_000;
    let clock = Arc::new(ManualClock::new(now));

    // Out-of-range `max_pin_attempts` (0 and 11) fail closed on bind.
    for bad in [0u8, 11u8] {
        let cfg = CoordServerConfig {
            pairing_limits: PairingLimits {
                max_pin_attempts: bad,
                ..PairingLimits::default()
            },
            ..CoordServerConfig::default()
        };
        assert!(matches!(
            CoordServerHandle::bind(cfg, Arc::clone(&clock) as _).await,
            Err(CoordError::InvalidInput(_))
        ));
    }

    // Configure `max_pin_attempts = 2` and `default_ttl_ms = 2_000` (2s).
    let srv = CoordServerHandle::bind(
        CoordServerConfig {
            hosting_mode: HostingMode::Open(OpenModeConfig {
                pow_difficulty_bits: 0,
                ..OpenModeConfig::default()
            }),
            pairing_limits: PairingLimits {
                max_pin_attempts: 2,
                default_ttl_ms: 2_000,
                ..PairingLimits::default()
            },
            ..CoordServerConfig::default()
        },
        Arc::clone(&clock) as _,
    )
    .await
    .expect("bind");
    let client = CoordClient::new(srv.base_url(), CoordAuth::None, Arc::clone(&clock) as _);

    let info = client.info().await.expect("info");
    assert_eq!(info.max_pair_attempts, 2);

    let mut rng = ChaCha20Rng::seed_from_u64(9090);
    let slot_a = "dddd1111eeee2222ffff333300004444";
    let (_host, p_a) = Spake2Host::start(slot_a, "482-917", &mut rng).expect("host");
    let created = client
        .create_pair_slot(&CreatePairSlotRequest {
            slot_id: Some(slot_a.to_owned()),
            host_p_a_b64: encode_base64(&p_a),
            ttl_ms: None, // uses default_ttl_ms = 2_000
        })
        .await
        .expect("create slot A");
    assert_eq!(created.max_attempts, 2);
    assert_eq!(created.expires_at_ms, now + 2_000);

    // 2 failed attempts burn slot_a immediately (instead of 3)!
    for idx in 0..2 {
        let (_j, p_b) = Spake2Joiner::start(slot_a, "000-000", &mut rng).expect("j");
        let att = client
            .submit_pair_attempt(
                slot_a,
                &SubmitPairAttemptRequest {
                    joiner_p_b_b64: encode_base64(&p_b),
                },
            )
            .await
            .expect("attempt");
        let res = client
            .submit_pair_confirm(
                slot_a,
                &SubmitPairConfirmRequest {
                    attempt_id: att.attempt_id,
                    role: PairRole::Host,
                    action: PairConfirmAction::ReportFailure,
                },
            )
            .await;
        if idx == 0 {
            assert!(res.is_ok());
        } else {
            assert!(matches!(res, Err(CoordError::SlotBurned)));
        }
    }

    // Slot B verifies default_ttl_ms = 2_000 expiry.
    let slot_b = "eeee1111ffff22220000333311114444";
    let (_host_b, p_ab) = Spake2Host::start(slot_b, "482-917", &mut rng).expect("host B");
    client
        .create_pair_slot(&CreatePairSlotRequest {
            slot_id: Some(slot_b.to_owned()),
            host_p_a_b64: encode_base64(&p_ab),
            ttl_ms: None,
        })
        .await
        .expect("create slot B");
    clock.advance_ms(2_001);
    assert!(matches!(
        client.poll_pair_slot(slot_b, 0).await,
        Err(CoordError::SlotExpired)
    ));

    srv.shutdown().await;
}
