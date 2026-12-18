//! Offline loopback integration tests for zero-knowledge hosted rendezvous server & client
//! (`[D8]`, `[D40]`, `[D49]`, `[D52]`, `[D59]`, `PR-08`, ADR 0016).
//!
//! Strictly 100% loopback (`127.0.0.1:0`), zero internet traffic, deterministic clock control.

use std::convert::Infallible;
use std::net::{Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use bytes::Bytes;
use epsilon_bus::{
    ChaCha20Poly1305Cipher, Clock, DEFAULT_CLIENT_MAX_RESPONSE_BYTES,
    DEFAULT_MAX_POLL_RESPONSE_BYTES, Ed25519KeyPair, EnvelopePollResponse,
    MAX_RENDEZVOUS_BODY_BYTES, PeerAnnouncement, PeerDirectoryResponse, RendezvousClient,
    RendezvousClientConfig, RendezvousServer, RendezvousServerConfig, SequencedRendezvousEnvelope,
    SwarmKey, decode_base64, encode_base64, hash_swarm_id, seal_rendezvous_envelope,
};
use epsilon_proto::{RendezvousEnvelope, SwarmId};
use http::{Response, StatusCode};
use http_body_util::Full;
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper_util::rt::TokioIo;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpSocket, TcpStream};

struct ManualClock(AtomicU64);

impl ManualClock {
    fn new(now_ms: u64) -> Arc<Self> {
        Arc::new(Self(AtomicU64::new(now_ms)))
    }

    fn set(&self, now_ms: u64) {
        self.0.store(now_ms, Ordering::SeqCst);
    }
}

impl Clock for ManualClock {
    fn now_ms(&self) -> u64 {
        self.0.load(Ordering::SeqCst)
    }
}

fn raw_loopback_http_client() -> reqwest::Client {
    reqwest::Client::builder()
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .timeout(Duration::from_secs(5))
        .build()
        .expect("build raw reqwest client")
}

fn contains_subslice(haystack: &[u8], needle: &[u8]) -> bool {
    !needle.is_empty() && haystack.windows(needle.len()).any(|w| w == needle)
}

async fn spawn_malicious_json_server(payload: String) -> (String, tokio::task::JoinHandle<()>) {
    let listener = TcpListener::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)))
        .await
        .expect("bind malicious mock server");
    let addr = listener.local_addr().expect("local addr");
    let body_bytes = Bytes::from(payload);

    let handle = tokio::spawn(async move {
        if let Ok((stream, _)) = listener.accept().await {
            let io = TokioIo::new(stream);
            let body_for_req = body_bytes.clone();
            let service = service_fn(move |_req| {
                let b = body_for_req.clone();
                async move {
                    let mut resp = Response::new(Full::new(b));
                    *resp.status_mut() = StatusCode::OK;
                    Ok::<_, Infallible>(resp)
                }
            });
            let _ = http1::Builder::new()
                .keep_alive(false)
                .serve_connection(io, service)
                .await;
        }
    });

    (format!("http://{addr}"), handle)
}

#[tokio::test]
async fn signed_peer_announce_discover_refresh_expiry_and_replay_rejection() {
    let clock = ManualClock::new(10_000);
    let server = RendezvousServer::bind(RendezvousServerConfig {
        clock: Some(clock.clone()),
        ..RendezvousServerConfig::default()
    })
    .await
    .expect("bind rendezvous server");

    let client = RendezvousClient::new(&server.base_url()).expect("client");
    assert!(client.health().await.expect("health ok"));

    let swarm_id = SwarmId::from("swarm-discovery-01");
    let swarm_hash = hash_swarm_id(&swarm_id);

    let kp_a = Ed25519KeyPair::generate();
    let kp_b = Ed25519KeyPair::generate();

    let ann_a = PeerAnnouncement::sign(
        swarm_hash.clone(),
        &kp_a,
        Some("https://relay-a.example.invalid".to_owned()),
        vec![
            "192.0.2.10:4433".to_owned(),
            "[2001:db8::10]:4433".to_owned(),
        ],
        10_000,
        20_000,
    )
    .expect("sign ann_a");
    let ann_b = PeerAnnouncement::sign(
        swarm_hash.clone(),
        &kp_b,
        None,
        vec!["192.0.2.20:4433".to_owned()],
        10_000,
        30_000,
    )
    .expect("sign ann_b");

    client.announce_peer(&ann_a).await.expect("announce a");
    client.announce_peer(&ann_b).await.expect("announce b");

    let peers = client
        .discover_peers(&swarm_hash, 10_500)
        .await
        .expect("discover both peers");
    assert_eq!(peers.len(), 2);
    assert!(peers.contains(&ann_a));
    assert!(peers.contains(&ann_b));

    // Peer A refreshes with a newer issued_at_ms and updated address.
    clock.set(12_000);
    let ann_a_refreshed = PeerAnnouncement::sign(
        swarm_hash.clone(),
        &kp_a,
        Some("https://relay-a2.example.invalid".to_owned()),
        vec!["192.0.2.11:4434".to_owned()],
        12_000,
        25_000,
    )
    .expect("sign refreshed ann_a");
    client
        .announce_peer(&ann_a_refreshed)
        .await
        .expect("refresh ann_a");

    // Replaying older ann_a (issued_at_ms=10_000 < 12_000) must fail closed with 409 Conflict.
    let raw = raw_loopback_http_client();
    let replay_resp = raw
        .post(format!("{}/v1/peers/announce", server.base_url()))
        .json(&ann_a)
        .send()
        .await
        .expect("send replay");
    assert_eq!(replay_resp.status(), StatusCode::CONFLICT);

    // Advance clock past ann_a_refreshed expiry (25_000), while ann_b (30_000) remains valid.
    clock.set(25_000);
    let remaining = client
        .discover_peers(&swarm_hash, 25_000)
        .await
        .expect("discover remaining");
    assert_eq!(remaining, vec![ann_b]);

    // Advance past ann_b expiry -> directory becomes empty.
    clock.set(30_000);
    let empty = client
        .discover_peers(&swarm_hash, 30_000)
        .await
        .expect("discover empty");
    assert!(empty.is_empty());

    // Graceful shutdown completes promptly even while `client` holds an idle keep-alive socket.
    let shutdown_start = Instant::now();
    server.shutdown().await;
    assert!(
        shutdown_start.elapsed() < Duration::from_secs(2),
        "graceful shutdown took too long: {:?}",
        shutdown_start.elapsed()
    );
    assert!(client.health().await.is_err(), "server should be stopped");
}

#[tokio::test]
async fn server_rejects_forged_and_expired_peer_announcements() {
    let clock = ManualClock::new(50_000);
    let server = RendezvousServer::bind(RendezvousServerConfig {
        clock: Some(clock),
        ..RendezvousServerConfig::default()
    })
    .await
    .expect("bind");
    let raw = raw_loopback_http_client();
    let swarm_hash = hash_swarm_id(&SwarmId::from("swarm-auth-test"));
    let kp = Ed25519KeyPair::generate();

    // 1. Forged signature (tampered direct_addr after signing) -> 401 Unauthorized.
    let mut forged = PeerAnnouncement::sign(
        swarm_hash.clone(),
        &kp,
        None,
        vec!["192.0.2.1:4433".to_owned()],
        50_000,
        60_000,
    )
    .expect("sign");
    forged.direct_addrs = vec!["192.0.2.99:4433".to_owned()];
    let resp = raw
        .post(format!("{}/v1/peers/announce", server.base_url()))
        .json(&forged)
        .send()
        .await
        .expect("send forged");
    assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);

    // 2. Signed by wrong key claiming kp's peer_id -> 401 Unauthorized.
    let attacker = Ed25519KeyPair::generate();
    let mut spoofed = PeerAnnouncement::sign(
        swarm_hash.clone(),
        &attacker,
        None,
        vec!["192.0.2.2:4433".to_owned()],
        50_000,
        60_000,
    )
    .expect("sign attacker");
    spoofed.peer_id = kp.peer_id();
    let resp = raw
        .post(format!("{}/v1/peers/announce", server.base_url()))
        .json(&spoofed)
        .send()
        .await
        .expect("send spoofed");
    assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);

    // 3. Expired announcement (expires_at_ms == 50_000 <= now_ms) -> 400 Bad Request.
    let expired = PeerAnnouncement::sign(
        swarm_hash.clone(),
        &kp,
        None,
        vec!["192.0.2.3:4433".to_owned()],
        40_000,
        50_000,
    )
    .expect("sign expired");
    let resp = raw
        .post(format!("{}/v1/peers/announce", server.base_url()))
        .json(&expired)
        .send()
        .await
        .expect("send expired");
    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);

    // 4. Not-yet-valid announcement (issued_at_ms > now_ms) -> 400 Bad Request.
    let future = PeerAnnouncement::sign(
        swarm_hash,
        &kp,
        None,
        vec!["192.0.2.4:4433".to_owned()],
        50_001,
        60_000,
    )
    .expect("sign future");
    let resp = raw
        .post(format!("{}/v1/peers/announce", server.base_url()))
        .json(&future)
        .send()
        .await
        .expect("send future");
    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);

    server.shutdown().await;
}

#[tokio::test]
async fn client_fails_closed_against_malicious_untrusted_rendezvous_server() {
    let swarm_a = SwarmId::from("swarm-victim-a");
    let swarm_b = SwarmId::from("swarm-other-b");
    let hash_a = hash_swarm_id(&swarm_a);
    let hash_b = hash_swarm_id(&swarm_b);
    let kp = Ed25519KeyPair::generate();

    // Case 1: Malicious server returns a forged PeerAnnouncement.
    let mut forged = PeerAnnouncement::sign(
        hash_a.clone(),
        &kp,
        None,
        vec!["192.0.2.1:4433".to_owned()],
        1_000,
        9_000,
    )
    .expect("sign");
    forged.direct_addrs = vec!["198.51.100.66:4433".to_owned()];
    let body = serde_json::to_string(&PeerDirectoryResponse {
        peers: vec![forged],
    })
    .expect("json");
    let (url, h) = spawn_malicious_json_server(body).await;
    let client = RendezvousClient::new(&url).expect("client");
    assert!(client.discover_peers(&hash_a, 2_000).await.is_err());
    let _ = h.await;

    // Case 2: Malicious server returns an expired PeerAnnouncement.
    let expired = PeerAnnouncement::sign(
        hash_a.clone(),
        &kp,
        None,
        vec!["192.0.2.1:4433".to_owned()],
        1_000,
        2_000,
    )
    .expect("sign");
    let body = serde_json::to_string(&PeerDirectoryResponse {
        peers: vec![expired],
    })
    .expect("json");
    let (url, h) = spawn_malicious_json_server(body).await;
    let client = RendezvousClient::new(&url).expect("client");
    assert!(client.discover_peers(&hash_a, 2_000).await.is_err());
    let _ = h.await;

    // Case 3: Malicious server replays a valid announcement from Swarm B under Swarm A.
    let cross_swarm = PeerAnnouncement::sign(
        hash_b,
        &kp,
        None,
        vec!["192.0.2.1:4433".to_owned()],
        1_000,
        9_000,
    )
    .expect("sign");
    let body = serde_json::to_string(&PeerDirectoryResponse {
        peers: vec![cross_swarm],
    })
    .expect("json");
    let (url, h) = spawn_malicious_json_server(body).await;
    let client = RendezvousClient::new(&url).expect("client");
    assert!(client.discover_peers(&hash_a, 2_000).await.is_err());
    let _ = h.await;

    // Case 4: Malicious server returns non-ascending envelope sequence numbers.
    let key = SwarmKey::generate();
    let env1 = seal_rendezvous_envelope(
        &swarm_a,
        kp.peer_id(),
        &[1u8; 12],
        1_000,
        b"msg-1",
        key.as_bytes(),
        &ChaCha20Poly1305Cipher,
    )
    .expect("seal 1");
    let env2 = seal_rendezvous_envelope(
        &swarm_a,
        kp.peer_id(),
        &[2u8; 12],
        1_001,
        b"msg-2",
        key.as_bytes(),
        &ChaCha20Poly1305Cipher,
    )
    .expect("seal 2");
    let bad_seq_body = serde_json::to_string(&EnvelopePollResponse {
        envelopes: vec![
            SequencedRendezvousEnvelope {
                seq: 5,
                envelope: env1,
            },
            SequencedRendezvousEnvelope {
                seq: 5,
                envelope: env2,
            },
        ],
    })
    .expect("json");
    let (url, h) = spawn_malicious_json_server(bad_seq_body).await;
    let client = RendezvousClient::new(&url).expect("client");
    assert!(client.poll_decrypted(&swarm_a, &key, 0).await.is_err());
    let _ = h.await;

    // Case 5: Oversized response body exceeds client max_response_bytes -> fails closed.
    let huge_body = format!(r#"{{"peers":[],"pad":"{}"}}"#, "x".repeat(4096));
    let (url, h) = spawn_malicious_json_server(huge_body).await;
    let mut cfg = RendezvousClientConfig::new(url);
    cfg.max_response_bytes = 512;
    let client = RendezvousClient::with_config(cfg).expect("client");
    assert!(client.discover_peers(&hash_a, 2_000).await.is_err());
    let _ = h.await;

    // Case 6: Malicious server responds with HTTP 302 redirect -> client MUST NOT follow redirects.
    let listener = TcpListener::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)))
        .await
        .expect("bind redirect server");
    let addr = listener.local_addr().expect("addr");
    let redirect_task = tokio::spawn(async move {
        if let Ok((stream, _)) = listener.accept().await {
            let io = TokioIo::new(stream);
            let service = service_fn(|_req| async {
                let mut resp = Response::new(Full::new(Bytes::new()));
                *resp.status_mut() = StatusCode::FOUND;
                resp.headers_mut().insert(
                    http::header::LOCATION,
                    http::HeaderValue::from_static("http://127.0.0.1:1/evil"),
                );
                Ok::<_, Infallible>(resp)
            });
            let _ = http1::Builder::new()
                .keep_alive(false)
                .serve_connection(io, service)
                .await;
        }
    });
    let client = RendezvousClient::new(&format!("http://{addr}")).expect("client");
    assert!(client.health().await.is_err());
    let _ = redirect_task.await;
}

#[tokio::test]
async fn zero_knowledge_encrypted_envelopes_catchup_and_zero_plaintext_in_server_memory() {
    let server = RendezvousServer::bind_loopback().await.expect("bind");
    let client = RendezvousClient::new(&server.base_url()).expect("client");

    let swarm_a = SwarmId::from("secret-swarm-name-alpha-771");
    let swarm_b = SwarmId::from("secret-swarm-name-beta-882");
    let key_a = SwarmKey::generate();
    let key_b = SwarmKey::generate();
    let peer_1 = Ed25519KeyPair::generate().peer_id();
    let peer_2 = Ed25519KeyPair::generate().peer_id();

    let secret_1 = b"TOP-SECRET-DEPLOY-TOKEN-9942-ALPHA";
    let secret_2 = b"CONFIDENTIAL-OWNER-INSTRUCTION-BRAVO";
    let secret_3 = b"PRIVATE-BOARD-POST-CHARLIE-731";
    let secret_b = b"ISOLATED-OTHER-SWARM-DELTA-519";

    let n1 = ChaCha20Poly1305Cipher::generate_nonce();
    let n2 = ChaCha20Poly1305Cipher::generate_nonce();
    let n3 = ChaCha20Poly1305Cipher::generate_nonce();
    let nb = ChaCha20Poly1305Cipher::generate_nonce();

    let seq1 = client
        .post_encrypted(&swarm_a, &peer_1, &key_a, &n1, secret_1, 1001)
        .await
        .expect("post 1");
    let seq2 = client
        .post_encrypted(&swarm_a, &peer_2, &key_a, &n2, secret_2, 1002)
        .await
        .expect("post 2");
    let seq_b1 = client
        .post_encrypted(&swarm_b, &peer_1, &key_b, &nb, secret_b, 1003)
        .await
        .expect("post swarm b");
    let seq3 = client
        .post_encrypted(&swarm_a, &peer_1, &key_a, &n3, secret_3, 1004)
        .await
        .expect("post 3");

    assert_eq!((seq1, seq2, seq3), (1, 2, 3));
    assert_eq!(seq_b1, 1);

    // Mechanical zero-knowledge proof ([D52]): inspect EVERY byte stored in server memory
    // (serialized JSON + decoded nonce/ciphertext bytes) and assert ZERO plaintext or raw
    // SwarmId appears anywhere!
    let raw_storage = server.inspect_raw_storage_bytes();
    assert!(!raw_storage.is_empty());
    for forbidden in [
        secret_1.as_slice(),
        secret_2.as_slice(),
        secret_3.as_slice(),
        secret_b.as_slice(),
        swarm_a.as_str().as_bytes(),
        swarm_b.as_str().as_bytes(),
    ] {
        assert!(
            !contains_subslice(&raw_storage, forbidden),
            "ZERO-KNOWLEDGE VIOLATION: plaintext {:?} leaked into rendezvous server memory!",
            String::from_utf8_lossy(forbidden)
        );
    }

    // Full catch-up from after_seq=0.
    let all = client
        .poll_decrypted(&swarm_a, &key_a, 0)
        .await
        .expect("poll all");
    assert_eq!(
        all,
        vec![
            (1, peer_1.clone(), secret_1.to_vec()),
            (2, peer_2.clone(), secret_2.to_vec()),
            (3, peer_1.clone(), secret_3.to_vec()),
        ]
    );

    // Incremental catch-up from after_seq=1 and after_seq=3.
    let delta = client
        .poll_decrypted(&swarm_a, &key_a, 1)
        .await
        .expect("poll after 1");
    assert_eq!(
        delta,
        vec![
            (2, peer_2.clone(), secret_2.to_vec()),
            (3, peer_1.clone(), secret_3.to_vec()),
        ]
    );
    let caught_up = client
        .poll_decrypted(&swarm_a, &key_a, 3)
        .await
        .expect("poll after 3");
    assert!(caught_up.is_empty());

    // Swarm B is strictly isolated.
    let b_msgs = client
        .poll_decrypted(&swarm_b, &key_b, 0)
        .await
        .expect("poll swarm b");
    assert_eq!(b_msgs, vec![(1, peer_1, secret_b.to_vec())]);

    server.shutdown().await;
}

#[tokio::test]
async fn tampered_ciphertext_tampered_aad_and_wrong_swarm_key_fail_closed() {
    let server = RendezvousServer::bind_loopback().await.expect("bind");
    let client = RendezvousClient::new(&server.base_url()).expect("client");
    let raw = raw_loopback_http_client();

    let swarm_id = SwarmId::from("swarm-aead-tamper");
    let right_key = SwarmKey::generate();
    let wrong_key = SwarmKey::generate();
    let sender = Ed25519KeyPair::generate().peer_id();
    let nonce = ChaCha20Poly1305Cipher::generate_nonce();

    client
        .post_encrypted(&swarm_id, &sender, &right_key, &nonce, b"authentic", 5_000)
        .await
        .expect("post authentic");

    // 1. Wrong SwarmKey must fail closed.
    assert!(
        client
            .poll_decrypted(&swarm_id, &wrong_key, 0)
            .await
            .is_err(),
        "wrong SwarmKey must fail decryption"
    );

    // 2. Post an envelope whose ciphertext has a flipped bit -> server relays opaque bytes,
    //    client AEAD decryption MUST fail closed!
    let mut tampered_ct = seal_rendezvous_envelope(
        &swarm_id,
        sender.clone(),
        &ChaCha20Poly1305Cipher::generate_nonce(),
        5_001,
        b"payload-to-corrupt",
        right_key.as_bytes(),
        &ChaCha20Poly1305Cipher,
    )
    .expect("seal");
    let mut ct_bytes = decode_base64(&tampered_ct.ciphertext_b64).expect("decode ct");
    ct_bytes[0] ^= 0x01;
    tampered_ct.ciphertext_b64 = encode_base64(&ct_bytes);

    let post_resp = raw
        .post(format!("{}/v1/envelopes", server.base_url()))
        .json(&tampered_ct)
        .send()
        .await
        .expect("post tampered ct");
    assert_eq!(post_resp.status(), StatusCode::OK);

    assert!(
        client
            .poll_decrypted(&swarm_id, &right_key, 1)
            .await
            .is_err(),
        "tampered ciphertext must fail AEAD authentication"
    );

    // 3. Post an envelope whose AAD-bound sender_peer was modified -> client MUST fail closed!
    let mut tampered_aad = seal_rendezvous_envelope(
        &swarm_id,
        sender,
        &ChaCha20Poly1305Cipher::generate_nonce(),
        5_002,
        b"aad-bound",
        right_key.as_bytes(),
        &ChaCha20Poly1305Cipher,
    )
    .expect("seal");
    tampered_aad.sender_peer = Ed25519KeyPair::generate().peer_id();
    let post_resp = raw
        .post(format!("{}/v1/envelopes", server.base_url()))
        .json(&tampered_aad)
        .send()
        .await
        .expect("post tampered aad");
    assert_eq!(post_resp.status(), StatusCode::OK);

    assert!(
        client
            .poll_decrypted(&swarm_id, &right_key, 2)
            .await
            .is_err(),
        "tampered sender_peer AAD must fail AEAD authentication"
    );

    server.shutdown().await;
}

#[tokio::test]
async fn server_enforces_body_size_hash_validation_ring_eviction_and_capacity_caps() {
    let clock = ManualClock::new(1_000);
    let server = RendezvousServer::bind(RendezvousServerConfig {
        max_swarms: 2,
        max_peers_per_swarm: 2,
        max_envelopes_per_swarm: 3,
        clock: Some(clock.clone()),
        ..RendezvousServerConfig::default()
    })
    .await
    .expect("bind");
    let raw = raw_loopback_http_client();
    let client = RendezvousClient::new(&server.base_url()).expect("client");

    // 1. Oversized body (> 256 KiB) with Content-Length -> 413 Payload Too Large.
    let oversized = vec![b'a'; MAX_RENDEZVOUS_BODY_BYTES + 1];
    let resp = raw
        .post(format!("{}/v1/envelopes", server.base_url()))
        .body(oversized)
        .send()
        .await
        .expect("send oversized");
    assert_eq!(resp.status(), StatusCode::PAYLOAD_TOO_LARGE);

    // 2. Oversized body streamed without Content-Length (Transfer-Encoding: chunked) -> 413.
    {
        let mut tcp = TcpStream::connect(server.addr())
            .await
            .expect("connect raw tcp");
        let headers = format!(
            "POST /v1/envelopes HTTP/1.1\r\nHost: {}\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n",
            server.addr()
        );
        tcp.write_all(headers.as_bytes())
            .await
            .expect("write headers");
        let chunk_payload = vec![b'b'; 32 * 1024];
        let chunk_header = format!("{:x}\r\n", chunk_payload.len());
        for _ in 0..10 {
            if tcp.write_all(chunk_header.as_bytes()).await.is_err() {
                break;
            }
            if tcp.write_all(&chunk_payload).await.is_err() {
                break;
            }
            if tcp.write_all(b"\r\n").await.is_err() {
                break;
            }
        }
        let _ = tcp.write_all(b"0\r\n\r\n").await;
        let _ = tcp.flush().await;
        let mut response_buf = Vec::new();
        let _ = tcp.read_to_end(&mut response_buf).await;
        let response_text = String::from_utf8_lossy(&response_buf);
        assert!(
            response_text.starts_with("HTTP/1.1 413"),
            "expected HTTP/1.1 413 for chunked oversized body, got: {response_text}"
        );
    }

    // 3. Invalid swarm_id_hash -> 400 Bad Request on both peer and envelope endpoints.
    for bad_hash in ["too-short", &"A".repeat(64), &"g".repeat(64)] {
        let p_resp = raw
            .get(format!("{}/v1/peers/{bad_hash}", server.base_url()))
            .send()
            .await
            .expect("get bad peer hash");
        assert_eq!(p_resp.status(), StatusCode::BAD_REQUEST);

        let e_resp = raw
            .get(format!("{}/v1/envelopes/{bad_hash}", server.base_url()))
            .send()
            .await
            .expect("get bad envelope hash");
        assert_eq!(e_resp.status(), StatusCode::BAD_REQUEST);
    }

    // 4. Malformed after_seq query -> 400 Bad Request.
    let valid_hash = hash_swarm_id(&SwarmId::from("swarm-ring-1"));
    for bad_q in ["after_seq=abc", "after_seq=-1", "after_seq=+1", "foo=bar"] {
        let resp = raw
            .get(format!(
                "{}/v1/envelopes/{valid_hash}?{bad_q}",
                server.base_url()
            ))
            .send()
            .await
            .expect("get bad query");
        assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
    }

    // 5. Invalid envelope fields (wrong nonce length != 12, empty ciphertext) -> 400 Bad Request.
    let bad_nonce_env = RendezvousEnvelope {
        swarm_id_hash: valid_hash.clone(),
        sender_peer: Ed25519KeyPair::generate().peer_id(),
        nonce_b64: encode_base64(&[1u8; 8]),
        ciphertext_b64: encode_base64(&[2u8; 32]),
        created_at_ms: 1_000,
    };
    let resp = raw
        .post(format!("{}/v1/envelopes", server.base_url()))
        .json(&bad_nonce_env)
        .send()
        .await
        .expect("post bad nonce");
    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);

    let empty_ct_env = RendezvousEnvelope {
        swarm_id_hash: valid_hash.clone(),
        sender_peer: Ed25519KeyPair::generate().peer_id(),
        nonce_b64: encode_base64(&[1u8; 12]),
        ciphertext_b64: String::new(),
        created_at_ms: 1_000,
    };
    let resp = raw
        .post(format!("{}/v1/envelopes", server.base_url()))
        .json(&empty_ct_env)
        .send()
        .await
        .expect("post empty ct");
    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);

    // 6. Per-swarm ring eviction (max_envelopes_per_swarm = 3): post 5 -> only seq 3, 4, 5 remain.
    let swarm1 = SwarmId::from("swarm-ring-1");
    let key1 = SwarmKey::generate();
    let peer = Ed25519KeyPair::generate().peer_id();
    for i in 1u8..=5 {
        let mut nonce = [0u8; 12];
        nonce[0] = i;
        let msg = format!("ring-msg-{i}");
        let seq = client
            .post_encrypted(
                &swarm1,
                &peer,
                &key1,
                &nonce,
                msg.as_bytes(),
                1_000 + u64::from(i),
            )
            .await
            .expect("post ring msg");
        assert_eq!(seq, u64::from(i));
    }
    let retained = client
        .poll_decrypted(&swarm1, &key1, 0)
        .await
        .expect("poll ring");
    let retained_seqs: Vec<u64> = retained.iter().map(|(s, _, _)| *s).collect();
    assert_eq!(retained_seqs, vec![3, 4, 5]);
    assert_eq!(retained[0].2, b"ring-msg-3");
    assert_eq!(retained[2].2, b"ring-msg-5");

    // 7. Max peers per swarm (cap = 2) and max swarms (cap = 2) fail closed with 429,
    //    and expired peer-only swarm slots are reclaimed cleanly!
    let swarm2_hash = hash_swarm_id(&SwarmId::from("swarm-peer-only-2"));
    let swarm3_hash = hash_swarm_id(&SwarmId::from("swarm-peer-only-3"));
    let kp1 = Ed25519KeyPair::generate();
    let kp2 = Ed25519KeyPair::generate();
    let kp3 = Ed25519KeyPair::generate();

    let a1 =
        PeerAnnouncement::sign(swarm2_hash.clone(), &kp1, None, vec![], 1_000, 2_000).expect("a1");
    let a2 =
        PeerAnnouncement::sign(swarm2_hash.clone(), &kp2, None, vec![], 1_000, 2_000).expect("a2");
    let a3 =
        PeerAnnouncement::sign(swarm2_hash.clone(), &kp3, None, vec![], 1_000, 2_000).expect("a3");
    client.announce_peer(&a1).await.expect("announce p1");
    client.announce_peer(&a2).await.expect("announce p2");

    // 3rd distinct peer in swarm2 hits max_peers_per_swarm=2 -> 429 Too Many Requests.
    let resp = raw
        .post(format!("{}/v1/peers/announce", server.base_url()))
        .json(&a3)
        .send()
        .await
        .expect("3rd peer");
    assert_eq!(resp.status(), StatusCode::TOO_MANY_REQUESTS);

    // 3rd distinct swarm hits max_swarms=2 -> 429 Too Many Requests.
    let s3_ann = PeerAnnouncement::sign(swarm3_hash.clone(), &kp3, None, vec![], 1_000, 5_000)
        .expect("s3_ann");
    let resp = raw
        .post(format!("{}/v1/peers/announce", server.base_url()))
        .json(&s3_ann)
        .send()
        .await
        .expect("3rd swarm");
    assert_eq!(resp.status(), StatusCode::TOO_MANY_REQUESTS);

    // Advance clock past swarm2's peer expiry (2_000) -> swarm2 is pruned and swarm3 succeeds!
    clock.set(2_500);
    client
        .announce_peer(&s3_ann)
        .await
        .expect("swarm3 succeeds after expired peer-only swarm2 pruned");
    let s3_peers = client
        .discover_peers(&swarm3_hash, 2_500)
        .await
        .expect("discover s3");
    assert_eq!(s3_peers, vec![s3_ann]);

    server.shutdown().await;
}

#[tokio::test]
async fn poll_envelopes_paginates_within_response_byte_budget_without_client_limit_error() {
    // Part 1: Tight custom budget (8 KiB server poll cap, 16 KiB client cap, ~42 KiB total data).
    let server = RendezvousServer::bind(RendezvousServerConfig {
        max_poll_response_bytes: 8 * 1024,
        ..RendezvousServerConfig::default()
    })
    .await
    .expect("bind tight-budget server");
    let mut cfg = RendezvousClientConfig::new(server.base_url());
    cfg.max_response_bytes = 16 * 1024;
    let client = RendezvousClient::with_config(cfg).expect("client");
    let raw = raw_loopback_http_client();

    let swarm_id = SwarmId::from("swarm-paginated-tight");
    let swarm_hash = hash_swarm_id(&swarm_id);
    let key = SwarmKey::generate();
    let sender = Ed25519KeyPair::generate().peer_id();

    let mut expected: Vec<(u64, Vec<u8>)> = Vec::new();
    for i in 1u8..=10 {
        let mut nonce = [0u8; 12];
        nonce[0] = i;
        let payload = vec![i; 3 * 1024];
        let seq = client
            .post_encrypted(
                &swarm_id,
                &sender,
                &key,
                &nonce,
                &payload,
                10_000 + u64::from(i),
            )
            .await
            .expect("post tight envelope");
        assert_eq!(seq, u64::from(i));
        expected.push((seq, payload));
    }

    // Verify raw HTTP response respects `max_poll_response_bytes` (8 KiB).
    let first_raw = raw
        .get(format!(
            "{}/v1/envelopes/{swarm_hash}?after_seq=0",
            server.base_url()
        ))
        .send()
        .await
        .expect("raw first page")
        .bytes()
        .await
        .expect("read raw first page");
    assert!(
        first_raw.len() <= 8 * 1024,
        "expected first page <= 8 KiB, got {} bytes",
        first_raw.len()
    );

    // Paginate with `poll_decrypted` via `after_seq = last_seq` until drained.
    let mut after_seq = 0u64;
    let mut received: Vec<(u64, Vec<u8>)> = Vec::new();
    let mut pages = 0usize;
    loop {
        let batch = client
            .poll_decrypted(&swarm_id, &key, after_seq)
            .await
            .expect("paginated poll_decrypted must succeed");
        if batch.is_empty() {
            break;
        }
        pages += 1;
        assert!(
            batch.len() < expected.len(),
            "expected paginated response, got all {} envelopes in one page",
            batch.len()
        );
        after_seq = batch.last().expect("non-empty batch").0;
        for (seq, peer, pt) in batch {
            assert_eq!(peer, sender);
            received.push((seq, pt));
        }
    }
    assert!(pages >= 5, "expected at least 5 pages, got {pages}");
    assert_eq!(received, expected);
    server.shutdown().await;

    // Part 2: Forward-progress guarantee when a single envelope exceeds `max_poll_response_bytes`.
    let tiny_server = RendezvousServer::bind(RendezvousServerConfig {
        max_poll_response_bytes: 512,
        ..RendezvousServerConfig::default()
    })
    .await
    .expect("bind tiny-budget server");
    let tiny_client = RendezvousClient::new(&tiny_server.base_url()).expect("tiny client");
    let tiny_swarm = SwarmId::from("swarm-forward-progress");
    for i in 1u8..=3 {
        let mut nonce = [0u8; 12];
        nonce[1] = i;
        let payload = vec![0x40 + i; 2 * 1024];
        tiny_client
            .post_encrypted(
                &tiny_swarm,
                &sender,
                &key,
                &nonce,
                &payload,
                20_000 + u64::from(i),
            )
            .await
            .expect("post tiny-budget envelope");
    }
    let mut after_seq = 0u64;
    let mut got_seqs = Vec::new();
    loop {
        let batch = tiny_client
            .poll_decrypted(&tiny_swarm, &key, after_seq)
            .await
            .expect("forward-progress poll");
        if batch.is_empty() {
            break;
        }
        assert_eq!(
            batch.len(),
            1,
            "oversized single envelope must still return strictly 1 item per page"
        );
        after_seq = batch[0].0;
        got_seqs.push(after_seq);
    }
    assert_eq!(got_seqs, vec![1, 2, 3]);
    tiny_server.shutdown().await;

    // Part 3: Default limits (2 MiB server poll budget, 4 MiB client cap) with >5 MiB combined JSON.
    let default_server = RendezvousServer::bind_loopback()
        .await
        .expect("bind default server");
    let default_client = RendezvousClient::new(&default_server.base_url()).expect("default client");
    let big_swarm = SwarmId::from("swarm-default-budget-pagination");
    let mut big_expected: Vec<(u64, Vec<u8>)> = Vec::new();
    let count = 22usize;
    let payload_size: usize = 150 * 1024; // ~200 KiB base64 JSON each -> ~4.45 MiB combined (> 4 MiB client cap)
    let estimated_combined_json = count * (payload_size.div_ceil(3) * 4);
    assert!(estimated_combined_json > DEFAULT_CLIENT_MAX_RESPONSE_BYTES);
    const { assert!(DEFAULT_MAX_POLL_RESPONSE_BYTES < DEFAULT_CLIENT_MAX_RESPONSE_BYTES) };

    for i in 1..=count {
        let mut nonce = [0u8; 12];
        nonce[..8].copy_from_slice(&(i as u64).to_be_bytes());
        let payload = vec![(i as u8).wrapping_mul(7); payload_size];
        let seq = default_client
            .post_encrypted(
                &big_swarm,
                &sender,
                &key,
                &nonce,
                &payload,
                30_000 + i as u64,
            )
            .await
            .expect("post large envelope");
        assert_eq!(seq, i as u64);
        big_expected.push((seq, payload));
    }

    let mut after_seq = 0u64;
    let mut big_received: Vec<(u64, Vec<u8>)> = Vec::new();
    let mut big_pages = 0usize;
    loop {
        let batch = default_client
            .poll_decrypted(&big_swarm, &key, after_seq)
            .await
            .expect("default-config paginated poll must never hit content-length limit");
        if batch.is_empty() {
            break;
        }
        big_pages += 1;
        after_seq = batch.last().expect("non-empty batch").0;
        for (seq, peer, pt) in batch {
            assert_eq!(peer, sender);
            big_received.push((seq, pt));
        }
    }
    assert!(
        big_pages >= 3,
        "expected >= 3 pages for ~5.1 MiB under 2 MiB budget, got {big_pages}"
    );
    assert_eq!(big_received, big_expected);
    default_server.shutdown().await;
}

#[tokio::test]
async fn server_times_out_stalled_slow_reader_response_write_and_reclaims_connection_permit() {
    let request_timeout = Duration::from_millis(200);
    let server = RendezvousServer::bind(RendezvousServerConfig {
        max_concurrent_connections: 1,
        request_timeout,
        // Allow a single poll response large enough (~5.8 MiB) to overflow both client
        // SO_RCVBUF (4 KiB) and server SO_SNDBUF on macOS/Linux loopback so `poll_write` stalls.
        max_poll_response_bytes: 8 * 1024 * 1024,
        ..RendezvousServerConfig::default()
    })
    .await
    .expect("bind single-connection server");

    let swarm_id = SwarmId::from("swarm-slow-reader");
    let swarm_hash = hash_swarm_id(&swarm_id);
    let sender = Ed25519KeyPair::generate().peer_id();

    // Use a non-pooled HTTP client for setup so zero idle keep-alive sockets hold the single permit.
    let setup_http = reqwest::Client::builder()
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .pool_max_idle_per_host(0)
        .timeout(Duration::from_secs(5))
        .build()
        .expect("build non-pooled setup client");

    let envelope_count = 24usize;
    let payload_len = 180 * 1024; // ~240 KiB JSON each -> ~5.8 MiB total GET response
    let opaque_ct_b64 = encode_base64(&vec![0x5a; payload_len]);
    for i in 1..=envelope_count {
        let mut nonce = [0u8; 12];
        nonce[..8].copy_from_slice(&(i as u64).to_be_bytes());
        let env = RendezvousEnvelope {
            swarm_id_hash: swarm_hash.clone(),
            sender_peer: sender.clone(),
            nonce_b64: encode_base64(&nonce),
            ciphertext_b64: opaque_ct_b64.clone(),
            created_at_ms: 40_000 + i as u64,
        };
        let resp = setup_http
            .post(format!("{}/v1/envelopes", server.base_url()))
            .header(http::header::CONNECTION, "close")
            .json(&env)
            .send()
            .await
            .expect("post slow-reader envelope");
        assert_eq!(resp.status(), StatusCode::OK);
    }
    drop(setup_http);

    // Open a slow-reader TCP connection with a tiny SO_RCVBUF and NEVER read while waiting.
    let slow_socket = TcpSocket::new_v4().expect("create v4 socket");
    slow_socket
        .set_recv_buffer_size(4096)
        .expect("shrink client SO_RCVBUF");
    let mut slow_tcp = slow_socket
        .connect(server.addr())
        .await
        .expect("connect slow reader");

    let get_req = format!(
        "GET /v1/envelopes/{swarm_hash}?after_seq=0 HTTP/1.1\r\nHost: {}\r\nConnection: close\r\n\r\n",
        server.addr()
    );
    slow_tcp
        .write_all(get_req.as_bytes())
        .await
        .expect("send GET request");
    slow_tcp.flush().await.expect("flush GET request");

    // Wait until the first response bytes hit slow_tcp's receive buffer (without draining a byte)
    // so we know the server accepted slow_tcp, holds the sole permit, and started writing.
    tokio::time::timeout(Duration::from_secs(2), slow_tcp.readable())
        .await
        .expect("server must begin responding within 2s")
        .expect("slow_tcp readable");

    // Poll healthy GET /v1/health with a non-pooled client: once WriteTimeoutStream times out
    // the stalled response write (~200ms), the server reclaims the conn_semaphore permit and
    // health succeeds.
    let probe_http = reqwest::Client::builder()
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .pool_max_idle_per_host(0)
        .timeout(Duration::from_secs(2))
        .build()
        .expect("build probe client");

    let deadline = Instant::now() + Duration::from_secs(3);
    let mut health_ok = false;
    while Instant::now() < deadline {
        if let Ok(resp) = probe_http
            .get(format!("{}/v1/health", server.base_url()))
            .header(http::header::CONNECTION, "close")
            .send()
            .await
            && resp.status() == StatusCode::OK
        {
            health_ok = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    assert!(
        health_ok,
        "server failed to time out stalled slow-reader write and reclaim conn_semaphore permit"
    );

    // Drain slow_tcp after permit reclamation and prove the server aborted mid-response
    // (strictly fewer bytes than the ~5.8 MiB full body), confirming `poll_write` truly stalled.
    let mut received = Vec::new();
    let drain_res =
        tokio::time::timeout(Duration::from_secs(2), slow_tcp.read_to_end(&mut received))
            .await
            .expect("server must close timed-out slow-reader socket cleanly");
    // Server may close via FIN (Ok) or RST (Err(ConnectionReset)) once write timeout drops socket.
    let _ = drain_res;
    let min_full_body_bytes = envelope_count * payload_len;
    assert!(
        received.len() < min_full_body_bytes,
        "expected slow reader response to be truncated by write timeout (< {min_full_body_bytes} bytes), got {} bytes",
        received.len()
    );

    server.shutdown().await;
}

#[tokio::test]
async fn zero_knowledge_contact_card_beacons_and_offline_notes_round_trip_with_zero_plaintext_leakage()
 {
    use epsilon_bus::{
        OfflineNote, SignedOfflineNote, mesh_contact_bucket_hash, mesh_offline_inbox_bucket_hash,
        open_contact_card_v1, open_offline_note_v1, seal_contact_card_v1, seal_offline_note_v1,
        sign_contact_card_v1,
    };

    let server = RendezvousServer::bind_loopback()
        .await
        .expect("bind loopback rendezvous");
    let client = RendezvousClient::new(&server.base_url()).expect("create client");

    let ca = Ed25519KeyPair::generate();
    let ca_pubkey_hex = ca.public_key_hex();
    let peer_a = Ed25519KeyPair::generate();
    let peer_b = Ed25519KeyPair::generate();
    let mesh_key = SwarmKey::from_bytes([0x5a; 32]);
    let wrong_key = SwarmKey::from_bytes([0x99; 32]);

    // Distinct opaque bucket hashes for contact cards vs per-peer offline inboxes.
    let contact_bucket = mesh_contact_bucket_hash(&ca_pubkey_hex);
    let inbox_b = mesh_offline_inbox_bucket_hash(&ca_pubkey_hex, &peer_b.peer_id());
    let inbox_a = mesh_offline_inbox_bucket_hash(&ca_pubkey_hex, &peer_a.peer_id());
    assert_eq!(contact_bucket.len(), 64);
    assert_eq!(inbox_b.len(), 64);
    assert_ne!(contact_bucket, inbox_b);
    assert_ne!(inbox_a, inbox_b);

    // 1. Publish signed encrypted ContactCard beacon.
    let card = sign_contact_card_v1(
        &peer_a,
        1_750_000_001_000,
        vec![
            "198.51.100.42:49152".to_owned(),
            "203.0.113.7:49153".to_owned(),
        ],
        Some("https://secret-relay.example.net/".to_owned()),
    )
    .expect("sign contact card");
    let seq_card = client
        .publish_contact_card_v1(&ca_pubkey_hex, &mesh_key, &card, &[1u8; 12])
        .await
        .expect("publish contact card");
    assert_eq!(seq_card, 1);

    // 2. Drop all 3 OfflineNote variants into sleeping peer_b's opaque inbox bucket.
    let note_wakeup = SignedOfflineNote::sign(
        OfflineNote::SyncWakeup {
            swarm_id: "secret-swarm-99".to_owned(),
            from_peer: peer_a.peer_id(),
            ts_ms: 1_750_000_002_000,
        },
        &peer_a,
    )
    .expect("sign SyncWakeup");
    let note_approval = SignedOfflineNote::sign(
        OfflineNote::SignedApprovalDecision {
            approval_json: serde_json::json!({
                "request_id": "approve-secret-token",
                "decision": "approved"
            }),
            from_peer: peer_a.peer_id(),
            ts_ms: 1_750_000_003_000,
        },
        &peer_a,
    )
    .expect("sign SignedApprovalDecision");
    let note_intent = SignedOfflineNote::sign(
        OfflineNote::PendingIntent {
            intent_id: "intent-secret-42".to_owned(),
            summary: "deploy-secret-intent-payload".to_owned(),
            target_project: Some("secret-project".to_owned()),
            from_peer: peer_a.peer_id(),
            ts_ms: 1_750_000_004_000,
        },
        &peer_a,
    )
    .expect("sign PendingIntent");

    let s1 = client
        .drop_offline_note_v1(
            &ca_pubkey_hex,
            &peer_b.peer_id(),
            &mesh_key,
            &note_wakeup,
            &[2u8; 12],
        )
        .await
        .expect("drop wakeup");
    let s2 = client
        .drop_offline_note_v1(
            &ca_pubkey_hex,
            &peer_b.peer_id(),
            &mesh_key,
            &note_approval,
            &[3u8; 12],
        )
        .await
        .expect("drop approval");
    let s3 = client
        .drop_offline_note_v1(
            &ca_pubkey_hex,
            &peer_b.peer_id(),
            &mesh_key,
            &note_intent,
            &[4u8; 12],
        )
        .await
        .expect("drop intent");
    assert_eq!((s1, s2, s3), (1, 2, 3));

    // 3. ZERO PLAINTEXT IN SERVER STORAGE ([D52]): inspect EVERY raw byte held in server RAM!
    let raw_server_bytes = server.inspect_raw_storage_bytes();
    for forbidden in [
        ca_pubkey_hex.as_bytes(),
        peer_a.peer_id().as_str().as_bytes(),
        peer_b.peer_id().as_str().as_bytes(),
        b"198.51.100.42",
        b"49152",
        b"203.0.113.7",
        b"secret-relay.example.net",
        b"secret-swarm-99",
        b"approve-secret-token",
        b"intent-secret-42",
        b"deploy-secret-intent-payload",
        b"secret-project",
    ] {
        assert!(
            !raw_server_bytes
                .windows(forbidden.len())
                .any(|w| w == forbidden),
            "LEAK DETECTED: plaintext '{}' appeared in RendezvousServer raw storage!",
            String::from_utf8_lossy(forbidden)
        );
    }

    // 4. Round-trip fetch ContactCards and drain OfflineNotes cleanly.
    let fetched_cards = client
        .fetch_contact_cards_v1(&ca_pubkey_hex, &mesh_key, 0)
        .await
        .expect("fetch contact cards");
    assert_eq!(fetched_cards.len(), 1);
    assert_eq!(fetched_cards[0].0, 1);
    assert_eq!(fetched_cards[0].1, card);

    let drained = client
        .drain_offline_notes_v1(&ca_pubkey_hex, &peer_b.peer_id(), &mesh_key, 0)
        .await
        .expect("drain offline notes");
    assert_eq!(drained.len(), 3);
    assert_eq!(drained[0], (1, note_wakeup.clone()));
    assert_eq!(drained[1], (2, note_approval));
    assert_eq!(drained[2], (3, note_intent));

    // Incremental cursor drain returns empty once caught up.
    assert!(
        client
            .drain_offline_notes_v1(&ca_pubkey_hex, &peer_b.peer_id(), &mesh_key, 3)
            .await
            .expect("incremental drain")
            .is_empty()
    );

    // 5. Fail-closed checks: wrong key, cross-bucket replay, and forged signature!
    let sealed_card = seal_contact_card_v1(&mesh_key, &ca_pubkey_hex, &card, &[5u8; 12]).unwrap();
    assert!(open_contact_card_v1(&wrong_key, &ca_pubkey_hex, &sealed_card).is_err());
    assert!(open_contact_card_v1(&mesh_key, "deadbeef", &sealed_card).is_err());

    let mut forged_card = card.clone();
    forged_card.direct_addrs = vec!["198.51.100.99:9999".to_owned()];
    assert!(
        seal_contact_card_v1(&mesh_key, &ca_pubkey_hex, &forged_card, &[6u8; 12]).is_err(),
        "forged contact card signature must fail closed"
    );

    let sealed_note = seal_offline_note_v1(
        &mesh_key,
        &ca_pubkey_hex,
        &peer_b.peer_id(),
        &note_wakeup,
        &[7u8; 12],
    )
    .unwrap();
    assert!(
        open_offline_note_v1(&wrong_key, &ca_pubkey_hex, &peer_b.peer_id(), &sealed_note).is_err()
    );
    assert!(
        open_offline_note_v1(&mesh_key, &ca_pubkey_hex, &peer_a.peer_id(), &sealed_note).is_err(),
        "cross-peer inbox bucket replay must fail closed"
    );

    let mut forged_note = note_wakeup;
    forged_note.signature_hex = "00".repeat(64);
    assert!(forged_note.verify().is_err());
    assert!(
        seal_offline_note_v1(
            &mesh_key,
            &ca_pubkey_hex,
            &peer_b.peer_id(),
            &forged_note,
            &[8u8; 12],
        )
        .is_err(),
        "forged offline note signature must fail closed"
    );

    server.shutdown().await;
}
