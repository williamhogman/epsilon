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
    MAX_RENDEZVOUS_BODY_BYTES, RendezvousClient, RendezvousClientConfig, RendezvousServer,
    RendezvousServerConfig, SequencedRendezvousEnvelope, SwarmKey, decode_base64, encode_base64,
    hash_swarm_id, seal_rendezvous_envelope,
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
async fn client_fails_closed_against_malicious_untrusted_rendezvous_server() {
    let swarm_a = SwarmId::from("swarm-victim-a");
    let kp = Ed25519KeyPair::generate();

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
    let huge_body = format!(r#"{{"envelopes":[],"pad":"{}"}}"#, "x".repeat(4096));
    let (url, h) = spawn_malicious_json_server(huge_body).await;
    let mut cfg = RendezvousClientConfig::new(url);
    cfg.max_response_bytes = 512;
    let client = RendezvousClient::with_config(cfg).expect("client");
    assert!(client.poll_envelopes(&swarm_a, 0).await.is_err());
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

    // 3. Retired /v1/peers/* returns 404 Not Found; invalid swarm_id_hash on /v1/envelopes -> 400.
    for bad_hash in ["too-short", &"A".repeat(64), &"g".repeat(64)] {
        let p_resp = raw
            .get(format!("{}/v1/peers/{bad_hash}", server.base_url()))
            .send()
            .await
            .expect("get retired peer route");
        assert_eq!(p_resp.status(), StatusCode::NOT_FOUND);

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

    // 7. Max swarms (cap = 2) fails closed with 429 on 3rd distinct swarm.
    let swarm2 = SwarmId::from("swarm-cap-2");
    let swarm3 = SwarmId::from("swarm-cap-3");
    let key2 = SwarmKey::generate();
    let key3 = SwarmKey::generate();
    client
        .post_encrypted(&swarm2, &peer, &key2, &[7u8; 12], b"s2-msg", 2_000)
        .await
        .expect("2nd swarm within max_swarms=2");
    let env3 = seal_rendezvous_envelope(
        &swarm3,
        peer,
        &[8u8; 12],
        2_001,
        b"s3-msg",
        key3.as_bytes(),
        &ChaCha20Poly1305Cipher,
    )
    .expect("seal swarm3");
    let resp = raw
        .post(format!("{}/v1/envelopes", server.base_url()))
        .json(&env3)
        .send()
        .await
        .expect("3rd swarm");
    assert_eq!(resp.status(), StatusCode::TOO_MANY_REQUESTS);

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
