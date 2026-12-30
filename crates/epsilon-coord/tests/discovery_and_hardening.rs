//! Security & correctness tests for HTTP transport hardening, SSRF / redirect / body-cap guards,
//! bare-domain coordinator discovery waterfall, static `/.well-known/epsilon.json`, and safe CORS.

use std::collections::BTreeMap;
use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::Duration;

use bytes::Bytes;
use epsilon_coord::{
    CoordAuth, CoordClient, CoordError, CoordServerConfig, CoordServerHandle, CoordServerInfo,
    DISCOVERY_MAX_BODY_BYTES, DiscoveryConfig, DiscoverySource, HostingMode, ManualClock,
    OpenModeConfig, PrivateModeConfig, SafeDnsResolver, TxtLookup, WELL_KNOWN_EPSILON_PATH,
    discover_domain, parse_epsilon_txt_records, parse_well_known_epsilon_json,
};
use futures::future::BoxFuture;
use http::{Request, Response, StatusCode, header};
use http_body_util::{Full, StreamBody};
use hyper::body::{Frame, Incoming};
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper_util::rt::TokioIo;
use tokio::net::TcpListener;

#[derive(Default)]
struct MockTxtLookup {
    records: BTreeMap<String, Vec<String>>,
    calls: AtomicUsize,
}

impl MockTxtLookup {
    fn with_records(fqdn: impl Into<String>, recs: Vec<String>) -> Arc<Self> {
        let mut map = BTreeMap::new();
        map.insert(fqdn.into(), recs);
        Arc::new(Self {
            records: map,
            calls: AtomicUsize::new(0),
        })
    }

    fn empty() -> Arc<Self> {
        Arc::new(Self::default())
    }

    fn call_count(&self) -> usize {
        self.calls.load(Ordering::SeqCst)
    }
}

impl TxtLookup for MockTxtLookup {
    fn lookup_txt<'a>(
        &'a self,
        fqdn: &'a str,
    ) -> BoxFuture<'a, epsilon_coord::CoordResult<Vec<String>>> {
        let fqdn = fqdn.to_owned();
        Box::pin(async move {
            self.calls.fetch_add(1, Ordering::SeqCst);
            Ok(self.records.get(&fqdn).cloned().unwrap_or_default())
        })
    }
}

async fn spawn_raw_http_server<F, Fut>(handler: F) -> (SocketAddr, tokio::task::JoinHandle<()>)
where
    F: Fn(Request<Incoming>) -> Fut + Send + Sync + 'static,
    Fut: std::future::Future<Output = Response<Full<Bytes>>> + Send + 'static,
{
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let handler = Arc::new(handler);
    let task = tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            let h = Arc::clone(&handler);
            tokio::spawn(async move {
                let io = TokioIo::new(stream);
                let _ = http1::Builder::new()
                    .serve_connection(
                        io,
                        service_fn(move |req| {
                            let h = Arc::clone(&h);
                            async move { Ok::<_, std::convert::Infallible>(h(req).await) }
                        }),
                    )
                    .await;
            });
        }
    });
    (addr, task)
}

fn sample_info_json(ui_hosted: bool) -> Bytes {
    let info = CoordServerInfo {
        protocol_version: "epsilon-coord/v1".to_owned(),
        hosting_mode: "open".to_owned(),
        pow_difficulty_bits: Some(12),
        pow_ttl_ms: Some(120_000),
        pow_large_body_threshold_bytes: None,
        pow_large_body_extra_bits: None,
        relay: epsilon_coord::RelayConfig::default(),
        max_envelope_bytes: 65_536,
        max_mailbox_ttl_ms: 86_400_000,
        max_pair_attempts: 3,
        ui_hosted,
        relay_ws_path: "/v1/relay/client/ws".to_owned(),
        push_capabilities: None,
    };
    Bytes::from(serde_json::to_vec(&info).unwrap())
}

#[tokio::test]
async fn coord_client_rejects_redirects_without_following_or_leaking_headers() {
    let leaked = Arc::new(AtomicBool::new(false));
    let leaked_flag = Arc::clone(&leaked);
    let (sink_addr, sink_task) = spawn_raw_http_server(move |req| {
        let leaked_flag = Arc::clone(&leaked_flag);
        async move {
            if req.headers().contains_key(header::AUTHORIZATION)
                || req
                    .headers()
                    .keys()
                    .any(|k| k.as_str().starts_with("x-epsilon-"))
            {
                leaked_flag.store(true, Ordering::SeqCst);
            }
            Response::builder()
                .status(StatusCode::OK)
                .body(Full::new(Bytes::from_static(b"{}")))
                .unwrap()
        }
    })
    .await;

    let redirect_target = format!("http://{sink_addr}/stolen");
    let (redir_addr, redir_task) = spawn_raw_http_server(move |_req| {
        let target = redirect_target.clone();
        async move {
            Response::builder()
                .status(StatusCode::FOUND)
                .header(header::LOCATION, target)
                .body(Full::new(Bytes::new()))
                .unwrap()
        }
    })
    .await;

    let clock = Arc::new(ManualClock::new(1_000_000));
    let client = CoordClient::new(
        format!("http://{redir_addr}"),
        CoordAuth::BearerToken("super-secret-bearer".to_owned()),
        clock,
    );

    let err_info = client
        .info()
        .await
        .expect_err("302 on /v1/info must fail closed");
    assert!(
        err_info.to_string().contains("redirect"),
        "unexpected error: {err_info}"
    );
    let err_heads = client
        .mailbox_heads("0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef")
        .await
        .expect_err("302 on authenticated route must fail closed");
    assert!(
        err_heads.to_string().contains("redirect"),
        "unexpected error: {err_heads}"
    );
    assert!(
        !leaked.load(Ordering::SeqCst),
        "redirect target must NEVER receive followed request or auth headers"
    );

    redir_task.abort();
    sink_task.abort();
}

#[tokio::test]
async fn coord_client_rejects_non_loopback_http_ssrf_and_dns_rebinding() {
    let clock: Arc<dyn epsilon_crypto::Clock> = Arc::new(ManualClock::new(1_000_000));

    for bad_url in &[
        "http://example.com",
        "http://10.0.0.1:7777",
        "http://169.254.169.254",
        "http://localhost:7777",
        "https://169.254.169.254",
        "https://[::ffff:169.254.169.254]",
        "https://[fc00::1]",
        "https://100.64.0.1",
    ] {
        let client = CoordClient::new(*bad_url, CoordAuth::None, Arc::clone(&clock));
        assert!(
            client.info().await.is_err(),
            "CoordClient must reject {bad_url} fail-closed"
        );
    }

    // DNS rebinding TOCTOU: `https://rebind.evil.com` resolves to `127.0.0.1` -> blocked!
    let rebind_resolver = Arc::new(SafeDnsResolver::with_override(
        false,
        Arc::new(|_host| Ok(vec![IpAddr::V4(Ipv4Addr::LOCALHOST)])),
    ));
    let rebind_client = CoordClient::with_transport(
        "https://rebind.evil.com",
        CoordAuth::None,
        Arc::clone(&clock),
        Duration::from_secs(2),
        rebind_resolver,
    )
    .unwrap();
    let err = rebind_client
        .info()
        .await
        .expect_err("DNS rebinding to 127.0.0.1 must fail closed");
    assert!(
        err.to_string().contains("forbidden SSRF IP")
            || err.to_string().contains("error sending request")
            || err.to_string().contains("dns"),
        "unexpected rebind error: {err}"
    );

    // DNS returning 0 IPs -> blocked fail-closed!
    let empty_resolver = Arc::new(SafeDnsResolver::with_override(
        false,
        Arc::new(|_host| Ok(Vec::new())),
    ));
    let empty_client = CoordClient::with_transport(
        "https://empty.evil.com",
        CoordAuth::None,
        clock,
        Duration::from_secs(2),
        empty_resolver,
    )
    .unwrap();
    assert!(empty_client.info().await.is_err());

    // MUST-FIX #2: WebSocket transport (`subscribe_mailbox_ws` & `connect_hardened_ws_tcp`) MUST
    // reject non-loopback `ws://`, private/metadata/loopback IPs, and DNS-rebinding TOCTOU!
    for bad_ws in &[
        "ws://example.com/v1/relay/daemon/slot/ws",
        "ws://10.0.0.1:7777/v1/relay/daemon/slot/ws",
        "ws://169.254.169.254/v1/relay/daemon/slot/ws",
        "ws://127.0.0.1:7777/v1/relay/daemon/slot/ws",
        "wss://169.254.169.254/v1/relay/daemon/slot/ws",
        "wss://10.0.0.1/v1/relay/daemon/slot/ws",
        "wss://127.0.0.1/v1/relay/daemon/slot/ws",
        "wss://[::ffff:169.254.169.254]/v1/relay/daemon/slot/ws",
        "wss://localhost/v1/relay/daemon/slot/ws",
        "wss://user:pass@coord.example.com/v1/relay/daemon/slot/ws",
        "wss://coord.example.com:0/v1/relay/daemon/slot/ws",
    ] {
        assert!(
            epsilon_coord::connect_hardened_ws_tcp(
                bad_ws,
                false,
                false,
                Duration::from_secs(1),
                None,
            )
            .await
            .is_err(),
            "connect_hardened_ws_tcp must reject '{bad_ws}' when allow_loopback=false"
        );
    }

    // DNS-rebinding TOCTOU on WebSocket connect (`wss://rebind.evil.com` -> `127.0.0.1` / `169.254.169.254`)!
    let loopback_lookup: epsilon_coord::DnsLookupFn =
        Arc::new(|_host| Ok(vec![IpAddr::V4(Ipv4Addr::LOCALHOST)]));
    let rebind_ws_err = epsilon_coord::connect_hardened_ws_tcp(
        "wss://rebind.evil.com/v1/relay/daemon/slot/ws",
        false,
        false,
        Duration::from_secs(1),
        Some(&loopback_lookup),
    )
    .await
    .expect_err("WS DNS rebinding to 127.0.0.1 must fail closed");
    assert!(
        rebind_ws_err.to_string().contains("forbidden SSRF IP"),
        "unexpected WS rebind error: {rebind_ws_err}"
    );

    let metadata_lookup: epsilon_coord::DnsLookupFn =
        Arc::new(|_host| Ok(vec![IpAddr::V4(Ipv4Addr::new(169, 254, 169, 254))]));
    let metadata_ws_err = epsilon_coord::connect_hardened_ws_tcp(
        "wss://metadata.evil.com/v1/relay/daemon/slot/ws",
        false,
        false,
        Duration::from_secs(1),
        Some(&metadata_lookup),
    )
    .await
    .expect_err("WS DNS rebinding to 169.254.169.254 must fail closed");
    assert!(
        metadata_ws_err.to_string().contains("forbidden SSRF IP"),
        "unexpected WS metadata rebind error: {metadata_ws_err}"
    );

    // CoordClient::subscribe_mailbox_ws rejects DNS-rebound mailbox WS fail-closed!
    let ws_rebind_client = CoordClient::with_transport(
        "https://rebind-ws.evil.com",
        CoordAuth::None,
        Arc::new(ManualClock::new(1_000_000)),
        Duration::from_secs(1),
        Arc::new(SafeDnsResolver::with_override(
            false,
            Arc::new(|_host| Ok(vec![IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1))])),
        )),
    )
    .unwrap();
    let sub_err = ws_rebind_client
        .subscribe_mailbox_ws(&"a".repeat(64), 0)
        .await
        .expect_err("subscribe_mailbox_ws must reject DNS-rebound RFC1918 IP");
    assert!(
        sub_err.to_string().contains("forbidden SSRF IP"),
        "unexpected subscribe_mailbox_ws rebind error: {sub_err}"
    );
}

#[tokio::test]
async fn subscribe_mailbox_ws_times_out_promptly_against_tcp_tarpit() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let tarpit_task = tokio::spawn(async move {
        let mut held = Vec::new();
        while let Ok((stream, _)) = listener.accept().await {
            // Accept TCP and write zero bytes forever (classic TLS/WS upgrade tarpit).
            held.push(stream);
        }
    });

    let client = CoordClient::with_transport(
        format!("http://127.0.0.1:{port}"),
        CoordAuth::None,
        Arc::new(ManualClock::new(1_700_000_000_000)),
        Duration::from_millis(250),
        Arc::new(SafeDnsResolver::new(true)),
    )
    .unwrap();

    let started = std::time::Instant::now();
    let err = client
        .subscribe_mailbox_ws(&"b".repeat(64), 0)
        .await
        .expect_err("TCP tarpit must fail closed on WS upgrade timeout");
    let elapsed = started.elapsed();

    assert!(
        err.to_string().contains("timed out"),
        "expected WS upgrade timeout error, got: {err}"
    );
    assert!(
        elapsed < Duration::from_secs(2),
        "subscribe_mailbox_ws must fail promptly within bounded timeout (elapsed={elapsed:?})"
    );
    tarpit_task.abort();
}

#[tokio::test]
async fn chunked_oversized_body_and_timeout_fail_closed() {
    // 1. Chunked streaming response > 16 KiB without Content-Length header.
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let chunk_addr = listener.local_addr().unwrap();
    let chunk_task = tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            tokio::spawn(async move {
                let io = TokioIo::new(stream);
                let _ = http1::Builder::new()
                    .serve_connection(
                        io,
                        service_fn(|_req: Request<Incoming>| async move {
                            let chunks: Vec<Result<Frame<Bytes>, io::Error>> = (0..20)
                                .map(|_| Ok(Frame::data(Bytes::from(vec![b'a'; 1024]))))
                                .collect();
                            let body = StreamBody::new(futures::stream::iter(chunks));
                            Ok::<_, std::convert::Infallible>(
                                Response::builder()
                                    .status(StatusCode::OK)
                                    .body(body)
                                    .unwrap(),
                            )
                        }),
                    )
                    .await;
            });
        }
    });

    let clock = Arc::new(ManualClock::new(1_000_000));
    let client = CoordClient::new(format!("http://{chunk_addr}"), CoordAuth::None, clock);
    let err = client
        .info()
        .await
        .expect_err("chunked body > 16 KiB must fail closed");
    assert!(
        matches!(err, CoordError::PayloadTooLarge),
        "expected PayloadTooLarge, got {err:?}"
    );
    const { assert!(20 * 1024 > DISCOVERY_MAX_BODY_BYTES) };
    chunk_task.abort();

    // 2. Slow server exceeding discovery timeout fails closed.
    let (slow_addr, slow_task) = spawn_raw_http_server(|_req| async move {
        tokio::time::sleep(Duration::from_millis(600)).await;
        Response::builder()
            .status(StatusCode::OK)
            .body(Full::new(sample_info_json(false)))
            .unwrap()
    })
    .await;

    let mut cfg = DiscoveryConfig::for_loopback_tests(MockTxtLookup::empty())
        .with_loopback_domain_origin(format!("http://{slow_addr}"));
    cfg.timeout = Duration::from_millis(120);
    let err = discover_domain("slow.example.com", &cfg)
        .await
        .expect_err("slow server must time out");
    assert!(
        matches!(err, CoordError::Transport(_)),
        "expected Transport timeout error, got {err:?}"
    );
    slow_task.abort();
}

#[tokio::test]
async fn discovery_waterfall_direct_well_known_and_dns_txt() {
    // 1. Direct /v1/info 200 with ui_hosted = true -> DirectV1Info + pwa_url.
    let (direct_addr, direct_task) = spawn_raw_http_server(|req| async move {
        if req.uri().path() == "/v1/info" {
            Response::builder()
                .status(StatusCode::OK)
                .body(Full::new(sample_info_json(true)))
                .unwrap()
        } else {
            Response::builder()
                .status(StatusCode::NOT_FOUND)
                .body(Full::new(Bytes::new()))
                .unwrap()
        }
    })
    .await;

    let txt_mock = MockTxtLookup::empty();
    let cfg = DiscoveryConfig::for_loopback_tests(txt_mock.clone())
        .with_loopback_domain_origin(format!("http://{direct_addr}"));
    let res = discover_domain("Coord.Example.COM.", &cfg).await.unwrap();
    assert_eq!(res.domain, "coord.example.com");
    assert_eq!(res.source, DiscoverySource::DirectV1Info);
    assert_eq!(res.coords, vec![format!("http://{direct_addr}")]);
    assert_eq!(res.pwa_url, Some(format!("http://{direct_addr}")));
    assert_eq!(txt_mock.call_count(), 0);
    direct_task.abort();

    // 2. 404 on /v1/info -> 200 on /.well-known/epsilon.json -> live /v1/info on primary + failover.
    let (primary_addr, primary_task) = spawn_raw_http_server(|req| async move {
        if req.uri().path() == "/v1/info" {
            Response::builder()
                .status(StatusCode::OK)
                .body(Full::new(sample_info_json(true)))
                .unwrap()
        } else {
            Response::builder()
                .status(StatusCode::NOT_FOUND)
                .body(Full::new(Bytes::new()))
                .unwrap()
        }
    })
    .await;
    let (failover_addr, failover_task) = spawn_raw_http_server(|req| async move {
        if req.uri().path() == "/v1/info" {
            Response::builder()
                .status(StatusCode::OK)
                .body(Full::new(sample_info_json(false)))
                .unwrap()
        } else {
            Response::builder()
                .status(StatusCode::NOT_FOUND)
                .body(Full::new(Bytes::new()))
                .unwrap()
        }
    })
    .await;

    let wk_body = serde_json::to_vec(&serde_json::json!({
        "v": 1,
        "coords": [format!("http://{primary_addr}"), format!("http://{failover_addr}")],
    }))
    .unwrap();
    let (apex_addr, apex_task) = spawn_raw_http_server(move |req| {
        let wk_body = wk_body.clone();
        async move {
            if req.uri().path() == WELL_KNOWN_EPSILON_PATH {
                Response::builder()
                    .status(StatusCode::OK)
                    .body(Full::new(Bytes::from(wk_body)))
                    .unwrap()
            } else {
                Response::builder()
                    .status(StatusCode::NOT_FOUND)
                    .body(Full::new(Bytes::new()))
                    .unwrap()
            }
        }
    })
    .await;

    let txt_mock2 = MockTxtLookup::empty();
    let cfg2 = DiscoveryConfig::for_loopback_tests(txt_mock2.clone())
        .with_loopback_domain_origin(format!("http://{apex_addr}"));
    let res2 = discover_domain("apex.example.com", &cfg2).await.unwrap();
    assert_eq!(res2.source, DiscoverySource::WellKnownJson);
    assert_eq!(
        res2.coords,
        vec![
            format!("http://{primary_addr}"),
            format!("http://{failover_addr}")
        ]
    );
    assert_eq!(res2.coord_infos.len(), 2);
    assert_eq!(res2.pwa_url, Some(format!("http://{primary_addr}")));
    assert_eq!(txt_mock2.call_count(), 0);
    apex_task.abort();

    // 3. 404 on /v1/info -> 404 on /.well-known/epsilon.json -> ONE _epsilon.<domain> TXT lookup.
    let (empty_apex_addr, empty_apex_task) = spawn_raw_http_server(|_req| async move {
        Response::builder()
            .status(StatusCode::NOT_FOUND)
            .body(Full::new(Bytes::new()))
            .unwrap()
    })
    .await;
    let txt_mock3 = MockTxtLookup::with_records(
        "_epsilon.dns.example.com",
        vec![format!(
            "v=eps1 coord=http://{failover_addr} coord=http://{primary_addr}"
        )],
    );
    let cfg3 = DiscoveryConfig::for_loopback_tests(txt_mock3.clone())
        .with_loopback_domain_origin(format!("http://{empty_apex_addr}"));
    let res3 = discover_domain("dns.example.com", &cfg3).await.unwrap();
    assert_eq!(res3.source, DiscoverySource::DnsTxt);
    assert_eq!(
        res3.coords,
        vec![
            format!("http://{failover_addr}"),
            format!("http://{primary_addr}")
        ]
    );
    // Primary (failover_addr) has ui_hosted = false -> pwa_url = None.
    assert_eq!(res3.pwa_url, None);
    assert_eq!(txt_mock3.call_count(), 1);

    empty_apex_task.abort();
    primary_task.abort();
    failover_task.abort();
}

#[tokio::test]
async fn discovery_never_falls_back_on_500_302_403_and_forbids_recursive_chaining() {
    for status in &[
        StatusCode::INTERNAL_SERVER_ERROR,
        StatusCode::FOUND,
        StatusCode::FORBIDDEN,
        StatusCode::UNAUTHORIZED,
    ] {
        let wk_hits = Arc::new(AtomicUsize::new(0));
        let wk_hits_srv = Arc::clone(&wk_hits);
        let status = *status;
        let (addr, task) = spawn_raw_http_server(move |req| {
            let wk_hits_srv = Arc::clone(&wk_hits_srv);
            async move {
                if req.uri().path() == WELL_KNOWN_EPSILON_PATH {
                    wk_hits_srv.fetch_add(1, Ordering::SeqCst);
                }
                let mut builder = Response::builder().status(status);
                if status.is_redirection() {
                    builder = builder.header(header::LOCATION, "https://evil.example/v1/info");
                }
                builder.body(Full::new(Bytes::new())).unwrap()
            }
        })
        .await;

        let txt_mock = MockTxtLookup::with_records(
            "_epsilon.nofallback.example.com",
            vec!["v=eps1 coord=https://honest.example.com".to_owned()],
        );
        let cfg = DiscoveryConfig::for_loopback_tests(txt_mock.clone())
            .with_loopback_domain_origin(format!("http://{addr}"));
        assert!(
            discover_domain("nofallback.example.com", &cfg)
                .await
                .is_err(),
            "status {status} must NOT fall back"
        );
        assert_eq!(wk_hits.load(Ordering::SeqCst), 0);
        assert_eq!(txt_mock.call_count(), 0);
        task.abort();
    }

    // Zero recursive chaining: delegated coord returns 404 on /v1/info and tries to delegate
    // further via its own /.well-known/epsilon.json -> MUST fail closed and never fetch its .well-known!
    let delegated_wk_hits = Arc::new(AtomicUsize::new(0));
    let delegated_wk_hits_srv = Arc::clone(&delegated_wk_hits);
    let (delegated_addr, delegated_task) = spawn_raw_http_server(move |req| {
        let delegated_wk_hits_srv = Arc::clone(&delegated_wk_hits_srv);
        async move {
            if req.uri().path() == WELL_KNOWN_EPSILON_PATH {
                delegated_wk_hits_srv.fetch_add(1, Ordering::SeqCst);
                return Response::builder()
                    .status(StatusCode::OK)
                    .body(Full::new(Bytes::from_static(
                        br#"{"v":1,"coords":["https://hop2.example.com"]}"#,
                    )))
                    .unwrap();
            }
            Response::builder()
                .status(StatusCode::NOT_FOUND)
                .body(Full::new(Bytes::new()))
                .unwrap()
        }
    })
    .await;

    let hop1_wk = serde_json::to_vec(&serde_json::json!({
        "v": 1,
        "coords": [format!("http://{delegated_addr}")],
    }))
    .unwrap();
    let (apex_addr, apex_task) = spawn_raw_http_server(move |req| {
        let hop1_wk = hop1_wk.clone();
        async move {
            if req.uri().path() == WELL_KNOWN_EPSILON_PATH {
                Response::builder()
                    .status(StatusCode::OK)
                    .body(Full::new(Bytes::from(hop1_wk)))
                    .unwrap()
            } else {
                Response::builder()
                    .status(StatusCode::NOT_FOUND)
                    .body(Full::new(Bytes::new()))
                    .unwrap()
            }
        }
    })
    .await;

    let cfg = DiscoveryConfig::for_loopback_tests(MockTxtLookup::empty())
        .with_loopback_domain_origin(format!("http://{apex_addr}"));
    assert!(
        discover_domain("chain.example.com", &cfg).await.is_err(),
        "delegated coord returning 404 on /v1/info must fail closed without chaining"
    );
    assert_eq!(
        delegated_wk_hits.load(Ordering::SeqCst),
        0,
        "discovery must NEVER fetch /.well-known/epsilon.json on a delegated coord"
    );
    apex_task.abort();
    delegated_task.abort();
}

#[test]
fn well_known_and_txt_parsers_reject_extra_trust_fields_and_excess_coords() {
    // Unknown / trust-override keys in /.well-known/epsilon.json MUST fail closed.
    for forbidden_key in &[
        "mesh_ca_public_key_hex",
        "release_pubkey_hex",
        "tunnel_x25519_pubkey_hex",
        "slot_claim_token",
        "relay_slot_id",
        "peer_id",
        "bound_origin",
        "rp_id",
        "extra",
    ] {
        let payload = serde_json::json!({
            "v": 1,
            "coords": ["https://coord.example.com"],
            (*forbidden_key): "00".repeat(32),
        });
        assert!(
            parse_well_known_epsilon_json(&serde_json::to_vec(&payload).unwrap(), false).is_err(),
            "must reject unknown/trust field '{forbidden_key}'"
        );
    }

    // > 2 coords rejected.
    let too_many = serde_json::json!({
        "v": 1,
        "coords": [
            "https://c1.example.com",
            "https://c2.example.com",
            "https://c3.example.com",
        ],
    });
    assert!(parse_well_known_epsilon_json(&serde_json::to_vec(&too_many).unwrap(), false).is_err());

    // Non-https schemes (wss://, http://) rejected in production mode.
    for bad_origin in &[
        "wss://coord.example.com",
        "http://coord.example.com",
        "https://coord.example.com/path",
        "https://coord.example.com/",
    ] {
        let doc = serde_json::json!({ "v": 1, "coords": [bad_origin] });
        assert!(
            parse_well_known_epsilon_json(&serde_json::to_vec(&doc).unwrap(), false).is_err(),
            "must reject origin {bad_origin}"
        );
    }

    // TXT parser rejects unknown tags like pk=, ca=, release_pubkey=, > 2 coords, wrong version.
    for bad_txt in &[
        "v=eps1 coord=https://coord.example.com pk=deadbeef",
        "v=eps1 coord=https://coord.example.com ca=deadbeef",
        "v=eps1 coord=https://coord.example.com release_pubkey=deadbeef",
        "v=eps2 coord=https://coord.example.com",
        "v=eps1 coord=https://c1.example.com coord=https://c2.example.com coord=https://c3.example.com",
        "v=eps1 coord=http://coord.example.com",
        "v=eps1",
        "coord=https://coord.example.com",
    ] {
        assert!(
            parse_epsilon_txt_records(&[(*bad_txt).to_owned()], false).is_err(),
            "TXT parser must reject '{bad_txt}'"
        );
    }

    let ok_txt = parse_epsilon_txt_records(
        &["v=eps1 coord=https://a.example.com coord=https://b.example.com:8443".to_owned()],
        false,
    )
    .unwrap();
    assert_eq!(
        ok_txt,
        vec![
            "https://a.example.com".to_owned(),
            "https://b.example.com:8443".to_owned()
        ]
    );
}

#[tokio::test]
async fn coord_server_serves_static_well_known_and_safe_cors_only_on_public_routes() {
    let clock: Arc<dyn epsilon_crypto::Clock> = Arc::new(ManualClock::new(1_700_000_000_000));

    // 1. Default (no public_domain / well_known_coords): /.well-known/epsilon.json returns 404.
    let default_srv = CoordServerHandle::bind(
        CoordServerConfig {
            hosting_mode: HostingMode::Private(PrivateModeConfig::with_token("secret-tok")),
            ..CoordServerConfig::default()
        },
        Arc::clone(&clock),
    )
    .await
    .unwrap();
    let http = reqwest::Client::new();
    let wk_404 = http
        .get(format!(
            "http://{}{WELL_KNOWN_EPSILON_PATH}",
            default_srv.local_addr()
        ))
        .send()
        .await
        .unwrap();
    assert_eq!(wk_404.status(), StatusCode::NOT_FOUND);

    // /v1/info has wildcard CORS; authenticated /v1/dir/... MUST NOT emit wildcard CORS.
    let info_resp = http
        .get(format!("http://{}/v1/info", default_srv.local_addr()))
        .send()
        .await
        .unwrap();
    assert_eq!(info_resp.status(), StatusCode::OK);
    assert_eq!(
        info_resp
            .headers()
            .get(header::ACCESS_CONTROL_ALLOW_ORIGIN)
            .and_then(|v| v.to_str().ok()),
        Some("*")
    );

    let auth_resp = http
        .get(format!(
            "http://{}/v1/dir/{}",
            default_srv.local_addr(),
            "a".repeat(64)
        ))
        .send()
        .await
        .unwrap();
    assert!(
        auth_resp
            .headers()
            .get(header::ACCESS_CONTROL_ALLOW_ORIGIN)
            .is_none(),
        "authenticated /v1/* route must NOT emit Access-Control-Allow-Origin"
    );
    default_srv.shutdown().await;

    // 2. Configured public_domain: /.well-known/epsilon.json returns 200 with strict headers & body.
    let pub_srv = CoordServerHandle::bind(
        CoordServerConfig {
            hosting_mode: HostingMode::Open(OpenModeConfig::default()),
            public_domain: Some("Coord.Example.COM".to_owned()),
            ..CoordServerConfig::default()
        },
        clock,
    )
    .await
    .unwrap();
    let wk_resp = http
        .get(format!(
            "http://{}{WELL_KNOWN_EPSILON_PATH}",
            pub_srv.local_addr()
        ))
        .send()
        .await
        .unwrap();
    assert_eq!(wk_resp.status(), StatusCode::OK);
    assert_eq!(
        wk_resp
            .headers()
            .get(header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok()),
        Some("application/json; charset=utf-8")
    );
    assert_eq!(
        wk_resp
            .headers()
            .get(header::CACHE_CONTROL)
            .and_then(|v| v.to_str().ok()),
        Some("public, max-age=300")
    );
    assert_eq!(
        wk_resp
            .headers()
            .get(header::X_CONTENT_TYPE_OPTIONS)
            .and_then(|v| v.to_str().ok()),
        Some("nosniff")
    );
    assert_eq!(
        wk_resp
            .headers()
            .get(header::ACCESS_CONTROL_ALLOW_ORIGIN)
            .and_then(|v| v.to_str().ok()),
        Some("*")
    );
    let body = wk_resp.bytes().await.unwrap();
    let val: serde_json::Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(
        val,
        serde_json::json!({
            "v": 1,
            "coords": ["https://coord.example.com"]
        })
    );
    pub_srv.shutdown().await;
}

#[test]
fn print_dns_subcommand_outputs_static_records_and_rejects_invalid_inputs() {
    let bin = env!("CARGO_BIN_EXE_epsilon-coord");

    let out = std::process::Command::new(bin)
        .args([
            "print-dns",
            "--domain",
            "coord.example.com",
            "--apex",
            "example.com",
            "--failover",
            "https://backup.example.org:8443",
            "--json",
        ])
        .output()
        .expect("run epsilon-coord print-dns");
    assert!(
        out.status.success(),
        "print-dns failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let parsed: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(parsed["dns_txt_fqdn"], "_epsilon.example.com");
    assert_eq!(
        parsed["dns_record"],
        "_epsilon.example.com. IN TXT \"v=eps1 coord=https://coord.example.com coord=https://backup.example.org:8443\""
    );
    assert_eq!(
        parsed["well_known_json"],
        serde_json::json!({
            "v": 1,
            "coords": ["https://coord.example.com", "https://backup.example.org:8443"]
        })
    );
    assert!(
        parsed["nixos_snippet"]
            .as_str()
            .unwrap()
            .contains("publicDomain = \"coord.example.com\";")
    );

    // Invalid scheme in --domain must fail closed.
    let bad = std::process::Command::new(bin)
        .args(["print-dns", "--domain", "https://coord.example.com"])
        .output()
        .expect("run bad print-dns");
    assert!(!bad.status.success());

    // Invalid http:// in --failover must fail closed.
    let bad2 = std::process::Command::new(bin)
        .args([
            "print-dns",
            "--domain",
            "coord.example.com",
            "--failover",
            "http://backup.example.org",
        ])
        .output()
        .expect("run bad2 print-dns");
    assert!(!bad2.status.success());
}
