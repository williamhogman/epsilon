//! Real loopback QUIC (`RelayConfig::DisabledLocalOnly`) integration tests for Wave 2A:
//! - Full-duplex `/epsilon/rpc/1` bidi streams + verified `AuthorizedNode` propagation (`SEC-02`)
//! - Immediate + cascading inbound & outbound revocation kill-switch (`SEC-07`)
//! - Layer A post-auth-only in-handshake endpoint advertisement & Layer C updates
//! - Stable UDP bind port (strict fail-closed vs soft fallback on `EADDRINUSE`)
//! - Fast zombie connection eviction + transparent redial on new port
//! - Native `iroh 1.7.0` `Connection::paths()` DirectQuic RTT & negotiated capability telemetry

use std::net::{Ipv4Addr, SocketAddr, UdpSocket};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use epsilon_bus::{
    BusError, BusTransport, Clock, DEFAULT_NODE_CAPABILITIES, EPSILON_BUS_ALPN, EPSILON_RPC_ALPN,
    Ed25519KeyPair, Ed25519KeyPairExt, Ed25519Verifier, IrohBusConfig, IrohBusTransport, KeySource,
    MeshNodeAuthorizer, MultiScopeAuthorizer, RPC_PROTOCOL_VERSION_CURRENT, RpcStreamHello,
    TransportPath, issue_delegated_ephemeral_cert, issue_root_node_cert,
};
use epsilon_proto::{
    ALPN_MESH_CTRL, NodeCertClaims, NodeTrustTier, PeerId, ProjectSlug, SignedNodeCert, StreamScope,
};
use iroh::endpoint::{NetReportConfig, PortmapperConfig, presets};
use iroh::{Endpoint, RelayMode};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

async fn write_tokio_io<W: AsyncWrite + Unpin>(w: &mut W, data: &[u8]) {
    AsyncWriteExt::write_all(w, data)
        .await
        .expect("tokio AsyncWrite write_all");
    AsyncWriteExt::flush(w)
        .await
        .expect("tokio AsyncWrite flush");
}

async fn read_tokio_io<R: AsyncRead + Unpin>(r: &mut R, len: usize) -> Vec<u8> {
    let mut buf = vec![0u8; len];
    AsyncReadExt::read_exact(r, &mut buf)
        .await
        .expect("tokio AsyncRead read_exact");
    buf
}

struct FixedClock {
    now_ms: AtomicU64,
}

impl FixedClock {
    fn new(now_ms: u64) -> Self {
        Self {
            now_ms: AtomicU64::new(now_ms),
        }
    }
}

impl Clock for FixedClock {
    fn now_ms(&self) -> u64 {
        self.now_ms.load(Ordering::SeqCst)
    }
}

#[allow(clippy::too_many_arguments)]
fn make_root_node_cert(
    ca: &Ed25519KeyPair,
    cert_id: &str,
    peer_id: PeerId,
    label: &str,
    trust_tier: NodeTrustTier,
    can_enroll_ephemeral: bool,
    allowed_projects: Vec<&str>,
    window: (u64, u64),
) -> SignedNodeCert {
    issue_root_node_cert(
        NodeCertClaims {
            cert_id: cert_id.to_owned(),
            peer_id,
            label: label.to_owned(),
            trust_tier,
            can_enroll_ephemeral,
            allowed_projects: allowed_projects
                .into_iter()
                .map(ProjectSlug::from)
                .collect(),
            issued_at_ms: window.0,
            expires_at_ms: window.1,
            delegation_depth: 0,
            issuer_cert_id: None,
        },
        ca,
    )
    .expect("issue root node cert")
}

#[tokio::test]
async fn rpc_stream_full_duplex_roundtrip_and_authorized_node_propagation_including_delegated_vm() {
    let now_ms = 1_750_000_000_000u64;
    let clock = Arc::new(FixedClock::new(now_ms));

    let mesh_ca = Ed25519KeyPair::generate();
    let owner_key = Ed25519KeyPair::generate();
    let dev_key = Ed25519KeyPair::generate();
    let vm_key = Ed25519KeyPair::generate();

    let owner_cert = make_root_node_cert(
        &mesh_ca,
        "cert-owner",
        owner_key.peer_id(),
        "laptop",
        NodeTrustTier::OwnerDevice,
        false,
        vec![],
        (now_ms - 1_000, now_ms + 3_600_000),
    );
    let dev_expires = now_ms + 600_000;
    let dev_cert = make_root_node_cert(
        &mesh_ca,
        "cert-dev",
        dev_key.peer_id(),
        "orcrist",
        NodeTrustTier::DevServer,
        true,
        vec!["epsilon", "docs"],
        (now_ms - 1_000, dev_expires),
    );
    let vm_expires = now_ms + 300_000;
    let vm_cert = issue_delegated_ephemeral_cert(
        NodeCertClaims {
            cert_id: "cert-vm-1".to_owned(),
            peer_id: vm_key.peer_id(),
            label: "vm-worker".to_owned(),
            trust_tier: NodeTrustTier::EphemeralVm,
            can_enroll_ephemeral: false,
            allowed_projects: vec![ProjectSlug::from("epsilon")],
            issued_at_ms: now_ms - 500,
            expires_at_ms: vm_expires,
            delegation_depth: 1,
            issuer_cert_id: Some("cert-dev".to_owned()),
        },
        &dev_cert,
        &dev_key,
        &mesh_ca.public_key_hex(),
        now_ms,
        &Ed25519Verifier,
    )
    .expect("issue delegated ephemeral cert");

    let mesh_authz = MeshNodeAuthorizer::new(mesh_ca.public_key_hex());
    let mut multi = MultiScopeAuthorizer::default();
    multi.set_mesh_authorizer(Some(mesh_authz));

    let owner = IrohBusTransport::bind(
        IrohBusConfig::local_only(KeySource::InMemory(owner_key.clone()))
            .with_multi_scope_authorizer(multi.clone())
            .with_node_cert(owner_cert.clone())
            .with_clock(clock.clone())
            .with_daemon_version("0.2.0-owner"),
    )
    .await
    .expect("bind owner");

    let vm = IrohBusTransport::bind(
        IrohBusConfig::local_only(KeySource::InMemory(vm_key.clone()))
            .with_multi_scope_authorizer(multi)
            .with_node_cert(vm_cert)
            .with_clock(clock.clone())
            .with_daemon_version("0.2.0-vm"),
    )
    .await
    .expect("bind vm");

    vm.register_peer_addr(owner.local_endpoint_addr())
        .expect("register owner on vm");

    // (1) Full-duplex /epsilon/rpc/1 stream opened by offline depth-1 delegated EphemeralVm.
    let (client_stream, server_stream) = tokio::join!(
        vm.open_rpc_stream(owner.local_peer_id()),
        owner.accept_rpc_stream()
    );
    let mut client_stream = client_stream.expect("vm open_rpc_stream");
    let mut server_stream = server_stream.expect("owner accept_rpc_stream");

    // Verify exact AuthorizedNode propagation on server side (SEC-02).
    assert_eq!(server_stream.peer_id, vm_key.peer_id());
    assert_eq!(server_stream.auth_node.cert_id, "cert-vm-1");
    assert_eq!(
        server_stream.auth_node.trust_tier,
        NodeTrustTier::EphemeralVm
    );
    assert_eq!(server_stream.auth_node.delegation_depth, 1);
    assert_eq!(server_stream.auth_node.issued_at_ms, now_ms - 500);
    assert_eq!(server_stream.auth_node.expires_at_ms, vm_expires);
    assert_eq!(
        server_stream.auth_node.enrolled_by_cert_id.as_deref(),
        Some("cert-dev")
    );
    assert_eq!(
        server_stream.auth_node.enrolled_by_peer_id,
        Some(dev_key.peer_id())
    );
    assert_eq!(
        server_stream.auth_node.allowed_projects,
        vec![ProjectSlug::from("epsilon")]
    );
    assert_eq!(
        server_stream.negotiated_protocol,
        RPC_PROTOCOL_VERSION_CURRENT
    );
    assert_eq!(
        server_stream.remote_daemon_version.as_deref(),
        Some("0.2.0-vm")
    );

    // Verify client also received mutual verified OwnerDevice AuthorizedNode.
    assert_eq!(client_stream.auth_node.cert_id, "cert-owner");
    assert_eq!(
        client_stream.auth_node.trust_tier,
        NodeTrustTier::OwnerDevice
    );
    assert_eq!(client_stream.auth_node.expires_at_ms, now_ms + 3_600_000);
    assert_eq!(
        client_stream.remote_daemon_version.as_deref(),
        Some("0.2.0-owner")
    );

    // Full-duplex bidirectional NDJSON round-trip over AsyncRead/AsyncWrite.
    let req_bytes = b"{\"id\":1,\"method\":\"daemon.info\"}\n";
    let resp_bytes = b"{\"id\":1,\"result\":{\"ok\":true}}\n";
    let event_bytes = b"{\"seq\":42,\"event\":{\"kind\":\"heartbeat\"}}\n";

    write_tokio_io(&mut client_stream.send, req_bytes).await;
    assert_eq!(
        read_tokio_io(&mut server_stream.recv, req_bytes.len()).await,
        req_bytes
    );

    write_tokio_io(&mut server_stream.send, resp_bytes).await;
    write_tokio_io(&mut server_stream.send, event_bytes).await;

    assert_eq!(
        read_tokio_io(&mut client_stream.recv, resp_bytes.len()).await,
        resp_bytes
    );
    assert_eq!(
        read_tokio_io(&mut client_stream.recv, event_bytes.len()).await,
        event_bytes
    );

    // (2) Verify recv_authenticated_frame propagates AuthorizedNode on /epsilon/bus/1 too.
    vm.send_scoped_frame(
        owner.local_peer_id(),
        ALPN_MESH_CTRL,
        StreamScope::MeshControl,
        b"mesh-ping",
    )
    .await
    .expect("send scoped bus frame");

    let auth_frame = owner
        .recv_authenticated_frame()
        .await
        .expect("recv_authenticated_frame")
        .expect("frame present");
    assert_eq!(auth_frame.from, vm_key.peer_id());
    assert_eq!(auth_frame.alpn, ALPN_MESH_CTRL);
    assert_eq!(auth_frame.payload, b"mesh-ping");
    let frame_auth = auth_frame.auth_node.expect("AuthorizedNode propagated");
    assert_eq!(frame_auth.cert_id, "cert-vm-1");
    assert_eq!(frame_auth.expires_at_ms, vm_expires);
    assert_eq!(frame_auth.enrolled_by_peer_id, Some(dev_key.peer_id()));

    // (3) Verify BusTransport::recv_frame shares the exact same inbox seamlessly.
    vm.send_scoped_frame(
        owner.local_peer_id(),
        ALPN_MESH_CTRL,
        StreamScope::MeshControl,
        b"mesh-ping-2",
    )
    .await
    .expect("send second bus frame");
    let (from2, alpn2, payload2) = owner
        .recv_frame()
        .await
        .expect("recv_frame")
        .expect("frame 2");
    assert_eq!(from2, vm_key.peer_id());
    assert_eq!(alpn2, ALPN_MESH_CTRL);
    assert_eq!(payload2, b"mesh-ping-2");

    // (4) Verify disjoint protocol version range fails closed on /epsilon/rpc/1.
    let raw_client = Endpoint::builder(presets::Minimal)
        .secret_key(vm_key.to_iroh_secret_key())
        .clear_ip_transports()
        .bind_addr((Ipv4Addr::LOCALHOST, 0))
        .expect("bind raw client")
        .relay_mode(RelayMode::Disabled)
        .portmapper_config(PortmapperConfig::Disabled)
        .net_report_config(NetReportConfig::minimal())
        .bind()
        .await
        .expect("raw client bind");
    let raw_conn = raw_client
        .connect(owner.local_endpoint_addr(), EPSILON_RPC_ALPN)
        .await
        .expect("raw connect");
    let (mut s, mut r) = raw_conn.open_bi().await.expect("raw open_bi");
    let bad_hello = RpcStreamHello {
        wire_version: 1,
        protocol_min: 99,
        protocol_max: 100,
        daemon_version: Some("99.0.0".to_owned()),
        capabilities: vec![],
        node_cert: owner_cert,
        advertised_addrs: vec![],
        advertised_relay_url: None,
        endpoint_epoch_ms: None,
    };
    let body = serde_json::to_vec(&bad_hello).unwrap();
    let mut hdr = [0u8; 5];
    hdr[0] = 1;
    hdr[1..5].copy_from_slice(&(body.len() as u32).to_be_bytes());
    s.write_all(&hdr).await.unwrap();
    s.write_all(&body).await.unwrap();
    let mut resp_hdr = [0u8; 5];
    match r.read_exact(&mut resp_hdr).await {
        Ok(()) => {
            let resp_len =
                u32::from_be_bytes([resp_hdr[1], resp_hdr[2], resp_hdr[3], resp_hdr[4]]) as usize;
            let mut resp_body = vec![0u8; resp_len];
            if r.read_exact(&mut resp_body).await.is_ok() {
                let resp_text = String::from_utf8_lossy(&resp_body);
                assert!(
                    resp_text.contains("Rejected")
                        && resp_text.contains("incompatible protocol versions"),
                    "expected fail-closed version rejection, got: {resp_text}"
                );
            }
        }
        Err(_) => {
            let close_err = tokio::time::timeout(Duration::from_secs(2), raw_conn.closed())
                .await
                .expect("raw_conn closed");
            assert!(
                matches!(
                    close_err,
                    iroh::endpoint::ConnectionError::ApplicationClosed(ref app)
                        if app.error_code == iroh::endpoint::VarInt::from_u32(2)
                ),
                "expected ApplicationClosed(ERR_PROTOCOL) on version mismatch, got: {close_err:?}"
            );
        }
    }
    assert!(
        tokio::time::timeout(Duration::from_millis(100), owner.accept_rpc_stream())
            .await
            .is_err(),
        "incompatible protocol version peer must never produce an accepted RPC stream"
    );
    raw_client.close().await;

    vm.shutdown().await.expect("shutdown vm");
    owner.shutdown().await.expect("shutdown owner");
}

#[tokio::test]
async fn live_revocation_kill_switch_closes_active_inbound_and_outbound_bus_and_rpc_including_cascading_vm()
 {
    let now_ms = 1_750_000_000_000u64;
    let clock = Arc::new(FixedClock::new(now_ms));

    let mesh_ca = Ed25519KeyPair::generate();
    let laptop_key = Ed25519KeyPair::generate();
    let dev_key = Ed25519KeyPair::generate();
    let vm_key = Ed25519KeyPair::generate();
    let healthy_key = Ed25519KeyPair::generate();

    let laptop_cert = make_root_node_cert(
        &mesh_ca,
        "cert-laptop",
        laptop_key.peer_id(),
        "laptop",
        NodeTrustTier::OwnerDevice,
        false,
        vec![],
        (now_ms - 1_000, now_ms + 3_600_000),
    );
    let dev_cert = make_root_node_cert(
        &mesh_ca,
        "cert-dev",
        dev_key.peer_id(),
        "dev-server",
        NodeTrustTier::DevServer,
        true,
        vec!["epsilon"],
        (now_ms - 1_000, now_ms + 3_600_000),
    );
    let vm_cert = issue_delegated_ephemeral_cert(
        NodeCertClaims {
            cert_id: "cert-vm".to_owned(),
            peer_id: vm_key.peer_id(),
            label: "vm".to_owned(),
            trust_tier: NodeTrustTier::EphemeralVm,
            can_enroll_ephemeral: false,
            allowed_projects: vec![ProjectSlug::from("epsilon")],
            issued_at_ms: now_ms - 500,
            expires_at_ms: now_ms + 600_000,
            delegation_depth: 1,
            issuer_cert_id: Some("cert-dev".to_owned()),
        },
        &dev_cert,
        &dev_key,
        &mesh_ca.public_key_hex(),
        now_ms,
        &Ed25519Verifier,
    )
    .expect("issue vm cert");
    let healthy_cert = make_root_node_cert(
        &mesh_ca,
        "cert-healthy",
        healthy_key.peer_id(),
        "phone",
        NodeTrustTier::OwnerDevice,
        false,
        vec![],
        (now_ms - 1_000, now_ms + 3_600_000),
    );

    let mut multi = MultiScopeAuthorizer::default();
    multi.set_mesh_authorizer(Some(MeshNodeAuthorizer::new(mesh_ca.public_key_hex())));

    let laptop = IrohBusTransport::bind(
        IrohBusConfig::local_only(KeySource::InMemory(laptop_key.clone()))
            .with_multi_scope_authorizer(multi.clone())
            .with_node_cert(laptop_cert)
            .with_clock(clock.clone()),
    )
    .await
    .expect("bind laptop");

    let dev = IrohBusTransport::bind(
        IrohBusConfig::local_only(KeySource::InMemory(dev_key.clone()))
            .with_multi_scope_authorizer(multi.clone())
            .with_node_cert(dev_cert)
            .with_clock(clock.clone()),
    )
    .await
    .expect("bind dev");

    let vm = IrohBusTransport::bind(
        IrohBusConfig::local_only(KeySource::InMemory(vm_key.clone()))
            .with_multi_scope_authorizer(multi.clone())
            .with_node_cert(vm_cert)
            .with_clock(clock.clone()),
    )
    .await
    .expect("bind vm");

    let healthy = IrohBusTransport::bind(
        IrohBusConfig::local_only(KeySource::InMemory(healthy_key.clone()))
            .with_multi_scope_authorizer(multi)
            .with_node_cert(healthy_cert)
            .with_clock(clock.clone()),
    )
    .await
    .expect("bind healthy");

    for peer in [&dev, &vm, &healthy] {
        peer.register_peer_addr(laptop.local_endpoint_addr())
            .expect("register laptop");
    }
    laptop
        .register_peer_addr(dev.local_endpoint_addr())
        .expect("register dev on laptop");

    // Open active INBOUND /epsilon/rpc/1 streams on laptop from dev, vm, and healthy peer.
    let (dev_cli, dev_srv) = tokio::join!(
        dev.open_rpc_stream(laptop.local_peer_id()),
        laptop.accept_rpc_stream()
    );
    let mut dev_cli = dev_cli.expect("dev -> laptop rpc");
    let mut dev_srv = dev_srv.expect("laptop accept dev");

    let (vm_cli, vm_srv) = tokio::join!(
        vm.open_rpc_stream(laptop.local_peer_id()),
        laptop.accept_rpc_stream()
    );
    let mut vm_cli = vm_cli.expect("vm -> laptop rpc");
    let mut vm_srv = vm_srv.expect("laptop accept vm");

    let (healthy_cli, healthy_srv) = tokio::join!(
        healthy.open_rpc_stream(laptop.local_peer_id()),
        laptop.accept_rpc_stream()
    );
    let mut healthy_cli = healthy_cli.expect("healthy -> laptop rpc");
    let mut healthy_srv = healthy_srv.expect("laptop accept healthy");

    // Also open an active OUTBOUND /epsilon/rpc/1 stream from laptop -> dev AND a /epsilon/bus/1 conn.
    let (out_cli, out_srv) = tokio::join!(
        laptop.open_rpc_stream(dev.local_peer_id()),
        dev.accept_rpc_stream()
    );
    let mut out_cli = out_cli.expect("laptop -> dev outbound rpc");
    let mut out_srv = out_srv.expect("dev accept laptop");

    vm.send_scoped_frame(
        laptop.local_peer_id(),
        ALPN_MESH_CTRL,
        StreamScope::MeshControl,
        b"bus-warmup",
    )
    .await
    .expect("vm bus warmup");
    let _ = laptop.recv_authenticated_frame().await.unwrap().unwrap();

    let mut rev_watch = laptop.subscribe_revocations();
    let rev_before = *rev_watch.borrow();

    // Cascading revocation of dev_server on laptop MUST kill:
    // 1. Active inbound /epsilon/rpc/1 from dev
    // 2. Active inbound /epsilon/rpc/1 from depth-1 delegated vm (cascading!)
    // 3. Active outbound /epsilon/rpc/1 from laptop -> dev
    // 4. Active inbound /epsilon/bus/1 from vm
    // While KEEPING healthy unrelated peer stream alive!
    laptop
        .revoke_mesh_peer(dev_key.peer_id())
        .expect("revoke dev peer");

    rev_watch.changed().await.expect("revocation watch bumped");
    assert!(
        *rev_watch.borrow() > rev_before,
        "revocation generation must increase monotonically"
    );

    let mut buf = [0u8; 16];
    let dev_in_err = tokio::time::timeout(Duration::from_secs(3), dev_srv.recv.read(&mut buf))
        .await
        .expect("dev inbound stream must abort promptly");
    assert!(
        dev_in_err.is_err(),
        "dev inbound stream must fail after revocation: {dev_in_err:?}"
    );

    let dev_cli_err = tokio::time::timeout(Duration::from_secs(3), dev_cli.recv.read(&mut buf))
        .await
        .expect("dev client stream must observe close promptly");
    assert!(
        dev_cli_err.is_err(),
        "dev client stream must fail after revocation: {dev_cli_err:?}"
    );

    let vm_in_err = tokio::time::timeout(Duration::from_secs(3), vm_srv.recv.read(&mut buf))
        .await
        .expect("delegated vm inbound stream must abort promptly (cascading!)");
    assert!(
        vm_in_err.is_err(),
        "delegated vm inbound stream must fail on delegate revocation: {vm_in_err:?}"
    );

    let vm_cli_err = tokio::time::timeout(Duration::from_secs(3), vm_cli.recv.read(&mut buf))
        .await
        .expect("delegated vm client stream must observe close promptly");
    assert!(
        vm_cli_err.is_err(),
        "delegated vm client stream must fail on delegate revocation: {vm_cli_err:?}"
    );

    let out_cli_err = tokio::time::timeout(Duration::from_secs(3), out_cli.recv.read(&mut buf))
        .await
        .expect("laptop outbound stream to dev must abort promptly");
    assert!(
        out_cli_err.is_err(),
        "outbound stream to revoked peer must fail: {out_cli_err:?}"
    );
    let out_srv_err = tokio::time::timeout(Duration::from_secs(3), out_srv.recv.read(&mut buf))
        .await
        .expect("dev side of laptop outbound stream must observe close");
    assert!(out_srv_err.is_err());

    // Subsequent VM /epsilon/bus/1 frame MUST fail closed immediately.
    assert!(
        vm.send_scoped_frame(
            laptop.local_peer_id(),
            ALPN_MESH_CTRL,
            StreamScope::MeshControl,
            b"post-revoke",
        )
        .await
        .is_err()
    );

    // Healthy non-revoked peer's live stream MUST still work uninterrupted!
    healthy_cli
        .send
        .write_all(b"still-alive")
        .await
        .expect("healthy write");
    let mut alive_buf = [0u8; 11];
    healthy_srv
        .recv
        .read_exact(&mut alive_buf)
        .await
        .expect("healthy server read");
    assert_eq!(&alive_buf, b"still-alive");

    // Now revoke healthy peer via revoke_mesh_cert -> immediately kills healthy stream too!
    let rev_before_2 = *rev_watch.borrow();
    laptop
        .revoke_mesh_cert("cert-healthy")
        .expect("revoke healthy cert");
    rev_watch
        .changed()
        .await
        .expect("revocation watch bumped on cert revoke");
    assert!(*rev_watch.borrow() > rev_before_2);
    let healthy_err = tokio::time::timeout(Duration::from_secs(3), healthy_srv.recv.read(&mut buf))
        .await
        .expect("healthy stream must abort after cert revocation");
    assert!(healthy_err.is_err());

    // Clean shutdown drops active_connection_count to 0 (no RAII leaks).
    healthy.shutdown().await.unwrap();
    vm.shutdown().await.unwrap();
    dev.shutdown().await.unwrap();
    laptop.shutdown().await.unwrap();
    assert_eq!(laptop.active_connection_count(), 0);
}

#[tokio::test]
async fn layer_a_in_handshake_addr_advertisement_applies_post_auth_only_and_never_pre_auth() {
    let now_ms = 1_750_000_000_000u64;
    let clock = Arc::new(FixedClock::new(now_ms));

    let mesh_ca = Ed25519KeyPair::generate();
    let rogue_ca = Ed25519KeyPair::generate();
    let server_key = Ed25519KeyPair::generate();
    let client_key = Ed25519KeyPair::generate();
    let attacker_key = Ed25519KeyPair::generate();

    let server_cert = make_root_node_cert(
        &mesh_ca,
        "cert-srv",
        server_key.peer_id(),
        "server",
        NodeTrustTier::OwnerDevice,
        false,
        vec![],
        (now_ms - 1_000, now_ms + 3_600_000),
    );
    let client_cert = make_root_node_cert(
        &mesh_ca,
        "cert-cli",
        client_key.peer_id(),
        "client",
        NodeTrustTier::OwnerDevice,
        false,
        vec![],
        (now_ms - 1_000, now_ms + 3_600_000),
    );
    let rogue_cert = make_root_node_cert(
        &rogue_ca,
        "cert-rogue",
        attacker_key.peer_id(),
        "attacker",
        NodeTrustTier::OwnerDevice,
        false,
        vec![],
        (now_ms - 1_000, now_ms + 3_600_000),
    );

    let mut multi = MultiScopeAuthorizer::default();
    multi.set_mesh_authorizer(Some(MeshNodeAuthorizer::new(mesh_ca.public_key_hex())));

    let server = IrohBusTransport::bind(
        IrohBusConfig::local_only(KeySource::InMemory(server_key.clone()))
            .with_multi_scope_authorizer(multi.clone())
            .with_node_cert(server_cert)
            .with_clock(clock.clone()),
    )
    .await
    .expect("bind server");

    let client = IrohBusTransport::bind(
        IrohBusConfig::local_only(KeySource::InMemory(client_key.clone()))
            .with_multi_scope_authorizer(multi.clone())
            .with_node_cert(client_cert)
            .with_clock(clock.clone()),
    )
    .await
    .expect("bind client");

    let attacker = IrohBusTransport::bind(
        IrohBusConfig::local_only(KeySource::InMemory(attacker_key.clone()))
            .with_multi_scope_authorizer(multi)
            .with_node_cert(rogue_cert)
            .with_clock(clock.clone()),
    )
    .await
    .expect("bind attacker");

    // (1) Attacker with untrusted cert tries to dial server -> MUST fail closed AND server must
    //     NOT record attacker's advertised_addrs pre-auth!
    attacker
        .register_peer_addr(server.local_endpoint_addr())
        .expect("register server on attacker");
    assert!(
        attacker
            .open_rpc_stream(server.local_peer_id())
            .await
            .is_err(),
        "untrusted attacker must fail closed on /epsilon/rpc/1"
    );
    assert!(
        attacker
            .send_scoped_frame(
                server.local_peer_id(),
                ALPN_MESH_CTRL,
                StreamScope::MeshControl,
                b"spoof",
            )
            .await
            .is_err(),
        "untrusted attacker must fail closed on /epsilon/bus/1"
    );
    assert!(
        server
            .peer_endpoint_addr(attacker.local_peer_id())
            .is_none(),
        "pre-auth advertised_addrs from rejected peer must NEVER be stored"
    );
    assert!(
        server.poll_observed_endpoints().await.is_empty(),
        "rejected peer must NEVER emit PeerEndpointObserved"
    );

    // (2) Authorized client dials server (server has NO prior peer_addr for client!).
    client
        .register_peer_addr(server.local_endpoint_addr())
        .expect("register server on client");
    assert!(server.peer_endpoint_addr(client.local_peer_id()).is_none());

    let (cli_stream, srv_stream) = tokio::join!(
        client.open_rpc_stream(server.local_peer_id()),
        server.accept_rpc_stream()
    );
    let _cli_stream = cli_stream.expect("client rpc stream");
    let _srv_stream = srv_stream.expect("server accept rpc stream");

    // Server immediately learned client's live bound socket addr via Layer A post-auth!
    let learned = server
        .peer_endpoint_addr(client.local_peer_id())
        .expect("Layer A must populate client EndpointAddr post-auth");
    let client_bound = client.bound_sockets();
    assert!(
        client_bound
            .iter()
            .any(|sock| learned.ip_addrs().any(|a| a == sock)),
        "learned addrs {:?} must include client bound socket {:?}",
        learned.ip_addrs().collect::<Vec<_>>(),
        client_bound
    );

    let observations = server.poll_observed_endpoints().await;
    assert_eq!(observations.len(), 1);
    assert_eq!(observations[0].peer_id, client_key.peer_id());
    assert!(!observations[0].direct_addrs.is_empty());

    // Server can now dial client back over /epsilon/bus/1 with ZERO manual register_peer_addr!
    server
        .send_scoped_frame(
            client.local_peer_id(),
            ALPN_MESH_CTRL,
            StreamScope::MeshControl,
            b"reverse-dial-via-layer-a",
        )
        .await
        .expect("server reverse dial using Layer A learned addr");
    let reverse_frame = client
        .recv_authenticated_frame()
        .await
        .expect("recv reverse")
        .expect("reverse frame");
    assert_eq!(reverse_frame.payload, b"reverse-dial-via-layer-a");

    // Layer C explicit update + local snapshot check.
    let snap = server.local_endpoint_snapshot();
    assert_eq!(snap.peer_id, server_key.peer_id());
    assert!(!snap.direct_addrs.is_empty());
    let _watch = server.watch_local_addr();

    assert!(
        server
            .apply_observed_peer_endpoint(
                client_key.peer_id(),
                vec!["0.0.0.0:1234".to_owned()],
                None,
            )
            .await
            .is_err(),
        "Layer C must reject unspecified IP fail-closed"
    );

    attacker.shutdown().await.unwrap();
    client.shutdown().await.unwrap();
    server.shutdown().await.unwrap();
}

#[tokio::test]
async fn stable_udp_bind_port_strict_fails_closed_and_soft_falls_back_on_conflict() {
    // Reserve a free loopback UDP port then release it so we know a valid free port.
    let probe = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).expect("probe udp");
    let target_port = probe.local_addr().expect("probe addr").port();
    drop(probe);

    // (1) Strict bind succeeds on exact port.
    let t1 = IrohBusTransport::bind(
        IrohBusConfig::local_only(KeySource::Ephemeral).with_bind_port(Some(target_port), true),
    )
    .await
    .expect("strict bind on free port");
    assert!(
        t1.bound_sockets().iter().any(|s| s.port() == target_port),
        "expected transport 1 bound on port {target_port}, got {:?}",
        t1.bound_sockets()
    );

    // (2) Strict bind on conflicting occupied port MUST fail closed.
    let conflict = IrohBusTransport::bind(
        IrohBusConfig::local_only(KeySource::Ephemeral).with_bind_port(Some(target_port), true),
    )
    .await;
    assert!(
        matches!(conflict, Err(BusError::Io(_))),
        "strict bind on occupied port must fail closed with BusError::Io"
    );

    // (3) Soft hint (strict == false) on occupied port falls back cleanly to ephemeral port.
    let t_soft = IrohBusTransport::bind(
        IrohBusConfig::local_only(KeySource::Ephemeral).with_bind_port(Some(target_port), false),
    )
    .await
    .expect("soft bind hint must fall back to ephemeral port on EADDRINUSE");
    let soft_ports: Vec<u16> = t_soft
        .bound_sockets()
        .iter()
        .map(SocketAddr::port)
        .collect();
    assert!(!soft_ports.is_empty());
    assert!(
        soft_ports.iter().all(|p| *p != 0 && *p != target_port),
        "soft fallback must bind a distinct non-zero ephemeral port, got {soft_ports:?}"
    );

    // (4) Shutting down t1 releases target_port so a restarted transport reclaims the exact port.
    t1.shutdown().await.expect("shutdown t1");
    drop(t1);

    let t_restarted = IrohBusTransport::bind(
        IrohBusConfig::local_only(KeySource::Ephemeral).with_bind_port(Some(target_port), true),
    )
    .await
    .expect("restarted transport reclaims stable port");
    assert!(
        t_restarted
            .bound_sockets()
            .iter()
            .any(|s| s.port() == target_port),
        "restarted transport must bind exact stable port {target_port}"
    );

    t_soft.shutdown().await.unwrap();
    t_restarted.shutdown().await.unwrap();
}

#[tokio::test]
async fn fast_zombie_connection_eviction_and_transparent_redial_on_new_port() {
    let now_ms = 1_750_000_000_000u64;
    let clock = Arc::new(FixedClock::new(now_ms));

    let mesh_ca = Ed25519KeyPair::generate();
    let server_key = Ed25519KeyPair::generate();
    let client_key = Ed25519KeyPair::generate();

    let server_cert = make_root_node_cert(
        &mesh_ca,
        "cert-srv",
        server_key.peer_id(),
        "srv",
        NodeTrustTier::OwnerDevice,
        false,
        vec![],
        (now_ms - 1_000, now_ms + 3_600_000),
    );
    let client_cert = make_root_node_cert(
        &mesh_ca,
        "cert-cli",
        client_key.peer_id(),
        "cli",
        NodeTrustTier::OwnerDevice,
        false,
        vec![],
        (now_ms - 1_000, now_ms + 3_600_000),
    );

    let mut multi = MultiScopeAuthorizer::default();
    multi.set_mesh_authorizer(Some(MeshNodeAuthorizer::new(mesh_ca.public_key_hex())));

    // Server generation 1 (we will turn its pooled connection into a silent blackhole zombie
    // by holding the QUIC connection open without accepting new streams!).
    let zombie_raw = Endpoint::builder(presets::Minimal)
        .secret_key(server_key.to_iroh_secret_key())
        .alpns(vec![EPSILON_RPC_ALPN.to_vec(), EPSILON_BUS_ALPN.to_vec()])
        .clear_ip_transports()
        .bind_addr((Ipv4Addr::LOCALHOST, 0))
        .expect("bind zombie raw")
        .relay_mode(RelayMode::Disabled)
        .portmapper_config(PortmapperConfig::Disabled)
        .net_report_config(NetReportConfig::minimal())
        .bind()
        .await
        .expect("zombie bind");
    let zombie_addr = zombie_raw.addr();
    let srv_cert_for_zombie = server_cert.clone();

    // Accept ONE warmup /epsilon/rpc/1 stream on zombie_raw so client caches conn1, then hold
    // conn1 open silently without ever accepting stream #2 (true zombie with close_reason == None!).
    let zombie_task = tokio::spawn(async move {
        let conn = zombie_raw
            .accept()
            .await
            .expect("zombie accept")
            .await
            .expect("zombie handshake");
        let (mut send, mut recv) = conn.accept_bi().await.expect("zombie warmup bi");
        // Read RpcStreamHello
        let mut hdr = [0u8; 5];
        recv.read_exact(&mut hdr).await.unwrap();
        let len = u32::from_be_bytes([hdr[1], hdr[2], hdr[3], hdr[4]]) as usize;
        let mut body = vec![0u8; len];
        recv.read_exact(&mut body).await.unwrap();
        // Send RpcStreamWelcome::Accepted
        let welcome = serde_json::json!({
            "Accepted": {
                "wire_version": 1,
                "protocol_min": 1,
                "protocol_max": 2,
                "negotiated_protocol": 2,
                "daemon_version": "0.1.0-zombie",
                "capabilities": ["rpc_stream_v1"],
                "node_cert": srv_cert_for_zombie,
            }
        });
        let w_bytes = serde_json::to_vec(&welcome).unwrap();
        let mut w_hdr = [0u8; 5];
        w_hdr[0] = 1;
        w_hdr[1..5].copy_from_slice(&(w_bytes.len() as u32).to_be_bytes());
        send.write_all(&w_hdr).await.unwrap();
        send.write_all(&w_bytes).await.unwrap();
        // Now silently blackhole: hold `conn` and `zombie_raw` alive until client evicts & closes it!
        let _ = tokio::time::timeout(Duration::from_secs(10), conn.closed()).await;
        zombie_raw.close().await;
    });

    let client = IrohBusTransport::bind(
        IrohBusConfig::local_only(KeySource::InMemory(client_key.clone()))
            .with_multi_scope_authorizer(multi.clone())
            .with_node_cert(client_cert)
            .with_clock(clock.clone())
            .with_handshake_timeout(Duration::from_secs(10))
            .with_pooled_liveness_timeout(Duration::from_millis(300)),
    )
    .await
    .expect("bind client");
    client
        .register_peer_addr(zombie_addr)
        .expect("register zombie addr");

    // Warm up pooled /epsilon/rpc/1 connection to zombie_raw.
    let warmup = client
        .open_rpc_stream(&server_key.peer_id())
        .await
        .expect("warmup rpc stream");
    drop(warmup);

    // Now bring up real server generation 2 on a BRAND-NEW ephemeral port with the same PeerId!
    let server_v2 = IrohBusTransport::bind(
        IrohBusConfig::local_only(KeySource::InMemory(server_key.clone()))
            .with_multi_scope_authorizer(multi)
            .with_node_cert(server_cert)
            .with_clock(clock.clone())
            .with_daemon_version("0.2.0-restarted"),
    )
    .await
    .expect("bind server v2");
    client
        .register_peer_addr(server_v2.local_endpoint_addr())
        .expect("update client peer_addr to server v2");

    // Next open_rpc_stream MUST hit fast 300ms liveness timeout on zombie conn1, evict & close
    // conn1, transparently redial server_v2 on the new port, and succeed on the FIRST call!
    let started = std::time::Instant::now();
    let (cli_res, srv_res) = tokio::join!(
        client.open_rpc_stream(server_v2.local_peer_id()),
        server_v2.accept_rpc_stream()
    );
    let elapsed = started.elapsed();
    assert!(
        elapsed < Duration::from_secs(4),
        "zombie eviction + transparent redial must complete fast (took {elapsed:?})"
    );
    let mut cli_v2 = cli_res.expect("transparent redial to restarted server must succeed");
    let mut srv_v2 = srv_res.expect("restarted server accepted redialed stream");
    assert_eq!(
        cli_v2.remote_daemon_version.as_deref(),
        Some("0.2.0-restarted")
    );

    cli_v2.send.write_all(b"recovered!").await.unwrap();
    let mut check = [0u8; 10];
    srv_v2.recv.read_exact(&mut check).await.unwrap();
    assert_eq!(&check, b"recovered!");

    zombie_task.await.expect("zombie conn closed by eviction");
    client.shutdown().await.unwrap();
    server_v2.shutdown().await.unwrap();
}

#[tokio::test]
async fn peer_telemetry_reports_direct_quic_rtt_active_addr_and_negotiated_capabilities() {
    let now_ms = 1_750_000_000_000u64;
    let clock = Arc::new(FixedClock::new(now_ms));

    let mesh_ca = Ed25519KeyPair::generate();
    let a_key = Ed25519KeyPair::generate();
    let b_key = Ed25519KeyPair::generate();

    let a_cert = make_root_node_cert(
        &mesh_ca,
        "cert-a",
        a_key.peer_id(),
        "node-a",
        NodeTrustTier::OwnerDevice,
        false,
        vec![],
        (now_ms - 1_000, now_ms + 3_600_000),
    );
    let b_cert = make_root_node_cert(
        &mesh_ca,
        "cert-b",
        b_key.peer_id(),
        "node-b",
        NodeTrustTier::DevServer,
        false,
        vec![],
        (now_ms - 1_000, now_ms + 3_600_000),
    );

    let mut multi = MultiScopeAuthorizer::default();
    multi.set_mesh_authorizer(Some(MeshNodeAuthorizer::new(mesh_ca.public_key_hex())));

    let node_a = Arc::new(
        IrohBusTransport::bind(
            IrohBusConfig::local_only(KeySource::InMemory(a_key.clone()))
                .with_multi_scope_authorizer(multi.clone())
                .with_node_cert(a_cert)
                .with_clock(clock.clone())
                .with_daemon_version("0.2.0-a"),
        )
        .await
        .expect("bind node_a"),
    );

    let node_b = Arc::new(
        IrohBusTransport::bind(
            IrohBusConfig::local_only(KeySource::InMemory(b_key.clone()))
                .with_multi_scope_authorizer(multi)
                .with_node_cert(b_cert)
                .with_clock(clock.clone())
                .with_daemon_version("0.2.0-b"),
        )
        .await
        .expect("bind node_b"),
    );

    node_a
        .register_peer_addr(node_b.local_endpoint_addr())
        .expect("register b on a");

    // Verify disconnected telemetry before dial.
    let pre = node_a.peer_telemetry(node_b.local_peer_id()).await;
    assert!(!pre.connected);
    assert_eq!(pre.transport_path, TransportPath::Unknown);

    // Concurrently open 3 RPC streams to exercise per-peer dial singleflight!
    let b_id = node_b.local_peer_id().clone();
    let a1 = Arc::clone(&node_a);
    let a2 = Arc::clone(&node_a);
    let a3 = Arc::clone(&node_a);
    let b_accept = Arc::clone(&node_b);
    let accept_task = tokio::spawn(async move {
        let mut streams = Vec::new();
        for _ in 0..3 {
            streams.push(b_accept.accept_rpc_stream().await.expect("accept stream"));
        }
        streams
    });

    let (r1, r2, r3) = tokio::join!(
        a1.open_rpc_stream(&b_id),
        a2.open_rpc_stream(&b_id),
        a3.open_rpc_stream(&b_id),
    );
    let _s1 = r1.expect("stream 1");
    let _s2 = r2.expect("stream 2");
    let _s3 = r3.expect("stream 3");
    let _srv_streams = accept_task.await.expect("accept 3 streams");

    // Singleflight ensures only 1 outbound QUIC connection exists on node_a!
    assert_eq!(
        node_a.active_connection_count(),
        1,
        "per-peer dial singleflight must coalesce concurrent dials into 1 QUIC connection"
    );

    // Check real `Connection::paths()` telemetry on BOTH client (outbound) and server (inbound).
    let telem_a = node_a.peer_telemetry(node_b.local_peer_id()).await;
    assert!(telem_a.connected);
    assert_eq!(telem_a.transport_path, TransportPath::DirectQuic);
    assert!(
        telem_a.rtt_ms.is_some(),
        "expected measured RTT on live QUIC"
    );
    let active_sock: SocketAddr = telem_a
        .active_addr
        .as_deref()
        .expect("active_addr present")
        .parse()
        .expect("active_addr parses as SocketAddr");
    assert_eq!(active_sock.ip(), Ipv4Addr::LOCALHOST);
    assert_eq!(
        telem_a.negotiated_protocol,
        Some(RPC_PROTOCOL_VERSION_CURRENT)
    );
    assert_eq!(telem_a.remote_daemon_version.as_deref(), Some("0.2.0-b"));
    for expected_cap in DEFAULT_NODE_CAPABILITIES {
        assert!(
            telem_a
                .remote_capabilities
                .iter()
                .any(|c| c == expected_cap),
            "missing capability {expected_cap} in {:?}",
            telem_a.remote_capabilities
        );
    }

    let all_a = node_a.all_peer_telemetry().await;
    assert_eq!(all_a.get(node_b.local_peer_id()), Some(&telem_a));

    // Inbound side (node_b) also reports live DirectQuic telemetry for node_a!
    let telem_b = node_b.peer_telemetry(node_a.local_peer_id()).await;
    assert!(telem_b.connected);
    assert_eq!(telem_b.transport_path, TransportPath::DirectQuic);
    assert!(telem_b.rtt_ms.is_some());
    assert!(telem_b.active_addr.is_some());
    assert_eq!(
        telem_b.negotiated_protocol,
        Some(RPC_PROTOCOL_VERSION_CURRENT)
    );
    assert_eq!(telem_b.remote_daemon_version.as_deref(), Some("0.2.0-a"));

    node_a.shutdown().await.unwrap();
    node_b.shutdown().await.unwrap();
}

#[tokio::test]
async fn pooled_rpc_liveness_timeout_preserves_healthy_sibling_streams_and_revocation_still_kills_detached_conn()
 {
    let now_ms = 1_750_000_000_000u64;
    let clock = Arc::new(FixedClock::new(now_ms));

    let mesh_ca = Ed25519KeyPair::generate();
    let server_key = Ed25519KeyPair::generate();
    let client_key = Ed25519KeyPair::generate();

    let server_cert = make_root_node_cert(
        &mesh_ca,
        "cert-rpc-liveness-srv",
        server_key.peer_id(),
        "srv",
        NodeTrustTier::OwnerDevice,
        false,
        vec![],
        (now_ms - 1_000, now_ms + 3_600_000),
    );
    let client_cert = make_root_node_cert(
        &mesh_ca,
        "cert-rpc-liveness-cli",
        client_key.peer_id(),
        "cli",
        NodeTrustTier::OwnerDevice,
        false,
        vec![],
        (now_ms - 1_000, now_ms + 3_600_000),
    );

    let mut multi = MultiScopeAuthorizer::default();
    multi.set_mesh_authorizer(Some(MeshNodeAuthorizer::new(mesh_ca.public_key_hex())));

    let raw_server = Endpoint::builder(presets::Minimal)
        .secret_key(server_key.to_iroh_secret_key())
        .alpns(vec![EPSILON_RPC_ALPN.to_vec()])
        .clear_ip_transports()
        .bind_addr((Ipv4Addr::LOCALHOST, 0))
        .expect("bind raw rpc server")
        .relay_mode(RelayMode::Disabled)
        .portmapper_config(PortmapperConfig::Disabled)
        .net_report_config(NetReportConfig::minimal())
        .bind()
        .await
        .expect("raw rpc server bind");
    let raw_server_addr = raw_server.addr();
    let srv_cert_for_task = server_cert.clone();

    async fn read_rpc_hello(recv: &mut iroh::endpoint::RecvStream) {
        let mut hdr = [0u8; 5];
        recv.read_exact(&mut hdr).await.expect("read rpc hello hdr");
        assert_eq!(hdr[0], 1);
        let len = u32::from_be_bytes([hdr[1], hdr[2], hdr[3], hdr[4]]) as usize;
        let mut body = vec![0u8; len];
        recv.read_exact(&mut body)
            .await
            .expect("read rpc hello body");
    }

    async fn write_rpc_welcome(send: &mut iroh::endpoint::SendStream, srv_cert: &SignedNodeCert) {
        let welcome = serde_json::json!({
            "Accepted": {
                "wire_version": 1,
                "protocol_min": 1,
                "protocol_max": 2,
                "negotiated_protocol": 2,
                "daemon_version": "0.2.0-raw",
                "capabilities": ["rpc_stream_v1"],
                "node_cert": srv_cert,
            }
        });
        let w_bytes = serde_json::to_vec(&welcome).expect("serialize welcome");
        let mut w_hdr = [0u8; 5];
        w_hdr[0] = 1;
        w_hdr[1..5].copy_from_slice(&(w_bytes.len() as u32).to_be_bytes());
        send.write_all(&w_hdr).await.expect("write welcome hdr");
        send.write_all(&w_bytes).await.expect("write welcome body");
    }

    let server_task = tokio::spawn(async move {
        // Connection 1: healthy sibling Stream 1.
        let conn1 = raw_server
            .accept()
            .await
            .expect("accept conn1")
            .await
            .expect("handshake conn1");
        let conn1_id = conn1.stable_id();
        let (mut srv_s1, mut srv_r1) = conn1.accept_bi().await.expect("accept sibling rpc stream");
        read_rpc_hello(&mut srv_r1).await;
        write_rpc_welcome(&mut srv_s1, &srv_cert_for_task).await;

        assert_eq!(read_tokio_io(&mut srv_r1, 6).await, b"ping-1");
        write_tokio_io(&mut srv_s1, b"pong-1").await;

        // Stream 2 on conn1: stall welcome so client hits pooled_liveness_timeout (300ms).
        let (_s_stall, mut r_stall) = conn1.accept_bi().await.expect("accept stalled rpc stream");
        read_rpc_hello(&mut r_stall).await;

        // Client MUST detach conn1 WITHOUT closing it and redial conn2.
        let conn2 = tokio::time::timeout(Duration::from_secs(5), async {
            raw_server
                .accept()
                .await
                .expect("accept conn2")
                .await
                .expect("handshake conn2")
        })
        .await
        .expect("client must redial conn2 after pooled rpc liveness timeout");
        assert_ne!(conn2.stable_id(), conn1_id, "redial must use a fresh conn");
        let (mut srv_s2, mut srv_r2) = conn2.accept_bi().await.expect("accept conn2 rpc stream");
        read_rpc_hello(&mut srv_r2).await;
        write_rpc_welcome(&mut srv_s2, &srv_cert_for_task).await;

        // CRITICAL: conn1 MUST remain open and healthy sibling stream MUST keep serving I/O!
        assert!(
            conn1.close_reason().is_none(),
            "pooled rpc liveness eviction MUST NOT force-close shared conn1 with healthy sibling stream"
        );
        assert_eq!(read_tokio_io(&mut srv_r1, 11).await, b"still-alive");
        write_tokio_io(&mut srv_s1, b"alive-ok").await;

        assert_eq!(read_tokio_io(&mut srv_r2, 7).await, b"v2-ping");
        write_tokio_io(&mut srv_s2, b"v2-pong").await;

        // Live revocation MUST immediately close BOTH detached conn1 AND pooled conn2
        // with ERR_UNAUTHORIZED (code 1), NOT ERR_SHUTDOWN (code 0)!
        let (c1_res, c2_res) = tokio::join!(
            tokio::time::timeout(Duration::from_secs(3), conn1.closed()),
            tokio::time::timeout(Duration::from_secs(3), conn2.closed()),
        );
        let c1_err = c1_res.expect("revocation must immediately close detached conn1");
        let c2_err = c2_res.expect("revocation must immediately close pooled conn2");
        assert!(
            matches!(
                c1_err,
                iroh::endpoint::ConnectionError::ApplicationClosed(iroh::endpoint::ApplicationClose {
                    error_code,
                    ..
                }) if error_code == iroh::endpoint::VarInt::from_u32(1)
            ),
            "detached conn1 must close with ERR_UNAUTHORIZED (1), got: {c1_err:?}"
        );
        assert!(
            matches!(
                c2_err,
                iroh::endpoint::ConnectionError::ApplicationClosed(iroh::endpoint::ApplicationClose {
                    error_code,
                    ..
                }) if error_code == iroh::endpoint::VarInt::from_u32(1)
            ),
            "pooled conn2 must close with ERR_UNAUTHORIZED (1), got: {c2_err:?}"
        );

        raw_server.close().await;
    });

    let client = IrohBusTransport::bind(
        IrohBusConfig::local_only(KeySource::InMemory(client_key))
            .with_multi_scope_authorizer(multi)
            .with_node_cert(client_cert)
            .with_clock(clock)
            .with_handshake_timeout(Duration::from_secs(10))
            .with_pooled_liveness_timeout(Duration::from_millis(300)),
    )
    .await
    .expect("bind client");
    client
        .register_peer_addr(raw_server_addr)
        .expect("register raw server addr");

    // 1. Open healthy sibling RPC stream on conn1 and verify round-trip.
    let mut rpc_sibling = client
        .open_rpc_stream(&server_key.peer_id())
        .await
        .expect("open sibling rpc stream");
    write_tokio_io(&mut rpc_sibling.send, b"ping-1").await;
    assert_eq!(read_tokio_io(&mut rpc_sibling.recv, 6).await, b"pong-1");
    assert_eq!(client.active_connection_count(), 1);

    // 2. Open second RPC stream -> hits 300ms pooled liveness timeout on conn1, detaches conn1
    //    without force-closing it, redials conn2, and succeeds!
    let mut rpc_v2 = client
        .open_rpc_stream(&server_key.peer_id())
        .await
        .expect("redialed rpc stream must succeed after pooled liveness timeout");

    // 3. Healthy sibling RPC stream on detached conn1 MUST STILL work uninterrupted!
    write_tokio_io(&mut rpc_sibling.send, b"still-alive").await;
    assert_eq!(read_tokio_io(&mut rpc_sibling.recv, 8).await, b"alive-ok");

    // New stream on pooled conn2 ALSO works cleanly.
    write_tokio_io(&mut rpc_v2.send, b"v2-ping").await;
    assert_eq!(read_tokio_io(&mut rpc_v2.recv, 7).await, b"v2-pong");

    // Both detached conn1 and pooled conn2 are tracked in ActiveConnRegistry.
    assert_eq!(client.active_connection_count(), 2);

    // 4. Live revocation MUST immediately close BOTH detached conn1 and pooled conn2!
    client
        .revoke_mesh_peer(server_key.peer_id())
        .expect("revoke server peer");

    let mut buf1 = [0u8; 4];
    let mut buf2 = [0u8; 4];
    assert!(
        tokio::time::timeout(Duration::from_secs(2), rpc_sibling.recv.read(&mut buf1))
            .await
            .expect("detached sibling recv must fail promptly on revoke")
            .is_err(),
        "detached sibling rpc stream must terminate on live revocation"
    );
    assert!(
        tokio::time::timeout(Duration::from_secs(2), rpc_v2.recv.read(&mut buf2))
            .await
            .expect("pooled v2 recv must fail promptly on revoke")
            .is_err(),
        "pooled v2 rpc stream must terminate on live revocation"
    );
    assert_eq!(client.active_connection_count(), 0);

    server_task.await.expect("server task completed cleanly");
    client.shutdown().await.unwrap();
}

#[tokio::test]
async fn remove_peer_addr_closes_detached_draining_and_pooled_outbound_connections() {
    let now_ms = 1_750_000_000_000u64;
    let clock = Arc::new(FixedClock::new(now_ms));

    let mesh_ca = Ed25519KeyPair::generate();
    let server_key = Ed25519KeyPair::generate();
    let client_key = Ed25519KeyPair::generate();

    let server_cert = make_root_node_cert(
        &mesh_ca,
        "cert-rm-peer-srv",
        server_key.peer_id(),
        "srv",
        NodeTrustTier::OwnerDevice,
        false,
        vec![],
        (now_ms - 1_000, now_ms + 3_600_000),
    );
    let client_cert = make_root_node_cert(
        &mesh_ca,
        "cert-rm-peer-cli",
        client_key.peer_id(),
        "cli",
        NodeTrustTier::OwnerDevice,
        false,
        vec![],
        (now_ms - 1_000, now_ms + 3_600_000),
    );

    let mut multi = MultiScopeAuthorizer::default();
    multi.set_mesh_authorizer(Some(MeshNodeAuthorizer::new(mesh_ca.public_key_hex())));

    let raw_server = Endpoint::builder(presets::Minimal)
        .secret_key(server_key.to_iroh_secret_key())
        .alpns(vec![EPSILON_RPC_ALPN.to_vec()])
        .clear_ip_transports()
        .bind_addr((Ipv4Addr::LOCALHOST, 0))
        .expect("bind raw rpc server")
        .relay_mode(RelayMode::Disabled)
        .portmapper_config(PortmapperConfig::Disabled)
        .net_report_config(NetReportConfig::minimal())
        .bind()
        .await
        .expect("raw rpc server bind");
    let raw_server_addr = raw_server.addr();
    let srv_cert_for_task = server_cert.clone();

    async fn read_rpc_hello(recv: &mut iroh::endpoint::RecvStream) {
        let mut hdr = [0u8; 5];
        recv.read_exact(&mut hdr).await.expect("read rpc hello hdr");
        let len = u32::from_be_bytes([hdr[1], hdr[2], hdr[3], hdr[4]]) as usize;
        let mut body = vec![0u8; len];
        recv.read_exact(&mut body)
            .await
            .expect("read rpc hello body");
    }

    async fn write_rpc_welcome(send: &mut iroh::endpoint::SendStream, srv_cert: &SignedNodeCert) {
        let welcome = serde_json::json!({
            "Accepted": {
                "wire_version": 1,
                "protocol_min": 1,
                "protocol_max": 2,
                "negotiated_protocol": 2,
                "daemon_version": "0.2.0-raw",
                "capabilities": ["rpc_stream_v1"],
                "node_cert": srv_cert,
            }
        });
        let w_bytes = serde_json::to_vec(&welcome).expect("serialize welcome");
        let mut w_hdr = [0u8; 5];
        w_hdr[0] = 1;
        w_hdr[1..5].copy_from_slice(&(w_bytes.len() as u32).to_be_bytes());
        send.write_all(&w_hdr).await.expect("write welcome hdr");
        send.write_all(&w_bytes).await.expect("write welcome body");
    }

    let server_task = tokio::spawn(async move {
        let conn1 = raw_server
            .accept()
            .await
            .expect("accept conn1")
            .await
            .expect("handshake conn1");
        let (mut srv_s1, mut srv_r1) = conn1.accept_bi().await.expect("accept sibling");
        read_rpc_hello(&mut srv_r1).await;
        write_rpc_welcome(&mut srv_s1, &srv_cert_for_task).await;

        // Stall stream 2 on conn1 so client detaches conn1 and dials conn2.
        let (_s_stall, mut r_stall) = conn1.accept_bi().await.expect("accept stalled stream");
        read_rpc_hello(&mut r_stall).await;

        let conn2 = tokio::time::timeout(Duration::from_secs(5), async {
            raw_server
                .accept()
                .await
                .expect("accept conn2")
                .await
                .expect("handshake conn2")
        })
        .await
        .expect("client must redial conn2");
        let (mut srv_s2, mut srv_r2) = conn2.accept_bi().await.expect("accept conn2 stream");
        read_rpc_hello(&mut srv_r2).await;
        write_rpc_welcome(&mut srv_s2, &srv_cert_for_task).await;

        // remove_peer_addr MUST immediately close BOTH detached conn1 and pooled conn2 with ERR_SHUTDOWN (0).
        let (c1_res, c2_res) = tokio::join!(
            tokio::time::timeout(Duration::from_secs(3), conn1.closed()),
            tokio::time::timeout(Duration::from_secs(3), conn2.closed()),
        );
        let c1_err = c1_res.expect("remove_peer_addr must close detached conn1");
        let c2_err = c2_res.expect("remove_peer_addr must close pooled conn2");
        assert!(
            matches!(
                c1_err,
                iroh::endpoint::ConnectionError::ApplicationClosed(iroh::endpoint::ApplicationClose {
                    error_code,
                    ..
                }) if error_code == iroh::endpoint::VarInt::from_u32(0)
            ),
            "detached conn1 must close with ERR_SHUTDOWN (0), got: {c1_err:?}"
        );
        assert!(
            matches!(
                c2_err,
                iroh::endpoint::ConnectionError::ApplicationClosed(iroh::endpoint::ApplicationClose {
                    error_code,
                    ..
                }) if error_code == iroh::endpoint::VarInt::from_u32(0)
            ),
            "pooled conn2 must close with ERR_SHUTDOWN (0), got: {c2_err:?}"
        );

        raw_server.close().await;
    });

    let client = IrohBusTransport::bind(
        IrohBusConfig::local_only(KeySource::InMemory(client_key))
            .with_multi_scope_authorizer(multi)
            .with_node_cert(client_cert)
            .with_clock(clock)
            .with_handshake_timeout(Duration::from_secs(10))
            .with_pooled_liveness_timeout(Duration::from_millis(300)),
    )
    .await
    .expect("bind client");
    client
        .register_peer_addr(raw_server_addr)
        .expect("register raw server addr");

    let mut rpc_sibling = client
        .open_rpc_stream(&server_key.peer_id())
        .await
        .expect("open sibling rpc stream");
    let mut rpc_v2 = client
        .open_rpc_stream(&server_key.peer_id())
        .await
        .expect("redialed rpc stream must succeed");
    assert_eq!(client.active_connection_count(), 2);

    // Removing the peer address MUST close BOTH the detached draining conn1 AND pooled conn2!
    client.remove_peer_addr(&server_key.peer_id());

    let mut buf1 = [0u8; 4];
    let mut buf2 = [0u8; 4];
    assert!(
        tokio::time::timeout(Duration::from_secs(2), rpc_sibling.recv.read(&mut buf1))
            .await
            .expect("detached sibling recv must fail promptly on remove_peer_addr")
            .is_err(),
        "detached sibling rpc stream must close on remove_peer_addr"
    );
    assert!(
        tokio::time::timeout(Duration::from_secs(2), rpc_v2.recv.read(&mut buf2))
            .await
            .expect("pooled v2 recv must fail promptly on remove_peer_addr")
            .is_err(),
        "pooled v2 rpc stream must close on remove_peer_addr"
    );
    assert_eq!(client.active_connection_count(), 0);

    server_task.await.expect("server task completed cleanly");
    client.shutdown().await.unwrap();
}
