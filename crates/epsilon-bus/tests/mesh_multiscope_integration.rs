//! Offline loopback `IrohBusTransport` integration tests for Wave 5a:
//! - Single daemon `Endpoint` multiplexing `StreamScope::MeshControl` and two distinct
//!   `StreamScope::Swarm { swarm_id, project }` scopes over ONE `bus.key` (`[D66]`).
//! - Live cascading revocation immediately rejecting a previously-valid `EphemeralVm` after its
//!   enrolling `DevServer` is revoked (`[D67]`, `PR-08`, ADR 0019).

use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use epsilon_bus::{Ed25519KeyPair, Ed25519Verifier, IrohBusConfig, IrohBusTransport, KeySource};
use epsilon_core::{
    BusTransport, Clock, JoinCertAuthorizer, MeshNodeAuthorizer, MultiScopeAuthorizer,
    issue_delegated_ephemeral_cert, issue_join_cert, issue_root_node_cert,
};
use epsilon_proto::{
    ALPN_DISPATCH, ALPN_FILE_TRANSFER, ALPN_MESH_CTRL, ALPN_SWARM_SYNC, JoinCertClaims,
    NodeCertClaims, NodeTrustTier, PeerRole, ProjectSlug, StreamScope, SwarmId,
};

#[derive(Debug)]
struct FixedClock {
    now_ms: AtomicU64,
}

impl FixedClock {
    fn new(ms: u64) -> Self {
        Self {
            now_ms: AtomicU64::new(ms),
        }
    }
}

impl Clock for FixedClock {
    fn now_ms(&self) -> u64 {
        self.now_ms.load(Ordering::SeqCst)
    }
}

#[tokio::test]
async fn single_endpoint_multiplexes_mesh_control_and_two_swarms_over_one_bus_key() {
    let clock = Arc::new(FixedClock::new(10_000));
    let mesh_ca = Ed25519KeyPair::generate();
    let swarm_a_ca = Ed25519KeyPair::generate();
    let swarm_b_ca = Ed25519KeyPair::generate();

    let node_a_key = Ed25519KeyPair::generate();
    let node_b_key = Ed25519KeyPair::generate();

    let sw_a = SwarmId::from("swarm-alpha");
    let sw_b = SwarmId::from("swarm-beta");
    let proj_a = ProjectSlug::from("alpha");
    let proj_b = ProjectSlug::from("beta");

    // Issue mesh node certs under Mesh Root CA.
    let node_a_cert = issue_root_node_cert(
        NodeCertClaims {
            cert_id: "mcert-a".to_owned(),
            peer_id: node_a_key.peer_id(),
            label: "laptop".to_owned(),
            trust_tier: NodeTrustTier::OwnerDevice,
            can_enroll_ephemeral: false,
            allowed_projects: vec![],
            issued_at_ms: 5_000,
            expires_at_ms: 60_000,
            delegation_depth: 0,
            issuer_cert_id: None,
        },
        &mesh_ca,
    )
    .expect("node a cert");
    let node_b_cert = issue_root_node_cert(
        NodeCertClaims {
            cert_id: "mcert-b".to_owned(),
            peer_id: node_b_key.peer_id(),
            label: "dev-server".to_owned(),
            trust_tier: NodeTrustTier::DevServer,
            can_enroll_ephemeral: false,
            allowed_projects: vec![],
            issued_at_ms: 5_000,
            expires_at_ms: 60_000,
            delegation_depth: 0,
            issuer_cert_id: None,
        },
        &mesh_ca,
    )
    .expect("node b cert");

    // Issue per-swarm join certs under independent Swarm CAs for BOTH nodes.
    let join_a_node_a = issue_join_cert(
        JoinCertClaims {
            cert_id: "ja-node-a".to_owned(),
            swarm_id: sw_a.clone(),
            project: Some(proj_a.clone()),
            peer_id: node_a_key.peer_id(),
            role: PeerRole::Owner,
            issued_at_ms: 5_000,
            expires_at_ms: 60_000,
        },
        &swarm_a_ca,
    )
    .expect("join_a_node_a");
    let join_a_node_b = issue_join_cert(
        JoinCertClaims {
            cert_id: "ja-node-b".to_owned(),
            swarm_id: sw_a.clone(),
            project: Some(proj_a.clone()),
            peer_id: node_b_key.peer_id(),
            role: PeerRole::Worker,
            issued_at_ms: 5_000,
            expires_at_ms: 60_000,
        },
        &swarm_a_ca,
    )
    .expect("join_a_node_b");
    let join_b_node_a = issue_join_cert(
        JoinCertClaims {
            cert_id: "jb-node-a".to_owned(),
            swarm_id: sw_b.clone(),
            project: Some(proj_b.clone()),
            peer_id: node_a_key.peer_id(),
            role: PeerRole::Coordinator,
            issued_at_ms: 5_000,
            expires_at_ms: 60_000,
        },
        &swarm_b_ca,
    )
    .expect("join_b_node_a");
    let join_b_node_b = issue_join_cert(
        JoinCertClaims {
            cert_id: "jb-node-b".to_owned(),
            swarm_id: sw_b.clone(),
            project: Some(proj_b.clone()),
            peer_id: node_b_key.peer_id(),
            role: PeerRole::Worker,
            issued_at_ms: 5_000,
            expires_at_ms: 60_000,
        },
        &swarm_b_ca,
    )
    .expect("join_b_node_b");

    let build_multi_authz = || {
        MultiScopeAuthorizer::new()
            .with_mesh_authorizer(MeshNodeAuthorizer::new(mesh_ca.public_key_hex()))
            .with_swarm_authorizer(JoinCertAuthorizer::new(
                swarm_a_ca.public_key_hex(),
                sw_a.clone(),
                Some(proj_a.clone()),
            ))
            .with_swarm_authorizer(JoinCertAuthorizer::new(
                swarm_b_ca.public_key_hex(),
                sw_b.clone(),
                Some(proj_b.clone()),
            ))
    };

    let transport_a = IrohBusTransport::bind(
        IrohBusConfig::local_only(KeySource::InMemory(node_a_key.clone()))
            .with_clock(clock.clone())
            .with_multi_scope_authorizer(build_multi_authz())
            .with_node_cert(node_a_cert)
            .with_swarm_cert(sw_a.clone(), join_a_node_a)
            .with_swarm_cert(sw_b.clone(), join_b_node_a),
    )
    .await
    .expect("bind transport a");

    let transport_b = IrohBusTransport::bind(
        IrohBusConfig::local_only(KeySource::InMemory(node_b_key.clone()))
            .with_clock(clock.clone())
            .with_multi_scope_authorizer(build_multi_authz())
            .with_node_cert(node_b_cert)
            .with_swarm_cert(sw_a.clone(), join_a_node_b)
            .with_swarm_cert(sw_b.clone(), join_b_node_b),
    )
    .await
    .expect("bind transport b");

    transport_a
        .register_peer_addr(transport_b.local_endpoint_addr())
        .expect("reg b on a");
    transport_b
        .register_peer_addr(transport_a.local_endpoint_addr())
        .expect("reg a on b");

    let peer_b = transport_b.local_peer_id().clone();
    let peer_a = transport_a.local_peer_id().clone();

    // 1. MeshControl scope with ALPN_MESH_CTRL + ALPN_DISPATCH.
    transport_a
        .send_scoped_frame(
            &peer_b,
            ALPN_MESH_CTRL,
            StreamScope::MeshControl,
            b"ping-ctrl",
        )
        .await
        .expect("send mesh ctrl");
    let (from, alpn, body) = transport_b.recv_frame().await.unwrap().unwrap();
    assert_eq!(from, peer_a);
    assert_eq!(alpn, ALPN_MESH_CTRL);
    assert_eq!(body, b"ping-ctrl");

    transport_b
        .send_scoped_frame(
            &peer_a,
            ALPN_DISPATCH,
            StreamScope::MeshControl,
            b"dispatch-1",
        )
        .await
        .expect("send dispatch");
    let (from, alpn, body) = transport_a.recv_frame().await.unwrap().unwrap();
    assert_eq!(from, peer_b);
    assert_eq!(alpn, ALPN_DISPATCH);
    assert_eq!(body, b"dispatch-1");

    // 2. Swarm A scope with ALPN_SWARM_SYNC over the EXACT SAME Endpoint + bus.key!
    transport_a
        .send_scoped_frame(
            &peer_b,
            ALPN_SWARM_SYNC,
            StreamScope::Swarm {
                swarm_id: sw_a.clone(),
                project: Some(proj_a.clone()),
            },
            b"sync-alpha",
        )
        .await
        .expect("send swarm alpha");
    let (from, alpn, body) = transport_b.recv_frame().await.unwrap().unwrap();
    assert_eq!(from, peer_a);
    assert_eq!(alpn, ALPN_SWARM_SYNC);
    assert_eq!(body, b"sync-alpha");

    // 3. Swarm B scope with ALPN_FILE_TRANSFER over the EXACT SAME Endpoint + bus.key!
    transport_a
        .send_scoped_frame(
            &peer_b,
            ALPN_FILE_TRANSFER,
            StreamScope::Swarm {
                swarm_id: sw_b.clone(),
                project: Some(proj_b.clone()),
            },
            b"chunk-beta",
        )
        .await
        .expect("send swarm beta");
    let (from, alpn, body) = transport_b.recv_frame().await.unwrap().unwrap();
    assert_eq!(from, peer_a);
    assert_eq!(alpn, ALPN_FILE_TRANSFER);
    assert_eq!(body, b"chunk-beta");

    // 4. Cross-scope privilege escalation fails closed!
    assert!(
        transport_a
            .send_scoped_frame(
                &peer_b,
                ALPN_MESH_CTRL,
                StreamScope::Swarm {
                    swarm_id: sw_a.clone(),
                    project: Some(proj_a.clone()),
                },
                b"escalate",
            )
            .await
            .is_err()
    );
    assert!(
        transport_a
            .send_scoped_frame(
                &peer_b,
                ALPN_SWARM_SYNC,
                StreamScope::MeshControl,
                b"wrong-scope",
            )
            .await
            .is_err()
    );
    // Project mismatch on swarm scope fails closed!
    assert!(
        transport_a
            .send_scoped_frame(
                &peer_b,
                ALPN_SWARM_SYNC,
                StreamScope::Swarm {
                    swarm_id: sw_a.clone(),
                    project: Some(proj_b.clone()),
                },
                b"wrong-project",
            )
            .await
            .is_err()
    );

    transport_a.shutdown().await.expect("shutdown a");
    transport_b.shutdown().await.expect("shutdown b");
}

#[tokio::test]
async fn live_cascading_revocation_rejects_delegated_ephemeral_vm_immediately() {
    let clock = Arc::new(FixedClock::new(20_000));
    let mesh_ca = Ed25519KeyPair::generate();
    let laptop_key = Ed25519KeyPair::generate();
    let dev_key = Ed25519KeyPair::generate();
    let vm_key = Ed25519KeyPair::generate();

    let laptop_cert = issue_root_node_cert(
        NodeCertClaims {
            cert_id: "mcert-laptop".to_owned(),
            peer_id: laptop_key.peer_id(),
            label: "laptop".to_owned(),
            trust_tier: NodeTrustTier::OwnerDevice,
            can_enroll_ephemeral: false,
            allowed_projects: vec![],
            issued_at_ms: 10_000,
            expires_at_ms: 100_000,
            delegation_depth: 0,
            issuer_cert_id: None,
        },
        &mesh_ca,
    )
    .expect("laptop cert");

    let dev_cert = issue_root_node_cert(
        NodeCertClaims {
            cert_id: "mcert-dev".to_owned(),
            peer_id: dev_key.peer_id(),
            label: "dev-server".to_owned(),
            trust_tier: NodeTrustTier::DevServer,
            can_enroll_ephemeral: true,
            allowed_projects: vec![ProjectSlug::from("epsilon")],
            issued_at_ms: 10_000,
            expires_at_ms: 100_000,
            delegation_depth: 0,
            issuer_cert_id: None,
        },
        &mesh_ca,
    )
    .expect("dev cert");

    // DevServer enrolls EphemeralVm offline without laptop involvement.
    let vm_cert = issue_delegated_ephemeral_cert(
        NodeCertClaims {
            cert_id: "mcert-vm".to_owned(),
            peer_id: vm_key.peer_id(),
            label: "ephemeral-vm".to_owned(),
            trust_tier: NodeTrustTier::EphemeralVm,
            can_enroll_ephemeral: false,
            allowed_projects: vec![ProjectSlug::from("epsilon")],
            issued_at_ms: 15_000,
            expires_at_ms: 60_000,
            delegation_depth: 1,
            issuer_cert_id: Some("mcert-dev".to_owned()),
        },
        &dev_cert,
        &dev_key,
        &mesh_ca.public_key_hex(),
        20_000,
        &Ed25519Verifier,
    )
    .expect("vm delegated cert");

    let mk_authz = || {
        MultiScopeAuthorizer::new()
            .with_mesh_authorizer(MeshNodeAuthorizer::new(mesh_ca.public_key_hex()))
    };

    let laptop = IrohBusTransport::bind(
        IrohBusConfig::local_only(KeySource::InMemory(laptop_key.clone()))
            .with_clock(clock.clone())
            .with_multi_scope_authorizer(mk_authz())
            .with_node_cert(laptop_cert),
    )
    .await
    .expect("bind laptop");

    let dev = IrohBusTransport::bind(
        IrohBusConfig::local_only(KeySource::InMemory(dev_key.clone()))
            .with_clock(clock.clone())
            .with_multi_scope_authorizer(mk_authz())
            .with_node_cert(dev_cert),
    )
    .await
    .expect("bind dev");

    let vm = IrohBusTransport::bind(
        IrohBusConfig::local_only(KeySource::InMemory(vm_key.clone()))
            .with_clock(clock.clone())
            .with_multi_scope_authorizer(mk_authz())
            .with_node_cert(vm_cert),
    )
    .await
    .expect("bind vm");

    dev.register_peer_addr(laptop.local_endpoint_addr())
        .expect("reg laptop on dev");
    vm.register_peer_addr(laptop.local_endpoint_addr())
        .expect("reg laptop on vm");

    let laptop_id = laptop.local_peer_id().clone();

    // Before revocation: BOTH dev-server and delegated ephemeral-vm succeed!
    dev.send_scoped_frame(
        &laptop_id,
        ALPN_MESH_CTRL,
        StreamScope::MeshControl,
        b"hello-dev",
    )
    .await
    .expect("dev -> laptop before revoke");
    let (from, _, body) = laptop.recv_frame().await.unwrap().unwrap();
    assert_eq!(from, dev_key.peer_id());
    assert_eq!(body, b"hello-dev");

    vm.send_scoped_frame(
        &laptop_id,
        ALPN_MESH_CTRL,
        StreamScope::MeshControl,
        b"hello-vm",
    )
    .await
    .expect("vm -> laptop before revoke");
    let (from, _, body) = laptop.recv_frame().await.unwrap().unwrap();
    assert_eq!(from, vm_key.peer_id());
    assert_eq!(body, b"hello-vm");

    // Live cascading revocation of dev-server on laptop!
    laptop
        .revoke_mesh_peer(dev_key.peer_id())
        .expect("revoke dev-server");

    // Immediately after revocation: BOTH dev-server AND ephemeral-vm are rejected fail-closed!
    assert!(
        vm.send_scoped_frame(
            &laptop_id,
            ALPN_MESH_CTRL,
            StreamScope::MeshControl,
            b"after-revoke-vm"
        )
        .await
        .is_err(),
        "ephemeral-vm must fail closed immediately after its enrolling dev-server is revoked"
    );
    assert!(
        dev.send_scoped_frame(
            &laptop_id,
            ALPN_MESH_CTRL,
            StreamScope::MeshControl,
            b"after-revoke-dev"
        )
        .await
        .is_err(),
        "revoked dev-server must fail closed immediately"
    );

    vm.shutdown().await.expect("shutdown vm");
    dev.shutdown().await.expect("shutdown dev");
    laptop.shutdown().await.expect("shutdown laptop");
}
