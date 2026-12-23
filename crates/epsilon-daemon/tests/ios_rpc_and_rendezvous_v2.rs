//! Hermetic loopback integration tests for Wave 2A (ADR 0024):
//! 1. Live `/epsilon/rpc/1` `OwnerDevice` full streaming test (`user_agent.status`,
//!    `session.create`, `events.subscribe` Global & Session, `board.post`, `swarm.create`,
//!    live `ServerFrame::Event` delivery, and unconditional `LocalOnly` denial).
//! 2. Fail-Closed 6-Tier Authz (`EphemeralVm`, `DevServer` default `Ask` + `UserAgent` isolation),
//!    live revocation kill-switch mid-stream, and mid-stream cert expiry termination.
//! 3. Thin `/v2` Rendezvous Service E2E (`ContactCard` publish/resolve + zero plaintext in
//!    `RendezvousServer::inspect_raw_storage_bytes()`, proactive `ApprovalPending` wakeup,
//!    `OfflineNote` store-and-forward draining with per-note fail-closed isolation, `DevServer`
//!    `PendingIntent` rejection, `CardKind::Approval` guard, and crash-safe at-most-once idempotency).

use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use async_trait::async_trait;
use epsilon_bus::{
    ChaCha20Poly1305Cipher, Ed25519KeyPair, Ed25519KeyPairExt, Ed25519Verifier, IrohBusConfig,
    IrohBusTransport, KeySource, MeshNodeAuthorizer, MeshRendezvousKey, MultiScopeAuthorizer,
    OutboundRpcStream, RelayConfig, RendezvousClient, RendezvousServer, derive_note_mailbox_id,
    open_and_verify_offline_note, seal_offline_note, sign_offline_note,
};
use epsilon_core::{
    BusTransport, Clock, CoreResult, ModelClient, ModelEventStream, ModelRequest, ModelStreamEvent,
    issue_delegated_ephemeral_cert, issue_root_node_cert, sign_mobile_approval_decision,
};
use epsilon_daemon::{DaemonConfig, DaemonState, SystemClock, redact_rendezvous_url_origin};
use epsilon_proto::{
    ALPN_DISPATCH, ApprovalDecisionKind, ApprovalRecord, DaemonEvent, DispatchWireFrame,
    EventScope, MeshErrorKind, NodeCertClaims, NodeTrustTier, OfflineNote, OfflineNotePayload,
    PeerId, PendingIntentKind, PendingIntentNote, ProjectSlug, RENDEZVOUS_V2_VERSION, RpcId,
    RpcOutcome, RpcRequest, RpcResponse, SealedOfflineNote, ServerFrame, SessionId,
    SignedMobileApprovalDecision, SignedNodeCert, SwarmId, SyncWakeupReason, TokenUsage,
};
use futures::stream;
use serde_json::{Value, json};
use tempfile::TempDir;
use tokio::io::{AsyncBufReadExt, AsyncRead, AsyncWrite, AsyncWriteExt, BufReader};

fn encode_hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

struct StubModelClient {
    reply: String,
    turn_count: Arc<AtomicU64>,
    recorded_contents: Arc<std::sync::Mutex<Vec<String>>>,
}

#[async_trait]
impl ModelClient for StubModelClient {
    async fn stream_turn(&self, req: ModelRequest) -> CoreResult<ModelEventStream> {
        self.turn_count.fetch_add(1, Ordering::SeqCst);
        if let Ok(serialized) = serde_json::to_string(&req.contents) {
            self.recorded_contents
                .lock()
                .unwrap_or_else(|p| p.into_inner())
                .push(serialized);
        }
        let events = vec![
            Ok(ModelStreamEvent::TextDelta {
                text: self.reply.clone(),
                thought_signature: None,
            }),
            Ok(ModelStreamEvent::Done {
                usage: Some(TokenUsage {
                    prompt_tokens: 12,
                    cached_tokens: 0,
                    thought_tokens: 0,
                    output_tokens: 6,
                    total_tokens: 18,
                }),
                finish_reason: Some("STOP".to_owned()),
            }),
        ];
        Ok(Box::pin(stream::iter(events)))
    }
}

struct TestDaemon {
    _tmp: TempDir,
    home_dir: PathBuf,
    repo_dir: PathBuf,
    state: Arc<DaemonState>,
    turn_count: Arc<AtomicU64>,
    recorded_contents: Arc<std::sync::Mutex<Vec<String>>>,
}

impl TestDaemon {
    async fn start(clock: Arc<dyn Clock>, reply: &str) -> Self {
        let tmp = TempDir::new().expect("tempdir");
        let home_dir = tmp.path().join("home");
        let repo_dir = tmp.path().join("repo");
        std::fs::create_dir_all(&repo_dir).expect("create repo dir");

        for args in [
            vec!["init", "-q"],
            vec!["config", "user.email", "test@epsilon.local"],
            vec!["config", "user.name", "Epsilon Test"],
        ] {
            let status = std::process::Command::new("git")
                .args(&args)
                .current_dir(&repo_dir)
                .status()
                .expect("git setup");
            assert!(status.success(), "git {args:?} failed");
        }
        std::fs::write(repo_dir.join("README.md"), "# epsilon ios rpc\n").expect("write readme");
        for args in [
            vec!["add", "README.md"],
            vec!["commit", "-q", "-m", "initial commit"],
        ] {
            let status = std::process::Command::new("git")
                .args(&args)
                .current_dir(&repo_dir)
                .status()
                .expect("git commit");
            assert!(status.success(), "git {args:?} failed");
        }

        let turn_count = Arc::new(AtomicU64::new(0));
        let recorded_contents = Arc::new(std::sync::Mutex::new(Vec::new()));
        let model: Arc<dyn ModelClient> = Arc::new(StubModelClient {
            reply: reply.to_owned(),
            turn_count: Arc::clone(&turn_count),
            recorded_contents: Arc::clone(&recorded_contents),
        });
        let cfg = DaemonConfig::for_home_dir(&home_dir)
            .with_clock(clock)
            .with_model(model)
            .with_iroh_relay_config(RelayConfig::DisabledLocalOnly)
            .with_enable_iroh_inbound_supervisor(true);

        let (state, _exit_rx) = DaemonState::initialize(cfg)
            .await
            .expect("initialize daemon state");

        Self {
            _tmp: tmp,
            home_dir,
            repo_dir,
            state,
            turn_count,
            recorded_contents,
        }
    }

    fn turns_containing(&self, needle: &str) -> usize {
        self.recorded_contents
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .iter()
            .filter(|c| c.contains(needle))
            .count()
    }

    async fn call_ok(&self, method: &str, params: Value) -> Value {
        let resp = self
            .state
            .handle_request(RpcRequest::new(RpcId::Number(1), method, params))
            .await;
        match resp.outcome {
            RpcOutcome::Ok(v) => v,
            RpcOutcome::Err(e) => panic!("local RPC '{method}' failed: {} ({})", e.message, e.code),
        }
    }

    fn load_ca_key(&self) -> Ed25519KeyPair {
        Ed25519KeyPair::load_or_generate(&self.home_dir.join("mesh").join("ca.key"))
            .expect("load mesh ca.key")
    }

    async fn shutdown(self) {
        self.state.shutdown().await;
    }
}

struct RemoteRpcClient<R, W> {
    reader: BufReader<R>,
    writer: W,
    next_id: u64,
    buffered_events: Vec<epsilon_proto::EventEnvelope>,
}

fn remote_rpc_client_from_stream(
    stream: OutboundRpcStream,
) -> RemoteRpcClient<impl AsyncRead + Unpin, impl AsyncWrite + Unpin> {
    RemoteRpcClient {
        reader: BufReader::new(stream.recv),
        writer: stream.send,
        next_id: 1,
        buffered_events: Vec::new(),
    }
}

impl<R: AsyncRead + Unpin, W: AsyncWrite + Unpin> RemoteRpcClient<R, W> {
    async fn send_request(&mut self, method: &str, params: Value) -> RpcId {
        let id = RpcId::Number(self.next_id);
        self.next_id += 1;
        let req = RpcRequest::new(id.clone(), method, params);
        let mut line = serde_json::to_string(&req).expect("serialize request");
        line.push('\n');
        self.writer
            .write_all(line.as_bytes())
            .await
            .expect("write request");
        self.writer.flush().await.expect("flush request");
        id
    }

    async fn next_frame(&mut self, timeout: Duration) -> Option<ServerFrame> {
        let mut line = String::new();
        let res = tokio::time::timeout(timeout, self.reader.read_line(&mut line)).await;
        match res {
            Ok(Ok(0)) => None,
            Ok(Ok(_)) => {
                let frame: ServerFrame =
                    serde_json::from_str(line.trim()).expect("parse ServerFrame");
                Some(frame)
            }
            Ok(Err(_)) => None,
            Err(_) => panic!("timed out waiting for ServerFrame"),
        }
    }

    async fn call(&mut self, method: &str, params: Value) -> RpcResponse {
        let expected_id = self.send_request(method, params).await;
        loop {
            let frame = self
                .next_frame(Duration::from_secs(5))
                .await
                .expect("stream closed before response");
            match frame {
                ServerFrame::Response(resp) if resp.id == expected_id => return resp,
                ServerFrame::Response(other) => {
                    panic!(
                        "unexpected response id {:?} (expected {:?})",
                        other.id, expected_id
                    );
                }
                ServerFrame::Event(env) => self.buffered_events.push(*env),
            }
        }
    }

    async fn call_ok(&mut self, method: &str, params: Value) -> Value {
        let resp = self.call(method, params).await;
        match resp.outcome {
            RpcOutcome::Ok(v) => v,
            RpcOutcome::Err(e) => {
                panic!(
                    "remote RPC '{method}' failed unexpectedly: {} ({})",
                    e.message, e.code
                )
            }
        }
    }

    async fn next_event(&mut self, timeout: Duration) -> Option<epsilon_proto::EventEnvelope> {
        if !self.buffered_events.is_empty() {
            return Some(self.buffered_events.remove(0));
        }
        match self.next_frame(timeout).await {
            None => None,
            Some(ServerFrame::Event(env)) => Some(*env),
            Some(ServerFrame::Response(resp)) => {
                panic!("unexpected response while waiting for event: {resp:?}");
            }
        }
    }
}

async fn bind_remote_peer_transport(
    key: Ed25519KeyPair,
    cert: SignedNodeCert,
    ca_pub_hex: &str,
    server_peer_id: &PeerId,
    server_addrs: &[String],
    clock: Arc<dyn Clock>,
) -> IrohBusTransport {
    let authz = MultiScopeAuthorizer::new()
        .with_mesh_authorizer(MeshNodeAuthorizer::new(ca_pub_hex.to_owned()));
    let cfg = IrohBusConfig::new(KeySource::InMemory(key), RelayConfig::DisabledLocalOnly)
        .with_clock(clock)
        .with_multi_scope_authorizer(authz)
        .with_node_cert(cert);
    let transport = IrohBusTransport::bind(cfg)
        .await
        .expect("bind remote peer iroh transport");
    transport
        .register_peer_endpoints(server_peer_id, server_addrs, None)
        .expect("register server peer endpoints");
    transport
}

// =============================================================================
// Test 1: Live `/epsilon/rpc/1` OwnerDevice full streaming & LocalOnly denial
// =============================================================================

#[tokio::test]
async fn live_rpc_stream_owner_device_streaming_and_local_only_denied() {
    let clock: Arc<dyn Clock> = Arc::new(SystemClock);
    let daemon = TestDaemon::start(Arc::clone(&clock), "hello from owner stream").await;

    // Initialize Personal Mesh on the daemon (`OwnerDevice` root CA) + register a project.
    let init_val = daemon
        .call_ok("mesh.init", json!({ "label": "home-mac" }))
        .await;
    let server_peer_id = PeerId::from(
        init_val["peer_id"]
            .as_str()
            .expect("server peer_id")
            .to_owned(),
    );
    let ca_pub_hex = init_val["mesh_ca_public_key_hex"]
        .as_str()
        .expect("mesh_ca_public_key_hex")
        .to_owned();
    let server_addrs: Vec<String> = daemon
        .state
        .iroh_transport()
        .await
        .expect("live iroh transport")
        .current_direct_addrs();
    assert!(!server_addrs.is_empty(), "server must have direct addrs");

    daemon
        .call_ok(
            "project.create",
            json!({
                "slug": "epsilon",
                "repo_path": daemon.repo_dir.to_string_lossy(),
            }),
        )
        .await;
    daemon
        .call_ok("user_agent.init", json!({ "server_id": "home-mac" }))
        .await;

    // Issue a real OwnerDevice cert for an iOS phone peer and enroll it.
    let ca_key = daemon.load_ca_key();
    let phone_key = Ed25519KeyPair::generate();
    let phone_peer_id = phone_key.peer_id();
    let now_ms = clock.now_ms();
    let phone_cert = issue_root_node_cert(
        NodeCertClaims {
            cert_id: "nc-iphone-1".to_owned(),
            peer_id: phone_peer_id.clone(),
            label: "iphone-16".to_owned(),
            trust_tier: NodeTrustTier::OwnerDevice,
            can_enroll_ephemeral: false,
            allowed_projects: Vec::new(),
            delegation_depth: 0,
            issuer_cert_id: None,
            issued_at_ms: now_ms.saturating_sub(1_000),
            expires_at_ms: now_ms + 300_000,
        },
        &ca_key,
    )
    .expect("issue phone cert");

    let phone_transport = bind_remote_peer_transport(
        phone_key,
        phone_cert,
        &ca_pub_hex,
        &server_peer_id,
        &server_addrs,
        Arc::clone(&clock),
    )
    .await;

    let stream = phone_transport
        .open_rpc_stream(&server_peer_id)
        .await
        .expect("dial /epsilon/rpc/1 stream");
    let mut rpc = remote_rpc_client_from_stream(stream);

    // 1. OwnerAdmin: `user_agent.status` succeeds over `/epsilon/rpc/1`.
    let ua_status = rpc.call_ok("user_agent.status", json!({})).await;
    assert_eq!(ua_status["initialized"], true);

    // 2. EventStream: subscribe to Global events in real time!
    let global_sub = rpc
        .call_ok("events.subscribe", json!({ "scope": EventScope::Global }))
        .await;
    assert_eq!(global_sub["subscribed"], true);

    // 3. ProjectMutate: `session.create`, `swarm.create`, and `board.post` over `/epsilon/rpc/1`.
    let sess_val = rpc
        .call_ok(
            "session.create",
            json!({
                "workspace_path": daemon.repo_dir.to_string_lossy(),
            }),
        )
        .await;
    let session_id = SessionId::from(
        sess_val["session_id"]
            .as_str()
            .expect("session_id")
            .to_owned(),
    );

    let sess_sub = rpc
        .call_ok(
            "events.subscribe",
            json!({ "scope": EventScope::Session(session_id.clone()) }),
        )
        .await;
    assert_eq!(sess_sub["subscribed"], true);

    let swarm_val = rpc
        .call_ok(
            "swarm.create",
            json!({
                "title": "ios-live-swarm",
                "base_repo_path": daemon.repo_dir.to_string_lossy(),
                "project": "epsilon",
            }),
        )
        .await;
    let swarm_id = SwarmId::from(
        swarm_val["roster"]["swarm_id"]
            .as_str()
            .expect("swarm_id")
            .to_owned(),
    );

    rpc.call_ok(
        "board.post",
        json!({
            "swarm_id": swarm_id,
            "from": "user",
            "body": "live from iOS over iroh QUIC!",
        }),
    )
    .await;

    // Receive live streamed `ServerFrame::Event` containing `DaemonEvent::BoardPosted`!
    let mut saw_board_event = false;
    for _ in 0..16 {
        let Some(env) = rpc.next_event(Duration::from_secs(3)).await else {
            break;
        };
        if let DaemonEvent::BoardPosted { message } = env.event
            && message.body == "live from iOS over iroh QUIC!"
        {
            saw_board_event = true;
            break;
        }
    }
    assert!(
        saw_board_event,
        "must receive live streamed BoardPosted ServerFrame::Event over /epsilon/rpc/1"
    );

    // 4. `mesh.gateway.snapshot` and `inbox.list` succeed for OwnerDevice (anti-loop params forced).
    let gw = rpc
        .call_ok("mesh.gateway.snapshot", json!({ "refresh_remote": true }))
        .await;
    assert!(gw.is_object());
    let inbox = rpc
        .call_ok("inbox.list", json!({ "include_remote": true }))
        .await;
    assert!(inbox.is_object());

    // 5. ALL LocalOnly RPCs are UNCONDITIONALLY DENIED even for OwnerDevice!
    for (method, params) in [
        ("policy.set", json!({ "default_dev_server": "auto" })),
        ("mesh.ca.export", json!({ "key_hex": "aa".repeat(32) })),
        (
            "mesh.rendezvous.configure",
            json!({ "url": "http://127.0.0.1:9999", "key_hex": "bb".repeat(32) }),
        ),
        ("mesh.tunnel.open", json!({ "node": "home-mac" })),
    ] {
        let resp = rpc.call(method, params).await;
        let err = resp
            .error()
            .unwrap_or_else(|| panic!("LocalOnly RPC '{method}' MUST be denied for OwnerDevice"));
        assert_eq!(
            err.code,
            MeshErrorKind::AuthDenied.rpc_error_code(),
            "LocalOnly '{method}' must return AuthDenied (-32045), got {err:?}"
        );
    }

    drop(rpc);
    phone_transport.shutdown().await.expect("shutdown phone");
    daemon.shutdown().await;
}

// =============================================================================
// Test 2: Fail-Closed 6-Tier Authz, Live Revocation Kill-Switch & Cert Expiry
// =============================================================================

#[tokio::test]
async fn remote_rpc_fail_closed_authz_live_revocation_and_mid_stream_expiry() {
    let clock: Arc<dyn Clock> = Arc::new(SystemClock);
    let daemon = TestDaemon::start(Arc::clone(&clock), "authz test").await;

    let init_val = daemon
        .call_ok("mesh.init", json!({ "label": "owner-host" }))
        .await;
    let server_peer_id = PeerId::from(init_val["peer_id"].as_str().unwrap().to_owned());
    let ca_pub_hex = init_val["mesh_ca_public_key_hex"]
        .as_str()
        .unwrap()
        .to_owned();
    let server_addrs = daemon
        .state
        .iroh_transport()
        .await
        .unwrap()
        .current_direct_addrs();

    daemon
        .call_ok(
            "project.create",
            json!({
                "slug": "alpha",
                "repo_path": daemon.repo_dir.to_string_lossy(),
            }),
        )
        .await;
    let ua_init = daemon
        .call_ok("user_agent.init", json!({ "server_id": "owner-host" }))
        .await;
    let ua_session_id = SessionId::from(
        ua_init["user_agent"]["session_id"]
            .as_str()
            .expect("ua session_id")
            .to_owned(),
    );
    let swarm_val = daemon
        .call_ok(
            "swarm.create",
            json!({
                "title": "alpha-swarm",
                "base_repo_path": daemon.repo_dir.to_string_lossy(),
                "project": "alpha",
            }),
        )
        .await;
    let swarm_id = SwarmId::from(swarm_val["roster"]["swarm_id"].as_str().unwrap().to_owned());

    let ca_key = daemon.load_ca_key();
    let now_ms = clock.now_ms();

    // --- A. DevServer tier checks ---
    let dev_key = Ed25519KeyPair::generate();
    let dev_cert = issue_root_node_cert(
        NodeCertClaims {
            cert_id: "nc-dev-1".to_owned(),
            peer_id: dev_key.peer_id(),
            label: "dev-box".to_owned(),
            trust_tier: NodeTrustTier::DevServer,
            can_enroll_ephemeral: true,
            allowed_projects: vec![ProjectSlug::from("alpha")],
            delegation_depth: 0,
            issuer_cert_id: None,
            issued_at_ms: now_ms.saturating_sub(1_000),
            expires_at_ms: now_ms + 300_000,
        },
        &ca_key,
    )
    .expect("issue dev cert");

    // --- B. EphemeralVm delegated cert checks ---
    let vm_key = Ed25519KeyPair::generate();
    let vm_cert = issue_delegated_ephemeral_cert(
        NodeCertClaims {
            cert_id: "nc-vm-1".to_owned(),
            peer_id: vm_key.peer_id(),
            label: "vm-worker".to_owned(),
            trust_tier: NodeTrustTier::EphemeralVm,
            can_enroll_ephemeral: false,
            allowed_projects: vec![ProjectSlug::from("alpha")],
            delegation_depth: 1,
            issuer_cert_id: Some("nc-dev-1".to_owned()),
            issued_at_ms: now_ms.saturating_sub(500),
            expires_at_ms: now_ms + 120_000,
        },
        &dev_cert,
        &dev_key,
        &ca_pub_hex,
        now_ms,
        &Ed25519Verifier,
    )
    .expect("issue vm cert");

    // Dial as EphemeralVm.
    let vm_transport = bind_remote_peer_transport(
        vm_key,
        vm_cert,
        &ca_pub_hex,
        &server_peer_id,
        &server_addrs,
        Arc::clone(&clock),
    )
    .await;
    let mut vm_rpc = remote_rpc_client_from_stream(
        vm_transport
            .open_rpc_stream(&server_peer_id)
            .await
            .expect("vm open stream"),
    );

    // EphemeralVm DENIED on ProjectMutate, OwnerAdmin, NodeRead, EventScope::Global!
    for (method, params) in [
        (
            "board.post",
            json!({ "swarm_id": swarm_id, "from": "vm", "body": "should fail" }),
        ),
        ("user_agent.status", json!({})),
        ("daemon.info", json!({})),
        ("session.list", json!({})),
        ("events.subscribe", json!({ "scope": EventScope::Global })),
        ("project.get", json!({ "slug": "other-project" })),
    ] {
        let resp = vm_rpc.call(method, params).await;
        let err = resp
            .error()
            .unwrap_or_else(|| panic!("EphemeralVm must be denied on '{method}'"));
        assert_eq!(err.code, MeshErrorKind::AuthDenied.rpc_error_code());
    }
    // EphemeralVm ALLOWED on in-scope ScopedRead!
    let vm_proj = vm_rpc
        .call_ok("project.get", json!({ "slug": "alpha" }))
        .await;
    assert_eq!(vm_proj["project"]["slug"], "alpha");
    let vm_sw = vm_rpc
        .call_ok("swarm.status", json!({ "swarm_id": swarm_id }))
        .await;
    assert_eq!(vm_sw["roster"]["swarm_id"], swarm_id.as_str());

    drop(vm_rpc);
    vm_transport.shutdown().await.expect("shutdown vm");

    // Dial as DevServer.
    let dev_transport = bind_remote_peer_transport(
        dev_key,
        dev_cert,
        &ca_pub_hex,
        &server_peer_id,
        &server_addrs,
        Arc::clone(&clock),
    )
    .await;
    let mut dev_rpc = remote_rpc_client_from_stream(
        dev_transport
            .open_rpc_stream(&server_peer_id)
            .await
            .expect("dev open stream"),
    );

    // DevServer DENIED on ProjectMutate under default `Ask` policy (`[D68]`)!
    let dev_mut = dev_rpc
        .call(
            "board.post",
            json!({ "swarm_id": swarm_id, "from": "dev", "body": "denied under Ask" }),
        )
        .await;
    assert_eq!(
        dev_mut.error().expect("DevServer denied under Ask").code,
        MeshErrorKind::PolicyDenied.rpc_error_code()
    );

    // DevServer DENIED on OwnerAdmin (`user_agent.status`, `user_agent.prompt`) and UserAgent session!
    let dev_ua = dev_rpc.call("user_agent.status", json!({})).await;
    assert_eq!(
        dev_ua.error().expect("DevServer denied on OwnerAdmin").code,
        MeshErrorKind::AuthDenied.rpc_error_code()
    );
    let dev_ua_sub = dev_rpc
        .call(
            "events.subscribe",
            json!({ "scope": EventScope::Session(ua_session_id.clone()) }),
        )
        .await;
    assert_eq!(
        dev_ua_sub
            .error()
            .expect("DevServer hard-denied on UserAgent session stream")
            .code,
        MeshErrorKind::AuthDenied.rpc_error_code()
    );

    // DevServer ALLOWED on NodeRead (`daemon.ping`).
    let ping = dev_rpc.call_ok("daemon.ping", json!({})).await;
    assert_eq!(ping["ok"], true);

    drop(dev_rpc);
    dev_transport.shutdown().await.expect("shutdown dev");

    // --- C. Live Revocation Kill-Switch mid-stream ---
    let rev_key = Ed25519KeyPair::generate();
    let rev_peer_id = rev_key.peer_id();
    let rev_cert = issue_root_node_cert(
        NodeCertClaims {
            cert_id: "nc-owner-revoke".to_owned(),
            peer_id: rev_peer_id.clone(),
            label: "ipad-revoke".to_owned(),
            trust_tier: NodeTrustTier::OwnerDevice,
            can_enroll_ephemeral: false,
            allowed_projects: Vec::new(),
            delegation_depth: 0,
            issuer_cert_id: None,
            issued_at_ms: now_ms.saturating_sub(1_000),
            expires_at_ms: now_ms + 300_000,
        },
        &ca_key,
    )
    .expect("issue revoke owner cert");

    let rev_transport = bind_remote_peer_transport(
        rev_key,
        rev_cert,
        &ca_pub_hex,
        &server_peer_id,
        &server_addrs,
        Arc::clone(&clock),
    )
    .await;
    let mut rev_rpc = remote_rpc_client_from_stream(
        rev_transport
            .open_rpc_stream(&server_peer_id)
            .await
            .expect("open revocable owner stream"),
    );

    rev_rpc
        .call_ok("events.subscribe", json!({ "scope": EventScope::Global }))
        .await;

    // Revoke peer mid-stream via `mesh.revoke`!
    daemon
        .call_ok("mesh.revoke", json!({ "peer_id": rev_peer_id }))
        .await;

    // Publish an event AFTER revocation and verify the stream closes immediately with ZERO post-revocation events!
    daemon.state.events().publish(
        EventScope::Global,
        DaemonEvent::SessionStateChanged {
            session_id: SessionId::from("post-revoke-sess"),
            state: epsilon_proto::SessionState::Idle,
        },
    );
    let post_revoke = rev_rpc.next_event(Duration::from_secs(3)).await;
    assert!(
        post_revoke.is_none(),
        "revoked stream must close immediately with zero post-revocation events, got {post_revoke:?}"
    );
    drop(rev_rpc);
    rev_transport.shutdown().await.expect("shutdown rev");

    // --- D. Mid-stream cert expiry enforcement ---
    let exp_key = Ed25519KeyPair::generate();
    let exp_now = clock.now_ms();
    let exp_expires_at_ms = exp_now + 1_500;
    let exp_cert = issue_root_node_cert(
        NodeCertClaims {
            cert_id: "nc-owner-short-ttl".to_owned(),
            peer_id: exp_key.peer_id(),
            label: "short-lived-phone".to_owned(),
            trust_tier: NodeTrustTier::OwnerDevice,
            can_enroll_ephemeral: false,
            allowed_projects: Vec::new(),
            delegation_depth: 0,
            issuer_cert_id: None,
            issued_at_ms: exp_now.saturating_sub(100),
            expires_at_ms: exp_expires_at_ms,
        },
        &ca_key,
    )
    .expect("issue short-ttl cert");

    let exp_transport = bind_remote_peer_transport(
        exp_key,
        exp_cert,
        &ca_pub_hex,
        &server_peer_id,
        &server_addrs,
        Arc::clone(&clock),
    )
    .await;
    let mut exp_rpc = remote_rpc_client_from_stream(
        exp_transport
            .open_rpc_stream(&server_peer_id)
            .await
            .expect("open short-ttl stream"),
    );

    exp_rpc
        .call_ok("events.subscribe", json!({ "scope": EventScope::Global }))
        .await;

    // Wait past cert expiry, then publish an event and assert stream closed with zero post-expiry frames!
    let wait_ms = exp_expires_at_ms.saturating_sub(clock.now_ms()) + 150;
    tokio::time::sleep(Duration::from_millis(wait_ms)).await;
    daemon.state.events().publish(
        EventScope::Global,
        DaemonEvent::SessionStateChanged {
            session_id: SessionId::from("post-expiry-sess"),
            state: epsilon_proto::SessionState::Idle,
        },
    );
    let post_expiry = exp_rpc.next_event(Duration::from_secs(3)).await;
    assert!(
        post_expiry.is_none(),
        "expired stream must terminate automatically with zero post-expiry events, got {post_expiry:?}"
    );

    drop(exp_rpc);
    exp_transport.shutdown().await.expect("shutdown exp");
    daemon.shutdown().await;
}

// =============================================================================
// Test 3: Thin `/v2` Rendezvous Service E2E (ContactCard + OfflineNote)
// =============================================================================

#[tokio::test]
async fn rendezvous_v2_contact_card_beacons_offline_notes_isolation_and_idempotency() {
    let clock: Arc<dyn Clock> = Arc::new(SystemClock);
    let server = RendezvousServer::bind_loopback()
        .await
        .expect("bind loopback RendezvousServer");
    let rdv_url = server.base_url().to_owned();
    let mesh_key = MeshRendezvousKey::generate();
    let mesh_key_hex = encode_hex(mesh_key.as_bytes());

    // Start two daemons: laptop (OwnerDevice Root CA) and mobile_owner (paired OwnerDevice) + dev_box (paired DevServer).
    let laptop = TestDaemon::start(Arc::clone(&clock), "user-agent offline reply").await;
    let init = laptop
        .call_ok("mesh.init", json!({ "label": "laptop" }))
        .await;
    let laptop_peer_id = PeerId::from(init["peer_id"].as_str().unwrap().to_owned());
    let ca_pub_hex = init["mesh_ca_public_key_hex"].as_str().unwrap().to_owned();
    let laptop_addrs = laptop
        .state
        .iroh_transport()
        .await
        .unwrap()
        .current_direct_addrs();

    laptop
        .call_ok(
            "project.create",
            json!({
                "slug": "epsilon",
                "repo_path": laptop.repo_dir.to_string_lossy(),
            }),
        )
        .await;
    let ua_init = laptop
        .call_ok("user_agent.init", json!({ "server_id": "laptop" }))
        .await;
    let ua_session_id = ua_init["user_agent"]["session_id"]
        .as_str()
        .expect("ua session_id")
        .to_owned();
    let swarm_val = laptop
        .call_ok(
            "swarm.create",
            json!({
                "title": "rdv-swarm",
                "base_repo_path": laptop.repo_dir.to_string_lossy(),
                "project": "epsilon",
            }),
        )
        .await;
    let swarm_id = SwarmId::from(swarm_val["roster"]["swarm_id"].as_str().unwrap().to_owned());

    // Create a second paired OwnerDevice daemon (`iphone`) and a paired DevServer daemon (`devbox`).
    let iphone = TestDaemon::start(Arc::clone(&clock), "iphone").await;
    let iphone_id = iphone.call_ok("mesh.bus.id", json!({})).await["peer_id"]
        .as_str()
        .unwrap()
        .to_owned();
    let iphone_invite = laptop
        .call_ok(
            "mesh.invite",
            json!({
                "label": "iphone",
                "trust_tier": "owner_device",
                "peer_id": iphone_id,
                "ttl_ms": 3_600_000,
            }),
        )
        .await;
    iphone
        .call_ok("mesh.join", json!({ "token": iphone_invite["token"] }))
        .await;
    let iphone_key =
        Ed25519KeyPair::load_or_generate(&iphone.home_dir.join("bus.key")).expect("iphone key");
    let iphone_peer_id = iphone_key.peer_id();

    let devbox = TestDaemon::start(Arc::clone(&clock), "devbox").await;
    let devbox_id = devbox.call_ok("mesh.bus.id", json!({})).await["peer_id"]
        .as_str()
        .unwrap()
        .to_owned();
    let devbox_invite = laptop
        .call_ok(
            "mesh.invite",
            json!({
                "label": "devbox",
                "trust_tier": "dev_server",
                "peer_id": devbox_id,
                "allowed_projects": ["epsilon"],
                "ttl_ms": 3_600_000,
            }),
        )
        .await;
    devbox
        .call_ok("mesh.join", json!({ "token": devbox_invite["token"] }))
        .await;
    let devbox_key =
        Ed25519KeyPair::load_or_generate(&devbox.home_dir.join("bus.key")).expect("devbox key");
    let devbox_peer_id = devbox_key.peer_id();

    // Configure `/v2` Rendezvous service on both `laptop` and `iphone` via LocalOnly RPC.
    let status_laptop = laptop
        .call_ok(
            "mesh.rendezvous.configure",
            json!({
                "enabled": true,
                "url": rdv_url,
                "key_hex": mesh_key_hex,
                "keepalive_interval_ms": 600_000,
                "poll_interval_ms": 600_000,
            }),
        )
        .await;
    assert_eq!(status_laptop["configured"], true);
    assert_eq!(status_laptop["enabled"], true);
    assert_eq!(
        status_laptop["url_origin_redacted"],
        redact_rendezvous_url_origin(&rdv_url)
    );
    // Redacted status must NEVER leak key material!
    let status_json = serde_json::to_string(&status_laptop).unwrap();
    assert!(!status_json.contains(&mesh_key_hex));
    assert!(
        laptop.home_dir.join("mesh").join("rendezvous.key").exists(),
        "key must be persisted to 0600 rendezvous.key"
    );

    iphone
        .call_ok(
            "mesh.rendezvous.configure",
            json!({
                "enabled": true,
                "url": rdv_url,
                "key_hex": mesh_key_hex,
                "keepalive_interval_ms": 600_000,
                "poll_interval_ms": 600_000,
            }),
        )
        .await;

    // 1. ContactCard beacon: `laptop` publishes, `iphone` resolves via `mesh.rendezvous.resolve_contact`!
    let resolved = iphone
        .call_ok(
            "mesh.rendezvous.resolve_contact",
            json!({ "peer_id": laptop_peer_id }),
        )
        .await;
    assert_eq!(resolved["found"], true);
    assert_eq!(resolved["contact_card"]["peer_id"], laptop_peer_id.as_str());
    let resolved_addrs: Vec<String> =
        serde_json::from_value(resolved["contact_card"]["direct_addrs"].clone()).unwrap();
    assert_eq!(resolved_addrs, laptop_addrs);

    // Re-resolving same unchanged ContactCard must fail closed (monotonic ts_ms rollback defense)!
    let stale_err = iphone
        .state
        .resolve_peer_contact_card(&laptop_peer_id)
        .await
        .expect_err("re-resolving same ts_ms must fail closed");
    assert!(stale_err.contains("stale") || stale_err.contains("rolled-back"));

    // 2. Enqueue a real Pending Approval via `devbox` -> `laptop` `SpawnMember` dispatch (`Ask`)
    //    AND create an Approval card in `rdv-swarm`!
    // Send a real signed RemoteDispatchRequest from `devbox` to `laptop` over `ALPN_DISPATCH`.
    let devbox_transport = devbox
        .state
        .iroh_transport()
        .await
        .expect("devbox transport");
    devbox_transport
        .register_peer_endpoints(&laptop_peer_id, &laptop_addrs, None)
        .expect("register laptop addrs on devbox");
    let dev_dispatch_req = epsilon_core::sign_dispatch_request(
        epsilon_proto::RemoteDispatchRequest {
            dispatch_id: "disp-v2-1".to_owned(),
            requester_peer: devbox_peer_id.clone(),
            target_peer: laptop_peer_id.clone(),
            swarm_id: swarm_id.clone(),
            project: ProjectSlug::from("epsilon"),
            op: epsilon_proto::RemoteDispatchOp::SpawnMember {
                swarm_id: swarm_id.clone(),
                project: ProjectSlug::from("epsilon"),
                member_name: "remote-worker".to_owned(),
                brief: "secret-approval-brief-xyz".to_owned(),
                model: None,
                workspace_mode: epsilon_proto::WorkspaceMode::Worktree,
                git_bundle_b64: None,
                git_ref: None,
            },
            issued_at_ms: clock.now_ms().saturating_sub(100),
            expires_at_ms: clock.now_ms() + 120_000,
            payload_sha256_hex: String::new(),
            signature_hex: String::new(),
        },
        &devbox_key,
    )
    .expect("sign dispatch request");
    let wire = serde_json::to_vec(&DispatchWireFrame::Request(dev_dispatch_req))
        .expect("serialize dispatch frame");
    devbox_transport
        .send_frame(&laptop_peer_id, ALPN_DISPATCH, wire)
        .await
        .expect("send ALPN_DISPATCH frame to laptop");

    // Wait for `laptop`'s inbound supervisor to enqueue the PendingApproval under default `Ask` policy.
    let mut pending_appr_opt: Option<ApprovalRecord> = None;
    for _ in 0..40 {
        let inbox_val = laptop
            .call_ok("inbox.list", json!({ "include_remote": false }))
            .await;
        if let Some(rec) = inbox_val["approvals"]
            .as_array()
            .into_iter()
            .flatten()
            .find_map(|v| {
                let rec: ApprovalRecord = serde_json::from_value(v.clone()).ok()?;
                (rec.request.dispatch_id == "disp-v2-1").then_some(rec)
            })
        {
            pending_appr_opt = Some(rec);
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    let pending_appr = pending_appr_opt.expect("laptop must enqueue PendingApproval");
    let approval_id = pending_appr.approval_id.clone();

    // Verify proactive `SyncWakeup { reason: ApprovalPending, approval_hint: Some(...) }`
    // was delivered to `iphone`'s `/v2` mailbox!
    let rdv_client = RendezvousClient::new(&rdv_url).expect("rdv client");
    let iphone_mailbox =
        derive_note_mailbox_id(&mesh_key, &ca_pub_hex, &iphone_peer_id).expect("iphone mailbox");
    let mut saw_wakeup = false;
    for _ in 0..20 {
        let notes = rdv_client
            .drain_offline_notes(&iphone_mailbox, 0)
            .await
            .expect("poll iphone mailbox");
        if let Some(first) = notes.first() {
            let opened = open_and_verify_offline_note(
                &mesh_key,
                &ca_pub_hex,
                &iphone_peer_id,
                &first.envelope,
                clock.now_ms(),
                &Ed25519Verifier,
            )
            .expect("open wakeup note");
            if let OfflineNotePayload::SyncWakeup(w) = opened.payload
                && w.reason == SyncWakeupReason::ApprovalPending
                && w.approval_hint
                    .as_ref()
                    .is_some_and(|h| h.approval_id == approval_id)
            {
                saw_wakeup = true;
                break;
            }
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    assert!(
        saw_wakeup,
        "laptop must post proactive ApprovalPending SyncWakeup note to paired OwnerDevice mailbox"
    );

    // Create a `CardKind::Approval` card in `rdv-swarm` to test the CardRespond guard!
    let appr_card_val = laptop
        .call_ok(
            "card.post",
            json!({
                "swarm_id": swarm_id,
                "from": "coordinator",
                "title": "Approve deploy",
                "kind": epsilon_proto::CardKind::Approval {
                    approval_id: pending_appr.approval_id.clone(),
                    dispatch_id: pending_appr.request.dispatch_id.clone(),
                    payload_sha256: pending_appr.payload_sha256_hex.clone(),
                    target_peer_id: Some(laptop_peer_id.clone()),
                    expires_at_ms: pending_appr.expires_at_ms,
                    summary: "Needs owner approval".to_owned(),
                },
            }),
        )
        .await;
    let approval_card_id = appr_card_val["card"]["card_id"]
        .as_str()
        .expect("approval card_id")
        .to_owned();

    // 3. Post 5 mixed OfflineNotes to `laptop`'s `/v2` mailbox:
    let laptop_mailbox =
        derive_note_mailbox_id(&mesh_key, &ca_pub_hex, &laptop_peer_id).expect("laptop mailbox");
    let now_ms = clock.now_ms();
    let ttl_ms = 60_000;

    // Note (a): Poisoned/corrupted ciphertext note — must be rejected without wedging valid notes!
    let poisoned = SealedOfflineNote {
        mailbox_id: laptop_mailbox.clone(),
        ttl_ms,
        nonce_b64: epsilon_bus::encode_base64(&[0x42u8; 12]),
        ciphertext_b64: epsilon_bus::encode_base64(&[0x99u8; 48]),
    };
    rdv_client
        .leave_offline_note(&poisoned)
        .await
        .expect("post poisoned note");

    // Note (b): DevServer-signed PendingIntent — MUST be rejected (OwnerDevice only)!
    let dev_intent = sign_offline_note(
        OfflineNote {
            version: RENDEZVOUS_V2_VERSION,
            note_id: "note-dev-forged-1".to_owned(),
            sender_peer: devbox_peer_id.clone(),
            recipient_peer: laptop_peer_id.clone(),
            created_at_ms: now_ms,
            expires_at_ms: now_ms + ttl_ms,
            payload: OfflineNotePayload::PendingIntent(PendingIntentNote {
                intent_id: "intent-dev-1".to_owned(),
                project: None,
                action: PendingIntentKind::UserAgentPrompt {
                    prompt: "devbox trying to prompt owner user agent".to_owned(),
                },
            }),
            signature_hex: String::new(),
        },
        &devbox_key,
    )
    .expect("sign dev intent");
    let sealed_dev = seal_offline_note(
        &mesh_key,
        &ca_pub_hex,
        &dev_intent,
        ttl_ms,
        ChaCha20Poly1305Cipher::try_generate_nonce().unwrap(),
    )
    .expect("seal dev intent");
    rdv_client
        .leave_offline_note(&sealed_dev)
        .await
        .expect("post dev intent");

    // Note (c): OwnerDevice PendingIntent::CardRespond targeting CardKind::Approval — MUST be rejected!
    let appr_card_intent = sign_offline_note(
        OfflineNote {
            version: RENDEZVOUS_V2_VERSION,
            note_id: "note-approval-card-bypass".to_owned(),
            sender_peer: iphone_peer_id.clone(),
            recipient_peer: laptop_peer_id.clone(),
            created_at_ms: now_ms,
            expires_at_ms: now_ms + ttl_ms,
            payload: OfflineNotePayload::PendingIntent(PendingIntentNote {
                intent_id: "intent-appr-card".to_owned(),
                project: Some(ProjectSlug::from("epsilon")),
                action: PendingIntentKind::CardRespond {
                    card_id: approval_card_id.clone(),
                    swarm_id: Some(swarm_id.clone()),
                    action: "respond".to_owned(),
                    body: Some("sneak past approval".to_owned()),
                    selected_choices: Vec::new(),
                },
            }),
            signature_hex: String::new(),
        },
        &iphone_key,
    )
    .expect("sign approval card intent");
    let sealed_appr_card = seal_offline_note(
        &mesh_key,
        &ca_pub_hex,
        &appr_card_intent,
        ttl_ms,
        ChaCha20Poly1305Cipher::try_generate_nonce().unwrap(),
    )
    .expect("seal approval card intent");
    rdv_client
        .leave_offline_note(&sealed_appr_card)
        .await
        .expect("post approval card intent");

    // Note (d): Valid OwnerDevice SignedApprovalDecision (`ApproveOnce`)!
    let signed_decision = sign_mobile_approval_decision(
        SignedMobileApprovalDecision {
            approval_id: pending_appr.approval_id.clone(),
            dispatch_id: pending_appr.request.dispatch_id.clone(),
            payload_sha256_hex: pending_appr.payload_sha256_hex.clone(),
            target_peer_id: laptop_peer_id.clone(),
            decision: ApprovalDecisionKind::ApproveOnce,
            reason: Some("approved from iPhone offline".to_owned()),
            issued_at_ms: now_ms,
            expires_at_ms: now_ms + ttl_ms,
            owner_public_key_hex: iphone_key.public_key_hex(),
            signature_hex: String::new(),
        },
        &iphone_key,
    )
    .expect("sign mobile approval decision");
    let approval_note = sign_offline_note(
        OfflineNote {
            version: RENDEZVOUS_V2_VERSION,
            note_id: "note-valid-approval-1".to_owned(),
            sender_peer: iphone_peer_id.clone(),
            recipient_peer: laptop_peer_id.clone(),
            created_at_ms: now_ms,
            expires_at_ms: now_ms + ttl_ms,
            payload: OfflineNotePayload::SignedApprovalDecision(signed_decision),
            signature_hex: String::new(),
        },
        &iphone_key,
    )
    .expect("sign approval note");
    let sealed_approval = seal_offline_note(
        &mesh_key,
        &ca_pub_hex,
        &approval_note,
        ttl_ms,
        ChaCha20Poly1305Cipher::try_generate_nonce().unwrap(),
    )
    .expect("seal approval note");
    rdv_client
        .leave_offline_note(&sealed_approval)
        .await
        .expect("post approval note");

    // Note (e): Valid OwnerDevice PendingIntent::UserAgentPrompt!
    let secret_prompt = "super-secret-offline-user-agent-prompt-9942";
    let ua_intent_note = sign_offline_note(
        OfflineNote {
            version: RENDEZVOUS_V2_VERSION,
            note_id: "note-valid-ua-prompt-1".to_owned(),
            sender_peer: iphone_peer_id.clone(),
            recipient_peer: laptop_peer_id.clone(),
            created_at_ms: now_ms,
            expires_at_ms: now_ms + ttl_ms,
            payload: OfflineNotePayload::PendingIntent(PendingIntentNote {
                intent_id: "intent-ua-1".to_owned(),
                project: None,
                action: PendingIntentKind::UserAgentPrompt {
                    prompt: secret_prompt.to_owned(),
                },
            }),
            signature_hex: String::new(),
        },
        &iphone_key,
    )
    .expect("sign ua intent note");
    let sealed_ua_intent = seal_offline_note(
        &mesh_key,
        &ca_pub_hex,
        &ua_intent_note,
        ttl_ms,
        ChaCha20Poly1305Cipher::try_generate_nonce().unwrap(),
    )
    .expect("seal ua intent note");
    rdv_client
        .leave_offline_note(&sealed_ua_intent)
        .await
        .expect("post ua intent note");

    // 4. Zero-knowledge check on `RendezvousServer::inspect_raw_storage_bytes()`!
    let raw_storage = server.inspect_raw_storage_bytes();
    let raw_text = String::from_utf8_lossy(&raw_storage);
    for forbidden in [
        laptop_peer_id.as_str(),
        iphone_peer_id.as_str(),
        devbox_peer_id.as_str(),
        secret_prompt,
        approval_id.as_str(),
        "secret-approval-brief-xyz",
        "sneak past approval",
    ] {
        assert!(
            !raw_text.contains(forbidden),
            "RendezvousServer storage leaked plaintext '{forbidden}'!"
        );
    }
    for addr in &laptop_addrs {
        assert!(
            !raw_text.contains(addr),
            "RendezvousServer storage leaked direct addr '{addr}'!"
        );
    }

    // 5. Drain notes on `laptop` via `mesh.rendezvous.drain_notes`!
    let report = laptop
        .call_ok("mesh.rendezvous.drain_notes", json!({}))
        .await;
    assert_eq!(report["polled"], 5);
    assert_eq!(
        report["applied"], 2,
        "only valid OwnerDevice approval + UA prompt should apply: {report}"
    );
    assert_eq!(
        report["rejected"], 3,
        "poisoned + DevServer intent + Approval CardRespond must be rejected: {report}"
    );
    assert_eq!(report["duplicates"], 0);

    // Wait for both the approved remote-worker AND the OwnerDevice UserAgentPrompt turns to settle,
    // then verify the UserAgent session tree contains `secret_prompt` EXACTLY ONCE (and zero DevServer prompts).
    let mut ua_tree = Value::Null;
    for _ in 0..80 {
        if laptop.turn_count.load(Ordering::SeqCst) >= 2
            && laptop.turns_containing(secret_prompt) >= 1
        {
            ua_tree = laptop
                .call_ok("session.open", json!({ "session_id": ua_session_id }))
                .await;
            let text = serde_json::to_string(&ua_tree["entries"]).unwrap_or_default();
            if text.contains("\"assistant_turn\"") {
                break;
            }
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    if ua_tree.is_null() {
        ua_tree = laptop
            .call_ok("session.open", json!({ "session_id": ua_session_id }))
            .await;
    }
    let ua_entries_before = ua_tree["entries"].as_array().expect("ua entries").len();
    let ua_entries_text = serde_json::to_string(&ua_tree["entries"]).unwrap();
    assert_eq!(
        ua_entries_text.matches(secret_prompt).count(),
        1,
        "valid OwnerDevice UserAgentPrompt must appear exactly once in UserAgent session entries"
    );
    assert_eq!(
        laptop.turns_containing(secret_prompt),
        1,
        "OwnerDevice UserAgentPrompt must execute exactly once"
    );
    assert!(
        !ua_entries_text.contains("devbox trying to prompt"),
        "DevServer PendingIntent must NEVER reach UserAgent session"
    );

    // 6. Crash-safe at-most-once idempotency: re-draining does 0 work, AND re-posting the exact
    //    same `note_id` under a new sequence number is deduplicated as a duplicate (0 re-execution)!
    let report2 = laptop
        .call_ok("mesh.rendezvous.drain_notes", json!({}))
        .await;
    assert_eq!(report2["polled"], 0);
    assert_eq!(report2["applied"], 0);

    let replayed_ua = seal_offline_note(
        &mesh_key,
        &ca_pub_hex,
        &ua_intent_note,
        ttl_ms,
        ChaCha20Poly1305Cipher::try_generate_nonce().unwrap(),
    )
    .expect("re-seal duplicate ua intent");
    rdv_client
        .leave_offline_note(&replayed_ua)
        .await
        .expect("re-post duplicate ua intent");

    let report3 = laptop
        .call_ok("mesh.rendezvous.drain_notes", json!({}))
        .await;
    assert_eq!(report3["polled"], 1);
    assert_eq!(report3["duplicates"], 1);
    assert_eq!(report3["applied"], 0);
    assert_eq!(
        laptop.turns_containing(secret_prompt),
        1,
        "replayed note_id must NEVER re-execute UserAgentPrompt!"
    );
    let ua_tree_after = laptop
        .call_ok("session.open", json!({ "session_id": ua_session_id }))
        .await;
    assert_eq!(
        ua_tree_after["entries"]
            .as_array()
            .expect("ua entries")
            .len(),
        ua_entries_before,
        "replayed note_id must not append any new entries to UserAgent session"
    );
    assert_eq!(
        serde_json::to_string(&ua_tree_after["entries"])
            .unwrap()
            .matches(secret_prompt)
            .count(),
        1,
        "replayed note_id must leave UserAgent session unchanged"
    );

    // Clean shutdown.
    devbox.shutdown().await;
    iphone.shutdown().await;
    laptop.shutdown().await;
    server.shutdown().await;
}

fn init_git_repo(dir: &std::path::Path) {
    std::fs::create_dir_all(dir).expect("create repo dir");
    for args in [
        vec!["init", "-q"],
        vec!["config", "user.email", "test@epsilon.local"],
        vec!["config", "user.name", "Epsilon Test"],
    ] {
        let status = std::process::Command::new("git")
            .args(&args)
            .current_dir(dir)
            .status()
            .expect("git setup");
        assert!(status.success(), "git {args:?} failed");
    }
    std::fs::write(dir.join("README.md"), "# test repo\n").expect("write readme");
    for args in [
        vec!["add", "README.md"],
        vec!["commit", "-q", "-m", "initial commit"],
    ] {
        let status = std::process::Command::new("git")
            .args(&args)
            .current_dir(dir)
            .status()
            .expect("git commit");
        assert!(status.success(), "git {args:?} failed");
    }
}

// =============================================================================
// Test 4 (Security Regression 3a): ScopedRead denies inbox.list, MCP for VM, &
// unfiltered global list bypasses over `/epsilon/rpc/1`
// =============================================================================

#[tokio::test]
async fn remote_rpc_scoped_read_denies_inbox_list_mcp_and_unfiltered_global_lists() {
    let clock: Arc<dyn Clock> = Arc::new(SystemClock);
    let daemon = TestDaemon::start(Arc::clone(&clock), "scoped read security").await;

    let sandbox_dir = daemon._tmp.path().join("sandbox-repo");
    let prod_dir = daemon._tmp.path().join("prod-repo");
    init_git_repo(&sandbox_dir);
    init_git_repo(&prod_dir);

    let init_val = daemon
        .call_ok("mesh.init", json!({ "label": "owner-host" }))
        .await;
    let server_peer_id = PeerId::from(init_val["peer_id"].as_str().unwrap().to_owned());
    let ca_pub_hex = init_val["mesh_ca_public_key_hex"]
        .as_str()
        .unwrap()
        .to_owned();
    let server_addrs = daemon
        .state
        .iroh_transport()
        .await
        .unwrap()
        .current_direct_addrs();

    daemon
        .call_ok(
            "project.create",
            json!({ "slug": "sandbox", "repo_path": sandbox_dir.to_string_lossy() }),
        )
        .await;
    daemon
        .call_ok(
            "project.create",
            json!({ "slug": "prod", "repo_path": prod_dir.to_string_lossy() }),
        )
        .await;

    let sandbox_swarm = daemon
        .call_ok(
            "swarm.create",
            json!({
                "title": "sandbox-swarm",
                "base_repo_path": sandbox_dir.to_string_lossy(),
                "project": "sandbox",
            }),
        )
        .await;
    let sandbox_swarm_id = SwarmId::from(
        sandbox_swarm["roster"]["swarm_id"]
            .as_str()
            .unwrap()
            .to_owned(),
    );

    let prod_swarm = daemon
        .call_ok(
            "swarm.create",
            json!({
                "title": "prod-swarm",
                "base_repo_path": prod_dir.to_string_lossy(),
                "project": "prod",
            }),
        )
        .await;
    let prod_swarm_id = SwarmId::from(
        prod_swarm["roster"]["swarm_id"]
            .as_str()
            .unwrap()
            .to_owned(),
    );

    // Local `inbox.list` MUST reject unknown fields (`#[serde(deny_unknown_fields)]`).
    let bad_local_inbox = daemon
        .state
        .handle_request(RpcRequest::new(
            RpcId::Number(99),
            "inbox.list",
            json!({ "project": "sandbox" }),
        ))
        .await;
    assert!(
        bad_local_inbox.error().is_some(),
        "inbox.list MUST reject unknown parameter 'project' via deny_unknown_fields"
    );

    let ca_key = daemon.load_ca_key();
    let now_ms = clock.now_ms();

    let dev_key = Ed25519KeyPair::generate();
    let dev_cert = issue_root_node_cert(
        NodeCertClaims {
            cert_id: "nc-dev-scoped".to_owned(),
            peer_id: dev_key.peer_id(),
            label: "dev-scoped".to_owned(),
            trust_tier: NodeTrustTier::DevServer,
            can_enroll_ephemeral: true,
            allowed_projects: vec![ProjectSlug::from("sandbox")],
            delegation_depth: 0,
            issuer_cert_id: None,
            issued_at_ms: now_ms.saturating_sub(1_000),
            expires_at_ms: now_ms + 300_000,
        },
        &ca_key,
    )
    .expect("issue scoped dev cert");

    let vm_key = Ed25519KeyPair::generate();
    let vm_cert = issue_delegated_ephemeral_cert(
        NodeCertClaims {
            cert_id: "nc-vm-scoped".to_owned(),
            peer_id: vm_key.peer_id(),
            label: "vm-scoped".to_owned(),
            trust_tier: NodeTrustTier::EphemeralVm,
            can_enroll_ephemeral: false,
            allowed_projects: vec![ProjectSlug::from("sandbox")],
            delegation_depth: 1,
            issuer_cert_id: Some("nc-dev-scoped".to_owned()),
            issued_at_ms: now_ms.saturating_sub(500),
            expires_at_ms: now_ms + 120_000,
        },
        &dev_cert,
        &dev_key,
        &ca_pub_hex,
        now_ms,
        &Ed25519Verifier,
    )
    .expect("issue scoped vm cert");

    let vm_transport = bind_remote_peer_transport(
        vm_key,
        vm_cert,
        &ca_pub_hex,
        &server_peer_id,
        &server_addrs,
        Arc::clone(&clock),
    )
    .await;
    let mut vm_rpc = remote_rpc_client_from_stream(
        vm_transport
            .open_rpc_stream(&server_peer_id)
            .await
            .expect("vm stream"),
    );

    let dev_transport = bind_remote_peer_transport(
        dev_key,
        dev_cert,
        &ca_pub_hex,
        &server_peer_id,
        &server_addrs,
        Arc::clone(&clock),
    )
    .await;
    let mut dev_rpc = remote_rpc_client_from_stream(
        dev_transport
            .open_rpc_stream(&server_peer_id)
            .await
            .expect("dev stream"),
    );

    // 1a. Both EphemeralVm AND scoped DevServer MUST be hard-denied (AuthDenied) on any
    //     cross-project read attempt!
    let hard_denied_cross_project = [
        ("swarm.list", json!({ "project": "prod" })),
        ("card.list", json!({ "project": "prod" })),
        ("card.list", json!({ "swarm_id": prod_swarm_id })),
        (
            "card.list",
            json!({ "swarm_id": prod_swarm_id, "project": "sandbox" }),
        ),
    ];

    for (method, params) in &hard_denied_cross_project {
        let vm_resp = vm_rpc.call(method, params.clone()).await;
        let vm_err = vm_resp
            .error()
            .unwrap_or_else(|| panic!("EphemeralVm MUST be denied on '{method}' with {params}"));
        assert_eq!(vm_err.code, MeshErrorKind::AuthDenied.rpc_error_code());

        let dev_resp = dev_rpc.call(method, params.clone()).await;
        let dev_err = dev_resp.error().unwrap_or_else(|| {
            panic!("scoped DevServer MUST be denied on '{method}' with {params}")
        });
        assert_eq!(dev_err.code, MeshErrorKind::AuthDenied.rpc_error_code());
    }

    // 1b. Unknown field `project` on remote `inbox.list` and `agent.tree` MUST fail closed (`deny_unknown_fields`).
    for method in ["inbox.list", "agent.tree"] {
        for (label, resp) in [
            (
                "EphemeralVm",
                vm_rpc.call(method, json!({ "project": "sandbox" })).await,
            ),
            (
                "scoped DevServer",
                dev_rpc.call(method, json!({ "project": "sandbox" })).await,
            ),
        ] {
            assert!(
                resp.error().is_some(),
                "{label} {method} with unknown 'project' parameter must fail closed"
            );
        }
    }

    // 1c. Unscoped list calls MUST either be AuthDenied OR strictly filtered by `mesh_authz.rs`
    //     so ZERO `prod` / `prod_swarm_id` / `user_agent` data ever leaks across project boundaries!
    let scoped_list_calls = [
        ("inbox.list", json!({})),
        ("project.list", json!({})),
        ("swarm.list", json!({})),
        ("card.list", json!({})),
        ("agent.list", json!({})),
        ("agent.tree", json!({})),
        ("telemetry.status", json!({})),
        ("telemetry.sessions", json!({})),
        ("telemetry.reflections", json!({})),
        ("mesh.budget.summary", json!({})),
    ];

    for (method, params) in &scoped_list_calls {
        for (label, resp) in [
            ("EphemeralVm", vm_rpc.call(method, params.clone()).await),
            (
                "scoped DevServer",
                dev_rpc.call(method, params.clone()).await,
            ),
        ] {
            if let Some(err) = resp.error() {
                assert_eq!(
                    err.code,
                    MeshErrorKind::AuthDenied.rpc_error_code(),
                    "{label} '{method}' error must be AuthDenied, got {err:?}"
                );
            } else {
                let result = resp.result().expect("result");
                let raw = serde_json::to_string(result).unwrap();
                assert!(
                    !raw.contains(prod_swarm_id.as_str())
                        && !raw.contains("\"prod\"")
                        && !raw.contains("prod-swarm")
                        && !raw.contains("\"user_agent\""),
                    "{label} '{method}' with {params} MUST NOT leak any prod or user_agent data: {raw}"
                );
            }
        }
    }

    // 2. EphemeralVm MUST be hard-denied on `mcp.servers` and `mcp.tools` even with in-scope path!
    for (method, params) in [
        ("mcp.servers", json!({})),
        (
            "mcp.servers",
            json!({ "workspace_path": sandbox_dir.to_string_lossy() }),
        ),
        (
            "mcp.tools",
            json!({ "server": "test", "workspace_path": sandbox_dir.to_string_lossy() }),
        ),
    ] {
        let vm_resp = vm_rpc.call(method, params.clone()).await;
        let vm_err = vm_resp
            .error()
            .unwrap_or_else(|| panic!("EphemeralVm MUST be denied on '{method}' with {params}"));
        assert_eq!(vm_err.code, MeshErrorKind::AuthDenied.rpc_error_code());
    }

    // 3. Positive controls: explicit in-scope `swarm.list` and `card.list` succeed and return only
    //    `sandbox` records!
    let vm_swarms = vm_rpc
        .call_ok("swarm.list", json!({ "project": "sandbox" }))
        .await;
    let swarms_arr = vm_swarms["swarms"].as_array().expect("swarms array");
    assert_eq!(swarms_arr.len(), 1);
    assert_eq!(swarms_arr[0]["swarm_id"], sandbox_swarm_id.as_str());

    let dev_cards = dev_rpc
        .call_ok("card.list", json!({ "swarm_id": sandbox_swarm_id }))
        .await;
    assert!(dev_cards["cards"].is_array());

    drop(vm_rpc);
    drop(dev_rpc);
    vm_transport.shutdown().await.expect("shutdown vm");
    dev_transport.shutdown().await.expect("shutdown dev");
    daemon.shutdown().await;
}

// =============================================================================
// Test 5 (Security Regression 3b): Parameter confusion & path-escape bypass on
// `session.create`, `swarm.create`, and `session.promote`
// =============================================================================

#[tokio::test]
async fn remote_rpc_dev_server_parameter_confusion_and_path_escape_denied() {
    let clock: Arc<dyn Clock> = Arc::new(SystemClock);
    let daemon = TestDaemon::start(Arc::clone(&clock), "param confusion").await;

    let sandbox_dir = daemon._tmp.path().join("sandbox-repo");
    let prod_dir = daemon._tmp.path().join("prod-repo");
    let outside_dir = daemon._tmp.path().join("outside-unregistered");
    init_git_repo(&sandbox_dir);
    init_git_repo(&prod_dir);
    std::fs::create_dir_all(&outside_dir).expect("create outside dir");

    #[cfg(unix)]
    let escape_symlink = {
        let link = sandbox_dir.join("escape-to-prod");
        std::os::unix::fs::symlink(&prod_dir, &link).expect("create symlink");
        link
    };

    let init_val = daemon
        .call_ok("mesh.init", json!({ "label": "owner-host" }))
        .await;
    let server_peer_id = PeerId::from(init_val["peer_id"].as_str().unwrap().to_owned());
    let ca_pub_hex = init_val["mesh_ca_public_key_hex"]
        .as_str()
        .unwrap()
        .to_owned();
    let server_addrs = daemon
        .state
        .iroh_transport()
        .await
        .unwrap()
        .current_direct_addrs();

    daemon
        .call_ok(
            "project.create",
            json!({ "slug": "sandbox", "repo_path": sandbox_dir.to_string_lossy() }),
        )
        .await;
    daemon
        .call_ok(
            "project.create",
            json!({ "slug": "prod", "repo_path": prod_dir.to_string_lossy() }),
        )
        .await;

    // Configure inbound-policy.json: `sandbox = Auto`, `prod = Off`, `default_dev_server = Ask`.
    daemon
        .call_ok(
            "policy.set",
            json!({
                "default_dev_server": "ask",
                "project": { "slug": "sandbox", "mode": "auto" },
            }),
        )
        .await;
    daemon
        .call_ok(
            "policy.set",
            json!({
                "project": { "slug": "prod", "mode": "off" },
            }),
        )
        .await;

    // Seed a `prod` session and a `sandbox` session locally.
    let prod_sess = daemon
        .call_ok(
            "session.create",
            json!({ "workspace_path": prod_dir.to_string_lossy() }),
        )
        .await;
    let prod_session_id = SessionId::from(prod_sess["session_id"].as_str().unwrap().to_owned());

    let sandbox_sess = daemon
        .call_ok(
            "session.create",
            json!({ "workspace_path": sandbox_dir.to_string_lossy() }),
        )
        .await;
    let sandbox_session_id =
        SessionId::from(sandbox_sess["session_id"].as_str().unwrap().to_owned());

    let ca_key = daemon.load_ca_key();
    let now_ms = clock.now_ms();

    // Test BOTH a project-scoped DevServer (`allowed_projects = ["sandbox"]`) AND an unscoped
    // DevServer (`allowed_projects = []`, governed by `inbound-policy.json`!).
    for (idx, allowed_projects) in [vec![ProjectSlug::from("sandbox")], Vec::new()]
        .into_iter()
        .enumerate()
    {
        let dev_key = Ed25519KeyPair::generate();
        let dev_cert = issue_root_node_cert(
            NodeCertClaims {
                cert_id: format!("nc-dev-bypass-{idx}"),
                peer_id: dev_key.peer_id(),
                label: format!("dev-bypass-{idx}"),
                trust_tier: NodeTrustTier::DevServer,
                can_enroll_ephemeral: false,
                allowed_projects,
                delegation_depth: 0,
                issuer_cert_id: None,
                issued_at_ms: now_ms.saturating_sub(1_000),
                expires_at_ms: now_ms + 300_000,
            },
            &ca_key,
        )
        .expect("issue dev cert");

        let dev_transport = bind_remote_peer_transport(
            dev_key,
            dev_cert,
            &ca_pub_hex,
            &server_peer_id,
            &server_addrs,
            Arc::clone(&clock),
        )
        .await;
        let mut dev_rpc = remote_rpc_client_from_stream(
            dev_transport
                .open_rpc_stream(&server_peer_id)
                .await
                .expect("dev stream"),
        );

        let traversal_path = format!("{}/../prod-repo", sandbox_dir.to_string_lossy());
        let mut bypass_cases = vec![
            (
                "session.create",
                json!({
                    "workspace_path": prod_dir.to_string_lossy(),
                    "project": "sandbox",
                }),
            ),
            (
                "swarm.create",
                json!({
                    "title": "evil-swarm",
                    "base_repo_path": prod_dir.to_string_lossy(),
                    "project": "sandbox",
                }),
            ),
            (
                "session.promote",
                json!({
                    "session_id": prod_session_id,
                    "swarm_id": format!("sw-evil-promote-{idx}"),
                    "project": "sandbox",
                }),
            ),
            (
                "session.create",
                json!({
                    "workspace_path": traversal_path,
                    "project": "sandbox",
                }),
            ),
            (
                "session.create",
                json!({
                    "workspace_path": outside_dir.to_string_lossy(),
                    "project": "sandbox",
                }),
            ),
            (
                "swarm.create",
                json!({
                    "title": "evil-unreg",
                    "base_repo_path": outside_dir.to_string_lossy(),
                    "project": "sandbox",
                }),
            ),
        ];
        #[cfg(unix)]
        bypass_cases.push((
            "session.create",
            json!({
                "workspace_path": escape_symlink.to_string_lossy(),
                "project": "sandbox",
            }),
        ));

        for (method, params) in bypass_cases {
            let resp = dev_rpc.call(method, params.clone()).await;
            let err = resp.error().unwrap_or_else(|| {
                panic!("case {idx}: DevServer bypass MUST be denied on '{method}' with {params}")
            });
            assert_eq!(
                err.code,
                MeshErrorKind::AuthDenied.rpc_error_code(),
                "case {idx}: '{method}' expected AuthDenied, got {err:?}"
            );
        }

        // Direct `prod` path without spoofed `"project"` MUST ALSO be denied (AuthDenied for
        // scoped cert, PolicyDenied for unscoped cert under `per_project["prod"] = Off`).
        let direct_prod = dev_rpc
            .call(
                "session.create",
                json!({ "workspace_path": prod_dir.to_string_lossy() }),
            )
            .await;
        let prod_err = direct_prod
            .error()
            .expect("direct prod session.create MUST be denied");
        assert!(
            prod_err.code == MeshErrorKind::AuthDenied.rpc_error_code()
                || prod_err.code == MeshErrorKind::PolicyDenied.rpc_error_code(),
            "unexpected error code for direct prod call: {prod_err:?}"
        );

        // Positive controls: legitimate in-scope `"sandbox"` mutations succeed!
        let ok_sess = dev_rpc
            .call_ok(
                "session.create",
                json!({
                    "workspace_path": sandbox_dir.to_string_lossy(),
                    "project": "sandbox",
                }),
            )
            .await;
        assert!(ok_sess["session_id"].is_string());

        let ok_swarm = dev_rpc
            .call_ok(
                "swarm.create",
                json!({
                    "title": format!("ok-sandbox-swarm-{idx}"),
                    "base_repo_path": sandbox_dir.to_string_lossy(),
                    "project": "sandbox",
                }),
            )
            .await;
        assert!(ok_swarm["roster"]["swarm_id"].is_string());

        if idx == 0 {
            let ok_promote = dev_rpc
                .call_ok(
                    "session.promote",
                    json!({
                        "session_id": sandbox_session_id,
                        "swarm_id": "sw-ok-sandbox-promote",
                        "project": "sandbox",
                    }),
                )
                .await;
            assert_eq!(ok_promote["roster"]["swarm_id"], "sw-ok-sandbox-promote");
        }

        drop(dev_rpc);
        dev_transport.shutdown().await.expect("shutdown dev");
    }

    daemon.shutdown().await;
}

#[tokio::test]
async fn offline_pending_intent_preserves_card_choices_and_board_urgent() {
    let clock: Arc<dyn Clock> = Arc::new(SystemClock);
    let server = RendezvousServer::bind_loopback()
        .await
        .expect("bind loopback RendezvousServer");
    let rdv_url = server.base_url().to_owned();
    let mesh_key = MeshRendezvousKey::generate();
    let mesh_key_hex = encode_hex(mesh_key.as_bytes());

    let laptop = TestDaemon::start(Arc::clone(&clock), "laptop").await;
    let init = laptop
        .call_ok("mesh.init", json!({ "label": "laptop" }))
        .await;
    let laptop_peer_id = PeerId::from(init["peer_id"].as_str().unwrap().to_owned());
    let ca_pub_hex = init["mesh_ca_public_key_hex"].as_str().unwrap().to_owned();

    laptop
        .call_ok(
            "project.create",
            json!({
                "slug": "epsilon",
                "repo_path": laptop.repo_dir.to_string_lossy(),
            }),
        )
        .await;
    let swarm_val = laptop
        .call_ok(
            "swarm.create",
            json!({
                "title": "ios-slice-b-swarm",
                "base_repo_path": laptop.repo_dir.to_string_lossy(),
                "project": "epsilon",
            }),
        )
        .await;
    let swarm_id = SwarmId::from(swarm_val["roster"]["swarm_id"].as_str().unwrap().to_owned());

    let iphone = TestDaemon::start(Arc::clone(&clock), "iphone").await;
    let iphone_id = iphone.call_ok("mesh.bus.id", json!({})).await["peer_id"]
        .as_str()
        .unwrap()
        .to_owned();
    let iphone_invite = laptop
        .call_ok(
            "mesh.invite",
            json!({
                "label": "iphone",
                "trust_tier": "owner_device",
                "peer_id": iphone_id,
                "ttl_ms": 3_600_000,
            }),
        )
        .await;
    iphone
        .call_ok("mesh.join", json!({ "token": iphone_invite["token"] }))
        .await;
    let iphone_key =
        Ed25519KeyPair::load_or_generate(&iphone.home_dir.join("bus.key")).expect("iphone key");
    let iphone_peer_id = iphone_key.peer_id();

    laptop
        .call_ok(
            "mesh.rendezvous.configure",
            json!({
                "enabled": true,
                "url": rdv_url,
                "key_hex": mesh_key_hex,
                "keepalive_interval_ms": 600_000,
                "poll_interval_ms": 600_000,
            }),
        )
        .await;

    // 1. Choice-only Question card (`allow_freeform: false`) — IOS-03.
    let q_choice_only = laptop
        .call_ok(
            "card.post",
            json!({
                "swarm_id": swarm_id,
                "from": "coordinator",
                "title": "Pick deployment lane",
                "kind": epsilon_proto::CardKind::Question {
                    prompt: "Choose lane".to_owned(),
                    choices: vec![
                        epsilon_proto::CardChoice {
                            id: "opt_a".to_owned(),
                            label: "Canary".to_owned(),
                            description: None,
                        },
                        epsilon_proto::CardChoice {
                            id: "opt_b".to_owned(),
                            label: "Blue/Green".to_owned(),
                            description: None,
                        },
                    ],
                    multi_select: false,
                    allow_freeform: false,
                },
            }),
        )
        .await;
    let q_choice_only_id = q_choice_only["card"]["card_id"]
        .as_str()
        .expect("choice-only card_id")
        .to_owned();

    // 2. Choice + freeform Question card (`allow_freeform: true`) — IOS-03.
    let q_with_comment = laptop
        .call_ok(
            "card.post",
            json!({
                "swarm_id": swarm_id,
                "from": "coordinator",
                "title": "Pick strategy + note",
                "kind": epsilon_proto::CardKind::Question {
                    prompt: "Choose strategy".to_owned(),
                    choices: vec![epsilon_proto::CardChoice {
                        id: "opt_a".to_owned(),
                        label: "Fast".to_owned(),
                        description: None,
                    }],
                    multi_select: false,
                    allow_freeform: true,
                },
            }),
        )
        .await;
    let q_with_comment_id = q_with_comment["card"]["card_id"]
        .as_str()
        .expect("freeform card_id")
        .to_owned();

    let rdv_client = RendezvousClient::new(&rdv_url).expect("rdv client");
    let now_ms = clock.now_ms();
    let ttl_ms = 60_000;

    let notes = vec![
        OfflineNote {
            version: RENDEZVOUS_V2_VERSION,
            note_id: "note-q-choice-only".to_owned(),
            sender_peer: iphone_peer_id.clone(),
            recipient_peer: laptop_peer_id.clone(),
            created_at_ms: now_ms,
            expires_at_ms: now_ms + ttl_ms,
            payload: OfflineNotePayload::PendingIntent(PendingIntentNote {
                intent_id: "intent-q-choice-only".to_owned(),
                project: Some(ProjectSlug::from("epsilon")),
                action: PendingIntentKind::CardRespond {
                    card_id: q_choice_only_id.clone(),
                    swarm_id: Some(swarm_id.clone()),
                    action: "reply".to_owned(),
                    body: None,
                    selected_choices: vec!["opt_a".to_owned()],
                },
            }),
            signature_hex: String::new(),
        },
        OfflineNote {
            version: RENDEZVOUS_V2_VERSION,
            note_id: "note-q-choice-and-comment".to_owned(),
            sender_peer: iphone_peer_id.clone(),
            recipient_peer: laptop_peer_id.clone(),
            created_at_ms: now_ms,
            expires_at_ms: now_ms + ttl_ms,
            payload: OfflineNotePayload::PendingIntent(PendingIntentNote {
                intent_id: "intent-q-choice-and-comment".to_owned(),
                project: Some(ProjectSlug::from("epsilon")),
                action: PendingIntentKind::CardRespond {
                    card_id: q_with_comment_id.clone(),
                    swarm_id: Some(swarm_id.clone()),
                    action: "reply".to_owned(),
                    body: Some("comment".to_owned()),
                    selected_choices: vec!["opt_a".to_owned()],
                },
            }),
            signature_hex: String::new(),
        },
        OfflineNote {
            version: RENDEZVOUS_V2_VERSION,
            note_id: "note-board-urgent-true".to_owned(),
            sender_peer: iphone_peer_id.clone(),
            recipient_peer: laptop_peer_id.clone(),
            created_at_ms: now_ms,
            expires_at_ms: now_ms + ttl_ms,
            payload: OfflineNotePayload::PendingIntent(PendingIntentNote {
                intent_id: "intent-board-urgent-true".to_owned(),
                project: Some(ProjectSlug::from("epsilon")),
                action: PendingIntentKind::BoardPost {
                    swarm_id: swarm_id.clone(),
                    mentions: vec!["coordinator".to_owned()],
                    body: "urgent offline board post".to_owned(),
                    urgent: true,
                },
            }),
            signature_hex: String::new(),
        },
        OfflineNote {
            version: RENDEZVOUS_V2_VERSION,
            note_id: "note-board-urgent-false".to_owned(),
            sender_peer: iphone_peer_id.clone(),
            recipient_peer: laptop_peer_id.clone(),
            created_at_ms: now_ms,
            expires_at_ms: now_ms + ttl_ms,
            payload: OfflineNotePayload::PendingIntent(PendingIntentNote {
                intent_id: "intent-board-urgent-false".to_owned(),
                project: Some(ProjectSlug::from("epsilon")),
                action: PendingIntentKind::BoardPost {
                    swarm_id: swarm_id.clone(),
                    mentions: Vec::new(),
                    body: "normal offline board post".to_owned(),
                    urgent: false,
                },
            }),
            signature_hex: String::new(),
        },
    ];

    for note in notes {
        let signed = sign_offline_note(note, &iphone_key).expect("sign offline note");
        let sealed = seal_offline_note(
            &mesh_key,
            &ca_pub_hex,
            &signed,
            ttl_ms,
            ChaCha20Poly1305Cipher::try_generate_nonce().unwrap(),
        )
        .expect("seal offline note");
        rdv_client
            .leave_offline_note(&sealed)
            .await
            .expect("leave offline note");
    }

    let report = laptop
        .call_ok("mesh.rendezvous.drain_notes", json!({}))
        .await;
    assert_eq!(report["polled"], 4);
    assert_eq!(
        report["applied"], 4,
        "all 4 offline intents must apply cleanly: {report}"
    );
    assert_eq!(report["rejected"], 0);

    // Verify both Question cards recorded exact selected_choices + optional text.
    let card_list = laptop
        .call_ok("card.list", json!({ "swarm_id": swarm_id }))
        .await;
    let cards = card_list["cards"].as_array().expect("cards array");

    let c1 = cards
        .iter()
        .find(|c| c["card_id"] == q_choice_only_id)
        .expect("choice-only card present");
    let c1_resps = c1["responses"].as_array().expect("c1 responses");
    assert_eq!(c1_resps.len(), 1);
    assert_eq!(c1_resps[0]["selected_choices"], json!(["opt_a"]));
    assert!(c1_resps[0]["text"].is_null());

    let c2 = cards
        .iter()
        .find(|c| c["card_id"] == q_with_comment_id)
        .expect("freeform card present");
    let c2_resps = c2["responses"].as_array().expect("c2 responses");
    assert_eq!(c2_resps.len(), 1);
    assert_eq!(c2_resps[0]["selected_choices"], json!(["opt_a"]));
    assert_eq!(c2_resps[0]["text"], json!("comment"));

    // Verify both BoardPost intents (urgent=true and urgent=false) executed and persisted cleanly.
    let tail = laptop
        .call_ok("board.tail", json!({ "swarm_id": swarm_id }))
        .await;
    let messages = tail["messages"].as_array().expect("board messages");
    let urgent_msg = messages
        .iter()
        .find(|m| m["body"] == "urgent offline board post")
        .expect("urgent board post present");
    assert_eq!(urgent_msg["from"], json!("user"));
    assert_eq!(urgent_msg["mentions"], json!(["coordinator"]));

    let normal_msg = messages
        .iter()
        .find(|m| m["body"] == "normal offline board post")
        .expect("normal board post present");
    assert_eq!(normal_msg["from"], json!("user"));

    iphone.shutdown().await;
    laptop.shutdown().await;
}
