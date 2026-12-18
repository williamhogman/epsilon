//! End-to-end integration & ADR 0015 fail-closed security tests for the embedded `iroh 1.7`
//! QUIC `/epsilon/rpc/1` Personal Mesh peer + thin `/v2` Rendezvous C-ABI surface.

use std::ffi::{CStr, CString, c_char, c_void};
use std::ptr;
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use epsilon_bus::{
    ChaCha20Poly1305Cipher, Ed25519KeyPair, Ed25519Verifier, InboundRpcStream, IrohBusConfig,
    IrohBusTransport, KeySource, MeshNodeAuthorizer, MeshRendezvousKey, MultiScopeAuthorizer,
    RendezvousClient, RendezvousServer, SignatureSigner, derive_contact_slot_writer_seed,
    derive_note_mailbox_id, issue_delegated_ephemeral_cert, issue_root_node_cert,
    open_and_verify_offline_note, seal_contact_card, seal_offline_note, sign_contact_card,
    sign_offline_note,
};
use epsilon_mobile_ffi::{
    EpsilonMeshClient, MeshCallbackEvent, MeshOwnerCredentialsV2, MobileMeshClient,
    PairedPeerEntry, epsilon_mobile_mesh_apply_credentials, epsilon_mobile_mesh_connect_peer,
    epsilon_mobile_mesh_create, epsilon_mobile_mesh_disconnect_peer,
    epsilon_mobile_mesh_drain_offline_notes, epsilon_mobile_mesh_handle_free,
    epsilon_mobile_mesh_notify_network_change, epsilon_mobile_mesh_parse_pairing_uri_v2,
    epsilon_mobile_mesh_peer_telemetry, epsilon_mobile_mesh_refresh_contact_card,
    epsilon_mobile_mesh_resume, epsilon_mobile_mesh_rpc_call,
    epsilon_mobile_mesh_send_offline_note, epsilon_mobile_mesh_sign_approval,
    epsilon_mobile_mesh_subscribe_events, epsilon_mobile_mesh_suspend,
    epsilon_mobile_mesh_unsubscribe_events, epsilon_mobile_parse_swarm_pulse_snapshot,
    epsilon_mobile_string_free, epsilon_mobile_verify_approval,
};
use epsilon_proto::{
    ApprovalDecisionKind, ContactCard, DaemonEvent, EntryId, EventEnvelope, EventScope,
    NodeCertClaims, NodeTrustTier, OfflineNote, OfflineNotePayload, PeerId, PendingIntentKind,
    PendingIntentNote, ProjectSlug, RENDEZVOUS_V2_VERSION, RpcError, RpcRequest, RpcResponse,
    ServerFrame, SessionId, SignedNodeCert, SwarmId, SyncWakeupNote, SyncWakeupReason,
};
use serde_json::{Value, json};

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("unix epoch")
        .as_millis() as u64
}

fn cstr(s: &str) -> CString {
    CString::new(s).expect("valid C string")
}

fn take_json(ptr: *mut c_char) -> Value {
    assert!(!ptr.is_null(), "FFI returned unexpected NULL");
    // SAFETY: `ptr` was returned by `epsilon_mobile_*` as an owned NUL-terminated C string.
    let s = unsafe { CStr::from_ptr(ptr) }
        .to_str()
        .expect("FFI returned valid UTF-8")
        .to_owned();
    // SAFETY: `ptr` was allocated by this library and is freed once here.
    unsafe { epsilon_mobile_string_free(ptr) };
    serde_json::from_str(&s).unwrap_or_else(|e| panic!("invalid JSON from FFI ({e}): {s}"))
}

fn build_server_rt() -> tokio::runtime::Runtime {
    tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .thread_name("test-mock-daemon")
        .build()
        .expect("build server runtime")
}

#[allow(clippy::too_many_arguments)]
fn issue_cert(
    ca: &Ed25519KeyPair,
    peer_id: PeerId,
    cert_id: &str,
    label: &str,
    tier: NodeTrustTier,
    can_enroll: bool,
    issued_at_ms: u64,
    expires_at_ms: u64,
) -> SignedNodeCert {
    issue_root_node_cert(
        NodeCertClaims {
            cert_id: cert_id.to_owned(),
            peer_id,
            label: label.to_owned(),
            trust_tier: tier,
            can_enroll_ephemeral: can_enroll,
            allowed_projects: vec![ProjectSlug::parse("epsilon").unwrap()],
            delegation_depth: 0,
            issuer_cert_id: None,
            issued_at_ms,
            expires_at_ms,
        },
        ca,
    )
    .expect("issue root node cert")
}

fn start_local_daemon_server(
    rt: &tokio::runtime::Runtime,
    ca: &Ed25519KeyPair,
    server_key: &Ed25519KeyPair,
    server_cert: &SignedNodeCert,
) -> Arc<IrohBusTransport> {
    let mut cfg = IrohBusConfig::local_only(KeySource::InMemory(server_key.clone()));
    cfg.multi_scope_authorizer = Some(
        MultiScopeAuthorizer::new()
            .with_mesh_authorizer(MeshNodeAuthorizer::new(ca.public_key_hex())),
    );
    cfg.local_node_cert = Some(server_cert.clone());
    let transport = rt
        .block_on(IrohBusTransport::bind(cfg))
        .expect("bind local IrohBusTransport");
    Arc::new(transport)
}

#[derive(Default)]
struct CallbackRecorder {
    events: Mutex<Vec<MeshCallbackEvent>>,
}

impl CallbackRecorder {
    fn snapshot(&self) -> Vec<MeshCallbackEvent> {
        self.events.lock().expect("lock").clone()
    }

    fn wait_for<F>(&self, timeout: Duration, mut pred: F) -> Vec<MeshCallbackEvent>
    where
        F: FnMut(&[MeshCallbackEvent]) -> bool,
    {
        let deadline = std::time::Instant::now() + timeout;
        loop {
            let events = self.snapshot();
            if pred(&events) {
                return events;
            }
            if std::time::Instant::now() >= deadline {
                panic!(
                    "timed out waiting for callback condition; recorded events: {:#?}",
                    events
                );
            }
            std::thread::sleep(Duration::from_millis(15));
        }
    }
}

unsafe extern "C" fn record_callback(ctx: *mut c_void, event_json: *const c_char) {
    assert!(!ctx.is_null());
    assert!(!event_json.is_null());
    // SAFETY: `ctx` points to a live `CallbackRecorder` until handle free completes.
    let recorder = unsafe { &*(ctx as *const CallbackRecorder) };
    // SAFETY: `event_json` is a valid temporary NUL-terminated UTF-8 C string.
    let text = unsafe { CStr::from_ptr(event_json) }
        .to_str()
        .expect("callback UTF-8");
    let event: MeshCallbackEvent =
        serde_json::from_str(text).unwrap_or_else(|e| panic!("bad callback JSON ({e}): {text}"));
    recorder.events.lock().expect("lock").push(event);
}

/// Spawn a mock `/epsilon/rpc/1` daemon accept loop answering:
/// - `user_agent.status` -> `{status: "ready", node: <label>}`
/// - `session.prompt` -> `RpcError::INVALID_PARAMS` if `prompt` missing/empty, else `{accepted: true}`
/// - `events.subscribe` -> acknowledges with `after_seq` and streams `turn_text_delta` + `turn_completed`
///   (replaying `seq == 3` when `after_seq >= 2`!)
fn spawn_mock_daemon_loop(
    rt: &tokio::runtime::Runtime,
    server: Arc<IrohBusTransport>,
    node_label: &'static str,
) -> tokio::task::JoinHandle<()> {
    rt.spawn(async move {
        while let Some(inbound) = server.accept_rpc_stream().await {
            tokio::spawn(handle_mock_rpc_stream(inbound, node_label));
        }
    })
}

async fn handle_mock_rpc_stream(mut inbound: InboundRpcStream, node_label: &'static str) {
    let mut buf = Vec::new();
    let mut chunk = [0u8; 4096];
    loop {
        while let Some(pos) = buf.iter().position(|&b| b == b'\n') {
            let line: Vec<u8> = buf.drain(..=pos).collect();
            let trimmed = String::from_utf8_lossy(&line);
            let trimmed = trimmed.trim();
            if trimmed.is_empty() {
                continue;
            }
            let req: RpcRequest = match serde_json::from_str(trimmed) {
                Ok(r) => r,
                Err(_) => return,
            };

            let mut frames_to_send: Vec<ServerFrame> = Vec::new();
            match req.method.as_str() {
                "user_agent.status" => {
                    frames_to_send.push(ServerFrame::Response(RpcResponse::ok(
                        req.id,
                        json!({"status": "ready", "node": node_label}),
                    )));
                }
                "session.prompt" => {
                    let prompt = req
                        .params
                        .get("prompt")
                        .and_then(Value::as_str)
                        .unwrap_or("");
                    if prompt.trim().is_empty() {
                        frames_to_send.push(ServerFrame::Response(RpcResponse::err(
                            req.id,
                            RpcError::new(
                                RpcError::INVALID_PARAMS,
                                "prompt must be a non-empty string",
                            )
                            .with_data(json!({"field": "prompt"})),
                        )));
                    } else {
                        frames_to_send.push(ServerFrame::Response(RpcResponse::ok(
                            req.id,
                            json!({"accepted": true, "echo": prompt}),
                        )));
                    }
                }
                "events.subscribe" => {
                    let after_seq = req.params.get("after_seq").and_then(Value::as_u64);
                    frames_to_send.push(ServerFrame::Response(RpcResponse::ok(
                        req.id,
                        json!({
                            "subscribed": true,
                            "after_seq": after_seq,
                            "latest_seq": if after_seq.unwrap_or(0) >= 2 { 3 } else { 2 },
                        }),
                    )));
                    let sess = SessionId::from("sess-cos-1");
                    if after_seq.unwrap_or(0) < 2 {
                        frames_to_send.push(ServerFrame::event(EventEnvelope {
                            seq: 1,
                            scope: EventScope::Global,
                            event: DaemonEvent::TurnTextDelta {
                                session_id: sess.clone(),
                                delta: "Hello from ".to_owned(),
                            },
                        }));
                        frames_to_send.push(ServerFrame::event(EventEnvelope {
                            seq: 2,
                            scope: EventScope::Global,
                            event: DaemonEvent::TurnCompleted {
                                session_id: sess,
                                entry_id: EntryId::from("entry-2"),
                                usage: None,
                            },
                        }));
                    } else {
                        frames_to_send.push(ServerFrame::event(EventEnvelope {
                            seq: 3,
                            scope: EventScope::Global,
                            event: DaemonEvent::TurnTextDelta {
                                session_id: sess,
                                delta: "replayed after resume".to_owned(),
                            },
                        }));
                    }
                }
                other => {
                    frames_to_send.push(ServerFrame::Response(RpcResponse::err(
                        req.id,
                        RpcError::new(
                            RpcError::METHOD_NOT_FOUND,
                            format!("unknown method '{other}'"),
                        ),
                    )));
                }
            }

            for frame in frames_to_send {
                let mut wire = serde_json::to_string(&frame).expect("serialize ServerFrame");
                wire.push('\n');
                if inbound.send.write_all(wire.as_bytes()).await.is_err() {
                    return;
                }
            }
        }

        match inbound.recv.read(&mut chunk).await {
            Ok(Some(n)) => buf.extend_from_slice(&chunk[..n]),
            Ok(None) | Err(_) => break,
        }
    }
}

fn make_credentials(
    ca: &Ed25519KeyPair,
    ios_cert: SignedNodeCert,
    rv_url: Option<String>,
    rv_key_hex: Option<String>,
    peers: Vec<PairedPeerEntry>,
) -> MeshOwnerCredentialsV2 {
    MeshOwnerCredentialsV2 {
        version: 2,
        mesh_ca_public_key_hex: ca.public_key_hex(),
        owner_node_cert: ios_cert,
        rendezvous_url: rv_url,
        rendezvous_key_hex: rv_key_hex,
        known_peers: peers,
    }
}

// =============================================================================
// Test 1: Real Local `iroh` `/epsilon/rpc/1` E2E Streaming (C-ABI + Rust API)
// =============================================================================

#[test]
fn iroh_rpc_e2e_streaming_over_c_abi_and_rust_api_with_suspend_resume_replay() {
    let server_rt = build_server_rt();
    let ca = Ed25519KeyPair::generate();
    let daemon_key = Ed25519KeyPair::generate();
    let ios_key = Ed25519KeyPair::generate();
    let t0 = now_ms();

    let daemon_cert = issue_cert(
        &ca,
        daemon_key.peer_id(),
        "nc-orcrist-1",
        "orcrist",
        NodeTrustTier::DevServer,
        true,
        t0 - 10_000,
        t0 + 3_600_000,
    );
    let ios_cert = issue_cert(
        &ca,
        ios_key.peer_id(),
        "nc-iphone-1",
        "iPhone",
        NodeTrustTier::OwnerDevice,
        false,
        t0 - 10_000,
        t0 + 3_600_000,
    );

    let server = start_local_daemon_server(&server_rt, &ca, &daemon_key, &daemon_cert);
    let server_task = spawn_mock_daemon_loop(&server_rt, Arc::clone(&server), "orcrist");
    let daemon_addrs = server.current_direct_addrs();
    assert!(
        !daemon_addrs.is_empty(),
        "server must expose local UDP addr"
    );

    let recorder = Box::new(CallbackRecorder::default());
    let ctx_ptr = (&*recorder as *const CallbackRecorder) as *mut c_void;

    // 1. Create client via C-ABI with deterministic seed & local-only relay mode.
    let cfg_json = json!({
        "seed_hex": hex::encode(ios_key.secret_bytes()),
        "relay_mode": "local",
    })
    .to_string();
    let c_cfg = cstr(&cfg_json);
    let mut handle: *mut EpsilonMeshClient = ptr::null_mut();
    let created = take_json(unsafe {
        epsilon_mobile_mesh_create(c_cfg.as_ptr(), Some(record_callback), ctx_ptr, &mut handle)
    });
    assert_eq!(created["ok"], true, "create failed: {created}");
    assert!(!handle.is_null());
    assert_eq!(
        created["data"]["owner_identity"]["peer_id"],
        ios_key.peer_id().as_str()
    );
    assert_eq!(
        created["data"]["owner_identity"]["public_key_hex"],
        ios_key.public_key_hex()
    );

    // 2. Apply credentials via C-ABI.
    let creds = make_credentials(
        &ca,
        ios_cert.clone(),
        None,
        None,
        vec![PairedPeerEntry {
            peer_id: daemon_key.peer_id(),
            label: "orcrist".to_owned(),
            trust_tier: NodeTrustTier::DevServer,
            direct_addrs: daemon_addrs.clone(),
            relay_url: None,
            cert: daemon_cert.clone(),
            endpoint_epoch_ms: t0,
        }],
    );
    let c_creds = cstr(&serde_json::to_string(&creds).unwrap());
    let applied =
        take_json(unsafe { epsilon_mobile_mesh_apply_credentials(handle, c_creds.as_ptr()) });
    assert_eq!(applied["ok"], true, "apply_credentials failed: {applied}");
    assert_eq!(applied["data"]["peer_count"], 1);
    assert_eq!(applied["data"]["rendezvous_configured"], false);

    // 3. Resume -> notify_network_change -> connect_peer via C-ABI.
    let resumed = take_json(unsafe { epsilon_mobile_mesh_resume(handle) });
    assert_eq!(resumed["ok"], true);
    assert_eq!(resumed["data"]["running"], true);

    let net_chg = take_json(unsafe { epsilon_mobile_mesh_notify_network_change(handle) });
    assert_eq!(net_chg["ok"], true);
    assert_eq!(net_chg["data"]["notified"], true);

    let c_peer = cstr(daemon_key.peer_id().as_str());
    let connected = take_json(unsafe { epsilon_mobile_mesh_connect_peer(handle, c_peer.as_ptr()) });
    assert_eq!(connected["ok"], true, "connect_peer failed: {connected}");
    assert_eq!(connected["data"]["transport_path"], "direct_quic");
    assert!(connected["data"]["rtt_ms"].as_u64().is_some());

    // 4. Subscribe to events (after_seq = -1 => None) and verify ordered streaming callbacks!
    let c_scope = cstr(&json!({"kind": "global"}).to_string());
    let sub = take_json(unsafe {
        epsilon_mobile_mesh_subscribe_events(handle, c_peer.as_ptr(), c_scope.as_ptr(), -1)
    });
    assert_eq!(sub["ok"], true, "subscribe_events failed: {sub}");
    assert_eq!(sub["data"]["subscribed"], true);

    let events = recorder.wait_for(Duration::from_secs(5), |evs| {
        evs.iter()
            .filter(|e| matches!(e, MeshCallbackEvent::DaemonEvent { .. }))
            .count()
            >= 2
    });
    assert!(
        events.iter().any(|e| matches!(
            e,
            MeshCallbackEvent::ConnectionState { state, transport_path, rtt_ms, .. }
            if state == "connected" && transport_path == "direct_quic" && rtt_ms.is_some()
        )),
        "expected connected direct_quic ConnectionState callback: {events:#?}"
    );
    let daemon_evs: Vec<(u64, &str)> = events
        .iter()
        .filter_map(|e| match e {
            MeshCallbackEvent::DaemonEvent {
                seq, event_type, ..
            } => Some((*seq, event_type.as_str())),
            _ => None,
        })
        .collect();
    assert_eq!(
        daemon_evs,
        vec![(1, "turn_text_delta"), (2, "turn_completed")]
    );

    // 5. Execute RPCs over the multiplexed stream: success AND faithful RpcError propagation!
    let c_status_m = cstr("user_agent.status");
    let c_empty_p = cstr("{}");
    let status_res = take_json(unsafe {
        epsilon_mobile_mesh_rpc_call(
            handle,
            c_peer.as_ptr(),
            c_status_m.as_ptr(),
            c_empty_p.as_ptr(),
            5_000,
        )
    });
    assert_eq!(status_res["ok"], true);
    assert_eq!(status_res["data"]["status"], "ready");
    assert_eq!(status_res["data"]["node"], "orcrist");

    let c_prompt_m = cstr("session.prompt");
    let c_bad_p = cstr(&json!({"prompt": ""}).to_string());
    let rpc_err_res = take_json(unsafe {
        epsilon_mobile_mesh_rpc_call(
            handle,
            c_peer.as_ptr(),
            c_prompt_m.as_ptr(),
            c_bad_p.as_ptr(),
            5_000,
        )
    });
    assert_eq!(rpc_err_res["ok"], false, "RpcError must NEVER be swallowed");
    assert_eq!(rpc_err_res["error"]["code"], "rpc_error");
    assert_eq!(rpc_err_res["error"]["rpc_code"], RpcError::INVALID_PARAMS);
    assert!(
        rpc_err_res["error"]["message"]
            .as_str()
            .unwrap()
            .contains("prompt must be a non-empty string")
    );
    assert_eq!(rpc_err_res["error"]["data"]["field"], "prompt");

    // Verify telemetry reports live direct_quic + last_seen_seq == 2.
    let tel = take_json(unsafe { epsilon_mobile_mesh_peer_telemetry(handle, c_peer.as_ptr()) });
    assert_eq!(tel["ok"], true);
    assert_eq!(tel["data"]["state"], "connected");
    assert_eq!(tel["data"]["transport_path"], "direct_quic");
    assert_eq!(tel["data"]["last_seen_seq"], 2);

    // Verify owner approval signing via mesh handle works and passes verification.
    let approval_req = json!({
        "approval_id": "appr-mesh-1",
        "dispatch_id": "disp-mesh-1",
        "payload_sha256_hex": "aa".repeat(32),
        "target_peer_id": daemon_key.peer_id().as_str(),
        "decision": ApprovalDecisionKind::ApproveOnce,
        "reason": "ship it",
        "issued_at_ms": t0,
        "expires_at_ms": t0 + 60_000,
    });
    let c_appr = cstr(&approval_req.to_string());
    let signed_appr =
        take_json(unsafe { epsilon_mobile_mesh_sign_approval(handle, c_appr.as_ptr()) });
    assert_eq!(signed_appr["ok"], true);
    let c_dec = cstr(&signed_appr["data"]["decision"].to_string());
    let c_pk = cstr(&ios_key.public_key_hex());
    let verified = take_json(unsafe {
        epsilon_mobile_verify_approval(c_dec.as_ptr(), c_pk.as_ptr(), t0 + 1_000)
    });
    assert_eq!(verified["ok"], true);

    // 6. Test suspend() -> resume() -> reconnect -> subscribe(-1) preserves last_seen_seq == 2 for lossless replay!
    let suspended = take_json(unsafe { epsilon_mobile_mesh_suspend(handle) });
    assert_eq!(suspended["ok"], true);
    assert_eq!(suspended["data"]["running"], false);

    // Calling connect_peer while suspended fails closed cleanly.
    let while_susp =
        take_json(unsafe { epsilon_mobile_mesh_connect_peer(handle, c_peer.as_ptr()) });
    assert_eq!(while_susp["ok"], false);
    assert_eq!(while_susp["error"]["code"], "not_connected");

    // Resume, reconnect, re-subscribe with after_seq = -1 (uses preserved last_seen_seq == 2!).
    let resumed2 = take_json(unsafe { epsilon_mobile_mesh_resume(handle) });
    assert_eq!(resumed2["ok"], true);
    let reconn = take_json(unsafe { epsilon_mobile_mesh_connect_peer(handle, c_peer.as_ptr()) });
    assert_eq!(reconn["ok"], true);

    let sub2 = take_json(unsafe {
        epsilon_mobile_mesh_subscribe_events(handle, c_peer.as_ptr(), c_scope.as_ptr(), -1)
    });
    assert_eq!(sub2["ok"], true);
    assert_eq!(
        sub2["data"]["after_seq"], 2,
        "suspend->resume MUST preserve last_seen_seq=2 for lossless replay"
    );

    let events_after = recorder.wait_for(Duration::from_secs(5), |evs| {
        evs.iter().any(|e| {
            matches!(
                e,
                MeshCallbackEvent::DaemonEvent { seq: 3, event_type, .. }
                if event_type == "turn_text_delta"
            )
        })
    });
    assert!(events_after.iter().any(|e| matches!(
        e,
        MeshCallbackEvent::DaemonEvent { seq: 3, event_json, .. }
        if event_json.contains("replayed after resume")
    )));

    // Unsubscribe & disconnect cleanly.
    let unsub =
        take_json(unsafe { epsilon_mobile_mesh_unsubscribe_events(handle, c_peer.as_ptr()) });
    assert_eq!(unsub["ok"], true);
    assert_eq!(unsub["data"]["last_seen_seq"], 3);

    let disconn =
        take_json(unsafe { epsilon_mobile_mesh_disconnect_peer(handle, c_peer.as_ptr()) });
    assert_eq!(disconn["ok"], true);
    assert_eq!(disconn["data"]["disconnected"], true);

    // Free C handle BEFORE dropping `recorder` — proves zero UAF on callback_ctx!
    unsafe { epsilon_mobile_mesh_handle_free(handle) };
    drop(recorder);

    // 7. Also verify direct Rust API end-to-end!
    let (rust_client, rust_created) = MobileMeshClient::create(
        &json!({
            "seed_hex": hex::encode(ios_key.secret_bytes()),
            "relay_mode": "local",
        })
        .to_string(),
        None,
        ptr::null_mut(),
    )
    .expect("rust create");
    assert_eq!(
        rust_created.owner_identity.peer_id,
        ios_key.peer_id().as_str()
    );
    rust_client
        .apply_credentials(&serde_json::to_string(&creds).unwrap())
        .expect("rust apply_credentials");
    rust_client.resume().expect("rust resume");
    let info = rust_client
        .connect_peer(daemon_key.peer_id().as_str())
        .expect("rust connect_peer");
    assert_eq!(info.transport_path, "direct_quic");
    let out = rust_client
        .rpc_call(
            daemon_key.peer_id().as_str(),
            "session.prompt",
            &json!({"prompt": "hi rust api"}).to_string(),
            5_000,
        )
        .expect("rust rpc_call");
    assert_eq!(out["accepted"], true);
    assert_eq!(out["echo"], "hi rust api");
    rust_client.suspend().expect("rust suspend");
    drop(rust_client);

    server_task.abort();
    server_rt
        .block_on(server.shutdown())
        .expect("server shutdown");
}

// =============================================================================
// Test 2: Stale UDP Port Rotation -> /v2 ContactCard Automatic Recovery + ZK Audit
// =============================================================================

#[test]
fn stale_udp_port_rotation_recovers_via_v2_contact_card_with_zero_knowledge_storage() {
    let server_rt = build_server_rt();
    let ca = Ed25519KeyPair::generate();
    let node_key = Ed25519KeyPair::generate();
    let ios_key = Ed25519KeyPair::generate();
    let rv_key = MeshRendezvousKey::from_bytes([0x42; 32]);
    let rv_key_hex = hex::encode(rv_key.as_bytes());
    let t0 = now_ms();

    let node_cert = issue_cert(
        &ca,
        node_key.peer_id(),
        "nc-node-rot",
        "orcrist",
        NodeTrustTier::DevServer,
        true,
        t0 - 10_000,
        t0 + 3_600_000,
    );
    let ios_cert = issue_cert(
        &ca,
        ios_key.peer_id(),
        "nc-ios-rot",
        "iPhone",
        NodeTrustTier::OwnerDevice,
        false,
        t0 - 10_000,
        t0 + 3_600_000,
    );

    let rv_server = server_rt
        .block_on(RendezvousServer::bind_loopback())
        .expect("bind loopback RendezvousServer");
    let rv_url = rv_server.base_url();

    // Server #1 on initial ephemeral UDP port P1.
    let server1 = start_local_daemon_server(&server_rt, &ca, &node_key, &node_cert);
    let task1 = spawn_mock_daemon_loop(&server_rt, Arc::clone(&server1), "orcrist-p1");
    let p1_addrs = server1.current_direct_addrs();

    let recorder = Box::new(CallbackRecorder::default());
    let ctx_ptr = (&*recorder as *const CallbackRecorder) as *mut c_void;

    let cfg_json = json!({
        "seed_hex": hex::encode(ios_key.secret_bytes()),
        "relay_mode": "local",
        "stage1_timeout_ms": 2000,
        "stage2_timeout_ms": 5000,
    })
    .to_string();
    let c_cfg = cstr(&cfg_json);
    let mut handle: *mut EpsilonMeshClient = ptr::null_mut();
    let created = take_json(unsafe {
        epsilon_mobile_mesh_create(c_cfg.as_ptr(), Some(record_callback), ctx_ptr, &mut handle)
    });
    assert_eq!(created["ok"], true);

    let creds = make_credentials(
        &ca,
        ios_cert,
        Some(rv_url.clone()),
        Some(rv_key_hex),
        vec![PairedPeerEntry {
            peer_id: node_key.peer_id(),
            label: "orcrist".to_owned(),
            trust_tier: NodeTrustTier::DevServer,
            direct_addrs: p1_addrs.clone(),
            relay_url: None,
            cert: node_cert.clone(),
            endpoint_epoch_ms: t0,
        }],
    );
    let c_creds = cstr(&serde_json::to_string(&creds).unwrap());
    assert_eq!(
        take_json(unsafe { epsilon_mobile_mesh_apply_credentials(handle, c_creds.as_ptr()) })["ok"],
        true
    );
    assert_eq!(
        take_json(unsafe { epsilon_mobile_mesh_resume(handle) })["ok"],
        true
    );

    let c_peer = cstr(node_key.peer_id().as_str());
    let conn1 = take_json(unsafe { epsilon_mobile_mesh_connect_peer(handle, c_peer.as_ptr()) });
    assert_eq!(conn1["ok"], true);

    let c_status_m = cstr("user_agent.status");
    let c_empty_p = cstr("{}");
    let r1 = take_json(unsafe {
        epsilon_mobile_mesh_rpc_call(
            handle,
            c_peer.as_ptr(),
            c_status_m.as_ptr(),
            c_empty_p.as_ptr(),
            5_000,
        )
    });
    assert_eq!(r1["ok"], true);
    assert_eq!(r1["data"]["node"], "orcrist-p1");

    // Stop Server #1 & disconnect client so cached P1 is now dead!
    let _ = take_json(unsafe { epsilon_mobile_mesh_disconnect_peer(handle, c_peer.as_ptr()) });
    task1.abort();
    server_rt
        .block_on(server1.shutdown())
        .expect("shutdown server1");

    // Start Server #2 (same key/cert!) on NEW ephemeral UDP port P2 != P1.
    let server2 = start_local_daemon_server(&server_rt, &ca, &node_key, &node_cert);
    let task2 = spawn_mock_daemon_loop(&server_rt, Arc::clone(&server2), "orcrist-p2");
    let p2_addrs = server2.current_direct_addrs();
    assert_ne!(
        p1_addrs, p2_addrs,
        "server2 must bind a new ephemeral UDP port"
    );

    // Publish signed AEAD-encrypted /v2 ContactCard for Server #2 with ts_ms > t0.
    let card_ts = now_ms().max(t0 + 5_000);
    let card = sign_contact_card(
        ContactCard {
            version: RENDEZVOUS_V2_VERSION,
            peer_id: node_key.peer_id(),
            direct_addrs: p2_addrs.clone(),
            relay_url: None,
            ts_ms: card_ts,
            expires_at_ms: card_ts + 300_000,
            signature_hex: String::new(),
        },
        &node_key,
    )
    .expect("sign ContactCard");
    let writer_seed = derive_contact_slot_writer_seed(&node_key.secret_bytes());
    let writer_key = Ed25519KeyPair::from_secret_bytes(&writer_seed);
    let nonce = ChaCha20Poly1305Cipher::try_generate_nonce().unwrap();
    let sealed_card = seal_contact_card(
        &rv_key,
        &ca.public_key_hex(),
        &card,
        &writer_key.public_key_hex(),
        &writer_key,
        card_ts,
        300_000,
        nonce,
    )
    .expect("seal ContactCard");

    let rv_client = RendezvousClient::new(&rv_url).expect("RendezvousClient");
    server_rt
        .block_on(rv_client.publish_contact_card(&sealed_card))
        .expect("publish ContactCard");

    // Client dials again: cached P1 fails Stage 1 -> Stage 2 fetches & verifies ContactCard ->
    // immediately dials direct QUIC to P2 and completes RPC!
    let conn2 = take_json(unsafe { epsilon_mobile_mesh_connect_peer(handle, c_peer.as_ptr()) });
    assert_eq!(
        conn2["ok"], true,
        "Stage 2 ContactCard recovery failed: {conn2}"
    );
    assert_eq!(conn2["data"]["transport_path"], "direct_quic");

    let r2 = take_json(unsafe {
        epsilon_mobile_mesh_rpc_call(
            handle,
            c_peer.as_ptr(),
            c_status_m.as_ptr(),
            c_empty_p.as_ptr(),
            5_000,
        )
    });
    assert_eq!(r2["ok"], true);
    assert_eq!(r2["data"]["node"], "orcrist-p2");

    // Verify callback emitted fetching_contact_card + peer_endpoints_updated!
    let recorded = recorder.wait_for(Duration::from_secs(3), |evs| {
        evs.iter()
            .any(|e| matches!(e, MeshCallbackEvent::PeerEndpointsUpdated { direct_addrs, .. } if *direct_addrs == p2_addrs))
    });
    assert!(recorded.iter().any(|e| matches!(
        e,
        MeshCallbackEvent::ConnectionState { phase: Some(p), .. } if p == "fetching_contact_card"
    )));

    // Zero-Knowledge audit: RendezvousServer raw storage MUST contain ZERO plaintext peer IDs or IP:port addrs!
    let raw_bytes = rv_server.inspect_raw_storage_bytes();
    let raw_text = String::from_utf8_lossy(&raw_bytes);
    assert!(!raw_text.contains(node_key.peer_id().as_str()));
    assert!(!raw_text.contains(ios_key.peer_id().as_str()));
    for addr in p1_addrs.iter().chain(p2_addrs.iter()) {
        assert!(
            !raw_text.contains(addr),
            "plaintext addr '{addr}' leaked into RendezvousServer raw storage!"
        );
    }

    unsafe { epsilon_mobile_mesh_handle_free(handle) };
    drop(recorder);
    task2.abort();
    server_rt
        .block_on(server2.shutdown())
        .expect("shutdown server2");
    server_rt.block_on(rv_server.shutdown());
}

// =============================================================================
// Test 3: Offline Note Round-Trip + Per-Note Isolation + Zero-Knowledge Audit
// =============================================================================

#[test]
fn offline_note_round_trip_and_per_note_isolation() {
    let server_rt = build_server_rt();
    let ca = Ed25519KeyPair::generate();
    let node_key = Ed25519KeyPair::generate();
    let ios_key = Ed25519KeyPair::generate();
    let rogue_key = Ed25519KeyPair::generate();
    let rv_key = MeshRendezvousKey::from_bytes([0x99; 32]);
    let rv_key_hex = hex::encode(rv_key.as_bytes());
    let t0 = now_ms();

    let node_cert = issue_cert(
        &ca,
        node_key.peer_id(),
        "nc-node-note",
        "orcrist",
        NodeTrustTier::DevServer,
        true,
        t0 - 10_000,
        t0 + 3_600_000,
    );
    let ios_cert = issue_cert(
        &ca,
        ios_key.peer_id(),
        "nc-ios-note",
        "iPhone",
        NodeTrustTier::OwnerDevice,
        false,
        t0 - 10_000,
        t0 + 3_600_000,
    );

    let rv_server = server_rt
        .block_on(RendezvousServer::bind_loopback())
        .expect("bind loopback RendezvousServer");
    let rv_url = rv_server.base_url();
    let rv_client = RendezvousClient::new(&rv_url).expect("RendezvousClient");

    let recorder = Box::new(CallbackRecorder::default());
    let ctx_ptr = (&*recorder as *const CallbackRecorder) as *mut c_void;

    let c_cfg = cstr(
        &json!({
            "seed_hex": hex::encode(ios_key.secret_bytes()),
            "relay_mode": "local",
        })
        .to_string(),
    );
    let mut handle: *mut EpsilonMeshClient = ptr::null_mut();
    assert_eq!(
        take_json(unsafe {
            epsilon_mobile_mesh_create(c_cfg.as_ptr(), Some(record_callback), ctx_ptr, &mut handle)
        })["ok"],
        true
    );

    let creds = make_credentials(
        &ca,
        ios_cert,
        Some(rv_url.clone()),
        Some(rv_key_hex),
        vec![PairedPeerEntry {
            peer_id: node_key.peer_id(),
            label: "orcrist".to_owned(),
            trust_tier: NodeTrustTier::DevServer,
            direct_addrs: vec!["127.0.0.1:19999".to_owned()],
            relay_url: None,
            cert: node_cert,
            endpoint_epoch_ms: t0,
        }],
    );
    let c_creds = cstr(&serde_json::to_string(&creds).unwrap());
    assert_eq!(
        take_json(unsafe { epsilon_mobile_mesh_apply_credentials(handle, c_creds.as_ptr()) })["ok"],
        true
    );

    // 1. iPhone sends OfflineNotePayload::PendingIntent to node via C-ABI.
    let intent_payload = OfflineNotePayload::PendingIntent(PendingIntentNote {
        intent_id: "intent-offline-42".to_owned(),
        project: Some(ProjectSlug::parse("epsilon").unwrap()),
        action: PendingIntentKind::UserAgentPrompt {
            prompt: "Summarize overnight CI runs".to_owned(),
        },
    });
    let c_target = cstr(node_key.peer_id().as_str());
    let c_payload = cstr(&serde_json::to_string(&intent_payload).unwrap());
    let sent = take_json(unsafe {
        epsilon_mobile_mesh_send_offline_note(
            handle,
            c_target.as_ptr(),
            c_payload.as_ptr(),
            300_000,
        )
    });
    assert_eq!(sent["ok"], true, "send_offline_note failed: {sent}");
    assert_eq!(sent["data"]["seq"], 1);
    let sent_note_id = sent["data"]["note_id"].as_str().unwrap().to_owned();

    // Node drains its opaque mailbox and opens + verifies the PendingIntent note!
    let node_mailbox =
        derive_note_mailbox_id(&rv_key, &ca.public_key_hex(), &node_key.peer_id()).unwrap();
    let drained_by_node = server_rt
        .block_on(rv_client.drain_offline_notes(&node_mailbox, 0))
        .expect("node drain");
    assert_eq!(drained_by_node.len(), 1);
    let verified_intent = open_and_verify_offline_note(
        &rv_key,
        &ca.public_key_hex(),
        &node_key.peer_id(),
        &drained_by_node[0].envelope,
        now_ms(),
        &Ed25519Verifier,
    )
    .expect("node open & verify PendingIntent");
    assert_eq!(verified_intent.note_id, sent_note_id);
    assert_eq!(verified_intent.sender_peer, ios_key.peer_id());
    assert_eq!(verified_intent.payload, intent_payload);

    // 2. Node sends a valid SyncWakeup AND an unauthorized rogue sender posts a note to iPhone's
    //    mailbox -> iPhone drains with strict per-note isolation!
    let rogue_note = sign_offline_note(
        OfflineNote {
            version: RENDEZVOUS_V2_VERSION,
            note_id: "rogue-note-1".to_owned(),
            sender_peer: rogue_key.peer_id(),
            recipient_peer: ios_key.peer_id(),
            created_at_ms: t0,
            expires_at_ms: t0 + 300_000,
            payload: OfflineNotePayload::SyncWakeup(SyncWakeupNote {
                reason: SyncWakeupReason::InboxUrgent,
                swarm_id: None,
                project: None,
                cursor_hint: None,
                approval_hint: None,
            }),
            signature_hex: String::new(),
        },
        &rogue_key,
    )
    .unwrap();
    let rogue_sealed = seal_offline_note(
        &rv_key,
        &ca.public_key_hex(),
        &rogue_note,
        300_000,
        ChaCha20Poly1305Cipher::try_generate_nonce().unwrap(),
    )
    .unwrap();
    server_rt
        .block_on(rv_client.leave_offline_note(&rogue_sealed))
        .expect("post rogue note");

    let wakeup_payload = OfflineNotePayload::SyncWakeup(SyncWakeupNote {
        reason: SyncWakeupReason::BoardSync,
        swarm_id: Some(SwarmId::from("sw-ios")),
        project: Some(ProjectSlug::parse("epsilon").unwrap()),
        cursor_hint: Some(77),
        approval_hint: None,
    });
    let valid_wakeup = sign_offline_note(
        OfflineNote {
            version: RENDEZVOUS_V2_VERSION,
            note_id: "wakeup-node-1".to_owned(),
            sender_peer: node_key.peer_id(),
            recipient_peer: ios_key.peer_id(),
            created_at_ms: t0,
            expires_at_ms: t0 + 300_000,
            payload: wakeup_payload.clone(),
            signature_hex: String::new(),
        },
        &node_key,
    )
    .unwrap();
    let valid_sealed = seal_offline_note(
        &rv_key,
        &ca.public_key_hex(),
        &valid_wakeup,
        300_000,
        ChaCha20Poly1305Cipher::try_generate_nonce().unwrap(),
    )
    .unwrap();
    server_rt
        .block_on(rv_client.leave_offline_note(&valid_sealed))
        .expect("post valid wakeup");

    let drained_ios = take_json(unsafe { epsilon_mobile_mesh_drain_offline_notes(handle, 0) });
    assert_eq!(drained_ios["ok"], true, "drain failed: {drained_ios}");
    assert_eq!(drained_ios["data"]["next_seq"], 2);
    assert_eq!(drained_ios["data"]["rejected_count"], 1);
    let notes = drained_ios["data"]["notes"].as_array().unwrap();
    assert_eq!(notes.len(), 1);
    assert_eq!(notes[0]["seq"], 2);
    assert_eq!(notes[0]["note"]["note_id"], "wakeup-node-1");

    // Callback emitted OfflineNotesDrained!
    recorder.wait_for(Duration::from_secs(3), |evs| {
        evs.iter().any(|e| {
            matches!(
                e,
                MeshCallbackEvent::OfflineNotesDrained { next_seq: 2, notes_json }
                if notes_json.contains("wakeup-node-1")
            )
        })
    });

    // Zero-knowledge audit: ZERO plaintext prompts, note IDs, or peer IDs in raw storage!
    let raw_bytes = rv_server.inspect_raw_storage_bytes();
    let raw_text = String::from_utf8_lossy(&raw_bytes);
    assert!(!raw_text.contains("Summarize overnight CI runs"));
    assert!(!raw_text.contains("intent-offline-42"));
    assert!(!raw_text.contains("wakeup-node-1"));
    assert!(!raw_text.contains(node_key.peer_id().as_str()));
    assert!(!raw_text.contains(ios_key.peer_id().as_str()));

    unsafe { epsilon_mobile_mesh_handle_free(handle) };
    drop(recorder);
    server_rt.block_on(rv_server.shutdown());
}

// =============================================================================
// Test 4: Live Revocation Terminal State Test
// =============================================================================

#[test]
fn live_revocation_transitions_peer_to_terminal_revoked_and_blocks_reconnect() {
    let server_rt = build_server_rt();
    let ca = Ed25519KeyPair::generate();
    let daemon_key = Ed25519KeyPair::generate();
    let ios_key = Ed25519KeyPair::generate();
    let t0 = now_ms();

    let daemon_cert = issue_cert(
        &ca,
        daemon_key.peer_id(),
        "nc-orcrist-rev",
        "orcrist",
        NodeTrustTier::DevServer,
        true,
        t0 - 10_000,
        t0 + 3_600_000,
    );
    let ios_cert = issue_cert(
        &ca,
        ios_key.peer_id(),
        "nc-ios-rev",
        "iPhone",
        NodeTrustTier::OwnerDevice,
        false,
        t0 - 10_000,
        t0 + 3_600_000,
    );

    let server = start_local_daemon_server(&server_rt, &ca, &daemon_key, &daemon_cert);
    let server_task = spawn_mock_daemon_loop(&server_rt, Arc::clone(&server), "orcrist-rev");
    let daemon_addrs = server.current_direct_addrs();

    let recorder = Box::new(CallbackRecorder::default());
    let ctx_ptr = (&*recorder as *const CallbackRecorder) as *mut c_void;

    let c_cfg = cstr(
        &json!({
            "seed_hex": hex::encode(ios_key.secret_bytes()),
            "relay_mode": "local",
        })
        .to_string(),
    );
    let mut handle: *mut EpsilonMeshClient = ptr::null_mut();
    assert_eq!(
        take_json(unsafe {
            epsilon_mobile_mesh_create(c_cfg.as_ptr(), Some(record_callback), ctx_ptr, &mut handle)
        })["ok"],
        true
    );

    let creds = make_credentials(
        &ca,
        ios_cert,
        None,
        None,
        vec![PairedPeerEntry {
            peer_id: daemon_key.peer_id(),
            label: "orcrist".to_owned(),
            trust_tier: NodeTrustTier::DevServer,
            direct_addrs: daemon_addrs,
            relay_url: None,
            cert: daemon_cert,
            endpoint_epoch_ms: t0,
        }],
    );
    let c_creds = cstr(&serde_json::to_string(&creds).unwrap());
    assert_eq!(
        take_json(unsafe { epsilon_mobile_mesh_apply_credentials(handle, c_creds.as_ptr()) })["ok"],
        true
    );
    assert_eq!(
        take_json(unsafe { epsilon_mobile_mesh_resume(handle) })["ok"],
        true
    );

    let c_peer = cstr(daemon_key.peer_id().as_str());
    assert_eq!(
        take_json(unsafe { epsilon_mobile_mesh_connect_peer(handle, c_peer.as_ptr()) })["ok"],
        true
    );

    // Server revokes the iOS peer while the /epsilon/rpc/1 stream is active!
    server
        .revoke_mesh_peer(ios_key.peer_id())
        .expect("revoke_mesh_peer");

    // Client callback MUST receive terminal `revoked` state!
    recorder.wait_for(Duration::from_secs(5), |evs| {
        evs.iter().any(|e| {
            matches!(
                e,
                MeshCallbackEvent::ConnectionState { state, .. } if state == "revoked"
            )
        })
    });

    // Telemetry reports `revoked`.
    let tel = take_json(unsafe { epsilon_mobile_mesh_peer_telemetry(handle, c_peer.as_ptr()) });
    assert_eq!(tel["ok"], true);
    assert_eq!(tel["data"]["state"], "revoked");

    // Subsequent connect_peer AND rpc_call MUST fail closed with `"revoked"`!
    let reconn = take_json(unsafe { epsilon_mobile_mesh_connect_peer(handle, c_peer.as_ptr()) });
    assert_eq!(reconn["ok"], false);
    assert_eq!(reconn["error"]["code"], "revoked");

    let c_m = cstr("user_agent.status");
    let c_p = cstr("{}");
    let rpc_res = take_json(unsafe {
        epsilon_mobile_mesh_rpc_call(handle, c_peer.as_ptr(), c_m.as_ptr(), c_p.as_ptr(), 3_000)
    });
    assert_eq!(rpc_res["ok"], false);
    assert_eq!(rpc_res["error"]["code"], "revoked");

    unsafe { epsilon_mobile_mesh_handle_free(handle) };
    drop(recorder);
    server_task.abort();
    server_rt.block_on(server.shutdown()).expect("shutdown");
}

// =============================================================================
// Test 5: High-Risk Fail-Closed Security Tests (ADR 0015) + Additive Projections
// =============================================================================

#[test]
fn fail_closed_security_invariants_for_certs_handshake_contact_cards_and_pairing_v2() {
    let server_rt = build_server_rt();
    let ca = Ed25519KeyPair::generate();
    let rogue_ca = Ed25519KeyPair::generate();
    let ios_key = Ed25519KeyPair::generate();
    let other_key = Ed25519KeyPair::generate();
    let daemon_key = Ed25519KeyPair::generate();
    let t0 = now_ms();

    let valid_daemon_cert = issue_cert(
        &ca,
        daemon_key.peer_id(),
        "nc-dev-sec",
        "orcrist",
        NodeTrustTier::DevServer,
        true,
        t0 - 10_000,
        t0 + 3_600_000,
    );
    let valid_ios_cert = issue_cert(
        &ca,
        ios_key.peer_id(),
        "nc-ios-sec",
        "iPhone",
        NodeTrustTier::OwnerDevice,
        false,
        t0 - 10_000,
        t0 + 3_600_000,
    );

    let (client, _) = MobileMeshClient::create(
        &json!({
            "seed_hex": hex::encode(ios_key.secret_bytes()),
            "relay_mode": "local",
            "stage1_timeout_ms": 1500,
        })
        .to_string(),
        None,
        ptr::null_mut(),
    )
    .expect("create client");

    // 5a. Tampered owner_node_cert signature -> rejected.
    let mut tampered = valid_ios_cert.clone();
    tampered.claims.label = "evil-tampered".to_owned();
    let creds_tampered = make_credentials(&ca, tampered, None, None, vec![]);
    assert!(
        client
            .apply_credentials(&serde_json::to_string(&creds_tampered).unwrap())
            .is_err(),
        "tampered owner_node_cert MUST fail closed"
    );

    // 5b. Owner cert bound to wrong peer_id -> rejected.
    let wrong_peer_cert = issue_cert(
        &ca,
        other_key.peer_id(),
        "nc-ios-wrong",
        "OtherPhone",
        NodeTrustTier::OwnerDevice,
        false,
        t0 - 10_000,
        t0 + 3_600_000,
    );
    let creds_wrong_peer = make_credentials(&ca, wrong_peer_cert, None, None, vec![]);
    assert!(
        client
            .apply_credentials(&serde_json::to_string(&creds_wrong_peer).unwrap())
            .is_err(),
        "cert bound to wrong peer_id MUST fail closed"
    );

    // 5c. Non-OwnerDevice cert (DevServer / EphemeralVm) -> rejected.
    let dev_as_owner = issue_cert(
        &ca,
        ios_key.peer_id(),
        "nc-dev-not-owner",
        "DevBox",
        NodeTrustTier::DevServer,
        false,
        t0 - 10_000,
        t0 + 3_600_000,
    );
    let creds_dev_tier = make_credentials(&ca, dev_as_owner, None, None, vec![]);
    assert!(
        client
            .apply_credentials(&serde_json::to_string(&creds_dev_tier).unwrap())
            .is_err(),
        "DevServer cert MUST NOT be accepted as owner_node_cert"
    );

    let vm_as_owner = issue_cert(
        &ca,
        ios_key.peer_id(),
        "nc-vm-not-owner",
        "VmWorker",
        NodeTrustTier::EphemeralVm,
        false,
        t0 - 10_000,
        t0 + 3_600_000,
    );
    let creds_vm_tier = make_credentials(&ca, vm_as_owner, None, None, vec![]);
    assert!(
        client
            .apply_credentials(&serde_json::to_string(&creds_vm_tier).unwrap())
            .is_err(),
        "EphemeralVm cert MUST NOT be accepted as owner_node_cert"
    );

    // 5d. Depth-1 delegated cert -> rejected as owner_node_cert!
    let depth1_cert = issue_delegated_ephemeral_cert(
        NodeCertClaims {
            cert_id: "nc-depth1-ios".to_owned(),
            peer_id: ios_key.peer_id(),
            label: "delegated".to_owned(),
            trust_tier: NodeTrustTier::EphemeralVm,
            can_enroll_ephemeral: false,
            allowed_projects: vec![ProjectSlug::parse("epsilon").unwrap()],
            delegation_depth: 1,
            issuer_cert_id: Some(valid_daemon_cert.claims.cert_id.clone()),
            issued_at_ms: t0 - 5_000,
            expires_at_ms: t0 + 1_000_000,
        },
        &valid_daemon_cert,
        &daemon_key,
        &ca.public_key_hex(),
        t0,
        &Ed25519Verifier,
    )
    .expect("issue depth-1 cert");
    let creds_depth1 = make_credentials(&ca, depth1_cert, None, None, vec![]);
    assert!(
        client
            .apply_credentials(&serde_json::to_string(&creds_depth1).unwrap())
            .is_err(),
        "depth-1 delegated cert MUST fail closed as owner_node_cert"
    );

    // 5e. Expired owner_node_cert -> rejected!
    let expired_cert = issue_cert(
        &ca,
        ios_key.peer_id(),
        "nc-ios-expired",
        "iPhone",
        NodeTrustTier::OwnerDevice,
        false,
        t0 - 100_000,
        t0 - 1_000,
    );
    let creds_expired = make_credentials(&ca, expired_cert, None, None, vec![]);
    assert!(
        client
            .apply_credentials(&serde_json::to_string(&creds_expired).unwrap())
            .is_err(),
        "expired owner_node_cert MUST fail closed"
    );

    // 5f. Remote non-HTTPS rendezvous_url & embedded credentials -> rejected!
    let rv_key_hex = hex::encode([0x77u8; 32]);
    let bad_url_creds = make_credentials(
        &ca,
        valid_ios_cert.clone(),
        Some("http://rendezvous.example.com".to_owned()),
        Some(rv_key_hex.clone()),
        vec![],
    );
    assert!(
        client
            .apply_credentials(&serde_json::to_string(&bad_url_creds).unwrap())
            .is_err()
    );
    let cred_url_creds = make_credentials(
        &ca,
        valid_ios_cert.clone(),
        Some("https://user:pass@rendezvous.example.com".to_owned()),
        Some(rv_key_hex.clone()),
        vec![],
    );
    assert!(
        client
            .apply_credentials(&serde_json::to_string(&cred_url_creds).unwrap())
            .is_err()
    );

    // 5g. Untrusted daemon cert (signed by rogue CA!) during /epsilon/rpc/1 handshake -> rejected!
    let rogue_daemon_cert = issue_cert(
        &rogue_ca,
        daemon_key.peer_id(),
        "nc-rogue-srv",
        "evil-orcrist",
        NodeTrustTier::DevServer,
        false,
        t0 - 10_000,
        t0 + 3_600_000,
    );
    // Start a server that accepts our real CA's iOS cert, but presents a server cert signed by rogue_ca!
    let rogue_server = start_local_daemon_server(&server_rt, &ca, &daemon_key, &rogue_daemon_cert);
    let rogue_task = spawn_mock_daemon_loop(&server_rt, Arc::clone(&rogue_server), "rogue");
    let rogue_addrs = rogue_server.current_direct_addrs();

    let creds_real_ca = make_credentials(
        &ca,
        valid_ios_cert.clone(),
        None,
        None,
        vec![PairedPeerEntry {
            peer_id: daemon_key.peer_id(),
            label: "orcrist".to_owned(),
            trust_tier: NodeTrustTier::DevServer,
            direct_addrs: rogue_addrs,
            relay_url: None,
            cert: valid_daemon_cert.clone(),
            endpoint_epoch_ms: t0,
        }],
    );
    client
        .apply_credentials(&serde_json::to_string(&creds_real_ca).unwrap())
        .expect("apply valid creds");
    client.resume().expect("resume");
    let err = client
        .connect_peer(daemon_key.peer_id().as_str())
        .expect_err("untrusted rogue daemon cert MUST fail closed during handshake");
    assert_eq!(err.code(), "verification_failed");
    client.suspend().expect("suspend");
    rogue_task.abort();
    server_rt
        .block_on(rogue_server.shutdown())
        .expect("shutdown rogue server");

    // 5h. Forged ContactCard signature AND stale ContactCard rollback epoch -> both rejected!
    let rv_server = server_rt
        .block_on(RendezvousServer::bind_loopback())
        .expect("bind rv");
    let rv_url = rv_server.base_url();
    let rv_key = MeshRendezvousKey::from_bytes([0x55; 32]);
    let rv_key_hex2 = hex::encode(rv_key.as_bytes());
    let rv_client = RendezvousClient::new(&rv_url).unwrap();

    let creds_rv = make_credentials(
        &ca,
        valid_ios_cert.clone(),
        Some(rv_url.clone()),
        Some(rv_key_hex2.clone()),
        vec![PairedPeerEntry {
            peer_id: daemon_key.peer_id(),
            label: "orcrist".to_owned(),
            trust_tier: NodeTrustTier::DevServer,
            direct_addrs: vec!["127.0.0.1:19001".to_owned()],
            relay_url: None,
            cert: valid_daemon_cert.clone(),
            endpoint_epoch_ms: t0 + 10_000,
        }],
    );
    client
        .apply_credentials(&serde_json::to_string(&creds_rv).unwrap())
        .expect("apply rv creds");

    // Publish a forged ContactCard (inner signature made by `other_key`, not `daemon_key`).
    let mut forged_card = ContactCard {
        version: RENDEZVOUS_V2_VERSION,
        peer_id: daemon_key.peer_id(),
        direct_addrs: vec!["127.0.0.1:19002".to_owned()],
        relay_url: None,
        ts_ms: t0 + 20_000,
        expires_at_ms: t0 + 300_000,
        signature_hex: String::new(),
    };
    forged_card.signature_hex = other_key.sign(&forged_card.canonical_bytes());
    let writer_seed = derive_contact_slot_writer_seed(&daemon_key.secret_bytes());
    let writer_key = Ed25519KeyPair::from_secret_bytes(&writer_seed);
    let sealed_forged = seal_contact_card(
        &rv_key,
        &ca.public_key_hex(),
        &forged_card,
        &writer_key.public_key_hex(),
        &writer_key,
        t0 + 20_000,
        300_000,
        ChaCha20Poly1305Cipher::try_generate_nonce().unwrap(),
    )
    .expect("seal forged");
    server_rt
        .block_on(rv_client.publish_contact_card(&sealed_forged))
        .expect("publish forged");

    let forged_err = client
        .refresh_contact_card(daemon_key.peer_id().as_str())
        .expect_err("forged ContactCard signature MUST fail closed");
    assert_eq!(forged_err.code(), "verification_failed");

    // Publish a genuinely signed ContactCard whose ts_ms <= cached endpoint_epoch_ms (rollback!).
    let rollback_card = sign_contact_card(
        ContactCard {
            version: RENDEZVOUS_V2_VERSION,
            peer_id: daemon_key.peer_id(),
            direct_addrs: vec!["127.0.0.1:19003".to_owned()],
            relay_url: None,
            ts_ms: t0 + 5_000, // <= cached t0 + 10_000!
            expires_at_ms: t0 + 300_000,
            signature_hex: String::new(),
        },
        &daemon_key,
    )
    .expect("sign rollback card");
    let sealed_rollback = seal_contact_card(
        &rv_key,
        &ca.public_key_hex(),
        &rollback_card,
        &writer_key.public_key_hex(),
        &writer_key,
        t0 + 25_000, // outer server slot ts advances, inner card ts_ms is a rollback!
        300_000,
        ChaCha20Poly1305Cipher::try_generate_nonce().unwrap(),
    )
    .expect("seal rollback");
    server_rt
        .block_on(rv_client.publish_contact_card(&sealed_rollback))
        .expect("publish rollback");

    let rollback_err = client
        .refresh_contact_card(daemon_key.peer_id().as_str())
        .expect_err("stale ContactCard rollback epoch MUST fail closed");
    assert_eq!(rollback_err.code(), "verification_failed");
    assert!(rollback_err.to_string().contains("stale ContactCard"));

    // 5i. #fragment-only v2 pairing URI parsing: rejects ?query, wrong scheme, never echoes secret!
    let encoded_creds = URL_SAFE_NO_PAD.encode(serde_json::to_vec(&creds_rv).unwrap());
    let valid_v2_uri = format!("epsilon-pair://v2#{encoded_creds}");
    let c_valid_uri = cstr(&valid_v2_uri);
    let preview =
        take_json(unsafe { epsilon_mobile_mesh_parse_pairing_uri_v2(c_valid_uri.as_ptr()) });
    assert_eq!(preview["ok"], true, "valid v2 URI failed: {preview}");
    assert_eq!(preview["data"]["version"], 2);
    assert_eq!(preview["data"]["rendezvous_configured"], true);
    assert_eq!(preview["data"]["peer_count"], 1);
    assert!(
        !preview.to_string().contains(&rv_key_hex2),
        "v2 pairing preview MUST NEVER echo rendezvous_key_hex!"
    );

    for bad_uri in [
        format!("epsilon-pair://v2?data={encoded_creds}"),
        format!("epsilon-pair://v2?x=1#{encoded_creds}"),
        format!("epsilon-pair://v1#{encoded_creds}"),
        format!("https://example.com/pair#{encoded_creds}"),
        "epsilon-pair://v2#".to_owned(),
    ] {
        let c_bad = cstr(&bad_uri);
        let res = take_json(unsafe { epsilon_mobile_mesh_parse_pairing_uri_v2(c_bad.as_ptr()) });
        assert_eq!(res["ok"], false, "bad v2 URI '{bad_uri}' MUST be rejected");
        assert_eq!(res["error"]["code"], "invalid_pairing_uri");
    }

    // 5j. NULL-pointer fail-closed safety across ALL new C-ABI symbols.
    let null_results = [
        unsafe { epsilon_mobile_mesh_create(ptr::null(), None, ptr::null_mut(), ptr::null_mut()) },
        unsafe { epsilon_mobile_mesh_parse_pairing_uri_v2(ptr::null()) },
        unsafe { epsilon_mobile_mesh_apply_credentials(ptr::null_mut(), ptr::null()) },
        unsafe { epsilon_mobile_mesh_resume(ptr::null_mut()) },
        unsafe { epsilon_mobile_mesh_suspend(ptr::null_mut()) },
        unsafe { epsilon_mobile_mesh_notify_network_change(ptr::null_mut()) },
        unsafe { epsilon_mobile_mesh_connect_peer(ptr::null_mut(), ptr::null()) },
        unsafe { epsilon_mobile_mesh_disconnect_peer(ptr::null_mut(), ptr::null()) },
        unsafe {
            epsilon_mobile_mesh_rpc_call(ptr::null_mut(), ptr::null(), ptr::null(), ptr::null(), 0)
        },
        unsafe {
            epsilon_mobile_mesh_subscribe_events(ptr::null_mut(), ptr::null(), ptr::null(), -1)
        },
        unsafe { epsilon_mobile_mesh_unsubscribe_events(ptr::null_mut(), ptr::null()) },
        unsafe { epsilon_mobile_mesh_peer_telemetry(ptr::null(), ptr::null()) },
        unsafe { epsilon_mobile_mesh_refresh_contact_card(ptr::null_mut(), ptr::null()) },
        unsafe {
            epsilon_mobile_mesh_send_offline_note(ptr::null_mut(), ptr::null(), ptr::null(), 1000)
        },
        unsafe { epsilon_mobile_mesh_drain_offline_notes(ptr::null_mut(), 0) },
        unsafe { epsilon_mobile_mesh_sign_approval(ptr::null(), ptr::null()) },
    ];
    for ptr_res in null_results {
        let env = take_json(ptr_res);
        assert_eq!(env["ok"], false);
        assert_eq!(env["error"]["code"], "null_pointer");
    }
    unsafe { epsilon_mobile_mesh_handle_free(ptr::null_mut()) };

    // 5k. Additive Pulse projection fields (`peer_id`, `transport_path`, `rtt_ms`, `active_addr`,
    //     `node_peer_id`, `coordinator_session_id`).
    let pulse_snap = json!({
        "nodes": [
            {
                "peer_id": daemon_key.peer_id().as_str(),
                "label": "orcrist",
                "trust_tier": "dev_server",
                "online": true,
                "transport_path": "direct_quic",
                "rtt_ms": 14,
                "active_addr": "10.0.0.5:41234",
                "swarms": [
                    {
                        "swarm_id": "ios-iroh-mesh",
                        "title": "iOS Iroh Mesh",
                        "project": "epsilon",
                        "members": {
                            "coordinator": {
                                "state": "working",
                                "session_id": "sess-coord-99"
                            }
                        }
                    }
                ]
            }
        ]
    });
    let c_pulse = cstr(&pulse_snap.to_string());
    let pulse_res =
        take_json(unsafe { epsilon_mobile_parse_swarm_pulse_snapshot(c_pulse.as_ptr()) });
    assert_eq!(pulse_res["ok"], true);
    assert_eq!(
        pulse_res["data"]["nodes"][0]["peer_id"],
        daemon_key.peer_id().as_str()
    );
    assert_eq!(
        pulse_res["data"]["nodes"][0]["transport_path"],
        "direct_quic"
    );
    assert_eq!(pulse_res["data"]["nodes"][0]["rtt_ms"], 14);
    assert_eq!(
        pulse_res["data"]["nodes"][0]["active_addr"],
        "10.0.0.5:41234"
    );
    assert_eq!(
        pulse_res["data"]["swarms"][0]["node_peer_id"],
        daemon_key.peer_id().as_str()
    );
    assert_eq!(
        pulse_res["data"]["swarms"][0]["coordinator_session_id"],
        "sess-coord-99"
    );

    drop(client);
    server_rt.block_on(rv_server.shutdown());
}
