//! Integration tests for the unified `epsilon_ui_*` C-ABI, 60fps binary `EpsilonHotPatchSlice`,
//! live local Unix domain socket `EpsilonLocalDaemonClient`, `MobileMeshClient::attach_ui_model`,
//! and deterministic cross-language golden JSON fixtures (`ADR 0025`, `PR-08`).

use std::ffi::{CStr, CString, c_char, c_void};
use std::path::PathBuf;
use std::ptr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use epsilon_mobile_ffi::{
    EpsilonHotPatchSlice, EpsilonUiModel, epsilon_local_daemon_attach_ui_model,
    epsilon_local_daemon_connect, epsilon_local_daemon_free, epsilon_local_daemon_rpc_call,
    epsilon_mobile_mesh_attach_ui_model, epsilon_mobile_mesh_create,
    epsilon_mobile_mesh_handle_free, epsilon_mobile_string_free, epsilon_ui_apply_wire,
    epsilon_ui_apply_wire_batch, epsilon_ui_bootstrap, epsilon_ui_create,
    epsilon_ui_dispatch_intent, epsilon_ui_drain_hot_patches, epsilon_ui_free,
    epsilon_ui_read_section, epsilon_ui_set_capabilities,
};
use epsilon_proto::{
    DaemonEvent, EntryId, EntryKind, EventEnvelope, EventScope, InboxProjectionItem,
    InboxProjectionSnapshot, InboxTier, InboxTierCounts, ProjectSlug, PromptMode, RpcError, RpcId,
    RpcOutcome, RpcRequest, RpcResponse, ServerFrame, SessionEntry, SessionId,
};
use epsilon_ui_model::{
    ArtifactSource, CompactTab, ConnectionStatus, DIRTY_AGENTS_ROSTER, DIRTY_COMPOSER,
    DIRTY_DIAGNOSTICS, DIRTY_FILE_DRAWER, DIRTY_HEADER, DIRTY_INBOX, DIRTY_INSPECTOR, DIRTY_IUI,
    DIRTY_MODAL, DIRTY_ONBOARDING, DIRTY_PALETTE_LIST, DIRTY_SHELL, DIRTY_SIDEBAR,
    DIRTY_SLASH_MENU, DIRTY_STREAM_TAIL, DIRTY_TOASTS, DIRTY_TRANSCRIPT, DIRTY_VOICE_BAR,
    DIRTY_WORKSPACE, FilePreviewContent, SurfaceCapabilities, UiEffect, UiEvent, UiHotPatchKind,
    UiIntent, UiWireInput, VoiceHostEvent, VoiceTarget,
};
use serde_json::{Value, json};

fn cstr(s: &str) -> CString {
    CString::new(s).expect("CString without interior NUL")
}

fn take_json(ptr: *mut c_char) -> Value {
    assert!(!ptr.is_null(), "FFI returned unexpected NULL char*");
    // SAFETY: `ptr` was allocated by `epsilon-mobile-ffi` as a NUL-terminated UTF-8 string.
    let s = unsafe { CStr::from_ptr(ptr) }
        .to_str()
        .expect("FFI string must be valid UTF-8")
        .to_owned();
    // SAFETY: `ptr` came from `epsilon-mobile-ffi` and is freed exactly once here.
    unsafe { epsilon_mobile_string_free(ptr) };
    serde_json::from_str(&s).expect("FFI string must be valid JSON")
}

fn decode_hot_patches(slice: EpsilonHotPatchSlice) -> Vec<(u32, String, String, u64)> {
    if slice.header_count == 0 {
        assert!(slice.headers.is_null());
        assert!(slice.utf8_arena.is_null());
        assert_eq!(slice.utf8_arena_len, 0);
        return Vec::new();
    }
    assert!(!slice.headers.is_null());
    // SAFETY: `headers` points to `header_count` initialized `EpsilonHotPatchHeader` items owned
    // by `EpsilonUiModel` until the next drain/free.
    let headers = unsafe { std::slice::from_raw_parts(slice.headers, slice.header_count) };
    let arena = if slice.utf8_arena_len == 0 {
        &[][..]
    } else {
        assert!(!slice.utf8_arena.is_null());
        // SAFETY: `utf8_arena` points to `utf8_arena_len` contiguous readable UTF-8 bytes.
        unsafe { std::slice::from_raw_parts(slice.utf8_arena, slice.utf8_arena_len) }
    };
    headers
        .iter()
        .map(|h| {
            let t0 = h.target_off as usize;
            let t1 = t0 + h.target_len as usize;
            let c0 = h.chunk_off as usize;
            let c1 = c0 + h.chunk_len as usize;
            let target = std::str::from_utf8(&arena[t0..t1])
                .expect("target UTF-8")
                .to_owned();
            let chunk = std::str::from_utf8(&arena[c0..c1])
                .expect("chunk UTF-8")
                .to_owned();
            (h.kind, target, chunk, h.seq)
        })
        .collect()
}

fn create_model(caps: SurfaceCapabilities, now_ms: u64) -> *mut EpsilonUiModel {
    let caps_json = cstr(&serde_json::to_string(&caps).expect("serialize caps"));
    // SAFETY: valid C string.
    let handle = unsafe { epsilon_ui_create(caps_json.as_ptr(), now_ms) };
    assert!(!handle.is_null(), "epsilon_ui_create must succeed");
    handle
}

fn dispatch_intent(handle: *mut EpsilonUiModel, intent: &UiIntent) -> Value {
    let raw = cstr(&serde_json::to_string(intent).expect("serialize intent"));
    // SAFETY: live handle & valid C string.
    let res = take_json(unsafe { epsilon_ui_dispatch_intent(handle, raw.as_ptr()) });
    assert_eq!(res["ok"], true, "dispatch_intent failed: {res}");
    res["data"].clone()
}

fn apply_wire(handle: *mut EpsilonUiModel, input: &UiWireInput) -> Value {
    let raw = cstr(&serde_json::to_string(input).expect("serialize wire input"));
    // SAFETY: live handle & valid C string.
    let res = take_json(unsafe { epsilon_ui_apply_wire(handle, raw.as_ptr()) });
    assert_eq!(res["ok"], true, "apply_wire failed: {res}");
    res["data"].clone()
}

fn read_section(handle: *const EpsilonUiModel, bit: u32) -> Value {
    // SAFETY: live handle.
    let res = take_json(unsafe { epsilon_ui_read_section(handle, bit) });
    assert_eq!(res["ok"], true, "read_section(0x{bit:x}) failed: {res}");
    res["data"].clone()
}

#[test]
fn ui_model_c_abi_null_and_malformed_inputs_fail_closed_without_panics() {
    // NULL / invalid create returns NULL cleanly.
    // SAFETY: testing explicit NULL handling.
    assert!(unsafe { epsilon_ui_create(ptr::null(), 0) }.is_null());
    let bad_json = cstr("{not valid json");
    // SAFETY: valid C string.
    assert!(unsafe { epsilon_ui_create(bad_json.as_ptr(), 0) }.is_null());

    // NULL free & NULL hot-patch drain are safe no-ops.
    // SAFETY: testing explicit NULL handling.
    unsafe { epsilon_ui_free(ptr::null_mut()) };
    // SAFETY: testing explicit NULL handling.
    let empty = unsafe { epsilon_ui_drain_hot_patches(ptr::null_mut()) };
    assert!(decode_hot_patches(empty).is_empty());

    // NULL handle calls return uniform error envelopes.
    let empty_obj = cstr("{}");
    for ptr_res in [
        // SAFETY: testing explicit NULL handling.
        unsafe { epsilon_ui_bootstrap(ptr::null_mut()) },
        unsafe { epsilon_ui_dispatch_intent(ptr::null_mut(), empty_obj.as_ptr()) },
        unsafe { epsilon_ui_apply_wire(ptr::null_mut(), empty_obj.as_ptr()) },
        unsafe { epsilon_ui_apply_wire_batch(ptr::null_mut(), empty_obj.as_ptr()) },
        unsafe { epsilon_ui_set_capabilities(ptr::null_mut(), empty_obj.as_ptr()) },
        unsafe { epsilon_ui_read_section(ptr::null(), DIRTY_SHELL) },
    ] {
        let v = take_json(ptr_res);
        assert_eq!(v["ok"], false);
        assert_eq!(v["error"]["code"], "null_pointer");
    }

    // Invalid JSON / invalid section bits / oversized batch on live handle fail closed.
    let handle = create_model(SurfaceCapabilities::macos(), 1_000);
    let bad_intent = take_json(unsafe { epsilon_ui_dispatch_intent(handle, bad_json.as_ptr()) });
    assert_eq!(bad_intent["ok"], false);
    assert_eq!(bad_intent["error"]["code"], "invalid_json");

    let bad_wire = take_json(unsafe { epsilon_ui_apply_wire(handle, bad_json.as_ptr()) });
    assert_eq!(bad_wire["ok"], false);
    assert_eq!(bad_wire["error"]["code"], "invalid_json");

    let bad_section = take_json(unsafe { epsilon_ui_read_section(handle, 0) });
    assert_eq!(bad_section["ok"], false);
    assert_eq!(bad_section["error"]["code"], "invalid_input");

    let unknown_bit = take_json(unsafe { epsilon_ui_read_section(handle, 1 << 30) });
    assert_eq!(unknown_bit["ok"], false);
    assert_eq!(unknown_bit["error"]["code"], "invalid_input");

    // Batch exceeding MAX_WIRE_BATCH_ITEMS (512) fails closed with input_too_large.
    let too_many: Vec<UiWireInput> = (0..513)
        .map(|i| UiWireInput::Tick { now_ms: 2_000 + i })
        .collect();
    let batch_raw = cstr(&serde_json::to_string(&too_many).expect("serialize huge batch"));
    let batch_res = take_json(unsafe { epsilon_ui_apply_wire_batch(handle, batch_raw.as_ptr()) });
    assert_eq!(batch_res["ok"], false);
    assert_eq!(batch_res["error"]["code"], "input_too_large");

    // SAFETY: created above, freed once.
    unsafe { epsilon_ui_free(handle) };
}

#[test]
fn ui_model_60fps_hot_patch_batch_coalesces_utf8_and_switches_capabilities() {
    let handle = create_model(SurfaceCapabilities::macos(), 10_000);

    // Bootstrap emits RPC calls + global event subscription.
    // SAFETY: live handle.
    let boot = take_json(unsafe { epsilon_ui_bootstrap(handle) });
    assert_eq!(boot["ok"], true);
    let effects = boot["data"]["effects"].as_array().expect("effects array");
    assert!(!effects.is_empty(), "bootstrap must emit initial effects");

    // Open session "sess-hot" so streaming deltas attach cleanly.
    let open_update = dispatch_intent(
        handle,
        &UiIntent::Ui(UiEvent::OpenSession {
            session_id: "sess-hot".to_owned(),
        }),
    );
    let open_rpc_id = open_update["effects"]
        .as_array()
        .and_then(|arr| {
            arr.iter()
                .find(|e| e["method"] == "session.open")
                .and_then(|e| e["id"].as_u64())
        })
        .expect("session.open RPC emitted");

    let sid = SessionId::from("sess-hot");
    let _ = apply_wire(
        handle,
        &UiWireInput::ServerFrame {
            peer_id: None,
            frame: ServerFrame::Response(RpcResponse {
                id: RpcId::Number(open_rpc_id),
                outcome: RpcOutcome::Ok(json!({
                    "session": {
                        "session_id": "sess-hot",
                        "label": "Hot Stream Session",
                        "state": "idle",
                        "model": "claude-sonnet-4-6"
                    },
                    "entries": []
                })),
            }),
        },
    );

    // Stream a batch of UTF-8 token deltas (including multi-byte emoji + CJK) via batch C-ABI.
    let batch = vec![
        UiWireInput::ServerFrame {
            peer_id: None,
            frame: ServerFrame::event(EventEnvelope {
                seq: 1,
                scope: EventScope::Session(sid.clone()),
                event: DaemonEvent::TurnTextDelta {
                    session_id: sid.clone(),
                    delta: "Hello ".to_owned(),
                },
            }),
        },
        UiWireInput::ServerFrame {
            peer_id: None,
            frame: ServerFrame::event(EventEnvelope {
                seq: 2,
                scope: EventScope::Session(sid.clone()),
                event: DaemonEvent::TurnTextDelta {
                    session_id: sid.clone(),
                    delta: "🌍 世界!".to_owned(),
                },
            }),
        },
        // Duplicate seq <= 2 must be deduplicated (`PR-05`).
        UiWireInput::ServerFrame {
            peer_id: None,
            frame: ServerFrame::event(EventEnvelope {
                seq: 2,
                scope: EventScope::Session(sid.clone()),
                event: DaemonEvent::TurnTextDelta {
                    session_id: sid.clone(),
                    delta: "DUPLICATE".to_owned(),
                },
            }),
        },
    ];
    let batch_c = cstr(&serde_json::to_string(&batch).expect("serialize batch"));
    // SAFETY: live handle & valid C string.
    let batch_res = take_json(unsafe { epsilon_ui_apply_wire_batch(handle, batch_c.as_ptr()) });
    assert_eq!(batch_res["ok"], true);
    let dirty_bits = batch_res["data"]["dirty"].as_u64().expect("dirty u32") as u32;
    assert_ne!(dirty_bits & DIRTY_STREAM_TAIL, 0);
    assert_eq!(dirty_bits & DIRTY_TRANSCRIPT, 0);
    // Hot patches are NOT JSON-serialized in the batch return — they are drained zero-JSON below!
    assert!(
        batch_res["data"]["patches"]
            .as_array()
            .expect("patches")
            .is_empty()
    );

    // Drain coalesced binary hot patches.
    // SAFETY: live handle; slice decoded immediately before next drain/free.
    let patches = decode_hot_patches(unsafe { epsilon_ui_drain_hot_patches(handle) });
    assert_eq!(patches.len(), 1, "adjacent deltas coalesce into one patch");
    assert_eq!(patches[0].0, UiHotPatchKind::AssistantText as u32);
    assert_eq!(patches[0].1, "sess-hot");
    assert_eq!(patches[0].2, "Hello 🌍 世界!");
    assert_eq!(patches[0].3, 2);

    // Second drain immediately returns an empty NULL slice.
    // SAFETY: live handle.
    let second = decode_hot_patches(unsafe { epsilon_ui_drain_hot_patches(handle) });
    assert!(second.is_empty());

    // Dynamically switch capabilities from macOS DesktopThreePane -> iOS CompactTabs.
    let ios_caps = cstr(&serde_json::to_string(&SurfaceCapabilities::ios()).expect("ios caps"));
    // SAFETY: live handle & valid C string.
    let cap_res = take_json(unsafe { epsilon_ui_set_capabilities(handle, ios_caps.as_ptr()) });
    assert_eq!(cap_res["ok"], true);
    let shell = read_section(handle, DIRTY_SHELL);
    assert_eq!(shell["layout_mode"], "compact_tabs");

    // SAFETY: created above, freed once.
    unsafe { epsilon_ui_free(handle) };
}

#[cfg(unix)]
#[test]
fn local_daemon_unix_socket_rpc_streaming_attach_and_safe_teardown_both_free_orders() {
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
    use tokio::net::UnixListener;

    struct CallbackRecorder {
        calls: AtomicUsize,
        dirty_union: Mutex<u32>,
        effects_count: AtomicUsize,
        ui_handle: Mutex<Option<usize>>,
    }

    unsafe extern "C" fn on_ui_update(
        dirty_mask: u32,
        effects_json: *const c_char,
        user_ctx: *mut c_void,
    ) {
        if user_ctx.is_null() {
            return;
        }
        // SAFETY: `user_ctx` points to `Arc<CallbackRecorder>` kept alive until after free returns.
        let rec = unsafe { &*(user_ctx as *const CallbackRecorder) };
        rec.calls.fetch_add(1, Ordering::SeqCst);
        if let Ok(mut u) = rec.dirty_union.lock() {
            *u |= dirty_mask;
        }
        if !effects_json.is_null() {
            // SAFETY: temporary NUL-terminated UTF-8 string valid for duration of callback.
            if let Ok(s) = unsafe { CStr::from_ptr(effects_json) }.to_str()
                && let Ok(Value::Array(arr)) = serde_json::from_str::<Value>(s)
            {
                rec.effects_count.fetch_add(arr.len(), Ordering::SeqCst);
            }
        }
        // Verify deadlock-freedom: reading a section from INSIDE the callback thread MUST NOT
        // deadlock on `UiModelHolder`!
        if let Ok(guard) = rec.ui_handle.lock()
            && let Some(raw_ptr) = *guard
        {
            let handle = raw_ptr as *const EpsilonUiModel;
            // SAFETY: handle is live while registered in `ui_handle`.
            let sec = take_json(unsafe { epsilon_ui_read_section(handle, DIRTY_SHELL) });
            assert_eq!(sec["ok"], true);
        }
    }

    let tmp = tempfile::tempdir().expect("tempdir");
    let sock_path = tmp.path().join("daemon.sock");

    // Start a real Unix domain socket mock daemon speaking epsilon-daemon's NDJSON wire format.
    let server_rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(1)
        .enable_all()
        .build()
        .expect("server tokio runtime");
    let sock_for_server = sock_path.clone();
    let (ready_tx, ready_rx) = std::sync::mpsc::channel::<()>();
    server_rt.spawn(async move {
        let listener = UnixListener::bind(&sock_for_server).expect("bind unix socket");
        let _ = ready_tx.send(());
        loop {
            let Ok((stream, _)) = listener.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let (r, mut w) = stream.into_split();
                let mut reader = BufReader::new(r);
                let mut line = String::new();
                while let Ok(n) = reader.read_line(&mut line).await {
                    if n == 0 {
                        break;
                    }
                    let req: RpcRequest = match serde_json::from_str(line.trim()) {
                        Ok(r) => r,
                        Err(_) => {
                            line.clear();
                            continue;
                        }
                    };
                    line.clear();

                    match req.method.as_str() {
                        "daemon.info" => {
                            let resp = ServerFrame::Response(RpcResponse {
                                id: req.id,
                                outcome: RpcOutcome::Ok(json!({
                                    "daemon_version": "0.1.0-test",
                                    "protocol_version": 1
                                })),
                            });
                            let s = serde_json::to_string(&resp).unwrap() + "\n";
                            let _ = w.write_all(s.as_bytes()).await;
                        }
                        "fail.me" => {
                            let resp = ServerFrame::Response(RpcResponse {
                                id: req.id,
                                outcome: RpcOutcome::Err(RpcError::new(-32001, "boom")),
                            });
                            let s = serde_json::to_string(&resp).unwrap() + "\n";
                            let _ = w.write_all(s.as_bytes()).await;
                        }
                        "events.subscribe" => {
                            let resp = ServerFrame::Response(RpcResponse {
                                id: req.id,
                                outcome: RpcOutcome::Ok(json!({ "subscribed": true })),
                            });
                            let s = serde_json::to_string(&resp).unwrap() + "\n";
                            let _ = w.write_all(s.as_bytes()).await;

                            // Push two live streaming TurnTextDelta EventEnvelopes immediately!
                            let sid = SessionId::from("sess-local-live");
                            for (seq, delta) in [(1, "Local "), (2, "Unix Stream!")] {
                                let ev = ServerFrame::event(EventEnvelope {
                                    seq,
                                    scope: EventScope::Session(sid.clone()),
                                    event: DaemonEvent::TurnTextDelta {
                                        session_id: sid.clone(),
                                        delta: delta.to_owned(),
                                    },
                                });
                                let line = serde_json::to_string(&ev).unwrap() + "\n";
                                let _ = w.write_all(line.as_bytes()).await;
                            }
                            let _ = w.flush().await;
                        }
                        _ => {}
                    }
                }
            });
        }
    });
    ready_rx
        .recv_timeout(Duration::from_secs(3))
        .expect("unix socket bound");

    // 1. Fail-closed on NULL / non-existent socket path.
    // SAFETY: testing explicit NULL handling.
    assert!(unsafe { epsilon_local_daemon_connect(ptr::null()) }.is_null());
    let missing = cstr("/tmp/definitely-does-not-exist-epsilon-daemon.sock");
    // SAFETY: valid C string.
    assert!(unsafe { epsilon_local_daemon_connect(missing.as_ptr()) }.is_null());
    // SAFETY: testing explicit NULL handling.
    assert_eq!(
        unsafe {
            epsilon_local_daemon_attach_ui_model(
                ptr::null_mut(),
                ptr::null_mut(),
                None,
                ptr::null_mut(),
            )
        },
        -1
    );

    // 2. Connect to real local Unix socket + RPC round-trip + error propagation.
    let sock_c = cstr(sock_path.to_str().expect("utf8 socket path"));
    // SAFETY: valid C string.
    let daemon = unsafe { epsilon_local_daemon_connect(sock_c.as_ptr()) };
    assert!(!daemon.is_null(), "local daemon connect must succeed");

    let m_info = cstr("daemon.info");
    let p_empty = cstr("{}");
    // SAFETY: live handle & valid C strings.
    let info_res = take_json(unsafe {
        epsilon_local_daemon_rpc_call(daemon, m_info.as_ptr(), p_empty.as_ptr(), 5_000)
    });
    assert_eq!(info_res["ok"], true);
    assert_eq!(info_res["data"]["daemon_version"], "0.1.0-test");

    let m_fail = cstr("fail.me");
    // SAFETY: live handle & valid C strings.
    let err_res = take_json(unsafe {
        epsilon_local_daemon_rpc_call(daemon, m_fail.as_ptr(), p_empty.as_ptr(), 5_000)
    });
    assert_eq!(err_res["ok"], false);
    assert_eq!(err_res["error"]["code"], "rpc_error");
    assert_eq!(err_res["error"]["rpc_code"], -32001);

    // 3. Attach EpsilonUiModel, open active session, subscribe, and verify live streaming -> hot patches!
    let ui_model = create_model(SurfaceCapabilities::macos(), 20_000);
    let _ = dispatch_intent(
        ui_model,
        &UiIntent::Ui(UiEvent::OpenSession {
            session_id: "sess-local-live".to_owned(),
        }),
    );

    let recorder = Arc::new(CallbackRecorder {
        calls: AtomicUsize::new(0),
        dirty_union: Mutex::new(0),
        effects_count: AtomicUsize::new(0),
        ui_handle: Mutex::new(Some(ui_model as usize)),
    });
    let ctx_ptr = Arc::as_ptr(&recorder) as *mut c_void;

    // SAFETY: live handles & `recorder` lives past `epsilon_local_daemon_free`.
    let rc = unsafe {
        epsilon_local_daemon_attach_ui_model(daemon, ui_model, Some(on_ui_update), ctx_ptr)
    };
    assert_eq!(rc, 0);

    let m_sub = cstr("events.subscribe");
    let p_sub = cstr(r#"{"scope":{"session":"sess-local-live"},"after_seq":0}"#);
    // SAFETY: live handle & valid C strings.
    let sub_res = take_json(unsafe {
        epsilon_local_daemon_rpc_call(daemon, m_sub.as_ptr(), p_sub.as_ptr(), 5_000)
    });
    assert_eq!(sub_res["ok"], true);

    // Wait boundedly for streamed hot patches to land in `ui_model` and fire callback.
    let deadline = Instant::now() + Duration::from_secs(3);
    let mut drained = Vec::new();
    while Instant::now() < deadline {
        // SAFETY: live handle.
        let batch = decode_hot_patches(unsafe { epsilon_ui_drain_hot_patches(ui_model) });
        drained.extend(batch);
        let combined: String = drained.iter().map(|p| p.2.as_str()).collect();
        if combined == "Local Unix Stream!"
            && (*recorder.dirty_union.lock().unwrap() & DIRTY_STREAM_TAIL) != 0
        {
            break;
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    let combined: String = drained.iter().map(|p| p.2.as_str()).collect();
    assert_eq!(combined, "Local Unix Stream!");
    assert!(recorder.calls.load(Ordering::SeqCst) >= 1);
    assert_ne!(*recorder.dirty_union.lock().unwrap() & DIRTY_STREAM_TAIL, 0);

    // 4. Clean teardown order A: free `daemon` first, assert zero callbacks after free, then free `ui_model`.
    *recorder.ui_handle.lock().unwrap() = None;
    // SAFETY: live handle freed once.
    unsafe { epsilon_local_daemon_free(daemon) };
    let calls_after_free = recorder.calls.load(Ordering::SeqCst);
    std::thread::sleep(Duration::from_millis(50));
    assert_eq!(
        recorder.calls.load(Ordering::SeqCst),
        calls_after_free,
        "zero callbacks may fire after epsilon_local_daemon_free returns"
    );
    // SAFETY: live handle freed once.
    unsafe { epsilon_ui_free(ui_model) };

    // 5. Clean teardown order B: free `ui_model` BEFORE `daemon` (proving Arc<Mutex<UiModelHolder>>
    //    prevents UAF even if caller frees handles in reverse order!).
    // SAFETY: valid C string.
    let daemon2 = unsafe { epsilon_local_daemon_connect(sock_c.as_ptr()) };
    assert!(!daemon2.is_null());
    let ui_model2 = create_model(SurfaceCapabilities::macos(), 30_000);
    // SAFETY: live handles.
    assert_eq!(
        unsafe { epsilon_local_daemon_attach_ui_model(daemon2, ui_model2, None, ptr::null_mut()) },
        0
    );
    // Free `ui_model2` FIRST while `daemon2` still holds an `Arc` clone!
    // SAFETY: live handle freed once.
    unsafe { epsilon_ui_free(ui_model2) };
    // Trigger server events over `daemon2` while `ui_model2`'s outer C handle is already freed.
    // SAFETY: live handle.
    let sub2 = take_json(unsafe {
        epsilon_local_daemon_rpc_call(daemon2, m_sub.as_ptr(), p_sub.as_ptr(), 5_000)
    });
    assert_eq!(sub2["ok"], true);
    std::thread::sleep(Duration::from_millis(30));
    // Now free `daemon2` cleanly — drops the last `Arc` reference with zero UAF!
    // SAFETY: live handle freed once.
    unsafe { epsilon_local_daemon_free(daemon2) };

    server_rt.shutdown_background();
}

#[test]
fn mesh_client_attach_detach_and_free_are_panic_and_deadlock_free() {
    // NULL handle returns -1.
    // SAFETY: testing explicit NULL handling.
    assert_eq!(
        unsafe {
            epsilon_mobile_mesh_attach_ui_model(
                ptr::null_mut(),
                ptr::null_mut(),
                None,
                ptr::null_mut(),
            )
        },
        -1
    );

    let cfg = cstr(r#"{"relay_mode":"local"}"#);
    let mut mesh_handle = ptr::null_mut();
    // SAFETY: valid config & writable out pointer.
    let res = take_json(unsafe {
        epsilon_mobile_mesh_create(cfg.as_ptr(), None, ptr::null_mut(), &mut mesh_handle)
    });
    assert_eq!(res["ok"], true);
    assert!(!mesh_handle.is_null());

    let ui_model = create_model(SurfaceCapabilities::ios(), 40_000);

    // Attach, re-attach, detach (`ui_model == NULL`), and attach again before free.
    // SAFETY: live handles.
    assert_eq!(
        unsafe {
            epsilon_mobile_mesh_attach_ui_model(mesh_handle, ui_model, None, ptr::null_mut())
        },
        0
    );
    assert_eq!(
        unsafe {
            epsilon_mobile_mesh_attach_ui_model(mesh_handle, ptr::null_mut(), None, ptr::null_mut())
        },
        0
    );
    assert_eq!(
        unsafe {
            epsilon_mobile_mesh_attach_ui_model(mesh_handle, ui_model, None, ptr::null_mut())
        },
        0
    );

    // Free `ui_model` first, then `mesh_handle` (verifying Arc safety & clean callback join).
    // SAFETY: live handles freed once each.
    unsafe { epsilon_ui_free(ui_model) };
    unsafe { epsilon_mobile_mesh_handle_free(mesh_handle) };
}

#[test]
fn golden_ui_model_section_json_fixtures_match_deterministically() {
    let handle = create_model(SurfaceCapabilities::macos(), 1_700_000_000_000);

    // 1. Bootstrap and inspect RPC IDs emitted for hydration.
    // SAFETY: live handle.
    let boot = take_json(unsafe { epsilon_ui_bootstrap(handle) });
    assert_eq!(boot["ok"], true);
    let boot_effects = boot["data"]["effects"]
        .as_array()
        .expect("bootstrap effects");

    let rpc_id_for = |method: &str| -> Option<u64> {
        boot_effects.iter().find_map(|eff| {
            if eff["effect"] == "rpc_call" && eff["method"] == method {
                eff["id"].as_u64()
            } else {
                None
            }
        })
    };

    // 2. Hydrate daemon info, projects, swarms, and 5-tier Attention Inbox snapshot.
    if let Some(id) = rpc_id_for("daemon.info") {
        let _ = apply_wire(
            handle,
            &UiWireInput::ServerFrame {
                peer_id: None,
                frame: ServerFrame::Response(RpcResponse {
                    id: RpcId::Number(id),
                    outcome: RpcOutcome::Ok(json!({
                        "version": "0.1.0",
                        "protocol_version": 1,
                        "pid": 4242,
                        "socket_path": "~/.epsilon/daemon.sock"
                    })),
                }),
            },
        );
    }

    if let Some(id) = rpc_id_for("inbox.list") {
        let mut inbox_items = vec![
            InboxProjectionItem {
                id: "appr-1".to_owned(),
                approval_id: Some("appr-1".to_owned()),
                tier: InboxTier::NeedsApproval,
                title: "Approve production deploy".to_owned(),
                summary: "Deploy release 0.1.0 to cluster".to_owned(),
                project_slug: Some(ProjectSlug::from("epsilon")),
                created_at_ms: 1_700_000_000_100,
                updated_at_ms: 1_700_000_000_100,
                expires_at_ms: Some(1_700_000_600_000),
                ..InboxProjectionItem::default()
            },
            InboxProjectionItem {
                id: "q-1".to_owned(),
                card_id: Some("q-1".to_owned()),
                tier: InboxTier::Questions,
                card_kind: Some("question".to_owned()),
                title: "Choose migration strategy".to_owned(),
                summary: "Option A vs Option B".to_owned(),
                project_slug: Some(ProjectSlug::from("epsilon")),
                created_at_ms: 1_700_000_000_200,
                updated_at_ms: 1_700_000_000_200,
                ..InboxProjectionItem::default()
            },
            InboxProjectionItem {
                id: "res-1".to_owned(),
                card_id: Some("res-1".to_owned()),
                tier: InboxTier::Resolved,
                title: "CI green".to_owned(),
                summary: "All tests passed".to_owned(),
                created_at_ms: 1_699_999_900_000,
                updated_at_ms: 1_699_999_950_000,
                ..InboxProjectionItem::default()
            },
        ];
        inbox_items.sort_by(epsilon_proto::cmp_inbox_projection_items);
        let counts = InboxTierCounts::from_items(&inbox_items);
        let snap = InboxProjectionSnapshot {
            generated_at_ms: 1_700_000_000_500,
            revision: 7,
            counts,
            items: inbox_items,
            cursor: None,
        };
        let _ = apply_wire(
            handle,
            &UiWireInput::ServerFrame {
                peer_id: None,
                frame: ServerFrame::Response(RpcResponse {
                    id: RpcId::Number(id),
                    outcome: RpcOutcome::Ok(json!({ "projection": snap })),
                }),
            },
        );
    }

    if let Some(id) = rpc_id_for("project.list") {
        let _ = apply_wire(
            handle,
            &UiWireInput::ServerFrame {
                peer_id: None,
                frame: ServerFrame::Response(RpcResponse {
                    id: RpcId::Number(id),
                    outcome: RpcOutcome::Ok(json!({
                        "projects": [{
                            "slug": "epsilon",
                            "label": "Epsilon",
                            "workspace_root": "/tmp/epsilon",
                            "created_at_ms": 1_700_000_000_000u64,
                            "updated_at_ms": 1_700_000_000_000u64
                        }]
                    })),
                }),
            },
        );
    }

    // 3. Open a session, hydrate transcript entries, and stream an active tail.
    let open_u = dispatch_intent(
        handle,
        &UiIntent::Ui(UiEvent::OpenSession {
            session_id: "sess-golden".to_owned(),
        }),
    );
    if let Some(open_id) = open_u["effects"].as_array().and_then(|arr| {
        arr.iter()
            .find(|e| e["method"] == "session.open")
            .and_then(|e| e["id"].as_u64())
    }) {
        let user_entry = SessionEntry {
            id: EntryId::from("e-1"),
            parent_id: None,
            ts_ms: 1_700_000_001_000,
            idempotency_key: None,
            kind: EntryKind::UserMessage {
                text: "Summarize the unified UI model status.".to_owned(),
                mode: PromptMode::FollowUp,

                from: None,
                delegated_by: None,
            },
        };
        let _ = apply_wire(
            handle,
            &UiWireInput::ServerFrame {
                peer_id: None,
                frame: ServerFrame::Response(RpcResponse {
                    id: RpcId::Number(open_id),
                    outcome: RpcOutcome::Ok(json!({
                        "session": {
                            "session_id": "sess-golden",
                            "label": "Golden Session",
                            "state": "idle",
                            "model": "claude-sonnet-4-6"
                        },
                        "entries": [user_entry]
                    })),
                }),
            },
        );
    }

    let sid = SessionId::from("sess-golden");
    let _ = apply_wire(
        handle,
        &UiWireInput::ServerFrame {
            peer_id: None,
            frame: ServerFrame::event(EventEnvelope {
                seq: 1,
                scope: EventScope::Session(sid.clone()),
                event: DaemonEvent::TurnTextDelta {
                    session_id: sid,
                    delta: "Unified UI model is active.\n:::ui id=\"status\" title=\"Status\"\n---js\nconst [ready, setReady] = useState(true);\n---\n<Metric label=\"Mode\" value=\"Live\" />\n:::\n\nStreaming tail...".to_owned(),
                },
            }),
        },
    );

    // 4. Populate File Drawer, Voice Bar, Composer, Slash Menu, and Connection state.
    let _ = apply_wire(
        handle,
        &UiWireInput::ConnectionChanged {
            peer_id: None,
            status: ConnectionStatus::Connected,
            transport_path: None,
        },
    );
    let _ = dispatch_intent(
        handle,
        &UiIntent::OpenArtifactSource {
            source: ArtifactSource::WorkspaceFile {
                path: "crates/epsilon-ui-model/src/lib.rs".to_owned(),
                project: Some(ProjectSlug::from("epsilon")),
                line_anchor: Some(1),
            },
        },
    );
    let _ = apply_wire(
        handle,
        &UiWireInput::FilePreviewLoaded {
            uri: "workspace://epsilon/crates/epsilon-ui-model/src/lib.rs".to_owned(),
            content: FilePreviewContent::Text {
                language_hint: "rust".to_owned(),
                text: "#![forbid(unsafe_code)]\npub mod model;\n".to_owned(),
                total_bytes: 39,
                truncated: false,
                line_offset: 1,
            },
        },
    );
    let voice_update = dispatch_intent(
        handle,
        &UiIntent::StartVoiceSession {
            target: VoiceTarget::ChiefOfStaff { peer_id: None },
            provider_hint: Some("openai-realtime".to_owned()),
        },
    );
    let _ = apply_wire(
        handle,
        &UiWireInput::VoiceHost {
            event: VoiceHostEvent::SessionReady {
                session_id: "voice-1".to_owned(),
                sample_rate_hz: 24_000,
                provider: "openai-realtime".to_owned(),
            },
        },
    );
    let _ = apply_wire(
        handle,
        &UiWireInput::VoiceHost {
            event: VoiceHostEvent::UserTranscriptDelta {
                text: "Check inbox".to_owned(),
                is_final: false,
            },
        },
    );
    let _ = dispatch_intent(
        handle,
        &UiIntent::Ui(UiEvent::UpdateComposer {
            text: "/in".to_owned(),
        }),
    );

    let _ = CompactTab::Inbox;
    let _check_effect: Vec<UiEffect> =
        serde_json::from_value(voice_update["effects"].clone()).expect("valid UiEffect JSON");
    assert!(!_check_effect.is_empty());

    // 5. Read ALL 17 canonical sections + sample `ui_update` and compare/write golden fixtures.
    let fixture_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../mobile/ios/Tests/EpsilonSharedTests/Fixtures/ui_model_sections");
    let update_mode = std::env::var("UPDATE_UI_MODEL_FIXTURES").as_deref() == Ok("1");
    if update_mode {
        std::fs::create_dir_all(&fixture_dir).expect("create fixture dir");
    }

    let sections: [(&str, u32); 19] = [
        ("streaming_tail.json", DIRTY_STREAM_TAIL),
        ("palette.json", DIRTY_PALETTE_LIST),
        ("slash_menu.json", DIRTY_SLASH_MENU),
        ("transcript.json", DIRTY_TRANSCRIPT),
        ("conversation_header.json", DIRTY_HEADER),
        ("board.json", DIRTY_WORKSPACE),
        ("sidebar_tree.json", DIRTY_SIDEBAR),
        ("modal.json", DIRTY_MODAL),
        ("diagnostics.json", DIRTY_DIAGNOSTICS),
        ("shell_chrome.json", DIRTY_SHELL),
        ("composer.json", DIRTY_COMPOSER),
        ("inbox.json", DIRTY_INBOX),
        ("agents_roster.json", DIRTY_AGENTS_ROSTER),
        ("inspector.json", DIRTY_INSPECTOR),
        ("file_drawer.json", DIRTY_FILE_DRAWER),
        ("voice_bar.json", DIRTY_VOICE_BAR),
        ("toasts.json", DIRTY_TOASTS),
        ("iui.json", DIRTY_IUI),
        ("onboarding.json", DIRTY_ONBOARDING),
    ];

    for (filename, bit) in sections {
        let val = read_section(handle, bit);
        let rendered = serde_json::to_string_pretty(&val).expect("pretty JSON") + "\n";
        let path = fixture_dir.join(filename);
        if update_mode {
            std::fs::write(&path, &rendered).expect("write golden fixture");
        } else {
            let expected = std::fs::read_to_string(&path).unwrap_or_else(|err| {
                panic!(
                    "missing golden fixture {} ({err}); run with UPDATE_UI_MODEL_FIXTURES=1",
                    path.display()
                )
            });
            assert_eq!(
                rendered,
                expected,
                "golden fixture drift detected in {}",
                path.display()
            );
        }
    }

    // Also snapshot a canonical `UiUpdate` (with typed `UiEffect`) for Swift Decodable parity.
    let update_rendered =
        serde_json::to_string_pretty(&voice_update).expect("pretty UiUpdate JSON") + "\n";
    let update_path = fixture_dir.join("ui_update.json");
    if update_mode {
        std::fs::write(&update_path, &update_rendered).expect("write ui_update golden fixture");
    } else {
        let expected = std::fs::read_to_string(&update_path).unwrap_or_else(|err| {
            panic!(
                "missing golden fixture {} ({err}); run with UPDATE_UI_MODEL_FIXTURES=1",
                update_path.display()
            )
        });
        assert_eq!(
            update_rendered,
            expected,
            "golden fixture drift detected in {}",
            update_path.display()
        );
    }

    // SAFETY: created above, freed once.
    unsafe { epsilon_ui_free(handle) };
}

#[test]
fn pairing_uri_v3_ffi_parses_safe_preview_and_rejects_v1_and_query_params() {
    use epsilon_crypto::{Ed25519KeyPair, format_pairing_uri_v3};
    use epsilon_mobile_ffi::epsilon_mobile_mesh_parse_pairing_uri_v3;
    use epsilon_proto::{PAIRING_V3_VERSION, PairV3Payload};

    let host_key = Ed25519KeyPair::from_secret_bytes(&[0x42; 32]);
    let secret_hex = "ab".repeat(32);
    let payload = PairV3Payload {
        v: PAIRING_V3_VERSION,
        host_peer_id: host_key.peer_id(),
        direct_addrs: vec!["127.0.0.1:41234".to_owned()],
        relay_url: Some("https://relay.example.com".to_owned()),
        session_id: "0123456789abcdef0123456789abcdef".to_owned(),
        ephemeral_secret: secret_hex.clone(),
        expires_at_ms: 1_900_000_000_000,
        node_label: Some("mac-studio".to_owned()),
    };
    let uri = format_pairing_uri_v3(&payload).expect("format v3 uri");
    let c_uri = CString::new(uri.expose_uri()).expect("cstr");
    // SAFETY: valid NUL-terminated C string.
    let parsed = unsafe { take_json(epsilon_mobile_mesh_parse_pairing_uri_v3(c_uri.as_ptr())) };
    assert_eq!(parsed["ok"], json!(true), "parsed={parsed}");
    let raw_json = serde_json::to_string(&parsed).expect("json");
    assert!(
        !raw_json.contains(&secret_hex),
        "ephemeral_secret MUST NOT be echoed in preview JSON!"
    );
    assert!(
        !raw_json.contains("epsilon-pair://v3#"),
        "raw URI MUST NOT be echoed in preview JSON!"
    );
    assert_eq!(parsed["data"]["host_peer_id"], json!(host_key.peer_id()));
    assert_eq!(parsed["data"]["node_label"], json!("mac-studio"));
    assert_eq!(
        parsed["data"]["session_id"],
        json!("0123456789abcdef0123456789abcdef")
    );

    // Reject v1 URI fail-closed.
    let v1 = CString::new("epsilon-pair://v1#abc").expect("v1");
    // SAFETY: valid NUL-terminated C string.
    let v1_res = unsafe { take_json(epsilon_mobile_mesh_parse_pairing_uri_v3(v1.as_ptr())) };
    assert_eq!(v1_res["ok"], json!(false));

    // Reject `?query` parameters fail-closed.
    let with_q = CString::new(format!("{}?secret=leak", uri.expose_uri())).expect("q");
    // SAFETY: valid NUL-terminated C string.
    let q_res = unsafe { take_json(epsilon_mobile_mesh_parse_pairing_uri_v3(with_q.as_ptr())) };
    assert_eq!(q_res["ok"], json!(false));
}

#[test]
fn ffi_sidebar_project_first_and_org_tree_intents_roundtrip_deterministically() {
    use epsilon_proto::{
        GatewayNodeSnapshot, MemberState, MeshGatewaySnapshot, ModelConfig, NodeCapabilities,
        NodeTrustTier, PeerId, ProjectRecord, SwarmId, SwarmMember, SwarmRoster, WorkspaceMode,
    };
    use epsilon_ui_model::SidebarFilterMode;
    use std::collections::BTreeMap;

    let handle = create_model(SurfaceCapabilities::macos(), 1_700_000_000_000);
    // SAFETY: valid handle created above.
    let boot = take_json(unsafe { epsilon_ui_bootstrap(handle) });
    assert_eq!(boot["ok"], true);
    let gw_id = boot["data"]["effects"]
        .as_array()
        .and_then(|arr| {
            arr.iter()
                .find(|e| e["method"] == "mesh.gateway.snapshot")
                .and_then(|e| e["id"].as_u64())
        })
        .expect("mesh.gateway.snapshot id");

    let mut members = BTreeMap::new();
    for (name, sid, state, parent, depth) in [
        ("coordinator", "s0", MemberState::Waiting, None, 0u32),
        ("dir-a", "s1", MemberState::Working, Some("coordinator"), 1),
        ("eng-1", "s2", MemberState::Working, Some("dir-a"), 2),
        ("eng-old", "s3", MemberState::Stopped, Some("dir-a"), 2),
    ] {
        members.insert(
            name.to_owned(),
            SwarmMember {
                name: name.to_owned(),
                session_id: SessionId::from(sid),
                state,
                model: ModelConfig::new("gemini-4-neon"),
                workspace_mode: WorkspaceMode::Worktree,
                workspace_path: format!("/code/epsilon/{name}"),
                branch: Some(format!("epsilon/{name}")),
                spawned_by: parent.map(str::to_owned),
                parent: parent.map(str::to_owned),
                host_peer: None,
                ephemeral: false,
                depth,
                last_board_seq: 9,
                dispatch_epoch: 1,
                fault_counters: Default::default(),
                disposition: None,
            },
        );
    }

    let snap = MeshGatewaySnapshot {
        local_peer_id: PeerId::from("peer-local"),
        nodes: vec![GatewayNodeSnapshot {
            peer_id: PeerId::from("peer-local"),
            label: "Mac".to_owned(),
            trust_tier: NodeTrustTier::OwnerDevice,
            is_local: true,
            online: true,
            capabilities: NodeCapabilities::default(),
            projects: vec![
                ProjectRecord {
                    slug: ProjectSlug::from("epsilon"),
                    title: "Epsilon Core".to_owned(),
                    repo_path: "/code/epsilon".to_owned(),
                    kind: epsilon_proto::ProjectKind::Repo,
                    area_uuid: None,
                    canonical_git_remote: None,
                    default_model: None,
                    token_budget: None,
                    mcp_config_path: None,
                    inherit_global_mcp: None,
                    skills_paths: Vec::new(),
                    reflection_policy: Default::default(),
                    direnv_mode: None,
                    cos: None,
                    created_at_ms: 1,
                    updated_at_ms: 1,
                },
                ProjectRecord {
                    slug: ProjectSlug::from("idle-lab"),
                    title: "Idle Lab".to_owned(),
                    repo_path: "/code/idle-lab".to_owned(),
                    kind: epsilon_proto::ProjectKind::Repo,
                    area_uuid: None,
                    canonical_git_remote: None,
                    default_model: None,
                    token_budget: None,
                    mcp_config_path: None,
                    inherit_global_mcp: None,
                    skills_paths: Vec::new(),
                    reflection_policy: Default::default(),
                    direnv_mode: None,
                    cos: None,
                    created_at_ms: 1,
                    updated_at_ms: 1,
                },
            ],
            swarms: vec![SwarmRoster {
                swarm_id: SwarmId::from("sw-craft"),
                title: "UI Tree Craft".to_owned(),
                base_repo_path: "/code/epsilon".to_owned(),
                project: Some(ProjectSlug::from("epsilon")),
                members,
                stall_timeout_ms: None,
                created_at_ms: 1,
                archived: false,
                archived_at_ms: None,
            }],
            sessions: vec![json!({
                "session_id": "sess-eps-direct",
                "title": "Direct Session",
                "workspace_path": "/code/epsilon",
                "state": "streaming",
                "project_key": "epsilon"
            })],
            cos_agents: Vec::new(),
            last_refreshed_ms: Some(10),
            health_state: None,
            transport_path: Default::default(),
            rtt_ms: None,
            active_addr: None,
            daemon_version: None,
            protocol_version: None,
            cert_expires_at_ms: None,
            last_error_code: None,
            last_error: None,
        }],
        budgets: vec![],
        pending_approvals_count: 0,
        relay: None,
    };

    let _ = apply_wire(
        handle,
        &UiWireInput::ServerFrame {
            peer_id: None,
            frame: ServerFrame::Response(RpcResponse::ok(
                RpcId::from(gw_id),
                serde_json::to_value(snap).unwrap(),
            )),
        },
    );

    let sb = read_section(handle, DIRTY_SIDEBAR);
    assert_eq!(sb["active_projects"].as_array().unwrap().len(), 1);
    assert_eq!(sb["active_projects"][0]["name"], json!("Epsilon Core"));
    // Running-only active count: dir-a (Working) + eng-1 (Working) + direct RunningTool session = 3
    // (Waiting coordinator is excluded).
    assert_eq!(sb["active_projects"][0]["active_agent_count"], json!(3));
    assert_eq!(sb["idle_projects_count"], json!(1));
    assert_eq!(sb["filter_mode"], json!("all"));
    // Coordinator flattened: dir-a is at depth 0, eng-1 at depth 1
    let vis_rows = sb["active_projects"][0]["active_swarms"][0]["visible_rows"]
        .as_array()
        .unwrap();
    assert_eq!(vis_rows.len(), 2);
    assert_eq!(vis_rows[0]["role_label"], json!("Director"));
    assert_eq!(vis_rows[0]["depth"], json!(0));
    assert_eq!(vis_rows[1]["prefix"], json!("└─ "));
    assert_eq!(vis_rows[1]["ancestor_continuations"], json!([false]));

    // Dispatch new intents across C-ABI
    let u_node = dispatch_intent(
        handle,
        &UiIntent::ToggleSwarmTreeNode {
            swarm_id: "sw-craft".to_owned(),
            host_peer: None,
            member_name: "dir-a".to_owned(),
        },
    );
    let dirty_bits = u_node["dirty"].as_u64().unwrap() as u32;
    assert_ne!(dirty_bits & DIRTY_SIDEBAR, 0);
    assert_ne!(dirty_bits & DIRTY_AGENTS_ROSTER, 0);

    let sb_after_collapse = read_section(handle, DIRTY_SIDEBAR);
    let vis_collapsed = sb_after_collapse["active_projects"][0]["active_swarms"][0]["visible_rows"]
        .as_array()
        .unwrap();
    assert_eq!(vis_collapsed.len(), 1);
    assert_eq!(vis_collapsed[0]["is_collapsed"], json!(true));
    assert_eq!(vis_collapsed[0]["total_descendant_count"], json!(2));
    assert_eq!(vis_collapsed[0]["active_descendant_count"], json!(1));

    let _ = dispatch_intent(
        handle,
        &UiIntent::SetSidebarFilterMode {
            mode: SidebarFilterMode::Active,
        },
    );
    let sb_active = read_section(handle, DIRTY_SIDEBAR);
    assert_eq!(sb_active["filter_mode"], json!("active"));
    assert_eq!(sb_active["show_idle_projects"], json!(false));

    let _ = dispatch_intent(
        handle,
        &UiIntent::SetSidebarFilterMode {
            mode: SidebarFilterMode::All,
        },
    );
    let sb_all = read_section(handle, DIRTY_SIDEBAR);
    assert_eq!(sb_all["filter_mode"], json!("all"));
    assert_eq!(sb_all["show_idle_projects"], json!(true));

    let _ = dispatch_intent(
        handle,
        &UiIntent::SetSidebarQuery {
            query: "idle lab".to_owned(),
        },
    );
    let sb_query = read_section(handle, DIRTY_SIDEBAR);
    assert_eq!(sb_query["active_projects"].as_array().unwrap().len(), 0);
    assert_eq!(sb_query["idle_projects"].as_array().unwrap().len(), 1);
    assert_eq!(sb_query["idle_projects"][0]["collapsed"], json!(false));

    // SAFETY: created above, freed once.
    unsafe { epsilon_ui_free(handle) };
}

#[test]
fn agent_tree_c_abi_roundtrip_hydration_collapse_routing_and_canonical_rpcs() {
    use epsilon_proto::{
        AgentDisposition, AgentId, AgentNode, BoardBinding, MESH_COS_SCOPE_ID, MemberFaultCounters,
        ModelConfig, PrivacyBoundary, ReplicationScope, ScopeId, ScopePolicy, WorkspaceMode,
    };
    use epsilon_ui_model::{ActiveModal, AgentTab, SpawnAgentModalState};

    #[allow(clippy::too_many_arguments)]
    fn make_node(
        id: &str,
        slug: &str,
        parent_id: Option<&str>,
        session_id: &str,
        label: &str,
        project: Option<&str>,
        privacy: PrivacyBoundary,
        disposition: AgentDisposition,
    ) -> AgentNode {
        AgentNode {
            id: AgentId::new(id).expect("valid agent id"),
            slug: slug.to_owned(),
            parent_id: parent_id.map(|p| AgentId::new(p).expect("valid parent id")),
            session_id: SessionId::from(session_id),
            label: label.to_owned(),
            project: project.map(ProjectSlug::from),
            privacy,
            replication: if privacy == PrivacyBoundary::Sealed {
                ReplicationScope::OwnerDevicesOnly
            } else {
                ReplicationScope::MeshWide
            },
            single_voice: false,
            policy: ScopePolicy::default(),
            model: ModelConfig::new("gemini-4-neon"),
            workspace_mode: WorkspaceMode::Worktree,
            workspace_path: format!("/srv/{slug}"),
            branch: None,
            direnv_mode: None,
            shared_cached_content: None,
            has_memory: false,
            boot_skills: Vec::new(),
            board: None,
            disposition,
            dispatch_epoch: 0,
            fault_counters: MemberFaultCounters::default(),
            ephemeral: false,
            enabled: true,
            archived: false,
            archived_at_ms: None,
            provenance: None,
            pinned_node: None,
            lease_epoch: 0,
            remote_dispatched: false,
            created_at_ms: 100,
            updated_at_ms: 200,
        }
    }

    let handle = create_model(SurfaceCapabilities::ios(), 1_700_000_000_000);

    // 1. Trigger RefreshAgents and correlate the emitted `agent.tree` RPC request.
    let refresh = dispatch_intent(handle, &UiIntent::Ui(UiEvent::RefreshAgents));
    let tree_rpc_id = refresh["effects"]
        .as_array()
        .expect("effects array")
        .iter()
        .find(|e| e["effect"] == "rpc_call" && e["method"] == "agent.tree")
        .and_then(|e| e["id"].as_u64())
        .expect("RefreshAgents must emit agent.tree RPC call");

    // 2. Feed PR 2 `agent.tree` "nodes" response across C-ABI (`/` -> `/epsilon` -> `/epsilon/worker-1`
    //    plus a `Sealed` `/finances` subtree).
    let mut root = make_node(
        MESH_COS_SCOPE_ID,
        "root",
        None,
        "sess-root",
        "Chief of Staff",
        None,
        PrivacyBoundary::Standard,
        AgentDisposition::Idle {
            implicit: false,
            summary: None,
        },
    );
    root.has_memory = true;
    root.policy.persistent = Some(true);

    let mut eps_cos = make_node(
        "cos.epsilon",
        "epsilon",
        Some(MESH_COS_SCOPE_ID),
        "sess-cos-epsilon",
        "Epsilon CoS",
        Some("epsilon"),
        PrivacyBoundary::Standard,
        AgentDisposition::Working,
    );
    eps_cos.has_memory = true;
    eps_cos.policy.persistent = Some(true);

    let mut worker = make_node(
        "eps.worker-1",
        "worker-1",
        Some("cos.epsilon"),
        "sess-worker-1",
        "Worker 1",
        Some("epsilon"),
        PrivacyBoundary::Standard,
        AgentDisposition::Working,
    );
    worker.board = Some(BoardBinding {
        board_scope_id: ScopeId::new("sw-eps").unwrap(),
        handle: "worker-1".to_owned(),
        last_board_seq: 7,
    });

    let mut sealed_fin = make_node(
        "cos.finances",
        "finances",
        Some(MESH_COS_SCOPE_ID),
        "sess-cos-finances",
        "Finances CoS",
        Some("finances"),
        PrivacyBoundary::Sealed,
        AgentDisposition::Idle {
            implicit: false,
            summary: Some("Private ledger".to_owned()),
        },
    );
    sealed_fin.has_memory = true;

    let hydrate_update = apply_wire(
        handle,
        &UiWireInput::ServerFrame {
            peer_id: None,
            frame: ServerFrame::Response(RpcResponse::ok(
                RpcId::from(tree_rpc_id),
                json!({
                    "roots": [],
                    "total": 4,
                    "nodes": [
                        { "path": "/", "node": root },
                        { "path": "/epsilon", "node": eps_cos },
                        { "path": "/epsilon/worker-1", "node": worker },
                        { "path": "/finances", "node": sealed_fin },
                    ],
                }),
            )),
        },
    );
    assert_ne!(
        hydrate_update["dirty"].as_u64().unwrap() as u32 & DIRTY_SIDEBAR,
        0,
        "agent.tree hydration must dirty DIRTY_SIDEBAR"
    );

    // 3. Read `sidebar_tree` section JSON and verify recursive `agent_tree.roots` + Sealed badge.
    let sb = read_section(handle, DIRTY_SIDEBAR);
    let tree = &sb["agent_tree"];
    assert_eq!(tree["total_nodes"], json!(4));
    assert_eq!(tree["active_nodes"], json!(2));
    let roots = tree["roots"].as_array().expect("agent_tree.roots array");
    assert_eq!(roots.len(), 1);
    assert_eq!(roots[0]["id"], json!(MESH_COS_SCOPE_ID));
    assert_eq!(roots[0]["path"], json!("/"));
    assert_eq!(roots[0]["is_root"], json!(true));
    assert_eq!(roots[0]["depth"], json!(0));

    let root_children = roots[0]["children"].as_array().expect("root children");
    assert_eq!(root_children.len(), 2);
    // Active `/epsilon` sorts before idle `/finances`.
    let eps_view = &root_children[0];
    assert_eq!(eps_view["id"], json!("cos.epsilon"));
    assert_eq!(eps_view["path"], json!("/epsilon"));
    assert_eq!(eps_view["depth"], json!(1));
    assert_eq!(eps_view["is_active"], json!(true));
    assert_eq!(eps_view["collapsed"], json!(false));
    assert_eq!(eps_view["privacy"], json!("standard"));

    let eps_children = eps_view["children"].as_array().expect("epsilon children");
    assert_eq!(eps_children.len(), 1);
    assert_eq!(eps_children[0]["id"], json!("eps.worker-1"));
    assert_eq!(eps_children[0]["path"], json!("/epsilon/worker-1"));
    assert_eq!(eps_children[0]["depth"], json!(2));
    assert_eq!(eps_children[0]["board_scope_id"], json!("sw-eps"));
    assert_eq!(eps_children[0]["board_handle"], json!("worker-1"));

    let fin_view = &root_children[1];
    assert_eq!(fin_view["id"], json!("cos.finances"));
    assert_eq!(fin_view["path"], json!("/finances"));
    assert_eq!(fin_view["privacy"], json!("sealed"));
    assert_eq!(fin_view["disposition"]["disposition"], json!("idle"));

    // 4. Toggle collapse on `/epsilon` via `ToggleAgentNodeCollapsed` and verify round-trip.
    let collapse_u = dispatch_intent(
        handle,
        &UiIntent::ToggleAgentNodeCollapsed {
            node_id: AgentId::new("cos.epsilon").unwrap(),
        },
    );
    assert_ne!(
        collapse_u["dirty"].as_u64().unwrap() as u32 & DIRTY_SIDEBAR,
        0
    );
    let sb_collapsed = read_section(handle, DIRTY_SIDEBAR);
    assert_eq!(
        sb_collapsed["agent_tree"]["roots"][0]["children"][0]["collapsed"],
        json!(true)
    );

    let _ = dispatch_intent(
        handle,
        &UiIntent::ToggleAgentNodeCollapsed {
            node_id: AgentId::new("cos.epsilon").unwrap(),
        },
    );
    let sb_expanded = read_section(handle, DIRTY_SIDEBAR);
    assert_eq!(
        sb_expanded["agent_tree"]["roots"][0]["children"][0]["collapsed"],
        json!(false)
    );

    // 5. Select `/epsilon/worker-1` on Board tab -> verify canonical `UiRoute::Agent` + `selected_node_id`.
    let sel_u = dispatch_intent(
        handle,
        &UiIntent::SelectAgentNode {
            node_id: AgentId::new("eps.worker-1").unwrap(),
            tab: Some(AgentTab::Board),
        },
    );
    assert_ne!(sel_u["dirty"].as_u64().unwrap() as u32 & DIRTY_SHELL, 0);
    let shell = read_section(handle, DIRTY_SHELL);
    assert_eq!(shell["route"]["route"], json!("agent"));
    assert_eq!(shell["route"]["node_id"], json!("eps.worker-1"));
    assert_eq!(shell["route"]["tab"], json!("board"));
    let sb_selected = read_section(handle, DIRTY_SIDEBAR);
    assert_eq!(
        sb_selected["agent_tree"]["selected_node_id"],
        json!("eps.worker-1")
    );

    // 6. Open & update `SpawnAgent` modal -> verify `DIRTY_MODAL` exposes `spawn_agent`.
    let _ = dispatch_intent(
        handle,
        &UiIntent::Ui(UiEvent::OpenModal {
            modal: ActiveModal::SpawnAgent,
            project: Some("epsilon".to_owned()),
        }),
    );
    let _ = dispatch_intent(
        handle,
        &UiIntent::UpdateSpawnAgentModal {
            form: SpawnAgentModalState {
                parent_id: Some("/epsilon".to_owned()),
                name: "worker-2".to_owned(),
                project: Some(ProjectSlug::from("epsilon")),
                workspace_mode: WorkspaceMode::Worktree,
                skills: vec!["rust".to_owned()],
                has_memory: true,
                privacy: PrivacyBoundary::OwnerPrivate,
                model: Some("gemini-4-neon".to_owned()),
                brief: Some("Verify PR 6".to_owned()),
                persistent: false,
                new_board: true,
            },
        },
    );
    let modal = read_section(handle, DIRTY_MODAL);
    assert_eq!(modal["active_modal"], json!("spawn_agent"));
    assert_eq!(modal["spawn_agent"]["parent_id"], json!("/epsilon"));
    assert_eq!(modal["spawn_agent"]["name"], json!("worker-2"));
    assert_eq!(modal["spawn_agent"]["project"], json!("epsilon"));
    assert_eq!(modal["spawn_agent"]["workspace_mode"], json!("worktree"));
    assert_eq!(modal["spawn_agent"]["skills"], json!(["rust"]));
    assert_eq!(modal["spawn_agent"]["has_memory"], json!(true));
    assert_eq!(modal["spawn_agent"]["privacy"], json!("owner_private"));
    assert_eq!(modal["spawn_agent"]["new_board"], json!(true));

    // 7. Dispatch `SendToAgent` -> emits canonical `agent.send` RPC effect.
    let send_u = dispatch_intent(
        handle,
        &UiIntent::SendToAgent {
            target: "/epsilon/worker-1".to_owned(),
            prompt: "Run cargo nextest".to_owned(),
            mode: Some("steer".to_owned()),
            wait: false,
        },
    );
    let send_rpc = send_u["effects"]
        .as_array()
        .expect("send effects")
        .iter()
        .find(|e| e["effect"] == "rpc_call" && e["method"] == "agent.send")
        .expect("SendToAgent must emit canonical agent.send RPC effect");
    assert_eq!(send_rpc["params"]["target"], json!("/epsilon/worker-1"));
    assert_eq!(send_rpc["params"]["prompt"], json!("Run cargo nextest"));
    assert_eq!(send_rpc["params"]["mode"], json!("steer"));
    assert_eq!(send_rpc["params"]["wait"], json!(false));

    // 8. Dispatch `SpawnAgentNode` -> emits canonical `agent.spawn` RPC effect with `parent`.
    let spawn_u = dispatch_intent(
        handle,
        &UiIntent::SpawnAgentNode {
            parent: Some("/epsilon".to_owned()),
            name: "worker-2".to_owned(),
            project: Some(ProjectSlug::from("epsilon")),
            workspace_mode: WorkspaceMode::Worktree,
            skills: vec!["rust".to_owned()],
            has_memory: true,
            privacy: PrivacyBoundary::OwnerPrivate,
            model: Some("gemini-4-neon".to_owned()),
            brief: Some("Verify PR 6".to_owned()),
            persistent: false,
            new_board: true,
        },
    );
    let spawn_rpc = spawn_u["effects"]
        .as_array()
        .expect("spawn effects")
        .iter()
        .find(|e| e["effect"] == "rpc_call" && e["method"] == "agent.spawn")
        .expect("SpawnAgentNode must emit canonical agent.spawn RPC effect");
    assert_eq!(spawn_rpc["params"]["parent"], json!("/epsilon"));
    assert_eq!(spawn_rpc["params"]["name"], json!("worker-2"));
    assert_eq!(spawn_rpc["params"]["project"], json!("epsilon"));
    assert_eq!(spawn_rpc["params"]["workspace_mode"], json!("worktree"));
    assert_eq!(spawn_rpc["params"]["privacy"], json!("owner_private"));
    assert_eq!(spawn_rpc["params"]["has_memory"], json!(true));
    assert_eq!(spawn_rpc["params"]["new_board"], json!(true));

    // 9. Dispatch `RequestAgentDigest` -> emits canonical `agent.digest` RPC effect.
    let digest_u = dispatch_intent(
        handle,
        &UiIntent::RequestAgentDigest {
            target: Some("/epsilon".to_owned()),
            project: Some(ProjectSlug::from("epsilon")),
        },
    );
    let digest_rpc = digest_u["effects"]
        .as_array()
        .expect("digest effects")
        .iter()
        .find(|e| e["effect"] == "rpc_call" && e["method"] == "agent.digest")
        .expect("RequestAgentDigest must emit canonical agent.digest RPC effect");
    assert_eq!(digest_rpc["params"]["target"], json!("/epsilon"));
    assert_eq!(digest_rpc["params"]["project"], json!("epsilon"));

    // 10. NULL-pointer & malformed JSON fail-closed checks on ADR 0028 intent dispatch paths.
    let null_intent = take_json(unsafe { epsilon_ui_dispatch_intent(handle, ptr::null()) });
    assert_eq!(null_intent["ok"], false);
    assert_eq!(null_intent["error"]["code"], "null_pointer");

    let valid_send_json =
        cstr(r#"{"intent":"send_to_agent","target":"/epsilon","prompt":"hi","wait":false}"#);
    let null_handle =
        take_json(unsafe { epsilon_ui_dispatch_intent(ptr::null_mut(), valid_send_json.as_ptr()) });
    assert_eq!(null_handle["ok"], false);
    assert_eq!(null_handle["error"]["code"], "null_pointer");

    for bad_payload in [
        r#"{"intent":"send_to_agent","target":"/epsilon"}"#, // missing required `prompt`
        r#"{"intent":"select_agent_node"}"#,                 // missing required `node_id`
        r#"{"intent":"spawn_agent_node","name":"w","privacy":"bogus_privacy"}"#, // invalid enum
        r#"{"intent":"toggle_agent_node_collapsed","node_id":123}"#, // wrong type
        "{truncated",
    ] {
        let c_bad = cstr(bad_payload);
        // SAFETY: live handle & valid C string.
        let res = take_json(unsafe { epsilon_ui_dispatch_intent(handle, c_bad.as_ptr()) });
        assert_eq!(res["ok"], false, "expected fail-closed for {bad_payload}");
        assert_eq!(
            res["error"]["code"], "invalid_json",
            "expected invalid_json for {bad_payload}: {res}"
        );
    }

    // SAFETY: created above, freed once.
    unsafe { epsilon_ui_free(handle) };
}

#[test]
fn agent_tree_swift_dto_coding_keys_match_rust_wire_format() {
    use epsilon_proto::{
        AgentDisposition, AgentId, MESH_COS_SCOPE_ID, PrivacyBoundary, ScopeId, WorkspaceMode,
    };
    use epsilon_ui_model::{
        AgentTab, AgentTreeNodeView, AgentTreeSidebarView, SpawnAgentModalState, UiRoute,
    };

    let repo_root = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .and_then(|p| p.parent())
        .expect("workspace root")
        .to_path_buf();
    let swift_dtos = std::fs::read_to_string(
        repo_root.join("mobile/ios/Sources/EpsilonShared/FFI/UiModelSectionDTOs.swift"),
    )
    .expect("read UiModelSectionDTOs.swift");
    let swift_bridge = std::fs::read_to_string(
        repo_root.join("mobile/ios/Sources/EpsilonShared/FFI/UiModelFFIBridge.swift"),
    )
    .expect("read UiModelFFIBridge.swift");

    // Verify all expected Swift DTO symbols exist.
    for symbol in [
        "public enum AgentTabDTO",
        "public enum PrivacyBoundaryDTO",
        "public enum WorkspaceModeDTO",
        "public struct AgentDispositionDTO",
        "public struct AgentTreeNodeViewDTO",
        "public struct AgentTreeSidebarViewDTO",
        "public struct SpawnAgentModalStateDTO",
        "case agentTree = \"agent_tree\"",
        "case spawnAgent = \"spawn_agent\"",
        "case nodeId = \"node_id\"",
    ] {
        assert!(
            swift_dtos.contains(symbol),
            "UiModelSectionDTOs.swift must declare `{symbol}`"
        );
    }
    assert!(
        swift_bridge.contains("func readAgentTree()"),
        "UiModelFFIBridge.swift must expose `readAgentTree()` helper"
    );

    // Mechanically verify every serialized JSON key of Rust's PR 4 wire structs is represented in
    // Swift's `UiModelSectionDTOs.swift` CodingKeys (either as `"snake_case"` or `case ident`).
    let node_sample = AgentTreeNodeView {
        id: AgentId::new("cos.epsilon").unwrap(),
        path: "/epsilon".to_owned(),
        slug: "epsilon".to_owned(),
        label: "Epsilon".to_owned(),
        session_id: SessionId::from("sess-1"),
        parent_id: Some(AgentId::new(MESH_COS_SCOPE_ID).unwrap()),
        project: Some(ProjectSlug::from("epsilon")),
        privacy: PrivacyBoundary::Sealed,
        disposition: AgentDisposition::Idle {
            implicit: false,
            summary: Some("ok".to_owned()),
        },
        model_id: "gemini-4-neon".to_owned(),
        workspace_mode: WorkspaceMode::Worktree,
        has_memory: true,
        board_scope_id: Some(ScopeId::new("sw-1").unwrap()),
        board_handle: Some("coordinator".to_owned()),
        pinned_node: Some(epsilon_proto::PeerId::from("a".repeat(64))),
        unread_mentions: 2,
        depth: 1,
        collapsed: false,
        is_active: true,
        is_root: false,
        is_persistent: true,
        archived: false,
        children: Vec::new(),
    };
    let sidebar_sample = AgentTreeSidebarView {
        roots: vec![node_sample.clone()],
        total_nodes: 1,
        active_nodes: 1,
        unread_inbox_count: 0,
        selected_node_id: Some(AgentId::new("cos.epsilon").unwrap()),
    };
    let modal_sample = SpawnAgentModalState {
        parent_id: Some("/epsilon".to_owned()),
        name: "worker-1".to_owned(),
        project: Some(ProjectSlug::from("epsilon")),
        workspace_mode: WorkspaceMode::Worktree,
        skills: vec!["rust".to_owned()],
        has_memory: true,
        privacy: PrivacyBoundary::OwnerPrivate,
        model: Some("gemini-4-neon".to_owned()),
        brief: Some("brief".to_owned()),
        persistent: true,
        new_board: true,
    };
    let route_sample = UiRoute::Agent {
        peer_id: Some(epsilon_proto::PeerId::from("b".repeat(64))),
        node_id: AgentId::new("cos.epsilon").unwrap(),
        tab: AgentTab::Board,
    };

    for (label, val) in [
        (
            "AgentTreeNodeView",
            serde_json::to_value(&node_sample).unwrap(),
        ),
        (
            "AgentTreeSidebarView",
            serde_json::to_value(&sidebar_sample).unwrap(),
        ),
        (
            "SpawnAgentModalState",
            serde_json::to_value(&modal_sample).unwrap(),
        ),
        (
            "UiRoute::Agent",
            serde_json::to_value(&route_sample).unwrap(),
        ),
    ] {
        let obj = val.as_object().expect("JSON object");
        for key in obj.keys() {
            let quoted = format!("\"{key}\"");
            let bare_case = format!(" {key}");
            assert!(
                swift_dtos.contains(&quoted) || swift_dtos.contains(&bare_case),
                "Swift UiModelSectionDTOs.swift is missing wire key `{key}` from Rust `{label}`"
            );
        }
    }
}
