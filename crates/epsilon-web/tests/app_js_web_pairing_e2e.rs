//! Real JS/DOM execution + Real Rust `WasmBridge` behavioral regression tests for
//! Browser SPAKE2 Web Pairing in `crates/epsilon-web/assets/app.js`:
//!
//! 1. Fix #1: `runBrowserWebPairHandshake` MUST call `pushFreshEphemeralSeed()` (`wasm.push_ephemeral_seed`)
//!    with 32 fresh random bytes strictly BEFORE `wasm.spake2_begin_web_pair`, and fail closed
//!    (scrubbing `invite.pin`, showing error banner, opening zero sockets, calling `spake2_begin_web_pair`
//!    zero times) if seed injection fails. Verified against the REAL Rust `WasmBridge` too!
//! 2. Fix #3: During `[coordA, coordB]` failover, when `coordA` opens, receives Frame 1, replies with
//!    `RELAY_OP_ERROR` (triggering handoff to `coordB`), and asynchronously fires a delayed `"close"`
//!    event while `coordB` is active, `coordA`'s stale `"close"` MUST NOT abort `coordB` — `coordB`
//!    completes the SPAKE2 handshake, displays the SAS banner, and persists ONLY the peer bundle
//!    (never the raw invite or PIN in Web Storage).

use std::io::{ErrorKind, Write};
use std::process::{Command, Stdio};

use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use epsilon_crypto::{
    ChaCha20Poly1305Cipher, Ed25519KeyPair, EnvelopeCipher, PairIdentityProof, PairRole,
    Spake2Host, WIRE_TAG_PAIR_SPAKE2, X25519KeyPair, derive_pair_sas, format_sas_display,
    issue_node_cert, open_pair_confirm_frame, seal_pair_confirm_frame_with_nonce,
};
use epsilon_proto::{NodeCertClaims, NodeTrustTier, PeerId, SignedNodeCert};
use epsilon_web_ui::noise_client::{Spake2FinishWebPairResponse, WebPairIssuedBundle};
use epsilon_web_ui::wasm_abi::WasmHostBridge;
use serde_json::{Value, json};

const APP_JS_PATH: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/assets/app.js");
const WEB_PAIR_BUNDLE_AAD_DOMAIN: &[u8] = b"eps-web-pair-bundle-v1\0";

#[test]
fn real_wasm_bridge_spake2_web_pair_requires_ephemeral_seed_and_completes_handshake() {
    let slot_id = "0123456789abcdef0123456789abcdef";
    let pin = "482-913";
    let client_ed_secret = [0x21u8; 32];
    let client_x_secret = [0x22u8; 32];
    let begin_req_json = serde_json::to_string(&json!({
        "slot_id": slot_id,
        "pin": pin,
        "client_ed25519_secret_hex": hex_encode(&client_ed_secret),
        "client_x25519_secret_hex": hex_encode(&client_x_secret),
        "label": "Browser (pwa.example)"
    }))
    .unwrap();

    // 1. Fail closed when NO ephemeral seed has been pushed yet!
    let mut bridge = WasmHostBridge::default();
    assert!(
        bridge.spake2_begin_web_pair_str(&begin_req_json).is_err(),
        "REAL WasmHostBridge::spake2_begin_web_pair_str MUST fail when push_ephemeral_seed was not called"
    );

    // 2. Push 32-byte CSPRNG seed -> begin succeeds and emits Wire-Tag 0x02 Frame 1.
    bridge.push_ephemeral_seed(&[0x33u8; 32]).unwrap();
    let begin_resp_str = bridge
        .spake2_begin_web_pair_str(&begin_req_json)
        .expect("spake2_begin_web_pair_str must succeed after push_ephemeral_seed")
        .to_owned();
    let begin_resp: Value = serde_json::from_str(&begin_resp_str).unwrap();
    assert_eq!(begin_resp["slot_id"].as_str(), Some(slot_id));
    let frame1 = STANDARD
        .decode(begin_resp["frame1_b64"].as_str().unwrap())
        .unwrap();
    assert_eq!(frame1.first(), Some(&WIRE_TAG_PAIR_SPAKE2));
    let client_hello: Value = serde_json::from_slice(&frame1[1..]).unwrap();
    let p_b: [u8; 32] = STANDARD
        .decode(client_hello["p_b_b64"].as_str().unwrap())
        .unwrap()
        .try_into()
        .unwrap();

    // 3. Real host SPAKE2 responder derives keys, builds Frame 2 (`WebPairHostHello`),
    //    verifies Frame 3 (`WebPairClientConfirm`), and seals Frame 4 (`WebPairCompletion`).
    let ca = Ed25519KeyPair::from_secret_bytes(&[0x10u8; 32]);
    let host_ed = Ed25519KeyPair::from_secret_bytes(&[0x11u8; 32]);
    let host_x = X25519KeyPair::from_secret_bytes([0x12u8; 32]);
    let host_peer_id = host_ed.peer_id();
    let host_cert = make_cert(
        &ca,
        host_peer_id.clone(),
        "host-box",
        NodeTrustTier::DevServer,
    );

    let (host_state, p_a) = Spake2Host::start_with_entropy(slot_id, pin, [0x44u8; 64]).unwrap();
    let host_keys = host_state.derive_keys(&p_b).unwrap();
    let host_proof = PairIdentityProof::sign(
        PairRole::Host,
        host_peer_id.clone(),
        &host_ed,
        host_x.public_key_hex(),
        &host_keys.transcript_hash,
    );
    let host_confirm = seal_pair_confirm_frame_with_nonce(
        slot_id,
        PairRole::Host,
        &host_keys,
        &host_proof,
        [0x51u8; 12],
    )
    .unwrap();
    let mut frame2 = vec![WIRE_TAG_PAIR_SPAKE2];
    frame2.extend_from_slice(
        &serde_json::to_vec(&json!({
            "p_a_b64": STANDARD.encode(p_a),
            "host_confirm": host_confirm,
        }))
        .unwrap(),
    );

    // Push 12-byte entropy nonce for Frame 3 confirm sealing, then finish step 1 (Frame 2 -> Frame 3 + SAS).
    bridge.push_entropy_nonce(&[0x52u8; 12]).unwrap();
    let step1_str = bridge
        .spake2_finish_web_pair_str(
            &serde_json::to_string(&json!({ "frame2_b64": STANDARD.encode(&frame2) })).unwrap(),
        )
        .expect("spake2_finish_web_pair Frame 2")
        .to_owned();
    let step1: Spake2FinishWebPairResponse = serde_json::from_str(&step1_str).unwrap();
    let (sas_display, frame3_b64, host_x_seen) = match step1 {
        Spake2FinishWebPairResponse::AwaitingOwnerConfirm {
            sas_display,
            frame3_b64,
            host_x25519_pubkey_hex,
            ..
        } => (sas_display, frame3_b64, host_x25519_pubkey_hex),
        other => panic!("expected AwaitingOwnerConfirm, got {other:?}"),
    };
    assert_eq!(host_x_seen, host_x.public_key_hex());
    assert_eq!(
        sas_display,
        format_sas_display(&derive_pair_sas(&host_keys.transcript_hash))
    );

    // Host verifies Frame 3 confirm frame.
    let frame3 = STANDARD.decode(&frame3_b64).unwrap();
    assert_eq!(frame3.first(), Some(&WIRE_TAG_PAIR_SPAKE2));
    let client_confirm_val: Value = serde_json::from_slice(&frame3[1..]).unwrap();
    let joiner_confirm: epsilon_crypto::PairConfirmFrame =
        serde_json::from_value(client_confirm_val["joiner_confirm"].clone()).unwrap();
    let joiner_proof =
        open_pair_confirm_frame(slot_id, PairRole::Joiner, &host_keys, &joiner_confirm).unwrap();

    // Host seals Frame 4 (`WebPairIssuedBundle`).
    let client_ed = Ed25519KeyPair::from_secret_bytes(&client_ed_secret);
    let issued_cert = make_cert(
        &ca,
        client_ed.peer_id(),
        "Browser (pwa.example)",
        NodeTrustTier::OwnerDevice,
    );
    assert_eq!(joiner_proof.node_id, client_ed.peer_id());
    let bundle = WebPairIssuedBundle {
        issued_cert,
        host_peer_id: host_peer_id.clone(),
        host_label: "host-box".to_owned(),
        host_cert,
        mesh_ca_public_key_hex: ca.public_key_hex(),
        tunnel_x25519_pubkey_hex: host_x.public_key_hex(),
        relay_slot_id: "aa".repeat(32),
        loopback_ws_port: Some(29471),
        bound_origin: Some("https://pwa.example".to_owned()),
    };
    let nonce = [0x53u8; 12];
    let mut aad = Vec::with_capacity(WEB_PAIR_BUNDLE_AAD_DOMAIN.len() + 32);
    aad.extend_from_slice(WEB_PAIR_BUNDLE_AAD_DOMAIN);
    aad.extend_from_slice(&host_keys.transcript_hash);
    let ct = ChaCha20Poly1305Cipher
        .encrypt(
            &host_keys.session_key,
            &nonce,
            &aad,
            &serde_json::to_vec(&bundle).unwrap(),
        )
        .unwrap();
    let mut frame4 = vec![WIRE_TAG_PAIR_SPAKE2];
    frame4.extend_from_slice(
        &serde_json::to_vec(&json!({
            "status": "approved",
            "nonce_b64": STANDARD.encode(nonce),
            "ciphertext_b64": STANDARD.encode(ct),
        }))
        .unwrap(),
    );

    let step2_str = bridge
        .spake2_finish_web_pair_str(
            &serde_json::to_string(&json!({ "frame4_b64": STANDARD.encode(&frame4) })).unwrap(),
        )
        .expect("spake2_finish_web_pair Frame 4")
        .to_owned();
    let step2: Spake2FinishWebPairResponse = serde_json::from_str(&step2_str).unwrap();
    match step2 {
        Spake2FinishWebPairResponse::Completed { bundle: decrypted } => {
            assert_eq!(*decrypted, bundle);
        }
        other => panic!("expected Completed, got {other:?}"),
    }
}

const NODE_WEB_PAIR_HARNESS: &str = r##"
const fs = require("node:fs");
const vm = require("node:vm");
const assert = require("node:assert/strict");

const appJsPath = process.env.EPSILON_APP_JS_PATH;
const scenario = process.env.EPSILON_PAIR_SCENARIO;
const inviteB64Url = process.env.EPSILON_PAIR_INVITE_B64URL;
const expectedHostXHex = process.env.EPSILON_EXPECTED_HOST_X_HEX;
const expectedSasDisplay = process.env.EPSILON_EXPECTED_SAS_DISPLAY;
const issuedBundleJson = process.env.EPSILON_ISSUED_BUNDLE_JSON;
assert.ok(appJsPath && scenario && inviteB64Url);

const appJsSource = fs.readFileSync(appJsPath, "utf8");

class FakeElement {
  constructor(tag, doc) {
    this.tagName = tag.toUpperCase();
    this._doc = doc;
    this.id = "";
    this.className = "";
    this.dataset = {};
    this.children = [];
    this.parentNode = null;
    this.textContent = "";
    this.value = "";
    this._attrs = new Map();
    this._listeners = new Map();
  }
  get firstChild() { return this.children[0] || null; }
  setAttribute(k, v) {
    this._attrs.set(k, String(v));
    if (k === "id") this.id = String(v);
    if (k === "class") this.className = String(v);
  }
  getAttribute(k) { return this._attrs.has(k) ? this._attrs.get(k) : null; }
  appendChild(child) {
    child.parentNode = this;
    this.children.push(child);
    return child;
  }
  prepend(child) {
    child.parentNode = this;
    this.children.unshift(child);
  }
  removeChild(child) {
    const idx = this.children.indexOf(child);
    if (idx >= 0) {
      this.children.splice(idx, 1);
      child.parentNode = null;
    }
  }
  addEventListener(type, fn) {
    if (!this._listeners.has(type)) this._listeners.set(type, []);
    this._listeners.get(type).push(fn);
  }
  querySelectorAll() { return []; }
  querySelector() { return null; }
  contains(node) {
    let cur = node;
    while (cur) { if (cur === this) return true; cur = cur.parentNode; }
    return false;
  }
  get fullText() {
    return this.textContent + this.children.map((c) => c.fullText).join("");
  }
}

const doc = {
  documentElement: { dataset: {} },
  visibilityState: "visible",
  body: null,
  activeElement: null,
  getElementById(id) {
    const walk = (n) => {
      if (n.id === id) return n;
      for (const c of n.children) {
        const hit = walk(c);
        if (hit) return hit;
      }
      return null;
    };
    return walk(this.body);
  },
  querySelector(sel) {
    if (sel.startsWith("#")) return this.getElementById(sel.slice(1));
    return null;
  },
  createElement(tag) {
    const el = new FakeElement(tag, this);
    if (tag.toLowerCase() === "template") {
      Object.defineProperty(el, "content", { get: () => el });
    }
    return el;
  },
  addEventListener() {},
};
doc.body = new FakeElement("body", doc);
doc.activeElement = doc.body;
const appRoot = new FakeElement("div", doc);
appRoot.setAttribute("id", "app");
doc.body.appendChild(appRoot);

const memory = new WebAssembly.Memory({ initial: 4 });
let allocCursor = 1024;
const enc = new TextEncoder();
const dec = new TextDecoder("utf-8");

function allocBytes(len) {
  const ptr = allocCursor;
  allocCursor += len + 16;
  return ptr;
}
function writeResultStr(str) {
  const bytes = enc.encode(str);
  const ptr = allocBytes(bytes.length);
  new Uint8Array(memory.buffer, ptr, bytes.length).set(bytes);
  lastCryptoPtr = ptr;
  return bytes.length;
}

let lastCryptoPtr = 0;
let lastHtmlPtr = 0;
let lastHtmlLen = 0;
let lastOutgoingPtr = 0;
let lastHostEffectsPtr = 0;
const wasmCallLog = [];
let queuedSeeds = [];
let capturedSeedHex = null;
let capturedBeginReqJson = null;
let nonceCount = 0;
let spake2BeginCount = 0;
let bannerStatesSeen = [];

const wasmExports = {
  memory,
  wasm_alloc(len) { return allocBytes(len >>> 0); },
  wasm_free() {},
  init_state() {},
  set_trust_mode() { return 0; },
  set_peer_connection_state() {},
  set_relay_failover_status() {},
  handle_ui_event() { return 0; },
  handle_ui_intent() { return 0; },
  handle_server_frame() { return 0; },
  render_html() {
    const bytes = enc.encode('<div class="eps-shell"></div>');
    lastHtmlPtr = allocBytes(bytes.length);
    lastHtmlLen = bytes.length;
    new Uint8Array(memory.buffer, lastHtmlPtr, bytes.length).set(bytes);
    return lastHtmlLen;
  },
  render_full_html() { return wasmExports.render_html(); },
  render_region_html(regionId) {
    let str = "";
    if (regionId === 10) {
      str = JSON.stringify({
        theme: "dark",
        sidebar_open: true,
        diagnostics_open: false,
        artifact_drawer_open: false,
        active_modal_kind: null,
        active_view: "transcript",
        active_session_id: null,
        is_cos: false,
        transcript_version: 0,
        composer_text_version: 0,
        show_trace: false,
        has_older_entries: false,
        is_empty: true,
      });
    } else if (regionId === 13) {
      str = "{}";
    }
    const bytes = enc.encode(str);
    lastHtmlPtr = allocBytes(bytes.length);
    new Uint8Array(memory.buffer, lastHtmlPtr, bytes.length).set(bytes);
    return bytes.length;
  },
  has_outgoing() { return 0; },
  clear_last_outgoing() {},
  last_html_ptr() { return lastHtmlPtr; },
  render_dirty_regions() { return 0; },
  take_dirty_mask() { return 0; },
  dirty_mask() { return 0; },
  take_outgoing_json() {
    const bytes = enc.encode("[]");
    lastOutgoingPtr = allocBytes(bytes.length);
    new Uint8Array(memory.buffer, lastOutgoingPtr, bytes.length).set(bytes);
    return bytes.length;
  },
  last_outgoing_ptr() { return lastOutgoingPtr; },
  take_host_effects_json() {
    const bytes = enc.encode("[]");
    lastHostEffectsPtr = allocBytes(bytes.length);
    new Uint8Array(memory.buffer, lastHostEffectsPtr, bytes.length).set(bytes);
    return bytes.length;
  },
  last_host_effects_ptr() { return lastHostEffectsPtr; },
  last_crypto_result_ptr() { return lastCryptoPtr; },
  clear_last_crypto_result() { lastCryptoPtr = 0; },
  push_ephemeral_seed(ptr, len) {
    const bytes = new Uint8Array(memory.buffer, ptr, len).slice();
    wasmCallLog.push({ fn: "push_ephemeral_seed", len: bytes.length });
    if (scenario === "seed_fail") {
      return -1;
    }
    assert.equal(bytes.length, 32, "push_ephemeral_seed MUST receive 32 bytes");
    assert.ok(bytes.some((b) => b !== 0), "ephemeral seed must be non-zero CSPRNG bytes");
    capturedSeedHex = Buffer.from(bytes).toString("hex");
    queuedSeeds.push(bytes);
    return 0;
  },
  push_entropy_nonce(ptr, len) {
    assert.equal(len, 12, "push_entropy_nonce MUST receive 12 bytes");
    nonceCount += 1;
    wasmCallLog.push({ fn: "push_entropy_nonce", len });
    return 0;
  },
  spake2_begin_web_pair(ptr, len) {
    spake2BeginCount += 1;
    const rawJson = dec.decode(new Uint8Array(memory.buffer, ptr, len));
    wasmCallLog.push({ fn: "spake2_begin_web_pair" });
    if (queuedSeeds.length === 0) {
      // Mirrors REAL WasmBridge::spake2_begin_web_pair_str failing closed without a queued seed!
      return 0;
    }
    queuedSeeds.shift();
    capturedBeginReqJson = rawJson;
    const req = JSON.parse(rawJson);
    const frame1 = Buffer.concat([
      Buffer.from([0x02]),
      Buffer.from(JSON.stringify({ slot_id: req.slot_id, p_b_b64: Buffer.alloc(32, 0x7a).toString("base64") })),
    ]);
    return writeResultStr(JSON.stringify({
      slot_id: req.slot_id,
      frame1_b64: frame1.toString("base64"),
    }));
  },
  spake2_finish_web_pair(ptr, len) {
    const rawJson = dec.decode(new Uint8Array(memory.buffer, ptr, len));
    const req = JSON.parse(rawJson);
    wasmCallLog.push({ fn: "spake2_finish_web_pair", hasFrame2: !!req.frame2_b64, hasFrame4: !!req.frame4_b64 });
    if (req.frame2_b64) {
      assert.ok(nonceCount >= 1, "push_entropy_nonce MUST be called before Frame 2 -> Frame 3");
      const frame3 = Buffer.concat([
        Buffer.from([0x02]),
        Buffer.from(JSON.stringify({ joiner_confirm: { ok: true } })),
      ]);
      return writeResultStr(JSON.stringify({
        step: "awaiting_owner_confirm",
        sas_code: "123456",
        sas_display: expectedSasDisplay,
        host_peer_id: JSON.parse(issuedBundleJson).host_peer_id,
        host_x25519_pubkey_hex: expectedHostXHex,
        frame3_b64: frame3.toString("base64"),
      }));
    }
    if (req.frame4_b64) {
      return writeResultStr(JSON.stringify({
        step: "completed",
        bundle: JSON.parse(issuedBundleJson),
      }));
    }
    return 0;
  },
  noise_begin_handshake() { return 0; },
  noise_finish_handshake() { return 0; },
};

function makeRelayFrame(streamId, op, payloadBytes) {
  const payload = payloadBytes || new Uint8Array(0);
  const out = new Uint8Array(5 + payload.length);
  new DataView(out.buffer).setUint32(0, streamId >>> 0, false);
  out[4] = op & 0xff;
  out.set(payload, 5);
  return out.buffer;
}

const socketsCreated = [];
class FakeWebSocket {
  static OPEN = 1;
  static CLOSED = 3;
  constructor(url) {
    this.url = url;
    this.binaryType = "blob";
    this.readyState = 0;
    this._listeners = new Map();
    this.sent = [];
    socketsCreated.push(this);

    // Only simulate pairing traffic for pairing sockets (e2eeCarrier's shared relay socket
    // does not send RELAY_OP_OPEN when no peers are paired yet).
    setTimeout(() => {
      if (this.readyState === FakeWebSocket.CLOSED) return;
      this.readyState = FakeWebSocket.OPEN;
      this._emit("open", {});
    }, 5);
  }
  addEventListener(type, fn) {
    if (!this._listeners.has(type)) this._listeners.set(type, []);
    this._listeners.get(type).push(fn);
  }
  _emit(type, ev) {
    for (const fn of (this._listeners.get(type) || [])) fn(ev);
  }
  send(data) {
    const bytes = data instanceof Uint8Array ? data : new Uint8Array(data);
    this.sent.push(bytes);
    if (bytes.length < 5) return;
    const streamId = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength).getUint32(0, false);
    const op = bytes[4];
    const payload = bytes.subarray(5);

    if (scenario === "failover_stale_close") {
      if (this.url.includes("coord-a.example") && op === 0x01 /* RELAY_OP_OPEN */) {
        // coordA received Frame 1 -> reply with RELAY_OP_ERROR (triggers handoff to coordB),
        // then fire a delayed stale `"close"` AFTER coordB has already started!
        setTimeout(() => {
          this._emit("message", { data: makeRelayFrame(streamId, 0x05 /* RELAY_OP_ERROR */, new Uint8Array([0x04])) });
        }, 5);
      } else if (this.url.includes("coord-b.example") && op === 0x01 /* RELAY_OP_OPEN */) {
        // coordB receives Frame 1 -> send Frame 2 (after coordA's stale close fires!)
        setTimeout(() => {
          const frame2 = Buffer.concat([Buffer.from([0x02]), Buffer.from(JSON.stringify({ host: "ok" }))]);
          this._emit("message", { data: makeRelayFrame(streamId, 0x02 /* RELAY_OP_DATA */, frame2) });
        }, 20);
      } else if (this.url.includes("coord-b.example") && op === 0x02 /* RELAY_OP_DATA */) {
        // Capture SAS banner state right when app.js sends Frame 3!
        const banner = doc.getElementById("eps-web-pair-banner");
        if (banner) {
          bannerStatesSeen.push({ state: banner.dataset.state, text: banner.fullText });
        }
        // coordB replies with Frame 4 (owner approved)
        setTimeout(() => {
          const frame4 = Buffer.concat([Buffer.from([0x02]), Buffer.from(JSON.stringify({ status: "approved" }))]);
          this._emit("message", { data: makeRelayFrame(streamId, 0x02 /* RELAY_OP_DATA */, frame4) });
        }, 10);
      }
    }
  }
  close() {
    if (this.readyState === FakeWebSocket.CLOSED) return;
    this.readyState = FakeWebSocket.CLOSED;
    // CRITICAL FOR FIX #3: emit async delayed `"close"` on the next timer tick (matching real browser
    // WebSocket semantics where `sock.close()` fires `"close"` asynchronously AFTER handoff!).
    setTimeout(() => {
      this._emit("close", { code: 1000 });
    }, 10);
  }
}

const localStorageMap = new Map();
const sessionStorageMap = new Map();
const makeStorage = (map) => ({
  getItem(k) { return map.has(k) ? map.get(k) : null; },
  setItem(k, v) { map.set(String(k), String(v)); },
  removeItem(k) { map.delete(String(k)); },
});

const historyCalls = [];
const loc = {
  protocol: "https:",
  host: "pwa.example",
  hostname: "pwa.example",
  origin: "https://pwa.example",
  pathname: "/",
  search: "",
  hash: `#pair=${inviteB64Url}`,
};

let cryptoCounter = 1;
const sandbox = {
  console,
  setTimeout,
  clearTimeout,
  setInterval,
  clearInterval,
  queueMicrotask,
  URL,
  URLSearchParams,
  TextEncoder,
  TextDecoder,
  Uint8Array,
  DataView,
  ArrayBuffer,
  WebSocket: FakeWebSocket,
  WebAssembly: {
    Memory: WebAssembly.Memory,
    instantiateStreaming: async () => ({ instance: { exports: wasmExports } }),
    instantiate: async () => ({ instance: { exports: wasmExports } }),
  },
  fetch: async (url) => {
    if (url === "/v1/info") {
      return {
        ok: true,
        status: 200,
        json: async () => ({
          version: 1,
          hosted_ui: true,
          relay_ws_path: "/v1/relay/client/ws",
        }),
      };
    }
    return { ok: false, status: 404, text: async () => "not found", arrayBuffer: async () => new ArrayBuffer(0) };
  },
  document: doc,
  navigator: { userAgent: "NodeTest/1" },
  localStorage: makeStorage(localStorageMap),
  sessionStorage: makeStorage(sessionStorageMap),
  history: {
    replaceState(_state, _title, nextUrl) {
      historyCalls.push(nextUrl);
      loc.hash = "";
    },
  },
  location: loc,
  atob: (s) => Buffer.from(s, "base64").toString("binary"),
  btoa: (s) => Buffer.from(s, "binary").toString("base64"),
  crypto: {
    getRandomValues(arr) {
      for (let i = 0; i < arr.length; i += 1) {
        arr[i] = ((cryptoCounter++ * 37) + i + 1) & 0xff;
        if (arr[i] === 0) arr[i] = 1;
      }
      return arr;
    },
  },
  requestAnimationFrame: (fn) => setTimeout(fn, 0),
  addEventListener() {},
  matchMedia: () => ({ matches: false, addEventListener() {} }),
};
sandbox.window = sandbox;
sandbox.self = sandbox;

vm.createContext(sandbox);
vm.runInContext(appJsSource, sandbox, { filename: "app.js" });

// Assert synchronous top-of-file #pair= scrub BEFORE any async boot work!
assert.equal(loc.hash, "", "#pair= hash MUST be scrubbed synchronously at boot");
assert.equal(historyCalls.length, 1, "history.replaceState MUST be called synchronously once");
assert.equal(historyCalls[0], "/", "history.replaceState must strip #pair= leaving clean path");

setTimeout(() => {
  if (appRoot.textContent && appRoot.textContent.includes("boot error")) {
    console.error("APP_ROOT_BOOT_ERR:", appRoot.textContent);
  }
  const banner = doc.getElementById("eps-web-pair-banner");
  assert.ok(banner, `web pairing banner must be rendered (appRoot=${appRoot.textContent})`);

  // Raw PIN / invite MUST NEVER appear in localStorage or sessionStorage!
  for (const [k, v] of [...localStorageMap.entries(), ...sessionStorageMap.entries()]) {
    assert.ok(!v.includes("482-913"), `PIN must NEVER appear in Web Storage (${k})`);
    assert.ok(!v.includes(inviteB64Url), `raw invite must NEVER appear in Web Storage (${k})`);
  }

  if (scenario === "seed_fail") {
    assert.equal(spake2BeginCount, 0, "spake2_begin_web_pair MUST NOT be called when push_ephemeral_seed fails");
    const pairSockets = socketsCreated.filter((s) => s.sent.some((f) => f.length >= 5 && f[4] === 0x01));
    assert.equal(pairSockets.length, 0, "no pairing RELAY_OP_OPEN stream may be sent when seed fails");
    assert.equal(banner.dataset.state, "error", "error banner must be shown when seed injection fails");
    assert.equal(localStorageMap.get("eps_e2ee_paired_peers_v1"), undefined, "no peer may be persisted on failure");
    console.log("RESULT_JSON:" + JSON.stringify({ scenario: "seed_fail", ok: true }));
    process.exit(0);
  }

  if (scenario === "failover_stale_close") {
    // 1. Verify push_ephemeral_seed ran strictly BEFORE spake2_begin_web_pair!
    const seedIdx = wasmCallLog.findIndex((c) => c.fn === "push_ephemeral_seed");
    const beginIdx = wasmCallLog.findIndex((c) => c.fn === "spake2_begin_web_pair");
    assert.ok(seedIdx >= 0 && beginIdx > seedIdx, "push_ephemeral_seed MUST precede spake2_begin_web_pair");

    // 2. Verify BOTH coordA and coordB were dialed and coordA's stale close did NOT abort coordB!
    assert.ok(socketsCreated.some((s) => s.url.includes("coord-a.example")), "must dial primary coordA first");
    assert.ok(socketsCreated.some((s) => s.url.includes("coord-b.example")), "must fail over to coordB after RELAY_OP_ERROR");

    // 3. Verify SAS banner was displayed before Frame 4 completion, and final state is "paired"!
    assert.ok(
      bannerStatesSeen.some((b) => b.state === "sas" && b.text.includes(expectedSasDisplay)),
      `SAS banner with '${expectedSasDisplay}' must be shown during awaiting_owner_confirm`
    );
    assert.equal(banner.dataset.state, "paired", "pairing must reach 'paired' despite coordA stale close");

    // 4. Verify ONLY the issued peer bundle is stored in E2EE_PEERS_STORAGE_KEY!
    const storedPeers = JSON.parse(localStorageMap.get("eps_e2ee_paired_peers_v1") || "[]");
    assert.equal(storedPeers.length, 1, "exactly one paired peer must be persisted");
    assert.equal(storedPeers[0].peer_id, JSON.parse(issuedBundleJson).host_peer_id);
    assert.deepEqual(storedPeers[0].relay_urls, ["https://coord-a.example", "https://coord-b.example"]);

    console.log("RESULT_JSON:" + JSON.stringify({
      scenario: "failover_stale_close",
      capturedSeedHex,
      capturedBeginReqJson,
    }));
    process.exit(0);
  }
}, 220);
"##;

fn run_node_pair_scenario(
    scenario: &str,
    invite_b64url: &str,
    expected_host_x_hex: &str,
    expected_sas_display: &str,
    issued_bundle_json: &str,
) -> Option<Value> {
    let mut child = match Command::new("node")
        .arg("-")
        .env("EPSILON_APP_JS_PATH", APP_JS_PATH)
        .env("EPSILON_PAIR_SCENARIO", scenario)
        .env("EPSILON_PAIR_INVITE_B64URL", invite_b64url)
        .env("EPSILON_EXPECTED_HOST_X_HEX", expected_host_x_hex)
        .env("EPSILON_EXPECTED_SAS_DISPLAY", expected_sas_display)
        .env("EPSILON_ISSUED_BUNDLE_JSON", issued_bundle_json)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
    {
        Ok(c) => c,
        Err(err) if err.kind() == ErrorKind::NotFound => return None,
        Err(err) => panic!("failed to spawn node: {err}"),
    };
    child
        .stdin
        .as_mut()
        .unwrap()
        .write_all(NODE_WEB_PAIR_HARNESS.as_bytes())
        .unwrap();
    let out = child.wait_with_output().unwrap();
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        out.status.success(),
        "node web pair harness ({scenario}) failed (code={:?})\nstdout:\n{stdout}\nstderr:\n{stderr}",
        out.status.code()
    );
    let line = stdout
        .lines()
        .find_map(|l| l.strip_prefix("RESULT_JSON:"))
        .unwrap_or_else(|| panic!("missing RESULT_JSON in stdout:\n{stdout}\nstderr:\n{stderr}"));
    Some(serde_json::from_str(line).unwrap())
}

fn make_cert(
    ca: &Ed25519KeyPair,
    peer_id: PeerId,
    label: &str,
    trust_tier: NodeTrustTier,
) -> SignedNodeCert {
    issue_node_cert(
        NodeCertClaims {
            cert_id: format!("cert-{label}"),
            peer_id,
            label: label.to_owned(),
            trust_tier,
            can_enroll_ephemeral: false,
            allowed_projects: Vec::new(),
            issued_at_ms: 1_700_000_000_000,
            expires_at_ms: 1_800_000_000_000,
            delegation_depth: 0,
            issuer_cert_id: None,
        },
        ca,
    )
    .unwrap()
}

fn synthetic_test_fixture() -> (String, String, String, String) {
    let ca = Ed25519KeyPair::from_secret_bytes(&[0x61u8; 32]);
    let host_ed = Ed25519KeyPair::from_secret_bytes(&[0x62u8; 32]);
    let host_x = X25519KeyPair::from_secret_bytes([0x63u8; 32]);
    let client_ed = Ed25519KeyPair::from_secret_bytes(&[0x64u8; 32]);
    let host_peer_id: PeerId = host_ed.peer_id();
    let host_cert = make_cert(
        &ca,
        host_peer_id.clone(),
        "synth-host",
        NodeTrustTier::DevServer,
    );
    let issued_cert = make_cert(
        &ca,
        client_ed.peer_id(),
        "Browser (pwa.example)",
        NodeTrustTier::OwnerDevice,
    );
    let invite = json!({
        "v": 1,
        "mode": "web",
        "slot_id": "0123456789abcdef0123456789abcdef",
        "pin": "482-913",
        "tunnel_x25519_pubkey_hex": host_x.public_key_hex(),
        "relay_slot_id": "bb".repeat(32),
        "loopback_ws_port": 29471,
        "relay_url": "https://coord-a.example",
        "failover_relay_url": "https://coord-b.example"
    });
    let invite_b64url = URL_SAFE_NO_PAD.encode(serde_json::to_vec(&invite).unwrap());
    let bundle = WebPairIssuedBundle {
        issued_cert,
        host_peer_id,
        host_label: "synth-host".to_owned(),
        host_cert,
        mesh_ca_public_key_hex: ca.public_key_hex(),
        tunnel_x25519_pubkey_hex: host_x.public_key_hex(),
        relay_slot_id: "bb".repeat(32),
        loopback_ws_port: Some(29471),
        bound_origin: Some("https://pwa.example".to_owned()),
    };
    (
        invite_b64url,
        host_x.public_key_hex(),
        "123-456".to_owned(),
        serde_json::to_string(&bundle).unwrap(),
    )
}

#[test]
fn real_app_js_boot_pair_seed_order_and_coord_a_to_coord_b_stale_close_failover() {
    let (invite_b64url, host_x_hex, sas_display, bundle_json) = synthetic_test_fixture();
    let Some(res) = run_node_pair_scenario(
        "failover_stale_close",
        &invite_b64url,
        &host_x_hex,
        &sas_display,
        &bundle_json,
    ) else {
        return;
    };

    // Feed the EXACT 32-byte seed AND EXACT JSON payload emitted by REAL `app.js` into the REAL
    // Rust `WasmBridge` to prove byte-for-byte ABI & cryptographic compatibility!
    let seed_hex = res["capturedSeedHex"].as_str().unwrap();
    let begin_req_json = res["capturedBeginReqJson"].as_str().unwrap();
    let seed_bytes = hex_decode(seed_hex);
    assert_eq!(seed_bytes.len(), 32);

    let mut bridge = WasmHostBridge::default();
    // Without the seed pushed first, REAL WasmHostBridge fails closed!
    assert!(bridge.spake2_begin_web_pair_str(begin_req_json).is_err());
    // With the exact seed pushed by REAL app.js, REAL WasmHostBridge succeeds!
    bridge.push_ephemeral_seed(&seed_bytes).unwrap();
    let resp_str = bridge
        .spake2_begin_web_pair_str(begin_req_json)
        .expect("REAL WasmHostBridge must accept exact JSON produced by real app.js");
    let resp: Value = serde_json::from_str(resp_str).unwrap();
    assert_eq!(
        resp["slot_id"].as_str(),
        Some("0123456789abcdef0123456789abcdef")
    );
    let frame1 = STANDARD
        .decode(resp["frame1_b64"].as_str().unwrap())
        .unwrap();
    assert_eq!(frame1.first(), Some(&WIRE_TAG_PAIR_SPAKE2));
}

#[test]
fn real_app_js_seed_injection_failure_fails_closed_and_scrubs_pin() {
    let (invite_b64url, host_x_hex, sas_display, bundle_json) = synthetic_test_fixture();
    let Some(res) = run_node_pair_scenario(
        "seed_fail",
        &invite_b64url,
        &host_x_hex,
        &sas_display,
        &bundle_json,
    ) else {
        return;
    };
    assert_eq!(res["ok"], json!(true));
}

fn hex_encode(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        use std::fmt::Write as _;
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

fn hex_decode(s: &str) -> Vec<u8> {
    assert_eq!(s.len() % 2, 0);
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}
