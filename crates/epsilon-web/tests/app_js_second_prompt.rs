//! Deterministic JS/DOM execution regression tests for `crates/epsilon-web/assets/app.js`
//! proving that 1st -> 2nd -> 3rd+ consecutive prompt sends never crash `applyDirtyRegions`
//! (`TypeError: Assignment to constant variable.`), clear `.is-empty` on streaming, preserve
//! mid-turn drafts across `TurnCompleted`, and restore composer focus after Send-button submits.

use std::io::{ErrorKind, Write};
use std::process::{Command, Stdio};

const APP_JS_PATH: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/assets/app.js");

const NODE_HARNESS: &str = r#"
const fs = require("node:fs");
const vm = require("node:vm");
const assert = require("node:assert/strict");

const appJsPath = process.env.EPSILON_APP_JS_PATH;
assert.ok(appJsPath, "EPSILON_APP_JS_PATH env var must be set");
const appJsSource = fs.readFileSync(appJsPath, "utf8");

// Minimal deterministic synthetic DOM implementing only the APIs used by app.js.
class ClassList {
  constructor(el) {
    this.el = el;
    this.set = new Set();
  }
  _syncFromAttr(raw) {
    this.set = new Set(String(raw || "").split(/\s+/).filter(Boolean));
  }
  add(...names) { names.forEach((n) => this.set.add(n)); this.el._attrs.set("class", [...this.set].join(" ")); }
  remove(...names) { names.forEach((n) => this.set.delete(n)); this.el._attrs.set("class", [...this.set].join(" ")); }
  toggle(name, force) {
    const on = force === undefined ? !this.set.has(name) : Boolean(force);
    if (on) this.add(name); else this.remove(name);
    return on;
  }
  contains(name) { return this.set.has(name); }
}

function parseHtml(html, doc) {
  const root = new FakeElement("template-root", doc);
  const stack = [root];
  const tokenRe = /<(\/?)([a-zA-Z0-9-]+)([^>]*)>|([^<]+)/g;
  const selfClosing = new Set(["input", "br", "hr", "img", "meta", "link", "rect", "path", "line", "circle"]);
  let m;
  while ((m = tokenRe.exec(html)) !== null) {
    if (m[4] !== undefined) {
      const parent = stack[stack.length - 1];
      parent.textContent += m[4];
      if (parent.tagName === "TEXTAREA") parent.value += m[4];
      continue;
    }
    const isClose = m[1] === "/";
    const tag = m[2].toLowerCase();
    const attrStr = m[3] || "";
    if (isClose) {
      for (let i = stack.length - 1; i > 0; i--) {
        if (stack[i].tagName.toLowerCase() === tag) {
          stack.length = i;
          break;
        }
      }
      continue;
    }
    const el = new FakeElement(tag, doc);
    const attrRe = /([a-zA-Z0-9_-]+)(?:="([^"]*)")?/g;
    let am;
    while ((am = attrRe.exec(attrStr)) !== null) {
      const k = am[1];
      const v = am[2] !== undefined ? am[2] : "";
      el.setAttribute(k, v);
    }
    stack[stack.length - 1].appendChild(el);
    if (!selfClosing.has(tag) && !attrStr.trim().endsWith("/")) {
      stack.push(el);
    }
  }
  return root.children;
}

function matchesSimple(el, sel) {
  sel = sel.trim();
  if (!sel) return false;
  if (sel.includes(",")) return sel.split(",").some((part) => matchesSimple(el, part));
  // Split by descendant combinator (only last token matched against el, ancestors checked up tree)
  const parts = sel.split(/\s+/);
  const tail = parts[parts.length - 1];
  if (!matchesSingle(el, tail)) return false;
  let cur = el.parentNode;
  for (let i = parts.length - 2; i >= 0; i--) {
    let found = false;
    while (cur) {
      if (matchesSingle(cur, parts[i])) { found = true; cur = cur.parentNode; break; }
      cur = cur.parentNode;
    }
    if (!found) return false;
  }
  return true;
}

function matchesSingle(el, token) {
  if (!el || el.nodeType !== 1) return false;
  // Support :not(...)
  const notRe = /:not\(([^)]+)\)/g;
  let nm;
  while ((nm = notRe.exec(token)) !== null) {
    if (matchesSingle(el, nm[1])) return false;
  }
  const clean = token.replace(notRe, "");
  let rest = clean;
  const tagM = rest.match(/^([a-zA-Z0-9-]+)/);
  if (tagM) {
    if (el.tagName.toLowerCase() !== tagM[1].toLowerCase()) return false;
    rest = rest.slice(tagM[0].length);
  }
  const idM = rest.match(/#([a-zA-Z0-9_-]+)/);
  if (idM && el.id !== idM[1]) return false;
  const clsRe = /\.([a-zA-Z0-9_-]+)/g;
  let cm;
  while ((cm = clsRe.exec(rest)) !== null) {
    if (!el.classList.contains(cm[1])) return false;
  }
  const attrRe = /\[([a-zA-Z0-9_-]+)(?:="([^"]*)")?\]/g;
  let am;
  while ((am = attrRe.exec(rest)) !== null) {
    if (!el._attrs.has(am[1])) return false;
    if (am[2] !== undefined && el._attrs.get(am[1]) !== am[2]) return false;
  }
  return true;
}

class FakeElement {
  constructor(tag, doc) {
    this.nodeType = 1;
    this.tagName = tag.toUpperCase();
    this._doc = doc;
    this._attrs = new Map();
    this.dataset = {};
    this.classList = new ClassList(this);
    this.children = [];
    this.parentNode = null;
    this.style = { height: "" };
    this.listeners = new Map();
    this.textContent = "";
    this.value = "";
    this.selectionStart = 0;
    this.selectionEnd = 0;
    this.selectionDirection = "none";
    this.scrollTop = 0;
    this.scrollHeight = 100;
    this.clientHeight = 100;
    this.inert = false;
    this.hidden = false;
    this.disabled = false;
    this.open = false;
    this.id = "";
    this.name = "";
    this.type = "";
  }
  get isConnected() {
    let cur = this;
    while (cur) {
      if (cur === this._doc.body) return true;
      cur = cur.parentNode;
    }
    return false;
  }
  get firstElementChild() { return this.children[0] || null; }
  setAttribute(k, v) {
    this._attrs.set(k, String(v));
    if (k === "class") this.classList._syncFromAttr(v);
    else if (k === "id") this.id = String(v);
    else if (k === "name") this.name = String(v);
    else if (k === "type") this.type = String(v);
    else if (k === "disabled") this.disabled = true;
    else if (k === "hidden") this.hidden = true;
    else if (k === "open") this.open = true;
    else if (k.startsWith("data-")) {
      const camel = k.slice(5).replace(/-([a-z])/g, (_, c) => c.toUpperCase());
      this.dataset[camel] = String(v);
    }
  }
  getAttribute(k) { return this._attrs.has(k) ? this._attrs.get(k) : null; }
  hasAttribute(k) { return this._attrs.has(k); }
  appendChild(child) {
    child.parentNode = this;
    this.children.push(child);
    return child;
  }
  replaceChildren(...nodes) {
    this.children.forEach((c) => { c.parentNode = null; });
    this.children = [];
    nodes.forEach((n) => this.appendChild(n));
  }
  replaceWith(next) {
    if (!this.parentNode) return;
    const idx = this.parentNode.children.indexOf(this);
    if (idx >= 0) {
      next.parentNode = this.parentNode;
      this.parentNode.children[idx] = next;
      this.parentNode = null;
    }
  }
  remove() {
    if (!this.parentNode) return;
    const idx = this.parentNode.children.indexOf(this);
    if (idx >= 0) this.parentNode.children.splice(idx, 1);
    this.parentNode = null;
  }
  prepend(child) {
    child.parentNode = this;
    this.children.unshift(child);
  }
  insertAdjacentElement(_pos, child) {
    if (this.parentNode) this.parentNode.appendChild(child);
    else this.appendChild(child);
    return child;
  }
  set innerHTML(html) {
    if (this._doc.activeElement && this.contains(this._doc.activeElement)) {
      this._doc.activeElement = this._doc.body;
    }
    this.children.forEach((c) => { c.parentNode = null; });
    this.children = [];
    this.textContent = "";
    const parsed = parseHtml(String(html || ""), this._doc);
    for (const c of parsed) this.appendChild(c);
  }
  get innerHTML() { return this.textContent; }
  contains(node) {
    let cur = node;
    while (cur) {
      if (cur === this) return true;
      cur = cur.parentNode;
    }
    return false;
  }
  matches(sel) { return matchesSimple(this, sel); }
  closest(sel) {
    let cur = this;
    while (cur) {
      if (matchesSimple(cur, sel)) return cur;
      cur = cur.parentNode;
    }
    return null;
  }
  querySelectorAll(sel) {
    const out = [];
    const walk = (node) => {
      for (const c of node.children) {
        if (matchesSimple(c, sel)) out.push(c);
        walk(c);
      }
    };
    walk(this);
    return out;
  }
  querySelector(sel) { return this.querySelectorAll(sel)[0] || null; }
  focus() { this._doc.activeElement = this; }
  setSelectionRange(s, e) { this.selectionStart = s; this.selectionEnd = e; }
  getClientRects() { return [{ width: 10, height: 10 }]; }
  addEventListener(type, fn) {
    if (!this.listeners.has(type)) this.listeners.set(type, []);
    this.listeners.get(type).push(fn);
  }
  dispatchEvent(ev) {
    ev.target = ev.target || this;
    ev.preventDefault = ev.preventDefault || (() => { ev.defaultPrevented = true; });
    let cur = this;
    while (cur) {
      const fns = cur.listeners.get(ev.type) || [];
      for (const fn of fns) fn(ev);
      cur = ev.bubbles === false ? null : cur.parentNode;
    }
    // Also propagate to document / window for window-level keydown listeners
    if (ev.bubbles !== false) {
      for (const fn of (this._doc._listeners.get(ev.type) || [])) fn(ev);
      for (const fn of (this._doc._winListeners.get(ev.type) || [])) fn(ev);
    }
  }
}

const winListeners = new Map();
const docListeners = new Map();
const doc = {
  _listeners: docListeners,
  _winListeners: winListeners,
  documentElement: { dataset: {} },
  visibilityState: "visible",
  body: null,
  activeElement: null,
  getElementById(id) { return this.body.querySelector(`#${id}`); },
  querySelector(sel) { return this.body.querySelector(sel); },
  createElement(tag) {
    const el = new FakeElement(tag, this);
    if (tag.toLowerCase() === "template") {
      Object.defineProperty(el, "content", { get: () => el });
    }
    return el;
  },
  addEventListener(type, fn) {
    if (!docListeners.has(type)) docListeners.set(type, []);
    docListeners.get(type).push(fn);
  },
};
doc.body = new FakeElement("body", doc);
doc.activeElement = doc.body;
const appRoot = new FakeElement("div", doc);
appRoot.setAttribute("id", "app");
doc.body.appendChild(appRoot);

// Mock WASM linear memory + host ABI reproducing exact dirty-bit patterns of epsilon-web-ui.
const memory = new WebAssembly.Memory({ initial: 4 });
let allocCursor = 1024;
const enc = new TextEncoder();
const dec = new TextDecoder("utf-8");

function writeStrToMem(str) {
  const bytes = enc.encode(str);
  const ptr = allocCursor;
  allocCursor += bytes.length + 16;
  new Uint8Array(memory.buffer, ptr, bytes.length).set(bytes);
  return { ptr, len: bytes.length };
}

let busy = false;
let isEmpty = true;
let dirtyMask = 0;
let composerTextVersion = 0;
let transcriptVersion = 0;
let outgoing = [];
let transcriptItems = [];
let lastHtmlPtr = 0;
let lastOutgoingPtr = 0;
let lastHostEffectsPtr = 0;
const uiEventsSeen = [];
const wsSent = [];

function renderComposerHtml() {
  const stopBtn = busy
    ? `<button type="button" class="eps-stop-btn" data-action="cancel-turn">Stop</button>`
    : "";
  const placeholder = busy ? "Queue a follow-up..." : "Ask anything...";
  return `<div class="eps-composer-dock"><div class="eps-composer-wrap"><div class="eps-region-slot" data-region="slash-menu"></div><form class="eps-composer" data-action="submit-prompt"><textarea name="prompt" class="eps-composer-input" placeholder="${placeholder}"></textarea><div class="eps-composer-bar">${stopBtn}<button type="submit" class="eps-send-btn">Send</button></div></form></div></div>`;
}

function renderTranscriptHtml() {
  if (transcriptItems.length === 0 && !busy) {
    return `<section class="eps-transcript"><div class="eps-empty-hero">Empty</div></section>`;
  }
  const items = transcriptItems.map((t) => `<article class="eps-item ${t.cls}"><div class="eps-prose">${t.text}</div></article>`).join("");
  return `<section class="eps-transcript">${items}</section>`;
}

function renderFullShell() {
  const emptyCls = isEmpty ? " is-empty" : "";
  // Include an unrelated `.eps-empty` outside `[data-scroll-key="transcript"]` to prove
  // the transcript scroller follows Rust shell metadata independently of diagnostics.
  return `<div class="eps-shell"><div class="eps-region-slot" data-region="sidebar"></div><div class="eps-region-slot" data-region="workspace"><div class="eps-workspace"><div class="eps-region-slot" data-region="header"></div><div class="eps-scroll-area${emptyCls}" data-scroll-key="transcript"><main class="eps-stream" data-region="transcript">${renderTranscriptHtml()}</main></div><div data-region="composer">${renderComposerHtml()}</div></div></div><div class="eps-region-slot" data-region="diagnostics"><div class="eps-empty">No errors</div></div><div class="eps-region-slot" data-region="modal"></div></div>`;
}

const wasmExports = {
  memory,
  wasm_alloc(len) {
    const p = allocCursor;
    allocCursor += Math.max(len, 1) + 16;
    return p;
  },
  wasm_free() {},
  init_state() { dirtyMask = 0x7FFFF; return 0; },
  take_dirty_mask() { const m = dirtyMask; dirtyMask = 0; return m; },
  has_outgoing() { return outgoing.length > 0 ? 1 : 0; },
  take_outgoing_json() {
    const s = JSON.stringify(outgoing);
    outgoing = [];
    const { ptr, len } = writeStrToMem(s);
    lastOutgoingPtr = ptr;
    return len;
  },
  last_outgoing_ptr() { return lastOutgoingPtr; },
  clear_last_outgoing() {},
  take_host_effects_json() {
    const { ptr, len } = writeStrToMem("[]");
    lastHostEffectsPtr = ptr;
    return len;
  },
  last_host_effects_ptr() { return lastHostEffectsPtr; },
  render_html() {
    dirtyMask = 0;
    const { ptr, len } = writeStrToMem(renderFullShell());
    lastHtmlPtr = ptr;
    return len;
  },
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
        active_session_id: "sess-synthetic-1",
        is_cos: false,
        transcript_version: transcriptVersion,
        composer_text_version: composerTextVersion,
        show_trace: false,
        has_older_entries: false,
        is_empty: isEmpty,
      });
    } else if (regionId === 12) str = renderComposerHtml();
    else if (regionId === 8) str = renderTranscriptHtml();
    else if (regionId === 7) str = `<p>${transcriptItems[transcriptItems.length - 1]?.text || ""}</p>`;
    else if (regionId === 3) str = `<div class="eps-empty">No errors</div>`;
    else if (regionId === 13) str = "{}"; // empty IUI blocks -> triggers patchIuiBlocksInPlace() === false fallback!
    else str = "";
    const { ptr, len } = writeStrToMem(str);
    lastHtmlPtr = ptr;
    return len;
  },
  last_html_ptr() { return lastHtmlPtr; },
  handle_ui_event(ptr, len) {
    const evt = JSON.parse(dec.decode(new Uint8Array(memory.buffer, ptr, len)));
    uiEventsSeen.push(evt);
    if (evt.type === "connection_changed") {
      // Exact bits that previously crashed `const mask`.
      dirtyMask |= (1 << 4) | (1 << 9) | (1 << 18);
    } else if (evt.type === "submit_prompt") {
      composerTextVersion += 1;
      outgoing.push({
        id: outgoing.length + 1,
        method: "session.prompt",
        params: { session_id: "sess-synthetic-1", text: evt.text, mode: evt.mode },
      });
      // Exact DIRTY_ALL_SECTIONS expanded by UiModel::expand_dirty_mask(DIRTY_ALL)!
      dirtyMask |= 0x7FFFF;
    }
    return 0;
  },
  handle_server_frame(ptr, len) {
    const frame = JSON.parse(dec.decode(new Uint8Array(memory.buffer, ptr, len)));
    if (frame.kind === "turn_started") {
      busy = true;
      isEmpty = false;
      transcriptVersion += 1;
      transcriptItems.push({ cls: "eps-assistant is-streaming", text: "" });
      dirtyMask |= (1 << 0) | (1 << 10); // DIRTY_STREAM_TAIL | DIRTY_COMPOSER
    } else if (frame.kind === "turn_delta") {
      transcriptVersion += 1;
      transcriptItems[transcriptItems.length - 1].text += frame.delta;
      dirtyMask |= (1 << 0); // DIRTY_STREAM_TAIL
    } else if (frame.kind === "turn_completed") {
      busy = false;
      transcriptVersion += 1;
      transcriptItems[transcriptItems.length - 1].cls = "eps-assistant";
      // Exact TurnCompleted + SessionStateChanged(Idle) dirty bits (including DIRTY_ONBOARDING & DIRTY_IUI)!
      dirtyMask |= (1 << 3) | (1 << 4) | (1 << 6) | (1 << 10) | (1 << 17) | (1 << 18);
    } else if (frame.kind === "iui_only_fallback") {
      dirtyMask |= (1 << 17); // DIRTY_IUI only -> falls back to DIRTY_TRANSCRIPT
    }
    return 0;
  },
};

let wsInstance = null;
class FakeWebSocket {
  static CONNECTING = 0;
  static OPEN = 1;
  static CLOSING = 2;
  static CLOSED = 3;
  constructor(url) {
    this.url = url;
    this.readyState = FakeWebSocket.CONNECTING;
    this._listeners = new Map();
    wsInstance = this;
  }
  addEventListener(type, fn) {
    if (!this._listeners.has(type)) this._listeners.set(type, []);
    this._listeners.get(type).push(fn);
  }
  _emit(type, ev = {}) {
    for (const fn of (this._listeners.get(type) || [])) fn(ev);
  }
  send(data) { wsSent.push(JSON.parse(data)); }
  close() { this.readyState = FakeWebSocket.CLOSED; }
}

const rafQueue = [];
function flushRaf() {
  while (rafQueue.length > 0) {
    const fn = rafQueue.shift();
    fn();
  }
}

const sandbox = {
  console,
  TextEncoder,
  TextDecoder,
  URLSearchParams,
  Uint8Array,
  Set,
  Map,
  WeakMap,
  Number,
  Boolean,
  String,
  JSON,
  Math,
  Date,
  Error,
  Promise,
  AbortController,
  CSS: { escape: (s) => String(s) },
  WebSocket: FakeWebSocket,
  WebAssembly: {
    instantiateStreaming: async () => ({ instance: { exports: wasmExports } }),
    instantiate: async () => ({ instance: { exports: wasmExports } }),
  },
  fetch: async () => ({ ok: true, status: 200, arrayBuffer: async () => new ArrayBuffer(0), text: async () => "" }),
  document: doc,
  localStorage: { getItem: () => null, setItem: () => {} },
  window: null,
};
sandbox.window = {
  location: { search: "", hash: "", protocol: "http:", host: "127.0.0.1:8080", pathname: "/", reload() {} },
  history: { replaceState() {}, pushState() {} },
  innerWidth: 1280,
  matchMedia: () => ({ matches: false, addEventListener() {} }),
  requestAnimationFrame: (fn) => { rafQueue.push(fn); return rafQueue.length; },
  cancelAnimationFrame: () => {},
  setTimeout: () => 1,
  clearTimeout: () => {},
  setInterval: () => 1,
  clearInterval: () => {},
  addEventListener(type, fn) {
    if (!winListeners.has(type)) winListeners.set(type, []);
    winListeners.get(type).push(fn);
  },
  crypto: { getRandomValues: (a) => a },
};

(async () => {
  vm.runInNewContext(appJsSource, sandbox, { filename: "app.js" });
  // Wait for async boot() microtasks
  await new Promise((r) => setImmediate(r));

  // 1. WebSocket connects -> triggers DIRTY_ONBOARDING | DIRTY_SHELL (previously threw TypeError!)
  wsInstance.readyState = FakeWebSocket.OPEN;
  wsInstance._emit("open");
  flushRaf();

  // 2. Send Prompt #1 via Enter key
  let ta = appRoot.querySelector('textarea[name="prompt"]');
  assert.ok(ta, "composer textarea mounted");
  ta.focus();
  ta.value = "First prompt";
  ta.dispatchEvent({ type: "keydown", key: "Enter", shiftKey: false, altKey: false, metaKey: false, ctrlKey: false, bubbles: true });
  assert.equal(wsSent.length, 1);
  assert.equal(wsSent[0].params.text, "First prompt");
  assert.equal(wsSent[0].params.mode, "normal");

  // 3. Stream Turn #1 (TurnStarted replaces .eps-empty-hero and clears .is-empty via the full transcript region,
  //    even while an unrelated .eps-empty exists in diagnostics/modals!)
  assert.ok(appRoot.querySelector('[data-scroll-key="transcript"] .eps-empty-hero'), "real .eps-empty-hero present before first turn");
  assert.ok(appRoot.querySelector('[data-region="diagnostics"] .eps-empty'), "unrelated .eps-empty present outside scroller");
  wsInstance._emit("message", { data: JSON.stringify({ kind: "turn_started" }) });
  flushRaf();
  assert.ok(appRoot.querySelector("button.eps-stop-btn"), "Stop button visible while busy");
  assert.equal(appRoot.querySelector('[data-scroll-key="transcript"] .eps-empty-hero'), null, ".eps-empty-hero replaced on stream start");
  assert.equal(appRoot.querySelector('[data-scroll-key="transcript"]').classList.contains("is-empty"), false, ".is-empty cleared on stream start despite unrelated .eps-empty outside scroller");

  wsInstance._emit("message", { data: JSON.stringify({ kind: "turn_delta", delta: "Reply #1" }) });
  flushRaf();

  assert.equal(appRoot.querySelector(".eps-assistant.is-streaming .eps-prose p").textContent, "Reply #1");

  // 4. User types Prompt #2 draft BEFORE Turn #1 completes
  ta = appRoot.querySelector('textarea[name="prompt"]');
  ta.focus();
  ta.value = "Second prompt draft";
  ta.setSelectionRange(19, 19);

  // Turn #1 completes with DIRTY_ONBOARDING + DIRTY_IUI (previously threw TypeError!)
  wsInstance._emit("message", { data: JSON.stringify({ kind: "turn_completed" }) });
  flushRaf();
  assert.equal(appRoot.querySelector("button.eps-stop-btn"), null, "Stop button cleared on TurnCompleted");

  // Draft must survive TurnCompleted intact!
  ta = appRoot.querySelector('textarea[name="prompt"]');
  assert.equal(ta.value, "Second prompt draft", "mid-stream draft preserved across TurnCompleted");

  // 5. Submit Prompt #2 via Send button click (form submit path)
  const form = appRoot.querySelector('form[data-action="submit-prompt"]');
  const sendBtn = form.querySelector("button.eps-send-btn");
  sendBtn.focus();
  form.dispatchEvent({ type: "submit", bubbles: true });
  assert.equal(wsSent.length, 2);
  assert.equal(wsSent[1].params.text, "Second prompt draft");
  assert.equal(wsSent[1].params.mode, "normal");
  // Focus must return to the fresh composer textarea after Send button submit!
  const freshTa = appRoot.querySelector('textarea[name="prompt"]');
  assert.ok(doc.activeElement === freshTa, "composer textarea refocused after Send button submit");
  assert.equal(freshTa.value, "");

  // Check the mounted form. The original form was detached by the patch.
  appRoot.querySelector('form[data-action="submit-prompt"]').dispatchEvent({ type: "submit", bubbles: true });
  assert.equal(wsSent.length, 2, "rapid double-click must not send duplicate prompt");

  // 6. Pure DIRTY_IUI fallback (`mask |= DIRTY_TRANSCRIPT`) must not throw!
  wsInstance._emit("message", { data: JSON.stringify({ kind: "iui_only_fallback" }) });
  flushRaf();

  // 7. Send Prompt #3 via Cmd+Enter (steer)
  ta = appRoot.querySelector('textarea[name="prompt"]');
  ta.focus();
  ta.value = "Third prompt steer";
  ta.dispatchEvent({ type: "keydown", key: "Enter", metaKey: true, ctrlKey: false, shiftKey: false, altKey: false, bubbles: true });
  assert.equal(wsSent.length, 3);
  assert.equal(wsSent[2].params.text, "Third prompt steer");
  assert.equal(wsSent[2].params.mode, "steer");

  // 8. Offline guard preserves draft, then reconnect allows Prompt #4
  wsInstance.readyState = FakeWebSocket.CLOSED;
  ta = appRoot.querySelector('textarea[name="prompt"]');
  ta.value = "Fourth prompt after reconnect";
  ta.dispatchEvent({ type: "keydown", key: "Enter", bubbles: true });
  assert.equal(wsSent.length, 3, "offline submit must not send");
  assert.equal(ta.value, "Fourth prompt after reconnect", "offline submit must preserve draft");

  wsInstance.readyState = FakeWebSocket.OPEN;
  wsInstance._emit("open");
  flushRaf();
  ta = appRoot.querySelector('textarea[name="prompt"]');
  ta.dispatchEvent({ type: "keydown", key: "Enter", bubbles: true });
  assert.equal(wsSent.length, 4);
  assert.equal(wsSent[3].params.text, "Fourth prompt after reconnect");

  console.log("APP_JS_DOM_HARNESS_OK");
})().catch((err) => {
  console.error(err);
  process.exit(1);
});
"#;

#[test]
fn app_js_consecutive_prompts_execute_cleanly_in_dom_harness() {
    let mut child = match Command::new("node")
        .arg("-")
        .env("EPSILON_APP_JS_PATH", APP_JS_PATH)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
    {
        Ok(child) => child,
        Err(err) if err.kind() == ErrorKind::NotFound => {
            eprintln!(
                "skipping app.js Node DOM execution harness: `node` binary not found in PATH \
                 (pure-Rust static & WASM ABI guards still run unconditionally)"
            );
            return;
        }
        Err(err) => panic!("failed to spawn node for app.js DOM regression harness: {err}"),
    };

    {
        let stdin = child.stdin.as_mut().expect("node stdin");
        stdin
            .write_all(NODE_HARNESS.as_bytes())
            .expect("write harness to node stdin");
    }

    let output = child.wait_with_output().expect("wait for node harness");
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        output.status.success(),
        "app.js DOM harness failed (status={:?})\nstdout:\n{stdout}\nstderr:\n{stderr}",
        output.status.code()
    );
    assert!(
        stdout.contains("APP_JS_DOM_HARNESS_OK"),
        "expected APP_JS_DOM_HARNESS_OK marker\nstdout:\n{stdout}\nstderr:\n{stderr}"
    );
}
