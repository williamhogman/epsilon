// Run with node --test crates/epsilon-web/tests/trace_navigation.test.cjs
// Exercise the real click and region-patching code with a fixed-height transcript.
const { test } = require("node:test");
const assert = require("node:assert/strict");
const { readFileSync } = require("node:fs");
const { join } = require("node:path");
const vm = require("node:vm");
const app = new vm.Script(readFileSync(join(__dirname, "../assets/app.js"), "utf8"));

async function fixture(turns = 3) {
  const meta = { active_view: "transcript", active_session_id: "one", show_trace: false };
  let click, receive, rows, expandedCall, position = 0;
  const document = {
    documentElement: { dataset: {} }, addEventListener() {},
    getElementById: () => root, querySelector: () => null,
  };
  function button(reply, callId) {
    return {
      dataset: { action: callId ? "toggle-bash" : "toggle-trace", callId },
      closest(selector) {
        if (selector === "[data-action]") return this;
        return selector.includes("eps-assistant") ? reply : null;
      },
      focus() { document.activeElement = this; },
    };
  }
  const hide = button(null);
  const row = id => rows.find(r => r.dataset.itemId === id);
  const scroller = {
    clientHeight: 700, classList: { toggle() {} }, addEventListener() {},
    get scrollHeight() { return Math.max(this.clientHeight, rows.length * 100); },
    get scrollTop() { return position; },
    set scrollTop(y) { position = Math.max(0, Math.min(y, this.scrollHeight - this.clientHeight)); },
    getBoundingClientRect() { return { top: 0, bottom: this.clientHeight }; },
    querySelector(selector) {
      if (selector === ".is-activity-anchor") return rows.find(r => r.classList.contains(selector.slice(1)));
      return row(selector.match(/data-item-id="([^"]+)"/)?.[1]);
    },
    querySelectorAll: () => rows,
  };
  function render() {
    rows = [];
    function append(id) {
      const y = rows.length * 100;
      const classes = new Set();
      const item = {
        dataset: { itemId: id }, textContent: "Identical reply", previousElementSibling: rows.at(-1),
        classList: { contains: name => classes.has(name), add: name => classes.add(name) },
        getAttribute: name => name === "data-item-id" ? id : null,
        getBoundingClientRect: () => ({ top: y - position, bottom: y + 80 - position }),
        querySelector: selector => selector === ".eps-activity-pill" ? item.pill : null,
      };
      rows.push(item);
      return item;
    }
    for (let i = 1; i <= turns; i++) {
      append("user-" + i);
      if (meta.show_trace) {
        for (let k = 1; k <= 5; k++) {
          const call = "step-" + i + "-" + k;
          append(call).control = button(null, call);
        }
      }
      const reply = append("reply-" + i);
      if (!meta.show_trace) reply.pill = button(reply);
    }
    document.activeElement = null;
  }
  const slot = {
    contains: () => false, querySelectorAll: () => [], querySelector: scroller.querySelector,
    set innerHTML(_) { render(); },
  };
  const root = {
    addEventListener(type, fn) { if (type === "click") click = fn; },
    set innerHTML(_) { render(); },
    querySelector(selector) {
      if (selector === ".eps-shell") return { dataset: {}, classList: { toggle() {} } };
      if (selector === '[data-scroll-key="transcript"]') return scroller;
      if (selector === '[data-region="transcript"]') return slot;
      if (selector === ".eps-trace-toggle" && meta.show_trace) return hide;
      return null;
    },
  };
  const memory = new WebAssembly.Memory({ initial: 1 });
  const wasm = {
    memory, wasm_alloc: () => 1, wasm_free() {}, init_state() {},
    render_html: () => 0, last_html_ptr: () => 0,
    render_region_html(id) {
      const data = Buffer.from(JSON.stringify(id === 10 ? meta : [meta.show_trace, turns, expandedCall]));
      new Uint8Array(memory.buffer).set(data);
      return data.length;
    },
    take_dirty_mask: () => (1 << 3) | (1 << 4),
    handle_ui_event(ptr, len) {
      const evt = JSON.parse(Buffer.from(memory.buffer, ptr, len));
      if (evt.type === "toggle_trace") meta.show_trace = !meta.show_trace;
      if (evt.type === "toggle_bash_block") expandedCall = expandedCall ? null : evt.call_id;
      return 0;
    },
    handle_server_frame: () => 0,
  };
  app.runInNewContext({
    document, TextEncoder, TextDecoder, URLSearchParams, AbortController, CSS: { escape: String },
    window: { location: { hostname: "localhost" }, addEventListener() {}, requestAnimationFrame: fn => fn() },
    fetch: async () => ({ ok: false }),
    WebAssembly: { instantiateStreaming: async () => ({ instance: { exports: wasm } }) },
    WebSocket: class {
      static OPEN = 1;
      addEventListener(type, fn) { if (type === "message") receive = fn; }
    },
  });
  await new Promise(resolve => setImmediate(resolve));
  assert.equal(root.textContent, undefined);
  return {
    scroller, document, row, hide, live: button(null),
    click(target) { target.focus(); click({ target }); },
    append() { turns++; receive({ data: "{}" }); },
    switchSession() { meta.active_session_id = "two"; receive({ data: "{}" }); },
    visible(id) {
      const rect = row(id).getBoundingClientRect();
      return rect.top >= 0 && rect.bottom <= scroller.clientHeight;
    },
  };
}

test("a compact conversation opens the selected steps alongside their response", async () => {
  const chat = await fixture();
  for (const turn of [1, 2, 3]) {
    const id = "reply-" + turn;
    chat.click(chat.row(id).pill);
    assert.ok(chat.visible("step-" + turn + "-1"));
    assert.ok(chat.visible("step-" + turn + "-5"));
    assert.ok(chat.visible(id));
    assert.equal(chat.document.activeElement, chat.hide);
    chat.click(chat.hide);
    assert.equal(chat.document.activeElement, chat.row(id).pill);
    assert.ok(chat.visible(id));
  }
});

test("return to the inspected response unless the reader moved on", async () => {
  const chat = await fixture(14);
  chat.scroller.scrollTop = 1000;
  chat.click(chat.row("reply-7").pill);
  assert.ok(chat.visible("step-7-1"));
  assert.ok(chat.visible("reply-7"));
  const command = chat.row("step-7-2").control;
  chat.click(command);
  assert.notEqual(chat.row("step-7-2").control, command);
  assert.ok(chat.row("reply-7").classList.contains("is-activity-anchor"));
  chat.scroller.scrollTop += 100;
  const reading = chat.scroller.scrollTop;
  chat.append();
  assert.ok(chat.row("reply-7").classList.contains("is-activity-anchor"));
  assert.equal(chat.scroller.scrollTop, reading);
  chat.click(chat.hide);
  assert.equal(chat.scroller.scrollTop, 1000);
  chat.click(chat.row("reply-7").pill);
  chat.scroller.scrollTop = chat.scroller.scrollHeight;
  chat.click(chat.hide);
  assert.ok(chat.visible("reply-15"));
});

test("live inspection follows the end and a new session inherits no inspection", async () => {
  const chat = await fixture(14);
  chat.click(chat.live);
  chat.append();
  assert.ok(chat.visible("reply-15"));
  chat.click(chat.hide);
  chat.scroller.scrollTop = 1000;
  chat.click(chat.row("reply-7").pill);
  chat.switchSession();
  assert.ok(chat.visible("reply-15"));
  assert.equal(chat.scroller.querySelector(".is-activity-anchor"), undefined);
  chat.click(chat.hide);
  assert.ok(chat.visible("reply-15"));
});
