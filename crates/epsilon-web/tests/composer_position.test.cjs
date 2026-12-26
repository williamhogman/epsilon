// Run with node --test crates/epsilon-web/tests/composer_position.test.cjs
// WebKit can lay out an empty composer during innerHTML replacement. Its
// sibling transcript briefly expands, clamping scrollTop to a smaller range.
const { test } = require("node:test");
const assert = require("node:assert/strict");
const { readFileSync } = require("node:fs");
const { join } = require("node:path");
const vm = require("node:vm");
const app = new vm.Script(readFileSync(join(__dirname, "../assets/app.js"), "utf8"));

async function fixture(composerHeight) {
  const meta = { active_view: "transcript", active_session_id: "one" };
  let position = 0, writes = 0, receive, mask = 0, frame = 0;
  const document = {
    documentElement: { dataset: {} }, addEventListener() {},
    getElementById: () => root, querySelector: () => null,
  };
  const scroller = {
    clientHeight: 700, scrollHeight: 4181, classList: { toggle() {} }, addEventListener() {},
    get scrollTop() { return position; },
    set scrollTop(y) { writes++; position = Math.min(y, this.scrollHeight - this.clientHeight); },
  };
  const transcript = {
    querySelector: () => null, querySelectorAll: () => [], contains: () => false,
    set innerHTML(_) { scroller.scrollHeight = 4473; },
  };
  const prose = { set innerHTML(_) { scroller.scrollHeight = 7010; } };
  function textarea() {
    return {
      tagName: "TEXTAREA", value: "", style: { height: "" }, scrollHeight: 54,
      focus(options) { assert.ok(options.preventScroll); document.activeElement = this; },
      setSelectionRange(start, end) { this.selectionStart = start; this.selectionEnd = end; },
    };
  }
  let prompt = textarea();
  const composer = {
    offsetHeight: composerHeight, style: { minHeight: "0px" },
    querySelector: selector => selector === 'textarea[name="prompt"]' ? prompt : null,
    set innerHTML(_) {
      const reserved = Number.parseFloat(this.style.minHeight) || 0;
      const extra = Math.max(0, this.offsetHeight - reserved);
      scroller.clientHeight += extra;
      position = Math.min(position, scroller.scrollHeight - scroller.clientHeight);
      scroller.clientHeight -= extra;
      document.activeElement = null;
      prompt = textarea();
    },
  };
  const root = {
    addEventListener() {},
    querySelector(selector) {
      if (selector === ".eps-shell") return { dataset: {}, classList: { toggle() {} } };
      if (selector === '[data-scroll-key="transcript"]') return scroller;
      if (selector === '[data-region="transcript"]') return transcript;
      if (selector === '[data-region="composer"]') return composer;
      if (selector === ".eps-assistant.is-streaming .eps-prose") return prose;
      return composer.querySelector(selector);
    },
  };
  const memory = new WebAssembly.Memory({ initial: 1 });
  const wasm = {
    memory, wasm_alloc: () => 1, wasm_free() {}, init_state() {},
    render_html: () => 0, last_html_ptr: () => 0,
    render_region_html(id) {
      const data = Buffer.from(JSON.stringify(id === 10 ? meta : frame));
      new Uint8Array(memory.buffer).set(data);
      return data.length;
    },
    take_dirty_mask() { const dirty = mask; mask = 0; return dirty; },
    handle_ui_event: () => 0, handle_server_frame: () => 0,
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
    composer, scroller, document, meta,
    get prompt() { return prompt; },
    get writes() { return writes; },
    get gap() { return scroller.scrollHeight - scroller.clientHeight - position; },
    patch(dirty) { frame++; mask = dirty; receive({ data: "{}" }); },
  };
}

const transcript = 1 << 3, composer = 1 << 10, tail = 1 << 0;

test("selecting a session opens at the latest message on a narrow screen", async () => {
  for (const height of [126, 173]) {
    const chat = await fixture(height);
    chat.meta.active_session_id = "two";
    chat.patch(transcript | composer);
    assert.equal(chat.gap, 0);
    assert.equal(chat.composer.style.minHeight, "0px");
  }
});

test("a composer refresh at turn start keeps the following stream delta visible", async () => {
  const chat = await fixture(140);
  assert.equal(chat.gap, 0);
  chat.patch(transcript | composer);
  assert.equal(chat.gap, 0);
  chat.patch(tail);
  assert.equal(chat.gap, 0);
  assert.equal(chat.scroller.scrollTop, 6310);
});

test("refreshing a focused composer preserves reading position, draft and selection", async () => {
  const chat = await fixture(140);
  chat.scroller.scrollTop -= 100;
  const before = chat.scroller.scrollTop, writes = chat.writes;
  const previous = chat.prompt;
  previous.value = "draft";
  previous.setSelectionRange(1, 4);
  chat.document.activeElement = previous;
  chat.patch(composer);
  assert.equal(chat.scroller.scrollTop, before);
  assert.notEqual(chat.prompt, previous);
  assert.equal(chat.document.activeElement, chat.prompt);
  assert.equal(chat.prompt.value, "draft");
  assert.deepEqual([chat.prompt.selectionStart, chat.prompt.selectionEnd], [1, 4]);
  chat.patch(tail);
  assert.equal(chat.scroller.scrollTop, before);
  assert.equal(chat.writes, writes);
});
