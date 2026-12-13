(() => {
  "use strict";

  const root = document.getElementById("app");
  const enc = new TextEncoder();
  const dec = new TextDecoder("utf-8");

  const params = new URLSearchParams(window.location.search);
  const token = params.get("token") || "";
  if (token && window.history && window.history.replaceState) {
    window.history.replaceState(null, "", window.location.pathname);
  }

  let wasm = null;
  let ws = null;
  let reconnectAttempt = 0;

  function callWithString(fn, str) {
    const bytes = enc.encode(str);
    const ptr = wasm.wasm_alloc(bytes.length) >>> 0;
    if (bytes.length > 0 && ptr === 0) {
      throw new Error("WASM allocation failed");
    }
    new Uint8Array(wasm.memory.buffer, ptr >>> 0, bytes.length >>> 0).set(bytes);
    try {
      return fn(ptr, bytes.length);
    } finally {
      wasm.wasm_free(ptr, bytes.length);
    }
  }

  function readBuffer(ptr, len) {
    return dec.decode(new Uint8Array(wasm.memory.buffer, ptr >>> 0, len >>> 0));
  }

  function render() {
    const active = document.activeElement;
    const composerVal = active && active.name === "prompt" ? active.value : null;
    const len = wasm.render_html();
    const ptr = wasm.last_html_ptr();
    root.innerHTML = readBuffer(ptr, len);
    if (composerVal !== null) {
      const next = root.querySelector('textarea[name="prompt"]');
      if (next) {
        next.value = composerVal;
        next.focus();
      }
    }
  }

  function flushOutgoing() {
    if (!ws || ws.readyState !== WebSocket.OPEN) return;
    const len = wasm.take_outgoing_json();
    const ptr = wasm.last_outgoing_ptr();
    const requests = JSON.parse(readBuffer(ptr, len));
    for (const req of requests) {
      ws.send(JSON.stringify(req));
    }
  }

  function dispatchUiEvent(evt) {
    callWithString(wasm.handle_ui_event, JSON.stringify(evt));
    render();
    flushOutgoing();
  }

  function connectWs() {
    const proto = window.location.protocol === "https:" ? "wss:" : "ws:";
    const url = `${proto}//${window.location.host}/ws?token=${encodeURIComponent(token)}`;
    ws = new WebSocket(url);

    ws.addEventListener("open", () => {
      reconnectAttempt = 0;
      dispatchUiEvent({ type: "connection_changed", status: { state: "connected" } });
    });

    ws.addEventListener("message", (ev) => {
      if (typeof ev.data !== "string") return;
      callWithString(wasm.handle_server_frame, ev.data);
      render();
      flushOutgoing();
    });

    ws.addEventListener("close", () => {
      reconnectAttempt += 1;
      dispatchUiEvent({
        type: "connection_changed",
        status: { state: "reconnecting", attempt: reconnectAttempt },
      });
      const delayMs = Math.min(1000 * Math.pow(2, reconnectAttempt - 1), 10000);
      window.setTimeout(connectWs, delayMs);
    });
  }

  root.addEventListener("click", (ev) => {
    const btn = ev.target.closest("[data-action]");
    if (!btn) return;
    const action = btn.dataset.action;
    if (action === "switch-view") dispatchUiEvent({ type: "switch_view", view: btn.dataset.view });
    else if (action === "toggle-theme") dispatchUiEvent({ type: "toggle_theme" });
    else if (action === "toggle-bash") dispatchUiEvent({ type: "toggle_bash_block", call_id: btn.dataset.callId });
    else if (action === "toggle-thought") dispatchUiEvent({ type: "toggle_thought", turn_index: Number(btn.dataset.turnIndex) });
    else if (action === "select-tree-node") dispatchUiEvent({ type: "select_tree_node", entry_id: btn.dataset.entryId });
    else if (action === "switch-branch") dispatchUiEvent({ type: "switch_branch", target_id: btn.dataset.entryId });
    else if (action === "refresh-tree") dispatchUiEvent({ type: "refresh_tree" });
    else if (action === "open-session") dispatchUiEvent({ type: "open_session", session_id: btn.dataset.sessionId });
    else if (action === "refresh-sessions") dispatchUiEvent({ type: "refresh_sessions" });
    else if (action === "open-swarm") dispatchUiEvent({ type: "open_swarm", swarm_id: btn.dataset.swarmId });
    else if (action === "refresh-swarm") dispatchUiEvent({ type: "refresh_swarm" });
    else if (action === "select-swarm-member") dispatchUiEvent({ type: "select_swarm_member", name: btn.dataset.member });
    else if (action === "jump-worker") dispatchUiEvent({ type: "jump_to_worker", name: btn.dataset.member });
    else if (action === "cancel-turn") dispatchUiEvent({ type: "cancel_turn" });
    else if (action === "submit-prompt-mode") {
      const ta = root.querySelector('textarea[name="prompt"]');
      if (ta && ta.value.trim()) {
        dispatchUiEvent({ type: "submit_prompt", text: ta.value, mode: btn.dataset.mode || "normal" });
      }
    }
  });

  root.addEventListener("submit", (ev) => {
    const form = ev.target.closest("form[data-action]");
    if (!form) return;
    ev.preventDefault();
    if (form.dataset.action === "submit-prompt") {
      const ta = form.querySelector('textarea[name="prompt"]');
      if (ta && ta.value.trim()) {
        dispatchUiEvent({ type: "submit_prompt", text: ta.value, mode: "normal" });
      }
    } else if (form.dataset.action === "post-board") {
      const from = form.querySelector('input[name="from"]');
      const body = form.querySelector('input[name="body"]');
      if (body && body.value.trim()) {
        dispatchUiEvent({ type: "post_board", from: from ? from.value : "", body: body.value, urgent: false });
      }
    }
  });

  async function boot() {
    const resp = await fetch("/epsilon_web_ui.wasm", { cache: "no-store" });
    if (!resp.ok) {
      root.textContent = `WASM module unavailable (${resp.status}): ${await resp.text()}`;
      return;
    }
    const bytes = await resp.arrayBuffer();
    const mod = await WebAssembly.instantiate(bytes, {});
    wasm = mod.instance.exports;
    wasm.init_state();
    render();
    connectWs();
  }

  boot().catch((err) => {
    root.textContent = `epsilon boot error: ${err}`;
  });
})();
