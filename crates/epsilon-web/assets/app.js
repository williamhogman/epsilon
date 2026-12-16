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

  const STORAGE_KEYS = {
    theme: "eps_theme",
    sidebar: "eps_sidebar_open",
  };

  let wasm = null;
  let ws = null;
  let reconnectAttempt = 0;
  let rafPending = false;
  let stickToBottom = true;
  let programmaticScroll = false;
  let lastModalActive = false;

  function storageGet(key) {
    try {
      return window.localStorage.getItem(key);
    } catch (_) {
      return null;
    }
  }

  function storageSet(key, val) {
    try {
      window.localStorage.setItem(key, val);
    } catch (_) {
      // Ignore storage quota or privacy-mode errors.
    }
  }

  function resolvePreferredTheme() {
    const saved = storageGet(STORAGE_KEYS.theme);
    if (saved === "light" || saved === "dark") return saved;
    if (
      window.matchMedia &&
      window.matchMedia("(prefers-color-scheme: light)").matches
    ) {
      return "light";
    }
    return "dark";
  }

  // Apply persisted or OS-preferred theme immediately before WASM boot to prevent flash.
  document.documentElement.dataset.theme = resolvePreferredTheme();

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
      if (bytes.length > 0) {
        new Uint8Array(wasm.memory.buffer, ptr >>> 0, bytes.length >>> 0).fill(0);
      }
      wasm.wasm_free(ptr, bytes.length);
    }
  }

  function readBuffer(ptr, len) {
    return dec.decode(new Uint8Array(wasm.memory.buffer, ptr >>> 0, len >>> 0));
  }

  function callWithBytes(fn, bytes) {
    const ptr = wasm.wasm_alloc(bytes.length) >>> 0;
    if (bytes.length > 0 && ptr === 0) {
      throw new Error("WASM allocation failed");
    }
    new Uint8Array(wasm.memory.buffer, ptr >>> 0, bytes.length >>> 0).set(bytes);
    try {
      return fn(ptr, bytes.length);
    } finally {
      new Uint8Array(wasm.memory.buffer, ptr >>> 0, bytes.length >>> 0).fill(0);
      wasm.wasm_free(ptr, bytes.length);
    }
  }

  function pushFreshEntropyNonce() {
    if (!wasm || typeof wasm.push_entropy_nonce !== "function") {
      throw new Error("WASM push_entropy_nonce export unavailable");
    }
    const nonce = new Uint8Array(12);
    window.crypto.getRandomValues(nonce);
    try {
      const rc = callWithBytes(wasm.push_entropy_nonce, nonce);
      if (rc !== 0) {
        throw new Error(`push_entropy_nonce failed (rc=${rc})`);
      }
    } finally {
      nonce.fill(0);
    }
  }

  function sealMobileApprovalDecision(payloadObj) {
    if (!wasm || typeof wasm.seal_mobile_approval_decision !== "function") {
      throw new Error("WASM seal_mobile_approval_decision export unavailable");
    }
    pushFreshEntropyNonce();
    const len = callWithString(wasm.seal_mobile_approval_decision, JSON.stringify(payloadObj)) >>> 0;
    if (len === 0) {
      throw new Error("WASM failed to seal mobile approval decision");
    }
    return readBuffer(wasm.last_sealed_ptr(), len);
  }

  window.__epsilonRendezvous = {
    pushFreshEntropyNonce,
    sealMobileApprovalDecision,
  };

  function autoResizeTextarea(ta) {
    if (!ta) return;
    ta.style.height = "auto";
    ta.style.height = `${Math.min(ta.scrollHeight, 220)}px`;
  }

  function isEditableTarget(el) {
    if (!el || el.nodeType !== 1) return false;
    const tag = el.tagName;
    if (tag === "INPUT" || tag === "TEXTAREA" || tag === "SELECT") return true;
    if (el.isContentEditable) return true;
    return Boolean(el.closest('[contenteditable="true"], [contenteditable=""]'));
  }

  function scrollFocusedTriageIntoView() {
    const focused = root.querySelector(".eps-triage-focused");
    if (focused && typeof focused.scrollIntoView === "function") {
      focused.scrollIntoView({ block: "nearest", behavior: "smooth" });
    }
  }

  function updateJumpLatestButton() {
    const scroller = root.querySelector('[data-scroll-key="transcript"]');
    const btn = root.querySelector('[data-action="jump-latest"]');
    if (!scroller || !btn) return;
    const distanceFromBottom = scroller.scrollHeight - scroller.scrollTop - scroller.clientHeight;
    btn.hidden = stickToBottom || distanceFromBottom <= 48;
  }

  function captureDomSnapshot() {
    const snap = {
      scrolls: {},
      nearBottom: stickToBottom,
      activeName: null,
      activeTag: null,
      activeValue: null,
      selStart: null,
      selEnd: null,
      composerDraft: null,
      boardDraft: null,
      modalFields: {},
    };

    root.querySelectorAll("[data-scroll-key]").forEach((el) => {
      snap.scrolls[el.dataset.scrollKey] = el.scrollTop;
      if (el.dataset.scrollKey === "transcript") {
        const dist = el.scrollHeight - el.scrollTop - el.clientHeight;
        snap.nearBottom = dist <= 72;
      }
    });

    const ta = root.querySelector('textarea[name="prompt"]');
    if (ta) snap.composerDraft = ta.value;

    const boardInput = root.querySelector('form[data-action="post-board"] input[name="body"]');
    if (boardInput && boardInput.value) snap.boardDraft = boardInput.value;

    root.querySelectorAll(".eps-modal-form [name]").forEach((el) => {
      if ("value" in el && el.type !== "password") snap.modalFields[el.name] = el.value;
    });

    const active = document.activeElement;
    if (active && root.contains(active) && active.name) {
      snap.activeName = active.name;
      snap.activeTag = active.tagName;
      if ("value" in active) snap.activeValue = active.value;
      if (typeof active.selectionStart === "number") {
        snap.selStart = active.selectionStart;
        snap.selEnd = active.selectionEnd;
      }
    }
    return snap;
  }

  function restoreDomSnapshot(snap, preserveDrafts) {
    // Restore composer / board drafts when server streaming updates DOM mid-typing.
    if (preserveDrafts) {
      const ta = root.querySelector('textarea[name="prompt"]');
      if (ta && snap.composerDraft !== null && ta.value === "" && snap.composerDraft !== "") {
        ta.value = snap.composerDraft;
      }
      const boardInput = root.querySelector('form[data-action="post-board"] input[name="body"]');
      if (boardInput && snap.boardDraft !== null && boardInput.value === "") {
        boardInput.value = snap.boardDraft;
      }
      root.querySelectorAll(".eps-modal-form [name]").forEach((el) => {
        if (Object.prototype.hasOwnProperty.call(snap.modalFields, el.name)) {
          el.value = snap.modalFields[el.name];
        }
      });
    }

    // Restore focus and selection range.
    const modalOpen = Boolean(root.querySelector(".eps-modal"));
    if (modalOpen && !lastModalActive) {
      const autoFocusTarget =
        root.querySelector('.eps-palette-input') ||
        root.querySelector('.eps-modal input[type="text"]');
      if (autoFocusTarget) {
        autoFocusTarget.focus();
        if (typeof autoFocusTarget.select === "function" && autoFocusTarget.value) {
          autoFocusTarget.select();
        }
      }
    } else if (snap.activeName) {
      const next = Array.from(root.querySelectorAll(snap.activeTag.toLowerCase())).find(
        (el) => el.name === snap.activeName
      );
      if (next) {
        if (preserveDrafts && snap.activeValue !== null && next.value !== snap.activeValue) {
          next.value = snap.activeValue;
        }
        next.focus();
        if (
          snap.selStart !== null &&
          typeof next.setSelectionRange === "function" &&
          (next.tagName === "TEXTAREA" || next.type === "text")
        ) {
          const maxLen = next.value.length;
          next.setSelectionRange(Math.min(snap.selStart, maxLen), Math.min(snap.selEnd, maxLen));
        }
      }
    }
    lastModalActive = modalOpen;

    autoResizeTextarea(root.querySelector('textarea[name="prompt"]'));

    // Restore scroll positions + smooth smart bottom-stick for transcript (#242).
    const shouldPinBottom = stickToBottom || snap.nearBottom;
    programmaticScroll = true;
    root.querySelectorAll("[data-scroll-key]").forEach((el) => {
      const key = el.dataset.scrollKey;
      if (key === "transcript") {
        if (shouldPinBottom) {
          stickToBottom = true;
          el.scrollTop = el.scrollHeight;
        } else if (typeof snap.scrolls[key] === "number") {
          el.scrollTop = snap.scrolls[key];
        }
      } else if (typeof snap.scrolls[key] === "number") {
        el.scrollTop = snap.scrolls[key];
      }
    });
    window.requestAnimationFrame(() => {
      programmaticScroll = false;
    });

    const scroller = root.querySelector('[data-scroll-key="transcript"]');
    if (scroller) {
      scroller.addEventListener("scroll", () => {
        if (programmaticScroll) return;
        const dist = scroller.scrollHeight - scroller.scrollTop - scroller.clientHeight;
        stickToBottom = dist <= 72;
        updateJumpLatestButton();
      });
    }
    updateJumpLatestButton();
  }

  function render(preserveDrafts) {
    rafPending = false;
    const snap = captureDomSnapshot();
    const len = wasm.render_html();
    const ptr = wasm.last_html_ptr();
    root.innerHTML = readBuffer(ptr, len);
    restoreDomSnapshot(snap, preserveDrafts);
    syncPersistedPrefsFromDom();
  }

  function scheduleRender() {
    if (rafPending) return;
    rafPending = true;
    window.requestAnimationFrame(() => render(true));
  }

  function syncPersistedPrefsFromDom() {
    const shell = root.querySelector(".eps-shell");
    if (!shell) return;
    const theme = shell.classList.contains("theme-light") ? "light" : "dark";
    document.documentElement.dataset.theme = theme;
    storageSet(STORAGE_KEYS.theme, theme);
    storageSet(STORAGE_KEYS.sidebar, shell.classList.contains("has-sidebar") ? "1" : "0");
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

  function dispatchUiEvent(evt, preserveDrafts = false) {
    const rc = callWithString(wasm.handle_ui_event, JSON.stringify(evt));
    if (rc < 0) {
      console.error("epsilon WASM handle_ui_event failed", rc, evt);
    }
    render(preserveDrafts);
    flushOutgoing();
  }

  function copyTextForButton(btn) {
    let text = "";
    const target = btn.dataset.copyTarget;
    if (target === "code") {
      const code = btn.closest(".eps-codeblock")?.querySelector("code.eps-code");
      if (code) text = code.textContent || "";
    } else if (target === "bash") {
      const card = btn.closest(".eps-bash");
      const out = card?.querySelector(".eps-bash-out");
      const cmd = card?.querySelector(".eps-bash-cmd");
      text = out ? out.textContent || "" : cmd ? (cmd.textContent || "").replace(/^\$\s*/, "") : "";
    } else if (target === "assistant") {
      const prose = btn.closest(".eps-assistant")?.querySelector(".eps-prose");
      if (prose) text = prose.textContent || "";
    } else if (target === "diagnostics") {
      const src = root.querySelector(".eps-diag-snapshot-source");
      if (src) text = src.textContent || "";
    }
    if (!text) return;

    const showCopied = () => {
      const labelEl = btn.querySelector("span") || btn;
      const orig = labelEl.textContent;
      labelEl.textContent = "Copied";
      btn.classList.add("is-copied");
      window.setTimeout(() => {
        labelEl.textContent = orig;
        btn.classList.remove("is-copied");
      }, 1200);
    };

    if (navigator.clipboard && navigator.clipboard.writeText) {
      navigator.clipboard.writeText(text).then(showCopied).catch(() => {});
    }
  }

  function connectWs() {
    const proto = window.location.protocol === "https:" ? "wss:" : "ws:";
    const url = `${proto}//${window.location.host}/ws?token=${encodeURIComponent(token)}`;
    ws = new WebSocket(url);

    ws.addEventListener("open", () => {
      reconnectAttempt = 0;
      dispatchUiEvent({ type: "connection_changed", status: { state: "connected" } }, true);
    });

    ws.addEventListener("message", (ev) => {
      if (typeof ev.data !== "string") return;
      const rc = callWithString(wasm.handle_server_frame, ev.data);
      if (rc < 0) {
        console.error("epsilon WASM handle_server_frame failed", rc);
      }
      scheduleRender();
      flushOutgoing();
    });

    ws.addEventListener("close", () => {
      reconnectAttempt += 1;
      dispatchUiEvent(
        {
          type: "connection_changed",
          status: { state: "reconnecting", attempt: reconnectAttempt },
        },
        true
      );
      const delayMs = Math.min(1000 * Math.pow(2, reconnectAttempt - 1), 10000);
      window.setTimeout(connectWs, delayMs);
    });
  }

  // Click delegation
  root.addEventListener("click", (ev) => {
    const stopEl = ev.target.closest("[data-stop-propagation]");
    const btn = ev.target.closest("[data-action]");
    if (!btn) return;
    if (
      stopEl &&
      (btn.classList.contains("eps-modal-backdrop") ||
        btn.classList.contains("eps-diag-backdrop"))
    ) {
      return;
    }

    const action = btn.dataset.action;
    if (action === "copy-text") {
      copyTextForButton(btn);
      return;
    }
    if (action === "jump-latest") {
      stickToBottom = true;
      const scroller = root.querySelector('[data-scroll-key="transcript"]');
      if (scroller) scroller.scrollTo({ top: scroller.scrollHeight, behavior: "smooth" });
      updateJumpLatestButton();
      return;
    }
    if (action === "use-starter") {
      const ta = root.querySelector('textarea[name="prompt"]');
      if (ta && btn.dataset.prompt) {
        ta.value = btn.dataset.prompt;
        autoResizeTextarea(ta);
        ta.focus();
      }
      return;
    }

    if (action === "switch-view") dispatchUiEvent({ type: "switch_view", view: btn.dataset.view }, true);
    else if (action === "open-inbox") dispatchUiEvent({ type: "open_inbox" }, true);
    else if (action === "switch-swarm-tab") dispatchUiEvent({ type: "switch_swarm_tab", tab: btn.dataset.tab }, true);
    else if (action === "open-branches-modal") dispatchUiEvent({ type: "open_branches_modal" }, true);
    else if (action === "fork-branch") dispatchUiEvent({ type: "fork_branch", target_id: btn.dataset.entryId }, true);
    else if (action === "open-tasks-modal") dispatchUiEvent({ type: "open_tasks_modal" }, true);
    else if (action === "reconcile-branch") dispatchUiEvent({ type: "reconcile_branch", strategy: btn.dataset.strategy }, true);
    else if (action === "append-skill") {
      const form = btn.closest("form");
      const input = form ? form.querySelector('input[name="skills"]') : null;
      const skill = btn.dataset.skill || "";
      if (input && skill) {
        const existing = input.value.split(/[\s,]+/).filter(Boolean);
        if (!existing.includes(skill)) existing.push(skill);
        input.value = existing.join(", ");
        input.focus();
      }
      return;
    }
    else if (action === "toggle-theme") dispatchUiEvent({ type: "toggle_theme" }, true);
    else if (action === "toggle-sidebar") dispatchUiEvent({ type: "toggle_sidebar" }, true);
    else if (action === "toggle-inspector") dispatchUiEvent({ type: "toggle_inspector" }, true);
    else if (action === "switch-inspector-tab") dispatchUiEvent({ type: "switch_inspector_tab", tab: btn.dataset.tab }, true);
    else if (action === "toggle-swarm-group") {
      dispatchUiEvent(
        {
          type: "toggle_swarm_group",
          swarm_id: btn.dataset.swarmId,
          host_peer: btn.dataset.hostPeer || null,
        },
        true
      );
    }
    else if (action === "open-user-agent") {
      stickToBottom = true;
      dispatchUiEvent({ type: "open_user_agent" });
    }
    else if (action === "refresh-projects") dispatchUiEvent({ type: "refresh_projects" }, true);
    else if (action === "refresh-tasks") dispatchUiEvent({ type: "refresh_tasks" }, true);
    else if (action === "refresh-gateway") dispatchUiEvent({ type: "refresh_gateway", refresh_remote: btn.dataset.refreshRemote === "true" }, true);
    else if (action === "refresh-inbox") dispatchUiEvent({ type: "refresh_inbox" }, true);
    else if (action === "approve-inbox") {
      dispatchUiEvent(
        {
          type: "approve_inbox",
          approval_id: btn.dataset.approvalId,
          for_swarm: btn.dataset.forSwarm === "true",
          peer_id: btn.dataset.peerId || null,
          card_id: btn.dataset.cardId || null,
        },
        true
      );
    }
    else if (action === "deny-inbox") {
      dispatchUiEvent(
        {
          type: "deny_inbox",
          approval_id: btn.dataset.approvalId,
          reason: null,
          peer_id: btn.dataset.peerId || null,
          card_id: btn.dataset.cardId || null,
        },
        true
      );
    }
    else if (action === "open-promote-modal") dispatchUiEvent({ type: "open_promote_modal", session_id: btn.dataset.sessionId || null }, true);
    else if (action === "kill-task") dispatchUiEvent({ type: "kill_task", task_id: btn.dataset.taskId }, true);
    else if (action === "toggle-tool") dispatchUiEvent({ type: "toggle_tool_flag", tool: btn.dataset.tool }, true);
    else if (action === "compact-session") dispatchUiEvent({ type: "compact_session", focus: null }, true);
    else if (action === "open-modal") dispatchUiEvent({ type: "open_modal", modal: btn.dataset.modal }, true);
    else if (action === "close-modal") dispatchUiEvent({ type: "close_modal" }, true);
    else if (action === "toggle-diagnostics") dispatchUiEvent({ type: "toggle_diagnostics" }, true);
    else if (action === "open-diagnostics") dispatchUiEvent({ type: "open_diagnostics" }, true);
    else if (action === "close-diagnostics") dispatchUiEvent({ type: "close_diagnostics" }, true);
    else if (action === "refresh-diagnostics") dispatchUiEvent({ type: "refresh_diagnostics" }, true);
    else if (action === "clear-diagnostic-errors") dispatchUiEvent({ type: "clear_diagnostic_errors" }, true);
    else if (action === "toggle-trace") dispatchUiEvent({ type: "toggle_trace" }, true);
    else if (action === "respond-card") {
      dispatchUiEvent(
        {
          type: "respond_card",
          card_id: btn.dataset.cardId,
          swarm_id: btn.dataset.swarmId || null,
          peer_id: btn.dataset.peerId || null,
          choice: btn.dataset.choice || null,
          action: btn.dataset.actionName || null,
          text: null,
        },
        true
      );
    }
    else if (action === "set-inbox-filter") {
      dispatchUiEvent({ type: "set_inbox_filter", filter: btn.dataset.filter }, true);
    }
    else if (action === "inbox-toggle-expand") {
      dispatchUiEvent(
        { type: "inbox_toggle_expand", item_id: btn.dataset.itemId || null },
        true
      );
    }
    else if (action === "snooze-card") {
      const dur = btn.dataset.durationMs ? Number(btn.dataset.durationMs) : null;
      dispatchUiEvent(
        {
          type: "snooze_card",
          card_id: btn.dataset.cardId,
          duration_ms: Number.isFinite(dur) ? dur : null,
          now_ms: Date.now(),
          peer_id: btn.dataset.peerId || null,
        },
        true
      );
    }
    else if (action === "unsnooze-card") {
      dispatchUiEvent(
        {
          type: "unsnooze_card",
          card_id: btn.dataset.cardId,
          peer_id: btn.dataset.peerId || null,
        },
        true
      );
    }
    else if (action === "discuss-with-cos") {
      stickToBottom = true;
      dispatchUiEvent(
        {
          type: "discuss_card_with_cos",
          card_id: btn.dataset.cardId,
          is_approval: btn.dataset.isApproval === "true",
        },
        false
      );
      const ta = root.querySelector('textarea[name="prompt"]');
      if (ta) {
        ta.focus();
        const len = ta.value.length;
        if (typeof ta.setSelectionRange === "function") {
          ta.setSelectionRange(len, len);
        }
        autoResizeTextarea(ta);
      }
    }
    else if (action === "toggle-retired-workers") {
      dispatchUiEvent(
        {
          type: "toggle_retired_workers",
          swarm_id: btn.dataset.swarmId,
          host_peer: btn.dataset.hostPeer || null,
        },
        true
      );
    }
    else if (action === "disconnect-rendezvous") dispatchUiEvent({ type: "disconnect_rendezvous" }, true);
    else if (action === "palette-select") dispatchUiEvent({ type: "palette_select", index: Number(btn.dataset.index) });
    else if (action === "slash-select") dispatchUiEvent({ type: "slash_select", index: Number(btn.dataset.index) });
    else if (action === "dismiss-banner") dispatchUiEvent({ type: "dismiss_banner" }, true);
    else if (action === "toggle-bash") dispatchUiEvent({ type: "toggle_bash_block", call_id: btn.dataset.callId }, true);
    else if (action === "toggle-thought") dispatchUiEvent({ type: "toggle_thought", turn_index: Number(btn.dataset.turnIndex) }, true);
    else if (action === "select-tree-node") dispatchUiEvent({ type: "select_tree_node", entry_id: btn.dataset.entryId }, true);
    else if (action === "switch-branch") dispatchUiEvent({ type: "switch_branch", target_id: btn.dataset.entryId }, true);
    else if (action === "refresh-tree") dispatchUiEvent({ type: "refresh_tree" }, true);
    else if (action === "open-session") {
      stickToBottom = true;
      dispatchUiEvent({ type: "open_session", session_id: btn.dataset.sessionId });
    }
    else if (action === "refresh-sessions") dispatchUiEvent({ type: "refresh_sessions" }, true);
    else if (action === "open-swarm") {
      dispatchUiEvent(
        {
          type: "open_swarm",
          swarm_id: btn.dataset.swarmId,
          host_peer: btn.dataset.hostPeer || null,
        },
        true
      );
    }
    else if (action === "refresh-swarm") dispatchUiEvent({ type: "refresh_swarm" }, true);
    else if (action === "select-swarm-member") dispatchUiEvent({ type: "select_swarm_member", name: btn.dataset.member }, true);
    else if (action === "jump-worker") {
      stickToBottom = true;
      dispatchUiEvent({
        type: "jump_to_worker",
        name: btn.dataset.member,
        swarm_id: btn.dataset.swarmId || null,
        host_peer: btn.dataset.hostPeer || null,
      });
    }
    else if (action === "cancel-turn") dispatchUiEvent({ type: "cancel_turn" }, true);
    else if (action === "submit-prompt-mode") {
      const mode = btn.dataset.mode || "normal";
      const ta = root.querySelector('textarea[name="prompt"]');
      if (ta && ta.value.trim()) {
        stickToBottom = true;
        dispatchUiEvent({ type: "submit_prompt", text: ta.value, mode });
      } else {
        dispatchUiEvent({ type: "set_prompt_mode", mode }, true);
      }
    }
  });

  // Select changes (Model / Thinking dropdowns)
  root.addEventListener("change", (ev) => {
    const sel = ev.target.closest("select[data-action]");
    if (!sel) return;
    if (sel.dataset.action === "set-model") {
      dispatchUiEvent({ type: "set_model_name", model: sel.value }, true);
    } else if (sel.dataset.action === "set-thinking") {
      dispatchUiEvent({ type: "set_thinking_level", level: sel.value }, true);
    }
  });

  // Live input handling (composer auto-resize + / slash menu + Command Palette search)
  root.addEventListener("input", (ev) => {
    const target = ev.target;
    if (target.name === "prompt" && target.tagName === "TEXTAREA") {
      autoResizeTextarea(target);
      const val = target.value;
      const slashOpen = Boolean(root.querySelector(".eps-slash-menu"));
      if (val.trimStart().startsWith("/") || slashOpen) {
        dispatchUiEvent({ type: "update_composer", text: val });
      }
    } else if (target.name === "palette_query") {
      dispatchUiEvent({ type: "update_palette_query", query: target.value });
    }
  });

  // Form submissions (composer, board, new session, new swarm)
  root.addEventListener("submit", (ev) => {
    const form = ev.target.closest("form[data-action]");
    if (!form) return;
    ev.preventDefault();
    const action = form.dataset.action;
    if (action === "submit-prompt") {
      const ta = form.querySelector('textarea[name="prompt"]');
      if (ta && ta.value.trim()) {
        stickToBottom = true;
        dispatchUiEvent({ type: "submit_prompt", text: ta.value, mode: "normal" });
      }
    } else if (action === "respond-card-form") {
      const replyInput = form.querySelector('input[name="card_reply"]');
      if (replyInput && replyInput.value.trim()) {
        dispatchUiEvent(
          {
            type: "respond_card",
            card_id: form.dataset.cardId,
            swarm_id: form.dataset.swarmId || null,
            peer_id: form.dataset.peerId || null,
            choice: null,
            action: null,
            text: replyInput.value.trim(),
          },
          true
        );
      }
    } else if (action === "post-board") {
      const from = form.querySelector('input[name="from"]');
      const body = form.querySelector('input[name="body"]');
      const urgent = form.querySelector('input[name="urgent"]');
      if (body && body.value.trim()) {
        dispatchUiEvent({
          type: "post_board",
          from: from ? from.value : "",
          body: body.value,
          urgent: Boolean(urgent && urgent.checked),
        });
      }
    } else if (action === "create-session") {
      const wsInput = form.querySelector('input[name="workspace_path"]');
      const titleInput = form.querySelector('input[name="title"]');
      const modeInput = form.querySelector('[name="workspace_mode"]');
      const skillsInput = form.querySelector('input[name="skills"]');
      if (wsInput && wsInput.value.trim()) {
        stickToBottom = true;
        const skills = skillsInput
          ? skillsInput.value.split(/[\s,]+/).filter(Boolean)
          : [];
        dispatchUiEvent({
          type: "create_session",
          workspace_path: wsInput.value,
          title: titleInput && titleInput.value.trim() ? titleInput.value : null,
          workspace_mode: modeInput && modeInput.value ? modeInput.value : null,
          skills,
        });
      }
    } else if (action === "spawn-agent") {
      const kindInput = form.querySelector('[name="kind"]');
      const nameInput = form.querySelector('input[name="name"]');
      const swInput = form.querySelector('[name="swarm_id"]');
      const wsInput = form.querySelector('input[name="workspace_path"]');
      const modeInput = form.querySelector('[name="workspace_mode"]');
      const skillsInput = form.querySelector('input[name="skills"]');
      const skills = skillsInput
        ? skillsInput.value.split(/[\s,]+/).filter(Boolean)
        : [];
      stickToBottom = true;
      dispatchUiEvent({
        type: "spawn_agent",
        kind: kindInput ? kindInput.value : "solo",
        name: nameInput && nameInput.value.trim() ? nameInput.value.trim() : null,
        swarm_id: swInput && swInput.value.trim() ? swInput.value.trim() : null,
        workspace_path: wsInput ? wsInput.value.trim() : "",
        workspace_mode: modeInput && modeInput.value ? modeInput.value : null,
        skills,
        title: nameInput && nameInput.value.trim() ? nameInput.value.trim() : null,
      });
    } else if (action === "create-swarm") {
      const titleInput = form.querySelector('input[name="title"]');
      const repoInput = form.querySelector('input[name="base_repo_path"]');
      const idInput = form.querySelector('input[name="swarm_id"]');
      const projInput = form.querySelector('[name="project"]');
      if (titleInput && repoInput && titleInput.value.trim() && repoInput.value.trim()) {
        dispatchUiEvent({
          type: "create_swarm",
          title: titleInput.value,
          base_repo_path: repoInput.value,
          swarm_id: idInput && idInput.value.trim() ? idInput.value : null,
          project: projInput && projInput.value.trim() ? projInput.value : null,
        });
      }
    } else if (action === "promote-session") {
      const sidInput = form.querySelector('input[name="session_id"]');
      const swInput = form.querySelector('input[name="swarm_id"]');
      const titleInput = form.querySelector('input[name="title"]');
      const projInput = form.querySelector('[name="project"]');
      if (sidInput && swInput && sidInput.value.trim() && swInput.value.trim()) {
        stickToBottom = true;
        dispatchUiEvent({
          type: "promote_session",
          session_id: sidInput.value.trim(),
          swarm_id: swInput.value.trim(),
          title: titleInput && titleInput.value.trim() ? titleInput.value.trim() : null,
          project: projInput && projInput.value.trim() ? projInput.value.trim() : null,
        });
      }
    } else if (action === "pair-rendezvous") {
      const uriInput = form.querySelector('input[name="pairing_uri"]');
      const urlInput = form.querySelector('input[name="rendezvous_url"]');
      const swInput = form.querySelector('input[name="swarm_id"]');
      const peerInput = form.querySelector('input[name="target_peer_id"]');
      const keyInput = form.querySelector('input[name="swarm_key_hex"]');
      if (wasm && typeof wasm.configure_rendezvous_pairing === "function") {
        const payload = {
          pairing_uri: uriInput && uriInput.value.trim() ? uriInput.value.trim() : null,
          rendezvous_url: urlInput && urlInput.value.trim() ? urlInput.value.trim() : null,
          swarm_id: swInput && swInput.value.trim() ? swInput.value.trim() : null,
          target_peer_id: peerInput && peerInput.value.trim() ? peerInput.value.trim() : null,
          swarm_key_hex: keyInput && keyInput.value.trim() ? keyInput.value.trim() : null,
          now_ms: Date.now(),
        };
        if (uriInput) uriInput.value = "";
        if (keyInput) keyInput.value = "";
        const rc = callWithString(wasm.configure_rendezvous_pairing, JSON.stringify(payload));
        if (rc === 0) {
          pushFreshEntropyNonce();
        }
        render(false);
      }
    }
  });

  // Keyboard ergonomics: Cmd/Ctrl+K, Cmd/Ctrl+B, Cmd/Ctrl+., Escape, Slash & Palette nav, Composer Enter/Cmd+Enter
  window.addEventListener("keydown", (ev) => {
    if (!wasm) return;
    const mod = ev.metaKey || ev.ctrlKey;

    if (mod && ev.key.toLowerCase() === "k") {
      ev.preventDefault();
      if (root.querySelector(".eps-palette")) {
        dispatchUiEvent({ type: "close_modal" }, true);
      } else {
        dispatchUiEvent({ type: "open_modal", modal: "command_palette" }, true);
      }
      return;
    }

    if (mod && ev.key.toLowerCase() === "b") {
      ev.preventDefault();
      dispatchUiEvent({ type: "toggle_sidebar" }, true);
      return;
    }

    if (mod && ev.key === ".") {
      ev.preventDefault();
      dispatchUiEvent({ type: "toggle_inspector" }, true);
      return;
    }

    if (mod && !ev.shiftKey && ev.key.toLowerCase() === "t") {
      ev.preventDefault();
      dispatchUiEvent({ type: "open_branches_modal" }, true);
      return;
    }

    if (mod && ev.shiftKey && ev.key.toLowerCase() === "d") {
      ev.preventDefault();
      dispatchUiEvent({ type: "toggle_diagnostics" }, true);
      return;
    }

    if (ev.key === "Escape" && root.querySelector(".eps-modal")) {
      ev.preventDefault();
      dispatchUiEvent({ type: "close_modal" }, true);
      return;
    }

    if (ev.key === "Escape" && root.querySelector(".eps-diagnostics-drawer")) {
      ev.preventDefault();
      dispatchUiEvent({ type: "close_diagnostics" }, true);
      return;
    }

    // Palette keyboard navigation
    if (ev.target && ev.target.name === "palette_query") {
      if (ev.key === "ArrowDown") {
        ev.preventDefault();
        dispatchUiEvent({ type: "palette_move", delta: 1 });
      } else if (ev.key === "ArrowUp") {
        ev.preventDefault();
        dispatchUiEvent({ type: "palette_move", delta: -1 });
      } else if (ev.key === "Enter") {
        ev.preventDefault();
        dispatchUiEvent({ type: "palette_select", index: null });
      }
      return;
    }

    // Composer keyboard ergonomics
    if (ev.target && ev.target.name === "prompt" && ev.target.tagName === "TEXTAREA") {
      const slashMenu = root.querySelector(".eps-slash-menu");
      if (slashMenu) {
        if (ev.key === "ArrowDown") {
          ev.preventDefault();
          dispatchUiEvent({ type: "slash_move", delta: 1 });
          return;
        }
        if (ev.key === "ArrowUp") {
          ev.preventDefault();
          dispatchUiEvent({ type: "slash_move", delta: -1 });
          return;
        }
        if ((ev.key === "Tab" || (ev.key === "Enter" && !ev.shiftKey)) && !mod) {
          ev.preventDefault();
          dispatchUiEvent({ type: "slash_select", index: null });
          return;
        }
      }

      if (ev.key === "Enter" && mod) {
        ev.preventDefault();
        if (ev.target.value.trim()) {
          stickToBottom = true;
          dispatchUiEvent({ type: "submit_prompt", text: ev.target.value, mode: "steer" });
        }
        return;
      }

      if (ev.key === "Enter" && !ev.shiftKey && !ev.altKey) {
        ev.preventDefault();
        if (ev.target.value.trim()) {
          stickToBottom = true;
          dispatchUiEvent({ type: "submit_prompt", text: ev.target.value, mode: "normal" });
        }
      }
      return;
    }

    // Keyboard-first Attention Inbox card triage ([D83])
    const inboxPanel = root.querySelector(".eps-inbox-canvas, .eps-panel.eps-inbox");
    const overlayOpen = Boolean(
      root.querySelector(".eps-modal") || root.querySelector(".eps-diagnostics-drawer")
    );
    if (
      inboxPanel &&
      !overlayOpen &&
      !ev.metaKey &&
      !ev.ctrlKey &&
      !ev.altKey &&
      !isEditableTarget(ev.target)
    ) {
      if (ev.key === "j") {
        ev.preventDefault();
        dispatchUiEvent({ type: "inbox_move", delta: 1 }, true);
        scrollFocusedTriageIntoView();
      } else if (ev.key === "k") {
        ev.preventDefault();
        dispatchUiEvent({ type: "inbox_move", delta: -1 }, true);
        scrollFocusedTriageIntoView();
      } else if (
        ev.key === "Enter" &&
        !(ev.target && ev.target.closest && ev.target.closest("button, a[href], summary"))
      ) {
        ev.preventDefault();
        dispatchUiEvent({ type: "inbox_toggle_expand", item_id: null }, true);
        scrollFocusedTriageIntoView();
        const expandedFocused = root.querySelector(".eps-triage-focused.is-expanded");
        const replyInput = expandedFocused
          ? expandedFocused.querySelector('input[name="card_reply"]')
          : null;
        if (replyInput) {
          replyInput.focus();
        }
      } else if (ev.key === "a") {
        ev.preventDefault();
        dispatchUiEvent({ type: "inbox_quick_approve" }, true);
        scrollFocusedTriageIntoView();
      } else if (ev.key === "d") {
        ev.preventDefault();
        dispatchUiEvent({ type: "inbox_quick_deny" }, true);
        scrollFocusedTriageIntoView();
      } else if (ev.key === "s") {
        ev.preventDefault();
        dispatchUiEvent({ type: "inbox_quick_snooze", now_ms: Date.now() }, true);
        scrollFocusedTriageIntoView();
      }
    }
  });

  function hydratePersistedPrefs() {
    const preferredTheme = resolvePreferredTheme();
    callWithString(
      wasm.handle_ui_event,
      JSON.stringify({ type: "set_theme", theme: preferredTheme })
    );
    const savedSidebar = storageGet(STORAGE_KEYS.sidebar);
    if (savedSidebar === "0" || savedSidebar === "1") {
      callWithString(
        wasm.handle_ui_event,
        JSON.stringify({ type: "set_sidebar_open", open: savedSidebar === "1" })
      );
    }
  }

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
    hydratePersistedPrefs();
    render(false);
    connectWs();
  }

  boot().catch((err) => {
    root.textContent = `epsilon boot error: ${err}`;
  });
})();
