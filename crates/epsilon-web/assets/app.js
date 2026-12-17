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

  // Dirty-region bitmask constants matching crates/epsilon-web-ui/src/state.rs
  const DIRTY_STREAM_TAIL = 1 << 0;
  const DIRTY_PALETTE_LIST = 1 << 1;
  const DIRTY_SLASH_MENU = 1 << 2;
  const DIRTY_TRANSCRIPT = 1 << 3;
  const DIRTY_HEADER = 1 << 4;
  const DIRTY_WORKSPACE = 1 << 5;
  const DIRTY_SIDEBAR = 1 << 6;
  const DIRTY_MODAL = 1 << 7;
  const DIRTY_DIAGNOSTICS = 1 << 8;
  const DIRTY_SHELL = 1 << 9;
  const DIRTY_COMPOSER = 1 << 10;

  // Region selector constants matching crates/epsilon-web-ui/src/html/mod.rs
  const REGION_SIDEBAR = 1;
  const REGION_WORKSPACE = 2;
  const REGION_DIAGNOSTICS = 3;
  const REGION_MODAL = 4;
  const REGION_PALETTE_LIST = 5;
  const REGION_SLASH_MENU = 6;
  const REGION_STREAM_TAIL = 7;
  const REGION_TRANSCRIPT = 8;
  const REGION_HEADER = 9;
  const REGION_SHELL_META = 10;
  const REGION_STREAM_ARTICLE = 11;
  const REGION_COMPOSER = 12;

  let wasm = null;
  let ws = null;
  let wsAbort = null;
  let reconnectTimerId = null;
  let reconnectAttempt = 0;
  let earlyWsOpen = false;
  const earlyWsFrames = [];

  let rafPending = false;
  let scrollRafId = 0;
  let stickToBottom = true;
  let lastModalActive = false;
  let priorModalFocus = null;
  let focusComposerAfterSwitch = false;
  let lastSyncedTheme = null;
  let lastSyncedSidebar = null;
  let currentSessionId = null;
  let currentTranscriptVersion = 0;
  let currentShowTrace = false;
  let currentComposerTextVersion = 0;
  let lastShellMeta = null;
  let pendingOlderAnchor = null;
  let olderScrollIdleTimer = null;
  let prefetchTimerId = null;
  let lastPrefetchHoverSid = null;

  // Per-chat scroll & composer draft memory (UX-2)
  const chatViewState = new Map();
  // Live detached DOM subtree LRU cache for O(1) <1ms cached chat switches (DOM-1/UX-1)
  const DOM_CACHE_MAX = 12;
  const transcriptDomCache = new Map();

  function putTranscriptDomCache(sid, entry) {
    if (!sid || !entry || !entry.node) return;
    transcriptDomCache.delete(sid);
    transcriptDomCache.set(sid, entry);
    if (transcriptDomCache.size > DOM_CACHE_MAX) {
      const oldestKey = transcriptDomCache.keys().next().value;
      transcriptDomCache.delete(oldestKey);
    }
  }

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
  const initialTheme = resolvePreferredTheme();
  document.documentElement.dataset.theme = initialTheme;
  lastSyncedTheme = initialTheme;

  // Non-secret string transfer into WASM (skips unnecessary zero-fill on large JSON frames, NET-9).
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

  // Secret-bearing string transfer into WASM with explicit linear-memory zeroization.
  function callWithSecretString(fn, str) {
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

  function renderRegionStr(regionId) {
    const len = wasm.render_region_html(regionId);
    const ptr = wasm.last_html_ptr();
    return readBuffer(ptr, len);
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
    const len =
      callWithSecretString(wasm.seal_mobile_approval_decision, JSON.stringify(payloadObj)) >>> 0;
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
    if (ta.value === "") {
      if (ta.style.height !== "") ta.style.height = "";
      return;
    }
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

  function scrollSelectedIntoView(selector) {
    const el = root.querySelector(selector);
    if (el && typeof el.scrollIntoView === "function") {
      el.scrollIntoView({ block: "nearest" });
    }
  }

  function updateJumpLatestButton(scrollerEl, knownDist) {
    const scroller = scrollerEl || root.querySelector('[data-scroll-key="transcript"]');
    const btn = root.querySelector('[data-action="jump-latest"]');
    if (!scroller || !btn) return;
    const dist =
      typeof knownDist === "number"
        ? knownDist
        : scroller.scrollHeight - scroller.scrollTop - scroller.clientHeight;
    const shouldHide = stickToBottom || dist <= 64;
    if (btn.hidden !== shouldHide) {
      btn.hidden = shouldHide;
    }
  }

  function bindTranscriptScroller(scroller) {
    if (!scroller || scroller._epsBound) return;
    scroller._epsBound = true;

    // Detect explicit upward user scroll intent immediately so streaming never fights the user (UX-3).
    scroller.addEventListener(
      "wheel",
      (ev) => {
        if (ev.deltaY < 0) {
          stickToBottom = false;
        }
      },
      { passive: true }
    );
    scroller.addEventListener(
      "touchmove",
      () => {
        const dist = scroller.scrollHeight - scroller.scrollTop - scroller.clientHeight;
        if (dist > 64) stickToBottom = false;
      },
      { passive: true }
    );

    scroller.addEventListener(
      "scroll",
      () => {
        if (scrollRafId) return;
        scrollRafId = window.requestAnimationFrame(() => {
          scrollRafId = 0;
          if (!scroller.isConnected) return;
          const dist = scroller.scrollHeight - scroller.scrollTop - scroller.clientHeight;
          stickToBottom = dist <= 64;
          updateJumpLatestButton(scroller, dist);
          if (olderScrollIdleTimer !== null) {
            window.clearTimeout(olderScrollIdleTimer);
            olderScrollIdleTimer = null;
          }
          if (
            scroller.scrollTop < 180 &&
            lastShellMeta &&
            lastShellMeta.has_older_entries &&
            !pendingOlderAnchor
          ) {
            olderScrollIdleTimer = window.setTimeout(() => {
              olderScrollIdleTimer = null;
              if (
                scroller.isConnected &&
                scroller.scrollTop < 180 &&
                lastShellMeta &&
                lastShellMeta.has_older_entries &&
                !pendingOlderAnchor
              ) {
                triggerLoadOlderEntries(scroller);
              }
            }, 140);
          }
        });
      },
      { passive: true }
    );
  }

  function triggerLoadOlderEntries(scroller) {
    if (!wasm) return;
    if (scroller) {
      pendingOlderAnchor = {
        scrollHeight: scroller.scrollHeight,
        scrollTop: scroller.scrollTop,
      };
    }
    dispatchUiEvent({ type: "load_older_entries" }, true);
  }

  function saveCurrentChatViewState() {
    if (!currentSessionId) return;
    const scroller = root.querySelector('[data-scroll-key="transcript"]');
    const ta = root.querySelector('textarea[name="prompt"]');
    const prev = chatViewState.get(currentSessionId) || {};
    chatViewState.set(currentSessionId, {
      scrollTop: scroller ? scroller.scrollTop : prev.scrollTop ?? null,
      stickToBottom,
      draft: ta ? ta.value : prev.draft ?? "",
    });
  }

  function restoreChatViewStateFor(nextSid) {
    const saved = nextSid ? chatViewState.get(nextSid) : null;
    const scroller = root.querySelector('[data-scroll-key="transcript"]');
    const ta = root.querySelector('textarea[name="prompt"]');
    if (ta) {
      const nextDraft = saved ? saved.draft || "" : "";
      if (ta.value !== nextDraft) {
        ta.value = nextDraft;
        autoResizeTextarea(ta);
      }
    }
    if (scroller) {
      if (saved && saved.stickToBottom === false && typeof saved.scrollTop === "number") {
        stickToBottom = false;
        scroller.scrollTop = saved.scrollTop;
      } else {
        stickToBottom = true;
        scroller.scrollTop = scroller.scrollHeight;
      }
      updateJumpLatestButton(scroller);
    }
  }

  function applyShellClasses(meta) {
    const shell = root.querySelector(".eps-shell");
    if (!shell || !meta) return;
    const isLight = meta.theme === "light";
    shell.classList.toggle("theme-light", isLight);
    shell.classList.toggle("theme-dark", !isLight);
    shell.classList.toggle("has-sidebar", Boolean(meta.sidebar_open));
    shell.classList.toggle("is-sidebar-collapsed", !meta.sidebar_open);
    shell.classList.toggle("has-diagnostics", Boolean(meta.diagnostics_open));
    shell.dataset.theme = meta.theme;
    shell.dataset.diagnosticsOpen = meta.diagnostics_open ? "1" : "0";

    if (lastSyncedTheme !== meta.theme) {
      lastSyncedTheme = meta.theme;
      document.documentElement.dataset.theme = meta.theme;
      storageSet(STORAGE_KEYS.theme, meta.theme);
    }
    const sbVal = meta.sidebar_open ? "1" : "0";
    if (lastSyncedSidebar !== sbVal) {
      lastSyncedSidebar = sbVal;
      storageSet(STORAGE_KEYS.sidebar, sbVal);
    }
  }

  function syncModalFocus(modalSlot) {
    const modalOpen = Boolean(modalSlot && modalSlot.querySelector(".eps-modal"));
    if (modalOpen && !lastModalActive) {
      if (document.activeElement && root.contains(document.activeElement)) {
        priorModalFocus = document.activeElement;
      }
      const autoFocusTarget =
        modalSlot.querySelector(".eps-palette-input") ||
        modalSlot.querySelector('.eps-modal input[type="text"]');
      if (autoFocusTarget) {
        autoFocusTarget.focus();
        if (typeof autoFocusTarget.select === "function" && autoFocusTarget.value) {
          autoFocusTarget.select();
        }
      }
    } else if (!modalOpen && lastModalActive) {
      if (focusComposerAfterSwitch) {
        focusComposerAfterSwitch = false;
        const ta = root.querySelector('textarea[name="prompt"]');
        if (ta) ta.focus();
      } else if (priorModalFocus && priorModalFocus.isConnected) {
        priorModalFocus.focus();
      }
      priorModalFocus = null;
    }
    lastModalActive = modalOpen;
  }

  function mountFullShell() {
    const len = wasm.render_html();
    const ptr = wasm.last_html_ptr();
    root.innerHTML = readBuffer(ptr, len);
    const meta = JSON.parse(renderRegionStr(REGION_SHELL_META));
    lastShellMeta = meta;
    currentSessionId = meta.active_session_id || null;
    currentTranscriptVersion = meta.transcript_version || 0;
    currentShowTrace = Boolean(meta.show_trace);
    currentComposerTextVersion = meta.composer_text_version || 0;
    applyShellClasses(meta);
    const scroller = root.querySelector('[data-scroll-key="transcript"]');
    if (scroller) {
      bindTranscriptScroller(scroller);
      if (stickToBottom) scroller.scrollTop = scroller.scrollHeight;
      updateJumpLatestButton(scroller);
    }
    syncModalFocus(root.querySelector('[data-region="modal"]'));
  }

  function applyDirtyRegions(preserveDrafts) {
    rafPending = false;
    if (!wasm) return;

    const shell = root.querySelector(".eps-shell");
    if (!shell) {
      mountFullShell();
      return;
    }

    const mask = wasm.take_dirty_mask();
    if (mask === 0) return;

    function patchComposerRegion(syncTextareaFromWasm) {
      const composerSlot = root.querySelector('[data-region="composer"]');
      if (!composerSlot) return;
      const prevTa = composerSlot.querySelector('textarea[name="prompt"]');
      const hadFocus = Boolean(prevTa && document.activeElement === prevTa);
      const prevVal = prevTa ? prevTa.value : null;
      const prevSelStart = hadFocus ? prevTa.selectionStart : null;
      const prevSelEnd = hadFocus ? prevTa.selectionEnd : null;

      composerSlot.innerHTML = renderRegionStr(REGION_COMPOSER);

      const nextTa = composerSlot.querySelector('textarea[name="prompt"]');
      if (nextTa) {
        if (!syncTextareaFromWasm && prevVal !== null) {
          nextTa.value = prevVal;
          autoResizeTextarea(nextTa);
          if (hadFocus) {
            nextTa.focus({ preventScroll: true });
            if (prevSelStart !== null && prevSelEnd !== null) {
              try {
                nextTa.setSelectionRange(prevSelStart, prevSelEnd);
              } catch (_) {}
            }
          }
        } else {
          autoResizeTextarea(nextTa);
          if (hadFocus) {
            nextTa.focus({ preventScroll: true });
            const end = nextTa.value.length;
            try {
              nextTa.setSelectionRange(end, end);
            } catch (_) {}
          }
        }
      }
    }

    // Fast path 1: Active streaming delta (plus optional composer busy toggle on TurnStarted)
    if (mask === DIRTY_STREAM_TAIL || mask === (DIRTY_STREAM_TAIL | DIRTY_COMPOSER)) {
      if (currentSessionId) transcriptDomCache.delete(currentSessionId);
      let patched = false;
      const proseEl = root.querySelector(".eps-assistant.is-streaming .eps-prose");
      if (proseEl) {
        proseEl.innerHTML = renderRegionStr(REGION_STREAM_TAIL);
        patched = true;
      } else {
        const section = root.querySelector(".eps-transcript");
        if (section && !section.querySelector(".eps-empty")) {
          const articleHtml = renderRegionStr(REGION_STREAM_ARTICLE);
          if (articleHtml) {
            const tpl = document.createElement("template");
            tpl.innerHTML = articleHtml;
            const newArticle = tpl.content.firstElementChild;
            const existingStreaming = section.querySelector(".eps-assistant.is-streaming");
            if (existingStreaming && newArticle) {
              existingStreaming.replaceWith(newArticle);
              patched = true;
            } else if (newArticle) {
              section.appendChild(newArticle);
              patched = true;
            }
          }
        }
      }
      if (!patched) {
        const txSlot = root.querySelector('[data-region="transcript"]');
        if (txSlot) {
          txSlot.innerHTML = renderRegionStr(REGION_TRANSCRIPT);
        }
      }
      if (mask & DIRTY_COMPOSER) {
        patchComposerRegion(false);
      }
      if (stickToBottom) {
        const scroller = root.querySelector('[data-scroll-key="transcript"]');
        if (scroller) scroller.scrollTop = scroller.scrollHeight;
      }
      return;
    }

    // Fast path 2: Cmd+K query typing or ArrowUp/Down — patch ONLY .eps-palette-results!
    if (mask === DIRTY_PALETTE_LIST) {
      const listSlot = root.querySelector('[data-region="palette-list"]');
      if (listSlot) {
        listSlot.innerHTML = renderRegionStr(REGION_PALETTE_LIST);
        scrollSelectedIntoView(".eps-palette-item.is-selected");
        return;
      }
    }

    // Fast path 3: Composer /slash autocomplete — patch ONLY slash menu slot!
    if (mask === DIRTY_SLASH_MENU) {
      const slashSlot = root.querySelector('[data-region="slash-menu"]');
      if (slashSlot) {
        slashSlot.innerHTML = renderRegionStr(REGION_SLASH_MENU);
        scrollSelectedIntoView(".eps-slash-item.is-selected");
        return;
      }
    }

    const meta = JSON.parse(renderRegionStr(REGION_SHELL_META));
    const prevSessionId = currentSessionId;
    const prevVersion = currentTranscriptVersion;
    const prevShowTrace = currentShowTrace;
    const prevComposerTextVersion = currentComposerTextVersion;
    const nextSessionId = meta.active_session_id || null;
    const nextVersion = meta.transcript_version || 0;
    const nextShowTrace = Boolean(meta.show_trace);
    const nextComposerTextVersion = meta.composer_text_version || 0;
    const sessionChanged = prevSessionId !== nextSessionId;
    if (sessionChanged) {
      pendingOlderAnchor = null;
      if (prevSessionId) {
        saveCurrentChatViewState();
        const prevTxSlot = root.querySelector('[data-region="transcript"]');
        const prevSection = prevTxSlot ? prevTxSlot.firstElementChild : null;
        if (prevSection && !prevSection.querySelector(".eps-transcript-loading")) {
          putTranscriptDomCache(prevSessionId, {
            node: prevSection,
            version: prevVersion,
            showTrace: prevShowTrace,
          });
        }
      }
    }
    lastShellMeta = meta;
    currentSessionId = nextSessionId;
    currentTranscriptVersion = nextVersion;
    currentShowTrace = nextShowTrace;
    currentComposerTextVersion = nextComposerTextVersion;

    if (mask & DIRTY_SHELL) {
      applyShellClasses(meta);
    }

    if (mask & DIRTY_SIDEBAR) {
      const sbSlot = root.querySelector('[data-region="sidebar"]');
      if (sbSlot) {
        const prevSbScroll = sbSlot.querySelector(".eps-sidebar-scroll")?.scrollTop ?? 0;
        sbSlot.innerHTML = renderRegionStr(REGION_SIDEBAR);
        const nextSbScroll = sbSlot.querySelector(".eps-sidebar-scroll");
        if (nextSbScroll && prevSbScroll > 0) nextSbScroll.scrollTop = prevSbScroll;
      }
    }

    const txSlot = root.querySelector('[data-region="transcript"]');
    const hdrSlot = root.querySelector('[data-region="header"]');
    const stayInTranscript = Boolean(txSlot && hdrSlot && meta.active_view === "transcript");

    if (mask & DIRTY_WORKSPACE && !stayInTranscript) {
      const wsSlot = root.querySelector('[data-region="workspace"]');
      if (wsSlot) {
        const prevTaVal = preserveDrafts
          ? wsSlot.querySelector('textarea[name="prompt"]')?.value ?? null
          : null;
        wsSlot.innerHTML = renderRegionStr(REGION_WORKSPACE);
        const scroller = wsSlot.querySelector('[data-scroll-key="transcript"]');
        if (scroller) {
          bindTranscriptScroller(scroller);
          if (sessionChanged) {
            restoreChatViewStateFor(nextSessionId);
          } else if (stickToBottom) {
            scroller.scrollTop = scroller.scrollHeight;
            updateJumpLatestButton(scroller);
          }
        }
        if (prevTaVal !== null && !sessionChanged) {
          const nextTa = wsSlot.querySelector('textarea[name="prompt"]');
          if (nextTa && nextTa.value === "" && prevTaVal !== "") {
            nextTa.value = prevTaVal;
            autoResizeTextarea(nextTa);
          }
        }
      }
    } else {
      const cachedDom = sessionChanged && nextSessionId ? transcriptDomCache.get(nextSessionId) : null;
      const domHit =
        cachedDom &&
        cachedDom.version === nextVersion &&
        cachedDom.showTrace === nextShowTrace
          ? cachedDom
          : null;

      if ((mask & (DIRTY_HEADER | DIRTY_WORKSPACE)) && hdrSlot) {
        hdrSlot.innerHTML = renderRegionStr(REGION_HEADER);
      }
      if ((mask & (DIRTY_TRANSCRIPT | DIRTY_WORKSPACE)) && txSlot) {
        const scroller = root.querySelector('[data-scroll-key="transcript"]');
        const prevScrollTop = scroller ? scroller.scrollTop : 0;
        const prevDistFromBottom = scroller
          ? scroller.scrollHeight - scroller.scrollTop - scroller.clientHeight
          : 0;
        const wasNearBottom = stickToBottom || prevDistFromBottom <= 64;

        if (domHit && domHit.node) {
          // O(1) pointer swap of live detached DOM subtree — zero HTML parsing!
          txSlot.replaceChildren(domHit.node);
        } else {
          txSlot.innerHTML = renderRegionStr(REGION_TRANSCRIPT);
        }

        if (scroller) {
          scroller.classList.toggle("is-empty", Boolean(meta.is_empty));
          bindTranscriptScroller(scroller);
          if (sessionChanged) {
            restoreChatViewStateFor(nextSessionId);
          } else if (pendingOlderAnchor) {
            const delta = scroller.scrollHeight - pendingOlderAnchor.scrollHeight;
            scroller.scrollTop = pendingOlderAnchor.scrollTop + Math.max(0, delta);
            pendingOlderAnchor = null;
          } else if (wasNearBottom) {
            stickToBottom = true;
            scroller.scrollTop = scroller.scrollHeight;
          } else {
            scroller.scrollTop = prevScrollTop;
          }
          updateJumpLatestButton(scroller);
        }
      }
      if (mask & (DIRTY_COMPOSER | DIRTY_WORKSPACE)) {
        const syncText =
          !preserveDrafts ||
          nextComposerTextVersion !== prevComposerTextVersion;
        patchComposerRegion(syncText);
        if (sessionChanged) {
          const saved = nextSessionId ? chatViewState.get(nextSessionId) : null;
          const nextTa = root.querySelector('textarea[name="prompt"]');
          if (nextTa && saved && typeof saved.draft === "string") {
            nextTa.value = saved.draft;
            autoResizeTextarea(nextTa);
          }
        }
      }
    }

    if (mask & DIRTY_DIAGNOSTICS) {
      const diagSlot = root.querySelector('[data-region="diagnostics"]');
      if (diagSlot) {
        diagSlot.innerHTML = renderRegionStr(REGION_DIAGNOSTICS);
      }
    }

    if (mask & DIRTY_MODAL) {
      const modalSlot = root.querySelector('[data-region="modal"]');
      if (modalSlot) {
        modalSlot.innerHTML = renderRegionStr(REGION_MODAL);
        syncModalFocus(modalSlot);
      }
    }

    if (focusComposerAfterSwitch && !lastModalActive) {
      focusComposerAfterSwitch = false;
      const ta = root.querySelector('textarea[name="prompt"]');
      if (ta) ta.focus();
    }
  }

  function scheduleRender() {
    if (rafPending) return;
    rafPending = true;
    window.requestAnimationFrame(() => applyDirtyRegions(true));
  }

  function flushOutgoing() {
    if (!wasm || !ws || ws.readyState !== WebSocket.OPEN) return;
    if (typeof wasm.has_outgoing === "function" && wasm.has_outgoing() === 0) return;
    const len = wasm.take_outgoing_json();
    const ptr = wasm.last_outgoing_ptr();
    const requests = JSON.parse(readBuffer(ptr, len));
    for (const req of requests) {
      ws.send(JSON.stringify(req));
    }
  }

  function dispatchUiEvent(evt, preserveDrafts = false) {
    if (!wasm) return;
    const rc = callWithString(wasm.handle_ui_event, JSON.stringify(evt));
    if (rc < 0) {
      console.error("epsilon WASM handle_ui_event failed", rc, evt);
    }
    // Send outgoing RPCs BEFORE touching the DOM so network latency overlaps rendering (NET-1/UX-1).
    flushOutgoing();
    applyDirtyRegions(preserveDrafts);
  }

  function dispatchSilentPrefetch(sessionId) {
    if (!wasm || !sessionId || sessionId === currentSessionId) return;
    callWithString(
      wasm.handle_ui_event,
      JSON.stringify({ type: "prefetch_session", session_id: sessionId, host_peer: null })
    );
    flushOutgoing();
  }

  function optimisticHighlightSidebarSession(sessionId) {
    const sb = root.querySelector('[data-region="sidebar"]');
    if (!sb) return;
    sb.querySelectorAll('[data-action="open-session"].is-active').forEach((el) => {
      el.classList.remove("is-active");
    });
    const target = sb.querySelector(
      `[data-action="open-session"][data-session-id="${CSS.escape(sessionId)}"]`
    );
    if (target) target.classList.add("is-active");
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
      if (!btn.isConnected) return;
      const labelEl = btn.querySelector("span") || btn;
      const orig = labelEl.textContent;
      labelEl.textContent = "Copied";
      btn.classList.add("is-copied");
      window.setTimeout(() => {
        if (!btn.isConnected) return;
        labelEl.textContent = orig;
        btn.classList.remove("is-copied");
      }, 1200);
    };

    if (navigator.clipboard && navigator.clipboard.writeText) {
      navigator.clipboard.writeText(text).then(showCopied).catch(() => {});
    }
  }

  function handleIncomingWsText(data) {
    if (!wasm) {
      earlyWsFrames.push(data);
      return;
    }
    const rc = callWithString(wasm.handle_server_frame, data);
    if (rc < 0) {
      console.error("epsilon WASM handle_server_frame failed", rc);
    }
    flushOutgoing();
    scheduleRender();
  }

  function scheduleReconnect(immediate) {
    if (reconnectTimerId !== null) {
      if (!immediate) return;
      window.clearTimeout(reconnectTimerId);
      reconnectTimerId = null;
    }
    if (ws && (ws.readyState === WebSocket.OPEN || ws.readyState === WebSocket.CONNECTING)) {
      return;
    }
    const delayMs = immediate
      ? 50
      : Math.min(1000 * Math.pow(2, Math.max(0, reconnectAttempt - 1)), 10000);
    reconnectTimerId = window.setTimeout(() => {
      reconnectTimerId = null;
      connectWs();
    }, delayMs);
  }

  function connectWs() {
    if (reconnectTimerId !== null) {
      window.clearTimeout(reconnectTimerId);
      reconnectTimerId = null;
    }
    if (wsAbort) {
      wsAbort.abort();
      wsAbort = null;
    }
    if (ws && ws.readyState !== WebSocket.CLOSED) {
      try {
        ws.close();
      } catch (_) {}
    }

    const proto = window.location.protocol === "https:" ? "wss:" : "ws:";
    const url = `${proto}//${window.location.host}/ws?token=${encodeURIComponent(token)}`;
    const sock = new WebSocket(url);
    const ac = new AbortController();
    ws = sock;
    wsAbort = ac;

    sock.addEventListener(
      "open",
      () => {
        reconnectAttempt = 0;
        if (!wasm) {
          earlyWsOpen = true;
          return;
        }
        dispatchUiEvent({ type: "connection_changed", status: { state: "connected" } }, true);
      },
      { signal: ac.signal }
    );

    sock.addEventListener(
      "message",
      (ev) => {
        if (typeof ev.data !== "string") return;
        handleIncomingWsText(ev.data);
      },
      { signal: ac.signal }
    );

    sock.addEventListener(
      "close",
      () => {
        if (ws !== sock) return;
        reconnectAttempt += 1;
        if (wasm) {
          dispatchUiEvent(
            {
              type: "connection_changed",
              status: { state: "reconnecting", attempt: reconnectAttempt },
            },
            true
          );
        }
        scheduleReconnect(false);
      },
      { signal: ac.signal }
    );
  }

  window.addEventListener("online", () => scheduleReconnect(true));
  document.addEventListener("visibilitychange", () => {
    if (document.visibilityState === "visible") scheduleReconnect(true);
  });
  window.addEventListener("pagehide", () => {
    if (reconnectTimerId !== null) window.clearTimeout(reconnectTimerId);
    if (wsAbort) wsAbort.abort();
    if (ws && ws.readyState === WebSocket.OPEN) {
      try {
        ws.close();
      } catch (_) {}
    }
  });

  // Hover-intent & pointerdown prefetch for instant cold switches (NET-3)
  root.addEventListener("pointerover", (ev) => {
    const btn = ev.target.closest('[data-action="open-session"]');
    if (!btn) return;
    const sid = btn.dataset.sessionId;
    if (!sid || sid === currentSessionId || sid === lastPrefetchHoverSid) return;
    lastPrefetchHoverSid = sid;
    if (prefetchTimerId !== null) window.clearTimeout(prefetchTimerId);
    prefetchTimerId = window.setTimeout(() => {
      prefetchTimerId = null;
      dispatchSilentPrefetch(sid);
    }, 55);
  });

  root.addEventListener("pointerout", (ev) => {
    const btn = ev.target.closest('[data-action="open-session"]');
    if (!btn) return;
    if (prefetchTimerId !== null) {
      window.clearTimeout(prefetchTimerId);
      prefetchTimerId = null;
    }
    lastPrefetchHoverSid = null;
  });

  root.addEventListener("pointerdown", (ev) => {
    if (ev.button !== 0) return;
    const btn = ev.target.closest('[data-action="open-session"]');
    if (!btn) return;
    const sid = btn.dataset.sessionId;
    if (sid) dispatchSilentPrefetch(sid);
  });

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
      if (scroller) scroller.scrollTop = scroller.scrollHeight;
      updateJumpLatestButton(scroller, 0);
      return;
    }
    if (action === "load-older-entries") {
      const scroller = root.querySelector('[data-scroll-key="transcript"]');
      triggerLoadOlderEntries(scroller);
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
      saveCurrentChatViewState();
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
    else if (action === "palette-select") {
      focusComposerAfterSwitch = true;
      dispatchUiEvent({ type: "palette_select", index: Number(btn.dataset.index) });
    }
    else if (action === "slash-select") dispatchUiEvent({ type: "slash_select", index: Number(btn.dataset.index) });
    else if (action === "dismiss-banner") dispatchUiEvent({ type: "dismiss_banner" }, true);
    else if (action === "toggle-bash") dispatchUiEvent({ type: "toggle_bash_block", call_id: btn.dataset.callId }, true);
    else if (action === "toggle-thought") dispatchUiEvent({ type: "toggle_thought", turn_index: Number(btn.dataset.turnIndex) }, true);
    else if (action === "select-tree-node") dispatchUiEvent({ type: "select_tree_node", entry_id: btn.dataset.entryId }, true);
    else if (action === "switch-branch") dispatchUiEvent({ type: "switch_branch", target_id: btn.dataset.entryId }, true);
    else if (action === "refresh-tree") dispatchUiEvent({ type: "refresh_tree" }, true);
    else if (action === "open-session") {
      const sid = btn.dataset.sessionId;
      saveCurrentChatViewState();
      if (sid) optimisticHighlightSidebarSession(sid);
      dispatchUiEvent({ type: "open_session", session_id: sid });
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
      saveCurrentChatViewState();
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
        const text = ta.value;
        ta.value = "";
        autoResizeTextarea(ta);
        dispatchUiEvent({ type: "submit_prompt", text, mode });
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
        dispatchUiEvent({ type: "update_composer", text: val }, true);
      }
    } else if (target.name === "palette_query") {
      dispatchUiEvent({ type: "update_palette_query", query: target.value }, true);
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
        const text = ta.value;
        ta.value = "";
        autoResizeTextarea(ta);
        dispatchUiEvent({ type: "submit_prompt", text, mode: "normal" });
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
        const rc = callWithSecretString(
          wasm.configure_rendezvous_pairing,
          JSON.stringify(payload)
        );
        if (rc === 0) {
          pushFreshEntropyNonce();
        }
        applyDirtyRegions(false);
      }
    }
  });

  // Keyboard ergonomics: Cmd/Ctrl+K, Cmd/Ctrl+B, Cmd/Ctrl+., Alt+Up/Down, Escape, Slash & Palette nav, Composer Enter/Cmd+Enter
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

    // Direct chat cycle chord: Alt+ArrowUp / Alt+ArrowDown (UX-7)
    if (ev.altKey && !mod && (ev.key === "ArrowUp" || ev.key === "ArrowDown")) {
      const items = Array.from(root.querySelectorAll('[data-action="open-session"]'));
      if (items.length > 1) {
        ev.preventDefault();
        const curIdx = items.findIndex((b) => b.dataset.sessionId === currentSessionId);
        const delta = ev.key === "ArrowDown" ? 1 : -1;
        const nextIdx = curIdx < 0 ? 0 : (curIdx + delta + items.length) % items.length;
        const nextSid = items[nextIdx]?.dataset.sessionId;
        if (nextSid) {
          saveCurrentChatViewState();
          optimisticHighlightSidebarSession(nextSid);
          dispatchUiEvent({ type: "open_session", session_id: nextSid });
        }
      }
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
        dispatchUiEvent({ type: "palette_move", delta: 1 }, true);
      } else if (ev.key === "ArrowUp") {
        ev.preventDefault();
        dispatchUiEvent({ type: "palette_move", delta: -1 }, true);
      } else if (ev.key === "Enter") {
        ev.preventDefault();
        focusComposerAfterSwitch = true;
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
          dispatchUiEvent({ type: "slash_move", delta: 1 }, true);
          return;
        }
        if (ev.key === "ArrowUp") {
          ev.preventDefault();
          dispatchUiEvent({ type: "slash_move", delta: -1 }, true);
          return;
        }
        if ((ev.key === "Tab" || (ev.key === "Enter" && !ev.shiftKey)) && !mod) {
          ev.preventDefault();
          dispatchUiEvent({ type: "slash_select", index: null }, true);
          return;
        }
      }

      if (ev.key === "Enter" && mod) {
        ev.preventDefault();
        if (ev.target.value.trim()) {
          stickToBottom = true;
          const text = ev.target.value;
          ev.target.value = "";
          autoResizeTextarea(ev.target);
          dispatchUiEvent({ type: "submit_prompt", text, mode: "steer" });
        }
        return;
      }

      if (ev.key === "Enter" && !ev.shiftKey && !ev.altKey) {
        ev.preventDefault();
        if (ev.target.value.trim()) {
          stickToBottom = true;
          const text = ev.target.value;
          ev.target.value = "";
          autoResizeTextarea(ev.target);
          dispatchUiEvent({ type: "submit_prompt", text, mode: "normal" });
        }
      }
      return;
    }

    // Keyboard-first Attention Inbox card triage ([D83]); hoist cheap key checks above DOM queries (DOM-5).
    if (
      !ev.metaKey &&
      !ev.ctrlKey &&
      !ev.altKey &&
      (ev.key === "j" ||
        ev.key === "k" ||
        ev.key === "Enter" ||
        ev.key === "a" ||
        ev.key === "d" ||
        ev.key === "s") &&
      !isEditableTarget(ev.target)
    ) {
      const inboxPanel = root.querySelector(".eps-inbox-canvas, .eps-panel.eps-inbox");
      if (!inboxPanel) return;
      const overlayOpen = Boolean(
        root.querySelector(".eps-modal") || root.querySelector(".eps-diagnostics-drawer")
      );
      if (overlayOpen) return;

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

  async function instantiateWasm() {
    const fetchPromise = fetch("/epsilon_web_ui.wasm");
    if (typeof WebAssembly.instantiateStreaming === "function") {
      try {
        const mod = await WebAssembly.instantiateStreaming(fetchPromise, {});
        return mod.instance.exports;
      } catch (_) {
        // Fall through to arrayBuffer path if MIME or status requires inspection.
      }
    }
    const resp = await fetch("/epsilon_web_ui.wasm");
    if (!resp.ok) {
      throw new Error(`WASM module unavailable (${resp.status}): ${await resp.text()}`);
    }
    const bytes = await resp.arrayBuffer();
    const mod = await WebAssembly.instantiate(bytes, {});
    return mod.instance.exports;
  }

  async function boot() {
    // Overlap WebSocket handshake with WASM streaming compilation (DOM-9 / UX-9).
    connectWs();
    wasm = await instantiateWasm();
    wasm.init_state();
    hydratePersistedPrefs();
    mountFullShell();

    if (earlyWsOpen || (ws && ws.readyState === WebSocket.OPEN)) {
      earlyWsOpen = false;
      dispatchUiEvent({ type: "connection_changed", status: { state: "connected" } }, true);
    }
    while (earlyWsFrames.length > 0) {
      handleIncomingWsText(earlyWsFrames.shift());
    }
  }

  boot().catch((err) => {
    root.textContent = `epsilon boot error: ${err}`;
  });
})();
