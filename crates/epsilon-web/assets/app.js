(() => {
  "use strict";

  const root = document.getElementById("app");
  const enc = new TextEncoder();
  const dec = new TextDecoder("utf-8");

  const params = new URLSearchParams(window.location.search);
  const token = params.get("token") || "";
  if (token && window.history && window.history.replaceState) {
    window.history.replaceState(
      null,
      "",
      window.location.pathname + window.location.hash
    );
  }

  // Synchronously capture and scrub `#pair=<base64url>` BEFORE initialBootHash, fetch(),
  // WebSocket, or instantiateWasm() so the one-time SPAKE2 PIN NEVER stays in the URL bar or
  // browser history and is NEVER persisted to localStorage, sessionStorage, or IndexedDB (MUST-5).
  const FORBIDDEN_PAIR_TRUST_KEYS = new Set([
    "mesh_ca_public_key_hex",
    "release_pubkey_hex",
    "bound_origin",
    "rp_id",
    "slot_claim_token",
    "peer_id",
  ]);
  const HEX64_RE = /^[0-9a-f]{64}$/;

  function validatePairRelayOrigin(raw) {
    if (typeof raw !== "string" || !raw.trim()) return null;
    try {
      const u = new URL(raw.trim());
      if (u.username || u.password) return null;
      const isHttpsOrWss = u.protocol === "https:" || u.protocol === "wss:";
      const isLoopbackHttp =
        (u.protocol === "http:" || u.protocol === "ws:") &&
        (u.hostname === "127.0.0.1" ||
          u.hostname === "localhost" ||
          u.hostname === "::1" ||
          u.hostname === "[::1]");
      if (!isHttpsOrWss && !isLoopbackHttp) return null;
      return `${u.protocol}//${u.host}`;
    } catch (_) {
      return null;
    }
  }

  function decodeBootPairFragment(rawBase64Url) {
    if (
      typeof rawBase64Url !== "string" ||
      rawBase64Url.length === 0 ||
      rawBase64Url.length > 8192 ||
      !/^[A-Za-z0-9\-_]+={0,2}$/.test(rawBase64Url)
    ) {
      return null;
    }
    try {
      let std = rawBase64Url.replace(/-/g, "+").replace(/_/g, "/");
      const pad = std.length % 4;
      if (pad === 1) return null;
      if (pad > 0) std += "=".repeat(4 - pad);
      const bin = window.atob(std);
      const bytes = new Uint8Array(bin.length);
      for (let i = 0; i < bin.length; i += 1) {
        bytes[i] = bin.charCodeAt(i);
      }
      const parsed = JSON.parse(dec.decode(bytes));
      if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
        return null;
      }
      for (const forbidden of FORBIDDEN_PAIR_TRUST_KEYS) {
        if (Object.prototype.hasOwnProperty.call(parsed, forbidden)) {
          return null;
        }
      }
      if (parsed.v !== 1 || parsed.mode !== "web") return null;
      if (typeof parsed.slot_id !== "string" || !parsed.slot_id.trim()) return null;
      if (typeof parsed.pin !== "string" || !parsed.pin.trim()) return null;
      if (
        typeof parsed.tunnel_x25519_pubkey_hex !== "string" ||
        !HEX64_RE.test(parsed.tunnel_x25519_pubkey_hex)
      ) {
        return null;
      }
      if (
        typeof parsed.relay_slot_id !== "string" ||
        !HEX64_RE.test(parsed.relay_slot_id)
      ) {
        return null;
      }
      const relayUrl =
        parsed.relay_url != null ? validatePairRelayOrigin(parsed.relay_url) : null;
      if (parsed.relay_url != null && !relayUrl) return null;
      const failoverRelayUrl =
        parsed.failover_relay_url != null
          ? validatePairRelayOrigin(parsed.failover_relay_url)
          : null;
      if (parsed.failover_relay_url != null && !failoverRelayUrl) return null;
      const loopbackWsPort =
        typeof parsed.loopback_ws_port === "number" &&
        Number.isInteger(parsed.loopback_ws_port) &&
        parsed.loopback_ws_port >= 1 &&
        parsed.loopback_ws_port <= 65535
          ? parsed.loopback_ws_port
          : null;

      return {
        v: 1,
        mode: "web",
        slot_id: parsed.slot_id.trim(),
        pin: parsed.pin.trim(),
        tunnel_x25519_pubkey_hex: parsed.tunnel_x25519_pubkey_hex,
        relay_slot_id: parsed.relay_slot_id,
        loopback_ws_port: loopbackWsPort,
        relay_url: relayUrl,
        failover_relay_url: failoverRelayUrl,
      };
    } catch (_) {
      return null;
    }
  }

  let bootPairInvite = null;
  const rawBootHash = window.location.hash || "";
  if (rawBootHash.startsWith("#pair=")) {
    const rawPairPayload = rawBootHash.slice("#pair=".length);
    if (window.history && window.history.replaceState) {
      window.history.replaceState(
        null,
        "",
        window.location.pathname + window.location.search
      );
    }
    bootPairInvite = decodeBootPairFragment(rawPairPayload);
  }

  const STORAGE_KEYS = {
    theme: "eps_theme",
    sidebar: "eps_sidebar_open",
  };

  const COMPACT_BREAKPOINT_PX = 1024;
  const AUTH_WS_CLOSE_CODES = new Set([1008, 1009, 4001, 4401]);
  const FOCUSABLE_SELECTOR =
    'a[href], button:not([disabled]), input:not([disabled]):not([type="hidden"]), textarea:not([disabled]), select:not([disabled]), summary, [tabindex]:not([tabindex="-1"])';

  // Dirty-region bitmask constants matching crates/epsilon-ui-model/src/state.rs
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
  const DIRTY_INBOX = 1 << 11;
  const DIRTY_AGENTS_ROSTER = 1 << 12;
  const DIRTY_FILE_DRAWER = 1 << 14;
  const DIRTY_TOASTS = 1 << 16;
  const DIRTY_IUI = 1 << 17;
  const DIRTY_ONBOARDING = 1 << 18;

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
  const REGION_COMPOSER = 12;
  const REGION_IUI = 13;

  let wasm = null;
  let ws = null;
  let wsAbort = null;
  let reconnectTimerId = null;
  let hostedE2eeMode = false;
  let reconnectAttempt = 0;
  let wsAuthBlocked = false;
  let wsAuthErrorReason = "";
  let earlyWsOpen = false;
  const earlyWsFrames = [];

  let rafPending = false;
  let scrollRafId = 0;
  let boardScrollRafId = 0;
  let stickToBottom = true;
  let boardStickToBottom = true;
  let lastOverlayActive = false;
  let priorModalFocus = null;
  let focusComposerAfterSwitch = false;
  let lastSyncedTheme = null;
  let modelPopoverOpen = false;
  let currentSessionId = null;
  let currentView = null;
  let currentBoardKey = null;
  let currentTranscriptVersion = 0;
  let currentShowTrace = false;
  let currentComposerTextVersion = 0;
  let currentArtifactDrawerOpen = false;
  let lastShellMeta = null;
  let pendingOlderAnchor = null;
  let pendingBoardLoadMoreAnchor = null;
  let pendingTraceAnchor = null;
  let traceReturnAnchor = null;
  let pendingFocusEntryId = null;
  let appliedFocusKey = "";
  let focusHighlightTimer = null;

  function isTranscriptLikeView(view) {
    return view === "transcript" || view === "project_chat";
  }

  function applyPendingFocusEntry(sessionId) {
    const transcriptEl = root.querySelector(".eps-transcript");
    if (!transcriptEl) return;
    const focusId = pendingFocusEntryId || transcriptEl.dataset.focusEntryId || "";
    if (!focusId) return;
    const focusKey = `${sessionId || ""}:${focusId}`;
    if (!pendingFocusEntryId && appliedFocusKey === focusKey) {
      delete transcriptEl.dataset.focusEntryId;
      return;
    }
    const items = transcriptEl.querySelectorAll("[data-item-id]");
    let target = null;
    for (const el of items) {
      if (el.dataset.itemId === focusId) {
        target = el;
        break;
      }
    }
    if (!target) return;
    pendingFocusEntryId = null;
    appliedFocusKey = focusKey;
    delete transcriptEl.dataset.focusEntryId;
    const reducedMotion =
      typeof window !== "undefined" &&
      typeof window.matchMedia === "function" &&
      window.matchMedia("(prefers-reduced-motion: reduce)").matches;
    if (typeof target.scrollIntoView === "function") {
      target.scrollIntoView({
        block: "center",
        behavior: reducedMotion ? "auto" : "smooth",
      });
    }
    if (focusHighlightTimer) {
      window.clearTimeout(focusHighlightTimer);
      focusHighlightTimer = null;
    }
    for (const prev of transcriptEl.querySelectorAll(".is-highlighted")) {
      prev.classList.remove("is-highlighted");
    }
    target.classList.add("is-highlighted");
    focusHighlightTimer = window.setTimeout(() => {
      target.classList.remove("is-highlighted");
      focusHighlightTimer = null;
    }, 1600);
  }
  let olderScrollIdleTimer = null;
  let prefetchTimerId = null;
  let lastPrefetchHoverSid = null;
  let offlineNoticeTimerId = null;
  let pairingV3PollTimerId = null;
  let activePairingV3SessionId = null;

  // History / Hash navigation state (WUI-P0-05)
  let initialBootHash = window.location.hash || "";
  const sessionRow = ':is([data-action="open-session"], [data-action="open-user-agent"])[data-session-id]';
  let isApplyingPopstate = false;
  let hasSyncedInitialHash = false;
  let lastPushedHash = "";

  // Per-region last-rendered HTML map to skip no-op innerHTML wipes (WUI-P0-01)
  const lastRegionHtml = new Map();

  // Per-chat scroll & composer draft memory (UX-2 / WUI-P1-12)
  const chatViewState = new Map();
  // Per-swarm board scroll & draft memory keyed by "${host_peer || 'local'}:${swarm_id}" (WUI-P0-04 / WUI-P1-10)
  const boardScrollState = new Map();
  const boardDraftState = new Map();

  // Per-button copy reset timer map to prevent double-click "Copied" lock (WUI-P0-12)
  const copyResetTimers = new WeakMap();

  // Live detached DOM subtree LRU cache for O(1) <1ms cached chat switches (DOM-1/UX-1)
  const DOM_CACHE_MAX = 12;
  const transcriptDomCache = new Map();

  // Lightweight Board @mention autocomplete state (WUI-P1-10)
  let mentionMenuState = null; // { targetEl, startOffset, query, candidates, selectedIndex, menuEl }

  function isCompactViewport() {
    return window.innerWidth <= COMPACT_BREAKPOINT_PX;
  }

  let compactViewport = isCompactViewport();

  function preferredSidebarOpen() {
    return !isCompactViewport() && storageGet(STORAGE_KEYS.sidebar) !== "0";
  }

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

  // Apply persisted or OS-preferred theme immediately before WASM boot without clobbering localStorage (WUI-P1-17).
  const initialTheme = resolvePreferredTheme();
  document.documentElement.dataset.theme = initialTheme;
  lastSyncedTheme = initialTheme;

  // Track live OS theme changes when user has not explicitly pinned eps_theme (WUI-P1-17).
  const lightColorSchemeQuery = window.matchMedia
    ? window.matchMedia("(prefers-color-scheme: light)")
    : null;
  if (lightColorSchemeQuery) {
    const onOsColorSchemeChange = (ev) => {
      const saved = storageGet(STORAGE_KEYS.theme);
      if (saved === "light" || saved === "dark") return;
      const nextTheme = ev.matches ? "light" : "dark";
      document.documentElement.dataset.theme = nextTheme;
      lastSyncedTheme = nextTheme;
      if (wasm) {
        dispatchUiEvent({ type: "set_theme", theme: nextTheme }, true);
      }
    };
    if (typeof lightColorSchemeQuery.addEventListener === "function") {
      lightColorSchemeQuery.addEventListener("change", onOsColorSchemeChange);
    } else if (typeof lightColorSchemeQuery.addListener === "function") {
      lightColorSchemeQuery.addListener(onOsColorSchemeChange);
    }
  }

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

  function invalidateWorkspaceInnerCache() {
    lastRegionHtml.delete(REGION_HEADER);
    lastRegionHtml.delete(REGION_TRANSCRIPT);
    lastRegionHtml.delete(REGION_COMPOSER);
    lastRegionHtml.delete(REGION_STREAM_TAIL);
    lastRegionHtml.delete(REGION_SLASH_MENU);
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
      callWithSecretString(
        wasm.seal_mobile_approval_decision,
        JSON.stringify(payloadObj)
      ) >>> 0;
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
    if (!ta || ta.tagName !== "TEXTAREA") return;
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

  function supportsTextSelection(el) {
    if (!el) return false;
    if (el.tagName === "TEXTAREA") return true;
    if (el.tagName !== "INPUT") return false;
    const t = (el.type || "text").toLowerCase();
    return (
      t === "text" ||
      t === "search" ||
      t === "password" ||
      t === "url" ||
      t === "tel"
    );
  }

  function normalizePromptMode(raw) {
    const m = String(raw || "normal").toLowerCase();
    if (m === "steer") return "steer";
    if (m === "followup" || m === "follow_up") return "follow_up";
    if (m === "send" || m === "normal") return "normal";
    return "normal";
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

  function isWsConnected() {
    return Boolean(ws && ws.readyState === WebSocket.OPEN && !wsAuthBlocked);
  }

  // ---------------------------------------------------------------------------
  // Offline & Re-authentication Banners (WUI-P1-20)
  // ---------------------------------------------------------------------------

  function clearTransientBanner(className) {
    const existing = root.querySelector(`.${className}`);
    if (existing) existing.remove();
  }

  function insertWorkspaceBanner(className, variantClass, message, actionBtnSpec) {
    clearTransientBanner(className);
    const wsSlot = root.querySelector('[data-region="workspace"]');
    const host =
      (wsSlot && wsSlot.querySelector(".eps-workspace")) || wsSlot || root;
    if (!host) return;

    const banner = document.createElement("div");
    banner.className = `eps-banner ${variantClass} ${className}`;
    banner.setAttribute("role", "alert");

    const textSpan = document.createElement("span");
    textSpan.textContent = message;
    banner.appendChild(textSpan);

    if (actionBtnSpec) {
      const btn = document.createElement("button");
      btn.type = "button";
      btn.className = "eps-banner-link";
      btn.dataset.action = actionBtnSpec.action;
      btn.textContent = actionBtnSpec.label;
      banner.appendChild(btn);
    }

    const headerRegion = host.querySelector('[data-region="header"]');
    if (headerRegion && headerRegion.parentNode === host) {
      headerRegion.insertAdjacentElement("afterend", banner);
    } else {
      host.prepend(banner);
    }
  }

  function renderAuthBanner(reason) {
    insertWorkspaceBanner(
      "eps-js-auth-banner",
      "eps-banner-error",
      reason ||
        "Session authentication failed or expired. Re-open epsilon from your terminal URL to sign in again.",
      { action: "reload-page", label: "Reload page" }
    );
  }

  function showOfflineNotice(message) {
    if (offlineNoticeTimerId !== null) {
      window.clearTimeout(offlineNoticeTimerId);
      offlineNoticeTimerId = null;
    }
    insertWorkspaceBanner(
      "eps-js-offline-banner",
      "eps-banner-warn",
      message ||
        "Disconnected from daemon — message not sent; your draft is preserved.",
      { action: "dismiss-js-offline", label: "Dismiss" }
    );
    offlineNoticeTimerId = window.setTimeout(() => {
      offlineNoticeTimerId = null;
      clearTransientBanner("eps-js-offline-banner");
    }, 6000);
  }

  // ---------------------------------------------------------------------------
  // Focus Snapshot & Restore Across Region Patches (WUI-P0-01)
  // ---------------------------------------------------------------------------

  const ENTITY_FOCUS_ATTRS = [
    "data-session-id",
    "data-swarm-id",
    "data-project-slug",
    "data-host-peer",
    "data-item-id",
    "data-card-id",
    "data-approval-id",
    "data-entry-id",
    "data-call-id",
    "data-task-id",
    "data-tab",
    "data-view",
    "data-filter",
    "data-status",
    "data-member",
    "data-mode",
    "data-modal",
    "data-tool",
    "data-turn-index",
    "data-duration-ms",
    "data-mention-name",
  ];

  const WORKSPACE_DISCLOSURE = "details:is([data-picker-key], .eps-inbox-snoozed)";

  function disclosureSelector(details) {
    return details.dataset.pickerKey
      ? `details[data-picker-key="${CSS.escape(details.dataset.pickerKey)}"]`
      : "details.eps-inbox-snoozed";
  }

  function closePickerAndRestoreFocus(picker) {
    picker.open = false;
    picker.querySelector("summary")?.focus({ preventScroll: true });
  }

  function captureFocusDescriptor(container) {
    const active = document.activeElement;
    if (!container || !active || !container.contains(active) || active === document.body) {
      return null;
    }

    const disclosure = active.closest(WORKSPACE_DISCLOSURE);
    const desc = {
      disclosure: disclosure && disclosureSelector(disclosure),
      id: active.id || null,
      tag: active.tagName,
      action: active.getAttribute("data-action") || null,
      name: active.getAttribute("name") || null,
      attrs: [],
      formAction: null,
      formCardId: null,
      isModelSummary: Boolean(
        active.tagName === "SUMMARY" && active.closest("details.eps-model-popover")
      ),
      selStart: null,
      selEnd: null,
      selDir: null,
    };

    for (const attr of ENTITY_FOCUS_ATTRS) {
      const v = active.getAttribute(attr);
      if (v !== null) desc.attrs.push([attr, v]);
    }

    const form = active.closest && active.closest("form[data-action]");
    if (form) {
      desc.formAction = form.getAttribute("data-action");
      desc.formCardId = form.getAttribute("data-card-id");
    }

    if (supportsTextSelection(active)) {
      try {
        desc.selStart = active.selectionStart;
        desc.selEnd = active.selectionEnd;
        desc.selDir = active.selectionDirection || "none";
      } catch (_) {}
    }

    return desc;
  }

  function restoreFocusDescriptor(container, desc) {
    if (!container || !desc) return false;
    let target = null;

    if (desc.disclosure) {
      container = container.querySelector(desc.disclosure);
      if (!container) return false;
      if (desc.tag === "SUMMARY") target = container.querySelector(":scope > summary");
    }
    if (desc.id) {
      target = container.querySelector(`#${CSS.escape(desc.id)}`);
    }
    if (!target && desc.isModelSummary) {
      target = container.querySelector("details.eps-model-popover > summary");
    }
    if (!target && desc.action) {
      let sel = `[data-action="${CSS.escape(desc.action)}"]`;
      for (const [k, v] of desc.attrs) {
        sel += `[${k}="${CSS.escape(v)}"]`;
      }
      target = container.querySelector(sel);
    }
    if (!target && desc.name) {
      let scope = container;
      if (desc.formAction) {
        let formSel = `form[data-action="${CSS.escape(desc.formAction)}"]`;
        if (desc.formCardId) {
          formSel += `[data-card-id="${CSS.escape(desc.formCardId)}"]`;
        }
        scope = container.querySelector(formSel) || container;
      }
      target = scope.querySelector(
        `${desc.tag.toLowerCase()}[name="${CSS.escape(desc.name)}"]`
      );
      if (!target) {
        target = scope.querySelector(`[name="${CSS.escape(desc.name)}"]`);
      }
    }

    if (!target || target.disabled) return false;
    try {
      target.focus({ preventScroll: true });
    } catch (_) {
      return false;
    }
    if (
      supportsTextSelection(target) &&
      typeof desc.selStart === "number" &&
      typeof desc.selEnd === "number"
    ) {
      try {
        const max = target.value.length;
        target.setSelectionRange(
          Math.min(desc.selStart, max),
          Math.min(desc.selEnd, max),
          desc.selDir || "none"
        );
      } catch (_) {}
    }
    return true;
  }

  // ---------------------------------------------------------------------------
  // Bash Output Scroll Preservation & Trace Anchor (WUI-P0-01 / WUI-P0-15)
  // ---------------------------------------------------------------------------

  function getBashItemKey(preEl, fallbackIdx) {
    const item = preEl.closest("[data-item-id]");
    if (item && item.dataset.itemId) {
      const pres = Array.from(item.querySelectorAll("pre.eps-bash-out"));
      return `item:${item.dataset.itemId}:${pres.indexOf(preEl)}`;
    }
    const card = preEl.closest(".eps-bash");
    if (card) {
      const callEl = card.querySelector("[data-call-id]");
      const callId = card.dataset.callId || (callEl && callEl.dataset.callId);
      if (callId) {
        const pres = Array.from(card.querySelectorAll("pre.eps-bash-out"));
        return `call:${callId}:${pres.indexOf(preEl)}`;
      }
    }
    return `idx:${fallbackIdx}`;
  }

  function captureBashOutputScrolls(container) {
    const map = new Map();
    if (!container) return map;
    const pres = container.querySelectorAll("pre.eps-bash-out");
    for (let i = 0; i < pres.length; i++) {
      const pre = pres[i];
      if (pre.scrollTop > 0) {
        map.set(getBashItemKey(pre, i), pre.scrollTop);
      }
    }
    return map;
  }

  function restoreBashOutputScrolls(container, map) {
    if (!container || !map || map.size === 0) return;
    const pres = container.querySelectorAll("pre.eps-bash-out");
    for (let i = 0; i < pres.length; i++) {
      const pre = pres[i];
      const saved = map.get(getBashItemKey(pre, i));
      if (typeof saved === "number" && saved > 0) {
        pre.scrollTop = saved;
      }
    }
  }

  // The compact transcript already defines the boundaries of folded activity.
  // Use those neighbors even when the expanded rows have no item ID of their own.
  function traceActivityStart(response, previousId) {
    let first = response;
    while (first.previousElementSibling) {
      if (first.previousElementSibling.dataset.itemId === previousId) return first;
      first = first.previousElementSibling;
    }
    return previousId === null ? first : response;
  }

  function traceResponse(scroller, itemId) {
    return scroller.querySelector(
      `article.eps-assistant[data-item-id="${CSS.escape(itemId)}"]`
    );
  }

  function markTraceResponse(scroller, itemId) {
    const response = traceResponse(scroller, itemId);
    if (response) response.classList.add("is-activity-anchor");
    else traceReturnAnchor = null;
    return response;
  }

  function captureTraceViewportAnchor(button) {
    const scroller = root.querySelector('[data-scroll-key="transcript"]');
    if (!scroller) return null;
    const response = button.closest("article.eps-assistant[data-item-id]:not(.is-streaming)");
    if (!currentShowTrace && response?.dataset.itemId) {
      let previous = response.previousElementSibling;
      if (previous?.classList.contains("eps-delegation-strip")) {
        previous = previous.previousElementSibling;
      }
      return {
        activity: true,
        itemId: response.dataset.itemId,
        previousId: previous ? previous.dataset.itemId : null,
        offsetFromTop: response.getBoundingClientRect().top - scroller.getBoundingClientRect().top,
        fallbackScrollTop: scroller.scrollTop,
        hadFocus: document.activeElement === button,
      };
    }
    if (currentShowTrace && traceReturnAnchor) {
      const { itemId, previousId } = traceReturnAnchor;
      const reply = traceResponse(scroller, itemId);
      // Scrolling away from the inspected turn restores normal viewport anchoring.
      const viewport = scroller.getBoundingClientRect();
      if (
        reply && reply.getBoundingClientRect().bottom > viewport.top &&
        traceActivityStart(reply, previousId).getBoundingClientRect().top < viewport.bottom
      ) {
        return { ...traceReturnAnchor, hadFocus: document.activeElement === button };
      }
    }
    const distFromBottom =
      scroller.scrollHeight - scroller.scrollTop - scroller.clientHeight;
    const hasOverflow = scroller.scrollHeight > scroller.clientHeight + 4;
    if (!hasOverflow || distFromBottom <= 64) {
      return { wasNearBottom: true };
    }

    const scrollerRect = scroller.getBoundingClientRect();
    const candidates = scroller.querySelectorAll("[data-item-id], article.eps-item");
    for (const el of candidates) {
      const rect = el.getBoundingClientRect();
      if (rect.bottom > scrollerRect.top + 8) {
        const itemId = el.getAttribute("data-item-id");
        const callId =
          el.getAttribute("data-call-id") ||
          el.querySelector("[data-call-id]")?.getAttribute("data-call-id") ||
          null;
        const turnIdx =
          el.querySelector("[data-turn-index]")?.getAttribute("data-turn-index") ||
          null;
        const snippet = (el.textContent || "").trim().slice(0, 80);
        return {
          wasNearBottom: false,
          itemId,
          callId,
          turnIdx,
          snippet,
          offsetFromTop: rect.top - scrollerRect.top,
          fallbackScrollTop: scroller.scrollTop,
        };
      }
    }
    return { wasNearBottom: false, fallbackScrollTop: scroller.scrollTop };
  }

  function applyTraceViewportAnchor(scroller, anchor) {
    if (!scroller || !anchor) return;
    if (anchor.wasNearBottom) {
      stickToBottom = true;
      scroller.scrollTop = scroller.scrollHeight;
      return;
    }

    let match = null;
    if (anchor.activity) {
      match = markTraceResponse(scroller, anchor.itemId);
    } else if (anchor.itemId) {
      match = scroller.querySelector(
        `[data-item-id="${CSS.escape(anchor.itemId)}"]`
      );
    }
    if (!match && anchor.callId) {
      const inner = scroller.querySelector(
        `[data-call-id="${CSS.escape(anchor.callId)}"]`
      );
      match = inner ? inner.closest("article.eps-item") || inner : null;
    }
    if (!match && anchor.turnIdx) {
      const inner = scroller.querySelector(
        `[data-turn-index="${CSS.escape(anchor.turnIdx)}"]`
      );
      match = inner ? inner.closest("article.eps-item") || inner : null;
    }
    if (!match && anchor.snippet) {
      const articles = scroller.querySelectorAll("article.eps-item");
      for (const art of articles) {
        if ((art.textContent || "").trim().slice(0, 80) === anchor.snippet) {
          match = art;
          break;
        }
      }
    }

    if (match) {
      let offset = anchor.offsetFromTop;
      if (anchor.activity) {
        const response = match;
        if (currentShowTrace) {
          traceReturnAnchor = anchor;
          const first = traceActivityStart(response, anchor.previousId);
          const height = response.getBoundingClientRect().bottom - first.getBoundingClientRect().top;
          if (height <= scroller.clientHeight) {
            match = first;
            offset = Math.max(0, Math.min(offset, (scroller.clientHeight - height) / 2));
          } else {
            // Keep the response and its nearest steps together for oversized turns.
            offset = scroller.clientHeight / 2;
          }
        }
        if (anchor.hadFocus) {
          const control = currentShowTrace
            ? root.querySelector(".eps-trace-toggle")
            : response.querySelector(".eps-activity-pill");
          control?.focus({ preventScroll: true });
        }
      }
      const scrollerRect = scroller.getBoundingClientRect();
      const matchRect = match.getBoundingClientRect();
      const currentOffset = matchRect.top - scrollerRect.top;
      scroller.scrollTop = Math.max(
        0,
        scroller.scrollTop + (currentOffset - offset)
      );
      const dist =
        scroller.scrollHeight - scroller.scrollTop - scroller.clientHeight;
      stickToBottom = dist <= 64;
    } else if (typeof anchor.fallbackScrollTop === "number") {
      scroller.scrollTop = anchor.fallbackScrollTop;
      stickToBottom = false;
    }
  }

  // ---------------------------------------------------------------------------
  // Board Key, Drafts, & @mention Autocomplete (WUI-P0-04 / WUI-P1-10)
  // ---------------------------------------------------------------------------

  function getBoardBodyField(container) {
    if (!container) return null;
    return container.querySelector(
      'textarea[name="board_text"], textarea[name="body"], input[name="body"]'
    );
  }

  function resolveCurrentBoardKey(meta, scope) {
    if (meta && meta.active_swarm_key) return String(meta.active_swarm_key);
    if (meta && meta.active_swarm_id) {
      return `${meta.active_swarm_host_peer || "local"}:${meta.active_swarm_id}`;
    }
    const container = scope || root;
    const keyHolder = container.querySelector("[data-board-swarm-key]");
    if (keyHolder && keyHolder.dataset.boardSwarmKey) {
      return keyHolder.dataset.boardSwarmKey;
    }
    const activeSwarmBtn = root.querySelector(
      '[data-action="open-swarm"].is-active'
    );
    if (activeSwarmBtn && activeSwarmBtn.dataset.swarmId) {
      return `${activeSwarmBtn.dataset.hostPeer || "local"}:${activeSwarmBtn.dataset.swarmId}`;
    }
    const slugEl = container.querySelector(".eps-swarm-slug");
    if (slugEl && slugEl.textContent) {
      return `local:${slugEl.textContent.trim()}`;
    }
    return currentBoardKey || "local:default";
  }

  function saveBoardDraftFrom(scope, key) {
    const k = key || currentBoardKey;
    if (!k) return;
    const field = getBoardBodyField(scope || root);
    const urgent = (scope || root).querySelector('input[name="urgent"]');
    if (!field && !urgent) return;
    const prev = boardDraftState.get(k) || { text: "", urgent: false };
    boardDraftState.set(k, {
      text: field ? field.value : prev.text,
      urgent: urgent ? Boolean(urgent.checked) : prev.urgent,
    });
  }

  function restoreBoardDraftInto(scope, key, preserveDrafts) {
    if (!key) return;
    const saved = boardDraftState.get(key);
    const field = getBoardBodyField(scope);
    const urgent = scope.querySelector('input[name="urgent"]');
    if (field && saved && typeof saved.text === "string" && preserveDrafts !== false) {
      if (field.value !== saved.text) {
        field.value = saved.text;
        autoResizeTextarea(field);
      }
    }
    if (urgent && saved && typeof saved.urgent === "boolean" && preserveDrafts !== false) {
      if (urgent.checked !== saved.urgent) {
        urgent.checked = saved.urgent;
      }
    }
  }

  function collectSwarmMentionCandidates() {
    const names = new Set();
    const activeSwarmBtn = root.querySelector(
      '[data-action="open-swarm"].is-active'
    );
    const activeSwarmId = activeSwarmBtn?.dataset.swarmId || null;
    const activeHostPeer = activeSwarmBtn?.dataset.hostPeer || "";

    root.querySelectorAll('[data-action="jump-worker"][data-member]').forEach((el) => {
      if (activeSwarmId && el.dataset.swarmId && el.dataset.swarmId !== activeSwarmId) {
        return;
      }
      if (activeSwarmId && (el.dataset.hostPeer || "") !== activeHostPeer) {
        return;
      }
      const m = (el.dataset.member || "").trim();
      if (m) names.add(m);
    });

    root.querySelectorAll("[data-mention-name]").forEach((el) => {
      const m = (el.dataset.mentionName || "").trim();
      if (m) names.add(m);
    });

    root.querySelectorAll(".eps-board-author").forEach((el) => {
      const m = (el.textContent || "").trim();
      if (m && m !== "operator" && !/\s/.test(m)) names.add(m);
    });

    return Array.from(names).sort((a, b) => a.localeCompare(b));
  }

  function closeMentionMenu() {
    if (mentionMenuState && mentionMenuState.menuEl) {
      mentionMenuState.menuEl.remove();
    }
    mentionMenuState = null;
  }

  function renderMentionMenu() {
    if (!mentionMenuState) return;
    const { targetEl, candidates, selectedIndex } = mentionMenuState;
    const form = targetEl.closest("form.eps-board-composer");
    if (!form || !targetEl.isConnected || candidates.length === 0) {
      closeMentionMenu();
      return;
    }

    let menu = mentionMenuState.menuEl;
    if (!menu || !menu.isConnected) {
      menu = document.createElement("div");
      menu.className = "eps-slash-menu eps-mention-menu";
      menu.setAttribute("role", "listbox");
      menu.setAttribute("aria-label", "Mention agent");
      form.prepend(menu);
      mentionMenuState.menuEl = menu;
    }

    menu.textContent = "";
    candidates.forEach((name, idx) => {
      const btn = document.createElement("button");
      btn.type = "button";
      btn.className = `eps-slash-item${idx === selectedIndex ? " is-selected" : ""}`;
      btn.setAttribute("role", "option");
      btn.setAttribute("aria-selected", idx === selectedIndex ? "true" : "false");
      btn.dataset.action = "select-mention";
      btn.dataset.mentionName = name;
      btn.textContent = `@${name}`;
      menu.appendChild(btn);
    });
  }

  function updateMentionMenuFor(targetEl) {
    if (!targetEl || !supportsTextSelection(targetEl)) {
      closeMentionMenu();
      return;
    }
    const pos = targetEl.selectionStart;
    if (typeof pos !== "number") {
      closeMentionMenu();
      return;
    }
    const before = targetEl.value.slice(0, pos);
    const match = before.match(/(^|[\s([{-])@([a-zA-Z0-9_-]*)$/);
    if (!match) {
      closeMentionMenu();
      return;
    }
    const query = match[2].toLowerCase();
    const startOffset = pos - match[2].length - 1;
    const all = collectSwarmMentionCandidates();
    const filtered = all
      .filter((name) => name.toLowerCase().includes(query))
      .slice(0, 8);
    if (filtered.length === 0) {
      closeMentionMenu();
      return;
    }
    const prevIdx =
      mentionMenuState && mentionMenuState.targetEl === targetEl
        ? mentionMenuState.selectedIndex
        : 0;
    mentionMenuState = {
      targetEl,
      startOffset,
      query,
      candidates: filtered,
      selectedIndex: Math.min(prevIdx, filtered.length - 1),
      menuEl: mentionMenuState ? mentionMenuState.menuEl : null,
    };
    renderMentionMenu();
  }

  function applyMentionCandidate(name) {
    if (!mentionMenuState || !name) return;
    const { targetEl, startOffset } = mentionMenuState;
    if (!targetEl || !targetEl.isConnected) {
      closeMentionMenu();
      return;
    }
    const cursor = targetEl.selectionStart ?? targetEl.value.length;
    const prefix = targetEl.value.slice(0, startOffset);
    const suffix = targetEl.value.slice(cursor);
    const insertion = `@${name} `;
    targetEl.value = prefix + insertion + suffix;
    const nextPos = prefix.length + insertion.length;
    targetEl.focus({ preventScroll: true });
    try {
      targetEl.setSelectionRange(nextPos, nextPos);
    } catch (_) {}
    autoResizeTextarea(targetEl);
    saveBoardDraftFrom(targetEl.closest(".eps-board-dock") || root, currentBoardKey);
    closeMentionMenu();
  }

  function insertMentionIntoBoardComposer(name) {
    const field = getBoardBodyField(root);
    if (!field || !name) return;
    const tokenText = `@${name} `;
    const start = field.selectionStart ?? field.value.length;
    const end = field.selectionEnd ?? field.value.length;
    const needsLeadingSpace = start > 0 && !/\s$/.test(field.value.slice(0, start));
    const inserted = (needsLeadingSpace ? " " : "") + tokenText;
    field.value = field.value.slice(0, start) + inserted + field.value.slice(end);
    const nextPos = start + inserted.length;
    field.focus({ preventScroll: true });
    try {
      field.setSelectionRange(nextPos, nextPos);
    } catch (_) {}
    autoResizeTextarea(field);
    saveBoardDraftFrom(root, currentBoardKey);
  }

  // ---------------------------------------------------------------------------
  // Scroll Tracking: Transcript & Board (WUI-P0-04 / WUI-P1-12)
  // ---------------------------------------------------------------------------

  function getActiveScroller() {
    return (
      root.querySelector('[data-scroll-key="transcript"]') ||
      root.querySelector('[data-scroll-key="board"]')
    );
  }

  function updateJumpLatestButton(scrollerEl, knownDist) {
    const scroller = scrollerEl || getActiveScroller();
    const btn = root.querySelector('[data-action="jump-latest"]');
    if (!scroller || !btn) return;
    const isBoard = scroller.dataset.scrollKey === "board";
    const pinned = isBoard ? boardStickToBottom : stickToBottom;
    const dist =
      typeof knownDist === "number"
        ? knownDist
        : scroller.scrollHeight - scroller.scrollTop - scroller.clientHeight;
    const shouldHide = pinned || dist <= 64 || scroller.classList.contains("is-empty");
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

  function bindBoardScroller(scroller) {
    if (!scroller || scroller._epsBound) return;
    scroller._epsBound = true;

    scroller.addEventListener(
      "wheel",
      (ev) => {
        if (ev.deltaY < 0) {
          boardStickToBottom = false;
        }
      },
      { passive: true }
    );
    scroller.addEventListener(
      "touchmove",
      () => {
        const dist = scroller.scrollHeight - scroller.scrollTop - scroller.clientHeight;
        if (dist > 64) boardStickToBottom = false;
      },
      { passive: true }
    );

    scroller.addEventListener(
      "scroll",
      () => {
        if (boardScrollRafId) return;
        boardScrollRafId = window.requestAnimationFrame(() => {
          boardScrollRafId = 0;
          if (!scroller.isConnected) return;
          const dist = scroller.scrollHeight - scroller.scrollTop - scroller.clientHeight;
          boardStickToBottom = dist <= 64;
          if (currentBoardKey) {
            boardScrollState.set(currentBoardKey, {
              scrollTop: scroller.scrollTop,
              stickToBottom: boardStickToBottom,
            });
          }
          updateJumpLatestButton(scroller, dist);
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

  // Home has a named recipient but no active session. Keep its draft separate
  // until the local pinned conversation is selected, even across Inbox visits.
  function isHomeRecipient(ta) {
    const recipient = chatViewState.get(null)?.recipient;
    return ta?.form?.querySelector(".eps-draft-recipient") &&
      (!recipient || recipient === pinnedSessionId());
  }

  function rememberHomeDraft(ta) {
    if (currentSessionId || !isHomeRecipient(ta)) return;
    if (!ta.value) {
      chatViewState.delete(null);
      return;
    }
    const recipient = chatViewState.get(null)?.recipient || pinnedSessionId();
    chatViewState.set(null, { draft: ta.value, recipient });
  }

  function mergePinnedDrafts(saved, home) {
    if (!saved || saved === home) return home;
    if (!home) return saved;
    // Both drafts must stay literal when submitted together. Match the
    // model's Unicode whitespace trimming before the leading slash.
    const literal = text => /^\p{White_Space}*\//u.test(text) ? "> " + text : text;
    return literal(saved) + "\n\n" + literal(home);
  }

  function saveCurrentChatViewState(commandConsumed = false) {
    const ta = root.querySelector('textarea[name="prompt"]');
    if (!currentSessionId) {
      if (!commandConsumed) rememberHomeDraft(ta);
      return;
    }
    const scroller = root.querySelector('[data-scroll-key="transcript"]');
    const prev = chatViewState.get(currentSessionId) || {};
    let isPinned = stickToBottom;
    if (scroller) {
      const dist = scroller.scrollHeight - scroller.scrollTop - scroller.clientHeight;
      const hasOverflow = scroller.scrollHeight > scroller.clientHeight + 4;
      isPinned = !hasOverflow || dist <= 64;
    }
    chatViewState.set(currentSessionId, {
      scrollTop: scroller ? scroller.scrollTop : prev.scrollTop ?? null,
      stickToBottom: isPinned,
      draft: commandConsumed ? "" : ta?.value ?? prev.draft ?? "",
    });
  }

  function restoreChatScroll(scroller, nextSid) {
    const saved = nextSid ? chatViewState.get(nextSid) : null;
    if (saved && saved.stickToBottom === false && typeof saved.scrollTop === "number") {
      stickToBottom = false;
      scroller.scrollTop = saved.scrollTop;
    } else {
      stickToBottom = true;
      scroller.scrollTop = scroller.scrollHeight;
    }
  }

  // Re-pin bottom on lazy inline image load when pinned to bottom (WUI-P1-12)
  root.addEventListener(
    "load",
    (ev) => {
      if (!ev.target || ev.target.tagName !== "IMG") return;
      const scroller = ev.target.closest(
        '[data-scroll-key="transcript"], [data-scroll-key="board"]'
      );
      if (!scroller || scroller.classList.contains("is-empty")) return;
      const isBoard = scroller.dataset.scrollKey === "board";
      if (isBoard ? boardStickToBottom : stickToBottom) {
        scroller.scrollTop = scroller.scrollHeight;
        updateJumpLatestButton(scroller, 0);
      }
    },
    true
  );

  // ---------------------------------------------------------------------------
  // Modal / Drawer / Mobile Sidebar Overlay, Inert & Focus Trap (WUI-P0-02, WUI-P0-09, WUI-P1-19)
  // ---------------------------------------------------------------------------

  function getFocusableElements(container) {
    if (!container) return [];
    const list = Array.from(container.querySelectorAll(FOCUSABLE_SELECTOR));
    return list.filter((el) => {
      if (el.hidden || el.closest("[hidden], [inert]")) return false;
      const rects = el.getClientRects();
      return rects.length > 0;
    });
  }

  function getActiveOverlayElement() {
    const modalSlot = root.querySelector('[data-region="modal"]');
    const modal = modalSlot && modalSlot.querySelector(".eps-modal");
    if (modal) return modal;

    const diagSlot = root.querySelector('[data-region="diagnostics"]');
    const diag = diagSlot && diagSlot.querySelector(".eps-diagnostics-drawer");
    if (diag) return diag;

    const shell = root.querySelector(".eps-shell");
    if (isCompactViewport() && shell && shell.classList.contains("has-sidebar")) {
      const sbSlot = root.querySelector('[data-region="sidebar"]');
      const aside = sbSlot && sbSlot.querySelector("aside, .eps-sidebar");
      if (aside) return aside;
    }

    return null;
  }

  function syncInertAndOverlayFocus() {
    const shell = root.querySelector(".eps-shell");
    const sbSlot = root.querySelector('[data-region="sidebar"]');
    const wsSlot = root.querySelector('[data-region="workspace"]');
    const diagSlot = root.querySelector('[data-region="diagnostics"]');
    const modalSlot = root.querySelector('[data-region="modal"]');

    const modalOpen = Boolean(
      modalSlot && modalSlot.querySelector(".eps-modal, .eps-modal-backdrop")
    );
    const diagOpen = Boolean(
      diagSlot &&
        diagSlot.querySelector(".eps-diagnostics-drawer, .eps-diag-backdrop")
    );
    const mobileSidebarOpen = Boolean(
      isCompactViewport() && shell && shell.classList.contains("has-sidebar")
    );

    if (sbSlot) sbSlot.inert = modalOpen || diagOpen;
    if (wsSlot) wsSlot.inert = modalOpen || diagOpen || mobileSidebarOpen;
    if (diagSlot) diagSlot.inert = modalOpen;

    // A modal can replace another dialog or open over the compact sidebar.
    // Move focus only if the active overlay does not already contain it.
    const overlay = getActiveOverlayElement();
    if (overlay && !overlay.contains(document.activeElement)) {
      const autoFocusTarget =
        overlay.querySelector('[data-action="toggle-sidebar"]') ||
        overlay.querySelector("[autofocus]") ||
        overlay.querySelector(".eps-palette-input") ||
        overlay.querySelector(
          'input:not([type="hidden"]):not([disabled]), textarea:not([disabled]), select:not([disabled])'
        ) ||
        getFocusableElements(overlay)[0];
      if (autoFocusTarget) {
        autoFocusTarget.focus();
        if (
          supportsTextSelection(autoFocusTarget) &&
          typeof autoFocusTarget.select === "function" &&
          autoFocusTarget.value
        ) {
          autoFocusTarget.select();
        }
      } else {
        if (!overlay.hasAttribute("tabindex")) overlay.setAttribute("tabindex", "-1");
        overlay.focus();
      }
    } else if (!overlay && lastOverlayActive) {
      if (!focusComposerAfterSwitch) {
        // Opening the sidebar removes the header button. Restore its replacement.
        const target = priorModalFocus?.isConnected && !priorModalFocus.closest("[inert]")
          ? priorModalFocus
          : wsSlot?.querySelector('[data-action="toggle-sidebar"]') ||
            root.querySelector('textarea[name="prompt"]:not([disabled])') ||
            root.querySelector("#eps-main-content");
        target?.focus({ preventScroll: true });
      }
      priorModalFocus = null;
    }

    lastOverlayActive = Boolean(overlay);
  }

  // ---------------------------------------------------------------------------
  // Modal & Diagnostics Same-Kind Preservation Helpers (WUI-P0-01)
  // ---------------------------------------------------------------------------

  function extractModalKind(container) {
    if (!container) return null;
    const modal = container.querySelector(".eps-modal");
    if (!modal) return null;
    if (modal.dataset.modalKind) return `kind:${modal.dataset.modalKind}`;
    if (modal.classList.contains("eps-palette")) return "command_palette";
    const form = modal.querySelector("form[data-action]");
    if (form && form.dataset.action) return `form:${form.dataset.action}`;
    const heading = modal.querySelector("h2, h3, .eps-modal-title");
    if (heading && heading.textContent) return `title:${heading.textContent.trim()}`;
    return "generic_modal";
  }

  function extractModalKindFromHtml(html) {
    if (!html || !html.trim()) return null;
    const tpl = document.createElement("template");
    tpl.innerHTML = html;
    return extractModalKind(tpl.content);
  }

  function captureFormInputs(container) {
    const entries = [];
    if (!container) return entries;
    const fields = container.querySelectorAll("input, textarea, select");
    fields.forEach((el, idx) => {
      const key = `${el.tagName}:${el.name || ""}:${el.type || ""}:${idx}`;
      if (el.type === "checkbox" || el.type === "radio") {
        entries.push({ key, name: el.name || "", idx, kind: "check", checked: el.checked });
      } else {
        entries.push({ key, name: el.name || "", idx, kind: "val", value: el.value });
      }
    });
    return entries;
  }

  function restoreFormInputs(container, entries) {
    if (!container || !entries || entries.length === 0) return;
    const fields = container.querySelectorAll("input, textarea, select");
    entries.forEach((entry) => {
      const el =
        (entry.name &&
          container.querySelector(`[name="${CSS.escape(entry.name)}"]`)) ||
        fields[entry.idx];
      if (!el) return;
      if (entry.kind === "check") {
        el.checked = entry.checked;
      } else if (el.value !== entry.value) {
        el.value = entry.value;
        if (el.tagName === "TEXTAREA") autoResizeTextarea(el);
      }
    });
  }

  function captureScrollPositions(container, selectors) {
    const saved = [];
    if (!container) return saved;
    for (const sel of selectors) {
      const els = container.querySelectorAll(sel);
      els.forEach((el, idx) => {
        if (el.scrollTop > 0) saved.push({ sel, idx, scrollTop: el.scrollTop });
      });
    }
    return saved;
  }

  function restoreScrollPositions(container, saved) {
    if (!container || !saved || saved.length === 0) return;
    for (const item of saved) {
      const els = container.querySelectorAll(item.sel);
      const target = els[item.idx];
      if (target) target.scrollTop = item.scrollTop;
    }
  }

  function patchModalRegion(preserveDrafts) {
    const modalSlot = root.querySelector('[data-region="modal"]');
    if (!modalSlot) return;
    const nextHtml = renderRegionStr(REGION_MODAL);
    if (lastRegionHtml.get(REGION_MODAL) === nextHtml) {
      return;
    }

    const prevKind = extractModalKind(modalSlot);
    const nextKind = extractModalKindFromHtml(nextHtml);
    const sameModalOpen = Boolean(prevKind && nextKind && prevKind === nextKind);

    const savedFocus = sameModalOpen ? captureFocusDescriptor(modalSlot) : null;
    const savedInputs =
      sameModalOpen && preserveDrafts !== false ? captureFormInputs(modalSlot) : null;
    const savedScrolls = sameModalOpen
      ? captureScrollPositions(modalSlot, [
          ".eps-modal-body",
          ".eps-modal-form",
          ".eps-palette-results",
          ".eps-modal",
          "[data-scroll-key]",
        ])
      : null;

    modalSlot.innerHTML = nextHtml;
    lastRegionHtml.set(REGION_MODAL, nextHtml);
    lastRegionHtml.delete(REGION_PALETTE_LIST);

    if (sameModalOpen) {
      if (savedInputs) restoreFormInputs(modalSlot, savedInputs);
      const swarmForm = modalSlot.querySelector('form[data-action="create-swarm"]');
      if (swarmForm) syncSwarmProjectRepoFields(swarmForm);
      if (savedScrolls) restoreScrollPositions(modalSlot, savedScrolls);
      if (savedFocus) restoreFocusDescriptor(modalSlot, savedFocus);
    }
  }

  function syncSwarmProjectRepoFields(form) {
    if (!form) return;
    const projSel = form.querySelector('select[name="project"]');
    if (!projSel) return;
    const selectedOpt =
      projSel.options && projSel.selectedIndex >= 0
        ? projSel.options[projSel.selectedIndex]
        : null;
    const hasProject = Boolean(projSel.value && projSel.value.trim() !== "");
    const inheritedEl = form.querySelector('[data-role="swarm-inherited-path"]');
    const standaloneEl = form.querySelector('[data-role="swarm-standalone-repo"]');
    const repoInput = form.querySelector('input[name="base_repo_path"]');
    const repoPath =
      (selectedOpt && selectedOpt.dataset && selectedOpt.dataset.repoPath) || "";
    if (hasProject) {
      if (inheritedEl) {
        inheritedEl.hidden = false;
        inheritedEl.removeAttribute("hidden");
        inheritedEl.classList.remove("is-hidden");
        const codeEl = inheritedEl.querySelector("code");
        if (codeEl) {
          codeEl.textContent = repoPath;
        } else {
          inheritedEl.textContent = repoPath;
        }
      }
      if (standaloneEl) {
        standaloneEl.hidden = true;
        standaloneEl.setAttribute("hidden", "");
        standaloneEl.classList.add("is-hidden");
      }
      if (repoInput) {
        repoInput.required = false;
        repoInput.removeAttribute("required");
      }
    } else {
      if (inheritedEl) {
        inheritedEl.hidden = true;
        inheritedEl.setAttribute("hidden", "");
        inheritedEl.classList.add("is-hidden");
      }
      if (standaloneEl) {
        standaloneEl.hidden = false;
        standaloneEl.removeAttribute("hidden");
        standaloneEl.classList.remove("is-hidden");
      }
      if (repoInput) {
        repoInput.required = true;
        repoInput.setAttribute("required", "");
      }
    }
  }

  function patchDiagnosticsRegion() {
    const diagSlot = root.querySelector('[data-region="diagnostics"]');
    if (!diagSlot) return;
    const nextHtml = renderRegionStr(REGION_DIAGNOSTICS);
    if (lastRegionHtml.get(REGION_DIAGNOSTICS) === nextHtml) {
      return;
    }

    const wasOpen = Boolean(diagSlot.querySelector(".eps-diagnostics-drawer"));
    const willOpen = Boolean(nextHtml && nextHtml.includes("eps-diagnostics-drawer"));
    const stayOpen = wasOpen && willOpen;

    const savedFocus = stayOpen ? captureFocusDescriptor(diagSlot) : null;
    const savedScrolls = stayOpen
      ? captureScrollPositions(diagSlot, [".eps-diag-body", "[data-scroll-key]"])
      : null;
    const openDetailsIndices = stayOpen
      ? Array.from(diagSlot.querySelectorAll("details")).map((d) => d.open)
      : null;

    diagSlot.innerHTML = nextHtml;
    lastRegionHtml.set(REGION_DIAGNOSTICS, nextHtml);

    if (stayOpen) {
      if (openDetailsIndices) {
        const nextDetails = diagSlot.querySelectorAll("details");
        openDetailsIndices.forEach((isOpen, idx) => {
          if (nextDetails[idx]) nextDetails[idx].open = isOpen;
        });
      }
      if (savedScrolls) restoreScrollPositions(diagSlot, savedScrolls);
      if (savedFocus) restoreFocusDescriptor(diagSlot, savedFocus);
    }
  }

  // ---------------------------------------------------------------------------
  // Hash / History View Sync & Back/Forward Navigation (WUI-P0-05)
  // ---------------------------------------------------------------------------

  function computeViewHash(meta) {
    if (!meta) return "";
    if (meta.active_view === "inbox") return "#inbox";
    if (meta.active_view === "board" || meta.active_view === "agents") {
      const boardKey = resolveCurrentBoardKey(meta, root);
      const colonIdx = boardKey.indexOf(":");
      const hostPeer = colonIdx >= 0 ? boardKey.slice(0, colonIdx) : "local";
      const swarmId = colonIdx >= 0 ? boardKey.slice(colonIdx + 1) : boardKey;
      if (!swarmId || swarmId === "default") return "";
      const peerSeg =
        hostPeer && hostPeer !== "local" ? `/${encodeURIComponent(hostPeer)}` : "";
      return `#swarm/${encodeURIComponent(swarmId)}/${meta.active_view}${peerSeg}`;
    }
    if (meta.active_view === "transcript") {
      const cosActive = Boolean(
        meta.is_cos ||
          root.querySelector('[data-action="open-user-agent"].is-active, [data-action="open-cos"].is-active')
      );
      if (cosActive) return "#cos";
      if (meta.active_session_id) {
        return `#session/${encodeURIComponent(meta.active_session_id)}`;
      }
    }
    return "";
  }

  function syncHistoryHash(meta) {
    if (isApplyingPopstate || !window.history) return;
    if (initialBootHash) return;
    const nextHash = computeViewHash(meta);
    if (!nextHash) return;
    if (nextHash === lastPushedHash || nextHash === window.location.hash) {
      lastPushedHash = nextHash;
      return;
    }
    lastPushedHash = nextHash;
    if (!hasSyncedInitialHash) {
      hasSyncedInitialHash = true;
      if (window.history.replaceState) {
        window.history.replaceState(
          { epsHash: nextHash },
          "",
          window.location.pathname + nextHash
        );
      }
    } else if (window.history.pushState) {
      window.history.pushState(
        { epsHash: nextHash },
        "",
        window.location.pathname + nextHash
      );
    }
  }

  function parseHashRoute(hash) {
    const clean = String(hash || "").replace(/^#/, "").trim();
    if (!clean) return null;
    if (clean === "inbox") return { kind: "inbox" };
    if (clean === "cos") return { kind: "cos" };
    const parts = clean.split("/").map((seg) => {
      try {
        return decodeURIComponent(seg);
      } catch (_) {
        return seg;
      }
    });
    if (parts[0] === "session" && parts[1]) {
      return { kind: "session", sessionId: parts[1] };
    }
    if (parts[0] === "swarm" && parts[1]) {
      const tab =
        parts[2] === "board" || parts[2] === "agents" || parts[2] === "chat"
          ? parts[2]
          : "chat";
      const hostPeer = parts[3] || null;
      return { kind: "swarm", swarmId: parts[1], tab, hostPeer };
    }
    return null;
  }

  function applyHashRoute(hash) {
    if (!wasm) return false;
    const route = parseHashRoute(hash);
    if (!route) return false;
    isApplyingPopstate = true;
    try {
      if (route.kind === "inbox") {
        dispatchUiEvent({ type: "open_inbox" }, true);
      } else if (route.kind === "cos" || route.kind === "session") {
        // A link may open an existing session, never initialize a User Agent.
        const sid = route.sessionId || pinnedSessionId();
        if (!sid) return false;
        openSession(sid);
      } else if (route.kind === "swarm") {
        dispatchUiEvent(
          {
            type: "open_swarm",
            swarm_id: route.swarmId,
            host_peer: route.hostPeer,
          },
          true
        );
        if (route.tab && route.tab !== "chat") {
          dispatchUiEvent({ type: "switch_swarm_tab", tab: route.tab }, true);
        }
      }
      lastPushedHash = hash;
      hasSyncedInitialHash = true;
      return true;
    } finally {
      isApplyingPopstate = false;
    }
  }

  function pinnedSessionId() {
    return root.querySelector('[data-region="sidebar"] [data-action="open-user-agent"]')?.dataset.sessionId;
  }

  function maybeApplyInitialBootHash() {
    const hash = initialBootHash;
    if (!hash || !wasm) return;
    // On cold boot the sidebar receives the pinned identity asynchronously.
    if (hash === "#cos" && !pinnedSessionId()) return;
    initialBootHash = "";
    if (hash === window.location.hash) applyHashRoute(hash);
  }

  function cancelPendingPinnedLink() {
    if (initialBootHash === "#cos") initialBootHash = "";
  }

  function navigateHistory() {
    const hash = window.location.hash;
    initialBootHash = wasm ? "" : hash;
    if (wasm && !isApplyingPopstate && hash && hash !== lastPushedHash) applyHashRoute(hash);
  }

  window.addEventListener("popstate", navigateHistory);
  window.addEventListener("hashchange", navigateHistory);

  // ---------------------------------------------------------------------------
  // Shell Mount & Targeted Region Patching (WUI-P0-01, WUI-P0-02, WUI-P0-04, WUI-P1-12)
  // ---------------------------------------------------------------------------

  function applyShellClasses(meta) {
    const shell = root.querySelector(".eps-shell");
    if (!shell || !meta) return;
    const isLight = meta.theme === "light";
    shell.classList.toggle("theme-light", isLight);
    shell.classList.toggle("theme-dark", !isLight);
    shell.classList.toggle("has-sidebar", Boolean(meta.sidebar_open));
    shell.classList.toggle("is-sidebar-collapsed", !meta.sidebar_open);
    shell.classList.toggle("has-diagnostics", Boolean(meta.diagnostics_open));
    shell.classList.toggle("has-artifact-drawer", Boolean(meta.artifact_drawer_open));
    shell.dataset.theme = meta.theme;
    shell.dataset.diagnosticsOpen = meta.diagnostics_open ? "1" : "0";
    shell.dataset.artifactDrawerOpen = meta.artifact_drawer_open ? "1" : "0";

    // Apply DOM theme attribute without writing localStorage.eps_theme on cold load (WUI-P1-17)
    if (lastSyncedTheme !== meta.theme) {
      lastSyncedTheme = meta.theme;
      document.documentElement.dataset.theme = meta.theme;
    }

    // Do NOT overwrite localStorage.eps_sidebar_open here (WUI-P0-02):
    // desktop toggle explicitly persists it.
  }

  function mountFullShell() {
    lastRegionHtml.clear();
    const len = wasm.render_html();
    const ptr = wasm.last_html_ptr();
    root.innerHTML = readBuffer(ptr, len);
    const meta = JSON.parse(renderRegionStr(REGION_SHELL_META));
    lastShellMeta = meta;
    currentSessionId = meta.active_session_id || null;
    currentView = meta.active_view || null;
    currentBoardKey =
      currentView === "board" ? resolveCurrentBoardKey(meta, root) : null;
    currentTranscriptVersion = meta.transcript_version || 0;
    currentShowTrace = Boolean(meta.show_trace);
    currentComposerTextVersion = meta.composer_text_version || 0;
    currentArtifactDrawerOpen = Boolean(meta.artifact_drawer_open);
    applyShellClasses(meta);

    const txScroller = root.querySelector('[data-scroll-key="transcript"]');
    if (txScroller) {
      bindTranscriptScroller(txScroller);
      if (stickToBottom && !meta.is_empty) txScroller.scrollTop = txScroller.scrollHeight;
      updateJumpLatestButton(txScroller);
    }
    const boardScroller = root.querySelector('[data-scroll-key="board"]');
    if (boardScroller) {
      bindBoardScroller(boardScroller);
      boardStickToBottom = true;
      boardScroller.scrollTop = boardScroller.scrollHeight;
      updateJumpLatestButton(boardScroller, 0);
    }

    syncInertAndOverlayFocus();
    if (wsAuthBlocked && wsAuthErrorReason) {
      renderAuthBanner(wsAuthErrorReason);
    }
  }

  function applyDirtyRegions(preserveDrafts, eventType) {
    rafPending = false;
    if (!wasm) return;

    const shell = root.querySelector(".eps-shell");
    if (!shell) {
      mountFullShell();
      return;
    }

    // The Rust model reports logical sections. Expand them into DOM regions below.
    let mask = wasm.take_dirty_mask();
    if (mask === 0) return;

    function patchTranscriptSibling(slot, replaceContents) {
      const scroller = root.querySelector('[data-scroll-key="transcript"]');
      if (!scroller) return replaceContents();

      const viewport = scroller.clientHeight;
      const atEnd = stickToBottom && !lastShellMeta?.is_empty &&
        scroller.scrollTop + viewport >= scroller.scrollHeight;
      const height = slot.offsetHeight;
      const minHeight = slot.style.minHeight;
      const priority = slot.style.getPropertyPriority?.("min-height");
      try {
        if (height) {
          // WebKit can clamp the transcript's scrollTop while its sibling is
          // empty. Flush the minimum height before detaching the old contents.
          slot.style.minHeight = `${height}px`;
          void slot.offsetHeight;
        }
        replaceContents();
      } finally {
        if (priority) slot.style.setProperty("min-height", minHeight, priority);
        else slot.style.minHeight = minHeight;
      }

      // A taller replacement can genuinely shrink the viewport.
      if (atEnd && scroller.clientHeight < viewport) scroller.scrollTop = scroller.scrollHeight;
    }

    function patchComposerRegion(syncTextareaFromWasm) {
      const composerSlot = root.querySelector('[data-region="composer"]');
      if (!composerSlot) return;
      const nextHtml = renderRegionStr(REGION_COMPOSER);
      if (lastRegionHtml.get(REGION_COMPOSER) === nextHtml && !syncTextareaFromWasm) {
        return;
      }

      patchTranscriptSibling(composerSlot, () =>
        replaceComposerContents(composerSlot, nextHtml, syncTextareaFromWasm)
      );
    }

    function replaceComposerContents(composerSlot, nextHtml, syncTextareaFromWasm) {
      const prevTa = composerSlot.querySelector('textarea[name="prompt"]');
      const hadFocus = Boolean(prevTa && document.activeElement === prevTa);
      const prevVal = prevTa ? prevTa.value : null;
      const prevSelStart = hadFocus ? prevTa.selectionStart : null;
      const prevSelEnd = hadFocus ? prevTa.selectionEnd : null;
      const prevPopover = composerSlot.querySelector("details.eps-model-popover");
      const wasPopoverOpen = Boolean(
        (prevPopover && prevPopover.open) || modelPopoverOpen
      );
      const savedOtherFocus = !hadFocus
        ? captureFocusDescriptor(composerSlot)
        : null;

      composerSlot.innerHTML = nextHtml;
      lastRegionHtml.set(REGION_COMPOSER, nextHtml);
      lastRegionHtml.delete(REGION_SLASH_MENU);

      const nextPopover = composerSlot.querySelector("details.eps-model-popover");
      if (nextPopover && wasPopoverOpen) {
        nextPopover.open = true;
        modelPopoverOpen = true;
      }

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
      if (!hadFocus && savedOtherFocus) {
        restoreFocusDescriptor(composerSlot, savedOtherFocus);
      }
    }

    // Fast path 0: Surgical in-place IUI reactive patch (zero transcript flicker, preserves slider/input focus)
    if (
      (mask & DIRTY_IUI) &&
      (mask & ~(DIRTY_IUI | DIRTY_TOASTS | DIRTY_HEADER)) === 0
    ) {
      if (patchIuiBlocksInPlace()) {
        if (mask & (DIRTY_TOASTS | DIRTY_HEADER)) {
          const hdr = root.querySelector('[data-region="header"]');
          if (hdr) {
            const nextHdrHtml = renderRegionStr(REGION_HEADER);
            if (lastRegionHtml.get(REGION_HEADER) !== nextHdrHtml) {
              patchTranscriptSibling(hdr, () => { hdr.innerHTML = nextHdrHtml; });
              lastRegionHtml.set(REGION_HEADER, nextHdrHtml);
            }
          }
        }
        return;
      }
      mask |= DIRTY_TRANSCRIPT;
    }

    // Expand Layer-5 onboarding / inbox / file-drawer dirty bits onto Web DOM regions
    if (mask & DIRTY_ONBOARDING) {
      mask |= DIRTY_SIDEBAR | DIRTY_HEADER | DIRTY_MODAL | DIRTY_COMPOSER;
    }
    if (mask & (DIRTY_INBOX | DIRTY_AGENTS_ROSTER | DIRTY_FILE_DRAWER)) {
      mask |= DIRTY_WORKSPACE;
    }
    if (mask & DIRTY_TOASTS) {
      mask |= DIRTY_HEADER;
    }

    // Let Rust reconcile placeholders and activity pills when a turn starts.
    // Once there is a live prose node, update only that node per token.
    if (mask === DIRTY_STREAM_TAIL && isTranscriptLikeView(currentView)) {
      if (currentSessionId) transcriptDomCache.delete(currentSessionId);
      const scroller = root.querySelector('[data-scroll-key="transcript"]');
      const prevDist = scroller
        ? scroller.scrollHeight - scroller.scrollTop - scroller.clientHeight
        : 0;
      const hasOverflow = scroller
        ? scroller.scrollHeight > scroller.clientHeight + 4
        : false;
      const wasNearBottom = scroller
        ? !hasOverflow || prevDist <= 64
        : stickToBottom;
      if (!wasNearBottom) stickToBottom = false;

      const proseEl = root.querySelector(".eps-assistant.is-streaming .eps-prose");
      if (proseEl) {
        const tailHtml = renderRegionStr(REGION_STREAM_TAIL);
        if (lastRegionHtml.get(REGION_STREAM_TAIL) !== tailHtml) {
          proseEl.innerHTML = tailHtml;
          lastRegionHtml.set(REGION_STREAM_TAIL, tailHtml);
          lastRegionHtml.delete(REGION_TRANSCRIPT);
        }
        if (scroller && wasNearBottom && stickToBottom) {
          scroller.scrollTop = scroller.scrollHeight;
          updateJumpLatestButton(scroller, 0);
        } else if (scroller) {
          updateJumpLatestButton(scroller);
        }
        return;
      }
    }

    // Fast path 2: Cmd+K query typing or ArrowUp/Down — patch ONLY .eps-palette-results!
    if (mask === DIRTY_PALETTE_LIST) {
      const listSlot = root.querySelector('[data-region="palette-list"]');
      if (listSlot) {
        const nextHtml = renderRegionStr(REGION_PALETTE_LIST);
        if (lastRegionHtml.get(REGION_PALETTE_LIST) !== nextHtml) {
          listSlot.innerHTML = nextHtml;
          lastRegionHtml.set(REGION_PALETTE_LIST, nextHtml);
        }
        scrollSelectedIntoView(".eps-palette-item.is-selected");
        return;
      }
    }

    // Fast path 3: Composer /slash autocomplete — patch ONLY slash menu slot!
    if (mask === DIRTY_SLASH_MENU) {
      const slashSlot = root.querySelector('[data-region="slash-menu"]');
      if (slashSlot) {
        const nextHtml = renderRegionStr(REGION_SLASH_MENU);
        if (lastRegionHtml.get(REGION_SLASH_MENU) !== nextHtml) {
          slashSlot.innerHTML = nextHtml;
          lastRegionHtml.set(REGION_SLASH_MENU, nextHtml);
        }
        scrollSelectedIntoView(".eps-slash-item.is-selected");
        return;
      }
    }

    const meta = JSON.parse(renderRegionStr(REGION_SHELL_META));
    const prevView = currentView;
    const prevBoardKey = currentBoardKey;
    const prevSessionId = currentSessionId;
    const prevVersion = currentTranscriptVersion;
    const prevShowTrace = currentShowTrace;
    const prevComposerTextVersion = currentComposerTextVersion;
    const nextSessionId = meta.active_session_id || null;
    const nextView = meta.active_view || null;
    const nextVersion = meta.transcript_version || 0;
    const nextShowTrace = Boolean(meta.show_trace);
    const nextComposerTextVersion = meta.composer_text_version || 0;
    const sessionChanged = prevSessionId !== nextSessionId;
    const viewChanged = prevView !== nextView;
    if (sessionChanged || viewChanged || !nextShowTrace) traceReturnAnchor = null;
    if (sessionChanged || viewChanged || prevShowTrace === nextShowTrace || eventType !== "toggle_trace") {
      pendingTraceAnchor = null;
    }
    const composerChanged = nextComposerTextVersion !== prevComposerTextVersion;
    const setupChanged = lastShellMeta?.onboarding_stage !== meta.onboarding_stage ||
      lastShellMeta?.onboarding_visible !== meta.onboarding_visible;
    const wasEmpty = Boolean(lastShellMeta?.is_empty);
    // Setup forms start at the top. Keep their scroll only within the same step.
    const resetEmptyScroll = setupChanged || sessionChanged || viewChanged || !wasEmpty;

    // A successful slash selection replaces the old input. Navigation can
    // happen in this patch or after first-time Chief of Staff initialization.
    const slashApplied = eventType === "slash_select" && composerChanged;
    if (slashApplied && !prevSessionId) chatViewState.delete(null);

    // Save chat view state when switching sessions OR navigating away from transcript (WUI-P1-12)
    if (sessionChanged || (isTranscriptLikeView(prevView) && !isTranscriptLikeView(nextView))) {
      saveCurrentChatViewState(slashApplied);
      if (sessionChanged && prevSessionId) {
        pendingOlderAnchor = null;
        const prevTxSlot = root.querySelector('[data-region="transcript"]');
        const prevSection = prevTxSlot ? prevTxSlot.firstElementChild : null;
        if (prevSection && !prevSection.querySelector(".eps-transcript-loading")) {
          prevSection.querySelector(".is-activity-anchor")?.classList.remove("is-activity-anchor");
          putTranscriptDomCache(prevSessionId, {
            node: prevSection,
            version: prevVersion,
            showTrace: prevShowTrace,
          });
        }
      }
    }

    // Save board draft & scroll before leaving or re-rendering Board
    if (prevView === "board" && prevBoardKey) {
      saveBoardDraftFrom(root, prevBoardKey);
      const prevBoardScroller = root.querySelector('[data-scroll-key="board"]');
      if (prevBoardScroller) {
        const dist =
          prevBoardScroller.scrollHeight -
          prevBoardScroller.scrollTop -
          prevBoardScroller.clientHeight;
        const hasOverflow =
          prevBoardScroller.scrollHeight > prevBoardScroller.clientHeight + 4;
        boardScrollState.set(prevBoardKey, {
          scrollTop: prevBoardScroller.scrollTop,
          stickToBottom: !hasOverflow || dist <= 64,
        });
      }
    }

    const prevArtifactDrawerOpen = currentArtifactDrawerOpen;
    const nextArtifactDrawerOpen = Boolean(meta.artifact_drawer_open);
    const artifactDrawerChanged = prevArtifactDrawerOpen !== nextArtifactDrawerOpen;

    if ((mask & DIRTY_ONBOARDING) && (nextView === "inbox" || meta.is_empty)) {
      mask |= DIRTY_WORKSPACE | DIRTY_TRANSCRIPT;
    }
    // WebSocket frames can coalesce with input before requestAnimationFrame.
    // Reconcile any subregion that could not use its isolated fast path.
    if (mask & (DIRTY_IUI | DIRTY_STREAM_TAIL)) {
      mask |= DIRTY_TRANSCRIPT;
    }
    if (mask & DIRTY_PALETTE_LIST) mask |= DIRTY_MODAL;
    if (mask & DIRTY_SLASH_MENU) mask |= DIRTY_COMPOSER;

    lastShellMeta = meta;
    currentSessionId = nextSessionId;
    currentView = nextView;
    currentTranscriptVersion = nextVersion;
    currentShowTrace = nextShowTrace;
    currentComposerTextVersion = nextComposerTextVersion;
    currentArtifactDrawerOpen = nextArtifactDrawerOpen;

    if (!lastOverlayActive && (mask & (DIRTY_SHELL | DIRTY_MODAL | DIRTY_DIAGNOSTICS))) {
      priorModalFocus = root.contains(document.activeElement) ? document.activeElement : null;
    }

    if (mask & DIRTY_SHELL) {
      applyShellClasses(meta);
    }

    if (mask & DIRTY_SIDEBAR) {
      const sbSlot = root.querySelector('[data-region="sidebar"]');
      if (sbSlot) {
        const nextSbHtml = renderRegionStr(REGION_SIDEBAR);
        if (lastRegionHtml.get(REGION_SIDEBAR) !== nextSbHtml) {
          const prevSbScroll =
            sbSlot.querySelector(".eps-sidebar-scroll")?.scrollTop ?? 0;
          const savedSbFocus = captureFocusDescriptor(sbSlot);
          sbSlot.innerHTML = nextSbHtml;
          lastRegionHtml.set(REGION_SIDEBAR, nextSbHtml);
          const nextSbScroll = sbSlot.querySelector(".eps-sidebar-scroll");
          if (nextSbScroll && prevSbScroll > 0) nextSbScroll.scrollTop = prevSbScroll;
          if (savedSbFocus) restoreFocusDescriptor(sbSlot, savedSbFocus);
        }
        const home = chatViewState.get(null);
        if (home) home.recipient ||= pinnedSessionId();
      }
    }

    const txSlot = root.querySelector('[data-region="transcript"]');
    // Patching a command or receiving a stream update replaces the rows. Keep
    // their sizing within the same view and trace mode, without repeating a jump.
    const keepActivityId = !sessionChanged && !viewChanged && prevShowTrace === nextShowTrace &&
      (mask & (DIRTY_TRANSCRIPT | DIRTY_WORKSPACE))
      ? txSlot?.querySelector(".is-activity-anchor")?.dataset.itemId
      : null;
    const hdrSlot = root.querySelector('[data-region="header"]');
    const artifactDrawerNeedsWorkspacePatch =
      artifactDrawerChanged || (nextArtifactDrawerOpen && Boolean(mask & DIRTY_WORKSPACE));
    const composerSlot = root.querySelector('[data-region="composer"]');
    const stayInTranscript = Boolean(
      txSlot &&
        hdrSlot &&
        (nextView === "transcript" || (nextView === "project_chat" && composerSlot)) &&
        !artifactDrawerNeedsWorkspacePatch
    );

    if (mask & DIRTY_WORKSPACE && !stayInTranscript) {
      const wsSlot = root.querySelector('[data-region="workspace"]');
      if (wsSlot) {
        const nextWsHtml = renderRegionStr(REGION_WORKSPACE);
        if (lastRegionHtml.get(REGION_WORKSPACE) !== nextWsHtml) {
          // Capture all live workspace UI state before patching (WUI-P0-01)
          const savedWsFocus = !viewChanged || document.activeElement?.matches('[role="tab"]')
            ? captureFocusDescriptor(wsSlot) : null;
          const openDisclosures = viewChanged ? [] : Array.from(
            wsSlot.querySelectorAll(WORKSPACE_DISCLOSURE + "[open]"), disclosureSelector
          );
          const prevTaVal = preserveDrafts
            ? wsSlot.querySelector('textarea[name="prompt"]')?.value ?? null
            : null;
          const prevPopover = wsSlot.querySelector("details.eps-model-popover");
          const wasPopoverOpen = Boolean(
            (prevPopover && prevPopover.open) || modelPopoverOpen
          );
          const prevBashScrolls = captureBashOutputScrolls(wsSlot);

          // Agents filter input snapshot
          const prevAgentsFilterEl = wsSlot.querySelector(
            'input[data-action="agents-filter"]'
          );
          const savedAgentsFilter =
            prevAgentsFilterEl && preserveDrafts !== false
              ? prevAgentsFilterEl.value
              : null;

          // Inbox reply & deny-reason inputs keyed by card/item ID
          const savedInboxInputs = new Map();
          if (preserveDrafts !== false) {
            wsSlot
              .querySelectorAll(
                'form[data-action="respond-card-form"] input[name="card_reply"], input[name="deny_reason"]'
              )
              .forEach((inp) => {
                const form = inp.closest("form[data-card-id]");
                const card = inp.closest("[data-card-id], [data-item-id]");
                const id =
                  (form && form.dataset.cardId) ||
                  (card && (card.dataset.cardId || card.dataset.itemId));
                if (id && inp.value) {
                  savedInboxInputs.set(`${inp.name}:${id}`, inp.value);
                }
              });
          }

          // Previous scroll positions
          const prevTxScroller = wsSlot.querySelector('[data-scroll-key="transcript"]');
          const prevTxScrollTop = prevTxScroller ? prevTxScroller.scrollTop : 0;
          const prevBoardScroller = wsSlot.querySelector('[data-scroll-key="board"]');
          const prevBoardScrollTop = prevBoardScroller ? prevBoardScroller.scrollTop : 0;
          const prevBoardDist = prevBoardScroller
            ? prevBoardScroller.scrollHeight -
              prevBoardScroller.scrollTop -
              prevBoardScroller.clientHeight
            : 0;
          const prevBoardHasOverflow = prevBoardScroller
            ? prevBoardScroller.scrollHeight > prevBoardScroller.clientHeight + 4
            : false;
          const prevBoardWasNearBottom = prevBoardScroller
            ? !prevBoardHasOverflow || prevBoardDist <= 64
            : true;

          const prevGenericScroll = wsSlot.querySelector(".eps-center-scroll");
          const prevGenericScrollTop = prevGenericScroll
            ? prevGenericScroll.scrollTop
            : 0;

          closeMentionMenu();
          wsSlot.innerHTML = nextWsHtml;
          lastRegionHtml.set(REGION_WORKSPACE, nextWsHtml);
          invalidateWorkspaceInnerCache();
          for (const selector of openDisclosures) {
            wsSlot.querySelector(selector)?.setAttribute("open", "");
          }

          const nextPopover = wsSlot.querySelector("details.eps-model-popover");
          if (nextPopover && wasPopoverOpen) {
            nextPopover.open = true;
            modelPopoverOpen = true;
          }

          // Restore Transcript if now in transcript view
          const nextTxScroller = wsSlot.querySelector('[data-scroll-key="transcript"]');
          if (nextTxScroller) {
            if (keepActivityId) markTraceResponse(nextTxScroller, keepActivityId);
            bindTranscriptScroller(nextTxScroller);
            restoreBashOutputScrolls(wsSlot, prevBashScrolls);
            if (meta.is_empty) {
              nextTxScroller.scrollTop = resetEmptyScroll ? 0 : prevTxScrollTop;
            } else if (pendingTraceAnchor) {
              applyTraceViewportAnchor(nextTxScroller, pendingTraceAnchor);
              pendingTraceAnchor = null;
            } else if (sessionChanged || viewChanged) {
              restoreChatScroll(nextTxScroller, nextSessionId);
            } else if (stickToBottom) {
              nextTxScroller.scrollTop = nextTxScroller.scrollHeight;
            } else if (prevTxScrollTop > 0) {
              nextTxScroller.scrollTop = prevTxScrollTop;
            }
            updateJumpLatestButton(nextTxScroller);
          }

          if (prevTaVal !== null && !sessionChanged && !viewChanged && !composerChanged) {
            const nextTa = wsSlot.querySelector('textarea[name="prompt"]');
            if (nextTa && nextTa.value !== prevTaVal) {
              nextTa.value = prevTaVal;
              autoResizeTextarea(nextTa);
            }
          }

          // Restore Board scroll & per-swarm drafts (WUI-P0-04 / WUI-P1-10)
          const nextBoardScroller = wsSlot.querySelector('[data-scroll-key="board"]');
          if (nextBoardScroller) {
            const nextBoardKey = resolveCurrentBoardKey(meta, wsSlot);
            const boardSwarmChanged =
              prevView !== "board" || prevBoardKey !== nextBoardKey;
            currentBoardKey = nextBoardKey;
            bindBoardScroller(nextBoardScroller);
            restoreBoardDraftInto(wsSlot, nextBoardKey, preserveDrafts);

            if (pendingBoardLoadMoreAnchor) {
              const delta =
                nextBoardScroller.scrollHeight -
                pendingBoardLoadMoreAnchor.scrollHeight;
              nextBoardScroller.scrollTop =
                pendingBoardLoadMoreAnchor.scrollTop + Math.max(0, delta);
              boardStickToBottom = false;
              pendingBoardLoadMoreAnchor = null;
            } else if (boardSwarmChanged) {
              const savedScroll = boardScrollState.get(nextBoardKey);
              if (
                (prevView === "agents" || prevView === "transcript") &&
                savedScroll &&
                savedScroll.stickToBottom === false &&
                typeof savedScroll.scrollTop === "number"
              ) {
                boardStickToBottom = false;
                nextBoardScroller.scrollTop = savedScroll.scrollTop;
              } else {
                // Every Swarm Board opens pinned at the bottom (latest post)!
                boardStickToBottom = true;
                nextBoardScroller.scrollTop = nextBoardScroller.scrollHeight;
              }
            } else if (prevBoardWasNearBottom) {
              boardStickToBottom = true;
              nextBoardScroller.scrollTop = nextBoardScroller.scrollHeight;
            } else {
              boardStickToBottom = false;
              nextBoardScroller.scrollTop = prevBoardScrollTop;
            }
            updateJumpLatestButton(nextBoardScroller);
          } else {
            currentBoardKey = null;
            pendingBoardLoadMoreAnchor = null;
          }

          // Restore Agents filter input (WUI-P0-01)
          if (savedAgentsFilter !== null) {
            const nextAgentsFilter = wsSlot.querySelector(
              'input[data-action="agents-filter"]'
            );
            if (nextAgentsFilter && nextAgentsFilter.value !== savedAgentsFilter) {
              nextAgentsFilter.value = savedAgentsFilter;
            }
          }

          // Restore Inbox reply & deny-reason inputs (WUI-P0-01)
          if (savedInboxInputs.size > 0) {
            wsSlot
              .querySelectorAll(
                'form[data-action="respond-card-form"] input[name="card_reply"], input[name="deny_reason"]'
              )
              .forEach((inp) => {
                const form = inp.closest("form[data-card-id]");
                const card = inp.closest("[data-card-id], [data-item-id]");
                const id =
                  (form && form.dataset.cardId) ||
                  (card && (card.dataset.cardId || card.dataset.itemId));
                if (id) {
                  const val = savedInboxInputs.get(`${inp.name}:${id}`);
                  if (typeof val === "string" && inp.value !== val) {
                    inp.value = val;
                  }
                }
              });
          }

          // Restore scrollTop on Agents/Inbox non-board center scroll
          if (!nextBoardScroller && !nextTxScroller && !viewChanged && prevGenericScrollTop > 0) {
            const nextGenericScroll = wsSlot.querySelector(".eps-center-scroll");
            if (nextGenericScroll) nextGenericScroll.scrollTop = prevGenericScrollTop;
          }

          if (savedWsFocus) {
            restoreFocusDescriptor(wsSlot, savedWsFocus);
          }
          if (wsAuthBlocked && wsAuthErrorReason) {
            renderAuthBanner(wsAuthErrorReason);
          }
        }
      }
    } else {
      if (nextView !== "board") currentBoardKey = null;
      const cachedDom =
        sessionChanged && nextSessionId
          ? transcriptDomCache.get(nextSessionId)
          : null;
      const domHit =
        cachedDom &&
        cachedDom.version === nextVersion &&
        cachedDom.showTrace === nextShowTrace
          ? cachedDom
          : null;

      if ((mask & (DIRTY_HEADER | DIRTY_WORKSPACE)) && hdrSlot) {
        const nextHdrHtml = renderRegionStr(REGION_HEADER);
        if (lastRegionHtml.get(REGION_HEADER) !== nextHdrHtml) {
          const savedHdrFocus = captureFocusDescriptor(hdrSlot);
          patchTranscriptSibling(hdrSlot, () => { hdrSlot.innerHTML = nextHdrHtml; });
          lastRegionHtml.set(REGION_HEADER, nextHdrHtml);
          if (savedHdrFocus) restoreFocusDescriptor(hdrSlot, savedHdrFocus);
        }
      }

      if ((mask & (DIRTY_TRANSCRIPT | DIRTY_WORKSPACE)) && txSlot) {
        const scroller = root.querySelector('[data-scroll-key="transcript"]');
        const prevScrollTop = scroller ? scroller.scrollTop : 0;
        const prevDistFromBottom = scroller
          ? scroller.scrollHeight - scroller.scrollTop - scroller.clientHeight
          : 0;
        const hasOverflow = scroller
          ? scroller.scrollHeight > scroller.clientHeight + 4
          : false;
        // Strict actual-position check prevents WS updates from yanking scrolled-up users (WUI-P1-12)
        const wasNearBottom = scroller
          ? !hasOverflow || prevDistFromBottom <= 64
          : stickToBottom;
        if (!wasNearBottom) stickToBottom = false;

        let didMutateTranscript = false;
        if (domHit && domHit.node) {
          // O(1) pointer swap of live detached DOM subtree — zero HTML parsing!
          txSlot.replaceChildren(domHit.node);
          lastRegionHtml.delete(REGION_TRANSCRIPT);
          lastRegionHtml.delete(REGION_STREAM_TAIL);
          didMutateTranscript = true;
        } else {
          const nextTxHtml = renderRegionStr(REGION_TRANSCRIPT);
          if (lastRegionHtml.get(REGION_TRANSCRIPT) !== nextTxHtml || sessionChanged) {
            const savedBashScrolls = !sessionChanged
              ? captureBashOutputScrolls(txSlot)
              : null;
            const savedTxFocus = !sessionChanged
              ? captureFocusDescriptor(txSlot)
              : null;
            txSlot.innerHTML = nextTxHtml;
            if (keepActivityId) markTraceResponse(txSlot, keepActivityId);
            lastRegionHtml.set(REGION_TRANSCRIPT, nextTxHtml);
            lastRegionHtml.delete(REGION_STREAM_TAIL);
            if (savedBashScrolls) restoreBashOutputScrolls(txSlot, savedBashScrolls);
            if (savedTxFocus) restoreFocusDescriptor(txSlot, savedTxFocus);
            didMutateTranscript = true;
          }
        }

        if (scroller && (didMutateTranscript || sessionChanged || pendingTraceAnchor || pendingOlderAnchor)) {
          scroller.classList.toggle("is-empty", Boolean(meta.is_empty));
          bindTranscriptScroller(scroller);
          if (meta.is_empty) {
            scroller.scrollTop = resetEmptyScroll ? 0 : prevScrollTop;
          } else if (pendingTraceAnchor) {
            applyTraceViewportAnchor(scroller, pendingTraceAnchor);
            pendingTraceAnchor = null;
          } else if (sessionChanged) {
            restoreChatScroll(scroller, nextSessionId);
          } else if (pendingOlderAnchor) {
            const delta = scroller.scrollHeight - pendingOlderAnchor.scrollHeight;
            scroller.scrollTop = pendingOlderAnchor.scrollTop + Math.max(0, delta);
            pendingOlderAnchor = null;
          } else if (wasNearBottom || wasEmpty) {
            stickToBottom = true;
            scroller.scrollTop = scroller.scrollHeight;
          } else {
            scroller.scrollTop = prevScrollTop;
          }
          updateJumpLatestButton(scroller);
        }
      }

      if (mask & (DIRTY_COMPOSER | DIRTY_WORKSPACE)) {
        patchComposerRegion(sessionChanged || composerChanged);
        updateJumpLatestButton();
      }
    }

    if (sessionChanged) {
      appliedFocusKey = "";
    }

    if (isTranscriptLikeView(nextView)) {
      applyPendingFocusEntry(nextSessionId);
    }

    // A delayed Card handoff can finish in the same frame as a different
    // navigation. Only the confirmed Chief of Staff (Global or Project CoS) can receive that prefill.
    if (isTranscriptLikeView(nextView) && (sessionChanged || viewChanged)) {
      const ta = root.querySelector('textarea[name="prompt"]');
      if (ta) {
        const home = chatViewState.get(null);
        // aria-current also requires a local view, unlike an ID match alone.
        const localPinned = meta.is_cos && nextSessionId === root.querySelector(
          '[data-region="sidebar"] [data-action="open-user-agent"][aria-current="true"]'
        )?.dataset.sessionId;
        const localProjectCos =
          nextView === "project_chat" &&
          Boolean(nextSessionId) &&
          Boolean(
            root.querySelector(
              '[data-region="sidebar"] [data-action="open-project"][aria-current="true"]'
            )
          );
        const canRestore = nextSessionId ? !meta.is_cos || localPinned : isHomeRecipient(ta);
        const saved = canRestore ? chatViewState.get(nextSessionId) : null;
        let draft = saved?.draft ?? "";
        if (localPinned && home?.recipient === nextSessionId) {
          draft = mergePinnedDrafts(draft, home.draft);
          chatViewState.set(nextSessionId, { ...saved, draft });
          chatViewState.delete(null);
        }
        if (composerChanged && (localPinned || localProjectCos) && ta.value) {
          // A leading slash would make the brief command arguments on Enter.
          const brief = ta.value;
          if (draft.trimStart().startsWith("/")) {
            ta.value = brief + "\n\n" + draft;
          } else if (draft) {
            ta.value = draft.endsWith(brief) || draft.startsWith(brief + "\n\n")
              ? draft : draft + "\n\n" + brief;
          }
          ta.focus({ preventScroll: true });
          ta.setSelectionRange(ta.value.length, ta.value.length);
        } else {
          ta.value = draft;
        }
        autoResizeTextarea(ta);
        // Drafts are per chat, but slash selection uses the model's single
        // composer. Reconcile it before Enter can act on the previous chat.
        dispatchUiEvent({ type: "update_composer", text: ta.value }, true);
      }
    }

    if (mask & DIRTY_DIAGNOSTICS) {
      patchDiagnosticsRegion();
    }

    if (mask & DIRTY_MODAL) {
      patchModalRegion(preserveDrafts);
    }

    syncInertAndOverlayFocus();
    if (nextSessionId || nextView !== "transcript") cancelPendingPinnedLink();
    syncHistoryHash(meta);
    syncPairingV3Polling(meta);

    if (focusComposerAfterSwitch && !lastOverlayActive) {
      focusComposerAfterSwitch = false;
      const target = root.querySelector('textarea[name="prompt"]:not([disabled])') ||
        root.querySelector("#eps-main-content");
      target?.focus({ preventScroll: true });
    }

    if (initialBootHash === "#cos" && (mask & DIRTY_SIDEBAR)) {
      maybeApplyInitialBootHash();
    }
  }

  function scheduleRender() {
    if (rafPending) return;
    rafPending = true;
    window.requestAnimationFrame(() => applyDirtyRegions(true));
  }

  function flushOutgoing() {
    if (!wasm) return;
    const e2eeActive = Boolean(e2eeCarrier && e2eeCarrier.isActive());
    if (e2eeActive && !e2eeCarrier.hasReadyPeer()) return;
    const legacyOpen = Boolean(ws && ws.readyState === WebSocket.OPEN);
    if (!e2eeActive && !legacyOpen) return;
    if (typeof wasm.has_outgoing === "function" && wasm.has_outgoing() === 0) return;
    const len = wasm.take_outgoing_json();
    const ptr = wasm.last_outgoing_ptr();
    const raw = readBuffer(ptr, len);
    if (typeof wasm.clear_last_outgoing === "function") {
      wasm.clear_last_outgoing();
    }
    const requests = JSON.parse(raw);
    for (const req of requests) {
      const targetPeer = req && typeof req.target_peer === "string" ? req.target_peer : null;
      if (e2eeActive) {
        const inner = Object.assign({}, req);
        delete inner.target_peer;
        if (isBrowserApprovalCardRespond(inner)) {
          maybeAttachWebAuthnAndSendApproval(targetPeer, inner);
        } else {
          e2eeCarrier.sendRpc(targetPeer, inner);
        }
      } else if (legacyOpen) {
        const inner = targetPeer ? Object.assign({}, req) : req;
        if (targetPeer) delete inner.target_peer;
        ws.send(JSON.stringify(inner));
      }
    }
  }

  function patchIuiBlocksInPlace() {
    if (!wasm) return false;
    let blocksMap = null;
    try {
      blocksMap = JSON.parse(renderRegionStr(REGION_IUI));
    } catch (_) {
      return false;
    }
    if (!blocksMap || typeof blocksMap !== "object") return false;
    const entries = Object.entries(blocksMap);
    if (entries.length === 0) return false;

    const activeEl = document.activeElement;
    let savedIuiFocus = null;
    if (
      activeEl &&
      activeEl.dataset &&
      activeEl.dataset.iuiBlock &&
      activeEl.dataset.iuiNode
    ) {
      savedIuiFocus = {
        block: activeEl.dataset.iuiBlock,
        node: activeEl.dataset.iuiNode,
        selStart:
          typeof activeEl.selectionStart === "number" ? activeEl.selectionStart : null,
        selEnd:
          typeof activeEl.selectionEnd === "number" ? activeEl.selectionEnd : null,
      };
    }

    let patchedAny = false;
    for (const [blockId, nextHtml] of entries) {
      const target = root.querySelector(
        `[data-iui-block-root="${CSS.escape(blockId)}"]`
      );
      if (!target) return false;
      if (target.outerHTML !== nextHtml) {
        const tpl = document.createElement("template");
        tpl.innerHTML = nextHtml;
        const nextNode = tpl.content.firstElementChild;
        if (nextNode) {
          target.replaceWith(nextNode);
          patchedAny = true;
        }
      }
    }

    if (patchedAny) {
      lastRegionHtml.delete(REGION_TRANSCRIPT);
      lastRegionHtml.delete(REGION_STREAM_TAIL);
      if (currentSessionId) transcriptDomCache.delete(currentSessionId);
    }

    if (savedIuiFocus) {
      const nextCtrl = root.querySelector(
        `[data-iui-block="${CSS.escape(savedIuiFocus.block)}"][data-iui-node="${CSS.escape(savedIuiFocus.node)}"]`
      );
      if (nextCtrl && typeof nextCtrl.focus === "function") {
        nextCtrl.focus({ preventScroll: true });
        if (
          savedIuiFocus.selStart !== null &&
          typeof nextCtrl.setSelectionRange === "function"
        ) {
          try {
            nextCtrl.setSelectionRange(savedIuiFocus.selStart, savedIuiFocus.selEnd);
          } catch (_) {
            // Range/checkbox inputs do not support setSelectionRange.
          }
        }
      }
    }
    return true;
  }

  function syncPairingV3Polling(meta) {
    const sid = meta && meta.pairing_v3_session_id ? String(meta.pairing_v3_session_id) : null;
    const st = meta && meta.pairing_v3_state ? String(meta.pairing_v3_state) : "";
    const isTerminal =
      st === "completed" || st === "expired" || st === "cancelled" || st === "rejected";
    if (!sid || isTerminal || !isWsConnected()) {
      if (pairingV3PollTimerId !== null) {
        window.clearInterval(pairingV3PollTimerId);
        pairingV3PollTimerId = null;
      }
      activePairingV3SessionId = null;
      return;
    }
    if (activePairingV3SessionId === sid && pairingV3PollTimerId !== null) {
      return;
    }
    if (pairingV3PollTimerId !== null) {
      window.clearInterval(pairingV3PollTimerId);
    }
    activePairingV3SessionId = sid;
    pairingV3PollTimerId = window.setInterval(() => {
      if (!activePairingV3SessionId || !isWsConnected()) {
        window.clearInterval(pairingV3PollTimerId);
        pairingV3PollTimerId = null;
        activePairingV3SessionId = null;
        return;
      }
      dispatchUiIntent(
        {
          intent: "poll_mobile_pairing_v3",
          session_id: activePairingV3SessionId,
        },
        true
      );
    }, 2500);
  }

  const MAX_SEEN_NOTIFICATIONS = 512;
  const seenNotificationIds = new Set();
  const seenNotificationOrder = [];

  function rememberNotificationId(id) {
    if (!id || seenNotificationIds.has(id)) return false;
    if (seenNotificationIds.size >= MAX_SEEN_NOTIFICATIONS) {
      const evictCount = Math.floor(MAX_SEEN_NOTIFICATIONS / 2);
      const removed = seenNotificationOrder.splice(0, evictCount);
      for (const oldId of removed) {
        seenNotificationIds.delete(oldId);
      }
    }
    seenNotificationIds.add(id);
    seenNotificationOrder.push(id);
    return true;
  }

  function ensureNotificationToastStack() {
    let stack = document.getElementById("eps-notify-toast-stack");
    if (!stack) {
      stack = document.createElement("div");
      stack.id = "eps-notify-toast-stack";
      stack.className = "eps-notify-toast-stack";
      stack.setAttribute("aria-live", "polite");
      document.body.appendChild(stack);
    }
    return stack;
  }

  function showInAppNotificationToast(id, title, body, urgent) {
    if (typeof document === "undefined" || !document.body) return;
    const stack = ensureNotificationToastStack();
    const toast = document.createElement("div");
    toast.className = urgent
      ? "eps-notify-toast is-urgent"
      : "eps-notify-toast";
    toast.setAttribute("role", urgent ? "alert" : "status");
    toast.dataset.notifyId = id;

    const content = document.createElement("div");
    content.className = "eps-notify-toast-content";

    const titleEl = document.createElement("div");
    titleEl.className = "eps-notify-toast-title";
    titleEl.textContent = title;
    content.appendChild(titleEl);

    if (body) {
      const bodyEl = document.createElement("div");
      bodyEl.className = "eps-notify-toast-body";
      bodyEl.textContent = body;
      content.appendChild(bodyEl);
    }

    const closeBtn = document.createElement("button");
    closeBtn.type = "button";
    closeBtn.className = "eps-notify-toast-close";
    closeBtn.setAttribute("aria-label", "Dismiss notification");
    closeBtn.textContent = "×";

    let timerId = null;
    const dismiss = () => {
      if (timerId !== null) {
        window.clearTimeout(timerId);
        timerId = null;
      }
      if (toast.parentNode) {
        toast.parentNode.removeChild(toast);
      }
    };
    closeBtn.addEventListener("click", dismiss);

    toast.appendChild(content);
    toast.appendChild(closeBtn);
    stack.appendChild(toast);

    while (stack.children.length > 4) {
      stack.removeChild(stack.firstChild);
    }
    timerId = window.setTimeout(dismiss, urgent ? 9000 : 6000);
    return toast;
  }

  function handleNotifyUserEffect(eff) {
    const id = typeof eff.id === "string" ? eff.id.trim() : "";
    const title = typeof eff.title === "string" ? eff.title.trim() : "";
    const body = typeof eff.body === "string" ? eff.body.trim() : "";
    const urgent = Boolean(eff.urgent);
    if (!id || !title) return;
    if (!rememberNotificationId(id)) return;

    showInAppNotificationToast(id, title, body, urgent);

    // Local browser notification ONLY when already granted (zero Web Push, zero external services).
    if (
      typeof Notification !== "undefined" &&
      Notification.permission === "granted"
    ) {
      try {
        new Notification(title, {
          body: body,
          tag: id,
        });
      } catch (_) {}
    }
  }

  function flushHostEffects() {
    if (!wasm || typeof wasm.take_host_effects_json !== "function") return;
    const len = wasm.take_host_effects_json();
    if (len <= 2) return;
    const ptr = wasm.last_host_effects_ptr();
    let effects = [];
    try {
      effects = JSON.parse(readBuffer(ptr, len));
    } catch (_) {
      return;
    }
    for (const eff of effects) {
      if (!eff || typeof eff.effect !== "string") continue;
      if (eff.effect === "copy_to_clipboard" && typeof eff.text === "string") {
        writeClipboardText(eff.text).catch(() => {});
      } else if (eff.effect === "notify_user") {
        handleNotifyUserEffect(eff);
      } else if (eff.effect === "sign_approval_decision") {
        // Only refresh our own alert. Incoming notifications can use any ID.
        ensureNotificationToastStack()
          .querySelector("[data-decision-unavailable]")
          ?.remove();
        const toast = showInAppNotificationToast(
          "approval-decision-unavailable",
          "Decision not sent",
          "This browser can’t sign approval decisions.",
          true
        );
        toast?.setAttribute("data-decision-unavailable", "");
      }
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
    flushHostEffects();
    applyDirtyRegions(preserveDrafts, evt.type);
  }

  function dispatchUiIntent(intentPayload, preserveDrafts = false, isSecret = false) {
    if (!wasm || typeof wasm.handle_ui_intent !== "function") return;
    const serialized = JSON.stringify(intentPayload);
    const rc = isSecret
      ? callWithSecretString(wasm.handle_ui_intent, serialized)
      : callWithString(wasm.handle_ui_intent, serialized);
    if (rc < 0) {
      console.error("epsilon WASM handle_ui_intent failed", rc);
    }
    flushOutgoing();
    flushHostEffects();
    applyDirtyRegions(preserveDrafts);
  }

  function parseIuiArg(raw) {
    if (typeof raw !== "string") return null;
    const trimmed = raw.trim();
    if (trimmed === "") return "";
    if (trimmed === "true") return true;
    if (trimmed === "false") return false;
    if (trimmed === "null") return null;
    if (/^-?\d+(\.\d+)?$/.test(trimmed)) {
      const n = Number(trimmed);
      if (Number.isFinite(n)) return n;
    }
    return raw;
  }

  function dispatchIuiControlInteraction(el, value) {
    if (!el || !el.dataset) return;
    const blockId = el.dataset.iuiBlock || "";
    if (!blockId) return;
    const handler = el.dataset.iuiHandler || "";
    const stateKey = el.dataset.iuiStateKey || "";
    if (handler) {
      dispatchUiIntent(
        {
          intent: "iui_dispatch_event",
          block_id: blockId,
          handler_name: handler,
          arg: value,
        },
        true
      );
    } else if (stateKey) {
      dispatchUiIntent(
        {
          intent: "iui_set_state",
          block_id: blockId,
          key: stateKey,
          value,
        },
        true
      );
    }
  }

  function autoCloseCompactSidebar() {
    if (isCompactViewport() && lastShellMeta && lastShellMeta.sidebar_open) {
      dispatchUiEvent({ type: "set_sidebar_open", open: false }, true);
    }
  }

  function dispatchSilentPrefetch(sessionId) {
    if (!wasm || !sessionId || sessionId === currentSessionId) return;
    callWithString(
      wasm.handle_ui_event,
      JSON.stringify({
        type: "prefetch_session",
        session_id: sessionId,
        host_peer: null,
      })
    );
    flushOutgoing();
  }

  function openSession(sessionId) {
    saveCurrentChatViewState();
    optimisticHighlightSidebarSession(sessionId);
    dispatchUiEvent({ type: "open_session", session_id: sessionId });
  }

  function optimisticHighlightSidebarSession(sessionId) {
    const sb = root.querySelector('[data-region="sidebar"]');
    if (!sb) return;
    sb.querySelectorAll(sessionRow + ".is-active").forEach((el) => {
      el.classList.remove("is-active");
    });
    const target = sb.querySelector(
      `${sessionRow}[data-session-id="${CSS.escape(sessionId)}"]`
    );
    if (target) target.classList.add("is-active");
  }

  // ---------------------------------------------------------------------------
  // Clean Copy + Double-Click Fix + Non-Secure Fallback (WUI-P0-12)
  // ---------------------------------------------------------------------------

  const BLOCK_TAGS = new Set([
    "P",
    "DIV",
    "SECTION",
    "ARTICLE",
    "H1",
    "H2",
    "H3",
    "H4",
    "H5",
    "H6",
    "UL",
    "OL",
    "BLOCKQUOTE",
    "TABLE",
    "HR",
    "PRE",
  ]);

  function serializeCleanNode(node, inPre) {
    if (!node) return "";
    if (node.nodeType === Node.TEXT_NODE) {
      return node.nodeValue || "";
    }
    if (node.nodeType !== Node.ELEMENT_NODE) return "";
    const tag = node.tagName;
    if (tag === "BR") return "\n";
    if (tag === "HR") return "\n---\n";
    if (tag === "PRE") {
      const code = node.querySelector("code");
      const raw = (code ? code.textContent : node.textContent) || "";
      return `\n\n${raw.replace(/^\n+|\n+$/g, "")}\n\n`;
    }
    if (tag === "TR") {
      const cells = Array.from(node.children).map((c) =>
        serializeCleanNode(c, false).replace(/\s+/g, " ").trim()
      );
      return `${cells.join("\t")}\n`;
    }
    if (tag === "LI") {
      const inner = Array.from(node.childNodes)
        .map((c) => serializeCleanNode(c, false))
        .join("")
        .trim();
      return `- ${inner}\n`;
    }

    let out = "";
    for (const child of node.childNodes) {
      out += serializeCleanNode(child, inPre);
    }

    if (BLOCK_TAGS.has(tag)) {
      return `\n\n${out.trim()}\n\n`;
    }
    return out;
  }

  function extractCleanProseText(containerEl) {
    if (!containerEl) return "";
    const clone = containerEl.cloneNode(true);
    clone
      .querySelectorAll(
        ".eps-codeblock-head, .eps-msg-actions, .eps-assistant-actions, .eps-copy-btn, .eps-msg-copy-btn, button"
      )
      .forEach((el) => el.remove());
    const raw = serializeCleanNode(clone, false);
    return raw.replace(/\n{3,}/g, "\n\n").trim();
  }

  function fallbackExecCommandCopy(text) {
    return new Promise((resolve, reject) => {
      const focused = document.activeElement;
      const ta = document.createElement("textarea");
      ta.value = text;
      ta.setAttribute("readonly", "");
      ta.style.position = "fixed";
      ta.style.top = "-9999px";
      ta.style.left = "-9999px";
      ta.style.opacity = "0";
      document.body.appendChild(ta);
      ta.focus();
      ta.select();
      try {
        const ok = document.execCommand("copy");
        if (ok) resolve();
        else reject(new Error("execCommand copy failed"));
      } catch (err) {
        reject(err);
      } finally {
        ta.remove();
        if (focused?.isConnected) focused.focus({ preventScroll: true });
      }
    });
  }

  function writeClipboardText(text) {
    if (
      navigator.clipboard &&
      typeof navigator.clipboard.writeText === "function" &&
      window.isSecureContext
    ) {
      return navigator.clipboard
        .writeText(text)
        .catch(() => fallbackExecCommandCopy(text));
    }
    return fallbackExecCommandCopy(text);
  }

  function copyTextForButton(btn) {
    let text = "";
    const target = btn.dataset.copyTarget || "";

    if (typeof btn.dataset.copyText === "string" && btn.dataset.copyText.length > 0) {
      text = btn.dataset.copyText;
    } else if (target === "code") {
      const code = btn
        .closest(".eps-codeblock")
        ?.querySelector("pre code, code.eps-code");
      if (code) text = code.textContent || "";
    } else if (target === "bash") {
      const card = btn.closest(".eps-bash");
      const cmdFull = card?.querySelector(".eps-bash-cmd-full");
      const out = card?.querySelector(".eps-bash-out");
      const cmd = card?.querySelector(".eps-bash-cmd");
      if (btn.dataset.copyScope === "cmd") {
        text = cmdFull
          ? cmdFull.textContent || ""
          : cmd
            ? (cmd.textContent || "").replace(/^\$\s*/, "")
            : "";
      } else {
        text = out
          ? out.textContent || ""
          : cmdFull
            ? cmdFull.textContent || ""
            : cmd
              ? (cmd.textContent || "").replace(/^\$\s*/, "")
              : "";
      }
    } else if (target === "assistant") {
      const prose = btn.closest(".eps-assistant")?.querySelector(".eps-prose");
      if (prose) text = extractCleanProseText(prose);
    } else if (target === "user") {
      const body = btn
        .closest(".eps-user")
        ?.querySelector(".eps-user-body, .eps-item-body");
      if (body) text = extractCleanProseText(body);
    } else if (target === "board") {
      const body = btn.closest(".eps-board-msg")?.querySelector(".eps-board-body");
      if (body) text = extractCleanProseText(body);
    } else if (target === "diagnostics") {
      const src = root.querySelector(".eps-diag-snapshot-source");
      if (src) text = src.textContent || "";
    }

    copyWithFeedback(btn, text);
  }

  function copyWithFeedback(btn, text) {
    const labelEl = btn.querySelector("span") || btn;
    btn.dataset.copyLabel ||= labelEl.textContent;
    const showResult = (copied) => {
      if (!btn.isConnected) return;
      const prevTimer = copyResetTimers.get(btn);
      if (prevTimer) window.clearTimeout(prevTimer);
      labelEl.textContent = copied ? "Copied" : "Copy failed";
      btn.classList.toggle("is-copied", copied);
      const tid = window.setTimeout(() => {
        copyResetTimers.delete(btn);
        if (!btn.isConnected) return;
        labelEl.textContent = btn.dataset.copyLabel;
        btn.classList.remove("is-copied");
      }, 1200);
      copyResetTimers.set(btn, tid);
    };

    if (!text) return showResult(false);
    writeClipboardText(text).then(() => showResult(true), () => showResult(false));
  }

  // ---------------------------------------------------------------------------
  // WebSocket Connection, Cookie Auth & Close-Code Handling (WUI-P0-05, WUI-P1-20)
  // ---------------------------------------------------------------------------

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
    flushHostEffects();
    scheduleRender();
  }

  function scheduleReconnect(immediate) {
    if (hostedE2eeMode || (e2eeCarrier && e2eeCarrier.isActive())) return;
    if (wsAuthBlocked) return;
    if (reconnectTimerId !== null) {
      if (!immediate) return;
      window.clearTimeout(reconnectTimerId);
      reconnectTimerId = null;
    }
    if (
      ws &&
      (ws.readyState === WebSocket.OPEN || ws.readyState === WebSocket.CONNECTING)
    ) {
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
    if (hostedE2eeMode || (e2eeCarrier && e2eeCarrier.isActive())) return;
    if (wsAuthBlocked) return;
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
    // On F5 reload (token === ""), connect cleanly to /ws so browser attaches HttpOnly epsilon_session cookie (WUI-P0-05)
    const wsPath = token ? `/ws?token=${encodeURIComponent(token)}` : "/ws";
    const url = `${proto}//${window.location.host}${wsPath}`;
    const sock = new WebSocket(url);
    const ac = new AbortController();
    ws = sock;
    wsAbort = ac;

    sock.addEventListener(
      "open",
      () => {
        reconnectAttempt = 0;
        wsAuthBlocked = false;
        wsAuthErrorReason = "";
        clearTransientBanner("eps-js-auth-banner");
        clearTransientBanner("eps-js-offline-banner");
        if (!wasm) {
          earlyWsOpen = true;
          return;
        }
        dispatchUiEvent(
          { type: "connection_changed", status: { state: "connected" } },
          true
        );
        maybeApplyInitialBootHash();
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
      (ev) => {
        if (ws !== sock) return;
        cancelPendingPinnedLink();
        if (AUTH_WS_CLOSE_CODES.has(ev.code)) {
          wsAuthBlocked = true;
          wsAuthErrorReason =
            ev.reason ||
            `Authentication rejected or expired (close ${ev.code}). Re-open epsilon from your terminal URL to re-authenticate.`;
          if (wasm) {
            dispatchUiEvent(
              {
                type: "connection_changed",
                status: { state: "disconnected", reason: wsAuthErrorReason },
              },
              true
            );
          }
          renderAuthBanner(wsAuthErrorReason);
          return;
        }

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
  window.addEventListener("resize", () => {
    if (compactViewport === isCompactViewport()) return;
    compactViewport = isCompactViewport();
    if (wasm && lastShellMeta && lastShellMeta.sidebar_open !== preferredSidebarOpen()) {
      dispatchUiEvent({ type: "set_sidebar_open", open: preferredSidebarOpen() }, true);
      return;
    }
    syncInertAndOverlayFocus();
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

  // Skip-to-content link smooth focus fallback (WUI-P1-19)
  const skipLink = document.querySelector(".eps-skip-link");
  if (skipLink) {
    skipLink.addEventListener("click", (ev) => {
      const target =
        document.getElementById("eps-main-content") ||
        root.querySelector('[data-region="workspace"] main') ||
        root.querySelector('[data-region="workspace"] [data-scroll-key]') ||
        root.querySelector('[data-region="workspace"]');
      if (target) {
        ev.preventDefault();
        if (!target.hasAttribute("tabindex")) target.setAttribute("tabindex", "-1");
        target.focus();
      }
    });
  }

  // Close Model Popover on outside click (WUI-P1-13) & track toggle state (WUI-P0-01)
  root.addEventListener(
    "toggle",
    (ev) => {
      const details = ev.target;
      if (!details || !details.matches || !details.matches("details.eps-model-popover")) {
        return;
      }
      modelPopoverOpen = Boolean(details.open);
      if (wasm) {
        dispatchUiEvent(
          { type: "set_model_popover_open", open: modelPopoverOpen },
          true
        );
      }
    },
    true
  );

  document.addEventListener("click", (ev) => {
    for (const picker of root.querySelectorAll("details[data-picker-key][open]")) {
      if (!picker.contains(ev.target)) picker.open = false;
    }
    const openPopover = root.querySelector("details.eps-model-popover[open]");
    if (openPopover && !openPopover.contains(ev.target)) {
      openPopover.open = false;
      modelPopoverOpen = false;
      if (wasm) {
        dispatchUiEvent({ type: "set_model_popover_open", open: false }, true);
      }
    }
    if (
      mentionMenuState &&
      mentionMenuState.menuEl &&
      !mentionMenuState.menuEl.contains(ev.target) &&
      ev.target !== mentionMenuState.targetEl
    ) {
      closeMentionMenu();
    }
  });

  // Hover-intent & pointerdown prefetch for instant cold switches (NET-3)
  root.addEventListener("pointerover", (ev) => {
    const btn = ev.target.closest(sessionRow);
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
    const btn = ev.target.closest(sessionRow);
    if (!btn) return;
    if (prefetchTimerId !== null) {
      window.clearTimeout(prefetchTimerId);
      prefetchTimerId = null;
    }
    lastPrefetchHoverSid = null;
  });

  root.addEventListener("pointerdown", (ev) => {
    if (ev.button !== 0) return;
    const btn = ev.target.closest(sessionRow);
    if (!btn) return;
    const sid = btn.dataset.sessionId;
    if (sid) dispatchSilentPrefetch(sid);
  });

  // ---------------------------------------------------------------------------
  // Click Delegation
  // ---------------------------------------------------------------------------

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
    cancelPendingPinnedLink();
    const picker = btn.closest("details[data-picker-key][open]");
    if (picker) closePickerAndRestoreFocus(picker);
    if (action === "reload-page") {
      window.location.reload();
      return;
    }
    if (action === "iui-event") {
      const arg =
        typeof btn.dataset.iuiArg === "string" ? parseIuiArg(btn.dataset.iuiArg) : null;
      dispatchIuiControlInteraction(btn, arg);
      return;
    }
    if (action === "iui-sandbox-opt-in") {
      const blockId = btn.dataset.iuiBlock || "";
      if (!blockId) return;
      dispatchUiIntent(
        {
          intent: "iui_set_html_sandbox_opt_in",
          block_id: blockId,
          opted_in: btn.dataset.optedIn === "true",
        },
        true
      );
      return;
    }
    if (action === "onboarding-retry-connect") {
      scheduleReconnect(true);
      return;
    }
    if (action === "onboarding-reload-config") {
      dispatchUiIntent({ intent: "reload_daemon_config" }, true);
      return;
    }
    if (action === "onboarding-start-pair-v3") {
      dispatchUiIntent(
        {
          intent: "start_mobile_pairing_v3",
          label: "WebUI",
          include_qr_svg: true,
          include_qr_utf8: false,
        },
        true
      );
      return;
    }
    if (action === "onboarding-poll-pair-v3") {
      const sid = btn.dataset.sessionId || activePairingV3SessionId || "";
      if (!sid) return;
      dispatchUiIntent(
        {
          intent: "poll_mobile_pairing_v3",
          session_id: sid,
        },
        true
      );
      return;
    }
    if (action === "onboarding-cancel-pair-v3") {
      const sid = btn.dataset.sessionId || activePairingV3SessionId || "";
      dispatchUiIntent(
        {
          intent: "cancel_mobile_pairing_v3",
          session_id: sid,
        },
        true
      );
      return;
    }
    if (action === "onboarding-launch-cos") {
      const prompt = btn.dataset.prompt || null;
      if (lastShellMeta && lastShellMeta.active_modal_kind) {
        dispatchUiEvent({ type: "close_modal" }, true);
      }
      dispatchUiIntent(
        {
          intent: "launch_chief_of_staff",
          initial_prompt: prompt,
        },
        false
      );
      return;
    }
    if (action === "onboarding-dismiss") {
      dispatchUiIntent({ intent: "dismiss_onboarding" }, true);
      return;
    }
    if (action === "onboarding-reopen") {
      dispatchUiIntent({ intent: "reopen_onboarding" }, true);
      dispatchUiEvent({ type: "open_modal", modal: "onboarding" }, true);
      return;
    }
    if (action === "dismiss-js-offline") {
      clearTransientBanner("eps-js-offline-banner");
      return;
    }
    if (action === "select-mention") {
      applyMentionCandidate(btn.dataset.mentionName);
      return;
    }
    if (action === "insert-mention") {
      insertMentionIntoBoardComposer(btn.dataset.mentionName || btn.dataset.member);
      return;
    }
    if (action === "copy-text") {
      copyTextForButton(btn);
      return;
    }
    if (action === "copy-artifact-path") {
      copyWithFeedback(btn, btn.dataset.copyPath);
      return;
    }
    if (action === "open-file-ref") {
      const uri = btn.dataset.uri || "";
      if (!uri) return;
      dispatchUiEvent(
        {
          type: "open_file_ref",
          uri,
          title: btn.dataset.title || null,
        },
        true
      );
      return;
    }
    if (action === "open-artifact-card") {
      const cardId = btn.dataset.cardId || "";
      if (!cardId) return;
      const rawIdx = btn.dataset.itemIdx;
      const parsedIdx =
        typeof rawIdx === "string" && rawIdx !== "" ? Number.parseInt(rawIdx, 10) : NaN;
      dispatchUiEvent(
        {
          type: "open_artifact_card",
          card_id: cardId,
          scope_id: btn.dataset.scopeId || null,
          item_idx: Number.isNaN(parsedIdx) ? null : parsedIdx,
        },
        true
      );
      return;
    }
    if (action === "close-artifact-drawer") {
      dispatchUiEvent({ type: "close_artifact_drawer" }, true);
      return;
    }
    if (action === "select-artifact-tab") {
      const idx = Number.parseInt(btn.dataset.tabIndex || "0", 10);
      dispatchUiEvent(
        { type: "select_artifact_tab", index: Number.isNaN(idx) ? 0 : idx },
        true
      );
      return;
    }
    if (action === "set-artifact-preview-mode") {
      dispatchUiEvent(
        { type: "set_artifact_preview_mode", mode: btn.dataset.mode || "rendered" },
        true
      );
      return;
    }
    if (action === "set-board-artifact-filter") {
      dispatchUiEvent(
        { type: "set_board_artifact_filter", filter: btn.dataset.filter || "all" },
        true
      );
      return;
    }
    if (action === "jump-latest") {
      const scroller = getActiveScroller();
      if (scroller) {
        const isBoard = scroller.dataset.scrollKey === "board";
        if (isBoard) boardStickToBottom = true;
        else stickToBottom = true;
        scroller.scrollTop = scroller.scrollHeight;
        updateJumpLatestButton(scroller, 0);
      }
      return;
    }
    if (action === "load-older-entries") {
      const scroller = root.querySelector('[data-scroll-key="transcript"]');
      triggerLoadOlderEntries(scroller);
      return;
    }
    if (action === "load-more-board") {
      const scroller = root.querySelector('[data-scroll-key="board"]');
      if (scroller) {
        pendingBoardLoadMoreAnchor = {
          scrollHeight: scroller.scrollHeight,
          scrollTop: scroller.scrollTop,
        };
      }
      dispatchUiEvent({ type: "load_more_board" }, true);
      return;
    }
    if (action === "use-starter") {
      const ta = root.querySelector('textarea[name="prompt"]');
      if (ta && !ta.disabled && btn.dataset.prompt) {
        // A starting point is editable. Never replace a draft or send it here.
        const separator = ta.value && !ta.value.endsWith("\n") ? "\n" : "";
        ta.value += separator + btn.dataset.prompt;
        ta.dispatchEvent(new Event("input", { bubbles: true }));
        ta.focus();
      }
      return;
    }

    if (action === "switch-view") {
      dispatchUiEvent({ type: "switch_view", view: btn.dataset.view }, true);
    } else if (action === "open-inbox") {
      saveCurrentChatViewState();
      dispatchUiEvent({ type: "open_inbox" }, true);
      autoCloseCompactSidebar();
    } else if (action === "switch-swarm-tab") {
      dispatchUiEvent({ type: "switch_swarm_tab", tab: btn.dataset.tab }, true);
    } else if (action === "open-branches-modal") {
      dispatchUiEvent({ type: "open_branches_modal" }, true);
    } else if (action === "fork-branch") {
      dispatchUiEvent({ type: "fork_branch", target_id: btn.dataset.entryId }, true);
    } else if (action === "open-tasks-modal") {
      dispatchUiEvent({ type: "open_tasks_modal" }, true);
    } else if (action === "dismiss-completed-tasks") {
      dispatchUiEvent({ type: "dismiss_completed_tasks" }, true);
    } else if (action === "tasks-filter") {
      dispatchUiEvent(
        { type: "set_tasks_filter", filter: btn.dataset.filter || "all" },
        true
      );
    } else if (action === "toggle-task-log") {
      dispatchUiEvent(
        { type: "toggle_task_log", task_id: btn.dataset.taskId },
        true
      );
    } else if (action === "reconcile-branch") {
      dispatchUiEvent(
        { type: "reconcile_branch", strategy: btn.dataset.strategy },
        true
      );
    } else if (action === "append-skill") {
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
    } else if (action === "toggle-theme") {
      dispatchUiEvent({ type: "toggle_theme" }, true);
      if (lastShellMeta && (lastShellMeta.theme === "light" || lastShellMeta.theme === "dark")) {
        storageSet(STORAGE_KEYS.theme, lastShellMeta.theme);
      }
    } else if (action === "toggle-sidebar") {
      dispatchUiEvent({ type: "toggle_sidebar" }, true);
      if (!isCompactViewport() && lastShellMeta) {
        storageSet(STORAGE_KEYS.sidebar, lastShellMeta.sidebar_open ? "1" : "0");
      }
    } else if (action === "close-sidebar") {
      dispatchUiEvent({ type: "set_sidebar_open", open: false }, true);
    } else if (action === "toggle-reflections") {
      dispatchUiEvent({ type: "toggle_reflections" }, true);
    } else if (action === "toggle-agents-retired") {
      dispatchUiEvent({ type: "toggle_agents_retired" }, true);
    } else if (action === "agents-status-filter") {
      dispatchUiEvent(
        { type: "set_agents_status_filter", status: btn.dataset.status || "all" },
        true
      );
    } else if (action === "toggle-inspector") {
      dispatchUiEvent({ type: "toggle_inspector" }, true);
    } else if (action === "switch-inspector-tab") {
      dispatchUiEvent({ type: "switch_inspector_tab", tab: btn.dataset.tab }, true);
    } else if (action === "toggle-swarm-group") {
      dispatchUiEvent(
        {
          type: "toggle_swarm_group",
          swarm_id: btn.dataset.swarmId,
          host_peer: btn.dataset.hostPeer || null,
        },
        true
      );
    } else if (action === "toggle-project-group") {
      if (btn.dataset.projectSlug) {
        dispatchUiEvent(
          { type: "toggle_project_group", slug: btn.dataset.projectSlug },
          true
        );
      }
    } else if (action === "open-project") {
      if (btn.dataset.projectSlug) {
        saveCurrentChatViewState();
        pendingFocusEntryId = null;
        dispatchUiEvent(
          { type: "open_project", slug: btn.dataset.projectSlug },
          true
        );
        autoCloseCompactSidebar();
      }
    } else if (action === "switch-project-tab") {
      if (btn.dataset.tab) {
        saveCurrentChatViewState();
        dispatchUiEvent(
          { type: "switch_project_tab", tab: btn.dataset.tab },
          true
        );
      }
    } else if (action === "enable-project-cos") {
      if (btn.dataset.projectSlug) {
        const sealedBox = root.querySelector("#eps-enable-cos-sealed");
        const boundary = sealedBox && sealedBox.checked ? "sealed" : "standard";
        dispatchUiEvent(
          {
            type: "enable_project_cos",
            slug: btn.dataset.projectSlug,
            boundary,
          },
          true
        );
      }
    } else if (action === "open-project-cos") {
      if (btn.dataset.projectSlug) {
        saveCurrentChatViewState();
        const focusId = btn.dataset.focusEntryId || null;
        pendingFocusEntryId = focusId;
        appliedFocusKey = "";
        dispatchUiEvent(
          {
            type: "open_project_cos",
            slug: btn.dataset.projectSlug,
            focus_entry_id: focusId,
          },
          true
        );
        autoCloseCompactSidebar();
      }
    } else if (action === "toggle-idle-projects") {
      dispatchUiEvent({ type: "toggle_idle_projects" }, true);
    } else if (action === "toggle-active-only") {
      dispatchUiEvent(
        {
          type: "set_sidebar_filter_mode",
          mode: btn.dataset.mode === "active" ? "active" : "all",
        },
        true
      );
    } else if (action === "set-sidebar-filter") {
      dispatchUiEvent(
        {
          type: "set_sidebar_filter_mode",
          mode: btn.dataset.mode === "all" ? "all" : "active",
        },
        true
      );
    } else if (action === "clear-sidebar-query") {
      dispatchUiEvent({ type: "set_sidebar_query", query: "" }, true);
      const searchInput = root.querySelector('input[data-action="sidebar-query"]');
      if (searchInput) searchInput.focus({ preventScroll: true });
    } else if (action === "toggle-project-idle-swarms") {
      if (btn.dataset.projectSlug) {
        dispatchUiEvent(
          { type: "toggle_project_idle_swarms", slug: btn.dataset.projectSlug },
          true
        );
      }
    } else if (action === "toggle-swarm-tree-node") {
      if (btn.dataset.swarmId && btn.dataset.member) {
        dispatchUiEvent(
          {
            type: "toggle_swarm_tree_node",
            swarm_id: btn.dataset.swarmId,
            host_peer: btn.dataset.hostPeer || null,
            member_name: btn.dataset.member,
          },
          true
        );
      }
    } else if (action === "open-session" || action === "open-user-agent" || action === "open-cos") {
      if (btn.dataset.sessionId) {
        focusComposerAfterSwitch = isCompactViewport() && lastShellMeta.sidebar_open;
        openSession(btn.dataset.sessionId);
      } else if (action !== "open-session") {
        saveCurrentChatViewState();
        dispatchUiEvent({ type: "open_user_agent" });
      }
      autoCloseCompactSidebar();
    } else if (action === "refresh-projects") {
      dispatchUiEvent({ type: "refresh_projects" }, true);
    } else if (action === "refresh-tasks") {
      dispatchUiEvent({ type: "refresh_tasks" }, true);
    } else if (action === "refresh-gateway") {
      dispatchUiEvent(
        {
          type: "refresh_gateway",
          refresh_remote: btn.dataset.refreshRemote === "true",
        },
        true
      );
    } else if (action === "refresh-inbox") {
      dispatchUiEvent({ type: "refresh_inbox" }, true);
    } else if (action === "approve-inbox") {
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
    } else if (action === "deny-inbox") {
      const card = btn.closest(".eps-card, .eps-inbox-card, li");
      const reasonInput = card ? card.querySelector('input[name="deny_reason"]') : null;
      const reason =
        reasonInput && reasonInput.value.trim() ? reasonInput.value.trim() : null;
      dispatchUiEvent(
        {
          type: "deny_inbox",
          approval_id: btn.dataset.approvalId,
          reason,
          peer_id: btn.dataset.peerId || null,
          card_id: btn.dataset.cardId || null,
        },
        true
      );
    } else if (action === "open-promote-modal") {
      dispatchUiEvent(
        { type: "open_promote_modal", session_id: btn.dataset.sessionId || null },
        true
      );
    } else if (action === "kill-task") {
      dispatchUiEvent({ type: "kill_task", task_id: btn.dataset.taskId }, true);
    } else if (action === "toggle-tool") {
      dispatchUiEvent({ type: "toggle_tool_flag", tool: btn.dataset.tool }, true);
    } else if (action === "compact-session") {
      dispatchUiEvent({ type: "compact_session", focus: null }, true);
    } else if (action === "open-modal") {
      dispatchUiEvent(
        {
          type: "open_modal",
          modal: btn.dataset.modal,
          project: btn.dataset.projectSlug || null,
        },
        true
      );
    } else if (action === "close-modal") {
      dispatchUiEvent({ type: "close_modal" }, true);
    } else if (action === "open-diagnostics-from-modal") {
      dispatchUiEvent({ type: "close_modal" }, true);
      dispatchUiEvent({ type: "open_diagnostics" }, true);
    } else if (action === "toggle-diagnostics") {
      dispatchUiEvent({ type: "toggle_diagnostics" }, true);
    } else if (action === "open-diagnostics") {
      dispatchUiEvent({ type: "open_diagnostics" }, true);
    } else if (action === "close-diagnostics") {
      dispatchUiEvent({ type: "close_diagnostics" }, true);
    } else if (action === "refresh-diagnostics") {
      dispatchUiEvent({ type: "refresh_diagnostics" }, true);
    } else if (action === "clear-diagnostic-errors") {
      dispatchUiEvent({ type: "clear_diagnostic_errors" }, true);
    } else if (action === "activate-pwa-update") {
      activatePendingPwaUpdate();
    } else if (action === "enroll-webauthn-passkey") {
      enrollWebAuthnPasskey(null);
    } else if (action === "clear-blind-relay-config") {
      clearBlindRelayConfig();
    } else if (action === "toggle-trace") {
      pendingTraceAnchor = captureTraceViewportAnchor(btn);
      dispatchUiEvent({ type: "toggle_trace" }, true);
    } else if (action === "respond-card") {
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
    } else if (action === "set-inbox-filter") {
      dispatchUiEvent({ type: "set_inbox_filter", filter: btn.dataset.filter }, true);
    } else if (action === "inbox-toggle-expand") {
      dispatchUiEvent(
        { type: "inbox_toggle_expand", item_id: btn.dataset.itemId || null },
        true
      );
    } else if (action === "snooze-card") {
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
    } else if (action === "unsnooze-card") {
      dispatchUiEvent(
        {
          type: "unsnooze_card",
          card_id: btn.dataset.cardId,
          peer_id: btn.dataset.peerId || null,
        },
        true
      );
    } else if (action === "discuss-with-cos") {
      stickToBottom = true;
      dispatchUiEvent(
        {
          type: "discuss_card_with_cos",
          card_id: btn.dataset.cardId,
          is_approval: btn.dataset.isApproval === "true",
        },
        false
      );
    } else if (action === "toggle-retired-workers") {
      dispatchUiEvent(
        {
          type: "toggle_retired_workers",
          swarm_id: btn.dataset.swarmId,
          host_peer: btn.dataset.hostPeer || null,
        },
        true
      );
    } else if (action === "disconnect-rendezvous") {
      dispatchUiEvent({ type: "disconnect_rendezvous" }, true);
    } else if (action === "palette-select") {
      focusComposerAfterSwitch = true;
      dispatchUiEvent({ type: "palette_select", index: Number(btn.dataset.index) });
    } else if (action === "slash-select") {
      dispatchUiEvent({ type: "slash_select", index: Number(btn.dataset.index) });
    } else if (action === "dismiss-banner") {
      dispatchUiEvent({ type: "dismiss_banner" }, true);
    } else if (action === "toggle-bash") {
      dispatchUiEvent({ type: "toggle_bash_block", call_id: btn.dataset.callId }, true);
    } else if (action === "toggle-thought") {
      dispatchUiEvent(
        { type: "toggle_thought", turn_index: Number(btn.dataset.turnIndex) },
        true
      );
    } else if (action === "select-tree-node") {
      dispatchUiEvent({ type: "select_tree_node", entry_id: btn.dataset.entryId }, true);
    } else if (action === "switch-branch") {
      dispatchUiEvent({ type: "switch_branch", target_id: btn.dataset.entryId }, true);
    } else if (action === "refresh-tree") {
      dispatchUiEvent({ type: "refresh_tree" }, true);
    } else if (action === "refresh-sessions") {
      dispatchUiEvent({ type: "refresh_sessions" }, true);
    } else if (action === "open-swarm") {
      saveCurrentChatViewState();
      const targetBoardKey = `${btn.dataset.hostPeer || "local"}:${btn.dataset.swarmId || ""}`;
      boardScrollState.delete(targetBoardKey);
      boardStickToBottom = true;
      dispatchUiEvent(
        {
          type: "open_swarm",
          swarm_id: btn.dataset.swarmId,
          host_peer: btn.dataset.hostPeer || null,
        },
        true
      );
      autoCloseCompactSidebar();
    } else if (action === "refresh-swarm") {
      dispatchUiEvent({ type: "refresh_swarm" }, true);
    } else if (action === "select-swarm-member") {
      dispatchUiEvent({ type: "select_swarm_member", name: btn.dataset.member }, true);
    } else if (action === "jump-worker") {
      saveCurrentChatViewState();
      dispatchUiEvent({
        type: "jump_to_worker",
        name: btn.dataset.member,
        swarm_id: btn.dataset.swarmId || null,
        host_peer: btn.dataset.hostPeer || null,
      });
      autoCloseCompactSidebar();
    } else if (action === "cancel-turn") {
      dispatchUiEvent({ type: "cancel_turn" }, true);
    } else if (action === "set-prompt-mode" || action === "submit-prompt-mode") {
      // Toggle pending prompt mode without auto-submitting unfinished drafts (WUI-P1-13)
      const mode = normalizePromptMode(btn.dataset.mode);
      dispatchUiEvent({ type: "set_prompt_mode", mode }, true);
      const ta = root.querySelector('textarea[name="prompt"]');
      if (ta && ta.value) ta.focus({ preventScroll: true });
    }
  });

  // Track the latest live-dispatched value for `<Input>` / `<Slider>` controls so the trailing
  // browser `change` event on blur/mouseup does not double-fire `dispatchIuiControlInteraction`.
  const lastIuiLiveValue = new Map();
  function iuiControlKey(el) {
    return `${el.dataset.iuiBlock || ""}\0${el.dataset.iuiNode || ""}`;
  }

  // Select & checkbox changes (Model / Thinking / Board Urgent / IUI controls)
  root.addEventListener("change", (ev) => {
    const target = ev.target;
    if (!target) return;

    if (target.dataset && target.dataset.iuiControl) {
      const ctrl = target.dataset.iuiControl;
      if (ctrl === "toggle" || ctrl === "checkbox") {
        dispatchIuiControlInteraction(target, Boolean(target.checked));
      } else if (ctrl === "slider" || ctrl === "input") {
        const val =
          ctrl === "slider" || target.type === "number"
            ? (Number.isFinite(Number(target.value)) ? Number(target.value) : 0)
            : target.value;
        const key = iuiControlKey(target);
        if (lastIuiLiveValue.has(key) && Object.is(lastIuiLiveValue.get(key), val)) {
          lastIuiLiveValue.delete(key);
          return;
        }
        lastIuiLiveValue.delete(key);
        dispatchIuiControlInteraction(target, val);
      } else {
        dispatchIuiControlInteraction(target, target.value);
      }
      return;
    }

    if (target.matches && target.matches('input[name="urgent"]')) {
      saveBoardDraftFrom(target.closest(".eps-board-dock") || root, currentBoardKey);
      if (target.dataset.action === "toggle-board-urgent") {
        dispatchUiEvent({ type: "set_board_urgent", urgent: target.checked }, true);
      }
      return;
    }

    if (target.matches && target.matches('select[name="project"]')) {
      const swarmForm = target.closest('form[data-action="create-swarm"]');
      if (swarmForm) {
        syncSwarmProjectRepoFields(swarmForm);
        return;
      }
      const sessionForm = target.closest('form[data-action="create-session"]');
      if (sessionForm) {
        const selectedOpt =
          target.options && target.selectedIndex >= 0
            ? target.options[target.selectedIndex]
            : null;
        const repoPath =
          (selectedOpt && selectedOpt.dataset && selectedOpt.dataset.repoPath) || "";
        const wsInput = sessionForm.querySelector('input[name="workspace_path"]');
        if (wsInput && repoPath) {
          wsInput.value = repoPath;
        }
        return;
      }
    }

    const sel = target.closest("select[data-action]");
    if (!sel) return;
    if (sel.dataset.action === "set-model") {
      dispatchUiEvent({ type: "set_model_name", model: sel.value }, true);
    } else if (sel.dataset.action === "set-thinking") {
      dispatchUiEvent({ type: "set_thinking_level", level: sel.value }, true);
    }
  });

  // Live input handling (composer auto-resize, / slash menu, Command Palette, Board drafts/@mention, Agents filter, IUI sliders/inputs)
  root.addEventListener("input", (ev) => {
    cancelPendingPinnedLink();
    const target = ev.target;
    if (!target) return;
    if (
      target.dataset &&
      (target.dataset.iuiControl === "slider" || target.dataset.iuiControl === "input")
    ) {
      const val =
        target.dataset.iuiControl === "slider" || target.type === "number"
          ? (Number.isFinite(Number(target.value)) ? Number(target.value) : 0)
          : target.value;
      if (lastIuiLiveValue.size > 256) lastIuiLiveValue.clear();
      lastIuiLiveValue.set(iuiControlKey(target), val);
      dispatchIuiControlInteraction(target, val);
      return;
    }
    if (target.name === "prompt" && target.tagName === "TEXTAREA") {
      rememberHomeDraft(target);
      autoResizeTextarea(target);
      const val = target.value;
      const slashOpen = Boolean(root.querySelector(".eps-slash-menu"));
      if (val.trimStart().startsWith("/") || slashOpen) {
        dispatchUiEvent({ type: "update_composer", text: val }, true);
      }
    } else if (target.name === "palette_query") {
      dispatchUiEvent({ type: "update_palette_query", query: target.value }, true);
    } else if (target.dataset && target.dataset.action === "agents-filter") {
      dispatchUiEvent({ type: "set_agents_filter", query: target.value }, true);
    } else if (target.dataset && target.dataset.action === "sidebar-query") {
      dispatchUiEvent({ type: "set_sidebar_query", query: target.value }, true);
    } else if (
      target.name === "board_text" ||
      (target.name === "body" && target.closest('form[data-action="post-board"]'))
    ) {
      if (target.tagName === "TEXTAREA") autoResizeTextarea(target);
      saveBoardDraftFrom(target.closest(".eps-board-dock") || root, currentBoardKey);
      updateMentionMenuFor(target);
    }
  });

  // Submit helpers (with offline guard for WUI-P1-20)
  function submitPromptFromTextarea(ta, mode) {
    if (!ta || !ta.value.trim()) return;
    if (!isWsConnected()) {
      showOfflineNotice(
        "Disconnected from daemon — prompt not sent; your draft is preserved."
      );
      return;
    }
    stickToBottom = true;
    const text = ta.value;
    ta.value = "";
    autoResizeTextarea(ta);
    if (currentSessionId) {
      const prev = chatViewState.get(currentSessionId) || {};
      chatViewState.set(currentSessionId, { ...prev, draft: "" });
    } else {
      chatViewState.delete(null);
    }
    dispatchUiEvent({
      type: "submit_prompt",
      text,
      mode: normalizePromptMode(mode),
    });
    if (!lastOverlayActive) {
      const nextTa = root.querySelector('textarea[name="prompt"]');
      if (nextTa && !nextTa.disabled && !nextTa.closest("[inert]")) {
        nextTa.focus({ preventScroll: true });
      }
    }
  }

  function submitBoardForm(form) {
    const from = form.querySelector('input[name="from"]');
    const body = getBoardBodyField(form);
    const urgent = form.querySelector('input[name="urgent"]');
    if (!body || !body.value.trim()) return;
    if (!isWsConnected()) {
      showOfflineNotice(
        "Disconnected from daemon — board post not sent; your draft is preserved."
      );
      return;
    }
    const text = body.value;
    const isUrgent = Boolean(urgent && urgent.checked);
    body.value = "";
    if (body.tagName === "TEXTAREA") autoResizeTextarea(body);
    if (currentBoardKey) boardDraftState.delete(currentBoardKey);
    closeMentionMenu();
    boardStickToBottom = true;
    dispatchUiEvent({
      type: "post_board",
      from: from ? from.value : "",
      body: text,
      urgent: isUrgent,
    });
  }

  // Form submissions (composer, board, new session, new swarm, etc.)
  root.addEventListener("submit", (ev) => {
    const form = ev.target.closest("form[data-action]");
    if (!form) return;
    ev.preventDefault();
    const action = form.dataset.action;
    if (action === "submit-prompt") {
      const ta = form.querySelector('textarea[name="prompt"]');
      submitPromptFromTextarea(ta, "normal");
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
      submitBoardForm(form);
    } else if (action === "blind-relay-config") {
      submitBlindRelayConfigForm(form);
    } else if (action === "create-session") {
      const wsInput = form.querySelector('input[name="workspace_path"]');
      const titleInput = form.querySelector('input[name="title"]');
      const modeInput = form.querySelector('[name="workspace_mode"]');
      const skillsInput = form.querySelector('input[name="skills"]');
      const projInput = form.querySelector('[name="project"]');
      const project = projInput && projInput.value.trim() ? projInput.value.trim() : null;
      let workspacePath = wsInput ? wsInput.value.trim() : "";
      if (!workspacePath && project && projInput.options && projInput.selectedIndex >= 0) {
        workspacePath =
          (projInput.options[projInput.selectedIndex] &&
            projInput.options[projInput.selectedIndex].dataset &&
            projInput.options[projInput.selectedIndex].dataset.repoPath) ||
          "";
      }
      if (workspacePath || project) {
        stickToBottom = true;
        const skills = skillsInput
          ? skillsInput.value.split(/[\s,]+/).filter(Boolean)
          : [];
        dispatchUiEvent({
          type: "create_session",
          workspace_path: workspacePath,
          title: titleInput && titleInput.value.trim() ? titleInput.value : null,
          workspace_mode: modeInput && modeInput.value ? modeInput.value : null,
          skills,
          project,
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
      const project = projInput && projInput.value.trim() ? projInput.value.trim() : null;
      let baseRepoPath = "";
      if (project) {
        const selectedOpt =
          projInput.options && projInput.selectedIndex >= 0
            ? projInput.options[projInput.selectedIndex]
            : null;
        baseRepoPath =
          (selectedOpt && selectedOpt.dataset && selectedOpt.dataset.repoPath) || "";
      } else if (repoInput) {
        baseRepoPath = repoInput.value.trim();
      }
      if (titleInput && titleInput.value.trim() && (project || baseRepoPath)) {
        stickToBottom = true;
        dispatchUiEvent({
          type: "create_swarm",
          title: titleInput.value,
          base_repo_path: baseRepoPath,
          swarm_id: idInput && idInput.value.trim() ? idInput.value : null,
          project,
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
          title: titleInput && titleInput.value.trim() ? titleInput.value : null,
          project: projInput && projInput.value.trim() ? projInput.value : null,
        });
      }
    } else if (action === "onboarding-configure-provider") {
      const gemInput = form.querySelector('input[name="gemini_api_key"]');
      const oaiInput = form.querySelector('input[name="openai_api_key"]');
      const modelInput = form.querySelector('[name="default_model"]');
      const geminiKey = gemInput && gemInput.value.trim() ? gemInput.value.trim() : null;
      const openaiKey = oaiInput && oaiInput.value.trim() ? oaiInput.value.trim() : null;
      const defaultModel =
        modelInput && modelInput.value.trim() ? modelInput.value.trim() : null;
      // CRITICAL SECURITY: clear secret inputs immediately so raw API keys never linger in DOM.
      if (gemInput) gemInput.value = "";
      if (oaiInput) oaiInput.value = "";
      dispatchUiIntent(
        {
          intent: "configure_provider_keys",
          gemini_api_key: geminiKey,
          openai_api_key: openaiKey,
          default_model: defaultModel,
        },
        true,
        true
      );
    } else if (action === "onboarding-register-project") {
      const slugInput = form.querySelector('input[name="slug"]');
      const repoInput = form.querySelector('input[name="repo_path"]');
      const titleInput = form.querySelector('input[name="title"]');
      if (slugInput && repoInput && slugInput.value.trim() && repoInput.value.trim()) {
        dispatchUiIntent(
          {
            intent: "register_first_project",
            slug: slugInput.value.trim(),
            repo_path: repoInput.value.trim(),
            title: titleInput && titleInput.value.trim() ? titleInput.value.trim() : null,
          },
          false
        );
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

  // ---------------------------------------------------------------------------
  // Keyboard Ergonomics, Focus Trap, Roving Tabs & IME Guards
  // ---------------------------------------------------------------------------

  window.addEventListener("keydown", (ev) => {
    if (!wasm) return;
    const mod = ev.metaKey || ev.ctrlKey;

    // Tab / Shift+Tab focus trap inside active Modal / Diagnostics / Mobile Sidebar (WUI-P0-09)
    if (ev.key === "Tab") {
      const overlay = getActiveOverlayElement();
      if (overlay) {
        const focusables = getFocusableElements(overlay);
        if (focusables.length === 0) {
          ev.preventDefault();
          return;
        }
        const first = focusables[0];
        const last = focusables[focusables.length - 1];
        if (!overlay.contains(document.activeElement)) {
          ev.preventDefault();
          (ev.shiftKey ? last : first).focus();
          return;
        }
        if (ev.shiftKey && document.activeElement === first) {
          ev.preventDefault();
          last.focus();
          return;
        }
        if (!ev.shiftKey && document.activeElement === last) {
          ev.preventDefault();
          first.focus();
          return;
        }
      }
    }

    // ArrowLeft / ArrowRight / Home / End roving keyboard navigation on [role="tablist"] (WUI-P1-19)
    if (
      !mod &&
      !ev.altKey &&
      (ev.key === "ArrowLeft" ||
        ev.key === "ArrowRight" ||
        ev.key === "Home" ||
        ev.key === "End")
    ) {
      const tab = ev.target && ev.target.closest && ev.target.closest('[role="tab"]');
      const tablist = tab && tab.closest('[role="tablist"]');
      if (tab && tablist) {
        const tabs = Array.from(
          tablist.querySelectorAll('[role="tab"]:not([disabled])')
        );
        const curIdx = tabs.indexOf(tab);
        if (tabs.length > 1 && curIdx >= 0) {
          ev.preventDefault();
          let nextIdx = curIdx;
          if (ev.key === "ArrowRight") nextIdx = (curIdx + 1) % tabs.length;
          else if (ev.key === "ArrowLeft")
            nextIdx = (curIdx - 1 + tabs.length) % tabs.length;
          else if (ev.key === "Home") nextIdx = 0;
          else if (ev.key === "End") nextIdx = tabs.length - 1;
          const nextTab = tabs[nextIdx];
          if (nextTab) {
            nextTab.focus();
            nextTab.click();
          }
          return;
        }
      }
    }

    if (mod && ev.key.toLowerCase() === "k") {
      ev.preventDefault();
      if (root.querySelector(".eps-palette")) {
        dispatchUiEvent({ type: "close_modal" }, true);
      } else {
        dispatchUiEvent(
          { type: "open_modal", modal: "command_palette", project: null },
          true
        );
      }
      return;
    }

    if (mod && ev.key.toLowerCase() === "b") {
      ev.preventDefault();
      dispatchUiEvent({ type: "toggle_sidebar" }, true);
      if (!isCompactViewport() && lastShellMeta) {
        storageSet(STORAGE_KEYS.sidebar, lastShellMeta.sidebar_open ? "1" : "0");
      }
      return;
    }

    if (mod && ev.key === ".") {
      ev.preventDefault();
      dispatchUiEvent({ type: "toggle_inspector" }, true);
      return;
    }

    if (mod && ev.shiftKey && ev.key.toLowerCase() === "d") {
      ev.preventDefault();
      dispatchUiEvent({ type: "toggle_diagnostics" }, true);
      return;
    }

    // Direct chat cycle chord: Alt+ArrowUp / Alt+ArrowDown (UX-7)
    if (ev.altKey && !mod && (ev.key === "ArrowUp" || ev.key === "ArrowDown")) {
      const items = Array.from(root.querySelectorAll(sessionRow));
      if (items.length > 1) {
        ev.preventDefault();
        const curIdx = items.findIndex(
          (b) => b.dataset.sessionId === currentSessionId
        );
        const delta = ev.key === "ArrowDown" ? 1 : -1;
        const nextIdx =
          curIdx < 0 ? 0 : (curIdx + delta + items.length) % items.length;
        const nextSid = items[nextIdx]?.dataset.sessionId;
        if (nextSid) openSession(nextSid);
      }
      return;
    }

    if (ev.key === "Escape") {
      const picker = !lastOverlayActive && root.querySelector("details[data-picker-key][open]");
      if (picker) {
        ev.preventDefault();
        closePickerAndRestoreFocus(picker);
        return;
      }
      // 1. Close Board @mention autocomplete menu
      if (mentionMenuState) {
        ev.preventDefault();
        closeMentionMenu();
        return;
      }
      // 2. Close Model popover (WUI-P1-13)
      const openPopover = root.querySelector("details.eps-model-popover[open]");
      if (openPopover) {
        ev.preventDefault();
        openPopover.open = false;
        modelPopoverOpen = false;
        dispatchUiEvent({ type: "set_model_popover_open", open: false }, true);
        const summary = openPopover.querySelector("summary");
        if (summary) summary.focus();
        return;
      }
      // 3. Close active Modal
      if (root.querySelector(".eps-modal")) {
        ev.preventDefault();
        dispatchUiEvent({ type: "close_modal" }, true);
        return;
      }
      // 4. Close Diagnostics drawer
      if (root.querySelector(".eps-diagnostics-drawer")) {
        ev.preventDefault();
        dispatchUiEvent({ type: "close_diagnostics" }, true);
        return;
      }
      // 5. Close File & Artifact Viewer Drawer
      if (
        root.querySelector(".eps-artifact-drawer") ||
        (lastShellMeta && lastShellMeta.artifact_drawer_open)
      ) {
        ev.preventDefault();
        dispatchUiEvent({ type: "close_artifact_drawer" }, true);
        return;
      }
      // 6. Close compact/mobile sidebar overlay (WUI-P0-02)
      if (isCompactViewport() && lastShellMeta && lastShellMeta.sidebar_open) {
        ev.preventDefault();
        dispatchUiEvent({ type: "set_sidebar_open", open: false }, true);
        return;
      }
    }

    // Palette keyboard navigation (WUI-P0-08)
    if (
      ev.target &&
      (ev.target.name === "palette_query" ||
        (typeof ev.target.closest === "function" && ev.target.closest(".eps-palette")))
    ) {
      if (ev.isComposing || ev.keyCode === 229) return;
      if (ev.key === "ArrowDown") {
        ev.preventDefault();
        dispatchUiEvent({ type: "palette_move", delta: 1 }, true);
        scrollSelectedIntoView(".eps-palette-item.is-selected");
      } else if (ev.key === "ArrowUp") {
        ev.preventDefault();
        dispatchUiEvent({ type: "palette_move", delta: -1 }, true);
        scrollSelectedIntoView(".eps-palette-item.is-selected");
      } else if (ev.key === "Enter" && ev.target.name === "palette_query") {
        ev.preventDefault();
        focusComposerAfterSwitch = true;
        dispatchUiEvent({ type: "palette_select", index: null });
      }
      return;
    }

    // Board composer keyboard ergonomics: @mention menu, Enter submit, Shift+Enter newline, IME guard (WUI-P1-10, WUI-P1-13)
    if (
      ev.target &&
      (ev.target.name === "board_text" ||
        (ev.target.name === "body" &&
          ev.target.closest('form[data-action="post-board"]')))
    ) {
      if (ev.isComposing || ev.keyCode === 229) return;
      if (mentionMenuState && mentionMenuState.targetEl === ev.target) {
        if (ev.key === "ArrowDown") {
          ev.preventDefault();
          mentionMenuState.selectedIndex =
            (mentionMenuState.selectedIndex + 1) %
            mentionMenuState.candidates.length;
          renderMentionMenu();
          return;
        }
        if (ev.key === "ArrowUp") {
          ev.preventDefault();
          mentionMenuState.selectedIndex =
            (mentionMenuState.selectedIndex - 1 + mentionMenuState.candidates.length) %
            mentionMenuState.candidates.length;
          renderMentionMenu();
          return;
        }
        if (ev.key === "Tab" || (ev.key === "Enter" && !ev.shiftKey)) {
          ev.preventDefault();
          applyMentionCandidate(
            mentionMenuState.candidates[mentionMenuState.selectedIndex]
          );
          return;
        }
      }

      if (
        ev.target.tagName === "TEXTAREA" &&
        ev.key === "Enter" &&
        !ev.shiftKey &&
        !ev.altKey
      ) {
        ev.preventDefault();
        const form = ev.target.closest('form[data-action="post-board"]');
        if (form) submitBoardForm(form);
        return;
      }
      return;
    }

    // Composer keyboard ergonomics + IME guard (WUI-P1-13)
    if (
      ev.target &&
      ev.target.name === "prompt" &&
      ev.target.tagName === "TEXTAREA"
    ) {
      if (ev.isComposing || ev.keyCode === 229) return;
      const slashMenu = root.querySelector(".eps-slash-menu:not(.eps-mention-menu)");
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
        submitPromptFromTextarea(ev.target, "steer");
        return;
      }

      if (ev.key === "Enter" && !ev.shiftKey && !ev.altKey) {
        ev.preventDefault();
        submitPromptFromTextarea(ev.target, "normal");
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
      if (getActiveOverlayElement()) return;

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
        !(
          ev.target &&
          ev.target.closest &&
          ev.target.closest("button, a[href], summary")
        )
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

  // ---------------------------------------------------------------------------
  // Boot & Hydration (WUI-P0-02, WUI-P0-05, WUI-P1-17)
  // ---------------------------------------------------------------------------

  function hydratePersistedPrefs() {
    const preferredTheme = resolvePreferredTheme();
    callWithString(
      wasm.handle_ui_event,
      JSON.stringify({ type: "set_theme", theme: preferredTheme })
    );
    // Mobile/tablet (<= 1024px) defaults sidebar closed without clobbering desktop localStorage (WUI-P0-02)
    callWithString(
      wasm.handle_ui_event,
      JSON.stringify({ type: "set_sidebar_open", open: preferredSidebarOpen() })
    );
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

  // ---------------------------------------------------------------------------
  // Phase 2: Local-First / Blind-Relay-Fallback E2EE Noise_IK Browser Carrier
  // ---------------------------------------------------------------------------

  const RELAY_OP_OPEN = 0x01;
  const RELAY_OP_DATA = 0x02;
  const RELAY_OP_CLOSE = 0x03;
  const RELAY_OP_CREDIT = 0x04;
  const RELAY_OP_ERROR = 0x05;
  const RELAY_OP_AUTH = 0x06;
  const RELAY_INITIAL_CREDIT = 32;
  const RELAY_CREDIT_REPLENISH_BATCH = 16;
  const DEFAULT_LOOPBACK_PORTS = [29471, 29472, 29473];
  const E2EE_PEERS_STORAGE_KEY = "eps_e2ee_paired_peers_v1";
  const E2EE_LAST_ROUTE_KEY = "eps_e2ee_last_route_v1";
  const LOOPBACK_PREF_KEY = "eps_loopback_pref";
  const BLIND_RELAY_CONFIG_KEY = "eps_blind_relay_config_v1";
  const WEBAUTHN_CRED_STORAGE_KEY = "eps_webauthn_passkey_v1";
  const PWA_TOFU_PIN_STORAGE_KEY = "eps_pwa_tofu_pin_v1";
  const RELAY_BACKOFF_MIN_MS = 250;
  const RELAY_BACKOFF_MAX_MS = 8000;

  let e2eeCarrier = null;
  let lastHostedInfo = null;
  let pwaSwRegistration = null;
  let inMemoryPairingInvite = "";

  function bytesToBase64(bytes) {
    let bin = "";
    for (let i = 0; i < bytes.length; i += 1) {
      bin += String.fromCharCode(bytes[i]);
    }
    return window.btoa(bin);
  }

  function base64ToBytes(b64) {
    const bin = window.atob(b64);
    const out = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i += 1) {
      out[i] = bin.charCodeAt(i);
    }
    return out;
  }

  function bytesToBase64UrlNoPad(bytes) {
    return bytesToBase64(bytes)
      .replace(/\+/g, "-")
      .replace(/\//g, "_")
      .replace(/=+$/g, "");
  }

  function base64UrlNoPadToBytes(b64url) {
    const padded = b64url.replace(/-/g, "+").replace(/_/g, "/");
    const padLen = (4 - (padded.length % 4)) % 4;
    return base64ToBytes(padded + "=".repeat(padLen));
  }

  function bytesToHex(bytes) {
    let out = "";
    for (let i = 0; i < bytes.length; i += 1) {
      out += bytes[i].toString(16).padStart(2, "0");
    }
    return out;
  }

  function normalizeRelayWssUrl(rawUrl, defaultPath) {
    if (typeof rawUrl !== "string") return null;
    const trimmed = rawUrl.trim();
    if (!trimmed) return null;
    try {
      const parsed = new URL(trimmed);
      let wsScheme = null;
      if (parsed.protocol === "https:" || parsed.protocol === "wss:") {
        wsScheme = "wss:";
      } else if (
        (parsed.protocol === "http:" || parsed.protocol === "ws:") &&
        isLoopbackHost(parsed.hostname)
      ) {
        wsScheme = "ws:";
      } else {
        return null;
      }
      const path =
        parsed.pathname && parsed.pathname !== "/"
          ? parsed.pathname
          : defaultPath || "/v1/relay/client/ws";
      return `${wsScheme}//${parsed.host}${path}`;
    } catch (_) {
      return null;
    }
  }

  function relayDisplayHost(wsUrl) {
    try {
      return new URL(wsUrl).host;
    } catch (_) {
      return wsUrl;
    }
  }

  function loadBlindRelayConfig() {
    try {
      const raw = window.localStorage.getItem(BLIND_RELAY_CONFIG_KEY);
      if (!raw) return null;
      const parsed = JSON.parse(raw);
      if (!parsed || !Array.isArray(parsed.relays)) return null;
      const relays = Array.from(
        new Set(
          parsed.relays
            .map((u) => normalizeRelayWssUrl(u, "/v1/relay/client/ws"))
            .filter(Boolean)
        )
      ).slice(0, 2);
      if (relays.length === 0) return null;
      // MUST-5: Scrub any legacy persisted `pairing_invite` field immediately; persist ONLY `{ relays }`.
      if (Object.prototype.hasOwnProperty.call(parsed, "pairing_invite")) {
        try {
          window.localStorage.setItem(BLIND_RELAY_CONFIG_KEY, JSON.stringify({ relays }));
        } catch (_) {}
      }
      return { relays };
    } catch (_) {
      return null;
    }
  }

  function pushRelayFailoverStatusToWasm(statusObj) {
    if (!wasm || typeof wasm.set_relay_failover_status !== "function") return;
    callWithString(wasm.set_relay_failover_status, JSON.stringify(statusObj));
    scheduleRender();
  }

  function submitBlindRelayConfigForm(form) {
    const primaryInput = form.querySelector('input[name="primary_relay_url"]');
    const failoverInput = form.querySelector('input[name="failover_relay_url"]');
    const inviteInput = form.querySelector('input[name="pairing_invite"]');
    const primaryRaw = primaryInput ? primaryInput.value.trim() : "";
    const failoverRaw = failoverInput ? failoverInput.value.trim() : "";
    const inviteRaw = inviteInput ? inviteInput.value.trim() : "";
    // MUST-5: Clear invite/PIN input immediately and NEVER write it to localStorage/sessionStorage!
    if (inviteInput) {
      inviteInput.value = "";
    }

    const defaultPath =
      (lastHostedInfo && lastHostedInfo.relay_ws_path) || "/v1/relay/client/ws";
    const relays = [];
    const primaryWs = normalizeRelayWssUrl(primaryRaw, defaultPath);
    if (!primaryWs) return;
    relays.push(primaryWs);
    if (failoverRaw) {
      const failoverWs = normalizeRelayWssUrl(failoverRaw, defaultPath);
      if (failoverWs && failoverWs !== primaryWs) {
        relays.push(failoverWs);
      }
    }

    // Persist strictly `{ relays }` — zero secrets in Web Storage.
    const persistedCfg = { relays };
    try {
      window.localStorage.setItem(
        BLIND_RELAY_CONFIG_KEY,
        JSON.stringify(persistedCfg)
      );
    } catch (_) {}

    // Keep any submitted invite/PIN strictly in ephemeral JS memory for the active pairing flow.
    inMemoryPairingInvite = inviteRaw;

    const activeHost = relayDisplayHost(relays[0]);
    if (wasm && typeof wasm.set_trust_mode === "function") {
      callWithString(
        wasm.set_trust_mode,
        JSON.stringify({
          trust_mode: {
            mode: "blind_relay_only",
            relay_label: activeHost,
          },
          direct_multi_peer_mode: true,
        })
      );
    }
    pushRelayFailoverStatusToWasm({
      relays,
      active_relay: activeHost,
      active_relay_index: 0,
      failover_count: 0,
      last_failover_reason: null,
      status: "connecting",
    });

    hostedE2eeMode = true;
    if (e2eeCarrier && typeof e2eeCarrier.stop === "function") {
      e2eeCarrier.stop();
    }
    e2eeCarrier = createE2eeCarrier(lastHostedInfo, {
      relays,
      inMemoryInvite: inMemoryPairingInvite,
    });
    inMemoryPairingInvite = "";
    e2eeCarrier.start();
    scheduleRender();
  }

  function clearBlindRelayConfig() {
    inMemoryPairingInvite = "";
    try {
      window.localStorage.removeItem(BLIND_RELAY_CONFIG_KEY);
    } catch (_) {}
    pushRelayFailoverStatusToWasm({
      relays: [],
      active_relay: null,
      active_relay_index: null,
      failover_count: 0,
      last_failover_reason: null,
      status: "",
    });
    applyTrustModeToWasm(lastHostedInfo);
    scheduleRender();
  }

  // ---------------------------------------------------------------------------
  // Phase 3: WebAuthn ES256 (P-256) UV=1 Passkey Enrollment & Hardware Approvals
  // ---------------------------------------------------------------------------

  function isBrowserApprovalCardRespond(rpcObj) {
    if (!rpcObj || rpcObj.method !== "card.respond" || !rpcObj.params) return false;
    const action = rpcObj.params.action;
    const isApprovalAction =
      action === "approve_once" ||
      action === "approve_swarm" ||
      action === "deny" ||
      Boolean(rpcObj.params.signed_decision);
    return isApprovalAction && !rpcObj.params.webauthn_assertion;
  }

  function extractP256CoordsFromSpki(spkiBytes) {
    // Standard SubjectPublicKeyInfo for P-256 ends with the 65-byte uncompressed SEC1 point
    // `0x04 || X(32B) || Y(32B)`.
    if (!(spkiBytes instanceof Uint8Array) || spkiBytes.length < 65) return null;
    const sec1 = spkiBytes.subarray(spkiBytes.length - 65);
    if (sec1[0] !== 0x04) return null;
    return {
      cose_x_hex: bytesToHex(sec1.subarray(1, 33)),
      cose_y_hex: bytesToHex(sec1.subarray(33, 65)),
    };
  }

  async function enrollWebAuthnPasskey(targetPeerId) {
    if (
      typeof navigator === "undefined" ||
      !navigator.credentials ||
      typeof navigator.credentials.create !== "function"
    ) {
      return null;
    }
    const challenge = new Uint8Array(32);
    const userId = new Uint8Array(16);
    window.crypto.getRandomValues(challenge);
    window.crypto.getRandomValues(userId);
    const rpId = window.location.hostname;
    const origin = window.location.origin;

    try {
      const cred = await navigator.credentials.create({
        publicKey: {
          rp: { name: "epsilon", id: rpId },
          user: { id: userId, name: "owner", displayName: "Epsilon Owner" },
          challenge,
          pubKeyCredParams: [{ "type": "public-key", alg: -7 }],
          authenticatorSelection: {
            userVerification: "required",
            residentKey: "preferred",
          },
          attestation: "none",
          timeout: 60000,
        },
      });
      if (!cred || !cred.rawId || !cred.response) return null;
      if (typeof cred.response.getPublicKey !== "function") return null;
      const spkiBuf = cred.response.getPublicKey();
      if (!spkiBuf) return null;
      const coords = extractP256CoordsFromSpki(new Uint8Array(spkiBuf));
      if (!coords) return null;

      const record = {
        credential_id_b64url: bytesToBase64UrlNoPad(new Uint8Array(cred.rawId)),
        rp_id: rpId.toLowerCase(),
        origin,
        cose_x_hex: coords.cose_x_hex,
        cose_y_hex: coords.cose_y_hex,
        sign_count: 0,
      };
      try {
        window.localStorage.setItem(WEBAUTHN_CRED_STORAGE_KEY, JSON.stringify(record));
      } catch (_) {}

      if (e2eeCarrier && e2eeCarrier.isActive()) {
        e2eeCarrier.sendRpc(targetPeerId, {
          id: `webauthn-enroll-${Date.now()}`,
          method: "mesh.webauthn.enroll",
          params: record,
        });
      }
      return record;
    } catch (_) {
      return null;
    }
  }

  async function requestWebAuthnApprovalAssertion(approvalMeta) {
    if (
      typeof navigator === "undefined" ||
      !navigator.credentials ||
      typeof navigator.credentials.get !== "function"
    ) {
      return null;
    }
    let stored = null;
    try {
      const raw = window.localStorage.getItem(WEBAUTHN_CRED_STORAGE_KEY);
      if (raw) stored = JSON.parse(raw);
    } catch (_) {}
    if (!stored || !stored.credential_id_b64url) return null;

    const challengeRes = callNoiseCrypto(wasm.compute_webauthn_approval_challenge, {
      swarm_id: approvalMeta.swarm_id,
      card_id: approvalMeta.card_id,
      approval_id: approvalMeta.approval_id,
      dispatch_id: approvalMeta.dispatch_id,
      payload_sha256: approvalMeta.payload_sha256,
      action: approvalMeta.action,
      target_peer_id: approvalMeta.target_peer_id || null,
    });
    if (!challengeRes || !challengeRes.challenge_b64url) return null;

    const assertion = await navigator.credentials.get({
      publicKey: {
        challenge: base64UrlNoPadToBytes(challengeRes.challenge_b64url),
        rpId: stored.rp_id || window.location.hostname,
        allowCredentials: [
          {
            "type": "public-key",
            id: base64UrlNoPadToBytes(stored.credential_id_b64url),
          },
        ],
        userVerification: "required",
        timeout: 60000,
      },
    });
    if (!assertion || !assertion.response) return null;
    return {
      credential_id_b64url: bytesToBase64UrlNoPad(new Uint8Array(assertion.rawId)),
      authenticator_data_b64url: bytesToBase64UrlNoPad(
        new Uint8Array(assertion.response.authenticatorData)
      ),
      client_data_json_b64url: bytesToBase64UrlNoPad(
        new Uint8Array(assertion.response.clientDataJSON)
      ),
      signature_der_b64url: bytesToBase64UrlNoPad(
        new Uint8Array(assertion.response.signature)
      ),
    };
  }

  async function maybeAttachWebAuthnAndSendApproval(targetPeer, rpcObj) {
    if (!e2eeCarrier || !e2eeCarrier.isActive()) return;
    const params = rpcObj.params || {};
    const signed = params.signed_decision || null;
    const meta = {
      swarm_id: params.swarm_id || params.scope_id || "",
      card_id: params.card_id || "",
      approval_id: (signed && signed.approval_id) || params.approval_id || "",
      dispatch_id: (signed && signed.dispatch_id) || params.dispatch_id || "",
      payload_sha256: (signed && signed.payload_sha256_hex) || params.payload_sha256 || "",
      action:
        params.action ||
        (signed && signed.decision === "approve_once"
          ? "approve_once"
          : signed && signed.decision === "approve_for_swarm"
            ? "approve_swarm"
            : "deny"),
      target_peer_id: (signed && signed.target_peer_id) || targetPeer || null,
    };
    try {
      const assertion = await requestWebAuthnApprovalAssertion(meta);
      if (!assertion) {
        // Fail closed: never transmit a browser approval without UV=1 hardware assertion.
        return;
      }
      const enriched = Object.assign({}, rpcObj, {
        params: Object.assign({}, params, { webauthn_assertion: assertion }),
      });
      e2eeCarrier.sendRpc(targetPeer, enriched);
    } catch (_) {
      // User cancelled or hardware authenticator unavailable -> fail closed.
    }
  }

  function encodeRelayFrame(streamId, op, payloadBytes) {
    const body = payloadBytes || new Uint8Array(0);
    const out = new Uint8Array(5 + body.length);
    const dv = new DataView(out.buffer);
    dv.setUint32(0, streamId >>> 0, false);
    out[4] = op & 0xff;
    out.set(body, 5);
    return out;
  }

  function encodeRelayOpenPayload(slotId, initialPayloadBytes) {
    const slotBytes = enc.encode(slotId);
    const init = initialPayloadBytes || new Uint8Array(0);
    const out = new Uint8Array(2 + slotBytes.length + init.length);
    const dv = new DataView(out.buffer);
    dv.setUint16(0, slotBytes.length, false);
    out.set(slotBytes, 2);
    out.set(init, 2 + slotBytes.length);
    return out;
  }

  function encodeRelayCreditFramePayload(count) {
    const out = new Uint8Array(4);
    new DataView(out.buffer).setUint32(0, count >>> 0, false);
    return out;
  }

  function renderWebPairBanner(state, titleText, detailText, sasDisplay) {
    let banner = document.getElementById("eps-web-pair-banner");
    if (!banner) {
      banner = document.createElement("div");
      banner.id = "eps-web-pair-banner";
      banner.setAttribute("role", "status");
      banner.setAttribute("aria-live", "polite");
      banner.className = "eps-web-pair-banner";
      if (document.body) {
        document.body.prepend(banner);
      }
    }
    banner.dataset.state = state;
    while (banner.firstChild) {
      banner.removeChild(banner.firstChild);
    }
    const heading = document.createElement("strong");
    heading.textContent = titleText;
    banner.appendChild(heading);

    if (sasDisplay) {
      const sasEl = document.createElement("code");
      sasEl.className = "eps-web-pair-sas";
      sasEl.textContent = ` SAS: ${sasDisplay} `;
      banner.appendChild(sasEl);
    }

    if (detailText) {
      const detail = document.createElement("span");
      detail.textContent = ` ${detailText}`;
      banner.appendChild(detail);
    }

    const closeBtn = document.createElement("button");
    closeBtn.type = "button";
    closeBtn.textContent = "Dismiss";
    closeBtn.addEventListener("click", () => {
      if (banner && banner.parentNode) {
        banner.parentNode.removeChild(banner);
      }
    });
    banner.appendChild(closeBtn);
  }

  function persistPairedPeerBundle(bundle, clientEdSecretHex, clientXSecretHex, relayUrls, loopbackPort) {
    let existing = [];
    try {
      const raw = window.localStorage.getItem(E2EE_PEERS_STORAGE_KEY);
      const parsed = raw ? JSON.parse(raw) : [];
      if (Array.isArray(parsed)) existing = parsed;
    } catch (_) {
      existing = [];
    }
    const record = {
      peer_id: bundle.host_peer_id,
      label: bundle.host_label || bundle.host_peer_id,
      client_static_secret_hex: clientXSecretHex,
      client_ed25519_secret_hex: clientEdSecretHex,
      client_cert: bundle.issued_cert,
      root_ca_pubkey_hex: bundle.mesh_ca_public_key_hex,
      daemon_static_pub_hex: bundle.tunnel_x25519_pubkey_hex,
      relay_slot_id: bundle.relay_slot_id,
      loopback_ws_port:
        typeof bundle.loopback_ws_port === "number"
          ? bundle.loopback_ws_port
          : typeof loopbackPort === "number"
            ? loopbackPort
            : null,
      relay_urls: Array.isArray(relayUrls) ? relayUrls.slice(0, 2) : [],
    };
    const filtered = existing.filter((p) => p && p.peer_id !== record.peer_id);
    filtered.push(record);
    window.localStorage.setItem(E2EE_PEERS_STORAGE_KEY, JSON.stringify(filtered));
    return record;
  }

  // Live Browser SPAKE2 Web Pairing Client (MUST-FIX #3):
  // Executes Frame 1 -> Frame 2 (WASM SPAKE2 + host key binding + 6-digit SAS display) ->
  // Frame 3 -> Frame 4 (owner-approved certificate bundle decryption) over either blind-relay
  // WSS (`wss://<coord>/v1/relay/client/ws`) or direct loopback WS (`ws://127.0.0.1:<port>/ws`),
  // then persists ONLY the resulting paired peer credentials (never the raw invite or PIN!).
  function runBrowserWebPairHandshake(invite, relayWsUrls, hostedInfo, effectiveRelayCfg) {
    if (!invite || !wasm) return Promise.resolve(false);
    if (
      typeof wasm.spake2_begin_web_pair !== "function" ||
      typeof wasm.spake2_finish_web_pair !== "function"
    ) {
      renderWebPairBanner(
        "error",
        "Web pairing unavailable",
        "WASM SPAKE2 exports are missing from this build.",
        null
      );
      return Promise.resolve(false);
    }

    const edBytes = new Uint8Array(32);
    const xBytes = new Uint8Array(32);
    window.crypto.getRandomValues(edBytes);
    window.crypto.getRandomValues(xBytes);
    const clientEdSecretHex = bytesToHex(edBytes);
    const clientXSecretHex = bytesToHex(xBytes);
    edBytes.fill(0);
    xBytes.fill(0);

    if (!pushFreshEphemeralSeed()) {
      invite.pin = "";
      renderWebPairBanner(
        "error",
        "Web pairing failed",
        "Browser CSPRNG ephemeral seed injection failed.",
        null
      );
      return Promise.resolve(false);
    }

    const browserLabel = `Browser (${window.location.host})`;
    const beginResp = callNoiseCrypto(wasm.spake2_begin_web_pair, {
      slot_id: invite.slot_id,
      pin: invite.pin,
      client_ed25519_secret_hex: clientEdSecretHex,
      client_x25519_secret_hex: clientXSecretHex,
      label: browserLabel,
    });
    // Scrub ephemeral PIN immediately after WASM consumes it.
    invite.pin = "";

    if (!beginResp || !beginResp.frame1_b64) {
      renderWebPairBanner(
        "error",
        "Web pairing failed",
        "Failed to initialize SPAKE2 client hello.",
        null
      );
      return Promise.resolve(false);
    }

    const frame1Bytes = base64ToBytes(beginResp.frame1_b64);
    const candidateEndpoints = [];
    for (const u of Array.isArray(relayWsUrls) ? relayWsUrls : []) {
      if (u) candidateEndpoints.push({ mode: "relay", url: u });
    }
    if (
      candidateEndpoints.length === 0 &&
      typeof invite.loopback_ws_port === "number" &&
      invite.loopback_ws_port >= 1 &&
      invite.loopback_ws_port <= 65535
    ) {
      candidateEndpoints.push({
        mode: "loopback",
        url: `ws://127.0.0.1:${invite.loopback_ws_port}/ws`,
      });
    }
    if (candidateEndpoints.length === 0) {
      renderWebPairBanner(
        "error",
        "Web pairing failed",
        "No relay or loopback endpoint available in invite.",
        null
      );
      return Promise.resolve(false);
    }

    const relayOriginsForStorage = [invite.relay_url, invite.failover_relay_url].filter(Boolean);

    return new Promise((resolve) => {
      let settled = false;
      let attemptIndex = 0;

      function finish(ok, errorMsg) {
        if (settled) return;
        settled = true;
        if (!ok && errorMsg) {
          renderWebPairBanner("error", "Web pairing failed", errorMsg, null);
        }
        resolve(ok);
      }

      function tryNextEndpoint() {
        if (settled) return;
        if (attemptIndex >= candidateEndpoints.length) {
          finish(false, "Unable to reach host over configured relay/loopback transport.");
          return;
        }
        const endpoint = candidateEndpoints[attemptIndex++];
        const pairStreamId = 1;
        let stage = "awaiting_frame2";
        let opened = false;
        let handedOff = false;
        let sock = null;

        renderWebPairBanner(
          "connecting",
          "Pairing with host…",
          `Connecting via ${endpoint.mode === "relay" ? "blind relay" : "loopback"}…`,
          null
        );

        try {
          sock = new WebSocket(endpoint.url);
        } catch (_) {
          tryNextEndpoint();
          return;
        }
        sock.binaryType = "arraybuffer";

        function sendPairFrame(payloadBytes) {
          if (!sock || sock.readyState !== WebSocket.OPEN) return;
          if (endpoint.mode === "relay") {
            sock.send(encodeRelayFrame(pairStreamId, RELAY_OP_DATA, payloadBytes));
          } else {
            sock.send(payloadBytes);
          }
        }

        function handleIncomingPairPayload(payloadBytes) {
          if (stage === "awaiting_frame2") {
            try {
              pushFreshEntropyNonce();
            } catch (_) {
              try { sock.close(); } catch (_) {}
              finish(false, "Browser CSPRNG nonce injection failed.");
              return;
            }
            const step1 = callNoiseCrypto(wasm.spake2_finish_web_pair, {
              frame2_b64: bytesToBase64(payloadBytes),
            });
            if (!step1 || step1.step !== "awaiting_owner_confirm" || !step1.frame3_b64) {
              try { sock.close(); } catch (_) {}
              finish(false, "Invalid PIN or host confirmation failed (SPAKE2).");
              return;
            }
            // Fail-closed host identity binding against the QR invite's tunnel X25519 pubkey!
            if (
              invite.tunnel_x25519_pubkey_hex &&
              step1.host_x25519_pubkey_hex &&
              step1.host_x25519_pubkey_hex.toLowerCase() !==
                invite.tunnel_x25519_pubkey_hex.toLowerCase()
            ) {
              try { sock.close(); } catch (_) {}
              finish(false, "Host X25519 key mismatch against pairing QR (fail-closed).");
              return;
            }
            stage = "awaiting_frame4";
            renderWebPairBanner(
              "sas",
              "Verify SAS code on your host terminal",
              "Confirm the 6-digit SAS code in `epsilon pair web` to complete pairing.",
              step1.sas_display || step1.sas_code
            );
            sendPairFrame(base64ToBytes(step1.frame3_b64));
          } else if (stage === "awaiting_frame4") {
            const step2 = callNoiseCrypto(wasm.spake2_finish_web_pair, {
              frame4_b64: bytesToBase64(payloadBytes),
            });
            if (!step2 || step2.step !== "completed" || !step2.bundle) {
              try { sock.close(); } catch (_) {}
              finish(false, "Pairing was rejected by host or bundle decryption failed.");
              return;
            }
            stage = "completed";
            try { sock.close(); } catch (_) {}
            const saved = persistPairedPeerBundle(
              step2.bundle,
              clientEdSecretHex,
              clientXSecretHex,
              relayOriginsForStorage,
              invite.loopback_ws_port
            );
            renderWebPairBanner(
              "paired",
              `Paired with ${saved.label}`,
              "Connecting Noise_IK E2EE session…",
              null
            );
            // Restart carrier so the freshly paired peer connects immediately via Noise_IK!
            if (e2eeCarrier) {
              try { e2eeCarrier.stop(); } catch (_) {}
            }
            e2eeCarrier = createE2eeCarrier(hostedInfo, {
              relays: Array.isArray(relayWsUrls) ? relayWsUrls.slice(0, 2) : [],
            });
            e2eeCarrier.start().catch(() => {});
            scheduleRender();
            finish(true, null);
          }
        }

        sock.addEventListener("open", () => {
          opened = true;
          if (endpoint.mode === "relay") {
            const openPayload = encodeRelayOpenPayload(invite.relay_slot_id, frame1Bytes);
            sock.send(encodeRelayFrame(pairStreamId, RELAY_OP_OPEN, openPayload));
            sock.send(
              encodeRelayFrame(
                pairStreamId,
                RELAY_OP_CREDIT,
                encodeRelayCreditFramePayload(RELAY_INITIAL_CREDIT)
              )
            );
          } else {
            sock.send(frame1Bytes);
          }
        });

        sock.addEventListener("message", (ev) => {
          if (settled || !(ev.data instanceof ArrayBuffer)) return;
          const bytes = new Uint8Array(ev.data);
          if (endpoint.mode === "relay") {
            if (bytes.length < 5) return;
            const dv = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
            const streamId = dv.getUint32(0, false);
            const op = bytes[4];
            if (streamId !== pairStreamId) return;
            if (op === RELAY_OP_DATA) {
              handleIncomingPairPayload(bytes.subarray(5));
            } else if (op === RELAY_OP_CLOSE || op === RELAY_OP_ERROR) {
              if (stage === "awaiting_frame2" && attemptIndex < candidateEndpoints.length) {
                handedOff = true;
                try { sock.close(); } catch (_) {}
                tryNextEndpoint();
              } else {
                try { sock.close(); } catch (_) {}
                finish(false, "Relay pairing stream closed before completion.");
              }
            }
          } else {
            handleIncomingPairPayload(bytes);
          }
        });

        sock.addEventListener("close", () => {
          if (settled || handedOff || stage === "completed") return;
          if (!opened && attemptIndex < candidateEndpoints.length) {
            handedOff = true;
            tryNextEndpoint();
          } else {
            finish(
              false,
              stage === "awaiting_frame4"
                ? "Host closed pairing session before approving."
                : "Pairing WebSocket closed before handshake completed."
            );
          }
        });
      }

      tryNextEndpoint();
    });
  }

  function pushFreshEphemeralSeed() {
    if (!wasm || typeof wasm.push_ephemeral_seed !== "function") return false;
    const seed = new Uint8Array(32);
    window.crypto.getRandomValues(seed);
    try {
      return callWithBytes(wasm.push_ephemeral_seed, seed) === 0;
    } finally {
      seed.fill(0);
    }
  }

  function callNoiseCrypto(fn, payloadObj) {
    if (!wasm || typeof fn !== "function") return null;
    const len = callWithSecretString(fn, JSON.stringify(payloadObj));
    if (!len || len <= 0) return null;
    const ptr = wasm.last_crypto_result_ptr();
    const raw = readBuffer(ptr, len);
    if (typeof wasm.clear_last_crypto_result === "function") {
      wasm.clear_last_crypto_result();
    }
    return JSON.parse(raw);
  }

  function setPeerConnStateInWasm(peerId, statusObj, transportPath) {
    if (!wasm || typeof wasm.set_peer_connection_state !== "function") return;
    const peerBytes = enc.encode(peerId || "");
    const stateBytes = enc.encode(
      JSON.stringify({ status: statusObj, transport_path: transportPath || null })
    );
    const peerPtr = peerBytes.length > 0 ? wasm.wasm_alloc(peerBytes.length) >>> 0 : 0;
    const statePtr = wasm.wasm_alloc(stateBytes.length) >>> 0;
    if (peerBytes.length > 0) {
      new Uint8Array(wasm.memory.buffer, peerPtr, peerBytes.length).set(peerBytes);
    }
    new Uint8Array(wasm.memory.buffer, statePtr, stateBytes.length).set(stateBytes);
    try {
      wasm.set_peer_connection_state(peerPtr, peerBytes.length, statePtr, stateBytes.length);
    } finally {
      if (peerBytes.length > 0) wasm.wasm_free(peerPtr, peerBytes.length);
      wasm.wasm_free(statePtr, stateBytes.length);
    }
  }

  function isLoopbackHost(hostname) {
    return hostname === "127.0.0.1" || hostname === "localhost" || hostname === "::1" || hostname === "[::1]";
  }

  function isMobileUserAgent() {
    const ua = typeof navigator !== "undefined" && navigator && navigator.userAgent ? navigator.userAgent : "";
    return /Android|iPhone|iPad|iPod|Mobile/i.test(ua);
  }

  function createE2eeCarrier(hostedInfo, blindRelayCfg) {
    let active = false;
    let stopped = false;
    let loopbackBlockedThisSession = false;
    let nextRelayStreamId = 1;
    let relayWs = null;
    let relayReady = false;
    let relayUrl = null;
    let relayList = [];
    let activeRelayIndex = 0;
    let failoverCount = 0;
    let lastFailoverReason = null;
    let relayBackoffMs = RELAY_BACKOFF_MIN_MS;
    let relayReconnectTimer = null;
    const pairedPeers = new Map();
    const relayStreamToPeer = new Map();
    const peerToRelayStream = new Map();
    const loopbackSockets = new Map();
    const loopbackProbingPeers = new Set();
    const peerRoute = new Map();
    const lastRouteMap = loadJsonStorage(E2EE_LAST_ROUTE_KEY) || {};

    function loadJsonStorage(key) {
      try {
        const raw = window.localStorage.getItem(key);
        return raw ? JSON.parse(raw) : null;
      } catch (_) {
        return null;
      }
    }

    function saveLastRoute(peerId, routeName) {
      lastRouteMap[peerId] = routeName;
      try {
        window.localStorage.setItem(E2EE_LAST_ROUTE_KEY, JSON.stringify(lastRouteMap));
      } catch (_) {}
    }

    function loadPairedPeers() {
      const stored = loadJsonStorage(E2EE_PEERS_STORAGE_KEY);
      if (!Array.isArray(stored)) return [];
      const list = [];
      for (const p of stored) {
        if (p && typeof p.peer_id === "string" && p.peer_id.length > 0) {
          pairedPeers.set(p.peer_id, p);
          list.push(p);
        }
      }
      return list;
    }

    // Opt-in Local-First probe guard: ZERO unsolicited Local Network Access (LNA) prompts!
    async function shouldProbeLoopback() {
      if (pairedPeers.size < 1) return false;
      if (isMobileUserAgent()) return false;
      try {
        if (window.localStorage.getItem(LOOPBACK_PREF_KEY) !== "enabled") return false;
      } catch (_) {
        return false;
      }
      if (loopbackBlockedThisSession) return false;
      if (
        typeof navigator !== "undefined" &&
        navigator &&
        navigator.permissions &&
        typeof navigator.permissions.query === "function"
      ) {
        try {
          const perm = await navigator.permissions.query({ name: "local-network-access" });
          if (perm && perm.state === "denied") {
            loopbackBlockedThisSession = true;
            return false;
          }
        } catch (_) {
          // Permissions API name not supported on this browser; proceed safely with circuit-breaker.
        }
      }
      return true;
    }

    function sendBinaryOnRelayStream(streamId, op, payload) {
      if (!relayWs || relayWs.readyState !== WebSocket.OPEN) return false;
      relayWs.send(encodeRelayFrame(streamId, op, payload));
      return true;
    }

    function closePeerRelayVirtualStream(peerId) {
      const sid = peerToRelayStream.get(peerId);
      if (typeof sid !== "number") return;
      sendBinaryOnRelayStream(sid, RELAY_OP_CLOSE, new Uint8Array(0));
      peerToRelayStream.delete(peerId);
      relayStreamToPeer.delete(sid);
    }

    function sendRpc(targetPeer, rpcObj) {
      const peerId = targetPeer || pairedPeers.keys().next().value;
      if (!peerId || !pairedPeers.has(peerId)) return false;
      const rpcId = typeof rpcObj.id === "number" ? rpcObj.id : null;
      const res = callNoiseCrypto(wasm.noise_encrypt_rpc, {
        peer_id: peerId,
        rpc_json: JSON.stringify(rpcObj),
        rpc_id: rpcId,
      });
      if (!res || !Array.isArray(res.frames_b64)) return false;
      for (const b64 of res.frames_b64) {
        const bytes = base64ToBytes(b64);
        if (res.route === "loopback_ws") {
          const sock = loopbackSockets.get(peerId);
          if (sock && sock.readyState === WebSocket.OPEN) {
            sock.send(bytes);
          }
        } else {
          const sid = peerToRelayStream.get(peerId);
          if (typeof sid === "number") {
            sendBinaryOnRelayStream(sid, RELAY_OP_DATA, bytes);
          }
        }
      }
      return true;
    }

    function handleDecryptedTransportFrame(peerId, fromRoute, bytes) {
      const res = callNoiseCrypto(wasm.noise_decrypt_frame, {
        peer_id: peerId,
        ciphertext_b64: bytesToBase64(bytes),
        from_route: fromRoute,
      });
      if (!res) return;
      if (Array.isArray(res.control_replies_b64)) {
        for (const replyB64 of res.control_replies_b64) {
          const replyBytes = base64ToBytes(replyB64);
          if (fromRoute === "loopback_ws") {
            const sock = loopbackSockets.get(peerId);
            if (sock && sock.readyState === WebSocket.OPEN) sock.send(replyBytes);
          } else {
            const sid = peerToRelayStream.get(peerId);
            if (typeof sid === "number") sendBinaryOnRelayStream(sid, RELAY_OP_DATA, replyBytes);
          }
        }
      }
      if (res.relay_stream_can_close) {
        // Close ONLY this peer's relay virtual stream; keep shared relay WSS alive for remote peers!
        closePeerRelayVirtualStream(peerId);
        peerRoute.set(peerId, "loopback_ws");
        saveLastRoute(peerId, "loopback");
      }
      if (res.closed) {
        setPeerConnStateInWasm(
          peerId,
          { state: "disconnected", reason: "peer closed Noise tunnel" },
          fromRoute === "loopback_ws" ? "local" : "relay"
        );
      }
      flushOutgoing();
      flushHostEffects();
      scheduleRender();
    }

    function encodeRelayCreditPayload(count) {
      const buf = new Uint8Array(4);
      new DataView(buf.buffer).setUint32(0, count >>> 0, false);
      return buf;
    }

    function beginNoiseOnRelay(peer) {
      if (!relayReady || !peer.relay_slot_id) return;
      if (peerToRelayStream.has(peer.peer_id)) return;
      if (peerRoute.get(peer.peer_id) === "loopback_ws" && loopbackSockets.has(peer.peer_id)) {
        return;
      }
      if (!pushFreshEphemeralSeed()) return;
      const begin = callNoiseCrypto(wasm.noise_begin_handshake, {
        peer_id: peer.peer_id,
        client_static_secret_hex: peer.client_static_secret_hex,
        client_ed25519_secret_hex: peer.client_ed25519_secret_hex,
        client_cert: peer.client_cert,
        root_ca_pubkey_hex: peer.root_ca_pubkey_hex,
        daemon_static_pub_hex: peer.daemon_static_pub_hex,
        relay_slot_id: peer.relay_slot_id,
        route: "relay_wss",
        now_ms: Date.now(),
        client_version: "epsilon-web-pwa/2",
      });
      if (!begin || !begin.flight1_b64) return;
      const streamId = nextRelayStreamId++;
      peerToRelayStream.set(peer.peer_id, streamId);
      relayStreamToPeer.set(streamId, {
        peerId: peer.peer_id,
        handshakeDone: false,
        rxSinceCredit: 0,
      });
      const openPayload = encodeRelayOpenPayload(peer.relay_slot_id, base64ToBytes(begin.flight1_b64));
      sendBinaryOnRelayStream(streamId, RELAY_OP_OPEN, openPayload);
      sendBinaryOnRelayStream(
        streamId,
        RELAY_OP_CREDIT,
        encodeRelayCreditPayload(RELAY_INITIAL_CREDIT)
      );
    }

    function fallbackPeerToRelay(peer) {
      loopbackProbingPeers.delete(peer.peer_id);
      beginNoiseOnRelay(peer);
    }

    function fallbackAllPendingLoopbackPeersToRelay() {
      for (const peerId of Array.from(loopbackProbingPeers)) {
        const peer = pairedPeers.get(peerId);
        loopbackProbingPeers.delete(peerId);
        if (peer) {
          beginNoiseOnRelay(peer);
        }
      }
    }

    function probeLoopbackForPeer(peer, portIndex) {
      if (loopbackBlockedThisSession) {
        fallbackPeerToRelay(peer);
        return;
      }
      const ports =
        typeof peer.loopback_ws_port === "number" && peer.loopback_ws_port > 0
          ? [peer.loopback_ws_port]
          : DEFAULT_LOOPBACK_PORTS;
      if (portIndex >= ports.length) {
        fallbackPeerToRelay(peer);
        return;
      }
      loopbackProbingPeers.add(peer.peer_id);
      const port = ports[portIndex];
      const url = `ws://127.0.0.1:${port}/ws`;
      const startedAt = Date.now();
      let opened = false;
      let handshakeDone = false;
      let sock = null;
      try {
        // Wrapped in try/catch to silently handle Safari synchronous SecurityError!
        sock = new WebSocket(url);
      } catch (_) {
        loopbackBlockedThisSession = true;
        fallbackAllPendingLoopbackPeersToRelay();
        return;
      }
      sock.binaryType = "arraybuffer";
      sock.addEventListener("open", () => {
        opened = true;
        if (!pushFreshEphemeralSeed()) {
          try { sock.close(); } catch (_) {}
          return;
        }
        const begin = callNoiseCrypto(wasm.noise_begin_handshake, {
          peer_id: peer.peer_id,
          client_static_secret_hex: peer.client_static_secret_hex,
          client_ed25519_secret_hex: peer.client_ed25519_secret_hex,
          client_cert: peer.client_cert,
          root_ca_pubkey_hex: peer.root_ca_pubkey_hex,
          daemon_static_pub_hex: peer.daemon_static_pub_hex,
          relay_slot_id: peer.relay_slot_id || "",
          route: "loopback_ws",
          now_ms: Date.now(),
          client_version: "epsilon-web-pwa/2",
        });
        if (!begin || !begin.flight1_b64) {
          try { sock.close(); } catch (_) {}
          return;
        }
        sock.send(base64ToBytes(begin.flight1_b64));
      });
      sock.addEventListener("message", (ev) => {
        if (!(ev.data instanceof ArrayBuffer)) return;
        const bytes = new Uint8Array(ev.data);
        if (!handshakeDone) {
          const fin = callNoiseCrypto(wasm.noise_finish_handshake, {
            peer_id: peer.peer_id,
            flight2_b64: bytesToBase64(bytes),
            now_ms: Date.now(),
            route: "loopback_ws",
          });
          if (!fin) {
            try { sock.close(); } catch (_) {}
            return;
          }
          handshakeDone = true;
          loopbackProbingPeers.delete(peer.peer_id);
          loopbackSockets.set(peer.peer_id, sock);
          peerRoute.set(peer.peer_id, "loopback_ws");
          saveLastRoute(peer.peer_id, "loopback");
          // Lossless Relay -> Loopback promotion (PR-05): re-subscribe with after_seq on loopback!
          if (fin.promoted_from_relay && Array.isArray(fin.resubscribe_scopes)) {
            const promoteTs = Date.now();
            fin.resubscribe_scopes.forEach((wm, idx) => {
              try {
                const scopeObj = JSON.parse(wm.scope_key);
                sendRpc(peer.peer_id, {
                  id: `promote-sub-${promoteTs}-${idx}`,
                  method: "events.subscribe",
                  params: { scope: scopeObj, after_seq: wm.after_seq },
                });
              } catch (_) {}
            });
          }
          if (fin.promoted_from_relay && fin.relay_stream_can_close) {
            closePeerRelayVirtualStream(peer.peer_id);
          }
          flushOutgoing();
          scheduleRender();
          return;
        }
        handleDecryptedTransportFrame(peer.peer_id, "loopback_ws", bytes);
      });
      sock.addEventListener("close", (ev) => {
        if (!opened) {
          // Circuit-breaker for Brave / LNA-Block immediate 1006 rejection: zero error toast!
          if (ev.code === 1006 && Date.now() - startedAt < 1500) {
            loopbackBlockedThisSession = true;
            fallbackAllPendingLoopbackPeersToRelay();
            return;
          }
          probeLoopbackForPeer(peer, portIndex + 1);
          return;
        }
        if (!handshakeDone) {
          // Socket opened but Noise Flight 2 failed or closed mid-handshake: fall back to relay!
          fallbackPeerToRelay(peer);
          return;
        }
        if (loopbackSockets.get(peer.peer_id) === sock) {
          loopbackSockets.delete(peer.peer_id);
          if (peerRoute.get(peer.peer_id) === "loopback_ws") {
            peerRoute.delete(peer.peer_id);
          }
          setPeerConnStateInWasm(
            peer.peer_id,
            { state: "reconnecting", attempt: 1 },
            "local"
          );
          // Automatic fallback to blind relay if loopback drops.
          fallbackPeerToRelay(peer);
          scheduleRender();
        }
      });
    }

    function emitRelayFailoverTelemetry(statusLabel) {
      if (relayList.length === 0) return;
      const activeUrl = relayList[activeRelayIndex] || relayList[0];
      pushRelayFailoverStatusToWasm({
        relays: relayList.slice(),
        active_relay: relayDisplayHost(activeUrl),
        active_relay_index: activeRelayIndex,
        failover_count: failoverCount,
        last_failover_reason: lastFailoverReason,
        status: statusLabel,
      });
    }

    function scheduleRelayReconnect(reason) {
      if (stopped || relayList.length === 0) return;
      if (relayReconnectTimer !== null) {
        window.clearTimeout(relayReconnectTimer);
        relayReconnectTimer = null;
      }
      if (relayList.length > 1) {
        const failedHost = relayDisplayHost(relayList[activeRelayIndex] || "");
        activeRelayIndex = (activeRelayIndex + 1) % relayList.length;
        failoverCount += 1;
        lastFailoverReason = `${failedHost}: ${reason}`;
        emitRelayFailoverTelemetry("failover");
      } else {
        lastFailoverReason = reason;
        emitRelayFailoverTelemetry("reconnecting");
      }
      const delay = relayBackoffMs;
      relayBackoffMs = Math.min(relayBackoffMs * 2, RELAY_BACKOFF_MAX_MS);
      relayReconnectTimer = window.setTimeout(() => {
        relayReconnectTimer = null;
        if (stopped) return;
        const nextUrl = relayList[activeRelayIndex] || relayList[0];
        if (nextUrl) {
          connectSharedRelay(nextUrl, null);
        }
      }, delay);
    }

    function connectSharedRelay(wsUrl, authFrameObj) {
      if (stopped) return;
      relayUrl = wsUrl;
      let sock = null;
      try {
        sock = new WebSocket(wsUrl);
      } catch (_) {
        scheduleRelayReconnect("socket constructor error");
        return;
      }
      sock.binaryType = "arraybuffer";
      relayWs = sock;

      sock.addEventListener("open", () => {
        if (stopped || relayWs !== sock) {
          try { sock.close(); } catch (_) {}
          return;
        }
        relayReady = true;
        relayBackoffMs = RELAY_BACKOFF_MIN_MS;
        emitRelayFailoverTelemetry("connected");
        if (authFrameObj) {
          sendBinaryOnRelayStream(0, RELAY_OP_AUTH, enc.encode(JSON.stringify(authFrameObj)));
        }
        for (const peer of pairedPeers.values()) {
          // Only defer relay dial when an active loopback probe is currently in flight for a
          // peer whose last known good route was loopback; every other peer dials relay now.
          const deferForLoopbackProbe =
            loopbackProbingPeers.has(peer.peer_id) && lastRouteMap[peer.peer_id] === "loopback";
          if (!deferForLoopbackProbe) {
            beginNoiseOnRelay(peer);
          }
        }
      });

      sock.addEventListener("message", (ev) => {
        if (!(ev.data instanceof ArrayBuffer)) return;
        const buf = new Uint8Array(ev.data);
        if (buf.length < 5) return;
        const dv = new DataView(buf.buffer, buf.byteOffset, buf.byteLength);
        const streamId = dv.getUint32(0, false);
        const op = buf[4];
        const payload = buf.subarray(5);
        const meta = relayStreamToPeer.get(streamId);
        if (!meta) return;

        if (op === RELAY_OP_DATA) {
          if (!meta.handshakeDone) {
            const fin = callNoiseCrypto(wasm.noise_finish_handshake, {
              peer_id: meta.peerId,
              flight2_b64: bytesToBase64(payload),
              now_ms: Date.now(),
              route: "relay_wss",
            });
            if (!fin) {
              closePeerRelayVirtualStream(meta.peerId);
              return;
            }
            meta.handshakeDone = true;
            if (fin.relay_stream_can_close) {
              closePeerRelayVirtualStream(meta.peerId);
              return;
            }
            peerRoute.set(meta.peerId, "relay_wss");
            flushOutgoing();
            scheduleRender();
          } else {
            handleDecryptedTransportFrame(meta.peerId, "relay_wss", payload);
          }
          // Replenish bounded relay stream credits in batches so active streams never starve.
          if (relayStreamToPeer.has(streamId)) {
            meta.rxSinceCredit = (meta.rxSinceCredit || 0) + 1;
            if (meta.rxSinceCredit >= RELAY_CREDIT_REPLENISH_BATCH) {
              const grant = meta.rxSinceCredit;
              meta.rxSinceCredit = 0;
              sendBinaryOnRelayStream(
                streamId,
                RELAY_OP_CREDIT,
                encodeRelayCreditPayload(grant)
              );
            }
          }
        } else if (op === RELAY_OP_CLOSE || op === RELAY_OP_ERROR) {
          peerToRelayStream.delete(meta.peerId);
          relayStreamToPeer.delete(streamId);
          if (peerRoute.get(meta.peerId) === "relay_wss") {
            peerRoute.delete(meta.peerId);
          }
          if (peerRoute.get(meta.peerId) !== "loopback_ws") {
            setPeerConnStateInWasm(
              meta.peerId,
              { state: "disconnected", reason: "relay stream closed" },
              "relay"
            );
            scheduleRender();
          }
        }
      });

      sock.addEventListener("close", (ev) => {
        if (relayWs !== sock) return;
        relayReady = false;
        relayStreamToPeer.clear();
        peerToRelayStream.clear();
        for (const [peerId, route] of Array.from(peerRoute.entries())) {
          if (route === "relay_wss") {
            peerRoute.delete(peerId);
            setPeerConnStateInWasm(
              peerId,
              {
                state: relayList.length > 1 ? "reconnecting" : "disconnected",
                attempt: failoverCount + 1,
                reason: "relay socket closed",
              },
              "relay"
            );
          }
        }
        scheduleRelayReconnect(`closed (${ev && ev.code ? ev.code : 1006})`);
        scheduleRender();
      });
    }

    function stop() {
      stopped = true;
      active = false;
      if (relayReconnectTimer !== null) {
        window.clearTimeout(relayReconnectTimer);
        relayReconnectTimer = null;
      }
      if (relayWs) {
        try { relayWs.close(); } catch (_) {}
        relayWs = null;
      }
      for (const sock of loopbackSockets.values()) {
        try { sock.close(); } catch (_) {}
      }
      loopbackSockets.clear();
      relayStreamToPeer.clear();
      peerToRelayStream.clear();
      peerRoute.clear();
    }

    async function start() {
      active = true;
      stopped = false;
      const peers = loadPairedPeers();
      const wsProto = window.location.protocol === "https:" ? "wss:" : "ws:";
      const defaultRelayPath =
        (hostedInfo && hostedInfo.relay_ws_path) || "/v1/relay/client/ws";
      const configured = blindRelayCfg && Array.isArray(blindRelayCfg.relays) ? blindRelayCfg.relays : [];
      if (configured.length > 0) {
        relayList = configured.slice(0, 2);
      } else {
        const peerRelays = [];
        for (const p of peers) {
          if (Array.isArray(p.relay_urls)) {
            for (const u of p.relay_urls) {
              const norm = normalizeRelayWssUrl(u, defaultRelayPath);
              if (norm && !peerRelays.includes(norm)) peerRelays.push(norm);
            }
          }
        }
        relayList =
          peerRelays.length > 0
            ? peerRelays.slice(0, 2)
            : [`${wsProto}//${window.location.host}${defaultRelayPath}`];
      }
      activeRelayIndex = 0;
      emitRelayFailoverTelemetry(peers.length > 0 ? "connecting" : "idle");

      if (peers.length > 0) {
        const willProbeLoopback = await shouldProbeLoopback();
        if (willProbeLoopback) {
          for (const peer of peers) {
            loopbackProbingPeers.add(peer.peer_id);
          }
        }
        connectSharedRelay(relayList[0], null);
        if (willProbeLoopback) {
          for (const peer of peers) {
            probeLoopbackForPeer(peer, 0);
          }
        }
      }
    }

    return {
      isActive: () => active,
      hasReadyPeer: () => peerRoute.size > 0,
      activeRelayUrl: () => relayUrl,
      relayList: () => relayList.slice(),
      start,
      stop,
      sendRpc,
      shouldProbeLoopback,
    };
  }

  async function verifyBootReleaseManifest() {
    if (!wasm || typeof wasm.verify_pwa_release_manifest !== "function") return;
    try {
      const [manifestResp, sigResp] = await Promise.all([
        fetch("/release-manifest.json", { cache: "no-cache" }),
        fetch("/release-manifest.json.sig", { cache: "no-cache" }),
      ]);
      if (!manifestResp.ok || !sigResp.ok) return;
      const manifestJson = await manifestResp.text();
      const signatureJson = await sigResp.text();
      let parsedManifest = null;
      try {
        parsedManifest = JSON.parse(manifestJson);
      } catch (_) {
        return;
      }
      let pin = null;
      try {
        const rawPin = window.localStorage.getItem(PWA_TOFU_PIN_STORAGE_KEY);
        if (rawPin) pin = JSON.parse(rawPin);
      } catch (_) {}
      const expectedPubkey =
        (pin && pin.release_pubkey_hex) ||
        (parsedManifest && parsedManifest.release_pubkey_hex) ||
        "";
      const minEpoch = (pin && typeof pin.epoch === "number" && pin.epoch >= 1) ? pin.epoch : 1;
      const res = callNoiseCrypto(wasm.verify_pwa_release_manifest, {
        manifest_json: manifestJson,
        signature_json: signatureJson,
        expected_pubkey_hex: expectedPubkey,
        min_epoch: minEpoch,
        apply_to_state: true,
      });
      if (res && res.ok === true) {
        try {
          window.localStorage.setItem(
            PWA_TOFU_PIN_STORAGE_KEY,
            JSON.stringify({
              release_pubkey_hex: res.release_pubkey_hex,
              epoch: res.epoch,
              version: res.version,
            })
          );
        } catch (_) {}
      }
      scheduleRender();
    } catch (_) {}
  }

  function activatePendingPwaUpdate() {
    if (typeof navigator === "undefined" || !navigator || !("serviceWorker" in navigator)) {
      window.location.reload();
      return;
    }
    let reloaded = false;
    navigator.serviceWorker.addEventListener("controllerchange", () => {
      if (!reloaded) {
        reloaded = true;
        window.location.reload();
      }
    });
    const target =
      (pwaSwRegistration && (pwaSwRegistration.waiting || pwaSwRegistration.installing)) ||
      navigator.serviceWorker.controller;
    if (target && typeof target.postMessage === "function") {
      target.postMessage({ "type": "EPS_PWA_SKIP_WAITING" });
    } else {
      window.location.reload();
    }
  }

  function registerPwaServiceWorker() {
    if (typeof navigator === "undefined" || !navigator || !("serviceWorker" in navigator)) return;
    if (window.location.protocol !== "https:" && !isLoopbackHost(window.location.hostname)) {
      return;
    }
    navigator.serviceWorker.addEventListener("message", (ev) => {
      const msg = ev.data;
      if (!msg || typeof msg !== "object") return;
      if (msg.type === "EPS_WASM_VERIFY_MANIFEST" && ev.ports && ev.ports[0]) {
        let out = { ok: false };
        if (wasm && typeof wasm.verify_pwa_release_manifest === "function") {
          const verified = callNoiseCrypto(wasm.verify_pwa_release_manifest, {
            manifest_json: msg.manifest_json || "",
            signature_json: msg.signature_json || "",
            expected_pubkey_hex: msg.expected_pubkey_hex || "",
            min_epoch: typeof msg.min_epoch === "number" ? msg.min_epoch : 1,
            apply_to_state: false,
          });
          if (verified) out = verified;
        }
        ev.ports[0].postMessage(out);
      } else if (msg.type === "EPS_PWA_UPDATE_AVAILABLE") {
        if (wasm && typeof wasm.set_pwa_release_status === "function") {
          let currentRelease = { status: "unverified" };
          try {
            const rawPin = window.localStorage.getItem(PWA_TOFU_PIN_STORAGE_KEY);
            if (rawPin) {
              const p = JSON.parse(rawPin);
              if (p && p.release_pubkey_hex && p.version && p.epoch) {
                currentRelease = {
                  status: "verified",
                  version: p.version,
                  epoch: p.epoch,
                  release_pubkey_hex: p.release_pubkey_hex,
                };
              }
            }
          } catch (_) {}
          callWithString(
            wasm.set_pwa_release_status,
            JSON.stringify({
              release: currentRelease,
              pending_update: {
                version: String(msg.version || ""),
                epoch: Number(msg.epoch || 1),
                release_pubkey_hex: String(msg.release_pubkey_hex || ""),
              },
            })
          );
          scheduleRender();
        }
      }
    });
    try {
      navigator.serviceWorker
        .register("/sw.js", { scope: "/" })
        .then((reg) => {
          pwaSwRegistration = reg;
        })
        .catch(() => {});
    } catch (_) {}
  }

  async function detectHostedCoordInfo() {
    if (token) return null;
    try {
      const resp = await fetch("/v1/info", { cache: "no-store" });
      if (!resp.ok) return null;
      const info = await resp.json();
      if (info && info.ui_hosted === true) return info;
    } catch (_) {}
    return null;
  }

  function applyTrustModeToWasm(hostedInfo) {
    if (!wasm || typeof wasm.set_trust_mode !== "function") return;
    const isLocal = isLoopbackHost(window.location.hostname);
    let payload;
    if (hostedInfo && !isLocal) {
      payload = {
        trust_mode: {
          mode: "hosted_origin_trusted",
          origin: window.location.origin,
        },
        direct_multi_peer_mode: true,
      };
    } else if (hostedInfo && isLocal) {
      payload = {
        trust_mode: {
          mode: "blind_relay_only",
          relay_label: window.location.host,
        },
        direct_multi_peer_mode: true,
      };
    } else {
      payload = {
        trust_mode: { mode: "local_direct_loopback" },
        direct_multi_peer_mode: false,
      };
    }
    callWithString(wasm.set_trust_mode, JSON.stringify(payload));
  }

  async function boot() {
    const localOrToken = Boolean(token) || isLoopbackHost(window.location.hostname);
    // Preserve immediate WebSocket/WASM overlap on local `epsilon web` (DOM-9 / UX-9).
    if (localOrToken) {
      connectWs();
    }
    const hostedInfoPromise = token ? Promise.resolve(null) : detectHostedCoordInfo();
    wasm = await instantiateWasm();
    wasm.init_state();
    const hostedInfo = await hostedInfoPromise;
    lastHostedInfo = hostedInfo;
    const blindRelayCfg = loadBlindRelayConfig();
    if (blindRelayCfg && blindRelayCfg.relays.length > 0 && !hostedInfo) {
      if (wasm && typeof wasm.set_trust_mode === "function") {
        callWithString(
          wasm.set_trust_mode,
          JSON.stringify({
            trust_mode: {
              mode: "blind_relay_only",
              relay_label: relayDisplayHost(blindRelayCfg.relays[0]),
            },
            direct_multi_peer_mode: true,
          })
        );
      }
    } else {
      applyTrustModeToWasm(hostedInfo);
    }
    hydratePersistedPrefs();
    mountFullShell();

    if ((hostedInfo || (blindRelayCfg && blindRelayCfg.relays.length > 0) || bootPairInvite) && !token) {
      // Lock out legacy `/ws` connect/reconnect handlers before tearing down any early loopback socket.
      hostedE2eeMode = true;
      if (reconnectTimerId !== null) {
        window.clearTimeout(reconnectTimerId);
        reconnectTimerId = null;
      }
      if (wsAbort) {
        try {
          wsAbort.abort();
        } catch (_) {}
        wsAbort = null;
      }
      if (ws) {
        try {
          ws.close();
        } catch (_) {}
        ws = null;
      }
      // Only register the offline PWA service worker for hosted `--serve-ui` mode,
      // never interfering with legacy local `epsilon web` capability-token auth.
      registerPwaServiceWorker();
      verifyBootReleaseManifest();
      const ephemeralBootInvite = bootPairInvite;
      bootPairInvite = null;
      let effectiveRelayCfg = blindRelayCfg;
      if (ephemeralBootInvite) {
        // Keep the decoded #pair= invite strictly in ephemeral JS memory (never Web Storage)
        // and honor same-origin / CSP-permitted relay URLs without cross-origin discovery fetches.
        const defaultPath =
          (hostedInfo && hostedInfo.relay_ws_path) || "/v1/relay/client/ws";
        const relays = effectiveRelayCfg ? [...effectiveRelayCfg.relays] : [];
        if (relays.length === 0) {
          for (const candidate of [
            ephemeralBootInvite.relay_url,
            ephemeralBootInvite.failover_relay_url,
          ]) {
            if (!candidate) continue;
            const wsUrl = normalizeRelayWssUrl(candidate, defaultPath);
            if (wsUrl && !relays.includes(wsUrl)) {
              relays.push(wsUrl);
            }
          }
        }
        effectiveRelayCfg = {
          relays: relays.slice(0, 2),
          inMemoryInvite: ephemeralBootInvite,
        };
      }
      e2eeCarrier = createE2eeCarrier(hostedInfo, effectiveRelayCfg);
      await e2eeCarrier.start();
      if (ephemeralBootInvite) {
        dispatchUiEvent({ type: "open_modal", modal: "nodes" }, true);
        const pairRelays =
          effectiveRelayCfg && Array.isArray(effectiveRelayCfg.relays)
            ? effectiveRelayCfg.relays
            : [];
        runBrowserWebPairHandshake(
          ephemeralBootInvite,
          pairRelays,
          hostedInfo,
          effectiveRelayCfg
        );
      }
      scheduleRender();
      return;
    }
    if (bootPairInvite) {
      bootPairInvite = null;
    }
    if (!localOrToken) {
      connectWs();
    }

    if (earlyWsOpen || (ws && ws.readyState === WebSocket.OPEN)) {
      earlyWsOpen = false;
      dispatchUiEvent(
        { type: "connection_changed", status: { state: "connected" } },
        true
      );
      maybeApplyInitialBootHash();
    }
    while (earlyWsFrames.length > 0) {
      handleIncomingWsText(earlyWsFrames.shift());
    }
    if (wsAuthBlocked && wsAuthErrorReason) {
      dispatchUiEvent(
        {
          type: "connection_changed",
          status: { state: "disconnected", reason: wsAuthErrorReason },
        },
        true
      );
      renderAuthBanner(wsAuthErrorReason);
    }
  }

  boot().catch((err) => {
    root.textContent = `epsilon boot error: ${err}`;
  });
})();
