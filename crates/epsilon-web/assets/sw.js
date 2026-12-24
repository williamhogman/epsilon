/* epsilon Phase 3 TOFU-Pinned Signed Release Manifest Service Worker
 *
 * Security invariants:
 * - Strictly caches ONLY same-origin allowlisted static shell paths.
 * - NEVER intercepts or caches requests with query strings (`url.search.length > 0`, e.g. `/?token=...`).
 * - NEVER intercepts or caches /v1/*, /api/*, or /ws traffic.
 * - Refuses any response carrying `Cache-Control: no-store`.
 * - Verifies `/release-manifest.json` + `/release-manifest.json.sig` (Ed25519 via WebCrypto with
 *   WASM MessageChannel fallback) against TOFU-pinned `release_pubkey_hex`, enforces strict
 *   monotonic anti-downgrade (`epoch >= pinned_epoch`), fails closed if a manifest disappears
 *   after pinning (`pin_missing_manifest`), persists the verified manifest alongside the pin
 *   across SW restarts, verifies SHA-256 of EVERY asset atomically into a versioned epoch cache
 *   before committing the TOFU pin (rejecting SW install on any failure), NEVER returns an
 *   unverified/tampered network response, and posts `EPS_PWA_UPDATE_AVAILABLE` instead of
 *   silently `skipWaiting()`.
 */
"use strict";

const CACHE_NAME = "epsilon-shell-v3";
const META_CACHE_NAME = "epsilon-shell-meta-v3";
const META_PIN_URL = "/__eps_tofu_pin.json";
const IDB_NAME = "epsilon-sw-tofu-v1";
const IDB_STORE = "pins";
const IDB_PIN_KEY = "release_pin";
const MANIFEST_DOMAIN = "eps-pwa-release-manifest-v1\0";

const SHELL_ASSETS = [
  "/",
  "/index.html",
  "/app.js",
  "/style.css",
  "/epsilon_web_ui.wasm",
  "/manifest.webmanifest",
  "/favicon.svg",
  "/favicon.ico",
  "/icons/icon-192.png",
  "/icons/icon-512.png",
  "/icons/apple-touch-icon.png",
];

const REQUIRED_MANIFEST_FILES = [
  "index.html",
  "app.js",
  "style.css",
  "epsilon_web_ui.wasm",
  "manifest.webmanifest",
  "sw.js",
];

const SHELL_PATH_SET = new Set(SHELL_ASSETS);
const TEXT_ENC = new TextEncoder();

let activeVerifiedManifest = null;
let activeVerifiedPin = null;

function isStrictHex(str, len) {
  if (typeof str !== "string" || str.length !== len) return false;
  for (let i = 0; i < len; i += 1) {
    const c = str.charCodeAt(i);
    const ok = (c >= 48 && c <= 57) || (c >= 97 && c <= 102);
    if (!ok) return false;
  }
  return true;
}

function constantTimeEqualStr(a, b) {
  if (typeof a !== "string" || typeof b !== "string" || a.length !== b.length) {
    return false;
  }
  let diff = 0;
  for (let i = 0; i < a.length; i += 1) {
    diff |= a.charCodeAt(i) ^ b.charCodeAt(i);
  }
  return diff === 0;
}

function hexToBytes(hex) {
  const out = new Uint8Array(hex.length / 2);
  for (let i = 0; i < out.length; i += 1) {
    out[i] = parseInt(hex.slice(i * 2, i * 2 + 2), 16);
  }
  return out;
}

function bytesToHex(bytes) {
  let out = "";
  for (let i = 0; i < bytes.length; i += 1) {
    out += bytes[i].toString(16).padStart(2, "0");
  }
  return out;
}

async function sha256Hex(bytes) {
  const digest = await crypto.subtle.digest("SHA-256", bytes);
  return bytesToHex(new Uint8Array(digest));
}

function isValidManifestObject(manifest) {
  if (
    !manifest ||
    typeof manifest !== "object" ||
    typeof manifest.version !== "string" ||
    manifest.version.trim().length === 0 ||
    !Number.isSafeInteger(manifest.epoch) ||
    manifest.epoch < 1 ||
    !isStrictHex(manifest.release_pubkey_hex, 64) ||
    !manifest.files ||
    typeof manifest.files !== "object"
  ) {
    return false;
  }
  for (const reqFile of REQUIRED_MANIFEST_FILES) {
    if (
      !Object.prototype.hasOwnProperty.call(manifest.files, reqFile) ||
      !isStrictHex(manifest.files[reqFile], 64)
    ) {
      return false;
    }
  }
  return true;
}

function isValidPinRecord(pin) {
  return Boolean(
    pin &&
      typeof pin === "object" &&
      isStrictHex(pin.release_pubkey_hex, 64) &&
      Number.isSafeInteger(pin.epoch) &&
      pin.epoch >= 1
  );
}

function openTofuDb() {
  return new Promise((resolve, reject) => {
    if (typeof indexedDB === "undefined") {
      reject(new Error("indexedDB unavailable"));
      return;
    }
    const req = indexedDB.open(IDB_NAME, 1);
    req.onupgradeneeded = () => {
      const db = req.result;
      if (!db.objectStoreNames.contains(IDB_STORE)) {
        db.createObjectStore(IDB_STORE);
      }
    };
    req.onsuccess = () => resolve(req.result);
    req.onerror = () => reject(req.error || new Error("indexedDB open failed"));
  });
}

async function readTofuPin() {
  try {
    const db = await openTofuDb();
    const pin = await new Promise((resolve, reject) => {
      const tx = db.transaction(IDB_STORE, "readonly");
      const req = tx.objectStore(IDB_STORE).get(IDB_PIN_KEY);
      req.onsuccess = () => resolve(req.result || null);
      req.onerror = () => reject(req.error);
    });
    db.close();
    if (isValidPinRecord(pin)) {
      return pin;
    }
  } catch (_) {}

  try {
    const metaCache = await caches.open(META_CACHE_NAME);
    const resp = await metaCache.match(META_PIN_URL);
    if (resp) {
      const pin = await resp.json();
      if (isValidPinRecord(pin)) {
        return pin;
      }
    }
  } catch (_) {}

  return null;
}

async function writeTofuPin(pin) {
  let idbOk = false;
  let cacheOk = false;
  try {
    const db = await openTofuDb();
    await new Promise((resolve, reject) => {
      const tx = db.transaction(IDB_STORE, "readwrite");
      tx.objectStore(IDB_STORE).put(pin, IDB_PIN_KEY);
      tx.oncomplete = () => resolve();
      tx.onerror = () => reject(tx.error);
    });
    db.close();
    idbOk = true;
  } catch (_) {}

  try {
    const metaCache = await caches.open(META_CACHE_NAME);
    await metaCache.put(
      META_PIN_URL,
      new Response(JSON.stringify(pin), {
        headers: { "content-type": "application/json; charset=utf-8" },
      })
    );
    cacheOk = true;
  } catch (_) {}

  if (!idbOk && !cacheOk) {
    throw new Error("failed to persist TOFU pin and verified manifest");
  }
}

async function ensureLoadedTofuState() {
  if (activeVerifiedPin !== null) {
    return { pin: activeVerifiedPin, manifest: activeVerifiedManifest };
  }
  const pin = await readTofuPin();
  if (!pin) {
    return { pin: null, manifest: null };
  }
  activeVerifiedPin = pin;
  activeVerifiedManifest =
    pin.manifest && isValidManifestObject(pin.manifest) ? pin.manifest : null;
  return { pin: activeVerifiedPin, manifest: activeVerifiedManifest };
}

async function verifyEd25519WithWebCrypto(pubkeyHex, sigHex, signingInput) {
  const pubKey = await crypto.subtle.importKey(
    "raw",
    hexToBytes(pubkeyHex),
    { name: "Ed25519" },
    false,
    ["verify"]
  );
  return crypto.subtle.verify("Ed25519", pubKey, hexToBytes(sigHex), signingInput);
}

async function verifyManifestViaWasmBridge(manifestJson, signatureJson, expectedPubkeyHex, minEpoch) {
  const allClients = await self.clients.matchAll({ type: "window", includeUncontrolled: true });
  for (const client of allClients) {
    try {
      const result = await new Promise((resolve) => {
        const channel = new MessageChannel();
        const timer = setTimeout(() => resolve(null), 2500);
        channel.port1.onmessage = (ev) => {
          clearTimeout(timer);
          resolve(ev.data || null);
        };
        client.postMessage(
          {
            type: "EPS_WASM_VERIFY_MANIFEST",
            manifest_json: manifestJson,
            signature_json: signatureJson,
            expected_pubkey_hex: expectedPubkeyHex,
            min_epoch: minEpoch,
          },
          [channel.port2]
        );
      });
      if (result && typeof result.ok === "boolean") {
        return result.ok === true;
      }
    } catch (_) {}
  }
  return false;
}

/**
 * Fetch and cryptographically verify `/release-manifest.json` + `/release-manifest.json.sig`
 * against any existing TOFU pin. Does NOT commit the TOFU pin until all shell assets are
 * verified atomically inside `install`.
 */
async function fetchAndVerifyReleaseManifest() {
  // MUST-2: Read TOFU pin BEFORE fetching so a missing/404 manifest after pinning FAILS CLOSED!
  const existingPin = await readTofuPin();

  let manifestResp;
  let sigResp;
  try {
    [manifestResp, sigResp] = await Promise.all([
      fetch("/release-manifest.json", { cache: "no-cache" }),
      fetch("/release-manifest.json.sig", { cache: "no-cache" }),
    ]);
  } catch (_) {
    if (existingPin !== null) {
      return { status: "pin_missing_manifest", manifest: null, pin: existingPin };
    }
    return { status: "absent", manifest: null, pin: null };
  }

  if (!manifestResp || !manifestResp.ok || !sigResp || !sigResp.ok) {
    if (existingPin !== null) {
      return { status: "pin_missing_manifest", manifest: null, pin: existingPin };
    }
    return { status: "absent", manifest: null, pin: null };
  }
  if (manifestResp.type !== "basic" || sigResp.type !== "basic") {
    return { status: "invalid", manifest: null, pin: existingPin };
  }

  const rawManifestBuf = await manifestResp.arrayBuffer();
  const rawManifestBytes = new Uint8Array(rawManifestBuf);
  const manifestText = new TextDecoder().decode(rawManifestBytes);
  const sigText = await sigResp.text();

  let manifest;
  let sig;
  try {
    manifest = JSON.parse(manifestText);
    sig = JSON.parse(sigText);
  } catch (_) {
    return { status: "invalid", manifest: null, pin: existingPin };
  }

  if (!isValidManifestObject(manifest)) {
    return { status: "invalid", manifest: null, pin: existingPin };
  }

  if (
    !sig ||
    typeof sig !== "object" ||
    !isStrictHex(sig.release_pubkey_hex, 64) ||
    !isStrictHex(sig.manifest_sha256_hex, 64) ||
    !isStrictHex(sig.signature_hex, 128)
  ) {
    return { status: "invalid", manifest: null, pin: existingPin };
  }

  if (!constantTimeEqualStr(manifest.release_pubkey_hex, sig.release_pubkey_hex)) {
    return { status: "invalid", manifest: null, pin: existingPin };
  }

  // Verify manifest SHA-256 matches signature's manifest_sha256_hex in constant time.
  const actualManifestHash = await sha256Hex(rawManifestBytes);
  if (!constantTimeEqualStr(actualManifestHash, sig.manifest_sha256_hex)) {
    return { status: "invalid", manifest: null, pin: existingPin };
  }

  const expectedPubkey = existingPin ? existingPin.release_pubkey_hex : manifest.release_pubkey_hex;
  const minEpoch = existingPin ? existingPin.epoch : 1;

  // Enforce TOFU pinned release pubkey and strictly monotonic anti-downgrade epoch.
  if (!constantTimeEqualStr(manifest.release_pubkey_hex, expectedPubkey)) {
    return { status: "pin_mismatch", manifest: null, pin: existingPin };
  }
  if (manifest.epoch < minEpoch) {
    return { status: "downgrade_rejected", manifest: null, pin: existingPin };
  }

  const domainBytes = TEXT_ENC.encode(MANIFEST_DOMAIN);
  const signingInput = new Uint8Array(domainBytes.length + rawManifestBytes.length);
  signingInput.set(domainBytes, 0);
  signingInput.set(rawManifestBytes, domainBytes.length);

  let verified = false;
  try {
    verified = await verifyEd25519WithWebCrypto(
      expectedPubkey,
      sig.signature_hex,
      signingInput
    );
  } catch (_) {
    // Graceful fallback to WASM `epsilon-crypto` verification bridge when WebCrypto lacks Ed25519.
    verified = await verifyManifestViaWasmBridge(
      manifestText,
      sigText,
      expectedPubkey,
      minEpoch
    );
  }

  if (!verified) {
    return { status: "bad_signature", manifest: null, pin: existingPin };
  }

  const nextPin = {
    release_pubkey_hex: manifest.release_pubkey_hex,
    epoch: manifest.epoch,
    version: manifest.version,
    verified_at_ms: Date.now(),
  };
  const isUpgrade = Boolean(existingPin && manifest.epoch > existingPin.epoch);
  return { status: "verified", manifest, nextPin, pin: existingPin, isUpgrade };
}

function canonicalAssetPath(requestOrPath) {
  let pathname;
  if (typeof requestOrPath === "string") {
    pathname = requestOrPath;
  } else if (requestOrPath && typeof requestOrPath.url === "string") {
    pathname = new URL(requestOrPath.url).pathname;
  } else {
    return null;
  }
  if (pathname === "/") return "index.html";
  return pathname.startsWith("/") ? pathname.slice(1) : pathname;
}

/**
 * Strictly verify an HTTP response before placing it into the Service Worker cache or serving it:
 * 1. Same-origin HTTP 200 (`response.type === "basic"`).
 * 2. Refuses `Cache-Control: no-store`.
 * 3. Lazily reloads persisted TOFU pin + verified manifest after idle SW restarts; if a TOFU pin
 *    exists and its manifest is missing/corrupt, FAILS CLOSED (`return false`).
 * 4. When a verified manifest is active, enforces prototype-safe `hasOwnProperty` lookup and
 *    constant-time SHA-256 digest match against `manifest.files[canonicalPath]`.
 */
async function verifyReleaseManifestResponse(requestOrPath, response, manifestOverride) {
  if (!response || !response.ok || response.type !== "basic") {
    return false;
  }
  const cacheControl =
    response.headers && typeof response.headers.get === "function"
      ? response.headers.get("cache-control") || ""
      : "";
  if (/\bno-store\b/i.test(cacheControl)) {
    return false;
  }

  let manifest = manifestOverride;
  if (manifest === undefined) {
    const loaded = await ensureLoadedTofuState();
    // MUST-3: If a TOFU pin exists but persisted manifest is missing/corrupt, FAIL CLOSED!
    if (loaded.pin !== null && !loaded.manifest) {
      return false;
    }
    manifest = loaded.manifest;
  }

  if (manifest && manifest.files) {
    const assetKey = canonicalAssetPath(requestOrPath);
    if (!assetKey || !Object.prototype.hasOwnProperty.call(manifest.files, assetKey)) {
      return false;
    }
    const expectedDigest = manifest.files[assetKey];
    if (!isStrictHex(expectedDigest, 64)) {
      return false;
    }
    const bytes = new Uint8Array(await response.clone().arrayBuffer());
    const actualDigest = await sha256Hex(bytes);
    if (!constantTimeEqualStr(actualDigest, expectedDigest)) {
      return false;
    }
  }
  return true;
}

async function broadcastToClients(msg) {
  const allClients = await self.clients.matchAll({ type: "window", includeUncontrolled: true });
  for (const client of allClients) {
    try {
      client.postMessage(msg);
    } catch (_) {}
  }
}

self.addEventListener("install", (event) => {
  event.waitUntil(
    (async () => {
      const check = await fetchAndVerifyReleaseManifest();

      // MUST-2 & MUST-4: Reject SW installation on ANY manifest verification failure
      // (invalid, pin_mismatch, pin_missing_manifest, downgrade_rejected, bad_signature).
      if (
        check.status === "invalid" ||
        check.status === "pin_mismatch" ||
        check.status === "pin_missing_manifest" ||
        check.status === "downgrade_rejected" ||
        check.status === "bad_signature"
      ) {
        await broadcastToClients({
          type: "EPS_PWA_VERIFY_FAILED",
          reason: check.status,
        });
        throw new Error(`PWA release manifest verification failed: ${check.status}`);
      }

      const hasActiveController = Boolean(self.registration && self.registration.active);

      if (check.status === "verified") {
        const verifiedManifest = check.manifest;
        const stageCacheName = `${CACHE_NAME}-epoch-${verifiedManifest.epoch}`;

        // MUST-4: Fetch and verify EVERY manifest-listed asset (excluding `sw.js`) BEFORE
        // writing any cache entries or committing the TOFU pin!
        const assetKeys = Object.keys(verifiedManifest.files).filter((k) => k !== "sw.js");
        const verifiedEntries = [];
        for (const relPath of assetKeys) {
          const urlPath = `/${relPath}`;
          let resp;
          try {
            resp = await fetch(urlPath, { cache: "no-cache" });
          } catch (_) {
            await broadcastToClients({
              type: "EPS_PWA_VERIFY_FAILED",
              reason: "asset_fetch_failed",
              asset: relPath,
            });
            throw new Error(`PWA asset fetch failed during verified install: ${relPath}`);
          }
          const ok = await verifyReleaseManifestResponse(urlPath, resp, verifiedManifest);
          if (!ok) {
            await broadcastToClients({
              type: "EPS_PWA_VERIFY_FAILED",
              reason: "asset_digest_mismatch",
              asset: relPath,
            });
            throw new Error(`PWA asset SHA-256 verification failed: ${relPath}`);
          }
          verifiedEntries.push([urlPath, resp]);
          if (relPath === "index.html") {
            verifiedEntries.push(["/", resp.clone()]);
          }
        }

        // All required assets verified: atomically populate versioned epoch cache and commit pin + manifest.
        const stageCache = await caches.open(stageCacheName);
        for (const [urlPath, resp] of verifiedEntries) {
          await stageCache.put(urlPath, resp.clone());
        }

        const committedPin = Object.assign({}, check.nextPin, {
          manifest: verifiedManifest,
          cache_name: stageCacheName,
        });
        await writeTofuPin(committedPin);
        activeVerifiedManifest = verifiedManifest;
        activeVerifiedPin = committedPin;

        if (hasActiveController || check.isUpgrade) {
          // Explicit user-confirmed upgrade flow: NEVER silently `skipWaiting()` over an active session!
          await broadcastToClients({
            type: "EPS_PWA_UPDATE_AVAILABLE",
            version: verifiedManifest.version,
            epoch: verifiedManifest.epoch,
            release_pubkey_hex: verifiedManifest.release_pubkey_hex,
          });
        } else {
          // Initial cold install with zero active controller.
          await self.skipWaiting();
        }
        return;
      }

      // Unpinned local/dev mode (`check.status === "absent"` AND `existingPin === null`).
      const cache = await caches.open(CACHE_NAME);
      await Promise.all(
        SHELL_ASSETS.map((path) =>
          fetch(path, { cache: "no-cache" })
            .then(async (resp) => {
              if (await verifyReleaseManifestResponse(path, resp, null)) {
                await cache.put(path, resp.clone());
              }
            })
            .catch(() => {})
        )
      );
      if (!hasActiveController) {
        await self.skipWaiting();
      }
    })()
  );
});

self.addEventListener("activate", (event) => {
  event.waitUntil(
    (async () => {
      const { pin } = await ensureLoadedTofuState();
      const activeCacheName =
        pin && typeof pin.cache_name === "string" && pin.cache_name.startsWith("epsilon-shell-")
          ? pin.cache_name
          : CACHE_NAME;
      const keys = await caches.keys();
      await Promise.all(
        keys
          .filter(
            (k) =>
              k !== activeCacheName &&
              k !== META_CACHE_NAME &&
              k.startsWith("epsilon-shell-")
          )
          .map((k) => caches.delete(k))
      );
      await self.clients.claim();
    })()
  );
});

self.addEventListener("message", (event) => {
  const data = event.data;
  if (!data || typeof data !== "object") return;
  if (data.type === "EPS_PWA_SKIP_WAITING") {
    self.skipWaiting();
  } else if (data.type === "EPS_PWA_GET_STATUS") {
    event.waitUntil(
      readTofuPin().then((pin) => {
        if (event.source && typeof event.source.postMessage === "function") {
          event.source.postMessage({
            type: "EPS_PWA_STATUS",
            verified: Boolean(pin),
            pin: pin
              ? {
                  release_pubkey_hex: pin.release_pubkey_hex,
                  epoch: pin.epoch,
                  version: pin.version,
                  verified_at_ms: pin.verified_at_ms,
                }
              : null,
          });
        }
      })
    );
  }
});

self.addEventListener("fetch", (event) => {
  const req = event.request;
  if (req.method !== "GET") return;

  const url = new URL(req.url);
  if (url.origin !== self.location.origin) return;

  // NEVER intercept requests with query strings (e.g. `/?token=...` capability auth bootstrap).
  if (url.search.length > 0) return;

  // NEVER cache dynamic coordinator/relay/local-daemon endpoints.
  if (
    url.pathname.startsWith("/v1/") ||
    url.pathname.startsWith("/api/") ||
    url.pathname === "/ws"
  ) {
    return;
  }

  if (!SHELL_PATH_SET.has(url.pathname)) return;

  // Cache-first static shell with background verified revalidation; NEVER returns tampered responses!
  event.respondWith(
    (async () => {
      const { pin } = await ensureLoadedTofuState();
      const targetCacheName =
        pin && typeof pin.cache_name === "string" && pin.cache_name.startsWith("epsilon-shell-")
          ? pin.cache_name
          : CACHE_NAME;
      const cache = await caches.open(targetCacheName);
      const cached = await cache.match(url.pathname);
      const networkFetch = fetch(req, { cache: "no-cache" })
        .then(async (resp) => {
          if (await verifyReleaseManifestResponse(req, resp)) {
            await cache.put(url.pathname, resp.clone());
            return resp;
          }
          // MUST-3: Refuse tampered/unverified response — NEVER return it to the browser!
          return null;
        })
        .catch(() => null);

      if (cached) {
        event.waitUntil(networkFetch);
        return cached;
      }
      const live = await networkFetch;
      return live || new Response("PWA integrity verification failed", { status: 502 });
    })()
  );
});
