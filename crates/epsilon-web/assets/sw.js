/* epsilon Phase 2 Offline-Capable Static Shell Service Worker
 *
 * Security invariants:
 * - Strictly caches ONLY same-origin allowlisted static shell paths.
 * - NEVER intercepts or caches /v1/*, /ws, or /api/* traffic.
 * - Structured with a clean Phase 3 `verifyReleaseManifestResponse` verification hook.
 */
"use strict";

const CACHE_NAME = "epsilon-shell-v2";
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

const SHELL_PATH_SET = new Set(SHELL_ASSETS);

/**
 * Phase 3 extension seam for Ed25519 release-manifest.json verification before caching.
 * Returns true in Phase 2 once response is same-origin HTTP 200 and does NOT carry
 * `Cache-Control: no-store` (protecting authenticated/capability-token responses).
 */
async function verifyReleaseManifestResponse(_request, response) {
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
  return true;
}

self.addEventListener("install", (event) => {
  event.waitUntil(
    caches
      .open(CACHE_NAME)
      .then((cache) =>
        Promise.all(
          SHELL_ASSETS.map((path) =>
            fetch(path, { cache: "no-cache" })
              .then(async (resp) => {
                if (await verifyReleaseManifestResponse(path, resp)) {
                  await cache.put(path, resp.clone());
                }
              })
              .catch(() => {})
          )
        )
      )
      .then(() => self.skipWaiting())
  );
});

self.addEventListener("activate", (event) => {
  event.waitUntil(
    caches
      .keys()
      .then((keys) =>
        Promise.all(
          keys
            .filter((k) => k !== CACHE_NAME && k.startsWith("epsilon-shell-"))
            .map((k) => caches.delete(k))
        )
      )
      .then(() => self.clients.claim())
  );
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

  // Cache-first static shell with background revalidation so installed PWAs boot offline.
  event.respondWith(
    caches.open(CACHE_NAME).then(async (cache) => {
      const cached = await cache.match(url.pathname);
      const networkFetch = fetch(req, { cache: "no-cache" })
        .then(async (resp) => {
          if (await verifyReleaseManifestResponse(req, resp)) {
            await cache.put(url.pathname, resp.clone());
          }
          return resp;
        })
        .catch(() => null);

      if (cached) {
        event.waitUntil(networkFetch);
        return cached;
      }
      const live = await networkFetch;
      return live || new Response("offline", { status: 503 });
    })
  );
});
