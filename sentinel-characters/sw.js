// Sentinel Atlas service worker with bounded cache.
const CACHE = "sentinel-v103";
const MAX_ENTRIES = 60;
const MAX_AGE_MS = 7 * 24 * 60 * 60 * 1000;
const ASSETS = ["/", "/index.html", "/styles.css", "/i18n.js", "/pt-ui.js", "/voice.js", "/app.js", "/agents.js", "/fib-protocol.js", "/defense-protocols.js", "/knowledge.js", "/owasp-controls.json", "/manifest.json", "/icon-192.png", "/icon-512.png"];

self.addEventListener("install", (e) => {
  self.skipWaiting();
  e.waitUntil(caches.open(CACHE).then((c) => c.addAll(ASSETS)).catch(() => {}));
});

self.addEventListener("activate", (e) => {
  e.waitUntil(
    caches.keys()
      .then((keys) => Promise.all(keys.filter((k) => k !== CACHE).map((k) => caches.delete(k))))
      .then(() => self.clients.claim())
  );
});

async function prune(cache) {
  const keys = await cache.keys();
  // Delete the oldest entries when over the entry limit.
  while (keys.length > MAX_ENTRIES) {
    const k = keys.shift();
    await cache.delete(k);
  }
  const now = Date.now();
  for (const req of keys) {
    let res;
    try { res = await cache.match(req); } catch (e) { continue; }
    if (!res) continue;
    const t = Date.parse(res.headers.get("date") || "");
    if (isFinite(t) && now - t > MAX_AGE_MS) await cache.delete(req);
  }
}

async function putLimited(cache, request, response) {
  try {
    await cache.put(request, response);
    await prune(cache);
  } catch (e) { /* quota or opaque response: ignore */ }
}

async function stats() {
  const cache = await caches.open(CACHE);
  const keys = await cache.keys();
  return { cache: CACHE, entries: keys.length, maxEntries: MAX_ENTRIES, maxAgeDays: 7 };
}

self.addEventListener("message", (e) => {
  if (!e.data) return;
  if (e.data.type === "CACHE_STATS") {
    e.waitUntil(stats().then((s) => {
      if (e.ports && e.ports[0]) e.ports[0].postMessage(s);
      else if (e.source && e.source.postMessage) e.source.postMessage({ type: "CACHE_STATS", ...s });
    }));
  }
  if (e.data.type === "PRUNE_CACHE") {
    e.waitUntil(caches.open(CACHE).then((c) => prune(c)));
  }
});

self.addEventListener("fetch", (e) => {
  const req = e.request;
  if (req.method !== "GET") return;
  let url;
  try { url = new URL(req.url); } catch (err) { return; }
  if (url.origin !== self.location.origin) return;
  if (url.pathname.startsWith("/api/")) return;
  e.respondWith((async () => {
    const cache = await caches.open(CACHE);
    const hit = await cache.match(req);
    // Stale-while-revalidate for static assets.
    const fetchPromise = fetch(req).then((net) => {
      if (net && net.ok && net.type === "basic") e.waitUntil(putLimited(cache, req, net.clone()));
      return net;
    }).catch((err) => { throw err; });
    if (hit) { e.waitUntil(fetchPromise.catch(() => {})); return hit; }
    try {
      const net = await fetchPromise;
      return net;
    } catch (err) {
      if (req.mode === "navigate") {
        const fallback = (await cache.match("/")) || (await cache.match("/index.html"));
        if (fallback) return fallback;
      }
      throw err;
    }
  })());
});
