// Sentinel Atlas Worker — static assets, allowlisted proxy, cache limits, rate limit and defense.
// No secret keys live here. In-memory counters and cache are per Worker isolate (best effort, not global).
const ALLOW = new Set([
  "api.ransomware.live",
  "www.cisa.gov",
  "internetdb.shodan.io",
  "celestrak.org",
  "isc.sans.edu",
  "earthquake.usgs.gov",
  "recentbreaches.com",
  "get.geojs.io",
  "check.torproject.org",
  "www.gdacs.org",
  "gdacs.org",
  "mirage.offseq.com",
  "feeds.bbci.co.uk",
  "threatcluster.io",
]);
const WORKER_NAME = "sentinel-atlas-worker";
const WORKER_VERSION = "1.4.0";
const PROXY_CACHE_MS = 60000;
const CACHE_MAX_ENTRIES = 64;
const CACHE_MAX_BYTES = 256 * 1024;
const CACHE_MAX_BODY_BYTES = 128 * 1024;
const MAX_RESPONSE_BYTES = 2 * 1024 * 1024;
const MAX_URL_LENGTH = 2048;
const UPSTREAM_TIMEOUT_MS = 10000;
const RETRY_ATTEMPTS = 3;
const RETRY_BASE_MS = 400;
const RATE_LIMIT_MAX = 120;
const RATE_WINDOW_MS = 60000;
const BREAKER_MAX_FAILURES = 5;
const BREAKER_WINDOW_MS = 60000;

// key -> { body, status, ct, ts, bytes } ; Map insertion order is used for eviction (oldest first)
const proxyCache = new Map();
const staleCache = new Map();
let cacheBytesNow = 0;
// key -> { start, count }
const rateBuckets = new Map();
// host -> { count, ts, until }
const hostFailures = new Map();

export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    if (url.pathname === "/api/worker/help" || url.pathname === "/api/worker/status") {
      if (request.method !== "GET" && request.method !== "HEAD") return json({ error: "method not allowed" }, 405, { Allow: "GET, HEAD" });
      return helpResponse();
    }
    if (url.pathname === "/api/proxy") {
      if (request.method !== "GET") return json({ error: "method not allowed" }, 405, { Allow: "GET" });
      if (url.toString().length > MAX_URL_LENGTH + 160) return json({ error: "request URL too long" }, 414);
      const origin = request.headers.get("origin");
      if (origin && origin !== url.origin) return json({ error: "cross-origin proxy use is not allowed" }, 403);
      const rl = rateLimit(request, url);
      if (!rl.ok) return json({ error: "rate limit exceeded", limit: RATE_LIMIT_MAX, windowSec: RATE_WINDOW_MS / 1000 }, 429, { "Retry-After": String(rl.retry) });
      return proxy(url, rl);
    }
    if (url.pathname.startsWith("/api/")) return json({ error: "not found" }, 404);
    const res = await env.ASSETS.fetch(request);
    const h = new Headers(res.headers);
    h.set("X-Content-Type-Options", "nosniff");
    h.set("X-Frame-Options", "DENY");
    h.set("Referrer-Policy", "strict-origin-when-cross-origin");
    h.set("Permissions-Policy", "geolocation=(self), microphone=(self), camera=(), payment=(), usb=()");
    h.set("Strict-Transport-Security", "max-age=31536000; includeSubDomains");
    h.set("Cross-Origin-Opener-Policy", "same-origin");
    h.set("Cross-Origin-Resource-Policy", "same-origin");
    h.set("X-Permitted-Cross-Domain-Policies", "none");
    h.set("Content-Security-Policy", "object-src 'none'; frame-ancestors 'none'");
    // The shell and the service worker must revalidate, so a new build reaches the user at once.
    if (url.pathname === "/" || url.pathname.endsWith(".html") || url.pathname === "/sw.js" || url.pathname === "/version.json") h.set("Cache-Control", "no-cache");
    return new Response(res.body, { status: res.status, statusText: res.statusText, headers: h });
  },
};

function json(data, status, extra) {
  const headers = {
    "Content-Type": "application/json; charset=utf-8",
    "Cache-Control": "no-store",
    "X-Content-Type-Options": "nosniff",
    "Content-Security-Policy": "default-src 'none'",
    "X-Sentinel-Worker": WORKER_NAME + "/" + WORKER_VERSION,
    ...(extra || {}),
  };
  return new Response(JSON.stringify(data), { status: status || 200, headers });
}

function clientKey(request, url) {
  const ip = request.headers.get("cf-connecting-ip") || "unknown";
  return ip + "|" + url.hostname;
}

function rateLimit(request, url) {
  const now = Date.now();
  if (rateBuckets.size > 5000) {
    for (const [k, v] of rateBuckets) {
      if (now - v.start >= RATE_WINDOW_MS) rateBuckets.delete(k);
    }
    if (rateBuckets.size > 20000) rateBuckets.clear();
  }
  const key = clientKey(request, url);
  let b = rateBuckets.get(key);
  if (!b || now - b.start >= RATE_WINDOW_MS) {
    b = { start: now, count: 0 };
    rateBuckets.set(key, b);
  }
  b.count++;
  const ok = b.count <= RATE_LIMIT_MAX;
  const retry = Math.max(1, Math.ceil((b.start + RATE_WINDOW_MS - now) / 1000));
  return { ok, remaining: Math.max(0, RATE_LIMIT_MAX - b.count), retry };
}

function cachePrune() {
  const now = Date.now();
  for (const [k, v] of proxyCache) {
    if (now - v.ts >= PROXY_CACHE_MS) {
      cacheBytesNow -= v.bytes;
      proxyCache.delete(k);
    }
  }
  for (const [k, v] of hostFailures) {
    if (now - v.ts > BREAKER_WINDOW_MS && (!v.until || v.until <= now)) hostFailures.delete(k);
  }
  if (cacheBytesNow < 0) cacheBytesNow = 0;
}

function cacheStats() {
  cachePrune();
  return {
    entries: proxyCache.size,
    bytes: cacheBytesNow,
    maxEntries: CACHE_MAX_ENTRIES,
    maxBytes: CACHE_MAX_BYTES,
    maxBodyBytes: CACHE_MAX_BODY_BYTES,
    ttlSec: PROXY_CACHE_MS / 1000,
  };
}

function cacheGet(key) {
  cachePrune();
  const hit = proxyCache.get(key);
  if (!hit) return null;
  if (Date.now() - hit.ts >= PROXY_CACHE_MS) {
    cacheBytesNow -= hit.bytes;
    proxyCache.delete(key);
    return null;
  }
  return hit;
}

function cacheSet(key, entry) {
  cachePrune();
  if (entry.bytes > CACHE_MAX_BODY_BYTES) return false;
  const old = proxyCache.get(key);
  if (old) { cacheBytesNow -= old.bytes; proxyCache.delete(key); }
  // Evict oldest until the entry fits the count and byte limits.
  while (proxyCache.size >= CACHE_MAX_ENTRIES || cacheBytesNow + entry.bytes > CACHE_MAX_BYTES) {
    const first = proxyCache.keys().next();
    if (first.done) break;
    const victim = proxyCache.get(first.value);
    cacheBytesNow -= victim.bytes;
    proxyCache.delete(first.value);
  }
  proxyCache.set(key, entry);
  cacheBytesNow += entry.bytes;
  return true;
}

function sanitizeContentType(ct) {
  const raw = String(ct || "").split(";")[0].trim().toLowerCase();
  if (/^(application\/(json|xml|rss\+xml|atom\+xml|x-rss\+xml)|text\/(plain|xml|html))$/.test(raw)) return ct;
  return "text/plain; charset=utf-8";
}

function breakerOpen(host) {
  const f = hostFailures.get(host);
  if (!f) return false;
  if (f.until && f.until > Date.now()) return true;
  return false;
}
function breakerFail(host) {
  const now = Date.now();
  const f = hostFailures.get(host);
  if (!f || now - f.ts > BREAKER_WINDOW_MS) {
    hostFailures.set(host, { count: 1, ts: now, until: 0 });
    return;
  }
  f.count++;
  if (f.count >= BREAKER_MAX_FAILURES) f.until = now + BREAKER_WINDOW_MS;
}

async function fetchWithTimeout(url) {
  const ctl = new AbortController();
  const timer = setTimeout(() => ctl.abort(), UPSTREAM_TIMEOUT_MS);
  try {
    return await fetch(url, {
      headers: { "User-Agent": "SentinelAtlas/1.4", Accept: "application/json,text/plain,application/xml,*/*" },
      redirect: "manual",
      signal: ctl.signal,
    });
  } finally {
    clearTimeout(timer);
  }
}

async function proxy(url, rl) {
  const target = url.searchParams.get("url");
  if (!target) return json({ error: "missing url" }, 400);
  if (target.length > MAX_URL_LENGTH) return json({ error: "target URL too long" }, 414);
  let u;
  try {
    u = new URL(target);
  } catch (e) {
    return json({ error: "bad url" }, 400);
  }
  if (u.username || u.password) return json({ error: "credentials in URL are not allowed" }, 400);
  if (u.protocol !== "https:" || !ALLOW.has(u.hostname)) return json({ error: "host not allowed" }, 403);
  if (u.port && u.port !== "443") return json({ error: "non-standard port is not allowed" }, 403);
  u.hash = "";
  const cacheKey = u.toString();
  const hit = cacheGet(cacheKey);
  if (hit) {
    return new Response(hit.body, {
      status: hit.status,
      headers: {
        "Content-Type": hit.ct,
        "Cache-Control": "public, max-age=30",
        "X-Content-Type-Options": "nosniff",
        "Content-Security-Policy": "default-src 'none'",
        "X-Sentinel-Cache": "HIT",
        "X-RateLimit-Remaining": String(rl.remaining),
        "X-Sentinel-Worker": WORKER_NAME + "/" + WORKER_VERSION,
      },
    });
  }
  if (breakerOpen(u.hostname)) return json({ error: "upstream temporarily unavailable" }, 503, { "Retry-After": "60", "X-RateLimit-Remaining": String(rl.remaining) });
  async function upstreamFetch(start) {
    let cur = start;
    let r = null;
    for (let hop = 0; hop <= 2; hop++) {
      r = await fetchWithTimeout(cur.toString());
      if (r.status >= 300 && r.status < 400) {
        const loc = r.headers.get("location");
        if (!loc) throw new Error("redirect without location");
        let next;
        try { next = new URL(loc, cur); } catch (e) { throw new Error("bad redirect"); }
        if (next.username || next.password || next.protocol !== "https:" || !ALLOW.has(next.hostname) || (next.port && next.port !== "443")) {
          const err = new Error("redirect host not allowed");
          err.status = 403;
          throw err;
        }
        cur = next;
        continue;
      }
      break;
    }
    if (!r || (r.status >= 300 && r.status < 400)) throw new Error("too many redirects");
    return { r, cur };
  }
  let result = null;
  let lastStatus = 0;
  let lastError = null;
  for (let attempt = 0; attempt < RETRY_ATTEMPTS; attempt++) {
    try {
      const got = await upstreamFetch(u);
      if (got.r.status >= 500 || got.r.status === 429) {
        lastStatus = got.r.status;
        lastError = new Error("upstream HTTP " + got.r.status);
      } else {
        result = got;
        break;
      }
    } catch (e) {
      lastError = e;
      if (e && e.status === 403) break;
    }
    if (attempt < RETRY_ATTEMPTS - 1) {
      await new Promise((res) => setTimeout(res, RETRY_BASE_MS * Math.pow(2, attempt)));
    }
  }
  if (!result) {
    breakerFail(u.hostname);
    const stale = staleCache.get(cacheKey);
    if (stale) {
      return new Response(stale.body, {
        status: 200,
        headers: {
          "Content-Type": stale.ct,
          "Cache-Control": "public, max-age=30",
          "X-Content-Type-Options": "nosniff",
          "Content-Security-Policy": "default-src 'none'",
          "X-Sentinel-Cache": "STALE",
          "X-RateLimit-Remaining": String(rl.remaining),
          "X-Sentinel-Worker": WORKER_NAME + "/" + WORKER_VERSION,
        },
      });
    }
    if (lastError && lastError.status === 403) return json({ error: "redirect host not allowed" }, 403, { "X-RateLimit-Remaining": String(rl.remaining) });
    if (lastStatus >= 500) return json({ error: "upstream temporarily unavailable" }, 503, { "Retry-After": "30", "X-RateLimit-Remaining": String(rl.remaining) });
    return json({ error: "fetch failed" }, 502, { "X-RateLimit-Remaining": String(rl.remaining) });
  }
  const r = result.r;
  if (r.status >= 500) breakerFail(u.hostname);
  else hostFailures.delete(u.hostname);
  const lenHeader = Number(r.headers.get("content-length") || 0);
  if (lenHeader > MAX_RESPONSE_BYTES) return json({ error: "upstream response too large" }, 502, { "X-RateLimit-Remaining": String(rl.remaining) });
  const body = await r.text();
  const bytes = new TextEncoder().encode(body).byteLength;
  if (bytes > MAX_RESPONSE_BYTES) return json({ error: "upstream response too large" }, 502, { "X-RateLimit-Remaining": String(rl.remaining) });
  const ct = sanitizeContentType(r.headers.get("content-type"));
  if (r.ok && bytes > 0) {
    const entry = { body, status: r.status, ct, ts: Date.now(), bytes };
    cacheSet(cacheKey, entry);
    staleCache.set(cacheKey, entry);
  }
  return new Response(body, {
    status: r.status,
    headers: {
      "Content-Type": ct,
      "Cache-Control": "public, max-age=60",
      "X-Content-Type-Options": "nosniff",
      "Content-Security-Policy": "default-src 'none'",
      "X-Sentinel-Cache": "MISS",
      "X-RateLimit-Remaining": String(rl.remaining),
      "X-Sentinel-Worker": WORKER_NAME + "/" + WORKER_VERSION,
    },
  });
}

function helpResponse() {
  return json({
    worker: WORKER_NAME,
    version: WORKER_VERSION,
    purpose: "Serve the static PWA, proxy allowlisted public feeds, apply cache limits, rate limits and defense headers.",
    endpoints: [
      { method: "GET", path: "/", purpose: "Static PWA assets (env.ASSETS)." },
      { method: "GET", path: "/api/proxy?url=<https-url>", purpose: "Fetch an allowlisted HTTPS host. No credentials, max 2 redirects, all hosts checked." },
      { method: "GET", path: "/api/worker/help", purpose: "This help and live limits document." },
    ],
    limits: {
      rateLimitMaxPerMinute: RATE_LIMIT_MAX,
      rateLimitScope: "per client IP and hostname, in memory per Worker isolate (not global)",
      cache: cacheStats(),
      proxyCacheTtlSec: PROXY_CACHE_MS / 1000,
      maxTargetUrlLength: MAX_URL_LENGTH,
      maxUpstreamResponseBytes: MAX_RESPONSE_BYTES,
      upstreamTimeoutSec: UPSTREAM_TIMEOUT_MS / 1000,
      maxRedirects: 2,
      circuitBreakerFailures: BREAKER_MAX_FAILURES,
      circuitBreakerWindowSec: BREAKER_WINDOW_MS / 1000,
    },
    allowedHosts: [...ALLOW].sort(),
    security: [
      "HTTPS only and exact hostname allowlist; host check repeated on every redirect hop.",
      "No credentials in target URLs and no non-standard ports.",
      "Only GET is allowed on /api/proxy; other methods get 405.",
      "Browser requests with a foreign Origin header get 403 (same-origin proxy only).",
      "Per-client rate limit: 120 requests per 60 seconds, with 429 and Retry-After.",
      "Proxy cache is limited to 64 entries and 256 KB total; bodies over 128 KB are not cached.",
      "Upstream fetch timeout 10 seconds and response size limit 2 MB.",
      "Upstream circuit breaker after 5 server failures in 60 seconds (503 for 60 seconds).",
      "Responses send nosniff and a restrictive Content-Security-Policy.",
      "App assets send X-Content-Type-Options, X-Frame-Options, Referrer-Policy, Permissions-Policy and HSTS.",
      "App assets send Cross-Origin-Opener-Policy, Cross-Origin-Resource-Policy and X-Permitted-Cross-Domain-Policies.",
      "App assets send object-src 'none' and frame-ancestors 'self' in a header CSP, on top of the page meta CSP.",
      "The shell, HTML pages, sw.js and version.json send Cache-Control no-cache so a new build reaches the user at once.",
    ],
    assistant: [
      "Ask about: cache, rate limit, security, allowed hosts, errors (400/403/405/414/429/502/503), deploy or help.",
      "The Worker has no LLM and no API key. The Worker Assistant in the app explains these rules and tests the live endpoint.",
      "Run the in-app Worker checks to verify 400 (missing url), 403 (blocked host), 405 (POST) and the help endpoint.",
    ],
  });
}
