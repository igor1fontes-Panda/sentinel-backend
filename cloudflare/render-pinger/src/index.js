// Cloudflare Worker that keeps the free Render backend awake.
// It runs every 10 minutes (see wrangler.toml), calls /api/health, and accepts
// only HTTP 200 with status "ok" and db true. A 502 or any other failure is
// retried, because the free Render instance answers 502 while it boots.

const DEFAULT_TARGET_URL = "https://sentinel-atlas-nedn.onrender.com/api/health";
const REQUEST_TIMEOUT_MS = 20000;
const DEFAULT_ATTEMPTS = 12; // about 2 minutes of retries plus request time
const DEFAULT_RETRY_DELAY_MS = 10000;

function wait(ms) {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

export async function checkHealth(url, fetchImpl = fetch) {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), REQUEST_TIMEOUT_MS);
  try {
    const res = await fetchImpl(url, {
      method: "GET",
      headers: {
        accept: "application/json",
        "user-agent": "sentinel-render-pinger/1.0",
      },
      signal: controller.signal,
    });
    let body = null;
    try {
      body = await res.json();
    } catch {
      // Render answers 502 with an HTML page, so the body may not be JSON.
    }
    const status = body && typeof body === "object" ? body.status : undefined;
    const db = body && typeof body === "object" ? body.db : undefined;
    const ok = res.status === 200 && status === "ok" && db === true;
    return {
      ok,
      http: res.status,
      status: typeof status === "string" ? status : null,
      db: typeof db === "boolean" ? db : null,
    };
  } catch (err) {
    return {
      ok: false,
      http: 0,
      status: null,
      db: null,
      error: err instanceof Error ? err.message : String(err),
    };
  } finally {
    clearTimeout(timer);
  }
}

export async function pingWithRetry(env = {}, deps = {}) {
  const fetchImpl = deps.fetchImpl || fetch;
  const sleepImpl = deps.sleepImpl || wait;
  const log = deps.log || ((line) => console.log(line));
  const url = env.TARGET_URL || DEFAULT_TARGET_URL;
  const rawAttempts = Number(env.PING_ATTEMPTS);
  const attempts = Number.isInteger(rawAttempts) && rawAttempts > 0 ? rawAttempts : DEFAULT_ATTEMPTS;
  const rawDelay = Number(env.PING_RETRY_DELAY_MS);
  const retryDelayMs = Number.isFinite(rawDelay) && rawDelay > 0 ? rawDelay : DEFAULT_RETRY_DELAY_MS;

  let last = null;
  for (let i = 1; i <= attempts; i++) {
    last = await checkHealth(url, fetchImpl);
    const errorPart = last.error ? ` error=${last.error}` : "";
    log(
      `attempt ${i}/${attempts}: HTTP ${last.http} status=${last.status ?? "none"} db=${String(last.db)}${errorPart}`,
    );
    if (last.ok) return { ok: true, attempts: i, last };
    if (i < attempts) await sleepImpl(retryDelayMs);
  }
  return { ok: false, attempts, last };
}

export default {
  async scheduled(event, env) {
    const result = await pingWithRetry(env);
    const last = result.last || {};
    const summary = `HTTP ${last.http} status=${last.status ?? "none"} db=${String(last.db)}`;
    if (!result.ok) {
      throw new Error(
        `Backend health check failed after ${result.attempts} attempts: ${summary}`,
      );
    }
    console.log(
      `Backend is healthy after ${result.attempts} attempt(s): HTTP 200 status=ok db=true (cron ${event.cron})`,
    );
  },

  // Open the Worker URL in a browser to run one health check and see the result.
  async fetch(_request, env) {
    const result = await checkHealth(env.TARGET_URL || DEFAULT_TARGET_URL);
    return new Response(JSON.stringify(result, null, 2), {
      status: result.ok ? 200 : 503,
      headers: {
        "content-type": "application/json; charset=utf-8",
        "cache-control": "no-store",
      },
    });
  },
};
