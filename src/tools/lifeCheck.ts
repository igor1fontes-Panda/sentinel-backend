// Life check for a running backend. It asks the real URL and prints real answers.
// Run: npm run life-check -- <base-url>
// Default URL: SENTINEL_LIVE_URL, then the Render URL.
// Exit code 0 means: /api/health answers, db is true, and search returns results.

const DEFAULT_URL = "https://sentinel-atlas-nedn.onrender.com";
const base = (process.argv[2] || process.env.SENTINEL_LIVE_URL || DEFAULT_URL).replace(/\/+$/, "");
const attempts = Number(process.env.LIFE_CHECK_ATTEMPTS ?? 3);
const waitMs = Number(process.env.LIFE_CHECK_WAIT_MS ?? 20000);
const timeoutMs = Number(process.env.LIFE_CHECK_TIMEOUT_MS ?? 90000);

type Health = {
  status?: string;
  version?: string;
  db?: boolean;
  dbConfigured?: boolean;
  jwtConfigured?: boolean;
  missingEnv?: string[];
};

type Result = { title?: string; url?: string; source?: string };
type Search = {
  ok?: boolean;
  results?: Result[];
  providers?: { name: string; ok: boolean; count: number; note?: string }[];
};

const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));

async function getJson<T>(path: string): Promise<{ code: number; body: T | null; error?: string }> {
  const url = base + path;
  const ctrl = new AbortController();
  const timer = setTimeout(() => ctrl.abort(), timeoutMs);
  try {
    const res = await fetch(url, { signal: ctrl.signal, headers: { accept: "application/json" } });
    const text = await res.text();
    try {
      return { code: res.status, body: JSON.parse(text) as T };
    } catch {
      return { code: res.status, body: null, error: "answer is not JSON: " + text.slice(0, 120) };
    }
  } catch (err) {
    const msg = err instanceof Error ? err.message : String(err);
    return { code: 0, body: null, error: msg };
  } finally {
    clearTimeout(timer);
  }
}

async function checkOnce(): Promise<boolean> {
  console.log("LIFE CHECK " + base);
  let good = true;

  const health = await getJson<Health>("/api/health");
  if (health.code !== 200 || !health.body) {
    console.log("FAIL health code=" + health.code + (health.error ? " error=" + health.error : ""));
    return false;
  }
  const h = health.body;
  console.log(
    "health status=" +
      h.status +
      " version=" +
      (h.version ?? "?") +
      " db=" +
      h.db +
      " dbConfigured=" +
      h.dbConfigured +
      " jwtConfigured=" +
      h.jwtConfigured,
  );
  if (h.missingEnv?.length) console.log("  missingEnv=" + h.missingEnv.join(","));
  if (h.db !== true) {
    console.log("FAIL db is not true. Fix DATABASE_URL on the host.");
    good = false;
  }

  const search = await getJson<Search>("/api/programming/search?q=test&limit=3");
  if (search.code !== 200 || !search.body) {
    console.log("FAIL search code=" + search.code + (search.error ? " error=" + search.error : ""));
    return false;
  }
  const s = search.body;
  const results = s.results ?? [];
  console.log("search ok=" + s.ok + " results=" + results.length);
  for (const p of s.providers ?? []) {
    console.log("  provider=" + p.name + " ok=" + p.ok + " count=" + p.count + (p.note ? " note=" + p.note : ""));
  }
  for (const r of results.slice(0, 3)) {
    console.log("  result=" + (r.source ?? "?") + " | " + (r.title ?? "?") + " | " + (r.url ?? "?"));
  }
  if (s.ok !== true || results.length === 0) {
    console.log("FAIL search returned no results.");
    good = false;
  }

  return good;
}

const run = async () => {
  for (let i = 1; i <= attempts; i++) {
    if (i > 1) console.log("retry " + i + "/" + attempts);
    if (await checkOnce()) {
      console.log("LIFE CHECK PASSED");
      process.exit(0);
    }
    if (i < attempts) await sleep(waitMs);
  }
  console.log("LIFE CHECK FAILED");
  process.exit(1);
};

run();
