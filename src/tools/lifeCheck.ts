// Life check for a running backend. It asks the real URL and prints real answers.
// Run: npm run life-check -- <base-url>
// Default URL: SENTINEL_LIVE_URL, then the Render URL.
// Exit code 0 means: /api/health answers, db is true, and search returns results.
//
// Database check. Give a postgres URL to test a database directly:
// Run: npm run life-check -- <DATABASE_URL>
// Exit code 0 means: the URL connects and the database answers a query.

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

// A postgres URL means a database check, not a server check.
const isDbUrl = (value: string) => /^postgres(ql)?:\/\//i.test(value);

function dbTarget(url: string): string {
  try {
    const u = new URL(url);
    return u.hostname + (u.port ? ":" + u.port : "") + u.pathname;
  } catch {
    return "unparsable URL";
  }
}

// Check a database URL directly with the same driver the server uses.
async function checkDatabase(url: string): Promise<boolean> {
  console.log("DB CHECK " + dbTarget(url));
  const { Pool } = await import("pg");
  const pool = new Pool({
    connectionString: url,
    max: 1,
    connectionTimeoutMillis: 15000,
    query_timeout: 15000,
  });
  try {
    const one = await pool.query("SELECT 1 AS ok");
    console.log("connect ok rows=" + one.rowCount);
    const tables = await pool.query<{ n: string }>(
      "SELECT count(*)::text AS n FROM information_schema.tables WHERE table_schema='public'",
    );
    console.log("public tables=" + (tables.rows[0]?.n ?? "?"));
    console.log("DB CHECK PASSED");
    return true;
  } catch (err) {
    const e = err as { code?: string; message?: string };
    console.log("FAIL db code=" + (e.code ?? "?") + " error=" + (e.message ?? String(err)));
    if (e.code === "28P01") console.log("Fix: the password is wrong. Copy the current URL from Neon.");
    if (e.code === "ENOTFOUND" || /ENOTFOUND/.test(e.message ?? ""))
      console.log("Fix: the host does not exist. Use the host of the live Neon project.");
    console.log("DB CHECK FAILED");
    return false;
  } finally {
    await pool.end().catch(() => undefined);
  }
}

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
  if (isDbUrl(base)) {
    process.exit((await checkDatabase(base)) ? 0 : 1);
  }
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
