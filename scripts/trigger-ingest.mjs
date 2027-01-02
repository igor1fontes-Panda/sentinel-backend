#!/usr/bin/env node
// Calls POST /api/feeds/ingest on the live backend with an admin JWT signed
// with JWT_SECRET (HS256). Needs SENTINEL_URL and JWT_SECRET in the environment.
// The backend also ingests on its own schedule (INGEST_INTERVAL_MIN); this script
// lets the GitHub Actions cron trigger the same route explicitly.
import { createHmac } from "node:crypto";

const base = (process.env.SENTINEL_URL || "https://sentinel-atlas-nedn.onrender.com").replace(/\/$/, "");
const secret = process.env.JWT_SECRET;
if (!secret) {
  console.error("JWT_SECRET is not set");
  process.exit(2);
}

function b64url(value) {
  return Buffer.from(value).toString("base64url");
}

const now = Math.floor(Date.now() / 1000);
const header = b64url(JSON.stringify({ alg: "HS256", typ: "JWT" }));
const payload = b64url(
  JSON.stringify({
    id: "00000000-0000-4000-8000-000000000000",
    email: "ingest-scheduler@sentinel-atlas.local",
    role: "admin",
    iat: now,
    exp: now + 600,
  }),
);
const signature = createHmac("sha256", secret).update(`${header}.${payload}`).digest("base64url");
const token = `${header}.${payload}.${signature}`;

// The free Render instance can fall asleep again between the health check and
// this call. Treat 502/503/504 and network errors as "still waking": poll again
// about 2 s apart, because Render often sends instant 502s without starting the
// service while requests are far apart. A held request can take up to 240 s.
// Fail at once on any other non-2xx answer (for example 401 or 500), and fail
// when the 420 s (7 minutes) deadline ends.
const INGEST_DEADLINE_MS = 420_000;
const deadline = Date.now() + INGEST_DEADLINE_MS;
const retryDelayMs = 2_000;
let attempt = 0;
let lastError = "no attempt made";
let res = null;
let text = "";

while (Date.now() < deadline) {
  attempt += 1;
  const remaining = deadline - Date.now();
  const timeout = Math.max(1_000, Math.min(240_000, remaining));
  try {
    const current = await fetch(`${base}/api/feeds/ingest`, {
      method: "POST",
      headers: { Authorization: `Bearer ${token}`, "content-type": "application/json" },
      body: "{}",
      signal: AbortSignal.timeout(timeout),
    });
    const currentText = await current.text();
    if (current.ok) {
      res = current;
      text = currentText;
      break;
    }
    lastError = `HTTP ${current.status} ${currentText.slice(0, 300)}`;
    if (![502, 503, 504].includes(current.status)) {
      console.log(`HTTP ${current.status}`);
      console.log(currentText);
      console.error(`Ingestion failed with HTTP ${current.status}: ${currentText.slice(0, 500)}`);
      process.exit(1);
    }
  } catch (err) {
    lastError = `network error: ${err?.message || String(err)}`;
  }
  console.log(
    `ingest attempt ${attempt}: ${lastError} - backend still waking, retry in ${Math.round(retryDelayMs / 1000)}s`,
  );
  if (Date.now() + retryDelayMs >= deadline) break;
  await new Promise((resolve) => setTimeout(resolve, retryDelayMs));
}

if (!res) {
  console.error(
    `Ingestion failed: backend did not answer within 420s (7 minutes) after ${attempt} attempts; last error: ${lastError}`,
  );
  process.exit(1);
}

console.log(`HTTP ${res.status}`);
console.log(text);
let body;
try {
  body = JSON.parse(text);
} catch {
  console.error("Response is not JSON");
  process.exit(1);
}
const results = Array.isArray(body.results) ? body.results : [];
const failed = results.filter((r) => r.error);
for (const r of results) {
  console.log(`${r.feed}: inserted=${r.inserted} skipped=${r.skipped}${r.error ? " error=" + r.error : ""}`);
}
if (failed.length) {
  console.error("Some feeds failed: " + failed.map((r) => `${r.feed}: ${r.error}`).join("; "));
  process.exit(1);
}
