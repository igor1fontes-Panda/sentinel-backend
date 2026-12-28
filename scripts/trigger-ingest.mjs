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

const res = await fetch(`${base}/api/feeds/ingest`, {
  method: "POST",
  headers: { Authorization: `Bearer ${token}`, "content-type": "application/json" },
  body: "{}",
  signal: AbortSignal.timeout(240000),
});
const text = await res.text();
console.log(`HTTP ${res.status}`);
console.log(text);
if (!res.ok) process.exit(1);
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
