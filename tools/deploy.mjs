#!/usr/bin/env node
// One command for the deploy runbook (docs/DEPLOY_RUNBOOK.md).
// 1. Starts a Render deploy of the service.
// 2. Waits for the deploy to end. On failure it prints the app log lines.
// 3. Runs the life check against the live URL.
// Needs: RENDER_API_KEY (project secret). It is never printed or written.
// Optional: RENDER_SERVICE_ID, SENTINEL_LIVE_URL, DEPLOY_TIMEOUT_MIN.

import { spawnSync } from "node:child_process";
import fs from "node:fs";

const API = "https://api.render.com/v1";
const key = process.env.RENDER_API_KEY;
const serviceId = process.env.RENDER_SERVICE_ID || "srv-dciru22vcj2c73a1ram0";
const liveUrl = process.env.SENTINEL_LIVE_URL || "https://sentinel-atlas-nedn.onrender.com";
const timeoutMin = Number(process.env.DEPLOY_TIMEOUT_MIN || 20);
const pollMs = 15000;

if (!key) {
  console.error("RENDER_API_KEY is not set. Save it as a project secret. Do not put it in a file.");
  process.exit(2);
}

const headers = { authorization: "Bearer " + key, "content-type": "application/json", accept: "application/json" };

async function api(path, init = {}) {
  const res = await fetch(API + path, { ...init, headers });
  const text = await res.text();
  let body = null;
  try {
    body = text ? JSON.parse(text) : null;
  } catch {
    body = text;
  }
  return { code: res.status, body };
}

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

async function main() {
  const started = new Date();

  const service = await api("/services/" + serviceId);
  if (service.code !== 200) {
    console.error("Cannot read the service (HTTP " + service.code + "). Check RENDER_SERVICE_ID and the key.");
    process.exit(2);
  }
  const ownerId = service.body.ownerId;
  console.log("service=" + service.body.name + " branch=" + service.body.branch + " url=" + service.body.serviceDetails?.url);

  const recent = await api("/services/" + serviceId + "/deploys?limit=3");
  const last = Array.isArray(recent.body) ? recent.body[0]?.deploy : null;
  if (last && last.status !== "live") console.log("note: last deploy " + last.status + " (" + last.id + ")");

  const deploy = await api("/services/" + serviceId + "/deploys", {
    method: "POST",
    body: JSON.stringify({ clearCache: "do_not_clear" }),
  });
  if (deploy.code !== 201 && deploy.code !== 200) {
    console.error("Deploy was not accepted (HTTP " + deploy.code + "). " + JSON.stringify(deploy.body).slice(0, 200));
    process.exit(2);
  }
  const deployId = deploy.body.id;
  console.log("deploy=" + deployId + " commit=" + (deploy.body.commit?.id || "?").slice(0, 7) + " status=" + deploy.body.status);

  const deadline = Date.now() + timeoutMin * 60000;
  let status = deploy.body.status;
  while (Date.now() < deadline) {
    await sleep(pollMs);
    const cur = await api("/services/" + serviceId + "/deploys/" + deployId);
    status = cur.body?.status || status;
    console.log("status=" + status);
    if (!/^(created|build_in_progress|update_in_progress|pre_deploy_in_progress)$/.test(status)) break;
  }

  if (status !== "live") {
    console.log("\nDEPLOY DID NOT GO LIVE: " + status);
    const since = new Date(started.getTime() - 120000).toISOString();
    const logs = await api(
      "/logs?ownerId=" + ownerId + "&resource=" + serviceId + "&limit=100&startTime=" + encodeURIComponent(since),
    );
    if (logs.code === 200 && Array.isArray(logs.body?.logs)) {
      const lines = logs.body.logs
        .map((l) => ({ t: l.timestamp, m: l.message }))
        .filter((l) => l.m && l.m.trim())
        .filter((l) => !/at \/app\/node_modules|pg-pool/.test(l.m));
      for (const l of lines.slice(-40)) console.log("  " + l.t.slice(11, 19) + " " + l.m.slice(0, 300));
    } else {
      console.log("  logs not readable (HTTP " + logs.code + "). Open the Render dashboard -> Logs.");
    }
    console.log("\nRead docs/DEPLOY_RUNBOOK.md section 'Startup errors' for the fix.");
    process.exit(1);
  }

  console.log("\nDeploy is live. Running the life check.");
  const distCheck = "dist/tools/lifeCheck.js";
  const cmd = fs.existsSync(distCheck) ? "node" : "npx";
  const args = fs.existsSync(distCheck) ? [distCheck, liveUrl] : ["tsx", "src/tools/lifeCheck.ts", liveUrl];
  const check = spawnSync(cmd, args, { stdio: "inherit", env: process.env });
  process.exit(check.status ?? 1);
}

main().catch((err) => {
  console.error("deploy script error: " + (err instanceof Error ? err.message : String(err)));
  process.exit(2);
});
