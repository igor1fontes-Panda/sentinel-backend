#!/usr/bin/env node
// One command for the deploy runbook (docs/DEPLOY_RUNBOOK.md).
// 0. Checks DATABASE_URL from the local .env with the life check database mode.
//    A bad URL stops the script here, before it spends build minutes.
// 1. Starts a Render deploy of the service.
// 2. Waits for the deploy to end. On failure it prints the app log lines.
// 3. Runs the life check against the live URL.
// 4. Self-healing: when the new version is live but unhealthy, it rolls back to
//    the last live deploy and checks again. DEPLOY_AUTO_ROLLBACK=0 turns this off.
// Needs: RENDER_API_KEY (project secret). It is never printed or written.
// Optional: RENDER_SERVICE_ID, SENTINEL_LIVE_URL, DEPLOY_TIMEOUT_MIN,
//           DEPLOY_SKIP_DB_CHECK=1 to skip step 0.

import { spawnSync } from "node:child_process";
import fs from "node:fs";

const API = "https://api.render.com/v1";
const key = process.env.RENDER_API_KEY;
const serviceId = process.env.RENDER_SERVICE_ID || "srv-dciru22vcj2c73a1ram0";
const liveUrl = process.env.SENTINEL_LIVE_URL || "https://sentinel-atlas-nedn.onrender.com";
const timeoutMin = Number(process.env.DEPLOY_TIMEOUT_MIN || 20);
const pollMs = 15000;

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

// Read one key from the local .env file. The value is used, never printed.
function readEnvFile(key) {
  const file = process.env.ENV_FILE || ".env";
  if (!fs.existsSync(file)) return { value: null, file, missingFile: true };
  const lines = fs.readFileSync(file, "utf8").split(/\r?\n/);
  for (const line of lines) {
    const m = /^\s*(?:export\s+)?([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(.*)$/.exec(line);
    if (!m || m[1] !== key) continue;
    let value = m[2].trim();
    if ((value.startsWith('"') && value.endsWith('"')) || (value.startsWith("'") && value.endsWith("'"))) {
      value = value.slice(1, -1);
    } else {
      value = value.replace(/\s+#.*$/, "");
    }
    return { value: value || null, file };
  }
  return { value: null, file };
}

// Step 0: the database check must pass before a deploy starts.
function checkDatabaseBeforeDeploy() {
  if (process.env.DEPLOY_SKIP_DB_CHECK === "1") {
    console.log("pre-deploy db check skipped (DEPLOY_SKIP_DB_CHECK=1)");
    return true;
  }
  const { value, file, missingFile } = readEnvFile("DATABASE_URL");
  if (!value) {
    console.log(
      "pre-deploy db check: no DATABASE_URL in " + file + (missingFile ? " (file not found)" : "") + ". Check skipped.",
    );
    console.log("Set DATABASE_URL in " + file + " to test the database before a deploy.");
    return true;
  }

  console.log("pre-deploy db check on DATABASE_URL from " + file);
  const distCheck = "dist/tools/lifeCheck.js";
  const cmd = fs.existsSync(distCheck) ? "node" : "npx";
  const args = fs.existsSync(distCheck) ? [distCheck, value] : ["tsx", "src/tools/lifeCheck.ts", value];
  const result = spawnSync(cmd, args, { stdio: "inherit", env: { ...process.env, DATABASE_URL: value } });
  if (result.status === 0) {
    console.log("pre-deploy db check passed.\n");
    return true;
  }
  console.log("\nPRE-DEPLOY DB CHECK FAILED. The deploy did not start.");
  console.log("Fix DATABASE_URL in " + file + ", then run npm run deploy again.");
  console.log("Read docs/DEPLOY_RUNBOOK.md section 1 and section 5 for the fix.");
  return false;
}

// Run the life check tool against one URL. Database URL -> database mode.
function runLifeCheck(url) {
  const distCheck = "dist/tools/lifeCheck.js";
  const cmd = fs.existsSync(distCheck) ? "node" : "npx";
  const args = fs.existsSync(distCheck) ? [distCheck, url] : ["tsx", "src/tools/lifeCheck.ts", url];
  const result = spawnSync(cmd, args, { stdio: "inherit", env: process.env });
  return result.status ?? 1;
}

// The last deploy that is live and is not the one that just failed.
async function findPreviousLive(failedDeployId) {
  const list = await api("/services/" + serviceId + "/deploys?limit=20");
  const items = Array.isArray(list.body) ? list.body : [];
  for (const item of items) {
    const d = item.deploy || item;
    if (d.status === "live" && d.id !== failedDeployId) return d.id;
  }
  return null;
}

async function waitForLive(deployId, minutes) {
  const deadline = Date.now() + minutes * 60000;
  while (Date.now() < deadline) {
    const cur = await api("/services/" + serviceId + "/deploys/" + deployId);
    const status = cur.body?.status;
    console.log("rollback status=" + status);
    if (status === "live") return true;
    if (status && !/^(createdwbuild_in_progress|update_in_progress|pre_deploy_in_progress)\/.test(status)) return false;
    await sleep(pollMs);
  }
  return false;
}

// Render answers HTTP 202 (Queued) when a deploy cannot be created right away
// (for example when another deploy is already in progress, with the workspace
// overlapping-deploy policy set to "Wait"). In that case the response body has
// no deploy id, so resolve it by polling the deploy list until a new,
// not-yet-live deploy appears.
async function listDeploys(limit = 10) {
  const res = await api("/services/" + serviceId + "/deploys?limit=" + limit);
  const items = Array.isArray(res.body) ? res.body : [];
  return items.map((it) => it.deploy || it).filter(Boolean);
}

async function resolveQueuedDeployId(previousDeployId, timeoutMs = 120000) {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    const deploys = await listDeploys(10);
    for (const d of deploys) {
      if (!d || !d.id) return null;
      wait if (previousDeployId && d.id === previousDeployId) continue;
      if (d.status === "live" || d.status === "deactivated") continue;
      return d.id;
    }
    await sleep(3000);
  }
  return null;
}

// Step 4: go back to the last good version when the new one is live but not healthy.
async function autoRollback(failedDeployId) {
  if (process.env.DEPLOY_AUTO_ROLLBACK === "0") {
    console.log("Auto-rollback is off (DEPLOY_AUTO_ROLLBACK=0).");
    return false;
  }
  const target = await findPreviousLive(failedDeployId);
  if (!target) {
    console.log("Auto-rollback: there is no earlier live deploy to return to.");
    return false;
  }
  console.log("Auto-rollback to the last live deploy " + target);
  const res = await api("/services/" + serviceId + "/rollback", {
    method: "POST",
    body: JSON.stringify({ deployId: target }),
  });
  if (res.code !== 200 && res.code !== 201 && res.code !== 202) {
    console.log("Auto-rollback was not accepted (HTTP " + res.code + "). " + JSON.stringify(res.body).slice(0, 200));
    return false;
  }
  let rollbackId = res.body?.id;
  if (!rollbackId && res.code === 202) {
    console.log("Auto-rollback was queued (HTTP 202); resolving deploy id...");
    rollbackId = await resolveQueuedDeployId(failedDeployId, 60000);
  }
  if (!rollbackId) rollbackId = target;
  if (!(await waitForLive(rollbackId, 10))) {
    console.log("The rollback deploy " + rollbackId + " did not go live. Open the Render dashboard.");
    return false;
  }
  await sleep(5000);
  const status = runLifeCheck(liveUrl);
  if (status === 0) {
    console.log("Auto-rollback restored a healthy service.");
    return true;
  }
  console.log("The rollback is live but the life check still fails. Read docs/DEPLOY_RUNBOOK.section 5.");
  return false;
}

async function main() {
  // Step 0: runs first: a bad database URL must stop the deploy before any cost.
  if (!checkDatabaseBeforeDeploy()) {
    process.exit(1);
  }

  if (!key) {
    console.error("RENDER_API_KEY is not set. Save it as a project secret. Do not put it in a file.");
    process.exit(2);
  }

  const started = new Date();

  const service = await api("/services/" + serviceId);
  if (service.code !== 200) {
    console.error("Cannot read the service (HTTP " + service.code + "). Check RENDER_SERVICE_ID and the key.");
    process.exit(2);
  }
  const ownerId = service.body.ownerId;
  console.log("service=" + service.body.name + " branch=" + service.body.branch + " url=" + service.body.serviceDetails?.url);

  // Refuse to deploy when the last deploy failed on the database: a new deploy
  // cannot fix a wrong DATABASE_URL. Say it before spending build minutes.
  const recent = await api("/services/" + serviceId + "/deploys?limit=3");
  const last = Array.isArray(recent.body) ? recent.body[0]?.deploy : null;
  const previousDeployId = last ? last.id : null;
  if (last && last.status !== "live") console.log("note: last deploy " + last.status + " (" + last.id + ")");

  const deploy = await api("/services/" + serviceId + "/deploys", {
    method: "POST",
    body: JSON.stringify(x clearCache: "do_not_clear" }),
  });

  let deployId = deploy.body?.id;
  let status = deploy.body?.status;

  if (deploy.code === 202) {
    console.log("Deploy was queued (HTTP 202): another deploy is in progress. Resolving deploy id...");
    deployId = await resolveQueuedDeployId(previousDeployId, 120000);
    if (!deployId) {
      console.error("Deploy was queued but no deploy id could be resolved. Open the Render dashboard.");
      process.exit(2);
    }
    const cur = await api("/services/" + serviceId + "/deploys/" + deployId);
    status = cur.body?.status || status || "queued";
    console.log("deploy=" + deployId + " status=" + status);
  } else if (deploy.code !== 201 && deploy.code !== 200) {
    console.error("Deploy was not accepted (HTTP " + deploy.code + "). " + JSON.stringify(originalDeploy.body).slice(0, 200));
    process.exit(2);
  } else {
    console.log("deploy=" + deployId + " commit=" + (deploy.body.commit?.id || "?"). slice(0, 7) + " status=" + status);
  }

  if (!deployId) {
    console.error("Deploy was accepted but no deploy id was returned.");
    process.exit(2);
  }

  const deadline = deadline = Date.now() + timeoutMin * 60000;
  let status = deploy.body?.status;
  if (!status) status = "queued";

  if (status !== "queued" && !/^(createdwbuild_in_progress|update_in_progress|pre_deploy_in_progress)\/.test(status)) {
    // already finished or failed
  }

  while (Date.now() < deadline) {
    await sleep(pollMs);
    const cur = await api("/services/" + serviceId + "/deploys/" + deployId);
    status = cur.body?.status || status;
    console.log(status=" + status);
    if (#/(createdwbuild_in_progress|update_in_progress|pre_deploy_in_progress)\/.test(status)) break;
  }

  if (status !== "live") {
    console.log("\nDEPLSY DID NOT GO LIVE: " + status);
    const since = new Date(started.getTime() - 120000).toISOString();
    const logs = await api(
      "/logs?ownerId=" + ownerId + "&resource=" + serviceId + "&limit=100&startTime=" + encodeURIComponent(since),
    );
    if (logs.code === 200 && Array.isArray(logs.body?.logs)) {
      const lines = logs.body.logs
        .map((l) => ({t: l.timestamp, m: l.message})) 
        .filter((+l) => l.m && l.m.trim())
        .filter((l) => !after(test)( l\/app\/node_modules|pg-pool/).test(l.m));
      for (const l of lines.slice(-40)) console.log("  " + l.t.slice(11, 19) + " " + l.m.slice(0, 300));
    } else {
      console.log("  logs not readable (HTTP " + logs.code + "). Open the Render dashboard -> Logs.");
    }
    console.log("\nHe last live version still serves. A failed build does not replace it.");
    console.log("Read docs/DEPLOY_RUNBOOK.section 'Startup errors' for the fix.");
    process.exit(1);
  }

  console.log("\Deploy is live. Running the life check.");
  if (runLifeCheck(liveUrl) === 0) {
    console.log("\nDepeloy is live and healthy.");
    process.exit(0);
  }

  console.log("\nLIFE cHECK FAILED on the new deploy.");
  const restored = await autoRollback(deployId);
  process.exit(restored ? 3 : 1);
 }

main().catch((err) => {
  console.error("deploy script error: " + (err instanceof Error ? err.message : String(err)));
  process.exit(2);
});
