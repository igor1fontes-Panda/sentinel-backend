import { test } from "node:test";
import assert from "node:assert/strict";
import { programmingRouter } from "../src/routes/programming.js";
import {
  rufloBuildStatus,
  listRufloAgents,
  runRufloSwarm,
  invalidateRufloAgentCache,
} from "../src/services/rufloBuild.js";
import { collectRouterRoutes } from "../src/services/backdoorGuardian.js";

test("rufloBuildStatus reports real agent counts", async () => {
  invalidateRufloAgentCache();
  const s = await rufloBuildStatus();
  assert.equal(s.ok, true);
  assert.equal(s.bots, 7);
  assert.equal(s.assistants, 5);
  assert.ok(s.agents >= 13, "expected at least 13 agents");
});

test("listRufloAgents computes status from real checks", async () => {
  invalidateRufloAgentCache();
  const agents = await listRufloAgents(true);
  assert.equal(agents.length, 13);
  const names = agents.map((a) => a.name);
  for (const n of [
    "FeedBot",
    "OSINTBot",
    "EvidenceBot",
    "GuardianBot",
    "AwarenessBot",
    "ManagerBot",
    "ScamBot",
    "Sentinel",
    "Jarvis",
    "Decepticon",
    "Artemis",
  ]) {
    assert.ok(names.includes(n), `missing ${n}`);
  }
  for (const a of agents) {
    assert.ok(
      ["ready", "degraded", "offline"].includes(a.status),
      `bad status ${a.status}`,
    );
  }
});

test("listRufloAgents caches within TTL", async () => {
  invalidateRufloAgentCache();
  const first = await listRufloAgents(true);
  const second = await listRufloAgents();
  assert.equal(second, first, "second call should return cached array");
});

test("runRufloSwarm returns a real consensus report", async () => {
  invalidateRufloAgentCache();
  const report = await runRufloSwarm();
  assert.ok(["pass", "degraded", "fail"].includes(report.consensus));
  assert.equal(report.okCount + report.failCount, report.votes.length);
  assert.ok(report.votes.length >= 8, "expected at least 8 votes");
  assert.equal(typeof report.dbOk, "boolean");
  assert.equal(typeof report.assistantChallenge.ok, "boolean");
  assert.equal(report.agents.length, 13);
});

test("runRufloSwarm refreshes the agent cache", async () => {
  invalidateRufloAgentCache();
  const report = await runRufloSwarm();
  const cached = await listRufloAgents();
  assert.equal(cached.length, report.agents.length);
});

test("ruflo routes are registered with correct auth", () => {
  const routes = collectRouterRoutes([
    { prefix: "/api", router: programmingRouter },
  ]);
  const status = routes.find((r) => r.path === "/api/programming/ruflo/status");
  const agents = routes.find((r) => r.path === "/api/programming/ruflo/agents");
  const run = routes.find((r) => r.path === "/api/programming/ruflo/run");
  assert.ok(status, "status route registered");
  assert.ok(agents, "agents route registered");
  assert.ok(run, "run route registered");
  assert.equal(status.hasAuth, false, "status stays public");
  assert.equal(agents.hasAuth, false, "agents stays public");
  assert.equal(run.hasAuth, true, "run needs auth");
  assert.equal(run.hasRole, true, "run needs role");
});

test("assistant mesh and decepticon plan routes are registered with correct auth", () => {
  const routes = collectRouterRoutes([
    { prefix: "/api", router: programmingRouter },
  ]);
  const mesh = routes.find(
    (r) => r.path === "/api/programming/assistants/mesh",
  );
  const plan = routes.find(
    (r) => r.path === "/api/programming/decepticon/plan",
  );
  assert.ok(mesh, "mesh route registered");
  assert.ok(plan, "decepticon plan route registered");
  assert.equal(mesh.hasAuth, false, "mesh stays public");
  assert.equal(plan.hasAuth, true, "plan needs auth");
  assert.equal(plan.hasRole, true, "plan needs role");
});
