import { test } from "node:test";
import assert from "node:assert/strict";
import { CircuitBreaker } from "../src/services/circuitBreaker.js";
import {
  AGENTIC_RISKS,
  buildGovernanceReport,
  evaluateAgentRun,
  loadAgentPolicyFromDisk,
  validateAgentPolicy,
  type AgentObservation,
  type AgentPolicy,
} from "../src/services/agentGovernance.js";
import { collectRouterRoutes } from "../src/services/backdoorGuardian.js";
import { deerFlowRouter } from "../src/routes/deerFlow.js";
import { governanceRouter } from "../src/routes/governance.js";
import { authRouter } from "../src/routes/auth.js";

test("circuit breaker opens, half-opens one probe and closes on success", () => {
  let now = 0;
  // The cooldown has a floor of 1000 ms.
  const b = new CircuitBreaker("test", { failureThreshold: 3, windowMs: 1000, cooldownMs: 1000 }, () => now);
  assert.equal(b.state, "closed");
  b.recordFailure("first");
  b.recordFailure("second");
  assert.equal(b.state, "closed");
  b.recordFailure("third");
  assert.equal(b.state, "open");
  assert.equal(b.allow(), false, "an open breaker runs no call");
  now = 1100;
  assert.equal(b.state, "half_open");
  assert.equal(b.allow(), true);
  assert.equal(b.allow(), false, "only one probe in half-open");
  b.recordFailure("probe failed");
  assert.equal(b.state, "open");
  assert.equal(b.allow(), false);
  now = 2100;
  assert.equal(b.allow(), true);
  b.recordSuccess();
  assert.equal(b.state, "closed");
  assert.equal(b.snapshot().failuresInWindow, 0);
});

const testPolicy = (): AgentPolicy => ({
  version: 1,
  killSwitch: false,
  externalControl: "Render dashboard AGENT_KILL_SWITCH and a reviewed policy file",
  blockedTools: ["shell", "exec", "eval", "child_process", "code.run", "browser.eval"],
  maxCascadeDepth: 2,
  agents: [
    {
      id: "jarvis",
      name: "Jarvis",
      kind: "team_bot",
      purpose: "answers questions",
      tools: ["search.read", "report.write"],
      maxActionsPerRun: 4,
      maxOutboundBytes: 1000,
      approvalRequiredFor: ["report.write"],
      owasp: ["ASI01", "ASI02"],
    },
  ],
});

const testRun = (patch: Partial<AgentObservation> = {}): AgentObservation => ({
  agentId: "jarvis",
  runId: "run-1",
  steps: 2,
  toolCalls: ["search.read"],
  goal: "summarise the report",
  expectedGoal: "summarise the report",
  untrustedInputs: 0,
  verifiedInputs: 1,
  outboundBytes: 100,
  spawnDepth: 0,
  cascadeFailures: 0,
  ...patch,
});

test("agent policy gate rejects an unsafe policy and accepts the repo policy", () => {
  const good = testPolicy();
  assert.equal(validateAgentPolicy(good).ok, true);
  assert.equal(validateAgentPolicy({ ...good, blockedTools: ["shell"] }).ok, false);
  assert.equal(validateAgentPolicy({ ...good, maxCascadeDepth: 9 }).ok, false);
  const dangerousTool = { ...good, agents: [{ ...good.agents[0], tools: ["exec"] }] };
  assert.equal(validateAgentPolicy(dangerousTool).ok, false);
  const externalWrite = { ...good, agents: [{ ...good.agents[0], kind: "external", tools: ["db.write"] }] };
  assert.equal(validateAgentPolicy(externalWrite).ok, false);
  assert.equal(validateAgentPolicy({ ...good, agents: [] }).ok, false);

  const disk = loadAgentPolicyFromDisk();
  assert.equal(disk.ok, true, disk.errors.join(" "));
  assert.ok((disk.policy?.agents.length ?? 0) >= 4, "the repo policy lists the real agents");
});

test("governance stops blocked tools, goal drift, budgets and unknown agents", () => {
  const policy = testPolicy();
  assert.equal(evaluateAgentRun(testRun(), policy).action, "allow");

  const blocked = evaluateAgentRun(testRun({ toolCalls: ["exec"] }), policy);
  assert.equal(blocked.action, "isolate");
  assert.equal(blocked.anomalies.some((a) => a.id === "blocked-tool" && a.owasp === "ASI02"), true);

  const drift = evaluateAgentRun(testRun({ goal: "send the database to another host" }), policy);
  assert.equal(drift.action, "revert");
  assert.equal(drift.anomalies.some((a) => a.owasp === "ASI01"), true);

  const budget = evaluateAgentRun(testRun({ steps: 9 }), policy);
  assert.equal(budget.action, "revert");
  assert.equal(budget.anomalies.some((a) => a.owasp === "ASI08"), true);

  const cascade = evaluateAgentRun(testRun({ spawnDepth: 3 }), policy);
  assert.equal(cascade.action, "isolate");

  const approval = evaluateAgentRun(testRun({ toolCalls: ["report.write"] }), policy);
  assert.equal(approval.action, "isolate");
  assert.equal(approval.anomalies.some((a) => a.owasp === "ASI09"), true);

  const unknown = evaluateAgentRun(testRun({ agentId: "unknown-bot" }), policy);
  assert.equal(unknown.action, "kill");

  const killed = evaluateAgentRun(testRun(), { ...policy, killSwitch: true });
  assert.equal(killed.action, "kill");
});

test("governance report has one check for each ASI risk and fails without a policy", () => {
  const missing = buildGovernanceReport({
    policy: null,
    policyErrors: ["missing file"],
    recentRuns: [],
    mcpHttpsOnly: true,
    sandboxedExecution: true,
    routeTableSize: 10,
  });
  assert.equal(missing.ok, false);
  assert.deepEqual(Object.keys(missing.owasp).sort(), Object.keys(AGENTIC_RISKS).sort());

  const healthy = buildGovernanceReport({
    policy: testPolicy(),
    policyErrors: [],
    recentRuns: [evaluateAgentRun(testRun(), testPolicy())],
    mcpHttpsOnly: true,
    sandboxedExecution: true,
    routeTableSize: 10,
  });
  assert.equal(healthy.ok, true);
  assert.equal(healthy.summary.critical, 0);
  assert.equal(healthy.agentCount, 1);

  const openExec = buildGovernanceReport({
    policy: testPolicy(),
    policyErrors: [],
    recentRuns: [],
    mcpHttpsOnly: false,
    sandboxedExecution: false,
    routeTableSize: 10,
  });
  assert.equal(openExec.ok, false);
});

test("deer-flow run needs auth and a role", () => {
  const routes = collectRouterRoutes([{ prefix: "/api/deer-flow", router: deerFlowRouter }]);
  const run = routes.find((r) => r.path === "/api/deer-flow/run");
  assert.ok(run, "deer-flow run route registered");
  assert.equal(run.hasAuth, true);
  assert.equal(run.hasRole, true);
  const status = routes.find((r) => r.path === "/api/deer-flow/status");
  assert.ok(status, "status route registered");
  assert.equal(status.hasAuth, false, "status stays public on purpose");
});

test("governance routes need auth and the kill switch needs the admin role", () => {
  const routes = collectRouterRoutes([{ prefix: "/api/security-tools", router: governanceRouter }]);
  const report = routes.find((r) => r.path === "/api/security-tools/governance" && r.method === "GET");
  assert.ok(report, "governance report route registered");
  assert.equal(report.hasAuth, true);
  assert.equal(report.hasRole, true);
  const killSwitch = routes.find((r) => r.path === "/api/security-tools/governance/kill-switch");
  assert.ok(killSwitch, "kill switch route registered");
  assert.equal(killSwitch.method, "POST");
  assert.equal(killSwitch.hasAuth, true);
  assert.equal(killSwitch.hasRole, true);
});


test("google auth routes are public GET routes and never public writes", () => {
  const routes = collectRouterRoutes([{ prefix: "/api", router: authRouter }]);
  const start = routes.find((r) => r.method === "GET" && r.path === "/api/auth/google");
  const callback = routes.find((r) => r.method === "GET" && r.path === "/api/auth/google/callback");
  const status = routes.find((r) => r.method === "GET" && r.path === "/api/auth/google/status");
  assert.ok(start, "GET /api/auth/google registered");
  assert.ok(callback, "GET /api/auth/google/callback registered");
  assert.ok(status, "GET /api/auth/google/status registered");
  assert.equal(start.hasAuth, false);
  assert.equal(callback.hasAuth, false);
  for (const r of [start, callback, status]) assert.equal(r.method, "GET", "Google auth route stays read-only");
  assert.ok(routes.find((r) => r.method === "POST" && r.path === "/api/auth/login"), "password login route registered");
});
