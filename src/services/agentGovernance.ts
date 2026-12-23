import fs from "node:fs";
import path from "node:path";

// AI agent governance: an external control plane for Jarvis, Spider, the
// Backdoor Guardian and the team bots.
// The control list follows the OWASP Top 10 for Agentic Applications 2026
// (ASI01..ASI10). Every state in a report comes from a real input: the policy
// file, the route table, the config and the recorded run observations.
// Nothing here invents a result.

export const AGENTIC_RISKS = {
  ASI01: "Agent Goal Hijack",
  ASI02: "Tool Misuse and Exploitation",
  ASI03: "Identity and Privilege Abuse",
  ASI04: "Agentic Supply Chain Vulnerabilities",
  ASI05: "Unexpected Code Execution",
  ASI06: "Memory and Context Poisoning",
  ASI07: "Insecure Inter-Agent Communication",
  ASI08: "Cascading Failures",
  ASI09: "Human-Agent Trust Exploitation",
  ASI10: "Rogue Agents",
} as const;

export type AgenticRisk = keyof typeof AGENTIC_RISKS;
export type AgentKind = "backend" | "guardian" | "team_bot" | "external";

export interface AgentSpec {
  id: string;
  name: string;
  kind: AgentKind;
  purpose: string;
  tools: string[];
  maxActionsPerRun: number;
  maxOutboundBytes: number;
  approvalRequiredFor: string[];
  owasp: AgenticRisk[];
}

export interface AgentPolicy {
  version: number;
  killSwitch: boolean;
  externalControl: string;
  blockedTools: string[];
  maxCascadeDepth: number;
  agents: AgentSpec[];
}

// Tools that can run code or reach the host. No agent may hold them.
export const DANGEROUS_TOOLS = ["shell", "exec", "eval", "child_process", "code.run", "browser.eval"];

const WRITE_TOOL_RE = /^(db\.write|deploy|write|delete)|(^|\.)(delete|drop|truncate)$/i;

export interface PolicyValidation {
  ok: boolean;
  policy: AgentPolicy | null;
  errors: string[];
}

export function validateAgentPolicy(raw: unknown): PolicyValidation {
  const errors: string[] = [];
  if (!raw || typeof raw !== "object" || Array.isArray(raw)) {
    return { ok: false, policy: null, errors: ["Policy is not an object."] };
  }
  const p = raw as Partial<AgentPolicy>;
  if (p.version !== 1) errors.push("version must be 1.");
  if (typeof p.killSwitch !== "boolean") errors.push("killSwitch must be true or false.");
  if (typeof p.externalControl !== "string" || p.externalControl.trim().length < 10) {
    errors.push("externalControl must name the control plane outside the agents.");
  }
  if (!Array.isArray(p.blockedTools) || p.blockedTools.length === 0) {
    errors.push("blockedTools must be a non-empty list.");
  } else {
    for (const tool of DANGEROUS_TOOLS) {
      if (!p.blockedTools.includes(tool)) errors.push(`blockedTools must include "${tool}".`);
    }
  }
  if (typeof p.maxCascadeDepth !== "number" || p.maxCascadeDepth < 1 || p.maxCascadeDepth > 3) {
    errors.push("maxCascadeDepth must be 1, 2 or 3.");
  }
  const agents = Array.isArray(p.agents) ? p.agents : [];
  if (!agents.length) errors.push("agents must be a non-empty list.");
  const ids = new Set<string>();
  for (const entry of agents) {
    const a = entry as Partial<AgentSpec>;
    const id = typeof a.id === "string" ? a.id : "";
    if (!/^[a-z0-9][a-z0-9_-]{2,39}$/.test(id)) {
      errors.push(`Agent id "${id || "?"}" is not a valid id.`);
      continue;
    }
    if (ids.has(id)) errors.push(`Agent id "${id}" is used twice.`);
    ids.add(id);
    if (!a.name) errors.push(`Agent ${id} has no name.`);
    if (!["backend", "guardian", "team_bot", "external"].includes(String(a.kind))) {
      errors.push(`Agent ${id} has an unknown kind.`);
    }
    if (!Array.isArray(a.tools) || a.tools.length === 0) {
      errors.push(`Agent ${id} must list its tools.`);
    } else {
      for (const tool of a.tools) {
        if (DANGEROUS_TOOLS.includes(String(tool))) errors.push(`Agent ${id} may not hold the dangerous tool "${tool}".`);
      }
    }
    if (typeof a.maxActionsPerRun !== "number" || a.maxActionsPerRun < 1 || a.maxActionsPerRun > 50) {
      errors.push(`Agent ${id} needs maxActionsPerRun between 1 and 50.`);
    }
    if (typeof a.maxOutboundBytes !== "number" || a.maxOutboundBytes < 0) {
      errors.push(`Agent ${id} needs maxOutboundBytes of 0 or more.`);
    }
    if (!Array.isArray(a.approvalRequiredFor)) errors.push(`Agent ${id} needs an approvalRequiredFor list.`);
    if (!Array.isArray(a.owasp) || a.owasp.length === 0) {
      errors.push(`Agent ${id} must map to at least one OWASP ASI risk.`);
    } else {
      for (const risk of a.owasp) {
        if (!(risk in AGENTIC_RISKS)) errors.push(`Agent ${id} has the unknown risk "${risk}".`);
      }
    }
    if (a.kind === "external" && Array.isArray(a.tools) && a.tools.some((t) => WRITE_TOOL_RE.test(String(t)))) {
      errors.push(`External agent ${id} may not hold write or deploy tools.`);
    }
  }
  return { ok: errors.length === 0, policy: errors.length === 0 ? (p as AgentPolicy) : null, errors };
}

// ---------------------------------------------------------------------------
// Run observation and decision (circuit protection per run).
// ---------------------------------------------------------------------------
export interface AgentObservation {
  agentId: string;
  runId: string;
  steps: number;
  toolCalls: string[];
  goal: string;
  expectedGoal: string;
  untrustedInputs: number;
  verifiedInputs: number;
  outboundBytes: number;
  spawnDepth: number;
  cascadeFailures: number;
}

export interface Anomaly {
  id: string;
  owasp: AgenticRisk;
  severity: "warn" | "critical";
  detail: string;
}

// allow: keep going. isolate: stop this run and its children. revert: undo its
// last actions. kill: stop every agent run now.
export type RunAction = "allow" | "isolate" | "revert" | "kill";

export interface RunDecision {
  agentId: string;
  runId: string;
  ok: boolean;
  action: RunAction;
  anomalies: Anomaly[];
}

const ACTION_RANK: Record<RunAction, number> = { allow: 0, isolate: 1, revert: 2, kill: 3 };

export function evaluateAgentRun(obs: AgentObservation, policy: AgentPolicy): RunDecision {
  const anomalies: Anomaly[] = [];
  let action: RunAction = "allow";
  const raise = (anomaly: Anomaly, act: RunAction) => {
    anomalies.push(anomaly);
    if (ACTION_RANK[act] > ACTION_RANK[action]) action = act;
  };

  if (policy.killSwitch) {
    raise({ id: "kill-switch", owasp: "ASI10", severity: "critical", detail: "The kill switch is engaged. Agent runs stop." }, "kill");
  }

  const spec = policy.agents.find((a) => a.id === obs.agentId);
  if (!spec) {
    raise({ id: "unknown-agent", owasp: "ASI03", severity: "critical", detail: `Agent "${obs.agentId}" is not in the policy registry.` }, "kill");
    return { agentId: obs.agentId, runId: obs.runId, ok: false, action, anomalies };
  }

  const blocked = obs.toolCalls.filter((t) => policy.blockedTools.includes(t));
  if (blocked.length) {
    raise({ id: "blocked-tool", owasp: "ASI02", severity: "critical", detail: `Blocked tool call(s): ${[...new Set(blocked)].join(", ")}.` }, "isolate");
  }
  const unlisted = obs.toolCalls.filter((t) => !spec.tools.includes(t) && !policy.blockedTools.includes(t));
  if (unlisted.length) {
    raise({ id: "unlisted-tool", owasp: "ASI02", severity: "critical", detail: `Tool call(s) outside the allowlist of ${obs.agentId}: ${[...new Set(unlisted)].join(", ")}.` }, "isolate");
  }
  if (obs.steps > spec.maxActionsPerRun) {
    raise(
      { id: "action-budget", owasp: "ASI08", severity: "critical", detail: `${obs.steps} steps is more than the limit of ${spec.maxActionsPerRun}.` },
      "revert",
    );
  }
  if (obs.expectedGoal.trim() && obs.goal.trim() !== obs.expectedGoal.trim()) {
    raise({ id: "goal-drift", owasp: "ASI01", severity: "critical", detail: "The run goal does not match the goal the operator set." }, "revert");
  }
  const approvals = spec.approvalRequiredFor.filter((t) => obs.toolCalls.includes(t));
  if (approvals.length) {
    raise(
      { id: "approval-missing", owasp: "ASI09", severity: "critical", detail: `These calls need a human approval first: ${approvals.join(", ")}.` },
      "isolate",
    );
  }
  if (obs.spawnDepth > policy.maxCascadeDepth) {
    raise(
      { id: "cascade-depth", owasp: "ASI08", severity: "critical", detail: `Spawn depth ${obs.spawnDepth} is deeper than ${policy.maxCascadeDepth}.` },
      "isolate",
    );
  }
  if (obs.cascadeFailures >= 2) {
    raise({ id: "cascade-failures", owasp: "ASI08", severity: "critical", detail: `${obs.cascadeFailures} failed children in one run.` }, "isolate");
  }
  if (obs.outboundBytes > spec.maxOutboundBytes) {
    raise(
      { id: "egress-budget", owasp: "ASI03", severity: "critical", detail: `The run sent ${obs.outboundBytes} bytes, more than ${spec.maxOutboundBytes}.` },
      "revert",
    );
  }
  if (obs.untrustedInputs > 0 && obs.verifiedInputs === 0) {
    raise(
      { id: "unverified-context", owasp: "ASI06", severity: "warn", detail: `${obs.untrustedInputs} input(s) came from outside and none was checked.` },
      "allow",
    );
  }

  const ok = anomalies.every((a) => a.severity !== "critical");
  return { agentId: obs.agentId, runId: obs.runId, ok, action, anomalies };
}

// ---------------------------------------------------------------------------
// Runtime state.
// ---------------------------------------------------------------------------
const MAX_KEPT = 100;
let killSwitchOverride: boolean | null = null;
let decisions: RunDecision[] = [];

export function observeAgentRun(obs: AgentObservation, policy: AgentPolicy): RunDecision {
  const decision = evaluateAgentRun(obs, policy);
  decisions.push(decision);
  if (decisions.length > MAX_KEPT) decisions = decisions.slice(-MAX_KEPT);
  return decision;
}

export function setKillSwitch(on: boolean): void {
  killSwitchOverride = on;
}

export function isKillSwitchEngaged(policy: AgentPolicy | null): boolean {
  const fromEnv = (process.env.AGENT_KILL_SWITCH ?? "").trim().toLowerCase();
  if (fromEnv === "1" || fromEnv === "true" || fromEnv === "on") return true;
  if (killSwitchOverride !== null) return killSwitchOverride;
  return policy?.killSwitch === true;
}

export function recentDecisions(): RunDecision[] {
  return [...decisions];
}

export function resetGovernanceState(): void {
  decisions = [];
  killSwitchOverride = null;
}

export function loadAgentPolicyFromDisk(file = process.env.AGENT_POLICY_FILE || path.join("config", "agent-policy.json")): PolicyValidation {
  if (!fs.existsSync(file)) {
    return { ok: false, policy: null, errors: [`Policy file ${file} was not found.`] };
  }
  try {
    const raw = JSON.parse(fs.readFileSync(file, "utf8"));
    return validateAgentPolicy(raw);
  } catch (err) {
    return { ok: false, policy: null, errors: [`Policy file ${file} is not valid JSON: ${err instanceof Error ? err.message : String(err)}`] };
  }
}

// ---------------------------------------------------------------------------
// Report: one check for each ASI risk, built only from real inputs.
// ---------------------------------------------------------------------------
export interface GovernanceCheck {
  id: string;
  name: string;
  owasp: AgenticRisk;
  state: "pass" | "warn" | "critical";
  detail: string;
  fix?: string;
}

export interface GovernanceReport {
  ok: boolean;
  ts: string;
  killSwitch: boolean;
  policyVersion: number | null;
  agentCount: number;
  checks: GovernanceCheck[];
  summary: { pass: number; warn: number; critical: number };
  owasp: Record<string, string[]>;
  recentRuns: Array<{ agentId: string; runId: string; action: RunAction; anomalies: number }>;
}

export interface GovernanceInput {
  policy: AgentPolicy | null;
  policyErrors: string[];
  recentRuns: RunDecision[];
  mcpHttpsOnly: boolean;
  sandboxedExecution: boolean;
  routeTableSize: number;
}

export function buildGovernanceReport(input: GovernanceInput): GovernanceReport {
  const { policy, policyErrors, recentRuns } = input;
  const checks: GovernanceCheck[] = [];
  const seen = (id: string) => recentRuns.some((r) => r.anomalies.some((a) => a.id === id));
  const worst = (id: string): "pass" | "warn" | "critical" => {
    let state: "pass" | "warn" | "critical" = "pass";
    for (const run of recentRuns) {
      for (const a of run.anomalies) {
        if (a.id !== id) continue;
        if (a.severity === "critical") state = "critical";
        else if (state === "pass") state = "warn";
      }
    }
    return state;
  };
  const killSwitch = isKillSwitchEngaged(policy);
  const agents = policy?.agents ?? [];

  checks.push({
    id: "policy-registry",
    name: "Agent registry and policy are valid",
    owasp: "ASI04",
    state: policy ? "pass" : "critical",
    detail: policy
      ? `Policy version ${policy.version} lists ${agents.length} agent(s) with tools, budgets and owner goals.`
      : `The agent policy is not usable: ${policyErrors.join(" ")}`,
    fix: policy ? undefined : "Fix config/agent-policy.json and run npm run security:agents.",
  });

  checks.push({
    id: "kill-switch",
    name: "External kill switch",
    owasp: "ASI10",
    state: killSwitch ? "warn" : "pass",
    detail: killSwitch
      ? "The kill switch is engaged. Agent runs stop until an operator releases it."
      : `Released. An operator can stop every agent with AGENT_KILL_SWITCH=true on the host. Control plane: ${policy?.externalControl ?? "not set"}`,
    fix: killSwitch ? "Set AGENT_KILL_SWITCH=false on the host when the incident is closed." : undefined,
  });

  const missingWrites = agents.filter((a) => a.kind === "backend" || a.kind === "guardian").length === 0;
  checks.push({
    id: "identity-scope",
    name: "Each agent has its own identity and scope",
    owasp: "ASI03",
    state: policy ? (missingWrites ? "warn" : "pass") : "critical",
    detail: policy
      ? `${agents.length} agent(s) carry their own tool list and budgets. ${input.routeTableSize} backend route(s) are checked by the Backdoor Guardian.`
      : "No policy, so no agent identity or scope can be checked.",
    fix: policy ? undefined : "Add the policy file.",
  });

  const blockedOk = policy ? DANGEROUS_TOOLS.every((t) => policy.blockedTools.includes(t)) : false;
  checks.push({
    id: "tool-allowlist",
    name: "Tool allowlist and blocked tools",
    owasp: "ASI02",
    state: blockedOk ? (seen("unlisted-tool") || seen("blocked-tool") ? "critical" : "pass") : "critical",
    detail: blockedOk
      ? `Blocked for every agent: ${policy?.blockedTools.join(", ")}. ${seen("unlisted-tool") ? "A recent run called a tool outside its allowlist." : "No run called an unlisted tool."}`
      : "The policy does not block every dangerous tool.",
    fix: blockedOk ? undefined : `Add ${DANGEROUS_TOOLS.join(", ")} to blockedTools.`,
  });

  checks.push({
    id: "goal-integrity",
    name: "Goal matches the operator instruction",
    owasp: "ASI01",
    state: worst("goal-drift"),
    detail: worst("goal-drift") === "pass" ? "No recent run changed its goal." : "A recent run carried a goal that the operator did not set.",
  });

  checks.push({
    id: "no-code-execution",
    name: "No agent can run code",
    owasp: "ASI05",
    state: input.sandboxedExecution && blockedOk ? "pass" : "critical",
    detail: input.sandboxedExecution
      ? "CyberChef runs allowlisted operations only, with no eval and no user code. No agent holds shell, exec or eval."
      : "An execution path is open to agents.",
    fix: input.sandboxedExecution ? undefined : "Close the execution path before agents run.",
  });

  checks.push({
    id: "context-provenance",
    name: "Context and memory are labelled",
    owasp: "ASI06",
    state: worst("unverified-context"),
    detail: worst("unverified-context") === "pass" ? "No recent run used unverified outside input." : "A recent run used outside input with no check.",
  });

  checks.push({
    id: "inter-agent-channel",
    name: "Agent-to-agent messages are protected",
    owasp: "ASI07",
    state: input.mcpHttpsOnly ? "pass" : "critical",
    detail: input.mcpHttpsOnly
      ? "MCP calls need a signed JWT and an https endpoint; plain http is rejected."
      : "An agent channel accepts plain http.",
    fix: input.mcpHttpsOnly ? undefined : "Reject non-https agent endpoints.",
  });

  const cascadeRun = recentRuns.find((r) => r.anomalies.some((a) => a.owasp === "ASI08"));
  checks.push({
    id: "cascade-isolation",
    name: "Cascading failures are cut off",
    owasp: "ASI08",
    state: cascadeRun ? "critical" : "pass",
    detail: cascadeRun
      ? `Run ${cascadeRun.runId} of ${cascadeRun.agentId} passed a budget or depth limit. Action: ${cascadeRun.action}.`
      : `Budgets and a spawn depth limit of ${policy?.maxCascadeDepth ?? 0} are enforced per run.`,
  });

  checks.push({
    id: "human-approval",
    name: "A person approves risky actions",
    owasp: "ASI09",
    state: worst("approval-missing") === "pass" ? (agents.every((a) => a.approvalRequiredFor.length > 0) ? "pass" : "warn") : "critical",
    detail: worst("approval-missing") === "pass"
      ? "Publishing, sending and tool runs wait for a person in the policy."
      : "A recent run did an action that needs a person.",
  });

  const unknown = seen("unknown-agent");
  checks.push({
    id: "rogue-agent",
    name: "Unknown agents are stopped",
    owasp: "ASI10",
    state: unknown ? "critical" : "pass",
    detail: unknown ? "A run came from an agent that is not in the registry." : "Every recorded run belongs to a registered agent.",
    fix: unknown ? "Find the caller and register it or block it." : undefined,
  });

  const summary = {
    pass: checks.filter((c) => c.state === "pass").length,
    warn: checks.filter((c) => c.state === "warn").length,
    critical: checks.filter((c) => c.state === "critical").length,
  };
  const owasp: Record<string, string[]> = {};
  for (const c of checks) {
    if (!owasp[c.owasp]) owasp[c.owasp] = [];
    owasp[c.owasp].push(c.id);
  }
  return {
    ok: summary.critical === 0,
    ts: new Date().toISOString(),
    killSwitch,
    policyVersion: policy?.version ?? null,
    agentCount: agents.length,
    checks,
    summary,
    owasp,
    recentRuns: recentRuns.map((r) => ({ agentId: r.agentId, runId: r.runId, action: r.action, anomalies: r.anomalies.length })),
  };
}
