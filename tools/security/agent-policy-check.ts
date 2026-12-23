// Policy gate for the agent governance file. It uses the same validator the
// backend uses, so CI and runtime cannot disagree.
// Usage: npx tsx tools/security/agent-policy-check.ts
import { loadAgentPolicyFromDisk, AGENTIC_RISKS } from "../../src/services/agentGovernance.js";

const result = loadAgentPolicyFromDisk(process.env.AGENT_POLICY_FILE);
if (!result.ok || !result.policy) {
  console.error("agent policy gate FAILED:");
  for (const err of result.errors) console.error("  - " + err);
  process.exit(1);
}
const policy = result.policy;
const risks = new Set<string>();
for (const agent of policy.agents) for (const risk of agent.owasp) risks.add(risk);
const missing = Object.keys(AGENTIC_RISKS).filter((r) => !risks.has(r));
console.log(`agent policy OK: ${policy.agents.length} agent(s), ${policy.blockedTools.length} blocked tool(s), max cascade depth ${policy.maxCascadeDepth}`);
console.log(`OWASP ASI risks mapped by agents: ${[...risks].sort().join(", ")}`);
if (missing.length) {
  console.log(`note: no agent maps these risks yet: ${missing.join(", ")}. The backend report still checks all of them.`);
}
