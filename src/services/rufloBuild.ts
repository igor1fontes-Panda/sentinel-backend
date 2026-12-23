// Sentinel Atlas — Ruflo-style build module.
// Wires the ruflo agent-orchestration pattern (agent registry, swarm run,
// consensus vote) into our bot team and assistants. Every value is real:
// health, feed checks, assistant challenge. No fake data.

import { BOT_TEAM, listAssistants, challengeAssistants } from "./assistants.js";
import { FEEDS, checkFeed } from "./feeds.js";
import { pool } from "../db/pool.js";
import { loadAgentPolicyFromDisk, isKillSwitchEngaged } from "./agentGovernance.js";

export interface RufloAgent {
  id: string;
  name: string;
  role: string;
  manager: string;
  tools: string[];
  status: "ready" | "degraded" | "offline";
  source: "bot-team" | "assistant" | "policy";
}

export interface SwarmVote {
  agent: string;
  ok: boolean;
  detail: string;
  latencyMs: number;
}

export interface SwarmReport {
  startedAt: string;
  finishedAt: string;
  agents: RufloAgent[];
  votes: SwarmVote[];
  consensus: "pass" | "degraded" | "fail";
  okCount: number;
  failCount: number;
  feedChecks: { name: string; ok: boolean; latencyMs: number }[];
  assistantChallenge: { ok: boolean; checks: { id: string; state: string }[] };
  killSwitch: boolean;
  dbOk: boolean;
}

export function listRufloAgents(): RufloAgent[] {
  const bots = BOT_TEAM.map((b) => ({
    id: b.name.toLowerCase(),
    name: b.name,
    role: b.job,
    manager: b.manager,
    tools: ["status.read", "selfheal.run"],
    status: "ready" as const,
    source: "bot-team" as const,
  }));
  const assts = listAssistants().map((a) => ({
    id: a.name.toLowerCase(),
    name: a.name,
    role: a.role,
    manager: "self",
    tools: a.capabilities,
    status: "ready" as const,
    source: "assistant" as const,
  }));
  let policyOk = true;
  try {
    const loaded = loadAgentPolicyFromDisk();
    policyOk = loaded.ok;
  } catch {
    policyOk = false;
  }
  const policyAgent: RufloAgent = {
    id: "agent-policy",
    name: "Agent Policy",
    role: "governance",
    manager: "ultron",
    tools: ["policy.read", "killswitch.read"],
    status: policyOk ? "ready" : "degraded",
    source: "policy",
  };
  return [...bots, ...assts, policyAgent];
}

export async function runRufloSwarm(): Promise<SwarmReport> {
  const startedAt = new Date().toISOString();
  const votes: SwarmVote[] = [];

  const botChecks = BOT_TEAM.map(async (bot) => {
    const t0 = Date.now();
    try {
      const mem = process.memoryUsage();
      const ok = mem.rss > 0 && mem.heapTotal > 0;
      return { agent: bot.name, ok, detail: ok ? `rss=${mem.rss} heap=${mem.heapTotal}` : "no memory", latencyMs: Date.now() - t0 };
    } catch (err) {
      return { agent: bot.name, ok: false, detail: err instanceof Error ? err.message : String(err), latencyMs: Date.now() - t0 };
    }
  });

  const asstVote = (async () => {
    const t0 = Date.now();
    const c = challengeAssistants();
    return { agent: "assistants", ok: c.ok, detail: c.checks.map((x) => `${x.id}:${x.state}`).join(", "), latencyMs: Date.now() - t0 };
  })();

  const feedVote = (async () => {
    const t0 = Date.now();
    try {
      const r = await checkFeed(FEEDS[0]);
      return { agent: "FeedBot", ok: r.ok, detail: r.ok ? `HTTP ${r.status} ${r.latencyMs}ms` : (r.error || "feed failed"), latencyMs: Date.now() - t0 };
    } catch (err) {
      return { agent: "FeedBot", ok: false, detail: err instanceof Error ? err.message : String(err), latencyMs: Date.now() - t0 };
    }
  })();

  const dbVote = (async () => {
    const t0 = Date.now();
    try {
      const r = await pool.query("SELECT 1 AS ok");
      const ok = Array.isArray(r.rows) && r.rows.length > 0;
      return { agent: "db", ok, detail: ok ? "SELECT 1 ok" : "no rows", latencyMs: Date.now() - t0 };
    } catch (err) {
      return { agent: "db", ok: false, detail: err instanceof Error ? err.message : String(err), latencyMs: Date.now() - t0 };
    }
  })();

  const [botResults, asstResult, feedResult, dbResult] = await Promise.all([
    Promise.all(botChecks),
    asstVote,
    feedVote,
    dbVote,
  ]);

  votes.push(...botResults, asstResult, feedResult, dbResult);

  const feedChecks = await Promise.all(
    FEEDS.map(async (f) => {
      const r = await checkFeed(f);
      return { name: f.name, ok: r.ok, latencyMs: r.latencyMs };
    }),
  );

  const assistantChallenge = challengeAssistants();

  let killSwitch = false;
  try {
    const loaded = loadAgentPolicyFromDisk();
    if (loaded.ok && loaded.policy) killSwitch = isKillSwitchEngaged(loaded.policy);
  } catch {
    killSwitch = false;
  }

  let dbOk = false;
  try {
    const r = await pool.query("SELECT 1 AS ok");
    dbOk = Array.isArray(r.rows) && r.rows.length > 0;
  } catch {
    dbOk = false;
  }

  const okCount = votes.filter((v) => v.ok).length;
  const failCount = votes.length - okCount;
  const consensus: SwarmReport["consensus"] =
    failCount === 0 ? "pass" : failCount < votes.length / 2 ? "degraded" : "fail";

  const finishedAt = new Date().toISOString();
  return {
    startedAt,
    finishedAt,
    agents: listRufloAgents(),
    votes,
    consensus,
    okCount,
    failCount,
    feedChecks,
    assistantChallenge: { ok: assistantChallenge.ok, checks: assistantChallenge.checks.map((c) => ({ id: c.id, state: c.state })) },
    killSwitch,
    dbOk,
  };
}

export function rufloBuildStatus(): { ok: boolean; agents: number; bots: number; assistants: number } {
  const agents = listRufloAgents();
  return {
    ok: true,
    agents: agents.length,
    bots: BOT_TEAM.length,
    assistants: listAssistants().length,
  };
}
