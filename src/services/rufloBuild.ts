// Sentinel Atlas — Ruflo-style build module.
// Wires the ruflo agent-orchestration pattern (agent registry, swarm run,
// consensus vote) into our bot team and assistants. Every value is real:
// feed HTTP check, evidence hash check, guardian scan, config checks, DB check.
// No fake data.

import { BOT_TEAM, listAssistants, challengeAssistants } from "./assistants.js";
import { FEEDS, checkFeed } from "./feeds.js";
import { pool } from "../db/pool.js";
import {
  loadAgentPolicyFromDisk,
  isKillSwitchEngaged,
} from "./agentGovernance.js";
import { runBackdoorGuardian } from "./backdoorGuardian.js";
import { whatsappGuardChallenge } from "./whatsappGuard.js";
import { config } from "../config.js";
import { sha256 } from "../utils/hash.js";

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
  assistantChallenge: { ok: boolean; checks: { id: string; state: string }[] };
  killSwitch: boolean;
  dbOk: boolean;
}

interface CheckResult {
  ok: boolean;
  detail: string;
  latencyMs: number;
}

async function timeCheck(
  fn: () => Promise<{ ok: boolean; detail: string }>,
): Promise<CheckResult> {
  const t0 = Date.now();
  try {
    const r = await fn();
    return { ok: r.ok, detail: r.detail, latencyMs: Date.now() - t0 };
  } catch (err) {
    return {
      ok: false,
      detail: err instanceof Error ? err.message : String(err),
      latencyMs: Date.now() - t0,
    };
  }
}

// Real checks per bot, keyed by bot name.
const BOT_CHECKS: Record<
  string,
  () => Promise<{ ok: boolean; detail: string }>
> = {
  FeedBot: async () => {
    const r = await checkFeed(FEEDS[0]);
    return {
      ok: r.ok,
      detail: r.ok
        ? `HTTP ${r.status} ${r.latencyMs}ms`
        : r.error || "feed failed",
    };
  },
  OSINTBot: async () => {
    const targets = config.securityTools.allowedTargets;
    const ok =
      targets.length > 0 &&
      targets.every(
        (t) => t === "127.0.0.1" || t === "::1" || t === "localhost",
      );
    return {
      ok,
      detail: ok
        ? `targets=${targets.join(",")}`
        : "no allowlisted loopback targets",
    };
  },
  EvidenceBot: async () => {
    const r = await pool.query(
      "SELECT content, content_hash FROM evidence LIMIT 50",
    );
    const rows = (r.rows || []) as { content: string; content_hash: string }[];
    if (rows.length === 0)
      return { ok: true, detail: "no evidence rows (nothing to verify)" };
    const bad = rows.filter(
      (row) => sha256(row.content ?? "") !== row.content_hash,
    ).length;
    return {
      ok: bad === 0,
      detail:
        bad === 0
          ? `verified ${rows.length} evidence rows`
          : `${bad} of ${rows.length} evidence rows have bad hash`,
    };
  },
  GuardianBot: async () => {
    const rep = runBackdoorGuardian();
    const critical = rep.checks.filter((c) => c.state === "critical").length;
    return {
      ok: !rep.locked && critical === 0,
      detail: rep.locked
        ? "guardian locked"
        : `${rep.checks.filter((c) => c.state === "pass").length} pass, ${critical} critical`,
    };
  },
  AwarenessBot: async () => {
    const ok =
      config.corsOrigins.length > 0 &&
      !config.corsOrigins.includes("*") &&
      !!config.appOrigin;
    return {
      ok,
      detail: ok
        ? `cors=${config.corsOrigins.length} origins, appOrigin set`
        : "cors wildcard or missing appOrigin",
    };
  },
  ManagerBot: async () => {
    const loaded = loadAgentPolicyFromDisk();
    const kill =
      loaded.ok && loaded.policy ? isKillSwitchEngaged(loaded.policy) : false;
    const ok = loaded.ok && !kill;
    return {
      ok,
      detail: ok
        ? "policy loaded, kill switch off"
        : loaded.errors.join(" ") || "kill switch on",
    };
  },
  ScamBot: async () => {
    const r = whatsappGuardChallenge();
    const bad = r.checks.filter((c) => c.state !== "pass").map((c) => c.id);
    return {
      ok: r.ok,
      detail: r.ok
        ? `${r.checks.length} scam-guard checks pass`
        : `open: ${bad.join(", ")}`,
    };
  },
};

function botCheck(name: string): Promise<CheckResult> {
  const fn = BOT_CHECKS[name];
  if (!fn)
    return timeCheck(async () => ({
      ok: false,
      detail: "no check registered",
    }));
  return timeCheck(fn);
}

// Short-lived cache so GET /agents stays fast (bot checks include network + DB).
const AGENT_CACHE_TTL_MS = 30_000;
let agentCache: { at: number; agents: RufloAgent[] } | null = null;

export function invalidateRufloAgentCache(): void {
  agentCache = null;
}

async function computeRufloAgents(): Promise<RufloAgent[]> {
  const bots = await Promise.all(
    BOT_TEAM.map(async (b) => {
      const r = await botCheck(b.name);
      return {
        id: b.name.toLowerCase(),
        name: b.name,
        role: b.job,
        manager: b.manager,
        tools: ["status.read", "selfheal.run"],
        status: (r.ok ? "ready" : "degraded") as
          "ready" | "degraded" | "offline",
        source: "bot-team" as const,
      };
    }),
  );

  const asstChallenge = challengeAssistants();
  const assts = listAssistants().map((a) => ({
    id: a.name.toLowerCase(),
    name: a.name,
    role: a.role,
    manager: "self",
    tools: a.capabilities,
    status: (asstChallenge.ok ? "ready" : "degraded") as
      "ready" | "degraded" | "offline",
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

export async function listRufloAgents(fresh = false): Promise<RufloAgent[]> {
  const now = Date.now();
  if (!fresh && agentCache && now - agentCache.at < AGENT_CACHE_TTL_MS) {
    return agentCache.agents;
  }
  const agents = await computeRufloAgents();
  agentCache = { at: Date.now(), agents };
  return agents;
}

export async function runRufloSwarm(): Promise<SwarmReport> {
  const startedAt = new Date().toISOString();

  // Run each bot's real check in parallel.
  const botEntries = await Promise.all(
    BOT_TEAM.map(async (b) => ({ bot: b, result: await botCheck(b.name) })),
  );
  const botVotes: SwarmVote[] = botEntries.map((e) => ({
    agent: e.bot.name,
    ok: e.result.ok,
    detail: e.result.detail,
    latencyMs: e.result.latencyMs,
  }));

  // Assistant vote: real challenge.
  const asstT0 = Date.now();
  const asstChallenge = challengeAssistants();
  const asstVote: SwarmVote = {
    agent: "assistants",
    ok: asstChallenge.ok,
    detail: asstChallenge.checks.map((x) => `${x.id}:${x.state}`).join(", "),
    latencyMs: Date.now() - asstT0,
  };

  // DB vote: single SELECT 1.
  const dbT0 = Date.now();
  let dbOk = false;
  let dbDetail = "no rows";
  try {
    const r = await pool.query("SELECT 1 AS ok");
    dbOk = Array.isArray(r.rows) && r.rows.length > 0;
    dbDetail = dbOk ? "SELECT 1 ok" : "no rows";
  } catch (err) {
    dbOk = false;
    dbDetail = err instanceof Error ? err.message : String(err);
  }
  const dbVote: SwarmVote = {
    agent: "db",
    ok: dbOk,
    detail: dbDetail,
    latencyMs: Date.now() - dbT0,
  };

  const votes: SwarmVote[] = [...botVotes, asstVote, dbVote];

  // Build agents list from real results (no second round of checks).
  const botStatusByName = new Map(
    botEntries.map((e) => [e.bot.name, e.result.ok]),
  );
  const agents: RufloAgent[] = BOT_TEAM.map((b) => ({
    id: b.name.toLowerCase(),
    name: b.name,
    role: b.job,
    manager: b.manager,
    tools: ["status.read", "selfheal.run"],
    status: (botStatusByName.get(b.name) ? "ready" : "degraded") as
      "ready" | "degraded" | "offline",
    source: "bot-team" as const,
  }));
  agents.push(
    ...listAssistants().map((a) => ({
      id: a.name.toLowerCase(),
      name: a.name,
      role: a.role,
      manager: "self",
      tools: a.capabilities,
      status: (asstChallenge.ok ? "ready" : "degraded") as
        "ready" | "degraded" | "offline",
      source: "assistant" as const,
    })),
  );

  let policyOk = true;
  try {
    const loaded = loadAgentPolicyFromDisk();
    policyOk = loaded.ok;
  } catch {
    policyOk = false;
  }
  let killSwitch = false;
  try {
    const loaded = loadAgentPolicyFromDisk();
    if (loaded.ok && loaded.policy)
      killSwitch = isKillSwitchEngaged(loaded.policy);
  } catch {
    killSwitch = false;
  }
  agents.push({
    id: "agent-policy",
    name: "Agent Policy",
    role: "governance",
    manager: "ultron",
    tools: ["policy.read", "killswitch.read"],
    status: policyOk ? "ready" : "degraded",
    source: "policy",
  });

  agentCache = { at: Date.now(), agents };
  const okCount = votes.filter((v) => v.ok).length;
  const failCount = votes.length - okCount;
  const consensus: SwarmReport["consensus"] =
    failCount === 0
      ? "pass"
      : failCount < votes.length / 2
        ? "degraded"
        : "fail";

  const finishedAt = new Date().toISOString();
  return {
    startedAt,
    finishedAt,
    agents,
    votes,
    consensus,
    okCount,
    failCount,
    assistantChallenge: {
      ok: asstChallenge.ok,
      checks: asstChallenge.checks.map((c) => ({ id: c.id, state: c.state })),
    },
    killSwitch,
    dbOk,
  };
}

export async function rufloBuildStatus(): Promise<{
  ok: boolean;
  agents: number;
  bots: number;
  assistants: number;
}> {
  const agents = await listRufloAgents();
  return {
    ok: true,
    agents: agents.length,
    bots: BOT_TEAM.length,
    assistants: listAssistants().length,
  };
}
