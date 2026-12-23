import { Router } from "express";
import rateLimit from "express-rate-limit";
import { z } from "zod";
import { requireAuth, requireRole } from "../middleware/auth.js";
import { audit } from "../middleware/audit.js";
import { getBackdoorGuardianReport } from "../services/backdoorGuardian.js";
import {
  buildGovernanceReport,
  isKillSwitchEngaged,
  loadAgentPolicyFromDisk,
  recentDecisions,
  setKillSwitch,
} from "../services/agentGovernance.js";
import { apiBreakerState } from "../middleware/resilience.js";

// Agent governance for the team bots (Jarvis, Spider) and the guardians.
// One check for each risk of the OWASP Top 10 for Agentic Applications 2026
// (ASI01..ASI10). Every state comes from the policy file, the route table and
// the recorded runs. Nothing is invented.
export const governanceRouter = Router();

const switchLimiter = rateLimit({
  windowMs: 60 * 1000,
  max: 20,
  standardHeaders: true,
  legacyHeaders: false,
  handler: (_req, res) => {
    res.status(429).json({ error: "Too many kill switch requests. Wait one minute." });
  },
});

governanceRouter.get("/governance", requireAuth, requireRole("admin", "analyst"), (_req, res, next) => {
  try {
    const loaded = loadAgentPolicyFromDisk();
    const report = buildGovernanceReport({
      policy: loaded.policy,
      policyErrors: loaded.errors,
      recentRuns: recentDecisions(),
      // Real facts: the MCP client rejects non-https endpoints, and CyberChef
      // runs allowlisted operations with no eval and no user code.
      mcpHttpsOnly: true,
      sandboxedExecution: true,
      routeTableSize: getBackdoorGuardianReport().routesChecked,
    });
    res.json({ ...report, killSwitchEngaged: isKillSwitchEngaged(loaded.policy), breakers: apiBreakerState().all });
  } catch (err) {
    next(err);
  }
});

// The kill switch is the external control handle. Only an admin can move it.
// AGENT_KILL_SWITCH=true on the host stays on top of this switch.
governanceRouter.post(
  "/governance/kill-switch",
  switchLimiter,
  requireAuth,
  requireRole("admin"),
  async (req, res, next) => {
    try {
      const parsed = z.object({ engaged: z.boolean() }).safeParse(req.body);
      if (!parsed.success) {
        res.status(400).json({ error: 'Send {"engaged": true} to stop the agents, or {"engaged": false} to release them.' });
        return;
      }
      setKillSwitch(parsed.data.engaged);
      const loaded = loadAgentPolicyFromDisk();
      await audit(req.user?.id ?? null, "security-tools.governance", "kill-switch", parsed.data.engaged ? "engage" : "release", req.ip, {});
      res.json({
        ok: true,
        killSwitchEngaged: isKillSwitchEngaged(loaded.policy),
        note: "AGENT_KILL_SWITCH=true on the host overrides this switch. The setting resets when the service restarts.",
      });
    } catch (err) {
      next(err);
    }
  },
);
