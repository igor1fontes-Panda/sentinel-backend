import { Router } from "express";
import rateLimit from "express-rate-limit";
import { z } from "zod";
import fs from "node:fs/promises";
import os from "node:os";
import path from "node:path";
import crypto from "node:crypto";
import { requireAuth, requireRole } from "../middleware/auth.js";
import { audit } from "../middleware/audit.js";
import { config } from "../config.js";
import {
  runCommand,
  toolStatuses,
  ghidraStatus,
  validateScanTarget,
  buildNmapArgs,
  sanitizeMsfQuery,
  safeFileName,
  parseNmapXml,
  toolCommand,
} from "../services/securityTools.js";
import {
  cyberchefStatus,
  listCyberChefOperations,
  runCyberChefRecipe,
  validateCyberChefRecipe,
} from "../services/cyberchef.js";
import {
  getBackdoorGuardianReport,
  isBackdoorLocked,
  runBackdoorGuardian,
} from "../services/backdoorGuardian.js";

export const securityToolsRouter = Router();

const toolLimiter = rateLimit({
  windowMs: 60 * 1000,
  max: 20,
  standardHeaders: true,
  legacyHeaders: false,
  handler: (_req, res) => {
    res.status(429).json({ error: "Too many security tool requests. Wait one minute." });
  },
});

const authorizedSchema = z.literal(true);

function zodMessage(err: z.ZodError): string {
  const issue = err.issues[0];
  if (issue?.path.includes("authorized")) {
    return "Confirm that you own the target or have written permission to test it.";
  }
  return issue ? `${issue.path.join(".") || "input"}: ${issue.message}` : "Invalid input";
}

securityToolsRouter.get("/status", async (_req, res, next) => {
  try {
    const tools = await toolStatuses();
    tools.cyberchef = cyberchefStatus();
    res.json({
      tools,
      allowedTargets: config.securityTools.allowedTargets,
      uploadLimitBytes: config.securityTools.maxUploadBytes,
      guardianLocked: isBackdoorLocked(),
      cyberchef: {
        operations: listCyberChefOperations(),
        maxInputBytes: config.cyberchef.maxInputBytes,
        maxOutputBytes: config.cyberchef.maxOutputBytes,
        maxRecipeSteps: config.cyberchef.maxRecipeSteps,
      },
      capabilities: {
        nmap: "TCP connect scan with light version detection, or safe non-external scripts. Loopback/allowlisted targets only.",
        wireshark: "Offline PCAP/PCAPNG analysis with capinfos and tshark. No live capture endpoint.",
        metasploit: "Local module metadata search and info only. No exploit, payload or check execution.",
        ghidra: "Headless analysis of an uploaded file when GHIDRA_HOME is set. No binary is bundled.",
        cyberchef: "Safe built-in recipe engine with allowlisted operations (Base64, hex, hexdump, URL, HTML, ROT13, hashes, JSON, encoding detection). No eval and no user code.",
        backdoorGuardian: "Autonomous check of routes, write auth, env flags, CORS, JWT secret and scan targets. Locks tool runs when a critical check fails.",
      },
      notes: [
        "All run endpoints need an admin or analyst JWT. Sign in with Gmail on the backend, or use POST /api/auth/login.",
        "Default targets: 127.0.0.1 and ::1 only. Change SECURITY_TOOLS_ALLOWED_TARGETS only for hosts you own or may test in writing.",
        "The app never runs exploits or payloads. Metasploit is limited to offline module search.",
        "CyberChef runs locally in the backend with allowlisted operations and a size limit. It never runs eval or user code.",
        "Backdoor Guardian checks the backend at start and on a schedule. GET /guardian shows the report; POST /guardian/scan runs it now.",
        "Backdoor Guardian check ids map to OWASP Top 10:2025 categories in the report field owasp (A01, A02, A05, A07, A09). The frontend OWASP scan reads this real backend report when a backend URL and admin/analyst JWT are set.",
        "In this cloud VM the external binaries are not installed and sudo is blocked. Real runs need a backend host with the tools installed; use tools/install-security-tools.sh. Missing tools always return HTTP 503, never fake data.",
      ],
    });
  } catch (err) {
    next(err);
  }
});
