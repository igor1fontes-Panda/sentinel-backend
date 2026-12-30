import { Router } from "express";
import { z } from "zod";
import { requireAuth, requireRole } from "../middleware/auth.js";
import rateLimit from "express-rate-limit";
import {
  listLanguages,
  getLanguage,
  runCodec,
  tutorialFor,
  challengeReport,
  type CodecOp,
} from "../services/programmingLanguages.js";
import { mcpConnect, mcpCall } from "../services/mcpClient.js";
import { searchWeb } from "../services/webSearch.js";
import {
  listAssistants,
  getAssistant,
  BOT_TEAM,
  voicePrimed,
  guardrailCheck,
  challengeAssistants,
  assistantMesh,
  decepticonPlan,
} from "../services/assistants.js";
import {
  listRufloAgents,
  runRufloSwarm,
  rufloBuildStatus,
} from "../services/rufloBuild.js";

export const programmingRouter = Router();

const limiter = rateLimit({
  windowMs: 60 * 1000,
  max: 60,
  standardHeaders: true,
  legacyHeaders: false,
  handler: (_req, res) =>
    res.status(429).json({ error: "Too many requests. Wait one minute." }),
});

const searchLimiter = rateLimit({
  windowMs: 60 * 1000,
  max: 20,
  standardHeaders: true,
  legacyHeaders: false,
  handler: (_req, res) =>
    res.status(429).json({ error: "Too many searches. Wait one minute." }),
});

programmingRouter.get(
  "/programming/search",
  searchLimiter,
  async (req, res) => {
    const schema = z.object({
      q: z.string().min(1).max(300),
      limit: z.coerce.number().int().min(1).max(10).optional(),
    });
    const parsed = schema.safeParse(req.query);
    if (!parsed.success) {
      res
        .status(400)
        .json({ error: parsed.error.issues[0]?.message || "Invalid input" });
      return;
    }
    try {
      const report = await searchWeb(parsed.data.q, parsed.data.limit);
      res.json(report);
    } catch (err) {
      res
        .status(502)
        .json({ error: err instanceof Error ? err.message : "Search failed" });
    }
  },
);

programmingRouter.get("/programming/languages", limiter, (_req, res) => {
  res.json({ count: listLanguages().length, languages: listLanguages() });
});

programmingRouter.get("/programming/languages/:slug", limiter, (req, res) => {
  const lang = getLanguage(req.params.slug);
  if (!lang) {
    res.status(404).json({ error: "Language not found" });
    return;
  }
  res.json({ language: lang, tutorial: tutorialFor(lang.slug) });
});

programmingRouter.post(
  "/programming/codec",
  limiter,
  requireAuth,
  requireRole("admin", "analyst"),
  (req, res) => {
    const schema = z.object({
      input: z.string().max(200000),
      op: z.enum([
        "base64_encode",
        "base64_decode",
        "hex_encode",
        "hex_decode",
        "url_encode",
        "url_decode",
        "html_encode",
        "html_decode",
        "rot13",
        "upper",
        "lower",
        "sha256",
      ]),
    });
    const parsed = schema.safeParse(req.body);
    if (!parsed.success) {
      res
        .status(400)
        .json({ error: parsed.error.issues[0]?.message || "Invalid input" });
      return;
    }
    try {
      const output = runCodec(parsed.data.input, parsed.data.op as CodecOp);
      res.json({
        ok: true,
        op: parsed.data.op,
        inputBytes: Buffer.byteLength(parsed.data.input, "utf8"),
        output,
        outputBytes: Buffer.byteLength(output, "utf8"),
      });
    } catch (err) {
      res
        .status(400)
        .json({ error: err instanceof Error ? err.message : "Codec error" });
    }
  },
);

programmingRouter.post(
  "/programming/mcp/connect",
  limiter,
  requireAuth,
  requireRole("admin", "analyst"),
  async (req, res) => {
    const schema = z.object({
      url: z.string().url().max(500),
      token: z.string().max(500).optional(),
    });
    const parsed = schema.safeParse(req.body);
    if (!parsed.success) {
      res
        .status(400)
        .json({ error: parsed.error.issues[0]?.message || "Invalid input" });
      return;
    }
    try {
      const r = await mcpConnect(parsed.data.url, parsed.data.token);
      res.json(r);
    } catch (err) {
      res.status(400).json({
        error: err instanceof Error ? err.message : "MCP connect error",
      });
    }
  },
);

programmingRouter.post(
  "/programming/mcp/call",
  limiter,
  requireAuth,
  requireRole("admin", "analyst"),
  async (req, res) => {
    const schema = z.object({
      url: z.string().url().max(500),
      token: z.string().max(500).optional(),
      sessionId: z.string().max(200).optional(),
      name: z.string().min(1).max(200),
      arguments: z.record(z.string(), z.any()).optional(),
    });
    const parsed = schema.safeParse(req.body);
    if (!parsed.success) {
      res
        .status(400)
        .json({ error: parsed.error.issues[0]?.message || "Invalid input" });
      return;
    }
    try {
      const r = await mcpCall(
        parsed.data.url,
        parsed.data.token,
        parsed.data.sessionId,
        parsed.data.name,
        parsed.data.arguments,
      );
      res.json(r);
    } catch (err) {
      res
        .status(400)
        .json({ error: err instanceof Error ? err.message : "MCP call error" });
    }
  },
);

programmingRouter.get("/programming/assistants", limiter, (_req, res) => {
  res.json({ assistants: listAssistants() });
});

programmingRouter.get("/programming/assistants/mesh", limiter, (_req, res) => {
  res.json(assistantMesh());
});

programmingRouter.get("/programming/assistants/:name", limiter, (req, res) => {
  const a = getAssistant(req.params.name);
  if (!a) {
    res.status(404).json({ error: "Assistant not found" });
    return;
  }
  res.json({ assistant: a });
});

programmingRouter.get("/programming/bot-team", limiter, (_req, res) => {
  res.json({ bots: BOT_TEAM });
});

programmingRouter.get("/programming/voice", limiter, (_req, res) => {
  res.json(voicePrimed());
});

programmingRouter.post(
  "/programming/decepticon/plan",
  limiter,
  requireAuth,
  requireRole("admin", "analyst"),
  (req, res) => {
    const schema = z.object({
      objective: z.string().min(1).max(500),
      scope: z.string().min(1).max(500),
      authorized: z.boolean(),
      constraints: z.string().max(500).optional(),
    });
    const parsed = schema.safeParse(req.body);
    if (!parsed.success) {
      res
        .status(400)
        .json({ error: parsed.error.issues[0]?.message || "Invalid input" });
      return;
    }
    res.json(decepticonPlan(parsed.data));
  },
);

programmingRouter.post(
  "/programming/guardrail-check",
  limiter,
  requireAuth,
  (req, res) => {
    const schema = z.object({
      action: z.string().min(1).max(200),
      risk: z.enum(["low", "medium", "high"]),
    });
    const parsed = schema.safeParse(req.body);
    if (!parsed.success) {
      res
        .status(400)
        .json({ error: parsed.error.issues[0]?.message || "Invalid input" });
      return;
    }
    res.json(guardrailCheck(parsed.data.action, parsed.data.risk));
  },
);

programmingRouter.get("/programming/challenge", limiter, (_req, res) => {
  const lang = challengeReport();
  const asst = challengeAssistants();
  res.json({ ok: lang.ok && asst.ok, languages: lang, assistants: asst });
});

programmingRouter.get("/programming/tutorial/:slug", limiter, (req, res) => {
  const t = tutorialFor(req.params.slug);
  if (!t) {
    res.status(404).json({ error: "Language not found" });
    return;
  }
  res.json(t);
});

// Ruflo-style build module: agent registry, swarm run, consensus vote.
programmingRouter.get(
  "/programming/ruflo/status",
  limiter,
  async (_req, res) => {
    res.json(await rufloBuildStatus());
  },
);

programmingRouter.get(
  "/programming/ruflo/agents",
  limiter,
  async (_req, res) => {
    const agents = await listRufloAgents();
    res.json({ count: agents.length, agents });
  },
);

programmingRouter.post(
  "/programming/ruflo/run",
  limiter,
  requireAuth,
  requireRole("admin", "analyst"),
  async (_req, res) => {
    try {
      const report = await runRufloSwarm();
      res.json(report);
    } catch (err) {
      res.status(500).json({
        error: err instanceof Error ? err.message : "Ruflo swarm failed",
      });
    }
  },
);
