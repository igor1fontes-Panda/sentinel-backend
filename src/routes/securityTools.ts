import { Router } from "express";
import rateLimit from "express-rate-limit";
import { z } from "zod";
import fs from "node:fs/promises";
import os from "node:os";
import path from "node:path";
import crypto from "node:crypto";
import { requireAuth, requireRole } from "../middleware/auth.js";
import { audit } from "../middleware/audit.js";
import { TOOL_CATALOG } from "../services/toolCatalog.js";
import { intelSearch } from "../services/intelSearch.js";
import { config } from "../config.js";
import {
  runCommand,
  toolStatuses,
  validateScanTarget,
  buildNmapArgs,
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
      capabilities: Object.fromEntries(TOOL_CATALOG.map((t) => [t.id, t.guardrails])),
      notes: [
        "All run endpoints need an admin or analyst JWT. Sign in with Gmail on the backend, or use POST /api/auth/login.",
        "Default targets: 127.0.0.1 and ::1 only. Change SECURITY_TOOLS_ALLOWED_TARGETS only for hosts you own or may test in writing.",
        "CyberChef runs locally in the backend with allowlisted operations and a size limit. It never runs eval or user code.",
        "Backdoor Guardian checks the backend at start and on a schedule. GET /guardian shows the report; POST /guardian/scan runs it now.",
        "Backdoor Guardian check ids map to OWASP Top 10:2025 categories in the report field owasp (A01, A02, A05, A07, A09). The frontend OWASP scan reads this real backend report when a backend URL and admin/analyst JWT are set.",
        "Missing tools always return HTTP 503, never fake data.",
      ],
      catalog: TOOL_CATALOG,
    });
  } catch (err) {
    next(err);
  }
});

securityToolsRouter.post("/nmap/scan", toolLimiter, requireAuth, requireRole("admin", "analyst"), async (req, res, next) => {
  try {
    const schema = z.object({
      target: z.string().min(1).max(253),
      mode: z.enum(["inventory", "safe_scripts"]).default("inventory"),
      authorized: authorizedSchema,
    });
    const parsed = schema.safeParse(req.body);
    if (!parsed.success) {
      res.status(400).json({ error: zodMessage(parsed.error) });
      return;
    }
    const body = parsed.data;
    const check = validateScanTarget(body.target);
    if (!check.ok) {
      res.status(400).json({ error: check.reason });
      return;
    }
    const tools = await toolStatuses();
    if (!tools.nmap.available) {
      res.status(503).json({
        error: "Nmap is not installed or not runnable on the backend host. Install it or set NMAP_BIN.",
        tool: tools.nmap,
      });
      return;
    }
    const args = buildNmapArgs(body.target, body.mode);
    const r = await runCommand(toolCommand("nmap"), args, { timeoutMs: 90000, maxBytes: 2 * 1024 * 1024 });
    if (r.timedOut) {
      res.status(504).json({ error: "Nmap timed out.", durationMs: r.durationMs });
      return;
    }
    if (!r.ok) {
      res.status(502).json({ error: (r.error || r.stderr || "Nmap failed").slice(0, 1000), durationMs: r.durationMs });
      return;
    }
    const hosts = parseNmapXml(r.stdout);
    const openPorts = hosts.reduce((n, h) => n + h.ports.filter((p) => p.state === "open").length, 0);
    await audit(req.user?.id ?? null, "security-tools.nmap", "scan", body.target, req.ip, {
      mode: body.mode,
      hosts: hosts.length,
      openPorts,
      durationMs: r.durationMs,
    });
    res.json({
      ok: true,
      target: body.target,
      mode: body.mode,
      command: ["nmap", ...args].join(" "),
      hosts,
      summary: { hostCount: hosts.length, openPorts },
      durationMs: r.durationMs,
    });
  } catch (err) {
    next(err);
  }
});

securityToolsRouter.post("/wireshark/analyze", toolLimiter, requireAuth, requireRole("admin", "analyst"), async (req, res, next) => {
  let tmpDir = "";
  try {
    const schema = z.object({
      filename: z.string().min(1).max(120),
      dataBase64: z.string().min(1),
      authorized: authorizedSchema,
    });
    const parsed = schema.safeParse(req.body);
    if (!parsed.success) {
      res.status(400).json({ error: zodMessage(parsed.error) });
      return;
    }
    const nameCheck = safeFileName(parsed.data.filename, /\.(pcap|pcapng|cap)$/i);
    if (!nameCheck.ok || !nameCheck.name) {
      res.status(400).json({ error: nameCheck.reason });
      return;
    }
    const raw = parsed.data.dataBase64.replace(/^data:[^,]*,/, "");
    const buf = Buffer.from(raw, "base64");
    if (!buf.length) {
      res.status(400).json({ error: "Uploaded file is empty" });
      return;
    }
    if (buf.length > config.securityTools.maxUploadBytes) {
      res.status(413).json({ error: "File is too large. Limit is " + config.securityTools.maxUploadBytes + " bytes." });
      return;
    }
    const tools = await toolStatuses();
    if (!tools.tshark.available) {
      res.status(503).json({
        error: "tshark is not installed or not runnable on the backend host. Install Wireshark CLI or set TSHARK_BIN.",
        tool: tools.tshark,
      });
      return;
    }
    tmpDir = await fs.mkdtemp(path.join(os.tmpdir(), "sentinel-pcap-"));
    const filePath = path.join(tmpDir, nameCheck.name);
    await fs.writeFile(filePath, buf);
    let capinfos = "";
    if (tools.capinfos.available) {
      const ci = await runCommand(toolCommand("capinfos"), ["-t", "-c", filePath], { timeoutMs: 20000, maxBytes: 200000 });
      capinfos = (ci.stdout || ci.stderr || "").slice(0, 4000);
    }
    const phs = await runCommand(toolCommand("tshark"), ["-r", filePath, "-q", "-z", "io,phs"], {
      timeoutMs: 45000,
      maxBytes: 400000,
    });
    if (phs.timedOut) {
      res.status(504).json({ error: "tshark timed out." });
      return;
    }
    if (!phs.ok) {
      res.status(502).json({ error: (phs.error || phs.stderr || "tshark failed").slice(0, 1000) });
      return;
    }
    const packets = await runCommand(
      toolCommand("tshark"),
      [
        "-r",
        filePath,
        "-c",
        "200",
        "-T",
        "fields",
        "-E",
        "header=y",
        "-E",
        "separator=,",
        "-E",
        "quote=d",
        "-e",
        "frame.number",
        "-e",
        "frame.time_relative",
        "-e",
        "ip.src",
        "-e",
        "ip.dst",
        "-e",
        "_ws.col.Protocol",
        "-e",
        "frame.len",
        "-e",
        "_ws.col.Info",
      ],
      { timeoutMs: 45000, maxBytes: 1000000 },
    );
    await audit(req.user?.id ?? null, "security-tools.wireshark", "pcap", nameCheck.name, req.ip, {
      bytes: buf.length,
      packetsOk: packets.ok,
      durationMs: phs.durationMs,
    });
    res.json({
      ok: true,
      filename: nameCheck.name,
      bytes: buf.length,
      capinfos,
      protocolHierarchy: (phs.stdout || "").slice(0, 12000),
      packets: packets.ok ? packets.stdout.slice(0, 16000) : "",
      packetsError: packets.ok ? undefined : (packets.error || packets.stderr || "packet list failed").slice(0, 500),
      durationMs: phs.durationMs,
      note: "Offline analysis only. The file was deleted from the backend temp folder after analysis.",
    });
  } catch (err) {
    next(err);
  } finally {
    if (tmpDir) {
      try {
        await fs.rm(tmpDir, { recursive: true, force: true });
      } catch {
        // temp cleanup is best effort
      }
    }
  }
});

securityToolsRouter.post("/binary/analyze", toolLimiter, requireAuth, requireRole("admin", "analyst"), async (req, res, next) => {
  let tmpDir = "";
  const started = Date.now();
  try {
    const schema = z.object({
      filename: z.string().min(1).max(120),
      dataBase64: z.string().min(1),
      authorized: authorizedSchema,
    });
    const parsed = schema.safeParse(req.body);
    if (!parsed.success) {
      res.status(400).json({ error: zodMessage(parsed.error) });
      return;
    }
    const nameCheck = safeFileName(parsed.data.filename, /\.(exe|dll|so|elf|bin|apk|dex|zip|o|a)$/i);
    if (!nameCheck.ok || !nameCheck.name) {
      // Allow any file type for analysis; fall back to a generic safe name.
      const fallback = safeFileName("sample.bin", /\.bin$/i);
      if (!fallback.ok || !fallback.name) {
        res.status(400).json({ error: nameCheck.reason });
        return;
      }
    }
    const finalName = nameCheck.ok && nameCheck.name ? nameCheck.name : "sample.bin";
    const raw = parsed.data.dataBase64.replace(/^data:[^,]*,/, "");
    const buf = Buffer.from(raw, "base64");
    if (!buf.length) {
      res.status(400).json({ error: "Uploaded file is empty" });
      return;
    }
    if (buf.length > config.securityTools.maxUploadBytes) {
      res.status(413).json({ error: "File is too large. Limit is " + config.securityTools.maxUploadBytes + " bytes." });
      return;
    }
    const sha256 = crypto.createHash("sha256").update(buf).digest("hex");
    const md5 = crypto.createHash("md5").update(buf).digest("hex");
    const tools = await toolStatuses();
    if (!tools.rabin2.available) {
      res.status(503).json({
        error: "rabin2 (radare2) is not installed or not runnable on the backend host. Install radare2 or set RABIN2_BIN.",
        tool: tools.rabin2,
      });
      return;
    }
    tmpDir = await fs.mkdtemp(path.join(os.tmpdir(), "sentinel-binary-"));
    const filePath = path.join(tmpDir, finalName);
    await fs.writeFile(filePath, buf);
    // rabin2 JSON output
    const rabin = await runCommand(toolCommand("rabin2"), ["-j", "-I", filePath], { timeoutMs: 60000, maxBytes: 2 * 1024 * 1024 });
    let info: any = {};
    let entrypoints: any = null;
    let imports: any = null;
    let symbols: any = null;
    let stringsCount: number | null = null;
    let sections: any = null;
    if (rabin.ok) {
      try { info = JSON.parse(rabin.stdout); } catch { info = { raw: rabin.stdout.slice(0, 4000) }; }
    }
    const rEntries = await runCommand(toolCommand("rabin2"), ["-j", "-e", filePath], { timeoutMs: 60000, maxBytes: 1024 * 1024 });
    if (rEntries.ok) { try { entrypoints = JSON.parse(rEntries.stdout); } catch { entrypoints = rEntries.stdout.slice(0, 4000); } }
    const rImports = await runCommand(toolCommand("rabin2"), ["-j", "-i", filePath], { timeoutMs: 60000, maxBytes: 2 * 1024 * 1024 });
    if (rImports.ok) { try { imports = JSON.parse(rImports.stdout); } catch { imports = rImports.stdout.slice(0, 4000); } }
    const rSyms = await runCommand(toolCommand("rabin2"), ["-j", "-s", filePath], { timeoutMs: 60000, maxBytes: 2 * 1024 * 1024 });
    if (rSyms.ok) { try { symbols = JSON.parse(rSyms.stdout); } catch { symbols = rSyms.stdout.slice(0, 4000); } }
    const rStrings = await runCommand(toolCommand("rabin2"), ["-j", "-z", filePath], { timeoutMs: 60000, maxBytes: 2 * 1024 * 1024 });
    if (rStrings.ok) {
      try {
        const parsedStrings = JSON.parse(rStrings.stdout);
        stringsCount = Array.isArray(parsedStrings) ? parsedStrings.length : (parsedStrings?.strings?.length ?? null);
      } catch {
        stringsCount = (rStrings.stdout.match(/\n/g) || []).length;
      }
    }
    const rSections = await runCommand(toolCommand("rabin2"), ["-j", "-S", filePath], { timeoutMs: 60000, maxBytes: 2 * 1024 * 1024 });
    if (rSections.ok) { try { sections = JSON.parse(rSections.stdout); } catch { sections = rSections.stdout.slice(0, 4000); } }
    // Optional rizin function count
    let functionCount: number | null = null;
    const rizinCmd = process.env.RIZIN_BIN || process.env.R2_BIN || "rizin";
    try {
      const r2 = await runCommand(rizinCmd, ["-q", "-c", "aaa; aflj", filePath], { timeoutMs: 120000, maxBytes: 2 * 1024 * 1024 });
      if (r2.ok) {
        try {
          const j = JSON.parse(r2.stdout);
          functionCount = Array.isArray(j) ? j.length : (j?.functions?.length ?? null);
        } catch {
          functionCount = (r2.stdout.match(/\n/g) || []).length;
        }
      }
    } catch {
      functionCount = null;
    }
    // YARA
    let yaraMatches: any[] = [];
    const yaraTools = tools.yara;
    if (yaraTools.available) {
      const rulesDir = path.resolve(process.cwd(), "config", "yara");
      const yaraRes = await runCommand(toolCommand("yara"), ["-r", rulesDir, filePath], { timeoutMs: 60000, maxBytes: 1024 * 1024 });
      const lines = (yaraRes.stdout || "").split(/\r?\n/).filter(Boolean);
      yaraMatches = lines.map((l) => {
        const parts = l.trim().split(/\s+/);
        return { rule: parts[0], file: parts.slice(1).join(" ") };
      });
    }
    await audit(req.user?.id ?? null, "security-tools.binary", "analyze", finalName, req.ip, {
      bytes: buf.length,
      sha256,
      durationMs: Date.now() - started,
    });
    res.json({
      ok: true,
      filename: finalName,
      bytes: buf.length,
      sha256,
      md5,
      info,
      entrypoints,
      imports,
      symbolsCount: Array.isArray(symbols) ? symbols.length : (symbols?.symbols?.length ?? null),
      stringsCount,
      sections,
      functionCount,
      yaraMatches,
      yaraAvailable: yaraTools.available,
      durationMs: Date.now() - started,
      note: "Static analysis only. The file was deleted from the backend temp folder after analysis.",
    });
  } catch (err) {
    next(err);
  } finally {
    if (tmpDir) {
      try { await fs.rm(tmpDir, { recursive: true, force: true }); } catch { /* best effort */ }
    }
  }
});

securityToolsRouter.post("/cyberchef/run", toolLimiter, requireAuth, requireRole("admin", "analyst"), async (req, res, next) => {
  try {
    const recipeStep = z.union([
      z.string().min(1).max(40),
      z.object({ op: z.string().min(1).max(40) }),
    ]);
    const schema = z.object({
      input: z.string().max(200000),
      recipe: z.array(recipeStep).min(1).max(config.cyberchef.maxRecipeSteps),
    });
    const parsed = schema.safeParse(req.body);
    if (!parsed.success) {
      res.status(400).json({ error: zodMessage(parsed.error) });
      return;
    }
    const checked = validateCyberChefRecipe(parsed.data.recipe, config.cyberchef.maxRecipeSteps);
    if (!checked.ok || !checked.ops) {
      res.status(400).json({ error: checked.reason || "Invalid recipe" });
      return;
    }
    const inputBytes = Buffer.byteLength(parsed.data.input, "utf8");
    if (inputBytes > config.cyberchef.maxInputBytes) {
      res.status(413).json({
        error: `Input is too large (${inputBytes} bytes). Limit is ${config.cyberchef.maxInputBytes} bytes.`,
      });
      return;
    }
    const started = Date.now();
    let result: ReturnType<typeof runCyberChefRecipe>;
    try {
      result = runCyberChefRecipe(parsed.data.input, checked.ops, {
        maxInputBytes: config.cyberchef.maxInputBytes,
        maxOutputBytes: config.cyberchef.maxOutputBytes,
        maxSteps: config.cyberchef.maxRecipeSteps,
      });
    } catch (err) {
      res.status(400).json({ error: err instanceof Error ? err.message : "CyberChef error" });
      return;
    }
    await audit(req.user?.id ?? null, "security-tools.cyberchef", "recipe", checked.ops.join(","), req.ip, {
      steps: checked.ops.length,
      inputBytes: result.inputBytes,
      outputBytes: result.outputBytes,
      durationMs: Date.now() - started,
    });
    res.json({
      ok: true,
      recipe: result.ops,
      inputBytes: result.inputBytes,
      output: result.output,
      outputBytes: result.outputBytes,
      limits: {
        maxInputBytes: config.cyberchef.maxInputBytes,
        maxOutputBytes: config.cyberchef.maxOutputBytes,
        maxRecipeSteps: config.cyberchef.maxRecipeSteps,
      },
      note: "Built-in safe CyberChef-compatible operations. Input stays on the backend and is not sent to a third party.",
    });
  } catch (err) {
    next(err);
  }
});

securityToolsRouter.post("/intel/search", toolLimiter, requireAuth, requireRole("admin", "analyst"), async (req, res, next) => {
  try {
    const schema = z.object({ query: z.string().min(1).max(200) });
    const parsed = schema.safeParse(req.body);
    if (!parsed.success) {
      res.status(400).json({ error: zodMessage(parsed.error) });
      return;
    }
    const result = await intelSearch(parsed.data.query);
    await audit(req.user?.id ?? null, "security-tools.intel", "search", parsed.data.query, req.ip, {
      results: result.results.length,
    });
    res.json(result);
  } catch (err) {
    next(err);
  }
});

securityToolsRouter.get("/guardian", requireAuth, requireRole("admin", "analyst"), (_req, res, next) => {
  try {
    res.json(getBackdoorGuardianReport());
  } catch (err) {
    next(err);
  }
});

securityToolsRouter.post("/guardian/scan", toolLimiter, requireAuth, requireRole("admin", "analyst"), async (req, res, next) => {
  try {
    const report = runBackdoorGuardian();
    await audit(req.user?.id ?? null, "security-tools.backdoor-guardian", "scan", "backdoor-guardian", req.ip, {
      locked: report.locked,
      critical: report.summary.critical,
      warn: report.summary.warn,
    });
    res.json(report);
  } catch (err) {
    next(err);
  }
});
