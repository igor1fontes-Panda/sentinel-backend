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
import { runCommand, toolStatuses, ghidraStatus, validateScanTarget, buildNmapArgs, sanitizeMsfQuery, safeFileName, parseNmapXml, toolCommand } from "../services/securityTools.js";
import { cyberchefStatus, listCyberChefOperations, runCyberChefRecipe, validateCyberChefRecipe } from "../services/cyberchef.js";
import { getBackdoorGuardianReport, isBackdoorLocked, runBackdoorGuardian } from "../services/backdoorGuardian.js";

export const securityToolsRouter = Router();

const toolLimiter = rateLimit({ windowMs: 60 * 1000, max: 20, standardHeaders: true, legacyHeaders: false, handler: (_req, res) => { res.status(429).json({ error: "Too many security tool requests." }); } });
const authorizedSchema = z.literal(true);

function zodMessage(err: z.ZodError): string { const issue = err.errors[0]; if (issue?.path.includes("authorized")) return "Confirm that you own the target or have written permission."; return issue ? `${issue.path.join(".") || "input"}: ${issue.message}` : "Invalid input"; }

securityToolsRouter.get("/status", async (_req, res, next) => {
  try {
    const tools = await toolStatuses();
    tools.cyberchef = cyberchefStatus();
    res.json({ tools, allowedTargets: config.securityTools.allowedTargets, uploadLimitBytes: config.securityTools.maxUploadBytes, guardianLocked: isBackdoorLocked(), cyberchef: { operations: listCyberChefOperations(), maxInputBytes: config.cyberchef.maxInputBytes, maxOutputBytes: config.cyberchef.maxOutputBytes, maxRecipeSteps: config.cyberchef.maxRecipeSteps }, capabilities: { nmap: "TCP connect scan", wireshark: "Offline PCAP analysis", metasploit: "Module search only", ghidra: "Headless analysis", cyberchef: "Safe recipe engine", backdoorGuardian: "Autonomous check" }, notes: ["All run endpoints need admin/analyst JWT.", "Default targets: 127.0.0.1 and ::1 only.", "The app never runs exploits.", "Missing tools return HTTP 503."] });
  } catch (err) { next(err); }
});

securityToolsRouter.post("/nmap/scan", toolLimiter, requireAuth, requireRole("admin", "analyst"), async (req, res, next) => {
  try {
    const schema = z.object({ target: z.string().min(1).max(253), mode: z.enum(["inventory", "safe_scripts"]).default("inventory"), authorized: authorizedSchema });
    const parsed = schema.safeParse(req.body);
    if (!parsed.success) { res.status(400).json({ error: zodMessage(parsed.error) }); return; }
    const body = parsed.data;
    const check = validateScanTarget(body.target);
    if (!check.ok) { res.status(400).json({ error: check.reason }); return; }
    const tools = await toolStatuses();
    if (!tools.nmap.available) { res.status(503).json({ error: "Nmap not installed.", tool: tools.nmap }); return; }
    const args = buildNmapArgs(body.target, body.mode);
    const r = await runCommand(toolCommand("nmap"), args, { timeoutMs: 90000, maxBytes: 2 * 1024 * 1024 });
    if (r.timedOut) { res.status(504).json({ error: "Nmap timed out.", durationMs: r.durationMs }); return; }
    if (!r.ok) { res.status(502).json({ error: (r.error || r.stderr || "Nmap failed").slice(0, 1000), durationMs: r.durationMs }); return; }
    const hosts = parseNmapXml(r.stdout);
    const openPorts = hosts.reduce((n, h) => n + h.ports.filter((p) => p.state === "open").length, 0);
    await audit(req.user?.id ?? null, "security-tools.nmap", "scan", body.target, req.ip, { mode: body.mode, hosts: hosts.length, openPorts, durationMs: r.durationMs });
    res.json({ ok: true, target: body.target, mode: body.mode, command: ["nmap", ...args].join(" "), hosts, summary: { hostCount: hosts.length, openPorts }, durationMs: r.durationMs });
  } catch (err) { next(err); }
});

securityToolsRouter.post("/wireshark/analyze", toolLimiter, requireAuth, requireRole("admin", "analyst"), async (req, res, next) => {
  let tmpDir = "";
  try {
    const schema = z.object({ filename: z.string().min(1).max(120), dataBase64: z.string().min(1), authorized: authorizedSchema });
    const parsed = schema.safeParse(req.body);
    if (!parsed.success) { res.status(400).json({ error: zodMessage(parsed.error) }); return; }
    const nameCheck = safeFileName(parsed.data.filename, /\.(pcap|pcapng|cap)$/i);
    if (!nameCheck.ok || !nameCheck.name) { res.status(400).json({ error: nameCheck.reason }); return; }
    const raw = parsed.data.dataBase64.replace(/^data:[^,]*,/, "");
    const buf = Buffer.from(raw, "base64");
    if (!buf.length) { res.status(400).json({ error: "Uploaded file is empty" }); return; }
    if (buf.length > config.securityTools.maxUploadBytes) { res.status(413).json({ error: "File too large." }); return; }
    const tools = await toolStatuses();
    if (!tools.tshark.available) { res.status(503).json({ error: "tshark not installed.", tool: tools.tshark }); return; }
    tmpDir = await fs.mkdtemp(path.join(os.tmpdir(), "sentinel-pcap-"));
    const filePath = path.join(tmpDir, nameCheck.name);
    await fs.writeFile(filePath, buf);
    let capinfos = "";
    if (tools.capinfos.available) { const ci = await runCommand(toolCommand("capinfos"), ["-t", "-c", filePath], { timeoutMs: 20000, maxBytes: 200000 }); capinfos = (ci.stdout || ci.stderr || "").slice(0, 4000); }
    const phs = await runCommand(toolCommand("tshark"), ["-r", filePath, "-q", "-z", "io,phs"], { timeoutMs: 45000, maxBytes: 400000 });
    if (phs.timedOut) { res.status(504).json({ error: "tshark timed out." }); return; }
    if (!phs.ok) { res.status(502).json({ error: (phs.error || phs.stderr || "tshark failed").slice(0, 1000) }); return; }
    const packets = await runCommand(toolCommand("tshark"), ["-r", filePath, "-c", "200", "-T", "fields", "-E", "header=y", "-E", "separator=,", "-E", "quote=d", "-e", "frame.number", "-e", "frame.time_relative", "-e", "ip.src", "-e", "ip.dst", "-e", "_ws.col.Protocol", "-e", "frame.len", "-e", "_ws.col.Info"], { timeoutMs: 45000, maxBytes: 1000000 });
    await audit(req.user?.id ?? null, "security-tools.wireshark", "pcap", nameCheck.name, req.ip, { bytes: buf.length, packetsOk: packets.ok, durationMs: phs.durationMs });
    res.json({ ok: true, filename: nameCheck.name, bytes: buf.length, capinfos, protocolHierarchy: (phs.stdout || "").slice(0, 12000), packets: packets.ok ? packets.stdout.slice(0, 16000) : "", packetsError: packets.ok ? undefined : (packets.error || packets.stderr || "packet list failed").slice(0, 500), durationMs: phs.durationMs, note: "Offline analysis only." });
  } catch (err) { next(err); }
  finally { if (tmpDir) try { await fs.rm(tmpDir, { recursive: true, force: true }); } catch { } }
});

securityToolsRouter.post("/metasploit/search", toolLimiter, requireAuth, requireRole("admin", "analyst"), async (req, res, next) => {
  try {
    const schema = z.object({ query: z.string().min(1).max(80) });
    const parsed = schema.safeParse(req.body);
    if (!parsed.success) { res.status(400).json({ error: zodMessage(parsed.error) }); return; }
    const q = sanitizeMsfQuery(parsed.data.query);
    if (!q.ok || !q.query) { res.status(400).json({ error: q.reason }); return; }
    const tools = await toolStatuses();
    if (!tools.msfconsole.available) { res.status(503).json({ error: "msfconsole not installed.", tool: tools.msfconsole }); return; }
    const r = await runCommand(toolCommand("msfconsole"), ["-q", "-x", `search ${q.query}; exit`], { timeoutMs: 60000, maxBytes: 500000 });
    if (r.timedOut) { res.status(504).json({ error: "msfconsole timed out." }); return; }
    if (!r.ok) { res.status(502).json({ error: (r.error || r.stderr || "msfconsole failed").slice(0, 1000) }); return; }
    await audit(req.user?.id ?? null, "security-tools.metasploit-search", "module-search", q.query, req.ip, { durationMs: r.durationMs });
    res.json({ ok: true, query: q.query, output: r.stdout.slice(0, 12000), durationMs: r.durationMs, note: "Metadata search only." });
  } catch (err) { next(err); }
});

securityToolsRouter.post("/ghidra/analyze", toolLimiter, requireAuth, requireRole("admin", "analyst"), async (req, res, next) => {
  let tmpDir = "";
  try {
    const schema = z.object({ filename: z.string().min(1).max(120), dataBase64: z.string().min(1), authorized: authorizedSchema });
    const parsed = schema.safeParse(req.body);
    if (!parsed.success) { res.status(400).json({ error: zodMessage(parsed.error) }); return; }
    const nameCheck = safeFileName(parsed.data.filename, /\.(apk|dex|elf|exe|dll|so|bin|zip)$/i);
    if (!nameCheck.ok || !nameCheck.name) { res.status(400).json({ error: nameCheck.reason }); return; }
    const raw = parsed.data.dataBase64.replace(/^data:[^,]*,/, "");
    const buf = Buffer.from(raw, "base64");
    if (!buf.length) { res.status(400).json({ error: "Uploaded file is empty" }); return; }
    if (buf.length > config.securityTools.maxUploadBytes) { res.status(413).json({ error: "File too large." }); return; }
    const ghidra = await ghidraStatus();
    if (!ghidra.available) { res.status(503).json({ error: "Ghidra not configured.", tool: ghidra }); return; }
    tmpDir = await fs.mkdtemp(path.join(os.tmpdir(), "sentinel-ghidra-"));
    const filePath = path.join(tmpDir, nameCheck.name);
    const projectDir = path.join(tmpDir, "project");
    const logPath = path.join(tmpDir, "ghidra.log");
    await fs.writeFile(filePath, buf);
    const args = [projectDir, "SentinelJob", "-import", filePath, "-deleteProject", "-analysisTimeoutPerFile", "120", "-max-cpu", "2", "-log", logPath];
    const r = await runCommand(ghidra.command, args, { timeoutMs: 180000, maxBytes: 1000000 });
    let logText = "";
    try { logText = (await fs.readFile(logPath, "utf8")).slice(0, 16000); } catch { logText = ""; }
    if (r.timedOut) { res.status(504).json({ error: "Ghidra timed out.", durationMs: r.durationMs }); return; }
    if (!r.ok) { res.status(502).json({ error: (r.error || r.stderr || "Ghidra failed").slice(0, 1000), output: (logText || r.stdout || "").slice(0, 4000), durationMs: r.durationMs }); return; }
    await audit(req.user?.id ?? null, "security-tools.ghidra", "binary", nameCheck.name, req.ip, { bytes: buf.length, durationMs: r.durationMs });
    res.json({ ok: true, filename: nameCheck.name, bytes: buf.length, output: (logText || r.stdout || "").slice(0, 16000), durationMs: r.durationMs, note: "Headless analysis ran in temp project." });
  } catch (err) { next(err); }
  finally { if (tmpDir) try { await fs.rm(tmpDir, { recursive: true, force: true }); } catch { } }
});

securityToolsRouter.post("/cyberchef/run", toolLimiter, requireAuth, requireRole("admin", "analyst"), async (req, res, next) => {
  try {
    const recipeStep = z.union([z.string().min(1).max(40), z.object({ op: z.string().min(1).max(40) })]);
    const schema = z.object({ input: z.string().max(200000), recipe: z.array(recipeStep).min(1).max(config.cyberchef.maxRecipeSteps) });
    const parsed = schema.safeParse(req.body);
    if (!parsed.success) { res.status(400).json({ error: zodMessage(parsed.error) }); return; }
    const checked = validateCyberChefRecipe(parsed.data.recipe, config.cyberchef.maxRecipeSteps);
    if (!checked.ok || !checked.ops) { res.status(400).json({ error: checked.reason || "Invalid recipe" }); return; }
    const inputBytes = Buffer.byteLength(parsed.data.input, "utf8");
    if (inputBytes > config.cyberchef.maxInputBytes) { res.status(413).json({ error: `Input too large (${inputBytes} bytes).` }); return; }
    const started = Date.now();
    let result: ReturnType<typeof runCyberChefRecipe>;
    try { result = runCyberChefRecipe(parsed.data.input, checked.ops, { maxInputBytes: config.cyberchef.maxInputBytes, maxOutputBytes: config.cyberchef.maxOutputBytes, maxSteps: config.cyberchef.maxRecipeSteps }); }
    catch (err) { res.status(400).json({ error: err instanceof Error ? err.message : "CyberChef error" }); return; }
    await audit(req.user?.id ?? null, "security-tools.cyberchef", "recipe", checked.ops.join(","), req.ip, { steps: checked.ops.length, inputBytes: result.inputBytes, outputBytes: result.outputBytes, durationMs: Date.now() - started });
    res.json({ ok: true, recipe: result.ops, inputBytes: result.inputBytes, output: result.output, outputBytes: result.outputBytes, limits: { maxInputBytes: config.cyberchef.maxInputBytes, maxOutputBytes: config.cyberchef.maxOutputBytes, maxRecipeSteps: config.cyberchef.maxRecipeSteps }, note: "Built-in safe CyberChef operations." });
  } catch (err) { next(err); }
});

securityToolsRouter.get("/guardian", requireAuth, requireRole("admin", "analyst"), (_req, res, next) => {
  try { res.json(getBackdoorGuardianReport()); } catch (err) { next(err); }
});

securityToolsRouter.post("/guardian/scan", toolLimiter, requireAuth, requireRole("admin", "analyst"), async (req, res, next) => {
  try {
    const report = runBackdoorGuardian();
    await audit(req.user?.id ?? null, "security-tools.backdoor-guardian", "scan", "backdoor-guardian", req.ip, { locked: report.locked, critical: report.summary.critical, warn: report.summary.warn });
    res.json(report);
  } catch (err) { next(err); }
});
