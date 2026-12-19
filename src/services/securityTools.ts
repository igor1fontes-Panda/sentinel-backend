import { spawn } from "node:child_process";
import fs from "node:fs/promises";
import path from "node:path";
import net from "node:net";
import { config } from "../config.js";

export interface CommandResult {
  ok: boolean;
  code: number | null;
  stdout: string;
  stderr: string;
  error?: string;
  timedOut?: boolean;
  durationMs: number;
}

export interface ToolInfo {
  available: boolean;
  command: string;
  version: string;
  detail?: string;
}

export interface NmapPort {
  protocol: string;
  port: number;
  state: string;
  service: string;
  product: string;
  version: string;
}

export interface NmapHost {
  address: string;
  addressType: string;
  hostname: string;
  state: string;
  ports: NmapPort[];
}

export function toolCommand(name: "nmap" | "tshark" | "capinfos" | "msfconsole" | "nuclei" | "subfinder" | "httpx" | "trivy"): string {
  const envKey = {
    nmap: "NMAP_BIN",
    tshark: "TSHARK_BIN",
    capinfos: "CAPINFOS_BIN",
    msfconsole: "MSFCONSOLE_BIN",
    nuclei: "NUCLEI_BIN",
    subfinder: "SUBFINDER_BIN",
    httpx: "HTTPX_BIN",
    trivy: "TRIVY_BIN",
  }[name];
  return process.env[envKey] || name;
}

export function runCommand(
  cmd: string,
  args: string[],
  opts: { timeoutMs?: number; maxBytes?: number } = {},
): Promise<CommandResult> {
  const timeoutMs = opts.timeoutMs ?? 60000;
  const maxBytes = opts.maxBytes ?? 2 * 1024 * 1024;
  return new Promise((resolve) => {
    const started = Date.now();
    let stdout = "";
    let stderr = "";
    let timedOut = false;
    let settled = false;
    const done = (res: Omit<CommandResult, "durationMs">) => {
      if (settled) return;
      settled = true;
      resolve({ ...res, durationMs: Date.now() - started });
    };
    let child: ReturnType<typeof spawn>;
    try {
      child = spawn(cmd, args, { stdio: ["ignore", "pipe", "pipe"], shell: false });
    } catch (err) {
      done({
        ok: false,
        code: null,
        stdout: "",
        stderr: "",
        error: err instanceof Error ? err.message : String(err),
      });
      return;
    }
    const timer = setTimeout(() => {
      timedOut = true;
      try {
        child.kill("SIGKILL");
      } catch {
        // process already gone
      }
    }, timeoutMs);
    child.stdout?.on("data", (d: Buffer) => {
      if (stdout.length < maxBytes) stdout += d.toString("utf8");
    });
    child.stderr?.on("data", (d: Buffer) => {
      if (stderr.length < maxBytes) stderr += d.toString("utf8");
    });
    child.on("error", (err) => {
      clearTimeout(timer);
      done({ ok: false, code: null, stdout, stderr, error: err.message });
    });
    child.on("close", (code) => {
      clearTimeout(timer);
      done({
        ok: code === 0 && !timedOut,
        code,
        stdout: stdout.slice(0, maxBytes),
        stderr: stderr.slice(0, maxBytes),
        error: timedOut ? "Command timed out" : undefined,
        timedOut,
      });
    });
  });
}

// Tool detection is cached so the status endpoint cannot spawn processes on every call.
const toolCache = new Map<string, { at: number; value: ToolInfo }>();
const TOOL_CACHE_MS = 5 * 60 * 1000;

async function detectTool(
  name: "nmap" | "tshark" | "capinfos" | "msfconsole" | "nuclei" | "subfinder" | "httpx" | "trivy",
  versionArgs: string[],
): Promise<ToolInfo> {
  const command = toolCommand(name);
  const cached = toolCache.get(name);
  if (cached && Date.now() - cached.at < TOOL_CACHE_MS) return cached.value;
  const r = await runCommand(command, versionArgs, { timeoutMs: 10000, maxBytes: 20000 });
  const first = (r.stdout || r.stderr || "").split(/\r?\n/).find((l) => l.trim()) || "";
  const value: ToolInfo = {
    available: r.ok || (!r.timedOut && !!first && !r.error),
    command,
    version: first.trim().slice(0, 160),
    detail: r.ok ? undefined : r.error ? r.error : r.timedOut ? "Version check timed out" : "Tool not found or not runnable",
  };
  // A failed version check usually means the binary is missing. Mark unavailable unless it printed a version.
  if (!r.ok && !/version/i.test(first)) {
    value.available = false;
  }
  toolCache.set(name, { at: Date.now(), value });
  return value;
}

export async function ghidraStatus(): Promise<ToolInfo> {
  const home = config.securityTools.ghidraHome;
  if (!home) {
    return {
      available: false,
      command: "analyzeHeadless",
      version: "",
      detail: "Set GHIDRA_HOME on the backend host to the Ghidra install folder",
    };
  }
  const launcher = path.join(home, "support", "analyzeHeadless");
  try {
    await fs.access(launcher);
    return { available: true, command: launcher, version: "analyzeHeadless" };
  } catch {
    return {
      available: false,
      command: launcher,
      version: "",
      detail: "analyzeHeadless was not found under GHIDRA_HOME/support",
    };
  }
}

export async function toolStatuses(): Promise<Record<string, ToolInfo>> {
  const [nmap, tshark, capinfos, msfconsole, ghidra, nuclei, subfinder, httpx, trivy] = await Promise.all([
    detectTool("nmap", ["--version"]),
    detectTool("tshark", ["--version"]),
    detectTool("capinfos", ["-v"]),
    detectTool("msfconsole", ["--version"]),
    ghidraStatus(),
    detectTool("nuclei", ["--version"]),
    detectTool("subfinder", ["-version"]),
    detectTool("httpx", ["-version"]),
    detectTool("trivy", ["--version"]),
  ]);
  return { nmap, tshark, capinfos, msfconsole, ghidra, nuclei, subfinder, httpx, trivy };
}

export function validateScanTarget(
  target: string,
  allowed: string[] = config.securityTools.allowedTargets,
): { ok: boolean; reason?: string } {
  const value = String(target || "").trim();
  if (!value) return { ok: false, reason: "Target is required" };
  if (value.length > 253) return { ok: false, reason: "Target is too long" };
  if (value.startsWith("-")) return { ok: false, reason: "Target must not start with a dash" };
  if (!/^[A-Za-z0-9:._-]+$/.test(value)) return { ok: false, reason: "Target has unsupported characters" };
  if (net.isIP(value) === 0 && !/^[A-Za-z0-9.-]+$/.test(value)) {
    return { ok: false, reason: "Target is not an IP address or host name" };
  }
  if (!allowed.includes(value)) {
    return {
      ok: false,
      reason:
        "Target is not in SECURITY_TOOLS_ALLOWED_TARGETS. Add only hosts you own or have written permission to test.",
    };
  }
  return { ok: true };
}

export function buildNmapArgs(target: string, mode: "inventory" | "safe_scripts"): string[] {
  const args = ["-sT", "-sV", "--version-light", "-oX", "-"];
  if (mode === "safe_scripts") args.push("--script", "safe and not external");
  args.push(target);
  return args;
}

export function sanitizeMsfQuery(query: string): { ok: boolean; query?: string; reason?: string } {
  const raw = String(query || "").trim();
  if (/[\r\n\t\x00-\x1f]/.test(raw)) return { ok: false, reason: "Search query has control characters" };
  const q = raw.replace(/ +/g, " ");
  if (!q) return { ok: false, reason: "Search query is required" };
  if (q.length > 80) return { ok: false, reason: "Search query is too long (max 80)" };
  if (q.startsWith("-")) return { ok: false, reason: "Search query must not start with a dash" };
  if (!/^[A-Za-z0-9 _.:/-]+$/.test(q)) {
    return { ok: false, reason: "Search query has unsupported characters" };
  }
  return { ok: true, query: q };
}

export function safeFileName(raw: string, allowedExt: RegExp): { ok: boolean; name?: string; reason?: string } {
  const name = String(raw || "").trim();
  if (!name || name !== path.basename(name)) return { ok: false, reason: "File name must not contain a path" };
  if (name.startsWith("-")) return { ok: false, reason: "File name must not start with a dash" };
  if (!/^[A-Za-z0-9._-]{1,120}$/.test(name)) return { ok: false, reason: "File name has unsupported characters" };
  if (!allowedExt.test(name)) return { ok: false, reason: "Unsupported file type" };
  return { ok: true, name };
}

function attr(tag: string, name: string): string {
  const m = new RegExp(`\\b${name}="([^"]*)"`).exec(tag);
  return m ? m[1] : "";
}

export function parseNmapXml(xml: string): NmapHost[] {
  const hosts: NmapHost[] = [];
  const hostRe = /<host\b[^>]*>([\s\S]*?)<\/host>/g;
  let hm: RegExpExecArray | null;
  while ((hm = hostRe.exec(xml))) {
    const block = hm[1];
    const addrMatch = /<address\b[^>]*>/.exec(block);
    const addrTag = addrMatch ? addrMatch[0] : "";
    const statusMatch = /<status\b[^>]*>/.exec(block);
    const hostnameMatch = /<hostname\b[^>]*>/.exec(block);
    const ports: NmapPort[] = [];
    const portRe = /<port\b([^>]*)>([\s\S]*?)<\/port>/g;
    let pm: RegExpExecArray | null;
    while ((pm = portRe.exec(block))) {
      const openTag = pm[1];
      const body = pm[2];
      const stateMatch = /<state\b[^>]*>/.exec(body);
      const svcMatch = /<service\b[^>]*>/.exec(body);
      const svc = svcMatch ? svcMatch[0] : "";
      ports.push({
        protocol: attr(openTag, "protocol") || "tcp",
        port: Number(attr(openTag, "portid") || 0),
        state: stateMatch ? attr(stateMatch[0], "state") : "",
        service: attr(svc, "name"),
        product: attr(svc, "product"),
        version: attr(svc, "version"),
      });
    }
    hosts.push({
      address: attr(addrTag, "addr"),
      addressType: attr(addrTag, "addrtype"),
      hostname: hostnameMatch ? attr(hostnameMatch[0], "name") : "",
      state: statusMatch ? attr(statusMatch[0], "state") : "",
      ports,
    });
  }
  return hosts;
}
