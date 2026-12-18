import type { Router } from "express";
import { config } from "../config.js";
import { logger } from "../logger.js";

export type BackdoorState = "pass" | "warn" | "critical";

export interface RouteInfo { method: string; path: string; hasAuth: boolean; hasRole: boolean; }

export interface BackdoorCheck { id: string; name: string; state: BackdoorState; detail: string; fix?: string; owasp: string; }

export interface BackdoorReport {
  ok: boolean; locked: boolean; ts: string; intervalMin: number; checks: BackdoorCheck[];
  summary: { pass: number; warn: number; critical: number };
  routesChecked: number; publicWriteRoutes: string[]; owasp: Record<string, string[]>;
}

export interface BackdoorGuardianInput {
  routes: RouteInfo[]; env: Record<string, string | undefined>; jwtSecret: string;
  corsOrigins: string[]; nodeEnv: string; allowedTargets: string[];
  guardianEnabled: boolean; intervalMin: number;
}

const PUBLIC_WRITES = new Set(["POST /api/auth/login", "POST /api/auth/register"]);

export function isPublicWriteRoute(method: string, routePath: string): boolean {
  return PUBLIC_WRITES.has(`${method.toUpperCase()} ${routePath}`);
}

const READ_METHODS = new Set(["GET", "HEAD", "OPTIONS"]);

const FORBIDDEN_ROUTES: Array<{ re: RegExp; why: string }> = [
  { re: /\/(exploit|payload|msfvenom|reverse[-_]?shell|bind[-_]?shell|backdoor)\b/i, why: "exploit or backdoor route" },
  { re: /\/metasploit\/(run|check|use|session|payload|exploit|exec)\b/i, why: "Metasploit execution route" },
  { re: /\/ghidra\/(exec|run|script)\b/i, why: "Ghidra execution route" },
  { re: /\/(shell|exec|eval)\b/i, why: "command execution route" },
  { re: /\/wireshark\/capture\b/i, why: "live capture route" },
  { re: /\/nmap\/raw\b/i, why: "raw Nmap route" },
];

const DANGEROUS_ENV_NAMES = ["ENABLE_DEV_BACKDOOR", "DEV_BACKDOOR", "BYPASS_AUTH", "DISABLE_AUTH", "AUTH_BYPASS", "DEBUG_ADMIN", "ALLOW_ALL_ORIGINS", "ALLOW_EXPLOIT", "METASPLOIT_ALLOW_EXEC", "ALLOW_RAW_SHELL", "ALLOW_REMOTE_EXEC"];

function envTruthy(value: string | undefined): boolean {
  if (value == null) return false;
  const v = value.trim().toLowerCase();
  return v !== "" && v !== "0" && v !== "false" && v !== "off" && v !== "no";
}

function isLoopbackTarget(target: string): boolean {
  const t = target.trim().toLowerCase();
  return t === "127.0.0.1" || t === "::1" || t === "localhost";
}

export function evaluateBackdoorGuard(input: BackdoorGuardianInput): BackdoorReport {
  const checks: BackdoorCheck[] = [];

  const secret = String(input.jwtSecret || "");
  const weakSecret = !secret || secret === "change-me-in-production" || secret.length < 32;
  checks.push({ id: "jwt-secret", name: "JWT signing secret", owasp: "A07", state: weakSecret ? "critical" : "pass", detail: weakSecret ? "JWT_SECRET is missing, default or shorter than 32 characters." : "JWT_SECRET is set and has 32 or more characters.", fix: weakSecret ? "Set a long random JWT_SECRET." : undefined });

  const dangerEnv = DANGEROUS_ENV_NAMES.filter((name) => envTruthy(input.env[name]));
  if (input.env.NODE_TLS_REJECT_UNAUTHORIZED === "0") dangerEnv.push("NODE_TLS_REJECT_UNAUTHORIZED=0");
  checks.push({ id: "dangerous-env", name: "Backdoor-like environment flags", owasp: "A01", state: dangerEnv.length ? "critical" : "pass", detail: dangerEnv.length ? `Unsafe flags: ${dangerEnv.join(", ")}` : "No unsafe flags set.", fix: dangerEnv.length ? "Unset these variables." : undefined });

  const forbidden: string[] = [];
  for (const r of input.routes) {
    for (const rule of FORBIDDEN_ROUTES) {
      if (rule.re.test(r.path)) forbidden.push(`${r.method} ${r.path} (${rule.why})`);
    }
  }
  checks.push({ id: "forbidden-routes", name: "No exploit, payload or shell routes", owasp: "A01", state: forbidden.length ? "critical" : "pass", detail: forbidden.length ? `Dangerous routes: ${[...new Set(forbidden)].join("; ")}` : "No dangerous routes registered.", fix: forbidden.length ? "Remove the route." : undefined });

  const writeRoutes = input.routes.filter((r) => !READ_METHODS.has(r.method.toUpperCase()));
  const openWrites = writeRoutes.filter((r) => !r.hasAuth && !isPublicWriteRoute(r.method, r.path));
  const publicWrites = writeRoutes.filter((r) => isPublicWriteRoute(r.method, r.path)).map((r) => `${r.method} ${r.path}`);
  checks.push({ id: "open-write-routes", name: "All state-changing routes need sign-in", owasp: "A01", state: openWrites.length ? "critical" : "pass", detail: openWrites.length ? `Write routes without JWT: ${openWrites.map((r) => `${r.method} ${r.path}`).join("; ")}` : `All private write routes require JWT. Public writes: ${publicWrites.join(", ") || "none"}.`, fix: openWrites.length ? "Add requireAuth." : undefined });

  const cors = input.corsOrigins.map((o) => o.trim()).filter(Boolean);
  const wildcard = cors.includes("*");
  const httpInProd = input.nodeEnv === "production" && cors.some((o) => o.startsWith("http://"));
  checks.push({ id: "cors", name: "CORS origin allowlist", owasp: "A02", state: wildcard || cors.length === 0 ? "critical" : httpInProd ? "warn" : "pass", detail: wildcard ? "CORS wildcard." : cors.length === 0 ? "CORS empty." : httpInProd ? "http:// in production CORS." : `CORS allows ${cors.length} origin(s).`, fix: wildcard || cors.length === 0 ? "Set exact https origins." : undefined });

  const targets = input.allowedTargets.map((t) => t.trim()).filter(Boolean);
  const wideTarget = targets.some((t) => ["*", "0.0.0.0/0", "any", "all"].includes(t.toLowerCase()));
  const nonLoopback = targets.filter((t) => !isLoopbackTarget(t));
  checks.push({ id: "scan-targets", name: "Nmap target allowlist", owasp: "A01", state: wideTarget ? "critical" : nonLoopback.length ? "warn" : "pass", detail: wideTarget ? `Open target: ${targets.join(", ")}` : nonLoopback.length ? `Non-loopback: ${nonLoopback.join(", ")}` : `Loopback only: ${targets.join(", ") || "none"}.`, fix: wideTarget ? "Remove * and 0.0.0.0/0." : undefined });

  checks.push({ id: "cyberchef-allowlist", name: "CyberChef operation allowlist", owasp: "A05", state: "pass", detail: `Safe built-in ops only (max ${config.cyberchef.maxRecipeSteps} steps).` });

  checks.push({ id: "guardian-enabled", name: "Autonomous backdoor check", owasp: "A09", state: input.guardianEnabled ? "pass" : "warn", detail: input.guardianEnabled ? `Runs every ${input.intervalMin} min.` : "Guardian disabled.", fix: input.guardianEnabled ? undefined : "Set BACKDOOR_GUARDIAN_ENABLED=true." });

  const summary = { pass: checks.filter((c) => c.state === "pass").length, warn: checks.filter((c) => c.state === "warn").length, critical: checks.filter((c) => c.state === "critical").length };
  const locked = summary.critical > 0;
  const owasp: Record<string, string[]> = {};
  for (const c of checks) { if (!owasp[c.owasp]) owasp[c.owasp] = []; owasp[c.owasp].push(c.id); }
  return { ok: summary.critical === 0, locked, ts: new Date().toISOString(), intervalMin: input.intervalMin, checks, summary, routesChecked: input.routes.length, publicWriteRoutes: publicWrites, owasp };
}

interface ExpressRouteLayer { route?: { path?: string | string[]; methods?: Record<string, boolean>; stack?: Array<{ handle?: { name?: string } }>; }; }

export function collectRouterRoutes(mounts: Array<{ prefix: string; router: Router }>): RouteInfo[] {
  const out: RouteInfo[] = [];
  for (const mount of mounts) {
    const stack = (mount.router as unknown as { stack?: ExpressRouteLayer[] }).stack || [];
    for (const layer of stack) {
      const route = layer.route;
      if (!route || !route.path) continue;
      const paths = Array.isArray(route.path) ? route.path : [route.path];
      const methods = Object.entries(route.methods || {}).filter(([, on]) => on).map(([m]) => m.toUpperCase());
      const handles = route.stack || [];
      const hasAuth = handles.some((h) => h.handle?.name === "requireAuth");
      const hasRole = handles.some((h) => h.handle?.name === "requireRoleHandler");
      for (const p of paths) { for (const method of methods) out.push({ method, path: `${mount.prefix}${p}`, hasAuth, hasRole }); }
    }
  }
  return out;
}

let registeredRoutes: RouteInfo[] = [];
let lastReport: BackdoorReport | null = null;
let lockActive = false;
let timer: ReturnType<typeof setInterval> | null = null;

export function registerBackdoorRoutes(routes: RouteInfo[]): void { registeredRoutes = routes; }
export function isBackdoorLocked(): boolean { return lockActive; }
export function getBackdoorGuardianReport(): BackdoorReport { if (!lastReport) return runBackdoorGuardian(); return lastReport; }
export function runBackdoorGuardian(routes?: RouteInfo[]): BackdoorReport {
  if (routes) registeredRoutes = routes;
  const input: BackdoorGuardianInput = { routes: registeredRoutes, env: process.env, jwtSecret: config.jwtSecret, corsOrigins: config.corsOrigins, nodeEnv: config.nodeEnv, allowedTargets: config.securityTools.allowedTargets, guardianEnabled: config.backdoorGuardian.enabled, intervalMin: config.backdoorGuardian.intervalMin };
  const report = evaluateBackdoorGuard(input);
  lastReport = report;
  lockActive = report.locked;
  if (report.locked) logger.warn({ critical: report.checks.filter((c) => c.state === "critical").map((c) => c.id) }, "Backdoor Guardian lock active");
  return report;
}
export function startBackdoorGuardian(): void {
  if (!config.backdoorGuardian.enabled || timer) return;
  const ms = Math.max(5, config.backdoorGuardian.intervalMin) * 60 * 1000;
  timer = setInterval(() => { try { runBackdoorGuardian(); } catch (err) { logger.warn({ err }, "Guardian scheduled run failed"); } }, ms);
  timer.unref?.();
}
export function stopBackdoorGuardian(): void { if (timer) { clearInterval(timer); timer = null; } }
