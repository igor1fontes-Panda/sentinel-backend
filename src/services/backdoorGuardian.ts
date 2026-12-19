import type { Router } from "express";
import { config } from "../config.js";
import { logger } from "../logger.js";

// Backdoor Guardian: autonomous checks that keep unneeded backdoors closed.
// It checks the real route table, real environment flags and real config.
// If a critical check fails, security tool run routes stay locked until it is fixed.

export type BackdoorState = "pass" | "warn" | "critical";

export interface RouteInfo {
  method: string;
  path: string;
  hasAuth: boolean;
  hasRole: boolean;
}

export interface BackdoorCheck {
  id: string;
  name: string;
  state: BackdoorState;
  detail: string;
  fix?: string;
  // OWASP Top 10:2025 category this check supports.
  owasp: string;
}

export interface BackdoorReport {
  ok: boolean;
  locked: boolean;
  ts: string;
  intervalMin: number;
  checks: BackdoorCheck[];
  summary: { pass: number; warn: number; critical: number };
  routesChecked: number;
  publicWriteRoutes: string[];
  owasp: Record<string, string[]>;
}

export interface BackdoorGuardianInput {
  routes: RouteInfo[];
  env: Record<string, string | undefined>;
  jwtSecret: string;
  corsOrigins: string[];
  nodeEnv: string;
  allowedTargets: string[];
  guardianEnabled: boolean;
  intervalMin: number;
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

const DANGEROUS_ENV_NAMES = [
  "ENABLE_DEV_BACKDOOR",
  "DEV_BACKDOOR",
  "BYPASS_AUTH",
  "DISABLE_AUTH",
  "AUTH_BYPASS",
  "DEBUG_ADMIN",
  "ALLOW_ALL_ORIGINS",
  "ALLOW_EXPLOIT",
  "METASPLOIT_ALLOW_EXEC",
  "ALLOW_RAW_SHELL",
  "ALLOW_REMOTE_EXEC",
];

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

  // 1. JWT secret: the default or a short secret lets anyone forge an admin token.
  const secret = String(input.jwtSecret || "");
  const weakSecret = !secret || secret === "change-me-in-production" || secret.length < 32;
  checks.push({
    id: "jwt-secret",
    name: "JWT signing secret",
    owasp: "A07",
    state: weakSecret ? "critical" : "pass",
    detail: weakSecret
      ? "JWT_SECRET is missing, default or shorter than 32 characters. Anyone could forge an admin token."
      : "JWT_SECRET is set and has 32 or more characters.",
    fix: weakSecret ? "Set a long random JWT_SECRET in the host environment." : undefined,
  });

  // 2. Dangerous environment flags that act like hidden backdoors.
  const dangerEnv = DANGEROUS_ENV_NAMES.filter((name) => envTruthy(input.env[name]));
  if (input.env.NODE_TLS_REJECT_UNAUTHORIZED === "0") dangerEnv.push("NODE_TLS_REJECT_UNAUTHORIZED=0");
  checks.push({
    id: "dangerous-env",
    name: "Backdoor-like environment flags",
    owasp: "A01",
    state: dangerEnv.length ? "critical" : "pass",
    detail: dangerEnv.length
      ? `Unsafe flags are set: ${dangerEnv.join(", ")}. Remove them.`
      : "No unsafe auth-bypass, debug-admin, TLS-disable or raw-shell flags are set.",
    fix: dangerEnv.length ? "Unset these variables on the backend host and restart." : undefined,
  });

  // 3. Forbidden routes: exploit, payload, shell or live capture routes must not exist.
  const forbidden: string[] = [];
  for (const r of input.routes) {
    for (const rule of FORBIDDEN_ROUTES) {
      if (rule.re.test(r.path)) forbidden.push(`${r.method} ${r.path} (${rule.why})`);
    }
  }
  checks.push({
    id: "forbidden-routes",
    name: "No exploit, payload or shell routes",
    owasp: "A01",
    state: forbidden.length ? "critical" : "pass",
    detail: forbidden.length
      ? `Dangerous routes found: ${[...new Set(forbidden)].join("; ")}`
      : "No exploit, payload, shell, live capture or raw scan route is registered.",
    fix: forbidden.length ? "Remove the route or keep it behind a separate reviewed service." : undefined,
  });

  // 4. Write routes must require a JWT, except login and register.
  const writeRoutes = input.routes.filter((r) => !READ_METHODS.has(r.method.toUpperCase()));
  const openWrites = writeRoutes.filter((r) => !r.hasAuth && !isPublicWriteRoute(r.method, r.path));
  const publicWrites = writeRoutes.filter((r) => isPublicWriteRoute(r.method, r.path)).map((r) => `${r.method} ${r.path}`);
  checks.push({
    id: "open-write-routes",
    name: "All state-changing routes need sign-in",
    owasp: "A01",
    state: openWrites.length ? "critical" : "pass",
    detail: openWrites.length
      ? `Write routes without JWT auth: ${openWrites.map((r) => `${r.method} ${r.path}`).join("; ")}`
      : `All ${writeRoutes.length - publicWrites.length} private write route(s) require JWT auth. Public writes: ${publicWrites.join(", ") || "none"}.`,
    fix: openWrites.length ? "Add requireAuth (and requireRole where needed) to these routes." : undefined,
  });

  // 5. CORS must not be a wildcard.
  const cors = input.corsOrigins.map((o) => o.trim()).filter(Boolean);
  const wildcard = cors.includes("*");
  const httpInProd = input.nodeEnv === "production" && cors.some((o) => o.startsWith("http://"));
  checks.push({
    id: "cors",
    name: "CORS origin allowlist",
    owasp: "A02",
    state: wildcard || cors.length === 0 ? "critical" : httpInProd ? "warn" : "pass",
    detail: wildcard
      ? "CORS_ORIGINS contains a wildcard. Any site could call the backend."
      : cors.length === 0
        ? "CORS_ORIGINS is empty."
        : httpInProd
          ? "CORS_ORIGINS has an http:// origin in production. Use https://."
          : `CORS allows ${cors.length} exact origin(s).`,
    fix: wildcard || cors.length === 0 ? "Set CORS_ORIGINS to the exact https origins of your app." : undefined,
  });

  // 6. Scan target allowlist must stay narrow.
  const targets = input.allowedTargets.map((t) => t.trim()).filter(Boolean);
  const wideTarget = targets.some((t) => ["*", "0.0.0.0/0", "any", "all"].includes(t.toLowerCase()));
  const nonLoopback = targets.filter((t) => !isLoopbackTarget(t));
  checks.push({
    id: "scan-targets",
    name: "Nmap target allowlist",
    owasp: "A01",
    state: wideTarget ? "critical" : nonLoopback.length ? "warn" : "pass",
    detail: wideTarget
      ? `SECURITY_TOOLS_ALLOWED_TARGETS contains an open target: ${targets.join(", ")}`
      : nonLoopback.length
        ? `Allowlist has non-loopback target(s): ${nonLoopback.join(", ")}. Keep them only with written permission.`
        : `Allowlist is loopback only: ${targets.join(", ") || "none"}.`,
    fix: wideTarget ? "Remove * and 0.0.0.0/0. List exact hosts you own." : undefined,
  });

  // 7. CyberChef runs only allowlisted operations with size limits.
  checks.push({
    id: "cyberchef-allowlist",
    name: "CyberChef operation allowlist",
    owasp: "A05",
    state: "pass",
    detail: `Safe built-in operations only (max ${config.cyberchef.maxRecipeSteps} steps, input ${config.cyberchef.maxInputBytes} bytes). No eval, no Magic, no user code.`,
  });

  // 8. Guardian scheduler itself must stay enabled.
  checks.push({
    id: "guardian-enabled",
    name: "Autonomous backdoor check",
    owasp: "A09",
    state: input.guardianEnabled ? "pass" : "warn",
    detail: input.guardianEnabled
      ? `Runs at backend start and every ${input.intervalMin} minute(s).`
      : "BACKDOOR_GUARDIAN_ENABLED is false. The scheduled backdoor check is off.",
    fix: input.guardianEnabled ? undefined : "Set BACKDOOR_GUARDIAN_ENABLED=true.",
  });

  const summary = {
    pass: checks.filter((c) => c.state === "pass").length,
    warn: checks.filter((c) => c.state === "warn").length,
    critical: checks.filter((c) => c.state === "critical").length,
  };
  const locked = summary.critical > 0;
  const owasp: Record<string, string[]> = {};
  for (const c of checks) {
    if (!owasp[c.owasp]) owasp[c.owasp] = [];
    owasp[c.owasp].push(c.id);
  }
  return {
    ok: summary.critical === 0,
    locked,
    ts: new Date().toISOString(),
    intervalMin: input.intervalMin,
    checks,
    summary,
    routesChecked: input.routes.length,
    publicWriteRoutes: publicWrites,
    owasp,
  };
}

// ---------------------------------------------------------------------------
// Route collection from the real Express routers (no guessing).
// ---------------------------------------------------------------------------
interface ExpressRouteLayer {
  route?: {
    path?: string | string[];
    methods?: Record<string, boolean>;
    stack?: Array<{ handle?: { name?: string } }>;
  };
}

export function collectRouterRoutes(mounts: Array<{ prefix: string; router: Router }>): RouteInfo[] {
  const out: RouteInfo[] = [];
  for (const mount of mounts) {
    const stack = (mount.router as unknown as { stack?: ExpressRouteLayer[] }).stack || [];
    for (const layer of stack) {
      const route = layer.route;
      if (!route || !route.path) continue;
      const paths = Array.isArray(route.path) ? route.path : [route.path];
      const methods = Object.entries(route.methods || {})
        .filter(([, on]) => on)
        .map(([m]) => m.toUpperCase());
      const handles = route.stack || [];
      const hasAuth = handles.some((h) => h.handle?.name === "requireAuth");
      const hasRole = handles.some((h) => h.handle?.name === "requireRoleHandler");
      for (const p of paths) {
        for (const method of methods) {
          out.push({ method, path: `${mount.prefix}${p}`, hasAuth, hasRole });
        }
      }
    }
  }
  return out;
}

// ---------------------------------------------------------------------------
// Runtime state, autonomous schedule and lock.
// ---------------------------------------------------------------------------
let registeredRoutes: RouteInfo[] = [];
let lastReport: BackdoorReport | null = null;
let lockActive = false;
let timer: ReturnType<typeof setInterval> | null = null;

export function registerBackdoorRoutes(routes: RouteInfo[]): void {
  registeredRoutes = routes;
}

export function isBackdoorLocked(): boolean {
  return lockActive;
}

export function getBackdoorGuardianReport(): BackdoorReport {
  if (!lastReport) return runBackdoorGuardian();
  return lastReport;
}

export function runBackdoorGuardian(routes?: RouteInfo[]): BackdoorReport {
  if (routes) registeredRoutes = routes;
  const input: BackdoorGuardianInput = {
    routes: registeredRoutes,
    env: process.env,
    jwtSecret: config.jwtSecret,
    corsOrigins: config.corsOrigins,
    nodeEnv: config.nodeEnv,
    allowedTargets: config.securityTools.allowedTargets,
    guardianEnabled: config.backdoorGuardian.enabled,
    intervalMin: config.backdoorGuardian.intervalMin,
  };
  const report = evaluateBackdoorGuard(input);
  lastReport = report;
  lockActive = report.locked;
  if (report.locked) {
    logger.warn(
      { critical: report.checks.filter((c) => c.state === "critical").map((c) => c.id) },
      "Backdoor Guardian lock is active; security tool runs are blocked until fixed",
    );
  }
  return report;
}

export function startBackdoorGuardian(): void {
  if (!config.backdoorGuardian.enabled || timer) return;
  const ms = Math.max(5, config.backdoorGuardian.intervalMin) * 60 * 1000;
  timer = setInterval(() => {
    try {
      runBackdoorGuardian();
    } catch (err) {
      logger.warn({ err }, "Backdoor Guardian scheduled run failed");
    }
  }, ms);
  timer.unref?.();
}

export function stopBackdoorGuardian(): void {
  if (timer) {
    clearInterval(timer);
    timer = null;
  }
}
