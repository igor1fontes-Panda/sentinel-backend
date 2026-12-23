import type { Request, Response, NextFunction } from "express";
import { requireAuth } from "./auth.js";
import { isBackdoorLocked, isPublicWriteRoute } from "../services/backdoorGuardian.js";

const ALLOWED_METHODS = new Set(["GET", "HEAD", "OPTIONS", "POST", "PUT", "PATCH", "DELETE"]);
const READ_METHODS = new Set(["GET", "HEAD", "OPTIONS"]);
const BLOCKED_PATHS = /^\/(?:\.env|\.git|server-status|actuator|phpmyadmin|wp-admin|wp-login|_profiler|console)(?:\/|$)/i;
// These routes stay open while the lock is active: one re-checks the lock, the
// other engages the agent kill switch. Engaging it lowers risk, so it must never
// wait on the lock. Both need an admin or analyst JWT.
const LOCK_EXEMPT = new Set([
  "POST /api/security-tools/guardian/scan",
  "POST /api/security-tools/governance/kill-switch",
]);

// Default-deny guard for the API:
// - blocks odd HTTP methods and common backdoor probe paths
// - any API write needs a JWT unless it is login or register
// - security tool run routes stay locked while a Backdoor Guardian critical check fails
export function backdoorGuard(req: Request, res: Response, next: NextFunction) {
  if (!ALLOWED_METHODS.has(req.method)) {
    res.status(405).json({ error: "Method not allowed" });
    return;
  }
  if (BLOCKED_PATHS.test(req.path) || req.path.includes("..")) {
    res.status(403).json({ error: "Path blocked by backdoor guard" });
    return;
  }
  const key = `${req.method} ${req.path}`;
  const isWrite = !READ_METHODS.has(req.method);
  const isToolRoute = req.path.startsWith("/api/security-tools");
  const lockedAndBlocked = locked() && isWrite && isToolRoute && !LOCK_EXEMPT.has(key);

  if (req.path.startsWith("/api/") && isWrite && !isPublicWriteRoute(req.method, req.path)) {
    requireAuth(req, res, () => {
      if (lockedAndBlocked) {
        res.status(503).json({
          error: "Backdoor Guardian lock is active. Fix the critical checks before running tools.",
        });
        return;
      }
      next();
    });
    return;
  }
  if (lockedAndBlocked) {
    res.status(503).json({
      error: "Backdoor Guardian lock is active. Fix the critical checks before running tools.",
    });
    return;
  }
  next();
}

function locked(): boolean {
  try {
    return isBackdoorLocked();
  } catch {
    return false;
  }
}
