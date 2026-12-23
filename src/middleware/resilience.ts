import type { Request, Response, NextFunction } from "express";
import { getBreaker, breakerSnapshots } from "../services/circuitBreaker.js";
import { logger } from "../logger.js";

// Runtime self-protection for the API.
// It counts real 5xx answers. When they pass the limit in the window, the
// breaker opens, and new calls get a fast 503 with Retry-After instead of work.
// The health path always answers, so the host can see the state.
const apiBreaker = getBreaker("api", { failureThreshold: 25, windowMs: 60000, cooldownMs: 30000 });

const HEALTH_PATHS = new Set(["/api/health", "/health"]);

export function resilienceMiddleware(req: Request, res: Response, next: NextFunction) {
  if (HEALTH_PATHS.has(req.path)) {
    next();
    return;
  }
  if (!apiBreaker.allow()) {
    res.setHeader("Retry-After", String(Math.max(1, Math.ceil((apiBreaker.snapshot().cooldownLeftMs || 1000) / 1000))));
    res.status(503).json({ error: "Service is recovering. Try again shortly.", breaker: apiBreaker.state });
    return;
  }
  res.on("finish", () => {
    if (res.statusCode >= 500) {
      apiBreaker.recordFailure(`${req.method} ${req.path} -> ${res.statusCode}`);
      if (apiBreaker.state === "open") logger.warn({ breaker: "api" }, "API breaker opened after repeated 5xx answers");
    } else {
      apiBreaker.recordSuccess();
    }
  });
  next();
}

export function apiBreakerState() {
  return { breaker: apiBreaker.snapshot(), all: breakerSnapshots() };
}
