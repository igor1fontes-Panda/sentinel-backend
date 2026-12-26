import { Router } from "express";
import { z } from "zod";
import { pool } from "../db/pool.js";
import { config } from "../config.js";
import { requireAuth, requireRole } from "../middleware/auth.js";
import { getEgressSnapshot, processStartedAt } from "../services/egressRegistry.js";

export const systemRouter = Router();

systemRouter.get("/topology", requireAuth, requireRole("admin", "analyst"), async (_req, res, next) => {
  try {
    // Database ping with real latency.
    const dbStart = Date.now();
    let dbOk = false;
    let dbError: string | undefined;
    try {
      await pool.query("SELECT 1");
      dbOk = true;
    } catch (err) {
      dbError = err instanceof Error ? err.message : String(err);
    }
    const dbLatencyMs = Date.now() - dbStart;

    const egress = getEgressSnapshot();
    const egressMap = new Map(egress.map((e) => [e.serviceId, e]));

    const frontendNodes = config.corsOrigins.map((origin, i) => ({
      id: `frontend-${i}`,
      type: "frontend",
      label: origin,
      configured: true,
      origin,
    }));

    const externalServices: Array<{ id: string; label: string; host: string; configured: boolean; env?: string }> = [
      { id: "nvd", label: "NVD (NIST)", host: "services.nvd.nist.gov", configured: true },
      { id: "cisa-kev", label: "CISA KEV", host: "www.cisa.gov", configured: true },
      { id: "urlhaus", label: "URLhaus (abuse.ch)", host: "urlhaus-api.abuse.ch", configured: Boolean((process.env.ABUSECH_AUTH_KEY || "").trim()) },
      { id: "openphish", label: "OpenPhish", host: "openphish.com", configured: true },
      { id: "rdap", label: "RDAP", host: "rdap.org", configured: true },
      { id: "geojs", label: "geojs", host: "get.geojs.io", configured: true },
      { id: "sans-dshield", label: "SANS DShield", host: "isc.sans.edu", configured: true },
      { id: "usgs", label: "USGS earthquakes", host: "earthquake.usgs.gov", configured: true },
      { id: "recent-breaches", label: "Recent Breaches", host: "recentbreaches.com", configured: true },
      { id: "dns", label: "DNS resolver", host: "system", configured: true },
      { id: "deer-flow", label: "DeerFlow", host: process.env.DEER_FLOW_URL || "", configured: Boolean(process.env.DEER_FLOW_URL) },
      { id: "google-oauth", label: "Google OAuth", host: "oauth2.googleapis.com", configured: Boolean(process.env.GOOGLE_CLIENT_ID) },
    ];

    const externalNodes = externalServices.map((s) => {
      const rec = egressMap.get(s.id);
      return {
        id: `svc-${s.id}`,
        type: "external",
        label: s.label,
        host: s.host,
        configured: s.configured,
        egress: rec
          ? {
              count: rec.count,
              lastAt: rec.lastAt,
              lastStatus: rec.lastStatus,
              lastLatencyMs: rec.lastLatencyMs,
              ok: rec.ok,
              fail: rec.fail,
              status: rec.count === 0 ? "idle" : rec.fail > rec.ok ? "failing" : "ok",
            }
          : { count: 0, lastAt: null, lastStatus: null, lastLatencyMs: null, ok: 0, fail: 0, status: "idle" },
      };
    });

    const nodes = [
      ...frontendNodes,
      { id: "backend", type: "backend", label: "Sentinel backend", configured: true },
      { id: "database", type: "database", label: "PostgreSQL (Neon)", configured: Boolean(config.databaseUrl), ping: { ok: dbOk, latencyMs: dbLatencyMs, error: dbError } },
      ...externalNodes,
    ];

    const edges: Array<{ from: string; to: string; kind: string }> = [];
    for (const fn of frontendNodes) edges.push({ from: fn.id, to: "backend", kind: "http" });
    edges.push({ from: "backend", to: "database", kind: "sql" });
    for (const s of externalServices) edges.push({ from: "backend", to: `svc-${s.id}`, kind: "https" });

    res.json({
      generatedAt: new Date().toISOString(),
      processStartedAt,
      nodes,
      edges,
    });
  } catch (err) {
    next(err);
  }
});
