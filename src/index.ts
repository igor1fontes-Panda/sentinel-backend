import express from "express";
import { config } from "./config.js";
import { logger } from "./logger.js";
import { pool } from "./db/pool.js";
import { seedSources, startFeedScheduler } from "./services/feeds.js";
import {
  helmetMiddleware,
  corsMiddleware,
  rateLimiter,
  errorHandler,
  permissionsPolicyMiddleware,
} from "./middleware/security.js";
import { healthRouter } from "./routes/health.js";
import { authRouter } from "./routes/auth.js";
import { projectsRouter } from "./routes/projects.js";
import { evidenceRouter } from "./routes/evidence.js";
import { sourcesRouter } from "./routes/sources.js";
import { osintRouter } from "./routes/osint.js";
import { eventsRouter } from "./routes/events.js";
import { authorizationsRouter } from "./routes/authorizations.js";
import { feedsRouter } from "./routes/feeds.js";
import { ingestRouter } from "./routes/ingest.js";
import { startIngestScheduler, stopIngestScheduler } from "./services/ingestion.js";
import { proxyRouter } from "./routes/proxy.js";
import { securityToolsRouter } from "./routes/securityTools.js";
import { backdoorGuard } from "./middleware/backdoorGuard.js";
import { deerFlowRouter } from "./routes/deerFlow.js";
import { programmingRouter } from "./routes/programming.js";
import { whatsappRouter } from "./routes/whatsapp.js";
import { systemRouter } from "./routes/system.js";
import { governanceRouter } from "./routes/governance.js";
import { describeDbError, logEnvReport } from "./configCheck.js";
import {
  collectRouterRoutes,
  registerBackdoorRoutes,
  runBackdoorGuardian,
  startBackdoorGuardian,
  stopBackdoorGuardian,
} from "./services/backdoorGuardian.js";
import { resilienceMiddleware } from "./middleware/resilience.js";
import { startKeepAlive, stopKeepAlive } from "./keepAlive.js";

// Build the real route table before serving traffic so the Backdoor Guardian can check it.
const routeTable = collectRouterRoutes([
  { prefix: "/api", router: healthRouter },
  { prefix: "/api", router: authRouter },
  { prefix: "/api", router: projectsRouter },
  { prefix: "/api", router: evidenceRouter },
  { prefix: "/api", router: sourcesRouter },
  { prefix: "/api", router: osintRouter },
  { prefix: "/api", router: eventsRouter },
  { prefix: "/api", router: authorizationsRouter },
  { prefix: "/api", router: feedsRouter },
  { prefix: "/api", router: ingestRouter },
  { prefix: "/api", router: proxyRouter },
  { prefix: "/api/security-tools", router: securityToolsRouter },
  { prefix: "/api/security-tools", router: governanceRouter },
  { prefix: "/api/deer-flow", router: deerFlowRouter },
  { prefix: "/api", router: programmingRouter },
  { prefix: "/api", router: whatsappRouter },
  { prefix: "/api/system", router: systemRouter },
]);
registerBackdoorRoutes(routeTable);
runBackdoorGuardian();

const app = express();
app.set("trust proxy", config.trustProxy);
app.disable("x-powered-by");
app.use(helmetMiddleware);
app.use(permissionsPolicyMiddleware);
app.use(corsMiddleware);
app.use(rateLimiter);
// Self-protection: count real 5xx answers and fail fast while the API recovers.
app.use(resilienceMiddleware);
// Default-deny guard: blocks odd methods, probe paths, open API writes and locked tool runs.
app.use(backdoorGuard);
// Keep API responses out of shared caches.
app.use("/api", (_req, res, next) => {
  res.setHeader("Cache-Control", "no-store");
  next();
});
// Stop slow requests from holding connections open.
if (config.requestTimeoutMs > 0) {
  app.use((_req, res, next) => {
    res.setTimeout(config.requestTimeoutMs, () => {
      if (!res.headersSent)
        res.status(503).json({ error: "Request timed out" });
    });
    next();
  });
}
// Security tools accept small file uploads. Mount their parser before the global 1 MB parser.
app.use(
  "/api/security-tools",
  express.json({ limit: "6mb" }),
  securityToolsRouter,
);
// Agent governance report and the kill switch (admin only).
app.use("/api/security-tools", governanceRouter);
app.use(express.json({ limit: "1mb" }));

app.use("/api", healthRouter);
app.use("/api", authRouter);
app.use("/api", projectsRouter);
app.use("/api", evidenceRouter);
app.use("/api", sourcesRouter);
app.use("/api", osintRouter);
app.use("/api", eventsRouter);
app.use("/api", authorizationsRouter);
app.use("/api", feedsRouter);
app.use("/api", ingestRouter);
app.use("/api", proxyRouter);
app.use("/api/deer-flow", deerFlowRouter);
app.use("/api", programmingRouter);
app.use("/api", whatsappRouter);
app.use("/api/system", systemRouter);

app.use("/api", (_req, res) => {
  res.status(404).json({ error: "Not found" });
});
// Catch-all for non-API paths: respond here so Express's finalhandler (which
// sets a bare "default-src 'none'" CSP) is never invoked.
app.use((_req, res) => {
  res.setHeader("Cache-Control", "no-store");
  res.status(404).json({ error: "Not found" });
});
app.use(errorHandler);

const server = app.listen(config.port, async () => {
  logger.info({ port: config.port }, "Sentinel backend listening");
  logEnvReport();
  try {
    await seedSources();
  } catch (err) {
    logger.warn({ reason: describeDbError(err) }, "seedSources failed");
  }
  startFeedScheduler();
  startIngestScheduler();
  startBackdoorGuardian();
  startKeepAlive();
});

process.on("SIGTERM", () => {
  stopKeepAlive();
  stopIngestScheduler();
  stopBackdoorGuardian();
  server.close(async () => {
    await pool.end();
    process.exit(0);
  });
});
process.on("SIGINT", () => {
  stopKeepAlive();
  stopIngestScheduler();
  stopBackdoorGuardian();
  server.close(async () => {
    await pool.end();
    process.exit(0);
  });
});

export default app;
