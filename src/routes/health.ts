import { Router } from "express";
import { dbHealth } from "../db/pool.js";
import { envReport } from "../configCheck.js";

const startedAt = Date.now();
export const healthRouter = Router();

healthRouter.get("/health", async (_req, res) => {
  const db = await dbHealth();
  const env = envReport();
  res.json({
    status: "ok",
    version: process.env.APP_VERSION ?? "0.1.0",
    uptimeSec: Math.round((Date.now() - startedAt) / 1000),
    // Names only. No values are sent.
    missingEnv: env.missing,
    db,
    dbConfigured: env.databaseUrlConfigured,
    jwtConfigured: env.jwtSecretConfigured,
    timestamp: new Date().toISOString(),
  });
});
