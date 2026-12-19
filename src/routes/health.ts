import { Router } from "express";
import { dbHealth } from "../db/pool.js";

const startedAt = Date.now();
export const healthRouter = Router();

healthRouter.get("/health", async (_req, res) => {
  const db = await dbHealth();
  res.json({
    status: "ok",
    version: process.env.APP_VERSION ?? "0.1.0",
    uptimeSec: Math.round((Date.now() - startedAt) / 1000),
    db,
    timestamp: new Date().toISOString(),
  });
});
