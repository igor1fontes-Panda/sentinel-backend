import { Router } from "express";
import { ingestAll } from "../services/ingestion.js";
import { requireAuth, requireRole } from "../middleware/auth.js";

export const ingestRouter = Router();

ingestRouter.post("/feeds/ingest", requireAuth, requireRole("admin", "analyst"), async (_req, res, next) => {
  try {
    const results = await ingestAll();
    res.json({ results });
  } catch (err) {
    next(err);
  }
});
