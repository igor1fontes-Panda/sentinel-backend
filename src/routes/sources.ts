import { Router } from "express";
import { z } from "zod";
import { pool } from "../db/pool.js";
import { audit } from "../middleware/audit.js";
import { requireAuth, requireRole } from "../middleware/auth.js";

export const sourcesRouter = Router();

sourcesRouter.get("/sources", async (_req, res, next) => {
  try {
    const r = await pool.query(
      "SELECT id, name, endpoint, kind, update_interval_s, last_fetched_at, last_status, last_error, enabled, created_at, updated_at FROM sources ORDER BY name",
    );
    res.json({ sources: r.rows });
  } catch (err) {
    next(err);
  }
});

sourcesRouter.post("/sources", requireAuth, requireRole("admin"), async (req, res, next) => {
  try {
    const schema = z.object({
      name: z.string().min(1),
      endpoint: z.string().url(),
      kind: z.string().min(1),
      updateIntervalS: z.number().int().positive().optional(),
    });
    const body = schema.parse(req.body);
    const r = await pool.query(
      `INSERT INTO sources (name, endpoint, kind, update_interval_s) VALUES ($1,$2,$3,$4)
       RETURNING id, name, endpoint, kind, update_interval_s, enabled, created_at`,
      [body.name, body.endpoint, body.kind, body.updateIntervalS ?? null],
    );
    await audit(null, "source.create", "source", r.rows[0].id);
    res.status(201).json({ source: r.rows[0] });
  } catch (err) {
    if (err instanceof z.ZodError) {
      res.status(400).json({ error: "Invalid input", details: err.errors });
      return;
    }
    next(err);
  }
});

sourcesRouter.patch("/sources/:id/status", requireAuth, requireRole("admin", "analyst"), async (req, res, next) => {
  try {
    const schema = z.object({
      status: z.string(),
      error: z.string().optional(),
    });
    const body = schema.parse(req.body);
    const r = await pool.query(
      `UPDATE sources SET last_status=$1, last_error=$2, last_fetched_at=now(), updated_at=now() WHERE id=$3
       RETURNING id, last_status, last_error, last_fetched_at`,
      [body.status, body.error ?? null, req.params.id],
    );
    if (r.rowCount === 0) {
      res.status(404).json({ error: "Not found" });
      return;
    }
    res.json({ source: r.rows[0] });
  } catch (err) {
    if (err instanceof z.ZodError) {
      res.status(400).json({ error: "Invalid input", details: err.errors });
      return;
    }
    next(err);
  }
});
