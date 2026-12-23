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
      `INSERT INTO sources (name, endpoint, kind, update_interval_s) VALUES ($1,$2,$3,$4) RETURNING id, name, endpoint, kind, update_interval_s, last_fetched_at, last_status, last_error, enabled, created_at, updated_at`,
      [body.name, body.endpoint, body.kind, body.updateIntervalS ?? null],
    );
    await audit(null, "source.create", "source", r.rows[0].id);
    res.status(201).json({ source: r.rows[0] });
  } catch (err) {
    if (err instanceof z.ZodError) {
      res.status(400).json({ error: "Invalid input", details: err.issues });
      return;
    }
    next(err);
  }
});

sourcesRouter.patch("/sources/:id", requireAuth, requireRole("admin"), async (req, res, next) => {
  try {
    const schema = z.object({
      name: z.string().min(1).optional(),
      endpoint: z.string().url().optional(),
      kind: z.string().min(1).optional(),
      updateIntervalS: z.number().int().positive().optional(),
      enabled: z.boolean().optional(),
    });
    const body = schema.parse(req.body);
    const sets: string[] = [];
    const params: unknown[] = [];
    if (body.name !== undefined) { sets.push(`name = $${params.length + 1}`); params.push(body.name); }
    if (body.endpoint !== undefined) { sets.push(`endpoint = $${params.length + 1}`); params.push(body.endpoint); }
    if (body.kind !== undefined) { sets.push(`kind = $${params.length + 1}`); params.push(body.kind); }
    if (body.updateIntervalS !== undefined) { sets.push(`update_interval_s = $${params.length + 1}`); params.push(body.updateIntervalS); }
    if (body.enabled !== undefined) { sets.push(`enabled = $${params.length + 1}`); params.push(body.enabled); }
    if (sets.length === 0) {
      res.status(400).json({ error: "Nothing to update" });
      return;
    }
    sets.push("updated_at = now()");
    params.push(req.params.id);
    const r = await pool.query(
      `UPDATE sources SET ${sets.join(", ")} WHERE id = $${params.length} RETURNING *`,
      params,
    );
    if (r.rowCount === 0) {
      res.status(404).json({ error: "Not found" });
      return;
    }
    res.json({ source: r.rows[0] });
  } catch (err) {
    if (err instanceof z.ZodError) {
      res.status(400).json({ error: "Invalid input", details: err.issues });
      return;
    }
    next(err);
  }
});

sourcesRouter.delete("/sources/:id", requireAuth, requireRole("admin"), async (req, res, next) => {
  try {
    const r = await pool.query("DELETE FROM sources WHERE id = $1 RETURNING id", [req.params.id]);
    if (r.rowCount === 0) {
      res.status(404).json({ error: "Not found" });
      return;
    }
    res.json({ ok: true });
  } catch (err) {
    next(err);
  }
});
