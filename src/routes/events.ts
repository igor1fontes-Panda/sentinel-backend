import { Router } from "express";
import { z } from "zod";
import { pool } from "../db/pool.js";
import { dedupHash } from "../utils/hash.js";
import { requireAuth, requireRole } from "../middleware/auth.js";

export const eventsRouter = Router();

eventsRouter.get("/events", async (req, res, next) => {
  try {
    const kind = req.query.kind as string | undefined;
    const severity = req.query.severity as string | undefined;
    const rawLimit = Number(req.query.limit ?? 100);
    const limit = Number.isFinite(rawLimit) ? Math.min(Math.max(Math.trunc(rawLimit), 1), 500) : 100;
    const params: unknown[] = [];
    const conds: string[] = [];
    if (kind) {
      conds.push(`kind = $${params.length + 1}`);
      params.push(kind);
    }
    if (severity) {
      conds.push(`severity = $${params.length + 1}`);
      params.push(severity);
    }
    let sql =
      "SELECT id, source_id, external_id, kind, title, severity, occurred_at, lat, lon, country, payload, dedup_hash, created_at FROM events";
    if (conds.length) sql += " WHERE " + conds.join(" AND ");
    sql += " ORDER BY occurred_at DESC NULLS LAST LIMIT $" + (params.length + 1);
    params.push(limit);
    const r = await pool.query(sql, params);
    res.json({ events: r.rows });
  } catch (err) {
    next(err);
  }
});

eventsRouter.post("/events", requireAuth, requireRole("admin", "analyst"), async (req, res, next) => {
  try {
    const schema = z.object({
      sourceId: z.string().uuid().optional(),
      externalId: z.string().optional(),
      kind: z.string().min(1),
      title: z.string().optional(),
      severity: z.enum(["critical", "high", "elevated", "info", "low"]).optional(),
      occurredAt: z.string().datetime().optional(),
      lat: z.number().optional(),
      lon: z.number().optional(),
      country: z.string().optional(),
      payload: z.record(z.string(), z.unknown()).optional(),
    });
    const body = schema.parse(req.body);
    const hash = dedupHash([body.kind, body.externalId, body.title, body.lat, body.lon]);
    const existing = await pool.query("SELECT id FROM events WHERE dedup_hash = $1", [hash]);
    if (existing.rowCount && existing.rowCount > 0) {
      res.status(200).json({ event: existing.rows[0], deduplicated: true });
      return;
    }
    const r = await pool.query(
      `INSERT INTO events (source_id, external_id, kind, title, severity, occurred_at, lat, lon, country, payload, dedup_hash)
       VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11)
       RETURNING id, kind, title, severity, occurred_at, lat, lon, country, dedup_hash, created_at`,
      [
        body.sourceId ?? null,
        body.externalId ?? null,
        body.kind,
        body.title ?? null,
        body.severity ?? null,
        body.occurredAt ?? null,
        body.lat ?? null,
        body.lon ?? null,
        body.country ?? null,
        body.payload ?? {},
        hash,
      ],
    );
    res.status(201).json({ event: r.rows[0] });
  } catch (err) {
    if (err instanceof z.ZodError) {
      res.status(400).json({ error: "Invalid input", details: err.issues });
      return;
    }
    next(err);
  }
});
