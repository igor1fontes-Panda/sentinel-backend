import { Router } from "express";
import { z } from "zod";
import { pool } from "../db/pool.js";
import { createEvidenceSchema, validateEvidenceSchema } from "../validation.js";
import { requireAuth, requireRole } from "../middleware/auth.js";
import { sha256 } from "../utils/hash.js";
import { audit } from "../middleware/audit.js";

export const evidenceRouter = Router();

evidenceRouter.get("/evidence", async (req, res, next) => {
  try {
    const projectId = req.query.projectId as string | undefined;
    const params: unknown[] = [];
    let sql =
      "SELECT id, project_id, kind, title, content, content_hash, source_url, collected_at, validation_status, validated_at, metadata, created_at, updated_at FROM evidence";
    if (projectId) {
      sql += " WHERE project_id = $1";
      params.push(projectId);
    }
    sql += " ORDER BY collected_at DESC";
    const r = await pool.query(sql, params);
    res.json({ evidence: r.rows });
  } catch (err) {
    next(err);
  }
});

evidenceRouter.post("/evidence", requireAuth, requireRole("admin", "analyst"), async (req, res, next) => {
  try {
    const body = createEvidenceSchema.parse(req.body);
    const hash = sha256(body.content ?? "");
    const r = await pool.query(
      `INSERT INTO evidence (project_id, kind, title, content, content_hash, source_url, metadata)
       VALUES ($1,$2,$3,$4,$5,$6,$7)
       RETURNING id, project_id, kind, title, content, content_hash, source_url, collected_at, validation_status, metadata, created_at, updated_at`,
      [
        body.projectId ?? null,
        body.kind,
        body.title,
        body.content ?? null,
        hash,
        body.sourceUrl ?? null,
        body.metadata ?? {},
      ],
    );
    const ev = r.rows[0];
    await pool.query(
      `INSERT INTO evidence_history (evidence_id, action, note) VALUES ($1,$2,$3)`,
      [ev.id, "created", "Evidence created"],
    );
    await audit(null, "evidence.create", "evidence", ev.id);
    res.status(201).json({ evidence: ev });
  } catch (err) {
    if (err instanceof z.ZodError) {
      res.status(400).json({ error: "Invalid input", details: err.errors });
      return;
    }
    next(err);
  }
});

evidenceRouter.patch("/evidence/:id/validate", requireAuth, requireRole("admin", "analyst"), async (req, res, next) => {
  try {
    const body = validateEvidenceSchema.parse(req.body);
    const r = await pool.query(
      `UPDATE evidence
       SET validation_status = $1, validated_at = now(), updated_at = now()
       WHERE id = $2
       RETURNING id, validation_status, validated_at`,
      [body.status, req.params.id],
    );
    if (r.rowCount === 0) {
      res.status(404).json({ error: "Not found" });
      return;
    }
    await pool.query(
      `INSERT INTO evidence_history (evidence_id, action, note) VALUES ($1,$2,$3)`,
      [req.params.id, "validated", body.note ?? `Status set to ${body.status}`],
    );
    await audit(null, "evidence.validate", "evidence", req.params.id, undefined, {
      status: body.status,
    });
    res.json({ evidence: r.rows[0] });
  } catch (err) {
    if (err instanceof z.ZodError) {
      res.status(400).json({ error: "Invalid input", details: err.errors });
      return;
    }
    next(err);
  }
});

evidenceRouter.get("/evidence/:id/history", async (req, res, next) => {
  try {
    const r = await pool.query(
      "SELECT id, evidence_id, action, actor_id, note, created_at FROM evidence_history WHERE evidence_id = $1 ORDER BY created_at ASC",
      [req.params.id],
    );
    res.json({ history: r.rows });
  } catch (err) {
    next(err);
  }
});
