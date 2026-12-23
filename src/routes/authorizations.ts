import { Router } from "express";
import { z } from "zod";
import { pool } from "../db/pool.js";
import { createAuthorizationSchema } from "../validation.js";
import { requireAuth, requireRole } from "../middleware/auth.js";
import { audit } from "../middleware/audit.js";

export const authorizationsRouter = Router();

authorizationsRouter.get("/authorizations", async (req, res, next) => {
  try {
    const projectId = req.query.projectId as string | undefined;
    const params: unknown[] = [];
    let sql =
      "SELECT id, project_id, scope, granted_by, granted_at, expires_at, status, notes, created_at FROM authorizations";
    if (projectId) {
      sql += " WHERE project_id = $1";
      params.push(projectId);
    }
    sql += " ORDER BY created_at DESC";
    const r = await pool.query(sql, params);
    res.json({ authorizations: r.rows });
  } catch (err) {
    next(err);
  }
});

authorizationsRouter.post("/authorizations", requireAuth, requireRole("admin", "analyst"), async (req, res, next) => {
  try {
    const body = createAuthorizationSchema.parse(req.body);
    const r = await pool.query(
      `INSERT INTO authorizations (project_id, scope, granted_by, granted_at, expires_at, notes)
       VALUES ($1,$2,$3,$4,$5,$6)
       RETURNING id, project_id, scope, granted_by, granted_at, expires_at, status, notes, created_at`,
      [
        body.projectId ?? null,
        body.scope,
        body.grantedBy ?? null,
        body.grantedAt ?? null,
        body.expiresAt ?? null,
        body.notes ?? null,
      ],
    );
    await audit(null, "authorization.create", "authorization", r.rows[0].id);
    res.status(201).json({ authorization: r.rows[0] });
  } catch (err) {
    if (err instanceof z.ZodError) {
      res.status(400).json({ error: "Invalid input", details: err.issues });
      return;
    }
    next(err);
  }
});

authorizationsRouter.patch("/authorizations/:id", requireAuth, requireRole("admin", "analyst"), async (req, res, next) => {
  try {
    const schema = z.object({
      status: z.enum(["pending", "approved", "revoked", "expired"]).optional(),
      notes: z.string().max(2000).optional(),
    });
    const body = schema.parse(req.body);
    const sets: string[] = [];
    const params: unknown[] = [];
    if (body.status) {
      sets.push(`status = $${params.length + 1}`);
      params.push(body.status);
    }
    if (body.notes !== undefined) {
      sets.push(`notes = $${params.length + 1}`);
      params.push(body.notes);
    }
    if (sets.length === 0) {
      res.status(400).json({ error: "Nothing to update" });
      return;
    }
    sets.push("updated_at = now()");
    params.push(req.params.id);
    const r = await pool.query(
      `UPDATE authorizations SET ${sets.join(", ")} WHERE id = $${params.length} RETURNING *`,
      params,
    );
    if (r.rowCount === 0) {
      res.status(404).json({ error: "Not found" });
      return;
    }
    res.json({ authorization: r.rows[0] });
  } catch (err) {
    if (err instanceof z.ZodError) {
      res.status(400).json({ error: "Invalid input", details: err.issues });
      return;
    }
    next(err);
  }
});
