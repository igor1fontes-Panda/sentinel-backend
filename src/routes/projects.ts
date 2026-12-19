import { Router } from "express";
import { z } from "zod";
import { pool } from "../db/pool.js";
import { requireAuth, requireRole } from "../middleware/auth.js";
import { createProjectSchema } from "../validation.js";
import { audit } from "../middleware/audit.js";

export const projectsRouter = Router();

projectsRouter.get("/projects", async (_req, res, next) => {
  try {
    const r = await pool.query(
      "SELECT id, name, owner_id, scope, description, created_at, updated_at FROM projects ORDER BY created_at DESC",
    );
    res.json({ projects: r.rows });
  } catch (err) {
    next(err);
  }
});

projectsRouter.post("/projects", requireAuth, requireRole("admin", "analyst"), async (req, res, next) => {
  try {
    const body = createProjectSchema.parse(req.body);
    const r = await pool.query(
      `INSERT INTO projects (name, scope, description) VALUES ($1,$2,$3)
       RETURNING id, name, owner_id, scope, description, created_at, updated_at`,
      [body.name, body.scope ?? null, body.description ?? null],
    );
    await audit(null, "project.create", "project", r.rows[0].id);
    res.status(201).json({ project: r.rows[0] });
  } catch (err) {
    if (err instanceof z.ZodError) {
      res.status(400).json({ error: "Invalid input", details: err.errors });
      return;
    }
    next(err);
  }
});

projectsRouter.get("/projects/:id", async (req, res, next) => {
  try {
    const r = await pool.query(
      "SELECT id, name, owner_id, scope, description, created_at, updated_at FROM projects WHERE id = $1",
      [req.params.id],
    );
    if (r.rowCount === 0) {
      res.status(404).json({ error: "Not found" });
      return;
    }
    res.json({ project: r.rows[0] });
  } catch (err) {
    next(err);
  }
});
