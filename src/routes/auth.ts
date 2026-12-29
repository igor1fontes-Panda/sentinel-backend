import { Router } from "express";
import crypto from "node:crypto";
import { z } from "zod";
import bcrypt from "bcryptjs";
import { pool } from "../db/pool.js";
import { config } from "../config.js";
import { signToken, verifyToken } from "../middleware/auth.js";
import { audit } from "../middleware/audit.js";

export const authRouter = Router();

const registerSchema = z.object({
  email: z.string().email(),
  password: z.string().min(8).max(128),
  name: z.string().max(200).optional(),
  role: z.enum(["admin", "analyst", "viewer"]).optional(),
});

const loginSchema = z.object({
  email: z.string().email(),
  password: z.string().min(1),
});

authRouter.post("/auth/register", async (req, res, next) => {
  try {
    const body = registerSchema.parse(req.body);
    let role: "admin" | "analyst" | "viewer" = "viewer";
    const authHeader = req.headers.authorization;
    if (authHeader?.startsWith("Bearer ") && body.role && body.role !== "viewer") {
      try {
        const payload = verifyToken(authHeader.slice(7));
        if (payload.role === "admin") role = body.role;
      } catch {
        role = "viewer";
      }
    }
    // Bootstrap: while the table is empty, the first account may pick its own
    // role, so the operator can create the admin without another admin.
    const countResult = await pool.query("SELECT COUNT(*) AS n FROM users");
    const userCount = Number(countResult.rows[0]?.n ?? 0);
    if (userCount === 0) role = body.role ?? "admin";

    const hash = await bcrypt.hash(body.password, 10);
    const r = await pool.query(
      `INSERT INTO users (id, email, name, password_hash, role)
       VALUES ($1,$2,$3,$4,$5)
       RETURNING id, email, name, role`,
      [crypto.randomUUID(), body.email, body.name ?? null, hash, role],
    );
    const user = r.rows[0];
    const token = signToken({ id: user.id, email: user.email, role: user.role });
    await audit(user.id, "auth.register", "user", user.id);
    res.status(201).json({ user, token });
  } catch (err) {
    if (err instanceof z.ZodError) {
      res.status(400).json({ error: "Invalid input", details: err.issues });
      return;
    }
    const msg = err instanceof Error ? err.message : String(err);
    if (/unique|duplicate key|constraint failed/i.test(msg)) {
      res.status(409).json({ error: "Email already registered" });
      return;
    }
    next(err);
  }
});

authRouter.post("/auth/login", async (req, res, next) => {
  try {
    const body = loginSchema.parse(req.body);
    const r = await pool.query(
      "SELECT id, email, name, role, password_hash FROM users WHERE email = $1",
      [body.email],
    );
    if (r.rowCount === 0) {
      res.status(401).json({ error: "Invalid credentials" });
      return;
    }
    const user = r.rows[0];
    if (!user.password_hash) {
      res.status(401).json({ error: "Account has no password set" });
      return;
    }
    const ok = await bcrypt.compare(body.password, user.password_hash);
    if (!ok) {
      res.status(401).json({ error: "Invalid credentials" });
      return;
    }
    const token = signToken({ id: user.id, email: user.email, role: user.role });
    await audit(user.id, "auth.login", "user", user.id);
    res.json({ user: { id: user.id, email: user.email, name: user.name, role: user.role }, token });
  } catch (err) {
    if (err instanceof z.ZodError) {
      res.status(400).json({ error: "Invalid input", details: err.issues });
      return;
    }
    next(err);
  }
});
