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

const GOOGLE_AUTH_URL = "https://accounts.google.com/o/oauth2/v2/auth";
const GOOGLE_TOKEN_URL = "https://oauth2.googleapis.com/token";
const GOOGLE_USERINFO_URL = "https://openidconnect.googleapis.com/v1/userinfo";
const OAUTH_STATE_TTL_MS = 10 * 60 * 1000;

function googleConfigured(): boolean {
  return Boolean(config.googleClientId && config.googleClientSecret && config.googleRedirectUri);
}

function googleMissing(): string[] {
  const missing: string[] = [];
  if (!config.googleClientId) missing.push("GOOGLE_CLIENT_ID");
  if (!config.googleClientSecret) missing.push("GOOGLE_CLIENT_SECRET");
  if (!config.googleRedirectUri) missing.push("GOOGLE_REDIRECT_URI");
  return missing;
}

function signOAuthState(payload: { redirect: string; exp: number; nonce: string }): string {
  const body = Buffer.from(JSON.stringify(payload)).toString("base64url");
  const sig = crypto.createHmac("sha256", config.jwtSecret).update(body).digest("base64url");
  return body + "." + sig;
}

function verifyOAuthState(state: string): { redirect: string; exp: number; nonce: string } | null {
  const parts = String(state || "").split(".");
  if (parts.length !== 2 || !parts[0] || !parts[1]) return null;
  const body = parts[0];
  const expected = crypto.createHmac("sha256", config.jwtSecret).update(body).digest("base64url");
  const a = Buffer.from(parts[1]);
  const b = Buffer.from(expected);
  if (a.length !== b.length || !crypto.timingSafeEqual(a, b)) return null;
  try {
    const parsed = JSON.parse(Buffer.from(body, "base64url").toString("utf8")) as { redirect?: unknown; exp?: unknown; nonce?: unknown };
    if (typeof parsed.redirect !== "string" || typeof parsed.exp !== "number" || typeof parsed.nonce !== "string") return null;
    if (parsed.exp < Date.now()) return null;
    return { redirect: parsed.redirect, exp: parsed.exp, nonce: parsed.nonce };
  } catch {
    return null;
  }
}

function safeRedirect(raw: unknown): string {
  const fallbackOrigin = config.appOrigin.replace(/\/+$/, "");
  if (typeof raw !== "string" || !raw) return fallbackOrigin + "/";
  try {
    const target = new URL(raw);
    const allowed = new Set<string>();
    for (const item of [...config.corsOrigins, config.appOrigin]) {
      try {
        allowed.add(new URL(item).origin);
      } catch {
        // ignore malformed origin entries
      }
    }
    if (allowed.has(target.origin)) return target.origin + target.pathname + target.search;
  } catch {
    // fall through to the safe default
  }
  return fallbackOrigin + "/";
}

function redirectWithAuth(res: import("express").Response, redirect: string, params: Record<string, string>): void {
  try {
    const target = new URL(redirect);
    target.hash = new URLSearchParams(params).toString();
    res.redirect(302, target.toString());
  } catch {
    res.status(400).json({ error: "Invalid redirect target" });
  }
}

authRouter.get("/auth/google/status", (_req, res) => {
  res.json({ configured: googleConfigured(), missing: googleMissing() });
});

authRouter.get("/auth/google", (req, res) => {
  if (!googleConfigured()) {
    res.status(503).json({
      error: "Google sign-in is not configured on this server",
      missing: googleMissing(),
      hint: "Set GOOGLE_CLIENT_ID, GOOGLE_CLIENT_SECRET and GOOGLE_REDIRECT_URI on the backend, then restart it.",
    });
    return;
  }
  const redirect = safeRedirect(req.query.redirect);
  const state = signOAuthState({
    redirect,
    exp: Date.now() + OAUTH_STATE_TTL_MS,
    nonce: crypto.randomBytes(16).toString("base64url"),
  });
  const url = new URL(GOOGLE_AUTH_URL);
  url.searchParams.set("client_id", config.googleClientId);
  url.searchParams.set("redirect_uri", config.googleRedirectUri);
  url.searchParams.set("response_type", "code");
  url.searchParams.set("scope", "openid email profile");
  url.searchParams.set("state", state);
  url.searchParams.set("prompt", "select_account");
  url.searchParams.set("access_type", "online");
  res.redirect(302, url.toString());
});

authRouter.get("/auth/google/callback", async (req, res, next) => {
  const state = verifyOAuthState(String(req.query.state || ""));
  const redirect = state ? safeRedirect(state.redirect) : safeRedirect(undefined);
  try {
    if (!googleConfigured()) {
      redirectWithAuth(res, redirect, { gmail_error: "Google sign-in is not configured on this server." });
      return;
    }
    if (typeof req.query.error === "string" && req.query.error) {
      redirectWithAuth(res, redirect, { gmail_error: "Google sign-in was cancelled: " + req.query.error.slice(0, 80) });
      return;
    }
    if (!state) {
      redirectWithAuth(res, redirect, { gmail_error: "Invalid or expired sign-in state. Try again." });
      return;
    }
    const code = typeof req.query.code === "string" ? req.query.code : "";
    if (!code) {
      redirectWithAuth(res, redirect, { gmail_error: "Missing Google authorization code." });
      return;
    }
    const tokenRes = await fetch(GOOGLE_TOKEN_URL, {
      method: "POST",
      headers: { "Content-Type": "application/x-www-form-urlencoded", Accept: "application/json" },
      body: new URLSearchParams({
        code,
        client_id: config.googleClientId,
        client_secret: config.googleClientSecret,
        redirect_uri: config.googleRedirectUri,
        grant_type: "authorization_code",
      }).toString(),
    });
    const tokenJson = (await tokenRes.json().catch(() => null)) as
      | { access_token?: string; error?: string; error_description?: string }
      | null;
    if (!tokenRes.ok || !tokenJson?.access_token) {
      const reason = String(tokenJson?.error_description || tokenJson?.error || "HTTP " + tokenRes.status).slice(0, 120);
      redirectWithAuth(res, redirect, { gmail_error: "Google token exchange failed: " + reason });
      return;
    }
    const userRes = await fetch(GOOGLE_USERINFO_URL, {
      headers: { Authorization: "Bearer " + tokenJson.access_token, Accept: "application/json" },
    });
    const info = (await userRes.json().catch(() => null)) as
      | { email?: string; email_verified?: boolean; name?: string }
      | null;
    const email = String(info?.email || "").trim().toLowerCase();
    if (!userRes.ok || !email || info?.email_verified !== true) {
      redirectWithAuth(res, redirect, { gmail_error: "Google account has no verified email." });
      return;
    }
    const countResult = await pool.query("SELECT COUNT(*) AS n FROM users");
    const userCount = Number(countResult.rows[0]?.n ?? 0);
    const bootstrapRole = userCount === 0 ? "admin" : "viewer";
    const r = await pool.query(
      `INSERT INTO users (id, email, name, password_hash, role)
       VALUES ($1,$2,$3,NULL,$4)
       ON CONFLICT (email) DO UPDATE SET name = COALESCE(EXCLUDED.name, users.name), updated_at = CURRENT_TIMESTAMP
       RETURNING id, email, name, role`,
      [crypto.randomUUID(), email, info?.name ?? null, bootstrapRole],
    );
    const user = r.rows[0];
    const token = signToken({ id: user.id, email: user.email, role: user.role });
    await audit(user.id, "auth.google", "user", user.id, req.ip);
    redirectWithAuth(res, redirect, {
      gmail_token: token,
      gmail_email: String(user.email || email),
      gmail_name: String(user.name || ""),
    });
  } catch (err) {
    next(err);
  }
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
