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
    // Only an authenticated admin may assign a non-viewer role.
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
    const hash = await bcrypt.hash(body.password, 10);
    const r = await pool.query(
      `INSERT INTO users (email, name, password_hash, role)
       VALUES ($1,$2,$3,$4)
       RETURNING id, email, name, role`,
      [body.email, body.name ?? null, hash, role],
    );
    const user = r.rows[0];
    const token = signToken({ id: user.id, email: user.email, role: user.role });
    await audit(user.id, "auth.register", "user", user.id);
    res.status(201).json({ user, token });
  } catch (err) {
    if (err instanceof z.ZodError) {
      res.status(400).json({ error: "Invalid input", details: err.errors });
      return;
    }
    const msg = err instanceof Error ? err.message : String(err);
    if (msg.includes("unique")) {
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
      res.status(400).json({ error: "Invalid input", details: err.errors });
      return;
    }
    next(err);
  }
});

// ---------------------------------------------------------------------------
// Optional Gmail (Google OAuth 2.0) sign-in. Off until GOOGLE_CLIENT_ID and
// GOOGLE_CLIENT_SECRET are set on the backend. No credentials are bundled.
// ---------------------------------------------------------------------------
const oauthStates = new Map<string, { expires: number; appRedirect: string }>();
const oauthStateTtlMs = 10 * 60 * 1000;

function pruneOauthStates() {
  const now = Date.now();
  for (const [k, v] of oauthStates) if (v.expires < now) oauthStates.delete(k);
}
function allowedAppRedirect(raw: string): string {
  if (!raw) return "";
  try {
    const u = new URL(raw);
    const allowed = new Set([config.appOrigin, ...config.corsOrigins]);
    return allowed.has(u.origin) ? u.origin + u.pathname : "";
  } catch {
    return "";
  }
}
function googleRedirectUri(req: { protocol: string; get: (n: string) => string | undefined }): string {
  return config.googleRedirectUri || `${req.protocol}://${req.get("host")}/api/auth/google/callback`;
}

authRouter.get("/auth/google", (req, res) => {
  if (!config.googleClientId || !config.googleClientSecret) {
    res.status(503).json({ error: "Google sign-in is not configured. Set GOOGLE_CLIENT_ID and GOOGLE_CLIENT_SECRET." });
    return;
  }
  pruneOauthStates();
  const state = crypto.randomBytes(16).toString("hex");
  const appRedirect = allowedAppRedirect(typeof req.query.redirect === "string" ? req.query.redirect : "");
  oauthStates.set(state, { expires: Date.now() + oauthStateTtlMs, appRedirect });
  const params = new URLSearchParams({
    client_id: config.googleClientId,
    redirect_uri: googleRedirectUri(req),
    response_type: "code",
    scope: "openid email profile",
    state,
    prompt: "select_account",
  });
  res.redirect("https://accounts.google.com/o/oauth2/v2/auth?" + params.toString());
});

authRouter.get("/auth/google/callback", async (req, res, next) => {
  try {
    const code = typeof req.query.code === "string" ? req.query.code : "";
    const state = typeof req.query.state === "string" ? req.query.state : "";
    const saved = oauthStates.get(state);
    oauthStates.delete(state);
    if (!saved || saved.expires < Date.now()) {
      res.status(400).json({ error: "Invalid or expired sign-in state" });
      return;
    }
    if (!config.googleClientId || !config.googleClientSecret) {
      res.status(503).json({ error: "Google sign-in is not configured." });
      return;
    }
    if (!code) {
      res.status(400).json({ error: "Missing authorization code" });
      return;
    }
    const redirectUri = googleRedirectUri(req);
    const tokenRes = await fetch("https://oauth2.googleapis.com/token", {
      method: "POST",
      headers: { "Content-Type": "application/x-www-form-urlencoded" },
      body: new URLSearchParams({
        code,
        client_id: config.googleClientId,
        client_secret: config.googleClientSecret,
        redirect_uri: redirectUri,
        grant_type: "authorization_code",
      }).toString(),
    });
    if (!tokenRes.ok) {
      res.status(502).json({ error: "Google token exchange failed" });
      return;
    }
    const tokens = (await tokenRes.json()) as { access_token?: string };
    if (!tokens.access_token) {
      res.status(502).json({ error: "Google token response had no access token" });
      return;
    }
    const uiRes = await fetch("https://openidconnect.googleapis.com/v1/userinfo", {
      headers: { Authorization: "Bearer " + tokens.access_token },
    });
    if (!uiRes.ok) {
      res.status(502).json({ error: "Google userinfo request failed" });
      return;
    }
    const profile = (await uiRes.json()) as { email?: string; email_verified?: boolean; name?: string };
    const email = String(profile.email || "").toLowerCase();
    if (!email || profile.email_verified === false) {
      res.status(401).json({ error: "Google account email is not verified" });
      return;
    }
    const existing = await pool.query("SELECT id, email, name, role FROM users WHERE email = $1", [email]);
    let user: { id: string; email: string; name: string | null; role: "admin" | "analyst" | "viewer" };
    if (existing.rowCount && existing.rowCount > 0) {
      user = existing.rows[0];
      if (profile.name && !user.name) {
        await pool.query("UPDATE users SET name = $1, updated_at = now() WHERE id = $2", [profile.name, user.id]);
        user.name = profile.name;
      }
    } else {
      const r = await pool.query(
        "INSERT INTO users (email, name, role) VALUES ($1, $2, 'viewer') RETURNING id, email, name, role",
        [email, profile.name ?? null],
      );
      user = r.rows[0];
    }
    const token = signToken({ id: user.id, email: user.email, role: user.role });
    await audit(user.id, "auth.google", "user", user.id);
    const target = saved.appRedirect || config.appOrigin;
    const frag = new URLSearchParams({ gmail_token: token, gmail_email: user.email, gmail_name: user.name || "" }).toString();
    res.redirect(target + "#" + frag);
  } catch (err) {
    next(err);
  }
});
