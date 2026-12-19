import { Router } from "express";
import { z } from "zod";
import dns from "node:dns/promises";
import tls from "node:tls";
import { pool } from "../db/pool.js";
import { safeFetch, isSafeUrl } from "../utils/ssrf.js";
import { requireAuth } from "../middleware/auth.js";

export const osintRouter = Router();

const kindEnum = z.enum(["ip", "domain", "dns", "ssl", "url", "email", "infra"]);

osintRouter.get("/osint", async (req, res, next) => {
  try {
    const kind = req.query.kind as string | undefined;
    const target = req.query.target as string | undefined;
    const params: unknown[] = [];
    const conds: string[] = [];
    let sql = "SELECT id, kind, target, result, fetched_at, expires_at FROM osint_results";
    if (kind) { conds.push(`kind = $${params.length + 1}`); params.push(kind); }
    if (target) { conds.push(`target = $${params.length + 1}`); params.push(target); }
    if (conds.length) sql += " WHERE " + conds.join(" AND ");
    sql += " ORDER BY fetched_at DESC LIMIT 100";
    const r = await pool.query(sql, params);
    res.json({ results: r.rows });
  } catch (err) { next(err); }
});

osintRouter.post("/osint", requireAuth, async (req, res, next) => {
  try {
    const schema = z.object({
      kind: kindEnum,
      target: z.string().min(1).max(500),
      result: z.record(z.unknown()),
      expiresAt: z.string().datetime().optional(),
    });
    const body = schema.parse(req.body);
    const r = await pool.query(
      `INSERT INTO osint_results (kind, target, result, expires_at)
       VALUES ($1,$2,$3,$4)
       ON CONFLICT (kind, target) DO UPDATE SET result=$3, fetched_at=now(), expires_at=$4
       RETURNING id, kind, target, result, fetched_at, expires_at`,
      [body.kind, body.target, body.result, body.expiresAt ?? null],
    );
    res.status(201).json({ result: r.rows[0] });
  } catch (err) {
    if (err instanceof z.ZodError) { res.status(400).json({ error: "Invalid input", details: err.errors }); return; }
    next(err);
  }
});

// IP lookup
osintRouter.post("/osint/ip", requireAuth, async (req, res, next) => {
  try {
    const schema = z.object({ ip: z.string().min(1) });
    const { ip } = schema.parse(req.body);
    const url = `https://get.geojs.io/v1/ip/geo/${encodeURIComponent(ip)}.json`;
    const r = await safeFetch(url);
    const data = await r.json();
    await cache("ip", ip, data);
    res.json({ ip, data });
  } catch (err) {
    if (err instanceof z.ZodError) { res.status(400).json({ error: "Invalid input", details: err.errors }); return; }
    res.status(502).json({ error: err instanceof Error ? err.message : "Lookup failed" });
  }
});

// Domain: DNS records
osintRouter.post("/osint/domain", requireAuth, async (req, res, next) => {
  try {
    const schema = z.object({ domain: z.string().min(1) });
    const { domain } = schema.parse(req.body);
    const [a, aaaa, mx, ns, txt, cname] = await Promise.allSettled([
      dns.resolve4(domain),
      dns.resolve6(domain),
      dns.resolveMx(domain),
      dns.resolveNs(domain),
      dns.resolveTxt(domain),
      dns.resolveCname(domain),
    ]);
    const result = {
      a: a.status === "fulfilled" ? a.value : [],
      aaaa: aaaa.status === "fulfilled" ? aaaa.value : [],
      mx: mx.status === "fulfilled" ? mx.value : [],
      ns: ns.status === "fulfilled" ? ns.value : [],
      txt: txt.status === "fulfilled" ? txt.value : [],
      cname: cname.status === "fulfilled" ? cname.value : [],
    };
    await cache("domain", domain, result);
    res.json({ domain, data: result });
  } catch (err) {
    if (err instanceof z.ZodError) { res.status(400).json({ error: "Invalid input", details: err.errors }); return; }
    res.status(502).json({ error: err instanceof Error ? err.message : "Lookup failed" });
  }
});

// URL: headers (SSRF-guarded)
osintRouter.post("/osint/url", requireAuth, async (req, res, next) => {
  try {
    const schema = z.object({ url: z.string().url() });
    const { url } = schema.parse(req.body);
    const check = await isSafeUrl(url);
    if (!check.safe) { res.status(400).json({ error: check.reason }); return; }
    const r = await safeFetch(url, { method: "HEAD" });
    const headers: Record<string, string> = {};
    r.headers.forEach((v, k) => { headers[k] = v; });
    const result = { status: r.status, headers };
    await cache("url", url, result);
    res.json({ url, data: result });
  } catch (err) {
    if (err instanceof z.ZodError) { res.status(400).json({ error: "Invalid input", details: err.errors }); return; }
    res.status(502).json({ error: err instanceof Error ? err.message : "Fetch failed" });
  }
});

// SSL/TLS cert
osintRouter.post("/osint/ssl", requireAuth, async (req, res, next) => {
  try {
    const schema = z.object({ host: z.string().min(1), port: z.number().int().min(1).max(65535).optional() });
    const { host, port } = schema.parse(req.body);
    const check = await isSafeUrl(`https://${host}`);
    if (!check.safe) { res.status(400).json({ error: check.reason }); return; }
    const cert = await new Promise<Record<string, unknown>>((resolve, reject) => {
      const socket = tls.connect({ host, port: port ?? 443, servername: host, timeout: 10000 }, () => {
        const c = socket.getPeerCertificate(true);
        resolve({
          subject: c.subject,
          issuer: c.issuer,
          valid_from: c.valid_from,
          valid_to: c.valid_to,
          fingerprint256: c.fingerprint256,
          serialNumber: c.serialNumber,
          altNames: (c as { subjectaltname?: string }).subjectaltname,
        });
        socket.end();
      });
      socket.on("error", reject);
      socket.on("timeout", () => { socket.destroy(); reject(new Error("TLS timeout")); });
    });
    await cache("ssl", `${host}:${port ?? 443}`, cert);
    res.json({ host, port: port ?? 443, data: cert });
  } catch (err) {
    if (err instanceof z.ZodError) { res.status(400).json({ error: "Invalid input", details: err.errors }); return; }
    res.status(502).json({ error: err instanceof Error ? err.message : "TLS failed" });
  }
});

// Email: format + MX
osintRouter.post("/osint/email", requireAuth, async (req, res, next) => {
  try {
    const schema = z.object({ email: z.string().email() });
    const { email } = schema.parse(req.body);
    const domain = email.split("@")[1];
    let mx: unknown[] = [];
    try { mx = await dns.resolveMx(domain); } catch { mx = []; }
    const result = { email, domain, mx, formatValid: true };
    await cache("email", email, result);
    res.json({ data: result });
  } catch (err) {
    if (err instanceof z.ZodError) { res.status(400).json({ error: "Invalid input", details: err.errors }); return; }
    res.status(502).json({ error: err instanceof Error ? err.message : "Lookup failed" });
  }
});

async function cache(kind: string, target: string, result: unknown) {
  try {
    await pool.query(
      `INSERT INTO osint_results (kind, target, result) VALUES ($1,$2,$3)
       ON CONFLICT (kind, target) DO UPDATE SET result=$3, fetched_at=now()`,
      [kind, target, result],
    );
  } catch {
    // DB may be unavailable
  }
}
