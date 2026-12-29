import { Router } from "express";
import { safeFetch } from "../utils/ssrf.js";
import { requireAuth } from "../middleware/auth.js";

export const proxyRouter = Router();

proxyRouter.post("/proxy/fetch", requireAuth, async (req, res, next) => {
  try {
    const { url } = req.body || {};
    if (typeof url !== "string" || !url) {
      res.status(400).json({ error: "url required" });
      return;
    }
    const r = await safeFetch(url);
    const text = await r.text();
    res.json({ status: r.status, ok: r.ok, contentType: r.headers.get("content-type"), body: text.slice(0, 200000) });
  } catch (err) {
    const msg = err instanceof Error ? err.message : String(err);
    if (msg === "Invalid URL" || msg.startsWith("SSRF blocked")) {
      res.status(400).json({ error: msg });
      return;
    }
    res.status(502).json({ error: msg || "Fetch failed" });
  }
});
