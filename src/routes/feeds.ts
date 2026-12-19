import { Router } from "express";
import { auditAllFeeds } from "../services/feeds.js";

export const feedsRouter = Router();

feedsRouter.get("/feeds/audit", async (_req, res, next) => {
  try {
    const results = await auditAllFeeds();
    const ok = results.filter((r) => r.ok).length;
    res.json({
      total: results.length,
      ok,
      failed: results.length - ok,
      results,
    });
  } catch (err) {
    next(err);
  }
});
