import { Router } from "express";
import rateLimit from "express-rate-limit";
import { z } from "zod";
import { requireAuth, requireRole } from "../middleware/auth.js";
import {
  analyzeWhatsAppMessage,
  whatsappGuardChallenge,
  whatsappGuardHelp,
} from "../services/whatsappGuard.js";

export const whatsappRouter = Router();

const limiter = rateLimit({
  windowMs: 60 * 1000,
  max: 20,
  standardHeaders: true,
  legacyHeaders: false,
  handler: (_req, res) => res.status(429).json({ error: "Too many checks. Wait one minute." }),
});

const analyzeSchema = z.object({
  text: z.string().min(1).max(20000),
  locale: z.string().max(10).optional(),
  consent: z.boolean(),
});

whatsappRouter.get("/whatsapp/help", limiter, (_req, res) => {
  res.json(whatsappGuardHelp());
});

whatsappRouter.get("/whatsapp/challenge", limiter, (_req, res) => {
  res.json(whatsappGuardChallenge());
});

whatsappRouter.post(
  "/whatsapp/analyze",
  limiter,
  requireAuth,
  requireRole("admin", "analyst", "viewer"),
  async (req, res, next) => {
    const parsed = analyzeSchema.safeParse(req.body);
    if (!parsed.success) {
      res.status(400).json({ error: parsed.error.issues[0]?.message || "Invalid input" });
      return;
    }
    if (!parsed.data.consent) {
      res.status(400).json({
        error: "Consent is required. The service analyzes only text the user chooses to paste.",
      });
      return;
    }
    try {
      const report = await analyzeWhatsAppMessage({
        text: parsed.data.text,
        consent: parsed.data.consent,
        locale: parsed.data.locale,
      });
      res.json(report);
    } catch (err) {
      next(err);
    }
  },
);
