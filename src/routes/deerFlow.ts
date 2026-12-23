import { Router } from "express";
import { config } from "../config.js";
import { requireAuth, requireRole } from "../middleware/auth.js";
import { deerFlowConfigured, deerFlowStatus, deerFlowThreads, deerFlowThread, deerFlowRun, deerFlowArtifacts, deerFlowMemorySearch, deerFlowSkills, deerFlowModels } from "../services/deerFlow.js";

const router = Router();

// --- public status (no auth required) ---
router.get("/status", async (_req, res) => {
  const r = await deerFlowStatus();
  res.json(r);
});

// --- protected routes require JWT auth ---
router.use(requireAuth);

router.get("/threads", async (req, res) => {
  const r = await deerFlowThreads();
  res.json(r);
});

router.get("/threads/:id", async (req, res) => {
  const r = await deerFlowThread(req.params.id);
  res.json(r);
});

// A run starts an agent. Keep the router-level auth and add an explicit role
// check here: a viewer may read status, but only an admin or analyst may run.
router.post("/run", requireAuth, requireRole("admin", "analyst"), async (req, res) => {
  try {
    const { threadId, message, model } = req.body || {};
    if (!message) return res.status(400).json({ error: "message is required" });
    const r = await deerFlowRun(threadId ?? undefined, message, model ?? undefined);
    res.json(r);
  } catch (e) {
    res.status(500).json({ error: e instanceof Error ? e.message : String(e) });
  }
});

router.get("/artifacts/:threadId", async (req, res) => {
  const r = await deerFlowArtifacts(req.params.threadId);
  res.json(r);
});

router.get("/memory/search", async (req, res) => {
  const q = req.query.q ?? "";
  const r = await deerFlowMemorySearch(String(q));
  res.json(r);
});

router.get("/skills", async (req, res) => {
  const r = await deerFlowSkills();
  res.json(r);
});

router.get("/models", async (req, res) => {
  const r = await deerFlowModels();
  res.json(r);
});

export { router as deerFlowRouter };
