// Sentinel Atlas — DeerFlow bridge service (optional).
// DeerFlow (bytedance/deer-flow) is a Python super-agent harness (LangGraph).
// This service lets the Sentinel backend talk to a DeerFlow service that you host.
// If DEER_FLOW_URL is empty, every function reports "not configured" honestly.
// No fake data is returned.

import { config } from "../config.js";

const TIMEOUT_MS = 30000;

function baseUrl(): string {
  return (config.deerFlow?.url ?? process.env.DEER_FLOW_URL ?? "").trim().replace(/\/+$/, "");
}

function token(): string {
  return (config.deerFlow?.token ?? process.env.DEER_FLOW_TOKEN ?? "").trim();
}

export function deerFlowConfigured(): boolean {
  return baseUrl().length > 0;
}

async function dfFetch(path: string, init: RequestInit = {}): Promise<{ ok: boolean; status: number; data: any; error?: string }> {
  const base = baseUrl();
  if (!base) return { ok: false, status: 503, data: null, error: "DeerFlow is not configured. Set DEER_FLOW_URL." };
  const url = base + path;
  const headers: Record<string, string> = { "Content-Type": "application/json", Accept: "application/json" };
  const t = token();
  if (t) headers.Authorization = "Bearer " + t;
  if (init.headers) Object.assign(headers, init.headers as Record<string, string>);
  const ctrl = new AbortController();
  const timer = setTimeout(() => ctrl.abort(), TIMEOUT_MS);
  try {
    const r = await fetch(url, { ...init, headers, signal: ctrl.signal });
    const ct = r.headers.get("content-type") || "";
    let data: any = null;
    try {
      if (ct.includes("json")) data = await r.json();
      else data = await r.text();
    } catch {
      data = null;
    }
    if (!r.ok) return { ok: false, status: r.status, data, error: "DeerFlow returned HTTP " + r.status };
    return { ok: true, status: r.status, data };
  } catch (e: any) {
    return { ok: false, status: 502, data: null, error: (e && e.message) ? e.message : "DeerFlow request failed" };
  } finally {
    clearTimeout(timer);
  }
}

export async function deerFlowStatus(): Promise<any> {
  if (!deerFlowConfigured()) {
    return { configured: false, available: false, note: "Set DEER_FLOW_URL (and optional DEER_FLOW_TOKEN) to enable DeerFlow." };
  }
  const r = await dfFetch("/api/health", { method: "GET" });
  // Fall back to root if /api/health is not present.
  const r2 = r.ok ? r : await dfFetch("/", { method: "GET" });
  return {
    configured: true,
    available: r2.ok,
    status: r2.status,
    data: r2.data,
    error: r2.ok ? undefined : r2.error,
    baseUrl: baseUrl(),
    capabilities: [
      "lead agent with middleware chain",
      "subagent delegation (parallel workers)",
      "sandboxed code execution (bash, read/write/str_replace)",
      "persistent memory across threads",
      "skills (SKILL.md, progressive loading)",
      "MCP tool servers",
      "thread and run management with streaming",
      "artifacts and file uploads",
      "context compaction / summarization",
      "clarification and plan (todo) middleware",
    ],
  };
}

export async function deerFlowThreads(): Promise<any> {
  const r = await dfFetch("/api/threads", { method: "GET" });
  return r;
}

export async function deerFlowThread(id: string): Promise<any> {
  const r = await dfFetch("/api/threads/" + encodeURIComponent(id), { method: "GET" });
  return r;
}

export async function deerFlowRun(threadId: string, message: string, model?: string): Promise<any> {
  // Create a thread if none given, then run.
  let tid = threadId;
  if (!tid) {
    const c = await dfFetch("/api/threads", { method: "POST", body: JSON.stringify({}) });
    if (!c.ok) return c;
    tid = (c.data && (c.data.thread_id || c.data.id)) || "";
    if (!tid) return { ok: false, status: 502, data: null, error: "DeerFlow did not return a thread id" };
  }
  const r = await dfFetch("/api/threads/" + encodeURIComponent(tid) + "/runs", {
    method: "POST",
    body: JSON.stringify({ input: { messages: [{ role: "user", content: message }] }, model }),
  });
  return { threadId: tid, ...r };
}

export async function deerFlowArtifacts(threadId: string): Promise<any> {
  const r = await dfFetch("/api/threads/" + encodeURIComponent(threadId) + "/artifacts", { method: "GET" });
  return r;
}

export async function deerFlowMemorySearch(query: string): Promise<any> {
  const r = await dfFetch("/api/memory/search?q=" + encodeURIComponent(query), { method: "GET" });
  return r;
}

export async function deerFlowSkills(): Promise<any> {
  const r = await dfFetch("/api/skills", { method: "GET" });
  return r;
}

export async function deerFlowModels(): Promise<any> {
  const r = await dfFetch("/api/models", { method: "GET" });
  return r;
}
