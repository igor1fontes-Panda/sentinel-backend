// Sentinel Atlas — minimal MCP (Model Context Protocol) Streamable HTTP client.
// Used by the programming module to connect to user-provided MCP endpoints,
// list their tools and call one. Only HTTPS endpoints are allowed; HTTP is
// allowed only for localhost and 127.0.0.1 so local dev servers work.

import { isPrivateIp } from "../utils/ssrf.js";

export interface McpTool {
  name: string;
  description?: string;
  inputSchema?: any;
}

export interface McpConnectResult {
  ok: boolean;
  serverInfo?: any;
  protocolVersion: string;
  sessionId: string | null;
  tools: McpTool[];
}

export interface McpCallResult {
  ok: boolean;
  result: any;
}

function validateEndpoint(raw: string): string {
  let u: URL;
  try {
    u = new URL(raw);
  } catch {
    throw new Error("Invalid MCP URL");
  }
  const isLocalHttp = u.protocol === "http:" && (u.hostname === "localhost" || u.hostname === "127.0.0.1");
  if (u.protocol !== "https:" && !isLocalHttp) {
    throw new Error("MCP endpoint must use HTTPS (HTTP allowed only for localhost)");
  }
  if (u.protocol === "https:" && isPrivateIp(u.hostname)) {
    throw new Error("MCP endpoint host must not be a private IP address");
  }
  return u.toString().replace(/\/$/, "");
}

function parseSse(text: string): any[] {
  const out: any[] = [];
  let data: string[] = [];
  const flush = () => {
    if (!data.length) return;
    const payload = data.join("\n");
    data = [];
    if (!payload.trim()) return;
    try {
      out.push(JSON.parse(payload));
    } catch {
      // ignore non-JSON events
    }
  };
  for (const rawLine of text.split(/\r?\n/)) {
    if (rawLine === "") {
      flush();
      continue;
    }
    if (rawLine.startsWith(":")) continue;
    const idx = rawLine.indexOf(":");
    const field = idx === -1 ? rawLine : rawLine.slice(0, idx);
    let value = idx === -1 ? "" : rawLine.slice(idx + 1);
    if (value.startsWith(" ")) value = value.slice(1);
    if (field === "data") data.push(value);
  }
  flush();
  return out;
}

async function rpcPost(endpoint: string, token: string | undefined, sessionId: string | null, protocolVersion: string | null, body: any): Promise<{ res: Response; messages: any[]; sessionId: string | null }> {
  const headers: Record<string, string> = {
    "Content-Type": "application/json",
    "Accept": "application/json, text/event-stream",
  };
  if (token) headers["Authorization"] = "Bearer " + token;
  if (sessionId) headers["MCP-Session-Id"] = sessionId;
  if (protocolVersion) headers["MCP-Protocol-Version"] = protocolVersion;
  const res = await fetch(endpoint, { method: "POST", headers, body: JSON.stringify(body) });
  const text = await res.text();
  const ct = (res.headers.get("content-type") || "").split(";")[0].trim().toLowerCase();
  const messages = ct === "text/event-stream" ? parseSse(text) : (() => {
    try {
      return [JSON.parse(text)];
    } catch {
      return [];
    }
  })();
  return { res, messages, sessionId: res.headers.get("mcp-session-id") };
}

export async function mcpConnect(url: string, token?: string): Promise<McpConnectResult> {
  const endpoint = validateEndpoint(url);
  const initBody = {
    jsonrpc: "2.0",
    id: 1,
    method: "initialize",
    params: {
      protocolVersion: "2025-11-25",
      capabilities: {},
      clientInfo: { name: "sentinel-atlas", version: "1.0.0" },
    },
  };
  const init = await rpcPost(endpoint, token, null, null, initBody);
  if (!init.res.ok) {
    throw new Error("MCP initialize HTTP " + init.res.status);
  }
  const initMsg = init.messages.find((m) => m && m.id === 1);
  if (!initMsg) throw new Error("MCP initialize: no response");
  if (initMsg.error) throw new Error("MCP initialize: " + (initMsg.error.message || "error"));
  const sid = init.sessionId || null;
  const pv = (initMsg.result && initMsg.result.protocolVersion) || "2025-11-25";

  // notifications/initialized
  await rpcPost(endpoint, token, sid, pv, { jsonrpc: "2.0", method: "notifications/initialized" });

  const tools: McpTool[] = [];
  let cursor: string | undefined;
  do {
    const body: any = { jsonrpc: "2.0", id: 2, method: "tools/list", params: cursor ? { cursor } : {} };
    const r = await rpcPost(endpoint, token, sid, pv, body);
    if (!r.res.ok) throw new Error("MCP tools/list HTTP " + r.res.status);
    const m = r.messages.find((x) => x && x.id === 2);
    if (!m) throw new Error("MCP tools/list: no response");
    if (m.error) throw new Error("MCP tools/list: " + (m.error.message || "error"));
    const t = (m.result && m.result.tools) || [];
    for (const tool of t) {
      tools.push({ name: String(tool.name), description: tool.description, inputSchema: tool.inputSchema });
    }
    cursor = m.result && m.result.nextCursor;
  } while (cursor);

  return { ok: true, serverInfo: initMsg.result && initMsg.result.serverInfo, protocolVersion: pv, sessionId: sid, tools };
}

export async function mcpCall(url: string, token: string | undefined, sessionId: string | null | undefined, name: string, args: any): Promise<McpCallResult> {
  const endpoint = validateEndpoint(url);
  let sid = sessionId || null;
  let pv = "2025-11-25";
  if (!sid) {
    const c = await mcpConnect(url, token);
    sid = c.sessionId;
    pv = c.protocolVersion;
  }
  const body = { jsonrpc: "2.0", id: 3, method: "tools/call", params: { name, arguments: args || {} } };
  const r = await rpcPost(endpoint, token, sid, pv, body);
  if (r.res.status === 404) {
    // session expired; reconnect once
    const c = await mcpConnect(url, token);
    sid = c.sessionId;
    pv = c.protocolVersion;
    const r2 = await rpcPost(endpoint, token, sid, pv, body);
    const m2 = r2.messages.find((x) => x && x.id === 3);
    if (!m2) throw new Error("MCP tools/call: no response");
    if (m2.error) throw new Error("MCP tools/call: " + (m2.error.message || "error"));
    return { ok: true, result: m2.result };
  }
  if (!r.res.ok) throw new Error("MCP tools/call HTTP " + r.res.status);
  const m = r.messages.find((x) => x && x.id === 3);
  if (!m) throw new Error("MCP tools/call: no response");
  if (m.error) throw new Error("MCP tools/call: " + (m.error.message || "error"));
  return { ok: true, result: m.result };
}
