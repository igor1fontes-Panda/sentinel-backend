import dns from "node:dns/promises";
import net from "node:net";
import { egressFetch } from "../services/egressRegistry.js";

export function isPrivateIp(ip: string): boolean {
  if (net.isIP(ip) === 4) {
    const [a, b] = ip.split(".").map(Number);
    if (a === 10) return true;
    if (a === 127) return true;
    if (a === 0) return true;
    if (a === 169 && b === 254) return true;
    if (a === 172 && b >= 16 && b <= 31) return true;
    if (a === 192 && b === 168) return true;
    if (a === 100 && b >= 64 && b <= 127) return true;
    return false;
  }
  if (net.isIP(ip) === 6) {
    const lower = ip.toLowerCase();
    if (lower === "::1" || lower === "::") return true;
    if (lower.startsWith("fc") || lower.startsWith("fd")) return true; // ULA
    if (lower.startsWith("fe80")) return true; // link-local
    return false;
  }
  return false;
}

export async function isSafeUrl(raw: string): Promise<{ safe: boolean; reason?: string }> {
  let url: URL;
  try {
    url = new URL(raw);
  } catch {
    return { safe: false, reason: "Invalid URL" };
  }
  if (url.protocol !== "http:" && url.protocol !== "https:") {
    return { safe: false, reason: "Unsupported protocol" };
  }
  const host = url.hostname;
  if (!host) return { safe: false, reason: "Missing host" };
  if (host === "localhost" || host.endsWith(".localhost")) {
    return { safe: false, reason: "Localhost not allowed" };
  }
  // Resolve and check IP
  try {
    const addrs = await dns.lookup(host, { all: true });
    // recorded as a dns egress observation by callers of safeFetch? keep lightweight
    for (const a of addrs) {
      if (isPrivateIp(a.address)) {
        return { safe: false, reason: "Resolves to private IP" };
      }
    }
  } catch {
    return { safe: false, reason: "DNS resolution failed" };
  }
  return { safe: true };
}

export async function safeFetch(url: string, init?: RequestInit, timeoutMs = 15000): Promise<Response> {
  const check = await isSafeUrl(url);
  if (!check.safe) {
    throw new Error(`SSRF blocked: ${check.reason}`);
  }
  const controller = new AbortController();
  const t = setTimeout(() => controller.abort(), timeoutMs);
  try {
    const h = new URL(url).host.toLowerCase();
    let sid = h;
    if (h.includes("sans.edu")) sid = "sans-dshield";
    else if (h.includes("usgs.gov")) sid = "usgs";
    else if (h.includes("recentbreaches")) sid = "recent-breaches";
    return await egressFetch(sid, url, { ...init, signal: controller.signal }, timeoutMs);
  } finally {
    clearTimeout(t);
  }
}
