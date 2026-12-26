import dns from "node:dns/promises";
import { logger } from "../logger.js";

export interface EgressRecord {
  serviceId: string;
  host: string;
  count: number;
  lastAt: string | null;
  lastStatus: number | null;
  lastLatencyMs: number | null;
  ok: number;
  fail: number;
}

const records = new Map<string, EgressRecord>();

export const processStartedAt = new Date().toISOString();

function hostFromUrl(url: string): string {
  try { return new URL(url).host; } catch { return url; }
}

function get(serviceId: string, host: string): EgressRecord {
  let r = records.get(serviceId);
  if (!r) {
    r = { serviceId, host, count: 0, lastAt: null, lastStatus: null, lastLatencyMs: null, ok: 0, fail: 0 };
    records.set(serviceId, r);
  }
  r.host = host || r.host;
  return r;
}

export function recordEgress(serviceId: string, host: string, status: number | null, latencyMs: number, ok: boolean): void {
  const r = get(serviceId, host);
  r.count += 1;
  r.lastAt = new Date().toISOString();
  r.lastStatus = status;
  r.lastLatencyMs = latencyMs;
  if (ok) r.ok += 1; else r.fail += 1;
}

export async function egressFetch(serviceId: string, url: string, init?: RequestInit, timeoutMs = 15000): Promise<Response> {
  const host = hostFromUrl(url);
  const started = Date.now();
  const controller = new AbortController();
  const t = setTimeout(() => controller.abort(), timeoutMs);
  try {
    const res = await fetch(url, { ...init, signal: controller.signal });
    clearTimeout(t);
    recordEgress(serviceId, host, res.status, Date.now() - started, res.ok);
    return res;
  } catch (err) {
    clearTimeout(t);
    recordEgress(serviceId, host, null, Date.now() - started, false);
    throw err;
  }
}

export async function egressDns(serviceId: string, host: string): Promise<unknown> {
  const started = Date.now();
  try {
    const r = await dns.lookup(host, { all: true });
    recordEgress(serviceId, host, 200, Date.now() - started, true);
    return r;
  } catch (err) {
    recordEgress(serviceId, host, null, Date.now() - started, false);
    throw err;
  }
}

export function getEgressSnapshot(): EgressRecord[] {
  return [...records.values()];
}

export function egressIdle(serviceId: string, host: string): EgressRecord {
  return get(serviceId, host);
}
