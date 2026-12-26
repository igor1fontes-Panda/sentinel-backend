import { egressFetch } from "./egressRegistry.js";

interface KevEntry { cveID: string; [k: string]: unknown }

let kevCache: { at: number; set: Set<string>; available: boolean; error?: string } | null = null;
const KEV_TTL = 60 * 60 * 1000;

async function loadKev(): Promise<{ set: Set<string>; available: boolean; error?: string }> {
  if (kevCache && Date.now() - kevCache.at < KEV_TTL) {
    return { set: kevCache.set, available: kevCache.available, error: kevCache.error };
  }
  const url = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json";
  try {
    const res = await egressFetch("cisa-kev", url, { headers: { "User-Agent": "sentinel-backend/0.1" } }, 20000);
    if (!res.ok) throw new Error("HTTP " + res.status);
    const json = (await res.json()) as { vulnerabilities?: KevEntry[] };
    const set = new Set<string>((json.vulnerabilities ?? []).map((v) => String(v.cveID).toUpperCase()));
    kevCache = { at: Date.now(), set, available: true };
    return { set, available: true };
  } catch (err) {
    const error = err instanceof Error ? err.message : String(err);
    const set = kevCache?.set ?? new Set<string>();
    kevCache = { at: Date.now(), set, available: false, error };
    return { set, available: false, error };
  }
}

interface IntelItem {
  source: string;
  id: string;
  url: string;
  published: string | null;
  modified: string | null;
  cvss: number | null;
  kev: boolean;
  summary: string;
}

const nvdCache = new Map<string, { at: number; data: any }>();
const NVD_TTL = 10 * 60 * 1000;

async function nvdFetch(url: string): Promise<{ ok: boolean; data?: any; error?: string; status: number | null }> {
  const cached = nvdCache.get(url);
  if (cached && Date.now() - cached.at < NVD_TTL) return { ok: true, data: cached.data, status: 200 };
  try {
    const res = await egressFetch("nvd", url, { headers: { "User-Agent": "sentinel-backend/0.1" } }, 20000);
    if (!res.ok) return { ok: false, status: res.status, error: "HTTP " + res.status };
    const data = await res.json();
    nvdCache.set(url, { at: Date.now(), data });
    return { ok: true, data, status: res.status };
  } catch (err) {
    return { ok: false, status: null, error: err instanceof Error ? err.message : String(err) };
  }
}

function cvssOf(cve: any): number | null {
  const metrics = cve?.metrics ?? {};
  const v31 = metrics.cvssMetricV31?.[0]?.cvssData?.baseScore;
  const v30 = metrics.cvssMetricV30?.[0]?.cvssData?.baseScore;
  const v2 = metrics.cvssMetricV2?.[0]?.cvssData?.baseScore;
  const n = v31 ?? v30 ?? v2;
  return typeof n === "number" ? n : null;
}

function mapCve(cve: any, kevSet: Set<string>): IntelItem {
  const id = cve?.id ?? "";
  return {
    source: "NVD",
    id,
    url: `https://nvd.nist.gov/vuln/detail/${id}`,
    published: cve?.published ?? null,
    modified: cve?.lastModified ?? null,
    cvss: cvssOf(cve),
    kev: kevSet.has(String(id).toUpperCase()),
    summary: cve?.descriptions?.find((d: any) => d.lang === "en")?.value ?? "",
  };
}

export interface IntelResult {
  query: string;
  nvd: { status: "ok" | "unavailable"; error?: string };
  kev: { status: "ok" | "unavailable"; error?: string };
  results: IntelItem[];
}

export async function intelSearch(query: string): Promise<IntelResult> {
  const kev = await loadKev();
  const isCve = /^CVE-\d{4}-\d+$/i.test(query.trim());
  let url: string;
  if (isCve) {
    url = `https://services.nvd.nist.gov/rest/json/cves/2.0?cveId=${encodeURIComponent(query.trim().toUpperCase())}`;
  } else {
    url = `https://services.nvd.nist.gov/rest/json/cves/2.0?keywordSearch=${encodeURIComponent(query)}&resultsPerPage=20`;
  }
  const nvd = await nvdFetch(url);
  const results: IntelItem[] = [];
  if (nvd.ok) {
    const vulns = nvd.data?.vulnerabilities ?? [];
    for (const v of vulns) {
      if (v?.cve) results.push(mapCve(v.cve, kev.set));
    }
  }
  return {
    query,
    nvd: nvd.ok ? { status: "ok" } : { status: "unavailable", error: nvd.error },
    kev: kev.available ? { status: "ok" } : { status: "unavailable", error: kev.error },
    results,
  };
}
