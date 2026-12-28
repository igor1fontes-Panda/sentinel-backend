import { pool } from "../db/pool.js";
import { logger } from "../logger.js";
import { dedupHash, sha256 } from "../utils/hash.js";
import { safeFetch } from "../utils/ssrf.js";
import { config } from "../config.js";

export interface IngestResult {
  feed: string;
  inserted: number;
  skipped: number;
  error?: string;
}

function errorMessage(e: unknown): string {
  return e instanceof Error ? e.message : String(e);
}

interface EvidenceInput {
  feed: string;
  kind: string;
  title: string;
  content: string;
  sourceUrl: string;
  metadata: Record<string, unknown>;
  key: string;
}

// Each feed item has one stable key. The hash of the key is the content_hash,
// so a second run skips rows that already exist instead of duplicating them.
async function insertEvidence(row: EvidenceInput): Promise<"inserted" | "skipped"> {
  const hash = sha256(row.key);
  const existing = await pool.query("SELECT id FROM evidence WHERE content_hash=$1 LIMIT 1", [hash]);
  if (existing.rowCount && existing.rowCount > 0) return "skipped";
  const r = await pool.query(
    `INSERT INTO evidence (kind, title, content, content_hash, source_url, metadata)
     VALUES ($1,$2,$3,$4,$5,$6) RETURNING id`,
    [row.kind, row.title, row.content, hash, row.sourceUrl, row.metadata],
  );
  const id = r.rows[0]?.id as string | undefined;
  if (id) {
    await pool.query(
      "INSERT INTO evidence_history (evidence_id, action, note) VALUES ($1,$2,$3)",
      [id, "ingested", `Ingested from ${row.feed}`],
    );
  }
  return "inserted";
}

async function upsertOsint(
  kind: string,
  target: string,
  result: unknown,
): Promise<"inserted" | "skipped"> {
  const existing = await pool.query("SELECT id FROM osint_results WHERE kind=$1 AND target=$2", [
    kind,
    target,
  ]);
  await pool.query(
    `INSERT INTO osint_results (kind, target, result, fetched_at)
     VALUES ($1,$2,$3,now())
     ON CONFLICT (kind, target) DO UPDATE SET result=EXCLUDED.result, fetched_at=now()`,
    [kind, target, result],
  );
  return existing.rowCount && existing.rowCount > 0 ? "skipped" : "inserted";
}

export async function ingestDShield(): Promise<IngestResult> {
  const res: IngestResult = { feed: "dshield", inserted: 0, skipped: 0 };
  try {
    const r = await safeFetch("https://isc.sans.edu/api/sources?json");
    if (!r.ok) throw new Error(`HTTP ${r.status}`);
    const data = (await r.json()) as Array<Record<string, unknown>>;
    for (const row of data.slice(0, 200)) {
      const ip = String(row.ip ?? row.source ?? "");
      if (!ip) { res.skipped++; continue; }
      try {
        await pool.query(
          `INSERT INTO ips (ip, country, reports, targets, first_seen_at, last_seen_at, metadata)
           VALUES ($1,$2,$3,$4,now(),now(),$5)
           ON CONFLICT (ip) DO UPDATE SET
             reports = EXCLUDED.reports,
             targets = EXCLUDED.targets,
             last_seen_at = now(),
             metadata = EXCLUDED.metadata`,
          [
            ip,
            (row.country as string) ?? null,
            Number(row.attacks ?? row.count ?? 0),
            Number(row.targets ?? 0),
            row,
          ],
        );
        res.inserted++;
      } catch (e) {
        res.skipped++;
        logger.warn({ e, ip }, "ip upsert failed");
      }
    }
  } catch (e) {
    res.error = errorMessage(e);
  }
  return res;
}

export async function ingestUsgs(): Promise<IngestResult> {
  const res: IngestResult = { feed: "usgs", inserted: 0, skipped: 0 };
  try {
    const r = await safeFetch("https://earthquake.usgs.gov/earthquakes/feed/v1.0/summary/all_day.geojson");
    if (!r.ok) throw new Error(`HTTP ${r.status}`);
    const data = (await r.json()) as { features?: Array<Record<string, unknown>> };
    for (const f of data.features ?? []) {
      const props = (f.properties ?? {}) as Record<string, unknown>;
      const geom = (f.geometry ?? {}) as { coordinates?: number[] };
      const coords = geom.coordinates ?? [];
      const mag = Number(props.mag ?? 0);
      const severity = mag >= 6 ? "critical" : mag >= 4 ? "high" : mag >= 2.5 ? "elevated" : "info";
      const hash = dedupHash(["earthquake", String(f.id ?? ""), String(props.time ?? "")]);
      const existing = await pool.query("SELECT id FROM events WHERE dedup_hash=$1", [hash]);
      if (existing.rowCount && existing.rowCount > 0) { res.skipped++; continue; }
      const occurredAt = new Date(Number(props.time ?? Date.now())).toISOString();
      await pool.query(
        `INSERT INTO events (external_id, kind, title, severity, occurred_at, lat, lon, country, payload, dedup_hash)
         VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10)`,
        [
          String(f.id ?? ""),
          "earthquake",
          String(props.title ?? "Earthquake"),
          severity,
          occurredAt,
          coords[1] ?? null,
          coords[0] ?? null,
          null,
          f,
          hash,
        ],
      );
      res.inserted++;
    }
  } catch (e) {
    res.error = errorMessage(e);
  }
  return res;
}

export async function ingestBreaches(): Promise<IngestResult> {
  const res: IngestResult = { feed: "breaches", inserted: 0, skipped: 0 };
  try {
    const r = await safeFetch("https://recentbreaches.com/api/geo?window=7d");
    if (!r.ok) throw new Error(`HTTP ${r.status}`);
    const data = (await r.json()) as { targets?: Array<Record<string, unknown>> };
    for (const t of data.targets ?? []) {
      const name = String(t.name ?? t.domain ?? t.country ?? "unknown");
      const existing = await pool.query("SELECT id FROM breaches WHERE name=$1", [name]);
      if (existing.rowCount && existing.rowCount > 0) {
        await pool.query(
          "UPDATE breaches SET records_count=$1, metadata=$2 WHERE name=$3",
          [Number(t.count ?? 0), t, name],
        );
        res.skipped++;
        continue;
      }
      await pool.query(
        `INSERT INTO breaches (name, domain, country, records_count, source, metadata)
         VALUES ($1,$2,$3,$4,$5,$6)`,
        [name, (t.domain as string) ?? null, (t.country as string) ?? null, Number(t.count ?? 0), "recentbreaches", t],
      );
      res.inserted++;
    }
  } catch (e) {
    res.error = errorMessage(e);
  }
  return res;
}

const KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json";
const KEV_LIMIT = 25;

// CISA KEV -> evidence. Takes the most recently added entries from the real feed.
export async function ingestKeV(): Promise<IngestResult> {
  const res: IngestResult = { feed: "cisa-kev", inserted: 0, skipped: 0 };
  try {
    const r = await safeFetch(KEV_URL);
    if (!r.ok) throw new Error(`HTTP ${r.status}`);
    const data = (await r.json()) as {
      catalogVersion?: string;
      vulnerabilities?: Array<Record<string, unknown>>;
    };
    const vulns = [...(data.vulnerabilities ?? [])]
      .sort((a, b) => String(b.dateAdded ?? "").localeCompare(String(a.dateAdded ?? "")))
      .slice(0, KEV_LIMIT);
    for (const v of vulns) {
      const cve = String(v.cveID ?? "");
      if (!cve) { res.skipped++; continue; }
      const vendor = String(v.vendorProject ?? "").trim();
      const product = String(v.product ?? "").trim();
      const content = [
        v.vulnerabilityName ? String(v.vulnerabilityName) : "",
        v.shortDescription ? String(v.shortDescription) : "",
        v.requiredAction ? `Required action: ${String(v.requiredAction)}` : "",
        v.dueDate ? `Due: ${String(v.dueDate)}` : "",
        v.knownRansomwareCampaignUse
          ? `Known ransomware use: ${String(v.knownRansomwareCampaignUse)}`
          : "",
      ]
        .filter(Boolean)
        .join("\n");
      const outcome = await insertEvidence({
        feed: "cisa-kev",
        kind: "vulnerability",
        title: `CISA KEV ${cve}: ${vendor} ${product}`.trim(),
        content,
        sourceUrl: "https://www.cisa.gov/known-exploited-vulnerabilities-catalog",
        metadata: {
          source: "cisa-kev",
          cveID: cve,
          vendorProject: v.vendorProject ?? null,
          product: v.product ?? null,
          dateAdded: v.dateAdded ?? null,
          dueDate: v.dueDate ?? null,
          knownRansomwareCampaignUse: v.knownRansomwareCampaignUse ?? null,
          catalogVersion: data.catalogVersion ?? null,
        },
        key: `cisa-kev:${cve}`,
      });
      if (outcome === "inserted") res.inserted++;
      else res.skipped++;
    }
  } catch (e) {
    res.error = errorMessage(e);
  }
  return res;
}

const NVD_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0?resultsPerPage=20";

// NVD CVE feed -> evidence. One row per CVE returned by the configured endpoint.
export async function ingestCves(): Promise<IngestResult> {
  const res: IngestResult = { feed: "nvd-cves", inserted: 0, skipped: 0 };
  try {
    const r = await safeFetch(NVD_URL);
    if (!r.ok) throw new Error(`HTTP ${r.status}`);
    const data = (await r.json()) as {
      vulnerabilities?: Array<{ cve?: Record<string, unknown> }>;
    };
    for (const item of data.vulnerabilities ?? []) {
      const cve = item.cve;
      if (!cve) { res.skipped++; continue; }
      const id = String(cve.id ?? "");
      if (!id) { res.skipped++; continue; }
      const descriptions = Array.isArray(cve.descriptions)
        ? (cve.descriptions as Array<{ lang?: string; value?: string }>)
        : [];
      const english = descriptions.find((d) => d.lang === "en") ?? descriptions[0];
      const description = String(english?.value ?? "No description in the feed");
      const outcome = await insertEvidence({
        feed: "nvd-cves",
        kind: "vulnerability",
        title: `NVD ${id}: ${description.slice(0, 120)}`,
        content: description,
        sourceUrl: `https://nvd.nist.gov/vuln/detail/${id}`,
        metadata: {
          source: "nvd",
          cveID: id,
          published: cve.published ?? null,
          lastModified: cve.lastModified ?? null,
          vulnStatus: cve.vulnStatus ?? null,
          sourceIdentifier: cve.sourceIdentifier ?? null,
        },
        key: `nvd:${id}`,
      });
      if (outcome === "inserted") res.inserted++;
      else res.skipped++;
    }
  } catch (e) {
    res.error = errorMessage(e);
  }
  return res;
}

const GEOJS_URL = "https://get.geojs.io/v1/ip/geo.json";
const GEOJS_MAX_IP_LOOKUPS = 5;

// geojs -> osint_results. Real lookups: the server egress IP from the configured
// endpoint, plus the top attacker IPs reported by the DShield feed.
export async function ingestGeoOsint(): Promise<IngestResult> {
  const res: IngestResult = { feed: "geojs", inserted: 0, skipped: 0 };
  const errors: string[] = [];
  try {
    const r = await safeFetch(GEOJS_URL);
    if (!r.ok) throw new Error(`HTTP ${r.status}`);
    const self = (await r.json()) as Record<string, unknown>;
    const selfIp = String(self.ip ?? "");
    if (selfIp) {
      const outcome = await upsertOsint("ip", selfIp, self);
      if (outcome === "inserted") res.inserted++;
      else res.skipped++;
    } else {
      res.skipped++;
    }
  } catch (e) {
    errors.push(errorMessage(e));
  }
  try {
    const d = await safeFetch("https://isc.sans.edu/api/sources?json");
    if (d.ok) {
      const rows = (await d.json()) as Array<Record<string, unknown>>;
      const ips = rows
        .map((row) => String(row.ip ?? ""))
        .filter((ip) => /^\d{1,3}(\.\d{1,3}){3}$/.test(ip))
        .slice(0, GEOJS_MAX_IP_LOOKUPS);
      for (const ip of ips) {
        try {
          const g = await safeFetch(`https://get.geojs.io/v1/ip/geo/${encodeURIComponent(ip)}.json`);
          if (!g.ok) { res.skipped++; continue; }
          const geo = (await g.json()) as Record<string, unknown>;
          const outcome = await upsertOsint("ip", ip, geo);
          if (outcome === "inserted") res.inserted++;
          else res.skipped++;
        } catch {
          res.skipped++;
        }
      }
    } else {
      errors.push(`dshield HTTP ${d.status}`);
    }
  } catch (e) {
    errors.push(errorMessage(e));
  }
  if (errors.length) res.error = errors.join("; ");
  return res;
}

export async function ingestAll(): Promise<IngestResult[]> {
  const results: IngestResult[] = [];
  results.push(await ingestDShield());
  results.push(await ingestUsgs());
  results.push(await ingestBreaches());
  results.push(await ingestKeV());
  results.push(await ingestCves());
  results.push(await ingestGeoOsint());
  return results;
}

// In-process schedule so the cloud backend refreshes real threat data without
// Temporal or another paid worker. Free Render sleeps when idle; any request
// wakes it and the delayed first run picks ingestion up again.
let ingestTimer: ReturnType<typeof setInterval> | null = null;
let ingestStartTimer: ReturnType<typeof setTimeout> | null = null;
let ingestRunning = false;

async function runScheduledIngest(): Promise<void> {
  if (ingestRunning) return;
  ingestRunning = true;
  try {
    const results = await ingestAll();
    const inserted = results.reduce((n, r) => n + r.inserted, 0);
    const skipped = results.reduce((n, r) => n + r.skipped, 0);
    const errors = results.filter((r) => r.error).map((r) => `${r.feed}: ${r.error}`);
    logger.info({ inserted, skipped, errors, results }, "Scheduled ingestion finished");
  } catch (err) {
    logger.warn({ err }, "Scheduled ingestion failed");
  } finally {
    ingestRunning = false;
  }
}

export function startIngestScheduler(): void {
  if (ingestTimer) return;
  if (config.ingestion.onStart) {
    ingestStartTimer = setTimeout(() => {
      void runScheduledIngest();
    }, 20000);
    if (typeof ingestStartTimer.unref === "function") ingestStartTimer.unref();
  }
  ingestTimer = setInterval(() => {
    void runScheduledIngest();
  }, config.ingestion.intervalMin * 60000);
  if (typeof ingestTimer.unref === "function") ingestTimer.unref();
}

export function stopIngestScheduler(): void {
  if (ingestStartTimer) {
    clearTimeout(ingestStartTimer);
    ingestStartTimer = null;
  }
  if (ingestTimer) {
    clearInterval(ingestTimer);
    ingestTimer = null;
  }
}
