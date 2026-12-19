import { pool } from "../db/pool.js";
import { logger } from "../logger.js";
import { dedupHash } from "../utils/hash.js";
import { safeFetch } from "../utils/ssrf.js";

interface IngestResult {
  feed: string;
  inserted: number;
  skipped: number;
  error?: string;
}

export async function ingestDShield(): Promise<IngestResult> {
  const res: IngestResult = { feed: "dshield", inserted: 0, skipped: 0 };
  try {
    const r = await safeFetch("https://isc.sans.edu/api/sources?json");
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
    res.error = e instanceof Error ? e.message : String(e);
  }
  return res;
}

export async function ingestUsgs(): Promise<IngestResult> {
  const res: IngestResult = { feed: "usgs", inserted: 0, skipped: 0 };
  try {
    const r = await safeFetch("https://earthquake.usgs.gov/earthquakes/feed/v1.0/summary/all_day.geojson");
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
      await pool.query(
        `INSERT INTO events (external_id, kind, title, severity, occurred_at, lat, lon, country, payload, dedup_hash)
         VALUES ($1,$2,$3,$4,to_timestamp($5/1000.0),$6,$7,$8,$9,$10)`,
        [
          String(f.id ?? ""),
          "earthquake",
          String(props.title ?? "Earthquake"),
          severity,
          Number(props.time ?? Date.now()),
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
    res.error = e instanceof Error ? e.message : String(e);
  }
  return res;
}

export async function ingestBreaches(): Promise<IngestResult> {
  const res: IngestResult = { feed: "breaches", inserted: 0, skipped: 0 };
  try {
    const r = await safeFetch("https://recentbreaches.com/api/geo?window=7d");
    const data = (await r.json()) as { targets?: Array<Record<string, unknown>> };
    for (const t of data.targets ?? []) {
      const name = String(t.name ?? t.domain ?? t.country ?? "unknown");
      const hash = dedupHash(["breach", name, String(t.count ?? "")]);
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
    res.error = e instanceof Error ? e.message : String(e);
  }
  return res;
}

export async function ingestAll(): Promise<IngestResult[]> {
  const results: IngestResult[] = [];
  results.push(await ingestDShield());
  results.push(await ingestUsgs());
  results.push(await ingestBreaches());
  return results;
}
