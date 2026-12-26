import { pool } from "../db/pool.js";
import { logger } from "../logger.js";
import { egressFetch } from "./egressRegistry.js";

export interface FeedDef {
  name: string;
  endpoint: string;
  kind: string;
  updateIntervalS: number;
}

export const FEEDS: FeedDef[] = [
  {
    name: "SANS ISC DShield (sources)",
    endpoint: "https://isc.sans.edu/api/sources?json",
    kind: "attackers",
    updateIntervalS: 60,
  },
  {
    name: "SANS ISC DShield (topports)",
    endpoint: "https://isc.sans.edu/api/topports?json",
    kind: "ports",
    updateIntervalS: 60,
  },
  {
    name: "USGS earthquakes (all_day)",
    endpoint:
      "https://earthquake.usgs.gov/earthquakes/feed/v1.0/summary/all_day.geojson",
    kind: "earthquakes",
    updateIntervalS: 60,
  },
  {
    name: "Recent Breaches (geo 7d)",
    endpoint: "https://recentbreaches.com/api/geo?window=7d",
    kind: "breaches",
    updateIntervalS: 60,
  },
  {
    name: "geojs IP geolocation",
    endpoint: "https://get.geojs.io/v1/ip/geo.json",
    kind: "geolocation",
    updateIntervalS: 86400,
  },
  {
    name: "CISA KEV (known exploited vulns)",
    endpoint:
      "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json",
    kind: "kev",
    updateIntervalS: 600,
  },
  {
    name: "NVD CVE feed (recent)",
    endpoint:
      "https://services.nvd.nist.gov/rest/json/cves/2.0?resultsPerPage=20",
    kind: "cves",
    updateIntervalS: 3600,
  },
];

export interface FeedCheckResult {
  name: string;
  endpoint: string;
  ok: boolean;
  status: number | null;
  latencyMs: number;
  error?: string;
  sampleKeys?: string[];
}

export async function checkFeed(feed: FeedDef): Promise<FeedCheckResult> {
  const start = Date.now();
  try {
    const controller = new AbortController();
    const timeout = setTimeout(() => controller.abort(), 15000);
    let res: Response;
    try {
      res = await egressFetch("feed:" + feed.name, feed.endpoint, {
        signal: controller.signal,
        headers: { "User-Agent": "sentinel-backend/0.1" },
      }, 15000);
    } finally {
      clearTimeout(timeout);
    }
    clearTimeout(timeout);
    const latencyMs = Date.now() - start;
    if (!res.ok) {
      return {
        name: feed.name,
        endpoint: feed.endpoint,
        ok: false,
        status: res.status,
        latencyMs,
        error: `HTTP ${res.status}`,
      };
    }
    const text = await res.text();
    let sampleKeys: string[] | undefined;
    try {
      const json = JSON.parse(text);
      if (Array.isArray(json)) {
        sampleKeys = Object.keys(json[0] ?? {}).slice(0, 8);
      } else if (typeof json === "object" && json !== null) {
        sampleKeys = Object.keys(json).slice(0, 8);
      }
    } catch {
      // non-json is acceptable for some feeds
    }
    return {
      name: feed.name,
      endpoint: feed.endpoint,
      ok: true,
      status: res.status,
      latencyMs,
      sampleKeys,
    };
  } catch (err) {
    const latencyMs = Date.now() - start;
    const message = err instanceof Error ? err.message : String(err);
    return {
      name: feed.name,
      endpoint: feed.endpoint,
      ok: false,
      status: null,
      latencyMs,
      error: message,
    };
  }
}

export async function auditAllFeeds(): Promise<FeedCheckResult[]> {
  const results: FeedCheckResult[] = await Promise.all(
    FEEDS.map(async (feed) => {
      const r = await checkFeed(feed);
      try {
        await pool.query(
          `INSERT INTO sources (name, endpoint, kind, update_interval_s, last_fetched_at, last_status, last_error)
           VALUES ($1,$2,$3,$4,now(),$5,$6)
           ON CONFLICT (name) DO NOTHING`,
          [
            feed.name,
            feed.endpoint,
            feed.kind,
            feed.updateIntervalS,
            r.ok ? "ok" : "error",
            r.error ?? null,
          ],
        );
        await pool.query(
          `UPDATE sources SET last_fetched_at=now(), last_status=$1, last_error=$2, updated_at=now()
           WHERE name=$3`,
          [r.ok ? "ok" : "error", r.error ?? null, feed.name],
        );
      } catch (dbErr) {
        logger.warn(
          { dbErr },
          "Could not persist feed audit (DB may be unavailable)",
        );
      }
      return r;
    }),
  );
  return results;
}

// Schedule periodic feed audits so the app self-updates threat data.
let feedTimer: ReturnType<typeof setInterval> | null = null;
export function startFeedScheduler(intervalMs = 300000): void {
  if (feedTimer) return;
  const run = async () => {
    try {
      await auditAllFeeds();
    } catch (err) {
      logger.warn({ err }, "Scheduled feed audit failed");
    }
  };
  // First run after a short delay so startup stays fast.
  setTimeout(() => {
    void run();
  }, 30000);
  feedTimer = setInterval(() => {
    void run();
  }, intervalMs);
  if (typeof feedTimer.unref === "function") feedTimer.unref();
}

export function stopFeedScheduler(): void {
  if (feedTimer) {
    clearInterval(feedTimer);
    feedTimer = null;
  }
}

export async function seedSources(): Promise<void> {
  for (const feed of FEEDS) {
    try {
      await pool.query(
        `INSERT INTO sources (name, endpoint, kind, update_interval_s)
         VALUES ($1,$2,$3,$4)
         ON CONFLICT (name) DO NOTHING`,
        [feed.name, feed.endpoint, feed.kind, feed.updateIntervalS],
      );
    } catch (err) {
      logger.warn({ err }, "seedSources failed (DB may be unavailable)");
    }
  }
}
