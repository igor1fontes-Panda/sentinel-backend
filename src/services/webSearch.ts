// Sentinel Atlas — keyless web and reference search.
// No API key is needed. Each source reports its own state, so a blocked
// source is shown as blocked and is never replaced with fake results.

export interface SearchResult {
  title: string;
  url: string;
  snippet: string;
  source: string;
  published?: string;
}

export interface SearchProviderState {
  name: string;
  ok: boolean;
  count: number;
  note?: string;
}

export interface SearchReport {
  ok: boolean;
  query: string;
  results: SearchResult[];
  providers: SearchProviderState[];
}

const MAX_QUERY = 300;
const MAX_LIMIT = 10;
const DEFAULT_LIMIT = 6;

export function normalizeSearchLimit(raw: unknown): number {
  const n = Number(raw);
  if (!Number.isFinite(n)) return DEFAULT_LIMIT;
  return Math.min(MAX_LIMIT, Math.max(1, Math.trunc(n)));
}

export function stripMarkup(input: unknown): string {
  const s = String(input == null ? "" : input);
  return s
    .replace(/<[^>]*>/g, " ")
    .replace(/&lt;/g, "<")
    .replace(/&gt;/g, ">")
    .replace(/&amp;/g, "&")
    .replace(/&quot;/g, '"')
    .replace(/&#39;/g, "'")
    .replace(/&nbsp;/g, " ")
    .replace(/\s+/g, " ")
    .trim();
}

function clip(text: string, max = 320): string {
  return text.length > max ? text.slice(0, max - 1) + "\u2026" : text;
}

async function getJson(url: string, timeoutMs: number, headers: Record<string, string>): Promise<unknown> {
  const ctl = new AbortController();
  const timer = setTimeout(() => ctl.abort(), timeoutMs);
  try {
    const res = await fetch(url, { headers, signal: ctl.signal });
    const text = await res.text();
    if (!res.ok) {
      throw new Error("HTTP " + res.status + " " + clip(text.replace(/\s+/g, " "), 120));
    }
    try {
      return JSON.parse(text);
    } catch {
      throw new Error("Response is not JSON");
    }
  } finally {
    clearTimeout(timer);
  }
}

async function tavily(query: string, limit: number): Promise<SearchResult[]> {
  const ctl = new AbortController();
  const timer = setTimeout(() => ctl.abort(), 12000);
  try {
    const res = await fetch("https://api.tavily.com/search", {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        "X-Tavily-Access-Mode": "keyless",
      },
      body: JSON.stringify({ query, max_results: limit }),
      signal: ctl.signal,
    });
    const text = await res.text();
    if (!res.ok) {
      let note = "HTTP " + res.status;
      try {
        const err = JSON.parse(text) as { error?: { code?: string } };
        if (err && err.error && err.error.code) note = String(err.error.code);
      } catch {
        // keep the HTTP status
      }
      throw new Error(note);
    }
    const data = JSON.parse(text) as { results?: Array<Record<string, unknown>> };
    const rows = Array.isArray(data.results) ? data.results : [];
    return rows
      .map((r) => ({
        title: String(r.title || r.url || "Untitled"),
        url: String(r.url || ""),
        snippet: clip(stripMarkup(r.content || r.snippet || "")),
        source: "Tavily (keyless web)",
      }))
      .filter((r) => r.url);
  } finally {
    clearTimeout(timer);
  }
}

async function wikipedia(query: string, limit: number): Promise<SearchResult[]> {
  const url =
    "https://en.wikipedia.org/w/api.php?action=query&list=search&format=json&srlimit=" +
    limit +
    "&srsearch=" +
    encodeURIComponent(query);
  const data = (await getJson(url, 12000, {
    "User-Agent": "sentinel-atlas/1.0 (keyless search)",
    Accept: "application/json",
  })) as { query?: { search?: Array<Record<string, unknown>> } };
  const rows = data && data.query && Array.isArray(data.query.search) ? data.query.search : [];
  return rows.map((r) => ({
    title: String(r.title || "Untitled"),
    url: "https://en.wikipedia.org/wiki/" + encodeURIComponent(String(r.title || "").replace(/ /g, "_")),
    snippet: clip(stripMarkup(r.snippet)),
    source: "Wikipedia (general)",
    published: r.timestamp ? String(r.timestamp) : undefined,
  }));
}

async function crossref(query: string, limit: number): Promise<SearchResult[]> {
  const url = "https://api.crossref.org/works?rows=" + limit + "&query=" + encodeURIComponent(query);
  const data = (await getJson(url, 12000, {
    "User-Agent": "sentinel-atlas/1.0 (keyless search)",
    Accept: "application/json",
  })) as { message?: { items?: Array<Record<string, unknown>> } };
  const rows = data && data.message && Array.isArray(data.message.items) ? data.message.items : [];
  return rows
    .map((r) => {
      const title = Array.isArray(r.title) ? r.title[0] : r.title;
      const container = Array.isArray(r["container-title"]) ? r["container-title"][0] : r["container-title"];
      const issued = r.issued as { "date-parts"?: number[][] } | undefined;
      const year = issued && issued["date-parts"] && issued["date-parts"][0] && issued["date-parts"][0][0];
      return {
        title: String(title || r.DOI || "Untitled"),
        url: String(r.URL || (r.DOI ? "https://doi.org/" + String(r.DOI) : "")),
        snippet: clip(stripMarkup(r.abstract || "") || String(container || "Crossref record") + (year ? " (" + year + ")" : "")),
        source: "Crossref (papers)",
        published: year ? String(year) : undefined,
      };
    })
    .filter((r) => r.url);
}

export async function searchWeb(rawQuery: string, rawLimit?: unknown): Promise<SearchReport> {
  const query = String(rawQuery == null ? "" : rawQuery).trim();
  if (!query) throw new Error("Query is required");
  if (query.length > MAX_QUERY) throw new Error("Query is too long (max " + MAX_QUERY + " characters)");
  const limit = normalizeSearchLimit(rawLimit);

  const settled = await Promise.allSettled([tavily(query, limit), wikipedia(query, limit), crossref(query, limit)]);
  const names = ["Tavily (keyless web)", "Wikipedia (general)", "Crossref (papers)"];
  const providers: SearchProviderState[] = [];
  const all: SearchResult[] = [];

  settled.forEach((s, i) => {
    if (s.status === "fulfilled") {
      providers.push({ name: names[i], ok: true, count: s.value.length });
      all.push(...s.value);
    } else {
      const msg = s.reason instanceof Error ? s.reason.message : "failed";
      providers.push({ name: names[i], ok: false, count: 0, note: clip(msg, 120) });
    }
  });

  const seen = new Set<string>();
  const results = all
    .filter((r) => {
      if (seen.has(r.url)) return false;
      seen.add(r.url);
      return true;
    })
    .slice(0, limit * 2);

  return {
    ok: providers.some((p) => p.ok && p.count > 0),
    query,
    results,
    providers,
  };
}
