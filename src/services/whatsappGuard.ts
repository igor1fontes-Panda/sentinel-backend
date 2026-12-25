// Sentinel Atlas — WhatsApp scam message defense.
// Scores a pasted message, extracts links and phone numbers, and traces the
// public infrastructure behind each link. It never contacts a sender and it
// never claims to identify a person. Every value comes from a real check or is
// marked as not checked.

import { promises as dns } from "node:dns";

export type IndicatorType = "url" | "domain" | "phone" | "email" | "wallet";

export interface Indicator {
  type: IndicatorType;
  value: string;
  host?: string;
}

export interface ScoreReason {
  id: string;
  weight: number;
  detail: string;
}

export interface MessageScore {
  score: number;
  verdict: "low" | "suspicious" | "high";
  reasons: ScoreReason[];
}

export interface DomainRegistration {
  status: "ok" | "not_found" | "error";
  registrar?: string;
  createdAt?: string;
  ageDays?: number;
  note?: string;
}

export interface DnsTrace {
  status: "ok" | "empty" | "error";
  addresses: string[];
  note?: string;
}

export interface GeoTrace {
  ip: string;
  country?: string;
  city?: string;
  org?: string;
  asn?: string;
  note?: string;
}

export interface ReputationTrace {
  status: "match" | "no_match" | "not_checked" | "error";
  source: string;
  note?: string;
}

export interface UrlTrace {
  url: string;
  host: string;
  registration: DomainRegistration;
  dns: DnsTrace;
  geo: GeoTrace[];
  openPhish: ReputationTrace;
  urlhaus: ReputationTrace;
  reasons: ScoreReason[];
}

export interface WhatsAppAnalysis {
  ok: boolean;
  score: number;
  verdict: "low" | "suspicious" | "high";
  reasons: ScoreReason[];
  indicators: Indicator[];
  traces: UrlTrace[];
  actions: string[];
  attribution: string;
  disclaimer: string;
  limits: string[];
}

const MAX_TEXT = 20000;
const MAX_URLS = 5;

const SHORTENERS = new Set([
  "bit.ly", "t.co", "tinyurl.com", "goo.gl", "ow.ly", "is.gd", "buff.ly",
  "cutt.ly", "rb.gy", "shorturl.at", "t.ly", "rebrand.ly", "tiny.cc",
  "s.id", "v.gd", "qr.ae", "clck.ru", "u.to",
]);

const RISKY_TLDS = new Set([
  "xyz", "top", "club", "icu", "buzz", "click", "link", "work", "loan",
  "rest", "monster", "support", "live", "zip", "mov", "cam", "cfd", "sbs",
  "surf", "bar", "quest", "cyou", "fit", "beauty", "skin", "makeup",
]);

// Brand name to the official registrable domain. A host that contains the
// brand but does not end with the official domain is treated as impersonation.
const BRANDS: Record<string, string> = {
  whatsapp: "whatsapp.com",
  facebook: "facebook.com",
  instagram: "instagram.com",
  amazon: "amazon.com",
  apple: "apple.com",
  microsoft: "microsoft.com",
  google: "google.com",
  netflix: "netflix.com",
  paypal: "paypal.com",
  binance: "binance.com",
  coinbase: "coinbase.com",
  dhl: "dhl.com",
  fedex: "fedex.com",
  ups: "ups.com",
  nubank: "nubank.com.br",
  itau: "itau.com.br",
  bradesco: "bradesco.com.br",
  santander: "santander.com.br",
  caixa: "caixa.gov.br",
  bb: "bb.com.br",
  picpay: "picpay.com",
  mercadopago: "mercadopago.com",
  mercadolivre: "mercadolivre.com.br",
};

const TEXT_RULES: Array<{ id: string; weight: number; re: RegExp; detail: string }> = [
  { id: "asks-otp", weight: 35, re: /\b(otp|one[-\s]?time\s+(code|password)|c[oó]digo\s+de\s+verifica[cç][aã]o|verification\s+code|pin\s+code|senha\s+de\s+uso\s+[uú]nico)\b/i, detail: "Asks for an OTP, verification code or PIN." },
  { id: "asks-password", weight: 30, re: /\b(password|passwd|senha|contrase[nñ]a|mot\s+de\s+passe|login\s+details|credenciais)\b/i, detail: "Asks for a password or login details." },
  { id: "asks-seed", weight: 45, re: /\b(seed\s+phrase|recovery\s+phrase|private\s+key|chave\s+privada|12[-\s]?word|24[-\s]?word)\b/i, detail: "Asks for a crypto wallet secret." },
  { id: "account-block", weight: 25, re: /\b(account\s+(is\s+)?(blocked|suspended|locked|closed)|conta\s+(foi\s+)?(bloqueada|suspensa|encerrada)|cuenta\s+(bloqueada|suspendida)|compte\s+(bloqu[eé]|suspendu))\b/i, detail: "Says the account is blocked or suspended." },
  { id: "urgent-now", weight: 20, re: /\b(urgent|immediately|right\s+now|within\s+24\s*(h|hours)|last\s+warning|final\s+notice|agora\s+mesmo|imediatamente|urgente|[uú]ltimo\s+aviso|24\s*horas)\b/i, detail: "Uses urgency or a short deadline." },
  { id: "prize", weight: 25, re: /\b(you\s+(have\s+)?won|winner|prize|lottery|jackpot|gift\s+card|pr[eê]mio|sorteio|ganhador|loteria|premio|gagn[eé])\b/i, detail: "Promises a prize, lottery or gift." },
  { id: "payment", weight: 20, re: /\b(payment|pay\s+now|transfer|bank\s+transfer|pix|boleto|western\s+union|moneygram|wire\s+transfer|pagamento|transfer[eê]ncia|pagar\s+agora|dep[oó]sito)\b/i, detail: "Asks for a payment or transfer." },
  { id: "crypto", weight: 15, re: /\b(bitcoin|btc|ethereum|eth|usdt|tether|crypto|wallet|binance|coinbase|cripto|carteira)\b/i, detail: "Talks about crypto or a wallet." },
  { id: "job-offer", weight: 15, re: /\b(job\s+offer|work\s+from\s+home|easy\s+money|daily\s+payment|part[-\s]?time\s+job|vaga|emprego|trabalhe\s+em\s+casa|renda\s+extra|ganhe\s+dinheiro)\b/i, detail: "Offers a job with easy money." },
  { id: "investment", weight: 20, re: /\b(investment|guaranteed\s+return|double\s+your|profit|trading\s+signal|investimento|retorno\s+garantido|rendimento|lucro\s+garantido)\b/i, detail: "Promises an investment or guaranteed return." },
  { id: "romance", weight: 15, re: /\b(love\s+you|my\s+dear|soulmate|romance|dating|amor|meu\s+bem|paix[aã]o|namoro)\b/i, detail: "Uses a romance or trust script." },
  { id: "remote-access", weight: 30, re: /\b(anydesk|teamviewer|remote\s+desktop|remote\s+access|rustdesk|acesso\s+remoto)\b/i, detail: "Asks for remote access to the device." },
  { id: "delivery", weight: 15, re: /\b(parcel|package|delivery|customs\s+fee|shipping\s+fee|encomenda|entrega|taxa\s+da\s+alf[aâ]ndega|correios)\b/i, detail: "Uses a delivery or customs fee story." },
  { id: "authority", weight: 20, re: /\b(police|federal|court|arrest|legal\s+action|tax\s+office|receita\s+federal|pol[ií]cia|tribunal|pris[aã]o|processo\s+legal)\b/i, detail: "Pretends to be an authority." },
  { id: "click-link", weight: 10, re: /\b(click|tap|open\s+the\s+link|clique|abra\s+o\s+link|acesse)\b/i, detail: "Pushes the reader to open a link." },
  { id: "call-now", weight: 10, re: /\b(call\s+(us|now|this\s+number)|ligue|telefone|llame|appelez)\b/i, detail: "Pushes the reader to call a number." },
  { id: "whatsapp-move", weight: 15, re: /\b(continue\s+on\s+whatsapp|message\s+me\s+on\s+whatsapp|telegram|chama\s+no\s+whatsapp|me\s+chama|contin[uú]e\s+no\s+whatsapp)\b/i, detail: "Moves the conversation to another app." },
];

function clip(text: string, max = 240): string {
  return text.length > max ? text.slice(0, max - 1) + "\u2026" : text;
}

function timeoutSignal(ms: number): AbortSignal {
  const ctl = new AbortController();
  setTimeout(() => ctl.abort(), ms).unref?.();
  return ctl.signal;
}

async function fetchJson(url: string, timeoutMs: number, headers: Record<string, string> = {}): Promise<any> {
  const res = await fetch(url, { headers: { Accept: "application/json", ...headers }, signal: timeoutSignal(timeoutMs) });
  const text = await res.text();
  if (!res.ok) throw new Error("HTTP " + res.status + " " + clip(text.replace(/\s+/g, " "), 120));
  try {
    return JSON.parse(text);
  } catch {
    throw new Error("Response is not JSON");
  }
}

export function normalizeHost(host: string): string {
  return String(host || "").toLowerCase().trim().replace(/^www\./, "");
}

export function registrableDomain(host: string): string {
  const parts = normalizeHost(host).split(".").filter(Boolean);
  if (parts.length <= 2) return parts.join(".");
  return parts.slice(-2).join(".");
}

function parseUrl(raw: string): { url: string; host: string } | null {
  let value = String(raw || "").trim().replace(/[),.;!?]+$/, "");
  if (!value) return null;
  if (!/^https?:\/\//i.test(value)) value = "https://" + value;
  try {
    const u = new URL(value);
    if (!/^https?:$/.test(u.protocol)) return null;
    const host = normalizeHost(u.hostname);
    if (!host || !host.includes(".")) return null;
    return { url: u.toString(), host };
  } catch {
    return null;
  }
}

export function extractIndicators(text: string): Indicator[] {
  const input = String(text || "");
  const out: Indicator[] = [];
  const seen = new Set<string>();
  const push = (indicator: Indicator) => {
    const key = indicator.type + ":" + indicator.value.toLowerCase();
    if (seen.has(key)) return;
    seen.add(key);
    out.push(indicator);
  };

  const emailRe = /[a-z0-9._%+-]+@[a-z0-9.-]+\.[a-z]{2,}/gi;
  const emails = new Set<string>();
  for (const m of input.matchAll(emailRe)) {
    const value = m[0].toLowerCase();
    emails.add(value);
    push({ type: "email", value });
  }

  const withoutEmails = input.replace(emailRe, " ");

  const urlRe = /\bhttps?:\/\/[^\s<>"'`]+/gi;
  let withoutUrls = withoutEmails;
  for (const m of withoutEmails.matchAll(urlRe)) {
    const parsed = parseUrl(m[0]);
    if (!parsed) continue;
    push({ type: "url", value: parsed.url, host: parsed.host });
    withoutUrls = withoutUrls.replace(m[0], " ");
  }

  const bareRe = /\b(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,24}(?:\/[^\s<>"'`]*)?/gi;
  for (const m of withoutUrls.matchAll(bareRe)) {
    const raw = m[0];
    if (emails.has(raw.toLowerCase())) continue;
    // Skip common file names and version strings.
    if (/\.(js|css|json|png|jpg|jpeg|gif|svg|txt|pdf|mp4|mp3|zip|exe|apk)$/i.test(raw) && !raw.includes("/")) continue;
    const parsed = parseUrl(raw);
    if (parsed) push({ type: "url", value: parsed.url, host: parsed.host });
  }

  const phoneRe = /(?:\+?\d[\d\s().-]{6,}\d)/g;
  for (const m of input.matchAll(phoneRe)) {
    const raw = m[0].trim();
    const digits = raw.replace(/\D/g, "");
    if (digits.length < 8 || digits.length > 15) continue;
    const value = raw.startsWith("+") ? "+" + digits : digits;
    push({ type: "phone", value });
  }

  const walletRe = /\b(0x[a-f0-9]{40}|bc1[a-z0-9]{25,62}|[13][a-km-zA-HJ-NP-Z1-9]{25,34})\b/g;
  for (const m of input.matchAll(walletRe)) {
    push({ type: "wallet", value: m[0] });
  }

  return out;
}

export function urlHeuristics(url: string, host: string): ScoreReason[] {
  const reasons: ScoreReason[] = [];
  const h = normalizeHost(host);
  const labels = h.split(".").filter(Boolean);
  if (/^\d{1,3}(\.\d{1,3}){3}$/.test(h)) {
    reasons.push({ id: "url-ip-host", weight: 15, detail: "The link uses a raw IP address, not a domain name." });
  }
  if (h.includes("xn--")) {
    reasons.push({ id: "url-punycode", weight: 15, detail: "The domain uses punycode, which can hide a look-alike name." });
  }
  if (SHORTENERS.has(h)) {
    reasons.push({ id: "url-shortener", weight: 10, detail: "The link uses a shortener, so the real destination is hidden." });
  }
  const tld = labels[labels.length - 1] || "";
  if (RISKY_TLDS.has(tld)) {
    reasons.push({ id: "url-risky-tld", weight: 10, detail: "The domain uses a TLD that is common in scam campaigns." });
  }
  if (url.includes("@")) {
    reasons.push({ id: "url-at-trick", weight: 15, detail: "The link has an @ sign, which can hide the real host." });
  }
  if (labels.length >= 5) {
    reasons.push({ id: "url-many-subdomains", weight: 8, detail: "The link has many subdomains, a common trick to look official." });
  }
  if (url.length > 120) {
    reasons.push({ id: "url-long", weight: 5, detail: "The link is very long, which can hide its real purpose." });
  }
  const root = registrableDomain(h);
  for (const [brand, official] of Object.entries(BRANDS)) {
    if (!h.includes(brand)) continue;
    if (root === official || h === official || h.endsWith("." + official)) continue;
    reasons.push({ id: "url-brand-impersonation", weight: 20, detail: `The domain mentions "${brand}" but is not ${official}.` });
    break;
  }
  return reasons;
}

export function scoreMessage(text: string, indicators?: Indicator[]): MessageScore {
  const input = String(text || "");
  const list = indicators ?? extractIndicators(input);
  const reasons: ScoreReason[] = [];
  let score = 0;

  for (const rule of TEXT_RULES) {
    if (!rule.re.test(input)) continue;
    reasons.push({ id: rule.id, weight: rule.weight, detail: rule.detail });
    score += rule.weight;
  }

  const urls = list.filter((i) => i.type === "url");
  for (const url of urls.slice(0, MAX_URLS)) {
    for (const reason of urlHeuristics(url.value, url.host || "")) {
      reasons.push({ ...reason, detail: reason.detail + " Link: " + url.value });
      score += reason.weight;
    }
  }

  if (urls.length > 0) {
    reasons.push({ id: "contains-link", weight: 5, detail: `The message contains ${urls.length} link(s).` });
    score += 5;
  }
  if (list.some((i) => i.type === "wallet")) {
    reasons.push({ id: "contains-wallet", weight: 10, detail: "The message contains a crypto wallet address." });
    score += 10;
  }

  const unique = new Map<string, ScoreReason>();
  for (const r of reasons) {
    const key = r.id + "|" + r.detail;
    if (!unique.has(key)) unique.set(key, r);
  }
  const finalReasons = [...unique.values()];
  const total = Math.min(100, score);
  return { score: total, verdict: verdictFor(total), reasons: finalReasons };
}

export function verdictFor(score: number): "low" | "suspicious" | "high" {
  if (score >= 70) return "high";
  if (score >= 40) return "suspicious";
  return "low";
}

function findRegistrar(entities: any[] | undefined): string | undefined {
  if (!Array.isArray(entities)) return undefined;
  for (const entity of entities) {
    const roles = Array.isArray(entity?.roles) ? entity.roles : [];
    if (!roles.includes("registrar")) continue;
    const vcard = entity?.vcardArray?.[1];
    if (!Array.isArray(vcard)) continue;
    for (const row of vcard) {
      if (Array.isArray(row) && row[0] === "fn" && row[3]) return String(row[3]);
    }
  }
  return undefined;
}

export async function traceDomain(host: string): Promise<DomainRegistration> {
  try {
    const data = await fetchJson("https://rdap.org/domain/" + encodeURIComponent(host), 7000, {
      Accept: "application/rdap+json",
    });
    const events = Array.isArray(data?.events) ? data.events : [];
    const reg = events.find((e: any) => String(e?.eventAction || "").toLowerCase() === "registration");
    const createdAt = reg?.eventDate ? String(reg.eventDate) : undefined;
    let ageDays: number | undefined;
    if (createdAt) {
      const t = Date.parse(createdAt);
      if (Number.isFinite(t)) ageDays = Math.max(0, Math.floor((Date.now() - t) / 86400000));
    }
    return {
      status: "ok",
      registrar: findRegistrar(data?.entities),
      createdAt,
      ageDays,
    };
  } catch (err) {
    const msg = err instanceof Error ? err.message : String(err);
    if (/404|not found/i.test(msg)) return { status: "not_found", note: "No public RDAP record for this domain." };
    return { status: "error", note: clip(msg, 160) };
  }
}

export async function traceDns(host: string): Promise<DnsTrace> {
  try {
    const v4 = await dns.resolve4(host).catch(() => [] as string[]);
    const v6 = v4.length ? [] : await dns.resolve6(host).catch(() => [] as string[]);
    const addresses = [...v4, ...v6];
    if (!addresses.length) return { status: "empty", addresses: [], note: "The domain did not resolve to an address." };
    return { status: "ok", addresses };
  } catch (err) {
    return { status: "error", addresses: [], note: clip(err instanceof Error ? err.message : String(err), 160) };
  }
}

export async function traceGeo(addresses: string[]): Promise<GeoTrace[]> {
  const out: GeoTrace[] = [];
  for (const ip of addresses.slice(0, 2)) {
    try {
      const data = await fetchJson("https://get.geojs.io/v1/ip/geo/" + encodeURIComponent(ip) + ".json", 5000);
      out.push({
        ip,
        country: data?.country ? String(data.country) : undefined,
        city: data?.city ? String(data.city) : undefined,
        org: data?.organization_name ? String(data.organization_name) : undefined,
        asn: data?.asn ? String(data.asn) : undefined,
      });
    } catch (err) {
      out.push({ ip, note: clip(err instanceof Error ? err.message : String(err), 120) });
    }
  }
  return out;
}

let openPhishCache: { at: number; urls: Set<string>; hosts: Set<string>; note?: string } | null = null;

async function openPhishSet(): Promise<{ urls: Set<string>; hosts: Set<string>; note?: string }> {
  if (openPhishCache && Date.now() - openPhishCache.at < 10 * 60 * 1000) return openPhishCache;
  try {
    const res = await fetch(process.env.OPENPHISH_FEED_URL || "https://openphish.com/feed.txt", {
      signal: timeoutSignal(8000),
      headers: { "User-Agent": "sentinel-atlas/1.0 (scam defense; contact: project owner)" },
    });
    const text = await res.text();
    if (!res.ok) throw new Error("HTTP " + res.status);
    const urls = new Set<string>();
    const hosts = new Set<string>();
    for (const line of text.split(/\r?\n/)) {
      const value = line.trim();
      if (!value) continue;
      urls.add(value.toLowerCase());
      const parsed = parseUrl(value);
      if (parsed) hosts.add(registrableDomain(parsed.host));
    }
    openPhishCache = { at: Date.now(), urls, hosts };
    return openPhishCache;
  } catch (err) {
    const note = clip(err instanceof Error ? err.message : String(err), 160);
    openPhishCache = { at: Date.now(), urls: new Set(), hosts: new Set(), note };
    return openPhishCache;
  }
}

async function checkOpenPhish(url: string, host: string): Promise<ReputationTrace> {
  const feed = await openPhishSet();
  if (feed.note) return { status: "error", source: "OpenPhish", note: feed.note };
  const full = url.toLowerCase();
  const root = registrableDomain(host);
  if (feed.urls.has(full) || feed.hosts.has(root)) {
    return { status: "match", source: "OpenPhish", note: "The link or its domain appears in the public OpenPhish feed." };
  }
  return { status: "no_match", source: "OpenPhish", note: "No match in the public OpenPhish feed at the last refresh." };
}

async function checkUrlhaus(url: string): Promise<ReputationTrace> {
  const key = (process.env.ABUSECH_AUTH_KEY || "").trim();
  if (!key) {
    return {
      status: "not_checked",
      source: "URLhaus (abuse.ch)",
      note: "URLhaus now needs a free abuse.ch key. Set ABUSECH_AUTH_KEY to enable this check.",
    };
  }
  try {
    const res = await fetch("https://urlhaus-api.abuse.ch/v1/url/", {
      method: "POST",
      headers: { "Auth-Key": key, "Content-Type": "application/x-www-form-urlencoded" },
      body: new URLSearchParams({ url }).toString(),
      signal: timeoutSignal(7000),
    });
    const text = await res.text();
    if (!res.ok) throw new Error("HTTP " + res.status);
    const data = JSON.parse(text);
    if (data?.query_status === "ok") {
      return { status: "match", source: "URLhaus (abuse.ch)", note: "The link is in the URLhaus database." };
    }
    return { status: "no_match", source: "URLhaus (abuse.ch)", note: "No match in URLhaus." };
  } catch (err) {
    return { status: "error", source: "URLhaus (abuse.ch)", note: clip(err instanceof Error ? err.message : String(err), 160) };
  }
}

export async function traceUrl(url: string): Promise<UrlTrace> {
  const parsed = parseUrl(url);
  if (!parsed) {
    return {
      url,
      host: "",
      registration: { status: "error", note: "The value is not a valid http or https link." },
      dns: { status: "error", addresses: [], note: "No host to resolve." },
      geo: [],
      openPhish: { status: "not_checked", source: "OpenPhish", note: "No host to check." },
      urlhaus: { status: "not_checked", source: "URLhaus (abuse.ch)", note: "No host to check." },
      reasons: [],
    };
  }
  const [registration, dnsResult, openPhish, urlhaus] = await Promise.all([
    traceDomain(parsed.host),
    traceDns(parsed.host),
    checkOpenPhish(parsed.url, parsed.host),
    checkUrlhaus(parsed.url),
  ]);
  const geo = dnsResult.addresses.length ? await traceGeo(dnsResult.addresses) : [];
  const reasons: ScoreReason[] = [];
  if (openPhish.status === "match") {
    reasons.push({ id: "openphish-match", weight: 40, detail: "The link is in the public OpenPhish feed." });
  }
  if (urlhaus.status === "match") {
    reasons.push({ id: "urlhaus-match", weight: 40, detail: "The link is in the URLhaus database." });
  }
  if (typeof registration.ageDays === "number" && registration.ageDays < 30) {
    reasons.push({ id: "new-domain", weight: 20, detail: `The domain was registered ${registration.ageDays} day(s) ago.` });
  }
  return { url: parsed.url, host: parsed.host, registration, dns: dnsResult, geo, openPhish, urlhaus, reasons };
}

export function whatsappGuardHelp(): { ok: true; endpoint: string; consent: string; sources: string[]; limits: string[] } {
  return {
    ok: true,
    endpoint: "POST /api/whatsapp/analyze",
    consent: "The request must set consent=true. The service analyzes the text the user pastes; it does not read WhatsApp or contact any sender.",
    sources: [
      "Local rule engine for scam wording and link tricks",
      "RDAP domain registration (rdap.org)",
      "DNS resolution (node:dns)",
      "IP geolocation and ASN (get.geojs.io, keyless)",
      "OpenPhish public feed (keyless)",
      "URLhaus (optional; needs a free ABUSECH_AUTH_KEY)",
    ],
    limits: [
      "It cannot identify the person behind a phone number or a link.",
      "It cannot recover money or undo a transfer.",
      "It cannot read private WhatsApp messages. There is no official personal WhatsApp API for that.",
      "A low score is not a guarantee. Treat every unexpected payment or code request as unsafe.",
    ],
  };
}

export function whatsappGuardChallenge(): { ok: boolean; checks: Array<{ id: string; state: string; detail: string }> } {
  const scam = extractIndicators("URGENT: your bank account is blocked. Send the OTP now at http://192.0.2.10/login or call +1 555 0100");
  const scamScore = scoreMessage("URGENT: your bank account is blocked. Send the OTP now at http://192.0.2.10/login or call +1 555 0100", scam);
  const benign = scoreMessage("See you at 18:00 for dinner. Bring the book.", extractIndicators("See you at 18:00 for dinner. Bring the book."));
  const link = urlHeuristics("http://paypa1-login.xyz/verify", "paypa1-login.xyz");
  const checks = [
    { id: "extract-url", state: scam.some((i) => i.type === "url") ? "pass" : "fail", detail: "A link in a message is extracted." },
    { id: "extract-phone", state: scam.some((i) => i.type === "phone") ? "pass" : "fail", detail: "A phone number in a message is extracted." },
    { id: "score-scam", state: scamScore.score >= 70 ? "pass" : "fail", detail: `The OTP scam scores ${scamScore.score} (${scamScore.verdict}).` },
    { id: "score-benign", state: benign.score < 40 ? "pass" : "fail", detail: `A benign message scores ${benign.score} (${benign.verdict}).` },
    { id: "url-heuristics", state: link.some((r) => r.id === "url-risky-tld") ? "pass" : "fail", detail: "Risky TLD and brand tricks are detected." },
  ];
  return { ok: checks.every((c) => c.state === "pass"), checks };
}

export function analyzeTextOnly(text: string): { indicators: Indicator[]; score: MessageScore } {
  const indicators = extractIndicators(text);
  return { indicators, score: scoreMessage(text, indicators) };
}

export async function analyzeWhatsAppMessage(input: { text: string; consent: boolean; locale?: string }): Promise<WhatsAppAnalysis> {
  const text = String(input.text || "").trim();
  if (!text) throw new Error("Message text is required.");
  if (text.length > MAX_TEXT) throw new Error(`Message text is too long (max ${MAX_TEXT} characters).`);
  if (!input.consent) throw new Error("Consent is required before a message is analyzed.");

  const indicators = extractIndicators(text);
  const base = scoreMessage(text, indicators);
  const urlIndicators = indicators.filter((i) => i.type === "url").slice(0, MAX_URLS);
  const traces = await Promise.all(urlIndicators.map((i) => traceUrl(i.value)));

  const reasons = [...base.reasons];
  let score = base.score;
  for (const trace of traces) {
    for (const reason of trace.reasons) {
      reasons.push({ ...reason, detail: reason.detail + " Link: " + trace.url });
      score += reason.weight;
    }
  }
  const total = Math.min(100, score);
  const verdict = verdictFor(total);
  const actions = buildActions(verdict, indicators, traces);

  return {
    ok: true,
    score: total,
    verdict,
    reasons,
    indicators,
    traces,
    actions,
    attribution:
      "This report describes public infrastructure only: domain registration, DNS and hosting. It does not identify a person. Only a lawful investigation can attribute a crime to a person.",
    disclaimer:
      "This is a risk signal, not a legal finding. Do not send money, codes or documents. Report the message in WhatsApp, and contact your bank or the local police cyber unit through an official channel.",
    limits: [
      "No personal identity and no location of a person.",
      "No recovery of money or messages.",
      "No automatic reading of WhatsApp. The user pastes the text.",
      "Public feeds can lag. A low score is not a guarantee of safety.",
    ],
  };
}

function buildActions(verdict: "low" | "suspicious" | "high", indicators: Indicator[], traces: UrlTrace[]): string[] {
  const actions: string[] = [];
  if (verdict === "high") {
    actions.push("Stop the conversation. Do not send money, codes, documents or wallet secrets.");
    actions.push("Report and block the sender in WhatsApp.");
  } else if (verdict === "suspicious") {
    actions.push("Do not act on the message until you verify the sender through an official channel.");
  } else {
    actions.push("No strong scam signal was found. Stay careful with unexpected links, payments or code requests.");
  }
  if (indicators.some((i) => i.type === "url")) {
    actions.push("Open the official app or website yourself. Do not use the link in the message.");
  }
  if (indicators.some((i) => i.type === "phone")) {
    actions.push("Call the organization on the number on its official website, not the number in the message.");
  }
  if (traces.some((t) => t.openPhish.status === "match" || t.urlhaus.status === "match")) {
    actions.push("The link matched a public malicious-link feed. Do not open it on any device.");
  }
  actions.push("Keep the message as evidence. Take a screenshot before you block the sender.");
  return actions;
}
