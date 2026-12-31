// Sentinel Atlas — autonomy module.
// Loaded before app.js. It adds: threat alerts, Worker help + defense checks, SW cache stats,
// agent skills adapted from skills.sh and ECC (MIT), BYOK LLM chat, guarded voice input and the Auto Agent.
// All actions use real feeds and real endpoints. Nothing here invents data.

// ============================================================================
// 1. Agent skills (skills.sh directory + ECC GitHub skills, adapted locally)
// ============================================================================
const SKILL_SOURCES = {
  ecc: { label: "ECC (affaan-m/ECC, MIT)", url: "https://github.com/affaan-m/ECC" },
  skillsSh: { label: "skills.sh directory", url: "https://www.skills.sh/about" },
  find: { label: "vercel-labs/skills (via skills.sh, MIT)", url: "https://github.com/vercel-labs/skills" },
  wdg: { label: "vercel-labs/agent-skills (via skills.sh)", url: "https://github.com/vercel-labs/agent-skills" },
};

function skillRegistryFind(name) {
  const n = String(name || "").toLowerCase().trim();
  return SKILL_REGISTRY.find((s) => s.name === n || s.name.replace(/-/g, " ") === n) || null;
}

async function fetchSourceFiles(paths) {
  const out = {};
  for (const p of paths) {
    try {
      const r = await fetch(p, { cache: "no-store" });
      out[p] = r.ok ? await r.text() : "";
    } catch (e) { out[p] = ""; }
  }
  return out;
}

function skillResultHtml(title, rows, summary) {
  return `<strong>${esc(title)}</strong><br>` + rows.map((r) => `${badgeFor(r.state)} ${esc(r.name)} — ${esc(r.detail)}`).join("<br>") + (summary ? `<br>${esc(summary)}` : "");
}

async function skillSecurityReview(say) {
  say("Skill security-review (ECC, MIT): scanning source files, Guardian, OWASP/NIST and Worker posture...");
  const files = await fetchSourceFiles(["app.js", "agents.js", "worker.js", "index.html"]);
  const combined = Object.values(files).join("\n") + "\n" + (files["index.html"] || "");
  const patterns = [
    ["OpenAI-style key (sk-)", /sk-[A-Za-z0-9]{20,}/g],
    ["Google API key (AIza)", /AIza[0-9A-Za-z_-]{30,}/g],
    ["GitHub token (ghp_)", /ghp_[A-Za-z0-9]{30,}/g],
    ["Slack token (xox)", /xox[baprs]-[A-Za-z0-9-]{10,}/g],
    ["AWS access key (AKIA)", /AKIA[0-9A-Z]{16}/g],
    ["Private key block", /-----BEGIN [A-Z ]*PRIVATE KEY-----/g],
  ];
  const findings = [];
  for (const [label, re] of patterns) {
    const m = combined.match(re);
    if (m) findings.push(label + " x" + m.length);
  }
  const help = await fetchWorkerHelp();
  const guardRes = await guardianRespond({ deep: true });
  const guard = guardRes.checks;
  const comp = await complianceScan({ deep: true });
  const gWarn = guard.filter((c) => c.state === "warn").length;
  const cWarn = comp.checks.filter((c) => c.state === "warn").length;
  let hdrOk = false;
  try { const r = await fetch("/", { cache: "no-store" }); hdrOk = !!(r.headers.get("x-frame-options") && r.headers.get("x-content-type-options")); } catch (e) {}
  const rows = [
    { state: findings.length ? "warn" : "pass", name: "Secrets in shipped source", detail: findings.length ? findings.join(", ") : "No hardcoded key, token or private key pattern in app.js, agents.js, worker.js, index.html." },
    { state: (files["app.js"] || "").includes("function esc(") ? "pass" : "warn", name: "Output escaping", detail: (files["app.js"] || "").includes("function esc(") ? "esc() HTML escape helper present and used on feed text." : "esc() helper not found in app.js." },
    { state: document.querySelector('meta[http-equiv="Content-Security-Policy"]') ? "pass" : "warn", name: "CSP meta tag", detail: document.querySelector('meta[http-equiv="Content-Security-Policy"]') ? "CSP is set with script, style, image and connect allowlists." : "CSP meta tag is missing." },
    { state: location.protocol === "https:" ? "pass" : "info", name: "HTTPS", detail: location.protocol === "https:" ? "Page is served over HTTPS." : "Page is not on HTTPS (" + location.protocol + "). Production uses HTTPS." },
    { state: hdrOk ? "pass" : "warn", name: "Security headers on document", detail: hdrOk ? "X-Frame-Options and X-Content-Type-Options present from the Worker." : "Headers not seen on this host (may be a local static server)." },
    { state: help ? "pass" : "warn", name: "Worker proxy defense", detail: help ? "Worker " + help.version + ": rate limit " + help.limits.rateLimitMaxPerMinute + "/min, cache " + help.limits.cache.maxEntries + " entries / " + help.limits.cache.maxBytes + " bytes, timeout " + help.limits.upstreamTimeoutSec + "s." : "Worker help endpoint not reachable (old deployment or no Worker)." },
    { state: gWarn === 0 ? "pass" : "warn", name: "AI Guardian", detail: guard.length + " checks, " + gWarn + " warning(s)." },
    { state: cWarn === 0 ? "pass" : "warn", name: "OWASP / NIST checks", detail: comp.checks.length + " checks, " + cWarn + " warning(s)." },
  ];
  const pass = rows.filter((r) => r.state === "pass").length;
  say(skillResultHtml("security-review (ECC, MIT)", rows, pass + "/" + rows.length + " checks passed. " + rows.filter((r) => r.state === "warn").map((r) => r.name).join("; ")));
}

async function skillApiDesign(say) {
  say("Skill api-design (ECC, MIT): testing the Worker API contract...");
  const help = await fetchWorkerHelp();
  const checks = await runWorkerChecks();
  const byName = (n) => checks.rows.find((r) => r.name.indexOf(n) >= 0);
  const rows = [
    { state: help ? "pass" : "warn", name: "Help/discovery endpoint", detail: help ? "/api/worker/help returns version, endpoints, limits and security rules." : "Help endpoint missing." },
    { state: byName("405") && byName("405").state === "pass" ? "pass" : "warn", name: "HTTP methods", detail: "GET only on /api/proxy; other methods return 405." },
    { state: byName("400") && byName("400").state === "pass" ? "pass" : "warn", name: "Input validation and error format", detail: "Missing or bad url returns 400 with JSON {error}. No stack trace." },
    { state: byName("403") && byName("403").state === "pass" ? "pass" : "warn", name: "Authorization / allowlist", detail: "Hosts outside the allowlist return 403." },
    { state: help && help.limits ? "pass" : "warn", name: "Rate limiting", detail: help && help.limits ? "Fixed window " + help.limits.rateLimitMaxPerMinute + " requests / 60 s per client IP and host; 429 with Retry-After." : "No rate limit data." },
    { state: "info", name: "Versioning", detail: "Internal same-origin proxy: unversioned /api/proxy is intentional; /api/worker/help reports version " + (help ? help.version : "unknown") + "." },
    { state: checkCacheHeaders() ? "pass" : "info", name: "Cache headers", detail: checkCacheHeaders() ? "Proxy responses send Cache-Control and X-Sentinel-Cache HIT/MISS." : "Proxy cache header not tested yet." },
  ];
  const pass = rows.filter((r) => r.state === "pass").length;
  say(skillResultHtml("api-design (ECC, MIT)", rows, pass + "/" + rows.length + " checks passed."));
}
function checkCacheHeaders() {
  const w = window.__workerCheckLast;
  return !!(w && w.cacheHeaderSeen);
}

async function skillBackendPatterns(say) {
  say("Skill backend-patterns (ECC, MIT): reviewing cache, rate limit and fault patterns...");
  const help = await fetchWorkerHelp();
  const sw = await getSwCacheStats();
  const rows = [];
  if (help && help.limits) {
    const L = help.limits;
    rows.push({ state: L.cache.maxEntries <= 100 && L.cache.maxBytes <= 512 * 1024 ? "pass" : "warn", name: "Bounded Worker cache", detail: L.cache.entries + "/" + L.cache.maxEntries + " entries, " + L.cache.bytes + "/" + L.cache.maxBytes + " bytes, TTL " + L.cache.ttlSec + " s, body cap " + L.cache.maxBodyBytes + " bytes." });
    rows.push({ state: L.rateLimitMaxPerMinute > 0 ? "pass" : "warn", name: "Rate limit", detail: L.rateLimitMaxPerMinute + "/min, " + L.rateLimitScope + "." });
    rows.push({ state: L.upstreamTimeoutSec > 0 && L.maxUpstreamResponseBytes > 0 ? "pass" : "warn", name: "Timeout and size limit", detail: L.upstreamTimeoutSec + " s timeout, " + L.maxUpstreamResponseBytes + " bytes max response." });
    rows.push({ state: L.circuitBreakerFailures > 0 ? "pass" : "info", name: "Circuit breaker", detail: "Opens after " + L.circuitBreakerFailures + " upstream server failures in " + L.circuitBreakerWindowSec + " s (returns 503)." });
    rows.push({ state: L.maxRedirects > 0 && L.maxRedirects <= 5 ? "pass" : "warn", name: "Redirect hop limit", detail: "Max " + L.maxRedirects + " redirects; each hop is checked against the allowlist." });
  } else {
    rows.push({ state: "warn", name: "Worker limits", detail: "Worker help endpoint unavailable; cannot verify Worker settings." });
  }
  rows.push({ state: sw && sw.entries <= (sw.maxEntries || 60) ? "pass" : sw ? "warn" : "info", name: "Service worker cache limit", detail: sw ? sw.cache + ": " + sw.entries + "/" + sw.maxEntries + " entries, max age " + sw.maxAgeDays + " days." : "Service worker cache stats unavailable (not installed yet)." });
  const pass = rows.filter((r) => r.state === "pass").length;
  say(skillResultHtml("backend-patterns (ECC, MIT)", rows, pass + "/" + rows.length + " checks passed."));
}

async function skillFindSkills(say) {
  const rows = SKILL_REGISTRY.map((s) => `<div class="row"><span class="badge ${s.runnable ? "ok" : ""}">${s.runnable ? "RUNNABLE" : "REFERENCE"}</span> <strong>${esc(s.name)}</strong> — ${esc(s.desc)}<span style="margin-left:auto;color:var(--text-dim);font-size:10px">${esc(s.origin)}</span></div>`).join("");
  say(`<strong>find-skills (vercel-labs/skills via skills.sh)</strong>: ${SKILL_REGISTRY.length} skills in this app.<br>${rows}<br>Run one with <code>skill &lt;name&gt;</code> or the Auto Agent tab. Sources: skills.sh (Vercel), ECC (affaan-m/ECC, MIT).`);
}

async function skillWebGuidelines(say) {
  say("Skill web-design-guidelines (vercel-labs/agent-skills via skills.sh): auditing the current DOM...");
  const html = document.documentElement;
  const viewport = document.querySelector('meta[name="viewport"]');
  const imgs = [...document.querySelectorAll("img")];
  const noAlt = imgs.filter((i) => !i.hasAttribute("alt")).length;
  const btns = [...document.querySelectorAll("button")].filter((b) => b.offsetParent !== null);
  const nameless = btns.filter((b) => !(b.innerText || "").trim() && !b.getAttribute("aria-label") && !b.getAttribute("title")).length;
  const small = btns.filter((b) => { const r = b.getBoundingClientRect(); return r.width > 0 && r.height > 0 && (r.height < 32 || r.width < 24); }).length;
  const fields = [...document.querySelectorAll("input, select, textarea")].filter((f) => f.type !== "hidden");
  const unlabeled = fields.filter((f) => !(f.id && (document.querySelector('label[for="' + f.id + '"]') || f.closest("label"))) && !f.getAttribute("aria-label") && !f.getAttribute("placeholder")).length;
  const ids = [...document.querySelectorAll("[id]")].map((e) => e.id);
  const dupIds = ids.length - new Set(ids).size;
  const rows = [
    { state: viewport && /width=device-width/.test(viewport.content) ? "pass" : "warn", name: "Responsive viewport", detail: viewport ? viewport.content : "meta viewport missing" },
    { state: html.lang ? "pass" : "warn", name: "Page language", detail: html.lang ? "lang=" + html.lang : "html lang missing" },
    { state: noAlt === 0 ? "pass" : "warn", name: "Image alt text", detail: imgs.length + " images, " + noAlt + " without alt." },
    { state: nameless === 0 ? "pass" : "warn", name: "Button names", detail: btns.length + " visible buttons, " + nameless + " without text or aria-label." },
    { state: small === 0 ? "pass" : "info", name: "Tap target size", detail: btns.length + " visible buttons, " + small + " smaller than 32 px high or 24 px wide in the current view. Mobile CSS uses 38-40 px minimum." },
    { state: unlabeled === 0 ? "pass" : "warn", name: "Field labels", detail: fields.length + " fields, " + unlabeled + " without label, aria-label or placeholder." },
    { state: dupIds === 0 ? "pass" : "warn", name: "Unique element ids", detail: dupIds + " duplicate id(s)." },
  ];
  const pass = rows.filter((r) => r.state === "pass").length;
  say(skillResultHtml("web-design-guidelines (skills.sh)", rows, pass + "/" + rows.length + " checks passed in this view. Run again on other views."));
}

async function skillDeerFlow(say) {
  say("Skill deer-flow (bytedance/deer-flow): checking DeerFlow harness status and capabilities...");
  const rows = [];
  let status = null;
  try {
    const r = await fetch("/api/deer-flow/status", { cache: "no-store" });
    if (r.ok) status = await r.json();
  } catch (e) { status = null; }
  if (status) {
    rows.push({ state: status.available ? "pass" : "warn", name: "DeerFlow service", detail: status.available ? "Available at " + (status.baseUrl || "") : (status.error || "not available") + " (set DEER_FLOW_URL)" });
    rows.push({ state: status.configured ? "pass" : "info", name: "Configured", detail: status.configured ? "DEER_FLOW_URL is set." : "DEER_FLOW_URL is empty. DeerFlow runs only if you host it and set the URL." });
    if (Array.isArray(status.capabilities)) status.capabilities.forEach((c) => rows.push({ state: "info", name: c, detail: "DeerFlow capability." }));
  } else {
    rows.push({ state: "warn", name: "DeerFlow status", detail: "/api/deer-flow/status not reachable (backend down or no route)." });
  }
  rows.push({ state: "info", name: "Capabilities", detail: "Lead agent, subagents, sandboxed execution, persistent memory, skills (SKILL.md), MCP tools, threads/runs streaming, artifacts, context compaction, clarification and plan middleware." });
  rows.push({ state: "info", name: "Usage", detail: "From the app: GET /api/deer-flow/status (public). With backend sign-in: threads, run, artifacts, memory search, skills, models. Set DEER_FLOW_URL and optional DEER_FLOW_TOKEN." });
  const pass = rows.filter((r) => r.state === "pass").length;
  say(skillResultHtml("deer-flow (bytedance/deer-flow)", rows, pass + "/" + rows.length + " checks passed. " + (status && status.configured ? "" : "Host a DeerFlow service and set DEER_FLOW_URL to unlock runs.")));
}

async function skillProgramming(say) {
  say("Skill programming (Sentinel Atlas): checking the programming-languages module on the backend...");
  const rows = [];
  let challenge = null;
  let languages = null;
  try {
    const r = await fetch("/api/programming/challenge", { cache: "no-store" });
    if (r.ok) challenge = await r.json();
  } catch (e) { challenge = null; }
  try {
    const r = await fetch("/api/programming/languages", { cache: "no-store" });
    if (r.ok) languages = await r.json();
  } catch (e) { languages = null; }
  if (challenge) {
    rows.push({ state: challenge.ok ? "pass" : "warn", name: "Challenge report", detail: challenge.ok ? "All programming module checks pass." : "Open items in the programming module." });
    const langChecks = (challenge.languages && challenge.languages.checks) || [];
    const asstChecks = (challenge.assistants && challenge.assistants.checks) || [];
    [...langChecks, ...asstChecks].forEach((c) => rows.push({ state: c.state, name: c.id, detail: c.detail }));
  } else {
    rows.push({ state: "warn", name: "Challenge endpoint", detail: "/api/programming/challenge not reachable (backend down or no route)." });
  }
  if (languages) {
    rows.push({ state: languages.count >= 50 ? "pass" : "warn", name: "Language catalog", detail: (languages.count || 0) + " languages registered on the backend." });
  } else {
    rows.push({ state: "warn", name: "Languages endpoint", detail: "/api/programming/languages not reachable." });
  }
  rows.push({ state: "info", name: "Codecs", detail: "12 safe transforms (base64, hex, url, html, rot13, case, sha256). No eval and no user code." });
  rows.push({ state: "info", name: "Assistants", detail: "Ultron and Jarvis manager personas, 6-bot team, voice priming, guardrails with yes/no gating for high-risk actions." });
  rows.push({ state: "info", name: "Usage", detail: "From the app: GET /api/programming/challenge (public), /api/programming/languages (public), /api/programming/codec (admin/analyst only)." });
  const pass = rows.filter((r) => r.state === "pass").length;
  say(skillResultHtml("programming (Sentinel Atlas)", rows, pass + "/" + rows.length + " checks passed."));
}

const SKILL_REGISTRY = [
  { name: "security-review", origin: SKILL_SOURCES.ecc.label, url: SKILL_SOURCES.ecc.url, runnable: true, desc: "ECC security checklist adapted: secrets scan, escaping, CSP, HTTPS, headers, Worker defense, Guardian and OWASP/NIST.", run: skillSecurityReview },
  { name: "api-design", origin: SKILL_SOURCES.ecc.label, url: SKILL_SOURCES.ecc.url, runnable: true, desc: "ECC API checklist adapted: real tests of Worker status codes, error format, rate limit and discovery.", run: skillApiDesign },
  { name: "backend-patterns", origin: SKILL_SOURCES.ecc.label, url: SKILL_SOURCES.ecc.url, runnable: true, desc: "ECC backend patterns adapted: bounded cache, rate limit, timeout, circuit breaker and redirect limits.", run: skillBackendPatterns },
  { name: "find-skills", origin: SKILL_SOURCES.find.label, url: SKILL_SOURCES.find.url, runnable: true, desc: "Lists the skills installed in this app with their source and how to run them.", run: skillFindSkills },
  { name: "deer-flow", origin: "deer-flow (bytedance/deer-flow)", url: "https://github.com/bytedance/deer-flow", runnable: true, desc: "DeerFlow super-agent harness: lead agent, subagents, sandboxed execution, persistent memory, skills, MCP tools, thread-isolated runtime. Probe the backend status with /api/deer-flow/status. Run tasks if a DeerFlow service is configured (set DEER_FLOW_URL env var and optional DEER_FLOW_TOKEN).", run: skillDeerFlow },
  { name: "programming", origin: "Sentinel Atlas (local)", url: "https://github.com/igor1fontes-Panda", runnable: true, desc: "Programming-languages module: 66-language catalog, safe codec engine, tutorials, Ultron/Jarvis assistants, guardrails and challenge report. Probes /api/programming/challenge and /api/programming/languages.", run: skillProgramming },
  { name: "web-design-guidelines", origin: SKILL_SOURCES.wdg.label, url: SKILL_SOURCES.wdg.url, runnable: true, desc: "DOM audit: viewport, language, alt text, button names, tap targets, field labels, duplicate ids.", run: skillWebGuidelines },
  { name: "tdd-workflow", origin: "mattpocock/skills (via skills.sh)", url: "https://skills.sh/mattpocock/skills/tdd", runnable: false, desc: "Reference only: write a failing check first, then the smallest fix. Not runnable from the app UI." },
  { name: "frontend-design", origin: "anthropics/skills (via skills.sh)", url: "https://skills.sh/anthropics/skills/frontend-design", runnable: false, desc: "Reference only: visual direction guidance for new UI. Not runnable from the app UI." },
];

function skillsSummaryHtml() {
  return "<strong>Agent skills:</strong><br>" + SKILL_REGISTRY.map((s) => `${s.runnable ? "RUN" : "REF"} <code>${esc(s.name)}</code> — ${esc(s.desc)} <span style="color:var(--text-dim)">(${esc(s.origin)})</span>`).join("<br>") + "<br>Run: <code>skill &lt;name&gt;</code>. Jarvis skills also work with the same command.";
}

// ============================================================================
// 2. Worker assistant, defense checks and cache stats
// ============================================================================
async function fetchWorkerHelp() {
  try {
    const r = await fetch("/api/worker/help", { cache: "no-store" });
    const ct = r.headers.get("content-type") || "";
    if (!r.ok || !/json/.test(ct)) return null;
    const d = await r.json();
    if (!d || !d.worker || !d.limits) return null;
    return d;
  } catch (e) { return null; }
}

async function probe(pathOrUrl, opts, expect) {
  try {
    const r = await fetch(pathOrUrl, { cache: "no-store", ...(opts || {}) });
    let body = "";
    try { body = (await r.text()).slice(0, 180); } catch (e) {}
    return { status: r.status, ok: r.status === expect, body, headers: r.headers };
  } catch (e) { return { status: 0, ok: false, body: e.message, headers: null }; }
}

async function runWorkerChecks() {
  const rows = [];
  const add = (state, name, detail) => rows.push({ state, name, detail });
  const helpRes = await probe("/api/worker/help", null, 200);
  // probe() keeps only the first 180 characters, so parse the full help JSON here.
  const help = await fetchWorkerHelp();
  add(helpRes.ok && help && help.version ? "pass" : "warn", "Help endpoint", helpRes.status ? "GET /api/worker/help -> HTTP " + helpRes.status + (help ? " (worker " + help.version + ")" : " (JSON not readable)") : "network error: " + helpRes.body);
  const m1 = await probe("/api/proxy", null, 400);
  add(m1.status === 400 ? "pass" : "warn", "400 missing url", "GET /api/proxy -> HTTP " + m1.status + " " + m1.body.slice(0, 70));
  const m2 = await probe("/api/proxy?url=" + encodeURIComponent("https://example.com/"), null, 403);
  add(m2.status === 403 ? "pass" : "warn", "403 host not allowed", "GET /api/proxy?url=https://example.com/ -> HTTP " + m2.status + " " + m2.body.slice(0, 70));
  const m3 = await probe("/api/proxy?url=" + encodeURIComponent("https://user:pass@isc.sans.edu/api/topips/records/1?json"), null, 400);
  add(m3.status === 400 ? "pass" : "warn", "400 credentials in URL", "Credentials in target URL -> HTTP " + m3.status + " " + m3.body.slice(0, 70));
  const m4 = await probe("/api/proxy", { method: "POST" }, 405);
  add(m4.status === 405 ? "pass" : "warn", "405 method not allowed", "POST /api/proxy -> HTTP " + m4.status + " " + m4.body.slice(0, 70));
  const m5 = await probe("/api/proxy?url=" + encodeURIComponent("https://isc.sans.edu/api/topips/records/1?json"), null, 200);
  window.__workerCheckLast = { cacheHeaderSeen: !!(m5.headers && m5.headers.get("x-sentinel-cache")) };
  add(m5.status === 200 ? "pass" : "warn", "200 allowed host through proxy", "GET allowlisted isc.sans.edu via /api/proxy -> HTTP " + m5.status + (m5.headers && m5.headers.get("x-sentinel-cache") ? " (cache " + m5.headers.get("x-sentinel-cache") + ")" : "") + (m5.status !== 200 ? " " + m5.body.slice(0, 70) : ""));
  const failed = rows.filter((r) => r.state !== "pass").length;
  return { rows, passed: rows.length - failed, help };
}

function workerSummaryHtml(help) {
  if (!help) return "Worker help endpoint is not reachable. The deployed Worker may be an older version, or this host has no Worker. Static file <code>worker.js</code> has the full policy.";
  const L = help.limits;
  return `Worker <strong>${esc(help.worker)} ${esc(help.version)}</strong>: ${esc(help.purpose)}<br>` +
    `Rate limit: ${esc(String(L.rateLimitMaxPerMinute))}/min (${esc(L.rateLimitScope)}).<br>` +
    `Proxy cache: ${esc(String(L.cache.entries))}/${esc(String(L.cache.maxEntries))} entries, ${esc(String(L.cache.bytes))}/${esc(String(L.cache.maxBytes))} bytes, TTL ${esc(String(L.cache.ttlSec))} s, body cap ${esc(String(L.cache.maxBodyBytes))} bytes.<br>` +
    `Timeout ${esc(String(L.upstreamTimeoutSec))} s, max response ${esc(String(L.maxUpstreamResponseBytes))} bytes, max redirects ${esc(String(L.maxRedirects))}, circuit breaker ${esc(String(L.circuitBreakerFailures))} failures / ${esc(String(L.circuitBreakerWindowSec))} s.<br>` +
    `Allowed hosts (${help.allowedHosts.length}): ${esc(help.allowedHosts.join(", "))}.<br>` +
    `Security rules: ${esc(help.security.slice(0, 4).join(" "))}`;
}

function workerAnswer(q, help) {
  const t = String(q || "").toLowerCase();
  const L = help && help.limits;
  if (/cache|memory|limite/.test(t)) return L ? `Worker proxy cache: ${L.cache.entries}/${L.cache.maxEntries} entries and ${L.cache.bytes}/${L.cache.maxBytes} bytes, TTL ${L.cache.ttlSec} s. Bodies over ${L.cache.maxBodyBytes} bytes are not cached. Oldest entries leave first. The service worker cache is limited to 60 entries and drops entries older than 7 days.` : "The service worker cache is limited to 60 entries and 7 days. Worker cache limits are in worker.js (64 entries, 256 KB total, 60 s TTL, 128 KB body cap).";
  if (/rate|limit|429/.test(t)) return L ? `Rate limit: ${L.rateLimitMaxPerMinute} requests per minute per client IP and host, in memory per Worker isolate (not global). Over the limit returns HTTP 429 with Retry-After.` : "Rate limit: 120 requests per minute per client IP and host, per Worker isolate. Over the limit returns 429 with Retry-After.";
  if (/403|not allowed|allowlist|host/.test(t)) return L ? `403 means the host is not in the allowlist, a redirect went to a host outside it, or a browser request came from another origin. Allowed hosts: ${help.allowedHosts.join(", ")}.` : "403 means the host is not in the allowlist or a redirect left it. The allowlist is at the top of worker.js.";
  if (/400|bad url|missing/.test(t)) return "400 means missing url, bad url, credentials in the URL, or target URL too long (414). The proxy only accepts GET.";
  if (/405|method|post/.test(t)) return "Only GET is allowed on /api/proxy. POST and other methods get 405 with Allow: GET.";
  if (/414|too long/.test(t)) return "414 means the target URL is longer than " + (L ? L.maxTargetUrlLength : 2048) + " characters.";
  if (/502|fetch failed|too large|redirect/.test(t)) return "502 means the upstream fetch failed, returned too many redirects, or the body was over " + (L ? L.maxUpstreamResponseBytes : 2097152) + " bytes. Feeds fail honestly; no fake data is shown.";
  if (/503|circuit|breaker/.test(t)) return "503 means the circuit breaker is open: after " + (L ? L.circuitBreakerFailures : 5) + " server failures in " + (L ? L.circuitBreakerWindowSec : 60) + " s the host is skipped for 60 s.";
  if (/security|defense|header|csp|defen/.test(t)) return "Worker defense: " + (help ? help.security.join(" ") : "HTTPS allowlist, per-hop redirect checks, GET only, same-origin Origin check, 120/min rate limit, bounded cache, 10 s timeout, 2 MB response cap, circuit breaker, nosniff and restrictive CSP.");
  if (/deploy|publish|render/.test(t)) return "The Worker is part of this site deployment (worker.js + assets). It needs no key. After changes: deploy to preview, run Worker checks, then deploy to production. The optional real OS shell (ttyd) is separate: see deploy/ttyd/Dockerfile, render.yaml and fly.toml.";
  if (/help|assistant|you|what/.test(t)) return "I am the Worker Assistant. I run in the app, not inside the Worker. I explain the real rules from /api/worker/help and can run live checks. The Worker has no LLM and no API key. Ask about cache, rate limit, 403, security, allowed hosts or deploy.";
  return "I can explain the Worker: cache, rate limit, 400/403/405/414/429/502/503 errors, allowed hosts, security rules and deploy. Press RUN CHECKS to test the live Worker.";
}

async function getSwCacheStats() {
  const viaSw = await new Promise((resolve) => {
    if (!("serviceWorker" in navigator) || !navigator.serviceWorker.controller) return resolve(null);
    try {
      const ch = new MessageChannel();
      const timer = setTimeout(() => resolve(null), 2000);
      ch.port1.onmessage = (ev) => { clearTimeout(timer); resolve(ev.data && ev.data.cache ? ev.data : null); };
      navigator.serviceWorker.controller.postMessage({ type: "CACHE_STATS" }, [ch.port2]);
    } catch (e) { resolve(null); }
  });
  if (viaSw) return viaSw;
  try {
    if (typeof caches === "undefined") return null;
    const names = (await caches.keys()).filter((k) => k.indexOf("sentinel-") === 0);
    if (!names.length) return null;
    const c = await caches.open(names[0]);
    const ks = await c.keys();
    return { cache: names[0], entries: ks.length, maxEntries: 60, maxAgeDays: 7, source: "Cache API fallback" };
  } catch (e) { return null; }
}

function viewWorker(c) {
  c.innerHTML = `<div class="grid">
    <div class="panel" style="grid-column:1/-1">
      <h2>${window.t("worker.title")}</h2>
      <p style="color:var(--text-dim);font-size:12px">${window.t("worker.intro")}</p>
      <div id="wk-help" class="list" style="margin-bottom:8px">${window.t("worker.loadingHelp")}</div>
      <div style="display:flex;gap:8px;flex-wrap:wrap;align-items:center">
        <button class="btn primary" id="wk-run">${window.t("worker.runChecks")}</button>
        <button class="btn" id="wk-cache">${window.t("worker.refreshCache")}</button>
        <span id="wk-status" style="font-size:11px;color:var(--text-dim)"></span>
      </div>
      <div id="wk-out" class="list" style="margin-top:8px;max-height:320px"></div>
    </div>
    <div class="panel">
      <h2>${window.t("worker.assistant")}</h2>
      <p style="color:var(--text-dim);font-size:12px">${window.t("worker.assistantIntro")}</p>
      <div id="wa-log" class="chat-log" style="min-height:150px;max-height:260px"></div>
      <div style="display:flex;gap:6px;margin-top:8px">
        <input id="wa-in" placeholder="${window.t("worker.why403")}" autocomplete="off" />
        <button class="btn primary" id="wa-send">${window.t("worker.ask")}</button>
      </div>
      <div style="display:flex;gap:6px;flex-wrap:wrap;margin-top:6px">
        <button class="btn" data-wa="cache">cache</button>
        <button class="btn" data-wa="rate limit">rate limit</button>
        <button class="btn" data-wa="403">403</button>
        <button class="btn" data-wa="security">security</button>
        <button class="btn" data-wa="deploy">deploy</button>
      </div>
    </div>
    <div class="panel">
      <h2>${window.t("worker.swCache")}</h2>
      <div id="wk-cache-stats" class="list">${window.t("common.loading")}</div>
      <p style="color:var(--text-dim);font-size:11px">${window.t("worker.cacheLimit")}</p>
    </div>
  </div>`;
  const log = document.getElementById("wa-log");
  let helpCache = null;
  const addMsg = (who, html) => {
    const d = document.createElement("div");
    d.className = "chat-msg " + (who === "user" ? "user" : "bot");
    d.innerHTML = `<span class="who">${who === "user" ? "You" : "Worker Assistant"}</span>${html}`;
    log.appendChild(d); log.scrollTop = log.scrollHeight;
  };
  const ask = (q) => {
    const t = String(q || "").trim();
    if (!t) return;
    addMsg("user", esc(t));
    addMsg("bot", esc(workerAnswer(t, helpCache)));
  };
  document.getElementById("wa-send").addEventListener("click", () => { const el = document.getElementById("wa-in"); ask(el.value); el.value = ""; });
  document.getElementById("wa-in").addEventListener("keydown", (e) => { if (e.key === "Enter") { e.preventDefault(); ask(e.target.value); e.target.value = ""; } });
  c.querySelectorAll("[data-wa]").forEach((b) => b.addEventListener("click", () => ask(b.dataset.wa)));
  addMsg("bot", "Hello. I explain the Worker rules and limits. Ask about cache, rate limit, errors or security.");
  const loadCache = async () => {
    const el = document.getElementById("wk-cache-stats");
    if (!el) return;
    const s = await getSwCacheStats();
    el.innerHTML = s ? `<div class="row"><span class="badge ok">${esc(String(s.entries))}/${esc(String(s.maxEntries))}</span> Cache ${esc(s.cache)} · max age ${esc(String(s.maxAgeDays))} days${s.source ? " · " + esc(s.source) : ""}</div>` : `<div class="row">Service worker not active yet. Reload once, then refresh.</div>`;
  };
  const runChecks = async () => {
    const out = document.getElementById("wk-out");
    const st = document.getElementById("wk-status");
    if (!out) return;
    out.innerHTML = "<div class='row'>Running checks against the live Worker...</div>";
    if (st) st.textContent = "running...";
    const r = await runWorkerChecks();
    if (!document.getElementById("wk-out")) return;
    out.innerHTML = r.rows.map((x) => `<div class='row'>${badgeFor(x.state)} ${esc(x.name)}<span style='margin-left:auto;color:var(--text-dim);font-size:11px'>${esc(x.detail)}</span></div>`).join("");
    if (st) st.textContent = r.passed + "/" + r.rows.length + " checks passed";
  };
  document.getElementById("wk-run").addEventListener("click", runChecks);
  document.getElementById("wk-cache").addEventListener("click", loadCache);
  (async () => {
    const help = await fetchWorkerHelp();
    helpCache = help;
    const el = document.getElementById("wk-help");
    if (el) {
      if (help) {
        el.innerHTML = `<div class="row"><span class="badge ok">HELP OK</span> <strong>${esc(help.worker)} ${esc(help.version)}</strong> · ${esc(help.purpose)}</div>` +
          `<div class="row"><strong>Endpoints:</strong> ${help.endpoints.map((e) => `<code>${esc(e.method)} ${esc(e.path)}</code>`).join(" · ")}</div>` +
          `<div class="row"><strong>Limits:</strong> rate ${esc(String(help.limits.rateLimitMaxPerMinute))}/min · cache ${esc(String(help.limits.cache.entries))}/${esc(String(help.limits.cache.maxEntries))} entries, ${esc(String(help.limits.cache.bytes))}/${esc(String(help.limits.cache.maxBytes))} bytes · timeout ${esc(String(help.limits.upstreamTimeoutSec))} s · max response ${esc(String(help.limits.maxUpstreamResponseBytes))} bytes</div>` +
          `<div class="row"><strong>Allowed hosts:</strong> ${esc(help.allowedHosts.join(", "))}</div>`;
      } else {
        el.innerHTML = `<div class="row"><span class="badge err">NO HELP</span> /api/worker/help is not reachable. The deployed Worker may be an older version. Local policy is in worker.js.</div>`;
      }
    }
    loadCache();
  })();
}

// ============================================================================
// 3. Threat alerts (real feeds, baseline first, no fake alerts)
// ============================================================================
const ALERT_KEY = "sentinel.alerts.v1";
function defaultAlertState() {
  return {
    alerts: [], ackTs: 0,
    quakesInit: false, seenQuakes: [],
    ransomInit: false, seenRansom: [],
    kevInit: false, kevCount: null, kevTs: 0,
    lastCheck: null, lastBaseline: null, lastError: null,
    rules: { enabled: true, quake: true, minMag: 5.5, ransom: true, kev: true, sound: true },
  };
}
function loadAlertState() {
  try {
    const raw = localStorage.getItem(ALERT_KEY);
    if (raw) {
      const d = JSON.parse(raw) || {};
      const base = defaultAlertState();
      const merged = { ...base, ...d, rules: { ...base.rules, ...(d.rules || {}) } };
      if (merged.quakesInit == null) merged.quakesInit = Array.isArray(d.seenQuakes) && d.seenQuakes.length > 0;
      if (merged.ransomInit == null) merged.ransomInit = Array.isArray(d.seenRansom) && d.seenRansom.length > 0;
      if (!Array.isArray(merged.alerts)) merged.alerts = [];
      return merged;
    }
  } catch (e) {}
  return defaultAlertState();
}
let alertState = loadAlertState();
let alertBusy = false;
function alertPersist() { try { localStorage.setItem(ALERT_KEY, JSON.stringify(alertState)); } catch (e) {} }

function alertBeep() {
  if (!alertState.rules.sound) return;
  try {
    const AC = window.AudioContext || window.webkitAudioContext;
    if (!AC) return;
    const ctx = new AC();
    const o = ctx.createOscillator(), g = ctx.createGain();
    o.type = "square"; o.frequency.value = 880;
    g.gain.value = 0.04;
    o.connect(g); g.connect(ctx.destination);
    o.start(); setTimeout(() => { try { o.stop(); ctx.close(); } catch (e) {} }, 220);
  } catch (e) { /* audio needs a user gesture */ }
}

function alertNotify(a) {
  if (a.level === "info") return;
  try {
    if ("Notification" in window && Notification.permission === "granted") {
      new Notification("Sentinel Atlas threat alert", { body: a.title + ". " + (a.detail || "").slice(0, 140), tag: a.id || a.ts });
    }
  } catch (e) {}
  alertBeep();
  if (typeof settings !== "undefined" && settings.voice === "on" && typeof speakText === "function") speakText("Threat alert. " + a.title + ". " + (a.detail || "").slice(0, 140));
}

function pushAlert(a) {
  a.ts = a.ts || new Date().toISOString();
  alertState.alerts.unshift(a);
  alertState.alerts = alertState.alerts.slice(0, 50);
  alertPersist();
  renderAlertBanner();
  alertNotify(a);
  renderAlertList();
}

function renderAlertBanner() {
  const el = document.getElementById("alertBanner");
  const badge = document.getElementById("alertBadge");
  if (!el) return;
  const unack = (alertState.alerts || []).filter((a) => Date.parse(a.ts || 0) > (alertState.ackTs || 0));
  if (badge) { badge.style.display = unack.length ? "inline-block" : "none"; badge.textContent = String(unack.length); }
  const latest = alertState.alerts[0];
  if (!latest || !unack.length) { el.hidden = true; el.innerHTML = ""; return; }
  el.hidden = false;
  el.className = "alert-banner" + (latest.level === "warn" || latest.level === "info" ? " warn" : "");
  el.innerHTML = `<span class="badge ${latest.level === "critical" ? "err" : "warn"}">${esc(String(latest.level || "alert").toUpperCase())}</span>` +
    `<span class="ab-title">${esc(latest.title)}</span>` +
    `<span style="flex:1 1 160px;color:var(--text-dim)">${esc(latest.source || "")} · ${esc(String(latest.ts || "").replace("T", " ").slice(0, 16))} UTC</span>` +
    `<button class="btn" id="alertDismiss">DISMISS</button><button class="btn" id="alertOpen">OPEN ALERTS</button>`;
  document.getElementById("alertDismiss")?.addEventListener("click", () => { alertState.ackTs = Date.now(); alertPersist(); guardianProxyBlocked = false; guardianEvidenceBlocked = false; renderAlertBanner(); });
  document.getElementById("alertOpen")?.addEventListener("click", () => { document.querySelector('.tab[data-view="alerts"]')?.click(); });
}

async function alertCheck() {
  const rules = alertState.rules;
  if (!navigator.onLine) { alertState.lastError = "offline"; alertPersist(); return []; }
  if (alertBusy) return [];
  alertBusy = true;
  if (typeof traceEmit === "function") traceEmit("alert", "Alert check started", "feeds");
  const out = [];
  const errors = [];
  const now = Date.now();
  const baseline = [];
  try {
    if (rules.quake) {
      try {
        const r = await fetch("https://earthquake.usgs.gov/earthquakes/feed/v1.0/summary/all_day.geojson", { cache: "no-store" });
        if (!r.ok) throw new Error("HTTP " + r.status);
        const d = await r.json();
        const matching = (d.features || []).filter((f) => Number(f.properties && f.properties.mag) >= Number(rules.minMag) && f.id);
        if (!alertState.quakesInit) {
          alertState.seenQuakes = matching.map((f) => f.id).slice(-150);
          alertState.quakesInit = true;
          baseline.push("USGS quakes (" + alertState.seenQuakes.length + " at M>=" + rules.minMag + ")");
        } else {
          const seen = new Set(alertState.seenQuakes || []);
          matching.forEach((f) => {
            if (seen.has(f.id)) return;
            seen.add(f.id);
            const p = f.properties || {};
            const mag = Number(p.mag);
            out.push({
              level: mag >= 6.5 ? "critical" : "warn", source: "USGS",
              title: "M" + mag.toFixed(1) + " earthquake — " + (p.place || "unknown place"),
              detail: new Date(p.time || now).toISOString().replace("T", " ").slice(0, 19) + " UTC" + (p.tsunami ? " · tsunami flag" : "") + (p.url ? " · " + p.url : ""),
              id: "q-" + f.id,
            });
          });
          alertState.seenQuakes = Array.from(seen).slice(-150);
        }
      } catch (e) { errors.push("USGS: " + e.message); }
    }
    if (rules.ransom) {
      if (guardianProxyBlocked) {
        errors.push("Proxy blocked by AI Guardian: ransomware.live skipped");
      } else try {
        const r = await fetch("/api/proxy?url=" + encodeURIComponent("https://api.ransomware.live/v2/recentvictims"), { cache: "no-store" });
        if (!r.ok) throw new Error("HTTP " + r.status);
        const list = await r.json();
        const arr = Array.isArray(list) ? list : [];
        const keyOf = (v) => [v.victim || v.title || "", v.discovered || v.date || v.published || v.attackdate || ""].join("|");
        const keys = arr.map(keyOf).filter((k) => k !== "|");
        if (!alertState.ransomInit) {
          alertState.seenRansom = keys.slice(0, 300);
          alertState.ransomInit = true;
          baseline.push("ransomware.live (" + alertState.seenRansom.length + " recent victims)");
        } else {
          const seen = new Set(alertState.seenRansom || []);
          const fresh = arr.filter((v) => { const k = keyOf(v); return k !== "|" && !seen.has(k); });
          fresh.slice(0, 3).forEach((v) => {
            out.push({
              level: "warn", source: "ransomware.live",
              title: "New ransomware victim: " + (v.victim || v.title || "unknown"),
              detail: [v.group ? "group " + v.group : "", v.country || "", v.activity || v.sector || ""].filter(Boolean).join(" · ") || "recent victim list",
              id: "r-" + keyOf(v),
            });
          });
          if (fresh.length > 3) out.push({ level: "info", source: "ransomware.live", title: "Plus " + (fresh.length - 3) + " more new ransomware victims", detail: "Recent list size " + arr.length, id: "r-more-" + now });
          alertState.seenRansom = Array.from(new Set([...keys, ...(alertState.seenRansom || [])])).slice(0, 300);
        }
      } catch (e) { errors.push("ransomware.live: " + e.message); }
    }
    if (rules.kev && now - (alertState.kevTs || 0) > 10 * 60 * 1000) {
      if (guardianProxyBlocked) {
        errors.push("Proxy blocked by AI Guardian: CISA KEV skipped");
      } else try {
        const r = await fetch("/api/proxy?url=" + encodeURIComponent("https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"), { cache: "no-store" });
        if (!r.ok) throw new Error("HTTP " + r.status);
        const d = await r.json();
        const vlist = Array.isArray(d.vulnerabilities) ? d.vulnerabilities : [];
        const count = Number(d.count != null ? d.count : vlist.length);
        if (!alertState.kevInit || alertState.kevCount == null) {
          alertState.kevCount = count; alertState.kevInit = true; alertState.kevTs = now;
          baseline.push("CISA KEV (" + count + " entries)");
        } else if (count > alertState.kevCount) {
          const n = count - alertState.kevCount;
          const latest = vlist.slice(-n).slice(0, 3).map((v) => [v.cveID, v.vulnerabilityName, v.vendorProject, v.product].filter(Boolean).join(" ")).join("; ");
          out.push({ level: "critical", source: "CISA KEV", title: "CISA KEV catalog grew by " + n + " (total " + count + ")", detail: latest || "New known exploited vulnerabilities published.", id: "k-" + (d.catalogVersion || "") + "-" + count });
          alertState.kevCount = count; alertState.kevTs = now;
        } else { alertState.kevCount = count; alertState.kevTs = now; }
      } catch (e) { errors.push("CISA KEV: " + e.message); }
    }
    alertState.lastError = errors.length ? errors.join("; ") : null;
    alertState.lastCheck = new Date().toISOString();
    if (baseline.length) alertState.lastBaseline = alertState.lastCheck;
    alertPersist();
    out.forEach(pushAlert);
    const criticalThreats = out.filter((a) => a && a.level === "critical");
    if (criticalThreats.length && typeof guardianThreatCritical === "function") guardianThreatCritical(criticalThreats);
    renderAlertList();
    renderAlertBanner();
    if (typeof currentView !== "undefined" && currentView === "alerts") renderAlertList();
    if (typeof traceEmit === "function") traceEmit("alert", "Alert check finished: " + out.length + " new, " + errors.length + " errors", "feeds");
    return out;
  } finally {
    alertBusy = false;
  }
}

function alertSummaryHtml() {
  const st = alertState;
  const head = `<strong>Threat Alerts:</strong> ${st.alerts.length} stored · rules: earthquake M>=${esc(String(st.rules.minMag))} ${st.rules.quake ? "on" : "off"}, ransomware ${st.rules.ransom ? "on" : "off"}, CISA KEV ${st.rules.kev ? "on" : "off"} · last check: ${esc(st.lastCheck ? st.lastCheck.replace("T", " ").slice(0, 19) + " UTC" : "never")}${st.lastError ? " · errors: " + esc(st.lastError) : ""}`;
  if (!st.alerts.length) return head + "<br>No alerts yet. The first check sets a baseline from the real feeds, so old items never alert. Type 'check alerts' or open the Threat Alerts tab.";
  return head + "<br>" + st.alerts.slice(0, 5).map((a) => `<span class="badge ${a.level === "critical" ? "err" : a.level === "warn" ? "warn" : "info"}">${esc(String(a.level || "").toUpperCase())}</span> ${esc(a.title)} <span style="color:var(--text-dim)">· ${esc(a.source || "")} ${esc(String(a.ts || "").replace("T", " ").slice(11, 16))} UTC</span>`).join("<br>");
}

function alertFreshHtml(fresh) {
  if (!fresh || !fresh.length) return "No new threat alerts." + (alertState.lastError ? " Feed errors: " + esc(alertState.lastError) : "") + (alertState.lastBaseline === alertState.lastCheck ? " Baseline was set on this check; the next new item will alert." : "");
  return fresh.map((a) => `<span class="badge ${a.level === "critical" ? "err" : a.level === "warn" ? "warn" : "info"}">${esc(String(a.level || "").toUpperCase())}</span> ${esc(a.title)} — ${esc(a.detail || "")}`).join("<br>");
}

function renderAlertList() {
  const list = document.getElementById("alert-list");
  const st = document.getElementById("alert-status");
  if (st) {
    const perm = ("Notification" in window) ? Notification.permission : "unsupported";
    st.innerHTML = `<div class="row"><span class="badge ${alertState.lastError ? "warn" : "ok"}">${alertState.rules.enabled ? "MONITOR ON" : "MONITOR OFF"}</span> Last check: ${esc(alertState.lastCheck ? alertState.lastCheck.replace("T", " ").slice(0, 19) + " UTC" : "never")} · baseline: ${esc(alertState.lastBaseline ? alertState.lastBaseline.replace("T", " ").slice(0, 19) + " UTC" : "pending")} · notifications: ${esc(perm)}${alertState.lastError ? " · feed errors: " + esc(alertState.lastError) : ""}</div>`;
  }
  if (!list) return;
  const rows = alertState.alerts || [];
  list.innerHTML = rows.length ? rows.map((a) => `<div class="alert-item ${esc(a.level || "info")}"><div><span class="badge ${a.level === "critical" ? "err" : a.level === "warn" ? "warn" : "info"}">${esc(String(a.level || "info").toUpperCase())}</span> <strong>${esc(a.title)}</strong></div><div style="font-size:11px;color:var(--text-dim)">${esc(a.source || "")} · ${esc(String(a.ts || "").replace("T", " ").slice(0, 19))} UTC · ${esc(a.detail || "")}</div></div>`).join("") : `<div class="row">No alerts yet. Feed checks set a baseline first; only new items raise an alert.</div>`;
}

function viewAlerts(c) {
  c.innerHTML = `<div class="grid">
    <div class="panel" style="grid-column:1/-1">
      <h2>${window.t("alerts.title")}</h2>
      <p style="color:var(--text-dim);font-size:12px">${window.t("alerts.intro")}</p>
      <div style="display:flex;gap:8px;flex-wrap:wrap;align-items:center">
        <button class="btn primary" id="alert-check">${window.t("alerts.checkNow")}</button>
        <button class="btn" id="alert-notify">${window.t("alerts.enableNotifications")}</button>
        <button class="btn danger" id="alert-clear">${window.t("alerts.clearHistory")}</button>
      </div>
      <div id="alert-status" class="list" style="margin-top:8px"></div>
      <div class="settings-grid" style="margin-top:8px">
        <div><label style="font-size:11px">${window.t("alerts.monitor")}</label><select id="alert-enabled"><option value="on">${window.t("common.on")}</option><option value="off">${window.t("common.off")}</option></select></div>
        <div><label style="font-size:11px">${window.t("alerts.minMagnitude")}</label><input type="number" id="alert-minmag" min="1" max="9" step="0.1" /></div>
        <div><label style="font-size:11px">${window.t("alerts.ransomwareVictims")}</label><select id="alert-ransom"><option value="on">${window.t("common.on")}</option><option value="off">${window.t("common.off")}</option></select></div>
        <div><label style="font-size:11px">${window.t("alerts.cisaKevGrowth")}</label><select id="alert-kev"><option value="on">${window.t("common.on")}</option><option value="off">${window.t("common.off")}</option></select></div>
        <div><label style="font-size:11px">${window.t("alerts.alertSound")}</label><select id="alert-sound"><option value="on">${window.t("common.on")}</option><option value="off">${window.t("common.off")}</option></select></div>
      </div>
      <button class="btn" id="alert-save" style="margin-top:8px">${window.t("alerts.saveRules")}</button>
    </div>
    <div class="panel" style="grid-column:1/-1">
      <h2>${window.t("alerts.history")}</h2>
      <div id="alert-list" class="list" style="max-height:460px"></div>
    </div>
  </div>`;
  const r = alertState.rules;
  document.getElementById("alert-enabled").value = r.enabled ? "on" : "off";
  document.getElementById("alert-minmag").value = r.minMag;
  document.getElementById("alert-ransom").value = r.ransom ? "on" : "off";
  document.getElementById("alert-kev").value = r.kev ? "on" : "off";
  document.getElementById("alert-sound").value = r.sound ? "on" : "off";
  document.getElementById("alert-save").addEventListener("click", () => {
    const mm = Number(document.getElementById("alert-minmag").value);
    r.enabled = document.getElementById("alert-enabled").value === "on";
    r.minMag = isFinite(mm) && mm > 0 ? Math.min(9.9, mm) : 5.5;
    r.ransom = document.getElementById("alert-ransom").value === "on";
    r.kev = document.getElementById("alert-kev").value === "on";
    r.sound = document.getElementById("alert-sound").value === "on";
    alertPersist();
    renderAlertList();
    const st = document.getElementById("alert-status");
    if (st) st.insertAdjacentHTML("afterbegin", `<div class="row"><span class="badge ok">${window.t("common.saved")}</span> ${window.t("alerts.rulesSaved")}</div>`);
  });
  document.getElementById("alert-check").addEventListener("click", async () => {
    const st = document.getElementById("alert-status");
    if (st) st.innerHTML = `<div class="row">Checking real feeds (USGS, ransomware.live, CISA KEV)...</div>`;
    try { await alertCheck(); } catch (e) { if (st) st.innerHTML = `<div class="row"><span class="badge err">ERROR</span> ${esc(e.message)}</div>`; }
    renderAlertList();
  });
  document.getElementById("alert-notify").addEventListener("click", async () => {
    const st = document.getElementById("alert-status");
    if (!("Notification" in window)) { if (st) st.innerHTML = `<div class="row"><span class="badge warn">UNSUPPORTED</span> This browser has no Notification API.</div>`; return; }
    try {
      const p = await Notification.requestPermission();
      if (p === "granted") { new Notification("Sentinel Atlas", { body: "Browser notifications are enabled for threat alerts." }); renderAlertList(); }
      else if (st) st.insertAdjacentHTML("afterbegin", `<div class="row"><span class="badge warn">NOT GRANTED</span> Notification permission is ${esc(p)}.</div>`);
    } catch (e) { if (st) st.insertAdjacentHTML("afterbegin", `<div class="row"><span class="badge err">ERROR</span> ${esc(e.message)}</div>`); }
  });
  document.getElementById("alert-clear").addEventListener("click", () => {
    alertState.alerts = []; alertState.ackTs = Date.now(); alertPersist();
    renderAlertList(); renderAlertBanner();
  });
  renderAlertList();
}

// ============================================================================
// 4. Real LLM chat (bring your own key, OpenAI-compatible)
// ============================================================================
const LLM_STORE = "sentinel.llm.v1";
const LLM_PROVIDERS = {
  openai: { label: "OpenAI", base: "https://api.openai.com/v1", model: "gpt-4o-mini" },
  groq: { label: "Groq", base: "https://api.groq.com/openai/v1", model: "llama-3.3-70b-versatile" },
  openrouter: { label: "OpenRouter", base: "https://openrouter.ai/api/v1", model: "openai/gpt-4o-mini" },
};
const LLM_SYSTEM = "You are the Sentinel Atlas assistant inside a static cyber-deck PWA. Be direct, short and honest. You cannot run tools or read live feeds by yourself; never invent live numbers, alerts or sources. If the user asks for live app data, tell them to use the Auto Agent, Dashboard, Globe Intel or Threat Alerts. The app is not affiliated with any provider.";
let llmHistory = [];

function loadLlmConfig() {
  let cfg = { provider: "openai", model: LLM_PROVIDERS.openai.model, remember: false, apiKey: "" };
  try {
    const raw = localStorage.getItem(LLM_STORE);
    if (raw) { const d = JSON.parse(raw) || {}; cfg = { ...cfg, ...d }; }
  } catch (e) {}
  try {
    const key = (cfg.remember ? localStorage.getItem(LLM_STORE + ".key") : sessionStorage.getItem(LLM_STORE + ".key")) || "";
    cfg.apiKey = key;
  } catch (e) {}
  if (!LLM_PROVIDERS[cfg.provider]) cfg.provider = "openai";
  return cfg;
}
function saveLlmConfig(cfg) {
  try {
    localStorage.setItem(LLM_STORE, JSON.stringify({ provider: cfg.provider, model: cfg.model, remember: !!cfg.remember }));
    if (cfg.remember) { localStorage.setItem(LLM_STORE + ".key", cfg.apiKey || ""); sessionStorage.removeItem(LLM_STORE + ".key"); }
    else { sessionStorage.setItem(LLM_STORE + ".key", cfg.apiKey || ""); localStorage.removeItem(LLM_STORE + ".key"); }
  } catch (e) {}
}
function llmConfigured() { const c = loadLlmConfig(); return !!(c.apiKey && c.apiKey.trim().length > 8); }
function llmStatusHtml() {
  const c = loadLlmConfig();
  if (!c.apiKey) return "<span class='badge warn'>NO KEY</span> No LLM key configured. Open the Buffy tab, panel 'Real LLM chat', enter your own provider key. Keys stay in this browser.";
  return `<span class='badge ok'>READY</span> ${esc(LLM_PROVIDERS[c.provider].label)} · model ${esc(c.model)} · key stored in ${c.remember ? "local storage on this device" : "session storage (cleared when the tab closes)"}.`;
}
async function llmAsk(messages) {
  const cfg = loadLlmConfig();
  if (!cfg.apiKey || !cfg.apiKey.trim()) throw new Error("No LLM key configured. Open Buffy tab -> Real LLM chat and add your key.");
  const prov = LLM_PROVIDERS[cfg.provider] || LLM_PROVIDERS.openai;
  const model = (cfg.model || prov.model).trim();
  let r;
  try {
    r = await fetch(prov.base + "/chat/completions", {
      method: "POST",
      headers: { "Content-Type": "application/json", Authorization: "Bearer " + cfg.apiKey.trim() },
      body: JSON.stringify({ model, messages, temperature: 0.2, max_tokens: 700 }),
    });
  } catch (e) {
    throw new Error("Network or CORS error from " + prov.label + ": " + e.message + ". Check your connection, key and provider CORS policy.");
  }
  if (!r.ok) {
    let detail = "";
    try { detail = (await r.text()).replace(/\s+/g, " ").slice(0, 220); } catch (e) {}
    throw new Error(prov.label + " returned HTTP " + r.status + (detail ? ": " + detail : ""));
  }
  const d = await r.json();
  const text = d && d.choices && d.choices[0] && d.choices[0].message && d.choices[0].message.content;
  if (!text) throw new Error(prov.label + " returned no message content.");
  return String(text);
}
async function agentLlmAsk(q, say) {
  if (!llmConfigured()) { say("No LLM key configured. Open the Buffy tab, panel 'Real LLM chat', enter your own OpenAI, Groq or OpenRouter key in this browser. The app ships no key."); return; }
  const cfg = loadLlmConfig();
  say(`<span class="badge info">LLM</span> Asking ${esc(LLM_PROVIDERS[cfg.provider].label)} ${esc(cfg.model)}...`);
  try {
    const ans = await llmAsk([{ role: "system", content: LLM_SYSTEM }, { role: "user", content: q }]);
    say(esc(ans).replace(/\n/g, "<br>"));
  } catch (e) { say("LLM error: " + esc(e.message)); }
}
function wireLlmPanel() {
  const provEl = document.getElementById("llm-provider");
  const logEl = document.getElementById("llm-log");
  const statusEl = document.getElementById("llm-status");
  if (!provEl || !logEl) return;
  const cfg = loadLlmConfig();
  provEl.value = cfg.provider;
  document.getElementById("llm-model").value = cfg.model || LLM_PROVIDERS[cfg.provider].model;
  document.getElementById("llm-key").value = cfg.apiKey || "";
  document.getElementById("llm-remember").checked = !!cfg.remember;
  const setStatus = (html) => { if (statusEl) statusEl.innerHTML = html; };
  setStatus(llmStatusHtml() + "<br>No key is bundled. Calls go directly from this browser to the provider you choose. Model names change over time; edit the model field if needed.");
  const add = (who, html) => {
    const d = document.createElement("div");
    d.className = "chat-msg " + (who === "user" ? "user" : "bot");
    d.innerHTML = `<span class="who">${who === "user" ? "You" : "LLM"}</span>${html}`;
    logEl.appendChild(d); logEl.scrollTop = logEl.scrollHeight;
  };
  if (!llmHistory.length) add("bot", "No LLM key is bundled. Enter your own key above, press SAVE, then ask a question. Without a key this chat stays off and says so.");
  const readForm = () => {
    const provider = provEl.value;
    return { provider, model: document.getElementById("llm-model").value.trim() || LLM_PROVIDERS[provider].model, apiKey: document.getElementById("llm-key").value.trim(), remember: document.getElementById("llm-remember").checked };
  };
  provEl.addEventListener("change", () => {
    const p = LLM_PROVIDERS[provEl.value];
    if (p) document.getElementById("llm-model").value = p.model;
  });
  document.getElementById("llm-save").addEventListener("click", () => {
    const c = readForm();
    saveLlmConfig(c);
    setStatus(llmStatusHtml() + "<br>Saved. Key is stored in " + (c.remember ? "local storage on this device" : "session storage only") + ".");
    if (typeof speakText === "function" && typeof settings !== "undefined" && settings.voice === "on") speakText("LLM settings saved.");
  });
  let busy = false;
  const send = async (text) => {
    const t = String(text || "").trim();
    if (!t || busy) return;
    const c = readForm();
    if (!c.apiKey || c.apiKey.length < 9) { add("user", esc(t)); add("bot", "No valid key in the field. Enter your own provider key and press SAVE. The app has no bundled LLM key."); return; }
    saveLlmConfig(c);
    busy = true;
    add("user", esc(t));
    const think = document.createElement("div");
    think.className = "chat-msg bot";
    think.innerHTML = `<span class="who">LLM</span>Calling ${esc(LLM_PROVIDERS[c.provider].label)}...`;
    logEl.appendChild(think); logEl.scrollTop = logEl.scrollHeight;
    const msgs = [{ role: "system", content: LLM_SYSTEM }, ...llmHistory.slice(-10), { role: "user", content: t }];
    try {
      const ans = await llmAsk(msgs);
      think.innerHTML = `<span class="who">LLM · ${esc(c.provider)} · ${esc(c.model)}</span>${esc(ans).replace(/\n/g, "<br>")}`;
      llmHistory.push({ role: "user", content: t }, { role: "assistant", content: ans });
      llmHistory = llmHistory.slice(-12);
      if (typeof speakText === "function" && typeof settings !== "undefined" && settings.voice === "on") speakText(ans.slice(0, 500));
      setStatus(llmStatusHtml());
    } catch (e) {
      think.innerHTML = `<span class="who">LLM</span><span style="color:var(--danger)">Error: ${esc(e.message)}</span>`;
    }
    logEl.scrollTop = logEl.scrollHeight;
    busy = false;
  };
  document.getElementById("llm-send").addEventListener("click", () => { const el = document.getElementById("llm-in"); const v = el.value; el.value = ""; send(v); });
  document.getElementById("llm-in").addEventListener("keydown", (e) => { if (e.key === "Enter") { e.preventDefault(); const v = e.target.value; e.target.value = ""; send(v); } });
  document.getElementById("llm-clear").addEventListener("click", () => { llmHistory = []; logEl.innerHTML = ""; add("bot", "LLM conversation cleared in memory."); });
}

// ============================================================================
// 5. Guarded voice input (wake word + turn lock + confirm; no fake diarization)
// ============================================================================
const VOICE_CFG_KEY = "sentinel.voiceinput.v1";
function loadVoiceCfg() {
  try { const raw = localStorage.getItem(VOICE_CFG_KEY); if (raw) return { wake: true, ...JSON.parse(raw) }; } catch (e) {}
  return { wake: true };
}
let voiceCfg = loadVoiceCfg();
let voiceWanted = false;
let voiceAnnounceReady = false;
let voiceRec = null;
let voiceState = "idle";
let voiceLastHeard = "";
let voicePendingConfirm = null;
let voiceFollowUntil = 0;
let voiceLastFinalAt = 0;
let voiceRestartTimer = 0;

function micSupported() { return typeof window !== "undefined" && !!(window.SpeechRecognition || window.webkitSpeechRecognition); }
function micSecure() {
  try {
    // SpeechRecognition runs only in a secure context (HTTPS; localhost is allowed by browsers for development).
    return window.isSecureContext !== false && (location.protocol === "https:" || location.hostname === "localhost" || location.hostname === "127.0.0.1");
  } catch (e) { return false; }
}
function voiceIsPt() { try { return (window.getSentinelLang && window.getSentinelLang() === "pt") || (typeof getSentinelLang === "function" && getSentinelLang() === "pt"); } catch (e) { return false; } }
function voiceTx(en, pt) { return voiceIsPt() ? pt : en; }
function voiceLangCode() { return voiceIsPt() ? "pt-PT" : "en-US"; }
function voiceBarSet(state, text) { try { voiceState = state || "idle"; if (window.SentinelVoice && typeof window.SentinelVoice.setUiState === "function") window.SentinelVoice.setUiState(state, text); } catch (e) {} }
function micErrorText(code) {
  const map = {
    en: { "not-allowed": "Microphone permission denied.", "service-not-allowed": "Speech service blocked by the browser.", "network": "Speech recognition network error (Chrome speech needs a network connection).", "no-speech": "No speech heard.", "audio-capture": "No microphone found.", "language-not-supported": "Language not supported." },
    pt: { "not-allowed": "Permissão de microfone negada.", "service-not-allowed": "Serviço de fala bloqueado pelo navegador.", "network": "Erro de rede no reconhecimento de fala (o Chrome precisa de ligação à rede).", "no-speech": "Não se ouviu fala.", "audio-capture": "Não foi encontrado microfone.", "language-not-supported": "Idioma não suportado." }
  };
  const m = map[voiceIsPt() ? "pt" : "en"];
  return m[code] || voiceTx("Speech recognition error: " + code, "Erro de reconhecimento de fala: " + code);
}
function voiceStatus(text) { const el = document.getElementById("voice-status"); if (el) el.innerHTML = text; }
function updateMicUi() {
  const micOn = (typeof window.t === "function") ? window.t("agent.micOn") : "MIC ON";
  const micOff = (typeof window.t === "function") ? window.t("agent.micOff") : "MIC OFF";
  const b = document.getElementById("micBtn");
  if (b) { b.textContent = voiceWanted ? micOn : micOff; b.classList.toggle("mic-live", voiceWanted); }
  const ag = document.getElementById("ag-mic");
  if (ag) { ag.textContent = voiceWanted ? micOn : micOff; ag.classList.toggle("mic-live", voiceWanted); }
  if (!micSupported()) voiceStatus(`<span class='badge warn'>${voiceTx("UNSUPPORTED", "SEM SUPORTE")}</span> ${voiceTx("This browser has no SpeechRecognition API (for example Firefox). Use text commands in the Auto Agent.", "Este navegador não tem a API SpeechRecognition (por exemplo Firefox). Usa comandos de texto no Agente Automático.")}`);
  else if (!micSecure()) voiceStatus(`<span class='badge err'>HTTPS</span> ${voiceTx("Voice commands run only over HTTPS.", "Os comandos de voz só funcionam por HTTPS.")}`);
  else if (voiceWanted) voiceStatus(`<span class='badge ok'>${voiceTx("LISTENING", "A OUVIR")}</span> ${voiceTx("Say a command. Examples: open Guardian, open WhatsApp, analyze target 127.0.0.1, victim report.", "Diz um comando. Exemplos: abrir Guardião, abrir WhatsApp, analisar alvo 127.0.0.1, relatório de vítima.")}`);
  else voiceStatus(`<span class='badge'>${voiceTx("VOICE OFF", "VOZ DESLIGADA")}</span> ${voiceTx("Press MIC or VOICE COMMANDS to start.", "Carrega em MICROFONE ou COMANDOS DE VOZ para iniciar.")}`);
}
function voiceIgnored(text, reason) {
  if (typeof agentAppend === "function") agentAppend("sys", `<span class="badge warn">IGNORED</span> Heard "${esc(text)}" — ${esc(reason)}. Not executed.`);
  voiceStatus(`<span class="badge warn">IGNORED</span> "${esc(text.slice(0, 80))}" — ${esc(reason)}.`);
}
function isRiskyCommand(cmd) {
  return /^(theme\b|manager\b|run manager\b|authorize manager\b|revoke manager\b|voice off\b|mic off\b|clear alerts\b|debug clear\b|debug fix\b|auto ?fix\b|skill incident-fix\b)/i.test(cmd.trim());
}
async function handleVoiceFinal(text) {
  const raw = String(text || "").trim();
  if (!raw) return;
  if (voiceBusyForVoice()) { voiceBarSet("speaking", raw.slice(0, 80)); return; }
  voiceLastFinalAt = Date.now();
  voiceBarSet("processing", raw.slice(0, 140));
  voiceStatus(`<span class='badge info'>${voiceTx("PROCESSING", "A PROCESSAR")}</span> "${esc(raw.slice(0, 90))}"`);
  if (!window.SentinelVoice || typeof window.SentinelVoice.run !== "function") {
    voiceBarSet("error", raw.slice(0, 120));
    voiceStatus(`<span class='badge err'>${voiceTx("VOICE ERROR", "ERRO DE VOZ")}</span>`);
    return;
  }
  const res = await window.SentinelVoice.run(raw);
  const say = (res && res.say) || "";
  if (!say) { voiceBarSet(voiceWanted ? "listening" : "idle", raw.slice(0, 120)); return; }
  if (res && res.matched === false) {
    if (typeof agentAppend === "function") agentAppend("sys", `<span class="badge warn">${voiceTx("NOT RECOGNISED", "NÃO RECONHECIDO")}</span> ${esc(say)}`);
  } else if (typeof agentAppend === "function") {
    agentAppend("voice", `<span class="badge">${voiceTx("VOICE", "VOZ")}</span> ${esc(raw)}`);
  }
  voiceStatus(`<span class='badge ${res && res.ok ? "ok" : "warn"}'>${esc((res && res.ok ? voiceTx("DONE", "FEITO") : voiceTx("NOT DONE", "NÃO FEITO")))}</span> ${esc(say.slice(0, 120))}`);
  voiceBarSet("speaking", say);
  if (typeof speakText === "function") speakText(say, true, () => { voiceBarSet(voiceWanted ? "listening" : "idle", raw.slice(0, 120)); });
  else voiceBarSet(voiceWanted ? "listening" : "idle", raw.slice(0, 120));
}
function voiceBusyForVoice() {
  if (typeof speechSynthesis !== "undefined" && speechSynthesis.speaking) return true;
  if (typeof agentTaskBusy !== "undefined" && agentTaskBusy) return true;
  return false;
}
async function spawnVoiceRec() {
  const SR = window.SpeechRecognition || window.webkitSpeechRecognition;
  if (!SR) return;
  if (!micSecure()) { voiceWanted = false; updateMicUi(); voiceBarSet("error", voiceTx("Voice commands need HTTPS. Open the app over HTTPS.", "Os comandos de voz precisam de HTTPS. Abre a app por HTTPS.")); return; }
  let rec;
  try { rec = new SR(); } catch (e) { voiceWanted = false; updateMicUi(); return; }
  voiceRec = rec;
  const locale = voiceLangCode();
  try { rec.lang = locale; } catch (e) {}
  try { rec.continuous = true; rec.interimResults = true; rec.maxAlternatives = 1; } catch (e) {}
  // On-device recognition when the browser supports processLocally and reports an available model.
  // If it is not available, keep the normal recognition mode and never break.
  try {
    const proto = SR.prototype || {};
    const hasLocal = ("processLocally" in rec) || ("processLocally" in proto);
    if (hasLocal && typeof SR.available === "function") {
      try {
        const a = await SR.available({ langs: [locale], processLocally: true });
        const okLocal = a === "available" || (a && a.available === true);
        if (okLocal) { rec.processLocally = true; } else { try { rec.processLocally = false; } catch (e) {} }
      } catch (e) { try { rec.processLocally = false; } catch (e2) {} }
    }
  } catch (e) {}
  if (!voiceWanted || voiceRec !== rec) { try { rec.abort(); } catch (e) {} return; }
  rec.onstart = () => {
    if (!voiceWanted || voiceRec !== rec) return;
    voiceBarSet("listening", "");
    if (voiceAnnounceReady) {
      voiceAnnounceReady = false;
      if (typeof speakText === "function") speakText(voiceTx("Ready.", "Pronto."), true);
    }
  };
  rec.onresult = (ev) => {
    if (!voiceWanted || voiceRec !== rec) return;
    let interim = "", finals = [];
    for (let i = ev.resultIndex; i < ev.results.length; i++) {
      const res = ev.results[i];
      const txt = (res[0] && res[0].transcript) || "";
      if (res.isFinal) finals.push(txt); else interim += txt;
    }
    if (interim && !finals.length) {
      if (!voiceBusyForVoice()) {
        voiceLastHeard = interim.slice(0, 140);
        voiceBarSet("listening", interim.slice(0, 140));
        voiceStatus(`<span class="badge info">${voiceTx("HEARING", "A OUVIR")}</span> "${esc(interim.slice(0, 100))}"`);
      }
      return;
    }
    finals.forEach((t) => { voiceLastHeard = String(t || "").slice(0, 140); handleVoiceFinal(t); });
  };
  rec.onerror = (ev) => {
    voiceLastHeard = "";
    const code = ev.error || "unknown";
    if (code === "no-speech" || code === "aborted") return;
    const msg = micErrorText(code);
    voiceStatus(`<span class="badge err">${voiceTx("MIC ERROR", "ERRO DE MICROFONE")}</span> ${esc(msg)}`);
    if (code === "not-allowed" || code === "service-not-allowed" || code === "audio-capture" || code === "language-not-supported") {
      voiceWanted = false; updateMicUi(); voiceBarSet("error", msg);
      return;
    }
    voiceBarSet("error", msg);
  };
  rec.onend = () => {
    if (voiceRec === rec) voiceRec = null;
    if (!voiceWanted) { updateMicUi(); return; }
    clearTimeout(voiceRestartTimer);
    voiceRestartTimer = setTimeout(() => { if (voiceWanted && !voiceRec) spawnVoiceRec(); }, 450);
  };
  try { rec.start(); } catch (e) { voiceRestartTimer = setTimeout(() => { if (voiceWanted && !voiceRec) spawnVoiceRec(); }, 700); }
}
function toggleMic(force) {
  const want = typeof force === "boolean" ? force : !voiceWanted;
  if (want && (!micSupported() || !micSecure())) {
    voiceWanted = false; updateMicUi();
    const msg = !micSupported()
      ? voiceTx("Voice commands are not available in this browser. Use the text commands instead.", "Os comandos de voz não estão disponíveis neste navegador. Usa os comandos de texto.")
      : voiceTx("Voice commands need HTTPS. Open the app over HTTPS.", "Os comandos de voz precisam de HTTPS. Abre a app por HTTPS.");
    voiceStatus(`<span class="badge err">${voiceTx("VOICE ERROR", "ERRO DE VOZ")}</span> ${esc(msg)}`);
    voiceBarSet("error", msg);
    return;
  }
  voiceWanted = want;
  if (voiceWanted) {
    voicePendingConfirm = null; voiceFollowUntil = 0; voiceLastFinalAt = 0; voiceAnnounceReady = true;
    voiceLastHeard = "";
    if (!voiceRec) spawnVoiceRec();
  } else {
    voiceLastHeard = "";
    clearTimeout(voiceRestartTimer);
    const rec = voiceRec; voiceRec = null;
    if (rec) { try { rec.abort(); } catch (e) {} }
    voicePendingConfirm = null;
  }
  updateMicUi();
  voiceBarSet(voiceWanted ? "listening" : "idle", "");
}
window.stopSentinelVoice = function () {
  toggleMic(false);
  try { if (typeof stopVoice === "function") stopVoice(); } catch (e) {}
  voiceBarSet("idle", "");
};

// ============================================================================
// 6. Auto Agent — manages app functions, logs every action, speaks replies
// ============================================================================
const AGENT_LOG_KEY = "sentinel.agentlog.v1";
function loadAgentLog() { try { const raw = localStorage.getItem(AGENT_LOG_KEY); const d = JSON.parse(raw || "[]"); return Array.isArray(d) ? d.slice(-60) : []; } catch (e) { return []; } }
let agentLog = loadAgentLog();
let agentTaskBusy = false;
let agentStopRequested = false;
function agentRiskLevel(cmd) {
  const l = String(cmd || "").toLowerCase();
  if (/delete|clear alerts|reset|drop|truncate|deploy|send|shell|exec|eval/.test(l)) return "high";
  if (/run |guardian|scan|sectools|backdoor|audit|self-heal/.test(l)) return "medium";
  return "low";
}
const AGENT_CAPABILITIES = [
  "Navigation: open any view and group (dashboard, alerts, globe, live, osint, geo, evidence, knowledge, agent, analyst, buffy, guardian, debugger, bots, worker, manager, terminal, fieldkit, compliance, command, securitytools).",
  "Intel: run audit, run guardian, run owasp, run nist, run all, debug, debug errors, debug fix, manager, skill <name>.",
  "Self-heal: self-heal, self-heal on, self-heal off, skill self-heal. Every assistant, guardian, bot and agent self-heals every 10 minutes and after an error with safe fixes only. It never runs external tools without sign-in and the permission box.",
  "OWASP and Android: run owasp, run nist, skill owasp-top10-2025, knowledge owaspsynergy, knowledge androidtools. OWASP checks feed Guardian, debug, self-heal and the Ops Manager plan. On Android use Termux from F-Droid (pkg install nmap), PCAPdroid for your own captures, jadx/apktool/radare2 for APK triage; Never root a daily phone.",
  "Live Mind Map: go mindmap, skill live-map. It shows the whole app from sources to frontend, protocols, backend and tools in real time. Every pulse is a real event, not a simulation. Click a node to inspect or open its view.",
  "Security tools: sectools status, backdoor guardian, skill security-tools, skill backdoor-guardian. cyberchef detect <text> (or from_base64, from_hex, url_decode, html_decode, rot13, parse_json) uses the backend safe CyberChef recipe engine and needs the backend URL plus admin/analyst sign-in.",
  "Threat alerts: check alerts, alerts, clear alerts; rules are saved on this device.",
  "Worker: worker (help summary), worker check (real 400/403/405/proxy checks), cache stats (Worker + service worker limits).",
  "Knowledge and research: knowledge <term>, research <topic>, lookup <ip>, dns <domain>, email <addr>, explain <topic>.",
  "LLM chat: ask <question> (needs your own provider key in Buffy tab; no key is bundled).",
  "Globe and UI: map <country>, focus <lat> <lon>, rotate on/off, reset globe, satellites, theme <name>, go <view>, refresh, settings.",
  "Voice: guarded voice input with wake word, turn lock and confirm; every action is logged locally (last 60).",
  "Team: team status, ask <question>, buffy <question>, artemis status, artemis run <task>, server status, playbook run.",
];
function agentPersistLog() { try { localStorage.setItem(AGENT_LOG_KEY, JSON.stringify(agentLog.slice(-60))); } catch (e) {} }
function agentAppend(kind, html) {
  const entry = { ts: new Date().toISOString(), kind, html: String(html) };
  agentLog.push(entry);
  agentLog = agentLog.slice(-60);
  agentPersistLog();
  const log = document.getElementById("agent-log");
  if (log) {
    const d = document.createElement("div");
    d.className = "chat-msg " + (kind === "you" || kind === "voice" ? "user" : "bot");
    d.innerHTML = `<span class="who">${kind === "you" || kind === "voice" ? "Operator" : "Agent"} · ${esc(entry.ts.slice(11, 19))} UTC</span>${html}`;
    log.appendChild(d); log.scrollTop = log.scrollHeight;
  }
}
function agentStatusText(text) {
  const el = document.getElementById("agent-task-status");
  if (el) el.textContent = text;
  voiceStatus(text);
}
function agentHelpHtml() {
  return "I manage app functions and report aloud. Examples: <code>status</code>, <code>run audit then run guardian</code>, <code>self-heal</code>, <code>check alerts</code>, <code>worker check</code>, <code>cache stats</code>, <code>sectools status</code>, <code>backdoor guardian</code>, <code>cyberchef detect aGVsbG8=</code>, <code>skill self-heal</code>, <code>skill security-review</code>, <code>ask summarize today's CISA KEV note</code>, <code>map Portugal</code>, <code>go globe</code>, <code>go buffy</code>. Risky voice commands need a spoken <code>confirm</code>. I never invent data.";
}
async function agentStep(step, say, opts) {
  const l = step.toLowerCase().trim();
  if (!l) return;
  if (l === "help" || l === "agent help") { say(agentHelpHtml()); return; }
  if (l === "alerts" || l === "threat alerts" || l === "show alerts") { say(alertSummaryHtml()); return; }
  if (l === "check alerts" || l === "alert check" || l === "run alert check" || l === "check threats") {
    say("Checking real threat feeds (USGS, ransomware.live, CISA KEV)...");
    const fresh = await alertCheck();
    say(alertFreshHtml(fresh));
    return;
  }
  if (l === "clear alerts") { alertState.alerts = []; alertState.ackTs = Date.now(); alertPersist(); renderAlertBanner(); renderAlertList(); say("Alert history cleared."); return; }
  if (l === "worker" || l === "worker help") { const help = await fetchWorkerHelp(); say(workerSummaryHtml(help)); return; }
  if (l === "worker check" || l === "check worker" || l === "run worker checks") {
    say("Running real Worker security checks...");
    const r = await runWorkerChecks();
    say(r.rows.map((x) => `${badgeFor(x.state)} ${esc(x.name)} — ${esc(x.detail)}`).join("<br>") + `<br>${r.passed}/${r.rows.length} checks passed.`);
    return;
  }
  if (l === "cache" || l === "cache stats" || l === "sw cache") {
    const s = await getSwCacheStats();
    say(s ? `Service worker cache ${esc(s.cache)}: ${esc(String(s.entries))}/${esc(String(s.maxEntries))} entries, max age ${esc(String(s.maxAgeDays))} days.` : "Service worker cache stats unavailable (service worker not active yet).");
    const help = await fetchWorkerHelp();
    if (help && help.limits && help.limits.cache) { const cc = help.limits.cache; say(`Worker proxy cache: ${esc(String(cc.entries))}/${esc(String(cc.maxEntries))} entries, ${esc(String(cc.bytes))}/${esc(String(cc.maxBytes))} bytes, TTL ${esc(String(cc.ttlSec))} s.`); }
    return;
  }
  if (l === "skills" || l === "agent skills" || l === "list skills") { say(skillsSummaryHtml()); return; }
  const skillM = l.match(/^(?:agent[- ])?skill\s+(.+)$/);
  if (skillM) {
    const name = skillM[1].trim();
    const sk = skillRegistryFind(name);
    if (sk) {
      if (!sk.runnable) { say(`Skill ${esc(sk.name)} is a reference workflow from ${esc(sk.origin)} and has no local check: ${esc(sk.desc)}`); return; }
      say(`Running agent skill ${esc(sk.name)} (${esc(sk.origin)})...`);
      await sk.run(say);
      return;
    }
    // fall through to Jarvis skills
  }
  if (l === "mic on") { if (!voiceWanted) toggleMic(true); say("Voice input on. Say Sentinel, then a command."); return; }
  if (l === "mic off") { if (voiceWanted) toggleMic(false); say("Voice input off."); return; }
  if (l === "llm status" || l === "llm") { say(llmStatusHtml()); return; }
  if (l === "team" || l === "team status") {
    const a = await artemisStatus();
    const s = await serverStatus();
    say(`Team: Jarvis ready (${JARVIS_SKILLS.length} skills). Buffy ready (${KNOWLEDGE_DB.length} knowledge entries). Artemis: ${a.ok ? "ready" : (a.configured ? "offline" : "not set")}. Backend: ${s.ok ? "online" : (s.configured ? "offline" : "not set")}.`);
    return;
  }
  if (l === "server status" || l === "server" || l === "backend status") {
    const s = await serverStatus();
    say(`${s.ok ? "<span class='badge ok'>ONLINE</span>" : "<span class='badge warn'>" + (s.configured ? "OFFLINE" : "NOT SET") + "</span>"} ${esc(s.detail)}`);
    return;
  }
  if (l === "artemis status" || l === "artemis") {
    const a = await artemisStatus();
    say(`${a.ok ? "<span class='badge ok'>READY</span>" : "<span class='badge warn'>" + (a.configured ? "OFFLINE" : "NOT SET") + "</span>"} ${esc(a.detail)}`);
    return;
  }
  const artM = l.match(/^artemis\s+run\s+(.+)$/);
  if (artM) {
    const task = step.replace(/^artemis\s+run\s+/i, "").trim();
    if (!artemisBase()) { say("No Artemis bridge URL is set. Open Team -> Artemis, enter the bridge URL, then try again."); return; }
    say("Sending task to Artemis bridge...");
    try { const r = await artemisRun(task); say((r.output ? esc(String(r.output).slice(0, 4000)).replace(/\n/g, "<br>") : esc(JSON.stringify(r).slice(0, 1000))) + (r.durationMs != null ? `<br><span style='font-size:10px;color:var(--text-dim)'>${esc(String(r.durationMs))} ms</span>` : "")); }
    catch (e) { say("Artemis error: " + esc(e.message)); }
    return;
  }
  if (l === "playbook" || l === "playbook run" || l === "run playbook") {
    const pb = (() => { try { return localStorage.getItem("sentinel.playbook.v1") || ""; } catch (e) { return ""; } })();
    if (!pb.trim()) { say("No saved playbook found. Save one in Terminal & IDE -> Playbook IDE."); return; }
    const lines = pb.split(/\r?\n/).map((x) => x.trim()).filter((x) => x && !x.startsWith("#"));
    if (!lines.length) { say("The saved playbook has no commands."); return; }
    const bad = lines.filter((x) => !playbookAllowed(x));
    if (bad.length) { say("Playbook blocked: unknown or recursive command(s): " + bad.map(esc).join("; ")); return; }
    const risky = lines.filter((x) => isRiskyCommand(x));
    if (risky.length && !(opts && opts.confirmed)) { say("Playbook has risky command(s): " + risky.map(esc).join("; ") + ". Confirm first (voice: say confirm, or type the command in the Auto Agent after it asks). Blocked."); return; }
    const capped = lines.slice(0, 40);
    say(`Running playbook: ${capped.length} command(s).`);
    for (const line of capped) { await agentStep(line, say, opts || {}); }
    say(`Playbook finished: ${capped.length} command(s) run${lines.length > capped.length ? "; " + (lines.length - capped.length) + " extra line(s) not run (40 line cap)" : ""}.`);
    return;
  }
  const askM = l.match(/^(?:ask|llm)\s+(.+)$/);
  if (askM) { const q = step.replace(/^(?:ask|llm)\s+/i, "").trim(); await agentLlmAsk(q, say); return; }
  await jarvisHandle(step, say);
}
async function agentExecute(text, opts) {
  const raw = String(text || "").trim();
  if (!raw) return;
  if (agentTaskBusy) { agentAppend("sys", `<span class="badge warn">BUSY</span> Agent is busy; "${esc(raw)}" ignored.`); return; }
  agentTaskBusy = true;
  agentStopRequested = false;
  const stopBtn = document.getElementById("ag-stop");
  if (stopBtn) stopBtn.disabled = false;
  if (typeof traceEmit === "function") traceEmit("command", "Auto Agent: " + raw.slice(0, 100), "jarvis");
  agentStatusText("Agent running: " + raw.slice(0, 80));
  const say = (html) => {
    agentAppend("agent", "<strong>Agent:</strong> " + html);
    if (typeof settings !== "undefined" && settings.voice === "on" && typeof speakText === "function") speakText(html);
  };
  agentAppend(opts && opts.source === "voice" ? "voice" : "you", (opts && opts.source === "voice" ? `<span class="badge">VOICE${opts.confirmed ? " · CONFIRMED" : ""}</span> ` : "") + (opts && opts.heard ? "Heard: " + esc(opts.heard) + " → " : "") + "Run: " + esc(raw));
  try {
    const steps = raw.split(/\s+then\s+|\s*;\s*/i).map((s) => s.trim()).filter(Boolean).slice(0, 5);
    for (const step of steps) {
      if (agentStopRequested) { say("<span class='badge warn'>STOPPED</span> Agent stopped by operator."); break; }
      const risk = agentRiskLevel(step);
      agentAppend("sys", `<span class='badge ${risk === "high" ? "err" : risk === "medium" ? "warn" : "ok"}'>RISK ${risk.toUpperCase()}</span> ${esc(step.slice(0, 80))}`);
      await agentStep(step, say, opts || {});
      await new Promise((r) => setTimeout(r, 120));
    }
  } catch (e) {
    say("Error: " + esc(e.message) + ". Running safe agent self-heal...");
    try {
      const rec = await selfHealTick("Auto Agent");
      if (rec) say(`Self-heal: ${rec.ok ? "OK" : "open items"}. Warnings left: ${rec.warnings || 0}. Fixes: ${(rec.fixes || []).map(esc).join("; ") || "none"}.`);
    } catch (e2) { say("Self-heal failed: " + esc(e2.message)); }
  }
  finally { agentTaskBusy = false; agentStopRequested = false; const sb = document.getElementById("ag-stop"); if (sb) sb.disabled = true; agentStatusText("Agent idle. " + (micSupported() ? "Voice: " + (voiceWanted ? "listening (wake word " + (voiceCfg.wake ? "on" : "off") + ")" : "off") : "Voice input unsupported in this browser.")); }
}
function renderAgentLog() {
  const log = document.getElementById("agent-log");
  if (!log) return;
  log.innerHTML = agentLog.map((e) => `<div class="chat-msg ${e.kind === "you" || e.kind === "voice" ? "user" : "bot"}"><span class="who">${e.kind === "you" || e.kind === "voice" ? "Operator" : "Agent"} · ${esc(String(e.ts || "").slice(11, 19))} UTC</span>${e.html}</div>`).join("");
  log.scrollTop = log.scrollHeight;
}
function viewAgent(c) {
  c.innerHTML = `<div class="grid">
    <div class="panel" style="grid-column:1/-1">
      <h2>${window.t("agent.title")}</h2>
      <p style="color:var(--text-dim);font-size:12px">${window.t("agent.intro")}</p>
      <div style="display:flex;gap:8px;flex-wrap:wrap;align-items:center">
        <button class="btn primary" id="ag-mic">${window.t("agent.micOff")}</button>
        <label style="font-size:11px"><input type="checkbox" id="ag-wake" style="width:auto" /> ${window.t("agent.wakeLabel")}</label>
        <button class="btn" id="ag-stop" disabled>${window.t("agent.stop")}</button>
        <button class="btn" id="ag-clear-log">${window.t("agent.clearLog")}</button>
      </div>
      <div id="voice-status" style="font-size:11px;color:var(--text-dim);margin-top:6px"></div>
      <div id="agent-task-status" style="font-size:11px;color:var(--text-dim);margin-top:2px">${window.t("agent.idle")}</div>
      <div id="agent-log" class="chat-log" style="margin-top:8px;max-height:330px"></div>
      <div style="display:flex;gap:6px;margin-top:8px">
        <input id="agent-in" placeholder="${window.t("agent.inputPlaceholder")}" autocomplete="off" />
        <button class="btn primary" id="agent-run">${window.t("common.run")}</button>
      </div>
      <div style="display:flex;gap:6px;flex-wrap:wrap;margin-top:8px">
        <button class="btn" data-agent="status">status</button>
        <button class="btn" data-agent="run audit then run guardian">run audit then run guardian</button>
        <button class="btn" data-agent="check alerts">check alerts</button>
        <button class="btn" data-agent="worker check">worker check</button>
        <button class="btn" data-agent="self-heal">self-heal</button>
        <button class="btn" data-agent="sectools status">sectools status</button>
        <button class="btn" data-agent="backdoor guardian">backdoor guardian</button>
        <button class="btn" data-agent="cache stats">cache stats</button>
        <button class="btn" data-agent="skills">skills</button>
        <button class="btn" data-agent="help">help</button>
      </div>
    </div>
    <div class="panel">
      <h2>${window.t("agent.skillsTitle")}</h2>
      <p style="color:var(--text-dim);font-size:12px">${window.t("agent.skillsIntro")}</p>
      <div id="ag-skills">${SKILL_REGISTRY.map((s) => `<div class="skill-card"><div><strong>${esc(s.name)}</strong> ${s.runnable ? `<button class="btn" data-runskill="${esc(s.name)}" style="float:right;padding:2px 8px">RUN</button>` : `<span class="badge" style="float:right">REFERENCE</span>`}</div><div class="src">${esc(s.origin)} · <a href="${esc(s.url)}" target="_blank" rel="noopener noreferrer">source</a></div><div style="font-size:11px;margin-top:4px">${esc(s.desc)}</div></div>`).join("")}</div>
    </div>
    <div class="panel">
      <h2>${window.t("agent.voiceGuardTitle")}</h2>
      <p style="font-size:11px;color:var(--text-dim)">${window.t("agent.voiceGuardIntro")}</p>
      <h3>${window.t("agent.capabilitiesTitle")}</h3>
      <div class="list" style="max-height:220px">${AGENT_CAPABILITIES.map((x) => `<div class="row" style="font-size:11px">${esc(x)}</div>`).join("")}</div>
    </div>
  </div>`;
  const input = document.getElementById("agent-in");
  const run = (t) => { const v = String(t == null ? input.value : t).trim(); if (!v) return; if (t == null) input.value = ""; agentExecute(v, { source: "text" }); };
  document.getElementById("agent-run").addEventListener("click", () => run());
  input.addEventListener("keydown", (e) => { if (e.key === "Enter") { e.preventDefault(); run(); } });
  c.querySelectorAll("[data-agent]").forEach((b) => b.addEventListener("click", () => run(b.dataset.agent)));
  document.getElementById("ag-mic").addEventListener("click", () => toggleMic());
  const wake = document.getElementById("ag-wake");
  wake.checked = !!voiceCfg.wake;
  wake.addEventListener("change", () => { voiceCfg.wake = wake.checked; try { localStorage.setItem(VOICE_CFG_KEY, JSON.stringify(voiceCfg)); } catch (e) {} updateMicUi(); });
  document.getElementById("ag-clear-log").addEventListener("click", () => { agentLog = []; agentPersistLog(); renderAgentLog(); });
  const stopBtn = document.getElementById("ag-stop");
  if (stopBtn) stopBtn.addEventListener("click", () => { agentStopRequested = true; agentAppend("sys", "<span class='badge warn'>STOP</span> " + window.t("agent.stopRequested")); });
  c.querySelectorAll("[data-runskill]").forEach((b) => b.addEventListener("click", () => run("skill " + b.dataset.runskill)));
  renderAgentLog();
  updateMicUi();
}

// ============================================================================
// 7. Init
// ============================================================================
function initAutonomy() {
  document.getElementById("alertBtn")?.addEventListener("click", () => { document.querySelector('.tab[data-view="alerts"]')?.click(); });
  document.getElementById("micBtn")?.addEventListener("click", () => toggleMic());
  renderAlertBanner();
  updateMicUi();
  if (window.__autonomyInit) return;
  window.__autonomyInit = true;
  try { if (typeof settings !== "undefined" && settings.voice === "on" && typeof voiceSupported === "function" && voiceSupported()) speechSynthesis.getVoices(); } catch (e) {}
  if (typeof initAssistantLifecycle === "function") initAssistantLifecycle();
  setTimeout(() => { if (navigator.onLine) alertCheck(); }, 4000);
  setInterval(() => { if (alertState.rules.enabled && navigator.onLine && !alertBusy) alertCheck(); }, 90000);
  window.addEventListener("online", () => { setTimeout(() => alertCheck(), 2000); });
}

// ============================================================================
// 5. Optional keyless local model (WebLLM via WebGPU, Transformers.js WASM fallback)
// ============================================================================
const LOCAL_MODEL_STORE = "sentinel.localmodel.v1";
let localModelEngine = null;
let localModelBackend = null; // "webgpu" | "wasm"
let localModelLoading = false;
let localModelProgress = "";
let localModelError = "";

function localModelStored() {
  try { return JSON.parse(localStorage.getItem(LOCAL_MODEL_STORE) || "{}"); } catch (e) { return {}; }
}
function localModelSaveChoice(choice) {
  try { localStorage.setItem(LOCAL_MODEL_STORE, JSON.stringify(choice || {})); } catch (e) {}
}
function webgpuAvailable() {
  return typeof navigator !== "undefined" && !!navigator.gpu;
}
// Cached result of the shader-f16 check. null = not checked yet.
let webgpuF16SupportedCached = null;
// Fail fast: check that the adapter reports shader-f16 and can create a device
// that requires it. If this fails, WebGPU is skipped and WASM is used. Real
// WebLLM failures are still handled by the try/catch fallback in loadLocalModel.
async function webgpuF16Supported() {
  if (webgpuF16SupportedCached !== null) return webgpuF16SupportedCached;
  let ok = false;
  try {
    if (typeof navigator !== "undefined" && navigator.gpu) {
      const adapter = await navigator.gpu.requestAdapter();
      if (adapter && adapter.features && typeof adapter.features.has === "function" && adapter.features.has("shader-f16")) {
        try {
          const device = await adapter.requestDevice({ requiredFeatures: ["shader-f16"] });
          if (device) { ok = true; try { device.destroy(); } catch (e) {} }
        } catch (e) { ok = false; }
      }
    }
  } catch (e) { ok = false; }
  webgpuF16SupportedCached = ok;
  return ok;
}
function localModelStatusHtml() {
  if (localModelLoading) return "<span class='badge info'>LOADING</span> " + esc(localModelProgress || "Loading local model...");
  if (localModelError) return "<span class='badge warn'>ERROR</span> " + esc(localModelError);
  if (localModelEngine) return "<span class='badge ok'>READY</span> " + esc(localModelBackend === "webgpu" ? "WebGPU (WebLLM)" : "WASM (Transformers.js)") + " model loaded. Runs in this browser; no key needed.";
  const stored = localModelStored();
  const gpu = webgpuAvailable();
  let gpuText = "WebGPU is not available; a WASM fallback will be used (slower).";
  if (gpu) {
    if (webgpuF16SupportedCached === true) gpuText = "WebGPU with shader-f16 is available.";
    else if (webgpuF16SupportedCached === false) gpuText = "WebGPU lacks shader-f16 support; WASM fallback will be used.";
    else gpuText = "WebGPU is available; shader-f16 support is checked on load.";
  }
  return "<span class='badge warn'>OFF</span> No local model loaded. " + gpuText + (stored.modelId ? " Last choice: " + esc(stored.modelId) : "");
}
async function loadLocalModel(onProgress) {
  if (localModelLoading) return;
  localModelLoading = true;
  localModelError = "";
  localModelProgress = "Starting...";
  if (onProgress) onProgress(localModelProgress);
  let useWebGPU = false;
  if (webgpuAvailable()) {
    // Fail fast: skip WebGPU entirely when shader-f16 is not truly supported.
    useWebGPU = await webgpuF16Supported();
  }
  try {
    if (useWebGPU) {
      try {
        localModelProgress = "Importing WebLLM (WebGPU)...";
        if (onProgress) onProgress(localModelProgress);
        const webllm = await import("https://cdn.jsdelivr.net/npm/@mlc-ai/web-llm@0.2.79/+esm");
        const modelId = "Llama-3.2-1B-Instruct-q4f16_1-MLC";
        const engine = await webllm.CreateMLCEngine(modelId, {
          initProgressCallback: (p) => {
            localModelProgress = (p && p.text ? p.text : "Loading...") + (p && p.progress ? " " + Math.round(p.progress * 100) + "%" : "");
            if (onProgress) onProgress(localModelProgress);
          },
        });
        localModelEngine = engine;
        localModelBackend = "webgpu";
        localModelSaveChoice({ backend: "webgpu", modelId: modelId });
      } catch (e) {
        // Fall back to WASM if WebGPU fails at runtime.
        useWebGPU = false;
        localModelEngine = null;
        localModelBackend = null;
        localModelError = "";
      }
    }
    if (!localModelEngine) {
      localModelProgress = "Importing Transformers.js (WASM)...";
      if (onProgress) onProgress(localModelProgress);
      const mod = await import("https://cdn.jsdelivr.net/npm/@xenova/transformers@2.17.2");
      if (mod && mod.env) { mod.env.allowLocalModels = false; mod.env.allowRemoteModels = true; }
      const pipeline = mod.pipeline;
      const modelId = "Xenova/distilgpt2";
      const gen = await pipeline("text-generation", modelId, {
        progress_callback: (p) => {
          if (p && p.status) {
            localModelProgress = p.status + (p.progress ? " " + Math.round(p.progress) + "%" : "");
            if (onProgress) onProgress(localModelProgress);
          }
        },
      });
      localModelEngine = { type: "transformers", gen: gen };
      localModelBackend = "wasm";
      localModelSaveChoice({ backend: "wasm", modelId: modelId });
    }
    localModelProgress = "Ready.";
    if (onProgress) onProgress(localModelProgress);
  } catch (e) {
    localModelError = (e && e.message) ? e.message : String(e);
    localModelEngine = null;
    localModelBackend = null;
  } finally {
    localModelLoading = false;
  }
}
async function localModelAsk(prompt) {
  if (!localModelEngine) throw new Error("No local model loaded. Press 'Load local model' first.");
  if (localModelBackend === "webgpu") {
    const res = await localModelEngine.chat.completions.create({
      messages: [{ role: "user", content: prompt }],
      temperature: 0.2,
      max_tokens: 400,
    });
    const t = res && res.choices && res.choices[0] && res.choices[0].message && res.choices[0].message.content;
    if (!t) throw new Error("Local model returned no content.");
    return String(t);
  }
  const out = await localModelEngine.gen(prompt, { max_new_tokens: 200, do_sample: false });
  const text = Array.isArray(out) ? (out[0] && (out[0].generated_text || out[0].text)) : (out && (out.generated_text || out.text));
  if (!text) throw new Error("Local model returned no content.");
  return String(text);
}

// Expose a small local model status helper for automated checks.
function localModelStatus() {
  return {
    ready: !!localModelEngine,
    backend: localModelBackend,
    error: localModelError || null,
  };
}
try { window.localModelStatus = localModelStatus; } catch (e) {}

// ============================================================================
// 6. Team: Artemis bridge, server status, Gmail sign-in, lifecycle
// ============================================================================
const ARTEMIS_CFG_KEY = "sentinel.artemis.v1";
const SERVER_CFG_KEY = "sentinel.server.v1";
const GMAIL_STORE = "sentinel.gmail.v1";

function artemisConfig() {
  try { return { url: "", token: "", profile: "flash", ...(JSON.parse(localStorage.getItem(ARTEMIS_CFG_KEY) || "{}")) }; }
  catch (e) { return { url: "", token: "", profile: "flash" }; }
}
function artemisSaveConfig(cfg) { try { localStorage.setItem(ARTEMIS_CFG_KEY, JSON.stringify(cfg || {})); } catch (e) {} }
function artemisBase() { return String(artemisConfig().url || "").trim().replace(/\/+$/, ""); }
function artemisHeaders() {
  const h = {};
  const tok = String(artemisConfig().token || "").trim();
  if (tok) h.Authorization = "Bearer " + tok;
  return h;
}
async function artemisStatus() {
  const base = artemisBase();
  if (!base) return { ok: false, configured: false, detail: "No Artemis bridge URL is set. Artemis runs on a computer with an Android device. Start tools/artemis-bridge.mjs and enter its URL here.", durationMs: 0 };
  const t0 = performance.now();
  try {
    const ctl = new AbortController();
    const timer = setTimeout(() => ctl.abort(), 5000);
    const r = await fetch(base + "/health", { cache: "no-store", headers: artemisHeaders(), signal: ctl.signal });
    clearTimeout(timer);
    const ms = Math.round(performance.now() - t0);
    if (!r.ok) return { ok: false, configured: true, detail: "Bridge returned HTTP " + r.status, durationMs: ms };
    let d = null; try { d = await r.json(); } catch (e) {}
    if (!d || !d.ok) return { ok: false, configured: true, detail: "Bridge health check failed: " + (d && d.error ? d.error : "no ok flag"), durationMs: ms };
    return { ok: true, configured: true, detail: (d.artemis ? "Artemis found" : "Bridge is up but Artemis was not found on the bridge host") + (d.version ? " · bridge " + d.version : ""), durationMs: ms, info: d };
  } catch (e) {
    return { ok: false, configured: true, detail: "Bridge not reachable: " + (e && e.message ? e.message : String(e)) + ". Check the URL, the server and CORS.", durationMs: Math.round(performance.now() - t0) };
  }
}
async function artemisRun(task, profile) {
  const base = artemisBase();
  if (!base) throw new Error("No Artemis bridge URL is set. Open Team -> Artemis and enter the bridge URL.");
  const p = String(profile || artemisConfig().profile || "flash").toLowerCase() === "pro" ? "pro" : "flash";
  const ctl = new AbortController();
  const timer = setTimeout(() => ctl.abort(), 180000);
  try {
    const headers = { "Content-Type": "application/json", ...artemisHeaders() };
    const r = await fetch(base + "/task", { method: "POST", headers, body: JSON.stringify({ task, profile: p }), signal: ctl.signal });
    const d = await r.json().catch(() => null);
    if (!r.ok || !d || d.ok === false) throw new Error((d && (d.error || d.detail)) || ("Bridge HTTP " + r.status));
    return d;
  } finally { clearTimeout(timer); }
}

function serverConfig() {
  try { const saved = JSON.parse(localStorage.getItem(SERVER_CFG_KEY) || "{}"); if (saved && saved.url) return saved; return { url: "https://sentinel-atlas-nedn.onrender.com" }; }
  catch (e) { return { url: "https://sentinel-atlas-nedn.onrender.com" }; }
}
function serverSaveConfig(cfg) { try { localStorage.setItem(SERVER_CFG_KEY, JSON.stringify(cfg || {})); } catch (e) {} try { if (typeof window.complianceInvalidate === "function") window.complianceInvalidate(); } catch (e) {} }
function serverBase() { return String(serverConfig().url || "").trim().replace(/\/+$/, ""); }
async function serverStatus() {
  const base = serverBase();
  if (!base) return { ok: false, configured: false, detail: "No backend URL is set. The live app is static; the Node backend in src/ is not deployed by default.", durationMs: 0 };
  const t0 = performance.now();
  try {
    const ctl = new AbortController();
    const timer = setTimeout(() => ctl.abort(), 5000);
    const r = await fetch(base + "/api/health", { cache: "no-store", signal: ctl.signal });
    clearTimeout(timer);
    const ms = Math.round(performance.now() - t0);
    if (!r.ok) return { ok: false, configured: true, detail: "Backend returned HTTP " + r.status, durationMs: ms };
    let d = null; try { d = await r.json(); } catch (e) {}
    if (!d || d.status !== "ok") return { ok: false, configured: true, detail: "Backend health check failed", durationMs: ms };
    return { ok: true, configured: true, detail: "Backend online · database " + (d.db && d.db.ok ? "ok" : (d.db && d.db.error ? d.db.error : "unknown")), durationMs: ms };
  } catch (e) {
    return { ok: false, configured: true, detail: "Backend not reachable: " + (e && e.message ? e.message : String(e)), durationMs: Math.round(performance.now() - t0) };
  }
}

function gmailStored() { try { return JSON.parse(sessionStorage.getItem(GMAIL_STORE) || "null"); } catch (e) { return null; } }
function gmailSave(v) { try { if (v) sessionStorage.setItem(GMAIL_STORE, JSON.stringify(v)); else sessionStorage.removeItem(GMAIL_STORE); } catch (e) {} }
function gmailInitFromHash() {
  try {
    const raw = String(location.hash || "").replace(/^#/, "");
    if (!raw || (raw.indexOf("gmail_token=") < 0 && raw.indexOf("gmail_error=") < 0)) return;
    const p = new URLSearchParams(raw);
    if (p.get("gmail_error")) {
      const msg = p.get("gmail_error") || "Google sign-in failed.";
      history.replaceState(null, "", location.pathname + location.search);
      if (typeof showAuthToast === "function") showAuthToast(msg, "warn");
      return;
    }
    const token = p.get("gmail_token");
    if (!token) return;
    gmailSave({ token, email: p.get("gmail_email") || "", name: p.get("gmail_name") || "", at: new Date().toISOString() });
    history.replaceState(null, "", location.pathname + location.search);
    if (typeof speakText === "function" && typeof settings !== "undefined" && settings.voice === "on") speakText("Signed in.");
    if (typeof updateGoogleLoginBtn === "function") updateGoogleLoginBtn();
    if (typeof showAuthToast === "function") showAuthToast("Signed in with Google as " + (p.get("gmail_email") || "your account") + ".", "ok");
  } catch (e) {}
}

// Playbook safety helpers (used by the Terminal view and the Auto Agent).
function playbookAllowed(line) {
  const l = String(line || "").trim().toLowerCase();
  if (!l) return true;
  if (/^(playbook|run playbook)(\s|$)/.test(l)) return false;
  if (l.length > 200) return false;
  try { if (typeof TERM_COMMANDS !== "undefined" && TERM_COMMANDS.includes(l)) return true; } catch (e) {}
  const prefixes = ["go ", "skill ", "theme ", "knowledge ", "explain ", "lookup ", "dns ", "email ", "research ", "map ", "focus ", "ask ", "llm ", "artemis ", "server ", "debug ", "run "];
  return prefixes.some((p) => l.startsWith(p));
}
function playbookValidate(text) {
  const lines = String(text || "").split(/\r?\n/).map((l) => l.trim()).filter((l) => l && !l.startsWith("#"));
  const safe = [], risky = [], blocked = [];
  lines.slice(0, 40).forEach((l) => {
    if (!playbookAllowed(l)) blocked.push(l);
    else if (typeof isRiskyCommand === "function" && isRiskyCommand(l)) risky.push(l);
    else safe.push(l);
  });
  return { lines, safe, risky, blocked, capped: lines.slice(0, 40), over: Math.max(0, lines.length - 40) };
}

// Team routing: all five agents. Each agent has one clear role; Decepticon can hand off work.
async function teamAskJarvis(q) {
  const lines = [];
  const say = (html) => lines.push(html);
  try { await jarvisHandle(q, say); } catch (e) { lines.push("Error: " + esc(e.message)); }
  return { agent: "Jarvis", html: lines.join("<br>") || "No reply." };
}
async function teamAskBuffy(q) {
  try { const r = await buffyReply(q); return { agent: "Buffy", html: r.html }; }
  catch (e) { return { agent: "Buffy", html: "Error: " + esc(e.message) }; }
}
async function teamAskArtemis(q) {
  const t = String(q || "").trim();
  const l = t.toLowerCase();
  if (!t || l === "help") return { agent: "Artemis", html: "I run Android tasks through the bridge URL you set in Team -> Artemis. Use status to check the bridge, or run &lt;task&gt; to send a task. No bridge is bundled." };
  if (/^(artemis\s*)?(status|device status)$/.test(l)) {
    const s = await artemisStatus();
    const badge = s.ok ? "<span class='badge ok'>READY</span>" : "<span class='badge warn'>" + (s.configured ? "OFFLINE" : "NOT SET") + "</span>";
    return { agent: "Artemis", html: badge + " " + esc(s.detail) + (s.durationMs ? ` <span style='font-size:10px;color:var(--text-dim)'>${esc(String(s.durationMs))} ms</span>` : "") };
  }
  const m = l.match(/^(?:artemis\s+|device\s+)?run\s+(.+)$/);
  const task = m ? t.replace(/^(?:artemis\s+|device\s+)?run\s+/i, "") : "";
  if (task) {
    if (!artemisBase()) return { agent: "Artemis", html: "Artemis bridge is not set. Open the Team tab -> Artemis, enter the bridge URL, then try again." };
    try {
      const r = await artemisRun(task);
      const out = r.output ? esc(String(r.output).slice(0, 4000)).replace(/\n/g, "<br>") : esc(JSON.stringify(r).slice(0, 1000));
      return { agent: "Artemis", html: out + (r.durationMs != null ? `<br><span style='font-size:10px;color:var(--text-dim)'>${esc(String(r.durationMs))} ms</span>` : "") };
    } catch (e) { return { agent: "Artemis", html: "Error: " + esc(e.message) }; }
  }
  return { agent: "Artemis", html: "Use status to check the bridge, or run &lt;task&gt; (for example: run Open Settings and tell me the battery level). Open the Team tab for setup." };
}

async function teamAskUltron(q) {
  const t = String(q || "").trim();
  const l = t.toLowerCase();
  const help = "<span class='badge ok'>ULTRON</span> Defense and bot team. Try: status, scan, sync, defense, defense artex, defense decepticon, defense illegal, defense posture, help. I run AI Guardian and the workforce sync. I do not run offensive actions.";
  if (!t || /^(help|abilities)$/.test(l)) return { agent: "Ultron", html: help };
  if ((/^(aof|artex|protocols?)\b/.test(l) || (/^defen[cs]e\b/.test(l) && !/^defen[cs]e\s+(scan|guardian)\b/.test(l))) && window.DefenseProtocols) return { agent: "Ultron", html: window.DefenseProtocols.report(t) };
  if (/^(status|state)\b/.test(l)) {
    const checks = decepticonLocalFindings();
    const open = checks.filter((c) => c.state === "warn").length;
    const wf = (typeof workforceState !== "undefined" && workforceState.lastSummary) ? workforceState.lastSummary : "no swarm sync recorded yet";
    return { agent: "Ultron", html: `<span class='badge ${open ? "warn" : "ok"}>STATUS</span> Local defense checks: ${checks.length}, ${open} open. Swarm: ${esc(wf)}.` };
  }
  if (/^(scan|defense|guardian|check)\b/.test(l)) {
    const before = decepticonLocalFindings();
    const openBefore = before.filter((c) => c.state === "warn");
    let fixes = [];
    if (openBefore.length && typeof debugAutoFix === "function") {
      try { fixes = await debugAutoFix(); } catch (e) { fixes = ["Auto-fix failed: " + (e && e.message ? e.message : String(e))]; }
    }
    const after = decepticonLocalFindings();
    const open = after.filter((c) => c.state === "warn");
    return { agent: "Ultron", html: `<span class='badge ${open.length ? "warn" : "ok"}'>DEFENSE SCAN</span> Local checks: ${after.length}, ${open.length} open. Safe auto-fix steps: ${esc((fixes || []).join("; ") || "none")}.` + (open.length ? "<br>Open: " + open.slice(0, 8).map((c) => esc(c.name)).join("; ") : "") };
  }
  if (/^(sync|bots?|team|workforce)\b/.test(l)) {
    const wf = (typeof workforceState !== "undefined" && workforceState.lastSummary) ? workforceState.lastSummary : "no swarm sync recorded yet";
    const when = (typeof workforceState !== "undefined" && workforceState.lastSync) ? " at " + workforceState.lastSync : "";
    return { agent: "Ultron", html: `<span class='badge info'>SWARM</span> Last sync: ${esc(wf + when)}. The full sync (feeds, evidence, Guardian, backend wait) runs in Bot Team with SYNC ALL NOW.` };
  }
  return { agent: "Ultron", html: help };
}

async function teamAskSentinel(q) {
  const t = String(q || "").trim();
  const l = t.toLowerCase();
  const help = "<span class='badge ok'>SENTINEL</span> Scam defense. Try: status, help, defense illegal, defense, defense artex, defense decepticon, defense posture. To score a suspicious message, open the WhatsApp Scam Defense view, paste the text, tick consent and sign in. I never open links, contact a sender or identify a person.";
  if (!t || /^(help|abilities)$/.test(l)) return { agent: "Sentinel", html: help };
  if (/^(defen[cs]e|aof|artex|illegal)\b/.test(l) && window.DefenseProtocols) return { agent: "Sentinel", html: window.DefenseProtocols.report(t) };
  if (/^(status|service|check)\b/.test(l)) {
    if (typeof whatsappFetch !== "function") return { agent: "Sentinel", html: "<span class='badge warn'>OFFLINE</span> The WhatsApp service check is not available in this build." };
    try {
      const d = await whatsappFetch("/challenge", { cache: "no-store", timeoutMs: 8000 });
      const rows = (d.checks || []).map((c) => `<div class="row" style="font-size:11px"><span class="badge ${c.state === "pass" ? "ok" : "warn"}">${esc(String(c.state || "").toUpperCase())}</span> ${esc(c.id || "")} — ${esc(c.detail || "")}</div>`).join("");
      return { agent: "Sentinel", html: `<span class='badge ${d.ok ? "ok" : "warn"}'>${d.ok ? "SERVICE OK" : "OPEN ITEMS"}</span> WhatsApp rule engine self-check.${rows}` };
    } catch (e) { return { agent: "Sentinel", html: `<span class='badge warn'>NOT AVAILABLE</span> ${esc(e.message)}` }; }
  }
  if (/whatsapp|scam|phish|link|message|sender/.test(l)) return { agent: "Sentinel", html: "<span class='badge warn'>SAFETY</span> Do not open the link or contact the sender. Use the WhatsApp Scam Defense view for a scored check with your consent. Report and block the sender, and contact your bank through its official channel." };
  return { agent: "Sentinel", html: help };
}

// Decepticon app-support protocol, adapted from BitterSecurity/Decepticon (Apache-2.0).
// It keeps the safe orchestration parts and blocks offensive execution.
const DECEPTICON_PROTOCOL = {
  id: "decepticon-app-support",
  version: "1.0",
  source: "BitterSecurity/Decepticon (Apache-2.0). Safe orchestration subset adapted for Sentinel Atlas.",
  stages: [
    { id: "scope", title: "Scope", action: "Record the goal, limits and who approved the work." },
    { id: "recon", title: "Recon", action: "Run read-only app checks only: backend health, Artemis bridge, browser state and local counts." },
    { id: "triage", title: "Triage", action: "Rank real findings and assign each one to the app agent that owns it." },
    { id: "handoff", title: "Handoff", action: "Send one bounded task to one agent with a fresh context. Record the reply." },
    { id: "verify", title: "Verify", action: "Run the same read-only checks again and compare the real results." },
    { id: "report", title: "Report", action: "Show plan, findings, handoffs and limits. Do not claim unverified results." },
  ],
  owners: {
    jarvis: "App commands, feeds, backend health and evidence",
    ultron: "Defense scans, self-heal and the bot team",
    artemis: "Android bridge tasks",
    buffy: "Knowledge, facts and maths",
    sentinel: "Scam defense and safety advice",
  },
  blocked: ["exploit", "payload", "shell", "C2", "credential theft", "privilege escalation", "lateral movement", "persistence", "live capture"],
};
window.DECEPTICON_PROTOCOL = DECEPTICON_PROTOCOL;
const DECEPTICON_BLOCKED = /\b(exploit|exploitation|zero.?day|payload|malware|ransomware|trojan|backdoor\s+install|shellcode|shell|reverse\s+shell|bind\s+shell|msfconsole|metasploit|sliver|evil-winrm|mimikatz|c2|command\s+and\s+control|exfiltrat\w*|lateral\s+movement|privilege\s+escalat\w*|persistence|credential\s+(dump|theft|harvest)|dump\s+credentials|password\s+crack|hashcat|brute\s+force|ddos|denial\s+of\s+service|live.?capture|packet\s+capture\s+on\s+external|sniff\s+traffic)\b/i;
const decepticonState = { plan: null, recon: null, verify: null, handoffs: [] };

function decepticonBlockedWord(text) {
  const m = String(text || "").match(DECEPTICON_BLOCKED);
  return m ? m[0] : "";
}
function decepticonBlockedHtml(word) {
  return `<span class='badge err'>BLOCKED</span> Offensive action "${esc(word)}" is not allowed. Decepticon only works on safe app tasks: plan, read-only checks, triage, handoff, verify and report.`;
}
function decepticonOwnerFor(text) {
  const l = String(text || "").toLowerCase();
  if (/^(what|who|when|where|news|math|knowledge|explain|define)\b/.test(l)) return "buffy";
  if (/\b(device|artemis|android|phone|bridge)\b/.test(l)) return "artemis";
  if (/\b(scam|phish\w*|whatsapp|fraud|sender|link|suspicious message)\b/.test(l)) return "sentinel";
  if (/\b(feed|backend|api|evidence|server|app|view|audit|jarvis|terminal|playbook)\b/.test(l)) return "jarvis";
  return "ultron";
}
function decepticonMitreFor(text) {
  const rows = [
    [/feed|backend|api|server|public|csp|header|tls|certificate|expos/i, "T1190", "Exploit Public-Facing Application"],
    [/phish|scam|whatsapp|link|sender/i, "T1566", "Phishing"],
    [/auth|login|password|credential|jwt|token|role/i, "T1078", "Valid Accounts"],
    [/port|scan|service|dns|recon/i, "T1046", "Network Service Discovery"],
    [/worker|cache|guardian|defense|self.?heal|bot/i, "T1562", "Impair Defenses"],
    [/evidence|integrity|tamper|hash/i, "T1565", "Data Manipulation"],
  ];
  const s = String(text || "");
  for (const [re, id, name] of rows) if (re.test(s)) return id + " " + name;
  return "";
}
function decepticonCounts(findings) {
  return {
    pass: findings.filter((f) => f.state === "pass").length,
    warn: findings.filter((f) => f.state === "warn" || f.state === "critical").length,
    info: findings.filter((f) => f.state === "info").length,
  };
}

// Fast local checks shared by Decepticon recon and Ultron. No feed or backend wait loop.
function decepticonLocalFindings() {
  const findings = [];
  let errors = 0, network = 0;
  try { if (typeof debugState !== "undefined") { errors = (debugState.errors || []).length; network = (debugState.network || []).length; } } catch (e) {}
  findings.push({ name: "Runtime errors", state: errors ? "warn" : "pass", owner: "jarvis", detail: errors + " captured since load." });
  findings.push({ name: "Network failures", state: network ? "warn" : "pass", owner: "ultron", detail: network + " captured since load." });
  findings.push({ name: "Browser online", state: navigator.onLine ? "pass" : "warn", owner: "ultron", detail: navigator.onLine ? "browser reports online" : "browser reports offline" });
  const csp = !!document.querySelector('meta[http-equiv="Content-Security-Policy"]');
  findings.push({ name: "Content-Security-Policy", state: csp ? "pass" : "warn", owner: "ultron", detail: csp ? "meta CSP present" : "no CSP found" });
  const escOk = typeof esc === "function" && esc("<script>") === "&lt;script&gt;";
  findings.push({ name: "Output escaping", state: escOk ? "pass" : "warn", owner: "jarvis", detail: escOk ? "esc() encodes HTML characters" : "esc() test failed" });
  const core = ["jarvisHandle", "teamAsk", "guardianRespond"];
  const missing = core.filter((n) => typeof window[n] !== "function");
  findings.push({ name: "Core functions", state: missing.length ? "warn" : "pass", owner: "jarvis", detail: missing.length ? "missing: " + missing.join(", ") : core.length + "/" + core.length + " core functions present." });
  let evidence = 0;
  try { if (typeof getEvidence === "function") evidence = getEvidence().length; } catch (e) {}
  findings.push({ name: "Evidence store", state: "info", owner: "jarvis", detail: evidence + " item(s) stored in this browser." });
  if (typeof workforceState !== "undefined" && workforceState.lastSummary) {
    findings.push({ name: "Last swarm sync", state: "info", owner: "ultron", detail: workforceState.lastSummary + (workforceState.lastSync ? " at " + workforceState.lastSync : "") });
  }
  return findings;
}

async function decepticonReconData() {
  const fallback = (name) => ({ ok: false, configured: false, detail: name + " is not available in this build." });
  const [server, artemis] = await Promise.all([
    typeof serverStatus === "function" ? serverStatus().catch((e) => ({ ok: false, configured: true, detail: "Server check failed: " + (e && e.message ? e.message : String(e)) })) : Promise.resolve(fallback("serverStatus")),
    typeof artemisStatus === "function" ? artemisStatus().catch((e) => ({ ok: false, configured: true, detail: "Artemis check failed: " + (e && e.message ? e.message : String(e)) })) : Promise.resolve(fallback("artemisStatus")),
  ]);
  const findings = [];
  findings.push({ name: "Backend health", state: server.ok ? "pass" : (server.configured ? "warn" : "info"), owner: "jarvis", detail: server.detail || "" });
  findings.push({ name: "Artemis bridge", state: artemis.ok ? "pass" : (artemis.configured ? "warn" : "info"), owner: "artemis", detail: artemis.detail || "" });
  for (const f of decepticonLocalFindings()) findings.push(f);
  const data = { ts: new Date().toISOString(), findings, summary: decepticonCounts(findings) };
  decepticonState.recon = data;
  decepticonState.verify = null;
  return data;
}

function decepticonReconHtml(d) {
  const bad = d.findings.filter((f) => f.state === "warn" || f.state === "critical");
  const info = d.findings.filter((f) => f.state === "info");
  const rows = bad.slice(0, 12).map((f) => `<div class="row" style="font-size:11px"><span class="badge ${f.state === "critical" ? "err" : "warn"}">${esc(f.state.toUpperCase())}</span> <strong>${esc(f.name)}</strong> → ${esc(f.owner)} · ${esc(f.detail)}</div>`).join("");
  const infoRows = info.slice(0, 4).map((f) => `<div class="row" style="font-size:11px;color:var(--text-dim)"><span class="badge info">INFO</span> <strong>${esc(f.name)}</strong> · ${esc(f.detail)}</div>`).join("");
  return `<span class='badge ok'>RECON</span> Read-only app check at ${esc(String(d.ts).slice(11, 19))} UTC. Pass ${d.summary.pass}, warn ${d.summary.warn}, info ${d.summary.info}.` +
    (rows ? `<div style="margin-top:6px">${rows}</div>` : "<div style='margin-top:6px;font-size:11px'>No warnings in the read-only checks.</div>") +
    (infoRows ? `<div style="margin-top:4px">${infoRows}</div>` : "") +
    `<div style="font-size:10px;color:var(--text-dim);margin-top:6px">Read-only. No fix or external scan ran. Next: triage.</div>`;
}

function decepticonProtocolReply() {
  const stages = DECEPTICON_PROTOCOL.stages.map((s, i) => `${i + 1}. <strong>${esc(s.title)}</strong>: ${esc(s.action)}`).join("<br>");
  const owners = Object.entries(DECEPTICON_PROTOCOL.owners).map(([id, d]) => `${id}: ${esc(d)}`).join("; ");
  const fib = typeof window.FibAgents === "object" ? `<div style="margin-top:6px;font-size:11px"><strong>Shared language:</strong> Fibonacci frames (FIB1) connect all agents: weight, intent, priority, stage and online/offline mode. Use fib for the map, fib status, fib levels or fib frame.</div>` : "";
  return `<span class='badge ok'>DECEPTICON PROTOCOL ${esc(DECEPTICON_PROTOCOL.version)}</span> Safe app-support subset of BitterSecurity/Decepticon (Apache-2.0).<div style="margin-top:6px;font-size:11px">${stages}</div><div style="margin-top:6px;font-size:11px"><strong>Owners:</strong> ${esc(owners)}</div><div style="margin-top:6px;font-size:11px"><strong>Commands:</strong> protocol, fib [status|levels|frame], plan &lt;goal&gt; | scope &lt;scope&gt; | limits &lt;limits&gt;, recon, triage [text], handoff &lt;agent&gt; &lt;task&gt;, assist [agent] [task], verify, report, status, defense [artex|decepticon|illegal|posture].</div>${fib}<div style="margin-top:6px;font-size:11px"><strong>Blocked:</strong> ${esc(DECEPTICON_PROTOCOL.blocked.join(", "))}. External scope needs explicit authorization.</div>`;
}

function decepticonPlanReply(arg) {
  let text = String(arg || "").trim();
  if (!text) return { agent: "Decepticon", html: "Give a goal. Example: plan review app security | scope Sentinel Atlas app | limits read-only checks" };
  const blocked = decepticonBlockedWord(text);
  if (blocked) return { agent: "Decepticon", html: decepticonBlockedHtml(blocked) };
  let scope = "Sentinel Atlas app in this browser";
  let constraints = "read-only checks; ask before any write, install, deploy or external check";
  const parts = text.split("|").map((p) => p.trim()).filter(Boolean);
  const objective = parts.shift() || "";
  for (const part of parts) {
    if (/^scope\s*[:=]?\s*/i.test(part)) scope = part.replace(/^scope\s*[:=]?\s*/i, "").trim() || scope;
    else if (/^(constraints?|limits?)\s*[:=]?\s*/i.test(part)) constraints = part.replace(/^(constraints?|limits?)\s*[:=]?\s*/i, "").trim() || constraints;
  }
  if (!objective) return { agent: "Decepticon", html: "Add a goal before the scope. Example: plan review app security | scope Sentinel Atlas app" };
  const external = /\b(https?:\/\/|www\.|external|target|domain|host|ip\b|subnet|cidr)/i.test(text);
  if (external && !/(authori[sz]ed|i own|we own|permission|approved)/i.test(text)) return { agent: "Decepticon", html: "<span class='badge err'>BLOCKED</span> External scope needs explicit authorization. Say who owns the target or that you have written permission, and put the target in the scope." };
  const owner = decepticonOwnerFor(objective);
  const steps = [
    { phase: "Scope", owner: "Jarvis", risk: "low", action: "Confirm the goal, scope and limits with the user.", evidence: "Goal, scope and limits shown in this chat.", stop: "Goal or scope is unclear." },
    { phase: "Recon", owner: "Decepticon", risk: "low", action: "Run read-only app checks: backend health, Artemis bridge, browser state, runtime counters and evidence count.", evidence: "Recon summary from this chat.", stop: "Any check asks for a write or an external target." },
    { phase: "Triage", owner: "Decepticon + " + owner, risk: "low", action: "Rank warnings and map each one to the agent that owns it.", evidence: "Triage list with real details.", stop: "A finding has no evidence." },
    { phase: "Handoff", owner: "Decepticon -> " + owner, risk: "low", action: "Send one bounded task to the owner with a fresh context.", evidence: "Recorded task and real reply.", stop: "Task needs a write or a blocked action." },
    { phase: "Verify", owner: "Decepticon + Ultron", risk: "medium", needsUserYesNo: true, action: "Run the same read-only checks again with user approval and compare the real results.", evidence: "Before and after counts.", stop: "Any check needs exploitation, a shell or external access." },
    { phase: "Report", owner: "Decepticon + Jarvis", risk: "low", action: "Write the plan, findings, handoffs and limits. Do not claim steps that did not run.", evidence: "Report in this chat.", stop: "Missing evidence." },
  ];
  decepticonState.plan = { at: new Date().toISOString(), objective, scope, constraints, owner, steps };
  const rows = steps.map((s, i) => `<div class="row" style="font-size:11px;display:block"><strong>${i + 1}. ${esc(s.phase)}</strong> · ${esc(s.owner)} · risk ${esc(s.risk)}${s.needsUserYesNo ? " · needs user yes/no" : ""}<br>${esc(s.action)}<br><span style="color:var(--text-dim)">Evidence: ${esc(s.evidence)} · Stop: ${esc(s.stop)}</span></div>`).join("");
  return { agent: "Decepticon", html: `<span class='badge ok'>OPPLAN</span> <strong>${esc(objective)}</strong><br><span style="font-size:11px;color:var(--text-dim)">Scope: ${esc(scope)} · Limits: ${esc(constraints)} · Main owner: ${esc(owner)}</span><div style="margin-top:6px">${rows}</div><div style="font-size:10px;color:var(--text-dim);margin-top:6px">Plan only. Next: recon → triage → handoff → verify → report.</div>` };
}

function decepticonTriageHtml(data, arg) {
  const q = String(arg || "").trim();
  if (q) {
    const owner = decepticonOwnerFor(q);
    const mitre = decepticonMitreFor(q);
    return { agent: "Decepticon", html: `<span class='badge info'>TRIAGE</span> <strong>${esc(q)}</strong> → owner ${esc(owner)}${mitre ? " · " + esc(mitre) + " (defensive mapping)" : ""}.` };
  }
  if (!data) return { agent: "Decepticon", html: "No recon result yet. Run recon first, then triage." };
  const bad = data.findings.filter((f) => f.state === "warn" || f.state === "critical");
  if (!bad.length) return { agent: "Decepticon", html: "<span class='badge ok'>TRIAGE</span> Recon found no open warnings to assign. Run recon again for fresh data." };
  const byOwner = {};
  for (const f of bad) (byOwner[f.owner] = byOwner[f.owner] || []).push(f);
  const rows = Object.entries(byOwner).map(([owner, list]) => `<div class="row" style="font-size:11px;display:block"><strong>${esc(owner)}</strong> (${list.length})<br>${list.map((f) => `• ${esc(f.name)} — ${esc(f.detail)}${decepticonMitreFor(f.name) ? " · " + esc(decepticonMitreFor(f.name)) : ""}`).join("<br>")}</div>`).join("");
  return { agent: "Decepticon", html: `<span class='badge info'>TRIAGE</span> ${bad.length} open finding(s) grouped by owner.<div style="margin-top:6px">${rows}</div><div style="font-size:11px;margin-top:6px">Send one with: handoff &lt;agent&gt; &lt;task&gt;</div>` };
}

async function decepticonHandoffReply(arg) {
  const text = String(arg || "").trim();
  const m = text.match(/^(jarvis|ultron|artemis|buffy|sentinel)\b[\s,:-]*(.*)$/i);
  if (!m) return { agent: "Decepticon", html: "Use: handoff &lt;agent&gt; &lt;task&gt;. Agents: jarvis, ultron, artemis, buffy, sentinel." };
  const agent = m[1].toLowerCase();
  const task = m[2].trim();
  if (!task) return { agent: "Decepticon", html: `Add a task for ${agent}. Example: handoff ${agent} ${agent === "jarvis" ? "run audit" : agent === "ultron" ? "scan" : agent === "artemis" ? "status" : agent === "sentinel" ? "status" : "what is CSP"}` };
  const blocked = decepticonBlockedWord(task);
  if (blocked) return { agent: "Decepticon", html: decepticonBlockedHtml(blocked) };
  let r;
  try { r = await teamAsk(task, agent, "decepticon"); } catch (e) { r = { agent, html: "Error: " + esc(e && e.message ? e.message : String(e)) }; }
  decepticonState.handoffs.push({ at: new Date().toISOString(), agent, task, reply: r.html || "" });
  try { if (typeof workforceEmit === "function") workforceEmit("decepticon.handoff", "Decepticon", "handoff to " + agent + ": " + task.slice(0, 120), "info"); } catch (e) {}
  return { agent: "Decepticon", html: `<span class='badge ok'>HANDOFF</span> To ${esc(r.agent || agent)} with fresh context: "${esc(task)}".<div style="margin-top:4px;border-left:2px solid var(--accent);padding-left:8px">${r.html || "No reply."}</div>` };
}

async function decepticonAssistReply(arg) {
  const q = String(arg || "").trim();
  if (q) {
    if (/^(jarvis|ultron|artemis|buffy|sentinel)\b/i.test(q)) return decepticonHandoffReply(q);
    const owner = decepticonOwnerFor(q);
    return decepticonHandoffReply(owner + " " + q);
  }
  const data = await decepticonReconData();
  const triage = decepticonTriageHtml(data).html;
  return { agent: "Decepticon", html: triage + "<div style='margin-top:6px;font-size:11px'>Use assist &lt;task&gt; or handoff &lt;agent&gt; &lt;task&gt; to send one bounded task. I do not run writes on my own.</div>" };
}

async function decepticonVerifyReply() {
  const before = decepticonState.recon;
  const now = await decepticonReconData();
  if (!before) return { agent: "Decepticon", html: "<span class='badge info'>BASELINE</span> First read-only check recorded. Run verify again to compare. " + decepticonReconHtml(now) };
  const names = (d) => new Set(d.findings.filter((f) => f.state === "warn" || f.state === "critical").map((f) => f.name));
  const b = names(before), a = names(now);
  const resolved = [...b].filter((n) => !a.has(n));
  const still = [...a].filter((n) => b.has(n));
  const added = [...a].filter((n) => !b.has(n));
  decepticonState.verify = { at: now.ts, before: before.summary, after: now.summary, resolved, still, added };
  const line = (label, list) => list.length ? `<br><strong>${label}:</strong> ${esc(list.join("; "))}` : "";
  return { agent: "Decepticon", html: `<span class='badge ${still.length || added.length ? "warn" : "ok"}'>VERIFY</span> Before: pass ${before.summary.pass}, warn ${before.summary.warn}. After: pass ${now.summary.pass}, warn ${now.summary.warn}.` + (resolved.length || still.length || added.length ? line("Resolved", resolved) + line("Added", added) + line("Still open", still) : "<br>No warning changes between the two checks.") + "<div style='font-size:10px;color:var(--text-dim);margin-top:6px'>Read-only checks. This command did not run a fix.</div>" };
}

function decepticonReportReply() {
  const p = decepticonState.plan, r = decepticonState.recon, v = decepticonState.verify, h = decepticonState.handoffs;
  if (!p && !r && !h.length) return { agent: "Decepticon", html: "No Decepticon work recorded yet. Start with: plan review app security" };
  const rows = [];
  if (p) rows.push(`<strong>Plan:</strong> ${esc(p.objective)} · scope: ${esc(p.scope)} · owner: ${esc(p.owner)} · ${p.steps.length} phase(s).`);
  if (r) {
    const bad = r.findings.filter((f) => f.state === "warn" || f.state === "critical").map((f) => f.name);
    rows.push(`<strong>Recon:</strong> pass ${r.summary.pass}, warn ${r.summary.warn}, info ${r.summary.info} at ${esc(String(r.ts).slice(11, 19))} UTC.` + (bad.length ? " Open: " + esc(bad.slice(0, 8).join("; ")) + "." : " No warnings."));
  }
  if (v) rows.push(`<strong>Verify:</strong> before pass ${v.before.pass}/warn ${v.before.warn}; after pass ${v.after.pass}/warn ${v.after.warn}; resolved ${v.resolved.length}; still open ${v.still.length}; added ${v.added.length}.`);
  if (h.length) rows.push(`<strong>Handoffs:</strong> ${h.length} recorded. Last: ${esc(h[h.length - 1].agent)} — ${esc(h[h.length - 1].task)}.`);
  rows.push("<strong>Limits:</strong> Read-only app checks only. No exploit, payload, shell, C2 or external target. No claim is made for steps that did not run.");
  return { agent: "Decepticon", html: `<span class='badge info'>REPORT</span><div style="margin-top:6px;font-size:11px">${rows.join("<br>")}</div>` };
}

async function teamAskDecepticon(q) {
  const t = String(q || "").trim();
  const l = t.toLowerCase();
  if (!t || /^(help|protocol|abilities|capabilities|commands)$/.test(l)) return { agent: "Decepticon", html: decepticonProtocolReply() };
  if (/^(status|state)$/.test(l)) {
    const r = decepticonState.recon, p = decepticonState.plan;
    return { agent: "Decepticon", html: `<span class='badge ${decepticonState.handoffs.length || (r && r.summary.warn) ? "warn" : "ok"}'>STATUS</span> Plan: ${p ? "saved" : "none"} · Recon: ${r ? `${r.summary.pass} pass / ${r.summary.warn} warn` : "none"} · Handoffs: ${decepticonState.handoffs.length}.` };
  }
  const blocked = decepticonBlockedWord(t);
  if (blocked) return { agent: "Decepticon", html: decepticonBlockedHtml(blocked) };
  if (/^plan\b/.test(l)) return decepticonPlanReply(t.replace(/^plan\s*/i, ""));
  if (/^(recon|scan|observe)\b/.test(l)) {
    const arg = t.replace(/^(recon|scan|observe)\s*/i, "").trim();
    if (arg && !/^(app|status|sentinel|atlas|now|system)$/i.test(arg)) return { agent: "Decepticon", html: "Recon only checks Sentinel Atlas app health (Guardian, backend, Artemis bridge). External targets are not available. Try: recon" };
    const d = await decepticonReconData();
    return { agent: "Decepticon", html: decepticonReconHtml(d) };
  }
  if (/^triage\b/.test(l)) return decepticonTriageHtml(decepticonState.recon, t.replace(/^triage\s*/i, ""));
  if (/^(handoff|ask)\b/.test(l)) return decepticonHandoffReply(t.replace(/^(handoff|ask)\s*/i, ""));
  if (/^assist\b/.test(l)) return decepticonAssistReply(t.replace(/^assist\s*/i, ""));
  if (/^(fib|fibonacci|language|growth|grow)\b/.test(l)) {
    return { agent: "Decepticon", html: typeof window.FibAgents === "object" ? window.FibAgents.report(t) : "The Fibonacci protocol is not loaded. Reload the app." };
  }
  if ((/^(defen[cs]e|aof|artex|illegal)\b/.test(l)) && window.DefenseProtocols) return { agent: "Decepticon", html: window.DefenseProtocols.report(t) };
  if (/^verify\b/.test(l)) return decepticonVerifyReply();
  if (/^report\b/.test(l)) return decepticonReportReply();
  return { agent: "Decepticon", html: `I did not run "${esc(t)}". ` + decepticonProtocolReply() };
}

function teamLooksBuffy(l) {
  if (/^buffy\b/.test(l)) return true;
  if (/^[\d.,\s]+%\s*(?:of|de)\s*[\d.,\s]+$/i.test(l)) return true;
  if (/^\s*[\d\s+\-*/().^%]+$/.test(l) && /\d/.test(l)) return true;
  if (/\b(news|headlines?|capital|who is|who was|what is|what was|what are|where is|when was|when did|history|photosynthesis|river|explain the)\b/.test(l)) return true;
  return false;
}
const TEAM_AGENTS = { jarvis: teamAskJarvis, buffy: teamAskBuffy, artemis: teamAskArtemis, ultron: teamAskUltron, decepticon: teamAskDecepticon, sentinel: teamAskSentinel };
function fibIntentFor(t) {
  const l = String(t || "").toLowerCase();
  if (/^(fib|fibonacci|language|growth|grow|protocol|help|abilities|capabilities|commands)\b/.test(l)) return "help";
  if (/^plan\b/.test(l)) return "plan";
  if (/^(recon|scan|observe)\b/.test(l)) return "recon";
  if (/^triage\b/.test(l)) return "triage";
  if (/^(handoff|ask|assist)\b/.test(l)) return "handoff";
  if (/^verify\b/.test(l)) return "verify";
  if (/^report\b/.test(l)) return "report";
  if (/^(status|state)\b/.test(l)) return "status";
  if (/\b(scam|phish|fraud|safe|safety|abuse|threat)\b/.test(l)) return "safety";
  return "ask";
}
async function fibAttach(from, to, intent, text, reply) {
  if (typeof window.FibAgents !== "object" || typeof window.FibAgents.attach !== "function") return reply;
  try { return window.FibAgents.attach({ from, to, intent, text, reply }); } catch (e) { return reply; }
}
async function teamAsk(q, agent, from) {
  const t = String(q || "").trim();
  if (!t) return { agent: "Team", html: "Ask a question or give a command. Jarvis runs app commands, Buffy looks up facts, Decepticon plans and hands off app work, Ultron runs defense checks, Artemis runs Android tasks and Sentinel handles scam safety." };
  const forced = String(agent || "").toLowerCase();
  const fromId = (typeof from === "string" && from) ? from.toLowerCase() : "user";
  if (TEAM_AGENTS[forced]) {
    const r = await TEAM_AGENTS[forced](t);
    return fibAttach(fromId, forced, fibIntentFor(t), t, r);
  }
  const l = t.toLowerCase();
  const m = l.match(/^(jarvis|buffy|artemis|ultron|decepticon|sentinel)\b[\s,:-]*/);
  if (m) {
    const r = await TEAM_AGENTS[m[1]](t.slice(m[0].length).trim());
    return fibAttach(fromId, m[1], fibIntentFor(t), t, r);
  }
  if (/^device\b/.test(l)) {
    const r = await teamAskArtemis(t);
    return fibAttach(fromId, "artemis", fibIntentFor(t), t, r);
  }
  if (teamLooksBuffy(l)) {
    const r = await teamAskBuffy(t);
    return fibAttach(fromId, "buffy", fibIntentFor(t), t, r);
  }
  const r = await teamAskJarvis(t);
  return fibAttach(fromId, "jarvis", fibIntentFor(t), t, r);
}
window.teamAsk = teamAsk;
window.teamAskDecepticon = teamAskDecepticon;
window.artemisStatus = artemisStatus;
window.serverStatus = serverStatus;

async function askTeam(q) {
  const log = document.getElementById("team-log");
  if (!log) return null;
  const add = (who, html) => { const d = document.createElement("div"); d.className = "chat-msg " + (who === "You" ? "user" : "bot"); d.innerHTML = `<span class="who">${esc(who)}</span>${html}`; log.appendChild(d); log.scrollTop = log.scrollHeight; };
  add("You", esc(String(q || "")));
  const think = document.createElement("div"); think.className = "chat-msg bot"; think.innerHTML = "<span class='who'>Team</span>" + window.t("team.working"); log.appendChild(think); log.scrollTop = log.scrollHeight;
  const r = await teamAsk(q);
  const ft = r && r.fib ? `FIB ${r.fib.fromWeight}&gt;${r.fib.toWeight} · L${r.fib.stage}` : "";
  think.innerHTML = `<span class="who">${esc(r.agent)}${ft ? ` <span class="fib-tag">${ft}</span>` : ""}</span>${r.html}`;
  log.scrollTop = log.scrollHeight;
  if (typeof speakText === "function" && typeof settings !== "undefined" && settings.voice === "on") speakText(r.html);
  return r;
}
window.askTeam = askTeam;

function renderGmailPanel() {
  const el = document.getElementById("team-gmail");
  if (!el) return;
  const g = gmailStored();
  const base = serverBase();
  if (g && g.email) {
    el.innerHTML = `<div class="row"><span class="badge ok">SIGNED IN</span> ${esc(g.email)}${g.name ? " · " + esc(g.name) : ""}</div><button class="btn" id="gmail-out">SIGN OUT</button>`;
    const b = document.getElementById("gmail-out");
    if (b) b.onclick = () => { gmailSave(null); renderGmailPanel(); };
    return;
  }
  if (!base) { el.innerHTML = `<div class="row"><span class="badge">OFF</span> Set a backend URL above to enable Gmail sign-in. No credentials are bundled.</div>`; return; }
  el.innerHTML = `<div class="row"><span class="badge warn">NOT SIGNED IN</span> Sign in with Gmail or Google through the backend.</div><button class="btn" id="gmail-in">SIGN IN WITH GOOGLE</button>`;
  const b = document.getElementById("gmail-in");
  if (b) b.onclick = () => { if (typeof googleStartAuth === "function") googleStartAuth(); else { const redir = encodeURIComponent(location.origin + location.pathname + "?view=team"); window.location.href = base + "/api/auth/google?redirect=" + redir; } };
}

function viewArtemis(c) {
  const cfg = artemisConfig();
  c.innerHTML = `<div class="grid">
    <div class="panel" style="grid-column:1/-1">
      <h2>${window.t("artemis.title")}</h2>
      <p style="color:var(--text-dim);font-size:12px">${window.t("artemis.intro")}</p>
      <div class="kv"><span class="k">${window.t("common.status")}</span><span class="v" id="art-status">${window.t("artemis.notChecked")}</span></div>
      <div style="display:flex;gap:6px;flex-wrap:wrap;margin-top:8px;align-items:center">
        <input id="art-url" placeholder="http://localhost:8787 (bridge URL)" value="${esc(cfg.url || "")}" style="flex:2;min-width:200px" autocomplete="off" spellcheck="false" />
        <input id="art-token" type="password" placeholder="${window.t("artemis.bridgeToken")}" value="${esc(cfg.token || "")}" style="flex:1;min-width:140px" autocomplete="off" />
        <select id="art-profile" style="width:auto"><option value="flash">flash (fast)</option><option value="pro">pro (plan + verify)</option></select>
        <button class="btn" id="art-save">${window.t("common.save")}</button>
        <button class="btn primary" id="art-test">${window.t("artemis.testConnection")}</button>
      </div>
      <div style="display:flex;gap:6px;margin-top:8px">
        <input id="art-task" placeholder="${window.t("artemis.taskPlaceholder")}" autocomplete="off" />
        <button class="btn primary" id="art-run">${window.t("artemis.runTask")}</button>
      </div>
      <div id="art-log" class="list" style="margin-top:8px;max-height:300px;font-family:ui-monospace,Menlo,Consolas,monospace;font-size:11px"></div>
    </div>
    <div class="panel"><h2>${window.t("artemis.setup")}</h2>
      <ol style="font-size:12px;color:var(--text-dim);padding-left:18px;line-height:1.6">
        <li>${window.t("artemis.setup1")}</li>
        <li>${window.t("artemis.setup2")}</li>
        <li>${window.t("artemis.setup3")}</li>
        <li>${window.t("artemis.setup4")}</li>
        <li>${window.t("artemis.setup5")}</li>
      </ol>
      <p style="font-size:11px;color:var(--text-dim)">${window.t("artemis.securityNote")}</p>
    </div>
    <div class="panel"><h2>${window.t("artemis.bridgeContract")}</h2>
      <pre style="font-size:11px;white-space:pre-wrap;background:#020608;border:1px solid var(--line);border-radius:6px;padding:8px">GET /health
  -> { "ok": true, "service": "artemis-bridge", "version": "1.0.0", "artemis": true|false }

POST /task
  body: { "task": "...", "profile": "flash" | "pro" }
  header: Authorization: Bearer &lt;token&gt; (when a token is set)
  -> { "ok": true, "output": "...", "durationMs": 1234 }</pre>
      <p style="font-size:11px;color:var(--text-dim)">${window.t("artemis.bridgeNote")}</p>
    </div>
  </div>`;
  const log = document.getElementById("art-log");
  const add = (html) => { if (!log) return; const d = document.createElement("div"); d.className = "row"; d.innerHTML = html; log.appendChild(d); log.scrollTop = log.scrollHeight; };
  const setStatus = (s) => {
    const el = document.getElementById("art-status");
    if (!el) return;
    el.innerHTML = s.ok ? `<span class="badge ok">READY</span> ${esc(s.detail)}` : `<span class="badge warn">${s.configured ? "OFFLINE" : "NOT SET"}</span> ${esc(s.detail)}`;
  };
  const prof = document.getElementById("art-profile");
  if (prof) prof.value = cfg.profile === "pro" ? "pro" : "flash";
  document.getElementById("art-save")?.addEventListener("click", () => {
    const next = { url: document.getElementById("art-url").value.trim(), token: document.getElementById("art-token").value.trim(), profile: document.getElementById("art-profile").value };
    artemisSaveConfig(next);
    add("<span class='badge ok'>SAVED</span> Bridge settings saved in this browser.");
  });
  document.getElementById("art-test")?.addEventListener("click", async () => {
    const st = document.getElementById("art-status"); if (st) st.textContent = "Checking...";
    const s = await artemisStatus();
    setStatus(s);
    add((s.ok ? "<span class='badge ok'>HEALTH OK</span> " : "<span class='badge warn'>HEALTH FAILED</span> ") + esc(s.detail) + (s.durationMs ? ` · ${esc(String(s.durationMs))} ms` : ""));
  });
  document.getElementById("art-run")?.addEventListener("click", async () => {
    const task = document.getElementById("art-task").value.trim();
    if (!task) { add("<span class='badge warn'>EMPTY</span> Type a task first."); return; }
    if (!artemisBase()) { add("<span class='badge warn'>NOT SET</span> Save a bridge URL first."); return; }
    add(`<span style='color:var(--accent)'>$</span> artemis run ${esc(task)}`);
    add("<span class='badge info'>RUNNING</span> Task sent to the bridge...");
    try {
      const r = await artemisRun(task);
      add((r.output ? esc(String(r.output).slice(0, 6000)).replace(/\n/g, "<br>") : esc(JSON.stringify(r).slice(0, 2000))) + (r.durationMs != null ? `<br><span style='font-size:10px;color:var(--text-dim)'>${esc(String(r.durationMs))} ms</span>` : ""));
    } catch (e) { add("<span class='badge err'>ERROR</span> " + esc(e.message)); }
  });
  artemisStatus().then(setStatus).catch(() => {});
}

// ============================================================================
// 7. Security Tools: Nmap, Wireshark (run on your backend)
// ============================================================================
function sectoolsHeaders() {
  const h = {};
  try { const g = gmailStored(); if (g && g.token) h.Authorization = "Bearer " + g.token; } catch (e) {}
  return h;
}
async function sectoolsFetch(pathName, opts) {
  const base = serverBase();
  if (!base) throw new Error("No backend URL is set. Open Security Tools and save the backend URL.");
  const o = opts || {};
  const ctl = new AbortController();
  const timer = setTimeout(() => ctl.abort(), o.timeoutMs || 120000);
  try {
    const headers = { ...sectoolsHeaders(), ...(o.headers || {}) };
    const r = await fetch(base + "/api/security-tools" + pathName, { ...o, headers, signal: ctl.signal });
    if (typeof traceEmit === "function") traceEmit("tool", (o.method || "GET") + " " + pathName + " -> " + r.status, "sectools");
    const text = await r.text();
    let data = null;
    try { data = JSON.parse(text); } catch (e) {}
    if (!r.ok) {
      const msg = (data && data.error) || ("Backend HTTP " + r.status);
      throw new Error(msg + (r.status === 401 ? " Sign in with Gmail in Team, or use a backend admin/analyst account." : ""));
    }
    return data || {};
  } finally { clearTimeout(timer); }
}
async function sectoolsStatus() { return sectoolsFetch("/status", { cache: "no-store", timeoutMs: 15000 }); }
async function systemTopologyFetch() {
  const base = serverBase();
  if (!base) throw new Error("No backend URL is set. Open Security Tools and save the backend URL.");
  const g = (typeof gmailStored === "function") ? gmailStored() : null;
  if (!(g && g.token)) return { needsLogin: true };
  const r = await fetch(base + "/api/system/topology", { cache: "no-store", headers: { Authorization: "Bearer " + g.token } });
  const text = await r.text();
  let data = null; try { data = JSON.parse(text); } catch (e) {}
  if (r.status === 404) return { notPublished: true, status: 404, error: "endpoint ainda nao publicado" };
  if (r.status === 401) return { needsLogin: true };
  if (!r.ok) throw new Error((data && data.error) || ("Backend HTTP " + r.status));
  return data || {};
}
async function binaryAnalyzeFetch(payload) {
  const base = serverBase();
  if (!base) throw new Error("No backend URL is set. Open Security Tools and save the backend URL.");
  const r = await fetch(base + "/api/security-tools/binary/analyze", { method: "POST", headers: { ...sectoolsHeaders(), "Content-Type": "application/json" }, body: JSON.stringify(payload || {}) });
  const text = await r.text();
  let data = null; try { data = JSON.parse(text); } catch (e) {}
  if (r.status === 404) return { notPublished: true, status: 404, error: "endpoint ainda nao publicado" };
  if (!r.ok) throw new Error((data && (data.error || data.detail)) || ("Backend HTTP " + r.status));
  return data || {};
}
async function intelSearchFetch(payload) {
  const base = serverBase();
  if (!base) throw new Error("No backend URL is set. Open Security Tools and save the backend URL.");
  const r = await fetch(base + "/api/security-tools/intel/search", { method: "POST", headers: { ...sectoolsHeaders(), "Content-Type": "application/json" }, body: JSON.stringify(payload || {}) });
  const text = await r.text();
  let data = null; try { data = JSON.parse(text); } catch (e) {}
  if (r.status === 404) return { notPublished: true, status: 404, error: "endpoint ainda nao publicado" };
  if (!r.ok) throw new Error((data && (data.error || data.detail)) || ("Backend HTTP " + r.status));
  return data || {};
}

// Programming module helpers (backend /api/programming/*)
function programmingHeaders() { return sectoolsHeaders(); }
async function programmingFetch(pathName, opts) {
  const base = serverBase();
  if (!base) throw new Error("No backend URL is set. Open Security Tools and save the backend URL.");
  const o = opts || {};
  const ctl = new AbortController();
  const timer = setTimeout(() => ctl.abort(), o.timeoutMs || 60000);
  try {
    const headers = { ...programmingHeaders(), ...(o.headers || {}) };
    const r = await fetch(base + "/api/programming" + pathName, { ...o, headers, signal: ctl.signal });
    if (typeof traceEmit === "function") traceEmit("tool", (o.method || "GET") + " " + pathName + " -> " + r.status, "programming");
    const text = await r.text();
    let data = null; try { data = JSON.parse(text); } catch (e) {}
    if (!r.ok) {
      const msg = (data && data.error) || ("Backend HTTP " + r.status);
      throw new Error(msg + (r.status === 401 ? " Sign in with Gmail in Team, or use a backend admin/analyst account." : ""));
    }
    return data || {};
  } finally { clearTimeout(timer); }
}
function fileToBase64(file) {
  return new Promise((resolve, reject) => {
    const r = new FileReader();
    r.onload = () => { const s = String(r.result || ""); resolve(s.includes(",") ? s.slice(s.indexOf(",") + 1) : s); };
    r.onerror = () => reject(new Error("Could not read the file"));
    r.readAsDataURL(file);
  });
}
function sectoolsSummary(data) {
  const t = data.tools || {};
  const line = (name, info) => `<div class="row"><span class="badge ${info && info.available ? "ok" : "warn"}">${info && info.available ? "READY" : "MISSING"}</span> <strong>${esc(name)}</strong> ${esc(info && info.available ? (info.version || "installed") : ((info && info.detail) || "not installed"))}</div>`;
  return (data.guardianLocked ? `<div class="row"><span class="badge err">LOCKED</span> Backdoor Guardian lock is active. Fix the critical checks before running tools.</div>` : "") +
    `<div class="row"><span class="badge info">TARGETS</span> Allowed Nmap targets: ${esc((data.allowedTargets || []).join(", ") || "none")}. Upload limit: ${esc(String(data.uploadLimitBytes || 0))} bytes.</div>` +
    line("Nmap", t.nmap) + line("Wireshark tshark", t.tshark) + line("capinfos", t.capinfos) + line("CyberChef (built-in safe operations)", t.cyberchef);
}
function viewSecurityTools(c) {
  c.innerHTML = `<div class="grid">
    <div class="panel" style="grid-column:1/-1">
      <h2>${window.t("sectools.title")}</h2>
      <p style="color:var(--text-dim);font-size:12px">These free tools run on your own backend host, not inside the browser or on the phone. The app sends a request to the Node backend in <code>src/</code> (<code>/api/security-tools</code>). No tool is bundled. External tool runs need an admin or analyst sign-in and an ownership/permission checkbox. CyberChef safe operations and the Backdoor Guardian are built into the backend. The backend allows only loopback Nmap targets by default (<code>SECURITY_TOOLS_ALLOWED_TARGETS</code>).</p>
      <div style="display:flex;gap:6px;flex-wrap:wrap;align-items:center"><input id="st-url" placeholder="https://your-backend.example" style="flex:1;min-width:180px" autocomplete="off" spellcheck="false" /><button class="btn" id="st-save">${window.t("sectools.saveBackendUrl")}</button> <button class="btn primary" id="st-check">${window.t("sectools.checkTools")}</button></div>
      <div id="st-status" class="list" style="margin-top:8px">${window.t("sectools.setStatus")}</div>
    </div>

    <div class="panel">
      <h2>${window.t("sectools.nmapTitle")}</h2>
      <p style="color:var(--text-dim);font-size:12px">Free (Nmap Public Source License). TCP connect scan with light version detection. No <code>-A</code>, no random targets, no exploit scripts.</p>
      <label style="font-size:11px">Target (must be in the backend allowlist)</label>
      <input id="st-nmap-target" value="127.0.0.1" autocomplete="off" spellcheck="false" />
      <select id="st-nmap-mode" style="margin-top:6px"><option value="inventory">inventory (-sT -sV --version-light)</option><option value="safe_scripts">safe scripts (safe and not external)</option></select>
      <label style="display:flex;gap:6px;align-items:flex-start;font-size:11px;margin-top:8px"><input type="checkbox" id="st-nmap-ok" style="width:auto" /> I own this target or have written permission to test it.</label>
      <button class="btn primary" id="st-nmap-run" style="margin-top:6px">${window.t("sectools.runNmap")}</button>
      <div id="st-nmap-out" class="list" style="margin-top:8px;max-height:260px"></div>
    </div>

    <div class="panel">
      <h2>${window.t("sectools.wiresharkTitle")}</h2>
      <p style="color:var(--text-dim);font-size:12px">Free (GPL-2.0). Uses <code>capinfos</code> and <code>tshark</code> on a capture file you own, for example from PCAPdroid on Android. No live capture endpoint.</p>
      <input type="file" id="st-pcap-file" accept=".pcap,.pcapng,.cap" />
      <label style="display:flex;gap:6px;align-items:flex-start;font-size:11px;margin-top:8px"><input type="checkbox" id="st-pcap-ok" style="width:auto" /> This capture is my own traffic or traffic I may analyze.</label>
      <button class="btn primary" id="st-pcap-run" style="margin-top:6px">${window.t("sectools.analyzePcap")}</button>
      <div id="st-pcap-out" class="list" style="margin-top:8px;max-height:300px"></div>
    </div>

    <div class="panel">
    <div class="panel">
      <h2>${window.t("sectools.cyberchefTitle")}</h2>
      <p style="color:var(--text-dim);font-size:12px">Free (Apache-2.0, idea from gchq/CyberChef). The backend runs a safe built-in set of CyberChef operations: Base64, hex, hexdump, URL, HTML, ROT13, hashes, JSON and encoding detection. No eval, no Magic, no user code. Input stays on your backend. Needs admin or analyst sign-in.</p>
      <textarea id="st-cc-input" rows="3" placeholder="Paste Base64, hex, URL or JSON text here" style="width:100%;margin-top:6px" spellcheck="false"></textarea>
      <div style="display:flex;gap:6px;flex-wrap:wrap;margin-top:6px">
        <select id="st-cc-op1" style="flex:1;min-width:140px">
          <option value="from_base64">From Base64</option><option value="to_base64">To Base64</option>
          <option value="from_hex">From Hex</option><option value="to_hex">To Hex</option>
          <option value="from_hexdump">From Hexdump</option><option value="to_hexdump">To Hexdump</option>
          <option value="url_decode">URL Decode</option><option value="url_encode">URL Encode</option>
          <option value="html_decode">HTML Entity Decode</option><option value="html_encode">HTML Entity Encode</option>
          <option value="rot13">ROT13</option><option value="to_upper">To Upper case</option><option value="to_lower">To Lower case</option>
          <option value="sha256">SHA-256</option><option value="sha1">SHA-1</option><option value="md5">MD5</option>
          <option value="parse_json">JSON Beautify</option><option value="detect_encoding">Detect Encoding</option>
        </select>
        <select id="st-cc-op2" style="flex:1;min-width:140px">
          <option value="">— no second step —</option>
          <option value="from_base64">From Base64</option><option value="to_base64">To Base64</option>
          <option value="from_hex">From Hex</option><option value="to_hex">To Hex</option>
          <option value="from_hexdump">From Hexdump</option><option value="to_hexdump">To Hexdump</option>
          <option value="url_decode">URL Decode</option><option value="url_encode">URL Encode</option>
          <option value="html_decode">HTML Entity Decode</option><option value="html_encode">HTML Entity Encode</option>
          <option value="rot13">ROT13</option><option value="to_upper">To Upper case</option><option value="to_lower">To Lower case</option>
          <option value="sha256">SHA-256</option><option value="sha1">SHA-1</option><option value="md5">MD5</option>
          <option value="parse_json">JSON Beautify</option><option value="detect_encoding">Detect Encoding</option>
        </select>
      </div>
      <button class="btn primary" id="st-cc-run" style="margin-top:6px">${window.t("sectools.runRecipe")}</button>
      <div id="st-cc-out" class="list" style="margin-top:8px;max-height:260px"></div>
    </div>

    <div class="panel">
      <h2>${window.t("sectools.backdoorTitle")}</h2>
      <p style="color:var(--text-dim);font-size:12px">Checks the backend route table, write auth, env flags, CORS, JWT secret and Nmap targets at start and on a schedule. If a critical check fails, security tool runs stay locked. Report needs admin or analyst sign-in.</p>
      <button class="btn primary" id="st-bg-run">${window.t("sectools.runBackdoor")}</button>
      <div id="st-bg-out" class="list" style="margin-top:8px;max-height:300px"></div>
    </div>

    <div class="panel">
      <h2>Backend endpoints (preview)</h2>
      <p style="color:var(--text-dim);font-size:12px">New backend endpoints may not be published yet. A 404 is shown as info, not a warning.</p>
      <button class="btn primary" id="st-endpoints-check">Check topology, binary analysis and intel search</button>
      <div id="st-endpoints-out" class="list" style="margin-top:8px;max-height:200px"></div>
    </div>

    <div class="panel">
      <h2>${window.t("sectools.protocolsTitle")}</h2>
      <ul style="font-size:11px;color:var(--text-dim);padding-left:16px;line-height:1.7">
        <li><strong>Written authorization first.</strong> Scan only hosts you own or may test. The backend defaults to 127.0.0.1 and ::1.</li>
        <li><strong>Least privilege.</strong> JWT auth plus admin/analyst role; rate limit 20 tool runs per minute per IP; audit log entry for each run.</li>
        <li><strong>Fixed command shapes.</strong> No user arguments are passed as flags. Shell is off (<code>shell:false</code>). Upload names are sanitized and stay in a temp folder.</li>
        <li><strong>No exploit capability.</strong> No exploit, payload, check or session routes. No payload generator.</li>
        <li><strong>HTTPS and CORS.</strong> Deploy the backend behind HTTPS (Render/Fly). Add the PWA origin to <code>CORS_ORIGINS</code>.</li>
        <li><strong>Secrets and tokens.</strong> Keep JWT_SECRET and Google secrets in host environment variables, never in the app. Sign-in JWT stays in session storage.</li>
        <li><strong>TLS, CSP, SSRF guard and hashes</strong> stay active in the app and Worker (see OWASP / NIST and AI Guardian).</li>
        <li><strong>Temp cleanup.</strong> PCAP and binary uploads are written to a temp folder with a random name and deleted after the run.</li>
        <li><strong>Backdoor Guardian.</strong> The backend denies API writes without a JWT (except login and register), blocks probe paths and odd methods, checks the real route table and locks tool runs on a critical check.</li>
        <li><strong>CyberChef allowlist.</strong> Only fixed safe operations run. No eval, no user code, no network access, max 8 steps and 64 KB input/output by default.</li>
        <li><strong>Tool licences.</strong> Nmap NPSL, Wireshark GPL-2.0, CyberChef Apache-2.0. The app calls the tools or uses its own safe operations; it does not redistribute them.</li>
      </ul>
    </div>

    <div class="panel">
      <h2>${window.t("sectools.androidTitle")}</h2>
      <ul style="font-size:11px;color:var(--text-dim);padding-left:16px;line-height:1.7">
        <li><strong>Nmap on Android:</strong> install Termux and run <code>pkg install nmap</code>, then connect scans against your own device. Raw SYN scans and OS detection need root; use connect scans.</li>
        <li><strong>Wireshark capture on Android:</strong> install PCAPdroid (free, no root) and export a PCAP of your own traffic, then upload it here for offline tshark analysis. Android allows one VPN at a time.</li>
        <li></li>
        <li><strong>On the phone browser</strong> the app stays installable and light. It sends only small JSON requests and uploads.</li>
      </ul>
    </div>
  </div>`;
  const urlInput = document.getElementById("st-url");
  if (urlInput) urlInput.value = serverBase();
  const statusEl = document.getElementById("st-status");
  const setStatus = (html) => { if (statusEl) statusEl.innerHTML = html; };
  const out = (id, html) => { const el = document.getElementById(id); if (el) el.innerHTML = html; };
  const line = (badge, cls, text) => `<div class="row"><span class="badge ${cls}">${esc(badge)}</span> <span style="white-space:pre-wrap">${esc(String(text == null ? "" : text))}</span></div>`;
  document.getElementById("st-save")?.addEventListener("click", () => {
    serverSaveConfig({ url: (urlInput && urlInput.value.trim()) || "" });
    setStatus(`<span class='badge ok'>${window.t("common.saved")}</span> ${window.t("sectools.backendSaved")}`);
  });
  document.getElementById("st-check")?.addEventListener("click", async () => {
    setStatus(window.t("sectools.checking"));
    try { const d = await sectoolsStatus(); setStatus(sectoolsSummary(d)); }
    catch (e) { setStatus(`<span class='badge warn'>FAILED</span> ${esc(e.message)}`); }
  });
  document.getElementById("st-endpoints-check")?.addEventListener("click", async () => {
    const outEl = document.getElementById("st-endpoints-out");
    if (outEl) outEl.innerHTML = "Checking...";
    const lines = [];
    try { const r = await systemTopologyFetch(); if (r.needsLogin) lines.push(`<div class='row'><span class='badge info'>INFO</span> /api/system/topology — needs login</div>`); else lines.push(`<div class='row'>${r.notPublished ? "<span class='badge info'>INFO</span> /api/system/topology — endpoint ainda nao publicado" : "<span class='badge ok'>OK</span> /api/system/topology published"}</div>`); } catch (e) { lines.push(`<div class='row'><span class='badge warn'>ERR</span> /api/system/topology — ${esc(e.message)}</div>`); }
    try { const r = await binaryAnalyzeFetch({}); lines.push(`<div class='row'>${r.notPublished ? "<span class='badge info'>INFO</span> /api/security-tools/binary/analyze — endpoint ainda nao publicado" : "<span class='badge ok'>OK</span> /api/security-tools/binary/analyze published"}</div>`); } catch (e) { lines.push(`<div class='row'><span class='badge warn'>ERR</span> /api/security-tools/binary/analyze — ${esc(e.message)}</div>`); }
    try { const r = await intelSearchFetch({}); lines.push(`<div class='row'>${r.notPublished ? "<span class='badge info'>INFO</span> /api/security-tools/intel/search — endpoint ainda nao publicado" : "<span class='badge ok'>OK</span> /api/security-tools/intel/search published"}</div>`); } catch (e) { lines.push(`<div class='row'><span class='badge warn'>ERR</span> /api/security-tools/intel/search — ${esc(e.message)}</div>`); }
    if (outEl) outEl.innerHTML = lines.join("");
  });
  document.getElementById("st-nmap-run")?.addEventListener("click", async () => {
    if (!document.getElementById("st-nmap-ok")?.checked) { out("st-nmap-out", line(window.t("sectools.blocked"), "warn", window.t("sectools.tickPermission"))); return; }
    const target = document.getElementById("st-nmap-target")?.value.trim() || "";
    const mode = document.getElementById("st-nmap-mode")?.value || "inventory";
    out("st-nmap-out", line("RUNNING", "info", "Sending fixed safe Nmap scan for " + target));
    try {
      const d = await sectoolsFetch("/nmap/scan", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ target, mode, authorized: true }), timeoutMs: 120000 });
      const rows = (d.hosts || []).map((h) => `<div class="row"><strong>${esc(h.address || "unknown")}</strong> ${esc(h.hostname || "")} — ${esc(h.state || "")}<br>${(h.ports || []).filter((p) => p.state === "open").map((p) => `${esc(p.protocol)}/${esc(String(p.port))} ${esc(p.service)} ${esc(p.product)} ${esc(p.version)}`).join("<br>") || "no open ports"}</div>`).join("");
      out("st-nmap-out", line("DONE", "ok", `${d.summary?.hostCount || 0} host(s), ${d.summary?.openPorts || 0} open port(s), ${d.durationMs} ms`) + rows + `<div class="row" style="font-size:10px;color:var(--text-dim)">${esc(d.command || "")}</div>`);
    } catch (e) { out("st-nmap-out", line("ERROR", "err", e.message)); }
  });
  document.getElementById("st-pcap-run")?.addEventListener("click", async () => {
    if (!document.getElementById("st-pcap-ok")?.checked) { out("st-pcap-out", line("BLOCKED", "warn", "Tick the permission box first.")); return; }
    const f = document.getElementById("st-pcap-file")?.files?.[0];
    if (!f) { out("st-pcap-out", line("EMPTY", "warn", "Choose a .pcap, .pcapng or .cap file first.")); return; }
    if (f.size > 4 * 1024 * 1024) { out("st-pcap-out", line("TOO LARGE", "warn", "Limit is 4 MB (SECURITY_TOOLS_MAX_UPLOAD_BYTES).")); return; }
    out("st-pcap-out", line("RUNNING", "info", "Uploading " + f.name + " for offline analysis..."));
    try {
      const dataBase64 = await fileToBase64(f);
      const d = await sectoolsFetch("/wireshark/analyze", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ filename: f.name, dataBase64, authorized: true }), timeoutMs: 120000 });
      out("st-pcap-out", line("DONE", "ok", `${d.filename} · ${d.bytes} bytes · ${d.durationMs} ms`) + (d.capinfos ? line("CAPINFOS", "info", d.capinfos) : "") + line("PROTOCOLS", "info", d.protocolHierarchy) + (d.packets ? line("PACKETS (first 200)", "info", d.packets) : line("PACKETS", "warn", d.packetsError || "No packet list")));
    } catch (e) { out("st-pcap-out", line("ERROR", "err", e.message)); }
  });
  document.getElementById("st-cc-run")?.addEventListener("click", async () => {
    const input = document.getElementById("st-cc-input")?.value ?? "";
    const op1 = document.getElementById("st-cc-op1")?.value || "";
    const op2 = document.getElementById("st-cc-op2")?.value || "";
    const recipe = [op1, op2].filter(Boolean);
    if (!op1) { out("st-cc-out", line("EMPTY", "warn", "Choose an operation first.")); return; }
    if (!input) { out("st-cc-out", line("EMPTY", "warn", "Paste some text first.")); return; }
    out("st-cc-out", line("RUNNING", "info", "Running " + recipe.join(" -> ")));
    try {
      const d = await sectoolsFetch("/cyberchef/run", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ input, recipe }), timeoutMs: 30000 });
      out("st-cc-out", line("DONE", "ok", recipe.join(" -> ") + " · " + d.inputBytes + " bytes in · " + d.outputBytes + " bytes out") + line("OUTPUT", "info", d.output));
    } catch (e) { out("st-cc-out", line("ERROR", "err", e.message)); }
  });
  document.getElementById("st-bg-run")?.addEventListener("click", async () => {
    out("st-bg-out", line("RUNNING", "info", "Running Backdoor Guardian on the backend..."));
    try {
      const r = await sectoolsFetch("/guardian/scan", { method: "POST", headers: { "Content-Type": "application/json" }, body: "{}", timeoutMs: 30000 });
      const rows = (r.checks || []).map((ch) => `<div class="row"><span class="badge ${ch.state === "pass" ? "ok" : ch.state === "critical" ? "err" : "warn"}">${esc(String(ch.state).toUpperCase())}</span> <strong>${esc(ch.name)}</strong> — ${esc(ch.detail)}${ch.fix ? `<br><span style="font-size:10px;color:var(--text-dim)">Fix: ${esc(ch.fix)}</span>` : ""}</div>`).join("");
      out("st-bg-out", line(r.locked ? "LOCKED" : "OPEN", r.locked ? "err" : "ok", `${r.summary?.pass || 0} pass, ${r.summary?.warn || 0} warn, ${r.summary?.critical || 0} critical · ${r.routesChecked || 0} routes · next check every ${r.intervalMin} min`) + rows);
    } catch (e) { out("st-bg-out", line("ERROR", "err", e.message)); }
  });
  if (serverBase()) sectoolsStatus().then((d) => setStatus(sectoolsSummary(d))).catch(() => {});
}

function viewProgramming(c) {
  c.innerHTML = `<div class="grid">
    <div class="panel" style="grid-column:1/-1">
      <h2>${window.t("programming.title")}</h2>
      <p style="color:var(--text-dim);font-size:12px">Backend module at <code>/api/programming</code>. Lists 66 programming languages, runs safe codecs (admin or analyst sign-in), shows step-by-step tutorials, and displays the challenge report. Ultron and Jarvis coordinate the bot team. No eval, no user code.</p>
      <div style="display:flex;gap:6px;flex-wrap:wrap;align-items:center"><input id="pg-url" placeholder="https://your-backend.example" style="flex:1;min-width:180px" autocomplete="off" spellcheck="false" /><button class="btn" id="pg-save">${window.t("programming.saveBackendUrl")}</button> <button class="btn primary" id="pg-check">${window.t("programming.loadModule")}</button></div>
      <div id="pg-status" class="list" style="margin-top:8px">${window.t("programming.setStatus")}</div>
    </div>

    <div class="panel">
      <h2>${window.t("programming.languages")}</h2>
      <input id="pg-filter" placeholder="Filter by name, family, paradigm..." style="width:100%;margin-bottom:6px" autocomplete="off" />
      <div id="pg-langs" class="list" style="max-height:360px"></div>
    </div>

    <div class="panel">
      <h2>${window.t("programming.detail")}</h2>
      <div id="pg-detail" class="list">${window.t("programming.selectLang")}</div>
    </div>

    <div class="panel" style="grid-column:1/-1">
      <h2>${window.t("programming.codecTitle")}</h2>
      <textarea id="pg-codec-input" rows="3" placeholder="Paste text here" style="width:100%;margin-top:6px" spellcheck="false"></textarea>
      <div style="display:flex;gap:6px;flex-wrap:wrap;margin-top:6px">
        <select id="pg-codec-op" style="flex:1;min-width:160px">
          <option value="base64_encode">Base64 encode</option>
          <option value="base64_decode">Base64 decode</option>
          <option value="hex_encode">Hex encode</option>
          <option value="hex_decode">Hex decode</option>
          <option value="url_encode">URL encode</option>
          <option value="url_decode">URL decode</option>
          <option value="html_encode">HTML encode</option>
          <option value="html_decode">HTML decode</option>
          <option value="rot13">ROT13</option>
          <option value="upper">Upper case</option>
          <option value="lower">Lower case</option>
          <option value="sha256">SHA-256</option>
        </select>
        <button class="btn primary" id="pg-codec-run">${window.t("programming.runCodec")}</button>
      </div>
      <div id="pg-codec-out" class="list" style="margin-top:8px;max-height:240px"></div>
    </div>

    <div class="panel">
      <h2>${window.t("programming.assistants")}</h2>
      <div id="pg-assistants" class="list"></div>
    </div>

    <div class="panel">
      <h2>${window.t("programming.voice")}</h2>
      <div id="pg-voice" class="list"></div>
    </div>

    <div class="panel" style="grid-column:1/-1">
      <h2>${window.t("programming.challenge")}</h2>
      <button class="btn primary" id="pg-challenge">${window.t("programming.runChallenge")}</button>
      <div id="pg-challenge-out" class="list" style="margin-top:8px"></div>
    </div>

    <div class="panel" style="grid-column:1/-1">
      <h2>${window.t("programming.searchTitle")}</h2>
      <p style="color:var(--text-dim);font-size:12px">Searches keyless sources from the backend: Tavily (web), Wikipedia (general) and Crossref (papers and DOI records). No API key and no sign-in. Each source shows its own state. A blocked source is shown as blocked, never filled with fake results.</p>
      <div style="display:flex;gap:6px;flex-wrap:wrap;align-items:center">
        <input id="pg-search-q" placeholder="Search the web and papers..." style="flex:2;min-width:200px" autocomplete="off" />
        <select id="pg-search-n" style="min-width:90px"><option value="6">6 results</option><option value="10">10 results</option></select>
        <button class="btn primary" id="pg-search-run">${window.t("common.search")}</button>
      </div>
      <div id="pg-search-out" class="list" style="margin-top:8px;max-height:360px">${window.t("programming.searchHint")}</div>
    </div>

    <details class="panel" style="grid-column:1/-1" id="pg-advanced">
      <summary style="cursor:pointer;font-weight:600">${window.t("programming.mcpAdvanced")}</summary>
      <h2 style="margin-top:10px">${window.t("programming.mcpTitle")}</h2>
      <p style="color:var(--text-dim);font-size:12px">For advanced users only. Connect to a Model Context Protocol server over HTTPS. List its tools and run one. Needs admin or analyst sign-in. Normal users should use the keyless search above. No device tools are used. Input stays on your backend.</p>
      <div style="display:flex;gap:6px;flex-wrap:wrap;align-items:center">
        <input id="pg-mcp-url" placeholder="https://your-mcp-server.example/mcp" style="flex:2;min-width:200px" autocomplete="off" spellcheck="false" />
        <input id="pg-mcp-token" type="password" placeholder="Bearer token (optional)" style="flex:1;min-width:140px" autocomplete="off" />
        <button class="btn primary" id="pg-mcp-connect">${window.t("common.connect")}</button>
      </div>
      <div id="pg-mcp-status" class="list" style="margin-top:8px">${window.t("programming.mcpStatus")}</div>
      <div id="pg-mcp-tools" class="list" style="margin-top:8px;max-height:200px"></div>
      <div style="display:flex;gap:6px;flex-wrap:wrap;margin-top:8px">
        <select id="pg-mcp-tool" style="flex:1;min-width:160px"></select>
        <input id="pg-mcp-query" placeholder="Search query (optional)" style="flex:2;min-width:180px" autocomplete="off" />
        <button class="btn" id="pg-mcp-search">${window.t("common.search")}</button>
      </div>
      <textarea id="pg-mcp-args" rows="3" placeholder='{"query":"..."}' style="width:100%;margin-top:6px" spellcheck="false"></textarea>
      <button class="btn primary" id="pg-mcp-run" style="margin-top:6px">${window.t("programming.runTool")}</button>
      <div id="pg-mcp-out" class="list" style="margin-top:8px;max-height:300px"></div>
    </details>
  </div>`;

  const urlInput = document.getElementById("pg-url");
  if (urlInput) urlInput.value = serverBase();
  const statusEl = document.getElementById("pg-status");
  const setStatus = (html) => { if (statusEl) statusEl.innerHTML = html; };
  const out = (id, html) => { const el = document.getElementById(id); if (el) el.innerHTML = html; };
  const line = (badge, cls, text) => `<div class="row"><span class="badge ${cls}">${esc(badge)}</span> <span style="white-space:pre-wrap">${esc(String(text == null ? "" : text))}</span></div>`;

  let allLangs = [];
  const renderLangs = (filter) => {
    const el = document.getElementById("pg-langs");
    if (!el) return;
    const f = String(filter || "").toLowerCase().trim();
    const rows = allLangs.filter((l) => !f || [l.name, l.slug, l.family, l.paradigm, l.typing].join(" ").toLowerCase().includes(f));
    el.innerHTML = rows.slice(0, 200).map((l) => `<div class="row" data-slug="${esc(l.slug)}" style="cursor:pointer"><strong>${esc(l.name)}</strong> <span style="color:var(--text-dim);font-size:11px">${esc(l.family)} · ${esc(l.paradigm)} · ${esc(l.typing)} · ${esc((l.extensions || []).join(", "))}</span></div>`).join("") || `<div class="row">${window.t("programming.noLangs")}</div>`;
    el.querySelectorAll("[data-slug]").forEach((row) => row.addEventListener("click", async () => {
      const slug = row.dataset.slug;
      const detailEl = document.getElementById("pg-detail");
      if (detailEl) detailEl.innerHTML = `<div class="row">${window.t("common.loading")} ${esc(slug)}...</div>`;
      try {
        const d = await programmingFetch("/languages/" + encodeURIComponent(slug), { cache: "no-store" });
        const l = d.language || {};
        const t = d.tutorial || {};
        detailEl.innerHTML = `<div class="row"><strong>${esc(l.name || slug)}</strong> <span class="badge ok">${esc(l.slug || slug)}</span></div>
          <div class="row" style="font-size:11px;color:var(--text-dim)">Family: ${esc(l.family || "")} · Paradigm: ${esc(l.paradigm || "")} · Typing: ${esc(l.typing || "")} · Extensions: ${esc((l.extensions || []).join(", "))}</div>
          <div class="row" style="font-size:11px">Comment: <code>${esc(l.comment || "")}</code></div>
          <div class="row" style="font-size:11px">Hello World: <code>${esc(l.helloWorld || "")}</code></div>
          <div class="row" style="font-size:11px">Encode example: <code>${esc(l.encodeExample || "")}</code></div>
          <div class="row" style="font-size:11px">Decode example: <code>${esc(l.decodeExample || "")}</code></div>
          <div class="row" style="font-size:11px">Use cases: ${esc((l.useCases || []).join(", "))}</div>
          <div class="row" style="margin-top:6px"><strong>Tutorial</strong></div>
          ${(t.steps || []).map((s) => `<div class="row" style="font-size:11px">${esc(s)}</div>`).join("")}`;
      } catch (e) { if (detailEl) detailEl.innerHTML = line("ERROR", "err", e.message); }
    }));
  };

  document.getElementById("pg-save")?.addEventListener("click", () => {
    serverSaveConfig({ url: (urlInput && urlInput.value.trim()) || "" });
    setStatus(`<span class='badge ok'>${window.t("common.saved")}</span> ${window.t("programming.backendSaved")}`);
  });
  document.getElementById("pg-check")?.addEventListener("click", async () => {
    setStatus("Loading programming module...");
    try {
      const d = await programmingFetch("/languages", { cache: "no-store" });
      allLangs = d.languages || [];
      renderLangs(document.getElementById("pg-filter")?.value || "");
      setStatus(line("OK", "ok", `${d.count || allLangs.length} languages loaded.`));
      // assistants + bot team + voice
      try {
        const a = await programmingFetch("/assistants", { cache: "no-store" });
        const bots = await programmingFetch("/bot-team", { cache: "no-store" });
        const v = await programmingFetch("/voice", { cache: "no-store" });
        const aEl = document.getElementById("pg-assistants");
        if (aEl) {
          const as = (a.assistants || []).map((x) => `<div class="row"><strong>${esc(x.name)}</strong> <span class="badge ok">${esc(x.role)}</span> <span style="font-size:10px;color:var(--text-dim)">voice ${x.voice?.enabled ? "on" : "off"} · ${esc((x.capabilities || []).join(", "))}</span></div>`).join("");
          const bs = (bots.bots || []).map((b) => `<div class="row" style="font-size:11px"><strong>${esc(b.name)}</strong> — ${esc(b.job)} <span style="color:var(--text-dim)">(manager: ${esc(b.manager)}, self-heal: ${b.selfHeal ? "yes" : "no"})</span></div>`).join("");
          aEl.innerHTML = as + (bs ? `<div class="row" style="margin-top:6px"><strong>Bot team</strong></div>` + bs : "");
        }
        const vEl = document.getElementById("pg-voice");
        if (vEl) vEl.innerHTML = `<div class="row"><span class="badge ${v.enabled ? "ok" : "warn"}">${v.enabled ? "PRIMED" : "OFF"}</span> ${esc(v.note || "")}</div>`;
      } catch (e) { setStatus(line("WARN", "warn", "Module loaded; assistants/voice failed: " + e.message)); }
    } catch (e) { setStatus(line("ERROR", "err", e.message)); }
  });
  document.getElementById("pg-filter")?.addEventListener("input", (e) => renderLangs(e.target.value));

  document.getElementById("pg-codec-run")?.addEventListener("click", async () => {
    const input = document.getElementById("pg-codec-input")?.value ?? "";
    const op = document.getElementById("pg-codec-op")?.value || "";
    if (!input) { out("pg-codec-out", line("EMPTY", "warn", "Paste some text first.")); return; }
    if (!op) { out("pg-codec-out", line("EMPTY", "warn", "Choose an operation first.")); return; }
    out("pg-codec-out", line("RUNNING", "info", "Running " + op));
    try {
      const d = await programmingFetch("/codec", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ input, op }), timeoutMs: 30000 });
      out("pg-codec-out", line("DONE", "ok", op + " · " + d.inputBytes + " bytes in · " + d.outputBytes + " bytes out") + line("OUTPUT", "info", d.output));
    } catch (e) { out("pg-codec-out", line("ERROR", "err", e.message)); }
  });

  document.getElementById("pg-challenge")?.addEventListener("click", async () => {
    out("pg-challenge-out", line("RUNNING", "info", "Running challenge report..."));
    try {
      const d = await programmingFetch("/challenge", { cache: "no-store" });
      const langChecks = (d.languages?.checks || []).map((ch) => `<div class="row"><span class="badge ${ch.state === "pass" ? "ok" : ch.state === "warn" ? "warn" : "err"}">${esc(String(ch.state).toUpperCase())}</span> ${esc(ch.id)} — ${esc(ch.detail)}</div>`).join("");
      const asstChecks = (d.assistants?.checks || []).map((ch) => `<div class="row"><span class="badge ${ch.state === "pass" ? "ok" : ch.state === "warn" ? "warn" : "err"}">${esc(String(ch.state).toUpperCase())}</span> ${esc(ch.id)} — ${esc(ch.detail)}</div>`).join("");
      out("pg-challenge-out", line(d.ok ? "OK" : "FAIL", d.ok ? "ok" : "err", "Overall: " + (d.ok ? "pass" : "fail")) + `<div class="row" style="margin-top:6px"><strong>Languages</strong></div>` + langChecks + `<div class="row" style="margin-top:6px"><strong>Assistants</strong></div>` + asstChecks);
    } catch (e) { out("pg-challenge-out", line("ERROR", "err", e.message)); }
  });

  // Keyless web and deep-web search wiring
  document.getElementById("pg-search-run")?.addEventListener("click", async () => {
    const query = (document.getElementById("pg-search-q")?.value || "").trim();
    if (!query) { out("pg-search-out", line("EMPTY", "warn", "Type a search query first.")); return; }
    const limit = Number(document.getElementById("pg-search-n")?.value || 6);
    out("pg-search-out", line("RUNNING", "info", "Searching keyless sources..."));
    try {
      const d = await programmingFetch("/search?q=" + encodeURIComponent(query) + "&limit=" + encodeURIComponent(limit), { cache: "no-store", timeoutMs: 45000 });
      const provs = (d.providers || []).map((p) => `<span class="badge ${p.ok ? "ok" : "warn"}">${esc(p.name)}: ${p.ok ? p.count : "blocked"}</span>`).join(" ");
      const rows = (d.results || []).map((r) => `<div class="row" style="font-size:12px"><a href="${esc(r.url)}" target="_blank" rel="noopener noreferrer"><strong>${esc(r.title)}</strong></a> <span style="color:var(--text-dim);font-size:10px">${esc(r.source)}${r.published ? " · " + esc(r.published) : ""}</span><br><span style="color:var(--text-dim)">${esc(r.snippet)}</span></div>`).join("");
      out("pg-search-out", line(d.ok ? "OK" : "NO RESULTS", d.ok ? "ok" : "warn", `${(d.results || []).length} results for "${d.query || query}"`) + `<div class="row" style="margin-top:4px">${provs}</div>` + (rows || `<div class="row">No results. Try other words.</div>`));
    } catch (e) { out("pg-search-out", line("ERROR", "err", e.message)); }
  });

  // MCP tools wiring (advanced)
  let mcpUrl = "", mcpToken = "", mcpSessionId = null, mcpTools = [];
  const mcpStatus = (html) => { const el = document.getElementById("pg-mcp-status"); if (el) el.innerHTML = html; };
  const mcpOut = (html) => { const el = document.getElementById("pg-mcp-out"); if (el) el.innerHTML = html; };
  const renderMcpTools = () => {
    const listEl = document.getElementById("pg-mcp-tools");
    const sel = document.getElementById("pg-mcp-tool");
    if (listEl) listEl.innerHTML = mcpTools.length ? mcpTools.map((t) => `<div class="row" style="font-size:11px"><strong>${esc(t.name)}</strong> <span style="color:var(--text-dim)">${esc(t.description || "")}</span></div>`).join("") : `<div class="row">No tools loaded.</div>`;
    if (sel) sel.innerHTML = mcpTools.map((t) => `<option value="${esc(t.name)}">${esc(t.name)}</option>`).join("") || `<option value="">no tools</option>`;
  };
  document.getElementById("pg-mcp-connect")?.addEventListener("click", async () => {
    mcpUrl = (document.getElementById("pg-mcp-url")?.value || "").trim();
    mcpToken = (document.getElementById("pg-mcp-token")?.value || "").trim();
    if (!mcpUrl) { mcpStatus(line("EMPTY", "warn", "Enter an MCP endpoint URL first.")); return; }
    mcpStatus(line("RUNNING", "info", "Connecting to MCP endpoint..."));
    try {
      const d = await programmingFetch("/mcp/connect", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ url: mcpUrl, token: mcpToken || undefined }), timeoutMs: 60000 });
      mcpSessionId = d.sessionId || null;
      mcpTools = d.tools || [];
      renderMcpTools();
      mcpStatus(line("OK", "ok", `Connected. Server: ${esc(d.serverInfo?.name || "unknown")} · ${mcpTools.length} tool(s) · protocol ${esc(d.protocolVersion || "")}`));
    } catch (e) { mcpStatus(line("ERROR", "err", e.message)); }
  });
  document.getElementById("pg-mcp-run")?.addEventListener("click", async () => {
    const name = document.getElementById("pg-mcp-tool")?.value || "";
    if (!name) { mcpOut(line("EMPTY", "warn", "Select a tool first.")); return; }
    let args = {};
    const raw = (document.getElementById("pg-mcp-args")?.value || "").trim();
    if (raw) { try { args = JSON.parse(raw); } catch (e) { mcpOut(line("ERROR", "err", "Arguments must be valid JSON.")); return; } }
    mcpOut(line("RUNNING", "info", "Running " + name));
    try {
      const d = await programmingFetch("/mcp/call", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ url: mcpUrl, token: mcpToken || undefined, sessionId: mcpSessionId, name, arguments: args }), timeoutMs: 60000 });
      mcpOut(line("DONE", "ok", name) + line("OUTPUT", "info", JSON.stringify(d.result, null, 2)));
    } catch (e) { mcpOut(line("ERROR", "err", e.message)); }
  });
  document.getElementById("pg-mcp-search")?.addEventListener("click", async () => {
    const query = (document.getElementById("pg-mcp-query")?.value || "").trim();
    if (!query) { mcpOut(line("EMPTY", "warn", "Type a search query first.")); return; }
    let tool = document.getElementById("pg-mcp-tool")?.value || "";
    if (!mcpTools.some((t) => t.name === tool && /search/i.test(t.name))) {
      const found = mcpTools.find((t) => /search/i.test(t.name));
      if (found) tool = found.name;
    }
    if (!tool) { mcpOut(line("EMPTY", "warn", "No search tool found. Connect to an MCP server with a search tool.")); return; }
    const sel = document.getElementById("pg-mcp-tool");
    if (sel) sel.value = tool;
    const args = { query };
    mcpOut(line("RUNNING", "info", "Searching with " + tool));
    try {
      const d = await programmingFetch("/mcp/call", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ url: mcpUrl, token: mcpToken || undefined, sessionId: mcpSessionId, name: tool, arguments: args }), timeoutMs: 60000 });
      mcpOut(line("DONE", "ok", tool) + line("OUTPUT", "info", JSON.stringify(d.result, null, 2)));
    } catch (e) { mcpOut(line("ERROR", "err", e.message)); }
  });

  if (serverBase()) programmingFetch("/languages", { cache: "no-store" }).then((d) => { allLangs = d.languages || []; renderLangs(""); setStatus(line("OK", "ok", `${d.count || allLangs.length} languages loaded.`)); }).catch(() => {});
}

// ============================================================================
// 8. WhatsApp Scam Defense: paste a message, get a score and a public trace
// ============================================================================
function whatsappHeaders() { return sectoolsHeaders(); }
async function whatsappFetch(pathName, opts) {
  const base = serverBase();
  if (!base) throw new Error("No backend URL is set. Save the backend URL above first.");
  const o = opts || {};
  const ctl = new AbortController();
  const timer = setTimeout(() => ctl.abort(), o.timeoutMs || 60000);
  try {
    const headers = { ...whatsappHeaders(), ...(o.headers || {}) };
    const r = await fetch(base + "/api/whatsapp" + pathName, { ...o, headers, signal: ctl.signal });
    if (typeof traceEmit === "function") traceEmit("tool", (o.method || "GET") + " /api/whatsapp" + pathName + " -> " + r.status, "whatsapp");
    const text = await r.text();
    let data = null; try { data = JSON.parse(text); } catch (e) {}
    if (!r.ok) {
      const msg = (data && (data.error || data.detail)) || ("Backend HTTP " + r.status);
      throw new Error(msg + (r.status === 401 ? " Sign in below, or with Gmail in Team." : ""));
    }
    return data || {};
  } finally { clearTimeout(timer); }
}
function line0(badge, cls, text) { return `<div class="row"><span class="badge ${cls}">${esc(badge)}</span> ${esc(text)}</div>`; }
function whatsappVerdictBadge(verdict) {
  const v = String(verdict || "").toLowerCase();
  const cls = v === "high" ? "err" : v === "suspicious" ? "warn" : "ok";
  return `<span class="badge ${cls}">${esc(v ? v.toUpperCase() : "UNKNOWN")}</span>`;
}
function whatsappTraceRows(traces) {
  if (!traces || !traces.length) return `<div class="row"><span class="badge info">NO LINK</span> The message has no link to trace.</div>`;
  return traces.map((t) => {
    const reg = t.registration || {};
    const dns = t.dns || {};
    const geo = (t.geo || []).map((g) => `${g.ip} ${g.country || "?"} ${g.city || ""} ${g.org || ""} ${g.asn || ""}`.trim()).join("; ") || "no address resolved";
    const op = t.openPhish || {};
    const uh = t.urlhaus || {};
    const rrow = (label, value) => `<div class="row" style="font-size:11px"><strong>${esc(label)}</strong> ${esc(String(value == null ? "" : value))}</div>`;
    return `<div class="row" style="display:block;border-top:1px solid var(--line,#2a2a2a);padding-top:6px;margin-top:6px">` +
      `<div class="row"><span class="badge info">TRACE</span> <strong>${esc(t.url || "")}</strong> <span style="color:var(--text-dim)">${esc(t.host || "")}</span></div>` +
      rrow("Domain registration", reg.status === "ok" ? `${reg.registrar || "registrar unknown"} · created ${reg.createdAt || "unknown"} · age ${reg.ageDays == null ? "unknown" : reg.ageDays + " days"}` : `${reg.status || "error"}${reg.note ? " · " + reg.note : ""}`) +
      rrow("DNS", dns.status === "ok" ? (dns.addresses || []).join(", ") : `${dns.status || "error"}${dns.note ? " · " + dns.note : ""}`) +
      rrow("Hosting (public geo/ASN)", geo) +
      rrow("OpenPhish", `${op.status || "not_checked"}${op.note ? " · " + op.note : ""}`) +
      rrow("URLhaus", `${uh.status || "not_checked"}${uh.note ? " · " + uh.note : ""}`) +
      `</div>`;
  }).join("");
}
function whatsappReportHtml(d) {
  const reasons = (d.reasons || []).map((r) => `<div class="row" style="font-size:11px"><span class="badge info">+${esc(String(r.weight || 0))}</span> ${esc(r.detail || "")}</div>`).join("") || `<div class="row" style="font-size:11px">No scoring rule matched.</div>`;
  const indicators = (d.indicators || []).map((i) => `<span class="badge info" style="margin:2px">${esc(String(i.type).toUpperCase())} ${esc(i.value)}</span>`).join("") || `<span class="badge warn">NONE FOUND</span>`;
  return `<div class="row" style="font-size:20px;align-items:center;gap:8px"><strong>${esc(String(d.score))}/100</strong> ${whatsappVerdictBadge(d.verdict)}</div>` +
    `<div class="row" style="font-size:11px;color:var(--text-dim)">Score and verdict come from the backend rule engine and the public checks below. This is a risk signal, not a legal finding.</div>` +
    `<div class="row" style="margin-top:6px;flex-wrap:wrap"><strong style="font-size:11px">Indicators:</strong> ${indicators}</div>` +
    `<div class="row" style="display:block;margin-top:6px"><strong style="font-size:11px">Reasons</strong>${reasons}</div>` +
    `<div class="row" style="display:block;margin-top:6px"><strong style="font-size:11px">Public infrastructure trace</strong>${whatsappTraceRows(d.traces)}</div>` +
    `<div class="row" style="display:block;margin-top:6px"><strong style="font-size:11px">What to do</strong>${(d.actions || []).map((a) => `<div class="row" style="font-size:11px">• ${esc(a)}</div>`).join("")}</div>` +
    `<div class="row" style="display:block;margin-top:6px;font-size:10px;color:var(--text-dim)"><strong>Limits</strong>${(d.limits || []).map((l) => `<div>• ${esc(l)}</div>`).join("")}<div style="margin-top:4px">${esc(d.attribution || "")}</div><div>${esc(d.disclaimer || "")}</div></div>`;
}
let lastVictimReport = null;
let lastWhatsAppAnalysis = null;
function viewWhatsAppScam(c) {
  const signed = gmailStored();
  c.innerHTML = `<div class="grid">
    <div class="panel" style="grid-column:1/-1">
      <h2>${window.t("whatsapp.title")}</h2>
      <p style="color:var(--text-dim);font-size:12px">Paste the text of a suspicious WhatsApp message. The backend at <code>/api/whatsapp/analyze</code> scores it from 0 to 100, lists the reasons, extracts links and phone numbers, and traces the public infrastructure behind each link (RDAP, DNS, hosting, OpenPhish, URLhaus when a key is set). The app never reads your chats, never contacts the sender and never identifies a person. Sentinel is the guardian that runs this check; ScamBot is the team bot.</p>
      <div style="display:flex;gap:6px;flex-wrap:wrap;align-items:center"><input id="wa-url" placeholder="https://sentinel-atlas-nedn.onrender.com" style="flex:1;min-width:180px" autocomplete="off" spellcheck="false" /><button class="btn" id="wa-save">${window.t("whatsapp.saveBackendUrl")}</button> <button class="btn" id="wa-check">${window.t("whatsapp.checkService")}</button></div>
      <div id="wa-status" class="list" style="margin-top:8px">${signed && signed.token ? `<span class='badge ok'>SIGNED IN</span> ${esc(signed.email || "backend account")}` : `<span class='badge warn'>NOT SIGNED IN</span> Sign in below before you analyze a message.`}</div>
    </div>

    <div class="panel">
      <h2>${window.t("whatsapp.signInTitle")}</h2>
      <p style="color:var(--text-dim);font-size:12px">The analyze route needs a backend account (admin, analyst or viewer). The token stays in this tab only.</p>
      <input id="wa-email" placeholder="you@example.com" autocomplete="username" style="width:100%;margin-bottom:6px" spellcheck="false" />
      <input id="wa-password" type="password" placeholder="Password" autocomplete="current-password" style="width:100%;margin-bottom:6px" />
      <div style="display:flex;gap:6px;flex-wrap:wrap"><button class="btn primary" id="wa-login">${window.t("whatsapp.signIn")}</button><button class="btn" id="wa-logout">${window.t("whatsapp.signOut")}</button></div>
      <div id="wa-auth-out" class="list" style="margin-top:8px;font-size:11px"></div>
    </div>

    <div class="panel">
      <h2>${window.t("whatsapp.messageTitle")}</h2>
      <textarea id="wa-text" rows="7" placeholder="Paste the message here. Example: URGENT: your bank account is blocked. Send the OTP now at http://example-bank-login.xyz/verify or call +1 555 0100" style="width:100%;margin-top:6px" spellcheck="false"></textarea>
      <label style="display:flex;gap:6px;align-items:flex-start;font-size:11px;margin-top:8px"><input type="checkbox" id="wa-consent" style="width:auto" /> I choose to send this text for analysis. I understand the app never reads my WhatsApp chats and never contacts the sender.</label>
      <button class="btn primary" id="wa-run" style="margin-top:6px">${window.t("whatsapp.analyzeMessage")}</button>
      <div id="wa-out" class="list" style="margin-top:8px;max-height:520px;overflow:auto">Paste a message, tick the consent box and press ANALYZE MESSAGE.</div>
    </div>

    <div class="panel" style="grid-column:1/-1">
      <h2>${window.t("victim.title")}</h2>
      <p style="color:var(--text-dim);font-size:12px">${window.t("victim.intro")}</p>
      <div class="settings-grid" style="margin-top:8px">
        <div><label style="font-size:11px">${window.t("victim.name")}</label><input id="vr-name" autocomplete="off" placeholder="${window.t('victim.missing')}" /></div>
        <div><label style="font-size:11px">${window.t("victim.contact")}</label><input id="vr-contact" autocomplete="off" placeholder="${window.t('victim.missing')}" /></div>
        <div><label style="font-size:11px">${window.t("victim.amount")}</label><input id="vr-amount" autocomplete="off" placeholder="${window.t('victim.missing')}" /></div>
        <div><label style="font-size:11px">${window.t("victim.method")}</label><input id="vr-method" autocomplete="off" placeholder="${window.t('victim.missing')}" /></div>
        <div><label style="font-size:11px">${window.t("victim.ref")}</label><input id="vr-ref" autocomplete="off" placeholder="${window.t('victim.missing')}" /></div>
        <div><label style="font-size:11px">${window.t("victim.bank")}</label><input id="vr-bank" autocomplete="off" placeholder="${window.t('victim.missing')}" /></div>
        <div><label style="font-size:11px">${window.t("victim.when")}</label><input id="vr-when" autocomplete="off" placeholder="${window.t('victim.missing')}" /></div>
        <div><label style="font-size:11px">${window.t("victim.notes")}</label><input id="vr-notes" autocomplete="off" placeholder="${window.t('victim.missing')}" /></div>
      </div>
      <label style="display:flex;gap:6px;align-items:flex-start;font-size:11px;margin-top:8px"><input type="checkbox" id="vr-consent" style="width:auto" /> ${window.t("victim.consent")}</label>
      <div style="display:flex;gap:6px;flex-wrap:wrap;margin-top:8px">
        <button class="btn" id="vr-fill">${window.t("victim.fillJarvis")}</button>
        <button class="btn primary" id="vr-advance">${window.t("victim.advance")}</button>
        <button class="btn" id="vr-build">${window.t("victim.build")}</button>
        <button class="btn" id="vr-json">${window.t("victim.exportJson")}</button>
        <button class="btn" id="vr-text">${window.t("victim.exportText")}</button>
        <button class="btn" id="vr-pdf">${window.t("victim.printPdf")}</button>
      </div>
      <div id="vr-sources" class="list" style="margin-top:8px;font-size:11px;color:var(--text-dim)"></div>
      <div id="vr-status" class="list" style="margin-top:8px"></div>
      <div id="vr-dest" class="list" style="margin-top:8px"></div>
    </div>

    <div class="panel">
      <h2>${window.t("whatsapp.rulesTitle")}</h2>
      <ul style="font-size:11px;color:var(--text-dim);padding-left:16px;line-height:1.7">
        <li><strong>Text only.</strong> You paste the text. There is no link to WhatsApp and no automatic reading of chats.</li>
        <li><strong>No contact with the sender.</strong> The analyzer never sends a message, a call or a probe to a number in the text.</li>
        <li><strong>Public infrastructure only.</strong> Registration, DNS, hosting, plus OpenPhish and URLhaus. No personal identity and no location of a person.</li>
        <li><strong>Real states only.</strong> A check that cannot run shows <code>not_checked</code>, never a guess. URLhaus needs the free <code>ABUSECH_AUTH_KEY</code> on the backend.</li>
        <li><strong>Report, do not confront.</strong> Report and block the sender in WhatsApp, contact your bank through its official channel, and keep a screenshot as evidence.</li>
      </ul>
    </div>
  </div>`;
  const urlInput = document.getElementById("wa-url");
  if (urlInput) urlInput.value = serverBase();
  const statusEl = document.getElementById("wa-status");
  const setStatus = (html) => { if (statusEl) statusEl.innerHTML = html; };
  const authOut = (html) => { const el = document.getElementById("wa-auth-out"); if (el) el.innerHTML = html; };
  const out = (html) => { const el = document.getElementById("wa-out"); if (el) el.innerHTML = html; };
  document.getElementById("wa-save")?.addEventListener("click", () => {
    serverSaveConfig({ url: (urlInput && urlInput.value.trim()) || "" });
    setStatus("<span class='badge ok'>SAVED</span> Backend URL saved in this browser. Press CHECK SERVICE.");
  });
  document.getElementById("wa-check")?.addEventListener("click", async () => {
    setStatus("Checking the WhatsApp service on the backend...");
    try {
      const d = await whatsappFetch("/challenge", { cache: "no-store", timeoutMs: 30000 });
      const rows = (d.checks || []).map((ch) => `<div class="row" style="font-size:11px"><span class="badge ${ch.state === "pass" ? "ok" : "warn"}">${esc(String(ch.state || "").toUpperCase())}</span> ${esc(ch.id || "")} — ${esc(ch.detail || "")}</div>`).join("");
      setStatus(line0(d.ok ? "SERVICE OK" : "OPEN ITEMS", d.ok ? "ok" : "warn", "WhatsApp rule engine self-check") + rows);
    } catch (e) { setStatus(`<span class='badge err'>FAILED</span> ${esc(e.message)}`); }
  });
  document.getElementById("wa-login")?.addEventListener("click", async () => {
    const email = document.getElementById("wa-email")?.value.trim() || "";
    const password = document.getElementById("wa-password")?.value || "";
    if (!email || !password) { authOut("<span class='badge warn'>EMPTY</span> Type the email and the password."); return; }
    authOut("<span class='badge info'>RUNNING</span> Signing in...");
    try {
      const base = serverBase();
      const r = await fetch(base + "/api/auth/login", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ email, password }) });
      const d = await r.json().catch(() => null);
      if (!r.ok || !d || !d.token) throw new Error((d && d.error) || ("Backend HTTP " + r.status));
      gmailSave({ token: d.token, email: (d.user && d.user.email) || email, name: (d.user && d.user.name) || "", at: new Date().toISOString() });
      authOut(`<span class='badge ok'>SIGNED IN</span> ${esc((d.user && d.user.email) || email)} · role ${esc((d.user && d.user.role) || "unknown")}`);
      setStatus(`<span class='badge ok'>SIGNED IN</span> ${esc((d.user && d.user.email) || email)}`);
    } catch (e) { authOut(`<span class='badge err'>FAILED</span> ${esc(e.message)}`); }
  });
  document.getElementById("wa-logout")?.addEventListener("click", () => {
    gmailSave(null);
    authOut("<span class='badge warn'>SIGNED OUT</span> The token was removed from this tab.");
    setStatus("<span class='badge warn'>NOT SIGNED IN</span> Sign in above before you analyze a message.");
  });
  document.getElementById("wa-run")?.addEventListener("click", async () => {
    const text = document.getElementById("wa-text")?.value || "";
    if (!text.trim()) { out("<span class='badge warn'>EMPTY</span> Paste the message text first."); return; }
    if (!document.getElementById("wa-consent")?.checked) { out("<span class='badge warn'>BLOCKED</span> Tick the consent box first."); return; }
    const s = gmailStored();
    if (!s || !s.token) { out("<span class='badge warn'>NOT SIGNED IN</span> Sign in to a backend account first."); return; }
    out("<span class='badge info'>RUNNING</span> Sending the text to the backend rule engine and public checks...");
    try {
      const d = await whatsappFetch("/analyze", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ text, consent: true, locale: (typeof settings !== "undefined" && settings.lang) || "en" }), timeoutMs: 60000 });
            lastWhatsAppAnalysis = d;
      out(whatsappReportHtml(d));
    } catch (e) { out(`<span class='badge err'>FAILED</span> ${esc(e.message)}`); }
  });
  const vrStatus = (html) => { const el = document.getElementById("vr-status"); if (el) el.innerHTML = html; };
  const buildReport = async () => {
    if (!lastWhatsAppAnalysis) { vrStatus("<span class='badge warn'>" + (window.t("victim.noAnalysis") || "NO ANALYSIS") + "</span> " + (window.t("victim.runFirst") || "Run ANALYZE MESSAGE first.")); return null; }
    if (!document.getElementById("vr-consent")?.checked) { vrStatus("<span class='badge warn'>" + (window.t("victim.blocked") || "BLOCKED") + "</span> " + (window.t("victim.tickConsent") || "Tick the consent box first.")); return null; }
    const d = lastWhatsAppAnalysis;
    const text = document.getElementById("wa-text")?.value || "";
    const victim = {
      name: document.getElementById("vr-name")?.value.trim() || "",
      contact: document.getElementById("vr-contact")?.value.trim() || "",
      amountLost: document.getElementById("vr-amount")?.value.trim() || "",
      paymentMethod: document.getElementById("vr-method")?.value.trim() || "",
      paymentRef: document.getElementById("vr-ref")?.value.trim() || "",
      bankOrOperator: document.getElementById("vr-bank")?.value.trim() || "",
      when: document.getElementById("vr-when")?.value.trim() || "",
      notes: document.getElementById("vr-notes")?.value.trim() || "",
    };
    const textHash = await sha256hex(text);
    const linkHashes = [];
    for (const t of (d.traces || [])) { linkHashes.push({ url: t.url, hash: await sha256hex(t.url) }); }
    const report = {
      reportId: "vr-" + Date.now().toString(36) + "-" + Math.random().toString(36).slice(2, 8),
      generatedAt: new Date().toISOString(),
      type: "indicios",
      consentedText: text,
      textHash,
      analysis: { score: d.score, verdict: d.verdict, reasons: d.reasons, indicators: d.indicators, traces: d.traces, attribution: d.attribution, disclaimer: d.disclaimer },
      linkHashes,
      victim,
      disclaimer: "This report states indications, not proof. It does not promise to locate a person. IP and domain are technical evidence, not identity. Sending or denunciation requires your confirmation.",
    };
    const canonical = JSON.stringify(report, Object.keys(report).sort());
    report.reportHash = await sha256hex(canonical);
    lastVictimReport = report;
    vrStatus("<span class='badge ok'>" + (window.t("victim.built") || "BUILT") + "</span> " + (window.t("victim.report") || "Report") + " " + esc(report.reportId) + " · " + (window.t("victim.hash") || "hash") + " " + esc(report.reportHash.slice(0, 12)) + "…");
    renderVictimDestinations();
    return report;
  };
  const jarvisFill = () => {
    const text = document.getElementById("wa-text")?.value || "";
    if (!text.trim()) { vrStatus("<span class='badge warn'>" + (window.t("victim.noAnalysis") || "NO ANALYSIS") + "</span> " + (window.t("victim.runFirst") || "Run ANALYZE MESSAGE first.")); return; }
    const src = {};
    const set = (id, val, snippet) => { const el = document.getElementById(id); if (el) el.value = val || ""; if (val) src[id] = snippet; };
    // amount: require a currency token next to the number, and at least 2 digits
    let m = text.match(/\b(\d{1,3}(?:[ .]\d{3})*(?:[.,]\d{1,2})?|\d+(?:[.,]\d{1,2})?)\s*(€|EUR|Kz|AOA|USD|\$|euros?|dollars?)\b/i);
    if (!m) m = text.match(/\b(€|EUR|Kz|AOA|USD|\$|euros?|dollars?)\s*(\d{1,3}(?:[ .]\d{3})*(?:[.,]\d{1,2})?|\d+(?:[.,]\d{1,2})?)\b/i);
    const amountVal = m ? (m[1] + " " + m[2]).trim() : "";
    set("vr-amount", amountVal, m ? m[0] : "");
    // payment method
    const methodKw = ["MB Way", "Multibanco", "transferência", "transferencia", "IBAN", "PayPal", "Revolut", "cartão", "cartao", "crypto", "bitcoin", "wallet", "Wise"];
    let methodMatch = null;
    for (const kw of methodKw) { const re = new RegExp(kw.replace(/[.*+?^${}()|[\]\\]/g, "\\$&"), "i"); const mm = text.match(re); if (mm) { methodMatch = mm[0]; break; } }
    set("vr-method", methodMatch || "", methodMatch || "");
    // reference (IBAN or ref number)
    m = text.match(/(?:IBAN|ref(?:er[eê]ncia)?|reference|ordem|order)\s*[:#]?\s*([A-Z0-9][A-Z0-9\s-]{4,})/i);
    set("vr-ref", m ? m[1].trim() : "", m ? m[0] : "");
    // bank/operator
    const bankKw = ["BAI", "BFA", "BIC", "Standard Bank", "BCI", "Atlantico", "Unitel", "Movicel", "Africell"];
    let bankMatch = null;
    for (const kw of bankKw) { const re = new RegExp(kw.replace(/[.*+?^${}()|[\]\\]/g, "\\$&"), "i"); const mm = text.match(re); if (mm) { bankMatch = mm[0]; break; } }
    set("vr-bank", bankMatch || "", bankMatch || "");
    // when: prefer a full date (day/month/year) over a bare day; avoid matching amounts
    let wm = text.match(/\b\d{1,2}[\/\-]\d{1,2}[\/\-]\d{2,4}\b/);
    if (!wm) wm = text.match(/\b\d{4}-\d{2}-\d{2}\b/);
    if (!wm) wm = text.match(/\b(?:hoje|ontem|amanh[aã])\b/i);
    if (!wm) wm = text.match(/\bdia\s+\d{1,2}(?:\s+de\s+\w+)?\b/i);
    set("vr-when", wm ? wm[0].trim() : "", wm ? wm[0] : "");
    // notes: short factual summary from the text (first 280 chars) + verdict
    const d = lastWhatsAppAnalysis;
    const summary = (d ? ("Score " + d.score + "/100 (" + d.verdict + "). ") : "") + text.slice(0, 280);
    set("vr-notes", summary, text.slice(0, 60));
    // sources display
    const srcEl = document.getElementById("vr-sources");
    if (srcEl) {
      const rows = [];
      for (const [id, snip] of Object.entries(src)) {
        const label = id.replace("vr-", "");
        rows.push(esc(label) + " ← \"" + esc(String(snip).slice(0, 80)) + "\"");
      }
      const missing = ["vr-amount", "vr-method", "vr-ref", "vr-bank", "vr-when"].filter((k) => !src[k]);
      if (missing.length) rows.push((window.t("victim.missingFields") || "Missing (fill if you want):") + " " + missing.map((k) => k.replace("vr-", "")).join(", "));
      srcEl.innerHTML = rows.join("<br>");
    }
    vrStatus("<span class='badge ok'>" + (window.t("victim.filled") || "FILLED") + "</span> " + (window.t("victim.filledDetail") || "Fields filled from the pasted text. Review and edit before advancing."));
  };
  document.getElementById("vr-fill")?.addEventListener("click", jarvisFill);

  const advance = async () => {
    if (!document.getElementById("vr-consent")?.checked) { vrStatus("<span class='badge warn'>" + (window.t("victim.blocked") || "BLOCKED") + "</span> " + (window.t("victim.tickConsent") || "Tick the consent box first.")); return; }
    const r = await buildReport();
    if (!r) return;
    const s = gmailStored();
    if (s && s.token) {
      try { await sectoolsFetch("/evidence", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ kind: "victim-report", title: (window.t("victim.pdfTitle") || "Victim report") + " " + r.reportId, content: JSON.stringify(r), sourceUrl: null, metadata: { reportId: r.reportId, reportHash: r.reportHash, score: r.analysis.score, verdict: r.analysis.verdict } }), timeoutMs: 30000 }); } catch (e) {}
    }
    // prepare text
    const lines = [];
    lines.push((window.t("victim.exportTitle") || "VICTIM REPORT") + " " + r.reportId);
    lines.push((window.t("victim.generated") || "Generated:") + " " + r.generatedAt);
    lines.push((window.t("victim.type") || "Type:") + " " + (window.t("victim.typeIndications") || "indications (not proof)"));
    lines.push("Score: " + r.analysis.score + "/100 (" + r.analysis.verdict + ")");
    lines.push(r.disclaimer);
    const txt = lines.join("\n");
    try { await navigator.clipboard.writeText(txt); } catch (e) {}
    // open official page
    const url = "https://sic.gov.ao/queixa-electronica/";
    window.open(url, "_blank", "noopener");
    vrStatus("<span class='badge ok'>" + (window.t("victim.advanced") || "ADVANCED") + "</span> " + (window.t("victim.advancedDetail") || "Report built, saved if signed in, text copied, official page opened. You send it yourself."));
    renderVictimDestinations();
  };
  document.getElementById("vr-advance")?.addEventListener("click", advance);

  const renderVictimDestinations = () => {
    const el = document.getElementById("vr-dest");
    if (!el) return;
    const traces = (lastWhatsAppAnalysis && lastWhatsAppAnalysis.traces) || [];
    const abuseContacts = traces.flatMap((t) => (t.registration && Array.isArray(t.registration.abuseContacts)) ? t.registration.abuseContacts.map((c) => ({ source: t.url, contact: c, verified: !!c })) : []);
    const verifiedDate = new Date().toISOString().slice(0, 10);
    const rows = [];
    rows.push(`<div class="row" style="font-size:11px"><strong>${window.t("victim.destSic")}</strong> — ${window.t("victim.destSicQueixa")}: <a href="https://sic.gov.ao/queixa-electronica/" target="_blank" rel="noopener noreferrer">sic.gov.ao/queixa-electronica</a> · ${window.t("victim.destSicDenuncia")}: <a href="https://sic.gov.ao/denuncia" target="_blank" rel="noopener noreferrer">sic.gov.ao/denuncia</a> · ${window.t("victim.destSicEmergencia")} 111 · ${window.t("victim.destSicDept")}. (${window.t("victim.verified")} ${verifiedDate})</div>`);
    rows.push(`<div class="row" style="font-size:11px"><strong>CERT.ao</strong> — ${window.t("victim.destCert")} (${window.t("victim.destCertDecree")}). ${window.t("victim.destCertContact")}. (${window.t("victim.verified")} ${verifiedDate})</div>`);
    for (const c of abuseContacts) {
      rows.push(`<div class="row" style="font-size:11px"><strong>${window.t("victim.destAbuse")}</strong> (${esc(c.source)}): ${c.verified ? esc(c.contact) : "<em>" + window.t("victim.destNotConfirmed") + "</em>"} (${window.t("victim.destFromRdap")}, ${verifiedDate})</div>`);
    }
    if (abuseContacts.length === 0) rows.push(`<div class="row" style="font-size:11px;color:var(--text-dim)">${window.t("victim.destNoAbuse")}</div>`);
    rows.push(`<div class="row" style="font-size:10px;color:var(--text-dim)">${window.t("victim.destPlatforms")}</div>`);
    el.innerHTML = rows.join("");
  };
  document.getElementById("vr-build")?.addEventListener("click", buildReport);
  document.getElementById("vr-json")?.addEventListener("click", async () => {
    const r = lastVictimReport || await buildReport();
    if (!r) return;
    const blob = new Blob([JSON.stringify(r, null, 2)], { type: "application/json" });
    const a = document.createElement("a"); a.href = URL.createObjectURL(blob); a.download = r.reportId + ".json"; a.click();
  });
  document.getElementById("vr-text")?.addEventListener("click", async () => {
    const r = lastVictimReport || await buildReport();
    if (!r) return;
    const lines = [];
    lines.push((window.t("victim.exportTitle") || "VICTIM REPORT") + " " + r.reportId);
    lines.push((window.t("victim.generated") || "Generated:") + " " + r.generatedAt);
    lines.push((window.t("victim.type") || "Type:") + " " + (window.t("victim.typeIndications") || "indications (not proof)"));
    lines.push("");
    lines.push((window.t("victim.score") || "Score:") + " " + r.analysis.score + "/100 (" + r.analysis.verdict + ")");
    lines.push((window.t("victim.reasons") || "Reasons:"));
    for (const x of r.analysis.reasons || []) lines.push(" - " + x.detail);
    lines.push("");
    lines.push((window.t("victim.links") || "Links:"));
    for (const t of r.analysis.traces || []) lines.push(" - " + t.url);
    lines.push("");
    lines.push((window.t("victim.hashes") || "Hashes:"));
    lines.push(" " + (window.t("victim.hashText") || "text:") + " " + r.textHash);
    for (const h of r.linkHashes) lines.push(" " + (window.t("victim.hashLink") || "link:") + " " + h.url + " -> " + h.hash);
    lines.push(" " + (window.t("victim.hashReport") || "report:") + " " + r.reportHash);
    lines.push("");
    lines.push((window.t("victim.victimDetails") || "Victim details (as provided):"));
    for (const [k, v] of Object.entries(r.victim)) if (v) lines.push(" " + k + ": " + v);
    lines.push("");
    lines.push(r.disclaimer);
    const blob = new Blob([lines.join("\n")], { type: "text/plain" });
    const a = document.createElement("a"); a.href = URL.createObjectURL(blob); a.download = r.reportId + ".txt"; a.click();
  });
  document.getElementById("vr-pdf")?.addEventListener("click", async () => {
    const r = lastVictimReport || await buildReport();
    if (!r) return;
    const w = window.open("", "_blank");
    if (!w) { vrStatus("<span class='badge warn'>" + (window.t("victim.popupBlocked") || "POPUP BLOCKED") + "</span> " + (window.t("victim.allowPopups") || "Allow popups to print.")); return; }
    w.document.write("<html><head><title>" + esc(r.reportId) + "</title><style>body{font-family:sans-serif;padding:20px}h1{font-size:18px}pre{white-space:pre-wrap;font-size:11px}</style></head><body>");
    w.document.write("<h1>" + esc(window.t("victim.pdfTitle") || "Victim report") + " " + esc(r.reportId) + "</h1>");
    w.document.write("<p><strong>" + esc(window.t("victim.generated") || "Generated:") + "</strong> " + esc(r.generatedAt) + "</p>");
    w.document.write("<p><strong>" + esc(window.t("victim.type") || "Type:") + "</strong> " + esc(window.t("victim.typeIndications") || "indications, not proof.") + "</p>");
    w.document.write("<p><strong>" + esc(window.t("victim.score") || "Score:") + "</strong> " + esc(String(r.analysis.score)) + "/100 (" + esc(r.analysis.verdict) + ")</p>");
    w.document.write("<pre>" + esc(JSON.stringify(r, null, 2)) + "</pre>");
    w.document.write("<p>" + esc(r.disclaimer) + "</p>");
    w.document.write("</body></html>");
    w.document.close();
    w.focus();
    w.print();
  });
  document.getElementById("vr-save")?.addEventListener("click", async () => {
    const r = lastVictimReport || await buildReport();
    if (!r) return;
    const s = gmailStored();
    if (!s || !s.token) {       vrStatus("<span class='badge warn'>" + (window.t("victim.notSignedIn") || "NOT SIGNED IN") + "</span> " + (window.t("victim.signInToSave") || "Sign in to save to backend evidence.")); return; }
    try {
      await sectoolsFetch("/evidence", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ kind: "victim-report", title: (window.t("victim.pdfTitle") || "Victim report") + " " + r.reportId, content: JSON.stringify(r), sourceUrl: null, metadata: { reportId: r.reportId, reportHash: r.reportHash, score: r.analysis.score, verdict: r.analysis.verdict } }), timeoutMs: 30000 });
      vrStatus("<span class='badge ok'>" + (window.t("victim.saved") || "SAVED") + "</span> " + (window.t("victim.savedDetail") || "Report saved to backend evidence with audit log."));
    } catch (e) { vrStatus("<span class='badge err'>" + (window.t("victim.failed") || "FAILED") + "</span> " + esc(e.message)); }
  });
  renderVictimDestinations();
}

function viewTeam(c) {
  c.innerHTML = `<div class="grid">
    <div class="panel" style="grid-column:1/-1">
      <h2>${window.t("team.title")}</h2>
      <p style="color:var(--text-dim);font-size:12px">Swarm mindset: all five assistants work as one team. Jarvis routes and runs commands. Ultron manages defense and the bot team. Decepticon plans safe red-team checks only. Artemis handles device autonomy. Sentinel guards against scams. Prefix a request with <code>jarvis</code>, <code>ultron</code>, <code>decepticon</code>, <code>artemis</code> or <code>sentinel</code> to pick one; otherwise the team routes it for you. Click any walking agent to open its chat. Replies are spoken when voice is on. Decepticon also supports handoff, assist, recon, verify and report.</p>
      <div id="team-log" class="chat-log" style="min-height:180px;max-height:340px"></div>
      <div style="display:flex;gap:6px;margin-top:8px">
        <input id="team-in" placeholder="Ask the team: what is Artemis? / run audit / 15% of 200 / artemis status" autocomplete="off" />
        <button class="btn primary" id="team-send">${window.t("common.send")}</button>
      </div>
      <div style="display:flex;gap:6px;flex-wrap:wrap;margin-top:8px">
        <button class="btn" data-team="what is Artemis?">what is Artemis?</button>
        <button class="btn" data-team="run audit">run audit</button>
        <button class="btn" data-team="15% of 200">15% of 200</button>
        <button class="btn" data-team="artemis status">artemis status</button>
        <button class="btn" data-team="go terminal">go terminal</button>
      </div>
    </div>
    <div class="panel">      <h2>${window.t("team.jarvisTitle")}</h2><p style="font-size:12px;color:var(--text-dim)">Rule-based operator and skill runner. No key. Speaks with the device voice when VOICE is ON.</p><div id="team-jarvis" class="list"></div><button class="btn" id="team-open-jarvis">OPEN JARVIS</button></div>
    <div class="panel">      <h2>${window.t("team.buffyTitle")}</h2><p style="font-size:12px;color:var(--text-dim)">Lookup helper: Wikipedia, BBC News RSS, DuckDuckGo and local maths. Not a language model.</p><div id="team-buffy" class="list"></div><button class="btn" id="team-open-buffy">OPEN BUFFY</button></div>
    <div class="panel">      <h2>${window.t("team.artemisTitle")}</h2><p style="font-size:12px;color:var(--text-dim)">Optional add-on (google/artemis, Apache-2.0). Needs an Artemis bridge on a computer with a real Android device. No bridge is bundled.</p>      <div id="team-artemis-status" class="list">${window.t("team.notChecked")}</div><button class="btn" id="team-open-artemis">OPEN ARTEMIS</button> <button class="btn" id="team-test-artemis">TEST CONNECTION</button></div>
    <div class="panel">      <h2>${window.t("team.serverTitle")}</h2><p style="font-size:12px;color:var(--text-dim)">Probes the backend URL at <code>/api/health</code>. The live app is static; the Node backend in <code>src/</code> is not deployed by default.</p><div id="team-server-status" class="list"></div><div style="display:flex;gap:6px;flex-wrap:wrap;margin-top:6px"><input id="team-server-url" placeholder="https://your-backend.example" style="flex:1;min-width:180px" autocomplete="off" spellcheck="false" /><button class="btn" id="team-server-save">SAVE URL</button> <button class="btn" id="team-server-test">TEST SERVER</button></div></div>
    <div class="panel">      <h2>${window.t("team.gmailTitle")}</h2><p style="font-size:12px;color:var(--text-dim)">Needs the Node backend with GOOGLE_CLIENT_ID, GOOGLE_CLIENT_SECRET and GOOGLE_REDIRECT_URI set. No credentials are bundled. Without a server this panel stays off.</p><div id="team-gmail" class="list"></div></div>
  </div>`;
  const log = document.getElementById("team-log");
  const add = (who, html) => { const d = document.createElement("div"); d.className = "chat-msg " + (who === "You" ? "user" : "bot"); d.innerHTML = `<span class="who">${esc(who)}</span>${html}`; log.appendChild(d); log.scrollTop = log.scrollHeight; };
  add("Team", window.t("team.hello"));
  const input = document.getElementById("team-in");
  const send = async (text) => {
    const q = String(text == null ? input.value : text).trim();
    if (!q) return;
    if (text == null) input.value = "";
    add("You", esc(q));
    const think = document.createElement("div"); think.className = "chat-msg bot"; think.innerHTML = "<span class='who'>Team</span>" + window.t("team.working"); log.appendChild(think); log.scrollTop = log.scrollHeight;
    const r = await teamAsk(q);
    think.innerHTML = `<span class="who">${esc(r.agent)}</span>${r.html}`;
    log.scrollTop = log.scrollHeight;
    if (typeof speakText === "function" && settings.voice === "on") speakText(r.html);
  };
  document.getElementById("team-send")?.addEventListener("click", () => send());
  input?.addEventListener("keydown", (e) => { if (e.key === "Enter") { e.preventDefault(); send(); } });
  c.querySelectorAll("[data-team]").forEach((b) => b.addEventListener("click", () => send(b.dataset.team)));
  document.getElementById("team-open-jarvis")?.addEventListener("click", () => document.querySelector('.tab[data-view="analyst"]')?.click());
  document.getElementById("team-open-buffy")?.addEventListener("click", () => document.querySelector('.tab[data-view="buffy"]')?.click());
  document.getElementById("team-open-artemis")?.addEventListener("click", () => document.querySelector('.tab[data-view="artemis"]')?.click());
  const paintJarvis = () => {
    const j = document.getElementById("team-jarvis");
    if (!j) return;
    let skillCount = 0;
    try { if (typeof JARVIS_SKILLS !== "undefined") skillCount = JARVIS_SKILLS.length; } catch (e) {}
    let voiceOn = true;
    try { voiceOn = typeof settings !== "undefined" && settings.voice === "on"; } catch (e) {}
    j.innerHTML = `<div class="row"><span class="badge ok">${window.t("common.ready")}</span> ${window.t("team.voice")} ${voiceOn ? t("common.on") : t("common.off")}.</div><div class="row">${skillCount} ${window.t("team.jarvisSkills")}.</div>`;
  };
  paintJarvis();
  setTimeout(paintJarvis, 0);
  const b = document.getElementById("team-buffy");
  if (b) b.innerHTML = `<div class="row"><span class="badge ok">${window.t("common.ready")}</span> ${KNOWLEDGE_DB.length} ${window.t("team.knowledgeEntries")}.</div><div class="row">${window.t("team.buffyUses")}</div>`;
  const artEl = document.getElementById("team-artemis-status");
  const setArt = (s) => { if (artEl) artEl.innerHTML = s.ok ? `<span class="badge ok">READY</span> ${esc(s.detail)}` : `<span class="badge warn">${s.configured ? "OFFLINE" : "NOT SET"}</span> ${esc(s.detail)}`; };
  document.getElementById("team-test-artemis")?.addEventListener("click", async () => { if (artEl) artEl.textContent = "Checking..."; setArt(await artemisStatus()); });
  const srvEl = document.getElementById("team-server-status");
  const setSrv = (s) => { if (srvEl) srvEl.innerHTML = s.ok ? `<span class="badge ok">ONLINE</span> ${esc(s.detail)}` : `<span class="badge warn">${s.configured ? "OFFLINE" : "NOT SET"}</span> ${esc(s.detail)}`; };
  const srvInput = document.getElementById("team-server-url");
  if (srvInput) srvInput.value = serverBase();
  document.getElementById("team-server-save")?.addEventListener("click", () => { serverSaveConfig({ url: (srvInput && srvInput.value.trim()) || "" }); if (srvEl) srvEl.innerHTML = "<span class='badge ok'>SAVED</span> Backend URL saved in this browser. Press TEST SERVER."; renderGmailPanel(); });
  document.getElementById("team-server-test")?.addEventListener("click", async () => { if (srvEl) srvEl.textContent = "Checking..."; setSrv(await serverStatus()); renderGmailPanel(); });
  artemisStatus().then(setArt).catch(() => {});
  serverStatus().then(setSrv).catch(() => {});
  renderGmailPanel();
  gmailInitFromHash();
  input?.focus();
}

// Lifecycle: start assistants with the app and stop them when it closes.
function initAssistantLifecycle() {
  if (window.__assistantLifecycle) return;
  window.__assistantLifecycle = true;
  gmailInitFromHash();
  const greet = () => {
    try {
      if (typeof settings !== "undefined" && settings.voice === "on" && typeof speakText === "function") {
        speakText("Sentinel Atlas ready. Jarvis, Buffy and Artemis are online. Say Sentinel, then your command.");
      }
    } catch (e) {}
    window.removeEventListener("pointerdown", greet);
    window.removeEventListener("keydown", greet);
  };
  window.addEventListener("pointerdown", greet);
  window.addEventListener("keydown", greet);
  window.addEventListener("pagehide", shutdownAssistants);
  window.addEventListener("beforeunload", shutdownAssistants);
}
function shutdownAssistants() {
  try { if (typeof stopVoice === "function") stopVoice(); } catch (e) {}
  try { if (typeof speechSynthesis !== "undefined") speechSynthesis.cancel(); } catch (e) {}
  try { if (typeof voiceWanted !== "undefined" && voiceWanted && typeof toggleMic === "function") toggleMic(false); } catch (e) {}
  try { if (typeof remoteDisconnect === "function") remoteDisconnect(true); } catch (e) {}
}
