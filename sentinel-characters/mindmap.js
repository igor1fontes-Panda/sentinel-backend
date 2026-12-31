// Sentinel Atlas — Live Mind Map (real-time architecture and action trace).
// Zero dependencies, SVG only. Works offline and on Android. No fake data: every pulse comes from a real app event.
const TRACE_KEY = "sentinel.trace.v1";
const TRACE_MAX = 80;
const TRACE_TYPES = { network: "NET", command: "CMD", view: "VIEW", guardian: "GRD", debug: "DBG", selfheal: "HEAL", alert: "ALERT", feed: "FEED", tool: "TOOL", backend: "API", system: "SYS", error: "ERR" };
const TRACE_COLORS = { network: "#00e5ff", command: "#00ff9d", view: "#7df9ff", guardian: "#ffb347", debug: "#ffb347", selfheal: "#b388ff", alert: "#ff4d6d", feed: "#00e5ff", tool: "#ff85c8", backend: "#ff85c8", system: "#6fb89a", error: "#ff4d6d" };

let traceEvents = [];
let traceStats = { network: 0, command: 0, view: 0, guardian: 0, debug: 0, selfheal: 0, alert: 0, feed: 0, tool: 0, backend: 0, system: 0, error: 0 };
(function traceRestore() {
  try {
    const d = JSON.parse(localStorage.getItem(TRACE_KEY) || "null");
    if (d && Array.isArray(d.events)) traceEvents = d.events.slice(-TRACE_MAX);
    if (d && d.stats && typeof d.stats === "object") {
      for (const k of Object.keys(traceStats)) if (Number.isFinite(Number(d.stats[k]))) traceStats[k] = Number(d.stats[k]);
    }
  } catch (e) {}
})();
function tracePersist() {
  try { localStorage.setItem(TRACE_KEY, JSON.stringify({ events: traceEvents.slice(-TRACE_MAX), stats: traceStats })); } catch (e) {}
}

// ---------- Graph model (real app structure: sources -> frontend -> protocols -> backend -> tools) ----------
const MM_LAYERS = [
  { id: "sources", label: "SOURCES", color: "#00e5ff", x: 12, w: 176 },
  { id: "frontend", label: "FRONTEND PWA", color: "#00ff9d", x: 300, w: 190 },
  { id: "protocols", label: "PROTOCOLS & GUARDRAILS", color: "#ffb347", x: 580, w: 190 },
  { id: "backend", label: "BACKEND API", color: "#ff4da6", x: 870, w: 180 },
  { id: "tools", label: "TOOLS HOST", color: "#b388ff", x: 1080, w: 168 },
];
function mmSafe(fn, fallback) { try { const v = fn(); return v == null || v === "" ? fallback : String(v); } catch (e) { return fallback; } }
function mmToolStatus(name) {
  try {
    const b = mmState.backend;
    if (!b || !b.checked) return "not checked";
    if (!b.configured) return "no backend URL";
    if (!b.online) return "backend offline";
    if (name === "cyberchef") {
      const c = b.cyberchef;
      return c && c.available ? "READY (built-in)" : "MISSING";
    }
    const t = b.tools && b.tools[name];
    if (!t) return "unknown";
    return t.available ? "READY" : "MISSING";
  } catch (e) { return "unknown"; }
}
const MM_NODES = [
  // Sources
  { id: "feeds", layer: "sources", x: 100, y: 90, label: "Public Feeds", desc: "Keyless real feeds: SANS DShield, USGS, Recent Breaches, GeoJS, ransomware.live, CISA KEV, TLE, OffSeq Mirage, GDACS.", view: "live", status: () => mmSafe(() => PUBLIC_FEEDS.length + " feeds", "feeds") },
  { id: "worker", layer: "sources", x: 100, y: 240, label: "Worker Proxy", desc: "Cloudflare Worker /api/proxy. Host allowlist blocks SSRF and returns 403 for other hosts. No server secrets in the static app.", view: "worker", status: () => "allowlist proxy" },
  { id: "external", layer: "sources", x: 100, y: 390, label: "OSINT & Research", desc: "Wikipedia, DuckDuckGo, RSS news, DNS and your own LLM provider keys. Research only when you ask.", view: "osint", status: () => "research only" },
  { id: "artemis", layer: "sources", x: 100, y: 540, label: "Artemis Bridge", desc: "Optional local bridge (tools/artemis-bridge.mjs) for real Artemis tasks. Not set means not configured.", view: "artemis", status: () => "optional bridge" },
  // Frontend
  { id: "shell", layer: "frontend", x: 395, y: 80, label: "PWA Shell", desc: "index.html, styles.css, app.js, agents.js, knowledge.js, mindmap.js, globe.js and the service worker cache.", view: "dashboard", status: () => mmSafe(() => document.querySelectorAll(".tab[data-view]").length + " tabs", "PWA") },
  { id: "views", layer: "frontend", x: 395, y: 190, label: "Views & Tabs", desc: "Dashboard, Threat Alerts, Globe, Live Intel, OSINT, Geo, Evidence, Knowledge, Auto Agent, AI Analyst, Buffy, Guardian, Debugger, Bots, Worker, Manager, Terminal, Field Kit, OWASP/NIST, Security Tools, Command Center and more.", view: "dashboard", status: () => mmSafe(() => document.querySelectorAll(".tab[data-view]").length + " views", "views") },
  { id: "jarvis", layer: "frontend", x: 395, y: 300, label: "Jarvis / Auto Agent", desc: "Rule-based command router and Auto Agent. Skills, voice commands, view control, scans, self-heal and security tool commands.", view: "analyst", status: () => mmSafe(() => JARVIS_SKILLS.length + " skills", "commands") },
  { id: "buffy", layer: "frontend", x: 395, y: 410, label: "Buffy & AI Analyst", desc: "Retrieval assistant and knowledge lookup. Uses real sources and your own LLM key only when set.", view: "buffy", status: () => mmSafe(() => KNOWLEDGE_DB.length + " entries", "lookup") },
  { id: "guardian", layer: "frontend", x: 395, y: 520, label: "AI Guardian / Debugger", desc: "Runtime monitor, incident log, safe auto-fix, OWASP synergy and backend Backdoor Guardian report.", view: "guardian", status: () => mmSafe(() => guardianIncidents.length + " incidents", "monitor") },
  { id: "manager", layer: "frontend", x: 395, y: 630, label: "Ops Manager / Bots", desc: "Ops Manager plan, Bot Team, Team, Artemis and playbooks. Runs feed audit, diagnostics and Guardian with your permission.", view: "manager", status: () => "plan + bots" },
  { id: "storage", layer: "frontend", x: 395, y: 740, label: "Local Storage & Evidence", desc: "Settings, incidents, evidence with SHA-256 hashes, trace log and agent log. Stored on this device only.", view: "evidence", status: () => mmSafe(() => getEvidence().length + " evidence", "local") },
  // Protocols
  { id: "csp", layer: "protocols", x: 675, y: 80, label: "CSP & Headers", desc: "Content-Security-Policy meta tag, pinned CDN scripts, nosniff, X-Frame-Options, Referrer-Policy, HSTS and Permissions-Policy.", view: "compliance", status: () => "meta + headers" },
  { id: "tls", layer: "protocols", x: 675, y: 170, label: "HTTPS / TLS", desc: "Transport encryption. The live site uses HTTPS. Local backend tests use localhost.", view: "compliance", status: () => mmSafe(() => location.protocol === "https:" ? "TLS active" : "local HTTP", "TLS") },
  { id: "ssrf", layer: "protocols", x: 675, y: 260, label: "SSRF Allowlist", desc: "Worker proxy host allowlist plus backend Nmap target allowlist (SECURITY_TOOLS_ALLOWED_TARGETS).", view: "worker", status: () => "allowlist" },
  { id: "owasp", layer: "protocols", x: 675, y: 350, label: "OWASP / NIST", desc: "OWASP Top 10:2025 and NIST CSF 2.0 checks. They run in Guardian, Debugger, self-heal and the Ops Manager plan.", view: "compliance", status: () => "A01–A10" },
  { id: "auth", layer: "protocols", x: 675, y: 450, label: "JWT / RBAC", desc: "API writes need a signed JWT. Roles: admin, analyst, viewer. Login and register are the only public writes.", view: "team", status: () => "JWT + roles" },
  { id: "integrity", layer: "protocols", x: 675, y: 550, label: "SHA-256 Integrity", desc: "Evidence hashes and the SHA-256 self-test against the NIST vector for 'abc'.", view: "evidence", status: () => "SHA-256" },
  { id: "selfheal", layer: "protocols", x: 675, y: 650, label: "Self-Heal Rules", desc: "Every assistant, guardian, bot and agent self-heals every 10 minutes and after an error with safe fixes only.", view: "guardian", status: () => mmSafe(() => (selfHealState && selfHealState.lastRun) ? "last " + String(selfHealState.lastRun).slice(11, 16) + " UTC" : "every 10 min", "rules") },
  { id: "backdoor", layer: "protocols", x: 675, y: 760, label: "Backdoor Guardian", desc: "Backend checks: routes, write auth, env flags, CORS, JWT secret, scan targets, CyberChef allowlist. Locks tool runs on a critical check.", view: "securitytools", status: () => { const b = mmState.backend; return b && b.checked ? (b.locked ? "LOCKED" : "open") : "not checked"; } },
  // Backend
  { id: "api", layer: "backend", x: 960, y: 90, label: "Express API", desc: "Node/Express API with helmet, CORS allowlist, rate limit, default-deny guard, JSON limits, request timeout, audit log and error handler.", view: "securitytools", status: () => { const b = mmState.backend; if (typeof serverBase !== "function" || !serverBase()) return "URL not set"; if (!b || !b.checked) return "URL set"; return b.online ? "online" : "offline"; } },
  { id: "authsvc", layer: "backend", x: 960, y: 200, label: "Auth Service", desc: "Register, login, Google OAuth and JWT issue/verify. Passwords are hashed. Roles gate admin and analyst actions.", view: "team", status: () => "login / OAuth" },
  { id: "sectools", layer: "backend", x: 960, y: 320, label: "Security Tools API", desc: "Nmap, tshark/capinfos and the built-in CyberChef safe recipe engine. Fixed arguments, no shell.", view: "securitytools", status: () => { const b = mmState.backend; if (!b || !b.checked || !b.online) return "not checked"; const t = b.tools || {}; const names = ["nmap", "tshark", "capinfos"]; const ready = names.filter((n) => t[n] && t[n].available).length + ((b.cyberchef && b.cyberchef.available) ? 1 : 0); return ready + "/4 ready"; } },
  { id: "bguard", layer: "backend", x: 960, y: 450, label: "Guardian Service", desc: "Backdoor Guardian runs at start and every 30 minutes. It checks the real route table, env flags, CORS, JWT secret and scan targets.", view: "securitytools", status: () => "checks + lock" },
  { id: "db", layer: "backend", x: 960, y: 570, label: "PostgreSQL / Neon", desc: "Projects, evidence, sources, authorizations, events and audit log. Needs DATABASE_URL on the backend host.", view: "evidence", status: () => "Postgres / Neon" },
  { id: "files", layer: "backend", x: 960, y: 690, label: "Temp Files & Uploads", desc: "Bounded upload size, safe file names and temp cleanup after tool runs.", view: "securitytools", status: () => "bounded + cleaned" },
  // Tools
  { id: "nmap", layer: "tools", x: 1164, y: 250, label: "Nmap", desc: "Real Nmap connect scan on allowlisted hosts. Install on the backend host with tools/install-security-tools.sh.", view: "securitytools", status: () => mmToolStatus("nmap") },
  { id: "tshark", layer: "tools", x: 1164, y: 330, label: "tshark / capinfos", desc: "Offline PCAP analysis and capture info. Install tshark on the backend host or use static ARM64 tshark on Android.", view: "securitytools", status: () => mmToolStatus("tshark") },
  { id: "cyberchef", layer: "tools", x: 1164, y: 570, label: "CyberChef Engine", desc: "Built-in safe recipe engine with 18 allowlisted operations, max 8 steps, 64 KB limits, no eval and no Magic.", view: "securitytools", status: () => mmToolStatus("cyberchef") },
  { id: "android", layer: "tools", x: 1164, y: 660, label: "Android Defense Tools", desc: "Droynis, NetGuard, Spyhound, freeRASP, MobShield, AndroDR and Google Android Security Lints. Guided tutorials and AI assist; agents do not install or run them for you.", view: "cyberskills", status: () => "7 guide tools" },
  { id: "threatfeeds", layer: "sources", x: 100, y: 680, label: "ThreatCluster IOC", desc: "Keyless public IOC lists: malicious IPs and domains (scanners, exploit sources, C2, phishing, malware). Polled by FeedBot with the other feeds.", view: "live", status: () => mmSafe(() => (typeof PUBLIC_FEEDS !== "undefined" ? PUBLIC_FEEDS.length + " feeds" : "feeds"), "feeds") },
  { id: "swarm", layer: "protocols", x: 675, y: 870, label: "Swarm Orchestrator", desc: "FeedBot, EvidenceBot and GuardianBot run in parallel every 5 minutes and vote on a consensus over the shared event bus. Failures escalate to AI Guardian and the Ops Manager.", view: "bots", status: () => mmSafe(() => (typeof workforceState !== "undefined" && workforceState.lastSync) ? "last " + String(workforceState.lastSync).slice(11, 19) + " UTC" : "every 5 min", "sync") },
  { id: "update", layer: "protocols", x: 675, y: 970, label: "Update & Fix Sentinel", desc: "Checks version.json on open and shows a real update or a fix that must happen outside the app (for example a backend deploy).", view: "guardian", status: () => mmSafe(() => (typeof APP_VERSION !== "undefined" ? "v" + APP_VERSION : "version"), "version") },
];
const MM_NODE_MAP = Object.fromEntries(MM_NODES.map((n) => [n.id, n]));
const MM_EDGES = [
  { id: "feeds-worker", from: "feeds", to: "worker" },
  { id: "worker-shell", from: "worker", to: "shell" },
  { id: "external-shell", from: "external", to: "shell" },
  { id: "artemis-manager", from: "artemis", to: "manager" },
  { id: "shell-views", from: "shell", to: "views" },
  { id: "shell-jarvis", from: "shell", to: "jarvis" },
  { id: "shell-buffy", from: "shell", to: "buffy" },
  { id: "shell-guardian", from: "shell", to: "guardian" },
  { id: "shell-manager", from: "shell", to: "manager" },
  { id: "shell-storage", from: "shell", to: "storage" },
  { id: "jarvis-guardian", from: "jarvis", to: "guardian" },
  { id: "manager-guardian", from: "manager", to: "guardian" },
  { id: "manager-selfheal", from: "manager", to: "selfheal" },
  { id: "guardian-selfheal", from: "guardian", to: "selfheal" },
  { id: "views-csp", from: "views", to: "csp" },
  { id: "views-ssrf", from: "views", to: "ssrf" },
  { id: "views-owasp", from: "views", to: "owasp" },
  { id: "storage-integrity", from: "storage", to: "integrity" },
  { id: "shell-tls", from: "shell", to: "tls" },
  { id: "shell-auth", from: "shell", to: "auth" },
  { id: "auth-authsvc", from: "auth", to: "authsvc" },
  { id: "shell-api", from: "shell", to: "api" },
  { id: "api-authsvc", from: "api", to: "authsvc" },
  { id: "api-sectools", from: "api", to: "sectools" },
  { id: "api-bguard", from: "api", to: "bguard" },
  { id: "api-db", from: "api", to: "db" },
  { id: "api-files", from: "api", to: "files" },
  { id: "authsvc-db", from: "authsvc", to: "db" },
  { id: "sectools-nmap", from: "sectools", to: "nmap" },
  { id: "sectools-tshark", from: "sectools", to: "tshark" },
  { id: "sectools-cyberchef", from: "sectools", to: "cyberchef" },
  { id: "sectools-bguard", from: "sectools", to: "bguard" },
  { id: "bguard-backdoor", from: "bguard", to: "backdoor" },
  { id: "owasp-bguard", from: "owasp", to: "bguard" },
  { id: "selfheal-owasp", from: "selfheal", to: "owasp" },
  { id: "feeds-threatcluster", from: "feeds", to: "threatfeeds" },
  { id: "worker-threatcluster", from: "worker", to: "threatfeeds" },
  { id: "views-swarm", from: "views", to: "swarm" },
  { id: "guardian-swarm", from: "guardian", to: "swarm" },
  { id: "shell-update", from: "shell", to: "update" },
  { id: "guardian-update", from: "guardian", to: "update" },
  { id: "views-android", from: "views", to: "android" },
  { id: "buffy-android", from: "buffy", to: "android" },
];

const mmState = {
  mounted: false, paused: false, selected: null, filter: "all", timer: null,
  view: { x: 0, y: 0, k: 1 }, drag: null, pulses: [], raf: 0, nodeHits: {},
  backend: { configured: false, checked: false, online: false, tools: null, cyberchef: null, locked: false },
  refreshing: false, lastRefresh: 0, layers: { sources: true, frontend: true, protocols: true, backend: true, tools: true },
};

function mmEdgePath(a, b) {
  if (b.x <= a.x) {
    if (b.y >= a.y) {
      const my = (a.y + b.y) / 2;
      return "M " + a.x + " " + (a.y + 23) + " C " + a.x + " " + my + ", " + b.x + " " + my + ", " + b.x + " " + (b.y - 23);
    }
    const my = (a.y + b.y) / 2;
    return "M " + a.x + " " + (a.y - 23) + " C " + a.x + " " + my + ", " + b.x + " " + my + ", " + b.x + " " + (b.y + 23);
  }
  const dx = Math.max(40, (b.x - a.x) * 0.45);
  return "M " + (a.x + 75) + " " + a.y + " C " + (a.x + 75 + dx) + " " + a.y + ", " + (b.x - 75 - dx) + " " + b.y + ", " + (b.x - 75) + " " + b.y;
}

function mmNodeStatus(n) { return mmSafe(n.status, "—"); }

function mmBuildSvg() {
  const svg = document.getElementById("mm-svg");
  if (!svg) return;
  let s = '<defs><marker id="mm-arrow" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse"><path d="M 0 0 L 10 5 L 0 10 z" fill="rgba(0,255,157,0.55)"/></marker></defs><g id="mm-viewport">';
  for (const L of MM_LAYERS) {
    s += '<rect class="mm-col" data-layer="' + L.id + '" x="' + L.x + '" y="38" width="' + L.w + '" height="990" rx="10" fill="rgba(255,255,255,0.015)" stroke="rgba(0,255,157,0.10)"/>';
    s += '<text class="mm-col-label" data-layer="' + L.id + '" x="' + (L.x + L.w / 2) + '" y="26" text-anchor="middle" font-size="9" letter-spacing="1.5" fill="' + L.color + '">' + L.label + '</text>';
  }
  for (const e of MM_EDGES) {
    const a = MM_NODE_MAP[e.from], b = MM_NODE_MAP[e.to];
    if (!a || !b) continue;
    s += '<path id="mm-edge-' + e.id + '" class="mm-edge" data-from="' + e.from + '" data-to="' + e.to + '" d="' + mmEdgePath(a, b) + '" fill="none" stroke="rgba(0,255,157,0.22)" stroke-width="1.2" marker-end="url(#mm-arrow)"/>';
  }
  for (const n of MM_NODES) {
    const L = MM_LAYERS.find((l) => l.id === n.layer) || { color: "#00ff9d" };
    s += '<g class="mm-node" data-node="' + n.id + '" data-layer="' + n.layer + '" transform="translate(' + n.x + ',' + n.y + ')" tabindex="0" role="button" aria-label="' + n.label + '">';
    s += '<rect x="-75" y="-23" width="150" height="46" rx="8" fill="rgba(8,20,24,0.94)" stroke="' + L.color + '" stroke-width="1.2"/>';
    s += '<circle class="mm-dot" cx="-64" cy="-13" r="3" fill="' + L.color + '"/>';
    s += '<text x="0" y="-2" text-anchor="middle" font-size="10" font-weight="bold" fill="var(--text)">' + n.label + '</text>';
    s += '<text class="mm-status" x="0" y="12" text-anchor="middle" font-size="8" fill="var(--text-dim)">' + mmNodeStatus(n) + '</text>';
    s += '</g>';
  }
  s += '<g id="mm-pulses"></g></g>';
  svg.innerHTML = s;
  mmApplyView();
  mmApplyLayers();
}

function mmApplyView() {
  const vp = document.getElementById("mm-viewport");
  if (vp) vp.setAttribute("transform", "translate(" + mmState.view.x + "," + mmState.view.y + ") scale(" + mmState.view.k + ")");
}
function mmApplyLayers() {
  const svg = document.getElementById("mm-svg");
  if (!svg) return;
  svg.querySelectorAll(".mm-node").forEach((g) => { g.style.display = mmState.layers[g.getAttribute("data-layer")] ? "" : "none"; });
  svg.querySelectorAll(".mm-edge").forEach((p) => {
    const a = p.getAttribute("data-from"), b = p.getAttribute("data-to");
    const la = MM_NODE_MAP[a] && MM_NODE_MAP[a].layer, lb = MM_NODE_MAP[b] && MM_NODE_MAP[b].layer;
    p.style.display = (mmState.layers[la] && mmState.layers[lb]) ? "" : "none";
  });
  svg.querySelectorAll(".mm-col, .mm-col-label").forEach((el) => { el.style.display = mmState.layers[el.getAttribute("data-layer")] ? "" : "none"; });
}
function mmZoom(factor) {
  const k = Math.min(2.4, Math.max(0.45, mmState.view.k * factor));
  mmState.view.k = k;
  mmApplyView();
}
function mmFit() { mmState.view = { x: 0, y: 0, k: 1 }; mmApplyView(); }

function mmUpdateNodeStatus() {
  const svg = document.getElementById("mm-svg");
  if (!svg) return;
  for (const n of MM_NODES) {
    const g = svg.querySelector('.mm-node[data-node="' + n.id + '"]');
    if (!g) continue;
    const t = g.querySelector(".mm-status");
    if (t) t.textContent = mmNodeStatus(n);
  }
  if (mmState.selected) mmRenderInspector();
}
function mmRenderStats() {
  const el = document.getElementById("mm-stats");
  if (!el) return;
  const order = ["network", "command", "view", "guardian", "debug", "selfheal", "alert", "feed", "tool", "backend", "error"];
  el.innerHTML = order.map((k) => '<span class="mm-stat"><span style="color:' + (TRACE_COLORS[k] || "var(--text-dim)") + '">' + (TRACE_TYPES[k] || k) + '</span> ' + (traceStats[k] || 0) + '</span>').join("");
  const last = traceEvents[traceEvents.length - 1];
  const le = document.getElementById("mm-last");
  if (le) le.textContent = last ? new Date(last.ts).toISOString().slice(11, 19) + " UTC · " + last.message : "No events yet. Use the app and real actions will appear here.";
}
function mmRenderLog() {
  const el = document.getElementById("mm-log");
  if (!el) return;
  const list = traceEvents.slice().reverse().filter((e) => mmState.filter === "all" || e.type === mmState.filter);
  el.innerHTML = list.length ? list.map((e) => {
    const col = TRACE_COLORS[e.type] || "var(--text-dim)";
    const node = MM_NODE_MAP[e.node] ? MM_NODE_MAP[e.node].label : e.node;
    return '<div class="mm-log-row"><span class="mm-log-type" style="color:' + col + ';border-color:' + col + '">' + (TRACE_TYPES[e.type] || e.type) + '</span><span class="mm-log-msg">' + esc(e.message) + '</span><span class="mm-log-meta">' + esc(node || "") + ' · ' + new Date(e.ts).toISOString().slice(11, 19) + '</span></div>';
  }).join("") : '<div class="row" style="color:var(--text-dim)">No events for this filter yet.</div>';
}
function mmRenderInspector() {
  const el = document.getElementById("mm-inspect");
  if (!el) return;
  const n = MM_NODE_MAP[mmState.selected];
  if (!n) { el.innerHTML = '<div style="color:var(--text-dim);font-size:11px">Click a node to see its role, real status, connections and recent events. Drag the map to move. Use + / − or the mouse wheel to zoom.</div>'; return; }
  const L = MM_LAYERS.find((l) => l.id === n.layer) || { label: n.layer, color: "#00ff9d" };
  const conns = MM_EDGES.filter((e) => e.from === n.id || e.to === n.id).map((e) => {
    const other = e.from === n.id ? e.to : e.from;
    const dir = e.from === n.id ? "→" : "←";
    const o = MM_NODE_MAP[other];
    return '<span class="mm-chip" data-jump="' + other + '">' + dir + ' ' + esc(o ? o.label : other) + '</span>';
  }).join(" ");
  const evs = traceEvents.filter((e) => e.node === n.id).slice(-6).reverse();
  el.innerHTML = '<div style="display:flex;align-items:center;gap:6px;flex-wrap:wrap"><strong style="color:' + L.color + ';font-size:13px">' + esc(n.label) + '</strong><span class="badge" style="border-color:' + L.color + ';color:' + L.color + '">' + esc(L.label) + '</span></div>' +
    '<div style="font-size:11px;margin:6px 0;color:var(--text)"><span style="color:var(--text-dim)">Real status:</span> ' + esc(mmNodeStatus(n)) + '</div>' +
    '<div style="font-size:11px;color:var(--text-dim);line-height:1.45">' + esc(n.desc) + '</div>' +
    '<div style="margin:8px 0;font-size:10px;line-height:1.9">' + (conns || '<span style="color:var(--text-dim)">No direct links.</span>') + '</div>' +
    '<div style="font-size:10px;color:var(--text-dim);margin-bottom:4px">Recent real events on this node:</div>' +
    (evs.length ? evs.map((e) => '<div class="mm-inspect-ev"><span style="color:' + (TRACE_COLORS[e.type] || "var(--text-dim)") + '">' + (TRACE_TYPES[e.type] || e.type) + '</span> ' + esc(e.message) + ' <span style="color:var(--text-dim)">' + new Date(e.ts).toISOString().slice(11, 19) + '</span></div>').join("") : '<div style="font-size:10px;color:var(--text-dim)">No events recorded for this node yet.</div>') +
    (n.view ? '<div style="margin-top:10px"><button class="btn primary" data-openview="' + n.view + '">OPEN ' + esc(n.view.toUpperCase()) + ' VIEW</button></div>' : "");
}

function mmSelectNode(id) {
  mmState.selected = id;
  const svg = document.getElementById("mm-svg");
  if (svg) svg.querySelectorAll(".mm-node").forEach((g) => g.classList.toggle("mm-selected", g.getAttribute("data-node") === id));
  mmRenderInspector();
}

function mmFlashNode(id) {
  const svg = document.getElementById("mm-svg");
  if (!svg) return;
  const g = svg.querySelector('.mm-node[data-node="' + id + '"]');
  if (!g) return;
  g.classList.remove("mm-flash");
  void g.getBoundingClientRect();
  g.classList.add("mm-flash");
  setTimeout(() => { try { g.classList.remove("mm-flash"); } catch (e) {} }, 750);
}

function mmPulse(nodeId, type) {
  if (!mmState.mounted || mmState.paused) return;
  const svg = document.getElementById("mm-svg");
  const layer = document.getElementById("mm-pulses");
  if (!svg || !layer) return;
  const target = MM_NODE_MAP[nodeId] ? nodeId : "shell";
  mmFlashNode(target);
  mmState.nodeHits[target] = (mmState.nodeHits[target] || 0) + 1;
  const edge = MM_EDGES.find((e) => e.to === target) || MM_EDGES.find((e) => e.from === target);
  if (!edge) return;
  const path = document.getElementById("mm-edge-" + edge.id);
  if (!path || typeof path.getTotalLength !== "function") return;
  let len = 0;
  try { len = path.getTotalLength(); } catch (e) { return; }
  if (!len) return;
  const circle = document.createElementNS("http://www.w3.org/2000/svg", "circle");
  circle.setAttribute("r", "4");
  circle.setAttribute("fill", TRACE_COLORS[type] || "#00ff9d");
  circle.setAttribute("class", "mm-pulse");
  layer.appendChild(circle);
  mmState.pulses.push({ el: circle, path, len, start: performance.now(), dur: 950 });
  if (!mmState.raf) mmState.raf = requestAnimationFrame(mmTick);
}
function mmTick(now) {
  mmState.raf = 0;
  if (!mmState.mounted) return;
  const keep = [];
  for (const p of mmState.pulses) {
    const t = (now - p.start) / p.dur;
    if (t >= 1) { try { p.el.remove(); } catch (e) {} continue; }
    const ease = t < 0.5 ? 2 * t * t : 1 - Math.pow(-2 * t + 2, 2) / 2;
    try {
      const pt = p.path.getPointAtLength(p.len * ease);
      p.el.setAttribute("transform", "translate(" + pt.x + "," + pt.y + ")");
    } catch (e) {}
    keep.push(p);
  }
  mmState.pulses = keep;
  if (keep.length) mmState.raf = requestAnimationFrame(mmTick);
}

function mmOnEvent(ev) {
  mmRenderStats();
  if (mmState.paused) return;
  mmRenderLog();
  mmPulse(ev.node, ev.type);
  if (mmState.selected && ev.node === mmState.selected) mmRenderInspector();
}

// Public trace hook. All app modules call this with real events only.
function traceEmit(type, message, nodeId) {
  const t = TRACE_TYPES[type] ? type : "system";
  const ev = { ts: Date.now(), type: t, message: String(message == null ? "" : message).slice(0, 240), node: MM_NODE_MAP[nodeId] ? nodeId : "shell" };
  traceEvents.push(ev);
  if (traceEvents.length > TRACE_MAX) traceEvents = traceEvents.slice(-TRACE_MAX);
  traceStats[t] = (traceStats[t] || 0) + 1;
  tracePersist();
  if (mmState.mounted) mmOnEvent(ev);
  return ev;
}

async function mmRefreshStatus(force) {
  if (mmState.refreshing) return;
  const configured = typeof serverBase === "function" && !!serverBase();
  if (!configured) {
    mmState.backend = { configured: false, checked: true, online: false, tools: null, cyberchef: null, locked: false };
    mmUpdateNodeStatus();
    return;
  }
  if (!force && Date.now() - mmState.lastRefresh < 25000) { mmUpdateNodeStatus(); return; }
  mmState.refreshing = true;
  try {
    if (typeof sectoolsStatus !== "function") throw new Error("status function not loaded");
    const st = await sectoolsStatus();
    mmState.backend = { configured: true, checked: true, online: true, tools: st.tools || {}, cyberchef: st.cyberchef || null, locked: !!st.locked };
    mmState.lastRefresh = Date.now();
    traceEmit("backend", "Backend status: " + (st.locked ? "LOCKED" : "open") + ", CyberChef " + ((st.cyberchef && st.cyberchef.available) ? "ready" : "missing"), "api");
  } catch (e) {
    mmState.backend = { configured: true, checked: true, online: false, tools: null, cyberchef: null, locked: false, error: e.message };
    mmState.lastRefresh = Date.now();
    traceEmit("error", "Backend status failed: " + e.message, "api");
  } finally {
    mmState.refreshing = false;
    mmUpdateNodeStatus();
    mmRenderStats();
  }
}

function mmExport() {
  const data = { generated: new Date().toISOString(), app: "Sentinel Atlas", stats: traceStats, events: traceEvents, graph: { layers: MM_LAYERS, nodes: MM_NODES.map((n) => ({ id: n.id, layer: n.layer, label: n.label, desc: n.desc, status: mmNodeStatus(n) })), edges: MM_EDGES } };
  const blob = new Blob([JSON.stringify(data, null, 2)], { type: "application/json" });
  const a = document.createElement("a");
  a.href = URL.createObjectURL(blob);
  a.download = "sentinel-live-map-trace.json";
  a.click();
}

function mmUnmount() {
  mmState.mounted = false;
  if (mmState.timer) { clearInterval(mmState.timer); mmState.timer = null; }
  if (mmState.raf) { cancelAnimationFrame(mmState.raf); mmState.raf = 0; }
  mmState.pulses = [];
  mmState.drag = null;
}

function mmMount() {
  mmState.mounted = true;
  mmState.pulses = [];
  mmState.selected = null;
  mmBuildSvg();
  mmRenderStats();
  mmRenderLog();
  mmRenderInspector();
  mmUpdateNodeStatus();
  mmRefreshStatus(true);

  const svg = document.getElementById("mm-svg");
  if (svg) {
    const toSvg = (e) => {
      try {
        const pt = svg.createSVGPoint();
        pt.x = e.clientX; pt.y = e.clientY;
        return pt.matrixTransform(svg.getScreenCTM().inverse());
      } catch (err) { return { x: 0, y: 0 }; }
    };
    svg.addEventListener("pointerdown", (e) => {
      const node = e.target.closest ? e.target.closest(".mm-node") : null;
      if (node) { mmSelectNode(node.getAttribute("data-node")); return; }
      const p = toSvg(e);
      mmState.drag = { x: p.x, y: p.y, vx: mmState.view.x, vy: mmState.view.y };
      try { svg.setPointerCapture(e.pointerId); } catch (err) {}
    });
    svg.addEventListener("pointermove", (e) => {
      if (!mmState.drag) return;
      const p = toSvg(e);
      mmState.view.x = mmState.drag.vx + (p.x - mmState.drag.x);
      mmState.view.y = mmState.drag.vy + (p.y - mmState.drag.y);
      mmApplyView();
    });
    const endDrag = () => { mmState.drag = null; };
    svg.addEventListener("pointerup", endDrag);
    svg.addEventListener("pointercancel", endDrag);
    svg.addEventListener("wheel", (e) => {
      e.preventDefault();
      const p = toSvg(e);
      const factor = e.deltaY < 0 ? 1.12 : 0.89;
      const k0 = mmState.view.k;
      const k1 = Math.min(2.4, Math.max(0.45, k0 * factor));
      mmState.view.x = p.x - (p.x - mmState.view.x) * (k1 / k0);
      mmState.view.y = p.y - (p.y - mmState.view.y) * (k1 / k0);
      mmState.view.k = k1;
      mmApplyView();
    }, { passive: false });
    svg.addEventListener("keydown", (e) => {
      const node = e.target.closest ? e.target.closest(".mm-node") : null;
      if (node && (e.key === "Enter" || e.key === " ")) { e.preventDefault(); mmSelectNode(node.getAttribute("data-node")); }
    });
  }
  const inspect = document.getElementById("mm-inspect");
  if (inspect) inspect.addEventListener("click", (e) => {
    const jump = e.target.closest ? e.target.closest("[data-jump]") : null;
    if (jump) { mmSelectNode(jump.getAttribute("data-jump")); return; }
    const open = e.target.closest ? e.target.closest("[data-openview]") : null;
    if (open) { const v = open.getAttribute("data-openview"); if (typeof goView === "function") goView(v); else document.querySelector('.tab[data-view="' + v + '"]')?.click(); }
  });
  const pauseBtn = document.getElementById("mm-pause");
  if (pauseBtn) pauseBtn.addEventListener("click", () => {
    mmState.paused = !mmState.paused;
    pauseBtn.textContent = mmState.paused ? "RESUME LIVE" : "PAUSE LIVE";
    pauseBtn.classList.toggle("primary", mmState.paused);
    const badge = document.getElementById("mm-live-badge");
    if (badge) { badge.textContent = mmState.paused ? "PAUSED" : "LIVE"; badge.className = "badge " + (mmState.paused ? "warn" : "ok"); }
    if (!mmState.paused) { mmRenderLog(); mmRenderStats(); }
  });
  const filter = document.getElementById("mm-filter");
  if (filter) filter.addEventListener("change", () => { mmState.filter = filter.value; mmRenderLog(); });
  document.querySelectorAll(".mm-layer-toggle").forEach((cb) => cb.addEventListener("change", () => {
    mmState.layers[cb.getAttribute("data-layer")] = cb.checked;
    mmApplyLayers();
  }));
  const fit = document.getElementById("mm-fit"); if (fit) fit.addEventListener("click", mmFit);
  const zin = document.getElementById("mm-zoom-in"); if (zin) zin.addEventListener("click", () => mmZoom(1.2));
  const zout = document.getElementById("mm-zoom-out"); if (zout) zout.addEventListener("click", () => mmZoom(0.83));
  const refresh = document.getElementById("mm-refresh"); if (refresh) refresh.addEventListener("click", () => mmRefreshStatus(true));
  const exp = document.getElementById("mm-export"); if (exp) exp.addEventListener("click", mmExport);
  mmState.timer = setInterval(() => {
    if (!mmState.mounted) return;
    mmUpdateNodeStatus();
    mmRenderStats();
    if (mmState.backend.configured && Date.now() - mmState.lastRefresh > 30000) mmRefreshStatus(false);
  }, 15000);
}

function viewMindMap(c) {
  const typeOpts = '<option value="all">All events</option>' + Object.keys(TRACE_TYPES).map((k) => '<option value="' + k + '">' + TRACE_TYPES[k] + '</option>').join("");
  const layerToggles = MM_LAYERS.map((L) => '<label class="mm-toggle"><input type="checkbox" class="mm-layer-toggle" data-layer="' + L.id + '" checked /> <span style="color:' + L.color + '">' + L.label + '</span></label>').join("");
  c.innerHTML = '<div class="panel" style="margin-bottom:12px">' +
    '<h2>' + window.t("mindmap.title") + '</h2>' +
    '<p style="color:var(--text-dim);font-size:11px;margin:0 0 8px">' + window.t("mindmap.intro") + '</p>' +
    '<div class="mm-controls">' +
      '<span class="badge ok" id="mm-live-badge">' + window.t("mindmap.live") + '</span>' +
      '<button class="btn" id="mm-fit">FIT</button><button class="btn" id="mm-zoom-in">+</button><button class="btn" id="mm-zoom-out">−</button>' +
      '<button class="btn" id="mm-pause">' + window.t("mindmap.pause") + '</button><button class="btn" id="mm-refresh">' + window.t("mindmap.refresh") + '</button><button class="btn" id="mm-export">' + window.t("mindmap.export") + '</button>' +
      '<select id="mm-filter" aria-label="Event filter">' + typeOpts + '</select>' +
    '</div>' +
    '<div class="mm-controls" style="margin-top:6px">' + layerToggles + '</div>' +
    '<div id="mm-stats" class="mm-stats"></div>' +
    '<div id="mm-last" style="font-size:10px;color:var(--text-dim);margin-top:4px"></div>' +
  '</div>' +
  '<div class="mm-grid">' +
    '<div class="panel mm-map-panel"><div class="mm-wrap"><svg id="mm-svg" viewBox="0 0 1260 860" preserveAspectRatio="xMidYMid meet" role="img" aria-label="Live architecture mind map"></svg></div></div>' +
    '<div class="mm-side">' +
      '<div class="panel"><h2>' + window.t("mindmap.inspector") + '</h2><div id="mm-inspect"></div></div>' +
      '<div class="panel" style="margin-top:12px"><h2>' + window.t("mindmap.eventLog") + '</h2><div id="mm-log" class="mm-log"></div></div>' +
    '</div>' +
  '</div>';
  mmMount();
}
