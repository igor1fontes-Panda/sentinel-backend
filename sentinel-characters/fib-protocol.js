/* Sentinel Atlas - Fibonacci agent language v1.
 * Shared, offline-first frame for agent messages and a growth ladder based on real replies.
 * Safety stays local: a blocked action never counts as growth and is never sent as a task. */
(function () {
  "use strict";

  const KEY = "sentinel.fib.v1";
  const FRAME_VERSION = "FIB1";
  const ORDER = ["jarvis", "ultron", "artemis", "decepticon", "sentinel", "buffy"];

  // Fibonacci weights match each agent's function. They are part of the frame (from > to).
  const AGENTS = {
    jarvis: {
      id: "jarvis", weight: 1, role: "Operator", skill: "app commands, feeds, backend health", tone: "warm and exact",
      greet: {
        en: "Jarvis here. I run app commands and check the backend. Tell me what you need.",
        pt: "Jarvis aqui. Executo comandos da app e verifico o backend. Diz-me o que precisas.",
      },
    },
    ultron: {
      id: "ultron", weight: 2, role: "Defender", skill: "defense checks, Guardian, incidents", tone: "calm and firm",
      greet: {
        en: "Ultron here. I check defenses and report real results. I do not hide failures.",
        pt: "Ultron aqui. Verifico defesas e reporto resultados reais. Nao escondo falhas.",
      },
    },
    artemis: {
      id: "artemis", weight: 3, role: "Device bridge", skill: "Android bridge, flash/pro profiles", tone: "bright and direct",
      greet: {
        en: "Artemis here. I handle the device bridge and Android tasks. I need a reachable bridge URL.",
        pt: "Artemis aqui. Trato da ponte com o dispositivo e de tarefas Android. Preciso de um URL de ponte acessivel.",
      },
    },
    decepticon: {
      id: "decepticon", weight: 5, role: "Orchestrator", skill: "plan, recon, triage, handoff, verify, report", tone: "focused and tactical",
      greet: {
        en: "Decepticon here. I plan, triage and hand off safe app work. Give me a goal.",
        pt: "Decepticon aqui. Planeio, organizo e passo trabalho seguro da app. Da-me um objetivo.",
      },
    },
    sentinel: {
      id: "sentinel", weight: 8, role: "Guardian", skill: "scam safety, phishing checks, user protection", tone: "steady and protective",
      greet: {
        en: "Sentinel here. I check scam risk and protect your account. Send a link, message or status.",
        pt: "Sentinel aqui. Verifico riscos de burla e protejo a tua conta. Envia um link, mensagem ou status.",
      },
    },
    buffy: {
      id: "buffy", weight: 13, role: "Researcher", skill: "facts, search, plain-language answers", tone: "curious and plain",
      greet: {
        en: "Buffy here. I look things up and explain them clearly. What do you want to know?",
        pt: "Buffy aqui. Pesquiso factos e explico de forma clara. O que queres saber?",
      },
    },
  };

  // Growth ladder: thresholds are Fibonacci numbers of real, non-blocked replies.
  const STAGES = [
    { level: 0, need: 0, name: "Seed", note: "Direct answers." },
    { level: 1, need: 1, name: "Link", note: "Uses the shared FIB frame." },
    { level: 2, need: 2, name: "Relay", note: "Hands work to the right owner." },
    { level: 3, need: 3, name: "Steward", note: "Checks results before reporting." },
    { level: 4, need: 5, name: "Architect", note: "Builds small plans with clear limits." },
    { level: 5, need: 8, name: "Guardian", note: "Adds extra user-safety checks." },
    { level: 6, need: 13, name: "Evolved", note: "Works across the full agent team." },
    { level: 7, need: 21, name: "Apex", note: "Reviews and teaches the team." },
  ];

  const INTENTS = {
    ask: { code: "A", label: "question" },
    status: { code: "S", label: "status check" },
    help: { code: "H", label: "help / protocol" },
    plan: { code: "P", label: "plan" },
    recon: { code: "R", label: "read-only recon" },
    triage: { code: "T", label: "triage" },
    handoff: { code: "D", label: "handoff" },
    verify: { code: "V", label: "verify" },
    report: { code: "O", label: "report" },
    safety: { code: "G", label: "user safety" },
    sync: { code: "Y", label: "sync / growth" },
  };
  const CODE_TO_INTENT = Object.fromEntries(Object.entries(INTENTS).map(([k, v]) => [v.code, k]));
  const BLOCKED_RE = /\b(exploit|payload|shell|c2|command and control|credential stealer|ransomware|keylogger|backdoor|brute force|lateral movement|ddos|sql inject|privilege escalation|steal (?:password|cookie|session)|bypass (?:auth|login))\b/i;

  function esc(v) {
    return String(v == null ? "" : v).replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
  }
  function mode() {
    try { return (typeof navigator !== "undefined" && navigator.onLine === false) ? "offline" : "online"; } catch (e) { return "online"; }
  }
  function nowIso() { return new Date().toISOString(); }
  function weight(id) { return AGENTS[id] ? AGENTS[id].weight : 0; }
  function agentNameToId(name) {
    const n = String(name || "").trim().toLowerCase();
    if (AGENTS[n]) return n;
    for (const id of ORDER) if (AGENTS[id].role.toLowerCase() === n) return id;
    return null;
  }
  function normalizeIntent(intent) {
    const k = String(intent || "ask").toLowerCase();
    return INTENTS[k] ? k : "ask";
  }

  // UTF-8 payload with URL-safe base64 (no dependency, works offline and in modern browsers).
  function enc(text) {
    try {
      const bytes = new TextEncoder().encode(String(text || "").slice(0, 500));
      let bin = "";
      for (let i = 0; i < bytes.length; i++) bin += String.fromCharCode(bytes[i]);
      return btoa(bin).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
    } catch (e) { return ""; }
  }
  function dec(payload) {
    try {
      const s = String(payload || "").replace(/-/g, "+").replace(/_/g, "/");
      const bin = atob(s + "===".slice((s.length + 3) % 4));
      const bytes = new Uint8Array(bin.length);
      for (let i = 0; i < bin.length; i++) bytes[i] = bin.charCodeAt(i);
      return new TextDecoder().decode(bytes);
    } catch (e) { return ""; }
  }

  // FIB1|<fromWeight>><toWeight>|<intentCode>|<priority>|<fromStage>|<online>|<payload>
  function encode(msg) {
    const from = AGENTS[msg && msg.from] ? msg.from : "user";
    const to = AGENTS[msg && msg.to] ? msg.to : (agentNameToId(msg && msg.to) || "");
    const intent = normalizeIntent(msg && msg.intent);
    const priority = Math.max(1, Math.min(3, parseInt(msg && msg.priority, 10) || 2));
    const stage = from === "user" ? 0 : stageFor(from).level;
    return [FRAME_VERSION, weight(from) + ">" + weight(to), INTENTS[intent].code, String(priority), String(stage), mode(), enc(msg && msg.text)].join("|");
  }
  function decode(frame) {
    const parts = String(frame || "").split("|");
    if (parts.length < 7) return null;
    const payload = parts.slice(6).join("|");
    const edge = String(parts[1] || "").split(">");
    const fw = parseInt(edge[0], 10), tw = parseInt(edge[1], 10);
    const intent = CODE_TO_INTENT[parts[2]];
    if (parts[0] !== FRAME_VERSION || !intent || !isFinite(fw) || !isFinite(tw)) return null;
    return { version: 1, fromWeight: fw, toWeight: tw, intent, priority: parseInt(parts[3], 10) || 2, fromStage: parseInt(parts[4], 10) || 0, mode: parts[5] === "offline" ? "offline" : "online", text: dec(payload) };
  }

  let state = load();
  function emptyState() {
    return { v: 1, agents: {}, lastMode: mode(), updatedAt: null };
  }
  function load() {
    try {
      const raw = localStorage.getItem(KEY);
      if (!raw) return emptyState();
      const d = JSON.parse(raw);
      if (!d || typeof d !== "object" || !d.agents || typeof d.agents !== "object") return emptyState();
      const out = emptyState();
      out.lastMode = d.lastMode === "offline" ? "offline" : "online";
      out.updatedAt = typeof d.updatedAt === "string" ? d.updatedAt : null;
      for (const id of ORDER) {
        const a = d.agents[id];
        if (!a || typeof a !== "object") continue;
        out.agents[id] = {
          ok: Math.max(0, parseInt(a.ok, 10) || 0),
          fail: Math.max(0, parseInt(a.fail, 10) || 0),
          blocked: Math.max(0, parseInt(a.blocked, 10) || 0),
          lastIntent: INTENTS[a.lastIntent] ? a.lastIntent : "",
          lastAt: typeof a.lastAt === "string" ? a.lastAt : null,
          lastMode: a.lastMode === "offline" ? "offline" : "online",
        };
      }
      return out;
    } catch (e) { return emptyState(); }
  }
  function save() {
    state.updatedAt = nowIso();
    state.lastMode = mode();
    try { localStorage.setItem(KEY, JSON.stringify(state)); } catch (e) { /* storage may be full or blocked */ }
  }
  function stats(id) {
    const a = state.agents[id] || {};
    return { ok: a.ok || 0, fail: a.fail || 0, blocked: a.blocked || 0, lastIntent: a.lastIntent || "", lastAt: a.lastAt || null, lastMode: a.lastMode || state.lastMode || "online" };
  }
  function stageFor(id) {
    const s = stats(id);
    let cur = STAGES[0];
    for (const st of STAGES) if (s.ok >= st.need) cur = st;
    const nxt = STAGES[cur.level + 1] || null;
    return { level: cur.level, name: cur.name, note: cur.note, need: cur.need, ok: s.ok, next: nxt ? { level: nxt.level, name: nxt.name, need: nxt.need, remaining: Math.max(0, nxt.need - s.ok) } : null };
  }
  function record(id, info) {
    if (!AGENTS[id]) return stageFor(id);
    const s = stats(id);
    if (info.blocked) s.blocked += 1; else if (info.ok) s.ok += 1; else s.fail += 1;
    s.lastIntent = normalizeIntent(info.intent);
    s.lastAt = nowIso();
    s.lastMode = mode();
    state.agents[id] = s;
    save();
    return stageFor(id);
  }

  // Wrap a real reply with its frame. Growth counts only non-blocked, non-error replies.
  function attach(opts) {
    const o = opts || {};
    const reply = o.reply || { agent: "Team", html: "" };
    const to = agentNameToId(reply.agent) || (AGENTS[o.to] ? o.to : null);
    if (!to) return reply;
    const intent = normalizeIntent(o.intent);
    const from = AGENTS[o.from] ? o.from : "user";
    const html = String(reply.html || "");
    const blocked = /class=['"]badge err['"]>\s*BLOCKED/.test(html) || /\bBLOCKED<\/span>/.test(html.slice(0, 240));
    const ok = !blocked && !/^\s*Error:/.test(html) && !!(html || reply.agent);
    const frame = encode({ from, to, intent, text: o.text, priority: intent === "safety" || intent === "handoff" ? 1 : 2 });
    const growth = record(to, { intent, ok, blocked });
    return Object.assign({}, reply, {
      fib: {
        frame, from, to, fromWeight: weight(from), toWeight: weight(to), intent, intentCode: INTENTS[intent].code,
        ok, blocked, mode: mode(), stage: growth.level, stageName: growth.name, next: growth.next,
      },
    });
  }

  function greeting(id, lang) {
    const a = AGENTS[id];
    if (!a) return "";
    const pt = /^pt/i.test(String(lang || ""));
    return (pt ? a.greet.pt : a.greet.en);
  }
  function tag(id) {
    const a = AGENTS[id];
    if (!a) return "";
    const g = stageFor(id);
    return "F" + a.weight + " · L" + g.level + " " + g.name;
  }
  function roleLabel(id) {
    const a = AGENTS[id];
    if (!a) return "";
    return a.role + " · " + tag(id);
  }
  function isBlocked(text) { return BLOCKED_RE.test(String(text || "")); }

  function report(cmd) {
    const arg = String(cmd || "").trim().toLowerCase().replace(/^(fib|fibonacci|language|growth|grow)\b/i, "").trim();

    if (/^frame\b/.test(arg)) {
      const sample = encode({ from: "decepticon", to: "jarvis", intent: "handoff", priority: 1, text: "review next app step" });
      return `<span class='badge ok'>FIB FRAME</span> <code>${esc(sample)}</code><div style="margin-top:6px;font-size:11px">Format: <code>FIB1|fromWeight&gt;toWeight|intent|priority|fromStage|mode|payload</code>. Intent codes: ${esc(Object.entries(INTENTS).map(([k, v]) => v.code + "=" + k).join(", "))}. Payload is URL-safe base64, max 500 chars. Mode is online or offline.</div>`;
    }
    if (/^(levels?|stages?)\b/.test(arg)) {
      const rows = STAGES.map((s) => `<div class="row" style="font-size:11px"><span class="badge ${s.level === 0 ? "info" : "ok"}">L${s.level}</span> <strong>${esc(s.name)}</strong> · needs ${s.need} real reply(s) · ${esc(s.note)}</div>`).join("");
      return `<span class='badge info'>FIB GROWTH LADDER</span><div style="margin-top:6px">${rows}</div><div style="font-size:11px;margin-top:6px">Thresholds use Fibonacci numbers 0, 1, 2, 3, 5, 8, 13, 21. Growth is per agent, stored in this browser (offline and online), and counts only real replies. Blocked actions never count. Safety checks apply at every level.</div>`;
    }
    if (/^status\b/.test(arg)) {
      const rows = ORDER.map((id) => {
        const a = AGENTS[id], g = stageFor(id), s = stats(id);
        const next = g.next ? `next ${g.next.name} in ${g.next.remaining}` : "top stage";
        const when = s.lastAt ? esc(s.lastAt.slice(11, 19)) + " UTC" : "never";
        return `<div class="row" style="font-size:11px;display:block"><strong>${esc(a.role)}</strong> · F${a.weight} · L${g.level} ${esc(g.name)} · ok ${s.ok}, fail ${s.fail}, blocked ${s.blocked} · ${esc(next)} · last ${esc(s.lastIntent || "none")} (${when}, ${esc(s.lastMode)})</div>`;
      }).join("");
      return `<span class='badge info'>FIB STATUS</span> Mode: ${esc(mode())} · last saved mode: ${esc(state.lastMode)} · saved: ${esc(state.updatedAt ? state.updatedAt.slice(0, 19).replace("T", " ") + " UTC" : "not yet")}<div style="margin-top:6px">${rows}</div><div style="font-size:11px;margin-top:6px">Local ledger: <code>${esc(KEY)}</code>. Nothing is uploaded by this protocol. Online actions still need real connectivity.</div>`;
    }

    const rows = ORDER.map((id) => {
      const a = AGENTS[id];
      return `<div class="row" style="font-size:11px;display:block"><strong>${esc(a.role)}</strong> · F${a.weight} · ${esc(a.skill)}<br><span style="color:var(--text-dim)">Tone: ${esc(a.tone)}</span></div>`;
    }).join("");
    const ladder = STAGES.map((s) => "L" + s.level + " " + s.name).join(" → ");
    return `<span class='badge ok'>FIBONACCI LANGUAGE ${esc(FRAME_VERSION)}</span> One shared frame for the Sentinel Atlas agents: Fibonacci weight, intent, priority, stage and online/offline mode.<div style="margin-top:6px">${rows}</div><div style="margin-top:6px;font-size:11px"><strong>Route:</strong> <code>FIB1|5&gt;1|D|1|1|online|base64(task)</code> = Decepticon hands a bounded task to Jarvis. Intent codes: ${esc(Object.entries(INTENTS).map(([k, v]) => k + "=" + v.code).join(", "))}.</div><div style="margin-top:6px;font-size:11px"><strong>Growth:</strong> ${esc(ladder)}. Needs 0, 1, 2, 3, 5, 8, 13, 21 real replies. Each agent grows separately.</div><div style="margin-top:6px;font-size:11px"><strong>Commands:</strong> fib [status] | fib levels | fib frame.</div><div style="margin-top:6px;font-size:11px"><strong>Protection:</strong> blocked or unsafe actions never count as growth and are never handed off. External targets need explicit authorization. No exploit, payload, shell, C2 or credential theft.</div>`;
  }

  try {
    window.addEventListener("online", () => { state.lastMode = "online"; try { localStorage.setItem(KEY, JSON.stringify(Object.assign({}, state, { lastMode: "online", updatedAt: nowIso() }))); } catch (e) {} });
    window.addEventListener("offline", () => { state.lastMode = "offline"; try { localStorage.setItem(KEY, JSON.stringify(Object.assign({}, state, { lastMode: "offline", updatedAt: nowIso() }))); } catch (e) {} });
  } catch (e) {}

  window.FibAgents = {
    key: KEY, version: FRAME_VERSION, order: ORDER, agents: AGENTS, stages: STAGES, intents: INTENTS,
    weight, agentNameToId, encode, decode, stageFor, stats, attach, greeting, tag, roleLabel, isBlocked, report,
  };
})();
