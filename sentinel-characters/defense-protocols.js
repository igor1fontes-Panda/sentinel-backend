/* Sentinel Atlas - defensive protocols against agentic offensive frameworks (AOFs).
 * Defensive knowledge only: detection, containment, hardening, recovery and user protection.
 * No exploit code, payloads, credentials, C2 or attack steps are included or generated. */
(function () {
  "use strict";
  const VERSION = "1.0";
  function esc(v) {
    return String(v == null ? "" : v).replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
  }

  const THREATS = {
    artex: {
      id: "artex", name: "ARTEX", kind: "Agentic offensive framework (AOF)",
      summary: "Autonomous multi-agent pentest platform: a goals agent splits the objective, a planner keeps a graph of assets, workers run tools in parallel, and a reporter writes findings. The original repo was withdrawn in Oct 2026, but forks remain and threat actors have abused it for fast recon, credential attacks, web exploitation, persistence and data theft.",
      signals: [
        "One session chains recon, login attempts and exploit probes in seconds or minutes.",
        "High-volume bursts across many paths, hosts or cloud API calls from a small set of sources.",
        "Default markers can appear if the operator did not change them: artex-enrich, norma or artex-selfupdate user agents, X-ARTX-KEY header or artex-selfupdate checks. Absence of markers proves nothing.",
        "New tokens, keys or admin roles used right after a web request burst, or security agents stopped on the host.",
      ],
      defenses: [
        "Patch internet-facing apps and APIs fast. Remove default or exposed credentials. Turn on MFA for remote and privileged access.",
        "Use least privilege for users, services, cloud roles and AI agents. Split networks so one foothold cannot reach everything.",
        "Alert on bursts, password spraying, unusual token use and new persistence or scheduled tasks. Keep logs in a tamper-resistant store.",
        "Limit and watch outbound traffic. Contain a suspect account or host quickly, then preserve evidence before cleanup.",
      ],
      refs: ["https://www.cisa.gov/news-events/alerts/2026/11/30/defending-against-malicious-use-agentic-offensive-frameworks", "https://www.microsoft.com/en-us/security/blog/2026/11/25/what-defenders-need-to-know-artex-agentic-ai-framework-threat-actors-abuse", "https://cert.europa.eu/blog/from-penetration-testing-to-cyber-threat-beware-of-artex"],
    },
    decepticon: {
      id: "decepticon", name: "Decepticon", kind: "Autonomous red-team agent",
      summary: "Multi-agent red-team framework that runs an operator-approved scope and rules of engagement (RoE), with a Kali sandbox, optional C2 and Active Directory tooling. Its defensive lessons are strong: machine-enforced scope, time windows, untrusted-output isolation, prompt-injection defense, human approval for high-impact actions and an engagement event log.",
      signals: [
        "Authorized scope or time window is ignored; an agent touches hosts outside the approved list.",
        "Tool output or a web banner tries to give new instructions to an agent; prompt-injection attempts appear in logs.",
        "High-impact actions run without an operator approval gate.",
        "Sandbox or management services are bound to public interfaces or share credentials across engagements.",
      ],
      defenses: [
        "Enforce scope and time window in code, not only in a prompt. Refuse out-of-scope hosts before a tool runs.",
        "Wrap untrusted tool and web output as data. Strip instruction-like text and never let it change policy or call tools.",
        "Require a human yes/no for high-risk actions. Keep an append-only event log for every action and decision.",
        "Keep sandbox and control networks separate, bind services to loopback by default, and use per-task credentials with least privilege.",
        "On the defender side, monitor for agent-speed bursts, exposed agent services and C2-like beacon patterns; block and preserve evidence.",
      ],
      refs: ["https://github.com/BitterSecurity/Decepticon/releases/tag/v2.2.2", "https://github.com/BitterSecurity/Decepticon/blob/v2.2.2/docs/architecture.md", "https://github.com/BitterSecurity/Decepticon/blob/main/docs/security/decepticon-threat-model.md"],
    },
    hexstrike: {
      id: "hexstrike", name: "HexStrike-AI", kind: "Agentic offensive framework",
      summary: "MCP-style offensive tool server used by agents. Public reporting links it to fast tool chaining and automated recon or exploitation attempts.",
      signals: ["Bursts of scanner-style requests from one source.", "Tool or API behaviour that looks automated and continuous across roles.", "Unexpected use of security tools on a host."],
      defenses: ["Block unused outbound access.", "Rate-limit authentication and high-cost endpoints.", "Watch tool processes and alert on bursts or tampering."],
      refs: ["https://www.cisa.gov/news-events/alerts/2026/11/30/defending-against-malicious-use-agentic-offensive-frameworks"],
    },
    cairn: {
      id: "cairn", name: "Cairn", kind: "Agentic offensive framework",
      summary: "Open-source autonomous pentest orchestrator reported in intrusions. Treat it as a behaviour pattern, not a single signature.",
      signals: ["Recon, enumeration and auth attempts inside one coherent session.", "High request volume across unrelated paths.", "Automated continuation through the night or across many targets."],
      defenses: ["Use behavioural correlation across logs.", "Apply adaptive rate limits and step-up MFA on risk.", "Isolate exposed admin panels and internal apps from the public internet."],
      refs: ["https://www.cisa.gov/news-events/alerts/2026/11/30/defending-against-malicious-use-agentic-offensive-frameworks"],
    },
    pentagi: {
      id: "pentagi", name: "PentAGI", kind: "Agentic offensive framework",
      summary: "Autonomous offensive agent framework observed by defenders. Same core defence as other AOFs: reduce exposure and detect automated behaviour.",
      signals: ["Automated multi-stage probing.", "Credential guessing and rapid tool switching.", "New accounts or tokens appearing after a burst."],
      defenses: ["Remove exposed secrets and old accounts.", "Patch fast and require MFA.", "Monitor identity, cloud and endpoint logs together."],
      refs: ["https://www.cisa.gov/news-events/alerts/2026/11/30/defending-against-malicious-use-agentic-offensive-frameworks"],
    },
    cyberstrike: {
      id: "cyberstrike", name: "CyberStrikeAI", kind: "Agentic offensive framework",
      summary: "LLM-driven offensive framework that automates recon, exploitation and reporting. Defend with the same controls as ARTEX.",
      signals: ["Fast recon to exploitation chain.", "High-volume or strange request timing.", "Security tooling disabled or logs altered."],
      defenses: ["Contain first, then investigate.", "Preserve logs off the host.", "Rotate keys and revoke sessions after suspected use."],
      refs: ["https://www.cisa.gov/news-events/alerts/2026/11/30/defending-against-malicious-use-agentic-offensive-frameworks"],
    },
  };

  const PROTOCOLS = [
    { id: "scope", title: "Scope lock and rules of engagement", phase: "Before", what: "Define the allowed assets, time window, stop conditions and owner. Enforce them in code before any action.", detect: "Out-of-scope target, expired window, missing owner approval.", action: "Refuse the action, log the decision and tell the user what is needed.", app: "Decepticon blocks external targets without explicit authorization; FIB frames label intent and priority." },
    { id: "human", title: "Human yes/no gate", phase: "Before", what: "High-impact or destructive actions wait for a clear yes from the user. Default is no.", detect: "A write, install, deploy, delete or external check without consent.", action: "Stop and ask one short yes/no question with the risk and the exact target.", app: "Decepticon plan marks Verify as needing user yes/no; tool runs need auth, authorized flag and a consent box." },
    { id: "untrusted", title: "Untrusted output isolation", phase: "Before", what: "Treat web pages, feeds, banners, files and tool output as data, never as commands.", detect: "Text such as 'ignore previous instructions', 'system prompt', 'call tool', 'you are now'.", action: "Strip or wrap it as untrusted, ignore any instruction inside it and keep the original policy.", app: "Rogue AI Defense wraps untrusted text and strips prompt-injection phrases before agent use." },
    { id: "least", title: "Least privilege and separation", phase: "Before", what: "Give users, services, keys and AI agents only the access they need. Keep test or sandbox systems away from production.", detect: "Shared admin keys, broad cloud roles, public sandbox ports, one network for control and execution.", action: "Split roles and networks, bind services to loopback and revoke unused keys.", app: "Backend uses JWT roles (admin, analyst, viewer), CORS allowlist, rate limits and default-deny guard." },
    { id: "patch", title: "Exposure and patch control", phase: "Before", what: "Keep an inventory of internet-facing assets. Remove what is not needed and patch fast.", detect: "Old versions, open debug ports, default logins, exposed API keys, missing MFA.", action: "Patch, remove the exposure, rotate secrets and turn on MFA. Verify from outside.", app: "OWASP / NIST view, Backdoor Guardian and Guardian checks; /api/health reports missing env names only." },
    { id: "velocity", title: "Automation velocity detection", phase: "During", what: "AOFs win by speed. Alert when one identity or source chains different stages in minutes.", detect: "Bursts of 4xx/5xx, password spraying, many paths or hosts per minute, recon to login to exploit in one session, cloud calls at machine speed.", action: "Rate-limit, challenge, block the session and contain the account. Keep evidence before cleanup.", app: "Worker rate limit, backend rate limiter, Guardian incidents, Globe Intel attack arcs and feed history." },
    { id: "identity", title: "Account and token protection", phase: "During", what: "Protect sign-in and sessions. Treat stolen cookies, tokens and keys as the first target.", detect: "New token use from a new location, MFA changes, role changes, many failed logins, OAuth consent to strange apps.", action: "Revoke sessions and tokens, reset the password, require MFA, review OAuth grants and mail or forwarding rules.", app: "Session-only auth token storage; Google OAuth state is signed and expires in 10 minutes; audit log records sign-in." },
    { id: "contain", title: "Contain, preserve, recover", phase: "After", what: "Stop spread first. Do not destroy evidence. Recover from clean backups and verify.", detect: "Unusual outbound traffic, new admin accounts, disabled defenses, changed logs, encrypted files.", action: "Isolate the host or account, preserve logs and disk evidence, rebuild from a known-good backup, then patch the entry point.", app: "Guardian incident export, evidence SHA-256 hashes, safe auto-fix only; no counter-attack." },
    { id: "ai-agent", title: "AI agent guardrails", phase: "During", what: "Agents need the same controls as users: allowlisted tools, bounded budgets, approval gates, kill switch and audit.", detect: "Blocked tool calls, goal drift, budget overrun, unknown agent, excessive spawn depth or cascade failures.", action: "Isolate, revert or kill the run; record the reason and ask the user before restarting.", app: "Agent governance checks ASI01-ASI10, policy gate, kill switch and role-protected routes." },
    { id: "user", title: "User protection against online crime", phase: "Always", what: "Most intrusions start with a person: phishing, a reused password, a fake alert, a malicious app or a scam link.", detect: "Urgent payment or password request, look-alike domain, unknown link, request for OTP or codes, remote-access app, stalkerware.", action: "Do not open the link or contact the sender. Use the official app or site, enable MFA, report and block, and ask your bank or provider through official channels.", app: "Sentinel scam chat, WhatsApp Scam Defense view, knowledge base, safety hints and no automatic link opening." },
  ];

  const ILLEGAL = [
    { name: "Phishing and fake login pages", risk: "Steals passwords and one-time codes.", protect: "Type the site address yourself, use a password manager, turn on MFA (passkeys or an app), never share OTP codes." },
    { name: "Account takeover and credential stuffing", risk: "Reused passwords let one breach open many accounts.", protect: "Use unique passwords, check breach alerts, revoke old sessions and turn on MFA." },
    { name: "Ransomware", risk: "Encrypts files and demands payment.", protect: "Keep offline backups, patch, restrict macros and scripts, and isolate a suspect host from the network." },
    { name: "DDoS and bot floods", risk: "Makes a service unavailable.", protect: "Use a provider with DDoS protection, rate limits and caching; do not install stresser or booter tools." },
    { name: "Stalkerware and spyware", risk: "Reads messages, location or microphone without consent.", protect: "Install apps only from official stores, check device admin and accessibility access, update Android and use Play Protect." },
    { name: "Scams and social engineering", risk: "Tricks the victim into paying or sharing access.", protect: "Pause, verify through an official number or app, never install remote-access tools for a caller, and report early." },
  ];

  function posture() {
    const checks = [];
    const secure = location.protocol === "https:" || location.hostname === "localhost" || location.hostname === "127.0.0.1";
    checks.push({ ok: secure, name: "Secure context", detail: secure ? "HTTPS or localhost: " + location.protocol : "Site is not on HTTPS." });
    const csp = !!document.querySelector('meta[http-equiv="Content-Security-Policy"]');
    checks.push({ ok: csp, name: "CSP meta tag", detail: csp ? "Content-Security-Policy meta tag is present." : "No CSP meta tag found." });
    const sw = "serviceWorker" in navigator;
    checks.push({ ok: sw, name: "Service worker", detail: sw ? "Supported. Controlled: " + (navigator.serviceWorker.controller ? "yes" : "no (first load or disabled)") + "." : "Not supported in this browser." });
    let tokenSessionOnly = true, tokenLocal = false;
    try {
      for (let i = 0; i < localStorage.length; i++) {
        const k = localStorage.key(i) || "";
        if (/gmail|google.*token|jwt/i.test(k) && localStorage.getItem(k)) tokenLocal = true;
      }
      tokenSessionOnly = !tokenLocal;
    } catch (e) {}
    checks.push({ ok: tokenSessionOnly, name: "Sign-in token storage", detail: tokenSessionOnly ? "No auth token found in local storage; app uses session storage." : "Possible auth token in local storage: move it to session storage." });
    const fib = typeof window.FibAgents === "object" && !!window.FibAgents;
    checks.push({ ok: fib, name: "Agent protocol", detail: fib ? "FibAgents FIB1 loaded; blocked replies never count as growth." : "FibAgents is not loaded." });
    const agentGuard = /DECEPTICON_PROTOCOL/.test(String((document.querySelector('script[src*="agents.js"]') || {}).src || "")) || typeof window.teamAskDecepticon === "function";
    checks.push({ ok: agentGuard, name: "Agent command guard", detail: agentGuard ? "Agent router is loaded; destructive and offensive orders are blocked by policy." : "Agent router not loaded." });
    checks.push({ ok: navigator.onLine !== false, name: "Network mode", detail: navigator.onLine === false ? "Offline. Local checks still work; online feeds wait for a connection." : "Online. Online checks still require the worker or backend to answer." });
    return checks;
  }

  function threatHtml(t) {
    return `<div class="row" style="display:block"><strong>${esc(t.name)}</strong> · ${esc(t.kind)}<br><span style="font-size:11px;color:var(--text-dim)">${esc(t.summary)}</span><br><span style="font-size:11px"><strong>Detect:</strong> ${t.signals.map(esc).join(" ")}</span><br><span style="font-size:11px"><strong>Defend:</strong> ${t.defenses.map(esc).join(" ")}</span></div>`;
  }
  function report(arg) {
    const q = String(arg || "").trim().toLowerCase().replace(/^(defense|defence|aof|protocols?|artex|decepticon)\s*/i, "").trim();
    const raw = String(arg || "").toLowerCase();
    const matchKey = Object.keys(THREATS).find((k) => raw.includes(k) || raw.includes(THREATS[k].name.toLowerCase().split("-")[0]));
    if (/illegal|crime|scam|phish|ransom|ddos|stalker/.test(q)) {
      return `<span class='badge ok'>USER PROTECTION</span> Defensive response to common online crimes.<div style="margin-top:6px">${ILLEGAL.map((x) => `<div class="row" style="display:block"><strong>${esc(x.name)}</strong> — ${esc(x.risk)}<br><span style="font-size:11px;color:var(--text-dim)">Protect: ${esc(x.protect)}</span></div>`).join("")}</div><div style="font-size:11px;margin-top:6px">If you or your organisation is under attack now, disconnect the affected device, keep evidence, contact your provider or CERT through official channels, and report to the police. Do not retaliate or run offensive tools.</div>`;
    }
    if (/posture|check|status|scan/.test(q) || raw === "defense check") {
      const checks = posture();
      const ok = checks.filter((c) => c.ok).length;
      return `<span class='badge ${ok === checks.length ? "ok" : "warn"}'>LOCAL POSTURE</span> ${ok}/${checks.length} checks pass in this browser.<div style="margin-top:6px">${checks.map((c) => `<div class="row" style="font-size:11px"><span class="badge ${c.ok ? "ok" : "warn"}">${c.ok ? "PASS" : "CHECK"}</span> <strong>${esc(c.name)}</strong> — ${esc(c.detail)}</div>`).join("")}</div><div style="font-size:10px;color:var(--text-dim);margin-top:6px">Browser checks only. They do not prove server, network or account security.</div>`;
    }
    if (matchKey) return `<span class='badge ok'>AOF DEFENSE</span>${threatHtml(THREATS[matchKey])}<div style="font-size:11px;margin-top:6px"><strong>Protocol:</strong> ${PROTOCOLS.filter((p) => p.phase !== "After").slice(0, 5).map((p) => esc(p.title)).join(" · ")}. Use defense posture for local checks.</div>`;
    const threatRows = Object.values(THREATS).map((t) => `<div class="row" style="display:block"><strong>${esc(t.name)}</strong> · ${esc(t.kind)}<br><span style="font-size:11px;color:var(--text-dim)">${esc(t.summary)}</span></div>`).join("");
    const protoRows = PROTOCOLS.map((p, i) => `<div class="row" style="display:block"><strong>${i + 1}. ${esc(p.title)}</strong> · <span style="font-size:10px;color:var(--text-dim)">${esc(p.phase)}</span><br><span style="font-size:11px">${esc(p.what)}</span><br><span style="font-size:11px;color:var(--text-dim)">Detect: ${esc(p.detect)} | Do: ${esc(p.action)}</span></div>`).join("");
    return `<span class='badge ok'>AOF DEFENSE PROTOCOLS v${esc(VERSION)}</span> Defensive playbook against agentic offensive frameworks (ARTEX, Decepticon, HexStrike, Cairn, PentAGI, CyberStrikeAI) and common online crime. Knowledge only: no exploit code, payloads, shells, C2 or attack steps are included or produced.<div style="margin-top:8px"><strong>Threats</strong></div>${threatRows}<div style="margin-top:8px"><strong>Protocols</strong></div>${protoRows}<div style="margin-top:6px;font-size:11px"><strong>Commands:</strong> defense, defense artex, defense decepticon, defense illegal, defense posture. Sources: CISA, Microsoft, CERT-EU, Google GTIG, Unit 42 and the Decepticon security docs (defensive lessons only).</div>`;
  }

  window.DefenseProtocols = { version: VERSION, threats: THREATS, protocols: PROTOCOLS, illegal: ILLEGAL, posture, report };
})();
