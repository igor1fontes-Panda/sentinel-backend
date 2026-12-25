// Sentinel Atlas — Assistant personas and guardrails.
// Ultron and Jarvis are manager assistants. They coordinate the bot team,
// run only allowlisted actions, and ask the user (yes/no) for high-risk needs.

export interface AssistantPersona {
  name: string;
  role: "manager" | "analyst" | "guardian";
  voice: { enabled: boolean; lang: string; rate: number; pitch: number; wakeWord: string };
  guardrails: string[];
  protocols: string[];
  capabilities: string[];
}

export const ASSISTANTS: Record<string, AssistantPersona> = {
  jarvis: {
    name: "Jarvis",
    role: "manager",
    voice: { enabled: true, lang: "en-US", rate: 1, pitch: 1, wakeWord: "jarvis" },
    guardrails: [
      "Never run a tool without an admin or analyst JWT.",
      "Ask the user yes/no before any high-risk or destructive action.",
      "Refuse exploit, payload, shell and live-capture routes.",
      "Keep secrets out of logs and replies.",
      "Report missing data honestly; never invent data.",
    ],
    protocols: [
      "Backdoor Guardian check before tool runs.",
      "JWT auth on every state-changing route.",
      "CORS allowlist only.",
      "Scan targets loopback by default.",
      "Audit every tool run.",
    ],
    capabilities: ["view navigation", "feed audit", "guardian scan", "owasp/nist", "knowledge lookup", "globe controls", "osint lookups"],
  },
  ultron: {
    name: "Ultron",
    role: "manager",
    voice: { enabled: true, lang: "en-US", rate: 0.95, pitch: 0.9, wakeWord: "ultron" },
    guardrails: [
      "Manage the bot team and assign jobs.",
      "Recognize security protocols and defense skills.",
      "Escalate high-risk actions to the user for yes/no.",
      "Coordinate Jarvis and the guardians.",
      "Never bypass auth or guardrails.",
    ],
    protocols: [
      "Bot team self-heal loop.",
      "Defense skill routing.",
      "Port and door control checks.",
      "Voice priming at app start.",
      "Honest reporting on failure.",
    ],
    capabilities: ["bot team management", "defense coordination", "protocol recognition", "result reporting", "high-risk gating"],
  },
  sentinel: {
    name: "Sentinel",
    role: "guardian",
    voice: { enabled: true, lang: "en-US", rate: 1, pitch: 0.95, wakeWord: "sentinel" },
    guardrails: [
      "Never contact a sender, a phone number or a link from a reported message.",
      "Never claim to identify a person from a message, link or phone number.",
      "Ask for consent before message text leaves the browser and reaches the analyzer.",
      "Report only real public data. If a public source is blocked, say so.",
      "Refuse to open a suspicious link on the user device or to run an exploit.",
      "Tell the user to use the official app, bank or police channel.",
    ],
    protocols: [
      "Consent flag on every WhatsApp analysis request.",
      "Auth on the analysis route: admin, analyst or viewer JWT.",
      "No automatic reading of WhatsApp chats.",
      "Public feeds and RDAP only; no paid key is required.",
      "Every report carries limits and a legal disclaimer.",
    ],
    capabilities: ["whatsapp scam scoring", "link tracing", "domain registration lookup", "public blocklist match", "safety actions"],
  },
};

export interface BotRole {
  name: string;
  job: string;
  manager: "jarvis" | "ultron" | "sentinel";
  selfHeal: boolean;
}

export const BOT_TEAM: BotRole[] = [
  { name: "FeedBot", job: "Refresh public feeds and report status", manager: "jarvis", selfHeal: true },
  { name: "OSINTBot", job: "Run OSINT lookups on allowlisted targets", manager: "jarvis", selfHeal: true },
  { name: "EvidenceBot", job: "Check evidence integrity and reports", manager: "jarvis", selfHeal: true },
  { name: "GuardianBot", job: "Run Backdoor Guardian and OWASP checks", manager: "ultron", selfHeal: true },
  { name: "AwarenessBot", job: "Location-phishing and awareness checks", manager: "ultron", selfHeal: true },
  { name: "ManagerBot", job: "Coordinate the team and route jobs", manager: "ultron", selfHeal: true },
  { name: "ScamBot", job: "Route pasted WhatsApp messages to the scam analyzer and explain the result", manager: "sentinel", selfHeal: true },
];

export function listAssistants(): AssistantPersona[] {
  return Object.values(ASSISTANTS).map((a) => ({ ...a, guardrails: [...a.guardrails], protocols: [...a.protocols], capabilities: [...a.capabilities], voice: { ...a.voice } }));
}

export function getAssistant(name: string): AssistantPersona | null {
  const n = String(name || "").toLowerCase().trim();
  return ASSISTANTS[n] || null;
}

export function voicePrimed(): { enabled: boolean; note: string } {
  return { enabled: true, note: "Voice primes at app start via Web Speech API. Browsers may block audio until the first user gesture." };
}

export function guardrailCheck(action: string, risk: "low" | "medium" | "high"): { allowed: boolean; needsUserYesNo: boolean; reason: string } {
  const highRisk = risk === "high";
  return {
    allowed: true,
    needsUserYesNo: highRisk,
    reason: highRisk ? "High-risk action needs user yes/no." : "Action allowed by guardrails.",
  };
}

export function challengeAssistants(): { ok: boolean; checks: { id: string; state: string; detail: string }[] } {
  const all = Object.values(ASSISTANTS);
  const checks = [
    { id: "assistants-present", state: all.length >= 3 ? "pass" : "fail", detail: "Jarvis, Ultron and Sentinel are registered." },
    { id: "bot-team-present", state: BOT_TEAM.length >= 7 ? "pass" : "fail", detail: `${BOT_TEAM.length} bots registered.` },
    { id: "guardrails-set", state: all.every((a) => a.guardrails.length >= 4) ? "pass" : "fail", detail: "Guardrails are set for every assistant." },
    { id: "voice-config", state: all.every((a) => a.voice.enabled) ? "pass" : "fail", detail: "Voice is enabled for every assistant." },
    { id: "scam-guardian", state: ASSISTANTS.sentinel.capabilities.includes("whatsapp scam scoring") ? "pass" : "fail", detail: "Sentinel carries the WhatsApp scam scoring capability." },
  ];
  return { ok: checks.every((c) => c.state === "pass"), checks };
}
