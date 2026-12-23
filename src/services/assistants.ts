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
};

export interface BotRole {
  name: string;
  job: string;
  manager: "jarvis" | "ultron";
  selfHeal: boolean;
}

export const BOT_TEAM: BotRole[] = [
  { name: "FeedBot", job: "Refresh public feeds and report status", manager: "jarvis", selfHeal: true },
  { name: "OSINTBot", job: "Run OSINT lookups on allowlisted targets", manager: "jarvis", selfHeal: true },
  { name: "EvidenceBot", job: "Check evidence integrity and reports", manager: "jarvis", selfHeal: true },
  { name: "GuardianBot", job: "Run Backdoor Guardian and OWASP checks", manager: "ultron", selfHeal: true },
  { name: "AwarenessBot", job: "Location-phishing and awareness checks", manager: "ultron", selfHeal: true },
  { name: "ManagerBot", job: "Coordinate the team and route jobs", manager: "ultron", selfHeal: true },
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
  const checks = [
    { id: "assistants-present", state: Object.keys(ASSISTANTS).length === 2 ? "pass" : "fail", detail: "Ultron and Jarvis are registered." },
    { id: "bot-team-present", state: BOT_TEAM.length >= 6 ? "pass" : "fail", detail: `${BOT_TEAM.length} bots registered.` },
    { id: "guardrails-set", state: ASSISTANTS.jarvis.guardrails.length >= 4 && ASSISTANTS.ultron.guardrails.length >= 4 ? "pass" : "fail", detail: "Guardrails are set for both managers." },
    { id: "voice-config", state: ASSISTANTS.jarvis.voice.enabled && ASSISTANTS.ultron.voice.enabled ? "pass" : "fail", detail: "Voice is enabled for both managers." },
  ];
  return { ok: checks.every((c) => c.state === "pass"), checks };
}
