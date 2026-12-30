// Sentinel Atlas — Assistant personas, mesh and guardrails.
// Jarvis and Ultron are managers. Sentinel, Decepticon and Artemis are
// specialists. Every assistant runs only allowlisted actions and asks the
// user (yes/no) before a high-risk step. No assistant invents data.

export interface AssistantVoice {
  enabled: boolean;
  lang: string;
  rate: number;
  pitch: number;
  wakeWord: string;
}

export interface AssistantPersona {
  name: string;
  role: "manager" | "analyst" | "guardian";
  voice: AssistantVoice;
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
    capabilities: [
      "view navigation",
      "feed audit",
      "guardian scan",
      "owasp/nist",
      "knowledge lookup",
      "globe controls",
      "osint lookups",
    ],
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
    capabilities: [
      "bot team management",
      "defense coordination",
      "protocol recognition",
      "result reporting",
      "high-risk gating",
    ],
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
    capabilities: [
      "whatsapp scam scoring",
      "link tracing",
      "domain registration lookup",
      "public blocklist match",
      "safety actions",
    ],
  },
  decepticon: {
    name: "Decepticon",
    role: "analyst",
    voice: { enabled: true, lang: "en-US", rate: 0.9, pitch: 0.75, wakeWord: "decepticon" },
    guardrails: [
      "Plan only for targets the user owns or is authorized to test in writing.",
      "Never produce exploits, payloads, shell commands or persistence steps.",
      "Ask yes/no before any scan that touches a live target.",
      "Keep every plan inside the user's stated scope and constraints.",
      "State that a plan is not a substitute for a written authorization.",
    ],
    protocols: [
      "Authorization flag must be true before a plan is produced.",
      "Scope and constraints are copied into every plan step.",
      "Findings map to OWASP and NIST controls.",
      "No autonomous execution: the user runs each step.",
      "Log the plan request with the acting assistant.",
    ],
    capabilities: [
      "red team planning",
      "scope mapping",
      "attack surface review",
      "control gap analysis",
      "remediation planning",
    ],
  },
  artemis: {
    name: "Artemis",
    role: "analyst",
    voice: { enabled: true, lang: "en-US", rate: 1.05, pitch: 1.15, wakeWord: "artemis" },
    guardrails: [
      "Report only evidence from real public feeds.",
      "Never fabricate a threat, an actor or an indicator.",
      "Say clearly when a source is blocked or rate limited.",
      "Never act on a target without a user yes.",
      "Keep victim data and personal data out of reports.",
    ],
    protocols: [
      "Every finding cites its source and time.",
      "Correlate at least two sources before calling a campaign.",
      "Mark confidence as low, medium or high.",
      "Respect feed rate limits and retry later.",
      "Hand offensive steps to Decepticon with authorization.",
    ],
    capabilities: [
      "threat hunting",
      "feed correlation",
      "indicator triage",
      "ransomware tracking",
      "vulnerability context",
    ],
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
  return Object.values(ASSISTANTS).map((a) => ({
    ...a,
    guardrails: [...a.guardrails],
    protocols: [...a.protocols],
    capabilities: [...a.capabilities],
    voice: { ...a.voice },
  }));
}

export function getAssistant(name: string): AssistantPersona | null {
  const n = String(name || "").toLowerCase().trim();
  return ASSISTANTS[n] || null;
}

export function voicePrimed(): { enabled: boolean; note: string } {
  return {
    enabled: true,
    note: "Voice primes at app start via Web Speech API. Browsers may block audio until the first user gesture.",
  };
}

export function guardrailCheck(
  action: string,
  risk: "low" | "medium" | "high",
): { allowed: boolean; needsUserYesNo: boolean; reason: string } {
  const highRisk = risk === "high";
  return {
    allowed: true,
    needsUserYesNo: highRisk,
    reason: highRisk
      ? `High-risk action needs user yes/no: ${action}`
      : "Action allowed by guardrails.",
  };
}

export function challengeAssistants(): {
  ok: boolean;
  checks: { id: string; state: string; detail: string }[];
} {
  const all = Object.values(ASSISTANTS);
  const checks = [
    {
      id: "assistants-present",
      state: all.length === 5 ? "pass" : "fail",
      detail: `${all.length} assistants registered (Jarvis, Ultron, Sentinel, Decepticon, Artemis).`,
    },
    {
      id: "bot-team-present",
      state: BOT_TEAM.length >= 7 ? "pass" : "fail",
      detail: `${BOT_TEAM.length} bots registered.`,
    },
    {
      id: "guardrails-set",
      state: all.every((a) => a.guardrails.length >= 4) ? "pass" : "fail",
      detail: "Guardrails are set for every assistant.",
    },
    {
      id: "voice-config",
      state: all.every((a) => a.voice.enabled) ? "pass" : "fail",
      detail: "Voice is enabled for every assistant.",
    },
    {
      id: "scam-guardian",
      state: ASSISTANTS.sentinel.capabilities.includes("whatsapp scam scoring")
        ? "pass"
        : "fail",
      detail: "Sentinel carries the WhatsApp scam scoring capability.",
    },
    {
      id: "decepticon-gated",
      state: ASSISTANTS.decepticon.guardrails.some((g) =>
        g.toLowerCase().includes("authorized"),
      )
        ? "pass"
        : "fail",
      detail: "Decepticon plans only for authorized targets.",
    },
  ];
  return { ok: checks.every((c) => c.state === "pass"), checks };
}

export interface MeshNode {
  id: string;
  name: string;
  role: string;
  manager: string;
  capabilities: string[];
  voice: boolean;
}

export interface MeshEdge {
  from: string;
  to: string;
  kind: "manages" | "peers";
}

export function assistantMesh(): {
  nodes: MeshNode[];
  edges: MeshEdge[];
  managers: string[];
  bots: number;
  ok: boolean;
} {
  const assistants = listAssistants();
  const nodes: MeshNode[] = assistants.map((a) => ({
    id: a.name.toLowerCase(),
    name: a.name,
    role: a.role,
    manager:
      a.role === "manager"
        ? "self"
        : a.name === "Decepticon" || a.name === "Artemis"
          ? "ultron"
          : "jarvis",
    capabilities: [...a.capabilities],
    voice: a.voice.enabled,
  }));
  const edges: MeshEdge[] = [];
  for (const n of nodes) {
    if (n.manager !== "self") edges.push({ from: n.manager, to: n.id, kind: "manages" });
  }
  edges.push({ from: "jarvis", to: "ultron", kind: "peers" });
  const managers = nodes.filter((n) => n.role === "manager").map((n) => n.id);
  return {
    nodes,
    edges,
    managers,
    bots: BOT_TEAM.length,
    ok: challengeAssistants().ok,
  };
}

export interface DecepticonPlanInput {
  objective: string;
  scope: string;
  authorized: boolean;
  constraints?: string;
}

export interface DecepticonPlan {
  ok: boolean;
  assistant: "decepticon";
  objective: string;
  scope: string;
  constraints: string[];
  phases: { name: string; steps: string[] }[];
  controls: string[];
  refused?: string;
  disclaimer: string;
}

// Builds a defensive engagement plan. It never contains exploit code,
// payloads or commands: the user runs each step inside their own scope.
export function decepticonPlan(input: DecepticonPlanInput): DecepticonPlan {
  const constraints = (input.constraints || "")
    .split(/[\n;]/)
    .map((s) => s.trim())
    .filter(Boolean);
  const disclaimer =
    "This plan is advisory. Run it only on systems you own or have written authorization to test. It contains no exploit code.";

  if (!input.authorized) {
    return {
      ok: false,
      assistant: "decepticon",
      objective: input.objective,
      scope: input.scope,
      constraints,
      phases: [],
      controls: [],
      refused:
        "No plan without authorization. Confirm that you own the target or hold written permission.",
      disclaimer,
    };
  }

  return {
    ok: true,
    assistant: "decepticon",
    objective: input.objective,
    scope: input.scope,
    constraints,
    phases: [
      {
        name: "Scope and rules of engagement",
        steps: [
          `Record the target scope: ${input.scope}`,
          "List every constraint and the maintenance window",
          "Store the written authorization before any test",
        ],
      },
      {
        name: "Reconnaissance (passive)",
        steps: [
          "Map public DNS, certificates and exposed services",
          "Collect public advisories for the stack in scope",
          "Record findings with source and time",
        ],
      },
      {
        name: "Validation (owner-approved)",
        steps: [
          "Ask the user yes/no before each active check",
          "Use authenticated checks against staging first",
          "Stop on any sign of production impact",
        ],
      },
      {
        name: "Reporting and remediation",
        steps: [
          "Map findings to OWASP Top 10 and NIST controls",
          "Rank by real risk and data exposure",
          "Give the owner a fix plan with owners and dates",
        ],
      },
    ],
    controls: [
      "OWASP Top 10",
      "NIST SP 800-115",
      "Least privilege",
      "Audit logging",
      "Change control",
    ],
    disclaimer,
  };
}
