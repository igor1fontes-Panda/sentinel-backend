// Single source of truth for the security tool catalog.
// The status endpoint and capability notes read from this list instead of
// duplicating hardcoded tool descriptions.

export type ToolGroup = "discovery" | "vulnerability" | "binary" | "network" | "defense";

export interface ToolCatalogEntry {
  id: string;
  group: ToolGroup;
  label: string;
  binary: string;
  envOverride: string;
  versionProbe: string[];
  endpoint: string;
  role: "admin" | "analyst" | "viewer";
  guardrails: string;
  needsEnv: string[];
}

export const TOOL_CATALOG: ToolCatalogEntry[] = [
  {
    id: "nmap",
    group: "network",
    label: "Nmap",
    binary: "nmap",
    envOverride: "NMAP_BIN",
    versionProbe: ["--version"],
    endpoint: "/api/security-tools/nmap/scan",
    role: "admin",
    guardrails: "TCP connect scan with light version detection. Loopback or allowlisted targets only.",
    needsEnv: [],
  },
  {
    id: "tshark",
    group: "network",
    label: "Wireshark/tshark",
    binary: "tshark",
    envOverride: "TSHARK_BIN",
    versionProbe: ["--version"],
    endpoint: "/api/security-tools/wireshark/analyze",
    role: "admin",
    guardrails: "Offline PCAP/PCAPNG analysis only. No live capture.",
    needsEnv: [],
  },
  {
    id: "capinfos",
    group: "network",
    label: "capinfos",
    binary: "capinfos",
    envOverride: "CAPINFOS_BIN",
    versionProbe: ["-v"],
    endpoint: "/api/security-tools/wireshark/analyze",
    role: "admin",
    guardrails: "Reads capture metadata only.",
    needsEnv: [],
  },
  {
    id: "nuclei",
    group: "vulnerability",
    label: "nuclei",
    binary: "nuclei",
    envOverride: "NUCLEI_BIN",
    versionProbe: ["--version"],
    endpoint: "/api/security-tools/nuclei",
    role: "admin",
    guardrails: "Template-based scanning against owned or authorized targets only.",
    needsEnv: [],
  },
  {
    id: "subfinder",
    group: "discovery",
    label: "subfinder",
    binary: "subfinder",
    envOverride: "SUBFINDER_BIN",
    versionProbe: ["-version"],
    endpoint: "/api/security-tools/subfinder",
    role: "admin",
    guardrails: "Passive subdomain discovery. No active probing beyond configured sources.",
    needsEnv: [],
  },
  {
    id: "httpx",
    group: "discovery",
    label: "httpx",
    binary: "httpx",
    envOverride: "HTTPX_BIN",
    versionProbe: ["-version"],
    endpoint: "/api/security-tools/httpx",
    role: "admin",
    guardrails: "HTTP probing of owned or authorized targets only.",
    needsEnv: [],
  },
  {
    id: "trivy",
    group: "vulnerability",
    label: "trivy",
    binary: "trivy",
    envOverride: "TRIVY_BIN",
    versionProbe: ["--version"],
    endpoint: "/api/security-tools/trivy",
    role: "admin",
    guardrails: "Filesystem and image scanning. No remote execution.",
    needsEnv: [],
  },
  {
    id: "cyberchef",
    group: "defense",
    label: "CyberChef",
    binary: "built-in",
    envOverride: "",
    versionProbe: [],
    endpoint: "/api/security-tools/cyberchef/run",
    role: "admin",
    guardrails: "Allowlisted operations only. No eval and no user code.",
    needsEnv: [],
  },
  {
    id: "rabin2",
    group: "binary",
    label: "radare2 (rabin2)",
    binary: "rabin2",
    envOverride: "RABIN2_BIN",
    versionProbe: ["-v"],
    endpoint: "/api/security-tools/binary/analyze",
    role: "admin",
    guardrails: "Static binary analysis only. No execution, no network calls with the uploaded file.",
    needsEnv: [],
  },
  {
    id: "yara",
    group: "binary",
    label: "YARA",
    binary: "yara",
    envOverride: "YARA_BIN",
    versionProbe: ["--version"],
    endpoint: "/api/security-tools/binary/analyze",
    role: "admin",
    guardrails: "Signature matching with bundled rules. No execution.",
    needsEnv: [],
  },
  {
    id: "backdoorGuardian",
    group: "defense",
    label: "Backdoor Guardian",
    binary: "built-in",
    envOverride: "",
    versionProbe: [],
    endpoint: "/api/security-tools/guardian",
    role: "admin",
    guardrails: "Autonomous backend check. Locks tool runs when a critical check fails.",
    needsEnv: [],
  },
  {
    id: "intel",
    group: "discovery",
    label: "Threat intel search",
    binary: "built-in",
    envOverride: "",
    versionProbe: [],
    endpoint: "/api/security-tools/intel/search",
    role: "admin",
    guardrails: "Queries NVD and CISA KEV. No API keys. Cached responses.",
    needsEnv: [],
  },
];

export function toolsByGroup(group: ToolGroup): ToolCatalogEntry[] {
  return TOOL_CATALOG.filter((t) => t.group === group);
}
