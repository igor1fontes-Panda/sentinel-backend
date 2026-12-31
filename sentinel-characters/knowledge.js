// Sentinel Atlas — Knowledge Base (real reference know-how, no simulation).
// Each entry: category, title, summary, steps, refs. Used by the Knowledge Base view and Jarvis.
const KNOWLEDGE_DB = [
  {
    id: "tls13", cat: "Protocols", title: "TLS 1.3 (HTTPS transport)", summary: "TLS 1.3 encrypts traffic in transit and authenticates the server with an X.509 certificate. It removes obsolete cipher suites and uses a one-round-trip handshake with forward secrecy.",
    steps: ["Serve HTTPS only and redirect HTTP with HSTS.", "Validate the full certificate chain and the hostname; never disable verification.", "Prefer TLS 1.3 (X25519, AES-GCM or ChaCha20-Poly1305).", "Renew certificates automatically and monitor expiry."],
    refs: ["https://www.rfc-editor.org/rfc/rfc8446", "https://cheatsheetseries.owasp.org/cheatsheets/Transport_Layer_Security_Cheat_Sheet.html"]
  },
  {
    id: "oauth2", cat: "Protocols", title: "OAuth 2.0 and OpenID Connect", summary: "OAuth 2.0 delegates access with scopes and short-lived tokens. OpenID Connect adds identity on top with an ID token. For browser and mobile apps use Authorization Code with PKCE.",
    steps: ["Register exact redirect URIs (no wildcards).", "Use Authorization Code flow with PKCE (S256).", "Store tokens in memory or secure storage; never in URLs or logs.", "Validate state and nonce; verify ID token signature, issuer, audience and expiry.", "Keep access tokens short-lived and rotate refresh tokens."],
    refs: ["https://www.rfc-editor.org/rfc/rfc6749", "https://www.rfc-editor.org/rfc/rfc7636", "https://openid.net/specs/openid-connect-core-1_0.html"]
  },
  {
    id: "saml", cat: "Protocols", title: "SAML 2.0", summary: "SAML exchanges signed XML assertions between an Identity Provider and a Service Provider. It is common in enterprise single sign-on.",
    steps: ["Sign assertions and responses; validate the signature before reading claims.", "Check audience, recipient, NotBefore and NotOnOrAfter.", "Reject unsigned or duplicate assertion IDs.", "Use HTTPS everywhere and encrypt sensitive attributes."],
    refs: ["https://docs.oasis-open.org/security/saml/v2.0/saml-core-2.0-os.pdf"]
  },
  {
    id: "ssh", cat: "Protocols", title: "SSH (secure remote shell)", summary: "SSH gives an encrypted, authenticated channel for remote administration and file transfer.",
    steps: ["Use Ed25519 or RSA 3072+ keys; disable password login.", "Verify host key fingerprints on first connect.", "Restrict users and source addresses; use a bastion for production.", "Prefer scoped keys with from= and command= restrictions.", "Disable agent forwarding to untrusted hosts."],
    refs: ["https://www.rfc-editor.org/rfc/rfc4251", "https://www.ssh.com/academy/ssh/port"]
  },
  {
    id: "mtls", cat: "Protocols", title: "Mutual TLS (mTLS)", summary: "Both client and server present certificates. It is used for service-to-service authentication and zero-trust networks.",
    steps: ["Issue short-lived client certificates from a private CA.", "Validate the client certificate chain, revocation and identity.", "Bind the identity to an authorization policy.", "Rotate certificates automatically."],
    refs: ["https://www.rfc-editor.org/rfc/rfc8446", "https://csrc.nist.gov/pubs/sp/800/207/final"]
  },
  {
    id: "dnssec", cat: "Protocols", title: "DNSSEC, DoH and DoT", summary: "DNSSEC signs DNS records so clients can detect tampering. DNS over HTTPS (DoH) and DNS over TLS (DoT) encrypt queries, for example Google Public DNS at dns.google over HTTPS.",
    steps: ["Publish DS and RRSIG records and validate responses.", "Use a validating resolver.", "Prefer DoH/DoT for client privacy.", "Monitor DNSSEC expiry."],
    refs: ["https://www.rfc-editor.org/rfc/rfc4033", "https://www.rfc-editor.org/rfc/rfc8484"]
  },
  {
    id: "kerberos", cat: "Protocols", title: "Kerberos", summary: "Kerberos authenticates users and services with time-limited tickets issued by a Key Distribution Center.",
    steps: ["Protect the KDC and use strong encryption (AES).", "Keep clocks synced; tickets are time-bound.", "Use service principal names correctly.", "Disable weak legacy encryption types."],
    refs: ["https://www.rfc-editor.org/rfc/rfc4120"]
  },
  {
    id: "ipsec", cat: "Protocols", title: "IPsec / IKEv2 and WireGuard", summary: "IPsec encrypts IP packets between gateways or hosts. WireGuard is a modern, small VPN protocol using Noise and Curve25519.",
    steps: ["Use IKEv2 strong algorithms or WireGuard keys.", "Rotate pre-shared keys or peer keys.", "Restrict allowed traffic with narrow selectors.", "Log tunnel state and key renegotiation."],
    refs: ["https://www.rfc-editor.org/rfc/rfc7296", "https://www.wireguard.com/protocol/"]
  },
  {
    id: "csp", cat: "Protocols", title: "Content Security Policy (CSP)", summary: "CSP is an allowlist of script, style and network sources. It limits the impact of injected content such as XSS.",
    steps: ["Set default-src 'self'.", "List only the network hosts that scripts may contact in connect-src.", "Prefer nonces or hashes over 'unsafe-inline'.", "Test reports before enforcing; monitor new violations."],
    refs: ["https://developer.mozilla.org/en-US/docs/Web/HTTP/CSP", "https://cheatsheetseries.owasp.org/cheatsheets/Content_Security_Policy_Cheat_Sheet.html"]
  },
  {
    id: "cors", cat: "Protocols", title: "CORS and the same-origin policy", summary: "Browsers block cross-origin reads unless the server sends Access-Control-Allow-Origin. CORS does not protect a server; it protects users in browsers.",
    steps: ["Allow exact origins, not * on private APIs.", "Do not combine credentials with a wildcard origin.", "Validate preflight methods and headers.", "Keep server-side authorization checks."],
    refs: ["https://developer.mozilla.org/en-US/docs/Web/HTTP/CORS"]
  },
  {
    id: "cookies", cat: "Protocols", title: "HSTS and secure cookies", summary: "HSTS forces HTTPS for a host. Secure cookies cannot be read by scripts when HttpOnly is set, and SameSite limits cross-site sending.",
    steps: ["Send Strict-Transport-Security on all responses.", "Set Secure, HttpOnly and SameSite=Lax or Strict.", "Use __Host- cookie prefix.", "Keep session lifetimes short."],
    refs: ["https://www.rfc-editor.org/rfc/rfc6797", "https://developer.mozilla.org/en-US/docs/Web/HTTP/Cookies"]
  },
  {
    id: "websocket", cat: "Protocols", title: "WebSocket security (WSS)", summary: "WebSockets keep a long-lived connection. They do not follow the same-origin policy the way normal requests do, so the server must check origin and authorization.",
    steps: ["Use wss:// only.", "Check the Origin header on upgrade.", "Authenticate before upgrading and authorize every message.", "Set message size, rate and idle limits."],
    refs: ["https://www.rfc-editor.org/rfc/rfc6455", "https://cheatsheetseries.owasp.org/cheatsheets/HTML5_Security_Cheat_Sheet.html"]
  },
  {
    id: "zerotrust", cat: "Protocols", title: "Zero Trust Architecture", summary: "NIST SP 800-207: never trust network location alone. Every request is authenticated and authorized against policy.",
    steps: ["Identify users, devices and services.", "Use least-privilege, per-request policy.", "Assume breach: segment and monitor.", "Log all access decisions."],
    refs: ["https://csrc.nist.gov/pubs/sp/800/207/final"]
  },
  {
    id: "nistcsf", cat: "Protocols", title: "NIST CSF 2.0 functions", summary: "The framework groups outcomes into Govern, Identify, Protect, Detect, Respond and Recover.",
    steps: ["Govern: roles, policy and risk.", "Identify: assets, data and suppliers.", "Protect: access, hardening, training.", "Detect: monitoring and events.", "Respond and Recover: plans, communication and restoration."],
    refs: ["https://www.nist.gov/cyberframework"]
  },
  {
    id: "selfheal", cat: "Self-heal", title: "Self-healing loop", summary: "A safe self-heal always follows the same order: detect, limit, fix only known safe causes, verify and report. It never hides a failure.",
    steps: ["Detect: capture runtime errors, failed requests and failed checks.", "Limit: stop the failing action; keep the app usable.", "Fix only safe, reversible causes (stale cache, bad local storage, waiting service worker).", "Verify again with the same check.", "Report what changed and what still fails."],
    refs: ["https://csrc.nist.gov/pubs/sp/800/61/r3/final"]
  },
  {
    id: "cacheheal", cat: "Self-heal", title: "Service worker and cache recovery", summary: "A stale service worker or cache can serve old files. The app reads the active cache name from sw.js and deletes other sentinel-* caches.",
    steps: ["Fetch sw.js with no-store and read the CACHE name.", "Delete sentinel-* caches that differ.", "If no service worker is registered, register sw.js.", "If a worker is waiting, send SKIP_WAITING.", "Reload only when the user accepts it."],
    refs: ["https://developer.mozilla.org/en-US/docs/Web/API/Service_Worker_API"]
  },
  {
    id: "storageheal", cat: "Self-heal", title: "Local storage corruption recovery", summary: "Saved JSON can be damaged by interrupted writes or old formats. Validate on read and remove only the corrupted key.",
    steps: ["Try JSON.parse on each sentinel key.", "If it fails, remove that key and record the action.", "Keep evidence and incident data separate from settings.", "Never overwrite valid data without a backup."],
    refs: ["https://developer.mozilla.org/en-US/docs/Web/API/Window/localStorage"]
  },
  {
    id: "evidence", cat: "Self-heal", title: "Evidence integrity with SHA-256", summary: "Each evidence item stores a SHA-256 hash of its content. Verification recomputes the hash and compares it.",
    steps: ["Hash the exact content bytes with crypto.subtle.", "Store hash, time and author with the item.", "Recompute on verify; mark mismatches.", "Export a JSON package for review."],
    refs: ["https://csrc.nist.gov/pubs/fips/180-4/upd1/final"]
  },
  {
    id: "degrade", cat: "Self-heal", title: "Honest degradation when a feed fails", summary: "If an upstream feed is down, the app shows the real HTTP status or WARN result. It never fills gaps with invented data.",
    steps: ["Check response.ok before parsing.", "Show status code and time of failure.", "Keep the last good view clearly marked or empty.", "Log the failure for the debugger."],
    refs: ["https://developer.mozilla.org/en-US/docs/Web/API/Response/ok"]
  },
  {
    id: "learnloop", cat: "Learn", title: "Learning loop from incidents", summary: "The app learns from its own captured errors and check results. Each cycle turns observations into checklist items and priorities.",
    steps: ["Capture: errors, network failures, failed checks.", "Group repeated messages.", "Diagnose: which check failed and why.", "Write one concrete action and one verification step.", "Track whether the same warning recurs."],
    refs: ["https://csrc.nist.gov/pubs/sp/800/61/r3/final"]
  },
  {
    id: "intel", cat: "Learn", title: "Real threat intelligence sources", summary: "Free, public sources with clear licences: CISA KEV (exploited CVEs), MITRE ATT&CK (techniques), Sigma (detection rules), OWASP Cheat Sheets (defences).",
    steps: ["Fetch from the official endpoint or same-origin proxy.", "Keep the source and time on every item.", "Respect the licence and attribution.", "Prefer structured JSON over scraped HTML."],
    refs: ["https://www.cisa.gov/known-exploited-vulnerabilities-catalog", "https://attack.mitre.org/", "https://github.com/SigmaHQ/sigma", "https://cheatsheetseries.owasp.org/"]
  },
  {
    id: "evolve", cat: "Evolve", title: "How the app evolves safely", summary: "A new version follows a repeatable path: plan from real evidence, change the smallest set of files, bump the service worker cache, check syntax, test on preview, then deploy production. A rollback keeps the previous version.",
    steps: ["Collect evidence from debugger, Guardian and OWASP/NIST checks.", "Bump sw.js cache (for example sentinel-v39) and add new precache files to ASSETS.", "Run node --check on app.js and sw.js.", "Deploy preview and verify real behaviour in a browser.", "Deploy production and confirm sw.js and pages.", "Keep the previous build for rollback."],
    refs: ["https://developer.mozilla.org/en-US/docs/Web/Progressive_web_apps/Guides/Caching"]
  },
  {
    id: "evolutionplanner", cat: "Evolve", title: "Evolution planner (in-app)", summary: "The Ops Manager builds a versioned plan from real warnings and metrics. The plan has priorities, reasons and acceptance checks. The browser cannot deploy a new version by itself, so applying the plan stays a reviewed step.",
    steps: ["Run the manager diagnostic.", "Convert each warning into an action with a verification step.", "Order by impact: availability, security, integrity, usability.", "Export the plan and apply it in the repository.", "After deploy, run the manager again and compare."],
    refs: ["https://www.nist.gov/cyberframework"]
  },
  {
    id: "internet", cat: "Internet data", title: "Getting internet data safely (keyless APIs)", summary: "The app uses public APIs that need no key: DShield, USGS, RecentBreaches, GeoJS, ransomware.live, CISA KEV, NASA EONET, GDACS, Tor, Wikipedia, BBC News RSS, DuckDuckGo, OffSeq Mirage.",
    steps: ["Prefer HTTPS endpoints with CORS, otherwise use the same-origin proxy allowlist.", "Send no secrets; all requests are GET.", "Check response.ok and show failures honestly.", "Cache where possible and avoid tight polling.", "Read the terms and licence before adding a new source."],
    refs: ["https://developer.mozilla.org/en-US/docs/Web/API/Fetch_API"]
  },
  {
    id: "ssrfproxy", cat: "Internet data", title: "SSRF-safe proxy design", summary: "A public proxy that fetches any URL can be abused to reach internal services. This app allows only an explicit host list, HTTPS only, and rejects redirects to hosts outside the list.",
    steps: ["Parse the URL and require https:.", "Check the hostname against the allowlist.", "Do not follow redirects automatically; check each redirect target.", "Return 400 for bad requests and 403 for blocked hosts.", "Cache safe responses briefly to lower load."],
    refs: ["https://cheatsheetseries.owasp.org/cheatsheets/Server_Side_Request_Forgery_Prevention_Cheat_Sheet.html"]
  },
  {
    id: "tts", cat: "Defense", title: "Text-to-speech for Jarvis", summary: "Jarvis speaks with the browser Web Speech API (speechSynthesis). It uses device voices, needs no key and works offline on Android when voices are installed. Higher-quality neural voices need a server or a large in-browser model.",
    steps: ["Use speechSynthesis.speak with an utterance.", "Pick a voice for the reply language.", "Cancel the previous utterance before a new one.", "Keep spoken text short and strip HTML.", "Offer an on/off control for the user."],
    refs: ["https://developer.mozilla.org/en-US/docs/Web/API/SpeechSynthesis", "https://github.com/hexgrad/kokoro"]
  },
  {
    id: "agenttools", cat: "Defense", title: "Agents, adapters and MCP in a static PWA", summary: "Codex CLI, Claude Code, MCP servers and their adapters run local processes or servers and need credentials. A static PWA can only act as a client to a remote Streamable-HTTP MCP endpoint. This app keeps agent functions local and keyless.",
    steps: ["Keep app management commands local and auditable.", "Do not ship API keys in a static app.", "Use the keyless search in Programming first: Tavily, Wikipedia and Crossref need no key.", "If an MCP tool is added, connect only to an HTTPS endpoint with auth.", "Document every external action."],
    refs: ["https://modelcontextprotocol.io/specification/2025-06-18/basic/transports", "https://github.com/openai/codex"]
  },
  {
    id: "workercache", cat: "Defense", title: "Cache limits and Worker defense", summary: "The Worker proxy keeps a small in-memory cache with a hard entry limit and byte limit. The service worker also limits cached entries and removes old ones. Rate limit, timeout, size limit, allowlist and circuit breaker protect the proxy without any API key.",
    steps: ["Cap cache entries and total bytes; evict the oldest entry first.", "Do not cache responses over the body limit; skip errors.", "Use a fixed-window rate limit per client and return 429 with Retry-After.", "Set a fetch timeout, a response size limit and a limit on redirect hops.", "Re-check the allowlist on every redirect and block foreign Origin headers.", "Expose a read-only help endpoint with the live limits for audit and the Worker Assistant."],
    refs: ["https://developers.cloudflare.com/workers/runtime-apis/fetch/", "https://cheatsheetseries.owasp.org/cheatsheets/Denial_of_Service_Cheat_Sheet.html"]
  },
  {
    id: "threatalerts", cat: "Defense", title: "Real threat alert rules", summary: "Threat Alerts watch real feeds in the browser: USGS earthquakes above a set magnitude, new ransomware victims and a growing CISA KEV catalog. The first check only sets a baseline, so old items never cause false alerts.",
    steps: ["Store seen item IDs and the KEV count in local storage.", "First successful check sets the baseline and emits nothing.", "Emit an alert only for new IDs or a larger KEV count.", "Show a banner, keep a history of 50 alerts and optionally send a browser notification or speak the alert.", "Say clearly that alerts only run while the app is open."],
    refs: ["https://earthquake.usgs.gov/earthquakes/feed/v1.0/geojson.php", "https://www.cisa.gov/known-exploited-vulnerabilities-catalog"]
  },
  {
    id: "voiceguard", cat: "Defense", title: "Voice input guard for shared rooms", summary: "The browser Web Speech API has one transcript stream and cannot tell speakers apart. The app uses a wake word, a single-command turn lock, ignored speech while the agent talks, and a spoken confirm step for risky actions. Real speaker separation (diarization) needs a server model such as AssemblyAI, Google Cloud Speech-to-Text or Azure Speech.",
    steps: ["Require the wake word Sentinel (or Atlas) for every new command.", "Ignore speech while the agent is speaking or busy, so two voices and the device voice do not mix.", "Ignore a second final phrase that arrives inside the overlap window.", "Ask for an explicit confirm before risky actions (theme change, manager on/off, clearing alerts).", "Log ignored phrases so the user can see what was dropped.", "For true multi-speaker labels, send audio to a server with diarization; do not claim voice identification in the browser."],
    refs: ["https://developer.mozilla.org/en-US/docs/Web/API/SpeechRecognition", "https://developer.mozilla.org/en-US/docs/Web/API/Web_Speech_API", "https://docs.cloud.google.com/speech-to-text/docs/v1/multiple-voices"]
  },
  {
    id: "agentskills", cat: "Protocols", title: "Agent skills from skills.sh and ECC", summary: "skills.sh is Vercel's open directory of agent skills installed with the skills CLI. ECC (affaan-m/ECC, MIT) is a large agent kit whose skills include security-review, api-design and backend-patterns. This app adapts a few of these procedures into local runnable checks and gives credit to the source.",
    steps: ["Keep skills as short written procedures plus a local check function.", "Do not ship third-party hooks or code that runs unseen commands.", "Credit the source repository and licence in the skill card.", "Run the skill on real app state and report pass, warn and info honestly."],
    refs: ["https://www.skills.sh/about", "https://www.skills.sh/docs", "https://github.com/affaan-m/ECC", "https://github.com/vercel-labs/skills"]
  },
  {
    id: "llmbyok", cat: "Protocols", title: "Real LLM chat with your own key", summary: "The app has no bundled LLM key. The LLM chat in the Buffy view calls an OpenAI-compatible endpoint (OpenAI, Groq or OpenRouter) only after you enter your own key in the browser. The key stays in this browser and is sent only to the provider you chose.",
    steps: ["Store the key in session storage by default; save it on the device only if the user ticks remember.", "Send the key only to the selected provider host; the CSP allows only the three provider hosts.", "Show provider error messages honestly; never invent an answer when the call fails.", "Treat model output as an opinion, not as live feed data."],
    refs: ["https://platform.openai.com/docs/api-reference/chat", "https://console.groq.com/docs/openai", "https://openrouter.ai/docs/api-reference/overview"]
  },
  {
    id: "guardianblock", cat: "Defense", title: "AI Guardian blocked paths", summary: "When a critical check fails, the AI Guardian blocks the affected path and records an incident. Proxy calls stop after an SSRF failure, and evidence stops after a hash mismatch. Dismissing the alert restores access.",
    steps: ["Set guardianProxyBlocked after a critical SSRF failure.", "Set guardianEvidenceBlocked after a critical evidence hash mismatch.", "Show a blocked banner in the affected views.", "Record the incident in the guardian incident log.", "Clear both flags when the user dismisses the alert."],
    refs: ["https://owasp.org/Top10/2025/A01_2025-Broken_Access_Control/", "https://cheatsheetseries.owasp.org/cheatsheets/Server_Side_Request_Forgery_Prevention_Cheat_Sheet.html"]
  },
  {
    id: "locphish", cat: "Defense", title: "Location-phishing awareness", summary: "A link can ask the browser for your location. If you allow it, the sender may get your precise location. Attackers hide this behind a normal-looking page.",
    steps: ["Do not open links from unknown senders.", "Check the URL before you tap Allow.", "Block location permission by default.", "Use a separate browser profile for unknown links.", "Report suspicious links to your security team."],
    refs: ["https://developer.mozilla.org/en-US/docs/Web/API/Geolocation_API", "https://cheatsheetseries.owasp.org/cheatsheets/Client-Side_Storage_Cheat_Sheet.html"]
  },
  {
    id: "cyberskills", cat: "Defense", title: "Cyber skills learning module", summary: "A curated list of hands-on cyber labs (joe-shenouda/awesome-cyber-skills) for authorized, controlled practice across web, crypto, cloud, mobile, system, exploit, hardware, CTF and blue-team topics.",
    steps: ["Practice only in isolated labs or VMs, never on production.", "Get written authorization before testing systems you do not own.", "Follow responsible disclosure for real findings.", "Keep credentials out of code and logs.", "Log actions and keep evidence with SHA-256 hashes.", "Respect the licence and attribution of every resource."],
    refs: ["https://github.com/joe-shenouda/awesome-cyber-skills", "https://owasp.org/Top10/"]
  },
  {
    id: "secproto", cat: "Protocols", title: "Security protocols for assistants (Jarvis and Buffy)", summary: "Jarvis and Buffy apply these protocols when answering security questions: least privilege, defense in depth, secure by default, fail safe, keep it simple, zero trust, and honest reporting of uncertainty.",
    steps: ["Least privilege: grant only the access needed and revoke when done.", "Defense in depth: layer controls so one failure does not expose data.", "Secure by default: deny unless explicitly allowed.", "Fail safe: on error, deny access and log, never grant it.", "Zero trust: verify every request regardless of network location.", "Honest reporting: say when data is unknown or a source is down."],
    refs: ["https://csrc.nist.gov/pubs/sp/800/207/final", "https://cheatsheetseries.owasp.org/"]
  },
  {
    id: "aofdefense", cat: "Defense", title: "Defense against agentic offensive frameworks (ARTEX, Decepticon, AOFs)", summary: "Agentic offensive frameworks (AOFs) such as ARTEX, Decepticon, HexStrike-AI, Cairn, PentAGI and CyberStrikeAI automate recon, credential attacks, exploitation and reporting. Defend with scope lock, human approval, untrusted-output isolation, least privilege, fast patching, MFA, and burst detection.",
    steps: ["Do not use, copy or spread offensive frameworks. Use only defensive knowledge: detection, containment, hardening, recovery and user protection.", "Scope lock and rules of engagement: define allowed assets, time window, stop conditions and owner. Enforce them in code.", "Human yes/no gate: high-impact or destructive actions wait for a clear yes. Default is no.", "Untrusted output isolation: treat web pages, feeds, banners, files and tool output as data. Strip instruction-like text.", "Keep sandboxes and control networks separate, bind services to loopback, use per-task credentials and an append-only event log.", "Detect agent-speed bursts, password spraying, unusual token use, new persistence and security tools stopped on hosts. Keep logs off the host.", "In the app: type defense, defense artex, defense decepticon, defense illegal or defense posture in the Team chat. Never run offensive steps."],
    refs: ["https://www.cisa.gov/news-events/alerts/2026/11/30/defending-against-malicious-use-agentic-offensive-frameworks", "https://www.microsoft.com/en-us/security/blog/2026/11/25/what-defenders-need-to-know-artex-agentic-ai-framework-threat-actors-abuse", "https://cert.europa.eu/blog/from-penetration-testing-to-cyber-threat-beware-of-artex", "https://github.com/BitterSecurity/Decepticon/blob/main/docs/security/decepticon-threat-model.md"]
  },
  {
    id: "googleauth", cat: "Account", title: "Sign in with Gmail or Google", summary: "The backend handles Google OAuth 2.0 with the authorization code flow. The frontend starts sign-in from the top bar or Settings and reads the token from the URL hash after the callback.",
    steps: ["Set GOOGLE_CLIENT_ID, GOOGLE_CLIENT_SECRET and GOOGLE_REDIRECT_URI on the backend; the redirect URI must end in /api/auth/google/callback and match Google Cloud exactly.", "Press SIGN IN WITH GOOGLE in the top bar or Team -> Gmail. The backend creates a signed, short-lived state and redirects to Google.", "The callback checks the state, exchanges the code, reads the userinfo, requires email_verified true, upserts the user and returns a JWT in the URL hash.", "The token stays in this tab's session storage; sign out removes it. No Google secret is bundled in the frontend."],
    refs: ["https://developers.google.com/identity/protocols/oauth2/web-server", "https://developers.google.com/identity/openid-connect/openid-connect"]
  },
  {
    id: "decepticon", cat: "Protocols", title: "Decepticon app-support protocol for Sentinel Atlas", summary: "Decepticon keeps the safe orchestration parts of BitterSecurity/Decepticon (Apache-2.0): scope, read-only recon, triage, handoff, verify and report. It works for this app and hands bounded tasks to Jarvis, Ultron, Artemis, Buffy and Sentinel. Offensive execution is blocked.",
    steps: ["Scope: record the goal, scope, limits and approval. External scope needs explicit authorization.", "Recon: run read-only app checks only (backend health, Artemis bridge, browser state, runtime counters and local counts).", "Triage: rank real findings and assign each one to the owning agent.", "Handoff: send one bounded task to one agent with a fresh context and record the reply.", "Verify: run the same read-only checks again and compare the real before and after results.", "Report: show plan, findings, handoffs and limits. Never claim a step that did not run.", "Blocked: exploit, payload, shell, C2, credential theft, privilege escalation, lateral movement, persistence and live capture."],
    refs: ["https://github.com/BitterSecurity/Decepticon", "https://github.com/BitterSecurity/Decepticon/blob/main/docs/engagement-workflow.md"]
  },
  {
    id: "artemis", cat: "Defense", title: "Artemis Android device automation", summary: "Artemis (google/artemis, Apache-2.0) lets AI assistants use real Android phones like a human. It drives the UI from natural language, can collect screenshots and Logcat, and offers an MCP server, CLI and Python SDK. In this app it is optional: Jarvis and the Team console call an Artemis bridge URL that you host on a computer with an Android device. No bridge or device is bundled and no task runs without one.",
    steps: ["Install Artemis from https://github.com/google/artemis and connect an Android device or emulator with USB debugging.", "Start the bridge in tools/artemis-bridge.mjs (or your own bridge with GET /health and POST /task).", "Open Team -> Artemis, enter the bridge URL and optional token, then press TEST CONNECTION.", "Send a task and read the real bridge reply. Errors are shown as errors.", "Keep the device and bridge under your control: Artemis is remote control of the phone."],
    refs: ["https://github.com/google/artemis", "https://github.com/google/artemis#mcp-setup-for-codex--antigravity--claude-code--windsurf"]
  },
  {
    id: "team", cat: "Protocols", title: "Assistant team: Jarvis, Buffy and Artemis", summary: "The Team view connects three helpers. Jarvis runs app commands and scans. Buffy looks up real facts, news and maths. Artemis drives an Android device through a bridge you host. The Team console routes each request to the right assistant and speaks the reply when voice is on.",
    steps: ["Route app commands and scans to Jarvis.", "Route facts, maths and news to Buffy.", "Route device tasks to Artemis only when a bridge is configured.", "Show which assistant answered and its real source.", "Stop speech, microphone and shell connections when the app closes."],
    refs: ["https://github.com/google/artemis", "https://developer.mozilla.org/en-US/docs/Web/API/Web_Speech_API"]
  },
  {
    id: "gmailauth", cat: "Protocols", title: "Gmail sign-in (optional, OAuth 2.0)", summary: "Gmail sign-in uses OAuth 2.0 through the Node backend in src/. It is off until you set GOOGLE_CLIENT_ID, GOOGLE_CLIENT_SECRET and GOOGLE_REDIRECT_URI and deploy the backend. No credentials are bundled in the static app.",
    steps: ["Create an OAuth client in Google Cloud Console and add the backend callback URL.", "Set GOOGLE_CLIENT_ID, GOOGLE_CLIENT_SECRET, GOOGLE_REDIRECT_URI and APP_ORIGIN on the backend.", "Enter the backend URL in Team -> Live server status, then press SIGN IN WITH GMAIL.", "The backend checks the Google state value, verifies the email and returns a short-lived JWT.", "The token stays in session storage and is cleared when the tab closes or you sign out."],
    refs: ["https://developers.google.com/identity/protocols/oauth2/web-server", "https://developers.google.com/identity/openid-connect/openid-connect"]
  }
,
  {
    id: "nmap", cat: "Tools", title: "Nmap — own-host inventory", summary: "Nmap (nmap/nmap, Nmap Public Source License) maps open ports and service versions. The app runs it only on the backend host or allowlisted targets with a fixed safe command shape: -sT -sV --version-light, with optional safe non-external NSE scripts. No -A, no random targets, no exploit scripts.",
    steps: ["Get written permission or use a host you own. Default allowlist is 127.0.0.1 and ::1.", "Sign in with an admin or analyst account on the backend.", "Run the scan from Security Tools with the permission box ticked.", "Read the open ports and service versions; do not guess about filtered ports.", "On Android install Termux and pkg install nmap; connect scans work without root.", "Keep baseline results in Evidence for comparison."],
    refs: ["https://github.com/nmap/nmap", "https://nmap.org/book/legal-issues.html", "https://nmap.org/book/nse-usage.html"]
  },
  {
    id: "wireshark", cat: "Tools", title: "Wireshark — offline PCAP analysis", summary: "Wireshark (wireshark/wireshark, GPL-2.0) and its CLI tshark/capinfos analyze packet captures. The app uploads one capture file to the backend temp folder, runs capinfos and tshark protocol hierarchy plus the first 200 packets, then deletes the file. There is no live capture endpoint.",
    steps: ["Capture only your own traffic. On Android use PCAPdroid without root and export a PCAP.", "Upload the .pcap, .pcapng or .cap file (limit 4 MB by default) from Security Tools.", "Read the protocol hierarchy and packet fields; export findings to Evidence.", "Use display filters to narrow the upload; keep captures small on mobile data.", "Grant dumpcap capture rights only on hosts that must capture live traffic.", "Respect privacy: captures can contain personal data."],
    refs: ["https://github.com/wireshark/wireshark", "https://www.wireshark.org/docs/man-pages/tshark.html", "https://github.com/emanuele-f/PCAPdroid"]
  },
  {
    id: "cyberchef", cat: "Tools", title: "CyberChef — safe data recipes", summary: "CyberChef (gchq/CyberChef, Apache-2.0, Crown Copyright) is GCHQ's browser-side data tool for decoding, encoding, hashing and analysis. It exists on GitHub and has an official Node.js API. This app keeps the useful, safe part: a built-in backend recipe engine with allowlisted operations (Base64, hex, hexdump, URL, HTML entities, ROT13, case, SHA-256, SHA-1, MD5, JSON beautify, encoding detection). It loads no third-party CyberChef package, has no eval and no Magic operation, and runs no user code.",
    steps: ["Open Security Tools -> CyberChef panel after you save the backend URL and sign in as admin or analyst.", "Paste text (for example a Base64 string or a URL-encoded value) and pick one or two operations.", "Press RUN RECIPE and read the output. Bad input shows a real error.", "Limits: max 8 recipe steps, 64 KB input and 64 KB output by default (CYBERCHEF_MAX_INPUT_BYTES, CYBERCHEF_MAX_OUTPUT_BYTES).", "Input stays on your backend. It is not sent to any third party.", "For the full CyberChef web app or heavy operations (compression, crypto, Magic), use the official standalone or Docker build from GitHub."],
    refs: ["https://github.com/gchq/CyberChef", "https://github.com/gchq/CyberChef/wiki/Node-API", "https://github.com/gchq/CyberChef-server"]
  },
  {
    id: "backdoorguardian", cat: "Defense", title: "Backdoor Guardian — keep backdoors closed", summary: "A backdoor is a hidden way into an app, for example a default JWT secret, an auth-bypass env flag, an open write route or a shell route. The Backdoor Guardian runs on the Node backend at start and every 30 minutes by default. It checks the real route table, write auth, dangerous env flags, CORS, JWT secret strength, Nmap targets and the CyberChef allowlist. When a critical check fails, security tool runs stay locked.",
    steps: ["Set a long random JWT_SECRET (32+ characters). The default value locks tool runs.", "Remove auth-bypass, debug-admin, TLS-disable and raw-shell env flags.", "Keep API writes behind a JWT. Only POST /api/auth/login and /api/auth/register are public writes.", "Never add exploit, payload, shell or live capture routes. The guardian checks for them.", "Keep CORS_ORIGINS exact (no *), keep Nmap targets loopback or exactly allowlisted, and stay on https.", "Read the report with POST /api/security-tools/guardian/scan, GET /api/security-tools/guardian, Jarvis 'backdoor guardian' or the Security Tools -> Backdoor Guardian panel.", "Fix a critical item, run the scan again, and confirm the lock is open."],
    refs: ["https://github.com/gchq/CyberChef", "https://owasp.org/Top10/2025/A01_2025-Broken_Access_Control/", "https://owasp.org/Top10/2025/A07_2025-Authentication_Failures/", "https://csrc.nist.gov/pubs/sp/800/207/final"]
  },
  {
    id: "agentops", cat: "Self-heal", title: "Agent self-heal and shared tool knowledge", summary: "All assistants (Jarvis, Buffy, Artemis, Team console), agents (Auto Agent, Ops Manager, AI Analyst), guardians (AI Guardian, AI Debugger, GuardianBot, Backdoor Guardian) and bots (FeedBot, OSINTBot, EvidenceBot, AwarenessBot) share one self-heal loop and one tool map. They know Nmap, Wireshark, CyberChef safe recipes and the Backdoor Guardian. They detect with AI Debugger, apply only safe fixes, re-check, and report honestly. The Workforce Orchestrator runs the bots, agents, AI Guardian and assistants in one automatic 5-minute sync over a shared event bus, and a backend sentinel polls /api/health every 30 seconds.",
    steps: ["Detect: run debugDiagnose and read real errors, network failures and security protocol warnings.", "Fix only safe causes: debugAutoFix clears stale sentinel caches, re-registers the service worker, activates a waiting worker and removes corrupted sentinel storage keys.", "Verify: run guardianRespond and debugDiagnose again. If a warning stays open, record an incident and escalate. Never hide a failure.", "Check tools: read /api/security-tools/status (public) and, when signed in, /api/security-tools/guardian. Report each tool as ready or missing and the Backdoor Guardian as open or LOCKED.", "Use CyberChef safely: POST /api/security-tools/cyberchef/run with allowlisted ops only (for example detect_encoding or from_base64). Needs backend URL and admin/analyst sign-in.", "Never run Nmap or Wireshark without admin/analyst sign-in and the permission checkbox. No exploit or payload route exists.", "Autonomous schedule: every 10 minutes while the app is open, after an agent error, and when the browser comes back online. Toggle with 'self-heal on' / 'self-heal off' or Settings -> Autonomous agent self-heal.", "Workforce sync: FeedBot, EvidenceBot and GuardianBot run automatically every 5 minutes and on boot or online. The shared event bus carries each result to AI Guardian and the Ops Manager, and the backend sentinel raises a real alert when the backend is down or back. No manual workflow setup is needed.", "Commands: self-heal, skill self-heal, backdoor guardian, sectools status, cyberchef detect <text>, debug, debug fix. Bot Team has RUN BOT SELF-HEAL and SYNC ALL NOW."],
    refs: ["https://github.com/gchq/CyberChef", "https://owasp.org/Top10/2025/A09_2025-Logging_Alerts/", "https://csrc.nist.gov/pubs/sp/800/61/r3/final"]
  },
  {
    id: "owaspsynergy", cat: "Protocols", title: "OWASP Top 10:2025 in synergy with the app", summary: "The OWASP Top 10:2025 scan is not a separate report. Its real checks also run inside AI Guardian, AI Debugger, agent self-heal and the Ops Manager plan. When a backend URL is set, the scan reads the real security tool status and the Backdoor Guardian report (after admin or analyst sign-in), so backend checks use real data. Updated for the official 2025 list.",
    steps: ["A01 Broken Access Control: Worker proxy blocks non-listed hosts (403); Backdoor Guardian confirms all API writes need a JWT except login and register, no exploit/shell route exists, and Nmap targets stay in the allowlist.", "A02 Security Misconfiguration: CSP meta, real response headers (nosniff, X-Frame-Options, Referrer-Policy, HSTS, Permissions-Policy) and the backend Nmap target allowlist.", "A03 Software Supply Chain Failures: external scripts use https, import map versions are pinned, CyberChef is built in with no npm package, no eval and no Magic operation.", "A04 Cryptographic Failures: HTTPS transport and HSTS; evidence hashes use SHA-256.", "A05 Injection: esc() encodes HTML; tool commands use fixed argument shapes with shell:false; CyberChef runs only allowlisted operations.", "A06 Insecure Design: tool runs need admin/analyst auth, authorized:true and a permission checkbox; the Backdoor Guardian checks the real route table.", "A07 Authentication Failures: Backdoor Guardian reports a weak or default JWT secret as critical and locks tool runs.", "A08 Software or Data Integrity Failures: SHA-256 self-test against the NIST vector for 'abc' plus verified evidence hashes.", "A09 Security Logging and Alerting Failures: local incident logs, Guardian incidents and the backend audit log and Guardian report.", "A10 Mishandling of Exceptional Conditions: proxy returns 400 on bad input; missing tools return honest 503; tools never fake data.", "What changed in 2025: SSRF is now part of A01 Broken Access Control; Security Misconfiguration moved from A05 to A02; Vulnerable and Outdated Components became A03 Software Supply Chain Failures; A07 is now Authentication Failures; A09 is now Security Logging and Alerting Failures; A10 Mishandling of Exceptional Conditions is new.", "Defensive tools that map to these checks: OWASP ZAP (A01, A05, A07, A09), Semgrep and CodeQL (A03, A05), Trivy and OSV-Scanner (A03), Gitleaks (A03, A07), Nuclei and Subfinder/httpx (A01, A02, A05), Nmap and Wireshark (A02, A09), CyberChef (A05, A10). The backend reports Nmap, tshark, capinfos, Nuclei, Subfinder, httpx, Trivy and CyberChef status honestly as ready or missing.", "How to use: 'run owasp', 'skill owasp-top10-2025', Guardian scan, debug, self-heal or the OWASP / NIST tab. A warning feeds Guardian escalation and the Ops Manager plan."],
    refs: ["https://owasp.org/Top10/2025/", "https://owasp.org/Top10/2025/en/0x00_2025-Introduction", "https://asvs.owasp.org/", "https://cheatsheetseries.owasp.org/", "https://www.zaproxy.org/docs/guides/zapping-the-top-10-2025/", "https://osv.dev/", "https://semgrep.dev/"]
  },
  {
    id: "androidtools", cat: "Tools", title: "Real security tools on Android without breaking the phone", summary: "An unrooted Android 15 phone can run Nmap connect scans, capture its own traffic with PCAPdroid, analyze PCAP files with static tshark or termshark, and inspect APKs with jadx or apktool. The safest design is the PWA dashboard on the phone plus a backend host with the real tools.",
    steps: ["Never root a daily phone. Do not unlock the bootloader for this app. Rootless proot (Kali NetHunter Rootless or proot-distro Debian) has fake root inside a container, not real phone root.", "Install Termux only from F-Droid or the official GitHub releases, never the Play Store build. Run pkg install nmap. Use connect scans (-sT); SYN scan and OS detection need root and will fail.", "Capture your own traffic with PCAPdroid (F-Droid, no root, VPN-based). It exports .pcap/.pcapng and can stream PCAP-over-IP. Android allows one VPN at a time. Protect captures and TLS key logs.", "For on-phone PCAP analysis, try the static tshark/capinfos build from GitHub pr0misc/tshark-droid (ARM64) or termshark in Termux. Check the licence and checksum; Android 15 16 KB-page devices may need rebuilt binaries. Offline -r analysis does not need root; live capture does.", "For APK and binary triage use jadx, apktool and radare2 from Termux.", "Use termux-wake-lock for long jobs. Expect Android phantom process killer to stop heavy builds. Keep the backend on localhost or a VPN (Tailscale/WireGuard) with TLS and a token; never expose msfrpcd to the internet.", "Droynis (GPL-3.0, github.com/capitan0n/droynis): install from GitHub releases, run the offline read-only audit, read each finding and its evidence. Fix only what you understand. It has no INTERNET permission and never changes settings by itself.", "NetGuard (GPL-3.0, github.com/M66B/NetGuard): no-root firewall. Install from GitHub, allow only the apps and addresses you need, block the rest. Android allows one VPN at a time, so pause other VPN apps while NetGuard runs.", "Spyhound (Apache-2.0, github.com/BEKO2210/spyhound): offline check for known spyware and stalkerware against published indicators. If a match appears, do not delete evidence first; record the result and reset the phone from a clean backup.", "freeRASP (MIT, github.com/talsec/Free-RASP-Android): add the SDK to your own Android app to detect root, Frida, emulator and tampering at runtime. It reports to your app, not to us.", "MobShield (Apache-2.0, github.com/Inforaam/MobShield-Android): modular RASP detectors with weighted signals for root, hooks, debugger, emulator and tampering. Add only the modules your app needs.", "AndroDR (github.com/BigMSolutions/AndroDR): on-device open-source Android malware EDR that detects spyware and stalkerware. Review the licence and source before install.", "Google Android Security Lints (Apache-2.0, github.com/google/android-security-lints): add these lint checks to an Android build to catch insecure code early.", "AI assist protocol: ask Jarvis or the AI Analyst 'android defense' or 'tutorial' for step-by-step help. AI Guardian reports suspicious apps, links and permissions and guides you. Agents never install, uninstall or run these Android apps for you; you keep control and consent.", "Update protocol: on open, the app checks version.json and reports any update, or any fix that must happen outside the app (for example a backend deploy).", "Licences and law: Nmap is NPSL, Wireshark GPL-2.0, CyberChef Apache-2.0. Scan or test only hosts you own or have written permission for."],
    refs: ["https://github.com/termux/termux-packages", "https://github.com/emanuele-f/PCAPdroid", "https://github.com/pr0misc/tshark-droid", "https://github.com/gcla/termshark", "https://github.com/skylot/jadx", "https://github.com/radareorg/radare2", "https://github.com/capitan0n/droynis", "https://github.com/M66B/NetGuard", "https://github.com/BEKO2210/spyhound", "https://github.com/talsec/Free-RASP-Android", "https://github.com/Inforaam/MobShield-Android", "https://github.com/BigMSolutions/AndroDR", "https://github.com/google/android-security-lints"]
  },
  {
    id: "livemap", cat: "Defense", title: "Live Mind Map: real-time architecture and action trace", summary: "The Live Mind Map shows the whole app from sources to frontend, protocols, backend and tools. Every pulse is a real event from this app: network calls, commands, views, Guardian checks, self-heal, alerts, feed audits, tool calls and backend status. No fake movement. You can drag, zoom, click nodes and open their views.",
    steps: ["Open it with 'go mindmap' or 'skill live-map', or the Live Mind Map tab.", "Layers: Sources (feeds, Worker proxy, OSINT, Artemis), Frontend (PWA shell, views, Jarvis, Buffy, Guardian, Ops Manager, storage), Protocols (CSP, TLS, SSRF, OWASP/NIST, JWT/RBAC, SHA-256, self-heal, Backdoor Guardian), Backend (Express API, auth, Security Tools API, Guardian service, Postgres/Neon, temp files), Tools host (Nmap, tshark/capinfos, CyberChef).", "Click a node to see its role, real status, links and recent events. Use the node button to open its view.", "Layer toggles hide or show a whole layer. The filter limits the event log by type.", "PAUSE LIVE stops pulses and log updates. REFRESH STATUS checks the backend if a URL is set. EXPORT TRACE downloads the real trace JSON.", "Backend status, tool readiness and self-heal state update every 15 seconds when the map is open.", "The map is built with zero dependencies (SVG) so it works offline and on Android. Research sources: Mind Elixir Core (MIT, zero deps), brainmap.js (vanilla SVG), vis-network (Apache-2.0), Cytoscape.js (MIT), D3 (ISC)."],
    refs: ["https://github.com/ssshooter/mind-elixir-core", "https://github.com/chihebnabil/brainmap.js", "https://github.com/visjs/vis-network", "https://github.com/cytoscape/cytoscape.js", "https://github.com/d3/d3"]
  },
  {
    id: "malwaredefense", cat: "Defense", title: "Ransomware and malware self-protection protocol",
    summary: "Ransomware encrypts files or locks the device, and malware hides in apps, links and scripts. Every bot, agent, guardian and assistant follows the same rule: block first, verify second, never run unknown code, and report honestly.",
    steps: ["Install apps only from trusted stores or verified GitHub releases. Check the package name, developer and permissions. Never root a daily phone.", "Never open unknown links or attachments. Check domains and file hashes against threat feeds before you trust a file.", "Keep 3-2-1 backups: 3 copies, 2 media, 1 offline. Test the restore.", "Turn on automatic updates for Android, the browser and the backend dependencies. Patch CISA KEV items first.", "Agents never run eval, user code, shell commands or downloaded scripts. CyberChef runs allowlisted operations only. Tool commands use fixed argument shapes with shell:false.", "Use least privilege: no admin token unless needed; API writes need a JWT; no exploit or payload route exists.", "Watch for code traps: obfuscated code, hidden install scripts, typosquatted packages, postinstall hooks. Lock dependency versions and run trivy or OSV-Scanner.", "On a suspected infection: disconnect the network, do not pay the ransom, keep the evidence, report to the team, and restore from a clean backup."],
    refs: ["https://www.cisa.gov/stopransomware", "https://osv.dev/", "https://github.com/BEKO2210/spyhound", "https://github.com/Inforaam/MobShield-Android", "https://github.com/talsec/Free-RASP-Android"]
  },
  {
    id: "privacyip", cat: "Defense", title: "Hide your IP and location: privacy tools",
    summary: "Your IP address and location show where you are and which network you use. Use privacy tools to reduce what third parties learn. These tools protect the user; they are not for hiding an attack.",
    steps: ["Use a trusted VPN (WireGuard or OpenVPN). Self-host WireGuard on a server you control, or use a reputable paid VPN with a clear no-log policy. Free VPNs often sell data.", "Use Tor Browser when you need strong anonymity. It is slower. Do not sign in to personal accounts on Tor.", "Turn off location on the phone and deny location permission to apps that do not need it. Review the permission list and remove old apps.", "Use DNS over HTTPS or DNS over TLS. Do not trust public Wi-Fi without a VPN.", "Check what your IP exposes: run the app's OSINT lookup on your own IP and see the city, ASN and network.", "On the backend, put tools and admin pages behind a VPN (Tailscale or WireGuard) with TLS and a token. Never expose admin, msfrpcd to the internet.", "Ethics and law: privacy tools do not make scanning, exploiting or evading detection allowed. Scan only hosts you own or have written permission to test. Do not try to hide an attack from a network."],
    refs: ["https://www.torproject.org/", "https://www.wireguard.com/", "https://tailscale.com/"]
  },
  {
    id: "androiddfense", cat: "Tools", title: "Open-source Android defense tools",
    summary: "Reputable open-source GitHub projects help an Android phone resist malware, spyware and privacy leaks. Review the license and check the code before you install. None is a replacement for updates and safe habits.",
    steps: ["Droynis (GPL-3.0): offline read-only Android security and privacy audit with 100+ checks. https://github.com/capitan0n/droynis", "MobShield (Apache-2.0): modular RASP for root, hooking, debugger and tampering detection. https://github.com/Inforaam/MobShield-Android", "freeRASP (MIT): runtime app self-protection for root, Frida, emulator and tampering. https://github.com/talsec/Free-RASP-Android", "Spyhound (Apache-2.0): offline check for known spyware and stalkerware using published indicators. https://github.com/BEKO2210/spyhound", "AndroDR: open-source Android spyware and malware EDR that runs on the device. https://github.com/BigMSolutions/AndroDR", "NetGuard (GPL-3.0): no-root firewall to block internet access per app. https://github.com/M66B/NetGuard", "Google Android Security Lints (Apache-2.0): security lint checks for Android developers. https://github.com/google/android-security-lints"],
    refs: ["https://github.com/capitan0n/droynis", "https://github.com/Inforaam/MobShield-Android", "https://github.com/talsec/Free-RASP-Android", "https://github.com/BEKO2210/spyhound", "https://github.com/BigMSolutions/AndroDR", "https://github.com/M66B/NetGuard", "https://github.com/google/android-security-lints"]
  },
  {
    id: "threatfeeds", cat: "Tools", title: "Live threat sources: malware, viruses and attackers",
    summary: "The app polls real, keyless threat sources so bots and the Guardian can name the malware and the attacker network. No fake data: a feed counts only when it really answers.",
    steps: ["CISA KEV: actively exploited vulnerabilities. Patch these first.", "ransomware.live: recent ransomware victims and groups.", "OffSeq Mirage: live honeypot attacks with source and target country, service and MITRE ATT&CK mapping.", "ThreatCluster public IOC lists: malicious IPs (scanners, exploit sources, C2) and domains (phishing, malware, C2). Keyless, refreshed hourly.", "SANS DShield: top attacking IP addresses. Recent Breaches: breach targets.", "abuse.ch URLhaus, ThreatFox and MalwareBazaar list malware URLs, IOCs and sample hashes but need a free Auth-Key. Add the key on the backend to enable them. No key is bundled.", "FeedBot audits the feeds in the workforce sync and escalates failures to AI Guardian. An unreachable feed is reported as unreachable, never as healthy."],
    refs: ["https://www.cisa.gov/known-exploited-vulnerabilities-catalog", "https://api.ransomware.live/", "https://mirage.offseq.com/", "https://threatcluster.io/iocs", "https://urlhaus.abuse.ch/", "https://threatfox.abuse.ch/", "https://malwarebazaar.abuse.ch/"]
  },
  {
    id: "swarmintel", cat: "Self-heal", title: "Swarm intelligence: teamwork beats one worker",
    summary: "The workforce uses swarm intelligence: FeedBot, EvidenceBot and GuardianBot run at the same time in every sync, each on its own real check. They share results on the event bus, vote on the outcome, and AI Guardian and the Ops Manager act on the consensus.",
    steps: ["Parallel run: all workers run together with Promise.all, not one by one, so a sync is faster.", "Shared bus: each result is an event (worker.ok, worker.alert, guardian.alert, backend.alert, swarm.consensus).", "Consensus: the swarm votes on the team result. Any worker that fails escalates to AI Guardian and the Ops Manager.", "Auto-fix: each failing worker runs agentSelfHeal: safe fixes, one retry, then an honest report.", "Backend sentinel: polls /api/health every 30 seconds and warns on state change.", "All checks use real endpoints only. No simulated data is ever reported as real."],
    refs: ["https://owasp.org/Top10/2025/", "https://threatcluster.io/iocs"]
  },
  {
    id: "globeintel", cat: "Threat Intel", title: "Globe Intel: real layers, coverage and limits",
    summary: "The 3D globe shows only real public data: OffSeq Mirage honeypot attack arcs, DShield attackers, RecentBreaches, ransomware.live, USGS quakes, NASA EONET events, GDACS disasters, Tor exit nodes and CelesTrak tracked satellites. It never shows simulated signals.",
    steps: [
      "Map layers: NASA Blue Marble, day, night lights, dark and topology textures (three-globe example images, MIT, NASA imagery public domain) on a three.js sphere. Borders come from Natural Earth world-atlas 110m (177 countries). Country search uses local countries.json (mledoze/countries, ODbL).",
      "Attack arcs come from OffSeq public honeypots and list only pairs that report both source and target. Sensor coverage is uneven (many sensors sit in North America, Europe and Asia). Africa shows fewer arcs because fewer public sensors are there, not because no attacks happen. An empty area does not prove there was no attack.",
      "Why African countries were missing: the first version used a short hardcoded country list (37 entries, only ZA, EG, NG and KE in Africa). The breach and ransomware layers now look up all 250 countries and codes in countries.json, so attacks and victims in any African country can plot.",
      "Satellites: real tracked objects from CelesTrak TLE data, positions computed with satellite.js. No public keyless feed reports satellites as retransmitting malicious signals, so the app does not mark them as malicious and does not draw fake signal paths.",
      "Telecom signals: there is no public real-time feed of traffic on land lines, antennas, relays or satellite links. The app does not draw that traffic because it cannot be verified. Public, real substitutes are honeypot attack arcs and Tor exit nodes.",
      "Free 3D globe libraries checked: Three.js (MIT, current base), globe.gl and three-globe (MIT, data layers on a globe), CesiumJS (Apache-2.0, terrain and large datasets), MapLibre GL JS (BSD-3, free vector maps), OpenGlobus (Apache-2.0), GlobeletJS (MIT). Google 3D Maps and Photorealistic 3D Tiles need a Google Cloud API key and billing; they are not keyless."
    ],
    refs: ["https://github.com/vasturiano/three-globe", "https://github.com/vasturiano/globe.gl", "https://github.com/CesiumGS/cesium", "https://github.com/maplibre/maplibre-gl-js", "https://github.com/OpenGlobus/OpenGlobus", "https://github.com/GlobeletJS/GlobeletJS", "https://celestrak.org/", "https://mirage.offseq.com/", "https://developers.google.com/maps/documentation/javascript/3d/overview"]
  },
  {
    id: "globespace", cat: "Threat Intel", title: "Globe space backdrop: stars, Moon and planets",
    summary: "The Globe Intel view has a space backdrop behind Earth: a real star sky, the Moon, the Sun and the eight planets with orbit rings. Positions are computed from real astronomical data, not random.",
    steps: [
      "Stars: 9,101 real stars from the BSC5P Bright Star Catalog (frostoven/BSC5P-JSON-XYZ on GitHub, fetched from raw.githubusercontent.com with CORS open). Each star uses its real right ascension, declination and blackbody colour. If the fetch fails, a fixed fallback sky is used and the app reports it.",
      "Moon, Sun and planets: positions come from low-precision orbital elements (Paul Schlyter method) at the current UTC time. A Kepler solver gives the heliocentric position of each planet; rotation by the obliquity gives right ascension and declination for the scene. Accuracy is about 1 degree or better for planets. It is not for navigation.",
      "Display: Earth is at the centre. The Sun sits in its real sky direction. Planets sit on their real heliocentric longitude with a compressed radius (1 AU = 4.5 units, radius = 4.5 * r^0.45) so all orbits fit on screen. Angles are real; distances are compressed. The Moon orbits Earth at 2.3 units with its real current direction.",
      "Updates: positions refresh every 30 seconds. Zoom out to 45 units to see the outer orbits. The layer can be turned off with the 'Space: stars, Moon, planets' checkbox.",
      "Check: window.__globeSpace shows star count, star source, Sun and Moon right ascension/declination, and each planet distance in AU and heliocentric longitude.",
      "Limit: the scene is a scaled model of real positions, not a live telescope image. It does not show satellites as malicious and does not draw telecom signals."
    ],
    refs: ["https://github.com/frostoven/BSC5P-JSON-XYZ", "https://github.com/astronexus/HYG-Database", "https://www.aanda.org/articles/aa/full/2003/33/aahf391/aahf391.html", "https://celestrak.org/"]
  },
  {
    id: "protectionprotocols", cat: "Defense", title: "Protection protocols and cyber attack defense",
    summary: "Defense layers used by Sentinel Atlas: HTTPS only, JWT auth with roles, CORS allowlist, Backdoor Guardian, SSRF-safe proxy, rate limits, input validation, audit logging, user yes/no gates, and offline local checks. Cyber attacks are handled by detection, containment and reporting, never by counter-attack.",
    steps: [
      "Transport: HTTPS/WSS only, HSTS, CSP, X-Frame-Options DENY, nosniff, Referrer-Policy.",
      "Auth: JWT with strong secret, expiry, role checks (admin, analyst, viewer) on every state-changing route.",
      "Network: CORS exact origins, allowlisted proxy hosts, block SSRF, local metadata addresses and private networks.",
      "Input: zod schemas with size limits on every route; no eval; no user code execution.",
      "Defense: Backdoor Guardian before tool runs; kill switch available; audit every handoff, tool run and memory write.",
      "Response: user yes/no for high-risk or destructive actions; never contact a sender, phone or link automatically.",
      "Recovery: self-heal detects, limits, fixes only safe causes, verifies and reports honestly.",
      "Cyber hacking info: phishing, malware, ransomware, brute force, DoS, C2, lateral movement and credential theft are blocked and reported; use official channels and evidence collection instead of retaliation."
    ],
    refs: ["https://cheatsheetseries.owasp.org/", "https://csrc.nist.gov/pubs/sp/800/61/r3/final", "https://attack.mitre.org/"]
  },
  {
    id: "fibprotocol", cat: "AI Agents", title: "Fibonacci agent language and growth protocol",
    summary: "Sentinel Atlas agents share one compact message frame, FIB1, built on Fibonacci weights. It works offline and online, and grows each agent only through real, non-blocked replies.",
    steps: [
      "Weights: Jarvis F1 (operator), Ultron F2 (defender), Artemis F3 (device bridge), Decepticon F5 (orchestrator), Sentinel F8 (guardian), Buffy F13 (researcher). User input has weight 0.",
      "Frame: FIB1|fromWeight>toWeight|intentCode|priority|fromStage|online/offline|base64url(text). Intent codes: A ask, S status, H help, P plan, R recon, T triage, D handoff, V verify, O report, G safety, Y sync. Payload is capped at 500 characters.",
      "Growth ladder: L0 Seed, L1 Link, L2 Relay, L3 Steward, L4 Architect, L5 Guardian, L6 Evolved, L7 Apex. Thresholds are Fibonacci numbers 0, 1, 2, 3, 5, 8, 13, 21 real replies per agent. Growth is saved in localStorage sentinel.fib.v1 and is per agent.",
      "Protection: blocked actions, errors and refused external targets never count as growth and are never handed off. Safety checks apply at every stage. Decepticon still blocks exploits, payloads, shells, C2, credential theft, lateral movement and persistence. External scope needs explicit authorization.",
      "Humanization: each agent has a role tone and a short, language-aware greeting. The shared chat shows the agent role, Fibonacci weight and growth stage. Greetings use the app language (PT or EN).",
      "Offline/online: frames carry the browser mode, the growth ledger is local, and online actions (backend, bridge, live feeds) still require real connectivity. The protocol never pretends an offline action ran online.",
      "Commands: open Decepticon chat and type fib, fib status, fib levels or fib frame. Code: window.FibAgents. Source path: fib-protocol.js."
    ],
    refs: ["https://github.com/mattpocock/skills", "https://github.com/BitterSecurity/Decepticon/releases/tag/v2.2.2", "https://github.com/google/artemis", "https://github.com/KnowifyLab/Understand-Anything/releases/tag/v2.10.6"]
  }
];
