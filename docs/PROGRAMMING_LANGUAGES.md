# Programming Languages Module (Sentinel Atlas)

## What it does
- Registry of programming languages with metadata (name, slug, family, paradigm, typing, extensions, comment syntax, hello world, encode/decode examples, use cases).
- Step-by-step tutorial generator per language.
- Safe codec engine: Base64, hex, URL, HTML, ROT13, case, SHA-256. No eval, no user code.
- Assistant personas: Jarvis, Ultron and Sentinel, with guardrails, protocols and voice config.
- Bot team coordination: FeedBot, OSINTBot, EvidenceBot, GuardianBot, AwarenessBot, ManagerBot, ScamBot.
- WhatsApp scam defense: score a pasted message, extract links and phone numbers, and trace public infrastructure.
- Voice priming status endpoint.
- Guardrail check endpoint for yes/no gating on high-risk actions.
- Keyless web and deep-web search: Tavily (keyless web), Wikipedia (general) and Crossref (papers and DOI records). No API key. Each source reports its own state.
- Optional MCP client for advanced users, hidden behind an advanced toggle in the UI.

## Endpoints (backend, /api)
- GET /api/programming/languages — list all languages.
- GET /api/programming/languages/:slug — one language plus its tutorial.
- GET /api/programming/tutorial/:slug — tutorial only.
- POST /api/programming/codec — run a codec (auth required). Body: { input, op }.
- GET /api/programming/assistants — list Jarvis, Ultron and Sentinel.
- GET /api/programming/assistants/:name — one assistant.
- GET /api/programming/bot-team — bot team, including ScamBot.
- GET /api/programming/voice — voice priming status.
- POST /api/programming/guardrail-check — { action, risk } → { allowed, needsUserYesNo, reason }.
- POST /api/whatsapp/analyze — { text, consent, locale? } → score, verdict, reasons, indicators, traces, actions. Needs a JWT and consent=true.
- GET /api/whatsapp/help — sources and limits (public).
- GET /api/whatsapp/challenge — self-check (public).
- GET /api/programming/search?q=&lt;query&gt;&amp;limit=&lt;1-10&gt; — keyless search. Returns `{ ok, query, results, providers }`. Each provider has `ok`, `count` and an optional `note`. A blocked source (for example a Tavily IP rate limit) is reported with `ok:false` and its note; it is never replaced with fake results.
- GET /api/programming/challenge — self-check report.
- POST /api/programming/mcp/connect — advanced only. Body: { url, token? }.
- POST /api/programming/mcp/call — advanced only. Body: { url, token?, sessionId?, name, arguments? }.

## Search (normal path)
1. Open Programming and type a query in "Web and deep-web search".
2. The frontend calls `GET /api/programming/search`.
3. The backend asks three keyless sources in parallel and merges the results.
4. The badge row shows each source as OK with a count, or blocked with a note.
5. Limit is 20 searches per minute per client.

## MCP (advanced path)
- The MCP panel is closed by default. Open "Advanced: MCP tools (optional)" to use it.
- Use MCP only when you need one protocol to reach many tools, or when you must call a server you control.
- Live test on 2026-12-23: `https://mcp.deepwiki.com/mcp` connected on protocol 2025-11-25, listed 3 tools, and `read_wiki_structure` returned 3,338 bytes.

## Guardrails and security
- Codec runs need an admin, analyst or viewer JWT.
- High-risk actions return needsUserYesNo=true; the user must say yes.
- Sentinel never contacts a sender and never identifies a person. The WhatsApp route needs consent and a JWT.
- Backdoor Guardian now checks the backend port (door control) and keeps exploit, payload, shell and live-capture routes blocked.
- No secrets in logs or replies; only names and booleans.

## Voice
- Voice primes at app start via the Web Speech API. Browsers may block audio until the first user gesture.
- Free tools researched: Web Speech API (built in), Kokoro (on-device TTS), Whisper (on-device STT), VocoLoco (WebGPU TTS). See ECOSYSTEM.md for options.

## Step by step: use the module
1. Call GET /api/programming/languages to see the catalog.
2. Pick a slug and call GET /api/programming/languages/:slug for metadata and a tutorial.
3. Follow the tutorial steps to set up the language toolchain.
4. Use POST /api/programming/codec with a JWT to encode or decode text.
5. Call GET /api/programming/challenge to confirm the module passes its checks.
6. Use Jarvis and Ultron as managers; they coordinate the bot team and gate high-risk actions. Sentinel handles WhatsApp scam reports.

## Auto tutorial
Each language returns a 7-step tutorial: install, create file, run hello world, encode, decode, test/lint, keep secrets out.

## Auto AI assistant
Jarvis handles app commands and knowledge lookups. Ultron manages the bot team and defense coordination. Sentinel scores pasted WhatsApp messages and traces public link infrastructure. All three ask the user yes/no for high-risk needs.

## Challenge the change
Run `npm run typecheck`, `npm test`, and `npm run build`. Call GET /api/programming/challenge and confirm ok:true. Run `npm run live-check` to hit the real search sources and a real public MCP server.

- Is search simpler than MCP for normal users? Yes. One GET route, no session, no handshake, no token.
- What can break? Tavily keyless can rate-limit an IP. Wikipedia and Crossref stay keyless and usually work. The UI shows the real state.
- Is Crossref a web search? No. It is a deep-web (papers and DOI) source. Tavily is the web source. Do not describe one as the other.
- Is a self-hosted SearXNG better? It gives full web results with no key, but it needs a server, Docker, a Valkey store and JSON enabled. That is more work than this endpoint.
- Can the WhatsApp analyzer identify the scammer? No. It traces public infrastructure only. A person needs a lawful investigation. See `docs/WHATSAPP_SCAM_DEFENSE.md`.
- Should MCP stay? Yes, but only as an advanced option. It passed a live connect, list and call test. Normal users do not need it.
