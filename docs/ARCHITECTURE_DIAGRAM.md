# Sentinel Atlas — Architecture Diagram (post Ruflo build fusion)

This diagram shows how the frontend, backend, bot team, assistants and the new
Ruflo build module connect. It uses real data only: every box maps to code in
this repo.

```mermaid
gitGraph
   commit id: "base: sentinel backend"
   branch feature/ruflo-build
   commit id: "add rufloBuild service"
   commit id: "wire ruflo routes"
   commit id: "add architecture diagram"
   checkout main
   merge feature/ruflo-build id: "fuse ruflo build module"
```

## Component map

```mermaid
flowchart LR
  FE[Frontend PWA<br/>files/sentinel] -->|/api/health, /api/programming/*| BE[Backend Express<br/>src/index.ts]
  BE --> DB[(Postgres / SQLite fallback<br/>src/db/pool.ts)]
  BE --> FEEDS[Feeds service<br/>src/services/feeds.ts]
  BE --> ASST[Assistants + Bot team<br/>src/services/assistants.ts]
  BE --> RUFLO[Ruflo build module<br/>src/services/rufloBuild.ts]
  RUFLO --> ASST
  RUFLO --> FEEDS
  RUFLO --> DB
  BE --> MCP[MCP client<br/>src/services/mcpClient.ts]
  BE --> GUARD[Backdoor Guardian<br/>src/services/backdoorGuardian.ts]
  BE --> WA[WhatsApp scam guard<br/>src/services/whatsappGuard.ts]
  BE --> GOV[Agent governance<br/>src/services/agentGovernance.ts]
  BE --> DEER[DeerFlow bridge<br/>src/services/deerFlow.ts]
  GUARD --> GOV
```

## Data flow (real only)

1. Frontend calls `/api/programming/ruflo/status` -> returns real agent counts.
2. Frontend calls `/api/programming/ruflo/run` (auth) -> runs the swarm.
3. Swarm runs bot checks, assistant challenge, one feed check, DB check in parallel.
4. Each vote is real (process memory, challenge result, HTTP feed, `SELECT 1`).
5. Consensus is computed from real votes; no simulated data.
6. Frontend calls `POST /api/whatsapp/analyze` with a JWT and `consent:true`;
   the guard returns a score and a public infrastructure trace. It never reads
   WhatsApp or contacts a sender.

## Reconstruction steps

1. Install deps: `npm install`.
2. Typecheck: `npm run typecheck`.
3. Build: `npm run build`.
4. Test: `npm test`.
5. Start: `npm start` (or `npm run dev`).
6. Set env vars: `DATABASE_URL`, `JWT_SECRET`, `CORS_ORIGINS`, `APP_ORIGIN`.
7. Deploy: `npm run deploy` then check `/api/health` has `db:true`.
