# Implementation Plan — Sentinel Atlas

Version: 1.17.8
Date: 2026-12-31

## Goal

Ship Sentinel Atlas 1.17.8: defense protocols, punk theme by default, optimized settings menu, Globe Intel and Connections map fixes, Google sign-in, usage warning, Fibonacci agent protocol, and full deploy.

## Scope

- Frontend (sentinel-characters/): UI, views, agents, globe, maps, service worker.
- Backend (src/): auth routes including Google OAuth, health, feeds, OSINT, security tools.
- Docs: build, implementation, README, PWA.
- Deploy: backend via GitHub Actions, frontend via Sites (preview then production).

## Work items

1. Defense protocols (defense-protocols.js) — Done
2. Punk Anime Cyber theme default — Done
3. Settings compact section menu, search, theme chips — Done
4. Globe Intel fixes (east-hemisphere coords, spikes filter, null guards, proxy 404 noise) — Done
5. Connections map honest local topology — Done
6. Google sign-in backend routes and frontend button — Done (needs Render env vars)
7. Fibonacci agent protocol (FIB1) and growth — Done
8. Usage warning with inspiration/honour message, auto-dismiss — Done
9. AI agent knowledge base update — Done
10. Fix runtime error and network failure warnings — Done
11. Backend deploy via GitHub Actions — In progress
12. Frontend preview and production deploy — In progress
13. Documentation and PDF export — Done

## Backend Google OAuth

Routes in src/routes/auth.ts:
- GET /api/auth/google — start OAuth.
- GET /api/auth/google/callback — handle callback, upsert user, issue JWT.
- GET /api/auth/google/status — configuration status.

Required env vars on Render: GOOGLE_CLIENT_ID, GOOGLE_CLIENT_SECRET, GOOGLE_REDIRECT_URI.

## Quality gates

- npm test must pass (38/38).
- npm run build must pass.
- npm run typecheck must pass.
- Preview smoke test on all views.

## Risks

- Google login inactive until Render env vars are set.
- Render API key from VM returns 401; deploy via GitHub Actions instead.
- Feed availability depends on external sources; partial reachability is reported honestly.

## Next steps

1. Trigger Deploy backend workflow.
2. Verify /api/health and /api/auth/google/status.
3. Publish frontend preview, test, then production.
4. Update version metadata and docs.
