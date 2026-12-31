# Build Guide — Sentinel Atlas

Version: 1.17.8
Date: 2026-12-31

## Overview

- Frontend: static PWA in sentinel-characters/.
- Backend: Node.js 22 + TypeScript + Express in src/, built to dist/.
- Database: PostgreSQL (Neon), schema in src/db/schema.sql.

## Install

npm install

## Build backend

npm run typecheck
npm test
npm run build

## Run locally

npm run dev

## Deploy backend (Render)

1. Push to main or merge the feature branch.
2. Run the GitHub Actions workflow Deploy backend.
3. Set required env vars on Render: DATABASE_URL, JWT_SECRET, CORS_ORIGINS, APP_ORIGIN.
4. Optional: GOOGLE_CLIENT_ID, GOOGLE_CLIENT_SECRET, GOOGLE_REDIRECT_URI.
5. Verify GET https://sentinel-atlas-nedn.onrender.com/api/health returns status=ok, db=true.

## Deploy frontend (Sites)

1. Confirm the branch is up to date.
2. Publish preview, test all views, then publish production.
3. Update version.json and script query strings in index.html when shipping a new version.

## Checks before release

- npm test (all pass)
- npm run build (no errors)
- npm run typecheck (no errors)
- npm run security:agents
- Browser smoke test on preview URL.
