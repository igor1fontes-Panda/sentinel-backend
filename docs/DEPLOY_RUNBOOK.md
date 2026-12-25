# Deploy runbook — sentinel-atlas backend (Render)

Owner of this runbook: the backend owner. Goal: a deploy that goes live, with
`db:true` on `/api/health` and real search results. No invented data.

Facts for this service:

| Item | Value |
|---|---|
| Render service | `sentinel-atlas` |
| Service ID | `srv-dciru22vcj2c73a1ram0` |
| Repo / branch | `igor1fontes-Panda/sentinel-backend` / `main` |
| Live URL | `https://sentinel-atlas-nedn.onrender.com` |
| Health path | `/api/health` |
| Dockerfile | `deploy/backend/Dockerfile` |
| Start command | `node dist/db/migrate.js && node dist/index.js` |
| Plan | free (the service sleeps when idle; the first answer can take ~60 s) |

## 1. Before you deploy

1. `npm install && npm run build && npm test` — all must exit 0.
2. Run the life check on the local build: start `npm start`, then
   `npm run life-check -- http://127.0.0.1:3000`. It must print
   `LIFE CHECK PASSED`.
3. Check the database you are about to use:

   ```bash
   npm run life-check -- "<DATABASE_URL>"
   ```

   A database URL makes the tool run the database check (not the server check).
   It prints `DB CHECK PASSED` and the table count only when the URL connects.
   A URL with a rotated password answers `28P01` and must not be deployed.

   The tool picks the mode from the argument: a `postgres://` or
   `postgresql://` URL means the database check; any other URL means the
   server check (`/api/health` plus search).

## 2. Set the env vars (Render dashboard)

Dashboard → `sentinel-atlas` → Environment. Values come from your Neon project.

| Key | Required | Value |
|---|---|---|
| `DATABASE_URL` | yes | pooled Neon URL, `sslmode=verify-full` |
| `JWT_SECRET` | yes | 32+ random chars (`openssl rand -hex 32`) |
| `CORS_ORIGINS` | yes | `https://sentinel-atlas-if.freebuff.site,https://sentinel-atlas-v2-nszzj3-preview.freebuff.site` |
| `APP_ORIGIN` | yes | `https://sentinel-atlas-if.freebuff.site` |
| `MIGRATE_STRICT` | no | `false` keeps the API up when the database is down |
| `ABUSECH_AUTH_KEY` | no | free abuse.ch key for the URLhaus check in the WhatsApp analyzer; without it the report says `not_checked` |
| `OPENPHISH_FEED_URL` | no | override the keyless OpenPhish feed URL (default `https://openphish.com/feed.txt`) |

Never put these in the Dockerfile, a commit or a chat message. The Render API key
needs the `env_vars` scope to change them from a script; a deploy-only key gets
`403 forbidden` on that endpoint.

## 3. Deploy

One command (needs the project secret `RENDER_API_KEY`):

```bash
npm run deploy
```

The script does the whole runbook. First it reads `DATABASE_URL` from the local
`.env` and runs `npm run life-check` in database mode. When that check fails, the
script stops with exit code 1 and no deploy starts, so no build minutes are
spent. Then it starts the deploy, prints the status, prints the app log lines
when the deploy fails, and runs the life check on the live URL.

Set `DEPLOY_SKIP_DB_CHECK=1` to skip the database check. Use `ENV_FILE` to read
another env file. If the file has no `DATABASE_URL`, the script says so and
goes on.

If the new deploy goes live but the life check fails, the script rolls back to
the last live deploy and checks it again. Exit code 3 means the rollback is
healthy. Set `DEPLOY_AUTO_ROLLBACK=0` to turn this off. A failed build does not
replace the last live version.

Manual way: Render dashboard → **Manual Deploy** → **Deploy latest commit**.
API way:

```bash
curl -s -X POST -H "Authorization: Bearer $RENDER_API_KEY" \
  -H "Content-Type: application/json" -d '{"clearCache":"do_not_clear"}' \
  https://api.render.com/v1/services/srv-dciru22vcj2c73a1ram0/deploys
```

## 4. Verify

```bash
npm run life-check -- https://sentinel-atlas-nedn.onrender.com
```

It must print:

- `health status=ok version=... db=true dbConfigured=true jwtConfigured=true`
- `search ok=true results=...` with real titles and URLs
- `LIFE CHECK PASSED`

If `db=false`: the database is not reachable. If `jwtConfigured=false`: set
`JWT_SECRET`. If search shows `results=0`: read the provider lines — a blocked
source prints its own note.

## 5. Startup errors and their fix

The container stops when the migration fails and `MIGRATE_STRICT` is not
`false`. The startup block now prints the reason and the next step. Common cases:

| Log line | Cause | Fix |
|---|---|---|
| `Wrong password in DATABASE_URL (Neon role password does not match).` | `DATABASE_URL` holds an old Neon password | Copy the current pooled URL from the Neon dashboard into `DATABASE_URL`, then deploy |
| `Host in DATABASE_URL does not resolve.` | A deleted Neon project or a typo | Use the host of the live project |
| `DATABASE_URL is empty or points at this host (connect refused).` | The variable is missing | Add `DATABASE_URL` |
| `Not set: DATABASE_URL, JWT_SECRET` | Variables missing on the service | Add both in Environment |
| `MIGRATE_STRICT is on, so the container stops now.` | Production default | Fix the database, or set `MIGRATE_STRICT=false` to serve with `db:false` |
| `missingEnv=[...]` on `/api/health` | Names only, no values | Set the listed names |

`docker build` may succeed while the start fails. A green build is not a live
service — only the life check proves it.

## 6. Rollback

`npm run deploy` rolls back by itself when a new live deploy fails the life
check. For a manual rollback:

1. Dashboard → Deploys → pick the last `live` deploy → **Redeploy**.
2. If the database is the problem, fix `DATABASE_URL` first. A rollback does not
   fix a wrong env var.

## 7. Limits of this runbook

- A deploy-only Render key cannot read or write env vars. Steps in section 2
  need the dashboard, or a key with the `env_vars` scope.
- Free plan: the first request after a sleep can take ~60 s. The life check
  retries 3 times by default (`LIFE_CHECK_ATTEMPTS`, `LIFE_CHECK_WAIT_MS`).

## 8. Continuous security

The commit gates, the agent governance report and the self-healing controls are
described in `docs/SECURITY_ARCHITECTURE.md`. Run the local gates with
`npm run security:local`. The agent kill switch is `AGENT_KILL_SWITCH=true` in
the Render dashboard (Environment), or
`POST /api/security-tools/governance/kill-switch` with an admin JWT.

## SQLite fallback (no DATABASE_URL)

When `DATABASE_URL` is empty, the backend uses an embedded SQLite file (`./dev.db`)
with the same schema (see `src/db/schema.sqlite.sql`). No keys or paid services
are required; health returns `db:true` and auth (register/login/JWT) works.

Limits:
- Render's filesystem is ephemeral: data is lost on redeploy, restart or instance
  sleep/wake. Use this mode for demos or when no PostgreSQL is available.
- For persistent data, set `DATABASE_URL` to a free PostgreSQL (Neon or Supabase)
  and redeploy; the backend switches to PostgreSQL automatically.
