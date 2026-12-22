# Render backend — step-by-step fix (checked 2026-12-22)

## What the logs say now

From the Render API (`GET /v1/logs`, service `srv-dciru22vcj2c73a1ram0`):

- The live deploy is `dep-dcj5o20n74is73ao9ttg`, commit `5e8469c1` from
  2026-12-19 10:27. That is the commit that put secrets in the `Dockerfile`.
- Every later deploy (`7da9ffa1`, the clean `Dockerfile`) ended as
  `update_failed`. Render keeps the old image live after a failed update.
- On 2026-12-22 09:00 the old image restarted again and the log shows:
  `error: password authentication failed for user 'neondb_owner'` (code `28P01`)
  at `dist/db/migrate.js`.
- On 2026-12-20 19:12 the clean image started with `ECONNREFUSED ::1:5432`.
  That means `DATABASE_URL` was empty in the Render env, so `pg` used
  `localhost`.
- The container command is `node dist/db/migrate.js && node dist/index.js`.
  When the migration fails, the container exits and restarts. The API never
  listens. The public URL then answers 502.

Result: the crash is a loop. `DATABASE_URL` is not set on the service, and the
old image still uses the old Neon password that was rotated away.

## What is missing or wrong

| Key | State in Render | Why |
|---|---|---|
| `DATABASE_URL` | missing | New image logs `ECONNREFUSED ::1:5432`. Old image logs `28P01`. |
| `JWT_SECRET` | missing | `src/config.ts` falls back to `change-me-in-production`, which is not set anywhere in the service. |
| `CORS_ORIGINS` | default `http://localhost:3000` | The PWA origin will be blocked. |
| `APP_ORIGIN` | default `http://localhost:3000` | OAuth redirects would be wrong. |

The Render API key answers `403 forbidden` on `/services/{id}/env-vars`. Use the
dashboard to read and set the values.

The Neon password in the local `.env` was tested from this VM: it connects to
`neondb` as `neondb_owner`. The database is fine. Only Render is stale.

## Step 1 — Copy the working values

Use the current Neon password (role `neondb_owner`, project
`ep-spring-mouse-bek0u4md`). Do not reset it again.

- Pooled (app):
  `postgresql://neondb_owner:PASSWORD@ep-spring-mouse-bek0u4md-pooler.c-9.us-east-2.aws.neon.tech/neondb?sslmode=verify-full`
- Direct (migration):
  `postgresql://neondb_owner:PASSWORD@ep-spring-mouse-bek0u4md.c-9.us-east-2.aws.neon.tech/neondb?sslmode=verify-full`

## Step 2 — Make a new JWT secret

```bash
openssl rand -hex 32
```

## Step 3 — Set the env vars in the dashboard

https://dashboard.render.com → service `sentinel-atlas` → **Environment** →
**Add Environment Variable**. Mark each value as **Secret**.

| Key | Value |
|---|---|
| `DATABASE_URL` | pooled string from Step 1 |
| `DATABASE_URL_UNPOOLED` | direct string from Step 1 |
| `JWT_SECRET` | output from Step 2 |
| `CORS_ORIGINS` | `https://sentinel-atlas-if.freebuff.site,https://sentinel-atlas-v2-nszzj3-preview.freebuff.site` |
| `APP_ORIGIN` | `https://sentinel-atlas-if.freebuff.site` |

Save. Render starts a new deploy with commit `7da9ffa1` or later.

## Step 4 — Read the new log lines

The backend now starts even when the database is not ready.

- `Missing required env vars` lists the key names that are not set.
- `Wrong password in DATABASE_URL` means the password does not match the Neon role.
- `Starting the API without a migration` means the API is up and the database is
  not. Fix `DATABASE_URL` and deploy again.

The migration stops the container in production by default. Set
`MIGRATE_STRICT=false` to keep a production container up while you fix the
  database. Local runs are non-fatal by default; set `MIGRATE_STRICT=true` to
  make them fail like production.

## Step 5 — Verify

```bash
curl -s https://sentinel-atlas-nedn.onrender.com/api/health
```

Good answer:

```json
{"status":"ok","missingEnv":[],"db":true,"dbConfigured":true,"jwtConfigured":true}
```

`db:false` with `dbConfigured:true` means the host or the password is wrong.
`missingEnv:["DATABASE_URL"]` means the value did not reach the service.

## Local check — `npm run doctor`

Run this before you push or deploy. Run it again after you change the local
`.env` file. It checks the same things the Render service checks, but on your
machine.

```bash
npm run doctor
```

What each line means:

- `NODE_ENV=...` — the environment name. No effect on the database check.
- `DATABASE_URL set: true` — the value is present. `false` means it is missing.
- `JWT_SECRET set: true` — the value is present and is not the default.
- `missing env: ...` — the names of required vars that are not set.
- `uses built-in default: ...` — a var uses the built-in default value.
- `database connect: true` — the database answered `SELECT 1`.
- `database connect: false` — the database did not answer. The next line says
  why. The reasons are plain text, for example:
  `Wrong password in DATABASE_URL (Neon role password does not match).`
- `database: not checked (DATABASE_URL is not set)` — the var is missing, so no
  connection was tried.

The command never prints a value. It prints names and booleans only. It exits 0
when `DATABASE_URL` and `JWT_SECRET` are set and the database answers. It exits 1
when a check fails.

What to do when it exits 1:

1. Read the last line. It names the missing var or the database reason.
2. If `DATABASE_URL set: false`, set the value in the local `.env` file. Do not
   put it in a repo file.
3. If the reason is `Wrong password in DATABASE_URL`, use the current Neon
   password for role `neondb_owner` (Step 1).
4. If the reason is `DATABASE_URL is empty or points at this host`, the value
   is empty or points at `localhost`.
5. If the reason is `Database host did not answer`, check the host name and the
   network.
6. If `JWT_SECRET set: false`, make a new secret with `openssl rand -hex 32`
   and set it in `.env`.
7. Run `npm run doctor` again. Repeat until it exits 0.

## Step 6 — Purge the leaked commit (GitHub Support)

1. Open https://support.github.com/contact → **Repository** → **Remove sensitive data**.
2. Repo: `igor1fontes-Panda/sentinel-backend`.
3. Commit: `5e8469c1f66ce11e1594c5394448f55c4dcda193`.

The commit is already off all branches. Support clears the cached copy.

## Step 7 — Sign-in after rotation

A new `JWT_SECRET` makes old tokens invalid. Users sign in again. That is expected.
