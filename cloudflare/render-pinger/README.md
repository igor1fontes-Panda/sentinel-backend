# Sentinel Render pinger (Cloudflare Worker)

Keeps the free Render backend awake. It runs every 10 minutes and calls
`https://sentinel-atlas-nedn.onrender.com/api/health`.

It accepts only:

- HTTP `200`
- JSON `status: "ok"`
- JSON `db: true`

Any other answer, including HTTP `502` while Render boots, is retried up to 12
times, 10 seconds apart. The next cron run retries again 10 minutes later.

## Deploy with Wrangler (terminal)

```bash
cd cloudflare/render-pinger
npx wrangler login
npx wrangler deploy
```

`wrangler.toml` already sets the cron trigger `*/10 * * * *` and the
`TARGET_URL` variable. No secrets are needed.

## Deploy from the Cloudflare dashboard

1. Open Cloudflare dashboard -> Workers & Pages -> Create -> Worker.
2. Name it `sentinel-render-pinger` and deploy the default Worker.
3. Open Edit code, replace the code with `src/index.js` from this folder, and deploy.
4. Open Settings -> Variables and Secrets -> add plain text variable
   `TARGET_URL` = `https://sentinel-atlas-nedn.onrender.com/api/health`.
5. Open Settings -> Triggers -> Cron Triggers -> Add Cron Trigger: `*/10 * * * *`.
6. Open the Worker URL. It returns JSON with `ok: true`, `http: 200`,
   `status: "ok"`, `db: true` when the backend is healthy. Otherwise it returns
   HTTP 503 with the real values or error.

## Test locally without deploying

```bash
node --check cloudflare/render-pinger/src/index.js
```

The scheduled handler logs one line per attempt and throws an error when all
attempts fail, so the failure is visible in Workers Logs.
