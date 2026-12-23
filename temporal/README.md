# Temporal workflow: feed ingestion

The process is the feed ingestion in `src/services/ingestion.ts` (`ingestAll`).
It fetches three public intelligence feeds and writes each one to PostgreSQL.
Each step is one activity that calls the existing exported function.

1. `ingestDShield` (`src/services/ingestion.ts`) — activity `ingestDShield`.
   Retries absorb a failed or timed-out fetch of the SANS ISC DShield source
   list, a DNS failure, and a refused or dropped database connection.
2. `ingestUsgs` (`src/services/ingestion.ts`) — activity `ingestUsgs`.
   Retries absorb a failed or timed-out fetch of the USGS earthquake feed and a
   transient database failure during the dedup lookup or the insert.
3. `ingestBreaches` (`src/services/ingestion.ts`) — activity `ingestBreaches`.
   Retries absorb a failed or timed-out fetch of the Recent Breaches feed and a
   transient database failure during the dedup lookup or the upsert.

## What Temporal does

When a step fails, Temporal retries it. When the process crashes, the workflow resumes from the last saved step instead of starting over. Temporal calls this durable execution, and it is open source (MIT).

## Files

- `temporal/workflows.mjs` — the workflow `ingestAllWorkflow`. It calls the
  three activities in order through `proxyActivities` with a retry policy. It
  does no network, file or database work itself.
- `temporal/activities.mjs` — re-exports the three existing ingestion functions
  from `src/services/ingestion.ts`. Each activity does its own fetch and SQL.
- `temporal/worker.mjs` — the worker. It connects with `NativeConnection.connect`
  and hosts the workflow and the activities on the `sentinel-ingestion` task
  queue.
- `temporal/starter.mjs` — starts one `ingestAllWorkflow` with a `Client` and
  prints its result.
- `temporal/server.mjs` — starts a local Temporal dev server on port 7233 with
  the Web UI on port 8233. It keeps workflow history in memory. Development
  only.
- `temporal/check.mjs` — the test. It runs `ingestAllWorkflow` on a local
  Temporal server with stand-in activities. `ingestDShield` throws on its first
  call, then succeeds, and the test asserts that the workflow completed and that
  the activity ran twice.

## Run it

Start the local Temporal server in one terminal:

```
npm run temporal:server
```

Start the worker in a second terminal:

```
npm run temporal:worker
```

Start one workflow in a third terminal:

```
npm run temporal:start
```

`temporal:start` runs the real steps and their API calls: it fetches the three
feeds and writes them to the database named by `DATABASE_URL` (from `.env`).
Open http://localhost:8233 to see the workflow, each step, its result and any
retries.

Run the test on its own local Temporal server:

```
npm run temporal:test
```

## Idempotency

A retry can repeat a step. None of the three ingestion functions takes an
idempotency key argument. Their SQL writes are already safe to repeat: the
DShield and breach upserts use `ON CONFLICT`, and the USGS insert checks a
dedup hash before it writes. `temporal:start` gives each run a new workflow id,
`ingest-all-<timestamp>`.

## Notes

- The workflow code is deterministic. It imports only `@temporalio/workflow`;
  all network and database work stays in the activities.
- The app does not use the workflow yet. `src/routes/ingest.ts` still calls
  `ingestAll()` directly. A workflow runs only when the starter starts it.
- Tutorials: https://learn.temporal.io/getting_started/typescript/
