import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { pool } from "./pool.js";
import { logger } from "../logger.js";
import { describeDbError, logEnvReport, startupHelp } from "../configCheck.js";

const __dirname = path.dirname(fileURLToPath(import.meta.url));

async function main() {
  const sqlPath = path.resolve(__dirname, "schema.sql");
  const sql = fs.readFileSync(sqlPath, "utf8");
  const client = await pool.connect();
  try {
    await client.query("BEGIN");
    await client.query(sql);
    await client.query("COMMIT");
    logger.info("Migration applied successfully");
  } catch (err) {
    await client.query("ROLLBACK");
    logger.error({ err }, "Migration failed");
    throw err;
  } finally {
    client.release();
    await pool.end();
  }
}

// In production a failed migration stops the container. In local and test runs
// it is non-fatal: the API starts and /api/health reports db:false. Set
// MIGRATE_STRICT=true or false to override the default for the current run.
main().catch((err) => {
  const report = logEnvReport();
  const reason = describeDbError(err);
  // Production fails the container by default so a bad deploy does not serve a
  // half-working API. Local and test runs stay non-fatal. Set MIGRATE_STRICT=false
  // to keep a production container up while you fix the database.
  const raw = (process.env.MIGRATE_STRICT ?? "").trim().toLowerCase();
  const strict =
    raw === ""
      ? process.env.NODE_ENV === "production"
      : raw === "true";
  for (const line of startupHelp(reason, report, strict)) {
    logger.error(line);
  }
  if (strict) {
    process.exit(1);
  }
  logger.warn("Starting the API without a migration. /api/health will show the database state.");
  process.exit(0);
});
