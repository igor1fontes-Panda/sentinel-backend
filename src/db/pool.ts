import { Pool } from "pg";
import { config } from "../config.js";
import { logger } from "../logger.js";

export const pool = new Pool({
  connectionString: config.databaseUrl || undefined,
  max: 10,
  idleTimeoutMillis: 30000,
  connectionTimeoutMillis: 5000,
});

pool.on("error", (err) => {
  logger.error({ err }, "Unexpected PostgreSQL pool error");
});

export async function dbHealth(): Promise<boolean> {
  if (!config.databaseUrl) return false;
  try {
    const r = await pool.query("SELECT 1");
    return r.rowCount === 1;
  } catch {
    return false;
  }
}
