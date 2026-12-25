import fs from "node:fs";
import path from "node:path";
import { createRequire } from "node:module";
import { Pool } from "pg";
import { config } from "../config.js";
import { logger } from "../logger.js";

const require = createRequire(import.meta.url);

export type QueryResult = { rowCount: number | null; rows: any[] };

export interface Queryable {
  query(sql: string, params?: readonly unknown[]): Promise<QueryResult>;
}

interface PoolLike extends Queryable {
  connect(): Promise<Queryable & { release(): void }>;
  on(event: string, handler: (err: unknown) => void): void;
  end(): Promise<void>;
}

const UUID_DEFAULT =
  "(lower(hex(randomblob(4))) || '-' || lower(hex(randomblob(2))) || '-4' || " +
  "substr(lower(hex(randomblob(2))), 2) || '-' || " +
  "substr('89ab', abs(random()) % 4 + 1, 1) || substr(lower(hex(randomblob(2))), 2) || '-' || " +
  "lower(hex(randomblob(6))))";

export const uuidDefaultExpression = UUID_DEFAULT;

// ---------------------------------------------------------------------------
// Keyless mode: SQLite
// ---------------------------------------------------------------------------

let sqliteDb: any = null;

function openSqlite(): any | null {
  if (sqliteDb) return sqliteDb;
  try {
    const Database = require("better-sqlite3");
    const file = process.env.SQLITE_PATH ?? "./data/sentinel.db";
    const resolved = path.resolve(file);
    fs.mkdirSync(path.dirname(resolved), { recursive: true });
    const db = new Database(resolved);
    db.pragma("journal_mode = WAL");
    db.pragma("foreign_keys = ON");
    sqliteDb = db;
    logger.info({ file: resolved }, "No DATABASE_URL: using local SQLite database");
    return db;
  } catch (err) {
    logger.error(
      { err: err instanceof Error ? err.message : err },
      "No DATABASE_URL and better-sqlite3 is unavailable; the API has no database",
    );
    return null;
  }
}

export const isSqlite = (): boolean => !config.databaseUrl;

function adaptParam(value: unknown): unknown {
  if (value === undefined || value === null) return null;
  if (typeof value === "boolean") return value ? 1 : 0;
  if (value instanceof Date) return value.toISOString();
  if (value instanceof Buffer) return value;
  if (typeof value === "object") return JSON.stringify(value);
  return value;
}

// $1..$n become named parameters so the order in the SQL does not matter.
function translateSql(sql: string): { text: string; names: string[] } {
  const names: string[] = [];
  const text = sql
    .replace(/\$(\d+)/g, (_match, n: string) => {
      const name = `p${n}`;
      if (!names.includes(name)) names.push(name);
      return `@${name}`;
    })
    .replace(/\bnow\(\)/gi, "datetime('now')");
  return { text, names };
}

function bindParams(params: readonly unknown[] | undefined, names: string[]): Record<string, unknown> {
  const binds: Record<string, unknown> = {};
  for (const name of names) {
    const index = Number(name.slice(1)) - 1;
    binds[name] = adaptParam(params?.[index]);
  }
  return binds;
}

// SQLite has no JSON type: stored objects come back as text. Parse the ones that
// are clearly JSON so route handlers see the same shapes as with PostgreSQL.
function reviveRow(row: Record<string, unknown>): Record<string, unknown> {
  const out: Record<string, unknown> = {};
  for (const [key, value] of Object.entries(row)) {
    if (typeof value === "string" && (value.startsWith("{") || value.startsWith("["))) {
      try {
        out[key] = JSON.parse(value);
        continue;
      } catch {
        // not JSON, keep the text
      }
    }
    out[key] = value;
  }
  return out;
}

function runSqlite(db: any, sql: string, params?: readonly unknown[]): QueryResult {
  const { text, names } = translateSql(sql);
  const stmt = db.prepare(text);
  const binds = bindParams(params, names);
  if (stmt.reader) {
    const rows = stmt.all(binds) as Record<string, unknown>[];
    return { rowCount: rows.length, rows: rows.map(reviveRow) };
  }
  const info = stmt.run(binds);
  return { rowCount: typeof info.changes === "number" ? info.changes : 0, rows: [] };
}

// ---------------------------------------------------------------------------
// Pool
// ---------------------------------------------------------------------------

function createPool(): PoolLike {
  if (isSqlite()) {
    const db = openSqlite();
    if (db) {
      const client: Queryable & { release(): void } = {
        query: async (sql, params) => runSqlite(db, sql, params),
        release: () => {},
      };
      return {
        query: async (sql, params) => runSqlite(db, sql, params),
        connect: async () => client,
        on: () => {},
        end: async () => {
          try {
            db.close();
          } catch {
            // already closed
          }
          sqliteDb = null;
        },
      };
    }
  }

  const pgPool = new Pool({
    connectionString: config.databaseUrl || undefined,
    max: 10,
    idleTimeoutMillis: 30000,
    connectionTimeoutMillis: 5000,
  });
  pgPool.on("error", (err) => {
    logger.error({ err }, "Unexpected PostgreSQL pool error");
  });
  return pgPool as unknown as PoolLike;
}

export const pool: PoolLike = createPool();

// Runs a whole schema file. PostgreSQL needs a transaction, SQLite runs the
// script in one call and every statement is already repeat-safe.
export async function applySchema(sql: string): Promise<void> {
  if (isSqlite()) {
    const db = openSqlite();
    if (!db) throw new Error("SQLite is not available");
    db.exec(sql);
    return;
  }
  const client = await pool.connect();
  try {
    await client.query("BEGIN");
    await client.query(sql);
    await client.query("COMMIT");
  } catch (err) {
    await client.query("ROLLBACK");
    throw err;
  } finally {
    client.release();
  }
}

export function migrationFile(): string {
  return isSqlite() ? "schema.sqlite.sql" : "schema.sql";
}

export async function dbHealth(): Promise<boolean> {
  try {
    const r = await pool.query("SELECT 1 AS ok");
    return r.rowCount === 1;
  } catch {
    return false;
  }
}
