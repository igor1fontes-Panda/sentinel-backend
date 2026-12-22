import { Client } from "pg";
import { config } from "../config.js";
import { describeDbError, envReport } from "../configCheck.js";

// Local check. Prints names and booleans only. Never prints a value.
async function main() {
  const report = envReport();

  console.log(`NODE_ENV=${config.nodeEnv}`);
  console.log(`DATABASE_URL set: ${report.databaseUrlConfigured}`);
  console.log(`JWT_SECRET set: ${report.jwtSecretConfigured}`);
  if (report.missing.length) console.log(`missing env: ${report.missing.join(", ")}`);
  if (report.defaults.length) console.log(`uses built-in default: ${report.defaults.join(", ")}`);

  if (!report.databaseUrlConfigured) {
    console.log("database connect: false");
    console.log("database reason: DATABASE_URL is not set.");
    process.exitCode = 1;
    return;
  }

  const client = new Client({ connectionString: config.databaseUrl, connectionTimeoutMillis: 10000 });
  try {
    await client.connect();
    const res = await client.query<{ ok: number }>("SELECT 1 AS ok");
    console.log(`database connect: ${res.rows[0]?.ok === 1}`);
  } catch (err) {
    console.log("database connect: false");
    console.log(`database reason: ${describeDbError(err)}`);
    process.exitCode = 1;
  } finally {
    await client.end().catch(() => {});
  }

  if (!report.jwtSecretConfigured) process.exitCode = 1;
}

main().catch((err) => {
  console.log("database connect: false");
  console.log(`database reason: ${describeDbError(err)}`);
  process.exitCode = 1;
});
