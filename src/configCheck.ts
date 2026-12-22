import { config } from "./config.js";
import { logger } from "./logger.js";

// Names only. Never log values.
export const REQUIRED_ENV = ["DATABASE_URL", "JWT_SECRET"] as const;
export const RECOMMENDED_ENV = ["CORS_ORIGINS", "APP_ORIGIN"] as const;

const DEFAULT_JWT = "change-me-in-production";

export type EnvReport = {
  missing: string[];
  defaults: string[];
  databaseUrlConfigured: boolean;
  jwtSecretConfigured: boolean;
};

export function envReport(): EnvReport {
  const missing: string[] = [];
  const defaults: string[] = [];
  if (!config.databaseUrl) missing.push("DATABASE_URL");
  if (!process.env.JWT_SECRET) missing.push("JWT_SECRET");
  else if (config.jwtSecret === DEFAULT_JWT) defaults.push("JWT_SECRET");
  if (!process.env.CORS_ORIGINS) defaults.push("CORS_ORIGINS");
  return {
    missing,
    defaults,
    databaseUrlConfigured: Boolean(config.databaseUrl),
    jwtSecretConfigured: Boolean(process.env.JWT_SECRET) && config.jwtSecret !== DEFAULT_JWT,
  };
}

export function logEnvReport(): EnvReport {
  const report = envReport();
  if (report.missing.length) {
    logger.error({ missing: report.missing }, "Missing required env vars");
  }
  if (report.defaults.length) {
    logger.warn({ usingDefault: report.defaults }, "Env vars use built-in defaults");
  }
  if (!report.missing.length && !report.defaults.length) {
    logger.info("Required env vars are set");
  }
  return report;
}

// A stale or wrong DATABASE_URL shows up as an auth or DNS error. Say which one.
export function describeDbError(err: unknown): string {
  const code = (err as { code?: string })?.code;
  switch (code) {
    case "28P01":
      return "Wrong password in DATABASE_URL (Neon role password does not match).";
    case "28000":
      return "Role in DATABASE_URL is not allowed to sign in.";
    case "3D000":
      return "Database in DATABASE_URL does not exist.";
    case "ECONNREFUSED":
      return "DATABASE_URL is empty or points at this host (connect refused).";
    case "ENOTFOUND":
      return "Host in DATABASE_URL does not resolve.";
    case "ETIMEDOUT":
      return "Database host did not answer. Check the host name and the network.";
    default:
      return code ? `Database error ${code}.` : "Database error.";
  }
}
