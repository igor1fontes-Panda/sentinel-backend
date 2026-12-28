import "dotenv/config";
import { randomBytes } from "node:crypto";

// A random secret keeps the API usable without keys, but every restart then
// invalidates the tokens. JWT_SECRET should be set in production.
const jwtSecret = (() => {
  const fromEnv = process.env.JWT_SECRET?.trim();
  if (fromEnv) return fromEnv;
  if ((process.env.NODE_ENV ?? "development") === "production") {
    console.warn("JWT_SECRET is not set: using a random secret, sessions end on restart");
    return randomBytes(32).toString("hex");
  }
  return "dev-only-insecure-secret";
})();

export const config = {
  nodeEnv: process.env.NODE_ENV ?? "development",
  port: Number(process.env.PORT ?? 3000),
  logLevel: process.env.LOG_LEVEL ?? "info",
  databaseUrl: process.env.DATABASE_URL ?? "",
  corsOrigins: (process.env.CORS_ORIGINS ?? "http://localhost:3000")
    .split(",")
    .map((s) => s.trim())
    .filter(Boolean),
  rateLimitWindowMs: Number(process.env.RATE_LIMIT_WINDOW_MS ?? 60000),
  rateLimitMax: Number(process.env.RATE_LIMIT_MAX ?? 120),
  jwtSecret,
  appOrigin: process.env.APP_ORIGIN ?? "http://localhost:3000",
  googleClientId: process.env.GOOGLE_CLIENT_ID ?? "",
  googleClientSecret: process.env.GOOGLE_CLIENT_SECRET ?? "",
  googleRedirectUri: process.env.GOOGLE_REDIRECT_URI ?? "",
  securityTools: {
    allowedTargets: (process.env.SECURITY_TOOLS_ALLOWED_TARGETS ?? "127.0.0.1,::1")
      .split(",")
      .map((s) => s.trim())
      .filter(Boolean),
    maxUploadBytes: Number(process.env.SECURITY_TOOLS_MAX_UPLOAD_BYTES ?? 4 * 1024 * 1024),
    nucleiBin: process.env.NUCLEI_BIN ?? "",
    subfinderBin: process.env.SUBFINDER_BIN ?? "",
    httpxBin: process.env.HTTPX_BIN ?? "",
    trivyBin: process.env.TRIVY_BIN ?? "",
  },
  cyberchef: {
    maxInputBytes: Number(process.env.CYBERCHEF_MAX_INPUT_BYTES ?? 64 * 1024) || 64 * 1024,
    maxOutputBytes: Number(process.env.CYBERCHEF_MAX_OUTPUT_BYTES ?? 64 * 1024) || 64 * 1024,
    maxRecipeSteps: 8,
  },
  backdoorGuardian: {
    enabled: (process.env.BACKDOOR_GUARDIAN_ENABLED ?? "true").trim().toLowerCase() !== "false",
    intervalMin: Math.max(5, Number(process.env.BACKDOOR_GUARDIAN_INTERVAL_MIN ?? 30) || 30),
  },
  trustProxy: process.env.TRUST_PROXY === "true" || Number(process.env.TRUST_PROXY || 0) || false,
  requestTimeoutMs: Math.max(0, Number(process.env.REQUEST_TIMEOUT_MS ?? 240000) || 240000),
  deerFlow: {
    url: process.env.DEER_FLOW_URL ?? "",
    token: process.env.DEER_FLOW_TOKEN ?? "",
  },
  ingestion: {
    intervalMin: Math.max(5, Number(process.env.INGEST_INTERVAL_MIN ?? 30) || 30),
    onStart: (process.env.INGEST_ON_START ?? "true").trim().toLowerCase() !== "false",
  },
};
