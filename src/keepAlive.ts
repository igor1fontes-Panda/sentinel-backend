import { logger } from "./logger.js";

// Render's free plan spins a web service down after 15 quiet minutes, and a
// sleeping instance often answers instant 502s to requests from outside Render
// without starting. Render provides RENDER_EXTERNAL_URL for the public URL.
// Ping our own /api/health every 10 minutes from inside the service so the
// instance stays awake once it is running. No-op when RENDER_EXTERNAL_URL is
// unset (local runs) or when KEEPALIVE_DISABLED=true.

const KEEPALIVE_INTERVAL_MS = 10 * 60 * 1000;
const KEEPALIVE_TIMEOUT_MS = 20 * 1000;

let timer: NodeJS.Timeout | null = null;

export function startKeepAlive(): void {
  const baseUrl = (process.env.RENDER_EXTERNAL_URL ?? "").trim().replace(/\/$/, "");
  if (!baseUrl) return;
  if ((process.env.KEEPALIVE_DISABLED ?? "").trim().toLowerCase() === "true") return;
  if (timer) return;
  const url = `${baseUrl}/api/health`;

  const ping = async (): Promise<void> => {
    try {
      const res = await fetch(url, {
        headers: { accept: "application/json" },
        signal: AbortSignal.timeout(KEEPALIVE_TIMEOUT_MS),
      });
      logger.info({ url, status: res.status }, "keep-alive ping");
    } catch (err) {
      logger.warn(
        { url, reason: err instanceof Error ? err.message : String(err) },
        "keep-alive ping failed",
      );
    }
  };

  timer = setInterval(() => {
    void ping();
  }, KEEPALIVE_INTERVAL_MS);
  timer.unref();
  logger.info(
    { url, intervalMin: KEEPALIVE_INTERVAL_MS / 60000 },
    "keep-alive started",
  );
}

export function stopKeepAlive(): void {
  if (timer) {
    clearInterval(timer);
    timer = null;
  }
}
