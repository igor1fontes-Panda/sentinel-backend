// Circuit breaker for runtime self-protection.
// It watches real failures in a time window. When the rate passes the limit it
// opens, and calls fail fast with no work done. After a cooldown it half-opens
// and lets one probe through. A good probe closes it again.
// No timer, no background thread: the state is computed from real events.

export type BreakerState = "closed" | "open" | "half_open";

export interface BreakerOptions {
  failureThreshold?: number;
  windowMs?: number;
  cooldownMs?: number;
}

export interface BreakerSnapshot {
  name: string;
  state: BreakerState;
  failuresInWindow: number;
  successes: number;
  consecutiveFailures: number;
  cooldownLeftMs: number;
  lastReason: string | null;
}

export class CircuitBreaker {
  readonly name: string;
  private readonly failureThreshold: number;
  private readonly windowMs: number;
  private readonly cooldownMs: number;
  private readonly now: () => number;
  private failures: number[] = [];
  private successes = 0;
  private consecutive = 0;
  private openedAt: number | null = null;
  private lastReason: string | null = null;
  private probeInFlight = false;

  constructor(name: string, options: BreakerOptions = {}, now: () => number = () => Date.now()) {
    this.name = name;
    this.failureThreshold = Math.max(1, options.failureThreshold ?? 10);
    this.windowMs = Math.max(1000, options.windowMs ?? 60000);
    this.cooldownMs = Math.max(1000, options.cooldownMs ?? 30000);
    this.now = now;
  }

  get state(): BreakerState {
    if (this.openedAt === null) return "closed";
    return this.now() - this.openedAt < this.cooldownMs ? "open" : "half_open";
  }

  // True when a call may run. While open no call runs. In half-open one probe runs.
  allow(): boolean {
    const state = this.state;
    if (state === "closed") return true;
    if (state === "open") return false;
    if (this.probeInFlight) return false;
    this.probeInFlight = true;
    return true;
  }

  recordSuccess(): void {
    this.probeInFlight = false;
    this.successes += 1;
    this.consecutive = 0;
    this.failures = [];
    this.openedAt = null;
    this.lastReason = null;
  }

  recordFailure(reason?: string): void {
    this.probeInFlight = false;
    const at = this.now();
    this.failures.push(at);
    this.failures = this.failures.filter((t) => at - t <= this.windowMs);
    this.consecutive += 1;
    this.lastReason = reason ? reason.slice(0, 200) : this.lastReason;
    if (this.state !== "closed" || this.failures.length >= this.failureThreshold || this.consecutive >= this.failureThreshold) {
      // Open again from now, also when a half-open probe failed.
      this.openedAt = at;
    }
  }

  reset(): void {
    this.failures = [];
    this.successes = 0;
    this.consecutive = 0;
    this.openedAt = null;
    this.lastReason = null;
    this.probeInFlight = false;
  }

  snapshot(): BreakerSnapshot {
    const state = this.state;
    const cooldownLeftMs = this.openedAt === null ? 0 : Math.max(0, this.cooldownMs - (this.now() - this.openedAt));
    return {
      name: this.name,
      state,
      failuresInWindow: this.failures.length,
      successes: this.successes,
      consecutiveFailures: this.consecutive,
      cooldownLeftMs,
      lastReason: this.lastReason,
    };
  }
}

const registry = new Map<string, CircuitBreaker>();

export function getBreaker(name: string, options?: BreakerOptions): CircuitBreaker {
  const found = registry.get(name);
  if (found) return found;
  const created = new CircuitBreaker(name, options);
  registry.set(name, created);
  return created;
}

export function breakerSnapshots(): BreakerSnapshot[] {
  return [...registry.values()].map((b) => b.snapshot());
}

export function resetBreakers(): void {
  for (const b of registry.values()) b.reset();
}

// Run a protected call. A failed call is counted and rethrown, or replaced by
// the fallback when one is given. An open breaker never runs the call.
export async function withBreaker<T>(name: string, fn: () => Promise<T>, fallback?: () => T | Promise<T>, options?: BreakerOptions): Promise<T> {
  const breaker = getBreaker(name, options);
  if (!breaker.allow()) {
    if (fallback) return fallback();
    throw new Error(`breaker ${name} is ${breaker.state}`);
  }
  try {
    const value = await fn();
    breaker.recordSuccess();
    return value;
  } catch (err) {
    breaker.recordFailure(err instanceof Error ? err.message : String(err));
    if (fallback) return fallback();
    throw err;
  }
}
