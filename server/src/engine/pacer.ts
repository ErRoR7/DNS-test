import { DohError, dohJsonGet, dohPost, QUERY_TIMEOUT_MS, shouldFallbackToJsonGet } from "../dns/doh";
import { QTYPE, type DnsAnswer } from "../dns/wire";

export function sleep(ms: number): Promise<void> {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

export function shuffle<T>(items: T[]): T[] {
  const out = [...items];
  for (let i = out.length - 1; i > 0; i--) {
    const j = Math.floor(Math.random() * (i + 1));
    const tmp = out[i]!;
    out[i] = out[j]!;
    out[j] = tmp;
  }
  return out;
}

export async function pooled<T, R>(items: T[], size: number, fn: (item: T) => Promise<R>): Promise<R[]> {
  const out = new Array<R>(items.length);
  let i = 0;
  const worker = async () => {
    while (i < items.length) {
      const idx = i++;
      out[idx] = await fn(items[idx]!);
    }
  };
  await Promise.all(Array.from({ length: Math.min(size, Math.max(1, items.length)) }, worker));
  return out;
}

export type RunnerConfigVersion = "legacy" | "fast";

export interface PacerCaps {
  concurrency: number;
  qps: number;
  burst: number;
}

export interface RunnerConfig {
  version: RunnerConfigVersion;
  bulk: PacerCaps;
  precisionConcurrency: number;
  fineConcurrency: number;
  queryTimeoutMs: number;
}

export const LEGACY_RUNNER: RunnerConfig = {
  version: "legacy",
  bulk: { concurrency: 5, qps: Number.POSITIVE_INFINITY, burst: 5 },
  precisionConcurrency: 5,
  fineConcurrency: 5,
  queryTimeoutMs: QUERY_TIMEOUT_MS,
};

export function fastRunnerFor(hostGroup: string, override?: PacerCaps | null, halfCaps = false): RunnerConfig {
  let caps: PacerCaps =
    override ??
    (hostGroup === "controld"
      ? { concurrency: 20, qps: 65, burst: 20 }
      : { concurrency: 16, qps: 50, burst: 16 });
  // Only halve default caps; never double-penalize an explicit reduced-speed override
  if (halfCaps && !override) {
    caps = {
      concurrency: Math.max(2, Math.floor(caps.concurrency / 2)),
      qps: Math.max(5, Math.floor(caps.qps / 2)),
      burst: Math.max(2, Math.floor(caps.burst / 2)),
    };
  }
  return { version: "fast", bulk: caps, precisionConcurrency: 12, fineConcurrency: 8, queryTimeoutMs: 4000 };
}

/* Latency quiet lock: while one run is in its dedicated latency phase,
 * every other run's pacer pauses new dispatches. */
let latencyLockOwner: symbol | null = null;

export async function acquireLatencyLock(owner: symbol, timeoutMs: number): Promise<boolean> {
  const deadline = Date.now() + timeoutMs;
  while (latencyLockOwner !== null && latencyLockOwner !== owner) {
    if (Date.now() >= deadline) return false;
    await sleep(50);
  }
  latencyLockOwner = owner;
  return true;
}

export function releaseLatencyLock(owner: symbol): void {
  if (latencyLockOwner === owner) latencyLockOwner = null;
}

export async function waitForLatencyQuiet(owner: symbol): Promise<void> {
  while (latencyLockOwner !== null && latencyLockOwner !== owner) await sleep(40);
}

export interface RunThrottleStats {
  throttleRetries: number;
  throttleEvents: number;
  unrecovered429: number;
  finalQueries: number;
  trippedBreaker: boolean;
  endedAtFloor: boolean;
}

export class ThrottledAbortError extends Error {
  stats: RunThrottleStats;
  constructor(message: string, stats: RunThrottleStats) {
    super(message);
    this.name = "ThrottledAbortError";
    this.stats = stats;
  }
}

export class RunPacer {
  readonly owner = Symbol("run");
  effConcurrency: number;
  effQps: number;
  throttleRetries = 0;
  throttleEvents = 0;
  unrecovered429 = 0;
  finalQueries = 0;
  trippedBreaker = false;
  private tokens: number;
  private lastRefill = Date.now();
  private pauseUntil = 0;
  private cleanStreak = 0;
  private cleanResponses = 0;
  private throttleAt: number[] = [];
  private ambiguousAt: number[] = [];

  constructor(private caps: PacerCaps) {
    this.effConcurrency = caps.concurrency;
    this.effQps = caps.qps;
    this.tokens = caps.burst;
  }

  stats(): RunThrottleStats {
    return {
      throttleRetries: this.throttleRetries,
      throttleEvents: this.throttleEvents,
      unrecovered429: this.unrecovered429,
      finalQueries: this.finalQueries,
      trippedBreaker: this.trippedBreaker,
      endedAtFloor: this.effConcurrency <= 2 && this.caps.concurrency > 2,
    };
  }

  maxInFlight(tierCap: number): number {
    return Math.max(1, Math.min(tierCap, this.effConcurrency));
  }

  async acquire(): Promise<void> {
    for (;;) {
      await waitForLatencyQuiet(this.owner);
      const now = Date.now();
      const elapsed = (now - this.lastRefill) / 1000;
      if (elapsed > 0) {
        this.tokens = Math.min(this.caps.burst, this.tokens + elapsed * this.effQps);
        this.lastRefill = now;
      }
      const pauseWait = this.pauseUntil - now;
      if (pauseWait <= 0 && this.tokens >= 1) {
        this.tokens -= 1;
        return;
      }
      const tokenWait = this.tokens >= 1 ? 0 : ((1 - this.tokens) / this.effQps) * 1000;
      await sleep(Math.min(Math.max(pauseWait, tokenWait, 5), 100));
    }
  }

  private applyAimdBackoff(pauseMs: number): void {
    this.cleanStreak = 0;
    this.effConcurrency = Math.max(2, Math.floor(this.effConcurrency / 2));
    this.effQps = Math.max(5, this.effQps / 2);
    this.pauseUntil = Math.max(this.pauseUntil, Date.now() + pauseMs);
  }

  onThrottle(retryAfterMs?: number): void {
    this.throttleEvents++;
    const now = Date.now();
    this.throttleAt.push(now);
    this.throttleAt = this.throttleAt.filter((t) => now - t < 15000);
    if (this.throttleAt.length >= 10) this.trippedBreaker = true;
    const pause = retryAfterMs !== undefined && retryAfterMs > 0 ? Math.min(retryAfterMs, 15000) : 2000;
    this.applyAimdBackoff(pause);
  }

  /**
   * Tracks ambiguous failures (503 without rate-limit headers or connection resets).
   * Returns true when ≥3 occur within 2s on a previously healthy run; does NOT
   * apply AIMD backoff itself so caller's `onThrottle()` only halves once.
   */
  onAmbiguousFailure(): boolean {
    const now = Date.now();
    this.ambiguousAt.push(now);
    this.ambiguousAt = this.ambiguousAt.filter((t) => now - t < 2000);
    return this.ambiguousAt.length >= 3 && this.cleanResponses >= 10;
  }

  onCleanResponse(): void {
    this.cleanResponses++;
    this.cleanStreak++;
    if (this.cleanStreak >= 40) {
      this.cleanStreak = 0;
      if (this.effConcurrency < this.caps.concurrency) this.effConcurrency += 1;
      if (this.effQps < this.caps.qps) this.effQps = Math.min(this.caps.qps, this.effQps * 1.2);
    }
  }
}

function isRateLimitSignal(e: DohError): boolean {
  return e.kind === "http" && (e.status === 429 || (e.status === 503 && e.rateLimitHeader));
}

function isAmbiguousFailure(e: DohError): boolean {
  return e.kind === "network" || (e.kind === "http" && e.status === 503 && !e.rateLimitHeader);
}

const THROTTLE_BACKOFF_MS = [1000, 2500, 6000];

function jittered(ms: number, pct: number): number {
  return Math.round(ms * (1 + (Math.random() * 2 - 1) * pct));
}

/**
 * Fast-engine query: acquires a pacer token before every attempt (including
 * retries and fallbacks) so retries never bypass the token bucket or latency lock.
 */
export class FastEngine {
  readonly pacer: RunPacer;
  constructor(
    private dohUrl: string,
    caps: PacerCaps,
    private timeoutMs: number,
    /** Validated IPs for custom endpoints (SSRF pinning); see dns/doh.ts. */
    private pinnedIps?: string[],
  ) {
    this.pacer = new RunPacer(caps);
  }

  async query(name: string, qtypeName: "A" | "AAAA" | "CNAME" = "A", skipInitialAcquire = false): Promise<DnsAnswer> {
    const qtype = QTYPE[qtypeName] ?? 1;
    let throttleAttempts = 0;
    let serverRetried = false;
    let rescued = false;
    let firstAttempt = true;

    for (;;) {
      if (!(firstAttempt && skipInitialAcquire)) {
        await this.pacer.acquire();
      }
      firstAttempt = false;

      try {
        const ans = await dohPost(this.dohUrl, name, qtype, this.timeoutMs, { pinnedIps: this.pinnedIps });
        this.pacer.onCleanResponse();
        this.pacer.finalQueries++;
        return ans;
      } catch (raw) {
        const e =
          raw instanceof DohError
            ? raw
            : new DohError(raw instanceof Error ? raw.message : String(raw), { kind: "network" });

        const realRateLimit = isRateLimitSignal(e);
        if (realRateLimit || (isAmbiguousFailure(e) && this.pacer.onAmbiguousFailure())) {
          if (throttleAttempts < 3) {
            throttleAttempts++;
            this.pacer.throttleRetries++;
            this.pacer.onThrottle(e.retryAfterMs);
            const delay =
              e.retryAfterMs !== undefined && e.retryAfterMs > 0
                ? Math.min(e.retryAfterMs, 15000)
                : jittered(THROTTLE_BACKOFF_MS[throttleAttempts - 1] ?? 6000, 0.3);
            await sleep(delay);
            continue;
          }
          if (realRateLimit) {
            this.pacer.throttleEvents++;
            this.pacer.unrecovered429++;
          }
          this.pacer.finalQueries++;
          throw e;
        }

        if (e.kind === "http" && (e.status === 500 || e.status === 502 || e.status === 504)) {
          if (!serverRetried) {
            serverRetried = true;
            await sleep(jittered(1000, 0.2));
            continue;
          }
          this.pacer.finalQueries++;
          throw e;
        }

        if (e.kind === "timeout") {
          this.pacer.finalQueries++;
          throw e;
        }

        // JSON-GET rescue only when POST itself is unsupported (400/404/405/
        // 415/501/parse). 429/5xx/timeout/network already had their retry
        // path above; a second transport would double load on a sick host.
        if (!rescued && shouldFallbackToJsonGet(e)) {
          rescued = true;
          try {
            await this.pacer.acquire();
            const ans = await dohJsonGet(this.dohUrl, name, qtype, this.timeoutMs, {
              pinnedIps: this.pinnedIps,
            });
            this.pacer.onCleanResponse();
            this.pacer.finalQueries++;
            return ans;
          } catch {
            this.pacer.finalQueries++;
            throw e;
          }
        }

        this.pacer.finalQueries++;
        throw e;
      }
    }
  }
}

/**
 * Dynamic-concurrency pool with clean error propagation and deadlock-free pumping.
 */
export async function pooledDynamic<T, R>(
  items: T[],
  control: { maxInFlight: () => number; beforeDispatch: () => Promise<void> },
  fn: (item: T) => Promise<R>,
): Promise<R[]> {
  const out = new Array<R>(items.length);
  const total = items.length;
  if (total === 0) return out;

  let next = 0;
  let inFlight = 0;
  let settled = 0;
  let aborted = false;

  await new Promise<void>((resolve, reject) => {
    let pumping = false;
    let pumpAgain = false;

    const fail = (err: unknown) => {
      if (aborted) return;
      aborted = true;
      reject(err);
    };

    const pump = async (): Promise<void> => {
      if (aborted) return;
      if (pumping) {
        pumpAgain = true;
        return;
      }
      pumping = true;
      try {
        do {
          pumpAgain = false;
          while (!aborted && next < total && inFlight < control.maxInFlight()) {
            await control.beforeDispatch();
            // Token is already acquired; only abort if the pool stopped or drained.
            if (aborted || next >= total) break;
            const i = next++;
            inFlight++;
            fn(items[i]!)
              .then((r) => {
                out[i] = r;
              })
              .catch(fail)
              .finally(() => {
                inFlight--;
                settled++;
                if (aborted) return;
                if (settled >= total) resolve();
                else void pump();
              });
          }
        } while (!aborted && pumpAgain && next < total && inFlight < control.maxInFlight());
      } catch (err) {
        fail(err);
      } finally {
        pumping = false;
      }
    };

    void pump();
  });

  return out;
}
