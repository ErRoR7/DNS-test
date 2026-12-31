import { timingSafeEqual } from "node:crypto";

/**
 * HTTP-layer guards for the API server: optional shared-token auth, per-IP
 * rate limiting, request body cap, and security headers. Pure helpers are
 * exported for unit tests; index.ts wires them into every request.
 */

/** Actions that mutate state or trigger outbound queries — token-gated when
 *  DNS_TEST_TOKEN is set, and held to the stricter rate limit. */
export const GUARDED_ACTIONS = new Set([
  "refreshSamples",
  "validateProvider",
  "baselineAll",
  "deleteRun",
  "saveCustomProvider",
  "deleteCustomProvider",
  "importBaseline",
  "probeProtocols",
]);

export const MAX_BODY_BYTES = 64 * 1024;

export const SECURITY_HEADERS: Record<string, string> = {
  "x-content-type-options": "nosniff",
  "x-frame-options": "DENY",
  "referrer-policy": "no-referrer",
  "cross-origin-opener-policy": "same-origin",
  "permissions-policy": "camera=(), microphone=(), geolocation=(), payment=()",
  // Matches client/index.html CSP: the UI only talks to same-origin API routes
  // or static ./data.json, and uses system font stacks only.
  "content-security-policy": [
    "default-src 'self'",
    "script-src 'self'",
    "style-src 'self' 'unsafe-inline'",
    "font-src 'self'",
    "img-src 'self' data:",
    "connect-src 'self'",
    "manifest-src 'self'",
    "object-src 'none'",
    "base-uri 'self'",
    "frame-ancestors 'none'",
    "form-action 'self'",
  ].join("; "),
};

export function withSecurityHeaders(headers: Record<string, string> = {}): Record<string, string> {
  return { ...SECURITY_HEADERS, ...headers };
}

/** Constant-time token comparison; empty expected token means auth disabled. */
export function tokenMatches(provided: string | null | undefined, expected: string | undefined): boolean {
  if (!expected) return true;
  if (!provided) return false;
  const a = Buffer.from(provided);
  const b = Buffer.from(expected);
  if (a.length !== b.length) return false;
  return timingSafeEqual(a, b);
}

/** Extracts the shared token from `x-dns-test-token` or `Authorization: Bearer`. */
export function providedToken(req: Request): string | null {
  const header = req.headers.get("x-dns-test-token");
  if (header) return header;
  const auth = req.headers.get("authorization");
  if (auth?.toLowerCase().startsWith("bearer ")) return auth.slice(7).trim();
  return null;
}

/**
 * CSRF guard for POST action endpoints (especially when DNS_TEST_TOKEN is
 * unset on loopback): rejects cross-site Sec-Fetch-Site headers, mismatched
 * Origin headers, and non-JSON Content-Type headers so browser simple-requests
 * cannot invoke mutating actions like deleteRun or baselineAll.
 */
export function checkPostCsrf(req: Request): string | null {
  const fetchSite = req.headers.get("sec-fetch-site")?.toLowerCase();
  if (fetchSite === "cross-site") return "Cross-site requests are not allowed.";
  const origin = req.headers.get("origin");
  if (origin) {
    try {
      const originUrl = new URL(origin);
      const reqUrl = new URL(req.url);
      const trustProxy =
        process.env.DNS_TEST_TRUST_PROXY === "1" || process.env.DNS_TEST_TRUST_PROXY?.toLowerCase() === "true";
      const fwdProto = trustProxy
        ? req.headers.get("x-forwarded-proto")?.split(",")[0]?.trim().toLowerCase()
        : undefined;
      const effectiveProto = fwdProto === "https" || fwdProto === "http" ? `${fwdProto}:` : reqUrl.protocol;
      const expectedOrigin = new URL(`${effectiveProto}//${reqUrl.host}`).origin;
      if (originUrl.origin !== expectedOrigin) return "Origin mismatch — cross-origin POST rejected.";
    } catch {
      return "Invalid Origin header.";
    }
  }
  const contentType = req.headers.get("content-type")?.toLowerCase() ?? "";
  if (!contentType.includes("application/json")) {
    return "Content-Type must be application/json.";
  }
  return null;
}

export interface RateLimitDecision {
  allowed: boolean;
  retryAfterMs: number;
}

/**
 * Fixed-window per-key rate limiter with a HARD memory cap: at most
 * `maxKeys` buckets are ever retained. Map insertion order doubles as LRU
 * order (every check on a live bucket re-inserts it at the tail); inserting
 * a new key at capacity first prunes expired buckets, then evicts the
 * least-recently-used keys until there is room. Eviction resets that key's
 * window — the accepted trade-off for a hard bound under key-flooding.
 */
export class RateLimiter {
  private buckets = new Map<string, { windowStart: number; count: number }>();

  constructor(
    private limit: number,
    private windowMs: number,
    private maxKeys = 10_000,
  ) {}

  /** Current number of retained buckets (never exceeds maxKeys). */
  get size(): number {
    return this.buckets.size;
  }

  check(key: string, now = Date.now()): RateLimitDecision {
    const bucket = this.buckets.get(key);
    if (bucket && now - bucket.windowStart < this.windowMs) {
      // Refresh LRU position (also on a denied check: it is still activity).
      this.buckets.delete(key);
      this.buckets.set(key, bucket);
      if (bucket.count >= this.limit) {
        return { allowed: false, retryAfterMs: Math.max(0, bucket.windowStart + this.windowMs - now) };
      }
      bucket.count++;
      return { allowed: true, retryAfterMs: 0 };
    }
    if (bucket) this.buckets.delete(key); // expired: replaced below
    if (this.buckets.size >= this.maxKeys) {
      for (const [k, v] of this.buckets) {
        if (now - v.windowStart >= this.windowMs) this.buckets.delete(k);
      }
      while (this.buckets.size >= this.maxKeys) {
        const oldest = this.buckets.keys().next().value;
        if (oldest === undefined) break;
        this.buckets.delete(oldest);
      }
    }
    this.buckets.set(key, { windowStart: now, count: 1 });
    return { allowed: true, retryAfterMs: 0 };
  }
}

export type ConnectionCapDecision =
  | { allowed: true; release: () => void }
  | { allowed: false; scope: "global" | "per-key" };

/**
 * Concurrency cap for long-lived connections (SSE): a global ceiling plus a
 * per-key (per-IP) ceiling, so one client cannot hold every stream slot and
 * total held sockets/intervals stay bounded. `release` is idempotent.
 */
export class ConnectionCap {
  private total = 0;
  private perKey = new Map<string, number>();

  constructor(
    private maxTotal: number,
    private maxPerKey: number,
  ) {}

  get size(): number {
    return this.total;
  }

  tryAcquire(key: string): ConnectionCapDecision {
    if ((this.perKey.get(key) ?? 0) >= this.maxPerKey) return { allowed: false, scope: "per-key" };
    if (this.total >= this.maxTotal) return { allowed: false, scope: "global" };
    this.total++;
    this.perKey.set(key, (this.perKey.get(key) ?? 0) + 1);
    let released = false;
    return {
      allowed: true,
      release: () => {
        if (released) return;
        released = true;
        this.total = Math.max(0, this.total - 1);
        const remaining = (this.perKey.get(key) ?? 1) - 1;
        if (remaining <= 0) this.perKey.delete(key);
        else this.perKey.set(key, remaining);
      },
    };
  }
}

export class BodyTooLargeError extends Error {
  constructor(public maxBytes: number) {
    super(`Request body exceeds ${maxBytes} bytes`);
    this.name = "BodyTooLargeError";
  }
}

/** Reads a request body with a hard byte cap (413 via BodyTooLargeError). */
export async function readBodyCapped(req: Request, maxBytes = MAX_BODY_BYTES): Promise<string> {
  const declared = Number(req.headers.get("content-length"));
  if (Number.isFinite(declared) && declared > maxBytes) throw new BodyTooLargeError(maxBytes);
  if (!req.body) return "";
  const reader = req.body.getReader();
  const chunks: Uint8Array[] = [];
  let total = 0;
  try {
    for (;;) {
      const { value, done } = await reader.read();
      if (done) break;
      if (!value) continue;
      total += value.byteLength;
      if (total > maxBytes) {
        try {
          await reader.cancel();
        } catch { /* ignore */ }
        throw new BodyTooLargeError(maxBytes);
      }
      chunks.push(value);
    }
  } finally {
    reader.releaseLock();
  }
  const out = new Uint8Array(total);
  let offset = 0;
  for (const chunk of chunks) {
    out.set(chunk, offset);
    offset += chunk.byteLength;
  }
  return new TextDecoder().decode(out);
}
