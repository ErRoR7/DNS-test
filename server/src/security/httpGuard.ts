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
  "runTest",
  "baselineAll",
  "enqueueTests",
  "processQueue",
  "cancelJob",
  "deleteRun",
  "saveCustomProvider",
  "deleteCustomProvider",
  "importBaseline",
  "lookupDomain",
  "probeProtocols",
  "checkPrivacyProtocols",
  "testCustomDns",
]);

export const MAX_BODY_BYTES = 64 * 1024;

export const SECURITY_HEADERS: Record<string, string> = {
  "x-content-type-options": "nosniff",
  "x-frame-options": "DENY",
  "referrer-policy": "no-referrer",
  "cross-origin-opener-policy": "same-origin",
  "permissions-policy": "camera=(), microphone=(), geolocation=(), payment=()",
  // connect-src https: is required for in-browser DoH lookups to arbitrary
  // public resolvers / the optional CORS proxy. Fonts allowances cover the
  // current Google Fonts @import; drop them if fonts become self-hosted.
  "content-security-policy": [
    "default-src 'self'",
    "script-src 'self'",
    "style-src 'self' 'unsafe-inline' https://fonts.googleapis.com",
    "font-src 'self' data: https://fonts.gstatic.com",
    "img-src 'self' data:",
    "connect-src 'self' https:",
    "worker-src 'self' blob:",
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

export interface RateLimitDecision {
  allowed: boolean;
  retryAfterMs: number;
}

/** Fixed-window per-key rate limiter with bounded memory (stale keys pruned). */
export class RateLimiter {
  private buckets = new Map<string, { windowStart: number; count: number }>();

  constructor(
    private limit: number,
    private windowMs: number,
  ) {}

  check(key: string, now = Date.now()): RateLimitDecision {
    if (this.buckets.size > 10_000) {
      for (const [k, v] of this.buckets) {
        if (now - v.windowStart >= this.windowMs) this.buckets.delete(k);
      }
    }
    const bucket = this.buckets.get(key);
    if (!bucket || now - bucket.windowStart >= this.windowMs) {
      this.buckets.set(key, { windowStart: now, count: 1 });
      return { allowed: true, retryAfterMs: 0 };
    }
    if (bucket.count >= this.limit) {
      return { allowed: false, retryAfterMs: Math.max(0, bucket.windowStart + this.windowMs - now) };
    }
    bucket.count++;
    return { allowed: true, retryAfterMs: 0 };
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
