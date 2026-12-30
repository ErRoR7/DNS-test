// Optional Cloudflare Worker CORS proxy for static GitHub Pages deployments.
// Unlocks live in-browser DoH re-runs for public resolvers that do not send
// Access-Control-Allow-Origin headers (e.g. Control D, HaGeZi, OpenDNS, CleanBrowsing).
//
// Deploy with: `npx wrangler deploy workers/doh-proxy.js --name dns-test-doh-proxy`
// Note: the static GitHub Pages viewer no longer runs live browser DoH checks
// directly; this proxy is retained as an optional self-hosted DoH CORS relay.
//
// Hardening: allowlisted hosts only, https + port 443 only, GET/POST only,
// no URL credentials, upstream timeout, request/response size caps, redirects
// refused (502, Location never passed through), and a per-IP rate limit.
// NOTE: the rate limiter is in-memory per Worker isolate — it blunts bursts
// from one source but is not a global quota; use Cloudflare rate-limiting
// rules for a hard cap.

export const ALLOWED_HOSTS = new Set([
  "child.joindns4.eu",
  "cloudflare-dns.com",
  "dns.adguard-dns.com",
  "dns.ano.band",
  "dns.digitale-gesellschaft.ch",
  "dns.google",
  "dns.nextdns.io",
  "dns.quad9.net",
  "dns10.quad9.net",
  "doh.cleanbrowsing.org",
  "doh.dns.sb",
  "doh.familyshield.opendns.com",
  "doh.libredns.gr",
  "doh.opendns.com",
  "family.adguard-dns.com",
  "family.canadianshield.cira.ca",
  "family.cloudflare-dns.com",
  "freedns.controld.com",
  "max.rethinkdns.com",
  "noads.joindns4.eu",
  "private.canadianshield.cira.ca",
  "protected.canadianshield.cira.ca",
  "protective.joindns4.eu",
  "security.cloudflare-dns.com",
  "unfiltered.adguard-dns.com",
  "unfiltered.joindns4.eu",
]);

const ALLOWED_QUERY_PARAMS = new Set(["dns", "name", "type", "do", "cd", "ct"]);
const REQUEST_BODY_TIMEOUT_MS = 5000;
const NULL_BODY_STATUSES = new Set([204, 205, 304]);

export const MAX_REQUEST_BYTES = 64 * 1024;
export const MAX_RESPONSE_BYTES = 128 * 1024;
export const UPSTREAM_TIMEOUT_MS = 5000;
export const RATE_LIMIT = 120;
export const RATE_WINDOW_MS = 60_000;
export const RATE_MAX_KEYS = 10_000;

const CORS_HEADERS = {
  "access-control-allow-origin": "*",
  "access-control-allow-methods": "GET, POST, OPTIONS",
  "access-control-allow-headers": "content-type, accept",
};

/** Returns { ok: true, url } or { ok: false, status, error }. */
export function validateTarget(targetParam) {
  if (!targetParam) return { ok: false, status: 400, error: "Missing ?target= DoH URL" };
  let upstream;
  try {
    upstream = new URL(targetParam);
  } catch {
    return { ok: false, status: 400, error: "Invalid target URL" };
  }
  if (upstream.protocol !== "https:") {
    return { ok: false, status: 403, error: "Target must use https" };
  }
  if (upstream.username || upstream.password) {
    return { ok: false, status: 403, error: "Target must not embed credentials" };
  }
  if (upstream.port !== "" && upstream.port !== "443") {
    return { ok: false, status: 403, error: "Target must use port 443" };
  }
  if (!ALLOWED_HOSTS.has(upstream.hostname.toLowerCase())) {
    return { ok: false, status: 403, error: "Target host is not in the public DoH allowlist" };
  }
  return { ok: true, url: upstream };
}

export function isMethodAllowed(method) {
  return method === "GET" || method === "POST" || method === "OPTIONS";
}

/**
 * Fixed-window per-IP limiter (isolate-local; see header note) with a HARD
 * memory cap: at most `maxKeys` buckets are retained. Map insertion order
 * doubles as LRU order (every check on a live bucket re-inserts it at the
 * tail); inserting a new key at capacity first prunes expired buckets, then
 * evicts least-recently-used keys until there is room.
 */
export function createRateLimiter(limit = RATE_LIMIT, windowMs = RATE_WINDOW_MS, maxKeys = RATE_MAX_KEYS) {
  const buckets = new Map();
  return {
    size() {
      return buckets.size;
    },
    check(key, now = Date.now()) {
      const bucket = buckets.get(key);
      if (bucket && now - bucket.windowStart < windowMs) {
        buckets.delete(key);
        buckets.set(key, bucket);
        if (bucket.count >= limit) {
          return { allowed: false, retryAfterMs: Math.max(0, bucket.windowStart + windowMs - now) };
        }
        bucket.count++;
        return { allowed: true, retryAfterMs: 0 };
      }
      if (bucket) buckets.delete(key); // expired: replaced below
      if (buckets.size >= maxKeys) {
        for (const [k, v] of buckets) if (now - v.windowStart >= windowMs) buckets.delete(k);
        while (buckets.size >= maxKeys) {
          const oldest = buckets.keys().next().value;
          if (oldest === undefined) break;
          buckets.delete(oldest);
        }
      }
      buckets.set(key, { windowStart: now, count: 1 });
      return { allowed: true, retryAfterMs: 0 };
    },
  };
}

const rateLimiter = createRateLimiter();

function jsonError(status, error, extraHeaders = {}) {
  return new Response(JSON.stringify({ error }), {
    status,
    headers: { ...CORS_HEADERS, "content-type": "application/json", ...extraHeaders },
  });
}

export class BodyTimeoutError extends Error {
  constructor() {
    super("Request body read timed out");
    this.name = "BodyTimeoutError";
  }
}

/** Reads a body stream with a hard cap (and optional read timeout); returns null when the cap is exceeded. */
export async function readCapped(body, maxBytes, timeoutMs) {
  if (!body) return new Uint8Array(0);
  const reader = body.getReader();
  const chunks = [];
  let total = 0;
  let timedOut = false;
  let timer;
  if (typeof timeoutMs === "number" && timeoutMs > 0) {
    timer = setTimeout(() => {
      timedOut = true;
      reader.cancel(new BodyTimeoutError()).catch(() => {});
    }, timeoutMs);
  }
  try {
    for (;;) {
      const { value, done } = await reader.read();
      if (timedOut) throw new BodyTimeoutError();
      if (done) break;
      if (!value) continue;
      total += value.byteLength;
      if (total > maxBytes) {
        try {
          await reader.cancel();
        } catch { /* ignore */ }
        return null;
      }
      chunks.push(value);
    }
  } catch (err) {
    if (timedOut || err instanceof BodyTimeoutError) throw new BodyTimeoutError();
    throw err;
  } finally {
    clearTimeout(timer);
    reader.releaseLock();
  }
  const out = new Uint8Array(total);
  let offset = 0;
  for (const chunk of chunks) {
    out.set(chunk, offset);
    offset += chunk.byteLength;
  }
  return out;
}

/**
 * Fetches the upstream and reads its body (capped) under ONE timeout: the
 * timer is cleared only after the body read completes, so a slow-drip body
 * cannot hold the Worker past `timeoutMs`. Returns a discriminated result:
 *   { kind: "ok", status, contentType, bytes }
 *   { kind: "redirect" }   — 3xx, never followed/passed through
 *   { kind: "too-large" }  — declared or streamed body over the cap
 *   { kind: "timeout" } | { kind: "error" }
 */
export async function fetchUpstreamCapped(fetchFn, url, init, timeoutMs = UPSTREAM_TIMEOUT_MS, maxBytes = MAX_RESPONSE_BYTES) {
  const ctrl = new AbortController();
  const timer = setTimeout(() => ctrl.abort(), timeoutMs);
  try {
    const res = await fetchFn(url, { ...init, redirect: "manual", signal: ctrl.signal });
    // Never pass redirects through: a Location could point anywhere.
    if (res.status >= 300 && res.status < 400) {
      try {
        await res.body?.cancel();
      } catch { /* ignore */ }
      return { kind: "redirect" };
    }
    const declaredLen = Number(res.headers.get("content-length"));
    if (Number.isFinite(declaredLen) && declaredLen > maxBytes) {
      try {
        await res.body?.cancel();
      } catch { /* ignore */ }
      return { kind: "too-large" };
    }
    const bytes = await readCapped(res.body, maxBytes);
    if (bytes === null) return { kind: "too-large" };
    return { kind: "ok", status: res.status, contentType: res.headers.get("content-type"), bytes };
  } catch (e) {
    const timedOut = ctrl.signal.aborted || (e && (e.name === "AbortError" || e.name === "TimeoutError"));
    return { kind: timedOut ? "timeout" : "error" };
  } finally {
    clearTimeout(timer);
  }
}

export default {
  async fetch(request) {
    if (request.method === "OPTIONS") {
      return new Response(null, { status: 204, headers: CORS_HEADERS });
    }
    if (!isMethodAllowed(request.method)) {
      return jsonError(405, "Method not allowed — GET/POST only");
    }

    const clientIp = request.headers.get("cf-connecting-ip") || "unknown";
    const decision = rateLimiter.check(clientIp);
    if (!decision.allowed) {
      return jsonError(429, "Too many requests — slow down", {
        "retry-after": String(Math.max(1, Math.ceil(decision.retryAfterMs / 1000))),
      });
    }

    const reqUrl = new URL(request.url);
    const validated = validateTarget(reqUrl.searchParams.get("target"));
    if (!validated.ok) return jsonError(validated.status, validated.error);
    const upstream = validated.url;

    // Forward only known DoH query parameters (never overwrite/leak arbitrary keys).
    for (const [k, v] of reqUrl.searchParams.entries()) {
      if (ALLOWED_QUERY_PARAMS.has(k)) upstream.searchParams.set(k, v);
    }

    let body;
    if (request.method === "POST") {
      const declared = Number(request.headers.get("content-length"));
      if (Number.isFinite(declared) && declared > MAX_REQUEST_BYTES) {
        return jsonError(413, "Request body too large");
      }
      try {
        body = await readCapped(request.body, MAX_REQUEST_BYTES, REQUEST_BODY_TIMEOUT_MS);
      } catch (err) {
        if (err instanceof BodyTimeoutError) {
          return jsonError(408, "Request body read timed out");
        }
        return jsonError(400, "Failed to read request body");
      }
      if (body === null) return jsonError(413, "Request body too large");
    }

    // One timeout covers connect + headers + body read (see helper).
    const upstreamResult = await fetchUpstreamCapped(fetch, upstream.toString(), {
      method: request.method,
      headers: {
        accept: request.headers.get("accept") || "application/dns-message",
        ...(request.method === "POST"
          ? { "content-type": request.headers.get("content-type") || "application/dns-message" }
          : {}),
      },
      body,
    });
    if (upstreamResult.kind === "timeout") return jsonError(502, "Upstream DoH request timed out");
    if (upstreamResult.kind === "error") return jsonError(502, "Upstream DoH request failed");
    if (upstreamResult.kind === "redirect") {
      return jsonError(502, "Upstream DoH endpoint redirected — not followed");
    }
    if (upstreamResult.kind === "too-large") return jsonError(502, "Upstream DoH response too large");

    if (upstreamResult.status < 200) {
      return jsonError(502, "Unexpected upstream informational status");
    }

    const outHeaders = new Headers(CORS_HEADERS);
    outHeaders.set("x-content-type-options", "nosniff");
    outHeaders.set("content-security-policy", "default-src 'none'; sandbox");
    const rawCt = (upstreamResult.contentType || "").split(";")[0].trim().toLowerCase();
    const safeCt =
      rawCt === "application/dns-message" || rawCt === "application/dns-json" || rawCt === "application/json"
        ? rawCt
        : "application/octet-stream";
    outHeaders.set("content-type", safeCt);
    const responseBody = NULL_BODY_STATUSES.has(upstreamResult.status) ? null : upstreamResult.bytes;
    return new Response(responseBody, { status: upstreamResult.status, headers: outHeaders });
  },
};
