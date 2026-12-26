// Optional Cloudflare Worker CORS proxy for static GitHub Pages deployments.
// Unlocks live in-browser DoH re-runs for public resolvers that do not send
// Access-Control-Allow-Origin headers (e.g. Control D, HaGeZi, OpenDNS, CleanBrowsing).
//
// Deploy with: `npx wrangler deploy workers/doh-proxy.js --name dns-test-doh-proxy`
// Then paste the Worker URL into Lookup & Protocols -> Optional DoH CORS proxy.
//
// Hardening: allowlisted hosts only, https + port 443 only, GET/POST only,
// no URL credentials, upstream timeout, request/response size caps, redirects
// refused (502, Location never passed through), and a per-IP rate limit.
// NOTE: the rate limiter is in-memory per Worker isolate — it blunts bursts
// from one source but is not a global quota; use Cloudflare rate-limiting
// rules for a hard cap.

export const ALLOWED_HOSTS = new Set([
  "freedns.controld.com",
  "dns.adguard-dns.com",
  "family.adguard-dns.com",
  "cloudflare-dns.com",
  "security.cloudflare-dns.com",
  "family.cloudflare-dns.com",
  "doh.cleanbrowsing.org",
  "doh.opendns.com",
  "doh.familyshield.opendns.com",
  "dns.quad9.net",
  "dns10.quad9.net",
  "protective.joindns4.eu",
  "noads.joindns4.eu",
  "dns.dns4eu.eu",
  "dns.google",
]);

export const MAX_REQUEST_BYTES = 64 * 1024;
export const MAX_RESPONSE_BYTES = 128 * 1024;
export const UPSTREAM_TIMEOUT_MS = 5000;
export const RATE_LIMIT = 120;
export const RATE_WINDOW_MS = 60_000;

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

/** Fixed-window per-IP limiter (isolate-local; see header note). */
export function createRateLimiter(limit = RATE_LIMIT, windowMs = RATE_WINDOW_MS) {
  const buckets = new Map();
  return {
    check(key, now = Date.now()) {
      if (buckets.size > 10_000) {
        for (const [k, v] of buckets) if (now - v.windowStart >= windowMs) buckets.delete(k);
      }
      const bucket = buckets.get(key);
      if (!bucket || now - bucket.windowStart >= windowMs) {
        buckets.set(key, { windowStart: now, count: 1 });
        return { allowed: true, retryAfterMs: 0 };
      }
      if (bucket.count >= limit) {
        return { allowed: false, retryAfterMs: Math.max(0, bucket.windowStart + windowMs - now) };
      }
      bucket.count++;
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

/** Reads a body stream with a hard cap; returns null when the cap is exceeded. */
export async function readCapped(body, maxBytes) {
  if (!body) return new Uint8Array(0);
  const reader = body.getReader();
  const chunks = [];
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
        return null;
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
  return out;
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

    // Forward remaining query parameters (e.g. ?dns=... or ?name=...&type=...)
    for (const [k, v] of reqUrl.searchParams.entries()) {
      if (k !== "target") upstream.searchParams.set(k, v);
    }

    let body;
    if (request.method === "POST") {
      const declared = Number(request.headers.get("content-length"));
      if (Number.isFinite(declared) && declared > MAX_REQUEST_BYTES) {
        return jsonError(413, "Request body too large");
      }
      body = await readCapped(request.body, MAX_REQUEST_BYTES);
      if (body === null) return jsonError(413, "Request body too large");
    }

    const ctrl = new AbortController();
    const timer = setTimeout(() => ctrl.abort(), UPSTREAM_TIMEOUT_MS);
    let res;
    try {
      res = await fetch(upstream.toString(), {
        method: request.method,
        headers: {
          accept: request.headers.get("accept") || "application/dns-message",
          ...(request.method === "POST"
            ? { "content-type": request.headers.get("content-type") || "application/dns-message" }
            : {}),
        },
        body,
        redirect: "manual",
        signal: ctrl.signal,
      });
    } catch (e) {
      const timedOut = e && (e.name === "AbortError" || e.name === "TimeoutError");
      return jsonError(502, timedOut ? "Upstream DoH request timed out" : "Upstream DoH request failed");
    } finally {
      clearTimeout(timer);
    }

    // Never pass redirects through: a Location could point anywhere.
    if (res.status >= 300 && res.status < 400) {
      try {
        await res.body?.cancel();
      } catch { /* ignore */ }
      return jsonError(502, "Upstream DoH endpoint redirected — not followed");
    }

    const declaredLen = Number(res.headers.get("content-length"));
    if (Number.isFinite(declaredLen) && declaredLen > MAX_RESPONSE_BYTES) {
      try {
        await res.body?.cancel();
      } catch { /* ignore */ }
      return jsonError(502, "Upstream DoH response too large");
    }
    const bytes = await readCapped(res.body, MAX_RESPONSE_BYTES);
    if (bytes === null) return jsonError(502, "Upstream DoH response too large");

    const outHeaders = new Headers(CORS_HEADERS);
    const ct = res.headers.get("content-type");
    if (ct) outHeaders.set("content-type", ct);
    return new Response(bytes, { status: res.status, headers: outHeaders });
  },
};
