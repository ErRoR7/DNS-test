import * as http2 from "node:http2";
import * as https from "node:https";
import { isIPv4, isIPv6 } from "node:net";
import { encodeQuery, parseResponse, QTYPE, type DnsAnswer } from "./wire";

export const QUERY_TIMEOUT_MS = 5000;
export const MAX_DOH_RESPONSE_BYTES = 64 * 1024;

export class DohError extends Error {
  kind: "http" | "timeout" | "network" | "redirect" | "oversize" | "parse";
  status?: number;
  retryAfterMs?: number;
  /** 503 carrying Retry-After or X-RateLimit-Remaining: 0. */
  rateLimitHeader = false;
  constructor(
    message: string,
    opts: { kind: DohError["kind"]; status?: number; retryAfterMs?: number; rateLimitHeader?: boolean },
  ) {
    super(message);
    this.name = "DohError";
    this.kind = opts.kind;
    this.status = opts.status;
    this.retryAfterMs = opts.retryAfterMs;
    this.rateLimitHeader = opts.rateLimitHeader ?? false;
  }
}

export interface DohTransportOpts {
  nsid?: boolean;
  freshConnection?: boolean;
  /**
   * Validated IPs (from security/ssrf resolveSafeDohUrl) to pin the TCP/TLS
   * connection to for user-supplied endpoints, closing the DNS-rebinding
   * TOCTOU between validation and fetch. Catalog providers are intentionally
   * NOT pinned: they are hardcoded trusted hosts, and pinning would break
   * anycast selection and distort latency measurement. Residual risk: a
   * catalog hostname rebinding to a private IP — accepted, since catalog
   * entries are operator-controlled, not attacker-controlled.
   */
  pinnedIps?: string[];
}

/** Hostname-exact Quad9 check (a substring match would trust evilquad9.net). */
export function isQuad9DohUrl(rawUrl: string): boolean {
  try {
    const host = new URL(rawUrl).hostname.toLowerCase().replace(/\.$/, "");
    return host === "quad9.net" || host.endsWith(".quad9.net");
  } catch {
    return false;
  }
}

/**
 * Builds the pinned request target: connect to `ip`, but present the original
 * hostname as Host header + TLS SNI/serverName so virtual hosting and
 * certificate validation still bind to the validated name. Verified against
 * Bun 1.4.4 fetch (tls.serverName + explicit Host header).
 */
export function buildPinnedRequest(
  rawUrl: string,
  ip: string,
): { url: string; hostHeader: string; serverName: string } {
  const u = new URL(rawUrl);
  const serverName = u.hostname.toLowerCase().replace(/^\[|\]$/g, "").replace(/\.$/, "");
  const hostHeader = u.host;
  u.hostname = ip.includes(":") ? `[${ip}]` : ip;
  return { url: u.toString(), hostHeader, serverName };
}

/**
 * POST->JSON-GET fallback is only for endpoints that don't speak RFC 8484
 * POST (method/media-type rejection, or a 200 that isn't a DNS message).
 * Never on 429/5xx/timeout/network: the endpoint is throttling or down, and
 * an immediate second request doubles load and mixes latency paths.
 */
export function shouldFallbackToJsonGet(err: unknown): boolean {
  if (!(err instanceof DohError)) return false;
  if (err.kind === "parse") return true;
  return err.kind === "http" && err.status !== undefined && [400, 404, 405, 415, 501].includes(err.status);
}

function parseRetryAfter(res: Response): number | undefined {
  const raw = res.headers.get("retry-after");
  if (!raw) return undefined;
  const secs = Number(raw);
  if (Number.isFinite(secs) && secs >= 0) return Math.round(secs * 1000);
  const when = Date.parse(raw);
  if (Number.isFinite(when)) return Math.max(0, when - Date.now());
  return undefined;
}

function httpError(res: Response): DohError {
  const retryAfterMs = parseRetryAfter(res);
  const rlRemaining = res.headers.get("x-ratelimit-remaining");
  return new DohError(`HTTP ${res.status}`, {
    kind: "http",
    status: res.status,
    retryAfterMs,
    rateLimitHeader: res.status === 503 && (retryAfterMs !== undefined || rlRemaining === "0"),
  });
}

async function readBoundedBytes(res: Response, maxBytes: number, status: number): Promise<Uint8Array> {
  const cl = Number(res.headers.get("content-length"));
  if (Number.isFinite(cl) && cl > maxBytes) {
    try {
      await res.body?.cancel();
    } catch { /* ignore */ }
    throw new DohError(`DoH response exceeded ${Math.round(maxBytes / 1024)}KB cap`, { kind: "oversize", status });
  }
  if (!res.body) return new Uint8Array(0);
  const reader = res.body.getReader();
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
        throw new DohError(`DoH response exceeded ${Math.round(maxBytes / 1024)}KB cap`, { kind: "oversize", status });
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

async function fetchBoundedOnce(
  url: string,
  init: RequestInit,
  timeoutMs: number,
  maxBytes: number,
): Promise<{ status: number; bytes: Uint8Array }> {
  const ctrl = new AbortController();
  const timer = setTimeout(() => ctrl.abort(), timeoutMs);
  try {
    const res = await fetch(url, { ...init, signal: ctrl.signal, redirect: "manual" });
    if (res.status >= 300 && res.status < 400) {
      try { await res.body?.cancel(); } catch { /* ignore */ }
      throw new DohError(`HTTP ${res.status} redirect (not followed)`, { kind: "redirect", status: res.status });
    }
    if (!res.ok) {
      const err = httpError(res);
      try { await res.body?.cancel(); } catch { /* ignore */ }
      throw err;
    }
    const bytes = await readBoundedBytes(res, maxBytes, res.status);
    return { status: res.status, bytes };
  } catch (e) {
    if (e instanceof DohError) throw e;
    if (e instanceof Error && (e.name === "AbortError" || e.name === "TimeoutError")) {
      throw new DohError(`request timed out after ${timeoutMs}ms`, { kind: "timeout" });
    }
    throw new DohError(e instanceof Error ? e.message : String(e), { kind: "network" });
  } finally {
    clearTimeout(timer);
  }
}

/**
 * fetchBounded with optional IP pinning. With pinnedIps, each validated IP is
 * tried in order on network errors only; the hostname is never re-resolved,
 * and HTTP/timeout/oversize outcomes are returned as-is (no silent retry).
 */
async function fetchBounded(
  url: string,
  init: RequestInit,
  timeoutMs: number,
  maxBytes: number,
  pinnedIps?: string[],
): Promise<{ status: number; bytes: Uint8Array }> {
  if (!pinnedIps || pinnedIps.length === 0) {
    return fetchBoundedOnce(url, init, timeoutMs, maxBytes);
  }
  let lastErr: unknown;
  for (const ip of pinnedIps) {
    const pinned = buildPinnedRequest(url, ip);
    const headers = { ...(init.headers as Record<string, string> | undefined), host: pinned.hostHeader };
    try {
      return await fetchBoundedOnce(
        pinned.url,
        { ...init, headers, tls: { serverName: pinned.serverName } } as RequestInit,
        timeoutMs,
        maxBytes,
      );
    } catch (e) {
      lastErr = e;
      if (!(e instanceof DohError) || e.kind !== "network") throw e;
      // network error on this validated IP: try the next validated IP
    }
  }
  throw lastErr;
}

interface H2PoolEntry {
  client: http2.ClientHttp2Session;
  onErrors: Set<(err: Error) => void>;
}

const h2SessionPool = new Map<string, H2PoolEntry>();

function createH2Entry(
  connectTarget: string,
  servername: string | undefined,
  key?: string,
): H2PoolEntry {
  const client = http2.connect(connectTarget, servername ? { servername } : undefined);
  const onErrors = new Set<(err: Error) => void>();
  const entry: H2PoolEntry = { client, onErrors };
  client.setTimeout(15_000, () => {
    if (key && h2SessionPool.get(key) === entry) h2SessionPool.delete(key);
    try { client.close(); } catch { /* ignore */ }
  });
  client.unref?.();
  const evict = () => {
    if (key && h2SessionPool.get(key) === entry) h2SessionPool.delete(key);
  };
  client.on("close", evict);
  client.on("goaway", evict);
  client.on("error", (err) => {
    evict();
    for (const cb of [...onErrors]) cb(err instanceof Error ? err : new Error(String(err)));
    try { client.destroy(); } catch { /* ignore */ }
  });
  if (key) h2SessionPool.set(key, entry);
  return entry;
}

function getH2Session(connectTarget: string, servername: string | undefined, fresh: boolean): { entry: H2PoolEntry; pooled: boolean } {
  if (fresh) {
    // Dedicated unpooled session so cold-connect genuinely times a brand-new
    // TCP+TLS+H2 handshake without disturbing or reusing the shared pool.
    return { entry: createH2Entry(connectTarget, servername), pooled: false };
  }
  const key = `${connectTarget}|${servername ?? ""}`;
  const existing = h2SessionPool.get(key);
  if (existing && !existing.client.destroyed && !existing.client.closed) {
    return { entry: existing, pooled: true };
  }
  h2SessionPool.delete(key);
  return { entry: createH2Entry(connectTarget, servername, key), pooled: true };
}

function parseH2RetryAfter(raw: string | string[] | undefined): number | undefined {
  const val = Array.isArray(raw) ? raw[0] : raw;
  if (!val) return undefined;
  const secs = Number(val);
  if (Number.isFinite(secs) && secs >= 0) return Math.round(secs * 1000);
  const when = Date.parse(val);
  if (Number.isFinite(when)) return Math.max(0, when - Date.now());
  return undefined;
}

async function dohPostHttp2Once(
  u: URL,
  pinnedIp: string | undefined,
  body: Buffer,
  timeoutMs: number,
  freshConnection: boolean,
): Promise<Uint8Array> {
  const connectTarget = pinnedIp
    ? `${u.protocol}//${pinnedIp.includes(":") ? `[${pinnedIp}]` : pinnedIp}${u.port ? `:${u.port}` : ""}`
    : `${u.protocol}//${u.host}`;
  const servername = pinnedIp ? u.hostname.toLowerCase().replace(/^\[|\]$/g, "").replace(/\.$/, "") : undefined;
  const { entry, pooled } = getH2Session(connectTarget, servername, freshConnection);
  const { client, onErrors } = entry;

  return new Promise<Uint8Array>((resolve, reject) => {
    let settled = false;
    let req: http2.ClientHttp2Stream | null = null;
    const onClientError = (err: Error) => {
      finish(new DohError(err.message, { kind: "network" }));
    };
    const finish = (err?: Error, data?: Uint8Array) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      onErrors.delete(onClientError);
      if (err) {
        try { req?.close(http2.constants.NGHTTP2_CANCEL); } catch { /* ignore */ }
      }
      if (!pooled) {
        try {
          if (err) client.destroy();
          else client.close();
        } catch { /* ignore */ }
      }
      if (err) reject(err);
      else resolve(data!);
    };

    const timer = setTimeout(() => {
      finish(new DohError(`HTTP/2 request timed out after ${timeoutMs}ms`, { kind: "timeout" }));
    }, timeoutMs);

    onErrors.add(onClientError);

    try {
      req = client.request({
        ...(pinnedIp ? { ":authority": u.host } : {}),
        ":method": "POST",
        ":path": `${u.pathname}${u.search}`,
        "content-type": "application/dns-message",
        accept: "application/dns-message",
        "content-length": String(body.byteLength),
      });
    } catch (err) {
      finish(new DohError(err instanceof Error ? err.message : String(err), { kind: "network" }));
      return;
    }

    let status = 0;
    let retryAfterMs: number | undefined;
    let rateLimitHeader = false;
    const chunks: Buffer[] = [];
    let total = 0;

    req.on("response", (headers) => {
      status = Number(headers[":status"] ?? 0);
      retryAfterMs = parseH2RetryAfter(headers["retry-after"]);
      const rlRem = Array.isArray(headers["x-ratelimit-remaining"])
        ? headers["x-ratelimit-remaining"][0]
        : headers["x-ratelimit-remaining"];
      rateLimitHeader = status === 503 && (retryAfterMs !== undefined || rlRem === "0");
      if (status >= 300 && status < 400) {
        finish(new DohError(`HTTP ${status} redirect (not followed)`, { kind: "redirect", status }));
      }
    });

    req.on("data", (chunk: Buffer) => {
      total += chunk.byteLength;
      if (total > MAX_DOH_RESPONSE_BYTES) {
        finish(new DohError("DoH HTTP/2 response exceeded 64KB cap", { kind: "oversize", status }));
        return;
      }
      chunks.push(chunk);
    });

    req.on("end", () => {
      if (status < 200 || status >= 300) {
        finish(new DohError(`HTTP ${status}`, { kind: "http", status, retryAfterMs, rateLimitHeader }));
        return;
      }
      finish(undefined, new Uint8Array(Buffer.concat(chunks)));
    });

    req.on("error", (err) => {
      // Cancel only this stream; never destroy the shared H2 session.
      finish(new DohError(err.message, { kind: "network" }));
    });

    req.end(body);
  });
}

function dohPostFreshHttpsOnce(
  u: URL,
  pinnedIp: string | undefined,
  body: Buffer,
  timeoutMs: number,
): Promise<{ status: number; bytes: Uint8Array }> {
  const host = pinnedIp ?? u.hostname.replace(/^\[|\]$/g, "");
  const cleanHost = u.hostname.toLowerCase().replace(/^\[|\]$/g, "").replace(/\.$/, "");
  // RFC 6066 prohibits IP literals in TLS SNI.
  const servername = isIPv4(cleanHost) || isIPv6(cleanHost) ? undefined : cleanHost;
  return new Promise((resolve, reject) => {
    let settled = false;
    const req = https.request(
      {
        hostname: host,
        port: u.port ? Number(u.port) : 443,
        path: `${u.pathname}${u.search}`,
        method: "POST",
        agent: false, // Force a brand-new TCP+TLS connection for cold-connect timing.
        ...(servername ? { servername } : {}),
        headers: {
          host: u.host,
          "content-type": "application/dns-message",
          accept: "application/dns-message",
          "content-length": String(body.byteLength),
          connection: "close",
        },
      },
      (res) => {
        const status = res.statusCode ?? 0;
        const retryAfterMs = parseH2RetryAfter(res.headers["retry-after"]);
        const rlRem = Array.isArray(res.headers["x-ratelimit-remaining"])
          ? res.headers["x-ratelimit-remaining"][0]
          : res.headers["x-ratelimit-remaining"];
        const rateLimitHeader = status === 503 && (retryAfterMs !== undefined || rlRem === "0");
        if (status >= 300 && status < 400) {
          res.resume();
          finish(new DohError(`HTTP ${status} redirect (not followed)`, { kind: "redirect", status }));
          return;
        }
        const chunks: Buffer[] = [];
        let total = 0;
        res.on("data", (chunk: Buffer) => {
          total += chunk.byteLength;
          if (total > MAX_DOH_RESPONSE_BYTES) {
            res.destroy();
            finish(new DohError("DoH response exceeded 64KB cap", { kind: "oversize", status }));
            return;
          }
          chunks.push(chunk);
        });
        res.on("end", () => {
          if (status < 200 || status >= 300) {
            finish(new DohError(`HTTP ${status}`, { kind: "http", status, retryAfterMs, rateLimitHeader }));
            return;
          }
          finish(undefined, { status, bytes: new Uint8Array(Buffer.concat(chunks)) });
        });
        res.on("close", () => {
          if (!res.complete) {
            finish(new DohError("DoH response closed prematurely", { kind: "network" }));
          }
        });
        res.on("error", (err) => finish(new DohError(err.message, { kind: "network" })));
      },
    );
    const finish = (err?: Error, val?: { status: number; bytes: Uint8Array }) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      if (err) {
        try { req.destroy(); } catch { /* ignore */ }
        reject(err);
      } else {
        resolve(val!);
      }
    };
    const timer = setTimeout(() => {
      finish(new DohError(`request timed out after ${timeoutMs}ms`, { kind: "timeout" }));
    }, timeoutMs);
    req.on("error", (err) => finish(new DohError(err.message, { kind: "network" })));
    req.end(body);
  });
}

/**
 * HTTP/2 DoH POST transport using `node:http2` with session reuse — unlocks
 * HTTP/2-only DoH resolvers such as Quad9 (`dns.quad9.net`) without paying a
 * cold TCP+TLS+H2 handshake on every query.
 */
export async function dohPostHttp2(
  url: string,
  name: string,
  qtype: number,
  timeoutMs = QUERY_TIMEOUT_MS,
  opts?: DohTransportOpts,
): Promise<DnsAnswer> {
  const u = new URL(url);
  const body = Buffer.from(encodeQuery(name, qtype, { nsid: opts?.nsid }));
  const ips: Array<string | undefined> = opts?.pinnedIps && opts.pinnedIps.length > 0 ? opts.pinnedIps : [undefined];

  let bytes: Uint8Array | null = null;
  let lastErr: unknown;
  for (const ip of ips) {
    try {
      bytes = await dohPostHttp2Once(u, ip, body, timeoutMs, Boolean(opts?.freshConnection));
      break;
    } catch (e) {
      lastErr = e;
      if (!(e instanceof DohError) || e.kind !== "network") throw e;
    }
  }
  if (!bytes) throw lastErr;

  try {
    return parseResponse(bytes, { id: 0, name, qtype });
  } catch (e) {
    throw new DohError(e instanceof Error ? e.message : String(e), { kind: "parse" });
  }
}

export async function dohPost(
  url: string,
  name: string,
  qtype: number,
  timeoutMs = QUERY_TIMEOUT_MS,
  opts?: DohTransportOpts,
): Promise<DnsAnswer> {
  // Known HTTP/2-only endpoints (Quad9) go straight to HTTP/2
  if (isQuad9DohUrl(url)) {
    return dohPostHttp2(url, name, qtype, timeoutMs, opts);
  }

  const body = encodeQuery(name, qtype, { nsid: opts?.nsid });
  const headers: Record<string, string> = {
    "content-type": "application/dns-message",
    accept: "application/dns-message",
  };
  try {
    let result: { status: number; bytes: Uint8Array };
    if (opts?.freshConnection) {
      const u = new URL(url);
      const buf = Buffer.from(body);
      const ips: Array<string | undefined> = opts.pinnedIps && opts.pinnedIps.length > 0 ? opts.pinnedIps : [undefined];
      let lastFreshErr: unknown;
      let freshResult: { status: number; bytes: Uint8Array } | null = null;
      for (const ip of ips) {
        try {
          freshResult = await dohPostFreshHttpsOnce(u, ip, buf, timeoutMs);
          break;
        } catch (e) {
          lastFreshErr = e;
          if (!(e instanceof DohError) || e.kind !== "network") throw e;
        }
      }
      if (!freshResult) throw lastFreshErr;
      result = freshResult;
    } else {
      result = await fetchBounded(
        url,
        {
          method: "POST",
          headers,
          body: body as unknown as ArrayBuffer,
        },
        timeoutMs,
        MAX_DOH_RESPONSE_BYTES,
        opts?.pinnedIps,
      );
    }
    try {
      return parseResponse(result.bytes, { id: 0, name, qtype });
    } catch (e) {
      throw new DohError(e instanceof Error ? e.message : String(e), { kind: "parse", status: result.status });
    }
  } catch (err) {
    // Fallback to HTTP/2 on HTTP 505 (Version Not Supported) or protocol reset
    if (err instanceof DohError && (err.status === 505 || err.kind === "network")) {
      try {
        return await dohPostHttp2(url, name, qtype, timeoutMs, opts);
      } catch (h2Err) {
        // Preserve concrete HTTP/2 outcomes (429, 5xx, oversize, redirect, parse)
        // so FastEngine rate-limit backoff and error handling see the real signal.
        if (h2Err instanceof DohError && h2Err.kind !== "network") throw h2Err;
        throw err;
      }
    }
    throw err;
  }
}

/**
 * Verifies and parses a DNS-JSON (application/dns-json) response, mirroring
 * the browser runner's checks and the wire parser's strictness. A response
 * that cannot be tied to the query is a parse ERROR, never an answer:
 * previously a missing `Status` defaulted to rcode 0 and a missing/mismatched
 * `Question` was ignored, so an empty or wrong-question JSON body classified
 * as NOERROR/NODATA = "blocked" — crediting the resolver with a block it
 * never made. TC=true surfaces as `truncated` so classify() maps it to
 * error, exactly like a wire TC bit.
 */
export function parseDohJsonAnswer(data: unknown, name: string, qtype: number, status?: number): DnsAnswer {
  const fail = (msg: string): never => {
    throw new DohError(`DNS JSON ${msg}`, { kind: "parse", status });
  };
  if (!data || typeof data !== "object" || Array.isArray(data)) fail("response is not an object");
  const d = data as {
    Status?: unknown;
    TC?: unknown;
    AD?: unknown;
    Question?: unknown;
    Answer?: unknown;
  };
  if (typeof d.Status !== "number" || !Number.isInteger(d.Status) || d.Status < 0) {
    fail("response has no valid Status (rcode)");
  }
  if (d.TC !== undefined && typeof d.TC !== "boolean") fail("response TC is not a boolean");
  if (!Array.isArray(d.Question) || d.Question.length === 0) fail("response has no Question echo");
  const q = (d.Question as unknown[])[0] as { name?: unknown; type?: unknown } | null;
  const norm = (n: string) => n.replace(/\.$/, "").toLowerCase();
  if (!q || typeof q.name !== "string" || typeof q.type !== "number" || norm(q.name) !== norm(name) || q.type !== qtype) {
    fail(
      `question mismatch: expected ${name}/${qtype}, got ${
        q && typeof q.name === "string" ? q.name : "?"
      }/${q && typeof q.type === "number" ? q.type : "?"}`,
    );
  }
  if (d.Answer !== undefined && !Array.isArray(d.Answer)) fail("response Answer is not an array");
  const answers = (Array.isArray(d.Answer) ? d.Answer : []).filter(
    (a): a is { type: number; data: string } =>
      !!a && typeof a === "object" && typeof (a as { type?: unknown }).type === "number" &&
      typeof (a as { data?: unknown }).data === "string",
  );
  const ips = answers
    .filter((a) => (a.type === 1 && qtype === 1 && isIPv4(a.data)) || (a.type === 28 && qtype === 28 && isIPv6(a.data)))
    .map((a) => a.data);
  const cnames = answers.filter((a) => a.type === 5).map((a) => a.data.replace(/\.$/, "").toLowerCase());
  const txts = answers.filter((a) => a.type === 16).map((a) => a.data.replace(/^"|"$/g, ""));
  return {
    rcode: d.Status as number,
    ad: typeof d.AD === "boolean" ? d.AD : undefined,
    truncated: d.TC === true,
    question: { name: norm(name), qtype, qclass: 1 },
    ips,
    cnames,
    txts,
    ede: [],
    nsid: null,
  };
}

export async function dohJsonGet(
  url: string,
  name: string,
  qtype: number,
  timeoutMs = QUERY_TIMEOUT_MS,
  opts?: DohTransportOpts,
): Promise<DnsAnswer> {
  const sep = url.includes("?") ? "&" : "?";
  const { status, bytes } = await fetchBounded(
    `${url}${sep}name=${encodeURIComponent(name)}&type=${qtype}`,
    { headers: { accept: "application/dns-json" } },
    timeoutMs,
    MAX_DOH_RESPONSE_BYTES,
    opts?.pinnedIps,
  );
  let data: unknown;
  try {
    data = JSON.parse(new TextDecoder().decode(bytes)) as unknown;
  } catch (e) {
    throw new DohError(e instanceof Error ? e.message : String(e), { kind: "parse", status });
  }
  return parseDohJsonAnswer(data, name, qtype, status);
}

export async function dohQuery(
  url: string,
  name: string,
  qtypeName: "A" | "AAAA" | "CNAME" | "TXT" = "A",
  timeoutMs = QUERY_TIMEOUT_MS,
  opts?: DohTransportOpts,
): Promise<DnsAnswer> {
  const qtype = QTYPE[qtypeName] ?? 1;
  try {
    return await dohPost(url, name, qtype, timeoutMs, opts);
  } catch (postErr) {
    if (!shouldFallbackToJsonGet(postErr)) throw postErr;
    try {
      return await dohJsonGet(url, name, qtype, timeoutMs, opts);
    } catch {
      throw postErr;
    }
  }
}

export { hasRealA, isSinkhole } from "./wire";
