import * as http2 from "node:http2";
import { parseIpv6Groups } from "../security/ssrf";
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

async function fetchBounded(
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
      throw new DohError(`HTTP ${res.status} redirect (not followed)`, { kind: "redirect", status: res.status });
    }
    if (!res.ok) throw httpError(res);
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
 * HTTP/2 DoH POST fallback using `node:http2` — unlocks HTTP/2-only DoH
 * resolvers such as Quad9 (`dns.quad9.net`) that reject HTTP/1.1 with 505/reset.
 */
export async function dohPostHttp2(
  url: string,
  name: string,
  qtype: number,
  timeoutMs = QUERY_TIMEOUT_MS,
  opts?: { nsid?: boolean },
): Promise<DnsAnswer> {
  const u = new URL(url);
  const body = Buffer.from(encodeQuery(name, qtype, { nsid: opts?.nsid }));

  const bytes = await new Promise<Uint8Array>((resolve, reject) => {
    let settled = false;
    const client = http2.connect(`${u.protocol}//${u.host}`);
    const finish = (err?: Error, data?: Uint8Array) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      try {
        client.close();
      } catch { /* ignore */ }
      if (err) reject(err);
      else resolve(data!);
    };

    const timer = setTimeout(() => {
      finish(new DohError(`HTTP/2 request timed out after ${timeoutMs}ms`, { kind: "timeout" }));
    }, timeoutMs);

    client.on("error", (err) => {
      finish(new DohError(err.message, { kind: "network" }));
    });

    const req = client.request({
      ":method": "POST",
      ":path": `${u.pathname}${u.search}`,
      "content-type": "application/dns-message",
      accept: "application/dns-message",
      "content-length": String(body.byteLength),
    });

    let status = 0;
    const chunks: Buffer[] = [];
    let total = 0;

    req.on("response", (headers) => {
      status = Number(headers[":status"] ?? 0);
      if (status >= 300 && status < 400) {
        req.close();
        finish(new DohError(`HTTP ${status} redirect (not followed)`, { kind: "redirect", status }));
      }
    });

    req.on("data", (chunk: Buffer) => {
      total += chunk.byteLength;
      if (total > MAX_DOH_RESPONSE_BYTES) {
        req.close();
        finish(new DohError("DoH HTTP/2 response exceeded 64KB cap", { kind: "oversize", status }));
        return;
      }
      chunks.push(chunk);
    });

    req.on("end", () => {
      if (status < 200 || status >= 300) {
        finish(new DohError(`HTTP ${status}`, { kind: "http", status }));
        return;
      }
      finish(undefined, new Uint8Array(Buffer.concat(chunks)));
    });

    req.on("error", (err) => {
      finish(new DohError(err.message, { kind: "network" }));
    });

    req.end(body);
  });

  try {
    return parseResponse(bytes);
  } catch (e) {
    throw new DohError(e instanceof Error ? e.message : String(e), { kind: "parse" });
  }
}

export async function dohPost(
  url: string,
  name: string,
  qtype: number,
  timeoutMs = QUERY_TIMEOUT_MS,
  opts?: { nsid?: boolean; freshConnection?: boolean },
): Promise<DnsAnswer> {
  // Known HTTP/2-only endpoints (Quad9) go straight to HTTP/2
  if (url.includes("quad9.net")) {
    return dohPostHttp2(url, name, qtype, timeoutMs, opts);
  }

  const body = encodeQuery(name, qtype, { nsid: opts?.nsid });
  const headers: Record<string, string> = {
    "content-type": "application/dns-message",
    accept: "application/dns-message",
  };
  if (opts?.freshConnection) headers["connection"] = "close";
  try {
    const { status, bytes } = await fetchBounded(
      url,
      {
        method: "POST",
        headers,
        body: body as unknown as ArrayBuffer,
      },
      timeoutMs,
      MAX_DOH_RESPONSE_BYTES,
    );
    try {
      return parseResponse(bytes);
    } catch (e) {
      throw new DohError(e instanceof Error ? e.message : String(e), { kind: "parse", status });
    }
  } catch (err) {
    // Fallback to HTTP/2 on HTTP 505 (Version Not Supported) or protocol reset
    if (err instanceof DohError && (err.status === 505 || err.kind === "network")) {
      try {
        return await dohPostHttp2(url, name, qtype, timeoutMs, opts);
      } catch {
        throw err;
      }
    }
    throw err;
  }
}

export async function dohJsonGet(
  url: string,
  name: string,
  qtype: number,
  timeoutMs = QUERY_TIMEOUT_MS,
): Promise<DnsAnswer> {
  const sep = url.includes("?") ? "&" : "?";
  const { status, bytes } = await fetchBounded(
    `${url}${sep}name=${encodeURIComponent(name)}&type=${qtype}`,
    { headers: { accept: "application/dns-json" } },
    timeoutMs,
    MAX_DOH_RESPONSE_BYTES,
  );
  let data: { Status?: number; AD?: boolean; Answer?: Array<{ type: number; data: string }> };
  try {
    data = JSON.parse(new TextDecoder().decode(bytes)) as typeof data;
  } catch (e) {
    throw new DohError(e instanceof Error ? e.message : String(e), { kind: "parse", status });
  }
  const ips = (data.Answer ?? [])
    .filter((a) => a.type === qtype && (qtype === 1 || qtype === 28))
    .map((a) => a.data);
  const cnames = (data.Answer ?? [])
    .filter((a) => a.type === 5)
    .map((a) => a.data.replace(/\.$/, "").toLowerCase());
  const txts = (data.Answer ?? [])
    .filter((a) => a.type === 16)
    .map((a) => a.data.replace(/^"|"$/g, ""));
  return { rcode: data.Status ?? 0, ad: data.AD, ips, cnames, txts, ede: [], nsid: null };
}

export async function dohQuery(
  url: string,
  name: string,
  qtypeName: "A" | "AAAA" | "CNAME" | "TXT" = "A",
  timeoutMs = QUERY_TIMEOUT_MS,
  opts?: { nsid?: boolean; freshConnection?: boolean },
): Promise<DnsAnswer> {
  const qtype = QTYPE[qtypeName] ?? 1;
  try {
    return await dohPost(url, name, qtype, timeoutMs, opts);
  } catch (postErr) {
    try {
      return await dohJsonGet(url, name, qtype, timeoutMs);
    } catch {
      throw postErr;
    }
  }
}

export function isSinkhole(ip: string): boolean {
  const clean = ip.trim().toLowerCase();
  if (clean === "0.0.0.0" || clean === "127.0.0.1") return true;
  if (clean.startsWith("146.112.61.")) return true; // OpenDNS guide range
  if (clean.includes(":")) {
    const g = parseIpv6Groups(clean);
    if (!g) return false;
    const zeroPrefix = (n: number) => g.slice(0, n).every((v) => v === 0);
    if (zeroPrefix(7) && (g[7] === 0 || g[7] === 1)) return true;
    if (zeroPrefix(5) && g[5] === 0xffff) {
      const a = (g[6]! >> 8) & 0xff;
      const b = g[6]! & 0xff;
      const c = (g[7]! >> 8) & 0xff;
      const d = g[7]! & 0xff;
      if ((a === 0 && b === 0 && c === 0 && d === 0) || (a === 127 && b === 0 && c === 0 && d === 1)) {
        return true;
      }
    }
  }
  return false;
}

export function hasRealA(ans: DnsAnswer): boolean {
  return ans.rcode === 0 && ans.ips.some((ip) => !isSinkhole(ip));
}
