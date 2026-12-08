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

/**
 * Streams a Response body with a strict byte cap BEFORE buffering into
 * memory, while keeping the AbortController timeout active for the entire
 * body read (prevents both OOM and slow-drip tarpits).
 */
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

export async function dohPost(
  url: string,
  name: string,
  qtype: number,
  timeoutMs = QUERY_TIMEOUT_MS,
  opts?: { nsid?: boolean; freshConnection?: boolean },
): Promise<DnsAnswer> {
  const body = encodeQuery(name, qtype, { nsid: opts?.nsid });
  const headers: Record<string, string> = {
    "content-type": "application/dns-message",
    accept: "application/dns-message",
  };
  if (opts?.freshConnection) headers["connection"] = "close";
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
  let data: { Status?: number; Answer?: Array<{ type: number; data: string }> };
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
  return { rcode: data.Status ?? 0, ips, cnames, ede: [], nsid: null };
}

export async function dohQuery(
  url: string,
  name: string,
  qtypeName: "A" | "AAAA" | "CNAME" = "A",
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
    // :: or ::1
    if (zeroPrefix(7) && (g[7] === 0 || g[7] === 1)) return true;
    // ::ffff:0.0.0.0 or ::ffff:127.0.0.1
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
