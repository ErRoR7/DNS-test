import { lookup } from "node:dns/promises";
import { domainToASCII } from "node:url";

/** Error whose message is safe to show to API clients (user-input problems). */
export class ClientError extends Error {
  readonly expose = true;
  constructor(message: string) {
    super(message);
    this.name = "ClientError";
  }
}

export const BLOCKED_HOST_SUFFIXES = [
  ".localhost",
  ".local",
  ".lan",
  ".home",
  ".internal",
  ".intranet",
  ".corp",
  ".home.arpa",
];

/** Single source of truth for local/internal hostname rejection. */
export function isBlockedHostname(rawHost: string): boolean {
  const host = rawHost.toLowerCase().replace(/\.$/, "").replace(/^\[|\]$/g, "");
  return host === "localhost" || BLOCKED_HOST_SUFFIXES.some((suffix) => host.endsWith(suffix));
}

/**
 * Checks whether an IPv4 address falls into a private, loopback,
 * link-local, documentation, multicast, or reserved range.
 */
export function ipv4Blocked(ip: string, literal: boolean): boolean {
  const parts = ip.split(".").map(Number);
  const [a = -1, b = -1, c = -1] = parts;
  if (parts.length !== 4 || parts.some((n) => !Number.isInteger(n) || n < 0 || n > 255)) return true;
  if (a === 0 || a === 10 || a === 127) return true; // this-network, private, loopback
  if (a === 169 && b === 254) return true; // link-local incl. 169.254.169.254 metadata
  if (a === 172 && b >= 16 && b <= 31) return true; // RFC 1918
  if (a === 192 && b === 168) return true; // RFC 1918
  if (a === 192 && b === 0 && (c === 0 || c === 2)) return true; // 192.0.0.0/24 + 192.0.2.0/24 TEST-NET-1
  if (a === 198 && b === 51 && c === 100) return true; // 198.51.100.0/24 TEST-NET-2
  if (a === 203 && b === 0 && c === 113) return true; // 203.0.113.0/24 TEST-NET-3
  if (a >= 224) return true; // multicast + reserved
  if (a === 100 && b >= 64 && b <= 127) return true; // CGNAT 100.64.0.0/10 (incl. Tailscale / cloud IMDS)
  if (a === 198 && (b === 18 || b === 19)) return true; // benchmarking 198.18.0.0/15
  void literal;
  return false;
}

/**
 * Parses an IPv6 address (including compressed `::` and dotted-quad tail)
 * into 8 16-bit groups. Returns null if invalid.
 */
export function parseIpv6Groups(raw: string): number[] | null {
  const ip = raw.toLowerCase().replace(/^\[|\]$/g, "").split("%")[0] ?? "";
  if (!ip.includes(":")) return null;

  // Handle dotted-quad IPv4 suffix (e.g. ::ffff:127.0.0.1)
  let work = ip;
  const lastColon = ip.lastIndexOf(":");
  const tail = ip.slice(lastColon + 1);
  if (tail.includes(".")) {
    const octets = tail.split(".").map(Number);
    if (octets.length !== 4 || octets.some((n) => !Number.isInteger(n) || n < 0 || n > 255)) return null;
    const hi = ((octets[0]! << 8) | octets[1]!).toString(16);
    const lo = ((octets[2]! << 8) | octets[3]!).toString(16);
    work = `${ip.slice(0, lastColon + 1)}${hi}:${lo}`;
  }

  const halves = work.split("::");
  if (halves.length > 2) return null;
  const left = halves[0] ? halves[0].split(":") : [];
  const right = halves.length === 2 && halves[1] ? halves[1].split(":") : [];
  const missing = 8 - left.length - right.length;
  if (halves.length === 1 && missing !== 0) return null;
  if (halves.length === 2 && missing < 1) return null;

  const full = [...left, ...Array<string>(Math.max(0, missing)).fill("0"), ...right];
  if (full.length !== 8) return null;
  const groups: number[] = [];
  for (const g of full) {
    if (!/^[0-9a-f]{1,4}$/.test(g)) return null;
    groups.push(parseInt(g, 16));
  }
  return groups;
}

function groupsToIpv4(hi: number, lo: number): string {
  return `${(hi >> 8) & 0xff}.${hi & 0xff}.${(lo >> 8) & 0xff}.${lo & 0xff}`;
}

export function ipv6Blocked(ip: string, literal: boolean): boolean {
  const g = parseIpv6Groups(ip);
  if (!g) return true; // unparseable IPv6 → fail closed

  const isAllZeroPrefix = (n: number) => g.slice(0, n).every((v) => v === 0);

  // :: (unspecified) and ::1 (loopback)
  if (isAllZeroPrefix(7) && (g[7] === 0 || g[7] === 1)) return true;

  // ::ffff:0:0/96 (IPv4-mapped IPv6, both dotted and hex forms!)
  if (isAllZeroPrefix(5) && g[5] === 0xffff) {
    return ipv4Blocked(groupsToIpv4(g[6]!, g[7]!), literal);
  }

  // ::/96 (deprecated IPv4-compatible IPv6)
  if (isAllZeroPrefix(6) && (g[6] !== 0 || g[7]! > 1)) {
    return ipv4Blocked(groupsToIpv4(g[6]!, g[7]!), literal);
  }

  // 64:ff9b::/96 (NAT64)
  if (g[0] === 0x0064 && g[1] === 0xff9b && g[2] === 0 && g[3] === 0 && g[4] === 0 && g[5] === 0) {
    return ipv4Blocked(groupsToIpv4(g[6]!, g[7]!), literal);
  }

  // 2002::/16 (6to4 embedding IPv4 in groups 1..2)
  if (g[0] === 0x2002) {
    return ipv4Blocked(groupsToIpv4(g[1]!, g[2]!), literal);
  }

  // fe80::/10 link-local
  if ((g[0]! & 0xffc0) === 0xfe80) return true;
  // fc00::/7 unique local address (ULA)
  if ((g[0]! & 0xfe00) === 0xfc00) return true;
  // ff00::/8 multicast
  if ((g[0]! & 0xff00) === 0xff00) return true;
  // 2001::/32 Teredo (embeds obfuscated IPv4 in groups 6..7)
  if (g[0] === 0x2001 && g[1] === 0x0000) return true;
  // 100::/64 discard-only (RFC 6666)
  if (g[0] === 0x0100 && g[1] === 0 && g[2] === 0 && g[3] === 0) return true;
  // 2001:2::/48 benchmarking (RFC 5180)
  if (g[0] === 0x2001 && g[1] === 0x0002 && g[2] === 0) return true;
  // 2001:db8::/32 documentation
  if (g[0] === 0x2001 && g[1] === 0x0db8) return true;

  return false;
}

export function ipBlocked(ip: string, literal: boolean): boolean {
  return ip.includes(":") ? ipv6Blocked(ip, literal) : ipv4Blocked(ip, literal);
}

export function isIpLiteral(host: string): boolean {
  return /^\d+\.\d+\.\d+\.\d+$/.test(host) || host.includes(":");
}

export interface SafeDohTarget {
  url: URL;
  hostname: string;
  /**
   * Validated public IPs for `hostname` (IPv4 first), to pin the actual
   * connection to — closing the check-then-fetch DNS-rebinding (TOCTOU) gap.
   * Empty when the URL host is already an IP literal (nothing to rebind).
   */
  pinnedIps: string[];
}

type ResolveFn = (host: string) => Promise<string[]>;
const defaultResolve: ResolveFn = async (host) => {
  const records = await lookup(host, { all: true });
  return records.map((r) => r.address);
};

function sortPinnedIps(addresses: string[]): string[] {
  const unique = [...new Set(addresses)];
  // IPv4 first: many containers have no IPv6 egress, and a pinned connection
  // gets no happy-eyeballs fallback to the other family.
  return [...unique.filter((a) => !a.includes(":")), ...unique.filter((a) => a.includes(":"))];
}

/**
 * Validates a custom DoH URL and returns the validated IPs to pin to.
 *  - Rejects if ANY resolved address is blocked (.some, not .every).
 *  - Restricts to standard HTTPS port (443 or omitted).
 *  - Handles hex IPv4-mapped IPv6, NAT64, 6to4, uncompressed loopback.
 * Callers that actually fetch MUST pass `pinnedIps` through to the DoH
 * transport (see dns/doh.ts) or the rebinding window reopens.
 */
export async function resolveSafeDohUrl(
  rawUrl: string,
  resolveFn: ResolveFn = defaultResolve,
): Promise<SafeDohTarget> {
  let u: URL;
  try {
    u = new URL(rawUrl);
  } catch {
    throw new ClientError("That is not a valid URL.");
  }
  if (u.protocol !== "https:") throw new ClientError("DoH endpoints must use https.");
  if (u.username || u.password) throw new ClientError("DoH endpoints must not embed credentials in the URL.");
  if (u.port !== "" && u.port !== "443") {
    throw new ClientError("DoH endpoints must use the standard HTTPS port (443).");
  }
  const host = u.hostname.toLowerCase().replace(/\.$/, "").replace(/^\[|\]$/g, "");
  if (!host) throw new ClientError("DoH endpoint URL has no host.");
  if (isBlockedHostname(host)) {
    throw new ClientError("DoH endpoints on local/internal hostnames are not allowed.");
  }
  if (isIpLiteral(host)) {
    if (ipBlocked(host, true)) {
      throw new ClientError("DoH endpoints on private, loopback, link-local, or reserved IP addresses are not allowed.");
    }
    return { url: u, hostname: host, pinnedIps: [] };
  }
  const pinnedIps = await resolveSafeHost(host, resolveFn);
  return { url: u, hostname: host, pinnedIps };
}

/**
 * Validates a bare DNS host (DoT / plain TCP) and returns validated IPs to
 * connect to directly, so the socket layer never re-resolves the name.
 */
export async function resolveSafeHost(
  rawHost: string,
  resolveFn: ResolveFn = defaultResolve,
): Promise<string[]> {
  const host = rawHost.toLowerCase().replace(/\.$/, "").replace(/^\[|\]$/g, "");
  if (!host) throw new ClientError("Invalid DNS host.");
  if (isBlockedHostname(host)) {
    throw new ClientError("Local or internal DNS hostnames are not allowed.");
  }
  if (isIpLiteral(host)) {
    if (ipBlocked(host, true)) {
      throw new ClientError("Private, loopback, link-local, or reserved IP addresses are not allowed.");
    }
    return [host];
  }
  let addresses: string[] = [];
  try {
    addresses = await resolveFn(host);
  } catch {
    throw new ClientError(`Could not resolve the endpoint host ${host}.`);
  }
  if (addresses.length === 0) throw new ClientError(`Could not resolve the endpoint host ${host}.`);
  if (addresses.some((a) => ipBlocked(a, false))) {
    throw new ClientError("Endpoint host resolves to a private, loopback, or link-local address — not allowed.");
  }
  return sortPinnedIps(addresses);
}

/** Validation-only wrapper (prefer resolveSafeDohUrl + pinning at fetch sites). */
export async function assertSafeDohUrl(rawUrl: string, resolveFn?: ResolveFn): Promise<void> {
  await resolveSafeDohUrl(rawUrl, resolveFn);
}

/** Simple stable hash for the enqueue dedupe key. */
export function hashString(s: string): string {
  let h = 5381;
  for (let i = 0; i < s.length; i++) h = ((h << 5) + h + s.charCodeAt(i)) | 0;
  return (h >>> 0).toString(36);
}

const DOMAIN_LABEL = /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/;

/** RFC 1035 validation + punycode normalization for custom test domains. */
export function normalizeDomain(raw: string): string | null {
  const cleaned = raw.trim().toLowerCase().replace(/\.$/, "");
  if (!cleaned || cleaned.length > 300) return null;
  const ascii = domainToASCII(cleaned);
  if (!ascii || ascii.length > 253 || !ascii.includes(".")) return null;
  const labels = ascii.split(".");
  if (labels.some((l) => !DOMAIN_LABEL.test(l))) return null;
  const tld = labels[labels.length - 1] ?? "";
  if (!/^[a-z]{2,}$|^xn--[a-z0-9-]{2,}$/.test(tld)) return null;
  return ascii;
}

export function normalizeDomainList(raw: string[]): string[] {
  const out: string[] = [];
  for (const d of raw) {
    const n = normalizeDomain(d);
    if (n === null) {
      throw new ClientError(`Invalid domain: ${d} — domains must be valid RFC 1035 hostnames (max 253 chars).`);
    }
    if (!out.includes(n)) out.push(n);
  }
  return out;
}

/** CSV formula-injection guard. */
export function csvCell(v: unknown): string {
  let s = v === null || v === undefined ? "" : String(v);
  if (/^[=+\-@\t\r]/.test(s)) s = `'${s}`;
  return s.includes(",") || s.includes('"') || s.includes("\n") ? `"${s.replace(/"/g, '""')}"` : s;
}
