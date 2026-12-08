import { lookup } from "node:dns/promises";
import type { CustomDnsTestResult } from "../../../shared/types";
import { ADS_DOMAINS, DNSSEC_INVALID, DNSSEC_VALID, OVERBLOCK_TIER1, TRACKER_DOMAINS } from "../data/catalog";
import { dohQuery, hasRealA } from "../dns/doh";
import { framedDnsQuery } from "../dns/dot";
import { QTYPE, type DnsAnswer } from "../dns/wire";
import { pooled } from "../engine/pacer";
import { checkRefusedCanary, classify } from "../scoring/score";
import { assertSafeDohUrl, ipBlocked, isIpLiteral } from "../security/ssrf";
import { latencyStats } from "./suites";

const QUICK_ADS = ADS_DOMAINS.slice(0, 15);
const QUICK_TRACKERS = TRACKER_DOMAINS.slice(0, 15);
const QUICK_OVERBLOCK = OVERBLOCK_TIER1.slice(0, 10);
const QUICK_LATENCY_NAMES = ["google.com", "cloudflare.com", "github.com", "wikipedia.org", "amazon.com"];

export interface ParsedCustomTarget {
  protocol: "doh" | "dot" | "tcp53";
  target: string;
  host: string;
  port: number;
  dohUrl?: string;
}

/**
 * Parses a user-entered custom DNS address:
 *  - `https://...` -> DoH (port 443)
 *  - `tls://host[:853]` or `host:853` -> DoT (port 853)
 *  - `1.1.1.1` or `1.1.1.1:53` or `[2606:4700:4700::1111]` -> Plain TCP DNS (port 53)
 *  - bare hostname (e.g. `dns.quad9.net`) -> DoT (port 853)
 */
export function parseCustomDnsAddress(raw: string): ParsedCustomTarget {
  const input = raw.trim();
  if (!input) throw new Error("Enter a DNS address (DoH URL, DoT hostname, or IP address).");

  if (/^https?:\/\//i.test(input)) {
    const u = new URL(input);
    return { protocol: "doh", target: input, host: u.hostname, port: 443, dohUrl: input };
  }

  if (/^tls:\/\//i.test(input)) {
    const rest = input.slice(6).replace(/\/.*$/, "");
    const [host = "", portStr] = rest.split(":");
    const port = portStr ? Number(portStr) : 853;
    if (!host || port !== 853) throw new Error("DoT addresses must use port 853 (e.g. tls://dns.quad9.net).");
    return { protocol: "dot", target: `tls://${host}:853`, host, port: 853 };
  }

  // Bracketed IPv6 literal with optional port
  const v6Match = /^\[([0-9a-f:]+)\](?::(\d+))?$/i.exec(input);
  if (v6Match) {
    const host = v6Match[1]!;
    const port = v6Match[2] ? Number(v6Match[2]) : 53;
    if (port !== 53 && port !== 853) throw new Error("Custom DNS ports must be 53 (DNS) or 853 (DoT).");
    return { protocol: port === 853 ? "dot" : "tcp53", target: `[${host}]:${port}`, host, port };
  }

  // Bare IPv6 literal
  if (input.includes(":") && input.indexOf(":") !== input.lastIndexOf(":")) {
    return { protocol: "tcp53", target: `[${input}]:53`, host: input, port: 53 };
  }

  // host:port or IPv4:port
  const [hostPart = "", portPart] = input.split(":");
  const host = hostPart.toLowerCase().replace(/\.$/, "");
  if (!host) throw new Error("Invalid DNS host.");

  if (portPart) {
    const port = Number(portPart);
    if (port === 853) return { protocol: "dot", target: `tls://${host}:853`, host, port: 853 };
    if (port === 53) return { protocol: "tcp53", target: `${host}:53`, host, port: 53 };
    throw new Error("Custom DNS ports must be 53 (TCP DNS) or 853 (DoT).");
  }

  if (isIpLiteral(host)) {
    return { protocol: "tcp53", target: `${host}:53`, host, port: 53 };
  }

  // Bare domain name (e.g. dns.adguard-dns.com) -> DoT on port 853
  return { protocol: "dot", target: `tls://${host}:853`, host, port: 853 };
}

async function assertSafeHost(parsed: ParsedCustomTarget): Promise<void> {
  if (parsed.protocol === "doh" && parsed.dohUrl) {
    await assertSafeDohUrl(parsed.dohUrl);
    return;
  }
  const host = parsed.host.toLowerCase();
  if (host === "localhost" || host.endsWith(".localhost") || host.endsWith(".local") || host.endsWith(".internal")) {
    throw new Error("Local or internal DNS hostnames are not allowed.");
  }
  if (isIpLiteral(host)) {
    if (ipBlocked(host, true)) {
      throw new Error("Private, loopback, link-local, or reserved IP addresses are not allowed.");
    }
    return;
  }
  const records = await lookup(host, { all: true }).catch(() => []);
  if (records.length === 0) throw new Error(`Could not resolve DNS host ${host}.`);
  if (records.some((r) => ipBlocked(r.address, false))) {
    throw new Error("DNS host resolves to a private, loopback, or link-local address — not allowed.");
  }
}

export async function runCustomDnsQuickTest(rawAddress: string): Promise<CustomDnsTestResult> {
  const parsed = parseCustomDnsAddress(rawAddress);
  await assertSafeHost(parsed);

  const queryOne = async (domain: string): Promise<{ ans: DnsAnswer; ms: number }> => {
    const t0 = performance.now();
    if (parsed.protocol === "doh" && parsed.dohUrl) {
      const ans = await dohQuery(parsed.dohUrl, domain, "A", 4500);
      return { ans, ms: performance.now() - t0 };
    }
    const mode = parsed.protocol === "dot" ? "tls" : "tcp";
    const { ans, latencyMs } = await framedDnsQuery(
      mode,
      parsed.host,
      parsed.port,
      parsed.protocol === "dot" ? parsed.host : undefined,
      domain,
      QTYPE.A,
      4500,
    );
    return { ans, ms: latencyMs };
  };

  // 1. Connectivity probe
  try {
    const { ans } = await queryOne("example.com");
    if (!hasRealA(ans)) {
      return {
        target: parsed.target,
        protocol: parsed.protocol,
        reachable: false,
        latency_median_ms: null,
        ads_blocked: 0,
        ads_tested: 0,
        trackers_blocked: 0,
        trackers_tested: 0,
        overblock_blocked: 0,
        overblock_tested: 0,
        dnssec_level: "unknown",
        details: [],
        error: "Server responded but returned no real A record for example.com.",
      };
    }
  } catch (e) {
    return {
      target: parsed.target,
      protocol: parsed.protocol,
      reachable: false,
      latency_median_ms: null,
      ads_blocked: 0,
      ads_tested: 0,
      trackers_blocked: 0,
      trackers_tested: 0,
      overblock_blocked: 0,
      overblock_tested: 0,
      dnssec_level: "unknown",
      details: [],
      error: e instanceof Error ? e.message : String(e),
    };
  }

  // 2. Canary check
  const canary = await checkRefusedCanary(parsed.target, async (name) => (await queryOne(name)).ans);

  const details: CustomDnsTestResult["details"] = [];
  const runBatch = async (category: string, domains: string[]) => {
    const res = await pooled(domains, 6, async (domain) => {
      try {
        const { ans } = await queryOne(domain);
        const status = classify(ans, canary.alive);
        return { category, domain, status, rcode: ans.rcode };
      } catch {
        return { category, domain, status: "error" as const, rcode: null };
      }
    });
    details.push(...res);
    const errors = res.filter((r) => r.status === "error").length;
    const blocked = res.filter((r) => r.status === "blocked").length;
    return { blocked, tested: res.length - errors };
  };

  const ads = await runBatch("ads", QUICK_ADS);
  const trackers = await runBatch("trackers", QUICK_TRACKERS);
  const overblock = await runBatch("overblock", QUICK_OVERBLOCK);

  // 3. DNSSEC check
  let validOk = 0;
  let invalidOk = 0;
  let dnssecErrors = 0;
  for (const d of DNSSEC_VALID) {
    try {
      const { ans } = await queryOne(d);
      if (hasRealA(ans)) validOk++;
      details.push({ category: "dnssec", domain: d, status: hasRealA(ans) ? "allowed" : "error", rcode: ans.rcode });
    } catch {
      dnssecErrors++;
      details.push({ category: "dnssec", domain: d, status: "error", rcode: null });
    }
  }
  for (const d of DNSSEC_INVALID) {
    try {
      const { ans } = await queryOne(d);
      const ok = ans.rcode === 2;
      if (ok) invalidOk++;
      details.push({ category: "dnssec", domain: d, status: ok ? "blocked" : "allowed", rcode: ans.rcode });
    } catch {
      dnssecErrors++;
      details.push({ category: "dnssec", domain: d, status: "error", rcode: null });
    }
  }
  const dnssecLevel: CustomDnsTestResult["dnssec_level"] =
    dnssecErrors >= DNSSEC_VALID.length + DNSSEC_INVALID.length
      ? "unknown"
      : validOk === DNSSEC_VALID.length && invalidOk === DNSSEC_INVALID.length
        ? "pass"
        : validOk === DNSSEC_VALID.length && invalidOk === DNSSEC_INVALID.length - 1
          ? "partial"
          : "fail";

  // 4. Latency probes
  const times: number[] = [];
  for (const name of QUICK_LATENCY_NAMES) {
    try {
      const { ms } = await queryOne(name);
      times.push(ms);
    } catch { /* ignore */ }
  }
  const lat = latencyStats(times);

  return {
    target: parsed.target,
    protocol: parsed.protocol,
    reachable: true,
    latency_median_ms: lat.median,
    ads_blocked: ads.blocked,
    ads_tested: ads.tested,
    trackers_blocked: trackers.blocked,
    trackers_tested: trackers.tested,
    overblock_blocked: overblock.blocked,
    overblock_tested: overblock.tested,
    dnssec_level: dnssecLevel,
    details,
    error: null,
  };
}
