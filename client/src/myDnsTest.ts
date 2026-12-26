import type { CustomDnsTestResult } from "../../shared/types";
import { classify, DNSSEC_INVALID, DNSSEC_VALID, dnssecLevelFromProbes } from "../../shared/scoring";
import { browserDohQuery } from "./browserRunner";

export interface IpInfo {
  ip: string;
  isp: string;
  asn: number | null;
  country: string;
  city: string;
}

export interface DetectedResolver extends IpInfo {
  hits: number;
  isIpv6: boolean;
}

export interface DnsLeakReport {
  ipv4: IpInfo | null;
  ipv6: IpInfo | null;
  resolvers: DetectedResolver[];
  uniqueIsps: string[];
  uniqueCountries: string[];
  verdict: "clean" | "multi" | "leak_risk" | "unknown";
  verdictText: string;
  testedAt: string;
}

export interface CurrentDnsSecurityReport {
  dnssecStatus: "pass" | "fail" | "unknown";
  dnssecSummary: string;
  dnssecChecks: Array<{ domain: string; expected: "resolve" | "fail"; outcome: "resolved" | "failed" }>;
  ipv6Connectivity: boolean;
  ipv6DnsPresent: boolean;
}

export interface CurrentDnsBlockingEntry {
  category: "ads" | "trackers" | "malware" | "overblock";
  domain: string;
  status: "blocked" | "allowed";
  ms: number;
}

export interface CurrentDnsBlockingReport {
  adsBlocked: number;
  adsTested: number;
  trackersBlocked: number;
  trackersTested: number;
  malwareBlocked: number;
  malwareTested: number;
  overblockBlocked: number;
  overblockTested: number;
  medianMs: number | null;
  entries: CurrentDnsBlockingEntry[];
  testedAt: string;
}

const MY_DNS_ADS = [
  "ad.doubleclick.net",
  "pagead2.googlesyndication.com",
  "ads.pubmatic.com",
  "trc.taboola.com",
  "ads.outbrain.com",
  "adservice.google.com",
  "ads.yahoo.com",
  "ads.reddit.com",
  "ads.tiktok.com",
  "ads.pinterest.com",
  "ads.criteo.com",
  "s.moatads.com",
  "amazon-adsystem.com",
  "ads.adform.com",
  "ads.indexww.com",
  "www.googleadservices.com",
];

const MY_DNS_TRACKERS = [
  "www.google-analytics.com",
  "connect.facebook.net",
  "sb.scorecardresearch.com",
  "script.hotjar.com",
  "edge.fullstory.com",
  "static.ads-twitter.com",
  "analytics.tiktok.com",
  "bat.bing.com",
  "px.ads.linkedin.com",
  "cdn.segment.com",
  "api.mixpanel.com",
  "api.amplitude.com",
  "js.hs-analytics.net",
  "www.clarity.ms",
  "cdn.heapanalytics.com",
  "cdn.quantserve.com",
];

const MY_DNS_MALWARE = [
  "malware.testcategory.com",
  "phishing.testcategory.com",
  "eicar.org",
  "amtso.org",
  "wicar.org",
  "phish.test.quad9.net",
];

const MY_DNS_CONTROLS = [
  "example.com",
  "github.com",
  "cloudflare.com",
  "apple.com",
  "en.wikipedia.org",
  "stripe.com",
];

function randomHex40(): string {
  const bytes = new Uint8Array(20);
  crypto.getRandomValues(bytes);
  return Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join("");
}

async function fetchJsonWithTimeout<T>(url: string, ms = 5000): Promise<T | null> {
  const ctrl = new AbortController();
  const t = setTimeout(() => ctrl.abort(), ms);
  try {
    const res = await fetch(url, { signal: ctrl.signal, cache: "no-store" });
    if (!res.ok) return null;
    return (await res.json()) as T;
  } catch {
    return null;
  } finally {
    clearTimeout(t);
  }
}

interface IpLeakJson {
  ip?: string;
  isp_name?: string;
  as_number?: number | null;
  country_name?: string;
  city_name?: string | null;
}

function toIpInfo(raw: IpLeakJson | null): IpInfo | null {
  if (!raw?.ip) return null;
  return {
    ip: raw.ip,
    isp: raw.isp_name || "Unknown ISP",
    asn: typeof raw.as_number === "number" ? raw.as_number : null,
    country: raw.country_name || "Unknown",
    city: raw.city_name || "",
  };
}

/**
 * Runs a real browser DNS Leak Test using unique 40-hex subdomain probes
 * against ipleak.net's CORS-enabled DNS detection API + IPv4/IPv6 detection.
 */
export async function runIpAndLeakTest(): Promise<DnsLeakReport> {
  const [v4Raw, v6Raw] = await Promise.all([
    fetchJsonWithTimeout<IpLeakJson>("https://ipv4.ipleak.net/json/", 5000),
    fetchJsonWithTimeout<IpLeakJson>("https://ipv6.ipleak.net/json/", 3500),
  ]);
  const ipv4 = toIpInfo(v4Raw);
  const ipv6 = toIpInfo(v6Raw);

  // Fire 6 unique-subdomain probes so anycast / multi-resolver setups are caught
  const resolverHits = new Map<string, number>();
  const tokens = Array.from({ length: 6 }, () => randomHex40());
  await Promise.all(
    tokens.map(async (tok) => {
      const data = await fetchJsonWithTimeout<{ ip?: Record<string, number> }>(
        `https://${tok}.ipleak.net/dnsdetection/`,
        5500,
      );
      if (data?.ip) {
        for (const [ip, hits] of Object.entries(data.ip)) {
          resolverHits.set(ip, (resolverHits.get(ip) ?? 0) + (Number(hits) || 1));
        }
      }
    }),
  );

  // Enrich each detected recursive resolver IP with ASN / ISP / Country
  const resolvers: DetectedResolver[] = await Promise.all(
    [...resolverHits.entries()].map(async ([ip, hits]) => {
      const info = toIpInfo(await fetchJsonWithTimeout<IpLeakJson>(`https://ipleak.net/json/${encodeURIComponent(ip)}`, 4000));
      return {
        ip,
        hits,
        isIpv6: ip.includes(":"),
        isp: info?.isp ?? "Unknown",
        asn: info?.asn ?? null,
        country: info?.country ?? "Unknown",
        city: info?.city ?? "",
      };
    }),
  );

  resolvers.sort((a, b) => b.hits - a.hits || a.ip.localeCompare(b.ip));

  const uniqueIsps = [...new Set(resolvers.map((r) => r.isp).filter((s) => s !== "Unknown"))];
  const uniqueCountries = [...new Set(resolvers.map((r) => r.country).filter((s) => s !== "Unknown"))];

  let verdict: DnsLeakReport["verdict"] = "unknown";
  let verdictText = "Could not detect your active DNS resolvers (network or browser privacy shield may have blocked the probe).";

  if (resolvers.length > 0) {
    if (uniqueIsps.length <= 1 && uniqueCountries.length <= 1) {
      verdict = "clean";
      verdictText = `Clean — all ${resolvers.length} detected DNS server${resolvers.length === 1 ? "" : "s"} belong to ${uniqueIsps[0] ?? "a single provider"} (${uniqueCountries[0] ?? "one region"}).`;
    } else if (uniqueIsps.length > 1) {
      verdict = "leak_risk";
      verdictText = `Multiple DNS providers detected (${uniqueIsps.join(", ")}). If you are using a VPN or private DNS, your OS/browser may be leaking queries to a secondary resolver.`;
    } else {
      verdict = "multi";
      verdictText = `Queries hit ${resolvers.length} servers across ${uniqueCountries.join(", ")} (${uniqueIsps[0] ?? "same provider"}).`;
    }
  }

  return {
    ipv4,
    ipv6,
    resolvers,
    uniqueIsps,
    uniqueCountries,
    verdict,
    verdictText,
    testedAt: new Date().toISOString(),
  };
}

/**
 * Probes whether a hostname resolves & connects through the user's current
 * OS/browser DNS using a `no-cors` fetch with a short timeout.
 */
async function probeCurrentDnsHost(domain: string, timeoutMs = 3000): Promise<{ ok: boolean; ms: number }> {
  const ctrl = new AbortController();
  const timer = setTimeout(() => ctrl.abort(), timeoutMs);
  const t0 = performance.now();
  try {
    await fetch(`https://${domain}/favicon.ico?dns_probe=${Date.now()}`, {
      method: "GET",
      mode: "no-cors",
      cache: "no-store",
      credentials: "omit",
      signal: ctrl.signal,
    });
    return { ok: true, ms: Math.round((performance.now() - t0) * 10) / 10 };
  } catch {
    return { ok: false, ms: Math.round((performance.now() - t0) * 10) / 10 };
  } finally {
    clearTimeout(timer);
  }
}

/**
 * Runs dnscheck.tools-style security checks on the user's current DNS:
 * DNSSEC validation (valid signed domains resolve, broken signatures fail)
 * and IPv6 readiness.
 */
export async function runCurrentDnsSecurityChecks(
  leakReport: DnsLeakReport | null,
): Promise<CurrentDnsSecurityReport> {
  const targets: Array<{ domain: string; expected: "resolve" | "fail" }> = [
    { domain: "cloudflare.com", expected: "resolve" },
    { domain: "internetsociety.org", expected: "resolve" },
    { domain: "dnssec-failed.org", expected: "fail" },
    { domain: "sigfail.verteiltesysteme.net", expected: "fail" },
  ];

  const checks = await Promise.all(
    targets.map(async (t) => {
      const res = await probeCurrentDnsHost(t.domain, 4000);
      return {
        domain: t.domain,
        expected: t.expected,
        outcome: (res.ok ? "resolved" : "failed") as "resolved" | "failed",
      };
    }),
  );

  const validOk = checks.filter((c) => c.expected === "resolve").every((c) => c.outcome === "resolved");
  const invalidFailed = checks.filter((c) => c.expected === "fail").every((c) => c.outcome === "failed");

  let dnssecStatus: CurrentDnsSecurityReport["dnssecStatus"] = "unknown";
  let dnssecSummary = "Could not confirm DNSSEC behavior.";

  if (validOk && invalidFailed) {
    dnssecStatus = "pass";
    dnssecSummary = "PASS — your current DNS validates DNSSEC signatures (signed domains resolved; broken signatures were rejected).";
  } else if (validOk && !invalidFailed) {
    dnssecStatus = "fail";
    dnssecSummary = "FAIL — your current DNS resolved a domain with an invalid DNSSEC signature (no DNSSEC validation).";
  } else {
    dnssecStatus = "unknown";
    dnssecSummary = "Control signed domains did not respond — check connectivity or browser extensions.";
  }

  return {
    dnssecStatus,
    dnssecSummary,
    dnssecChecks: checks,
    ipv6Connectivity: !!leakReport?.ipv6,
    ipv6DnsPresent: !!leakReport?.resolvers.some((r) => r.isIpv6),
  };
}

/**
 * Benchmarks the user's CURRENT OS/browser DNS for ad, tracker, malware,
 * and overblocking behavior directly from the browser.
 */
export async function runCurrentDnsBlockingTest(
  onProgress?: (done: number, total: number) => void,
): Promise<CurrentDnsBlockingReport> {
  const work: Array<{ category: CurrentDnsBlockingEntry["category"]; domain: string }> = [
    ...MY_DNS_CONTROLS.map((domain) => ({ category: "overblock" as const, domain })),
    ...MY_DNS_ADS.map((domain) => ({ category: "ads" as const, domain })),
    ...MY_DNS_TRACKERS.map((domain) => ({ category: "trackers" as const, domain })),
    ...MY_DNS_MALWARE.map((domain) => ({ category: "malware" as const, domain })),
  ];

  const entries: CurrentDnsBlockingEntry[] = new Array(work.length);
  let idx = 0;
  let done = 0;

  const worker = async () => {
    while (idx < work.length) {
      const i = idx++;
      const item = work[i]!;
      const res = await probeCurrentDnsHost(item.domain, 2800);
      entries[i] = {
        category: item.category,
        domain: item.domain,
        status: res.ok ? "allowed" : "blocked",
        ms: res.ms,
      };
      done++;
      onProgress?.(done, work.length);
    }
  };

  await Promise.all(Array.from({ length: 6 }, worker));

  const count = (cat: CurrentDnsBlockingEntry["category"]) => {
    const list = entries.filter((e) => e.category === cat);
    return { blocked: list.filter((e) => e.status === "blocked").length, tested: list.length };
  };

  const ads = count("ads");
  const trackers = count("trackers");
  const malware = count("malware");
  const overblock = count("overblock");
  const controlTimes = entries
    .filter((e) => e.category === "overblock" && e.status === "allowed")
    .map((e) => e.ms)
    .sort((a, b) => a - b);
  const medianMs = controlTimes.length > 0 ? controlTimes[Math.floor(controlTimes.length / 2)]! : null;

  return {
    adsBlocked: ads.blocked,
    adsTested: ads.tested,
    trackersBlocked: trackers.blocked,
    trackersTested: trackers.tested,
    malwareBlocked: malware.blocked,
    malwareTested: malware.tested,
    overblockBlocked: overblock.blocked,
    overblockTested: overblock.tested,
    medianMs,
    entries,
    testedAt: new Date().toISOString(),
  };
}

const KNOWN_DOH_SUGGESTIONS: Record<string, string> = {
  "1.1.1.1": "https://cloudflare-dns.com/dns-query",
  "1.0.0.1": "https://cloudflare-dns.com/dns-query",
  "1.1.1.2": "https://security.cloudflare-dns.com/dns-query",
  "1.1.1.3": "https://family.cloudflare-dns.com/dns-query",
  "one.one.one.one": "https://cloudflare-dns.com/dns-query",
  "9.9.9.9": "https://dns.quad9.net/dns-query",
  "149.112.112.112": "https://dns.quad9.net/dns-query",
  "dns.quad9.net": "https://dns.quad9.net/dns-query",
  "dns9.quad9.net": "https://dns.quad9.net/dns-query",
  "dns10.quad9.net": "https://dns10.quad9.net/dns-query",
  "8.8.8.8": "https://dns.google/dns-query",
  "8.8.4.4": "https://dns.google/dns-query",
  "dns.google": "https://dns.google/dns-query",
  "dns.adguard-dns.com": "https://dns.adguard-dns.com/dns-query",
  "family.adguard-dns.com": "https://family.adguard-dns.com/dns-query",
  "freedns.controld.com": "https://freedns.controld.com/p2",
};

function suggestDohForHost(raw: string): string | null {
  const cleaned = raw
    .trim()
    .toLowerCase()
    .replace(/^tls:\/\//, "")
    .replace(/:\d+$/, "")
    .replace(/\/.*$/, "");
  return KNOWN_DOH_SUGGESTIONS[cleaned] ?? null;
}

/**
 * Browser-side fallback for `testCustomDns` when hosted statically:
 * supports DoH (`https://...`) endpoints; DoT/TCP-53 requires the local server.
 */
export async function testCustomDnsInBrowser(rawAddress: string): Promise<CustomDnsTestResult> {
  let input = rawAddress.trim();
  // Auto-prepend https:// when a user pastes a bare DoH host+path (e.g. dns.nextdns.io/abc123)
  if (!/^[a-z][a-z0-9+.-]*:\/\//i.test(input) && /^[^/\s]+\.[a-z]{2,}\/\S+$/i.test(input)) {
    input = `https://${input}`;
  }

  if (!/^https:\/\//i.test(input)) {
    const suggestion = suggestDohForHost(input);
    return {
      target: input,
      protocol: input.toLowerCase().startsWith("tls://") || input.endsWith(":853") ? "dot" : "tcp53",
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
      error:
        "Browsers can only query HTTPS (DoH) URLs directly — plain IP (port 53) and DoT (port 853) require the local server (`bun run start`)." +
        (suggestion ? ` Try entering ${suggestion} instead.` : ""),
    };
  }

  const queryWire = async (domain: string) => {
    const t0 = performance.now();
    const ans = await browserDohQuery(input, domain, 1, false, 1);
    return { ...ans, ms: performance.now() - t0 };
  };

  try {
    const probe = await queryWire("example.com");
    if (probe.rcode !== 0 || probe.ips.length === 0) {
      throw new Error("No real A record returned for example.com");
    }
  } catch (e) {
    const msg = e instanceof Error ? e.message : String(e);
    const corsHint = /failed to fetch|networkerror|load failed/i.test(msg)
      ? " The resolver may block browser CORS requests — try a CORS proxy or run the local server (`bun run start`)."
      : "";
    return {
      target: input,
      protocol: "doh",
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
      error: `Could not query ${input} from browser (${msg}).${corsHint}`,
    };
  }

  const details: CustomDnsTestResult["details"] = [];
  const runCat = async (category: string, domains: string[]) => {
    let blocked = 0;
    let tested = 0;
    for (const domain of domains) {
      try {
        const ans = await queryWire(domain);
        const cls = classify(ans, true);
        if (cls === "error") {
          details.push({ category, domain, status: "error", rcode: ans.rcode });
        } else {
          tested++;
          if (cls === "blocked") blocked++;
          details.push({ category, domain, status: cls, rcode: ans.rcode });
        }
      } catch {
        details.push({ category, domain, status: "error", rcode: null });
      }
    }
    return { blocked, tested };
  };

  const ads = await runCat("ads", MY_DNS_ADS.slice(0, 10));
  const trackers = await runCat("trackers", MY_DNS_TRACKERS.slice(0, 10));
  const overblock = await runCat("overblock", MY_DNS_CONTROLS);

  // DNSSEC check
  let validOk = 0;
  let invalidOk = 0;
  let dnssecErrors = 0;
  for (const d of DNSSEC_VALID) {
    try {
      const ans = await queryWire(d);
      if (ans.rcode === 0 && ans.ips.length > 0 && !ans.truncated) validOk++;
      details.push({ category: "dnssec", domain: d, status: ans.rcode === 0 && !ans.truncated ? "allowed" : "error", rcode: ans.rcode });
    } catch {
      dnssecErrors++;
      details.push({ category: "dnssec", domain: d, status: "error", rcode: null });
    }
  }
  for (const d of DNSSEC_INVALID) {
    try {
      const ans = await queryWire(d);
      if (ans.rcode === 2 && !ans.truncated) invalidOk++;
      details.push({ category: "dnssec", domain: d, status: ans.rcode === 2 && !ans.truncated ? "blocked" : "allowed", rcode: ans.rcode });
    } catch {
      dnssecErrors++;
      details.push({ category: "dnssec", domain: d, status: "error", rcode: null });
    }
  }
  const dnssecLevel: CustomDnsTestResult["dnssec_level"] =
    dnssecErrors >= DNSSEC_VALID.length + DNSSEC_INVALID.length
      ? "unknown"
      : dnssecLevelFromProbes({
          validPassed: validOk,
          validTotal: DNSSEC_VALID.length,
          invalidPassed: invalidOk,
          invalidTotal: DNSSEC_INVALID.length,
        });

  const times: number[] = [];
  for (const d of ["google.com", "cloudflare.com", "github.com"]) {
    try {
      times.push((await queryWire(d)).ms);
    } catch { /* ignore */ }
  }
  times.sort((a, b) => a - b);
  const median = times.length > 0 ? Math.round(times[Math.floor(times.length / 2)]! * 10) / 10 : null;

  return {
    target: input,
    protocol: "doh",
    reachable: true,
    latency_median_ms: median,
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
