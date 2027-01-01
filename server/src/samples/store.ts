import { eq } from "drizzle-orm";
import type { AppDb } from "../db";
import * as schema from "../schema";
import {
  ADS_DOMAINS,
  CNAME_CANDIDATES,
  CNAME_TRACKER_TARGETS,
  OVERBLOCK_TIER1,
  OVERBLOCK_TIER2,
  TRACKER_DOMAINS,
} from "../data/catalog";
import { PROBE_DOMAIN } from "../../../shared/dnsWire";
import { buildPinnedRequest, dohQuery, hasRealA } from "../dns/doh";
import { pooled, shuffle, sleep } from "../engine/pacer";
import { ClientError, ipBlocked, isIpLiteral, resolveSafeHost } from "../security/ssrf";

const PHISHING_URL = "https://phish.co.za/latest/phishing-domains-ACTIVE.txt";
const CERTPL_URL = "https://hole.cert.pl/domains/v2/domains.txt";
const OPENPHISH_URL = "https://openphish.com/feed.txt";
const URLHAUS_URL = "https://malware-filter.gitlab.io/malware-filter/urlhaus-filter-domains.txt";
const C2_HOSTS_URL = "https://blocklistproject.github.io/Lists/malware.txt";
// Ordered mirror lists: GitHub is primary; official mirrors keep daily
// snapshot runs healthy when GitHub temporarily locks HaGeZi's repos.
const NRD_URLS = [
  "https://raw.githubusercontent.com/hagezi/nrd/main/domains/nrd7.txt",
  "https://cdn.jsdelivr.net/gh/hagezi/nrd@latest/domains/nrd7.txt",
] as const;
const D3WARD_URL = "https://raw.githubusercontent.com/d3ward/toolz/master/src/d3host.txt";
const WSB_URL = "https://raw.githubusercontent.com/crazy-max/WindowsSpyBlocker/master/data/hosts/spy.txt";
const FIREBOG_ADGUARD_URL = "https://v.firebog.net/hosts/AdguardDNS.txt";
const FIREBOG_EASYPRIVACY_URL = "https://v.firebog.net/hosts/Easyprivacy.txt";
const PGL_YOYO_URL = "https://pgl.yoyo.org/adservers/serverlist.php?hostformat=nohtml&showintro=0";
const STEVENBLACK_URL = "https://raw.githubusercontent.com/StevenBlack/hosts/master/hosts";
const OISD_SMALL_URL = "https://small.oisd.nl/domainswild2";
// HaGeZi NSFW-only wildcard list (domains format, "*." prefixes stripped by
// extractFeedDomain). Verified live 2026-12-26; mirrors verified 2026-12-31.
const ADULT_URLS = [
  "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/wildcard/nsfw-onlydomains.txt",
  "https://gitlab.com/hagezi/mirror/-/raw/main/dns-blocklists/wildcard/nsfw-onlydomains.txt",
  "https://codeberg.org/hagezi/mirror2/raw/branch/main/dns-blocklists/wildcard/nsfw-onlydomains.txt",
  "https://cdn.jsdelivr.net/gh/hagezi/dns-blocklists@latest/wildcard/nsfw-onlydomains.txt",
] as const;

const CURATED_ADS_SLICE = 70;
const CURATED_TRACKERS_SLICE = 65;
// v5 threat repartition: phishing and malware are separate categories with
// disjoint domains (phishing wins overlaps). Candidate reservoir sizes are
// larger than the validated caps so control-validation attrition (dead or
// control-blocked domains) still leaves a full category.
const PHISHING_CANDIDATES = 380;
const PHISHING_SAMPLE = 220;
const MALWARE_CANDIDATES = 420;
const MALWARE_SAMPLE = 300;
const ADULT_CANDIDATES = 240;
const ADULT_SAMPLE = 160;
const NRD_SAMPLE = 170;
const SAMPLE_MAX_AGE_MS = 24 * 3600 * 1000;
const FEED_BYTE_CAP = 4 * 1024 * 1024;
const SAMPLE_VALIDATION_CONCURRENCY = 4;
const FEED_FETCH_TIMEOUT_MS = 30_000;
const FEED_FALLBACK_BUDGET_MS = 90_000;

export const EXPECTED_CATEGORIES = [
  "ads",
  "trackers",
  "malware",
  "phishing",
  "adult",
  "nrd",
  "overblock1",
  "overblock2",
  "cname",
] as const;

export const CONTROL_URLS = [
  "https://cloudflare-dns.com/dns-query",
  "https://dns.google/dns-query",
];

export interface SampleSet {
  category: string;
  domains: string[];
  sources: Record<string, string>;
  rawCount: number;
  sourceDate: string;
  fetchedAt: Date;
}

/** Per-category minimum validated domains for a set to be usable. */
export const CATEGORY_MINIMUMS: Record<string, number> = {
  ads: 50,
  trackers: 50,
  malware: 100,
  phishing: 50,
  adult: 50,
  nrd: 30,
  overblock1: 15,
  overblock2: 15,
  cname: 5,
};

/** A previous category may be carried stale for at most this long. */
export const MAX_STALE_CARRY_MS = 7 * 24 * 3600 * 1000;

export interface MergeResult {
  sets: SampleSet[];
  freshCategories: string[];
  staleCategories: string[];
  /** Categories with no usable fresh or previous set — refresh must fail. */
  failures: string[];
}

/**
 * Merges a freshly built snapshot over the previous one without laundering
 * stale data under a new identity:
 *  - a built category below its minimum counts as failed, not as a refresh;
 *  - a failed category falls back to the previous set ONLY if that set meets
 *    the minimum and is within MAX_STALE_CARRY_MS, keeping its original
 *    fetchedAt and gaining an explicit "(stale …)" sourceDate marker;
 *  - with no usable previous set (e.g. fresh CI DB) the category is a
 *    failure and the caller must abort rather than persist a partial set;
 *  - malware_phish/malware_c2 legacy sub-splits follow their parent
 *    category's provenance (malware_phish mirrors phishing, malware_c2
 *    mirrors malware; fresh split with fresh parent, carried with carried,
 *    never mixed).
 */
export function mergeSampleSets(previous: SampleSet[], built: SampleSet[], now = new Date()): MergeResult {
  const prevByCat = new Map(previous.map((x) => [x.category, x]));
  const builtByCat = new Map(built.map((x) => [x.category, x]));
  const sets: SampleSet[] = [];
  const freshCategories: string[] = [];
  const staleCategories: string[] = [];
  const failures: string[] = [];

  const usable = (set: SampleSet | undefined, category: string): set is SampleSet =>
    !!set && set.domains.length >= (CATEGORY_MINIMUMS[category] ?? 1);

  for (const category of EXPECTED_CATEGORIES) {
    const fresh = builtByCat.get(category);
    if (usable(fresh, category)) {
      sets.push(fresh);
      freshCategories.push(category);
      continue;
    }
    const prev = prevByCat.get(category);
    const prevAgeMs = prev ? now.getTime() - prev.fetchedAt.getTime() : Number.POSITIVE_INFINITY;
    if (usable(prev, category) && prevAgeMs <= MAX_STALE_CARRY_MS) {
      const marker = `(stale — refresh failed ${now.toISOString().slice(0, 10)}, carried from ${prev.fetchedAt.toISOString().slice(0, 10)})`;
      sets.push({
        ...prev,
        sourceDate: prev.sourceDate.includes("(stale") ? prev.sourceDate : `${prev.sourceDate} ${marker}`,
      });
      staleCategories.push(category);
      continue;
    }
    failures.push(
      `${category}: built ${builtByCat.get(category)?.domains.length ?? 0} domains (min ${CATEGORY_MINIMUMS[category] ?? 1})` +
        (prev ? `, previous set ${prev.domains.length} domains aged ${Math.round(prevAgeMs / 3600000)}h is not carryable` : ", no previous set to fall back to"),
    );
  }

  // Legacy sub-splits share their parent category's provenance:
  // malware_phish mirrors the phishing category, malware_c2 the malware
  // category (kept so older detail consumers keep working under v5).
  for (const [sub, parent] of [["malware_phish", "phishing"], ["malware_c2", "malware"]] as const) {
    const splitSource = freshCategories.includes(parent)
      ? builtByCat
      : staleCategories.includes(parent)
        ? prevByCat
        : null;
    const set = splitSource?.get(sub);
    if (set && set.domains.length > 0) sets.push(set);
  }

  return { sets, freshCategories, staleCategories, failures };
}

/** Retries an async check with backoff; rethrows the last error. */
export async function retryWithBackoff<T>(
  fn: (attempt: number) => Promise<T>,
  attempts = 3,
  delaysMs: number[] = [2000, 6000],
  sleepFn: (ms: number) => Promise<void> = sleep,
): Promise<T> {
  let lastErr: unknown;
  for (let attempt = 1; attempt <= attempts; attempt++) {
    try {
      return await fn(attempt);
    } catch (e) {
      lastErr = e;
      if (attempt < attempts) await sleepFn(delaysMs[attempt - 1] ?? delaysMs[delaysMs.length - 1] ?? 1000);
    }
  }
  throw lastErr;
}

let sampleBuildsInFlight = 0;
let refreshInFlight: Promise<SampleSet[]> | null = null;

export function getSampleBuildsInFlight(): number {
  return sampleBuildsInFlight;
}

export function spreadSample(lines: string[], n: number): string[] {
  if (lines.length <= n) return [...lines];
  const step = lines.length / n;
  const out: string[] = [];
  for (let i = 0; i < n; i++) {
    const item = lines[Math.floor(i * step)];
    if (item !== undefined) out.push(item);
  }
  return out;
}

const DOMAIN_RE_SIMPLE = /^(?=.{4,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+(?:[a-z]{2,24}|xn--[a-z0-9-]{2,59})$/;

export function extractFeedDomain(line: string, format: "domains" | "hosts" | "urls"): string | null {
  const trimmed = line.trim();
  if (!trimmed || trimmed.startsWith("#") || trimmed.startsWith("!") || trimmed.startsWith("//")) return null;
  let candidate = "";
  if (format === "domains") {
    candidate = (trimmed.split(/\s+/)[0] ?? "").replace(/^\*\./, "");
  } else if (format === "hosts") {
    const parts = trimmed.split(/\s+/);
    if (parts.length >= 2 && (parts[0] === "0.0.0.0" || parts[0] === "127.0.0.1" || parts[0] === "::" || parts[0] === "::1")) {
      candidate = parts[1] ?? "";
    } else if (parts.length === 1) {
      candidate = parts[0] ?? "";
    }
  } else {
    try {
      candidate = new URL(trimmed).hostname;
    } catch {
      return null;
    }
  }
  const clean = candidate.toLowerCase().replace(/\.$/, "");
  if (!clean || clean === "localhost" || clean.startsWith("localhost.")) return null;
  return DOMAIN_RE_SIMPLE.test(clean) ? clean : null;
}

/**
 * Streams a feed with a byte cap and Vitter reservoir sampling.
 * For large feeds (> maxBytes) that support HTTP Range requests, picks a random
 * byte window across the file so alphabetically sorted feeds (like 18MB NRD)
 * are sampled uniformly across A–Z rather than biased to the beginning.
 */
const MAX_FEED_REDIRECTS = 3;

export type FeedResolveFn = (host: string) => Promise<string[]>;

export interface ValidatedFeedUrl {
  url: URL;
  hostname: string;
  /**
   * Validated public IPs to pin the connection to (empty for a public IP
   * literal, where there is nothing to rebind). Pinning closes the
   * check-then-fetch DNS-rebinding gap on every hop, initial URL included.
   */
  pinnedIps: string[];
}

/**
 * Validates one feed URL (the initial URL or a single redirect hop):
 * https only, no embedded credentials, standard port, no local/internal
 * hostname, literal IPs must be public, and a hostname must resolve ONLY
 * to public addresses (any private/loopback/link-local/metadata/reserved
 * answer refuses the hop — via resolveSafeHost, the same rules as custom
 * DoH/DoT endpoints). Throws a plain Error; feed failures are internal
 * (logged / category skipped), never client-facing.
 */
export async function validateFeedUrl(rawUrl: string, resolveFn?: FeedResolveFn): Promise<ValidatedFeedUrl> {
  let parsed: URL;
  try {
    parsed = new URL(rawUrl);
  } catch {
    throw new Error("feed URL is not a valid URL — refused");
  }
  if (parsed.protocol !== "https:") {
    throw new Error(`feed redirect to non-https URL refused: ${parsed.protocol}//${parsed.host}`);
  }
  if (parsed.username || parsed.password) {
    throw new Error(`feed URL with embedded credentials refused: ${parsed.host}`);
  }
  if (parsed.port !== "" && parsed.port !== "443") {
    throw new Error(`feed URL on non-standard port refused: ${parsed.host}`);
  }
  const hostname = parsed.hostname.toLowerCase().replace(/\.$/, "").replace(/^\[|\]$/g, "");
  if (!hostname) throw new Error("feed URL has no host — refused");
  if (isIpLiteral(hostname)) {
    if (ipBlocked(hostname, true)) {
      throw new Error(`feed URL on a private/loopback/link-local/reserved IP refused: ${hostname}`);
    }
    return { url: parsed, hostname, pinnedIps: [] };
  }
  let pinnedIps: string[];
  try {
    pinnedIps = await resolveSafeHost(hostname, resolveFn);
    // Defense-in-depth re-check: reject any CGNAT/benchmarking/reserved IP.
    if (pinnedIps.some((ip) => ipBlocked(ip, true))) {
      throw new Error("feed host resolves to a reserved/private address — not allowed");
    }
  } catch (e) {
    // resolveSafeHost's message names the host but never a resolved IP.
    throw new Error(`feed host validation failed for ${hostname}: ${e instanceof Error ? e.message : String(e)}`);
  }
  return { url: parsed, hostname, pinnedIps };
}

/**
 * Fetches one validated hop, pinned to a validated IP when there is one
 * (Host header + TLS SNI keep the original hostname, as in dns/doh.ts).
 * Validated IPs are tried in order on network errors only; an HTTP
 * response (including a redirect) is returned as-is.
 */
async function fetchFeedHop(
  target: ValidatedFeedUrl,
  init: RequestInit,
  fetchFn: typeof fetch,
): Promise<Response> {
  if (target.pinnedIps.length === 0) {
    return fetchFn(target.url.toString(), { ...init, redirect: "manual" });
  }
  let lastErr: unknown;
  for (const ip of target.pinnedIps) {
    const pinned = buildPinnedRequest(target.url.toString(), ip);
    const headers = new Headers(init.headers);
    headers.set("host", pinned.hostHeader);
    try {
      return await fetchFn(pinned.url, {
        ...init,
        headers,
        redirect: "manual",
        // Bun fetch extension (verified in dns/doh.ts): SNI/cert name stays
        // the validated hostname while TCP connects to the pinned IP.
        tls: { serverName: pinned.serverName },
      } as RequestInit);
    } catch (e) {
      lastErr = e;
      if (init.signal?.aborted) throw e; // caller timeout: do not retry other IPs
    }
  }
  throw lastErr;
}

/**
 * Feed fetch with capped redirects where EVERY hop (initial URL included)
 * is re-validated and IP-pinned via validateFeedUrl: a feed (or a
 * compromised feed host) must not bounce us to http://, a non-standard
 * port, or a host resolving to an internal/metadata address. Cross-host
 * https redirects to public hosts (CDNs) are allowed; downgrade is not.
 */
export async function fetchFeedWithSafeRedirects(
  url: string,
  init: RequestInit,
  fetchFn: typeof fetch = fetch,
  opts: { resolveFn?: FeedResolveFn } = {},
): Promise<Response> {
  let current = url;
  for (let hop = 0; ; hop++) {
    const target = await validateFeedUrl(current, opts.resolveFn);
    const res = await fetchFeedHop(target, init, fetchFn);
    if (res.status < 300 || res.status >= 400) return res;
    const location = res.headers.get("location");
    try {
      await res.body?.cancel();
    } catch { /* ignore */ }
    if (!location) throw new Error(`feed HTTP ${res.status} redirect without Location`);
    if (hop >= MAX_FEED_REDIRECTS) throw new Error(`feed exceeded ${MAX_FEED_REDIRECTS} redirects`);
    current = new URL(location, current).toString();
  }
}

export async function fetchReservoirSample(
  url: string,
  format: "domains" | "hosts" | "urls",
  k: number,
  maxBytes = FEED_BYTE_CAP,
): Promise<{ domains: string[]; rawSeen: number }> {
  const fetchWithTimer = async (init: RequestInit): Promise<Response> => {
    const ctrl = new AbortController();
    const timer = setTimeout(() => ctrl.abort(), FEED_FETCH_TIMEOUT_MS);
    try {
      return await fetchFeedWithSafeRedirects(url, { ...init, signal: ctrl.signal });
    } finally {
      clearTimeout(timer);
    }
  };
  let headers: Record<string, string> = { "Accept-Encoding": "identity" };
  let usedRange = false;
  try {
    const head = await fetchWithTimer({ method: "HEAD", headers: { "Accept-Encoding": "identity" } });
    const totalBytes = Number(head.headers.get("content-length"));
    const acceptsRanges = (head.headers.get("accept-ranges") ?? "").toLowerCase().includes("bytes");
    // Range windows are only valid on identity-encoded bodies: when the
    // response is gzip/br encoded, content-length counts compressed bytes
    // and a mid-stream slice cannot be decompressed (ZlibError). Sending
    // Accept-Encoding: identity avoids forced compression on GitHub/GitLab.
    const encoded = (head.headers.get("content-encoding") ?? "identity").toLowerCase() !== "identity";
    if (!encoded && acceptsRanges && Number.isFinite(totalBytes) && totalBytes > maxBytes) {
      const start = Math.floor(Math.random() * (totalBytes - maxBytes));
      const end = Math.min(totalBytes - 1, start + maxBytes - 1);
      headers = { "Accept-Encoding": "identity", Range: `bytes=${start}-${end}` };
      usedRange = true;
    }
  } catch { /* fall back to standard GET */ }

  const ctrl = new AbortController();
  const timer = setTimeout(() => ctrl.abort(), FEED_FETCH_TIMEOUT_MS);
  try {
    const res = await fetchFeedWithSafeRedirects(url, { signal: ctrl.signal, headers });
    if (!res.ok) throw new Error(`feed HTTP ${res.status}`);
    if (!res.body) return { domains: [], rawSeen: 0 };
    const isPartial = usedRange && res.status === 206;

    const reservoir: string[] = [];
    const seen = new Set<string>();
    let rawSeen = 0;

    const consider = (line: string) => {
      const domain = extractFeedDomain(line, format);
      if (!domain || seen.has(domain)) return;
      seen.add(domain);
      rawSeen++;
      if (reservoir.length < k) {
        reservoir.push(domain);
      } else {
        const j = Math.floor(Math.random() * rawSeen);
        if (j < k) reservoir[j] = domain;
      }
    };

    const reader = res.body.getReader();
    const decoder = new TextDecoder();
    let bytesRead = 0;
    let leftover = "";
    let truncated = false;
    let skipFirstLine = isPartial;

    try {
      for (;;) {
        const { value, done } = await reader.read();
        if (done) break;
        if (!value) continue;
        bytesRead += value.byteLength;
        const text = leftover + decoder.decode(value, { stream: true });
        const lines = text.split(/\r?\n/);
        leftover = lines.pop() ?? "";
        for (const line of lines) {
          if (skipFirstLine) {
            skipFirstLine = false;
            continue;
          }
          consider(line);
        }
        if (bytesRead >= maxBytes) {
          truncated = true;
          try {
            await reader.cancel();
          } catch { /* ignore */ }
          break;
        }
      }
      // Only consider leftover if we reached natural EOF (not a mid-line byte cut)
      if (!truncated && !isPartial && leftover) consider(leftover);
    } finally {
      reader.releaseLock();
    }

    return { domains: reservoir, rawSeen };
  } finally {
    clearTimeout(timer);
  }
}

/**
 * Fetches the first healthy, non-empty feed from an ordered list of mirrors
 * (e.g., GitHub -> GitLab -> Codeberg -> jsDelivr).
 */
export async function fetchReservoirSampleWithFallback(
  urls: readonly string[],
  format: "domains" | "hosts" | "urls",
  k: number,
  maxBytes = FEED_BYTE_CAP,
  fetcher: typeof fetchReservoirSample = fetchReservoirSample,
  budgetMs = FEED_FALLBACK_BUDGET_MS,
): Promise<{ domains: string[]; rawSeen: number; url: string }> {
  if (urls.length === 0) throw new Error("No feed URLs configured");
  const failures: string[] = [];
  const startedAt = Date.now();
  for (let i = 0; i < urls.length; i++) {
    if (i > 0 && Date.now() - startedAt >= budgetMs) {
      failures.push(`budget exhausted after ${Math.round((Date.now() - startedAt) / 1000)}s (skipped ${urls.length - i} remaining mirror(s))`);
      break;
    }
    const url = urls[i]!;
    try {
      const r = await fetcher(url, format, k, maxBytes);
      if (r.domains.length > 0) {
        if (i > 0) console.log(`[samples] used fallback mirror: ${url}`);
        return { ...r, url };
      }
      failures.push(`${url}: empty feed`);
      console.warn(`[samples] empty feed from ${url}; trying next mirror`);
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      failures.push(`${url}: ${msg}`);
      if (i + 1 < urls.length) {
        console.warn(`[samples] feed failed (${url}: ${msg}); trying next mirror`);
      }
    }
  }
  throw new Error(`All feed mirrors failed (${failures.join("; ")})`);
}

export async function validateTagged(
  candidates: Array<{ domain: string; source: string }>,
): Promise<Array<{ domain: string; source: string }>> {
  const seen = new Set<string>();
  const unique: Array<{ domain: string; source: string }> = [];
  for (const c of candidates) {
    const d = c.domain.toLowerCase().replace(/\.$/, "");
    if (!d || seen.has(d)) continue;
    seen.add(d);
    unique.push({ domain: d, source: c.source });
  }
  const results = await pooled(unique, SAMPLE_VALIDATION_CONCURRENCY, async (c) => {
    const checks = await Promise.all(
      CONTROL_URLS.map(async (u) => {
        try {
          return hasRealA(await dohQuery(u, c.domain));
        } catch {
          return false;
        }
      }),
    );
    return checks.every(Boolean) ? c : null;
  });
  return results.filter((x): x is { domain: string; source: string } => x !== null);
}

export async function validateWithControls(domains: string[]): Promise<string[]> {
  const validated = await validateTagged(domains.map((domain) => ({ domain, source: "custom" })));
  return validated.map((v) => v.domain);
}

async function validateCnameCloaksTagged(
  candidates: Array<{ domain: string; source: string }>,
): Promise<Array<{ domain: string; source: string }>> {
  const results = await pooled(candidates, SAMPLE_VALIDATION_CONCURRENCY, async (c) => {
    const checks = await Promise.all(
      CONTROL_URLS.map(async (u) => {
        try {
          const [aAns, cAns] = await Promise.all([dohQuery(u, c.domain, "A"), dohQuery(u, c.domain, "CNAME")]);
          if (!hasRealA(aAns)) return false;
          return cAns.cnames.some((cn) => {
            const lower = cn.toLowerCase();
            return CNAME_TRACKER_TARGETS.some((t) => lower === t || lower.endsWith(`.${t}`));
          });
        } catch {
          return false;
        }
      }),
    );
    return checks.every(Boolean) ? c : null;
  });
  return results.filter((x): x is { domain: string; source: string } => x !== null);
}

function encodeDomainsJson(domains: string[], sources: Record<string, string>): string {
  return JSON.stringify({ domains, sources });
}

function decodeDomainsJson(raw: string): { domains: string[]; sources: Record<string, string> } {
  try {
    const parsed = JSON.parse(raw) as unknown;
    if (Array.isArray(parsed)) {
      return { domains: parsed.filter((x): x is string => typeof x === "string"), sources: {} };
    }
    if (parsed && typeof parsed === "object" && Array.isArray((parsed as { domains?: unknown }).domains)) {
      const obj = parsed as { domains: unknown[]; sources?: Record<string, unknown> };
      const domains = obj.domains.filter((x): x is string => typeof x === "string");
      const sources: Record<string, string> = {};
      if (obj.sources && typeof obj.sources === "object") {
        for (const [k, v] of Object.entries(obj.sources)) {
          if (typeof v === "string") sources[k] = v;
        }
      }
      return { domains, sources };
    }
  } catch { /* fall through */ }
  return { domains: [], sources: {} };
}

export function sampleSetId(sets: SampleSet[]): string {
  if (sets.length === 0) return "";
  const latest = sets.reduce((m, s) => Math.max(m, s.fetchedAt.getTime()), 0);
  if (latest === 0) return "";
  // Second-level granularity avoids same-minute snapshot ID collisions
  return `ss-${new Date(latest).toISOString().slice(0, 19).replace("T", "-")}`;
}

async function currentSampleSetId(db: AppDb): Promise<string> {
  const rows = await db.select().from(schema.sampleState).where(eq(schema.sampleState.id, 1)).limit(1);
  return rows[0]?.currentSetId ?? "";
}

async function loadSnapshot(db: AppDb, setId: string): Promise<SampleSet[] | null> {
  if (!setId) return null;
  const rows = await db.select().from(schema.sampleSnapshots).where(eq(schema.sampleSnapshots.setId, setId));
  if (rows.length === 0) return null;
  return rows.map((r) => {
    const { domains, sources } = decodeDomainsJson(r.domainsJson);
    return { category: r.category, domains, sources, rawCount: r.rawCount, sourceDate: r.sourceDate, fetchedAt: r.fetchedAt };
  });
}

async function loadLegacySamples(db: AppDb): Promise<SampleSet[]> {
  const rows = await db.select().from(schema.samples);
  return rows.map((r) => {
    const { domains, sources } = decodeDomainsJson(r.domainsJson);
    return { category: r.category, domains, sources, rawCount: r.rawCount, sourceDate: r.sourceDate, fetchedAt: r.fetchedAt };
  });
}

export async function assertControlsHealthy(): Promise<void> {
  // 3 attempts with backoff: a single control blip must not abort the whole
  // refresh (in CI there is no previous set to fall back to).
  await retryWithBackoff(async (attempt) => {
    const results = await Promise.all(
      CONTROL_URLS.map(async (u) => {
        try {
          return hasRealA(await dohQuery(u, PROBE_DOMAIN));
        } catch {
          return false;
        }
      }),
    );
    if (results.some((ok) => !ok)) {
      if (attempt < 3) {
        console.warn(`[samples] validation control unreachable (attempt ${attempt}/3), retrying…`);
      }
      throw new ClientError(
        "Sample refresh aborted: one of the validation controls (Cloudflare / Google unfiltered) is unreachable after 3 attempts, so new samples cannot be validated. The previous sample set is unchanged.",
      );
    }
  });
}

async function buildSamples(): Promise<SampleSet[]> {
  const today = new Date().toISOString().slice(0, 10);
  const builtAt = new Date();
  const sets: SampleSet[] = [];

  const pushTagged = (
    category: string,
    rawCount: number,
    validated: Array<{ domain: string; source: string }>,
    sourceDate: string,
  ) => {
    const domains = validated.map((v) => v.domain);
    const sources: Record<string, string> = {};
    for (const v of validated) sources[v.domain] = v.source;
    sets.push({ category, domains, sources, rawCount, sourceDate, fetchedAt: builtAt });
  };

  const pushCurated = async (category: string, list: string[], sourceDate: string) => {
    const validated = await validateTagged(list.map((d) => ({ domain: d, source: "curated" })));
    pushTagged(category, list.length, validated, sourceDate);
  };

  const feedCandidates = async (
    url: string,
    format: "domains" | "hosts" | "urls",
    source: string,
    n: number,
  ): Promise<Array<{ domain: string; source: string }>> => {
    try {
      const r = await fetchReservoirSample(url, format, n);
      return r.domains.map((d) => ({ domain: d, source }));
    } catch {
      return [];
    }
  };

  const [d3wardAll, wsbCandidates, firebogAdguard, pglYoyo, stevenBlack, firebogEasyPrivacy, oisdSmall] =
    await Promise.all([
      feedCandidates(D3WARD_URL, "hosts", "d3ward", 140),
      feedCandidates(WSB_URL, "hosts", "windowsspyblocker", 120),
      feedCandidates(FIREBOG_ADGUARD_URL, "domains", "firebog-adguard", 120),
      feedCandidates(PGL_YOYO_URL, "domains", "pgl-yoyo", 80),
      feedCandidates(STEVENBLACK_URL, "hosts", "stevenblack", 100),
      feedCandidates(FIREBOG_EASYPRIVACY_URL, "domains", "firebog-easyprivacy", 130),
      feedCandidates(OISD_SMALL_URL, "domains", "oisd-small", 90),
    ]);

  // Split multi-purpose feeds disjointly between ads and trackers so identical
  // domains are never double-counted across both Privacy-track categories.
  const d3Shuffled = shuffle(d3wardAll);
  const halfD3 = Math.ceil(d3Shuffled.length / 2);
  const d3ForAds = d3Shuffled.slice(0, halfD3);
  const d3ForTrackers = d3Shuffled.slice(halfD3);

  const sbShuffled = shuffle(stevenBlack);
  const halfSb = Math.ceil(sbShuffled.length / 2);
  const sbForAds = sbShuffled.slice(0, halfSb);
  const sbForTrackers = sbShuffled.slice(halfSb);

  const curatedAds = shuffle(ADS_DOMAINS).slice(0, CURATED_ADS_SLICE);
  const curatedTrackers = shuffle(TRACKER_DOMAINS).slice(0, CURATED_TRACKERS_SLICE);

  const adsExtra = shuffle([...d3ForAds, ...firebogAdguard, ...pglYoyo, ...sbForAds]).slice(0, 140);
  const adsDomainSet = new Set([...curatedAds, ...adsExtra.map((x) => x.domain)]);
  const trackersExtra = shuffle([...d3ForTrackers, ...wsbCandidates, ...firebogEasyPrivacy, ...oisdSmall, ...sbForTrackers])
    .filter((x) => !adsDomainSet.has(x.domain))
    .slice(0, 140);

  const pushAugmented = async (
    category: string,
    list: string[],
    extra: Array<{ domain: string; source: string }>,
  ) => {
    const candidates = shuffle([...list.map((d) => ({ domain: d, source: "curated" })), ...extra]);
    const validated = await validateTagged(candidates);
    pushTagged(category, candidates.length, validated, `random sample (${today})`);
  };

  // Each category builds in isolation: one failing category must not abort
  // the others (mergeSampleSets decides carry-stale vs fail).
  const buildCategory = async (category: string, fn: () => Promise<void>) => {
    try {
      await fn();
    } catch (e) {
      console.warn(`[samples] category ${category} failed to build: ${e instanceof Error ? e.message : String(e)}`);
    }
  };
  const coreValidationTasks = [
    buildCategory("ads", () => pushAugmented("ads", curatedAds, adsExtra)),
    buildCategory("trackers", () => pushAugmented("trackers", curatedTrackers, trackersExtra)),
    buildCategory("overblock1", () => pushCurated("overblock1", shuffle(OVERBLOCK_TIER1), "curated list")),
    buildCategory("overblock2", () => pushCurated("overblock2", shuffle(OVERBLOCK_TIER2), "curated list")),
    buildCategory("cname", async () => {
      const validated = await validateCnameCloaksTagged(
        shuffle(CNAME_CANDIDATES).map((d) => ({ domain: d, source: "curated" })),
      );
      pushTagged("cname", CNAME_CANDIDATES.length, validated, "curated list");
    }),
  ];

  // v5 threat repartition: phishing = phishing-db + OpenPhish + URLhaus
  // mirror; malware = CERT.PL + blocklist-malware. The two categories are
  // deduped disjointly with phishing winning overlaps, so a domain is never
  // double-counted across the threats track's two largest weights.
  // Control validation (validateTagged: BOTH unfiltered controls must
  // return a real A record) applies to both, so phishing domains that a
  // control already blocks are excluded — the category is, by construction,
  // "phishing domains the controls resolve", and a filtering resolver earns
  // credit only for blocking beyond the controls.
  const threatFeeds: Array<{
    category: "phishing" | "malware";
    url: string;
    format: "domains" | "hosts" | "urls";
    count: number;
    source: string;
  }> = [
    { category: "phishing", url: PHISHING_URL, format: "domains", count: 160, source: "phishing-db" },
    { category: "phishing", url: OPENPHISH_URL, format: "urls", count: 80, source: "openphish" },
    { category: "phishing", url: URLHAUS_URL, format: "domains", count: 140, source: "urlhaus" },
    { category: "malware", url: CERTPL_URL, format: "domains", count: 160, source: "cert-pl" },
    { category: "malware", url: C2_HOSTS_URL, format: "hosts", count: 260, source: "blocklist-malware" },
  ];
  const threatCandidates: Record<"phishing" | "malware", Array<{ domain: string; source: string }>> = {
    phishing: [],
    malware: [],
  };
  const threatRawCount: Record<"phishing" | "malware", number> = { phishing: 0, malware: 0 };
  const threatResults = await Promise.all(
    threatFeeds.map(async (feed) => {
      try {
        const r = await fetchReservoirSample(feed.url, feed.format, feed.count);
        return { feed, r };
      } catch {
        return null;
      }
    }),
  );
  for (const item of threatResults) {
    if (!item) continue;
    threatRawCount[item.feed.category] += item.r.rawSeen;
    for (const d of item.r.domains) {
      threatCandidates[item.feed.category].push({ domain: d, source: item.feed.source });
    }
  }

  const dedupeTagged = (list: Array<{ domain: string; source: string }>) => {
    const seen = new Set<string>();
    const out: Array<{ domain: string; source: string }> = [];
    for (const c of list) {
      if (seen.has(c.domain)) continue;
      seen.add(c.domain);
      out.push(c);
    }
    return out;
  };
  const phishingCandidates = dedupeTagged(threatCandidates.phishing).slice(0, PHISHING_CANDIDATES);
  const phishingDomainSet = new Set(phishingCandidates.map((c) => c.domain));
  const malwareCandidates = dedupeTagged(threatCandidates.malware)
    .filter((c) => !phishingDomainSet.has(c.domain))
    .slice(0, MALWARE_CANDIDATES);

  const buildThreatCategory = async (
    category: "phishing" | "malware",
    candidates: Array<{ domain: string; source: string }>,
    cap: number,
    legacySplit: string,
  ) => {
    if (candidates.length === 0) return;
    try {
      const validated = shuffle(await validateTagged(candidates)).slice(0, cap);
      if (validated.length > 0) {
        pushTagged(category, threatRawCount[category], validated, today);
        // Legacy detail split mirrors the full category under v5.
        pushTagged(legacySplit, threatRawCount[category], validated, today);
      }
    } catch (e) {
      console.warn(`[samples] category ${category} failed to build: ${e instanceof Error ? e.message : String(e)}`);
    }
  };
  await Promise.all([
    ...coreValidationTasks,
    buildThreatCategory("phishing", phishingCandidates, PHISHING_SAMPLE, "malware_phish"),
    buildThreatCategory("malware", malwareCandidates, MALWARE_SAMPLE, "malware_c2"),
    (async () => {
      // Adult content (family track): HaGeZi NSFW-only wildcard list, reservoir
      // 240 candidates, control-validated like every other category, capped at
      // 160 validated domains so the family suite stays comparable in size.
      try {
        const r = await fetchReservoirSampleWithFallback(ADULT_URLS, "domains", ADULT_CANDIDATES);
        const candidates = r.domains.map((d) => ({ domain: d, source: "hagezi-nsfw" }));
        if (candidates.length > 0) {
          const validated = shuffle(await validateTagged(candidates)).slice(0, ADULT_SAMPLE);
          pushTagged("adult", r.rawSeen, validated, today);
        }
      } catch (e) {
        console.warn(`[samples] category adult failed to build: ${e instanceof Error ? e.message : String(e)}`);
      }
    })(),
    (async () => {
      try {
        const r = await fetchReservoirSampleWithFallback(NRD_URLS, "domains", NRD_SAMPLE);
        const candidates = r.domains.map((d) => ({ domain: d, source: "hagezi-nrd7" }));
        if (candidates.length > 0) {
          const validated = await validateTagged(candidates);
          pushTagged("nrd", r.rawSeen, validated, today);
        }
      } catch (e) {
        console.warn(`[samples] category nrd failed to build: ${e instanceof Error ? e.message : String(e)}`);
      }
    })(),
  ]);

  return sets;
}

/**
 * Builds and atomically persists a new immutable sample snapshot.
 * Deduplicates concurrent refresh calls via a shared in-flight promise.
 */
export async function refreshSampleSets(db: AppDb): Promise<SampleSet[]> {
  if (refreshInFlight) return refreshInFlight;
  refreshInFlight = (async () => {
    let incremented = false;
    try {
      await assertControlsHealthy();
      sampleBuildsInFlight++;
      incremented = true;
      const built = await buildSamples();
      const previous = (await loadSnapshot(db, await currentSampleSetId(db))) ?? (await loadLegacySamples(db));
      const merged = mergeSampleSets(previous, built);
      if (merged.failures.length > 0) {
        throw new ClientError(
          `Sample refresh produced an incomplete snapshot (${merged.failures.join("; ")}). ` +
            (previous.length > 0
              ? "The previous sample set is unchanged."
              : "No previous sample set exists to fall back to (fresh database) — check feed/control reachability and retry."),
        );
      }
      if (merged.freshCategories.length === 0) {
        throw new ClientError(
          "Sample refresh refreshed no category (all feeds/validation failed); the previous sample set is unchanged.",
        );
      }
      if (merged.staleCategories.length > 0) {
        console.warn(
          `[samples] carrying stale categories from previous set (marked stale in provenance): ${merged.staleCategories.join(", ")}`,
        );
      }
      const sets = merged.sets;
      // New set ID derives from the fresh categories only; carried categories
      // keep their original fetchedAt so their age stays visible.
      const setId = sampleSetId(sets.filter((x) => merged.freshCategories.includes(x.category)));

      db.transaction((tx) => {
        for (const s of sets) {
          tx.insert(schema.sampleSnapshots)
            .values({
              setId,
              category: s.category,
              domainsJson: encodeDomainsJson(s.domains, s.sources ?? {}),
              rawCount: s.rawCount,
              sourceDate: s.sourceDate,
              fetchedAt: s.fetchedAt,
            })
            .onConflictDoNothing()
            .run();
        }
        tx.insert(schema.sampleState)
          .values({ id: 1, currentSetId: setId, updatedAt: new Date() })
          .onConflictDoUpdate({
            target: schema.sampleState.id,
            set: { currentSetId: setId, updatedAt: new Date() },
          })
          .run();
        for (const s of sets) {
          const row = {
            category: s.category,
            domainsJson: encodeDomainsJson(s.domains, s.sources ?? {}),
            rawCount: s.rawCount,
            sourceDate: s.sourceDate,
            fetchedAt: s.fetchedAt,
          };
          tx.insert(schema.samples)
            .values(row)
            .onConflictDoUpdate({ target: schema.samples.category, set: row })
            .run();
        }
      });

      return sets.map((s) => ({ ...s }));
    } finally {
      if (incremented) sampleBuildsInFlight--;
      refreshInFlight = null;
    }
  })();
  return refreshInFlight;
}

export async function getSamples(db: AppDb, force: boolean, pinnedSetId?: string): Promise<SampleSet[]> {
  if (pinnedSetId) {
    const pinned = await loadSnapshot(db, pinnedSetId);
    if (pinned && pinned.length > 0) return pinned;
  }
  const currentId = await currentSampleSetId(db);
  const current = (await loadSnapshot(db, currentId)) ?? (await loadLegacySamples(db));
  const have = new Set(current.map((s) => s.category));
  const count = (c: string) => current.find((s) => s.category === c)?.domains.length ?? 0;
  const meetsMinimums = EXPECTED_CATEGORIES.every((c) => count(c) >= (CATEGORY_MINIMUMS[c] ?? 1));
  const fresh =
    EXPECTED_CATEGORIES.every((c) => have.has(c)) &&
    meetsMinimums &&
    current.every((s) => Date.now() - s.fetchedAt.getTime() < SAMPLE_MAX_AGE_MS);

  if (fresh && !force) return current;
  if (force) return refreshSampleSets(db);
  try {
    return await refreshSampleSets(db);
  } catch (e) {
    if (current.length > 0) return current;
    throw e;
  }
}

/**
 * Returns existing cached samples without triggering a slow network rebuild
 * on initial page load if no samples exist yet.
 */
export async function getCachedSamples(db: AppDb): Promise<SampleSet[]> {
  const currentId = await currentSampleSetId(db);
  return (await loadSnapshot(db, currentId)) ?? (await loadLegacySamples(db));
}

export async function lastSampleRefreshAt(db: AppDb): Promise<number> {
  const rows = await db.select().from(schema.sampleState).where(eq(schema.sampleState.id, 1)).limit(1);
  return rows[0]?.updatedAt.getTime() ?? 0;
}
