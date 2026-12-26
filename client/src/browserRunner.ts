import { z } from "zod";
import {
  runSchema,
  type CustomProvider,
  type DetailEntry,
  type DiffCategory,
  type DomainLookupResult,
  type Job,
  type PrivacyCheckResult,
  type Provider,
  type Run,
  type RunDetail,
} from "../../shared/types";
import {
  base64UrlEncode,
  encodeQuery,
  hasRealA,
  parseResponse,
  type DnsAnswer,
} from "../../shared/dnsWire";
import {
  classify,
  computeScore,
  dnssecLevelFromProbes,
  DNSSEC_INVALID,
  DNSSEC_VALID,
  SCORE_GATES_BROWSER,
  SCORE_GATES_QUICK,
  SCORING_VERSION,
  scoredErrorRate,
  trackForScope,
  type DnssecProbeCounts,
} from "../../shared/scoring";

const LS_RUNS_KEY = "dns-test:browser-runs:v1";
const LS_DETAILS_KEY = "dns-test:browser-details:v1";
const LS_CUSTOMS_KEY = "dns-test:browser-customs:v1";
const LS_PROXY_KEY = "dns-test:cors-proxy:v1";

export function getCorsProxyUrl(): string {
  try {
    return localStorage.getItem(LS_PROXY_KEY) ?? "";
  } catch {
    return "";
  }
}

export function setCorsProxyUrl(url: string): void {
  try {
    const clean = url.trim().replace(/\/+$/, "");
    if (!clean) localStorage.removeItem(LS_PROXY_KEY);
    else localStorage.setItem(LS_PROXY_KEY, clean);
  } catch { /* ignore */ }
}

/* ------------------------------------------------------------------ */
/* Curated browser-run test sets (fast, high-signal, zero-CORS feeds)  */
/* ------------------------------------------------------------------ */

const BROWSER_ADS = [
  "ad.doubleclick.net", "pagead2.googlesyndication.com", "ads.pubmatic.com", "trc.taboola.com",
  "ads.outbrain.com", "securepubads.g.doubleclick.net", "adservice.google.com", "ads.yahoo.com",
  "ads.reddit.com", "ads.tiktok.com", "ads.pinterest.com", "adnxs.com", "adsrvr.org",
  "ads.criteo.com", "static.criteo.net", "ib.adnxs.com", "s.moatads.com", "adsafeprotected.com",
  "a.adsafeprotected.com", "amazon-adsystem.com", "aax.amazon-adsystem.com", "ads.adform.com",
  "ads.yieldmo.com", "ads.sharethrough.com", "ads.gumgum.com", "ads.triplelift.com",
  "as.casalemedia.com", "ads.sovrn.com", "ads.33across.com", "ads.bidswitch.net",
  "ads.indexww.com", "ads.openx.net", "ads.lijit.com", "ads.magnite.com",
  "www.googleadservices.com", "tpc.googlesyndication.com", "adclick.g.doubleclick.net",
  "ads.bing.com", "ads.linkedin.com", "bs.serving-sys.com", "ads.media.net",
  "ads.stickyadstv.com", "ads.undertone.com", "pagead2.googleadservices.com",
  "www.googletagservices.com", "cm.g.doubleclick.net", "pubads.g.doubleclick.net",
  "gum.criteo.com", "fastlane.rubiconproject.com", "pixel.rubiconproject.com",
  "hbopenbid.pubmatic.com", "btloader.com", "ap.lijit.com",
];

const BROWSER_TRACKERS = [
  "www.google-analytics.com", "connect.facebook.net", "sb.scorecardresearch.com", "script.hotjar.com",
  "edge.fullstory.com", "static.ads-twitter.com", "analytics.tiktok.com", "bat.bing.com",
  "px.ads.linkedin.com", "tags.tiqcdn.com", "cdn.segment.com", "api.mixpanel.com", "mc.yandex.ru",
  "api.amplitude.com", "cdn.amplitude.com", "js.hs-analytics.net", "track.hubspot.com",
  "www.clarity.ms", "scripts.clarity.ms", "c.clarity.ms", "cdn.heapanalytics.com",
  "cdn.logrocket.io", "r.logrocket.io", "cdn.smartlook.com", "cdn.mouseflow.com",
  "cdn.luckyorange.com", "static.crazyegg.com", "cdn.quantserve.com", "pixel.quantserve.com",
  "analytics.twitter.com", "ct.pinterest.com", "tr.snapchat.com", "sc-static.net",
  "analytics.snapchat.com", "bat.r.msn.com", "api.segment.io", "bam.nr-data.net",
  "js-agent.newrelic.com", "sessions.bugsnag.com", "notify.bugsnag.com",
  "www.googletagmanager.com", "ssl.google-analytics.com", "analytics.google.com",
  "graph.facebook.com", "snap.licdn.com", "rs.fullstory.com", "insights.hotjar.com",
  "cdn.mxpnl.com", "js.hsforms.net", "cdn.optimizely.com", "cdn.branch.io",
  "cdn.pendo.io", "browser-intake-datadoghq.com",
];

// Persistent, well-known test / sinkhole / malware-test domains that stay resolvable on controls
const BROWSER_MALWARE = [
  "malware.testcategory.com", "phishing.testcategory.com", "eicar.org", "www.eicar.org",
  "testsafebrowsing.appspot.com", "ianfette.org", "amtso.org", "www.amtso.org",
  "wicar.org", "www.wicar.org", "testmalware.com", "phish.test.quad9.net",
  "badssl.com", "expired.badssl.com", "wrong.host.badssl.com", "self-signed.badssl.com",
];

const BROWSER_OVERBLOCK1 = [
  "github.com", "apple.com", "icloud.com", "login.microsoftonline.com", "accounts.google.com",
  "stripe.com", "paypal.com", "amazon.com", "netflix.com", "spotify.com", "zoom.us", "slack.com",
  "dropbox.com", "en.wikipedia.org", "openai.com", "whatsapp.com", "cdn.jsdelivr.net",
  "registry.npmjs.org", "pypi.org", "outlook.office365.com",
];

const BROWSER_OVERBLOCK2 = [
  "s.youtube.com", "t.co", "bit.ly", "lnkd.in", "dl.google.com", "update.googleapis.com",
  "play.googleapis.com", "apps.apple.com", "support.apple.com", "status.slack.com",
  "amzn.to", "youtu.be", "wa.me", "ocsp.digicert.com", "sentry.io",
];

const LATENCY_CACHED_NAMES = [
  "google.com", "youtube.com", "facebook.com", "amazon.com",
  "netflix.com", "wikipedia.org", "github.com", "cloudflare.com",
];
const LATENCY_UNCACHED_ZONES = ["ietf.org", "w3.org", "mozilla.org", "apache.org", "kernel.org", "debian.org"];
const CONTROL_KEYS = new Set(["cloudflare", "google", "quad9-unfiltered", "controld-p0", "controld-uncensored"]);

/* ------------------------------------------------------------------ */
/* Browser DoH fetch                                                   */
/* ------------------------------------------------------------------ */

function sleep(ms: number): Promise<void> {
  return new Promise((r) => setTimeout(r, ms));
}

async function fetchWithTimeout(url: string, init: RequestInit, ms = 6000): Promise<Response> {
  const ctrl = new AbortController();
  const t = setTimeout(() => ctrl.abort(), ms);
  try {
    return await fetch(url, { ...init, signal: ctrl.signal });
  } finally {
    clearTimeout(t);
  }
}

type BrowserTransport = "wire-get" | "json-get" | "proxy-post";
const transportCache = new Map<string, BrowserTransport>();

async function attemptDohOnce(
  url: string,
  domain: string,
  qtype: number,
  nsid: boolean,
  mode: BrowserTransport,
): Promise<DnsAnswer> {
  const proxy = getCorsProxyUrl();
  const targetUrl = proxy ? `${proxy}?target=${encodeURIComponent(url)}` : url;
  const sep = targetUrl.includes("?") ? "&" : "?";

  if (mode === "wire-get") {
    // CORS-simple GET request: NO custom headers -> ZERO OPTIONS preflight!
    // Unlocks Quad9, DNS4EU, Control D, Cloudflare, Google, and CleanBrowsing directly in browsers.
    const wire = encodeQuery(domain, qtype, { nsid });
    const res = await fetchWithTimeout(`${targetUrl}${sep}dns=${base64UrlEncode(wire)}`, {
      method: "GET",
    });
    if (!res.ok) throw new Error(`HTTP ${res.status}`);
    const buf = new Uint8Array(await res.arrayBuffer());
    // Verify QR + ID=0 echo + question match; TC surfaces as ans.truncated.
    return parseResponse(buf, { id: 0, name: domain, qtype });
  }

  if (mode === "proxy-post") {
    const wire = encodeQuery(domain, qtype, { nsid });
    const res = await fetchWithTimeout(targetUrl, {
      method: "POST",
      headers: { "content-type": "application/dns-message", accept: "application/dns-message" },
      body: wire as unknown as ArrayBuffer,
    });
    if (!res.ok) throw new Error(`HTTP ${res.status}`);
    const buf = new Uint8Array(await res.arrayBuffer());
    return parseResponse(buf, { id: 0, name: domain, qtype });
  }

  // json-get fallback (works on Cloudflare, Control D, etc.)
  const res = await fetchWithTimeout(`${targetUrl}${sep}name=${encodeURIComponent(domain)}&type=${qtype}`, {
    method: "GET",
    headers: { accept: "application/dns-json" },
  });
  if (!res.ok) throw new Error(`HTTP ${res.status}`);
  const data = (await res.json()) as {
    Status?: number;
    TC?: boolean;
    Question?: Array<{ name: string; type: number }>;
    Answer?: Array<{ type: number; data: string }>;
  };
  if (!Number.isInteger(data.Status)) throw new Error("DNS JSON answer missing integer Status");
  if (data.TC !== undefined && typeof data.TC !== "boolean") throw new Error("DNS JSON answer has non-boolean TC");
  const q = data.Question?.[0];
  if (!q || q.type !== qtype || q.name.replace(/\.$/, "").toLowerCase() !== domain.replace(/\.$/, "").toLowerCase()) {
    throw new Error(`DNS JSON question mismatch: expected ${domain}/${qtype}, got ${q?.name}/${q?.type}`);
  }
  const ips = (data.Answer ?? [])
    .filter((a) => a.type === qtype && (qtype === 1 || qtype === 28))
    .map((a) => a.data);
  const cnames = (data.Answer ?? [])
    .filter((a) => a.type === 5)
    .map((a) => a.data.replace(/\.$/, "").toLowerCase());
  return { rcode: data.Status as number, truncated: data.TC === true, ips, cnames, ede: [], nsid: null };
}

export async function browserDohQuery(
  url: string,
  domain: string,
  qtype = 1,
  nsid = false,
  retries = 2,
): Promise<DnsAnswer> {
  const proxy = getCorsProxyUrl();
  const cached = transportCache.get(url);
  const candidates: BrowserTransport[] = cached
    ? [cached]
    : proxy
      ? ["wire-get", "proxy-post", "json-get"]
      : ["wire-get", "json-get"];

  let lastErr: unknown;
  for (let attempt = 0; attempt <= retries; attempt++) {
    for (const mode of candidates) {
      try {
        const ans = await attemptDohOnce(url, domain, qtype, nsid, mode);
        transportCache.set(url, mode);
        return ans;
      } catch (err) {
        lastErr = err;
        // If cached transport failed with HTTP 400/405/501, clear cache to renegotiate
        if (cached && err instanceof Error && /HTTP (400|405|501)/.test(err.message)) {
          transportCache.delete(url);
        }
      }
    }
    if (attempt < retries) {
      const backoff = (attempt === 0 ? 400 : 1200) + Math.floor(Math.random() * 250);
      await sleep(backoff);
    }
  }
  throw lastErr instanceof Error ? lastErr : new Error(String(lastErr));
}

async function pooled<T, R>(items: T[], size: number, fn: (item: T) => Promise<R>, paceMs = 45): Promise<R[]> {
  const out = new Array<R>(items.length);
  let idx = 0;
  const worker = async () => {
    while (idx < items.length) {
      const i = idx++;
      out[i] = await fn(items[i]!);
      if (paceMs > 0 && idx < items.length) await sleep(paceMs);
    }
  };
  await Promise.all(Array.from({ length: Math.min(size, Math.max(1, items.length)) }, worker));
  return out;
}

function percentile(sorted: number[], p: number): number {
  if (sorted.length === 1) return sorted[0]!;
  const idx = p * (sorted.length - 1);
  const lo = Math.floor(idx);
  const hi = Math.ceil(idx);
  return sorted[lo]! * (1 - (idx - lo)) + sorted[hi]! * (idx - lo);
}

/* ------------------------------------------------------------------ */
/* LocalStorage persistence                                            */
/* ------------------------------------------------------------------ */

function readJson<T>(key: string, fallback: T): T {
  try {
    const raw = localStorage.getItem(key);
    if (!raw) return fallback;
    return JSON.parse(raw) as T;
  } catch {
    return fallback;
  }
}

function writeJson(key: string, val: unknown): void {
  try {
    localStorage.setItem(key, JSON.stringify(val));
  } catch { /* quota exceeded */ }
}

export function getLocalRuns(): Run[] {
  return readJson<Run[]>(LS_RUNS_KEY, []);
}

export function getLocalRunDetail(runId: number): RunDetail | null {
  const map = readJson<Record<string, RunDetail>>(LS_DETAILS_KEY, {});
  return map[String(runId)] ?? null;
}

export function deleteLocalRun(runId: number): void {
  const runs = getLocalRuns().filter((r) => r.id !== runId);
  writeJson(LS_RUNS_KEY, runs);
  const details = readJson<Record<string, RunDetail>>(LS_DETAILS_KEY, {});
  delete details[String(runId)];
  writeJson(LS_DETAILS_KEY, details);
}

export function clearLocalRuns(): void {
  try {
    localStorage.removeItem(LS_RUNS_KEY);
    localStorage.removeItem(LS_DETAILS_KEY);
  } catch { /* ignore */ }
}

let lastLocalId = 0;
function nextLocalId(): number {
  lastLocalId = Math.max(Date.now(), lastLocalId + 1);
  return lastLocalId;
}

function pruneLocalDetails(keptRuns: Run[], extra?: { id: number; detail: RunDetail }): void {
  const details = readJson<Record<string, RunDetail>>(LS_DETAILS_KEY, {});
  if (extra) details[String(extra.id)] = extra.detail;
  const keep = new Set(keptRuns.map((r) => String(r.id)));
  const pruned: Record<string, RunDetail> = {};
  for (const [k, v] of Object.entries(details)) {
    if (keep.has(k)) pruned[k] = v;
  }
  writeJson(LS_DETAILS_KEY, pruned);
}

/** Saves any run (e.g. Current DNS or Custom DNS check) into localStorage history. */
export function saveRunLocally(run: Run, detail?: RunDetail): void {
  const existing = getLocalRuns().filter((r) => r.id !== run.id);
  const kept = [run, ...existing].slice(0, 150);
  writeJson(LS_RUNS_KEY, kept);
  pruneLocalDetails(kept, detail ? { id: run.id, detail } : undefined);
  notifyQueue();
}

const countField = z.number().int().min(0).max(1_000_000);
const nullableNonNegative = z.number().min(0).max(600_000).nullable();

/**
 * Strict schema for imported runs. Imported JSON is untrusted input that lands
 * in localStorage and is rendered/sorted/averaged everywhere, so numerics must
 * be finite and in range, counts integral with blocked ≤ tested, and enum-ish
 * fields must be known values — a malformed file is rejected whole (no partial
 * silent import) with the offending run/field named.
 */
const importedRunSchema = runSchema
  .extend({
    id: z.number().int().positive(),
    provider_key: z.string().min(1).max(500),
    label: z.string().min(1).max(500),
    group_name: z.string().max(100),
    doh_url: z.string().max(2048),
    latency_unreliable: z.number().min(0).max(1).nullable(),
    latency_note: z.string().max(500).nullable(),
    latency_pop: z.string().max(100).nullable(),
    churn_note: z.string().max(2000).nullable(),
    runner_config_version: z.string().max(100),
    sample_set_id: z.string().max(200),
    error: z.string().max(2000).nullable(),
    latency_median_ms: nullableNonNegative,
    latency_min_ms: nullableNonNegative,
    latency_p95_ms: nullableNonNegative,
    latency_uncached_median_ms: nullableNonNegative,
    latency_uncached_p95_ms: nullableNonNegative,
    latency_connect_ms: nullableNonNegative,
    latency_p90_ms: nullableNonNegative,
    latency_warm_median_ms: nullableNonNegative,
    latency_probe_failures: countField.nullable(),
    ads_blocked: countField,
    ads_tested: countField,
    trackers_blocked: countField,
    trackers_tested: countField,
    malware_blocked: countField,
    malware_tested: countField,
    nrd_blocked: countField,
    nrd_tested: countField,
    tier1_blocked: countField,
    tier1_tested: countField,
    tier2_blocked: countField,
    tier2_tested: countField,
    tier1_errors: countField,
    tier2_errors: countField,
    dnssec_level: z.enum(["pass", "partial", "fail", "unknown"]).nullable(),
    scoring_version: z.number().int().min(1).max(1000),
    throttle_retries: countField,
    cname_blocked: countField.nullable(),
    cname_tested: countField.nullable(),
    error_rate: z.number().min(0).max(1).nullable(),
    score: z.number().min(0).max(100).nullable(),
    security_score: z.number().min(0).max(100).nullable(),
    privacy_score: z.number().min(0).max(100).nullable(),
    performance_score: z.number().min(0).max(100).nullable(),
    band: z.enum(["Excellent", "Strong", "Moderate", "Limited", "Minimal"]).nullable(),
    scope: z.enum(["All-in-One", "Ads & Trackers", "Security-Only", "Family", "Control"]),
    score_status: z.enum(["complete", "partial", "incomplete", "unreliable", "control", "high-overblock", "legacy"]),
    custom_blocked: countField.nullable(),
    custom_tested: countField.nullable(),
    sample_date: z.string().max(64).refine((s) => !Number.isNaN(Date.parse(s)), "not a valid date"),
    status: z.enum(["complete", "unreliable", "failed"]),
    created_at: z.string().max(64).refine((s) => !Number.isNaN(Date.parse(s)), "not a valid date"),
  })
  .superRefine((r, ctx) => {
    const pairs: Array<[string, number | null, number | null]> = [
      ["ads", r.ads_blocked, r.ads_tested],
      ["trackers", r.trackers_blocked, r.trackers_tested],
      ["malware", r.malware_blocked, r.malware_tested],
      ["nrd", r.nrd_blocked, r.nrd_tested],
      ["tier1", r.tier1_blocked, r.tier1_tested],
      ["tier2", r.tier2_blocked, r.tier2_tested],
      ["cname", r.cname_blocked, r.cname_tested],
      ["custom", r.custom_blocked, r.custom_tested],
    ];
    for (const [name, blocked, tested] of pairs) {
      if (blocked !== null && tested !== null && blocked > tested) {
        ctx.addIssue({ code: "custom", path: [`${name}_blocked`], message: `${name}_blocked (${blocked}) exceeds ${name}_tested (${tested})` });
      }
    }
  });

/**
 * Recompute an imported run's score from its counts with the shared v4
 * formula, overwriting whatever score/band/status the file claimed — an
 * imported file must not be able to assert a score its counts do not earn.
 * Gates follow the producing runner (browser/quick runs test fewer domains
 * and cap at partial, exactly as when they were produced). DNSSEC probe
 * counts are not stored on a run, so the stored level maps to the legacy
 * 10/5/0 points input; a partial-DNSSEC server run may therefore shift by
 * a few points on import. The run is relabeled to the current scoring
 * version because its score now is that formula's output.
 */
function recomputeImportedScore(run: Run): Run {
  const dnssecPoints =
    run.dnssec_level === "pass" ? 10 : run.dnssec_level === "partial" ? 5 : run.dnssec_level === "fail" ? 0 : null;
  const scored = computeScore({
    isControl: run.scope === "Control",
    track: trackForScope(run.scope),
    scope: run.scope,
    malwareBlocked: run.malware_blocked,
    malwareTested: run.malware_tested,
    adsBlocked: run.ads_blocked,
    adsTested: run.ads_tested,
    trackersBlocked: run.trackers_blocked,
    trackersTested: run.trackers_tested,
    nrdBlocked: run.nrd_blocked,
    nrdTested: run.nrd_tested,
    tier1Blocked: run.tier1_blocked,
    tier2Blocked: run.tier2_blocked,
    overblockTested: run.tier1_tested + run.tier2_tested,
    dnssecProbes: null,
    dnssecPoints,
    errorRate: run.error_rate ?? 0,
    gates:
      run.provider_key === "custom:my-current-dns"
        ? SCORE_GATES_QUICK
        : run.runner_config_version === "browser"
          ? SCORE_GATES_BROWSER
          : undefined,
  });
  return {
    ...run,
    score: scored.score,
    security_score: scored.security,
    privacy_score: scored.privacy,
    performance_score: scored.performance,
    band: scored.band,
    score_flags: scored.flags,
    score_status: scored.status,
    degraded: scored.degraded,
    scoring_version: SCORING_VERSION,
  };
}

/** Imports runs from an exported dns-runs.json array or a full data.json snapshot. */
export function importRunsLocally(rawText: string): number {
  if (rawText.length > 10_000_000) {
    throw new Error("Import failed: file exceeds the 10 MB import cap.");
  }
  let parsed: unknown;
  try {
    parsed = JSON.parse(rawText) as unknown;
  } catch {
    throw new Error("Import failed: file is not valid JSON.");
  }
  let incoming: unknown[];
  if (Array.isArray(parsed)) {
    incoming = parsed;
  } else if (
    parsed &&
    typeof parsed === "object" &&
    Array.isArray((parsed as { listRuns?: { runs?: unknown[] } }).listRuns?.runs)
  ) {
    incoming = (parsed as { listRuns: { runs: unknown[] } }).listRuns.runs;
  } else {
    throw new Error("Expected a JSON array of runs or a data.json snapshot.");
  }
  if (incoming.length === 0) throw new Error("Import failed: no runs found in file.");
  if (incoming.length > 1000) throw new Error(`Import failed: ${incoming.length} runs exceeds the 1000-run import cap.`);
  const valid: Run[] = [];
  for (let i = 0; i < incoming.length; i++) {
    const res = importedRunSchema.safeParse(incoming[i]);
    if (!res.success) {
      const first = res.error.issues[0];
      const where = first?.path.length ? first.path.join(".") : "(run)";
      throw new Error(`Import failed: run #${i + 1} is malformed — ${where}: ${first?.message ?? "invalid"}. Nothing was imported.`);
    }
    valid.push(recomputeImportedScore(res.data));
  }
  const existing = getLocalRuns();
  const byId = new Map<number, Run>();
  for (const r of existing) byId.set(r.id, r);
  let added = 0;
  for (const r of valid) {
    if (!byId.has(r.id)) added++;
    byId.set(r.id, r);
  }
  const merged = [...byId.values()]
    .sort((a, b) => new Date(b.created_at).getTime() - new Date(a.created_at).getTime())
    .slice(0, 250);
  writeJson(LS_RUNS_KEY, merged);
  notifyQueue();
  return added;
}

export function getLocalCustomProviders(): CustomProvider[] {
  return readJson<CustomProvider[]>(LS_CUSTOMS_KEY, []);
}

export function saveLocalCustomProvider(label: string, dohUrl: string): number {
  const list = getLocalCustomProviders();
  const existing = list.find((p) => p.doh_url === dohUrl);
  if (existing) return existing.id;
  const id = Date.now();
  list.push({ id, label, doh_url: dohUrl });
  writeJson(LS_CUSTOMS_KEY, list);
  return id;
}

export function deleteLocalCustomProvider(id: number): void {
  writeJson(
    LS_CUSTOMS_KEY,
    getLocalCustomProviders().filter((p) => p.id !== id),
  );
}

export async function validateBrowserProvider(dohUrl: string): Promise<{ ok: boolean; message: string }> {
  try {
    const u = new URL(dohUrl);
    if (u.protocol !== "https:") return { ok: false, message: "DoH endpoints must use https." };
  } catch {
    return { ok: false, message: "That is not a valid URL." };
  }
  try {
    const ans = await browserDohQuery(dohUrl, "example.com");
    if (hasRealA(ans)) {
      return { ok: true, message: `Endpoint answers from your browser — example.com resolved to ${ans.ips.join(", ")}.` };
    }
    return { ok: false, message: "Endpoint responded but returned no real A record for example.com." };
  } catch (e) {
    const msg = e instanceof Error ? e.message : String(e);
    return {
      ok: false,
      message: `Browser could not reach this endpoint (${msg}). If the provider does not send CORS headers, run tests via the local server (bun run start).`,
    };
  }
}

export function getBrowserSampleDomains() {
  return {
    sample_set_id: "browser-live",
    categories: [
      { category: "ads", domains: BROWSER_ADS.map((d) => ({ domain: d, source: "curated" })) },
      { category: "trackers", domains: BROWSER_TRACKERS.map((d) => ({ domain: d, source: "curated" })) },
      { category: "malware", domains: BROWSER_MALWARE.map((d) => ({ domain: d, source: "curated" })) },
      { category: "overblock1", domains: BROWSER_OVERBLOCK1.map((d) => ({ domain: d, source: "curated" })) },
      { category: "overblock2", domains: BROWSER_OVERBLOCK2.map((d) => ({ domain: d, source: "curated" })) },
    ],
  };
}

export function diffLocalRuns(
  runA: number,
  runB: number,
  allRuns: Run[],
): { sample_mismatch: boolean; sample_a: string; sample_b: string; categories: DiffCategory[] } {
  const aRow = allRuns.find((r) => r.id === runA);
  const bRow = allRuns.find((r) => r.id === runB);
  const aDetail = getLocalRunDetail(runA);
  const bDetail = getLocalRunDetail(runB);
  const cats: Array<keyof RunDetail> = ["ads", "trackers", "malware", "nrd", "overblock1", "overblock2", "cname", "custom"];
  const categories = cats.map((cat) => {
    const aMap = new Map((aDetail?.[cat] ?? []).map((e) => [e.domain, e.status]));
    const bMap = new Map((bDetail?.[cat] ?? []).map((e) => [e.domain, e.status]));
    const onlyA: string[] = [];
    const onlyB: string[] = [];
    let bothBlocked = 0;
    let bothAllowed = 0;
    for (const [domain, status] of aMap) {
      const bs = bMap.get(domain);
      if (status === "blocked" && bs !== "blocked") onlyA.push(domain);
      if (status === "blocked" && bs === "blocked") bothBlocked++;
      if (status === "allowed" && bs === "allowed") bothAllowed++;
    }
    for (const [domain, status] of bMap) {
      if (status === "blocked" && aMap.get(domain) !== "blocked") onlyB.push(domain);
    }
    return { category: cat, only_a: onlyA, only_b: onlyB, both_blocked: bothBlocked, both_allowed: bothAllowed };
  });
  return {
    sample_mismatch: (aRow?.sample_set_id ?? "") !== (bRow?.sample_set_id ?? ""),
    sample_a: aRow?.sample_set_id ?? "",
    sample_b: bRow?.sample_set_id ?? "",
    categories,
  };
}

/* ------------------------------------------------------------------ */
/* In-browser job queue & execution engine                             */
/* ------------------------------------------------------------------ */

interface BrowserJobInternal {
  job: Job;
  dohUrl: string;
  groupName: string;
  hostGroup: string;
  scope: string;
  isCustom: boolean;
  customDomains?: string[];
}

const queueItems: BrowserJobInternal[] = [];
let nextJobId = 1;
let activeBrowserWorkers = 0;
const queueListeners = new Set<() => void>();

export function subscribeBrowserQueue(fn: () => void): () => void {
  queueListeners.add(fn);
  return () => {
    queueListeners.delete(fn);
  };
}

function notifyQueue() {
  for (const fn of queueListeners) fn();
}

export function getBrowserQueueStatus(): { jobs: Job[]; queued: number; running: number } {
  const active = queueItems.filter((q) => q.job.status === "queued" || q.job.status === "running");
  const recent = queueItems
    .filter((q) => q.job.status === "complete" || q.job.status === "failed" || q.job.status === "cancelled")
    .slice(-10)
    .reverse();
  return {
    jobs: [...active, ...recent].map((q) => ({ ...q.job })),
    queued: active.filter((q) => q.job.status === "queued").length,
    running: active.filter((q) => q.job.status === "running").length,
  };
}

export function cancelBrowserJob(jobId: number): { ok: boolean; message: string } {
  const item = queueItems.find((q) => q.job.id === jobId);
  if (!item) return { ok: false, message: "Job not found." };
  if (item.job.status !== "queued") {
    return { ok: false, message: "Running jobs cannot be cancelled." };
  }
  item.job.status = "cancelled";
  item.job.phase = "Cancelled";
  item.job.finished_at = new Date().toISOString();
  notifyQueue();
  return { ok: true, message: "Removed from browser queue." };
}

export function retryFailedBrowserJobs(): number {
  let count = 0;
  for (const item of queueItems) {
    if (item.job.status === "failed") {
      item.job.status = "queued";
      item.job.phase = "Re-queued (browser)";
      item.job.error = null;
      item.job.queries_done = 0;
      item.job.started_at = null;
      item.job.finished_at = null;
      count++;
    }
  }
  if (count > 0) {
    notifyQueue();
    kickBrowserWorkers();
  }
  return count;
}

export function enqueueBrowserTests(
  items: Array<{ providerKey?: string; dohUrl?: string; label?: string }>,
  catalog: Provider[],
  kind: "single" | "baseline" = "single",
  customDomains?: string[],
): { job_ids: number[]; enqueued: string[]; skipped_duplicates: string[] } {
  const jobIds: number[] = [];
  const enqueued: string[] = [];
  const skipped: string[] = [];

  for (const req of items) {
    const def = req.providerKey ? catalog.find((p) => p.key === req.providerKey) : undefined;
    const dohUrl = def?.dohUrl ?? req.dohUrl;
    if (!dohUrl) continue;
    const providerKey = def?.key ?? `custom:${dohUrl}`;
    const label = def?.label ?? req.label ?? new URL(dohUrl).hostname;

    const dup = queueItems.find(
      (q) => q.job.provider_key === providerKey && (q.job.status === "queued" || q.job.status === "running"),
    );
    if (dup) {
      jobIds.push(dup.job.id);
      skipped.push(providerKey);
      continue;
    }

    const id = nextJobId++;
    const job: Job = {
      id,
      provider_key: providerKey,
      label,
      status: "queued",
      kind,
      phase: "Queued (browser)",
      queries_done: 0,
      queries_total: 0,
      run_id: null,
      error: null,
      runner_config_version: "browser",
      throttle_retries: 0,
      sample_set_id: "browser-live",
      created_at: new Date().toISOString(),
      started_at: null,
      finished_at: null,
    };

    queueItems.push({
      job,
      dohUrl,
      groupName: def?.group ?? "custom",
      hostGroup: def?.host_group ?? "custom",
      scope: def?.scope ?? "All-in-One",
      isCustom: !def,
      customDomains,
    });
    jobIds.push(id);
    enqueued.push(providerKey);
  }

  notifyQueue();
  kickBrowserWorkers();
  return { job_ids: jobIds, enqueued, skipped_duplicates: skipped };
}

interface BrowserSampleBatch {
  setId: string;
  ads: Array<{ domain: string; source: string }>;
  trackers: Array<{ domain: string; source: string }>;
  malware: Array<{ domain: string; source: string }>;
  nrd: Array<{ domain: string; source: string }>;
  overblock1: string[];
  overblock2: string[];
  liveCount: number;
}

const DOMAIN_RE = /^(?=.{4,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,24}$/;

function shuffleArr<T>(arr: readonly T[]): T[] {
  const out = [...arr];
  for (let i = out.length - 1; i > 0; i--) {
    const j = Math.floor(Math.random() * (i + 1));
    [out[i], out[j]] = [out[j]!, out[i]!];
  }
  return out;
}

function parseBrowserFeedLine(line: string, format: "hosts" | "domains"): string | null {
  const trimmed = line.trim();
  if (!trimmed || trimmed.startsWith("#") || trimmed.startsWith("!")) return null;
  let candidate = "";
  if (format === "domains") {
    candidate = (trimmed.split(/\s+/)[0] ?? "").replace(/^\*\./, "");
  } else {
    const parts = trimmed.split(/\s+/);
    if (parts.length >= 2 && (parts[0] === "0.0.0.0" || parts[0] === "127.0.0.1")) {
      candidate = parts[1] ?? "";
    } else if (parts.length === 1) {
      candidate = parts[0] ?? "";
    }
  }
  const clean = candidate.toLowerCase().replace(/\.$/, "");
  if (!clean || clean === "localhost" || clean.startsWith("localhost.")) return null;
  return DOMAIN_RE.test(clean) ? clean : null;
}

async function fetchBrowserFeedSample(
  url: string,
  format: "hosts" | "domains",
  k: number,
  approxBytes?: number,
): Promise<string[]> {
  try {
    let headers: Record<string, string> | undefined;
    let isPartial = false;
    const windowBytes = 256 * 1024;
    if (approxBytes && approxBytes > windowBytes) {
      const start = Math.floor(Math.random() * (approxBytes - windowBytes));
      headers = { Range: `bytes=${start}-${start + windowBytes - 1}` };
      isPartial = true;
    }
    const res = await fetchWithTimeout(url, { method: "GET", headers }, 4500);
    if (!res.ok) return [];
    const text = await res.text();
    const lines = text.split(/\r?\n/);
    if (isPartial && res.status === 206 && lines.length > 2) {
      lines.shift();
      lines.pop();
    }
    const reservoir: string[] = [];
    const seen = new Set<string>();
    let n = 0;
    for (const line of lines) {
      const d = parseBrowserFeedLine(line, format);
      if (!d || seen.has(d)) continue;
      seen.add(d);
      n++;
      if (reservoir.length < k) reservoir.push(d);
      else {
        const j = Math.floor(Math.random() * n);
        if (j < k) reservoir[j] = d;
      }
    }
    return reservoir;
  } catch {
    return [];
  }
}

async function validateLiveCandidates(
  candidates: Array<{ domain: string; source: string }>,
  limit: number,
): Promise<Array<{ domain: string; source: string }>> {
  const unique: Array<{ domain: string; source: string }> = [];
  const seen = new Set<string>();
  for (const c of candidates) {
    if (seen.has(c.domain)) continue;
    seen.add(c.domain);
    unique.push(c);
  }
  const checked = await pooled(
    unique.slice(0, limit * 2),
    8,
    async (c) => {
      try {
        const ans = await browserDohQuery("https://cloudflare-dns.com/dns-query", c.domain, 1, false, 0);
        return hasRealA(ans) ? c : null;
      } catch {
        return null;
      }
    },
    10,
  );
  return checked.filter((x): x is { domain: string; source: string } => x !== null).slice(0, limit);
}

let activeBatchPromise: Promise<BrowserSampleBatch> | null = null;

function getBrowserSampleBatch(): Promise<BrowserSampleBatch> {
  if (activeBatchPromise) return activeBatchPromise;
  activeBatchPromise = (async () => {
    const [sb, d3, wsb, phish, nrdRaw] = await Promise.all([
      fetchBrowserFeedSample("https://raw.githubusercontent.com/StevenBlack/hosts/master/hosts", "hosts", 50, 610_000),
      fetchBrowserFeedSample("https://raw.githubusercontent.com/d3ward/toolz/master/src/d3host.txt", "hosts", 30),
      fetchBrowserFeedSample(
        "https://raw.githubusercontent.com/crazy-max/WindowsSpyBlocker/master/data/hosts/spy.txt",
        "hosts",
        24,
      ),
      fetchBrowserFeedSample(
        "https://malware-filter.gitlab.io/malware-filter/urlhaus-filter-domains.txt",
        "domains",
        40,
      ),
      fetchBrowserFeedSample("https://raw.githubusercontent.com/hagezi/nrd/main/domains/nrd7.txt", "domains", 36, 17_000_000),
    ]);

    const sbShuf = shuffleArr(sb);
    const d3Shuf = shuffleArr(d3);
    const halfSb = Math.ceil(sbShuf.length / 2);
    const halfD3 = Math.ceil(d3Shuf.length / 2);

    const curatedAds = shuffleArr(BROWSER_ADS)
      .slice(0, 28)
      .map((domain) => ({ domain, source: "curated" }));
    const curatedTrackers = shuffleArr(BROWSER_TRACKERS)
      .slice(0, 28)
      .map((domain) => ({ domain, source: "curated" }));
    const curatedMalware = shuffleArr(BROWSER_MALWARE)
      .slice(0, 10)
      .map((domain) => ({ domain, source: "curated" }));

    const [liveAds, liveTrackers, livePhish, liveNrd] = await Promise.all([
      validateLiveCandidates(
        [
          ...sbShuf.slice(0, halfSb).map((domain) => ({ domain, source: "stevenblack" })),
          ...d3Shuf.slice(0, halfD3).map((domain) => ({ domain, source: "d3ward" })),
        ],
        25,
      ),
      validateLiveCandidates(
        [
          ...wsb.map((domain) => ({ domain, source: "windowsspyblocker" })),
          ...d3Shuf.slice(halfD3).map((domain) => ({ domain, source: "d3ward" })),
          ...sbShuf.slice(halfSb).map((domain) => ({ domain, source: "stevenblack" })),
        ],
        25,
      ),
      validateLiveCandidates(
        phish.map((domain) => ({ domain, source: "urlhaus" })),
        20,
      ),
      validateLiveCandidates(
        nrdRaw.map((domain) => ({ domain, source: "hagezi-nrd7" })),
        16,
      ),
    ]);

    const dedupeTagged = (list: Array<{ domain: string; source: string }>, exclude?: Set<string>) => {
      const seen = new Set<string>(exclude ?? []);
      const out: Array<{ domain: string; source: string }> = [];
      for (const item of list) {
        if (seen.has(item.domain)) continue;
        seen.add(item.domain);
        out.push(item);
      }
      return shuffleArr(out);
    };

    const ads = dedupeTagged([...curatedAds, ...liveAds]);
    const adsSet = new Set(ads.map((a) => a.domain));
    const trackers = dedupeTagged([...curatedTrackers, ...liveTrackers], adsSet);
    const malware = dedupeTagged([...curatedMalware, ...livePhish]);
    const nrd = dedupeTagged(liveNrd);
    const stamp = new Date().toISOString().slice(0, 19).replace("T", "-").replace(/:/g, "");

    return {
      setId: `browser-live-${stamp}`,
      ads,
      trackers,
      malware,
      nrd,
      overblock1: shuffleArr(BROWSER_OVERBLOCK1),
      overblock2: shuffleArr(BROWSER_OVERBLOCK2),
      liveCount: liveAds.length + liveTrackers.length + livePhish.length + liveNrd.length,
    };
  })();
  return activeBatchPromise;
}

function kickBrowserWorkers(): void {
  while (activeBrowserWorkers < 2) {
    const runningGroups = new Set(queueItems.filter((q) => q.job.status === "running").map((q) => q.hostGroup));
    const next = queueItems.find((q) => q.job.status === "queued" && !runningGroups.has(q.hostGroup));
    if (!next) break;
    activeBrowserWorkers++;
    next.job.status = "running";
    next.job.started_at = new Date().toISOString();
    next.job.phase = "Sampling live feeds";
    notifyQueue();

    void executeBrowserJob(next).finally(() => {
      activeBrowserWorkers--;
      if (
        activeBrowserWorkers === 0 &&
        !queueItems.some((q) => q.job.status === "queued" || q.job.status === "running")
      ) {
        // Reset batch so the next run draws a brand-new random sample
        activeBatchPromise = null;
      }
      notifyQueue();
      kickBrowserWorkers();
    });
  }
}

async function executeBrowserJob(item: BrowserJobInternal): Promise<void> {
  const { job, dohUrl } = item;
  const customList = item.customDomains?.filter((d) => d.includes(".")) ?? [];
  let done = 0;
  let lastNotify = 0;

  const tick = () => {
    done++;
    job.queries_done = done;
    const now = Date.now();
    if (now - lastNotify > 250) {
      lastNotify = now;
      notifyQueue();
    }
  };

  try {
    let batch: BrowserSampleBatch;
    try {
      batch = await getBrowserSampleBatch();
    } catch (e) {
      activeBatchPromise = null;
      throw e;
    }

    const total =
      1 +
      batch.ads.length +
      batch.trackers.length +
      batch.malware.length +
      batch.nrd.length +
      batch.overblock1.length +
      batch.overblock2.length +
      DNSSEC_VALID.length +
      DNSSEC_INVALID.length +
      customList.length +
      1 +
      LATENCY_CACHED_NAMES.length * 2 +
      6;

    job.queries_total = total;

    // 1. Connectivity + CORS probe
    job.phase = "Checking endpoint";
    notifyQueue();
    try {
      const probe = await browserDohQuery(dohUrl, "example.com");
      if (!hasRealA(probe)) {
        throw new Error("Endpoint returned no real A record for example.com.");
      }
    } catch (e) {
      const msg = e instanceof Error ? e.message : String(e);
      throw new Error(
        `Browser could not query ${dohUrl} (${msg}). This resolver likely does not send CORS headers (Access-Control-Allow-Origin) — run the local server (\`bun run start\`) or the GitHub Actions workflow to test it server-side.`,
      );
    }
    tick();

    // 2. Canary check
    let canaryAlive = true;
    let canaryRcode: number | null = 3;
    try {
      const cAns = await browserDohQuery(dohUrl, `canary-${Date.now().toString(36)}.example.com`);
      canaryAlive = cAns.rcode === 0 || cAns.rcode === 3;
      canaryRcode = cAns.rcode;
    } catch {
      canaryAlive = false;
      canaryRcode = null;
    }

    const runCat = async (phase: string, entries: Array<{ domain: string; source: string }>) => {
      job.phase = phase;
      notifyQueue();
      const detail = await pooled(entries, 4, async ({ domain, source }): Promise<DetailEntry> => {
        try {
          const ans = await browserDohQuery(dohUrl, domain);
          const status = classify(ans, canaryAlive);
          return {
            domain,
            status,
            rcode: ans.rcode,
            ede: ans.ede,
            ips: ans.ips,
            source,
            ...(ans.rcode === 5 ? { canaryRcode } : {}),
          };
        } catch {
          return { domain, status: "error", source };
        } finally {
          tick();
        }
      });
      const errors = detail.filter((d) => d.status === "error").length;
      const blocked = detail.filter((d) => d.status === "blocked").length;
      return { blocked, tested: detail.length - errors, errors, total: detail.length, detail };
    };

    const tier1 = await runCat(
      "Overblocking (Tier 1)",
      batch.overblock1.map((domain) => ({ domain, source: "curated" })),
    );
    const tier2 = await runCat(
      "Overblocking (Tier 2)",
      batch.overblock2.map((domain) => ({ domain, source: "curated" })),
    );
    const ads = await runCat("Ads", batch.ads);
    const trackers = await runCat("Trackers", batch.trackers);
    const malware = await runCat("Malware / phishing", batch.malware);
    const nrd = batch.nrd.length > 0 ? await runCat("Newly registered (NRD)", batch.nrd) : null;
    const custom =
      customList.length > 0
        ? await runCat(
            "Your domains",
            customList.map((domain) => ({ domain, source: "custom" })),
          )
        : null;

    // 3. DNSSEC
    job.phase = "DNSSEC";
    notifyQueue();
    let validOk = 0;
    let validAnswered = 0;
    let invalidOk = 0;
    let invalidAnswered = 0;
    const dnssecDetail: DetailEntry[] = [];
    for (const d of DNSSEC_VALID) {
      try {
        const ans = await browserDohQuery(dohUrl, d);
        validAnswered++;
        const ok = hasRealA(ans);
        if (ok) validOk++;
        dnssecDetail.push({ domain: d, status: ok ? "resolved" : `rcode ${ans.rcode}` });
      } catch {
        dnssecDetail.push({ domain: d, status: "error" });
      }
      tick();
    }
    for (const d of DNSSEC_INVALID) {
      try {
        const ans = await browserDohQuery(dohUrl, d);
        invalidAnswered++;
        const ok = ans.rcode === 2 && !ans.truncated;
        if (ok) invalidOk++;
        dnssecDetail.push({ domain: d, status: ok ? "SERVFAIL" : `rcode ${ans.rcode}` });
      } catch {
        dnssecDetail.push({ domain: d, status: "error" });
      }
      tick();
    }
    // v4 smoothed credit from probe counts (transport errors excluded from
    // the denominators; a side with no answers makes DNSSEC unmeasured).
    const dnssecProbes: DnssecProbeCounts = {
      validPassed: validOk,
      validTotal: validAnswered,
      invalidPassed: invalidOk,
      invalidTotal: invalidAnswered,
    };
    const dnssecLevel = dnssecLevelFromProbes(dnssecProbes);

    // 4. Latency (measured from the user's browser!)
    job.phase = "Latency (your connection)";
    notifyQueue();
    let latencyFailures = 0;
    let pop: string | null = null;
    const notePop = (ans: DnsAnswer) => {
      if (!pop && ans.nsid) pop = ans.nsid;
    };

    let connectMs: number | null = null;
    try {
      const t0 = performance.now();
      const ans = await browserDohQuery(dohUrl, "google.com", 1, true);
      connectMs = Math.round((performance.now() - t0) * 10) / 10;
      notePop(ans);
    } catch {
      latencyFailures++;
    }
    tick();

    const cachedTimes: number[] = [];
    for (const name of LATENCY_CACHED_NAMES) {
      try {
        const t0 = performance.now();
        const ans = await browserDohQuery(dohUrl, name, 1, true);
        cachedTimes.push(performance.now() - t0);
        notePop(ans);
      } catch {
        latencyFailures++;
      }
      tick();
    }

    const warmTimes: number[] = [];
    for (const name of LATENCY_CACHED_NAMES) {
      try {
        const t0 = performance.now();
        const ans = await browserDohQuery(dohUrl, name, 1, true);
        warmTimes.push(performance.now() - t0);
        notePop(ans);
      } catch {
        latencyFailures++;
      }
      tick();
    }

    const uncachedTimes: number[] = [];
    for (let i = 0; i < 6; i++) {
      const zone = LATENCY_UNCACHED_ZONES[i % LATENCY_UNCACHED_ZONES.length]!;
      const rand = Math.random().toString(36).slice(2, 12);
      try {
        const t0 = performance.now();
        const ans = await browserDohQuery(dohUrl, `nx-${rand}.${zone}`, 1, true);
        uncachedTimes.push(performance.now() - t0);
        notePop(ans);
      } catch {
        latencyFailures++;
      }
      tick();
    }

    const stats = (arr: number[]) => {
      if (arr.length === 0) return { median: null, min: null, p90: null, p95: null };
      const s = [...arr].sort((a, b) => a - b);
      const r1 = (v: number) => Math.round(v * 10) / 10;
      return {
        median: r1(percentile(s, 0.5)),
        min: r1(s[0]!),
        p90: r1(percentile(s, 0.9)),
        p95: r1(percentile(s, 0.95)),
      };
    };

    const cached = stats(cachedTimes);
    const warm = stats(warmTimes);
    const uncached = stats(uncachedTimes);

    const nrdBlocked = nrd?.blocked ?? 0;
    const nrdTested = nrd?.tested ?? 0;

    // Error rate over scored blocking categories only — latency/DNSSEC probes
    // no longer dilute it (v4).
    const errorRate = scoredErrorRate([
      ads,
      trackers,
      malware,
      { errors: nrd?.errors ?? 0, total: nrd?.total ?? 0 },
      tier1,
      tier2,
    ]);

    // Single shared formula (v4) with explicit browser sample-size gates;
    // status is capped at "partial" for the smaller browser sample.
    const scored = computeScore({
      isControl: CONTROL_KEYS.has(job.provider_key),
      track: trackForScope(item.scope),
      scope: item.scope,
      malwareBlocked: malware.blocked,
      malwareTested: malware.tested,
      adsBlocked: ads.blocked,
      adsTested: ads.tested,
      trackersBlocked: trackers.blocked,
      trackersTested: trackers.tested,
      nrdBlocked,
      nrdTested,
      tier1Blocked: tier1.blocked,
      tier2Blocked: tier2.blocked,
      overblockTested: tier1.tested + tier2.tested,
      dnssecProbes,
      dnssecPoints: null,
      errorRate,
      gates: SCORE_GATES_BROWSER,
    });
    const score = scored.score;
    const band = scored.band;
    const scoreStatus = scored.status;
    const securityScore = scored.security;
    const privacyScore = scored.privacy;

    const runId = nextLocalId();
    const today = new Date().toISOString().slice(0, 10);
    const run: Run = {
      id: runId,
      provider_key: job.provider_key,
      label: job.label,
      group_name: item.groupName,
      doh_url: dohUrl,
      is_custom: item.isCustom,
      is_baseline: false,
      latency_median_ms: cached.median,
      latency_min_ms: cached.min,
      latency_p95_ms: cached.p95,
      latency_uncached_median_ms: uncached.median,
      latency_unreliable: cachedTimes.length < 4 ? 1 : 0,
      latency_note: cachedTimes.length < 4 ? "fewer than half of cached probes answered" : null,
      latency_uncached_p95_ms: uncached.p95,
      latency_connect_ms: connectMs,
      latency_p90_ms: cached.p90,
      latency_warm_median_ms: warm.median,
      latency_pop: pop,
      latency_probe_failures: latencyFailures,
      ads_blocked: ads.blocked,
      ads_tested: ads.tested,
      trackers_blocked: trackers.blocked,
      trackers_tested: trackers.tested,
      malware_blocked: malware.blocked,
      malware_tested: malware.tested,
      nrd_blocked: nrdBlocked,
      nrd_tested: nrdTested,
      tier1_blocked: tier1.blocked,
      tier1_tested: tier1.tested,
      tier2_blocked: tier2.blocked,
      tier2_tested: tier2.tested,
      tier1_errors: tier1.errors,
      tier2_errors: tier2.errors,
      churn_note:
        (batch.liveCount > 0
          ? `Measured live from your browser (${batch.liveCount} randomly sampled live-feed domains + randomized curated set).`
          : "Measured live from your browser (randomized curated set; live GitHub feeds unreachable).") +
        (scored.flags.length > 0 ? ` Scoring flags: ${scored.flags.join(", ")}.` : ""),
      dnssec_pass: dnssecLevel === "pass",
      dnssec_level: dnssecLevel,
      scoring_version: SCORING_VERSION,
      runner_config_version: "browser",
      throttle_retries: 0,
      cname_blocked: null,
      cname_tested: null,
      error_rate: Math.round(errorRate * 10000) / 10000,
      score,
      security_score: securityScore,
      privacy_score: privacyScore,
      performance_score: null,
      band,
      score_flags: scored.flags,
      scope: item.scope,
      score_status: scoreStatus,
      degraded: scored.degraded,
      custom_blocked: custom ? custom.blocked : null,
      custom_tested: custom ? custom.tested : null,
      sample_date: today,
      sample_set_id: batch.setId,
      status: scoreStatus === "unreliable" ? "unreliable" : "complete",
      error: null,
      created_at: new Date().toISOString(),
    };

    const detail: RunDetail = {
      ads: ads.detail,
      trackers: trackers.detail,
      malware: malware.detail,
      malware_phish: [],
      malware_c2: [],
      nrd: nrd?.detail ?? [],
      custom: custom?.detail ?? [],
      overblock1: tier1.detail,
      overblock2: tier2.detail,
      cname: [],
      dnssec: dnssecDetail,
      aaaa: [],
    };

    const existingRuns = getLocalRuns();
    const kept = [run, ...existingRuns].slice(0, 150);
    writeJson(LS_RUNS_KEY, kept);
    pruneLocalDetails(kept, { id: runId, detail });

    job.status = "complete";
    job.phase = "Done";
    job.run_id = runId;
    job.queries_done = total;
    job.finished_at = new Date().toISOString();
  } catch (err) {
    job.status = "failed";
    job.phase = "Failed";
    job.error = err instanceof Error ? err.message : String(err);
    job.finished_at = new Date().toISOString();
  }
}

export async function lookupDomainInBrowser(
  rawDomain: string,
  qtypeName: "A" | "AAAA" | "CNAME",
  catalog: Provider[],
): Promise<{ domain: string; qtype: string; results: DomainLookupResult[] }> {
  const cleaned = rawDomain.trim().toLowerCase().replace(/^https?:\/\//, "").replace(/[/?#].*$/, "").replace(/:\d+$/, "").replace(/\.$/, "");
  if (!cleaned || !cleaned.includes(".")) throw new Error("Enter a valid domain name (e.g. ad.doubleclick.net).");
  const domain = cleaned;
  const qtype = qtypeName === "AAAA" ? 28 : qtypeName === "CNAME" ? 5 : 1;
  const customs = getLocalCustomProviders();
  const targets = [
    ...catalog.map((p) => ({ key: p.key, label: p.label, group: p.group, dohUrl: p.dohUrl, hostGroup: p.host_group || p.dohUrl })),
    ...customs.map((c) => ({ key: `custom:${c.doh_url}`, label: c.label, group: "custom", dohUrl: c.doh_url, hostGroup: c.doh_url })),
  ];

  // Limit concurrent requests per upstream hostname (e.g. Control D hosts 10+
  // endpoints under freedns.controld.com) to avoid HTTP 429 rate-limit bursts.
  const inFlightByHost = new Map<string, number>();
  const acquireHost = async (host: string) => {
    while ((inFlightByHost.get(host) ?? 0) >= 2) {
      await sleep(60);
    }
    inFlightByHost.set(host, (inFlightByHost.get(host) ?? 0) + 1);
  };
  const releaseHost = (host: string) => {
    const next = Math.max(0, (inFlightByHost.get(host) ?? 1) - 1);
    if (next === 0) inFlightByHost.delete(host);
    else inFlightByHost.set(host, next);
  };

  const results = await pooled(
    targets,
    6,
    async (t): Promise<DomainLookupResult> => {
      await acquireHost(t.hostGroup);
      const t0 = performance.now();
      try {
        const ans = await browserDohQuery(t.dohUrl, domain, qtype, false, 1);
        const latencyMs = Math.round((performance.now() - t0) * 10) / 10;
        const hasBlockEde = ans.ede.includes(15) || ans.ede.includes(16) || ans.ede.includes(17);
        let status: "blocked" | "allowed" | "error";
        if (ans.truncated || ans.ede.includes(18)) {
          status = "error";
        } else if (hasBlockEde) {
          status = "blocked";
        } else if (
          (qtype === 28 || qtype === 5) &&
          ans.rcode === 0 &&
          ans.ips.length === 0 &&
          ans.cnames.length === 0
        ) {
          // Bare NOERROR/NODATA on AAAA or CNAME usually means no record of that
          // type exists — do not mislabel unfiltered resolvers as BLOCKED.
          status = "allowed";
        } else if (qtype === 5 && ans.rcode === 0 && ans.cnames.length > 0 && ans.ips.length === 0) {
          status = "allowed";
        } else {
          status = classify(ans, true);
        }
        return {
          provider_key: t.key,
          label: t.label,
          group: t.group,
          doh_url: t.dohUrl,
          status,
          rcode: ans.rcode,
          ede: ans.ede,
          ips: ans.ips,
          cnames: ans.cnames,
          latency_ms: latencyMs,
          error: null,
        };
      } catch (e) {
        const msg = e instanceof Error ? e.message : String(e);
        const isCorsLike = /failed to fetch|networkerror|load failed/i.test(msg);
        const friendlyError =
          isCorsLike && !getCorsProxyUrl()
            ? "Blocked by browser CORS policy — configure a CORS proxy below or run locally"
            : msg;
        return {
          provider_key: t.key,
          label: t.label,
          group: t.group,
          doh_url: t.dohUrl,
          status: "error",
          rcode: null,
          ede: [],
          ips: [],
          cnames: [],
          latency_ms: null,
          error: friendlyError,
        };
      } finally {
        releaseHost(t.hostGroup);
      }
    },
    35,
  );

  return { domain, qtype: qtypeName, results };
}

export async function checkPrivacyInBrowser(provider: Provider): Promise<PrivacyCheckResult> {
  let qname_minimization: PrivacyCheckResult["qname_minimization"] = "unknown";
  let qname_detail = "Requires CORS or local server.";
  try {
    const ans = await browserDohQuery(provider.dohUrl, "qnamemintest.internet.nl", 16, false, 1);
    const joined = (ans.txts ?? []).join(" ").trim();
    if (joined) {
      qname_detail = joined;
      if (/HOORAY|minimi[sz]ation is enabled/i.test(joined)) qname_minimization = "pass";
      else if (/NO|not enabled|disabled/i.test(joined)) qname_minimization = "fail";
    }
  } catch (e) {
    qname_detail = e instanceof Error ? e.message : String(e);
  }

  let ecs_privacy: PrivacyCheckResult["ecs_privacy"] = "unknown";
  let ecs_detail = "Requires CORS or local server.";
  try {
    const ans = await browserDohQuery(provider.dohUrl, "o-o.myaddr.l.google.com", 16, false, 1);
    const txts = ans.txts ?? [];
    if (txts.length > 0) {
      ecs_detail = txts.join(" · ");
      ecs_privacy = txts.some((t) => /edns0-client-subnet/i.test(t)) ? "ecs_sent" : "no_ecs";
    }
  } catch (e) {
    ecs_detail = e instanceof Error ? e.message : String(e);
  }

  let dnssec_ad_flag: PrivacyCheckResult["dnssec_ad_flag"] = "unknown";
  let dnssec_ad_detail = "Requires CORS or local server.";
  try {
    const ans = await browserDohQuery(provider.dohUrl, "cloudflare.com", 1, false, 1);
    if (ans.ad === true) {
      dnssec_ad_flag = "pass";
      dnssec_ad_detail = "AD=1 returned for cloudflare.com";
    } else if (ans.ad === false) {
      dnssec_ad_flag = "fail";
      dnssec_ad_detail = "AD=0 returned for cloudflare.com";
    }
  } catch (e) {
    dnssec_ad_detail = e instanceof Error ? e.message : String(e);
  }

  return {
    provider_key: provider.key,
    label: provider.label,
    qname_minimization,
    qname_detail,
    ecs_privacy,
    ecs_detail,
    dnssec_ad_flag,
    dnssec_ad_detail,
  };
}
