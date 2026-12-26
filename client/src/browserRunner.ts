import { z } from "zod";
import {
  runSchema,
  type CustomProvider,
  type DiffCategory,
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
  computeScore,
  SCORE_GATES_BROWSER,
  SCORE_GATES_QUICK,
  SCORING_VERSION,
  trackForScope,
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

/** Persist a locally produced run (e.g. current-DNS browser probe). */
export function saveLocalRun(run: Run, detail?: RunDetail): void {
  const runs = [run, ...getLocalRuns().filter((r) => r.id !== run.id)]
    .sort((a, b) => new Date(b.created_at).getTime() - new Date(a.created_at).getTime())
    .slice(0, 250);
  writeJson(LS_RUNS_KEY, runs);
  if (detail) {
    const details = readJson<Record<string, RunDetail>>(LS_DETAILS_KEY, {});
    details[String(run.id)] = detail;
    writeJson(LS_DETAILS_KEY, details);
  }
}

export function clearLocalRuns(): void {
  try {
    localStorage.removeItem(LS_RUNS_KEY);
    localStorage.removeItem(LS_DETAILS_KEY);
  } catch { /* ignore */ }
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
