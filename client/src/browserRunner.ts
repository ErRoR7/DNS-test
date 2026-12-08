import type {
  CustomProvider,
  DetailEntry,
  DiffCategory,
  DomainLookupResult,
  Job,
  PrivacyCheckResult,
  Provider,
  Run,
  RunDetail,
} from "../../shared/types";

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

const DNSSEC_VALID = ["cloudflare.com", "internetsociety.org"];
const DNSSEC_INVALID = ["dnssec-failed.org", "bad-dnssec.wb.sidnlabs.nl", "sigfail.verteiltesysteme.net"];

const LATENCY_CACHED_NAMES = [
  "google.com", "youtube.com", "facebook.com", "amazon.com",
  "netflix.com", "wikipedia.org", "github.com", "cloudflare.com",
];
const LATENCY_UNCACHED_ZONES = ["ietf.org", "w3.org", "mozilla.org", "apache.org", "kernel.org", "debian.org"];
const CONTROL_KEYS = new Set(["cloudflare", "google", "quad9-unfiltered", "controld-p0", "controld-uncensored"]);

/* ------------------------------------------------------------------ */
/* Browser DNS wire codec + DoH fetch                                  */
/* ------------------------------------------------------------------ */

interface DnsAnswer {
  rcode: number;
  ips: string[];
  ede: number[];
  nsid: string | null;
}

function encodeQuery(name: string, qtype: number, nsid = false): Uint8Array {
  const clean = name.trim().replace(/\.$/, "").toLowerCase();
  const labels = clean.split(".").filter(Boolean);
  const optRdlen = nsid ? 4 : 0;
  let len = 12 + 1 + 4 + 11 + optRdlen;
  for (const l of labels) len += 1 + l.length;
  const buf = new Uint8Array(len);
  const dv = new DataView(buf.buffer);
  dv.setUint16(0, 0);
  dv.setUint16(2, 0x0100); // RD=1
  dv.setUint16(4, 1);
  dv.setUint16(10, 1); // OPT
  let off = 12;
  for (const l of labels) {
    buf[off++] = l.length;
    for (let i = 0; i < l.length; i++) buf[off++] = l.charCodeAt(i) & 0x7f;
  }
  buf[off++] = 0;
  dv.setUint16(off, qtype);
  dv.setUint16(off + 2, 1);
  off += 4;
  buf[off++] = 0;
  dv.setUint16(off, 41);
  dv.setUint16(off + 2, 1232);
  dv.setUint32(off + 4, 0x00008000); // DO=1
  dv.setUint16(off + 8, optRdlen);
  if (nsid) {
    dv.setUint16(off + 10, 3);
    dv.setUint16(off + 12, 0);
  }
  return buf;
}

function skipName(buf: Uint8Array, off: number): number {
  for (let guard = 0; guard < 128; guard++) {
    if (off >= buf.length) return buf.length;
    const l = buf[off]!;
    if (l === 0) return off + 1;
    if ((l & 0xc0) === 0xc0) return Math.min(buf.length, off + 2);
    off += 1 + l;
  }
  return off;
}

function parseResponse(buf: Uint8Array): DnsAnswer {
  if (buf.length < 12) throw new Error("short DNS response");
  const dv = new DataView(buf.buffer, buf.byteOffset, buf.byteLength);
  let rcode = (buf[3] ?? 0) & 0x0f;
  const qd = dv.getUint16(4);
  const an = dv.getUint16(6);
  const ns = dv.getUint16(8);
  const ar = dv.getUint16(10);
  let off = 12;
  for (let i = 0; i < qd; i++) {
    off = skipName(buf, off) + 4;
  }
  const ips: string[] = [];
  const ede: number[] = [];
  let nsid: string | null = null;
  const total = an + ns + ar;
  for (let i = 0; i < total; i++) {
    off = skipName(buf, off);
    if (off + 10 > buf.length) break;
    const type = dv.getUint16(off);
    const ttl = dv.getUint32(off + 4);
    const rdlen = dv.getUint16(off + 8);
    const rdata = off + 10;
    if (rdata + rdlen > buf.length) break;
    if (i < an && type === 1 && rdlen === 4) {
      ips.push(`${buf[rdata]}.${buf[rdata + 1]}.${buf[rdata + 2]}.${buf[rdata + 3]}`);
    } else if (i < an && type === 28 && rdlen === 16) {
      const groups: string[] = [];
      for (let g = 0; g < 8; g++) groups.push(dv.getUint16(rdata + g * 2).toString(16));
      ips.push(groups.join(":"));
    }
    if (type === 41) {
      const extRcode = (ttl >>> 24) & 0xff;
      if (extRcode > 0) rcode = (extRcode << 4) | (rcode & 0x0f);
      let p = rdata;
      const end = rdata + rdlen;
      while (p + 4 <= end) {
        const code = dv.getUint16(p);
        const olen = dv.getUint16(p + 2);
        if (p + 4 + olen > end) break;
        if (code === 15 && olen >= 2) ede.push(dv.getUint16(p + 4));
        if (code === 3 && nsid === null && olen > 0) {
          let s = "";
          let printable = true;
          for (let k = 0; k < olen; k++) {
            const b = buf[p + 4 + k] ?? 0;
            if (b < 0x20 || b > 0x7e) {
              printable = false;
              break;
            }
            s += String.fromCharCode(b);
          }
          if (printable && s.trim()) nsid = s.trim().slice(0, 120);
        }
        p += 4 + olen;
      }
    }
    off = rdata + rdlen;
  }
  return { rcode, ips, ede, nsid };
}

function isSinkhole(ip: string): boolean {
  const s = ip.trim().toLowerCase();
  return (
    s === "0.0.0.0" ||
    s === "127.0.0.1" ||
    s === "::" ||
    s === "::1" ||
    s === "0:0:0:0:0:0:0:0" ||
    s === "0:0:0:0:0:0:0:1" ||
    s.startsWith("146.112.61.")
  );
}

function hasRealA(ans: DnsAnswer): boolean {
  return ans.rcode === 0 && ans.ips.some((ip) => !isSinkhole(ip));
}

function classify(ans: DnsAnswer, canaryAlive: boolean): "blocked" | "allowed" | "error" {
  if (ans.ede.includes(18)) return "error";
  if (ans.ede.includes(15) || ans.ede.includes(16) || ans.ede.includes(17)) return "blocked";
  if (ans.rcode === 2) return "error";
  if (ans.rcode === 3) return "blocked";
  if (ans.rcode === 5) return canaryAlive ? "blocked" : "error";
  if (ans.rcode !== 0) return "error";
  if (ans.ips.length === 0) return "blocked";
  if (ans.ips.every(isSinkhole)) return "blocked";
  return "allowed";
}

function base64UrlEncode(bytes: Uint8Array): string {
  let bin = "";
  for (let i = 0; i < bytes.length; i++) bin += String.fromCharCode(bytes[i]!);
  return btoa(bin).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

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
    const wire = encodeQuery(domain, qtype, nsid);
    const res = await fetchWithTimeout(`${targetUrl}${sep}dns=${base64UrlEncode(wire)}`, {
      method: "GET",
    });
    if (!res.ok) throw new Error(`HTTP ${res.status}`);
    const buf = new Uint8Array(await res.arrayBuffer());
    return parseResponse(buf);
  }

  if (mode === "proxy-post") {
    const wire = encodeQuery(domain, qtype, nsid);
    const res = await fetchWithTimeout(targetUrl, {
      method: "POST",
      headers: { "content-type": "application/dns-message", accept: "application/dns-message" },
      body: wire as unknown as ArrayBuffer,
    });
    if (!res.ok) throw new Error(`HTTP ${res.status}`);
    const buf = new Uint8Array(await res.arrayBuffer());
    return parseResponse(buf);
  }

  // json-get fallback (works on Cloudflare, Control D, etc.)
  const res = await fetchWithTimeout(`${targetUrl}${sep}name=${encodeURIComponent(domain)}&type=${qtype}`, {
    method: "GET",
    headers: { accept: "application/dns-json" },
  });
  if (!res.ok) throw new Error(`HTTP ${res.status}`);
  const data = (await res.json()) as { Status?: number; Answer?: Array<{ type: number; data: string }> };
  const ips = (data.Answer ?? [])
    .filter((a) => a.type === qtype && (qtype === 1 || qtype === 28))
    .map((a) => a.data);
  return { rcode: data.Status ?? 0, ips, ede: [], nsid: null };
}

async function browserDohQuery(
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

function bandFor(score: number): string {
  if (score >= 85) return "Excellent";
  if (score >= 70) return "Strong";
  if (score >= 55) return "Moderate";
  if (score >= 40) return "Limited";
  return "Minimal";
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

/** Saves any run (e.g. Current DNS or Custom DNS check) into localStorage history. */
export function saveRunLocally(run: Run, detail?: RunDetail): void {
  const existing = getLocalRuns().filter((r) => r.id !== run.id);
  writeJson(LS_RUNS_KEY, [run, ...existing].slice(0, 200));
  if (detail) {
    const details = readJson<Record<string, RunDetail>>(LS_DETAILS_KEY, {});
    details[String(run.id)] = detail;
    writeJson(LS_DETAILS_KEY, details);
  }
  notifyQueue();
}

/** Imports runs from an exported dns-runs.json array or a full data.json snapshot. */
export function importRunsLocally(rawText: string): number {
  const parsed = JSON.parse(rawText) as unknown;
  let incoming: Run[] = [];
  if (Array.isArray(parsed)) {
    incoming = parsed as Run[];
  } else if (
    parsed &&
    typeof parsed === "object" &&
    Array.isArray((parsed as { listRuns?: { runs?: unknown[] } }).listRuns?.runs)
  ) {
    incoming = (parsed as { listRuns: { runs: Run[] } }).listRuns.runs;
  } else {
    throw new Error("Expected a JSON array of runs or a data.json snapshot.");
  }
  const valid = incoming.filter(
    (r): r is Run => !!r && typeof r === "object" && typeof r.provider_key === "string" && typeof r.label === "string",
  );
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

function kickBrowserWorkers() {
  while (activeBrowserWorkers < 2) {
    const runningGroups = new Set(queueItems.filter((q) => q.job.status === "running").map((q) => q.hostGroup));
    const next = queueItems.find((q) => q.job.status === "queued" && !runningGroups.has(q.hostGroup));
    if (!next) break;
    activeBrowserWorkers++;
    next.job.status = "running";
    next.job.started_at = new Date().toISOString();
    next.job.phase = "Checking endpoint";
    notifyQueue();

    void executeBrowserJob(next).finally(() => {
      activeBrowserWorkers--;
      notifyQueue();
      kickBrowserWorkers();
    });
  }
}

async function executeBrowserJob(item: BrowserJobInternal): Promise<void> {
  const { job, dohUrl } = item;
  const customList = item.customDomains?.filter((d) => d.includes(".")) ?? [];
  const total =
    1 +
    BROWSER_ADS.length +
    BROWSER_TRACKERS.length +
    BROWSER_MALWARE.length +
    BROWSER_OVERBLOCK1.length +
    BROWSER_OVERBLOCK2.length +
    DNSSEC_VALID.length +
    DNSSEC_INVALID.length +
    customList.length +
    1 +
    LATENCY_CACHED_NAMES.length * 2 +
    6;

  job.queries_total = total;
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
    // 1. Connectivity + CORS probe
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

    const runCat = async (phase: string, domains: string[]) => {
      job.phase = phase;
      notifyQueue();
      const detail = await pooled(domains, 4, async (domain): Promise<DetailEntry> => {
        try {
          const ans = await browserDohQuery(dohUrl, domain);
          const status = classify(ans, canaryAlive);
          return {
            domain,
            status,
            rcode: ans.rcode,
            ede: ans.ede,
            ips: ans.ips,
            source: "curated",
            ...(ans.rcode === 5 ? { canaryRcode } : {}),
          };
        } catch {
          return { domain, status: "error", source: "curated" };
        } finally {
          tick();
        }
      });
      const errors = detail.filter((d) => d.status === "error").length;
      const blocked = detail.filter((d) => d.status === "blocked").length;
      return { blocked, tested: detail.length - errors, errors, total: detail.length, detail };
    };

    const tier1 = await runCat("Overblocking (Tier 1)", BROWSER_OVERBLOCK1);
    const tier2 = await runCat("Overblocking (Tier 2)", BROWSER_OVERBLOCK2);
    const ads = await runCat("Ads", BROWSER_ADS);
    const trackers = await runCat("Trackers", BROWSER_TRACKERS);
    const malware = await runCat("Malware / phishing", BROWSER_MALWARE);
    const custom = customList.length > 0 ? await runCat("Your domains", customList) : null;

    // 3. DNSSEC
    job.phase = "DNSSEC";
    notifyQueue();
    let validOk = 0;
    let invalidOk = 0;
    let dnssecErrors = 0;
    const dnssecDetail: DetailEntry[] = [];
    for (const d of DNSSEC_VALID) {
      try {
        const ans = await browserDohQuery(dohUrl, d);
        const ok = hasRealA(ans);
        if (ok) validOk++;
        dnssecDetail.push({ domain: d, status: ok ? "resolved" : `rcode ${ans.rcode}` });
      } catch {
        dnssecErrors++;
        dnssecDetail.push({ domain: d, status: "error" });
      }
      tick();
    }
    for (const d of DNSSEC_INVALID) {
      try {
        const ans = await browserDohQuery(dohUrl, d);
        const ok = ans.rcode === 2;
        if (ok) invalidOk++;
        dnssecDetail.push({ domain: d, status: ok ? "SERVFAIL" : `rcode ${ans.rcode}` });
      } catch {
        dnssecErrors++;
        dnssecDetail.push({ domain: d, status: "error" });
      }
      tick();
    }
    const dnssecTotal = DNSSEC_VALID.length + DNSSEC_INVALID.length;
    const dnssecLevel: "pass" | "partial" | "fail" =
      validOk === DNSSEC_VALID.length && invalidOk === DNSSEC_INVALID.length
        ? "pass"
        : validOk === DNSSEC_VALID.length && invalidOk === DNSSEC_INVALID.length - 1
          ? "partial"
          : "fail";
    const dnssecPoints =
      dnssecErrors >= dnssecTotal ? null : dnssecLevel === "pass" ? 10 : dnssecLevel === "partial" ? 5 : 0;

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

    const scoredQueries =
      ads.total + trackers.total + malware.total + tier1.total + tier2.total + dnssecTotal + 23;
    const scoredErrors =
      ads.errors + trackers.errors + malware.errors + tier1.errors + tier2.errors + dnssecErrors + latencyFailures;
    const errorRate = scoredQueries > 0 ? scoredErrors / scoredQueries : 0;

    // Score calculation (browser-live runs mark partial because NRD/large malware feeds require server)
    const isControl = CONTROL_KEYS.has(job.provider_key);
    const threatsOnly = item.scope === "Security-Only";
    const adsRate = ads.tested > 0 ? ads.blocked / ads.tested : 0;
    const trkRate = trackers.tested > 0 ? trackers.blocked / trackers.tested : 0;
    const malRate = malware.tested > 0 ? malware.blocked / malware.tested : 0;
    const dnsPts = dnssecPoints ?? 0;

    const securityScore = Math.round((30 * malRate + dnsPts) * 10) / 10;
    const privacyScore = threatsOnly ? null : Math.round((20 * adsRate + 20 * trkRate) * 10) / 10;

    let score: number | null = null;
    let band: string | null = null;
    let scoreStatus = "partial";

    if (isControl) {
      scoreStatus = "control";
    } else if (errorRate > 0.15) {
      scoreStatus = "unreliable";
    } else if (tier1.blocked >= 4) {
      scoreStatus = "high-overblock";
    } else {
      const raw = threatsOnly
        ? 75 * malRate + dnsPts
        : 35 * malRate + 25 * adsRate + 25 * trkRate + dnsPts;
      const avail = threatsOnly ? (dnssecPoints !== null ? 85 : 75) : dnssecPoints !== null ? 95 : 85;
      const base = (raw / avail) * 100;
      const overblockPenalty = Math.min(30, 5 * tier1.blocked + 1.5 * tier2.blocked);
      const errorPenalty = errorRate <= 0.02 ? 0 : (10 * (errorRate - 0.02)) / 0.13;
      score = Math.round(Math.max(0, Math.min(100, base - overblockPenalty - errorPenalty)));
      band = bandFor(score);
    }

    const runId = Date.now();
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
      nrd_blocked: 0,
      nrd_tested: 0,
      tier1_blocked: tier1.blocked,
      tier1_tested: tier1.tested,
      tier2_blocked: tier2.blocked,
      tier2_tested: tier2.tested,
      tier1_errors: tier1.errors,
      tier2_errors: tier2.errors,
      churn_note: "Measured live from your browser (compact curated set; NRD & full malware feeds run on server).",
      dnssec_pass: dnssecLevel === "pass",
      dnssec_level: dnssecLevel,
      scoring_version: 3,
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
      scope: item.scope,
      score_status: scoreStatus,
      degraded: errorRate > 0.02 && errorRate <= 0.15,
      custom_blocked: custom ? custom.blocked : null,
      custom_tested: custom ? custom.tested : null,
      sample_date: today,
      sample_set_id: "browser-live",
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
      nrd: [],
      custom: custom?.detail ?? [],
      overblock1: tier1.detail,
      overblock2: tier2.detail,
      cname: [],
      dnssec: dnssecDetail,
      aaaa: [],
    };

    const existingRuns = getLocalRuns();
    writeJson(LS_RUNS_KEY, [run, ...existingRuns].slice(0, 150));
    const existingDetails = readJson<Record<string, RunDetail>>(LS_DETAILS_KEY, {});
    existingDetails[String(runId)] = detail;
    writeJson(LS_DETAILS_KEY, existingDetails);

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
  const domain = rawDomain.trim().toLowerCase().replace(/\.$/, "");
  if (!domain || !domain.includes(".")) throw new Error("Enter a valid domain name (e.g. ad.doubleclick.net).");
  const qtype = qtypeName === "AAAA" ? 28 : qtypeName === "CNAME" ? 5 : 1;
  const customs = getLocalCustomProviders();
  const targets = [
    ...catalog.map((p) => ({ key: p.key, label: p.label, group: p.group, dohUrl: p.dohUrl })),
    ...customs.map((c) => ({ key: `custom:${c.doh_url}`, label: c.label, group: "custom", dohUrl: c.doh_url })),
  ];

  const results = await pooled(targets, 8, async (t): Promise<DomainLookupResult> => {
    const t0 = performance.now();
    try {
      const ans = await browserDohQuery(t.dohUrl, domain, qtype);
      const latencyMs = Math.round((performance.now() - t0) * 10) / 10;
      const status = classify(ans, true);
      return {
        provider_key: t.key,
        label: t.label,
        group: t.group,
        doh_url: t.dohUrl,
        status,
        rcode: ans.rcode,
        ede: ans.ede,
        ips: ans.ips,
        cnames: [],
        latency_ms: latencyMs,
        error: null,
      };
    } catch (e) {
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
        error: e instanceof Error ? e.message : String(e),
      };
    }
  });

  return { domain, qtype: qtypeName, results };
}

export async function checkPrivacyInBrowser(provider: Provider): Promise<PrivacyCheckResult> {
  // In browser mode, we can check DNSSEC AD via dns-json or wire, while TXT probes need CORS
  const proxy = getCorsProxyUrl();
  const targetUrl = proxy ? `${proxy}?target=${encodeURIComponent(provider.dohUrl)}` : provider.dohUrl;
  const sep = targetUrl.includes("?") ? "&" : "?";

  const jsonTxt = async (name: string): Promise<string[]> => {
    const res = await fetchWithTimeout(`${targetUrl}${sep}name=${encodeURIComponent(name)}&type=16`, {
      headers: { accept: "application/dns-json" },
    });
    if (!res.ok) throw new Error(`HTTP ${res.status}`);
    const data = (await res.json()) as { Answer?: Array<{ type: number; data: string }> };
    return (data.Answer ?? []).filter((a) => a.type === 16).map((a) => a.data.replace(/^"|"$/g, ""));
  };

  let qname_minimization: PrivacyCheckResult["qname_minimization"] = "unknown";
  let qname_detail = "Requires CORS or local server.";
  try {
    const txts = await jsonTxt("qnamemintest.internet.nl");
    const joined = txts.join(" ").trim();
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
    const txts = await jsonTxt("o-o.myaddr.l.google.com");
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
    const res = await fetchWithTimeout(`${targetUrl}${sep}name=cloudflare.com&type=1`, {
      headers: { accept: "application/dns-json" },
    });
    if (res.ok) {
      const data = (await res.json()) as { AD?: boolean };
      if (data.AD === true) {
        dnssec_ad_flag = "pass";
        dnssec_ad_detail = "AD=1 returned for cloudflare.com";
      } else if (data.AD === false) {
        dnssec_ad_flag = "fail";
        dnssec_ad_detail = "AD=0 returned for cloudflare.com";
      }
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
