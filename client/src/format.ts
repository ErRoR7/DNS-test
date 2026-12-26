export { providerIps } from "../../shared/providerIps";
import { bandLabelFor, scoringEraFor } from "../../shared/scoring";
import type { Run } from "../../shared/types";

export const GROUPS = [
  { key: "privacy", header: "Privacy & Ad Blocking" },
  { key: "threats", header: "Threat Blocking Only" },
  { key: "unfiltered", header: "Unfiltered (No Blocking)" },
] as const;

export const GROUP_ORDER: Record<string, number> = {
  privacy: 0,
  threats: 1,
  unfiltered: 2,
  custom: 3,
};

export function groupHeader(key: string): string {
  return GROUPS.find((g) => g.key === key)?.header ?? "Custom Providers";
}

export const CATEGORIES = [
  { key: "ads", label: "Ads" },
  { key: "trackers", label: "Trackers" },
  { key: "malware", label: "Malware / phishing" },
  { key: "nrd", label: "Newly registered" },
] as const;

export type CatKey = (typeof CATEGORIES)[number]["key"];

export function catScore(run: Run, cat: CatKey): { blocked: number; tested: number } {
  switch (cat) {
    case "ads":
      return { blocked: run.ads_blocked, tested: run.ads_tested };
    case "trackers":
      return { blocked: run.trackers_blocked, tested: run.trackers_tested };
    case "malware":
      return { blocked: run.malware_blocked, tested: run.malware_tested };
    case "nrd":
      return { blocked: run.nrd_blocked, tested: run.nrd_tested };
  }
}

export function pct(blocked: number, tested: number): number | null {
  if (tested <= 0) return null;
  return Math.round((blocked / tested) * 1000) / 10;
}

export function wilson(blocked: number, tested: number): string | null {
  if (tested <= 0) return null;
  const z = 1.96;
  const p = blocked / tested;
  const denom = 1 + (z * z) / tested;
  const centre = (p + (z * z) / (2 * tested)) / denom;
  const margin = (z * Math.sqrt((p * (1 - p)) / tested + (z * z) / (4 * tested * tested))) / denom;
  const lo = Math.max(0, Math.round((centre - margin) * 1000) / 10);
  const hi = Math.min(100, Math.round((centre + margin) * 1000) / 10);
  return `95% CI ${lo}–${hi}%`;
}

export function barColor(p: number | null): string {
  if (p === null || p === 0) return "var(--border-strong)";
  if (p >= 70) return "var(--accent)";
  if (p >= 30) return "var(--amber)";
  return "var(--coral)";
}

export function fmtTime(iso: string): string {
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return iso;
  return d.toLocaleString(undefined, { month: "short", day: "numeric", hour: "numeric", minute: "2-digit" });
}

export function fmtElapsed(startedAt: string | null, now: number): string {
  if (!startedAt) return "0:00";
  const s = Math.max(0, Math.floor((now - new Date(startedAt).getTime()) / 1000));
  return `${Math.floor(s / 60)}:${String(s % 60).padStart(2, "0")}`;
}

export function latencyBand(ms: number | null): { label: string; color: string } | null {
  if (ms === null) return null;
  if (ms <= 75) return { label: "Fast", color: "var(--accent)" };
  if (ms <= 200) return { label: "Fair", color: "var(--amber)" };
  return { label: "Slow", color: "var(--coral)" };
}

export function scoreLabel(run: Run): string {
  if (run.score !== null) return String(run.score);
  if (run.score_status === "control" || run.scope === "Control") return "Control";
  // Baseline imports are partial historical counts with no composite score;
  // label them distinctly instead of a generic Legacy/Incomplete. Covers
  // both current imports (score_status "partial") and older stored/snapshot
  // rows still carrying "legacy".
  if (run.is_baseline) return "Baseline (partial)";
  if (run.score_status === "unreliable") return "Unreliable";
  if (run.score_status === "high-overblock") return "High overblock";
  if (run.score_status === "legacy") return "Legacy";
  return "Incomplete";
}

/**
 * Band text for display, with its scope caveat attached. Family resolvers
 * are scored on the privacy track (adult-content filtering not measured) and
 * Security-Only on the threats track, so the bare band must never be shown
 * without that qualifier — every band display goes through here.
 */
export function runBandLabel(run: Pick<Run, "score" | "band" | "scope">): string | null {
  if (run.score !== null) return bandLabelFor(run.score, run.scope);
  return run.band;
}

export function letterGrade(score: number | null): string | null {
  if (score === null) return null;
  if (score >= 90) return "A+";
  if (score >= 82) return "A";
  if (score >= 74) return "B+";
  if (score >= 66) return "B";
  if (score >= 55) return "C";
  if (score >= 40) return "D";
  return "F";
}

export function gradeColor(grade: string): string {
  if (grade.startsWith("A")) return "var(--accent)";
  if (grade.startsWith("B")) return "var(--mint)";
  if (grade === "C") return "var(--amber)";
  if (grade === "D") return "var(--coral)";
  return "var(--red)";
}

export function bandColor(band: string | null): string {
  switch (band) {
    case "Excellent":
      return "var(--accent)";
    case "Strong":
      return "var(--mint)";
    case "Moderate":
      return "var(--amber)";
    case "Limited":
      return "var(--coral)";
    default:
      return "var(--red)";
  }
}

export function dnssecLabel(run: Run): string {
  if (run.dnssec_level) return run.dnssec_level.toUpperCase();
  if (run.dnssec_pass === null) return "—";
  return run.dnssec_pass ? "PASS" : "FAIL";
}

export function reliabilityPct(run: Run): number | null {
  if (run.error_rate === null) return null;
  return Math.round((1 - run.error_rate) * 1000) / 10;
}

export function safeAccuracyPct(run: Run): number | null {
  const tested = run.tier1_tested + run.tier2_tested;
  if (tested <= 0) return null;
  const allowed = tested - run.tier1_blocked - run.tier2_blocked;
  return Math.round((allowed / tested) * 1000) / 10;
}

export const DETAIL_LABELS: Record<string, string> = {
  ads: "Ads",
  trackers: "Trackers",
  malware: "Malware / phishing (combined)",
  malware_phish: "↳ from phishing feeds",
  malware_c2: "↳ from malware / C2 list",
  nrd: "Newly registered",
  custom: "Your domains",
  overblock1: "Should resolve — Tier 1 (blocked = false positive)",
  overblock2: "Should resolve — Tier 2 (blocked = false positive)",
  cname: "CNAME-cloaked trackers",
  dnssec: "DNSSEC checks",
  aaaa: "AAAA spot-check",
};

export const SOURCE_LABELS: Record<string, string> = {
  "phishing-db": "Phishing.Database",
  "cert-pl": "CERT.PL",
  openphish: "OpenPhish",
  "blocklist-malware": "Blocklist Project — malware",
  "hagezi-nrd7": "HaGeZi NRD",
  d3ward: "d3ward toolz",
  windowsspyblocker: "WindowsSpyBlocker",
  curated: "Curated list",
};

export const SAMPLE_CAT_LABELS: Record<string, string> = {
  ads: "Ads",
  trackers: "Trackers",
  malware: "Malware / phishing",
  nrd: "Newly registered",
  overblock1: "Should resolve — Tier 1",
  overblock2: "Should resolve — Tier 2",
  cname: "CNAME-cloaked trackers",
};

export function sourceLabel(source: string | undefined): string {
  if (!source) return "Unknown source";
  return SOURCE_LABELS[source] ?? source;
}

export function rcodeName(rcode: number | null | undefined): string {
  if (rcode === null || rcode === undefined) return "unreachable";
  switch (rcode) {
    case 0:
      return "NOERROR (0)";
    case 2:
      return "SERVFAIL (2)";
    case 3:
      return "NXDOMAIN (3)";
    case 5:
      return "REFUSED (5)";
    default:
      return `rcode ${rcode}`;
  }
}

export function downloadFile(filename: string, content: string, type: string): void {
  const blob = new Blob([content], { type });
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url;
  a.download = filename;
  a.click();
  setTimeout(() => URL.revokeObjectURL(url), 5000);
}

function csvCell(v: unknown): string {
  let s = v === null || v === undefined ? "" : String(v);
  if (/^[=+\-@\t\r]/.test(s)) s = `'${s}`;
  return s.includes(",") || s.includes('"') || s.includes("\n") ? `"${s.replace(/"/g, '""')}"` : s;
}

/** Client-side CSV generator so Export works even in static snapshot mode. */
export function buildRunsCsv(runs: Run[]): string {
  const header =
    "id,label,provider_key,score,band,scope,score_status,scoring_version,runner_config_version,throttle_retries,security,privacy,performance,latency_median_ms,latency_p95_ms,latency_connect_ms,latency_p90_ms,latency_warm_median_ms,latency_uncached_median_ms,latency_pop,latency_probe_failures,ads,trackers,malware,nrd,tier1_blocked,tier2_blocked,dnssec_pass,dnssec_level,error_rate,score_flags,sample_set_id,created_at";
  const lines = runs.map((r) =>
    [
      r.id,
      r.label,
      r.provider_key,
      r.score ?? "",
      r.band ?? "",
      r.scope,
      r.score_status,
      r.scoring_version,
      r.runner_config_version,
      r.throttle_retries,
      r.security_score ?? "",
      r.privacy_score ?? "",
      r.performance_score ?? "",
      r.latency_median_ms ?? "",
      r.latency_p95_ms ?? "",
      r.latency_connect_ms ?? "",
      r.latency_p90_ms ?? "",
      r.latency_warm_median_ms ?? "",
      r.latency_uncached_median_ms ?? "",
      r.latency_pop ?? "",
      r.latency_probe_failures ?? "",
      `${r.ads_blocked}/${r.ads_tested}`,
      `${r.trackers_blocked}/${r.trackers_tested}`,
      `${r.malware_blocked}/${r.malware_tested}`,
      `${r.nrd_blocked}/${r.nrd_tested}`,
      r.tier1_blocked,
      r.tier2_blocked,
      r.dnssec_pass ?? "",
      r.dnssec_level ?? "",
      r.error_rate ?? "",
      (r.score_flags ?? []).join(";"),
      r.sample_set_id,
      r.created_at,
    ]
      .map(csvCell)
      .join(","),
  );
  return [header, ...lines].join("\n");
}

/**
 * Scoring-era label for a run. The v3 formula changed at
 * 2026-12-08T04:04:18Z without a scoring_version bump, so v3 runs split into
 * two non-comparable eras at that instant (runs earlier on Dec 8 are still
 * the old formula); v4 is the next formula, and baseline imports are their
 * own partial era. Scores must not be trended/compared across an era break
 * as if they were one series. Logic lives in shared/scoring (scoringEraFor)
 * so client and server agree on the split.
 */
export function scoringEra(run: Pick<Run, "scoring_version" | "created_at" | "is_baseline">): string {
  return scoringEraFor(run.scoring_version, run.created_at, run.is_baseline);
}
