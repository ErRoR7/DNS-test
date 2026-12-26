export { providerIps } from "../../shared/providerIps";
import {
  bandFor,
  bandLabelFor,
  gradeFor,
  groupTrackFor as sharedGroupTrackFor,
  SCORING_VERSION,
  scoringEraFor,
  type ScoreTrack,
} from "../../shared/scoring";
import type { Provider, Run } from "../../shared/types";

/**
 * Scoring v5 (per-group methodology): four tracks, one per leaderboard
 * group, each summing to 100 with its own weights. Scores are comparable
 * only within the same track AND the same scoring era — a Family 80, a
 * Privacy 80, a Threats 80 and an Unfiltered 80 measure different things.
 *
 * The weights below mirror the v5 contract for display (methodology table,
 * subscore maxima). The authoritative scoring implementation lives in
 * shared/scoring.ts; if these ever disagree, shared wins and this table is
 * the bug.
 */
export type GroupTrack = ScoreTrack;

export const TRACK_WEIGHTS: Record<GroupTrack, ReadonlyArray<{ key: string; label: string; points: number }>> = {
  privacy: [
    { key: "ads", label: "Ads", points: 35 },
    { key: "trackers", label: "Trackers", points: 35 },
    { key: "malware", label: "Malware", points: 18 },
    { key: "nrd", label: "Newly registered (NRD)", points: 2 },
    { key: "dnssec", label: "DNSSEC", points: 10 },
  ],
  family: [
    { key: "ads", label: "Ads", points: 25 },
    { key: "trackers", label: "Trackers", points: 25 },
    { key: "adult", label: "Adult content", points: 25 },
    { key: "malware", label: "Malware", points: 15 },
    { key: "dnssec", label: "DNSSEC", points: 10 },
  ],
  threats: [
    { key: "malware", label: "Malware", points: 35 },
    { key: "phishing", label: "Phishing", points: 25 },
    { key: "nrd", label: "Newly registered (NRD)", points: 10 },
    { key: "dnssec", label: "DNSSEC", points: 10 },
    { key: "ads", label: "Ads", points: 10 },
    { key: "trackers", label: "Trackers", points: 10 },
  ],
  unfiltered: [
    { key: "latency", label: "Latency", points: 30 },
    { key: "reliability", label: "Reliability", points: 25 },
    { key: "dnssec", label: "DNSSEC", points: 20 },
    { key: "correctness", label: "Correctness (no hijack / honest NXDOMAIN)", points: 15 },
    { key: "protocol", label: "Protocol support (DoH 5 + DoT 5)", points: 10 },
  ],
};

export function trackLabel(track: GroupTrack): string {
  switch (track) {
    case "privacy":
      return "Privacy";
    case "family":
      return "Family";
    case "threats":
      return "Threats";
    case "unfiltered":
      return "Unfiltered";
  }
}

/**
 * Track for a run/provider from its scope + catalog group (shared
 * groupTrackFor; this wrapper only tolerates missing scope/group on
 * custom or legacy rows). Family scope wins over the privacy catalog
 * group Family resolvers sit in; Control scope / unfiltered group is the
 * unfiltered track.
 */
export function groupTrackFor(scope: string | undefined, groupName: string | undefined): GroupTrack {
  return sharedGroupTrackFor(scope ?? "", groupName ?? null);
}

export function runTrack(run: Pick<Run, "scope" | "group_name">): GroupTrack {
  return groupTrackFor(run.scope, run.group_name);
}

/**
 * Subscore maxima per track (v5). The three stored subscores decompose the
 * composite on every track, but the split differs:
 *  - privacy:    Privacy = ads+trackers (70), Security = malware+NRD+DNSSEC (30)
 *  - family:     Privacy = ads+trackers+adult (75), Security = malware+DNSSEC (25)
 *  - threats:    Security = malware+phishing+NRD+DNSSEC (80), Privacy = ads+trackers (20)
 *  - unfiltered: Performance = latency+reliability+protocol (65),
 *                Security = DNSSEC+correctness (35), Privacy n/a
 * Pre-v5 runs keep their era's maxima (privacy 70/30; threats security 30
 * before v4, 100 from v4; performance was a 10-pt informational component
 * before v3 and unscored from v3).
 */
export interface SubscoreMaxima {
  security: number;
  privacy: number | null;
  performance: number | null;
}

export function subscoreMaxima(run: Pick<Run, "scope" | "group_name" | "scoring_version">): SubscoreMaxima {
  if (run.scoring_version >= 5) {
    switch (runTrack(run)) {
      case "family":
        return { security: 25, privacy: 75, performance: null };
      case "threats":
        return { security: 80, privacy: 20, performance: null };
      case "unfiltered":
        return { security: 35, privacy: null, performance: 65 };
      default:
        return { security: 30, privacy: 70, performance: null };
    }
  }
  if (run.scope === "Security-Only") {
    return { security: run.scoring_version >= 4 ? 100 : 30, privacy: null, performance: null };
  }
  return { security: 30, privacy: 70, performance: null };
}

/**
 * v5 run fields. Declared optional locally so the client compiles and
 * renders correctly whether or not the shared Run type / stored snapshot
 * carries them yet: absent fields read as "not measured", never as 0.
 */
export interface RunV5Fields {
  adult_blocked?: number | null;
  adult_tested?: number | null;
  phishing_blocked?: number | null;
  phishing_tested?: number | null;
  correctness_passed?: number | null;
  correctness_tested?: number | null;
  protocol_points?: number | null;
}

export type RunWithV5 = Run & RunV5Fields;

export interface CategoryCounts {
  blocked: number;
  tested: number;
}

function counts(blocked: number | null | undefined, tested: number | null | undefined): CategoryCounts | null {
  if (blocked === null || blocked === undefined || tested === null || tested === undefined) return null;
  return { blocked, tested };
}

/** Adult-content counts (family track, v5+); null when not measured. */
export function adultCounts(run: Run): CategoryCounts | null {
  const r = run as RunWithV5;
  return counts(r.adult_blocked, r.adult_tested);
}

/** Phishing counts (threats track, v5+; repartitioned out of malware); null when not measured. */
export function phishingCounts(run: Run): CategoryCounts | null {
  const r = run as RunWithV5;
  return counts(r.phishing_blocked, r.phishing_tested);
}

/** Correctness counts (unfiltered track, v5+): `blocked` holds probes passed. */
export function correctnessCounts(run: Run): CategoryCounts | null {
  const r = run as RunWithV5;
  return counts(r.correctness_passed, r.correctness_tested);
}

/** Protocol points, 0–10 (DoH 5 + DoT 5; ECS/DoQ not measured); null when not measured. */
export function protocolPoints(run: Run): number | null {
  const v = (run as RunWithV5).protocol_points;
  return v === null || v === undefined ? null : v;
}

export const GROUPS = [
  { key: "privacy", header: "Privacy & Ad Blocking" },
  { key: "family", header: "Family" },
  { key: "threats", header: "Threat Blocking Only" },
  { key: "unfiltered", header: "Unfiltered (No Blocking)" },
] as const;

export const GROUP_ORDER: Record<string, number> = {
  privacy: 0,
  family: 1,
  threats: 2,
  unfiltered: 3,
  custom: 4,
};

export function groupHeader(key: string): string {
  return GROUPS.find((g) => g.key === key)?.header ?? "Custom Providers";
}

/**
 * Leaderboard sections, one per v5 track. Family-scope resolvers get their
 * own top-level group (after Privacy & Ad Blocking in display order) —
 * since v5 they are scored on the family track (adult content measured),
 * and unfiltered resolvers are scored on the unfiltered track instead of
 * being unscored controls. Scores rank within a section only; they are
 * not comparable across sections.
 */
export const LEADERBOARD_GROUPS = [
  { key: "privacy", header: "Privacy & Ad Blocking" },
  { key: "family", header: "Family" },
  { key: "threats", header: "Threat Blocking Only" },
  { key: "unfiltered", header: "Unfiltered (No Blocking)" },
] as const;

/** Leaderboard section for a provider/run: Family scope wins over catalog group. */
export function leaderboardGroupOf(scope: string | undefined, group: string): string {
  return scope === "Family" ? "family" : group;
}

/**
 * Providers organized for the Compare picker: leaderboard group order
 * (Privacy, Family, Threat, Unfiltered), ranked within each group by
 * latest score descending (unscored last, label as tiebreak). Providers
 * in an unknown catalog group are appended as their own section so none
 * silently disappear from the picker.
 */
export function groupedProvidersForCompare(
  providers: Provider[],
  latestByKey: Map<string, Run>,
): Array<{ key: string; header: string; providers: Provider[] }> {
  const rank = (a: Provider, b: Provider) => {
    const sa = latestByKey.get(a.key)?.score ?? null;
    const sb = latestByKey.get(b.key)?.score ?? null;
    if (sa !== sb) {
      if (sa === null) return 1;
      if (sb === null) return -1;
      return sb - sa;
    }
    return a.label.localeCompare(b.label);
  };
  const sections: Array<{ key: string; header: string; providers: Provider[] }> =
    LEADERBOARD_GROUPS.map((g) => ({
      key: g.key,
      header: g.header,
      providers: providers
        .filter((p) => leaderboardGroupOf(p.scope, p.group) === g.key)
        .sort(rank),
    })).filter((s) => s.providers.length > 0);
  const known = new Set<string>(LEADERBOARD_GROUPS.map((g) => g.key));
  const extra = new Map<string, Provider[]>();
  for (const p of providers) {
    const g = leaderboardGroupOf(p.scope, p.group);
    if (!known.has(g)) extra.set(g, [...(extra.get(g) ?? []), p]);
  }
  for (const [key, list] of extra) sections.push({ key, header: key, providers: list.sort(rank) });
  return sections;
}

export interface TrendsProviderOption {
  key: string;
  label: string;
  count: number;
  score: number | null;
}

/**
 * Providers for the Historical Trends dropdown: only providers with at
 * least 2 runs (a trend needs two points), grouped in leaderboard order
 * (Privacy, Family, Threat, Unfiltered) and ranked within each group by
 * latest score descending (unscored last, label as tiebreak). Group and
 * score come from the provider's latest selected run (selectLatestRuns),
 * so legacy group_name values on old runs don't misfile anyone.
 */
export function groupedProvidersForTrends(
  runs: Run[],
): Array<{ key: string; header: string; providers: TrendsProviderOption[] }> {
  const counts = new Map<string, number>();
  for (const r of runs) counts.set(r.provider_key, (counts.get(r.provider_key) ?? 0) + 1);
  const latest = selectLatestRuns(runs);
  const options: Array<TrendsProviderOption & { group: string }> = [];
  for (const [key, count] of counts) {
    if (count < 2) continue;
    const run = latest.get(key);
    if (!run) continue;
    options.push({ key, label: run.label, count, score: run.score, group: runTrack(run) });
  }
  const rank = (a: TrendsProviderOption, b: TrendsProviderOption) => {
    if (a.score !== b.score) {
      if (a.score === null) return 1;
      if (b.score === null) return -1;
      return b.score - a.score;
    }
    return a.label.localeCompare(b.label);
  };
  return LEADERBOARD_GROUPS.map((g) => ({
    key: g.key,
    header: g.header,
    providers: options.filter((o) => o.group === g.key).sort(rank),
  })).filter((s) => s.providers.length > 0);
}

/**
 * Default Compare selection when no URL selection is present: the top
 * Privacy & Ad Blocking resolvers by latest score (Compare needs at
 * least 2 columns). Falls back to the top providers overall if Privacy
 * has fewer than 2 scored entries.
 */
export function defaultCompareKeys(providers: Provider[], latestByKey: Map<string, Run>): string[] {
  const sections = groupedProvidersForCompare(providers, latestByKey);
  const privacy = sections.find((s) => s.key === "privacy")?.providers ?? [];
  const scoredPrivacy = privacy.filter((p) => latestByKey.get(p.key)?.score != null);
  if (scoredPrivacy.length >= 2) return scoredPrivacy.slice(0, 2).map((p) => p.key);
  const all = sections.flatMap((s) => s.providers);
  return all.slice(0, Math.min(2, all.length)).map((p) => p.key);
}

/**
 * Auto-apply selection for a Compare group heading: the group's top 2
 * resolvers by latest score (scored first; unscored fill in only when the
 * group has fewer than 2 scored entries, so the click always yields a
 * valid 2-column comparison when the group has at least 2 members).
 */
export function topGroupCompareKeys(
  providers: Provider[],
  latestByKey: Map<string, Run>,
  groupKey: string,
): string[] {
  const section = groupedProvidersForCompare(providers, latestByKey).find((s) => s.key === groupKey);
  if (!section) return [];
  const scored = section.providers.filter((p) => latestByKey.get(p.key)?.score != null);
  const picked = scored.length >= 2 ? scored.slice(0, 2) : section.providers.slice(0, 2);
  return picked.map((p) => p.key);
}

/**
 * Which group (if any) the current Compare selection exactly matches as an
 * auto-applied top-2. Derived from the selection itself, so manual chip
 * toggles clear the active-group highlight automatically (or move it, if
 * the toggles happen to land on another group's top 2).
 */
export function activeCompareGroup(
  providers: Provider[],
  latestByKey: Map<string, Run>,
  selectedKeys: string[],
): string | null {
  if (selectedKeys.length !== 2) return null;
  const selected = new Set(selectedKeys);
  for (const section of groupedProvidersForCompare(providers, latestByKey)) {
    const top = topGroupCompareKeys(providers, latestByKey, section.key);
    if (top.length === 2 && top.every((k) => selected.has(k))) return section.key;
  }
  return null;
}

/**
 * Base blocking categories shown for every run. Adult (family) and
 * phishing (threats) are v5 additions rendered where measured — see
 * adultCounts/phishingCounts. Pre-v5, the malware sample combined malware
 * and phishing feeds; from v5 phishing is its own category and the
 * malware sample is malware/C2 only, so the malware label is era-aware
 * via categoryLabel.
 */
export const CATEGORIES = [
  { key: "ads", label: "Ads" },
  { key: "trackers", label: "Trackers" },
  { key: "malware", label: "Malware" },
  { key: "nrd", label: "Newly registered" },
] as const;

export type CatKey = (typeof CATEGORIES)[number]["key"] | "adult" | "phishing" | "correctness";

export function categoryLabel(key: CatKey, run?: Pick<Run, "scoring_version">): string {
  switch (key) {
    case "ads":
      return "Ads";
    case "trackers":
      return "Trackers";
    case "malware":
      return run && run.scoring_version < 5 ? "Malware / phishing" : "Malware";
    case "nrd":
      return "Newly registered";
    case "adult":
      return "Adult content";
    case "phishing":
      return "Phishing";
    case "correctness":
      return "Correctness";
  }
}

export function catScore(run: Run, cat: CatKey): CategoryCounts {
  switch (cat) {
    case "ads":
      return { blocked: run.ads_blocked, tested: run.ads_tested };
    case "trackers":
      return { blocked: run.trackers_blocked, tested: run.trackers_tested };
    case "malware":
      return { blocked: run.malware_blocked, tested: run.malware_tested };
    case "nrd":
      return { blocked: run.nrd_blocked, tested: run.nrd_tested };
    case "adult":
      return adultCounts(run) ?? { blocked: 0, tested: 0 };
    case "phishing":
      return phishingCounts(run) ?? { blocked: 0, tested: 0 };
    case "correctness":
      return correctnessCounts(run) ?? { blocked: 0, tested: 0 };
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
  // Pre-v5 unfiltered resolvers were unscored controls. From v5 they are
  // scored on the unfiltered track, so a missing v5 score is an ordinary
  // incomplete/unreliable result, never "Control".
  if (run.scoring_version < 5 && (run.score_status === "control" || run.scope === "Control")) return "Control";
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
 * Band text for display, with its track qualifier attached — every band
 * display goes through here so a bare band never implies cross-group
 * comparability. From v5 each group has its own track (Family adult
 * content IS scored; unfiltered resolvers are scored on performance), so
 * the qualifier is simply the track name. Pre-v5 runs keep their era's
 * caveats via shared bandLabelFor (Family: privacy track, adult-content
 * filtering not scored; Security-Only: threats track).
 */
export function runBandLabel(
  run: Pick<Run, "score" | "band" | "scope" | "group_name" | "scoring_version">,
): string | null {
  if (run.score === null) return run.band;
  if (run.scoring_version >= 5) {
    return bandLabelFor(run.score, run.scope, runTrack(run));
  }
  // Pre-v5 caveats are era-specific and no longer what shared bandLabelFor
  // produces (it is v5 track-aware), so they are spelled out here: Family
  // was scored on the privacy track with adult filtering unmeasured.
  // Derive from the score, never the stored band, so label/grade/color
  // cannot disagree even if a stored band is stale.
  const band = bandFor(run.score);
  if (run.scope === "Family") {
    return `${band} (Family scope, privacy track — adult-content filtering not scored)`;
  }
  if (run.scope === "Security-Only") return `${band} (threats track)`;
  return band;
}

/**
 * Grade, band, and color all derive from shared SCORE_BANDS — the grade
 * letter IS the band (Excellent=A … Minimal=F, "+" = upper half), so a
 * score can never show e.g. Moderate with a B.
 */
export function letterGrade(score: number | null): string | null {
  if (score === null) return null;
  return gradeFor(score);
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

export function gradeColor(grade: string): string {
  switch (grade.charAt(0)) {
    case "A":
      return bandColor("Excellent");
    case "B":
      return bandColor("Strong");
    case "C":
      return bandColor("Moderate");
    case "D":
      return bandColor("Limited");
    default:
      return bandColor("Minimal");
  }
}

/** Color for a composite score, from its band — use instead of stored band. */
export function scoreColor(score: number | null): string {
  return score === null ? "var(--red)" : bandColor(bandFor(score));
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
  malware: "Malware",
  // Pre-v5 detail splits of the combined malware/phishing sample.
  malware_phish: "↳ from phishing feeds",
  malware_c2: "↳ from malware / C2 list",
  phishing: "Phishing",
  adult: "Adult content",
  correctness: "Correctness — honest NXDOMAIN / no hijack (passed = correct answer)",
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
  urlhaus: "URLhaus",
  "blocklist-malware": "Blocklist Project — malware",
  "hagezi-nrd7": "HaGeZi NRD",
  "hagezi-nsfw": "HaGeZi NSFW",
  d3ward: "d3ward toolz",
  windowsspyblocker: "WindowsSpyBlocker",
  curated: "Curated list",
};

export const SAMPLE_CAT_LABELS: Record<string, string> = {
  ads: "Ads",
  trackers: "Trackers",
  malware: "Malware",
  phishing: "Phishing",
  adult: "Adult content",
  nrd: "Newly registered",
  overblock1: "Should resolve — Tier 1",
  overblock2: "Should resolve — Tier 2",
  cname: "CNAME-cloaked trackers",
};

/** What each sample category measures and where it is scored (v5). */
export const SAMPLE_CAT_DESCRIPTIONS: Record<string, string> = {
  ads: "Ad-serving domains. Scored on the privacy (35), family (25) and threats (10) tracks.",
  trackers: "Tracking / telemetry domains. Scored on the privacy (35), family (25) and threats (10) tracks.",
  malware:
    "Malware / C2 domains. Scored on the privacy (18), family (15) and threats (35) tracks. Before v5 this sample also contained the phishing feeds; from v5 phishing is sampled and scored separately.",
  phishing:
    "Phishing domains from Phishing.Database, OpenPhish and the URLhaus mirror, repartitioned out of the pre-v5 combined malware sample. Scored on the threats track (25). Every domain is control-validated (must resolve via the unfiltered controls) so dead phishing domains cannot inflate scores.",
  adult:
    "Adult-content domains from HaGeZi's NSFW list. Scored on the family track (25) — this is what separates Family resolvers from Privacy & Ad Blocking resolvers from v5 onward.",
  nrd: "Newly registered domains (HaGeZi 7-day NRD). Scored on the privacy (2) and threats (10) tracks.",
  overblock1: "Core services that must resolve; blocking one is a false positive (overblock penalty).",
  overblock2: "Popular services that should resolve; blocking one is a false positive (overblock penalty).",
  cname: "CNAME-cloaked trackers (informational; not scored).",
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

/**
 * Scoring-era label for a run. The v3 formula changed at
 * 2026-12-08T04:04:18Z without a scoring_version bump, so v3 runs split into
 * two non-comparable eras at that instant (runs earlier on Dec 8 are still
 * the old formula); v4 reweighted the two blocking tracks, v5 splits into
 * four per-group tracks, and baseline imports are their own partial era.
 * Scores must not be trended/compared across an era break as if they were
 * one series. Logic lives in shared/scoring (scoringEraFor) so client and
 * server agree on the split.
 */
export function scoringEra(run: Pick<Run, "scoring_version" | "created_at" | "is_baseline">): string {
  return scoringEraFor(run.scoring_version, run.created_at, run.is_baseline);
}

/**
 * Leaderboard run per provider. Preference: a complete current-era run
 * beats a complete older-era run, which beats a partial current-era run,
 * which beats a partial older-era run; anything else (pre-v5
 * control/incomplete/unreliable/legacy) ranks last. Within a rank the
 * newest run wins. This keeps a fresh partial/browser re-run or a stale
 * pre-v5 score from displacing the best comparable complete result, while
 * still surfacing partials when nothing complete exists. From v5
 * unfiltered resolvers are scored like everyone else, so their complete
 * v5 runs rank at the top instead of sitting in the control bucket.
 */
export function selectLatestRuns(runs: Run[]): Map<string, Run> {
  const rank = (r: Run): number => {
    const current = r.scoring_version >= SCORING_VERSION;
    if (r.score_status === "complete") return current ? 4 : 3;
    if (r.score_status === "partial") return current ? 2 : 1;
    return 0;
  };
  const m = new Map<string, Run>();
  for (const r of runs) {
    const cur = m.get(r.provider_key);
    if (!cur) {
      m.set(r.provider_key, r);
      continue;
    }
    const rr = rank(r);
    const rc = rank(cur);
    const tr = Date.parse(r.created_at) || 0;
    const tc = Date.parse(cur.created_at) || 0;
    if (rr > rc || (rr === rc && tr > tc)) m.set(r.provider_key, r);
  }
  return m;
}
