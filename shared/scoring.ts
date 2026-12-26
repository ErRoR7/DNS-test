import { isSinkhole, type DnsAnswer } from "./dnsWire";

export const CORE_CATEGORIES = ["ads", "trackers", "malware", "adult", "phishing"] as const;
export const SECONDARY_CATEGORIES = ["nrd", "dnssec"] as const;
export const INFORMATIONAL_CATEGORIES = ["cname", "aaaa"] as const;

export const DNSSEC_VALID: string[] = ["cloudflare.com", "internetsociety.org"];
/** Three reliably broken DNSSEC test domains that validating resolvers reject with SERVFAIL. */
export const DNSSEC_INVALID: string[] = [
  "dnssec-failed.org",
  "sigfail.verteiltesysteme.net",
  "rhybar.cz",
];

/**
 * Scoring version history — stored runs are NEVER rewritten when this bumps;
 * trends/leaderboards must segment or filter by `scoring_version` instead of
 * mixing versions (a cross-version delta is a formula change, not a resolver
 * change).
 *
 *  - v1/v2: legacy/baseline formulas.
 *  - v3: TWO different formulas share this number. The formula changed at
 *    2026-12-08T04:04:18Z (commit bfb0736) without a version bump, so v3
 *    runs before that instant and v3 runs from that instant onward are NOT
 *    comparable either; any trend crossing it shows a fake jump. Treat
 *    pre/post-change v3 as separate series (see scoringEraFor).
 *  - v4: NRD weight cut to its evidence (best observed NRD block
 *    rate 4.5%, mean 0.57% — at v3 weights it was dead weight capping the
 *    threats track near 85 and no Security-Only resolver could pass 60);
 *    freed points moved to malware. DNSSEC credit is smoothed by probe
 *    fraction instead of the 10/5/0 coin flip. Overblock penalty always
 *    applies and an under-tested overblock suite flags the run partial.
 *    Threats-track security subscore now decomposes the composite.
 *    Missing-component handling was tightened before any v4 run was stored
 *    (data.json held zero v4 runs, verified 2026-12-26, so this tweak
 *    rewrites no stored score and needs no v5): an unmeasured NRD/DNSSEC
 *    component earns 0 of its weight instead of being renormalized away,
 *    which used to inflate partial runs above their complete-run score.
 *  - v5 (current): PER-GROUP methodology — four tracks, one per leaderboard
 *    group, each scored on what that group is for. Privacy keeps the v4
 *    weights. Family gets its own track with adult-content blocking scored
 *    (25) instead of the v4 "Family scope, privacy track — adult filtering
 *    not scored" caveat. Threats splits malware/phishing (35/25) and adds
 *    small ads/trackers weights (10/10) so incidental privacy blocking is
 *    visible but cannot carry the score. Unfiltered resolvers are now
 *    SCORED (no longer unscored controls): latency 30 + reliability 25 +
 *    DNSSEC 20 + correctness 15 + protocol support 10, with blocking at
 *    zero weight (observed blocking is flagged, not rewarded or penalized)
 *    and no overblock penalty. The no-inflate rule extends to every new
 *    component: unmeasured/under-gate earns 0 of its weight plus a partial
 *    flag, never renormalization. ECS and DoQ are not measured or scored.
 */
export const SCORING_VERSION = 5;

/** Instant the v3 formula changed without a scoring_version bump. */
export const V3_FORMULA_CHANGE_AT = "2026-12-08T04:04:18Z";

/**
 * Scoring-era label for a stored run. The v3 formula changed at
 * V3_FORMULA_CHANGE_AT without a version bump, so v3 splits into two
 * non-comparable eras at that exact instant (not at UTC midnight — runs
 * earlier on 2026-12-08 are still the old formula). Baseline imports are
 * their own era: historical partial counts, never comparable to a full run
 * even when the import-time formula version matches. Scores must not be
 * trended/compared across an era break as if they were one series.
 */
export function scoringEraFor(scoringVersion: number, createdAt: string, isBaseline = false): string {
  if (isBaseline) return `v${scoringVersion} baseline (partial)`;
  if (scoringVersion === 3) {
    const t = Date.parse(createdAt);
    if (Number.isNaN(t)) return "v3 (era unknown)";
    return t < Date.parse(V3_FORMULA_CHANGE_AT)
      ? "v3 (pre-Dec 8 04:04 UTC formula)"
      : "v3 (post-Dec 8 04:04 UTC formula)";
  }
  return `v${scoringVersion}`;
}

/** v5 component weights (points of 100). Each track sums to 100. */
export const SCORE_WEIGHTS = {
  privacy: { ads: 35, trackers: 35, malware: 18, nrd: 2, dnssec: 10 },
  family: { ads: 25, trackers: 25, malware: 15, adult: 25, dnssec: 10 },
  threats: { malware: 35, phishing: 25, nrd: 10, dnssec: 10, ads: 10, trackers: 10 },
  // ECS / DoQ are deliberately absent: not measured, not scored.
  unfiltered: { latency: 30, reliability: 25, dnssec: 20, correctness: 15, protocol: 10 },
} as const;

export type ScoreTrack = "privacy" | "family" | "threats" | "unfiltered";

/**
 * v5 track for a provider: Family scope (or a family group) is its own
 * track; the threats group is the threats track; the unfiltered group or
 * Control scope is the unfiltered track; everything else is privacy.
 * Security-Only scope also maps to threats so scope-only callers (custom
 * endpoints, older rows without a group) keep their v4 meaning.
 */
export function groupTrackFor(scope: string, groupName?: string | null): ScoreTrack {
  if (scope === "Family" || groupName === "family") return "family";
  if (groupName === "threats") return "threats";
  if (groupName === "unfiltered" || scope === "Control") return "unfiltered";
  if (scope === "Security-Only") return "threats";
  return "privacy";
}

/** Scope-only wrapper kept for existing callers (see groupTrackFor). */
export function trackForScope(scope: string): ScoreTrack {
  return groupTrackFor(scope);
}

/**
 * Unfiltered latency points (of the 30-point latency weight): median is
 * worth 20, p95 is worth 10, banded so ordinary jitter does not move the
 * score but a genuinely slow resolver cannot hide behind a fast median.
 * A null median means latency was not measured at all → 0 (no-inflate);
 * a null p95 earns 0 of the p95 slice only.
 */
export function latencyPoints(
  medianMs: number | null | undefined,
  p95Ms: number | null | undefined,
): number {
  if (medianMs === null || medianMs === undefined || !Number.isFinite(medianMs) || medianMs < 0) return 0;
  const medianPts =
    medianMs <= 15 ? 20 : medianMs <= 30 ? 17 : medianMs <= 50 ? 14 : medianMs <= 80 ? 10 : medianMs <= 120 ? 6 : medianMs <= 200 ? 3 : 0;
  if (p95Ms === null || p95Ms === undefined || !Number.isFinite(p95Ms) || p95Ms < 0) return medianPts;
  const p95Pts = p95Ms <= 40 ? 10 : p95Ms <= 80 ? 8 : p95Ms <= 150 ? 6 : p95Ms <= 250 ? 4 : p95Ms <= 400 ? 2 : 0;
  return medianPts + p95Pts;
}

/**
 * Minimum tested counts for a component to count as measured. The default
 * (server) gates are the published methodology. Browser and My-DNS quick
 * runs test far fewer domains; they pass an explicit smaller profile so the
 * SAME formula is used everywhere (previously each reimplemented its own
 * weights/gates and the numbers were not comparable). A non-default profile
 * caps the status at "partial" — smaller samples, flagged, never silently
 * "complete".
 */
export interface ScoreGates {
  ads: number;
  trackers: number;
  malware: number;
  nrd: number;
  overblock: number;
  adult: number;
  phishing: number;
}

export const SCORE_GATES_SERVER: ScoreGates = {
  ads: 50, trackers: 50, malware: 100, nrd: 30, overblock: 30, adult: 50, phishing: 50,
};
export const SCORE_GATES_BROWSER: ScoreGates = {
  ads: 20, trackers: 20, malware: 8, nrd: 8, overblock: 30, adult: 20, phishing: 20,
};
export const SCORE_GATES_QUICK: ScoreGates = {
  ads: 10, trackers: 10, malware: 4, nrd: 30, overblock: 6, adult: 10, phishing: 10,
};

/**
 * Minimum answered correctness probes for the unfiltered core gate (the
 * server suite sends 10 NXDOMAIN probes and the scoring input also folds
 * in Tier-1 resolutions, so a healthy run answers far more than this).
 */
export const CORRECTNESS_MIN_TESTED = 8;

export interface DnssecProbeCounts {
  /** Signed domains that resolved (expected: resolve). */
  validPassed: number;
  /** Signed probes that got an answer (transport errors excluded). */
  validTotal: number;
  /** Broken-signature domains rejected with SERVFAIL (expected: fail). */
  invalidPassed: number;
  invalidTotal: number;
}

/**
 * Smoothed DNSSEC credit, 0–10: 10 × (validPassed/validTotal) ×
 * (invalidPassed/invalidTotal). Each probe moves the score by a fraction
 * instead of the old 10/5/0 cliff (one flaky broken-signature domain used to
 * swing a composite by 5–11 points overnight). The multiplicative form also
 * means a resolver that breaks signed domains earns no credit for rejecting
 * broken ones. Returns null when either side got no answers at all (component
 * unmeasured → earns 0 of its 10 points, status partial; never renormalized
 * away, which would reward not measuring it).
 */
export function dnssecPointsFromProbes(c: DnssecProbeCounts): number | null {
  if (c.validTotal <= 0 || c.invalidTotal <= 0) return null;
  const v = Math.min(1, Math.max(0, c.validPassed / c.validTotal));
  const i = Math.min(1, Math.max(0, c.invalidPassed / c.invalidTotal));
  return Math.round(10 * v * i * 100) / 100;
}

export function dnssecLevelFromProbes(c: DnssecProbeCounts): "pass" | "partial" | "fail" {
  const pts = dnssecPointsFromProbes(c);
  if (pts === null || pts <= 0) return "fail";
  return pts >= 10 ? "pass" : "partial";
}

/**
 * Error rate over the scored blocking categories only. Latency and DNSSEC
 * probes must NOT dilute (or inflate) this rate: they are informational /
 * separately-scored, and including ~23 always-answering latency probes used
 * to shrink a real blocking-suite error rate by roughly a third.
 */
export function scoredErrorRate(categories: Array<{ errors: number; total: number }>): number {
  const total = categories.reduce((s, c) => s + c.total, 0);
  const errors = categories.reduce((s, c) => s + c.errors, 0);
  return total > 0 ? errors / total : 0;
}

export interface ScoreInput {
  isControl: boolean;
  track: ScoreTrack;
  /** Resolver scope (e.g. "Family"); used for the scope-aware band label. */
  scope?: string;
  malwareBlocked: number;
  malwareTested: number;
  adsBlocked: number;
  adsTested: number;
  trackersBlocked: number;
  trackersTested: number;
  nrdBlocked: number;
  nrdTested: number;
  /** Adult-content blocking (family track). Optional; default 0/0 = unmeasured. */
  adultBlocked?: number;
  adultTested?: number;
  /** Phishing blocking (threats track). Optional; default 0/0 = unmeasured. */
  phishingBlocked?: number;
  phishingTested?: number;
  /** Cached-lookup latency (unfiltered track). Null/absent = unmeasured. */
  latencyMedianMs?: number | null;
  latencyP95Ms?: number | null;
  /** True when the runner flagged latency measurement as unreliable. */
  latencyUnreliable?: boolean;
  /** Answered fraction 0–1 (unfiltered track). Null/absent = unmeasured. */
  reliabilityRate?: number | null;
  /**
   * Correctness probes passed/tested (unfiltered track). The server folds
   * Tier-1 resolutions into this input; the stored run columns keep the
   * raw NXDOMAIN-suite counts only.
   */
  correctnessPassed?: number;
  correctnessTested?: number;
  /** Raw answered NXDOMAIN probe count when Tier-1 resolutions are folded in. */
  correctnessNxdomainTested?: number;
  /** Protocol-support points 0–10 (unfiltered: DoH 5 + DoT 5). Null = unmeasured. */
  protocolPoints?: number | null;
  tier1Blocked: number;
  tier2Blocked: number;
  overblockTested: number;
  /**
   * Preferred DNSSEC input: probe counts → smoothed credit (v4).
   * Takes precedence over `dnssecPoints` when present.
   */
  dnssecProbes?: DnssecProbeCounts | null;
  /**
   * Legacy DNSSEC input: precomputed 10 / 5 / 0 points; null when not
   * measured or all probes errored. Kept so producers that only carry a
   * level/points value keep working (full/partial/zero credit as before)
   * until they pass `dnssecProbes`.
   */
  dnssecPoints: number | null;
  /** Scored-category error rate — see scoredErrorRate (exclude latency/DNSSEC). */
  errorRate: number;
  /** Sample-size gates; defaults to SCORE_GATES_SERVER. */
  gates?: ScoreGates;
}

export interface ScoreResult {
  score: number | null;
  /**
   * Security subscore, per track: privacy malware+NRD+DNSSEC (max 30);
   * family malware+DNSSEC (max 25); threats malware+phishing+NRD+DNSSEC
   * (max 80); unfiltered DNSSEC+correctness (max 35). Together with
   * privacy/performance it decomposes the pre-penalty composite on every
   * track. Denominators are the full track weights and never shrink: an
   * unmeasured component earns 0 of its weight, so a partial run's
   * attainable maximum drops by that weight instead of the rest being
   * scaled up to hide it.
   */
  security: number;
  /**
   * Privacy subscore: privacy ads+trackers (max 70); family
   * ads+trackers+adult (max 75); threats ads+trackers (max 20); null on
   * the unfiltered track (blocking is zero-weight there).
   */
  privacy: number | null;
  /** Unfiltered only: latency+reliability+protocol (max 65); else null. */
  performance: number | null;
  band: string | null;
  /** Track-aware band label for display (e.g. "Strong (family track)"). */
  bandLabel: string | null;
  track: ScoreTrack;
  scoringVersion: number;
  status: "complete" | "partial" | "incomplete" | "unreliable" | "control" | "high-overblock";
  degraded: boolean;
  /** Machine-readable caveats: small-sample, nrd/adult/phishing/correctness-undertested, dnssec/latency/protocol/reliability-unmeasured, overblock-undertested, unfiltered-blocking-observed. */
  flags: string[];
}

/**
 * Single source of truth for score bands AND letter grades. The grade
 * letter is the band (Excellent=A, Strong=B, Moderate=C, Limited=D,
 * Minimal=F); "+" marks the upper half of a band. Band label, grade,
 * and their colors must all derive from this table — they were once
 * defined separately (bands 85/70/55/40, grades 90/82/74/66/55/40),
 * which made 66–69 display as "Moderate" with a green "B".
 */
export const SCORE_BANDS = [
  { min: 85, band: "Excellent", grade: "A", plusMin: 93 },
  { min: 70, band: "Strong", grade: "B", plusMin: 78 },
  { min: 55, band: "Moderate", grade: "C", plusMin: 63 },
  { min: 40, band: "Limited", grade: "D", plusMin: 48 },
  { min: 0, band: "Minimal", grade: "F", plusMin: null },
] as const;

export type ScoreBand = (typeof SCORE_BANDS)[number];

export function scoreBandFor(score: number): ScoreBand {
  for (const b of SCORE_BANDS) {
    if (score >= b.min) return b;
  }
  return SCORE_BANDS[4];
}

export function bandFor(score: number): string {
  return scoreBandFor(score).band;
}

export function gradeFor(score: number): string {
  const b = scoreBandFor(score);
  return b.plusMin !== null && score >= b.plusMin ? `${b.grade}+` : b.grade;
}

export function bandLabelFor(score: number, scope?: string, track?: ScoreTrack): string {
  const band = bandFor(score);
  const t = track ?? (scope ? groupTrackFor(scope) : "privacy");
  if (t === "family") return `${band} (family track)`;
  if (t === "threats") return `${band} (threats track)`;
  if (t === "unfiltered") return `${band} (unfiltered track)`;
  return band;
}

const round1 = (v: number) => Math.round(v * 10) / 10;

export function computeScore(inp: ScoreInput): ScoreResult {
  const gates = inp.gates ?? SCORE_GATES_SERVER;
  const smallSample = gates !== SCORE_GATES_SERVER;
  const track = inp.track;
  const ratio = (b: number, t: number) => (t > 0 ? Math.min(1, Math.max(0, b / t)) : 0);
  const malwareRate = ratio(inp.malwareBlocked, inp.malwareTested);
  const adsRate = ratio(inp.adsBlocked, inp.adsTested);
  const trackersRate = ratio(inp.trackersBlocked, inp.trackersTested);
  const nrdRate = ratio(inp.nrdBlocked, inp.nrdTested);
  const adultBlocked = inp.adultBlocked ?? 0;
  const adultTested = inp.adultTested ?? 0;
  const adultRate = ratio(adultBlocked, adultTested);
  const phishingBlocked = inp.phishingBlocked ?? 0;
  const phishingTested = inp.phishingTested ?? 0;
  const phishingRate = ratio(phishingBlocked, phishingTested);
  const correctnessPassed = inp.correctnessPassed ?? 0;
  const correctnessTested = inp.correctnessTested ?? 0;
  const correctnessRate = ratio(correctnessPassed, correctnessTested);

  const dnssecPtsRaw =
    inp.dnssecProbes !== undefined && inp.dnssecProbes !== null
      ? dnssecPointsFromProbes(inp.dnssecProbes)
      : inp.dnssecPoints;
  const dnssecOk =
    dnssecPtsRaw !== null && dnssecPtsRaw !== undefined && Number.isFinite(dnssecPtsRaw);
  // dnssecPointsFromProbes / legacy points are on a 0–10 scale; scale to the
  // track's DNSSEC weight (10 everywhere except unfiltered's 20).
  const dnssecPts10 = dnssecOk ? Math.min(10, Math.max(0, dnssecPtsRaw)) : 0;
  const dnssecFor = (weight: number) => (dnssecOk ? (dnssecPts10 / 10) * weight : 0);

  const errorRate = Number.isFinite(inp.errorRate) ? Math.max(0, inp.errorRate) : 1;
  const tier1Blocked = Number.isFinite(inp.tier1Blocked) ? Math.max(0, inp.tier1Blocked) : 0;
  const tier2Blocked = Number.isFinite(inp.tier2Blocked) ? Math.max(0, inp.tier2Blocked) : 0;

  const nrdScored = track === "privacy" || track === "threats";
  const nrdOk = inp.nrdTested >= gates.nrd;
  const adultOk = adultTested >= gates.adult;
  const phishingOk = phishingTested >= gates.phishing;
  const nxdomainCount =
    inp.correctnessNxdomainTested !== undefined ? inp.correctnessNxdomainTested : correctnessTested;
  const correctnessOk =
    correctnessTested >= CORRECTNESS_MIN_TESTED && nxdomainCount >= CORRECTNESS_MIN_TESTED;
  const latencyOk =
    inp.latencyMedianMs !== null &&
    inp.latencyMedianMs !== undefined &&
    Number.isFinite(inp.latencyMedianMs) &&
    inp.latencyMedianMs >= 0;
  const reliabilityOk =
    inp.reliabilityRate !== null &&
    inp.reliabilityRate !== undefined &&
    Number.isFinite(inp.reliabilityRate) &&
    inp.reliabilityRate >= 0;
  const protocolOk =
    inp.protocolPoints !== null &&
    inp.protocolPoints !== undefined &&
    Number.isFinite(inp.protocolPoints) &&
    inp.protocolPoints >= 0;
  // Overblock penalty applies on the filtering tracks only; an unfiltered
  // resolver blocking a Tier-1 name is a correctness input there, not a
  // penalty, and there is no high-overblock null on that track.
  const overblockScored = track !== "unfiltered";
  const overblockOk = inp.overblockTested >= gates.overblock;
  // Threats-track ads/trackers are scored but not core-gated, so the
  // no-inflate rule applies to them directly (under-gate earns 0).
  const threatsAdsOk = inp.adsTested >= gates.ads;
  const threatsTrackersOk = inp.trackersTested >= gates.trackers;

  const flags: string[] = [];
  if (smallSample) flags.push("small-sample");
  if (nrdScored && !nrdOk) flags.push("nrd-undertested");
  if (track === "family" && !adultOk) flags.push("adult-undertested");
  if (track === "threats" && !phishingOk) flags.push("phishing-undertested");
  if (track === "threats" && !threatsAdsOk) flags.push("ads-undertested");
  if (track === "threats" && !threatsTrackersOk) flags.push("trackers-undertested");
  if (track === "unfiltered" && !correctnessOk) flags.push("correctness-undertested");
  if (track === "unfiltered" && !latencyOk) flags.push("latency-unmeasured");
  if (track === "unfiltered" && inp.latencyUnreliable) flags.push("latency-unreliable");
  if (track === "unfiltered" && !reliabilityOk) flags.push("reliability-unmeasured");
  if (track === "unfiltered" && !protocolOk) flags.push("protocol-unmeasured");
  if (!dnssecOk) flags.push("dnssec-unmeasured");
  if (overblockScored && !overblockOk) flags.push("overblock-undertested");
  if (track === "unfiltered") {
    // Blocking is zero-weight on this track, but a resolver sold as
    // unfiltered that blocks a material share of the filtering suites is
    // worth surfacing. >2% of tested (across ads/trackers/malware/adult/
    // phishing) avoids flagging noise from a handful of dead/sinkholed
    // sample domains; the flag alone does not make the run partial.
    const blockedSum =
      inp.adsBlocked + inp.trackersBlocked + inp.malwareBlocked + adultBlocked + phishingBlocked;
    const testedSum =
      inp.adsTested + inp.trackersTested + inp.malwareTested + adultTested + phishingTested;
    if (testedSum > 0 && blockedSum / testedSum > 0.02) {
      flags.push("unfiltered-blocking-observed");
    }
  }

  // No renormalization (no-inflate rule): an unmeasured/under-gate scored
  // component earns 0 of its weight and the run is flagged partial. Scaling
  // the rest up to 100 rewarded missing data — e.g. a v4 threats run
  // scoring 62 complete (60% malware, 20% NRD, DNSSEC 10) scored 64 with
  // NRD unmeasured. Subscore denominators stay at the full track maxima
  // for the same reason: the shortfall is visible, not divided away.
  // Core-gated blocking categories (ads/trackers/malware on privacy and
  // family, malware on threats) still show their measured rate in the
  // subscores when under-gate — the composite is null (incomplete) then,
  // and the subscore is the honest partial evidence, as with baselines.
  let securityRaw: number;
  let privacyRaw: number | null;
  let performanceRaw: number | null = null;
  if (track === "family") {
    const w = SCORE_WEIGHTS.family;
    privacyRaw = w.ads * adsRate + w.trackers * trackersRate + (adultOk ? w.adult * adultRate : 0);
    securityRaw = w.malware * malwareRate + dnssecFor(w.dnssec);
  } else if (track === "threats") {
    const w = SCORE_WEIGHTS.threats;
    securityRaw =
      w.malware * malwareRate +
      (phishingOk ? w.phishing * phishingRate : 0) +
      (nrdOk ? w.nrd * nrdRate : 0) +
      dnssecFor(w.dnssec);
    privacyRaw =
      (threatsAdsOk ? w.ads * adsRate : 0) + (threatsTrackersOk ? w.trackers * trackersRate : 0);
  } else if (track === "unfiltered") {
    const w = SCORE_WEIGHTS.unfiltered;
    securityRaw = dnssecFor(w.dnssec) + (correctnessOk ? w.correctness * correctnessRate : 0);
    privacyRaw = null;
    performanceRaw =
      (latencyOk ? latencyPoints(inp.latencyMedianMs, inp.latencyP95Ms) : 0) +
      (reliabilityOk ? w.reliability * Math.min(1, Math.max(0, inp.reliabilityRate!)) : 0) +
      (protocolOk ? Math.min(w.protocol, Math.max(0, inp.protocolPoints!)) : 0);
  } else {
    const w = SCORE_WEIGHTS.privacy;
    privacyRaw = w.ads * adsRate + w.trackers * trackersRate;
    securityRaw = w.malware * malwareRate + (nrdOk ? w.nrd * nrdRate : 0) + dnssecFor(w.dnssec);
  }
  const security = round1(securityRaw);
  const privacy = privacyRaw === null ? null : round1(privacyRaw);
  const performance = performanceRaw === null ? null : round1(performanceRaw);
  const base = { security, privacy, performance, track, scoringVersion: SCORING_VERSION, flags };

  if (inp.isControl) {
    return { ...base, score: null, band: null, bandLabel: null, status: "control", degraded: false };
  }
  if (errorRate > 0.15) {
    return { ...base, score: null, band: null, bandLabel: null, status: "unreliable", degraded: true };
  }
  if (overblockScored && tier1Blocked >= 4) {
    return {
      ...base,
      score: null,
      band: null,
      bandLabel: null,
      status: "high-overblock",
      degraded: errorRate > 0.02,
    };
  }

  const coreOk =
    track === "threats"
      ? inp.malwareTested >= gates.malware && phishingOk
      : track === "family"
        ? inp.adsTested >= gates.ads &&
          inp.trackersTested >= gates.trackers &&
          inp.malwareTested >= gates.malware &&
          adultOk
        : track === "unfiltered"
          ? latencyOk && correctnessOk
          : inp.adsTested >= gates.ads &&
            inp.trackersTested >= gates.trackers &&
            inp.malwareTested >= gates.malware;
  if (!coreOk) {
    return {
      ...base,
      score: null,
      band: null,
      bandLabel: null,
      status: "incomplete",
      degraded: errorRate > 0.02,
    };
  }

  const partial =
    smallSample ||
    !dnssecOk ||
    (nrdScored && !nrdOk) ||
    (overblockScored && !overblockOk) ||
    (track === "threats" && (!threatsAdsOk || !threatsTrackersOk)) ||
    (track === "unfiltered" && (!reliabilityOk || !protocolOk || Boolean(inp.latencyUnreliable)));
  const composite = securityRaw + (privacyRaw ?? 0) + (performanceRaw ?? 0);

  // Overblock penalty always applies on filtering tracks: a blocked Tier-1
  // service is an observed fact regardless of how many were tested. (The
  // penalty used to vanish when overblockTested < 30; now that condition
  // flags the run partial instead of hiding the penalty.)
  const overblockPenalty = overblockScored
    ? Math.min(30, 5.0 * tier1Blocked + 1.5 * tier2Blocked)
    : 0;
  // The unfiltered reliability component already prices the error rate, so
  // the separate error penalty would double-count it there.
  const errorPenalty =
    track === "unfiltered" || errorRate <= 0.02
      ? 0
      : (10 * (errorRate - 0.02)) / 0.13;
  const score = Math.round(Math.max(0, Math.min(100, composite - overblockPenalty - errorPenalty)));

  return {
    ...base,
    score,
    band: bandFor(score),
    bandLabel: bandLabelFor(score, inp.scope, track),
    status: partial ? "partial" : "complete",
    degraded: errorRate > 0.02,
  };
}

export type Classify = "blocked" | "allowed" | "error";

/**
 * Explicit ordered classification table (first match wins):
 *  0. TC bit set (truncated/partial answer)       → Error (never Blocked)
 *  1. EDE 18 (Prohibited / rate-limited)          → Error
 *  2. EDE 15/16/17 (Blocked / Censored / Filtered) → Blocked
 *  3. SERVFAIL (2)                                → Error
 *  4. NXDOMAIN (3)                                → Blocked
 *  5. REFUSED (5)                                 → Blocked iff canary alive
 *  6. Any other non-zero rcode (incl. BADVERS 16) → Error
 *  7. NOERROR with no answers (NODATA) or all sinkhole IPs → Blocked
 *  8. Real answers                                → Allowed
 */
export function classify(ans: DnsAnswer, canaryOk: boolean): Classify {
  if (ans.truncated) return "error";
  if (ans.ede.includes(18)) return "error";
  if (ans.ede.includes(15) || ans.ede.includes(16) || ans.ede.includes(17)) return "blocked";
  if (ans.rcode === 2) return "error";
  if (ans.rcode === 3) return "blocked";
  if (ans.rcode === 5) return canaryOk ? "blocked" : "error";
  if (ans.rcode !== 0) return "error";
  if (ans.ips.length === 0) return "blocked";
  if (ans.ips.every(isSinkhole)) return "blocked";
  return "allowed";
}
