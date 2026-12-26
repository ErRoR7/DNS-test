import { isSinkhole, type DnsAnswer } from "./dnsWire";

export const CORE_CATEGORIES = ["ads", "trackers", "malware"] as const;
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
 *  - v4 (current): NRD weight cut to its evidence (best observed NRD block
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
 */
export const SCORING_VERSION = 4;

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

/** v4 component weights (points of 100). Each track sums to 100. */
export const SCORE_WEIGHTS = {
  privacy: { ads: 35, trackers: 35, malware: 18, nrd: 2, dnssec: 10 },
  threats: { malware: 85, nrd: 5, dnssec: 10 },
} as const;

export type ScoreTrack = "privacy" | "threats";

export function trackForScope(scope: string): ScoreTrack {
  return scope === "Security-Only" ? "threats" : "privacy";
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
}

export const SCORE_GATES_SERVER: ScoreGates = { ads: 50, trackers: 50, malware: 100, nrd: 30, overblock: 30 };
export const SCORE_GATES_BROWSER: ScoreGates = { ads: 20, trackers: 20, malware: 8, nrd: 8, overblock: 30 };
export const SCORE_GATES_QUICK: ScoreGates = { ads: 10, trackers: 10, malware: 4, nrd: 30, overblock: 6 };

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
   * Security subscore. Privacy track: malware+NRD+DNSSEC points (max 30).
   * Threats track: the full composite decomposition (max 100), so
   * security + (privacy ?? 0) = pre-penalty composite on both tracks.
   * Denominators are the full track weights and never shrink: an unmeasured
   * component earns 0 of its weight, so a partial run's attainable maximum
   * drops by that weight instead of the rest being scaled up to hide it.
   */
  security: number;
  /** Ads+trackers points (max 70); null on the threats track. */
  privacy: number | null;
  performance: number | null;
  band: string | null;
  /**
   * Scope-aware band label for display. Family resolvers are scored on the
   * privacy track, so a bare band misleads (their adult-content filtering is
   * not measured); UI should show this label, or at minimum annotate Family
   * rows, instead of the bare band.
   */
  bandLabel: string | null;
  track: ScoreTrack;
  scoringVersion: number;
  status: "complete" | "partial" | "incomplete" | "unreliable" | "control" | "high-overblock";
  degraded: boolean;
  /** Machine-readable caveats: small-sample, nrd-undertested, dnssec-unmeasured, overblock-undertested, family-scope-privacy-track. */
  flags: string[];
}

export function bandFor(score: number): string {
  if (score >= 85) return "Excellent";
  if (score >= 70) return "Strong";
  if (score >= 55) return "Moderate";
  if (score >= 40) return "Limited";
  return "Minimal";
}

export function bandLabelFor(score: number, scope?: string): string {
  const band = bandFor(score);
  if (scope === "Family") {
    return `${band} (Family scope, privacy track — adult-content filtering not scored)`;
  }
  if (scope === "Security-Only") return `${band} (threats track)`;
  return band;
}

const round1 = (v: number) => Math.round(v * 10) / 10;

export function computeScore(inp: ScoreInput): ScoreResult {
  const gates = inp.gates ?? SCORE_GATES_SERVER;
  const smallSample = gates !== SCORE_GATES_SERVER;
  const ratio = (b: number, t: number) => (t > 0 ? b / t : 0);
  const malwareRate = ratio(inp.malwareBlocked, inp.malwareTested);
  const adsRate = ratio(inp.adsBlocked, inp.adsTested);
  const trackersRate = ratio(inp.trackersBlocked, inp.trackersTested);
  const nrdRate = ratio(inp.nrdBlocked, inp.nrdTested);

  const dnssecPtsRaw =
    inp.dnssecProbes !== undefined && inp.dnssecProbes !== null
      ? dnssecPointsFromProbes(inp.dnssecProbes)
      : inp.dnssecPoints;
  const dnssecOk = dnssecPtsRaw !== null && dnssecPtsRaw !== undefined;
  const dnssecPts = dnssecOk ? Math.min(10, Math.max(0, dnssecPtsRaw)) : 0;
  const nrdOk = inp.nrdTested >= gates.nrd;
  const overblockOk = inp.overblockTested >= gates.overblock;

  const flags: string[] = [];
  if (smallSample) flags.push("small-sample");
  if (!nrdOk) flags.push("nrd-undertested");
  if (!dnssecOk) flags.push("dnssec-unmeasured");
  if (!overblockOk) flags.push("overblock-undertested");
  if (inp.scope === "Family") flags.push("family-scope-privacy-track");

  // No renormalization (no-inflate rule): an unmeasured NRD/DNSSEC component
  // earns 0 of its weight and the run is flagged partial. Scaling the rest
  // up to 100 rewarded missing data — e.g. a threats run scoring 62 complete
  // (60% malware, 20% NRD, DNSSEC 10) scored 64 with NRD unmeasured. Under
  // this rule the same run scores 61, and a partial score can never exceed
  // the score the measured components alone earned. Subscore denominators
  // stay at the full track maxima (30/70 privacy, 100 threats) for the same
  // reason: the shortfall is visible, not divided away.
  let securityRaw: number;
  let privacyRaw: number | null;
  if (inp.track === "threats") {
    const tw = SCORE_WEIGHTS.threats;
    securityRaw = tw.malware * malwareRate + (nrdOk ? tw.nrd * nrdRate : 0) + (dnssecOk ? dnssecPts : 0);
    privacyRaw = null;
  } else {
    const pw = SCORE_WEIGHTS.privacy;
    privacyRaw = pw.ads * adsRate + pw.trackers * trackersRate;
    securityRaw = pw.malware * malwareRate + (nrdOk ? pw.nrd * nrdRate : 0) + (dnssecOk ? dnssecPts : 0);
  }
  const security = round1(securityRaw);
  const privacy = privacyRaw === null ? null : round1(privacyRaw);
  const performance: number | null = null;
  const base = { security, privacy, performance, track: inp.track, scoringVersion: SCORING_VERSION, flags };

  if (inp.isControl) {
    return { ...base, score: null, band: null, bandLabel: null, status: "control", degraded: false };
  }
  if (inp.errorRate > 0.15) {
    return { ...base, score: null, band: null, bandLabel: null, status: "unreliable", degraded: true };
  }
  if (inp.tier1Blocked >= 4) {
    return {
      ...base,
      score: null,
      band: null,
      bandLabel: null,
      status: "high-overblock",
      degraded: inp.errorRate > 0.02,
    };
  }

  const coreOk =
    inp.track === "threats"
      ? inp.malwareTested >= gates.malware
      : inp.adsTested >= gates.ads && inp.trackersTested >= gates.trackers && inp.malwareTested >= gates.malware;
  if (!coreOk) {
    return {
      ...base,
      score: null,
      band: null,
      bandLabel: null,
      status: "incomplete",
      degraded: inp.errorRate > 0.02,
    };
  }

  const partial = !(nrdOk && dnssecOk && overblockOk) || smallSample;
  const composite = securityRaw + (privacyRaw ?? 0);

  // Overblock penalty always applies: a blocked Tier-1 service is an observed
  // fact regardless of how many were tested. (Previously the penalty silently
  // vanished when overblockTested < 30; now that condition flags the run
  // partial instead of hiding the penalty.)
  const overblockPenalty = Math.min(30, 5.0 * inp.tier1Blocked + 1.5 * inp.tier2Blocked);
  const errorPenalty = inp.errorRate <= 0.02 ? 0 : (10 * (inp.errorRate - 0.02)) / 0.13;
  const score = Math.round(Math.max(0, Math.min(100, composite - overblockPenalty - errorPenalty)));

  return {
    ...base,
    score,
    band: bandFor(score),
    bandLabel: bandLabelFor(score, inp.scope),
    status: partial ? "partial" : "complete",
    degraded: inp.errorRate > 0.02,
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
