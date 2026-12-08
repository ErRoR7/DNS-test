import { dohQuery, isSinkhole } from "../dns/doh";
import type { DnsAnswer } from "../dns/wire";

export const CORE_CATEGORIES = ["ads", "trackers", "malware"] as const;
export const SECONDARY_CATEGORIES = ["nrd", "dnssec"] as const;
export const INFORMATIONAL_CATEGORIES = ["cname", "aaaa"] as const;

export type ScoreTrack = "privacy" | "threats";

export function trackForScope(scope: string): ScoreTrack {
  return scope === "Security-Only" ? "threats" : "privacy";
}

export interface ScoreInput {
  isControl: boolean;
  track: ScoreTrack;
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
  /** 10 / 5 / 0 for pass / partial / fail; null when not measured or all probes errored. */
  dnssecPoints: number | null;
  errorRate: number;
}

export interface ScoreResult {
  score: number | null;
  security: number;
  privacy: number | null;
  performance: number | null;
  band: string | null;
  status: "complete" | "partial" | "incomplete" | "unreliable" | "control" | "high-overblock";
  degraded: boolean;
}

export function bandFor(score: number): string {
  if (score >= 85) return "Excellent";
  if (score >= 70) return "Strong";
  if (score >= 55) return "Moderate";
  if (score >= 40) return "Limited";
  return "Minimal";
}

export function computeScore(inp: ScoreInput): ScoreResult {
  const ratio = (b: number, t: number) => (t > 0 ? b / t : 0);
  const malwareRate = ratio(inp.malwareBlocked, inp.malwareTested);
  const adsRate = ratio(inp.adsBlocked, inp.adsTested);
  const trackersRate = ratio(inp.trackersBlocked, inp.trackersTested);
  const nrdRate = ratio(inp.nrdBlocked, inp.nrdTested);
  const dnssecPts = inp.dnssecPoints ?? 0;

  const security = Math.round((30 * malwareRate + 10 * nrdRate + dnssecPts) * 10) / 10;
  const privacy = inp.track === "threats" ? null : Math.round((20 * adsRate + 20 * trackersRate) * 10) / 10;
  const performance: number | null = null;

  if (inp.isControl) {
    return { score: null, security, privacy, performance, band: null, status: "control", degraded: false };
  }
  if (inp.errorRate > 0.15) {
    return { score: null, security, privacy, performance, band: null, status: "unreliable", degraded: true };
  }
  if (inp.tier1Blocked >= 4) {
    return {
      score: null,
      security,
      privacy,
      performance,
      band: null,
      status: "high-overblock",
      degraded: inp.errorRate > 0.02,
    };
  }

  const coreOk =
    inp.track === "threats"
      ? inp.malwareTested >= 100
      : inp.adsTested >= 50 && inp.trackersTested >= 50 && inp.malwareTested >= 100;
  if (!coreOk) {
    return {
      score: null,
      security,
      privacy,
      performance,
      band: null,
      status: "incomplete",
      degraded: inp.errorRate > 0.02,
    };
  }

  const nrdOk = inp.nrdTested >= 30;
  const dnssecOk = inp.dnssecPoints !== null;
  const overblockOk = inp.overblockTested >= 30;
  const partial = !(nrdOk && dnssecOk);

  let raw: number;
  let available: number;
  if (inp.track === "threats") {
    raw = 75 * malwareRate;
    available = 75;
    if (nrdOk) {
      raw += 15 * nrdRate;
      available += 15;
    }
  } else {
    raw = 35 * malwareRate + 25 * adsRate + 25 * trackersRate;
    available = 85;
    if (nrdOk) {
      raw += 5 * nrdRate;
      available += 5;
    }
  }
  if (dnssecOk) {
    raw += dnssecPts;
    available += 10;
  }
  const base = partial ? (raw / available) * 100 : raw;

  const overblockPenalty = overblockOk ? Math.min(30, 5.0 * inp.tier1Blocked + 1.5 * inp.tier2Blocked) : 0;
  const errorPenalty = inp.errorRate <= 0.02 ? 0 : (10 * (inp.errorRate - 0.02)) / 0.13;
  const score = Math.round(Math.max(0, Math.min(100, base - overblockPenalty - errorPenalty)));

  return {
    score,
    security,
    privacy,
    performance,
    band: bandFor(score),
    status: partial ? "partial" : "complete",
    degraded: inp.errorRate > 0.02,
  };
}

export type Classify = "blocked" | "allowed" | "error";

/**
 * Explicit ordered classification table (first match wins):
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

export interface CanaryResult {
  alive: boolean;
  rcode: number | null;
}

export async function checkRefusedCanary(
  dohUrl: string,
  queryFn?: (name: string) => Promise<DnsAnswer>,
): Promise<CanaryResult> {
  const q = queryFn ?? ((name: string) => dohQuery(dohUrl, name));
  const nonce = `${Date.now().toString(36)}${Math.floor(Math.random() * 1e6).toString(36)}`;
  try {
    const probe = await q(`canary-${nonce}.example.com`);
    const alive = probe.rcode === 0 || probe.rcode === 3;
    return { alive, rcode: probe.rcode };
  } catch {
    return { alive: false, rcode: null };
  }
}
