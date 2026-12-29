import { dohQuery } from "../dns/doh";
import type { DnsAnswer } from "../dns/wire";

export {
  bandFor,
  bandLabelFor,
  classify,
  computeScore,
  CORE_CATEGORIES,
  CORRECTNESS_MIN_TESTED,
  dnssecLevelFromProbes,
  dnssecPointsFromProbes,
  DNSSEC_INVALID,
  DNSSEC_VALID,
  groupTrackFor,
  INFORMATIONAL_CATEGORIES,
  latencyPoints,
  SCORE_GATES_BROWSER,
  SCORE_GATES_QUICK,
  SCORE_GATES_SERVER,
  SCORE_WEIGHTS,
  SCORING_VERSION,
  scoredErrorRate,
  SECONDARY_CATEGORIES,
  trackForScope,
  type Classify,
  type DnssecProbeCounts,
  type ScoreGates,
  type ScoreInput,
  type ScoreResult,
  type ScoreTrack,
} from "../../../shared/scoring";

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
    const alive = (probe.rcode === 0 || probe.rcode === 3) && !probe.truncated && !probe.ede.includes(18);
    return { alive, rcode: probe.rcode };
  } catch {
    return { alive: false, rcode: null };
  }
}
