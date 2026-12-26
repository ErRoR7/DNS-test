import { describe, expect, it } from "bun:test";
import { Database } from "bun:sqlite";
import { drizzle } from "drizzle-orm/bun-sqlite";
import { migrate } from "drizzle-orm/bun-sqlite/migrator";
import { resolve } from "node:path";
import {
  computeScore,
  groupTrackFor,
  latencyPoints,
  SCORE_GATES_BROWSER,
  SCORE_GATES_QUICK,
  SCORE_GATES_SERVER,
  SCORE_WEIGHTS,
  SCORING_VERSION,
  trackForScope,
  type ScoreInput,
} from "../../../shared/scoring";
import { runDetailSchema, runSchema } from "../../../shared/types";
import { Actions } from "../actions";
import { testCorrectness } from "../runner/suites";
import { CATEGORY_MINIMUMS, EXPECTED_CATEGORIES, mergeSampleSets, type SampleSet } from "../samples/store";
import * as schema from "../schema";

/** Fully-measured privacy-track input; every component at 100%. */
const base: ScoreInput = {
  isControl: false,
  track: "privacy",
  scope: "All-in-One",
  malwareBlocked: 100,
  malwareTested: 100,
  adsBlocked: 80,
  adsTested: 80,
  trackersBlocked: 80,
  trackersTested: 80,
  nrdBlocked: 40,
  nrdTested: 40,
  adultBlocked: 100,
  adultTested: 100,
  phishingBlocked: 100,
  phishingTested: 100,
  latencyMedianMs: 10,
  latencyP95Ms: 30,
  reliabilityRate: 1,
  correctnessPassed: 35,
  correctnessTested: 35,
  protocolPoints: 10,
  tier1Blocked: 0,
  tier2Blocked: 0,
  overblockTested: 40,
  dnssecPoints: 10,
  errorRate: 0,
};

describe("scoring v5 tracks and weights", () => {
  it("version 5; every track's weights sum to 100 with the contracted values", () => {
    expect(SCORING_VERSION).toBe(5);
    expect(SCORE_WEIGHTS.privacy).toEqual({ ads: 35, trackers: 35, malware: 18, nrd: 2, dnssec: 10 });
    expect(SCORE_WEIGHTS.family).toEqual({ ads: 25, trackers: 25, malware: 15, adult: 25, dnssec: 10 });
    expect(SCORE_WEIGHTS.threats).toEqual({
      malware: 35, phishing: 25, nrd: 10, dnssec: 10, ads: 10, trackers: 10,
    });
    expect(SCORE_WEIGHTS.unfiltered).toEqual({
      latency: 30, reliability: 25, dnssec: 20, correctness: 15, protocol: 10,
    });
    for (const w of Object.values(SCORE_WEIGHTS)) {
      expect(Object.values(w).reduce((a, b) => a + b, 0)).toBe(100);
    }
  });

  it("groupTrackFor maps scope/group to the four tracks; trackForScope wraps it", () => {
    expect(groupTrackFor("Family", "privacy")).toBe("family");
    expect(groupTrackFor("All-in-One", "family")).toBe("family");
    expect(groupTrackFor("Security-Only", "threats")).toBe("threats");
    expect(groupTrackFor("All-in-One", "threats")).toBe("threats");
    expect(groupTrackFor("Control", "unfiltered")).toBe("unfiltered");
    expect(groupTrackFor("All-in-One", "unfiltered")).toBe("unfiltered");
    expect(groupTrackFor("Control", "privacy")).toBe("unfiltered");
    expect(groupTrackFor("All-in-One", "privacy")).toBe("privacy");
    expect(groupTrackFor("Ads & Trackers", "custom")).toBe("privacy");
    expect(groupTrackFor("All-in-One")).toBe("privacy");
    // Scope-only compat for existing callers.
    expect(trackForScope("Family")).toBe("family");
    expect(trackForScope("Security-Only")).toBe("threats");
    expect(trackForScope("Control")).toBe("unfiltered");
    expect(trackForScope("All-in-One")).toBe("privacy");
  });

  it("gates add adult/phishing at 50 server, smaller for browser/quick", () => {
    expect(SCORE_GATES_SERVER.adult).toBe(50);
    expect(SCORE_GATES_SERVER.phishing).toBe(50);
    expect(SCORE_GATES_BROWSER.adult).toBeLessThan(50);
    expect(SCORE_GATES_BROWSER.phishing).toBeLessThan(50);
    expect(SCORE_GATES_QUICK.adult).toBeLessThan(SCORE_GATES_BROWSER.adult);
    expect(SCORE_GATES_QUICK.phishing).toBeLessThan(SCORE_GATES_BROWSER.phishing);
  });
});

describe("scoring v5 per-group composites (hand-verified)", () => {
  it("privacy: 35/35/18/2/10, security max 30, privacy max 70, no performance", () => {
    const r = computeScore(base);
    expect(r.score).toBe(100);
    expect(r.security).toBe(30);
    expect(r.privacy).toBe(70);
    expect(r.performance).toBeNull();
    expect(r.status).toBe("complete");
    expect(r.flags).toEqual([]);
  });

  it("family: ads25/track25/malware15/adult25/dnssec10, security 25, privacy 75", () => {
    const r = computeScore({
      ...base,
      track: "family",
      scope: "Family",
      adsBlocked: 64, // 80% of 80 -> 20
      trackersBlocked: 40, // 50% -> 12.5
      malwareBlocked: 60, // 60% -> 9
      adultBlocked: 90, // 90% -> 22.5
    });
    expect(r.score).toBe(74); // 20+12.5+9+22.5+10
    expect(r.security).toBe(19); // 9+10, of 25
    expect(r.privacy).toBe(55); // 20+12.5+22.5, of 75
    expect(r.performance).toBeNull();
    expect(r.status).toBe("complete");
    expect(r.bandLabel).toContain("family track");
  });

  it("threats: malware35/phishing25/nrd10/dnssec10/ads10/track10, security 80, privacy 20", () => {
    const r = computeScore({
      ...base,
      track: "threats",
      scope: "Security-Only",
      malwareBlocked: 80, // -> 28
      phishingBlocked: 60, // -> 15
      nrdBlocked: 20, // 50% -> 5
      adsBlocked: 40, // 50% -> 5
      trackersBlocked: 80, // -> 10
    });
    expect(r.score).toBe(73); // 28+15+5+10+5+10
    expect(r.security).toBe(58); // of 80
    expect(r.privacy).toBe(15); // of 20
    expect(r.performance).toBeNull();
    expect(r.status).toBe("complete");
  });

  it("unfiltered: latency30/reliability25/dnssec20/correctness15/protocol10, security 35, performance 65", () => {
    const r = computeScore({
      ...base,
      track: "unfiltered",
      scope: "Control",
      adsBlocked: 0,
      trackersBlocked: 0,
      malwareBlocked: 0,
      adultBlocked: 0,
      phishingBlocked: 0,
    });
    expect(r.score).toBe(100); // latency 30 + reliability 25 + dnssec 20 + correctness 15 + protocol 10
    expect(r.security).toBe(35); // dnssec 20 + correctness 15
    expect(r.privacy).toBeNull();
    expect(r.performance).toBe(65);
    expect(r.status).toBe("complete");
    expect(r.flags).toEqual([]);
    expect(r.bandLabel).toContain("unfiltered track");
  });

  it("unfiltered mixed: banded latency, scaled DNSSEC, proportional correctness", () => {
    const r = computeScore({
      ...base,
      track: "unfiltered",
      scope: "Control",
      adsBlocked: 0,
      trackersBlocked: 0,
      malwareBlocked: 0,
      adultBlocked: 0,
      phishingBlocked: 0,
      latencyMedianMs: 40, // -> 14
      latencyP95Ms: 100, // -> 6; latency total 20
      reliabilityRate: 0.96, // -> 24
      dnssecPoints: 0,
      dnssecProbes: { validPassed: 2, validTotal: 2, invalidPassed: 2, invalidTotal: 3 }, // 6.67/10 -> 13.33/20
      correctnessPassed: 30, // 30/35 -> 12.857
      protocolPoints: 5, // DoH only
    });
    expect(r.score).toBe(75); // 20+24+13.33+12.86+5 = 75.19
    expect(r.security).toBe(26.2); // 13.33+12.86
    expect(r.performance).toBe(49); // 20+24+5
    expect(r.status).toBe("complete");
  });
});

describe("latencyPoints bands", () => {
  it("median 20pts and p95 10pts at every band boundary", () => {
    expect(latencyPoints(15, 40)).toBe(30);
    expect(latencyPoints(16, 41)).toBe(25); // 17+8
    expect(latencyPoints(30, 80)).toBe(25);
    expect(latencyPoints(31, 81)).toBe(20); // 14+6
    expect(latencyPoints(50, 150)).toBe(20);
    expect(latencyPoints(51, 151)).toBe(14); // 10+4
    expect(latencyPoints(80, 250)).toBe(14);
    expect(latencyPoints(81, 251)).toBe(8); // 6+2
    expect(latencyPoints(120, 400)).toBe(8);
    expect(latencyPoints(121, 401)).toBe(3);
    expect(latencyPoints(200, 401)).toBe(3);
    expect(latencyPoints(201, 401)).toBe(0);
  });

  it("null median earns 0 overall; null p95 earns 0 of its slice only", () => {
    expect(latencyPoints(null, 10)).toBe(0);
    expect(latencyPoints(undefined, undefined)).toBe(0);
    expect(latencyPoints(10, null)).toBe(20);
  });
});

describe("scoring v5 no-inflate and core gates", () => {
  it("family adult under-gate: incomplete, adult earns 0, flagged", () => {
    const r = computeScore({
      ...base, track: "family", scope: "Family", adultBlocked: 40, adultTested: 40,
    });
    expect(r.status).toBe("incomplete");
    expect(r.score).toBeNull();
    expect(r.flags).toContain("adult-undertested");
    expect(r.privacy).toBe(50); // ads 25 + trackers 25 + adult 0, of 75
  });

  it("threats phishing under-gate: incomplete, phishing earns 0, flagged", () => {
    const r = computeScore({
      ...base, track: "threats", scope: "Security-Only", phishingBlocked: 40, phishingTested: 40,
    });
    expect(r.status).toBe("incomplete");
    expect(r.score).toBeNull();
    expect(r.flags).toContain("phishing-undertested");
    expect(r.security).toBe(55); // malware 35 + phishing 0 + nrd 10 + dnssec 10, of 80
  });

  it("threats ads under-gate (scored, not core): earns 0 and flags partial", () => {
    const r = computeScore({
      ...base, track: "threats", scope: "Security-Only", adsBlocked: 10, adsTested: 10,
    });
    expect(r.status).toBe("partial");
    expect(r.flags).toContain("ads-undertested");
    expect(r.score).toBe(90); // security 80 + trackers 10 + ads 0, not 100
    expect(r.privacy).toBe(10);
  });

  it("unfiltered latency unmeasured: incomplete, latency earns 0, flagged", () => {
    const r = computeScore({
      ...base, track: "unfiltered", scope: "Control",
      adsBlocked: 0, trackersBlocked: 0, malwareBlocked: 0, adultBlocked: 0, phishingBlocked: 0,
      latencyMedianMs: null, latencyP95Ms: null,
    });
    expect(r.status).toBe("incomplete");
    expect(r.score).toBeNull();
    expect(r.flags).toContain("latency-unmeasured");
    expect(r.performance).toBe(35); // reliability 25 + protocol 10, latency 0
  });

  it("unfiltered correctness under-gate: incomplete, correctness earns 0, flagged", () => {
    const r = computeScore({
      ...base, track: "unfiltered", scope: "Control",
      adsBlocked: 0, trackersBlocked: 0, malwareBlocked: 0, adultBlocked: 0, phishingBlocked: 0,
      correctnessPassed: 7, correctnessTested: 7,
    });
    expect(r.status).toBe("incomplete");
    expect(r.flags).toContain("correctness-undertested");
    expect(r.security).toBe(20); // dnssec only, correctness 0 of 15
  });

  it("unfiltered protocol/reliability unmeasured: earns 0, partial, flagged", () => {
    const noProtocol = computeScore({
      ...base, track: "unfiltered", scope: "Control",
      adsBlocked: 0, trackersBlocked: 0, malwareBlocked: 0, adultBlocked: 0, phishingBlocked: 0,
      protocolPoints: null,
    });
    expect(noProtocol.score).toBe(90);
    expect(noProtocol.status).toBe("partial");
    expect(noProtocol.flags).toContain("protocol-unmeasured");

    const noReliability = computeScore({
      ...base, track: "unfiltered", scope: "Control",
      adsBlocked: 0, trackersBlocked: 0, malwareBlocked: 0, adultBlocked: 0, phishingBlocked: 0,
      reliabilityRate: null,
    });
    expect(noReliability.score).toBe(75);
    expect(noReliability.status).toBe("partial");
    expect(noReliability.flags).toContain("reliability-unmeasured");
  });

  it("browser gates score a small family sample but cap status at partial", () => {
    const r = computeScore({
      ...base, track: "family", scope: "Family",
      adsBlocked: 20, adsTested: 20,
      trackersBlocked: 20, trackersTested: 20,
      malwareBlocked: 8, malwareTested: 8,
      adultBlocked: 20, adultTested: 20,
      overblockTested: 35,
      gates: SCORE_GATES_BROWSER,
    });
    expect(r.score).toBe(100);
    expect(r.status).toBe("partial");
    expect(r.flags).toContain("small-sample");
  });
});

describe("scoring v5 overblock rules per track", () => {
  it("overblock penalty applies on family/threats/privacy, high-overblock nulls", () => {
    const family = computeScore({ ...base, track: "family", scope: "Family", tier1Blocked: 2 });
    expect(family.score).toBe(90); // 100 - 2*5
    const threats = computeScore({ ...base, track: "threats", scope: "Security-Only", tier1Blocked: 4 });
    expect(threats.score).toBeNull();
    expect(threats.status).toBe("high-overblock");
  });

  it("unfiltered: no overblock penalty and no high-overblock null", () => {
    const r = computeScore({
      ...base, track: "unfiltered", scope: "Control",
      adsBlocked: 0, trackersBlocked: 0, malwareBlocked: 0, adultBlocked: 0, phishingBlocked: 0,
      tier1Blocked: 10, tier2Blocked: 10,
      // Correctness input already prices the Tier-1 blocks: 10 NXDOMAIN +
      // 15 of 25 Tier-1 resolved = 25/35.
      correctnessPassed: 25, correctnessTested: 35,
    });
    expect(r.status).toBe("complete");
    expect(r.score).toBe(96); // 30+25+20+10.71+10, no penalty subtracted
  });

  it("unfiltered blocking-observed flag trips only above 2% of tested", () => {
    const mk = (adsBlocked: number) =>
      computeScore({
        ...base, track: "unfiltered", scope: "Control",
        adsBlocked, adsTested: 100,
        trackersBlocked: 0, trackersTested: 100,
        malwareBlocked: 0, malwareTested: 100,
        adultBlocked: 0, adultTested: 100,
        phishingBlocked: 0, phishingTested: 100,
      });
    // 10/500 = exactly 2%: noise threshold, no flag, score untouched.
    expect(mk(10).flags).not.toContain("unfiltered-blocking-observed");
    expect(mk(10).score).toBe(100);
    // 11/500 > 2%: flagged, but blocking is zero-weight so still 100/complete.
    const flagged = mk(11);
    expect(flagged.flags).toContain("unfiltered-blocking-observed");
    expect(flagged.score).toBe(100);
    expect(flagged.status).toBe("complete");
  });

  it("isControl still nulls the score when a caller passes it", () => {
    const r = computeScore({ ...base, track: "unfiltered", scope: "Control", isControl: true });
    expect(r.score).toBeNull();
    expect(r.status).toBe("control");
  });
});

describe("correctness suite", () => {
  const ans = (rcode: number, ips: string[] = []) => ({
    rcode, ips, cnames: [], ede: [], nsid: null,
  });

  it("NXDOMAIN passes, A records are hijack, other rcodes fail, errors excluded", async () => {
    let n = 0;
    const r = await testCorrectness("https://example.com/dns-query", undefined, {
      skipRetry: true,
      queryFn: async () => {
        n++;
        if (n <= 8) return ans(3);
        if (n === 9) return ans(0, ["93.184.216.34"]); // hijacked wildcard
        return ans(2); // SERVFAIL: an answer, counted failed
      },
    });
    expect(r.total).toBe(10);
    expect(r.passed).toBe(8);
    expect(r.tested).toBe(10);
    expect(r.errors).toBe(0);
    expect(r.detail.filter((d) => d.status === "hijacked").length).toBe(1);
    expect(r.detail.filter((d) => d.status === "nxdomain").length).toBe(8);
  });

  it("transport errors are excluded from tested", async () => {
    const r = await testCorrectness("https://example.com/dns-query", undefined, {
      skipRetry: true,
      queryFn: async (name) => {
        if (name.endsWith(".invalid")) throw new Error("down");
        return ans(3);
      },
    });
    expect(r.passed).toBe(8);
    expect(r.tested).toBe(8);
    expect(r.errors).toBe(2);
  });
});

describe("v5 samples, schema, and API surface", () => {
  it("expected categories and minimums include adult/phishing at 50", () => {
    expect(EXPECTED_CATEGORIES).toContain("adult");
    expect(EXPECTED_CATEGORIES).toContain("phishing");
    expect(CATEGORY_MINIMUMS.adult).toBe(50);
    expect(CATEGORY_MINIMUMS.phishing).toBe(50);
  });

  it("merge carries adult/phishing stale like other categories; splits follow parents", () => {
    const now = new Date("2026-12-26T12:00:00Z");
    const mk = (category: string, count: number, fetchedAt: Date): SampleSet => ({
      category,
      domains: Array.from({ length: count }, (_, i) => `${category}-${i}.example.com`),
      sources: {},
      rawCount: count,
      sourceDate: "2026-12-25",
      fetchedAt,
    });
    const counts: Record<string, number> = {
      ads: 100, trackers: 100, malware: 200, phishing: 100, adult: 100, nrd: 100,
      overblock1: 25, overblock2: 25, cname: 14,
    };
    const prev = [
      ...Object.entries(counts).map(([c, n]) => mk(c, n, new Date("2026-12-25T00:00:00Z"))),
      mk("malware_phish", 100, new Date("2026-12-25T00:00:00Z")),
      mk("malware_c2", 200, new Date("2026-12-25T00:00:00Z")),
    ];
    const built = Object.entries(counts)
      .filter(([c]) => c !== "adult")
      .map(([c, n]) => mk(c, n, now));
    built.push(mk("malware_phish", 100, now), mk("malware_c2", 200, now));
    const merged = mergeSampleSets(prev, built, now);
    expect(merged.failures).toEqual([]);
    expect(merged.staleCategories).toEqual(["adult"]);
    expect(merged.sets.find((s) => s.category === "adult")!.sourceDate).toContain("(stale");
    expect(merged.sets.some((s) => s.category === "malware_phish")).toBe(true);
    expect(merged.sets.some((s) => s.category === "malware_c2")).toBe(true);
  });

  it("migration 0012 adds the v5 columns; API/CSV/detail defaults carry them", async () => {
    const sqlite = new Database(":memory:");
    const db = drizzle(sqlite, { schema });
    migrate(db, { migrationsFolder: resolve(process.cwd(), "drizzle") });
    const cols = sqlite
      .query("PRAGMA table_info(test_runs)")
      .all()
      .map((r) => (r as { name: string }).name);
    for (const c of [
      "adult_blocked", "adult_tested", "phishing_blocked", "phishing_tested",
      "correctness_passed", "correctness_tested", "protocol_points",
    ]) {
      expect(cols).toContain(c);
    }

    await Actions.importBaseline.handler(db, {});
    const listed = await Actions.listRuns.handler(db, { limit: 50 });
    expect(listed.runs.length).toBe(12);
    for (const r of listed.runs) {
      expect(r.adult_blocked).toBe(0);
      expect(r.phishing_tested).toBe(0);
      expect(r.correctness_passed).toBe(0);
      expect(r.protocol_points).toBeNull();
      expect(r.scoring_version).toBe(5);
    }
    // runSchema parses the API rows (defaults included).
    expect(() => listed.runs.map((r) => runSchema.parse(r))).not.toThrow();

    const exported = await Actions.exportRuns.handler(db, {});
    const header = exported.csv.split("\n")[0]!;
    for (const col of ["adult", "phishing", "correctness", "protocol_points"]) {
      expect(header.split(",")).toContain(col);
    }

    // Pre-v5 detail JSON parses with empty v5 arrays.
    const detail = runDetailSchema.parse({
      ads: [], trackers: [], malware: [], malware_phish: [], malware_c2: [],
      nrd: [], custom: [], overblock1: [], overblock2: [], cname: [], dnssec: [], aaaa: [],
    });
    expect(detail.adult).toEqual([]);
    expect(detail.phishing).toEqual([]);
    expect(detail.correctness).toEqual([]);
    sqlite.close();
  });
});
