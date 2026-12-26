import { describe, expect, it } from "bun:test";
import { Database } from "bun:sqlite";
import { drizzle } from "drizzle-orm/bun-sqlite";
import { migrate } from "drizzle-orm/bun-sqlite/migrator";
import { resolve } from "node:path";
import {
  bandLabelFor,
  classify,
  computeScore,
  scoringEraFor,
  V3_FORMULA_CHANGE_AT,
  type ScoreInput,
} from "../../../shared/scoring";
import { Actions } from "../actions";
import { parseDohJsonAnswer } from "../dns/doh";
import * as schema from "../schema";

const threats: ScoreInput = {
  isControl: false,
  track: "threats",
  scope: "Security-Only",
  malwareBlocked: 60,
  malwareTested: 100,
  adsBlocked: 0,
  adsTested: 80,
  trackersBlocked: 0,
  trackersTested: 80,
  nrdBlocked: 8,
  nrdTested: 40,
  phishingBlocked: 50,
  phishingTested: 100,
  tier1Blocked: 0,
  tier2Blocked: 0,
  overblockTested: 40,
  dnssecPoints: 10,
  errorRate: 0,
};

describe("scoring era split at the exact v3 formula-change instant", () => {
  it("splits v3 at 2026-12-08T04:04:18Z, not at UTC midnight", () => {
    expect(V3_FORMULA_CHANGE_AT).toBe("2026-12-08T04:04:18Z");
    // Earlier on Dec 8 is still the old formula (the old date-string
    // comparison mislabeled these as post-change).
    expect(scoringEraFor(3, "2026-12-08T03:30:00.000Z")).toContain("pre-");
    expect(scoringEraFor(3, "2026-12-08T04:04:17.999Z")).toContain("pre-");
    expect(scoringEraFor(3, "2026-12-08T04:04:18.000Z")).toContain("post-");
    expect(scoringEraFor(3, "2026-12-08T05:00:00.000Z")).toContain("post-");
    expect(scoringEraFor(3, "2026-12-09T00:00:00.000Z")).toContain("post-");
    expect(scoringEraFor(3, "2026-12-07T23:59:59.000Z")).toContain("pre-");
  });

  it("keeps v2/v4 and baseline imports as their own eras", () => {
    expect(scoringEraFor(2, "2026-12-04T01:00:00.000Z")).toBe("v2");
    expect(scoringEraFor(4, "2026-12-26T00:00:00.000Z")).toBe("v4");
    expect(scoringEraFor(5, "2026-12-26T00:00:00.000Z")).toBe("v5");
    expect(scoringEraFor(4, "2026-12-04T01:00:00.000Z", true)).toBe("v4 baseline (partial)");
    expect(scoringEraFor(2, "2026-12-04T01:00:00.000Z", true)).toBe("v2 baseline (partial)");
    expect(scoringEraFor(3, "not-a-date")).toBe("v3 (era unknown)");
  });
});

describe("no-inflate missing components", () => {
  it("NRD-missing example: unmeasured NRD earns 0, never renormalizes up", () => {
    // Complete (v5 threats): 35*0.60 malware + 25*0.50 phishing +
    // 10*0.20 NRD + 10 DNSSEC + 0 ads/trackers = 45.5 -> 46.
    const complete = computeScore(threats);
    expect(complete.score).toBe(46);
    expect(complete.status).toBe("complete");

    // NRD unmeasured earns 0 of 10: 43.5 -> 44, partial, flagged — a
    // partial score can never exceed the complete-run score.
    const missing = computeScore({ ...threats, nrdBlocked: 0, nrdTested: 0 });
    expect(missing.score).toBe(44);
    expect(missing.score!).toBeLessThanOrEqual(complete.score!);
    expect(missing.status).toBe("partial");
    expect(missing.flags).toContain("nrd-undertested");
    // Subscore denominator stays the full 80; shortfall is visible.
    expect(missing.security).toBe(43.5);
  });

  it("privacy track: missing NRD+DNSSEC caps at 88 with honest 30/70 denominators", () => {
    const r = computeScore({
      ...threats,
      track: "privacy",
      scope: "All-in-One",
      malwareBlocked: 100,
      adsBlocked: 80,
      trackersBlocked: 80,
      nrdBlocked: 0,
      nrdTested: 0,
      dnssecPoints: null,
    });
    expect(r.score).toBe(88); // 35+35+18+0+0, not renormalized to 100
    expect(r.privacy).toBe(70); // of 70
    expect(r.security).toBe(18); // of 30 — 12 points unearned, not divided away
    expect(r.flags).toContain("nrd-undertested");
    expect(r.flags).toContain("dnssec-unmeasured");
    expect(r.bandLabel).toBe(bandLabelFor(88, "All-in-One"));
  });
});

describe("server DNS-JSON fallback verification", () => {
  const ok = {
    Status: 0,
    TC: false,
    AD: true,
    Question: [{ name: "example.com.", type: 1 }],
    Answer: [{ name: "example.com.", type: 1, TTL: 300, data: "93.184.216.34" }],
  };

  it("accepts a verified response (case/trailing-dot insensitive)", () => {
    const ans = parseDohJsonAnswer(ok, "EXAMPLE.com", 1);
    expect(ans.rcode).toBe(0);
    expect(ans.ips).toEqual(["93.184.216.34"]);
    expect(ans.truncated).toBe(false);
    expect(classify(ans, true)).toBe("allowed");
  });

  it("missing Status is an error, not NOERROR/NODATA = blocked", () => {
    const { Status: _dropped, ...noStatus } = ok;
    expect(() => parseDohJsonAnswer(noStatus, "example.com", 1)).toThrow(/Status/);
    expect(() => parseDohJsonAnswer({ ...ok, Status: "0" }, "example.com", 1)).toThrow(/Status/);
  });

  it("missing or mismatched Question is an error, not blocked", () => {
    const { Question: _dropped, ...noQuestion } = ok;
    expect(() => parseDohJsonAnswer(noQuestion, "example.com", 1)).toThrow(/Question/);
    expect(() => parseDohJsonAnswer({ ...ok, Question: [] }, "example.com", 1)).toThrow(/Question/);
    expect(() =>
      parseDohJsonAnswer({ ...ok, Question: [{ name: "other.com.", type: 1 }] }, "example.com", 1),
    ).toThrow(/question mismatch/);
    expect(() =>
      parseDohJsonAnswer({ ...ok, Question: [{ name: "example.com.", type: 28 }] }, "example.com", 1),
    ).toThrow(/question mismatch/);
  });

  it("TC=true is truncated and classifies as error, never blocked", () => {
    const ans = parseDohJsonAnswer({ ...ok, TC: true, Answer: [] }, "example.com", 1);
    expect(ans.truncated).toBe(true);
    expect(classify(ans, true)).toBe("error"); // empty answers would otherwise read "blocked"
    expect(() => parseDohJsonAnswer({ ...ok, TC: "yes" }, "example.com", 1)).toThrow(/TC/);
  });

  it("a verified NXDOMAIN still counts as blocked", () => {
    const ans = parseDohJsonAnswer(
      { Status: 3, Question: [{ name: "ads.example.com.", type: 1 }] },
      "ads.example.com",
      1,
    );
    expect(ans.rcode).toBe(3);
    expect(classify(ans, true)).toBe("blocked");
  });
});

describe("score flags persistence + baseline partial labeling", () => {
  it("migration adds score_flags; baseline import stores flags and reads partial", async () => {
    const sqlite = new Database(":memory:");
    const db = drizzle(sqlite, { schema });
    migrate(db, { migrationsFolder: resolve(process.cwd(), "drizzle") });

    const imported = await Actions.importBaseline.handler(db, {});
    expect(imported.imported).toBe(12);

    const rows = await db.select().from(schema.testRuns);
    expect(rows.length).toBe(12);
    for (const r of rows) {
      expect(r.isBaseline).toBe(1);
      expect(r.score).toBeNull(); // below core gates: no composite
      expect(r.scoreStatus).toBe("partial");
      const flags = JSON.parse(r.scoreFlags ?? "[]") as string[];
      expect(flags).toContain("baseline-partial");
      expect(flags).toContain("dnssec-unmeasured");
      // Overblock is a filtering-track penalty; unfiltered baselines have
      // no overblock component to under-test.
      if (r.scope !== "Control") expect(flags).toContain("overblock-undertested");
      expect(r.churnNote).toContain("partial historical counts");
    }
    const family = rows.find((r) => r.scope === "Family");
    expect(JSON.parse(family!.scoreFlags ?? "[]")).toContain("adult-undertested");
    const unfiltered = rows.filter((r) => r.scope === "Control");
    expect(unfiltered.length).toBeGreaterThan(0);
    for (const r of unfiltered) {
      const flags = JSON.parse(r.scoreFlags ?? "[]") as string[];
      expect(flags).toContain("latency-unmeasured");
      expect(flags).toContain("correctness-undertested");
      expect(r.score).toBeNull(); // partial via core gates, not a control null
    }

    // API surface labels them partial (era chip is shown for baselines in UI).
    const listed = await Actions.listRuns.handler(db, { limit: 50 });
    expect(listed.runs.every((r) => r.score_status === "partial")).toBe(true);
    expect(listed.runs.every((r) => r.is_baseline)).toBe(true);

    sqlite.close();
  });

  it("relabels pre-existing legacy baseline rows as partial in the API", async () => {
    const sqlite = new Database(":memory:");
    const db = drizzle(sqlite, { schema });
    migrate(db, { migrationsFolder: resolve(process.cwd(), "drizzle") });
    await db.insert(schema.testRuns).values({
      providerKey: "hagezi-pro",
      label: "HaGeZi Pro",
      groupName: "privacy",
      dohUrl: "https://example.com/dns-query",
      isBaseline: 1,
      scope: "All-in-One",
      scoreStatus: "legacy",
      scoringVersion: 2,
      createdAt: new Date("2026-12-04T01:00:00.000Z"),
    });
    const listed = await Actions.listRuns.handler(db, { limit: 50 });
    expect(listed.runs[0]!.score_status).toBe("partial");
    // Stored row is not rewritten; only the API label changes.
    const rows = await db.select().from(schema.testRuns);
    expect(rows[0]!.scoreStatus).toBe("legacy");
    expect(rows[0]!.scoreFlags).toBeNull(); // pre-column rows: unknown, not []
    sqlite.close();
  });
});
