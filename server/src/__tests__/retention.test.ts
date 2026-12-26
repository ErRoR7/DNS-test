import { describe, expect, it } from "bun:test";
import { pruneRunsToRetention, RETENTION_DAYS } from "../../../shared/retention";

const NOW = Date.parse("2026-12-26T18:00:00.000Z");
const day = 24 * 60 * 60 * 1000;
const run = (provider_key: string, ageDays: number, id = Math.random()) => ({
  id,
  provider_key,
  created_at: new Date(NOW - ageDays * day).toISOString(),
});

describe("30-day retention", () => {
  it("window is 30 days", () => {
    expect(RETENTION_DAYS).toBe(30);
  });

  it("keeps 29d and exactly-30d, drops 31d", () => {
    const runs = [run("a", 0, 1), run("a", 29, 2), run("a", 30, 3), run("a", 31, 4)];
    expect(pruneRunsToRetention(runs, NOW).map((r) => r.id)).toEqual([1, 2, 3]);
  });

  it("safeguard: newest per provider kept even if >30d (stalled pipeline)", () => {
    const runs = [run("a", 45, 1), run("a", 46, 2), run("b", 90, 3)];
    expect(pruneRunsToRetention(runs, NOW).map((r) => r.id)).toEqual([1, 3]);
  });

  it("safeguard keeps only one run per provider on timestamp ties", () => {
    const runs = [run("a", 45, 1), run("a", 45, 2)];
    expect(pruneRunsToRetention(runs, NOW).map((r) => r.id)).toEqual([1]);
  });

  it("export shape: daily cadence keeps ~30/provider, drops day 31+", () => {
    const runs = Array.from({ length: 40 }, (_, i) => run("a", i, i));
    const kept = pruneRunsToRetention(runs, NOW);
    expect(kept.length).toBe(31); // ages 0..30 inclusive
    expect(Math.max(...kept.map((r) => r.id))).toBe(30);
  });

  it("drops unparseable timestamps, preserves order", () => {
    const runs = [run("a", 1, 1), { id: 2, provider_key: "a", created_at: "nope" }, run("b", 2, 3)];
    expect(pruneRunsToRetention(runs, NOW).map((r) => r.id)).toEqual([1, 3]);
  });
});
