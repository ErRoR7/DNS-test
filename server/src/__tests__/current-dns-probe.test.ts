import { describe, expect, it } from "bun:test";
import {
  classifyProbeOutcome,
  probeRunToLocalRun,
  runCurrentDnsProbe,
  scoreProbeTallies,
  selectProbeDomains,
  tallyProbeResults,
  PROBE_CAPS,
} from "../../../shared/currentDnsProbe";
import { capSampleDomainsForExport, PROBE_EXPORT_CAP } from "../cli/snapshot";

const cats = (over: Record<string, string[]> = {}) =>
  Object.entries({
    ads: Array.from({ length: 50 }, (_, i) => `ad${i}.example.com`),
    trackers: Array.from({ length: 50 }, (_, i) => `trk${i}.example.com`),
    malware: Array.from({ length: 50 }, (_, i) => `mal${i}.example.com`),
    nrd: Array.from({ length: 40 }, (_, i) => `nrd${i}.example.com`),
    overblock1: Array.from({ length: 20 }, (_, i) => `good${i}.example.com`),
    overblock2: Array.from({ length: 20 }, (_, i) => `ok${i}.example.com`),
    ...over,
  }).map(([category, domains]) => ({ category, domains: domains.map((domain) => ({ domain, source: "test" })) }));

describe("current-DNS probe classification", () => {
  it("maps settled outcomes", () => {
    expect(classifyProbeOutcome({ ok: true, timedOut: false })).toBe("allowed");
    expect(classifyProbeOutcome({ ok: false, timedOut: false })).toBe("blocked");
    expect(classifyProbeOutcome({ ok: false, timedOut: true })).toBe("inconclusive");
    expect(classifyProbeOutcome({ ok: true, timedOut: true })).toBe("inconclusive");
  });

  it("caps, dedupes, and validates sample domains", () => {
    const selected = selectProbeDomains(
      cats({ ads: ["a.example.com", "a.example.com", "not a domain", "https://evil.example.com/x", "b.example.com"] }),
      () => 0.5,
    );
    expect(selected.ads.sort()).toEqual(["a.example.com", "b.example.com"]);
    expect(selected.trackers.length).toBe(PROBE_CAPS.trackers);
    expect(selected.nrd.length).toBe(PROBE_CAPS.nrd);
    expect(selected.overblock1.length).toBe(PROBE_CAPS.overblock1);
  });

  it("scores with shared v4, DNSSEC unmeasured earns 0 and flags partial", () => {
    const tallies = tallyProbeResults([
      ...Array.from({ length: 40 }, (_, i) => ({ category: "ads" as const, domain: `a${i}.x.com`, outcome: "blocked" as const, ms: 1 })),
      ...Array.from({ length: 40 }, (_, i) => ({ category: "trackers" as const, domain: `t${i}.x.com`, outcome: "blocked" as const, ms: 1 })),
      ...Array.from({ length: 40 }, (_, i) => ({ category: "malware" as const, domain: `m${i}.x.com`, outcome: "allowed" as const, ms: 1 })),
      ...Array.from({ length: 15 }, (_, i) => ({ category: "overblock1" as const, domain: `g${i}.x.com`, outcome: "allowed" as const, ms: 1 })),
    ]);
    const { scored, errorRate } = scoreProbeTallies(tallies);
    // 35 ads + 35 trackers + 0 malware + 0 nrd + 0 dnssec = 70
    expect(scored.score).toBe(70);
    expect(scored.status).toBe("partial");
    expect(scored.flags).toContain("dnssec-unmeasured");
    expect(errorRate).toBe(0);
  });

  it("runs controls first and aborts inconclusive when they fail", async () => {
    const seen: string[] = [];
    const run = await runCurrentDnsProbe(cats(), {
      fetchFn: async (url) => {
        seen.push(url);
        throw new Error("dns fail");
      },
      random: () => 0.5,
    });
    expect(run.status).toBe("inconclusive-controls");
    expect(run.scored).toBeNull();
    expect(seen.length).toBe(5);
    expect(seen.every((u) => u.includes("good"))).toBe(true);
  });

  it("probes through, excludes timeouts from denominators, saves local run shape", async () => {
    const run = await runCurrentDnsProbe(cats(), {
      timeoutMs: 20,
      random: () => 0.5,
      fetchFn: async (url, init) => {
        expect(init.mode).toBe("no-cors");
        expect(init.credentials).toBe("omit");
        expect(init.referrerPolicy).toBe("no-referrer");
        if (url.includes("good") || url.includes("ok")) return { body: null };
        if (url.includes("nrd")) return new Promise(() => {}); // hangs -> timeout
        throw new Error("blocked");
      },
    });
    expect(run.status).toBe("scored");
    expect(run.tallies.ads).toEqual({ blocked: 40, tested: 40, inconclusive: 0 });
    expect(run.tallies.nrd.tested).toBe(0);
    expect(run.tallies.nrd.inconclusive).toBe(30);
    expect(run.tallies.overblock1.blocked).toBe(0);
    expect(run.errorRate).toBeGreaterThan(0);
    const built = probeRunToLocalRun(run, "ss-test", new Date("2026-12-26T12:00:00Z"));
    expect(built?.run.label).toBe("My current DNS (browser probe)");
    expect(built?.run.provider_key).toBe("custom:my-current-dns");
    expect(built?.run.dnssec_level).toBe("unknown");
    expect(built?.run.score_flags).toContain("browser-probe");
    expect(built?.detail.ads.length).toBe(40);
  });

  it("reports no-samples honestly", async () => {
    const run = await runCurrentDnsProbe([], { fetchFn: async () => ({}) });
    expect(run.status).toBe("no-samples");
  });
});

describe("snapshot sample-domain export", () => {
  it("caps at 60 and drops non-probe categories", () => {
    const input = [
      { category: "ads", domains: Array.from({ length: 200 }, (_, i) => ({ domain: `a${i}.x.com`, source: null })) },
      { category: "cname", domains: [{ domain: "c.x.com", source: null }] },
      { category: "nrd", domains: [{ domain: "n.x.com", source: null }] },
    ];
    const out = capSampleDomainsForExport(input);
    expect(out.map((c) => c.category)).toEqual(["ads", "nrd"]);
    expect(out[0]?.domains.length).toBe(PROBE_EXPORT_CAP);
  });
});
