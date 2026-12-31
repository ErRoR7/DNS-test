import { describe, expect, it } from "bun:test";
import { base64UrlEncode, encodeQuery, hasRealA, isSinkhole, parseResponse, QTYPE } from "../../../shared/dnsWire";
import { bandFor, classify, computeScore, DNSSEC_INVALID, DNSSEC_VALID, gradeFor, SCORE_BANDS, trackForScope } from "../../../shared/scoring";
import { CATALOG } from "../data/catalog";
import {
  activeCompareGroup,
  defaultCompareKeys,
  groupedProvidersForCompare,
  groupedProvidersForTrends,
  gradeColor,
  leaderboardGroupOf,
  letterGrade,
  scoreColor,
  LEADERBOARD_GROUPS,
  selectLatestRuns,
  topGroupCompareKeys,
} from "../../../client/src/format";
import type { Provider, Run } from "../../../shared/types";
import { ipv4Blocked } from "../security/ssrf";

describe("Shared DNS wire & scoring parity (client/server)", () => {
  it("encodes base64url RFC 8484 wire queries without padding", () => {
    const wire = encodeQuery("example.com", QTYPE.A, { nsid: true });
    const b64 = base64UrlEncode(wire);
    expect(b64).not.toContain("+");
    expect(b64).not.toContain("/");
    expect(b64).not.toContain("=");
    expect(b64.length).toBeGreaterThan(20);
  });

  it("uses only valid broken-DNSSEC test domains (no dead bad-dnssec.wb.sidnlabs.nl)", () => {
    expect(DNSSEC_VALID.length).toBe(2);
    expect(DNSSEC_INVALID.length).toBe(3);
    expect(DNSSEC_INVALID).toContain("rhybar.cz");
    expect(DNSSEC_INVALID).not.toContain("bad-dnssec.wb.sidnlabs.nl");
  });

  it("scores Privacy-track resolvers with calibrated 35/35/18/2/10 weights", () => {
    const res = computeScore({
      isControl: false,
      track: trackForScope("All-in-One"),
      adsBlocked: 100,
      adsTested: 100,
      trackersBlocked: 100,
      trackersTested: 100,
      malwareBlocked: 20,
      malwareTested: 200,
      nrdBlocked: 0,
      nrdTested: 40,
      tier1Blocked: 0,
      tier2Blocked: 0,
      overblockTested: 40,
      dnssecPoints: 10,
      errorRate: 0,
    });
    // 35 + 35 + 1.8 + 0 + 10 = 81.8 -> 82 (Strong)
    expect(res.score).toBe(82);
    expect(res.band).toBe("Strong");
    expect(res.status).toBe("complete");
  });

  it("classifies sinkholes and real A answers consistently", () => {
    expect(isSinkhole("0.0.0.0")).toBe(true);
    expect(isSinkhole("127.0.0.1")).toBe(true);
    expect(isSinkhole("146.112.61.106")).toBe(true);
    expect(isSinkhole("94.140.14.33")).toBe(true);
    expect(isSinkhole("94.140.14.35")).toBe(true);
    expect(isSinkhole("51.15.69.11")).toBe(true);
    expect(isSinkhole("94.140.14.15")).toBe(false);
    expect(isSinkhole("93.184.216.34")).toBe(false);
    expect(hasRealA({ rcode: 0, ips: ["93.184.216.34"], cnames: [], ede: [], nsid: null })).toBe(true);
    expect(hasRealA({ rcode: 0, ips: ["0.0.0.0"], cnames: [], ede: [], nsid: null })).toBe(false);
    expect(hasRealA({ rcode: 0, ips: ["94.140.14.35"], cnames: [], ede: [], nsid: null })).toBe(false);
    expect(hasRealA({ rcode: 0, ips: ["51.15.69.11"], cnames: [], ede: [], nsid: null })).toBe(false);
    expect(classify({ rcode: 0, ips: ["0.0.0.0"], cnames: [], ede: [], nsid: null }, true)).toBe("blocked");
    expect(classify({ rcode: 0, ips: ["94.140.14.35"], cnames: [], ede: [], nsid: null }, true)).toBe("blocked");
    expect(classify({ rcode: 0, ips: ["51.15.69.11"], cnames: [], ede: [], nsid: null }, true)).toBe("blocked");
    expect(bandFor(90)).toBe("Excellent");
  });

  it("band, grade, and color agree at every threshold edge (68 = Moderate C+, not B)", () => {
    const cases: Array<[number, string, string]> = [
      [100, "Excellent", "A+"], [93, "Excellent", "A+"], [92, "Excellent", "A"],
      [85, "Excellent", "A"], [84, "Strong", "B+"], [78, "Strong", "B+"],
      [77, "Strong", "B"], [70, "Strong", "B"], [69, "Moderate", "C+"],
      [68, "Moderate", "C+"], [67, "Moderate", "C+"], [63, "Moderate", "C+"],
      [62, "Moderate", "C"], [55, "Moderate", "C"], [54, "Limited", "D+"],
      [48, "Limited", "D+"], [47, "Limited", "D"], [40, "Limited", "D"],
      [39, "Minimal", "F"], [0, "Minimal", "F"],
    ];
    for (const [score, band, grade] of cases) {
      expect(bandFor(score)).toBe(band);
      expect(gradeFor(score)).toBe(grade);
      expect(letterGrade(score)).toBe(grade);
      // Grade color is the band color — never a different band's color.
      expect(gradeColor(grade)).toBe(scoreColor(score));
    }
    expect(letterGrade(null)).toBeNull();
    // Table is contiguous and descending, grade letter unique per band.
    expect(SCORE_BANDS.map((b) => b.min)).toEqual([85, 70, 55, 40, 0]);
    expect(new Set(SCORE_BANDS.map((b) => b.grade)).size).toBe(SCORE_BANDS.length);
    for (const b of SCORE_BANDS) {
      if (b.plusMin !== null) expect(b.plusMin).toBeGreaterThan(b.min);
    }
  });

  it("rejects short DNS wire responses cleanly", () => {
    expect(() => parseResponse(new Uint8Array([1, 2, 3]))).toThrow("short DNS response");
  });

  it("keeps catalog DNS4EU scopes and official AdGuard entries accurate", () => {
    const dns4eu = CATALOG.find((p) => p.key === "dns4eu");
    const dns4euNoAds = CATALOG.find((p) => p.key === "dns4eu-noads");
    expect(dns4eu?.scope).toBe("Security-Only");
    expect(dns4euNoAds?.scope).toBe("All-in-One");
    expect(dns4euNoAds?.dohUrl).toBe("https://noads.joindns4.eu/dns-query");
    expect(CATALOG.some((p) => p.key === "x-adguard")).toBe(false);
    expect(CATALOG.some((p) => p.key === "dns4eu-child-noads")).toBe(false);
    expect(CATALOG.find((p) => p.key === "adguard")?.dohUrl).toBe("https://dns.adguard-dns.com/dns-query");
    expect(CATALOG.find((p) => p.key === "adguard-family")?.dohUrl).toBe("https://family.adguard-dns.com/dns-query");
    expect(CATALOG.find((p) => p.key === "adguard-unfiltered")?.dohUrl).toBe("https://unfiltered.adguard-dns.com/dns-query");
    expect(CATALOG.find((p) => p.key === "rethinkdns")?.dohUrl).toBe("https://max.rethinkdns.com/1:-B9_Av__8J8NQMBvCNSogxAACmoAUA==");
    expect(CATALOG.find((p) => p.key === "rethinkdns")?.primaryIp).toBeNull();
    expect(CATALOG.find((p) => p.key === "nextdns-unfiltered")?.dohUrl).toBe("https://dns.nextdns.io/dns-query");
    expect(CATALOG.find((p) => p.key === "libredns")?.dohUrl).toBe("https://doh.libredns.gr/dns-query");
    expect(CATALOG.find((p) => p.key === "libredns-noads")?.dohUrl).toBe("https://doh.libredns.gr/noads");
    expect(CATALOG.find((p) => p.key === "ano-band")?.dohUrl).toBe("https://dns.ano.band/dns-query");
    expect(CATALOG.find((p) => p.key === "ano-band")?.supportsPlainDns).toBe(false);
  });

  it("blocks CGNAT and benchmarking IPs for both literals and DNS-resolved addresses", () => {
    expect(ipv4Blocked("100.100.100.200", false)).toBe(true);
    expect(ipv4Blocked("100.64.0.1", false)).toBe(true);
    expect(ipv4Blocked("198.18.0.1", false)).toBe(true);
    expect(ipv4Blocked("1.1.1.1", false)).toBe(false);
  });

  it("puts Family-scope providers in their own top-level leaderboard group", () => {
    const family = CATALOG.filter((p) => p.scope === "Family");
    expect(family.map((p) => p.key).sort()).toEqual([
      "adguard-family",
      "cira-family",
      "cleanbrowsing-adult",
      "cleanbrowsing-family",
      "cloudflare-family",
      "controld-family",
      "dns4eu-child",
      "opendns-familyshield",
    ]);
    for (const p of family) expect(leaderboardGroupOf(p.scope, p.group)).toBe("family");
    // Non-family providers keep their catalog group; no duplication.
    for (const p of CATALOG.filter((x) => x.scope !== "Family")) {
      expect(leaderboardGroupOf(p.scope, p.group)).toBe(p.group);
    }
    // Family is a top-level group directly after Privacy & Ad Blocking,
    // with the same shape as every other group (no nesting flag).
    expect(LEADERBOARD_GROUPS.map((g) => g.key)).toEqual(["privacy", "family", "threats", "unfiltered"]);
    expect(LEADERBOARD_GROUPS.find((g) => g.key === "family")).toEqual({ key: "family", header: "Family" });
    for (const g of LEADERBOARD_GROUPS) expect(Object.keys(g).sort()).toEqual(["header", "key"]);
  });

  it("leaderboard selection prefers complete v5 over v3, partials, and local-era runs", () => {
    // Regression (Dec 26, 2026): after the first v5 snapshot published, the
    // page appeared to keep v3 scores. Selection itself was correct — the
    // stale data.json HTTP cache was the culprit (fixed in client api.ts
    // with cache: "no-cache") — and this pins the selection contract.
    const mk = (over: Partial<Run>): Run =>
      ({
        provider_key: "controld-family",
        scoring_version: 3,
        score_status: "complete",
        score: 40,
        created_at: "2026-12-25T13:32:22.627Z",
        ...over,
      }) as Run;
    const v3 = mk({});
    const v5 = mk({ scoring_version: 5, score: 87, created_at: "2026-12-26T18:46:32.609Z" });
    const v5PartialNewer = mk({
      scoring_version: 5,
      score_status: "partial",
      score: 99,
      created_at: "2026-12-26T19:00:00.000Z",
    });
    const v3Newer = mk({ score: 55, created_at: "2026-12-26T20:00:00.000Z" });
    for (const runs of [
      [v3, v5],
      [v5, v3],
      [v3, v5PartialNewer, v5, v3Newer],
    ]) {
      const picked = selectLatestRuns(runs).get("controld-family");
      expect(picked?.scoring_version).toBe(5);
      expect(picked?.score).toBe(87);
    }
    // Provider with only a v3 run (e.g. DNS4EU +AdBlock missed the v5
    // snapshot) still surfaces its v3 score rather than vanishing.
    const onlyV3 = selectLatestRuns([mk({ provider_key: "dns4eu-noads" })]);
    expect(onlyV3.get("dns4eu-noads")?.score).toBe(40);
  });

  it("compare picker groups by leaderboard group (incl. Family), ranked by score; default is top Privacy", () => {
    const mkP = (key: string, group: string, scope: string): Provider =>
      ({ key, label: key, group, scope }) as Provider;
    const providers = [
      mkP("priv-low", "privacy", "All-in-One"),
      mkP("fam-a", "privacy", "Family"),
      mkP("priv-top", "privacy", "All-in-One"),
      mkP("threat-a", "threats", "Security-Only"),
      mkP("unf-a", "unfiltered", "Control"),
      mkP("priv-mid", "privacy", "Ads & Trackers"),
      mkP("fam-b", "privacy", "Family"),
    ];
    const latest = new Map<string, Run>(
      [
        ["priv-low", 50],
        ["priv-top", 81],
        ["priv-mid", 73],
        ["fam-a", 87],
        ["fam-b", 32],
        ["threat-a", 40],
        ["unf-a", 98],
      ].map(([k, score]) => [k as string, { provider_key: k, score } as Run]),
    );
    const sections = groupedProvidersForCompare(providers, latest);
    expect(sections.map((s) => s.key)).toEqual(["privacy", "family", "threats", "unfiltered"]);
    expect(sections[0]!.providers.map((p) => p.key)).toEqual(["priv-top", "priv-mid", "priv-low"]);
    // Family scope wins over the privacy catalog group, ranked within Family.
    expect(sections[1]!.providers.map((p) => p.key)).toEqual(["fam-a", "fam-b"]);
    // Default load: top 2 Privacy (not the higher-scoring Family/Unfiltered).
    expect(defaultCompareKeys(providers, latest)).toEqual(["priv-top", "priv-mid"]);
    // Group-heading auto-apply: each group's top 2 by latest score.
    expect(topGroupCompareKeys(providers, latest, "privacy")).toEqual(["priv-top", "priv-mid"]);
    expect(topGroupCompareKeys(providers, latest, "family")).toEqual(["fam-a", "fam-b"]);
    expect(topGroupCompareKeys(providers, latest, "nope")).toEqual([]);
    // Active group is derived from the selection: exact top-2 match only,
    // order-independent; manual toggles (3 columns, or a mixed pair) clear it.
    expect(activeCompareGroup(providers, latest, ["priv-mid", "priv-top"])).toBe("privacy");
    expect(activeCompareGroup(providers, latest, ["fam-a", "fam-b"])).toBe("family");
    expect(activeCompareGroup(providers, latest, ["priv-top", "priv-mid", "priv-low"])).toBeNull();
    expect(activeCompareGroup(providers, latest, ["priv-top", "fam-a"])).toBeNull();
  });

  it("trends dropdown groups by group (incl. Family), ranked by latest score, 2+ runs only", () => {
    const mkR = (
      provider_key: string,
      group_name: string,
      scope: string,
      score: number | null,
      created_at: string,
    ): Run =>
      ({
        provider_key,
        label: provider_key,
        group_name,
        scope,
        score,
        score_status: "complete",
        scoring_version: 5,
        created_at,
      }) as Run;
    const runs = [
      mkR("priv-low", "privacy", "All-in-One", 50, "2026-12-26T00:00:00Z"),
      mkR("priv-low", "privacy", "All-in-One", 48, "2026-12-25T00:00:00Z"),
      mkR("fam-a", "privacy", "Family", 87, "2026-12-26T00:00:00Z"),
      mkR("fam-a", "providers", "Family", 40, "2026-12-20T00:00:00Z"),
      mkR("priv-top", "privacy", "All-in-One", 81, "2026-12-26T00:00:00Z"),
      mkR("priv-top", "privacy", "All-in-One", 79, "2026-12-25T00:00:00Z"),
      mkR("threat-a", "threats", "Security-Only", 40, "2026-12-26T00:00:00Z"),
      mkR("threat-a", "threats", "Security-Only", 38, "2026-12-25T00:00:00Z"),
      mkR("unf-a", "unfiltered", "Control", 98, "2026-12-26T00:00:00Z"),
      mkR("unf-a", "controls", "Control", null, "2026-12-20T00:00:00Z"),
      // Single-run provider: no trend to plot, excluded.
      mkR("one-run", "privacy", "All-in-One", 99, "2026-12-26T00:00:00Z"),
    ];
    const sections = groupedProvidersForTrends(runs);
    expect(sections.map((s) => s.key)).toEqual(["privacy", "family", "threats", "unfiltered"]);
    expect(sections.map((s) => s.header)).toEqual([
      "Privacy & Ad Blocking",
      "Family",
      "Threat Blocking Only",
      "Unfiltered (No Blocking)",
    ]);
    expect(sections[0]!.providers.map((p) => [p.key, p.score, p.count])).toEqual([
      ["priv-top", 81, 2],
      ["priv-low", 50, 2],
    ]);
    // Family scope wins over the privacy catalog group; latest run's score shown.
    expect(sections[1]!.providers.map((p) => [p.key, p.score])).toEqual([["fam-a", 87]]);
    expect(sections.flatMap((s) => s.providers.map((p) => p.key))).not.toContain("one-run");
  });

  it("round-trips deep-link URL state, omits defaults, and rejects invalid params", async () => {
    const { buildSearchParams, parseUrlState } = await import("../../../shared/deeplink");

    // Defaults produce empty query string
    expect(
      buildSearchParams({
        tab: "leaderboard",
        search: "   ",
        groupFilter: "all",
        sortField: "score",
        sortDir: "desc",
        resolverKey: null,
        compareIds: [],
        compareKeys: [],
        trendKey: "",
        diffPair: null,
        detailRunId: null,
        batchId: null,
        sampleCategory: null,
      }).toString(),
    ).toBe("");

    // Latency default direction is asc (omitted when asc, kept when desc)
    expect(buildSearchParams({ sortField: "latency", sortDir: "asc" }).toString()).toBe("sort=latency");
    expect(buildSearchParams({ sortField: "latency", sortDir: "desc" }).toString()).toBe("sort=latency&dir=desc");
    expect(buildSearchParams({ sortField: "score", sortDir: "asc" }).toString()).toBe("sort=score&dir=asc");

    // Full round-trip
    const qs = buildSearchParams({
      tab: "history",
      search: "ano",
      groupFilter: "privacy",
      sortField: "ads",
      sortDir: "asc",
      resolverKey: "ano-band",
      compareIds: [786, 785],
      compareKeys: ["ano-band", "hagezi-pro"],
      trendKey: "quad9",
      diffPair: [786, 785],
      detailRunId: 786,
      batchId: "786-run",
      sampleCategory: "phishing",
    }).toString();

    expect(parseUrlState(`?${qs}`)).toEqual({
      tab: "history",
      search: "ano",
      groupFilter: "privacy",
      sortField: "ads",
      sortDir: "asc",
      resolverKey: "ano-band",
      compareIds: [786, 785],
      compareKeys: ["ano-band", "hagezi-pro"],
      trendKey: "quad9",
      diffPair: [786, 785],
      detailRunId: 786,
      batchId: "786-run",
      sampleCategory: "phishing",
    });

    // Invalid params fall back cleanly
    const bad = parseUrlState(
      "?tab=nope&group=bogus&sort=bogus&dir=sideways&diff=12&run=-5&compare=0,-1,3,3,4,5,6,7&vs=a,a,b,c,d,e",
    );
    expect(bad.tab).toBe("leaderboard");
    expect(bad.groupFilter).toBe("all");
    expect(bad.sortField).toBe("score");
    expect(bad.sortDir).toBe("desc");
    expect(bad.diffPair).toBeNull();
    expect(bad.detailRunId).toBeNull();
    expect(bad.compareIds).toEqual([3, 4, 5, 6]);
    expect(bad.compareKeys).toEqual(["a", "b", "c", "d"]);

    // Strict integer / diff pair validation
    expect(parseUrlState("?diff=10,10").diffPair).toBeNull();
    expect(parseUrlState("?diff=abc,10,20").diffPair).toBeNull();
    expect(parseUrlState("?run=1e2").detailRunId).toBeNull();
    expect(parseUrlState("?run=42%20").detailRunId).toBe(42);
  });

  it("uses MAX_LIST_RUNS >= 2000 so 30-day steady-state history is not truncated", async () => {
    const { MAX_LIST_RUNS } = await import("../../../shared/retention");
    expect(MAX_LIST_RUNS).toBeGreaterThanOrEqual(2000);
  });
});
