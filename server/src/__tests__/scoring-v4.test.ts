import { describe, expect, it } from "bun:test";
import { encodeQuery, parseResponse, QTYPE } from "../../../shared/dnsWire";
import {
  bandLabelFor,
  classify,
  computeScore,
  dnssecLevelFromProbes,
  dnssecPointsFromProbes,
  SCORE_GATES_BROWSER,
  SCORE_WEIGHTS,
  SCORING_VERSION,
  scoredErrorRate,
  type ScoreInput,
} from "../../../shared/scoring";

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
  tier1Blocked: 0,
  tier2Blocked: 0,
  overblockTested: 40,
  dnssecPoints: 10,
  errorRate: 0,
};

describe("scoring v5 (privacy weights carried from v4)", () => {
  it("bumps version and weights sum to 100 per track with NRD cut", () => {
    expect(SCORING_VERSION).toBe(5);
    const p = SCORE_WEIGHTS.privacy;
    const t = SCORE_WEIGHTS.threats;
    expect(p.ads + p.trackers + p.malware + p.nrd + p.dnssec).toBe(100);
    expect(t.malware + t.phishing + t.nrd + t.dnssec + t.ads + t.trackers).toBe(100);
    // NRD dead weight (best 4.5%, mean 0.57%) cut; freed points to malware.
    expect(p.nrd).toBe(2);
    expect(p.malware).toBe(18);
    // v5 threats: malware/phishing split, NRD back to 10, ads/trackers 10/10.
    expect(t.malware).toBe(35);
    expect(t.phishing).toBe(25);
    expect(t.nrd).toBe(10);
    expect(computeScore(base).scoringVersion).toBe(5);
  });

  it("privacy composite uses 35/35/18/2/10 and subscores sum to it", () => {
    const r = computeScore({
      ...base,
      adsBlocked: 40, // 50% -> 17.5
      trackersBlocked: 80, // 100% -> 35
      malwareBlocked: 50, // 50% -> 9
      nrdBlocked: 20, // 50% -> 1
      dnssecPoints: 10,
    });
    expect(r.score).toBe(73); // 17.5+35+9+1+10 = 72.5 -> 73
    expect(r.privacy).toBe(52.5);
    expect(r.security).toBe(20);
    expect((r.privacy ?? 0) + r.security).toBeCloseTo(72.5, 5);
    expect(r.status).toBe("complete");
    expect(r.track).toBe("privacy");
  });

  it("threats composite uses 35/25/10/10/10/10 and subscores decompose it", () => {
    const r = computeScore({
      ...base,
      track: "threats",
      scope: "Security-Only",
      adsBlocked: 0,
      trackersBlocked: 0,
      malwareBlocked: 80, // 80% -> 28
      phishingBlocked: 80, // 80% of 100 -> 20
      phishingTested: 100,
      nrdBlocked: 0, // -> 0
      dnssecPoints: 10,
    });
    expect(r.score).toBe(58); // 28+20+0+10, ads/trackers 0
    expect(r.privacy).toBe(0); // of 20 (ads+trackers), no longer null
    expect(r.security).toBe(58); // of 80
    // Perfect malware+phishing+DNSSEC, zero NRD/ads/trackers: 70.
    const perfect = computeScore({
      ...base, track: "threats", scope: "Security-Only",
      adsBlocked: 0, trackersBlocked: 0, nrdBlocked: 0,
      phishingBlocked: 100, phishingTested: 100,
    });
    expect(perfect.score).toBe(70);
    expect(perfect.security).toBe(70);
  });

  it("missing components earn 0 and never inflate a partial score", () => {
    // DNSSEC unmeasured: 35 malware + 25 phishing + 10 NRD + 0 DNSSEC +
    // 10 ads + 10 trackers = 90, not a renormalized 100.
    const r = computeScore({
      ...base, track: "threats", scope: "Security-Only", dnssecPoints: null,
      phishingBlocked: 100, phishingTested: 100,
    });
    expect(r.status).toBe("partial");
    expect(r.flags).toContain("dnssec-unmeasured");
    expect(r.score).toBe(90);
    expect(r.security).toBe(70); // of 80
    expect(r.privacy).toBe(20); // of 20
  });

  it("DNSSEC credit is smoothed by probe fraction, not 10/5/0", () => {
    expect(dnssecPointsFromProbes({ validPassed: 2, validTotal: 2, invalidPassed: 3, invalidTotal: 3 })).toBe(10);
    // One broken-signature domain slipping through: 6.67, not a 5-point cliff.
    expect(dnssecPointsFromProbes({ validPassed: 2, validTotal: 2, invalidPassed: 2, invalidTotal: 3 })).toBeCloseTo(6.67, 2);
    expect(dnssecPointsFromProbes({ validPassed: 2, validTotal: 2, invalidPassed: 1, invalidTotal: 3 })).toBeCloseTo(3.33, 2);
    expect(dnssecPointsFromProbes({ validPassed: 2, validTotal: 2, invalidPassed: 0, invalidTotal: 3 })).toBe(0);
    // Breaking signed domains earns nothing even if broken ones are rejected.
    expect(dnssecPointsFromProbes({ validPassed: 0, validTotal: 2, invalidPassed: 3, invalidTotal: 3 })).toBe(0);
    expect(dnssecPointsFromProbes({ validPassed: 1, validTotal: 2, invalidPassed: 3, invalidTotal: 3 })).toBe(5);
    // A side with no answers = unmeasured.
    expect(dnssecPointsFromProbes({ validPassed: 0, validTotal: 0, invalidPassed: 3, invalidTotal: 3 })).toBeNull();
    expect(dnssecLevelFromProbes({ validPassed: 2, validTotal: 2, invalidPassed: 2, invalidTotal: 3 })).toBe("partial");

    // Probe counts take precedence over legacy points in computeScore.
    const r = computeScore({
      ...base,
      dnssecPoints: 0,
      dnssecProbes: { validPassed: 2, validTotal: 2, invalidPassed: 2, invalidTotal: 3 },
    });
    expect(r.score).toBe(97); // 35+35+18+2+6.67 = 96.67
    // Legacy points-only producers still work (full/zero as before).
    expect(computeScore({ ...base, dnssecPoints: 10 }).score).toBe(100);
    expect(computeScore({ ...base, dnssecPoints: 0 }).score).toBe(90);
  });

  it("overblock penalty applies even when under-tested, and flags partial", () => {
    const r = computeScore({ ...base, overblockTested: 10, tier1Blocked: 2, tier2Blocked: 2 });
    expect(r.status).toBe("partial"); // not silently complete
    expect(r.flags).toContain("overblock-undertested");
    expect(r.score).toBe(87); // 100 - (2*5 + 2*1.5); penalty no longer dormant
    const ok = computeScore({ ...base, overblockTested: 30, tier1Blocked: 2 });
    expect(ok.status).toBe("complete");
    expect(ok.score).toBe(90);
  });

  it("browser gate profile scores small samples but caps status at partial", () => {
    const r = computeScore({
      ...base,
      adsBlocked: 20,
      adsTested: 28,
      trackersBlocked: 20,
      trackersTested: 28,
      malwareBlocked: 10,
      malwareTested: 20,
      nrdBlocked: 0,
      nrdTested: 12,
      overblockTested: 35,
      gates: SCORE_GATES_BROWSER,
    });
    expect(r.score).not.toBeNull();
    expect(r.status).toBe("partial");
    expect(r.flags).toContain("small-sample");
    // Same counts under server gates are incomplete (malware < 100).
    const server = computeScore({
      ...base,
      adsTested: 28,
      trackersTested: 28,
      malwareTested: 20,
      nrdTested: 12,
    });
    expect(server.status).toBe("incomplete");
    expect(server.score).toBeNull();
  });

  it("scoredErrorRate excludes latency/DNSSEC dilution by construction", () => {
    // 10 errors in 100 scored queries = 10%, regardless of 23 clean latency probes.
    expect(scoredErrorRate([{ errors: 6, total: 60 }, { errors: 4, total: 40 }])).toBeCloseTo(0.1, 10);
    expect(scoredErrorRate([])).toBe(0);
  });

  it("Family scope is its own track with adult blocking scored (v5)", () => {
    const r = computeScore({
      ...base, track: "family", scope: "Family",
      adsBlocked: 0, trackersBlocked: 0, adultBlocked: 80, adultTested: 80,
    });
    expect(r.score).toBe(50); // 0 ads/trackers + 15 malware + 25 adult + 10 DNSSEC
    expect(r.band).toBe("Limited");
    expect(r.track).toBe("family");
    expect(r.security).toBe(25); // of 25
    expect(r.privacy).toBe(25); // of 75 (adult only)
    expect(r.flags).not.toContain("family-scope-privacy-track");
    expect(r.bandLabel).toContain("family track");
    expect(bandLabelFor(90, "All-in-One")).toBe("Excellent");
    expect(bandLabelFor(90, "Security-Only")).toContain("threats track");
    expect(bandLabelFor(90, "Family")).toContain("family track");
    expect(bandLabelFor(90, "Control")).toContain("unfiltered track");
  });
});

/** Builds a minimal wire response echoing `name`/`qtype` with one A answer. */
function responsePacket(opts: {
  id?: number;
  qr?: boolean;
  tc?: boolean;
  name?: string;
  qtype?: number;
  rcode?: number;
  answers?: number;
}): Uint8Array {
  const name = opts.name ?? "example.com";
  const labels = name.split(".");
  const qnameLen = labels.reduce((s, l) => s + 1 + l.length, 1);
  const answers = opts.answers ?? 1;
  const buf = new Uint8Array(12 + qnameLen + 4 + answers * 16);
  const dv = new DataView(buf.buffer);
  dv.setUint16(0, opts.id ?? 0);
  dv.setUint16(2, (opts.qr === false ? 0 : 0x8000) | (opts.tc ? 0x0200 : 0) | 0x0180 | (opts.rcode ?? 0));
  dv.setUint16(4, 1);
  dv.setUint16(6, answers);
  let off = 12;
  for (const l of labels) {
    buf[off++] = l.length;
    for (const c of l) buf[off++] = c.charCodeAt(0);
  }
  buf[off++] = 0;
  dv.setUint16(off, opts.qtype ?? QTYPE.A);
  dv.setUint16(off + 2, 1);
  off += 4;
  for (let i = 0; i < answers; i++) {
    dv.setUint16(off, 0xc00c); // pointer to question name
    dv.setUint16(off + 2, QTYPE.A);
    dv.setUint16(off + 4, 1);
    dv.setUint32(off + 6, 300);
    dv.setUint16(off + 10, 4);
    buf.set([93, 184, 216, 34], off + 12);
    off += 16;
  }
  return buf;
}

describe("wire parser verification (v4)", () => {
  it("accepts a matching response and exposes id/question/truncated", () => {
    const ans = parseResponse(responsePacket({}), { id: 0, name: "example.com", qtype: QTYPE.A });
    expect(ans.ips).toEqual(["93.184.216.34"]);
    expect(ans.id).toBe(0);
    expect(ans.truncated).toBe(false);
    expect(ans.question).toEqual({ name: "example.com", qtype: 1, qclass: 1 });
    expect(classify(ans, true)).toBe("allowed");
  });

  it("rejects QR=0 packets (a query is not a response)", () => {
    expect(() => parseResponse(responsePacket({ qr: false }))).toThrow(/QR bit/);
    // An actual encoded query must not parse as a response either.
    expect(() => parseResponse(encodeQuery("example.com", QTYPE.A))).toThrow(/QR bit/);
  });

  it("rejects ID mismatch when expected, accepts custom IDs", () => {
    expect(() => parseResponse(responsePacket({ id: 7 }), { id: 0 })).toThrow(/ID mismatch/);
    expect(parseResponse(responsePacket({ id: 7 }), { id: 7 }).id).toBe(7);
    const q = encodeQuery("example.com", QTYPE.A, { id: 0x1234 });
    expect(new DataView(q.buffer).getUint16(0)).toBe(0x1234);
    expect(() => encodeQuery("example.com", QTYPE.A, { id: 70000 })).toThrow(/out of range/);
  });

  it("rejects question name/type mismatch and missing question", () => {
    expect(() =>
      parseResponse(responsePacket({ name: "other.com" }), { name: "example.com", qtype: QTYPE.A }),
    ).toThrow(/question mismatch/);
    expect(() =>
      parseResponse(responsePacket({ qtype: QTYPE.AAAA }), { name: "example.com", qtype: QTYPE.A }),
    ).toThrow(/qtype mismatch/);
    // Case/trailing-dot insensitive match passes.
    expect(parseResponse(responsePacket({}), { name: "EXAMPLE.com.", qtype: QTYPE.A }).ips.length).toBe(1);
  });

  it("flags TC and classify() maps truncated to error, never blocked", () => {
    const ans = parseResponse(responsePacket({ tc: true, answers: 0 }), { id: 0, name: "example.com", qtype: 1 });
    expect(ans.truncated).toBe(true);
    expect(ans.ips).toEqual([]);
    expect(classify(ans, true)).toBe("error"); // empty answers would otherwise read "blocked"
    // Packet ending mid-record is also truncated, not blocked.
    const full = responsePacket({});
    const cut = parseResponse(full.slice(0, full.length - 6), { id: 0, name: "example.com", qtype: 1 });
    expect(cut.truncated).toBe(true);
    expect(classify(cut, true)).toBe("error");
  });

  it("encodeQuery rejects empty labels and >255-byte names", () => {
    expect(() => encodeQuery("a..b.com", QTYPE.A)).toThrow(/empty label/);
    expect(() => encodeQuery(".example.com", QTYPE.A)).toThrow(/empty label/);
    expect(() => encodeQuery("", QTYPE.A)).toThrow(/empty label/);
    const long = Array.from({ length: 5 }, () => "a".repeat(60)).join(".") + ".com"; // 309 wire bytes
    expect(() => encodeQuery(long, QTYPE.A)).toThrow(/255 bytes/);
    const ok = Array.from({ length: 4 }, () => "a".repeat(60)).join("."); // 245 wire bytes
    expect(() => encodeQuery(ok, QTYPE.A)).not.toThrow();
  });
});
