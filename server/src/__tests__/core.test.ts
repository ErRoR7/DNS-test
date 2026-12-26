import { describe, expect, it } from "bun:test";
import { Database } from "bun:sqlite";
import { drizzle } from "drizzle-orm/bun-sqlite";
import { migrate } from "drizzle-orm/bun-sqlite/migrator";
import { resolve } from "node:path";
import * as schema from "../schema";
import { Actions } from "../actions";
import { encodeQuery, parseResponse, QTYPE } from "../dns/wire";
import { isSinkhole } from "../dns/doh";
import { classify, computeScore } from "../scoring/score";
import { assertSafeDohUrl, csvCell, ipBlocked, normalizeDomain } from "../security/ssrf";
import { latencyStats } from "../runner/suites";
import { parseCustomDnsAddress } from "../runner/customDns";

describe("SSRF guard", () => {
  it("blocks private, loopback, link-local, metadata, and TEST-NET IPs", () => {
    expect(ipBlocked("127.0.0.1", true)).toBe(true);
    expect(ipBlocked("169.254.169.254", true)).toBe(true);
    expect(ipBlocked("192.0.2.1", false)).toBe(true);
    expect(ipBlocked("203.0.113.5", false)).toBe(true);
    expect(ipBlocked("192.0.78.1", false)).toBe(false); // public 192.0.x outside /24s
    expect(ipBlocked("1.1.1.1", true)).toBe(false);
  });

  it("blocks hex IPv4-mapped IPv6, NAT64, 6to4, and uncompressed loopback", () => {
    expect(ipBlocked("::ffff:127.0.0.1", true)).toBe(true);
    expect(ipBlocked("::ffff:7f00:1", true)).toBe(true);
    expect(ipBlocked("::ffff:a9fe:a9fe", false)).toBe(true);
    expect(ipBlocked("0:0:0:0:0:0:0:1", true)).toBe(true);
    expect(ipBlocked("64:ff9b::7f00:1", false)).toBe(true);
    expect(ipBlocked("2002:7f00:0001::1", false)).toBe(true);
    expect(ipBlocked("2606:4700:4700::1111", true)).toBe(false);
  });

  it("rejects mixed public + private DNS resolution (.some, not .every)", async () => {
    await expect(
      assertSafeDohUrl("https://dual.example.com/dns-query", async () => ["1.1.1.1", "127.0.0.1"]),
    ).rejects.toThrow(/private, loopback/i);
  });

  it("rejects non-443 ports and non-https schemes", async () => {
    await expect(assertSafeDohUrl("http://1.1.1.1/dns-query")).rejects.toThrow(/https/i);
    await expect(assertSafeDohUrl("https://1.1.1.1:8443/dns-query")).rejects.toThrow(/443/i);
    await expect(
      assertSafeDohUrl("https://dns.example.com/dns-query", async () => ["93.184.216.34"]),
    ).resolves.toBeUndefined();
  });

  it("normalizes domains and sanitizes CSV formulas", () => {
    expect(normalizeDomain("  Example.COM. ")).toBe("example.com");
    expect(normalizeDomain("not a domain")).toBeNull();
    expect(csvCell("=CMD|' /C calc'!A0")).toBe("'=CMD|' /C calc'!A0");
    expect(csvCell("hello,world")).toBe('"hello,world"');
  });
});

describe("DNS wire codec", () => {
  it("encodes RFC 8484 query with ID=0, RD=1/AD=1, EDNS DO=1, and optional NSID", () => {
    const pkt = encodeQuery("example.com", QTYPE.A, { nsid: true });
    const dv = new DataView(pkt.buffer);
    expect(dv.getUint16(0)).toBe(0);
    expect(dv.getUint16(2)).toBe(0x0120);
    expect(dv.getUint16(4)).toBe(1);
    expect(dv.getUint16(10)).toBe(1);
    expect(() => encodeQuery(`${"a".repeat(64)}.com`, QTYPE.A)).toThrow(/63 bytes/);
  });

  it("parses TXT records and DNSSEC AD flag", () => {
    const txtBytes = Buffer.from("HOORAY - QNAME minimisation is enabled");
    const rdata = new Uint8Array(1 + txtBytes.length);
    rdata[0] = txtBytes.length;
    rdata.set(txtBytes, 1);
    const header = new Uint8Array([
      0x00, 0x00, 0x81, 0xa0, // QR|RD|RA|AD (0x81a0 -> AD bit 0x20 set)
      0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00,
      0x00, // root name
      0x00, 0x10, // TYPE=16 (TXT)
      0x00, 0x01, // CLASS=IN
      0x00, 0x00, 0x00, 0x3c, // TTL
      0x00, rdata.length,
    ]);
    const pkt = new Uint8Array(header.length + rdata.length);
    pkt.set(header, 0);
    pkt.set(rdata, header.length);
    const ans = parseResponse(pkt);
    expect(ans.ad).toBe(true);
    expect(ans.txts?.[0]).toBe("HOORAY - QNAME minimisation is enabled");
  });

  it("decodes extended OPT RCODE (BADVERS = 16) instead of treating as NOERROR", () => {
    // Minimal 12-byte header (ARCOUNT=1, header rcode=0) + OPT RR with extRcode=1 in TTL high byte
    const buf = new Uint8Array([
      0x00, 0x00, 0x81, 0x80, // ID=0, flags=QR|RD|RA, rcode=0
      0x00, 0x00, // QD=0
      0x00, 0x00, // AN=0
      0x00, 0x00, // NS=0
      0x00, 0x01, // AR=1
      0x00, // root name
      0x00, 0x29, // TYPE=41 (OPT)
      0x04, 0xd0, // UDP payload size 1232
      0x01, 0x00, 0x80, 0x00, // extRcode=1 (1<<4 | 0 = 16 BADVERS), DO=1
      0x00, 0x00, // RDLEN=0
    ]);
    const ans = parseResponse(buf);
    expect(ans.rcode).toBe(16);
    expect(classify(ans, true)).toBe("error");
  });

  it("rejects cyclic compression pointers safely", () => {
    const buf = new Uint8Array([
      0x00, 0x00, 0x81, 0x80,
      0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00,
      0x00, // name
      0x00, 0x05, // TYPE=CNAME
      0x00, 0x01, // CLASS=IN
      0x00, 0x00, 0x00, 0x3c, // TTL
      0x00, 0x02, // RDLEN=2
      0xc0, 0x17, // pointer to itself (offset 23)
    ]);
    expect(() => parseResponse(buf)).toThrow(/cyclic|invalid/i);
  });
});

describe("Scoring, classification, and latency stats", () => {
  it("classifies EDE, sinkholes, and REFUSED canary correctly", () => {
    expect(classify({ rcode: 0, ips: ["1.2.3.4"], cnames: [], ede: [18, 15], nsid: null }, true)).toBe("error");
    expect(classify({ rcode: 0, ips: ["1.2.3.4"], cnames: [], ede: [15], nsid: null }, true)).toBe("blocked");
    expect(classify({ rcode: 5, ips: [], cnames: [], ede: [], nsid: null }, true)).toBe("blocked");
    expect(classify({ rcode: 5, ips: [], cnames: [], ede: [], nsid: null }, false)).toBe("error");
    expect(isSinkhole("::ffff:0.0.0.0")).toBe(true);
    expect(isSinkhole("0:0:0:0:0:0:0:0")).toBe(true);
    expect(isSinkhole("146.112.61.106")).toBe(true);
  });

  it("computes Privacy and Threats tracks and handles partial DNSSEC / high overblock", () => {
    const privacy = computeScore({
      isControl: false,
      track: "privacy",
      malwareBlocked: 150,
      malwareTested: 150,
      adsBlocked: 80,
      adsTested: 80,
      trackersBlocked: 80,
      trackersTested: 80,
      nrdBlocked: 50,
      nrdTested: 50,
      tier1Blocked: 0,
      tier2Blocked: 0,
      overblockTested: 40,
      dnssecPoints: 10,
      errorRate: 0,
    });
    expect(privacy.score).toBe(100);
    expect(privacy.band).toBe("Excellent");
    expect(privacy.status).toBe("complete");

    const partialDnssec = computeScore({
      isControl: false,
      track: "threats",
      malwareBlocked: 100,
      malwareTested: 100,
      adsBlocked: 0,
      adsTested: 80,
      trackersBlocked: 0,
      trackersTested: 80,
      nrdBlocked: 40,
      nrdTested: 40,
      tier1Blocked: 0,
      tier2Blocked: 0,
      overblockTested: 40,
      dnssecPoints: null,
      errorRate: 0,
    });
    expect(partialDnssec.status).toBe("partial");
    expect(partialDnssec.privacy).toBeNull();
    // No renormalization: unmeasured DNSSEC earns 0 of 10 (85+5+0), so a
    // partial run cannot inflate to a renormalized 100.
    expect(partialDnssec.score).toBe(90);

    const highOverblock = computeScore({
      isControl: false,
      track: "privacy",
      malwareBlocked: 100,
      malwareTested: 100,
      adsBlocked: 80,
      adsTested: 80,
      trackersBlocked: 80,
      trackersTested: 80,
      nrdBlocked: 40,
      nrdTested: 40,
      tier1Blocked: 4,
      tier2Blocked: 0,
      overblockTested: 40,
      dnssecPoints: 10,
      errorRate: 0,
    });
    expect(highOverblock.score).toBeNull();
    expect(highOverblock.status).toBe("high-overblock");
  });

  it("interpolates even-length medians and percentiles cleanly", () => {
    const stats = latencyStats([10, 20, 30, 40, 50, 60, 70, 80]);
    expect(stats.median).toBe(45);
    expect(stats.min).toBe(10);
    expect(stats.p90).toBeLessThan(stats.p95!);
  });
});

describe("Database migrations and Actions integration", () => {
  it("runs all Drizzle migrations cleanly and executes actions", async () => {
    const sqlite = new Database(":memory:");
    const db = drizzle(sqlite, { schema });
    migrate(db, { migrationsFolder: resolve(process.cwd(), "drizzle") });

    const catalog = await Actions.getCatalog.handler(db, {});
    expect(catalog.providers.length).toBe(30);

    const imported = await Actions.importBaseline.handler(db, {});
    expect(imported.imported).toBe(12);
    // Idempotent second call
    const second = await Actions.importBaseline.handler(db, {});
    expect(second.imported).toBe(0);

    const runs = await Actions.listRuns.handler(db, { limit: 50 });
    expect(runs.runs.length).toBe(12);

    // SSRF guard on custom provider
    await expect(
      Actions.saveCustomProvider.handler(db, { label: "Local", dohUrl: "https://127.0.0.1/dns-query" }),
    ).rejects.toThrow();

    sqlite.close();
  });
});

describe("Custom DNS address parser", () => {
  it("parses DoH URLs, DoT hostnames, and IPv4/IPv6 plain DNS addresses", () => {
    expect(parseCustomDnsAddress("https://dns.nextdns.io/abc123").protocol).toBe("doh");
    expect(parseCustomDnsAddress("tls://dns.quad9.net").protocol).toBe("dot");
    expect(parseCustomDnsAddress("dns.adguard-dns.com:853").protocol).toBe("dot");
    expect(parseCustomDnsAddress("dns.adguard-dns.com").protocol).toBe("dot");
    expect(parseCustomDnsAddress("1.1.1.1").protocol).toBe("tcp53");
    expect(parseCustomDnsAddress("9.9.9.9:53").protocol).toBe("tcp53");
    expect(parseCustomDnsAddress("2606:4700:4700::1111").protocol).toBe("tcp53");
    expect(() => parseCustomDnsAddress("1.1.1.1:8080")).toThrow(/53|853/);
  });
});
