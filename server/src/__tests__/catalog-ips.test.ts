import { describe, expect, it } from "bun:test";
import { CATALOG } from "../data/catalog";
import { providerIps } from "../../../shared/providerIps";

const IPV4 = /^(25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)(\.(25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)){3}$/;

const DOH_ONLY_KEYS = new Set(["rethinkdns"]);
const SINGLE_IP_KEYS = new Set(["ano-band", "libredns", "libredns-noads"]);

describe("catalog primary/secondary IPs", () => {
  it("every provider lists valid primary/secondary IPv4 (or explicit null for DoH/DoT-only and single-IP providers)", () => {
    expect(CATALOG.length).toBe(46);
    for (const p of CATALOG) {
      if (DOH_ONLY_KEYS.has(p.key)) {
        expect(p.primaryIp, p.key).toBeNull();
        expect(p.secondaryIp, p.key).toBeNull();
        continue;
      }
      expect(p.primaryIp, p.key).not.toBeNull();
      expect(p.primaryIp!, p.key).toMatch(IPV4);
      if (SINGLE_IP_KEYS.has(p.key)) {
        expect(p.secondaryIp, p.key).toBeNull();
      } else {
        expect(p.secondaryIp, p.key).not.toBeNull();
        expect(p.secondaryIp!, p.key).toMatch(IPV4);
        expect(p.secondaryIp, p.key).not.toBe(p.primaryIp);
      }
    }
  });

  it("Control D pairs follow the published 76.76.2.x / 76.76.10.x pattern", () => {
    for (const p of CATALOG.filter((x) => x.hostGroup === "controld")) {
      expect(p.primaryIp, p.key).not.toBeNull();
      expect(p.primaryIp!.startsWith("76.76.2."), p.key).toBe(true);
      expect(p.secondaryIp).toBe(p.primaryIp!.replace("76.76.2.", "76.76.10."));
    }
  });

  it("every provider lists valid primary/secondary IPv6 (or explicit null for DoH/DoT-only and single-IP providers)", () => {
    for (const p of CATALOG) {
      if (DOH_ONLY_KEYS.has(p.key)) {
        expect(p.primaryIpv6, p.key).toBeNull();
        expect(p.secondaryIpv6, p.key).toBeNull();
        continue;
      }
      expect(p.primaryIpv6, p.key).toContain(":");
      if (SINGLE_IP_KEYS.has(p.key)) {
        expect(p.secondaryIpv6, p.key).toBeNull();
      } else {
        expect(p.secondaryIpv6, p.key).not.toBeNull();
        expect(p.secondaryIpv6, p.key).toContain(":");
        expect(p.secondaryIpv6, p.key).not.toBe(p.primaryIpv6);
      }
    }
  });

  it("Control D IPv6 follows docs.controld.com 2606:1a40::N / 2606:1a40:1::N", () => {
    for (const p of CATALOG.filter((x) => x.hostGroup === "controld")) {
      const n = p.primaryIp!.split(".")[3];
      expect(p.primaryIpv6, p.key).toBe(`2606:1a40::${n}`);
      expect(p.secondaryIpv6, p.key).toBe(`2606:1a40:1::${n}`);
    }
  });

  it("providerIps prefers structured fields and parses legacy snapshots", () => {
    expect(providerIps({ ips: "1.1.1.1 · 1.0.0.1", primaryIp: "9.9.9.9", secondaryIp: "149.112.112.112", primaryIpv6: "2620:fe::fe", secondaryIpv6: "2620:fe::9" }))
      .toEqual({ primary: "9.9.9.9", secondary: "149.112.112.112", primaryIpv6: "2620:fe::fe", secondaryIpv6: "2620:fe::9" });
    // Old data.json: no structured fields.
    expect(providerIps({ ips: "76.76.2.41" })).toEqual({ primary: "76.76.2.41", secondary: null, primaryIpv6: null, secondaryIpv6: null });
    expect(providerIps({ ips: "1.1.1.1 · 1.0.0.1" })).toEqual({ primary: "1.1.1.1", secondary: "1.0.0.1", primaryIpv6: null, secondaryIpv6: null });
    expect(providerIps({ ips: "—" })).toEqual({ primary: null, secondary: null, primaryIpv6: null, secondaryIpv6: null });
    expect(providerIps(undefined)).toEqual({ primary: null, secondary: null, primaryIpv6: null, secondaryIpv6: null });
  });
});
