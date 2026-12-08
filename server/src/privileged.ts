// Host-capable helpers for the DNS Testing Tool (audit fix #1).
//
// Action code runs in a sandbox without Node/Bun host modules, so DNS
// resolution (for the custom-endpoint SSRF guard) and IDN/punycode
// normalization live here, behind typed privileged contracts. Actions
// declare these contracts and call them via ctx.executePrivileged.

import { lookup } from "node:dns/promises";
import { domainToASCII } from "node:url";
import { definePrivilegedContracts, definePrivilegedHandlers, z } from "@hatch/space-sdk";

export const privileged = definePrivilegedContracts({
  resolveHost: {
    request: z.object({ host: z.string().min(1).max(253) }),
    response: z.object({ addresses: z.array(z.string()) }),
    capabilities: ["net.dns"],
    timeoutMs: 10000,
  },
  domainToAscii: {
    request: z.object({ domain: z.string().min(1).max(300) }),
    response: z.object({ ascii: z.string() }),
    capabilities: ["net.idn"],
    timeoutMs: 5000,
  },
});

export const privilegedHandlers = definePrivilegedHandlers(privileged, {
  async resolveHost(args) {
    const records = await lookup(args.host, { all: true });
    return { addresses: records.map((r) => r.address) };
  },
  domainToAscii(args) {
    return { ascii: domainToASCII(args.domain) };
  },
});
