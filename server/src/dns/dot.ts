import * as net from "node:net";
import * as tls from "node:tls";
import type { ProtocolProbeResult } from "../../../shared/types";
import type { ProviderDef } from "../data/catalog";
import { dohQuery, MAX_DOH_RESPONSE_BYTES } from "./doh";
import { encodeQuery, parseResponse, QTYPE, type DnsAnswer } from "./wire";

/**
 * Sends a length-prefixed RFC 1035 DNS query over a TCP or TLS (DoT) socket.
 */
export async function framedDnsQuery(
  mode: "tls" | "tcp",
  host: string,
  port: number,
  servername: string | undefined,
  domain: string,
  qtype = QTYPE.A,
  timeoutMs = 4500,
): Promise<{ ans: DnsAnswer; latencyMs: number }> {
  const payload = encodeQuery(domain, qtype);
  const frame = Buffer.allocUnsafe(2 + payload.byteLength);
  frame.writeUInt16BE(payload.byteLength, 0);
  frame.set(payload, 2);

  const t0 = performance.now();

  const responseBytes = await new Promise<Uint8Array>((resolve, reject) => {
    let settled = false;
    const socket =
      mode === "tls"
        ? tls.connect({ host, port, servername: servername ?? host, minVersion: "TLSv1.2" })
        : net.connect({ host, port });

    const finish = (err?: Error, data?: Uint8Array) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      socket.destroy();
      if (err) reject(err);
      else resolve(data!);
    };

    const timer = setTimeout(() => {
      finish(new Error(`${mode.toUpperCase()} query timed out after ${timeoutMs}ms`));
    }, timeoutMs);

    let buf = Buffer.alloc(0);
    let expectedLen = -1;

    const onConnect = () => {
      socket.write(frame);
    };

    socket.on(mode === "tls" ? "secureConnect" : "connect", onConnect);

    socket.on("data", (chunk: Buffer) => {
      buf = Buffer.concat([buf, chunk]);
      if (buf.byteLength > MAX_DOH_RESPONSE_BYTES + 2) {
        finish(new Error("DNS response exceeded 64KB cap"));
        return;
      }
      if (expectedLen < 0 && buf.byteLength >= 2) {
        expectedLen = buf.readUInt16BE(0);
        if (expectedLen > MAX_DOH_RESPONSE_BYTES) {
          finish(new Error("DNS frame length exceeded 64KB cap"));
          return;
        }
      }
      if (expectedLen >= 0 && buf.byteLength >= 2 + expectedLen) {
        finish(undefined, new Uint8Array(buf.subarray(2, 2 + expectedLen)));
      }
    });

    socket.on("error", (err) => finish(err));
    socket.on("end", () => {
      if (!settled) finish(new Error("Connection closed before complete DNS response"));
    });
  });

  const latencyMs = Math.round((performance.now() - t0) * 10) / 10;
  return { ans: parseResponse(responseBytes, { id: 0, name: domain, qtype }), latencyMs };
}

/**
 * Probes DoH (443), DoT (853), and Plain TCP DNS (53) for a catalog provider
 * so users can compare protocol availability and latency side by side.
 */
export async function probeProviderProtocols(
  provider: ProviderDef,
  domain = "example.com",
): Promise<ProtocolProbeResult[]> {
  const firstIp = provider.ips
    .split(/[·,\s]+/)
    .map((s) => s.trim())
    .find((s) => /^\d+\.\d+\.\d+\.\d+$/.test(s));

  const probes: Array<Promise<ProtocolProbeResult>> = [];

  // 1. DoH
  probes.push(
    (async (): Promise<ProtocolProbeResult> => {
      const t0 = performance.now();
      try {
        const ans = await dohQuery(provider.dohUrl, domain, "A", 4500);
        return {
          protocol: "doh",
          target: provider.dohUrl,
          ok: true,
          latency_ms: Math.round((performance.now() - t0) * 10) / 10,
          rcode: ans.rcode,
          ips: ans.ips,
          error: null,
        };
      } catch (e) {
        return {
          protocol: "doh",
          target: provider.dohUrl,
          ok: false,
          latency_ms: null,
          rcode: null,
          ips: [],
          error: e instanceof Error ? e.message : String(e),
        };
      }
    })(),
  );

  // 2. DoT (port 853)
  if (provider.dot && provider.dot !== "—") {
    probes.push(
      (async (): Promise<ProtocolProbeResult> => {
        const host = firstIp ?? provider.dot;
        try {
          const { ans, latencyMs } = await framedDnsQuery("tls", host, 853, provider.dot, domain);
          return {
            protocol: "dot",
            target: `${provider.dot}:853`,
            ok: true,
            latency_ms: latencyMs,
            rcode: ans.rcode,
            ips: ans.ips,
            error: null,
          };
        } catch (e) {
          return {
            protocol: "dot",
            target: `${provider.dot}:853`,
            ok: false,
            latency_ms: null,
            rcode: null,
            ips: [],
            error: e instanceof Error ? e.message : String(e),
          };
        }
      })(),
    );
  }

  // 3. Plain TCP DNS (port 53)
  if (firstIp) {
    probes.push(
      (async (): Promise<ProtocolProbeResult> => {
        try {
          const { ans, latencyMs } = await framedDnsQuery("tcp", firstIp, 53, undefined, domain);
          return {
            protocol: "tcp53",
            target: `${firstIp}:53`,
            ok: true,
            latency_ms: latencyMs,
            rcode: ans.rcode,
            ips: ans.ips,
            error: null,
          };
        } catch (e) {
          return {
            protocol: "tcp53",
            target: `${firstIp}:53`,
            ok: false,
            latency_ms: null,
            rcode: null,
            ips: [],
            error: e instanceof Error ? e.message : String(e),
          };
        }
      })(),
    );
  }

  return Promise.all(probes);
}
