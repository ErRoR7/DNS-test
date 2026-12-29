import * as net from "node:net";
import * as tls from "node:tls";
import type { ProtocolProbeResult } from "../../../shared/types";
import type { ProviderDef } from "../data/catalog";
import { DohError, dohQuery, MAX_DOH_RESPONSE_BYTES } from "./doh";
import { ClientError } from "../security/ssrf";
import { encodeQuery, hasRealA, parseResponse, PROBE_DOMAIN, QTYPE, type DnsAnswer } from "./wire";

/**
 * Maps an internal error to a client-safe result-payload message: a useful
 * category (timeout / refused / TLS / HTTP status / …) with NO raw
 * e.message, so internal hostnames, resolved IPs, socket addresses, and
 * library internals never leak into lookup/probe/custom result rows.
 * ClientError messages are designed to be shown, except the resolve-failure
 * form which embeds the endpoint host — that one is genericized.
 */
export function sanitizeDnsError(e: unknown): string {
  if (e instanceof ClientError) {
    if (/^Could not resolve the endpoint host/i.test(e.message)) {
      return "Could not resolve the endpoint host.";
    }
    return e.message;
  }
  if (e instanceof DohError) {
    switch (e.kind) {
      case "http":
        return e.status !== undefined ? `Endpoint returned HTTP ${e.status}.` : "Endpoint returned an HTTP error.";
      case "timeout":
        return "Request timed out.";
      case "redirect":
        return "Endpoint redirected (redirects are not followed).";
      case "oversize":
        return "Endpoint response exceeded the size cap.";
      case "parse":
        return "Endpoint returned an invalid DNS response.";
      case "network":
        return classifyNetworkError(e);
    }
  }
  return classifyNetworkError(e);
}

function classifyNetworkError(e: unknown): string {
  const code =
    e && typeof e === "object" && "code" in e && typeof (e as { code?: unknown }).code === "string"
      ? ((e as { code: string }).code as string)
      : "";
  const message = e instanceof Error ? e.message : "";
  const haystack = `${code} ${message}`;
  if (/ETIMEDOUT|ESOCKETTIMEDOUT|timed? ?out|timeout/i.test(haystack)) return "Request timed out.";
  if (/CERT|UNABLE_TO_VERIFY|SELF_SIGNED|certificate/i.test(haystack)) {
    return "TLS certificate validation failed.";
  }
  if (/ERR_TLS|EPROTO|handshake|\btls\b|\bssl\b/i.test(haystack)) return "TLS handshake failed.";
  if (/ECONNREFUSED|connection refused/i.test(haystack)) return "Connection refused by the endpoint.";
  if (/ENOTFOUND|EAI_AGAIN|getaddrinfo|name or service not known|no such host/i.test(haystack)) {
    return "Could not resolve the endpoint host.";
  }
  if (/EHOSTUNREACH|ENETUNREACH|host is unreachable|network is unreachable/i.test(haystack)) {
    return "Endpoint is unreachable.";
  }
  if (/ECONNRESET|EPIPE|connection (was )?reset/i.test(haystack)) return "Connection was reset by the endpoint.";
  if (/exceeded .*cap/i.test(haystack)) return "Endpoint response exceeded the size cap.";
  if (/connection closed/i.test(haystack)) return "Connection closed before a complete DNS response.";
  if (/invalid DNS|parse/i.test(haystack)) return "Endpoint returned an invalid DNS response.";
  return "Endpoint query failed (network error).";
}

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
    socket.on("close", () => {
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
  domain = PROBE_DOMAIN,
  opts?: { protocols?: Array<"doh" | "dot" | "tcp53"> },
): Promise<ProtocolProbeResult[]> {
  const firstIp = provider.primaryIp;
  const want = (p: "doh" | "dot" | "tcp53") => !opts?.protocols || opts.protocols.includes(p);

  const probes: Array<Promise<ProtocolProbeResult>> = [];

  // 1. DoH
  if (want("doh")) {
    probes.push(
      (async (): Promise<ProtocolProbeResult> => {
        const t0 = performance.now();
        try {
          const ans = await dohQuery(provider.dohUrl, domain, "A", 4500);
          const ok = hasRealA(ans);
          return {
            protocol: "doh",
            target: provider.dohUrl,
            ok,
            latency_ms: Math.round((performance.now() - t0) * 10) / 10,
            rcode: ans.rcode,
            ips: ans.ips,
            error: ok ? null : `Unexpected DNS answer (rcode ${ans.rcode})`,
          };
        } catch (e) {
          return {
            protocol: "doh",
            target: provider.dohUrl,
            ok: false,
            latency_ms: null,
            rcode: null,
            ips: [],
            error: sanitizeDnsError(e),
          };
        }
      })(),
    );
  }

  // 2. DoT (port 853) — try the DoT hostname first because some operators
  //    (e.g. Control D) serve port 853 on TLS edge IPs rather than their
  //    legacy port-53 anycast addresses; fall back to primary/secondary IP.
  if (want("dot") && provider.dot && provider.dot !== "—") {
    probes.push(
      (async (): Promise<ProtocolProbeResult> => {
        const candidates = [provider.dot, firstIp, provider.secondaryIp].filter(
          (h): h is string => Boolean(h && h.trim().length > 0),
        );
        let lastErr: unknown = null;
        for (const host of [...new Set(candidates)]) {
          try {
            const { ans, latencyMs } = await framedDnsQuery("tls", host, 853, provider.dot, domain);
            const ok = hasRealA(ans);
            if (!ok) {
              lastErr = new Error(`Unexpected DNS answer (rcode ${ans.rcode})`);
              continue;
            }
            return {
              protocol: "dot",
              target: `${host}:853`,
              ok: true,
              latency_ms: latencyMs,
              rcode: ans.rcode,
              ips: ans.ips,
              error: null,
            };
          } catch (e) {
            lastErr = e;
          }
        }
        return {
          protocol: "dot",
          target: `${provider.dot}:853`,
          ok: false,
          latency_ms: null,
          rcode: null,
          ips: [],
          error: sanitizeDnsError(lastErr),
        };
      })(),
    );
  }

  // 3. Plain TCP DNS (port 53) — skip when the provider is explicitly encrypted-only.
  if (want("tcp53") && firstIp && provider.supportsPlainDns !== false) {
    probes.push(
      (async (): Promise<ProtocolProbeResult> => {
        try {
          const { ans, latencyMs } = await framedDnsQuery("tcp", firstIp, 53, undefined, domain);
          const ok = hasRealA(ans);
          return {
            protocol: "tcp53",
            target: `${firstIp}:53`,
            ok,
            latency_ms: latencyMs,
            rcode: ans.rcode,
            ips: ans.ips,
            error: ok ? null : `Unexpected DNS answer (rcode ${ans.rcode})`,
          };
        } catch (e) {
          return {
            protocol: "tcp53",
            target: `${firstIp}:53`,
            ok: false,
            latency_ms: null,
            rcode: null,
            ips: [],
            error: sanitizeDnsError(e),
          };
        }
      })(),
    );
  }

  return Promise.all(probes);
}
