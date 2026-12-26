import { useState } from "react";
import { useMutation } from "@tanstack/react-query";
import type { DomainLookupResult, PrivacyCheckResult, ProtocolProbeResult, Provider } from "../../../shared/types";
import { api } from "../api";
import { getCorsProxyUrl, setCorsProxyUrl } from "../browserRunner";
import { groupHeader, rcodeName } from "../format";

interface LookupViewProps {
  providers: Provider[];
  staticMode: boolean;
}

export function LookupView({ providers, staticMode }: LookupViewProps) {
  const [domain, setDomain] = useState("ad.doubleclick.net");
  const [qtype, setQtype] = useState<"A" | "AAAA" | "CNAME">("A");
  const [statusFilter, setStatusFilter] = useState<"all" | "blocked" | "allowed" | "error">("all");
  const [selectedProvider, setSelectedProvider] = useState<string>("cloudflare");
  const [proxyUrl, setProxyUrl] = useState(() => getCorsProxyUrl());
  const [proxySaved, setProxySaved] = useState(false);

  const lookupMut = useMutation({
    mutationFn: () => api.lookupDomain({ domain: domain.trim(), qtype }),
  });

  const protoMut = useMutation({
    mutationFn: () => api.probeProtocols({ providerKey: selectedProvider, domain: domain.trim() || "example.com" }),
  });

  const privacyMut = useMutation({
    mutationFn: () => api.checkPrivacyProtocols({ providerKey: selectedProvider }),
  });

  const results: DomainLookupResult[] = lookupMut.data?.results ?? [];
  const filteredResults = statusFilter === "all" ? results : results.filter((r) => r.status === statusFilter);
  const blockedCount = results.filter((r) => r.status === "blocked").length;
  const allowedCount = results.filter((r) => r.status === "allowed").length;
  const errorCount = results.filter((r) => r.status === "error").length;

  const probes: ProtocolProbeResult[] = protoMut.data?.probes ?? [];
  const privacy: PrivacyCheckResult | undefined = privacyMut.data;

  return (
    <div className="stack-lg">
      {/* Single-domain quick lookup */}
      <section aria-label="Single domain lookup" className="panel">
        <div className="panel-header">
          <h2>
            Quick domain lookup
            <span className="section-sub">test 1 domain across all {providers.length} resolvers</span>
          </h2>
        </div>

        <form
          onSubmit={(e) => {
            e.preventDefault();
            if (domain.trim()) lookupMut.mutate();
          }}
          className="filter-bar"
          style={{ marginBottom: 12 }}
        >
          <input
            type="text"
            className="input input-search mono"
            value={domain}
            onChange={(e) => setDomain(e.target.value)}
            placeholder="ad.doubleclick.net"
            aria-label="Domain to test"
          />
          <select
            className="input mono"
            aria-label="DNS record type"
            value={qtype}
            onChange={(e) => setQtype(e.target.value as "A" | "AAAA" | "CNAME")}
          >
            <option value="A">A (IPv4)</option>
            <option value="AAAA">AAAA (IPv6)</option>
            <option value="CNAME">CNAME</option>
          </select>
          <button type="submit" className="btn btn-primary" disabled={!domain.trim() || lookupMut.isPending}>
            {lookupMut.isPending ? "Querying resolvers…" : "Lookup across all"}
          </button>
        </form>

        {lookupMut.isError && (
          <div className="banner banner-red" role="alert">
            {lookupMut.error instanceof Error ? lookupMut.error.message : String(lookupMut.error)}
          </div>
        )}

        {results.length > 0 && (
          <>
            <div className="filter-bar" style={{ marginBottom: 10 }}>
              <div className="pill-group">
                {(
                  [
                    { key: "all", label: `All (${results.length})` },
                    { key: "blocked", label: `Blocked (${blockedCount})` },
                    { key: "allowed", label: `Allowed (${allowedCount})` },
                    { key: "error", label: `Error (${errorCount})` },
                  ] as const
                ).map((p) => (
                  <button
                    key={p.key}
                    type="button"
                    className={`pill-btn${statusFilter === p.key ? " active" : ""}`}
                    onClick={() => setStatusFilter(p.key)}
                  >
                    {p.label}
                  </button>
                ))}
              </div>
            </div>

            <div className="table-wrap">
              <table className="data-table" style={{ minWidth: 640 }}>
                <thead>
                  <tr>
                    <th>Provider</th>
                    <th>Group</th>
                    <th>Result</th>
                    <th>RCODE / EDE</th>
                    <th>Answers</th>
                    <th>Latency</th>
                  </tr>
                </thead>
                <tbody className="mono" style={{ fontSize: 12 }}>
                  {filteredResults.map((r) => (
                    <tr key={r.provider_key}>
                      <td style={{ fontFamily: "var(--font-sans)", fontWeight: 500 }}>{r.label}</td>
                      <td className="dim">{groupHeader(r.group)}</td>
                      <td>
                        <span
                          className={`chip ${
                            r.status === "blocked" ? "chip-accent" : r.status === "error" ? "chip-red" : ""
                          }`}
                        >
                          {r.status.toUpperCase()}
                        </span>
                      </td>
                      <td className="dim">
                        {rcodeName(r.rcode)}
                        {r.ede.length > 0 ? ` · EDE ${r.ede.join(",")}` : ""}
                      </td>
                      <td style={{ wordBreak: "break-all" }}>
                        {r.error ? (
                          <span style={{ color: "var(--red)" }}>{r.error}</span>
                        ) : r.ips.length > 0 ? (
                          r.ips.slice(0, 3).join(", ")
                        ) : r.cnames.length > 0 ? (
                          r.cnames.slice(0, 2).join(" → ")
                        ) : r.status === "allowed" && (lookupMut.data?.qtype === "AAAA" || lookupMut.data?.qtype === "CNAME") ? (
                          <span className="dim">no {lookupMut.data.qtype} record</span>
                        ) : (
                          "—"
                        )}
                      </td>
                      <td>{r.latency_ms !== null ? `${r.latency_ms} ms` : "—"}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </>
        )}
      </section>

      {/* Protocol & Privacy Inspector */}
      <section aria-label="Protocol and privacy inspector" className="panel">
        <div className="panel-header">
          <h2>
            Protocol &amp; privacy inspector
            <span className="section-sub">DoH vs DoT (853) vs TCP (53) · QNAME minimization · ECS · DNSSEC AD</span>
          </h2>
        </div>

        <div className="filter-bar" style={{ marginBottom: 12 }}>
          <select
            className="input"
            aria-label="Select resolver to probe"
            value={selectedProvider}
            onChange={(e) => setSelectedProvider(e.target.value)}
          >
            {providers.map((p) => (
              <option key={p.key} value={p.key}>
                {p.label}
              </option>
            ))}
          </select>
          <button
            type="button"
            className="btn btn-sm"
            disabled={protoMut.isPending || providers.length === 0 || !selectedProvider}
            onClick={() => protoMut.mutate()}
          >
            {protoMut.isPending ? "Probing…" : "Probe DoH / DoT / TCP-53"}
          </button>
          <button
            type="button"
            className="btn btn-sm"
            disabled={privacyMut.isPending || providers.length === 0 || !selectedProvider}
            onClick={() => privacyMut.mutate()}
          >
            {privacyMut.isPending ? "Checking…" : "Check QNAME / ECS / AD"}
          </button>
        </div>

        {protoMut.isError && (
          <div className="banner banner-amber" role="alert">
            {protoMut.error instanceof Error ? protoMut.error.message : String(protoMut.error)}
          </div>
        )}

        {probes.length > 0 && (
          <div className="table-wrap" style={{ marginBottom: 14 }}>
            <table className="data-table" style={{ minWidth: 520 }}>
              <thead>
                <tr>
                  <th>Protocol</th>
                  <th>Target</th>
                  <th>Status</th>
                  <th>Latency</th>
                  <th>Answer / Error</th>
                </tr>
              </thead>
              <tbody className="mono" style={{ fontSize: 12 }}>
                {probes.map((p) => (
                  <tr key={p.protocol}>
                    <td style={{ fontWeight: 600 }}>{p.protocol.toUpperCase()}</td>
                    <td className="dim">{p.target}</td>
                    <td>
                      <span className={`chip ${p.ok ? "chip-accent" : "chip-red"}`}>
                        {p.ok ? "OK" : "FAIL"}
                      </span>
                    </td>
                    <td>{p.latency_ms !== null ? `${p.latency_ms} ms` : "—"}</td>
                    <td>{p.error ? <span style={{ color: "var(--red)" }}>{p.error}</span> : p.ips.join(", ") || rcodeName(p.rcode)}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}

        {privacyMut.isError && (
          <div className="banner banner-red" role="alert">
            {privacyMut.error instanceof Error ? privacyMut.error.message : String(privacyMut.error)}
          </div>
        )}

        {privacy && (
          <div className="kpi-grid" style={{ marginBottom: 0 }}>
            <div className="kpi-card" style={{ background: "var(--bg-elevated)" }}>
              <div className="kpi-label">QNAME Minimization</div>
              <div
                className="kpi-value"
                style={{
                  color:
                    privacy.qname_minimization === "pass"
                      ? "var(--accent)"
                      : privacy.qname_minimization === "fail"
                        ? "var(--red)"
                        : "var(--dim)",
                }}
              >
                {privacy.qname_minimization.toUpperCase()}
              </div>
              <div className="kpi-sub" title={privacy.qname_detail}>
                {privacy.qname_detail}
              </div>
            </div>
            <div className="kpi-card" style={{ background: "var(--bg-elevated)" }}>
              <div className="kpi-label">EDNS Client Subnet (ECS)</div>
              <div
                className="kpi-value"
                style={{
                  color:
                    privacy.ecs_privacy === "no_ecs"
                      ? "var(--accent)"
                      : privacy.ecs_privacy === "ecs_sent"
                        ? "var(--amber)"
                        : "var(--dim)",
                }}
              >
                {privacy.ecs_privacy === "no_ecs"
                  ? "NO ECS"
                  : privacy.ecs_privacy === "ecs_sent"
                    ? "ECS SENT"
                    : "UNKNOWN"}
              </div>
              <div className="kpi-sub" title={privacy.ecs_detail}>
                {privacy.ecs_detail}
              </div>
            </div>
            <div className="kpi-card" style={{ background: "var(--bg-elevated)" }}>
              <div className="kpi-label">DNSSEC AD Flag</div>
              <div
                className="kpi-value"
                style={{
                  color:
                    privacy.dnssec_ad_flag === "pass"
                      ? "var(--accent)"
                      : privacy.dnssec_ad_flag === "fail"
                        ? "var(--red)"
                        : "var(--dim)",
                }}
              >
                {privacy.dnssec_ad_flag.toUpperCase()}
              </div>
              <div className="kpi-sub" title={privacy.dnssec_ad_detail}>
                {privacy.dnssec_ad_detail}
              </div>
            </div>
          </div>
        )}
      </section>

      {/* Optional CORS Proxy URL for GitHub Pages / static users */}
      {staticMode && (
        <section aria-label="Optional CORS proxy" className="panel">
          <div className="panel-header">
            <h2>
              Optional DoH CORS proxy (for static mode)
              <span className="section-sub">unlocks OpenDNS (and any CORS-blocked custom DoH) in-browser</span>
            </h2>
          </div>
          <p className="dim" style={{ margin: "0 0 10px" }}>
            28 of 30 catalog resolvers work directly from your browser. Deploy <code>workers/doh-proxy.js</code> to
            Cloudflare Workers and paste its URL here to proxy DoH queries for OpenDNS or other endpoints that
            don&apos;t send CORS headers.
          </p>
          <div className="filter-bar" style={{ marginBottom: 0 }}>
            <input
              type="url"
              className="input input-search mono"
              placeholder="https://my-doh-proxy.example.workers.dev"
              value={proxyUrl}
              onChange={(e) => {
                setProxyUrl(e.target.value);
                setProxySaved(false);
              }}
            />
            <button
              type="button"
              className="btn btn-sm btn-primary"
              onClick={() => {
                const trimmed = proxyUrl.trim();
                if (trimmed) {
                  try {
                    const u = new URL(trimmed);
                    const isLocalHttp =
                      u.protocol === "http:" && (u.hostname === "localhost" || u.hostname === "127.0.0.1");
                    if (u.protocol !== "https:" && !isLocalHttp) {
                      setProxySaved(false);
                      return;
                    }
                  } catch {
                    setProxySaved(false);
                    return;
                  }
                }
                setCorsProxyUrl(trimmed);
                setProxySaved(true);
              }}
            >
              Save proxy URL
            </button>
            {proxyUrl && (
              <button
                type="button"
                className="btn btn-sm"
                onClick={() => {
                  setProxyUrl("");
                  setCorsProxyUrl("");
                  setProxySaved(true);
                }}
              >
                Clear
              </button>
            )}
            {proxySaved && (
              <span className="mono" style={{ fontSize: 11, color: "var(--accent)" }}>
                Saved to localStorage
              </span>
            )}
          </div>
        </section>
      )}
    </div>
  );
}
