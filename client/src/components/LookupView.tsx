import { useState } from "react";
import { useMutation } from "@tanstack/react-query";
import type { PrivacyCheckResult, Provider } from "../../../shared/types";
import { api } from "../api";
import { getCorsProxyUrl, setCorsProxyUrl } from "../browserRunner";

interface LookupViewProps {
  providers: Provider[];
  staticMode: boolean;
}

export function LookupView({ providers, staticMode }: LookupViewProps) {
  const [selectedProvider, setSelectedProvider] = useState<string>("cloudflare");
  const [proxyUrl, setProxyUrl] = useState(() => getCorsProxyUrl());
  const [proxySaved, setProxySaved] = useState(false);

  const privacyMut = useMutation({
    mutationFn: () => api.checkPrivacyProtocols({ providerKey: selectedProvider }),
  });

  const privacy: PrivacyCheckResult | undefined = privacyMut.data;

  return (
    <div className="stack-lg">
      {/* Privacy Inspector */}
      <section aria-label="Privacy inspector" className="panel">
        <div className="panel-header">
          <h2>
            Privacy inspector
            <span className="section-sub">QNAME minimization · ECS · DNSSEC AD</span>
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
            disabled={privacyMut.isPending || providers.length === 0 || !selectedProvider}
            onClick={() => privacyMut.mutate()}
          >
            {privacyMut.isPending ? "Checking…" : "Check QNAME / ECS / AD"}
          </button>
        </div>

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
