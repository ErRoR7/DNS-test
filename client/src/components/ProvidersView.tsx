import { useState } from "react";
import type { CustomProvider, Job, Provider, Run } from "../../../shared/types";
import { fmtElapsed, GROUPS } from "../format";
import { RunStatsBlock } from "./RunPrimitives";

interface ProvidersViewProps {
  providers: Provider[];
  customProviders: CustomProvider[];
  latestByKey: Map<string, Run>;
  jobByKey: Map<string, Job>;
  queuePosition: Map<number, number>;
  nowMs: number;
  staticMode: boolean;
  customText: string;
  customDomainsCount: number;
  onCustomTextChange: (text: string) => void;
  onEnqueue: (items: Array<{ providerKey?: string; dohUrl?: string; label?: string }>) => void;
  onValidateCustom: (url: string) => void;
  onSaveAndTestCustom: (label: string, url: string) => void;
  onDeleteCustom: (id: number) => void;
  validating: boolean;
  savingCustom: boolean;
  cpMessage: string | null;
}

export function ProvidersView({
  providers,
  customProviders,
  latestByKey,
  jobByKey,
  queuePosition,
  nowMs,
  staticMode,
  customText,
  customDomainsCount,
  onCustomTextChange,
  onEnqueue,
  onValidateCustom,
  onSaveAndTestCustom,
  onDeleteCustom,
  validating,
  savingCustom,
  cpMessage,
}: ProvidersViewProps) {
  const [cpLabel, setCpLabel] = useState("");
  const [cpUrl, setCpUrl] = useState("");

  return (
    <div className="stack-lg">
      {/* Custom provider + custom domains */}
      <section aria-label="Custom DNS provider" className="panel">
        <div className="panel-header">
          <h2>Test a custom DoH provider</h2>
          <span className="mono dim" style={{ fontSize: 11 }}>
            HTTPS · port 443 · SSRF-guarded
          </span>
        </div>
        <p className="dim" style={{ margin: "0 0 12px" }}>
          Enter any DNS-over-HTTPS endpoint (NextDNS, Control D custom profile, AdGuard Home, or self-hosted resolver).
          Endpoints are validated against <code>example.com</code> before running the full suite.
        </p>
        <div className="form-grid">
          <div>
            <label htmlFor="cp-label" className="field-label">
              Label
            </label>
            <input
              id="cp-label"
              className="input"
              style={{ width: "100%" }}
              maxLength={80}
              required
              value={cpLabel}
              onChange={(e) => setCpLabel(e.target.value)}
              placeholder="My NextDNS profile"
            />
          </div>
          <div>
            <label htmlFor="cp-url" className="field-label">
              DoH URL
            </label>
            <input
              id="cp-url"
              className="input mono"
              style={{ width: "100%" }}
              maxLength={500}
              required
              value={cpUrl}
              onChange={(e) => setCpUrl(e.target.value)}
              placeholder="https://dns.nextdns.io/abc123"
            />
          </div>
          <button
            type="button"
            className="btn"
            disabled={staticMode || !cpUrl.trim() || validating}
            onClick={() => onValidateCustom(cpUrl.trim())}
          >
            {validating ? "Validating…" : "Validate"}
          </button>
          <button
            type="button"
            className="btn btn-primary"
            disabled={staticMode || !cpUrl.trim() || !cpLabel.trim() || savingCustom}
            onClick={() => onSaveAndTestCustom(cpLabel.trim(), cpUrl.trim())}
          >
            Save &amp; test
          </button>
        </div>
        {cpMessage && (
          <p className="mono dim" style={{ fontSize: 12, margin: "10px 0 0" }} role="status">
            {cpMessage}
          </p>
        )}

        {customProviders.length > 0 && (
          <div className="cards-grid" style={{ marginTop: 16 }}>
            {customProviders.map((c) => {
              const run = latestByKey.get(`custom:${c.doh_url}`);
              const job = jobByKey.get(`custom:${c.doh_url}`);
              return (
                <article
                  key={c.id}
                  className="panel"
                  style={{ background: "var(--bg-elevated)" }}
                >
                  <div style={{ display: "flex", justifyContent: "space-between", alignItems: "flex-start", gap: 10 }}>
                    <div style={{ minWidth: 0 }}>
                      <h3 style={{ margin: 0, fontSize: 15 }}>{c.label}</h3>
                      <p className="mono dim" style={{ fontSize: 11, margin: "4px 0 0", wordBreak: "break-all" }}>
                        {c.doh_url}
                      </p>
                    </div>
                    <div style={{ display: "flex", gap: 6, flexShrink: 0 }}>
                      <button
                        type="button"
                        className="btn btn-primary btn-sm"
                        disabled={staticMode || !!job}
                        onClick={() => onEnqueue([{ dohUrl: c.doh_url, label: c.label }])}
                      >
                        {job ? (job.status === "running" ? "Running…" : "Queued…") : "Run test"}
                      </button>
                      <button
                        type="button"
                        className="btn btn-sm btn-danger"
                        disabled={staticMode}
                        onClick={() => onDeleteCustom(c.id)}
                      >
                        Delete
                      </button>
                    </div>
                  </div>
                  {job && (
                    <p className="mono" style={{ fontSize: 11, color: "var(--amber)", margin: "8px 0 0" }}>
                      {job.status === "running"
                        ? `${job.phase || "Starting"} · ${job.queries_done}/${job.queries_total} · ${fmtElapsed(job.started_at, nowMs)}`
                        : `Queued #${queuePosition.get(job.id) ?? "—"}`}
                    </p>
                  )}
                  {run ? <RunStatsBlock run={run} /> : <p className="dim" style={{ margin: "10px 0 0" }}>No run yet.</p>}
                </article>
              );
            })}
          </div>
        )}
      </section>

      <section aria-label="Custom test domains" className="panel">
        <div className="panel-header">
          <h2>Custom test domains</h2>
          <span className="mono dim" style={{ fontSize: 11 }}>
            {customDomainsCount} / 50 ready
          </span>
        </div>
        <p className="dim" style={{ margin: "0 0 10px" }}>
          Optional: paste up to 50 domains (newline or comma separated). They are control-validated and reported separately
          as &ldquo;Your domains&rdquo; without altering the composite score.
        </p>
        <textarea
          id="custom-domains"
          className="textarea"
          rows={3}
          value={customText}
          onChange={(e) => onCustomTextChange(e.target.value)}
          placeholder={"ads.example.com\ntracker.example.net"}
        />
      </section>

      {/* Built-in provider groups */}
      {GROUPS.map((g) => {
        const groupProviders = providers.filter((p) => p.group === g.key);
        return (
          <section key={g.key} aria-label={g.header}>
            <div className="panel-header">
              <h2>
                {g.header}
                <span className="section-sub">{groupProviders.length} endpoints</span>
              </h2>
              <button
                type="button"
                className="btn btn-sm"
                disabled={staticMode || groupProviders.length === 0}
                onClick={() => onEnqueue(groupProviders.map((p) => ({ providerKey: p.key })))}
              >
                Run group ({groupProviders.length})
              </button>
            </div>
            <div className="cards-grid">
              {groupProviders.map((p) => {
                const run = latestByKey.get(p.key);
                const job = jobByKey.get(p.key);
                return (
                  <article key={p.key} className="panel">
                    <div style={{ display: "flex", justifyContent: "space-between", alignItems: "flex-start", gap: 10 }}>
                      <div style={{ minWidth: 0 }}>
                        <h3 style={{ margin: 0, fontSize: 15 }}>{p.label}</h3>
                        {p.tier && (
                          <div className="mono" style={{ fontSize: 11, color: "var(--amber)", marginTop: 2 }}>
                            {p.tier}
                          </div>
                        )}
                        <div className="mono dim" style={{ fontSize: 11, marginTop: 4, wordBreak: "break-all" }}>
                          {p.dohUrl}
                        </div>
                        <div className="mono dim" style={{ fontSize: 11, marginTop: 2 }}>
                          {p.ips} · DoT: {p.dot}
                        </div>
                      </div>
                      <button
                        type="button"
                        className="btn btn-primary btn-sm"
                        aria-label={`Run test for ${p.label}`}
                        disabled={staticMode || !!job}
                        onClick={() => onEnqueue([{ providerKey: p.key }])}
                      >
                        {job ? (job.status === "running" ? "Running…" : "Queued…") : "Run test"}
                      </button>
                    </div>
                    <p className="dim" style={{ fontSize: 13, margin: "8px 0 0" }}>
                      {p.note}
                    </p>
                    {job && (
                      <p className="mono" style={{ fontSize: 11, color: "var(--amber)", margin: "8px 0 0" }}>
                        {job.status === "running"
                          ? `Running — ${job.phase || "starting"} · ${job.queries_done}/${job.queries_total} · ${fmtElapsed(job.started_at, nowMs)}`
                          : `Queued #${queuePosition.get(job.id) ?? "—"} in line`}
                      </p>
                    )}
                    {run ? (
                      <RunStatsBlock run={run} />
                    ) : (
                      <p className="dim" style={{ fontSize: 13, margin: "10px 0 0" }}>
                        No run yet — click Run test.
                      </p>
                    )}
                  </article>
                );
              })}
            </div>
          </section>
        );
      })}
    </div>
  );
}
