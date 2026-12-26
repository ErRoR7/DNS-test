import { useState } from "react";
import type { SampleInfo } from "../../../shared/types";
import { fmtTime, SAMPLE_CAT_DESCRIPTIONS, SAMPLE_CAT_LABELS, sourceLabel } from "../format";

interface SamplesViewProps {
  samples: SampleInfo[];
  sampleSetId: string;
  sampleNote: string | null;
  domainsData?: {
    sample_set_id: string;
    categories: Array<{ category: string; domains: Array<{ domain: string; source: string | null }> }>;
  };
  domainsPending: boolean;
  domainsError: Error | null;
  onRequestDomains: () => void;
  domainsRequested: boolean;
}

export function SamplesView({
  samples,
  sampleSetId,
  sampleNote,
  domainsData,
  domainsPending,
  domainsError,
  onRequestDomains,
  domainsRequested,
}: SamplesViewProps) {
  const [showAll, setShowAll] = useState(false);
  const [filter, setFilter] = useState("");

  return (
    <div className="stack-lg">
      <section aria-label="Sample set summary" className="panel">
        <div className="panel-header">
          <h2>
            Active sample snapshot
            <span className="section-sub">{sampleSetId || "not built yet"}</span>
          </h2>
          <div style={{ display: "flex", gap: 8 }}>
            <button type="button" className="btn btn-sm" onClick={onRequestDomains}>
              {domainsRequested ? "Reload domains" : "Inspect domains"}
            </button>
          </div>
        </div>

        {sampleNote && (
          <div className="banner banner-amber" style={{ marginBottom: 12 }}>
            {sampleNote}
          </div>
        )}

        <div className="table-wrap">
          <table className="data-table" style={{ minWidth: 520 }}>
            <thead>
              <tr>
                <th>Category</th>
                <th>Validated domains</th>
                <th>Raw feed size</th>
                <th>Source date</th>
                <th>Fetched</th>
              </tr>
            </thead>
            <tbody className="mono" style={{ fontSize: 12 }}>
              {samples.map((s) => (
                <tr key={s.category}>
                  <td style={{ fontFamily: "var(--font-sans)", fontWeight: 500 }}>
                    {SAMPLE_CAT_LABELS[s.category] ?? s.category}
                    {SAMPLE_CAT_DESCRIPTIONS[s.category] && (
                      <div className="dim" style={{ fontSize: 11, fontWeight: 400, maxWidth: 520 }}>
                        {SAMPLE_CAT_DESCRIPTIONS[s.category]}
                      </div>
                    )}
                  </td>
                  <td>{s.valid_domains}</td>
                  <td className="dim">{s.raw_count.toLocaleString()}</td>
                  <td className="dim">{s.source_date || "—"}</td>
                  <td className="dim">{s.fetched_at ? fmtTime(s.fetched_at) : "—"}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
        <p className="dim" style={{ fontSize: 12, margin: "10px 0 0" }}>
          From scoring v5 the sample set carries separate <strong>Adult content</strong> (HaGeZi NSFW, scored on
          the family track) and <strong>Phishing</strong> (Phishing.Database / OpenPhish / URLhaus mirror,
          repartitioned out of the pre-v5 combined malware sample, scored on the threats track) categories.
          Every test domain — phishing included — is control-validated against the unfiltered controls at
          sample-build time, so dead domains never inflate a score.
        </p>
      </section>

      {domainsRequested && (
        <section aria-label="Sample domain list" className="panel">
          <div className="panel-header">
            <h2>Snapshot domains</h2>
            <input
              type="search"
              className="input input-search"
              placeholder="Filter domains…"
              value={filter}
              onChange={(e) => setFilter(e.target.value)}
            />
          </div>

          {domainsPending && <p className="dim">Loading sample domains…</p>}
          {domainsError && (
            <div className="banner banner-red" role="alert">
              {domainsError.message}
            </div>
          )}
          {domainsData && (
            <div className="stack-md">
              {domainsData.categories.map((c) => {
                const q = filter.trim().toLowerCase();
                const matching = q ? c.domains.filter((d) => d.domain.includes(q)) : c.domains;
                const shown = showAll ? matching : matching.slice(0, 50);
                return (
                  <div key={c.category}>
                    <h3 style={{ margin: 0, fontSize: 14 }}>
                      {SAMPLE_CAT_LABELS[c.category] ?? c.category}{" "}
                      <span className="mono dim" style={{ fontSize: 11, fontWeight: 400 }}>
                        {matching.length} domains
                      </span>
                    </h3>
                    {SAMPLE_CAT_DESCRIPTIONS[c.category] && (
                      <p className="dim" style={{ fontSize: 12, margin: "4px 0 0" }}>
                        {SAMPLE_CAT_DESCRIPTIONS[c.category]}
                      </p>
                    )}
                    {matching.length === 0 ? (
                      <p className="dim" style={{ fontSize: 12, margin: "6px 0 0" }}>
                        No matching domains.
                      </p>
                    ) : (
                      <ul className="domain-tags">
                        {shown.map((d) => (
                          <li key={d.domain} className="domain-tag">
                            {d.domain}
                            {d.source && (
                              <span className="dim" style={{ fontSize: 9, marginLeft: 5 }}>
                                {sourceLabel(d.source)}
                              </span>
                            )}
                          </li>
                        ))}
                      </ul>
                    )}
                    {!showAll && matching.length > 50 && (
                      <p className="mono dim" style={{ fontSize: 11, margin: "6px 0 0" }}>
                        …and {matching.length - 50} more
                      </p>
                    )}
                  </div>
                );
              })}

              {domainsData.categories.some((c) => c.domains.length > 50) && (
                <div>
                  <button type="button" className="btn btn-sm" onClick={() => setShowAll((v) => !v)}>
                    {showAll ? "Show first 50 per category" : "Show all domains"}
                  </button>
                </div>
              )}
            </div>
          )}
        </section>
      )}
    </div>
  );
}
