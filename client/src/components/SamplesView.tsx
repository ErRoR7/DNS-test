import { useEffect, useId, useMemo, useRef, useState } from "react";
import { createPortal } from "react-dom";
import type { SampleInfo } from "../../../shared/types";
import { buildRelativeUrl, buildShareUrl, copyText } from "../deeplink";
import { fmtTime, SAMPLE_CAT_DESCRIPTIONS, SAMPLE_CAT_LABELS, sourceLabel } from "../format";
import { CopyLinkButton, SectionAnchor } from "./RunPrimitives";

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
  selectedCategory: string | null;
  onSelectCategory: (category: string | null) => void;
}

type CategoryDomains = SamplesViewProps["domainsData"] extends { categories: Array<infer C> } | undefined
  ? C
  : never;

function SampleCategoryModal({
  sample,
  sampleSetId,
  categoryDomains,
  domainsPending,
  domainsError,
  onClose,
}: {
  sample: SampleInfo;
  sampleSetId: string;
  categoryDomains: CategoryDomains | undefined;
  domainsPending: boolean;
  domainsError: Error | null;
  onClose: () => void;
}) {
  const titleId = useId();
  const dialogRef = useRef<HTMLDivElement>(null);
  const closeBtnRef = useRef<HTMLButtonElement>(null);
  const [filter, setFilter] = useState("");
  const [copied, setCopied] = useState(false);
  const copyTimerRef = useRef<number | null>(null);
  const onCloseRef = useRef(onClose);
  onCloseRef.current = onClose;

  useEffect(() => () => {
    if (copyTimerRef.current !== null) window.clearTimeout(copyTimerRef.current);
  }, []);

  useEffect(() => {
    const prevFocused = document.activeElement instanceof HTMLElement ? document.activeElement : null;
    const prevOverflow = document.body.style.overflow;
    document.body.style.overflow = "hidden";
    closeBtnRef.current?.focus();

    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === "Escape") {
        e.preventDefault();
        onCloseRef.current();
        return;
      }
      if (e.key === "Tab" && dialogRef.current) {
        const focusable = Array.from(
          dialogRef.current.querySelectorAll<HTMLElement>(
            'button:not([disabled]), [href], input:not([disabled]), select:not([disabled]), textarea:not([disabled]), [tabindex]:not([tabindex="-1"])',
          ),
        );
        if (focusable.length === 0) return;
        const first = focusable[0]!;
        const last = focusable[focusable.length - 1]!;
        if (e.shiftKey && document.activeElement === first) {
          e.preventDefault();
          last.focus();
        } else if (!e.shiftKey && document.activeElement === last) {
          e.preventDefault();
          first.focus();
        }
      }
    };
    window.addEventListener("keydown", onKeyDown);
    return () => {
      window.removeEventListener("keydown", onKeyDown);
      document.body.style.overflow = prevOverflow;
      prevFocused?.focus();
    };
  }, []);

  const label = SAMPLE_CAT_LABELS[sample.category] ?? sample.category;
  const domains = useMemo(() => categoryDomains?.domains ?? [], [categoryDomains]);
  const matching = useMemo(() => {
    const q = filter.trim().toLowerCase();
    return q ? domains.filter((d) => d.domain.toLowerCase().includes(q)) : domains;
  }, [domains, filter]);
  const sourceBreakdown = useMemo(() => {
    const counts = new Map<string, number>();
    for (const d of domains) {
      const key = d.source ?? "";
      counts.set(key, (counts.get(key) ?? 0) + 1);
    }
    return [...counts.entries()].sort((a, b) => b[1] - a[1]);
  }, [domains]);

  const handleCopy = async () => {
    const text = matching.map((d) => d.domain).join("\n");
    const ok = await copyText(text);
    if (ok) {
      setCopied(true);
      if (copyTimerRef.current !== null) window.clearTimeout(copyTimerRef.current);
      copyTimerRef.current = window.setTimeout(() => setCopied(false), 1800);
    }
  };

  const detailRows: Array<[string, string]> = [
    ["Validated domains", sample.valid_domains.toLocaleString()],
    ["Raw feed size", sample.raw_count.toLocaleString()],
    ["Source date", sample.source_date || "—"],
    ["Fetched", sample.fetched_at ? fmtTime(sample.fetched_at) : "—"],
    ["Sample set", sampleSetId || "not built yet"],
  ];

  const isCappedPreview = domains.length > 0 && domains.length < sample.valid_domains;

  return createPortal(
    <div
      className="modal-backdrop"
      role="presentation"
      onMouseDown={(e) => {
        if (e.target === e.currentTarget) onClose();
      }}
    >
      <div ref={dialogRef} className="modal-dialog" role="dialog" aria-modal="true" aria-labelledby={titleId}>
        <div className="modal-header">
          <div className="modal-grab" aria-hidden="true" />
          <div className="modal-header-row">
            <div className="modal-title-group">
              <h2 id={titleId} className="modal-title">
                {label}
              </h2>
              <div className="chip-row" style={{ marginTop: 4 }}>
                <span className="chip">{sample.valid_domains.toLocaleString()} validated domains</span>
                <span className="chip chip-bg">Category: {sample.category}</span>
                <CopyLinkButton
                  getUrl={() => buildShareUrl({ tab: "samples", sampleCategory: sample.category })}
                  ariaLabel={`Copy shareable link to ${label} sample set`}
                />
              </div>
            </div>
            <button
              ref={closeBtnRef}
              type="button"
              className="btn btn-sm modal-close"
              aria-label={`Close ${label} sample details`}
              onClick={onClose}
            >
              ×
            </button>
          </div>
        </div>

        <div className="modal-body">
          <section className="modal-section" aria-label="Sample category details">
            <h3 className="modal-section-title">Details</h3>
            {SAMPLE_CAT_DESCRIPTIONS[sample.category] && (
              <p className="dim" style={{ margin: "0 0 10px", fontSize: 13 }}>
                {SAMPLE_CAT_DESCRIPTIONS[sample.category]}
              </p>
            )}
            <div className="table-wrap">
              <table className="data-table" style={{ minWidth: 320 }}>
                <tbody>
                  {detailRows.map(([k, v]) => (
                    <tr key={k}>
                      <td className="dim" style={{ fontWeight: 500 }}>
                        {k}
                      </td>
                      <td className="mono" style={{ fontSize: 12 }}>
                        {v}
                      </td>
                    </tr>
                  ))}
                  {sourceBreakdown.length > 0 && (
                    <tr>
                      <td className="dim" style={{ fontWeight: 500 }}>
                        Sources{isCappedPreview ? " (preview)" : ""}
                      </td>
                      <td style={{ fontSize: 12 }}>
                        {sourceBreakdown
                          .map(([src, n]) => `${sourceLabel(src || undefined)} (${n.toLocaleString()})`)
                          .join(" · ")}
                      </td>
                    </tr>
                  )}
                </tbody>
              </table>
            </div>
            <p className="dim" style={{ fontSize: 12, margin: "10px 0 0" }}>
              Every domain in this set is control-validated against the unfiltered controls at sample-build
              time, so dead domains never inflate a score.
            </p>
          </section>

          <section className="modal-section" aria-label="Sample domains">
            <div className="modal-section-head">
              <h3 className="modal-section-title" style={{ margin: 0 }}>
                Domains
              </h3>
              <span className="mono dim" style={{ fontSize: 11 }}>
                {matching.length.toLocaleString()} of {domains.length.toLocaleString()}
                {isCappedPreview ? ` previewed (${sample.valid_domains.toLocaleString()} total)` : ""}
              </span>
            </div>
            <div style={{ display: "flex", gap: 8, marginTop: 10, flexWrap: "wrap" }}>
              <input
                type="search"
                className="input input-search"
                placeholder="Filter domains…"
                aria-label={`Filter ${label} domains`}
                value={filter}
                onChange={(e) => setFilter(e.target.value)}
              />
              <button
                type="button"
                className="btn btn-sm"
                onClick={() => void handleCopy()}
                disabled={matching.length === 0}
              >
                {copied ? "Copied" : "Copy domains"}
              </button>
            </div>

            {domainsPending && !categoryDomains && <p className="dim">Loading sample domains…</p>}
            {domainsError && (
              <div className="banner banner-red" role="alert" style={{ marginTop: 10 }}>
                {domainsError.message}
              </div>
            )}
            {categoryDomains && matching.length === 0 && (
              <p className="dim" style={{ fontSize: 12, margin: "10px 0 0" }}>
                No matching domains.
              </p>
            )}
            {matching.length > 0 && (
              <ul className="domain-tags sample-domain-scroll">
                {matching.map((d) => (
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
          </section>
        </div>
      </div>
    </div>,
    document.body,
  );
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
  selectedCategory,
  onSelectCategory,
}: SamplesViewProps) {
  const setSelectedCategory = onSelectCategory;
  const selected = samples.find((s) => s.category === selectedCategory);

  const openCategory = (category: string) => {
    setSelectedCategory(category);
    if (!domainsRequested) onRequestDomains();
  };

  return (
    <div className="stack-lg">
      <section id="snapshot" aria-label="Sample set summary" className="panel deeplink-target">
        <div className="panel-header">
          <h2>
            Active sample snapshot
            <SectionAnchor href={buildRelativeUrl({ tab: "samples" }, "snapshot")} label="Active sample snapshot" />
            <span className="section-sub">{sampleSetId || "not built yet"}</span>
          </h2>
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
                <th>
                  <span className="sr-only">Details</span>
                </th>
              </tr>
            </thead>
            <tbody className="mono" style={{ fontSize: 12 }}>
              {samples.map((s) => {
                const label = SAMPLE_CAT_LABELS[s.category] ?? s.category;
                return (
                  <tr
                    key={s.category}
                    className="clickable-row sample-row"
                    onClick={() => {
                      if (window.getSelection()?.toString()) return;
                      openCategory(s.category);
                    }}
                  >
                    <td style={{ fontFamily: "var(--font-sans)", fontWeight: 500 }}>
                      <button
                        type="button"
                        className="sample-row-button"
                        aria-haspopup="dialog"
                        aria-label={`View ${label} sample details and domains`}
                        onClick={(e) => {
                          e.stopPropagation();
                          openCategory(s.category);
                        }}
                      >
                        {label}
                      </button>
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
                    <td className="dim" aria-hidden="true" style={{ textAlign: "right" }}>
                      ›
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
        <p className="dim" style={{ fontSize: 12, margin: "10px 0 0" }}>
          Click a category to see its details and domain list. From scoring v5 the sample set carries
          separate <strong>Adult content</strong> (HaGeZi NSFW, scored on the family track) and{" "}
          <strong>Phishing</strong> (Phishing.Database / OpenPhish / URLhaus mirror, repartitioned out of the
          pre-v5 combined malware sample, scored on the threats track) categories. Every test domain —
          phishing included — is control-validated against the unfiltered controls at sample-build time, so
          dead domains never inflate a score.
        </p>
      </section>

      {selected && (
        <SampleCategoryModal
          sample={selected}
          sampleSetId={domainsData?.sample_set_id || sampleSetId}
          categoryDomains={domainsData?.categories.find((c) => c.category === selected.category)}
          domainsPending={domainsPending}
          domainsError={domainsError}
          onClose={() => setSelectedCategory(null)}
        />
      )}
    </div>
  );
}
