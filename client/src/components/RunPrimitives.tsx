import { useEffect, useRef, useState } from "react";
import type { Run } from "../../../shared/types";
import { copyText } from "../deeplink";
import {
  adultCounts,
  barColor,
  CATEGORIES,
  categoryLabel,
  catScore,
  correctnessCounts,
  dnssecLabel,
  fmtTime,
  gradeColor,
  latencyBand,
  letterGrade,
  pct,
  phishingCounts,
  protocolPoints,
  reliabilityPct,
  runTrack,
  subscoreMaxima,
  runBandLabel,
  safeAccuracyPct,
  scoreColor,
  scoreLabel,
  scoringEra,
  wilson,
} from "../format";

export function LatencyBandChip({ ms }: { ms: number | null }) {
  const band = latencyBand(ms);
  if (!band) return null;
  return (
    <span className="chip" style={{ borderColor: band.color, color: band.color }}>
      {band.label.toUpperCase()}
    </span>
  );
}

export function GradeChip({ score }: { score: number | null }) {
  const g = letterGrade(score);
  if (!g) return null;
  return (
    <span
      className="chip"
      style={{ borderColor: gradeColor(g), color: gradeColor(g), fontWeight: 700 }}
      title={`Letter grade ${g} — derived from composite score`}
    >
      {g}
    </span>
  );
}

export function ScoreBadge({ run, large }: { run: Run; large?: boolean }) {
  if (run.score === null) {
    return <span className="chip">{scoreLabel(run)}</span>;
  }
  // Band always carries its track qualifier (v5: one track per group;
  // pre-v5: the era's scope caveats) — never the bare band, which would
  // imply scores are comparable across groups.
  // Keep the score, main band word, and letter grade on one crisp row, and
  // wrap long parenthetical scope caveats neatly underneath so tables never
  // overflow horizontally on desktop or drop the grade chip on mobile.
  const label = runBandLabel(run);
  const parenIdx = label ? label.indexOf(" (") : -1;
  const bandMain = parenIdx >= 0 ? label!.slice(0, parenIdx) : label;
  const bandCaveat = parenIdx >= 0 ? label!.slice(parenIdx + 1) : null;
  return (
    <span className="score-stack">
      <span className="score-top-row">
        <span className={`score-num${large ? " large" : ""}`} style={{ color: scoreColor(run.score) }}>
          {run.score}
        </span>
        {bandMain && (
          <span className="mono score-band-label" style={{ color: scoreColor(run.score) }}>
            {bandMain}
          </span>
        )}
        <GradeChip score={run.score} />
      </span>
      {bandCaveat && (
        <span className="mono score-caveat" style={{ color: scoreColor(run.score) }}>
          {bandCaveat}
        </span>
      )}
    </span>
  );
}

export function StatusBadges({ run }: { run: Run }) {
  return (
    <span className="chip-row">
      {run.scope === "Family" ? (
        <span
          className="chip"
          title={
            run.scoring_version >= 5
              ? "Family scope: blocks adult content / enforces safe search, scored on the family track (adult content is 25 of 100 points). Not comparable to Privacy & Ad Blocking scores."
              : "Family scope: also blocks adult content / enforces safe search. This pre-v5 score uses the privacy-track formula and does not measure family-filtering quality."
          }
        >
          Family (adult-content)
        </span>
      ) : run.scope === "Control" ? (
        <span
          className="chip"
          title={
            run.scoring_version >= 5
              ? "Unfiltered resolver (no blocking), scored on the unfiltered track: latency, reliability, DNSSEC, correctness and protocol support. Not comparable to blocking-track scores."
              : "Unfiltered control resolver: reference baseline, no composite score before v5."
          }
        >
          {run.scoring_version >= 5 ? "Unfiltered" : "Control"}
        </span>
      ) : (
        <span className="chip">{run.scope || "—"}</span>
      )}
      {(run.score !== null || run.is_baseline) && (
        <span className="chip" title="Scoring formula era — scores are not directly comparable across era breaks">
          {scoringEra(run)}
        </span>
      )}
      {(run.score_status === "partial" || (run.is_baseline && run.score_status === "legacy")) && (
        <span className="chip chip-amber">PARTIAL</span>
      )}
      {(run.score_status === "incomplete" || (run.score === null && run.is_baseline)) &&
        !(run.score_status === "control" && run.scoring_version < 5) && (
          <span className="chip chip-amber">INCOMPLETE</span>
        )}
      {run.degraded && <span className="chip chip-red">DEGRADED</span>}
      {run.score_status === "unreliable" && <span className="chip chip-red">UNRELIABLE</span>}
      {run.score_status === "high-overblock" && <span className="chip chip-red">HIGH OVERBLOCK</span>}
      {run.scoring_version === 2 && <span className="chip">v2 SCORE</span>}
      {run.runner_config_version === "legacy" && run.scoring_version >= 3 && (
        <span className="chip">LEGACY RUNNER</span>
      )}
      {run.throttle_retries > 0 && (
        <span className="chip chip-amber" title="Rate-limit retries (not counted as resolver errors)">
          {run.throttle_retries} THROTTLE RETR{run.throttle_retries === 1 ? "Y" : "IES"}
        </span>
      )}
      {run.is_baseline && (
        <span
          className="chip chip-amber"
          title="Imported Dec 3, 2026 baseline: partial historical counts only (no DNSSEC/overblock suite, below core sample gates), so no composite score. Not comparable to a full run."
        >
          BASELINE · PARTIAL · Dec 3
        </span>
      )}
      {run.score_flags && run.score_flags.length > 0 && (
        <span className="chip chip-amber" title={`Score flags: ${run.score_flags.join(", ")}`}>
          {run.score_flags.length} FLAG{run.score_flags.length === 1 ? "" : "S"}
        </span>
      )}
      {run.is_custom && <span className="chip">CUSTOM</span>}
    </span>
  );
}

export function SubPills({ run }: { run: Run }) {
  // Maxima differ per track (and per era): v5 privacy 30/70, family 25/75,
  // threats 80/20, unfiltered security /35 + performance /65.
  const max = subscoreMaxima(run);
  const unfilteredV5 = run.scoring_version >= 5 && runTrack(run) === "unfiltered";
  return (
    <span className="chip-row">
      <span className="chip chip-bg">
        Security {run.security_score ?? "—"}/{max.security}
      </span>
      {max.privacy === null ? (
        <span className="chip chip-bg dim">Privacy n/a</span>
      ) : (
        <span className="chip chip-bg">
          Privacy {run.privacy_score ?? "—"}/{max.privacy}
        </span>
      )}
      {unfilteredV5 ? (
        <span className="chip chip-bg">
          Performance {run.performance_score ?? "—"}/{max.performance}
        </span>
      ) : run.scoring_version >= 3 ? (
        <span className="chip chip-bg dim">
          Latency info{run.latency_unreliable ? " · under load" : ""}
        </span>
      ) : run.latency_unreliable ? (
        <span className="chip chip-amber">Perf excluded</span>
      ) : (
        <span className="chip chip-bg">Perf {run.performance_score ?? "—"}/10</span>
      )}
    </span>
  );
}

export function ScoreBar({
  label,
  blocked,
  tested,
  ci,
  noun = "blocked",
}: {
  label: string;
  blocked: number;
  tested: number;
  ci?: boolean;
  /** What the numerator counts ("blocked", or "passed" for correctness). */
  noun?: string;
}) {
  const p = pct(blocked, tested);
  const ciText = ci ? wilson(blocked, tested) : null;
  return (
    <div style={{ minWidth: 0, display: "flex", flexDirection: "column" }}>
      <div
        style={{
          display: "flex",
          justifyContent: "space-between",
          alignItems: "flex-end",
          gap: 6,
          minHeight: 32,
        }}
      >
        <span className="dim" style={{ fontSize: 12 }}>
          {label}
        </span>
        <span className="mono" style={{ fontSize: 12, textAlign: "right" }}>
          {p === null ? "—" : `${p}%`}{" "}
          <span className="dim">
            {blocked}/{tested}
          </span>
        </span>
      </div>
      <div
        className="bar-track"
        style={{ marginTop: 4 }}
        role="img"
        aria-label={`${label}: ${blocked} of ${tested} ${noun}`}
      >
        <div className="bar-fill" style={{ width: `${p ?? 0}%`, background: barColor(p) }} />
      </div>
      {ciText && (
        <div className="mono dim" style={{ fontSize: 10, marginTop: 2 }}>
          {ciText}
        </div>
      )}
    </div>
  );
}

export function RunStatsBlock({ run }: { run: Run }) {
  const adult = adultCounts(run);
  const phishing = phishingCounts(run);
  const correctness = correctnessCounts(run);
  const protocol = protocolPoints(run);
  const track = runTrack(run);
  const rel = reliabilityPct(run);
  const safe = safeAccuracyPct(run);
  const dnssec = dnssecLabel(run);
  const dnssecWidth =
    run.dnssec_level === "pass" || run.dnssec_pass
      ? "100%"
      : run.dnssec_level === "partial"
        ? "50%"
        : "0%";

  return (
    <div className="stack-sm" style={{ marginTop: 12 }}>
      <div className="chip-row" style={{ gap: 8 }}>
        <ScoreBadge run={run} />
        <StatusBadges run={run} />
        <SubPills run={run} />
      </div>

      <div className="chip-row">
        <span className="chip chip-bg">Reliability {rel !== null ? `${rel}%` : "—"}</span>
        <span className="chip chip-bg">Safe accuracy {safe !== null ? `${safe}%` : "—"}</span>
        {run.latency_median_ms !== null && (
          <span className="chip chip-bg">
            Cached {run.latency_median_ms} ms
            {run.latency_warm_median_ms !== null ? ` · warm ${run.latency_warm_median_ms} ms` : ""}
            {run.latency_uncached_median_ms !== null ? ` · uncached ${run.latency_uncached_median_ms} ms` : ""}
          </span>
        )}
        {run.latency_pop && <span className="chip chip-bg">PoP {run.latency_pop}</span>}
        {protocol !== null && (
          <span
            className="chip chip-bg"
            title="Protocol support points: DoH 5 + DoT 5, as measured. ECS and DoQ are not measured and earn no points."
          >
            Protocol {protocol}/10 (DoH + DoT; ECS/DoQ not measured)
          </span>
        )}
        <span className="mono dim" style={{ fontSize: 11 }}>
          {fmtTime(run.created_at)}
        </span>
      </div>

      <div className="stats-grid-4">
        {CATEGORIES.map((c) => {
          const s = catScore(run, c.key);
          return (
            <ScoreBar
              key={c.key}
              label={categoryLabel(c.key, run)}
              blocked={s.blocked}
              tested={s.tested}
              ci={c.key === "malware" || c.key === "nrd"}
            />
          );
        })}
        {adult !== null && adult.tested > 0 && (
          <ScoreBar label="Adult content" blocked={adult.blocked} tested={adult.tested} ci />
        )}
        {phishing !== null && phishing.tested > 0 && (
          <ScoreBar label="Phishing" blocked={phishing.blocked} tested={phishing.tested} ci />
        )}
        {correctness !== null && correctness.tested > 0 && (
          <ScoreBar
            label="Correctness passed"
            blocked={correctness.blocked}
            tested={correctness.tested}
            ci
            noun="passed"
          />
        )}
      </div>
      {run.scoring_version >= 5 && track === "family" && (adult === null || adult.tested === 0) && (
        <p className="mono" style={{ fontSize: 11, color: "var(--amber)", margin: 0 }}>
          Adult-content suite not measured in this run — adult is a core family-track category (25 pts), so the score is withheld or the component unearned.
        </p>
      )}
      {run.scoring_version >= 5 && track === "threats" && (phishing === null || phishing.tested === 0) && (
        <p className="mono" style={{ fontSize: 11, color: "var(--amber)", margin: 0 }}>
          Phishing suite not measured in this run — phishing is a core threats-track category (25 pts), so the score is withheld or the component unearned.
        </p>
      )}
      {run.scoring_version >= 5 && track === "unfiltered" && (correctness === null || correctness.tested === 0) && (
        <p className="mono" style={{ fontSize: 11, color: "var(--amber)", margin: 0 }}>
          Correctness suite not measured in this run — correctness is a core unfiltered-track category
          (15 pts), so the score is withheld or the component unearned.
        </p>
      )}

      <div className="stats-grid-4">
        <ScoreBar label="Overblock · Tier 1" blocked={run.tier1_blocked} tested={run.tier1_tested} />
        <ScoreBar label="Overblock · Tier 2" blocked={run.tier2_blocked} tested={run.tier2_tested} />
        <div>
          <div style={{ display: "flex", justifyContent: "space-between", alignItems: "baseline", gap: 6 }}>
            <span className="dim" style={{ fontSize: 12 }}>
              DNSSEC
            </span>
            <span className="mono" style={{ fontSize: 12 }}>
              {dnssec}
            </span>
          </div>
          <div className="bar-track" style={{ marginTop: 4 }}>
            <div
              className="bar-fill"
              style={{
                width: dnssecWidth,
                background: run.dnssec_level === "partial" ? "var(--amber)" : "var(--accent)",
              }}
            />
          </div>
        </div>
        {run.cname_tested !== null && run.cname_tested > 0 ? (
          <ScoreBar label="CNAME cloaking" blocked={run.cname_blocked ?? 0} tested={run.cname_tested} />
        ) : (
          <div>
            <div style={{ display: "flex", justifyContent: "space-between", alignItems: "baseline" }}>
              <span className="dim" style={{ fontSize: 12 }}>
                CNAME cloaking
              </span>
              <span className="mono dim" style={{ fontSize: 11 }}>
                no set
              </span>
            </div>
          </div>
        )}
      </div>

      {run.custom_tested !== null && (
        <div style={{ maxWidth: 260 }}>
          <ScoreBar label="Your domains" blocked={run.custom_blocked ?? 0} tested={run.custom_tested} />
        </div>
      )}

      {(run.tier1_errors > 0 || run.tier2_errors > 0) && (
        <p className="mono" style={{ fontSize: 11, color: "var(--amber)", margin: 0 }}>
          Should-resolve failures: {run.tier1_errors} Tier-1 · {run.tier2_errors} Tier-2
        </p>
      )}
      {run.churn_note && (
        <p className="mono dim" style={{ fontSize: 11, margin: 0 }}>
          {run.churn_note}
        </p>
      )}
    </div>
  );
}

export function CopyLinkButton({
  getUrl,
  label = "Copy link",
  ariaLabel = "Copy shareable link",
  iconOnly = false,
  className = "",
}: {
  getUrl: () => string;
  label?: string;
  ariaLabel?: string;
  iconOnly?: boolean;
  className?: string;
}) {
  const [copied, setCopied] = useState(false);
  const timerRef = useRef<number | null>(null);

  useEffect(() => () => {
    if (timerRef.current !== null) window.clearTimeout(timerRef.current);
  }, []);

  const onClick = async (e: React.MouseEvent<HTMLButtonElement>) => {
    e.stopPropagation();
    const ok = await copyText(getUrl());
    if (!ok) return;
    setCopied(true);
    if (timerRef.current !== null) window.clearTimeout(timerRef.current);
    timerRef.current = window.setTimeout(() => {
      timerRef.current = null;
      setCopied(false);
    }, 1800);
  };

  return (
    <button
      type="button"
      className={`btn btn-sm copy-link-btn${copied ? " is-copied" : ""}${iconOnly ? " is-icon-only" : ""}${className ? ` ${className}` : ""}`}
      aria-label={copied ? "Link copied" : ariaLabel}
      title={copied ? "Link copied to clipboard" : ariaLabel}
      onClick={(e) => void onClick(e)}
    >
      <svg width="13" height="13" viewBox="0 0 16 16" fill="none" stroke="currentColor" strokeWidth="1.6" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
        {copied ? (
          <path d="M3 8.5 6.5 12 13 4.5" />
        ) : (
          <>
            <path d="M6.8 9.2a3 3 0 0 0 4.24 0l2.12-2.12a3 3 0 0 0-4.24-4.24L7.7 4.06" />
            <path d="M9.2 6.8a3 3 0 0 0-4.24 0L2.84 8.92a3 3 0 0 0 4.24 4.24l1.22-1.22" />
          </>
        )}
      </svg>
      {!iconOnly && <span>{copied ? "Copied" : label}</span>}
    </button>
  );
}

export function SectionAnchor({
  href,
  label,
}: {
  href: string;
  label: string;
}) {
  const [copied, setCopied] = useState(false);
  const timerRef = useRef<number | null>(null);

  useEffect(() => () => {
    if (timerRef.current !== null) window.clearTimeout(timerRef.current);
  }, []);

  const onClick = async (e: React.MouseEvent<HTMLAnchorElement>) => {
    if (e.metaKey || e.ctrlKey || e.shiftKey || e.altKey || e.button !== 0) return;
    e.preventDefault();
    e.stopPropagation();
    const abs = new URL(href, window.location.href).toString();
    try {
      window.history.replaceState(null, "", href);
    } catch { /* ignore */ }
    const hash = abs.includes("#") ? abs.slice(abs.indexOf("#") + 1) : "";
    if (hash) {
      const target = document.getElementById(hash);
      const reduceMotion = window.matchMedia?.("(prefers-reduced-motion: reduce)").matches;
      target?.scrollIntoView({ behavior: reduceMotion ? "auto" : "smooth", block: "start" });
    }
    const ok = await copyText(abs);
    if (ok) {
      setCopied(true);
      if (timerRef.current !== null) window.clearTimeout(timerRef.current);
      timerRef.current = window.setTimeout(() => {
        timerRef.current = null;
        setCopied(false);
      }, 1600);
    }
  };

  return (
    <a
      href={href}
      className={`section-anchor${copied ? " is-copied" : ""}`}
      aria-label={copied ? `Copied link to ${label}` : `Copy link to ${label}`}
      title={copied ? "Link copied" : `Copy link to ${label}`}
      onClick={(e) => void onClick(e)}
    >
      {copied ? (
        <svg width="12" height="12" viewBox="0 0 16 16" fill="none" stroke="currentColor" strokeWidth="1.8" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
          <path d="M3 8.5 6.5 12 13 4.5" />
        </svg>
      ) : (
        "#"
      )}
    </a>
  );
}
